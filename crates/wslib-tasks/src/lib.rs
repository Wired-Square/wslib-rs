//! A service's long-lived tasks — one per device, say — kept in step
//! with the rows that say which should run.
//!
//! The table is told only that something changed and re-reads the whole
//! desired set, so no caller has to name what it changed.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::time::Duration;

use tokio::sync::{Mutex, Notify};
use tokio::task::{JoinError, JoinHandle};
use tokio_util::sync::CancellationToken;

/// For a write [`TaskTable::run`] was not notified of, such as one from another
/// process.
const RESYNC: Duration = Duration::from_secs(60);

/// What one pass did. All zeros and no panic is the steady state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciled<K> {
    pub started: usize,
    /// Tasks ended and not replaced.
    pub stopped: usize,
    /// Rows whose value changed, or whose task had ended: stopped, then started.
    pub restarted: usize,
    /// The tasks this pass found ended in a panic, or that panicked as it
    /// stopped them; each is also counted as stopped or restarted.
    pub panicked: Vec<Panicked<K>>,
}

impl<K> Default for Reconciled<K> {
    fn default() -> Self {
        Self {
            started: 0,
            stopped: 0,
            restarted: 0,
            panicked: Vec::new(),
        }
    }
}

/// A row whose task panicked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Panicked<K> {
    pub key: K,
    /// `None` when the panic's payload was not text.
    pub message: Option<String>,
}

struct Running<T> {
    config: T,
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

/// One task per row of a desired set, keyed by `K` and restarted when its `T`
/// changes.
///
/// Every task a pass stops has finished before the pass starts any, so two
/// tasks never hold one resource, even when two rows swap it. A pass waits for
/// every task it stops: a task must end promptly when its token is cancelled.
pub struct TaskTable<K, T> {
    running: Mutex<HashMap<K, Running<T>>>,
    /// Kept here until a pass returns, so one dropped part-way loses none.
    panicked: std::sync::Mutex<Vec<Panicked<K>>>,
    wake: Notify,
    root: CancellationToken,
}

impl<K, T> Default for TaskTable<K, T> {
    fn default() -> Self {
        Self {
            running: Mutex::default(),
            panicked: std::sync::Mutex::default(),
            wake: Notify::new(),
            root: CancellationToken::new(),
        }
    }
}

impl<K: Clone + Eq + Hash, T: PartialEq> TaskTable<K, T> {
    /// Ask [`run`](Self::run) for a pass soon, without waiting for it.
    pub fn notify(&self) {
        self.wake.notify_one();
    }

    /// Start a task for each new row, stop each departed one, and stop then
    /// restart each changed one or one whose task has ended.
    ///
    /// `start` returns `None` for a row that cannot run now; it is tried again
    /// next pass. Once [`run`](Self::run) has stopped, this does nothing.
    pub async fn reconcile<F>(
        &self,
        desired: impl IntoIterator<Item = (K, T)>,
        mut start: impl FnMut(&K, &T, CancellationToken) -> Option<F>,
    ) -> Reconciled<K>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let mut want: HashMap<K, T> = desired.into_iter().collect();
        let mut counts = Reconciled::default();
        let mut running = self.running.lock().await;
        if self.root.is_cancelled() {
            return counts;
        }

        // Cancelled in place and awaited before removal, so a pass dropped
        // part-way leaves each task in the table for the next pass to wait for.
        // Nothing starts until every stopped task has ended: two rows may swap
        // a resource.
        let mut ending = Vec::new();
        for (id, task) in running.iter() {
            let live = !task.handle.is_finished() && !task.cancel.is_cancelled();
            if !(live && want.get(id) == Some(&task.config)) {
                task.cancel.cancel();
                ending.push(id.clone());
            }
        }
        for id in &ending {
            let task = running.get_mut(id).expect("listed above");
            self.ended(id, (&mut task.handle).await);
            running.remove(id);
        }
        for id in ending {
            match want
                .remove(&id)
                .and_then(|config| self.spawn(&id, config, &mut start))
            {
                Some(replacement) => {
                    counts.restarted += 1;
                    running.insert(id, replacement);
                }
                None => counts.stopped += 1,
            }
        }
        for (id, config) in want {
            if running.contains_key(&id) {
                continue;
            }
            if let Some(task) = self.spawn(&id, config, &mut start) {
                counts.started += 1;
                running.insert(id, task);
            }
        }
        counts.panicked = self.take_panicked();
        counts
    }

    /// Reconcile against `desired` now, on each [`notify`](Self::notify), and
    /// 60 s after the last pass when nothing notifies, until `stop` fires; then
    /// stop every task and wait for each.
    ///
    /// `report` is given what each pass did that changed something, the error of
    /// each failed read, which leaves the running tasks as they are, and what
    /// the final stop did if a task panicked in it.
    /// Dropped part-way, this stops every task without waiting.
    pub async fn run<D, Fut, I, E, S, F>(
        &self,
        stop: CancellationToken,
        mut desired: D,
        mut start: S,
        mut report: impl FnMut(Result<Reconciled<K>, E>),
    ) where
        D: FnMut() -> Fut,
        Fut: Future<Output = Result<I, E>>,
        I: IntoIterator<Item = (K, T)>,
        S: FnMut(&K, &T, CancellationToken) -> Option<F>,
        F: Future<Output = ()> + Send + 'static,
    {
        let _stop_all = self.root.clone().drop_guard();
        loop {
            match stop.run_until_cancelled(desired()).await {
                None => break,
                Some(Ok(rows)) => {
                    let counts = self.reconcile(rows, &mut start).await;
                    if counts != Reconciled::default() {
                        report(Ok(counts));
                    }
                }
                Some(Err(e)) => report(Err(e)),
            }
            let woken = tokio::time::timeout(RESYNC, self.wake.notified());
            if stop.run_until_cancelled(woken).await.is_none() {
                break;
            }
        }

        self.root.cancel();
        let running = std::mem::take(&mut *self.running.lock().await);
        let stopped = running.len();
        for (id, task) in running {
            self.ended(&id, task.handle.await);
        }
        let panicked = self.take_panicked();
        if !panicked.is_empty() {
            report(Ok(Reconciled {
                stopped,
                panicked,
                ..Reconciled::default()
            }));
        }
    }

    fn ended(&self, id: &K, joined: Result<(), JoinError>) {
        if let Some(Ok(payload)) = joined.err().map(JoinError::try_into_panic) {
            let formatted = payload.downcast_ref::<String>().cloned();
            self.panicked().push(Panicked {
                key: id.clone(),
                message: formatted
                    .or_else(|| payload.downcast_ref::<&str>().map(|text| text.to_string())),
            });
        }
    }

    fn take_panicked(&self) -> Vec<Panicked<K>> {
        std::mem::take(&mut *self.panicked())
    }

    fn panicked(&self) -> std::sync::MutexGuard<'_, Vec<Panicked<K>>> {
        self.panicked.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn spawn<F>(
        &self,
        id: &K,
        config: T,
        start: &mut impl FnMut(&K, &T, CancellationToken) -> Option<F>,
    ) -> Option<Running<T>>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let cancel = self.root.child_token();
        let task = start(id, &config, cancel.clone())?;
        Some(Running {
            handle: tokio::spawn(task),
            config,
            cancel,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::pin::{Pin, pin};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::Poll;

    use super::*;

    fn table() -> TaskTable<&'static str, u32> {
        TaskTable::default()
    }

    fn idle(
        _: &&'static str,
        _: &u32,
        stop: CancellationToken,
    ) -> Option<impl Future<Output = ()> + Send + use<>> {
        Some(async move { stop.cancelled().await })
    }

    #[tokio::test]
    async fn the_same_desired_set_twice_is_a_pass_that_does_nothing() {
        let table = table();
        let counts = table.reconcile([("a", 1), ("b", 2)], idle).await;
        assert_eq!(counts.started, 2);
        assert_eq!(
            table.reconcile([("a", 1), ("b", 2)], idle).await,
            Reconciled::default(),
            "or the resync would restart every task once a minute"
        );
    }

    #[tokio::test]
    async fn a_changed_row_restarts_and_a_departed_one_stops() {
        let table = table();
        table.reconcile([("a", 1), ("b", 2)], idle).await;
        let was = table.running.lock().await["a"].cancel.clone();

        assert_eq!(
            table.reconcile([("a", 99)], idle).await,
            Reconciled {
                stopped: 1,
                restarted: 1,
                ..Reconciled::default()
            }
        );
        assert!(was.is_cancelled(), "the superseded task was left running");
        let running = table.running.lock().await;
        assert_eq!(running["a"].config, 99);
        assert!(!running.contains_key("b"));
    }

    #[tokio::test]
    async fn a_task_that_ended_by_itself_is_started_again() {
        let table = table();
        let ends_at_once = |_: &&str, _: &u32, _| Some(async {});
        table.reconcile([("a", 1)], ends_at_once).await;
        until_ended(&table, "a").await;

        assert_eq!(
            table.reconcile([("a", 1)], idle).await.restarted,
            1,
            "an unchanged row is not evidence of a running task"
        );
    }

    /// Panics at once for a config of 0, and otherwise once stopped.
    fn panics(
        id: &&'static str,
        config: &u32,
        stop: CancellationToken,
    ) -> Option<impl Future<Output = ()> + Send + use<>> {
        let (id, at_once) = (*id, *config == 0);
        Some(async move {
            if !at_once {
                stop.cancelled().await;
            }
            panic!("{id} broke")
        })
    }

    fn broke(key: &'static str) -> Panicked<&'static str> {
        Panicked {
            key,
            message: Some(format!("{key} broke")),
        }
    }

    async fn until_ended(table: &TaskTable<&'static str, u32>, id: &str) {
        while !table.running.lock().await[id].handle.is_finished() {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn a_task_found_ended_in_a_panic_is_restarted_and_named() {
        let table = table();
        table.reconcile([("a", 0)], panics).await;
        until_ended(&table, "a").await;

        assert_eq!(
            table.reconcile([("a", 0)], idle).await,
            Reconciled {
                restarted: 1,
                panicked: vec![broke("a")],
                ..Reconciled::default()
            }
        );
        assert_eq!(
            table.reconcile([("a", 0)], idle).await,
            Reconciled::default(),
            "a panic is told once"
        );
    }

    #[tokio::test]
    async fn a_task_that_panics_while_a_pass_stops_it_is_named() {
        let table = table();
        table.reconcile([("a", 1)], panics).await;
        assert_eq!(
            table.reconcile([], panics).await,
            Reconciled {
                stopped: 1,
                panicked: vec![broke("a")],
                ..Reconciled::default()
            }
        );
    }

    #[tokio::test]
    async fn a_panic_message_is_none_unless_it_is_text() {
        let table = table();
        let start = |id: &&'static str, _: &u32, _| {
            let id = *id;
            Some(async move {
                match id {
                    "literal" => panic!("boom"),
                    _ => std::panic::panic_any(7),
                }
            })
        };
        table
            .reconcile([("literal", 0), ("number", 0)], start)
            .await;
        let mut panicked = table.reconcile([], start).await.panicked;
        panicked.sort_by_key(|p| p.key);
        let messages: Vec<_> = panicked.iter().map(|p| p.message.as_deref()).collect();
        assert_eq!(messages, [Some("boom"), None]);
    }

    #[tokio::test]
    async fn a_cancelled_task_is_not_a_panic() {
        let table = table();
        table.reconcile([("a", 1)], idle).await;
        table.running.lock().await["a"].handle.abort();
        until_ended(&table, "a").await;
        assert_eq!(
            table.reconcile([("a", 1)], idle).await,
            Reconciled {
                restarted: 1,
                ..Reconciled::default()
            }
        );
    }

    #[tokio::test]
    async fn a_panic_a_dropped_pass_found_is_told_by_the_next() {
        let table = table();
        let gates = HashMap::from(["a", "b"].map(|id| (id, CancellationToken::new())));
        let start = |id: &&'static str, _: &u32, _| {
            let (id, gate) = (*id, gates[id].clone());
            Some(async move {
                gate.cancelled().await;
                panic!("{id} broke")
            })
        };
        table.reconcile([("a", 1), ("b", 1)], start).await;
        let order: Vec<_> = table.running.lock().await.keys().copied().collect();
        {
            let mut pass = pin!(table.reconcile([], start));
            assert!(poll_once(&mut pass).await.is_pending());
            gates[order[0]].cancel();
            for _ in 0..16 {
                tokio::task::yield_now().await;
                assert!(poll_once(&mut pass).await.is_pending());
            }
            assert_eq!(*table.panicked(), [broke(order[0])]);
        }

        gates[order[1]].cancel();
        assert_eq!(
            table.reconcile([], start).await,
            Reconciled {
                stopped: 1,
                panicked: vec![broke(order[0]), broke(order[1])],
                ..Reconciled::default()
            }
        );
    }

    #[tokio::test]
    async fn a_row_that_cannot_start_is_tried_again_next_pass() {
        let table = table();
        let refuse = |_: &&str, _: &u32, _| None::<std::future::Ready<()>>;
        assert_eq!(
            table.reconcile([("a", 1)], refuse).await,
            Reconciled::default()
        );
        assert_eq!(table.reconcile([("a", 1)], idle).await.started, 1);
    }

    /// Each task marks the row held and, once cancelled, lingers before
    /// releasing it: a replacement started before the release would find it
    /// held.
    #[tokio::test]
    async fn a_restarted_row_is_released_before_its_replacement_starts() {
        let table = table();
        let held = Arc::new(AtomicBool::new(false));
        let overlaps = Arc::new(AtomicUsize::new(0));
        let start = |_: &&str, _: &u32, stop: CancellationToken| {
            let (held, overlaps) = (held.clone(), overlaps.clone());
            Some(async move {
                if held.swap(true, Ordering::SeqCst) {
                    overlaps.fetch_add(1, Ordering::SeqCst);
                }
                stop.cancelled().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                held.store(false, Ordering::SeqCst);
            })
        };
        for config in 1..=3 {
            table.reconcile([("a", config)], start).await;
            tokio::task::yield_now().await;
        }
        assert_eq!(overlaps.load(Ordering::SeqCst), 0);
    }

    /// Rows `a` and `b` that swap tokens `x` and `y`. A task holds its token
    /// until it is cancelled and its row's gate opens, and a start that finds
    /// its token held is a clash.
    #[derive(Default)]
    struct Swap {
        held: Arc<std::sync::Mutex<HashSet<&'static str>>>,
        clashes: std::sync::Mutex<Vec<&'static str>>,
        gates: HashMap<&'static str, CancellationToken>,
    }

    type Stopping = (&'static str, &'static str);

    impl Swap {
        /// The table holding the first assignment, and its tasks in the order
        /// a pass stops them.
        async fn table() -> (Self, TaskTable<&'static str, &'static str>, [Stopping; 2]) {
            let swap = Self {
                gates: ["a", "b"].map(|id| (id, CancellationToken::new())).into(),
                ..Self::default()
            };
            let table = TaskTable::default();
            table
                .reconcile([("a", "x"), ("b", "y")], |id, token, stop| {
                    swap.start(id, token, stop)
                })
                .await;
            let order = table
                .running
                .lock()
                .await
                .iter()
                .map(|(id, task)| (*id, task.config))
                .collect::<Vec<_>>()
                .try_into()
                .unwrap();
            (swap, table, order)
        }

        fn start(
            &self,
            id: &&'static str,
            token: &&'static str,
            stop: CancellationToken,
        ) -> Option<impl Future<Output = ()> + Send + use<>> {
            if !self.held.lock().unwrap().insert(token) {
                self.clashes.lock().unwrap().push(token);
            }
            let (held, gate, token) = (self.held.clone(), self.gates[id].clone(), *token);
            Some(async move {
                stop.cancelled().await;
                gate.cancelled().await;
                held.lock().unwrap().remove(token);
            })
        }

        fn swapped<'a>(
            &'a self,
            table: &'a TaskTable<&'static str, &'static str>,
        ) -> impl Future<Output = Reconciled<&'static str>> + 'a {
            table.reconcile([("a", "y"), ("b", "x")], |id, token, stop| {
                self.start(id, token, stop)
            })
        }

        async fn release(&self, (id, token): Stopping) {
            self.gates[id].cancel();
            while self.held.lock().unwrap().contains(token) {
                tokio::task::yield_now().await;
            }
        }

        fn clashes(&self) -> Vec<&'static str> {
            self.clashes.lock().unwrap().clone()
        }
    }

    async fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
        std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *future).poll(cx))).await
    }

    #[tokio::test]
    async fn every_task_a_pass_stops_has_ended_before_it_starts_any() {
        let (swap, table, [first, second]) = Swap::table().await;
        let mut pass = pin!(swap.swapped(&table));
        assert!(poll_once(&mut pass).await.is_pending());
        swap.release(first).await;

        assert!(poll_once(&mut pass).await.is_pending());
        assert_eq!(
            swap.clashes(),
            [""; 0],
            "a replacement started while {} still held its token",
            second.0
        );
        swap.gates[second.0].cancel();
        assert_eq!(pass.await.restarted, 2);
        assert_eq!(swap.clashes(), [""; 0]);
    }

    #[tokio::test]
    async fn a_pass_dropped_between_two_stops_leaves_the_unawaited_one_to_the_next() {
        let (swap, table, [first, second]) = Swap::table().await;
        {
            let mut pass = pin!(swap.swapped(&table));
            assert!(poll_once(&mut pass).await.is_pending());
            swap.release(first).await;
            assert!(poll_once(&mut pass).await.is_pending());
        }
        let left: Vec<_> = table.running.lock().await.keys().copied().collect();
        assert_eq!(left, [second.0], "only the task not yet waited for stays");

        let mut pass = pin!(swap.swapped(&table));
        assert!(poll_once(&mut pass).await.is_pending());
        assert_eq!(swap.clashes(), [""; 0], "the new row did not wait");
        swap.gates[second.0].cancel();
        assert_eq!(
            pass.await,
            Reconciled {
                started: 1,
                restarted: 1,
                ..Reconciled::default()
            }
        );
        assert_eq!(swap.clashes(), [""; 0]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_pass_dropped_while_stopping_leaves_the_task_to_the_next() {
        let table = table();
        let slow = |_: &&str, _: &u32, stop: CancellationToken| {
            Some(async move {
                stop.cancelled().await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            })
        };
        table.reconcile([("a", 1)], slow).await;
        let dropped =
            tokio::time::timeout(Duration::from_millis(5), table.reconcile([("a", 2)], idle)).await;
        assert!(dropped.is_err(), "the pass was still waiting for the stop");

        let old = table.running.lock().await["a"].cancel.clone();
        assert!(old.is_cancelled(), "the old task is still in the table");
        let counts = table.reconcile([("a", 2)], idle).await;
        assert_eq!(counts.restarted, 1, "{counts:?}");
        assert_ne!(
            table.running.lock().await["a"].config,
            1,
            "the replacement runs"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_follows_a_notify_and_the_resync_and_drains_on_stop() {
        let stop = CancellationToken::new();
        let table = Arc::new(TaskTable::<&str, u32>::default());
        let rows = Arc::new(std::sync::Mutex::new(vec![("a", 1)]));
        let live = Arc::new(AtomicUsize::new(0));
        let running = tokio::spawn({
            let (table, rows, live, stop) =
                (table.clone(), rows.clone(), live.clone(), stop.clone());
            async move {
                table
                    .run(
                        stop,
                        || {
                            let rows = rows.lock().unwrap().clone();
                            async move { Ok::<_, std::convert::Infallible>(rows) }
                        },
                        |_, _, stop: CancellationToken| {
                            let live = live.clone();
                            live.fetch_add(1, Ordering::SeqCst);
                            Some(async move {
                                stop.cancelled().await;
                                tokio::time::sleep(Duration::from_millis(5)).await;
                                live.fetch_sub(1, Ordering::SeqCst);
                            })
                        },
                        drop,
                    )
                    .await
            }
        });
        let settle = || tokio::time::sleep(Duration::from_millis(1));
        settle().await;
        assert_eq!(live.load(Ordering::SeqCst), 1);

        rows.lock().unwrap().push(("b", 1));
        table.notify();
        settle().await;
        assert_eq!(live.load(Ordering::SeqCst), 2, "a notify is a pass");

        rows.lock().unwrap().push(("c", 1));
        settle().await;
        assert_eq!(live.load(Ordering::SeqCst), 2);
        tokio::time::sleep(RESYNC).await;
        assert_eq!(live.load(Ordering::SeqCst), 3, "the resync is a pass");

        stop.cancel();
        running.await.expect("run returns");
        assert_eq!(
            live.load(Ordering::SeqCst),
            0,
            "every task ended before run returned"
        );
        assert_eq!(
            table.reconcile([("d", 1)], idle).await,
            Reconciled::default(),
            "and nothing starts after it"
        );
    }

    #[tokio::test]
    async fn a_run_that_is_dropped_still_stops_its_tasks() {
        let table = Arc::new(TaskTable::<&str, u32>::default());
        let token = Arc::new(std::sync::Mutex::new(None));
        let running = tokio::spawn({
            let (table, token) = (table.clone(), token.clone());
            async move {
                table
                    .run(
                        CancellationToken::new(),
                        || async { Ok::<_, std::convert::Infallible>([("a", 1)]) },
                        |_, _, stop: CancellationToken| {
                            *token.lock().unwrap() = Some(stop.clone());
                            Some(async move { stop.cancelled().await })
                        },
                        drop,
                    )
                    .await
            }
        });
        while token.lock().unwrap().is_none() {
            tokio::task::yield_now().await;
        }
        running.abort();
        let _ = running.await;
        assert!(token.lock().unwrap().as_ref().unwrap().is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn run_reports_each_pass_that_changed_something_and_each_failed_read() {
        #[derive(Debug, PartialEq)]
        struct Unreadable;

        let table = table();
        let stop = CancellationToken::new();
        let mut reads = [
            Ok([("a", 1)]),
            Ok([("a", 1)]),
            Err(Unreadable),
            Ok([("a", 2)]),
        ]
        .into_iter();
        let mut reported = Vec::new();
        table
            .run(
                stop.clone(),
                || {
                    let read = reads.next();
                    if read.is_none() {
                        stop.cancel();
                    }
                    async { read.unwrap_or(Err(Unreadable)) }
                },
                idle,
                |pass| reported.push(pass),
            )
            .await;

        let counts = |started, restarted| Reconciled {
            started,
            restarted,
            ..Reconciled::default()
        };
        assert_eq!(
            reported,
            [Ok(counts(1, 0)), Err(Unreadable), Ok(counts(0, 1))],
            "the second pass changed nothing"
        );
    }

    #[tokio::test]
    async fn run_reports_a_panic_its_final_stop_found() {
        let table = table();
        let stop = CancellationToken::new();
        let mut reported = Vec::new();
        table
            .run(
                stop.clone(),
                || async { Ok::<_, std::convert::Infallible>([("a", 1), ("b", 1)]) },
                |id, config, token| {
                    let task = panics(id, config, token.clone())?;
                    let id = *id;
                    Some(async move {
                        match id {
                            "a" => task.await,
                            _ => token.cancelled().await,
                        }
                    })
                },
                |pass| {
                    reported.push(pass.unwrap());
                    stop.cancel();
                },
            )
            .await;

        assert_eq!(
            reported,
            [
                Reconciled {
                    started: 2,
                    ..Reconciled::default()
                },
                Reconciled {
                    stopped: 2,
                    panicked: vec![broke("a")],
                    ..Reconciled::default()
                }
            ]
        );
    }
}
