use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::{Instant, sleep_until, timeout};

const SPACING: Duration = Duration::from_secs(1);

/// The turns to start a request at one host, a second apart.
#[derive(Default)]
pub(crate) struct Turns {
    last: tokio::sync::Mutex<Option<Instant>>,
}

impl Turns {
    /// The turns every caller in this process shares for `host`.
    pub(crate) fn at(host: &str) -> Arc<Self> {
        // Never pruned: a backend rebuilt for each lookup must still find its last turn.
        static HOSTS: LazyLock<Mutex<HashMap<String, Arc<Turns>>>> = LazyLock::new(Mutex::default);
        let mut hosts = HOSTS.lock().unwrap_or_else(PoisonError::into_inner);
        hosts
            .entry(host.trim_end_matches('.').to_owned())
            .or_default()
            .clone()
    }

    /// Waits for a turn and takes it, or gives up after `patience` without
    /// taking one. A caller that is dropped while waiting takes none either.
    pub(crate) async fn take(&self, patience: Duration) -> Option<()> {
        timeout(patience, async {
            let mut last = self.last.lock().await;
            if let Some(last) = *last {
                sleep_until(last + SPACING).await;
            }
            *last = Some(Instant::now());
        })
        .await
        .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATIENT: Duration = Duration::from_secs(60);

    #[tokio::test(start_paused = true)]
    async fn concurrent_callers_start_a_second_apart_and_the_first_at_once() {
        let turns = Arc::new(Turns::default());
        let began = Instant::now();
        let callers: Vec<_> = (0..4)
            .map(|_| {
                let turns = turns.clone();
                tokio::spawn(async move {
                    turns.take(PATIENT).await.unwrap();
                    began.elapsed()
                })
            })
            .collect();
        let mut started = Vec::new();
        for caller in callers {
            started.push(caller.await.unwrap());
        }
        started.sort();
        assert!(started[0] < Duration::from_millis(10), "{started:?}");
        for pair in started.windows(2) {
            let gap = pair[1] - pair[0];
            assert!(gap >= SPACING && gap < SPACING * 2, "{started:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_caller_takes_no_turn_and_frees_the_queue() {
        let turns = Arc::new(Turns::default());
        turns.take(PATIENT).await.unwrap();
        let began = Instant::now();
        let waiting: Vec<_> = (0..3)
            .map(|_| {
                let turns = turns.clone();
                tokio::spawn(async move { turns.take(PATIENT).await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(500)).await;
        waiting.iter().for_each(|caller| caller.abort());
        turns.take(PATIENT).await.unwrap();
        let waited = began.elapsed();
        assert!(waited >= SPACING && waited < SPACING * 2, "{waited:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_past_its_patience_gives_up_and_takes_no_turn() {
        let turns = Turns::default();
        turns
            .take(Duration::ZERO)
            .await
            .expect("a free turn needs no patience");
        let began = Instant::now();
        assert!(turns.take(SPACING / 2).await.is_none());
        turns.take(PATIENT).await.unwrap();
        assert!(began.elapsed() < SPACING * 2);
    }

    #[test]
    fn one_host_has_one_set_of_turns() {
        let turns = Turns::at("one.example");
        assert!(Arc::ptr_eq(&turns, &Turns::at("one.example.")));
        assert!(!Arc::ptr_eq(&turns, &Turns::at("two.example")));
    }
}
