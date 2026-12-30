use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, OnceLock},
};

use tokio::{
    runtime::Handle,
    sync::{broadcast, mpsc, watch},
    task::JoinHandle,
    time::{Duration, Instant, sleep, sleep_until},
};
use wslib_backoff::Backoff;
use wslib_serial::SerialEvent;

use super::{
    MonitorOptions, Opener, PortKey, Refusal, Update,
    bounds::Ring,
    echo::EchoMatcher,
    link::Link,
    lock,
    notice::{LineChange, LineError, OnLineChange},
};
use crate::{COLOURS, MonitorState, Participant, Span};
use wslib_error::Chain;

const RESET_PULSE: Duration = Duration::from_millis(10);

pub(super) enum Command {
    Write { bytes: Vec<u8>, by: Option<String> },
    Reset,
}

pub(super) struct Port {
    pub(super) key: PortKey,
    pub(super) baud: u32,
    /// Held across a read's push and its broadcast, so a new subscriber's
    /// replay and its live updates neither overlap nor leave a gap.
    pub(super) ring: Mutex<Ring>,
    pub(super) events: broadcast::Sender<Update>,
    pub(super) status: Mutex<(MonitorState, Option<String>)>,
    roster: Mutex<Roster>,
    /// Set while the line is open, so input never waits for a reopen.
    commands: Mutex<Option<mpsc::UnboundedSender<Command>>>,
    paused: watch::Sender<bool>,
    runtime: Handle,
    latest: Mutex<Latest>,
    readers: watch::Sender<usize>,
    subscribers: watch::Sender<usize>,
    close_when_idle: bool,
    on_line_change: Option<OnLineChange>,
    /// The path of the line while it is open.
    pub(super) open: Mutex<Option<String>>,
    /// A path already resolved for the next open.
    pub(super) next_path: Mutex<Option<String>>,
    pub(super) revoked: Arc<OnceLock<String>>,
}

#[derive(Default)]
struct Latest {
    task: Option<JoinHandle<()>>,
    leaving: bool,
}

enum Ended {
    Paused,
    Idle,
    Lost(LineError),
}

/// Who is attached through each subscription, and the colour each name was
/// given on first sight, kept for the port's life.
#[derive(Default)]
struct Roster {
    by_subscription: BTreeMap<u64, (String, Vec<String>)>,
    colours: HashMap<String, u8>,
}

impl Roster {
    fn colour(&mut self, name: &str) -> u8 {
        let next = (self.colours.len() % usize::from(COLOURS)) as u8;
        *self.colours.entry(name.to_owned()).or_insert(next)
    }

    fn everyone(&mut self) -> Vec<Participant> {
        let mut all: Vec<(String, String)> = self
            .by_subscription
            .values()
            .flat_map(|(via, names)| names.iter().map(|name| (name.clone(), via.clone())))
            .collect();
        all.sort();
        all.dedup();
        all.into_iter()
            .map(|(name, via)| Participant {
                colour: self.colour(&name),
                name,
                via,
            })
            .collect()
    }
}

impl Port {
    pub(super) fn new(
        key: PortKey,
        baud: u32,
        options: &MonitorOptions,
        paused: bool,
        close_when_idle: bool,
        on_line_change: Option<OnLineChange>,
        runtime: Handle,
    ) -> Self {
        let state = match paused {
            true => MonitorState::Paused,
            false => MonitorState::Resolving,
        };
        Self {
            key,
            baud,
            ring: Mutex::new(Ring::new(options.ring_bytes)),
            events: broadcast::channel(options.broadcast.max(1)).0,
            status: Mutex::new((state, None)),
            roster: Mutex::default(),
            commands: Mutex::default(),
            paused: watch::Sender::new(paused),
            runtime,
            latest: Mutex::default(),
            readers: watch::Sender::new(0),
            subscribers: watch::Sender::new(0),
            close_when_idle,
            on_line_change,
            open: Mutex::default(),
            next_path: Mutex::default(),
            revoked: Arc::default(),
        }
    }

    pub(super) fn start(self: &Arc<Self>, opener: Opener, backoff: Backoff) {
        let mut latest = lock(&self.latest);
        self.paused.send_replace(false);
        let serving = latest.task.as_ref().is_some_and(|task| !task.is_finished());
        if serving && !latest.leaving {
            return;
        }
        let reader = Reader::new(self.clone());
        let earlier = latest.task.take();
        latest.leaving = false;
        latest.task = Some(self.runtime.spawn(async move {
            if let Some(earlier) = earlier {
                let _ = earlier.await;
            }
            reader.0.clone().run(opener, backoff).await;
            drop(reader);
        }));
    }

    fn leaving(&self) -> bool {
        let mut latest = lock(&self.latest);
        latest.leaving = *self.paused.borrow();
        latest.leaving
    }

    async fn until_paused(&self, paused: &mut watch::Receiver<bool>) {
        loop {
            until(paused, |paused| *paused).await;
            if self.leaving() {
                return;
            }
        }
    }

    pub(super) fn signal_stop(&self) {
        self.paused.send_replace(true);
    }

    pub(super) async fn stop(&self) {
        self.signal_stop();
        let _ = self
            .readers
            .subscribe()
            .wait_for(|readers| *readers == 0)
            .await;
    }

    pub(super) fn subscriptions(&self) -> usize {
        *self.subscribers.borrow()
    }

    #[cfg(test)]
    pub(super) fn readers(&self) -> usize {
        *self.readers.borrow()
    }

    pub(super) fn is_paused(&self) -> bool {
        *self.paused.borrow()
    }

    pub(super) fn command(&self, command: Command) -> Result<(), Refusal> {
        if self.is_paused() {
            return Err(Refusal::Paused(self.key.clone()));
        }
        let commands = lock(&self.commands);
        commands
            .as_ref()
            .filter(|_| self.events.receiver_count() > 0)
            .and_then(|commands| commands.send(command).ok())
            .ok_or_else(|| Refusal::NotOpen(self.key.clone()))
    }

    pub(super) fn set_status(&self, state: MonitorState, message: Option<String>) {
        *lock(&self.status) = (state, message.clone());
        let _ = self.events.send(Update::State { state, message });
    }

    pub(super) fn attend(&self, joining: bool) {
        self.subscribers.send_modify(|count| match joining {
            true => *count += 1,
            false => *count -= 1,
        });
    }

    pub(super) fn participants(&self) -> Vec<Participant> {
        lock(&self.roster).everyone()
    }

    /// No names takes the subscription out of the roster. True when the
    /// roster changed, and every subscriber was told.
    pub(super) fn set_participants(
        &self,
        subscription: u64,
        via: &str,
        names: Vec<String>,
    ) -> bool {
        let mut roster = lock(&self.roster);
        let before = roster.everyone();
        match names.is_empty() {
            true => roster.by_subscription.remove(&subscription),
            false => roster
                .by_subscription
                .insert(subscription, (via.to_owned(), names)),
        };
        let after = roster.everyone();
        let changed = after != before;
        if changed {
            let _ = self.events.send(Update::Participants(after));
        }
        changed
    }

    async fn run(self: Arc<Self>, opener: Opener, mut backoff: Backoff) {
        let mut paused = self.paused.subscribe();
        let mut subscribers = self.subscribers.subscribe();
        let mut echoes = EchoMatcher::default();
        let mut told = None;
        while !self.leaving() {
            if self.close_when_idle {
                tokio::select! {
                    biased;
                    () = self.until_paused(&mut paused) => break,
                    () = until(&mut subscribers, |count| *count > 0) => {}
                }
            }
            self.set_status(MonitorState::Resolving, None);
            let resolved = lock(&self.next_path).take();
            let reason = match resolved.map_or_else(|| opener.resolve(&self.key), Ok) {
                Err(unresolved) => unresolved,
                Ok(path) => {
                    self.set_status(MonitorState::Opening, Some(path.clone()));
                    match opener.open(&path, self.baud) {
                        Err(source) => LineError::Open { path, source },
                        Ok(link) => {
                            told = None;
                            backoff.reset();
                            *lock(&self.open) = Some(path.clone());
                            let ended = self
                                .serve(link, &path, &mut echoes, &mut paused, &mut subscribers)
                                .await;
                            *lock(&self.open) = None;
                            match ended {
                                Ended::Paused => break,
                                Ended::Idle => {
                                    self.set_status(MonitorState::Resolving, None);
                                    continue;
                                }
                                Ended::Lost(lost) => lost,
                            }
                        }
                    }
                }
            };
            let state = match reason {
                LineError::Missing(_) => MonitorState::TtyMissing,
                _ => MonitorState::Backoff,
            };
            let wait = backoff.next();
            self.set_status(state, Some(Chain::new(&reason).to_string()));
            if told.replace(state) != Some(state) {
                let key = self.key.clone();
                self.tell(LineChange::Lost { key, state, reason });
            }
            tokio::select! {
                biased;
                () = self.until_paused(&mut paused) => break,
                () = sleep(wait) => {}
            }
        }
    }

    fn tell(&self, change: LineChange) {
        if let Some(on_line_change) = &self.on_line_change {
            on_line_change(change);
        }
    }

    /// Reads and writes the line until it is lost, paused, or left idle.
    async fn serve(
        &self,
        mut link: Link,
        path: &str,
        echoes: &mut EchoMatcher,
        paused: &mut watch::Receiver<bool>,
        subscribers: &mut watch::Receiver<usize>,
    ) -> Ended {
        let (commands, mut queued) = mpsc::unbounded_channel();
        let ended = loop {
            let expiry = echoes.next_expiry();
            tokio::select! {
                biased;
                () = self.until_paused(paused) => break Ended::Paused,
                () = until(subscribers, |count| *count == 0), if self.close_when_idle => break Ended::Idle,
                () = sleep_until(expiry.unwrap_or_else(Instant::now)), if expiry.is_some() => {
                    for unechoed in echoes.expire(Instant::now()) {
                        let _ = self.events.send(unechoed);
                    }
                }
                Some(command) = queued.recv() => {
                    if let Err(failed) = self.run_command(command, &link, path, echoes).await {
                        break Ended::Lost(failed);
                    }
                }
                event = link.next_event() => match event {
                    Some(SerialEvent::Connected) => {
                        *lock(&self.commands) = Some(commands.clone());
                        self.set_status(MonitorState::Reading, Some(path.to_owned()));
                        self.tell(LineChange::Opened {
                            key: self.key.clone(),
                            path: path.to_owned(),
                        });
                    }
                    Some(SerialEvent::Read { bytes, .. }) => {
                        let spans = echoes.echoed(&bytes);
                        self.output(bytes, spans);
                    }
                    Some(SerialEvent::Disconnected { error, .. }) => {
                        break Ended::Lost(LineError::Read {
                            path: path.to_owned(),
                            source: error,
                        });
                    }
                    None => break Ended::Lost(LineError::Closed { path: path.to_owned() }),
                },
            }
        };
        *lock(&self.commands) = None;
        link.stop().await;
        ended
    }

    /// Why the line is lost, if the command failed.
    async fn run_command(
        &self,
        command: Command,
        link: &Link,
        path: &str,
        echoes: &mut EchoMatcher,
    ) -> Result<(), LineError> {
        let path = path.to_owned();
        match command {
            Command::Write { bytes, by } => {
                if let Some(by) = by {
                    let colour = lock(&self.roster).colour(&by);
                    echoes.sent(&by, colour, &bytes, Instant::now());
                }
                link.write(bytes)
                    .await
                    .map_err(|source| LineError::Write { path, source })
            }
            Command::Reset => {
                let pulsed = async {
                    link.set_dtr(false).await?;
                    sleep(RESET_PULSE).await;
                    link.set_dtr(true).await
                };
                pulsed
                    .await
                    .map_err(|source| LineError::Reset { path, source })
            }
        }
    }

    fn output(&self, bytes: Vec<u8>, spans: Vec<Span>) {
        let bytes: Arc<[u8]> = bytes.into();
        let mut ring = lock(&self.ring);
        ring.push(Instant::now(), bytes.clone());
        let _ = self.events.send(Update::Output { bytes, spans });
    }
}

struct Reader(Arc<Port>);

impl Reader {
    fn new(port: Arc<Port>) -> Self {
        port.readers.send_modify(|readers| *readers += 1);
        Self(port)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.0.readers.send_modify(|readers| *readers -= 1);
    }
}

async fn until<T>(watched: &mut watch::Receiver<T>, wanted: impl FnMut(&T) -> bool) {
    let _ = watched.wait_for(wanted).await;
}
