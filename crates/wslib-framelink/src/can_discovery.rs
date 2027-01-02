//! FrameLink discovery over CAN: one-shot probing ([`discover_can`],
//! [`discover_can_on`]) and a continuous stream ([`CanDiscovery`]) that
//! listens passively for unsolicited boot announcements, probes on demand, and
//! follows up each reply matching [`PROTOCOL_VERSION`] with `CAPABILITIES_REQ`
//! over ISO-TP on the same bus.
//!
//! Because the `CAPABILITIES_REQ` follow-up uses ISO-TP slots `0x40`/`0x41`,
//! avoid running CAN discovery concurrently with another FrameLink session to
//! the same device on the same bus.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::{Id as TaskId, JoinError, JoinHandle, JoinSet};
use tokio::time::{Instant, sleep_until, timeout, timeout_at};
use wslib_can::{CanError, CanEvent, CanFrame, CanRead, CanTask, CanWriter, Direction};
use wslib_can_adapter::CanBus;
use wslib_framelink_protocol::PROTOCOL_VERSION;
use wslib_framelink_protocol::can_id::{
    DISCOVER_FLAG_BOOT, DeviceId as CanDeviceId, DiscoverReply, discover_probe_id,
    matches_discover_reply,
};
use wslib_framelink_protocol::capabilities::Capabilities;
use wslib_isotp::{IsoTpLink, Messages};

use crate::client::{ADAPTER_CHANNEL, can_link_config, can_options};
use crate::{Error, FrameLinkSession, Peer, SessionConfig};

const EVENT_CHANNEL_CAP: usize = 64;
const MAX_CONCURRENT_QUERIES: usize = 16;
const MAX_PENDING_DEVICES: usize = 256;
const MAX_WINDOW_END_DRAIN: usize = 64;

/// Outcome of the unicast ISO-TP `CAPABILITIES_REQ` follow-up for a discovered
/// CAN device.
#[derive(Debug)]
#[non_exhaustive]
pub enum CanCapabilities {
    /// The device speaks [`PROTOCOL_VERSION`] and answered `CAPABILITIES_REQ`.
    Read(Capabilities),
    /// The device reported another protocol version, so no ISO-TP session was
    /// opened.
    UnsupportedVersion(u8),
    /// The `CAPABILITIES_REQ` follow-up failed.
    Failed(Error),
}

/// A FrameLink device discovered on a CAN bus, with its capabilities outcome.
#[derive(Debug)]
#[non_exhaustive]
pub struct CanDiscoveredDevice {
    pub device: CanDeviceId,
    pub peer: Peer,
    pub protocol_version: u8,
    pub flags: u8,
    pub capabilities: CanCapabilities,
}

impl CanDiscoveredDevice {
    /// True when the discovery reply was an unsolicited boot or resume
    /// announcement.
    pub fn is_boot(&self) -> bool {
        self.flags & DISCOVER_FLAG_BOOT != 0
    }
}

/// Events yielded by [`CanDiscovery`].
#[derive(Debug)]
#[non_exhaustive]
pub enum CanDiscoveryEvent {
    /// A device answered a probe or emitted an unsolicited boot announcement.
    Discovered(CanDiscoveredDevice),
    /// The CAN adapter disconnected; `retry_in` is `None` when the bus has
    /// ended and this is the final event.
    Disconnected {
        error: CanError,
        retry_in: Option<Duration>,
    },
    /// A reopening CAN adapter reconnected after a transient disconnect.
    Reconnected,
}

/// Continuous FrameLink discovery on one CAN bus: listens passively for
/// unsolicited boot announcements and probe replies, probes on demand with
/// [`probe`](Self::probe), and queries `CAPABILITIES_REQ` over ISO-TP on the
/// same bus.
pub struct CanDiscovery {
    bus: CanBus,
    writer: CanWriter,
    command_timeout: Duration,
    events_rx: Mutex<mpsc::Receiver<CanDiscoveryEvent>>,
    events_dropped: Arc<AtomicU64>,
    stop_tx: watch::Sender<bool>,
    pump: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for CanDiscovery {
    fn drop(&mut self) {
        self.stop_tx.send_replace(true);
        if let Some(handle) = self.pump.get_mut().take() {
            handle.abort();
        }
    }
}

impl CanDiscovery {
    /// Opens the CAN adapter on `bus` and starts passive discovery without
    /// sending a probe; call [`probe`](Self::probe) to probe actively.
    pub async fn start(bus: &CanBus, config: SessionConfig) -> Result<Self, Error> {
        let opening = wslib_can_adapter::open(bus, config.can_bus, can_options());
        let task = timeout(config.connect_timeout, opening)
            .await
            .map_err(|_| Error::Timeout(config.connect_timeout))??;
        Ok(Self::start_on(task, bus.clone(), config.command_timeout))
    }

    /// Starts continuous discovery on an already-open CAN task, stopping the
    /// task when discovery stops or drops. Panics outside a tokio runtime.
    pub fn start_on(task: CanTask, bus: CanBus, command_timeout: Duration) -> Self {
        let writer = task.writer();
        let (events_tx, events_rx) = mpsc::channel(EVENT_CHANNEL_CAP);
        let events_dropped = Arc::new(AtomicU64::new(0));
        let (stop_tx, stop_rx) = watch::channel(false);

        let pump = tokio::spawn(run_continuous(
            task,
            bus.clone(),
            command_timeout,
            events_tx,
            Arc::clone(&events_dropped),
            stop_tx.clone(),
            stop_rx,
        ));

        Self {
            bus,
            writer,
            command_timeout,
            events_rx: Mutex::new(events_rx),
            events_dropped,
            stop_tx,
            pump: Mutex::new(Some(pump)),
        }
    }

    pub fn bus(&self) -> &CanBus {
        &self.bus
    }

    /// Sends a single broadcast discovery probe (`0x1FFF_FF42`, DLC 0) on the
    /// bus.
    pub async fn probe(&self) -> Result<(), Error> {
        if *self.stop_tx.borrow() {
            return Err(Error::ConnectionClosed);
        }
        send_probe(&self.writer, self.command_timeout).await
    }

    /// The next discovery event, or `None` once the bus ends or
    /// [`stop`](Self::stop) is called and queued events are drained.
    pub async fn recv(&self) -> Option<CanDiscoveryEvent> {
        let mut rx = self.events_rx.lock().await;
        rx.recv().await
    }

    /// Events dropped because the event channel or pending-query queue was
    /// full.
    pub fn events_dropped(&self) -> u64 {
        self.events_dropped.load(Ordering::Relaxed)
    }

    /// Stops discovery and awaits shutdown of the underlying CAN task so the
    /// adapter is released before returning.
    pub async fn stop(&self) {
        self.stop_tx.send_replace(true);
        let mut guard = self.pump.lock().await;
        if let Some(handle) = guard.as_mut() {
            let _ = handle.await;
            *guard = None;
        }
    }
}

/// Opens `bus`, sends one broadcast discovery probe, collects replies for
/// `window`, queries `CAPABILITIES_REQ` over ISO-TP on the same bus for each
/// device speaking [`PROTOCOL_VERSION`], and closes the adapter before
/// returning.
pub async fn discover_can(
    bus: &CanBus,
    config: SessionConfig,
    window: Duration,
) -> Result<Vec<CanDiscoveredDevice>, Error> {
    let opening = wslib_can_adapter::open(bus, config.can_bus, can_options());
    let task = timeout(config.connect_timeout, opening)
        .await
        .map_err(|_| Error::Timeout(config.connect_timeout))??;
    discover_can_on(task, bus.clone(), config.command_timeout, window).await
}

/// [`discover_can`] on an already-open CAN task, stopping the task before
/// returning.
pub async fn discover_can_on(
    mut task: CanTask,
    bus: CanBus,
    command_timeout: Duration,
    window: Duration,
) -> Result<Vec<CanDiscoveredDevice>, Error> {
    let writer = task.writer();
    if let Err(err) = send_probe(&writer, command_timeout).await {
        task.stop().await;
        return Err(err);
    }

    let mut pool = QueryPool::new(bus, writer, command_timeout, None);
    let mut seen = HashSet::new();
    let mut results = Vec::new();
    let deadline = Instant::now() + window;

    let outcome: Result<(), Error> = async {
        loop {
            tokio::select! {
                biased;

                () = sleep_until(deadline) => break,

                joined = pool.join_next(), if pool.has_in_flight() => {
                    if let Some((id, res)) = joined {
                        let (done, _) = pool.on_finished(id, res);
                        if let Some(dev) = done {
                            results.push(dev);
                        }
                    }
                }

                event = task.next_event() => match event {
                    Some(CanEvent::Read(reads)) => {
                        for read in &reads {
                            pool.feed(read);
                            if let Some((device, reply)) = parse_discover_read(read)
                                && seen.insert(device)
                                && let SubmitOutcome::Emitted(immediate) = pool.submit(device, reply)
                            {
                                results.push(immediate);
                            }
                        }
                    }
                    Some(CanEvent::Disconnected { error, .. }) => {
                        return Err(Error::CanDisconnected(error));
                    }
                    Some(_) => {}
                    None => return Err(Error::ConnectionClosed),
                },
            }
        }

        // Drain replies already buffered in `task` when the window expired,
        // bounded so sustained bus traffic cannot extend the window.
        for _ in 0..MAX_WINDOW_END_DRAIN {
            tokio::select! {
                biased;

                event = task.next_event() => match event {
                    Some(CanEvent::Read(reads)) => {
                        for read in &reads {
                            pool.feed(read);
                            if let Some((device, reply)) = parse_discover_read(read)
                                && seen.insert(device)
                                && let SubmitOutcome::Emitted(immediate) = pool.submit(device, reply)
                            {
                                results.push(immediate);
                            }
                        }
                    }
                    Some(CanEvent::Disconnected { error, .. }) => {
                        return Err(Error::CanDisconnected(error));
                    }
                    Some(_) => {}
                    None => return Err(Error::ConnectionClosed),
                },

                () = std::future::ready(()) => break,
            }
        }

        while pool.has_pending() {
            tokio::select! {
                biased;

                joined = pool.join_next(), if pool.has_in_flight() => {
                    if let Some((id, res)) = joined {
                        let (done, _) = pool.on_finished(id, res);
                        if let Some(dev) = done {
                            results.push(dev);
                        }
                    }
                }

                event = task.next_event() => match event {
                    Some(CanEvent::Read(reads)) => {
                        for read in &reads {
                            pool.feed(read);
                        }
                    }
                    Some(CanEvent::Disconnected { error, .. }) => {
                        return Err(Error::CanDisconnected(error));
                    }
                    Some(_) => {}
                    None => return Err(Error::ConnectionClosed),
                },
            }
        }

        Ok(())
    }
    .await;

    pool.shutdown().await;
    task.stop().await;

    outcome?;
    results.sort_by_key(|d| d.device);
    Ok(results)
}

async fn run_continuous(
    mut task: CanTask,
    bus: CanBus,
    command_timeout: Duration,
    events_tx: mpsc::Sender<CanDiscoveryEvent>,
    events_dropped: Arc<AtomicU64>,
    stop_tx: watch::Sender<bool>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut pool = QueryPool::new(
        bus,
        task.writer(),
        command_timeout,
        Some(MAX_PENDING_DEVICES),
    );
    let mut disconnected = false;
    let emit = |event: CanDiscoveryEvent| {
        if events_tx.try_send(event).is_err() {
            events_dropped.fetch_add(1, Ordering::Relaxed);
        }
    };

    let mut fatal_disconnect = None;

    loop {
        tokio::select! {
            biased;

            () = wait_stop(&mut stop_rx) => break,

            joined = pool.join_next(), if pool.has_in_flight() => {
                if let Some((id, res)) = joined {
                    let (done, requery) = pool.on_finished(id, res);
                    if let Some(dev) = done {
                        emit(CanDiscoveryEvent::Discovered(dev));
                    }
                    match requery {
                        SubmitOutcome::Emitted(dev) => emit(CanDiscoveryEvent::Discovered(dev)),
                        SubmitOutcome::Dropped => {
                            events_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        SubmitOutcome::StartedOrQueued => {}
                    }
                }
            }

            event = task.next_event() => match event {
                Some(CanEvent::Read(reads)) => {
                    for read in &reads {
                        pool.feed(read);
                        if let Some((device, reply)) = parse_discover_read(read) {
                            match pool.submit(device, reply) {
                                SubmitOutcome::Emitted(dev) => {
                                    emit(CanDiscoveryEvent::Discovered(dev));
                                }
                                SubmitOutcome::Dropped => {
                                    events_dropped.fetch_add(1, Ordering::Relaxed);
                                }
                                SubmitOutcome::StartedOrQueued => {}
                            }
                        }
                    }
                }
                Some(CanEvent::Connected(_)) => {
                    if disconnected {
                        disconnected = false;
                        emit(CanDiscoveryEvent::Reconnected);
                    }
                }
                Some(CanEvent::Disconnected { error, retry_in, .. }) => {
                    pool.shutdown().await;
                    let terminal = retry_in.is_none();
                    let evt = CanDiscoveryEvent::Disconnected { error, retry_in };
                    if terminal {
                        fatal_disconnect = Some(evt);
                        break;
                    }
                    disconnected = true;
                    emit(evt);
                }
                Some(_) => {}
                None => break,
            },
        }
    }

    pool.shutdown().await;
    task.stop().await;

    if let Some(evt) = fatal_disconnect {
        tokio::select! {
            biased;
            () = wait_stop(&mut stop_rx) => {}
            _ = events_tx.send(evt) => {}
        }
    }
    stop_tx.send_replace(true);
}

async fn wait_stop(stop_rx: &mut watch::Receiver<bool>) {
    let _ = stop_rx.wait_for(|&stopped| stopped).await;
}

enum SubmitOutcome {
    StartedOrQueued,
    Emitted(CanDiscoveredDevice),
    Dropped,
}

struct QueryPool {
    bus: CanBus,
    writer: CanWriter,
    command_timeout: Duration,
    max_queued: Option<usize>,
    active_links: HashMap<u32, IsoTpLink>,
    in_flight: HashMap<CanDeviceId, u8>,
    queued: VecDeque<(CanDeviceId, DiscoverReply)>,
    pending_requery: HashMap<CanDeviceId, DiscoverReply>,
    task_meta: HashMap<TaskId, (CanDeviceId, DiscoverReply, u32)>,
    queries: JoinSet<CanDiscoveredDevice>,
}

impl QueryPool {
    fn new(
        bus: CanBus,
        writer: CanWriter,
        command_timeout: Duration,
        max_queued: Option<usize>,
    ) -> Self {
        Self {
            bus,
            writer,
            command_timeout,
            max_queued,
            active_links: HashMap::new(),
            in_flight: HashMap::new(),
            queued: VecDeque::new(),
            pending_requery: HashMap::new(),
            task_meta: HashMap::new(),
            queries: JoinSet::new(),
        }
    }

    fn has_in_flight(&self) -> bool {
        !self.queries.is_empty()
    }

    fn has_pending(&self) -> bool {
        !self.queries.is_empty() || !self.queued.is_empty()
    }

    fn feed(&self, read: &CanRead) {
        if read.direction != Direction::Rx
            || read.frame.bus != ADAPTER_CHANNEL
            || !read.frame.extended
            || read.frame.fd
            || read.frame.rtr
        {
            return;
        }
        if let Some(link) = self.active_links.get(&read.frame.arb_id) {
            link.feed(read);
        }
    }

    fn submit(&mut self, device: CanDeviceId, reply: DiscoverReply) -> SubmitOutcome {
        if let Some(&current_version) = self.in_flight.get(&device) {
            if reply.is_boot() || reply.protocol_version != current_version {
                self.pending_requery.insert(device, reply);
            }
            return SubmitOutcome::StartedOrQueued;
        }

        if reply.protocol_version != PROTOCOL_VERSION {
            return SubmitOutcome::Emitted(CanDiscoveredDevice {
                device,
                peer: Peer::Can {
                    bus: self.bus.clone(),
                    device,
                },
                protocol_version: reply.protocol_version,
                flags: reply.flags,
                capabilities: CanCapabilities::UnsupportedVersion(reply.protocol_version),
            });
        }

        if self.queries.len() < MAX_CONCURRENT_QUERIES {
            self.spawn_query(device, reply);
            SubmitOutcome::StartedOrQueued
        } else if self
            .max_queued
            .is_none_or(|limit| self.queued.len() < limit)
        {
            self.in_flight.insert(device, reply.protocol_version);
            self.queued.push_back((device, reply));
            SubmitOutcome::StartedOrQueued
        } else {
            SubmitOutcome::Dropped
        }
    }

    fn spawn_query(&mut self, device: CanDeviceId, reply: DiscoverReply) {
        let link_cfg = can_link_config(device);
        let rx_id = link_cfg.rx_id;
        let (link, messages) = IsoTpLink::new(self.writer.clone(), link_cfg);
        self.active_links.insert(rx_id, link.clone());
        self.in_flight.insert(device, reply.protocol_version);
        let handle = self.queries.spawn(query_capabilities(
            link,
            messages,
            self.bus.clone(),
            device,
            reply,
            self.command_timeout,
        ));
        self.task_meta.insert(handle.id(), (device, reply, rx_id));
    }

    async fn join_next(&mut self) -> Option<(TaskId, Result<CanDiscoveredDevice, JoinError>)> {
        match self.queries.join_next_with_id().await {
            Some(Ok((id, dev))) => Some((id, Ok(dev))),
            Some(Err(err)) => Some((err.id(), Err(err))),
            None => None,
        }
    }

    fn on_finished(
        &mut self,
        id: TaskId,
        outcome: Result<CanDiscoveredDevice, JoinError>,
    ) -> (Option<CanDiscoveredDevice>, SubmitOutcome) {
        let mut requery = SubmitOutcome::StartedOrQueued;
        let meta = self.task_meta.remove(&id);
        let finished = match (outcome, meta) {
            (Ok(dev), Some((device, _, rx_id))) => {
                self.finish_slot(device, rx_id, &mut requery);
                Some(dev)
            }
            (Err(err), Some((device, reply, rx_id))) => {
                self.finish_slot(device, rx_id, &mut requery);
                let cause = if err.is_panic() {
                    Error::Panicked
                } else {
                    Error::Cancelled
                };
                Some(CanDiscoveredDevice {
                    device,
                    peer: Peer::Can {
                        bus: self.bus.clone(),
                        device,
                    },
                    protocol_version: reply.protocol_version,
                    flags: reply.flags,
                    capabilities: CanCapabilities::Failed(cause),
                })
            }
            (Ok(dev), None) => Some(dev),
            (Err(_), None) => None,
        };
        while self.queries.len() < MAX_CONCURRENT_QUERIES {
            let Some((device, reply)) = self.queued.pop_front() else {
                break;
            };
            self.spawn_query(device, reply);
        }
        (finished, requery)
    }

    fn finish_slot(&mut self, device: CanDeviceId, rx_id: u32, requery: &mut SubmitOutcome) {
        if let Some(link) = self.active_links.remove(&rx_id) {
            link.close();
        }
        self.in_flight.remove(&device);
        if let Some(next_reply) = self.pending_requery.remove(&device) {
            *requery = self.submit(device, next_reply);
        }
    }

    fn close_all(&self) {
        for link in self.active_links.values() {
            link.close();
        }
    }

    async fn shutdown(&mut self) {
        self.close_all();
        self.active_links.clear();
        self.in_flight.clear();
        self.queued.clear();
        self.pending_requery.clear();
        self.task_meta.clear();
        self.queries.shutdown().await;
    }
}

async fn query_capabilities(
    link: IsoTpLink,
    messages: Messages,
    bus: CanBus,
    device: CanDeviceId,
    reply: DiscoverReply,
    command_timeout: Duration,
) -> CanDiscoveredDevice {
    let config = SessionConfig {
        command_timeout,
        ..SessionConfig::default()
    };
    let session =
        FrameLinkSession::connect_isotp(link.clone(), messages, bus.clone(), device, config);
    let capabilities = match session.capabilities().await {
        Ok(caps) => CanCapabilities::Read(caps),
        Err(err) => CanCapabilities::Failed(err),
    };
    drop(session);
    link.close();
    CanDiscoveredDevice {
        device,
        peer: Peer::Can { bus, device },
        protocol_version: reply.protocol_version,
        flags: reply.flags,
        capabilities,
    }
}

fn parse_discover_read(read: &CanRead) -> Option<(CanDeviceId, DiscoverReply)> {
    if read.direction != Direction::Rx
        || read.frame.bus != ADAPTER_CHANNEL
        || !read.frame.extended
        || read.frame.fd
        || read.frame.rtr
    {
        return None;
    }
    if !matches_discover_reply(read.frame.arb_id) {
        return None;
    }
    let device = CanDeviceId::from_can_id(read.frame.arb_id).ok()?;
    let reply = DiscoverReply::decode(&read.frame.data)?;
    Some((device, reply))
}

async fn send_probe(writer: &CanWriter, command_timeout: Duration) -> Result<(), Error> {
    let frame = CanFrame::data(
        ADAPTER_CHANNEL,
        discover_probe_id(),
        true,
        false,
        false,
        Vec::new(),
    );
    let deadline = Instant::now() + command_timeout;
    let answer = timeout_at(deadline, writer.send_when_ready(frame))
        .await
        .map_err(|_| Error::Timeout(command_timeout))??;
    timeout_at(deadline, answer)
        .await
        .map_err(|_| Error::Timeout(command_timeout))???;
    Ok(())
}
