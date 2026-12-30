//! FrameLink devices found over mDNS and, with `ble`, over BLE, as one stream
//! of [`DiscoveryEvent`]s.
//!
//! ```no_run
//! # async fn run() -> Result<(), wslib_framelink::Error> {
//! use futures_util::StreamExt;
//! use wslib_framelink::{Discovery, DiscoveryEvent};
//!
//! let discovery = Discovery::start().await?;
//! let mut events = discovery.events();
//! while let Some(event) = events.next().await {
//!     if let DiscoveryEvent::Seen { device } = event {
//!         println!("{} at {:?}", device.name(), device.address());
//!     }
//! }
//! # Ok(()) }
//! ```

#[cfg(feature = "ble")]
pub(crate) mod ble;
mod events;
mod legacy;
mod mdns;
mod presence;
#[cfg(feature = "smp")]
mod smp;

pub use events::{DiscoveryEvent, ErrorSource};
pub use legacy::{FrameLinkDevice, discover};
#[cfg(feature = "smp")]
pub use smp::{
    CancelOutcome, OpenedSmp, OtaCancel, OtaEvent, OtaOptions, OtaStream, ota_udp_addr,
    ota_udp_addr_cancellable,
};

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(feature = "ble")]
use btleplug::{api::Central, platform::Peripheral};
use futures_util::Stream;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
#[cfg(feature = "ble")]
use tokio::task::JoinSet;
use wslib_mdns::{InProcess, Options};

use crate::{Device, DeviceId, Error, Transport};
use presence::PresenceTracker;

/// Enough for a few hundred unread events; a subscriber further behind
/// misses the oldest.
const EVENT_CHANNEL_CAPACITY: usize = 256;

const RESOLVE_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// An init that fails is tried this many times, its waits doubling from a
/// quarter second to `INIT_MAX_BACKOFF`: about 16 seconds in all.
const INIT_MAX_ATTEMPTS: u32 = 6;
const INIT_MAX_BACKOFF: Duration = Duration::from_secs(8);

/// A running discovery; clones share it, and it stops when the last drops.
#[derive(Clone)]
pub struct Discovery {
    inner: Arc<DiscoveryInner>,
}

struct DiscoveryInner {
    tracker: Arc<Mutex<PresenceTracker>>,
    event_tx: broadcast::Sender<DiscoveryEvent>,
    tasks: tokio::sync::Mutex<Vec<JoinHandle<()>>>,
    mdns: Option<mdns::Mdns>,
    #[cfg(feature = "ble")]
    ble_store: Arc<ble::BlePeripheralStore>,
    /// A device's open sessions; repeated opens share them.
    #[cfg(any(feature = "wifi-prov", feature = "smp"))]
    sessions: tokio::sync::Mutex<std::collections::HashMap<DeviceId, ActiveSessions>>,
    #[cfg(feature = "smp")]
    updating: Mutex<std::collections::HashSet<DeviceId>>,
}

/// Each session holds the device's BLE lease; the link closes when the last
/// is dropped.
#[cfg(any(feature = "wifi-prov", feature = "smp"))]
#[derive(Default)]
struct ActiveSessions {
    #[cfg(feature = "wifi-prov")]
    wifi_prov: Option<Arc<crate::ble::wifi_prov::WifiProvSession>>,
    #[cfg(feature = "smp")]
    smp: Option<OpenedSmp>,
    opening: Arc<tokio::sync::Mutex<()>>,
}

#[cfg(any(feature = "wifi-prov", feature = "smp"))]
impl ActiveSessions {
    fn is_empty(&self) -> bool {
        let sessions = [
            #[cfg(feature = "wifi-prov")]
            self.wifi_prov.is_some(),
            #[cfg(feature = "smp")]
            self.smp.is_some(),
        ];
        !sessions.contains(&true)
    }
}

#[cfg(any(feature = "wifi-prov", feature = "smp"))]
trait Connected {
    fn is_connected(&self) -> impl Future<Output = bool> + Send;
}

#[cfg(feature = "wifi-prov")]
impl Connected for Arc<crate::ble::wifi_prov::WifiProvSession> {
    fn is_connected(&self) -> impl Future<Output = bool> + Send {
        crate::ble::wifi_prov::WifiProvSession::is_connected(self)
    }
}

#[cfg(feature = "smp")]
impl Connected for OpenedSmp {
    fn is_connected(&self) -> impl Future<Output = bool> + Send {
        self.session.is_connected()
    }
}

impl Discovery {
    /// Starts every transport, retrying a failed start with backoff. From
    /// then on it keeps re-verifying devices so a stationary one stays seen,
    /// and respawns a scanner that exits, reporting each as an `Error` event.
    pub async fn start() -> Result<Self, Error> {
        Self::start_on(|| Ok(InProcess::new(Options::default())?)).await
    }

    /// [`start`](Self::start), browsing on `responder` instead of a responder
    /// of its own.
    pub async fn start_with(responder: InProcess) -> Result<Self, Error> {
        Self::start_on(|| Ok(responder.clone())).await
    }

    async fn start_on(responder: impl Fn() -> Result<InProcess, Error>) -> Result<Self, Error> {
        let (event_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let tracker = Arc::new(Mutex::new(PresenceTracker::new(
            event_tx.clone(),
            presence::DEFAULT_STALE_AFTER,
        )));
        let (mdns, tasks) =
            init_with_backoff("mDNS responder", &event_tx, ErrorSource::Mdns, || async {
                mdns::start(responder()?, Arc::clone(&tracker))
            })
            .await?;
        let discovery = Self::with(tracker, event_tx, tasks, Some(mdns));

        #[cfg(feature = "ble")]
        {
            let adapter = init_with_backoff(
                "BLE adapter",
                &discovery.inner.event_tx,
                ErrorSource::Ble,
                crate::ble::default_adapter,
            )
            .await?;
            discovery
                .scan_on(adapter, crate::ble::default_adapter)
                .await;
        }
        Ok(discovery)
    }

    /// Scans on `adapter`, and on one from `reacquire` whenever the scanner
    /// exits.
    #[cfg(feature = "ble")]
    async fn scan_on<C, F>(&self, adapter: C, reacquire: fn() -> F)
    where
        C: Central<Peripheral = Peripheral> + 'static,
        F: Future<Output = Result<C, Error>> + Send + 'static,
    {
        let inner = &self.inner;
        let scanner = crate::runtime::ble_runtime().spawn(supervise_ble_scanner(
            adapter,
            reacquire,
            Arc::clone(&inner.tracker),
            Arc::clone(&inner.ble_store),
            inner.event_tx.clone(),
        ));
        inner.tasks.lock().await.push(scanner);
    }

    /// Stops this discovery and every clone of it, returning once its mDNS
    /// browses are released, so that another can start on the same responder;
    /// a BLE scan ends a moment later. Dropping the last clone stops it too,
    /// without the wait. Sessions already open stay open, and an event stream
    /// ends once every clone is dropped.
    pub async fn stop(&self) {
        let mut tasks = self.inner.tasks.lock().await;
        tasks.iter().for_each(JoinHandle::abort);
        while let Some(task) = tasks.last_mut() {
            let _ = task.await;
            tasks.pop();
        }
    }

    fn with(
        tracker: Arc<Mutex<PresenceTracker>>,
        event_tx: broadcast::Sender<DiscoveryEvent>,
        tasks: Vec<JoinHandle<()>>,
        mdns: Option<mdns::Mdns>,
    ) -> Self {
        Self {
            inner: Arc::new(DiscoveryInner {
                tracker,
                #[cfg(feature = "ble")]
                ble_store: Arc::new(ble::BlePeripheralStore::new(event_tx.downgrade())),
                event_tx,
                tasks: tokio::sync::Mutex::new(tasks),
                mdns,
                #[cfg(any(feature = "wifi-prov", feature = "smp"))]
                sessions: tokio::sync::Mutex::default(),
                #[cfg(feature = "smp")]
                updating: Mutex::default(),
            }),
        }
    }

    /// Events from now on; each call is a subscriber of its own.
    pub fn events(&self) -> impl Stream<Item = DiscoveryEvent> + Send + Unpin + 'static {
        let rx = self.inner.event_tx.subscribe();
        Box::pin(futures_util::stream::unfold(rx, |mut rx| async move {
            loop {
                match rx.recv().await {
                    Ok(event) => return Some((event, rx)),
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        }))
    }

    pub async fn devices(&self) -> Vec<Device> {
        self.tracker().snapshot()
    }

    pub async fn get(&self, id: &DeviceId) -> Option<Device> {
        self.tracker().get(id)
    }

    /// `id` itself if seen, else the device of its [`canonical_name`] on
    /// `transport`.
    ///
    /// [`canonical_name`]: crate::registry::canonical_name
    pub async fn resolve_live_id(
        &self,
        id: &DeviceId,
        transport: Transport,
    ) -> Result<DeviceId, Error> {
        if self.get(id).await.is_some() {
            return Ok(id.clone());
        }
        let name = crate::registry::canonical_name(id.as_str());
        self.devices()
            .await
            .into_iter()
            .find(|d| d.name() == name && d.transports().contains(&transport))
            .map(|d| d.id().clone())
            .ok_or_else(|| Error::UnknownDevice(id.clone()))
    }

    /// [`resolve_live_id`](Self::resolve_live_id), waiting up to `deadline`
    /// for the device to be seen.
    pub async fn resolve_live_id_within(
        &self,
        id: &DeviceId,
        transport: Transport,
        deadline: Duration,
    ) -> Result<DeviceId, Error> {
        let poll = async {
            loop {
                if let Ok(live) = self.resolve_live_id(id, transport).await {
                    return live;
                }
                tokio::time::sleep(RESOLVE_POLL_INTERVAL).await;
            }
        };
        tokio::time::timeout(deadline, poll)
            .await
            .map_err(|_| Error::UnknownDevice(id.clone()))
    }

    /// Drops the device as `Lost` now; an mDNS one is asked to answer at
    /// once, so that if it is still there it is `Seen` again promptly.
    pub fn forget(&self, id: &DeviceId) {
        self.tracker().forget(id);
        if let Some(mdns) = &self.inner.mdns {
            mdns.verify_now(id);
        }
    }

    /// The BLE notifications dropped by every session of this discovery,
    /// Wi-Fi provisioning and SMP alike, because its reader fell behind.
    #[cfg(feature = "ble")]
    pub fn notifications_dropped(&self) -> u64 {
        self.inner
            .ble_store
            .notifications_dropped
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn tracker(&self) -> std::sync::MutexGuard<'_, PresenceTracker> {
        self.inner.tracker.lock().expect("tracker lock")
    }
}

#[cfg(feature = "wifi-prov")]
impl Discovery {
    /// A provisioning session on a device seen over BLE that advertises
    /// `WIFI_PROV`; a session already open and still connected is shared.
    /// A new one first pairs the host with a device that advertises
    /// `PAIRING_REQUIRED`, failing with [`Error::Pairing`] when either
    /// refuses; a device that does not is never asked to pair.
    pub async fn open_wifi_prov(
        &self,
        id: &DeviceId,
    ) -> Result<Arc<crate::ble::wifi_prov::WifiProvSession>, Error> {
        self.open_shared(id, |active| &mut active.wifi_prov, async {
            let lease = self
                .resolve_ble_lease(id, crate::Capability::WifiProv)
                .await?;
            crate::ble::wifi_prov::open_session(lease)
                .await
                .map(Arc::new)
        })
        .await
    }
}

#[cfg(any(feature = "wifi-prov", feature = "smp"))]
impl Discovery {
    /// The device's session in `slot` while it is connected, else the one
    /// `open` makes. Opens of one device wait their turn, but the session map
    /// is not held across one; a device released meanwhile does not keep it,
    /// and one whose open fails is left as it was found.
    async fn open_shared<S: Connected + Clone>(
        &self,
        id: &DeviceId,
        slot: fn(&mut ActiveSessions) -> &mut Option<S>,
        open: impl Future<Output = Result<S, Error>>,
    ) -> Result<S, Error> {
        let opening = {
            let mut sessions = self.inner.sessions.lock().await;
            Arc::clone(&sessions.entry(id.clone()).or_default().opening)
        };
        let _one_open_per_device = opening.lock().await;
        let cached = (self.inner.sessions.lock().await)
            .get_mut(id)
            .and_then(|active| slot(active).clone());
        if let Some(existing) = cached
            && existing.is_connected().await
        {
            return Ok(existing);
        }
        let opened = open.await;
        let mut sessions = self.inner.sessions.lock().await;
        match (sessions.get_mut(id), &opened) {
            (Some(active), Ok(session)) if Arc::ptr_eq(&active.opening, &opening) => {
                *slot(active) = Some(session.clone());
            }
            // Two holders, the map and this open, so no other open waits.
            (Some(active), Err(_))
                if active.is_empty()
                    && Arc::ptr_eq(&active.opening, &opening)
                    && Arc::strong_count(&opening) == 2 =>
            {
                sessions.remove(id);
            }
            _ => {}
        }
        opened
    }

    /// Drops the device's sessions; its BLE link closes once nothing in
    /// flight holds one.
    pub async fn release_device(&self, id: &DeviceId) {
        self.inner.sessions.lock().await.remove(id);
    }
}

#[cfg(any(feature = "wifi-prov", all(feature = "smp", feature = "ble")))]
impl Discovery {
    async fn resolve_ble_lease(
        &self,
        id: &DeviceId,
        capability: crate::Capability,
    ) -> Result<Arc<ble::PeripheralLease>, Error> {
        let device = self
            .get(id)
            .await
            .ok_or_else(|| Error::UnknownDevice(id.clone()))?;
        if !device.transports().contains(&Transport::Ble) {
            return Err(Error::WrongTransport {
                id: id.clone(),
                required: Transport::Ble,
            });
        }
        if !device
            .capabilities()
            .contains(crate::CapabilitySet::from(capability))
        {
            return Err(Error::CapabilityNotAdvertised {
                id: id.clone(),
                capability,
            });
        }
        let pairs = crate::ble::pairing::required(device.capabilities());
        self.inner
            .ble_store
            .acquire_lease(id, pairs)
            .await
            .ok_or_else(|| Error::BleHandleUnavailable(id.clone()))
    }
}

/// Each failure but the last is reported as an `Error` event, for a
/// subscriber already listening; the last is the returned error.
async fn init_with_backoff<T, F, Fut>(
    label: &'static str,
    event_tx: &broadcast::Sender<DiscoveryEvent>,
    source: ErrorSource,
    mut init: F,
) -> Result<T, Error>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, Error>>,
{
    let mut delay = Duration::from_millis(250);
    let mut attempt = 1;
    loop {
        match init().await {
            Ok(v) => return Ok(v),
            Err(e) => {
                if attempt == INIT_MAX_ATTEMPTS {
                    return Err(e);
                }
                let _ = event_tx.send(DiscoveryEvent::error(
                    source,
                    format!("{label} init attempt {attempt} failed"),
                    Some(Arc::new(e)),
                ));
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(INIT_MAX_BACKOFF);
                attempt += 1;
            }
        }
    }
}

/// Respawns the scanner whenever it exits, as when the adapter goes, until
/// the adapter cannot be had back.
#[cfg(feature = "ble")]
async fn supervise_ble_scanner<C, F>(
    mut adapter: C,
    reacquire: fn() -> F,
    tracker: Arc<Mutex<PresenceTracker>>,
    store: Arc<ble::BlePeripheralStore>,
    event_tx: broadcast::Sender<DiscoveryEvent>,
) where
    C: Central<Peripheral = Peripheral> + 'static,
    F: Future<Output = Result<C, Error>>,
{
    // A set aborts its tasks when dropped; a JoinHandle would leave the
    // scanner running after this task is aborted.
    let mut scanner = JoinSet::new();
    loop {
        scanner.spawn(ble::scan(adapter, Arc::clone(&tracker), Arc::clone(&store)));
        let ended = scanner.join_next().await.expect("the scanner just spawned");
        let _ = event_tx.send(scanner_ended(ended));
        adapter =
            match init_with_backoff("BLE adapter", &event_tx, ErrorSource::Ble, reacquire).await {
                Ok(a) => a,
                Err(e) => {
                    let _ = event_tx.send(DiscoveryEvent::error(
                        ErrorSource::Ble,
                        "BLE adapter re-acquire gave up",
                        Some(Arc::new(e)),
                    ));
                    return;
                }
            };
    }
}

#[cfg(feature = "ble")]
fn scanner_ended(joined: Result<(), tokio::task::JoinError>) -> DiscoveryEvent {
    let (message, cause) = match joined {
        Ok(()) => ("BLE scanner exited; respawning", None),
        Err(e) if e.is_panic() => ("BLE scanner panicked; respawning", Some(Error::Panicked)),
        Err(_) => (
            "BLE scanner was cancelled; respawning",
            Some(Error::Cancelled),
        ),
    };
    DiscoveryEvent::error(
        ErrorSource::Ble,
        message,
        cause.map(|e| Arc::new(e) as events::Cause),
    )
}

impl Drop for DiscoveryInner {
    fn drop(&mut self) {
        self.tasks.get_mut().iter().for_each(JoinHandle::abort);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CapabilitySet;
    use futures_util::StreamExt;

    impl Discovery {
        pub(crate) fn idle() -> Self {
            let (event_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
            let tracker = PresenceTracker::new(event_tx.clone(), presence::DEFAULT_STALE_AFTER);
            Self::with(Arc::new(Mutex::new(tracker)), event_tx, Vec::new(), None)
        }

        pub(crate) fn observe(&self, device: Device) {
            self.tracker().observe(device);
        }
    }

    fn ble_dev(id: &str, name: &str, rssi: i16) -> Device {
        Device::builder(id, name)
            .transport(Transport::Ble)
            .capabilities(CapabilitySet::SMP)
            .rssi(rssi)
            .build()
    }

    fn udp_dev(id: &str, name: &str) -> Device {
        Device::builder(id, name)
            .transport(Transport::Udp)
            .capabilities(CapabilitySet::SMP)
            .address("10.0.0.7:1337".parse().unwrap())
            .build()
    }

    async fn next(events: &mut (impl Stream<Item = DiscoveryEvent> + Unpin)) -> DiscoveryEvent {
        tokio::time::timeout(Duration::from_millis(100), events.next())
            .await
            .expect("event delivered")
            .expect("stream open")
    }

    fn caused_by(event: &DiscoveryEvent) -> Option<&Error> {
        let DiscoveryEvent::Error { cause, .. } = event else {
            panic!("{event:?}");
        };
        cause.as_deref().and_then(|c| c.downcast_ref::<Error>())
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_init_attempt_is_an_event_with_its_error_and_the_last_is_returned() {
        let (event_tx, mut events) = broadcast::channel(EVENT_CHANNEL_CAPACITY);

        let gave_up = init_with_backoff("mDNS responder", &event_tx, ErrorSource::Mdns, || async {
            Err::<(), _>(Error::ConnectionClosed)
        })
        .await
        .unwrap_err();

        assert!(matches!(gave_up, Error::ConnectionClosed), "{gave_up:?}");
        for attempt in 1..INIT_MAX_ATTEMPTS {
            let event = events.try_recv().unwrap();
            assert!(
                matches!(&event, DiscoveryEvent::Error { message, .. }
                    if *message == format!("mDNS responder init attempt {attempt} failed")),
                "{event:?}"
            );
            assert!(
                matches!(caused_by(&event), Some(Error::ConnectionClosed)),
                "{event:?}"
            );
        }
        assert!(
            events.try_recv().is_err(),
            "the last attempt is the caller's error"
        );
    }

    #[cfg(feature = "ble")]
    #[tokio::test]
    async fn a_scanner_that_panics_or_is_cancelled_is_typed_in_its_event() {
        let panicked = tokio::spawn(async { panic!("the scanner failed") }).await;
        let cancelled = tokio::spawn(std::future::pending::<()>());
        cancelled.abort();
        let cancelled = cancelled.await;

        let panicked = scanner_ended(panicked.map(drop));
        let cancelled = scanner_ended(cancelled);
        let exited = scanner_ended(Ok(()));

        assert!(
            matches!(caused_by(&panicked), Some(Error::Panicked)),
            "{panicked:?}"
        );
        assert!(
            matches!(caused_by(&cancelled), Some(Error::Cancelled)),
            "{cancelled:?}"
        );
        assert!(caused_by(&exited).is_none(), "{exited:?}");
    }

    #[tokio::test]
    async fn a_stopped_discovery_has_released_its_browses_for_the_next() {
        let responder = mdns::offline_responder();
        let running = Discovery::idle();
        let tracker = Arc::clone(&running.inner.tracker);
        let (_mdns, tasks) = mdns::start(responder.clone(), Arc::clone(&tracker)).unwrap();
        *running.inner.tasks.lock().await = tasks;
        assert!(mdns::start(responder.clone(), Arc::clone(&tracker)).is_err());

        running.clone().stop().await;

        assert!(mdns::start(responder, tracker).is_ok());
    }

    #[tokio::test]
    async fn events_stream_receives_seen_events() {
        let discovery = Discovery::idle();
        let mut events = discovery.events();
        discovery.observe(ble_dev("ble:abc", "WFL", -50));
        assert!(
            matches!(next(&mut events).await, DiscoveryEvent::Seen { device } if device.id().as_str() == "ble:abc")
        );
    }

    #[tokio::test]
    async fn devices_snapshot_reflects_observations() {
        let discovery = Discovery::idle();
        discovery.observe(ble_dev("ble:abc", "A", -50));
        discovery.observe(ble_dev("ble:def", "B", -60));
        assert_eq!(discovery.devices().await.len(), 2);
    }

    #[tokio::test]
    async fn get_returns_a_known_device_and_none_for_others() {
        let discovery = Discovery::idle();
        discovery.observe(ble_dev("ble:abc", "WFL", -50));
        let dev = discovery.get(&DeviceId::new("ble:abc")).await.unwrap();
        assert_eq!(dev.name(), "WFL");
        assert!(discovery.get(&DeviceId::new("ble:nope")).await.is_none());
    }

    #[tokio::test]
    async fn resolve_live_id_matches_verbatim_then_by_name_and_transport() {
        let discovery = Discovery::idle();
        let live = "mdns:udp:wfl-1234._mcumgr._udp.local.";
        discovery.observe(udp_dev(live, "WFL-1234"));

        let by_id = discovery
            .resolve_live_id(&DeviceId::new(live), Transport::Udp)
            .await
            .unwrap();
        assert_eq!(by_id.as_str(), live);

        let by_name = discovery
            .resolve_live_id(&DeviceId::from("udp:WFL-1234"), Transport::Udp)
            .await
            .unwrap();
        assert_eq!(by_name.as_str(), live);

        let err = discovery
            .resolve_live_id(&DeviceId::from("udp:NOPE"), Transport::Udp)
            .await;
        assert!(matches!(err, Err(Error::UnknownDevice(_))));
    }

    #[tokio::test]
    async fn resolve_live_id_within_returns_once_present() {
        let discovery = Discovery::idle();
        discovery.observe(udp_dev("mdns:udp:wfl-z._mcumgr._udp.local.", "WFL-Z"));
        let id = discovery
            .resolve_live_id_within(
                &DeviceId::from("udp:WFL-Z"),
                Transport::Udp,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(id.as_str(), "mdns:udp:wfl-z._mcumgr._udp.local.");
    }

    #[tokio::test]
    async fn resolve_live_id_within_times_out_when_absent() {
        let discovery = Discovery::idle();
        let err = discovery
            .resolve_live_id_within(
                &DeviceId::from("udp:NOPE"),
                Transport::Udp,
                Duration::from_millis(200),
            )
            .await;
        assert!(matches!(err, Err(Error::UnknownDevice(_))));
    }

    #[tokio::test]
    async fn multiple_subscribers_each_receive_events() {
        let discovery = Discovery::idle();
        let mut a = discovery.events();
        let mut b = discovery.events();
        discovery.observe(ble_dev("ble:abc", "WFL", -50));
        assert!(matches!(next(&mut a).await, DiscoveryEvent::Seen { .. }));
        assert!(matches!(next(&mut b).await, DiscoveryEvent::Seen { .. }));
    }

    #[tokio::test]
    async fn forget_emits_lost_to_subscribers() {
        let discovery = Discovery::idle();
        discovery.observe(ble_dev("ble:abc", "WFL", -50));
        let mut events = discovery.events();
        discovery.forget(&DeviceId::new("ble:abc"));
        assert!(
            matches!(next(&mut events).await, DiscoveryEvent::Lost { id } if id.as_str() == "ble:abc")
        );
    }

    #[tokio::test]
    async fn a_lagging_subscriber_skips_to_what_it_can_still_read() {
        let discovery = Discovery::idle();
        let mut events = discovery.events();
        for i in 0..=EVENT_CHANNEL_CAPACITY {
            discovery.observe(ble_dev(&format!("ble:{i}"), "WFL", -50));
        }
        assert!(
            matches!(next(&mut events).await, DiscoveryEvent::Seen { device } if device.id().as_str() == "ble:1")
        );
    }
}
