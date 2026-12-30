//! The BLE scanner behind `Discovery`. A peripheral is a device when it
//! advertises the FrameLink service and a local name; its capabilities come
//! from its manufacturer data, and are empty without it.

use super::{DiscoveryEvent, ErrorSource, presence::PresenceTracker};
use crate::ble::parse_peripheral;
use crate::runtime::ble_runtime;
use crate::{CapabilitySet, Device, DeviceId, Transport};
use btleplug::api::{Central, CentralEvent, Peripheral as _, PeripheralProperties, ScanFilter};
use btleplug::platform::Peripheral;
use futures_util::StreamExt;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{broadcast, watch};

/// A connection to a peripheral, shared by every session on it and
/// disconnected when the last drops. The scanner pauses while any lease
/// lives (see [`ScanController`]). A dropped link is noticed by the next
/// operation on it, not watched for.
#[cfg_attr(not(any(feature = "wifi-prov", feature = "smp")), allow(dead_code))]
pub(crate) struct PeripheralLease {
    id: DeviceId,
    peripheral: Peripheral,
    pairs: bool,
    ready: tokio::sync::Mutex<bool>,
    scan_controller: Arc<ScanController>,
    events: Events,
    pub(crate) notifications_dropped: Arc<AtomicU64>,
}

impl PeripheralLease {
    /// Connects and discovers services, again if the peripheral has dropped
    /// since.
    #[cfg(any(feature = "wifi-prov", feature = "smp"))]
    pub(crate) async fn ensure_ready(&self) -> Result<&Peripheral, crate::Error> {
        let mut ready = self.ready.lock().await;
        let link_up = self.peripheral.is_connected().await?;
        let step = Step::after(*ready, link_up);
        if step != Step::Keep {
            *ready = false;
            if step == Step::Reconnect {
                self.peripheral.disconnect().await?;
            }
            crate::ble::pairing::connect(&self.peripheral, self.pairs).await?;
            *ready = true;
        }
        Ok(&self.peripheral)
    }

    #[cfg_attr(not(feature = "wifi-prov"), allow(dead_code))]
    pub(crate) async fn is_connected(&self) -> bool {
        let link_up = async { self.peripheral.is_connected().await.unwrap_or(false) };
        ready_and(&self.ready, link_up).await
    }
}

#[cfg_attr(not(any(feature = "wifi-prov", feature = "smp")), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Keep,
    Connect,
    Reconnect,
}

#[cfg_attr(not(any(feature = "wifi-prov", feature = "smp")), allow(dead_code))]
impl Step {
    fn after(ready: bool, link_up: bool) -> Self {
        match (ready, link_up) {
            (true, true) => Self::Keep,
            (false, true) => Self::Reconnect,
            (_, false) => Self::Connect,
        }
    }
}

#[cfg_attr(not(feature = "wifi-prov"), allow(dead_code))]
async fn ready_and(ready: &tokio::sync::Mutex<bool>, link_up: impl Future<Output = bool>) -> bool {
    match ready.try_lock() {
        Ok(ready) => *ready && link_up.await,
        Err(_) => false,
    }
}

/// Pauses the scanner while any lease lives: on macOS it shares
/// CoreBluetooth's dispatch queue with the connection, and running both
/// slows uploads and destabilises the link.
pub(super) struct ScanController {
    active_leases: AtomicUsize,
    scan_enabled: watch::Sender<bool>,
}

impl ScanController {
    fn new() -> Arc<Self> {
        let (scan_enabled, _) = watch::channel(true);
        Arc::new(Self {
            active_leases: AtomicUsize::new(0),
            scan_enabled,
        })
    }

    pub(super) fn watch_scan_enabled(&self) -> watch::Receiver<bool> {
        self.scan_enabled.subscribe()
    }

    fn lease_acquired(&self) {
        let prev = self.active_leases.fetch_add(1, Ordering::AcqRel);
        if prev == 0 {
            self.scan_enabled.send_replace(false);
        }
    }

    fn lease_released(&self) {
        let prev = self.active_leases.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.scan_enabled.send_replace(true);
        }
    }
}

impl Drop for PeripheralLease {
    fn drop(&mut self) {
        self.scan_controller.lease_released();
        let peripheral = self.peripheral.clone();
        let id = self.id.clone();
        let events = self.events.clone();
        ble_runtime().spawn(async move {
            report_disconnect(&id, peripheral.disconnect().await, &events);
        });
    }
}

/// Weak, so a lease that outlives its `Discovery` does not hold its events
/// open.
type Events = broadcast::WeakSender<DiscoveryEvent>;

fn report_disconnect(id: &DeviceId, disconnected: btleplug::Result<()>, events: &Events) {
    if let Err(e) = disconnected
        && let Some(events) = events.upgrade()
    {
        let _ = events.send(DiscoveryEvent::error(
            ErrorSource::Ble,
            format!("closing the BLE link to {id} failed"),
            Some(Arc::new(e)),
        ));
    }
}

/// Each device's latest peripheral handle, and its lease while one lives.
pub(super) struct BlePeripheralStore {
    scan_controller: Arc<ScanController>,
    events: Events,
    pub(super) notifications_dropped: Arc<AtomicU64>,
    entries: Mutex<HashMap<DeviceId, StoreEntry>>,
}

#[derive(Default)]
struct StoreEntry {
    peripheral: Option<Peripheral>,
    lease: Weak<PeripheralLease>,
}

impl BlePeripheralStore {
    pub(super) fn new(events: Events) -> Self {
        Self {
            scan_controller: ScanController::new(),
            events,
            notifications_dropped: Arc::default(),
            entries: Mutex::default(),
        }
    }

    pub fn insert(&self, id: DeviceId, peripheral: Peripheral) {
        let mut entries = self.entries.lock().expect("BlePeripheralStore lock");
        let entry = entries.entry(id).or_default();
        entry.peripheral = Some(peripheral);
    }

    /// The live lease, else a new one over the latest handle; `None` for a
    /// device the scanner never saw.
    #[cfg_attr(not(any(feature = "wifi-prov", feature = "smp")), allow(dead_code))]
    pub async fn acquire_lease(&self, id: &DeviceId, pairs: bool) -> Option<Arc<PeripheralLease>> {
        let mut entries = self.entries.lock().expect("BlePeripheralStore lock");
        let entry = entries.get_mut(id)?;
        if let Some(existing) = entry.lease.upgrade() {
            return Some(existing);
        }
        let peripheral = entry.peripheral.clone()?;
        self.scan_controller.lease_acquired();
        let fresh = Arc::new(PeripheralLease {
            id: id.clone(),
            peripheral,
            pairs,
            ready: tokio::sync::Mutex::new(false),
            scan_controller: Arc::clone(&self.scan_controller),
            events: self.events.clone(),
            notifications_dropped: Arc::clone(&self.notifications_dropped),
        });
        entry.lease = Arc::downgrade(&fresh);
        Some(fresh)
    }
}

/// BLE has no advertising-stopped signal, so devices gone out of range are
/// swept for.
const EVICT_INTERVAL: Duration = Duration::from_millis(2500);

/// Every peripheral the adapter knows is re-read this often: on macOS
/// btleplug reports a stationary advertiser once, and it would otherwise go
/// stale and never come back.
pub(super) const POLL_INTERVAL: Duration = Duration::from_secs(3);

/// An adapter's scan, stopped when dropped, so that a scanner aborted at any
/// await leaves none running.
struct Scan<C: Central + 'static>(Option<C>);

impl<C: Central + 'static> Scan<C> {
    async fn start(adapter: &C) -> Result<Self, btleplug::Error> {
        let scan = Self(Some(adapter.clone()));
        adapter.start_scan(ScanFilter::default()).await?;
        Ok(scan)
    }

    async fn stop(mut self) {
        if let Some(adapter) = &self.0 {
            let _ = adapter.stop_scan().await;
        }
        self.0 = None;
    }
}

impl<C: Central + 'static> Drop for Scan<C> {
    fn drop(&mut self) {
        if let Some(adapter) = self.0.take() {
            ble_runtime().spawn(async move { adapter.stop_scan().await });
        }
    }
}

/// Exits when the adapter fails; stops scanning while any lease lives.
pub(super) async fn scan<C>(
    adapter: C,
    tracker: Arc<Mutex<PresenceTracker>>,
    store: Arc<BlePeripheralStore>,
) where
    C: Central<Peripheral = Peripheral> + 'static,
{
    let mut scan_enabled = store.scan_controller.watch_scan_enabled();
    let failed = |message, e| {
        tracker.lock().expect("tracker lock").emit_error(
            ErrorSource::Ble,
            message,
            Some(Arc::new(e)),
        );
    };
    loop {
        if scan_enabled.wait_for(|enabled| *enabled).await.is_err() {
            return;
        }
        let scan = match Scan::start(&adapter).await {
            Ok(scan) => scan,
            Err(e) => return failed("starting the BLE scan failed", e),
        };
        let mut events = match adapter.events().await {
            Ok(events) => events,
            Err(e) => return failed("opening the BLE adapter's events failed", e),
        };

        let mut evict_tick = tokio::time::interval(EVICT_INTERVAL);
        evict_tick.tick().await;

        let mut poll_tick = tokio::time::interval(POLL_INTERVAL);
        poll_tick.tick().await;

        loop {
            tokio::select! {
                _ = scan_enabled.changed() => {
                    if !*scan_enabled.borrow_and_update() {
                        break;
                    }
                }
                next = events.next() => match next {
                    Some(CentralEvent::DeviceDiscovered(id))
                    | Some(CentralEvent::DeviceUpdated(id)) => {
                        if let Ok(peripheral) = adapter.peripheral(&id).await {
                            observe_peripheral(peripheral, &tracker, &store).await;
                        }
                    }
                    Some(_) => {}
                    None => break,
                },
                _ = evict_tick.tick() => {
                    tracker.lock().expect("tracker lock").evict_stale();
                }
                _ = poll_tick.tick() => {
                    for peripheral in adapter.peripherals().await.unwrap_or_default() {
                        observe_peripheral(peripheral, &tracker, &store).await;
                    }
                }
            }
        }
        scan.stop().await;
    }
}

async fn observe_peripheral(
    peripheral: Peripheral,
    tracker: &Arc<Mutex<PresenceTracker>>,
    store: &Arc<BlePeripheralStore>,
) {
    let Ok(Some(props)) = peripheral.properties().await else {
        return;
    };
    let ble_id = peripheral.id().to_string();
    if let Some(device) = build_device(ble_id, &props, props.rssi) {
        store.insert(device.id().clone(), peripheral);
        tracker.lock().expect("tracker lock").observe(device);
    }
}

fn build_device(ble_id: String, props: &PeripheralProperties, rssi: Option<i16>) -> Option<Device> {
    let parsed = parse_peripheral(ble_id.clone(), props, rssi)?;
    let caps = parsed
        .payload
        .map(|p| CapabilitySet::from(p.capabilities))
        .unwrap_or(CapabilitySet::empty());
    let id = DeviceId::new(format!("ble:{ble_id}"));
    Some(
        Device::builder(id, parsed.name)
            .transport(Transport::Ble)
            .capabilities(caps)
            .maybe_rssi(parsed.rssi)
            .build(),
    )
}

#[cfg(test)]
mod tests {
    use super::super::Discovery;
    use super::*;
    use crate::ble::FRAMELINK_BLE_SERVICE_UUID;
    use btleplug::platform::PeripheralId;
    use futures_util::Stream;
    use std::pin::Pin;
    use wslib_framelink_protocol::manufacturer_data::{
        COMPANY_ID, CapabilityFlagsBuilder, ManufacturerPayload,
    };

    /// An adapter that finds nothing, and whose scan is a flag.
    #[derive(Clone)]
    struct FakeAdapter(Arc<watch::Sender<bool>>);

    #[async_trait::async_trait]
    impl Central for FakeAdapter {
        type Peripheral = Peripheral;

        async fn events(
            &self,
        ) -> btleplug::Result<Pin<Box<dyn Stream<Item = CentralEvent> + Send>>> {
            Ok(Box::pin(futures_util::stream::pending()))
        }
        async fn start_scan(&self, _: ScanFilter) -> btleplug::Result<()> {
            self.0.send_replace(true);
            Ok(())
        }
        async fn stop_scan(&self) -> btleplug::Result<()> {
            self.0.send_replace(false);
            Ok(())
        }
        async fn peripherals(&self) -> btleplug::Result<Vec<Peripheral>> {
            Ok(Vec::new())
        }
        async fn peripheral(&self, _: &PeripheralId) -> btleplug::Result<Peripheral> {
            Err(btleplug::Error::DeviceNotFound)
        }
        async fn add_peripheral(&self, _: &PeripheralId) -> btleplug::Result<Peripheral> {
            Err(btleplug::Error::DeviceNotFound)
        }
        async fn clear_peripherals(&self) -> btleplug::Result<()> {
            Ok(())
        }
        async fn adapter_info(&self) -> btleplug::Result<String> {
            Ok(String::new())
        }
        async fn adapter_state(&self) -> btleplug::Result<btleplug::api::CentralState> {
            Ok(btleplug::api::CentralState::PoweredOn)
        }
    }

    /// A discovery scanning on a fake adapter, and whether that scan runs.
    async fn scanning() -> (Discovery, watch::Receiver<bool>) {
        let (scan, mut running) = watch::channel(false);
        let discovery = Discovery::idle();
        discovery
            .scan_on(FakeAdapter(Arc::new(scan)), std::future::pending)
            .await;
        until(&mut running, true).await;
        (discovery, running)
    }

    async fn until(running: &mut watch::Receiver<bool>, wanted: bool) {
        tokio::time::timeout(Duration::from_secs(1), running.wait_for(|r| *r == wanted))
            .await
            .unwrap_or_else(|_| panic!("the scan's running is not yet {wanted}"))
            .expect("the adapter is held");
    }

    #[tokio::test]
    async fn a_dropped_discovery_stops_its_scan_and_lets_go_of_the_adapter() {
        let (discovery, mut running) = scanning().await;

        drop(discovery);

        until(&mut running, false).await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while running.changed().await.is_ok() {}
        })
        .await
        .expect("the scanner still holds the adapter");
    }

    #[tokio::test]
    async fn a_stopped_discovery_stops_its_scan() {
        let (discovery, mut running) = scanning().await;
        discovery.stop().await;
        until(&mut running, false).await;
    }

    #[tokio::test]
    async fn a_scan_pauses_for_a_lease_and_resumes_after_it() {
        let (discovery, mut running) = scanning().await;
        let controller = &discovery.inner.ble_store.scan_controller;

        controller.lease_acquired();
        until(&mut running, false).await;

        controller.lease_released();
        until(&mut running, true).await;
    }

    #[tokio::test]
    async fn a_lease_taken_before_a_scanner_starts_still_pauses_it() {
        let (scan, mut running) = watch::channel(false);
        let discovery = Discovery::idle();
        let controller = &discovery.inner.ble_store.scan_controller;

        controller.lease_acquired();
        discovery
            .scan_on(FakeAdapter(Arc::new(scan)), std::future::pending)
            .await;
        let scanned = tokio::time::timeout(Duration::from_millis(50), running.changed()).await;
        assert!(scanned.is_err(), "scanned under a lease");

        controller.lease_released();
        until(&mut running, true).await;
    }

    #[tokio::test]
    async fn a_failed_disconnect_is_an_event_naming_its_device() {
        let (events, mut received) = broadcast::channel(1);
        let id = DeviceId::new("ble:p1");

        report_disconnect(&id, Ok(()), &events.downgrade());
        assert!(received.try_recv().is_err());

        let failed = Err(btleplug::Error::NotConnected);
        report_disconnect(&id, failed, &events.downgrade());
        let event = received.try_recv().unwrap();
        assert!(
            matches!(&event, DiscoveryEvent::Error { source: ErrorSource::Ble, message, cause: Some(cause), .. }
                if message.contains("ble:p1") && cause.is::<btleplug::Error>()),
            "{event:?}"
        );
    }

    fn empty_props() -> PeripheralProperties {
        PeripheralProperties::default()
    }

    #[tokio::test]
    async fn a_lease_is_connected_only_when_ready_with_its_link_up() {
        for (ready, link_up) in [(false, false), (false, true), (true, false), (true, true)] {
            let lease = tokio::sync::Mutex::new(ready);
            let connected = ready_and(&lease, async { link_up }).await;
            assert_eq!(connected, ready && link_up, "{ready} {link_up}");
        }
    }

    #[tokio::test]
    async fn a_lease_being_readied_is_not_connected_and_is_not_waited_for() {
        let lease = tokio::sync::Mutex::new(true);
        let readying = lease.lock().await;
        assert!(!ready_and(&lease, async { true }).await);
        drop(readying);
        assert!(ready_and(&lease, async { true }).await);
    }

    #[tokio::test]
    async fn a_link_that_is_not_ready_is_never_asked_whether_it_is_up() {
        let lease = tokio::sync::Mutex::new(false);
        let connected = ready_and(&lease, async { panic!("asked") }).await;
        assert!(!connected);
    }

    #[test]
    fn a_ready_link_that_is_up_is_kept() {
        assert_eq!(Step::after(true, true), Step::Keep);
    }

    #[test]
    fn a_link_that_is_down_is_connected() {
        assert_eq!(Step::after(true, false), Step::Connect);
        assert_eq!(Step::after(false, false), Step::Connect);
    }

    #[test]
    fn a_link_left_up_by_an_abandoned_open_is_dropped_and_connected_again() {
        assert_eq!(Step::after(false, true), Step::Reconnect);
    }

    #[test]
    fn primary_path_decodes_capabilities_from_mfg_data() {
        let mut props = empty_props();
        props.local_name = Some("WFL-Test".into());
        props.services.push(FRAMELINK_BLE_SERVICE_UUID);

        let payload = ManufacturerPayload::new_v1(
            CapabilityFlagsBuilder::new()
                .wifi_prov(true)
                .smp(true)
                .build(),
            0x10,
            0,
            1,
        );
        props
            .manufacturer_data
            .insert(COMPANY_ID, payload.encode().to_vec());

        let dev = build_device("p1".into(), &props, Some(-55)).expect("primary path");
        assert_eq!(dev.id().as_str(), "ble:p1");
        assert_eq!(dev.name(), "WFL-Test");
        assert_eq!(dev.transports(), &[Transport::Ble]);
        assert_eq!(
            dev.capabilities(),
            CapabilitySet::WIFI_PROV | CapabilitySet::SMP
        );
        assert_eq!(dev.rssi(), Some(-55));
    }

    #[test]
    fn primary_path_no_mfg_data_yields_empty_caps() {
        let mut props = empty_props();
        props.local_name = Some("WFL-Test".into());
        props.services.push(FRAMELINK_BLE_SERVICE_UUID);

        let dev = build_device("p1".into(), &props, None).expect("primary path");
        assert!(dev.capabilities().is_empty());
    }

    #[test]
    fn requires_framelink_primary_service_uuid() {
        let mut props = empty_props();
        props.local_name = Some("Random-BLE-Speaker".into());
        props.services.push(uuid::Uuid::from_u128(
            0xdeadbeef_dead_beef_dead_beefdeadbeef,
        ));
        assert!(build_device("p1".into(), &props, None).is_none());
    }

    #[test]
    fn requires_local_name_even_when_framelink_primary_present() {
        let mut props = empty_props();
        props.services.push(FRAMELINK_BLE_SERVICE_UUID);
        assert!(build_device("p2".into(), &props, None).is_none());
    }
}
