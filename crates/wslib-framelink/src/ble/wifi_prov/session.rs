use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use btleplug::api::{CharPropFlags, Characteristic, Peripheral as _, WriteType};
use btleplug::platform::Peripheral;
use futures_util::Stream;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::types::{
    ProvisioningEvent, ProvisioningStatus, StatusField, StatusRead, UnreadField, WifiCredentials,
    WifiSecurity, WifiStatus,
};
use super::uuids::{
    CHAR_CONTROL_UUID, CHAR_IP_ADDR_UUID, CHAR_PASSPHRASE_UUID, CHAR_SECURITY_UUID, CHAR_SSID_UUID,
    CHAR_STATUS_UUID, CONTROL_DELETE_ALL, CONTROL_DISCONNECT, CONTROL_SAVE_CONNECT,
};
use crate::Error;
use crate::ble::WIFI_PROV_SERVICE_UUID;
use crate::ble::notify_dispatcher::NotifyDispatcher;
use crate::discovery::ble::PeripheralLease;
use crate::runtime::ble_runtime;

const READ_TIMEOUT: Duration = Duration::from_secs(5);

const WRITE_TIMEOUT: Duration = Duration::from_secs(20);

/// How long to wait for an address once the device reports `Connected`.
const IP_GRACE_AFTER_CONNECTED: Duration = Duration::from_secs(5);

/// A BLE link to a device's provisioning service. The link is shared with any
/// other session on the device and closes when the last one drops.
pub struct WifiProvSession {
    lease: Arc<PeripheralLease>,
    peripheral: Peripheral,
    chars: ResolvedCharacteristics,
}

#[derive(Clone)]
struct ResolvedCharacteristics {
    ssid: Characteristic,
    passphrase: Characteristic,
    security: Characteristic,
    control: Characteristic,
    status: Characteristic,
    ip_addr: Characteristic,
}

impl ResolvedCharacteristics {
    async fn resolve(peripheral: &Peripheral) -> Result<Self, Error> {
        peripheral.discover_services().await?;
        let services = peripheral.services();
        let service = services
            .iter()
            .find(|s| s.uuid == WIFI_PROV_SERVICE_UUID)
            .ok_or(Error::GattServiceMissing(WIFI_PROV_SERVICE_UUID))?;
        let find = |uuid: Uuid| {
            service
                .characteristics
                .iter()
                .find(|c| c.uuid == uuid)
                .cloned()
                .ok_or(Error::CharacteristicNotFound(uuid))
        };
        Ok(Self {
            ssid: find(CHAR_SSID_UUID)?,
            passphrase: find(CHAR_PASSPHRASE_UUID)?,
            security: find(CHAR_SECURITY_UUID)?,
            control: find(CHAR_CONTROL_UUID)?,
            status: find(CHAR_STATUS_UUID)?,
            ip_addr: find(CHAR_IP_ADDR_UUID)?,
        })
    }
}

struct ProvNotifyRxs {
    status: mpsc::Receiver<Vec<u8>>,
    ip_addr: mpsc::Receiver<Vec<u8>>,
}

pub(crate) async fn open_session(lease: Arc<PeripheralLease>) -> Result<WifiProvSession, Error> {
    let peripheral = lease.ensure_ready().await?.clone();
    let chars = ResolvedCharacteristics::resolve(&peripheral).await?;
    Ok(WifiProvSession {
        lease,
        peripheral,
        chars,
    })
}

impl WifiProvSession {
    /// Each read has five seconds, since a device can stall on a read after a
    /// write; one that fails leaves its field as if the device had nothing
    /// there, and is in [`StatusRead::unread`].
    pub async fn status(&self) -> StatusRead {
        read_status(|field| async move {
            let char = match field {
                StatusField::Ssid => &self.chars.ssid,
                StatusField::Security => &self.chars.security,
                StatusField::Status => &self.chars.status,
                StatusField::IpAddress => &self.chars.ip_addr,
            };
            if !char.properties.contains(CharPropFlags::READ) {
                return Ok(Vec::new());
            }
            answered(READ_TIMEOUT, self.peripheral.read(char)).await
        })
        .await
    }

    /// Saves `creds` and connects, streaming the device's progress:
    /// [`ProvisioningEvent::Saved`] once the device has acknowledged every
    /// write, then its statuses. A write the device does not acknowledge in
    /// twenty seconds, which leaves room for a pairing the operating system
    /// starts on the first write, ends the stream with
    /// [`Error::CharacteristicWrite`]; the device may still act on that
    /// write, and a later write on this link can be answered wrongly, so
    /// drop the session and connect again. The
    /// stream ends once connected with an address, or five seconds after
    /// connecting without one, or with [`Error::WifiProvFailed`] after
    /// `Error`. A link that drops ends it with [`Error::NotificationsEnded`];
    /// once the credentials are saved that need not mean they failed, as the
    /// device may reset to connect.
    pub fn provision(
        &self,
        creds: WifiCredentials,
    ) -> impl Stream<Item = Result<ProvisioningEvent, Error>> + Send + 'static {
        let chars = self.chars.clone();
        let peripheral = self.peripheral.clone();
        let dropped = Arc::clone(&self.lease.notifications_dropped);
        let (tx, rx) = mpsc::channel(16);

        ble_runtime().spawn(async move {
            macro_rules! emit {
                ($evt:expr) => {
                    if tx.send($evt).await.is_err() {
                        return;
                    }
                };
            }

            // Staging writes raise no notifications, so they can precede the
            // subscription.
            if let Err(e) = write_char(&peripheral, &chars.ssid, creds.ssid.as_bytes()).await {
                emit!(Err(e));
                return;
            }
            if let Some(psk) = creds.passphrase.as_deref().filter(|s| !s.is_empty())
                && let Err(e) = write_char(&peripheral, &chars.passphrase, psk.as_bytes()).await
            {
                emit!(Err(e));
                return;
            }
            if let Err(e) = write_char(&peripheral, &chars.security, &[creds.security.byte()]).await
            {
                emit!(Err(e));
                return;
            }

            // Subscribed before SAVE_CONNECT, which raises `Connecting` at once.
            let (_dispatcher, mut notifs) =
                match start_notify_multiplex(&peripheral, &chars, dropped).await {
                    Ok(n) => n,
                    Err(e) => {
                        emit!(Err(e));
                        return;
                    }
                };

            if let Err(e) = write_char(&peripheral, &chars.control, &[CONTROL_SAVE_CONNECT]).await {
                emit!(Err(e));
                return;
            }
            emit!(Ok(ProvisioningEvent::Saved));

            let mut got_ip = false;
            let mut connected_at: Option<tokio::time::Instant> = None;

            loop {
                let received = match connected_at {
                    None => recv_either(&mut notifs).await,
                    Some(when) => {
                        let remaining = IP_GRACE_AFTER_CONNECTED.saturating_sub(when.elapsed());
                        match tokio::time::timeout(remaining, recv_either(&mut notifs)).await {
                            Ok(received) => received,
                            Err(_) => return,
                        }
                    }
                };
                let (uuid, value) = match received {
                    Ok(received) => received,
                    Err(e) => {
                        emit!(Err(e));
                        return;
                    }
                };

                if uuid == CHAR_STATUS_UUID {
                    let code = value.first().copied().unwrap_or(0);
                    let status = WifiStatus::from_byte(code);
                    emit!(Ok(ProvisioningEvent::Status { status }));
                    match status {
                        WifiStatus::Error => {
                            emit!(Err(Error::WifiProvFailed));
                            return;
                        }
                        WifiStatus::Connected => {
                            if got_ip {
                                return;
                            }
                            connected_at = Some(tokio::time::Instant::now());
                        }
                        _ => {}
                    }
                } else if uuid == CHAR_IP_ADDR_UUID
                    && let Some(addr) = decode_ipv4(value)
                {
                    emit!(Ok(ProvisioningEvent::IpAddress { address: addr }));
                    got_ip = true;
                    if connected_at.is_some() {
                        return;
                    }
                }
            }
        });

        receiver_stream(rx)
    }

    /// The device's status and address as they change, until the link drops,
    /// which is [`Error::NotificationsEnded`].
    pub fn watch(&self) -> impl Stream<Item = Result<ProvisioningEvent, Error>> + Send + 'static {
        let chars = self.chars.clone();
        let peripheral = self.peripheral.clone();
        let dropped = Arc::clone(&self.lease.notifications_dropped);
        let (tx, rx) = mpsc::channel(16);

        ble_runtime().spawn(async move {
            macro_rules! emit {
                ($evt:expr) => {
                    if tx.send($evt).await.is_err() {
                        return;
                    }
                };
            }

            let (_dispatcher, mut notifs) =
                match start_notify_multiplex(&peripheral, &chars, dropped).await {
                    Ok(n) => n,
                    Err(e) => {
                        emit!(Err(e));
                        return;
                    }
                };

            loop {
                let (uuid, value) = match recv_either(&mut notifs).await {
                    Ok(received) => received,
                    Err(e) => {
                        emit!(Err(e));
                        return;
                    }
                };
                if uuid == CHAR_STATUS_UUID {
                    let code = value.first().copied().unwrap_or(0);
                    emit!(Ok(ProvisioningEvent::Status {
                        status: WifiStatus::from_byte(code),
                    }));
                } else if uuid == CHAR_IP_ADDR_UUID
                    && let Some(addr) = decode_ipv4(value)
                {
                    emit!(Ok(ProvisioningEvent::IpAddress { address: addr }));
                }
            }
        });

        receiver_stream(rx)
    }

    /// Forgets every stored credential.
    pub async fn forget(&self) -> Result<(), Error> {
        write_char(&self.peripheral, &self.chars.control, &[CONTROL_DELETE_ALL]).await
    }

    pub async fn is_connected(&self) -> bool {
        self.lease.is_connected().await
    }

    /// Leaves the Wi-Fi network, keeping its credentials.
    pub async fn disconnect(&self) -> Result<(), Error> {
        write_char(&self.peripheral, &self.chars.control, &[CONTROL_DISCONNECT]).await
    }
}

fn receiver_stream<T: Send + 'static>(
    rx: mpsc::Receiver<T>,
) -> impl Stream<Item = T> + Send + 'static {
    futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
}

async fn write_char(
    peripheral: &Peripheral,
    char: &Characteristic,
    bytes: &[u8],
) -> Result<(), Error> {
    let write = peripheral.write(char, bytes, WriteType::WithResponse);
    acknowledged(char.uuid, WRITE_TIMEOUT, write).await
}

async fn acknowledged(
    uuid: Uuid,
    limit: Duration,
    write: impl Future<Output = btleplug::Result<()>>,
) -> Result<(), Error> {
    answered(limit, write)
        .await
        .map_err(|source| Error::CharacteristicWrite { uuid, source })
}

async fn answered<T>(
    limit: Duration,
    request: impl Future<Output = btleplug::Result<T>>,
) -> btleplug::Result<T> {
    tokio::time::timeout(limit, request)
        .await
        .unwrap_or(Err(btleplug::Error::TimedOut(limit)))
}

async fn read_status<F>(read: impl Fn(StatusField) -> F) -> StatusRead
where
    F: Future<Output = btleplug::Result<Vec<u8>>>,
{
    let ssid = read(StatusField::Ssid).await;
    let security = read(StatusField::Security).await;
    let status = read(StatusField::Status).await;
    let ip_address = read(StatusField::IpAddress).await;

    let mut unread = Vec::new();
    let mut bytes = |field, read: btleplug::Result<Vec<u8>>| {
        read.unwrap_or_else(|source| {
            unread.push(UnreadField { field, source });
            Vec::new()
        })
    };
    let ssid = bytes(StatusField::Ssid, ssid);
    let status = ProvisioningStatus {
        ssid: (!ssid.is_empty()).then(|| String::from_utf8_lossy(&ssid).into_owned()),
        security: bytes(StatusField::Security, security)
            .first()
            .map(|&b| WifiSecurity::from_byte(b)),
        status: bytes(StatusField::Status, status)
            .first()
            .map_or(WifiStatus::Disconnected, |&b| WifiStatus::from_byte(b)),
        ip_address: decode_ipv4(bytes(StatusField::IpAddress, ip_address)),
    };
    StatusRead { status, unread }
}

/// The dispatcher routes only while it lives.
async fn start_notify_multiplex(
    peripheral: &Peripheral,
    chars: &ResolvedCharacteristics,
    dropped: Arc<AtomicU64>,
) -> Result<(NotifyDispatcher, ProvNotifyRxs), Error> {
    if !chars.status.properties.contains(CharPropFlags::NOTIFY) {
        return Err(Error::NotifyUnsupported(CHAR_STATUS_UUID));
    }
    if !chars.ip_addr.properties.contains(CharPropFlags::NOTIFY) {
        return Err(Error::NotifyUnsupported(CHAR_IP_ADDR_UUID));
    }

    peripheral
        .subscribe(&chars.status)
        .await
        .map_err(|e| Error::NotifySubscribe {
            uuid: CHAR_STATUS_UUID,
            source: e,
        })?;
    peripheral
        .subscribe(&chars.ip_addr)
        .await
        .map_err(|e| Error::NotifySubscribe {
            uuid: CHAR_IP_ADDR_UUID,
            source: e,
        })?;

    let dispatcher = NotifyDispatcher::start(peripheral, dropped)
        .await
        .map_err(|e| Error::NotifySubscribe {
            uuid: CHAR_STATUS_UUID,
            source: e,
        })?;
    let rx_status = dispatcher.subscribe(CHAR_STATUS_UUID);
    let rx_ip = dispatcher.subscribe(CHAR_IP_ADDR_UUID);

    Ok((
        dispatcher,
        ProvNotifyRxs {
            status: rx_status,
            ip_addr: rx_ip,
        },
    ))
}

/// What was received before the notifications ended comes first.
async fn recv_either(rxs: &mut ProvNotifyRxs) -> Result<(Uuid, Vec<u8>), Error> {
    tokio::select! {
        biased;
        Some(value) = rxs.status.recv() => Ok((CHAR_STATUS_UUID, value)),
        Some(value) = rxs.ip_addr.recv() => Ok((CHAR_IP_ADDR_UUID, value)),
        else => Err(Error::NotificationsEnded(CHAR_STATUS_UUID)),
    }
}

fn decode_ipv4<B: AsRef<[u8]>>(bytes: B) -> Option<Ipv4Addr> {
    let b = bytes.as_ref();
    if b.len() < 4 {
        return None;
    }
    let addr = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
    if addr.is_unspecified() {
        None
    } else {
        Some(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_write_never_acknowledged_fails_naming_its_characteristic_and_limit() {
        let failed = acknowledged(CHAR_SSID_UUID, WRITE_TIMEOUT, std::future::pending()).await;
        assert!(
            matches!(
                &failed,
                Err(Error::CharacteristicWrite {
                    uuid,
                    source: btleplug::Error::TimedOut(limit),
                }) if *uuid == CHAR_SSID_UUID && *limit == WRITE_TIMEOUT
            ),
            "{failed:?}"
        );
    }

    #[tokio::test]
    async fn a_write_keeps_its_own_answer() {
        let done = acknowledged(CHAR_SSID_UUID, WRITE_TIMEOUT, async { Ok(()) }).await;
        assert!(done.is_ok(), "{done:?}");
        let refused = async { Err(btleplug::Error::NotConnected) };
        let failed = acknowledged(CHAR_CONTROL_UUID, WRITE_TIMEOUT, refused).await;
        assert!(
            matches!(
                &failed,
                Err(Error::CharacteristicWrite {
                    uuid,
                    source: btleplug::Error::NotConnected,
                }) if *uuid == CHAR_CONTROL_UUID
            ),
            "{failed:?}"
        );
    }

    #[tokio::test]
    async fn a_failed_status_read_is_told_from_an_empty_one() {
        let read = read_status(|field| async move {
            match field {
                StatusField::Ssid => Ok(Vec::new()),
                StatusField::Security => Ok(vec![WifiSecurity::WPA2_PSK.byte()]),
                StatusField::Status => Err(btleplug::Error::NotConnected),
                StatusField::IpAddress => Ok(vec![192, 168, 1, 42]),
            }
        })
        .await;

        assert_eq!(
            read.status,
            ProvisioningStatus {
                ssid: None,
                security: Some(WifiSecurity::WPA2_PSK),
                status: WifiStatus::Disconnected,
                ip_address: Some(Ipv4Addr::new(192, 168, 1, 42)),
            }
        );
        let [unread] = &read.unread[..] else {
            panic!("{read:?}");
        };
        assert_eq!(unread.field, StatusField::Status);
        assert!(matches!(unread.source, btleplug::Error::NotConnected));
    }

    #[tokio::test]
    async fn notifications_received_before_the_link_dropped_come_before_its_error() {
        let (status_tx, status) = mpsc::channel(1);
        let (ip_tx, ip_addr) = mpsc::channel(1);
        ip_tx.send(vec![192, 168, 1, 42]).await.unwrap();
        drop((status_tx, ip_tx));
        let mut rxs = ProvNotifyRxs { status, ip_addr };

        assert!(matches!(
            recv_either(&mut rxs).await,
            Ok((CHAR_IP_ADDR_UUID, _))
        ));
        assert!(matches!(
            recv_either(&mut rxs).await,
            Err(Error::NotificationsEnded(CHAR_STATUS_UUID))
        ));
    }

    #[test]
    fn decode_ipv4_handles_unset() {
        assert_eq!(decode_ipv4([0, 0, 0, 0]), None);
        assert_eq!(
            decode_ipv4([192, 168, 1, 42]),
            Some(Ipv4Addr::new(192, 168, 1, 42))
        );
        // Firmware may pad to the MTU.
        assert_eq!(
            decode_ipv4([192, 168, 1, 42, 0, 0, 0, 0]),
            Some(Ipv4Addr::new(192, 168, 1, 42))
        );
    }

    #[test]
    fn decode_ipv4_rejects_short() {
        assert_eq!(decode_ipv4([1, 2, 3]), None);
        assert_eq!(decode_ipv4([] as [u8; 0]), None);
    }
}
