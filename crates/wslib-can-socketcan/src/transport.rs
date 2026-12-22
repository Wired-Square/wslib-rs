//! SocketCAN on Linux: one raw socket per interface for classic and FD frames,
//! each stamped with the kernel's receive time. The interface's bitrate is set
//! outside, with privilege; [`bitrates`] reads it, and [`health`] its bus state.
//!
//! A read is this module's own `recvmsg`, because socketcan doesn't pass up
//! `MSG_CONFIRM`, which is how the kernel marks the socket's own frames.

use std::{
    error::Error,
    fmt, fs, io, mem,
    num::ParseIntError,
    os::fd::{AsRawFd, RawFd},
    path::Path,
    ptr,
    str::FromStr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use socketcan::{
    CanAnyFrame, CanDataFrame, CanFdFrame, CanFdSocket, CanInterface, CanRemoteFrame,
    EmbeddedFrame, ExtendedId, Id, InterfaceCanParams, Socket, SocketOptions, StandardId,
    nl::CanState,
};
use tokio::{
    io::{Interest, unix::AsyncFd},
    time::timeout,
};
use wslib_can::{
    CanError, CanFrame, CanOptions, CanTask, Device, DeviceInfo, Direction, Limits, Received,
    Stamp, WriteFailed,
};

use crate::{FD_FRAME_BYTES, parse_frame};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketCanOptions {
    /// Reopened by name after a loss, so an adapter that comes back under the
    /// same name is found again.
    pub interface: String,
    /// Without it, FD frames are dropped and FD sends refused.
    pub fd: bool,
}

/// An interface's configured rates, `None` where it reports none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bitrates {
    pub nominal: Option<u32>,
    pub data: Option<u32>,
}

/// Opens the socket now, on the caller's task, then spawns the task that reads
/// it, which `wait_for_device` leaves a missing interface to. Panics outside a
/// tokio runtime.
pub async fn open(sc: SocketCanOptions, options: CanOptions) -> Result<CanTask, CanError> {
    let config = Config {
        sc,
        kept: Arc::default(),
    };
    wslib_can::open::<SocketCan>(config, options).await
}

/// Why [`bitrates`] read no rates.
#[derive(Debug)]
#[non_exhaustive]
pub enum BitratesError {
    /// No interface has the name.
    Interface {
        interface: String,
        source: io::Error,
    },
    /// The netlink query failed; the source is socketcan's error.
    Netlink {
        interface: String,
        source: Box<dyn Error + Send + Sync>,
    },
}

impl fmt::Display for BitratesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Interface { interface, .. } => write!(f, "cannot find {interface}"),
            Self::Netlink { interface, .. } => write!(f, "cannot read {interface}'s rates"),
        }
    }
}

impl Error for BitratesError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Interface { source, .. } => Some(source),
            Self::Netlink { source, .. } => Some(&**source),
        }
    }
}

/// One netlink round trip; a netlink failure is `Err`, not `None`.
pub fn bitrates(interface: &str) -> Result<Bitrates, BitratesError> {
    let details = CanInterface::open(interface)
        .map_err(|e| BitratesError::Interface {
            interface: interface.to_owned(),
            source: e.into(),
        })?
        .details()
        .map_err(|e| BitratesError::Netlink {
            interface: interface.to_owned(),
            source: Box::new(e),
        })?;
    Ok(Bitrates {
        nominal: details.can.bit_timing.map(|t| t.bitrate),
        data: details.can.data_bit_timing.map(|t| t.bitrate),
    })
}

/// A CAN interface's health, `None` where the kernel reports none, as a vcan
/// reports no controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceHealth {
    pub state: Option<BusState>,
    /// How long after a bus-off the controller restarts itself; zero is never.
    pub restart_ms: Option<u32>,
    /// How many frames the transmit queue holds.
    pub tx_queue_len: u32,
    pub error_counters: Option<ErrorCounters>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BusState {
    ErrorActive,
    ErrorWarning,
    ErrorPassive,
    BusOff,
    Stopped,
    Sleeping,
}

/// The controller's transmit and receive error counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorCounters {
    pub tx: u16,
    pub rx: u16,
}

/// Why [`health`] read nothing.
#[derive(Debug)]
#[non_exhaustive]
pub enum HealthError {
    /// No interface has the name; a name that is not plain is `InvalidInput`.
    Interface {
        interface: String,
        source: io::Error,
    },
    NotCan {
        interface: String,
    },
    /// The netlink query failed; the source is socketcan's error.
    Netlink {
        interface: String,
        source: Box<dyn Error + Send + Sync>,
    },
    /// The source is the read's `io::Error`, or a `ParseIntError` for what it
    /// held.
    Sysfs {
        interface: String,
        source: Box<dyn Error + Send + Sync>,
    },
}

impl fmt::Display for HealthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Interface { interface, .. } => write!(f, "cannot find {interface}"),
            Self::NotCan { interface } => write!(f, "{interface} is not a CAN interface"),
            Self::Netlink { interface, .. } => write!(f, "cannot read {interface}'s bus state"),
            Self::Sysfs { interface, .. } => write!(f, "cannot read {interface} in sysfs"),
        }
    }
}

impl Error for HealthError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Interface { source, .. } => Some(source),
            Self::NotCan { .. } => None,
            Self::Netlink { source, .. } | Self::Sysfs { source, .. } => Some(&**source),
        }
    }
}

/// One netlink round trip and two sysfs reads.
pub fn health(interface: &str) -> Result<InterfaceHealth, HealthError> {
    let missing = |source| HealthError::Interface {
        interface: interface.to_owned(),
        source,
    };
    if matches!(interface, "" | "." | "..") || interface.contains('/') {
        return Err(missing(io::ErrorKind::InvalidInput.into()));
    }
    let can = CanInterface::open(interface).map_err(|e| missing(e.into()))?;
    let tx_queue_len = can_link(&Path::new("/sys/class/net").join(interface), interface)?;
    let details = can.details().map_err(|e| HealthError::Netlink {
        interface: interface.to_owned(),
        source: Box::new(e),
    })?;
    Ok(health_of(&details.can, tx_queue_len))
}

/// The transmit queue length in the interface's sysfs directory `dir`, once
/// its link type is CAN.
fn can_link(dir: &Path, interface: &str) -> Result<u32, HealthError> {
    fn read<N: FromStr<Err = ParseIntError>>(
        path: &Path,
    ) -> Result<N, Box<dyn Error + Send + Sync>> {
        Ok(fs::read_to_string(path)?.trim().parse()?)
    }
    let sysfs = |source| HealthError::Sysfs {
        interface: interface.to_owned(),
        source,
    };
    if read::<u16>(&dir.join("type")).map_err(sysfs)? != libc::ARPHRD_CAN {
        return Err(HealthError::NotCan {
            interface: interface.to_owned(),
        });
    }
    read(&dir.join("tx_queue_len")).map_err(sysfs)
}

fn health_of(can: &InterfaceCanParams, tx_queue_len: u32) -> InterfaceHealth {
    InterfaceHealth {
        state: can.state.map(|state| match state {
            CanState::ErrorActive => BusState::ErrorActive,
            CanState::ErrorWarning => BusState::ErrorWarning,
            CanState::ErrorPassive => BusState::ErrorPassive,
            CanState::BusOff => BusState::BusOff,
            CanState::Stopped => BusState::Stopped,
            CanState::Sleeping => BusState::Sleeping,
        }),
        restart_ms: can.restart_ms,
        tx_queue_len,
        error_counters: can.berr_counter.map(|counters| ErrorCounters {
            tx: counters.txerr,
            rx: counters.rxerr,
        }),
    }
}

const BATCH: usize = 64;
const WRITE_TIMEOUT: Duration = Duration::from_secs(1);

type Raw = AsyncFd<CanFdSocket>;
type Kept = Arc<Mutex<Option<Raw>>>;

struct Config {
    sc: SocketCanOptions,
    /// The socket a read error left open, for the reopen to retry.
    kept: Kept,
}

struct SocketCan {
    socket: Raw,
    fd: bool,
    kept: Kept,
    keep: bool,
    /// An error read after a batch's frames, for the next read.
    pending: Option<CanError>,
}

impl Device for SocketCan {
    type Config = Config;

    async fn open(config: &Config, options: &CanOptions) -> Result<(Self, DeviceInfo), CanError> {
        let kept = config.kept.lock().unwrap_or_else(|e| e.into_inner()).take();
        let socket = match kept {
            Some(socket) => socket,
            None => {
                bind(&config.sc.interface, options.own_frames).map_err(|source| CanError::Open {
                    device: config.sc.interface.clone(),
                    source,
                })?
            }
        };
        let device = Self {
            socket,
            fd: config.sc.fd,
            kept: config.kept.clone(),
            keep: false,
            pending: None,
        };
        let mut info = DeviceInfo::default();
        info.buses = Some(1);
        info.fd = config.sc.fd;
        Ok((device, info))
    }

    fn absent(error: &CanError) -> bool {
        matches!(error, CanError::Open { source, .. } if source.raw_os_error() == Some(libc::ENODEV))
    }

    fn limits(&self) -> Limits {
        Limits {
            fd: self.fd,
            brs: self.fd,
            rtr: true,
            buses: Some(1),
        }
    }

    async fn read(&mut self) -> Result<Vec<Received>, CanError> {
        if let Some(error) = self.pending.take() {
            return Err(error);
        }
        // A downed or deleted interface raises only EPOLLERR, which
        // `readable()` never wakes on.
        let mut guard = self
            .socket
            .ready(Interest::READABLE | Interest::ERROR)
            .await
            .map_err(CanError::Read)?;
        let mut received = Vec::new();
        for _ in 0..BATCH {
            let mut bytes = [0; FD_FRAME_BYTES];
            match guard.try_io(|socket| receive(socket.as_raw_fd(), &mut bytes)) {
                Ok(Ok((len, at, own))) => {
                    received.extend(incoming(&bytes[..len], at, own, self.fd))
                }
                Ok(Err(error)) => {
                    let error = self.lost(error);
                    if received.is_empty() {
                        return Err(error);
                    }
                    self.pending = Some(error);
                    break;
                }
                Err(_would_block) => break,
            }
        }
        Ok(received)
    }

    async fn write(&mut self, frame: &CanFrame) -> Result<(), WriteFailed> {
        let frame = outgoing(frame).ok_or(WriteFailed::Io(io::ErrorKind::InvalidInput.into()))?;
        let sent = (self.socket).async_io(Interest::WRITABLE, |socket| socket.write_frame(&frame));
        timeout(WRITE_TIMEOUT, sent)
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            .map_err(WriteFailed::Io)
    }

    async fn close(self) {
        if self.keep {
            *self.kept.lock().unwrap_or_else(|e| e.into_inner()) = Some(self.socket);
        }
    }
}

impl SocketCan {
    /// A gone interface takes a new socket, by name; any other error keeps
    /// this one.
    fn lost(&mut self, error: io::Error) -> CanError {
        match error.raw_os_error() {
            Some(libc::ENODEV | libc::ENXIO) => CanError::Closed,
            _ => {
                self.keep = true;
                CanError::Read(error)
            }
        }
    }
}

fn bind(interface: &str, own_frames: bool) -> io::Result<Raw> {
    let socket = CanFdSocket::open(interface)?;
    socket.set_nonblocking(true)?;
    socket.set_recv_timestamp(true)?;
    socket.set_recv_own_msgs(own_frames)?;
    // SAFETY: the `AsyncFd` owns `socket`, so its descriptor stays open and unchanged until drop.
    Ok(unsafe { AsyncFd::register(socket) }?)
}

/// Error frames are dropped, and FD frames unless `fd`.
fn incoming(bytes: &[u8], at: SystemTime, own: bool, fd: bool) -> Option<Received> {
    let raw = parse_frame(bytes)?;
    if raw.error || (raw.fd && !fd) {
        return None;
    }
    let mut frame = if raw.rtr {
        CanFrame::remote(0, raw.arb_id, raw.extended, raw.data.len() as u8)
    } else {
        CanFrame::data(0, raw.arb_id, raw.extended, raw.fd, raw.brs, raw.data)
    };
    frame.esi = raw.esi;
    Some(Received {
        frame,
        direction: if own { Direction::Tx } else { Direction::Rx },
        stamp: Stamp::Kernel(at),
        overflow: false,
    })
}

/// `None` for what `Limits` lets through but a frame can't hold: an RTR code
/// over 8.
fn outgoing(frame: &CanFrame) -> Option<CanAnyFrame> {
    let id: Id = if frame.extended {
        ExtendedId::new(frame.arb_id)?.into()
    } else {
        StandardId::new(u16::try_from(frame.arb_id).ok()?)?.into()
    };
    Some(if frame.rtr {
        CanRemoteFrame::new_remote(id, frame.dlc().into())?.into()
    } else if frame.fd {
        let mut fd = CanFdFrame::new(id, &frame.data)?;
        fd.set_brs(frame.brs);
        fd.into()
    } else {
        CanDataFrame::new(id, &frame.data)?.into()
    })
}

#[repr(C, align(8))]
struct Control([u8; 64]);

/// One `recvmsg` into `bytes`: its length, its `SO_TIMESTAMPNS`, and whether
/// the kernel marked it as this socket's own. A missing stamp is `InvalidData`,
/// as socketcan has it.
fn receive(fd: RawFd, bytes: &mut [u8]) -> io::Result<(usize, SystemTime, bool)> {
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut control = Control([0; 64]);
    // SAFETY: every pointer in `msg` outlives the call, and the cmsg walk stays
    // within the `msg_controllen` the kernel wrote back.
    unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = control.0.len() as _;
        let len = libc::recvmsg(fd, &mut msg, 0);
        if len < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut at = None;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_TIMESTAMPNS
            {
                let ts: libc::timespec = ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast());
                at = Some(kernel_time(ts.tv_sec, ts.tv_nsec));
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        let at = at.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "no SO_TIMESTAMPNS control message received",
            )
        })?;
        Ok((len as usize, at, msg.msg_flags & libc::MSG_CONFIRM != 0))
    }
}

#[allow(dead_code)]
fn futures_are_send(sc: SocketCanOptions) {
    fn is_send<T: Send>(_: &T) {}
    is_send(&open(sc, CanOptions::default()));
}

/// A kernel clock set before the epoch is clamped to it, as socketcan does.
/// `secs` is generic because naming `libc::time_t` is deprecated on musl.
fn kernel_time(secs: impl TryInto<u64>, nanos: libc::c_long) -> SystemTime {
    secs.try_into().map_or(UNIX_EPOCH, |secs| {
        UNIX_EPOCH + Duration::new(secs, nanos as u32)
    })
}

#[cfg(test)]
mod tests {
    use std::{
        net::UdpSocket,
        os::{fd::OwnedFd, unix::net::UnixDatagram},
    };

    use super::*;

    /// A device whose socket takes no more, the other end of it, and how many
    /// frames that holds.
    fn full() -> (SocketCan, UnixDatagram, usize) {
        let (socket, other_end) = UnixDatagram::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        other_end.set_nonblocking(true).unwrap();
        let held = (0..).take_while(|_| socket.send(b"queued").is_ok()).count();
        let socket = CanFdSocket::from(OwnedFd::from(socket));
        let device = SocketCan {
            // SAFETY: as in `bind`.
            socket: unsafe { AsyncFd::register(socket) }.unwrap(),
            fd: true,
            kept: Kept::default(),
            keep: false,
            pending: None,
        };
        (device, other_end, held)
    }

    fn drain(other_end: &UnixDatagram) -> usize {
        (0..)
            .take_while(|_| other_end.recv(&mut [0; FD_FRAME_BYTES]).is_ok())
            .count()
    }

    #[tokio::test]
    async fn a_send_a_full_socket_never_takes_times_out_and_is_never_sent() {
        let (mut device, other_end, held) = full();
        let frame = CanFrame::data(0, 0x10, false, false, false, vec![1]);
        let sent = timeout(Duration::from_secs(5), device.write(&frame))
            .await
            .expect("the write is still waiting after 5 s");
        assert!(
            matches!(&sent, Err(WriteFailed::Io(e)) if e.kind() == io::ErrorKind::TimedOut),
            "{sent:?}"
        );
        assert_eq!(drain(&other_end), held);

        device.write(&frame).await.unwrap();
        assert_eq!(drain(&other_end), 1);
    }

    /// The cmsg walk, on a socket any Linux can open: a UDP datagram to itself.
    #[test]
    fn a_datagram_comes_with_its_kernel_stamp() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let on: libc::c_int = 1;
        // SAFETY: a valid fd and an int option of the size given.
        let set = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_TIMESTAMPNS,
                ptr::from_ref(&on).cast(),
                mem::size_of_val(&on) as _,
            )
        };
        assert_eq!(set, 0);
        let before = SystemTime::now();
        socket
            .send_to(b"frame", socket.local_addr().unwrap())
            .unwrap();
        let mut bytes = [0; 16];
        let (len, at, own) = receive(socket.as_raw_fd(), &mut bytes).unwrap();
        assert_eq!(&bytes[..len], b"frame");
        assert!(at >= before - Duration::from_millis(1) && at <= SystemTime::now());
        assert!(!own);
    }

    #[test]
    fn only_a_missing_interface_is_absent() {
        let open = |errno| CanError::Open {
            device: "can0".into(),
            source: io::Error::from_raw_os_error(errno),
        };
        assert!(SocketCan::absent(&open(libc::ENODEV)));
        assert!(!SocketCan::absent(&open(libc::EACCES)));
        assert!(!SocketCan::absent(&CanError::Closed));
    }

    #[test]
    fn a_stamp_before_the_epoch_is_clamped_to_it() {
        assert_eq!(kernel_time(-5, 0), UNIX_EPOCH);
        assert_eq!(kernel_time(2, 7), UNIX_EPOCH + Duration::new(2, 7));
    }

    #[test]
    fn without_a_stamp_the_read_is_invalid_data() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.send_to(b"x", socket.local_addr().unwrap()).unwrap();
        let error = receive(socket.as_raw_fd(), &mut [0; 16]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn an_error_frame_and_an_unwanted_fd_frame_are_dropped() {
        use crate::{Frame, encode_frame};
        let at = SystemTime::now();
        let fd = encode_frame(&Frame::new(0x10, false, false, true, true, vec![1; 12]));
        assert!(incoming(&fd, at, false, false).is_none());
        let kept = incoming(&fd, at, true, true).unwrap();
        assert_eq!(
            kept.frame,
            CanFrame::data(0, 0x10, false, true, true, vec![1; 12])
        );
        assert_eq!(kept.direction, Direction::Tx);
        let error = Frame {
            error: true,
            ..Frame::new(0x10, false, false, false, false, vec![])
        };
        assert!(incoming(&encode_frame(&error), at, false, true).is_none());
    }

    #[test]
    fn an_fd_send_is_padded_to_a_length_code_and_keeps_its_brs() {
        let frame = outgoing(&CanFrame::data(0, 0x10, false, true, true, vec![7; 13])).unwrap();
        let CanAnyFrame::Fd(fd) = frame else {
            panic!("an FD frame");
        };
        assert_eq!(fd.data(), [&[7; 13][..], &[0; 3]].concat());
        assert!(fd.is_brs());
        let remote = outgoing(&CanFrame::remote(0, 0x10, false, 5)).unwrap();
        assert!(matches!(remote, CanAnyFrame::Remote(r) if r.dlc() == 5));
        assert!(outgoing(&CanFrame::remote(0, 0x10, false, 9)).is_none());
    }

    #[test]
    fn a_netlink_failure_names_the_interface_and_keeps_socketcans_error() {
        let failed = BitratesError::Netlink {
            interface: "can0".into(),
            source: Box::new(io::Error::from(io::ErrorKind::PermissionDenied)),
        };
        assert_eq!(failed.to_string(), "cannot read can0's rates");
        let cause = failed
            .source()
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap();
        assert_eq!(cause.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn each_kernel_bus_state_has_its_own() {
        let states = (0..6).map(|raw| {
            let can = InterfaceCanParams {
                state: Some(CanState::try_from(raw).unwrap()),
                ..InterfaceCanParams::default()
            };
            health_of(&can, 0).state.unwrap()
        });
        assert!(states.eq([
            BusState::ErrorActive,
            BusState::ErrorWarning,
            BusState::ErrorPassive,
            BusState::BusOff,
            BusState::Stopped,
            BusState::Sleeping,
        ]));
    }

    #[test]
    fn a_controller_reports_its_restart_and_error_counters_and_a_vcan_none() {
        let can = InterfaceCanParams {
            restart_ms: Some(100),
            berr_counter: Some(socketcan::nl::CanBerrCounter {
                txerr: 128,
                rxerr: 7,
            }),
            ..InterfaceCanParams::default()
        };
        let health = health_of(&can, 10);
        assert_eq!(health.restart_ms, Some(100));
        assert_eq!(
            health.error_counters,
            Some(ErrorCounters { tx: 128, rx: 7 })
        );
        assert_eq!(
            health_of(&InterfaceCanParams::default(), 10),
            InterfaceHealth {
                state: None,
                restart_ms: None,
                tx_queue_len: 10,
                error_counters: None,
            }
        );
    }

    #[test]
    fn the_queue_length_is_read_only_from_a_can_link() {
        let root = std::env::temp_dir().join(format!("wslib-can-socketcan-{}", std::process::id()));
        for (name, link_type, queue) in [
            ("can0", "280\n", "10\n"),
            ("lo", "772\n", "1000\n"),
            ("can1", "280\n", "many\n"),
        ] {
            fs::create_dir_all(root.join(name)).unwrap();
            fs::write(root.join(name).join("type"), link_type).unwrap();
            fs::write(root.join(name).join("tx_queue_len"), queue).unwrap();
        }
        let link = |name| can_link(&root.join(name), name);

        assert_eq!(link("can0").unwrap(), 10);
        let not_can = link("lo").unwrap_err();
        assert!(matches!(not_can, HealthError::NotCan { .. }), "{not_can:?}");
        assert_eq!(not_can.to_string(), "lo is not a CAN interface");
        let garbled = link("can1").unwrap_err();
        assert!(
            garbled.source().unwrap().is::<ParseIntError>(),
            "{garbled:?}"
        );
        let gone = link("can2").unwrap_err();
        assert_eq!(gone.to_string(), "cannot read can2 in sysfs");
        let cause = gone.source().unwrap().downcast_ref::<io::Error>().unwrap();
        assert_eq!(cause.kind(), io::ErrorKind::NotFound);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_name_that_is_not_plain_is_refused_before_any_path_is_built() {
        for name in ["", ".", "..", "../can0", "can0/../.."] {
            let refused = health(name).unwrap_err();
            assert!(
                matches!(&refused, HealthError::Interface { source, .. }
                    if source.kind() == io::ErrorKind::InvalidInput),
                "{name:?}: {refused:?}"
            );
        }
    }
}
