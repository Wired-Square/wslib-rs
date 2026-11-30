//! A serial port, read by a task on the ambient tokio runtime, which reopens
//! the line when it goes away and, with `write`, serves writes between reads.
//!
//! Read-only on Unix opens the path `O_RDONLY` and reads it through the
//! reactor; Windows, and read-write everywhere, go through serialport on the
//! blocking pool. The task yields each read's bytes unframed: framing is the
//! caller's.

use std::{io, time::Duration, time::SystemTime};

use tokio::{
    sync::mpsc,
    task::{JoinError, JoinHandle, spawn_blocking},
    time::{Instant, sleep_until},
};
use wslib_backoff::Backoff;

#[cfg(unix)]
use crate::ClaimError;
use crate::LineSettings;

#[cfg(any(windows, feature = "write"))]
mod blocking;
#[cfg(unix)]
mod unix;
#[cfg(feature = "write")]
mod writer;

#[cfg(feature = "write")]
pub use blocking::SerialPort;
#[cfg(feature = "write")]
use writer::{Job, Op};
#[cfg(feature = "write")]
pub use writer::{SerialWriter, WriteRefused};

/// How the port is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Access {
    #[default]
    ReadOnly,
    /// Through serialport, on every OS.
    #[cfg(feature = "write")]
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialOptions {
    pub access: Access,
    /// On Linux and macOS, claim the line: scan for processes already holding it
    /// (Linux only, as far as `/proc` can be read), take an exclusive `flock`,
    /// and set `TIOCEXCL`. A first open that finds a holder is refused at once with
    /// [`SerialError::Held`], and a reopen retries; so a host service that
    /// briefly opens new serial devices to probe them can refuse an open made
    /// while it probes. Windows always opens a port exclusively.
    pub exclusive: bool,
    /// The most one read returns.
    pub read_buffer: usize,
    /// The wait before the first reopen after a loss, doubling with each
    /// failed reopen up to `reopen_max`; `None` ends the task on the first loss.
    pub reopen: Option<Duration>,
    pub reopen_max: Duration,
    /// A port that isn't there at open is waited for, as after a loss, rather
    /// than returned; needs `reopen`.
    pub wait_for_device: bool,
    /// The event queue's bound. When it is full the task waits for the
    /// consumer, and still serves writes.
    pub events: usize,
    /// The write queue's bound, used with `write`.
    pub writes: usize,
}

impl Default for SerialOptions {
    fn default() -> Self {
        Self {
            access: Access::ReadOnly,
            exclusive: true,
            read_buffer: 4096,
            reopen: Some(Duration::from_secs(1)),
            reopen_max: Duration::from_secs(30),
            wait_for_device: false,
            events: 64,
            writes: 8,
        }
    }
}

#[derive(Debug)]
pub enum SerialEvent {
    /// The first event once the port is open, and the first after every
    /// reopen.
    Connected,
    /// One read's bytes, never empty, and the wall clock when the read returned.
    Read { bytes: Vec<u8>, at: SystemTime },
    /// `consecutive` counts failures since the last `Connected` or the start,
    /// the loss that ended it included. With `retry_in: None` this is the last
    /// event.
    Disconnected {
        error: SerialError,
        consecutive: u32,
        retry_in: Option<Duration>,
    },
}

/// Each reason is short and single-line, as `TransportError`'s are.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SerialError {
    #[error("cannot open {path}")]
    Open { path: String, source: io::Error },
    /// Another process holds the port; `pids` names those a scan saw, and is empty when the
    /// kernel refused the open because of a holder: its lock, its exclusive flag, `EBUSY` from
    /// the open, or a line discipline it attached.
    #[error("{path} is held by another process")]
    Held { path: String, pids: Vec<u32> },
    /// Who holds the port could not be checked, so an exclusive open was refused.
    #[error("cannot tell who holds {path}")]
    Unchecked { path: String, source: io::Error },
    #[error("{0} baud is not supported")]
    UnsupportedBaud(u32),
    #[error("invalid line settings: {0:?}")]
    InvalidSettings(LineSettings),
    /// The read returned zero: the line went away.
    #[error("line closed")]
    Closed,
    #[error("read failed")]
    Read(#[source] io::Error),
    /// A write, or a DTR or RTS change, failed.
    #[error("write failed")]
    Write(#[source] io::Error),
    /// A blocking call on the port panicked.
    #[error("a blocking call on the port panicked")]
    Panicked,
    /// The runtime cancelled a blocking call on the port before it ran.
    #[error("a blocking call on the port was cancelled")]
    Cancelled,
}

/// Owns the task: dropping it stops the task and closes the port.
pub struct SerialTask {
    events: mpsc::Receiver<SerialEvent>,
    /// `None` on a read-only port.
    #[cfg_attr(not(feature = "write"), allow(dead_code))]
    jobs: Option<mpsc::Sender<Job>>,
    handle: JoinHandle<()>,
}

/// Opens the port now, on the caller's task, then spawns the task that reads
/// it, which `wait_for_device` leaves a missing port to. With `exclusive` on
/// Linux the open scans every process's open descriptors for a holder of the
/// line, and blocks the caller for as long as that takes; a reopen runs on the
/// blocking pool. Panics outside a tokio runtime.
pub fn open(
    path: impl Into<String>,
    line: LineSettings,
    options: SerialOptions,
) -> Result<SerialTask, SerialError> {
    let path = path.into();
    let waits = options.wait_for_device && options.reopen.is_some();
    let first = match Port::open(&path, line, &options) {
        Err(error) if !(waits && error.absent()) => return Err(error),
        first => first,
    };
    let (events, event_rx) = mpsc::channel(options.events.max(1));
    let (jobs, job_rx) = mpsc::channel(options.writes.max(1));
    let writable = options.access != Access::ReadOnly;
    let task = Task {
        path,
        line,
        backoff: Backoff::new(options.reopen.unwrap_or_default(), options.reopen_max),
        options,
        events,
        jobs: job_rx,
        failures: 0,
    };
    Ok(SerialTask {
        events: event_rx,
        jobs: writable.then_some(jobs),
        handle: tokio::spawn(task.run(first)),
    })
}

impl SerialTask {
    /// `None` once the task has ended.
    pub async fn next_event(&mut self) -> Option<SerialEvent> {
        self.events.recv().await
    }

    /// Lets a write in flight finish, answers queued writes `Stopped`, and
    /// returns once the port is closed.
    pub async fn stop(mut self) {
        self.events.close();
        let _ = (&mut self.handle).await;
    }

    #[cfg(feature = "write")]
    pub fn writer(&self) -> SerialWriter {
        SerialWriter::new(self.jobs.clone())
    }
}

impl Drop for SerialTask {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[cfg(unix)]
impl From<ClaimError> for SerialError {
    fn from(error: ClaimError) -> Self {
        match error {
            ClaimError::Held { path, pids } => Self::Held { path, pids },
            ClaimError::Unchecked { path, source } => Self::Unchecked { path, source },
            ClaimError::Open { path, source } => Self::Open { path, source },
            ClaimError::UnsupportedBaud(baud) => Self::UnsupportedBaud(baud),
            ClaimError::InvalidSettings { settings, .. } => Self::InvalidSettings(settings),
        }
    }
}

impl SerialError {
    /// ENOENT or ENODEV: no port at the path.
    fn absent(&self) -> bool {
        let Self::Open { source, .. } = self else {
            return false;
        };
        #[cfg(unix)]
        if source.raw_os_error() == Some(libc::ENODEV) {
            return true;
        }
        source.kind() == io::ErrorKind::NotFound
    }
}

fn finished<T>(joined: Result<T, JoinError>) -> Result<T, SerialError> {
    joined.map_err(|e| {
        if e.is_panic() {
            SerialError::Panicked
        } else {
            SerialError::Cancelled
        }
    })
}

enum Port {
    #[cfg(unix)]
    Termios(unix::Port),
    #[cfg(any(windows, feature = "write"))]
    Serialport(blocking::SerialPort),
}

impl Port {
    fn open(path: &str, line: LineSettings, options: &SerialOptions) -> Result<Self, SerialError> {
        match options.access {
            #[cfg(unix)]
            Access::ReadOnly => unix::Port::open(path, line, options).map(Self::Termios),
            #[cfg(windows)]
            Access::ReadOnly => {
                blocking::SerialPort::open(path, line, options).map(Self::Serialport)
            }
            #[cfg(feature = "write")]
            Access::ReadWrite => {
                blocking::SerialPort::open(path, line, options).map(Self::Serialport)
            }
        }
    }

    /// Cancel-safe.
    async fn read(&mut self) -> Result<Vec<u8>, SerialError> {
        match self {
            #[cfg(unix)]
            Self::Termios(port) => port.read().await,
            #[cfg(any(windows, feature = "write"))]
            Self::Serialport(port) => port.read().await,
        }
    }

    #[cfg(feature = "write")]
    async fn run(&mut self, op: Op) -> Result<(), SerialError> {
        match (self, op) {
            #[cfg(unix)]
            (Self::Termios(_), _) => Err(SerialError::Write(io::ErrorKind::Unsupported.into())),
            (Self::Serialport(port), Op::Write(mut bytes)) => port.write(&mut bytes).await,
            (Self::Serialport(port), Op::Dtr(level)) => port.set_dtr(level).await,
            (Self::Serialport(port), Op::Rts(level)) => port.set_rts(level).await,
        }
    }

    async fn close(self) {
        match self {
            #[cfg(unix)]
            Self::Termios(port) => port.close().await,
            #[cfg(any(windows, feature = "write"))]
            Self::Serialport(port) => port.close().await,
        }
    }
}

#[cfg(not(feature = "write"))]
enum Job {}

#[cfg(not(feature = "write"))]
impl Job {
    async fn run(self, _: Option<&mut Port>) {
        match self {}
    }
}

struct Task {
    path: String,
    line: LineSettings,
    options: SerialOptions,
    backoff: Backoff,
    events: mpsc::Sender<SerialEvent>,
    jobs: mpsc::Receiver<Job>,
    failures: u32,
}

impl Task {
    async fn run(mut self, first: Result<Port, SerialError>) {
        let mut opened = match first {
            Ok(port) => Some(port),
            Err(error) => self.reopen(error).await,
        };
        while let Some(mut port) = opened {
            let loss = if self.emit(SerialEvent::Connected, Some(&mut port)).await {
                self.read_until_lost(&mut port).await
            } else {
                None
            };
            port.close().await;
            let Some(error) = loss else { return };
            opened = self.reopen(error).await;
        }
    }

    /// `None` once the consumer has closed the queue.
    async fn read_until_lost(&mut self, port: &mut Port) -> Option<SerialError> {
        loop {
            let read = tokio::select! {
                biased;
                () = self.events.closed() => return None,
                Some(job) = self.jobs.recv() => {
                    job.run(Some(port)).await;
                    continue;
                }
                read = port.read() => read,
            };
            match read {
                Ok(bytes) => {
                    let at = SystemTime::now();
                    if !self.emit(SerialEvent::Read { bytes, at }, Some(port)).await {
                        return None;
                    }
                }
                Err(error) => return Some(error),
            }
        }
    }

    async fn reopen(&mut self, mut error: SerialError) -> Option<Port> {
        loop {
            self.failures = self.failures.saturating_add(1);
            let retry_in = self.options.reopen.map(|_| self.backoff.next());
            let disconnected = SerialEvent::Disconnected {
                error,
                consecutive: self.failures,
                retry_in,
            };
            if !self.emit(disconnected, None).await {
                return None;
            }
            let until = Instant::now() + retry_in?;
            loop {
                tokio::select! {
                    biased;
                    () = self.events.closed() => return None,
                    Some(job) = self.jobs.recv() => job.run(None).await,
                    () = sleep_until(until) => break,
                }
            }
            match self.open_off_thread().await {
                Ok(port) => {
                    self.failures = 0;
                    self.backoff.reset();
                    return Some(port);
                }
                Err(e) => error = e,
            }
        }
    }

    async fn open_off_thread(&self) -> Result<Port, SerialError> {
        let (path, line, options) = (self.path.clone(), self.line, self.options.clone());
        finished(spawn_blocking(move || Port::open(&path, line, &options)).await)?
    }

    /// Waits for room in the queue, serving writes meanwhile; false once the
    /// consumer has closed it. With no port the line is down.
    async fn emit(&mut self, event: SerialEvent, mut port: Option<&mut Port>) -> bool {
        loop {
            tokio::select! {
                biased;
                permit = self.events.reserve() => {
                    return permit.map(|permit| permit.send(event)).is_ok();
                }
                Some(job) = self.jobs.recv() => job.run(port.as_deref_mut()).await,
            }
        }
    }
}

#[allow(dead_code)]
fn futures_are_send(mut task: SerialTask) {
    fn is_send<T: Send>(_: &T) {}
    is_send(&task.next_event());
    is_send(&task);
    is_send(&task.stop());
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc as std_mpsc;

    use tokio::runtime::Builder;

    use super::*;
    #[cfg(unix)]
    use crate::InvalidLineSettings;
    #[cfg(any(unix, feature = "write"))]
    use crate::Parity;

    #[cfg(any(unix, feature = "write"))]
    fn line(data_bits: u8, stop_bits: u8) -> LineSettings {
        LineSettings {
            baud: 9600,
            data_bits,
            parity: Parity::None,
            stop_bits,
        }
    }

    fn panicked<T: Send + 'static>() -> Result<T, JoinError> {
        Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                spawn_blocking(|| -> T { panic!("a blocking call panicked") }).await
            })
    }

    fn cancelled() -> Result<(), JoinError> {
        let runtime = Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let (release, held) = std_mpsc::channel::<()>();
            let busy = spawn_blocking(move || held.recv());
            let queued = spawn_blocking(|| ());
            queued.abort();
            release.send(()).unwrap();
            busy.await.unwrap().unwrap();
            queued.await
        })
    }

    #[test]
    fn a_blocking_call_that_panicked_is_panicked_and_one_cancelled_is_cancelled() {
        assert!(matches!(
            finished(panicked::<()>()),
            Err(SerialError::Panicked)
        ));
        let cancelled = finished(cancelled());
        assert!(
            matches!(cancelled, Err(SerialError::Cancelled)),
            "{cancelled:?}"
        );
    }

    #[test]
    fn a_blocking_call_that_returned_is_its_result() {
        let runtime = Builder::new_current_thread().build().unwrap();
        let joined = runtime.block_on(async { spawn_blocking(|| 1).await });
        assert_eq!(finished(joined).unwrap(), 1);
    }

    #[test]
    fn the_defaults_are_a_read_only_exclusive_port_reopened_from_one_second() {
        let options = SerialOptions::default();
        assert_eq!(options.access, Access::ReadOnly);
        assert!(options.exclusive);
        assert_eq!(options.read_buffer, 4096);
        assert_eq!(options.reopen, Some(Duration::from_secs(1)));
        assert_eq!(options.reopen_max, Duration::from_secs(30));
        assert!(!options.wait_for_device);
        assert_eq!(options.events, 64);
        assert_eq!(options.writes, 8);
    }

    #[test]
    fn only_a_missing_port_is_absent() {
        let open = |source| SerialError::Open {
            path: "/dev/ttyUSB0".into(),
            source,
        };
        assert!(open(io::ErrorKind::NotFound.into()).absent());
        #[cfg(unix)]
        assert!(open(io::Error::from_raw_os_error(libc::ENODEV)).absent());
        assert!(!open(io::ErrorKind::PermissionDenied.into()).absent());
        assert!(!SerialError::Closed.absent());
        let held = SerialError::Held {
            path: "/dev/ttyUSB0".into(),
            pids: vec![1],
        };
        assert!(!held.absent());
        let unchecked = SerialError::Unchecked {
            path: "/dev/ttyUSB0".into(),
            source: io::ErrorKind::NotFound.into(),
        };
        assert!(!unchecked.absent());
    }

    #[cfg(unix)]
    #[test]
    fn a_claim_error_becomes_the_serial_error_of_the_same_kind() {
        const PATH: &str = "/dev/ttyUSB0";
        const HOLDER: u32 = 4242;
        const BAUD: u32 = 12_345;

        let held = SerialError::from(ClaimError::Held {
            path: PATH.into(),
            pids: vec![HOLDER],
        });
        assert!(
            matches!(&held, SerialError::Held { path, pids } if path == PATH && *pids == [HOLDER]),
            "{held:?}"
        );
        assert_eq!(
            held.to_string(),
            format!("{PATH} is held by another process")
        );
        let opened = SerialError::from(ClaimError::Open {
            path: PATH.into(),
            source: io::ErrorKind::PermissionDenied.into(),
        });
        assert!(
            matches!(&opened, SerialError::Open { path, source } if path == PATH && source.kind() == io::ErrorKind::PermissionDenied),
            "{opened:?}"
        );
        let unchecked = SerialError::from(ClaimError::Unchecked {
            path: PATH.into(),
            source: io::Error::from_raw_os_error(libc::ENOSYS),
        });
        assert!(
            matches!(&unchecked, SerialError::Unchecked { path, source } if path == PATH && source.raw_os_error() == Some(libc::ENOSYS)),
            "{unchecked:?}"
        );
        assert_eq!(
            unchecked.to_string(),
            format!("cannot tell who holds {PATH}")
        );
        let baud = SerialError::from(ClaimError::UnsupportedBaud(BAUD));
        assert!(
            matches!(baud, SerialError::UnsupportedBaud(BAUD)),
            "{baud:?}"
        );
        const BAD_DATA_BITS: u8 = 9;
        let bad = line(BAD_DATA_BITS, 1);
        let invalid = SerialError::from(ClaimError::InvalidSettings {
            settings: bad,
            source: InvalidLineSettings::DataBits(BAD_DATA_BITS),
        });
        assert!(
            matches!(invalid, SerialError::InvalidSettings(l) if l == bad),
            "{invalid:?}"
        );
    }

    #[test]
    fn an_open_or_read_failure_names_only_its_own_layer_and_keeps_its_cause() {
        let cause = |error: &SerialError| {
            std::error::Error::source(error)
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap()
                .kind()
        };
        let open = SerialError::Open {
            path: "/dev/ttyUSB0".into(),
            source: io::ErrorKind::PermissionDenied.into(),
        };
        assert_eq!(open.to_string(), "cannot open /dev/ttyUSB0");
        assert_eq!(cause(&open), io::ErrorKind::PermissionDenied);
        let read = SerialError::Read(io::ErrorKind::BrokenPipe.into());
        assert_eq!(read.to_string(), "read failed");
        assert_eq!(cause(&read), io::ErrorKind::BrokenPipe);
    }

    #[cfg(feature = "write")]
    #[tokio::test]
    async fn a_read_that_panicked_is_a_disconnect_and_the_port_is_reopened() {
        const MISSING: &str = "/nonexistent/wslib-serial";
        const REOPEN: Duration = Duration::from_millis(10);
        let options = SerialOptions {
            access: Access::ReadWrite,
            reopen: Some(REOPEN),
            ..SerialOptions::default()
        };
        let (events, mut event_rx) = mpsc::channel(options.events);
        let (_jobs, job_rx) = mpsc::channel(options.writes);
        let task = Task {
            path: MISSING.into(),
            line: line(8, 1),
            backoff: Backoff::new(REOPEN, options.reopen_max),
            options,
            events,
            jobs: job_rx,
            failures: 0,
        };
        let running = tokio::spawn(task.run(Ok(Port::Serialport(blocking::tests::panicking()))));
        assert!(matches!(
            event_rx.recv().await,
            Some(SerialEvent::Connected)
        ));
        let lost = event_rx.recv().await;
        assert!(
            matches!(
                lost,
                Some(SerialEvent::Disconnected {
                    error: SerialError::Panicked,
                    consecutive: 1,
                    retry_in: Some(_),
                })
            ),
            "{lost:?}"
        );
        let reopened = event_rx.recv().await;
        assert!(
            matches!(
                &reopened,
                Some(SerialEvent::Disconnected {
                    error: SerialError::Open { path, .. },
                    consecutive: 2,
                    ..
                }) if path == MISSING
            ),
            "{reopened:?}"
        );
        running.abort();
    }
}
