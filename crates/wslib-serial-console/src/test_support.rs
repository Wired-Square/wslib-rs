//! Fake ports for tests of code built on [`Monitors`], on any OS.

use std::{
    collections::{HashMap, VecDeque},
    io,
    sync::{Arc, Mutex, MutexGuard},
    time::SystemTime,
};

use tokio::sync::{mpsc, watch};
use wslib_serial::{SerialError, SerialEvent};

use crate::{
    MonitorOptions, Monitors, PortKey,
    monitor::{Opener, lock},
};

/// The reason a [`FakeDevice`] that [`fail_writes`](FakeDevice::fail_writes)
/// gives each write and control line it refuses.
pub const WRITES_REFUSED: &str = "the device stopped taking bytes";

/// Stops every port's monitor when dropped, so a test that fails doesn't
/// leave one holding its port.
pub struct StopReaders(pub Monitors);

impl Drop for StopReaders {
    fn drop(&mut self) {
        self.0.stop_all();
    }
}

/// Ports a test plugs in by path, each device opened once.
#[derive(Clone, Default)]
pub struct FakePorts(Arc<Mutex<Plugged>>);

#[derive(Default)]
struct Plugged {
    waiting: HashMap<String, VecDeque<Line>>,
    /// What each plugged-in device answers to, and its path.
    usb: HashMap<PortKey, String>,
    open: usize,
    most_open: usize,
    closes_held: watch::Sender<bool>,
}

/// What the monitor put on a fake device's line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wired {
    Bytes(Vec<u8>),
    Dtr(bool),
}

/// A device on a fake port. Dropping it unplugs it.
pub struct FakeDevice {
    reads: mpsc::UnboundedSender<SerialEvent>,
    wire: mpsc::UnboundedReceiver<Wired>,
    unplug: Option<(FakePorts, PortKey)>,
}

struct Line {
    events: mpsc::UnboundedReceiver<SerialEvent>,
    wire: mpsc::UnboundedSender<Wired>,
}

pub(crate) struct FakeLink {
    line: Line,
    closes_held: watch::Receiver<bool>,
    _open: Open,
}

struct Open(FakePorts);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.lock().open -= 1;
    }
}

impl FakePorts {
    pub fn monitors(&self, options: MonitorOptions) -> Monitors {
        Monitors::with_opener(options, Opener::Fake(self.clone()))
    }

    /// A device for the next open of `path`.
    pub fn plug(&self, path: &str) -> FakeDevice {
        self.plug_with(path, None)
    }

    /// A device for the next open of `path`, which `usb_serial` resolves to
    /// until the device is dropped.
    pub fn plug_usb(&self, path: &str, usb_serial: &str) -> FakeDevice {
        self.plug_as(path, PortKey::UsbSerial(usb_serial.to_owned()))
    }

    pub fn plug_as(&self, path: &str, key: PortKey) -> FakeDevice {
        self.lock().usb.insert(key.clone(), path.to_owned());
        self.plug_with(path, Some(key))
    }

    fn plug_with(&self, path: &str, key: Option<PortKey>) -> FakeDevice {
        let (reads, events) = mpsc::unbounded_channel();
        let (wire, wired) = mpsc::unbounded_channel();
        let _ = reads.send(SerialEvent::Connected);
        self.lock()
            .waiting
            .entry(path.to_owned())
            .or_default()
            .push_back(Line { events, wire });
        FakeDevice {
            reads,
            wire: wired,
            unplug: key.map(|key| (self.clone(), key)),
        }
    }

    pub(crate) fn resolve(&self, key: &PortKey) -> Option<String> {
        self.lock().usb.get(key).cloned()
    }

    pub(crate) fn open(&self, path: &str) -> Result<FakeLink, SerialError> {
        let mut plugged = self.lock();
        let line = plugged
            .waiting
            .get_mut(path)
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| SerialError::Open {
                path: path.to_owned(),
                source: io::ErrorKind::NotFound.into(),
            })?;
        plugged.open += 1;
        plugged.most_open = plugged.most_open.max(plugged.open);
        Ok(FakeLink {
            line,
            closes_held: plugged.closes_held.subscribe(),
            _open: Open(self.clone()),
        })
    }

    /// While `held`, the monitor's close of a line waits, as a slow driver's
    /// does, though its device already reads as closed.
    pub fn hold_closes(&self, held: bool) {
        self.lock().closes_held.send_replace(held);
    }

    /// The most lines the monitor has had open at once.
    pub fn most_open(&self) -> usize {
        self.lock().most_open
    }

    fn lock(&self) -> MutexGuard<'_, Plugged> {
        lock(&self.0)
    }
}

impl FakeDevice {
    /// Bytes from the device, as one read.
    pub fn send(&self, bytes: &[u8]) {
        let _ = self.reads.send(SerialEvent::Read {
            bytes: bytes.to_vec(),
            at: SystemTime::now(),
        });
    }

    /// Ends the line with `error`, as a read that failed would.
    pub fn lose(&self, error: SerialError) {
        let _ = self.reads.send(SerialEvent::Disconnected {
            error,
            consecutive: 1,
            retry_in: None,
        });
    }

    /// What the monitor next put on the line; `None` once it has closed the
    /// port.
    pub async fn next(&mut self) -> Option<Wired> {
        self.wire.recv().await
    }

    /// The bytes the monitor wrote, up to `len`, skipping control lines.
    pub async fn read(&mut self, len: usize) -> Vec<u8> {
        let mut got = Vec::new();
        while got.len() < len {
            match self.next().await {
                Some(Wired::Bytes(bytes)) => got.extend(bytes),
                Some(Wired::Dtr(_)) => {}
                None => break,
            }
        }
        got
    }

    /// True once the monitor has closed the port.
    pub fn is_closed(&self) -> bool {
        self.wire.is_closed()
    }

    /// Fails the monitor's writes and control lines from now on, as a device
    /// that stopped taking bytes would.
    pub fn fail_writes(&mut self) {
        self.wire.close();
    }
}

impl Drop for FakeDevice {
    fn drop(&mut self) {
        if let Some((ports, key)) = self.unplug.take() {
            ports.lock().usb.remove(&key);
        }
    }
}

impl FakeLink {
    pub(crate) async fn next_event(&mut self) -> Option<SerialEvent> {
        self.line.events.recv().await
    }

    pub(crate) async fn close(self) {
        let Self {
            line,
            mut closes_held,
            _open,
        } = self;
        drop(line);
        let _ = closes_held.wait_for(|held| !held).await;
    }

    pub(crate) fn write(&self, bytes: Vec<u8>) -> Result<(), SerialError> {
        self.put(Wired::Bytes(bytes))
    }

    pub(crate) fn set_dtr(&self, level: bool) -> Result<(), SerialError> {
        self.put(Wired::Dtr(level))
    }

    fn put(&self, wired: Wired) -> Result<(), SerialError> {
        self.line.wire.send(wired).map_err(|_| {
            SerialError::Write(io::Error::new(io::ErrorKind::BrokenPipe, WRITES_REFUSED))
        })
    }
}
