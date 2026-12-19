use std::cell::Cell;
use std::error::Error;
use std::fmt;
use std::ops::Range;
use std::thread;
use std::time::{Duration, Instant};

use dfu_core::functional_descriptor::FunctionalDescriptor;
use dfu_core::memory_layout::mem;
use dfu_core::{DfuIo, DfuProtocol, DfuSansIo, State, download, get_status};

const CLASS_INTERFACE: u8 = 0x21;
const DIRECTION_MASK: u8 = 0x80;
const GETSTATUS_LENGTH: usize = 6;
const GETSTATE_LENGTH: usize = 1;
const POLL_TIMEOUT_HIGH_BYTE: u8 = 0;
const UNUSED_VALUE: u16 = 0;
const DFUSE_COMMAND_BLOCK: u16 = 0;
const DFUSE_LEAVE_BLOCK: u16 = 2;
const DFUSE_SET_ADDRESS: u8 = 0x21;

/// A DFU 1.1 class request, by its `bRequest` code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DfuRequest {
    Detach = 0,
    Dnload = 1,
    Upload = 2,
    GetStatus = 3,
    ClrStatus = 4,
    GetState = 5,
    Abort = 6,
}

impl DfuRequest {
    const ALL: [Self; 7] = [
        Self::Detach,
        Self::Dnload,
        Self::Upload,
        Self::GetStatus,
        Self::ClrStatus,
        Self::GetState,
        Self::Abort,
    ];

    fn from_setup(request_type: u8, request: u8) -> Option<Self> {
        if request_type & !DIRECTION_MASK != CLASS_INTERFACE {
            return None;
        }
        Self::ALL.into_iter().find(|r| *r as u8 == request)
    }

    fn reply_length(self) -> Option<usize> {
        match self {
            Self::GetStatus => Some(GETSTATUS_LENGTH),
            Self::GetState => Some(GETSTATE_LENGTH),
            _ => None,
        }
    }
}

impl fmt::Display for DfuRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Detach => "DFU_DETACH",
            Self::Dnload => "DFU_DNLOAD",
            Self::Upload => "DFU_UPLOAD",
            Self::GetStatus => "DFU_GETSTATUS",
            Self::ClrStatus => "DFU_CLRSTATUS",
            Self::GetState => "DFU_GETSTATE",
            Self::Abort => "DFU_ABORT",
        })
    }
}

/// A device state from DFU 1.1 section 6.1.2, by its `bState` code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DfuState {
    AppIdle,
    AppDetach,
    DfuIdle,
    DfuDnloadSync,
    DfuDnbusy,
    DfuDnloadIdle,
    DfuManifestSync,
    DfuManifest,
    DfuManifestWaitReset,
    DfuUploadIdle,
    DfuError,
    /// A code the specification does not define.
    Other(u8),
}

impl DfuState {
    const BY_CODE: [Self; 11] = [
        Self::AppIdle,
        Self::AppDetach,
        Self::DfuIdle,
        Self::DfuDnloadSync,
        Self::DfuDnbusy,
        Self::DfuDnloadIdle,
        Self::DfuManifestSync,
        Self::DfuManifest,
        Self::DfuManifestWaitReset,
        Self::DfuUploadIdle,
        Self::DfuError,
    ];
}

impl From<u8> for DfuState {
    fn from(code: u8) -> Self {
        Self::BY_CODE
            .get(usize::from(code))
            .copied()
            .unwrap_or(Self::Other(code))
    }
}

impl fmt::Display for DfuState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AppIdle => "appIDLE",
            Self::AppDetach => "appDETACH",
            Self::DfuIdle => "dfuIDLE",
            Self::DfuDnloadSync => "dfuDNLOAD-SYNC",
            Self::DfuDnbusy => "dfuDNBUSY",
            Self::DfuDnloadIdle => "dfuDNLOAD-IDLE",
            Self::DfuManifestSync => "dfuMANIFEST-SYNC",
            Self::DfuManifest => "dfuMANIFEST",
            Self::DfuManifestWaitReset => "dfuMANIFEST-WAIT-RESET",
            Self::DfuUploadIdle => "dfuUPLOAD-IDLE",
            Self::DfuError => "dfuERROR",
            Self::Other(code) => return write!(f, "state {code}"),
        })
    }
}

/// A device status from DFU 1.1 section 6.1.2, by its `bStatus` code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DfuStatus {
    Ok,
    ErrTarget,
    ErrFile,
    ErrWrite,
    ErrErase,
    ErrCheckErased,
    ErrProg,
    ErrVerify,
    ErrAddress,
    ErrNotdone,
    ErrFirmware,
    ErrVendor,
    ErrUsbr,
    ErrPor,
    ErrUnknown,
    ErrStalledpkt,
    /// A code the specification does not define.
    Other(u8),
}

impl DfuStatus {
    const BY_CODE: [Self; 16] = [
        Self::Ok,
        Self::ErrTarget,
        Self::ErrFile,
        Self::ErrWrite,
        Self::ErrErase,
        Self::ErrCheckErased,
        Self::ErrProg,
        Self::ErrVerify,
        Self::ErrAddress,
        Self::ErrNotdone,
        Self::ErrFirmware,
        Self::ErrVendor,
        Self::ErrUsbr,
        Self::ErrPor,
        Self::ErrUnknown,
        Self::ErrStalledpkt,
    ];
}

impl From<u8> for DfuStatus {
    fn from(code: u8) -> Self {
        Self::BY_CODE
            .get(usize::from(code))
            .copied()
            .unwrap_or(Self::Other(code))
    }
}

impl fmt::Display for DfuStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ok => "OK",
            Self::ErrTarget => "errTARGET",
            Self::ErrFile => "errFILE",
            Self::ErrWrite => "errWRITE",
            Self::ErrErase => "errERASE",
            Self::ErrCheckErased => "errCHECK_ERASED",
            Self::ErrProg => "errPROG",
            Self::ErrVerify => "errVERIFY",
            Self::ErrAddress => "errADDRESS",
            Self::ErrNotdone => "errNOTDONE",
            Self::ErrFirmware => "errFIRMWARE",
            Self::ErrVendor => "errVENDOR",
            Self::ErrUsbr => "errUSBR",
            Self::ErrPor => "errPOR",
            Self::ErrUnknown => "errUNKNOWN",
            Self::ErrStalledpkt => "errSTALLEDPKT",
            Self::Other(code) => return write!(f, "status {code}"),
        })
    }
}

/// A device's state after a failed download, and its status when it was in dfuERROR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceStatus {
    /// From DFU_GETSTATE, read only after a failure. A device in dfuDNBUSY or
    /// a manifestation state may report the sync state instead, and one that
    /// is not manifestation tolerant may move on from dfuMANIFEST.
    pub state: DfuState,
    /// From DFU_GETSTATUS, read only in dfuERROR, where it leaves the state
    /// alone; `None` in any other state or when that read failed.
    pub status: Option<DfuStatus>,
}

/// How far a DFU download got before it failed, and the device's state
/// afterwards; the USB or DFU protocol error is the `source()`.
///
/// `request` is the last request sent: a device that accepts a block and then
/// reports an error fails on the DFU_GETSTATUS after it, and `status_after`
/// carries the cause.
#[derive(Debug)]
pub struct DownloadFailure {
    /// The last DFU request sent, `None` if none was.
    pub request: Option<DfuRequest>,
    /// The `wValue` of the last DFU_DNLOAD that carried image data, `None`
    /// before the first; the final zero-length DFU_DNLOAD does not change it.
    pub block: Option<u16>,
    /// Image bytes the device accepted.
    pub offset: u64,
    /// The device's `wTransferSize`.
    pub transfer_size: u16,
    /// The device's state read once after the failure, or why that read failed.
    pub status_after: Result<DeviceStatus, Box<dyn Error + Send + Sync>>,
    source: Box<dyn Error + Send + Sync>,
}

impl fmt::Display for DownloadFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.block {
            Some(block) => write!(
                f,
                "last image block {block}, {} bytes accepted",
                self.offset
            )?,
            None => f.write_str("no image block sent")?,
        }
        write!(f, ", transfer size {}", self.transfer_size)?;
        match self.request {
            Some(request) => write!(f, "; last request {request}")?,
            None => f.write_str("; no DFU request sent")?,
        }
        match &self.status_after {
            Ok(DeviceStatus {
                state,
                status: Some(status),
            }) => write!(f, "; the device was then in {state} with status {status}"),
            Ok(DeviceStatus {
                state: state @ DfuState::DfuError,
                status: None,
            }) => write!(f, "; the device was then in {state}, its status unreadable"),
            Ok(DeviceStatus {
                state,
                status: None,
            }) => write!(f, "; the device was then in {state}"),
            Err(_) => f.write_str("; the device's state could not be read afterwards"),
        }
    }
}

impl Error for DownloadFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.source)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Reached {
    request: Option<DfuRequest>,
    block: Option<u16>,
    offset: u64,
}

pub(super) struct ExactLength<IO> {
    inner: IO,
    reached: Cell<Reached>,
}

impl<IO: DfuIo> ExactLength<IO> {
    pub(super) fn new(inner: IO) -> Self {
        Self {
            inner,
            reached: Cell::default(),
        }
    }

    fn note(&self, request_type: u8, request: u8) -> Option<DfuRequest> {
        let request = DfuRequest::from_setup(request_type, request);
        let mut reached = self.reached.get();
        reached.request = request;
        self.reached.set(reached);
        request
    }

    fn carries_image(&self, value: u16, data: &[u8]) -> bool {
        !data.is_empty()
            && (!matches!(self.inner.protocol(), DfuProtocol::Dfuse { .. })
                || value != DFUSE_COMMAND_BLOCK)
    }
}

impl<IO: DfuIo<Read = usize, Write = usize>> ExactLength<IO> {
    fn read_reply<const N: usize>(&self, request: DfuRequest) -> Result<[u8; N], IO::Error> {
        let mut reply = [0; N];
        let read = self.read_control(CLASS_INTERFACE, request as u8, UNUSED_VALUE, &mut reply)?;
        if read < N {
            return Err(dfu_core::Error::ResponseTooShort {
                got: read,
                expected: N,
            }
            .into());
        }
        Ok(reply)
    }

    fn get_status(&self) -> Result<StatusReply, IO::Error> {
        let [status, poll_low, poll_middle, poll_high, state, _] =
            self.read_reply::<GETSTATUS_LENGTH>(DfuRequest::GetStatus)?;
        Ok(StatusReply {
            status: DfuStatus::from(status),
            poll_timeout: Duration::from_millis(u64::from(u32::from_le_bytes([
                poll_low,
                poll_middle,
                poll_high,
                POLL_TIMEOUT_HIGH_BYTE,
            ]))),
            state,
        })
    }

    fn get_state(&self) -> Result<DfuState, IO::Error> {
        let [state] = self.read_reply::<GETSTATE_LENGTH>(DfuRequest::GetState)?;
        Ok(DfuState::from(state))
    }

    fn status_after(&self) -> Result<DeviceStatus, IO::Error> {
        let state = self.get_state()?;
        let status = match state {
            DfuState::DfuError => self.get_status().ok().map(|reply| reply.status),
            _ => None,
        };
        Ok(DeviceStatus { state, status })
    }

    fn abort_unfinished(&self, limit: Duration) -> Result<(), IO::Error> {
        let started = Instant::now();
        loop {
            let reply = self.get_status()?;
            match DfuState::from(reply.state) {
                DfuState::DfuDnloadIdle | DfuState::DfuUploadIdle => {
                    self.write_control(
                        CLASS_INTERFACE,
                        DfuRequest::Abort as u8,
                        UNUSED_VALUE,
                        &[],
                    )?;
                    return Ok(());
                }
                DfuState::DfuDnloadSync
                | DfuState::DfuDnbusy
                | DfuState::DfuManifestSync
                | DfuState::DfuManifest => {
                    let waited = started.elapsed();
                    if waited >= limit {
                        return Err(dfu_core::Error::InvalidState {
                            got: dfu_core::State::from(reply.state),
                            expected: dfu_core::State::DfuIdle,
                        }
                        .into());
                    }
                    thread::sleep(reply.poll_timeout.min(limit - waited));
                }
                _ => return Ok(()),
            }
        }
    }
}

struct StatusReply {
    status: DfuStatus,
    poll_timeout: Duration,
    state: u8,
}

impl<IO> ExactLength<IO>
where
    IO: DfuIo<Read = usize, Write = usize>,
    IO::Error: Error + Send + Sync + 'static,
{
    pub(super) fn failure(&self, source: IO::Error) -> DownloadFailure {
        let reached = self.reached.get();
        DownloadFailure {
            request: reached.request,
            block: reached.block,
            offset: reached.offset,
            transfer_size: self.inner.functional_descriptor().transfer_size,
            status_after: self.status_after().map_err(|e| Box::new(e) as _),
            source: Box::new(source),
        }
    }
}

impl<IO: DfuIo<Read = usize, Write = usize>> DfuIo for ExactLength<IO> {
    type Read = usize;
    type Write = usize;
    type Reset = IO::Reset;
    type Error = IO::Error;
    type MemoryLayout = IO::MemoryLayout;

    fn read_control(
        &self,
        request_type: u8,
        request: u8,
        value: u16,
        buffer: &mut [u8],
    ) -> Result<usize, IO::Error> {
        let length = self
            .note(request_type, request)
            .and_then(DfuRequest::reply_length)
            .map_or(buffer.len(), |n| n.min(buffer.len()));
        self.inner
            .read_control(request_type, request, value, &mut buffer[..length])
    }

    fn write_control(
        &self,
        request_type: u8,
        request: u8,
        value: u16,
        buffer: &[u8],
    ) -> Result<usize, IO::Error> {
        let image = self.note(request_type, request) == Some(DfuRequest::Dnload)
            && self.carries_image(value, buffer);
        if image {
            let mut reached = self.reached.get();
            reached.block = Some(value);
            self.reached.set(reached);
        }
        let written = self
            .inner
            .write_control(request_type, request, value, buffer)?;
        if image {
            let mut reached = self.reached.get();
            reached.offset += written as u64;
            self.reached.set(reached);
        }
        Ok(written)
    }

    fn usb_reset(&self) -> Result<IO::Reset, IO::Error> {
        self.inner.usb_reset()
    }

    fn protocol(&self) -> &DfuProtocol<IO::MemoryLayout> {
        self.inner.protocol()
    }

    fn functional_descriptor(&self) -> &FunctionalDescriptor {
        self.inner.functional_descriptor()
    }
}

pub(super) fn download<IO>(
    io: &ExactLength<IO>,
    image: &[u8],
    address: Option<u32>,
    settle_limit: Duration,
    mut on_chunk: impl FnMut(usize),
) -> Result<(), IO::Error>
where
    IO: DfuIo<Read = usize, Write = usize, Reset = ()>,
{
    io.abort_unfinished(settle_limit)?;
    let mut dfu = DfuSansIo::new(*io.functional_descriptor());
    if let Some(address) = address {
        dfu.set_address(address);
    }
    write_image(io, &dfu, io.protocol(), image, End::Manifest, &mut on_chunk)
}

/// Writes each `(address, image)` to a DfuSe device, then leaves DFU once
/// to the lowest address.
pub(super) fn download_segments<IO>(
    io: &ExactLength<IO>,
    segments: &[(u32, &[u8])],
    settle_limit: Duration,
    mut on_chunk: impl FnMut(usize),
) -> Result<(), IO::Error>
where
    IO: DfuIo<Read = usize, Write = usize, Reset = ()>,
{
    let DfuProtocol::Dfuse {
        address: base,
        memory_layout,
    } = io.protocol()
    else {
        return Err(dfu_core::Error::UnknownProtocol.into());
    };
    let dfu = DfuSansIo::new(*io.functional_descriptor());
    for &(address, image) in segments {
        io.abort_unfinished(settle_limit)?;
        let protocol = DfuProtocol::Dfuse {
            address,
            memory_layout: layout_from(*base, memory_layout.as_ref(), address),
        };
        write_image(io, &dfu, &protocol, image, End::Stay, &mut on_chunk)?;
    }
    segments
        .iter()
        .map(|&(address, _)| address)
        .min()
        .map_or(Ok(()), |lowest| leave(io, lowest))
}

/// Each page of a DfuSe memory layout as the addresses it spans.
pub(super) fn pages(base: u32, layout: &[u32]) -> impl Iterator<Item = Range<u64>> + '_ {
    layout.iter().scan(u64::from(base), |start, &size| {
        let page = *start..*start + u64::from(size);
        *start = page.end;
        Some(page)
    })
}

/// The layout as seen from `address`, its first page cut short there, so
/// dfu-core erases each page the image touches exactly once.
fn layout_from(base: u32, layout: &[u32], address: u32) -> Vec<u32> {
    let address = u64::from(address);
    pages(base, layout)
        .filter(|page| page.end > address)
        .map(|page| (page.end - page.start.max(address)) as u32)
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Manifest,
    Stay,
}

/// dfu-core's `DfuSync::download` loop over a slice; `End::Stay` stops before
/// the zero-length DFU_DNLOAD, which on a DfuSe device leaves DFU.
fn write_image<IO, L>(
    io: &IO,
    dfu: &DfuSansIo,
    protocol: &DfuProtocol<L>,
    image: &[u8],
    end: End,
    on_chunk: &mut impl FnMut(usize),
) -> Result<(), IO::Error>
where
    IO: DfuIo<Read = usize, Write = usize, Reset = ()>,
    L: AsRef<mem>,
{
    let length = u32::try_from(image.len()).map_err(|_| dfu_core::Error::OutOfCapabilities)?;
    let mut status = [0; GETSTATUS_LENGTH];
    let (cmd, mut control) = dfu.download(protocol, length)?.get_status(&mut status);
    let n = control.execute(io)?;
    let (cmd, clear) = cmd.chain(&status[..n])?;
    if let Some(clear) = clear {
        clear.execute(io)?;
    }
    let (cmd, mut control) = cmd.get_status(&mut status);
    let n = control.execute(io)?;
    let mut step = cmd.chain(&status[..n])??;
    let mut sent = 0;
    loop {
        let wait = match step.next() {
            download::Step::Break => return Ok(()),
            download::Step::UsbReset => return io.usb_reset(),
            download::Step::Erase(cmd) => {
                let (wait, control) = cmd.erase()?;
                control.execute(io)?;
                wait
            }
            download::Step::SetAddress(cmd) => {
                let (wait, control) = cmd.set_address();
                control.execute(io)?;
                wait
            }
            download::Step::DownloadChunk(cmd) => {
                let rest = &image[sent..];
                if rest.is_empty() && end == End::Stay {
                    return Ok(());
                }
                let (wait, control) = cmd.download(rest)?;
                let n = control.execute(io)?;
                sent += n;
                on_chunk(n);
                wait
            }
        };
        step = wait_for(io, wait)?;
    }
}

fn wait_for<IO: DfuIo<Read = usize>, T>(
    io: &IO,
    mut wait: get_status::WaitState<T>,
) -> Result<T, IO::Error> {
    let mut status = [0; GETSTATUS_LENGTH];
    loop {
        wait = match wait.next() {
            get_status::Step::Break(next) => return Ok(next),
            get_status::Step::Wait(cmd, poll_timeout) => {
                thread::sleep(Duration::from_millis(poll_timeout));
                let (cmd, mut control) = cmd.get_status(&mut status);
                let n = control.execute(io)?;
                cmd.chain(&status[..n])??
            }
        };
    }
}

/// DfuSe leave as dfu-util's `:leave` sends it. The device jumps to `address`
/// on the DFU_GETSTATUS after the zero-length DFU_DNLOAD, and may drop off
/// the bus without answering it.
fn leave<IO>(io: &ExactLength<IO>, address: u32) -> Result<(), IO::Error>
where
    IO: DfuIo<Read = usize, Write = usize>,
{
    let [a0, a1, a2, a3] = address.to_le_bytes();
    let dnload = DfuRequest::Dnload as u8;
    io.write_control(
        CLASS_INTERFACE,
        dnload,
        DFUSE_COMMAND_BLOCK,
        &[DFUSE_SET_ADDRESS, a0, a1, a2, a3],
    )?;
    wait_for(
        io,
        get_status::WaitState::new(State::DfuDnbusy, State::DfuDnloadIdle, ()),
    )?;
    io.write_control(CLASS_INTERFACE, dnload, DFUSE_LEAVE_BLOCK, &[])?;
    let _ = io.get_status();
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use dfu_core::memory_layout::{MemoryLayout, MemoryPage};
    use dfu_core::{State, Status};
    use nusb::transfer::TransferError;

    use super::*;

    const TRANSFER_SIZE: u16 = 64;
    const WHOLE_BLOCKS: usize = 4;
    const TAIL_BYTES: usize = TRANSFER_SIZE as usize / 2;
    const LAST_IMAGE_BLOCK: u16 = WHOLE_BLOCKS as u16;
    const FAILED_BLOCK: u16 = 3;
    const DFU_1_1: (u8, u8) = (1, 0x10);
    const DFUSE_FIRST_BLOCK: u16 = 2;
    const FLASH_BASE: u32 = 0x0800_0000;
    const FLASH_PAGE: MemoryPage = 16 * 1024;
    const FLASH_PAGES: usize = 4;

    const TYPE_SHIFT: u8 = 5;
    const TYPE_BITS: u8 = 0b11;
    const RECIPIENT_BITS: u8 = 0x1F;
    const TYPE_CLASS: u8 = 1;
    const RECIPIENT_INTERFACE: u8 = 1;
    const DNLOAD: u8 = 1;
    const GETSTATUS: u8 = 3;
    const CLRSTATUS: u8 = 4;
    const GETSTATE: u8 = 5;
    const ABORT: u8 = 6;
    const UPLOAD: u8 = 2;
    const STATUS_REPLY: usize = 6;
    const STATE_REPLY: usize = 1;
    const SETTLE: Duration = Duration::from_secs(1);
    const POLL_TIMEOUT_MS: u32 = 20;
    const BUSY_POLLS: u32 = 3;
    const NO_STRING: u8 = 0;
    const DFUSE_COMMAND: u16 = 0;
    const SET_ADDRESS: u8 = 0x21;
    const ERASE: u8 = 0x41;
    const F407_LAYOUT: [(usize, MemoryPage); 3] = [(4, 16 * 1024), (1, 64 * 1024), (7, 128 * 1024)];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Direction {
        In,
        Out,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Setup {
        direction: Direction,
        request: u8,
        length: usize,
    }

    enum Next {
        To(State),
        Error(Status),
        Refuse,
    }

    struct FakeDevice {
        descriptor: FunctionalDescriptor,
        protocol: DfuProtocol<MemoryLayout>,
        busy_polls: u32,
        failing_block: Option<u16>,
        lost_status_in: Cell<Option<State>>,
        vanishes_on_error: bool,
        vanishes_on_leave: bool,
        status_fails_in_error: bool,
        poll_timeout_ms: u32,
        state: Cell<State>,
        status: Cell<Status>,
        waited: Cell<u32>,
        setups: RefCell<Vec<Setup>>,
        replies: RefCell<Vec<State>>,
        image: RefCell<Vec<u8>>,
        dnloads: RefCell<Vec<(u16, Vec<u8>)>>,
    }

    impl FakeDevice {
        fn zephyr() -> Self {
            Self {
                descriptor: FunctionalDescriptor {
                    can_download: true,
                    can_upload: false,
                    manifestation_tolerant: true,
                    will_detach: true,
                    detach_timeout: 0,
                    transfer_size: TRANSFER_SIZE,
                    dfu_version: DFU_1_1,
                },
                protocol: DfuProtocol::Dfu,
                busy_polls: 0,
                failing_block: None,
                lost_status_in: Cell::new(None),
                vanishes_on_error: false,
                vanishes_on_leave: false,
                status_fails_in_error: false,
                poll_timeout_ms: 0,
                state: Cell::new(State::DfuIdle),
                status: Cell::new(Status::Ok),
                waited: Cell::new(0),
                setups: RefCell::default(),
                replies: RefCell::default(),
                image: RefCell::default(),
                dnloads: RefCell::default(),
            }
        }

        fn dfuse() -> Self {
            Self {
                protocol: DfuProtocol::Dfuse {
                    address: FLASH_BASE,
                    memory_layout: MemoryLayout::from(vec![FLASH_PAGE; FLASH_PAGES]),
                },
                ..Self::zephyr()
            }
        }

        fn st_rom() -> Self {
            let pages = F407_LAYOUT
                .iter()
                .flat_map(|&(count, size)| std::iter::repeat_n(size, count));
            Self {
                protocol: DfuProtocol::Dfuse {
                    address: FLASH_BASE,
                    memory_layout: MemoryLayout::from(pages.collect::<Vec<_>>()),
                },
                vanishes_on_leave: true,
                ..Self::zephyr()
            }
        }

        fn busy(self) -> Self {
            Self {
                busy_polls: BUSY_POLLS,
                ..self
            }
        }

        fn failing_at(self, block: u16) -> Self {
            Self {
                failing_block: Some(block),
                ..self
            }
        }

        fn losing_status_in(self, state: State) -> Self {
            self.lost_status_in.set(Some(state));
            self
        }

        fn failing_status_in_error(self) -> Self {
            Self {
                status_fails_in_error: true,
                ..self
            }
        }

        fn polling_every(self, poll_timeout_ms: u32) -> Self {
            Self {
                poll_timeout_ms,
                ..self
            }
        }

        fn vanishing_on_error(self) -> Self {
            Self {
                vanishes_on_error: true,
                ..self
            }
        }

        fn left_in(self, state: State) -> Self {
            self.state.set(state);
            self
        }

        fn is_dfu_request(request_type: u8) -> bool {
            (request_type >> TYPE_SHIFT) & TYPE_BITS == TYPE_CLASS
                && request_type & RECIPIENT_BITS == RECIPIENT_INTERFACE
        }

        fn finish(&self, busy: State, done: State) -> State {
            if self.waited.get() < self.busy_polls {
                self.waited.set(self.waited.get() + 1);
                busy
            } else {
                self.waited.set(0);
                done
            }
        }

        fn next(&self, request: u8, length: usize) -> Next {
            let state = self.state.get();
            match (state, request) {
                (_, GETSTATE) => Next::To(state),
                (State::DfuIdle, DNLOAD) if length == 0 => Next::Error(Status::ErrStalledpkt),
                (State::DfuDnloadIdle, DNLOAD) if length == 0 => Next::To(State::DfuManifestSync),
                (State::DfuIdle | State::DfuDnloadIdle, DNLOAD) => Next::To(State::DfuDnloadSync),
                (State::DfuIdle, ABORT | GETSTATUS) => Next::To(state),
                (State::DfuDnloadIdle | State::DfuUploadIdle, ABORT) => Next::To(State::DfuIdle),
                (State::DfuDnloadIdle | State::DfuUploadIdle, GETSTATUS) => Next::To(state),
                (State::DfuDnloadSync | State::DfuDnbusy, GETSTATUS) => {
                    Next::To(self.finish(State::DfuDnbusy, State::DfuDnloadIdle))
                }
                (State::DfuManifestSync | State::DfuManifest, GETSTATUS) => {
                    Next::To(self.finish(State::DfuManifest, State::DfuIdle))
                }
                (State::DfuError, GETSTATUS) => Next::To(state),
                (State::DfuError, CLRSTATUS) => {
                    self.status.set(Status::Ok);
                    Next::To(State::DfuIdle)
                }
                (State::DfuError, _) => Next::Refuse,
                _ => Next::Error(Status::ErrStalledpkt),
            }
        }

        fn step(&self, request: u8, length: usize) -> Result<(), dfu_nusb::Error> {
            match self.next(request, length) {
                Next::To(state) => {
                    self.state.set(state);
                    Ok(())
                }
                Next::Error(status) => Err(self.fail(status)),
                Next::Refuse => Err(stall()),
            }
        }

        fn fail(&self, status: Status) -> dfu_nusb::Error {
            self.state.set(State::DfuError);
            self.status.set(status);
            stall()
        }

        fn arrive(
            &self,
            direction: Direction,
            request_type: u8,
            request: u8,
            length: usize,
        ) -> Result<(), dfu_nusb::Error> {
            self.setups.borrow_mut().push(Setup {
                direction,
                request,
                length,
            });
            let vanished = match self.state.get() {
                State::DfuError => self.vanishes_on_error,
                State::DfuManifestSync => self.vanishes_on_leave,
                _ => false,
            };
            if vanished {
                return Err(dfu_nusb::Error::Transfer(TransferError::Disconnected));
            }
            if !Self::is_dfu_request(request_type) {
                return Err(stall());
            }
            Ok(())
        }

        fn lengths_of(&self, request: u8) -> Vec<usize> {
            self.setups
                .borrow()
                .iter()
                .filter(|s| s.request == request)
                .map(|s| s.length)
                .collect()
        }

        fn commands(&self, command: u8) -> Vec<u32> {
            self.dnloads
                .borrow()
                .iter()
                .filter_map(|(value, data)| match (*value, data.as_slice()) {
                    (DFUSE_COMMAND, [c, address @ ..]) if *c == command => {
                        Some(u32::from_le_bytes(address.try_into().unwrap()))
                    }
                    _ => None,
                })
                .collect()
        }

        fn memory(&self) -> BTreeMap<u32, u8> {
            let mut memory = BTreeMap::new();
            let mut address = 0;
            for (value, data) in self.dnloads.borrow().iter() {
                match (*value, data.as_slice()) {
                    (DFUSE_COMMAND, [SET_ADDRESS, at @ ..]) => {
                        address = u32::from_le_bytes(at.try_into().unwrap());
                    }
                    (DFUSE_COMMAND, _) => {}
                    (block, data) => {
                        let start = address
                            + u32::from(block - DFUSE_FIRST_BLOCK) * u32::from(TRANSFER_SIZE);
                        memory.extend((start..).zip(data.iter().copied()));
                    }
                }
            }
            memory
        }
    }

    fn stall() -> dfu_nusb::Error {
        dfu_nusb::Error::Transfer(TransferError::Stall)
    }

    impl DfuIo for &FakeDevice {
        type Read = usize;
        type Write = usize;
        type Reset = ();
        type Error = dfu_nusb::Error;
        type MemoryLayout = MemoryLayout;

        fn read_control(
            &self,
            request_type: u8,
            request: u8,
            _value: u16,
            buffer: &mut [u8],
        ) -> Result<usize, dfu_nusb::Error> {
            self.arrive(Direction::In, request_type, request, buffer.len())?;
            if request == GETSTATUS && self.lost_status_in.get() == Some(self.state.get()) {
                self.lost_status_in.set(None);
                return Err(dfu_nusb::Error::Transfer(TransferError::Cancelled));
            }
            if request == GETSTATUS
                && self.status_fails_in_error
                && self.state.get() == State::DfuError
            {
                return Err(stall());
            }
            self.step(request, buffer.len())?;
            let state = self.state.get();
            match request {
                GETSTATUS if buffer.len() == STATUS_REPLY => {
                    let [p0, p1, p2, _] = self.poll_timeout_ms.to_le_bytes();
                    buffer.copy_from_slice(&[
                        self.status.get().into(),
                        p0,
                        p1,
                        p2,
                        state.into(),
                        NO_STRING,
                    ]);
                    self.replies.borrow_mut().push(state);
                    Ok(STATUS_REPLY)
                }
                GETSTATE if buffer.len() == STATE_REPLY => {
                    let reported = match state {
                        State::DfuDnbusy => State::DfuDnloadSync,
                        State::DfuManifest => State::DfuManifestSync,
                        other => other,
                    };
                    buffer.copy_from_slice(&[reported.into()]);
                    Ok(STATE_REPLY)
                }
                _ => Err(stall()),
            }
        }

        fn write_control(
            &self,
            request_type: u8,
            request: u8,
            value: u16,
            buffer: &[u8],
        ) -> Result<usize, dfu_nusb::Error> {
            self.arrive(Direction::Out, request_type, request, buffer.len())?;
            let fresh = self.state.get() == State::DfuIdle;
            self.step(request, buffer.len())?;
            if request == DNLOAD {
                if self.failing_block == Some(value) {
                    return Err(self.fail(Status::ErrUnknown));
                }
                self.dnloads.borrow_mut().push((value, buffer.to_vec()));
                if fresh {
                    self.image.borrow_mut().clear();
                }
                let command =
                    matches!(self.protocol, DfuProtocol::Dfuse { .. }) && value == DFUSE_COMMAND;
                if !command {
                    self.image.borrow_mut().extend_from_slice(buffer);
                }
            }
            Ok(buffer.len())
        }

        fn usb_reset(&self) -> Result<(), dfu_nusb::Error> {
            Ok(())
        }

        fn protocol(&self) -> &DfuProtocol<MemoryLayout> {
            &self.protocol
        }

        fn functional_descriptor(&self) -> &FunctionalDescriptor {
            &self.descriptor
        }
    }

    fn image() -> Vec<u8> {
        (0..usize::from(TRANSFER_SIZE) * WHOLE_BLOCKS + TAIL_BYTES)
            .map(|i| i as u8)
            .collect()
    }

    fn fails(device: &FakeDevice, address: Option<u32>) -> DownloadFailure {
        let io = ExactLength::new(device);
        let outcome = download(&io, &image(), address, SETTLE, |_| {});
        io.failure(outcome.expect_err("download should fail"))
    }

    fn is_transfer_error(error: &(dyn Error + 'static), expected: TransferError) -> bool {
        matches!(
            error.downcast_ref::<dfu_nusb::Error>(),
            Some(dfu_nusb::Error::Transfer(e)) if *e == expected
        )
    }

    fn device_status(state: DfuState, status: Option<DfuStatus>) -> DeviceStatus {
        DeviceStatus { state, status }
    }

    #[test]
    fn download_reads_every_status_in_exactly_six_bytes() {
        for device in [FakeDevice::zephyr(), FakeDevice::zephyr().busy()] {
            let outcome = download(&ExactLength::new(&device), &image(), None, SETTLE, |_| {});
            outcome.unwrap();

            let lengths = device.lengths_of(GETSTATUS);
            assert!(!lengths.is_empty());
            assert!(lengths.iter().all(|&n| n == STATUS_REPLY), "{lengths:?}");
            assert_eq!(*device.image.borrow(), image());
            assert_eq!(device.state.get(), State::DfuIdle);
            assert!(device.lengths_of(ABORT).is_empty());
            assert_eq!(
                device.replies.borrow().contains(&State::DfuDnbusy),
                device.busy_polls > 0
            );
            assert!(
                device
                    .setups
                    .borrow()
                    .iter()
                    .all(|s| (s.direction == Direction::In) == (s.request == GETSTATUS))
            );
        }
    }

    #[test]
    fn a_refused_block_says_where_it_stopped_and_what_the_device_reported() {
        let device = FakeDevice::zephyr().failing_at(FAILED_BLOCK);
        let failure = fails(&device, None);

        assert_eq!(failure.request, Some(DfuRequest::Dnload));
        assert_eq!(failure.block, Some(FAILED_BLOCK));
        assert_eq!(failure.offset, u64::from(FAILED_BLOCK * TRANSFER_SIZE));
        assert_eq!(failure.transfer_size, TRANSFER_SIZE);
        assert_eq!(
            failure.status_after.as_ref().unwrap(),
            &device_status(DfuState::DfuError, Some(DfuStatus::ErrUnknown))
        );
        assert!(is_transfer_error(
            failure.source().unwrap(),
            TransferError::Stall
        ));
        assert_eq!(
            failure.to_string(),
            "last image block 3, 192 bytes accepted, transfer size 64; \
             last request DFU_DNLOAD; the device was then in dfuERROR with status errUNKNOWN"
        );
    }

    #[test]
    fn failure_says_when_the_state_cannot_be_read_afterwards() {
        let device = FakeDevice::zephyr()
            .failing_at(FAILED_BLOCK)
            .vanishing_on_error();
        let failure = fails(&device, None);

        assert_eq!(failure.request, Some(DfuRequest::Dnload));
        assert!(is_transfer_error(
            &**failure.status_after.as_ref().unwrap_err(),
            TransferError::Disconnected
        ));
        assert!(
            failure
                .to_string()
                .ends_with("; the device's state could not be read afterwards")
        );
    }

    #[test]
    fn the_read_after_a_failure_leaves_a_sync_state_alone() {
        let device = FakeDevice::zephyr().losing_status_in(State::DfuDnloadSync);
        let io = ExactLength::new(&device);
        let outcome = download(&io, &image(), None, SETTLE, |_| {});
        let status_reads = device.lengths_of(GETSTATUS).len();
        let failure = io.failure(outcome.unwrap_err());

        assert_eq!(device.state.get(), State::DfuDnloadSync);
        assert_eq!(device.lengths_of(GETSTATUS).len(), status_reads);
        assert_eq!(failure.request, Some(DfuRequest::GetStatus));
        assert_eq!(failure.block, Some(0));
        assert_eq!(failure.offset, u64::from(TRANSFER_SIZE));
        assert_eq!(
            failure.status_after.as_ref().unwrap(),
            &device_status(DfuState::DfuDnloadSync, None)
        );
        assert!(
            failure
                .to_string()
                .ends_with("; last request DFU_GETSTATUS; the device was then in dfuDNLOAD-SYNC")
        );
    }

    #[test]
    fn a_failure_in_manifestation_keeps_the_last_image_block() {
        let device = FakeDevice::zephyr().losing_status_in(State::DfuManifestSync);
        let failure = fails(&device, None);

        assert_eq!(device.state.get(), State::DfuManifestSync);
        assert_eq!(failure.block, Some(LAST_IMAGE_BLOCK));
        assert_eq!(failure.offset, image().len() as u64);
        assert_eq!(
            failure.status_after.as_ref().unwrap(),
            &device_status(DfuState::DfuManifestSync, None)
        );
    }

    #[test]
    fn a_download_left_unfinished_is_aborted_first() {
        for (left_in, aborts) in [
            (State::DfuDnloadIdle, 1),
            (State::DfuDnloadSync, 1),
            (State::DfuUploadIdle, 1),
            (State::DfuError, 0),
        ] {
            let device = FakeDevice::zephyr().left_in(left_in);
            let outcome = download(&ExactLength::new(&device), &image(), None, SETTLE, |_| {});

            assert!(outcome.is_ok(), "{left_in:?}: {outcome:?}");
            assert_eq!(*device.image.borrow(), image(), "{left_in:?}");
            assert_eq!(device.lengths_of(ABORT).len(), aborts, "{left_in:?}");
        }
    }

    #[test]
    fn dfuse_offset_counts_image_bytes_not_commands() {
        let device = FakeDevice::dfuse().failing_at(FAILED_BLOCK);
        let failure = fails(&device, Some(FLASH_BASE));

        assert_eq!(failure.block, Some(FAILED_BLOCK));
        assert_eq!(
            failure.offset,
            u64::from((FAILED_BLOCK - DFUSE_FIRST_BLOCK) * TRANSFER_SIZE)
        );
        assert!(
            device
                .lengths_of(GETSTATUS)
                .iter()
                .all(|&n| n == STATUS_REPLY)
        );
    }

    #[test]
    fn getstate_is_read_in_one_byte_and_other_reads_pass_through() {
        let device = FakeDevice::zephyr();
        let io = ExactLength::new(&device);
        let mut buffer = [0; TRANSFER_SIZE as usize];

        let read = io
            .read_control(CLASS_INTERFACE, GETSTATE, UNUSED_VALUE, &mut buffer)
            .unwrap();
        let _ = io.read_control(CLASS_INTERFACE, UPLOAD, UNUSED_VALUE, &mut buffer);

        assert_eq!(read, STATE_REPLY);
        assert_eq!(buffer[..STATE_REPLY], [u8::from(State::DfuIdle)]);
        assert_eq!(device.lengths_of(GETSTATE), [STATE_REPLY]);
        assert_eq!(device.lengths_of(UPLOAD), [buffer.len()]);
    }

    #[test]
    fn a_busy_device_left_unfinished_is_waited_for_then_downloaded() {
        for (left_in, aborts) in [(State::DfuDnloadSync, 1), (State::DfuManifestSync, 0)] {
            let device = FakeDevice::zephyr().busy().left_in(left_in);
            let outcome = download(&ExactLength::new(&device), &image(), None, SETTLE, |_| {});

            assert!(outcome.is_ok(), "{left_in:?}: {outcome:?}");
            assert_eq!(*device.image.borrow(), image(), "{left_in:?}");
            assert_eq!(device.lengths_of(ABORT).len(), aborts, "{left_in:?}");
        }
    }

    #[test]
    fn waiting_on_a_busy_device_honours_its_poll_timeout() {
        let device = FakeDevice::zephyr()
            .busy()
            .polling_every(POLL_TIMEOUT_MS)
            .left_in(State::DfuDnloadSync);
        let started = Instant::now();

        ExactLength::new(&device).abort_unfinished(SETTLE).unwrap();

        assert!(started.elapsed() >= Duration::from_millis(u64::from(POLL_TIMEOUT_MS)));
        assert_eq!(device.state.get(), State::DfuIdle);
        assert_eq!(device.lengths_of(ABORT).len(), 1);
    }

    #[test]
    fn a_device_still_busy_at_the_limit_fails_the_download() {
        let device = FakeDevice::zephyr().busy().left_in(State::DfuDnloadSync);
        let io = ExactLength::new(&device);
        let outcome = download(&io, &image(), None, Duration::ZERO, |_| {});
        let failure = io.failure(outcome.unwrap_err());

        assert_eq!(device.state.get(), State::DfuDnbusy);
        assert!(matches!(
            failure.source().unwrap().downcast_ref::<dfu_nusb::Error>(),
            Some(dfu_nusb::Error::Dfu(dfu_core::Error::InvalidState {
                got: State::DfuDnbusy,
                ..
            }))
        ));
        assert_eq!(
            failure.to_string(),
            "no image block sent, transfer size 64; last request DFU_GETSTATUS; \
             the device was then in dfuDNLOAD-SYNC"
        );
    }

    #[test]
    fn a_failed_first_status_read_is_a_download_failure() {
        let device = FakeDevice::zephyr().losing_status_in(State::DfuIdle);
        let failure = fails(&device, None);

        assert_eq!(failure.request, Some(DfuRequest::GetStatus));
        assert_eq!(failure.block, None);
        assert_eq!(failure.offset, 0);
        assert!(is_transfer_error(
            failure.source().unwrap(),
            TransferError::Cancelled
        ));
        assert_eq!(
            failure.status_after.as_ref().unwrap(),
            &device_status(DfuState::DfuIdle, None)
        );
    }

    #[test]
    fn a_known_error_state_survives_a_failed_status_read() {
        let device = FakeDevice::zephyr()
            .failing_at(FAILED_BLOCK)
            .failing_status_in_error();
        let failure = fails(&device, None);

        assert_eq!(
            failure.status_after.as_ref().unwrap(),
            &device_status(DfuState::DfuError, None)
        );
        assert!(
            failure
                .to_string()
                .ends_with("; the device was then in dfuERROR, its status unreadable")
        );
    }

    #[test]
    fn a_failure_before_any_request_says_so() {
        let device = FakeDevice::zephyr();
        let failure = ExactLength::new(&device).failure(stall());

        assert_eq!(
            failure.to_string(),
            "no image block sent, transfer size 64; no DFU request sent; \
             the device was then in dfuIDLE"
        );
    }

    const ACROSS_PAGES: u32 = 0x0800_BFC0;
    const NEXT_PAGE: u32 = 0x0800_C000;
    const APP: u32 = 0x0801_0000;

    fn app_image() -> Vec<u8> {
        image().into_iter().rev().collect()
    }

    fn write_segments(device: &FakeDevice, on_chunk: impl FnMut(usize)) {
        let (low, high) = (image(), app_image());
        download_segments(
            &ExactLength::new(device),
            &[(APP, &high), (ACROSS_PAGES, &low)],
            SETTLE,
            on_chunk,
        )
        .unwrap();
    }

    #[test]
    fn segments_land_at_their_addresses_erasing_only_their_pages() {
        let device = FakeDevice::st_rom();
        let mut sent = 0;
        write_segments(&device, |n| sent += n);

        let expected: BTreeMap<u32, u8> = (ACROSS_PAGES..)
            .zip(image())
            .chain((APP..).zip(app_image()))
            .collect();
        assert_eq!(device.memory(), expected);
        assert_eq!(sent, expected.len());
        assert_eq!(device.commands(ERASE), [APP, ACROSS_PAGES, NEXT_PAGE]);
    }

    #[test]
    fn segments_leave_dfu_once_at_the_end_to_the_lowest_address() {
        let device = FakeDevice::st_rom().busy();
        write_segments(&device, |_| {});

        let dnloads = device.dnloads.borrow();
        let empty: Vec<usize> = (0..dnloads.len())
            .filter(|&i| dnloads[i].1.is_empty())
            .collect();
        let [.., set_address, leave] = dnloads.as_slice() else {
            panic!("{dnloads:?}")
        };
        assert_eq!(empty, [dnloads.len() - 1]);
        assert_eq!(*leave, (DFUSE_LEAVE_BLOCK, vec![]));
        assert_eq!(
            set_address.1,
            [&[SET_ADDRESS][..], &ACROSS_PAGES.to_le_bytes()].concat()
        );
    }

    #[test]
    fn state_and_status_codes_follow_the_specification() {
        let states = [
            (0, DfuState::AppIdle, "appIDLE"),
            (1, DfuState::AppDetach, "appDETACH"),
            (2, DfuState::DfuIdle, "dfuIDLE"),
            (3, DfuState::DfuDnloadSync, "dfuDNLOAD-SYNC"),
            (4, DfuState::DfuDnbusy, "dfuDNBUSY"),
            (5, DfuState::DfuDnloadIdle, "dfuDNLOAD-IDLE"),
            (6, DfuState::DfuManifestSync, "dfuMANIFEST-SYNC"),
            (7, DfuState::DfuManifest, "dfuMANIFEST"),
            (8, DfuState::DfuManifestWaitReset, "dfuMANIFEST-WAIT-RESET"),
            (9, DfuState::DfuUploadIdle, "dfuUPLOAD-IDLE"),
            (10, DfuState::DfuError, "dfuERROR"),
            (11, DfuState::Other(11), "state 11"),
            (255, DfuState::Other(255), "state 255"),
        ];
        let statuses = [
            (0x00, DfuStatus::Ok, "OK"),
            (0x01, DfuStatus::ErrTarget, "errTARGET"),
            (0x02, DfuStatus::ErrFile, "errFILE"),
            (0x03, DfuStatus::ErrWrite, "errWRITE"),
            (0x04, DfuStatus::ErrErase, "errERASE"),
            (0x05, DfuStatus::ErrCheckErased, "errCHECK_ERASED"),
            (0x06, DfuStatus::ErrProg, "errPROG"),
            (0x07, DfuStatus::ErrVerify, "errVERIFY"),
            (0x08, DfuStatus::ErrAddress, "errADDRESS"),
            (0x09, DfuStatus::ErrNotdone, "errNOTDONE"),
            (0x0A, DfuStatus::ErrFirmware, "errFIRMWARE"),
            (0x0B, DfuStatus::ErrVendor, "errVENDOR"),
            (0x0C, DfuStatus::ErrUsbr, "errUSBR"),
            (0x0D, DfuStatus::ErrPor, "errPOR"),
            (0x0E, DfuStatus::ErrUnknown, "errUNKNOWN"),
            (0x0F, DfuStatus::ErrStalledpkt, "errSTALLEDPKT"),
            (0x10, DfuStatus::Other(0x10), "status 16"),
            (0xFF, DfuStatus::Other(0xFF), "status 255"),
        ];
        for (code, state, name) in states {
            assert_eq!(DfuState::from(code), state);
            assert_eq!(state.to_string(), name);
        }
        for (code, status, name) in statuses {
            assert_eq!(DfuStatus::from(code), status);
            assert_eq!(status.to_string(), name);
        }
    }
}
