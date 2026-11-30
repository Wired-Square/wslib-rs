//! P-touch printers over USB, on Linux and macOS; macOS is untested.
//!
//! A [`UsbPrinter`] holds no device between calls: each operation finds the
//! printer by its serial number, claims it, and releases it when done, so a
//! printer that slept and came back at another address is found again. The
//! operations need a tokio runtime with its timer running.

use std::error::Error;
use std::fmt;
use std::future::poll_fn;
use std::task::{Context, Poll};
use std::time::Duration;

use nusb::transfer::{Bulk, EndpointDirection, In, Out, TransferError};
use nusb::{DeviceInfo, Endpoint, ErrorKind, MaybeFuture};
use tokio::time::{Instant, sleep, timeout_at};

use super::{Conversation, ConversationError, Head, JobError, JobOptions, PT_P700, Status, Step};
use crate::{Cut, Failure, FailureKind, JobSent, Media, Phase, Printed, Printer, Raster};

const VENDOR_ID: u16 = 0x04f9;
const INTERFACE: u8 = 0;
const BULK_OUT: u8 = 0x02;
const BULK_IN: u8 = 0x81;
const DRAIN_QUIET: Duration = Duration::from_millis(50);
const DRAIN_LIMIT: Duration = Duration::from_secs(1);
const EMPTY_READ_PAUSE: Duration = Duration::from_millis(5);
const RELEASE_LIMIT: Duration = Duration::from_millis(500);
const CANCEL_LIMIT: Duration = Duration::from_millis(500);

struct Model {
    product_id: u16,
    editor_lite_id: u16,
    head: Head,
}

const MODELS: [Model; 1] = [Model {
    product_id: 0x2061,
    editor_lite_id: 0x2064,
    head: PT_P700,
}];

/// A P-touch printer that is plugged in.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PrinterInfo {
    /// The printer's serial number, which stays the same as its address changes.
    pub serial: String,
    /// The USB product id the printer enumerates with now.
    pub product_id: u16,
    /// Whether the printer is in Editor Lite mode, in which it cannot be printed to.
    pub editor_lite: bool,
}

/// Why an operation on a USB printer failed.
///
/// Its [`FailureKind`] is `Unavailable` for [`NotFound`](Self::NotFound), a
/// disconnected [`Transfer`](Self::Transfer),
/// [`TransferStuck`](Self::TransferStuck) and a USB error that says the
/// device is gone, `Busy` for [`Busy`](Self::Busy), `NeedsAttention` for
/// [`EditorLite`](Self::EditorLite), the kind of the cause for
/// [`Unprintable`](Self::Unprintable) and [`Printer`](Self::Printer), and
/// `Other` for the rest. Its [`JobSent`] is the one
/// [`Transfer`](Self::Transfer) and [`TransferStuck`](Self::TransferStuck)
/// carry, the cause's for [`Printer`](Self::Printer), and `No` for the rest,
/// which arise before anything is sent.
#[derive(Debug)]
#[non_exhaustive]
pub enum PrintError {
    /// No printer with this serial number is plugged in.
    ///
    /// A printer leaves USB when it powers itself off after sitting idle, so
    /// this is the ordinary outcome for a printer that has gone to sleep; a
    /// consumer may retry once it has been woken.
    NotFound {
        /// The serial number looked for.
        serial: String,
    },
    /// The printer enumerates in Editor Lite mode, which is taken not to print and has not been exercised.
    EditorLite {
        /// The printer's serial number.
        serial: String,
    },
    /// The operating system refused access to the printer.
    ///
    /// On Linux the device node belongs to group `lp` under the usual udev
    /// rule, and a user outside that group is refused.
    AccessRefused(nusb::Error),
    /// The printer's interface is already held, by another program or by an operation of this one not yet released.
    Busy(nusb::Error),
    /// The raster cannot be printed on the printer's head; nothing was sent.
    Unprintable(JobError),
    /// The printer refused the job, failed it, or stopped answering.
    Printer(ConversationError),
    /// A transfer to or from the printer failed.
    Transfer {
        /// Why the transfer failed.
        error: TransferError,
        /// Whether any of the job may have been sent before.
        job: JobSent,
    },
    /// A send was cancelled at its deadline and the printer did not give the transfer up; nothing more was sent.
    TransferStuck {
        /// Whether any of the job may have been sent, the stuck send included.
        job: JobSent,
    },
    /// USB failed outside a transfer.
    Usb(nusb::Error),
}

impl fmt::Display for PrintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound { serial } => write!(f, "no printer {serial} is plugged in"),
            Self::EditorLite { serial } => write!(f, "printer {serial} is in Editor Lite mode"),
            Self::AccessRefused(_) => f.write_str("access to the printer was refused"),
            Self::Busy(_) => f.write_str("the printer's interface is already held"),
            Self::Unprintable(_) => f.write_str("the raster cannot be printed on this printer"),
            Self::Printer(_) => f.write_str("the printer did not complete the request"),
            Self::Transfer { .. } => f.write_str("a transfer with the printer failed"),
            Self::TransferStuck { .. } => {
                f.write_str("the printer did not give up a cancelled transfer")
            }
            Self::Usb(_) => f.write_str("USB failed"),
        }
    }
}

impl Error for PrintError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NotFound { .. } | Self::EditorLite { .. } | Self::TransferStuck { .. } => None,
            Self::AccessRefused(source) | Self::Busy(source) | Self::Usb(source) => Some(source),
            Self::Unprintable(source) => Some(source),
            Self::Printer(source) => Some(source),
            Self::Transfer { error, .. } => Some(error),
        }
    }
}

impl Failure for PrintError {
    fn kind(&self) -> FailureKind {
        match self {
            Self::NotFound { .. } => FailureKind::Unavailable,
            Self::EditorLite { .. } => FailureKind::NeedsAttention,
            Self::Unprintable(cause) => cause.kind(),
            Self::Printer(cause) => cause.kind(),
            Self::Transfer {
                error: TransferError::Disconnected,
                ..
            }
            | Self::TransferStuck { .. } => FailureKind::Unavailable,
            Self::Transfer { .. } => FailureKind::Other,
            Self::AccessRefused(cause) | Self::Busy(cause) | Self::Usb(cause) => {
                usb_kind(cause.kind())
            }
        }
    }

    fn job(&self) -> JobSent {
        match self {
            Self::NotFound { .. }
            | Self::EditorLite { .. }
            | Self::AccessRefused(_)
            | Self::Busy(_)
            | Self::Usb(_) => JobSent::No,
            Self::Unprintable(cause) => cause.job(),
            Self::Printer(cause) => cause.job(),
            Self::Transfer { job, .. } | Self::TransferStuck { job } => *job,
        }
    }
}

fn usb_kind(kind: ErrorKind) -> FailureKind {
    match kind {
        ErrorKind::Disconnected | ErrorKind::NotFound => FailureKind::Unavailable,
        ErrorKind::Busy => FailureKind::Busy,
        _ => FailureKind::Other,
    }
}

impl From<nusb::Error> for PrintError {
    fn from(error: nusb::Error) -> Self {
        match error.kind() {
            ErrorKind::PermissionDenied => Self::AccessRefused(error),
            ErrorKind::Busy => Self::Busy(error),
            _ => Self::Usb(error),
        }
    }
}

/// The P-touch printers plugged in now.
pub fn printers() -> Result<Vec<PrinterInfo>, PrintError> {
    Ok(nusb::list_devices().wait()?.filter_map(listed).collect())
}

fn listed(found: DeviceInfo) -> Option<PrinterInfo> {
    let (_, editor_lite) = model(&found)?;
    Some(PrinterInfo {
        serial: found.serial_number()?.to_owned(),
        product_id: found.product_id(),
        editor_lite,
    })
}

fn model(found: &DeviceInfo) -> Option<(&'static Model, bool)> {
    if found.vendor_id() != VENDOR_ID {
        return None;
    }
    let product_id = found.product_id();
    MODELS.iter().find_map(|model| {
        if product_id == model.product_id {
            Some((model, false))
        } else if product_id == model.editor_lite_id {
            Some((model, true))
        } else {
            None
        }
    })
}

/// A P-touch printer on USB, known by its serial number.
///
/// A label that leaves the printer with none printing behind it takes a
/// head-to-cutter length of blank tape with it. [`Cut::Chain`] holds the
/// label inside the printer with no tape lost before the next one, and an
/// eject is a blank label of the printer's shortest length, cut off.
///
/// Dropping an operation's future leaves a job the printer has accepted
/// running, and releases the interface only when its transfers end. The next
/// call may then answer [`PrintError::Busy`] or
/// [`ConversationError::StillPrinting`]. A send abandoned at its deadline is
/// cancelled; a cancellation that does not complete in time ends the
/// operation as [`PrintError::TransferStuck`] with the transfer still queued,
/// so a job that was abandoned may still be delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbPrinter {
    serial: String,
}

impl UsbPrinter {
    /// The printer with this serial number, which need not be plugged in yet.
    pub fn new(serial: impl Into<String>) -> Self {
        Self {
            serial: serial.into(),
        }
    }

    /// The printer's serial number.
    pub fn serial(&self) -> &str {
        &self.serial
    }

    /// The printer's status now, faults and tape colours included.
    pub async fn status(&self) -> Result<Status, PrintError> {
        let (status, _) = self
            .converse(|head| Ok(Conversation::status(head)), &mut |_| {})
            .await?;
        Ok(status)
    }

    async fn converse(
        &self,
        conversation: impl FnOnce(Head) -> Result<Conversation, JobError> + Send,
        progress: &mut (dyn FnMut(Phase) + Send),
    ) -> Result<(Status, Head), PrintError> {
        let (found, head) = self.find().await?;
        let conversation = conversation(head).map_err(PrintError::Unprintable)?;
        let mut link = Link::open(&found).await?;
        let outcome = link.run(conversation, progress).await;
        link.close().await;
        Ok((outcome?, head))
    }

    async fn find(&self) -> Result<(DeviceInfo, Head), PrintError> {
        let found = nusb::list_devices()
            .await?
            .filter(|found| found.serial_number() == Some(self.serial.as_str()))
            .find_map(|found| model(&found).map(|model| (found, model)));
        let serial = self.serial.clone();
        match found {
            Some((found, (model, false))) => Ok((found, model.head)),
            Some((_, (_, true))) => Err(PrintError::EditorLite { serial }),
            None => Err(PrintError::NotFound { serial }),
        }
    }
}

impl Printer for UsbPrinter {
    type Error = PrintError;

    async fn media(&mut self) -> Result<Media, PrintError> {
        let (status, head) = self
            .converse(|head| Ok(Conversation::status(head)), &mut |_| {})
            .await?;
        status
            .media(head)
            .map_err(|error| PrintError::Printer(error.into()))
    }

    async fn print(
        &mut self,
        raster: &Raster,
        cut: Cut,
        progress: &mut (dyn FnMut(Phase) + Send),
    ) -> Result<Printed, PrintError> {
        let print = |head| Conversation::print(raster, head, JobOptions::new(cut));
        self.converse(print, progress).await?;
        Ok(cut.into())
    }

    async fn eject(&mut self, progress: &mut (dyn FnMut(Phase) + Send)) -> Result<(), PrintError> {
        self.converse(|head| Ok(Conversation::eject(head)), progress)
            .await?;
        Ok(())
    }
}

struct Link {
    bulk_in: Endpoint<Bulk, In>,
    bulk_out: Endpoint<Bulk, Out>,
}

impl Link {
    async fn open(found: &DeviceInfo) -> Result<Self, PrintError> {
        let device = found.open().await?;
        let interface = device.detach_and_claim_interface(INTERFACE).await?;
        Ok(Self {
            bulk_in: interface.endpoint::<Bulk, In>(BULK_IN)?,
            bulk_out: interface.endpoint::<Bulk, Out>(BULK_OUT)?,
        })
    }

    async fn run(
        &mut self,
        mut conversation: Conversation,
        progress: &mut (dyn FnMut(Phase) + Send),
    ) -> Result<Status, PrintError> {
        let limit = Instant::now() + DRAIN_LIMIT;
        while Instant::now() < limit {
            let quiet = Instant::now() + DRAIN_QUIET;
            let Some(waiting) = self.read(quiet, conversation.job_sent()).await? else {
                break;
            };
            conversation.received(&waiting, Duration::ZERO);
        }
        let began = Instant::now();
        loop {
            match conversation.step(began.elapsed()) {
                Step::Send { bytes, deadline } => {
                    let job = conversation.job_sent();
                    self.write(bytes, began + deadline, job).await?;
                }
                Step::Report(phase) => progress(phase),
                Step::Wait { deadline } => {
                    let job = conversation.job_sent();
                    if let Some(bytes) = self.read(began + deadline, job).await? {
                        conversation.received(&bytes, began.elapsed());
                    }
                }
                Step::Finished(outcome) => return outcome.map_err(PrintError::Printer),
            }
        }
    }

    async fn write(
        &mut self,
        bytes: Vec<u8>,
        deadline: Instant,
        job: JobSent,
    ) -> Result<(), PrintError> {
        self.bulk_out.submit(bytes.into());
        if let Ok(sent) = timeout_at(deadline, self.bulk_out.next_complete()).await {
            return sent
                .status
                .map_err(|error| PrintError::Transfer { error, job });
        }
        self.bulk_out.cancel_all();
        let limit = Instant::now() + CANCEL_LIMIT;
        let cancelled = timeout_at(limit, self.bulk_out.next_complete()).await;
        match cancelled.map(|cancelled| cancelled.status) {
            Ok(Err(TransferError::Cancelled) | Ok(())) => Ok(()),
            Ok(Err(error)) => Err(PrintError::Transfer { error, job }),
            Err(_) => Err(PrintError::TransferStuck { job }),
        }
    }

    async fn read(
        &mut self,
        deadline: Instant,
        job: JobSent,
    ) -> Result<Option<Vec<u8>>, PrintError> {
        loop {
            if self.bulk_in.pending() == 0 {
                let packet = self.bulk_in.max_packet_size();
                self.bulk_in.submit(self.bulk_in.allocate(packet));
            }
            let Ok(read) = timeout_at(deadline, self.bulk_in.next_complete()).await else {
                return Ok(None);
            };
            read.status
                .map_err(|error| PrintError::Transfer { error, job })?;
            if read.actual_len > 0 {
                return Ok(Some(read.buffer[..read.actual_len].to_vec()));
            }
            sleep(EMPTY_READ_PAUSE).await;
        }
    }

    async fn close(mut self) {
        self.bulk_in.cancel_all();
        self.bulk_out.cancel_all();
        let limit = Instant::now() + RELEASE_LIMIT;
        let both = poll_fn(|context| {
            let read = settled(&mut self.bulk_in, context);
            let written = settled(&mut self.bulk_out, context);
            if read && written {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        let _ = timeout_at(limit, both).await;
    }
}

fn settled<Direction: EndpointDirection>(
    endpoint: &mut Endpoint<Bulk, Direction>,
    context: &mut Context<'_>,
) -> bool {
    while endpoint.pending() > 0 {
        if endpoint.poll_next_complete(context).is_pending() {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERIAL: &str = "000A1B2C3D";
    const NINE_MM: Media = Media::new(52, 180);

    fn sendable<T: Send>(_: T) {}

    #[test]
    fn a_session_on_a_usb_printer_has_futures_that_are_send() {
        let mut session = crate::Session::new(UsbPrinter::new(SERIAL));
        let raster = Raster::blank(NINE_MM, 1).unwrap();
        sendable(session.print(&raster, Cut::Each, &mut |_| {}));
        sendable(session.eject(&mut |_| {}));
        sendable(session.finish(&mut |_| {}));
    }

    fn kind(error: PrintError) -> FailureKind {
        error.kind()
    }

    #[test]
    fn a_usb_error_that_says_the_device_is_gone_is_unavailable() {
        for (kind, expected) in [
            (ErrorKind::Disconnected, FailureKind::Unavailable),
            (ErrorKind::NotFound, FailureKind::Unavailable),
            (ErrorKind::Busy, FailureKind::Busy),
            (ErrorKind::PermissionDenied, FailureKind::Other),
            (ErrorKind::Unsupported, FailureKind::Other),
            (ErrorKind::Other, FailureKind::Other),
        ] {
            assert_eq!(usb_kind(kind), expected);
        }
    }

    #[test]
    fn a_printer_that_is_absent_or_unplugged_is_unavailable() {
        let serial = SERIAL.to_owned();
        assert_eq!(
            kind(PrintError::NotFound { serial }),
            FailureKind::Unavailable
        );
        for job in [JobSent::No, JobSent::Maybe] {
            let error = TransferError::Disconnected;
            assert_eq!(
                kind(PrintError::Transfer { error, job }),
                FailureKind::Unavailable
            );
            assert_eq!(
                kind(PrintError::TransferStuck { job }),
                FailureKind::Unavailable
            );
        }
    }

    #[test]
    fn a_printer_in_editor_lite_mode_needs_attention() {
        let serial = SERIAL.to_owned();
        assert_eq!(
            kind(PrintError::EditorLite { serial }),
            FailureKind::NeedsAttention
        );
    }

    #[test]
    fn a_failed_transfer_that_is_not_a_disconnection_is_other() {
        for error in [
            TransferError::Cancelled,
            TransferError::Stall,
            TransferError::Fault,
            TransferError::InvalidArgument,
        ] {
            let job = JobSent::Maybe;
            assert_eq!(
                kind(PrintError::Transfer { error, job }),
                FailureKind::Other
            );
        }
    }

    #[test]
    fn a_refusal_from_the_job_or_the_printer_keeps_its_causes_kind() {
        let job = JobError::ResolutionMismatch {
            media_dots_per_inch: 360,
            head_dots_per_inch: 180,
        };
        assert_eq!(job.kind(), FailureKind::MediaMismatch);
        assert_eq!(
            kind(PrintError::Unprintable(job)),
            FailureKind::MediaMismatch
        );
        for (cause, expected) in [
            (ConversationError::NoTape, FailureKind::NeedsAttention),
            (ConversationError::StillPrinting, FailureKind::Busy),
            (
                ConversationError::TurnedOff { job: JobSent::No },
                FailureKind::Unavailable,
            ),
        ] {
            assert_eq!(cause.kind(), expected);
            assert_eq!(kind(PrintError::Printer(cause)), expected);
        }
    }

    #[test]
    fn a_failure_before_the_conversation_sent_no_job() {
        let serial = SERIAL.to_owned();
        let job = JobError::Empty {
            length: 0,
            height: 0,
        };
        for error in [
            PrintError::NotFound {
                serial: serial.clone(),
            },
            PrintError::EditorLite { serial },
            PrintError::Unprintable(job),
        ] {
            assert_eq!(error.job(), JobSent::No, "{error:?}");
        }
        assert_eq!(job.job(), JobSent::No);
    }

    #[test]
    fn a_transfer_failure_carries_whether_the_job_may_have_been_sent() {
        for job in [JobSent::No, JobSent::Maybe] {
            let error = TransferError::Disconnected;
            assert_eq!(PrintError::Transfer { error, job }.job(), job);
            assert_eq!(PrintError::TransferStuck { job }.job(), job);
        }
    }

    #[test]
    fn a_refusal_from_the_printer_keeps_its_causes_answer() {
        for cause in [
            ConversationError::StillPrinting,
            ConversationError::TurnedOff {
                job: JobSent::Maybe,
            },
            ConversationError::TimedOut {
                limit: Duration::ZERO,
                job: JobSent::No,
            },
        ] {
            assert_eq!(PrintError::Printer(cause.clone()).job(), cause.job());
        }
    }
}
