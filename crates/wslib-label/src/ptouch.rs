//! The Brother P-touch raster protocol, sans-io: the status request, the
//! status record, the job that prints a [`Raster`](crate::Raster), and the
//! [`Conversation`] that carries a job through.
//!
//! Seen from a PT-P700: the status reply of a ready printer holding 9 mm
//! laminated tape, the phase change to printing, printing completed and the
//! phase change to ready. The printable dots of the other tape widths are
//! unconfirmed. The fault bits, the cooling notifications, the error and
//! turned-off records and a reply in the printing phase are from the
//! manufacturer's command reference; none of those was seen from a printer.
//!
//! With the `transport` feature, `usb` is a P-touch
//! [`Printer`](crate::Printer) over USB on Linux and macOS; macOS is
//! untested.

mod conversation;
mod job;
mod status;
#[cfg(all(feature = "transport", any(target_os = "linux", target_os = "macos")))]
pub mod usb;

pub use conversation::{
    COOLING_LIMIT, Conversation, ConversationError, JOB_FIXED_LIMIT, JOB_PER_DOT_LIMIT,
    READY_LIMIT, STATUS_REPLY_LIMIT, Step, UNREAD_LIMIT,
};
pub use job::{DEFAULT_MARGIN_DOTS, JobError, JobOptions, eject, job, status_request};
pub use status::{
    Fault, Faults, MediaType, Notification, STATUS_LENGTH, Status, StatusError, StatusPhase,
    StatusType, tape_media,
};

/// A print head: its dots across the stock, and their pitch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Head {
    /// The dots across the head.
    pub dots: u16,
    /// The dots per inch, across and along the stock.
    pub dots_per_inch: u16,
}

impl Head {
    /// A head of `dots` across the stock at `dots_per_inch`.
    pub const fn new(dots: u16, dots_per_inch: u16) -> Self {
        Self {
            dots,
            dots_per_inch,
        }
    }
}

const PT_P700_DOTS: u16 = 128;
const PT_P700_DOTS_PER_INCH: u16 = 180;

/// The PT-P700's head.
pub const PT_P700: Head = Head::new(PT_P700_DOTS, PT_P700_DOTS_PER_INCH);
