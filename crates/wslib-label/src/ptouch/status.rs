use std::error::Error;
use std::fmt;

use super::Head;
use crate::Media;

/// The length of a status record in bytes.
pub const STATUS_LENGTH: usize = 32;

const HEADER: [u8; 3] = [0x80, 0x20, 0x42];
const ERROR_1: usize = 8;
const ERROR_2: usize = 9;
const MEDIA_WIDTH: usize = 10;
const MEDIA_TYPE: usize = 11;
const STATUS_TYPE: usize = 18;
const PHASE_TYPE: usize = 19;
const NOTIFICATION: usize = 22;
const NO_NOTIFICATION: u8 = 0x00;
const TAPE_COLOUR: usize = 24;
const TEXT_COLOUR: usize = 25;

const FAULT_BYTES: usize = 2;
const FAULT_BITS: [(Fault, usize, u8); 7] = [
    (Fault::NoMedia, 0, 1 << 0),
    (Fault::CutterJam, 0, 1 << 2),
    (Fault::WeakBatteries, 0, 1 << 3),
    (Fault::HighVoltageAdapter, 0, 1 << 6),
    (Fault::WrongMedia, 1, 1 << 0),
    (Fault::CoverOpen, 1, 1 << 4),
    (Fault::Overheating, 1, 1 << 5),
];

struct Tape {
    width: u8,
    dots_per_inch: u16,
    printable_dots: u16,
}

const fn tape(width: u8, dots_per_inch: u16, printable_dots: u16) -> Tape {
    Tape {
        width,
        dots_per_inch,
        printable_dots,
    }
}

const TAPES: [Tape; 6] = [
    tape(4, 180, 24),
    tape(6, 180, 32),
    tape(9, 180, 52),
    tape(12, 180, 76),
    tape(18, 180, 120),
    tape(24, 180, 128),
];

/// One fault a printer reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Fault {
    /// No tape is loaded.
    NoMedia,
    /// The cutter is jammed.
    CutterJam,
    /// The batteries are weak.
    WeakBatteries,
    /// A high-voltage adapter is connected.
    HighVoltageAdapter,
    /// The loaded tape is not the one the job asked for.
    WrongMedia,
    /// The cover is open.
    CoverOpen,
    /// The head is too hot.
    Overheating,
}

/// The faults in a status record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Faults {
    raw: [u8; FAULT_BYTES],
}

impl Faults {
    /// Whether the printer reports `fault`.
    pub fn contains(self, fault: Fault) -> bool {
        self.iter().any(|set| set == fault)
    }

    /// The faults the printer reports.
    pub fn iter(self) -> impl Iterator<Item = Fault> {
        FAULT_BITS
            .into_iter()
            .filter(move |(_, byte, mask)| self.raw[*byte] & mask != 0)
            .map(|(fault, _, _)| fault)
    }

    /// Whether no bit is set, a bit no [`Fault`] names included.
    pub fn is_empty(self) -> bool {
        self.raw == [0; FAULT_BYTES]
    }

    /// The record's two error information bytes as sent.
    pub fn raw(self) -> [u8; FAULT_BYTES] {
        self.raw
    }
}

/// The kind of stock a printer holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MediaType {
    /// No tape is loaded.
    NoMedia,
    /// Laminated tape.
    Laminated,
    /// Non-laminated tape.
    NonLaminated,
    /// Fabric tape.
    Fabric,
    /// Heat-shrink tube.
    HeatShrinkTube,
    /// Flexi tape.
    Flexi,
    /// Flexible ID tape.
    FlexibleId,
    /// Satin tape.
    Satin,
    /// Tape the printer cannot use.
    Incompatible,
    /// A code this crate does not name.
    Other(u8),
}

impl MediaType {
    fn from_code(code: u8) -> Self {
        match code {
            0x00 => Self::NoMedia,
            0x01 => Self::Laminated,
            0x03 => Self::NonLaminated,
            0x04 => Self::Fabric,
            0x11 | 0x17 => Self::HeatShrinkTube,
            0x13 => Self::Flexi,
            0x14 => Self::FlexibleId,
            0x15 => Self::Satin,
            0xff => Self::Incompatible,
            other => Self::Other(other),
        }
    }
}

/// Why a printer sent a status record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StatusType {
    /// The reply to a status request.
    Reply,
    /// Printing completed.
    PrintingCompleted,
    /// An error occurred.
    ErrorOccurred,
    /// The printer was turned off.
    TurnedOff,
    /// A notification.
    Notification,
    /// The phase changed.
    PhaseChange,
    /// A code this crate does not name.
    Other(u8),
}

impl StatusType {
    fn from_code(code: u8) -> Self {
        match code {
            0x00 => Self::Reply,
            0x01 => Self::PrintingCompleted,
            0x02 => Self::ErrorOccurred,
            0x04 => Self::TurnedOff,
            0x05 => Self::Notification,
            0x06 => Self::PhaseChange,
            other => Self::Other(other),
        }
    }
}

/// The phase a printer is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StatusPhase {
    /// Ready for a job.
    Ready,
    /// Printing.
    Printing,
    /// A code this crate does not name.
    Other(u8),
}

impl StatusPhase {
    fn from_code(code: u8) -> Self {
        match code {
            0x00 => Self::Ready,
            0x01 => Self::Printing,
            other => Self::Other(other),
        }
    }
}

/// What a notification record tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Notification {
    /// The head started cooling.
    CoolingStarted,
    /// The head finished cooling.
    CoolingFinished,
    /// A code this crate does not name.
    Other(u8),
}

impl Notification {
    fn from_code(code: u8) -> Option<Self> {
        match code {
            NO_NOTIFICATION => None,
            0x03 => Some(Self::CoolingStarted),
            0x04 => Some(Self::CoolingFinished),
            other => Some(Self::Other(other)),
        }
    }
}

/// Why a status record could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatusError {
    /// The record does not start as a status record does.
    NotStatus {
        /// The record's first three bytes.
        header: [u8; 3],
    },
    /// The printer holds no tape.
    NoTape,
    /// The printer holds tape it reports as one it cannot use.
    IncompatibleTape,
    /// No printable height is known for the tape on this head.
    UnknownTape {
        /// The tape width the printer reported, in millimetres.
        width: u8,
    },
}

impl fmt::Display for StatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotStatus { header } => write!(
                f,
                "not a status record: it starts {:02x} {:02x} {:02x}",
                header[0], header[1], header[2]
            ),
            Self::NoTape => f.write_str("the printer holds no tape"),
            Self::IncompatibleTape => f.write_str("the printer holds tape it cannot use"),
            Self::UnknownTape { width } => {
                write!(f, "no printable height is known for {width} mm tape")
            }
        }
    }
}

impl Error for StatusError {}

/// A printer's status record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Status {
    /// The faults the printer reports.
    pub faults: Faults,
    /// The loaded tape's width in millimetres as the printer reports it, 0 with none.
    pub media_width: u8,
    /// The kind of stock loaded.
    pub media_type: MediaType,
    /// Why the printer sent the record.
    pub status_type: StatusType,
    /// The phase the printer is in.
    pub phase: StatusPhase,
    /// What the record notifies of, `None` when it notifies of nothing.
    pub notification: Option<Notification>,
    /// The printer's code for the tape's colour.
    pub tape_colour: u8,
    /// The printer's code for the text's colour.
    pub text_colour: u8,
}

impl Status {
    /// Reads a status record.
    pub fn parse(record: &[u8; STATUS_LENGTH]) -> Result<Self, StatusError> {
        let header = [record[0], record[1], record[2]];
        if header != HEADER {
            return Err(StatusError::NotStatus { header });
        }
        Ok(Self {
            faults: Faults {
                raw: [record[ERROR_1], record[ERROR_2]],
            },
            media_width: record[MEDIA_WIDTH],
            media_type: MediaType::from_code(record[MEDIA_TYPE]),
            status_type: StatusType::from_code(record[STATUS_TYPE]),
            phase: StatusPhase::from_code(record[PHASE_TYPE]),
            notification: Notification::from_code(record[NOTIFICATION]),
            tape_colour: record[TAPE_COLOUR],
            text_colour: record[TEXT_COLOUR],
        })
    }

    /// The loaded tape as media on `head`.
    ///
    /// A width of 0, a media type of none or the no-media fault is
    /// [`StatusError::NoTape`], and then a media type of incompatible is
    /// [`StatusError::IncompatibleTape`]. A width with no known printable height at the
    /// head's resolution, or one taller than the head, is
    /// [`StatusError::UnknownTape`].
    pub fn media(&self, head: Head) -> Result<Media, StatusError> {
        let none = self.media_width == 0
            || self.media_type == MediaType::NoMedia
            || self.faults.contains(Fault::NoMedia);
        if none {
            return Err(StatusError::NoTape);
        }
        if self.media_type == MediaType::Incompatible {
            return Err(StatusError::IncompatibleTape);
        }
        tape_media(self.media_width, head).ok_or(StatusError::UnknownTape {
            width: self.media_width,
        })
    }
}

/// The media of tape whose nominal width, as a printer reports it, is `width_mm`, on `head`.
///
/// It is `None` where no printable height is known for that width at the
/// head's resolution, or where that height does not fit the head. Only the
/// 9 mm row, 52 dots at 180 dpi, is confirmed against a printer; the other
/// rows are unconfirmed, as is 3.5 mm tape being reported as 4 mm.
pub fn tape_media(width_mm: u8, head: Head) -> Option<Media> {
    TAPES
        .iter()
        .find(|tape| {
            tape.width == width_mm
                && tape.dots_per_inch == head.dots_per_inch
                && tape.printable_dots <= head.dots
        })
        .map(|tape| Media::new(tape.printable_dots, tape.dots_per_inch).with_width_mm(tape.width))
}
