use std::error::Error;
use std::fmt;

use super::Head;
use crate::{Cut, Failure, FailureKind, JobSent, Raster};

const BITS_PER_BYTE: u16 = u8::BITS as u16;
const FIRST_BIT: u8 = 1 << (u8::BITS - 1);
const INVALIDATE_LENGTH: usize = 100;
const INITIALISE: [u8; 2] = [0x1b, 0x40];
const REQUEST_STATUS: [u8; 3] = [0x1b, 0x69, 0x53];
const RASTER_MODE: [u8; 4] = [0x1b, 0x69, 0x61, 0x01];
const VARIOUS_MODE: [u8; 3] = [0x1b, 0x69, 0x4d];
const AUTO_CUT: u8 = 0x40;
const ADVANCED_MODE: [u8; 3] = [0x1b, 0x69, 0x4b];
const CUT_AT_END: u8 = 0x08;
const CHAIN_PRINTING: u8 = 0x00;
const MARGIN: [u8; 3] = [0x1b, 0x69, 0x64];
const COMPRESSION_TIFF: [u8; 2] = [0x4d, 0x02];
const RASTER_LINE: u8 = 0x47;
const BLANK_LINE: u8 = 0x5a;
const PRINT_AND_FEED: u8 = 0x1a;
const LITERAL_RUN_MAX: u16 = 128;

/// The stock a job feeds at each end of its raster unless told otherwise, in dots.
pub const DEFAULT_MARGIN_DOTS: u16 = 14;

/// How a job is cut, and the stock it feeds at each end of its raster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct JobOptions {
    /// Whether the label is cut off or held for the next one.
    pub cut: Cut,
    /// The blank dots fed before the raster and after it.
    pub margin_dots: u16,
}

impl JobOptions {
    /// Options for `cut` with a margin of [`DEFAULT_MARGIN_DOTS`].
    pub fn new(cut: Cut) -> Self {
        Self {
            cut,
            margin_dots: DEFAULT_MARGIN_DOTS,
        }
    }

    /// The same options with a margin of `dots`.
    pub fn with_margin_dots(mut self, dots: u16) -> Self {
        self.margin_dots = dots;
        self
    }
}

/// Why a raster cannot be printed on a head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JobError {
    /// The raster's media has more printable dots than the head has dots.
    TallerThanHead {
        /// The media's printable dots.
        media_dots: u16,
        /// The head's dots.
        head_dots: u16,
    },
    /// The raster's media and the head differ in dots per inch.
    ResolutionMismatch {
        /// The media's dots per inch.
        media_dots_per_inch: u16,
        /// The head's dots per inch.
        head_dots_per_inch: u16,
    },
    /// The raster has no dots.
    Empty {
        /// The raster's length along the stock.
        length: usize,
        /// The raster's height across the stock.
        height: u16,
    },
}

impl fmt::Display for JobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TallerThanHead {
                media_dots,
                head_dots,
            } => write!(
                f,
                "the raster is {media_dots} dots high and the head has {head_dots}"
            ),
            Self::ResolutionMismatch {
                media_dots_per_inch,
                head_dots_per_inch,
            } => write!(
                f,
                "the raster is {media_dots_per_inch} dpi and the head is {head_dots_per_inch} dpi"
            ),
            Self::Empty { length, height } => {
                write!(f, "the raster is empty: {length} long and {height} high")
            }
        }
    }
}

impl Error for JobError {}

impl Failure for JobError {
    fn kind(&self) -> FailureKind {
        match self {
            Self::TallerThanHead { .. } | Self::ResolutionMismatch { .. } => {
                FailureKind::MediaMismatch
            }
            Self::Empty { .. } => FailureKind::Other,
        }
    }

    fn job(&self) -> JobSent {
        JobSent::No
    }
}

/// The bytes that clear a printer's input, initialise it and ask for its status.
pub fn status_request() -> Vec<u8> {
    let mut bytes = vec![0; INVALIDATE_LENGTH];
    bytes.extend(INITIALISE);
    bytes.extend(REQUEST_STATUS);
    bytes
}

/// The bytes that print `raster` on `head`, to be sent after [`status_request`].
///
/// The raster is centred on the head, one line for each position along it.
pub fn job(raster: &Raster, head: Head, options: JobOptions) -> Result<Vec<u8>, JobError> {
    let media = raster.media();
    if media.dots_per_inch != head.dots_per_inch {
        return Err(JobError::ResolutionMismatch {
            media_dots_per_inch: media.dots_per_inch,
            head_dots_per_inch: head.dots_per_inch,
        });
    }
    if media.printable_dots > head.dots {
        return Err(JobError::TallerThanHead {
            media_dots: media.printable_dots,
            head_dots: head.dots,
        });
    }
    if raster.is_empty() {
        return Err(JobError::Empty {
            length: raster.length(),
            height: raster.height(),
        });
    }

    let line_bytes = head.dots.div_ceil(BITS_PER_BYTE);
    let packed_length = (line_bytes + line_bytes.div_ceil(LITERAL_RUN_MAX)).to_le_bytes();
    let offset = (head.dots - media.printable_dots) / 2;

    let mut lines = Vec::new();
    let mut line = vec![0u8; usize::from(line_bytes)];
    for along in 0..raster.length() {
        line.fill(0);
        for (across, _) in (0..)
            .zip(raster.column(along).into_iter().flatten())
            .filter(|(_, dot)| *dot)
        {
            let bit: u16 = offset + across;
            line[usize::from(bit / BITS_PER_BYTE)] |= FIRST_BIT >> (bit % BITS_PER_BYTE);
        }
        lines.push(RASTER_LINE);
        lines.extend(packed_length);
        for run in line.chunks(usize::from(LITERAL_RUN_MAX)) {
            lines.push((run.len() - 1) as u8);
            lines.extend(run);
        }
    }
    Ok(framed(options, &lines))
}

/// The bytes that cut out a waiting label, to be sent after [`status_request`].
///
/// It is a job of one blank line, cut at its end: a printer ignores a job with no line.
pub fn eject() -> Vec<u8> {
    framed(JobOptions::new(Cut::Each), &[BLANK_LINE])
}

fn framed(options: JobOptions, lines: &[u8]) -> Vec<u8> {
    let advanced = match options.cut {
        Cut::Each => CUT_AT_END,
        Cut::Chain => CHAIN_PRINTING,
    };
    let mut bytes = Vec::new();
    bytes.extend(RASTER_MODE);
    bytes.extend(VARIOUS_MODE);
    bytes.push(AUTO_CUT);
    bytes.extend(ADVANCED_MODE);
    bytes.push(advanced);
    bytes.extend(MARGIN);
    bytes.extend(options.margin_dots.to_le_bytes());
    bytes.extend(COMPRESSION_TIFF);
    bytes.extend(lines);
    bytes.push(PRINT_AND_FEED);
    bytes
}
