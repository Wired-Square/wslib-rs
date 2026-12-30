use std::error::Error;
use std::fmt;
use std::path::PathBuf;

use crate::error::{FlashError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum FlashStage {
    Connecting,
    Erasing,
    Writing,
    Verifying,
    Resetting,
    Booting,
}

/// A step within a stage. Its `Display` is one line for a person, without the
/// [`cause`](Self::cause).
#[derive(Debug)]
#[non_exhaustive]
pub enum Progress {
    /// An external tool's own line, or a sentence replayed from another host.
    Text(String),
    /// What answered: the chip or the USB device.
    Connected(String),
    /// A running application is asked to restart in DFU mode.
    Detaching {
        device: String,
    },
    /// The detach request failed, as it does when the device leaves the bus
    /// before it answers; the wait for DFU mode goes on.
    DetachUnanswered(Box<dyn Error + Send + Sync>),
    WaitingForDfuMode {
        usb_serial: String,
    },
    /// The device's ttys are back after the flash.
    Back {
        usb_serial: String,
        ttys: Vec<String>,
    },
    /// Which fields of the bootloader's image header were rewritten.
    PatchedHeader(String),
    /// A flash read was written to `path`.
    Saved {
        bytes: u64,
        path: PathBuf,
    },
    /// The device did not give its buffer sizes, so the upload keeps the
    /// session's chunk size; the cause is a `wslib_mcumgr::Error`.
    DefaultChunkSize(Box<dyn Error + Send + Sync>),
    /// The upload lost ground and goes on from `offset`.
    Resuming {
        offset: usize,
    },
    /// The device took the whole image without saying that it matches its hash.
    NoHashVerdict,
    /// The image is marked to boot once.
    MarkingForTest,
    /// The image is marked to boot from now on.
    Confirming,
    /// A cancel was seen, and the device is reset to stop its transfer.
    Cancelling,
}

impl Progress {
    #[cfg(any(feature = "dfu", feature = "dfu-util"))]
    pub(crate) fn back(usb_serial: &str, ports: &[crate::SerialPort]) -> Self {
        Self::Back {
            usb_serial: usb_serial.to_owned(),
            ttys: ports.iter().map(|p| p.path.clone()).collect(),
        }
    }

    /// Why the step went as it did, for a sink that writes it after the line.
    pub fn cause(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DetachUnanswered(cause) | Self::DefaultChunkSize(cause) => Some(&**cause),
            _ => None,
        }
    }
}

impl From<String> for Progress {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl fmt::Display for Progress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f.write_str(text),
            Self::Connected(what) => write!(f, "Connected: {what}"),
            Self::Detaching { device } => write!(f, "Detaching {device} into DFU mode"),
            Self::DetachUnanswered(_) => {
                f.write_str("DFU_DETACH failed; waiting for DFU mode anyway")
            }
            Self::WaitingForDfuMode { usb_serial } => {
                write!(f, "Waiting for {usb_serial} to re-enumerate in DFU mode…")
            }
            Self::Back { usb_serial, ttys } => {
                write!(f, "{usb_serial} is back on {}", ttys.join(", "))
            }
            Self::PatchedHeader(notes) => write!(f, "Patched image header: {notes}"),
            Self::Saved { bytes, path } => write!(f, "Saved {bytes} bytes to {}", path.display()),
            Self::DefaultChunkSize(_) => f.write_str("Keeping the default chunk size"),
            Self::Resuming { offset } => write!(f, "Resuming the upload from offset {offset}"),
            Self::NoHashVerdict => {
                f.write_str("The device did not say whether the image matches its hash")
            }
            Self::MarkingForTest => f.write_str("Marking the image to boot once"),
            Self::Confirming => f.write_str("Confirming the image"),
            Self::Cancelling => f.write_str("Cancellation requested — resetting device…"),
        }
    }
}

/// Sink for flash progress; every method but `on_progress` has a default.
pub trait FlashProgress: Send {
    fn on_progress(&mut self, progress: Progress);

    /// By default `message` goes to `on_progress` as [`Progress::Text`].
    fn on_stage(&mut self, _stage: FlashStage, message: &str) {
        self.on_progress(message.to_owned().into());
    }

    fn on_target(&mut self, _chip: &str) {}

    fn on_bytes(&mut self, _done: u64, _total: u64) {}

    fn cancelled(&self) -> bool {
        false
    }
}

/// Collects every line it is given, without its cause; for tests and simple
/// CLIs.
#[derive(Debug, Default)]
pub struct LogProgress(pub Vec<String>);

impl FlashProgress for LogProgress {
    fn on_progress(&mut self, progress: Progress) {
        self.0.push(progress.to_string());
    }
}

pub fn check_cancel(progress: &dyn FlashProgress) -> Result<()> {
    if progress.cancelled() {
        Err(FlashError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_sent_as_text_reads_the_same_once_replayed() {
        let sent = Progress::Back {
            usb_serial: "58:8C".into(),
            ttys: vec!["/dev/ttyACM0".into(), "/dev/ttyACM1".into()],
        }
        .to_string();
        assert_eq!(sent, "58:8C is back on /dev/ttyACM0, /dev/ttyACM1");

        assert_eq!(Progress::from(sent.clone()).to_string(), sent);
    }

    #[test]
    fn a_stage_reaches_a_sink_of_lines_alone_as_its_message() {
        let mut log = LogProgress::default();
        log.on_stage(FlashStage::Connecting, "Opening /dev/ttyACM0");
        assert_eq!(log.0, ["Opening /dev/ttyACM0"]);
    }
}
