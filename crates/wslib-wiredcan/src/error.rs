use thiserror::Error;

use crate::id::IdError;

/// A typed frame shorter than its command's layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("WiredCAN command {command:#04x} needs {needed} bytes, got {got}")]
pub struct DecodeError {
    pub command: u8,
    pub needed: usize,
    pub got: usize,
}

/// A report or request that cannot be put on the wire for this profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum EncodeError {
    #[error("WiredCAN command {command:#04x} has no layout for this device type")]
    NoLayout { command: u8 },
    #[error("WiredCAN command {command:#04x} carries another unit on this device type")]
    UnitMismatch { command: u8 },
    #[error(
        "WiredCAN command {command:#04x} names input {input}, which this device type does not have"
    )]
    NoSuchInput { command: u8, input: u8 },
    #[error(
        "WiredCAN command {command:#04x} names LED {led}, which this device type does not have"
    )]
    NoSuchLed { command: u8, led: u8 },
    #[error("WiredCAN command {command:#04x} carries a value the device must not be sent")]
    OutOfRange { command: u8 },
    #[error("the frame's id does not fit")]
    Id(#[source] IdError),
}
