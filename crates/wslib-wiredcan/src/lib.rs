//! The WiredCAN protocol as a sans-io codec: the 29-bit id, device types and the [`Profile`] that holds each type's
//! layouts, typed [`Report`]s from a device and [`Request`]s from a host. `docs/wiredcan.md` is the written spec.

mod alarm;
pub mod command;
mod device;
mod error;
mod float;
mod id;
mod report;
mod request;
mod wiegand;

pub use alarm::{
    AlarmChannel, AlarmInputState, AlarmThresholds, AlarmUnit, Level, ThresholdOrderError,
    Thresholds,
};
pub use device::{
    AlarmLayout, Capabilities, CapabilityFlags, DeviceType, FirmwareVersion, OutputKind, Profile,
    TemperatureUnit,
};
pub use error::{DecodeError, EncodeError};
pub use float::WireF32;
pub use id::{ADDRESS_MAX, CanId, IdError};
pub use report::{
    ALARM_STATE_INPUTS, BlePower, BuildStamp, LedColour, Report, Temperature, TouchKind, Voltage,
};
pub use request::Request;
pub use wiegand::Wiegand26;

fn take<const N: usize>(command: u8, data: &[u8]) -> Result<[u8; N], DecodeError> {
    data.first_chunk().copied().ok_or(DecodeError {
        command,
        needed: N,
        got: data.len(),
    })
}

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
