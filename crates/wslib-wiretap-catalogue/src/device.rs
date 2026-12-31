//! `[device]`: the product a catalogue describes, how to tell which model it
//! is, what it can handle, and the commands that drive it over Modbus.
//!
//! Nothing here sends: [`IdentifiedDevice::plan`] gives the requests a command
//! makes, for the caller to send in order.

mod identify;
mod names;
mod plan;
mod read;
mod signal;
mod validate;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use identify::{IdentifiedDevice, IdentifyError};
pub use names::{
    AmountUnit, CAPABILITIES, COMMANDS, CapabilityInfo, CapabilityName, CommandInfo, CommandName,
    FROM_NAMES, FromInfo, FromName,
};
pub use plan::{PlanError, RefusedWrite, StepError, WriteRequest};
pub(crate) use read::read_device;
pub use signal::{
    AmountLimits, Capability, CapabilityError, CapabilitySignal, ReferenceError, WriteError,
};
pub use validate::notes;
pub(crate) use validate::validate_device;

/// The `[device]` section. A part that can't be read is left out, for
/// [`crate::validate::validate`] to report.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct Device {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub make: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modbus: Option<DeviceModbus>,
    /// The signal whose value tells the models apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identify: Option<SignalRef>,
    /// `[device.model.<name>]`, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<String, DeviceModel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery: Option<DeviceReadings>,
    /// `[[ device.solar ]]`, one per input.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub solar: Vec<DeviceReadings>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub capability: BTreeMap<CapabilityName, CapabilitySource>,
    /// `[device.command.<name>]`, by the name the file gives, known or not.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub commands: BTreeMap<String, DeviceCommand>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<DeviceLimits>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tried_on: Vec<TriedOn>,
}

/// `[device.modbus]`: how the product is reached.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct DeviceModbus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// A `[frame.modbus.<frame>]` signal, by name. Either half may be missing while
/// a file is being written.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct SignalRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
}

/// One `[device.model.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct DeviceModel {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identify: Option<IdentifyValue>,
}

/// An identify signal's value: a whole number, or an enum name or text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(untagged)]
pub enum IdentifyValue {
    Number(i64),
    Text(String),
}

/// `[device.battery]` or one `[[ device.solar ]]`: where each reading is. `power`
/// is used before `voltage` and `current` where all three are given.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct DeviceReadings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<SignalRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voltage: Option<SignalRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<SignalRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power: Option<SignalRef>,
    /// What a positive `current` or `power` means.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub positive: Option<FlowDirection>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum FlowDirection {
    Charging,
    Discharging,
}

/// Where a capability comes from: a number of watts, or a signal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(untagged)]
pub enum CapabilitySource {
    Watts(f64),
    Signal(SignalRef),
}

/// One `[device.command.<name>]`: its steps, sent in order.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct DeviceCommand {
    #[serde(default)]
    pub steps: Vec<CommandStep>,
}

/// One step: signals of one frame, written as one request.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct CommandStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<String>,
    #[serde(default)]
    pub writes: Vec<CommandWrite>,
}

/// One signal's write. A sound one has exactly one of `value` and `from`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct CommandWrite {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<WriteValue>,
    /// As the file spells it, a [`FromName`] or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

/// A fixed value: a number in the signal's own unit, or an enum name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(untagged)]
pub enum WriteValue {
    Number(f64),
    Name(String),
}

/// `[device.limits]`: the author's cautions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct DeviceLimits {
    #[serde(
        default,
        alias = "writes_per_register_per_day",
        skip_serializing_if = "Option::is_none"
    )]
    pub writes_per_register_per_day: Option<u32>,
}

/// One `[[ device.tried_on ]]`: the author's claim, not proof.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct TriedOn {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware: Option<String>,
}
