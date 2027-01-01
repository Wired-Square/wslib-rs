//! `[device]`: the product a catalogue describes, how to tell which model it
//! is, what it can handle, and the commands that drive it.
//!
//! Nothing here sends: [`IdentifiedDevice::plan`] gives the requests a command
//! makes, for the caller to send in order. A device on CAN is only listened to:
//! asking it for a value and commanding it are not in this version, though CAN
//! has ways to do both.

mod identify;
mod modbus;
mod names;
mod plan;
mod protocol;
mod read;
mod reference;
mod signal;
mod validate;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use identify::{IdentifiedDevice, IdentifyError};
pub use names::{
    AmountUnit, CAPABILITIES, COMMANDS, CapabilityInfo, CapabilityName, CommandInfo, CommandName,
    FROM_NAMES, FromInfo, FromName, KINDS, KindInfo, KindName,
};
pub use plan::{PlanError, RefusedWrite, StepError, WriteRequest};
pub use protocol::{DeviceProtocol, ProtocolError};
pub(crate) use protocol::{frame_sections, protocol_in_use};
pub(crate) use read::read_device;
pub(crate) use reference::pick_can_frame;
pub use reference::{MuxSelection, ReferenceError, ResolvedSignal};
pub use signal::{AmountLimits, Capability, CapabilityError, CapabilitySignal, WriteError};
pub use validate::notes;
pub(crate) use validate::validate_device;

/// The `[device]` section. A part that can't be read is left out, for
/// [`crate::validate::validate`] to report.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct Device {
    /// As the file spells it, a [`KindName`] or not. It only steers [`notes`]:
    /// a command it doesn't take is planned like any other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub make: Option<String>,
    /// As the file gives it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<DeviceProtocol>,
    /// [`Self::protocol`], or the only one the file has frames of. `None` where
    /// neither says, and then no reference means anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_in_use: Option<DeviceProtocol>,
    /// The protocol the file gives, or has the only frames of, where this
    /// version can't use it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modbus: Option<DeviceModbus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can: Option<DeviceCan>,
    /// The signal whose value tells the models apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identify: Option<SignalRef>,
    /// `[device.model.<name>]`, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<String, DeviceModel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery: Option<DeviceBattery>,
    /// `[device.solar_total]`, which wins over what the inputs add up to. Left
    /// out, they add up to the device's only where each one has `generated`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solar_total: Option<DeviceSolarTotal>,
    /// `[[ device.solar ]]`, one per input.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub solar: Vec<DeviceSolar>,
    /// `[[ device.meter ]]`, one per meter it reports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub meters: Vec<DeviceMeter>,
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

/// `[device.can]`: the bus the product expects, to check a connection against.
/// Never set a bus from it, as the wrong rate can stop every device there.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct DeviceCan {
    /// In bits a second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitrate: Option<u32>,
    /// The rate of a CAN FD frame's data, in bits a second.
    #[serde(
        default,
        alias = "data_bitrate",
        skip_serializing_if = "Option::is_none"
    )]
    pub data_bitrate: Option<u32>,
}

/// A signal by name, in a frame of the device's protocol by key;
/// [`Catalogue::resolve`](crate::model::Catalogue::resolve) finds it. Either
/// half may be missing while a file is being written.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct SignalRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    /// What else the file has here. Any of it may change what is meant, so a
    /// reference with some doesn't resolve. An edit op ignores this and keeps
    /// the keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_keys: Vec<String>,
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

/// `[device.battery]`: where each reading is. `power` is used before `voltage`
/// and `current` where all three are given. The energies are running totals,
/// never ones that reset each day.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct DeviceBattery {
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
    /// All the energy put into the battery, wherever it came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charged: Option<SignalRef>,
    /// All the energy taken out of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discharged: Option<SignalRef>,
    /// The part of `charged` that came from the grid: inside it, so never added
    /// to it.
    #[serde(
        default,
        alias = "charged_from_grid",
        skip_serializing_if = "Option::is_none"
    )]
    pub charged_from_grid: Option<SignalRef>,
    /// As `charged_from_grid`, from this device's own solar.
    #[serde(
        default,
        alias = "charged_from_solar",
        skip_serializing_if = "Option::is_none"
    )]
    pub charged_from_solar: Option<SignalRef>,
}

/// One `[[ device.solar ]]`: where each of an input's readings is. `power` is
/// used before `voltage` and `current` where all three are given.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct DeviceSolar {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<SignalRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voltage: Option<SignalRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<SignalRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power: Option<SignalRef>,
    /// The energy this input has made, a running total: a part of
    /// [`Device::solar_total`] where that is given, so never added to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated: Option<SignalRef>,
}

/// `[device.solar_total]`: what all of the device's solar has made.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct DeviceSolarTotal {
    /// A running total, never one that resets each day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated: Option<SignalRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum FlowDirection {
    Charging,
    Discharging,
}

/// One `[[ device.meter ]]`: where each of a meter's readings is, on a device of
/// any kind. `voltage` and `current` never stand in for `power`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct DeviceMeter {
    /// Which meter it is, needed and unique on a device with several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Active power.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power: Option<SignalRef>,
    /// The energy that has flowed into what is measured: a running total, never
    /// one that resets each day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported: Option<SignalRef>,
    /// As `imported`, out of what is measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported: Option<SignalRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voltage: Option<SignalRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<SignalRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frequency: Option<SignalRef>,
    /// What a positive `power` means. Left out with an unsigned `power`, it is
    /// importing; a signed one needs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub positive: Option<MeterDirection>,
}

/// Which way power flows, by what is measured: a grid meter imports from the
/// grid into the building.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum MeterDirection {
    Importing,
    Exporting,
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
    /// What else the file has here, which stops the command, as on a
    /// [`SignalRef`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_keys: Vec<String>,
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
    /// What else the file has here, which stops the command, as on a
    /// [`SignalRef`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_keys: Vec<String>,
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
    /// What else the file has here, which stops the command, as on a
    /// [`SignalRef`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_keys: Vec<String>,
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
