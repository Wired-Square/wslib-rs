use crate::alarm::{AlarmInputState, AlarmThresholds};
use crate::command as c;
use crate::device::Profile;
use crate::error::EncodeError;
use crate::float::WireF32;
use crate::id::CanId;
use crate::report::{
    BlePower, LedColour, TOUCH_SENSITIVITY, TOUCH_WINDOW, sensitivity_payload, targets_payload,
    thresholds_payload, window_payload,
};

/// A frame from a host to a device. The payload's length decides what a device does with it, so each form has its own variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Capabilities,
    Presence,
    Led {
        led: u8,
    },
    /// Lost when the device restarts; a WiredTouch's firmware overwrites LED 3. Refused with a brightness over
    /// [`LedColour::BRIGHTNESS_MAX`].
    SetLed {
        led: u8,
        colour: LedColour,
    },
    SetOutput {
        output: u8,
        on: bool,
    },
    /// A WiredReader does not answer this.
    Outputs,
    /// Bit n is output n.
    SetOutputs {
        bitmap: u32,
    },
    Voltage {
        input: u8,
    },
    AlarmState,
    Armed,
    /// Bit n is input n.
    SetArmed {
        bitmap: u16,
    },
    ArmChannel {
        input: u8,
    },
    SetArmChannel {
        input: u8,
        armed: bool,
    },
    Thresholds {
        input: u8,
    },
    /// Persists on the device.
    SetThresholds {
        input: u8,
        thresholds: AlarmThresholds,
    },
    /// Answered with the input's present state, not its target.
    SetTarget {
        input: u8,
        target: AlarmInputState,
    },
    Targets,
    /// From input 0; inputs past the end are set to short circuit.
    SetTargets(Vec<AlarmInputState>),
    FaultReset,
    TouchSensitivity,
    /// Persists, and re-measures every pad's baseline, so no pad may be touched meanwhile. Nearer 1 is more sensitive;
    /// refused unless strictly between 0 and 1.
    SetTouchSensitivity {
        sensitivity: WireF32,
    },
    TouchWindow,
    /// Persists. Refused below 2, where the device's half-window wait is 0 and its touch task spins while a pad is held.
    SetTouchWindow {
        window_ms: u16,
    },
    BlePower,
    SetBlePower(BlePower),
    BleOnBoot,
    /// Persists, and restarts the device.
    SetBleOnBoot {
        enabled: bool,
    },
    ReportInterval {
        input: u8,
    },
    /// Not answered.
    SetReportInterval {
        input: u8,
        interval_s: u8,
    },
    OtaStart,
    OtaRollback,
    Restart,
    /// Erases every setting the device keeps, then restarts it.
    EraseConfig,
    WifiStart,
    WifiStop,
    ProvisioningStart,
    ProvisioningStop,
    ProvisioningReset,
    Version,
    Build,
}

impl Request {
    /// The id and payload that send this request to the device at `address`.
    pub fn frame(&self, address: u32, profile: &Profile) -> Result<(u32, Vec<u8>), EncodeError> {
        let command = self.command();
        let id = CanId {
            to_device: true,
            address,
            command,
        }
        .encode()
        .map_err(EncodeError::Id)?;
        if !profile.has_layout(command) {
            return Err(EncodeError::NoLayout { command });
        }
        let data = match self {
            Self::Led { led } | Self::SetLed { led, .. } if *led >= profile.leds => {
                return Err(EncodeError::NoSuchLed { command, led: *led });
            }
            Self::Led { led } => vec![*led],
            Self::SetLed { colour, .. } if colour.brightness > LedColour::BRIGHTNESS_MAX => {
                return Err(EncodeError::OutOfRange { command });
            }
            Self::SetLed { led, colour } => colour.payload(*led),
            Self::SetOutput { output: index, on }
            | Self::SetArmChannel {
                input: index,
                armed: on,
            } => {
                vec![*index, u8::from(*on)]
            }
            Self::SetOutputs { bitmap } => bitmap.to_le_bytes().to_vec(),
            Self::Voltage { input } => vec![
                profile
                    .alarm(command)?
                    .wire_channel(profile, *input, command)?,
            ],
            Self::SetArmed { bitmap } => bitmap.to_le_bytes().to_vec(),
            Self::ArmChannel { input }
            | Self::Thresholds { input }
            | Self::ReportInterval { input } => vec![*input],
            Self::SetThresholds { input, thresholds } => {
                thresholds_payload(profile, *input, thresholds)?
            }
            Self::SetTarget { input, target } => vec![*input, *target as u8],
            Self::SetTargets(targets) => targets_payload(profile, targets)?,
            Self::TouchSensitivity => vec![TOUCH_SENSITIVITY],
            Self::SetTouchSensitivity { sensitivity } => {
                if !(sensitivity.get() > 0.0 && sensitivity.get() < 1.0) {
                    return Err(EncodeError::OutOfRange { command });
                }
                sensitivity_payload(*sensitivity)
            }
            Self::TouchWindow => vec![TOUCH_WINDOW],
            Self::SetTouchWindow { window_ms: 0..=1 } => {
                return Err(EncodeError::OutOfRange { command });
            }
            Self::SetTouchWindow { window_ms } => window_payload(*window_ms),
            Self::SetBlePower(power) => power.encode().to_vec(),
            Self::SetBleOnBoot { enabled } => vec![u8::from(*enabled)],
            Self::SetReportInterval { input, interval_s } => vec![*input, 0, *interval_s],
            _ => vec![],
        };
        Ok((id, data))
    }

    pub fn command(&self) -> u8 {
        match self {
            Self::Capabilities => c::CAPABILITIES,
            Self::Presence => c::PRESENCE,
            Self::Led { .. } | Self::SetLed { .. } => c::LED,
            Self::SetOutput { .. } => c::OUTPUT,
            Self::Outputs | Self::SetOutputs { .. } => c::OUTPUTS,
            Self::Voltage { .. } => c::VOLTAGE,
            Self::AlarmState => c::ALARM_STATE,
            Self::Armed | Self::SetArmed { .. } => c::ARM_BULK,
            Self::ArmChannel { .. } | Self::SetArmChannel { .. } => c::ARM_CHANNEL,
            Self::Thresholds { .. } | Self::SetThresholds { .. } => c::THRESHOLDS,
            Self::SetTarget { .. } | Self::Targets | Self::SetTargets(_) => c::INPUT_TARGET,
            Self::FaultReset => c::FAULT_RESET,
            Self::TouchSensitivity
            | Self::SetTouchSensitivity { .. }
            | Self::TouchWindow
            | Self::SetTouchWindow { .. } => c::TOUCH_SETTINGS,
            Self::BlePower | Self::SetBlePower(_) => c::BLE_POWER,
            Self::BleOnBoot | Self::SetBleOnBoot { .. } => c::BLE_ON_BOOT,
            Self::ReportInterval { .. } | Self::SetReportInterval { .. } => c::REPORT_INTERVAL,
            Self::OtaStart => c::OTA,
            Self::OtaRollback => c::OTA_ROLLBACK,
            Self::Restart => c::RESTART,
            Self::EraseConfig => c::ERASE_CONFIG,
            Self::WifiStart => c::WIFI_START,
            Self::WifiStop => c::WIFI_STOP,
            Self::ProvisioningStart => c::PROVISIONING_START,
            Self::ProvisioningStop => c::PROVISIONING_STOP,
            Self::ProvisioningReset => c::PROVISIONING_RESET,
            Self::Version => c::VERSION,
            Self::Build => c::BUILD,
        }
    }
}
