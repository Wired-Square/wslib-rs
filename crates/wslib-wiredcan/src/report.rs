use std::fmt;

use crate::alarm::{AlarmChannel, AlarmInputState, AlarmThresholds, AlarmUnit, Level, Thresholds};
use crate::command as c;
use crate::device::{AlarmLayout, Capabilities, FirmwareVersion, Profile, TemperatureUnit};
use crate::error::{DecodeError, EncodeError};
use crate::float::WireF32;
use crate::take;

/// The inputs a 0x33 alarm state report carries, two to a byte; a device with fewer leaves the rest zero.
pub const ALARM_STATE_INPUTS: usize = 16;

pub(crate) const TOUCH_SENSITIVITY: u8 = 0x01;
pub(crate) const TOUCH_WINDOW: u8 = 0x02;

/// A frame from a device, typed where its layout is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    Capabilities(Capabilities),
    Heartbeat {
        die_celsius: i8,
        vref_mv: u16,
        vbat_mv: u16,
    },
    /// Whether a BLE connection is open.
    Presence {
        present: bool,
    },
    /// One LED's colour, sent only in answer to a request.
    Led {
        led: u8,
        colour: LedColour,
    },
    Temperature(Temperature),
    /// A BME280's reading: pascals × 256 from a WiredTouch, in an unverified unit from any other type.
    Pressure(u32),
    /// A BME280's reading: %RH × 1024 from a WiredTouch, in an unverified unit from any other type. A WiredTouch
    /// without [`CapabilityFlags::HUMIDITY`](crate::CapabilityFlags::HUMIDITY) sends 0.
    Humidity(u32),
    /// Ambient light in the sensor's raw counts, not lux.
    Light {
        counts: u32,
    },
    Co2 {
        ppm: WireF32,
    },
    Output {
        output: u8,
        on: bool,
    },
    /// Bit n is output n.
    Outputs {
        bitmap: u32,
    },
    Voltage(Voltage),
    AlarmState([AlarmChannel; ALARM_STATE_INPUTS]),
    /// Bit n is input n.
    Armed {
        bitmap: u16,
    },
    ArmChannel {
        input: u8,
        armed: bool,
    },
    Thresholds {
        input: u8,
        thresholds: AlarmThresholds,
    },
    /// The reply to setting one input's target: that input's present state.
    InputState {
        input: u8,
        state: AlarmInputState,
    },
    /// Each input's target, one per input of the profile.
    Targets(Vec<AlarmInputState>),
    /// A load switch's current, typed only for a profile that has load switches.
    Current {
        output: u8,
        milliamps: i32,
    },
    FaultReset,
    /// The card's data bits, parity stripped; [`Wiegand26`](crate::Wiegand26) reads a 26-bit one.
    CardRead {
        bit_count: u8,
        data: u32,
    },
    /// A touch pad's press or hold. Nothing reports a pad first being touched, or a hold ending.
    Touch {
        pad: u8,
        kind: TouchKind,
        /// Time since the device last evaluated its pads, not how long the pad was touched.
        since_window_ms: u16,
        /// The touch sensors active now, bit n for the chip's Tn: pads 0, 1 and 2 are T7, T9 and T8.
        status: u16,
    },
    /// The stored sensitivity, which the device does not check: it can be one [`Request`](crate::Request) refuses.
    TouchSensitivity {
        sensitivity: WireF32,
    },
    /// The stored press window, which the device does not check.
    TouchWindow {
        window_ms: u16,
    },
    BlePower(BlePower),
    BleOnBoot {
        enabled: bool,
    },
    ReportInterval {
        input: u8,
        interval_s: u8,
    },
    OtaStatus {
        status: u8,
    },
    OtaProgress {
        state: u8,
        size: u32,
    },
    Version(FirmwareVersion),
    Build(BuildStamp),
    /// A command this crate does not type, or whose layout the profile does not know.
    Other {
        command: u8,
        data: Vec<u8>,
    },
}

impl Report {
    /// Reads a device's frame by its command and payload.
    ///
    /// A frame whose layout differs by device type decodes only with a profile that knows it, and is [`Report::Other`] without.
    pub fn decode(command: u8, data: &[u8], profile: &Profile) -> Result<Self, DecodeError> {
        let typed = match command {
            _ if !profile.has_layout(command) => None,
            c::CAPABILITIES => Some(Self::Capabilities(Capabilities::decode(data)?)),
            c::HEARTBEAT if profile.heartbeat => {
                let [die, r0, r1, b0, b1] = take(command, data)?;
                Some(Self::Heartbeat {
                    die_celsius: die as i8,
                    vref_mv: u16::from_be_bytes([r0, r1]),
                    vbat_mv: u16::from_be_bytes([b0, b1]),
                })
            }
            c::PRESENCE => {
                let [present] = take(command, data)?;
                Some(Self::Presence {
                    present: present != 0,
                })
            }
            c::LED => {
                let [led, red, green, blue, brightness] = take(command, data)?;
                Some(Self::Led {
                    led,
                    colour: LedColour {
                        red,
                        green,
                        blue,
                        brightness,
                    },
                })
            }
            c::TEMPERATURE => match profile.temperature {
                Some(unit) => Some(Self::Temperature(Temperature::new(
                    unit,
                    i32::from_be_bytes(take(command, data)?),
                ))),
                None => None,
            },
            c::PRESSURE => Some(Self::Pressure(u32::from_be_bytes(take(command, data)?))),
            c::HUMIDITY => Some(Self::Humidity(u32::from_be_bytes(take(command, data)?))),
            c::LIGHT => Some(Self::Light {
                counts: u32::from_be_bytes(take(command, data)?),
            }),
            c::CO2 => Some(Self::Co2 {
                ppm: WireF32::from_be_bytes(take(command, data)?),
            }),
            c::OUTPUT => {
                let [output, on] = take(command, data)?;
                Some(Self::Output {
                    output,
                    on: on != 0,
                })
            }
            c::OUTPUTS => Some(Self::Outputs {
                bitmap: u32::from_le_bytes(take(command, data)?),
            }),
            c::VOLTAGE => match &profile.alarm {
                Some(layout) => {
                    Voltage::decode(profile, layout, take(command, data)?).map(Self::Voltage)
                }
                None => None,
            },
            c::ALARM_STATE => {
                let bytes: [u8; 8] = take(command, data)?;
                Some(Self::AlarmState(std::array::from_fn(|i| {
                    AlarmChannel::from_nibble(bytes[i / 2] >> nibble_shift(i))
                })))
            }
            c::ARM_BULK => Some(Self::Armed {
                bitmap: u16::from_le_bytes(take(command, data)?),
            }),
            c::ARM_CHANNEL => {
                let [input, armed] = take(command, data)?;
                Some(Self::ArmChannel {
                    input,
                    armed: armed != 0,
                })
            }
            c::THRESHOLDS => match &profile.alarm {
                Some(layout) => Some(decode_thresholds(layout.unit, data)?),
                None => None,
            },
            c::INPUT_TARGET if data.len() < 4 => {
                let [input, state] = take(command, data)?;
                Some(Self::InputState {
                    input,
                    state: AlarmInputState::from_bits(state),
                })
            }
            c::INPUT_TARGET => match &profile.alarm {
                Some(layout) => {
                    let map: [u8; 4] = take(command, data)?;
                    (0..usize::from(profile.alarm_inputs))
                        .map(|i| {
                            let (byte, shift) = layout.target_slot(i)?;
                            Some(AlarmInputState::from_bits(map[byte] >> shift))
                        })
                        .collect::<Option<_>>()
                        .map(Self::Targets)
                }
                None => None,
            },
            c::CURRENT => {
                let [output, value @ ..] = take::<5>(command, data)?;
                Some(Self::Current {
                    output,
                    milliamps: i32::from_be_bytes(value),
                })
            }
            c::FAULT_RESET => Some(Self::FaultReset),
            c::CARD_READ => {
                let [bit_count, b0, b1, b2, b3, ..] = take::<8>(command, data)?;
                Some(Self::CardRead {
                    bit_count,
                    data: u32::from_le_bytes([b0, b1, b2, b3]),
                })
            }
            c::TOUCH => {
                let [pad, kind, t0, t1, s0, s1] = take(command, data)?;
                Some(Self::Touch {
                    pad,
                    kind: TouchKind::from_wire(kind),
                    since_window_ms: u16::from_be_bytes([t0, t1]),
                    status: u16::from_be_bytes([s0, s1]),
                })
            }
            c::TOUCH_SETTINGS => match take(command, data)? {
                [TOUCH_SENSITIVITY] => {
                    let [_, value @ ..] = take::<5>(command, data)?;
                    Some(Self::TouchSensitivity {
                        sensitivity: WireF32::from_be_bytes(value),
                    })
                }
                [TOUCH_WINDOW] => {
                    let [_, value @ ..] = take::<3>(command, data)?;
                    Some(Self::TouchWindow {
                        window_ms: u16::from_be_bytes(value),
                    })
                }
                _ => None,
            },
            c::BLE_POWER => {
                let [advertising, connection, fallback] = take(command, data)?;
                Some(Self::BlePower(BlePower {
                    advertising,
                    connection,
                    fallback,
                }))
            }
            c::BLE_ON_BOOT => {
                let [enabled] = take(command, data)?;
                Some(Self::BleOnBoot {
                    enabled: enabled != 0,
                })
            }
            c::REPORT_INTERVAL => {
                let [input, _, interval_s] = take(command, data)?;
                Some(Self::ReportInterval { input, interval_s })
            }
            c::OTA if data.len() >= 5 => {
                let [state, size @ ..] = take::<5>(command, data)?;
                Some(Self::OtaProgress {
                    state,
                    size: u32::from_be_bytes(size),
                })
            }
            c::OTA => {
                let [status] = take(command, data)?;
                Some(Self::OtaStatus { status })
            }
            c::VERSION => {
                let [major, minor, p0, p1] = take(command, data)?;
                Some(Self::Version(FirmwareVersion::new(
                    major,
                    minor,
                    u16::from_be_bytes([p0, p1]),
                )))
            }
            c::BUILD => Some(Self::Build(BuildStamp(take(command, data)?))),
            _ => None,
        };
        Ok(typed.unwrap_or_else(|| Self::Other {
            command,
            data: data.to_vec(),
        }))
    }

    /// The command and payload a device sends for this report.
    pub fn encode(&self, profile: &Profile) -> Result<(u8, Vec<u8>), EncodeError> {
        let command = self.command();
        if !matches!(self, Self::Other { .. }) && !profile.has_layout(command) {
            return Err(EncodeError::NoLayout { command });
        }
        let data = match self {
            Self::Capabilities(caps) => caps.encode().to_vec(),
            Self::Heartbeat {
                die_celsius,
                vref_mv,
                vbat_mv,
            } => [
                [*die_celsius as u8].as_slice(),
                &vref_mv.to_be_bytes(),
                &vbat_mv.to_be_bytes(),
            ]
            .concat(),
            Self::Presence { present: on } | Self::BleOnBoot { enabled: on } => vec![u8::from(*on)],
            Self::Led { led, colour } => colour.payload(*led),
            Self::Temperature(temperature) => temperature.value().to_be_bytes().to_vec(),
            Self::Pressure(value) | Self::Humidity(value) | Self::Light { counts: value } => {
                value.to_be_bytes().to_vec()
            }
            Self::Co2 { ppm } => ppm.to_be_bytes().to_vec(),
            Self::Output { output: index, on }
            | Self::ArmChannel {
                input: index,
                armed: on,
            } => {
                vec![*index, u8::from(*on)]
            }
            Self::Outputs { bitmap } => bitmap.to_le_bytes().to_vec(),
            Self::Voltage(voltage) => voltage.encode(profile)?,
            Self::AlarmState(channels) => {
                let mut data = vec![0; 8];
                for (i, channel) in channels.iter().enumerate() {
                    data[i / 2] |= channel.nibble() << nibble_shift(i);
                }
                data
            }
            Self::Armed { bitmap } => bitmap.to_le_bytes().to_vec(),
            Self::Thresholds { input, thresholds } => {
                thresholds_payload(profile, *input, thresholds)?
            }
            Self::InputState { input, state } => vec![*input, *state as u8],
            Self::Targets(targets) => targets_payload(profile, targets)?,
            Self::Current { output, milliamps } => channel_value(*output, *milliamps),
            Self::FaultReset => vec![],
            Self::CardRead { bit_count, data } => {
                let mut payload = vec![*bit_count];
                payload.extend(data.to_le_bytes());
                payload.resize(8, 0);
                payload
            }
            Self::Touch {
                pad,
                kind,
                since_window_ms,
                status,
            } => [
                [*pad, kind.to_wire()],
                since_window_ms.to_be_bytes(),
                status.to_be_bytes(),
            ]
            .concat(),
            Self::TouchSensitivity { sensitivity } => sensitivity_payload(*sensitivity),
            Self::TouchWindow { window_ms } => window_payload(*window_ms),
            Self::BlePower(power) => power.encode().to_vec(),
            Self::ReportInterval { input, interval_s } => vec![*input, 0, *interval_s],
            Self::OtaStatus { status } => vec![*status],
            Self::OtaProgress { state, size } => {
                [[*state].as_slice(), &size.to_be_bytes()].concat()
            }
            Self::Version(version) => version.encode().to_vec(),
            Self::Build(stamp) => stamp.0.to_vec(),
            Self::Other { data, .. } => data.clone(),
        };
        Ok((command, data))
    }

    pub fn command(&self) -> u8 {
        match self {
            Self::Capabilities(_) => c::CAPABILITIES,
            Self::Heartbeat { .. } => c::HEARTBEAT,
            Self::Presence { .. } => c::PRESENCE,
            Self::Led { .. } => c::LED,
            Self::Temperature(_) => c::TEMPERATURE,
            Self::Pressure(_) => c::PRESSURE,
            Self::Humidity(_) => c::HUMIDITY,
            Self::Light { .. } => c::LIGHT,
            Self::Co2 { .. } => c::CO2,
            Self::Output { .. } => c::OUTPUT,
            Self::Outputs { .. } => c::OUTPUTS,
            Self::Voltage(_) => c::VOLTAGE,
            Self::AlarmState(_) => c::ALARM_STATE,
            Self::Armed { .. } => c::ARM_BULK,
            Self::ArmChannel { .. } => c::ARM_CHANNEL,
            Self::Thresholds { .. } => c::THRESHOLDS,
            Self::InputState { .. } | Self::Targets(_) => c::INPUT_TARGET,
            Self::Current { .. } => c::CURRENT,
            Self::FaultReset => c::FAULT_RESET,
            Self::CardRead { .. } => c::CARD_READ,
            Self::Touch { .. } => c::TOUCH,
            Self::TouchSensitivity { .. } | Self::TouchWindow { .. } => c::TOUCH_SETTINGS,
            Self::BlePower(_) => c::BLE_POWER,
            Self::BleOnBoot { .. } => c::BLE_ON_BOOT,
            Self::ReportInterval { .. } => c::REPORT_INTERVAL,
            Self::OtaStatus { .. } | Self::OtaProgress { .. } => c::OTA,
            Self::Version(_) => c::VERSION,
            Self::Build(_) => c::BUILD,
            Self::Other { command, .. } => *command,
        }
    }
}

/// A 0x32 report: the supply on its own channel, or one alarm input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Voltage {
    Supply { millivolts: i32 },
    Input { input: u8, level: Level },
}

impl Voltage {
    fn decode(
        profile: &Profile,
        layout: &AlarmLayout,
        [channel, value @ ..]: [u8; 5],
    ) -> Option<Self> {
        if layout.supply_channel == Some(channel) {
            return Some(Self::Supply {
                millivolts: i32::from_be_bytes(value),
            });
        }
        let input = channel
            .checked_sub(layout.first_voltage_channel)
            .filter(|&input| input < profile.alarm_inputs)?;
        let level = match layout.unit {
            AlarmUnit::Millivolts => Level::Millivolts(i32::from_be_bytes(value)),
            AlarmUnit::Raw => Level::Raw(value[3]),
        };
        Some(Self::Input { input, level })
    }

    fn encode(self, profile: &Profile) -> Result<Vec<u8>, EncodeError> {
        let layout = profile.alarm(c::VOLTAGE)?;
        Ok(match self {
            Self::Supply { millivolts } => {
                let channel = layout.supply_channel.ok_or(EncodeError::NoLayout {
                    command: c::VOLTAGE,
                })?;
                channel_value(channel, millivolts)
            }
            Self::Input { input, level } => {
                layout.check(level.unit(), c::VOLTAGE)?;
                let value = match level {
                    Level::Millivolts(mv) => mv,
                    Level::Raw(raw) => i32::from(raw),
                };
                channel_value(layout.wire_channel(profile, input, c::VOLTAGE)?, value)
            }
        })
    }
}

/// A 0x12 temperature in the unit its firmware sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Temperature {
    Celsius(i32),
    CentiCelsius(i32),
}

impl Temperature {
    fn new(unit: TemperatureUnit, value: i32) -> Self {
        match unit {
            TemperatureUnit::Celsius => Self::Celsius(value),
            TemperatureUnit::CentiCelsius => Self::CentiCelsius(value),
        }
    }

    fn value(self) -> i32 {
        match self {
            Self::Celsius(value) | Self::CentiCelsius(value) => value,
        }
    }
}

/// An LED's colour, and its brightness from 0 to [`Self::BRIGHTNESS_MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LedColour {
    pub red: u8,
    pub green: u8,
    pub blue: u8,
    pub brightness: u8,
}

impl LedColour {
    pub const BRIGHTNESS_MAX: u8 = 31;

    pub(crate) fn payload(self, led: u8) -> Vec<u8> {
        vec![led, self.red, self.green, self.blue, self.brightness]
    }
}

/// What a 0xE0 touch event reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TouchKind {
    /// Sent on release.
    ShortPress,
    /// Sent on release.
    LongPress,
    /// Repeats while the pad is held.
    Hold,
    /// A type byte no firmware names.
    Other(u8),
}

impl TouchKind {
    fn from_wire(byte: u8) -> Self {
        match byte {
            1 => Self::ShortPress,
            2 => Self::LongPress,
            3 => Self::Hold,
            other => Self::Other(other),
        }
    }

    fn to_wire(self) -> u8 {
        match self {
            Self::ShortPress => 1,
            Self::LongPress => 2,
            Self::Hold => 3,
            Self::Other(byte) => byte,
        }
    }
}

/// BLE transmit power levels, in a unit no firmware states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlePower {
    pub advertising: u8,
    pub connection: u8,
    pub fallback: u8,
}

impl BlePower {
    pub(crate) fn encode(self) -> [u8; 3] {
        [self.advertising, self.connection, self.fallback]
    }
}

/// A build stamp: ten hex digits, one per nibble, usually the build's Unix time in decimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BuildStamp(pub [u8; 5]);

impl fmt::Display for BuildStamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02X}"))
    }
}

fn nibble_shift(input: usize) -> u8 {
    if input.is_multiple_of(2) { 4 } else { 0 }
}

fn channel_value(channel: u8, value: i32) -> Vec<u8> {
    [[channel].as_slice(), &value.to_be_bytes()].concat()
}

pub(crate) fn sensitivity_payload(sensitivity: WireF32) -> Vec<u8> {
    [[TOUCH_SENSITIVITY].as_slice(), &sensitivity.to_be_bytes()].concat()
}

pub(crate) fn window_payload(window_ms: u16) -> Vec<u8> {
    [[TOUCH_WINDOW].as_slice(), &window_ms.to_be_bytes()].concat()
}

fn decode_thresholds(unit: AlarmUnit, data: &[u8]) -> Result<Report, DecodeError> {
    let thresholds = match unit {
        AlarmUnit::Millivolts => {
            let [_, s0, s1, c0, c1, o0, o1] = take(c::THRESHOLDS, data)?;
            AlarmThresholds::Millivolts(Thresholds {
                short: u16::from_be_bytes([s0, s1]),
                contact: u16::from_be_bytes([c0, c1]),
                open: u16::from_be_bytes([o0, o1]),
            })
        }
        AlarmUnit::Raw => {
            let [_, short, contact, open] = take(c::THRESHOLDS, data)?;
            AlarmThresholds::Raw(Thresholds {
                short,
                contact,
                open,
            })
        }
    };
    Ok(Report::Thresholds {
        input: data[0],
        thresholds,
    })
}

pub(crate) fn thresholds_payload(
    profile: &Profile,
    input: u8,
    thresholds: &AlarmThresholds,
) -> Result<Vec<u8>, EncodeError> {
    profile
        .alarm(c::THRESHOLDS)?
        .check(thresholds.unit(), c::THRESHOLDS)?;
    let mut data = vec![input];
    match thresholds {
        AlarmThresholds::Millivolts(t) => [t.short, t.contact, t.open]
            .iter()
            .for_each(|v| data.extend(v.to_be_bytes())),
        AlarmThresholds::Raw(t) => data.extend([t.short, t.contact, t.open]),
    }
    Ok(data)
}

pub(crate) fn targets_payload(
    profile: &Profile,
    targets: &[AlarmInputState],
) -> Result<Vec<u8>, EncodeError> {
    let layout = profile.alarm(c::INPUT_TARGET)?;
    if targets.len() > usize::from(profile.alarm_inputs) {
        return Err(EncodeError::NoSuchInput {
            command: c::INPUT_TARGET,
            input: profile.alarm_inputs,
        });
    }
    let mut data = vec![0; 4];
    for (i, target) in targets.iter().enumerate() {
        let (byte, shift) = layout.target_slot(i).ok_or(EncodeError::NoSuchInput {
            command: c::INPUT_TARGET,
            input: i as u8,
        })?;
        data[byte] |= (*target as u8) << shift;
    }
    Ok(data)
}
