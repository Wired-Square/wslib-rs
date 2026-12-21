use std::fmt;
use std::ops::BitOr;

use crate::alarm::{AlarmThresholds, AlarmUnit, Thresholds};
use crate::error::{DecodeError, EncodeError};
use crate::{command, take};

/// A WiredCAN device type, as the capabilities report's type byte names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DeviceType {
    WiredTouch = 0x01,
    WiredIo = 0x02,
    WiredReflow = 0x03,
    WiredReader = 0x04,
}

impl DeviceType {
    pub const fn from_wire(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::WiredTouch),
            0x02 => Some(Self::WiredIo),
            0x03 => Some(Self::WiredReflow),
            0x04 => Some(Self::WiredReader),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::WiredTouch => "WiredTouch",
            Self::WiredIo => "WiredIO",
            Self::WiredReflow => "WiredReflow",
            Self::WiredReader => "WiredReader",
        }
    }

    /// This type's layouts that do not depend on its firmware version; a type with none known gets [`Profile::default`].
    pub fn profile(self) -> Profile {
        match self {
            Self::WiredReader => WIRED_READER,
            Self::WiredIo => WIRED_IO,
            Self::WiredTouch => WIRED_TOUCH,
            Self::WiredReflow => Profile::default(),
        }
    }

    /// [`Self::profile`] with the layouts keyed by firmware version filled in.
    pub fn profile_at(self, firmware: FirmwareVersion) -> Profile {
        let mut profile = self.profile();
        if self == Self::WiredReader {
            profile.temperature = WIRED_READER_TEMPERATURE
                .iter()
                .find(|(from, _)| *from <= firmware)
                .and_then(|(_, unit)| *unit);
        }
        profile
    }
}

/// What decoding and encoding need to know about one device type: its counts and every layout that differs by type.
///
/// The default knows nothing, so each frame whose layout differs by type stays untyped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Profile {
    pub alarm_inputs: u8,
    /// Bit n set for each output n, as 0x16 numbers them and 0x17 maps them.
    pub outputs: u32,
    /// Bit n set for each output n that is an [`OutputKind::LoadSwitch`].
    pub load_switches: u32,
    /// Bit n set for each output n that is an [`OutputKind::LowSideSwitch`].
    pub low_side_switches: u32,
    /// Whether 0x16 and 0x17 address I2C relay boards, not outputs, and so stay untyped.
    pub relay_boards: bool,
    pub reader_ports: u8,
    /// How many touch pads the device has; 0xA0 and 0xE0 are typed only for a device with some.
    pub touch_pads: u8,
    /// How many LEDs 0x11 addresses; it is typed only for a device with some. A WiredTouch's firmware overwrites LED 3.
    pub leds: u8,
    pub alarm: Option<AlarmLayout>,
    /// Whether the device sends 0x01.
    pub heartbeat: bool,
    /// How the device's 0x12 reads, if known.
    pub temperature: Option<TemperatureUnit>,
}

impl Profile {
    /// What output n is, or `None` for an output this profile does not have.
    pub fn output_kind(&self, output: u8) -> Option<OutputKind> {
        let bit = 1u32.checked_shl(u32::from(output))?;
        let kind = if self.load_switches & bit != 0 {
            OutputKind::LoadSwitch
        } else if self.low_side_switches & bit != 0 {
            OutputKind::LowSideSwitch
        } else {
            OutputKind::Gpio
        };
        (self.outputs & bit != 0).then_some(kind)
    }

    pub(crate) fn has_layout(&self, command: u8) -> bool {
        match command {
            command::OUTPUT | command::OUTPUTS => !self.relay_boards,
            command::LED => self.leds != 0,
            command::CURRENT => self.load_switches != 0,
            command::TOUCH_SETTINGS | command::TOUCH => self.touch_pads != 0,
            _ => true,
        }
    }

    pub(crate) fn alarm(&self, command: u8) -> Result<&AlarmLayout, EncodeError> {
        self.alarm.as_ref().ok_or(EncodeError::NoLayout { command })
    }
}

/// What switches an output, as far as the protocol tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutputKind {
    /// A high-side switch that senses its current and reports it on 0x38.
    LoadSwitch,
    /// A low-side switch, which measures no current.
    LowSideSwitch,
    /// A plain output; what it drives is the board's.
    Gpio,
}

/// The alarm frames whose layout differs by device type: 0x32, 0x36 and the 0x37 target map.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AlarmLayout {
    pub unit: AlarmUnit,
    /// The 0x32 channel of input 0.
    pub first_voltage_channel: u8,
    /// The 0x32 channel that carries the supply voltage in millivolts, if any.
    pub supply_channel: Option<u8>,
    /// Input 0's bit offset in a 0x37 target map; each next input sits two bits lower, four to a byte.
    pub target_map_first_shift: u8,
    pub default_thresholds: AlarmThresholds,
}

impl AlarmLayout {
    pub(crate) fn check(&self, unit: AlarmUnit, command: u8) -> Result<(), EncodeError> {
        if unit == self.unit {
            Ok(())
        } else {
            Err(EncodeError::UnitMismatch { command })
        }
    }

    pub(crate) fn wire_channel(
        &self,
        profile: &Profile,
        input: u8,
        command: u8,
    ) -> Result<u8, EncodeError> {
        input
            .checked_add(self.first_voltage_channel)
            .filter(|_| input < profile.alarm_inputs)
            .ok_or(EncodeError::NoSuchInput { command, input })
    }

    pub(crate) fn target_slot(&self, input: usize) -> Option<(usize, u8)> {
        let shift = self
            .target_map_first_shift
            .checked_sub((input % 4) as u8 * 2)
            .filter(|&shift| shift <= 6)?;
        (input < 16).then_some((input / 4, shift))
    }
}

/// How a 0x12 temperature reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TemperatureUnit {
    Celsius,
    CentiCelsius,
}

const WIRED_TOUCH: Profile = Profile {
    alarm_inputs: 0,
    outputs: 0,
    load_switches: 0,
    low_side_switches: 0,
    relay_boards: true,
    reader_ports: 0,
    touch_pads: 3,
    leds: 4,
    alarm: None,
    heartbeat: false,
    temperature: Some(TemperatureUnit::CentiCelsius),
};

const WIRED_READER: Profile = Profile {
    alarm_inputs: 3,
    outputs: 0b11_0111,
    load_switches: 0b11,
    low_side_switches: 0,
    relay_boards: false,
    reader_ports: 1,
    touch_pads: 0,
    leds: 0,
    alarm: Some(AlarmLayout {
        unit: AlarmUnit::Millivolts,
        first_voltage_channel: 1,
        supply_channel: Some(0),
        target_map_first_shift: 4,
        default_thresholds: AlarmThresholds::Millivolts(Thresholds {
            short: 576,
            contact: 848,
            open: 1200,
        }),
    }),
    heartbeat: false,
    temperature: None,
};

/// Newest first: the first row at or below a firmware version gives its unit.
/// 0.1.34 and 0.1.35 are unverified, so their temperature stays untyped.
const WIRED_READER_TEMPERATURE: [(FirmwareVersion, Option<TemperatureUnit>); 3] = [
    (
        FirmwareVersion::new(0, 1, 36),
        Some(TemperatureUnit::CentiCelsius),
    ),
    (FirmwareVersion::new(0, 1, 34), None),
    (
        FirmwareVersion::new(0, 0, 0),
        Some(TemperatureUnit::Celsius),
    ),
];

const WIRED_IO: Profile = Profile {
    alarm_inputs: 16,
    outputs: (1 << 21) - 1,
    load_switches: 0,
    low_side_switches: (1 << 21) - 1,
    relay_boards: false,
    reader_ports: 0,
    touch_pads: 0,
    leds: 0,
    alarm: Some(AlarmLayout {
        unit: AlarmUnit::Raw,
        first_voltage_channel: 0,
        supply_channel: None,
        target_map_first_shift: 6,
        default_thresholds: AlarmThresholds::Raw(Thresholds {
            short: 0x10,
            contact: 0xB0,
            open: 0xDA,
        }),
    }),
    heartbeat: true,
    temperature: None,
};

/// A firmware version: major, minor and a 16-bit patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirmwareVersion {
    pub major: u8,
    pub minor: u8,
    pub patch: u16,
}

impl FirmwareVersion {
    pub const fn new(major: u8, minor: u8, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    pub(crate) fn encode(self) -> [u8; 4] {
        let [p0, p1] = self.patch.to_be_bytes();
        [self.major, self.minor, p0, p1]
    }
}

impl fmt::Display for FirmwareVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// The capability bits a device sets in its capabilities report; bits this crate does not name are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CapabilityFlags(pub u16);

impl CapabilityFlags {
    pub const TOUCH_SENSORS: Self = Self(1 << 1);
    pub const LEDS: Self = Self(1 << 2);
    pub const HUMIDITY: Self = Self(1 << 3);
    pub const PRESSURE: Self = Self(1 << 4);
    pub const TEMPERATURE: Self = Self(1 << 5);
    pub const AMBIENT_LIGHT: Self = Self(1 << 6);
    pub const SWITCH_OUTPUTS: Self = Self(1 << 7);
    pub const BLUETOOTH: Self = Self(1 << 8);
    pub const WIFI: Self = Self(1 << 9);
    pub const CO2: Self = Self(1 << 10);
    pub const ALARM_INPUTS: Self = Self(1 << 11);
    /// At least one of current, voltage and power sensing; which ones is the device type's.
    pub const IVP: Self = Self(1 << 12);
    pub const RFID: Self = Self(1 << 13);

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for CapabilityFlags {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// A 0x00 capabilities report; the type byte is kept raw so an unknown type survives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Capabilities {
    pub flags: CapabilityFlags,
    pub device_type: u8,
    pub firmware: FirmwareVersion,
}

impl Capabilities {
    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        let [f0, f1, device_type, major, minor, p0, p1] = take(command::CAPABILITIES, data)?;
        Ok(Self {
            flags: CapabilityFlags(u16::from_be_bytes([f0, f1])),
            device_type,
            firmware: FirmwareVersion::new(major, minor, u16::from_be_bytes([p0, p1])),
        })
    }

    pub fn encode(&self) -> [u8; 7] {
        let [f0, f1] = self.flags.0.to_be_bytes();
        let [major, minor, p0, p1] = self.firmware.encode();
        [f0, f1, self.device_type, major, minor, p0, p1]
    }

    /// The profile for this device's type and firmware, or the default for an unknown type.
    pub fn profile(&self) -> Profile {
        DeviceType::from_wire(self.device_type)
            .map_or_else(Profile::default, |t| t.profile_at(self.firmware))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_type_bytes_and_names() {
        for (byte, name) in [
            (1, "WiredTouch"),
            (2, "WiredIO"),
            (3, "WiredReflow"),
            (4, "WiredReader"),
        ] {
            let device_type = DeviceType::from_wire(byte).unwrap();
            assert_eq!((device_type as u8, device_type.name()), (byte, name));
        }
        assert_eq!(DeviceType::from_wire(0), None);
        assert_eq!(DeviceType::from_wire(5), None);
    }

    #[test]
    fn wired_reader_temperature_is_whole_degrees_to_0_1_33_and_hundredths_from_0_1_36() {
        let unit = |patch| {
            DeviceType::WiredReader
                .profile_at(FirmwareVersion::new(0, 1, patch))
                .temperature
        };
        assert_eq!(unit(33), Some(TemperatureUnit::Celsius));
        assert_eq!(unit(34), None);
        assert_eq!(unit(35), None);
        assert_eq!(unit(36), Some(TemperatureUnit::CentiCelsius));
        assert_eq!(
            DeviceType::WiredReader
                .profile_at(FirmwareVersion::new(1, 0, 0))
                .temperature,
            Some(TemperatureUnit::CentiCelsius)
        );
    }

    #[test]
    fn a_profile_without_a_firmware_version_has_no_temperature_unit() {
        let reader = DeviceType::WiredReader.profile();
        assert_eq!(reader.temperature, None);
        let at = DeviceType::WiredReader.profile_at(FirmwareVersion::new(0, 1, 36));
        assert_eq!(
            Profile {
                temperature: None,
                ..at
            },
            reader
        );
    }

    #[test]
    fn per_type_counts() {
        let reader = DeviceType::WiredReader.profile();
        assert_eq!(
            (reader.alarm_inputs, reader.outputs, reader.reader_ports),
            (3, 0x37, 1)
        );
        let io = DeviceType::WiredIo.profile();
        assert_eq!(
            (io.alarm_inputs, io.outputs.count_ones(), io.reader_ports),
            (16, 21, 0)
        );
        let touch = DeviceType::WiredTouch.profile();
        assert_eq!(
            (touch.alarm_inputs, touch.outputs, touch.reader_ports),
            (0, 0, 0)
        );
        assert_eq!(
            [touch, reader, io].map(|profile| (profile.touch_pads, profile.leds)),
            [(3, 4), (0, 0), (0, 0)]
        );
        assert_eq!(DeviceType::WiredReflow.profile(), Profile::default());
    }

    #[test]
    fn the_wired_readers_outputs_0_and_1_are_load_switches_and_2_4_5_gpio() {
        let reader = DeviceType::WiredReader.profile();
        let kinds: Vec<_> = (0..=6).map(|n| reader.output_kind(n)).collect();
        use OutputKind::{Gpio, LoadSwitch};
        assert_eq!(
            kinds,
            [
                Some(LoadSwitch),
                Some(LoadSwitch),
                Some(Gpio),
                None,
                Some(Gpio),
                Some(Gpio),
                None
            ]
        );
    }

    #[test]
    fn every_wired_io_output_is_a_low_side_switch() {
        let io = DeviceType::WiredIo.profile();
        assert!((0..21).all(|n| io.output_kind(n) == Some(OutputKind::LowSideSwitch)));
        assert_eq!(io.output_kind(21), None);
    }

    #[test]
    fn the_default_profile_has_no_output_to_name() {
        assert!((0..=u8::MAX).all(|n| Profile::default().output_kind(n).is_none()));
    }

    #[test]
    fn an_unknown_type_byte_and_flag_bit_survive_a_round_trip() {
        let data = [0xC0, 0x01, 0x09, 0x02, 0x03, 0x04, 0x05];
        let caps = Capabilities::decode(&data).unwrap();
        assert_eq!(caps.device_type, 0x09);
        assert_eq!(caps.profile(), Profile::default());
        assert_eq!(caps.encode(), data);
    }

    #[test]
    fn short_capabilities_are_an_error() {
        let err = Capabilities::decode(&[0x3A, 0xA4, 0x04, 0x00, 0x01, 0x00]).unwrap_err();
        assert_eq!(
            err,
            DecodeError {
                command: 0x00,
                needed: 7,
                got: 6
            }
        );
    }
}
