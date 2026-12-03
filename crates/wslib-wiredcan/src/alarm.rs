use thiserror::Error;

/// What a supervised input reads, as two bits on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AlarmInputState {
    ShortCircuit = 0,
    ContactClosed = 1,
    ContactOpen = 2,
    OpenCircuit = 3,
}

impl AlarmInputState {
    /// The state in the low two bits; the rest are ignored.
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0 => Self::ShortCircuit,
            1 => Self::ContactClosed,
            2 => Self::ContactOpen,
            _ => Self::OpenCircuit,
        }
    }
}

/// One input in a 0x33 alarm state report: `alarm` is set when an armed input is not in its target state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AlarmChannel {
    pub state: AlarmInputState,
    pub armed: bool,
    pub alarm: bool,
}

impl AlarmChannel {
    pub(crate) const fn from_nibble(nibble: u8) -> Self {
        Self {
            state: AlarmInputState::from_bits(nibble),
            armed: nibble & 0b0100 != 0,
            alarm: nibble & 0b1000 != 0,
        }
    }

    pub(crate) const fn nibble(self) -> u8 {
        self.state as u8 | (self.armed as u8) << 2 | (self.alarm as u8) << 3
    }
}

/// The unit a device type reads its alarm inputs in, for 0x32 and 0x36.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlarmUnit {
    Millivolts,
    /// The 12-bit ADC reading shifted right by four.
    Raw,
}

/// An alarm input's level as 0x32 reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Level {
    Millivolts(i32),
    Raw(u8),
}

impl Level {
    pub const fn unit(self) -> AlarmUnit {
        match self {
            Self::Millivolts(_) => AlarmUnit::Millivolts,
            Self::Raw(_) => AlarmUnit::Raw,
        }
    }
}

/// The three levels that split an input's reading into its four states: below `short` is a short circuit, below `contact` closed, below `open` open, and the rest open circuit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Thresholds<T> {
    pub short: T,
    pub contact: T,
    pub open: T,
}

/// An input's thresholds in its device type's unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlarmThresholds {
    Millivolts(Thresholds<u16>),
    Raw(Thresholds<u8>),
}

impl AlarmThresholds {
    pub const fn unit(self) -> AlarmUnit {
        match self {
            Self::Millivolts(_) => AlarmUnit::Millivolts,
            Self::Raw(_) => AlarmUnit::Raw,
        }
    }

    /// Checks the thresholds strictly ascend, without which a state can never be read.
    ///
    /// No firmware checks this: a device stores whatever it is sent.
    pub fn check_order(self) -> Result<(), ThresholdOrderError> {
        let [short, contact, open] = match self {
            Self::Millivolts(t) => [t.short, t.contact, t.open],
            Self::Raw(t) => [t.short, t.contact, t.open].map(u16::from),
        };
        if short >= contact {
            Err(ThresholdOrderError::ContactNotAboveShort)
        } else if contact >= open {
            Err(ThresholdOrderError::OpenNotAboveContact)
        } else {
            Ok(())
        }
    }
}

/// Thresholds that leave a state unreachable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ThresholdOrderError {
    #[error(
        "the contact threshold is not above the short one, so a closed contact can never be read"
    )]
    ContactNotAboveShort,
    #[error(
        "the open threshold is not above the contact one, so an open contact can never be read"
    )]
    OpenNotAboveContact,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_nibble_is_state_in_bits_0_and_1_armed_in_bit_2_alarm_in_bit_3() {
        let channel = AlarmChannel::from_nibble(0xD);
        assert_eq!(
            channel,
            AlarmChannel {
                state: AlarmInputState::ContactClosed,
                armed: true,
                alarm: true
            }
        );
        assert_eq!(channel.nibble(), 0xD);
    }

    #[test]
    fn thresholds_must_strictly_ascend() {
        let mv = |short, contact, open| {
            AlarmThresholds::Millivolts(Thresholds {
                short,
                contact,
                open,
            })
        };
        assert_eq!(mv(576, 848, 1200).check_order(), Ok(()));
        assert_eq!(
            mv(848, 848, 1200).check_order(),
            Err(ThresholdOrderError::ContactNotAboveShort)
        );
        assert_eq!(
            mv(576, 1300, 1200).check_order(),
            Err(ThresholdOrderError::OpenNotAboveContact)
        );
        let raw = AlarmThresholds::Raw(Thresholds {
            short: 0x10,
            contact: 0xB0,
            open: 0xB0,
        });
        assert_eq!(
            raw.check_order(),
            Err(ThresholdOrderError::OpenNotAboveContact)
        );
    }
}
