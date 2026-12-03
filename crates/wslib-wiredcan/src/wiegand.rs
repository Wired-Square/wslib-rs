use crate::report::Report;

const DATA_MASK: u32 = 0xFF_FFFF;
const GROUP_BITS: u32 = 12;

/// A Wiegand-26 card: an 8-bit facility code and a 16-bit number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Wiegand26 {
    pub facility: u8,
    pub number: u16,
}

impl Wiegand26 {
    pub const BITS: u8 = 26;

    /// The card in a 0x41 card read, if it is 26 bits.
    pub fn from_card_read(bit_count: u8, data: u32) -> Option<Self> {
        (bit_count == Self::BITS && data <= DATA_MASK).then(|| Self::from_data(data))
    }

    const fn from_data(data: u32) -> Self {
        Self {
            facility: (data >> 16) as u8,
            number: data as u16,
        }
    }

    /// The 24 data bits: the facility code above the number.
    pub const fn data(self) -> u32 {
        (self.facility as u32) << 16 | self.number as u32
    }

    /// The 26 bits as read off the wire: even parity over the first 12 data bits, the data, then odd parity over the last 12.
    pub const fn bits(self) -> u32 {
        let data = self.data();
        let leading = (data >> GROUP_BITS).count_ones() % 2;
        let trailing = 1 - (data & ((1 << GROUP_BITS) - 1)).count_ones() % 2;
        leading << 25 | data << 1 | trailing
    }

    /// The card in 26 bits read off the wire, if both parity bits hold.
    pub fn from_bits(bits: u32) -> Option<Self> {
        let card = Self::from_data((bits >> 1) & DATA_MASK);
        (card.bits() == bits).then_some(card)
    }

    pub const fn card_read(self) -> Report {
        Report::CardRead {
            bit_count: Self::BITS,
            data: self.data(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facility_is_the_top_8_data_bits_and_number_the_low_16() {
        let card = Wiegand26 {
            facility: 123,
            number: 45678,
        };
        assert_eq!(card.data(), 0x7B_B26E);
        assert_eq!(Wiegand26::from_card_read(26, 0x7B_B26E), Some(card));
    }

    #[test]
    fn a_card_read_of_another_width_is_not_wiegand_26() {
        assert_eq!(Wiegand26::from_card_read(25, 0x7B_B26E), None);
        assert_eq!(Wiegand26::from_card_read(34, 0x7B_B26E), None);
        assert_eq!(Wiegand26::from_card_read(26, 0x100_0000), None);
    }

    #[test]
    fn leading_parity_is_even_and_trailing_parity_odd() {
        assert_eq!(Wiegand26::from_data(0x7B_B26E).bits(), 0x2F7_64DD);
        assert_eq!(Wiegand26::from_data(0).bits(), 0b1);
        assert_eq!(Wiegand26::from_data(0xFF_FFFF).bits(), 0x1FF_FFFF);
        assert_eq!(Wiegand26::from_data(0x80_0001).bits(), 0x300_0002);
    }

    #[test]
    fn a_wrong_parity_bit_or_a_bit_past_26_is_refused() {
        let bits = Wiegand26::from_data(0x12_3456).bits();
        assert_eq!(
            Wiegand26::from_bits(bits),
            Some(Wiegand26::from_data(0x12_3456))
        );
        assert_eq!(Wiegand26::from_bits(bits ^ 1 << 25), None);
        assert_eq!(Wiegand26::from_bits(bits ^ 1), None);
        assert_eq!(Wiegand26::from_bits(bits ^ 1 << 5), None);
        assert_eq!(Wiegand26::from_bits(bits | 1 << 26), None);
    }
}
