use thiserror::Error;

const HOST_BIT: u32 = 1 << 28;
const ADDRESS_SHIFT: u32 = 8;

/// The largest device address: 20 bits.
pub const ADDRESS_MAX: u32 = 0xF_FFFF;

/// A WiredCAN frame's 29-bit extended id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CanId {
    /// Bit 28: set from a host to a device. The address names the device either way.
    pub to_device: bool,
    pub address: u32,
    /// The low byte, kept raw so a command this crate does not name survives.
    pub command: u8,
}

impl CanId {
    /// The 29 bits of an extended id, for a transport to mask a driver's wider integer with before [`Self::decode`].
    pub const ID_MASK: u32 = 0x1FFF_FFFF;

    /// Splits a raw id, refusing one wider than 29 bits.
    pub fn decode(raw: u32) -> Result<Self, IdError> {
        if raw > Self::ID_MASK {
            return Err(IdError::IdTooWide(raw));
        }
        Ok(Self {
            to_device: raw & HOST_BIT != 0,
            address: (raw >> ADDRESS_SHIFT) & ADDRESS_MAX,
            command: raw as u8,
        })
    }

    /// Joins the parts, refusing an address wider than [`ADDRESS_MAX`].
    pub fn encode(self) -> Result<u32, IdError> {
        if self.address > ADDRESS_MAX {
            return Err(IdError::AddressTooWide(self.address));
        }
        let host = if self.to_device { HOST_BIT } else { 0 };
        Ok(host | self.address << ADDRESS_SHIFT | u32::from(self.command))
    }
}

/// An id or address that does not fit the WiredCAN layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IdError {
    #[error("{0:#x} is wider than a 29-bit CAN id")]
    IdTooWide(u32),
    #[error("device address {0:#x} is wider than 20 bits")]
    AddressTooWide(u32),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_28_is_the_host_bit_and_bits_8_to_27_the_address() {
        let id = CanId::decode(0x1D2F_0C36).unwrap();
        assert_eq!(
            id,
            CanId {
                to_device: true,
                address: 0xD_2F0C,
                command: 0x36
            }
        );
        assert_eq!(id.encode(), Ok(0x1D2F_0C36));
        let reply = CanId {
            to_device: false,
            ..id
        };
        assert_eq!(reply.encode(), Ok(0x0D2F_0C36));
    }

    #[test]
    fn an_id_with_bits_above_28_is_refused() {
        assert_eq!(
            CanId::decode(0x2000_0000),
            Err(IdError::IdTooWide(0x2000_0000))
        );
        assert!(CanId::decode(0x1FFF_FFFF).is_ok());
    }

    #[test]
    fn the_id_mask_clears_a_drivers_flag_bits_above_28() {
        let from_driver: u32 = 0x8000_0000 | 0x1D2F_0C36;
        assert!(CanId::decode(from_driver).is_err());
        assert_eq!(
            CanId::decode(from_driver & CanId::ID_MASK),
            CanId::decode(0x1D2F_0C36)
        );
    }

    #[test]
    fn an_address_over_20_bits_is_refused() {
        let id = CanId {
            to_device: true,
            address: 0x10_0000,
            command: 0,
        };
        assert_eq!(id.encode(), Err(IdError::AddressTooWide(0x10_0000)));
    }
}
