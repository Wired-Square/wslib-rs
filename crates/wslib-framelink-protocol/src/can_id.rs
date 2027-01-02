//! FrameLink's CAN id scheme: a host bit, the device id, and a slot.

use std::{fmt, str::FromStr};

pub const CAN_HOST_BIT: u32 = 0x1000_0000;
pub const CAN_DEVICE_ID_MASK: u32 = 0x0FFF_FF00;
pub const CAN_SLOT_MASK: u32 = 0xFF;
/// In-place broadcast device field (bits 8–27 all 1); reserved, never a unicast device.
pub const CAN_DEVICE_BROADCAST: u32 = CAN_DEVICE_ID_MASK;

pub const SLOT_ISOTP_H2D: u8 = 0x40;
pub const SLOT_ISOTP_D2H: u8 = 0x41;
pub const SLOT_DISCOVER: u8 = 0x42;

/// Minimum payload length of a CAN discovery reply frame.
pub const DISCOVER_REPLY_LEN: usize = 2;
/// Discovery reply flag bit set on an unsolicited boot or resume announcement.
pub const DISCOVER_FLAG_BOOT: u8 = 1 << 0;

/// The device id's bit offset in a CAN id: `can_device_id(id) >> DEVICE_ID_SHIFT`
/// is the device id, and [`can_id`] takes `device_id << DEVICE_ID_SHIFT`.
pub const DEVICE_ID_SHIFT: u32 = CAN_DEVICE_ID_MASK.trailing_zeros();
/// The reserved broadcast device id (`0x0FFFFF`).
pub const DEVICE_ID_BROADCAST: u32 = CAN_DEVICE_BROADCAST >> DEVICE_ID_SHIFT;
/// The largest unicast device id a CAN id carries (`0x0FFFFE`).
pub const DEVICE_ID_MAX: u32 = DEVICE_ID_BROADCAST - 1;
/// How many hex digits [`device_id_text`] writes.
pub const DEVICE_ID_DIGITS: usize = 6;

const HEX: u32 = 16;
const HEX_PREFIX: &str = "0x";

/// Why text or a value is not a unicast device id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DeviceIdError {
    #[error("a device id is hex digits, after an optional 0x")]
    NotHex,
    #[error("a device id is at most {DEVICE_ID_MAX:X}")]
    TooLarge,
    #[error("device id {DEVICE_ID_BROADCAST:X} is reserved for broadcast")]
    Broadcast,
}

/// A unicast device id from 0 to [`DEVICE_ID_MAX`], written by
/// [`device_id_text`] and read by [`parse_device_id`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(u32);

impl DeviceId {
    pub const fn new(device_id: u32) -> Result<Self, DeviceIdError> {
        if device_id == DEVICE_ID_BROADCAST {
            return Err(DeviceIdError::Broadcast);
        }
        if device_id > DEVICE_ID_MAX {
            return Err(DeviceIdError::TooLarge);
        }
        Ok(Self(device_id))
    }

    /// Extracts the unicast device id from a 29-bit CAN id, refusing the
    /// broadcast address.
    pub const fn from_can_id(id: u32) -> Result<Self, DeviceIdError> {
        Self::new(can_device_id(id) >> DEVICE_ID_SHIFT)
    }

    pub const fn get(self) -> u32 {
        self.0
    }

    /// This device id shifted into bits 8–27, ready for [`can_id`].
    pub const fn in_place(self) -> u32 {
        self.0 << DEVICE_ID_SHIFT
    }

    /// The 29-bit CAN id on which this device replies to discovery probes.
    pub const fn discover_reply_id(self) -> u32 {
        can_id(self.in_place(), SLOT_DISCOVER, false)
    }
}

impl FromStr for DeviceId {
    type Err = DeviceIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_device_id(s).map(Self)
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&device_id_text(self.0))
    }
}

/// A device id as text: [`DEVICE_ID_DIGITS`] upper-case hex digits.
pub fn device_id_text(device_id: u32) -> String {
    format!("{device_id:0width$X}", width = DEVICE_ID_DIGITS)
}

/// Reads a unicast device id as hex up to [`DEVICE_ID_MAX`], after an optional
/// `0x` in either case, refusing [`DEVICE_ID_BROADCAST`].
pub fn parse_device_id(text: &str) -> Result<u32, DeviceIdError> {
    let digits = text
        .split_at_checked(HEX_PREFIX.len())
        .filter(|(prefix, _)| prefix.eq_ignore_ascii_case(HEX_PREFIX))
        .map_or(text, |(_, digits)| digits);
    if digits.is_empty() || !digits.chars().all(|digit| digit.is_ascii_hexdigit()) {
        return Err(DeviceIdError::NotHex);
    }
    let id = u32::from_str_radix(digits, HEX).map_err(|_| DeviceIdError::TooLarge)?;
    DeviceId::new(id).map(DeviceId::get)
}

pub const fn can_id(device_id: u32, slot: u8, host: bool) -> u32 {
    let id = (device_id & CAN_DEVICE_ID_MASK) | (slot as u32 & CAN_SLOT_MASK);
    if host { id | CAN_HOST_BIT } else { id }
}

pub const fn can_device_id(id: u32) -> u32 {
    id & CAN_DEVICE_ID_MASK
}

pub const fn can_device_id_is_broadcast(id: u32) -> bool {
    can_device_id(id) == CAN_DEVICE_BROADCAST
}

pub const fn can_slot(id: u32) -> u8 {
    (id & CAN_SLOT_MASK) as u8
}

pub const fn can_host(id: u32) -> bool {
    id & CAN_HOST_BIT != 0
}

/// The 29-bit CAN id of a host discovery broadcast probe (`0x1FFF_FF42`).
pub const fn discover_probe_id() -> u32 {
    can_id(CAN_DEVICE_BROADCAST, SLOT_DISCOVER, true)
}

/// Extended-ID `(id, mask)` filter matching device discovery replies
/// (`(0x0000_0042, 0x1000_00FF)`).
pub const fn discover_reply_filter() -> (u32, u32) {
    (
        can_id(0, SLOT_DISCOVER, false),
        CAN_HOST_BIT | CAN_SLOT_MASK,
    )
}

/// True when a 29-bit classic non-RTR CAN id is a unicast discovery reply.
/// Callers must still reject 11-bit, CAN FD and RTR frames.
pub const fn matches_discover_reply(id: u32) -> bool {
    let (filter_id, mask) = discover_reply_filter();
    (id & mask) == filter_id && !can_device_id_is_broadcast(id)
}

/// Payload of a CAN discovery reply or unsolicited boot announcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoverReply {
    pub protocol_version: u8,
    pub flags: u8,
}

impl DiscoverReply {
    pub const fn new(protocol_version: u8, flags: u8) -> Self {
        Self {
            protocol_version,
            flags,
        }
    }

    /// True when the reply is an unsolicited boot or resume announcement.
    pub const fn is_boot(self) -> bool {
        self.flags & DISCOVER_FLAG_BOOT != 0
    }

    pub const fn encode(self) -> [u8; DISCOVER_REPLY_LEN] {
        [self.protocol_version, self.flags]
    }

    /// Decodes a discovery reply payload, ignoring trailing bytes and unknown
    /// flag bits; returns `None` when fewer than [`DISCOVER_REPLY_LEN`] bytes
    /// are present.
    pub fn decode(data: &[u8]) -> Option<Self> {
        let &[protocol_version, flags, ..] = data else {
            return None;
        };
        Some(Self {
            protocol_version,
            flags,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_ids_match_the_c_vectors() {
        let device = 0x00AB_CD00;

        assert_eq!(can_id(device, SLOT_ISOTP_H2D, true), 0x10AB_CD40);
        assert_eq!(can_id(device, SLOT_ISOTP_D2H, false), 0x00AB_CD41);
    }

    #[test]
    fn device_bits_outside_the_mask_are_dropped() {
        assert_eq!(can_id(0xFFFF_FFFF, 0x40, true), 0x1FFF_FF40);
        assert_eq!(can_id(0x23, 0x21, false), 0x21);
    }

    #[test]
    fn a_device_id_is_the_masks_twenty_bits_less_broadcast() {
        assert_eq!(DEVICE_ID_SHIFT, 8);
        assert_eq!(CAN_DEVICE_BROADCAST, 0x0FFF_FF00);
        assert_eq!(DEVICE_ID_BROADCAST, 0x0F_FFFF);
        assert_eq!(DEVICE_ID_MAX, 0x0F_FFFE);
        assert_eq!(can_device_id(0x028F_0841) >> DEVICE_ID_SHIFT, 0x02_8F08);
    }

    #[test]
    fn a_device_id_is_written_in_six_upper_case_digits() {
        assert_eq!(device_id_text(0x02_8F08), "028F08");
        assert_eq!(device_id_text(0), "000000");
        assert_eq!(device_id_text(DEVICE_ID_MAX), "0FFFFE");
    }

    #[test]
    fn a_device_id_is_read_as_hex_with_an_optional_0x() {
        for text in ["028F08", "28f08", "0x28F08", "0X028f08"] {
            assert_eq!(parse_device_id(text), Ok(0x02_8F08), "{text}");
        }
        assert_eq!(parse_device_id("FFFFE"), Ok(DEVICE_ID_MAX));
    }

    #[test]
    fn the_broadcast_device_id_is_refused() {
        for text in ["FFFFF", "0FFFFF", "0xFFFFF", "0X0fffff"] {
            assert_eq!(
                parse_device_id(text),
                Err(DeviceIdError::Broadcast),
                "{text}"
            );
            assert_eq!(text.parse::<DeviceId>(), Err(DeviceIdError::Broadcast));
        }
        assert_eq!(
            DeviceId::new(DEVICE_ID_BROADCAST),
            Err(DeviceIdError::Broadcast)
        );
    }

    #[test]
    fn a_device_id_that_is_not_hex_digits_is_refused() {
        for text in ["", "0x", "xyz", "+28F08", "-1", "28 F08", "0x0x1"] {
            assert_eq!(parse_device_id(text), Err(DeviceIdError::NotHex), "{text}");
        }
    }

    #[test]
    fn a_device_id_over_the_largest_is_refused() {
        for text in ["100000", "FFFFFFFF", "123456789"] {
            assert_eq!(
                parse_device_id(text),
                Err(DeviceIdError::TooLarge),
                "{text}"
            );
        }
    }

    #[test]
    fn a_device_id_is_at_most_the_largest() {
        assert_eq!(
            DeviceId::new(DEVICE_ID_MAX).map(DeviceId::get),
            Ok(DEVICE_ID_MAX)
        );
        assert_eq!(
            DeviceId::new(DEVICE_ID_BROADCAST),
            Err(DeviceIdError::Broadcast)
        );
        assert_eq!(
            DeviceId::new(DEVICE_ID_BROADCAST + 1),
            Err(DeviceIdError::TooLarge)
        );
        assert_eq!(DeviceId::new(u32::MAX), Err(DeviceIdError::TooLarge));
    }

    #[test]
    fn a_device_id_round_trips_through_its_text() {
        let id: DeviceId = "0x28f08".parse().unwrap();
        assert_eq!(id.get(), 0x02_8F08);
        assert_eq!(id.to_string(), "028F08");
        assert_eq!(id.to_string().parse(), Ok(id));
        assert_eq!("xyz".parse::<DeviceId>(), Err(DeviceIdError::NotHex));
        assert_eq!("0FFFFF".parse::<DeviceId>(), Err(DeviceIdError::Broadcast));
        assert_eq!("100000".parse::<DeviceId>(), Err(DeviceIdError::TooLarge));
    }

    #[test]
    fn an_id_splits_back_into_its_parts() {
        let device = 0x028F_0800;
        let h2d = can_id(device, SLOT_ISOTP_H2D, true);

        assert!(can_host(h2d));
        assert_eq!(can_slot(h2d), SLOT_ISOTP_H2D);
        assert_eq!(can_device_id(h2d), device);
    }

    #[test]
    fn discover_ids_and_filter_match_the_c_vectors() {
        assert_eq!(SLOT_DISCOVER, 0x42);
        assert_eq!(DISCOVER_REPLY_LEN, 2);
        assert_eq!(DISCOVER_FLAG_BOOT, 1);

        assert_eq!(discover_probe_id(), 0x1FFF_FF42);
        assert_eq!(
            DeviceId::new(0x02_8F08).unwrap().discover_reply_id(),
            0x028F_0842
        );
        assert_eq!(discover_reply_filter(), (0x0000_0042, 0x1000_00FF));

        assert!(can_device_id_is_broadcast(0x0FFF_FF00));
        assert!(can_device_id_is_broadcast(0x1FFF_FF42));
        assert!(can_device_id_is_broadcast(0x0FFF_FF42));
        assert!(!can_device_id_is_broadcast(0x0FFF_FE42));
        assert!(!can_device_id_is_broadcast(0x0000_0042));
    }

    #[test]
    fn discover_reply_matching_accepts_unicast_replies_and_refuses_others() {
        assert!(matches_discover_reply(0x028F_0842));
        assert!(matches_discover_reply(0x0000_0042));
        assert!(matches_discover_reply(0x0FFF_FE42));

        assert!(!matches_discover_reply(0x1FFF_FF42));
        assert!(!matches_discover_reply(0x0FFF_FF42));
        assert!(!matches_discover_reply(0x128F_0842));
        assert!(!matches_discover_reply(0x028F_0841));
        assert!(!matches_discover_reply(0x028F_0840));
    }

    #[test]
    fn device_id_from_can_id_extracts_unicast_and_refuses_broadcast() {
        assert_eq!(
            DeviceId::from_can_id(0x028F_0842).map(DeviceId::get),
            Ok(0x02_8F08)
        );
        assert_eq!(
            DeviceId::from_can_id(0x128F_0840).map(DeviceId::get),
            Ok(0x02_8F08)
        );
        assert_eq!(
            DeviceId::from_can_id(0x0FFF_FF42),
            Err(DeviceIdError::Broadcast)
        );
        assert_eq!(
            DeviceId::from_can_id(0x1FFF_FF42),
            Err(DeviceIdError::Broadcast)
        );
    }

    #[test]
    fn discover_reply_round_trips_and_ignores_trailing_bytes_and_unknown_flags() {
        let probe_reply = DiscoverReply::new(5, 0);
        assert!(!probe_reply.is_boot());
        assert_eq!(probe_reply.encode(), [5, 0]);
        assert_eq!(
            DiscoverReply::decode(&probe_reply.encode()),
            Some(probe_reply)
        );

        let boot_reply = DiscoverReply::new(5, DISCOVER_FLAG_BOOT);
        assert!(boot_reply.is_boot());
        assert_eq!(boot_reply.encode(), [5, 1]);
        assert_eq!(
            DiscoverReply::decode(&boot_reply.encode()),
            Some(boot_reply)
        );

        assert_eq!(DiscoverReply::decode(&[]), None);
        assert_eq!(DiscoverReply::decode(&[5]), None);

        let extended = DiscoverReply::decode(&[5, 0x81, 0xAA, 0xBB]).unwrap();
        assert_eq!(extended.protocol_version, 5);
        assert_eq!(extended.flags, 0x81);
        assert!(extended.is_boot());

        let unknown_flags = DiscoverReply::decode(&[4, 0xFE]).unwrap();
        assert_eq!(unknown_flags.protocol_version, 4);
        assert!(!unknown_flags.is_boot());
    }
}
