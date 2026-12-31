//! What Modbus asks of a command: which signals can be written, and how a
//! step's writes make one request.

use std::collections::BTreeMap;

use wslib_modbus::{ModbusFrame, ModbusManifest, ModbusMeta, ModbusSignal, ModbusWrite, WriteBank};

use super::{StepError, WriteError, WriteRequest};
use crate::model::{Catalogue, Frame, RegisterType, Signal};

pub(super) fn is_broadcast(frame: &Frame) -> bool {
    frame.modbus_device_address == Some(0)
}

pub(super) fn check_bank(frame: &Frame) -> Result<(), WriteError> {
    let bank = frame.modbus_register_type.unwrap_or_default();
    match bank.is_writable() {
        true => Ok(()),
        false => Err(WriteError::ReadOnly(bank)),
    }
}

/// Whether the signal's layout can be written, inside its bank.
pub(super) fn check_layout(
    catalogue: &Catalogue,
    frame: &Frame,
    signal: &Signal,
) -> Result<(), WriteError> {
    encode(catalogue, frame, signal, 0)?;
    Span::of(catalogue, frame, signal).ok_or(WriteError::Address)?;
    Ok(())
}

/// The one request `writes`, all to signals of `frame`, make.
pub(super) fn join(
    frame: &Frame,
    writes: impl IntoIterator<Item = ModbusWrite>,
) -> Result<WriteRequest, StepError> {
    let mut words: BTreeMap<u16, (u16, u16)> = BTreeMap::new();
    let mut bank = WriteBank::Holding;
    for write in writes {
        bank = write.bank;
        let (value, mask) = words.entry(write.address).or_default();
        if *mask & write.mask != 0 {
            return Err(StepError::Overlap {
                bank,
                address: write.address,
            });
        }
        *value |= write.value;
        *mask |= write.mask;
    }
    let whole = match bank {
        WriteBank::Holding => 0xFFFF,
        WriteBank::Coil => 1,
    };
    if let Some((address, _)) = words.iter().find(|(_, (_, mask))| *mask != whole) {
        return Err(StepError::PartRegister(*address));
    }
    let start = *words.keys().next().ok_or(StepError::NoWrites)?;
    if let Some((address, _)) = (start..=u16::MAX)
        .zip(words.keys())
        .find(|(want, at)| want != *at)
    {
        return Err(StepError::Gap { bank, address });
    }
    let most = frame
        .modbus_register_type
        .and_then(|bank| bank.max_per_write())
        .ok_or(StepError::NoWriteBank)?;
    if words.len() > usize::from(most) {
        return Err(StepError::TooLong {
            bank,
            count: words.len(),
            most,
        });
    }
    Ok(WriteRequest::Modbus {
        device_address: frame
            .modbus_device_address
            .ok_or(StepError::NoDeviceAddress)?,
        bank,
        start,
        values: words.into_values().map(|(value, _)| value).collect(),
    })
}

/// The wire addresses a signal takes up in one device's bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Span {
    device_address: u8,
    bank: RegisterType,
    start: u32,
    end: u32,
}

impl Span {
    /// `None` where the address is off either end of the bank, which the
    /// encoder would saturate to another register, and for no Modbus signal.
    pub fn of(catalogue: &Catalogue, frame: &Frame, signal: &Signal) -> Option<Self> {
        let bank = frame.modbus_register_type?;
        let prefix = match catalogue.derived_defaults().modbus_register_base {
            1 => bank.base_one_prefix(),
            _ => 0,
        };
        let bits = bank.bits_per_address();
        let base = frame.frame_id.checked_sub(prefix)?;
        let last_bit = signal
            .start_bit?
            .checked_add(signal.bit_length?.checked_sub(1)?)?;
        let start = base.checked_add(signal.start_bit? / bits)?;
        let end = base.checked_add(last_bit / bits)?.checked_add(1)?;
        (end <= 65_536).then_some(Self {
            device_address: frame.modbus_device_address?,
            bank,
            start,
            end,
        })
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        (self.device_address, self.bank) == (other.device_address, other.bank)
            && self.start < other.end
            && other.start < self.end
    }
}

pub(super) fn encode(
    catalogue: &Catalogue,
    frame: &Frame,
    signal: &Signal,
    raw: i128,
) -> Result<Vec<ModbusWrite>, WriteError> {
    let defaults = catalogue.derived_defaults();
    let manifest = ModbusManifest {
        meta: ModbusMeta {
            register_base: defaults.modbus_register_base,
            default_byte_order: Some(defaults.modbus_byte_order),
            default_word_order: Some(defaults.modbus_word_order),
            ..ModbusMeta::default()
        },
        frames: Vec::new(),
    };
    let modbus_frame = ModbusFrame {
        name: frame.key.clone(),
        register_number: u16::try_from(frame.frame_id).map_err(|_| WriteError::Address)?,
        register_type: frame.modbus_register_type.unwrap_or_default(),
        length: frame.modbus_register_count.unwrap_or_default(),
        interval_ms: 0,
        disabled: false,
        node: None,
        device_address: frame.modbus_device_address.ok_or(WriteError::Address)?,
        signals: Vec::new(),
    };
    // The encoder takes an exact raw value only as an enum's; as an `f64` it
    // would lose digits past 2^53.
    let modbus_signal = ModbusSignal {
        name: signal.name.clone().unwrap_or_default(),
        start_bit: signal.start_bit.unwrap_or_default(),
        bit_length: signal.bit_length.unwrap_or_default(),
        factor: None,
        offset: None,
        unit: None,
        signed: signal.signed.unwrap_or_default(),
        format: None,
        byte_order: signal.endianness,
        word_order: signal.word_order,
        enum_map: Some(BTreeMap::from([(raw.to_string(), String::new())])),
        display: None,
    };
    wslib_modbus::encode_enum(&manifest, &modbus_frame, &modbus_signal, "")
        .map_err(WriteError::Layout)
}
