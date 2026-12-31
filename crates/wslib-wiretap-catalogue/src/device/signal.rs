//! One signal as a command writes it: what it can hold, in exact decimals, and
//! everything that stops a value going into it.

use std::collections::BTreeMap;
use std::ops::RangeInclusive;

use rust_decimal::Decimal;
use rust_decimal::prelude::ToPrimitive;
use wslib_modbus::{
    EncodeError, ModbusFrame, ModbusManifest, ModbusMeta, ModbusSignal, ModbusWrite,
};
use wslib_quantity::{Quantity, Unit};

use super::{
    AmountUnit, CapabilityName, CapabilitySource, CommandName, CommandWrite, FromName, SignalRef,
    WriteValue,
};
use crate::model::{Catalogue, Frame, LimitKey, Protocol, RegisterType, Signal, SignalFormat};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReferenceError {
    #[error("a reference needs a frame and a signal")]
    Incomplete,
    #[error("there is no [frame.modbus.{0}]")]
    NoFrame(String),
    #[error("frame '{frame}' has no signal '{signal}'")]
    NoSignal { frame: String, signal: String },
    #[error("frame '{frame}' has more than one signal '{signal}'")]
    Repeated { frame: String, signal: String },
}

/// Why a write to a signal is refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WriteError {
    #[error("the signal can't be found")]
    Reference(#[source] ReferenceError),
    #[error("a write needs exactly one of value and from")]
    NotOneSource,
    #[error("there is no from called '{0}'")]
    UnknownFrom(String),
    #[error("the {command} command does not take {from}")]
    NotTaken {
        command: CommandName,
        from: FromName,
    },
    #[error("the signal's {} is not a number", .0.as_str())]
    UnreadableLimit(LimitKey),
    #[error("the signal is not marked writable")]
    NotWritable,
    #[error("the signal is in {} registers, which can't be written", .0.as_str())]
    ReadOnly(RegisterType),
    #[error("the signal's register is outside its bank")]
    Address,
    #[error("the signal's layout can't be written")]
    Layout(#[source] EncodeError),
    #[error("the signal's format holds no number to fill in")]
    NotANumber,
    #[error("{0} is zero, or can't be held exactly")]
    Inexact(&'static str),
    #[error("min {min} is above max {max}")]
    MinAboveMax { min: Decimal, max: Decimal },
    #[error("no value is named '{0}'")]
    UnknownEnumName(String),
    #[error("more than one value is named '{0}'")]
    AmbiguousEnumName(String),
    #[error("the signal can't hold {0}")]
    DoesNotFit(Decimal),
    #[error("the signal's step doesn't allow {0}")]
    OffStep(Decimal),
    #[error("the signal's min and max don't allow {0}")]
    OutOfRange(Decimal),
    #[error("the signal has no min to send")]
    NoMin,
    #[error("min {0} is below zero, so it can't be sent as an amount")]
    NegativeMin(Decimal),
    #[error("min {0} is not on the signal's step")]
    MinOffStep(Decimal),
    #[error("a signal filled in needs a max")]
    NoMax,
    #[error("max {0} is over 100 %")]
    MaxOverPercent(Decimal),
    #[error("a signal filled in from {from} needs a unit that converts from {unit}")]
    Unit { from: FromName, unit: AmountUnit },
    #[error("no value {0} can fill in is on the signal's step and in its range")]
    NoRange(FromName),
    #[error("{0} was not given")]
    MissingAmount(FromName),
    #[error("{from} is negative: {amount}")]
    NegativeAmount { from: FromName, amount: Decimal },
    #[error(
        "{from} of {amount} {} is outside {} to {} {}",
        limits.unit, limits.lowest, limits.highest, limits.unit
    )]
    AmountOutOfRange {
        from: FromName,
        amount: Decimal,
        limits: AmountLimits,
    },
}

/// The lowest and highest an amount may be, each on the signal's step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmountLimits {
    pub unit: AmountUnit,
    pub lowest: Decimal,
    pub highest: Decimal,
}

impl AmountLimits {
    /// What both accept, if anything.
    pub(super) fn meet(self, other: Self) -> Option<Self> {
        let both = Self {
            unit: self.unit,
            lowest: self.lowest.max(other.lowest),
            highest: self.highest.min(other.highest),
        };
        (both.lowest <= both.highest).then_some(both)
    }
}

/// `value` by its shortest decimal text, so `0.1` is a tenth. `None` from 2^53,
/// where the file's own digits may already be lost.
fn decimal(value: f64) -> Option<Decimal> {
    (value.abs() < 9_007_199_254_740_992.0)
        .then(|| Decimal::from_str_exact(&value.to_string()).ok())
        .flatten()
}

fn convert(value: Decimal, from: &Unit, to: AmountUnit) -> Option<Decimal> {
    Quantity::new(value, from.clone())
        .to(to.unit())
        .ok()
        .map(|q| q.value)
}

/// The Modbus signal `frame` and `signal` name.
pub(super) fn find<'a>(
    catalogue: &'a Catalogue,
    frame: Option<&str>,
    signal: Option<&str>,
) -> Result<(&'a Frame, &'a Signal), ReferenceError> {
    let (Some(frame), Some(signal)) = (frame, signal) else {
        return Err(ReferenceError::Incomplete);
    };
    let found = catalogue
        .frame_by_key(Protocol::Modbus, frame)
        .ok_or_else(|| ReferenceError::NoFrame(frame.to_string()))?;
    let named = |s: &&Signal| s.name.as_deref() == Some(signal);
    let mut signals = found.signals.iter().filter(named);
    match (signals.next(), signals.next()) {
        (Some(only), None) => Ok((found, only)),
        (None, _) => Err(ReferenceError::NoSignal {
            frame: frame.to_string(),
            signal: signal.to_string(),
        }),
        _ => Err(ReferenceError::Repeated {
            frame: frame.to_string(),
            signal: signal.to_string(),
        }),
    }
}

impl SignalRef {
    pub(super) fn find<'a>(
        &self,
        catalogue: &'a Catalogue,
    ) -> Result<(&'a Frame, &'a Signal), ReferenceError> {
        find(catalogue, self.frame.as_deref(), self.signal.as_deref())
    }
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
    /// encoder would saturate to another register.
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

/// The values a signal steps through: `offset + factor × raw`.
#[derive(Debug, Clone)]
struct Grid {
    factor: Decimal,
    offset: Decimal,
    min: Option<Decimal>,
    max: Option<Decimal>,
    raw: RangeInclusive<i128>,
}

impl Grid {
    fn of(signal: &Signal, bit_length: u32) -> Result<Self, WriteError> {
        let read = |key, value: Option<f64>| {
            value
                .map(|v| decimal(v).ok_or(WriteError::Inexact(key)))
                .transpose()
        };
        // An enum's values are raw, as `decode` reads them.
        let (factor, offset) = match signal.format {
            Some(SignalFormat::Enum) => (Decimal::ONE, Decimal::ZERO),
            _ => (
                read("factor", signal.factor)?.unwrap_or(Decimal::ONE),
                read("offset", signal.offset)?.unwrap_or_default(),
            ),
        };
        if factor.is_zero() {
            return Err(WriteError::Inexact("factor"));
        }
        let raw = if signal.signed == Some(true) {
            let half = 1i128 << (bit_length - 1);
            -half..=half - 1
        } else {
            0..=(1i128 << bit_length) - 1
        };
        Ok(Self {
            factor,
            offset,
            min: read("min", signal.min)?,
            max: read("max", signal.max)?,
            raw,
        })
    }

    /// The same steps in an amount's unit.
    fn in_unit(&self, from: &Unit, to: AmountUnit) -> Option<Self> {
        let bound = |bound: Option<Decimal>| match bound {
            Some(value) => convert(value, from, to).map(Some),
            None => Some(None),
        };
        Some(Self {
            factor: convert(self.factor, from, to)?,
            offset: convert(self.offset, from, to)?,
            min: bound(self.min)?,
            max: bound(self.max)?,
            raw: self.raw.clone(),
        })
    }

    fn value(&self, raw: i128) -> Option<Decimal> {
        Decimal::try_from_i128_with_scale(raw, 0)
            .ok()?
            .checked_mul(self.factor)?
            .checked_add(self.offset)
    }

    /// The raw values nearest `value`, the division's rounding included.
    fn near(&self, value: Decimal) -> Option<[i128; 3]> {
        let raw = value
            .checked_sub(self.offset)?
            .checked_div(self.factor)?
            .round()
            .to_i128()?;
        Some([raw - 1, raw, raw + 1])
    }

    fn exactly(&self, value: Decimal) -> Option<i128> {
        self.near(value)?
            .into_iter()
            .find(|raw| self.value(*raw) == Some(value))
    }

    fn at_or_below(&self, value: Decimal) -> Option<i128> {
        self.near(value)?
            .into_iter()
            .filter(|raw| self.value(*raw).is_some_and(|v| v <= value))
            .max_by_key(|raw| self.value(*raw))
    }

    fn at_or_above(&self, value: Decimal) -> Option<i128> {
        self.near(value)?
            .into_iter()
            .filter(|raw| self.value(*raw).is_some_and(|v| v >= value))
            .min_by_key(|raw| self.value(*raw))
    }

    fn in_range(&self, value: Decimal) -> bool {
        self.min.is_none_or(|min| value >= min) && self.max.is_none_or(|max| value <= max)
    }

    /// The least and greatest value the register itself holds.
    fn holds(&self) -> Option<(Decimal, Decimal)> {
        let ends = (self.value(*self.raw.start())?, self.value(*self.raw.end())?);
        Some((ends.0.min(ends.1), ends.0.max(ends.1)))
    }

    fn limits(&self, unit: AmountUnit) -> Option<AmountLimits> {
        let (least, greatest) = self.holds()?;
        let floor = self.min.unwrap_or_default().max(Decimal::ZERO).max(least);
        let ceiling = self.max?.min(greatest);
        let limits = AmountLimits {
            unit,
            lowest: self.value(self.at_or_above(floor)?)?.normalize(),
            highest: self.value(self.at_or_below(ceiling)?)?.normalize(),
        };
        (limits.lowest <= limits.highest).then_some(limits)
    }
}

pub(super) fn is_text(signal: &Signal) -> bool {
    matches!(
        signal.format,
        Some(SignalFormat::Ascii | SignalFormat::Utf8)
    )
}

/// Whether the signal can read as exactly `number`.
pub(super) fn holds_number(signal: &Signal, number: i64) -> bool {
    let bit_length = signal.bit_length.filter(|len| (1..=64).contains(len));
    let grid = bit_length.and_then(|len| Grid::of(signal, len).ok());
    !is_text(signal)
        && grid.is_some_and(|grid| {
            grid.exactly(number.into())
                .is_some_and(|raw| grid.raw.contains(&raw))
        })
}

/// What a write's value comes from.
#[derive(Debug, Clone, Copy)]
pub(super) enum Source<'a> {
    Value(&'a WriteValue),
    From(FromName),
}

impl<'a> Source<'a> {
    pub fn of(write: &'a CommandWrite) -> Result<Self, WriteError> {
        match (&write.value, &write.from) {
            (Some(value), None) => Ok(Source::Value(value)),
            (None, Some(from)) => FromName::parse(from)
                .map(Source::From)
                .ok_or_else(|| WriteError::UnknownFrom(from.clone())),
            _ => Err(WriteError::NotOneSource),
        }
    }

    /// The name and unit of an amount the caller fills in.
    pub fn amount(&self) -> Option<(FromName, AmountUnit)> {
        match self {
            Source::From(from) => from.unit().map(|unit| (*from, unit)),
            Source::Value(_) => None,
        }
    }
}

/// A signal a command can put some value in.
#[derive(Debug)]
pub(super) struct Target<'a> {
    catalogue: &'a Catalogue,
    frame: &'a Frame,
    signal: &'a Signal,
    grid: Grid,
}

impl<'a> Target<'a> {
    pub fn new(
        catalogue: &'a Catalogue,
        frame: &'a Frame,
        signal: &'a Signal,
    ) -> Result<Self, WriteError> {
        let bank = frame.modbus_register_type.unwrap_or_default();
        if !bank.is_writable() {
            return Err(WriteError::ReadOnly(bank));
        }
        if is_text(signal) || signal.format == Some(SignalFormat::Other) {
            return Err(WriteError::NotANumber);
        }
        encode(catalogue, frame, signal, 0)?;
        Span::of(catalogue, frame, signal).ok_or(WriteError::Address)?;
        let grid = Grid::of(signal, signal.bit_length.unwrap_or_default())?;
        Ok(Self {
            catalogue,
            frame,
            signal,
            grid,
        })
    }

    /// Everything that refuses this write whatever amounts the caller gives.
    pub fn faults(&self, command: Option<CommandName>, source: &Source) -> Vec<WriteError> {
        let mut faults = Vec::new();
        if self.signal.writable != Some(true) {
            faults.push(WriteError::NotWritable);
        }
        if let (Some(command), Source::From(from)) = (command, source)
            && !command.takes(*from)
        {
            faults.push(WriteError::NotTaken {
                command,
                from: *from,
            });
        }
        if let (Some(min), Some(max)) = (self.grid.min, self.grid.max)
            && min > max
        {
            faults.push(WriteError::MinAboveMax { min, max });
            return faults;
        }
        match source.amount() {
            Some((from, unit)) => faults.extend(self.amount_faults(from, unit)),
            None => faults.extend(self.fixed(source).err()),
        }
        faults
    }

    fn amount_faults(&self, from: FromName, unit: AmountUnit) -> Vec<WriteError> {
        if self.signal.format == Some(SignalFormat::Enum) {
            return vec![WriteError::NotANumber];
        }
        let mut faults = Vec::new();
        let grid = self.grid_in(from, unit);
        if self.grid.max.is_none() {
            faults.push(WriteError::NoMax);
        }
        if let Some(min) = self.grid.min
            && self.grid.exactly(min).is_none()
        {
            faults.push(WriteError::MinOffStep(min));
        }
        match grid {
            Err(e) => faults.push(e),
            Ok(grid) => {
                let over = grid.max.filter(|max| *max > Decimal::ONE_HUNDRED);
                if let (AmountUnit::Percent, Some(max)) = (unit, over) {
                    faults.push(WriteError::MaxOverPercent(max));
                }
                if faults.is_empty() && grid.limits(unit).is_none() {
                    faults.push(WriteError::NoRange(from));
                }
            }
        }
        faults
    }

    fn grid_in(&self, from: FromName, unit: AmountUnit) -> Result<Grid, WriteError> {
        let own = Unit::parse(self.signal.unit.as_deref().unwrap_or_default());
        self.grid
            .in_unit(&own, unit)
            .ok_or(WriteError::Unit { from, unit })
    }

    pub fn limits(&self, from: FromName, unit: AmountUnit) -> Result<AmountLimits, WriteError> {
        self.grid_in(from, unit)?
            .limits(unit)
            .ok_or(WriteError::NoRange(from))
    }

    /// The raw value to send, for a source [`Self::faults`] finds nothing wrong
    /// with. `limits` are the command's, which every signal an amount fills accepts.
    pub fn raw(
        &self,
        source: &Source,
        amounts: &BTreeMap<FromName, Decimal>,
        limits: &BTreeMap<FromName, AmountLimits>,
    ) -> Result<i128, WriteError> {
        let Some((from, unit)) = source.amount() else {
            return self.fixed(source);
        };
        let amount = *amounts.get(&from).ok_or(WriteError::MissingAmount(from))?;
        if amount < Decimal::ZERO {
            return Err(WriteError::NegativeAmount { from, amount });
        }
        let limits = *limits.get(&from).ok_or(WriteError::NoRange(from))?;
        let grid = self.grid_in(from, unit)?;
        // Another signal's lowest may lie between two of this one's steps.
        grid.at_or_below(amount)
            .filter(|raw| {
                amount >= limits.lowest && grid.value(*raw).is_some_and(|v| v <= limits.highest)
            })
            .ok_or(WriteError::AmountOutOfRange {
                from,
                amount,
                limits,
            })
    }

    /// The raw value of a fixed `value`, or of `min`.
    fn fixed(&self, source: &Source) -> Result<i128, WriteError> {
        let labels = self.signal.enum_map.as_ref();
        let is_enum = self.signal.format == Some(SignalFormat::Enum);
        let raw = match source {
            Source::Value(WriteValue::Name(name)) => {
                let mut named = labels.into_iter().flatten().filter(|(_, l)| *l == name);
                match (named.next(), named.next()) {
                    (Some((raw, _)), None) => i128::from(*raw),
                    (None, _) => return Err(WriteError::UnknownEnumName(name.clone())),
                    _ => return Err(WriteError::AmbiguousEnumName(name.clone())),
                }
            }
            Source::Value(WriteValue::Number(number)) => {
                let value = decimal(*number).ok_or(WriteError::Inexact("value"))?;
                let raw = self.grid.exactly(value).ok_or(WriteError::OffStep(value))?;
                let listed = |labels: &BTreeMap<i64, String>| {
                    i64::try_from(raw).is_ok_and(|raw| labels.contains_key(&raw))
                };
                if is_enum && !labels.is_some_and(listed) {
                    return Err(WriteError::DoesNotFit(value));
                }
                raw
            }
            Source::From(_) if is_enum => return Err(WriteError::NotANumber),
            Source::From(_) => {
                let min = self.grid.min.ok_or(WriteError::NoMin)?;
                if min < Decimal::ZERO {
                    return Err(WriteError::NegativeMin(min));
                }
                self.grid
                    .exactly(min)
                    .filter(|raw| self.grid.raw.contains(raw))
                    .ok_or(WriteError::MinOffStep(min))?
            }
        };
        let value = self
            .grid
            .value(raw)
            .ok_or(WriteError::Inexact("value"))?
            .normalize();
        if !self.grid.raw.contains(&raw) {
            return Err(WriteError::DoesNotFit(value));
        }
        if !self.grid.in_range(value) {
            return Err(WriteError::OutOfRange(value));
        }
        Ok(raw)
    }

    pub fn encode(&self, raw: i128) -> Result<Vec<ModbusWrite>, WriteError> {
        encode(self.catalogue, self.frame, self.signal, raw)
    }
}

fn encode(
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

/// What a device can handle; [`Self::watts`] gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Capability<'a> {
    Watts(Decimal),
    /// Read from a signal, whose reading means nothing until
    /// [`Self::watts`] has checked it.
    Signal(CapabilitySignal<'a>),
}

/// The signal a capability is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilitySignal<'a> {
    pub frame: &'a str,
    pub signal: &'a str,
    unit: Unit,
    min: Option<Decimal>,
    max: Option<Decimal>,
}

impl Capability<'_> {
    /// The capability in watts, from what its signal just read: decode's
    /// [`scaled`](crate::decode::Decoded::scaled), in the signal's own unit, or
    /// `None` where the read failed. A fixed number needs no reading and is
    /// itself. `None` is "not read", as is a reading outside the signal's `min`
    /// and `max`, which is how a device says "not available". A reading below 0
    /// comes back negative where the signal has no `min`.
    pub fn watts(&self, reading: Option<f64>) -> Option<Decimal> {
        match self {
            Capability::Watts(watts) => Some(*watts),
            Capability::Signal(CapabilitySignal { unit, min, max, .. }) => {
                let reading = decimal(reading?)?;
                let sound =
                    min.is_none_or(|min| reading >= min) && max.is_none_or(|max| reading <= max);
                convert(reading, unit, AmountUnit::Watts).filter(|_| sound)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CapabilityError {
    #[error("the capability's signal can't be found")]
    Reference(#[source] ReferenceError),
    #[error("the capability's signal needs a unit of power")]
    Unit,
    #[error("the capability's {0} can't be held exactly")]
    Inexact(&'static str),
    #[error("the capability's {} is not a number", .0.as_str())]
    UnreadableLimit(LimitKey),
}

impl Catalogue {
    /// Where `[device.capability]` says `name` comes from; `None` when it doesn't.
    pub fn capability(
        &self,
        name: CapabilityName,
    ) -> Result<Option<Capability<'_>>, CapabilityError> {
        let device = self.device.as_ref();
        let reference = match device.and_then(|d| d.capability.get(&name)) {
            None => return Ok(None),
            Some(CapabilitySource::Watts(watts)) => {
                let watts = decimal(*watts).ok_or(CapabilityError::Inexact("value"))?;
                return Ok(Some(Capability::Watts(watts)));
            }
            Some(CapabilitySource::Signal(reference)) => reference,
        };
        let (frame, signal) = reference.find(self).map_err(CapabilityError::Reference)?;
        let unit = Unit::parse(signal.unit.as_deref().unwrap_or_default());
        convert(Decimal::ONE, &unit, AmountUnit::Watts).ok_or(CapabilityError::Unit)?;
        if let Some(key) = signal.unreadable_limit {
            return Err(CapabilityError::UnreadableLimit(key));
        }
        let bound = |key, bound: Option<f64>| {
            bound
                .map(|b| decimal(b).ok_or(CapabilityError::Inexact(key)))
                .transpose()
        };
        Ok(Some(Capability::Signal(CapabilitySignal {
            frame: &frame.key,
            signal: signal.name.as_deref().unwrap_or_default(),
            min: bound("min", signal.min)?,
            max: bound("max", signal.max)?,
            unit,
        })))
    }
}
