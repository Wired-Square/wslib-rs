//! A command worked out whole, into the requests that carry it.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use rust_decimal::Decimal;
use wslib_modbus::{ModbusWrite, WriteBank};

use super::signal::{Source, Target, find};
use super::{
    AmountLimits, CommandName, CommandStep, DeviceCommand, FromName, IdentifiedDevice,
    ReferenceError, WriteError,
};
use crate::model::{Catalogue, Frame, Protocol};

/// One Modbus write request: a step of a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteRequest {
    /// The file's own. An app whose device is at another address may replace it
    /// where every frame it uses has the same one, and never with 0.
    pub device_address: u8,
    pub bank: WriteBank,
    /// The first address on the wire, from 0.
    pub start: u16,
    /// One per address from `start`: a register's value, or 1 or 0 for a coil.
    pub values: Vec<u16>,
}

/// Why a command can't be sent. Its text is its own layer only: the reason is in
/// `source()`, and wslib-error's `Chain` prints the whole of it.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PlanError {
    #[error("the device has no {0} command")]
    NoCommand(CommandName),
    #[error("{0} has no steps")]
    NoSteps(CommandName),
    #[error("{0} uses both max_output_power and max_output_percent")]
    WattsAndPercent(CommandName),
    #[error("{command} can't be sent: step {} is refused", step + 1)]
    Step {
        command: CommandName,
        /// From 0, as in the file's array; the text counts from 1.
        step: usize,
        #[source]
        source: StepError,
    },
    #[error("{command} uses {from} on signals that accept no value in common")]
    NoCommonRange {
        command: CommandName,
        from: FromName,
    },
}

/// Why a step is not one sound request.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StepError {
    #[error("the step's frame can't be found")]
    Frame(#[source] ReferenceError),
    #[error("the step's frame has device address 0, which writes to every device on a serial line")]
    Broadcast,
    #[error("the step's frame has no device address")]
    NoDeviceAddress,
    #[error("the step's frame is in no bank that can be written")]
    NoWriteBank,
    #[error("the step writes nothing")]
    NoWrites,
    #[error(transparent)]
    Write(RefusedWrite),
    #[error("two signals write the same bits of {} {address}", bank.noun())]
    Overlap { bank: WriteBank, address: u16 },
    #[error("the step leaves part of register {0} unwritten")]
    PartRegister(u16),
    #[error("the step's signals are not neighbours: nothing writes {} {address}", bank.noun())]
    Gap { bank: WriteBank, address: u16 },
    #[error("the step writes {count} {}s, over the {most} one request carries", bank.noun())]
    TooLong {
        bank: WriteBank,
        count: usize,
        most: u16,
    },
}

/// A write that can't be sent; its `source()` is the [`WriteError`] that says why.
#[derive(Debug, PartialEq, Eq)]
pub struct RefusedWrite {
    pub signal: String,
    pub reason: Box<WriteError>,
}

impl fmt::Display for RefusedWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the write to '{}' is refused", self.signal)
    }
}

// By hand, as the derive would give the box as the source and not the error in it.
impl Error for RefusedWrite {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.reason)
    }
}

pub(super) fn is_broadcast(frame: &Frame) -> bool {
    frame.modbus_device_address == Some(0)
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
    Ok(WriteRequest {
        device_address: frame
            .modbus_device_address
            .ok_or(StepError::NoDeviceAddress)?,
        bank,
        start,
        values: words.into_values().map(|(value, _)| value).collect(),
    })
}

/// A step's frame, and each of its writes with the signal it goes to, all sound.
fn resolve<'a>(
    catalogue: &'a Catalogue,
    command: CommandName,
    step: &'a CommandStep,
) -> Result<(&'a Frame, Vec<SoundWrite<'a>>), StepError> {
    let key = step
        .frame
        .as_deref()
        .ok_or(StepError::Frame(ReferenceError::Incomplete))?;
    let frame = catalogue
        .frame_by_key(Protocol::Modbus, key)
        .ok_or_else(|| StepError::Frame(ReferenceError::NoFrame(key.to_string())))?;
    if is_broadcast(frame) {
        return Err(StepError::Broadcast);
    }
    let writes = step
        .writes
        .iter()
        .map(|write| {
            let signal = write.signal.as_deref();
            let sound = || {
                let (frame, signal) =
                    find(catalogue, Some(key), signal).map_err(WriteError::Reference)?;
                if let Some(key) = signal.unreadable_limit {
                    return Err(WriteError::UnreadableLimit(key));
                }
                let source = Source::of(write)?;
                let target = Target::new(catalogue, frame, signal)?;
                match target.faults(Some(command), &source).into_iter().next() {
                    Some(fault) => Err(fault),
                    None => Ok((target, source)),
                }
            };
            let name = signal.unwrap_or_default();
            sound()
                .map(|(target, source)| SoundWrite {
                    name,
                    target,
                    source,
                })
                .map_err(|source| refused(name, source))
        })
        .collect::<Result<_, _>>()?;
    Ok((frame, writes))
}

struct SoundWrite<'a> {
    name: &'a str,
    target: Target<'a>,
    source: Source<'a>,
}

fn refused(signal: &str, reason: WriteError) -> StepError {
    StepError::Write(RefusedWrite {
        signal: signal.to_string(),
        reason: Box::new(reason),
    })
}

impl DeviceCommand {
    pub(super) fn is_in_watts_and_percent(&self) -> bool {
        let uses = |from: FromName| {
            let mut writes = self.steps.iter().flat_map(|s| &s.writes);
            writes.any(|w| w.from.as_deref() == Some(from.as_str()))
        };
        uses(FromName::MaxOutputPower) && uses(FromName::MaxOutputPercent)
    }
}

impl Catalogue {
    fn device_command(&self, command: CommandName) -> Result<&DeviceCommand, PlanError> {
        let found = self
            .device
            .as_ref()
            .and_then(|d| d.commands.get(command.as_str()))
            .ok_or(PlanError::NoCommand(command))?;
        if found.steps.is_empty() {
            return Err(PlanError::NoSteps(command));
        }
        if found.is_in_watts_and_percent() {
            return Err(PlanError::WattsAndPercent(command));
        }
        Ok(found)
    }

    /// Every amount `command` needs, with the lowest and highest it may be. A
    /// name that fills two signals has the range both accept.
    pub fn command_limits(
        &self,
        command: CommandName,
    ) -> Result<BTreeMap<FromName, AmountLimits>, PlanError> {
        let mut all = BTreeMap::new();
        for (idx, step) in self.device_command(command)?.steps.iter().enumerate() {
            let in_step = |source| PlanError::Step {
                command,
                step: idx,
                source,
            };
            let (_, writes) = resolve(self, command, step).map_err(in_step)?;
            for write in writes {
                let Some((from, unit)) = write.source.amount() else {
                    continue;
                };
                let limits = write
                    .target
                    .limits(from, unit)
                    .map_err(|e| in_step(refused(write.name, e)))?;
                let both = match all.get(&from) {
                    Some(earlier) => limits
                        .meet(*earlier)
                        .ok_or(PlanError::NoCommonRange { command, from })?,
                    None => limits,
                };
                all.insert(from, both);
            }
        }
        Ok(all)
    }
}

impl IdentifiedDevice {
    /// The requests that carry out `command`, one per step, to be sent in order
    /// and never joined; or the first reason none may be sent.
    ///
    /// `amounts` are in each [`FromName::unit`]. One is taken down to the
    /// signal's step, then refused outside [`Catalogue::command_limits`]; it is
    /// never brought inside them.
    pub fn plan(
        &self,
        command: CommandName,
        amounts: &BTreeMap<FromName, Decimal>,
    ) -> Result<Vec<WriteRequest>, PlanError> {
        let catalogue = self.catalogue();
        let limits = catalogue.command_limits(command)?;
        let request = |step| {
            let (frame, writes) = resolve(catalogue, command, step)?;
            let mut words = Vec::new();
            for write in &writes {
                let encoded = write
                    .target
                    .raw(&write.source, amounts, &limits)
                    .and_then(|raw| write.target.encode(raw))
                    .map_err(|e| refused(write.name, e))?;
                words.extend(encoded);
            }
            join(frame, words)
        };
        catalogue
            .device_command(command)?
            .steps
            .iter()
            .enumerate()
            .map(|(idx, step)| {
                request(step).map_err(|source| PlanError::Step {
                    command,
                    step: idx,
                    source,
                })
            })
            .collect()
    }
}
