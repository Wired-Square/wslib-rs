//! A command worked out whole, into the requests that carry it.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use rust_decimal::Decimal;
use wslib_modbus::WriteBank;

use super::product::Product;
use super::signal::{Source, Target};
use super::{
    AmountLimits, CommandName, CommandStep, DeviceCommand, DeviceProtocol, FromName,
    IdentifiedDevice, NodeError, ProtocolError, ReferenceError, ResolvedSignal, WriteError, modbus,
};
use crate::UnsupportedFormat;
use crate::model::{Catalogue, Frame};

/// One message of the device's protocol: a step of a command. A sender refuses
/// a kind it doesn't know, and the command with it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WriteRequest {
    Modbus {
        /// The node's, in the file. An app whose device is at another address may
        /// replace it with the device's own, and never with 0.
        device_address: u8,
        bank: WriteBank,
        /// The first address on the wire, from 0.
        start: u16,
        /// One per address from `start`: a register's value, or 1 or 0 for a coil.
        values: Vec<u16>,
    },
}

/// Why a command can't be sent. Its text is its own layer only: the reason is in
/// `source()`, and wslib-error's `Chain` prints the whole of it.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PlanError {
    #[error("the catalogue's format is not supported")]
    UnsupportedFormat(#[source] UnsupportedFormat),
    #[error("the device can't be found")]
    Node(#[source] NodeError),
    #[error("the device has no {0} command")]
    NoCommand(CommandName),
    #[error("the protocol to send a command over isn't known")]
    Protocol(#[source] ProtocolError),
    #[error("{command} can't be sent: a command over {protocol} is not supported yet")]
    Unsupported {
        command: CommandName,
        protocol: DeviceProtocol,
    },
    #[error("{command} has a key this version doesn't know: '{key}'")]
    UnknownKey { command: CommandName, key: String },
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
    #[error("the step has a key this version doesn't know: '{0}'")]
    UnknownKey(String),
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

/// A step's frame, and each of its writes with the signal it goes to, all sound.
fn resolve<'a>(
    product: Product<'a>,
    command: CommandName,
    step: &'a CommandStep,
) -> Result<(&'a Frame, Vec<SoundWrite<'a>>), StepError> {
    if let Some(key) = step.unknown_keys.first() {
        return Err(StepError::UnknownKey(key.clone()));
    }
    let key = step
        .frame
        .as_deref()
        .ok_or(StepError::Frame(ReferenceError::Incomplete))?;
    let frame = product.frame(key).map_err(StepError::Frame)?;
    if modbus::is_broadcast(frame) {
        return Err(StepError::Broadcast);
    }
    let writes = step
        .writes
        .iter()
        .map(|write| {
            let signal = write.signal.as_deref();
            let sound = || {
                if let Some(key) = write.unknown_keys.first() {
                    return Err(WriteError::UnknownKey(key.clone()));
                }
                let found = product.signal(Some(key), signal);
                let ResolvedSignal { frame, signal, .. } = found.map_err(WriteError::Reference)?;
                if let Some(key) = signal.unreadable_limit {
                    return Err(WriteError::UnreadableLimit(key));
                }
                let source = Source::of(write)?;
                let target = Target::new(product.catalogue, frame, signal)?;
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
    fn device_command(
        &self,
        node: &str,
        command: CommandName,
    ) -> Result<(Product<'_>, &DeviceCommand), PlanError> {
        if let Some(format) = self.meta.unsupported_format {
            return Err(PlanError::UnsupportedFormat(format));
        }
        let product = self.product(node).map_err(PlanError::Node)?;
        let found = product.device.commands.get(command.as_str());
        let found = found.ok_or(PlanError::NoCommand(command))?;
        match product.protocol().map_err(PlanError::Protocol)? {
            DeviceProtocol::Modbus => {}
            protocol => return Err(PlanError::Unsupported { command, protocol }),
        }
        if let Some(key) = found.unknown_keys.first() {
            let key = key.clone();
            return Err(PlanError::UnknownKey { command, key });
        }
        if found.steps.is_empty() {
            return Err(PlanError::NoSteps(command));
        }
        if found.is_in_watts_and_percent() {
            return Err(PlanError::WattsAndPercent(command));
        }
        Ok((product, found))
    }

    /// Every amount `node`'s `command` needs, with the lowest and highest it may
    /// be. A name that fills two signals has the range both accept.
    pub fn command_limits(
        &self,
        node: &str,
        command: CommandName,
    ) -> Result<BTreeMap<FromName, AmountLimits>, PlanError> {
        let (product, found) = self.device_command(node, command)?;
        let mut all = BTreeMap::new();
        for (idx, step) in found.steps.iter().enumerate() {
            let in_step = |source| PlanError::Step {
                command,
                step: idx,
                source,
            };
            let (_, writes) = resolve(product, command, step).map_err(in_step)?;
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
    /// and never joined; or the first reason none may be sent. Every one has
    /// [`Self::node`]'s address in the file and no other, as a step that uses a
    /// frame at another address is refused, whether or not the frame names a node.
    ///
    /// `amounts` are in each [`FromName::unit`]. One is taken down to the
    /// signal's step, then refused outside [`Catalogue::command_limits`]; it is
    /// never brought inside them.
    pub fn plan(
        &self,
        command: CommandName,
        amounts: &BTreeMap<FromName, Decimal>,
    ) -> Result<Vec<WriteRequest>, PlanError> {
        let limits = self.catalogue().command_limits(self.node(), command)?;
        let (product, found) = self.catalogue().device_command(self.node(), command)?;
        let request = |step| {
            let (frame, writes) = resolve(product, command, step)?;
            let mut words = Vec::new();
            for write in &writes {
                let encoded = write
                    .target
                    .raw(&write.source, amounts, &limits)
                    .and_then(|raw| write.target.encode(raw))
                    .map_err(|e| refused(write.name, e))?;
                words.extend(encoded);
            }
            modbus::join(frame, words)
        };
        (found.steps.iter())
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
