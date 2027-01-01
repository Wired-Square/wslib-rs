//! The `[device]` ops, which take each part as [`crate::device::Device`] serves
//! it. A reference and an enum name are written as given, never trimmed, as
//! they are matched exactly. A part that is only incomplete is written; one the
//! parser could not read back is refused.

use std::collections::BTreeMap;

use serde::Deserialize;
use toml_edit::{Array, DocumentMut, Item, Key, Value};

use super::list::{List, edit_list};
use super::typed::{Field, Record, opt, text, uint, val, write_record};
use super::{edit_table, item_at_mut, key_list, navigate_create, norm};
use crate::device::{
    CapabilityName, CapabilitySource, CommandStep, CommandWrite, DeviceBattery, DeviceCan,
    DeviceLimits, DeviceMeter, DeviceModbus, DeviceModel, DeviceProtocol, DeviceSolar,
    DeviceSolarTotal, FlowDirection, IdentifyValue, MeterDirection, SignalRef, TriedOn, WriteValue,
};

/// `[device]`'s own keys, for [`super::EditOp::SetDevice`].
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(optional_fields = nullable))]
#[serde(default, rename_all = "camelCase")]
pub struct DeviceFields {
    pub kind: Option<String>,
    pub make: Option<String>,
    /// Left out, the key is removed, unless what it holds is no protocol this
    /// version knows.
    pub protocol: Option<DeviceProtocol>,
}

fn exact(v: &Option<String>) -> Field {
    opt(v.as_deref().filter(|s| !s.is_empty()))
}

fn reference_record(reference: &SignalRef) -> Record {
    vec![
        ("frame", exact(&reference.frame)),
        ("signal", exact(&reference.signal)),
    ]
}

fn reference(reference: &Option<SignalRef>) -> Field {
    reference
        .as_ref()
        .map_or(Field::Absent, |r| Field::Inline(reference_record(r)))
}

/// A whole number without a decimal point, as a person writes it.
fn number(key: &str, n: f64) -> Result<Field, String> {
    if !n.is_finite() {
        return Err(format!("{key} must be a finite number"));
    }
    let whole = n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0;
    Ok(if whole { val(n as i64) } else { val(n) })
}

fn above_zero(key: &str, n: Option<u32>) -> Result<Field, String> {
    match n {
        Some(0) => Err(format!("{key} must be above zero")),
        n => Ok(uint(n)),
    }
}

fn path(segments: &[&str]) -> Vec<String> {
    segments.iter().map(|s| s.to_string()).collect()
}

/// The table at `path`, made if missing. Something else there is refused, so
/// it isn't lost.
fn section<'a>(
    doc: &'a mut DocumentMut,
    segments: &[&str],
    header: bool,
) -> Result<&'a mut Item, String> {
    let path = path(segments);
    for end in 1..=path.len() {
        if item_at_mut(doc, &path[..end]).is_some_and(|item| !item.is_table_like()) {
            return Err(format!("'{}' is not a table", path[..end].join(".")));
        }
    }
    Ok(navigate_create(doc, &path, header))
}

fn remove(doc: &mut DocumentMut, parent: &[&str], key: &str) {
    if let Some(parent) = item_at_mut(doc, &path(parent)).filter(|p| p.is_table_like()) {
        edit_table(parent, |parent| parent.remove(key));
    }
}

fn set_part(doc: &mut DocumentMut, part: &str, record: Option<Record>) -> Result<(), String> {
    match record {
        Some(record) => edit_table(section(doc, &["device", part], true)?, |t| {
            write_record(t, record)
        }),
        None => remove(doc, &["device"], part),
    }
    Ok(())
}

pub(super) fn set_device(doc: &mut DocumentMut, device: &DeviceFields) -> Result<(), String> {
    let mut record = vec![("kind", text(&device.kind)), ("make", text(&device.make))];
    edit_table(section(doc, &["device"], true)?, |t| {
        let is_known = t.get("protocol").is_none_or(|given| {
            let given = given.as_str();
            given.and_then(DeviceProtocol::parse).is_some()
        });
        if device.protocol.is_some() || is_known {
            record.push(("protocol", opt(device.protocol.map(DeviceProtocol::as_str))));
        }
        write_record(t, record)
    });
    Ok(())
}

pub(super) fn set_modbus(
    doc: &mut DocumentMut,
    modbus: Option<&DeviceModbus>,
) -> Result<(), String> {
    let record = modbus
        .map(|m| Ok::<_, String>(vec![("port", above_zero("port", m.port.map(u32::from))?)]))
        .transpose()?;
    set_part(doc, "modbus", record)
}

pub(super) fn set_can(doc: &mut DocumentMut, can: Option<&DeviceCan>) -> Result<(), String> {
    let record = can
        .map(|c| {
            let rate = |key, rate| Ok::<_, String>((key, above_zero(key, rate)?));
            Ok::<_, String>(vec![
                rate("bitrate", c.bitrate)?,
                rate("data_bitrate", c.data_bitrate)?,
            ])
        })
        .transpose()?;
    set_part(doc, "can", record)
}

pub(super) fn set_identify(
    doc: &mut DocumentMut,
    identify: Option<&SignalRef>,
) -> Result<(), String> {
    set_part(doc, "identify", identify.map(reference_record))
}

pub(super) fn set_model(
    doc: &mut DocumentMut,
    name: &str,
    rename_from: Option<&str>,
    model: Option<&DeviceModel>,
) -> Result<(), String> {
    let name = named(doc, "model", name, rename_from)?;
    let Some(model) = model else {
        remove(doc, &["device", "model"], name);
        return Ok(());
    };
    let identify = model.identify.as_ref().map(|value| match value {
        IdentifyValue::Number(n) => Value::from(*n),
        IdentifyValue::Text(text) => Value::from(text.as_str()),
    });
    edit_table(section(doc, &["device", "model", name], true)?, |t| {
        write_record(t, vec![("identify", opt(identify))])
    });
    Ok(())
}

pub(super) fn set_battery(
    doc: &mut DocumentMut,
    battery: Option<&DeviceBattery>,
) -> Result<(), String> {
    let record = battery.map(|b| {
        let positive = b.positive.map(|positive| match positive {
            FlowDirection::Charging => "charging",
            FlowDirection::Discharging => "discharging",
        });
        vec![
            ("level", reference(&b.level)),
            ("voltage", reference(&b.voltage)),
            ("current", reference(&b.current)),
            ("power", reference(&b.power)),
            ("positive", opt(positive)),
            ("charged", reference(&b.charged)),
            ("discharged", reference(&b.discharged)),
            ("charged_from_grid", reference(&b.charged_from_grid)),
            ("charged_from_solar", reference(&b.charged_from_solar)),
        ]
    });
    set_part(doc, "battery", record)
}

pub(super) fn set_solar_total(
    doc: &mut DocumentMut,
    total: Option<&DeviceSolarTotal>,
) -> Result<(), String> {
    let record = total.map(|t| vec![("generated", reference(&t.generated))]);
    set_part(doc, "solar_total", record)
}

pub(super) fn set_solar(
    doc: &mut DocumentMut,
    index: Option<usize>,
    input: Option<&DeviceSolar>,
) -> Result<(), String> {
    let record = input.map(|i| {
        vec![
            ("level", reference(&i.level)),
            ("voltage", reference(&i.voltage)),
            ("current", reference(&i.current)),
            ("power", reference(&i.power)),
            ("generated", reference(&i.generated)),
            ("positive", Field::Absent),
        ]
    });
    set_listed(doc, "solar", "solar input", index, record)
}

pub(super) fn set_meter(
    doc: &mut DocumentMut,
    index: Option<usize>,
    meter: Option<&DeviceMeter>,
) -> Result<(), String> {
    let record = meter.map(|m| {
        let positive = m.positive.map(|positive| match positive {
            MeterDirection::Importing => "importing",
            MeterDirection::Exporting => "exporting",
        });
        vec![
            ("name", exact(&m.name)),
            ("power", reference(&m.power)),
            ("imported", reference(&m.imported)),
            ("exported", reference(&m.exported)),
            ("voltage", reference(&m.voltage)),
            ("current", reference(&m.current)),
            ("frequency", reference(&m.frequency)),
            ("positive", opt(positive)),
        ]
    });
    set_listed(doc, "meter", "meter", index, record)
}

pub(super) fn set_tried_on(
    doc: &mut DocumentMut,
    index: Option<usize>,
    entry: Option<&TriedOn>,
) -> Result<(), String> {
    let record = entry.map(|e| vec![("model", exact(&e.model)), ("firmware", exact(&e.firmware))]);
    set_listed(doc, "tried_on", "tried_on entry", index, record)
}

pub(super) fn set_capability(
    doc: &mut DocumentMut,
    capability: &BTreeMap<CapabilityName, CapabilitySource>,
) -> Result<(), String> {
    let record = CapabilityName::ALL
        .iter()
        .map(|name| {
            let key = name.as_str();
            let field = match capability.get(name) {
                None => Field::Absent,
                Some(CapabilitySource::Signal(r)) => Field::Inline(reference_record(r)),
                Some(CapabilitySource::Watts(watts)) if *watts < 0.0 => {
                    return Err(format!("{key} must not be negative"));
                }
                Some(CapabilitySource::Watts(watts)) => number(key, *watts)?,
            };
            Ok((key, field))
        })
        .collect::<Result<Record, String>>()?;
    let table = section(doc, &["device", "capability"], true)?;
    edit_table(table, |t| write_record(t, record));
    if table.as_table_like().is_some_and(|t| t.is_empty()) {
        remove(doc, &["device"], "capability");
    }
    Ok(())
}

pub(super) fn set_limits(
    doc: &mut DocumentMut,
    limits: Option<&DeviceLimits>,
) -> Result<(), String> {
    const WRITES: &str = "writes_per_register_per_day";
    let record = limits
        .map(|l| {
            let writes = above_zero(WRITES, l.writes_per_register_per_day)?;
            Ok::<_, String>(vec![(WRITES, writes)])
        })
        .transpose()?;
    set_part(doc, "limits", record)
}

pub(super) fn set_command(
    doc: &mut DocumentMut,
    name: &str,
    rename_from: Option<&str>,
) -> Result<(), String> {
    let name = named(doc, "command", name, rename_from)?;
    section(doc, &["device", "command", name], true).map(|_| ())
}

pub(super) fn remove_command(doc: &mut DocumentMut, name: &str) {
    remove(doc, &["device", "command"], norm(name));
}

pub(super) fn set_step(
    doc: &mut DocumentMut,
    command: &str,
    index: Option<usize>,
    step: Option<&CommandStep>,
) -> Result<(), String> {
    let step = step
        .map(|step| {
            let writes = step.writes.iter().map(write_fields);
            Ok::<_, String>((exact(&step.frame), writes.collect::<Result<_, _>>()?))
        })
        .transpose()?;
    edit_steps(doc, command, |steps| {
        let edit = step.map(|(frame, writes)| {
            |item: &mut Item| {
                edit_table(item, |t| write_record(t, vec![("frame", frame)]));
                set_writes(item, writes)
            }
        });
        set_entry(steps, "step", index, edit)
    })
}

pub(super) fn move_step(
    doc: &mut DocumentMut,
    command: &str,
    from: usize,
    to: usize,
) -> Result<(), String> {
    edit_steps(doc, command, |steps| {
        in_range(steps, "step", from)?;
        in_range(steps, "step", to)?;
        let step = steps.entries.remove(from);
        steps.entries.insert(to, step);
        Ok(())
    })
}

/// `name` as a key under `[device.<kind>]`, once `rename_from` has its name.
fn named<'a>(
    doc: &mut DocumentMut,
    kind: &str,
    name: &'a str,
    rename_from: Option<&str>,
) -> Result<&'a str, String> {
    let name = norm(name);
    if name.trim().is_empty() {
        return Err(format!("a {kind} needs a name"));
    }
    if let Some(from) = rename_from.map(norm).filter(|from| *from != name) {
        let parent = item_at_mut(doc, &path(&["device", kind]))
            .filter(|p| p.get(from).is_some())
            .ok_or_else(|| format!("{kind} '{from}' does not exist"))?;
        if parent.get(name).is_some() {
            return Err(format!("{kind} '{name}' already exists"));
        }
        rename_key(parent, from, name);
    }
    Ok(name)
}

/// Keeps the entry's place among its siblings, and every key's formatting.
fn rename_key(table: &mut Item, from: &str, to: &str) {
    let entries: Vec<(Key, Item)> = {
        let Some(table) = table.as_table_like_mut() else {
            return;
        };
        key_list(table)
            .iter()
            .filter_map(|k| Some((table.key(k)?.clone(), table.remove(k)?)))
            .collect()
    };
    for (key, item) in entries {
        let key = match key.get() == from {
            true => Key::new(to)
                .with_leaf_decor(key.leaf_decor().clone())
                .with_dotted_decor(key.dotted_decor().clone()),
            false => key,
        };
        match (&mut *table, item) {
            (Item::Table(table), item) => {
                table.insert_formatted(&key, item);
            }
            (Item::Value(Value::InlineTable(table)), Item::Value(value)) => {
                table.insert_formatted(&key, value);
            }
            _ => unreachable!("an inline table holds only values"),
        }
    }
}

/// `what` one entry is called; the message counts entries from 1.
fn in_range(list: &List, what: &str, index: usize) -> Result<(), String> {
    match list.entries.len() {
        len if index < len => Ok(()),
        len => Err(format!(
            "there is no {what} {}; there are {len}",
            index.saturating_add(1)
        )),
    }
}

/// Edits the entry at `index`, or a new last one; removes it when there is no
/// `edit`.
fn set_entry(
    list: &mut List,
    what: &str,
    index: Option<usize>,
    edit: Option<impl FnOnce(&mut Item) -> Result<(), String>>,
) -> Result<(), String> {
    if let Some(index) = index {
        in_range(list, what, index)?;
    }
    match (index, edit) {
        (Some(index), Some(edit)) => edit(list.entries[index].table()),
        (Some(index), None) => {
            list.entries.remove(index);
            Ok(())
        }
        (None, Some(edit)) => {
            let mut entry = list.blank();
            edit(entry.table())?;
            list.entries.push(entry);
            Ok(())
        }
        (None, None) => Err(format!("removing a {what} needs its index")),
    }
}

fn set_listed(
    doc: &mut DocumentMut,
    key: &str,
    what: &str,
    index: Option<usize>,
    record: Option<Record>,
) -> Result<(), String> {
    edit_list(section(doc, &["device"], false)?, key, |list| {
        let edit = record.map(|record| {
            |item: &mut Item| {
                edit_table(item, |t| write_record(t, record));
                Ok(())
            }
        });
        set_entry(list, what, index, edit)
    })
}

fn edit_steps(
    doc: &mut DocumentMut,
    command: &str,
    edit: impl FnOnce(&mut List) -> Result<(), String>,
) -> Result<(), String> {
    let command = norm(command);
    let owner = item_at_mut(doc, &path(&["device", "command", command]))
        .filter(|c| c.is_table_like())
        .ok_or_else(|| format!("command '{command}' does not exist"))?;
    edit_list(owner, "step", edit)?;
    // A command its steps' headers implied keeps a header of its own.
    if let Item::Table(command) = owner
        && command.is_empty()
    {
        command.set_implicit(false);
    }
    Ok(())
}

struct WriteFields {
    signal: Option<String>,
    record: Record,
}

fn write_fields(write: &CommandWrite) -> Result<WriteFields, String> {
    let value = match &write.value {
        None => Field::Absent,
        Some(WriteValue::Name(name)) => val(name.as_str()),
        Some(WriteValue::Number(n)) => number("value", *n)?,
    };
    Ok(WriteFields {
        signal: write.signal.clone(),
        record: vec![
            ("signal", exact(&write.signal)),
            ("value", value),
            ("from", exact(&write.from)),
        ],
    })
}

/// Each write takes the entry of its signal, wherever that was, with its
/// comments and other keys; one whose signal is new takes the entry left at its
/// place.
fn set_writes(step: &mut Item, writes: Vec<WriteFields>) -> Result<(), String> {
    const KEY: &str = "write";
    let own_line = matches!(step, Item::Table(_));
    if step
        .get(KEY)
        .is_none_or(|w| !w.is_array() && !w.is_array_of_tables())
    {
        // New writes are inline even in a `[[…]]` step.
        edit_table(step, |t| t.insert(KEY, Item::Value(Array::new().into())));
    }
    edit_list(step, KEY, |list| {
        let one_line = list.is_one_line();
        let mut old: Vec<_> = std::mem::take(&mut list.entries)
            .into_iter()
            .map(Some)
            .collect();
        let count = old.len();
        let same_signal: Vec<_> = writes
            .iter()
            .map(|write| {
                old.iter_mut()
                    .find(|e| {
                        e.as_ref()
                            .is_some_and(|e| e.text("signal") == write.signal.as_deref())
                    })
                    .and_then(Option::take)
            })
            .collect();
        for (place, (write, entry)) in writes.into_iter().zip(same_signal).enumerate() {
            let mut entry = entry
                .or_else(|| old.get_mut(place).and_then(Option::take))
                .unwrap_or_else(|| list.blank());
            edit_table(entry.table(), |t| write_record(t, write.record));
            list.entries.push(entry);
        }
        if own_line && one_line && count < 2 && list.entries.len() != count {
            list.wrap();
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests;
