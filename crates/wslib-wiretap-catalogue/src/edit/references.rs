//! `[device]` names the frames, signals and enum labels of `[frame.modbus]`, so
//! an op that renames one takes its references along. An op that would leave a
//! reference meaning another signal or number is refused, as a command would go
//! there with nothing to say so. All are compared as the parser compares them:
//! exactly.

use std::collections::BTreeMap;

use toml_edit::{DocumentMut, Item, TableLike, Value};

use super::typed::{val, write_field};
use super::{EditOp, norm};
use crate::model::Protocol;
use crate::parse::enum_labels;

/// What `[device]` refers to, and the Modbus signals, before an op.
pub(super) struct References {
    used: Vec<Reference>,
    frames: Frames,
    renamed_frame: Option<(String, String)>,
    edited: Option<(String, Edit)>,
}

type Frames = BTreeMap<String, Vec<Signal>>;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Reference {
    frame: String,
    signal: Option<String>,
    label: Option<String>,
}

/// What an op does to one entry of a frame's `signals`.
#[derive(Clone, Copy)]
enum Edit {
    /// Writes the entry at an index, or a new one, wherever the order puts it.
    Put(Option<usize>),
    Remove(usize),
}

#[derive(PartialEq)]
struct Signal {
    name: Option<String>,
    place: Place,
    labels: BTreeMap<i64, String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Place {
    Bits(Option<i64>, Option<i64>),
    /// The one signal a frame's own decoding keys make.
    WholeFrame,
}

impl References {
    /// `None` where `[device]` refers to nothing.
    pub fn of(doc: &DocumentMut, op: &EditOp) -> Option<Self> {
        let mut device = doc.get("device")?.clone();
        let mut used = Vec::new();
        each_reference(device.as_table_like_mut()?, &mut |reference| {
            used.push(reference.clone());
            reference.clone()
        });
        let frames = frames(doc);
        (!used.is_empty()).then(|| Self {
            used,
            renamed_frame: renamed_frame(op).filter(|(from, _)| frames.contains_key(from)),
            frames,
            edited: edited(op),
        })
    }

    /// Takes the references along after the op, or says why it is refused.
    pub fn follow(self, doc: &mut DocumentMut) -> Result<(), String> {
        let after = frames(doc);
        if after == self.frames {
            return Ok(());
        }
        let moved = self
            .used
            .iter()
            .map(|reference| Ok((reference, self.moved(reference, &after)?)))
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        let device = doc.as_table_mut().get_mut("device");
        if let Some(device) = device.and_then(Item::as_table_like_mut) {
            each_reference(device, &mut |reference| {
                moved.get(&reference).unwrap_or(reference).clone()
            });
        }
        Ok(())
    }

    /// `reference` as it is spelt after the op. It then means the same signal
    /// and number as before, one the op added, or nothing.
    fn moved(&self, reference: &Reference, after: &Frames) -> Result<Reference, String> {
        let mut moved = reference.clone();
        let renamed = self.renamed_frame.as_ref();
        if let Some((_, to)) = renamed.filter(|(from, _)| *from == reference.frame) {
            moved.frame = to.clone();
        }
        let (Some(name), Some(new)) = (&reference.signal, after.get(&moved.frame)) else {
            return Ok(moved);
        };
        let frame = &moved.frame;
        let source = renamed
            .filter(|(_, to)| to == frame)
            .map_or(frame, |(from, _)| from);
        let old = self.frames.get(source).map_or(&[][..], Vec::as_slice);
        let origins = self.origins(source, old, new);

        let meant = if *source == reference.frame {
            named(old, name)
        } else {
            Vec::new()
        };
        let kept = match meant[..] {
            [one] => origins.iter().position(|origin| *origin == Some(one)),
            _ => None,
        };
        let name = kept.and_then(|at| new[at].name.as_ref()).unwrap_or(name);
        let means = named(new, name);
        if meant.len() == 1 && means.len() > 1 {
            return Err(format!(
                "frame '{frame}' would have two signals called '{name}', and [device] refers to one of them; rename one to something else first"
            ));
        }
        let mut origins = means.iter().filter_map(|at| origins[*at]);
        if origins.any(|origin| !meant.contains(&origin)) {
            return Err(format!(
                "[device] refers to a signal '{name}' of frame '{frame}', and this would make that a different signal; use another name, or change [device] first"
            ));
        }
        if let (Some(label), [was], Some(is)) = (&reference.label, &meant[..], kept) {
            let signal = format!("signal '{name}' of frame '{frame}'");
            moved.label = Some(moved_label(
                label,
                &old[*was].labels,
                &new[is].labels,
                &signal,
            )?);
        }
        moved.signal = Some(name.clone());
        Ok(moved)
    }

    /// The index in `old` of each signal of `new`, `None` for an added one.
    fn origins(&self, frame: &str, old: &[Signal], new: &[Signal]) -> Vec<Option<usize>> {
        if old == new {
            return (0..old.len()).map(Some).collect();
        }
        self.edited
            .as_ref()
            .filter(|(edited, _)| edited == frame)
            .and_then(|(_, edit)| edit.origins(old, new))
            .unwrap_or_else(|| origins_by_place(old, new))
    }
}

impl Edit {
    /// `None` where the op did more than this edit.
    fn origins(self, old: &[Signal], new: &[Signal]) -> Option<Vec<Option<usize>>> {
        let edited = match self {
            Edit::Put(at) => at.filter(|at| *at < old.len()),
            Edit::Remove(at) => Some(at),
        };
        let rest: Vec<_> = (0..old.len())
            .map(Some)
            .filter(|at| *at != edited)
            .collect();
        let fits = |origins: &Vec<Option<usize>>| {
            origins.len() == new.len()
                && origins
                    .iter()
                    .zip(new)
                    .all(|(at, new)| *at == edited || at.is_none_or(|at| old[at] == *new))
        };
        match self {
            Edit::Remove(_) => Some(rest).filter(fits),
            Edit::Put(_) => (0..=rest.len())
                .map(|at| {
                    let mut origins = rest.clone();
                    origins.insert(at, edited);
                    origins
                })
                .find(fits),
        }
    }
}

/// For an op that rewrites a frame's signals whole. The bits tell a renamed
/// signal from a moved one: the same bits are the same signal, whatever its
/// name, and only then does a name tell.
fn origins_by_place(old: &[Signal], new: &[Signal]) -> Vec<Option<usize>> {
    let one = |signals: &[Signal], is: &dyn Fn(&Signal) -> bool| {
        only(
            signals
                .iter()
                .enumerate()
                .filter(|(_, s)| is(s))
                .map(|(at, _)| at),
        )
    };
    let matched = |is: &dyn Fn(&Signal) -> bool| one(new, is).and_then(|_| one(old, is));
    let mut origins: Vec<_> = new
        .iter()
        .map(|signal| matched(&|s| s.place == signal.place))
        .collect();
    for (at, signal) in new.iter().enumerate() {
        if origins[at].is_none() && signal.name.is_some() {
            origins[at] =
                matched(&|s| s.name == signal.name).filter(|was| !origins.contains(&Some(*was)));
        }
    }
    origins
}

/// `label` as it is spelt after an op, so it names the number it named, one
/// that had no label, or nothing.
fn moved_label(
    label: &str,
    old: &BTreeMap<i64, String>,
    new: &BTreeMap<i64, String>,
    signal: &str,
) -> Result<String, String> {
    let on = |labels: &BTreeMap<i64, String>, label: &str| -> Vec<i64> {
        let named = labels.iter().filter(|(_, l)| *l == label);
        named.map(|(number, _)| *number).collect()
    };
    let meant = on(old, label);
    let label = match meant[..] {
        [number] => new.get(&number).map_or(label, String::as_str),
        _ => label,
    };
    let means = on(new, label);
    if let ([_], [first, second, ..]) = (&meant[..], &means[..]) {
        return Err(format!(
            "{signal} would have the label '{label}' on {first} and {second}, and [device] uses it; give each number its own label in one save"
        ));
    }
    let other = |number: &&i64| old.contains_key(number) && !meant.contains(number);
    if let Some(number) = means.iter().find(other) {
        return Err(format!(
            "[device] uses the label '{label}' of {signal}, and this would put it on {number}, which had a different one; give {number} another label, or change [device] first"
        ));
    }
    Ok(label.to_string())
}

fn named(signals: &[Signal], name: &str) -> Vec<usize> {
    (0..signals.len())
        .filter(|at| signals[*at].name.as_deref() == Some(name))
        .collect()
}

fn only<T>(mut items: impl Iterator<Item = T>) -> Option<T> {
    items.next().filter(|_| items.next().is_none())
}

fn segments(path: &[String]) -> Vec<&str> {
    path.iter().map(|s| norm(s)).collect()
}

fn renamed_frame(op: &EditOp) -> Option<(String, String)> {
    let (from, to) = match op {
        EditOp::UpsertFrame {
            protocol,
            key,
            rename_from,
            ..
        } if norm(protocol) == "modbus" => (rename_from.as_deref()?, norm(key)),
        EditOp::SetFrame {
            protocol: Protocol::Modbus,
            key,
            rename_from,
            ..
        } => (rename_from.as_deref()?, norm(key).trim()),
        EditOp::RenameKey {
            parent_path,
            old,
            new,
            ..
        } if segments(parent_path) == ["frame", "modbus"] => (old.as_str(), norm(new)),
        _ => return None,
    };
    let from = norm(from);
    (from != to).then(|| (from.to_string(), to.to_string()))
}

fn edited(op: &EditOp) -> Option<(String, Edit)> {
    let (path, edit) = match op {
        EditOp::UpsertSignal {
            owner_path, index, ..
        } => (segments(owner_path), Edit::Put(*index)),
        EditOp::UpsertArrayItem {
            array_path, index, ..
        } => (signals_owner(array_path)?, Edit::Put(*index)),
        EditOp::RemoveArrayItem {
            array_path, index, ..
        } => (signals_owner(array_path)?, Edit::Remove(*index)),
        _ => return None,
    };
    match path[..] {
        ["frame", "modbus", key] => Some((key.to_string(), edit)),
        _ => None,
    }
}

fn signals_owner(array_path: &[String]) -> Option<Vec<&str>> {
    let mut path = segments(array_path);
    (path.pop()? == "signals").then_some(path)
}

fn frames(doc: &DocumentMut) -> Frames {
    let modbus = doc
        .get("frame")
        .and_then(|f| f.get("modbus"))
        .and_then(Item::as_table_like);
    modbus
        .into_iter()
        .flat_map(|frames| frames.iter())
        .map(|(key, frame)| (key.to_string(), signals(key, frame)))
        .collect()
}

fn signals(key: &str, frame: &Item) -> Vec<Signal> {
    const DECODING: [&str; 7] = [
        "name", "format", "factor", "offset", "unit", "signed", "enum",
    ];
    let listed: Vec<Signal> = tables(frame.get("signals"))
        .into_iter()
        .map(|signal| {
            let bits = |key| signal.and_then(|s| s.get(key)?.as_integer());
            Signal {
                name: signal.and_then(|s| text(s, "name")),
                place: Place::Bits(bits("start_bit"), bits("bit_length")),
                labels: signal.map(labels).unwrap_or_default(),
            }
        })
        .collect();
    match frame.as_table_like() {
        Some(frame) if listed.is_empty() && DECODING.iter().any(|k| frame.contains_key(k)) => {
            vec![Signal {
                name: text(frame, "name").or_else(|| Some(key.to_string())),
                place: Place::WholeFrame,
                labels: labels(frame),
            }]
        }
        _ => listed,
    }
}

fn labels(signal: &dyn TableLike) -> BTreeMap<i64, String> {
    let table = signal.get("enum").and_then(Item::as_table_like);
    let entries = table.into_iter().flat_map(|labels| labels.iter());
    enum_labels(entries.filter_map(|(number, label)| Some((number, label.as_str()?))))
}

fn text(table: &dyn TableLike, key: &str) -> Option<String> {
    table.get(key)?.as_str().map(str::to_string)
}

/// The entries of an array of tables in either form, `None` for one that is no
/// table.
fn tables(list: Option<&Item>) -> Vec<Option<&dyn TableLike>> {
    match list {
        Some(Item::ArrayOfTables(tables)) => tables.iter().map(|t| Some(t as _)).collect(),
        Some(Item::Value(Value::Array(array))) => array
            .iter()
            .map(|v| v.as_inline_table().map(|t| t as _))
            .collect(),
        _ => Vec::new(),
    }
}

fn tables_mut(list: Option<&mut Item>) -> Vec<&mut dyn TableLike> {
    match list {
        Some(Item::ArrayOfTables(tables)) => tables.iter_mut().map(|t| t as _).collect(),
        Some(Item::Value(Value::Array(array))) => array
            .iter_mut()
            .filter_map(|v| v.as_inline_table_mut().map(|t| t as _))
            .collect(),
        _ => Vec::new(),
    }
}

fn children(table: Option<&mut Item>) -> impl Iterator<Item = &mut dyn TableLike> {
    table
        .and_then(Item::as_table_like_mut)
        .into_iter()
        .flat_map(|table| table.iter_mut())
        .filter_map(|(_, item)| item.as_table_like_mut())
}

type Respell<'a> = &'a mut dyn FnMut(&Reference) -> Reference;

/// Writes each reference in `device` as `respell` gives it.
fn each_reference(device: &mut dyn TableLike, respell: Respell) {
    let identify = device.get_mut("identify").and_then(Item::as_table_like_mut);
    if let Some(reference) = identify.and_then(|table| respell_table(table, respell)) {
        for model in children(device.get_mut("model")) {
            respell_label(model, "identify", &reference, respell);
        }
    }
    for part in ["battery", "capability"] {
        for table in children(device.get_mut(part)) {
            respell_table(table, respell);
        }
    }
    for input in tables_mut(device.get_mut("solar")) {
        for (_, reading) in input.iter_mut() {
            if let Some(reading) = reading.as_table_like_mut() {
                respell_table(reading, respell);
            }
        }
    }
    for command in children(device.get_mut("command")) {
        for step in tables_mut(command.get_mut("step")) {
            let Some(reference) = respell_table(step, respell) else {
                continue;
            };
            for write in tables_mut(step.get_mut("write")) {
                let reference = Reference {
                    signal: text(write, "signal"),
                    ..reference.clone()
                };
                write_text(write, "signal", respell(&reference).signal);
                respell_label(write, "value", &reference, respell);
            }
        }
    }
}

/// The reference `table` held, `None` where it names no frame.
fn respell_table(table: &mut dyn TableLike, respell: Respell) -> Option<Reference> {
    let reference = Reference {
        frame: text(table, "frame")?,
        signal: text(table, "signal"),
        label: None,
    };
    let new = respell(&reference);
    write_text(table, "frame", Some(new.frame));
    write_text(table, "signal", new.signal);
    Some(reference)
}

/// Respells the label at `key` of the signal `reference` names.
fn respell_label(table: &mut dyn TableLike, key: &str, reference: &Reference, respell: Respell) {
    if let Some(label) = text(table, key) {
        let reference = Reference {
            label: Some(label),
            ..reference.clone()
        };
        write_text(table, key, respell(&reference).label);
    }
}

fn write_text(table: &mut dyn TableLike, key: &str, text: Option<String>) {
    if let Some(text) = text {
        write_field(table, key, val(text));
    }
}

#[cfg(test)]
mod tests;
