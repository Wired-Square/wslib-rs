//! `[device]` names the frames and signals of `[frame.modbus]`, so an op that
//! renames one takes its references along. Keys and names are compared as the
//! parser compares them: exactly.

use toml_edit::{DocumentMut, Item, TableLike, Value};

use super::typed::{val, write_field};
use super::{EditOp, norm};
use crate::model::Protocol;

/// The Modbus signals before an op, and what the op itself says it renames.
pub(super) struct Renames {
    before: Vec<Frame>,
    frame: Option<(String, String)>,
    signal: Option<SignalRename>,
}

struct SignalRename {
    frame: String,
    index: usize,
    name: Option<String>,
}

struct Frame {
    key: String,
    signals: Vec<Named>,
}

struct Named {
    name: Option<String>,
    place: Place,
}

#[derive(Clone, Copy, PartialEq)]
enum Place {
    Bits(Option<i64>, Option<i64>),
    /// The one signal a frame's own decoding keys make.
    WholeFrame,
}

impl Renames {
    /// `None` where `op` renames no Modbus frame or signal, or nothing refers
    /// to one.
    pub fn of(doc: &DocumentMut, op: &EditOp) -> Option<Self> {
        doc.get("device")?;
        let mut renames = Self {
            before: Vec::new(),
            frame: None,
            signal: None,
        };
        let frame = |from: &str, to: &str| Some((norm(from).to_string(), norm(to).to_string()));
        match op {
            EditOp::SetTable { .. } => {}
            EditOp::UpsertFrame {
                protocol,
                key,
                rename_from,
                ..
            } if norm(protocol) == "modbus" => {
                renames.frame = rename_from.as_deref().and_then(|from| frame(from, key));
            }
            EditOp::SetFrame {
                protocol: Protocol::Modbus,
                key,
                rename_from,
                ..
            } => {
                renames.frame = rename_from
                    .as_deref()
                    .and_then(|from| frame(from, norm(key).trim()));
            }
            EditOp::RenameKey {
                parent_path,
                old,
                new,
                ..
            } => {
                if let ["frame", "modbus"] = segments(parent_path)[..] {
                    renames.frame = frame(old, new);
                }
            }
            EditOp::UpsertSignal {
                owner_path,
                index: Some(index),
                signal,
            } => {
                let ["frame", "modbus", key] = segments(owner_path)[..] else {
                    return None;
                };
                renames.signal = Some(SignalRename {
                    frame: key.to_string(),
                    index: *index,
                    name: Some(signal.name.clone()),
                });
            }
            EditOp::UpsertArrayItem {
                array_path,
                value,
                index: Some(index),
                ..
            } => {
                let ["frame", "modbus", key, "signals"] = segments(array_path)[..] else {
                    return None;
                };
                renames.signal = Some(SignalRename {
                    frame: key.to_string(),
                    index: *index,
                    name: value
                        .get("name")
                        .and_then(|n| n.as_str())
                        .map(str::to_string),
                });
            }
            _ => return None,
        }
        renames.before = frames(doc);
        Some(renames)
    }

    pub fn follow(self, doc: &mut DocumentMut) {
        let after = frames(doc);
        let renamed_frame = self
            .frame
            .as_ref()
            .filter(|(from, to)| from != to && self.before.iter().any(|f| f.key == *from));
        for old in &self.before {
            let key = match renamed_frame {
                Some((from, to)) if *from == old.key => to,
                // Replaced by the renamed frame.
                Some((_, to)) if *to == old.key => continue,
                _ => &old.key,
            };
            let Some(new) = after.iter().find(|f| f.key == *key) else {
                continue;
            };
            let signals = match &self.signal {
                Some(signal) if signal.frame == old.key => signal.of(old),
                Some(_) => continue,
                None => renamed_in_place(old, new),
            };
            let signals: Vec<_> = signals
                .into_iter()
                .filter(|(from, to)| from != to && !new.has(from))
                .collect();
            if *key != old.key || !signals.is_empty() {
                rewrite(doc, &old.key, key, &signals);
            }
        }
    }
}

impl SignalRename {
    fn of<'a>(&'a self, frame: &'a Frame) -> Vec<(&'a str, &'a str)> {
        let old = frame
            .signals
            .get(self.index)
            .and_then(|s| s.name.as_deref());
        old.zip(self.name.as_deref()).into_iter().collect()
    }
}

impl Frame {
    fn has(&self, name: &str) -> bool {
        self.signals.iter().any(|s| s.name.as_deref() == Some(name))
    }

    /// The name of the one signal at `place`.
    fn name_at(&self, place: Place) -> Option<&str> {
        let mut there = self.signals.iter().filter(|s| s.place == place);
        match (there.next(), there.next()) {
            (Some(only), None) => only.name.as_deref(),
            _ => None,
        }
    }
}

/// For an op that rewrites a frame's signals whole: a new name on the bits
/// another had is that signal renamed.
fn renamed_in_place<'a>(old: &'a Frame, new: &'a Frame) -> Vec<(&'a str, &'a str)> {
    old.signals
        .iter()
        .filter_map(|s| old.name_at(s.place).zip(new.name_at(s.place)))
        .filter(|(_, to)| !old.has(to))
        .collect()
}

fn segments(path: &[String]) -> Vec<&str> {
    path.iter().map(|s| norm(s)).collect()
}

fn frames(doc: &DocumentMut) -> Vec<Frame> {
    let modbus = doc
        .get("frame")
        .and_then(|f| f.get("modbus"))
        .and_then(Item::as_table_like);
    modbus
        .into_iter()
        .flat_map(|frames| frames.iter())
        .map(|(key, frame)| Frame {
            key: key.to_string(),
            signals: signals(key, frame),
        })
        .collect()
}

fn signals(key: &str, frame: &Item) -> Vec<Named> {
    const DECODING: [&str; 7] = [
        "name", "format", "factor", "offset", "unit", "signed", "enum",
    ];
    let name = |table: &dyn TableLike| table.get("name")?.as_str().map(str::to_string);
    let listed: Vec<Named> = tables(frame.get("signals"))
        .into_iter()
        .map(|signal| {
            let bits = |key| signal.and_then(|s| s.get(key)?.as_integer());
            Named {
                name: signal.and_then(name),
                place: Place::Bits(bits("start_bit"), bits("bit_length")),
            }
        })
        .collect();
    match frame.as_table_like() {
        Some(frame) if listed.is_empty() && DECODING.iter().any(|k| frame.contains_key(k)) => {
            vec![Named {
                name: name(frame).or_else(|| Some(key.to_string())),
                place: Place::WholeFrame,
            }]
        }
        _ => listed,
    }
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

/// Moves every reference to frame `from` to frame `to`, and to its `signals`
/// from their old names to their new.
fn rewrite(doc: &mut DocumentMut, from: &str, to: &str, signals: &[(&str, &str)]) {
    let Some(device) = doc
        .as_table_mut()
        .get_mut("device")
        .and_then(Item::as_table_like_mut)
    else {
        return;
    };
    let in_frame = |table: &mut dyn TableLike| {
        let named = table.get("frame").and_then(Item::as_str) == Some(from);
        if named {
            write_field(table, "frame", val(to));
        }
        named
    };
    let rename_signal = |table: &mut dyn TableLike| {
        let name = table.get("signal").and_then(Item::as_str);
        if let Some((_, new)) = signals.iter().find(|(old, _)| name == Some(old)) {
            write_field(table, "signal", val(*new));
        }
    };
    let reference = |table: &mut dyn TableLike| {
        if in_frame(table) {
            rename_signal(table);
        }
    };

    if let Some(identify) = device.get_mut("identify").and_then(Item::as_table_like_mut) {
        reference(identify);
    }
    for part in ["battery", "capability"] {
        children(device.get_mut(part)).for_each(reference);
    }
    for input in tables_mut(device.get_mut("solar")) {
        for (_, reading) in input.iter_mut() {
            if let Some(reading) = reading.as_table_like_mut() {
                reference(reading);
            }
        }
    }
    for command in children(device.get_mut("command")) {
        for step in tables_mut(command.get_mut("step")) {
            if in_frame(step) {
                tables_mut(step.get_mut("write"))
                    .into_iter()
                    .for_each(rename_signal);
            }
        }
    }
}

#[cfg(test)]
mod tests;
