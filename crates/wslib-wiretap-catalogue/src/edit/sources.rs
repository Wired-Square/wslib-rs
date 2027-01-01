//! A CAN frame's `mirror_of` and `copy` name another by its number, so an op
//! that renames that one, or adds one the number fits better, takes them along.
//! They then name the frame they named, or none. An op that would leave one
//! naming another frame is refused.

use std::collections::BTreeMap;

use toml::Value;
use toml_edit::{DocumentMut, Item, TableLike};

use super::references::renamed_frame;
use super::typed::{val, write_field};
use super::{EditOp, item_at_mut};
use crate::model::{CanConfig, Protocol};
use crate::parse::{
    find_source_frame, get, id_ref_to_string, is_extended_frame, parse_can_config, parse_id,
};

/// `[frame.can]`, as the parser reads it.
#[derive(PartialEq)]
pub(super) struct CanFrames {
    pub frames: Value,
    config: Option<CanConfig>,
}

/// Each frame of a protocol by key; a CAN one with its number and whether it is
/// extended.
pub(super) type Numbers = BTreeMap<String, Option<(u32, bool)>>;

impl CanFrames {
    pub fn of(doc: &DocumentMut) -> Self {
        let part = |section: &str| {
            let can = doc.get(section).and_then(|s| s.get("can"));
            let can = can.and_then(plain).map(|can| ("can".to_string(), can));
            (section.to_string(), Value::Table(can.into_iter().collect()))
        };
        let root = Value::Table([part("meta"), part("frame")].into_iter().collect());
        let config = parse_can_config(&root);
        let frames = get(&root, "frame").and_then(|f| get(f, "can")).cloned();
        Self {
            frames: frames.unwrap_or(Value::Table(Default::default())),
            config,
        }
    }

    pub fn numbers(&self) -> Numbers {
        let frames = self.frames.as_table().into_iter().flatten();
        let number = |(key, body): (&String, &Value)| {
            let id = parse_id(key)?;
            let extended = is_extended_frame(id, body, self.config.as_ref());
            Some((key.clone(), Some((id, extended))))
        };
        frames.filter_map(number).collect()
    }

    /// The key of the frame that `reference`, on the frame `key`, names.
    pub fn source(&self, key: &str, reference: &str) -> Option<&str> {
        let config = self.config.as_ref();
        let extended = is_extended_frame(parse_id(key)?, get(&self.frames, key)?, config);
        find_source_frame(reference, key, extended, &self.frames, config)
            .map(|(source, _)| source.as_str())
    }
}

/// `item` without its formatting.
fn plain(item: &Item) -> Option<Value> {
    match item {
        Item::None => None,
        Item::Value(value) => Some(plain_value(value)),
        Item::Table(table) => Some(plain_table(table)),
        Item::ArrayOfTables(tables) => Some(Value::Array(
            tables.iter().map(|t| plain_table(t)).collect(),
        )),
    }
}

pub(super) fn plain_table(table: &dyn TableLike) -> Value {
    let entries = table.iter();
    let plain = entries.filter_map(|(key, item)| Some((key.to_string(), plain(item)?)));
    Value::Table(plain.collect())
}

fn plain_value(value: &toml_edit::Value) -> Value {
    use toml_edit::Value as Edit;
    match value {
        Edit::InlineTable(table) => plain_table(table),
        Edit::Array(array) => Value::Array(array.iter().map(plain_value).collect()),
        Edit::String(s) => Value::String(s.value().clone()),
        Edit::Integer(n) => Value::Integer(*n.value()),
        Edit::Float(n) => Value::Float(*n.value()),
        Edit::Boolean(b) => Value::Boolean(*b.value()),
        Edit::Datetime(d) => Value::Datetime(*d.value()),
    }
}

/// The key the frame `was` has after an op: the one it was renamed to, its own,
/// or a new spelling of its number.
pub(super) fn moved_frame<'a>(
    was: &'a str,
    renamed: Option<&'a (String, String)>,
    before: &Numbers,
    after: &'a Numbers,
) -> Option<&'a str> {
    let is = renamed.filter(|(from, _)| from == was);
    let is = is.map_or(was, |(_, to)| to);
    if after.contains_key(is) {
        return Some(is);
    }
    let number = before.get(was).copied().flatten()?;
    let respelt = |(key, at): &(&String, &Option<(u32, bool)>)| {
        **at == Some(number) && !before.contains_key(*key)
    };
    after.iter().find(respelt).map(|(key, _)| key.as_str())
}

/// Each `mirror_of` and `copy`, and the frame it names, before an op.
pub(super) struct Sources {
    before: CanFrames,
    renamed: Option<(String, String)>,
    named: Vec<Named>,
}

struct Named {
    frame: String,
    field: &'static str,
    reference: String,
    source: Option<String>,
}

impl Sources {
    /// `None` where no frame names another.
    pub fn of(doc: &DocumentMut, op: &EditOp) -> Option<Self> {
        const FIELDS: [&str; 2] = ["mirror_of", "copy"];
        let frames = doc.get("frame")?.get("can")?.as_table_like()?;
        let names = |body: &Item| FIELDS.iter().any(|field| body.get(field).is_some());
        if !frames.iter().any(|(_, body)| names(body)) {
            return None;
        }
        let before = CanFrames::of(doc);
        let mut named = Vec::new();
        for (key, body) in before.frames.as_table()? {
            for field in FIELDS {
                if let Some(reference) = get(body, field).and_then(id_ref_to_string) {
                    named.push(Named {
                        frame: key.clone(),
                        field,
                        source: before.source(key, &reference).map(str::to_string),
                        reference,
                    });
                }
            }
        }
        Some(Self {
            before,
            renamed: renamed_frame(op, Protocol::Can),
            named,
        })
    }

    pub fn follow(self, doc: &mut DocumentMut) -> Result<(), String> {
        let after = CanFrames::of(doc);
        if after == self.before {
            return Ok(());
        }
        let (old, new) = (self.before.numbers(), after.numbers());
        let renamed = self.renamed.as_ref();
        for named in &self.named {
            let (field, reference) = (named.field, &named.reference);
            let Some(frame) = moved_frame(&named.frame, renamed, &old, &new) else {
                continue;
            };
            let present = get(&after.frames, frame).and_then(|body| get(body, field));
            if present.and_then(id_ref_to_string).as_ref() != Some(reference) {
                continue;
            }
            let names = after.source(frame, reference);
            let refused = |then: String| {
                format!(
                    "frame '{frame}' has {field} '{reference}', and this would make that another frame; {then}"
                )
            };
            let Some(was) = &named.source else {
                let source = names.map(|names| match renamed {
                    Some((from, to)) if to == names => from,
                    _ => names,
                });
                match source.filter(|source| old.contains_key(*source)) {
                    Some(source) => {
                        return Err(refused(format!(
                            "to rename '{source}' to that, set its {field} to '{source}' first, and it follows"
                        )));
                    }
                    None => continue,
                }
            };
            match moved_frame(was, renamed, &old, &new) {
                Some(is) if is == frame => {}
                Some(is) if names != Some(is) || reference == was && is != was => {
                    let path = ["frame", "can", frame].map(str::to_string);
                    let body = item_at_mut(doc, &path).and_then(Item::as_table_like_mut);
                    write_field(body.expect("the frame read above"), field, val(is));
                }
                Some(_) => {}
                None if names.is_some() => {
                    return Err(refused(format!("change its {field} first")));
                }
                None => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
