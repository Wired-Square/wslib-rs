// The mux-tree builders take many positional args by design (DBC's flat
// SG_MUL_VAL_ model).
#![allow(clippy::too_many_arguments)]

use can_dbc::{ByteOrder, Comment, MultiplexIndicator, ValueDescription, ValueType};
use can_dbc_pest::{DbcParser, Pair, Parser, Rule};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;
use std::ops::Range;
use wslib_wiretap_protocol::format_frame_id;

use super::export::{EXTENDED_ID_FLAG, default_phys_min_max, values_to_ranges};
use crate::DocumentError;

/// Format an f64 as a TOML float, ensuring a decimal point is always present.
/// Rust's Display for f64 omits the decimal for whole numbers (e.g. `72057600000000000`),
/// which TOML parsers interpret as integers — exceeding JavaScript's safe integer range.
fn fmt_toml_float(v: f64) -> String {
    let s = v.to_string();
    if s.contains('.')
        || s.contains('e')
        || s.contains('E')
        || s.contains("inf")
        || s.contains("nan")
    {
        s
    } else {
        format!("{}.0", s)
    }
}

/// Convert DBC start bit to internal LSB0 start bit.
/// This is the same formula as dbc_export.rs:dbc_start_bit — it is its own inverse.
/// Intel (little, @1): no conversion
/// Motorola (big, @0): 8*B + (7 - b) where B = floor(start/8), b = start % 8
fn convert_start_bit(dbc_start: u64, byte_order: &ByteOrder) -> i32 {
    match byte_order {
        ByteOrder::LittleEndian => dbc_start as i32,
        ByteOrder::BigEndian => {
            let b_byte = dbc_start / 8;
            let b_bit = dbc_start % 8;
            (8 * b_byte + (7 - b_bit)) as i32
        }
    }
}

/// The range export writes for a signal without one, read as `can_dbc` reads it.
fn calculated_phys_min_max(bit_length: u64, signed: bool, factor: f64, offset: f64) -> (f64, f64) {
    let bit_length = bit_length.min(64) as i32;
    let (lo, hi) = default_phys_min_max(bit_length, signed, factor, offset);
    let read = |bound: String| bound.parse().unwrap_or(f64::NAN);
    (read(lo), read(hi))
}

fn approx_eq(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

fn escape_toml_string(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

/// Undoes export's `escape_dbc`. Other tools write a lone `\`, which stays.
fn unescape_dbc(s: &str) -> String {
    let mut chars = s.chars().peekable();
    std::iter::from_fn(|| {
        let c = chars.next()?;
        let escaped = chars.next_if(|next| c == '\\' && matches!(next, '"' | '\\'));
        Some(escaped.unwrap_or(c))
    })
    .collect()
}

#[derive(Debug, Clone)]
struct ImportedSignal {
    name: String,
    start_bit: i32,
    bit_length: u64,
    byte_order_str: String,
    signed: bool,
    factor: f64,
    offset: f64,
    min: f64,
    max: f64,
    unit: String,
    receiver: Option<String>,
    notes: Option<String>,
    enum_values: Option<Vec<(i64, String)>>,
}

#[derive(Debug, Clone)]
struct MuxTree {
    name: String,
    start_bit: i32,
    bit_length: u64,
    cases: Vec<MuxCaseTree>,
}

#[derive(Debug, Clone)]
struct MuxCaseTree {
    key: String,
    signals: Vec<ImportedSignal>,
    nested_mux: Option<Box<MuxTree>>,
}

/// Convert DBC file content to WireTAP TOML catalogue content.
pub fn convert_dbc_to_toml(dbc_content: &str) -> Result<String, DocumentError> {
    let mut ids = spelled_ids(dbc_content)?;
    let dbc_content = drop_independent_signals(dbc_content, &mut ids);
    let dbc = can_dbc::Dbc::try_from(&*dbc_content).map_err(|e| DocumentError::Dbc(Box::new(e)))?;
    refuse_cut_id(&ids)?;
    refuse_repeated_frame(&ids, &dbc.messages)?;

    // Build lookup tables
    let comment_map = build_comment_map(&dbc.comments);
    let value_desc_map = build_value_desc_map(&dbc.value_descriptions);
    let mut ext_mux_map = build_extended_mux_map(&dbc.extended_multiplex);
    add_root_cases(&mut ext_mux_map, &dbc.messages);
    refuse_unbounded_mux(&ext_mux_map)?;
    refuse_empty_mux_ranges(&ext_mux_map, &dbc.messages)?;
    refuse_unrooted_mux(&ext_mux_map, &dbc.messages)?;
    refuse_shared_mux_case(&ext_mux_map)?;
    refuse_many_roots(&ext_mux_map, &dbc.messages)?;
    refuse_rootless_mux(&dbc.messages)?;

    let default_byte_order = detect_default_byte_order(&dbc.messages);

    // Detect extended IDs and FD
    let has_extended = dbc.messages.iter().any(|m| m.id.raw() > 0x7FF);
    let all_extended = !dbc.messages.is_empty() && dbc.messages.iter().all(|m| m.id.raw() > 0x7FF);
    let has_fd = dbc.messages.iter().any(|m| m.size > 8);
    let all_fd = !dbc.messages.is_empty() && dbc.messages.iter().all(|m| m.size > 8);

    // Collect nodes (filter Vector__XXX)
    let mut nodes: Vec<String> = Vec::new();
    for node in &dbc.nodes {
        let name = &node.0;
        if name != "Vector__XXX" && !name.is_empty() {
            nodes.push(name.clone());
        }
    }
    nodes.sort();
    nodes.dedup();

    // Extract catalogue name from DBC version or default
    let version_str = &dbc.version.0;
    let catalogue_name = if !version_str.is_empty() && version_str != "\"\"" {
        version_str.trim_matches('"').to_string()
    } else {
        "Imported DBC".to_string()
    };

    // Sort messages by ID
    let mut messages: Vec<_> = dbc.messages.iter().collect();
    messages.sort_by_key(|m| m.id.raw());

    // Start rendering TOML
    let mut out = String::new();

    // [meta]
    writeln!(out, "[meta]").unwrap();
    writeln!(out, "name = \"{}\"", escape_toml_string(&catalogue_name)).unwrap();
    writeln!(out, "version = 1").unwrap();
    writeln!(out).unwrap();

    // [meta.can]
    writeln!(out, "[meta.can]").unwrap();
    writeln!(out, "default_byte_order = \"{}\"", default_byte_order).unwrap();
    if all_extended {
        writeln!(out, "default_extended = true").unwrap();
    }
    if all_fd {
        writeln!(out, "default_fd = true").unwrap();
    }
    writeln!(out).unwrap();

    // [node.*]
    for node_name in &nodes {
        writeln!(out, "[node.{}]", node_name).unwrap();
    }
    if !nodes.is_empty() {
        writeln!(out).unwrap();
    }

    // Process each message
    for message in &messages {
        let raw_id = message.id.raw();
        let frame_id_str = frame_key(raw_id);

        // Frame header
        writeln!(out, "[frame.can.\"{}\"]", frame_id_str).unwrap();

        // Frame name (if not the default MSG_xxx pattern)
        if !message.name.is_empty() {
            writeln!(out, "name = \"{}\"", escape_toml_string(&message.name)).unwrap();
        }

        // Length
        writeln!(out, "length = {}", message.size).unwrap();

        // Extended flag (per-frame, only if not all-extended default)
        if !all_extended && has_extended && raw_id > 0x7FF {
            writeln!(out, "extended = true").unwrap();
        }

        // FD flag (per-frame, only if not all-fd default)
        if !all_fd && has_fd && message.size > 8 {
            writeln!(out, "fd = true").unwrap();
        }

        // Transmitter
        if let can_dbc::Transmitter::NodeName(ref name) = message.transmitter
            && name != "Vector__XXX"
            && !name.is_empty()
        {
            writeln!(out, "transmitter = \"{}\"", escape_toml_string(name)).unwrap();
        }

        // Frame notes (from CM_ BO_)
        if let Some(comment) = comment_map.get(&CommentKey::Message(raw_id)) {
            writeln!(out, "notes = \"{}\"", escape_toml_string(comment)).unwrap();
        }

        // Classify signals by mux role
        let mut plain_signals: Vec<ImportedSignal> = Vec::new();
        let mut muxed_by_value: HashMap<u64, Vec<ImportedSignal>> = HashMap::new();
        let convert = |signal| {
            convert_signal(
                signal,
                raw_id,
                &default_byte_order,
                &comment_map,
                &value_desc_map,
            )
        };
        let entries = ext_mux_map.get(&raw_id).map(Vec::as_slice);
        let mux_selector = root_selector(message, entries.unwrap_or_default()).map(convert);

        for signal in &message.signals {
            let imported = convert(signal);

            match signal.multiplexer_indicator {
                MultiplexIndicator::Plain => {
                    plain_signals.push(imported);
                }
                MultiplexIndicator::Multiplexor => {}
                MultiplexIndicator::MultiplexedSignal(n)
                | MultiplexIndicator::MultiplexorAndMultiplexedSignal(n) => {
                    muxed_by_value.entry(n).or_default().push(imported);
                }
            }
        }

        // Render plain (non-muxed) signals
        if !plain_signals.is_empty() {
            // Sort by start_bit
            plain_signals.sort_by_key(|s| s.start_bit);
            writeln!(out).unwrap();
            for signal in &plain_signals {
                render_signal_toml(&mut out, signal, &frame_id_str, &default_byte_order);
            }
        }

        // Render mux structure
        if let Some(ref selector) = mux_selector {
            writeln!(out).unwrap();

            // Build mux tree (possibly with nested mux from extended_multiplex)
            let mux_tree = build_mux_tree(
                selector,
                &muxed_by_value,
                raw_id,
                &ext_mux_map,
                &message.signals,
                &default_byte_order,
                &comment_map,
                &value_desc_map,
            );

            render_mux_toml(
                &mut out,
                &mux_tree,
                &format!("frame.can.\"{}\"", frame_id_str),
                &default_byte_order,
            );
        } else if plain_signals.is_empty() {
            // No signals at all — add empty signals array
            writeln!(out, "signals = []").unwrap();
        }

        writeln!(out).unwrap();
    }

    Ok(out)
}

/// A message id before `can_dbc` cuts it to 16 bits, or to 29 with bit 31.
struct SpelledId<'a> {
    /// The statement up to its id, as `CM_ BO_ 256`.
    statement: &'a str,
    id: u32,
    /// Where the whole statement is in the file, a message's signals included.
    span: Range<usize>,
}

/// The message id of each statement import reads, in the file's order.
fn spelled_ids(dbc_content: &str) -> Result<Vec<SpelledId<'_>>, DocumentError> {
    let file = DbcParser::parse(Rule::file, dbc_content)
        .map_err(|e| DocumentError::Dbc(Box::new(can_dbc::DbcError::from(e))))?;
    Ok(file
        .flat_map(Pair::into_inner)
        .filter(|statement| {
            matches!(
                statement.as_rule(),
                Rule::message | Rule::comment | Rule::value_table_def | Rule::sg_mul_val
            )
        })
        .filter_map(|statement| {
            let span = statement.as_span().start()..statement.as_span().end();
            let id = (statement.into_inner().flatten())
                .find(|pair| pair.as_rule() == Rule::message_id)?;
            Some(SpelledId {
                statement: &dbc_content[span.start..id.as_span().end()],
                id: id.as_str().parse().ok()?,
                span,
            })
        })
        .collect())
}

/// The id of `VECTOR__INDEPENDENT_SIG_MSG`, which holds signals of no message.
const INDEPENDENT_SIGNALS_ID: u32 = 0xC000_0000;

/// Takes each statement for [`INDEPENDENT_SIGNALS_ID`] out of the file and
/// `ids`, as `can_dbc` cuts that id to extended frame 0's.
fn drop_independent_signals(dbc_content: &str, ids: &mut Vec<SpelledId>) -> String {
    let mut kept = String::with_capacity(dbc_content.len());
    let mut end = 0;
    for dropped in ids.extract_if(.., |spelled| spelled.id == INDEPENDENT_SIGNALS_ID) {
        kept += &dbc_content[end..dropped.span.start];
        end = dropped.span.end;
    }
    kept + &dbc_content[end..]
}

/// Refuses an id `can_dbc` cuts: to 16 bits without bit 31, and to 29 with it.
fn refuse_cut_id(ids: &[SpelledId]) -> Result<(), DocumentError> {
    for SpelledId { statement, id, .. } in ids {
        let why = match id {
            0x1_0000..EXTENDED_ID_FLAG => {
                "an id over 65535 needs bit 31, which marks an extended id"
            }
            0xA000_0000.. => "an extended id has 29 bits, and this one sets bit 29 or 30",
            _ => continue,
        };
        return Err(DocumentError::Refused(format!("{statement}: {why}")));
    }
    Ok(())
}

fn frame_key(raw_id: u32) -> String {
    format_frame_id(raw_id & !EXTENDED_ID_FLAG, raw_id > 0x7FF)
}

/// Refuses two messages that become one frame: one id twice, or an id over 0x7FF
/// with and without bit 31.
fn refuse_repeated_frame(
    ids: &[SpelledId],
    messages: &[can_dbc::Message],
) -> Result<(), DocumentError> {
    let mut spelled: Vec<_> = (ids.iter())
        .filter(|spelled| spelled.statement.starts_with("BO_"))
        .zip(messages)
        .collect();
    spelled.sort_by_key(|(spelled, _)| spelled.id);
    let mut seen = HashMap::new();
    for (SpelledId { statement, .. }, message) in spelled {
        let raw_id = message.id.raw();
        let key = frame_key(raw_id);
        if let Some((first, name)) = seen.insert(key.clone(), (statement, &message.name)) {
            return Err(DocumentError::Refused(if first == statement {
                let second = &message.name;
                format!("{statement} is the id of two messages, {name} and {second}")
            } else {
                let kind = if raw_id > 0x7FF {
                    "extended"
                } else {
                    "standard"
                };
                format!("{first} and {statement} are both {kind} frame {key}")
            }));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Hash, Eq, PartialEq)]
enum CommentKey {
    Message(u32),
    Signal(u32, String),
}

fn build_comment_map(comments: &[Comment]) -> HashMap<CommentKey, String> {
    let mut map = HashMap::new();
    for comment in comments {
        match comment {
            Comment::Message { id, comment, .. } => {
                map.insert(CommentKey::Message(id.raw()), unescape_dbc(comment));
            }
            Comment::Signal {
                message_id,
                name,
                comment,
                ..
            } => {
                map.insert(
                    CommentKey::Signal(message_id.raw(), name.clone()),
                    unescape_dbc(comment),
                );
            }
            _ => {} // Ignore node/env/plain comments
        }
    }
    map
}

fn build_value_desc_map(vds: &[ValueDescription]) -> HashMap<(u32, String), Vec<(i64, String)>> {
    let mut map: HashMap<(u32, String), Vec<(i64, String)>> = HashMap::new();
    for vd in vds {
        if let ValueDescription::Signal {
            message_id,
            name,
            value_descriptions,
            ..
        } = vd
        {
            let mut entries: Vec<(i64, String)> = value_descriptions
                .iter()
                .map(|v| (v.id, unescape_dbc(&v.description)))
                .collect();
            entries.sort_by_key(|(k, _)| *k);
            map.insert((message_id.raw(), name.clone()), entries);
        }
    }
    map
}

fn build_extended_mux_map(
    ext_mux: &[can_dbc::ExtendedMultiplex],
) -> HashMap<u32, Vec<ExtMuxEntry>> {
    let mut map: HashMap<u32, Vec<ExtMuxEntry>> = HashMap::new();
    for em in ext_mux {
        let msg_id = em.message_id.raw();
        let entry = ExtMuxEntry {
            signal_name: em.signal_name.clone(),
            multiplexor_name: em.multiplexor_signal_name.clone(),
            ranges: em
                .mappings
                .iter()
                .map(|m| (m.min_value, m.max_value))
                .collect(),
        };
        map.entry(msg_id).or_default().push(entry);
    }
    map
}

/// In a message with `SG_MUL_VAL_` lines, a muxed signal that has none is its
/// `m<n>` under the root selector.
fn add_root_cases(ext_mux_map: &mut HashMap<u32, Vec<ExtMuxEntry>>, messages: &[can_dbc::Message]) {
    for message in messages {
        let Some(entries) = ext_mux_map.get_mut(&message.id.raw()) else {
            continue;
        };
        let Some(root) = root_selector(message, entries) else {
            continue;
        };
        let ranged: HashSet<String> = entries.iter().map(|e| e.signal_name.clone()).collect();
        for signal in &message.signals {
            if let MultiplexIndicator::MultiplexedSignal(value)
            | MultiplexIndicator::MultiplexorAndMultiplexedSignal(value) =
                signal.multiplexer_indicator
                && !ranged.contains(&signal.name)
            {
                entries.push(ExtMuxEntry {
                    signal_name: signal.name.clone(),
                    multiplexor_name: root.name.clone(),
                    ranges: vec![(value, value)],
                });
            }
        }
    }
}

/// The last `M` selector that no `SG_MUL_VAL_` line places, else the last.
fn root_selector<'a>(
    message: &'a can_dbc::Message,
    entries: &[ExtMuxEntry],
) -> Option<&'a can_dbc::Signal> {
    let mut roots = (message.signals.iter())
        .filter(|s| s.multiplexer_indicator == MultiplexIndicator::Multiplexor);
    let placed = |s: &&can_dbc::Signal| entries.iter().any(|e| e.signal_name == s.name);
    roots
        .clone()
        .rfind(|s| !placed(s))
        .or_else(|| roots.next_back())
}

/// Refuses a signal whose chain of multiplexers ends at any signal but the
/// message's root selector, as nothing would place it in a case. It runs after
/// [`refuse_unbounded_mux`], which refuses a chain that loops.
fn refuse_unrooted_mux(
    ext_mux_map: &HashMap<u32, Vec<ExtMuxEntry>>,
    messages: &[can_dbc::Message],
) -> Result<(), DocumentError> {
    for message in messages {
        let msg_id = message.id.raw();
        let Some(entries) = ext_mux_map.get(&msg_id) else {
            continue;
        };
        let root = root_selector(message, entries).map(|s| s.name.as_str());
        let by_name: HashMap<&str, &ExtMuxEntry> = entries
            .iter()
            .map(|e| (e.signal_name.as_str(), e))
            .collect();
        for entry in by_name.iter().collect::<BTreeMap<_, _>>().into_values() {
            let mut top = entry.multiplexor_name.as_str();
            while let Some(selector) = by_name.get(top) {
                top = &selector.multiplexor_name;
            }
            if root != Some(top) {
                let signal = &entry.signal_name;
                return Err(DocumentError::Refused(format!(
                    "SG_MUL_VAL_ {msg_id} {signal}: {top} multiplexes it, and {top} is neither \
                     the message's multiplexer nor in one of its cases"
                )));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct ExtMuxEntry {
    signal_name: String,
    multiplexor_name: String,
    ranges: Vec<(u64, u64)>,
}

impl ExtMuxEntry {
    fn value_count(&self) -> u64 {
        self.ranges.iter().fold(0, |count: u64, (min, max)| {
            let width = max.checked_sub(*min).map_or(0, |w| w.saturating_add(1));
            count.saturating_add(width)
        })
    }
}

/// So that a file with several faults is always refused for the same one.
fn by_message_id(
    ext_mux_map: &HashMap<u32, Vec<ExtMuxEntry>>,
) -> BTreeMap<&u32, &Vec<ExtMuxEntry>> {
    ext_mux_map.iter().collect()
}

/// Four full 16-bit selectors' worth. Import lists each value to find its case.
const MAX_MUX_VALUES: u64 = 4 << 16;

/// Far more than a frame's bytes hold in practice, and well inside the depth at
/// which the TOML parser gives up on the catalogue (between 38 and 60).
const MAX_NESTED_SELECTORS: usize = 16;

/// Refuses ranges that expand past [`MAX_MUX_VALUES`] in all. A signal under a
/// nested selector expands once for each of that selector's own values. A chain
/// past [`MAX_NESTED_SELECTORS`], as a loop is, is refused too.
fn refuse_unbounded_mux(ext_mux_map: &HashMap<u32, Vec<ExtMuxEntry>>) -> Result<(), DocumentError> {
    let mut total: u64 = 0;
    for (msg_id, entries) in by_message_id(ext_mux_map) {
        let by_name: HashMap<&str, &ExtMuxEntry> = entries
            .iter()
            .map(|e| (e.signal_name.as_str(), e))
            .collect();
        for entry in entries {
            let refusal = |why: String| {
                let signal = &entry.signal_name;
                DocumentError::Refused(format!("SG_MUL_VAL_ {msg_id} {signal}: {why}"))
            };
            let selectors = std::iter::successors(by_name.get(&*entry.multiplexor_name), |s| {
                by_name.get(&*s.multiplexor_name)
            });
            let mut count = entry.value_count();
            for (depth, selector) in selectors.enumerate() {
                if depth == MAX_NESTED_SELECTORS {
                    return Err(refusal(format!(
                        "its multiplexers loop, or nest more than {MAX_NESTED_SELECTORS} deep"
                    )));
                }
                count = count.saturating_mul(selector.value_count().max(1));
            }
            total = total.saturating_add(count);
            if total > MAX_MUX_VALUES {
                return Err(refusal(format!(
                    "the file's multiplexer ranges expand to more than {MAX_MUX_VALUES} values"
                )));
            }
        }
    }
    Ok(())
}

/// Each signal's last `SG_MUL_VAL_` entry, in the file's order.
fn last_entries(entries: &[ExtMuxEntry]) -> impl Iterator<Item = &ExtMuxEntry> {
    let last: HashMap<&str, usize> = (entries.iter().enumerate())
        .map(|(i, e)| (e.signal_name.as_str(), i))
        .collect();
    (entries.iter().enumerate())
        .filter(move |(i, e)| last[e.signal_name.as_str()] == *i)
        .map(|(_, e)| e)
}

/// Each selector's dependents, by the signals' last `SG_MUL_VAL_` entries.
fn dependents_by_selector(entries: &[ExtMuxEntry]) -> HashMap<&str, Vec<&ExtMuxEntry>> {
    let mut dependents: HashMap<&str, Vec<&ExtMuxEntry>> = HashMap::new();
    for entry in last_entries(entries) {
        (dependents.entry(&entry.multiplexor_name).or_default()).push(entry);
    }
    dependents
}

/// Refuses two nested selectors in one mux case, as a case holds one.
fn refuse_shared_mux_case(
    ext_mux_map: &HashMap<u32, Vec<ExtMuxEntry>>,
) -> Result<(), DocumentError> {
    for (msg_id, entries) in by_message_id(ext_mux_map) {
        let dependents = dependents_by_selector(entries);
        for (selector, entries) in dependents.iter().collect::<BTreeMap<_, _>>() {
            let nested: Vec<_> = (entries.iter())
                .filter(|e| dependents.contains_key(e.signal_name.as_str()))
                .collect();
            for (i, a) in nested.iter().enumerate() {
                for b in &nested[i + 1..] {
                    let shared = (a.ranges.iter())
                        .flat_map(|ra| b.ranges.iter().map(|rb| (ra.0.max(rb.0), ra.1.min(rb.1))))
                        .find(|(min, max)| min <= max);
                    if let Some((case, _)) = shared {
                        let (a, b) = (&a.signal_name, &b.signal_name);
                        return Err(DocumentError::Refused(format!(
                            "BO_ {msg_id} {selector} case {case}: {a} and {b} both multiplex in it, \
                             and a case holds one multiplexer"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Refuses two `M` selectors in a message that no `SG_MUL_VAL_` line places,
/// as a frame holds one multiplexer.
fn refuse_many_roots(
    ext_mux_map: &HashMap<u32, Vec<ExtMuxEntry>>,
    messages: &[can_dbc::Message],
) -> Result<(), DocumentError> {
    for message in messages {
        let msg_id = message.id.raw();
        let placed: HashSet<&str> = (ext_mux_map.get(&msg_id).into_iter().flatten())
            .map(|e| e.signal_name.as_str())
            .collect();
        let mut roots = (message.signals.iter()).filter(|s| {
            s.multiplexer_indicator == MultiplexIndicator::Multiplexor
                && !placed.contains(s.name.as_str())
        });
        if let (Some(a), Some(b)) = (roots.next(), roots.next()) {
            let (name, a, b) = (&message.name, &a.name, &b.name);
            return Err(DocumentError::Refused(format!(
                "BO_ {msg_id} {name}: {a} and {b} are both its multiplexer, and a frame holds one"
            )));
        }
    }
    Ok(())
}

/// Refuses a signal whose last `SG_MUL_VAL_` ranges hold no value, as no case
/// would hold it.
fn refuse_empty_mux_ranges(
    ext_mux_map: &HashMap<u32, Vec<ExtMuxEntry>>,
    messages: &[can_dbc::Message],
) -> Result<(), DocumentError> {
    for message in messages {
        let msg_id = message.id.raw();
        let Some(entries) = ext_mux_map.get(&msg_id) else {
            continue;
        };
        if let Some(entry) = last_entries(entries).find(|e| e.value_count() == 0) {
            let (signal, selector) = (&entry.signal_name, &entry.multiplexor_name);
            return Err(DocumentError::Refused(format!(
                "SG_MUL_VAL_ {msg_id} {signal}: its ranges hold no value of {selector}, so no \
                 case holds it"
            )));
        }
    }
    Ok(())
}

/// Refuses a multiplexed signal in a message with no `M` selector.
fn refuse_rootless_mux(messages: &[can_dbc::Message]) -> Result<(), DocumentError> {
    for message in messages {
        let muxed = (message.signals.iter()).find(|s| {
            matches!(
                s.multiplexer_indicator,
                MultiplexIndicator::MultiplexedSignal(_)
                    | MultiplexIndicator::MultiplexorAndMultiplexedSignal(_)
            )
        });
        if let Some(signal) = muxed
            && root_selector(message, &[]).is_none()
        {
            let (msg_id, name, signal) = (message.id.raw(), &message.name, &signal.name);
            return Err(DocumentError::Refused(format!(
                "BO_ {msg_id} {name}: {signal} is multiplexed, and the message has no multiplexer"
            )));
        }
    }
    Ok(())
}

fn convert_signal(
    signal: &can_dbc::Signal,
    msg_id: u32,
    _default_byte_order: &str,
    comment_map: &HashMap<CommentKey, String>,
    value_desc_map: &HashMap<(u32, String), Vec<(i64, String)>>,
) -> ImportedSignal {
    let byte_order_str = match signal.byte_order {
        ByteOrder::LittleEndian => "little".to_string(),
        ByteOrder::BigEndian => "big".to_string(),
    };
    let signed = matches!(signal.value_type, ValueType::Signed);
    let start_bit = convert_start_bit(signal.start_bit, &signal.byte_order);

    let notes = comment_map
        .get(&CommentKey::Signal(msg_id, signal.name.clone()))
        .cloned();

    let enum_values = value_desc_map.get(&(msg_id, signal.name.clone())).cloned();

    let receiver = signal
        .receivers
        .first()
        .filter(|r| r.as_str() != "Vector__XXX" && !r.is_empty())
        .map(|r| r.to_string());

    ImportedSignal {
        name: signal.name.clone(),
        start_bit,
        bit_length: signal.size,
        byte_order_str,
        signed,
        factor: signal.factor,
        offset: signal.offset,
        min: signal.min,
        max: signal.max,
        unit: unescape_dbc(&signal.unit),
        receiver,
        notes,
        enum_values,
    }
}

/// The majority of the mux selectors where there are any, as a catalogue's
/// selector can't state its own byte order, else of every signal.
fn detect_default_byte_order(messages: &[can_dbc::Message]) -> String {
    let signals = || messages.iter().flat_map(|m| &m.signals);
    let mut voters: Vec<_> = signals()
        .filter(|s| {
            matches!(
                s.multiplexer_indicator,
                MultiplexIndicator::Multiplexor
                    | MultiplexIndicator::MultiplexorAndMultiplexedSignal(_)
            )
        })
        .collect();
    if voters.is_empty() {
        voters = signals().collect();
    }
    let big = voters
        .iter()
        .filter(|s| matches!(s.byte_order, ByteOrder::BigEndian))
        .count();
    if big > voters.len() - big {
        "big".to_string()
    } else {
        "little".to_string()
    }
}

fn render_signal_toml(
    out: &mut String,
    signal: &ImportedSignal,
    frame_id_str: &str,
    default_byte_order: &str,
) {
    let table = format!("frame.can.\"{frame_id_str}\".signals");
    writeln!(out, "[[{table}]]").unwrap();
    writeln!(out, "name = \"{}\"", escape_toml_string(&signal.name)).unwrap();
    writeln!(out, "start_bit = {}", signal.start_bit).unwrap();
    writeln!(out, "bit_length = {}", signal.bit_length).unwrap();

    if signal.signed {
        writeln!(out, "signed = true").unwrap();
    }

    if signal.byte_order_str != default_byte_order {
        writeln!(out, "endianness = \"{}\"", signal.byte_order_str).unwrap();
    }

    if !approx_eq(signal.factor, 1.0) {
        writeln!(out, "factor = {}", fmt_toml_float(signal.factor)).unwrap();
    }

    if !approx_eq(signal.offset, 0.0) {
        writeln!(out, "offset = {}", fmt_toml_float(signal.offset)).unwrap();
    }

    if !signal.unit.is_empty() {
        writeln!(out, "unit = \"{}\"", escape_toml_string(&signal.unit)).unwrap();
    }

    // Omit min/max if they match the calculated physical range
    let (calc_min, calc_max) = calculated_phys_min_max(
        signal.bit_length,
        signal.signed,
        signal.factor,
        signal.offset,
    );
    if !approx_eq(signal.min, calc_min) || !approx_eq(signal.max, calc_max) {
        writeln!(out, "min = {}", fmt_toml_float(signal.min)).unwrap();
        writeln!(out, "max = {}", fmt_toml_float(signal.max)).unwrap();
    }

    if let Some(ref receiver) = signal.receiver {
        writeln!(out, "receiver = \"{}\"", escape_toml_string(receiver)).unwrap();
    }

    if let Some(ref notes) = signal.notes {
        writeln!(out, "notes = \"{}\"", escape_toml_string(notes)).unwrap();
    }

    // Enum values → format = "enum" + enum table, which takes every key after it
    if let Some(ref vals) = signal.enum_values
        && !vals.is_empty()
    {
        writeln!(out, "format = \"enum\"").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "[frame.can.\"{}\".signals.enum]", frame_id_str).unwrap();
        for (k, v) in vals {
            writeln!(out, "{} = \"{}\"", k, escape_toml_string(v)).unwrap();
        }
    }
}

fn render_mux_signal_toml(
    out: &mut String,
    signal: &ImportedSignal,
    case_path: &str,
    default_byte_order: &str,
) {
    writeln!(out, "[[{}.signals]]", case_path).unwrap();
    writeln!(out, "name = \"{}\"", escape_toml_string(&signal.name)).unwrap();
    writeln!(out, "start_bit = {}", signal.start_bit).unwrap();
    writeln!(out, "bit_length = {}", signal.bit_length).unwrap();

    if signal.signed {
        writeln!(out, "signed = true").unwrap();
    }

    if signal.byte_order_str != default_byte_order {
        writeln!(out, "endianness = \"{}\"", signal.byte_order_str).unwrap();
    }

    if !approx_eq(signal.factor, 1.0) {
        writeln!(out, "factor = {}", fmt_toml_float(signal.factor)).unwrap();
    }

    if !approx_eq(signal.offset, 0.0) {
        writeln!(out, "offset = {}", fmt_toml_float(signal.offset)).unwrap();
    }

    if !signal.unit.is_empty() {
        writeln!(out, "unit = \"{}\"", escape_toml_string(&signal.unit)).unwrap();
    }

    let (calc_min, calc_max) = calculated_phys_min_max(
        signal.bit_length,
        signal.signed,
        signal.factor,
        signal.offset,
    );
    if !approx_eq(signal.min, calc_min) || !approx_eq(signal.max, calc_max) {
        writeln!(out, "min = {}", fmt_toml_float(signal.min)).unwrap();
        writeln!(out, "max = {}", fmt_toml_float(signal.max)).unwrap();
    }

    if let Some(ref receiver) = signal.receiver {
        writeln!(out, "receiver = \"{}\"", escape_toml_string(receiver)).unwrap();
    }

    if let Some(ref notes) = signal.notes {
        writeln!(out, "notes = \"{}\"", escape_toml_string(notes)).unwrap();
    }

    if let Some(ref vals) = signal.enum_values
        && !vals.is_empty()
    {
        writeln!(out, "format = \"enum\"").unwrap();
        writeln!(out).unwrap();
        writeln!(out, "[{}.signals.enum]", case_path).unwrap();
        for (k, v) in vals {
            writeln!(out, "{} = \"{}\"", k, escape_toml_string(v)).unwrap();
        }
    }
}

fn build_mux_tree(
    selector: &ImportedSignal,
    muxed_by_value: &HashMap<u64, Vec<ImportedSignal>>,
    msg_id: u32,
    ext_mux_map: &HashMap<u32, Vec<ExtMuxEntry>>,
    all_signals: &[can_dbc::Signal],
    default_byte_order: &str,
    comment_map: &HashMap<CommentKey, String>,
    value_desc_map: &HashMap<(u32, String), Vec<(i64, String)>>,
) -> MuxTree {
    // Check if we have extended mux entries for this message
    let has_ext_mux = ext_mux_map.contains_key(&msg_id);

    if has_ext_mux {
        build_mux_tree_extended(
            selector,
            msg_id,
            ext_mux_map,
            all_signals,
            default_byte_order,
            comment_map,
            value_desc_map,
        )
    } else {
        build_mux_tree_standard(selector, muxed_by_value)
    }
}

/// With no `SG_MUL_VAL_` lines nothing depends on an `m<n>M` signal, so it is
/// a plain signal in its case.
fn build_mux_tree_standard(
    selector: &ImportedSignal,
    muxed_by_value: &HashMap<u64, Vec<ImportedSignal>>,
) -> MuxTree {
    let mut case_values: Vec<u64> = muxed_by_value.keys().copied().collect();
    case_values.sort();

    let mut cases = Vec::new();
    for case_val in case_values {
        let mut signals = muxed_by_value[&case_val].clone();
        signals.sort_by_key(|s| s.start_bit);
        cases.push(MuxCaseTree {
            key: case_val.to_string(),
            signals,
            nested_mux: None,
        });
    }

    MuxTree {
        name: selector.name.clone(),
        start_bit: selector.start_bit,
        bit_length: selector.bit_length,
        cases,
    }
}

fn build_mux_tree_extended(
    root_selector: &ImportedSignal,
    msg_id: u32,
    ext_mux_map: &HashMap<u32, Vec<ExtMuxEntry>>,
    all_signals: &[can_dbc::Signal],
    default_byte_order: &str,
    comment_map: &HashMap<CommentKey, String>,
    value_desc_map: &HashMap<(u32, String), Vec<(i64, String)>>,
) -> MuxTree {
    let ext_entries = match ext_mux_map.get(&msg_id) {
        Some(entries) => entries,
        None => {
            return MuxTree {
                name: root_selector.name.clone(),
                start_bit: root_selector.start_bit,
                bit_length: root_selector.bit_length,
                cases: Vec::new(),
            };
        }
    };

    // Build a map of signal_name -> ImportedSignal for all signals in this message
    let mut signal_map: HashMap<String, ImportedSignal> = HashMap::new();
    for sig in all_signals {
        let imported = convert_signal(sig, msg_id, default_byte_order, comment_map, value_desc_map);
        signal_map.insert(sig.name.clone(), imported);
    }

    // Recursively build the mux tree starting from the root selector
    build_mux_subtree(
        &root_selector.name,
        root_selector.start_bit,
        root_selector.bit_length,
        &dependents_by_selector(ext_entries),
        &signal_map,
    )
}

/// The key of the case for `values`, which are ascending. Decode reads no more
/// than 1001 values of one range, and none of a range that ends past `i64`.
fn case_key(values: &[u64]) -> String {
    let (read, unread) = values.split_at(values.partition_point(|v| *v <= i64::MAX as u64));
    let parts: Vec<String> = [read, unread]
        .into_iter()
        .flat_map(values_to_ranges)
        .flat_map(|(first, last)| {
            (first..=last)
                .step_by(1001)
                .map(move |first| (first, last.min(first.saturating_add(1000))))
        })
        .map(|(first, last)| {
            if first == last {
                first.to_string()
            } else {
                format!("{first}-{last}")
            }
        })
        .collect();
    parts.join(",")
}

fn build_mux_subtree(
    selector_name: &str,
    selector_start_bit: i32,
    selector_bit_length: u64,
    dependents: &HashMap<&str, Vec<&ExtMuxEntry>>,
    signal_map: &HashMap<String, ImportedSignal>,
) -> MuxTree {
    // Find all signals that depend on this selector
    let mut case_signals: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
    for entry in dependents.get(selector_name).into_iter().flatten() {
        for val in entry.ranges.iter().flat_map(|&(min, max)| min..=max) {
            (case_signals.entry(val).or_default()).push(&entry.signal_name);
        }
    }

    // One case for all the values with the same signals, by its first value
    let mut case_values: HashMap<Vec<&str>, Vec<u64>> = HashMap::new();
    for (value, sig_names) in case_signals {
        case_values.entry(sig_names).or_default().push(value);
    }
    let mut case_values: Vec<_> = case_values.into_iter().collect();
    case_values.sort_by_key(|(_, values)| values[0]);

    let mut cases = Vec::new();
    for (sig_names, values) in case_values {
        let mut signals = Vec::new();
        let mut nested_mux: Option<Box<MuxTree>> = None;

        for sig_name in sig_names {
            if dependents.contains_key(sig_name) {
                if let Some(nested_sig) = signal_map.get(sig_name) {
                    nested_mux = Some(Box::new(build_mux_subtree(
                        sig_name,
                        nested_sig.start_bit,
                        nested_sig.bit_length,
                        dependents,
                        signal_map,
                    )));
                }
            } else if let Some(sig) = signal_map.get(sig_name) {
                signals.push(sig.clone());
            }
        }

        signals.sort_by_key(|s| s.start_bit);

        cases.push(MuxCaseTree {
            key: case_key(&values),
            signals,
            nested_mux,
        });
    }

    MuxTree {
        name: selector_name.to_string(),
        start_bit: selector_start_bit,
        bit_length: selector_bit_length,
        cases,
    }
}

fn render_mux_toml(out: &mut String, mux: &MuxTree, parent_path: &str, default_byte_order: &str) {
    let mux_path = format!("{}.mux", parent_path);

    writeln!(out, "[{mux_path}]").unwrap();
    writeln!(out, "name = \"{}\"", escape_toml_string(&mux.name)).unwrap();
    writeln!(out, "start_bit = {}", mux.start_bit).unwrap();
    writeln!(out, "bit_length = {}", mux.bit_length).unwrap();

    for case in &mux.cases {
        let case_path = format!("{}.\"{}\"", mux_path, case.key);

        // Render signals in this case
        for signal in &case.signals {
            writeln!(out).unwrap();
            render_mux_signal_toml(out, signal, &case_path, default_byte_order);
        }

        // Render nested mux if present
        if let Some(ref nested) = case.nested_mux
            && !nested.cases.is_empty()
        {
            writeln!(out).unwrap();
            render_mux_toml(out, nested, &case_path, default_byte_order);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_start_bit_conversion_little() {
        // Intel/little-endian: no conversion
        assert_eq!(convert_start_bit(0, &ByteOrder::LittleEndian), 0);
        assert_eq!(convert_start_bit(8, &ByteOrder::LittleEndian), 8);
        assert_eq!(convert_start_bit(16, &ByteOrder::LittleEndian), 16);
    }

    #[test]
    fn test_start_bit_conversion_big() {
        // Motorola/big-endian: 8*B + (7 - b) — same formula is its own inverse
        assert_eq!(convert_start_bit(7, &ByteOrder::BigEndian), 0); // B=0, b=7 -> 0
        assert_eq!(convert_start_bit(0, &ByteOrder::BigEndian), 7); // B=0, b=0 -> 7
        assert_eq!(convert_start_bit(15, &ByteOrder::BigEndian), 8); // B=1, b=7 -> 8
    }

    #[test]
    fn test_simple_catalogue() {
        let dbc = r#"VERSION ""
NS_ :

BS_:
BU_: ECU1

BO_ 256 EngineData: 8 ECU1
 SG_ Speed : 0|16@1+ (0.1,0) [0|6553.5] "km/h" Vector__XXX
 SG_ RPM : 16|16@1+ (1,0) [0|65535] "rpm" Vector__XXX

"#;
        let result = convert_dbc_to_toml(dbc).unwrap();

        assert!(result.contains("[meta]"), "Missing [meta] section");
        assert!(
            result.contains("default_byte_order = \"little\""),
            "Missing default_byte_order"
        );
        assert!(
            result.contains("[frame.can.\"0x100\"]"),
            "Missing frame 0x100"
        );
        assert!(
            result.contains("name = \"EngineData\""),
            "Missing frame name"
        );
        assert!(result.contains("length = 8"), "Missing length");
        assert!(
            result.contains("transmitter = \"ECU1\""),
            "Missing transmitter"
        );
        assert!(result.contains("name = \"Speed\""), "Missing Speed signal");
        assert!(result.contains("name = \"RPM\""), "Missing RPM signal");
        assert!(result.contains("factor = 0.1"), "Missing factor");
        assert!(
            result.contains("unit = \"km/h\""),
            "Missing unit: got {}",
            result
        );
    }

    #[test]
    fn test_signed_signal() {
        let dbc = r#"VERSION ""
NS_ :

BS_:
BU_:

BO_ 512 TempData: 8 Vector__XXX
 SG_ Temperature : 0|16@1- (0.1,-40) [-40|6513.5] "degC" Vector__XXX

"#;
        let result = convert_dbc_to_toml(dbc).unwrap();

        assert!(result.contains("signed = true"), "Missing signed = true");
        assert!(result.contains("offset = -40"), "Missing offset");
    }

    #[test]
    fn test_enum_values() {
        let dbc = r#"VERSION ""
NS_ :

BS_:
BU_:

BO_ 256 Status: 8 Vector__XXX
 SG_ Mode : 0|4@1+ (1,0) [0|15] "" Vector__XXX

VAL_ 256 Mode 0 "Off" 1 "Standby" 2 "Run" ;

"#;
        let result = convert_dbc_to_toml(dbc).unwrap();

        assert!(
            result.contains("format = \"enum\""),
            "Missing format = enum"
        );
        assert!(result.contains("0 = \"Off\""), "Missing enum value Off");
        assert!(
            result.contains("1 = \"Standby\""),
            "Missing enum value Standby"
        );
        assert!(result.contains("2 = \"Run\""), "Missing enum value Run");
    }

    #[test]
    fn test_comments() {
        let dbc = r#"VERSION ""
NS_ :

BS_:
BU_:

BO_ 256 EngineData: 8 Vector__XXX
 SG_ Speed : 0|16@1+ (1,0) [0|65535] "km/h" Vector__XXX

CM_ BO_ 256 "Engine data frame";
CM_ SG_ 256 Speed "Vehicle speed in km/h";

"#;
        let result = convert_dbc_to_toml(dbc).unwrap();

        // Frame comment
        assert!(
            result.contains("notes = \"Engine data frame\""),
            "Missing frame comment: got {}",
            result
        );
        // Signal comment
        assert!(
            result.contains("notes = \"Vehicle speed in km/h\""),
            "Missing signal comment: got {}",
            result
        );
    }

    #[test]
    fn a_signal_with_value_labels_keeps_its_comment() {
        let lines = [
            r#"VAL_ 256 Plain 0 "Off" 1 "On" ;"#,
            r#"VAL_ 256 Muxed 2 "Two" ;"#,
            r#"CM_ SG_ 256 Plain "Plain comment";"#,
            r#"CM_ SG_ 256 Muxed "Muxed comment";"#,
        ];
        let toml = one_message(&format!(
            r#" SG_ Sel M : 0|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Plain : 8|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Muxed m1 : 16|8@1+ (1,0) [0|255] "" Vector__XXX

{}
"#,
            lines.join("\n")
        ))
        .unwrap();
        let catalogue = crate::Catalogue::parse(&toml).unwrap();
        let frame = catalogue.frame(256).unwrap();
        let muxed = &frame.mux.as_ref().unwrap().cases["1"].signals[0];
        for (signal, comment, labels) in [
            (&frame.signals[0], "Plain comment", 2),
            (muxed, "Muxed comment", 1),
        ] {
            assert_eq!(signal.notes, [comment], "{toml}");
            assert_eq!(signal.enum_map.as_ref().unwrap().len(), labels, "{toml}");
        }

        let exported = crate::dbc::render_catalogue_as_dbc(&toml, "Vector__XXX").unwrap();
        for line in lines {
            assert!(exported.lines().any(|l| l == line), "{line}\n{exported}");
        }
    }

    /// The note of frame 256, then the note, unit and labels of its plain
    /// signal and of the one in mux case 1.
    fn quoted_texts(toml: &str) -> Vec<String> {
        let catalogue = crate::Catalogue::parse(toml).unwrap();
        let frame = catalogue.frame(256).unwrap();
        let muxed = &frame.mux.as_ref().unwrap().cases["1"].signals[0];
        let mut texts = frame.notes.clone();
        for signal in [&frame.signals[0], muxed] {
            texts.extend(signal.notes.clone());
            texts.extend(signal.unit.clone());
            texts.extend(signal.enum_map.clone().unwrap().into_values());
        }
        texts
    }

    #[test]
    fn a_backslash_escapes_only_a_quote_or_a_backslash_in_quoted_text() {
        for (written, read) in [
            (r#"\"Total\" power"#, r#""Total" power"#),
            (r"a\\b", r"a\b"),
            (r#"a\\\"b"#, r#"a\"b"#),
            (r"a\\\\n", r"a\\n"),
            (r"C:\temp", r"C:\temp"),
            (r"a\\\b", r"a\\b"),
        ] {
            let toml = one_message(&format!(
                r#" SG_ Sel M : 0|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Plain : 8|8@1+ (1,0) [0|255] "{written}" Vector__XXX
 SG_ Muxed m1 : 16|8@1+ (1,0) [0|255] "{written}" Vector__XXX

CM_ BO_ 256 "{written}";
CM_ SG_ 256 Plain "{written}";
CM_ SG_ 256 Muxed "{written}";
VAL_ 256 Plain 0 "{written}" ;
VAL_ 256 Muxed 0 "{written}" ;
"#
            ))
            .unwrap();
            assert_eq!(quoted_texts(&toml), [read; 7], "{written}");
        }
    }

    #[test]
    fn quoted_text_survives_export_and_import_in_both_modes() {
        use crate::dbc::{MuxExportMode, render_catalogue_as_dbc_with_mode};

        for text in [
            r#"the "Total DC power" it reports"#,
            r#""all of it""#,
            r"C:\temp\new",
            r"\\server\share",
            r#"\"both\" and \\"both\\""#,
        ] {
            let quoted = format!("\"{}\"", escape_toml_string(text));
            let texts = format!("notes = {quoted}, unit = {quoted}, enum = {{ 0 = {quoted} }}");
            let toml = format!(
                r#"
[frame.can.0x100]
length = 8
notes = {quoted}
signals = [{{ name = "Plain", start_bit = 8, bit_length = 8, {texts} }}]
[frame.can.0x100.mux]
name = "Sel"
start_bit = 0
bit_length = 8
[frame.can.0x100.mux.1]
signals = [{{ name = "Muxed", start_bit = 16, bit_length = 8, {texts} }}]
"#
            );
            assert_eq!(quoted_texts(&toml), [text; 7]);
            for mode in [MuxExportMode::Flattened, MuxExportMode::Extended] {
                let export = |toml| render_catalogue_as_dbc_with_mode(toml, "Vector__XXX", mode);
                let dbc = export(&toml).unwrap();
                let imported = convert_dbc_to_toml(&dbc).unwrap();
                assert_eq!(quoted_texts(&imported), [text; 7], "{mode:?}\n{dbc}");
                assert_eq!(export(&imported).unwrap(), dbc, "{mode:?}");
            }
        }
    }

    #[test]
    fn test_standard_mux() {
        let dbc = r#"VERSION ""
NS_ :

BS_:
BU_:

BO_ 512 MuxFrame: 8 Vector__XXX
 SG_ MuxSelector M : 0|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Signal_A m0 : 8|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Signal_B m1 : 8|16@1+ (1,0) [0|65535] "" Vector__XXX

"#;
        let result = convert_dbc_to_toml(dbc).unwrap();

        assert!(
            result.contains(".mux]"),
            "Missing mux section: got {}",
            result
        );
        assert!(
            result.contains("name = \"MuxSelector\""),
            "Missing mux name"
        );
        assert!(result.contains("start_bit = 0"), "Missing mux start_bit");
        assert!(result.contains("bit_length = 8"), "Missing mux bit_length");
        assert!(
            result.contains("name = \"Signal_A\""),
            "Missing Signal_A in mux case 0"
        );
        assert!(
            result.contains("name = \"Signal_B\""),
            "Missing Signal_B in mux case 1"
        );
    }

    #[test]
    fn test_big_endian_default() {
        let dbc = r#"VERSION ""
NS_ :

BS_:
BU_:

BO_ 256 Data: 8 Vector__XXX
 SG_ Sig1 : 7|16@0+ (1,0) [0|65535] "" Vector__XXX
 SG_ Sig2 : 23|8@0+ (1,0) [0|255] "" Vector__XXX

"#;
        let result = convert_dbc_to_toml(dbc).unwrap();

        // Both signals are big-endian, so default should be big
        assert!(
            result.contains("default_byte_order = \"big\""),
            "Should detect big endian as default: got {}",
            result
        );
        // Signals should NOT have explicit endianness (matches default)
        assert!(
            !result.contains("endianness ="),
            "Should not have explicit endianness when matching default"
        );
    }

    #[test]
    fn an_imported_mux_decodes_in_its_selectors_byte_order() {
        for (selector, nested, byte0, signal, value) in [
            ("0|4@1+", "4|4@1+", 0x21, "15|16@0+", 0x1234),
            ("7|4@0+", "3|4@0+", 0x12, "8|16@1+", 0x3412),
        ] {
            let dbc = format!(
                r#"VERSION ""

NS_ :

BS_:

BU_:

BO_ 256 Data: 8 Vector__XXX
 SG_ Sel M : {selector} (1,0) [0|15] "" Vector__XXX
 SG_ Sub m1M : {nested} (1,0) [0|15] "" Vector__XXX
 SG_ Muxed m2 : {signal} (1,0) [0|65535] "" Vector__XXX
 SG_ PlainA : {signal} (1,0) [0|65535] "" Vector__XXX
 SG_ PlainB : {signal} (1,0) [0|65535] "" Vector__XXX

SG_MUL_VAL_ 256 Sub Sel 1-1;
SG_MUL_VAL_ 256 Muxed Sub 2-2;
"#
            );
            let toml = convert_dbc_to_toml(&dbc).unwrap();
            let catalogue = crate::Catalogue::parse(&toml).unwrap();
            let bytes = [byte0, 0x12, 0x34, 0, 0, 0, 0, 0];
            let decoded = crate::decode::decode_by_id(&catalogue, 256, &bytes).unwrap();
            let read: Vec<_> = (decoded.signals.iter())
                .map(|s| (s.name.as_str(), s.value))
                .collect();
            let value = f64::from(value);
            assert_eq!(
                read,
                [("PlainA", value), ("PlainB", value), ("Muxed", value)],
                "{toml}"
            );
        }
    }

    fn ranged_mux(ranges: &str) -> Result<String, DocumentError> {
        convert_dbc_to_toml(&format!(
            r#"VERSION ""

NS_ :

BS_:

BU_:

BO_ 256 Data: 8 Vector__XXX
 SG_ Sel M : 0|16@1+ (1,0) [0|65535] "" Vector__XXX
 SG_ Sub m0M : 16|16@1+ (1,0) [0|65535] "" Vector__XXX
 SG_ Muxed m0 : 32|8@1+ (1,0) [0|255] "" Vector__XXX

{ranges}
"#
        ))
    }

    #[test]
    fn mux_ranges_that_expand_past_the_limit_are_refused_by_signal() {
        for (why, ranges) in [
            ("one range", "SG_MUL_VAL_ 256 Muxed Sel 0-262144;"),
            (
                "several ranges",
                "SG_MUL_VAL_ 256 Muxed Sel 0-200000, 300000-400000;",
            ),
            (
                "a range as wide as its type",
                "SG_MUL_VAL_ 256 Muxed Sel 0-18446744073709551615, 0-18446744073709551615;",
            ),
            (
                "a range under a range",
                "SG_MUL_VAL_ 256 Sub Sel 0-511;\nSG_MUL_VAL_ 256 Muxed Sub 0-1023;",
            ),
        ] {
            let refused = ranged_mux(ranges).map(|toml| toml.len()).unwrap_err();
            assert!(
                matches!(refused, DocumentError::Refused(_)),
                "{why}: {refused:?}"
            );
            assert!(refused.to_string().contains("Muxed"), "{why}: {refused}");
        }
    }

    #[test]
    fn a_muxed_signal_without_ranges_beside_ones_with_them_follows_its_own_case() {
        let toml = convert_dbc_to_toml(
            r#"VERSION ""

NS_ :

BS_:

BU_:

BO_ 256 Data: 8 Vector__XXX
 SG_ Sel M : 0|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Ranged m0 : 16|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Single m1 : 16|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Sub m2M : 8|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Nested m5 : 16|8@1+ (1,0) [0|255] "" Vector__XXX

SG_MUL_VAL_ 256 Ranged Sel 3-4;
SG_MUL_VAL_ 256 Nested Sub 5-6;
"#,
        )
        .unwrap();
        let catalogue = crate::Catalogue::parse(&toml).unwrap();
        for (sel, sub, expected) in [
            (0, 0, None),
            (1, 0, Some("Single")),
            (2, 0, None),
            (2, 6, Some("Nested")),
            (4, 0, Some("Ranged")),
            (5, 0, None),
        ] {
            let bytes = [sel, sub, 7, 0, 0, 0, 0, 0];
            let decoded = crate::decode::decode_by_id(&catalogue, 256, &bytes).unwrap();
            let read: Vec<_> = (decoded.signals.iter())
                .map(|s| (s.name.as_str(), s.value))
                .collect();
            let expected: Vec<_> = expected.map(|name| (name, 7.0)).into_iter().collect();
            assert_eq!(read, expected, "Sel {sel}, Sub {sub}\n{toml}");
        }
    }

    fn two_nested_selectors(ranges: &str) -> Result<String, DocumentError> {
        convert_dbc_to_toml(&format!(
            r#"VERSION ""

NS_ :

BS_:

BU_:

BO_ 256 Data: 8 Vector__XXX
 SG_ Sel M : 0|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ SubA m0M : 8|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ SubB m0M : 16|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ LeafA m1 : 24|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ LeafB m1 : 32|8@1+ (1,0) [0|255] "" Vector__XXX

SG_MUL_VAL_ 256 LeafA SubA 1-1;
SG_MUL_VAL_ 256 LeafB SubB 1-1;
{ranges}
"#
        ))
    }

    #[test]
    fn two_nested_selectors_in_one_mux_case_are_refused_by_name() {
        for (why, ranges, case) in [
            (
                "ranges that share a value",
                "SG_MUL_VAL_ 256 SubA Sel 0-3;\nSG_MUL_VAL_ 256 SubB Sel 3-5;",
                "case 3",
            ),
            (
                "one by its m<n> alone",
                "SG_MUL_VAL_ 256 SubB Sel 0-0;",
                "case 0",
            ),
            ("both by their m<n> alone", "", "case 0"),
        ] {
            let refused = two_nested_selectors(ranges).unwrap_err();
            assert!(
                matches!(refused, DocumentError::Refused(_)),
                "{why}: {refused:?}"
            );
            let message = refused.to_string();
            for named in ["256", "Sel", case, "SubA", "SubB"] {
                assert!(message.contains(named), "{why}: {message}");
            }
        }
        assert!(two_nested_selectors("SG_MUL_VAL_ 256 SubA Sel 1-1;").is_ok());
    }

    #[test]
    fn a_nested_selector_that_selects_nothing_imports_as_a_signal_in_its_case() {
        for (why, ranges) in [
            ("no lines", ""),
            ("lines, none its own", "SG_MUL_VAL_ 256 Other Sel 2-2;"),
            ("its own line", "SG_MUL_VAL_ 256 Sub Sel 1-1;"),
            (
                "named a selector only by a line that is superseded",
                "SG_MUL_VAL_ 256 Other Sub 1-1;\nSG_MUL_VAL_ 256 Other Sel 2-2;",
            ),
        ] {
            let toml = convert_dbc_to_toml(&format!(
                r#"VERSION ""

NS_ :

BS_:

BU_:

BO_ 256 Data: 8 Vector__XXX
 SG_ Sel M : 0|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Sub m1M : 8|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Muxed m1 : 16|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Other m2 : 24|8@1+ (1,0) [0|255] "" Vector__XXX

{ranges}
"#
            ))
            .unwrap();
            let catalogue = crate::Catalogue::parse(&toml).unwrap();
            let decoded = crate::decode::decode_by_id(&catalogue, 256, &[1, 5, 7, 9, 0, 0, 0, 0]);
            let read: Vec<_> = (decoded.unwrap().signals.iter())
                .map(|s| (s.name.clone(), s.value))
                .collect();
            let expected = [("Sub".to_string(), 5.0), ("Muxed".to_string(), 7.0)];
            assert_eq!(read, expected, "{why}\n{toml}");
        }
    }

    fn one_message(signals: &str) -> Result<String, DocumentError> {
        convert_dbc_to_toml(&format!(
            "VERSION \"\"\n\nNS_ :\n\nBS_:\n\nBU_:\n\nBO_ 256 Data: 8 Vector__XXX\n{signals}"
        ))
    }

    #[test]
    fn a_signal_whose_ranges_hold_no_value_is_refused_by_name() {
        for (why, ranges, signal) in [
            ("a signal", "SG_MUL_VAL_ 256 Muxed Sub 1-0;", "Muxed"),
            (
                "a nested selector",
                "SG_MUL_VAL_ 256 Sub Sel 1-0;\nSG_MUL_VAL_ 256 Muxed Sub 1-1;",
                "Sub",
            ),
            (
                "a range superseded by an empty one",
                "SG_MUL_VAL_ 256 Muxed Sub 1-1;\nSG_MUL_VAL_ 256 Muxed Sub 1-0;",
                "Muxed",
            ),
        ] {
            let refused = one_message(&format!(
                r#" SG_ Sel M : 0|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Sub m1M : 8|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Muxed m1 : 16|8@1+ (1,0) [0|255] "" Vector__XXX

{ranges}
"#
            ))
            .unwrap_err();
            assert!(
                matches!(refused, DocumentError::Refused(_)),
                "{why}: {refused:?}"
            );
            let message = refused.to_string();
            assert!(
                message.contains(&format!("SG_MUL_VAL_ 256 {signal}:")),
                "{why}: {message}"
            );
        }
    }

    #[test]
    fn muxed_signals_in_a_message_without_a_multiplexer_are_refused_by_name() {
        for muxed in ["Muxed m1", "Muxed m1M"] {
            let refused = one_message(&format!(
                " SG_ Plain : 0|8@1+ (1,0) [0|255] \"\" Vector__XXX\n \
                 SG_ {muxed} : 8|8@1+ (1,0) [0|255] \"\" Vector__XXX\n"
            ))
            .unwrap_err();
            assert!(matches!(refused, DocumentError::Refused(_)), "{refused:?}");
            let message = refused.to_string();
            for named in ["256", "Data", "Muxed"] {
                assert!(message.contains(named), "{muxed}: {message}");
            }
        }
    }

    #[test]
    fn the_multiplexer_no_sg_mul_val_line_places_is_the_root() {
        let sel = " SG_ Sel M : 0|8@1+ (1,0) [0|255] \"\" Vector__XXX\n";
        let sub = " SG_ Sub M : 8|8@1+ (1,0) [0|255] \"\" Vector__XXX\n";
        for (why, selectors) in [("listed first", [sel, sub]), ("listed last", [sub, sel])] {
            let toml = one_message(&format!(
                "{}{} SG_ Leaf m1 : 16|8@1+ (1,0) [0|255] \"\" Vector__XXX\n\n\
                 SG_MUL_VAL_ 256 Sub Sel 1-1;\nSG_MUL_VAL_ 256 Leaf Sub 2-2;\n",
                selectors[0], selectors[1]
            ))
            .unwrap_or_else(|e| panic!("{why}: {e}"));
            let catalogue = crate::Catalogue::parse(&toml).unwrap();
            let decoded = crate::decode::decode_by_id(&catalogue, 256, &[1, 2, 7, 0, 0, 0, 0, 0]);
            let read: Vec<_> = (decoded.unwrap().signals.iter())
                .map(|s| (s.name.clone(), s.value))
                .collect();
            assert_eq!(read, [("Leaf".to_string(), 7.0)], "{why}\n{toml}");
        }
    }

    #[test]
    fn a_message_with_two_root_selectors_is_refused_by_name() {
        let refused = one_message(
            r#" SG_ SelA M : 0|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ SelB M : 8|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Muxed m1 : 16|8@1+ (1,0) [0|255] "" Vector__XXX
"#,
        )
        .unwrap_err();
        assert!(matches!(refused, DocumentError::Refused(_)), "{refused:?}");
        let message = refused.to_string();
        for named in ["256", "SelA", "SelB"] {
            assert!(message.contains(named), "{message}");
        }
    }

    #[test]
    fn a_signal_whose_selector_is_under_no_case_of_the_root_is_refused_by_name() {
        let refused = one_message(
            r#" SG_ Sel M : 0|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Sub : 8|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Leaf m1 : 16|8@1+ (1,0) [0|255] "" Vector__XXX

SG_MUL_VAL_ 256 Leaf Sub 1-1;
"#,
        )
        .unwrap_err();
        assert!(matches!(refused, DocumentError::Refused(_)), "{refused:?}");
        let message = refused.to_string();
        for named in ["256", "Leaf", "Sub"] {
            assert!(message.contains(named), "{message}");
        }
    }

    #[test]
    fn a_file_with_several_faults_is_refused_for_the_first() {
        let many = |signals: &str, ranges: &str| {
            let ids = (256..296).map(|id| id.to_string());
            let messages: String = (ids.clone())
                .map(|id| format!("BO_ {id} Data: 8 Vector__XXX\n{signals}\n"))
                .collect();
            let ranges: String = ids.map(|id| ranges.replace("{id}", &id)).collect();
            format!("VERSION \"\"\n\nNS_ :\n\nBS_:\n\nBU_:\n\n{messages}\n{ranges}")
        };
        let leaf = |i| format!(" SG_ Leaf{i} m1 : 16|8@1+ (1,0) [0|255] \"\" Vector__XXX\n");
        let leaf_range = |i| format!("SG_MUL_VAL_ 256 Leaf{i} Sub 1-1;\n");
        for (fault, dbc, named) in [
            (
                "unbounded",
                many(
                    " SG_ Sel M : 0|32@1+ (1,0) [0|1] \"\" Vector__XXX\n \
                     SG_ Muxed m0 : 32|8@1+ (1,0) [0|255] \"\" Vector__XXX\n",
                    "SG_MUL_VAL_ {id} Muxed Sel 0-262144;\n",
                ),
                "SG_MUL_VAL_ 256 Muxed:",
            ),
            (
                "a shared case",
                many(
                    " SG_ Sel M : 0|8@1+ (1,0) [0|255] \"\" Vector__XXX\n \
                     SG_ SubA m0M : 8|8@1+ (1,0) [0|255] \"\" Vector__XXX\n \
                     SG_ SubB m0M : 16|8@1+ (1,0) [0|255] \"\" Vector__XXX\n \
                     SG_ LeafA m1 : 24|8@1+ (1,0) [0|255] \"\" Vector__XXX\n \
                     SG_ LeafB m1 : 32|8@1+ (1,0) [0|255] \"\" Vector__XXX\n",
                    "SG_MUL_VAL_ {id} LeafA SubA 1-1;\nSG_MUL_VAL_ {id} LeafB SubB 1-1;\n\
                     SG_MUL_VAL_ {id} SubA Sel 0-3;\nSG_MUL_VAL_ {id} SubB Sel 3-5;\n",
                ),
                "BO_ 256 Sel case 3:",
            ),
            (
                "unrooted",
                format!(
                    "VERSION \"\"\n\nNS_ :\n\nBS_:\n\nBU_:\n\nBO_ 256 Data: 8 Vector__XXX\n \
                     SG_ Sel M : 0|8@1+ (1,0) [0|255] \"\" Vector__XXX\n \
                     SG_ Sub : 8|8@1+ (1,0) [0|255] \"\" Vector__XXX\n{}\n{}",
                    (0..40).map(leaf).collect::<String>(),
                    (0..40).map(leaf_range).collect::<String>(),
                ),
                "SG_MUL_VAL_ 256 Leaf0:",
            ),
        ] {
            for _ in 0..10 {
                let refused = convert_dbc_to_toml(&dbc).unwrap_err().to_string();
                assert!(refused.contains(named), "{fault}: {refused}");
            }
        }
    }

    #[test]
    fn a_full_16_bit_selector_imports() {
        let toml = ranged_mux("SG_MUL_VAL_ 256 Muxed Sel 0-65535;").unwrap();
        assert_eq!(toml.matches("name = \"Muxed\"").count(), 2);
        let catalogue = crate::Catalogue::parse(&toml).unwrap();
        for selector in [0, 1, 1001, 1002, 2003, 65535_u16] {
            let mut bytes = [0, 0, 0, 0, 7, 0, 0, 0];
            bytes[..2].copy_from_slice(&selector.to_le_bytes());
            let decoded = crate::decode::decode_by_id(&catalogue, 256, &bytes).unwrap();
            assert!(
                decoded.signals.iter().any(|s| s.name == "Muxed"),
                "{selector}"
            );
        }
        assert!(ranged_mux("SG_MUL_VAL_ 256 Muxed Sel 9-1, 3-4;").is_ok());
    }

    #[test]
    fn selector_values_with_the_same_signals_import_as_one_case() {
        let mux = |ranges: &str| {
            one_message(&format!(
                r#" SG_ Sel M : 0|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ Sub m0M : 8|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ A m0 : 16|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ B m0 : 24|8@1+ (1,0) [0|255] "" Vector__XXX

{ranges}
"#
            ))
            .unwrap()
        };
        let one_each = "SG_MUL_VAL_ 256 Sub Sel 20-20;\nSG_MUL_VAL_ 256 B Sel 21-21;\n";
        for (why, ranges, keys) in [
            (
                "a run",
                format!("{one_each}SG_MUL_VAL_ 256 A Sel 0-3;"),
                &["0-3", "20", "21"][..],
            ),
            (
                "separate runs, listed backwards",
                format!("{one_each}SG_MUL_VAL_ 256 A Sel 7-7, 10-11, 0-3;"),
                &["0-3,7,10-11", "20", "21"],
            ),
            (
                "ranges that overlap in part",
                "SG_MUL_VAL_ 256 Sub Sel 9-9;\nSG_MUL_VAL_ 256 A Sel 0-5;\n\
                 SG_MUL_VAL_ 256 B Sel 2-3;"
                    .to_string(),
                &["0-1,4-5", "2-3", "9"],
            ),
            (
                "a nested mux in some of the values",
                "SG_MUL_VAL_ 256 A Sel 0-3;\nSG_MUL_VAL_ 256 Sub Sel 1-2;\n\
                 SG_MUL_VAL_ 256 B Sub 4-6;"
                    .to_string(),
                &["0,3", "1-2"],
            ),
        ] {
            let toml = mux(&ranges);
            let catalogue = crate::Catalogue::parse(&toml).unwrap();
            let read = &catalogue.frame(256).unwrap().mux.as_ref().unwrap();
            assert_eq!(read.case_order, keys, "{why}\n{toml}");
            for _ in 0..8 {
                assert_eq!(mux(&ranges), toml, "{why}");
            }
        }
    }

    #[test]
    fn a_case_key_reads_as_each_of_its_values_alone_does() {
        use crate::decode::mux_case_matches;

        let edge = i64::MAX as u64;
        for values in [0..=1000, 0..=1001, 5..=3000, edge - 1..=edge + 1] {
            let values: Vec<u64> = values.collect();
            let key = case_key(&values);
            assert!(crate::is_mux_case_key(&key), "{key}");
            for value in &values {
                if let Ok(selector) = i64::try_from(*value) {
                    assert!(mux_case_matches(selector, &key), "{value} in {key}");
                }
            }
        }
    }

    #[test]
    fn a_case_of_several_values_survives_export_and_import_in_both_modes() {
        use crate::dbc::{MuxExportMode, render_catalogue_as_dbc_with_mode};

        let toml = r#"
[frame.can.0x100]
length = 8
[frame.can.0x100.mux]
name = "Sel"
start_bit = 0
bit_length = 8
[frame.can.0x100.mux."0-3"]
signals = [{ name = "Run", start_bit = 8, bit_length = 8 }]
[frame.can.0x100.mux."4-5,9"]
signals = [{ name = "Runs", start_bit = 8, bit_length = 8 }]
[frame.can.0x100.mux."6-7".mux]
name = "Sub"
start_bit = 8
bit_length = 8
[frame.can.0x100.mux."6-7".mux."1-2"]
signals = [{ name = "Leaf", start_bit = 16, bit_length = 8 }]
"#;
        for mode in [MuxExportMode::Flattened, MuxExportMode::Extended] {
            let export = |toml| render_catalogue_as_dbc_with_mode(toml, "Vector__XXX", mode);
            let dbc = export(toml).unwrap();
            let imported = convert_dbc_to_toml(&dbc).unwrap();
            let catalogue = crate::Catalogue::parse(&imported).unwrap();
            let mux = catalogue.frame(256).unwrap().mux.as_ref().unwrap();
            assert_eq!(mux.case_order, ["0-3", "4-5,9", "6-7"], "{mode:?}");
            let nested = mux.cases["6-7"].mux.as_ref().unwrap();
            assert_eq!(nested.case_order, ["1-2"], "{mode:?}");
            assert_eq!(export(&imported).unwrap(), dbc, "{mode:?}");
        }
    }

    #[test]
    fn without_sg_mul_val_lines_each_selector_value_stays_its_own_case() {
        let toml = one_message(
            r#" SG_ Sel M : 0|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ A m0 : 8|8@1+ (1,0) [0|255] "" Vector__XXX
 SG_ A m1 : 8|8@1+ (1,0) [0|255] "" Vector__XXX
"#,
        )
        .unwrap();
        for case in ["mux.\"0\".signals", "mux.\"1\".signals"] {
            assert!(toml.contains(case), "{case}\n{toml}");
        }
    }

    #[test]
    fn a_wide_nested_selector_beside_many_ranges_imports_in_seconds() {
        let mut ranges =
            "SG_MUL_VAL_ 256 Sub Sel 0-99999;\nSG_MUL_VAL_ 256 Muxed Sub 0-0;\n".to_string();
        for i in 0..50_000 {
            ranges += &format!("SG_MUL_VAL_ 256 R{i} Sel 0-0;\n");
        }
        let started = std::time::Instant::now();
        ranged_mux(&ranges).unwrap();
        let took = started.elapsed();
        assert!(took.as_secs() < 10, "took {took:?}");
    }

    /// `Sel` selects `S0`, `S0` selects `S1`, and so on, down to `depth` nested
    /// selectors and the signal `Leaf`.
    fn chained_mux(depth: usize) -> Result<String, DocumentError> {
        let mut signals = String::new();
        let mut ranges = String::new();
        let mut selector = "Sel".to_string();
        for i in 0..depth {
            signals += &format!(" SG_ S{i} m1M : 0|8@1+ (1,0) [0|255] \"\" Vector__XXX\n");
            ranges += &format!("SG_MUL_VAL_ 256 S{i} {selector} 1-1;\n");
            selector = format!("S{i}");
        }
        convert_dbc_to_toml(&format!(
            "VERSION \"\"\n\nNS_ :\n\nBS_:\n\nBU_:\n\nBO_ 256 Data: 8 Vector__XXX\n \
             SG_ Sel M : 0|8@1+ (1,0) [0|255] \"\" Vector__XXX\n{signals} \
             SG_ Leaf m1 : 8|8@1+ (1,0) [0|255] \"\" Vector__XXX\n\n\
             {ranges}SG_MUL_VAL_ 256 Leaf {selector} 1-1;\n"
        ))
    }

    #[test]
    fn a_mux_whose_selectors_loop_is_refused_by_signal() {
        for (why, ranges, signal) in [
            (
                "each selects the other",
                "SG_MUL_VAL_ 256 Sub Sel 1-1;\nSG_MUL_VAL_ 256 Sel Sub 1-1;",
                "SG_MUL_VAL_ 256 S",
            ),
            (
                "a signal selects itself",
                "SG_MUL_VAL_ 256 Sub Sub 1-1;",
                "SG_MUL_VAL_ 256 Sub",
            ),
            (
                "the root is selected by a selector with no ranges",
                "SG_MUL_VAL_ 256 Sel Sub 1-1;",
                "SG_MUL_VAL_ 256 Sel",
            ),
        ] {
            let refused = ranged_mux(ranges).unwrap_err();
            assert!(
                matches!(refused, DocumentError::Refused(_)),
                "{why}: {refused:?}"
            );
            assert!(refused.to_string().contains(signal), "{why}: {refused}");
        }
    }

    #[test]
    fn a_mux_nested_past_the_limit_is_refused_and_one_at_it_decodes() {
        let refused = chained_mux(MAX_NESTED_SELECTORS + 1).unwrap_err();
        assert!(matches!(refused, DocumentError::Refused(_)), "{refused:?}");
        assert!(chained_mux(5_000).is_err());

        let toml = chained_mux(MAX_NESTED_SELECTORS).unwrap();
        let catalogue = crate::Catalogue::parse(&toml).unwrap();
        let decoded = crate::decode::decode_by_id(&catalogue, 256, &[1, 7, 0, 0, 0, 0, 0, 0]);
        let leaf = decoded.unwrap().signals.pop().unwrap();
        assert_eq!((leaf.name.as_str(), leaf.value), ("Leaf", 7.0));
    }

    #[test]
    fn test_omit_default_factor_offset() {
        let dbc = r#"VERSION ""
NS_ :

BS_:
BU_:

BO_ 256 Data: 8 Vector__XXX
 SG_ Counter : 0|8@1+ (1,0) [0|255] "" Vector__XXX

"#;
        let result = convert_dbc_to_toml(dbc).unwrap();

        // Factor=1.0 and offset=0.0 should be omitted
        assert!(!result.contains("factor ="), "Factor 1.0 should be omitted");
        assert!(!result.contains("offset ="), "Offset 0.0 should be omitted");
    }

    #[test]
    fn test_nodes() {
        let dbc = r#"VERSION ""
NS_ :

BS_:
BU_: ECU1 ECU2 Vector__XXX

BO_ 256 Data: 8 ECU1
 SG_ Sig : 0|8@1+ (1,0) [0|255] "" ECU2

"#;
        let result = convert_dbc_to_toml(dbc).unwrap();

        assert!(result.contains("[node.ECU1]"), "Missing node ECU1");
        assert!(result.contains("[node.ECU2]"), "Missing node ECU2");
        // Vector__XXX should be filtered out
        assert!(
            !result.contains("Vector__XXX"),
            "Vector__XXX should be filtered"
        );
    }

    #[test]
    fn test_roundtrip_simple() {
        // Create a simple TOML, export to DBC, import back, verify key properties
        let toml_input = r#"[meta]
name = "RoundtripTest"
version = 1
default_endianness = "little"

[frame.can."0x100"]
length = 8
transmitter = "ECU1"
signal = [
    { name = "Speed", start_bit = 0, bit_length = 16, factor = 0.1, unit = "km/h" },
    { name = "RPM", start_bit = 16, bit_length = 16 },
]
"#;
        // Export to DBC
        let dbc = crate::dbc::export::render_catalogue_as_dbc(toml_input, "Vector__XXX").unwrap();

        // Import back from DBC
        let toml_output = convert_dbc_to_toml(&dbc).unwrap();

        // Verify key properties survived the roundtrip
        assert!(toml_output.contains("\"0x100\""), "Frame ID 0x100 missing");
        assert!(toml_output.contains("length = 8"), "Length missing");
        assert!(
            toml_output.contains("transmitter = \"ECU1\""),
            "Transmitter missing"
        );
        assert!(
            toml_output.contains("name = \"Speed\""),
            "Speed signal missing"
        );
        assert!(toml_output.contains("name = \"RPM\""), "RPM signal missing");
        assert!(
            toml_output.contains("factor = 0.1"),
            "Factor 0.1 missing: got {}",
            toml_output
        );
        assert!(toml_output.contains("unit = \"km/h\""), "Unit missing");
        assert!(toml_output.contains("start_bit = 0"), "Start bit 0 missing");
        assert!(
            toml_output.contains("start_bit = 16"),
            "Start bit 16 missing"
        );
    }

    #[test]
    fn test_roundtrip_mux() {
        let toml_input = r#"[meta]
name = "MuxRoundtrip"
version = 1
default_endianness = "little"

[frame.can."0x200"]
length = 8
transmitter = "ECU1"
signals = []

[frame.can."0x200".mux]
name = "MuxSel"
start_bit = 0
bit_length = 8

[[ frame.can."0x200".mux."0".signals ]]
name = "Signal_A"
start_bit = 8
bit_length = 8

[[ frame.can."0x200".mux."1".signals ]]
name = "Signal_B"
start_bit = 8
bit_length = 16
"#;
        let dbc = crate::dbc::export::render_catalogue_as_dbc(toml_input, "Vector__XXX").unwrap();
        let toml_output = convert_dbc_to_toml(&dbc).unwrap();

        assert!(toml_output.contains("\"0x200\""), "Frame ID 0x200 missing");
        assert!(
            toml_output.contains("name = \"MuxSel\""),
            "Mux selector name missing: got {}",
            toml_output
        );
        assert!(
            toml_output.contains("name = \"Signal_A\""),
            "Signal_A missing"
        );
        assert!(
            toml_output.contains("name = \"Signal_B\""),
            "Signal_B missing"
        );
    }

    fn frame_ids(toml: &str) -> Vec<(String, u32, Option<bool>)> {
        let catalogue = crate::Catalogue::parse(toml).unwrap();
        let mut ids: Vec<_> = (catalogue.frames.into_iter())
            .map(|f| (f.key, f.frame_id, f.is_extended))
            .collect();
        ids.sort();
        ids
    }

    fn messages(ids: &[u32]) -> String {
        let messages = (ids.iter()).map(|id| format!("BO_ {id} M{id}: 8 Vector__XXX\n\n"));
        "VERSION \"\"\nNS_ :\n\nBS_:\nBU_:\n\n".to_string() + &messages.collect::<String>()
    }

    #[test]
    fn an_extended_message_imports_under_its_29_bit_id() {
        let (flagged, low) = (
            ("0x1800F300", 0x1800_F300, Some(true)),
            ("0x00000100", 0x100, Some(true)),
        );
        let standard = ("0x100", 0x100, Some(false));
        let unflagged = ("0x00000800", 0x800, Some(true));
        for (ids, expected) in [
            (&[2550199040][..], &[flagged][..]),
            (&[2147483904], &[low]),
            (&[2550199040, 2147483904], &[low, flagged]),
            (&[256, 2147483904], &[low, standard]),
            (&[256, 2048], &[unflagged, standard]),
        ] {
            let toml = convert_dbc_to_toml(&messages(ids)).unwrap();
            let expected: Vec<_> = (expected.iter())
                .map(|(key, id, extended)| (key.to_string(), *id, *extended))
                .collect();
            assert_eq!(frame_ids(&toml), expected, "{ids:?}\n{toml}");
        }
    }

    #[test]
    fn a_standard_and_an_extended_message_with_one_number_keep_their_own_comments() {
        let dbc =
            messages(&[256, 2147483904]) + "CM_ BO_ 256 \"Std\";\nCM_ BO_ 2147483904 \"Ext\";\n";
        let toml = convert_dbc_to_toml(&dbc).unwrap();
        let catalogue = crate::Catalogue::parse(&toml).unwrap();
        for (key, notes) in [("0x100", "Std"), ("0x00000100", "Ext")] {
            let frame = catalogue.frames.iter().find(|f| f.key == key);
            assert_eq!(frame.map(|f| &*f.notes), Some(&[notes.to_string()][..]));
        }
    }

    #[test]
    fn a_refusal_quotes_an_extended_id_as_the_file_spells_it() {
        let dbc = messages(&[2147483904]).trim_end().to_string()
            + "\n SG_ A M : 0|8@1+ (1,0) [0|255] \"\" Vector__XXX\
               \n SG_ B M : 8|8@1+ (1,0) [0|255] \"\" Vector__XXX\n\n";
        let error = convert_dbc_to_toml(&dbc).unwrap_err();
        assert!(
            matches!(&error, DocumentError::Refused(why) if why.starts_with("BO_ 2147483904 ")),
            "{error:?}"
        );
    }

    #[test]
    fn one_extended_id_with_and_without_bit_31_is_refused_naming_both() {
        let error = convert_dbc_to_toml(&messages(&[4660, 2147488308])).unwrap_err();
        assert!(
            matches!(&error, DocumentError::Refused(why)
                if why.contains("BO_ 4660 ") && why.contains("BO_ 2147488308 ")),
            "{error:?}"
        );
    }

    fn refusal(dbc: &str) -> String {
        match convert_dbc_to_toml(dbc) {
            Err(DocumentError::Refused(why)) => why,
            other => panic!("{dbc}\n{other:?}"),
        }
    }

    #[test]
    fn two_messages_that_become_one_frame_are_refused_as_the_file_spells_them() {
        let selector = " SG_ Sel M : 0|8@1+ (1,0) [0|255] \"\" Vector__XXX\n";
        for (first, second, expected) in [
            (
                "256",
                "256",
                "BO_ 256 is the id of two messages, First and Second",
            ),
            (
                "2147483904",
                "2147483904",
                "BO_ 2147483904 is the id of two messages, First and Second",
            ),
            (
                "256",
                "0256",
                "BO_ 256 and BO_ 0256 are both standard frame 0x100",
            ),
            (
                "2147488308",
                "4660",
                "BO_ 4660 and BO_ 2147488308 are both extended frame 0x00001234",
            ),
        ] {
            let mux_fault = format!("SG_MUL_VAL_ {first} Lost Sel 9-1;\n");
            for (signals, ranges) in [("", ""), (selector, &*mux_fault)] {
                let dbc = format!(
                    "VERSION \"\"\nNS_ :\n\nBS_:\nBU_:\n\n\
                     BO_ {first} First: 8 Vector__XXX\n{signals}\n\
                     BO_ {second} Second: 8 Vector__XXX\n{signals}\n{ranges}"
                );
                assert_eq!(refusal(&dbc), expected);
            }
        }
    }

    #[test]
    fn an_id_over_16_bits_without_bit_31_is_refused_as_the_file_spells_it() {
        let message = messages(&[256]);
        let two_roots = " SG_ A M : 0|8@1+ (1,0) [0|255] \"\" Vector__XXX\n \
                         SG_ B M : 8|8@1+ (1,0) [0|255] \"\" Vector__XXX\n";
        for (dbc, named) in [
            (messages(&[402715392]), "BO_ 402715392:"),
            (messages(&[65536]), "BO_ 65536:"),
            (messages(&[2147483647]), "BO_ 2147483647:"),
            (messages(&[256, 65792]), "BO_ 65792:"),
            (
                messages(&[65792]).trim_end().to_string() + "\n" + two_roots,
                "BO_ 65792:",
            ),
            (
                message.clone() + "CM_ BO_ 65792 \"Stray\";\n",
                "CM_ BO_ 65792:",
            ),
            (message.clone() + "CM_ 65792 \"Stray\";\n", "CM_ 65792:"),
            (
                message.clone() + "CM_ SG_ 65792 A \"Stray\";\n",
                "CM_ SG_ 65792:",
            ),
            (message.clone() + "VAL_ 65792 A 1 \"One\";\n", "VAL_ 65792:"),
            (
                message + "SG_MUL_VAL_ 65792 A B 1-1;\n",
                "SG_MUL_VAL_ 65792:",
            ),
        ] {
            let why = refusal(&dbc);
            assert!(why.starts_with(named), "{why}");
        }
    }

    #[test]
    fn an_id_over_16_bits_in_text_or_a_line_import_ignores_is_no_fault() {
        let dbc = messages(&[256])
            + "CM_ BO_ 256 \"See\nBO_ 65536 M: 8 A\nCM_ BO_ 65792 'x'\";\n\
               // BO_ 65536 M: 8 A\n\
               BO_TX_BU_ 65536 : A;\n\
               BA_ \"Cycle\" BO_ 65536 100;\n\
               SIG_VALTYPE_ 65536 S : 1;\n";
        let toml = convert_dbc_to_toml(&dbc).unwrap();
        assert_eq!(frame_ids(&toml), [("0x100".to_string(), 256, Some(false))]);
    }

    const INDEPENDENT_SIGNALS: &str = r#"BO_ 3221225472 VECTOR__INDEPENDENT_SIG_MSG: 64 Vector__XXX
 SG_ SelA M : 7|8@0+ (1,0) [0|0] "" Vector__XXX
 SG_ SelB M : 15|8@0+ (1,0) [0|0] "" Vector__XXX
 SG_ Level m1 : 23|8@0+ (1,0) [0|0] "" Vector__XXX

"#;
    const INDEPENDENT_LINES: &str = r#"CM_ BO_ 3221225472 "Stray";
CM_ 3221225472 "Stray";
CM_ SG_ 3221225472 Level "Stray
over two lines";
VAL_ 3221225472 Level 1 "Stray" ;
SG_MUL_VAL_ 3221225472 Level SelA 9-1;
"#;

    #[test]
    fn the_message_that_holds_signals_of_no_message_leaves_no_trace() {
        let zero = r#"BO_ 2147483648 Zero: 8 Vector__XXX
 SG_ Level : 0|8@1+ (1,0) [0|255] "" Vector__XXX

"#;
        let zero_lines = r#"CM_ BO_ 2147483648 "Own frame";
CM_ SG_ 2147483648 Level "Own signal";
VAL_ 2147483648 Level 1 "Own label" ;
"#;
        for (why, message, lines) in [
            ("beside extended frame 0", zero, zero_lines),
            ("beside lines for a frame 0 the file lacks", "", zero_lines),
            ("alone", "", ""),
        ] {
            let import = |independent: &str, first: &str, last: &str| {
                let dbc = messages(&[256]) + independent + message + first + lines + last;
                convert_dbc_to_toml(&dbc).unwrap_or_else(|e| panic!("{why}: {e}\n{dbc}"))
            };
            let without = import("", "", "");
            assert_eq!(without.contains("Own"), !message.is_empty(), "{why}");
            let twice = INDEPENDENT_SIGNALS.repeat(2);
            for with in [
                import(INDEPENDENT_SIGNALS, INDEPENDENT_LINES, ""),
                import(INDEPENDENT_SIGNALS, "", INDEPENDENT_LINES),
                import(&twice, "", ""),
            ] {
                assert_eq!(with, without, "{why}");
            }
        }
    }

    #[test]
    fn an_exported_extended_frame_0_imports_beside_signals_of_no_message() {
        let toml = "[frame.can.0x00000000]\nextended = true\nlength = 8\nnotes = \"Own\"\n";
        let dbc = crate::dbc::render_catalogue_as_dbc(toml, "Vector__XXX").unwrap();
        let imported =
            convert_dbc_to_toml(&(dbc + INDEPENDENT_SIGNALS + INDEPENDENT_LINES)).unwrap();
        assert_eq!(frame_ids(&imported), frame_ids(toml), "{imported}");
        assert!(imported.contains("notes = \"Own\""), "{imported}");
    }

    #[test]
    fn an_extended_id_over_29_bits_is_refused_as_the_file_spells_it() {
        let message = messages(&[256, 2147483905]);
        for (dbc, named) in [
            (messages(&[2684354560]), "BO_ 2684354560:"),
            (messages(&[2147483905, 2684354817]), "BO_ 2684354817:"),
            (messages(&[3221225473]), "BO_ 3221225473:"),
            (messages(&[4294967295]), "BO_ 4294967295:"),
            (
                message.clone() + "CM_ BO_ 2684354817 \"Stray\";\n",
                "CM_ BO_ 2684354817:",
            ),
            (
                message.clone() + "CM_ 3221225729 \"Stray\";\n",
                "CM_ 3221225729:",
            ),
            (
                message.clone() + "CM_ SG_ 2684354817 A \"Stray\";\n",
                "CM_ SG_ 2684354817:",
            ),
            (
                message.clone() + "VAL_ 2684354817 A 1 \"One\";\n",
                "VAL_ 2684354817:",
            ),
            (
                message + "SG_MUL_VAL_ 2684354817 A B 1-1;\n",
                "SG_MUL_VAL_ 2684354817:",
            ),
        ] {
            let why = refusal(&dbc);
            assert!(why.starts_with(named), "{why}");
        }
        let widest = convert_dbc_to_toml(&messages(&[2684354559])).unwrap();
        assert_eq!(
            frame_ids(&widest),
            [("0x1FFFFFFF".to_string(), 0x1FFF_FFFF, Some(true))]
        );
    }

    #[test]
    fn exported_ids_either_side_of_16_bits_import() {
        let toml = "[frame.can.0x100]\nlength = 8\n\
                    [frame.can.0x00000100]\nextended = true\nlength = 8\n\
                    [frame.can.0x0000FFFF]\nlength = 8\n\
                    [frame.can.0x00010000]\nlength = 8\n\
                    [frame.can.0x00010100]\nlength = 8\n";
        let dbc = crate::dbc::render_catalogue_as_dbc(toml, "Vector__XXX").unwrap();
        let imported = convert_dbc_to_toml(&dbc).unwrap();
        assert_eq!(frame_ids(&imported), frame_ids(toml), "{dbc}");
    }

    #[test]
    fn an_extended_frame_survives_export_and_import() {
        use crate::dbc::{MuxExportMode, render_catalogue_as_dbc_with_mode};

        let toml = r#"
[frame.can.0x0E0]
length = 8
notes = "Std"
[frame.can.0x000000E0]
extended = true
length = 8
notes = "Low"
[frame.can.0x1800F300]
length = 8
notes = "Frame"
signals = [{ name = "Plain", start_bit = 16, bit_length = 8, notes = "P", enum = { 1 = "One" } }]
[frame.can.0x1800F300.mux]
name = "Outer"
start_bit = 0
bit_length = 4
[frame.can.0x1800F300.mux.1.mux]
name = "Inner"
start_bit = 4
bit_length = 4
[frame.can.0x1800F300.mux.1.mux.2]
signals = [{ name = "Leaf", start_bit = 8, bit_length = 8, notes = "L", enum = { 2 = "Two" } }]
"#;
        for mode in [MuxExportMode::Flattened, MuxExportMode::Extended] {
            let dbc = render_catalogue_as_dbc_with_mode(toml, "Vector__XXX", mode).unwrap();
            let imported = convert_dbc_to_toml(&dbc).unwrap();
            assert_eq!(
                frame_ids(&imported),
                frame_ids(toml),
                "{mode:?}\n{imported}"
            );
            for text in ["Std", "Low", "Frame", "P", "L", "One", "Two"] {
                assert_eq!(
                    imported.matches(&format!("\"{text}\"")).count(),
                    1,
                    "{mode:?}: {text}\n{imported}"
                );
            }

            let catalogue = crate::Catalogue::parse(&imported).unwrap();
            let bytes = [0x21, 2, 1, 0, 0, 0, 0, 0];
            let decoded = crate::decode::decode_by_id(&catalogue, 0x1800_F300, &bytes).unwrap();
            for (name, value) in [("Plain", 1.0), ("Leaf", 2.0)] {
                let signal = decoded.signals.iter().find(|s| s.name == name);
                assert_eq!(signal.map(|s| s.value), Some(value), "{mode:?}: {name}");
            }
        }
    }

    #[test]
    fn a_64_bit_signal_without_a_range_imports_without_one() {
        for keys in ["", "signed = true"] {
            let toml_input = format!(
                "[frame.can.0x100]\nlength = 8\n[[ frame.can.0x100.signals ]]\n\
                 name = \"V\"\nstart_bit = 0\nbit_length = 64\n{keys}\n"
            );
            let dbc =
                crate::dbc::export::render_catalogue_as_dbc(&toml_input, "Vector__XXX").unwrap();
            let toml_output = convert_dbc_to_toml(&dbc).unwrap();
            assert!(
                !toml_output.contains("min =") && !toml_output.contains("max ="),
                "{keys}\n{toml_output}"
            );
        }
    }
}
