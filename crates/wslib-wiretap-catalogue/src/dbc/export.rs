// Some render helpers take many positional args, as DBC's records do.
#![allow(clippy::too_many_arguments)]

use std::collections::{BTreeMap, HashMap, HashSet};

use rust_decimal::Decimal;
use rust_decimal::prelude::FromPrimitive;

use crate::decode::parse_mux_case_values;
use crate::isotp::MAX_EXTENDED_ID;
use crate::model::{EffectiveDefaults, Endianness};
use crate::mux_case::is_mux_case_key;
use crate::parse::{
    byte_order_of, endianness_at, find_source_frame, id_ref_to_string, is_extended_frame,
    parse_can_config, parse_id, repeated_can_keys, signal_entries,
};
use crate::{DocumentError, UnsupportedFormat};

/// Marks a 29-bit id on every DBC line that carries one.
pub(super) const EXTENDED_ID_FLAG: u32 = 1 << 31;

/// Signal from parsed TOML
#[derive(Debug, Clone)]
struct SignalDoc {
    name: String,
    start_bit: i32,
    bit_length: i32,
    factor: Option<f64>,
    offset: Option<f64>,
    unit: Option<String>,
    signed: Option<bool>,
    endianness: Option<Endianness>,
    word_order: Option<Endianness>,
    min: Option<f64>,
    max: Option<f64>,
    enum_map: Option<HashMap<String, String>>,
    receiver: Option<String>,
    notes: Option<String>,
}

impl SignalDoc {
    fn from_toml(value: &toml::Value) -> Option<Self> {
        let table = value.as_table()?;
        Some(SignalDoc {
            name: table.get("name")?.as_str()?.to_string(),
            start_bit: table.get("start_bit")?.as_integer()? as i32,
            bit_length: table.get("bit_length")?.as_integer()? as i32,
            factor: table
                .get("factor")
                .and_then(|v| v.as_float().or_else(|| v.as_integer().map(|i| i as f64))),
            offset: table
                .get("offset")
                .and_then(|v| v.as_float().or_else(|| v.as_integer().map(|i| i as f64))),
            unit: table.get("unit").and_then(|v| v.as_str()).map(String::from),
            signed: table.get("signed").and_then(|v| v.as_bool()),
            endianness: byte_order_of(value),
            word_order: endianness_at(value, "word_order"),
            min: table
                .get("min")
                .and_then(|v| v.as_float().or_else(|| v.as_integer().map(|i| i as f64))),
            max: table
                .get("max")
                .and_then(|v| v.as_float().or_else(|| v.as_integer().map(|i| i as f64))),
            enum_map: table.get("enum").and_then(|v| {
                v.as_table().map(|t| {
                    t.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
            }),
            receiver: table
                .get("receiver")
                .and_then(|v| v.as_str())
                .map(String::from),
            notes: parse_notes(table.get("notes")),
        })
    }

    /// As decode swaps them.
    fn has_swapped_words(&self) -> bool {
        self.word_order == Some(Endianness::Little) && self.bit_length > 16
    }
}

/// Parse notes field which can be a string or array of strings
fn parse_notes(value: Option<&toml::Value>) -> Option<String> {
    let v = value?;
    if let Some(s) = v.as_str() {
        if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        }
    } else if let Some(arr) = v.as_array() {
        let lines: Vec<String> = arr
            .iter()
            .filter_map(|item| item.as_str().map(String::from))
            .collect();
        if lines.is_empty() {
            None
        } else {
            Some(lines.join(" "))
        }
    } else {
        None
    }
}

/// Mux case from parsed TOML
#[derive(Debug, Clone)]
struct MuxCase {
    /// The selector values that decode to this case, ascending.
    values: Vec<u64>,
    signals: Vec<SignalDoc>,
    nested_mux: Option<Box<MuxDoc>>,
    #[allow(dead_code)] // Parsed but not used - DBC has no comment type for mux cases
    notes: Option<String>,
}

/// Mux from parsed TOML
#[derive(Debug, Clone)]
struct MuxDoc {
    name: Option<String>,
    start_bit: i32,
    bit_length: i32,
    cases: Vec<MuxCase>,
}

impl MuxDoc {
    fn from_toml(value: &toml::Value) -> Option<Self> {
        let table = value.as_table()?;

        let name = table.get("name").and_then(|v| v.as_str()).map(String::from);
        let start_bit = table.get("start_bit")?.as_integer()? as i32;
        let bit_length = table.get("bit_length")?.as_integer()? as i32;

        // Decode takes the first case that matches, in the keys' text order.
        let mut keys: Vec<&String> = table.keys().filter(|key| is_mux_case_key(key)).collect();
        keys.sort();
        let mut claimed = HashSet::new();
        let mut cases = Vec::new();
        for key in keys {
            let mut values: Vec<u64> = parse_mux_case_values(key)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|value| u64::try_from(value).ok())
                .filter(|value| bit_length >= 64 || value >> bit_length.max(0) == 0)
                .filter(|value| claimed.insert(*value))
                .collect();
            values.sort();
            if values.is_empty() {
                continue;
            }

            if let Some(case_table) = table[key].as_table() {
                let signals = signal_entries(case_table)
                    .iter()
                    .filter_map(SignalDoc::from_toml)
                    .collect();

                let nested_mux = case_table
                    .get("mux")
                    .and_then(MuxDoc::from_toml)
                    .map(Box::new);
                let notes = parse_notes(case_table.get("notes"));

                cases.push(MuxCase {
                    values,
                    signals,
                    nested_mux,
                    notes,
                });
            }
        }

        cases.sort_by_key(|case| case.values[0]);

        Some(MuxDoc {
            name,
            start_bit,
            bit_length,
            cases,
        })
    }

    fn swapped_signal(&self) -> Option<&SignalDoc> {
        self.cases.iter().find_map(|case| {
            let own = case.signals.iter().find(|s| s.has_swapped_words());
            own.or_else(|| case.nested_mux.as_deref()?.swapped_signal())
        })
    }
}

/// CAN frame from parsed TOML
#[derive(Debug, Clone)]
struct CanFrameDoc {
    name: Option<String>,
    length: Option<i32>,
    transmitter: Option<String>,
    signals: Vec<SignalDoc>,
    mux: Option<MuxDoc>,
    notes: Option<String>,
}

impl CanFrameDoc {
    fn from_toml(value: &toml::Value) -> Option<Self> {
        let table = value.as_table()?;

        let signals = signal_entries(table)
            .iter()
            .filter_map(SignalDoc::from_toml)
            .collect();

        Some(CanFrameDoc {
            name: table.get("name").and_then(|v| v.as_str()).map(String::from),
            length: table
                .get("length")
                .and_then(|v| v.as_integer())
                .map(|i| i as i32),
            transmitter: table
                .get("transmitter")
                .and_then(|v| v.as_str())
                .map(String::from),
            signals,
            mux: table.get("mux").and_then(MuxDoc::from_toml),
            notes: parse_notes(table.get("notes")),
        })
    }

    fn swapped_signal(&self) -> Option<&SignalDoc> {
        let plain = self.signals.iter().find(|s| s.has_swapped_words());
        plain.or_else(|| self.mux.as_ref()?.swapped_signal())
    }
}

/// Escape special characters for DBC strings
fn escape_dbc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// A DBC identifier is `[A-Za-z0-9_]` and may not start with a digit.
fn dbc_identifier(name: &str) -> String {
    let legal = name.replace(|c: char| !c.is_ascii_alphanumeric() && c != '_', "_");
    if legal.starts_with(|c: char| c.is_ascii_digit()) {
        format!("_{legal}")
    } else {
        legal
    }
}

/// Generate DBC header with node list
fn render_header(nodes: &[&str]) -> String {
    let mut out = String::new();
    out.push_str("VERSION \"\"\n");
    out.push_str("NS_ :\n");
    out.push_str("\tNS_DESC_\n\tCM_\n\tBA_DEF_\n\tBA_\n\tVAL_\n\tCAT_DEF_\n\tCAT_\n\tFILTER\n");
    out.push_str(
        "\tBA_DEF_DEF_\n\tEV_DATA_\n\tENVVAR_DATA_\n\tSGTYPE_\n\tSGTYPE_VAL_\n\tBA_DEF_SGTYPE_\n",
    );
    out.push_str(
        "\tBA_SGTYPE_\n\tSIG_TYPE_REF_\n\tVAL_TABLE_\n\tSIG_GROUP_\n\tSIG_VALTYPE_\n\tSIGTYPE_VALTYPE_\n",
    );
    out.push_str(
        "\tBO_TX_BU_\n\tBA_DEF_REL_\n\tBA_REL_\n\tBA_DEF_DEF_REL_\n\tBU_SG_REL_\n\tBU_EV_REL_\n\tBU_BO_REL_\n",
    );
    out.push_str("\tSG_MUL_VAL_\n\n");
    out.push_str("BS_:\n");
    out.push_str(&format!("BU_: {}\n\n", nodes.join(" ")));
    out
}

/// Get DBC endianness character: '1' = Intel/little, '0' = Motorola/big
fn dbc_endianness_char(endianness: Endianness) -> char {
    match endianness {
        Endianness::Big => '0',
        Endianness::Little => '1',
    }
}

/// Convert internal LSB0 start bit to DBC start bit
/// Intel (little, @1): same as LSB0
/// Motorola (big, @0): DBC uses MSB position: 8*B + (7 - b) where B = floor(start/8), b = start % 8
fn dbc_start_bit(lsb0_start: i32, _length: i32, endc: char) -> i32 {
    if endc == '1' {
        lsb0_start
    } else {
        let b_byte = lsb0_start / 8;
        let b_bit = lsb0_start % 8;
        8 * b_byte + (7 - b_bit)
    }
}

fn raw_min_max(bit_length: i32, signed: bool) -> (i128, i128) {
    let bits = bit_length.clamp(1, 64) as u32;
    if signed {
        (-(1 << (bits - 1)), (1 << (bits - 1)) - 1)
    } else {
        (0, (1 << bits) - 1)
    }
}

fn ascending<T: PartialOrd>(a: T, b: T) -> (T, T) {
    if a <= b { (a, b) } else { (b, a) }
}

fn phys_min_max(signal: &SignalDoc) -> (String, String) {
    if let (Some(min), Some(max)) = (signal.min, signal.max) {
        return (min.to_string(), max.to_string());
    }
    default_phys_min_max(
        signal.bit_length,
        signal.signed.unwrap_or(false),
        signal.factor.unwrap_or(1.0),
        signal.offset.unwrap_or(0.0),
    )
}

/// The raw range scaled, exactly where `Decimal` can.
pub(super) fn default_phys_min_max(
    bit_length: i32,
    signed: bool,
    factor: f64,
    offset: f64,
) -> (String, String) {
    let (lo, hi) = raw_min_max(bit_length, signed);

    let exact = |raw: i128| {
        let scaled = Decimal::from_i128(raw)?.checked_mul(Decimal::from_f64(factor)?)?;
        Some(scaled.checked_add(Decimal::from_f64(offset)?)?.normalize())
    };
    if let (Some(lo), Some(hi)) = (exact(lo), exact(hi)) {
        let (lo, hi) = ascending(lo, hi);
        return (lo.to_string(), hi.to_string());
    }
    let (lo, hi) = ascending(lo as f64 * factor + offset, hi as f64 * factor + offset);
    (lo.to_string(), hi.to_string())
}

/// Render a single signal line
fn render_signal(
    signal: &SignalDoc,
    multiplex: Option<&str>,
    default_receiver: &str,
    default_endianness: Endianness,
) -> String {
    let endc = dbc_endianness_char(signal.endianness.unwrap_or(default_endianness));
    let start = dbc_start_bit(signal.start_bit, signal.bit_length, endc);
    let sign_char = if signal.signed.unwrap_or(false) {
        '-'
    } else {
        '+'
    };
    let (lo, hi) = phys_min_max(signal);
    let unit = signal.unit.as_deref().unwrap_or("");
    let factor = signal.factor.unwrap_or(1.0);
    let offset = signal.offset.unwrap_or(0.0);
    let receiver = dbc_identifier(signal.receiver.as_deref().unwrap_or(default_receiver));

    let mtag = multiplex.map(|m| format!(" {}", m)).unwrap_or_default();

    format!(
        "  SG_ {}{} : {}|{}@{}{} ({},{}) [{}|{}] \"{}\" {}\n",
        signal.name,
        mtag,
        start,
        signal.bit_length,
        endc,
        sign_char,
        factor,
        offset,
        lo,
        hi,
        escape_dbc(unit),
        receiver
    )
}

/// Render VAL_ line for enum values
fn render_enum_vals(message_id: u32, signal: &SignalDoc) -> Option<String> {
    let enum_map = signal.enum_map.as_ref()?;
    if enum_map.is_empty() {
        return None;
    }

    // Sort by numeric key
    let mut items: Vec<_> = enum_map.iter().collect();
    items.sort_by(|a, b| {
        let ka = a.0.parse::<i64>().unwrap_or(i64::MAX);
        let kb = b.0.parse::<i64>().unwrap_or(i64::MAX);
        ka.cmp(&kb)
    });

    let parts: Vec<String> = items
        .into_iter()
        .filter_map(|(k, v)| {
            k.parse::<i64>()
                .ok()
                .map(|ik| format!("{} \"{}\"", ik, escape_dbc(v)))
        })
        .collect();

    if parts.is_empty() {
        return None;
    }

    Some(format!(
        "VAL_ {} {} {} ;\n",
        message_id,
        signal.name,
        parts.join(" ")
    ))
}

/// Calculate DLC from signal usage
fn dlc_from_usage(frame: &CanFrameDoc) -> i32 {
    if let Some(length) = frame.length {
        return length;
    }

    let mut max_bit = 0;

    // Check plain signals
    for s in &frame.signals {
        max_bit = max_bit.max(s.start_bit + s.bit_length);
    }

    if let Some(mux) = &frame.mux {
        max_bit = max_bit.max(mux_end_bit(mux));
    }

    ((max_bit + 7) / 8).max(1)
}

fn mux_end_bit(mux: &MuxDoc) -> i32 {
    let ends = mux.cases.iter().flat_map(|case| {
        let signals = case.signals.iter().map(|s| s.start_bit + s.bit_length);
        signals.chain(case.nested_mux.as_deref().map(mux_end_bit))
    });
    ends.fold(mux.start_bit + mux.bit_length, i32::max)
}

/// A mux as one selector over adjacent selectors' bits, each signal tagged with
/// the value those bits hold when its case decodes.
struct FlattenedMux {
    bit_length: i32,
    signals: Vec<(u64, SignalDoc)>,
}

/// `None` where no single selector value selects a signal: selectors that don't
/// adjoin or differ in width between cases, a case of several values, or a
/// signal in a case that doesn't fix every selector.
fn flatten_mux(mux: &MuxDoc, order: Endianness) -> Option<FlattenedMux> {
    let is_nested = mux.cases.iter().any(|c| c.nested_mux.is_some());
    let mut nested_bits = None;
    let mut signals = Vec::new();
    for case in &mux.cases {
        if case.signals.is_empty() && case.nested_mux.is_none() {
            continue;
        }
        let [value] = case.values[..] else {
            return None;
        };
        if is_nested && !case.signals.is_empty() {
            return None;
        }
        signals.extend(case.signals.iter().map(|s| (value, s.clone())));
        let Some(nested) = &case.nested_mux else {
            continue;
        };
        let inner = flatten_mux(nested, order)?;
        if nested.start_bit != mux.start_bit + mux.bit_length
            || *nested_bits.get_or_insert(inner.bit_length) != inner.bit_length
            || mux.bit_length.min(inner.bit_length) < 1
            || mux.bit_length + inner.bit_length > 64
        {
            return None;
        }
        signals.extend(inner.signals.into_iter().map(|(inner_value, signal)| {
            let combined = match order {
                Endianness::Little => inner_value << mux.bit_length | value,
                Endianness::Big => value << inner.bit_length | inner_value,
            };
            (combined, signal)
        }));
    }
    Some(FlattenedMux {
        bit_length: mux.bit_length + nested_bits.unwrap_or(0),
        signals,
    })
}

/// Extended mux signal info for SG_MUL_VAL_ generation
#[derive(Debug)]
struct ExtendedMuxSignal {
    signal: SignalDoc,
    /// The multiplexor signal name this signal depends on
    multiplexor_name: String,
    /// The mux value(s) for which this signal is valid
    mux_values: Vec<u64>,
}

/// Extended mux selector info (for nested mux that is both multiplexed AND a multiplexor)
#[derive(Debug)]
struct ExtendedMuxSelector {
    name: String,
    start_bit: i32,
    bit_length: i32,
    /// The parent multiplexor signal name this selector depends on
    parent_multiplexor: String,
    /// The mux value(s) for which this selector is active
    mux_values: Vec<u64>,
}

/// What a DBC reader decodes `signal` by, as the lines that say it.
fn signal_definition(signal: &SignalDoc, default_endianness: Endianness) -> String {
    let signal = SignalDoc {
        receiver: None,
        ..signal.clone()
    };
    let labels = render_enum_vals(0, &signal).unwrap_or_default();
    render_signal(&signal, None, "", default_endianness) + &labels
}

/// What a nested mux selects, and by which bits. Muxes that define the same are
/// one selector.
fn mux_definition(mux: &MuxDoc, default_endianness: Endianness) -> String {
    let mut selected: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for case in &mux.cases {
        let signals = (case.signals.iter()).map(|s| signal_definition(s, default_endianness));
        let nested = (case.nested_mux.iter()).map(|m| mux_definition(m, default_endianness));
        for definition in signals.chain(nested) {
            selected.entry(definition).or_default().extend(&case.values);
        }
    }
    for values in selected.values_mut() {
        values.sort();
        values.dedup();
    }
    format!(
        "{:?} {} {} {selected:?}",
        mux.name, mux.start_bit, mux.bit_length
    )
}

fn authored_names<'a>(mux: &'a MuxDoc, names: &mut HashSet<&'a str>) {
    names.extend(mux.name.as_deref());
    for case in &mux.cases {
        names.extend(case.signals.iter().map(|s| s.name.as_str()));
        if let Some(nested) = &case.nested_mux {
            authored_names(nested, names);
        }
    }
}

fn mux_receivers(mux: &MuxDoc, nodes: &mut HashSet<String>) {
    for case in &mux.cases {
        let receivers = case.signals.iter().filter_map(|s| s.receiver.as_deref());
        nodes.extend(receivers.map(dbc_identifier));
        if let Some(nested) = &case.nested_mux {
            mux_receivers(nested, nodes);
        }
    }
}

/// DBC's limit, as `validate` applies it.
const MAX_NAME_LENGTH: usize = 32;

/// Gives each signal of a message a name of its own.
struct SignalNames<'a> {
    authored: HashSet<&'a str>,
    used: HashSet<String>,
}

impl<'a> SignalNames<'a> {
    fn new(plain: &'a [SignalDoc], mux: Option<&'a MuxDoc>) -> Self {
        let mut authored: HashSet<&str> = plain.iter().map(|s| s.name.as_str()).collect();
        let used = authored.iter().map(|name| name.to_string()).collect();
        if let Some(mux) = mux {
            authored_names(mux, &mut authored);
        }
        Self { authored, used }
    }

    /// `name` as a DBC identifier, and whether that makes it another signal's name.
    fn legal(&self, name: &str) -> (String, bool) {
        let legal = dbc_identifier(name);
        let taken = legal != name && self.authored.contains(&*legal);
        (legal, taken)
    }

    /// `name` for every signal that asks, as plain signals may share one.
    fn plain(&mut self, name: &str) -> String {
        let (legal, taken) = self.legal(name);
        if taken {
            return self.derive(&legal, "");
        }
        self.used.insert(legal.clone());
        legal
    }

    /// `name` itself for the first to ask, then `name` with `suffix`.
    fn claim(&mut self, name: &str, suffix: &str) -> String {
        let (legal, taken) = self.legal(name);
        if !taken && self.used.insert(legal.clone()) {
            return legal;
        }
        self.derive(&legal, suffix)
    }

    /// `base` with `first_suffix`, then with `_2`, `_3` and so on after it, until no
    /// signal has the name.
    fn derive(&mut self, base: &str, first_suffix: &str) -> String {
        let mut suffix = first_suffix.to_string();
        let mut n = 1;
        loop {
            let room = MAX_NAME_LENGTH.saturating_sub(suffix.len());
            let derived = format!("{}{suffix}", &base[..base.floor_char_boundary(room)]);
            if !self.authored.contains(&*derived) && self.used.insert(derived.clone()) {
                return derived;
            }
            n += 1;
            suffix = format!("{first_suffix}_{n}");
        }
    }
}

/// Collect all signals and nested mux selectors with their mux dependencies, one
/// entry for all the cases that define the same one
fn collect_extended_mux_info(
    mux: &MuxDoc,
    parent_multiplexor: &str,
    default_endianness: Endianness,
    names: &mut SignalNames,
    signals: &mut Vec<ExtendedMuxSignal>,
    nested_selectors: &mut Vec<ExtendedMuxSelector>,
) {
    let mut signal_at: HashMap<String, usize> = HashMap::new();
    let mut selector_at: HashMap<String, usize> = HashMap::new();
    for case in &mux.cases {
        let suffix = format!("_m{}", case.values[0]);

        // Add signals from this case
        for signal in &case.signals {
            let definition = signal_definition(signal, default_endianness);
            let index = *signal_at.entry(definition).or_insert_with(|| {
                let mut signal = signal.clone();
                signal.name = names.claim(&signal.name, &suffix);
                signals.push(ExtendedMuxSignal {
                    signal,
                    multiplexor_name: parent_multiplexor.to_string(),
                    mux_values: Vec::new(),
                });
                signals.len() - 1
            });
            signals[index].mux_values.extend(&case.values);
        }

        // Handle nested mux - it's both multiplexed by parent AND a multiplexor itself
        if let Some(nested_mux) = &case.nested_mux {
            let definition = mux_definition(nested_mux, default_endianness);
            if let Some(&index) = selector_at.get(&definition) {
                nested_selectors[index].mux_values.extend(&case.values);
                continue;
            }
            let nested_name = match &nested_mux.name {
                Some(name) => names.claim(name, &suffix),
                None => names.derive(parent_multiplexor, "_SUB"),
            };

            // Record this nested selector
            selector_at.insert(definition, nested_selectors.len());
            nested_selectors.push(ExtendedMuxSelector {
                name: nested_name.clone(),
                start_bit: nested_mux.start_bit,
                bit_length: nested_mux.bit_length,
                parent_multiplexor: parent_multiplexor.to_string(),
                mux_values: case.values.clone(),
            });

            // Recursively collect signals controlled by nested mux
            collect_extended_mux_info(
                nested_mux,
                &nested_name,
                default_endianness,
                names,
                signals,
                nested_selectors,
            );
        }
    }
    for index in signal_at.into_values() {
        signals[index].mux_values.sort();
        signals[index].mux_values.dedup();
    }
    for index in selector_at.into_values() {
        nested_selectors[index].mux_values.sort();
    }
}

/// Convert a list of values to ranges (e.g., [0,1,2,5,6] -> [(0,2), (5,6)])
pub(super) fn values_to_ranges(values: &[u64]) -> Vec<(u64, u64)> {
    if values.is_empty() {
        return vec![];
    }

    let mut sorted: Vec<u64> = values.to_vec();
    sorted.sort();
    sorted.dedup();

    let mut ranges = Vec::new();
    let mut start = sorted[0];
    let mut end = sorted[0];

    for &v in &sorted[1..] {
        if v == end + 1 {
            end = v;
        } else {
            ranges.push((start, end));
            start = v;
            end = v;
        }
    }
    ranges.push((start, end));

    ranges
}

/// Generate SG_MUL_VAL_ line for a signal
fn render_sg_mul_val(
    message_id: u32,
    signal_name: &str,
    multiplexor_name: &str,
    values: &[u64],
) -> String {
    let ranges = values_to_ranges(values);
    let range_str: Vec<String> = ranges
        .iter()
        .map(|(start, end)| format!("{}-{}", start, end))
        .collect();

    format!(
        "SG_MUL_VAL_ {} {} {} {};\n",
        message_id,
        signal_name,
        multiplexor_name,
        range_str.join(", ")
    )
}

/// Mux export mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MuxExportMode {
    /// Legacy mode: nested selectors as one combined selector, or as `Extended`
    /// for a frame no combined selector describes
    Flattened,
    /// Extended mode: use SG_MUL_VAL_ with proper mNM notation
    #[default]
    Extended,
}

/// Main export function: convert TOML catalogue to DBC string
#[allow(dead_code)]
pub fn render_catalogue_as_dbc(
    toml_content: &str,
    default_receiver: &str,
) -> Result<String, DocumentError> {
    render_catalogue_as_dbc_with_mode(toml_content, default_receiver, MuxExportMode::default())
}

/// Export with explicit mux mode selection
pub fn render_catalogue_as_dbc_with_mode(
    toml_content: &str,
    default_receiver: &str,
    mux_mode: MuxExportMode,
) -> Result<String, DocumentError> {
    let parsed: toml::Value = toml::from_str(toml_content)?;
    UnsupportedFormat::check(parsed.get("meta"))?;
    render(&parsed, default_receiver, mux_mode).map_err(DocumentError::Refused)
}

fn render(
    parsed: &toml::Value,
    default_receiver: &str,
    mux_mode: MuxExportMode,
) -> Result<String, String> {
    let table = parsed.as_table().ok_or("Catalogue must be a TOML table")?;

    let can_config = parse_can_config(parsed);
    let default_endianness =
        EffectiveDefaults::of(can_config.as_ref(), None, None, None).can_byte_order;

    let mut val_lines: Vec<String> = Vec::new();
    let mut sg_mul_val_lines: Vec<String> = Vec::new();
    let mut comment_lines: Vec<String> = Vec::new();

    // Get CAN frames
    let can_frames = table.get("frame").and_then(|f| f.get("can"));

    // Collect unique nodes (transmitters and receivers) - use owned Strings
    let mut nodes_set: HashSet<String> = HashSet::new();
    nodes_set.insert(dbc_identifier(default_receiver));

    // Parse all frames first, each resolved against the frame it names
    let mut frames: Vec<(u32, u32, CanFrameDoc)> = Vec::new();

    if let Some(can_frames) = can_frames
        && let Some(can_table) = can_frames.as_table()
    {
        for (id_str, frame_value) in can_table {
            if id_str != "config"
                && let Some(mut frame) = CanFrameDoc::from_toml(frame_value)
            {
                let frame_id = parse_id(id_str)
                    .ok_or_else(|| format!("CAN frame key \"{id_str}\" is not a frame id"))?;
                if frame_id > MAX_EXTENDED_ID {
                    return Err(format!(
                        "CAN frame key \"{id_str}\" is over 0x1FFFFFFF, the highest 29-bit id"
                    ));
                }
                let extended = is_extended_frame(frame_id, frame_value, can_config.as_ref());
                let message_id = if extended {
                    frame_id | EXTENDED_ID_FLAG
                } else {
                    frame_id
                };

                let named_by = |key| {
                    let id = frame_value.get(key).and_then(id_ref_to_string)?;
                    find_source_frame(&id, id_str, extended, can_frames, can_config.as_ref())
                        .and_then(|(_, body)| CanFrameDoc::from_toml(body))
                };

                // Handle mirror_of: merge signals from primary frame
                if let Some(primary) = named_by("mirror_of") {
                    // Build map of mirror signals by bit position for override lookup
                    let mirror_by_position: HashMap<(i32, i32), SignalDoc> = frame
                        .signals
                        .iter()
                        .map(|s| ((s.start_bit, s.bit_length), s.clone()))
                        .collect();

                    // Start with primary signals, override by bit position
                    let mut merged: Vec<SignalDoc> = primary
                        .signals
                        .iter()
                        .map(|ps| {
                            let key = (ps.start_bit, ps.bit_length);
                            mirror_by_position
                                .get(&key)
                                .cloned()
                                .unwrap_or_else(|| ps.clone())
                        })
                        .collect();

                    // Add mirror signals at new positions
                    let primary_positions: HashSet<(i32, i32)> = primary
                        .signals
                        .iter()
                        .map(|s| (s.start_bit, s.bit_length))
                        .collect();
                    for ms in &frame.signals {
                        if !primary_positions.contains(&(ms.start_bit, ms.bit_length)) {
                            merged.push(ms.clone());
                        }
                    }
                    frame.signals = merged;

                    // Inherit mux if not locally defined
                    if frame.mux.is_none() && primary.mux.is_some() {
                        frame.mux = primary.mux.clone();
                    }
                }

                if let Some(SignalDoc { name, .. }) = frame.swapped_signal() {
                    return Err(format!(
                        "Signal \"{name}\" of CAN frame \"{id_str}\" has a little word_order, and a DBC can't say that its 16-bit words are swapped"
                    ));
                }

                // A frame that is also a copy takes its metadata from that source alone
                let copies = frame_value.get("copy").and_then(id_ref_to_string).is_some();
                if let Some(source) = named_by(if copies { "copy" } else { "mirror_of" }) {
                    frame.length = frame.length.or(source.length);
                    frame.transmitter = frame.transmitter.or(source.transmitter);
                }

                // Collect transmitters
                if let Some(tx) = &frame.transmitter {
                    nodes_set.insert(dbc_identifier(tx));
                }
                // Collect receivers from signals
                for signal in &frame.signals {
                    if let Some(rx) = &signal.receiver {
                        nodes_set.insert(dbc_identifier(rx));
                    }
                }
                if let Some(mux) = &frame.mux {
                    mux_receivers(mux, &mut nodes_set);
                }

                frames.push((frame_id, message_id, frame));
            }
        }
        if let Some((first, key)) = repeated_can_keys(can_table, can_config.as_ref()).next() {
            return Err(format!(
                "CAN frame keys \"{first}\" and \"{key}\" are the same frame"
            ));
        }
    }

    // Sort frames by ID
    frames.sort_by_key(|(id, _, _)| *id);

    let mut nodes: Vec<&str> = nodes_set.iter().map(|s| s.as_str()).collect();
    nodes.sort();

    let mut out = render_header(&nodes);

    for (frame_id, message_id, frame) in &frames {
        let dlc = dlc_from_usage(frame);
        let default_name = format!("MSG_{:03X}", frame_id);
        let name = dbc_identifier(frame.name.as_deref().unwrap_or(&default_name));
        let transmitter = dbc_identifier(frame.transmitter.as_deref().unwrap_or("Vector__XXX"));

        out.push_str(&format!(
            "BO_ {} {}: {} {}\n",
            message_id, name, dlc, transmitter
        ));

        // Collect frame comment
        if let Some(notes) = &frame.notes {
            comment_lines.push(format!(
                "CM_ BO_ {} \"{}\";\n",
                message_id,
                escape_dbc(notes)
            ));
        }

        // Plain signals
        let mut sorted_signals: Vec<_> = frame.signals.iter().collect();
        sorted_signals.sort_by_key(|s| s.start_bit);

        let mut names = SignalNames::new(&frame.signals, frame.mux.as_ref());
        for signal in sorted_signals {
            let signal = &SignalDoc {
                name: names.plain(&signal.name),
                ..signal.clone()
            };
            out.push_str(&render_signal(
                signal,
                None,
                default_receiver,
                default_endianness,
            ));
            if let Some(val_line) = render_enum_vals(*message_id, signal) {
                val_lines.push(val_line);
            }
            // Collect signal comment
            if let Some(notes) = &signal.notes {
                comment_lines.push(format!(
                    "CM_ SG_ {} {} \"{}\";\n",
                    message_id,
                    signal.name,
                    escape_dbc(notes)
                ));
            }
        }

        // Mux handling
        if let Some(mux) = &frame.mux {
            let flattened = match mux_mode {
                MuxExportMode::Flattened => flatten_mux(mux, default_endianness),
                MuxExportMode::Extended => None,
            };
            if let Some(flattened) = flattened {
                render_mux_flattened(
                    &mut out,
                    &mut val_lines,
                    &mut comment_lines,
                    *message_id,
                    mux,
                    flattened,
                    &mut names,
                    default_receiver,
                    default_endianness,
                );
            } else {
                render_mux_extended(
                    &mut out,
                    &mut val_lines,
                    &mut sg_mul_val_lines,
                    &mut comment_lines,
                    *message_id,
                    &mut names,
                    mux,
                    default_receiver,
                    default_endianness,
                );
            }
        }

        out.push('\n');
    }

    // Append VAL_ lines
    if !val_lines.is_empty() {
        for line in val_lines {
            out.push_str(&line);
        }
        out.push('\n');
    }

    // Append SG_MUL_VAL_ lines (only for extended mode)
    if !sg_mul_val_lines.is_empty() {
        for line in sg_mul_val_lines {
            out.push_str(&line);
        }
        out.push('\n');
    }

    // Append CM_ lines (comments)
    if !comment_lines.is_empty() {
        for line in comment_lines {
            out.push_str(&line);
        }
        out.push('\n');
    }

    Ok(out)
}

/// Render mux as one combined selector (legacy mode)
fn render_mux_flattened(
    out: &mut String,
    val_lines: &mut Vec<String>,
    comment_lines: &mut Vec<String>,
    message_id: u32,
    mux: &MuxDoc,
    flattened: FlattenedMux,
    names: &mut SignalNames,
    default_receiver: &str,
    default_endianness: Endianness,
) {
    // Create synthetic selector signal
    let selector = SignalDoc {
        name: names.plain(mux.name.as_deref().unwrap_or("MUX")),
        start_bit: mux.start_bit,
        bit_length: flattened.bit_length,
        factor: Some(1.0),
        offset: Some(0.0),
        unit: None,
        signed: Some(false),
        endianness: None,
        word_order: None,
        min: None,
        max: None,
        enum_map: None,
        receiver: None,
        notes: None,
    };
    out.push_str(&render_signal(
        &selector,
        Some("M"),
        default_receiver,
        default_endianness,
    ));

    let mut signals = flattened.signals;
    signals.sort_by_key(|(value, signal)| (*value, signal.start_bit));
    for (_, signal) in &mut signals {
        signal.name = names.plain(&signal.name);
    }

    for (value, signal) in &signals {
        let mtag = format!("m{value}");
        out.push_str(&render_signal(
            signal,
            Some(&mtag),
            default_receiver,
            default_endianness,
        ));
        if let Some(val_line) = render_enum_vals(message_id, signal) {
            val_lines.push(val_line);
        }
        // Collect signal comment
        if let Some(notes) = &signal.notes {
            comment_lines.push(format!(
                "CM_ SG_ {} {} \"{}\";\n",
                message_id,
                signal.name,
                escape_dbc(notes)
            ));
        }
    }
}

/// Render mux using extended multiplexing (SG_MUL_VAL_ with mNM notation)
fn render_mux_extended(
    out: &mut String,
    val_lines: &mut Vec<String>,
    sg_mul_val_lines: &mut Vec<String>,
    comment_lines: &mut Vec<String>,
    message_id: u32,
    names: &mut SignalNames,
    mux: &MuxDoc,
    default_receiver: &str,
    default_endianness: Endianness,
) {
    let root_selector_name = match &mux.name {
        Some(name) => names.claim(name, "_M"),
        None => names.derive("MUX", ""),
    };

    // Collect all extended mux info
    let mut ext_signals: Vec<ExtendedMuxSignal> = Vec::new();
    let mut nested_selectors: Vec<ExtendedMuxSelector> = Vec::new();
    collect_extended_mux_info(
        mux,
        &root_selector_name,
        default_endianness,
        names,
        &mut ext_signals,
        &mut nested_selectors,
    );

    // Create root selector signal (M)
    let root_selector = SignalDoc {
        name: root_selector_name.clone(),
        start_bit: mux.start_bit,
        bit_length: mux.bit_length,
        factor: Some(1.0),
        offset: Some(0.0),
        unit: None,
        signed: Some(false),
        endianness: None,
        word_order: None,
        min: None,
        max: None,
        enum_map: None,
        receiver: None,
        notes: None,
    };
    out.push_str(&render_signal(
        &root_selector,
        Some("M"),
        default_receiver,
        default_endianness,
    ));

    // Output nested selectors with mNM notation (multiplexed AND multiplexor)
    for nested in &nested_selectors {
        let nested_selector = SignalDoc {
            name: nested.name.clone(),
            start_bit: nested.start_bit,
            bit_length: nested.bit_length,
            factor: Some(1.0),
            offset: Some(0.0),
            unit: None,
            signed: Some(false),
            endianness: None,
            word_order: None,
            min: None,
            max: None,
            enum_map: None,
            receiver: None,
            notes: None,
        };

        // Use first mux value for the signal definition tag
        // The full range will be in SG_MUL_VAL_
        let first_val = nested.mux_values.first().copied().unwrap_or(0);
        let mtag = format!("m{}M", first_val);
        out.push_str(&render_signal(
            &nested_selector,
            Some(&mtag),
            default_receiver,
            default_endianness,
        ));

        // Add SG_MUL_VAL_ entry for this nested selector
        sg_mul_val_lines.push(render_sg_mul_val(
            message_id,
            &nested.name,
            &nested.parent_multiplexor,
            &nested.mux_values,
        ));
    }

    // Sort signals by multiplexor name, then mux value, then start_bit
    let mut sorted_signals: Vec<_> = ext_signals.iter().collect();
    sorted_signals.sort_by(|a, b| {
        a.multiplexor_name
            .cmp(&b.multiplexor_name)
            .then_with(|| {
                let a_first = a.mux_values.first().copied().unwrap_or(0);
                let b_first = b.mux_values.first().copied().unwrap_or(0);
                a_first.cmp(&b_first)
            })
            .then(a.signal.start_bit.cmp(&b.signal.start_bit))
    });

    // Output multiplexed signals
    for ext_sig in sorted_signals {
        // Use first mux value for the signal definition tag
        let first_val = ext_sig.mux_values.first().copied().unwrap_or(0);
        let mtag = format!("m{}", first_val);

        out.push_str(&render_signal(
            &ext_sig.signal,
            Some(&mtag),
            default_receiver,
            default_endianness,
        ));

        if let Some(val_line) = render_enum_vals(message_id, &ext_sig.signal) {
            val_lines.push(val_line);
        }

        // Collect signal comment
        if let Some(notes) = &ext_sig.signal.notes {
            comment_lines.push(format!(
                "CM_ SG_ {} {} \"{}\";\n",
                message_id,
                ext_sig.signal.name,
                escape_dbc(notes)
            ));
        }

        // Add SG_MUL_VAL_ entry if:
        // 1. Signal has multiple mux values, OR
        // 2. Signal's multiplexor is a nested selector (not the root)
        let needs_sg_mul_val =
            ext_sig.mux_values.len() > 1 || ext_sig.multiplexor_name != root_selector_name;

        if needs_sg_mul_val {
            sg_mul_val_lines.push(render_sg_mul_val(
                message_id,
                &ext_sig.signal.name,
                &ext_sig.multiplexor_name,
                &ext_sig.mux_values,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use can_dbc::MultiplexIndicator;

    #[test]
    fn test_dbc_start_bit_little() {
        // Intel/little-endian: no conversion
        assert_eq!(dbc_start_bit(0, 8, '1'), 0);
        assert_eq!(dbc_start_bit(8, 16, '1'), 8);
    }

    #[test]
    fn test_dbc_start_bit_big() {
        // Motorola/big-endian: 8*B + (7 - b)
        assert_eq!(dbc_start_bit(0, 8, '0'), 7); // B=0, b=0 -> 7
        assert_eq!(dbc_start_bit(8, 8, '0'), 15); // B=1, b=0 -> 15
    }

    #[test]
    fn test_raw_min_max_unsigned() {
        assert_eq!(raw_min_max(8, false), (0, 255));
        assert_eq!(raw_min_max(16, false), (0, 65535));
    }

    #[test]
    fn test_raw_min_max_signed() {
        assert_eq!(raw_min_max(8, true), (-128, 127));
        assert_eq!(raw_min_max(16, true), (-32768, 32767));
    }

    #[test]
    fn a_wide_signal_exports_its_exact_range() {
        for (bit_length, keys, range) in [
            (64, "", "[0|18446744073709551615]"),
            (56, "", "[0|72057594037927935]"),
            (
                64,
                "signed = true",
                "[-9223372036854775808|9223372036854775807]",
            ),
            (
                63,
                "signed = true",
                "[-4611686018427387904|4611686018427387903]",
            ),
            (64, "factor = 0.5\noffset = 1", "[1|9223372036854775808.5]"),
            (8, "factor = 0.1\noffset = -40", "[-40|-14.5]"),
            (8, "factor = -1", "[-255|0]"),
        ] {
            let toml = format!(
                "[frame.can.0x100]\nlength = 8\n[[ frame.can.0x100.signals ]]\n\
                 name = \"V\"\nstart_bit = 0\nbit_length = {bit_length}\n{keys}\n"
            );
            let dbc = render_catalogue_as_dbc(&toml, "Vector__XXX").unwrap();
            assert!(
                dbc.contains(&format!(" {range} ")),
                "{bit_length} {keys}\n{dbc}"
            );
        }
    }

    #[test]
    fn test_simple_catalogue_export() {
        let toml = r#"
[meta]
name = "Test"
version = 1
default_endianness = "little"

[frame.can."0x100"]
length = 8
transmitter = "ECU1"
signal = [
    { name = "Speed", start_bit = 0, bit_length = 16 },
    { name = "RPM", start_bit = 16, bit_length = 16 },
]
"#;
        let result = render_catalogue_as_dbc(toml, "Vector__XXX").unwrap();
        assert!(result.contains("BO_ 256 MSG_100: 8 ECU1"));
        assert!(result.contains("SG_ Speed"));
        assert!(result.contains("SG_ RPM"));
    }

    #[test]
    fn test_values_to_ranges() {
        // Single value
        assert_eq!(values_to_ranges(&[5]), vec![(5, 5)]);
        // Consecutive values become a range
        assert_eq!(values_to_ranges(&[0, 1, 2]), vec![(0, 2)]);
        // Non-consecutive values
        assert_eq!(values_to_ranges(&[0, 1, 2, 5, 6]), vec![(0, 2), (5, 6)]);
        // Unsorted input
        assert_eq!(values_to_ranges(&[5, 0, 1, 6, 2]), vec![(0, 2), (5, 6)]);
        // Empty
        assert_eq!(values_to_ranges(&[]), vec![]);
    }

    #[test]
    fn test_nested_mux_extended_export() {
        // Test catalogue with nested mux (S0 -> S1 -> signals)
        let toml = r#"
[meta]
name = "NestedMuxTest"
version = 1
default_endianness = "little"

[frame.can."0x200"]
length = 8
transmitter = "ECU1"

[frame.can."0x200".mux]
name = "S0"
start_bit = 0
bit_length = 4

[frame.can."0x200".mux."0"]
signals = [
    { name = "Signal_A", start_bit = 16, bit_length = 8 },
]

[frame.can."0x200".mux."0".mux]
name = "S1"
start_bit = 4
bit_length = 4

[frame.can."0x200".mux."0".mux."1"]
signals = [
    { name = "Signal_B", start_bit = 24, bit_length = 8 },
]

[frame.can."0x200".mux."0".mux."2"]
signals = [
    { name = "Signal_C", start_bit = 24, bit_length = 8 },
]

[frame.can."0x200".mux."1"]
signals = [
    { name = "Signal_D", start_bit = 16, bit_length = 16 },
]
"#;
        let result =
            render_catalogue_as_dbc_with_mode(toml, "Vector__XXX", MuxExportMode::Extended)
                .unwrap();

        // Should have root multiplexor S0 with M tag
        assert!(result.contains("SG_ S0 M :"), "Missing root multiplexor S0");

        // Should have nested multiplexor S1 with mNM tag (multiplexed AND multiplexor)
        assert!(
            result.contains("SG_ S1 m0M :"),
            "Missing nested multiplexor S1 with m0M"
        );

        // Should have SG_MUL_VAL_ entries
        assert!(
            result.contains("SG_MUL_VAL_"),
            "Missing SG_MUL_VAL_ section"
        );

        // S1 depends on S0
        assert!(
            result.contains("SG_MUL_VAL_ 512 S1 S0 0-0;"),
            "Missing SG_MUL_VAL_ for S1 -> S0"
        );

        // Signal_B and Signal_C depend on S1
        assert!(
            result.contains("SG_MUL_VAL_ 512 Signal_B S1 1-1;"),
            "Missing SG_MUL_VAL_ for Signal_B -> S1"
        );
        assert!(
            result.contains("SG_MUL_VAL_ 512 Signal_C S1 2-2;"),
            "Missing SG_MUL_VAL_ for Signal_C -> S1"
        );
    }

    #[test]
    fn test_nested_mux_flattened_export() {
        // Same catalogue but with flattened mode
        let toml = r#"
[meta]
name = "NestedMuxTest"
version = 1
default_endianness = "little"

[frame.can."0x200"]
length = 8
transmitter = "ECU1"

[frame.can."0x200".mux]
name = "MUX"
start_bit = 0
bit_length = 4

[frame.can."0x200".mux."0".mux]
name = "SUB"
start_bit = 4
bit_length = 4

[frame.can."0x200".mux."0".mux."1"]
signals = [
    { name = "Signal_B", start_bit = 24, bit_length = 8 },
]
"#;
        let result =
            render_catalogue_as_dbc_with_mode(toml, "Vector__XXX", MuxExportMode::Flattened)
                .unwrap();

        // Should have single multiplexor with combined bit length
        assert!(
            result.contains("SG_ MUX M :"),
            "Missing flattened multiplexor"
        );

        // Should NOT have SG_MUL_VAL_ entries (note: NS_ section lists SG_MUL_VAL_ as a keyword)
        assert!(
            !result.contains("SG_MUL_VAL_ 512"),
            "Flattened mode should not have SG_MUL_VAL_ entries"
        );

        // Little-endian, the nested selector's bits are the high ones: (1 << 4) | 0
        assert!(
            result.contains("Signal_B m16 :"),
            "Missing Signal_B with composite mux value"
        );
    }

    fn dbc_mux_applies(dbc: &can_dbc::Dbc, name: &str, bytes: &[u8]) -> bool {
        let signals = &dbc.messages[0].signals;
        let named = |name: &str| signals.iter().find(|s| s.name == name).unwrap();
        let value = match named(name).multiplexer_indicator {
            MultiplexIndicator::Plain | MultiplexIndicator::Multiplexor => return true,
            MultiplexIndicator::MultiplexedSignal(value)
            | MultiplexIndicator::MultiplexorAndMultiplexedSignal(value) => value,
        };
        let extended = dbc
            .extended_multiplex
            .iter()
            .find(|e| e.signal_name == name);
        let (selector, ranges) = match extended {
            Some(e) => (
                named(&e.multiplexor_signal_name),
                (e.mappings.iter())
                    .map(|m| (m.min_value, m.max_value))
                    .collect(),
            ),
            None => (
                (signals.iter())
                    .find(|s| s.multiplexer_indicator == MultiplexIndicator::Multiplexor)
                    .unwrap(),
                vec![(value, value)],
            ),
        };
        let read = dbc_value(selector, bytes) as u64;
        ranges
            .iter()
            .any(|(min, max)| (*min..=*max).contains(&read))
            && dbc_mux_applies(dbc, &selector.name, bytes)
    }

    fn dbc_value(signal: &can_dbc::Signal, bytes: &[u8]) -> f64 {
        let start = signal.start_bit as i32;
        let (start, order) = match signal.byte_order {
            can_dbc::ByteOrder::LittleEndian => (start, Endianness::Little),
            can_dbc::ByteOrder::BigEndian => (dbc_start_bit(start, 0, '0'), Endianness::Big),
        };
        let signed = signal.value_type == can_dbc::ValueType::Signed;
        let raw = wslib_bits::extract_bits(bytes, start as u32, signal.size as u32, order, signed);
        raw * signal.factor + signal.offset
    }

    fn decoded_values(catalogue: &crate::Catalogue, bytes: &[u8]) -> Vec<(String, f64)> {
        let frame = catalogue.frame(0x100).unwrap();
        let mut decoded: Vec<_> = (crate::decode::decode_frame(catalogue, frame, bytes).signals)
            .into_iter()
            .map(|s| (s.name, s.scaled))
            .collect();
        decoded.sort_by(|a, b| a.partial_cmp(b).unwrap());
        decoded
    }

    /// The catalogue's name for an exported signal: its own, or the one it was
    /// shortened or extended from.
    fn authored_name(exported: &str, authored: &[(String, f64)]) -> String {
        let base = exported
            .rsplit_once("_m")
            .map_or(exported, |(base, _)| base);
        let named = |matches: &dyn Fn(&str) -> bool| authored.iter().find(|(n, _)| matches(n));
        named(&|n| n == exported)
            .or_else(|| named(&|n| n == base))
            .or_else(|| named(&|n| n.starts_with(base)))
            .map_or(exported, |(name, _)| name)
            .to_string()
    }

    fn assert_dbc_selects_what_decodes(mux: &str, order: &str, mode: MuxExportMode) -> String {
        let toml = format!(
            "[meta]\nname = \"x\"\n[meta.can]\ndefault_byte_order = \"{order}\"\n\
             [frame.can.0x100]\nlength = 8\n{mux}"
        );
        let catalogue = crate::Catalogue::parse(&toml).unwrap();
        let text = render_catalogue_as_dbc_with_mode(&toml, "Vector__XXX", mode).unwrap();
        let dbc = can_dbc::Dbc::try_from(text.as_str()).unwrap();
        let imported = crate::dbc::convert_dbc_to_toml(&text).unwrap();
        let reimported = crate::Catalogue::parse(&imported).unwrap();
        for head in (0..=u16::MAX).step_by(7) {
            let mut bytes = [0, 0, 0x81, 0x32, 0xC4, 0x57, 0x96, 0xEB];
            bytes[..2].copy_from_slice(&head.to_le_bytes());
            let context = || format!("{order} {mode:?} {:02X?}\n{text}", &bytes[..2]);

            let decoded = decoded_values(&catalogue, &bytes);
            let mut selected: Vec<_> = (dbc.messages[0].signals.iter())
                .filter(|s| s.name.starts_with("Sig") && dbc_mux_applies(&dbc, &s.name, &bytes))
                .map(|s| (s.name.clone(), dbc_value(s, &bytes)))
                .collect();
            selected.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let read_again = decoded_values(&reimported, &bytes);
            assert_eq!(
                read_again,
                selected,
                "re-imported {}\n{imported}",
                context()
            );

            for (name, _) in &mut selected {
                *name = authored_name(name, &decoded);
            }
            selected.sort_by(|a, b| a.partial_cmp(b).unwrap());
            assert_eq!(selected, decoded, "{}", context());
        }
        text
    }

    fn mux_table(path: &str, start_bit: u8, bit_length: u8) -> String {
        let name = path.replace(|c: char| !c.is_ascii_alphanumeric(), "_");
        format!(
            "[frame.can.0x100.{path}]\nname = \"{name}\"\n\
             start_bit = {start_bit}\nbit_length = {bit_length}\n"
        )
    }

    fn case_signal(case: &str, name: &str) -> String {
        format!(
            "[[ frame.can.0x100.{case}.signals ]]\n\
             name = \"Sig{name}\"\nstart_bit = 32\nbit_length = 8\n"
        )
    }

    fn signal_at(owner: &str, name: &str, start_bit: u8, keys: &str) -> String {
        format!(
            "[[ frame.can.0x100{owner}.signals ]]\n\
             name = \"{name}\"\nstart_bit = {start_bit}\nbit_length = 8\n{keys}\n"
        )
    }

    fn named_mux(path: &str, name: &str, start_bit: u8) -> String {
        format!(
            "[frame.can.0x100.{path}]\nname = \"{name}\"\n\
             start_bit = {start_bit}\nbit_length = 4\n"
        )
    }

    #[test]
    fn mux_signals_that_only_share_a_name_are_exported_apart() {
        let root = named_mux("mux", "S", 0);
        let long = "Sig_a_name_of_thirty_two_letters";
        let nested = |case: u8, name: &str, start: u8, signal: &str, at: u8| {
            named_mux(&format!("mux.{case}.mux"), name, start)
                + &signal_at(&format!(".mux.{case}.mux.1"), signal, at, "")
        };
        for (why, mux, names) in [
            (
                "different bits",
                signal_at(".mux.1", "SigV", 16, "") + &signal_at(".mux.2", "SigV", 24, ""),
                &["SigV m1", "SigV_m2 m2"][..],
            ),
            (
                "a different scale",
                signal_at(".mux.1", "SigV", 16, "")
                    + &signal_at(".mux.\"2-3\"", "SigV", 16, "factor = 2"),
                &["SigV m1", "SigV_m2 m2"],
            ),
            (
                "one signal in two cases",
                signal_at(".mux.1", "SigV", 16, "notes = \"one\"")
                    + &signal_at(
                        ".mux.2",
                        "SigV",
                        16,
                        "factor = 1\nsigned = false\nreceiver = \"R\"",
                    ),
                &["SigV m1"],
            ),
            (
                "the third is the first again",
                signal_at(".mux.1", "SigV", 16, "")
                    + &signal_at(".mux.2", "SigV", 24, "")
                    + &signal_at(".mux.3", "SigV", 16, ""),
                &["SigV m1", "SigV_m2 m2"],
            ),
            (
                "nested selectors in different places",
                nested(1, "N", 4, "SigA", 16) + &nested(2, "N", 8, "SigB", 24),
                &["N m1M", "N_m2 m2M", "SigA m1", "SigB m1"],
            ),
            (
                "nested selectors in one place that select differently",
                nested(1, "N", 4, "SigA", 16) + &nested(2, "N", 4, "SigB", 24),
                &["N m1M", "N_m2 m2M", "SigA m1", "SigB m1"],
            ),
            (
                "one nested selector in two cases",
                nested(1, "N", 4, "SigA", 16) + &nested(2, "N", 4, "SigA", 16),
                &["N m1M", "SigA m1"],
            ),
            (
                "one value under two selectors, twice over",
                nested(1, "N", 4, "SigA", 16)
                    + &nested(2, "P", 4, "SigA", 24)
                    + &nested(3, "Q", 4, "SigA", 32),
                &["SigA m1", "SigA_m1 m1", "SigA_m1_2 m1"],
            ),
            (
                "a plain signal",
                signal_at("", "SigV", 40, "") + &signal_at(".mux.2", "SigV", 24, ""),
                &["SigV", "SigV_m2 m2"],
            ),
            (
                "a name the catalogue has",
                signal_at(".mux.1", "SigV", 16, "")
                    + &signal_at(".mux.2", "SigV", 24, "")
                    + &signal_at(".mux.3", "SigV_m2", 32, ""),
                &["SigV m1", "SigV_m2_2 m2", "SigV_m2 m3"],
            ),
            (
                "a name of 32 characters",
                signal_at(".mux.1", long, 16, "") + &signal_at(".mux.12", long, 24, ""),
                &[
                    "Sig_a_name_of_thirty_two_letters m1",
                    "Sig_a_name_of_thirty_two_let_m12 m12",
                ],
            ),
        ] {
            for order in ["little", "big"] {
                let mux = format!("{root}{mux}");
                let dbc = assert_dbc_selects_what_decodes(&mux, order, MuxExportMode::Extended);
                for name in names {
                    assert!(
                        dbc.contains(&format!(" SG_ {name} : ")),
                        "{why}: {name}\n{dbc}"
                    );
                }
                let kinds = names.iter().filter(|n| n.starts_with("Sig")).count();
                assert_eq!(dbc.matches(" SG_ Sig").count(), kinds, "{why}\n{dbc}");
            }
        }
    }

    #[test]
    fn what_names_a_renamed_mux_signal_follows_it() {
        let toml = "[meta]\nname = \"x\"\n[frame.can.0x100]\nlength = 8\n".to_string()
            + &signal_at("", "S", 40, "")
            + &named_mux("mux", "S", 0)
            + &named_mux("mux.1.mux", "N", 4)
            + &named_mux("mux.2.mux", "N", 8)
            + &signal_at(".mux.1.mux.1", "V", 16, "enum = { 1 = \"One\" }")
            + &signal_at(
                ".mux.2.mux.\"3-4\"",
                "V",
                24,
                "notes = \"Second\"\nenum = { 2 = \"Two\" }",
            );
        let dbc = render_catalogue_as_dbc(&toml, "Vector__XXX").unwrap();
        for line in [
            "  SG_ S : 40|8@1+",
            "  SG_ S_M M : 0|4@1+",
            "SG_MUL_VAL_ 256 N S_M 1-1;",
            "SG_MUL_VAL_ 256 N_m2 S_M 2-2;",
            "SG_MUL_VAL_ 256 V N 1-1;",
            "SG_MUL_VAL_ 256 V_m3 N_m2 3-4;",
            "VAL_ 256 V 1 \"One\" ;",
            "VAL_ 256 V_m3 2 \"Two\" ;",
            "CM_ SG_ 256 V_m3 \"Second\";",
        ] {
            assert!(dbc.lines().any(|l| l.starts_with(line)), "{line}\n{dbc}");
        }
        for _ in 0..8 {
            assert_eq!(render_catalogue_as_dbc(&toml, "Vector__XXX").unwrap(), dbc);
        }
    }

    #[test]
    fn a_combined_selector_reads_the_tag_of_the_case_that_decodes() {
        let two_deep = [
            mux_table("mux", 0, 3),
            mux_table("mux.1.mux", 3, 5),
            case_signal("mux.1.mux.2", "A"),
            case_signal("mux.1.mux.9", "B"),
            mux_table("mux.5.mux", 3, 5),
            case_signal("mux.5.mux.2", "C"),
        ];
        let three_deep = [
            mux_table("mux", 0, 2),
            mux_table("mux.1.mux", 2, 3),
            mux_table("mux.1.mux.4.mux", 5, 4),
            case_signal("mux.1.mux.4.mux.3", "A"),
            case_signal("mux.1.mux.4.mux.12", "B"),
        ];
        for order in ["big", "little"] {
            for mux in [two_deep.concat(), three_deep.concat()] {
                let dbc = assert_dbc_selects_what_decodes(&mux, order, MuxExportMode::Flattened);
                assert!(!dbc.contains("SG_MUL_VAL_ 256"), "{dbc}");
            }
        }
    }

    #[test]
    fn a_digit_led_name_exports_with_an_underscore() {
        let frame = "[meta]\nname = \"x\"\n[frame.can.0x100]\nname = \"70d_Frame\"\n\
                     transmitter = \"1Tx\"\nlength = 8\n";
        let toml = frame.to_string()
            + &signal_at(
                "",
                "70d_x",
                0,
                "receiver = \"2Rx\"\nnotes = \"Lead\"\nenum = { 1 = \"One\" }",
            )
            + &signal_at("", "_70d_x", 8, "")
            + &named_mux("mux", "9Sel", 16)
            + &signal_at(".mux.1", "70d_y", 24, "enum = { 2 = \"Two\" }")
            + &signal_at(".mux.2", "70d_y", 32, "notes = \"Second\"")
            + &named_mux("mux.3.mux", "4Sub", 20)
            + &signal_at(".mux.3.mux.1", "5Leaf", 40, "");
        let dbc = render_catalogue_as_dbc(&toml, "0Default").unwrap();
        for line in [
            "BU_: _0Default _1Tx _2Rx",
            "BO_ 256 _70d_Frame: 8 _1Tx",
            "  SG_ _70d_x_2 : 0|8@1+ (1,0) [0|255] \"\" _2Rx",
            "  SG_ _70d_x : 8|8@1+",
            "  SG_ _9Sel M : 16|4@1+",
            "  SG_ _4Sub m3M : 20|4@1+",
            "  SG_ _70d_y m1 : 24|8@1+ (1,0) [0|255] \"\" _0Default",
            "  SG_ _70d_y_m2 m2 : 32|8@1+",
            "  SG_ _5Leaf m1 : 40|8@1+",
            "SG_MUL_VAL_ 256 _4Sub _9Sel 3-3;",
            "SG_MUL_VAL_ 256 _5Leaf _4Sub 1-1;",
            "VAL_ 256 _70d_x_2 1 \"One\" ;",
            "VAL_ 256 _70d_y 2 \"Two\" ;",
            "CM_ SG_ 256 _70d_x_2 \"Lead\";",
            "CM_ SG_ 256 _70d_y_m2 \"Second\";",
        ] {
            assert!(dbc.lines().any(|l| l.starts_with(line)), "{line}\n{dbc}");
        }
        crate::dbc::convert_dbc_to_toml(&dbc).unwrap();

        let flat =
            frame.to_string() + &named_mux("mux", "9Sel", 0) + &signal_at(".mux.1", "70d_z", 8, "");
        let dbc = render_catalogue_as_dbc_with_mode(&flat, "Rx", MuxExportMode::Flattened).unwrap();
        for line in ["  SG_ _9Sel M : 0|4@1+", "  SG_ _70d_z m1 : 8|8@1+"] {
            assert!(dbc.lines().any(|l| l.starts_with(line)), "{line}\n{dbc}");
        }
        crate::dbc::convert_dbc_to_toml(&dbc).unwrap();
    }

    #[test]
    fn a_character_a_dbc_identifier_cannot_hold_exports_as_an_underscore() {
        let toml = "[meta]\nname = \"x\"\n[frame.can.0x100]\nname = \"OBD Request (Broadcast)\"\n\
                    transmitter = \"Tx-Node.1\"\nlength = 8\n"
            .to_string()
            + &signal_at(
                "",
                "s p (x)",
                0,
                "receiver = \"Rx Node\"\nnotes = \"Lead\"\nenum = { 1 = \"One\" }",
            )
            + &signal_at("", "a b", 8, "")
            + &signal_at("", "a_b", 16, "")
            + &named_mux("mux", "Sel-1", 24)
            + &signal_at(
                ".mux.1",
                "Ünïcode",
                32,
                "receiver = \"Ünï Rx\"\nnotes = \"Two\"",
            )
            + &named_mux("mux.2.mux", "Sub.Sel", 28)
            + &signal_at(".mux.2.mux.1", "OBD-Leaf", 40, "");
        let dbc = render_catalogue_as_dbc(&toml, "Default Rx").unwrap();
        for line in [
            "BU_: Default_Rx Rx_Node Tx_Node_1 _n__Rx",
            "BO_ 256 OBD_Request__Broadcast_: 8 Tx_Node_1",
            "  SG_ s_p__x_ : 0|8@1+ (1,0) [0|255] \"\" Rx_Node",
            "  SG_ a_b_2 : 8|8@1+",
            "  SG_ a_b : 16|8@1+",
            "  SG_ Sel_1 M : 24|4@1+",
            "  SG_ Sub_Sel m2M : 28|4@1+",
            "  SG_ _n_code m1 : 32|8@1+ (1,0) [0|255] \"\" _n__Rx",
            "  SG_ OBD_Leaf m1 : 40|8@1+",
            "SG_MUL_VAL_ 256 Sub_Sel Sel_1 2-2;",
            "SG_MUL_VAL_ 256 OBD_Leaf Sub_Sel 1-1;",
            "VAL_ 256 s_p__x_ 1 \"One\" ;",
            "CM_ SG_ 256 s_p__x_ \"Lead\";",
            "CM_ SG_ 256 _n_code \"Two\";",
        ] {
            assert!(dbc.lines().any(|l| l.starts_with(line)), "{line}\n{dbc}");
        }
        crate::dbc::convert_dbc_to_toml(&dbc).unwrap();

        let flat = "[frame.can.0x100]\nlength = 8\n".to_string()
            + &named_mux("mux", "Sel-1", 0)
            + &signal_at(".mux.1", "Ünïcode", 8, "");
        let dbc = render_catalogue_as_dbc_with_mode(&flat, "Rx", MuxExportMode::Flattened).unwrap();
        for line in ["  SG_ Sel_1 M : 0|4@1+", "  SG_ _n_code m1 : 8|8@1+"] {
            assert!(dbc.lines().any(|l| l.starts_with(line)), "{line}\n{dbc}");
        }
        crate::dbc::convert_dbc_to_toml(&dbc).unwrap();
    }

    #[test]
    fn a_frame_with_no_transmitter_exports_with_no_sender_and_imports_with_none() {
        let toml = "[frame.can.0x100]\nlength = 8\n".to_string() + &signal_at("", "x", 0, "");
        let dbc = render_catalogue_as_dbc(&toml, "Rx").unwrap();
        assert!(dbc.contains("\nBU_: Rx\n"), "{dbc}");
        assert!(dbc.contains("\nBO_ 256 MSG_100: 8 Vector__XXX\n"), "{dbc}");
        let imported = crate::dbc::convert_dbc_to_toml(&dbc).unwrap();
        assert!(!imported.contains("transmitter"), "{imported}");
    }

    #[test]
    fn a_receiver_named_only_inside_a_mux_is_declared_as_a_node() {
        let toml = "[frame.can.0x100]\nlength = 8\n".to_string()
            + &mux_table("mux", 0, 4)
            + &signal_at(".mux.1", "Outer", 8, "receiver = \"CaseRx\"")
            + &mux_table("mux.2.mux", 4, 4)
            + &signal_at(".mux.2.mux.3", "Inner", 16, "receiver = \"NestedRx\"");
        for mode in [MuxExportMode::Extended, MuxExportMode::Flattened] {
            let dbc = render_catalogue_as_dbc_with_mode(&toml, "Rx", mode).unwrap();
            assert!(
                dbc.lines().any(|l| l == "BU_: CaseRx NestedRx Rx"),
                "{mode:?}\n{dbc}"
            );
        }
    }

    #[test]
    fn a_mux_no_combined_selector_describes_is_written_extended() {
        let outer = mux_table("mux", 0, 3);
        let nested = mux_table("mux.1.mux", 3, 5) + &case_signal("mux.1.mux.2", "A");
        let apart = mux_table("mux.1.mux", 8, 4) + &case_signal("mux.1.mux.2", "A");
        let elsewhere = mux_table("mux.2.mux", 8, 5) + &case_signal("mux.2.mux.2", "B");
        let narrower = mux_table("mux.2.mux", 3, 4) + &case_signal("mux.2.mux.2", "B");
        let direct = case_signal("mux.1", "Direct");
        let unnested = case_signal("mux.2", "Unnested");
        for (why, mux) in [
            ("selectors apart", outer.clone() + &apart),
            ("nested elsewhere", outer.clone() + &nested + &elsewhere),
            ("nested narrower", outer.clone() + &nested + &narrower),
            (
                "a signal beside a nested mux",
                outer.clone() + &direct + &nested,
            ),
            (
                "a case without a nested mux",
                outer.clone() + &nested + &unnested,
            ),
        ] {
            for order in ["little", "big"] {
                let dbc = assert_dbc_selects_what_decodes(&mux, order, MuxExportMode::Flattened);
                assert!(dbc.contains("SG_MUL_VAL_ 256"), "{why}\n{dbc}");
            }
        }
    }

    #[test]
    fn a_frame_without_a_length_reaches_past_its_deepest_nested_signal() {
        let two_deep = mux_table("mux", 0, 4)
            + &mux_table("mux.1.mux", 4, 4)
            + &case_signal("mux.1.mux.2", "A");
        let three_deep = mux_table("mux", 0, 4)
            + &mux_table("mux.1.mux", 4, 4)
            + &mux_table("mux.1.mux.2.mux", 8, 4)
            + &case_signal("mux.1.mux.2.mux.3", "A");
        for order in ["little", "big"] {
            for mux in [&two_deep, &three_deep] {
                let toml = format!(
                    "[meta.can]\ndefault_byte_order = \"{order}\"\n\
                     [frame.can.0x100]\nname = \"F\"\n{mux}"
                );
                let dbc = render_catalogue_as_dbc(&toml, "Vector__XXX").unwrap();
                assert!(dbc.contains("BO_ 256 F: 5 "), "{dbc}");
            }
        }
    }

    #[test]
    fn test_comments_export() {
        // Test that notes are exported as CM_ comments
        let toml = r#"
[meta]
name = "CommentsTest"
version = 1
default_endianness = "little"

[frame.can."0x100"]
length = 8
transmitter = "ECU1"
notes = "This is a frame comment"
signal = [
    { name = "Speed", start_bit = 0, bit_length = 16, notes = "Vehicle speed in km/h" },
    { name = "RPM", start_bit = 16, bit_length = 16 },
]

[frame.can."0x200"]
length = 8
notes = "Another frame"
signal = [
    { name = "Temp", start_bit = 0, bit_length = 8, notes = ["Multi-line", "comment here"] },
]
"#;
        let result = render_catalogue_as_dbc(toml, "Vector__XXX").unwrap();

        // Check frame comments
        assert!(
            result.contains("CM_ BO_ 256 \"This is a frame comment\";"),
            "Missing frame 0x100 comment"
        );
        assert!(
            result.contains("CM_ BO_ 512 \"Another frame\";"),
            "Missing frame 0x200 comment"
        );

        // Check signal comments
        assert!(
            result.contains("CM_ SG_ 256 Speed \"Vehicle speed in km/h\";"),
            "Missing Speed signal comment"
        );

        // Multi-line notes should be joined with space
        assert!(
            result.contains("CM_ SG_ 512 Temp \"Multi-line comment here\";"),
            "Missing Temp signal comment with joined multi-line notes"
        );

        // RPM has no notes, so should not have a comment
        assert!(
            !result.contains("CM_ SG_ 256 RPM"),
            "RPM should not have a comment"
        );
    }

    #[test]
    fn test_comments_escape_quotes() {
        // Test that quotes in notes are properly escaped
        let toml = r#"
[meta]
name = "EscapeTest"
version = 1

[frame.can."0x100"]
length = 8
notes = "Frame with \"quotes\" inside"
signal = [
    { name = "Sig", start_bit = 0, bit_length = 8, notes = "Signal \"test\"" },
]
"#;
        let result = render_catalogue_as_dbc(toml, "Vector__XXX").unwrap();

        // Check escaped quotes
        assert!(
            result.contains(r#"CM_ BO_ 256 "Frame with \"quotes\" inside";"#),
            "Frame comment should have escaped quotes"
        );
        assert!(
            result.contains(r#"CM_ SG_ 256 Sig "Signal \"test\"";"#),
            "Signal comment should have escaped quotes"
        );
    }

    #[test]
    fn test_mirror_frames_export() {
        // Test that mirror frames inherit signals from primary frame
        let toml = r#"
[meta]
name = "MirrorTest"
version = 1

[frame.can."0x100"]
length = 8
transmitter = "ECU1"
signal = [
    { name = "Voltage", start_bit = 0, bit_length = 16 },
    { name = "Current", start_bit = 16, bit_length = 16 },
    { name = "Power", start_bit = 32, bit_length = 16 },
]

[frame.can."0x200"]
mirror_of = "0x100"
"#;
        let result = render_catalogue_as_dbc(toml, "Vector__XXX").unwrap();

        // Primary frame should have all signals
        assert!(
            result.contains("BO_ 256 MSG_100:"),
            "Primary frame should exist"
        );
        assert!(
            result.contains("SG_ Voltage"),
            "Primary should have Voltage"
        );
        assert!(
            result.contains("SG_ Current"),
            "Primary should have Current"
        );
        assert!(result.contains("SG_ Power"), "Primary should have Power");

        // Mirror frame should also have all signals (inherited)
        assert!(
            result.contains("BO_ 512 MSG_200:"),
            "Mirror frame should exist"
        );
        // Both frames should have 3 signals each (6 total SG_ lines)
        let sg_count = result.matches("SG_ ").count();
        assert_eq!(sg_count, 6, "Should have 6 signals total (3 per frame)");
    }

    #[test]
    fn test_mirror_frames_override_by_position() {
        // Test that mirror frame signals override primary signals by bit position
        let toml = r#"
[meta]
name = "MirrorOverrideTest"
version = 1

[frame.can."0x100"]
length = 8
signal = [
    { name = "Voltage", start_bit = 0, bit_length = 16 },
    { name = "Current", start_bit = 16, bit_length = 16 },
]

[frame.can."0x200"]
mirror_of = "0x100"
signal = [
    { name = "CurrentOverride", start_bit = 16, bit_length = 16 },
]
"#;
        let result = render_catalogue_as_dbc(toml, "Vector__XXX").unwrap();

        // Primary frame should have original signals
        assert!(
            result.contains("BO_ 256 MSG_100:"),
            "Primary frame should exist"
        );

        // Mirror frame should have Voltage (inherited) and CurrentOverride (override)
        assert!(
            result.contains("BO_ 512 MSG_200:"),
            "Mirror frame should exist"
        );
        // Check that CurrentOverride appears (from mirror) instead of Current
        assert!(
            result.contains("SG_ CurrentOverride"),
            "Mirror should have overridden signal"
        );
        // Voltage should appear twice (once per frame)
        let voltage_count = result.matches("SG_ Voltage").count();
        assert_eq!(voltage_count, 2, "Voltage should appear in both frames");
    }

    #[test]
    fn a_frame_exports_what_the_parser_resolves_from_the_frame_it_names() {
        for (key, id) in [
            ("0x1AB", "427"),
            ("0x1AB", "\"427\""),
            ("0x1AB", "\"0X1ab\""),
            ("427", "\"0x1AB\""),
        ] {
            for reference in [
                format!("mirror_of = {id}"),
                format!("copy = {id}"),
                format!("mirror_of = {id}\ncopy = \"0x300\""),
            ] {
                let toml = format!(
                    "[meta]\nname = \"x\"\n\
                     [frame.can.{key}]\nlength = 6\ntransmitter = \"Source\"\n\
                     signals = [{{ name = \"A\", start_bit = 0, bit_length = 8 }}]\n\
                     [frame.can.0x300]\nlength = 3\ntransmitter = \"Other\"\n\
                     [frame.can.0x200]\n{reference}\n\
                     signals = [{{ name = \"B\", start_bit = 8, bit_length = 8 }}]\n"
                );
                let catalogue = crate::Catalogue::parse(&toml).unwrap();
                let parsed = catalogue.frame(0x200).unwrap();
                let text = render_catalogue_as_dbc(&toml, "Vector__XXX").unwrap();
                let dbc = can_dbc::Dbc::try_from(text.as_str()).unwrap();
                let exported = (dbc.messages.iter())
                    .find(|message| message.id.raw() == 0x200)
                    .unwrap();

                let names: Vec<_> = exported.signals.iter().map(|s| Some(&*s.name)).collect();
                let expected: Vec<_> = parsed.signals.iter().map(|s| s.name.as_deref()).collect();
                assert_eq!(names, expected, "{key}: {reference}");
                assert_eq!(
                    exported.size,
                    u64::from(parsed.length),
                    "{key}: {reference}"
                );
                assert_eq!(
                    exported.transmitter,
                    can_dbc::Transmitter::NodeName(parsed.transmitter.clone().unwrap()),
                    "{key}: {reference}"
                );
            }
        }
    }

    #[test]
    fn of_two_frames_with_one_number_export_takes_the_one_the_parser_does() {
        const SHORT: &str = "3 Short\n  SG_ Short :";
        const LONG: &str = "5 Long\n  SG_ Long :";
        for (config, long, short, reference, line, expected) in [
            ("", "true", "false", "\"0x0E0\"", "BO_ 512", SHORT),
            ("", "false", "true", "\"0x0E0\"", "BO_ 512", SHORT),
            ("", "true", "false", "\"0x000000E0\"", "BO_ 512", LONG),
            ("", "true", "false", "224", "BO_ 512", SHORT),
            ("", "false", "true", "224", "BO_ 512", LONG),
            (
                "default_extended = true",
                "false",
                "true",
                "224",
                "BO_ 2147484160",
                SHORT,
            ),
        ] {
            let toml = format!(
                "[meta]\nname = \"x\"\n[meta.can]\n{config}\n\
                 [frame.can.0x000000E0]\nextended = {long}\nlength = 5\ntransmitter = \"Long\"\n\
                 signals = [{{ name = \"Long\", start_bit = 0, bit_length = 8 }}]\n\
                 [frame.can.0x0E0]\nextended = {short}\nlength = 3\ntransmitter = \"Short\"\n\
                 signals = [{{ name = \"Short\", start_bit = 0, bit_length = 8 }}]\n\
                 [frame.can.0x200]\nmirror_of = {reference}\n\
                 [frame.can.0x201]\ncopy = {reference}\n\
                 signals = [{{ name = \"Own\", start_bit = 0, bit_length = 8 }}]\n"
            );
            let dbc = render_catalogue_as_dbc(&toml, "Vector__XXX").unwrap();
            let mirror = format!("{line} MSG_200: {expected}");
            assert!(dbc.contains(&mirror), "{mirror}\n{dbc}");
            let copied = expected.split('\n').next().unwrap();
            let copy = format!(" MSG_201: {copied}\n  SG_ Own :");
            assert!(dbc.contains(&copy), "{copy}\n{dbc}");
        }
    }

    #[test]
    fn a_frame_that_names_its_own_number_exports_the_other_frames_signals() {
        for (key, other, line) in [
            ("0x0E0", "0x000000E0", "BO_ 224"),
            ("0x000000E0", "0x0E0", "BO_ 2147483872"),
        ] {
            let toml = format!(
                "[frame.can.{key}]\nextended = {}\nmirror_of = 224\n\
                 [frame.can.{other}]\nextended = {}\nlength = 3\ntransmitter = \"Other\"\n\
                 signals = [{{ name = \"Source\", start_bit = 0, bit_length = 8 }}]\n",
                key == "0x000000E0",
                other == "0x000000E0",
            );
            let dbc = render_catalogue_as_dbc(&toml, "Vector__XXX").unwrap();
            let mirror = format!("{line} MSG_0E0: 3 Other\n  SG_ Source :");
            assert!(dbc.contains(&mirror), "{mirror}\n{dbc}");
        }
    }

    #[test]
    fn a_signal_exports_in_the_byte_order_the_parser_reads() {
        for (keys, record) in [
            ("byte_order = \"big\"", "15|16@0+"),
            ("endianness = \"big\"", "15|16@0+"),
            ("byte_order = \"big\", endianness = \"little\"", "15|16@0+"),
            ("byte_order = \"middle\", endianness = \"big\"", "15|16@0+"),
            ("endianness = \"BIG\"", "8|16@1+"),
        ] {
            let signal = |name| {
                format!(
                    "signals = [{{ name = \"{name}\", start_bit = 8, bit_length = 16, {keys} }}]"
                )
            };
            let toml = format!(
                "[meta.can]\ndefault_byte_order = \"little\"\n\
                 [frame.can.0x100]\nlength = 8\n{}\n\
                 [frame.can.0x100.mux]\nname = \"Sel\"\nstart_bit = 0\nbit_length = 8\n\
                 [frame.can.0x100.mux.1]\n{}\n",
                signal("Plain"),
                signal("Muxed")
            );
            for mode in [MuxExportMode::Flattened, MuxExportMode::Extended] {
                let dbc = render_catalogue_as_dbc_with_mode(&toml, "Vector__XXX", mode).unwrap();
                for line in [
                    format!("SG_ Plain : {record}"),
                    format!("SG_ Muxed m1 : {record}"),
                ] {
                    assert!(dbc.contains(&line), "{keys}: {line}\n{dbc}");
                }
            }
        }
    }

    #[test]
    fn a_signal_without_a_byte_order_exports_in_the_default_the_parser_reads() {
        for (default, record) in [
            ("[meta.can]\ndefault_byte_order = \"big\"", "15|16@0+"),
            ("[meta.can]\ndefault_endianness = \"big\"", "15|16@0+"),
            ("[meta]\ndefault_endianness = \"big\"", "8|16@1+"),
            ("", "8|16@1+"),
        ] {
            let toml = format!(
                "{default}\n[frame.can.0x100]\nlength = 8\n\
                 signals = [{{ name = \"Plain\", start_bit = 8, bit_length = 16 }}]\n"
            );
            let dbc = render_catalogue_as_dbc(&toml, "Vector__XXX").unwrap();
            assert!(
                dbc.contains(&format!("SG_ Plain : {record}")),
                "{default}\n{dbc}"
            );
        }
    }

    #[test]
    fn a_mux_selector_exports_in_the_default_byte_order_it_is_decoded_in() {
        let toml = r#"
[meta.can]
default_byte_order = "big"
[frame.can.0x100]
length = 8
[frame.can.0x100.mux]
name = "Outer"
start_bit = 0
bit_length = 4
[frame.can.0x100.mux.1.mux]
name = "Inner"
start_bit = 4
bit_length = 4
[frame.can.0x100.mux.1.mux.2]
signals = [{ name = "Muxed", start_bit = 8, bit_length = 8 }]
"#;
        for (mode, selectors) in [
            (MuxExportMode::Flattened, &["SG_ Outer M : 7|8@0+"][..]),
            (
                MuxExportMode::Extended,
                &["SG_ Outer M : 7|4@0+", "SG_ Inner m1M : 3|4@0+"],
            ),
        ] {
            let dbc = render_catalogue_as_dbc_with_mode(toml, "Vector__XXX", mode).unwrap();
            for selector in selectors {
                assert!(dbc.contains(selector), "{selector}\n{dbc}");
            }
        }
    }

    #[test]
    fn a_frame_with_both_signal_keys_exports_signals() {
        let toml = r#"
[meta]
name = "Both"
version = 1

[frame.can."0x100"]
length = 8
signal = [{ name = "Legacy", start_bit = 0, bit_length = 8 }]
signals = [{ name = "Current", start_bit = 0, bit_length = 8 }]
"#;
        let result = render_catalogue_as_dbc(toml, "Vector__XXX").unwrap();
        assert!(result.contains("SG_ Current "), "{result}");
        assert!(!result.contains("SG_ Legacy "), "{result}");
    }

    #[test]
    fn a_mux_case_with_the_legacy_signal_exports_it() {
        let toml = r#"
[frame.can.0x100]
length = 8
[frame.can.0x100.mux]
name = "Sel"
start_bit = 0
bit_length = 8
[frame.can.0x100.mux.1]
signal = [{ name = "Legacy", start_bit = 8, bit_length = 8 }]
"#;
        let result = render_catalogue_as_dbc(toml, "Vector__XXX").unwrap();
        assert!(result.contains("SG_ Legacy m1 "), "{result}");
    }

    #[test]
    fn a_case_exports_under_every_value_that_decodes_to_it() {
        let cases = |bit_length, keys: &[&str]| {
            let signals = (keys.iter().enumerate())
                .map(|(i, key)| case_signal(&format!("mux.\"{key}\""), &i.to_string()));
            mux_table("mux", 0, bit_length) + &signals.collect::<String>()
        };
        let nested_under_range = mux_table("mux", 0, 4)
            + &mux_table("mux.\"1-3\".mux", 4, 4)
            + &case_signal("mux.\"1-3\".mux.\"2,5\"", "Nested");
        for (why, mux) in [
            ("a range and a list", cases(8, &["1-3", "5, 9", "7"])),
            ("a reversed range", cases(8, &["3-1"])),
            (
                "the first key in text order wins",
                cases(8, &["2", "1-3", "10-12", "11"]),
            ),
            (
                "values past the selector's width",
                cases(4, &["12-20", "17"]),
            ),
            ("a range the decoder caps", cases(12, &["0-2000", "1500"])),
            ("a nested mux under a range", nested_under_range),
        ] {
            for order in ["little", "big"] {
                for mode in [MuxExportMode::Flattened, MuxExportMode::Extended] {
                    let dbc = assert_dbc_selects_what_decodes(&mux, order, mode);
                    assert!(dbc.contains("SG_MUL_VAL_ 256"), "{why}\n{dbc}");
                }
            }
        }
    }

    #[test]
    fn a_decimal_frame_key_exports_as_that_number() {
        let toml = r#"
[meta]
name = "DecimalKey"
version = 1

[frame.can."291"]
length = 8
signal = [{ name = "Speed", start_bit = 0, bit_length = 16 }]
"#;
        let result = render_catalogue_as_dbc(toml, "Vector__XXX").unwrap();
        assert!(result.contains("BO_ 291 MSG_123:"), "{result}");
    }

    #[test]
    fn every_record_of_an_extended_frame_carries_bit_31() {
        let toml = "[frame.can.0x100]\nextended = true\nlength = 8\nnotes = \"Frame\"\n"
            .to_string()
            + &signal_at("", "Plain", 16, "notes = \"P\"\nenum = { 1 = \"One\" }")
            + &named_mux("mux", "Outer", 0)
            + &named_mux("mux.1.mux", "Inner", 4)
            + &signal_at(
                ".mux.1.mux.2",
                "Leaf",
                8,
                "notes = \"L\"\nenum = { 2 = \"Two\" }",
            );
        let shared = [
            "BO_ 2147483904 MSG_100: 8 Vector__XXX",
            "VAL_ 2147483904 Plain 1 \"One\" ;",
            "VAL_ 2147483904 Leaf 2 \"Two\" ;",
            "CM_ BO_ 2147483904 \"Frame\";",
            "CM_ SG_ 2147483904 Plain \"P\";",
            "CM_ SG_ 2147483904 Leaf \"L\";",
        ];
        let ranges = [
            "SG_MUL_VAL_ 2147483904 Inner Outer 1-1;",
            "SG_MUL_VAL_ 2147483904 Leaf Inner 2-2;",
        ];
        for (mode, ranges) in [
            (MuxExportMode::Flattened, &[][..]),
            (MuxExportMode::Extended, &ranges[..]),
        ] {
            let dbc = render_catalogue_as_dbc_with_mode(&toml, "Rx", mode).unwrap();
            for line in shared.iter().chain(ranges) {
                assert!(dbc.lines().any(|l| l == *line), "{mode:?}: {line}\n{dbc}");
            }
            assert!(!dbc.contains("_ 256 "), "{mode:?}\n{dbc}");
        }
    }

    #[test]
    fn a_frame_exports_as_extended_exactly_when_the_parser_reads_it_so() {
        for (config, key, keys, record) in [
            ("", "0x7FF", "", "BO_ 2047 MSG_7FF:"),
            ("", "0x800", "", "BO_ 2147485696 MSG_800:"),
            ("", "0x1800F300", "", "BO_ 2550199040 MSG_1800F300:"),
            ("", "0x100", "extended = true", "BO_ 2147483904 MSG_100:"),
            ("", "0x800", "extended = false", "BO_ 2048 MSG_800:"),
            (
                "default_extended = true",
                "0x100",
                "",
                "BO_ 2147483904 MSG_100:",
            ),
            (
                "default_extended = true",
                "0x100",
                "extended = false",
                "BO_ 256 MSG_100:",
            ),
            ("default_extended = false", "0x800", "", "BO_ 2048 MSG_800:"),
            ("", "0x100", "mirror_of = \"0x300\"", "BO_ 256 MSG_100:"),
            ("", "0x100", "copy = \"0x300\"", "BO_ 256 MSG_100:"),
        ] {
            let toml = format!(
                "[meta.can]\n{config}\n[frame.can.0x300]\nextended = true\n\
                 [frame.can.{key}]\nlength = 8\n{keys}\n"
            );
            let dbc = render_catalogue_as_dbc(&toml, "Rx").unwrap();
            assert!(
                dbc.lines().any(|l| l.starts_with(record)),
                "{record}\n{dbc}"
            );

            let catalogue = crate::Catalogue::parse(&toml).unwrap();
            let id = parse_id(key).unwrap();
            assert_eq!(
                catalogue.frame(id).unwrap().is_extended,
                Some(!record.starts_with(&format!("BO_ {id} "))),
                "{config} {key} {keys}"
            );
        }
    }

    #[test]
    fn a_standard_and_an_extended_frame_with_one_number_export_as_two_ids() {
        let toml = "[frame.can.0x0E0]\nname = \"Std\"\nlength = 8\n\
                    [frame.can.0x000000E0]\nname = \"Ext\"\nextended = true\nlength = 8\n";
        let dbc = render_catalogue_as_dbc(toml, "Rx").unwrap();
        for line in ["BO_ 224 Std: ", "BO_ 2147483872 Ext: "] {
            assert!(dbc.lines().any(|l| l.starts_with(line)), "{line}\n{dbc}");
        }
    }

    #[test]
    fn two_keys_for_one_frame_are_refused_naming_both() {
        for (config, a, b) in [
            ("default_extended = true", "0x000000E0", "0x0E0"),
            ("", "0x0E0", "224"),
        ] {
            let toml = format!(
                "[meta.can]\n{config}\n\
                 [frame.can.{a}]\nname = \"A\"\nlength = 8\n\
                 [frame.can.{b}]\nname = \"B\"\nlength = 4\n"
            );
            let error = render_catalogue_as_dbc(&toml, "Rx").unwrap_err();
            assert!(
                matches!(&error, DocumentError::Refused(why)
                    if why.contains(&format!("\"{a}\"")) && why.contains(&format!("\"{b}\""))),
                "{error:?}"
            );
        }
    }

    #[test]
    fn a_frame_key_over_29_bits_is_refused_by_name() {
        let frames = |keys: &[&str]| -> String {
            (keys.iter())
                .map(|key| format!("[frame.can.{key}]\nlength = 8\n"))
                .collect()
        };
        for (keys, named) in [
            (&["0x20000000"][..], "\"0x20000000\""),
            (&["536870912"], "\"536870912\""),
            (&["0x9800F300"], "\"0x9800F300\""),
            (&["0x1800F300", "0x9800F300"], "\"0x9800F300\""),
        ] {
            let refused = render_catalogue_as_dbc(&frames(keys), "Rx");
            assert!(
                matches!(&refused, Err(DocumentError::Refused(why)) if why.contains(named)),
                "{keys:?}: {refused:?}"
            );
        }

        let widest = frames(&["0x1FFFFFFF"]);
        let dbc = render_catalogue_as_dbc(&widest, "Rx").unwrap();
        assert!(dbc.contains("\nBO_ 2684354559 MSG_1FFFFFFF: 8 "), "{dbc}");
        let imported = crate::dbc::convert_dbc_to_toml(&dbc).unwrap();
        assert!(
            imported.contains("[frame.can.\"0x1FFFFFFF\"]"),
            "{imported}"
        );
    }

    #[test]
    fn swapped_words_are_refused_and_any_other_order_decodes_the_same_after_export() {
        let bytes = [0x12, 0x34, 0x56, 0x78];
        let scaled = |toml: &str| {
            let catalogue = crate::Catalogue::parse(toml).unwrap();
            let decoded = crate::decode::decode_frame(&catalogue, &catalogue.frames[0], &bytes);
            decoded.signals[0].scaled
        };
        let file = |order: &str, bits: u32| {
            format!(
                "[meta]\nname = \"x\"\n[frame.can.0x100]\nlength = 4\n\
                 signals = [{{ name = \"S\", start_bit = 0, bit_length = {bits}, {order} }}]\n"
            )
        };
        for byte_order in ["big", "little"] {
            for bits in [16, 24, 32] {
                let given = |word_order: &str| {
                    let order =
                        format!("byte_order = \"{byte_order}\", word_order = \"{word_order}\"");
                    file(&order, bits)
                };
                let without = file(&format!("byte_order = \"{byte_order}\""), bits);
                let big = given("big");
                let little = given("little");
                let exported = |toml: &str| {
                    let dbc = render_catalogue_as_dbc(toml, "Rx").unwrap();
                    scaled(&crate::dbc::convert_dbc_to_toml(&dbc).unwrap())
                };
                assert_eq!(exported(&without), scaled(&without));
                assert_eq!(exported(&big), scaled(&big));
                if bits <= 16 {
                    assert_eq!(exported(&little), scaled(&little));
                    continue;
                }
                assert_ne!(scaled(&little), scaled(&big), "{byte_order} {bits}");
                for mode in [MuxExportMode::Flattened, MuxExportMode::Extended] {
                    let refused = render_catalogue_as_dbc_with_mode(&little, "Rx", mode);
                    assert!(
                        matches!(&refused, Err(DocumentError::Refused(why))
                            if why.contains("\"0x100\"") && why.contains("\"S\"")),
                        "{refused:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn swapped_words_are_refused_in_a_mux_case_and_in_a_frame_that_inherits_them() {
        let swapped = |name: &str| {
            format!(
                "signals = [{{ name = \"{name}\", start_bit = 16, bit_length = 32, word_order = \"little\" }}]\n"
            )
        };
        let mux = |at: &str, start_bit: u32| {
            format!("[frame.can.{at}.mux]\nstart_bit = {start_bit}\nbit_length = 8\n")
        };
        let muxed = format!(
            "{}[frame.can.0x100.mux.1]\n{}",
            mux("0x100", 0),
            swapped("Cased")
        );
        let nested = format!(
            "{}{}[frame.can.0x100.mux.1.mux.2]\n{}",
            mux("0x100", 0),
            mux("0x100.mux.1", 8),
            swapped("Nested")
        );
        let refused = |toml: &str| {
            let [flattened, extended] =
                [MuxExportMode::Flattened, MuxExportMode::Extended].map(|mode| {
                    match render_catalogue_as_dbc_with_mode(toml, "Rx", mode) {
                        Err(DocumentError::Refused(why)) => why,
                        other => panic!("{other:?}"),
                    }
                });
            assert_eq!(flattened, extended);
            extended
        };
        for (toml, name) in [(&muxed, "\"Cased\""), (&nested, "\"Nested\"")] {
            let why = refused(toml);
            assert!(why.contains("\"0x100\"") && why.contains(name), "{why}");
        }

        for source in [
            format!("[frame.can.0x300]\n{}", swapped("Plain")),
            muxed.replace("0x100", "0x300"),
        ] {
            let why = refused(&format!(
                "{source}[frame.can.0x200]\nmirror_of = \"0x300\"\n"
            ));
            assert!(why.contains("\"0x200\""), "{why}");
        }
    }

    #[test]
    fn swapped_words_are_no_fault_in_a_signal_the_export_does_not_write() {
        let source = "[frame.can.0x300]\nsignals = [{ name = \"S\", start_bit = 0, bit_length = 32, word_order = \"little\" }]\n";
        let own = "signals = [{ name = \"S\", start_bit = 0, bit_length = 32 }]\n";
        let why = |frame: &str| {
            let toml = format!("{source}[frame.can.0x200]\n{frame}");
            render_catalogue_as_dbc(&toml, "Rx")
                .unwrap_err()
                .to_string()
        };
        for frame in [
            format!("mirror_of = \"0x300\"\n{own}"),
            "copy = \"0x300\"\n".to_string(),
        ] {
            assert!(
                why(&frame).contains("\"0x300\""),
                "only the source is at fault"
            );
        }
        let no_such_case = "[frame.can.0x100.mux]\nstart_bit = 0\nbit_length = 4\n\
             [frame.can.0x100.mux.16]\nsignals = [{ name = \"S\", start_bit = 8, bit_length = 32, word_order = \"little\" }]\n";
        assert!(render_catalogue_as_dbc(no_such_case, "Rx").is_ok());
    }

    #[test]
    fn an_unparseable_frame_key_is_an_error_not_id_zero() {
        let toml = r#"
[meta]
name = "BadKey"
version = 1

[frame.can.speed]
length = 8
signal = [{ name = "Speed", start_bit = 0, bit_length = 16 }]
"#;
        let err = render_catalogue_as_dbc(toml, "Vector__XXX").unwrap_err();
        assert!(
            matches!(&err, DocumentError::Refused(why) if why.contains("\"speed\"")),
            "{err:?}"
        );
    }

    #[test]
    fn the_can_config_section_is_not_a_frame() {
        let toml = r#"
[frame.can.config]
default_byte_order = "big"
[frame.can.0x100]
length = 8
signals = [{ name = "Plain", start_bit = 8, bit_length = 16 }]
"#;
        let dbc = render_catalogue_as_dbc(toml, "Vector__XXX").unwrap();
        assert!(dbc.contains("SG_ Plain : 15|16@0+"), "{dbc}");
        assert_eq!(dbc.matches("BO_ ").count(), 1, "{dbc}");
    }
}
