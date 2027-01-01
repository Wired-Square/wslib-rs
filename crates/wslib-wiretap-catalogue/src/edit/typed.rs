//! The typed ops' field sets, and the rules for which keys each one writes.
//!
//! An op owns the keys it models: one it leaves unset is removed, and a key it
//! does not model is never touched. Default values are not written, and legacy
//! aliases of a modelled key are folded into it.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::Deserialize;
use serde::de::{DeserializeOwned, Deserializer, Error as _};
use toml_edit::{ArrayOfTables, DocumentMut, InlineTable, Item, Table, TableLike, Value};

use wslib_bits::hex;

use super::{
    cmp_value, edit_table, hex_value, int_value, item_at_mut, json_to_value, key_list,
    navigate_create, norm, op_upsert_frame, respace, sort_numerically, table_exists,
};
use crate::model::{
    Catalogue, Confidence, DisplayHint, EffectiveDefaults, Endianness, Frame,
    IsoTpTunnelAddressing, IsoTpTunnelPayload, Protocol, RegisterType, TunnelProtocol, header_mask,
};
use crate::parse::{declares_node, parse_id, parse_tunnel_addressing, parse_tunnel_payload};
use crate::uds::{DeclaredSafety, DtcFormat, is_security_level, is_session, rule, safety_tag};
use crate::uds_frame::{
    LENGTH_RULE, SECURITY_RULE, SESSION_RULE, UdsSide, canonical_request, clash, is_length,
    parse_side, request_problem, response_problem,
};
use crate::validate::no_such_node;

/// One signal, for [`super::EditOp::UpsertSignal`].
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(optional_fields = nullable))]
#[serde(default, rename_all = "camelCase")]
pub struct SignalFields {
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub name: String,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(alias = "start_bit")]
    pub start_bit: u32,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(alias = "bit_length")]
    pub bit_length: u32,
    /// Not written when 1.
    pub factor: Option<f64>,
    /// Not written when 0.
    pub offset: Option<f64>,
    pub unit: Option<String>,
    /// Not written when false.
    pub signed: Option<bool>,
    #[cfg_attr(
        feature = "ts",
        ts(optional = nullable, as = "Option<OrBlank<Endianness>>")
    )]
    #[serde(
        alias = "byte_order",
        alias = "endianness",
        deserialize_with = "blank_is_none"
    )]
    pub byte_order: Option<Endianness>,
    /// [`Signal::word_order`](crate::model::Signal::word_order), in every
    /// protocol. A signal over 16 bits that loses its own decodes to another
    /// value.
    #[cfg_attr(
        feature = "ts",
        ts(optional = nullable, as = "Option<OrBlank<Endianness>>")
    )]
    #[serde(alias = "word_order", deserialize_with = "blank_is_none")]
    pub word_order: Option<Endianness>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    /// Whether a command may write it. Not written when false, which means the
    /// same as absent.
    pub writable: Option<bool>,
    pub format: Option<String>,
    #[cfg_attr(
        feature = "ts",
        ts(optional = nullable, as = "Option<OrBlank<Confidence>>")
    )]
    #[serde(deserialize_with = "blank_is_none")]
    pub confidence: Option<Confidence>,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(rename = "enum")]
    pub enum_map: BTreeMap<String, String>,
    #[cfg_attr(
        feature = "ts",
        ts(optional = nullable, type = "string | Array<string> | null")
    )]
    #[serde(deserialize_with = "one_or_many")]
    pub notes: Vec<String>,
    pub display: Option<DisplayHint>,
}

/// A frame's own keys, for [`super::EditOp::SetFrame`]. Its signals, mux and
/// checksums are other ops'. Keys of another protocol than the op's are ignored.
/// A value the frame would inherit anyway, from its `copy` or `mirror_of` source
/// or a protocol default, is not written.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(optional_fields = nullable))]
#[serde(default, rename_all = "camelCase")]
pub struct FrameFields {
    /// Bytes, but registers (or coils) for Modbus, which must cover at least one.
    pub length: Option<u32>,
    pub transmitter: Option<String>,
    #[serde(alias = "interval_ms", alias = "interval")]
    pub interval_ms: Option<u64>,
    #[cfg_attr(
        feature = "ts",
        ts(optional = nullable, type = "string | Array<string> | null")
    )]
    #[serde(deserialize_with = "one_or_many")]
    pub notes: Vec<String>,
    pub extended: Option<bool>,
    pub fd: Option<bool>,
    pub bus: Option<u32>,
    pub copy: Option<String>,
    #[serde(alias = "mirror_of")]
    pub mirror_of: Option<String>,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub delimiter: Vec<u8>,
    /// Not written when the key already names the register.
    #[serde(alias = "register_number")]
    pub register_number: Option<u16>,
    #[serde(alias = "node_address")]
    pub node_address: Option<u8>,
    /// Not written when `holding`.
    #[serde(alias = "register_type")]
    pub register_type: Option<RegisterType>,
    /// UDS, as are the six below. Not written when it is the key.
    pub name: Option<String>,
    pub node: Option<String>,
    /// Required: the bytes the answer echoes. Written as upper-case hex pairs
    /// separated by spaces, as is `response`.
    pub request: Option<UdsHexBytes>,
    /// Not written when `response`.
    pub side: Option<UdsSide>,
    pub response: Option<UdsHexBytes>,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub session: Vec<u8>,
    pub security: Option<u8>,
}

/// Bytes, or hex text as `"22 F1 90"` or `"22f190"`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(untagged)]
pub enum UdsHexBytes {
    Bytes(Vec<u8>),
    Text(String),
}

impl UdsHexBytes {
    /// `None` when there are none.
    fn bytes(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        let bytes = match self {
            UdsHexBytes::Bytes(bytes) => bytes.clone(),
            UdsHexBytes::Text(text) => {
                hex::parse_bytes(text).map_err(|e| format!("{key} must be hex bytes: {e}"))?
            }
        };
        Ok((!bytes.is_empty()).then_some(bytes))
    }
}

/// A CAN frame's `tunnel`, for [`super::EditOp::SetTunnel`]. Keys of the other
/// protocol are ignored, and removed from the file.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(optional_fields = nullable))]
#[serde(rename_all = "camelCase")]
pub struct TunnelFields {
    pub protocol: TunnelProtocol,
    #[serde(default)]
    pub device_address: Option<u8>,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(default)]
    pub vendor_functions: Vec<u8>,
    /// Not written when false.
    #[serde(default)]
    pub allow_broadcast: Option<bool>,
    #[serde(default)]
    pub peer: Option<u32>,
    /// Not written when normal.
    #[serde(default)]
    pub addressing: Option<IsoTpTunnelAddressing>,
    /// Not written with normal addressing.
    #[serde(default)]
    pub address: Option<u8>,
    /// Not written with normal addressing, or when it is `address`.
    #[serde(default)]
    pub peer_address: Option<u8>,
    #[serde(default)]
    pub functional: Option<u32>,
    /// Not written when raw.
    #[serde(default)]
    pub carries: Option<IsoTpTunnelPayload>,
    #[serde(default)]
    pub node: Option<String>,
    #[cfg_attr(
        feature = "ts",
        ts(optional = nullable, type = "string | Array<string> | null")
    )]
    #[serde(default, deserialize_with = "one_or_many")]
    pub notes: Vec<String>,
}

/// `[meta.uds]`'s own keys, for [`super::EditOp::SetUdsConfig`].
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(optional_fields = nullable))]
#[serde(default, rename_all = "camelCase")]
pub struct UdsConfigFields {
    pub default_byte_order: Option<Endianness>,
    pub dtc_format: Option<DtcFormat>,
}

/// A `uds` table, as its TOML key names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum UdsTableName {
    Session,
    Security,
    Dtc,
    Service,
    Nrc,
}

/// One entry of a `uds` table, for [`super::EditOp::SetUdsEntry`].
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(optional_fields = nullable))]
#[serde(default)]
pub struct UdsEntryFields {
    pub name: Option<String>,
    /// A `service` entry's alone.
    pub safety: Option<DeclaredSafety>,
    #[cfg_attr(
        feature = "ts",
        ts(optional = nullable, type = "string | Array<string> | null")
    )]
    #[serde(deserialize_with = "one_or_many")]
    pub notes: Vec<String>,
}

/// A mux selector, for [`super::EditOp::SetMux`]. Its cases are kept.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(optional_fields = nullable))]
#[serde(default, rename_all = "camelCase")]
pub struct MuxFields {
    /// Blank is named by [`mux_name`].
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub name: String,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(alias = "start_bit")]
    pub start_bit: u32,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(alias = "bit_length")]
    pub bit_length: u32,
    #[cfg_attr(
        feature = "ts",
        ts(optional = nullable, type = "string | Array<string> | null")
    )]
    #[serde(deserialize_with = "one_or_many")]
    pub notes: Vec<String>,
}

/// `[meta]`, for [`super::EditOp::SetMeta`].
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct MetaFields {
    pub name: String,
    pub version: u32,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(default, alias = "default_frame")]
    pub default_frame: Option<Protocol>,
}

/// `[meta.can]`, for [`super::EditOp::SetCanConfig`].
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(optional_fields = nullable))]
#[serde(default, rename_all = "camelCase")]
pub struct CanConfigFields {
    /// Not written when it is decode's default and the file states none.
    #[serde(alias = "default_byte_order")]
    pub default_byte_order: Option<Endianness>,
    #[serde(alias = "default_interval")]
    pub default_interval: Option<u64>,
    #[serde(alias = "default_extended")]
    pub default_extended: Option<bool>,
    #[serde(alias = "default_fd")]
    pub default_fd: Option<bool>,
    #[serde(alias = "frame_id_mask")]
    pub frame_id_mask: Option<Mask>,
    /// A blank name, or a field with no mask or position, drops the field.
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub fields: BTreeMap<String, HeaderFieldFields>,
    /// Kept as it is when not sent, and removed by null, as is `data_bitrate`.
    #[cfg_attr(feature = "ts", ts(as = "Option<u32>"))]
    #[serde(deserialize_with = "sent")]
    pub bitrate: Option<Option<u32>>,
    #[cfg_attr(feature = "ts", ts(as = "Option<u32>"))]
    #[serde(alias = "data_bitrate", deserialize_with = "sent")]
    pub data_bitrate: Option<Option<u32>>,
}

/// `[meta.serial]`, for [`super::EditOp::SetSerialConfig`].
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(optional_fields = nullable))]
#[serde(default, rename_all = "camelCase")]
pub struct SerialConfigFields {
    /// A [`crate::FramingMode`] in either spelling is written as `Display` spells it.
    pub encoding: Option<String>,
    #[serde(alias = "byte_order")]
    pub byte_order: Option<Endianness>,
    #[serde(alias = "frame_id_mask")]
    pub frame_id_mask: Option<Mask>,
    /// Not written when 0.
    #[serde(alias = "header_length")]
    pub header_length: Option<u32>,
    /// Not written when 0.
    #[serde(alias = "min_frame_length")]
    pub min_frame_length: Option<u32>,
    pub checksum: Option<SerialChecksumFields>,
    /// A blank name, or a field with no mask or position, drops the field.
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub fields: BTreeMap<String, HeaderFieldFields>,
}

/// A header field of [`CanConfigFields`] or [`SerialConfigFields`]: a mask, or
/// for serial a `start_byte` (end-relative when negative) and `bytes` (1 when
/// absent). A position a mask over header bytes 0–3 can say is written as that mask.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(optional_fields = nullable))]
#[serde(default, rename_all = "camelCase")]
pub struct HeaderFieldFields {
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub mask: Mask,
    #[serde(alias = "start_byte")]
    pub start_byte: Option<i32>,
    pub bytes: Option<u32>,
    /// Not written when 0.
    pub shift: Option<u32>,
    /// Not written when `hex`.
    pub format: Option<String>,
    /// Not written when big.
    #[serde(alias = "byte_order", alias = "endianness")]
    pub byte_order: Option<Endianness>,
}

/// A bit mask: a number, or hex text with or without `0x`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(untagged)]
pub enum Mask {
    Value(u32),
    Text(String),
}

impl Default for Mask {
    fn default() -> Self {
        Mask::Text(String::new())
    }
}

impl Mask {
    /// `None` when blank; an `Err` when the text is not hex.
    pub fn value(&self) -> Result<Option<u32>, String> {
        let text = match self {
            Mask::Value(n) => return Ok(Some(*n)),
            Mask::Text(text) => text.trim(),
        };
        if text.is_empty() {
            return Ok(None);
        }
        let digits = text
            .strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .unwrap_or(text);
        u32::from_str_radix(digits, 16)
            .map(Some)
            .map_err(|_| format!("mask '{text}' is not hexadecimal"))
    }
}

/// `[meta.serial.checksum]`, with a served [`crate::model::FrameChecksum`]'s keys.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(optional_fields = nullable))]
#[serde(rename_all = "camelCase")]
pub struct SerialChecksumFields {
    pub name: Option<String>,
    pub algorithm: String,
    #[serde(alias = "start_byte")]
    pub start_byte: i32,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(alias = "byte_length", default = "one")]
    pub byte_length: u32,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(alias = "calc_start_byte", default)]
    pub calc_start_byte: i32,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(alias = "calc_end_byte", default)]
    pub calc_end_byte: Option<i32>,
    #[serde(alias = "byte_order")]
    pub endianness: Option<Endianness>,
    pub polynomial: Option<u16>,
    pub init: Option<u16>,
    #[serde(alias = "xor_out")]
    pub xor_out: Option<u16>,
    #[serde(alias = "reflect_in")]
    pub reflect_in: Option<bool>,
    #[serde(alias = "reflect_out")]
    pub reflect_out: Option<bool>,
    pub offset: Option<u8>,
    #[cfg_attr(
        feature = "ts",
        ts(optional = nullable, type = "string | Array<string> | null")
    )]
    #[serde(default, deserialize_with = "one_or_many")]
    pub notes: Vec<String>,
}

fn one() -> u32 {
    1
}

fn one_or_many<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Notes {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Option::<Notes>::deserialize(d)? {
        None => Vec::new(),
        Some(Notes::One(one)) => vec![one],
        Some(Notes::Many(many)) => many,
    })
}

fn blank_is_none<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    d: D,
) -> Result<Option<T>, D::Error> {
    match Option::<serde_json::Value>::deserialize(d)? {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(v) => serde_json::from_value(v)
            .map(Some)
            .map_err(D::Error::custom),
    }
}

/// Null, which is `Some(None)`, apart from a field that isn't there.
fn sent<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// `T | ""` in TypeScript, for a field [`blank_is_none`] reads.
#[cfg(feature = "ts")]
struct OrBlank<T>(std::marker::PhantomData<T>);

#[cfg(feature = "ts")]
impl<T: ts_rs::TS> ts_rs::TS for OrBlank<T> {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(cfg: &ts_rs::Config) -> String {
        format!("{} | \"\"", T::name(cfg))
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        format!("{} | \"\"", T::inline(cfg))
    }

    fn visit_dependencies(v: &mut impl ts_rs::TypeVisitor)
    where
        Self: 'static,
    {
        T::visit_dependencies(v);
    }

    fn visit_generics(v: &mut impl ts_rs::TypeVisitor)
    where
        Self: 'static,
    {
        T::visit_generics(v);
        v.visit::<T>();
    }
}

/// `[meta.modbus]`, for [`super::EditOp::SetModbusConfig`]. Function codes are kept.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(optional_fields = nullable))]
#[serde(default, rename_all = "camelCase")]
pub struct ModbusConfigFields {
    #[serde(alias = "device_address")]
    pub device_address: Option<u8>,
    #[serde(alias = "register_base")]
    pub register_base: Option<u8>,
    #[serde(alias = "default_interval")]
    pub default_interval: Option<u64>,
    #[serde(alias = "default_byte_order")]
    pub default_byte_order: Option<Endianness>,
    #[serde(alias = "default_word_order")]
    pub default_word_order: Option<Endianness>,
    /// Kept as it is when not sent, and removed by null.
    #[cfg_attr(feature = "ts", ts(as = "Option<u16>"))]
    #[serde(deserialize_with = "sent")]
    pub port: Option<Option<u16>>,
}

pub(super) enum Field {
    Absent,
    Value(Value),
    /// The listed keys are written and any other key is kept.
    Record(Record),
    /// A [`Field::Record`] that is an inline table where there is none yet.
    Inline(Record),
    /// Keyed by data, so a key that is not listed is removed.
    Map(Vec<(String, Field)>),
}

pub(super) type Record = Vec<(&'static str, Field)>;

pub(super) fn val(v: impl Into<Value>) -> Field {
    Field::Value(v.into())
}

pub(super) fn opt(v: Option<impl Into<Value>>) -> Field {
    v.map_or(Field::Absent, val)
}

fn map(entries: Vec<(String, Field)>) -> Field {
    if entries.is_empty() {
        Field::Absent
    } else {
        Field::Map(entries)
    }
}

pub(super) fn uint(v: Option<impl Into<u64>>) -> Field {
    opt(v.map(|n| n.into() as i64))
}

pub(super) fn above_zero(key: &str, n: Option<u32>) -> Result<Field, String> {
    match n {
        Some(0) => Err(format!("{key} must be above zero")),
        n => Ok(uint(n)),
    }
}

fn hex(n: u32) -> Value {
    int_value("mask", n.into())
}

fn trimmed(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

pub(super) fn text(v: &Option<String>) -> Field {
    opt(trimmed(v))
}

/// `v`, unless it is what the frame resolves to without it.
fn own<T: PartialEq>(v: Option<T>, inherited: Option<T>) -> Option<T> {
    v.filter(|v| inherited.as_ref() != Some(v))
}

fn order(v: Option<Endianness>) -> Field {
    opt(v.map(|e| match e {
        Endianness::Big => "big",
        Endianness::Little => "little",
    }))
}

/// Trimmed, blank ones dropped; one is a string and more an array.
pub(super) fn notes<'a>(notes: impl IntoIterator<Item = &'a str>) -> Field {
    let kept: Vec<&str> = notes
        .into_iter()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .collect();
    match kept[..] {
        [] => Field::Absent,
        [one] => val(one),
        _ => val(Value::Array(kept.into_iter().collect())),
    }
}

fn note_list(list: &[String]) -> Field {
    notes(list.iter().map(String::as_str))
}

fn display(hint: &DisplayHint) -> Value {
    if hint.options.is_empty() {
        return hint.widget.as_str().into();
    }
    let mut table = InlineTable::new();
    table.insert("widget", hint.widget.as_str().into());
    for (k, v) in &hint.options {
        if let Some(v) = json_to_value(k, v) {
            table.insert(k, v);
        }
    }
    Value::InlineTable(table)
}

fn mask(mask: &Option<Mask>) -> Result<Field, String> {
    let value = mask.as_ref().map(Mask::value).transpose()?.flatten();
    Ok(opt(value.map(hex)))
}

fn header_fields(
    fields: &BTreeMap<String, HeaderFieldFields>,
    protocol: Protocol,
) -> Result<Field, String> {
    let mut entries = Vec::new();
    for (name, f) in fields {
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let (mask, start_byte, bytes) = match f.placement(name, protocol)? {
            None => continue,
            Some(Placement::Mask(mask)) => (val(hex(mask)), Field::Absent, Field::Absent),
            Some(Placement::Position(start_byte, bytes)) => (
                Field::Absent,
                val(i64::from(start_byte)),
                val(i64::from(bytes)),
            ),
        };
        let field = Field::Record(vec![
            ("mask", mask),
            ("start_byte", start_byte),
            ("bytes", bytes),
            ("shift", uint(f.shift.filter(|s| *s != 0))),
            ("format", opt(f.format.as_deref().filter(|f| *f != "hex"))),
            (
                "byte_order",
                order(f.byte_order.filter(|e| *e != Endianness::Big)),
            ),
            ("endianness", Field::Absent),
        ]);
        entries.push((name.to_string(), field));
    }
    Ok(map(entries))
}

enum Placement {
    Mask(u32),
    /// One no mask can say.
    Position(i32, u32),
}

impl HeaderFieldFields {
    /// `None` when blank.
    fn placement(&self, name: &str, protocol: Protocol) -> Result<Option<Placement>, String> {
        match (self.mask.value()?, self.start_byte, self.bytes) {
            (mask, None, None) => Ok(mask.map(Placement::Mask)),
            _ if protocol != Protocol::Serial => {
                Err(format!("CAN header field '{name}' takes a mask"))
            }
            (None, Some(start_byte), bytes) if bytes != Some(0) => {
                let bytes = bytes.unwrap_or(1);
                Ok(Some(header_mask(start_byte, bytes).map_or(
                    Placement::Position(start_byte, bytes),
                    Placement::Mask,
                )))
            }
            (Some(_), _, _) => Err(format!(
                "header field '{name}' takes a mask or a start byte and bytes, not both"
            )),
            _ => Err(format!(
                "header field '{name}' needs a start byte and at least one byte"
            )),
        }
    }
}

impl SignalFields {
    fn record(&self) -> Record {
        let mut labels: Vec<_> = self.enum_map.iter().collect();
        labels.sort_by_key(|(k, _)| (k.parse::<i64>().ok(), k.as_str()));
        let labels = labels
            .into_iter()
            .map(|(k, v)| (k.clone(), val(v.as_str())));
        vec![
            ("name", val(self.name.as_str())),
            ("start_bit", val(i64::from(self.start_bit))),
            ("bit_length", val(i64::from(self.bit_length))),
            ("factor", opt(self.factor.filter(|f| *f != 1.0))),
            ("offset", opt(self.offset.filter(|o| *o != 0.0))),
            ("unit", text(&self.unit)),
            ("signed", opt(self.signed.filter(|s| *s))),
            ("byte_order", order(self.byte_order)),
            ("endianness", Field::Absent),
            ("word_order", order(self.word_order)),
            ("min", opt(self.min)),
            ("max", opt(self.max)),
            ("writable", opt(self.writable.filter(|w| *w))),
            ("format", text(&self.format)),
            ("confidence", opt(self.confidence.map(Confidence::as_str))),
            ("enum", map(labels.collect())),
            ("notes", note_list(&self.notes)),
            ("display", opt(self.display.as_ref().map(display))),
        ]
    }
}

/// What a frame resolves to with none of its own inheritable keys.
#[derive(Default)]
struct Inherited {
    length: Option<u32>,
    transmitter: Option<String>,
    interval: Option<u64>,
    extended: Option<bool>,
    fd: Option<bool>,
}

impl Inherited {
    fn of(frame: &Frame) -> Self {
        Self {
            length: match frame.protocol {
                Protocol::Can => frame
                    .inherited_fields
                    .iter()
                    .any(|f| f == "length")
                    .then_some(frame.length),
                Protocol::Modbus => frame.modbus_register_count.map(u32::from),
                Protocol::Serial => Some(frame.length),
                Protocol::Uds => None,
            },
            transmitter: frame.transmitter.clone(),
            interval: frame.interval,
            extended: frame.is_extended,
            fd: frame.is_fd,
        }
    }
}

impl FrameFields {
    fn record(
        &self,
        protocol: Protocol,
        key: &str,
        inherited: &Inherited,
    ) -> Result<Record, String> {
        if protocol == Protocol::Modbus && self.length == Some(0) {
            return Err("a Modbus frame covers at least one register".to_string());
        }
        let length = self.length.filter(|n| match protocol {
            Protocol::Can => true,
            Protocol::Serial | Protocol::Uds => *n > 0,
            Protocol::Modbus => *n != 1,
        });
        let transmitter = own(trimmed(&self.transmitter), inherited.transmitter.as_deref());
        let mut record = vec![
            ("length", uint(own(length, inherited.length))),
            ("transmitter", opt(transmitter)),
            (
                "interval_ms",
                uint(own(self.interval_ms, inherited.interval)),
            ),
            ("interval", Field::Absent),
            ("tx", Field::Absent),
            ("notes", note_list(&self.notes)),
        ];
        match protocol {
            Protocol::Can => record.extend([
                ("extended", opt(own(self.extended, inherited.extended))),
                ("fd", opt(own(self.fd, inherited.fd))),
                ("bus", uint(self.bus)),
                ("copy", text(&self.copy)),
                ("mirror_of", text(&self.mirror_of)),
            ]),
            Protocol::Serial => record.push((
                "delimiter",
                opt((!self.delimiter.is_empty())
                    .then(|| Value::Array(self.delimiter.iter().map(|b| i64::from(*b)).collect()))),
            )),
            Protocol::Modbus => record.extend([
                (
                    "register_number",
                    uint(
                        self.register_number
                            .filter(|n| parse_id(key) != Some(u32::from(*n))),
                    ),
                ),
                ("node_address", uint(self.node_address)),
                (
                    "register_type",
                    opt(self
                        .register_type
                        .filter(|t| *t != RegisterType::Holding)
                        .map(RegisterType::as_str)),
                ),
            ]),
            Protocol::Uds => {}
        }
        Ok(record)
    }

    /// Refuses what `validate` reports of these keys. A value `existing`
    /// already holds keeps its spelling.
    fn uds_record(&self, key: &str, existing: &dyn TableLike) -> Result<Record, String> {
        let bytes = |field: &Option<UdsHexBytes>, key| {
            field
                .as_ref()
                .map(|b| b.bytes(key))
                .transpose()
                .map(Option::flatten)
        };
        let request = bytes(&self.request, "request")?
            .map(|r| canonical_request(&r))
            .ok_or("A UDS frame requires request, the hex bytes that identify it")?;
        let response = bytes(&self.response, "response")?;
        let length = self.length.filter(|n| *n > 0);
        let problem = request_problem(&request)
            .or_else(|| response_problem(&request, response.as_deref()?))
            .or_else(|| {
                (self.session.iter())
                    .any(|&s| !is_session(s.into()))
                    .then(|| SESSION_RULE.into())
            })
            .or_else(|| {
                (self.security)
                    .is_some_and(|s| !is_security_level(s.into()))
                    .then(|| SECURITY_RULE.into())
            })
            .or_else(|| {
                length
                    .is_some_and(|n| !is_length(n))
                    .then(|| LENGTH_RULE.into())
            });
        if let Some(problem) = problem {
            return Err(problem);
        }

        let side = self.side.unwrap_or(UdsSide::Response);
        let sessions: Vec<Value> = self.session.iter().map(|s| hex_byte(*s)).collect();
        let session_of = |old: &Value| match old {
            Value::Array(ids) => ids.iter().map(as_byte).collect(),
            id => as_byte(id).map(|id| vec![id]),
        };
        Ok(vec![
            (
                "name",
                kept(
                    existing,
                    "name",
                    |old| old.as_str() == trimmed(&self.name),
                    opt(own(trimmed(&self.name), Some(key))),
                ),
            ),
            ("node", text(&self.node)),
            (
                "request",
                hex_field(existing, "request", &request, canonical_request),
            ),
            (
                "side",
                kept(
                    existing,
                    "side",
                    |old| old.as_str().and_then(parse_side) == Some(side),
                    opt((side == UdsSide::Request).then_some("request")),
                ),
            ),
            (
                "response",
                response.map_or(Field::Absent, |r| {
                    hex_field(existing, "response", &r, <[u8]>::to_vec)
                }),
            ),
            ("length", uint(length)),
            (
                "session",
                kept(
                    existing,
                    "session",
                    |old| session_of(old).as_deref() == Some(self.session.as_slice()),
                    match &sessions[..] {
                        [] => Field::Absent,
                        [one] => val(one.clone()),
                        _ => val(Value::Array(sessions.into_iter().collect())),
                    },
                ),
            ),
            ("security", opt(self.security.map(hex_byte))),
            ("notes", notes_field(existing, &self.notes)),
        ])
    }

    fn without_inheritable(&self) -> Self {
        Self {
            length: None,
            transmitter: None,
            interval_ms: None,
            extended: None,
            fd: None,
            ..self.clone()
        }
    }

    /// One signal over the registers (16 bits each) or coils (1 bit each).
    fn modbus_seed(&self, key: &str) -> SignalFields {
        let count = self.length.unwrap_or(1);
        let bank = self
            .register_type
            .unwrap_or(RegisterType::Holding)
            .is_register_bank();
        SignalFields {
            name: key.to_string(),
            bit_length: if bank { count * 16 } else { count },
            byte_order: bank.then_some(Endianness::Big),
            ..Default::default()
        }
    }
}

impl MuxFields {
    fn record(&self, name: String) -> Record {
        vec![
            ("name", val(name)),
            ("start_bit", val(i64::from(self.start_bit))),
            ("bit_length", val(i64::from(self.bit_length))),
            ("notes", note_list(&self.notes)),
        ]
    }
}

impl MetaFields {
    pub(super) fn record(&self) -> Result<Record, String> {
        if self.default_frame == Some(Protocol::Uds) {
            return Err("A UDS frame is never a catalogue's own protocol".to_string());
        }
        Ok(vec![
            ("name", val(self.name.as_str())),
            ("version", val(i64::from(self.version))),
            (
                "default_frame",
                opt(self.default_frame.map(Protocol::as_str)),
            ),
        ])
    }
}

impl TunnelFields {
    fn record(&self, existing: &dyn TableLike) -> Record {
        let isotp = self.protocol == TunnelProtocol::IsoTp;
        let modbus = !isotp;
        let addressing = self
            .addressing
            .filter(|a| isotp && *a != IsoTpTunnelAddressing::Normal);
        let address = self.address.filter(|_| addressing.is_some());
        let id = |key, id: Option<u32>| match id.filter(|_| isotp) {
            Some(id) => kept(
                existing,
                key,
                |old| can_id(old) == Some(id),
                val(format!("0x{id:X}")),
            ),
            None => Field::Absent,
        };
        vec![
            ("protocol", val(self.protocol.toml_name())),
            (
                "device_address",
                uint(self.device_address.filter(|_| modbus)),
            ),
            (
                "vendor_functions",
                opt((modbus && !self.vendor_functions.is_empty()).then(|| {
                    Value::Array(self.vendor_functions.iter().map(|f| hex_byte(*f)).collect())
                })),
            ),
            (
                "allow_broadcast",
                kept(
                    existing,
                    "allow_broadcast",
                    |old| modbus && old.as_bool() == Some(self.allow_broadcast.unwrap_or(false)),
                    opt(self.allow_broadcast.filter(|b| *b && modbus)),
                ),
            ),
            ("peer", id("peer", self.peer)),
            (
                "addressing",
                kept(
                    existing,
                    "addressing",
                    |old| {
                        isotp
                            && old.as_str().and_then(parse_tunnel_addressing)
                                == Some(self.addressing.unwrap_or(IsoTpTunnelAddressing::Normal))
                    },
                    opt(addressing.map(IsoTpTunnelAddressing::toml_name)),
                ),
            ),
            ("address", opt(address.map(hex_byte))),
            (
                "peer_address",
                kept(
                    existing,
                    "peer_address",
                    |old| address.is_some() && as_byte(old) == self.peer_address.or(address),
                    opt(self
                        .peer_address
                        .filter(|p| address.is_some() && Some(*p) != address)
                        .map(hex_byte)),
                ),
            ),
            ("functional", id("functional", self.functional)),
            (
                "carries",
                kept(
                    existing,
                    "carries",
                    |old| {
                        isotp
                            && old.as_str().and_then(parse_tunnel_payload)
                                == Some(self.carries.unwrap_or(IsoTpTunnelPayload::Raw))
                    },
                    opt((isotp && self.carries == Some(IsoTpTunnelPayload::Uds)).then_some("uds")),
                ),
            ),
            ("node", opt(trimmed(&self.node).filter(|_| isotp))),
            ("notes", notes_field(existing, &self.notes)),
        ]
    }
}

impl UdsConfigFields {
    pub(super) fn record(&self) -> Record {
        vec![
            ("default_byte_order", order(self.default_byte_order)),
            ("dtc_format", opt(self.dtc_format.map(DtcFormat::toml_name))),
        ]
    }
}

impl UdsEntryFields {
    fn record(&self, table: UdsTableName, existing: &dyn TableLike) -> Record {
        let mut record = vec![("name", text(&self.name))];
        if table == UdsTableName::Service {
            let safety = self.safety.map(|s| safety_tag(s.class()));
            record.push(("safety", opt(safety)));
        }
        record.push(("notes", notes_field(existing, &self.notes)));
        record
    }
}

impl UdsTableName {
    fn as_str(self) -> &'static str {
        match self {
            UdsTableName::Session => "session",
            UdsTableName::Security => "security",
            UdsTableName::Dtc => "dtc",
            UdsTableName::Service => "service",
            UdsTableName::Nrc => "nrc",
        }
    }

    /// `0x` and the key's bytes in upper-case hex: three for a DTC, else one.
    fn key_text(self, key: u32) -> String {
        match self {
            UdsTableName::Dtc => format!("0x{key:06X}"),
            _ => format!("0x{key:02X}"),
        }
    }
}

fn hex_byte(n: u8) -> Value {
    hex_value(n.into(), 2)
}

fn as_byte(value: &Value) -> Option<u8> {
    value.as_integer().and_then(|i| u8::try_from(i).ok())
}

/// `new`, unless `existing` holds a value that reads as the same, which keeps
/// its spelling.
fn kept(
    existing: &dyn TableLike,
    key: &str,
    reads_as_new: impl Fn(&Value) -> bool,
    new: Field,
) -> Field {
    match existing.get(key).and_then(Item::as_value) {
        Some(old) if reads_as_new(old) => Field::Value(old.clone()),
        _ => new,
    }
}

/// `bytes` as hex, unless the value written reads as the same bytes once
/// `same` has made both comparable.
fn hex_field(
    existing: &dyn TableLike,
    key: &str,
    bytes: &[u8],
    same: fn(&[u8]) -> Vec<u8>,
) -> Field {
    let reads_as = |old: &Value| {
        old.as_str()
            .and_then(|text| hex::parse_bytes(text).ok())
            .is_some_and(|old| same(&old) == same(bytes))
    };
    kept(
        existing,
        key,
        reads_as,
        val(hex::format_bytes(bytes, " ", hex::Case::Upper)),
    )
}

/// A one-note list keeps its spelling while its notes are unchanged.
fn notes_field(existing: &dyn TableLike, list: &[String]) -> Field {
    let new: Vec<&str> = list
        .iter()
        .map(|n| n.trim())
        .filter(|n| !n.is_empty())
        .collect();
    let reads_as = |old: &Value| match old {
        Value::String(note) => new == [note.value().as_str()],
        Value::Array(notes) => notes
            .iter()
            .map(Value::as_str)
            .eq(new.iter().map(|n| Some(*n))),
        _ => false,
    };
    kept(existing, "notes", reads_as, note_list(list))
}

fn can_id(value: &Value) -> Option<u32> {
    match value {
        Value::String(s) => parse_id(s.value()),
        Value::Integer(i) => u32::try_from(*i.value()).ok(),
        _ => None,
    }
}

impl CanConfigFields {
    fn record(&self, file_states_byte_order: bool) -> Result<Record, String> {
        let decode_default = EffectiveDefaults::default().can_byte_order;
        let byte_order = self
            .default_byte_order
            .filter(|o| file_states_byte_order || *o != decode_default);
        let mut record = vec![
            ("default_byte_order", order(byte_order)),
            ("default_endianness", Field::Absent),
            ("default_interval", uint(self.default_interval)),
            ("default_extended", opt(self.default_extended)),
            ("default_fd", opt(self.default_fd)),
            ("frame_id_mask", mask(&self.frame_id_mask)?),
            ("fields", header_fields(&self.fields, Protocol::Can)?),
        ];
        for (key, rate) in [
            ("bitrate", self.bitrate),
            ("data_bitrate", self.data_bitrate),
        ] {
            if let Some(rate) = rate {
                record.push((key, above_zero(key, rate)?));
            }
        }
        Ok(record)
    }
}

impl SerialConfigFields {
    pub(super) fn record(&self) -> Result<Record, String> {
        let checksum = self.checksum.as_ref().map_or(Field::Absent, |c| {
            Field::Record(vec![
                ("name", text(&c.name)),
                ("algorithm", val(c.algorithm.as_str())),
                ("start_byte", val(i64::from(c.start_byte))),
                ("byte_length", val(i64::from(c.byte_length))),
                ("calc_start_byte", val(i64::from(c.calc_start_byte))),
                ("calc_end_byte", opt(c.calc_end_byte.map(i64::from))),
                ("endianness", order(c.endianness)),
                ("byte_order", Field::Absent),
                ("big_endian", Field::Absent),
                ("polynomial", uint(c.polynomial)),
                ("init", uint(c.init)),
                ("xor_out", uint(c.xor_out)),
                ("reflect_in", opt(c.reflect_in)),
                ("reflect_out", opt(c.reflect_out)),
                ("offset", uint(c.offset)),
                ("notes", note_list(&c.notes)),
            ])
        });
        Ok(vec![
            (
                "encoding",
                opt(trimmed(&self.encoding).map(|e| {
                    e.parse::<crate::FramingMode>()
                        .map_or_else(|_| e.to_string(), |mode| mode.to_string())
                })),
            ),
            ("byte_order", order(self.byte_order)),
            ("frame_id_mask", mask(&self.frame_id_mask)?),
            ("header_length", uint(self.header_length.filter(|n| *n > 0))),
            (
                "min_frame_length",
                uint(self.min_frame_length.filter(|n| *n > 0)),
            ),
            ("fields", header_fields(&self.fields, Protocol::Serial)?),
            ("checksum", checksum),
        ])
    }
}

impl ModbusConfigFields {
    pub(super) fn record(&self) -> Result<Record, String> {
        let mut record = vec![
            ("device_address", uint(self.device_address)),
            ("register_base", uint(self.register_base)),
            ("default_interval", uint(self.default_interval)),
            ("default_byte_order", order(self.default_byte_order)),
            ("byte_order", Field::Absent),
            ("default_word_order", order(self.default_word_order)),
        ];
        if let Some(port) = self.port {
            record.push(("port", above_zero("port", port.map(u32::from))?));
        }
        Ok(record)
    }
}

fn protocol_of(key: &str) -> Option<Protocol> {
    [
        Protocol::Can,
        Protocol::Serial,
        Protocol::Modbus,
        Protocol::Uds,
    ]
    .into_iter()
    .find(|p| p.as_str() == key)
}

pub(super) fn write_record(tbl: &mut dyn TableLike, record: Record) {
    for (key, field) in record {
        write_field(tbl, key, field);
    }
}

pub(super) fn write_field(tbl: &mut dyn TableLike, key: &str, field: Field) {
    match field {
        Field::Absent => {
            tbl.remove(key);
        }
        Field::Value(new) => match tbl.get_mut(key) {
            Some(Item::Value(old)) if same_value(old, &new) => {}
            Some(Item::Value(old)) => {
                let decor = old.decor().clone();
                *old = new;
                *old.decor_mut() = decor;
            }
            _ => {
                tbl.insert(key, Item::Value(new));
            }
        },
        Field::Record(record) => write_record(child_table(tbl, key), record),
        Field::Inline(record) => {
            if let Some(item) = tbl.get_mut(key)
                && item.is_table_like()
            {
                edit_table(item, |child| write_record(child, record));
            } else {
                let mut child = InlineTable::new();
                write_record(&mut child, record);
                write_field(tbl, key, val(child));
            }
        }
        Field::Map(entries) => {
            let child = child_table(tbl, key);
            let stale: Vec<String> = child
                .iter()
                .map(|(k, _)| k.to_string())
                .filter(|k| !entries.iter().any(|(e, _)| e == k))
                .collect();
            for k in stale {
                child.remove(&k);
            }
            for (k, field) in entries {
                write_field(child, &k, field);
            }
        }
    }
}

fn child_table<'a>(tbl: &'a mut dyn TableLike, key: &str) -> &'a mut dyn TableLike {
    if !tbl.get(key).is_some_and(Item::is_table_like) {
        let mut child = Table::new();
        child.set_implicit(true);
        tbl.insert(key, Item::Table(child));
    }
    tbl.get_mut(key)
        .and_then(Item::as_table_like_mut)
        .expect("just made a table")
}

/// Equal as TOML values, whatever their formatting: an unchanged value keeps
/// its representation and its comment.
fn same_value(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(x), Value::String(y)) => x.value() == y.value(),
        (Value::Integer(x), Value::Integer(y)) => x.value() == y.value(),
        (Value::Float(x), Value::Float(y)) => x.value() == y.value(),
        (Value::Integer(i), Value::Float(f)) | (Value::Float(f), Value::Integer(i)) => {
            *i.value() as f64 == *f.value()
        }
        (Value::Boolean(x), Value::Boolean(y)) => x.value() == y.value(),
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(a, b)| same_value(a, b))
        }
        (Value::InlineTable(x), Value::InlineTable(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|w| same_value(v, w)))
        }
        _ => false,
    }
}

fn signal_order(a: &dyn TableLike, b: &dyn TableLike) -> Ordering {
    ["start_bit", "bit_length", "name"]
        .into_iter()
        .map(|k| {
            cmp_value(
                a.get(k).and_then(Item::as_value),
                b.get(k).and_then(Item::as_value),
            )
        })
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

pub(super) fn upsert_signal(
    doc: &mut DocumentMut,
    owner_path: &[String],
    index: Option<usize>,
    signal: &SignalFields,
) -> Result<(), String> {
    edit_table(navigate_create(doc, owner_path, true), |owner| {
        if !owner.contains_key("signals") {
            owner.insert("signals", Item::ArrayOfTables(ArrayOfTables::new()));
        }
        match owner.get_mut("signals") {
            // Rebuilt from clones, as in `upsert_aot`: each keeps its comment block.
            Some(Item::ArrayOfTables(aot)) => {
                let mut tables: Vec<Table> = aot.iter().cloned().collect();
                let mut t = match index {
                    Some(i) if i < tables.len() => tables.remove(i),
                    _ => {
                        let mut t = Table::new();
                        t.decor_mut().set_prefix("\n");
                        t
                    }
                };
                write_record(&mut t, signal.record());
                let pos = tables
                    .iter()
                    .position(|e| signal_order(e, &t).is_gt())
                    .unwrap_or(tables.len());
                tables.insert(pos, t);
                aot.clear();
                for t in tables {
                    aot.push(t);
                }
            }
            Some(Item::Value(Value::Array(arr))) => {
                let mut t = match index {
                    Some(i) if i < arr.len() => match arr.remove(i) {
                        Value::InlineTable(t) => t,
                        _ => InlineTable::new(),
                    },
                    _ => InlineTable::new(),
                };
                write_record(&mut t, signal.record());
                let pos = arr
                    .iter()
                    .position(|v| {
                        v.as_inline_table()
                            .is_some_and(|e| signal_order(e, &t).is_gt())
                    })
                    .unwrap_or(arr.len());
                arr.insert(pos, Value::InlineTable(t));
            }
            _ => return Err("`signals` is not an array of tables".to_string()),
        }
        Ok(())
    })
}

fn frame_key(key: &str) -> Result<&str, String> {
    match norm(key).trim() {
        "" => Err("a frame key is required".to_string()),
        key => Ok(key),
    }
}

fn frame_path(protocol: Protocol, key: &str) -> [String; 3] {
    ["frame", protocol.as_str(), key].map(String::from)
}

pub(super) fn set_frame(
    doc: &mut DocumentMut,
    protocol: Protocol,
    key: &str,
    rename_from: Option<&str>,
    frame: &FrameFields,
) -> Result<(), String> {
    let key = frame_key(key)?;
    let clashed = match protocol {
        Protocol::Uds => clashes(&parsed(doc)?.1, rename_from.map_or(key, norm)),
        _ => Vec::new(),
    };
    op_upsert_frame(
        doc,
        protocol.as_str(),
        key,
        &Default::default(),
        &[],
        rename_from,
        &[],
    )?;
    if protocol == Protocol::Uds {
        return set_uds_frame(doc, key, &frame_path(protocol, key), frame, &clashed);
    }
    let inherited = inherited(doc, protocol, key, frame)?;
    set_table(
        doc,
        ["frame", protocol.as_str(), key],
        frame.record(protocol, key, &inherited)?,
    );
    Ok(())
}

/// The document as TOML and as a catalogue.
fn parsed(doc: &DocumentMut) -> Result<(toml::Value, Catalogue), String> {
    let text = doc.to_string();
    let root: toml::Value = toml::from_str(&text).map_err(|e| e.to_string())?;
    let catalogue = Catalogue::parse_root(&root, &text);
    Ok((root, catalogue))
}

/// The frames UDS frame `key` clashes with, by key, and why.
fn clashes(catalogue: &Catalogue, key: &str) -> Vec<(String, String)> {
    let Some(frame) = catalogue.uds_frames().find(|f| f.key == key) else {
        return Vec::new();
    };
    catalogue
        .uds_frames()
        .filter(|f| f.key != key)
        .filter_map(|other| Some((other.key.clone(), clash(other, frame)?)))
        .collect()
}

/// Refuses what `validate` would report of the frame, a clash it already had
/// excepted.
fn set_uds_frame(
    doc: &mut DocumentMut,
    key: &str,
    path: &[String],
    frame: &FrameFields,
    clashed: &[(String, String)],
) -> Result<(), String> {
    edit_table(navigate_create(doc, path, true), |table| {
        let record = frame.uds_record(key, table)?;
        write_record(table, record);
        Ok::<_, String>(())
    })?;
    let (root, catalogue) = parsed(doc)?;
    if let Some(node) = trimmed(&frame.node).filter(|node| !declares_node(&root, node)) {
        return Err(no_such_node(node));
    }
    match clashes(&catalogue, key)
        .into_iter()
        .find(|(other, _)| !clashed.iter().any(|(before, _)| before == other))
    {
        Some((_, why)) => Err(why),
        None => Ok(()),
    }
}

/// Worked out by parsing the document with the frame's inheritable keys removed.
fn inherited(
    doc: &DocumentMut,
    protocol: Protocol,
    key: &str,
    frame: &FrameFields,
) -> Result<Inherited, String> {
    let mut probe = doc.clone();
    let bare = frame
        .without_inheritable()
        .record(protocol, key, &Inherited::default())?;
    set_table(&mut probe, ["frame", protocol.as_str(), key], bare);
    Ok(Catalogue::parse(&probe.to_string())
        .ok()
        .and_then(|c| c.frame_by_key(protocol, key).map(Inherited::of))
        .unwrap_or_default())
}

pub(super) fn add_frame(
    doc: &mut DocumentMut,
    protocol: Protocol,
    key: &str,
    frame: &FrameFields,
) -> Result<(), String> {
    let key = frame_key(key)?;
    let path = frame_path(protocol, key);
    if table_exists(doc, &path) {
        return Err(format!("frame '{key}' already exists"));
    }
    set_frame(doc, protocol, key, None, frame)?;
    if protocol == Protocol::Modbus {
        upsert_signal(doc, &path, None, &frame.modbus_seed(key))?;
    }
    Ok(())
}

/// `(key, cases)` of a frame or mux case path, `["frame", protocol, key, ("mux", case)…]`.
fn mux_owner(path: &[String]) -> Result<(&str, Vec<&str>), String> {
    let bad = || format!("'{}' is not a frame or mux case", path.join("."));
    let [frame, protocol, key, cases @ ..] = path else {
        return Err(bad());
    };
    if frame != "frame" || protocol_of(protocol).is_none() || cases.len() % 2 != 0 {
        return Err(bad());
    }
    let cases = cases
        .chunks(2)
        .map(|pair| (pair[0] == "mux").then(|| norm(&pair[1])))
        .collect::<Option<_>>()
        .ok_or_else(bad)?;
    Ok((norm(key), cases))
}

/// The name a new mux at `owner_path` gets: `mux_<frame>_<case>…_<start>_<length>`,
/// the frame by its numeric id when it has one, every part reduced to `[A-Za-z0-9_]`.
pub fn mux_name(owner_path: &[String], start_bit: u32, bit_length: u32) -> Result<String, String> {
    let (key, cases) = mux_owner(owner_path)?;
    let frame = parse_id(key).map_or_else(|| sanitise(key), |id| id.to_string());
    let parts = ["mux".to_string(), frame]
        .into_iter()
        .chain(cases.into_iter().map(sanitise))
        .chain([start_bit.to_string(), bit_length.to_string()]);
    Ok(parts.collect::<Vec<_>>().join("_"))
}

fn sanitise(part: &str) -> String {
    part.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("_")
}

/// The frame and every mux on the path must exist; a case may be new.
pub(super) fn set_mux(
    doc: &mut DocumentMut,
    owner_path: &[String],
    mux: &MuxFields,
) -> Result<(), String> {
    mux_owner(owner_path)?;
    let missing = (2..owner_path.len())
        .filter(|i| *i == 2 || owner_path[*i] == "mux")
        .find(|i| !table_exists(doc, &owner_path[..=*i]));
    if let Some(i) = missing {
        return Err(format!("'{}' does not exist", owner_path[..=i].join(".")));
    }
    let name = match mux.name.trim() {
        "" => mux_name(owner_path, mux.start_bit, mux.bit_length)?,
        name => name.to_string(),
    };
    set_table(
        doc,
        owner_path.iter().map(String::as_str).chain(["mux"]),
        mux.record(name),
    );
    Ok(())
}

pub(super) fn set_can_config(
    doc: &mut DocumentMut,
    config: &CanConfigFields,
) -> Result<(), String> {
    let stated = doc.get("meta").and_then(|m| m.get("can")).is_some_and(|c| {
        c.get("default_byte_order")
            .or(c.get("default_endianness"))
            .is_some()
    });
    set_table(doc, ["meta", "can"], config.record(stated)?);
    Ok(())
}

pub(super) fn set_tunnel(
    doc: &mut DocumentMut,
    key: &str,
    tunnel: Option<&TunnelFields>,
) -> Result<(), String> {
    let key = frame_key(key)?;
    let path = ["frame", "can", key, "tunnel"].map(String::from);
    let frame = &path[..3];
    if !table_exists(doc, frame) {
        return Err(format!("frame '{key}' does not exist"));
    }
    match tunnel {
        Some(tunnel) => edit_table(navigate_create(doc, &path, true), |table| {
            let record = tunnel.record(table);
            write_record(table, record);
        }),
        None => {
            let frame = item_at_mut(doc, frame).expect("the frame exists");
            // A frame its tunnel's header implied keeps a header of its own.
            if edit_table(frame, |f| f.remove("tunnel")).is_some()
                && let Item::Table(frame) = frame
            {
                frame.set_implicit(false);
            }
        }
    }
    Ok(())
}

/// Another spelling of the entry's key, as `"3"` for `0x03`, is renamed to
/// the canonical one; two spellings refuse the op. A table is sorted only
/// when its keys change.
pub(super) fn set_uds_entry(
    doc: &mut DocumentMut,
    node: Option<&str>,
    table: UdsTableName,
    key: u32,
    entry: Option<&UdsEntryFields>,
) -> Result<(), String> {
    let (_, fits, broken) = rule(table.as_str());
    if !fits(key) {
        return Err(broken.to_string());
    }
    if entry.is_some_and(|e| e.safety.is_some()) && table != UdsTableName::Service {
        return Err("safety is declared only for a vendor service".to_string());
    }
    let mut path = match node {
        None => vec!["meta".to_string()],
        Some(node) if !declares_node(&parsed(doc)?.0, node) => return Err(no_such_node(node)),
        Some(node)
            if !(doc.get("node").and_then(|nodes| nodes.get(node)))
                .is_some_and(Item::is_table_like) =>
        {
            return Err(format!(
                "[node.{node}] is not a table, so holds no uds tables"
            ));
        }
        Some(node) => vec!["node".into(), node.into()],
    };
    path.extend(["uds".into(), table.as_str().into()]);
    let entries = match entry {
        Some(_) => navigate_create(doc, &path, false)
            .as_table_like_mut()
            .expect("a table"),
        None => match item_at_mut(doc, &path).and_then(Item::as_table_like_mut) {
            Some(entries) => entries,
            None => return Ok(()),
        },
    };
    let canonical = table.key_text(key);
    let keys = key_list(entries);
    let spellings: Vec<&String> = keys.iter().filter(|k| parse_id(k) == Some(key)).collect();
    if let [first, second, ..] = &spellings[..] {
        return Err(format!(
            "'{first}' and '{second}' are the same {} key; remove one first",
            table.as_str()
        ));
    }
    if let Some(other) = spellings.first().filter(|k| ***k != canonical)
        && let Some(body) = entries.remove(other)
    {
        entries.insert(&canonical, body);
    }
    match entry {
        None => {
            entries.remove(&canonical);
        }
        Some(entry) => {
            let body = child_table(entries, &canonical);
            let body_keys = key_list(body);
            let record = entry.record(table, body);
            write_record(body, record);
            if key_list(body) != body_keys {
                respace(entries.get_mut(&canonical));
            }
        }
    }
    if key_list(entries) == keys {
        return Ok(());
    }
    let (last, parent) = path.split_last().expect("a table path");
    if entries.is_empty() {
        let mut parent = item_at_mut(doc, parent);
        if let Some(table) = parent.as_deref_mut().and_then(Item::as_table_like_mut) {
            table.remove(last);
        }
        respace(parent);
        return Ok(());
    }
    sort_numerically(item_at_mut(doc, &path));
    Ok(())
}

pub(super) fn set_table<'a>(
    doc: &mut DocumentMut,
    path: impl IntoIterator<Item = &'a str>,
    record: Record,
) {
    let path: Vec<String> = path.into_iter().map(String::from).collect();
    edit_table(navigate_create(doc, &path, true), |t| {
        write_record(t, record)
    });
}

#[cfg(test)]
mod tests;
