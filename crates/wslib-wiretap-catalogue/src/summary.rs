//! A catalogue summarised across every protocol: its counts, the defaults
//! decode applies, and one row per frame with what it resolves to. Structure
//! only; the wording and layout are the consumer's.

use serde::{Deserialize, Serialize};
use toml::Value;

use crate::UnsupportedFormat;
use crate::model::{
    Catalogue, Confidence, EffectiveDefaults, Endianness, Frame, FrameTunnel, Mux, Protocol, Signal,
};
use crate::mux_case::{CaseRange, compare_mux_case_keys, mux_case_values};
use crate::parse::CatalogueError;
use crate::uds_frame::UdsSide;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(rename = "CatalogSummary"))]
#[serde(rename_all = "camelCase")]
pub struct CatalogueSummary {
    pub name: String,
    pub version: u32,
    /// [`Meta::unsupported_format`](crate::Meta::unsupported_format).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_format: Option<UnsupportedFormat>,
    pub defaults: EffectiveDefaults,
    pub counts: SummaryCounts,
    /// By protocol (CAN, Modbus, serial, as the editor's tree, then UDS), then numeric id,
    /// then key.
    pub frames: Vec<FrameRow>,
}

/// Counts of what the catalogue defines: a mirror's inherited signals and mux
/// are its source's, counted there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct SummaryCounts {
    pub frames: ProtocolCounts,
    pub mux_frames: usize,
    /// Every mux case's included, at any depth.
    pub signals: usize,
    pub enum_signals: usize,
    pub confidence: ConfidenceCounts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct ProtocolCounts {
    pub can: usize,
    pub modbus: usize,
    pub serial: usize,
    #[serde(default)]
    pub uds: usize,
}

/// A signal with no confidence counts as `none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct ConfidenceCounts {
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub none: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct FrameRow {
    pub protocol: Protocol,
    pub key: String,
    /// `None` for a serial frame keyed by a name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub length: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transmitter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<Interval>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// [`Frame::inherited_fields`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inherited_fields: Vec<String>,
    pub signals: Vec<SignalRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux: Option<MuxRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<FrameTunnel>,
    /// [`Frame::uds_request`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds_request: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds_side: Option<UdsSide>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds_node: Option<String>,
    /// [`Frame::uds_response_prefix`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds_response_prefix: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uds_sessions: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds_security: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct Interval {
    pub ms: u64,
    /// Taken from the protocol's default rather than the frame or the frame it
    /// copies.
    pub default: bool,
}

/// A signal as the model holds it, with the byte order it decodes in: its own
/// (`signal.endianness`, from `byte_order` or `endianness`) or its protocol's default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct SignalRow {
    pub byte_order: Endianness,
    pub signal: Signal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct MuxRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub start_bit: u32,
    pub bit_length: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// In [`compare_mux_case_keys`] order.
    pub cases: Vec<CaseRow>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct CaseRow {
    pub key: String,
    /// Empty only for a value wider than 64 bits.
    pub values: Vec<CaseRange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub signals: Vec<SignalRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux: Option<Box<MuxRow>>,
}

impl CatalogueSummary {
    pub fn of(catalogue: &Catalogue) -> Self {
        let defaults = catalogue.derived_defaults();
        let mut frames: Vec<&Frame> = catalogue.frames.iter().collect();
        frames.sort_by_key(|&f| (protocol_rank(f.protocol), f.frame_id, f.key.as_str()));
        let mut counts = SummaryCounts::default();
        for frame in &frames {
            counts.add(frame);
        }
        Self {
            name: catalogue.meta.name.clone(),
            version: catalogue.meta.version,
            unsupported_format: catalogue.meta.unsupported_format,
            defaults,
            counts,
            frames: frames
                .into_iter()
                .map(|f| frame_row(catalogue, &defaults, f))
                .collect(),
        }
    }

    /// The summary of a catalogue's text, reading a legacy `[id]` table as
    /// `[frame.can]` when there is none.
    pub fn from_text(text: &str) -> Result<Self, CatalogueError> {
        let mut root: Value = toml::from_str(text)?;
        promote_legacy_ids(&mut root);
        Ok(Self::of(&Catalogue::parse_root(&root, text)))
    }
}

fn promote_legacy_ids(root: &mut Value) {
    let Some(table) = root.as_table_mut() else {
        return;
    };
    if table.get("frame").and_then(|f| f.get("can")).is_some() {
        return;
    }
    let Some(ids) = table.remove("id") else {
        return;
    };
    if let Some(frame) = table
        .entry("frame")
        .or_insert_with(|| Value::Table(Default::default()))
        .as_table_mut()
    {
        frame.insert("can".into(), ids);
    }
}

fn protocol_rank(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Can => 0,
        Protocol::Modbus => 1,
        Protocol::Serial => 2,
        Protocol::Uds => 3,
    }
}

fn inherits(frame: &Frame, field: &str) -> bool {
    frame.inherited_fields.iter().any(|f| f == field)
}

impl SummaryCounts {
    fn add(&mut self, frame: &Frame) {
        *match frame.protocol {
            Protocol::Can => &mut self.frames.can,
            Protocol::Modbus => &mut self.frames.modbus,
            Protocol::Serial => &mut self.frames.serial,
            Protocol::Uds => &mut self.frames.uds,
        } += 1;
        if frame.mux.is_some() && !inherits(frame, "mux") {
            self.mux_frames += 1;
        }
        for signal in frame.own_signals() {
            self.signals += 1;
            if signal.enum_map.is_some() {
                self.enum_signals += 1;
            }
            *match signal.confidence.unwrap_or(Confidence::None) {
                Confidence::High => &mut self.confidence.high,
                Confidence::Medium => &mut self.confidence.medium,
                Confidence::Low => &mut self.confidence.low,
                Confidence::None => &mut self.confidence.none,
            } += 1;
        }
    }
}

fn frame_row(catalogue: &Catalogue, defaults: &EffectiveDefaults, frame: &Frame) -> FrameRow {
    let byte_order = match frame.protocol {
        Protocol::Can => defaults.can_byte_order,
        Protocol::Modbus => defaults.modbus_byte_order,
        Protocol::Serial => defaults.serial_byte_order,
        Protocol::Uds => defaults.uds_byte_order,
    };
    FrameRow {
        protocol: frame.protocol,
        key: frame.key.clone(),
        frame_id: (!frame.is_keyed_by_name()).then_some(frame.frame_id),
        name: frame.name.clone(),
        length: frame.length,
        transmitter: frame.transmitter.clone(),
        bus: frame.bus,
        interval: frame.interval.map(|ms| Interval {
            ms,
            default: inherits(frame, "interval") && !copied_interval(catalogue, frame),
        }),
        notes: frame.notes.clone(),
        inherited_fields: frame.inherited_fields.clone(),
        signals: signal_rows(&frame.signals, byte_order),
        mux: frame.mux.as_ref().map(|m| mux_row(m, byte_order)),
        tunnel: frame.tunnel.clone(),
        uds_request: frame.uds_request.clone(),
        uds_side: frame.uds_side,
        uds_node: frame.uds_node.clone(),
        uds_response_prefix: frame.uds_response_prefix(),
        uds_sessions: frame.uds_sessions.clone(),
        uds_security: frame.uds_security,
    }
}

/// Whether the frame's interval is one its copy or mirror source sets (the
/// copy's, when it has both).
fn copied_interval(catalogue: &Catalogue, frame: &Frame) -> bool {
    (frame.copy_from.as_deref())
        .or(frame.mirror_of.as_deref())
        .and_then(|reference| catalogue.source_frame(frame, reference))
        .is_some_and(|source| source.interval.is_some() && !inherits(source, "interval"))
}

fn signal_rows(signals: &[Signal], default: Endianness) -> Vec<SignalRow> {
    signals
        .iter()
        .map(|s| SignalRow {
            byte_order: s.endianness.unwrap_or(default),
            signal: s.clone(),
        })
        .collect()
}

fn mux_row(mux: &Mux, byte_order: Endianness) -> MuxRow {
    let mut cases: Vec<_> = mux.cases.iter().collect();
    cases.sort_by(|(a, _), (b, _)| compare_mux_case_keys(a, b));
    MuxRow {
        name: mux.name.clone(),
        start_bit: mux.start_bit,
        bit_length: mux.bit_length,
        default: mux.default.clone(),
        notes: mux.notes.clone(),
        cases: cases
            .into_iter()
            .map(|(key, case)| CaseRow {
                key: key.clone(),
                values: mux_case_values(key).unwrap_or_default(),
                notes: case.notes.clone(),
                signals: signal_rows(&case.signals, byte_order),
                mux: case.mux.as_ref().map(|m| Box::new(mux_row(m, byte_order))),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(toml: &str) -> CatalogueSummary {
        CatalogueSummary::from_text(toml).unwrap()
    }

    fn row<'a>(s: &'a CatalogueSummary, key: &str) -> &'a FrameRow {
        s.frames.iter().find(|f| f.key == key).unwrap()
    }

    #[test]
    fn an_interval_is_the_default_only_when_neither_the_frame_nor_its_source_sets_one() {
        let s = summary(
            r#"
[meta]
name = "x"
[meta.can]
default_interval = 100
[frame.can.0x100]
interval_ms = 50
[frame.can.0x101]
copy = "0x100"
[frame.can.0x102]
[frame.can.0x103]
mirror_of = "0x102"
"#,
        );
        let interval = |key| row(&s, key).interval.map(|i| (i.ms, i.default));
        assert_eq!(interval("0x100"), Some((50, false)));
        assert_eq!(interval("0x101"), Some((50, false)));
        assert_eq!(interval("0x102"), Some((100, true)));
        assert_eq!(interval("0x103"), Some((100, true)));
    }

    #[test]
    fn a_copied_interval_is_that_of_the_frame_the_parser_copies() {
        let s = summary(
            r#"
[meta]
name = "x"
[meta.can]
default_interval = 100
[frame.can.0x000000E0]
extended = true
[frame.can.0x0E0]
interval_ms = 50
[frame.can.0x101]
copy = "0x0E0"
[frame.can.0x102]
mirror_of = "0x000000E0"
[frame.can.0x103]
copy = 224
[frame.can.0x104]
extended = true
copy = 224
"#,
        );
        let interval = |key| row(&s, key).interval.map(|i| (i.ms, i.default));
        assert_eq!(interval("0x102"), Some((100, true)));
        assert_eq!(interval("0x101"), Some((50, false)));
        assert_eq!(interval("0x103"), Some((50, false)));
        assert_eq!(interval("0x104"), Some((100, true)));
    }

    #[test]
    fn rows_run_by_protocol_then_id_then_key_and_a_named_frame_has_no_id() {
        let s = summary(
            r#"
[meta]
name = "x"
[frame.serial.heartbeat]
[frame.serial."0x20"]
[frame.modbus.b]
register_number = 7
[frame.modbus.a]
register_number = 7
[frame.can."0x200"]
[frame.can."0x100"]
"#,
        );
        let order: Vec<_> = s
            .frames
            .iter()
            .map(|f| (f.key.as_str(), f.frame_id))
            .collect();
        assert_eq!(
            order,
            [
                ("0x100", Some(0x100)),
                ("0x200", Some(0x200)),
                ("a", Some(7)),
                ("b", Some(7)),
                ("0x20", Some(0x20)),
                ("heartbeat", None),
            ]
        );
        let f = s.counts.frames;
        assert_eq!((f.can, f.modbus, f.serial), (2, 2, 2));
    }

    #[test]
    fn a_summary_round_trips_through_json() {
        let toml = include_str!("../tests/fixtures/report-edges.toml");
        let s = summary(toml);
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["frames"][0]["signals"][0]["byteOrder"], "big");
        assert_eq!(json["counts"]["frames"]["can"], 3);
        assert_eq!(serde_json::from_value::<CatalogueSummary>(json).unwrap(), s);
    }

    #[test]
    fn a_uds_row_names_its_request_side_and_node_and_a_tunnel_row_its_tunnel() {
        let s = summary(
            r#"
[meta]
name = "x"
[node.BMS]
[frame.can."0x602".tunnel]
protocol = "iso_tp"
peer = "0x612"
[frame.uds.vin]
node = "BMS"
request = "22 F1 90"
length = 17
[frame.uds.routine]
request = "31 01 02 03 04"
side = "request"
"#,
        );
        let vin = row(&s, "vin");
        assert_eq!(
            (
                vin.uds_request.as_deref(),
                vin.uds_side,
                vin.uds_node.as_deref()
            ),
            (
                Some(&[0x22, 0xF1, 0x90][..]),
                Some(UdsSide::Response),
                Some("BMS")
            )
        );
        assert_eq!((vin.frame_id, vin.length), (Some(0x22F190), 17));
        let routine = row(&s, "routine");
        assert_eq!(
            (routine.frame_id, routine.uds_side),
            (None, Some(UdsSide::Request))
        );
        let tunnel = row(&s, "0x602").tunnel.as_ref().unwrap();
        assert_eq!(
            (tunnel.peer, row(&s, "0x602").uds_request.as_ref()),
            (Some(0x612), None)
        );
        let keys: Vec<_> = s.frames.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(keys, ["0x602", "vin", "routine"]);
        assert_eq!(s.counts.frames.uds, 2);
    }

    #[test]
    fn a_uds_row_names_its_response_prefix_sessions_and_security_level() {
        let s = summary(
            r#"
[meta]
name = "x"
[frame.can.0x100]
[frame.uds.vin]
request = "22 F1 90"
[frame.uds.log]
request = "BA 01"
response = "FB 01"
session = [0x03, 0x60]
security = 0x01
"#,
        );
        let log = row(&s, "log");
        assert_eq!(
            (
                log.uds_response_prefix.as_deref(),
                &log.uds_sessions[..],
                log.uds_security
            ),
            (Some(&[0xFB, 0x01][..]), &[0x03, 0x60][..], Some(1))
        );
        let vin = row(&s, "vin");
        assert_eq!(
            vin.uds_response_prefix.as_deref(),
            Some(&[0x62, 0xF1, 0x90][..])
        );

        let json = serde_json::to_value(&s).unwrap();
        let keys = |key: &str| {
            let row = json["frames"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["key"] == key)
                .unwrap();
            ["udsResponsePrefix", "udsSessions", "udsSecurity"].map(|k| row.get(k).is_some())
        };
        assert_eq!(keys("log"), [true; 3]);
        assert_eq!(keys("vin"), [true, false, false]);
        assert_eq!(keys("0x100"), [false; 3]);
    }

    #[test]
    fn a_legacy_id_table_is_read_only_when_there_is_no_frame_can() {
        let legacy = "[id.\"0x10\"]\nlength = 4\n";
        assert_eq!(summary(legacy).frames[0].key, "0x10");
        let both = format!("{legacy}[frame.can.\"0x20\"]\n");
        let keys: Vec<_> = summary(&both).frames.into_iter().map(|f| f.key).collect();
        assert_eq!(keys, ["0x20"]);
    }

    #[test]
    fn a_signal_decodes_in_its_own_byte_order_else_its_protocols_default() {
        let s = summary(
            r#"
[meta]
name = "x"
[frame.can.0x100]
[[ frame.can.0x100.signals ]]
name = "own"
byte_order = "big"
[[ frame.can.0x100.signals ]]
name = "default"
"#,
        );
        let orders: Vec<_> = row(&s, "0x100")
            .signals
            .iter()
            .map(|r| (r.byte_order, r.signal.endianness))
            .collect();
        assert_eq!(
            orders,
            [
                (Endianness::Big, Some(Endianness::Big)),
                (Endianness::Little, None)
            ]
        );
    }
}
