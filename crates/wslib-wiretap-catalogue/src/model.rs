//! Unified catalogue model shared by all protocols (CAN, Serial, Modbus).
//!
//! This is the *resolved* representation produced by [`crate::parse`]: authoring
//! shorthands are expanded, mirror/copy inheritance is applied, and per-frame
//! defaults are folded in. It serialises to JSON for the frontend (camelCase, so
//! the generated TypeScript reads idiomatically) and is the input to
//! [`crate::decode`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
pub use wslib_bits::{DisplayHint, Endianness, SignalFormat};
use wslib_modbus::LengthRule;
pub use wslib_modbus::{Finding as ValidationError, RegisterType, UnknownRegisterType, WriteBank};

use crate::UnsupportedFormat;
use crate::device::Device;
use crate::serial_framing::FramingMode;
use crate::uds::{UdsConfig, UdsTables};
use crate::uds_frame::UdsSide;

/// Which wire protocol a frame/catalogue uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Can,
    Serial,
    Modbus,
    /// Messages an ISO-TP tunnel carries; never a catalogue's own protocol.
    Uds,
}

impl Protocol {
    /// The same lowercase spelling serde writes, and a frame table's key.
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Can => "can",
            Protocol::Serial => "serial",
            Protocol::Modbus => "modbus",
            Protocol::Uds => "uds",
        }
    }
}

/// Reverse-engineering confidence marker (carried through from the catalogue
/// for the editor/discovery UI; not used by decode).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    None,
    Low,
    Medium,
    High,
}

impl Confidence {
    /// The same lowercase spelling serde writes: `none`, `low`, `medium` or `high`.
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::None => "none",
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

pub(crate) fn display_hint_from_toml(value: &toml::Value) -> Option<DisplayHint> {
    serde_json::to_value(value)
        .ok()
        .and_then(DisplayHint::from_authored)
}

/// A single decoded field, resolved from the catalogue. Fields are optional
/// because mux-case and inherited signals may carry only overrides; a fully
/// resolved signal for decode has `name`/`start_bit`/`bit_length` set.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct Signal {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_bit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_length: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<bool>,
    /// Byte order (the catalogue's legacy key is `endianness`; the newer key is
    /// `byte_order`). Stored here as the resolved byte order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endianness: Option<Endianness>,
    /// The order of the 16-bit words of a signal over 16 bits. `little` reverses
    /// the words before `byte_order` is applied to the whole, so with a little
    /// `byte_order` the high word comes first. `0x12345678` is sent as:
    ///
    /// | `byte_order` | `word_order` | Bytes |
    /// |---|---|---|
    /// | `big` | `big` | `12 34 56 78` |
    /// | `little` | `big` | `78 56 34 12` |
    /// | `little` | `little` | `34 12 78 56` |
    /// | `big` | `little` | `56 78 12 34` |
    ///
    /// Left out, it is `[meta.modbus]`'s `default_word_order` on Modbus, and
    /// `big` elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub word_order: Option<Endianness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factor: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Decimal places the numeric display is fixed to; every digit when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precision: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<SignalFormat>,
    /// Value↔label map (`enum` table in the catalogue). Keys are the numeric
    /// register/field value.
    #[serde(default, rename = "enum", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts", ts(as = "Option<BTreeMap<String, String>>"))]
    pub enum_map: Option<BTreeMap<i64, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<DisplayHint>,
    /// Free-text notes on the signal (`notes` — a string or array in TOML).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// True when this signal was inherited from a mirror/copy source rather
    /// than defined directly on the frame.
    #[serde(default, skip_serializing_if = "is_false")]
    pub inherited: bool,
    /// Modbus-specific: the signal's own register number, synthesised from the
    /// frame's base register plus the signal's bit offset (word registers add
    /// `start_bit / 16`; coils/discretes add `start_bit`). `None` for non-Modbus.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modbus_register: Option<u32>,
    /// Modbus-specific: how many registers (or coils) this signal spans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modbus_register_count: Option<u16>,
    /// The author's claim that a command may write it, used for Modbus alone.
    /// Absent is "not said", and refuses a write as `false` does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writable: Option<bool>,
    /// The `min` or `max` the file gives that is no number, so is not served;
    /// `min` where both are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable_limit: Option<LimitKey>,
}

/// One end of a signal's range, by its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum LimitKey {
    Min,
    Max,
}

impl LimitKey {
    /// The same spelling serde writes, and the file's key.
    pub fn as_str(self) -> &'static str {
        match self {
            LimitKey::Min => "min",
            LimitKey::Max => "max",
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One case of a multiplexer: the signals (and optional nested mux) active when
/// the selector matches this case's key.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct MuxCase {
    #[serde(default)]
    pub signals: Vec<Signal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux: Option<Box<Mux>>,
    /// Free-text notes on the case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A multiplexer: a selector bit-field plus the per-case signal sets. Case keys
/// are kept as strings to preserve the catalogue's range/list syntax
/// (`"0"`, `"0-3"`, `"1,2,5"`); [`crate::decode`] matches them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct Mux {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub start_bit: u32,
    pub bit_length: u32,
    /// The default case key applied when the selector matches no explicit case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// Free-text notes on the multiplexer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub cases: BTreeMap<String, MuxCase>,
    /// The keys of `cases` in [`crate::compare_mux_case_keys`] order, which JSON's object loses.
    #[serde(default)]
    pub case_order: Vec<String>,
}

/// The protocol carried inside a tunnel frame's payload. Served camelCase, and
/// read in the snake_case a catalogue file writes too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub enum TunnelProtocol {
    /// Modbus RTU — a byte stream chopped across consecutive frames, with
    /// message boundaries recovered from the RTU length rules and CRC.
    #[serde(alias = "modbus_rtu")]
    ModbusRtu,
    /// ISO-TP (ISO 15765-2): requests on this frame's id, answers on its `peer`.
    #[serde(alias = "iso_tp")]
    IsoTp,
}

impl TunnelProtocol {
    /// As a catalogue file writes it.
    pub(crate) fn toml_name(self) -> &'static str {
        match self {
            TunnelProtocol::ModbusRtu => "modbus_rtu",
            TunnelProtocol::IsoTp => "iso_tp",
        }
    }
}

/// How an ISO-TP tunnel's frames carry an address byte before the PCI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum IsoTpTunnelAddressing {
    Normal,
    Extended,
    Mixed,
}

impl IsoTpTunnelAddressing {
    /// As a catalogue file writes it.
    pub(crate) fn toml_name(self) -> &'static str {
        match self {
            IsoTpTunnelAddressing::Normal => "normal",
            IsoTpTunnelAddressing::Extended => "extended",
            IsoTpTunnelAddressing::Mixed => "mixed",
        }
    }
}

/// What an ISO-TP tunnel's messages are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum IsoTpTunnelPayload {
    /// Messages nothing decodes.
    Raw,
    /// UDS, decoded by the tunnel's `node`.
    Uds,
}

/// A frame that carries a tunnelled protocol rather than a fixed bit layout
/// (`[frame.can.<key>.tunnel]`).
///
/// A Modbus RTU tunnel's payloads concatenate into one byte stream on this id,
/// both directions together, which [`wslib_modbus::ModbusRtuStream`] frames.
/// An ISO-TP tunnel pairs this id with its `peer`, which
/// [`Catalogue::isotp_tap`] reassembles. Either needs state across frames,
/// which [`crate::decode`] deliberately does not have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct FrameTunnel {
    pub protocol: TunnelProtocol,
    /// The Modbus slave address to sync on. Absent means "any valid address"
    /// (`1..=247`), which resyncs more slowly after a dropped frame.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_address: Option<u8>,
    /// Unmodelled function codes this line is known to carry, beyond the
    /// catalogue's [`ModbusConfig::function_codes`]. Empty means none; unioned
    /// with any the caller adds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vendor_functions: Vec<u8>,
    /// Whether this line's master broadcasts to address 0.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_broadcast: bool,
    /// ISO-TP: the id that answers, with responses and the flow control for requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<u32>,
    /// ISO-TP: normal when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addressing: Option<IsoTpTunnelAddressing>,
    /// ISO-TP: the address byte the requests carry, for extended or mixed addressing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<u8>,
    /// ISO-TP: the address byte the peer's frames carry; `address` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_address: Option<u8>,
    /// ISO-TP: a functional request id this ECU also answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub functional: Option<u32>,
    /// ISO-TP: raw when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carries: Option<IsoTpTunnelPayload>,
    /// ISO-TP: the `[node.<name>]` whose UDS data decodes these messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// Free-text notes on the tunnel declaration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A checksum definition: one of a frame's `checksum` tables, or the serial-level
/// default. A frame may declare several.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct FrameChecksum {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// A named algorithm, or one of the parameterised ids
    /// ([`wslib_checksum::CRC_CUSTOM`], [`wslib_checksum::SUM8_NEGATED`]).
    pub algorithm: String,
    /// Byte offset of the checksum. **Negative counts from the end**, which is
    /// how detection reports every position — these were `u32`, so no detected
    /// checksum survived a reload.
    pub start_byte: i32,
    #[serde(default = "one")]
    pub byte_length: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endianness: Option<Endianness>,
    /// First byte of the calculation range.
    #[serde(default)]
    pub calc_start_byte: i32,
    /// Last byte of the calculation range, exclusive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calc_end_byte: Option<i32>,
    /// Parameters for a configuration no named algorithm can express.
    ///
    /// A recovered CRC carries all of `polynomial`/`width`/`init`/`xor_out` and
    /// the two reflections; an offset sum carries only `offset`. Absent for the
    /// eleven named algorithms, which define their own.
    #[serde(flatten)]
    pub parameters: ChecksumParameters,
    /// Free text carried with the declaration. A recovered CRC records here that
    /// its `init`/`xorOut` pair is one of several that fit — the crate is
    /// emphatic that presenting one as *the* answer is wrong, and a catalogue
    /// that stores only the pair would do exactly that.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl FrameChecksum {
    /// A catalogue entry for a configuration discovery worked out.
    ///
    /// Takes the whole solved result rather than its parts: the geometry is five
    /// scalars of near-identical type, and the caller always holds them bundled
    /// already.
    pub fn from_solved(name: Option<String>, solved: &wslib_checksum::SolvedChecksum) -> Self {
        use wslib_checksum::ChecksumSpecification;

        let target = solved.target;
        let parameters = match &solved.specification {
            ChecksumSpecification::Named { .. } => ChecksumParameters::default(),
            ChecksumSpecification::Additive { offset, .. } => ChecksumParameters {
                offset: Some(*offset),
                ..Default::default()
            },
            ChecksumSpecification::Crc(crc) => ChecksumParameters {
                polynomial: Some(crc.polynomial),
                init: Some(crc.init),
                xor_out: Some(crc.xor_out),
                reflect_in: Some(crc.reflect_in),
                reflect_out: Some(crc.reflect_out),
                offset: None,
            },
        };

        // The engine is emphatic that `init`/`xorOut` are not separately
        // identifiable from fixed-length payloads. Storing the pair without
        // saying so would present a guess as the answer.
        let mut notes = Vec::new();
        if let ChecksumSpecification::Crc(crc) = &solved.specification
            && !crc.alternatives.is_empty()
        {
            notes.push(format!(
                    "init/xorOut are not separately identifiable from fixed-length payloads; {} other pair(s) reproduce this data identically",
                    crc.alternatives.len()
                ));
        }

        Self {
            name,
            algorithm: solved.specification.algorithm_id().to_string(),
            start_byte: target.position,
            byte_length: target.byte_length as u32,
            endianness: (target.byte_length > 1).then_some(if target.big_endian {
                Endianness::Big
            } else {
                Endianness::Little
            }),
            calc_start_byte: target.calc_start_byte,
            calc_end_byte: Some(target.calc_end_byte),
            parameters,
            notes,
        }
    }

    /// The configuration this declaration describes, if it is coherent.
    ///
    /// The inverse of [`from_solved`](Self::from_solved), and the half that was
    /// missing: the algorithm id is not a faithful encoding on its own, because
    /// a plain sum and a sum with an offset are both stored as `sum8` and differ
    /// only by a field the id cannot carry. A reader with just the id
    /// mis-verifies the second as the first.
    pub fn specification(&self) -> Option<wslib_checksum::ChecksumSpecification> {
        use wslib_checksum::{
            AdditiveOp, CRC_CUSTOM, ChecksumAlgorithm, ChecksumSpecification, CrcParameters,
            SUM8_NEGATED,
        };
        let p = &self.parameters;

        if self.algorithm == CRC_CUSTOM {
            return Some(ChecksumSpecification::Crc(CrcParameters {
                // The CRC's width *is* how many bytes the checksum occupies;
                // storing it again invites the two to disagree.
                width: (self.byte_length * 8) as u8,
                polynomial: p.polynomial?,
                reflect_in: p.reflect_in.unwrap_or(false),
                reflect_out: p.reflect_out.unwrap_or(false),
                init: p.init.unwrap_or(0),
                xor_out: p.xor_out.unwrap_or(0),
                well_known: false,
                alternatives: Vec::new(),
            }));
        }
        if self.algorithm == SUM8_NEGATED {
            return Some(ChecksumSpecification::Additive {
                op: AdditiveOp::NegatedSum,
                offset: p.offset.unwrap_or(0),
            });
        }

        let algorithm: ChecksumAlgorithm = self.algorithm.parse().ok()?;
        // An offset is precisely what the fixed list cannot express, so a
        // declaration carrying one is the additive family however it is named.
        match (algorithm, p.offset) {
            (ChecksumAlgorithm::Xor, Some(offset)) => Some(ChecksumSpecification::Additive {
                op: AdditiveOp::Xor,
                offset,
            }),
            (ChecksumAlgorithm::Sum8, Some(offset)) => Some(ChecksumSpecification::Additive {
                op: AdditiveOp::Sum,
                offset,
            }),
            _ => Some(ChecksumSpecification::Named { algorithm }),
        }
    }
}

/// The parameters a solved checksum needs and a named one does not.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct ChecksumParameters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub polynomial: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xor_out: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflect_in: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflect_out: Option<bool>,
    /// The constant an additive checksum adds after summing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u8>,
}

/// A resolved frame: one CAN message / serial frame / Modbus register read,
/// with its signals, mux, and inheritance applied.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct Frame {
    /// The authored catalogue table key (CAN: `"0x103"`; serial/modbus: the
    /// frame name). The stable identifier the editor uses for tree paths and
    /// comment-preserving edits — preserved verbatim, unlike the numeric
    /// `frame_id`.
    pub key: String,
    /// Numeric identifier: CAN arbitration ID, serial frame id, or Modbus
    /// register number. [`NAME_KEYED_FRAME_ID`] for a serial frame keyed by a name.
    /// A UDS frame's identifying bytes packed big-endian, which orders a list
    /// but is no identity; [`NAME_KEYED_FRAME_ID`] past four bytes.
    pub frame_id: u32,
    pub protocol: Protocol,
    /// A CAN frame's `name`, or the catalogue table key when it carries meaning
    /// (e.g. a Modbus frame's `ems_control`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Frame length in bytes.
    pub length: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transmitter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_extended: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_fd: Option<bool>,
    #[serde(default)]
    pub signals: Vec<Signal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux: Option<Mux>,
    /// Set when the frame carries a tunnelled protocol instead of a bit layout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<FrameTunnel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_of: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_from: Option<String>,
    /// Modbus-specific: the file says not to poll it. It still decodes, and it is
    /// no finding.
    #[serde(default, skip_serializing_if = "is_false")]
    pub disabled: bool,
    /// Modbus-specific: register class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modbus_register_type: Option<RegisterType>,
    /// Modbus-specific: register count (not bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modbus_register_count: Option<u16>,
    /// Modbus-specific: the node whose `device_address` is
    /// [`Self::modbus_device_address`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modbus_node: Option<String>,
    /// Modbus-specific: the node the frame's own `node` names. It doesn't set
    /// the address, so a device's reference is refused where the two disagree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modbus_named_node: Option<String>,
    /// Modbus-specific: the address the register is read from: the frame's
    /// `node_address`, else `[meta.modbus] device_address`, else 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modbus_device_address: Option<u8>,
    /// UDS-specific: the request bytes that identify the frame, those its
    /// answer echoes; a parameter after them leaves it matching no response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds_request: Option<Vec<u8>>,
    /// UDS-specific: which message the layout describes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds_side: Option<UdsSide>,
    /// UDS-specific: the ECU it belongs to; every ECU in the file when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds_node: Option<String>,
    /// UDS-specific: a vendor service's response prefix, where it is not the
    /// one [`Frame::uds_response_prefix`] derives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds_response: Option<Vec<u8>>,
    /// UDS-specific: the sessions it needs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uds_sessions: Vec<u8>,
    /// UDS-specific: the security level it needs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds_security: Option<u8>,
    /// Serial-specific: explicit frame delimiter bytes (raw encoding).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delimiter: Option<Vec<u8>>,
    /// Free-text notes, normalised from the catalogue's `notes` (a string or an
    /// array of strings).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Per-frame checksum definitions (CAN/serial; absent on Modbus).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checksums: Vec<FrameChecksum>,
    /// Names of fields whose value was inherited (from a per-frame default,
    /// a `copy`/`mirror_of` source, or auto-detection) rather than set
    /// explicitly on this frame. Drives the editor's "(inherited)" labels.
    /// Possible entries: `length`, `transmitter`, `interval`, `extended`,
    /// `fd`, `signals` (some are [`Signal::inherited`]), `mux` (all of it, from
    /// a `mirror_of` source), `deviceAddress`, `registerBase`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inherited_fields: Vec<String>,
}

/// The `frame_id` of a serial frame keyed by a name, such as
/// `[frame.serial.heartbeat]`, which has no numeric id.
pub const NAME_KEYED_FRAME_ID: u32 = u32::MAX;

impl Frame {
    /// Whether `frame_id` is [`NAME_KEYED_FRAME_ID`] for want of an id: a serial
    /// frame keyed by a name, or a UDS frame identified by more than four bytes.
    pub fn is_keyed_by_name(&self) -> bool {
        match self.protocol {
            Protocol::Serial => crate::parse::parse_id(&self.key).is_none(),
            Protocol::Uds => self.frame_id == NAME_KEYED_FRAME_ID,
            Protocol::Can | Protocol::Modbus => false,
        }
    }

    /// Every directly defined signal: the frame's own, then each mux case's depth first.
    pub fn own_signals(&self) -> Vec<&Signal> {
        let mut out = Vec::new();
        push_own(&self.signals, &mut out);
        if let Some(mux) = &self.mux {
            push_mux_own(mux, &mut out);
        }
        out
    }
}

fn push_own<'a>(signals: &'a [Signal], out: &mut Vec<&'a Signal>) {
    out.extend(signals.iter().filter(|s| !s.inherited));
}

fn push_mux_own<'a>(mux: &'a Mux, out: &mut Vec<&'a Signal>) {
    for case in mux.cases.values() {
        push_own(&case.signals, out);
        if let Some(inner) = &case.mux {
            push_mux_own(inner, out);
        }
    }
}

/// A header field defined by a bitmask over the frame's header bytes (CAN ID
/// bits, or serial header bytes), or, for serial, by `start_byte` and `bytes`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct HeaderField {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mask: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shift: Option<u32>,
    /// `hex` or `decimal` display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endianness: Option<Endianness>,
    /// End-relative when negative, as [`FrameChecksum::start_byte`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_byte: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u32>,
}

impl HeaderField {
    /// `(start_byte, bytes)`, from the position when there is one, else from the mask.
    pub fn byte_position(&self) -> Option<(i32, u32)> {
        match (self.start_byte, self.bytes) {
            (Some(start_byte), Some(bytes)) => Some((start_byte, bytes)),
            _ => crate::decode::mask_to_byte_position(self.mask?)
                .map(|(start, bytes)| (start as i32, bytes as u32)),
        }
    }
}

/// The mask over header bytes 0–3 that says `bytes` from `start_byte`, if one can.
pub fn header_mask(start_byte: i32, bytes: u32) -> Option<u32> {
    let start = u32::try_from(start_byte).ok()?;
    start
        .checked_add(bytes)
        .filter(|&end| bytes > 0 && end <= 4)?;
    Some((((1u64 << (bytes * 8)) - 1) << (start * 8)) as u32)
}

/// A serial header field with its byte position derived at parse time (so
/// consumers don't re-derive it). One entry per `[meta.serial.fields]` field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct HeaderFieldPosition {
    pub name: String,
    /// Absent where no mask over header bytes 0–3 says the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mask: Option<u32>,
    pub byte_order: Endianness,
    /// `hex` or `decimal` display.
    pub format: String,
    /// End-relative when negative.
    pub start_byte: i32,
    pub bytes: u32,
}

/// `[meta.can]`: defaults, and the bus the file expects.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct CanConfig {
    /// In bits a second, to check a connection against. Never set a bus from
    /// it, as the wrong rate can stop every device there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitrate: Option<u32>,
    /// As `bitrate`, of a CAN FD frame's data.
    #[serde(
        default,
        alias = "data_bitrate",
        skip_serializing_if = "Option::is_none"
    )]
    pub data_bitrate: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_byte_order: Option<Endianness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_interval: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_extended: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_fd: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_id_mask: Option<u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, HeaderField>,
}

fn one() -> u32 {
    1
}

/// `[meta.serial]` defaults.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct SerialConfig {
    /// Absent where the catalogue names none or one this library cannot frame,
    /// which [`crate::validate`] reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<FramingMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_order: Option<Endianness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_id_mask: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_length: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_frame_length: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<FrameChecksum>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, HeaderField>,
    // Derived from `fields` at parse time (byte positions of named fields)
    /// Byte position of the `id` field, when present; end-relative when negative.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_id_start_byte: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_id_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_id_byte_order: Option<Endianness>,
    /// Byte position of the `source_address` field, when present; end-relative when negative.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_address_start_byte: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_address_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_address_byte_order: Option<Endianness>,
    /// One position entry per header field (the resolved form of `fields`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_fields: Vec<HeaderFieldPosition>,
}

/// `[meta.modbus]`: defaults, and the port the file expects.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct ModbusConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_address: Option<u8>,
    /// The TCP port the products usually answer on. A suggestion for a new
    /// connection, never a reason to change one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// 0 = IEC (0-based); 1 = traditional 1-based with a type prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register_base: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_interval: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_byte_order: Option<Endianness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_word_order: Option<Endianness>,
    /// `[meta.modbus.function_code.<code>]`: the vendor codes this catalogue's
    /// devices use, which every serial line and tunnel it describes inherits.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(feature = "ts", ts(as = "BTreeMap<String, FunctionCode>"))]
    pub function_codes: BTreeMap<u8, FunctionCode>,
}

/// A vendor function code a catalogue declares.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct FunctionCode {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Its messages' layouts, tried in order. Empty leaves it to the CRC search.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lengths: Vec<LengthRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// `[meta]` — catalogue identity.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct Meta {
    pub name: String,
    /// The file's own version, unrelated to its format.
    #[serde(default = "one")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_frame: Option<Protocol>,
    /// Why the file's `format` is not one this version knows. What is decoded
    /// may then be wrong, so mark it or refuse it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_format: Option<UnsupportedFormat>,
}

/// A network node/peer declared under `[node.<name>]`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct NodeDef {
    pub name: String,
    /// Modbus-specific: the device (slave) address this node owns
    /// (`[node.<name>].device_address`). `None` for CAN/serial nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_address: Option<u8>,
    /// The `device_address` the file gives that is no address, for a message.
    /// Such a node is at no address, not at the file's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable_address: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// `[node.<name>.uds]`: this ECU's own entries, which win over `[meta.uds]`'s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds: Option<UdsTables>,
    /// `[node.<name>.device]`: the product this node is, and how to drive it.
    /// A node without one is only a peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<Device>,
}

/// The defaults decode applies where the catalogue sets none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct EffectiveDefaults {
    pub can_byte_order: Endianness,
    pub serial_byte_order: Endianness,
    pub modbus_byte_order: Endianness,
    pub modbus_word_order: Endianness,
    /// 0 unless `[meta.modbus] register_base = 1`.
    pub modbus_register_base: u8,
    #[serde(default = "big")]
    pub uds_byte_order: Endianness,
}

fn big() -> Endianness {
    Endianness::Big
}

impl EffectiveDefaults {
    pub fn of(
        can: Option<&CanConfig>,
        serial: Option<&SerialConfig>,
        modbus: Option<&ModbusConfig>,
        uds: Option<&UdsConfig>,
    ) -> Self {
        Self {
            can_byte_order: can
                .and_then(|c| c.default_byte_order)
                .unwrap_or(Endianness::Little),
            serial_byte_order: serial
                .and_then(|c| c.byte_order)
                .unwrap_or(Endianness::Little),
            modbus_byte_order: modbus
                .and_then(|c| c.default_byte_order)
                .unwrap_or(Endianness::Big),
            modbus_word_order: modbus
                .and_then(|c| c.default_word_order)
                .unwrap_or(Endianness::Big),
            modbus_register_base: modbus.and_then(|c| c.register_base).unwrap_or(0),
            uds_byte_order: uds.and_then(|c| c.default_byte_order).unwrap_or_else(big),
        }
    }
}

impl Catalogue {
    /// The defaults decode applies, derived from the configs rather than read
    /// from [`Catalogue::effective_defaults`], which a deserialised model may lack.
    pub fn derived_defaults(&self) -> EffectiveDefaults {
        EffectiveDefaults::of(
            self.can.as_ref(),
            self.serial.as_ref(),
            self.modbus.as_ref(),
            self.uds.as_ref(),
        )
    }
}

impl Default for EffectiveDefaults {
    fn default() -> Self {
        Self::of(None, None, None, None)
    }
}

/// A fully parsed, resolved catalogue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(rename = "Catalog"))]
#[serde(rename_all = "camelCase")]
pub struct Catalogue {
    pub meta: Meta,
    /// The catalogue's dominant protocol (from `meta.default_frame`, else
    /// inferred from which frame sections are present).
    pub protocol: Protocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can: Option<CanConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<SerialConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modbus: Option<ModbusConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uds: Option<UdsConfig>,
    /// Every frame, UDS ones too, whose `frame_id` is no bus id: see
    /// [`Catalogue::bus_frames`].
    #[serde(default)]
    pub frames: Vec<Frame>,
    /// Network nodes/peers from the `[node]` table, in key order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<NodeDef>,
    /// The served copy of [`Catalogue::derived_defaults`], for consumers.
    #[serde(default)]
    pub effective_defaults: EffectiveDefaults,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own_signal_names(toml: &str, id: u32) -> Vec<String> {
        let catalogue = Catalogue::parse(toml).unwrap();
        catalogue
            .frame(id)
            .unwrap()
            .own_signals()
            .iter()
            .map(|s| s.name.clone().unwrap())
            .collect()
    }

    #[test]
    fn own_signals_of_a_plain_frame_are_its_signals_in_order() {
        let toml = r#"
[meta]
name = "x"
[frame.can.0x100]
length = 8
[[ frame.can.0x100.signals ]]
name = "a"
start_bit = 0
bit_length = 8
[[ frame.can.0x100.signals ]]
name = "b"
start_bit = 8
bit_length = 8
"#;
        assert_eq!(own_signal_names(toml, 0x100), ["a", "b"]);
    }

    #[test]
    fn own_signals_follow_with_mux_cases_nested_depth_first_in_case_order() {
        let toml = r#"
[meta]
name = "x"
[frame.can.0x300]
length = 8
[[ frame.can.0x300.signals ]]
name = "top"
start_bit = 56
bit_length = 8
[frame.can.0x300.mux]
start_bit = 0
bit_length = 8
[[ frame.can.0x300.mux."0".signals ]]
name = "zero"
start_bit = 8
bit_length = 8
[[ frame.can.0x300.mux."1".signals ]]
name = "one"
start_bit = 8
bit_length = 8
[frame.can.0x300.mux."1".mux]
start_bit = 16
bit_length = 4
[[ frame.can.0x300.mux."1".mux."0".signals ]]
name = "deep"
start_bit = 24
bit_length = 8
[[ frame.can.0x300.mux."2".signals ]]
name = "two"
start_bit = 8
bit_length = 8
"#;
        assert_eq!(
            own_signal_names(toml, 0x300),
            ["top", "zero", "one", "deep", "two"]
        );
    }

    #[test]
    fn own_signals_skip_those_a_mirror_inherits() {
        let toml = r#"
[meta]
name = "x"
[frame.can.0x100]
length = 8
[[ frame.can.0x100.signals ]]
name = "inherited"
start_bit = 0
bit_length = 8
[[ frame.can.0x100.signals ]]
name = "overridden"
start_bit = 8
bit_length = 8
[frame.can.0x101]
mirror_of = "0x100"
[[ frame.can.0x101.signals ]]
name = "override"
start_bit = 8
bit_length = 8
[[ frame.can.0x101.signals ]]
name = "added"
start_bit = 16
bit_length = 8
"#;
        assert_eq!(own_signal_names(toml, 0x101), ["override", "added"]);
    }

    #[test]
    fn own_signals_skip_a_mux_a_mirror_inherits() {
        let toml = r#"
[meta]
name = "x"
[frame.can.0x100]
length = 8
[frame.can.0x100.mux]
start_bit = 0
bit_length = 8
[[ frame.can.0x100.mux."0".signals ]]
name = "case"
start_bit = 8
bit_length = 8
[frame.can.0x100.mux."1".mux]
start_bit = 8
bit_length = 8
[[ frame.can.0x100.mux."1".mux."0".signals ]]
name = "deep"
start_bit = 16
bit_length = 8
[frame.can.0x101]
mirror_of = "0x100"
[[ frame.can.0x101.signals ]]
name = "added"
start_bit = 56
bit_length = 8
"#;
        assert_eq!(own_signal_names(toml, 0x100), ["case", "deep"]);
        assert_eq!(own_signal_names(toml, 0x101), ["added"]);
    }

    #[test]
    fn confidence_as_str_matches_its_serde_spelling() {
        for c in [
            Confidence::None,
            Confidence::Low,
            Confidence::Medium,
            Confidence::High,
        ] {
            assert_eq!(serde_json::to_value(c).unwrap(), c.as_str());
        }
    }

    #[test]
    fn a_register_type_parses_its_own_tag_in_any_case() {
        use RegisterType::*;
        for rt in [Input, Holding, Coil, Discrete] {
            assert_eq!(serde_json::to_value(rt).unwrap(), rt.as_str());
            assert_eq!(rt.as_str().parse(), Ok(rt));
            assert_eq!(rt.as_str().to_ascii_uppercase().parse(), Ok(rt));
        }
        assert_eq!(
            "Holdin".parse::<RegisterType>(),
            Err(UnknownRegisterType("Holdin".into()))
        );
        assert_eq!(
            UnknownRegisterType("x".into()).to_string(),
            "Unknown register type 'x' — use holding, input, coil, or discrete"
        );
    }

    #[test]
    fn a_validation_error_is_the_gateways_catalogue_finding() {
        let error = ValidationError {
            field: "frame.0x100".into(),
            message: "no length".into(),
        };
        let json = serde_json::to_value(&error).unwrap();
        let finding: wslib_wiretap_gateway_api::CatalogueFinding =
            serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(&finding).unwrap(), json);
        assert_eq!(
            serde_json::from_value::<ValidationError>(json).unwrap(),
            error
        );
    }
}
