//! UDS frames: `[frame.uds.<key>]`, a service instance named by the request
//! bytes that identify it, with the layout of its request or its response.

use serde::{Deserialize, Serialize};
use toml::Value;
use wslib_bits::hex;
use wslib_uds::sid;

use crate::decode::{FrameDecode, decode_frame};
use crate::isotp::MAX_MESSAGE;
use crate::model::{Catalogue, Frame, Mux, NAME_KEYED_FRAME_ID, Protocol, ValidationError};
use crate::parse::{
    as_str, as_u8, as_u32, declares_node, frame_signals, get, parse_mux, parse_notes,
};
use crate::uds::{
    is_request_service, is_security_level, is_session, is_standard_service, is_vendor_service,
};
use crate::validate::{err, no_such_node, validate_layout};

/// Which message a UDS frame's layout describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum UdsSide {
    Request,
    Response,
}

/// A positive ReadDataByIdentifier response split into its records.
#[derive(Debug, Clone, PartialEq)]
pub struct DidRead<'a> {
    pub records: Vec<DidRecord<'a>>,
    /// From the first DID with no frame or no `length`, or one cut short, to
    /// the end, its DID first: where its record ends is not known.
    pub opaque: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DidRecord<'a> {
    pub did: u16,
    pub frame: &'a Frame,
    pub data: Vec<u8>,
    pub decoded: FrameDecode,
}

impl Frame {
    /// The bytes that start a positive response to this frame's request: the
    /// service id plus 0x40 and what the response echoes of the rest, or a
    /// vendor service's declared `response`. `None` for a request that
    /// identifies nothing, as `validate` reports.
    pub fn uds_response_prefix(&self) -> Option<Vec<u8>> {
        let request = self.uds_identifying_request()?;
        let declared = self
            .uds_response
            .as_deref()
            .filter(|response| response_problem(request, response).is_none());
        Some(declared.map_or_else(|| derived_prefix(request), <[u8]>::to_vec))
    }

    fn uds_identifying_request(&self) -> Option<&[u8]> {
        self.uds_request
            .as_deref()
            .filter(|request| request_problem(request).is_none())
    }

    /// How many leading bytes of `message` are this frame's request.
    fn uds_names_request(&self, message: &[u8]) -> Option<usize> {
        let request = self.uds_identifying_request()?;
        message
            .get(..request.len())
            .is_some_and(|head| canonical_request(head) == canonical_request(request))
            .then_some(request.len())
    }

    /// How many leading bytes of `message` identify it as this frame's, when
    /// this frame's layout describes it.
    fn uds_identifies(&self, message: &[u8]) -> Option<Identified> {
        let request = self.uds_identifying_request()?;
        let explicit = |len| Identified { len, shared: false };
        if self.uds_side == Some(UdsSide::Request) {
            return self.uds_names_request(message).map(explicit);
        }
        if let Some(prefix) = self.uds_response_prefix()
            && message.starts_with(&prefix)
        {
            return Some(explicit(prefix.len()));
        }
        match request {
            [sid::READ_DATA_BY_IDENTIFIER, did @ ..]
                if message.first() == Some(&sid::WRITE_DATA_BY_IDENTIFIER)
                    && message.get(1..3) == Some(did) =>
            {
                Some(Identified {
                    len: 3,
                    shared: true,
                })
            }
            _ => None,
        }
    }

    /// What two frames for the same messages share.
    pub(crate) fn uds_identity(&self) -> Option<Identity<'_>> {
        let request = canonical_request(self.uds_request.as_deref()?);
        Some((request, self.uds_node.as_deref(), self.uds_side))
    }
}

type Identity<'a> = (Vec<u8>, Option<&'a str>, Option<UdsSide>);

/// `request` with its suppress-positive-response bit clear: a request with
/// the bit set is the same request.
pub(crate) fn canonical_request(request: &[u8]) -> Vec<u8> {
    let mut canonical = request.to_vec();
    if let [service, sub_function, ..] = canonical.as_mut_slice()
        && sid::has_sub_function(*service)
    {
        *sub_function &= 0x7F;
    }
    canonical
}

/// Services whose positive response carries none of the request's bytes:
/// ClearDiagnosticInformation, ReadMemoryByAddress, RequestDownload,
/// RequestUpload and RequestTransferExit.
const ECHOES_NOTHING: [u8; 5] = [0x14, 0x23, 0x34, 0x35, 0x37];

/// The service id plus 0x40, then the rest of the request, its suppress bit
/// clear; the response id alone for a service that echoes nothing.
fn derived_prefix(request: &[u8]) -> Vec<u8> {
    let mut echo = canonical_request(request);
    echo[0] += sid::POSITIVE_OFFSET;
    if ECHOES_NOTHING.contains(&request[0]) {
        echo.truncate(1);
    }
    echo
}

/// Why `request` identifies no frame.
pub(crate) fn request_problem(request: &[u8]) -> Option<String> {
    let Some((&service, rest)) = request.split_first() else {
        return Some("request names no bytes".into());
    };
    if service & 0x40 != 0 {
        return Some(format!(
            "0x{service:02X} is a response's service id; request starts with the request's"
        ));
    }
    if !is_request_service(service) {
        return Some(format!(
            "0x{service:02X} is reserved: its positive response would be 0x{:02X}",
            service + sid::POSITIVE_OFFSET
        ));
    }
    (service == sid::READ_DATA_BY_IDENTIFIER && rest.len() != 2).then(|| {
        "A ReadDataByIdentifier frame names one DID, as \"22 F1 90\"; a read of several is split by each DID's frame".into()
    })
}

/// Why `response` cannot be declared for `request`: only a vendor service
/// declares one, and it starts with no byte a standard service's messages do.
pub(crate) fn response_problem(request: &[u8], response: &[u8]) -> Option<String> {
    let &service = request.first()?;
    if !is_vendor_service(service) {
        return Some(match sid::name(service) {
            Some(name) => {
                format!("The standard defines how {name} answers; response is for a vendor service")
            }
            None => format!("response is for a vendor service, and 0x{service:02X} is none"),
        });
    }
    let Some(&first) = response.first() else {
        return Some("response names no bytes".into());
    };
    let standard = |b: u8| is_standard_service(b) || b == sid::NEGATIVE_RESPONSE;
    (standard(first)
        || first
            .checked_sub(sid::POSITIVE_OFFSET)
            .is_some_and(standard))
    .then(|| {
        format!(
            "0x{first:02X} starts a standard service's messages; response starts with a vendor byte"
        )
    })
}

#[derive(Clone, Copy)]
struct Identified {
    len: usize,
    /// Through a DID read's layout applied to its write.
    shared: bool,
}

impl Catalogue {
    /// The UDS frame whose layout describes `message` for `node`, with the
    /// bytes after the identifying ones that its layout covers.
    ///
    /// A frame without a `node` applies to every ECU, and one with no `node`
    /// given is looked for among those alone. The longest identifying prefix
    /// wins; at equal length, the node's own frame wins over a file-wide one,
    /// a frame declared for the message over a DID read's shared with its
    /// write, and then the first in `frames`.
    pub fn uds_frame<'m>(
        &self,
        node: Option<&str>,
        message: &'m [u8],
    ) -> Option<(&Frame, &'m [u8])> {
        self.uds_frames_for(node)
            .filter_map(|f| Some((f, f.uds_identifies(message)?)))
            // `max_by_key` keeps the last of equals.
            .rev()
            .max_by_key(|(f, at)| (at.len, f.uds_node.is_some(), !at.shared))
            .map(|(f, at)| (f, &message[at.len..]))
    }

    /// The UDS frame that `request`'s bytes identify for `node`, whatever its
    /// side, for naming a request and not for decoding it.
    ///
    /// Precedence is [`Self::uds_frame`]'s, and a request-side frame wins over
    /// a response-side one with the same bytes.
    pub fn uds_request_frame(&self, node: Option<&str>, request: &[u8]) -> Option<&Frame> {
        self.uds_frames_for(node)
            .filter_map(|f| Some((f, f.uds_names_request(request)?)))
            .rev()
            .max_by_key(|&(f, len)| {
                let request_side = f.uds_side == Some(UdsSide::Request);
                (len, f.uds_node.is_some(), request_side)
            })
            .map(|(f, _)| f)
    }

    /// The frames that apply to `node`: its own and the file-wide ones.
    fn uds_frames_for<'a>(
        &'a self,
        node: Option<&str>,
    ) -> impl DoubleEndedIterator<Item = &'a Frame> {
        self.uds_frames()
            .filter(move |f| f.uds_node.as_deref().is_none_or(|n| Some(n) == node))
    }

    /// A positive ReadDataByIdentifier response split by each DID's frame
    /// `length` and decoded; `None` for any other message.
    pub fn uds_did_read(&self, node: Option<&str>, response: &[u8]) -> Option<DidRead<'_>> {
        let read_response = sid::READ_DATA_BY_IDENTIFIER + sid::POSITIVE_OFFSET;
        let mut rest = response.strip_prefix(&[read_response])?;
        let mut records = Vec::new();
        while let [hi, lo, after @ ..] = rest {
            let Some((frame, _)) = self.uds_frame(node, &[read_response, *hi, *lo]) else {
                break;
            };
            let Some(data) = after
                .get(..frame.length as usize)
                .filter(|data| !data.is_empty())
            else {
                break;
            };
            records.push(DidRecord {
                did: u16::from_be_bytes([*hi, *lo]),
                frame,
                data: data.to_vec(),
                decoded: decode_frame(self, frame, data),
            });
            rest = &after[data.len()..];
        }
        Some(DidRead {
            records,
            opaque: rest.to_vec(),
        })
    }
}

/// The identifying bytes packed big-endian, which orders a list of frames.
fn frame_id(request: &[u8]) -> u32 {
    if request.len() > 4 {
        return NAME_KEYED_FRAME_ID;
    }
    request.iter().fold(0, |id, &b| (id << 8) | u32::from(b))
}

fn hex_bytes(body: &Value, key: &str) -> Option<Vec<u8>> {
    as_str(body, key)
        .and_then(|text| hex::parse_bytes(text).ok())
        .filter(|bytes| !bytes.is_empty())
}

pub(crate) fn parse_side(s: &str) -> Option<UdsSide> {
    match s {
        "request" => Some(UdsSide::Request),
        "response" => Some(UdsSide::Response),
        _ => None,
    }
}

fn sessions(body: &Value) -> Vec<u8> {
    match get(body, "session") {
        Some(Value::Array(ids)) => ids
            .iter()
            .filter_map(|id| id.as_integer().and_then(|i| u8::try_from(i).ok()))
            .collect(),
        Some(_) => as_u8(body, "session").into_iter().collect(),
        None => Vec::new(),
    }
}

/// Each `[frame.uds.<key>]`, a key it cannot read taken as absent.
pub(crate) fn uds_frames(root: &Value) -> Vec<Frame> {
    let table = get(root, "frame")
        .and_then(|f| get(f, "uds"))
        .and_then(Value::as_table);
    table
        .into_iter()
        .flatten()
        .map(|(key, body)| {
            let request = hex_bytes(body, "request");
            Frame {
                key: key.clone(),
                frame_id: request.as_deref().map_or(NAME_KEYED_FRAME_ID, frame_id),
                protocol: Protocol::Uds,
                name: Some(as_str(body, "name").unwrap_or(key).to_string()),
                length: as_u32(body, "length").unwrap_or(0),
                transmitter: None,
                interval: None,
                bus: None,
                is_extended: None,
                is_fd: None,
                signals: frame_signals(body),
                mux: parse_mux(get(body, "mux"), false),
                tunnel: None,
                mirror_of: None,
                copy_from: None,
                disabled: false,
                modbus_register_type: None,
                modbus_register_count: None,
                modbus_node: None,
                modbus_named_node: None,
                modbus_device_address: None,
                uds_request: request,
                uds_side: Some(
                    as_str(body, "side")
                        .and_then(parse_side)
                        .unwrap_or(UdsSide::Response),
                ),
                uds_node: as_str(body, "node").map(str::to_string),
                uds_response: hex_bytes(body, "response"),
                uds_sessions: sessions(body),
                uds_security: as_u8(body, "security"),
                delimiter: None,
                notes: parse_notes(body),
                checksums: Vec::new(),
                inherited_fields: Vec::new(),
            }
        })
        .collect()
}

pub(crate) const SESSION_RULE: &str =
    "session must be a session id, or a list of them, each 0x01 to 0x7F";
pub(crate) const SECURITY_RULE: &str =
    "security must be a level, its seed request's odd sub-function";
pub(crate) const LENGTH_RULE: &str = "length must be a whole number of bytes, 1 to 65536, the longest message a tap reads; leave it out when not known";

pub(crate) fn is_length(n: u32) -> bool {
    (1..=MAX_MESSAGE).contains(&n)
}

/// Why `frame` never matches beside `first`: in one scope (one node, or
/// every ECU) and side, they have the same request bytes, the suppress bit
/// aside, or describe responses with the same prefix.
pub(crate) fn clash(first: &Frame, frame: &Frame) -> Option<String> {
    if first.uds_node != frame.uds_node || first.uds_side != frame.uds_side {
        return None;
    }
    let same = if frame.uds_identity().is_some() && frame.uds_identity() == first.uds_identity() {
        "request bytes and side"
    } else if frame.uds_side != Some(UdsSide::Request)
        && frame.uds_response_prefix().is_some()
        && frame.uds_response_prefix() == first.uds_response_prefix()
    {
        "response prefix"
    } else {
        return None;
    };
    let scope = if frame.uds_node.is_some() {
        "for the same node"
    } else {
        "for every ECU"
    };
    Some(format!(
        "[frame.uds.{}] has the same {same} {scope}",
        first.key
    ))
}

/// What makes a `[frame.uds.<key>]` unusable, which the parser reads as absent
/// or keeps regardless.
pub(crate) fn validate_uds_frames(root: &toml::Table, errors: &mut Vec<ValidationError>) {
    let Some(frames) = root
        .get("frame")
        .and_then(|f| f.get("uds"))
        .and_then(Value::as_table)
    else {
        return;
    };
    let root = Value::Table(root.clone());
    let parsed = uds_frames(&root);
    let int = |v: &Value| v.as_integer().and_then(|i| u32::try_from(i).ok());
    for (at, ((key, body), frame)) in frames.iter().zip(&parsed).enumerate() {
        let prefix = format!("frame.uds.{key}");
        let mut report = |field: &str, message: String| {
            let field = match field {
                "" => prefix.clone(),
                field => format!("{prefix}.{field}"),
            };
            errors.push(err(field, message));
        };
        let Some(table) = body.as_table() else {
            report("", "A UDS frame must be a table".into());
            continue;
        };

        match table
            .get("request")
            .map(|r| r.as_str().map(hex::parse_bytes))
        {
            None => report(
                "request",
                "A UDS frame requires request, the hex bytes that identify it".into(),
            ),
            Some(None) => report(
                "request",
                "request must be hex bytes, as \"22 F1 90\"".into(),
            ),
            Some(Some(Err(e))) => report("request", format!("request must be hex bytes: {e}")),
            Some(Some(Ok(bytes))) => {
                if let Some(problem) = request_problem(&bytes) {
                    report("request", problem);
                }
            }
        }
        if let Some(clash) = parsed[..at].iter().find_map(|first| clash(first, frame)) {
            report("request", clash);
        }

        match table.get("node") {
            Some(Value::String(node)) if !declares_node(&root, node) => {
                report("node", no_such_node(node))
            }
            Some(Value::String(_)) | None => {}
            Some(_) => report("node", "node must be the name of a [node.<name>]".into()),
        }

        if table
            .get("side")
            .is_some_and(|s| s.as_str().and_then(parse_side).is_none())
        {
            report("side", "side must be 'response' or 'request'".into());
        }

        if table
            .get("length")
            .is_some_and(|n| !int(n).is_some_and(is_length))
        {
            report("length", LENGTH_RULE.into());
        }
        if frame.length > 0 {
            let bits = u64::from(frame.length) * 8;
            for (name, end) in ranges(frame) {
                if end > bits {
                    report(
                        "",
                        format!("'{name}' runs past the frame's {} bytes", frame.length),
                    );
                }
            }
        }

        if let Some(response) = table.get("response") {
            match response.as_str().map(hex::parse_bytes) {
                Some(Ok(bytes)) => {
                    if let Some(request) = &frame.uds_request
                        && let Some(problem) = response_problem(request, &bytes)
                    {
                        report("response", problem);
                    }
                }
                _ => report(
                    "response",
                    "response must be hex bytes, as \"FA 01\"".into(),
                ),
            }
        }

        let sessions_ok = match table.get("session") {
            None => true,
            Some(Value::Array(ids)) => ids.iter().all(|id| int(id).is_some_and(is_session)),
            Some(id) => int(id).is_some_and(is_session),
        };
        if !sessions_ok {
            report("session", SESSION_RULE.into());
        }
        if table
            .get("security")
            .is_some_and(|s| !int(s).is_some_and(is_security_level))
        {
            report("security", SECURITY_RULE.into());
        }

        validate_layout(&prefix, table, errors);
    }
}

/// Each signal's and selector's name and the bit after its last.
fn ranges(frame: &Frame) -> Vec<(String, u64)> {
    fn end(start: Option<u32>, len: Option<u32>) -> u64 {
        u64::from(start.unwrap_or(0)) + u64::from(len.unwrap_or(0))
    }
    fn selectors(mux: &Mux, out: &mut Vec<(String, u64)>) {
        let name = mux.name.clone().unwrap_or_else(|| "mux".into());
        out.push((name, end(Some(mux.start_bit), Some(mux.bit_length))));
        for inner in mux.cases.values().filter_map(|c| c.mux.as_deref()) {
            selectors(inner, out);
        }
    }
    let mut out: Vec<(String, u64)> = frame
        .own_signals()
        .into_iter()
        .map(|s| {
            let name = s.name.clone().unwrap_or_default();
            (name, end(s.start_bit, s.bit_length))
        })
        .collect();
    if let Some(mux) = &frame.mux {
        selectors(mux, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use wslib_isotp::testing::{Conversation, Responder};
    use wslib_isotp::{Side, TapEvent, TapMessage};

    use super::*;
    use crate::model::Endianness;
    use crate::validate::validate;

    const CATALOGUE: &str = r#"
[meta]
name = "pack"
[node.BMS]
[node.PCS]
[frame.can."0x602".tunnel]
protocol = "iso_tp"
peer = "0x612"
carries = "uds"
node = "BMS"

[frame.uds.vin]
node = "BMS"
request = "22 F1 90"
length = 17
[[ frame.uds.vin.signals ]]
name = "VIN"
start_bit = 0
bit_length = 136
format = "ascii"

[frame.uds.pack_voltage]
request = "22 01 00"
length = 2
[[ frame.uds.pack_voltage.signals ]]
name = "PackVoltage"
start_bit = 0
bit_length = 16
factor = 0.1
unit = "V"

[frame.uds.bms_pack_voltage]
node = "BMS"
request = "22 01 00"
length = 2
[[ frame.uds.bms_pack_voltage.signals ]]
name = "BmsPackVoltage"
start_bit = 0
bit_length = 16

[frame.uds.cell_block_7]
node = "BMS"
request = "22 04 07"
notes = "Answers 62 04 07 and 40 bytes. Layout unknown."

[frame.uds.balance_start]
node = "BMS"
request = "31 01 02 03"
side = "request"
length = 1
session = [0x03]
security = 0x01
[[ frame.uds.balance_start.signals ]]
name = "Cell"
start_bit = 0
bit_length = 8

[frame.uds.balance_result]
node = "BMS"
request = "31 01 02 03"
length = 1
[[ frame.uds.balance_result.signals ]]
name = "Status"
start_bit = 0
bit_length = 8

[frame.uds.any_routine]
request = "31 01"

[frame.uds.log_read]
request = "BA 01"
response = "FB"
"#;

    const VIN: &[u8] = b"WSQ0123456789ABCD";

    fn catalogue() -> Catalogue {
        Catalogue::parse(CATALOGUE).unwrap()
    }

    fn found<'a>(
        c: &'a Catalogue,
        node: Option<&str>,
        message: &[u8],
    ) -> Option<(&'a str, Vec<u8>)> {
        c.uds_frame(node, message)
            .map(|(f, data)| (f.key.as_str(), data.to_vec()))
    }

    fn signal(decoded: &FrameDecode, name: &str) -> String {
        decoded
            .signals
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("{name} in {decoded:?}"))
            .display
            .clone()
    }

    fn message(head: &[u8], data: &[u8]) -> Vec<u8> {
        [head, data].concat()
    }

    #[test]
    fn a_uds_frame_is_parsed_flat_beside_the_others() {
        let c = catalogue();
        let start = c.frame_by_key(Protocol::Uds, "balance_start").unwrap();
        assert_eq!(
            start.uds_request.as_deref(),
            Some(&[0x31, 0x01, 0x02, 0x03][..])
        );
        assert_eq!(start.uds_side, Some(UdsSide::Request));
        assert_eq!(start.uds_node.as_deref(), Some("BMS"));
        assert_eq!(
            (start.uds_sessions.as_slice(), start.uds_security),
            (&[3][..], Some(1))
        );
        assert_eq!(
            (start.length, start.name.as_deref()),
            (1, Some("balance_start"))
        );
        let unknown = c.frame_by_key(Protocol::Uds, "cell_block_7").unwrap();
        assert_eq!(
            (unknown.uds_side, unknown.length),
            (Some(UdsSide::Response), 0)
        );
        assert!(unknown.signals.is_empty());
        assert_eq!(c.protocol, Protocol::Can);
    }

    #[test]
    fn frame_id_packs_up_to_four_identifying_bytes() {
        let c = catalogue();
        let id = |key| c.frame_by_key(Protocol::Uds, key).unwrap().frame_id;
        assert_eq!(id("vin"), 0x22F190);
        assert_eq!(id("balance_start"), 0x3101_0203);
        assert_eq!(id("log_read"), 0xBA01);
        assert_eq!(
            frame_id(&[0x31, 0x01, 0x02, 0x03, 0x04]),
            NAME_KEYED_FRAME_ID
        );
    }

    #[test]
    fn the_response_prefix_is_derived_unless_declared() {
        let c = catalogue();
        let prefix = |key| {
            c.frame_by_key(Protocol::Uds, key)
                .unwrap()
                .uds_response_prefix()
        };
        assert_eq!(prefix("vin"), Some(vec![0x62, 0xF1, 0x90]));
        assert_eq!(prefix("balance_result"), Some(vec![0x71, 0x01, 0x02, 0x03]));
        assert_eq!(prefix("log_read"), Some(vec![0xFB]));
    }

    #[test]
    fn a_frame_is_found_for_the_message_its_layout_describes() {
        let c = catalogue();
        let bms = Some("BMS");
        assert_eq!(
            found(&c, bms, &message(&[0x62, 0xF1, 0x90], VIN)),
            Some(("vin", VIN.to_vec()))
        );
        assert_eq!(
            found(&c, bms, &[0x22, 0xF1, 0x90]),
            None,
            "vin describes the response"
        );
        assert_eq!(
            found(&c, bms, &[0x31, 0x01, 0x02, 0x03, 0x05]),
            Some(("balance_start", vec![0x05]))
        );
        assert_eq!(
            found(&c, bms, &[0x31, 0x81, 0x02, 0x03, 0x05]),
            Some(("balance_start", vec![0x05])),
            "with the suppress-positive-response bit"
        );
        assert_eq!(
            found(&c, bms, &[0x71, 0x01, 0x02, 0x03, 0x00]),
            Some(("balance_result", vec![0x00]))
        );
        assert_eq!(
            found(&c, bms, &[0xFB, 0x10]),
            Some(("log_read", vec![0x10]))
        );
        assert_eq!(found(&c, bms, &[0xFA, 0x01]), None);
        assert_eq!(found(&c, bms, &[0x7F, 0x22, 0x31]), None);
        let unknown = message(&[0x62, 0x04, 0x07], &[0xAA; 40]);
        let (frame, data) = c.uds_frame(bms, &unknown).unwrap();
        assert_eq!((frame.key.as_str(), data.len()), ("cell_block_7", 40));
        assert!(decode_frame(&c, frame, data).signals.is_empty());
    }

    #[test]
    fn the_longest_identifying_prefix_wins_then_the_nodes_own_frame() {
        let c = catalogue();
        let routine = [0x71, 0x01, 0x02, 0x03, 0x00];
        assert_eq!(
            found(&c, Some("BMS"), &routine).unwrap().0,
            "balance_result"
        );
        assert_eq!(found(&c, Some("PCS"), &routine).unwrap().0, "any_routine");
        assert_eq!(found(&c, None, &routine).unwrap().0, "any_routine");

        let voltage = [0x62, 0x01, 0x00, 0x0F, 0xA0];
        assert_eq!(
            found(&c, Some("BMS"), &voltage).unwrap().0,
            "bms_pack_voltage"
        );
        assert_eq!(found(&c, Some("PCS"), &voltage).unwrap().0, "pack_voltage");
        assert_eq!(found(&c, None, &voltage).unwrap().0, "pack_voltage");
        assert_eq!(
            found(&c, Some("PCS"), &message(&[0x62, 0xF1, 0x90], VIN)),
            None
        );
    }

    fn named<'a>(c: &'a Catalogue, node: Option<&str>, request: &[u8]) -> Option<&'a str> {
        c.uds_request_frame(node, request).map(|f| f.key.as_str())
    }

    #[test]
    fn a_request_answered_negatively_is_named_by_its_response_side_frame() {
        let c = catalogue();
        let bms = Some("BMS");
        assert_eq!(named(&c, bms, &[0x22, 0xF1, 0x90]), Some("vin"));
        assert_eq!(found(&c, bms, &[0x7F, 0x22, 0x31]), None);
        assert_eq!(named(&c, bms, &[0x7F, 0x22, 0x31]), None);
        assert_eq!(named(&c, None, &[0x22, 0xF1, 0x90]), None, "vin is BMS's");
        assert_eq!(named(&c, bms, &[0x22, 0xF1]), None);
    }

    #[test]
    fn a_request_is_named_with_the_precedence_uds_frame_uses() {
        let mut c = catalogue();
        for _ in 0..2 {
            let bms = Some("BMS");
            assert_eq!(
                named(&c, bms, &[0x31, 0x01, 0x02, 0x03, 0x05]),
                Some("balance_start"),
                "the request side over the response side"
            );
            assert_eq!(
                named(&c, bms, &[0x31, 0x81, 0x02, 0x03]),
                Some("balance_start"),
                "with the suppress-positive-response bit"
            );
            assert_eq!(
                named(&c, Some("PCS"), &[0x31, 0x01, 0x02, 0x03]),
                Some("any_routine")
            );
            assert_eq!(
                named(&c, bms, &[0x22, 0x01, 0x00]),
                Some("bms_pack_voltage")
            );
            assert_eq!(named(&c, None, &[0x22, 0x01, 0x00]), Some("pack_voltage"));
            assert_eq!(named(&c, bms, &[0xBA, 0x01, 0x07]), Some("log_read"));
            assert_eq!(
                named(&c, bms, &[0x2E, 0xF1, 0x90]),
                None,
                "no layout is shared"
            );
            assert_eq!(named(&c, bms, &[0x62, 0xF1, 0x90]), None, "a response");
            c.frames.reverse();
        }
    }

    #[test]
    fn equal_requests_are_named_by_the_first_in_file_order() {
        let c = Catalogue::parse(
            "[meta]\nname = \"x\"\n[frame.uds.a]\nrequest = \"22 01 00\"\n[frame.uds.b]\nrequest = \"22 01 00\"\n",
        )
        .unwrap();
        assert_eq!(named(&c, None, &[0x22, 0x01, 0x00]), Some("a"));
    }

    #[test]
    fn a_did_reads_layout_decodes_its_write_and_nothing_else_is_shared() {
        let c = catalogue();
        let write = message(&[0x2E, 0xF1, 0x90], VIN);
        let (frame, data) = c.uds_frame(Some("BMS"), &write).unwrap();
        assert_eq!((frame.key.as_str(), data), ("vin", VIN));
        assert_eq!(
            signal(&decode_frame(&c, frame, data), "VIN"),
            "WSQ0123456789ABCD"
        );
        assert_eq!(found(&c, Some("BMS"), &[0x6E, 0xF1, 0x90]), None);
        assert_eq!(found(&c, Some("BMS"), &[0x2F, 0xF1, 0x90, 0x03]), None);

        let declared = r#"
[meta]
name = "x"
[frame.uds.vin]
request = "22 F1 90"
[frame.uds.vin_write]
request = "2E F1 90"
side = "request"
"#;
        let c = Catalogue::parse(declared).unwrap();
        assert_eq!(found(&c, None, &write).unwrap().0, "vin_write");
    }

    #[test]
    fn a_read_of_several_dids_is_split_by_each_dids_length() {
        let c = catalogue();
        let response = [
            &[0x62, 0x01, 0x00, 0x0F, 0xA0, 0xF1, 0x90][..],
            VIN,
            &[0x04, 0x07, 0xAA, 0xBB],
        ]
        .concat();
        let read = c.uds_did_read(Some("BMS"), &response).unwrap();
        let records: Vec<(u16, &str, &[u8])> = read
            .records
            .iter()
            .map(|r| (r.did, r.frame.key.as_str(), r.data.as_slice()))
            .collect();
        assert_eq!(
            records,
            [
                (0x0100, "bms_pack_voltage", &[0x0F, 0xA0][..]),
                (0xF190, "vin", VIN)
            ]
        );
        assert_eq!(signal(&read.records[0].decoded, "BmsPackVoltage"), "4000");
        assert_eq!(signal(&read.records[1].decoded, "VIN"), "WSQ0123456789ABCD");
        assert_eq!(
            read.opaque,
            [0x04, 0x07, 0xAA, 0xBB],
            "cell_block_7 has no length"
        );

        let pcs = c.uds_did_read(Some("PCS"), &response).unwrap();
        assert_eq!(signal(&pcs.records[0].decoded, "PackVoltage"), "400");
        assert_eq!(pcs.opaque, response[5..], "vin is the BMS's alone");

        let short = c.uds_did_read(None, &[0x62, 0x01, 0x00, 0x0F]).unwrap();
        assert!(short.records.is_empty());
        assert_eq!(short.opaque, [0x01, 0x00, 0x0F]);
        assert!(c.uds_did_read(None, &[0x22, 0x01, 0x00]).is_none());
    }

    #[test]
    fn a_uds_frame_decodes_in_the_files_uds_byte_order() {
        let text = r#"
[meta]
name = "x"
[meta.uds]
default_byte_order = "little"
[frame.uds.voltage]
request = "22 01 00"
[[ frame.uds.voltage.signals ]]
name = "V"
start_bit = 0
bit_length = 16
"#;
        let c = Catalogue::parse(text).unwrap();
        assert_eq!(c.effective_defaults.uds_byte_order, Endianness::Little);
        let (frame, data) = c.uds_frame(None, &[0x62, 0x01, 0x00, 0x0F, 0xA0]).unwrap();
        assert_eq!(signal(&decode_frame(&c, frame, data), "V"), "40975");
    }

    fn findings(text: &str) -> Vec<String> {
        validate(text)
            .into_iter()
            .map(|f| format!("{}: {}", f.field, f.message))
            .collect()
    }

    #[test]
    fn the_example_catalogue_is_valid() {
        assert_eq!(findings(CATALOGUE), Vec::<String>::new());
    }

    #[test]
    fn what_makes_a_uds_frame_unusable_is_reported_and_the_others_still_load() {
        let text = r#"
[meta]
name = "x"
[node.BMS]
[frame.uds.good]
request = "22 F1 90"
[frame.uds.missing]
length = 2
[frame.uds.empty]
request = ""
[frame.uds.not_hex]
request = "22 G1"
[frame.uds.number]
request = 0x22
[frame.uds.response_id]
request = "62 F1 90"
[frame.uds.two_dids]
request = "22 F1 90 F1 91"
[frame.uds.same]
request = "22F190"
[frame.uds.node_same]
node = "BMS"
request = "22 F1 90"
[frame.uds.node_again]
node = "BMS"
request = "22 F1 90"
[frame.uds.stranger]
node = "PCS"
request = "22 F1 91"
side = "both"
length = 0
[frame.uds.overrun]
request = "22 F1 92"
length = 2
session = [0x03, 0x80]
security = 2
[[ frame.uds.overrun.signals ]]
name = "Wide"
start_bit = 8
bit_length = 16
[frame.uds.standard_response]
request = "22 F1 93"
response = "63"
[frame.uds.longer_response]
request = "22 F1 94"
response = "62 F1 94"
[frame.uds.vendor_response]
request = "BA 01"
response = "zz"
[frame.uds.vendor_as_did]
request = "BA 02"
response = "62 F1 90"
[frame.uds.vendor_negative]
request = "BA 03"
response = "7F"
[frame.uds.reserved]
request = "3F"
[frame.uds.huge]
request = "22 01 00"
length = 4294967295
[[ frame.uds.huge.signals ]]
name = "A"
start_bit = 0
bit_length = 8
[frame.uds.routine]
request = "31 01 02 03"
side = "request"
[frame.uds.routine_suppressed]
request = "31 81 02 03"
side = "request"
"#;
        let c = Catalogue::parse(text).unwrap();
        assert_eq!(
            c.frames
                .iter()
                .filter(|f| f.protocol == Protocol::Uds)
                .count(),
            21
        );
        assert_eq!(
            found(&c, None, &[0x62, 0xF1, 0x92, 0x01, 0x02]).unwrap().0,
            "overrun"
        );
        assert_eq!(
            findings(text),
            [
                "frame.uds.empty.request: request names no bytes",
                "frame.uds.huge.length: length must be a whole number of bytes, 1 to 65536, the longest message a tap reads; leave it out when not known",
                "frame.uds.longer_response.response: The standard defines how ReadDataByIdentifier answers; response is for a vendor service",
                "frame.uds.missing.request: A UDS frame requires request, the hex bytes that identify it",
                "frame.uds.node_same.request: [frame.uds.node_again] has the same request bytes and side for the same node",
                "frame.uds.not_hex.request: request must be hex bytes: `G1` is not hex bytes",
                "frame.uds.number.request: request must be hex bytes, as \"22 F1 90\"",
                "frame.uds.overrun: 'Wide' runs past the frame's 2 bytes",
                "frame.uds.overrun.session: session must be a session id, or a list of them, each 0x01 to 0x7F",
                "frame.uds.overrun.security: security must be a level, its seed request's odd sub-function",
                "frame.uds.reserved.request: 0x3F is reserved: its positive response would be 0x7F",
                "frame.uds.response_id.request: 0x62 is a response's service id; request starts with the request's",
                "frame.uds.routine_suppressed.request: [frame.uds.routine] has the same request bytes and side for every ECU",
                "frame.uds.same.request: [frame.uds.good] has the same request bytes and side for every ECU",
                "frame.uds.standard_response.response: The standard defines how ReadDataByIdentifier answers; response is for a vendor service",
                "frame.uds.stranger.node: No [node.PCS] is declared",
                "frame.uds.stranger.side: side must be 'response' or 'request'",
                "frame.uds.stranger.length: length must be a whole number of bytes, 1 to 65536, the longest message a tap reads; leave it out when not known",
                "frame.uds.two_dids.request: A ReadDataByIdentifier frame names one DID, as \"22 F1 90\"; a read of several is split by each DID's frame",
                "frame.uds.vendor_as_did.response: 0x62 starts a standard service's messages; response starts with a vendor byte",
                "frame.uds.vendor_negative.response: 0x7F starts a standard service's messages; response starts with a vendor byte",
                "frame.uds.vendor_response.response: response must be hex bytes, as \"FA 01\"",
            ]
        );
    }

    #[test]
    fn a_response_prefix_echoes_every_request_byte_but_for_five_services() {
        let prefix = |request: &[u8]| derived_prefix(request);
        assert_eq!(prefix(&[0x22, 0xF1, 0x90]), [0x62, 0xF1, 0x90]);
        assert_eq!(prefix(&[0x31, 0x81, 0x02, 0x03]), [0x71, 0x01, 0x02, 0x03]);
        assert_eq!(prefix(&[0x19, 0x02, 0xFF]), [0x59, 0x02, 0xFF]);
        assert_eq!(prefix(&[0x19, 0x02]), [0x59, 0x02]);
        assert_eq!(
            prefix(&[0x3D, 0x12, 0x20, 0x00, 0x01]),
            [0x7D, 0x12, 0x20, 0x00, 0x01]
        );
        assert_eq!(prefix(&[0xBA, 0x01, 0x02]), [0xFA, 0x01, 0x02]);
        assert_eq!(prefix(&[0x01, 0x0C]), [0x41, 0x0C]);

        let response_id_alone: Vec<u8> = (0..=0xFF)
            .filter(|&s| is_request_service(s) && prefix(&[s, 0x01, 0x02, 0x03]).len() == 1)
            .collect();
        assert_eq!(response_id_alone, [0x14, 0x23, 0x34, 0x35, 0x37]);
    }

    /// A frame whose request carries more than its answer echoes matches no
    /// response, never another record's.
    #[test]
    fn a_frame_never_takes_another_records_answer() {
        let cases: [(&str, &[u8]); 4] = [
            ("24 F1 90", &[0x64, 0xF1, 0x91, 0x01]),
            ("2C 01 F2 00 F1 90 01 04", &[0x6C, 0x01, 0xF2, 0x01]),
            (
                "19 04 12 34 56 01",
                &[0x59, 0x04, 0xAB, 0xCD, 0xEF, 0x08, 0x01],
            ),
            ("3D 12 20 00 01 AA", &[0x7D, 0x12, 0x30, 0x00, 0x01]),
        ];
        for (request, answer) in cases {
            let text = format!("[meta]\nname = \"x\"\n[frame.uds.only]\nrequest = \"{request}\"\n");
            let c = Catalogue::parse(&text).unwrap();
            assert_eq!(found(&c, None, answer), None, "{request}");
        }
    }

    #[test]
    fn two_frames_with_one_response_prefix_in_one_scope_are_reported() {
        let text = r#"
[meta]
name = "x"
[node.BMS]
[frame.uds.a_clear]
request = "14 FF FF FF"
[frame.uds.b_clear]
request = "14 00 00 01"
[frame.uds.c_clear]
node = "BMS"
request = "14 00 00 02"
[frame.uds.d_log]
request = "BA 01"
response = "FB 01"
[frame.uds.e_log]
request = "BB 01"
response = "FB 01"
[frame.uds.f_log]
request = "BC 01"
response = "FB"
"#;
        assert_eq!(
            findings(text),
            [
                "frame.uds.b_clear.request: [frame.uds.a_clear] has the same response prefix for every ECU",
                "frame.uds.e_log.request: [frame.uds.d_log] has the same response prefix for every ECU",
            ]
        );
        let c = Catalogue::parse(text).unwrap();
        assert_eq!(found(&c, None, &[0x54]).unwrap().0, "a_clear");
    }

    #[test]
    fn a_standard_service_that_does_not_echo_its_request_matches_on_its_response_id() {
        let text = r#"
[meta]
name = "x"
[frame.uds.clear_all]
request = "14 FF FF FF"
[frame.uds.download]
request = "34 00 44"
[[ frame.uds.download.signals ]]
name = "LengthFormat"
start_bit = 0
bit_length = 8
"#;
        assert_eq!(findings(text), Vec::<String>::new());
        let c = Catalogue::parse(text).unwrap();
        assert_eq!(found(&c, None, &[0x54]), Some(("clear_all", vec![])));
        assert_eq!(
            found(&c, None, &[0x74, 0x20, 0x0F, 0xFF]),
            Some(("download", vec![0x20, 0x0F, 0xFF]))
        );
        assert_eq!(found(&c, None, &[0x14, 0xFF, 0xFF, 0xFF]), None);
    }

    const VIN_FRAME: &str = r#"
[meta]
name = "x"
[frame.uds.vin]
request = "22 F1 90"
length = 4
[[ frame.uds.vin.signals ]]
name = "Vin"
start_bit = 0
bit_length = 32
"#;

    #[test]
    fn a_response_on_a_standard_service_is_reported_and_ignored() {
        let text = VIN_FRAME.replace("length = 4\n", "length = 4\nresponse = \"62 F1\"\n");
        assert_eq!(
            findings(&text),
            [
                "frame.uds.vin.response: The standard defines how ReadDataByIdentifier answers; response is for a vendor service"
            ]
        );
        let c = Catalogue::parse(&text).unwrap();
        let other_did = [0x62, 0xF1, 0x87, 1, 2, 3, 4];
        assert_eq!(found(&c, None, &other_did), None);
        assert!(c.uds_did_read(None, &other_did).unwrap().records.is_empty());
        assert_eq!(
            found(&c, None, &[0x62, 0xF1, 0x90, 1, 2, 3, 4]).unwrap().0,
            "vin"
        );
    }

    #[test]
    fn a_vendor_response_on_a_standard_services_bytes_is_ignored() {
        let text = format!(
            "{VIN_FRAME}[frame.uds.zz_vendor]\nrequest = \"BA 01\"\nresponse = \"62 F1 90\"\n"
        );
        assert_eq!(findings(&text).len(), 1);
        let c = Catalogue::parse(&text).unwrap();
        assert_eq!(
            found(&c, None, &[0x62, 0xF1, 0x90, 1, 2, 3, 4]).unwrap().0,
            "vin"
        );
        assert_eq!(found(&c, None, &[0xFA, 0x01]).unwrap().0, "zz_vendor");
    }

    #[test]
    fn a_request_that_is_no_request_service_matches_nothing() {
        let text = "[meta]\nname = \"x\"\n[frame.uds.reserved]\nrequest = \"3F\"\n[frame.uds.answer]\nrequest = \"62 F1 90\"\n";
        let c = Catalogue::parse(text).unwrap();
        for message in [
            &[0x7F, 0x22, 0x31][..],
            &[0x3F],
            &[0x62, 0xF1, 0x90],
            &[0xA2, 0xF1, 0x90],
        ] {
            assert_eq!(found(&c, None, message), None, "{message:02X?}");
        }
        assert_eq!(findings(text).len(), 2);
    }

    #[test]
    fn an_empty_request_or_response_in_a_served_model_claims_nothing() {
        let mut c = Catalogue::parse(VIN_FRAME).unwrap();
        c.frames[0].uds_response = Some(Vec::new());
        assert_eq!(found(&c, None, &[0x10, 0x03]), None);
        assert_eq!(
            c.frames[0].uds_response_prefix(),
            Some(vec![0x62, 0xF1, 0x90])
        );
        c.frames[0].uds_request = Some(Vec::new());
        assert_eq!(found(&c, None, &[0x10, 0x03]), None);
        assert_eq!(c.frames[0].uds_response_prefix(), None);
    }

    #[test]
    fn equal_matches_go_to_the_first_frame() {
        let text = "[meta]\nname = \"x\"\n[frame.uds.a_log]\nrequest = \"BA 01\"\nresponse = \"FB\"\n[frame.uds.b_log]\nrequest = \"BB 01\"\nresponse = \"FB\"\n";
        let mut c = Catalogue::parse(text).unwrap();
        assert_eq!(found(&c, None, &[0xFB, 0x00]).unwrap().0, "a_log");
        c.frames.reverse();
        assert_eq!(found(&c, None, &[0xFB, 0x00]).unwrap().0, "b_log");
    }

    #[test]
    fn a_uds_frame_reads_its_signals_under_the_legacy_key() {
        let text = VIN_FRAME.replace("frame.uds.vin.signals", "frame.uds.vin.signal");
        let c = Catalogue::parse(&text).unwrap();
        assert_eq!(c.frames[0].signals.len(), 1);
        let bad = text.replace("bit_length = 32", "bit_length = 99");
        assert_eq!(
            findings(&bad),
            [
                "frame.uds.vin: 'Vin' runs past the frame's 4 bytes",
                "frame.uds.vin.signal[0].bit_length: bit_length 99 must be between 1 and 64"
            ]
        );
    }

    #[test]
    fn dbc_export_leaves_uds_frames_out() {
        let dbc = crate::dbc::export::render_catalogue_as_dbc(CATALOGUE, "Vector__XXX").unwrap();
        assert!(
            !dbc.contains("VIN") && !dbc.contains("PackVoltage"),
            "{dbc}"
        );
    }

    #[test]
    fn a_node_rename_follows_a_uds_frames_node() {
        let op = serde_json::from_value(serde_json::json!({
            "op": "RenameKey",
            "parent_path": ["node"],
            "old": "BMS",
            "new": "Pack",
            "update_transmitter_refs": true,
        }))
        .unwrap();
        let out = crate::edit::apply_edit(CATALOGUE, op).unwrap();
        assert_eq!(
            out,
            CATALOGUE
                .replace("[node.BMS]", "[node.Pack]")
                .replace(r#"node = "BMS""#, r#"node = "Pack""#)
        );
    }

    /// CAN frames from a tester and the BMS, through the tunnel's tap, to the
    /// UDS frames that decode them.
    #[test]
    fn can_frames_decode_through_the_tunnel_to_uds_signals() {
        let c = catalogue();
        let channel = c
            .isotp_channels()
            .into_iter()
            .find(|ch| ch.key == "0x602")
            .unwrap();
        let ecu = Responder::new(channel.framing.peer(), |request: &[u8]| {
            vec![match request {
                [0x22, 0xF1, 0x90] => message(&[0x62, 0xF1, 0x90], VIN),
                [0x22, 0x01, 0x00, 0xF1, 0x90] => {
                    [&[0x62, 0x01, 0x00, 0x0F, 0xA0, 0xF1, 0x90][..], VIN].concat()
                }
                [0x2E, 0xF1, 0x90, ..] => vec![0x6E, 0xF1, 0x90],
                _ => vec![0x7F, request[0], 0x11],
            }]
        });
        let mut bus = Conversation::new(channel.request_id, channel.peer_id, false, 0, ecu);
        bus.exchange(&[0x22, 0xF1, 0x90]);
        bus.exchange(&[0x22, 0x01, 0x00, 0xF1, 0x90]);
        bus.exchange(&message(&[0x2E, 0xF1, 0x90], b"WSQ9876543210ZYXW"));

        let mut tap = c.isotp_tap(&channel.key).unwrap();
        let messages: Vec<(Side, Vec<u8>)> = bus
            .frames()
            .iter()
            .flat_map(|frame| tap.push(frame))
            .filter_map(|event| match event {
                TapEvent::Message(TapMessage { from, data, .. }) => Some((from, data)),
                TapEvent::Notice(_) => None,
            })
            .collect();
        assert_eq!(messages.len(), 6);

        let node = channel.node.as_deref();
        let decoded = |message: &[u8]| {
            let (frame, data) = c.uds_frame(node, message).unwrap();
            decode_frame(&c, frame, data)
        };
        assert_eq!(messages[1].0, Side::B);
        assert_eq!(signal(&decoded(&messages[1].1), "VIN"), "WSQ0123456789ABCD");

        let read = c.uds_did_read(node, &messages[3].1).unwrap();
        assert_eq!(signal(&read.records[0].decoded, "BmsPackVoltage"), "4000");
        assert_eq!(signal(&read.records[1].decoded, "VIN"), "WSQ0123456789ABCD");
        assert!(read.opaque.is_empty());

        assert_eq!(messages[4].0, Side::A);
        assert_eq!(signal(&decoded(&messages[4].1), "VIN"), "WSQ9876543210ZYXW");
        assert!(c.uds_frame(node, &messages[5].1).is_none());
    }
}
