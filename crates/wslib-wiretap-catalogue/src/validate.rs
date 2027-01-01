//! Validate a TOML catalogue, returning field-path + message findings.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use toml::Value;

use crate::UnsupportedFormat;
use crate::device::validate_device;
use crate::isotp::{MAX_EXTENDED_ID, resolve};
use crate::model::{
    Catalogue, Endianness, FrameChecksum, IsoTpTunnelAddressing, IsoTpTunnelPayload,
    ValidationError,
};
use crate::mux_case::is_mux_case_key;
use crate::parse::{
    MAX_PRECISION, can_id, find_source_frame, header_position, id_ref_to_string, is_extended_frame,
    parse_can_config, parse_checksum, parse_id, parse_tunnel_addressing, parse_tunnel_payload,
    raw_signals, repeated_can_keys, resolve_extended, signal_entries,
};
use crate::serial_framing::FramingMode;
use crate::uds::validate_uds;
use crate::uds_frame::validate_uds_frames;

pub(crate) fn err(field: impl Into<String>, message: impl Into<String>) -> ValidationError {
    ValidationError {
        field: field.into(),
        message: message.into(),
    }
}

pub(crate) fn no_such_node(node: &str) -> String {
    format!("No [node.{node}] is declared")
}

/// Validate catalogue TOML. Returns all findings (empty = valid). A TOML
/// syntax error yields a single `toml`-field error. `[meta]`, but for its
/// `format`, and `[frame.modbus]` are [`wslib_modbus::validate`]'s: `[meta]`'s
/// first, the Modbus frames' last. What is no fault in a node's
/// `device` is [`crate::device::notes`]'s.
pub fn validate(content: &str) -> Vec<ValidationError> {
    let table: toml::Table = match toml::from_str(content) {
        Ok(table) => table,
        Err(e) => return vec![err("toml", format!("TOML syntax error: {e}"))],
    };

    let (modbus_frames, mut errors): (Vec<_>, Vec<_>) = wslib_modbus::validate(content)
        .into_iter()
        .partition(|f| f.field.starts_with("frame.modbus"));
    if let Err(e) = UnsupportedFormat::check(table.get("meta")) {
        errors.push(err("meta.format", e.to_string()));
    }
    let can_frames = table.get("frame").and_then(|f| f.get("can"));
    if let Some((can_frames, can)) = can_frames.and_then(|f| Some((f, f.as_table()?))) {
        for (frame_id, frame_def) in can {
            if frame_id != "config" {
                validate_can_frame(frame_id, frame_def, &mut errors);
            }
        }
        let can_config = parse_can_config(&Value::Table(table.clone()));
        errors.extend(
            repeated_can_keys(can, can_config.as_ref()).map(|(first, key)| {
                err(
                    format!("frame.can.{key}"),
                    format!("Duplicate CAN frame id '{key}' (the same frame as '{first}')"),
                )
            }),
        );
        for (key, frame) in can {
            let can = can_config.as_ref();
            let extended = parse_id(key).is_some_and(|id| is_extended_frame(id, frame, can));
            for source in ["mirror_of", "copy"] {
                let Some(named) = frame.get(source) else {
                    continue;
                };
                let id = id_ref_to_string(named);
                let found = id
                    .as_deref()
                    .and_then(|id| find_source_frame(id, key, extended, can_frames, can));
                let message = match found {
                    Some((found, _)) if found == key => {
                        "The frame names itself, so it takes nothing from another".to_string()
                    }
                    Some(_) => continue,
                    None => {
                        let named = id.unwrap_or_else(|| named.type_str().to_string());
                        format!("No CAN frame has the id '{named}'")
                    }
                };
                errors.push(err(format!("frame.can.{key}.{source}"), message));
            }
        }
        let iso_tp = |frame: &Value| {
            frame
                .get("tunnel")
                .and_then(|t| t.get("protocol"))
                .and_then(Value::as_str)
                == Some("iso_tp")
        };
        if can.values().any(iso_tp) {
            validate_isotp_channels(&table, content, &mut errors);
        }
    }
    validate_serial_encoding(&table, &mut errors);
    validate_serial_header_fields(&table, &mut errors);
    for protocol in ["can", "serial", "uds"] {
        let frames = table
            .get("frame")
            .and_then(|f| f.get(protocol))
            .and_then(Value::as_table);
        for (key, frame) in frames.into_iter().flatten() {
            let prefix = format!("frame.{protocol}.{key}");
            if protocol == "serial"
                && let Some(frame) = frame.as_table()
            {
                validate_layout(&prefix, frame, &mut errors);
            }
            validate_signals_in_every_section(&prefix, frame, &mut errors);
            match frame.get("checksum") {
                Some(Value::Array(checksums)) => {
                    for (idx, checksum) in checksums.iter().enumerate() {
                        errors.extend(checksum_findings(
                            &format!("{prefix}.checksum[{idx}]"),
                            checksum,
                        ));
                    }
                }
                Some(checksum) => {
                    errors.extend(checksum_findings(&format!("{prefix}.checksum"), checksum))
                }
                None => {}
            }
        }
    }
    if let Some(checksum) = (table.get("meta"))
        .and_then(|m| m.get("serial"))
        .and_then(|s| s.get("checksum"))
    {
        errors.extend(checksum_findings("meta.serial.checksum", checksum));
        errors.extend(legacy_big_endian_finding("meta.serial.checksum", checksum));
    }
    errors.extend(modbus_frames);
    let modbus = table
        .get("frame")
        .and_then(|f| f.get("modbus"))
        .and_then(Value::as_table);
    for (key, frame) in modbus.into_iter().flatten() {
        for (idx, signal) in raw_signals(frame).iter().enumerate() {
            errors.extend(precision_finding(
                &format!("frame.modbus.{key}.signal[{idx}]"),
                signal,
            ));
        }
    }
    validate_uds(&table, &mut errors);
    validate_uds_frames(&table, &mut errors);
    validate_device(&Value::Table(table), content, &mut errors);
    errors
}

/// The parser reads a malformed `display` as no hint and a `precision` that
/// isn't a small whole number as none, and decodes a non-finite scale as out of
/// range, so this is where each shows. An
/// unknown widget is the consumer's to handle, not a finding.
fn validate_signals_in_every_section(
    prefix: &str,
    frame: &Value,
    errors: &mut Vec<ValidationError>,
) {
    for (idx, signal) in raw_signals(frame).iter().enumerate() {
        let signal_prefix = format!("{prefix}.signal[{idx}]");
        if signal
            .get("display")
            .is_some_and(|d| crate::model::display_hint_from_toml(d).is_none())
        {
            errors.push(err(
                format!("{signal_prefix}.display"),
                "display must be a widget name, or a table with one as `widget`",
            ));
        }
        errors.extend(precision_finding(&signal_prefix, signal));
        require_finite_scale(&signal_prefix, signal, errors);
    }
    for (key, case) in frame
        .get("mux")
        .and_then(Value::as_table)
        .into_iter()
        .flatten()
    {
        validate_signals_in_every_section(&format!("{prefix}.mux.{key}"), case, errors);
    }
}

fn precision_finding(prefix: &str, signal: &Value) -> Option<ValidationError> {
    signal
        .get("precision")
        .filter(|p| {
            !p.as_integer()
                .is_some_and(|p| (0..=i64::from(MAX_PRECISION)).contains(&p))
        })
        .map(|_| {
            err(
                format!("{prefix}.precision"),
                "precision must be a whole number of decimal places, 0 to 28",
            )
        })
}

fn require_finite_scale(prefix: &str, table: &Value, errors: &mut Vec<ValidationError>) {
    for key in ["factor", "offset"] {
        if let Some(value) = table
            .get(key)
            .and_then(Value::as_float)
            .filter(|v| !v.is_finite())
        {
            errors.push(err(
                format!("{prefix}.{key}"),
                format!("{key} must be a finite number, not {value}"),
            ));
        }
    }
}

/// The parser drops a checksum table it cannot read, so a frame would otherwise
/// go unchecked in silence. The frame's length is not known here, so positions
/// are checked against the longest frame.
fn checksum_findings(prefix: &str, checksum: &Value) -> Vec<ValidationError> {
    let int_or = |key, absent| checksum.get(key).map_or(absent, Value::as_integer);
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let start_byte = int_or("start_byte", None);
    let byte_order = ["byte_order", "endianness"]
        .into_iter()
        .find_map(|key| Some((key, checksum.get(key)?)));
    let input = ChecksumInput {
        name: String::new(),
        algorithm: checksum.get("algorithm").map(text).unwrap_or_default(),
        start_byte,
        byte_length: int_or("byte_length", Some(1)),
        endianness: byte_order.map(|(_, order)| text(order)),
        calc_start_byte: int_or("calc_start_byte", Some(0)),
        calc_end_byte: int_or("calc_end_byte", start_byte),
        frame_length: default_frame_length(),
    };
    let mut findings: Vec<_> = validate_checksum_fields(&input)
        .into_iter()
        .filter(|e| e.field != "checksum.name")
        .map(|e| match byte_order {
            Some((key, _)) if e.field == "checksum.endianness" => {
                err(format!("{prefix}.{key}"), e.message)
            }
            _ => err(e.field.replacen("checksum", prefix, 1), e.message),
        })
        .collect();
    let algorithm_field = format!("{prefix}.algorithm");
    if !findings.iter().any(|e| e.field == algorithm_field)
        && parse_checksum(checksum).is_some_and(|c| c.specification().is_none())
    {
        findings.push(err(
            format!("{prefix}.polynomial"),
            format!(
                "{} needs a polynomial from 0 to 0xFFFF",
                wslib_checksum::CRC_CUSTOM
            ),
        ));
    }
    findings
}

/// The parser reads a serial checksum's `big_endian` only without a byte order
/// it can read, and takes one that isn't a boolean as little-endian.
fn legacy_big_endian_finding(prefix: &str, checksum: &Value) -> Option<ValidationError> {
    let big_endian = checksum.get("big_endian")?;
    let has_byte_order = ["byte_order", "endianness"]
        .iter()
        .any(|key| crate::parse::endianness_at(checksum, key).is_some());
    (!has_byte_order && !big_endian.is_bool()).then(|| {
        err(
            format!("{prefix}.big_endian"),
            "big_endian must be true or false",
        )
    })
}

/// Serial frames require an encoding (declared in `[meta.serial]` or the legacy
/// `[frame.serial.config]`), and one declared must be a [`FramingMode`].
/// Ports the editor's `validateSerialConfig`.
fn validate_serial_encoding(
    table: &toml::map::Map<String, Value>,
    errors: &mut Vec<ValidationError>,
) {
    let serial = table
        .get("frame")
        .and_then(Value::as_table)
        .and_then(|f| f.get("serial"))
        .and_then(Value::as_table);
    let meta_serial = table
        .get("meta")
        .and_then(Value::as_table)
        .and_then(|m| m.get("serial"))
        .and_then(Value::as_table);
    let frame_serial_config = serial
        .and_then(|s| s.get("config"))
        .and_then(Value::as_table);
    let mut declared = false;
    for (prefix, section) in [
        ("meta.serial", meta_serial),
        ("frame.serial.config", frame_serial_config),
    ] {
        let encoding = section.and_then(|s| s.get("encoding"));
        let Some(encoding) = encoding.filter(|e| e.as_str() != Some("")) else {
            continue;
        };
        declared = true;
        if let Err(e) = FramingMode::from_toml(encoding.as_str().unwrap_or_default()) {
            errors.push(err(format!("{prefix}.encoding"), e.to_string()));
        }
    }
    let has_serial_frames = serial.is_some_and(|s| s.keys().any(|k| k != "config"));
    if has_serial_frames && !declared {
        errors.push(err(
            "frame.serial.config.encoding",
            "Encoding is required when serial frames exist. Add [frame.serial.config] with encoding = \"slip\", \"raw\", \"delimiter\" or \"modbus_rtu\".",
        ));
    }
}

/// A serial header field is a `mask` or a `start_byte`, with `bytes` defaulting to 1.
fn validate_serial_header_fields(
    table: &toml::map::Map<String, Value>,
    errors: &mut Vec<ValidationError>,
) {
    let fields = table
        .get("meta")
        .and_then(|m| m.get("serial"))
        .and_then(|s| s.get("fields"))
        .and_then(Value::as_table);
    for (name, def) in fields.into_iter().flatten() {
        let field = format!("meta.serial.fields.{name}");
        let message = match header_position(def) {
            Some(_) if def.get("mask").is_some() => {
                "has both a mask and a start_byte; the mask is used"
            }
            Some(Some(_)) => continue,
            Some(None) => "start_byte and bytes must be whole numbers, bytes at least 1",
            None if def.get("bytes").is_some() => "bytes needs a start_byte",
            None => continue,
        };
        errors.push(err(field, message));
    }
}

const EXTENDED_ID_RANGE: &str = "Extended ID must be 0-536870911 (0x1FFFFFFF)";

fn validate_can_frame(frame_id: &str, frame_def: &Value, errors: &mut Vec<ValidationError>) {
    let prefix = format!("frame.can.{frame_id}");
    let over_29_bits = parse_id(frame_id).map_or_else(
        || is_hex_id(frame_id) || is_dec_id(frame_id),
        |id| id > MAX_EXTENDED_ID,
    );
    if over_29_bits {
        errors.push(err(&prefix, EXTENDED_ID_RANGE));
    }
    let Some(frame) = frame_def.as_table() else {
        errors.push(err(prefix, "Frame definition must be a table"));
        return;
    };

    if let Some(len) = frame.get("length").and_then(Value::as_integer)
        && !(0..=64).contains(&len)
    {
        errors.push(err(
            format!("{prefix}.length"),
            format!("Length {len} must be between 0 and 64"),
        ));
    }

    validate_layout(&prefix, frame, errors);

    if let Some(tunnel) = frame.get("tunnel") {
        validate_tunnel(&prefix, tunnel, errors);
        if parse_id(frame_id).is_none()
            && tunnel.get("protocol").and_then(Value::as_str) == Some("iso_tp")
        {
            errors.push(err(
                format!("{prefix}.tunnel"),
                "An ISO-TP tunnel's frame is keyed by its request id, as \"0x602\"",
            ));
        }
    }
}

/// A frame's signals and its mux.
pub(crate) fn validate_layout(
    prefix: &str,
    frame: &toml::Table,
    errors: &mut Vec<ValidationError>,
) {
    let mut names: HashMap<String, usize> = HashMap::new();
    for (idx, signal) in signal_entries(frame).iter().enumerate() {
        validate_signal(prefix, idx, signal, &mut names, errors);
    }
    if let Some(mux) = frame.get("mux") {
        validate_mux_object(prefix, mux, errors);
    }
}

/// A `[frame.can.<id>.tunnel]` declaration. The parser drops a tunnel it can't
/// understand rather than failing the file, so a typo would otherwise decode as
/// silence — these are the findings that say why.
fn validate_tunnel(prefix: &str, tunnel: &Value, errors: &mut Vec<ValidationError>) {
    let prefix = format!("{prefix}.tunnel");
    let Some(table) = tunnel.as_table() else {
        errors.push(err(prefix, "Tunnel definition must be a table"));
        return;
    };

    let foreign = |keys: &[&str], errors: &mut Vec<ValidationError>, protocol: &str| {
        for key in keys.iter().filter(|k| table.contains_key(**k)) {
            errors.push(err(
                format!("{prefix}.{key}"),
                format!("{key} is not a key of a {protocol} tunnel"),
            ));
        }
    };
    match table.get("protocol").and_then(Value::as_str) {
        Some("modbus_rtu") => foreign(&ISOTP_KEYS, errors, "modbus_rtu"),
        Some("iso_tp") => {
            foreign(&MODBUS_KEYS, errors, "iso_tp");
            return validate_isotp_tunnel(&prefix, table, errors);
        }
        Some(other) => errors.push(err(
            format!("{prefix}.protocol"),
            format!("Unknown tunnel protocol '{other}' (expected 'modbus_rtu' or 'iso_tp')"),
        )),
        None => errors.push(err(
            format!("{prefix}.protocol"),
            "Tunnel requires a protocol (expected 'modbus_rtu' or 'iso_tp')",
        )),
    }

    if let Some(addr) = table.get("device_address").and_then(Value::as_integer)
        && !(1..=247).contains(&addr)
    {
        errors.push(err(
            format!("{prefix}.device_address"),
            format!("Device address {addr} must be between 1 and 247"),
        ));
    }

    // A modelled code is not an error: it keeps its own length rules, so
    // declaring it is harmless.
    if let Some(codes) = table.get("vendor_functions") {
        match codes.as_array() {
            None => errors.push(err(
                format!("{prefix}.vendor_functions"),
                "Vendor functions must be an array of function codes",
            )),
            Some(codes) => {
                for (i, code) in codes.iter().enumerate() {
                    let field = format!("{prefix}.vendor_functions[{i}]");
                    match code.as_integer() {
                        // 0 would be honoured and search every `xx 00` on the
                        // wire; 0x80 and up always have an exception layout, so
                        // they are inert.
                        Some(c) if (1..=127).contains(&c) => {}
                        Some(c) => errors.push(err(
                            field,
                            format!("Vendor function code {c} must be between 1 and 127"),
                        )),
                        None => errors.push(err(field, "Vendor function code must be an integer")),
                    }
                }
            }
        }
    }

    if table
        .get("allow_broadcast")
        .is_some_and(|v| v.as_bool().is_none())
    {
        errors.push(err(
            format!("{prefix}.allow_broadcast"),
            "allow_broadcast must be true or false",
        ));
    }
}

const MODBUS_KEYS: [&str; 3] = ["device_address", "vendor_functions", "allow_broadcast"];
const ISOTP_KEYS: [&str; 7] = [
    "peer",
    "addressing",
    "address",
    "peer_address",
    "functional",
    "carries",
    "node",
];

fn validate_isotp_tunnel(prefix: &str, table: &toml::Table, errors: &mut Vec<ValidationError>) {
    let mut report =
        |key: &str, message: &str| errors.push(err(format!("{prefix}.{key}"), message));
    if !table.contains_key("peer") {
        report(
            "peer",
            "An ISO-TP tunnel requires a peer, the id that answers",
        );
    }
    for key in ["peer", "functional"] {
        if table.get(key).is_some_and(|v| can_id(v).is_none()) {
            report(
                key,
                &format!("{key} must be a CAN id, as \"0x7E8\" or an integer"),
            );
        }
    }
    for key in ["address", "peer_address"] {
        if table
            .get(key)
            .is_some_and(|v| !v.as_integer().is_some_and(|b| u8::try_from(b).is_ok()))
        {
            report(key, &format!("{key} must be a byte, 0 to 255"));
        }
    }

    let addressing = table
        .get("addressing")
        .map(|v| v.as_str().and_then(parse_tunnel_addressing));
    match addressing {
        Some(None) => report(
            "addressing",
            "addressing must be 'normal', 'extended' or 'mixed'",
        ),
        Some(Some(IsoTpTunnelAddressing::Extended | IsoTpTunnelAddressing::Mixed)) => {
            if !table.contains_key("address") {
                report(
                    "address",
                    "Extended and mixed addressing require an address byte",
                );
            }
        }
        None | Some(Some(IsoTpTunnelAddressing::Normal)) => {
            for key in ["address", "peer_address"]
                .into_iter()
                .filter(|k| table.contains_key(*k))
            {
                report(
                    key,
                    &format!("{key} is used only with extended or mixed addressing"),
                );
            }
        }
    }

    match table
        .get("carries")
        .map(|v| v.as_str().and_then(parse_tunnel_payload))
    {
        Some(None) => report("carries", "carries must be 'raw' or 'uds'"),
        Some(Some(IsoTpTunnelPayload::Uds)) if !table.contains_key("node") => {
            report("node", "A tunnel that carries UDS requires a node")
        }
        _ => {}
    }
    if table.get("node").is_some_and(|v| v.as_str().is_none()) {
        report("node", "node must be the name of a [node.<name>]");
    }
}

/// What stops an ISO-TP tunnel with every key it needs from resolving, which
/// takes the other frames and the nodes.
fn validate_isotp_channels(table: &toml::Table, content: &str, errors: &mut Vec<ValidationError>) {
    let catalogue = Catalogue::parse_root(&Value::Table(table.clone()), content);
    for (channel, problems) in resolve(&catalogue) {
        let prefix = format!("frame.can.{}.tunnel", channel.key);
        errors.extend(problems.into_iter().map(|p| {
            let field = match p.field {
                Some(field) => format!("{prefix}.{field}"),
                None => prefix.clone(),
            };
            err(field, p.message)
        }));
    }
}

fn validate_signal(
    prefix: &str,
    idx: usize,
    signal: &Value,
    names: &mut HashMap<String, usize>,
    errors: &mut Vec<ValidationError>,
) {
    let Some(table) = signal.as_table() else {
        errors.push(err(
            format!("{prefix}.signal[{idx}]"),
            "Signal must be a table",
        ));
        return;
    };

    let name = match table.get("name") {
        Some(Value::String(s)) => s.clone(),
        Some(_) => {
            errors.push(err(
                format!("{prefix}.signal[{idx}].name"),
                "Signal name must be a string",
            ));
            return;
        }
        None => {
            errors.push(err(
                format!("{prefix}.signal[{idx}]"),
                "Signal must have a name",
            ));
            return;
        }
    };

    if let Some(prev) = names.get(&name) {
        errors.push(err(
            format!("{prefix}.signal[{idx}].name"),
            format!("Duplicate signal name '{name}' (first defined at index {prev})"),
        ));
    } else {
        names.insert(name.clone(), idx);
    }

    // DBC-compat: max 32 chars, alphanumeric + underscore only. A serial frame is
    // never exported to DBC.
    let named_for_dbc = !prefix.starts_with("frame.serial.");
    if named_for_dbc && name.len() > 32 {
        errors.push(err(
            format!("{prefix}.signal[{idx}].name"),
            format!(
                "Signal name '{name}' exceeds DBC limit of 32 characters ({} chars)",
                name.len()
            ),
        ));
    }
    if named_for_dbc && !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        errors.push(err(
            format!("{prefix}.signal[{idx}].name"),
            format!("Signal name '{name}' contains invalid characters for DBC export (only A-Z, a-z, 0-9, _ allowed)"),
        ));
    }

    match table.get("start_bit") {
        Some(sb) => {
            if let Some(bit) = sb.as_integer()
                && bit < 0
            {
                errors.push(err(
                    format!("{prefix}.signal[{idx}].start_bit"),
                    "start_bit must be non-negative",
                ));
            }
        }
        None => errors.push(err(
            format!("{prefix}.signal[{idx}]"),
            format!("Signal '{name}' must have start_bit"),
        )),
    }

    match table.get("bit_length") {
        Some(bl) => {
            let max = max_bit_length(table.get("format").and_then(Value::as_str));
            if let Some(len) = bl.as_integer()
                && !(1..=max).contains(&len)
            {
                errors.push(err(
                    format!("{prefix}.signal[{idx}].bit_length"),
                    format!("bit_length {len} must be between 1 and {max}"),
                ));
            }
        }
        None => errors.push(err(
            format!("{prefix}.signal[{idx}]"),
            format!("Signal '{name}' must have bit_length"),
        )),
    }

    for key in ["byte_order", "endianness", "word_order"] {
        if let Some(order) = table.get(key)
            && !matches!(order.as_str(), Some("little" | "big"))
        {
            let e = order.as_str().unwrap_or(order.type_str());
            errors.push(err(
                format!("{prefix}.signal[{idx}].{key}"),
                format!("Invalid {key} '{e}'. Must be 'little' or 'big'"),
            ));
        }
    }

    let num = |v: &Value| v.as_float().or_else(|| v.as_integer().map(|i| i as f64));
    if let (Some(min), Some(max)) = (
        table.get("min").and_then(num),
        table.get("max").and_then(num),
    ) && min > max
    {
        errors.push(err(
            format!("{prefix}.signal[{idx}]"),
            format!("Signal '{name}' has min ({min}) greater than max ({max})"),
        ));
    }
}

const MUX_KEYS: [&str; 5] = ["name", "start_bit", "bit_length", "default", "notes"];

fn validate_mux_object(prefix: &str, mux: &Value, errors: &mut Vec<ValidationError>) {
    let mux_prefix = format!("{prefix}.mux");
    let Some(table) = mux.as_table() else {
        errors.push(err(mux_prefix, "Mux must be a table"));
        return;
    };

    let mux_name = match table.get("name") {
        Some(Value::String(s)) => s.clone(),
        Some(_) => {
            errors.push(err(
                format!("{mux_prefix}.name"),
                "Mux name must be a string",
            ));
            "unknown".to_string()
        }
        None => {
            errors.push(err(mux_prefix.clone(), "Mux must have a name"));
            "unknown".to_string()
        }
    };

    if !table.contains_key("start_bit") {
        errors.push(err(
            mux_prefix.clone(),
            format!("Mux '{mux_name}' must have start_bit"),
        ));
    }
    if !table.contains_key("bit_length") {
        errors.push(err(
            mux_prefix.clone(),
            format!("Mux '{mux_name}' must have bit_length"),
        ));
    }

    for (key, case_value) in table {
        if !is_mux_case_key(key) {
            let holds_tables = match case_value {
                Value::Array(items) => items.iter().any(Value::is_table),
                value => value.is_table(),
            };
            if holds_tables && !MUX_KEYS.contains(&key.as_str()) {
                errors.push(err(
                    format!("{mux_prefix}.{key}"),
                    format!(
                        "'{key}' is not a case of the mux, so its signals are not read. A case is a decimal number, a range or a list straight under mux, as '1', '2-3' or '4,6'"
                    ),
                ));
            }
            continue;
        }
        let case_prefix = format!("{mux_prefix}.{key}");
        let Some(case) = case_value.as_table() else {
            continue;
        };
        let mut names: HashMap<String, usize> = HashMap::new();
        for (i, signal) in signal_entries(case).iter().enumerate() {
            validate_signal(&case_prefix, i, signal, &mut names, errors);
        }
        if let Some(nested) = case.get("mux") {
            validate_mux_object(&case_prefix, nested, errors);
        }
    }
}

// Granular field validators: the single source of truth for an editor's
// per-form, save-time validation.

/// The algorithm ids a catalogue may declare.
///
/// Owned by [`wslib_checksum`], beside the specification they serialise — this
/// list had been transcribed from the editor, so it could not know about a
/// twelfth algorithm nor about the two parameterised shapes discovery now
/// solves.
fn checksum_algorithm_ids() -> Vec<&'static str> {
    wslib_checksum::all_algorithm_ids()
}

fn is_hex_id(s: &str) -> bool {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .map(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or(false)
}

fn is_dec_id(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())
}

fn is_identifier(s: &str) -> bool {
    let mut cs = s.chars();
    match cs.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    cs.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Resolve a possibly-negative byte index against a frame length (mirrors the
/// editor's `resolveByteIndexSync`: `-1` → last byte).
fn resolve_byte_index(index: i64, frame_length: i64) -> i64 {
    if index >= 0 {
        index
    } else {
        frame_length.saturating_add(index).max(0)
    }
}

#[derive(Debug, Default, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(optional_fields = nullable))]
pub struct MetaInput {
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(default)]
    pub name: String,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(default)]
    pub version: i64,
}

pub fn validate_meta_fields(m: &MetaInput) -> Vec<ValidationError> {
    let mut e = Vec::new();
    if m.name.trim().is_empty() {
        e.push(err("meta.name", "Name is required"));
    }
    if m.version < 1 {
        e.push(err("meta.version", "Version must be at least 1"));
    }
    e
}

#[derive(Debug, Default, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(optional_fields = nullable))]
#[serde(rename_all = "camelCase")]
pub struct SignalInput {
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(default)]
    pub name: String,
    #[serde(alias = "start_bit")]
    pub start_bit: Option<i64>,
    #[serde(alias = "bit_length")]
    pub bit_length: Option<i64>,
    #[serde(alias = "byteOrder", alias = "byte_order")]
    pub endianness: Option<String>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub format: Option<String>,
    #[serde(rename = "enum")]
    #[cfg_attr(feature = "ts", ts(optional = nullable, type = "unknown"))]
    pub enum_map: Option<serde_json::Value>,
}

pub fn validate_signal_fields(s: &SignalInput) -> Vec<ValidationError> {
    let mut e = Vec::new();
    if s.name.trim().is_empty() {
        e.push(err("signal.name", "Name is required"));
    }
    match s.start_bit {
        Some(b) if b >= 0 => {}
        _ => e.push(err(
            "signal.start_bit",
            "Start bit must be a non-negative integer",
        )),
    }
    let max_bits = max_bit_length(s.format.as_deref());
    match s.bit_length {
        Some(b) if b >= 1 && b <= max_bits => {}
        _ => e.push(err(
            "signal.bit_length",
            if max_bits > 64 {
                "Bit length must be an integer between 1 and 2048 for string formats".to_string()
            } else {
                "Bit length must be an integer between 1 and 64".to_string()
            },
        )),
    }
    if let Some(end) = s.endianness.as_deref()
        && end != "little"
        && end != "big"
    {
        e.push(err(
            "signal.endianness",
            "Endianness must be \"little\" or \"big\"",
        ));
    }
    if let (Some(min), Some(max)) = (s.min, s.max)
        && min > max
    {
        e.push(err("signal.range", "Min cannot be greater than max"));
    }
    if let Some(v) = &s.enum_map
        && !v.is_object()
    {
        e.push(err(
            "signal.enum",
            "Enum must be a map of string keys to string values",
        ));
    }
    e
}

fn max_bit_length(format: Option<&str>) -> i64 {
    match format {
        Some("utf8" | "ascii" | "hex") => 2048,
        _ => 64,
    }
}

fn default_frame_length() -> i64 {
    256
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(optional_fields = nullable))]
#[serde(rename_all = "camelCase")]
pub struct ChecksumInput {
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(default)]
    pub name: String,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(default)]
    pub algorithm: String,
    #[serde(alias = "start_byte")]
    pub start_byte: Option<i64>,
    #[serde(alias = "byte_length")]
    pub byte_length: Option<i64>,
    #[serde(alias = "byteOrder", alias = "byte_order")]
    pub endianness: Option<String>,
    #[serde(alias = "calc_start_byte")]
    pub calc_start_byte: Option<i64>,
    #[serde(alias = "calc_end_byte")]
    pub calc_end_byte: Option<i64>,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(default = "default_frame_length", alias = "frame_length")]
    pub frame_length: i64,
}

/// How well a declared checksum reproduces real frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct ChecksumVerification {
    /// Frames the declaration reproduced.
    pub matched: usize,
    /// Frames it was measured against. Frames that cannot carry the checksum, or
    /// leave nothing to calculate over, are excluded rather than counted as
    /// failures — one bare acknowledgement sharing a link must not condemn the
    /// declaration.
    pub total: usize,
}

impl ChecksumVerification {
    pub fn holds(&self) -> bool {
        self.total > 0 && self.matched == self.total
    }
}

/// Check a declared checksum against real frames.
///
/// The payoff of depending on [`wslib_checksum`]: a catalogue's declaration is
/// evaluated by the engine that discovers checksums, rather than by a second
/// implementation that can disagree with it.
///
/// It goes through [`FrameChecksum::specification`] rather than the algorithm id,
/// and that distinction is the whole point — a sum with a constant offset is
/// stored as `sum8` with the offset beside it, so a verifier reading only the id
/// would reproduce a *different* checksum and report a correct declaration as
/// completely broken.
///
/// `None` when the declaration is not coherent enough to evaluate: an unknown
/// algorithm, or a `crc_custom` missing its polynomial.
pub fn verify_frame_checksum(
    declared: &FrameChecksum,
    frames: &[Vec<u8>],
) -> Option<ChecksumVerification> {
    let specification = declared.specification()?;
    let big_endian = !matches!(declared.endianness, Some(Endianness::Little));
    let byte_length = declared.byte_length as usize;
    let calc_end = declared.calc_end_byte.unwrap_or(declared.start_byte);

    let mut matched = 0;
    let mut total = 0;
    for frame in frames {
        let Some(range) = wslib_checksum::calculated_range(
            frame.len(),
            declared.start_byte,
            byte_length,
            declared.calc_start_byte,
            calc_end,
        ) else {
            continue;
        };
        total += 1;
        let expected =
            wslib_checksum::extract_checksum(frame, declared.start_byte, byte_length, big_endian)
                .unwrap_or(0);
        if specification.calculate(&frame[range]) == expected {
            matched += 1;
        }
    }

    Some(ChecksumVerification { matched, total })
}

pub fn validate_checksum_fields(c: &ChecksumInput) -> Vec<ValidationError> {
    let mut e = Vec::new();
    let frame_length = c.frame_length;

    if c.name.trim().is_empty() {
        e.push(err("checksum.name", "Name is required"));
    }
    if !checksum_algorithm_ids().contains(&c.algorithm.as_str()) {
        e.push(err(
            "checksum.algorithm",
            format!(
                "Algorithm must be one of: {}",
                checksum_algorithm_ids().join(", ")
            ),
        ));
    }

    // start_byte (supports negative indexing).
    match c.start_byte {
        None => e.push(err("checksum.start_byte", "Start byte must be an integer")),
        Some(sb) => {
            let resolved = resolve_byte_index(sb, frame_length);
            if resolved < 0 || resolved >= frame_length {
                e.push(err(
                    "checksum.start_byte",
                    if sb < 0 {
                        format!(
                            "Start byte {sb} resolves to {resolved}, which is out of range [0, {}]",
                            frame_length.saturating_sub(1)
                        )
                    } else {
                        format!("Start byte must be less than frame length ({frame_length})")
                    },
                ));
            }
        }
    }

    // byte_length.
    let byte_length = c.byte_length.unwrap_or(0);
    if !(1..=4).contains(&byte_length) {
        e.push(err(
            "checksum.byte_length",
            "Byte length must be an integer between 1 and 4",
        ));
    }

    // Fits in frame (resolved start + length).
    if let Some(sb) = c.start_byte {
        let resolved = resolve_byte_index(sb, frame_length);
        if resolved >= 0 && resolved.saturating_add(byte_length) > frame_length {
            e.push(err(
                "checksum.start_byte",
                format!("Checksum position (byte {resolved} + {byte_length}) exceeds frame length ({frame_length})"),
            ));
        }
    }

    if let Some(end) = c.endianness.as_deref()
        && end != "little"
        && end != "big"
    {
        e.push(err(
            "checksum.endianness",
            "Endianness must be \"little\" or \"big\"",
        ));
    }

    // calc range (supports negative indexing).
    match c.calc_start_byte {
        None => e.push(err(
            "checksum.calc_start_byte",
            "Calculation start byte must be an integer",
        )),
        Some(cs) => {
            let resolved = resolve_byte_index(cs, frame_length);
            if resolved < 0 || resolved >= frame_length {
                e.push(err(
                    "checksum.calc_start_byte",
                    if cs < 0 {
                        format!("Calculation start byte {cs} resolves to {resolved}, which is out of range")
                    } else {
                        "Calculation start byte must be within frame bounds".to_string()
                    },
                ));
            }
        }
    }
    match c.calc_end_byte {
        None => e.push(err(
            "checksum.calc_end_byte",
            "Calculation end byte must be an integer",
        )),
        Some(ce) => {
            let resolved = resolve_byte_index(ce, frame_length);
            if resolved < 1 || resolved > frame_length {
                e.push(err(
                    "checksum.calc_end_byte",
                    if ce < 0 {
                        format!("Calculation end byte {ce} resolves to {resolved}, which is out of range")
                    } else {
                        format!("Calculation end byte ({ce}) exceeds frame length ({frame_length})")
                    },
                ));
            }
        }
    }
    if let (Some(cs), Some(ce)) = (c.calc_start_byte, c.calc_end_byte) {
        let rs = resolve_byte_index(cs, frame_length);
        let re = resolve_byte_index(ce, frame_length);
        if rs >= re {
            e.push(err(
                "checksum.calc_range",
                format!("Calculation range is invalid: start ({rs}) must be less than end ({re})"),
            ));
        }
    }
    e
}

#[derive(Debug, Default, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(optional_fields = nullable))]
#[serde(rename_all = "camelCase")]
pub struct FrameInput {
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(default)]
    pub protocol: String,
    /// Identity: CAN id, serial frame_id, or the Modbus table key.
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(default)]
    pub key: String,
    pub length: Option<i64>,
    pub transmitter: Option<String>,
    pub interval: Option<i64>,
    pub max_length: Option<i64>,
    // CAN
    pub extended: Option<bool>,
    /// `[meta.can].default_extended`, for a frame without its own `extended`.
    pub default_extended: Option<bool>,
    // Modbus
    pub register_number: Option<i64>,
    pub device_address: Option<i64>,
    pub register_type: Option<String>,
    pub register_base: Option<i64>,
    /// The device (slave) address a register is read from; matched to a node.
    pub node_address: Option<i64>,
    // Serial
    pub delimiter: Option<Vec<i64>>,
    // Context
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(default)]
    pub existing_keys: Vec<String>,
    /// The catalogue's CAN frames, to find one that `key` spells another way.
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(default)]
    pub existing_frames: Vec<ExistingFrame>,
    pub original_key: Option<String>,
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    #[serde(default)]
    pub available_peers: Vec<String>,
}

/// A CAN frame's key and its own `extended`, where it sets one.
#[derive(Debug, Default, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(optional_fields = nullable))]
#[serde(rename_all = "camelCase")]
pub struct ExistingFrame {
    pub key: String,
    pub extended: Option<bool>,
}

/// The key of another existing frame with the number and kind of `f`.
fn same_can_frame(f: &FrameInput) -> Option<&str> {
    let number_and_kind = |key: &str, extended| {
        let id = parse_id(key)?;
        Some((id, resolve_extended(id, extended, f.default_extended)))
    };
    let edited = number_and_kind(&f.key, f.extended)?;
    (f.existing_frames.iter())
        .filter(|other| f.original_key.as_ref() != Some(&other.key))
        .find(|other| number_and_kind(&other.key, other.extended) == Some(edited))
        .map(|other| other.key.as_str())
}

pub fn validate_frame_fields(f: &FrameInput) -> Vec<ValidationError> {
    let mut e = Vec::new();

    // Common fields.
    let max_len = f.max_length.unwrap_or(64);
    if let Some(len) = f.length
        && (len < 0 || len > max_len)
    {
        e.push(err(
            "length",
            format!("Length must be between 0 and {max_len}"),
        ));
    }
    if let Some(iv) = f.interval
        && iv < 0
    {
        e.push(err("interval", "Interval must be >= 0"));
    }
    if let Some(tx) = f.transmitter.as_deref().filter(|t| !t.is_empty())
        && !f.available_peers.is_empty()
        && !f.available_peers.iter().any(|p| p == tx)
    {
        e.push(err(
            "transmitter",
            format!(
                "Transmitter must be one of the known peers ({})",
                f.available_peers.join(", ")
            ),
        ));
    }

    let key_exists = |id: &str| {
        let original = f.original_key.as_deref();
        original != Some(id) && f.existing_keys.iter().any(|k| k == id)
    };

    match f.protocol.as_str() {
        "can" => {
            let id = f.key.trim();
            if id.is_empty() {
                e.push(err("id", "ID is required"));
                return e;
            }
            if !is_hex_id(id) && !is_dec_id(id) {
                e.push(err(
                    "id",
                    "ID must be hex (e.g., \"0x123\") or decimal (e.g., \"291\")",
                ));
            } else if let Some(num) = parse_id(id) {
                let extended = resolve_extended(num, f.extended, f.default_extended);
                let max = if extended { MAX_EXTENDED_ID } else { 0x7FF };
                if num > max {
                    e.push(err(
                        "id",
                        if extended {
                            EXTENDED_ID_RANGE
                        } else {
                            "Standard ID must be 0-2047 (0x7FF)"
                        },
                    ));
                }
            }
            if key_exists(id) {
                e.push(err("id", format!("CAN frame with ID {id} already exists")));
            } else if let Some(other) = same_can_frame(f) {
                e.push(err(
                    "id",
                    format!("CAN frame with ID {id} already exists as {other}"),
                ));
            }
        }
        "modbus" => {
            if let Some(reg) = f.register_number
                && !(0..=65535).contains(&reg)
            {
                e.push(err("register_number", "Register number must be 0-65535"));
            }
            // A register names its slave by address (matched to a node by
            // `device_address`). Valid Modbus slave addresses are 1-247
            // (0 is broadcast, 248-255 reserved).
            if let Some(addr) = f.node_address
                && !(1..=247).contains(&addr)
            {
                e.push(err(
                    "node_address",
                    "Slave address must be between 1 and 247",
                ));
            }
            if let Some(rt) = f.register_type.as_deref()
                && !matches!(rt, "holding" | "input" | "coil" | "discrete")
            {
                e.push(err(
                    "register_type",
                    "Register type must be: holding, input, coil, or discrete",
                ));
            }
            if let Some(rb) = f.register_base
                && rb != 0
                && rb != 1
            {
                e.push(err("register_base", "Register base must be 0 or 1"));
            }
            // Register comes from a numeric key OR an explicit register_number.
            if parse_id(&f.key).is_none() && f.register_number.is_none() {
                e.push(err(
                    "register_number",
                    "Name isn't a register — enter a register number, or name the frame by its register (e.g. 2581 or 0x32F9).",
                ));
            }
        }
        "serial" => {
            let id = f.key.trim();
            if id.is_empty() {
                e.push(err("frame_id", "Frame identifier is required"));
            } else if !is_hex_id(id) && !is_dec_id(id) && !is_identifier(id) {
                e.push(err(
                    "frame_id",
                    "Frame identifier must be hex like \"0x123\", a decimal number, or a valid identifier",
                ));
            }
            if !id.is_empty() && key_exists(id) {
                e.push(err(
                    "frame_id",
                    format!("Serial frame \"{id}\" already exists"),
                ));
            }
            if let Some(delim) = &f.delimiter
                && delim.iter().any(|b| !(0..=255).contains(b))
            {
                e.push(err("delimiter", "Delimiter bytes must be integers 0-255"));
            }
        }
        other => e.push(err("protocol", format!("Unknown protocol: {other}"))),
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(errs: &[ValidationError]) -> Vec<&str> {
        errs.iter().map(|e| e.field.as_str()).collect()
    }

    #[test]
    fn valid_catalogue_has_no_errors() {
        let toml = r#"
[meta]
name = "ok"
version = 1
[frame.can.0x123]
length = 8
[[ frame.can.0x123.signals ]]
name = "RPM"
start_bit = 0
bit_length = 16
"#;
        assert!(validate(toml).is_empty());
    }

    fn validate_can_keys(config: &str, frames: &[(&str, &str)]) -> Vec<(String, String)> {
        let frames = (frames.iter()).map(|(key, body)| format!("[frame.can.{key}]\n{body}\n"));
        let toml =
            format!("[meta]\nname = \"x\"\n[meta.can]\n{config}\n") + &frames.collect::<String>();
        (validate(&toml).into_iter())
            .map(|e| (e.field, e.message))
            .collect()
    }

    #[test]
    fn each_key_that_repeats_a_can_frame_is_a_finding_naming_both() {
        let finding = |key: &str, first: &str| {
            (
                format!("frame.can.{key}"),
                format!("Duplicate CAN frame id '{key}' (the same frame as '{first}')"),
            )
        };
        assert_eq!(
            validate_can_keys(
                "default_extended = true",
                &[("0x0E0", "length = 8"), ("0x000000E0", "length = 4")]
            ),
            [finding("0x0E0", "0x000000E0")]
        );
        assert_eq!(
            validate_can_keys(
                "",
                &[
                    ("291", ""),
                    ("0x123", ""),
                    ("0x0123", ""),
                    ("0x800", ""),
                    ("0x0800", "extended = true"),
                ]
            ),
            [
                finding("0x123", "0x0123"),
                finding("0x800", "0x0800"),
                finding("291", "0x0123"),
            ]
        );
    }

    #[test]
    fn a_standard_and_an_extended_can_frame_with_one_number_are_two_frames() {
        for (config, standard, extended) in [
            ("", "", "extended = true"),
            ("default_extended = true", "extended = false", ""),
        ] {
            let findings =
                validate_can_keys(config, &[("0x0E0", standard), ("0x000000E0", extended)]);
            assert_eq!(findings, [], "{config}");
        }
    }

    #[test]
    fn a_can_key_over_29_bits_is_a_finding_and_the_catalogue_still_loads() {
        let finding = |key: &str| {
            (
                format!("frame.can.{key}"),
                "Extended ID must be 0-536870911 (0x1FFFFFFF)".to_string(),
            )
        };
        for key in [
            "0x9800F300",
            "2550199040",
            "0x20000000",
            "536870912",
            "0x100000000",
            "4294967296",
        ] {
            assert_eq!(validate_can_keys("", &[(key, "")]), [finding(key)]);
            let toml = format!("[meta]\nname = \"x\"\n[frame.can.{key}]\n[frame.can.0x100]\n");
            let catalogue = Catalogue::parse(&toml).unwrap();
            assert!(catalogue.frames.iter().any(|f| f.key == "0x100"), "{key}");
        }
        for (key, body) in [
            ("0x1FFFFFFF", ""),
            ("536870911", ""),
            ("0x900", "extended = false"),
        ] {
            assert_eq!(validate_can_keys("", &[(key, body)]), [], "{key}");
        }
    }

    #[test]
    fn a_can_key_that_is_no_id_repeats_no_frame() {
        let findings = validate_can_keys(
            "",
            &[("config", ""), ("speed", ""), ("rpm", ""), ("0x100", "")],
        );
        assert_eq!(findings, []);
    }

    #[test]
    fn a_serial_header_field_is_a_mask_or_a_start_with_bytes() {
        let toml = r#"
[meta]
name = "x"
[meta.serial.fields]
id = { start_byte = -2, bytes = 2 }
source_address = { mask = 0xFF }
both = { mask = 0xFF, start_byte = 0, bytes = 1 }
no_bytes = { start_byte = 1 }
zero_bytes = { start_byte = 1, bytes = 0 }
no_start = { bytes = 1 }
"#;
        assert_eq!(
            fields(&validate(toml)),
            [
                "meta.serial.fields.both",
                "meta.serial.fields.no_start",
                "meta.serial.fields.zero_bytes",
            ]
        );
    }

    #[test]
    fn missing_meta_and_name() {
        assert_eq!(
            fields(&validate("[frame.can.0x1]\nlength=8\n")),
            vec!["meta"]
        );
        let errs = validate("[meta]\nversion=1\n");
        assert_eq!(fields(&errs), vec!["meta.name"]);
    }

    #[test]
    fn a_name_that_is_not_a_string_is_refused() {
        let errs = validate("[meta]\nname = 5\n");
        assert_eq!(fields(&errs), vec!["meta.name"]);
        assert_eq!(errs[0].message, "Catalogue name must be a string");
    }

    #[test]
    fn an_empty_name_is_accepted() {
        assert!(validate("[meta]\nname = \"\"\n").is_empty());
    }

    #[test]
    fn signal_rules() {
        let toml = r#"
[meta]
name = "x"
[frame.can.0x10]
length = 80
[[ frame.can.0x10.signals ]]
name = "Has Space"
start_bit = 0
bit_length = 100
[[ frame.can.0x10.signals ]]
name = "Has Space"
start_bit = 8
bit_length = 8
"#;
        let errs = validate(toml);
        let msgs: Vec<&str> = errs.iter().map(|e| e.message.as_str()).collect();
        assert!(errs.iter().any(|e| e.field == "frame.can.0x10.length"));
        assert!(msgs.iter().any(|m| m.contains("between 1 and 64")));
        assert!(msgs.iter().any(|m| m.contains("invalid characters")));
        assert!(msgs.iter().any(|m| m.contains("Duplicate signal name")));
    }

    #[test]
    fn each_byte_order_key_a_signal_cannot_read_is_its_own_finding() {
        for (keys, named) in [
            ("byte_order = \"middle\"", &["byte_order"][..]),
            ("endianness = \"middle\"", &["endianness"]),
            (
                "byte_order = \"middle\", endianness = \"BIG\"",
                &["byte_order", "endianness"],
            ),
            ("byte_order = \"big\", endianness = \"little\"", &[]),
        ] {
            let errs = validate(&format!(
                "[meta]\nname = \"x\"\n[frame.can.0x100]\nlength = 8\n\
                 signals = [{{ name = \"A\", start_bit = 0, bit_length = 8, {keys} }}]\n"
            ));
            let named: Vec<_> = (named.iter())
                .map(|key| format!("frame.can.0x100.signal[0].{key}"))
                .collect();
            assert_eq!(fields(&errs), named, "{keys}");
        }
    }

    #[test]
    fn a_byte_order_that_is_not_a_string_is_a_finding() {
        let errs = validate(
            "[meta]\nname = \"x\"\n[frame.can.0x100]\nlength = 8\n\
             signals = [{ name = \"A\", start_bit = 0, bit_length = 8, byte_order = 1, endianness = true }]\n",
        );
        assert_eq!(
            fields(&errs),
            [
                "frame.can.0x100.signal[0].byte_order",
                "frame.can.0x100.signal[0].endianness"
            ]
        );
    }

    #[test]
    fn a_word_order_that_cannot_be_read_is_a_finding_wherever_one_is_read() {
        for order in ["\"middle\"", "\"BIG\"", "1"] {
            let signal =
                format!("{{ name = \"A\", start_bit = 0, bit_length = 32, word_order = {order} }}");
            let muxed = |frame: &str| {
                format!(
                    "[frame.{frame}]\nlength = 8\nsignals = [{signal}]\n\
                     [frame.{frame}.mux]\nname = \"Sel\"\nstart_bit = 32\nbit_length = 8\n\
                     [frame.{frame}.mux.1]\nsignals = [{signal}]\n"
                )
            };
            let errs = validate(&format!(
                "[meta]\nname = \"x\"\n[meta.serial]\nencoding = \"slip\"\n\
                 [meta.modbus]\ndefault_word_order = {order}\n{}{}\
                 [frame.uds.vin]\nrequest = \"22 F1 90\"\nsignals = [{signal}]\n\
                 [frame.modbus.100]\nlength = 2\nsignals = [{signal}]\n",
                muxed("can.0x100"),
                muxed("serial.status"),
            ));
            assert_eq!(
                fields(&errs),
                [
                    "meta.modbus.default_word_order",
                    "frame.can.0x100.signal[0].word_order",
                    "frame.can.0x100.mux.1.signal[0].word_order",
                    "frame.serial.status.signal[0].word_order",
                    "frame.serial.status.mux.1.signal[0].word_order",
                    "frame.modbus.100.signal[0].word_order",
                    "frame.uds.vin.signal[0].word_order",
                ],
                "{errs:?}"
            );
        }
    }

    #[test]
    fn a_serial_frames_signals_are_checked_without_the_dbc_name_rules() {
        let catalogue = |signal: &str| {
            format!(
                "[meta]\nname = \"x\"\n[meta.serial]\nencoding = \"slip\"\n\
                 [frame.serial.status]\nlength = 80\nsignals = [{signal}]\n\
                 [frame.serial.status.mux]\nname = \"Sel\"\nstart_bit = 0\nbit_length = 8\n\
                 [frame.serial.status.mux.1]\nsignals = [{signal}]\n"
            )
        };
        let sound = r#"{ name = "Battery voltage, as the pack reports it", start_bit = 600, bit_length = 16 }"#;
        let errs = validate(&catalogue(sound));
        assert!(errs.is_empty(), "{errs:?}");

        let bad = r#"{ name = "A", start_bit = 0, byte_order = "middle" }"#;
        assert_eq!(
            fields(&validate(&catalogue(bad))),
            [
                "frame.serial.status.signal[0]",
                "frame.serial.status.signal[0].byte_order",
                "frame.serial.status.mux.1.signal[0]",
                "frame.serial.status.mux.1.signal[0].byte_order",
            ]
        );
    }

    #[test]
    fn mux_requires_selector_fields() {
        let toml = r#"
[meta]
name = "x"
[frame.can.0x20]
length = 8
[frame.can.0x20.mux]
name = "sel"
"#;
        let errs = validate(toml);
        let msgs: Vec<&str> = errs.iter().map(|e| e.message.as_str()).collect();
        assert!(msgs.iter().any(|m| m.contains("must have start_bit")));
        assert!(msgs.iter().any(|m| m.contains("must have bit_length")));
    }

    #[test]
    fn a_modbus_frame_with_only_the_legacy_signal_is_reported_once() {
        let toml = r#"
[meta]
name = "x"
[frame.modbus.16]
signal = [{ name = "Unread", start_bit = 0, bit_length = 16 }]
"#;
        assert_eq!(fields(&validate(toml)), ["frame.modbus.16.signal"]);
    }

    #[test]
    fn a_modbus_manifest_that_does_not_parse_is_reported_once() {
        let catalogue = |keys: &str| {
            format!(
                "[meta]\nname = \"x\"\n[frame.modbus.16]\n\
                 signals = [{{ name = \"A\", start_bit = 0, {keys} }}]\n"
            )
        };
        assert_eq!(
            fields(&validate(&catalogue(
                "bit_length = 16, byte_order = \"middle\""
            ))),
            ["frame.modbus.16.signal[0].byte_order"]
        );
        assert_eq!(fields(&validate(&catalogue(""))), ["frame.modbus"]);
    }

    #[test]
    fn modbus_bad_register_reported() {
        let toml = r#"
[meta]
name = "x"
[frame.modbus.not_a_register]
register_type = "input"
length = 1
[[ frame.modbus.not_a_register.signals ]]
name = "A"
start_bit = 0
bit_length = 16
"#;
        let errs = validate(toml);
        assert_eq!(fields(&errs), vec!["frame.modbus.not_a_register"]);
    }

    #[test]
    fn function_code_rules() {
        let case = |body: &str| {
            let toml = format!("[meta]\nname = \"x\"\n{body}");
            validate(&toml)
                .into_iter()
                .map(|e| e.field)
                .collect::<Vec<_>>()
        };

        assert!(
            case(
                "[meta.modbus.function_code.0x60]\n\
             name = \"Dispatch\"\n\
             lengths = [{ len = { count_at = 6, overhead = 9 } }]\n\
             [meta.modbus.function_code.0x20]\n\
             lengths = [{ when = { offset = 4, value = 3 }, len = { fixed = 11 } }]\n\
             [meta.modbus.function_code.0x65]\n"
            )
            .is_empty()
        );
        for bad in [
            "{ when = { offset = 4, value = 3 } }",
            "{ len = { count_at = 6 } }",
            "{ len = { fixed = 11, overhead = 9 } }",
            "{ when = { offset = 4 }, len = { fixed = 11 } }",
            "{ len = { fixed = 70000 } }",
        ] {
            assert_eq!(
                case(&format!(
                    "[meta.modbus.function_code.0x60]\nlengths = [{bad}]\n"
                )),
                vec!["meta.modbus.function_code.0x60.lengths[0]"],
                "{bad}"
            );
        }
        assert_eq!(
            case("[meta.modbus.function_code.0x60]\nlengths = 1\n"),
            vec!["meta.modbus.function_code.0x60.lengths"]
        );
        for code in ["0x03", "0x10", "0x83", "0x0", "0x100", "dispatch"] {
            assert_eq!(
                case(&format!("[meta.modbus.function_code.{code}]\n")),
                vec![format!("meta.modbus.function_code.{code}")],
                "{code}"
            );
        }
        assert_eq!(
            case("[meta.modbus]\nfunction_code = 96\n"),
            vec!["meta.modbus.function_code"]
        );
    }

    #[test]
    fn tunnel_rules() {
        let case = |body: &str| {
            let toml = format!(
                "[meta]\nname = \"x\"\n[frame.can.\"0x1E0\"]\nlength = 8\n[frame.can.\"0x1E0\".tunnel]\n{body}"
            );
            validate(&toml)
                .into_iter()
                .map(|e| e.field)
                .collect::<Vec<_>>()
        };

        assert!(case("protocol = \"modbus_rtu\"\ndevice_address = 1\n").is_empty());
        assert!(case("protocol = \"modbus_rtu\"\n").is_empty());
        assert_eq!(
            case("protocol = \"j1939_tp\"\n"),
            vec!["frame.can.0x1E0.tunnel.protocol"]
        );
        assert_eq!(
            case("device_address = 1\n"),
            vec!["frame.can.0x1E0.tunnel.protocol"]
        );
        assert_eq!(
            case("protocol = \"modbus_rtu\"\ndevice_address = 0\n"),
            vec!["frame.can.0x1E0.tunnel.device_address"]
        );
        assert_eq!(
            case("protocol = \"modbus_rtu\"\ndevice_address = 248\n"),
            vec!["frame.can.0x1E0.tunnel.device_address"]
        );

        let ok = "protocol = \"modbus_rtu\"\n";
        assert!(
            case(&format!(
                "{ok}vendor_functions = [32, 96, 101]\nallow_broadcast = true\n"
            ))
            .is_empty()
        );
        assert!(case(&format!("{ok}vendor_functions = []\n")).is_empty());
        // A code the library already models keeps its own length rules, so
        // declaring one is harmless rather than an error.
        assert!(case(&format!("{ok}vendor_functions = [4]\n")).is_empty());
        // 0 addresses nothing and no layout claims it, so it would be honoured;
        // 0x80 and up always have an exception layout, so it never would.
        assert_eq!(
            case(&format!("{ok}vendor_functions = [0]\n")),
            vec!["frame.can.0x1E0.tunnel.vendor_functions[0]"]
        );
        assert_eq!(
            case(&format!("{ok}vendor_functions = [32, 128]\n")),
            vec!["frame.can.0x1E0.tunnel.vendor_functions[1]"]
        );
        assert_eq!(
            case(&format!("{ok}vendor_functions = [\"0x20\"]\n")),
            vec!["frame.can.0x1E0.tunnel.vendor_functions[0]"]
        );
        assert_eq!(
            case(&format!("{ok}vendor_functions = 32\n")),
            vec!["frame.can.0x1E0.tunnel.vendor_functions"]
        );
        // Otherwise a quoted bool reads as false and the line frames nothing.
        assert_eq!(
            case(&format!("{ok}allow_broadcast = \"true\"\n")),
            vec!["frame.can.0x1E0.tunnel.allow_broadcast"]
        );
    }

    fn fields_of(toml: &str) -> Vec<String> {
        validate(toml).into_iter().map(|e| e.field).collect()
    }

    #[test]
    fn isotp_tunnel_rules() {
        let case = |body: &str| {
            fields_of(&format!(
                "[meta]\nname = \"x\"\n[node.BMS]\n[frame.can.\"0x602\".tunnel]\nprotocol = \"iso_tp\"\n{body}"
            ))
        };
        let at = |key: &str| vec![format!("frame.can.0x602.tunnel.{key}")];

        assert!(case("peer = \"0x612\"\n").is_empty());
        assert!(case("peer = 0x612\naddressing = \"normal\"\ncarries = \"raw\"\n").is_empty());
        assert!(case("peer = \"0x612\"\naddressing = \"extended\"\naddress = 0x10\n").is_empty());
        assert!(
            case("peer = \"0x612\"\naddressing = \"mixed\"\naddress = 1\npeer_address = 2\n")
                .is_empty()
        );
        assert!(
            case("peer = \"0x612\"\nfunctional = \"0x7DF\"\ncarries = \"uds\"\nnode = \"BMS\"\n")
                .is_empty()
        );

        assert_eq!(case(""), at("peer"));
        assert_eq!(case("peer = \"seven\"\n"), at("peer"));
        assert_eq!(case("peer = true\n"), at("peer"));
        assert_eq!(
            case("peer = \"0x612\"\nfunctional = -1\n"),
            at("functional")
        );
        assert_eq!(
            case("peer = \"0x612\"\naddressing = \"sideways\"\n"),
            at("addressing")
        );
        assert_eq!(
            case("peer = \"0x612\"\naddressing = \"extended\"\n"),
            at("address")
        );
        assert_eq!(
            case("peer = \"0x612\"\naddressing = \"mixed\"\npeer_address = 1\n"),
            at("address")
        );
        assert_eq!(
            case("peer = \"0x612\"\naddressing = \"extended\"\naddress = 256\n"),
            at("address")
        );
        assert_eq!(case("peer = \"0x612\"\naddress = 1\n"), at("address"));
        assert_eq!(
            case("peer = \"0x612\"\npeer_address = 1\n"),
            at("peer_address")
        );
        assert_eq!(case("peer = \"0x612\"\ncarries = \"obd\"\n"), at("carries"));
        assert_eq!(case("peer = \"0x612\"\ncarries = \"uds\"\n"), at("node"));
        assert_eq!(
            case("peer = \"0x612\"\ncarries = \"uds\"\nnode = 3\n"),
            at("node")
        );
        assert_eq!(
            case("peer = \"0x612\"\ncarries = \"uds\"\nnode = \"ECU\"\n"),
            at("node")
        );
        assert_eq!(
            case("peer = \"0x612\"\ndevice_address = 1\n"),
            at("device_address")
        );
        assert_eq!(
            case("peer = \"0x612\"\nvendor_functions = [0]\nallow_broadcast = true\n"),
            [at("vendor_functions"), at("allow_broadcast")].concat()
        );

        assert_eq!(case("peer = \"0x800\"\n"), at("peer"));
        assert_eq!(
            case("peer = \"0x612\"\nfunctional = 0x800\n"),
            at("functional")
        );
        assert_eq!(case("peer = \"0x602\"\n"), at("peer"));
        assert!(
            case("peer = \"0x602\"\naddressing = \"extended\"\naddress = 1\npeer_address = 2\n")
                .is_empty()
        );
        assert_eq!(
            case("peer = \"0x612\"\nfunctional = \"0x602\"\n"),
            at("functional")
        );
    }

    #[test]
    fn a_modbus_tunnel_reports_an_isotp_key() {
        let toml = "[meta]\nname = \"x\"\n[frame.can.\"0x1E0\".tunnel]\nprotocol = \"modbus_rtu\"\npeer = \"0x1E1\"\nnode = \"BMS\"\n";
        assert_eq!(
            fields_of(toml),
            ["frame.can.0x1E0.tunnel.peer", "frame.can.0x1E0.tunnel.node"]
        );
    }

    #[test]
    fn an_isotp_tunnel_takes_its_ids_and_its_peer_frame_alone() {
        let with = |rest: &str| {
            fields_of(&format!(
                "[meta]\nname = \"x\"\n[frame.can.\"0x602\".tunnel]\nprotocol = \"iso_tp\"\npeer = \"0x612\"\nfunctional = \"0x7DF\"\n{rest}"
            ))
        };
        let shared_functional = "[frame.can.\"0x603\".tunnel]\nprotocol = \"iso_tp\"\npeer = \"0x613\"\nfunctional = \"0x7DF\"\n";
        assert!(with(shared_functional).is_empty());

        let both_ends = "[frame.can.\"0x612\".tunnel]\nprotocol = \"iso_tp\"\npeer = \"0x602\"\n";
        assert_eq!(
            with(both_ends),
            [
                "frame.can.0x602.tunnel",
                "frame.can.0x602.tunnel.peer",
                "frame.can.0x612.tunnel",
                "frame.can.0x612.tunnel.peer",
            ]
        );

        let modbus_on_the_peer = "[frame.can.\"0x612\".tunnel]\nprotocol = \"modbus_rtu\"\n";
        assert_eq!(with(modbus_on_the_peer), ["frame.can.0x602.tunnel.peer"]);

        let functional_as_request =
            "[frame.can.\"0x7DF\".tunnel]\nprotocol = \"iso_tp\"\npeer = \"0x7E8\"\n";
        assert_eq!(
            with(functional_as_request),
            [
                "frame.can.0x602.tunnel.functional",
                "frame.can.0x7DF.tunnel"
            ]
        );

        let peer_with_signals = "[frame.can.\"0x612\"]\nlength = 8\n[[ frame.can.\"0x612\".signals ]]\nname = \"a\"\nstart_bit = 0\nbit_length = 8\n";
        assert_eq!(with(peer_with_signals), ["frame.can.0x602.tunnel.peer"]);
        assert!(with("[frame.can.\"0x612\"]\nlength = 8\n").is_empty());
    }

    #[test]
    fn toml_syntax_error_is_single_finding() {
        let errs = validate("not = valid = toml =");
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].field, "toml");
    }

    #[test]
    fn serial_frames_require_encoding() {
        let with_frames = r#"
[meta]
name = "x"
[frame.serial.heartbeat]
length = 4
"#;
        let errs = validate(with_frames);
        assert!(
            errs.iter()
                .any(|e| e.field == "frame.serial.config.encoding")
        );
        // Encoding present (in [meta.serial]) → no finding.
        let ok = r#"
[meta]
name = "x"
[meta.serial]
encoding = "slip"
[frame.serial.heartbeat]
length = 4
"#;
        assert!(
            !validate(ok)
                .iter()
                .any(|e| e.field == "frame.serial.config.encoding")
        );
    }

    #[test]
    fn a_serial_encoding_this_library_cannot_frame_is_reported_and_the_catalogue_still_loads() {
        for (encoding, refused) in [
            ("slip", false),
            ("raw", false),
            ("delimiter", false),
            ("modbus_rtu", false),
            ("cobs", true),
            ("length_prefixed", true),
            ("Slip", true),
            ("modbusRtu", true),
        ] {
            let toml = format!(
                "[meta]\nname = \"x\"\n[meta.serial]\nencoding = \"{encoding}\"\nbyte_order = \"big\"\n"
            );
            let errs = validate(&toml);
            assert_eq!(
                errs.iter().any(|e| e.field == "meta.serial.encoding"),
                refused,
                "{encoding}: {errs:?}"
            );
            let catalogue = crate::Catalogue::parse(&toml).unwrap();
            let parsed = catalogue.serial.unwrap().encoding;
            assert_eq!(parsed.is_none(), refused, "{encoding}");
        }
        let legacy = "[meta]\nname = \"x\"\n[frame.serial.config]\nencoding = \"cobs\"\n";
        assert!(
            validate(legacy)
                .iter()
                .any(|e| e.field == "frame.serial.config.encoding")
        );
    }

    fn frame(json: serde_json::Value) -> Vec<ValidationError> {
        validate_frame_fields(&serde_json::from_value(json).unwrap())
    }

    #[test]
    fn can_frame_id_format_range_and_uniqueness() {
        // Bad format.
        assert!(
            frame(serde_json::json!({ "protocol": "can", "key": "xyz" }))
                .iter()
                .any(|e| e.field == "id")
        );
        // Standard id out of range (extended explicitly false, as the generic
        // editor sends it).
        assert!(
            frame(serde_json::json!({ "protocol": "can", "key": "0x800", "extended": false }))
                .iter()
                .any(|e| e.message.contains("0x7FF"))
        );
        // Allowed up to 0x1FFFFFFF when extended.
        assert!(
            frame(serde_json::json!({ "protocol": "can", "key": "0x800", "extended": true }))
                .is_empty()
        );
        // Legacy path (no `extended`) infers from id width — not wrongly rejected.
        assert!(frame(serde_json::json!({ "protocol": "can", "key": "0x18FF50E5" })).is_empty());
        // Duplicate (not the original).
        assert!(
            frame(serde_json::json!({
                "protocol": "can", "key": "0x100",
                "existingKeys": ["0x100"], "originalKey": "0x200"
            }))
            .iter()
            .any(|e| e.message.contains("already exists"))
        );
        // Valid, editing the same key.
        assert!(
            frame(serde_json::json!({
                "protocol": "can", "key": "0x100",
                "existingKeys": ["0x100"], "originalKey": "0x100"
            }))
            .is_empty()
        );
    }

    #[test]
    fn a_frame_without_extended_takes_default_extended_then_the_ids_width() {
        const STANDARD: &str = "Standard ID must be 0-2047 (0x7FF)";
        for (extended, default_extended, key, refusal) in [
            (None, Some(false), "0x800", Some(STANDARD)),
            (None, Some(false), "0x7FF", None),
            (None, Some(true), "0x800", None),
            (Some(true), Some(false), "0x800", None),
            (Some(false), Some(true), "0x800", Some(STANDARD)),
            (None, None, "0x800", None),
        ] {
            let errors = frame(serde_json::json!({
                "protocol": "can", "key": key,
                "extended": extended, "defaultExtended": default_extended,
            }));
            let messages: Vec<_> = errors.iter().map(|e| e.message.as_str()).collect();
            assert_eq!(
                messages,
                Vec::from_iter(refusal),
                "{key}: extended {extended:?}, default {default_extended:?}"
            );
        }
    }

    fn id_messages(input: serde_json::Value) -> Vec<String> {
        (frame(input).into_iter())
            .filter(|e| e.field == "id")
            .map(|e| e.message)
            .collect()
    }

    #[test]
    fn another_spelling_of_an_existing_can_frame_is_refused_by_name() {
        for (key, other) in [
            ("224", "0x0E0"),
            ("0x0E0", "224"),
            ("0xe0", "0x0E0"),
            ("0x18FF50E5", "419385573"),
        ] {
            assert_eq!(
                id_messages(serde_json::json!({
                    "protocol": "can", "key": key, "existingKeys": ["0x100", other],
                    "existingFrames": [{ "key": "0x100" }, { "key": other }],
                })),
                [format!("CAN frame with ID {key} already exists as {other}")],
            );
        }
    }

    #[test]
    fn can_frames_that_share_a_number_are_one_frame_only_where_their_kinds_match() {
        for (extended, default_extended, other_extended, refused) in [
            (Some(false), None, Some(true), false),
            (Some(true), None, Some(false), false),
            (Some(true), None, Some(true), true),
            (Some(true), None, None, false),
            (Some(true), Some(true), None, true),
            (Some(false), Some(true), None, false),
            (None, Some(true), Some(false), false),
            (None, Some(true), Some(true), true),
        ] {
            let messages = id_messages(serde_json::json!({
                "protocol": "can", "key": "224",
                "extended": extended, "defaultExtended": default_extended,
                "existingFrames": [{ "key": "0x0E0", "extended": other_extended }],
            }));
            assert_eq!(
                !messages.is_empty(),
                refused,
                "{extended:?} beside {other_extended:?}, default {default_extended:?}: {messages:?}"
            );
        }
    }

    #[test]
    fn an_edited_can_frame_collides_with_another_frame_but_not_with_itself() {
        for (key, extended, collides_with) in [
            ("0x0E0", false, None),
            ("224", false, None),
            ("0x0E0", true, Some("0x000000E0")),
            ("224", true, Some("0x000000E0")),
            ("256", false, Some("0x100")),
            ("256", true, None),
        ] {
            let messages = id_messages(serde_json::json!({
                "protocol": "can", "key": key, "extended": extended, "originalKey": "0x0E0",
                "existingFrames": [
                    { "key": "0x0E0", "extended": false },
                    { "key": "0x000000E0", "extended": true },
                    { "key": "0x100", "extended": false },
                ],
            }));
            let expected = collides_with
                .map(|other| format!("CAN frame with ID {key} already exists as {other}"));
            assert_eq!(messages, Vec::from_iter(expected), "extended {extended}");
        }
    }

    #[test]
    fn a_can_key_in_both_existing_lists_is_reported_once() {
        assert_eq!(
            id_messages(serde_json::json!({
                "protocol": "can", "key": "0x0E0", "existingKeys": ["0x0E0"],
                "existingFrames": [{ "key": "0x0E0" }],
            })),
            ["CAN frame with ID 0x0E0 already exists"]
        );
    }

    #[test]
    fn existing_frames_refuse_nothing_when_absent_not_an_id_or_not_can() {
        for (protocol, existing_frames) in [
            ("can", None),
            ("can", Some("engine")),
            ("serial", Some("0x0E0")),
        ] {
            let mut input = serde_json::json!({
                "protocol": protocol, "key": "224", "existingKeys": ["0x0E0"],
            });
            if let Some(key) = existing_frames {
                input["existingFrames"] = serde_json::json!([{ "key": key }]);
            }
            let errors = frame(input);
            assert!(
                errors.is_empty(),
                "{protocol} {existing_frames:?}: {errors:?}"
            );
        }
    }

    #[test]
    fn modbus_needs_register_and_bounds() {
        // Non-numeric name + no register_number.
        assert!(
            frame(serde_json::json!({
                "protocol": "modbus", "key": "ems_control"
            }))
            .iter()
            .any(|e| e.field == "register_number")
        );
        // Numeric key supplies the register → ok (no device address on the frame).
        assert!(frame(serde_json::json!({ "protocol": "modbus", "key": "2581" })).is_empty());
        // A valid slave address is accepted.
        assert!(
            frame(serde_json::json!({
                "protocol": "modbus", "key": "2581", "nodeAddress": 1
            }))
            .is_empty()
        );
        // An out-of-range slave address is rejected.
        assert!(
            frame(serde_json::json!({
                "protocol": "modbus", "key": "2581", "nodeAddress": 300
            }))
            .iter()
            .any(|e| e.field == "node_address")
        );
    }

    #[test]
    fn transmitter_must_be_known_peer() {
        let errs = frame(serde_json::json!({
            "protocol": "can", "key": "0x100",
            "transmitter": "Ghost", "availablePeers": ["ECU1", "ECU2"]
        }));
        assert!(errs.iter().any(|e| e.field == "transmitter"));
    }

    #[test]
    fn signal_bounds() {
        let bad: SignalInput = serde_json::from_value(serde_json::json!({
            "name": "", "start_bit": -1, "bit_length": 0
        }))
        .unwrap();
        let errs = validate_signal_fields(&bad);
        assert!(errs.iter().any(|e| e.field == "signal.name"));
        assert!(errs.iter().any(|e| e.field == "signal.start_bit"));
        assert!(errs.iter().any(|e| e.field == "signal.bit_length"));
        // String format allows longer bit lengths.
        let ok: SignalInput = serde_json::from_value(serde_json::json!({
            "name": "vin", "start_bit": 0, "bit_length": 136, "format": "ascii"
        }))
        .unwrap();
        assert!(validate_signal_fields(&ok).is_empty());
    }

    #[test]
    fn checksum_algorithm_and_range() {
        let bad: ChecksumInput = serde_json::from_value(serde_json::json!({
            "name": "crc", "algorithm": "made_up", "start_byte": 7, "byte_length": 1,
            "calc_start_byte": 5, "calc_end_byte": 2, "frame_length": 8
        }))
        .unwrap();
        let errs = validate_checksum_fields(&bad);
        assert!(errs.iter().any(|e| e.field == "checksum.algorithm"));
        assert!(errs.iter().any(|e| e.field == "checksum.calc_range"));
        // Negative start byte resolves against frame length.
        let ok: ChecksumInput = serde_json::from_value(serde_json::json!({
            "name": "crc", "algorithm": "sum8", "start_byte": -1, "byte_length": 1,
            "calc_start_byte": 0, "calc_end_byte": 7, "frame_length": 8
        }))
        .unwrap();
        assert!(validate_checksum_fields(&ok).is_empty());
    }

    #[test]
    fn signal_and_checksum_inputs_read_camel_case_and_snake_case() {
        for json in [
            serde_json::json!({ "startBit": 8, "bitLength": 16, "byteOrder": "little" }),
            serde_json::json!({ "start_bit": 8, "bit_length": 16, "endianness": "little" }),
            serde_json::json!({ "start_bit": 8, "bit_length": 16, "byte_order": "little" }),
        ] {
            let s: SignalInput = serde_json::from_value(json).unwrap();
            assert_eq!(
                (s.start_bit, s.bit_length, s.endianness.as_deref()),
                (Some(8), Some(16), Some("little"))
            );
        }
        for json in [
            serde_json::json!({
                "startByte": -1, "byteLength": 2, "byteOrder": "big",
                "calcStartByte": 1, "calcEndByte": 6, "frameLength": 8
            }),
            serde_json::json!({
                "start_byte": -1, "byte_length": 2, "endianness": "big",
                "calc_start_byte": 1, "calc_end_byte": 6, "frame_length": 8
            }),
        ] {
            let c: ChecksumInput = serde_json::from_value(json).unwrap();
            assert_eq!(
                (
                    c.start_byte,
                    c.byte_length,
                    c.endianness.as_deref(),
                    c.calc_start_byte,
                    c.calc_end_byte,
                    c.frame_length
                ),
                (Some(-1), Some(2), Some("big"), Some(1), Some(6), 8)
            );
        }
    }

    #[test]
    fn an_index_whose_arithmetic_overflows_is_out_of_range() {
        let checksum = |json: serde_json::Value| {
            validate_checksum_fields(&serde_json::from_value(json).unwrap())
        };

        let below = checksum(serde_json::json!({
            "name": "crc", "algorithm": "sum8", "start_byte": -1, "byte_length": 1,
            "calc_start_byte": -1, "calc_end_byte": i64::MIN, "frame_length": i64::MIN
        }));
        for field in [
            "checksum.start_byte",
            "checksum.calc_start_byte",
            "checksum.calc_end_byte",
        ] {
            assert!(fields(&below).contains(&field), "{field}: {below:?}");
        }

        let beyond = checksum(serde_json::json!({
            "name": "crc", "algorithm": "sum8", "start_byte": i64::MAX, "byte_length": 1,
            "calc_start_byte": 0, "calc_end_byte": 7, "frame_length": 8
        }));
        assert!(
            beyond
                .iter()
                .any(|e| e.field == "checksum.start_byte"
                    && e.message.contains("exceeds frame length")),
            "{beyond:?}"
        );
    }

    fn validate_frame_checksum(table: &str) -> Vec<ValidationError> {
        validate(&format!(
            "[meta]\nname = \"c\"\n[meta.serial]\nencoding = \"slip\"\n\
             [frame.serial.0x10]\nlength = 8\nchecksum = [{{ {} }}]",
            table.replace('\n', ", ")
        ))
    }

    fn assert_checksum_finding(table: &str, field: &str) {
        let errs = validate_frame_checksum(table);
        assert!(
            fields(&errs).contains(&format!("frame.serial.0x10.checksum[0].{field}").as_str()),
            "{table}: {errs:?}"
        );
    }

    #[test]
    fn a_frame_checksum_with_an_unknown_algorithm_is_a_finding() {
        assert_checksum_finding("algorithm = \"made_up\"\nstart_byte = -1", "algorithm");
    }

    #[test]
    fn a_frame_checksum_with_no_algorithm_is_a_finding() {
        assert_checksum_finding("start_byte = -1", "algorithm");
    }

    #[test]
    fn a_frame_checksum_with_a_malformed_start_byte_is_a_finding() {
        assert_checksum_finding("algorithm = \"sum8\"\nstart_byte = \"last\"", "start_byte");
    }

    #[test]
    fn a_frame_checksum_with_no_start_byte_is_a_finding() {
        assert_checksum_finding("algorithm = \"sum8\"", "start_byte");
    }

    #[test]
    fn a_custom_crc_with_no_polynomial_is_a_finding() {
        assert_checksum_finding(
            "algorithm = \"crc_custom\"\nstart_byte = -1\nreflect_in = true",
            "polynomial",
        );
    }

    #[test]
    fn a_serial_level_checksum_is_validated() {
        let errs = validate(
            "[meta]\nname = \"c\"\n[meta.serial.checksum]\nalgorithm = \"made_up\"\nstart_byte = -1",
        );
        assert!(
            fields(&errs).contains(&"meta.serial.checksum.algorithm"),
            "{errs:?}"
        );
    }

    #[test]
    fn a_checksum_byte_order_finding_names_the_key_that_carried_it() {
        let table = "algorithm = \"crc16_modbus\"\nstart_byte = -2\nbyte_length = 2";
        for (keys, named) in [
            ("byte_order = \"middle\"", "byte_order"),
            ("endianness = \"middle\"", "endianness"),
            (
                "byte_order = \"middle\"\nendianness = \"big\"",
                "byte_order",
            ),
        ] {
            let errs = validate_frame_checksum(&format!("{table}\n{keys}"));
            assert_eq!(
                fields(&errs),
                [format!("frame.serial.0x10.checksum[0].{named}")],
                "{keys}"
            );
        }
    }

    #[test]
    fn a_well_formed_frame_checksum_is_not_a_finding() {
        for table in [
            "algorithm = \"crc16_modbus\"\nstart_byte = -2\nbyte_length = 2\nendianness = \"little\"",
            "name = \"cs\"\nalgorithm = \"sum8\"\nstart_byte = 7\ncalc_start_byte = 1\ncalc_end_byte = 7\noffset = 5",
            "algorithm = \"crc_custom\"\nstart_byte = -1\npolynomial = 0x07",
        ] {
            let errs = validate_frame_checksum(table);
            assert!(errs.is_empty(), "{table}: {errs:?}");
        }
    }

    /// A declaration, with only the fields a test actually varies.
    fn declared(algorithm: &str, calc_start_byte: i32) -> FrameChecksum {
        FrameChecksum {
            name: None,
            algorithm: algorithm.into(),
            start_byte: -1,
            byte_length: 1,
            endianness: None,
            calc_start_byte,
            calc_end_byte: Some(-1),
            parameters: Default::default(),
            notes: Vec::new(),
        }
    }

    /// Frames whose last byte is `sum8` over `body[from..]`.
    fn summed(count: u8, from: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|i| {
                let mut f = vec![0x10, i, i.wrapping_mul(7)];
                f.push(wslib_checksum::algorithms::sum8_checksum(&f[from..]));
                f
            })
            .collect()
    }

    /// The payoff of the dependency: a declaration is checked by the engine that
    /// discovers checksums, not by a second implementation that can disagree.
    #[test]
    fn a_declared_checksum_is_verified_against_real_frames() {
        let frames = summed(20, 1);
        let holds = verify_frame_checksum(&declared("sum8", 1), &frames).unwrap();

        assert!(holds.holds(), "{holds:?}");
        assert_eq!(holds.total, 20);
        // The same declaration over the wrong range must not.
        assert!(
            !verify_frame_checksum(&declared("sum8", 0), &frames)
                .unwrap()
                .holds()
        );
    }

    /// Frames too short to carry the checksum are not evidence against it — the
    /// bare-acknowledgement case that has bitten this engine before.
    #[test]
    fn frames_too_short_are_excluded_rather_than_counted_as_failures() {
        let mut frames = summed(10, 0);
        frames.push(vec![0xF8]);

        let result = verify_frame_checksum(&declared("sum8", 0), &frames).unwrap();
        assert_eq!(result.total, 10, "the acknowledgement was counted");
        assert!(result.holds());
    }

    /// The case a verifier reading only the algorithm id gets *wrong*, rather
    /// than declining: a sum with a constant offset is stored as `sum8`, so
    /// reproducing it from the id alone yields a different byte and calls a
    /// correct declaration completely broken.
    #[test]
    fn a_sum_with_an_offset_is_verified_by_its_parameters_not_its_id() {
        let frames: Vec<Vec<u8>> = (0..20u8)
            .map(|i| {
                let mut f = vec![0x10, i, i.wrapping_mul(7)];
                f.push(wslib_checksum::algorithms::sum8_checksum(&f).wrapping_add(0xA5));
                f
            })
            .collect();

        let solved = wslib_checksum::SolvedChecksum {
            target: wslib_checksum::SolveTarget {
                position: -1,
                byte_length: 1,
                big_endian: true,
                calc_start_byte: 0,
                calc_end_byte: -1,
            },
            specification: wslib_checksum::ChecksumSpecification::Additive {
                op: wslib_checksum::AdditiveOp::Sum,
                offset: 0xA5,
            },
            sample_count: 20,
            excluded_count: 0,
            equivalent_ranges: Vec::new(),
        };

        let declared = FrameChecksum::from_solved(Some("cs".into()), &solved);
        assert_eq!(declared.algorithm, "sum8", "stored under the named id");
        assert_eq!(declared.parameters.offset, Some(0xA5));

        let result = verify_frame_checksum(&declared, &frames).unwrap();
        assert!(
            result.holds(),
            "correct declaration reported broken: {result:?}"
        );
    }

    /// The conversion has to survive both directions, or a saved answer is not
    /// the answer that was found.
    #[test]
    fn a_solved_configuration_round_trips_through_the_catalogue_shape() {
        let specifications = [
            wslib_checksum::ChecksumSpecification::Additive {
                op: wslib_checksum::AdditiveOp::NegatedSum,
                offset: 0x11,
            },
            wslib_checksum::ChecksumSpecification::Crc(wslib_checksum::CrcParameters {
                width: 8,
                polynomial: 0x4D,
                reflect_in: true,
                reflect_out: false,
                init: 0,
                xor_out: 0xB7,
                well_known: false,
                alternatives: Vec::new(),
            }),
        ];

        for specification in specifications {
            let solved = wslib_checksum::SolvedChecksum {
                target: wslib_checksum::SolveTarget {
                    position: -1,
                    byte_length: 1,
                    big_endian: true,
                    calc_start_byte: 1,
                    calc_end_byte: -1,
                },
                specification: specification.clone(),
                sample_count: 20,
                excluded_count: 0,
                equivalent_ranges: Vec::new(),
            };
            let declared = FrameChecksum::from_solved(None, &solved);
            assert_eq!(
                declared.specification(),
                Some(specification.clone()),
                "{} did not round trip",
                declared.algorithm
            );
            assert_eq!(declared.start_byte, -1);
            assert_eq!(declared.calc_start_byte, 1);
        }
    }

    /// A solved CRC names no algorithm the sweep knows, so this declines rather
    /// than reporting a failure it did not measure.
    #[test]
    fn a_custom_polynomial_is_declined_not_failed() {
        let incoherent = declared(wslib_checksum::CRC_CUSTOM, 0);
        assert!(verify_frame_checksum(&incoherent, &[vec![1, 2, 3]]).is_none());
    }

    /// The list is the engine's, not a transcription of it.
    #[test]
    fn every_named_algorithm_is_accepted_by_the_validator() {
        let ids = checksum_algorithm_ids();
        for algorithm in wslib_checksum::ALL_ALGORITHMS {
            assert!(ids.contains(&algorithm.as_str()), "{algorithm:?} rejected");
        }
        for id in [wslib_checksum::CRC_CUSTOM, wslib_checksum::SUM8_NEGATED] {
            assert!(ids.contains(&id), "{id} rejected");
        }
    }

    #[test]
    fn a_malformed_display_hint_is_a_finding_in_every_section() {
        let toml = r#"
[meta]
name = "x"
[meta.serial]
encoding = "slip"
[frame.can.0x100]
length = 8
[[ frame.can.0x100.signals ]]
name = "Bare"
start_bit = 0
bit_length = 8
display = "no-such-widget"
[[ frame.can.0x100.signals ]]
name = "Table"
start_bit = 8
bit_length = 8
display = { widget = "level-bar", orientation = "vertical" }
[[ frame.can.0x100.signals ]]
name = "Number"
start_bit = 16
bit_length = 8
display = 5
[frame.can.0x100.mux]
name = "Sel"
start_bit = 24
bit_length = 8
[[ frame.can.0x100.mux.1.signals ]]
name = "Empty"
start_bit = 32
bit_length = 8
display = ""
[frame.serial.0x01]
length = 4
[[ frame.serial.0x01.signals ]]
name = "NoWidget"
start_bit = 0
bit_length = 8
display = { orientation = "vertical" }
[frame.modbus.battery]
register_number = 13019
[[ frame.modbus.battery.signals ]]
name = "SoC"
start_bit = 0
bit_length = 16
display = { widget = 3 }
"#;
        assert_eq!(
            fields(&validate(toml)),
            vec![
                "frame.can.0x100.signal[2].display",
                "frame.can.0x100.mux.1.signal[0].display",
                "frame.serial.0x01.signal[0].display",
                "frame.modbus.battery.signal[0].display",
            ]
        );
    }

    #[test]
    fn a_precision_outside_0_to_28_places_is_a_finding_in_every_section() {
        let toml = r#"
[meta]
name = "x"
[meta.serial]
encoding = "slip"
[frame.can.0x100]
length = 8
[[ frame.can.0x100.signals ]]
name = "Fine"
start_bit = 0
bit_length = 8
precision = 28
[[ frame.can.0x100.signals ]]
name = "TooMany"
start_bit = 8
bit_length = 8
precision = 29
[frame.can.0x100.mux]
name = "Sel"
start_bit = 24
bit_length = 8
[[ frame.can.0x100.mux.1.signals ]]
name = "Negative"
start_bit = 32
bit_length = 8
precision = -1
[frame.serial.0x01]
length = 4
[[ frame.serial.0x01.signals ]]
name = "Fraction"
start_bit = 0
bit_length = 8
precision = 1.5
[frame.modbus.battery]
register_number = 13019
[[ frame.modbus.battery.signals ]]
name = "SoC"
start_bit = 0
bit_length = 16
precision = "2"
"#;
        assert_eq!(
            fields(&validate(toml)),
            vec![
                "frame.can.0x100.signal[1].precision",
                "frame.can.0x100.mux.1.signal[0].precision",
                "frame.serial.0x01.signal[0].precision",
                "frame.modbus.battery.signal[0].precision",
            ]
        );
    }

    #[test]
    fn signals_is_validated_over_the_legacy_signal_as_the_parser_reads_it() {
        let catalogue = |signals: &str, signal: &str| {
            let both = format!("signals = [{signals}]\nsignal = [{signal}]\n");
            format!(
                "[meta]\nname = \"x\"\n[meta.serial]\nencoding = \"slip\"\n\
                 [frame.can.0x100]\nlength = 8\n{both}\
                 [frame.serial.0x01]\nlength = 8\n{both}\
                 [frame.modbus.battery]\nregister_number = 13019\n{both}"
            )
        };
        let good = r#"{ name = "Good", start_bit = 0, bit_length = 16 }"#;
        let bad = r#"{ name = "Bad", start_bit = 0, precision = 29 }"#;

        assert_eq!(
            fields(&validate(&catalogue(bad, good))),
            vec![
                "frame.can.0x100.signal[0]",
                "frame.can.0x100.signal[0].precision",
                "frame.serial.0x01.signal[0]",
                "frame.serial.0x01.signal[0].precision",
                "frame.modbus",
                "frame.modbus.battery.signal[0].precision",
            ]
        );
        let legacy_bad = validate(&catalogue(good, bad));
        assert!(legacy_bad.is_empty(), "{legacy_bad:?}");
    }

    #[test]
    fn a_mux_case_with_the_legacy_signal_has_its_layout_validated() {
        let toml = r#"
[meta]
name = "x"
[frame.can.0x100]
length = 8
[frame.can.0x100.mux]
name = "Sel"
start_bit = 0
bit_length = 8
[frame.can.0x100.mux.1]
signal = [{ name = "NoLength", start_bit = 8 }]
"#;
        assert_eq!(fields(&validate(toml)), ["frame.can.0x100.mux.1.signal[0]"]);
    }

    #[test]
    fn a_mux_case_keyed_by_a_range_or_a_list_has_its_layout_validated() {
        for key in ["1-3", "1,2", "0-3, 7"] {
            let toml = format!(
                "[meta]\nname = \"x\"\n[frame.can.0x100]\nlength = 8\n\
                 [frame.can.0x100.mux]\nname = \"Sel\"\nstart_bit = 0\nbit_length = 8\n\
                 [frame.can.0x100.mux.\"{key}\"]\n\
                 signals = [{{ name = \"NoLength\", start_bit = 8 }}]\n"
            );
            assert_eq!(
                fields(&validate(&toml)),
                [format!("frame.can.0x100.mux.{key}.signal[0]")]
            );
        }
    }

    #[test]
    fn a_table_under_a_mux_that_is_no_case_is_a_finding() {
        let file = |key: &str| {
            format!(
                "[meta]\nname = \"x\"\n[frame.can.0x100]\nlength = 8\n\
                 [frame.can.0x100.mux]\nname = \"Sel\"\nstart_bit = 0\nbit_length = 8\n\
                 default = \"1\"\nnotes = \"n\"\nvendor = 1\n\
                 [frame.can.0x100.mux.1]\n\
                 [frame.can.0x100.mux.1.mux]\nname = \"Sub\"\nstart_bit = 8\nbit_length = 8\n\
                 [frame.can.0x100.mux{key}\n\
                 signals = [{{ name = \"A\", start_bit = 16, bit_length = 8 }}]\n"
            )
        };
        assert_eq!(validate(&file(".2]")), []);
        for (key, field) in [
            (".0x02]", "mux.0x02"),
            (".case.2]", "mux.case"),
            (".1.mux.cases.2]", "mux.1.mux.cases"),
        ] {
            let findings = validate(&file(key));
            assert_eq!(fields(&findings), [format!("frame.can.0x100.{field}")]);
            let name = field.rsplit('.').next().unwrap();
            assert!(findings[0].message.contains(name), "{findings:?}");
            assert!(
                findings[0].message.contains("decimal number"),
                "{findings:?}"
            );
        }
        let listed = "[meta]\nname = \"x\"\n[frame.can.0x100]\n\
             [frame.can.0x100.mux]\nname = \"Sel\"\nstart_bit = 0\nbit_length = 8\n\
             case = [{ value = 1, signals = [] }]\n";
        assert_eq!(fields(&validate(listed)), ["frame.can.0x100.mux.case"]);
    }

    #[test]
    fn a_mirror_or_copy_of_no_frame_is_a_finding() {
        let file = |key: &str, reference: &str| {
            format!(
                "[meta]\nname = \"x\"\n[frame.can.0x100]\nlength = 8\n\
                 [frame.can.0x200]\n{key} = {reference}\n"
            )
        };
        for key in ["mirror_of", "copy"] {
            for named in ["\"0x100\"", "\"0x0100\"", "\"256\"", "256"] {
                assert_eq!(validate(&file(key, named)), [], "{named}");
            }
            for (named, says) in [
                ("\"0x101\"", "0x101"),
                ("\"battery\"", "battery"),
                ("1", "1"),
            ] {
                let findings = validate(&file(key, named));
                assert_eq!(fields(&findings), [format!("frame.can.0x200.{key}")]);
                assert!(findings[0].message.contains(says), "{findings:?}");
            }
            let findings = validate(&file(key, "true"));
            assert_eq!(fields(&findings), [format!("frame.can.0x200.{key}")]);
        }
    }

    #[test]
    fn a_mirror_or_copy_of_the_frame_itself_is_a_finding() {
        for key in ["mirror_of", "copy"] {
            for named in ["\"0x200\"", "512"] {
                let file = format!("[meta]\nname = \"x\"\n[frame.can.0x200]\n{key} = {named}\n");
                let findings = validate(&file);
                assert_eq!(fields(&findings), [format!("frame.can.0x200.{key}")]);
                assert!(findings[0].message.contains("itself"), "{findings:?}");

                let twin = format!("{file}[frame.can.0x0200]\nextended = true\n");
                assert_eq!(validate(&twin), [], "the other frame of the number");
            }
        }
    }

    fn catalogue_scaled_everywhere(scale: &str) -> String {
        format!(
            r#"
[meta]
name = "x"
[meta.serial]
encoding = "slip"
[frame.can.0x100]
length = 8
[[ frame.can.0x100.signals ]]
name = "Plain"
start_bit = 0
bit_length = 8
[[ frame.can.0x100.signals ]]
name = "Scaled"
start_bit = 8
bit_length = 8
{scale}
[frame.can.0x100.mux]
name = "Sel"
start_bit = 24
bit_length = 8
[[ frame.can.0x100.mux.1.signals ]]
name = "Case"
start_bit = 32
bit_length = 8
{scale}
[frame.serial.0x01]
length = 4
[[ frame.serial.0x01.signals ]]
name = "Serial"
start_bit = 0
bit_length = 8
{scale}
[frame.modbus.battery]
register_number = 13019
[[ frame.modbus.battery.signals ]]
name = "SoC"
start_bit = 0
bit_length = 16
{scale}
[frame.modbus.13020]
{scale}
"#
        )
    }

    #[test]
    fn a_non_finite_factor_or_offset_is_a_finding_in_every_section() {
        for key in ["factor", "offset"] {
            for value in ["nan", "inf", "-inf"] {
                let errs = validate(&catalogue_scaled_everywhere(&format!("{key} = {value}")));
                assert_eq!(
                    fields(&errs),
                    vec![
                        format!("frame.can.0x100.signal[1].{key}"),
                        format!("frame.can.0x100.mux.1.signal[0].{key}"),
                        format!("frame.serial.0x01.signal[0].{key}"),
                        format!("frame.modbus.13020.{key}"),
                        format!("frame.modbus.battery.signal[0].{key}"),
                    ],
                    "{key} = {value}"
                );
            }
        }
    }

    #[test]
    fn a_finite_factor_and_offset_are_not_findings() {
        for scale in ["factor = 0.1\noffset = -40", "factor = 10\noffset = 1e15"] {
            assert!(
                validate(&catalogue_scaled_everywhere(scale)).is_empty(),
                "{scale}"
            );
        }
    }

    fn serial_checksum(table: &str) -> FrameChecksum {
        let toml = format!("[meta]\nname = \"s\"\n[meta.serial.checksum]\n{table}");
        let catalogue = crate::model::Catalogue::parse(&toml).unwrap();
        catalogue.serial.unwrap().checksum.unwrap()
    }

    #[test]
    fn a_serial_checksum_with_no_byte_order_reads_little_endian() {
        let checksum = serial_checksum(
            "algorithm = \"crc16_modbus\"\nstart_byte = -2\nbyte_length = 2\ncalc_end_byte = -2",
        );
        let frames: Vec<Vec<u8>> = (0..10u8)
            .map(|i| {
                let mut f = vec![0x10, i, i.wrapping_mul(7)];
                let crc = wslib_checksum::algorithms::crc16_modbus_checksum(&f);
                f.extend(crc.to_le_bytes());
                f
            })
            .collect();

        assert_eq!(checksum.endianness, Some(Endianness::Little));
        assert!(verify_frame_checksum(&checksum, &frames).unwrap().holds());
    }

    #[test]
    fn a_serial_checksum_reads_big_endian_as_its_byte_order() {
        let table = "algorithm = \"crc16\"\nstart_byte = -2\nbyte_length = 2";
        for key in [
            "big_endian = true",
            "byte_order = \"big\"",
            "endianness = \"big\"",
        ] {
            let checksum = serial_checksum(&format!("{table}\n{key}"));
            assert_eq!(checksum.endianness, Some(Endianness::Big), "{key}");
        }
        assert_eq!(
            serial_checksum("algorithm = \"xor\"\nstart_byte = -1").endianness,
            None
        );
    }

    #[test]
    fn a_non_boolean_big_endian_is_a_finding_only_where_the_parser_reads_it() {
        let table = "algorithm = \"crc16_modbus\"\nstart_byte = -2\nbyte_length = 2";
        let serial = |keys: &str| {
            validate(&format!(
                "[meta]\nname = \"c\"\n[meta.serial.checksum]\n{table}\n{keys}"
            ))
        };
        let field = "meta.serial.checksum.big_endian";

        assert_eq!(fields(&serial("big_endian = \"yes\"")), [field]);
        assert!(
            fields(&serial("big_endian = 1\nbyte_order = \"middle\"")).contains(&field),
            "a byte order the parser can't read leaves big_endian in charge"
        );
        for read_or_ignored in [
            "big_endian = true",
            "big_endian = \"yes\"\nbyte_order = \"big\"",
            "big_endian = \"yes\"\nendianness = \"big\"",
        ] {
            let errs = serial(read_or_ignored);
            assert!(errs.is_empty(), "{read_or_ignored}: {errs:?}");
        }
        let frame = validate_frame_checksum(&format!("{table}\nbig_endian = \"yes\""));
        assert!(frame.is_empty(), "{frame:?}");
    }
}
