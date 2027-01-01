use super::*;
use crate::Catalogue;
use crate::edit::{EditOp, apply_edit, apply_edits};
use crate::model::Signal;
use crate::validate::validate;
use serde_json::json;

fn path(segments: &[&str]) -> Vec<String> {
    segments.iter().map(|s| s.to_string()).collect()
}

fn build(ops: &[EditOp]) -> String {
    apply_edits("", ops).expect("ops apply")
}

fn edit(text: &str, op: EditOp) -> String {
    apply_edit(text, op).expect("op applies")
}

fn said(result: Result<String, crate::DocumentError>) -> Result<String, String> {
    result.map_err(|error| match error {
        crate::DocumentError::Refused(why) => why,
        other => panic!("{other:?}"),
    })
}

fn assert_clean(text: &str) -> Catalogue {
    assert_eq!(validate(text), vec![], "{text}");
    Catalogue::parse(text).expect("parses")
}

fn meta(name: &str, protocol: Protocol) -> EditOp {
    EditOp::SetMeta {
        meta: MetaFields {
            name: name.into(),
            version: 1,
            default_frame: Some(protocol),
        },
    }
}

fn frame(protocol: Protocol, key: &str, frame: FrameFields) -> EditOp {
    EditOp::SetFrame {
        protocol,
        key: key.into(),
        rename_from: None,
        frame,
    }
}

fn can_frame(key: &str, length: u32) -> EditOp {
    frame(
        Protocol::Can,
        key,
        FrameFields {
            length: Some(length),
            ..Default::default()
        },
    )
}

fn sig(name: &str, start_bit: u32, bit_length: u32) -> SignalFields {
    SignalFields {
        name: name.into(),
        start_bit,
        bit_length,
        ..Default::default()
    }
}

fn hex_fill(name: &str, start_bit: u32, bit_length: u32) -> SignalFields {
    SignalFields {
        format: Some("hex".into()),
        ..sig(name, start_bit, bit_length)
    }
}

fn put(owner: &[&str], signal: SignalFields) -> EditOp {
    EditOp::UpsertSignal {
        owner_path: path(owner),
        index: None,
        signal,
    }
}

fn update(owner: &[&str], index: usize, signal: SignalFields) -> EditOp {
    EditOp::UpsertSignal {
        owner_path: path(owner),
        index: Some(index),
        signal,
    }
}

fn mux(owner: &[&str], name: &str, start_bit: u32, bit_length: u32) -> EditOp {
    EditOp::SetMux {
        owner_path: path(owner),
        mux: MuxFields {
            name: name.into(),
            start_bit,
            bit_length,
            notes: vec![],
        },
    }
}

/// The signal written by one op on a fresh frame, as its TOML table body.
fn signal_text(signal: SignalFields) -> String {
    let text = build(&[
        meta("d", Protocol::Can),
        can_frame("0x100", 8),
        put(&["frame", "can", "0x100"], signal),
    ]);
    // In two pieces, or ci.sh's note-link check takes it for a link.
    text.split(concat!("[", "[frame.can.0x100.signals]]"))
        .nth(1)
        .expect("a signal")
        .to_string()
}

fn frame_text(protocol: Protocol, fields: FrameFields) -> String {
    let text = build(&[frame(protocol, "10", fields)]);
    text.split_once(']').expect("a frame header").1.to_string()
}

const ONE_SIGNAL: &str = r#"[meta]
name = "d"
version = 1

[frame.can.0x100]
length = 8

[[ frame.can.0x100.signals ]]
name = "temp"
start_bit = 0
bit_length = 16
"#;

#[test]
fn a_discovery_export_with_notes_and_muxes_is_clean() {
    let text = build(&[
        meta("export", Protocol::Can),
        EditOp::SetCanConfig {
            config: CanConfigFields {
                default_byte_order: Some(Endianness::Big),
                default_interval: Some(100),
                ..Default::default()
            },
        },
        frame(
            Protocol::Can,
            "0x100",
            FrameFields {
                length: Some(8),
                notes: vec!["seen at 10 Hz".into(), "line one\nline \"two\" \\".into()],
                interval_ms: Some(50),
                ..Default::default()
            },
        ),
        put(
            &["frame", "can", "0x100"],
            SignalFields {
                byte_order: Some(Endianness::Little),
                confidence: Some(Confidence::High),
                ..sig("counter_0_1", 0, 16)
            },
        ),
        put(&["frame", "can", "0x100"], hex_fill("hex_2_7", 16, 48)),
        can_frame("0x200", 8),
        mux(&["frame", "can", "0x200"], "selector", 16, 8),
        put(
            &["frame", "can", "0x200", "mux", "1"],
            hex_fill("hex_0_1", 0, 16),
        ),
        put(
            &["frame", "can", "0x200", "mux", "2"],
            hex_fill("hex_0_1", 0, 16),
        ),
        can_frame("0x300", 8),
        mux(&["frame", "can", "0x300"], "outer", 0, 8),
        mux(&["frame", "can", "0x300", "mux", "1"], "inner", 8, 8),
        put(
            &["frame", "can", "0x300", "mux", "1", "mux", "2"],
            hex_fill("data_2_7", 16, 48),
        ),
    ]);
    let cat = assert_clean(&text);

    let f100 = cat.frames.iter().find(|f| f.frame_id == 0x100).unwrap();
    assert_eq!(
        f100.notes,
        ["seen at 10 Hz", "line one\nline \"two\" \\"],
        "{text}"
    );
    assert_eq!(f100.interval, Some(50));
    assert_eq!(f100.signals[0].confidence, Some(Confidence::High));
    let f300 = cat.frames.iter().find(|f| f.frame_id == 0x300).unwrap();
    let inner = f300.mux.as_ref().unwrap().cases["1"].mux.as_ref().unwrap();
    assert_eq!((inner.start_bit, inner.cases["2"].signals.len()), (8, 1));
}

#[test]
fn a_serial_discovery_export_is_clean() {
    let text = build(&[
        meta("serial export", Protocol::Serial),
        EditOp::SetSerialConfig {
            config: SerialConfigFields {
                encoding: Some("slip".into()),
                byte_order: Some(Endianness::Big),
                fields: BTreeMap::from([
                    (
                        "id".to_string(),
                        HeaderFieldFields {
                            mask: Mask::Value(0xFFFF00),
                            byte_order: Some(Endianness::Little),
                            ..Default::default()
                        },
                    ),
                    (
                        "source_address".to_string(),
                        HeaderFieldFields {
                            mask: Mask::Value(0xFF),
                            ..Default::default()
                        },
                    ),
                ]),
                checksum: serde_json::from_value(
                    json!({ "algorithm": "xor", "start_byte": -1, "calc_end_byte": -1 }),
                )
                .unwrap(),
                ..Default::default()
            },
        },
        frame(
            Protocol::Serial,
            "0x10",
            FrameFields {
                length: Some(8),
                ..Default::default()
            },
        ),
        put(&["frame", "serial", "0x10"], hex_fill("hex_3_6", 24, 32)),
    ]);
    let cat = assert_clean(&text);

    let serial = cat.serial.unwrap();
    assert_eq!(
        (serial.frame_id_start_byte, serial.frame_id_bytes),
        (Some(1), Some(2))
    );
    assert_eq!(serial.frame_id_byte_order, Some(Endianness::Little));
    assert_eq!(serial.checksum.unwrap().calc_end_byte, Some(-1));
}

#[test]
fn a_plain_frames_export_is_clean() {
    let text = build(&[
        meta("export", Protocol::Can),
        EditOp::SetCanConfig {
            config: CanConfigFields {
                default_byte_order: Some(Endianness::Big),
                default_interval: Some(100),
                ..Default::default()
            },
        },
        can_frame("0x100", 8),
        can_frame("0x7FF", 2),
    ]);
    let cat = assert_clean(&text);

    assert_eq!(cat.frames.len(), 2);
    assert_eq!(cat.can.unwrap().default_interval, Some(100));
}

#[test]
fn a_modbus_discovery_export_is_clean() {
    let modbus = |register: u16, register_type, length| {
        frame(
            Protocol::Modbus,
            &register.to_string(),
            FrameFields {
                register_number: Some(register),
                register_type: Some(register_type),
                length: Some(length),
                ..Default::default()
            },
        )
    };
    let text = build(&[
        meta(r#"Sungrow "SH10RT""#, Protocol::Modbus),
        EditOp::SetModbusConfig {
            config: ModbusConfigFields {
                device_address: Some(1),
                register_base: Some(0),
                default_interval: Some(1000),
                ..Default::default()
            },
        },
        modbus(5000, RegisterType::Input, 2),
        modbus(5002, RegisterType::Input, 1),
        modbus(13000, RegisterType::Holding, 1),
    ]);
    let cat = assert_clean(&text);

    assert_eq!(cat.meta.name, r#"Sungrow "SH10RT""#);
    let mut types: Vec<_> = cat
        .frames
        .iter()
        .map(|f| (f.frame_id, f.modbus_register_type, f.modbus_register_count))
        .collect();
    types.sort_by_key(|t| t.0);
    assert_eq!(
        types,
        [
            (5000, Some(RegisterType::Input), Some(2)),
            (5002, Some(RegisterType::Input), Some(1)),
            (13000, Some(RegisterType::Holding), Some(1)),
        ]
    );
}

#[test]
fn a_factor_of_one_is_not_written() {
    let written = |factor| {
        signal_text(SignalFields {
            factor: Some(factor),
            ..sig("s", 0, 8)
        })
    };
    assert!(!written(1.0).contains("factor"));
    assert!(written(0.1).contains("factor = 0.1"));
}

#[test]
fn an_offset_of_zero_is_not_written() {
    let written = |offset| {
        signal_text(SignalFields {
            offset: Some(offset),
            ..sig("s", 0, 8)
        })
    };
    assert!(!written(0.0).contains("offset"));
    assert!(written(-40.0).contains("offset = -40.0"));
}

#[test]
fn empty_text_is_not_written() {
    let text = signal_text(SignalFields {
        unit: Some(String::new()),
        format: Some(String::new()),
        ..sig("s", 0, 8)
    });
    assert!(!text.contains("unit") && !text.contains("format"), "{text}");
}

#[test]
fn byte_order_is_written_as_byte_order_and_replaces_endianness() {
    let legacy = ONE_SIGNAL.replace(
        "bit_length = 16\n",
        "bit_length = 16\nendianness = \"big\"\n",
    );
    let text = edit(
        &legacy,
        update(
            &["frame", "can", "0x100"],
            0,
            SignalFields {
                byte_order: Some(Endianness::Little),
                ..sig("temp", 0, 16)
            },
        ),
    );
    assert!(text.contains(r#"byte_order = "little""#), "{text}");
    assert!(!text.contains("endianness"), "{text}");
}

#[test]
fn one_note_is_a_string_and_more_are_an_array() {
    let written = |notes: &[&str]| {
        signal_text(SignalFields {
            notes: notes.iter().map(|n| n.to_string()).collect(),
            ..sig("s", 0, 8)
        })
    };
    assert!(!written(&[]).contains("notes"));
    assert!(!written(&[" ", ""]).contains("notes"));
    assert!(written(&[" one ", " "]).contains(r#"notes = "one""#));
    assert!(written(&["one", "two"]).contains(r#"notes = ["one", "two"]"#));
}

#[test]
fn signed_false_is_not_written() {
    let written = |signed| {
        signal_text(SignalFields {
            signed: Some(signed),
            ..sig("s", 0, 8)
        })
    };
    assert!(!written(false).contains("signed"));
    assert!(written(true).contains("signed = true"));
}

#[test]
fn writable_is_written_when_true_and_removed_when_false_or_unset() {
    let write = |text: &str, writable| {
        let signal = SignalFields {
            writable,
            ..sig("temp", 0, 16)
        };
        edit(text, update(&["frame", "can", "0x100"], 0, signal))
    };
    let marked = write(ONE_SIGNAL, Some(true));
    assert_eq!(marked, format!("{ONE_SIGNAL}writable = true\n"));
    for unmarked in [Some(false), None] {
        assert_eq!(write(&marked, unmarked), ONE_SIGNAL);
    }
}

#[test]
fn word_order_is_written_when_set_and_removed_when_unset_or_blank() {
    for (protocol, key) in [(Protocol::Can, "0x100"), (Protocol::Modbus, "100")] {
        let path = frame_path(protocol, key);
        let save = |text: &str, word_order: serde_json::Value| {
            let op = json!({
                "op": "UpsertSignal", "ownerPath": path, "index": 0,
                "signal": {
                    "name": "s", "startBit": 0, "bitLength": 32, "wordOrder": word_order
                }
            });
            edit(text, serde_json::from_value(op).unwrap())
        };
        let plain = format!(
            "[[ {}.signals ]]\nname = \"s\"\nstart_bit = 0\nbit_length = 32\n",
            path.join(".")
        );
        let ordered = save(&plain, "little".into());
        assert_eq!(ordered, format!("{plain}word_order = \"little\"\n"));
        for unset in [json!(""), json!(null)] {
            assert_eq!(save(&ordered, unset), plain);
        }
    }
}

/// The served signal as a form holds it. Every field is named, so a new one
/// doesn't compile until it is served and in the file below.
fn as_a_form_fills_itself(signal: &Signal) -> SignalFields {
    SignalFields {
        name: signal.name.clone().unwrap(),
        start_bit: signal.start_bit.unwrap(),
        bit_length: signal.bit_length.unwrap(),
        factor: signal.factor,
        offset: signal.offset,
        unit: signal.unit.clone(),
        signed: signal.signed,
        byte_order: signal.endianness,
        word_order: signal.word_order,
        min: signal.min,
        max: signal.max,
        writable: signal.writable,
        format: signal
            .format
            .map(|f| json!(f).as_str().unwrap().to_string()),
        confidence: signal.confidence,
        enum_map: signal
            .enum_map
            .iter()
            .flatten()
            .map(|(value, label)| (value.to_string(), label.clone()))
            .collect(),
        notes: signal.notes.clone(),
        display: signal.display.clone(),
    }
}

#[test]
fn a_signal_saved_as_it_was_served_keeps_every_key_in_every_protocol() {
    let keys = [
        "name = \"s\"",
        "start_bit = 0",
        "bit_length = 32",
        "factor = 0.5",
        "offset = -2",
        "unit = \"V\"",
        "signed = true",
        "byte_order = \"little\"",
        "min = -5",
        "max = 5.5",
        "writable = true",
        "format = \"hex\"",
        "confidence = \"low\"",
        "enum = { 1 = \"on\", 2 = \"off\" }",
        "notes = [\"a\", \"b\"]",
        "display = { widget = \"gauge\", max = 100 }",
        "word_order = \"little\"",
        "precision = 2",
        "vendor_tag = 7",
    ];
    for (protocol, key, own) in [
        (Protocol::Can, "0x100", "length = 8"),
        (Protocol::Serial, "0x100", "length = 8"),
        (Protocol::Modbus, "100", "length = 4"),
        (Protocol::Uds, "vin", "request = \"22 F1 90\""),
    ] {
        let path = frame_path(protocol, key);
        let frame = format!("[{}]\n{own}\n", path.join("."));
        for text in [
            format!("{frame}signals = [{{ {} }}]\n", keys.join(", ")),
            format!(
                "{frame}\n[[ {}.signals ]]\n{}\n",
                path.join("."),
                keys.join("\n")
            ),
        ] {
            let catalogue = Catalogue::parse(&text).unwrap();
            let served = &catalogue.frame_by_key(protocol, key).unwrap().signals[0];
            let signal = as_a_form_fills_itself(served);
            let unset: Vec<_> = signal
                .record()
                .into_iter()
                .filter(|(_, field)| matches!(field, Field::Absent))
                .map(|(key, _)| key)
                .collect();
            assert_eq!(unset, ["endianness"], "only the legacy alias");
            let save = EditOp::UpsertSignal {
                owner_path: path.to_vec(),
                index: Some(0),
                signal,
            };
            assert_eq!(edit(&text, save), text);
        }
    }
}

#[test]
fn a_signal_saved_without_its_unreadable_limit_is_not_left_writable() {
    for (protocol, key) in [
        (Protocol::Can, "0x100"),
        (Protocol::Serial, "0x100"),
        (Protocol::Modbus, "100"),
    ] {
        let path = frame_path(protocol, key);
        let head = format!("[{}]\nsignals = [", path.join("."));
        let text = format!(
            "{head}{{ name = \"s\", start_bit = 0, bit_length = 16, min = 1, max = \"9\", writable = true }}]\n"
        );
        let catalogue = Catalogue::parse(&text).unwrap();
        let served = &catalogue.frame_by_key(protocol, key).unwrap().signals[0];
        assert_eq!(json!(served)["unreadableLimit"], "max", "{protocol:?}");
        let save = EditOp::UpsertSignal {
            owner_path: path.to_vec(),
            index: Some(0),
            signal: as_a_form_fills_itself(served),
        };
        let saved = edit(&text, save);
        assert!(
            !saved.contains("max") && !saved.contains("writable"),
            "{saved}"
        );
        let catalogue = Catalogue::parse(&saved).unwrap();
        let served = &catalogue.frame_by_key(protocol, key).unwrap().signals[0];
        assert!(json!(served).get("unreadableLimit").is_none());
    }
}

#[test]
fn a_frame_interval_is_interval_ms_and_replaces_the_legacy_keys() {
    let legacy = ONE_SIGNAL.replace(
        "length = 8\n",
        "length = 8\ninterval = 20\ntx = { interval_ms = 10 }\n",
    );
    let text = edit(
        &legacy,
        frame(
            Protocol::Can,
            "0x100",
            FrameFields {
                length: Some(8),
                interval_ms: Some(50),
                ..Default::default()
            },
        ),
    );
    assert!(text.contains("interval_ms = 50"), "{text}");
    assert!(
        !text.contains("interval =") && !text.contains("tx"),
        "{text}"
    );
}

#[test]
fn a_holding_register_type_is_not_written() {
    let written = |register_type| {
        frame_text(
            Protocol::Modbus,
            FrameFields {
                register_type: Some(register_type),
                ..Default::default()
            },
        )
    };
    assert!(!written(RegisterType::Holding).contains("register_type"));
    assert!(written(RegisterType::Coil).contains(r#"register_type = "coil""#));
}

#[test]
fn a_modbus_length_of_one_is_not_written() {
    let written = |length| {
        frame_text(
            Protocol::Modbus,
            FrameFields {
                length: Some(length),
                ..Default::default()
            },
        )
    };
    assert!(!written(1).contains("length"));
    assert!(written(2).contains("length = 2"));
}

#[test]
fn a_serial_length_of_zero_and_an_empty_delimiter_are_not_written() {
    let text = frame_text(
        Protocol::Serial,
        FrameFields {
            length: Some(0),
            ..Default::default()
        },
    );
    assert!(
        !text.contains("length") && !text.contains("delimiter"),
        "{text}"
    );
}

#[test]
fn keys_of_another_protocol_are_not_written() {
    let text = frame_text(
        Protocol::Can,
        FrameFields {
            register_number: Some(5000),
            delimiter: vec![0x0D],
            extended: Some(true),
            ..Default::default()
        },
    );
    assert_eq!(text.trim(), "extended = true");
}

#[test]
fn header_field_defaults_are_not_written_and_masks_are_hex() {
    let text = build(&[EditOp::SetCanConfig {
        config: CanConfigFields {
            frame_id_mask: Some(Mask::Text(" 1fffff00 ".into())),
            fields: BTreeMap::from([(
                " source ".to_string(),
                HeaderFieldFields {
                    mask: Mask::Text("0xFF".into()),
                    shift: Some(0),
                    format: Some("hex".into()),
                    byte_order: Some(Endianness::Big),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
    }]);
    assert_eq!(
        text,
        "[meta.can]\nframe_id_mask = 0x1FFFFF00\n\n[meta.can.fields.source]\nmask = 0xFF\n"
    );
}

fn serial_fields(fields: &[(&str, HeaderFieldFields)]) -> EditOp {
    EditOp::SetSerialConfig {
        config: SerialConfigFields {
            encoding: Some("slip".into()),
            fields: fields
                .iter()
                .map(|(name, f)| (name.to_string(), f.clone()))
                .collect(),
            ..Default::default()
        },
    }
}

fn at(start_byte: i32, bytes: u32) -> HeaderFieldFields {
    HeaderFieldFields {
        start_byte: Some(start_byte),
        bytes: Some(bytes),
        ..Default::default()
    }
}

fn masked(mask: u32) -> HeaderFieldFields {
    HeaderFieldFields {
        mask: Mask::Value(mask),
        ..Default::default()
    }
}

#[test]
fn a_header_position_a_mask_can_say_is_written_as_the_mask() {
    let text = build(&[serial_fields(&[("id", at(1, 2))])]);
    assert_eq!(
        text,
        "[meta.serial]\nencoding = \"slip\"\n\n[meta.serial.fields.id]\nmask = 0xFFFF00\n"
    );
}

#[test]
fn an_end_relative_or_past_byte_4_header_field_is_written_as_its_position() {
    let text = build(&[
        meta("ends", Protocol::Serial),
        serial_fields(&[
            ("id", at(-2, 2)),
            ("seq", masked(0xFF00)),
            ("source_address", at(4, 1)),
        ]),
    ]);
    assert!(
        text.contains("[meta.serial.fields.id]\nstart_byte = -2\nbytes = 2\n"),
        "{text}"
    );
    assert!(
        text.contains("[meta.serial.fields.source_address]\nstart_byte = 4\nbytes = 1\n"),
        "{text}"
    );
    let serial = assert_clean(&text).serial.unwrap();
    assert_eq!(
        (serial.frame_id_start_byte, serial.frame_id_bytes),
        (Some(-2), Some(2))
    );
    assert_eq!(serial.source_address_start_byte, Some(4));

    let parsed: Vec<(&str, HeaderFieldFields)> = serial
        .fields
        .iter()
        .map(|(name, f)| (name.as_str(), serde_json::from_value(json!(f)).unwrap()))
        .collect();
    assert_eq!(edit(&text, serial_fields(&parsed)), text);
}

#[test]
fn writing_one_header_field_form_removes_the_other() {
    let positioned = build(&[serial_fields(&[("id", at(-2, 2))])]);
    let masked_text = edit(&positioned, serial_fields(&[("id", masked(0xFF))]));
    assert!(masked_text.ends_with("[meta.serial.fields.id]\nmask = 0xFF\n"));
    let back = edit(&masked_text, serial_fields(&[("id", at(-2, 2))]));
    assert_eq!(back, positioned);
}

#[test]
fn a_header_field_with_both_forms_or_half_a_position_refuses_the_op() {
    let both = HeaderFieldFields {
        mask: Mask::Value(0xFF),
        ..at(0, 1)
    };
    assert_eq!(
        said(apply_edit("", serial_fields(&[("id", both)]))),
        Err("header field 'id' takes a mask or a start byte and bytes, not both".into())
    );
    let no_start = HeaderFieldFields {
        start_byte: None,
        ..at(1, 1)
    };
    for half in [at(0, 0), no_start] {
        assert_eq!(
            said(apply_edit("", serial_fields(&[("id", half)]))),
            Err("header field 'id' needs a start byte and at least one byte".into())
        );
    }
    let can = EditOp::SetCanConfig {
        config: CanConfigFields {
            fields: BTreeMap::from([("source".into(), at(0, 1))]),
            ..Default::default()
        },
    };
    assert_eq!(
        said(apply_edit("", can)),
        Err("CAN header field 'source' takes a mask".into())
    );
}

#[test]
fn a_header_start_without_bytes_is_one_byte() {
    let one = |start_byte| {
        let start = HeaderFieldFields {
            bytes: None,
            ..at(start_byte, 1)
        };
        build(&[serial_fields(&[("id", start)])])
    };
    assert!(one(1).ends_with("[meta.serial.fields.id]\nmask = 0xFF00\n"));
    assert!(one(-1).ends_with("[meta.serial.fields.id]\nstart_byte = -1\nbytes = 1\n"));
}

#[test]
fn a_header_position_deserialises_from_either_case() {
    for key in ["start_byte", "startByte"] {
        let fields: HeaderFieldFields =
            serde_json::from_value(json!({ key: -2, "bytes": 2 })).unwrap();
        assert_eq!(fields, at(-2, 2));
    }
}

#[test]
fn a_serial_checksum_writes_its_byte_order_as_endianness() {
    let op = serde_json::from_value(json!({ "op": "SetSerialConfig", "config": {
        "checksum": { "algorithm": "crc16", "start_byte": -2, "byte_length": 2, "endianness": "big" } } }))
    .unwrap();
    let text = edit(
        "[meta.serial.checksum]\nalgorithm = \"crc16\"\nstart_byte = -2\nbyte_length = 2\nbig_endian = true\n",
        op,
    );
    assert!(text.contains("endianness = \"big\""), "{text}");
    assert!(!text.contains("big_endian"), "{text}");
}

#[test]
fn config_byte_order_replaces_its_legacy_key() {
    let legacy =
        "[meta.can]\ndefault_endianness = \"big\"\n\n[meta.modbus]\nbyte_order = \"big\"\n";
    let text = apply_edits(
        legacy,
        &[
            EditOp::SetCanConfig {
                config: CanConfigFields {
                    default_byte_order: Some(Endianness::Little),
                    ..Default::default()
                },
            },
            EditOp::SetModbusConfig {
                config: ModbusConfigFields {
                    default_byte_order: Some(Endianness::Little),
                    ..Default::default()
                },
            },
        ],
    )
    .unwrap();
    assert_eq!(
        text,
        "[meta.can]\ndefault_byte_order = \"little\"\n\n[meta.modbus]\ndefault_byte_order = \"little\"\n"
    );
}

#[test]
fn a_bus_setting_not_sent_is_kept_and_null_clears_it() {
    let config = |op: &str, config: serde_json::Value| -> EditOp {
        serde_json::from_value(json!({ "op": op, "config": config })).unwrap()
    };
    let can = "[meta.can]\nbitrate = 250000 # slow\ndata_bitrate = 2000000\nvendor = 1\n";
    let modbus = "[meta.modbus]\nport = 502 # TCP\n";
    for (text, op, sent, wanted) in [
        (can, "SetCanConfig", json!({}), can),
        (
            can,
            "SetCanConfig",
            json!({ "bitrate": 500000 }),
            "[meta.can]\nbitrate = 500000 # slow\ndata_bitrate = 2000000\nvendor = 1\n",
        ),
        (
            can,
            "SetCanConfig",
            json!({ "bitrate": null, "data_bitrate": null }),
            "[meta.can]\nvendor = 1\n",
        ),
        (modbus, "SetModbusConfig", json!({}), modbus),
        (
            modbus,
            "SetModbusConfig",
            json!({ "port": 1502 }),
            "[meta.modbus]\nport = 1502 # TCP\n",
        ),
        (
            modbus,
            "SetModbusConfig",
            json!({ "port": null }),
            "[meta.modbus]\n",
        ),
    ] {
        assert_eq!(edit(text, config(op, sent)), wanted);
    }
    for (op, key) in [
        ("SetCanConfig", "bitrate"),
        ("SetCanConfig", "data_bitrate"),
        ("SetModbusConfig", "port"),
    ] {
        assert_eq!(
            said(apply_edit("", config(op, json!({ key: 0 })))),
            Err(format!("{key} must be above zero"))
        );
    }
}

#[test]
fn can_config_byte_order_at_decode_default_is_written_only_where_the_file_states_one() {
    let little = || EditOp::SetCanConfig {
        config: CanConfigFields {
            default_byte_order: Some(Endianness::Little),
            default_interval: Some(100),
            ..Default::default()
        },
    };
    assert_eq!(build(&[little()]), "[meta.can]\ndefault_interval = 100\n");
    let stated = edit("[meta.can]\ndefault_byte_order = \"big\"\n", little());
    assert!(
        stated.contains("default_byte_order = \"little\""),
        "{stated}"
    );
}

#[test]
fn an_unparseable_mask_refuses_the_op() {
    let op = |mask: &str| EditOp::SetSerialConfig {
        config: SerialConfigFields {
            frame_id_mask: Some(Mask::Text(mask.into())),
            ..Default::default()
        },
    };
    assert_eq!(
        said(apply_edit("", op("0xZZ"))),
        Err("mask '0xZZ' is not hexadecimal".to_string())
    );
    assert!(!build(&[op(" ")]).contains("frame_id_mask"));
}

#[test]
fn a_serial_checksum_is_snake_case_and_keeps_an_absent_calc_end_byte_absent() {
    let ops: Vec<EditOp> = serde_json::from_value(json!([
        { "op": "SetSerialConfig", "config": { "checksum": { "algorithm": "sum8", "start_byte": -1 } } },
        { "op": "SetSerialConfig", "config": { "checksum": { "algorithm": "sum8", "startByte": -2 } } },
    ]))
    .unwrap();
    let text = build(&ops[..1]);
    assert!(!text.contains("calc_end_byte"), "{text}");
    assert!(build(&ops).contains("start_byte = -2"));
}

#[test]
fn a_solved_serial_checksum_round_trips_through_set_serial_config() {
    let solved = wslib_checksum::SolvedChecksum {
        target: wslib_checksum::SolveTarget {
            position: -2,
            byte_length: 2,
            big_endian: true,
            calc_start_byte: 1,
            calc_end_byte: -2,
        },
        specification: wslib_checksum::ChecksumSpecification::Crc(wslib_checksum::CrcParameters {
            width: 16,
            polynomial: 0x1021,
            reflect_in: true,
            reflect_out: true,
            init: 0xFFFF,
            xor_out: 0,
            well_known: false,
            alternatives: vec![wslib_checksum::CrcAlternative {
                init: 0,
                xor_out: 0xFFFF,
            }],
        }),
        sample_count: 20,
        excluded_count: 0,
        equivalent_ranges: Vec::new(),
    };
    let checksum = crate::model::FrameChecksum::from_solved(Some("CRC".into()), &solved);
    let op = serde_json::from_value(json!({
        "op": "SetSerialConfig",
        "config": { "encoding": "slip", "checksum": checksum },
    }))
    .unwrap();

    let text = edit("[meta]\nname = \"s\"\n", op);
    let parsed = Catalogue::parse(&text).unwrap().serial.unwrap().checksum;
    assert_eq!(parsed, Some(checksum), "{text}");
}

const COPIED: &str = r#"[meta]
name = "d"
version = 1

[meta.can]
default_extended = false
default_interval = 100

[frame.can.0x100]
length = 4
transmitter = "BMS"

[[ frame.can.0x100.signals ]]
name = "temp"
start_bit = 0
bit_length = 16

[frame.can.0x100.mux]
name = "m"
start_bit = 16
bit_length = 8
"#;

#[test]
fn a_frame_does_not_write_what_its_source_or_the_defaults_give() {
    let resolved = FrameFields {
        length: Some(4),
        transmitter: Some("BMS".into()),
        interval_ms: Some(100),
        extended: Some(false),
        fd: Some(false),
        mirror_of: Some("0x100".into()),
        ..Default::default()
    };
    let text = edit(COPIED, frame(Protocol::Can, "0x200", resolved.clone()));
    let mirror = text.split_once("[frame.can.0x200]").unwrap().1;
    assert_eq!(mirror.trim(), r#"mirror_of = "0x100""#);

    let overridden = FrameFields {
        transmitter: Some("VCU".into()),
        interval_ms: Some(50),
        extended: Some(true),
        ..resolved
    };
    let text = edit(COPIED, frame(Protocol::Can, "0x200", overridden));
    let f = assert_clean(&text).frames[1].clone();
    assert_eq!(
        (
            f.transmitter.as_deref(),
            f.interval,
            f.is_extended,
            f.length
        ),
        (Some("VCU"), Some(50), Some(true), 4)
    );
}

#[test]
fn a_frame_key_is_trimmed_and_a_blank_one_refused() {
    let text = build(&[can_frame(" 0x100 ", 8)]);
    assert!(text.contains("[frame.can.0x100]"), "{text}");
    assert_eq!(
        said(apply_edit("", can_frame(" ", 8))),
        Err("a frame key is required".to_string())
    );
}

#[test]
fn add_frame_refuses_an_existing_key_and_seeds_only_modbus() {
    let add = |protocol, key: &str| EditOp::AddFrame {
        protocol,
        key: key.into(),
        frame: FrameFields::default(),
    };
    assert_eq!(
        said(apply_edit(ONE_SIGNAL, add(Protocol::Can, "0x100"))),
        Err("frame '0x100' already exists".to_string())
    );
    assert!(!build(&[add(Protocol::Can, "0x200")]).contains("signals"));
    let text = build(&[add(Protocol::Modbus, "level")]);
    assert!(
        text.contains("name = \"level\"\nstart_bit = 0\nbit_length = 16"),
        "{text}"
    );
}

#[test]
fn a_mux_needs_its_frame_and_parent_mux_but_not_its_case() {
    let on = |owner: &[&str]| apply_edit(ONE_SIGNAL, mux(owner, "", 0, 8));
    assert_eq!(
        said(on(&["frame", "serial", "0x100"])),
        Err("'frame.serial.0x100' does not exist".to_string())
    );
    assert_eq!(
        said(on(&["frame", "can", "0x100", "mux", "1"])),
        Err("'frame.can.0x100.mux' does not exist".to_string())
    );
    let text = apply_edits(
        ONE_SIGNAL,
        &[
            mux(&["frame", "can", "0x100"], "", 16, 8),
            mux(&["frame", "can", "0x100", "mux", "1, 2"], "", 24, 0),
        ],
    )
    .unwrap();
    assert!(text.contains("name = \"mux_256_16_8\""), "{text}");
    assert!(
        text.contains("name = \"mux_256_1_2_24_0\"\nstart_bit = 24\nbit_length = 0"),
        "{text}"
    );
}

#[test]
fn updating_a_signal_writes_its_display_and_keeps_keys_it_does_not_model() {
    let authored = ONE_SIGNAL.replace(
        "bit_length = 16\n",
        "bit_length = 16\nprecision = 2\nvendor_tag = 7\ndisplay = { widget = \"gauge\", max = 100 }\n",
    );
    let hint = DisplayHint {
        widget: "gauge".into(),
        options: BTreeMap::from([("max".to_string(), json!(100))]),
    };
    let text = edit(
        &authored,
        update(
            &["frame", "can", "0x100"],
            0,
            SignalFields {
                unit: Some("°C".into()),
                display: Some(hint.clone()),
                ..sig("temp", 0, 16)
            },
        ),
    );

    assert!(text.contains("precision = 2"), "{text}");
    assert!(text.contains("vendor_tag = 7"), "{text}");
    let signal = &assert_clean(&text).frames[0].signals[0];
    assert_eq!(signal.display, Some(hint));
    assert_eq!(signal.unit.as_deref(), Some("°C"));
}

#[test]
fn a_modelled_key_left_unset_is_removed() {
    let authored = ONE_SIGNAL.replace("bit_length = 16\n", "bit_length = 16\nunit = \"V\"\n");
    let text = edit(
        &authored,
        update(&["frame", "can", "0x100"], 0, sig("temp", 0, 16)),
    );
    assert!(!text.contains("unit"), "{text}");
}

#[test]
fn an_unchanged_value_keeps_its_comment_and_a_changed_one_its_trailing_comment() {
    let authored = ONE_SIGNAL
        .replace("name = \"temp\"\n", "name = \"temp\"  # the coolant\n")
        .replace("bit_length = 16\n", "bit_length = 16  # two bytes\n");
    let text = edit(
        &authored,
        update(&["frame", "can", "0x100"], 0, sig("temp", 0, 12)),
    );
    assert!(text.contains("name = \"temp\"  # the coolant\n"), "{text}");
    assert!(text.contains("bit_length = 12  # two bytes\n"), "{text}");
}

#[test]
fn enum_labels_are_replaced_in_numeric_order() {
    let authored = format!(
        "{ONE_SIGNAL}\n[frame.can.0x100.signals.enum]\n0 = \"off\"  # idle\n1 = \"on\"\n5 = \"fault\"\n"
    );
    let signal = SignalFields {
        enum_map: BTreeMap::from([
            ("10".to_string(), "boost".to_string()),
            ("0".to_string(), "off".to_string()),
            ("2".to_string(), "standby".to_string()),
        ]),
        ..sig("temp", 0, 16)
    };
    let text = edit(&authored, update(&["frame", "can", "0x100"], 0, signal));
    assert!(
        text.contains("0 = \"off\"  # idle\n2 = \"standby\"\n10 = \"boost\"\n"),
        "{text}"
    );
    let labels = &assert_clean(&text).frames[0].signals[0].enum_map;
    assert_eq!(labels.as_ref().unwrap().len(), 3);
}

#[test]
fn a_signal_is_inserted_in_start_bit_order() {
    let text = apply_edits(
        ONE_SIGNAL,
        &[
            put(&["frame", "can", "0x100"], sig("late", 32, 8)),
            put(&["frame", "can", "0x100"], sig("early", 16, 8)),
        ],
    )
    .unwrap();
    let names: Vec<_> = assert_clean(&text).frames[0]
        .signals
        .iter()
        .map(|s| s.name.clone().unwrap())
        .collect();
    assert_eq!(names, ["temp", "early", "late"]);
}

#[test]
fn an_inline_signal_array_is_updated_in_place() {
    let authored = "[frame.can.0x100]\nsignals = [{ name = \"a\", start_bit = 0, bit_length = 8, vendor_tag = 1 }]\n";
    let text = edit(
        authored,
        update(&["frame", "can", "0x100"], 0, sig("a", 0, 4)),
    );
    assert_eq!(
        text,
        "[frame.can.0x100]\nsignals = [{ name = \"a\", start_bit = 0, bit_length = 4, vendor_tag = 1 }]\n"
    );
}

#[test]
fn set_mux_keeps_its_cases() {
    let authored = "[frame.can.0x100.mux]\nname = \"m\"\nstart_bit = 0\nbit_length = 8\n\n[frame.can.0x100.mux.1]\nnotes = \"one\"\n";
    let text = edit(authored, mux(&["frame", "can", "0x100"], "m", 8, 8));
    assert!(text.contains("start_bit = 8"), "{text}");
    assert!(
        text.contains("[frame.can.0x100.mux.1]\nnotes = \"one\""),
        "{text}"
    );
}

#[test]
fn a_frame_edit_keeps_a_modbus_frame_disabled() {
    let text = "[frame.modbus.a]\nregister_number = 100\nlength = 2\ndisabled = true\n";
    let fields = FrameFields {
        register_number: Some(100),
        length: Some(4),
        ..Default::default()
    };
    let out = edit(text, frame(Protocol::Modbus, "a", fields));
    let saved = Catalogue::parse(&out).unwrap();
    assert_eq!(saved.frames[0].modbus_register_count, Some(4));
    assert!(saved.frames[0].disabled);
}

#[test]
fn set_frame_renames_and_keeps_its_signals() {
    let text = edit(
        ONE_SIGNAL,
        EditOp::SetFrame {
            protocol: Protocol::Can,
            key: "0x080".into(),
            rename_from: Some("0x100".into()),
            frame: FrameFields {
                length: Some(4),
                ..Default::default()
            },
        },
    );
    let f = &assert_clean(&text).frames[0];
    assert_eq!((f.frame_id, f.length, f.signals.len()), (0x80, 4, 1));
}

#[test]
fn set_frame_leaves_an_isotp_tunnel_it_does_not_model_alone() {
    let tunnel = r#"[frame.can.0x602.tunnel]
protocol = "iso_tp"
peer = "0x612"   # the BMS
addressing = "extended"
address = 0x10
peer_address = 0xF1
functional = "0x7DF"
carries = "raw"
"#;
    let text = format!("[meta]\nname = \"d\"\n[frame.can.0x602]\nlength = 8\n{tunnel}");
    let edited = edit(
        &text,
        frame(
            Protocol::Can,
            "0x602",
            FrameFields {
                length: Some(8),
                fd: Some(true),
                ..Default::default()
            },
        ),
    );
    assert!(edited.ends_with(tunnel), "{edited}");
    assert!(edited.contains("fd = true"), "{edited}");
}

#[test]
fn typed_ops_deserialise_from_ws_params() {
    let ops: Vec<EditOp> = serde_json::from_value(json!([
        { "op": "SetFrame", "protocol": "can", "key": "0x100", "frame": { "length": 8 } },
        {
            "op": "UpsertSignal",
            "owner_path": ["frame", "can", "0x100"],
            "signal": {
                "name": "state", "start_bit": 0, "bit_length": 8, "factor": 1,
                "endianness": "little", "confidence": "low",
                "enum": { "0": "off", "1": "on" },
                "display": { "widget": "level-bar", "orientation": "vertical" }
            }
        },
        { "op": "SetMeta", "meta": { "name": "d", "version": 2 } }
    ]))
    .expect("typed ops deserialise");
    let text = apply_edits("", &ops).unwrap();

    let cat = Catalogue::parse(&text).unwrap();
    let signal = &cat.frames[0].signals[0];
    assert_eq!(signal.endianness, Some(Endianness::Little));
    assert_eq!(signal.confidence, Some(Confidence::Low));
    assert_eq!(signal.enum_map.as_ref().unwrap()[&1], "on");
    assert_eq!(signal.display.as_ref().unwrap().widget, "level-bar");
    assert_eq!(cat.meta.version, 2);
}

#[test]
fn a_batch_matches_its_ops_applied_one_at_a_time() {
    let ops = || {
        [
            meta("d", Protocol::Can),
            can_frame("0x100", 8),
            put(&["frame", "can", "0x100"], sig("a", 0, 8)),
        ]
    };
    let one_at_a_time = ops().into_iter().fold(String::new(), |t, op| edit(&t, op));
    assert_eq!(apply_edits("", &ops()).unwrap(), one_at_a_time);
}

#[test]
fn a_batch_is_all_or_nothing() {
    let result = apply_edits(
        ONE_SIGNAL,
        &[
            can_frame("0x200", 8),
            EditOp::RenameKey {
                parent_path: path(&["node"]),
                old: "missing".into(),
                new: "other".into(),
                set_value: None,
                managed_keys: vec![],
                sort_numeric: false,
                update_transmitter_refs: false,
                error_if_exists: false,
            },
        ],
    );
    assert_eq!(said(result), Err("'missing' not found".to_string()));
}

const CRLF_CATALOGUE: &str = "# header\r\n[meta]\r\nname = \"old\"\r\nversion = 1\r\n\r\n[frame.can.0x100]\r\nlength = 8\r\nnotes = \"\"\"\r\nfirst\r\nsecond\r\n\"\"\"\r\n";

#[test]
fn a_typed_edit_keeps_a_crlf_file_crlf() {
    let out = edit(CRLF_CATALOGUE, meta("new", Protocol::Can));
    assert!(out.contains("name = \"new\""), "{out:?}");
    assert!(!out.replace("\r\n", "").contains('\n'), "bare LF: {out:?}");
    assert!(!out.contains("\r\r"), "doubled CR: {out:?}");
}

#[test]
fn a_typed_edit_keeps_an_lf_file_lf() {
    let out = edit(
        &CRLF_CATALOGUE.replace("\r\n", "\n"),
        meta("new", Protocol::Can),
    );
    assert!(!out.contains('\r'), "{out:?}");
    assert!(!build(&[meta("new", Protocol::Can)]).contains('\r'));
}

const ECU: &str = r#"[meta]
name = "pack"

[node.BMS]

[frame.can.0x602]
length = 8
"#;

fn tunnel(fields: TunnelFields) -> EditOp {
    EditOp::SetTunnel {
        key: "0x602".into(),
        tunnel: Some(fields),
    }
}

fn no_tunnel() -> EditOp {
    EditOp::SetTunnel {
        key: "0x602".into(),
        tunnel: None,
    }
}

fn isotp() -> TunnelFields {
    TunnelFields {
        protocol: TunnelProtocol::IsoTp,
        device_address: None,
        vendor_functions: vec![],
        allow_broadcast: None,
        peer: Some(0x612),
        addressing: None,
        address: None,
        peer_address: None,
        functional: None,
        carries: None,
        node: None,
        notes: vec![],
    }
}

fn tunnel_text(text: &str) -> &str {
    text.split_once("[frame.can.0x602.tunnel]\n")
        .expect("a tunnel")
        .1
}

#[test]
fn an_isotp_tunnel_writes_its_keys_and_leaves_out_the_defaults() {
    let text = edit(
        ECU,
        tunnel(TunnelFields {
            addressing: Some(IsoTpTunnelAddressing::Extended),
            address: Some(0x10),
            peer_address: Some(0xF1),
            functional: Some(0x7DF),
            carries: Some(IsoTpTunnelPayload::Uds),
            node: Some(" BMS ".into()),
            notes: vec!["the pack".into()],
            device_address: Some(1),
            ..isotp()
        }),
    );
    assert_eq!(
        tunnel_text(&text),
        "protocol = \"iso_tp\"\npeer = \"0x612\"\naddressing = \"extended\"\naddress = 0x10\n\
         peer_address = 0xF1\nfunctional = \"0x7DF\"\ncarries = \"uds\"\nnode = \"BMS\"\n\
         notes = \"the pack\"\n"
    );
    let channel = assert_clean(&text).isotp_channels().remove(0);
    assert_eq!(
        (
            channel.peer_id,
            channel.functional_id,
            channel.node.as_deref()
        ),
        (0x612, Some(0x7DF), Some("BMS"))
    );

    let plain = edit(
        &text,
        tunnel(TunnelFields {
            addressing: Some(IsoTpTunnelAddressing::Normal),
            address: Some(0x10),
            peer_address: Some(0x10),
            carries: Some(IsoTpTunnelPayload::Raw),
            ..isotp()
        }),
    );
    assert_eq!(
        tunnel_text(&plain),
        "protocol = \"iso_tp\"\npeer = \"0x612\"\n"
    );
    assert_clean(&plain);
}

#[test]
fn switching_a_tunnels_protocol_removes_the_other_protocols_keys() {
    let isotp_text = edit(
        ECU,
        tunnel(TunnelFields {
            addressing: Some(IsoTpTunnelAddressing::Mixed),
            address: Some(0x22),
            ..isotp()
        }),
    );
    let modbus = edit(
        &isotp_text,
        tunnel(TunnelFields {
            protocol: TunnelProtocol::ModbusRtu,
            device_address: Some(3),
            vendor_functions: vec![0x41, 0x64],
            allow_broadcast: Some(true),
            ..isotp()
        }),
    );
    assert_eq!(
        tunnel_text(&modbus),
        "protocol = \"modbus_rtu\"\ndevice_address = 3\nvendor_functions = [0x41, 0x64]\n\
         allow_broadcast = true\n"
    );
    let t = assert_clean(&modbus).frames[0].tunnel.clone().unwrap();
    assert_eq!(
        (t.protocol, t.device_address, t.vendor_functions, t.peer),
        (TunnelProtocol::ModbusRtu, Some(3), vec![0x41, 0x64], None)
    );
    let back = edit(&modbus, tunnel(isotp()));
    assert_eq!(
        tunnel_text(&back),
        "protocol = \"iso_tp\"\npeer = \"0x612\"\n"
    );
}

#[test]
fn a_tunnel_edit_keeps_unmodelled_keys_comments_and_an_ids_spelling() {
    let authored = format!(
        "{ECU}\n# the BMS answers here\n[frame.can.0x602.tunnel]\nprotocol = \"iso_tp\"\n\
         peer = 0x612   # the BMS\nfunctional = 2015\nrate = 10\n\n[frame.can.0x700]\nlength = 2\n"
    );
    let same = TunnelFields {
        functional: Some(0x7DF),
        ..isotp()
    };
    assert_eq!(edit(&authored, tunnel(same)), authored);
    let edited = edit(
        &authored,
        tunnel(TunnelFields {
            peer: Some(0x613),
            ..isotp()
        }),
    );
    assert_eq!(
        edited,
        authored
            .replace("peer = 0x612   # the BMS", "peer = \"0x613\"   # the BMS")
            .replace("functional = 2015\n", "")
    );
}

#[test]
fn a_tunnel_needs_its_frame() {
    assert_eq!(
        said(apply_edit("[meta]\nname = \"d\"\n", tunnel(isotp()))),
        Err("frame '0x602' does not exist".to_string())
    );
}

#[test]
fn an_inline_tunnel_stays_inline_with_its_unmodelled_keys_and_spellings() {
    let authored = format!(
        "{ECU}tunnel = {{ protocol = \"iso_tp\", peer = 0x612, vendor_note = \"keep me\" }}\n"
    );
    assert_eq!(edit(&authored, tunnel(isotp())), authored);
    let edited = edit(
        &authored,
        tunnel(TunnelFields {
            functional: Some(0x7DF),
            ..isotp()
        }),
    );
    assert_eq!(
        edited,
        authored.replace(
            "vendor_note = \"keep me\" }",
            "vendor_note = \"keep me\", functional = \"0x7DF\" }"
        )
    );
}

fn uds_frame(key: &str, fields: FrameFields) -> EditOp {
    frame(Protocol::Uds, key, fields)
}

fn request(text: &str) -> FrameFields {
    FrameFields {
        request: Some(UdsHexBytes::Text(text.into())),
        ..Default::default()
    }
}

fn uds_text<'a>(text: &'a str, key: &str) -> &'a str {
    let header = format!("[frame.uds.{key}]\n");
    let body = text.split_once(&header).expect("the frame").1;
    body.split("\n[").next().unwrap()
}

#[test]
fn a_uds_frame_writes_its_request_and_response_in_one_spelling() {
    let text = edit(
        ECU,
        EditOp::AddFrame {
            protocol: Protocol::Uds,
            key: "balance".into(),
            frame: FrameFields {
                name: Some("Balance cells".into()),
                node: Some("BMS".into()),
                side: Some(UdsSide::Request),
                length: Some(1),
                session: vec![0x03, 0x60],
                security: Some(0x01),
                notes: vec!["Cell index".into()],
                interval_ms: Some(100),
                transmitter: Some("BMS".into()),
                ..request("0x31,0x01 0203")
            },
        },
    );
    assert_eq!(
        uds_text(&text, "balance"),
        "name = \"Balance cells\"\nnode = \"BMS\"\nrequest = \"31 01 02 03\"\nside = \"request\"\n\
         length = 1\nsession = [0x03, 0x60]\nsecurity = 0x01\nnotes = \"Cell index\"\n"
    );
    let f = assert_clean(&text)
        .frame_by_key(Protocol::Uds, "balance")
        .cloned()
        .unwrap();
    assert_eq!(
        (f.uds_request, f.uds_side, f.uds_sessions, f.uds_security),
        (
            Some(vec![0x31, 0x01, 0x02, 0x03]),
            Some(UdsSide::Request),
            vec![0x03, 0x60],
            Some(1)
        )
    );

    let vendor = edit(
        ECU,
        uds_frame(
            "log",
            FrameFields {
                name: Some("log".into()),
                response: Some(UdsHexBytes::Bytes(vec![0xfb])),
                session: vec![0x03],
                side: Some(UdsSide::Response),
                ..request("ba01")
            },
        ),
    );
    assert_eq!(
        uds_text(&vendor, "log"),
        "request = \"BA 01\"\nresponse = \"FB\"\nsession = 0x03\n"
    );
    assert_clean(&vendor);
}

#[test]
fn a_uds_frame_update_removes_what_it_leaves_unset_and_keeps_the_rest() {
    let authored = format!(
        "{ECU}\n[frame.uds.vin]\n# the VIN\nnode = \"BMS\"\nrequest = \"22F190\"  # DID 0xF190\n\
         length = 17\nsecurity = 0x01\nsupplier = \"x\"\n\n[[ frame.uds.vin.signals ]]\n\
         name = \"VIN\"\nstart_bit = 0\nbit_length = 136\nformat = \"ascii\"\n\n\
         [frame.uds.other]\nrequest = \"22 01 00\"\n"
    );
    let edited = edit(
        &authored,
        uds_frame(
            "vin",
            FrameFields {
                node: Some("BMS".into()),
                length: Some(17),
                ..request("22 F1 90")
            },
        ),
    );
    assert_eq!(edited, authored.replace("security = 0x01\n", ""));
    let c = assert_clean(&edited);
    assert_eq!(
        c.frame_by_key(Protocol::Uds, "vin").unwrap().signals.len(),
        1
    );
}

#[test]
fn a_uds_frame_set_to_what_it_holds_is_left_as_written() {
    let authored = format!(
        "{ECU}\n[frame.uds.balance]\nname = \"balance\"\nnode = \"BMS\"\nrequest = \"31 01 0203\"\n\
         side = \"request\"\nsession = [0x03]\nsecurity = 1\n\n[frame.uds.log]\nrequest = \"ba01\"\n\
         side = \"response\"\nresponse = \"fb\"\n"
    );
    let balance = FrameFields {
        name: Some("balance".into()),
        node: Some("BMS".into()),
        side: Some(UdsSide::Request),
        session: vec![0x03],
        security: Some(1),
        ..request("31 81 02 03")
    };
    let log = FrameFields {
        response: Some(UdsHexBytes::Bytes(vec![0xFB])),
        ..request("BA 01")
    };
    let ops = [uds_frame("balance", balance), uds_frame("log", log)];
    assert_eq!(apply_edits(&authored, &ops).unwrap(), authored);
}

#[test]
fn a_uds_request_is_written_with_its_suppress_bit_clear() {
    let text = edit(
        ECU,
        uds_frame(
            "start",
            FrameFields {
                side: Some(UdsSide::Request),
                ..request("31 81 02 03")
            },
        ),
    );
    assert!(text.contains("request = \"31 01 02 03\""), "{text}");
    assert_eq!(
        said(apply_edit(
            &text,
            uds_frame(
                "again",
                FrameFields {
                    side: Some(UdsSide::Request),
                    ..request("31 01 02 03")
                }
            )
        )),
        Err("[frame.uds.start] has the same request bytes and side for every ECU".to_string())
    );
}

#[test]
fn a_request_differing_only_in_its_suppress_bit_keeps_the_files_spelling() {
    let authored =
        "[meta]\nname = \"x\"\n[frame.uds.r]\nrequest = \"31 81 02 03\"\nside = \"request\"\n";
    let routine = |request_text| {
        uds_frame(
            "r",
            FrameFields {
                side: Some(UdsSide::Request),
                ..request(request_text)
            },
        )
    };
    assert_eq!(edit(authored, routine("31 81 02 03")), authored);
    assert_eq!(edit(authored, routine("31 01 02 03")), authored);
    assert_eq!(
        edit(authored, routine("31 82 02 03")),
        authored.replace("31 81 02 03", "31 02 02 03")
    );
}

#[test]
fn a_frame_already_clashing_can_be_resaved_but_no_clash_is_created() {
    let authored = "[meta]\nname = \"x\"\n[frame.uds.a]\nrequest = \"22 F1 90\"\n[frame.uds.b]\nrequest = \"22F190\"\n[frame.uds.c]\nrequest = \"22 F1 91\"\n";
    assert_eq!(
        edit(authored, uds_frame("a", request("22 F1 90"))),
        authored
    );
    assert_eq!(
        said(apply_edit(authored, uds_frame("c", request("22 F1 90")))),
        Err("[frame.uds.a] has the same request bytes and side for every ECU".to_string())
    );
    assert_eq!(
        said(apply_edit(authored, uds_frame("d", request("22 F1 91")))),
        Err("[frame.uds.c] has the same request bytes and side for every ECU".to_string())
    );
}

/// The op and `validate` share one rule for a declared node.
#[test]
fn a_uds_frame_on_a_node_validate_accepts_can_be_resaved() {
    let authored = "[meta]\nname = \"x\"\n[node]\nBMS = \"pack\"\n[frame.uds.a]\nrequest = \"22 F1 90\"\nnode = \"BMS\"\n";
    assert_clean(authored);
    let fields = FrameFields {
        node: Some("BMS".into()),
        ..request("22 F1 90")
    };
    assert_eq!(edit(authored, uds_frame("a", fields)), authored);
}

#[test]
fn a_one_note_list_keeps_its_spelling() {
    let frame = "[meta]\nname = \"x\"\n[frame.uds.v]\nrequest = \"22 F1 90\"\nnotes = [\"Layout unknown\"]\n";
    let fields = FrameFields {
        notes: vec!["Layout unknown".into()],
        ..request("22 F1 90")
    };
    assert_eq!(edit(frame, uds_frame("v", fields)), frame);

    let entry = "[meta]\nname = \"x\"\n[meta.uds.session.0x03]\nname = \"ext\"\nnotes = [\"a\"]\n";
    let fields = UdsEntryFields {
        name: Some("ext".into()),
        notes: vec!["a".into()],
        ..Default::default()
    };
    assert_eq!(
        edit(
            entry,
            uds_entry(None, UdsTableName::Session, 3, Some(fields))
        ),
        entry
    );
}

/// Each refusal is the finding `validate` would report of the written frame.
#[test]
fn a_uds_frame_edit_refuses_what_validate_reports() {
    let on = |fields| said(apply_edit(ECU, uds_frame("x", fields)));
    let refusals = [
        (
            FrameFields {
                security: Some(2),
                ..request("27 01")
            },
            crate::uds_frame::SECURITY_RULE,
        ),
        (
            FrameFields {
                session: vec![0x03, 0],
                ..request("27 01")
            },
            crate::uds_frame::SESSION_RULE,
        ),
        (
            FrameFields {
                length: Some(0x1_0001),
                ..request("22 01 00")
            },
            crate::uds_frame::LENGTH_RULE,
        ),
        (
            request("3F"),
            "0x3F is reserved: its positive response would be 0x7F",
        ),
        (
            request("62 F1 90"),
            "0x62 is a response's service id; request starts with the request's",
        ),
        (
            FrameFields {
                response: Some(UdsHexBytes::Text("62 F1".into())),
                ..request("22 F1 90")
            },
            "The standard defines how ReadDataByIdentifier answers; response is for a vendor service",
        ),
        (
            FrameFields {
                response: Some(UdsHexBytes::Text("7F".into())),
                ..request("BA 01")
            },
            "0x7F starts a standard service's messages; response starts with a vendor byte",
        ),
        (
            FrameFields {
                node: Some("PCS".into()),
                ..request("22 F1 90")
            },
            "No [node.PCS] is declared",
        ),
    ];
    for (fields, refusal) in refusals {
        assert_eq!(on(fields), Err(refusal.to_string()));
    }
}

#[test]
fn a_uds_frame_needs_a_request_of_hex_bytes() {
    let on = |fields| said(apply_edit(ECU, uds_frame("x", fields)));
    let refusal = "A UDS frame requires request, the hex bytes that identify it";
    assert_eq!(on(FrameFields::default()), Err(refusal.to_string()));
    assert_eq!(on(request(" ")), Err(refusal.to_string()));
    assert_eq!(
        on(request("22 G1")),
        Err("request must be hex bytes: `G1` is not hex bytes".to_string())
    );
    assert_eq!(
        on(FrameFields {
            response: Some(UdsHexBytes::Text("zz".into())),
            ..request("BA")
        }),
        Err("response must be hex bytes: `zz` is not hex bytes".to_string())
    );
}

#[test]
fn a_uds_frame_takes_signals_and_a_mux_through_their_ops() {
    let owner = ["frame", "uds", "status"];
    let text = apply_edits(
        ECU,
        &[
            uds_frame("status", request("22 01 00")),
            mux(&owner, "", 0, 8),
            put(&["frame", "uds", "status", "mux", "1"], sig("Volts", 8, 16)),
            put(&owner, sig("Kind", 0, 8)),
        ],
    )
    .unwrap();
    let c = assert_clean(&text);
    let f = c.frame_by_key(Protocol::Uds, "status").unwrap();
    assert_eq!(
        f.mux.as_ref().unwrap().name.as_deref(),
        Some("mux_status_0_8")
    );
    assert_eq!(f.own_signals().len(), 2);
}

#[test]
fn a_catalogue_never_defaults_to_uds_frames() {
    assert_eq!(
        said(apply_edit(ECU, meta("pack", Protocol::Uds))),
        Err("A UDS frame is never a catalogue's own protocol".to_string())
    );
}

fn uds_entry(
    node: Option<&str>,
    table: UdsTableName,
    key: u32,
    entry: Option<UdsEntryFields>,
) -> EditOp {
    EditOp::SetUdsEntry {
        node: node.map(str::to_string),
        table,
        key,
        entry,
    }
}

fn named(name: &str) -> Option<UdsEntryFields> {
    Some(UdsEntryFields {
        name: Some(name.into()),
        ..Default::default()
    })
}

#[test]
fn uds_config_owns_its_two_keys_and_keeps_its_tables() {
    let authored = "[meta]\nname = \"d\"\n\n[meta.uds]\ndtc_format = \"j2012\"\nrate = 1\n\n\
                    [meta.uds.session.0x03]\nname = \"extended\"\n";
    let set = |config| edit(authored, EditOp::SetUdsConfig { config });
    let edited = set(UdsConfigFields {
        default_byte_order: Some(Endianness::Little),
        dtc_format: None,
    });
    assert_eq!(
        edited,
        authored.replace(
            "dtc_format = \"j2012\"\nrate = 1\n",
            "rate = 1\ndefault_byte_order = \"little\"\n"
        )
    );
    let c = assert_clean(&edited);
    assert_eq!(c.effective_defaults.uds_byte_order, Endianness::Little);
    assert_eq!(c.uds.unwrap().tables.sessions.len(), 1);
    let same = UdsConfigFields {
        dtc_format: Some(DtcFormat::J2012),
        ..Default::default()
    };
    assert_eq!(set(same), authored);
}

#[test]
fn a_uds_entry_is_set_updated_and_removed_in_the_files_or_a_nodes_table() {
    let text = apply_edits(
        ECU,
        &[
            uds_entry(None, UdsTableName::Session, 0x60, named("vendor")),
            uds_entry(None, UdsTableName::Session, 0x03, named("extended")),
            uds_entry(None, UdsTableName::Dtc, 0x0A1F00, named("Contactor stuck")),
            uds_entry(
                Some("BMS"),
                UdsTableName::Service,
                0xBA,
                Some(UdsEntryFields {
                    name: Some("Log read".into()),
                    safety: Some(DeclaredSafety::new(wslib_uds::Safety::ReadOnly)),
                    notes: vec!["vendor".into()],
                }),
            ),
            uds_entry(Some("BMS"), UdsTableName::Security, 0x01, named("service")),
            uds_entry(Some("BMS"), UdsTableName::Nrc, 0xF3, named("Too hot")),
        ],
    )
    .unwrap();
    assert_eq!(
        text,
        "[meta]\nname = \"pack\"\n\n[meta.uds.session.0x03]\nname = \"extended\"\n\n\
         [meta.uds.session.0x60]\nname = \"vendor\"\n\n[meta.uds.dtc.0x0A1F00]\n\
         name = \"Contactor stuck\"\n\n[node.BMS]\n\n[node.BMS.uds.service.0xBA]\n\
         name = \"Log read\"\nsafety = \"read_only\"\nnotes = \"vendor\"\n\n\
         [node.BMS.uds.security.0x01]\nname = \"service\"\n\n[node.BMS.uds.nrc.0xF3]\n\
         name = \"Too hot\"\n\n[frame.can.0x602]\nlength = 8\n"
    );
    let c = assert_clean(&text);
    assert_eq!(
        c.uds_service(Some("BMS"), 0xBA)
            .and_then(|s| s.safety)
            .map(DeclaredSafety::class),
        Some(wslib_uds::Safety::ReadOnly)
    );
    assert_eq!(
        c.uds_session(None, 0x03).unwrap().name.as_deref(),
        Some("extended")
    );

    let updated = apply_edits(
        &text,
        &[
            uds_entry(Some("BMS"), UdsTableName::Service, 0xBA, named("Log read")),
            uds_entry(Some("BMS"), UdsTableName::Nrc, 0xF3, None),
            uds_entry(None, UdsTableName::Session, 0x03, None),
        ],
    )
    .unwrap();
    assert!(
        updated.contains("[node.BMS.uds.service.0xBA]\nname = \"Log read\"\n\n"),
        "{updated}"
    );
    assert!(
        !updated.contains("nrc") && !updated.contains("0x03"),
        "{updated}"
    );
    assert_clean(&updated);
}

#[test]
fn a_uds_entry_folds_another_spelling_of_its_key_and_keeps_what_it_does_not_model() {
    let authored = "[meta]\nname = \"d\"\n\n# sessions\n[meta.uds.session.\"3\"]\nname = \"old\"\n\
                    timeout_ms = 5000\n\n[meta.uds.session.0x60]\nname = \"vendor\"\n";
    let edited = edit(
        authored,
        uds_entry(None, UdsTableName::Session, 3, named("extended")),
    );
    assert_eq!(
        edited,
        authored
            .replace("session.\"3\"", "session.0x03")
            .replace("\"old\"", "\"extended\"")
    );
    let c = assert_clean(&edited);
    assert_eq!(c.uds.unwrap().tables.sessions.len(), 2);
    let same = edit(
        authored,
        uds_entry(None, UdsTableName::Session, 0x60, named("vendor")),
    );
    assert_eq!(same, authored);
}

#[test]
fn a_uds_entry_with_two_spellings_is_refused() {
    let authored = "[meta]\nname = \"d\"\n\n[meta.uds.session.\"3\"]\nname = \"a\"\n\n\
                    [meta.uds.session.0x03]\nname = \"b\"\n";
    assert_eq!(
        said(apply_edit(
            authored,
            uds_entry(None, UdsTableName::Session, 3, None)
        )),
        Err("'3' and '0x03' are the same session key; remove one first".to_string())
    );
}

#[test]
fn a_uds_entry_edits_an_inline_table_in_place() {
    let authored =
        "[meta]\nname = \"d\"\n\n[meta.uds]\nsession = { \"0x03\" = { name = \"extended\" } }\n";
    let added = edit(
        authored,
        uds_entry(None, UdsTableName::Session, 0x60, named("vendor")),
    );
    assert_eq!(
        added,
        "[meta]\nname = \"d\"\n\n[meta.uds]\nsession = { \"0x03\" = { name = \"extended\" }, 0x60 = { name = \"vendor\" } }\n"
    );
    let sessions = assert_clean(&added).uds.unwrap().tables.sessions;
    assert_eq!(sessions.keys().collect::<Vec<_>>(), [&0x03, &0x60]);

    let removed = edit(&added, uds_entry(None, UdsTableName::Session, 0x03, None));
    let sessions = assert_clean(&removed).uds.unwrap().tables.sessions;
    assert_eq!(sessions.keys().collect::<Vec<_>>(), [&0x60]);
}

#[test]
fn a_no_op_uds_entry_edit_leaves_an_unsorted_table_byte_for_byte() {
    let inline = "[meta]\nname = \"x\"\n[meta.uds]\nsession = { 0x03 = { name = \"ext\" }, 0x02 = { name = \"prog\" } }\n";
    let of_inline_entries = "[meta]\nname = \"x\"\n[meta.uds.session]\n0x03 = { name = \"ext\" }\n0x02 = { name = \"prog\" }\n";
    for authored in [inline, of_inline_entries] {
        assert_clean(authored);
        let op = uds_entry(None, UdsTableName::Session, 3, named("ext"));
        assert_eq!(edit(authored, op), authored);
        let absent = uds_entry(None, UdsTableName::Session, 0x10, None);
        assert_eq!(edit(authored, absent), authored);
    }
}

#[test]
fn an_entry_added_to_an_inline_node_is_spaced_as_written() {
    let authored = "[meta]\nname = \"x\"\n[node]\nBMS = { device_address = 1 }\n";
    let edited = edit(
        authored,
        uds_entry(Some("BMS"), UdsTableName::Session, 3, named("ext")),
    );
    assert_eq!(
        edited,
        "[meta]\nname = \"x\"\n[node]\nBMS = { device_address = 1, uds = { session = { 0x03 = { name = \"ext\" } } } }\n"
    );
    assert_clean(&edited);
}

#[test]
fn a_uds_entry_the_table_cannot_hold_is_refused() {
    let on = |node, table, key, entry| said(apply_edit(ECU, uds_entry(node, table, key, entry)));
    assert_eq!(
        on(None, UdsTableName::Security, 2, named("key")),
        Err(
            "a security level is its seed request's sub-function, odd and 0x01 to 0x7F".to_string()
        )
    );
    assert_eq!(
        on(None, UdsTableName::Service, 0x22, named("ours")),
        Err("only a vendor service is declared: a request service id that neither ISO 14229-1 nor OBD (0x00 to 0x0F) defines".to_string())
    );
    assert_eq!(
        on(Some("PCS"), UdsTableName::Session, 3, named("x")),
        Err("No [node.PCS] is declared".to_string())
    );
    assert_eq!(
        on(
            None,
            UdsTableName::Nrc,
            0xF3,
            Some(UdsEntryFields {
                safety: Some(DeclaredSafety::new(wslib_uds::Safety::ReadOnly)),
                ..Default::default()
            })
        ),
        Err("safety is declared only for a vendor service".to_string())
    );
    assert_eq!(
        on(None, UdsTableName::Session, 3, None),
        Ok(ECU.to_string())
    );
}

const INLINE_FRAMES: &str = r#"[meta]
name = "x"

[node.BMS]

[frame.can]
0x100 = { length = 8, vendor_key = "kept", signals = [{ name = "a", start_bit = 0, bit_length = 8 }] }

[frame.uds]
vin = { node = "BMS", request = "22 F1 90", length = 17, vendor_key = "kept", signals = [{ name = "VIN", start_bit = 0, bit_length = 136, format = "ascii" }] }
"#;

fn vin() -> FrameFields {
    FrameFields {
        node: Some("BMS".into()),
        length: Some(17),
        ..request("22 F1 90")
    }
}

#[test]
fn saving_an_inline_uds_frame_keeps_its_other_keys_and_signals() {
    assert_clean(INLINE_FRAMES);
    assert_eq!(edit(INLINE_FRAMES, uds_frame("vin", vin())), INLINE_FRAMES);
    let edited = edit(
        INLINE_FRAMES,
        uds_frame(
            "vin",
            FrameFields {
                security: Some(1),
                ..vin()
            },
        ),
    );
    assert_eq!(
        edited,
        INLINE_FRAMES.replace(
            "format = \"ascii\" }] }",
            "format = \"ascii\" }], security = 0x01 }"
        )
    );
    let c = assert_clean(&edited);
    assert_eq!(
        c.frame_by_key(Protocol::Uds, "vin").unwrap().signals.len(),
        1
    );
}

#[test]
fn saving_an_inline_can_frame_keeps_its_other_keys_and_signals() {
    let in_section = "[frame]\ncan = { 0x100 = { length = 8, vendor_key = \"kept\" } }\n";
    for authored in [INLINE_FRAMES, in_section] {
        assert_eq!(edit(authored, can_frame("0x100", 8)), authored);
        assert_eq!(
            edit(authored, can_frame("0x100", 4)),
            authored.replace("{ length = 8", "{ length = 4")
        );
    }
}

#[test]
fn the_generic_ops_edit_an_inline_frame_in_place() {
    let ops: Vec<EditOp> = serde_json::from_value(json!([
        {
            "op": "UpsertFrame", "protocol": "can", "key": "0x100",
            "value": { "length": 4 }, "managedKeys": ["vendor_key"]
        },
        {
            "op": "UpsertArrayItem", "arrayPath": ["frame", "can", "0x100", "signals"],
            "value": { "name": "b", "start_bit": 8, "bit_length": 8 }, "sortKeys": ["start_bit"]
        },
        { "op": "SetTable", "path": ["frame", "can", "0x100", "mux"], "value": { "name": "m" } },
        {
            "op": "RenameKey", "parentPath": ["frame", "can"], "old": "0x100", "new": "0x101",
            "setValue": { "bus": 1 }
        }
    ]))
    .unwrap();
    assert_eq!(
        apply_edits(INLINE_FRAMES, &ops).unwrap(),
        INLINE_FRAMES.replace(
            "0x100 = { length = 8, vendor_key = \"kept\", signals = [{ name = \"a\", start_bit = 0, bit_length = 8 }] }",
            "0x101 = { length = 4, signals = [{ name = \"a\", start_bit = 0, bit_length = 8 }, { bit_length = 8, name = \"b\", start_bit = 8 }], mux = { name = \"m\" }, bus = 1 }"
        )
    );
}

#[test]
fn adding_a_frame_over_an_inline_one_is_refused() {
    assert_eq!(
        said(apply_edit(
            INLINE_FRAMES,
            EditOp::AddFrame {
                protocol: Protocol::Uds,
                key: "vin".into(),
                frame: vin()
            }
        )),
        Err("frame 'vin' already exists".to_string())
    );
}

#[test]
fn a_signal_is_added_to_an_inline_frame_in_place() {
    let edited = edit(
        INLINE_FRAMES,
        put(&["frame", "can", "0x100"], sig("b", 8, 8)),
    );
    assert_eq!(
        edited,
        INLINE_FRAMES.replace(
            "bit_length = 8 }] }",
            "bit_length = 8 }, { name = \"b\", start_bit = 8, bit_length = 8 }] }"
        )
    );
}

#[test]
fn a_signal_is_removed_from_an_inline_frame() {
    let edited = edit(
        INLINE_FRAMES,
        EditOp::RemoveArrayItem {
            array_path: path(&["frame", "can", "0x100", "signals"]),
            index: 0,
            remove_if_empty: true,
        },
    );
    assert_eq!(
        edited,
        INLINE_FRAMES.replace(
            ", signals = [{ name = \"a\", start_bit = 0, bit_length = 8 }] }",
            " }"
        )
    );
}

#[test]
fn a_mux_is_set_on_an_inline_frame() {
    let edited = edit(INLINE_FRAMES, mux(&["frame", "can", "0x100"], "m", 8, 8));
    assert_eq!(
        edited,
        INLINE_FRAMES.replace(
            "bit_length = 8 }] }",
            "bit_length = 8 }], mux = { name = \"m\", start_bit = 8, bit_length = 8 } }"
        )
    );
}

#[test]
fn a_key_is_deleted_from_an_inline_frame() {
    let edited = edit(
        INLINE_FRAMES,
        EditOp::DeleteAtPath {
            path: path(&["frame", "uds", "vin", "vendor_key"]),
            sort_parent_numeric: false,
        },
    );
    assert_eq!(
        edited,
        INLINE_FRAMES.replace("length = 17, vendor_key = \"kept\",", "length = 17,")
    );
}

#[test]
fn a_tunnel_is_set_on_and_removed_from_an_inline_frame() {
    let authored = "[meta]\nname = \"x\"\n[frame.can]\n0x602 = { length = 8 }\n";
    let edited = edit(authored, tunnel(isotp()));
    assert_eq!(
        edited,
        "[meta]\nname = \"x\"\n[frame.can]\n0x602 = { length = 8, tunnel = { protocol = \"iso_tp\", peer = \"0x612\" } }\n"
    );
    assert_eq!(edit(&edited, no_tunnel()), authored);
}

#[test]
fn an_absent_tunnel_removes_the_frames_tunnel_and_keeps_the_frame() {
    let with_tunnel = edit(ECU, tunnel(isotp()));
    let unset = serde_json::from_value(json!({ "op": "SetTunnel", "key": "0x602" })).unwrap();
    assert_eq!(edit(&with_tunnel, unset), ECU);
    assert_eq!(edit(ECU, no_tunnel()), ECU);

    let implied = "[meta]\nname = \"x\"\n\n[frame.can.0x602.tunnel]\nprotocol = \"iso_tp\"\npeer = \"0x612\"\n";
    let removed = edit(implied, no_tunnel());
    assert_eq!(removed, "[meta]\nname = \"x\"\n\n[frame.can.0x602]\n");
    assert_eq!(assert_clean(&removed).frames[0].key, "0x602");
}

#[test]
fn removing_a_tunnel_needs_its_frame() {
    assert_eq!(
        said(apply_edit("[meta]\nname = \"d\"\n", no_tunnel())),
        Err("frame '0x602' does not exist".to_string())
    );
}
