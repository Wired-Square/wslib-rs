//! What holds where a meter's are the only references in the device.

use super::*;

const READINGS: [&str; 6] = [
    "power",
    "imported",
    "exported",
    "voltage",
    "current",
    "frequency",
];

pub(super) const FRAMES: &str = r#"
[frame.modbus.out]
register_number = 100
signals = [{ name = "A", start_bit = 0, bit_length = 16 }, { name = "B", start_bit = 16, bit_length = 16 }]

[frame.can.0x100.mux]
name = "Page"
start_bit = 0
bit_length = 8

[frame.can.0x100.mux.1]
signals = [{ name = "A", start_bit = 16, bit_length = 16 }]

[frame.can.0x200]
mirror_of = "0x100"
"#;

/// A file whose second meter's `reading` is signal A of `frame`.
fn file(protocol: &str, reading: &str, frame: &str) -> String {
    format!(
        "[node.product.device]\nprotocol = \"{protocol}\"\n[[ node.product.device.meter ]]\nname = \"Grid\"\n\n\
         [[ node.product.device.meter ]]\nname = \"Shed\"\n{reading} = {{ frame = \"{frame}\", signal = \"A\" }}\n{FRAMES}"
    )
}

#[track_caller]
fn reads(text: &str, reading: &str, frame: &str, signal: &str) {
    assert_eq!(
        device(text)["meter"][1],
        json!({ "name": "Shed", reading: { "frame": frame, "signal": signal } })
    );
}

#[test]
fn every_reading_follows_a_renamed_frame_and_signal() {
    for reading in READINGS {
        let text = file("modbus", reading, "out");
        let rename = json!({
            "op": "SetFrame", "protocol": "modbus", "key": "new", "renameFrom": "out", "frame": {}
        });
        let signal = set_signal(&["frame", "modbus", "new"], 0, "New", 0);
        reads(&apply(&text, &[rename, signal]), reading, "new", "New");
    }
}

#[test]
fn a_reading_over_can_follows_a_mirror_and_a_mux_case() {
    let case = ["frame", "can", "0x100", "mux", "1"];
    for (spelt, after) in [("0x200", "0x200"), ("256", "0x101")] {
        let rename = json!({
            "op": "RenameKey", "parentPath": ["frame", "can"], "old": "0x100", "new": "0x101"
        });
        let text = apply(
            &file("can", "power", spelt),
            &[set_signal(&case, 0, "New", 16), rename],
        );
        reads(&text, "power", after, "New");
    }
}

#[test]
fn a_name_only_a_meter_uses_is_refused_on_a_second_signal() {
    let second = refused(
        &file("modbus", "imported", "out"),
        &set_signal(OUT, 1, "A", 16),
    );
    assert!(second.contains("two signals called 'A'"), "{second}");

    let muxed = json!({
        "op": "UpsertSignal", "ownerPath": ["frame", "can", "0x200"],
        "signal": { "name": "A", "startBit": 40, "bitLength": 8 }
    });
    let second = refused(&file("can", "imported", "0x200"), &muxed);
    assert!(second.contains("two signals called 'A'"), "{second}");
}

#[test]
fn a_rewrite_that_may_have_moved_or_renamed_a_meters_signal_is_refused() {
    let why = refused(
        &file("modbus", "exported", "out"),
        &rewrite(&[("B", 0), ("A", 16)]),
    );
    assert!(why.contains("moved or renamed"), "{why}");
}

#[test]
fn a_frame_only_a_meter_uses_is_not_put_in_the_file_twice() {
    let add = json!({ "op": "AddFrame", "protocol": "can", "key": "0x0100", "frame": {} });
    let why = refused(&file("can", "power", "0x100"), &add);
    assert!(why.contains("in the file twice"), "{why}");
}

#[test]
fn a_meters_references_keep_the_protocol_they_are_in() {
    let in_both = file("modbus", "power", "0x200").replace("modbus.out", "modbus.0x200");
    let to_can = json!({ "op": "SetDevice", "node": "product","device": { "protocol": "can" } });
    assert!(refused(&in_both, &to_can).contains("take the reference out first"));

    let text = file("modbus", "power", "out");
    let (only_modbus, _) = text.split_once("[frame.can").unwrap();
    let undecided = only_modbus.replace("protocol = \"modbus\"\n", "");
    let add = json!({ "op": "AddFrame", "protocol": "can", "key": "0x1", "frame": {} });
    assert_eq!(device(&apply(&undecided, &[add]))["protocol"], "modbus");
}
