//! What holds where an energy total is the only reference in the device.

use super::meters::FRAMES;
use super::*;

/// Each total's table and key, and where that is in the device.
const TOTALS: [(&str, &str, &str); 6] = [
    (
        "[node.product.device.battery]",
        "charged",
        "/battery/charged",
    ),
    (
        "[node.product.device.battery]",
        "discharged",
        "/battery/discharged",
    ),
    (
        "[node.product.device.battery]",
        "charged_from_grid",
        "/battery/charged_from_grid",
    ),
    (
        "[node.product.device.battery]",
        "charged_from_solar",
        "/battery/charged_from_solar",
    ),
    (
        "[node.product.device.solar_total]",
        "generated",
        "/solar_total/generated",
    ),
    (
        "[[ node.product.device.solar ]]",
        "generated",
        "/solar/0/generated",
    ),
];

/// A file for each total, which is signal A of `frame`, with its place.
fn files(protocol: &str, frame: &str) -> [(String, &'static str); 6] {
    TOTALS.map(|(table, key, place)| {
        let total = format!("{key} = {{ frame = \"{frame}\", signal = \"A\" }}");
        let text =
            format!("[node.product.device]\nprotocol = \"{protocol}\"\n{table}\n{total}\n{FRAMES}");
        (text, place)
    })
}

#[track_caller]
fn reads(text: &str, place: &str, frame: &str, signal: &str) {
    assert_eq!(
        device(text).pointer(place),
        Some(&json!({ "frame": frame, "signal": signal }))
    );
}

#[test]
fn every_total_follows_a_renamed_frame_and_signal() {
    for (text, place) in files("modbus", "out") {
        let rename = json!({
            "op": "SetFrame", "protocol": "modbus", "key": "new", "renameFrom": "out", "frame": {}
        });
        let signal = set_signal(&["frame", "modbus", "new"], 0, "New", 0);
        reads(&apply(&text, &[rename, signal]), place, "new", "New");
    }
}

#[test]
fn a_total_over_can_follows_a_mirror_and_a_mux_case() {
    let case = ["frame", "can", "0x100", "mux", "1"];
    for (spelt, after) in [("0x200", "0x200"), ("256", "0x101")] {
        for (text, place) in files("can", spelt) {
            let rename = json!({
                "op": "RenameKey", "parentPath": ["frame", "can"], "old": "0x100", "new": "0x101"
            });
            let text = apply(&text, &[set_signal(&case, 0, "New", 16), rename]);
            reads(&text, place, after, "New");
        }
    }
}

#[test]
fn what_would_change_the_signal_a_total_means_is_refused() {
    let hides = json!({
        "op": "UpsertSignal", "ownerPath": ["frame", "can", "0x200"],
        "signal": { "name": "A", "startBit": 40, "bitLength": 8 }
    });
    let again = json!({ "op": "AddFrame", "protocol": "can", "key": "0x0100", "frame": {} });
    for (protocol, frame, op, why) in [
        (
            "modbus",
            "out",
            set_signal(OUT, 1, "A", 16),
            "two signals called 'A'",
        ),
        ("can", "0x200", hides, "two signals called 'A'"),
        (
            "modbus",
            "out",
            rewrite(&[("B", 0), ("A", 16)]),
            "moved or renamed",
        ),
        ("can", "0x100", again, "in the file twice"),
    ] {
        for (text, place) in files(protocol, frame) {
            let refused = refused(&text, &op);
            assert!(refused.contains(why), "{place}: {refused}");
        }
    }
}

#[test]
fn a_total_keeps_the_protocol_it_is_in() {
    let to_can = json!({ "op": "SetDevice", "node": "product","device": { "protocol": "can" } });
    for (text, place) in files("modbus", "0x200") {
        let in_both = text.replace("modbus.out", "modbus.0x200");
        let why = refused(&in_both, &to_can);
        assert!(
            why.contains("take the reference out first"),
            "{place}: {why}"
        );
    }
}
