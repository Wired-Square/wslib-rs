//! What holds in each of several described nodes.

use super::*;
use crate::Catalogue;
use crate::device::DeviceProtocol;

const PAIR: &str = r#"[node.a]
device_address = 1

[node.a.device]
identify = { frame = "one", signal = "A" }

[node.b]
device_address = 1

[node.b.device]
solar = [{ power = { frame = "one", signal = "A" } }]
meter = [{ imported = { frame = "two", signal = "B" } }]

[node.plain.device]
kind = "meter"

[frame.modbus.one]
register_number = 1
node_address = 1
signals = [{ name = "A", start_bit = 0, bit_length = 16 }]

[frame.modbus.two]
register_number = 2
node_address = 1
signals = [{ name = "B", start_bit = 0, bit_length = 16 }]
"#;

#[test]
fn a_renamed_frame_and_signal_are_followed_in_every_node() {
    let frame = json!({
        "op": "RenameKey", "parentPath": ["frame", "modbus"], "old": "one", "new": "new"
    });
    let signal = set_signal(&["frame", "modbus", "new"], 0, "New", 0);
    assert_eq!(
        apply(PAIR, &[frame, signal]),
        PAIR.replace("one", "new").replace("\"A\"", "\"New\"")
    );
}

#[test]
fn a_node_renamed_keeps_its_references_and_they_still_follow() {
    let node = json!({ "op": "RenameKey", "parentPath": ["node"], "old": "b", "new": "c" });
    let frame = json!({
        "op": "RenameKey", "parentPath": ["frame", "modbus"], "old": "two", "new": "new"
    });
    let wanted = apply(PAIR, &[node.clone(), frame.clone()]);
    assert_eq!(apply(PAIR, &[frame, node]), wanted);
    let root: toml::Value = toml::from_str(&wanted).unwrap();
    let meter = &root["node"]["c"]["device"]["meter"][0]["imported"];
    assert_eq!(meter["frame"].as_str(), Some("new"));
}

#[test]
fn a_node_renamed_keeps_the_comment_on_each_frame_that_names_it() {
    let text = r#"[node.a]

[frame.can.0x100]
transmitter = "a" # who sends it
tunnel = { protocol = "isotp", node = "a" } # who decodes it

[frame.modbus.one]
register_number = 1
node = "a" # by name

[frame.uds.speed]
node = "a" # who answers
"#;
    let node = json!({
        "op": "RenameKey", "parentPath": ["node"], "old": "a", "new": "b",
        "updateTransmitterRefs": true
    });
    let wanted = text.replace("node.a", "node.b").replace("\"a\"", "\"b\"");
    assert_eq!(apply(text, &[node]), wanted);
}

#[test]
fn a_node_is_never_renamed_over_another() {
    let over = json!({ "op": "RenameKey", "parentPath": ["node"], "old": "b", "new": "a" });
    assert_eq!(refused(PAIR, &over), "'a' already exists");
}

#[test]
fn a_refusal_names_the_node_whose_reference_it_would_change() {
    let second = |frame: &str, name: &str| {
        json!({
            "op": "UpsertSignal", "ownerPath": ["frame", "modbus", frame],
            "signal": { "name": name, "startBit": 16, "bitLength": 16 }
        })
    };
    let why = refused(PAIR, &second("two", "B"));
    assert!(why.contains("[node.b.device] refers"), "{why}");
    let why = refused(PAIR, &second("one", "A"));
    assert!(why.contains("[node.a.device] refers"), "{why}");
}

#[test]
fn the_protocol_is_written_in_each_node_whose_references_need_it() {
    let text = PAIR.replace("device_address = 1\n\n", "\n");
    let add = json!({ "op": "AddFrame", "protocol": "can", "key": "0x1", "frame": {} });
    let after = apply(&text, std::slice::from_ref(&add));
    assert_eq!(after.matches("protocol = \"modbus\"").count(), 2);
    let catalogue = Catalogue::parse(&after).unwrap();
    for node in ["a", "b"] {
        assert_eq!(catalogue.device_protocol(node), Ok(DeviceProtocol::Modbus));
    }
    assert!(catalogue.device_protocol("plain").is_err());
    let owned = apply(PAIR, &[add]);
    assert!(!owned.contains("protocol"), "its own registers say it");
}

#[test]
fn an_address_that_takes_a_nodes_only_registers_away_writes_its_protocol() {
    let text = PAIR.replace(
        "[node.b]\ndevice_address = 1",
        "[node.b]\ndevice_address = 2",
    ) + "[frame.can.0x1]\n";
    let clear = json!({ "op": "SetNodeAddress", "node": "a" });
    let after = apply(&text, &[clear]);
    let catalogue = Catalogue::parse(&after).unwrap();
    assert_eq!(catalogue.device_protocol("a"), Ok(DeviceProtocol::Modbus));
}
