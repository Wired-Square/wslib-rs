use serde_json::{Value as Json, json};

use crate::edit::{EditOp, apply_edits};
use crate::migrate::migrate;
use crate::model::Protocol;
use crate::{Catalogue, DocumentError};

/// Two nodes with a register of each sort.
const FILE: &str = r#"[meta]
name = "x"

[meta.modbus]
device_address = 1 # the file's

[node.a] # the first
device_address = 1 # of a

[node.b]
device_address = 7

[frame.modbus.spelt]
register_number = 1
node_address = 1 # as a's

[frame.modbus.left_out]
register_number = 2

[frame.modbus.named]
register_number = 3
node = "a"

[frame.modbus.of_b]
register_number = 4
node_address = 7
"#;

fn set(node: &str, address: impl Into<Json>) -> Json {
    json!({ "op": "SetNodeAddress", "node": node, "address": address.into() })
}

fn rename(old: &str, new: &str) -> Json {
    json!({
        "op": "RenameKey", "parentPath": ["node"], "old": old, "new": new,
        "updateTransmitterRefs": true
    })
}

fn edited(text: &str, ops: &[Json]) -> Result<String, DocumentError> {
    let ops: Vec<EditOp> = ops
        .iter()
        .map(|op| serde_json::from_value(op.clone()).unwrap())
        .collect();
    apply_edits(text, &ops)
}

#[track_caller]
fn apply(text: &str, ops: &[Json]) -> String {
    edited(text, ops).unwrap()
}

#[track_caller]
fn refused(text: &str, op: Json) -> String {
    match edited(text, &[op]) {
        Err(DocumentError::Refused(why)) => why,
        other => panic!("{other:?}"),
    }
}

/// The address each register is read from.
fn read_from(text: &str) -> Vec<(String, u8)> {
    let frames = Catalogue::parse(text).unwrap().frames.into_iter();
    frames
        .filter(|f| f.protocol == Protocol::Modbus)
        .map(|f| (f.key, f.modbus_device_address.unwrap()))
        .collect()
}

fn address_of(text: &str, register: &str) -> u8 {
    let read = read_from(text);
    read.iter().find(|(key, _)| key == register).unwrap().1
}

#[test]
fn a_node_moves_with_its_registers_and_nothing_else_does() {
    let moved = apply(FILE, &[set("a", 5)]);
    let wanted = FILE
        .replace("device_address = 1 # of a", "device_address = 5 # of a")
        .replace("node_address = 1 # as a's", "node_address = 5 # as a's")
        .replace(
            "register_number = 2\n",
            "register_number = 2\nnode_address = 5\n",
        )
        .replace("node = \"a\"\n", "node = \"a\"\nnode_address = 5\n");
    assert_eq!(moved, wanted);
    for (register, address) in [("spelt", 5), ("left_out", 5), ("named", 5), ("of_b", 7)] {
        assert_eq!(address_of(&moved, register), address);
    }
    assert_eq!(read_from(&apply(&moved, &[set("a", 1)])), read_from(FILE));
}

#[test]
fn inline_tables_are_edited_in_place() {
    let text = "node = { a = { device_address = 1 } }\n\
                frame = { modbus = { x = { register_number = 1 }, y = { register_number = 2, node_address = 3 } } }\n";
    assert_eq!(
        apply(text, &[set("a", 5)]),
        "node = { a = { device_address = 5 } }\n\
         frame = { modbus = { x = { register_number = 1, node_address = 5 }, y = { register_number = 2, node_address = 3 } } }\n"
    );
}

#[test]
fn an_address_the_node_has_already_changes_nothing() {
    assert_eq!(apply(FILE, &[set("a", 1)]), FILE);
}

#[test]
fn another_nodes_address_is_refused() {
    assert_eq!(
        refused(FILE, set("a", 7)),
        "node 'b' already has device address 7"
    );
    let of_file = FILE.replace("device_address = 1 # of a\n", "");
    assert_eq!(
        refused(&of_file, set("b", 1)),
        "node 'a' already has device address 1"
    );
    let described = of_file.replace("node = \"a\"\n", "") + "[node.a.device]\n";
    assert!(refused(&described, set("b", 1)).starts_with("node 'a' already has"));
    let can_peer = of_file.replace("node = \"a\"\n", "") + "[frame.can.0x100]\n";
    apply(&can_peer, &[set("b", 1)]);
}

#[test]
fn a_node_that_had_none_gets_it_with_the_registers_that_name_it() {
    let none = FILE.replace("device_address = 1 # of a\n", "");
    let given = apply(&none, &[set("a", 5)]);
    assert!(given.contains("[node.a] # the first\ndevice_address = 5\n"));
    for (register, address) in [("spelt", 1), ("left_out", 1), ("named", 5), ("of_b", 7)] {
        assert_eq!(address_of(&given, register), address);
    }
}

#[test]
fn clearing_takes_it_off_the_node_alone() {
    let wanted = FILE.replace("device_address = 7\n", "");
    for op in [
        set("b", Json::Null),
        json!({ "op": "SetNodeAddress", "node": "b" }),
    ] {
        assert_eq!(apply(FILE, &[op]), wanted);
    }
    assert_eq!(read_from(&wanted), read_from(FILE));
}

#[test]
fn address_0_and_the_reserved_ones_are_taken_as_a_registers_are() {
    for address in [0, 247, 248, 255] {
        let set = apply(FILE, &[set("a", address)]);
        assert_eq!(address_of(&set, "spelt"), address);
    }
    for outside in [json!(-1), json!(256)] {
        assert!(serde_json::from_value::<EditOp>(set("a", outside)).is_err());
    }
}

#[test]
fn a_register_whose_owner_can_not_be_told_refuses_the_move() {
    let shared = FILE.replace("device_address = 7", "device_address = 1");
    let why = refused(&shared, set("a", 5));
    assert!(why.contains("nodes 'a' and 'b' both have"), "{why}");

    let apart = FILE.replace("node = \"a\"", "node = \"a\"\nnode_address = 9");
    assert_eq!(
        refused(&apart, set("a", 5)),
        "register 'named' names node 'a', whose device address is 1, but is read from 9; correct one of them first"
    );
    let corrected = apply(&apart, &[set("a", 9)]);
    assert_eq!(address_of(&corrected, "named"), 9);
}

#[test]
fn an_address_that_can_not_be_read_is_repaired_on_the_node_alone() {
    for address in ["300", "-1", "\"7\"", "7.0"] {
        let broken = FILE.replace("= 1 # of a", &format!("= {address} # of a"));
        let repaired = apply(&broken, &[set("a", 5)]);
        assert_eq!(repaired, FILE.replace("= 1 # of a", "= 5 # of a"));
        assert_eq!(read_from(&repaired), read_from(FILE));
        assert_eq!(
            refused(&broken, set("a", 7)),
            "node 'b' already has device address 7"
        );
        let cleared = apply(&broken, &[set("a", Json::Null)]);
        assert_eq!(read_from(&cleared), read_from(FILE));
    }
}

#[test]
fn no_register_moves_while_an_address_can_not_be_read() {
    let of_file = FILE.replace("= 1 # the file's", "= 300 # the file's");
    assert_eq!(
        refused(&of_file, set("a", 5)),
        "[meta.modbus] device_address can't be read: 300; correct it first"
    );
    let of_register = FILE.replace("= 1 # as a's", "= \"1\" # as a's");
    assert_eq!(
        refused(&of_register, set("a", 5)),
        "the node_address of register 'spelt' can't be read: \"1\"; correct it first"
    );
    let both = of_file.replace("= 1 # of a", "= 300 # of a");
    assert_eq!(
        apply(&both, &[set("a", 5)]),
        of_file.replace("= 1 # of a", "= 5 # of a")
    );
}

#[test]
fn a_node_whose_address_can_not_be_read_is_not_taken_to_have_the_files() {
    let broken = FILE.replace("= 1 # of a", "= 300 # of a");
    assert!(apply(&broken, &[set("b", 1)]).contains("[node.b]\ndevice_address = 1\n"));
}

#[test]
fn it_works_before_or_after_a_rename_by_the_name_at_that_point() {
    let before = apply(FILE, &[set("a", 5), rename("a", "z")]);
    let after = apply(FILE, &[rename("a", "z"), set("z", 5)]);
    assert_eq!(before, after);
    assert!(before.contains("[node.z] # the first\ndevice_address = 5"));
    assert!(
        before.contains("node = \"z\"\nnode_address = 5\n"),
        "{before}"
    );
    assert_eq!(address_of(&before, "named"), 5);

    for (ops, gone) in [
        ([set("z", 5), rename("a", "z")], "z"),
        ([rename("a", "z"), set("a", 5)], "a"),
    ] {
        assert!(matches!(edited(FILE, &ops), Err(DocumentError::NoNode(node)) if node == gone));
    }
}

#[test]
fn a_register_follows_its_nodes_rename_in_an_inline_table_too() {
    let text = "node = { a = { device_address = 1 } }\n\
                frame = { modbus = { x = { register_number = 1, node = \"a\" } } }\n";
    let wanted = "node = { z = { device_address = 5 } }\n\
                  frame = { modbus = { x = { register_number = 1, node = \"z\", node_address = 5 } } }\n";
    for ops in [
        [set("a", 5), rename("\"a\"", "\"z\"")],
        [rename("a", "z"), set("z", 5)],
    ] {
        let after = apply(text, &ops);
        assert_eq!(after.replace("  ", " "), wanted);
    }
}

#[test]
fn a_node_the_text_lacks_is_refused_and_never_made() {
    let text = "[meta]\nname = \"x\"\n[meta.modbus]\ndevice_address = 3\n[frame.modbus.1]\nregister_number = 1\n";
    let made_up = Catalogue::parse(text).unwrap().nodes[0].name.clone();
    assert_eq!(made_up, "Slave 3");
    for op in [
        set(&made_up, 5),
        set(&made_up, Json::Null),
        json!({ "op": "SetDevice", "node": made_up, "device": { "kind": "meter" } }),
        json!({ "op": "RemoveDeviceCommand", "node": made_up, "name": "charge" }),
        json!({ "op": "SetDeviceBattery", "node": made_up }),
    ] {
        let error = edited(text, &[op]).unwrap_err();
        assert_eq!(error.to_string(), "no [node.Slave 3] is declared");
        assert!(matches!(error, DocumentError::NoNode(node) if node == made_up));
    }
    let written = migrate(text).unwrap().toml;
    let moved = apply(&written, &[set(&made_up, 5)]);
    assert_eq!(address_of(&moved, "1"), 5);
}

#[test]
fn a_node_that_is_no_table_is_refused() {
    assert_eq!(
        refused("node = { a = 1 }", set("a", 5)),
        "'node.a' is not a table"
    );
}
