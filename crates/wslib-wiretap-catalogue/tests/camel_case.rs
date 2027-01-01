//! The JSON spellings 0.5.0 moved to camelCase are written that way and still
//! read in the snake_case a consumer may have stored or an older peer may send.

use serde_json::{Map, Value, json};
use wslib_wiretap_catalogue::edit::EditOp;
use wslib_wiretap_catalogue::{FrameTunnel, TunnelProtocol};

#[test]
fn a_tunnel_protocol_is_written_camel_case_and_read_in_either_case() {
    for (protocol, camel, snake) in [
        (TunnelProtocol::ModbusRtu, "modbusRtu", "modbus_rtu"),
        (TunnelProtocol::IsoTp, "isoTp", "iso_tp"),
    ] {
        assert_eq!(serde_json::to_value(protocol).unwrap(), camel);
        for spelling in [camel, snake] {
            let tunnel: FrameTunnel =
                serde_json::from_value(json!({ "protocol": spelling })).unwrap();
            assert_eq!(tunnel.protocol, protocol);
        }
    }
}

#[test]
fn a_framing_mode_in_its_json_spelling_is_written_in_the_files() {
    for spelling in ["modbusRtu", "modbus_rtu"] {
        let op = serde_json::from_value(json!({
            "op": "SetSerialConfig", "config": { "encoding": spelling }
        }))
        .unwrap();
        let text = wslib_wiretap_catalogue::edit::apply_edit("", op).unwrap();
        assert_eq!(text, "[meta.serial]\nencoding = \"modbus_rtu\"\n");
    }
}

/// Every renamed field, each set to something other than its default.
fn ops() -> Value {
    json!([
        {
            "op": "SetTable", "path": ["node", "BMS"], "value": { "notes": "x" },
            "managedKeys": ["device_address"], "replaceContents": true,
            "sortParentNumeric": true, "skipIfExists": true, "errorIfExists": true
        },
        {
            "op": "UpsertFrame", "protocol": "can", "key": "0x100", "value": {},
            "managedKeys": ["x"], "renameFrom": "0x0FF", "initialSignals": [{ "name": "a" }]
        },
        { "op": "UpsertArrayItem", "arrayPath": ["a", "b"], "value": {}, "sortKeys": ["start_bit"] },
        { "op": "RemoveArrayItem", "arrayPath": ["a", "b"], "index": 0, "removeIfEmpty": true },
        {
            "op": "RenameKey", "parentPath": ["node"], "old": "a", "new": "b",
            "setValue": { "x": 1 }, "managedKeys": ["y"], "sortNumeric": true,
            "updateTransmitterRefs": true, "errorIfExists": true
        },
        { "op": "DeleteAtPath", "path": ["a"], "sortParentNumeric": true },
        {
            "op": "UpsertSignal", "ownerPath": ["frame", "can", "0x100"],
            "signal": {
                "startBit": 8, "bitLength": 32, "byteOrder": "big", "wordOrder": "little"
            }
        },
        {
            "op": "SetFrame", "protocol": "can", "key": "0x100", "renameFrom": "0x0FF",
            "frame": {
                "intervalMs": 50, "mirrorOf": "0x200", "registerNumber": 7,
                "nodeAddress": 3, "registerType": "input"
            }
        },
        {
            "op": "SetMux", "ownerPath": ["frame", "can", "0x100"],
            "mux": { "startBit": 4, "bitLength": 4 }
        },
        { "op": "SetMeta", "meta": { "name": "d", "version": 1, "defaultFrame": "can" } },
        {
            "op": "SetCanConfig",
            "config": {
                "defaultByteOrder": "big", "defaultInterval": 100, "defaultExtended": true,
                "defaultFd": true, "frameIdMask": "7FF", "dataBitrate": 2000000,
                "fields": { "src": { "startByte": 1, "byteOrder": "little" } }
            }
        },
        {
            "op": "SetSerialConfig",
            "config": {
                "byteOrder": "big", "frameIdMask": 255, "headerLength": 2, "minFrameLength": 4,
                "checksum": {
                    "algorithm": "sum8", "startByte": -1, "byteLength": 2, "calcStartByte": 1,
                    "calcEndByte": -1, "xorOut": 1, "reflectIn": true, "reflectOut": true
                }
            }
        },
        {
            "op": "SetModbusConfig",
            "config": {
                "deviceAddress": 1, "registerBase": 1, "defaultInterval": 500,
                "defaultByteOrder": "big", "defaultWordOrder": "little"
            }
        },
        {
            "op": "SetDeviceBattery", "node": "a",
            "battery": {
                "chargedFromGrid": { "frame": "e", "signal": "G" },
                "chargedFromSolar": { "frame": "e", "signal": "S" }
            }
        },
        {
            "op": "SetDeviceModel", "node": "a", "name": "B", "renameFrom": "A",
            "model": { "identify": 1 }
        },
        { "op": "SetDeviceCommand", "node": "a", "name": "charge", "renameFrom": "discharge" },
        { "op": "SetDeviceLimits", "node": "a", "limits": { "writesPerRegisterPerDay": 30 } }
    ])
}

fn read(ops: Value) -> String {
    format!("{:?}", serde_json::from_value::<Vec<EditOp>>(ops))
}

fn snake(key: &str) -> String {
    key.chars()
        .flat_map(|c| {
            let lower = c.to_ascii_lowercase();
            (c.is_ascii_uppercase().then_some('_').into_iter()).chain([lower])
        })
        .collect()
}

fn snake_keys(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (snake(k), snake_keys(v)))
                .collect::<Map<_, _>>(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(snake_keys).collect()),
        other => other.clone(),
    }
}

/// The path to every camelCase key, through objects and arrays.
fn camel_paths(value: &Value, at: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                at.push(k.clone());
                if k.chars().any(|c| c.is_ascii_uppercase()) {
                    out.push(at.clone());
                }
                camel_paths(v, at, out);
                at.pop();
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                at.push(i.to_string());
                camel_paths(v, at, out);
                at.pop();
            }
        }
        _ => {}
    }
}

fn without(value: &Value, path: &[String]) -> Value {
    let mut value = value.clone();
    let (last, parent) = path.split_last().unwrap();
    let mut slot = &mut value;
    for seg in parent {
        slot = match slot {
            Value::Array(items) => &mut items[seg.parse::<usize>().unwrap()],
            other => &mut other[seg.as_str()],
        };
    }
    slot.as_object_mut().unwrap().remove(last);
    value
}

#[test]
fn every_edit_op_field_is_read_in_camel_case_and_in_its_old_snake_case() {
    let camel = ops();
    let read_camel = read(camel.clone());
    assert!(read_camel.starts_with("Ok("), "{read_camel}");
    assert_eq!(read(snake_keys(&camel)), read_camel);

    let mut paths = Vec::new();
    camel_paths(&camel, &mut Vec::new(), &mut paths);
    assert_eq!(paths.len(), 63);
    for path in paths {
        assert_ne!(
            read(without(&camel, &path)),
            read_camel,
            "{} is not read",
            path.join(".")
        );
    }
}
