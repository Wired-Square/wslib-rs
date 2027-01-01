use serde_json::{Value as Json, json};

use crate::DocumentError;
use crate::edit::{EditOp, apply_edits};
use crate::validate::validate;

mod can;
mod energy;
mod meters;
mod nodes;

const FILE: &str = r#"[meta]
name = "x"

[node.product.device]
protocol = "modbus"

[node.product.device.identify]
frame = "out" # who
signal = "A"

[node.product.device.battery]
level = { frame = "out", signal = "A" }

[node.product.device.battery.power]
frame = "other"
signal = "A"

[node.product.device.battery.charged]
frame = "out"
signal = "B"

[node.product.device.solar_total]
generated = { frame = "out", signal = "A" }

[[ node.product.device.solar ]]
power = { frame = "out", signal = "A" }
generated = { frame = "other", signal = "B" }

[[ node.product.device.meter ]]
name = "Grid"
power = { frame = "out", signal = "A" }

[node.product.device.meter.imported]
frame = "other"
signal = "B"

[node.product.device.capability]
rated = { frame = "out", signal = "B" }
max_charge = { frame = "other", signal = "B" }
max_discharge = 5

[node.product.device.command.charge]
step = [{ frame = "out", write = [{ signal = "A", value = 1 }, { signal = "B", value = 1 }] }, { frame = "other", write = [{ signal = "A", value = 1 }] }]

[[ node.product.device.command.preserve.step ]]
frame = "out"

[[ node.product.device.command.preserve.step.write ]]
signal = "A" # one
value = 1

[frame.modbus.out]
register_number = 100

[[ frame.modbus.out.signals ]]
name = "A"
start_bit = 0
bit_length = 16

[[ frame.modbus.out.signals ]]
name = "B"
start_bit = 16
bit_length = 16

[frame.modbus.other]
register_number = 200
signals = [{ name = "A", start_bit = 0, bit_length = 16 }, { name = "B", start_bit = 16, bit_length = 16 }]

[frame.can.0x100]
[[ frame.can.0x100.signals ]]
name = "A"
start_bit = 0
bit_length = 8
"#;

const INLINE: &str = r#"node = { product = { device = { protocol = "modbus", identify = { frame = "out", signal = "A" }, battery = { level = { frame = "out", signal = "A" }, power = { frame = "other", signal = "A" }, charged = { frame = "out", signal = "B" } }, solar_total = { generated = { frame = "out", signal = "A" } }, solar = [{ power = { frame = "out", signal = "A" }, generated = { frame = "other", signal = "B" } }], meter = [{ name = "Grid", power = { frame = "out", signal = "A" }, imported = { frame = "other", signal = "B" } }], capability = { rated = { frame = "out", signal = "B" }, max_charge = { frame = "other", signal = "B" }, max_discharge = 5 }, command = { charge = { step = [{ frame = "out", write = [{ signal = "A", value = 1 }, { signal = "B", value = 1 }] }, { frame = "other", write = [{ signal = "A", value = 1 }] }] }, preserve = { step = [{ frame = "out", write = [{ signal = "A", value = 1 }] }] } } } } }
frame = { modbus = { out = { register_number = 100, signals = [{ name = "A", start_bit = 0, bit_length = 16 }, { name = "B", start_bit = 16, bit_length = 16 }] }, other = { register_number = 200, signals = [{ name = "A", start_bit = 0, bit_length = 16 }, { name = "B", start_bit = 16, bit_length = 16 }] } } }
"#;

#[track_caller]
fn apply(text: &str, ops: &[Json]) -> String {
    let ops: Vec<EditOp> = ops
        .iter()
        .map(|op| serde_json::from_value(op.clone()).unwrap())
        .collect();
    apply_edits(text, &ops).unwrap()
}

/// Why `op` is refused.
#[track_caller]
fn refused(text: &str, op: &Json) -> String {
    let op: EditOp = serde_json::from_value(op.clone()).unwrap();
    match apply_edits(text, &[op]) {
        Err(DocumentError::Refused(reason)) => reason,
        other => panic!("{other:?}"),
    }
}

/// `[node.product.device]` alone, as JSON.
#[track_caller]
fn device(text: &str) -> Json {
    let root: toml::Value = toml::from_str(text).unwrap();
    serde_json::to_value(&root["node"]["product"]["device"]).unwrap()
}

/// `[node.product.device]` with every reference to `frame` and `signal` moved to the new two.
fn moved(text: &str, from: (&str, &str), to: (&str, &str)) -> Json {
    fn walk(value: &mut Json, from: (&str, &str), to: (&str, &str)) {
        if value["frame"] == from.0 {
            value["frame"] = to.0.into();
            if value["signal"] == from.1 {
                value["signal"] = to.1.into();
            }
            let writes = value.get_mut("write").and_then(Json::as_array_mut);
            for write in writes.into_iter().flatten() {
                if write["signal"] == from.1 {
                    write["signal"] = to.1.into();
                }
            }
            return;
        }
        match value {
            Json::Object(map) => map.values_mut().for_each(|v| walk(v, from, to)),
            Json::Array(items) => items.iter_mut().for_each(|v| walk(v, from, to)),
            _ => {}
        }
    }
    let mut device = device(text);
    walk(&mut device, from, to);
    device
}

#[track_caller]
fn follows(ops: &[Json], from: (&str, &str), to: (&str, &str)) {
    for text in [FILE, INLINE] {
        let after = apply(text, ops);
        assert_eq!(device(&after), moved(text, from, to), "{after}");
    }
}

#[track_caller]
fn stays(ops: &[Json]) {
    follows(ops, ("out", "A"), ("out", "A"));
}

fn signals(names: [&str; 2]) -> Json {
    json!([
        { "name": names[0], "start_bit": 0, "bit_length": 16 },
        { "name": names[1], "start_bit": 16, "bit_length": 16 },
    ])
}

fn set_signal(owner: &[&str], index: usize, name: &str, start_bit: u32) -> Json {
    json!({
        "op": "UpsertSignal", "ownerPath": owner, "index": index,
        "signal": { "name": name, "startBit": start_bit, "bitLength": 16 }
    })
}

const OUT: &[&str] = &["frame", "modbus", "out"];

#[test]
fn every_op_that_renames_a_modbus_frame_takes_its_references_along() {
    for op in [
        json!({
            "op": "SetFrame", "protocol": "modbus", "key": " new ", "renameFrom": "out",
            "frame": { "registerNumber": 100 }
        }),
        json!({
            "op": "UpsertFrame", "protocol": "modbus", "key": "\"new\"", "renameFrom": "\"out\"",
            "value": {}
        }),
        json!({ "op": "RenameKey", "parentPath": ["frame", "modbus"], "old": "out", "new": "new" }),
        json!({
            "op": "RenameKey", "parentPath": ["\"frame\"", "\"modbus\""],
            "old": "\"out\"", "new": "\"new\""
        }),
    ] {
        follows(&[op], ("out", "A"), ("new", "A"));
    }
}

#[test]
fn every_op_that_renames_a_modbus_signal_takes_its_references_along() {
    let item = |value: Json| {
        json!({
            "op": "UpsertArrayItem", "arrayPath": ["frame", "modbus", "\"out\"", "signals"],
            "index": 0, "value": value
        })
    };
    let whole = json!({ "signals": signals(["New", "B"]) });
    for op in [
        set_signal(OUT, 0, "New", 0),
        set_signal(&["frame", "modbus", "\"out\""], 0, "New", 48),
        item(json!({ "name": "New", "start_bit": 32, "bit_length": 8 })),
        json!({ "op": "SetTable", "path": OUT, "value": whole }),
        json!({
            "op": "SetTable", "path": ["frame", "modbus"], "value": { "out": whole }
        }),
        json!({ "op": "UpsertFrame", "protocol": "modbus", "key": "out", "value": whole }),
        json!({
            "op": "RenameKey", "parentPath": ["frame", "modbus"], "old": "out", "new": "out",
            "setValue": whole
        }),
    ] {
        follows(&[op], ("out", "A"), ("out", "New"));
    }
    let both = json!({
        "op": "UpsertFrame", "protocol": "modbus", "key": "new", "renameFrom": "out",
        "value": whole
    });
    follows(&[both], ("out", "A"), ("new", "New"));
}

#[test]
fn a_reference_keeps_its_comment_and_layout() {
    let text = apply(FILE, &[set_signal(OUT, 0, "New", 0)]);
    let wanted = FILE
        .replacen(
            "frame = \"out\" # who\nsignal = \"A\"",
            "frame = \"out\" # who\nsignal = \"New\"",
            1,
        )
        .replace(
            "frame = \"out\", signal = \"A\"",
            "frame = \"out\", signal = \"New\"",
        )
        .replacen(
            "write = [{ signal = \"A\"",
            "write = [{ signal = \"New\"",
            1,
        )
        .replace("signal = \"A\" # one", "signal = \"New\" # one")
        .replacen("name = \"A\"", "name = \"New\"", 1);
    assert_eq!(text, wanted);
}

#[test]
fn the_signal_a_frames_own_keys_make_is_renamed_by_its_name_or_its_frames_key() {
    let file = |keys: &str| {
        format!(
            "[node.product.device.identify]\nframe = \"code\"\nsignal = \"code\"\n[frame.modbus.code]\nregister_number = 1\n{keys}"
        )
    };
    let identify = |text: &str, op: Json| device(&apply(text, &[op]))["identify"].clone();

    let rename =
        json!({ "op": "RenameKey", "parentPath": ["frame", "modbus"], "old": "code", "new": "id" });
    assert_eq!(
        identify(&file("unit = \"W\"\n"), rename.clone()),
        json!({ "frame": "id", "signal": "id" })
    );
    assert_eq!(
        identify(&file("name = \"code\"\n"), rename),
        json!({ "frame": "id", "signal": "code" })
    );
    let name = json!({
        "op": "SetTable", "path": ["frame", "modbus", "code"], "value": { "name": "Model" }
    });
    assert_eq!(
        identify(&file("unit = \"W\"\n"), name),
        json!({ "frame": "code", "signal": "Model" })
    );
    let listed = set_signal(&["frame", "modbus", "code"], 0, "Model", 0);
    assert_eq!(
        identify(&file("unit = \"W\"\n"), listed),
        json!({ "frame": "code", "signal": "Model" })
    );
}

#[test]
fn a_numeric_key_is_matched_as_it_is_spelt() {
    let text = "[node.product.device.identify]\nframe = \"16\"\nsignal = \"A\"\n[node.product.device.battery]\nlevel = { frame = \"0x10\", signal = \"A\" }\n[frame.modbus.0x10]\nlength = 1\n";
    let rename =
        json!({ "op": "RenameKey", "parentPath": ["frame", "modbus"], "old": "0x10", "new": "17" });
    let device = device(&apply(text, &[rename]));
    assert_eq!(device["identify"]["frame"], "16");
    assert_eq!(device["battery"]["level"]["frame"], "17");
}

#[test]
fn a_file_with_a_used_name_twice_can_still_be_edited_and_put_right() {
    let twice = FILE.replacen("name = \"B\"", "name = \"A\"", 1).replacen(
        "[frame.modbus.other]",
        "[[ frame.modbus.out.signals ]]\nname = \"C\"\nstart_bit = 32\nbit_length = 16\n\n[frame.modbus.other]",
        1,
    );
    let remove = |index: usize| {
        json!({
            "op": "RemoveArrayItem", "arrayPath": ["frame", "modbus", "out", "signals"],
            "index": index
        })
    };
    for op in [
        set_signal(OUT, 0, "New", 0),
        set_signal(OUT, 1, "New", 16),
        remove(0),
        remove(1),
        set_signal(OUT, 2, "New", 32),
        json!({
            "op": "SetFrame", "protocol": "modbus", "key": "out",
            "frame": { "registerNumber": 101 }
        }),
    ] {
        assert_eq!(device(&apply(&twice, &[op])), device(&twice));
    }
    refused(&twice, &set_signal(OUT, 2, "A", 32));
}

#[test]
fn a_used_name_is_refused_on_a_second_signal() {
    let whole = json!({ "signals": signals(["B", "B"]) });
    let added = json!({
        "op": "UpsertSignal", "ownerPath": OUT,
        "signal": { "name": "B", "startBit": 32, "bitLength": 16 }
    });
    let item = json!({
        "op": "UpsertArrayItem", "arrayPath": ["frame", "modbus", "out", "signals"],
        "value": { "name": "B", "start_bit": 32, "bit_length": 16 }
    });
    for op in [
        set_signal(OUT, 0, "B", 0),
        set_signal(OUT, 0, "B", 48),
        added,
        item,
        json!({ "op": "SetTable", "path": OUT, "value": whole }),
        json!({ "op": "UpsertFrame", "protocol": "modbus", "key": "out", "value": whole }),
        json!({
            "op": "UpsertFrame", "protocol": "modbus", "key": "new", "renameFrom": "out",
            "value": whole
        }),
        json!({
            "op": "RenameKey", "parentPath": ["frame", "modbus"], "old": "out", "new": "out",
            "setValue": whole
        }),
    ] {
        let frame = if op["key"] == "new" { "new" } else { "out" };
        for text in [FILE, INLINE] {
            assert_eq!(
                refused(text, &op),
                format!(
                    "frame '{frame}' would have two signals called 'B', and [node.product.device] refers to one of them; rename one to something else first"
                )
            );
        }
    }
}

#[test]
fn a_name_the_device_does_not_use_may_be_on_two_signals() {
    let unused = FILE.replace("signal = \"B\"", "signal = \"A\"");
    apply(
        &unused,
        &[json!({
            "op": "UpsertSignal", "ownerPath": OUT,
            "signal": { "name": "B", "startBit": 32, "bitLength": 16 }
        })],
    );
}

#[test]
fn a_name_that_is_gone_can_be_added_again_but_not_given_to_another_signal() {
    let gone = apply(
        FILE,
        &[json!({
            "op": "RemoveArrayItem", "arrayPath": ["frame", "modbus", "out", "signals"], "index": 1
        })],
    );
    let added = json!({
        "op": "UpsertSignal", "ownerPath": OUT,
        "signal": { "name": "B", "startBit": 32, "bitLength": 16 }
    });
    assert_eq!(device(&apply(&gone, &[added])), device(FILE));
    assert_eq!(
        refused(&gone, &set_signal(OUT, 0, "B", 0)),
        "[node.product.device] refers to a signal 'B' of frame 'out', which no signal was called; to rename 'A' to that, point [node.product.device] at 'A' first, and the reference follows"
    );

    let deleted = apply(FILE, &[json!({ "op": "DeleteAtPath", "path": OUT })]);
    let rename = json!({
        "op": "RenameKey", "parentPath": ["frame", "modbus"], "old": "other", "new": "out"
    });
    assert_eq!(
        refused(&deleted, &rename),
        "[node.product.device] refers to a frame 'out', which no frame was called; to rename 'other' to that, point [node.product.device] at 'other' first, and the reference follows"
    );
}

#[test]
fn a_rename_to_what_the_device_says_works_once_it_says_the_present_name() {
    let file = r#"[node.product.device.identify]
frame = "status"
signal = "Mode"

[node.product.device.model]
S = { identify = "Small" }

[frame.modbus.stat]
register_number = 1
signals = [{ name = "Mod", start_bit = 0, bit_length = 16, format = "enum", enum = { 1 = "Smal" } }]
"#;
    let point = |frame: &str, signal: &str| json!({ "op": "SetDeviceIdentify", "node": "product","identify": { "frame": frame, "signal": signal } });
    let frame = json!({
        "op": "RenameKey", "parentPath": ["frame", "modbus"], "old": "stat", "new": "status"
    });
    let signal = |name: &str, label: &str| {
        json!({
            "op": "UpsertSignal", "ownerPath": ["frame", "modbus", "status"], "index": 0,
            "signal": {
                "name": name, "startBit": 0, "bitLength": 16, "format": "enum",
                "enum": { "1": label }
            }
        })
    };

    let named = file.replace("name = \"Mod\"", "name = \"Mode\"");
    assert!(refused(&named, &frame).contains("point [node.product.device] at 'stat' first"));
    let named = apply(&named, &[point("stat", "Mode"), frame]);
    assert_eq!(device(&named)["identify"]["frame"], "status");

    let labelled = signal("Mode", "Small");
    assert_eq!(
        refused(&named, &labelled),
        "[node.product.device] uses the label 'Small' of signal 'Mode' of frame 'status', which no number had; to rename 'Smal' to that, point [node.product.device] at 'Smal' first, and the reference follows"
    );
    let present = json!({ "op": "SetDeviceModel", "node": "product","name": "S", "model": { "identify": "Smal" } });
    let labelled = apply(&named, &[present, labelled]);
    assert_eq!(validate(&labelled).len(), 1, "only the missing [meta]");
    assert_eq!(device(&labelled), device(file));

    let misnamed = labelled.replace("name = \"Mode\"", "name = \"Mod\"");
    let renamed = signal("Mode", "Small");
    assert!(refused(&misnamed, &renamed).contains("point [node.product.device] at 'Mod' first"));
    let renamed = apply(&misnamed, &[point("status", "Mod"), renamed]);
    assert_eq!(renamed, labelled);
}

/// A rewrite of all of a frame's signals, each a name and its first bit.
fn rewrite(signals: &[(&str, u32)]) -> Json {
    let signals: Vec<_> = signals
        .iter()
        .map(|(name, bit)| json!({ "name": name, "start_bit": bit, "bit_length": 16, "writable": true }))
        .collect();
    json!({ "op": "SetTable", "path": OUT, "value": { "signals": signals } })
}

#[test]
fn a_whole_rewrite_that_may_have_moved_or_renamed_a_used_signal_is_refused() {
    let overlaid = apply(
        FILE,
        &[json!({
            "op": "UpsertSignal", "ownerPath": OUT,
            "signal": { "name": "C", "startBit": 0, "bitLength": 16 }
        })],
    );
    for (text, name, signals) in [
        (FILE, "A", &[("N", 0), ("A", 16), ("B", 32), ("C", 48)][..]),
        (FILE, "A", &[("N", 0), ("A", 48), ("B", 16)]),
        (FILE, "A", &[("B", 0), ("A", 16)]),
        (FILE, "A", &[("A", 16), ("B", 32)]),
        (FILE, "A", &[("A", 8), ("B", 32)]),
        (FILE, "B", &[("B", 0)]),
        (&overlaid, "B", &[("A", 0), ("B", 0)]),
        (&overlaid, "B", &[("A", 0), ("B", 0), ("D", 16)]),
        (&overlaid, "B", &[("A", 0), ("C", 0), ("B", 0)]),
    ] {
        assert_eq!(
            refused(text, &rewrite(signals)),
            format!(
                "it can't be told whether signal '{name}' of frame 'out' was moved or renamed, and [node.product.device] refers to it; change the signals one at a time"
            ),
            "{signals:?}"
        );
    }
}

#[test]
fn a_signal_moved_alone_or_to_bits_nobody_had_keeps_its_references() {
    stays(&[set_signal(OUT, 1, "B", 32), set_signal(OUT, 0, "A", 16)]);
    stays(&[set_signal(OUT, 0, "A", 16), set_signal(OUT, 1, "B", 0)]);
    stays(&[rewrite(&[("A", 32), ("B", 16)])]);
    stays(&[rewrite(&[("A", 32), ("B", 48)])]);
    stays(&[rewrite(&[("B", 16), ("A", 0)])]);
}

#[test]
fn a_frames_own_signal_and_a_listed_one_are_not_the_same_by_name() {
    let file = |keys: &str| {
        format!(
            "[node.product.device.identify]\nframe = \"out\"\nsignal = \"A\"\n[frame.modbus.out]\nregister_number = 100\nname = \"A\"\n{keys}"
        )
    };
    let reason = "[node.product.device] refers to a signal 'A' of frame 'out', and this would make that a different signal; use another name, or change [node.product.device] first";
    let listed = |name: &str, bit: u32| {
        file(&format!(
            "signals = [{{ name = \"{name}\", start_bit = {bit}, bit_length = 16 }}]\n"
        ))
    };
    let remove = json!({
        "op": "RemoveArrayItem", "arrayPath": ["frame", "modbus", "out", "signals"], "index": 0
    });
    for text in [listed("A", 16), listed("A", 0), listed("B", 16)] {
        for op in [
            remove.clone(),
            rewrite(&[]),
            json!({ "op": "DeleteAtPath", "path": ["frame", "modbus", "out", "signals"] }),
        ] {
            assert_eq!(refused(&text, &op), reason);
        }
    }

    let add = |name: &str, bit: u32| {
        json!({
            "op": "UpsertSignal", "ownerPath": OUT,
            "signal": { "name": name, "startBit": bit, "bitLength": 16 }
        })
    };
    for op in [add("A", 16), rewrite(&[("A", 16)])] {
        assert_eq!(refused(&file(""), &op), reason);
    }
    for (op, name) in [
        (add("A", 0), "A"),
        (add("Model", 0), "Model"),
        (rewrite(&[("A", 0), ("B", 16)]), "A"),
        (set_signal(OUT, 0, "A", 16), "A"),
    ] {
        assert_eq!(device(&apply(&file(""), &[op]))["identify"]["signal"], name);
    }

    let bare = file("").replace("name = \"A\"\n", "");
    let named = json!({ "op": "SetTable", "path": OUT, "value": { "name": "A" } });
    assert_eq!(device(&apply(&bare, &[named])), device(&bare));
}

#[test]
fn a_rename_in_another_protocol_changes_nothing() {
    let file = format!(
        "{FILE}\n[frame.can.out]\n[frame.serial.out]\nsignals = [{{ name = \"A\", start_bit = 0, bit_length = 16 }}]\n[frame.uds.out]\nrequest = \"22 F1 90\"\n"
    );
    for protocol in ["can", "serial", "uds"] {
        let mut ops = vec![
            json!({ "op": "RenameKey", "parentPath": ["frame", protocol], "old": "out", "new": "new" }),
            json!({
                "op": "SetFrame", "protocol": protocol, "key": "new2", "renameFrom": "new",
                "frame": { "request": "22 F1 90" }
            }),
        ];
        if protocol == "serial" {
            ops.push(set_signal(&["frame", protocol, "new2"], 0, "New", 0));
        }
        assert_eq!(device(&apply(&file, &ops)), device(&file));
    }
    stays(&[json!({
        "op": "SetTable", "path": ["frame", "can", "0x100"],
        "value": { "signals": [{ "name": "New", "start_bit": 0, "bit_length": 8 }] }
    })]);
}

#[test]
fn a_deleted_frame_or_signal_keeps_its_references_for_validate_to_report() {
    let frame = json!({ "op": "DeleteAtPath", "path": OUT });
    let signal = json!({
        "op": "RemoveArrayItem", "arrayPath": ["frame", "modbus", "out", "signals"], "index": 0
    });
    let replaced = json!({
        "op": "SetTable", "path": OUT,
        "value": { "signals": [{ "name": "New", "start_bit": 64, "bit_length": 16 }] }
    });
    for (op, message) in [
        (frame, "There is no [frame.modbus.out]"),
        (signal, "Frame 'out' has no signal 'A'"),
        (replaced, "Frame 'out' has no signal 'A'"),
    ] {
        stays(std::slice::from_ref(&op));
        let findings = validate(&apply(FILE, &[op]));
        assert!(
            findings.iter().any(
                |f| f.field.starts_with("node.product.device.identify") && f.message == message
            ),
            "{findings:?}"
        );
    }
}

#[test]
fn an_added_signal_or_frame_takes_no_references() {
    stays(&[
        json!({
            "op": "UpsertSignal", "ownerPath": OUT,
            "signal": { "name": "New", "startBit": 32, "bitLength": 16 }
        }),
        json!({ "op": "AddFrame", "protocol": "modbus", "key": "new", "frame": {} }),
    ]);
}

mod labels {
    use super::*;
    use crate::Catalogue;
    use crate::device::{CommandName, IdentifyValue, WriteRequest};

    const MODES: &str = r#"[meta]
name = "x"

[node.product.device.identify]
frame = "id"
signal = "Model"

[node.product.device.model]
S = { identify = "Small" } # the little one
L = { identify = 2 }

[node.product.device.command.self_consume]
step = [{ frame = "out", write = [{ signal = "Mode", value = "Auto" }] }]

[[ node.product.device.command.preserve.step ]]
frame = "out"

[[ node.product.device.command.preserve.step.write ]]
signal = "Mode"
value = "Hold" # still

[[ node.product.device.command.preserve.step ]]
frame = "other"
write = [{ signal = "Mode", value = "Hold" }]

[frame.modbus.id]
register_number = 1
signals = [{ name = "Model", start_bit = 0, bit_length = 16, format = "enum", enum = { 1 = "Small", 2 = "Large" } }]

[frame.modbus.out]
register_number = 100
signals = [{ name = "Mode", start_bit = 0, bit_length = 16, format = "enum", enum = { 0 = "Auto", 2 = "Hold" }, writable = true }]

[frame.modbus.other]
register_number = 200
signals = [{ name = "Mode", start_bit = 0, bit_length = 16, format = "enum", enum = { 7 = "Hold" }, writable = true }]
"#;

    /// What each command sends, planned for the small model.
    #[track_caller]
    fn sent(text: &str) -> Vec<Vec<u16>> {
        assert_eq!(validate(text), [], "{text}");
        let small = Catalogue::parse(text)
            .unwrap()
            .identify("product", &IdentifyValue::Number(1))
            .unwrap();
        assert_eq!(small.model(), "S");
        [CommandName::SelfConsume, CommandName::Preserve]
            .into_iter()
            .flat_map(|command| small.plan(command, &Default::default()).unwrap())
            .map(|request| {
                let WriteRequest::Modbus { values, .. } = request;
                values
            })
            .collect()
    }

    fn mode(labels: Json) -> Json {
        json!({
            "name": "Mode", "start_bit": 0, "bit_length": 16, "format": "enum",
            "enum": labels, "writable": true
        })
    }

    /// Every op that can put `signal` where the first signal of `frame` is.
    fn relabels(frame: &str, signal: &Json) -> Vec<Json> {
        let owner = ["frame", "modbus", frame];
        let whole = json!({ "signals": [signal] });
        vec![
            json!({ "op": "UpsertSignal", "ownerPath": owner, "index": 0, "signal": {
                "name": signal["name"], "startBit": 0, "bitLength": 16, "format": "enum",
                "enum": signal["enum"], "writable": signal["writable"]
            }}),
            json!({
                "op": "UpsertArrayItem", "arrayPath": ["frame", "modbus", frame, "signals"],
                "index": 0, "value": signal
            }),
            json!({ "op": "SetTable", "path": owner, "value": whole }),
            json!({ "op": "UpsertFrame", "protocol": "modbus", "key": frame, "value": whole }),
            json!({
                "op": "RenameKey", "parentPath": ["frame", "modbus"], "old": frame, "new": frame,
                "setValue": whole
            }),
        ]
    }

    fn device_text(text: &str) -> &str {
        &text[..text.find("[frame.").unwrap()]
    }

    #[test]
    fn a_new_label_on_the_same_number_is_followed_and_sends_the_same() {
        for op in relabels("out", &mode(json!({ "0": "Normal", "2": "Idle" }))) {
            let after = apply(MODES, &[op]);
            let wanted = MODES.replacen("\"Auto\"", "\"Normal\"", 1).replacen(
                "\"Hold\" # still",
                "\"Idle\" # still",
                1,
            );
            assert_eq!(device_text(&after), device_text(&wanted));
            assert_eq!(sent(&after), sent(MODES));
        }
    }

    #[test]
    fn labels_that_shift_or_swap_are_followed_at_once() {
        for (auto, hold) in [("Hold", "Idle"), ("Hold", "Auto"), ("Idle", "Auto")] {
            for op in relabels("out", &mode(json!({ "0": auto, "2": hold }))) {
                let after = apply(MODES, &[op]);
                let wanted = MODES
                    .replacen("\"Hold\" # still", &format!("\"{hold}\" # still"), 1)
                    .replacen("value = \"Auto\" }]", &format!("value = \"{auto}\" }}]"), 1);
                assert_eq!(device_text(&after), device_text(&wanted));
                assert_eq!(sent(&after), sent(MODES));
            }
        }
    }

    #[test]
    fn no_relabelling_that_keeps_every_number_and_unique_labels_changes_what_is_sent() {
        let three = MODES
            .replace("2 = \"Hold\" }", "2 = \"Hold\", 5 = \"Off\" }")
            .replace(
                "frame = \"other\"\nwrite = [{ signal = \"Mode\", value = \"Hold\" }]",
                "frame = \"out\"\nwrite = [{ signal = \"Mode\", value = \"Off\" }]",
            );
        assert_eq!(sent(&three), [[0], [2], [5]]);
        let names = ["Auto", "Hold", "Off", "Idle", "Normal"];
        let mut tried = 0;
        for a in names {
            for b in names.into_iter().filter(|b| *b != a) {
                for c in names.into_iter().filter(|c| *c != a && *c != b) {
                    for op in relabels("out", &mode(json!({ "0": a, "2": b, "5": c }))) {
                        let after = apply(&three, &[op]);
                        assert_eq!(sent(&after), sent(&three), "{a}, {b}, {c}");
                    }
                    tried += 1;
                }
            }
        }
        assert_eq!(tried, 60);
    }

    #[test]
    fn a_number_is_followed_where_its_old_label_goes_to_a_new_number() {
        for op in relabels(
            "out",
            &mode(json!({ "0": "Auto", "2": "Other", "3": "Hold" })),
        ) {
            let after = apply(MODES, &[op]);
            let wanted = MODES.replacen("\"Hold\" # still", "\"Other\" # still", 1);
            assert_eq!(device_text(&after), device_text(&wanted));
            assert_eq!(sent(&after), sent(MODES));
        }
    }

    #[test]
    fn a_models_identify_name_follows_a_swap() {
        let model = json!({
            "name": "Model", "start_bit": 0, "bit_length": 16, "format": "enum",
            "enum": { "1": "Large", "2": "Small" }
        });
        for op in relabels("id", &model) {
            assert_eq!(sent(&apply(MODES, &[op])), sent(MODES));
        }
    }

    #[test]
    fn a_models_identify_name_follows_the_identify_signals_label() {
        let model = json!({
            "name": "Model", "start_bit": 0, "bit_length": 16, "format": "enum",
            "enum": { "1": "SH5", "2": "Large" }
        });
        for op in relabels("id", &model) {
            let after = apply(MODES, &[op]);
            let wanted = MODES.replacen("\"Small\"", "\"SH5\"", 1);
            assert_eq!(device_text(&after), device_text(&wanted));
            assert_eq!(sent(&after), sent(MODES));
        }
    }

    #[test]
    fn a_signal_renamed_and_relabelled_in_one_op_is_followed_in_both() {
        let mut signal = mode(json!({ "0": "Normal", "2": "Hold" }));
        signal["name"] = "EMS".into();
        for op in relabels("out", &signal) {
            let after = apply(MODES, &[op]);
            let step = &device(&after)["command"]["self_consume"]["step"][0];
            assert_eq!(
                step["write"][0],
                json!({ "signal": "EMS", "value": "Normal" })
            );
            assert_eq!(sent(&after), sent(MODES));
        }
    }

    #[test]
    fn a_label_that_is_gone_or_on_a_number_not_there_before_changes_nothing() {
        for labels in [json!({ "1": "Auto", "2": "Hold" }), json!({ "2": "Hold" })] {
            for op in relabels("out", &mode(labels)) {
                assert_eq!(device(&apply(MODES, &[op])), device(MODES));
            }
        }
    }

    #[test]
    fn a_file_with_a_used_label_twice_can_still_be_edited_and_put_right() {
        let twice = MODES.replace("0 = \"Auto\"", "0 = \"Auto\", 1 = \"Auto\"");
        for labels in [
            json!({ "0": "Normal", "1": "Idle", "2": "Hold" }),
            json!({ "0": "Normal", "1": "Auto", "2": "Hold" }),
            json!({ "0": "Auto", "1": "Normal", "2": "Hold" }),
            json!({ "0": "Auto", "2": "Hold" }),
            json!({ "1": "Auto", "2": "Hold" }),
            json!({ "0": "Auto", "1": "Auto", "2": "Hold", "3": "Off" }),
        ] {
            for op in relabels("out", &mode(labels)) {
                assert_eq!(device(&apply(&twice, &[op])), device(&twice));
            }
        }
    }

    #[test]
    fn a_used_label_on_two_numbers_or_moved_to_another_is_refused() {
        let three = MODES.replace("2 = \"Hold\" }", "2 = \"Hold\", 5 = \"Off\" }");
        let twice = |label: &str, numbers: &str| {
            format!(
                "signal 'Mode' of frame 'out' would have the label '{label}' on {numbers}, and [node.product.device] uses it; give each number its own label in one save"
            )
        };
        let moved = |label: &str, number: i64| {
            format!(
                "[node.product.device] uses the label '{label}' of signal 'Mode' of frame 'out', and this would put it on {number}, which had a different one; give {number} another label, or change [node.product.device] first"
            )
        };
        for (labels, reason) in [
            (json!({ "0": "Hold", "5": "Off" }), moved("Hold", 0)),
            (json!({ "2": "Hold", "5": "Auto" }), moved("Auto", 5)),
            (
                json!({ "0": "X", "2": "X", "5": "Auto" }),
                twice("X", "0 and 2"),
            ),
            (
                json!({ "0": "Hold", "2": "Hold", "5": "Off" }),
                twice("Hold", "0 and 2"),
            ),
            (
                json!({ "0": "Auto", "2": "Hold", "7": "Auto" }),
                twice("Auto", "0 and 7"),
            ),
        ] {
            for op in relabels("out", &mode(labels)) {
                assert_eq!(refused(&three, &op), reason);
            }
        }
        let model = json!({
            "name": "Model", "start_bit": 0, "bit_length": 16, "format": "enum",
            "enum": { "2": "Small" }
        });
        for op in relabels("id", &model) {
            assert!(refused(&three, &op).contains("'Small' of signal 'Model'"));
        }
    }

    #[test]
    fn a_number_spelt_twice_has_the_label_the_parser_reads() {
        for spelling in [
            "0 = \"Auto\", \"+0\" = \"Zed\"",
            "\"+0\" = \"Zed\", 0 = \"Auto\"",
        ] {
            let text = MODES.replace("0 = \"Auto\"", spelling);
            for op in relabels("out", &mode(json!({ "0": "Hold", "2": "Auto" }))) {
                assert_eq!(sent(&apply(&text, &[op])), sent(&text));
            }
        }
    }

    #[test]
    fn the_enum_of_a_frame_that_is_its_own_signal_is_followed() {
        let own = MODES.replace(
            "register_number = 100\nsignals = [{ name = \"Mode\", start_bit = 0, bit_length = 16, format = \"enum\", enum = { 0 = \"Auto\", 2 = \"Hold\" }, writable = true }]",
            "register_number = 100\nname = \"Mode\"\nformat = \"enum\"\nenum = { 0 = \"Auto\", 2 = \"Hold\" }\nwritable = true",
        );
        let set = json!({
            "op": "SetTable", "path": ["frame", "modbus", "out", "enum"], "value": { "0": "Normal" }
        });
        let after = apply(&own, &[set]);
        let step = &device(&after)["command"]["self_consume"]["step"][0];
        assert_eq!(step["write"][0]["value"], "Normal");
        assert_eq!(sent(&after), sent(&own));
    }
}

#[test]
fn two_names_swapped_through_a_third_in_one_batch_end_swapped() {
    let swap = [
        set_signal(OUT, 0, "tmp", 0),
        set_signal(OUT, 1, "A", 16),
        set_signal(OUT, 0, "B", 0),
    ];
    for text in [FILE, INLINE] {
        let after = device(&apply(text, &swap));
        let mark = text
            .replace("\"A\"", "\"?\"")
            .replace("\"B\"", "\"A\"")
            .replace("\"?\"", "\"B\"");
        let (before, swapped) = (device(text), device(&mark));
        assert_eq!(after["identify"], swapped["identify"]);
        assert_eq!(after["battery"]["level"], swapped["battery"]["level"]);
        assert_eq!(after["battery"]["power"], before["battery"]["power"]);
        assert_eq!(after["capability"]["rated"], swapped["capability"]["rated"]);
        let steps = |d: &Json, at: usize| d["command"]["charge"]["step"][at].clone();
        assert_eq!(steps(&after, 0), steps(&swapped, 0));
        assert_eq!(steps(&after, 1), steps(&before, 1));
    }

    let rename = |old: &str, new: &str| json!({ "op": "RenameKey", "parentPath": ["frame", "modbus"], "old": old, "new": new });
    let after = device(&apply(
        FILE,
        &[
            rename("out", "tmp"),
            rename("other", "out"),
            rename("tmp", "other"),
        ],
    ));
    assert_eq!(after["identify"]["frame"], "other");
    assert_eq!(after["battery"]["power"]["frame"], "out");
    assert_eq!(after["command"]["charge"]["step"][0]["frame"], "other");
    assert_eq!(after["command"]["charge"]["step"][1]["frame"], "out");
}

/// Edits one after another, checked against where each command went at the
/// start. A signal's bit offset tells which it is, as none of these moves one.
mod series {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::device::{CommandName, IdentifyValue, WriteRequest};
    use crate::model::{Protocol, Signal};
    use crate::{Catalogue, SignalFormat};

    const START: &str = r#"[node.product.device.identify]
frame = "id"
signal = "Model"

[node.product.device.model]
S = { identify = "Small" }
L = { identify = "Large" }

[node.product.device.command.self_consume]
step = [{ frame = "out", write = [{ signal = "A", value = "Auto" }] }]

[node.product.device.command.preserve]
step = [{ frame = "out", write = [{ signal = "A", value = "Hold" }] }]

[node.product.device.command.charge_only]
step = [{ frame = "out", write = [{ signal = "B", value = 7 }] }]

[frame.modbus.id]
register_number = 1
signals = [{ name = "Model", start_bit = 0, bit_length = 16, format = "enum", enum = { 0 = "Small", 2 = "Large", 5 = "Off" } }]

[frame.modbus.out]
register_number = 100
signals = [{ name = "A", start_bit = 0, bit_length = 16, format = "enum", enum = { 0 = "Auto", 2 = "Hold", 5 = "Off" }, writable = true }, { name = "B", start_bit = 16, bit_length = 16, writable = true }, { name = "C", start_bit = 32, bit_length = 16, writable = true }]
"#;

    const COMMANDS: [(CommandName, (u16, u16)); 3] = [
        (CommandName::SelfConsume, (100, 0)),
        (CommandName::Preserve, (100, 2)),
        (CommandName::ChargeOnly, (101, 7)),
    ];
    const ADDED: u32 = 48;

    #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
    struct State {
        text: String,
        /// The numbers `A`'s and the identify signal's enums have been without:
        /// a label put on one of them later is a correction.
        absent: [BTreeSet<i64>; 2],
    }

    fn signals(text: &str, frame: &str) -> Vec<Signal> {
        let catalogue = Catalogue::parse(text).unwrap();
        let found = catalogue.frame_by_key(Protocol::Modbus, frame);
        found.map(|f| f.signals.clone()).unwrap_or_default()
    }

    fn numbers(text: &str, frame: &str) -> BTreeSet<i64> {
        let first = signals(text, frame)
            .into_iter()
            .find(|s| s.start_bit == Some(0));
        let labels = first.and_then(|s| s.enum_map).unwrap_or_default();
        labels.into_keys().collect()
    }

    impl State {
        fn start() -> Self {
            Self {
                text: START.to_string(),
                absent: Default::default(),
            }
            .noted()
        }

        fn noted(mut self) -> Self {
            for (absent, frame) in self.absent.iter_mut().zip(["out", "id"]) {
                let there = numbers(&self.text, frame);
                absent.extend([0, 2, 5, 7].into_iter().filter(|n| !there.contains(n)));
            }
            self
        }

        fn after(&self, op: &Json) -> Option<Self> {
            let op: EditOp = serde_json::from_value(op.clone()).unwrap();
            let text = match apply_edits(&self.text, &[op]) {
                Ok(text) => text,
                Err(DocumentError::Refused(_)) => return None,
                Err(other) => panic!("{other}"),
            };
            let absent = self.absent.clone();
            Some(Self { text, absent }.noted())
        }

        fn check(&self) {
            let text = &self.text;
            let findings = validate(text);
            let reported = |field: &str| findings.iter().any(|f| f.field.starts_with(field));
            let catalogue = Catalogue::parse(text).unwrap();
            let mut any = None;
            for (number, model) in [(0, "S"), (2, "L"), (5, ""), (7, "")] {
                if let Ok(device) = catalogue.identify("product", &IdentifyValue::Number(number)) {
                    let sound = device.model() == model || self.absent[1].contains(&number);
                    assert!(sound, "{number} is {}\n{text}", device.model());
                    any = Some(device);
                } else if !model.is_empty() {
                    let field = format!("node.product.device.model.{model}.identify");
                    assert!(
                        reported(&field)
                            || reported("node.product.device.identify")
                            || self.absent[1].contains(&number),
                        "{findings:?}\n{text}"
                    );
                }
            }
            let Some(device) = any else { return };
            for (command, (register, value)) in COMMANDS {
                match device.plan(command, &BTreeMap::new()) {
                    Ok(requests) => {
                        let WriteRequest::Modbus { start, values, .. } = &requests[0];
                        let sent = (*start, values[0]);
                        let corrected = command != CommandName::ChargeOnly
                            && self.absent[0].contains(&sent.1.into());
                        assert!(
                            u32::from(sent.0) >= 100 + ADDED / 16
                                || sent.0 == register && (sent.1 == value || corrected),
                            "{command} sends {sent:?}\n{text}"
                        );
                    }
                    Err(_) => assert!(
                        reported(&format!("node.product.device.command.{command}")),
                        "{command}: {findings:?}\n{text}"
                    ),
                }
            }
        }
    }

    /// Checks every state `length` edits can reach, by a form's ops and whole
    /// rewrites in turn, each going first once. Returns how many there are.
    fn run(length: usize, edits: impl Fn(&State, By) -> Vec<Json>) -> usize {
        let mut seen = BTreeSet::new();
        for turns in [[By::Form, By::Rewrite], [By::Rewrite, By::Form]] {
            let mut states = BTreeSet::from([State::start()]);
            for by in turns.into_iter().cycle().take(length) {
                let mut next = BTreeSet::new();
                for state in &states {
                    next.extend(edits(state, by).iter().filter_map(|op| state.after(op)));
                }
                next.difference(&seen).for_each(State::check);
                seen.extend(next.iter().cloned());
                states = next;
            }
        }
        seen.len()
    }

    #[derive(Clone, Copy)]
    enum By {
        Form,
        Rewrite,
    }

    fn enum_json(labels: &BTreeMap<i64, String>) -> Json {
        labels
            .iter()
            .map(|(number, label)| (number.to_string(), json!(label)))
            .collect::<serde_json::Map<_, _>>()
            .into()
    }

    /// `signal` as the file spells it.
    fn raw(signal: &Signal) -> Json {
        let mut raw = json!({
            "name": signal.name, "start_bit": signal.start_bit, "bit_length": 16,
            "writable": signal.writable == Some(true)
        });
        if let Some(labels) = &signal.enum_map {
            raw["format"] = json!("enum");
            raw["enum"] = enum_json(labels);
        }
        raw
    }

    /// `signal` put at `index`, or added.
    fn put(state: &State, by: By, frame: &str, index: Option<usize>, signal: &Signal) -> Json {
        let owner = ["frame", "modbus", frame];
        if let By::Rewrite = by {
            let mut whole: Vec<Json> = signals(&state.text, frame).iter().map(raw).collect();
            match index {
                Some(index) => whole[index] = raw(signal),
                None => whole.push(raw(signal)),
            }
            return json!({ "op": "SetTable", "path": owner, "value": { "signals": whole } });
        }
        let mut form = json!({
            "name": signal.name, "startBit": signal.start_bit, "bitLength": 16,
            "writable": signal.writable == Some(true)
        });
        if signal.format == Some(SignalFormat::Enum) {
            form["format"] = json!("enum");
            form["enum"] = raw(signal)["enum"].clone();
        }
        json!({ "op": "UpsertSignal", "ownerPath": owner, "index": index, "signal": form })
    }

    fn relabel(state: &State, by: By, frame: &str, labels: &[(i64, &str)]) -> Option<Json> {
        let labels: BTreeMap<_, _> = labels.iter().map(|(n, l)| (*n, l.to_string())).collect();
        let (index, mut signal) = signals(&state.text, frame)
            .into_iter()
            .enumerate()
            .find(|(_, signal)| signal.start_bit == Some(0))?;
        signal.format = (!labels.is_empty()).then_some(SignalFormat::Enum);
        signal.enum_map = Some(labels).filter(|labels| !labels.is_empty());
        Some(put(state, by, frame, Some(index), &signal))
    }

    /// Every way to put `labels`, or none, on 0, 2 and 5.
    fn labellings(labels: &[&'static str]) -> Vec<Vec<(i64, &'static str)>> {
        [0, 2, 5].into_iter().fold(vec![Vec::new()], |all, number| {
            all.into_iter()
                .flat_map(|some| {
                    let with = labels.iter().map(|label| {
                        let mut some = some.clone();
                        some.push((number, *label));
                        some
                    });
                    with.chain([some.clone()]).collect::<Vec<_>>()
                })
                .collect()
        })
    }

    #[test]
    fn two_relabellings_send_the_same_or_say_so() {
        for (frame, labels) in [
            ("out", ["Auto", "Hold", "Off"]),
            ("id", ["Small", "Large", "Off"]),
        ] {
            let all = labellings(&labels);
            let reached = run(2, |state, by| {
                all.iter()
                    .filter_map(|l| relabel(state, by, frame, l))
                    .collect()
            });
            assert!(reached > 30, "{reached}");
        }
    }

    #[test]
    fn three_edits_of_any_kind_send_the_same_or_say_so() {
        const LABELS: [&[(i64, &str)]; 6] = [
            &[(0, "Hold"), (2, "Auto"), (5, "Off")],
            &[(0, "Auto"), (2, "Auto"), (5, "Off")],
            &[(0, "X"), (2, "Hold"), (5, "Auto")],
            &[(2, "Hold"), (5, "Off")],
            &[(0, "Auto"), (7, "Hold")],
            &[],
        ];
        let reached = run(3, |state, by| {
            let there = signals(&state.text, "out");
            let mut ops: Vec<Json> = LABELS
                .iter()
                .filter_map(|labels| relabel(state, by, "out", labels))
                .collect();
            for (index, signal) in there.iter().enumerate() {
                for name in ["A", "B", "C", "D"] {
                    let mut renamed = signal.clone();
                    renamed.name = Some(name.to_string());
                    ops.push(put(state, by, "out", Some(index), &renamed));
                }
                ops.push(json!({
                    "op": "RemoveArrayItem", "arrayPath": ["frame", "modbus", "out", "signals"],
                    "index": index
                }));
            }
            let last = there.iter().filter_map(|s| s.start_bit).max();
            for name in ["A", "B", "D"] {
                let added = Signal {
                    name: Some(name.to_string()),
                    start_bit: Some(last.map_or(ADDED, |bit| ADDED.max(bit + 16))),
                    bit_length: Some(16),
                    writable: Some(true),
                    format: Some(SignalFormat::Enum),
                    enum_map: Some([(3, "Auto".to_string()), (4, "Hold".to_string())].into()),
                    ..Default::default()
                };
                ops.push(put(state, by, "out", None, &added));
            }
            for (old, new) in [("out", "new"), ("new", "out")] {
                ops.push(json!({
                    "op": "RenameKey", "parentPath": ["frame", "modbus"], "old": old, "new": new
                }));
            }
            ops
        });
        assert!(reached > 500, "{reached}");
    }

    const PLAIN: &str = r#"[node.product.device]
identify = { frame = "id", signal = "Model" }
model = { S = { identify = 1 } }

[node.product.device.command.self_consume]
step = [{ frame = "out", write = [{ signal = "A", value = 7 }] }]

[node.product.device.command.preserve]
step = [{ frame = "out", write = [{ signal = "B", value = 9 }] }]

[frame.modbus.id]
register_number = 1
signals = [{ name = "Model", start_bit = 0, bit_length = 16 }]

[frame.modbus.out]
register_number = 100
"#;
    const NAMES: [&str; 3] = ["A", "B", "C"];
    const BITS: [u32; 3] = [0, 16, 32];

    /// The register each command writes, `None` where it is refused.
    fn registers(text: &str) -> [Option<u32>; 2] {
        let catalogue = Catalogue::parse(text).unwrap();
        let device = catalogue
            .identify("product", &IdentifyValue::Number(1))
            .unwrap();
        [CommandName::SelfConsume, CommandName::Preserve].map(|command| {
            let sent = device.plan(command, &BTreeMap::new()).ok();
            sent.map(|requests| {
                let WriteRequest::Modbus { start, .. } = requests[0];
                start.into()
            })
        })
    }

    fn occupants(text: &str) -> BTreeSet<(String, u32)> {
        let signals = signals(text, "out").into_iter();
        signals
            .map(|s| (s.name.unwrap(), s.start_bit.unwrap()))
            .collect()
    }

    /// A command keeps its register, or goes to one nobody had, or to a signal
    /// added beside those that were there; or it is reported. The signal a
    /// frame's own keys make was there all along if the edit uncovers it.
    fn check_registers(before: &str, after: &str) {
        let findings = validate(after);
        let (mut old, new) = (occupants(before), occupants(after));
        let only_id_lists_a_signal = after.matches("start_bit").count() == 1;
        if only_id_lists_a_signal {
            old.extend(new.clone());
        }
        let commands = ["self_consume", "preserve"].into_iter();
        for ((command, was), is) in commands.zip(registers(before)).zip(registers(after)) {
            let Some(register) = is else {
                let field = format!("node.product.device.command.{command}");
                assert!(
                    findings.iter().any(|f| f.field.starts_with(&field)),
                    "{command}\n{after}"
                );
                continue;
            };
            let mut there = old.iter().filter(|(_, bit)| 100 + bit / 16 == register);
            let free = there.clone().next().is_none();
            let added = was.is_none() && there.all(|signal| new.contains(signal));
            assert!(
                was == is || free || added,
                "{command} went from {was:?} to {is:?}\n{before}\n{after}"
            );
        }
    }

    #[test]
    fn a_rewrite_and_an_edit_of_shared_bits_or_an_own_signal_keep_the_register_or_say_so() {
        let all: Vec<(&str, u32)> = NAMES
            .into_iter()
            .flat_map(|name| BITS.map(|bit| (name, bit)))
            .collect();
        let mut rewrites = vec![rewrite(&[])];
        for (i, a) in all.iter().enumerate() {
            rewrites.push(rewrite(&[*a]));
            for (j, b) in all.iter().enumerate().skip(i + 1) {
                rewrites.push(rewrite(&[*a, *b]));
                rewrites.extend(all[j + 1..].iter().map(|c| rewrite(&[*a, *b, *c])));
            }
        }
        let forms = |text: &str| -> Vec<Json> {
            let mut ops = Vec::new();
            for (index, signal) in signals(text, "out").iter().enumerate() {
                let bit = signal.start_bit.unwrap();
                ops.extend(NAMES.map(|name| form(Some(index), name, bit)));
                ops.push(json!({
                    "op": "RemoveArrayItem", "arrayPath": ["frame", "modbus", "out", "signals"],
                    "index": index
                }));
            }
            ops.extend(all.iter().map(|(name, bit)| form(None, name, *bit)));
            ops
        };
        let own = format!("{PLAIN}name = \"A\"\nwritable = true\n");
        let hidden = format!(
            "{own}signals = [{{ name = \"A\", start_bit = 16, bit_length = 16, writable = true }}]\n"
        );
        let overlaid = apply(PLAIN, &[rewrite(&[("A", 0), ("C", 0), ("B", 16)])]);
        for start in [overlaid, own, hidden] {
            for rewrite_first in [true, false] {
                let mut states = BTreeSet::from([start.clone()]);
                for rewriting in [rewrite_first, !rewrite_first] {
                    let mut next = BTreeSet::new();
                    for before in &states {
                        let ops = if rewriting {
                            rewrites.clone()
                        } else {
                            forms(before)
                        };
                        for op in ops {
                            let op: EditOp = serde_json::from_value(op).unwrap();
                            if let Ok(after) = apply_edits(before, &[op])
                                && !next.contains(&after)
                            {
                                check_registers(before, &after);
                                next.insert(after);
                            }
                        }
                    }
                    states = next;
                }
            }
        }
    }

    fn form(index: Option<usize>, name: &str, bit: u32) -> Json {
        json!({
            "op": "UpsertSignal", "ownerPath": OUT, "index": index,
            "signal": { "name": name, "startBit": bit, "bitLength": 16, "writable": true }
        })
    }
}
