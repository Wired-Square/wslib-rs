use serde_json::{Value as Json, json};

use crate::edit::{EditOp, apply_edits};
use crate::validate::validate;

const FILE: &str = r#"[meta]
name = "x"

[device.identify]
frame = "out" # who
signal = "A"

[device.battery]
level = { frame = "out", signal = "A" }

[device.battery.power]
frame = "other"
signal = "A"

[[ device.solar ]]
power = { frame = "out", signal = "A" }

[device.capability]
rated = { frame = "out", signal = "B" }
max_charge = { frame = "other", signal = "B" }
max_discharge = 5

[device.command.charge]
step = [{ frame = "out", write = [{ signal = "A", value = 1 }, { signal = "B", value = 1 }] }, { frame = "other", write = [{ signal = "A", value = 1 }] }]

[[ device.command.preserve.step ]]
frame = "out"

[[ device.command.preserve.step.write ]]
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

const INLINE: &str = r#"device = { identify = { frame = "out", signal = "A" }, battery = { level = { frame = "out", signal = "A" }, power = { frame = "other", signal = "A" } }, solar = [{ power = { frame = "out", signal = "A" } }], capability = { rated = { frame = "out", signal = "B" }, max_charge = { frame = "other", signal = "B" }, max_discharge = 5 }, command = { charge = { step = [{ frame = "out", write = [{ signal = "A", value = 1 }, { signal = "B", value = 1 }] }, { frame = "other", write = [{ signal = "A", value = 1 }] }] }, preserve = { step = [{ frame = "out", write = [{ signal = "A", value = 1 }] }] } } }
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

/// `[device]` alone, as JSON.
#[track_caller]
fn device(text: &str) -> Json {
    let root: toml::Value = toml::from_str(text).unwrap();
    serde_json::to_value(&root["device"]).unwrap()
}

/// `[device]` with every reference to `frame` and `signal` moved to the new two.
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
            "[device.identify]\nframe = \"code\"\nsignal = \"code\"\n[frame.modbus.code]\nregister_number = 1\n{keys}"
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
    let text = "[device.identify]\nframe = \"16\"\nsignal = \"A\"\n[device.battery]\nlevel = { frame = \"0x10\", signal = \"A\" }\n[frame.modbus.0x10]\nlength = 1\n";
    let rename =
        json!({ "op": "RenameKey", "parentPath": ["frame", "modbus"], "old": "0x10", "new": "17" });
    let device = device(&apply(text, &[rename]));
    assert_eq!(device["identify"]["frame"], "16");
    assert_eq!(device["battery"]["level"]["frame"], "17");
}

#[test]
fn references_stay_while_another_signal_in_the_frame_has_the_old_name() {
    let twice = set_signal(OUT, 1, "A", 16);
    let text = apply(FILE, &[twice]);
    for index in [0, 1] {
        let after = apply(&text, &[set_signal(OUT, index, "New", 16 * index as u32)]);
        assert_eq!(device(&after), device(&text));
    }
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
            findings
                .iter()
                .any(|f| f.field.starts_with("device.identify") && f.message == message),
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
    use crate::device::{CommandName, IdentifyValue};

    const MODES: &str = r#"[meta]
name = "x"

[device.identify]
frame = "id"
signal = "Model"

[device.model]
S = { identify = "Small" } # the little one
L = { identify = 2 }

[device.command.self_consume]
step = [{ frame = "out", write = [{ signal = "Mode", value = "Auto" }] }]

[[ device.command.preserve.step ]]
frame = "out"

[[ device.command.preserve.step.write ]]
signal = "Mode"
value = "Hold" # still

[[ device.command.preserve.step ]]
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
            .identify(&IdentifyValue::Number(1))
            .unwrap();
        assert_eq!(small.model(), "S");
        [CommandName::SelfConsume, CommandName::Preserve]
            .into_iter()
            .flat_map(|command| small.plan(command, &Default::default()).unwrap())
            .map(|request| request.values)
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
    fn a_label_whose_number_is_gone_or_has_one_on_two_numbers_changes_nothing() {
        for labels in [
            json!({ "1": "Auto", "2": "Hold" }),
            json!({ "2": "Hold" }),
            json!({ "0": "Normal", "1": "Normal", "2": "Hold" }),
        ] {
            for op in relabels("out", &mode(labels)) {
                assert_eq!(device(&apply(MODES, &[op])), device(MODES));
            }
        }
    }

    #[test]
    fn a_label_on_two_numbers_before_is_not_followed() {
        let twice = MODES.replace("0 = \"Auto\"", "0 = \"Auto\", 1 = \"Auto\"");
        for op in relabels(
            "out",
            &mode(json!({ "0": "Normal", "1": "Idle", "2": "Hold" })),
        ) {
            assert_eq!(device(&apply(&twice, &[op])), device(&twice));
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
