use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::Catalogue;
use crate::device::{Device, DeviceProtocol, IdentifyValue, ProtocolError, SignalRef};

/// Each signal has a unit of its own, which no op changes, to tell it by.
const PACK: &str = r#"[meta]
name = "x"

[node.product.device]
protocol = "can"
identify = { frame = "0x100", signal = "Model" }
model = { S = { identify = "Small" } }
solar = [{ power = { frame = "0x200", signal = "D" } }]

[node.product.device.battery]
level = { frame = "256", signal = "A" }
voltage = { frame = "0x100", signal = "B" }
current = { frame = "0x200", signal = "B" }
power = { frame = "0x200", signal = "C" }
positive = "charging"

[frame.can.0x100]
interval_ms = 100
signals = [{ name = "A", start_bit = 0, bit_length = 8, unit = "a" }, { name = "Model", start_bit = 8, bit_length = 8, unit = "m", format = "enum", enum = { 1 = "Small", 2 = "Big" } }]

[frame.can.0x100.mux]
name = "Page"
start_bit = 16
bit_length = 8

[frame.can.0x100.mux.1]
signals = [{ name = "B", start_bit = 24, bit_length = 8, signed = true, unit = "b" }]

[frame.can.0x100.mux.2.mux]
name = "Sub"
start_bit = 24
bit_length = 8

[frame.can.0x100.mux.2.mux.7]
signals = [{ name = "C", start_bit = 32, bit_length = 8, signed = true, unit = "c" }]

[frame.can.0x200]
mirror_of = "0x100"
signals = [{ name = "D", start_bit = 40, bit_length = 8, unit = "d" }]
"#;

const CASE_1: [&str; 5] = ["frame", "can", "0x100", "mux", "1"];
const CASE_7: [&str; 7] = ["frame", "can", "0x100", "mux", "2", "mux", "7"];
const PLAIN: [&str; 3] = ["frame", "can", "0x100"];

fn references(device: &Device) -> Vec<(&'static str, SignalRef)> {
    let battery = device.battery.clone().unwrap_or_default();
    let solar = device.solar.first().cloned().unwrap_or_default();
    [
        ("node.product.device.identify", device.identify.clone()),
        ("node.product.device.battery.level", battery.level),
        ("node.product.device.battery.voltage", battery.voltage),
        ("node.product.device.battery.current", battery.current),
        ("node.product.device.battery.power", battery.power),
        ("node.product.device.solar[0].power", solar.power),
    ]
    .into_iter()
    .filter_map(|(at, reference)| Some((at, reference?)))
    .collect()
}

/// The unit of the signal each reference means.
fn units(text: &str) -> BTreeMap<&'static str, Option<String>> {
    let catalogue = Catalogue::parse(text).unwrap();
    references(catalogue.nodes[0].device.as_ref().unwrap())
        .into_iter()
        .map(|(at, reference)| {
            let found = catalogue.resolve("product", &reference).ok();
            (at, found.map(|f| f.signal.unit.clone().unwrap()))
        })
        .collect()
}

/// `op` changes the text of the reference at `at` to `to`, and what none mean.
#[track_caller]
fn respells(text: &str, op: &Json, at: &str, to: (&str, &str)) -> String {
    let after = apply(text, std::slice::from_ref(op));
    assert_eq!(units(&after), units(text), "{after}");
    let catalogue = Catalogue::parse(&after).unwrap();
    let references = references(catalogue.nodes[0].device.as_ref().unwrap());
    let (_, reference) = references.iter().find(|(place, _)| *place == at).unwrap();
    let spelt = (reference.frame.as_deref(), reference.signal.as_deref());
    assert_eq!(spelt, (Some(to.0), Some(to.1)), "{after}");
    after
}

fn rename_key(parent: &[&str], old: &str, new: &str) -> Json {
    json!({ "op": "RenameKey", "parentPath": parent, "old": old, "new": new })
}

fn rename_frames(old: &str, new: &str) -> [Json; 3] {
    [
        rename_key(&["frame", "can"], old, new),
        json!({ "op": "UpsertFrame", "protocol": "can", "key": new, "renameFrom": old,
            "value": {} }),
        json!({ "op": "SetFrame", "protocol": "can", "key": new, "renameFrom": old,
            "frame": { "intervalMs": 100, "mirrorOf": (old == "0x200").then_some("0x100") } }),
    ]
}

/// Every op that writes `signal` at `index` of the list in `owner`.
fn writes(owner: &[&str], index: usize, signal: &Json) -> [Json; 2] {
    let array = [owner, &["signals"]].concat();
    [
        json!({ "op": "UpsertSignal", "ownerPath": owner, "index": index, "signal": form(signal) }),
        json!({ "op": "UpsertArrayItem", "arrayPath": array, "index": index, "value": signal }),
    ]
}

fn remove(owner: &[&str], index: usize) -> Json {
    let array = [owner, &["signals"]].concat();
    json!({ "op": "RemoveArrayItem", "arrayPath": array, "index": index })
}

/// A signal as the form gives it.
fn form(signal: &Json) -> Json {
    let mut form = signal.clone();
    let fields = form.as_object_mut().unwrap();
    for (key, field) in [("start_bit", "startBit"), ("bit_length", "bitLength")] {
        let value = fields.remove(key).unwrap();
        fields.insert(field.to_string(), value);
    }
    form
}

fn b(name: &str) -> Json {
    json!({ "name": name, "start_bit": 24, "bit_length": 8, "signed": true, "unit": "b" })
}

#[test]
fn the_file_is_sound_and_every_reference_resolves() {
    assert_eq!(validate(PACK), []);
    assert!(units(PACK).values().all(Option::is_some));
    let catalogue = Catalogue::parse(PACK).unwrap();
    assert!(
        catalogue
            .identify("product", &IdentifyValue::Number(1))
            .is_ok()
    );
}

#[test]
fn a_renamed_frame_is_followed_however_the_reference_spells_it() {
    for op in rename_frames("0x100", "0x101") {
        respells(
            PACK,
            &op,
            "node.product.device.battery.level",
            ("0x101", "A"),
        );
        respells(
            PACK,
            &op,
            "node.product.device.battery.voltage",
            ("0x101", "B"),
        );
        respells(
            PACK,
            &op,
            "node.product.device.battery.current",
            ("0x200", "B"),
        );
    }
    for op in rename_frames("0x200", "0x300") {
        respells(
            PACK,
            &op,
            "node.product.device.battery.power",
            ("0x300", "C"),
        );
    }
}

#[test]
fn a_respelt_frame_keeps_the_references_that_still_name_it() {
    for op in rename_frames("0x100", "0x0100") {
        respells(PACK, &op, "node.product.device.battery.level", ("256", "A"));
        respells(
            PACK,
            &op,
            "node.product.device.battery.voltage",
            ("0x0100", "B"),
        );
    }
}

#[test]
fn a_signal_renamed_in_a_list_or_a_case_is_followed_through_every_mirror() {
    let a = json!({ "name": "New", "start_bit": 0, "bit_length": 8, "unit": "a" });
    for op in writes(&PLAIN, 0, &a) {
        respells(
            PACK,
            &op,
            "node.product.device.battery.level",
            ("256", "New"),
        );
    }
    for op in writes(&CASE_1, 0, &b("New")) {
        respells(
            PACK,
            &op,
            "node.product.device.battery.voltage",
            ("0x100", "New"),
        );
        respells(
            PACK,
            &op,
            "node.product.device.battery.current",
            ("0x200", "New"),
        );
    }
    let c = json!({ "name": "New", "start_bit": 32, "bit_length": 8, "signed": true, "unit": "c" });
    let rewritten = json!({ "op": "SetTable", "path": CASE_7, "value": { "signals": [c] } });
    for op in writes(&CASE_7, 0, &c).into_iter().chain([rewritten]) {
        respells(
            PACK,
            &op,
            "node.product.device.battery.power",
            ("0x200", "New"),
        );
    }
}

#[test]
fn a_renamed_case_and_a_signal_moved_between_cases_keep_their_references() {
    let parent = &CASE_1[..4];
    respells(
        PACK,
        &rename_key(parent, "1", "3-4"),
        "node.product.device.battery.voltage",
        ("0x100", "B"),
    );
    respells(
        PACK,
        &rename_key(parent, "2", "9"),
        "node.product.device.battery.power",
        ("0x200", "C"),
    );
    let moved = json!({ "op": "SetTable", "path": parent, "value": {
        "1": { "signals": [] }, "5": { "signals": [b("B")] }
    } });
    respells(
        PACK,
        &moved,
        "node.product.device.battery.voltage",
        ("0x100", "B"),
    );
}

#[test]
fn a_case_renamed_over_another_leaves_that_ones_references_to_be_reported() {
    let after = apply(PACK, &[rename_key(&CASE_1[..4], "2", "1")]);
    let units = units(&after);
    assert_eq!(units["node.product.device.battery.voltage"], None);
    assert_eq!(
        units["node.product.device.battery.power"].as_deref(),
        Some("c")
    );
    let fields: Vec<_> = validate(&after).into_iter().map(|f| f.field).collect();
    assert_eq!(
        fields,
        [
            "node.product.device.battery.voltage.signal",
            "node.product.device.battery.current.signal"
        ]
    );
}

#[test]
fn a_label_is_followed_from_the_source_to_the_model() {
    let text = PACK.replace(
        "{ frame = \"0x100\", signal = \"Model\" }",
        "{ frame = \"0x200\", signal = \"Model\" }",
    );
    let model = json!({ "name": "Model", "start_bit": 8, "bit_length": 8, "unit": "m",
        "format": "enum", "enum": { "1": "Tiny", "2": "Small" } });
    for op in writes(&PLAIN, 1, &model) {
        let after = apply(&text, &[op]);
        assert_eq!(device(&after)["model"]["S"]["identify"], "Tiny");
        assert_eq!(validate(&after), []);
    }
}

#[test]
fn a_used_name_is_refused_on_a_second_signal_of_the_frame_or_of_a_mirror() {
    let e = json!({ "name": "B", "start_bit": 48, "bit_length": 8, "unit": "e" });
    for (owner, frame) in [
        (&PLAIN[..], "0x100"),
        (&CASE_7, "0x100"),
        (&["frame", "can", "0x200"], "0x200"),
    ] {
        let add = json!({ "op": "UpsertSignal", "ownerPath": owner, "signal": form(&e) });
        assert_eq!(
            refused(PACK, &add),
            format!(
                "frame '{frame}' would have two signals called 'B', and [node.product.device] refers to one of them; rename one to something else first"
            )
        );
    }
}

#[test]
fn a_name_that_is_gone_is_not_given_to_another_signal_even_through_a_mirror() {
    let text = apply(PACK, &[remove(&CASE_7, 0)]);
    for op in writes(&CASE_1, 0, &b("C")) {
        let why = refused(&text, &op);
        assert!(why.contains("signal 'C' of frame '0x200'"), "{why}");
        assert!(
            why.contains("point [node.product.device] at 'B' first"),
            "{why}"
        );
    }
}

#[test]
fn a_mirrors_own_signal_stands_in_for_its_sources_without_a_false_rename() {
    let own = |name: &str| {
        json!({ "op": "UpsertSignal", "ownerPath": ["frame", "can", "0x200"],
            "signal": { "name": name, "startBit": 0, "bitLength": 8, "unit": "own" } })
    };
    let text = PACK.replace("signal = \"D\"", "signal = \"A\"");
    let after = apply(&text, &[own("A")]);
    assert_eq!(
        units(&after)["node.product.device.solar[0].power"].as_deref(),
        Some("own")
    );
    let after = apply(&text, &[own("Z")]);
    assert_eq!(units(&after)["node.product.device.solar[0].power"], None);
    assert_eq!(
        units(&after)["node.product.device.battery.level"].as_deref(),
        Some("a")
    );
}

/// Own signals of a mirror over its source's bits, two of them on the same ones,
/// and three frames of one number.
const LAYERS: &str = r#"[meta]
name = "x"

[node.product.device]
protocol = "can"

[node.product.device.battery]
level = { frame = "0x200", signal = "D" }
voltage = { frame = "0x100", signal = "A" }
positive = "charging"

[frame.can.0x100]
extended = true
signals = [{ name = "A", start_bit = 0, bit_length = 8, unit = "a" }, { name = "D", start_bit = 24, bit_length = 8, unit = "source" }]

[frame.can.0x0100]
signals = [{ name = "A", start_bit = 8, bit_length = 8, unit = "second" }]

[frame.can.256]
signals = [{ name = "B", start_bit = 8, bit_length = 8, unit = "third" }]

[frame.can.0x200]
mirror_of = "0x100"
signals = [{ name = "D", start_bit = 0, bit_length = 4, unit = "own" }, { name = "D", start_bit = 24, bit_length = 8, unit = "under" }, { name = "C", start_bit = 24, bit_length = 8, unit = "c" }]
"#;
const MIRROR: [&str; 3] = ["frame", "can", "0x200"];

#[test]
fn a_name_that_is_gone_is_not_given_to_a_signal_the_mirror_hid() {
    let level = |text: &str| units(text)["node.product.device.battery.level"].clone();
    let c = |start_bit: u32| json!({ "name": "C", "start_bit": start_bit, "bit_length": 8, "unit": "c" });
    let why = "[node.product.device] refers to a signal 'D' of frame '0x200', which it didn't have, and this would uncover one called that, which the frame's own signals or mux hid; rename that one, or take the reference out, first";

    let gone = apply(LAYERS, &[remove(&MIRROR, 0)]);
    assert_eq!(level(&gone), None);
    let own_hidden = [remove(&MIRROR, 1), writes(&MIRROR, 1, &c(40))[0].clone()];
    for op in &own_hidden {
        assert_eq!(refused(&gone, op), why);
    }

    let gone = apply(&gone, &[remove(&MIRROR, 0)]);
    assert_eq!(level(&gone), None);
    let uncover = [remove(&MIRROR, 0), writes(&MIRROR, 0, &c(40))[0].clone()];
    let renamed = json!({ "name": "E", "start_bit": 24, "bit_length": 8, "unit": "source" });
    let no_reference = json!({ "op": "SetDeviceBattery", "node": "product" });
    for op in uncover {
        assert_eq!(refused(&gone, &op), why);
        let after = apply(&gone, &[writes(&PLAIN, 1, &renamed)[0].clone(), op.clone()]);
        assert_eq!(level(&after), None);
        apply(&gone, &[no_reference.clone(), op]);
    }
}

#[test]
fn a_mux_of_its_own_taken_from_a_mirror_does_not_give_a_name_that_is_gone() {
    let own_mux =
        format!("{PACK}\n[frame.can.0x200.mux]\nname = \"Own\"\nstart_bit = 16\nbit_length = 8\n");
    assert_eq!(units(&own_mux)["node.product.device.battery.current"], None);
    let delete = json!({ "op": "DeleteAtPath", "path": ["frame", "can", "0x200", "mux"] });
    assert!(refused(&own_mux, &delete).contains("would uncover one called that"));
}

#[test]
fn a_name_that_is_gone_may_come_with_a_frame_the_mirror_is_set_to() {
    let text = PACK.replace("mirror_of = \"0x100\"\n", "");
    assert_eq!(units(&text)["node.product.device.battery.current"], None);
    let mirror = json!({ "op": "UpsertFrame", "protocol": "can", "key": "0x200",
        "value": { "mirror_of": "0x100" } });
    assert_eq!(units(&apply(&text, &[mirror])), units(PACK));
}

#[test]
fn an_own_signal_taken_from_a_mirror_shows_the_sources_of_the_same_name_and_bits() {
    let text = LAYERS
        .replace("name = \"D\", start_bit = 0", "name = \"Z\", start_bit = 0")
        .replace(
            "name = \"C\", start_bit = 24",
            "name = \"C\", start_bit = 40",
        );
    assert_eq!(
        units(&text)["node.product.device.battery.level"].as_deref(),
        Some("under")
    );
    let after = apply(&text, &[remove(&MIRROR, 1)]);
    assert_eq!(
        units(&after)["node.product.device.battery.level"].as_deref(),
        Some("source")
    );
}

#[test]
fn a_frame_is_not_deleted_while_others_of_its_number_would_take_the_reference() {
    let delete = json!({ "op": "DeleteAtPath", "path": PLAIN });
    let text = LAYERS.replace("mirror_of = \"0x100\"\n", "");
    assert_eq!(
        refused(&text, &delete),
        "[node.product.device] refers to frame '0x100', and this would leave that to '0x0100'; change [node.product.device] first"
    );
    apply(
        &text,
        &[
            json!({ "op": "SetDeviceBattery", "node": "product" }),
            delete,
        ],
    );
}

#[test]
fn a_mirror_pointed_at_another_frame_does_not_change_what_a_reference_means() {
    let other = format!(
        "{PACK}\n[frame.can.0x400]\nsignals = [{{ name = \"B\", start_bit = 0, bit_length = 4, unit = \"z\" }}]\n"
    );
    let point = json!({ "op": "UpsertFrame", "protocol": "can", "key": "0x200",
        "value": { "mirror_of": "0x400" } });
    assert!(refused(&other, &point).contains("would make that a different signal"));
}

const EXTENDED: &str = "\n[frame.can.0x0100]\nextended = true\ninterval_ms = 1\n\
     signals = [{ name = \"A\", start_bit = 0, bit_length = 8, unit = \"x\" }]\n";

#[test]
fn an_extended_frame_with_the_same_number_does_not_take_the_references() {
    let add = json!({ "op": "UpsertFrame", "protocol": "can", "key": "0x0100", "value": {
        "extended": true, "signals": [{ "name": "A", "start_bit": 0, "bit_length": 8, "unit": "x" }]
    } });
    let both = respells(
        PACK,
        &add,
        "node.product.device.battery.level",
        ("0x100", "A"),
    );
    for op in rename_frames("0x100", "0x300") {
        respells(
            &both,
            &op,
            "node.product.device.battery.level",
            ("0x300", "A"),
        );
    }

    let text = format!("{PACK}{EXTENDED}").replace("\"256\"", "\"0x100\"");
    let delete = json!({ "op": "DeleteAtPath", "path": PLAIN });
    let text = text.replace("mirror_of = \"0x100\"\n", "");
    assert_eq!(
        refused(&text, &delete),
        "[node.product.device] refers to frame '0x100', and this would leave that to '0x0100'; change [node.product.device] first"
    );
}

#[test]
fn a_used_frame_is_not_put_in_the_file_twice() {
    let add = json!({ "op": "AddFrame", "protocol": "can", "key": "0x0100", "frame": {} });
    assert_eq!(
        refused(PACK, &add),
        "frame '0x100' would be in the file twice, spelt differently, and [node.product.device] refers to it; give one of them another id first"
    );
}

#[test]
fn a_reference_with_a_protocol_of_its_own_is_left_alone() {
    let text = PACK.replace(
        "{ frame = \"256\"",
        "{ protocol = \"uds\", frame = \"0x100\"",
    );
    for op in rename_frames("0x100", "0x101") {
        let after = apply(&text, &[op]);
        assert!(
            after.contains("level = { protocol = \"uds\", frame = \"0x100\", signal = \"A\" }"),
            "{after}"
        );
    }
}

mod protocol {
    use super::*;

    const REGISTER: &str = "\n[frame.modbus.0x100]\nregister_number = 1\n\
         signals = [{ name = \"A\", start_bit = 0, bit_length = 16, unit = \"r\" }]\n";

    fn in_use(text: &str) -> Result<DeviceProtocol, ProtocolError> {
        Catalogue::parse(text).unwrap().device_protocol("product")
    }

    fn add_register() -> Json {
        json!({ "op": "AddFrame", "protocol": "modbus", "key": "out",
            "frame": { "registerNumber": 5 } })
    }

    #[test]
    fn a_frame_of_a_second_protocol_writes_down_the_one_the_references_are_in() {
        let text = PACK.replace("protocol = \"can\"\n", "");
        let after = apply(&text, &[add_register()]);
        assert_eq!(in_use(&after), Ok(DeviceProtocol::Can));
        assert_eq!(units(&after), units(&text));
        assert_eq!(
            apply(PACK, &[add_register()]).matches("protocol").count(),
            1
        );

        let inline = "node = { product = { device = { identify = { frame = \"0x1\", signal = \"A\" } } } }\n\
             frame = { can = { 0x1 = { signals = [{ name = \"A\", start_bit = 0, bit_length = 8 }] } } }\n";
        let after = apply(inline, &[add_register()]);
        assert!(
            after.starts_with(
                "node = { product = { device = { identify = { frame = \"0x1\", signal = \"A\" }, protocol = \"can\" } } }\n"
            ),
            "{after}"
        );
    }

    #[test]
    fn with_no_reference_to_keep_the_second_protocol_is_left_to_be_reported() {
        let text = "[node.product.device]\nkind = \"x\"\n[frame.can.0x1]\n";
        let after = apply(text, &[add_register()]);
        assert_eq!(in_use(&after), Err(ProtocolError::Undecided));
    }

    #[test]
    fn a_protocol_left_out_of_a_save_stays_where_the_file_needs_it() {
        let text = format!("{PACK}{REGISTER}");
        let save = json!({ "op": "SetDevice", "node": "product","device": { "kind": "battery" } });
        assert_eq!(
            in_use(&apply(&text, std::slice::from_ref(&save))),
            Ok(DeviceProtocol::Can)
        );
        assert!(!apply(PACK, &[save]).contains("protocol"));
    }

    #[test]
    fn another_protocol_is_refused_while_a_reference_would_mean_something_else() {
        let set = |protocol: &str| json!({ "op": "SetTable", "path": ["node", "product", "device"], "value": { "protocol": protocol } });
        let text = format!("{PACK}{REGISTER}").replace("\"256\"", "\"0x100\"");
        assert_eq!(
            refused(&text, &set("modbus")),
            "[node.product.device] refers to signal 'A' of frame '0x100' over can, and protocol 'modbus' would change what that is; take the reference out first"
        );
        assert!(refused(PACK, &set("uds")).contains("would change what"));
        let after = apply(PACK, &[set("modbus")]);
        assert!(units(&after).values().all(Option::is_none), "{after}");
    }

    #[test]
    fn naming_the_protocol_where_none_could_be_told_is_allowed() {
        let text = format!("{PACK}{REGISTER}").replace("protocol = \"can\"\n", "");
        assert_eq!(in_use(&text), Err(ProtocolError::Undecided));
        let set = json!({ "op": "SetDevice", "node": "product","device": { "protocol": "can" } });
        assert_eq!(units(&apply(&text, &[set])), units(PACK));
    }
}

mod series {
    use super::*;

    const NAMES: [&str; 4] = ["A", "B", "C", "E"];

    type Edits = fn(&str) -> Vec<Json>;

    /// Every list of signals in the CAN frames, by the path of its owner.
    fn lists(text: &str) -> Vec<(Vec<String>, Vec<Json>)> {
        fn walk(owner: &Json, path: Vec<String>, lists: &mut Vec<(Vec<String>, Vec<Json>)>) {
            let signals = owner["signals"].as_array().cloned().unwrap_or_default();
            lists.push((path.clone(), signals));
            for (case, body) in owner["mux"].as_object().into_iter().flatten() {
                if body.is_object() {
                    let step = ["mux".to_string(), case.clone()];
                    walk(body, [&path[..], &step].concat(), lists);
                }
            }
        }
        let mut found = Vec::new();
        for (key, frame) in frames(text) {
            let path = ["frame", "can", &key].map(str::to_string).to_vec();
            walk(&frame, path, &mut found);
        }
        found
    }

    fn frames(text: &str) -> serde_json::Map<String, Json> {
        let root: toml::Value = toml::from_str(text).unwrap();
        let root = serde_json::to_value(root).unwrap();
        root["frame"]["can"]
            .as_object()
            .cloned()
            .unwrap_or_default()
    }

    /// Edits of signals, in the form's way and by rewriting the list.
    fn signal_edits(text: &str) -> Vec<Json> {
        let mut ops = Vec::new();
        let lists = lists(text);
        for (owner, signals) in &lists {
            let path: Vec<&str> = owner.iter().map(String::as_str).collect();
            let rewrite = |signals: Vec<Json>| json!({ "op": "SetTable", "path": owner, "value": { "signals": signals } });
            for (index, signal) in signals.iter().enumerate() {
                for name in NAMES {
                    let mut renamed = signal.clone();
                    renamed["name"] = name.into();
                    ops.push(writes(&path, index, &renamed)[0].clone());
                    let mut whole = signals.clone();
                    whole[index] = renamed;
                    ops.push(rewrite(whole));
                }
                ops.push(remove(&path, index));
                let mut moved = signal.clone();
                moved["start_bit"] = 48.into();
                ops.push(writes(&path, index, &moved)[0].clone());
            }
            let added = json!({ "name": "B", "start_bit": 56, "bit_length": 4, "unit": "new" });
            ops.push(json!({ "op": "UpsertSignal", "ownerPath": owner, "signal": form(&added) }));
        }
        ops
    }

    /// Edits of frames, cases, and which frame is mirrored.
    fn frame_edits(text: &str) -> Vec<Json> {
        let mut ops = Vec::new();
        let frames = frames(text);
        for (key, frame) in &frames {
            for new in ["0x100", "0x0100", "0x200", "0x300"] {
                ops.push(rename_key(&["frame", "can"], key, new));
            }
            for extended in [true, false] {
                ops.push(json!({ "op": "UpsertFrame", "protocol": "can", "key": key,
                    "value": { "extended": extended } }));
            }
            ops.push(json!({ "op": "DeleteAtPath", "path": ["frame", "can", key] }));
            ops.push(json!({ "op": "UpsertFrame", "protocol": "can", "key": key,
                "value": {}, "managedKeys": ["mirror_of"] }));
            let Some(mux) = frame["mux"].as_object() else {
                continue;
            };
            let parent = ["frame", "can", key, "mux"];
            for (case, _) in mux.iter().filter(|(_, body)| body.is_object()) {
                for new in ["1", "2", "3"] {
                    ops.push(rename_key(&parent, case, new));
                }
            }
            if let Some(moved) = mux.get("1") {
                let (moved, left) = (moved["signals"].clone(), json!({ "signals": [] }));
                ops.push(json!({ "op": "SetTable", "path": parent, "value": {
                    "1": left, "4": { "signals": moved }
                } }));
            }
        }
        for key in ["0x100", "0x0100", "0x300"] {
            if !frames.contains_key(key) {
                let signal = json!({ "name": "A", "start_bit": 0, "bit_length": 8, "unit": "new" });
                ops.push(json!({ "op": "UpsertFrame", "protocol": "can", "key": key,
                    "value": { "extended": key == "0x0100", "signals": [signal] } }));
            }
        }
        ops
    }

    /// Every reference means what it did at the start, something added, or
    /// nothing, and then `validate` says so.
    fn check(text: &str, start: &BTreeMap<&str, Option<String>>, op: &Json) {
        let mut findings = None;
        for (at, unit) in units(text) {
            match unit {
                Some(unit) => assert!(
                    unit == "new" || Some(&unit) == start[at].as_ref(),
                    "{at} means {unit} after {op}\n{text}"
                ),
                None => {
                    let findings = findings.get_or_insert_with(|| validate(text));
                    assert!(
                        findings.iter().any(|f| f.field.starts_with(at)),
                        "{at} means nothing after {op}: {findings:?}\n{text}"
                    );
                }
            }
        }
    }

    /// Checks every text that one edit of each of `turns` in order can reach from
    /// `file`.
    fn run(file: &str, turns: &[Edits]) -> usize {
        let start = units(file);
        let mut texts = BTreeSet::from([file.to_string()]);
        let mut seen = texts.clone();
        for edits in turns {
            let mut next = BTreeSet::new();
            for text in &texts {
                for op in edits(text) {
                    let edit: EditOp = serde_json::from_value(op.clone()).unwrap();
                    match apply_edits(text, &[edit]) {
                        Ok(after) if seen.insert(after.clone()) => {
                            check(&after, &start, &op);
                            next.insert(after);
                        }
                        Ok(_) | Err(DocumentError::Refused(_)) => {}
                        Err(other) => panic!("{other}"),
                    }
                }
            }
            texts = next;
        }
        seen.len()
    }

    #[test]
    fn two_edits_of_any_kind_keep_what_each_reference_means_or_say_so() {
        let all: Edits = |text| [signal_edits(text), frame_edits(text)].concat();
        let gone = apply(LAYERS, &[remove(&MIRROR, 0)]);
        for file in [PACK, LAYERS, &gone] {
            let reached = run(file, &[all, all]);
            assert!(reached > 500, "{reached}");
        }
    }

    #[test]
    fn three_edits_of_frames_and_cases_keep_what_each_reference_means_or_say_so() {
        for file in [PACK, LAYERS] {
            let reached = run(file, &[frame_edits, frame_edits, frame_edits]);
            assert!(reached > 300, "{reached}");
        }
    }
}
