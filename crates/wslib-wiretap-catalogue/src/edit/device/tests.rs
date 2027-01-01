use serde_json::{Value as Json, json};

use crate::device::Device;
use crate::edit::{EditOp, apply_edit, apply_edits};
use crate::model::{Frame, Signal};
use crate::validate::validate;
use crate::{Catalogue, DocumentError};

const HYBRID: &str = include_str!("../../device/tests/hybrid_inverter.toml");

/// A file whose node is not described yet.
const BARE: &str = "[node.product]\n";

/// `op`, on the node these files describe.
fn op(mut op: Json) -> EditOp {
    op["node"] = "product".into();
    serde_json::from_value(op).expect("an op")
}

fn apply(text: &str, ops: Vec<Json>) -> String {
    let ops: Vec<_> = ops.into_iter().map(op).collect();
    apply_edits(text, &ops).unwrap()
}

#[track_caller]
fn edit(text: &str, json: Json) -> String {
    apply_edit(text, op(json)).expect("the op applies")
}

#[track_caller]
fn refused(text: &str, json: Json) -> String {
    match apply_edit(text, op(json)) {
        Err(DocumentError::Refused(why)) => why,
        other => panic!("{other:?}"),
    }
}

#[track_caller]
fn device(text: &str) -> Device {
    let catalogue = Catalogue::parse(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let node = catalogue.nodes.into_iter().find(|n| n.name == "product");
    node.expect("the node").device.expect("a device")
}

/// `[[` as a header writes it. Whole, ci.sh's note-link check takes it for a link.
fn headers(text: &str) -> String {
    text.replace("[[ ", "[[").replace(" ]]", "]]")
}

const COMMANDS: &str = r#"[node.product.device.command.charge] # charges
[[ node.product.device.command.charge.step ]]
frame = "a"
write = [ { signal = "one", value = 1 } ]

# about b
[[ node.product.device.command.charge.step ]] # b's header
frame = "b" # b's frame
note = "kept"

[[ node.product.device.command.charge.step.write ]]
signal = "two" # b's write
from = "power"

[[ node.product.device.command.charge.step ]]
frame = "c"

[node.product.device.limits]
writes_per_register_per_day = 30
"#;

const INLINE: &str = r#"[node.product.device.command.charge]
step = [ # the steps
  { frame = "a", write = [{ signal = "one", value = 1 }] }, # beside a
  # above b
  { frame = "b", note = "kept", write = [{ signal = "two", from = "power" }] }, # beside b
  { frame = "c" }
  # the end
]
"#;

const NESTED: &str = r#"node = { product = { device = { command = { charge = { step = [{ frame = "a", write = [{ signal = "one", value = 1 }] }, { frame = "b", note = "kept", write = [{ signal = "two", from = "power" }] }, { frame = "c" }] } } } } }
"#;

const METERS: &str = r#"# grid
[[ node.product.device.meter ]] # by the door
name     = "Grid"
power    = { frame = "a", signal = "P" } # both ways
positive = "importing"
fitted   = "grid"

[node.product.device.meter.imported] # its own table
frame = "b"
signal = "In"
scale = 2

[[ node.product.device.meter ]]
name = " Shed "
exported = { protocol = "uds", frame = "b", signal = "Out" }
voltage = { frame = "a", signal = "V" }
current = { frame = "a", signal = "I" }
frequency = { frame = "a", signal = "F" }
"#;

const INLINE_METERS: &str = r#"[node.product.device]
meter = [ # the meters
  { name = "Grid", power = { frame = "a", signal = "P" }, fitted = "grid" }, # beside Grid
  # above Shed
  { name = "Shed", imported = { frame = "b", signal = "In" } }
]
"#;

fn frames(text: &str) -> Vec<String> {
    let steps = &device(text).commands["charge"].steps;
    steps
        .iter()
        .map(|s| s.frame.clone().unwrap_or_default())
        .collect()
}

mod whole {
    use super::*;

    /// A served part, as an op sends it back.
    fn sent(value: &impl serde::Serialize) -> Json {
        serde_json::to_value(value).unwrap()
    }

    fn signal(signal: &Signal) -> Json {
        let mut fields = sent(signal);
        fields["byteOrder"] = fields["endianness"].take();
        fields.as_object_mut().unwrap().remove("endianness");
        fields
    }

    fn frame(frame: &Frame) -> impl Iterator<Item = Json> {
        let owner = ["frame", "modbus", &frame.key];
        let set = json!({
            "op": "SetFrame", "protocol": "modbus", "key": frame.key,
            "frame": {
                "length": frame.modbus_register_count,
                "registerNumber": frame.frame_id,
                "registerType": frame.modbus_register_type,
            }
        });
        let signals = frame
            .signals
            .iter()
            .map(|s| json!({ "op": "UpsertSignal", "ownerPath": owner, "signal": signal(s) }))
            .collect::<Vec<_>>();
        [set].into_iter().chain(signals)
    }

    fn parts(device: &Device) -> Vec<Json> {
        let mut ops = vec![
            json!({ "op": "SetDevice", "device": {
                "kind": device.kind, "make": device.make, "protocol": device.protocol
            } }),
            json!({ "op": "SetDeviceIdentify", "identify": device.identify }),
        ];
        for (name, model) in &device.models {
            ops.push(json!({ "op": "SetDeviceModel", "name": name, "model": model }));
        }
        ops.push(json!({ "op": "SetDeviceBattery", "battery": device.battery }));
        ops.push(json!({ "op": "SetDeviceSolarTotal", "total": device.solar_total }));
        for input in &device.solar {
            ops.push(json!({ "op": "SetDeviceSolar", "input": input }));
        }
        for meter in &device.meters {
            ops.push(json!({ "op": "SetDeviceMeter", "meter": meter }));
        }
        ops.push(json!({ "op": "SetDeviceCapability", "capability": device.capability }));
        for (name, command) in &device.commands {
            ops.push(json!({ "op": "SetDeviceCommand", "name": name }));
            for step in &command.steps {
                ops.push(json!({ "op": "SetDeviceStep", "command": name, "step": step }));
            }
        }
        ops.push(json!({ "op": "SetDeviceLimits", "limits": device.limits }));
        for entry in &device.tried_on {
            ops.push(json!({ "op": "SetDeviceTriedOn", "entry": entry }));
        }
        ops
    }

    #[test]
    fn the_formats_example_is_built_from_nothing_by_typed_ops_alone() {
        let wanted = Catalogue::parse(HYBRID).unwrap();
        let mut ops = vec![
            json!({
                "op": "SetMeta",
                "meta": { "name": "Hybrid inverter", "version": 1, "defaultFrame": "modbus" }
            }),
            json!({
                "op": "SetModbusConfig",
                "config": {
                    "deviceAddress": 1, "port": 502, "registerBase": 0,
                    "defaultByteOrder": "big", "defaultWordOrder": "little"
                }
            }),
            json!({ "op": "SetTable", "path": ["node", "product"], "value": {} }),
        ];
        ops.extend(parts(&device(HYBRID)));
        ops.extend(wanted.frames.iter().flat_map(frame));
        let text = apply("", ops);

        assert_eq!(validate(&text), []);
        assert_eq!(Catalogue::parse(&text).unwrap(), wanted);
        let section = |text: &str| {
            let start = text.find("[node.product.device]").unwrap();
            let end = text.find("[frame.").unwrap();
            let mut section = text[start..end].to_string();
            while section.contains("  =") {
                section = section.replace("  =", " =");
            }
            section
        };
        assert_eq!(section(&text), section(HYBRID));
    }

    #[test]
    fn saving_every_part_unchanged_changes_nothing() {
        for text in [
            HYBRID,
            &headers(COMMANDS),
            INLINE,
            NESTED,
            &headers(METERS),
            INLINE_METERS,
        ] {
            let device = device(text);
            let mut ops = parts(&device);
            for op in &mut ops {
                match op["op"].as_str().unwrap() {
                    "SetDeviceStep" => {
                        let steps = &device.commands[op["command"].as_str().unwrap()].steps;
                        let at = steps.iter().position(|s| sent(s) == op["step"]).unwrap();
                        op["index"] = at.into();
                    }
                    "SetDeviceMeter" => {
                        let at = device.meters.iter().position(|m| sent(m) == op["meter"]);
                        op["index"] = at.into();
                    }
                    "SetDeviceTriedOn" => op["index"] = 0.into(),
                    _ => {}
                }
            }
            if device.kind.is_none() {
                ops.retain(|op| op["op"] != "SetDevice");
            }
            assert_eq!(apply(text, ops), text);
        }
    }

    #[test]
    fn a_part_is_written_in_an_inline_device_too() {
        let mut wanted = device(HYBRID);
        wanted.protocol = wanted.protocol_in_use;
        let text = apply("node = { product = { device = {} } }\n", parts(&wanted));
        assert_eq!(text.lines().count(), 1, "{text}");
        let start = "node = { product = { device = { kind = \"inverter\"";
        assert!(text.starts_with(start), "{text}");
        assert_eq!(device(&text), wanted);
    }
}

mod parts {
    use super::*;

    const BATTERY: &str = r#"[node.product.device.battery]
# the pack
level   = { frame = "a", signal = "SoC" } # percent
vendor = 1

[node.product.device.battery.current] # its own table
frame = "a"
signal = "I"
scale = 2
"#;

    #[test]
    fn an_op_owns_the_keys_it_models_and_no_other() {
        let text = edit(
            "[node.product.device] # the product\nkind = \"inverter\" # hybrid\nmake = \"X\"\nvendor = 1\n",
            json!({ "op": "SetDevice", "device": { "kind": " heat pump ", "make": " " } }),
        );
        assert_eq!(
            text,
            "[node.product.device] # the product\nkind = \"heat pump\" # hybrid\nvendor = 1\n"
        );
    }

    #[test]
    fn the_protocol_is_set_and_removed_but_one_this_version_does_not_know_is_kept() {
        let set = |text: &str, protocol: Json| {
            let device = json!({ "protocol": protocol });
            edit(text, json!({ "op": "SetDevice", "device": device }))
        };
        assert_eq!(
            set("[node.product.device]\n", "can".into()),
            "[node.product.device]\nprotocol = \"can\"\n"
        );
        assert_eq!(
            set("[node.product.device]\nprotocol = \"can\"\n", Json::Null),
            "[node.product.device]\n"
        );
        let unreadable = "[node.product.device]\nprotocol = 5 # what?\n";
        assert_eq!(set(unreadable, Json::Null), unreadable);
        let later = "[node.product.device]\nprotocol = \"uds\" # later\n";
        assert_eq!(set(later, Json::Null), later);
        assert_eq!(
            set(later, "modbus".into()),
            "[node.product.device]\nprotocol = \"modbus\" # later\n"
        );
    }

    #[test]
    fn a_key_this_version_does_not_know_outlives_an_edit() {
        let text = "[node.product.device.battery]\n\
             level = { protocol = \"uds\", frame = \"a\", signal = \"SoC\" }\n\
             power = { frame = \"b\", signal = \"P\" }\n\
             [node.product.device.command.charge]\n\
             step = [{ frame = \"b\", repeat_ms = 9, write = [{ signal = \"P\", value = 1, ramp = 2 }] }]\n";
        let mut battery = device(text).battery.unwrap();
        assert_eq!(battery.level.as_ref().unwrap().unknown_keys, ["protocol"]);
        battery.power.as_mut().unwrap().signal = Some("Q".into());
        let step = &device(text).commands["charge"].steps[0];
        let ops = vec![
            json!({ "op": "SetDeviceBattery", "battery": battery }),
            json!({ "op": "SetDeviceStep", "command": "charge", "index": 0, "step": step }),
        ];
        assert_eq!(apply(text, ops), text.replacen("\"P\" }", "\"Q\" }", 1));
    }

    #[test]
    fn a_reference_is_edited_in_the_form_it_has() {
        let text = edit(
            BATTERY,
            json!({
                "op": "SetDeviceBattery",
                "battery": {
                    "level": { "frame": "b", "signal": "SoC" },
                    "current": { "frame": "b", "signal": "I" },
                    "power": { "frame": "b" },
                    "positive": "charging",
                }
            }),
        );
        assert_eq!(
            text,
            r#"[node.product.device.battery]
# the pack
level   = { frame = "b", signal = "SoC" } # percent
vendor = 1
power = { frame = "b" }
positive = "charging"

[node.product.device.battery.current] # its own table
frame = "b"
signal = "I"
scale = 2
"#
        );
    }

    #[test]
    fn a_reference_left_unset_is_removed_in_either_form() {
        let text = edit(BATTERY, json!({ "op": "SetDeviceBattery", "battery": {} }));
        assert_eq!(text, "[node.product.device.battery]\nvendor = 1\n");
    }

    #[test]
    fn a_name_is_written_as_given_as_it_is_matched_exactly() {
        let text = edit(
            BARE,
            json!({ "op": "SetDeviceIdentify", "identify": { "frame": "a", "signal": " Code " } }),
        );
        let identify = device(&text).identify.unwrap();
        assert_eq!(identify.signal.as_deref(), Some(" Code "));
    }

    #[test]
    fn a_part_left_out_is_removed_and_the_others_stay() {
        for (op, part) in [
            ("SetDeviceIdentify", "identify"),
            ("SetDeviceBattery", "battery"),
            ("SetDeviceLimits", "limits"),
        ] {
            let text = edit(HYBRID, json!({ "op": op }));
            let mut wanted = serde_json::to_value(device(HYBRID)).unwrap();
            assert!(wanted.as_object_mut().unwrap().remove(part).is_some());
            assert_eq!(serde_json::to_value(device(&text)).unwrap(), wanted);
            assert_eq!(edit(&text, json!({ "op": op })), text, "again");
            assert_eq!(edit(BARE, json!({ "op": op })), BARE);
        }
    }

    #[test]
    fn what_the_parser_could_not_read_back_is_refused() {
        for (op, why) in [
            (
                json!({ "op": "SetDeviceLimits", "limits": { "writes_per_register_per_day": 0 } }),
                "writes_per_register_per_day must be above zero",
            ),
            (
                json!({ "op": "SetDeviceCapability", "capability": { "rated": -1 } }),
                "rated must not be negative",
            ),
            (
                json!({ "op": "SetDeviceModel", "name": " ", "model": {} }),
                "a model needs a name",
            ),
            (
                json!({ "op": "SetDeviceCommand", "name": "" }),
                "a command needs a name",
            ),
        ] {
            assert_eq!(refused(BARE, op), why);
        }
        let watts = EditOp::SetDeviceCapability {
            node: "product".into(),
            capability: [(
                crate::device::CapabilityName::Rated,
                crate::device::CapabilitySource::Watts(f64::INFINITY),
            )]
            .into(),
        };
        assert!(matches!(
            apply_edit(BARE, watts),
            Err(DocumentError::Refused(_))
        ));
    }

    #[test]
    fn something_that_is_no_table_is_refused_and_not_overwritten() {
        for (text, op, why) in [
            (
                "node.product.device = 1",
                json!({ "op": "SetDevice", "device": {} }),
                "'node.product.device' is not a table",
            ),
            (
                "[node.product.device]\nmodel = 1",
                json!({ "op": "SetDeviceModel", "name": "A", "model": {} }),
                "'node.product.device.model' is not a table",
            ),
            (
                "[node.product.device]\nsolar = 1",
                json!({ "op": "SetDeviceSolar", "input": {} }),
                "`solar` is not an array of tables",
            ),
        ] {
            assert_eq!(refused(text, op), why);
        }
    }

    #[test]
    fn a_model_is_set_renamed_and_removed_in_any_form() {
        for text in [
            "[node.product.device.model.A] # first\nidentify = 0x0D1B # read\nnote = 1\n\n[node.product.device.model.B]\nidentify = \"b\"\n",
            "[node.product.device.model]\n# above\nA = { identify = 0x0D1B, note = 1 } # first\n\"B\" = { identify = \"b\" }\n",
            "node = { product = { device = { model = { A = { identify = 0x0D1B, note = 1 }, \"B\" = { identify = \"b\" } } } } }\n",
        ] {
            let renamed = edit(
                text,
                json!({ "op": "SetDeviceModel", "name": "A1", "renameFrom": "A", "model": { "identify": 3355 } }),
            );
            let wanted = text
                .replacen("model.A]", "model.A1]", 1)
                .replacen("A =", "A1 =", 1);
            assert_eq!(renamed, wanted);
            let set = edit(
                text,
                json!({ "op": "SetDeviceModel", "name": "B", "model": { "identify": 7 } }),
            );
            assert_eq!(set, text.replace("\"b\"", "7"));
            let removed = edit(text, json!({ "op": "SetDeviceModel", "name": "A" }));
            assert_eq!(
                device(&removed).models.into_keys().collect::<Vec<_>>(),
                ["B"]
            );
            let both =
                json!({ "op": "SetDeviceModel", "name": "B", "renameFrom": "A", "model": {} });
            assert_eq!(refused(text, both), "model 'B' already exists");
            let none =
                json!({ "op": "SetDeviceModel", "name": "C", "renameFrom": "D", "model": {} });
            assert_eq!(refused(text, none), "model 'D' does not exist");
        }
    }

    #[test]
    fn a_capability_changes_between_a_number_and_a_signal_and_keeps_unknown_names() {
        let text = "[node.product.device.capability]\nrated = 10000 # AC\nmax_charge = { frame = \"a\", signal = \"b\" } # DC\nmax_other = 1\n";
        let set = |capability: Json| {
            edit(
                text,
                json!({ "op": "SetDeviceCapability", "capability": capability }),
            )
        };
        assert_eq!(
            set(json!({ "rated": { "frame": "a", "signal": "b" }, "max_charge": 7.5 })),
            "[node.product.device.capability]\nrated = { frame = \"a\", signal = \"b\" } # AC\nmax_charge = 7.5 # DC\nmax_other = 1\n"
        );
        assert_eq!(
            set(json!({})),
            "[node.product.device.capability]\nmax_other = 1\n"
        );
        let empty = json!({ "op": "SetDeviceCapability", "capability": {} });
        assert_eq!(edit(BARE, empty), BARE);
    }

    #[test]
    fn a_solar_input_is_set_by_its_index_and_has_no_direction_to_send() {
        let one = json!({ "voltage": { "frame": "pv", "signal": "V" }, "positive": "charging" });
        for text in [
            headers(
                "[[ node.product.device.solar ]]\nvoltage = { frame = \"a\", signal = \"b\" }\n\n# two\n[[ node.product.device.solar ]]\nname = \"roof\"\n",
            ),
            "[node.product.device]\nsolar = [{ voltage = { frame = \"a\", signal = \"b\" } }, { name = \"roof\" }]\n".to_string(),
        ] {
            let set = edit(&text, json!({ "op": "SetDeviceSolar", "index": 1, "input": one }));
            assert!(set.contains("name = \"roof\""), "{set}");
            assert!(!set.contains("positive"), "{set}");
            let solar = device(&set).solar;
            assert_eq!(solar[1].voltage.as_ref().unwrap().frame.as_deref(), Some("pv"));
            assert_eq!(solar[0], device(&text).solar[0]);

            let added = edit(&text, json!({ "op": "SetDeviceSolar", "input": one }));
            assert_eq!(device(&added).solar.len(), 3);
            let removed = edit(&text, json!({ "op": "SetDeviceSolar", "index": 0 }));
            assert_eq!(device(&removed).solar, device(&text).solar[1..]);
            assert_eq!(
                refused(&text, json!({ "op": "SetDeviceSolar", "index": 2, "input": one })),
                "there is no solar input 3; there are 2"
            );
            assert_eq!(
                refused(&text, json!({ "op": "SetDeviceSolar" })),
                "removing a solar input needs its index"
            );
        }
    }

    const TOTALS: &str = r#"[node.product.device.battery]
charged = { frame = "e", signal = "C" } # lifetime
charged_from_grid = { frame = "e", signal = "G" }
generated = { frame = "e", signal = "S" }

[node.product.device.solar_total] # the whole device
charged = 1
generated = { frame = "e", signal = "S" } # lifetime

[[ node.product.device.solar ]]
charged = 1
generated = { frame = "e", signal = "S1" }
"#;

    #[test]
    fn saving_the_energy_totals_unchanged_changes_nothing() {
        let device = device(TOTALS);
        let ops = vec![
            json!({ "op": "SetDeviceBattery", "battery": device.battery }),
            json!({ "op": "SetDeviceSolarTotal", "total": device.solar_total }),
            json!({ "op": "SetDeviceSolar", "index": 0, "input": device.solar[0] }),
        ];
        assert_eq!(apply(TOTALS, ops), TOTALS);
    }

    #[test]
    fn an_op_owns_its_own_sections_totals_and_keeps_anothers() {
        let total = |signal: &str| json!({ "frame": "f", "signal": signal });
        let set = vec![
            json!({ "op": "SetDeviceBattery", "battery": {
                "discharged": total("D"), "chargedFromSolar": total("P"), "generated": total("X")
            } }),
            json!({ "op": "SetDeviceSolarTotal", "total": { "generated": total("S"), "charged": 2 } }),
            json!({ "op": "SetDeviceSolar", "index": 0, "input": {} }),
        ];
        assert_eq!(
            apply(TOTALS, set),
            r#"[node.product.device.battery]
generated = { frame = "e", signal = "S" }
discharged = { frame = "f", signal = "D" }
charged_from_solar = { frame = "f", signal = "P" }

[node.product.device.solar_total] # the whole device
charged = 1
generated = { frame = "f", signal = "S" } # lifetime

[[ node.product.device.solar ]]
charged = 1
"#
        );
    }

    #[test]
    fn the_whole_solar_total_is_added_and_removed_apart_from_the_inputs() {
        let total = json!({ "generated": { "frame": "e", "signal": "S" } });
        let text = headers("[[ node.product.device.solar ]]\nname = \"roof\"\n");
        let added = edit(
            &text,
            json!({ "op": "SetDeviceSolarTotal", "total": total }),
        );
        assert!(device(&added).solar_total.unwrap().generated.is_some());
        assert_eq!(device(&added).solar.len(), 1);
        assert_eq!(edit(&added, json!({ "op": "SetDeviceSolarTotal" })), text);
    }

    #[test]
    fn saving_a_solar_input_removes_a_stray_direction() {
        for text in [
            headers(
                "[[ node.product.device.solar ]]\npower = { frame = \"a\", signal = \"b\" }\npositive = \"charging\"\n",
            ),
            "[node.product.device]\nsolar = [{ power = { frame = \"a\", signal = \"b\" }, positive = \"charging\" }]\n".to_string(),
        ] {
            let input = json!({ "power": { "frame": "a", "signal": "b" } });
            let saved = edit(&text, json!({ "op": "SetDeviceSolar", "index": 0, "input": input }));
            assert!(!saved.contains("positive"), "{saved}");
            assert_eq!(device(&saved).solar[0].power, device(&text).solar[0].power);
        }
    }

    #[test]
    fn a_meter_is_added_set_and_removed_and_keeps_the_keys_no_op_models() {
        for text in [headers(METERS), INLINE_METERS.to_string()] {
            let set = edit(
                &text,
                json!({
                    "op": "SetDeviceMeter", "index": 0,
                    "meter": {
                        "name": "House", "exported": { "frame": "c", "signal": "Out" },
                        "positive": "exporting"
                    }
                }),
            );
            assert!(set.contains("\"grid\""), "{set}");
            let meters = device(&set).meters;
            assert_eq!(meters[1], device(&text).meters[1]);
            assert_eq!(
                meters[0],
                crate::device::DeviceMeter {
                    name: Some("House".into()),
                    exported: Some(crate::device::SignalRef {
                        frame: Some("c".into()),
                        signal: Some("Out".into()),
                        unknown_keys: Vec::new(),
                    }),
                    positive: Some(crate::device::MeterDirection::Exporting),
                    ..Default::default()
                }
            );

            let added = edit(
                &text,
                json!({ "op": "SetDeviceMeter", "meter": { "name": "Barn" } }),
            );
            assert_eq!(device(&added).meters[2].name.as_deref(), Some("Barn"));
            let removed = edit(&text, json!({ "op": "SetDeviceMeter", "index": 0 }));
            assert_eq!(device(&removed).meters, device(&text).meters[1..]);
            assert_eq!(
                refused(
                    &text,
                    json!({ "op": "SetDeviceMeter", "index": 2, "meter": {} })
                ),
                "there is no meter 3; there are 2"
            );
            assert_eq!(
                refused(&text, json!({ "op": "SetDeviceMeter" })),
                "removing a meter needs its index"
            );
        }
        let first = edit(
            BARE,
            json!({ "op": "SetDeviceMeter", "meter": { "name": "Grid" } }),
        );
        assert_eq!(
            first.strip_prefix(BARE).unwrap().trim_start(),
            headers("[[ node.product.device.meter ]]\nname = \"Grid\"\n")
        );
    }

    #[test]
    fn a_tried_on_entry_is_added_set_and_removed() {
        let added = edit(
            BARE,
            json!({ "op": "SetDeviceTriedOn", "entry": { "model": "A", "firmware": "1" } }),
        );
        assert_eq!(
            added.strip_prefix(BARE).unwrap().trim_start(),
            headers("[[ node.product.device.tried_on ]]\nmodel = \"A\"\nfirmware = \"1\"\n")
        );
        let set = edit(
            &added,
            json!({ "op": "SetDeviceTriedOn", "index": 0, "entry": { "model": "B" } }),
        );
        assert_eq!(device(&set).tried_on[0].model.as_deref(), Some("B"));
        assert_eq!(device(&set).tried_on[0].firmware, None);
        assert_eq!(
            refused(&set, json!({ "op": "SetDeviceTriedOn", "index": 1 })),
            "there is no tried_on entry 2; there are 1"
        );
        assert_eq!(
            edit(&set, json!({ "op": "SetDeviceTriedOn", "index": 0 })),
            BARE
        );
    }
}

mod commands {
    use super::*;

    #[test]
    fn a_command_is_added_once_and_removed_with_its_steps() {
        for text in [&headers(COMMANDS), INLINE, NESTED] {
            let add = json!({ "op": "SetDeviceCommand", "name": "preserve" });
            let added = edit(text, add.clone());
            assert!(device(&added).commands["preserve"].steps.is_empty());
            assert_eq!(edit(&added, add), added);
            let removed = edit(
                &added,
                json!({ "op": "RemoveDeviceCommand", "name": "charge" }),
            );
            assert_eq!(
                device(&removed).commands.into_keys().collect::<Vec<_>>(),
                ["preserve"]
            );
        }
        let gone = json!({ "op": "RemoveDeviceCommand", "name": "charge" });
        assert_eq!(edit(BARE, gone), BARE);
    }

    #[test]
    fn a_renamed_command_keeps_its_steps_and_comments() {
        for text in [&headers(COMMANDS), INLINE, NESTED] {
            let rename =
                json!({ "op": "SetDeviceCommand", "name": "discharge", "renameFrom": "charge" });
            assert_eq!(
                edit(text, rename),
                text.replace("command.charge", "command.discharge")
                    .replace("{ charge =", "{ discharge =")
            );
        }
    }

    #[test]
    fn a_step_goes_only_to_a_command_there_is() {
        let step = json!({ "op": "SetDeviceStep", "command": "charge", "step": {} });
        assert_eq!(refused(BARE, step), "command 'charge' does not exist");
    }

    #[test]
    fn a_step_is_edited_in_its_own_form_and_keeps_what_it_does_not_model() {
        let set = json!({
            "op": "SetDeviceStep", "command": "charge", "index": 1,
            "step": { "frame": "z", "writes": [
                { "signal": "new", "value": "On" },
                { "signal": "two", "from": "min" },
            ]}
        });
        assert_eq!(
            edit(&headers(COMMANDS), set.clone()),
            headers(COMMANDS)
                .replace("frame = \"b\"", "frame = \"z\"")
                .replace("from = \"power\"", "from = \"min\"")
                .replace(
                    "note = \"kept\"\n",
                    &headers(
                        "note = \"kept\"\n\n[[ node.product.device.command.charge.step.write ]]\nsignal = \"new\"\nvalue = \"On\"\n"
                    )
                )
        );
        for text in [INLINE, NESTED] {
            assert_eq!(
                edit(text, set.clone()),
                text.replace("frame = \"b\"", "frame = \"z\"").replace(
                    "[{ signal = \"two\", from = \"power\" }]",
                    "[{ signal = \"new\", value = \"On\" }, { signal = \"two\", from = \"min\" }]"
                )
            );
        }
    }

    #[test]
    fn a_new_step_goes_last_and_an_index_past_the_end_is_refused() {
        for text in [&headers(COMMANDS), INLINE, NESTED] {
            let add =
                json!({ "op": "SetDeviceStep", "command": "charge", "step": { "frame": "d" } });
            let added = edit(text, add);
            assert_eq!(frames(&added), ["a", "b", "c", "d"]);
            assert_eq!(added.matches('#').count(), text.matches('#').count());
            for op in [
                json!({ "op": "SetDeviceStep", "command": "charge", "index": 3, "step": {} }),
                json!({ "op": "SetDeviceStep", "command": "charge", "index": 3 }),
                json!({ "op": "MoveDeviceStep", "command": "charge", "from": 0, "to": 3 }),
                json!({ "op": "MoveDeviceStep", "command": "charge", "from": 3, "to": 0 }),
            ] {
                assert_eq!(refused(text, op), "there is no step 4; there are 3");
            }
        }
        let after_c = "  { frame = \"c\" },\n  { frame = \"d\" }\n  # the end\n]";
        let add = json!({ "op": "SetDeviceStep", "command": "charge", "step": { "frame": "d" } });
        assert!(edit(INLINE, add).contains(after_c));
    }

    #[test]
    fn removing_a_step_takes_its_own_comments_and_no_others() {
        let remove =
            |index: usize| json!({ "op": "SetDeviceStep", "command": "charge", "index": index });
        assert_eq!(
            edit(INLINE, remove(1)),
            r#"[node.product.device.command.charge]
step = [ # the steps
  { frame = "a", write = [{ signal = "one", value = 1 }] }, # beside a
  { frame = "c" }
  # the end
]
"#
        );
        let text = edit(&headers(COMMANDS), remove(1));
        assert_eq!(frames(&text), ["a", "c"]);
        assert!(!text.contains("b's"), "{text}");
        assert_eq!(frames(&edit(NESTED, remove(1))), ["a", "c"]);
    }

    #[test]
    fn a_command_whose_last_step_goes_is_still_a_command() {
        let one = headers("[[ node.product.device.command.charge.step ]]\nframe = \"a\"\n");
        for text in [
            &one,
            "[node.product.device.command.charge]\nstep = [{ frame = \"a\" }]\n",
        ] {
            let empty = edit(
                text,
                json!({ "op": "SetDeviceStep", "command": "charge", "index": 0 }),
            );
            assert_eq!(empty.trim_start(), "[node.product.device.command.charge]\n");
        }
    }

    fn moved(text: &str, from: usize, to: usize) -> String {
        edit(
            text,
            json!({ "op": "MoveDeviceStep", "command": "charge", "from": from, "to": to }),
        )
    }

    #[test]
    fn a_step_moves_either_way_and_to_either_end_with_its_whole_body() {
        for text in [&headers(COMMANDS), INLINE, NESTED] {
            for (from, to, order) in [
                (0, 1, ["b", "a", "c"]),
                (0, 2, ["b", "c", "a"]),
                (1, 2, ["a", "c", "b"]),
                (1, 0, ["b", "a", "c"]),
                (2, 0, ["c", "a", "b"]),
                (1, 1, ["a", "b", "c"]),
            ] {
                let there = moved(text, from, to);
                assert_eq!(frames(&there), order, "{there}");
                let mut wanted = device(text).commands["charge"].steps.clone();
                let step = wanted.remove(from);
                wanted.insert(to, step);
                assert_eq!(device(&there).commands["charge"].steps, wanted);
                assert_eq!(moved(&there, to, from), *text, "back again");
            }
        }
    }

    #[test]
    fn a_moved_step_takes_its_comments_and_leaves_the_layout() {
        assert_eq!(
            moved(INLINE, 1, 0),
            r#"[node.product.device.command.charge]
step = [ # the steps
  # above b
  { frame = "b", note = "kept", write = [{ signal = "two", from = "power" }] }, # beside b
  { frame = "a", write = [{ signal = "one", value = 1 }] }, # beside a
  { frame = "c" }
  # the end
]
"#
        );
        assert_eq!(
            moved(&headers(COMMANDS), 1, 2),
            headers(
                r#"[node.product.device.command.charge] # charges
[[ node.product.device.command.charge.step ]]
frame = "a"
write = [ { signal = "one", value = 1 } ]

[[ node.product.device.command.charge.step ]]
frame = "c"

# about b
[[ node.product.device.command.charge.step ]] # b's header
frame = "b" # b's frame
note = "kept"

[[ node.product.device.command.charge.step.write ]]
signal = "two" # b's write
from = "power"

[node.product.device.limits]
writes_per_register_per_day = 30
"#
            )
        );
    }

    #[test]
    fn a_step_moves_past_tables_written_between_steps() {
        let text = headers(
            "[[ node.product.device.command.charge.step ]]\nframe = \"a\"\n\n[meta]\nname = \"x\"\n\n[[ node.product.device.command.charge.step ]]\nframe = \"b\"\n",
        );
        let there = moved(&text, 0, 1);
        assert_eq!(frames(&there), ["b", "a"]);
        assert_eq!(Catalogue::parse(&there).unwrap().meta.name, "x");
    }

    #[test]
    fn a_reordered_write_keeps_its_own_comment() {
        let text = "[node.product.device.command.charge]\nstep = [{ frame = \"a\", write = [\n  { signal = \"x\", value = 1 }, # x\n  { signal = \"y\", value = 2, note = 1 }, # y\n] }]\n";
        let swapped = edit(
            text,
            json!({
                "op": "SetDeviceStep", "command": "charge", "index": 0,
                "step": { "frame": "a", "writes": [
                    { "signal": "y", "value": 2 }, { "signal": "x", "value": 1 }
                ]}
            }),
        );
        assert_eq!(
            swapped,
            "[node.product.device.command.charge]\nstep = [{ frame = \"a\", write = [\n  { signal = \"y\", value = 2, note = 1 }, # y\n  { signal = \"x\", value = 1 }, # x\n] }]\n"
        );
    }

    #[test]
    fn crlf_and_quoted_names_are_kept() {
        let text = INLINE.replace('\n', "\r\n");
        assert_eq!(moved(&moved(&text, 1, 0), 0, 1), text);
        let quoted = "[node.product.device.command.\"my own\"]\nstep = [{ frame = \"a\" }]\n";
        let set = json!({
            "op": "SetDeviceStep", "command": "\"my own\"", "index": 0, "step": { "frame": "b" }
        });
        assert_eq!(edit(quoted, set), quoted.replace("\"a\"", "\"b\""));
    }
}
