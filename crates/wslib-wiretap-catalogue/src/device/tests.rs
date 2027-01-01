use std::error::Error;

use rust_decimal::Decimal;
use rust_decimal_macros::dec;
use wslib_modbus::WriteBank;

use super::modbus::join;
use super::*;
use crate::model::{Catalogue, Frame, LimitKey, Protocol, ValidationError};

mod energy;
mod kinds;
mod meters;
mod nodes;
mod transports;

const HYBRID: &str = include_str!("tests/hybrid_inverter.toml");
/// The node whose device these files describe.
const NODE: &str = "product";

#[track_caller]
fn device(text: &str) -> Device {
    let product = Catalogue::parse(text).unwrap();
    product.product(NODE).unwrap().device.clone()
}

#[track_caller]
fn capitalised(findings: Vec<ValidationError>) -> Vec<ValidationError> {
    for finding in findings.iter().filter(|f| !f.field.starts_with("meta.")) {
        let first = finding.message.chars().next().unwrap();
        assert!(first.is_uppercase(), "{finding:?}");
    }
    findings
}

#[track_caller]
fn validate(text: &str) -> Vec<ValidationError> {
    capitalised(crate::validate::validate(text))
}

#[track_caller]
fn notes(text: &str) -> Vec<ValidationError> {
    capitalised(super::notes(text))
}

/// `text` with each `from` replaced where it is first found.
fn edited(text: &str, edits: &[(&str, &str)]) -> String {
    edits.iter().fold(text.to_string(), |text, (from, to)| {
        assert!(text.contains(from), "{from:?} is not in the file");
        text.replacen(from, to, 1)
    })
}

fn hybrid(edits: &[(&str, &str)]) -> String {
    edited(HYBRID, edits)
}

fn fields(findings: &[ValidationError]) -> Vec<&str> {
    findings.iter().map(|f| f.field.as_str()).collect()
}

/// The one finding `text` has is on `field` and says `message`.
#[track_caller]
fn one_finding(text: &str, field: &str, message: &str) {
    let findings = validate(text);
    assert_eq!(fields(&findings), [field], "{findings:?}");
    assert!(findings[0].message.contains(message), "{findings:?}");
}

/// Commands on one holding frame at `register`: `signals`, and a self_consume
/// of one step that writes `writes`.
fn small(signals: &str, writes: &str) -> String {
    format!(
        r#"
[meta]
name = "x"
[node.product.device]
identify = {{ frame = "id", signal = "Code" }}
[node.product.device.model.A]
identify = 1
[node.product.device.command.self_consume]
step = [{{ frame = "out", write = [{writes}] }}]
[node.product.device.command.charge]
step = [{{ frame = "out", write = [{writes}] }}]
[frame.modbus.id]
register_number = 1
signals = [{{ name = "Code", start_bit = 0, bit_length = 16 }}]
[frame.modbus.out]
register_number = 100
signals = [{signals}]
"#
    )
}

fn reference(frame: &str, signal: &str) -> SignalRef {
    SignalRef {
        frame: Some(frame.into()),
        signal: Some(signal.into()),
        ..SignalRef::default()
    }
}

fn identified(text: &str, read: i64) -> IdentifiedDevice {
    Catalogue::parse(text)
        .unwrap()
        .identify(NODE, &IdentifyValue::Number(read))
        .unwrap()
}

fn plan(
    text: &str,
    command: CommandName,
    amounts: &[(FromName, Decimal)],
) -> Result<Vec<WriteRequest>, PlanError> {
    let read = if text.contains("identify = 3355") {
        3355
    } else {
        1
    };
    identified(text, read).plan(command, &amounts.iter().copied().collect())
}

/// The one step a [`small`] file's charge makes.
#[track_caller]
fn sent(text: &str, amounts: &[(FromName, Decimal)]) -> Vec<u16> {
    let mut steps = plan(text, CommandName::Charge, amounts).unwrap();
    assert_eq!(steps.len(), 1);
    let WriteRequest::Modbus { values, .. } = steps.remove(0);
    values
}

/// Why the write at fault is refused.
#[track_caller]
fn refusal(text: &str, amounts: &[(FromName, Decimal)]) -> WriteError {
    match plan(text, CommandName::Charge, amounts) {
        Err(PlanError::Step {
            source: StepError::Write(refused),
            ..
        }) => *refused.reason,
        other => panic!("{other:?}"),
    }
}

#[track_caller]
fn step_refusal(text: &str, amounts: &[(FromName, Decimal)]) -> StepError {
    match plan(text, CommandName::Charge, amounts) {
        Err(PlanError::Step { source, .. }) => source,
        other => panic!("{other:?}"),
    }
}

const CHARGE: &[(FromName, Decimal)] = &[
    (FromName::Power, dec!(3000)),
    (FromName::MaxChargePower, dec!(6000)),
];

mod parse {
    use super::*;

    #[test]
    fn every_part_of_the_section_is_read() {
        let device = device(HYBRID);
        assert_eq!(device.kind.as_deref(), Some("inverter"));
        assert_eq!(device.make.as_deref(), Some("Sungrow"));
        assert_eq!(
            device.identify,
            Some(reference("device_info", "Device_Type_Code"))
        );
        assert_eq!(
            device.models["SH10RS"].identify,
            Some(IdentifyValue::Number(3355))
        );
        let battery = device.battery.unwrap();
        assert_eq!(
            battery.level,
            Some(reference("battery_status", "Battery_SoC"))
        );
        assert_eq!(battery.power, None);
        assert_eq!(battery.positive, Some(FlowDirection::Discharging));
        assert_eq!(
            device.capability[&CapabilityName::MaxCharge],
            CapabilitySource::Watts(10000.0)
        );
        assert_eq!(
            device.capability[&CapabilityName::Rated],
            CapabilitySource::Signal(reference("device_info", "Inverter_Rated_Output"))
        );
        let charge = &device.commands["charge"].steps;
        assert_eq!(charge.len(), 2);
        assert_eq!(
            charge[0].writes[1],
            CommandWrite {
                signal: Some("Forced_Charge_Discharge_Cmd".into()),
                value: Some(WriteValue::Name("Charge".into())),
                ..CommandWrite::default()
            }
        );
        assert_eq!(charge[1].writes[1].from.as_deref(), Some("min"));
        assert_eq!(device.limits.unwrap().writes_per_register_per_day, Some(30));
        assert_eq!(device.tried_on[0].model.as_deref(), Some("SH10RS"));
    }

    #[test]
    fn inline_tables_and_sub_tables_read_the_same() {
        let sub_tables = hybrid(&[
            (
                "level   = { frame = \"battery_status\", signal = \"Battery_SoC\" }\n",
                "",
            ),
            (
                "[node.product.device.capability]",
                "[node.product.device.battery.level]\nframe = \"battery_status\"\nsignal = \"Battery_SoC\"\n[node.product.device.capability]",
            ),
            (
                "write = [ { signal = \"EMS_Mode\", value = \"Self-Consume\" } ]",
                "[[ node.product.device.command.self_consume.step.write ]]\nsignal = \"EMS_Mode\"\nvalue = \"Self-Consume\"",
            ),
        ]);
        assert_eq!(device(&sub_tables), device(HYBRID));
    }

    #[test]
    fn a_solar_input_is_read_for_each_table() {
        let input = "[[ node.product.device.solar ]]\npower = { frame = \"a\", signal = \"b\" }\n";
        let device = device(&format!("{input}{input}"));
        assert_eq!(device.solar.len(), 2);
    }

    #[test]
    fn a_file_without_the_section_has_no_device_key_and_still_serves_min_and_max() {
        let json = serde_json::to_value(
            Catalogue::parse(
                "[meta]\nname = \"x\"\n[frame.modbus.1]\n\
                 signals = [{ name = \"A\", start_bit = 0, bit_length = 16, min = 1, max = 2 }]",
            )
            .unwrap(),
        )
        .unwrap();
        assert!(json["nodes"][0].get("device").is_none());
        let signal = &json["frames"][0]["signals"][0];
        assert_eq!((&signal["min"], &signal["max"]), (&1.0.into(), &2.0.into()));
        assert!(signal.get("writable").is_none());
    }

    #[test]
    fn the_model_survives_json() {
        let catalogue = Catalogue::parse(HYBRID).unwrap();
        let json = serde_json::to_string(&catalogue).unwrap();
        assert_eq!(serde_json::from_str::<Catalogue>(&json).unwrap(), catalogue);
    }

    #[test]
    fn a_malformed_part_loses_neither_the_frames_nor_the_other_parts() {
        let whole = Catalogue::parse(HYBRID).unwrap();
        for (from, to, lost) in [
            (
                "kind = \"inverter\"",
                "kind = 1",
                "node.product.device.kind",
            ),
            ("port = 502", "port = 70000", "meta.modbus.port"),
            (
                "identify = 3355",
                "identify = [1]",
                "node.product.device.model.SH10RS.identify",
            ),
            (
                "positive = \"discharging\"",
                "positive = \"up\"",
                "node.product.device.battery.positive",
            ),
            (
                "max_charge    = 10000",
                "max_charge = \"lots\"",
                "node.product.device.capability.max_charge",
            ),
            (
                "writes_per_register_per_day = 30",
                "writes_per_register_per_day = 0",
                "node.product.device.limits.writes_per_register_per_day",
            ),
        ] {
            let text = hybrid(&[(from, to)]);
            let catalogue = Catalogue::parse(&text).unwrap();
            assert_eq!(catalogue.frames, whole.frames, "{to}");
            assert_eq!(device(&text).commands, device(HYBRID).commands, "{to}");
            assert!(fields(&validate(&text)).contains(&lost), "{to}");
        }
        one_finding(
            "node.product.device = 1\n[meta]\nname = \"x\"",
            "node.product.device",
            "table",
        );
    }

    #[test]
    fn a_malformed_step_keeps_the_index_of_the_steps_after_it() {
        let text = "[node.product.device.command.charge]\nstep = [1, { frame = \"a\", write = [2, { signal = \"b\" }] }]";
        let steps = &device(text).commands["charge"].steps;
        assert_eq!(steps[1].frame.as_deref(), Some("a"));
        assert_eq!(steps[1].writes[1].signal.as_deref(), Some("b"));
    }

    #[test]
    fn a_write_half_filled_in_is_kept_as_written() {
        let writes = |write: &str| {
            let text =
                format!("[node.product.device.command.charge]\nstep = [{{ write = [{write}] }}]");
            device(&text).commands["charge"].steps[0].writes[0].clone()
        };
        let both = writes("{ signal = \"a\", value = 1, from = \"power\" }");
        assert_eq!(both.value, Some(WriteValue::Number(1.0)));
        assert_eq!(both.from.as_deref(), Some("power"));
        let neither = writes("{ signal = \"a\" }");
        assert_eq!((neither.value, neither.from), (None, None));
        let unknown = writes("{ signal = \"a\", from = \"sunshine\" }");
        assert_eq!(unknown.from.as_deref(), Some("sunshine"));
    }

    #[test]
    fn a_skipped_signal_leaves_the_others_their_limits() {
        let text = small(
            r#"{ name = "Bad", start_bit = 0, bit_length = 80, max = 1 },
               { name = "A", start_bit = 0, bit_length = 16, min = 2, max = 3, writable = true }"#,
            r#"{ signal = "A", from = "min" }"#,
        );
        let catalogue = Catalogue::parse(&text).unwrap();
        let signals = &catalogue.frames[1].signals;
        assert_eq!(signals.len(), 1);
        assert_eq!(
            (signals[0].min, signals[0].max, signals[0].writable),
            (Some(2.0), Some(3.0), Some(true))
        );
    }
}

mod names {
    use super::*;

    #[test]
    fn every_name_is_served_as_the_file_spells_it() {
        fn check<T: serde::Serialize + Copy>(all: &[T], text: impl Fn(T) -> &'static str) {
            for name in all {
                assert_eq!(serde_json::to_value(name).unwrap(), text(*name));
            }
        }
        check(CommandName::ALL, CommandName::as_str);
        check(FromName::ALL, FromName::as_str);
        check(CapabilityName::ALL, CapabilityName::as_str);
        check(KindName::ALL, KindName::as_str);
    }

    #[test]
    fn every_name_is_described_in_one_sentence() {
        let commands = COMMANDS.iter().map(|c| c.description);
        let froms = FROM_NAMES.iter().map(|f| f.description);
        let capabilities = CAPABILITIES.iter().map(|c| c.description);
        let kinds = KINDS.iter().map(|k| k.description);
        for description in commands.chain(froms).chain(capabilities).chain(kinds) {
            assert!(
                description.starts_with(|c: char| c.is_ascii_uppercase())
                    && description.ends_with('.')
                    && !description.contains('`'),
                "{description:?}"
            );
        }
    }

    #[test]
    fn the_lists_are_served_as_data() {
        use serde_json::json;
        assert_eq!(
            json!(COMMANDS)[5],
            json!({
                "name": "limit_solar",
                "description": "Hold the panels to the most they may make.",
                "takes": ["max_solar_power", "min"],
            })
        );
        assert_eq!(
            json!(FROM_NAMES)[0],
            json!({
                "name": "power",
                "description": "The rate for this command; the command gives the direction.",
                "unit": "watts",
            })
        );
        assert_eq!(json!(FROM_NAMES)[7]["unit"], "percent");
        assert_eq!(
            json!(FROM_NAMES)[8],
            json!({ "name": "min", "description": "The signal's own min." })
        );
        assert_eq!(
            json!(CAPABILITIES)[1],
            json!({
                "name": "max_charge",
                "description": "The most the battery can charge at.",
                "unit": "watts",
            })
        );
        assert_eq!(
            json!(KINDS)[2],
            json!({
                "name": "meter",
                "description": "A meter of power, energy or both.",
                "commands": [],
                "capabilities": [],
            })
        );
    }

    #[test]
    fn only_a_forced_command_takes_a_rate() {
        for command in COMMANDS {
            let forced = matches!(command.name, CommandName::Charge | CommandName::Discharge);
            assert_eq!(command.takes.contains(&FromName::Power), forced);
        }
    }

    #[test]
    fn an_amount_is_in_watts_unless_it_says_percent() {
        for name in FromName::ALL {
            let unit = match name {
                FromName::Min => None,
                FromName::MaxOutputPercent => Some(AmountUnit::Percent),
                _ => Some(AmountUnit::Watts),
            };
            assert_eq!(name.unit(), unit);
        }
    }
}

mod findings {
    use super::*;

    const POWER: &str = "node.product.device.command.charge.step[0].write[2]";
    const LIMITS: &str = "frame.modbus.battery_power_limits";
    const POWER_SIGNAL: &str = "frame.modbus.ems_control.signal[2]";

    #[test]
    fn the_formats_own_example_has_none() {
        let findings = validate(HYBRID);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn a_reference_to_nothing() {
        one_finding(
            &hybrid(&[("signal = \"Battery_SoC\" }", "signal = \"Battery_Soc\" }")]),
            "node.product.device.battery.level.signal",
            "no signal 'Battery_Soc'",
        );
        one_finding(
            &hybrid(&[(
                "rated         = { frame = \"device_info\"",
                "rated = { frame = \"info\"",
            )]),
            "node.product.device.capability.rated.frame",
            "no [frame.modbus.info]",
        );
        one_finding(
            &hybrid(&[("frame = \"battery_power_limits\"", "frame = \"limits\"")]),
            "node.product.device.command.charge.step[1].frame",
            "no [frame.modbus.limits]",
        );
        one_finding(
            &hybrid(&[
                ("signal = \"Battery_SoC\" }", "}"),
                (
                    "signal = \"Battery_Voltage\" }",
                    "signal = \"Battery_Voltage\"}",
                ),
            ])
            .replace("\"battery_status\", }", "\"battery_status\" }"),
            "node.product.device.battery.level",
            "a frame and a signal",
        );
    }

    #[test]
    fn a_reference_to_a_frame_of_another_protocol() {
        let text = hybrid(&[
            (
                "level   = { frame = \"battery_status\"",
                "level = { frame = \"0x100\"",
            ),
            (
                "make = \"Sungrow\"",
                "make = \"Sungrow\"\nprotocol = \"modbus\"",
            ),
            (
                "[frame.modbus.device_info]",
                "[frame.can.0x100]\nlength = 8\n\
                 signals = [{ name = \"Battery_SoC\", start_bit = 0, bit_length = 8 }]\n\
                 [frame.modbus.device_info]",
            ),
        ]);
        one_finding(&text, "node.product.device.battery.level.frame", "0x100");
    }

    #[test]
    fn unreadable_frames_are_one_finding_and_not_one_for_each_reference() {
        let text = hybrid(&[(
            "default_byte_order = \"big\"",
            "default_byte_order = \"up\"",
        )]);
        assert_eq!(fields(&validate(&text)), ["meta.modbus.default_byte_order"]);
    }

    #[test]
    fn a_write_to_a_signal_not_marked_writable() {
        for not_said in ["", "writable = false"] {
            let text = hybrid(&[(
                "unit = \"W\"\nmax = 10000\nwritable = true",
                &format!("unit = \"W\"\nmax = 10000\n{not_said}"),
            )]);
            one_finding(&text, &format!("{POWER}.signal"), "not marked writable");
        }
    }

    #[test]
    fn writable_on_a_signal_nothing_can_write() {
        let signal = "[frame.modbus.1]\nregister_type = \"input\"\nsignals = [{ name = \"A\", start_bit = 0, bit_length = 16, writable = true }]";
        one_finding(
            &format!("[meta]\nname = \"x\"\n{signal}"),
            "frame.modbus.1.signal[0].writable",
            "holding register or a coil",
        );
        one_finding(
            &format!("[meta]\nname = \"x\"\n{}", signal.replace("true", "1")),
            "frame.modbus.1.signal[0].writable",
            "true or false",
        );
    }

    #[test]
    fn an_enum_name_the_signal_does_not_have() {
        one_finding(
            &hybrid(&[("value = \"Forced\"", "value = \"forced\"")]),
            "node.product.device.command.charge.step[0].write[0].value",
            "No value is named 'forced'",
        );
    }

    #[test]
    fn an_enum_name_the_signal_has_twice() {
        one_finding(
            &hybrid(&[("2 = \"Forced\"", "2 = \"Forced\"\n3 = \"Forced\"")]),
            "node.product.device.command.charge.step[0].write[0].value",
            "More than one value is named 'Forced'",
        );
    }

    #[test]
    fn a_number_the_signal_can_not_hold() {
        one_finding(
            &hybrid(&[("value = \"Forced\"", "value = 9")]),
            "node.product.device.command.charge.step[0].write[0].value",
            "The signal can't hold 9",
        );
        one_finding(
            &hybrid(&[("from = \"power\"", "value = 70000")]),
            &format!("{POWER}.value"),
            "The signal can't hold 70000",
        );
    }

    #[test]
    fn both_or_neither_of_value_and_from() {
        one_finding(
            &hybrid(&[("from = \"power\"", "from = \"power\", value = 1")]),
            POWER,
            "not both",
        );
        one_finding(
            &hybrid(&[(
                "\"Forced_Charge_Discharge_Power\", from = \"power\"",
                "\"Forced_Charge_Discharge_Power\"",
            )]),
            POWER,
            "needs a value or a from",
        );
    }

    #[test]
    fn a_from_that_is_unknown_or_not_the_commands() {
        one_finding(
            &hybrid(&[("from = \"power\"", "from = \"sunshine\"")]),
            &format!("{POWER}.from"),
            "There is no from called 'sunshine'",
        );
        one_finding(
            &hybrid(&[("from = \"power\"", "from = \"max_solar_power\"")]),
            &format!("{POWER}.from"),
            "The charge command does not take max_solar_power",
        );
    }

    #[test]
    fn a_fixed_value_off_its_step_or_outside_min_and_max() {
        let charge = |value: &str| hybrid(&[("from = \"max_charge_power\"", value)]);
        let field = "node.product.device.command.charge.step[1].write[0].value";
        one_finding(&charge("value = 55"), field, "step doesn't allow 55");
        one_finding(&charge("value = 40"), field, "max don't allow 40");
        one_finding(&charge("value = 10010"), field, "max don't allow 10010");
    }

    #[test]
    fn a_signal_name_used_twice_in_the_frame() {
        one_finding(
            &hybrid(&[("name = \"Battery_Voltage\"", "name = \"Battery_SoC\"")]).replace(
                "voltage = { frame = \"battery_status\", signal = \"Battery_Voltage\" }\n",
                "",
            ),
            "node.product.device.battery.level.signal",
            "more than one signal 'Battery_SoC'",
        );
    }

    #[test]
    fn a_step_over_the_most_one_request_carries() {
        let step = |count: u32| {
            let signals: Vec<_> = (0..count)
                .map(|i| {
                    format!(
                        "{{ name = \"S{i}\", start_bit = {}, bit_length = 16, writable = true }}",
                        i * 16
                    )
                })
                .collect();
            let writes: Vec<_> = (0..count)
                .map(|i| format!("{{ signal = \"S{i}\", value = 0 }}"))
                .collect();
            small(&signals.join(","), &writes.join(","))
        };
        assert!(validate(&step(123)).is_empty());
        let findings = validate(&step(124));
        assert_eq!(
            fields(&findings),
            [
                "node.product.device.command.charge.step[0]",
                "node.product.device.command.self_consume.step[0]"
            ]
        );
        assert!(findings[0].message.contains("124 registers"));
    }

    #[test]
    fn a_signal_layout_that_can_not_be_written() {
        let text = small(
            r#"{ name = "A", start_bit = 8, bit_length = 16, writable = true }"#,
            r#"{ signal = "A", value = 1 }"#,
        );
        one_finding(&text, "frame.modbus.out.signal[0]", "layout");
    }

    #[test]
    fn a_register_below_its_banks_first_traditional_number() {
        let text = small(
            r#"{ name = "A", start_bit = 0, bit_length = 16, writable = true }"#,
            r#"{ signal = "A", value = 1 }"#,
        )
        .replace(
            "name = \"x\"",
            "name = \"x\"\n[meta.modbus]\nregister_base = 1",
        );
        one_finding(&text, "frame.modbus.out.signal[0]", "outside its bank");
        assert_eq!(refusal(&text, &[]), WriteError::Address);
    }

    #[test]
    fn min_above_max() {
        one_finding(
            &hybrid(&[(
                "max = 10000\nwritable = true\n\n[frame",
                "min = 20000\nmax = 10000\nwritable = true\n\n[frame",
            )]),
            &format!("{POWER_SIGNAL}.min"),
            "Min 20000 is above max 10000",
        );
    }

    #[test]
    fn a_capability_that_a_command_writes() {
        let reference = "max_charge = { frame = \"battery_power_limits\", signal = \"Battery_Max_Charge_Power\" }";
        one_finding(
            &hybrid(&[("max_charge    = 10000", reference)]),
            "node.product.device.capability.max_charge",
            "A command writes this register",
        );
    }

    #[test]
    fn a_capability_that_shares_a_written_register_under_another_name() {
        let with_frame = |number: u32, bank: &str, keys: &str| {
            hybrid(&[
                (
                    "max_charge    = 10000",
                    "max_charge = { frame = \"other\", signal = \"Ceiling\" }",
                ),
                (
                    "[frame.modbus.device_info]",
                    &format!(
                        "[frame.modbus.other]\nregister_number = {number}\nregister_type = \"{bank}\"\n\
                         length = 2\n{keys}\nsignals = [{{ name = \"Ceiling\", start_bit = 0, \
                         bit_length = 32, unit = \"W\", max = 10000 }}]\n[frame.modbus.device_info]"
                    ),
                ),
            ])
        };
        for number in [33045, 33046, 33047] {
            one_finding(
                &with_frame(number, "holding", ""),
                "node.product.device.capability.max_charge",
                "A command writes this register",
            );
        }
        for clear in [
            with_frame(33044, "holding", ""),
            with_frame(33048, "holding", ""),
            with_frame(33046, "input", ""),
        ] {
            assert!(validate(&clear).is_empty());
        }
        one_finding(
            &with_frame(33046, "holding", "node_address = 2"),
            "node.product.device.capability.max_charge.frame",
            "is read from device address 2, and node 'product' has 1",
        );
    }

    #[test]
    fn a_capability_with_no_known_unit() {
        for unit in ["", "unit = \"VA\""] {
            one_finding(
                &hybrid(&[("unit = \"kW\"", unit)]),
                "frame.modbus.device_info.signal[1].unit",
                "unit of power",
            );
        }
    }

    #[test]
    fn a_capability_given_as_a_number_where_there_are_two_models() {
        let text = hybrid(&[(
            "[node.product.device.battery]",
            "[node.product.device.model.SH5RS]\nidentify = 3354\n[node.product.device.battery]",
        )]);
        assert_eq!(
            fields(&validate(&text)),
            [
                "node.product.device.capability.max_charge",
                "node.product.device.capability.max_discharge"
            ]
        );
    }

    #[test]
    fn signals_in_a_step_that_are_not_neighbours() {
        one_finding(
            &hybrid(&[(
                "  { signal = \"Forced_Charge_Discharge_Cmd\", value = \"Charge\" },\n",
                "",
            )]),
            "node.product.device.command.charge.step[0]",
            "nothing writes register 13050",
        );
    }

    #[test]
    fn a_register_only_partly_covered() {
        let text = small(
            r#"{ name = "A", start_bit = 0, bit_length = 8, writable = true }"#,
            r#"{ signal = "A", value = 1 }"#,
        );
        let findings = validate(&text);
        assert_eq!(
            fields(&findings),
            [
                "node.product.device.command.charge.step[0]",
                "node.product.device.command.self_consume.step[0]"
            ]
        );
        assert!(findings[0].message.contains("part of register 100"));
    }

    #[test]
    fn signals_in_a_step_that_overlap() {
        one_finding(
            &hybrid(&[(
                "start_bit = 32\nbit_length = 16\nunit = \"W\"",
                "start_bit = 16\nbit_length = 16\nunit = \"W\"",
            )]),
            "node.product.device.command.charge.step[0]",
            "the same bits of register 13050",
        );
    }

    #[test]
    fn two_models_with_one_identify_value() {
        one_finding(
            &hybrid(&[
                (
                    "[node.product.device.battery]",
                    "[node.product.device.model.SH10RS-V2]\nidentify = 3355\n[node.product.device.battery]",
                ),
                ("max_charge    = 10000\nmax_discharge = 10000", ""),
            ]),
            "node.product.device.model.SH10RS-V2.identify",
            "Model 'SH10RS' has the same",
        );
    }

    #[test]
    fn a_filled_in_signal_with_no_known_unit() {
        for unit in ["", "unit = \"VA\"", "unit = \"%\""] {
            one_finding(
                &hybrid(&[(
                    "unit = \"W\"\nmax = 10000\nwritable",
                    &format!("{unit}\nmax = 10000\nwritable"),
                )]),
                &format!("{POWER_SIGNAL}.unit"),
                "needs a unit",
            );
        }
    }

    #[test]
    fn a_min_off_its_step_once_however_many_writes_use_it() {
        one_finding(
            &hybrid(&[("min = 50", "min = 55")]),
            &format!("{LIMITS}.signal[0].min"),
            "Min 55 is not on",
        );
    }

    #[test]
    fn from_min_on_a_signal_without_one() {
        one_finding(
            &hybrid(&[("from = \"power\"", "from = \"min\"")]),
            &format!("{POWER_SIGNAL}.min"),
            "no min",
        );
    }

    #[test]
    fn positive_missing_or_on_an_unsigned_signal() {
        one_finding(
            &hybrid(&[("positive = \"discharging\"\n", "")]),
            "node.product.device.battery.positive",
            "Needed",
        );
        one_finding(
            &hybrid(&[("signed = true\n", "")]),
            "node.product.device.battery.current",
            "signed",
        );
    }

    #[test]
    fn a_solar_input_needs_no_direction() {
        let text = hybrid(&[(
            "[node.product.device.capability]",
            "[[ node.product.device.solar ]]\npower = { frame = \"device_info\", signal = \"Inverter_Rated_Output\" }\n[node.product.device.capability]",
        )]);
        assert!(validate(&text).is_empty());
        one_finding(
            &text.replace(
                "[[ node.product.device.solar ]]\npower = { frame = \"device_info\"",
                "[[ node.product.device.solar ]]\npower = { frame = \"pv\"",
            ),
            "node.product.device.solar[0].power.frame",
            "no [frame.modbus.pv]",
        );
    }

    #[test]
    fn positive_on_a_solar_input() {
        one_finding(
            &hybrid(&[(
                "[node.product.device.capability]",
                "[[ node.product.device.solar ]]\npositive = \"charging\"\n[node.product.device.capability]",
            )]),
            "node.product.device.solar[0].positive",
            "Only for the battery",
        );
    }

    #[test]
    fn a_capability_name_that_is_not_known() {
        one_finding(
            &hybrid(&[("max_charge    =", "max_chrage =")]),
            "node.product.device.capability.max_chrage",
            "Not a known capability",
        );
    }

    #[test]
    fn from_min_on_a_signal_whose_min_is_below_zero() {
        let signed = |min: i32| {
            hybrid(&[
                ("from = \"power\"", "from = \"min\""),
                (
                    "unit = \"W\"\nmax = 10000",
                    &format!("signed = true\nunit = \"W\"\nmin = {min}\nmax = 10000"),
                ),
            ])
        };
        assert!(validate(&signed(0)).is_empty());
        one_finding(&signed(-10000), &format!("{POWER}.from"), "below zero");
        assert!(matches!(
            Catalogue::parse(&signed(-10000))
                .unwrap()
                .command_limits(NODE,CommandName::Charge),
            Err(PlanError::Step {
                source: StepError::Write(refused),
                ..
            }) if *refused.reason == WriteError::NegativeMin(dec!(-10000))
        ));
    }

    #[test]
    fn a_command_with_no_steps() {
        one_finding(
            &hybrid(&[(
                "[node.product.device.limits]",
                "[node.product.device.command.discharge]\n[node.product.device.limits]",
            )]),
            "node.product.device.command.discharge.step",
            "needs a step",
        );
    }

    fn limit_output(writes: &str, unit: &str) -> String {
        hybrid(&[
            (
                "[node.product.device.limits]",
                &format!(
                    "[[ node.product.device.command.limit_output.step ]]\nframe = \"output\"\nwrite = [{writes}]\n[node.product.device.limits]"
                ),
            ),
            (
                "[frame.modbus.device_info]",
                &format!(
                    "[frame.modbus.output]\nregister_number = 31204\nlength = 2\nsignals = [\n\
                     {{ name = \"Percent\", start_bit = 0, bit_length = 16, factor = 0.1, {unit}, writable = true }},\n\
                     {{ name = \"Watts\", start_bit = 16, bit_length = 16, unit = \"W\", max = 9, writable = true }}]\n\
                     [frame.modbus.device_info]"
                ),
            ),
        ])
    }

    const PERCENT: &str = "{ signal = \"Percent\", from = \"max_output_percent\" }";

    #[test]
    fn a_percentage_with_a_max_over_100() {
        assert!(validate(&limit_output(PERCENT, "unit = \"%\", max = 100")).is_empty());
        one_finding(
            &limit_output(PERCENT, "unit = \"%\", max = 110"),
            "frame.modbus.output.signal[0].max",
            "over 100",
        );
    }

    #[test]
    fn limit_output_in_both_watts_and_percent() {
        let writes = format!("{PERCENT}, {{ signal = \"Watts\", from = \"max_output_power\" }}");
        one_finding(
            &limit_output(&writes, "unit = \"%\", max = 100"),
            "node.product.device.command.limit_output",
            "not both",
        );
    }

    #[test]
    fn a_limit_that_is_not_a_number() {
        for bad in ["\"50\"", "true", "nan", "inf"] {
            let message = "Must be a number";
            one_finding(
                &hybrid(&[("min = 50", &format!("min = {bad}"))]),
                &format!("{LIMITS}.signal[0].min"),
                message,
            );
            one_finding(
                &hybrid(&[("max = 10000", &format!("max = {bad}"))]),
                &format!("{POWER_SIGNAL}.max"),
                message,
            );
            one_finding(
                &hybrid(&[("max = 50", &format!("max = {bad}"))]),
                "frame.modbus.device_info.signal[1].max",
                message,
            );
            let unused = hybrid(&[(
                "factor = 0.1\nunit = \"%\"",
                &format!("factor = 0.1\nmin = {bad}\nunit = \"%\""),
            )]);
            assert!(validate(&unused).is_empty(), "{:?}", validate(&unused));
        }
        let not_marked = hybrid(&[("max = 10000\nwritable = true", "max = \"10000\"")]);
        assert_eq!(
            fields(&validate(&not_marked)),
            [
                &format!("{POWER_SIGNAL}.max"),
                &format!("{POWER}.signal") as &str
            ]
        );
    }

    #[test]
    fn commands_in_a_file_whose_byte_order_only_the_catalogue_reads() {
        let byte_order = |line: &str| hybrid(&[("default_byte_order = \"big\"", line)]);
        one_finding(
            &byte_order("byte_order = \"little\""),
            "meta.modbus.byte_order",
            "default_byte_order",
        );
        let both = byte_order("byte_order = \"little\"\ndefault_byte_order = \"big\"");
        assert!(validate(&both).is_empty());
        let no_commands =
            "[meta]\nname = \"x\"\n[meta.modbus]\nbyte_order = \"little\"\n[node.product.device]\n";
        assert!(validate(no_commands).is_empty());
    }

    #[test]
    fn a_frame_that_is_its_own_signal() {
        let text = |keys: &str| {
            small("", r#"{ signal = "A", from = "power" }"#)
                .replace(
                    "signals = []",
                    &format!("name = \"A\"\nunit = \"W\"\n{keys}"),
                )
                .replace("command.self_consume", "command.discharge")
        };
        let own = |keys: &str| {
            let findings = validate(&text(keys));
            findings
                .into_iter()
                .filter(|f| f.field != "node.product.device.command.self_consume")
                .map(|f| f.field)
                .collect::<Vec<_>>()
        };
        assert!(own("max = 9\nwritable = true").is_empty());
        assert_eq!(
            own("max = \"9\"\nwritable = true"),
            ["frame.modbus.out.max"]
        );
        assert_eq!(
            own("max = 9\nwritable = true\nregister_type = \"input\""),
            ["frame.modbus.out.writable"]
        );
        assert!(own("max = 9\nwritable = 1").contains(&"frame.modbus.out.writable".to_string()));
    }

    #[test]
    fn two_models_with_one_identify_value_whether_or_not_the_signal_is_found() {
        let models = "[meta]\nname = \"x\"\n[node.product.device.model.A]\nidentify = \"1\"\n\
                      [node.product.device.model.B]\nidentify = 1\n[node.product.device.model.C]\nidentify = 1\n";
        one_finding(
            models,
            "node.product.device.model.C.identify",
            "Model 'B' has the same",
        );
        let dangling = format!(
            "{models}[node.product.device.identify]\nframe = \"a\"\nsignal = \"b\"\n[frame.modbus.1]\n"
        );
        assert_eq!(
            fields(&validate(&dangling)),
            [
                "node.product.device.identify.frame",
                "node.product.device.model.C.identify"
            ]
        );
    }

    #[test]
    fn limit_output_in_both_watts_and_percent_is_refused_without_validate() {
        let writes = format!("{PERCENT}, {{ signal = \"Watts\", from = \"max_output_power\" }}");
        let text = limit_output(&writes, "unit = \"%\", max = 100");
        let refused = PlanError::WattsAndPercent(CommandName::LimitOutput);
        let amounts = [
            (FromName::MaxOutputPercent, dec!(50)),
            (FromName::MaxOutputPower, dec!(5)),
        ];
        assert_eq!(
            Catalogue::parse(&text)
                .unwrap()
                .command_limits(NODE, CommandName::LimitOutput)
                .unwrap_err(),
            refused
        );
        assert_eq!(
            plan(&text, CommandName::LimitOutput, &amounts).unwrap_err(),
            refused
        );
    }

    #[test]
    fn a_model_with_no_identify_value() {
        one_finding(
            &hybrid(&[
                (
                    "[node.product.device.battery]",
                    "[node.product.device.model.Other]\n[node.product.device.battery]",
                ),
                ("max_charge    = 10000\nmax_discharge = 10000", ""),
            ]),
            "node.product.device.model.Other.identify",
            "needs an identify value",
        );
    }

    #[test]
    fn commands_with_no_usable_identify() {
        one_finding(
            &hybrid(&[(
                "[node.product.device.identify]\nframe = \"device_info\"\nsignal = \"Device_Type_Code\"",
                "",
            )]),
            "node.product.device.identify",
            "Commands need an identify signal",
        );
        let text = hybrid(&[("identify = 3355", "identify = 70000")]);
        assert_eq!(
            fields(&validate(&text)),
            [
                "node.product.device.model.SH10RS.identify",
                "node.product.device.identify"
            ]
        );
    }

    #[test]
    fn a_filled_in_signal_with_no_max() {
        one_finding(
            &hybrid(&[(
                "unit = \"W\"\nmax = 10000\nwritable",
                "unit = \"W\"\nwritable",
            )]),
            &format!("{POWER_SIGNAL}.max"),
            "needs a max",
        );
    }

    #[test]
    fn a_battery_command_without_self_consume() {
        one_finding(
            &hybrid(&[]).replace("self_consume", "charge_only"),
            "node.product.device.command.self_consume",
            "way back to normal",
        );
    }

    #[test]
    fn a_de_rating_needs_no_self_consume() {
        let text = limit_output(PERCENT, "unit = \"%\", max = 100");
        let start = text.find("[node.product.device.command.charge]").unwrap();
        let end = text
            .find("[[ node.product.device.command.limit_output.step ]]")
            .unwrap();
        assert!(validate(&format!("{}{}", &text[..start], &text[end..])).is_empty());
    }

    #[test]
    fn one_name_on_signals_that_share_no_range() {
        let text = small(
            r#"{ name = "A", start_bit = 0, bit_length = 16, unit = "W", max = 100, writable = true },
               { name = "B", start_bit = 16, bit_length = 16, unit = "W", min = 200, max = 300, writable = true }"#,
            r#"{ signal = "A", from = "max_charge_power" }, { signal = "B", from = "max_charge_power" }"#,
        );
        let findings = validate(&text);
        assert_eq!(
            fields(&findings),
            [
                "node.product.device.command.charge.step[0].write[1].from",
                "node.product.device.command.self_consume.step[0].write[1].from"
            ]
        );
        assert_eq!(
            Catalogue::parse(&text)
                .unwrap()
                .command_limits(NODE, CommandName::Charge),
            Err(PlanError::NoCommonRange {
                command: CommandName::Charge,
                from: FromName::MaxChargePower
            })
        );
        for amount in [dec!(100), dec!(200)] {
            assert_eq!(
                plan(
                    &text,
                    CommandName::Charge,
                    &[(FromName::MaxChargePower, amount)]
                ),
                Err(PlanError::NoCommonRange {
                    command: CommandName::Charge,
                    from: FromName::MaxChargePower
                })
            );
        }
    }

    #[test]
    fn a_used_signal_name_on_two_signals_by_hand_is_reported_and_not_planned() {
        let text = small(
            r#"{ name = "A", start_bit = 0, bit_length = 16, writable = true },
               { name = "A", start_bit = 16, bit_length = 16, writable = true }"#,
            r#"{ signal = "A", value = 1 }"#,
        );
        assert_eq!(
            fields(&validate(&text)),
            [
                "node.product.device.command.charge.step[0].write[0].signal",
                "node.product.device.command.self_consume.step[0].write[0].signal"
            ]
        );
        assert!(matches!(
            refusal(&text, &[]),
            WriteError::Reference(ReferenceError::Repeated { .. })
        ));

        let text = small(
            r#"{ name = "A", start_bit = 0, bit_length = 16, writable = true }"#,
            r#"{ signal = "A", value = 1 }"#,
        )
        .replace(
            r#"{ name = "Code", start_bit = 0, bit_length = 16 }"#,
            r#"{ name = "Code", start_bit = 0, bit_length = 16 }, { name = "Code", start_bit = 16, bit_length = 16 }"#,
        );
        assert!(fields(&validate(&text)).contains(&"node.product.device.identify.signal"));
        assert!(matches!(
            Catalogue::parse(&text)
                .unwrap()
                .identify(NODE, &IdentifyValue::Number(1)),
            Err(IdentifyError::Reference(ReferenceError::Repeated { .. }))
        ));
    }

    #[test]
    fn a_used_label_on_two_numbers_by_hand_is_reported_and_not_planned() {
        let text = small(
            r#"{ name = "A", start_bit = 0, bit_length = 16, format = "enum", enum = { 1 = "On", 2 = "On" }, writable = true }"#,
            r#"{ signal = "A", value = "On" }"#,
        );
        assert_eq!(
            fields(&validate(&text)),
            [
                "node.product.device.command.charge.step[0].write[0].value",
                "node.product.device.command.self_consume.step[0].write[0].value"
            ]
        );
        assert_eq!(
            refusal(&text, &[]),
            WriteError::AmbiguousEnumName("On".into())
        );

        let text = small(
            r#"{ name = "A", start_bit = 0, bit_length = 16, writable = true }"#,
            r#"{ signal = "A", value = 1 }"#,
        )
        .replace("identify = 1", "identify = \"Small\"")
        .replace(
            r#"{ name = "Code", start_bit = 0, bit_length = 16 }"#,
            r#"{ name = "Code", start_bit = 0, bit_length = 16, format = "enum", enum = { 1 = "Small", 2 = "Small" } }"#,
        );
        one_finding(
            &text,
            "node.product.device.model.A.identify",
            "More than one value is named 'Small'",
        );
        let catalogue = Catalogue::parse(&text).unwrap();
        for read in [
            IdentifyValue::Number(1),
            IdentifyValue::Number(2),
            IdentifyValue::Text("Small".into()),
        ] {
            assert_eq!(
                catalogue.identify(NODE, &read),
                Err(IdentifyError::AmbiguousLabel("Small".into()))
            );
        }
        let by_number =
            Catalogue::parse(&text.replace("identify = \"Small\"", "identify = 1")).unwrap();
        assert!(by_number.identify(NODE, &IdentifyValue::Number(1)).is_ok());
        assert_eq!(
            by_number.identify(NODE, &IdentifyValue::Text("Small".into())),
            Err(IdentifyError::AmbiguousLabel("Small".into()))
        );
    }

    #[test]
    fn a_signal_the_device_does_not_use_is_not_judged() {
        let text = hybrid(&[(
            "[frame.modbus.battery_config]",
            "[frame.modbus.unused]\nregister_number = 1\n\
             signals = [{ name = \"A\", start_bit = 0, bit_length = 16, min = 9, max = 1 }]\n\
             [frame.modbus.battery_config]",
        )]);
        assert!(validate(&text).is_empty());
    }

    #[test]
    fn a_step_to_device_address_0() {
        let everywhere = hybrid(&[("device_address = 1", "device_address = 0")]);
        let findings = validate(&everywhere);
        assert_eq!(
            fields(&findings),
            [
                "node.product.device.command.charge.step[0].frame",
                "node.product.device.command.charge.step[1].frame",
                "node.product.device.command.self_consume.step[0].frame",
                "node.product.device.command.self_consume.step[1].frame",
            ]
        );
        assert!(findings[0].message.contains("address 0"));
        let start = everywhere.find("[node.product.device.command.charge]");
        let end = everywhere.find("[node.product.device.limits]").unwrap();
        let only_read = format!("{}{}", &everywhere[..start.unwrap()], &everywhere[end..]);
        assert!(validate(&only_read).is_empty());

        let one_step = hybrid(&[(
            "register_number = 33046",
            "register_number = 33046\nnode_address = 0",
        )]);
        let findings = validate(&one_step);
        assert_eq!(
            fields(&findings),
            [
                "node.product.device.command.charge.step[1].frame",
                "node.product.device.command.self_consume.step[1].frame",
            ]
        );
        assert!(findings[0].message.contains("device address 0"));
    }
}

mod noted {
    use super::*;

    #[test]
    fn a_reserved_device_address_once_for_each_frame_a_command_writes() {
        let noted = |address: u8| {
            let text = hybrid(&[("device_address = 1", &format!("device_address = {address}"))]);
            assert!(validate(&text).is_empty());
            let mut notes = notes(&text);
            notes.retain(|n| n.field != "node.product.device.command.discharge");
            notes
        };
        for reserved in [248, 255] {
            let notes = noted(reserved);
            assert_eq!(
                fields(&notes),
                [
                    "frame.modbus.battery_power_limits",
                    "frame.modbus.ems_control"
                ]
            );
            assert!(notes[0].message.contains(&reserved.to_string()));
        }
        assert!(noted(247).is_empty());
    }

    #[test]
    fn a_reading_or_command_not_filled_in_yet() {
        assert_eq!(
            fields(&notes(HYBRID)),
            ["node.product.device.command.discharge"]
        );
        let text = "[node.product.device.battery]\n[[ node.product.device.solar ]]\nvoltage = { frame = \"a\", signal = \"b\" }";
        assert_eq!(
            fields(&notes(text)),
            [
                "node.product.device.battery.level",
                "node.product.device.battery.power",
                "node.product.device.solar[0].power",
                "node.product.device.command.charge",
                "node.product.device.command.discharge",
                "node.product.device.command.self_consume",
                "node.product.device.battery.charged",
                "node.product.device.battery.discharged",
                "node.product.device.solar_total.generated",
            ]
        );
    }

    #[test]
    fn a_name_that_is_not_a_known_command() {
        let notes = notes("[node.product.device.command.boost]\nstep = []");
        assert_eq!(fields(&notes), ["node.product.device.command.boost"]);
        assert!(notes[0].message.contains("Not a known command"));
    }

    fn export_limit(keys: &str) -> String {
        hybrid(&[
            (
                "max_charge    = 10000",
                "max_export = { frame = \"export\", signal = \"Limit\" }",
            ),
            (
                "[frame.modbus.device_info]",
                &format!(
                    "[frame.modbus.export]\nregister_number = 13073\n\
                     signals = [{{ name = \"Limit\", start_bit = 0, bit_length = 16, unit = \"W\"{keys} }}]\n\
                     [frame.modbus.device_info]"
                ),
            ),
        ])
    }

    #[test]
    fn a_capability_from_a_holding_register_no_command_writes() {
        let text = export_limit(", max = 10000");
        assert!(validate(&text).is_empty());
        let notes = notes(&text);
        assert_eq!(
            fields(&notes),
            [
                "node.product.device.command.discharge",
                "node.product.device.capability.max_export"
            ]
        );
        assert!(notes[1].message.contains("may be a setting"));
    }

    #[test]
    fn a_capability_signal_with_no_max() {
        let text = export_limit("").replace(
            "register_number = 13073",
            "register_number = 13073\nregister_type = \"input\"",
        );
        assert!(validate(&text).is_empty());
        let notes = notes(&text);
        assert_eq!(notes[1].field, "node.product.device.capability.max_export");
        assert!(notes[1].message.contains("no max"));
    }

    #[test]
    fn a_file_without_the_section_has_none() {
        assert!(notes("[meta]\nname = \"x\"").is_empty());
    }
}

mod identify {
    use super::*;

    fn models(signal: &str, models: &[(&str, &str)]) -> Catalogue {
        let models: String = models
            .iter()
            .map(|(name, value)| {
                format!("[node.product.device.model.{name}]\nidentify = {value}\n")
            })
            .collect();
        Catalogue::parse(&format!(
            "[node.product.device]\nidentify = {{ frame = \"id\", signal = \"Code\" }}\n{models}\
             [frame.modbus.id]\nregister_number = 1\n\
             signals = [{{ name = \"Code\", start_bit = 0, {signal} }}]"
        ))
        .unwrap()
    }

    fn model(catalogue: &Catalogue, read: IdentifyValue) -> Result<String, IdentifyError> {
        catalogue
            .identify(NODE, &read)
            .map(|d| d.model().to_string())
    }

    #[test]
    fn a_whole_number_matches_exactly() {
        let catalogue = models("bit_length = 16", &[("A", "3355"), ("B", "3356")]);
        assert_eq!(
            model(&catalogue, IdentifyValue::Number(3356)),
            Ok("B".into())
        );
        for other in [
            IdentifyValue::Number(3357),
            IdentifyValue::Text("3355".into()),
        ] {
            assert_eq!(model(&catalogue, other), Err(IdentifyError::NoMatch));
        }
    }

    #[test]
    fn an_enum_matches_by_name_whether_read_as_its_name_or_its_number() {
        let catalogue = models(
            "bit_length = 16, format = \"enum\", enum = { 1 = \"Small\", 2 = \"Large\" }",
            &[("S", "\"Small\""), ("L", "\"Large\"")],
        );
        for read in [
            IdentifyValue::Number(2),
            IdentifyValue::Text("Large".into()),
        ] {
            assert_eq!(model(&catalogue, read), Ok("L".into()));
        }
        assert_eq!(
            model(&catalogue, IdentifyValue::Text("large".into())),
            Err(IdentifyError::NoMatch)
        );
    }

    #[test]
    fn text_matches_without_its_padding() {
        let catalogue = models(
            "bit_length = 128, format = \"ascii\"",
            &[("A", "\"SH10RS\""), ("B", "\" \"")],
        );
        assert_eq!(
            model(&catalogue, IdentifyValue::Text("SH10RS \0\0".into())),
            Ok("A".into())
        );
        assert_eq!(
            model(&catalogue, IdentifyValue::Text("\0\0".into())),
            Err(IdentifyError::NoMatch)
        );
    }

    #[test]
    fn a_value_two_models_share_identifies_neither() {
        let catalogue = models("bit_length = 16", &[("A", "1"), ("B", "1")]);
        assert_eq!(
            model(&catalogue, IdentifyValue::Number(1)),
            Err(IdentifyError::Ambiguous(vec!["A".into(), "B".into()]))
        );
    }

    #[test]
    fn a_file_that_does_not_say_how_identifies_nothing() {
        let catalogue = Catalogue::parse("[node.product.device.model.A]\nidentify = 1").unwrap();
        assert_eq!(
            model(&catalogue, IdentifyValue::Number(1)),
            Err(IdentifyError::NotDeclared)
        );
        let dangling = Catalogue::parse(
            "[node.product.device]\nprotocol = \"modbus\"\nidentify = { frame = \"a\", signal = \"b\" }\n[node.product.device.model.A]\nidentify = 1",
        )
        .unwrap();
        let error = dangling
            .identify(NODE, &IdentifyValue::Number(1))
            .unwrap_err();
        assert_eq!(
            error.source().unwrap().to_string(),
            "there is no [frame.modbus.a]"
        );
    }
}

mod limits {
    use super::*;

    fn watts(lowest: Decimal, highest: Decimal) -> AmountLimits {
        AmountLimits {
            unit: AmountUnit::Watts,
            lowest,
            highest,
        }
    }

    fn of(signals: &str, writes: &str) -> BTreeMap<FromName, AmountLimits> {
        Catalogue::parse(&small(signals, writes))
            .unwrap()
            .command_limits(NODE, CommandName::Charge)
            .unwrap()
    }

    const FROM_POWER: &str = r#"{ signal = "A", from = "power" }"#;

    #[test]
    fn a_command_lists_every_amount_it_needs() {
        let limits = Catalogue::parse(HYBRID)
            .unwrap()
            .command_limits(NODE, CommandName::Charge)
            .unwrap();
        assert_eq!(
            limits,
            BTreeMap::from([
                (FromName::Power, watts(dec!(0), dec!(10000))),
                (FromName::MaxChargePower, watts(dec!(50), dec!(10000))),
            ])
        );
    }

    #[test]
    fn a_max_off_its_step_is_given_rounded_down() {
        let limits = of(
            r#"{ name = "A", start_bit = 0, bit_length = 16, factor = 0.03, unit = "kW", max = 10, writable = true }"#,
            FROM_POWER,
        );
        assert_eq!(limits[&FromName::Power], watts(dec!(0), dec!(9990)));
    }

    #[test]
    fn a_max_the_register_can_not_hold_is_given_as_the_most_it_can() {
        let limits = of(
            r#"{ name = "A", start_bit = 0, bit_length = 16, unit = "W", max = 100000, writable = true }"#,
            FROM_POWER,
        );
        assert_eq!(limits[&FromName::Power], watts(dec!(0), dec!(65535)));
    }

    #[test]
    fn a_negative_min_leaves_zero_the_lowest_amount() {
        let limits = of(
            r#"{ name = "A", start_bit = 0, bit_length = 16, signed = true, unit = "W", min = -10000, max = 10000, writable = true }"#,
            FROM_POWER,
        );
        assert_eq!(limits[&FromName::Power], watts(dec!(0), dec!(10000)));
    }

    #[test]
    fn one_name_on_two_signals_has_the_range_both_accept() {
        let limits = of(
            r#"{ name = "A", start_bit = 0, bit_length = 16, unit = "W", min = 50, max = 10000, writable = true },
               { name = "B", start_bit = 16, bit_length = 16, factor = 0.1, unit = "kW", min = 0.1, max = 5, writable = true }"#,
            r#"{ signal = "A", from = "power" }, { signal = "B", from = "power" }"#,
        );
        assert_eq!(limits[&FromName::Power], watts(dec!(100), dec!(5000)));
    }

    /// What HYBRID's rated output, `min` 1 and `max` 50 kW in steps of 0.1,
    /// gives in watts when its register holds `raw`.
    fn rated(text: &str, raw: u16) -> Option<Decimal> {
        let catalogue = Catalogue::parse(text).unwrap();
        let capability = catalogue.capability(NODE, CapabilityName::Rated).unwrap();
        let Some(Capability::Signal(source)) = &capability else {
            panic!("{capability:?}");
        };
        let frame = catalogue
            .frame_by_key(Protocol::Modbus, source.frame)
            .unwrap();
        let [high, low] = raw.to_be_bytes();
        let decoded = crate::decode::decode_frame(&catalogue, frame, &[0, 0, high, low]);
        let read = decoded.signals.iter().find(|s| s.name == source.signal);
        capability.unwrap().watts(read.map(|s| s.scaled))
    }

    #[test]
    fn a_capability_is_its_reading_in_watts_inside_the_signals_own_range() {
        for (raw, watts) in [
            (9, None),
            (10, Some(dec!(1000))),
            (101, Some(dec!(10100))),
            (500, Some(dec!(50000))),
            (501, None),
            (0xFFFF, None),
        ] {
            assert_eq!(rated(HYBRID, raw), watts, "{raw}");
        }
        let no_max = hybrid(&[("max = 50\n", "")]);
        assert_eq!(rated(&no_max, 9), None);
        assert_eq!(rated(&no_max, 0xFFFF), Some(dec!(6553500)));
    }

    #[test]
    fn a_reading_at_a_max_binary_floats_can_not_hold_is_in_range() {
        let text = hybrid(&[("max = 50\n", "max = 50.3\n")]);
        assert_eq!(rated(&text, 503), Some(dec!(50300)));
        assert_eq!(rated(&text, 504), None);
    }

    #[test]
    fn a_reading_that_failed_is_not_a_capability() {
        let catalogue = Catalogue::parse(HYBRID).unwrap();
        let rated = catalogue.capability(NODE, CapabilityName::Rated).unwrap();
        let rated = rated.unwrap();
        for failed in [None, Some(f64::NAN), Some(f64::INFINITY)] {
            assert_eq!(rated.watts(failed), None);
        }
    }

    #[test]
    fn a_capability_given_as_a_number_is_that_number_whatever_is_read() {
        let catalogue = Catalogue::parse(HYBRID).unwrap();
        let fixed = catalogue
            .capability(NODE, CapabilityName::MaxCharge)
            .unwrap();
        for reading in [None, Some(5.0)] {
            assert_eq!(fixed.as_ref().unwrap().watts(reading), Some(dec!(10000)));
        }
        assert_eq!(
            catalogue.capability(NODE, CapabilityName::MaxImport),
            Ok(None)
        );
    }

    #[test]
    fn a_capability_whose_limit_is_not_a_number_is_an_error() {
        for (from, to, key) in [
            ("max = 50\n", "max = \"50\"\n", LimitKey::Max),
            ("min = 1\n", "min = nan\n", LimitKey::Min),
        ] {
            assert_eq!(
                Catalogue::parse(&hybrid(&[(from, to)]))
                    .unwrap()
                    .capability(NODE, CapabilityName::Rated),
                Err(CapabilityError::UnreadableLimit(key))
            );
        }
    }
}

mod planning {
    use super::*;

    fn holding(start: u16, values: &[u16]) -> WriteRequest {
        WriteRequest::Modbus {
            device_address: 1,
            bank: WriteBank::Holding,
            start,
            values: values.to_vec(),
        }
    }

    /// One writable 16-bit signal `A` in watts, its keys, and a write of it.
    fn one(keys: &str, write: &str) -> String {
        small(
            &format!(
                "{{ name = \"A\", start_bit = 0, bit_length = 16, unit = \"W\", writable = true, {keys} }}"
            ),
            &format!("{{ signal = \"A\", {write} }}"),
        )
    }

    fn power(amount: Decimal) -> [(FromName, Decimal); 1] {
        [(FromName::Power, amount)]
    }

    #[test]
    fn charge_is_one_request_for_the_mode_and_one_for_the_ceilings() {
        assert_eq!(
            plan(HYBRID, CommandName::Charge, CHARGE).unwrap(),
            [holding(13049, &[2, 0xAA, 3000]), holding(33046, &[600, 5]),]
        );
    }

    #[test]
    fn a_step_next_to_the_one_before_is_still_its_own_request() {
        let text = hybrid(&[("register_number = 33046", "register_number = 13052")]);
        let requests = plan(&text, CommandName::Charge, CHARGE).unwrap();
        assert_eq!(
            requests,
            [holding(13049, &[2, 0xAA, 3000]), holding(13052, &[600, 5])]
        );
    }

    #[test]
    fn the_order_a_step_is_written_in_means_nothing() {
        let reversed = hybrid(&[(
            "  { signal = \"Battery_Max_Charge_Power\", from = \"max_charge_power\" },\n  { signal = \"Battery_Max_Discharge_Power\", from = \"min\" },\n",
            "  { signal = \"Battery_Max_Discharge_Power\", from = \"min\" },\n  { signal = \"Battery_Max_Charge_Power\", from = \"max_charge_power\" },\n",
        )]);
        assert_eq!(
            plan(&reversed, CommandName::Charge, CHARGE),
            plan(HYBRID, CommandName::Charge, CHARGE)
        );
    }

    #[test]
    fn a_step_to_a_frame_at_another_address_refuses_the_command() {
        let text = hybrid(&[(
            "register_number = 33046",
            "register_number = 33046\nnode_address = 7",
        )]);
        assert_eq!(
            plan(&text, CommandName::Charge, CHARGE),
            Err(PlanError::Step {
                command: CommandName::Charge,
                step: 1,
                source: StepError::Frame(ReferenceError::OtherNode {
                    frame: "battery_power_limits".into(),
                    address: 7,
                    owner: None,
                    node: NODE.into(),
                    node_address: 1,
                }),
            })
        );
    }

    #[test]
    fn one_refused_amount_refuses_every_step() {
        let error = plan(
            HYBRID,
            CommandName::Charge,
            &[
                (FromName::Power, dec!(3000)),
                (FromName::MaxChargePower, dec!(30)),
            ],
        )
        .unwrap_err();
        let step = error.source().unwrap();
        let write = step.source().unwrap();
        assert!(write.is::<WriteError>());
        assert_eq!(
            [error.to_string(), step.to_string(), write.to_string()],
            [
                "charge can't be sent: step 2 is refused",
                "the write to 'Battery_Max_Charge_Power' is refused",
                "max_charge_power of 30 W is outside 50 to 10000 W",
            ]
        );
    }

    #[test]
    fn an_amount_that_fills_two_signals_is_held_to_the_range_both_accept() {
        let two = |second: &str| {
            small(
                &format!(
                    r#"{{ name = "A", start_bit = 0, bit_length = 16, factor = 10, unit = "W", max = 100, writable = true }},
                       {{ name = "B", start_bit = 16, bit_length = 16, unit = "W", {second}, writable = true }}"#
                ),
                r#"{ signal = "A", from = "max_charge_power" }, { signal = "B", from = "max_charge_power" }"#,
            )
        };
        let given = |amount| [(FromName::MaxChargePower, amount)];
        let apart = two("min = 105, max = 200");
        assert!(matches!(
            plan(&apart, CommandName::Charge, &given(dec!(107))),
            Err(PlanError::NoCommonRange { .. })
        ));

        let text = two("min = 95, max = 200");
        let limits = Catalogue::parse(&text)
            .unwrap()
            .command_limits(NODE, CommandName::Charge)
            .unwrap()[&FromName::MaxChargePower];
        assert_eq!((limits.lowest, limits.highest), (dec!(95), dec!(100)));
        assert_eq!(sent(&text, &given(dec!(95))), [9, 95]);
        assert_eq!(sent(&text, &given(dec!(100))), [10, 100]);
        for amount in [dec!(94), dec!(101), dec!(107)] {
            assert_eq!(
                refusal(&text, &given(amount)),
                WriteError::AmountOutOfRange {
                    from: FromName::MaxChargePower,
                    amount,
                    limits
                }
            );
        }
        let unused = [
            (FromName::MaxChargePower, dec!(100)),
            (FromName::Power, dec!(-1)),
        ];
        assert_eq!(sent(&text, &unused), [10, 100]);
    }

    #[test]
    fn an_amount_goes_down_to_its_step_and_never_up() {
        let text = one("factor = 10, max = 10000", "from = \"power\"");
        for (amount, raw) in [(dec!(55), 5), (dec!(59.99), 5), (dec!(60), 6), (dec!(9), 0)] {
            assert_eq!(sent(&text, &power(amount)), [raw], "{amount}");
        }
    }

    #[test]
    fn a_decimal_factor_is_exact() {
        let text = one("factor = 0.1, max = 6553", "from = \"power\"");
        for (amount, raw) in [(dec!(0.3), 3), (dec!(0.7), 7), (dec!(1234.5), 12345)] {
            assert_eq!(sent(&text, &power(amount)), [raw], "{amount}");
        }
        let thirds = one("factor = 0.3, max = 100", "from = \"power\"");
        assert_eq!(sent(&thirds, &power(dec!(0.9))), [3]);
        assert_eq!(sent(&thirds, &power(dec!(1))), [3]);
    }

    #[test]
    fn an_amount_is_rounded_before_it_is_compared() {
        let text = one("factor = 10, min = 50, max = 100", "from = \"power\"");
        assert_eq!(sent(&text, &power(dec!(109))), [10]);
        for outside in [dec!(110), dec!(49), Decimal::MAX] {
            assert!(
                matches!(
                    refusal(&text, &power(outside)),
                    WriteError::AmountOutOfRange { .. }
                ),
                "{outside}"
            );
        }
    }

    #[test]
    fn watts_become_the_signals_own_unit() {
        let text = one("max = 10", "from = \"power\"")
            .replace("unit = \"W\"", "unit = \"kW\", factor = 0.01");
        assert_eq!(sent(&text, &power(dec!(2509))), [250]);
    }

    #[test]
    fn a_missing_or_negative_amount_is_refused() {
        let text = one("max = 100", "from = \"power\"");
        assert_eq!(
            refusal(&text, &[]),
            WriteError::MissingAmount(FromName::Power)
        );
        assert!(matches!(
            refusal(&text, &power(dec!(-0.1))),
            WriteError::NegativeAmount { .. }
        ));
    }

    #[test]
    fn a_traditional_register_number_goes_out_as_its_wire_address() {
        let text = one("max = 100", "from = \"max_charge_power\"")
            .replace(
                "name = \"x\"",
                "name = \"x\"\n[meta.modbus]\nregister_base = 1",
            )
            .replace("register_number = 100", "register_number = 40101")
            .replace("register_number = 1\n", "register_number = 40002\n");
        assert!(validate(&text).is_empty());
        let amounts = [(FromName::MaxChargePower, dec!(7))];
        let requests = plan(&text, CommandName::Charge, &amounts).unwrap();
        assert_eq!(requests, [holding(100, &[7])]);
    }

    #[test]
    fn a_32_bit_signal_follows_the_word_order() {
        let text = |order: &str| {
            small(
                &format!(
                    "{{ name = \"A\", start_bit = 0, bit_length = 32, word_order = \"{order}\", unit = \"W\", max = 100000, writable = true }}"
                ),
                r#"{ signal = "A", from = "power" }"#,
            )
        };
        assert_eq!(sent(&text("little"), &power(dec!(70000))), [4464, 1]);
        assert_eq!(sent(&text("big"), &power(dec!(70000))), [1, 4464]);
    }

    #[test]
    fn a_coil_step_is_one_value_for_each_coil() {
        let text = small(
            r#"{ name = "On", start_bit = 0, bit_length = 1, writable = true },
               { name = "Mode", start_bit = 1, bit_length = 2, writable = true }"#,
            r#"{ signal = "Mode", value = 2 }, { signal = "On", value = 1 }"#,
        )
        .replace(
            "register_number = 100",
            "register_number = 100\nregister_type = \"coil\"",
        );
        assert!(validate(&text).is_empty());
        assert_eq!(
            plan(&text, CommandName::Charge, &[]).unwrap(),
            [WriteRequest::Modbus {
                device_address: 1,
                bank: WriteBank::Coil,
                start: 100,
                values: vec![1, 0, 1],
            }]
        );
    }

    #[test]
    fn a_signed_signal_sends_a_negative_value_in_twos_complement() {
        let text = one("signed = true, min = -500, max = 500", "value = -5");
        assert_eq!(sent(&text, &[]), [0xFFFB]);
        let at_min = one("signed = true, min = -500, max = 500", "value = -500");
        assert_eq!(sent(&at_min, &[]), [(-500i16) as u16]);
    }

    #[test]
    fn an_offset_counts_in_the_step() {
        let text = one(
            "factor = 10, offset = -1005, max = 5000",
            "from = \"power\"",
        );
        assert_eq!(sent(&text, &power(dec!(55))), [106]);
        assert_eq!(sent(&text, &power(dec!(54))), [105]);
        assert!(matches!(
            refusal(&text, &power(dec!(4))),
            WriteError::AmountOutOfRange { .. }
        ));
    }

    #[test]
    fn a_falling_scale_still_rounds_down() {
        let text = one(
            "factor = -10, offset = 1000, max = 1000",
            "from = \"power\"",
        );
        assert_eq!(sent(&text, &power(dec!(55))), [95]);
    }

    #[test]
    fn a_percentage_goes_out_in_the_signals_steps() {
        let text = one("max = 100", "from = \"max_output_percent\"")
            .replace("unit = \"W\"", "unit = \"%\", factor = 0.1")
            .replace("command.charge]", "command.limit_output]");
        let limits = Catalogue::parse(&text)
            .unwrap()
            .command_limits(NODE, CommandName::LimitOutput)
            .unwrap();
        assert_eq!(
            limits[&FromName::MaxOutputPercent],
            AmountLimits {
                unit: AmountUnit::Percent,
                lowest: dec!(0),
                highest: dec!(100)
            }
        );
        let plan = |amount| {
            plan(
                &text,
                CommandName::LimitOutput,
                &[(FromName::MaxOutputPercent, amount)],
            )
        };
        assert_eq!(plan(dec!(60.05)).unwrap(), [holding(100, &[600])]);
        assert!(plan(dec!(100.1)).is_err());
    }

    #[test]
    fn a_fixed_value_too_large_to_have_been_read_exactly_is_refused() {
        let text = small(
            r#"{ name = "A", start_bit = 0, bit_length = 64, writable = true }"#,
            r#"{ signal = "A", value = 9007199254740993 }"#,
        );
        assert_eq!(refusal(&text, &[]), WriteError::Inexact("value"));
    }

    #[test]
    fn a_limit_that_is_not_a_number_never_counts_as_no_limit() {
        for (keys, write, key) in [
            ("max = \"10000\"", "value = 60000", LimitKey::Max),
            (
                "min = \"50\", max = 10000",
                "from = \"power\"",
                LimitKey::Min,
            ),
            ("max = nan", "value = 1", LimitKey::Max),
            ("min = true, max = \"9\"", "value = 1", LimitKey::Min),
        ] {
            let text = one(keys, write);
            let refused = WriteError::UnreadableLimit(key);
            assert_eq!(refusal(&text, &power(dec!(1))), refused);
            let catalogue = Catalogue::parse(&text).unwrap();
            let signal = &catalogue.frames[1].signals[0];
            assert_eq!(signal.writable, None);
            assert_eq!(signal.unreadable_limit, Some(key));
            assert!(catalogue.command_limits(NODE, CommandName::Charge).is_err());
        }
    }

    #[test]
    fn device_address_0_is_never_written() {
        for (from, to, step, source) in [
            (
                "device_address = 1",
                "device_address = 0",
                0,
                StepError::Broadcast,
            ),
            (
                "register_number = 33046",
                "register_number = 33046\nnode_address = 0",
                1,
                StepError::Frame(ReferenceError::OtherNode {
                    frame: "battery_power_limits".into(),
                    address: 0,
                    owner: None,
                    node: NODE.into(),
                    node_address: 1,
                }),
            ),
        ] {
            let text = hybrid(&[(from, to)]);
            let refused = PlanError::Step {
                command: CommandName::Charge,
                step,
                source,
            };
            assert_eq!(
                plan(&text, CommandName::Charge, CHARGE).unwrap_err(),
                refused
            );
            let limits = Catalogue::parse(&text)
                .unwrap()
                .command_limits(NODE, CommandName::Charge);
            assert_eq!(limits.unwrap_err(), refused);
        }
    }

    #[test]
    fn a_step_is_not_joined_without_an_address_or_a_bank_to_write() {
        let catalogue = Catalogue::parse(HYBRID).unwrap();
        let frame = catalogue
            .frame_by_key(Protocol::Modbus, "ems_control")
            .unwrap();
        let word = || [wslib_modbus::ModbusWrite::holding(1, 2, 0xFFFF)];
        assert!(join(frame, word()).is_ok());
        let nowhere = Frame {
            modbus_device_address: None,
            ..frame.clone()
        };
        assert_eq!(join(&nowhere, word()), Err(StepError::NoDeviceAddress));
        for bank in [None, Some(crate::RegisterType::Input)] {
            let read_only = Frame {
                modbus_register_type: bank,
                ..frame.clone()
            };
            assert_eq!(join(&read_only, word()), Err(StepError::NoWriteBank));
        }
    }

    #[test]
    fn a_write_with_one_unreadable_half_does_not_send_the_other() {
        for write in ["value = true, from = \"power\"", "value = 1, from = 2"] {
            let text = one("max = 9", write);
            assert_eq!(
                refusal(&text, &power(dec!(1))),
                WriteError::NotOneSource,
                "{write}"
            );
            assert!(
                validate(&text)
                    .iter()
                    .any(|f| f.message.contains("not both"))
            );
        }
    }

    #[test]
    fn a_frame_that_is_its_own_signal_is_written_inside_its_limits() {
        let text = small("", r#"{ signal = "A", from = "power" }"#).replace(
            "signals = []",
            "name = \"A\"\nunit = \"W\"\nmin = 5\nmax = 100\nwritable = true\n\
             confidence = \"high\"\nprecision = 1\nnotes = \"the frame's\"",
        );
        assert_eq!(sent(&text, &power(dec!(100))), [100]);
        for outside in [dec!(4), dec!(101)] {
            assert!(matches!(
                refusal(&text, &power(outside)),
                WriteError::AmountOutOfRange { .. }
            ));
        }
        let frame = &Catalogue::parse(&text).unwrap().frames[1];
        let signal = &frame.signals[0];
        assert_eq!(signal.confidence, Some(crate::Confidence::High));
        assert_eq!(signal.precision, Some(1));
        assert_eq!(frame.notes, ["the frame's"]);
        assert!(signal.notes.is_empty());
    }

    /// Each of these `validate` reports too, but nothing makes a caller ask it.
    #[test]
    fn every_unsound_write_is_refused_without_validate() {
        use WriteError::*;
        let from_power = "from = \"power\"";
        let read_only = one("max = 9", "value = 1").replace(
            "register_number = 100",
            "register_number = 100\nregister_type = \"input\"",
        );
        for (text, expected) in [
            (
                one("max = 9", "value = 1").replace("writable = true, ", ""),
                NotWritable,
            ),
            (read_only, ReadOnly(crate::RegisterType::Input)),
            (one("factor = 10", "value = 55"), OffStep(dec!(55))),
            (one("max = 9", "value = 10"), OutOfRange(dec!(10))),
            (one("min = 5", "value = 4"), OutOfRange(dec!(4))),
            (one("min = 0", "value = 65536"), DoesNotFit(dec!(65536))),
            (one("min = 0", "value = -1"), DoesNotFit(dec!(-1))),
            (
                one(
                    "format = \"enum\", enum = { 1 = \"On\" }",
                    "value = \"Off\"",
                ),
                UnknownEnumName("Off".into()),
            ),
            (
                one(
                    "format = \"enum\", enum = { 1 = \"On\", 2 = \"On\" }",
                    "value = \"On\"",
                ),
                AmbiguousEnumName("On".into()),
            ),
            (one("min = 0", from_power), NoMax),
            (one("max = 9", "from = \"min\""), NoMin),
            (
                one("signed = true, min = -5", "from = \"min\""),
                NegativeMin(dec!(-5)),
            ),
            (
                one("factor = 10, min = 55", "from = \"min\""),
                MinOffStep(dec!(55)),
            ),
            (one("factor = 0", "value = 1"), Inexact("factor")),
            (one("max = 9", "value = 1, from = \"power\""), NotOneSource),
            (
                one("max = 9", "from = \"sunshine\""),
                UnknownFrom("sunshine".into()),
            ),
            (
                one("max = 9", "from = \"max_solar_power\""),
                NotTaken {
                    command: CommandName::Charge,
                    from: FromName::MaxSolarPower,
                },
            ),
        ] {
            assert_eq!(refusal(&text, &power(dec!(1))), expected, "{text}");
        }
    }

    #[test]
    fn a_step_that_is_not_one_sound_request_is_refused_without_validate() {
        let pair = |second: u32, length: u32| {
            small(
                &format!(
                    r#"{{ name = "A", start_bit = 0, bit_length = 16, writable = true }},
                       {{ name = "B", start_bit = {second}, bit_length = {length}, writable = true }}"#
                ),
                r#"{ signal = "A", value = 1 }, { signal = "B", value = 1 }"#,
            )
        };
        let bank = WriteBank::Holding;
        assert_eq!(
            step_refusal(&pair(32, 16), &[]),
            StepError::Gap { bank, address: 101 }
        );
        assert_eq!(
            step_refusal(&pair(0, 16), &[]),
            StepError::Overlap { bank, address: 100 }
        );
        assert_eq!(
            step_refusal(&pair(16, 8), &[]),
            StepError::PartRegister(101)
        );
        let empty = pair(16, 16).replace(
            r#"write = [{ signal = "A", value = 1 }, { signal = "B", value = 1 }]"#,
            "write = []",
        );
        assert_eq!(step_refusal(&empty, &[]), StepError::NoWrites);
    }

    #[test]
    fn a_step_over_the_most_one_request_carries_is_refused_without_validate() {
        let coils = |count: u32| {
            let signals: Vec<_> = (0..count)
                .map(|i| {
                    format!(
                        "{{ name = \"C{i}\", start_bit = {i}, bit_length = 1, writable = true }}"
                    )
                })
                .collect();
            let writes: Vec<_> = (0..count)
                .map(|i| format!("{{ signal = \"C{i}\", value = 1 }}"))
                .collect();
            small(&signals.join(","), &writes.join(",")).replace(
                "register_number = 100",
                "register_number = 100\nregister_type = \"coil\"",
            )
        };
        assert_eq!(sent(&coils(1968), &[]).len(), 1968);
        assert_eq!(
            step_refusal(&coils(1969), &[]),
            StepError::TooLong {
                bank: WriteBank::Coil,
                count: 1969,
                most: 1968
            }
        );
    }

    #[test]
    fn a_register_past_the_end_of_its_bank_is_refused() {
        let text = small(
            r#"{ name = "A", start_bit = 16, bit_length = 16, writable = true }"#,
            r#"{ signal = "A", value = 1 }"#,
        )
        .replace("register_number = 100", "register_number = 65535");
        assert_eq!(refusal(&text, &[]), WriteError::Address);
    }

    #[test]
    fn the_last_register_of_the_bank_can_be_written() {
        let text = small(
            r#"{ name = "A", start_bit = 0, bit_length = 16, writable = true }"#,
            r#"{ signal = "A", value = 1 }"#,
        )
        .replace("register_number = 100", "register_number = 65535");
        assert_eq!(
            plan(&text, CommandName::Charge, &[]),
            Ok(vec![holding(65_535, &[1])])
        );
    }

    #[test]
    fn a_command_the_file_lacks_is_refused() {
        assert_eq!(
            plan(HYBRID, CommandName::Discharge, &[]),
            Err(PlanError::NoCommand(CommandName::Discharge))
        );
    }

    #[test]
    fn an_amount_the_command_does_not_use_stops_nothing() {
        let amounts = [
            (FromName::MaxChargePower, dec!(6000)),
            (FromName::MaxDischargePower, dec!(6000)),
            (FromName::Power, dec!(-1)),
        ];
        assert_eq!(
            plan(HYBRID, CommandName::SelfConsume, &amounts).unwrap(),
            [holding(13049, &[0]), holding(33046, &[600, 600])]
        );
    }
}
