use super::*;

const METER: &str = r#"
[meta]
name = "x"

[node.product.device]
kind = "meter"
protocol = "modbus"

[[ node.product.device.meter ]]
power     = { frame = "live", signal = "Power" }
imported  = { frame = "energy", signal = "Imported" }
exported  = { frame = "energy", signal = "Exported" }
voltage   = { frame = "live", signal = "Voltage" }
current   = { frame = "live", signal = "Current" }
frequency = { frame = "live", signal = "Frequency" }
positive  = "importing"

[frame.modbus.live]
register_number = 100
register_type = "input"
length = 5
signals = [
  { name = "Power", start_bit = 0, bit_length = 32, signed = true, unit = "kW", max = 100 },
  { name = "Voltage", start_bit = 32, bit_length = 16, unit = "V" },
  { name = "Current", start_bit = 48, bit_length = 16, unit = "A" },
  { name = "Frequency", start_bit = 64, bit_length = 16, unit = "Hz" },
]

[frame.modbus.energy]
register_number = 200
register_type = "input"
length = 4
signals = [
  { name = "Imported", start_bit = 0, bit_length = 32, unit = "kWh" },
  { name = "Exported", start_bit = 32, bit_length = 32, unit = "Wh" },
]
"#;

const POSITIVE: &str = "positive  = \"importing\"\n";

fn meter(edits: &[(&str, &str)]) -> String {
    edited(METER, edits)
}

/// The file with a second meter, each `named` as given.
fn two(first: &str, second: &str) -> String {
    meter(&[
        (
            "[[ node.product.device.meter ]]",
            &format!("[[ node.product.device.meter ]]\n{first}"),
        ),
        (
            "[frame.modbus.live]",
            &format!(
                "[[ node.product.device.meter ]]\n{second}\nimported = {{ frame = \"energy\", signal = \"Imported\" }}\n\n[frame.modbus.live]"
            ),
        ),
    ])
}

fn meters(text: &str) -> Vec<DeviceMeter> {
    device(text).meters
}

/// A meter on CAN that reads its power through a mirror, from a mux case.
const ON_CAN: &str = r#"
[meta]
name = "x"

[node.product.device]
protocol = "can"
meter = [{ power = { frame = "0x200", signal = "Power" }, positive = "exporting" }]

[frame.can.0x100]
length = 8
interval_ms = 100

[frame.can.0x100.mux]
name = "Page"
start_bit = 0
bit_length = 8

[frame.can.0x100.mux.1]
signals = [{ name = "Power", start_bit = 16, bit_length = 16, signed = true, unit = "W", max = 9 }]

[frame.can.0x200]
mirror_of = "0x100"
"#;

mod parse {
    use super::*;

    #[test]
    fn every_reading_is_read() {
        assert_eq!(
            meters(METER),
            [DeviceMeter {
                name: None,
                power: Some(reference("live", "Power")),
                imported: Some(reference("energy", "Imported")),
                exported: Some(reference("energy", "Exported")),
                voltage: Some(reference("live", "Voltage")),
                current: Some(reference("live", "Current")),
                frequency: Some(reference("live", "Frequency")),
                positive: Some(MeterDirection::Importing),
            }]
        );
    }

    #[test]
    fn a_malformed_part_loses_neither_the_frames_nor_the_other_parts() {
        let whole = Catalogue::parse(METER).unwrap();
        for (from, to, lost) in [
            (
                "power     = { frame = \"live\", signal = \"Power\" }",
                "power = 5",
                "node.product.device.meter[0].power",
            ),
            (
                POSITIVE,
                "positive = \"up\"\n",
                "node.product.device.meter[0].positive",
            ),
            (
                POSITIVE,
                "positive = \"charging\"\n",
                "node.product.device.meter[0].positive",
            ),
            (
                POSITIVE,
                &format!("{POSITIVE}name = 1\n"),
                "node.product.device.meter[0].name",
            ),
        ] {
            let text = meter(&[(from, to)]);
            let catalogue = Catalogue::parse(&text).unwrap();
            assert_eq!(catalogue.frames, whole.frames, "{to}");
            let read = &meters(&text)[0];
            assert_eq!(read.imported, meters(METER)[0].imported, "{to}");
            assert_eq!(fields(&validate(&text)), [lost], "{to}");
        }
    }

    #[test]
    fn an_entry_that_is_no_table_keeps_the_place_of_those_after_it() {
        let text = "[node.product.device]\nmeter = [1, { name = \"B\" }]";
        assert_eq!(meters(text)[1].name.as_deref(), Some("B"));
        let text = "[meta]\nname = \"x\"\n[node.product.device]\nmeter = { name = \"B\" }";
        one_finding(text, "node.product.device.meter", "array of tables");
    }

    #[test]
    fn a_meter_survives_json() {
        let catalogue = Catalogue::parse(METER).unwrap();
        let json = serde_json::to_value(&catalogue).unwrap();
        let served = &json["nodes"][0]["device"]["meters"];
        assert_eq!(served[0]["positive"], "importing");
        assert_eq!(
            serde_json::from_value::<Catalogue>(json).unwrap(),
            catalogue
        );
    }

    #[test]
    fn a_reading_resolves_through_a_mirror_and_a_mux_case() {
        let catalogue = Catalogue::parse(ON_CAN).unwrap();
        let power = meters(ON_CAN).remove(0).power.unwrap();
        let found = catalogue.resolve(NODE, &power).unwrap();
        assert_eq!(found.signal.unit.as_deref(), Some("W"));
        assert_eq!(found.mux_path[0].case, "1");
        assert_eq!(found.interval_ms, Some(100));
    }
}

mod findings {
    use super::*;

    #[test]
    fn a_sound_meter_has_neither_findings_nor_notes_and_needs_no_command() {
        for text in [METER, ON_CAN] {
            assert_eq!(validate(text), []);
            assert_eq!(notes(text), []);
        }
    }

    #[test]
    fn a_meter_on_any_kind_of_device() {
        let (_, listed) = METER.split_once("[[ node.product.device.meter ]]").unwrap();
        let (listed, frames) = listed.split_once("[frame.").unwrap();
        let text = hybrid(&[(
            "[node.product.device.capability]",
            &format!("[[ node.product.device.meter ]]{listed}[node.product.device.capability]"),
        )]);
        let text = format!("{text}\n[frame.{frames}");
        assert_eq!(validate(&text), []);
        assert_eq!(fields(&notes(&text)), fields(&notes(HYBRID)));
    }

    #[test]
    fn positive_is_needed_for_a_signed_power_alone() {
        one_finding(
            &meter(&[(POSITIVE, "")]),
            "node.product.device.meter[0].positive",
            "signed power",
        );
        let unsigned = ("signed = true, ", "");
        assert_eq!(validate(&meter(&[(POSITIVE, ""), unsigned])), []);
        assert_eq!(validate(&meter(&[unsigned])), []);
        let no_power = ("power     = { frame = \"live\", signal = \"Power\" }\n", "");
        assert_eq!(validate(&meter(&[(POSITIVE, ""), no_power])), []);
    }

    #[test]
    fn each_of_several_meters_needs_a_name_of_its_own() {
        assert_eq!(validate(&two("name = \"Grid\"", "name = \"Shed\"")), []);
        let name = "node.product.device.meter[1].name";
        one_finding(&two("name = \"Grid\"", ""), name, "needs a name");
        one_finding(
            &two("name = \"Grid\"", "name = \" \""),
            name,
            "needs a name",
        );
        one_finding(&two("name = \"Grid\"", "name = 1"), name, "Must be text");
        for same in ["Grid", " Grid", "Grid  "] {
            let text = two("name = \"Grid\"", &format!("name = \"{same}\""));
            one_finding(&text, name, "same name");
            assert_eq!(meters(&text)[1].name.as_deref(), Some(same));
        }
        one_finding(
            &two("name = \" Grid\"", "name = \"Grid\""),
            name,
            "same name",
        );
        assert_eq!(validate(&two("name = \"Grid\"", "name = \"grid\"")), []);
        let neither = validate(&two("", ""));
        assert_eq!(
            fields(&neither),
            ["node.product.device.meter[0].name", name]
        );
    }

    #[test]
    fn a_name_is_checked_where_the_protocol_can_not_be_told() {
        let text =
            two("", "").replace("protocol = \"modbus\"\n", "") + "[frame.can.0x100]\nlength = 8\n";
        assert_eq!(
            fields(&validate(&text)),
            [
                "node.product.device.protocol",
                "node.product.device.meter[0].name",
                "node.product.device.meter[1].name"
            ]
        );
    }

    #[test]
    fn a_reading_needs_a_unit_of_its_own_sort() {
        for (key, unit, wanted, sound, unsound) in [
            (
                "power",
                "unit = \"kW\"",
                "W, kW or MW",
                &["W", "MW", "watts"][..],
                &["GW", "kVA", "var", "kWh", "V", "widgets"][..],
            ),
            (
                "imported",
                "unit = \"kWh\"",
                "Wh, kWh or MWh",
                &["Wh", "MWh"],
                &["GWh", "kW", "kvarh", "Ah"],
            ),
            (
                "exported",
                "unit = \"Wh\"",
                "Wh, kWh or MWh",
                &["kWh", "MWh"],
                &["W", "VA"],
            ),
            ("voltage", "unit = \"V\"", "V", &["v"], &["mV", "kV", "A"]),
            ("current", "unit = \"A\"", "A", &["a"], &["mA", "Ah", "V"]),
            ("frequency", "unit = \"Hz\"", "Hz", &["hz"], &["kHz", "s"]),
        ] {
            let field = format!("node.product.device.meter[0].{key}");
            for none in ["notes = \"\"", "unit = \"\"", "unit = \"  \""] {
                one_finding(&meter(&[(unit, none)]), &field, "has no unit");
            }
            for other in sound {
                let text = meter(&[(unit, &format!("unit = \"{other}\""))]);
                assert_eq!(validate(&text), [], "{key} in {other}");
            }
            for other in unsound {
                let text = meter(&[(unit, &format!("unit = \"{other}\""))]);
                let message = format!("Needs a signal in {wanted}; this one is in {other}");
                one_finding(&text, &field, &message);
            }
        }
    }

    #[test]
    fn a_battery_or_solar_reading_needs_no_unit() {
        let text = hybrid(&[("unit = \"V\"\n", "")]);
        assert_eq!(validate(&text), []);
    }

    #[test]
    fn a_reference_is_checked_as_a_batterys_is() {
        let reference = "{ frame = \"energy\", signal = \"Imported\" }";
        for (to, part, message) in [
            (
                "{ frame = \"gone\", signal = \"A\" }",
                ".frame",
                "There is no [frame.modbus.gone]",
            ),
            (
                "{ frame = \"energy\", signal = \"A\" }",
                ".signal",
                "has no signal 'A'",
            ),
            ("{ frame = \"energy\" }", "", "needs a frame and a signal"),
            (
                "{ protocol = \"can\", frame = \"energy\", signal = \"Imported\" }",
                ".protocol",
                "Not a key this version knows",
            ),
        ] {
            one_finding(
                &meter(&[(reference, to)]),
                &format!("node.product.device.meter[0].imported{part}"),
                message,
            );
        }
        one_finding(
            &meter(&[("name = \"Exported\"", "name = \"Imported\"")]).replace(
                "exported  = { frame = \"energy\", signal = \"Exported\" }\n",
                "",
            ),
            "node.product.device.meter[0].imported.signal",
            "more than one signal",
        );
        one_finding(
            &edited(
                ON_CAN,
                &[
                    (
                        "interval_ms = 100\n",
                        "interval_ms = 100\ntunnel = { protocol = \"modbus_rtu\" }\n",
                    ),
                    ("frame = \"0x200\"", "frame = \"0x100\""),
                ],
            ),
            "node.product.device.meter[0].power.frame",
            "tunnel",
        );
    }
}

mod noted {
    use super::*;

    #[test]
    fn a_meter_with_neither_power_nor_a_total() {
        for readings in [
            "",
            "voltage = { frame = \"live\", signal = \"Voltage\" }\ncurrent = { frame = \"live\", signal = \"Current\" }\n",
        ] {
            let text = format!("[[ node.product.device.meter ]]\n{readings}");
            let notes = notes(&text);
            assert_eq!(fields(&notes), ["node.product.device.meter[0].power"]);
            assert!(notes[0].message.contains("power, or a running total"));
        }
        for total in ["imported", "exported"] {
            let text = format!(
                "[[ node.product.device.meter ]]\n{total} = {{ frame = \"a\", signal = \"b\" }}\n"
            );
            assert_eq!(notes(&text), [], "{total} alone is sound");
        }
    }

    #[test]
    fn a_power_signal_with_no_max_wherever_it_is() {
        for text in [
            meter(&[(", max = 100", "")]),
            edited(ON_CAN, &[(", max = 9", "")]),
        ] {
            assert_eq!(validate(&text), []);
            let notes = notes(&text);
            assert_eq!(fields(&notes), ["node.product.device.meter[0].power"]);
            assert!(notes[0].message.contains("needs a max"));
        }
    }

    #[test]
    fn a_power_signals_max_that_can_not_be_read_is_a_finding_and_no_note() {
        let on_can = "frame.can.0x100.mux.1.signal[0]";
        for (text, signal) in [
            (
                meter(&[("max = 100", "max = \"100\"")]),
                "frame.modbus.live.signal[0]",
            ),
            (edited(ON_CAN, &[("max = 9", "max = \"9\"")]), on_can),
            (edited(ON_CAN, &[("max = 9", "max = nan")]), on_can),
        ] {
            one_finding(&text, &format!("{signal}.max"), "Must be a number");
            assert_eq!(notes(&text), []);
        }
        let both = edited(ON_CAN, &[("max = 9", "min = \"0\", max = \"9\"")]);
        assert_eq!(
            fields(&validate(&both)),
            [format!("{on_can}.min"), format!("{on_can}.max")]
        );
        assert_eq!(notes(&both), []);
    }

    #[test]
    fn a_can_frame_a_meter_reads_with_no_interval() {
        let text = edited(ON_CAN, &[("interval_ms = 100\n", "")]);
        assert_eq!(fields(&notes(&text)), ["frame.can.0x200.interval_ms"]);
    }
}
