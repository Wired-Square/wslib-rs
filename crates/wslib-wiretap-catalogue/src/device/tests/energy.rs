use super::*;

const TOTALS: &str = r#"
[meta]
name = "x"

[node.product.device]
protocol = "modbus"

[node.product.device.battery]
level = { frame = "live", signal = "Level" }
power = { frame = "live", signal = "Power" }
positive = "charging"
charged            = { frame = "energy", signal = "Charged" }
discharged         = { frame = "energy", signal = "Discharged" }
charged_from_grid  = { frame = "energy", signal = "From_Grid" }
charged_from_solar = { frame = "energy", signal = "From_Solar" }

[node.product.device.solar_total]
generated = { frame = "energy", signal = "Solar" }

[[ node.product.device.solar ]]
power     = { frame = "live", signal = "String_Power" }
generated = { frame = "energy", signal = "String" }

[frame.modbus.live]
register_number = 100
register_type = "input"
signals = [
  { name = "Level", start_bit = 0, bit_length = 16 },
  { name = "Power", start_bit = 16, bit_length = 16, signed = true },
  { name = "String_Power", start_bit = 32, bit_length = 16 },
]

[frame.modbus.energy]
register_number = 200
register_type = "input"
signals = [
  { name = "Charged", start_bit = 0, bit_length = 32, unit = "kWh" },
  { name = "Discharged", start_bit = 32, bit_length = 32, unit = "Wh" },
  { name = "From_Grid", start_bit = 64, bit_length = 32, unit = "MWh" },
  { name = "From_Solar", start_bit = 96, bit_length = 32, unit = "kWh" },
  { name = "Solar", start_bit = 128, bit_length = 32, unit = "kWh" },
  { name = "String", start_bit = 160, bit_length = 32, unit = "kWh" },
]
"#;

/// Each total's place, and the signal it is.
const PLACES: [(&str, &str); 6] = [
    ("node.product.device.battery.charged", "Charged"),
    ("node.product.device.battery.discharged", "Discharged"),
    ("node.product.device.battery.charged_from_grid", "From_Grid"),
    (
        "node.product.device.battery.charged_from_solar",
        "From_Solar",
    ),
    ("node.product.device.solar_total.generated", "Solar"),
    ("node.product.device.solar[0].generated", "String"),
];

fn totals(edits: &[(&str, &str)]) -> String {
    edited(TOTALS, edits)
}

/// The fields of the notes on energy totals alone.
fn noted(text: &str) -> Vec<String> {
    let notes = notes(text).into_iter().map(|n| n.field);
    notes
        .filter(|field| {
            ["charged", "generated"]
                .iter()
                .any(|key| field.contains(key))
        })
        .collect()
}

mod parse {
    use super::*;

    #[test]
    fn every_total_is_read_and_resolves() {
        let device = device(TOTALS);
        let battery = device.battery.unwrap();
        let read = [
            battery.charged,
            battery.discharged,
            battery.charged_from_grid,
            battery.charged_from_solar,
            device.solar_total.unwrap().generated,
            device.solar[0].generated.clone(),
        ];
        let catalogue = Catalogue::parse(TOTALS).unwrap();
        for (total, (_, signal)) in read.into_iter().zip(PLACES) {
            let total = total.unwrap();
            assert_eq!(total, reference("energy", signal));
            let found = catalogue.resolve(NODE, &total).unwrap();
            assert_eq!(found.signal.name.as_deref(), Some(signal));
        }
    }

    #[test]
    fn a_malformed_total_loses_neither_the_frames_nor_the_other_parts() {
        let whole = Catalogue::parse(TOTALS).unwrap();
        for (place, signal) in PLACES {
            let given = format!("{{ frame = \"energy\", signal = \"{signal}\" }}");
            let text = totals(&[(&given, "5")]);
            let read = Catalogue::parse(&text).unwrap();
            assert_eq!(read.frames, whole.frames, "{place}");
            let read = device(&text);
            assert_eq!(
                read.battery.unwrap().level,
                device(TOTALS).battery.unwrap().level
            );
            assert_eq!(read.solar[0].power, device(TOTALS).solar[0].power);
            assert_eq!(fields(&validate(&text)), [place]);
        }
        let text = "[meta]\nname = \"x\"\n[node.product.device]\nsolar_total = 5\n[node.product.device.battery]\n";
        one_finding(text, "node.product.device.solar_total", "Must be a table");
        assert!(device(text).battery.is_some());
    }

    #[test]
    fn the_totals_survive_json() {
        let catalogue = Catalogue::parse(TOTALS).unwrap();
        let json = serde_json::to_value(&catalogue).unwrap();
        let served = &json["nodes"][0]["device"];
        assert_eq!(served["battery"]["chargedFromGrid"]["signal"], "From_Grid");
        assert_eq!(served["solarTotal"]["generated"]["signal"], "Solar");
        assert_eq!(
            serde_json::from_value::<Catalogue>(json).unwrap(),
            catalogue
        );
    }

    #[test]
    fn a_total_of_another_section_is_not_read_and_is_no_finding() {
        let misplaced = [
            (
                "[node.product.device.battery]\n",
                "[node.product.device.battery]\ngenerated = 5\n",
            ),
            (
                "[node.product.device.solar_total]\n",
                "[node.product.device.solar_total]\ncharged = 5\npower = 5\n",
            ),
            (
                "[[ node.product.device.solar ]]\n",
                "[[ node.product.device.solar ]]\ncharged = 5\n",
            ),
        ];
        let text = totals(&misplaced);
        assert_eq!(device(&text), device(TOTALS));
        assert_eq!(validate(&text), []);
        assert_eq!(notes(&text), notes(TOTALS));
    }
}

mod findings {
    use super::*;

    #[test]
    fn a_total_needs_a_unit_of_energy() {
        assert_eq!(validate(TOTALS), []);
        for (place, signal) in PLACES {
            let (_, given) = TOTALS
                .split_once(&format!("name = \"{signal}\", "))
                .unwrap();
            let (given, _) = given.split_once(" }").unwrap();
            let (bits, _) = given.split_once(", unit").unwrap();
            one_finding(&totals(&[(given, bits)]), place, "has no unit");
            for unit in ["kW", "Ah", "kvarh", "GWh", "widgets"] {
                let other = format!("{bits}, unit = \"{unit}\"");
                let message = format!("Needs a signal in Wh, kWh or MWh; this one is in {unit}");
                one_finding(&totals(&[(given, &other)]), place, &message);
            }
        }
    }

    #[test]
    fn a_reference_is_checked_as_any_other() {
        for (place, signal) in PLACES {
            let given = format!("{{ frame = \"energy\", signal = \"{signal}\" }}");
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
                    "{ frame = \"energy\", signal = \"Solar\", scale = 2 }",
                    ".scale",
                    "Not a key this version knows",
                ),
            ] {
                one_finding(&totals(&[(&given, to)]), &format!("{place}{part}"), message);
            }
        }
    }
}

mod noted {
    use super::*;

    const KINDS: [&str; 5] = [
        "",
        "kind = \"heat pump\"",
        "kind = \"inverter\"",
        "kind = \"hv_battery\"",
        "kind = \"meter\"",
    ];

    fn of_each_kind(parts: &str) -> [Vec<String>; 5] {
        KINDS.map(|kind| super::noted(&format!("[node.product.device]\n{kind}\n{parts}")))
    }

    #[test]
    fn a_battery_total_not_filled_in_where_the_kind_has_a_battery() {
        let both = [
            "node.product.device.battery.charged",
            "node.product.device.battery.discharged",
        ]
        .map(String::from);
        let [absent, unknown, inverter, hv_battery, meter] =
            of_each_kind("[node.product.device.battery]");
        for noted in [absent, unknown, inverter, hv_battery] {
            assert_eq!(noted, both);
        }
        assert!(meter.is_empty());
    }

    #[test]
    fn a_solar_total_not_filled_in_where_the_kind_has_solar() {
        for parts in [
            "[node.product.device.solar_total]",
            "[[ node.product.device.solar ]]",
        ] {
            let [absent, unknown, inverter, hv_battery, meter] = of_each_kind(parts);
            for noted in [absent, unknown, inverter] {
                assert_eq!(
                    noted,
                    ["node.product.device.solar_total.generated"],
                    "{parts}"
                );
            }
            assert!(hv_battery.is_empty() && meter.is_empty(), "{parts}");
        }
    }

    #[test]
    fn nothing_for_a_section_the_file_does_not_have() {
        for noted in of_each_kind("") {
            assert!(noted.is_empty(), "{noted:?}");
        }
    }

    #[test]
    fn neither_part_of_charged() {
        let text = totals(&[
            (
                "charged_from_grid  = { frame = \"energy\", signal = \"From_Grid\" }\n",
                "",
            ),
            (
                "charged_from_solar = { frame = \"energy\", signal = \"From_Solar\" }\n",
                "",
            ),
        ]);
        assert!(super::noted(&text).is_empty());
        let parts_alone = totals(&[("charged            =", "other =")]);
        assert_eq!(
            super::noted(&parts_alone),
            ["node.product.device.battery.charged"]
        );
    }

    #[test]
    fn solar_is_filled_in_by_the_whole_or_by_every_input() {
        let with =
            "[[ node.product.device.solar ]]\ngenerated = { frame = \"a\", signal = \"b\" }\n";
        let without = "[[ node.product.device.solar ]]\n";
        let whole =
            "[node.product.device.solar_total]\ngenerated = { frame = \"a\", signal = \"b\" }\n";
        for (parts, filled) in [
            (whole.to_string(), true),
            (format!("{whole}{without}"), true),
            (format!("{with}{with}"), true),
            (format!("[node.product.device.solar_total]\n{with}"), true),
            (format!("{with}{without}"), false),
        ] {
            assert_eq!(super::noted(&parts).is_empty(), filled, "{parts}");
        }
    }

    #[test]
    fn a_can_frame_a_total_reads_with_no_interval() {
        for part in [
            "[node.product.device.battery]\ncharged_from_grid",
            "[node.product.device.solar_total]\ngenerated",
            "[[ node.product.device.solar ]]\ngenerated",
        ] {
            let text = format!(
                "{part} = {{ frame = \"0x1\", signal = \"A\" }}\n\
                 [frame.can.0x1]\nsignals = [{{ name = \"A\", start_bit = 0, bit_length = 8 }}]\n"
            );
            let notes = notes(&text);
            assert_eq!(notes[0].field, "frame.can.0x1.interval_ms", "{part}");
        }
    }
}
