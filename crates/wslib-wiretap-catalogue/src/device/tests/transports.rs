use super::*;

/// A battery on CAN: a plain signal, one in a mux case, one in a nested case,
/// and a mirror of the frame that holds them.
pub(super) const BATTERY: &str = include_str!("can_battery.toml");

fn battery(edits: &[(&str, &str)]) -> String {
    edited(BATTERY, edits)
}

fn resolved(
    text: &str,
    frame: &str,
    signal: &str,
) -> Result<(String, Vec<String>), ReferenceError> {
    let catalogue = Catalogue::parse(text).unwrap();
    let found = catalogue.resolve(NODE, &reference(frame, signal))?;
    assert_eq!(found.signal.name.as_deref(), Some(signal));
    let cases = found.mux_path.iter().map(|step| step.case.to_string());
    Ok((found.frame.key.clone(), cases.collect()))
}

fn found(frame: &str, cases: &[&str]) -> Result<(String, Vec<String>), ReferenceError> {
    let cases = cases.iter().map(|case| case.to_string());
    Ok((frame.to_string(), cases.collect()))
}

mod protocol {
    use super::*;

    const CAN_FRAME: &str = "[frame.can.0x100]\nlength = 8\n\
         signals = [{ name = \"Battery_SoC\", start_bit = 0, bit_length = 8 }]\n";

    fn in_use(text: &str) -> Result<DeviceProtocol, ProtocolError> {
        Catalogue::parse(text).unwrap().device_protocol(NODE)
    }

    fn mixed(protocol: &str) -> String {
        let make = "make = \"Sungrow\"";
        let text = hybrid(&[(make, &format!("{make}\n{protocol}"))]);
        format!("{text}\n{CAN_FRAME}")
    }

    #[test]
    fn left_out_it_is_the_only_one_the_file_has_frames_of() {
        assert_eq!(in_use(HYBRID), Ok(DeviceProtocol::Modbus));
        let battery = battery(&[("protocol = \"can\"\n", "")]);
        assert_eq!(in_use(&battery), Ok(DeviceProtocol::Can));
        assert_eq!(validate(&battery), []);
        assert_eq!(
            in_use("[node.product.device]"),
            Err(ProtocolError::NoFrames)
        );
        for (text, node) in [
            ("", NodeError::NoNode(NODE.into())),
            ("[node.product]", NodeError::NoDevice(NODE.into())),
        ] {
            assert_eq!(in_use(text), Err(ProtocolError::Node(node)));
        }
    }

    #[test]
    fn left_out_of_a_file_with_two_it_is_one_finding_and_nothing_resolves() {
        let text = mixed("");
        one_finding(
            &text,
            "node.product.device.protocol",
            "more than one protocol",
        );
        let undecided = || ProtocolError::Undecided;
        assert_eq!(in_use(&text), Err(undecided()));
        let catalogue = Catalogue::parse(&text).unwrap();
        assert_eq!(catalogue.meta.default_frame, Some(Protocol::Modbus));
        assert_eq!(
            catalogue.resolve(NODE, &reference("battery_status", "Battery_SoC")),
            Err(ReferenceError::Protocol(undecided()))
        );
        assert_eq!(
            catalogue.identify(NODE, &IdentifyValue::Number(3355)),
            Err(IdentifyError::Reference(ReferenceError::Protocol(
                undecided()
            )))
        );
        assert_eq!(
            catalogue.capability(NODE, CapabilityName::Rated),
            Err(CapabilityError::Reference(ReferenceError::Protocol(
                undecided()
            )))
        );
        assert_eq!(
            catalogue.command_limits(NODE, CommandName::Charge),
            Err(PlanError::Protocol(undecided()))
        );
    }

    #[test]
    fn a_frame_that_can_not_be_read_still_counts_as_its_protocols() {
        let text =
            "[node.product.device]\n[frame.modbus.a]\nregister_number = \"x\"\n[frame.can.0x1]\n";
        assert_eq!(in_use(text), Err(ProtocolError::Undecided));
    }

    #[test]
    fn a_section_that_holds_only_its_settings_does_not_count() {
        let text = format!("{HYBRID}\n[frame.can.config]\ndefault_interval = 100\n");
        assert_eq!(in_use(&text), Ok(DeviceProtocol::Modbus));
    }

    #[test]
    fn given_in_a_file_with_two_it_is_the_one_used() {
        let text = mixed("protocol = \"modbus\"");
        assert_eq!(validate(&text), []);
        assert_eq!(
            plan(&text, CommandName::Charge, CHARGE),
            plan(HYBRID, CommandName::Charge, CHARGE)
        );
        let can = Catalogue::parse(&mixed("protocol = \"can\"")).unwrap();
        assert!(
            can.resolve(NODE, &reference("0x100", "Battery_SoC"))
                .is_ok()
        );
        assert_eq!(
            can.resolve(NODE, &reference("battery_status", "Battery_SoC")),
            Err(ReferenceError::NoFrame {
                protocol: DeviceProtocol::Can,
                frame: "battery_status".into()
            })
        );
    }

    #[test]
    fn one_this_version_can_not_use_is_a_finding_and_nothing_is_planned() {
        for (protocol, name) in [
            ("protocol = \"serial\"", "serial"),
            ("protocol = \"Modbus\"", "Modbus"),
            ("protocol = 5", "integer"),
        ] {
            let make = "make = \"Sungrow\"";
            let text = hybrid(&[(make, &format!("{make}\n{protocol}"))]);
            one_finding(&text, "node.product.device.protocol", name);
            let catalogue = Catalogue::parse(&text).unwrap();
            assert_eq!(
                catalogue.command_limits(NODE, CommandName::Charge),
                Err(PlanError::Protocol(ProtocolError::Unknown(name.into())))
            );
        }
        let serial = "[node.product.device]\n[frame.serial.a]\nlength = 1\n";
        assert_eq!(in_use(serial), Err(ProtocolError::Unknown("serial".into())));
    }

    #[test]
    fn a_bus_setting_left_in_the_device_is_a_note_and_is_not_read() {
        let text = battery(&[
            ("[meta.can]\nbitrate = 500000\ndata_bitrate = 2000000\n", ""),
            (
                "[node.product.device.identify]",
                "[node.product.device.can]\nbitrate = 500000\n[node.product.device.modbus]\nport = 502\n[node.product.device.identify]",
            ),
        ]);
        assert_eq!(validate(&text), []);
        let notes = notes(&text);
        assert_eq!(
            fields(&notes),
            ["node.product.device.can", "node.product.device.modbus"]
        );
        assert!(notes[0].message.contains("Not a key this version knows"));
        let catalogue = Catalogue::parse(&text).unwrap();
        assert_eq!((catalogue.can, catalogue.modbus), (None, None));
    }

    #[test]
    fn the_port_and_can_rates_are_whole_numbers_above_zero() {
        let can = |text: &str| Catalogue::parse(text).unwrap().can.unwrap();
        let read = can(BATTERY);
        assert_eq!(
            (read.bitrate, read.data_bitrate),
            (Some(500_000), Some(2_000_000))
        );
        for bad in ["0", "-1", "5.5", "\"500000\""] {
            let text = battery(&[("\nbitrate = 500000", &format!("\nbitrate = {bad}"))]);
            one_finding(&text, "meta.can.bitrate", "above zero");
            assert_eq!(can(&text).bitrate, None);
            assert_eq!(can(&text).data_bitrate, Some(2_000_000));
        }
        let port = |text: &str| Catalogue::parse(text).unwrap().modbus.unwrap().port;
        assert_eq!(port(HYBRID), Some(502));
        for bad in ["0", "65536", "\"502\""] {
            let text = hybrid(&[("port = 502", &format!("port = {bad}"))]);
            one_finding(&text, "meta.modbus.port", "1 to 65535");
            assert_eq!(port(&text), None);
        }
    }

    #[test]
    fn a_bus_setting_is_checked_in_a_file_that_describes_no_device() {
        let text = "[meta]\nname = \"x\"\n[meta.modbus]\nport = 0\n[meta.can]\ndata_bitrate = 0\n";
        assert_eq!(
            fields(&validate(text)),
            ["meta.modbus.port", "meta.can.data_bitrate"]
        );
    }
}

mod unknown_keys {
    use super::*;

    #[test]
    fn one_in_a_step_or_a_write_refuses_the_command() {
        let step = hybrid(&[(
            "frame = \"ems_control\"",
            "frame = \"ems_control\"\nrepeat_ms = 100",
        )]);
        one_finding(
            &step,
            "node.product.device.command.charge.step[0].repeat_ms",
            "Not a key",
        );
        assert_eq!(
            plan(&step, CommandName::Charge, CHARGE),
            Err(PlanError::Step {
                command: CommandName::Charge,
                step: 0,
                source: StepError::UnknownKey("repeat_ms".into())
            })
        );

        let write = hybrid(&[("value = \"Forced\"", "value = \"Forced\", ramp = 5")]);
        one_finding(
            &write,
            "node.product.device.command.charge.step[0].write[0].ramp",
            "Not a key",
        );
        assert_eq!(
            refusal(&write, CHARGE),
            WriteError::UnknownKey("ramp".into())
        );
    }

    #[test]
    fn one_in_a_command_refuses_it_and_an_edit_keeps_the_key() {
        let text = hybrid(&[(
            "[node.product.device.command.charge]",
            "[node.product.device.command.charge]\nrepeat_s = 30",
        )]);
        one_finding(
            &text,
            "node.product.device.command.charge.repeat_s",
            "Not a key",
        );
        let unknown = || PlanError::UnknownKey {
            command: CommandName::Charge,
            key: "repeat_s".into(),
        };
        assert_eq!(plan(&text, CommandName::Charge, CHARGE), Err(unknown()));
        let limits = Catalogue::parse(&text)
            .unwrap()
            .command_limits(NODE, CommandName::Charge);
        assert_eq!(limits, Err(unknown()));

        for op in [
            r#"{ "op": "SetDeviceCommand", "node": "product", "name": "charge" }"#,
            r#"{ "op": "MoveDeviceStep", "node": "product", "command": "charge", "from": 0, "to": 1 }"#,
            r#"{ "op": "SetDeviceStep", "node": "product", "command": "charge", "index": 0 }"#,
        ] {
            let after = crate::edit::apply_edit(&text, serde_json::from_str(op).unwrap()).unwrap();
            assert!(after.contains("repeat_s = 30"), "{op}\n{after}");
        }
    }

    #[test]
    fn one_in_a_reference_stops_it_resolving() {
        let uds = "protocol = \"uds\", frame = ";
        let level = hybrid(&[("level   = { frame = ", &format!("level = {{ {uds}"))]);
        one_finding(
            &level,
            "node.product.device.battery.level.protocol",
            "Not a key",
        );
        let catalogue = Catalogue::parse(&level).unwrap();
        let level = device(&level).battery.unwrap();
        let unknown = || ReferenceError::UnknownKey("protocol".into());
        assert_eq!(
            catalogue.resolve(NODE, &level.level.unwrap()),
            Err(unknown())
        );

        let rated = hybrid(&[("rated         = { frame = ", &format!("rated = {{ {uds}"))]);
        one_finding(
            &rated,
            "node.product.device.capability.rated.protocol",
            "Not a key",
        );
        assert_eq!(
            Catalogue::parse(&rated)
                .unwrap()
                .capability(NODE, CapabilityName::Rated),
            Err(CapabilityError::Reference(unknown()))
        );

        let identify = hybrid(&[(
            "[node.product.device.identify]",
            "[node.product.device.identify]\nprotocol = \"uds\"",
        )]);
        assert_eq!(
            fields(&validate(&identify)),
            [
                "node.product.device.identify.protocol",
                "node.product.device.identify"
            ]
        );
        assert_eq!(
            Catalogue::parse(&identify)
                .unwrap()
                .identify(NODE, &IdentifyValue::Number(3355)),
            Err(IdentifyError::Reference(unknown()))
        );
    }
}

mod can {
    use super::*;

    #[test]
    fn a_file_with_readings_and_no_commands_is_sound() {
        assert_eq!(validate(BATTERY), []);
        let catalogue = Catalogue::parse(BATTERY).unwrap();
        let device = catalogue.identify(NODE, &IdentifyValue::Text("Big".into()));
        assert_eq!(device.unwrap().model(), "Big");
        let rated = catalogue
            .capability(NODE, CapabilityName::MaxCharge)
            .unwrap();
        assert_eq!(rated.unwrap().watts(Some(2.5)), Some(dec!(2500)));
    }

    #[test]
    fn a_frame_key_that_is_no_number_is_a_finding() {
        let file = |device: &str, frames: &str| {
            format!(
                "[meta]\nname = \"x\"\n[node.product.device]\n{device}{frames}[frame.can.a]\nlength = 8\n"
            )
        };
        let level = "battery = { level = { frame = \"0x100\", signal = \"A\" } }\n";
        for protocol in ["", "protocol = \"can\"\n"] {
            assert_eq!(
                fields(&validate(&file(protocol, ""))),
                ["frame.can.a"],
                "nothing refers to it"
            );
            assert_eq!(
                fields(&validate(&file(&format!("{protocol}{level}"), ""))),
                ["frame.can.a", "node.product.device.battery.level.frame"]
            );
        }
        let good =
            "[frame.can.0x100]\nsignals = [{ name = \"A\", start_bit = 0, bit_length = 8 }]\n";
        one_finding(&file(level, good), "frame.can.a", "Not a CAN id");
        let modbus = file("protocol = \"modbus\"\n", "");
        assert_eq!(validate(&modbus), [], "another protocol's");
    }

    #[test]
    fn a_frame_is_its_number_however_it_is_spelt() {
        for spelling in ["0x505", "0X505", "0x0505", "1285", " 1285 "] {
            assert_eq!(resolved(BATTERY, spelling, "Voltage"), found("0x505", &[]));
        }
        for missing in ["0x506", "pack", "Pack"] {
            assert_eq!(
                resolved(BATTERY, missing, "Voltage"),
                Err(ReferenceError::NoFrame {
                    protocol: DeviceProtocol::Can,
                    frame: missing.into()
                })
            );
        }
        one_finding(
            &battery(&[(
                "voltage = { frame = \"1285\"",
                "voltage = { frame = \"0x506\"",
            )]),
            "node.product.device.battery.voltage.frame",
            "no [frame.can.0x506]",
        );
    }

    #[test]
    fn a_number_that_is_both_kinds_is_the_one_spelt_the_same() {
        let extended = "[frame.can.0x0505]\nextended = true\ninterval_ms = 10\n\
             signals = [{ name = \"Voltage\", start_bit = 0, bit_length = 8 }]\n";
        let text = format!("{BATTERY}\n{extended}");
        assert_eq!(resolved(&text, "0x505", "Voltage"), found("0x505", &[]));
        assert_eq!(resolved(&text, "0x0505", "Voltage"), found("0x0505", &[]));
        assert_eq!(
            resolved(&text, "1285", "Voltage"),
            Err(ReferenceError::EitherKind("1285".into()))
        );
        one_finding(
            &text,
            "node.product.device.battery.voltage.frame",
            "both a standard and an extended",
        );
    }

    #[test]
    fn a_frame_in_the_file_twice_resolves_by_neither_spelling() {
        let text = format!("{BATTERY}\n[frame.can.1285]\ninterval_ms = 10\n");
        for spelling in ["0x505", "1285", "0x0505"] {
            assert_eq!(
                resolved(&text, spelling, "Voltage"),
                Err(ReferenceError::RepeatedFrame(spelling.into()))
            );
        }
        assert!(fields(&validate(&text)).contains(&"node.product.device.battery.voltage.frame"));
    }

    #[test]
    fn a_signal_is_found_in_the_plain_list_every_case_and_through_a_mirror() {
        assert_eq!(resolved(BATTERY, "0x505", "Voltage"), found("0x505", &[]));
        assert_eq!(resolved(BATTERY, "0x505", "Level"), found("0x505", &["1"]));
        assert_eq!(
            resolved(BATTERY, "0x505", "Max_Charge"),
            found("0x505", &["2-3", "7"])
        );
        assert_eq!(
            resolved(BATTERY, "0x605", "Max_Charge"),
            found("0x605", &["2-3", "7"])
        );
        assert_eq!(resolved(BATTERY, "0x605", "Voltage"), found("0x605", &[]));
        assert_eq!(resolved(BATTERY, "0x605", "Extra"), found("0x605", &[]));
        assert_eq!(
            resolved(BATTERY, "0x505", "Extra"),
            Err(ReferenceError::NoSignal {
                frame: "0x505".into(),
                signal: "Extra".into()
            })
        );
        let catalogue = Catalogue::parse(BATTERY).unwrap();
        let found = catalogue
            .resolve(NODE, &reference("0x505", "Max_Charge"))
            .unwrap();
        let selectors: Vec<_> = (found.mux_path.iter().map(|step| step.mux.start_bit)).collect();
        assert_eq!(selectors, [0, 8]);
    }

    #[test]
    fn a_name_used_twice_in_the_frame_is_ambiguous_wherever_it_is() {
        for (from, to) in [
            ("name = \"Level\"", "name = \"Voltage\""),
            ("name = \"Max_Charge\"", "name = \"Voltage\""),
        ] {
            let text = battery(&[(from, to)]);
            let repeated = |frame: &str| {
                Err(ReferenceError::Repeated {
                    frame: frame.into(),
                    signal: "Voltage".into(),
                })
            };
            assert_eq!(resolved(&text, "0x505", "Voltage"), repeated("0x505"));
            assert_eq!(resolved(&text, "0x605", "Voltage"), repeated("0x605"));
            assert!(
                fields(&validate(&text)).contains(&"node.product.device.battery.voltage.signal")
            );
        }
    }

    #[test]
    fn a_frame_that_carries_a_tunnel_or_a_uds_message_is_not_reached_into() {
        let pair = "protocol = \"iso_tp\"\npeer = 0x708\nfunctional = 0x7DF";
        let without_its_node = &format!("{pair}\ncarries = \"uds\"");
        for (tunnel, spelt) in [
            ("protocol = \"modbus_rtu\"", "0x700"),
            (pair, "0x700"),
            (pair, "0x708"),
            (pair, "0x7DF"),
            (without_its_node, "0x708"),
            (without_its_node, "0x7DF"),
        ] {
            let signals = "signals = [{ name = \"Voltage\", start_bit = 0, bit_length = 8 }]";
            let text = format!(
                "{BATTERY}\n[frame.can.0x700.tunnel]\n{tunnel}\n\
                 [frame.can.0x708]\n{signals}\n[frame.can.0x7DF]\n{signals}\n"
            );
            assert_eq!(
                resolved(&text, spelt, "Voltage"),
                Err(ReferenceError::Tunnel(spelt.into())),
                "{tunnel}"
            );
        }
        let text = battery(&[(
            "voltage = { frame = \"1285\"",
            "voltage = { frame = \"speed\"",
        )]);
        let text = format!(
            "{text}\n[frame.uds.speed]\nrequest = \"22 F1 90\"\nnode = \"ecu\"\n\
             signals = [{{ name = \"Voltage\", start_bit = 0, bit_length = 8 }}]\n\
             [node.ecu]\n"
        );
        assert_eq!(
            resolved(&text, "speed", "Voltage"),
            Err(ReferenceError::UdsFrame("speed".into()))
        );
        one_finding(&text, "node.product.device.battery.voltage.frame", "UDS");
    }

    #[test]
    fn a_reference_gives_the_frames_interval_or_the_files_default() {
        let interval = |text: &str, frame: &str| {
            let catalogue = Catalogue::parse(text).unwrap();
            let found = catalogue
                .resolve(NODE, &reference(frame, "Voltage"))
                .unwrap();
            found.interval_ms
        };
        assert_eq!(interval(BATTERY, "0x505"), Some(100));
        assert_eq!(interval(BATTERY, "0x605"), Some(100));
        let none = battery(&[("interval_ms = 100\n", "")]);
        assert_eq!(interval(&none, "0x505"), None);
        assert_eq!(validate(&none), []);
        assert_eq!(
            fields(&notes(&none)),
            ["frame.can.0x505.interval_ms", "frame.can.0x605.interval_ms",]
        );
        let default = none.replace("[meta.can]", "[meta.can]\ndefault_interval = 250");
        assert_eq!(interval(&default, "0x505"), Some(250));
        assert_eq!(notes(&default), []);
        let zero = battery(&[("interval_ms = 100", "interval_ms = 0")]);
        assert_eq!(interval(&zero, "0x505"), None);
    }

    #[test]
    fn a_command_is_refused_by_validate_and_by_plan() {
        let command = "[node.product.device.command.charge]\n\
             step = [{ frame = \"0x505\", write = [{ signal = \"Voltage\", value = 1 }] }]\n";
        let text = format!("{BATTERY}\n{command}");
        one_finding(
            &text,
            "node.product.device.command.charge",
            "not supported yet",
        );
        let unsupported = PlanError::Unsupported {
            command: CommandName::Charge,
            protocol: DeviceProtocol::Can,
        };
        let catalogue = Catalogue::parse(&text).unwrap();
        let device = catalogue.identify(NODE, &IdentifyValue::Number(1)).unwrap();
        assert_eq!(
            device.plan(CommandName::Charge, &BTreeMap::new()),
            Err(unsupported)
        );
        assert_eq!(
            device.plan(CommandName::Discharge, &BTreeMap::new()),
            Err(PlanError::NoCommand(CommandName::Discharge))
        );
    }

    #[test]
    fn a_limit_that_is_not_a_number_is_reported_where_the_file_has_it() {
        for (from, to, signal, at) in [
            (
                "max = 5 }",
                "max = \"x\" }",
                "Max_Charge",
                "frame.can.0x505.mux.2-3.mux.7",
            ),
            ("max = 9 }", "max = \"x\" }", "Extra", "frame.can.0x605"),
        ] {
            let text = battery(&[
                (from, to),
                (
                    "max_charge = { frame = \"0x605\", signal = \"Max_Charge\" }",
                    &format!("max_charge = {{ frame = \"0x605\", signal = \"{signal}\" }}"),
                ),
            ]);
            one_finding(&text, &format!("{at}.signal[0].max"), "Must be a number");
        }
    }

    #[test]
    fn a_reference_with_no_unit_of_power_is_reported_where_the_signal_is() {
        let text = battery(&[("unit = \"kW\", max = 5", "unit = \"V\", max = 5")]);
        one_finding(
            &text,
            "frame.can.0x505.mux.2-3.mux.7.signal[0].unit",
            "unit of power",
        );
    }
}
