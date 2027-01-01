//! Several described nodes in one file, and whose each frame is.

use super::*;

const SITE: &str = include_str!("inverter_and_meter.toml");

fn site(edits: &[(&str, &str)]) -> String {
    edited(SITE, edits)
}

fn parsed(text: &str) -> Catalogue {
    Catalogue::parse(text).unwrap()
}

/// A command of the meter's that writes `signal` of `frame`.
fn with_meter_command(frame: &str, signal: &str) -> String {
    let limit = format!(
        "[node.meter.device.command.limit_output]\n\
         step = [{{ frame = \"{frame}\", write = [{{ signal = \"{signal}\", value = 2 }}] }}]\n"
    );
    site(&[("[node.gateway]", &format!("{limit}[node.gateway]"))])
}

fn other_node(frame: &str, address: u8, owner: &str, node: &str, own: u8) -> ReferenceError {
    ReferenceError::OtherNode {
        frame: frame.into(),
        address,
        owner: Some(owner.into()),
        node: node.into(),
        node_address: own,
    }
}

mod each_node {
    use super::*;

    #[test]
    fn a_file_with_two_products_is_sound_and_both_are_read() {
        assert_eq!(validate(SITE), []);
        let catalogue = parsed(SITE);
        let kinds: Vec<_> = catalogue
            .nodes
            .iter()
            .map(|n| n.device.as_ref().and_then(|d| d.kind.as_deref()))
            .collect();
        assert_eq!(kinds, [None, Some("inverter"), Some("meter")]);
    }

    #[test]
    fn each_is_reached_by_its_name_and_any_other_name_is_an_error() {
        let catalogue = parsed(SITE);
        for (node, why, text) in [
            (
                "gone",
                NodeError::NoNode("gone".into()),
                "there is no [node.gone]",
            ),
            (
                "gateway",
                NodeError::NoDevice("gateway".into()),
                "node 'gateway' has no device",
            ),
        ] {
            assert_eq!(why.to_string(), text);
            let errors: [Box<dyn Error>; 5] = [
                Box::new(catalogue.device_protocol(node).unwrap_err()),
                Box::new(catalogue.resolve(node, &reference("a", "b")).unwrap_err()),
                Box::new(
                    catalogue
                        .identify(node, &IdentifyValue::Number(1))
                        .unwrap_err(),
                ),
                Box::new(
                    catalogue
                        .capability(node, CapabilityName::Rated)
                        .unwrap_err(),
                ),
                Box::new(
                    catalogue
                        .command_limits(node, CommandName::Charge)
                        .unwrap_err(),
                ),
            ];
            for error in errors {
                assert_eq!(error.to_string(), "the device can't be found");
                assert_eq!(error.source().unwrap().downcast_ref(), Some(&why));
            }
        }
    }

    #[test]
    fn every_check_and_note_covers_every_node() {
        let text = site(&[
            ("signal = \"SoC\" }", "signal = \"Soc\" }"),
            (
                "signal = \"Power\" }\npositive = \"importing\"",
                "signal = \"Pwr\" }",
            ),
        ]);
        assert_eq!(
            fields(&validate(&text)),
            [
                "node.inverter.device.battery.level.signal",
                "node.meter.device.meter[0].power.signal"
            ]
        );
        let text = site(&[
            ("kind = \"inverter\"", "kind = \"oven\"\nport = 502"),
            ("kind = \"meter\"", "kind = \"clock\"\nvendor = { a = 1 }"),
        ]);
        assert_eq!(validate(&text), []);
        let noted = notes(&text);
        for field in [
            "node.inverter.device.kind",
            "node.inverter.device.port",
            "node.meter.device.kind",
            "node.meter.device.vendor",
        ] {
            assert!(fields(&noted).contains(&field), "{field}: {noted:?}");
        }
    }

    #[test]
    fn a_register_is_compared_with_the_commands_at_its_own_address_alone() {
        let ratio = "[node.meter.device.capability]\n\
             rated = { frame = \"meter_setup\", signal = \"Ratio\" }\n[node.gateway]";
        let text = site(&[
            ("[node.gateway]", ratio),
            (
                "bit_length = 16, writable = true }]\n",
                "bit_length = 16, unit = \"W\", max = 9 }]\n",
            ),
        ]);
        assert_eq!(validate(&text), [], "register 200 of address 1 is another");
        let rate = "[node.inverter.device.capability]\n\
             rated = { frame = \"inverter_control\", signal = \"Rate\" }\n[node.gateway]";
        one_finding(
            &site(&[("[node.gateway]", rate)]),
            "node.inverter.device.capability.rated",
            "A command writes this register",
        );
    }

    #[test]
    fn the_protocol_left_out_is_that_of_a_nodes_own_frames() {
        let can = "[node.pack.device]\nkind = \"hv_battery\"\n[node.pack.device.battery]\n\
             level = { frame = \"0x100\", signal = \"SoC\" }\n\
             [frame.can.0x100]\ntransmitter = \"pack\"\n\
             signals = [{ name = \"SoC\", start_bit = 0, bit_length = 8 }]\n";
        let text = format!("{SITE}\n{can}");
        assert_eq!(validate(&text), []);
        let catalogue = parsed(&text);
        let in_use = |node| catalogue.device_protocol(node);
        assert_eq!(in_use("inverter"), Ok(DeviceProtocol::Modbus));
        assert_eq!(in_use("meter"), Ok(DeviceProtocol::Modbus));
        assert_eq!(in_use("pack"), Ok(DeviceProtocol::Can));

        let without_its_own = text.replace("transmitter = \"pack\"\n", "");
        one_finding(
            &without_its_own,
            "node.pack.device.protocol",
            "more than one protocol",
        );
    }

    #[test]
    fn a_device_left_at_the_top_is_a_finding_that_says_where_it_goes() {
        for device in [
            "[device]\nkind = \"meter\"\n",
            "[device.modbus]\nport = 1\n",
        ] {
            let text = format!("{SITE}\n{device}");
            one_finding(&text, "device", "[node.<name>.device]");
            one_finding(&text, "device", "[meta.modbus]");
            assert_eq!(parsed(&text), parsed(SITE));
        }
        one_finding("device = 1\n[meta]\nname = \"x\"", "device", "[node.<name>");
    }
}

mod identified {
    use super::*;

    #[test]
    fn each_node_identifies_as_itself_where_both_match_one_value() {
        let text = site(&[
            ("identify = 32", "identify = 16"),
            ("model.EM3", "model.EX10"),
        ]);
        assert_eq!(validate(&text), []);
        let catalogue = parsed(&text);
        for node in ["inverter", "meter"] {
            let found = catalogue.identify(node, &IdentifyValue::Number(16));
            let found = found.unwrap();
            assert_eq!((found.node(), found.model()), (node, "EX10"));
        }
    }

    #[test]
    fn a_node_does_not_identify_by_anothers_models() {
        let catalogue = parsed(SITE);
        let read = |node, number| catalogue.identify(node, &IdentifyValue::Number(number));
        assert_eq!(read("inverter", 16).unwrap().model(), "EX10");
        assert_eq!(read("meter", 32).unwrap().model(), "EM3");
        assert_eq!(read("meter", 16), Err(IdentifyError::NoMatch));
        assert_eq!(read("inverter", 32), Err(IdentifyError::NoMatch));
    }
}

mod ownership {
    use super::*;

    /// Every address the references and commands of `node` reach.
    fn addresses(text: &str, node: &str, read: i64, command: CommandName) -> Vec<u8> {
        let catalogue = parsed(text);
        let product = catalogue.product(node).unwrap();
        let battery = product.device.battery.clone().unwrap_or_default();
        let meter = product.device.meters.first().cloned().unwrap_or_default();
        let references = [
            product.device.identify.clone(),
            battery.level,
            battery.power,
            meter.power,
        ];
        let resolved = references.iter().flatten().map(|reference| {
            let found = catalogue.resolve(node, reference).unwrap();
            found.frame.modbus_device_address.unwrap()
        });
        let device = catalogue
            .identify(node, &IdentifyValue::Number(read))
            .unwrap();
        let amounts = BTreeMap::from([(FromName::Power, dec!(500))]);
        let sent = device.plan(command, &amounts).unwrap();
        let sent = sent.iter().map(|request| {
            let WriteRequest::Modbus { device_address, .. } = request;
            *device_address
        });
        resolved.chain(sent).collect()
    }

    #[test]
    fn each_node_reaches_its_own_address_and_no_other() {
        let text = with_meter_command("meter_setup", "Ratio");
        assert_eq!(validate(&text), []);
        let inverter = addresses(&text, "inverter", 16, CommandName::Charge);
        assert_eq!(inverter, [1, 1, 1, 1]);
        let meter = addresses(&text, "meter", 32, CommandName::LimitOutput);
        assert_eq!(meter, [7, 7, 7]);
    }

    #[test]
    fn a_neighbours_frame_is_refused_wherever_it_is_used() {
        let catalogue = parsed(SITE);
        for (node, frame, signal, why) in [
            (
                "inverter",
                "meter_id",
                "Type",
                other_node("meter_id", 7, "meter", "inverter", 1),
            ),
            (
                "inverter",
                "meter_live",
                "Power",
                other_node("meter_live", 7, "meter", "inverter", 1),
            ),
            (
                "meter",
                "inverter_id",
                "Type",
                other_node("inverter_id", 1, "inverter", "meter", 7),
            ),
            (
                "meter",
                "inverter_control",
                "Rate",
                other_node("inverter_control", 1, "inverter", "meter", 7),
            ),
        ] {
            let found = catalogue.resolve(node, &reference(frame, signal));
            assert_eq!(found, Err(why));
        }

        let text = with_meter_command("inverter_control", "Mode");
        one_finding(
            &text,
            "node.meter.device.command.limit_output.step[0].frame",
            "Frame 'inverter_control' is read from device address 1, node 'inverter', and node 'meter' has 7",
        );
        let refused = || PlanError::Step {
            command: CommandName::LimitOutput,
            step: 0,
            source: StepError::Frame(other_node("inverter_control", 1, "inverter", "meter", 7)),
        };
        let catalogue = parsed(&text);
        let meter = catalogue
            .identify("meter", &IdentifyValue::Number(32))
            .unwrap();
        assert_eq!(
            meter.plan(CommandName::LimitOutput, &BTreeMap::new()),
            Err(refused())
        );
        assert_eq!(
            catalogue.command_limits("meter", CommandName::LimitOutput),
            Err(refused())
        );
    }

    #[test]
    fn an_identify_or_capability_of_a_neighbours_is_refused() {
        let text = site(&[
            ("frame = \"meter_id\"", "frame = \"inverter_id\""),
            (
                "[node.gateway]",
                "[node.meter.device.capability]\n\
                 rated = { frame = \"inverter_status\", signal = \"Power\" }\n[node.gateway]",
            ),
        ]);
        assert_eq!(
            fields(&validate(&text)),
            [
                "node.meter.device.identify.frame",
                "node.meter.device.capability.rated.frame"
            ]
        );
        let catalogue = parsed(&text);
        assert_eq!(
            catalogue.identify("meter", &IdentifyValue::Number(32)),
            Err(IdentifyError::Reference(other_node(
                "inverter_id",
                1,
                "inverter",
                "meter",
                7
            )))
        );
        assert_eq!(
            catalogue.capability("meter", CapabilityName::Rated),
            Err(CapabilityError::Reference(other_node(
                "inverter_status",
                1,
                "inverter",
                "meter",
                7
            )))
        );
    }

    #[test]
    fn a_frame_whose_node_and_address_disagree_is_refused_for_both_nodes() {
        for (from, to, frame, address) in [
            (
                "node = \"meter\"\nnode_address = 7",
                "node = \"meter\"\nnode_address = 1",
                "meter_live",
                1,
            ),
            (
                "node = \"meter\"\nnode_address = 7",
                "node = \"meter\"",
                "meter_live",
                1,
            ),
            (
                "register_number = 300\nregister_type = \"input\"\nnode = \"meter\"\nnode_address = 7",
                "register_number = 300\nregister_type = \"input\"\nnode = \"meter\"\nnode_address = 9",
                "meter_live",
                9,
            ),
        ] {
            let text = site(&[(from, to)]);
            let why = ReferenceError::AddressMismatch {
                frame: frame.into(),
                address,
                node: "meter".into(),
                node_address: 7,
            };
            let catalogue = parsed(&text);
            for node in ["inverter", "meter"] {
                let found = catalogue.resolve(node, &reference(frame, "Power"));
                assert_eq!(found, Err(why.clone()));
            }
            one_finding(
                &text,
                "node.meter.device.meter[0].power.frame",
                &format!("node 'meter' at device address 7, but is read from {address}"),
            );
        }
    }

    #[test]
    fn a_frame_that_names_no_node_the_file_has_is_refused() {
        for (named, spelt) in [("\"gone\"", "gone"), ("5", "integer")] {
            let text = site(&[("node = \"inverter\"", &format!("node = {named}"))]);
            let found = parsed(&text)
                .resolve("inverter", &reference("inverter_control", "Rate"))
                .unwrap_err();
            assert_eq!(
                found,
                ReferenceError::FrameNode {
                    frame: "inverter_control".into(),
                    node: spelt.into()
                }
            );
            assert_eq!(
                fields(&validate(&text)),
                [
                    "node.inverter.device.command.charge.step[0].frame",
                    "node.inverter.device.command.self_consume.step[0].frame"
                ]
            );
        }
    }

    #[test]
    fn a_node_with_no_address_has_the_files() {
        for (from, to) in [
            ("[node.inverter]\ndevice_address = 1", "[node.inverter]"),
            (
                "device_address = 1\nport = 502\n\n[node.inverter]\ndevice_address = 1",
                "port = 502\n\n[node.inverter]",
            ),
        ] {
            let text = site(&[(from, to)]);
            assert_eq!(validate(&text), []);
            let reached = addresses(&text, "inverter", 16, CommandName::Charge);
            assert_eq!(reached, [1, 1, 1, 1]);
        }
        let moved = site(&[
            ("device_address = 1\nport", "device_address = 7\nport"),
            ("[node.meter]\ndevice_address = 7", "[node.meter]"),
            (
                "register_type = \"input\"\nsignals",
                "node_address = 1\nsignals",
            ),
            (
                "node = \"inverter\"",
                "node = \"inverter\"\nnode_address = 1",
            ),
        ]);
        assert_eq!(validate(&moved), []);
    }

    const UNREADABLE: [&str; 4] = ["300", "-1", "\"7\"", "7.0"];

    fn unreadable(node: &str, address: &str) -> ReferenceError {
        ReferenceError::NodeAddress {
            node: node.into(),
            address: address.into(),
        }
    }

    #[test]
    fn a_node_whose_address_can_not_be_read_is_refused_and_has_no_other() {
        for address in UNREADABLE {
            let text = site(&[(
                "[node.inverter]\ndevice_address = 1",
                &format!("[node.inverter]\ndevice_address = {address}"),
            )]);
            let read = parsed(&text);
            // wslib-modbus reads no register of such a file, so the second has them.
            let with_registers = Catalogue {
                nodes: read.nodes.clone(),
                ..parsed(SITE)
            };
            assert!(read.frames.is_empty() && !with_registers.frames.is_empty());
            let why = unreadable("inverter", address);
            for catalogue in [read, with_registers] {
                for (frame, signal) in [
                    ("inverter_id", "Type"),
                    ("inverter_control", "Rate"),
                    ("meter_live", "Power"),
                ] {
                    let found = catalogue.resolve("inverter", &reference(frame, signal));
                    assert_eq!(found, Err(why.clone()));
                }
                assert_eq!(
                    catalogue.identify("inverter", &IdentifyValue::Number(16)),
                    Err(IdentifyError::Reference(why.clone()))
                );
                assert_eq!(
                    catalogue.command_limits("inverter", CommandName::Charge),
                    Err(PlanError::Step {
                        command: CommandName::Charge,
                        step: 0,
                        source: StepError::Frame(why.clone())
                    })
                );
            }
        }
    }

    #[test]
    fn a_frame_that_names_a_node_whose_address_can_not_be_read_is_refused() {
        let mut catalogue = parsed(SITE);
        for node in &mut catalogue.nodes {
            if node.name == "inverter" {
                node.device_address = None;
                node.unreadable_address = Some("300".into());
            }
        }
        assert_eq!(
            catalogue.resolve("meter", &reference("inverter_control", "Rate")),
            Err(unreadable("inverter", "300"))
        );
        assert!(
            catalogue
                .resolve("meter", &reference("meter_live", "Power"))
                .is_ok()
        );
    }

    #[test]
    fn an_address_that_can_not_be_read_is_one_finding_on_any_node() {
        for address in UNREADABLE {
            let bad = format!("device_address = {address}");
            for text in [
                format!("[meta]\nname = \"x\"\n[node.peer]\n{bad}\n"),
                format!(
                    "[meta]\nname = \"x\"\n[node.peer]\n{bad}\n[node.peer.device]\n\
                     protocol = \"modbus\"\nidentify = {{ frame = \"a\", signal = \"b\" }}\n"
                ),
            ] {
                one_finding(&text, "node.peer.device_address", address);
            }
            for node in [
                "[node.inverter]\ndevice_address = 1",
                "[node.gateway]",
                "[node.meter]\ndevice_address = 7",
            ] {
                let header = node.lines().next().unwrap();
                let name = header.trim_matches(['[', ']']);
                let text = site(&[(node, &format!("{header}\n{bad}"))]);
                assert_eq!(
                    fields(&validate(&text)),
                    ["frame.modbus", &format!("{name}.device_address")]
                );
            }
        }
    }

    #[test]
    fn the_files_address_is_checked_in_every_file() {
        for address in UNREADABLE {
            let text = format!("[meta]\nname = \"x\"\n[meta.modbus]\ndevice_address = {address}\n");
            one_finding(&text, "meta.modbus.device_address", address);
        }
    }

    #[test]
    fn a_register_whose_address_can_not_be_read_is_not_read_at_the_files() {
        for (from, to) in [
            ("node_address = 1", "node_address = 300"),
            (
                "[meta.modbus]\ndevice_address = 1",
                "[meta.modbus]\ndevice_address = 300",
            ),
        ] {
            let text = site(&[(from, to)]);
            let catalogue = parsed(&text);
            let found = catalogue.resolve("inverter", &reference("inverter_id", "Type"));
            assert!(matches!(found, Err(ReferenceError::NoFrame { .. })));
            assert!(fields(&validate(&text)).contains(&"frame.modbus"));
        }
    }

    #[test]
    fn a_can_node_is_not_refused_for_its_address() {
        let text = "[meta]\nname = \"x\"\n[node.pack]\ndevice_address = 300\n\
             [node.pack.device]\nprotocol = \"can\"\n[frame.can.0x100]\n\
             signals = [{ name = \"A\", start_bit = 0, bit_length = 8 }]\n";
        assert!(
            parsed(text)
                .resolve("pack", &reference("0x100", "A"))
                .is_ok()
        );
        one_finding(text, "node.pack.device_address", "300");
    }

    #[test]
    fn no_protocol_is_taken_from_an_address_that_can_not_be_read() {
        let file = |address: &str| {
            format!(
                "[node.pack]\ndevice_address = {address}\n[node.pack.device]\n\
                 [frame.can.0x100]\ntransmitter = \"pack\"\n\
                 [frame.modbus.1]\nnode_address = 7\n"
            )
        };
        let protocol = |address| parsed(&file(address)).device_protocol("pack");
        assert_eq!(protocol("7"), Err(ProtocolError::Undecided));
        assert_eq!(protocol("3"), Ok(DeviceProtocol::Can));
        assert_eq!(protocol("300"), Err(ProtocolError::Undecided));
    }

    #[test]
    fn two_nodes_of_one_address_share_its_unnamed_frames_and_not_the_named() {
        let text = site(&[("device_address = 7", "device_address = 1")]);
        let catalogue = parsed(&text);
        for node in ["inverter", "meter"] {
            assert!(
                catalogue
                    .resolve(node, &reference("inverter_id", "Type"))
                    .is_ok()
            );
        }
        assert_eq!(
            catalogue.resolve("meter", &reference("inverter_control", "Rate")),
            Err(other_node("inverter_control", 1, "inverter", "meter", 1))
        );
    }

    #[test]
    fn a_can_frame_is_not_checked_against_its_transmitter() {
        let text = "[node.pack.device]\nprotocol = \"can\"\n[node.other]\n\
             [frame.can.0x100]\ntransmitter = \"other\"\n\
             signals = [{ name = \"A\", start_bit = 0, bit_length = 8 }]\n";
        let catalogue = parsed(text);
        assert!(catalogue.resolve("pack", &reference("0x100", "A")).is_ok());
    }
}
