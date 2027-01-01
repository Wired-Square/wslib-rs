use super::*;
use crate::{Catalogue, Protocol};

const LEGACY: &str = r#"# A legacy modbus catalogue.
[meta]
name = "Legacy"
version = 1
default_frame = "modbus"

[meta.modbus]
device_address = 1   # slave address
register_base = 0
default_interval = 5000

[frame.modbus.version_1]
register_number = 2581
register_type = "input"
length = 22

[frame.modbus.firmware]
register_number = 4953
register_type = "input"
length = 15
"#;

#[test]
fn a_file_address_that_can_not_be_read_makes_no_node() {
    for address in ["300", "\"1\""] {
        let text = LEGACY.replace(
            "device_address = 1 ",
            &format!("device_address = {address} "),
        );
        assert_eq!(migrate(&text).unwrap().toml, text);
    }
}

#[test]
fn upgrades_legacy_modbus_to_node() {
    let m = migrate(LEGACY).unwrap();
    assert!(m.changed);
    assert!(!m.summary.is_empty());

    // A slave node owns the address, registers reference it by address.
    assert!(m.toml.contains("[node.\"Slave 1\"]"));
    assert!(m.toml.contains("device_address = 1"));
    assert_eq!(m.toml.matches("node_address = 1").count(), 2);

    // The redundant legacy address is gone, but other meta keys remain.
    assert!(!m.toml.contains("[meta.modbus]\ndevice_address"));
    let meta = m
        .toml
        .split("[meta.modbus]")
        .nth(1)
        .unwrap()
        .split("[frame")
        .next()
        .unwrap();
    assert!(!meta.contains("device_address"));
    assert!(meta.contains("register_base = 0"));
    assert!(meta.contains("default_interval = 5000"));
}

#[test]
fn preserves_comments() {
    let m = migrate(LEGACY).unwrap();
    assert!(m.toml.contains("# A legacy modbus catalogue."));
}

#[test]
fn is_idempotent() {
    let once = migrate(LEGACY).unwrap();
    assert!(once.changed);
    let twice = migrate(&once.toml).unwrap();
    assert!(!twice.changed);
    assert_eq!(twice.toml, once.toml);
}

#[test]
fn text_migration_matches_in_memory_migration() {
    // The parser migrates legacy text in memory; the document migration must
    // produce text that parses to the same frames and nodes.
    let from_legacy = Catalogue::parse(LEGACY).unwrap();
    let migrated = migrate(LEGACY).unwrap();
    let from_migrated = Catalogue::parse(&migrated.toml).unwrap();
    assert_eq!(from_migrated.nodes, from_legacy.nodes);
    assert_eq!(from_migrated.frames, from_legacy.frames);
}

#[test]
fn non_default_address_is_carried_to_the_node() {
    let toml = LEGACY.replace("device_address = 1", "device_address = 5");
    let m = migrate(&toml).unwrap();
    assert!(m.toml.contains("[node.\"Slave 5\"]"));
    assert_eq!(m.toml.matches("node_address = 5").count(), 2);
}

#[test]
fn already_node_based_is_a_no_op() {
    let toml = r#"
[meta]
name = "x"
[node."Slave 1"]
device_address = 1
[frame.modbus.reg]
register_number = 100
register_type = "input"
length = 1
node_address = 1
"#;
    let m = migrate(toml).unwrap();
    assert!(!m.changed);
    assert_eq!(m.toml, toml);
}

#[test]
fn can_only_catalogue_is_a_no_op() {
    let toml = r#"
[meta]
name = "x"
[frame.can.0x100]
length = 8
"#;
    let m = migrate(toml).unwrap();
    assert!(!m.changed);
    assert_eq!(m.toml, toml);
}

#[test]
fn registers_with_an_explicit_address_are_left_alone() {
    let toml = r#"
[meta]
name = "x"
[meta.modbus]
device_address = 1
[frame.modbus.a]
register_number = 1
register_type = "input"
length = 1
node_address = 9
[frame.modbus.b]
register_number = 2
register_type = "input"
length = 1
"#;
    let m = migrate(toml).unwrap();
    assert!(m.changed);
    // Only `b` gets the synthesised address; `a` keeps its explicit one.
    assert_eq!(m.toml.matches("node_address = 1").count(), 1);
    assert!(m.toml.contains("node_address = 9"));
}

const TX_INTERVALS: &str = r#"
[meta]
name = "x"
[meta.can]
default_interval = 100
[frame.can.0x100]
length = 8
[frame.can.0x100.tx]
interval_ms = 500
[frame.can.0x200]
length = 8
tx = { interval = 250 }
[frame.modbus.reg]
register_number = 13
register_type = "input"
length = 1
node_address = 1
tx.interval_ms = 9000
[node."Slave 1"]
device_address = 1
"#;

#[test]
fn flattens_tx_interval_to_top_level() {
    let m = migrate(TX_INTERVALS).unwrap();
    assert!(m.changed);
    assert!(m.toml.contains("interval_ms = 500"));
    assert!(m.toml.contains("interval_ms = 250")); // tx.interval → interval_ms
    assert!(m.toml.contains("interval_ms = 9000"));
    // No frame keeps a `[tx]` table once its interval has moved out.
    assert!(!m.toml.contains("[frame.can.0x100.tx]"));
    assert!(!m.toml.contains("tx ="));
    assert!(!m.toml.contains("tx.interval"));
}

#[test]
fn interval_flatten_is_idempotent() {
    let once = migrate(TX_INTERVALS).unwrap();
    let twice = migrate(&once.toml).unwrap();
    assert!(!twice.changed);
    assert_eq!(twice.toml, once.toml);
}

#[test]
fn interval_flatten_preserves_resolved_intervals() {
    let before = Catalogue::parse(TX_INTERVALS).unwrap();
    let after = Catalogue::parse(&migrate(TX_INTERVALS).unwrap().toml).unwrap();
    assert_eq!(before.frames, after.frames);
    // Spot-check the resolved values survived the move.
    assert_eq!(after.frame(0x100).unwrap().interval, Some(500));
    assert_eq!(after.frame(0x200).unwrap().interval, Some(250));
    assert_eq!(
        after.protocol_frame(Protocol::Modbus, 13).unwrap().interval,
        Some(9000)
    );
}

#[test]
fn a_frames_own_interval_wins_over_its_tx_one_under_either_key() {
    for key in ["interval", "interval_ms"] {
        for frame in [
            "[frame.can.0x100]\nlength = 8",
            "[frame.serial.0x100]\nlength = 8",
            "[node.a]\ndevice_address = 1\n[frame.modbus.256]\nnode_address = 1",
        ] {
            let toml = format!(
                "[meta]\nname = \"x\"\n{frame}\n{key} = 100\ntx = {{ interval_ms = 500 }}\n"
            );
            let m = migrate(&toml).unwrap();
            assert!(!m.toml.contains("tx ="), "{}", m.toml);
            let [before, after] = [&toml, &m.toml].map(|t| Catalogue::parse(t).unwrap().frames);
            assert_eq!(before[0].interval, Some(100), "{toml}");
            assert_eq!(after, before, "{}", m.toml);
        }
    }
}

#[test]
fn frames_without_tx_intervals_are_untouched() {
    let toml = r#"
[meta]
name = "x"
[frame.can.0x100]
length = 8
interval_ms = 500
"#;
    let m = migrate(toml).unwrap();
    assert!(!m.changed);
    assert_eq!(m.toml, toml);
}

const OLD_FRAME: &str = "[frame.can.0x100]\ntx = { interval_ms = 500 }\n";
const NEW_FRAME: &str = "[frame.can.0x100]\ninterval_ms = 500\n";
const MOVED: &str = "Moved 1 frame interval from [tx] to interval_ms";

#[test]
fn an_upgrade_writes_the_current_format_into_meta_once_and_says_so() {
    for (meta, upgraded) in [
        (
            "# The pack.\n[meta]\nname = \"x\" # its name\n\n# The bus.\n[meta.can]\ndefault_interval = 100\n\n",
            "# The pack.\n[meta]\nname = \"x\" # its name\nformat = 1\n\n# The bus.\n[meta.can]\ndefault_interval = 100\n\n",
        ),
        (
            "meta = { name = \"x\" }\n",
            "meta = { name = \"x\", format = 1 }\n",
        ),
        (
            "meta.name = \"x\"\n",
            "meta.name = \"x\"\nmeta.format = 1\n",
        ),
    ] {
        let once = migrate(&format!("{meta}{OLD_FRAME}")).unwrap();
        assert_eq!(once.toml, format!("{upgraded}{NEW_FRAME}"));
        assert_eq!(once.summary, [MOVED, "Set [meta] format to 1"]);

        let twice = migrate(&once.toml).unwrap();
        assert!(!twice.changed);
        assert_eq!(twice.toml, once.toml);
    }
}

#[test]
fn an_upgrade_leaves_a_current_format_as_it_is_written() {
    let meta = "[meta]\n# The rules.\nformat = 0x1 # the first\nname = \"x\"\n";
    let m = migrate(&format!("{meta}{OLD_FRAME}")).unwrap();
    assert_eq!(m.toml, format!("{meta}{NEW_FRAME}"));
    assert_eq!(m.summary, [MOVED]);
}

#[test]
fn an_upgrade_adds_no_meta_to_hold_the_format() {
    for meta in ["", "[meta.can]\ndefault_interval = 100\n"] {
        let m = migrate(&format!("{meta}{OLD_FRAME}")).unwrap();
        assert_eq!(m.toml, format!("{meta}{NEW_FRAME}"));
        assert_eq!(m.summary, [MOVED]);
    }
}
