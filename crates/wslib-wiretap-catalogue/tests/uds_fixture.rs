//! `fixtures/uds.toml`, a catalogue with an ISO-TP tunnel and UDS data, through
//! every path that reads or rewrites a catalogue. No consumer output is recorded
//! for it, so it stands alone.

use std::path::PathBuf;

use serde_json::json;
use wslib_wiretap_catalogue::dbc::render_catalogue_as_dbc;
use wslib_wiretap_catalogue::edit::{EditOp, apply_edits};
use wslib_wiretap_catalogue::migrate::migrate;
use wslib_wiretap_catalogue::validate::validate;
use wslib_wiretap_catalogue::{Catalogue, CatalogueSummary, Protocol};

fn fixture() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/uds.toml");
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn it_parses_and_validates_clean() {
    let text = fixture();
    assert_eq!(validate(&text), vec![]);
    let c = Catalogue::parse(&text).unwrap();
    assert_eq!(c.protocol, Protocol::Can);
    assert_eq!(c.isotp_channels().len(), 1);
    let uds = c.frames.iter().filter(|f| f.protocol == Protocol::Uds);
    assert_eq!(uds.count(), 5);
    assert_eq!(
        c.uds_security_level(Some("BMS"), 0x02)
            .and_then(|e| e.name.as_deref()),
        Some("service")
    );
}

#[test]
fn edits_that_change_nothing_leave_it_byte_for_byte() {
    let text = fixture();
    assert_eq!(apply_edits(&text, &[]).unwrap(), text);
    let ops: Vec<EditOp> = serde_json::from_value(json!([
        {
            "op": "SetTunnel",
            "key": "0x602",
            "tunnel": {
                "protocol": "iso_tp", "peer": 0x612, "functional": 0x7DF,
                "carries": "uds", "node": "BMS"
            }
        },
        {
            "op": "SetFrame", "protocol": "uds", "key": "vin",
            "frame": { "node": "BMS", "request": "22f190", "length": 17 }
        },
        {
            "op": "SetFrame", "protocol": "uds", "key": "balance_start",
            "frame": {
                "name": "Balance start", "node": "BMS", "request": [0x31, 0x01, 0x02, 0x03],
                "side": "request", "length": 1, "session": [3], "security": 1
            }
        },
        {
            "op": "SetFrame", "protocol": "uds", "key": "clear_all",
            "frame": { "request": "14 FF FF FF", "response": "54", "side": "response" }
        },
        {
            "op": "SetUdsConfig",
            "config": { "defaultByteOrder": "big", "dtcFormat": "iso14229" }
        },
        {
            "op": "SetUdsEntry", "node": "BMS", "table": "security", "key": 1,
            "entry": { "name": "service", "notes": "Seed and key from the service tool" }
        },
        {
            "op": "SetUdsEntry", "node": "BMS", "table": "service", "key": 0xBA,
            "entry": { "name": "Vendor log read", "safety": "readOnly" }
        },
        {
            "op": "SetUdsEntry", "table": "nrc", "key": 0xF3,
            "entry": { "name": "Pack too hot" }
        }
    ]))
    .unwrap();
    assert_eq!(apply_edits(&text, &ops).unwrap(), text);
}

#[test]
fn migration_has_nothing_to_upgrade() {
    let text = fixture();
    let migration = migrate(&text).unwrap();
    assert!(!migration.changed, "{:?}", migration.summary);
    assert_eq!(migration.toml, text);
}

#[test]
fn dbc_export_keeps_the_can_frames_and_leaves_the_uds_ones_out() {
    let dbc = render_catalogue_as_dbc(&fixture(), "Vector__XXX").unwrap();
    assert!(dbc.contains("BO_ 1538 ") && dbc.contains("Alive"), "{dbc}");
    for absent in ["VIN", "PackVoltage", "1554", "iso_tp"] {
        assert!(!dbc.contains(absent), "{absent} in {dbc}");
    }
}

#[test]
fn its_summary_lists_the_uds_frames_after_the_can_ones() {
    let s = CatalogueSummary::from_text(&fixture()).unwrap();
    let keys: Vec<&str> = s.frames.iter().map(|f| f.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "0x602",
            "0x700",
            "pack_voltage",
            "cell_block_7",
            "vin",
            "clear_all",
            "balance_start"
        ]
    );
    assert_eq!((s.counts.frames.can, s.counts.frames.uds), (2, 5));
}
