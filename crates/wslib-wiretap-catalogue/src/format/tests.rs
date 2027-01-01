use std::collections::BTreeMap;
use std::error::Error;

use serde_json::json;

use super::*;
use crate::dbc::{MuxExportMode, render_catalogue_as_dbc, render_catalogue_as_dbc_with_mode};
use crate::decode::decode_frame;
use crate::device::{CommandName, IdentifyValue, PlanError};
use crate::edit::{EditOp, apply_edit, apply_edits, bump_meta_version};
use crate::migrate::migrate;
use crate::validate::validate;
use crate::{Catalogue, CatalogueSummary, DocumentError, rtu_rules};

const DEVICE: &str = include_str!("../device/tests/hybrid_inverter.toml");
const TOO_NEW: UnsupportedFormat = UnsupportedFormat::TooNew {
    format: 2,
    newest: 1,
};
const UNSUPPORTED: [(&str, UnsupportedFormat); 2] =
    [("2", TOO_NEW), ("\"1\"", UnsupportedFormat::Unreadable)];

fn with_format(text: &str, format: &str) -> String {
    text.replacen("[meta]\n", &format!("[meta]\nformat = {format}\n"), 1)
}

fn unsupported(text: &str) -> Option<UnsupportedFormat> {
    Catalogue::parse(text).unwrap().meta.unsupported_format
}

fn set_meta() -> EditOp {
    serde_json::from_value(json!({ "op": "SetMeta", "meta": { "name": "y", "version": 4 } }))
        .unwrap()
}

/// What every function that takes a catalogue's text and writes some returns.
fn written(text: &str) -> [(&'static str, Result<String, DocumentError>); 7] {
    [
        ("apply_edit", apply_edit(text, set_meta())),
        ("apply_edits", apply_edits(text, &[set_meta()])),
        ("no edits", apply_edits(text, &[])),
        ("bump", bump_meta_version(text).map(|bump| bump.text)),
        ("migrate", migrate(text).map(|m| m.toml)),
        ("export", render_catalogue_as_dbc(text, "Vector__XXX")),
        (
            "flattened export",
            render_catalogue_as_dbc_with_mode(text, "Vector__XXX", MuxExportMode::Flattened),
        ),
    ]
}

fn says_only_its_own_layer(error: &dyn Error, cause: UnsupportedFormat) {
    assert_eq!(error.to_string(), "the catalogue's format is not supported");
    let source = error.source().and_then(|s| s.downcast_ref());
    assert_eq!(source, Some(&cause), "{error:?}");
}

#[test]
fn a_missing_format_and_format_1_are_accepted_everywhere() {
    for text in [DEVICE.to_string(), with_format(DEVICE, "1")] {
        let catalogue = Catalogue::parse(&text).unwrap();
        assert_eq!(catalogue.meta.unsupported_format, None);
        assert_eq!(CatalogueSummary::of(&catalogue).unsupported_format, None);
        assert_eq!(validate(&text), []);
        for (name, result) in written(&text) {
            assert!(result.is_ok(), "{name}: {result:?}");
        }
        assert!(
            catalogue
                .command_limits("product", CommandName::Charge)
                .is_ok()
        );
    }
}

#[test]
fn a_format_over_the_newest_is_too_new_up_to_the_highest_u32() {
    assert_eq!(unsupported(&with_format(DEVICE, "2")), Some(TOO_NEW));
    assert_eq!(
        unsupported(&with_format(DEVICE, "4294967295")),
        Some(UnsupportedFormat::TooNew {
            format: u32::MAX,
            newest: NEWEST_FORMAT
        })
    );
}

#[test]
fn a_format_that_is_no_whole_number_from_1_to_the_highest_u32_is_unreadable() {
    for format in [
        "0",
        "-1",
        "4294967296",
        "4294967297",
        "1.0",
        "\"1\"",
        "true",
        "[1]",
        "{ a = 1 }",
    ] {
        let text = with_format(DEVICE, format);
        let unreadable = UnsupportedFormat::Unreadable;
        assert_eq!(unsupported(&text), Some(unreadable), "{format}");
        let error = apply_edits(&text, &[]).unwrap_err();
        says_only_its_own_layer(&error, unreadable);
    }
}

#[test]
fn a_format_is_seen_however_meta_is_written() {
    for text in [
        "meta = { name = \"x\", format = 2 }\n",
        "meta.name = \"x\"\nmeta.format = 2\n",
        "[meta]\n\"format\" = 2\nname = \"x\"\n",
    ] {
        assert_eq!(unsupported(text), Some(TOO_NEW), "{text}");
        for (name, result) in written(text) {
            let error = result.expect_err(name);
            says_only_its_own_layer(&error, TOO_NEW);
        }
    }
}

#[test]
fn nothing_writes_text_from_an_unsupported_format() {
    for (format, cause) in UNSUPPORTED {
        for (name, result) in written(&with_format(DEVICE, format)) {
            let error = result.expect_err(name);
            says_only_its_own_layer(&error, cause);
        }
    }
}

#[test]
fn a_device_of_an_unsupported_format_is_identified_but_not_commanded() {
    for (format, cause) in UNSUPPORTED {
        let catalogue = Catalogue::parse(&with_format(DEVICE, format)).unwrap();
        let device = catalogue
            .identify("product", &IdentifyValue::Number(3355))
            .unwrap();
        // One it has, and one it doesn't: the format is refused first.
        for command in [CommandName::SelfConsume, CommandName::Discharge] {
            for error in [
                catalogue.command_limits("product", command).unwrap_err(),
                device.plan(command, &BTreeMap::new()).unwrap_err(),
            ] {
                assert_eq!(error, PlanError::UnsupportedFormat(cause));
                says_only_its_own_layer(&error, cause);
            }
        }
    }
}

#[test]
fn an_unsupported_format_decodes_as_the_file_would_without_it() {
    let plain = Catalogue::parse(DEVICE).unwrap();
    for (format, cause) in UNSUPPORTED {
        let text = with_format(DEVICE, format);
        let mut catalogue = Catalogue::parse(&text).unwrap();
        for (frame, plain_frame) in catalogue.frames.iter().zip(&plain.frames) {
            let bytes = vec![0x12; frame.length as usize];
            assert_eq!(
                decode_frame(&catalogue, frame, &bytes).signals,
                decode_frame(&plain, plain_frame, &bytes).signals
            );
        }
        assert_eq!(catalogue.meta.unsupported_format.take(), Some(cause));
        assert_eq!(catalogue, plain);
        assert_eq!(rtu_rules(&text).unwrap(), rtu_rules(DEVICE).unwrap());
    }
}

#[test]
fn a_summary_says_the_format_is_unsupported() {
    for (format, cause) in UNSUPPORTED {
        let summary = CatalogueSummary::from_text(&with_format(DEVICE, format)).unwrap();
        assert_eq!(summary.unsupported_format, Some(cause));
    }
}

#[test]
fn validate_reports_an_unsupported_format_once_at_its_key() {
    for (format, message) in [
        (
            "2",
            "the catalogue's [meta] format is 2, and the newest supported is 1",
        ),
        (
            "0",
            "the catalogue's [meta] format is not a valid format number, such as 1",
        ),
    ] {
        let findings = validate(&with_format(DEVICE, format));
        let [finding] = findings.as_slice() else {
            panic!("{findings:?}");
        };
        assert_eq!(finding.field, "meta.format");
        assert_eq!(finding.message, message);
    }
}

#[test]
fn a_model_read_back_from_json_is_still_refused() {
    for (format, cause) in UNSUPPORTED {
        let served = serde_json::to_value(Catalogue::parse(&with_format(DEVICE, format)).unwrap());
        let catalogue: Catalogue = serde_json::from_value(served.unwrap()).unwrap();
        assert_eq!(
            catalogue.command_limits("product", CommandName::Charge),
            Err(PlanError::UnsupportedFormat(cause))
        );
    }
}

#[test]
fn an_unsupported_format_is_served_by_kind() {
    assert_eq!(
        serde_json::to_value(TOO_NEW).unwrap(),
        json!({ "kind": "tooNew", "format": 2, "newest": 1 })
    );
    assert_eq!(
        serde_json::to_value(UnsupportedFormat::Unreadable).unwrap(),
        json!({ "kind": "unreadable" })
    );
}

#[test]
fn set_meta_and_a_version_bump_keep_the_format() {
    let table = "[meta]\nname = \"x\"\nformat = 1 # the rules\nversion = 3\n";
    assert_eq!(
        apply_edit(table, set_meta()).unwrap(),
        "[meta]\nname = \"y\"\nformat = 1 # the rules\nversion = 4\n"
    );
    assert_eq!(
        bump_meta_version(table).unwrap().text,
        "[meta]\nname = \"x\"\nformat = 1 # the rules\nversion = 4\n"
    );
    assert_eq!(
        apply_edit(
            "meta = { name = \"x\", format = 1, version = 3 }\n",
            set_meta()
        )
        .unwrap(),
        "meta = { name = \"y\", format = 1, version = 4 }\n"
    );
}
