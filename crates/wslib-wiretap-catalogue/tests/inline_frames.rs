//! Every fixture's frames written as inline tables are edited as their
//! standard tables are: an op restating a frame, a signal or a mux loses
//! nothing inline, and one that changes nothing changes nothing inline.

use std::path::PathBuf;

use serde_json::{Value, json};
use toml_edit::{DocumentMut, Item};
use wslib_wiretap_catalogue::edit::{EditOp, apply_edit};

fn fixtures() -> impl Iterator<Item = (PathBuf, String)> {
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("tests/fixtures");
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .map(|p| {
            let text = std::fs::read_to_string(&p).unwrap();
            (p, text)
        })
}

/// `[frame.<protocol>.<key>]` and its sub-tables as `<key> = { … }`.
fn inlined(text: &str) -> String {
    let mut doc: DocumentMut = text.parse().unwrap();
    let sections = doc.get_mut("frame").and_then(Item::as_table_mut);
    for (_, section) in sections.into_iter().flat_map(|s| s.iter_mut()) {
        for (_, frame) in section
            .as_table_mut()
            .into_iter()
            .flat_map(|s| s.iter_mut())
        {
            frame.make_value();
        }
    }
    doc.to_string()
}

/// Each frame, signal and mux restated from the keys the file gives it, as
/// an edit request carries it.
fn restatements(text: &str) -> Vec<Value> {
    let root = serde_json::to_value(toml::from_str::<toml::Value>(text).unwrap()).unwrap();
    let mut ops = Vec::new();
    for (protocol, frames) in root["frame"].as_object().into_iter().flatten() {
        for (key, frame) in frames.as_object().unwrap() {
            let owner = json!(["frame", protocol, key]);
            ops.push(json!({ "op": "SetFrame", "protocol": protocol, "key": key, "frame": frame }));
            let signals = frame["signals"].as_array().into_iter().flatten();
            ops.extend(signals.enumerate().map(|(i, signal)| {
                json!({ "op": "UpsertSignal", "ownerPath": owner, "index": i, "signal": signal })
            }));
            if !frame["mux"].is_null() {
                ops.push(json!({ "op": "SetMux", "ownerPath": owner, "mux": frame["mux"] }));
            }
        }
    }
    ops
}

fn data(text: &str) -> toml::Value {
    toml::from_str(text).unwrap()
}

#[test]
fn an_inline_frame_is_edited_as_its_standard_table_is() {
    let mut restated = 0;
    for (path, text) in fixtures() {
        let inline = inlined(&text);
        assert_eq!(data(&inline), data(&text), "{path:?}");
        for json in restatements(&text) {
            let Ok(op) = serde_json::from_value::<EditOp>(json.clone()) else {
                continue;
            };
            let standard = apply_edit(&text, op);
            let edited = apply_edit(&inline, serde_json::from_value(json.clone()).unwrap());
            let described = format!("{path:?}: {json}");
            match (standard, edited) {
                (Ok(standard), Ok(edited)) => {
                    assert_eq!(data(&edited), data(&standard), "{described}");
                    if standard == text {
                        assert_eq!(edited, inline, "{described}");
                    }
                }
                (standard, edited) => assert_eq!(
                    standard.map_err(|e| e.to_string()),
                    edited.map_err(|e| e.to_string()),
                    "{described}"
                ),
            }
            restated += 1;
        }
    }
    assert!(restated > 200, "{restated}");
}
