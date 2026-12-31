use serde_json::{Value as Json, json};

use crate::edit::{EditOp, apply_edits};
use crate::validate::validate;
use crate::{Catalogue, DocumentError};

const FILE: &str = r#"[meta]
name = "x"

[frame.can.0x100]
length = 8
signals = [{ name = "A", start_bit = 0, bit_length = 8 }]

[frame.can.0x200]
mirror_of = "0x100" # the same

[frame.can.0x300]
copy = 256
"#;

fn ops(ops: &[Json]) -> Vec<EditOp> {
    let ops = ops.iter().cloned().map(serde_json::from_value);
    ops.collect::<Result<_, _>>().unwrap()
}

#[track_caller]
fn apply(text: &str, op: &Json) -> String {
    apply_edits(text, &ops(std::slice::from_ref(op))).unwrap()
}

#[track_caller]
fn refused(text: &str, op: &Json) -> String {
    match apply_edits(text, &ops(std::slice::from_ref(op))) {
        Err(DocumentError::Refused(reason)) => reason,
        other => panic!("{other:?}"),
    }
}

/// Every op that renames the CAN frame `from`.
fn renames(from: &str, to: &str) -> [Json; 3] {
    [
        json!({ "op": "RenameKey", "parentPath": ["frame", "can"], "old": from, "new": to }),
        json!({ "op": "UpsertFrame", "protocol": "can", "key": to, "renameFrom": from, "value": {} }),
        json!({ "op": "SetFrame", "protocol": "can", "key": to, "renameFrom": from,
            "frame": { "length": 8 } }),
    ]
}

/// The key of the frame that `key`'s `mirror_of` or `copy` names.
fn names(text: &str, key: &str) -> Option<String> {
    let catalogue = Catalogue::parse(text).unwrap();
    let frame = catalogue.frames.iter().find(|f| f.key == key).unwrap();
    let reference = frame.mirror_of.as_deref().or(frame.copy_from.as_deref());
    let source = catalogue.source_frame(frame, reference.unwrap());
    source.map(|source| source.key.clone())
}

fn extended(key: &str) -> String {
    format!("\n[frame.can.{key}]\nextended = true\nlength = 8\n")
}

#[test]
fn a_mirror_and_a_copy_follow_a_renamed_frame_through_every_op() {
    for op in renames("0x100", "0x101") {
        let after = apply(FILE, &op);
        assert!(
            after.contains("mirror_of = \"0x101\" # the same"),
            "{after}"
        );
        assert!(after.contains("copy = \"0x101\""), "{after}");
        assert_eq!(validate(&after), []);
    }
}

#[test]
fn a_respelt_frame_is_followed_where_it_was_spelt_the_same() {
    for op in renames("0x100", "0x0100") {
        let after = apply(FILE, &op);
        assert!(after.contains("mirror_of = \"0x0100\""), "{after}");
        assert!(after.contains("copy = 256"), "{after}");
    }
    let rewritten = json!({ "op": "SetTable", "path": ["frame", "can"], "replaceContents": true,
        "value": { "256": { "length": 8 }, "0x200": { "mirror_of": "0x100" } } });
    let after = apply(FILE, &rewritten);
    assert_eq!(names(&after, "0x200").as_deref(), Some("256"));
}

#[test]
fn the_frame_that_names_another_can_be_renamed_too() {
    for op in renames("0x200", "0x201") {
        let after = apply(FILE, &op);
        assert_eq!(names(&after, "0x300").as_deref(), Some("0x100"));
    }
    let op = json!({ "op": "RenameKey", "parentPath": ["frame", "can"], "old": "0x200", "new": "0x201" });
    assert_eq!(names(&apply(FILE, &op), "0x201").as_deref(), Some("0x100"));
}

#[test]
fn an_op_that_sets_the_source_itself_is_left_to_it() {
    let op = json!({ "op": "UpsertFrame", "protocol": "can", "key": "0x200",
        "value": { "mirror_of": "0x300" } });
    assert_eq!(names(&apply(FILE, &op), "0x200").as_deref(), Some("0x300"));
}

/// A standard and an extended frame with one number, and a mirror that spells
/// neither key, so it takes the one of its own kind.
fn pair(mirror: &str) -> String {
    format!(
        "[meta]\nname = \"x\"\n[frame.can.0x100]\nlength = 8\n{}{mirror}",
        extended("0x0100")
    )
}

const STANDARD: &str = "\n[frame.can.0x200]\nmirror_of = \"256\"\n";
const EXTENDED: &str = "\n[frame.can.0x200]\nextended = true\nmirror_of = \"256\"\n";

#[test]
fn following_keeps_the_frame_that_was_meant_of_a_standard_and_an_extended_one() {
    assert_eq!(names(&pair(STANDARD), "0x200").as_deref(), Some("0x100"));
    assert_eq!(names(&pair(EXTENDED), "0x200").as_deref(), Some("0x0100"));
    for op in renames("0x100", "0x300") {
        let after = apply(&pair(STANDARD), &op);
        assert_eq!(names(&after, "0x200").as_deref(), Some("0x300"));
        let after = apply(&pair(EXTENDED), &op);
        assert!(after.contains("mirror_of = \"256\""), "{after}");
        assert_eq!(names(&after, "0x200").as_deref(), Some("0x0100"));
    }
}

#[test]
fn a_change_of_kind_or_a_new_frame_does_not_change_which_is_meant() {
    let set_kind = |key: &str, extended: bool| {
        json!({ "op": "UpsertFrame", "protocol": "can", "key": key,
            "value": { "extended": extended } })
    };
    let after = apply(&pair(STANDARD), &set_kind("0x200", true));
    assert_eq!(names(&after, "0x200").as_deref(), Some("0x100"));

    let alone = format!("[meta]\nname = \"x\"\n[frame.can.0x100]\nlength = 8\n{EXTENDED}");
    let after = apply(&alone, &set_kind("0x0100", true));
    assert_eq!(names(&after, "0x200").as_deref(), Some("0x100"));

    let default = json!({ "op": "SetCanConfig", "config": { "defaultExtended": true } });
    let text = pair("\n[frame.can.0x200]\nmirror_of = \"256\"\nextended = false\n");
    let after = apply(&text, &default);
    assert_eq!(names(&after, "0x200").as_deref(), Some("0x100"));
}

#[test]
fn a_deleted_source_is_left_to_be_reported() {
    let delete = json!({ "op": "DeleteAtPath", "path": ["frame", "can", "0x100"] });
    let after = apply(FILE, &delete);
    let fields: Vec<_> = validate(&after).into_iter().map(|f| f.field).collect();
    assert_eq!(
        fields,
        ["frame.can.0x200.mirror_of", "frame.can.0x300.copy"]
    );
}

#[test]
fn an_op_that_would_leave_it_naming_another_frame_is_refused() {
    let delete = json!({ "op": "DeleteAtPath", "path": ["frame", "can", "0x100"] });
    assert_eq!(
        refused(&pair(STANDARD), &delete),
        "frame '0x200' has mirror_of '256', and this would make that another frame; change its mirror_of first"
    );
    let dangling = FILE.replace("\"0x100\"", "\"0x400\"");
    for op in renames("0x300", "0x400") {
        assert_eq!(
            refused(&dangling, &op),
            "frame '0x200' has mirror_of '0x400', and this would make that another frame; to rename '0x300' to that, set its mirror_of to '0x300' first, and it follows"
        );
    }
    let add = json!({ "op": "AddFrame", "protocol": "can", "key": "0x400", "frame": {} });
    assert_eq!(
        names(&apply(&dangling, &add), "0x200").as_deref(),
        Some("0x400")
    );
}
