use serde::Serialize;
use serde::de::DeserializeOwned;
use wslib_label::{Cut, FailureKind, Held, JobSent, Media, Phase, Printed};

fn pinned<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(value: T, wire: &str) {
    assert_eq!(serde_json::to_string(&value).unwrap(), wire);
    assert_eq!(serde_json::from_str::<T>(wire).unwrap(), value);
}

#[test]
fn a_failure_kind_is_named_in_snake_case() {
    pinned(FailureKind::Unavailable, r#""unavailable""#);
    pinned(FailureKind::MediaMismatch, r#""media_mismatch""#);
    pinned(FailureKind::NeedsAttention, r#""needs_attention""#);
    pinned(FailureKind::Busy, r#""busy""#);
    pinned(FailureKind::Unsupported, r#""unsupported""#);
    pinned(FailureKind::Other, r#""other""#);
}

#[test]
fn whether_a_job_was_sent_is_named_in_snake_case() {
    pinned(JobSent::No, r#""no""#);
    pinned(JobSent::Maybe, r#""maybe""#);
}

#[test]
fn a_print_its_cut_and_its_phases_are_named_in_snake_case() {
    pinned(Printed::Cut, r#""cut""#);
    pinned(Printed::Held, r#""held""#);
    pinned(Cut::Each, r#""each""#);
    pinned(Cut::Chain, r#""chain""#);
    pinned(Phase::Sending, r#""sending""#);
    pinned(Phase::Printing, r#""printing""#);
    pinned(Phase::Done, r#""done""#);
}

#[test]
fn what_a_session_holds_is_named_in_snake_case() {
    pinned(Held::Nothing, r#""nothing""#);
    pinned(Held::Label, r#""label""#);
    pinned(Held::Unknown, r#""unknown""#);
}

#[test]
fn media_is_its_fields() {
    let media = Media::new(52, 180);
    pinned(
        media,
        r#"{"printable_dots":52,"dots_per_inch":180,"width_mm":null}"#,
    );
    pinned(
        media.with_width_mm(9),
        r#"{"printable_dots":52,"dots_per_inch":180,"width_mm":9}"#,
    );
    let unwidthed = r#"{"printable_dots":52,"dots_per_inch":180}"#;
    assert_eq!(serde_json::from_str::<Media>(unwidthed).unwrap(), media);
}
