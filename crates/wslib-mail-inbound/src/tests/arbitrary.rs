use fastrand::Rng;

use super::{above_mark, fixtures};
use crate::{Bounce, InboundMessage, TextSource};

const SEED: u64 = 0x5eed_0f3a;
const MUTATIONS_PER_FIXTURE: usize = 400;
const RANDOM_INPUTS: usize = 2_000;
const RANDOM_MIXES: usize = 10_000;

fn read_everything(raw: &[u8]) {
    let Ok(message) = InboundMessage::parse(raw, raw.len()) else {
        return;
    };
    read_accessors(&message);
    if let Some(text) = message.text() {
        for marker in text.whole.lines().filter(|line| !line.trim().is_empty()) {
            let above = &text.whole[..text.whole.find(marker).unwrap()];
            assert!(above.starts_with(text.reply(Some(marker))));
        }
    }
}

pub fn read_accessors(message: &InboundMessage<'_>) {
    message.from();
    message.to();
    message.cc();
    message.message_id();
    message.in_reply_to();
    message.references();
    message.subject();
    message.date();
    for name in ["Received", "Subject", "X-App-Loop", "", "\0é"] {
        message.header_values(name);
        message.header_address(name);
    }
    message.received_for();
    message.delivered_to();
    if let Some(text) = message.text() {
        for marker in [None, Some("Reply above"), Some("\n"), Some("é")] {
            assert!(text.whole.starts_with(text.reply(marker)));
        }
    }
    for part in message.parts() {
        part.content_type();
        part.file_name();
        part.disposition();
        part.bytes();
    }
    assert!(message.attachments().count() <= message.parts().count());
    message.automation().is_automated();
    for verdict in message.authentication("mx.example.org") {
        verdict.domain();
        verdict.property("header.i");
    }
    message.dmarc_sender("mx.example.org");
    if let Bounce::Report(report) = message.bounce() {
        assert!(!report.recipients.is_empty());
    }
}

fn mutate(rng: &mut Rng, raw: &mut Vec<u8>) {
    if raw.is_empty() {
        return;
    }
    let at = rng.usize(..raw.len());
    match rng.u8(..5) {
        0 => raw[at] ^= 1 << rng.u8(..8),
        1 => raw.truncate(at),
        2 => {
            let end = rng.usize(at..raw.len());
            raw.drain(at..end);
        }
        3 => {
            let donor = rng.choice(fixtures::ALL).unwrap().as_bytes();
            let start = rng.usize(..donor.len());
            let end = rng.usize(start..donor.len());
            raw.splice(at..at, donor[start..end].iter().copied());
        }
        _ => raw[at] = *rng.choice(b"\r\n:;<>()\"\\=@,-. \0\xff").unwrap(),
    }
}

#[test]
fn every_prefix_of_every_fixture_is_read_without_a_panic() {
    for raw in fixtures::ALL {
        for end in 0..=raw.len() {
            read_everything(&raw.as_bytes()[..end]);
        }
    }
}

#[test]
fn mutated_messages_are_read_without_a_panic() {
    let mut rng = Rng::with_seed(SEED);
    for fixture in fixtures::ALL {
        for _ in 0..MUTATIONS_PER_FIXTURE {
            let mut raw = fixture.as_bytes().to_vec();
            for _ in 0..rng.usize(1..8) {
                mutate(&mut rng, &mut raw);
            }
            read_everything(&raw);
        }
    }
}

#[test]
fn arbitrary_bytes_are_read_without_a_panic() {
    let mut rng = Rng::with_seed(SEED);
    for _ in 0..RANDOM_INPUTS {
        let len = rng.usize(..600);
        let bytes: Vec<u8> = std::iter::repeat_with(|| rng.u8(..)).take(len).collect();
        read_everything(&bytes);
        read_everything(&[b"Subject: x\r\n", &bytes[..]].concat());
        read_everything(&[b"Content-Type: text/html\r\n\r\n", &bytes[..]].concat());
    }
}

#[test]
fn any_mix_of_headings_above_a_marker_loses_only_its_end() {
    const LINES: &[&str] = &[
        "",
        "> ",
        ">",
        "> \u{a0}",
        "\u{a0}",
        "-- ",
        "--",
        "Yé.",
        "On 1 Dec Bob",
        "On 1 Dec, Bob wrote:",
        "> On 1 Dec, Bob wrote:",
        "<bob@example.org> wrote:",
        "-----Original Message-----",
        "______________",
        "From: Bob",
        "Sent: Monday\nSubject: Té",
    ];
    let mut rng = Rng::with_seed(SEED);
    for _ in 0..RANDOM_MIXES {
        let above: String = (0..rng.usize(..16))
            .map(|_| format!("{}\n", rng.choice(LINES).unwrap()))
            .collect();
        for source in [TextSource::Plain, TextSource::Html] {
            let reply = above_mark(&above, source);
            assert!(above.starts_with(&reply), "{above:?} gave {reply:?}");
            assert_eq!(reply, reply.trim_end());
        }
    }
}
