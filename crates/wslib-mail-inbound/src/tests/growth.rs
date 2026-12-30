use std::time::{Duration, Instant};

use super::arbitrary::read_accessors;
use super::{MARK, parse, plain};

const SMALL: usize = 2 * 1024;
const GROWTH: usize = 16;
// Between the 16 of linear time and the 256 of quadratic.
const MOST_SLOWDOWN: u32 = 64;
const TOO_SHORT_TO_COMPARE: Duration = Duration::from_micros(100);
// A busy machine can spoil one comparison; quadratic work fails every one.
const ATTEMPTS: usize = 5;

fn assert_time_grows_with_size<T>(name: &str, input: impl Fn(usize) -> T, read: impl Fn(&T)) {
    let (small, large) = (input(SMALL), input(SMALL * GROWTH));
    let time = |input| {
        let start = Instant::now();
        read(input);
        start.elapsed()
    };
    let in_proportion = (0..ATTEMPTS)
        .any(|_| time(&large) < time(&small).max(TOO_SHORT_TO_COMPARE) * MOST_SLOWDOWN);
    assert!(in_proportion, "{name}");
}

#[test]
fn awkward_messages_are_read_in_time_proportional_to_their_size() {
    const HTML: &str = "Content-Type: text/html\n\n";
    const REPORT: &str = "Content-Type: multipart/report; report-type=delivery-status; boundary=b\n\n\
                          --b\nContent-Type: message/delivery-status\n\n";
    for (name, start, unit) in [
        ("one long header", "X-Long: ", "a "),
        ("many headers", "", "X-Many: 1\n"),
        ("many From headers", "", "From: a@example.com\n"),
        ("many Received headers", "", "Received: from a by b\n"),
        ("long References", "References: ", "<a@example.com> "),
        ("encoded words", "Subject: ", "=?utf-8?q?a?= "),
        (
            "many verdicts",
            "Authentication-Results: mx.example.org; ",
            "dmarc=pass; ",
        ),
        (
            "comments in a verdict",
            "Authentication-Results: mx.example.org ",
            "(",
        ),
        ("comments in From", "From: ", "("),
        ("attribution starts", "Subject: x\n\n", "On 1 a\n"),
        (
            "attributions over blank lines",
            "Subject: x\n\n",
            "On 1 wrote:\n\n\n\n> a\n",
        ),
        ("Outlook labels", "Subject: x\n\n", "From: a\n"),
        ("open tags", HTML, "<div>"),
        ("angle brackets", HTML, "<"),
        ("open comments", HTML, "<!--"),
        ("ampersands", HTML, "&"),
        (
            "empty parts",
            "Content-Type: multipart/mixed; boundary=b\n\n",
            "--b\n\n",
        ),
        (
            "many recipients",
            REPORT,
            "Final-Recipient: rfc822; a@example.com\n\n",
        ),
    ] {
        assert_time_grows_with_size(
            name,
            |size| format!("{start}{}\n\nhi", unit.repeat(size / unit.len())),
            |raw| read_accessors(&parse(raw)),
        );
    }
}

#[test]
fn a_marker_is_cut_at_in_time_proportional_to_the_text_above_it() {
    for unit in [
        "From: a\n",
        "On 1 a\n",
        "On 1 wrote:\n",
        "> On 1 wrote:\n",
        "> \n",
        "\n",
        "-- \n",
        "______________\n",
        "From: a\nSent: b\nSubject: c\n",
        ">>>> > >\n",
        "a",
    ] {
        assert_time_grows_with_size(
            unit,
            |size| plain(&format!("{}\n{MARK}\n", unit.repeat(size / unit.len()))),
            |text| {
                std::hint::black_box(text.reply(Some(MARK)));
            },
        );
    }
}
