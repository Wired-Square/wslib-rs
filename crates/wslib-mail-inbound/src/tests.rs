mod arbitrary;
mod clients;
mod fixtures;
mod growth;
mod reports;

use self::fixtures::*;
use crate::{
    Action, AuthMethod, AuthResult, AutoSubmitted, Bounce, BounceReport, Date, Disposition,
    InboundMessage, Mailbox, ParseError, Part, Precedence, Status, Text, TextSource,
};

fn parse(raw: &str) -> InboundMessage<'_> {
    InboundMessage::parse(raw.as_bytes(), raw.len()).expect("a message")
}

fn mailbox(name: Option<&str>, address: &str) -> Mailbox {
    Mailbox {
        name: name.map(str::to_owned),
        address: address.to_owned(),
    }
}

fn plain(whole: &str) -> Text {
    Text {
        whole: whole.to_owned(),
        source: TextSource::Plain,
    }
}

fn reply(whole: &str) -> String {
    plain(whole).reply(None).to_owned()
}

#[test]
fn a_message_at_the_limit_is_read_and_one_byte_over_is_refused() {
    let raw = PLAIN.as_bytes();
    assert!(InboundMessage::parse(raw, raw.len()).is_ok());
    assert_eq!(
        InboundMessage::parse(raw, raw.len() - 1).unwrap_err(),
        ParseError::TooLarge {
            size: raw.len(),
            limit: raw.len() - 1
        }
    );
}

#[test]
fn input_without_a_header_is_not_a_message() {
    for raw in [
        "",
        "\r\n",
        "\r\n\r\nbody",
        "just words\r\n",
        "just words: here\r\n",
    ] {
        assert_eq!(
            InboundMessage::parse(raw.as_bytes(), 1000).unwrap_err(),
            ParseError::NotAMessage,
            "{raw:?}"
        );
    }
}

#[test]
fn an_mbox_from_line_does_not_hide_the_headers() {
    let message =
        parse("From ann@example.com  Mon Dec  1 10:02:03 2025\nFrom: ann@example.com\n\n");
    assert_eq!(message.from(), [mailbox(None, "ann@example.com")]);
}

#[test]
fn a_long_folded_references_header_is_read_whole_and_in_order() {
    let ids: Vec<_> = (0..200).map(|n| format!("{n}@example.org")).collect();
    let raw = format!("References: <{}>\r\n\r\n", ids.join(">\r\n <"));
    assert_eq!(parse(&raw).references(), ids);
}

#[test]
fn words_commas_and_missing_brackets_around_ids_are_tolerated() {
    for (value, ids) in [
        (
            "Your message of Monday <a@example.org>",
            &["a@example.org"][..],
        ),
        ("<a@example.org> (Bob)", &["a@example.org"]),
        ("a@example.org", &["a@example.org"]),
        (
            "<a@example.org>, <b@example.org>",
            &["a@example.org", "b@example.org"],
        ),
    ] {
        let raw = format!("In-Reply-To: {value}\r\n\r\n");
        assert_eq!(parse(&raw).in_reply_to(), ids, "{value}");
    }
}

#[test]
fn headers_are_decoded_and_groups_flattened() {
    let message = parse(PLAIN);
    assert_eq!(
        message.from(),
        [mailbox(Some("Jürgen Example"), "Jurgen@Example.com")]
    );
    assert_eq!(
        message.to(),
        [
            mailbox(None, "ann@example.org"),
            mailbox(Some("Bob"), "bob@example.org"),
            mailbox(None, "carol@example.net"),
        ]
    );
    assert_eq!(message.cc(), [mailbox(Some("Doe, Dan"), "dan@example.net")]);
    assert_eq!(message.subject(), Some("Réunion on Monday"));
    assert_eq!(message.message_id(), Some("one@example.com"));
    assert_eq!(message.in_reply_to(), ["zero@example.org"]);
    assert_eq!(
        message.references(),
        ["root@example.org", "zero@example.org"]
    );
    assert_eq!(message.header_values("x-app-loop"), ["first", "second"]);
    assert_eq!(
        message.header_values("References"),
        ["<root@example.org> <zero@example.org>"]
    );
    assert!(message.header_values("X-Missing").is_empty());
}

#[test]
fn a_date_is_unix_seconds_and_its_offset() {
    assert_eq!(
        parse(PLAIN).date(),
        Some(Date {
            unix_seconds: 1_764_545_523,
            utc_offset: 37_800
        })
    );
    let date = |value: &str| parse(&format!("Date: {value}\r\n\r\n")).date();
    assert_eq!(
        date("Mon, 1 Dec 2025 23:59:60 -0800"),
        Some(Date {
            unix_seconds: 1_764_662_400,
            utc_offset: -28_800
        })
    );
    assert_eq!(date("1 Dec 2025 99:99:99 +0000"), None);
    assert_eq!(date("yesterday"), None);
}

#[test]
fn the_text_part_is_preferred_and_its_charset_converted() {
    assert_eq!(parse(ALTERNATIVE).text(), Some(plain("Café at noon.")));
}

#[test]
fn text_is_decoded_from_its_encoding_and_charset() {
    for (charset, encoding, body, text) in [
        ("utf-8", "8bit", "Café, 日本語 🌧", "Café, 日本語 🌧"),
        (
            "utf-8",
            "quoted-printable",
            "Caf=C3=A9 at =\r\nnoon",
            "Café at noon",
        ),
        ("windows-1252", "quoted-printable", "It=92s 5=80", "It’s 5€"),
        (
            "utf-8",
            "base64",
            "Q2Fmw6kgYXQg\r\nbm9vbi4=",
            "Café at noon.",
        ),
        (
            "no-such-charset",
            "quoted-printable",
            "Caf=E9",
            "Caf\u{fffd}",
        ),
    ] {
        let raw = format!(
            "Content-Type: text/plain; charset={charset}\r\n\
             Content-Transfer-Encoding: {encoding}\r\n\r\n{body}"
        );
        assert_eq!(
            parse(&raw).text(),
            Some(plain(text)),
            "{charset}, {encoding}"
        );
    }
}

#[test]
fn a_nul_byte_is_kept_in_the_text() {
    let text = parse("Subject: x\r\n\r\nbefore\0after").text();
    assert_eq!(text, Some(plain("before\0after")));
}

#[test]
fn html_stands_in_for_missing_text_and_says_so() {
    let text = parse(HTML_ONLY).text().unwrap();
    assert_eq!(text.source, TextSource::Html);
    assert!(text.whole.starts_with("Fine by me & Bob.\n"), "{text:?}");
}

#[test]
fn text_split_around_attachments_is_joined() {
    assert_eq!(parse(ATTACHMENTS).text(), Some(plain("Before.\nAfter.")));
}

#[test]
fn a_message_that_is_all_attachment_has_no_text() {
    assert_eq!(parse(GZIP_BODY).text(), None);
}

#[test]
fn a_reply_loses_its_signature_quote_and_wrapped_attribution() {
    let text = parse(REPLY).text().unwrap();
    assert_eq!(text.reply(None), "Yes, on Monday.\n\nAnn");
    assert!(text.whole.ends_with(">> Older\n"));

    let html = parse(HTML_REPLY).text().unwrap();
    assert_eq!(html.reply(None), "Yes please.");
}

const MARK: &str = "##- Reply above this line -##";

fn above_mark(above: &str, source: TextSource) -> String {
    let text = Text {
        whole: format!("{above}{MARK}\n> Shall I?\n"),
        source,
    };
    text.reply(Some(MARK)).to_owned()
}

const HEADINGS: &[(&str, &str)] = &[
    (
        "gmail",
        "On Mon, 1 Dec 2025 at 10:02, Bob <bob@example.org> wrote:\n\n> ",
    ),
    (
        "gmail, wrapped",
        "On Mon, 1 Dec 2025 at 10:02, A Rather Long Name\n<bob@example.org> wrote:\n\n> ",
    ),
    (
        "four lines",
        "On Mon, 1 Dec 2025\nat 10:02,\nBob\n<bob@example.org> wrote:\n> ",
    ),
    (
        "apple",
        "> On 1 Dec 2025, at 10:02, Bob <bob@example.org> wrote:\n> \n> ",
    ),
    (
        "apple, wrapped",
        "> On 1 Dec 2025, at 10:02, A Rather Long Name\n> <bob@example.org> wrote:\n>\n> ",
    ),
    (
        "unquoted marker",
        "On 1 Dec 2025, at 10:02, Bob <bob@example.org> wrote:\n\n",
    ),
    (
        "outlook",
        "From: Bob <bob@example.org>\nSent: Monday, 1 December 2025 10:02\nTo: Ann\nSubject: Tea\n\n",
    ),
    (
        "outlook with its rule",
        "________________________________\nFrom: Bob <bob@example.org>\n\
         Sent: Monday, 1 December 2025 10:02\nTo: Ann\nSubject: Tea\n\u{a0}\n",
    ),
    ("original message", "-----Original Message-----\n"),
    (
        "original message and block",
        "-----Original Message-----\nFrom: Bob\nSent: Monday\nTo: Ann\nSubject: Tea\n\n",
    ),
    ("bare quote", "> \n> "),
    ("nothing", ""),
];

#[test]
fn a_marker_takes_the_quote_heading_and_signature_above_it() {
    for (client, heading) in HEADINGS {
        for own in ["STOP", "Yes.\n\nOn Monday, then."] {
            for signature in ["", "-- \nAnn\n\nExample Pty Ltd\n\n"] {
                let above = format!("{own}\n\n{signature}{heading}");
                assert_eq!(above_mark(&above, TextSource::Plain), own, "{above}");
            }
        }
        assert_eq!(above_mark(heading, TextSource::Plain), "", "{client}");
    }
    assert_eq!(above_mark("Yes.\n--\nAnn\n", TextSource::Html), "Yes.");
}

#[test]
fn a_reply_below_the_marker_leaves_nothing() {
    let text = plain(&format!(
        "On Mon, 1 Dec 2025, Bob wrote:\n> {MARK}\n> Shall I?\n\nYes.\n"
    ));
    assert_eq!(text.reply(Some(MARK)), "");
}

#[test]
fn only_the_end_above_a_marker_is_touched() {
    let heading = "\n\nOn Mon, 1 Dec 2025 at 10:02, Bob wrote:\n\n> ";
    let long_signature = format!("Yes.\n-- \n{}Ann", "line\n".repeat(10));
    for own in [
        "On 3 May the committee wrote:\n\nWe will replace the pump.\n\nI disagree.",
        "On 3 May the committee wrote:",
        "On 3 May the committee wrote:\n> We will.\nI disagree.",
        "> One?\nYes.\n> Two?\nNo.",
        "From: Bob\nSent: Monday\nSubject: Tea\nis what I got.",
        "-----Original Message-----\nis what it said.",
        "-----Original Message-----\nis what I sent\nto: Bob",
        "-- \nAnn\n> Two?\nNo.",
        "--\nnot a signature without its space",
        &long_signature,
    ] {
        assert_eq!(
            above_mark(&format!("{own}{heading}"), TextSource::Plain),
            own
        );
    }
}

#[test]
fn one_heading_is_taken_above_a_marker_whether_quoted_or_not() {
    let own = "On 3 May the committee wrote:";
    let apple = format!("{own}\n\n> On 1 Dec 2025, at 10:02, Bob wrote:\n>\n> ");
    assert_eq!(above_mark(&apple, TextSource::Plain), own);
    assert_eq!(
        above_mark(
            "On 5 May I can.\nOn 1 Dec 2025, Bob wrote:\n> ",
            TextSource::Plain
        ),
        "On 5 May I can."
    );
}

#[test]
fn a_heading_above_the_signature_is_the_senders() {
    let own = "Yes.\n\nOn 3 May the committee wrote:";
    assert_eq!(
        above_mark(&format!("{own}\n\n-- \nAnn\n\n> "), TextSource::Plain),
        own
    );
}

#[test]
fn only_prose_shaped_like_a_whole_heading_just_above_a_marker_is_lost() {
    for (ending, lost) in [
        ("On 3 May the committee wrote:", true),
        ("From: Bob\nSent: Monday\nSubject: Tea", true),
        ("On reflection, she wrote:", false),
        ("From: the shed\nSubject: rain", false),
        ("On 3 May 2026", false),
    ] {
        let own = format!("Yes.\n\n{ending}");
        let kept = if lost { "Yes." } else { &own };
        assert_eq!(above_mark(&format!("{own}\n\n"), TextSource::Plain), kept);
    }
}

#[test]
fn a_senders_quoted_last_line_is_lost_only_when_the_heading_is_quoted_too() {
    let own = "This is wrong:\n> Saturday at 9";
    let heading = "On 1 Dec 2025, at 10:02, Bob wrote:";
    for (above, kept) in [
        (format!("{own}\n\n{heading}\n\n> "), own),
        (format!("{own}\n\n> {heading}\n> \n> "), "This is wrong:"),
    ] {
        assert_eq!(above_mark(&above, TextSource::Plain), kept, "{above}");
    }
}

#[test]
fn above_a_marker_a_signature_takes_ten_lines_and_an_attribution_four() {
    let signed = |lines| format!("Yes.\n\n-- \n{}", "Ann\n".repeat(lines));
    let attributed = |name| format!("Yes.\n\nOn 1 Dec 2025,\n{name}\n<bob@example.org>\nwrote:\n");
    for (within, beyond) in [
        (signed(9), signed(10)),
        (attributed("Bob"), attributed("Bob\nExample")),
    ] {
        assert_eq!(above_mark(&within, TextSource::Plain), "Yes.");
        assert_eq!(above_mark(&beyond, TextSource::Plain), beyond.trim_end());
    }
}

#[test]
fn without_its_marker_a_reply_is_cut_by_the_heuristic() {
    let text = parse(REPLY).text().unwrap();
    for marker in ["not there", "", "  "] {
        assert_eq!(text.reply(Some(marker)), text.reply(None), "{marker:?}");
    }
}

#[test]
fn the_common_quoting_styles_are_cut() {
    for (style, quote) in [
        (
            "one line",
            "On 1 Dec 2025, at 10:02, Bob <bob@example.org> wrote:\n\n> Shall I?",
        ),
        (
            "no quote marks",
            "On Mon, Dec 1, 2025 at 10:02 AM Bob <bob@example.org> wrote:\nShall I?",
        ),
        ("bare quote", "> Shall I?\n>\n> Bob\n\n"),
        (
            "original message",
            "-----Original Message-----\nFrom: Bob\nShall I?",
        ),
        (
            "outlook",
            "________________________________\nFrom: Bob <bob@example.org>\n\
             Sent: Monday, 1 December 2025 10:02\nTo: Ann\nSubject: Tea\n\nShall I?",
        ),
        (
            "bold outlook",
            "*From:* Bob\n*Date:* Monday\n*Subject:* Tea\n\nShall I?",
        ),
        ("signature", "-- \nAnn\nExample Pty Ltd"),
        (
            "signature, then quote",
            "-- \nAnn\n\nOn Mon, 1 Dec 2025, Bob wrote:\n> Shall I?",
        ),
    ] {
        assert_eq!(reply(&format!("Yes.\n\n{quote}")), "Yes.", "{style}");
    }
}

#[test]
fn text_that_only_resembles_a_quote_is_kept() {
    for text in [
        "On Monday Bob wrote:\nnothing useful",
        "On balance, yes.",
        "--\nnot a signature without its space",
        "From: here to there\nis far",
        "a > b",
    ] {
        assert_eq!(reply(text), text);
    }
}

#[test]
fn a_reply_written_below_or_between_quotes_is_kept_whole() {
    let below = "On Mon, 1 Dec 2025, Bob wrote:\n> Shall I?\n\nYes.";
    assert_eq!(reply(below), below);
    assert_eq!(
        reply("> One?\nYes.\n> Two?\nNo.\n> Three?"),
        "> One?\nYes.\n> Two?\nNo."
    );
}

fn described<'m>(parts: impl Iterator<Item = Part<'m>>) -> Vec<(String, Option<&'m str>)> {
    parts
        .map(|part| (part.content_type(), part.file_name()))
        .collect()
}

#[test]
fn every_leaf_part_is_listed_in_order_with_its_bytes_untouched() {
    let message = parse(ATTACHMENTS);
    assert_eq!(
        described(message.parts()),
        [
            ("text/plain".into(), None),
            ("application/pdf".into(), Some("résumé.pdf")),
            ("application/octet-stream".into(), Some("report.xml.gz")),
            ("image/png".into(), Some("café.png")),
            ("text/plain".into(), Some("latin.txt")),
            ("application/zip".into(), None),
            ("text/plain".into(), None),
        ]
    );
    let parts: Vec<_> = message.parts().collect();
    assert_eq!(parts[1].bytes().as_ref(), b"%PDF-1.4\n");
    assert_eq!(parts[4].bytes().as_ref(), b"caf\xe9");
    assert_eq!(
        parts.iter().map(Part::disposition).collect::<Vec<_>>(),
        [
            None,
            Some(Disposition::Attachment),
            None,
            Some(Disposition::Inline),
            Some(Disposition::Attachment),
            Some(Disposition::Attachment),
            None,
        ]
    );
}

#[test]
fn attachments_are_the_parts_that_are_not_the_body() {
    assert_eq!(parse(ATTACHMENTS).attachments().count(), 5);
    assert_eq!(parse(ALTERNATIVE).attachments().count(), 0);
    assert_eq!(parse(PLAIN).attachments().count(), 0);
}

#[test]
fn a_single_part_message_is_its_own_part() {
    let message = parse(GZIP_BODY);
    assert_eq!(
        described(message.parts()),
        [("application/gzip".into(), Some("example.com!1!2.xml.gz"))]
    );
    let part = message.attachments().next().unwrap();
    assert_eq!(part.bytes().as_ref(), b"\x1f\x8b\x08\0\0\0");
}

#[test]
fn a_part_without_a_content_type_takes_the_rfc_default() {
    assert_eq!(
        described(parse(FILE_NAME_ONLY).attachments()),
        [("text/plain".into(), Some("report.xml"))]
    );
    let digest = parse(DIGEST);
    assert_eq!(described(digest.parts()), [("message/rfc822".into(), None)]);
    assert_eq!(
        digest.parts().next().unwrap().bytes().as_ref(),
        b"From: carol@example.net\r\n\r\nOne."
    );
}

#[test]
fn an_attached_message_is_one_part_of_raw_bytes_at_any_depth() {
    for (encoding, inner) in [
        ("7bit", INNER.to_owned()),
        ("quoted-printable", INNER.replace('=', "=3D")),
    ] {
        let raw = format!(
            "Content-Type: multipart/mixed; boundary=a\r\n\r\n\
             --a\r\nContent-Type: multipart/related; boundary=b\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\nSee below.\r\n\
             --b\r\nContent-Type: message/rfc822\r\n\
             Content-Transfer-Encoding: {encoding}\r\n\r\n{inner}\r\n--b--\r\n\
             --a\r\nContent-Type: application/zip; name=last.zip\r\n\r\nzip\r\n--a--\r\n"
        );
        let message = parse(&raw);
        assert_eq!(
            described(message.parts()),
            [
                ("text/plain".into(), None),
                ("message/rfc822".into(), None),
                ("application/zip".into(), Some("last.zip")),
            ],
            "{encoding}"
        );
        let attached = message.attachments().next().unwrap().bytes();
        assert_eq!(attached.as_ref(), INNER.as_bytes(), "{encoding}");
        let inner = InboundMessage::parse(&attached, attached.len()).unwrap();
        assert_eq!(inner.subject(), Some("Inner"));
    }
}

#[test]
fn list_mail_and_automatic_replies_are_automated() {
    let list = parse(LIST_POST).automation();
    assert_eq!(list.precedence, Some(Precedence::List));
    assert_eq!(
        list.list_id.as_deref(),
        Some("Pump talk <pumps.example.net>")
    );
    assert!(list.is_automated());

    let vacation = parse(VACATION).automation();
    assert_eq!(vacation.auto_submitted, Some(AutoSubmitted::AutoReplied));
    assert_eq!(vacation.response_suppress, ["dr", "oof", "autoreply"]);
    assert!(vacation.is_automated());
}

#[test]
fn each_automation_header_counts_alone() {
    for (header, automated) in [
        ("Auto-Submitted: no", false),
        ("Auto-Submitted: auto-generated", true),
        ("Auto-Submitted: something-new", true),
        ("Auto-Submitted: auto-replied (vacation)", true),
        ("Precedence: bulk", true),
        ("Precedence: junk", true),
        ("Precedence: first-class", false),
        ("List-Id: <pumps.example.net>", true),
        ("X-Auto-Response-Suppress: All", true),
        ("X-Auto-Response-Suppress: DR, OOF", true),
        ("X-Auto-Response-Suppress: DR, RN, NRN", false),
        ("Subject: Hello", false),
    ] {
        let raw = format!("{header}\r\n\r\n");
        assert_eq!(
            parse(&raw).automation().is_automated(),
            automated,
            "{header}"
        );
    }
}

#[test]
fn only_the_named_servers_verdicts_are_read() {
    let message = parse(AUTHENTICATED);
    let verdicts = message.authentication("mx.example.org");
    let facts: Vec<_> = verdicts
        .iter()
        .map(|verdict| (verdict.method, verdict.result.clone(), verdict.domain()))
        .collect();
    assert_eq!(
        facts,
        [
            (
                AuthMethod::Spf,
                AuthResult::SoftFail,
                Some("mail.example.com")
            ),
            (AuthMethod::Dkim, AuthResult::Pass, Some("example.com")),
            (
                AuthMethod::Dkim,
                AuthResult::PermError,
                Some("other.example")
            ),
            (AuthMethod::Dmarc, AuthResult::Pass, Some("Example.COM")),
        ]
    );
    assert_eq!(verdicts[0].property("smtp.helo"), Some("out.example.com"));
    assert_eq!(verdicts[1].property("header.i"), Some("@example.com"));
    assert_eq!(verdicts[1].property("reason"), Some("good; signature"));
    assert_eq!(
        message.dmarc_sender("mx.example.org"),
        Some(mailbox(Some("Ann"), "ann@example.com"))
    );
    assert_eq!(message.dmarc_sender("mx.attacker.example"), None);
    assert_eq!(message.dmarc_sender("mx.elsewhere.example"), None);
}

#[test]
fn odd_authentication_results_yield_no_verdict() {
    for value in [
        "mx.example.org; none",
        "mx.example.org 1; none",
        "mx.example.org",
        "dmarc=pass header.from=example.com",
        "(mx.example.org) ; dmarc=pass header.from=example.com",
        "\"mx.example.org; dmarc=pass header.from=example.com",
        "mx.example.org (; dmarc=pass header.from=example.com",
        "mx.example.org; dmarc header.from=example.com",
        "",
    ] {
        let raw = format!("Authentication-Results: {value}\r\nFrom: ann@example.com\r\n\r\n");
        let verdicts = parse(&raw).authentication("mx.example.org");
        assert!(verdicts.is_empty(), "{value:?} gave {verdicts:?}");
    }
}

#[test]
fn an_unknown_result_is_kept_as_written() {
    let raw = "Authentication-Results: \"mx.example.org\"; spf=HardFail\r\n\r\n";
    let verdicts = parse(raw).authentication("mx.example.org");
    assert_eq!(verdicts[0].result, AuthResult::Other("hardfail".into()));
    assert_eq!(verdicts[0].domain(), None);
}

#[test]
fn dmarc_proves_only_the_one_from_address() {
    for (headers, passes) in [
        (format!("{PASS}\r\nFrom: Ann <ann@EXAMPLE.com>"), true),
        (format!("{PASS}\r\nFrom: ann@sub.example.com"), false),
        (format!("{PASS}\r\nFrom: Ann"), false),
        (PASS.to_owned(), false),
        ("From: ann@example.com".to_owned(), false),
    ] {
        let raw = format!("{headers}\r\n\r\n");
        let message = parse(&raw);
        let sender = message.dmarc_sender("mx.example.org");
        assert_eq!(sender, passes.then(|| message.from().remove(0)), "{raw}");
    }
}

const PASS: &str = "Authentication-Results: mx.example.org; dmarc=pass header.from=example.com";

fn proven(headers: &str) -> Option<String> {
    let raw = format!("{headers}\n\nHello.\n");
    let sender = parse(&raw).dmarc_sender("mx.example.org");
    sender.map(|sender| sender.address)
}

#[test]
fn only_an_exact_dmarc_pass_counts() {
    for results in [
        "dmarc=fail header.from=example.com",
        "dmarc=none header.from=example.com",
        "dmarc=bestguesspass header.from=example.com",
        "dmarc=pass header.from=example.net",
        "dmarc=pass",
        "dkim=pass header.d=example.com; spf=pass smtp.mailfrom=example.com",
    ] {
        let headers =
            format!("Authentication-Results: mx.example.org; {results}\nFrom: ann@example.com");
        assert_eq!(proven(&headers), None, "{results}");
    }
}

#[test]
fn one_servers_dmarc_verdicts_must_all_pass_and_anothers_do_not_count() {
    let fail = &PASS.replace("dmarc=pass", "dmarc=fail");
    let other_pass = &PASS.replace("mx.example.org", "mx.example.net");
    let other_fail = &fail.replace("mx.example.org", "mx.example.net");
    for (verdicts, passes) in [
        ([PASS, PASS], true),
        ([PASS, other_fail], true),
        ([PASS, fail], false),
        ([fail, PASS], false),
        ([fail, other_pass], false),
        ([other_pass, other_pass], false),
    ] {
        let headers = format!("{}\nFrom: ann@example.com", verdicts.join("\n"));
        assert_eq!(proven(&headers).is_some(), passes, "{headers}");
    }
}

#[test]
fn several_from_addresses_prove_none_of_them() {
    for domain in ["example.com", "attacker.example"] {
        let pass = PASS.replace("example.com", domain);
        for from in [
            "From: ann@example.com, eve@attacker.example",
            "From: team: ann@example.com, eve@attacker.example;",
            "From: <ann@example.com> <eve@attacker.example>",
            "From: <@attacker.example:ann@example.com>",
            "From: ann@example.com\nFrom: eve@attacker.example",
            "From : ann@example.com\nFrom: eve@attacker.example",
            "FROM: eve@attacker.example\nfrom: ann@example.com",
            "From: ann@example.com\nFrom:",
            "From: eve@attacker.example\nFrom:",
        ] {
            assert_eq!(proven(&format!("{pass}\n{from}")), None, "{domain}: {from}");
        }
    }
}

#[test]
fn an_address_in_the_display_name_is_never_the_sender() {
    let pass = PASS.replace("example.com", "attacker.example");
    for name in [
        "\"ann@example.com\"",
        "ann@example.com",
        "=?utf-8?q?ann=40example.com?=",
        "=?utf-8?q?ann=40example.com_=3C?=",
        "Ann (ann@example.com)",
        "\"ann@example.com\\\" <ann@example.com>\"",
    ] {
        let from = format!("From: {name} <eve@attacker.example>");
        let sender = proven(&format!("{pass}\n{from}"));
        assert_eq!(sender.as_deref(), Some("eve@attacker.example"), "{name}");
        assert_eq!(proven(&format!("{PASS}\n{from}")), None, "{name}");
    }
}

#[test]
fn a_verdict_inside_another_header_is_not_read() {
    for line_break in ["\r", "\n ", "\r\n\t"] {
        let headers = format!("X-Note: hello{line_break}{PASS}\nFrom: ann@example.com");
        assert_eq!(proven(&headers), None, "{line_break:?}");
    }
}

#[test]
fn a_space_before_the_colon_does_not_hide_a_verdict() {
    let spaced = |header: &str| header.replacen(':', " :", 1);
    let fail = PASS.replace("dmarc=pass", "dmarc=fail");
    let from = "From: ann@example.com";
    assert!(proven(&format!("{}\n{from}", spaced(PASS))).is_some());
    assert_eq!(proven(&format!("{PASS}\n{}\n{from}", spaced(&fail))), None);
}

#[test]
fn a_unicode_from_domain_is_not_proven_by_its_punycode_verdict() {
    let pass = PASS.replace("example.com", "xn--bcher-kva.example");
    assert_eq!(proven(&format!("{pass}\nFrom: ann@bücher.example")), None);
    assert!(proven(&format!("{pass}\nFrom: ann@xn--bcher-kva.example")).is_some());
}

#[test]
fn headers_past_the_parsers_limit_leave_the_sender_unproven() {
    let padded = |padding| {
        let padding = "a".repeat(padding);
        proven(&format!(
            "{PASS}\nFrom: ann@example.com\nX-Pad: {padding}\nX-Last: 1"
        ))
    };
    assert!(padded(1000).is_some());
    assert_eq!(padded(1024 * 1024), None);
}

fn report(raw: &str) -> BounceReport {
    match parse(raw).bounce() {
        Bounce::Report(report) => report,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_bounce_names_each_recipient_and_the_original_message() {
    let report = report(FAILED);
    assert_eq!(
        report.original_message_id.as_deref(),
        Some("sent@example.com")
    );
    let [failed, delayed] = &report.recipients[..] else {
        panic!("{report:?}");
    };
    assert_eq!(failed.final_recipient, "bob@mail.example.org");
    assert_eq!(
        failed.original_recipient.as_deref(),
        Some("Bob@example.org")
    );
    assert_eq!(failed.action, Some(Action::Failed));
    assert_eq!(
        failed.status,
        Some(Status {
            class: 5,
            subject: 1,
            detail: 1
        })
    );
    assert!(failed.status.unwrap().is_permanent());
    assert_eq!(
        failed.diagnostic_code.as_deref(),
        Some("smtp; 550 5.1.1 No such user")
    );
    assert_eq!(delayed.final_recipient, "carol@example.net");
    assert_eq!(delayed.action, Some(Action::Delayed));
    assert!(delayed.status.unwrap().is_temporary());
    assert_eq!(delayed.original_recipient, None);
}

#[test]
fn an_encoded_report_with_headers_alone_is_read() {
    let report = report(DELAYED);
    assert_eq!(report.recipients.len(), 1);
    assert_eq!(report.recipients[0].final_recipient, "bob@example.org");
    assert_eq!(
        report.original_message_id.as_deref(),
        Some("later@example.com")
    );
}

#[test]
fn a_report_without_a_machine_part_is_unreadable_and_other_mail_is_no_bounce() {
    let unreadable = |id: Option<&str>| Bounce::Unreadable {
        original_message_id: id.map(str::to_owned),
    };
    assert_eq!(parse(NO_MACHINE_PART).bounce(), unreadable(None));
    let unopened = "Content-Type: multipart/report; report-type=delivery-status\r\n\r\nx";
    assert_eq!(parse(unopened).bounce(), unreadable(None));
    let unaddressed = FAILED.replace("Final-Recipient", "X-Recipient");
    assert_eq!(
        parse(&unaddressed).bounce(),
        unreadable(Some("sent@example.com"))
    );
    for raw in [PLAIN, VACATION, ATTACHMENTS] {
        assert_eq!(parse(raw).bounce(), Bounce::NotABounce);
    }
    let receipt = FAILED.replace("delivery-status;", "disposition-notification;");
    assert_eq!(parse(&receipt).bounce(), Bounce::NotABounce);
}

#[test]
fn a_status_out_of_form_is_absent_and_an_unknown_action_kept() {
    for status in [
        "5", "5.1", "3.1.1", "5.1.1.1", "5.1234.1", "5.x.1", "+5.1.1", "",
    ] {
        let raw = FAILED
            .replace("5.1.1 (bad mailbox)", status)
            .replace("Action: failed", "Action: Vanished");
        let failed = &report(&raw).recipients[0];
        assert_eq!(failed.status, None, "{status:?}");
        assert_eq!(failed.action, Some(Action::Other("vanished".into())));
    }
}

#[test]
fn delivered_to_falls_back_in_order_and_never_to_to() {
    let without = |names: &[&str]| {
        let mut raw = DELIVERED.to_owned();
        for name in names {
            raw = raw.replace(name, "X-Gone:");
        }
        parse(&raw).delivered_to()
    };
    assert_eq!(without(&[]).as_deref(), Some("reply+42@example.org"));
    assert_eq!(
        without(&["Delivered-To:"]).as_deref(),
        Some("other@example.org")
    );
    assert_eq!(
        without(&["Delivered-To:", "X-Original-To:"]).as_deref(),
        Some("hop@example.org")
    );
    assert_eq!(
        without(&["Delivered-To:", "X-Original-To:", "Received:"]),
        None
    );
}

#[test]
fn a_header_without_a_single_address_gives_none() {
    for (value, address) in [
        ("<Ann@Example.com>", Some("ann@example.com")),
        (
            "Ann <Ann@Example.com>, bob@example.com",
            Some("ann@example.com"),
        ),
        (
            "team: ann@example.com;, bob@example.com",
            Some("bob@example.com"),
        ),
        ("team: ann@example.com;", None),
        ("ann", None),
        ("mailing list pumps@example.net", None),
        ("", None),
    ] {
        let raw = format!("X-Provider-To: {value}\r\n\r\n");
        assert_eq!(
            parse(&raw).header_address("x-provider-to").as_deref(),
            address,
            "{value:?}"
        );
    }
    assert_eq!(parse(PLAIN).header_address("X-Provider-To"), None);
}

#[test]
fn received_for_takes_a_bare_address_and_ignores_comments() {
    for (value, address) in [
        (
            "from a by b for Bob@example.com; Mon",
            Some("bob@example.com"),
        ),
        ("from a by b for <bob@example.com>", Some("bob@example.com")),
        ("from a (HELO for <eve@example.net>) by b id 1; Mon", None),
        ("from a by b for bob; Mon", None),
    ] {
        let raw = format!("Received: {value}\r\n\r\n");
        assert_eq!(parse(&raw).received_for().as_deref(), address, "{value}");
    }
}

#[test]
fn deep_nesting_is_bounded_and_its_depths_kept_as_one_part() {
    let mut raw = String::from("From: ann@example.com\r\n");
    for depth in 0..20_000 {
        raw += &format!("Content-Type: multipart/mixed; boundary=b{depth}x\r\n\r\n--b{depth}x\r\n");
    }
    let message = parse(&raw);
    assert_eq!(message.parts().count(), 1);
    assert!(message.parts().next().unwrap().bytes().len() > raw.len() / 2);
}

#[cfg(feature = "multibyte-charsets")]
#[test]
fn multibyte_charsets_are_converted() {
    let raw = b"Content-Type: text/plain; charset=shift_jis\r\n\r\n\x93\xfa\x96{";
    let message = InboundMessage::parse(raw, raw.len()).unwrap();
    assert_eq!(message.text().unwrap().whole, "日本");
}
