//! Replies as each mail client lays them out, `OWN` where the sender writes
//! and `MARK` where the quoted message starts.

use super::{MARK, parse};
use crate::{Text, TextSource};

const OUTLOOK_DESKTOP: (&str, &str) = (
    "OWN\n\nFrom: Bob Example <bob@example.org> \nSent: Monday, 1 December 2025 10:02 AM\n\
     To: Ann <ann@example.com>\nSubject: Tea\n\nMARK\n\nShall I?\n",
    "<html><head><title>RE: Tea</title><style><!--\np.MsoNormal {margin:0cm;}\n--></style></head>\
     <body><div class=\"WordSection1\"><p class=\"MsoNormal\">OWN<o:p></o:p></p>\
     <p class=\"MsoNormal\"><o:p>&nbsp;</o:p></p><div style=\"border-top:solid 1.0pt\">\
     <p class=\"MsoNormal\"><b>From:</b> Bob Example &lt;bob@example.org&gt; <br>\
     <b>Sent:</b> Monday, 1 December 2025 10:02 AM<br><b>To:</b> Ann &lt;ann@example.com&gt;<br>\
     <b>Subject:</b> Tea<o:p></o:p></p></div><p class=\"MsoNormal\"><o:p>&nbsp;</o:p></p>\
     <p>MARK</p><p>Shall I?</p></div></body></html>",
);

const OUTLOOK_WEB: (&str, &str) = (
    "OWN\n\n________________________________\nFrom: Bob Example <bob@example.org>\n\
     Sent: Monday, 1 December 2025 10:02 AM\nTo: Ann <ann@example.com>\nSubject: Tea\n\n\
     MARK\n\nShall I?\n",
    "<html><head><style style=\"display:none;\"> P {margin-top:0;} </style></head><body>\
     <div class=\"elementToProof\">OWN</div><div id=\"appendonsend\"></div><hr style=\"width:98%\">\
     <div id=\"divRplyFwdMsg\"><b>From:</b> Bob Example &lt;bob@example.org&gt;<br>\
     <b>Sent:</b> Monday, 1 December 2025 10:02 AM<br><b>To:</b> Ann &lt;ann@example.com&gt;<br>\
     <b>Subject:</b> Tea<div>&nbsp;</div></div><div>MARK</div><p>Shall I?</p></body></html>",
);

const GMAIL_HTML: &str = "<div dir=\"ltr\">OWN</div><br><div class=\"gmail_quote\">\
     <div class=\"gmail_attr\">On Mon, 1 Dec 2025 at 10:02, Bob Example \
     &lt;<a href=\"mailto:bob@example.org\">bob@example.org</a>&gt; wrote:<br></div>\
     <blockquote class=\"gmail_quote\"><div>MARK</div><p>Shall I?</p></blockquote></div>";

const CLIENTS: [(&str, (&str, &str)); 6] = [
    (
        "Gmail",
        (
            "OWN\n\nOn Mon, 1 Dec 2025 at 10:02, Bob Example <bob@example.org> wrote:\n\n\
             > MARK\n>\n> Shall I?\n",
            GMAIL_HTML,
        ),
    ),
    (
        "Gmail, wrapped",
        (
            "OWN\n\nOn Mon, 1 Dec 2025 at 10:02, Bob Example via A Rather Long Name\n\
             <bob@example.org> wrote:\n\n> MARK\n>\n> Shall I?\n",
            GMAIL_HTML,
        ),
    ),
    (
        "Apple Mail",
        (
            "OWN\n\n> On 1 Dec 2025, at 10:02, Bob Example <bob@example.org> wrote:\n> \n\
             > MARK\n> Shall I?\n",
            "<html><body>OWN<br><div><br><blockquote type=\"cite\">\
             <div>On 1 Dec 2025, at 10:02, Bob Example &lt;bob@example.org&gt; wrote:</div>\
             <br class=\"Apple-interchange-newline\"><div>MARK<p>Shall I?</p></div></blockquote>\
             </div></body></html>",
        ),
    ),
    ("Outlook desktop", OUTLOOK_DESKTOP),
    ("Outlook web", OUTLOOK_WEB),
    (
        "Thunderbird",
        (
            "OWN\n\nOn 1/12/25 10:02, Bob Example wrote:\n> MARK\n>\n> Shall I?\n",
            "<html><body><p>OWN</p><div class=\"moz-cite-prefix\">On 1/12/25 10:02, Bob Example \
             wrote:<br></div><blockquote type=\"cite\"><div>MARK</div><p>Shall I?</p></blockquote>\
             </body></html>",
        ),
    ),
];

/// The text of a message, the same whether its lines end in LF or CRLF.
fn text(content_type: &str, body: &str) -> Text {
    let raw = format!("From: ann@example.com\nContent-Type: {content_type}\n\n{body}");
    let text = parse(&raw).text().unwrap();
    let crlf = raw.replace('\n', "\r\n");
    assert_eq!(parse(&crlf).text().as_ref(), Some(&text), "{raw}");
    text
}

/// `own` sent from every client as text, HTML and both, signed and not.
fn assert_every_client_gives(own: &str, first_quoted: &str) {
    for (client, (plain, html)) in CLIENTS {
        for signature in ["", "\n\n-- \nAnn\n0400 000 000"] {
            let written = format!("{own}{signature}");
            let plain = plain.replace("OWN", &written).replace("MARK", first_quoted);
            let html = html
                .replace("OWN", &written.replace('\n', "<br>"))
                .replace("MARK", first_quoted);
            let both = format!(
                "--alt\nContent-Type: text/plain\n\n{plain}\n\
                 --alt\nContent-Type: text/html\n\n{html}\n--alt--\n"
            );
            for (content_type, body, source) in [
                ("text/plain", plain, TextSource::Plain),
                ("text/html", html, TextSource::Html),
                (
                    "multipart/alternative; boundary=alt",
                    both,
                    TextSource::Plain,
                ),
            ] {
                let text = text(content_type, &body);
                let case = format!("{client}, {content_type}, {written:?}");
                assert_eq!(text.source, source, "{case}");
                assert_eq!(text.reply(Some(MARK)), own, "{case}");
                assert!(text.whole.contains("Shall I?"), "{case}");
            }
        }
    }
}

#[test]
fn every_clients_quote_is_cut_without_a_marker() {
    for own in ["", "Count me in.", "Yes.\n\nMonday, then."] {
        assert_every_client_gives(own, "Hello Ann,");
    }
}

#[test]
fn above_a_marker_every_client_keeps_the_senders_own_ending() {
    for own in [
        "",
        "Count me in.",
        "On 3 May the committee wrote:\n\nWe will replace the pump.\n\nI disagree.",
        "On 3 May the committee wrote:",
        "Here is what the committee wrote:",
        "I can come on 3 May 2026.",
        "I will bring:\n- a trailer\n- 2 shovels",
        "From: Bob\nSent: Monday\nSubject: Tea",
        "Subject: to the weather",
        "> Saturday?\nYes.\n> Cake?\nNo.",
    ] {
        assert_every_client_gives(own, MARK);
    }
}

const LONG_SUBJECT: &str = "Re: [Example Residents] What to bring to the pump house on Saturday the \
                            6th of December and who has the key, the roster and the parking";

#[test]
fn an_outlook_block_is_cut_above_a_marker_however_long_its_lines() {
    for (plain, html) in [OUTLOOK_DESKTOP, OUTLOOK_WEB] {
        let subject = format!("Subject: {LONG_SUBJECT}");
        let recipients = "To: Ann <ann@example.com>;\nBob <bob@example.com>\nCc: carol@example.com";
        for (from, to) in [
            ("Subject: Tea", subject.as_str()),
            ("To: Ann <ann@example.com>", recipients),
        ] {
            let body = plain.replace(from, to).replace("MARK", MARK);
            assert_eq!(text("text/plain", &body).reply(Some(MARK)), "OWN", "{body}");
        }
        for subject in [LONG_SUBJECT, &LONG_SUBJECT.replace(" and ", "\nand ")] {
            let body = html
                .replace("</b> Tea", &format!("</b> {subject}"))
                .replace("MARK", MARK);
            assert_eq!(text("text/html", &body).reply(Some(MARK)), "OWN", "{body}");
        }
    }
}

#[test]
fn a_marker_the_client_wrapped_falls_back_to_the_heuristic() {
    let (_, (gmail, _)) = CLIENTS[0];
    let wrapped = MARK.replace("this line", "this\n> line");
    let text = text("text/plain", &gmail.replace("MARK", &wrapped));
    assert_eq!(text.reply(Some(MARK)), "OWN");
}
