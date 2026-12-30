//! Delivery reports as the common mail servers lay them out.

use super::{parse, report};
use crate::{Action, Bounce};

const POSTFIX: &str = "\
From: MAILER-DAEMON@mx.example.org (Mail Delivery System)
Auto-Submitted: auto-replied
Content-Type: multipart/report; report-type=delivery-status;
\tboundary=\"4dKx.1764543723/mx.example.org\"

This is a MIME-encapsulated message.

--4dKx.1764543723/mx.example.org
Content-Description: Notification
Content-Type: text/plain; charset=us-ascii

<bob@example.com>: host mail.example.com[192.0.2.1] said: 550 5.1.1 User unknown

--4dKx.1764543723/mx.example.org
Content-Description: Delivery report
Content-Type: message/delivery-status

Reporting-MTA: dns; mx.example.org
X-Postfix-Sender: rfc822; app@example.org

Final-Recipient: rfc822; bob@example.com
Original-Recipient: rfc822;bob@example.com
Action: failed
Status: 5.1.1
Remote-MTA: dns; mail.example.com
Diagnostic-Code: smtp; 550 5.1.1 <bob@example.com>: Recipient address
    rejected: User unknown

--4dKx.1764543723/mx.example.org
Content-Description: Undelivered Message Headers
Content-Type: text/rfc822-headers

From: app@example.org
Message-ID: <sent@example.org>

--4dKx.1764543723/mx.example.org--
";

const GMAIL: &str = "\
From: Mail Delivery Subsystem <mailer-daemon@example.net>
Content-Type: multipart/report; boundary=\"a1\"; report-type=delivery-status

--a1
Content-Type: multipart/related; boundary=\"a2\"

--a2
Content-Type: multipart/alternative; boundary=\"a3\"

--a3
Content-Type: text/plain; charset=\"UTF-8\"

** Address not found **

--a3
Content-Type: text/html; charset=\"UTF-8\"

<h2>Address not found</h2>
--a3--
--a2
Content-Type: image/png; name=\"icon.png\"
Content-Transfer-Encoding: base64

iVBORw0KGgo=
--a2--
--a1
Content-Type: message/delivery-status

Reporting-MTA: dns; example.net
X-Original-Message-ID: <sent@example.org>

Final-Recipient: rfc822; bob@example.com
Action: failed
Status: 5.1.1
Remote-MTA: dns; mail.example.com. (192.0.2.1, the server for the domain example.com.)
Diagnostic-Code: smtp; 550-5.1.1 The email account does not exist.
 550 5.1.1 NoSuchUser

--a1
Content-Type: message/rfc822

From: app@example.org
Message-ID: <sent@example.org>

Hello.
--a1--
";

const EXCHANGE: &str = "\
From: <postmaster@example.net>
Content-Type: multipart/report; report-type=delivery-status;
\tboundary=\"_1f2e-3d4c_\"
Message-ID: <report@example.net>
In-Reply-To: <sent@example.org>

--_1f2e-3d4c_
Content-Type: multipart/alternative; differences=Content-Type;
\tboundary=\"_5a6b_\"

--_5a6b_
Content-Type: text/plain; charset=\"us-ascii\"

Your message to bob@example.com couldn't be delivered.
--_5a6b_--

--_1f2e-3d4c_
Content-Type: message/delivery-status

Reporting-MTA: dns;mx.example.net

Final-Recipient: rfc822;bob@example.com
Action: failed
Status: 5.1.10
Diagnostic-Code: smtp;550 5.1.10 RESOLVER.ADR.RecipientNotFound; Recipient bob@example.com not found

--_1f2e-3d4c_
Content-Type: message/rfc822

From: app@example.org
Message-ID: <sent@example.org>

Hello.
--_1f2e-3d4c_--
";

#[test]
fn each_servers_report_is_read_with_either_line_ending() {
    for (server, raw, detail, diagnosis) in [
        (
            "Postfix",
            POSTFIX,
            1,
            "Recipient address    rejected: User unknown",
        ),
        ("Gmail", GMAIL, 1, "does not exist. 550 5.1.1 NoSuchUser"),
        (
            "Exchange",
            EXCHANGE,
            10,
            "RecipientNotFound; Recipient bob@example.com not found",
        ),
    ] {
        let read = report(raw);
        assert_eq!(report(&raw.replace('\n', "\r\n")), read, "{server}");
        assert_eq!(
            read.original_message_id.as_deref(),
            Some("sent@example.org"),
            "{server}"
        );
        let [bob] = &read.recipients[..] else {
            panic!("{server}: {read:?}");
        };
        assert_eq!(bob.final_recipient, "bob@example.com", "{server}");
        assert_eq!(bob.action, Some(Action::Failed), "{server}");
        assert_eq!(bob.status.unwrap().detail, detail, "{server}");
        let code = bob.diagnostic_code.as_deref().unwrap();
        assert!(code.ends_with(diagnosis), "{server}: {code}");
    }
}

#[test]
fn a_success_notice_is_a_report_that_says_delivered() {
    let raw = POSTFIX
        .replace("Action: failed", "Action: delivered")
        .replace("Status: 5.1.1", "Status: 2.0.0");
    let bob = &report(&raw).recipients[0];
    assert_eq!(bob.action, Some(Action::Delivered));
    let status = bob.status.unwrap();
    assert!(!status.is_permanent() && !status.is_temporary());
}

#[test]
fn a_report_that_returns_no_message_id_still_names_its_recipient() {
    let report = report(&POSTFIX.replace("Message-ID: <sent@example.org>\n", ""));
    assert_eq!(report.original_message_id, None);
    assert_eq!(report.recipients[0].final_recipient, "bob@example.com");
}

#[test]
fn mail_about_a_bounce_is_no_bounce() {
    let forwarded = format!(
        "Content-Type: multipart/mixed; boundary=fwd\n\n\
         --fwd\n\nWhat is this?\n--fwd\nContent-Type: message/rfc822\n\n{POSTFIX}\n--fwd--\n"
    );
    for raw in [
        forwarded.as_str(),
        "Subject: Re: Undelivered Mail\n\nIt said:\n\nFinal-Recipient: rfc822; bob@example.com\n\
         Action: failed\n",
        "From: MAILER-DAEMON@example.net\nSubject: failure notice\n\n\
         <bob@example.com>:\nno mailbox here\n",
    ] {
        assert_eq!(parse(raw).bounce(), Bounce::NotABounce, "{raw}");
    }
    assert_eq!(
        parse(&forwarded).text().unwrap().reply(None),
        "What is this?"
    );
}
