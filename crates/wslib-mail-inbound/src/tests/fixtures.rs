//! Messages written for these tests, on RFC 2606 domains.

pub const PLAIN: &str = "\
From: =?utf-8?q?J=C3=BCrgen_Example?= <Jurgen@Example.com>\r
To: Team: ann@example.org, Bob <bob@example.org>;, carol@example.net\r
Cc: \"Doe, Dan\" <dan@example.net>\r
Subject: =?utf-8?b?UsOpdW5pb24=?= on\r
 Monday\r
Date: Mon, 1 Dec 2025 10:02:03 +1030\r
Message-ID: <one@example.com>\r
In-Reply-To: <zero@example.org>\r
References: <root@example.org>\r
 <zero@example.org>\r
X-App-Loop: first\r
X-App-Loop: second\r
\r
See you there.\r
";

pub const HTML_ONLY: &str = "\
From: ann@example.com\r
Content-Type: text/html; charset=utf-8\r
\r
<html><head><title>x</title></head><body><p>Fine by me &amp; Bob.</p>\
<div>--&nbsp;<br>Ann</div></body></html>\r
";

pub const HTML_REPLY: &str = "\
From: ann@example.com\r
Content-Type: text/html; charset=utf-8\r
\r
<div>Yes please.</div><div>-- <br>Ann</div>\
<div>On Mon, 1 Dec 2025 at 10:02, Bob &lt;bob@example.org&gt; wrote:<br></div>\
<blockquote>Shall I?</blockquote>\r
";

pub const ALTERNATIVE: &str = "\
From: ann@example.com\r
Content-Type: multipart/alternative; boundary=alt\r
\r
--alt\r
Content-Type: text/plain; charset=iso-8859-1\r
Content-Transfer-Encoding: quoted-printable\r
\r
Caf=E9 at noon.\r
--alt\r
Content-Type: text/html\r
\r
<p>Caf&eacute; at noon.</p>\r
--alt--\r
";

pub const ATTACHMENTS: &str = "\
From: ann@example.com\r
Content-Type: multipart/mixed; boundary=mix\r
\r
--mix\r
Content-Type: text/plain\r
\r
Before.\r
--mix\r
Content-Type: Application/PDF; name=\"ignored.pdf\"\r
Content-Disposition: attachment; filename*=utf-8''r%C3%A9sum%C3%A9.pdf\r
Content-Transfer-Encoding: base64\r
\r
JVBERi0xLjQK\r
--mix\r
Content-Type: application/octet-stream; name=\"report.xml.gz\"\r
Content-Transfer-Encoding: base64\r
\r
H4sIAAAA\r
--mix\r
Content-Type: image/png; name=\"=?utf-8?q?caf=C3=A9.png?=\"\r
Content-Disposition: inline\r
\r
png\r
--mix\r
Content-Disposition: attachment; filename=latin.txt\r
Content-Type: text/plain; charset=iso-8859-1\r
Content-Transfer-Encoding: quoted-printable\r
\r
caf=E9\r
--mix\r
Content-Type: application/zip\r
Content-Disposition: x-unknown\r
\r
zip\r
--mix\r
Content-Type: text/plain\r
\r
After.\r
--mix--\r
";

pub const GZIP_BODY: &str = "\
From: reports@example.net\r
Content-Type: application/gzip\r
Content-Transfer-Encoding: base64\r
Content-Disposition: attachment; filename=\"example.com!1!2.xml.gz\"\r
\r
H4sIAAAA\r
";

pub const FILE_NAME_ONLY: &str = "\
From: reports@example.net\r
Content-Disposition: attachment; filename=report.xml\r
\r
<feedback/>\r
";

pub const INNER: &str = "\
From: carol@example.net\r
Subject: Inner\r
Content-Type: multipart/mixed; boundary=inner\r
\r
--inner\r
Content-Type: application/zip; name=inner.zip\r
\r
zip\r
--inner--";

pub const DIGEST: &str = "\
From: list@example.net\r
Content-Type: multipart/digest; boundary=dig\r
\r
--dig\r
\r
From: carol@example.net\r
\r
One.\r
--dig--\r
";

pub const LIST_POST: &str = "\
From: ann@example.com\r
List-Id: Pump talk <pumps.example.net>\r
Precedence: list\r
\r
Hello, all.\r
";

pub const VACATION: &str = "\
From: ann@example.com\r
Auto-Submitted: Auto-Replied (vacation); owner=ann\r
X-Auto-Response-Suppress: DR, OOF,\r
 AutoReply\r
Precedence: bulk\r
\r
Away until Monday.\r
";

pub const AUTHENTICATED: &str = "\
Authentication-Results: MX.example.org 1; spf=softfail (a \\) (nested) comment)\r
 smtp.mailfrom=bounce@mail.example.com smtp.helo=out.example.com;\r
\tdkim=pass reason=\"good; signature\" header.d=example.com header.i=@example.com header.b=ab=cd;\r
 dkim=permerror header . d = other.example;\r
 iprev=pass policy.iprev=192.0.2.1;\r
 DMARC/1=Pass (p=REJECT) header.from=Example.COM\r
Authentication-Results: mx.attacker.example; dmarc=fail header.from=example.com\r
From: Ann <ann@example.com>\r
\r
Hello.\r
";

pub const FAILED: &str = "\
From: MAILER-DAEMON@mx.example.net\r
Auto-Submitted: auto-replied\r
Content-Type: multipart/report; report-type=delivery-status; boundary=dsn\r
\r
--dsn\r
\r
Your message could not be delivered.\r
--dsn\r
Content-Type: message/delivery-status\r
\r
Reporting-MTA: dns; mx.example.net\r
Arrival-Date: Mon, 1 Dec 2025 10:00:00 +0000\r
\r
Original-Recipient: rfc822;Bob@example.org\r
Final-Recipient: RFC822; bob@mail.example.org\r
Action: failed\r
Status: 5.1.1 (bad mailbox)\r
Diagnostic-Code: smtp; 550 5.1.1\r
 No such user\r
\r
\r
Final-Recipient: rfc822; <carol@example.net>\r
Action: Delayed\r
Status: 4.4.7\r
\r
--dsn\r
Content-Type: message/rfc822\r
\r
From: app@example.com\r
Message-ID: <sent@example.com>\r
\r
Hello.\r
--dsn--\r
";

pub const DELAYED: &str = "\
From: MAILER-DAEMON@mx.example.net\r
Content-Type: multipart/report; report-type=\"Delivery-Status\"; boundary=dsn\r
\r
--dsn\r
Content-Type: text/plain\r
\r
Still trying.\r
--dsn\r
Content-Type: message/delivery-status\r
Content-Transfer-Encoding: base64\r
\r
UmVwb3J0aW5nLU1UQTogZG5zOyBteC5leGFtcGxlLm5ldAoKRmluYWwtUmVjaXBpZW50OiByZmM4\r
MjI7IGJvYkBleGFtcGxlLm9yZwpBY3Rpb246IGRlbGF5ZWQKU3RhdHVzOiA0LjIuMgo=\r
--dsn\r
Content-Type: text/rfc822-headers\r
\r
Subject: Hello\r
Message-ID: <later@example.com>\r
--dsn--\r
";

pub const NO_MACHINE_PART: &str = "\
From: MAILER-DAEMON@mx.example.net\r
Content-Type: multipart/report; report-type=delivery-status; boundary=dsn\r
\r
--dsn\r
Content-Type: text/plain\r
\r
bob@example.org does not exist.\r
--dsn--\r
";

pub const DELIVERED: &str = "\
Delivered-To: Reply+42@Example.org\r
X-Original-To: other@example.org\r
Received: from a.example by b.example with LMTP id 1; Mon, 1 Dec 2025 10:00:02 +0000\r
Received: from c.example (c.example [192.0.2.1])\r
\tby a.example (envelope-from <ann@example.com>) with ESMTPS id 2\r
\tfor <Hop@Example.org>; Mon, 1 Dec 2025 10:00:01 +0000\r
Received: from d.example by c.example for first@example.org; Mon, 1 Dec 2025 10:00:00 +0000\r
To: list@example.net\r
\r
Hello.\r
";

pub const REPLY: &str = "\
From: ann@example.com\r
\r
Yes, on Monday.\r
\r
Ann\r
\r
On Mon, 1 Dec 2025 at 10:02, A Rather Long Name\r
<bob@example.org> wrote:\r
\r
> ##- Reply above this line -##\r
> Shall I?\r
>> Older\r
";

pub const ALL: &[&str] = &[
    PLAIN,
    HTML_ONLY,
    HTML_REPLY,
    ALTERNATIVE,
    ATTACHMENTS,
    GZIP_BODY,
    FILE_NAME_ONLY,
    INNER,
    DIGEST,
    LIST_POST,
    VACATION,
    AUTHENTICATED,
    FAILED,
    DELAYED,
    NO_MACHINE_PART,
    DELIVERED,
    REPLY,
];
