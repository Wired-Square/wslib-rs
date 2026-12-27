# wslib-mail-inbound

One received message's raw bytes in, typed facts out: its headers, the reply's
own text, its parts, whether a machine sent it, what the receiving server said
of its authentication, and a bounce report read. Sync, with no I/O: the caller
brings the bytes. On mail-parser, whose types stay out of the API.

```rust
let message = InboundMessage::parse(&raw, 25 * 1024 * 1024)?; // TooLarge, NotAMessage

match message.bounce() {
    Bounce::Report(report) => { /* recipients' action and status, original_message_id */ }
    Bounce::Unreadable { original_message_id } => { /* a delivery report naming no recipient */ }
    Bounce::NotABounce if message.automation().is_automated() => { /* don't answer it */ }
    Bounce::NotABounce => {
        let Some(sender) = message.dmarc_sender("mx.example.org") else {
            return Ok(()); // the From address is not proven
        };
        let thread = message.delivered_to();
        let text = message.text();
        let reply = text.as_ref().map(|text| text.reply(Some("##- Reply above this line -##")));
        for file in message.attachments() { /* file_name(), content_type(), bytes() */ }
    }
}
```

## What's here

- **Headers**: From, To and Cc with groups flattened, Subject, Date as unix
  seconds and a UTC offset, Message-ID, In-Reply-To and References, and any
  header's values by name. Fields past the parser's limit (1 MiB of a header
  block, 65,536 in a message) are not seen. Ids come **without angle brackets**;
  an id kept from an outbound message may have them.
- **`text()`**: the text part, or its HTML converted when there is none, and
  which of the two. `Text::whole` is all of it; `Text::reply` is the sender's
  own words.
- **`parts()`** lists every leaf in document order, with its bytes decoded from
  base64 or quoted-printable and otherwise untouched. `attachments()` leaves out
  the body. An attached message is one part, its bytes for the caller to parse
  again: how deep to go is the caller's choice.
- **`automation()`**: `Auto-Submitted`, `Precedence`, `List-Id` and
  `X-Auto-Response-Suppress`, and one predicate over them. A loop of the app's
  own mail is the app's to spot, from a header it stamps.
- **`authentication(id)`**: the DMARC, DKIM and SPF verdicts of the server that
  calls itself `id` (RFC 8601), and **`dmarc_sender(id)`**, the one From
  mailbox when DMARC passes for its domain.
- **`bounce()`**: a delivery status report (RFC 3464). One in any other form is
  `NotABounce`; the envelope sender is the caller's to check. One that names no
  recipient is `Unreadable`, with the original Message-ID if it returned one.
- **`delivered_to()`**: `Delivered-To`, then `X-Original-To`, then a `Received`
  header's `for` clause, never `To`. `header_address(name)` and
  `received_for()` are its pieces, for a provider with a header of its own. All
  three are lower-cased; `from()`, `to()` and `cc()` are as written.
- **Features:** `multibyte-charsets`, off by default, adds Shift_JIS, EUC-JP,
  ISO-2022-JP, EUC-KR, Big5, GBK and GB18030, through encoding_rs. Without it,
  text in them is read as UTF-8, with U+FFFD for what does not fit. UTF-8,
  UTF-16, UTF-7 and most single-byte charsets need no feature.

## Security

- **The receiving server must remove inbound `Authentication-Results` headers
  that claim its id** (RFC 8601 section 5). A sender can write that header too,
  and nothing in the message tells the two apart. `dmarc_sender` is `None` when
  verdicts disagree, but that does not help a server that adds none. Act on the
  mailbox it returns, not on `from()`.
- **The size limit is checked before parsing**, and the parser's memory grows
  with the input, so set it to what the caller can hold.
- **The reply cut is a heuristic** over English quoting styles: it can keep a
  quote or lose a line. Keep `Text::whole` beside it. A marker line in the
  outbound mail is the reliable route: keep it short, since a client may wrap it.
  Above it, only the end is tidied: quoted lines, one quote heading such as
  `On … wrote:`, and a signature within the last ten lines. A sender's own last
  line shaped like such a heading is lost.
- **File names, content types and addresses are the sender's words.** A file
  name may hold a path.

## What isn't

Fetching or receiving mail, storage, HTML clean-up, decompression, checking a
DKIM signature or DMARC itself, and bounces in prose.
