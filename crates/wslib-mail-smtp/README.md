# wslib-mail-smtp

SMTP submission on tokio: build a message, hand it to the server a URL names,
and say what the server answered. On lettre, whose types stay out of the API.

```rust
let mailer = wslib_mail_smtp::Mailer::from_url(&url)?; // a wslib_secret::Secret
let message = wslib_mail_smtp::Message::builder()
    .from("Pump House <noreply@example.com>")
    .to(Mailbox::named(&group_name, &address))   // the caller's input: line breaks refused
    .envelope_sender("bounces@example.com")
    .subject("Your sign-in link")
    .text(&text)
    .html(&html)
    .header("List-Unsubscribe", "<https://example.com/unsubscribe>")
    .build()?;
match mailer.send(&message).await {
    Ok(sent) => { /* sent.message_id, sent.reply.code and sent.reply.text */ }
    Err(e) if e.failure() == Failure::Deferred => { /* 4xx: try again later */ }
    Err(e) => { /* Refused (5xx) or Transport; e.reply() when the server answered */ }
}
```

## What's here

- **`Mailer::from_url`** reads one of three forms, and offers no mode that
  falls back to clear text when STARTTLS is stripped:
  - `smtp://host[:port]`: clear text, port 25, and **STARTTLS never attempted**,
    even when offered. Credentials (`smtp://user:password@…`) only to a
    loopback address literal such as `127.0.0.1` or `[::1]`.
  - `smtp://user:password@host[:port]?tls=required`: STARTTLS before
    anything else, port 587. A server that doesn't offer it gets nothing.
  - `smtps://user:password@host[:port]`: TLS from the first byte, port 465.

  These are lettre's own forms; its `tls=opportunistic` is refused. A path
  (`smtp://host/app.example.com`) is the `EHLO` name. User and password are
  percent-decoded. Every refusal is a typed `ConfigError` when the mailer is
  built, and none prints the URL.
- **`Mailer::connect_timeout`** (15 s) bounds dialling, the greeting, `EHLO`,
  TLS and sign-in; **`exchange_timeout`** (60 s) bounds `MAIL FROM` to the
  reply to the message's end. Each `send` uses a connection of its own.
- **`Mailbox`**: `Mailbox::named(name, address)` keeps a display name apart
  from its address, so a name from user data (commas, quotes, angle brackets)
  is never read as address syntax; lettre quotes it, escapes it or encodes it
  (RFC 2047) as it needs. An empty or whitespace-only name is the bare address.
  `Mailbox::new(address)` is a bare address, and a `&str` or `String` is read
  as `user@example.com` or `Name <user@example.com>`.
- **`Message::builder()`**: from, to, cc, bcc (envelope only, no header),
  reply-to (each a `Mailbox`), subject, a text body, an HTML alternative, attachments, any other
  header by name, and an envelope sender apart from `From`. A CR or LF in any
  address, display name, header, subject or attachment name is refused. A `Message-ID` given
  as a header is kept; otherwise one is made on the `From` domain.
- **`Mailer::send`** returns `Sent`: the server's reply and the `Message-ID`.
  `SendError::failure()` is `Refused` (5xx), `Deferred` (4xx) or `Transport`
  (connect, TLS, timeout, I/O, a reply out of protocol), with the reply as
  `reply()`, `is_timeout()`, and lettre's error or tokio's `Elapsed` as
  `source()`.
- **Features:** `tls`, off by default, is STARTTLS and implicit TLS on rustls,
  verified against the system's roots. It enables no crypto provider: install
  one as rustls's process default before building a TLS mailer, or
  `from_url` refuses with `NoCryptoProvider`.

## What isn't

A queue, retries or a spool; DKIM signing (the relay's); a connection pool;
templates; inbound mail and bounces.
