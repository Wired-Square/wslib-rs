# Changelog

## 0.1.0

- `Mailer::from_url`: `smtp://` that never attempts TLS, `?tls=required`
  STARTTLS and `smtps://` implicit TLS, from a `Secret`. Opportunistic TLS is
  refused, and so are credentials in clear text to anything but loopback.
- `Mailer::send`: one connection a message, bounded by a connect and an
  exchange timeout, returning the server's reply and the `Message-ID`.
  `SendError` tells a 5xx refusal, a 4xx deferral and a transport failure
  apart, with lettre's error as its source.
- `Message::builder`: addresses, an envelope sender, text and HTML bodies,
  attachments and any header, with line breaks refused.
- `Mailbox`: a display name kept apart from its address, quoted or encoded as
  it needs; an empty name is the bare address. Strings still read as
  `Name <user@example.com>`.
- `tls`: rustls on the system's roots and the app's crypto provider.
