# Changelog

## 0.1.0

- `InboundMessage::parse`: raw bytes under a caller's size limit, refused as
  `TooLarge` or `NotAMessage`.
- Headers: From, To, Cc, Subject, Date, Message-ID, In-Reply-To, References,
  and any header's values by name.
- `text`: the text body or its HTML converted, and `Text::reply` without the
  quoted message and signature, or cut at a caller's marker.
- `parts` and `attachments`: file name, content type, disposition and decoded
  bytes. An attached message is one part.
- `automation`: the headers a machine sets, and whether to answer.
- `authentication` and `dmarc_passes`: one server's Authentication-Results.
- `bounce`: a delivery status report's recipients and original Message-ID.
- `delivered_to`, with `header_address` and `received_for` as its pieces.
- `multibyte-charsets`: the East Asian charsets, through encoding_rs.
