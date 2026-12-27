use std::borrow::Cow;

use mail_parser::MessagePart;

use crate::InboundMessage;

/// One leaf of the message's MIME tree.
#[derive(Debug, Clone, Copy)]
pub struct Part<'m> {
    inner: MessagePart<'m>,
}

/// How a part asks to be presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Inline,
    /// `attachment`, or a value RFC 2183 section 2.8 says to treat as one.
    Attachment,
}

impl InboundMessage<'_> {
    /// Every leaf part in document order, whatever its disposition; the message
    /// itself when it is not multipart.
    ///
    /// An attached message is one part holding its raw bytes, and so is a
    /// multipart with no usable boundary or nested past 63 levels. Past 10,000
    /// parts, the last holds the rest unread.
    pub fn parts(&self) -> impl Iterator<Item = Part<'_>> {
        self.inner
            .root()
            .parts()
            .filter(|part| !part.is_multipart())
            .map(|inner| Part { inner })
    }

    /// The parts that are not the message's own text or HTML body.
    pub fn attachments(&self) -> impl Iterator<Item = Part<'_>> {
        self.parts().filter(|part| {
            let inner = part.inner;
            !(inner.is_text() && (inner.in_text_body() || inner.in_html_body()))
        })
    }
}

impl<'m> Part<'m> {
    /// The lower-cased `type/subtype`. Missing or unreadable, it is
    /// `text/plain`, or `message/rfc822` within a `multipart/digest`.
    pub fn content_type(&self) -> String {
        content_type(&self.inner)
    }

    /// The `Content-Disposition` `filename`, else the `Content-Type` `name`, decoded.
    ///
    /// It is the sender's text: a path in it is not removed.
    pub fn file_name(&self) -> Option<&'m str> {
        let parameter = |value: Option<mail_parser::ContentType<'m>>, name| {
            value?.attribute(name).filter(|name| !name.is_empty())
        };
        parameter(self.inner.content_disposition(), "filename")
            .or_else(|| parameter(self.inner.content_type(), "name"))
    }

    pub fn disposition(&self) -> Option<Disposition> {
        self.inner.content_disposition().map(|value| {
            if value.is_inline() {
                Disposition::Inline
            } else {
                Disposition::Attachment
            }
        })
    }

    /// The content with its base64 or quoted-printable undone and nothing else
    /// changed: text keeps its own charset.
    pub fn bytes(&self) -> Cow<'m, [u8]> {
        self.inner.decoded()
    }
}

pub(crate) fn content_type(part: &MessagePart<'_>) -> String {
    let declared = part
        .content_type()
        .and_then(|value| Some(format!("{}/{}", value.ctype(), value.subtype()?)));
    declared.unwrap_or_else(|| {
        // RFC 2046 section 5.1.5.
        let in_digest = part
            .parent()
            .is_some_and(|parent| parent.is_content_type("multipart", "digest"));
        if in_digest {
            "message/rfc822"
        } else {
            "text/plain"
        }
        .to_owned()
    })
}
