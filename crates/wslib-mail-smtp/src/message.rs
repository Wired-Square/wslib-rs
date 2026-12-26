use std::error::Error;
use std::fmt;
use std::str::FromStr;

use lettre::address::{Address, AddressError, Envelope};
use lettre::message::header::{ContentType, HeaderName, HeaderValue};
use lettre::message::{Attachment, MultiPart, SinglePart};

/// Headers the builder writes itself, refused through [`MessageBuilder::header`].
const BUILT_HEADERS: [&str; 9] = [
    "From",
    "To",
    "Cc",
    "Bcc",
    "Reply-To",
    "Subject",
    "Content-Type",
    "Content-Transfer-Encoding",
    "MIME-Version",
];

/// A message ready to send: its bytes, its envelope and its `Message-ID`.
#[derive(Debug, Clone)]
pub struct Message {
    pub(crate) inner: lettre::Message,
    message_id: String,
}

impl Message {
    pub fn builder() -> MessageBuilder {
        MessageBuilder::default()
    }

    /// The `Message-ID`, angle brackets included: the caller's, or one made from
    /// a random part and the `From` address's domain.
    pub fn message_id(&self) -> &str {
        &self.message_id
    }
}

/// An address, and the display name shown beside it.
///
/// A `&str` or `String` is read as `user@example.com` or `Name <user@example.com>`;
/// [`Mailbox::named`] takes a name as it is, quoted or encoded as it needs,
/// so a name from user data is never read as address syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox(Parts);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Parts {
    Written(String),
    Apart { name: String, address: String },
}

impl Mailbox {
    /// A bare address.
    pub fn new(address: impl Into<String>) -> Self {
        Self::named("", address)
    }

    /// An empty or whitespace-only name is the bare address.
    pub fn named(name: impl Into<String>, address: impl Into<String>) -> Self {
        Self(Parts::Apart {
            name: name.into(),
            address: address.into(),
        })
    }

    fn resolve(&self, field: &str) -> Result<lettre::message::Mailbox, MessageError> {
        let mut mailbox = match &self.0 {
            Parts::Written(written) => address(field, written)?,
            Parts::Apart {
                name,
                address: bare,
            } => lettre::message::Mailbox::new(
                Some(single_line(field, name)?.to_owned()),
                address(field, bare)?,
            ),
        };
        // lettre writes `Some("")` as an empty phrase before the address.
        if mailbox
            .name
            .as_deref()
            .is_some_and(|name| name.trim().is_empty())
        {
            mailbox.name = None;
        }
        Ok(mailbox)
    }
}

impl From<&str> for Mailbox {
    fn from(written: &str) -> Self {
        Self(Parts::Written(written.to_owned()))
    }
}

impl From<&String> for Mailbox {
    fn from(written: &String) -> Self {
        written.as_str().into()
    }
}

impl From<String> for Mailbox {
    fn from(written: String) -> Self {
        Self(Parts::Written(written))
    }
}

/// A message's parts, checked only by [`MessageBuilder::build`].
///
/// A line break in any address, name, header, subject or attachment name is
/// refused rather than encoded, since it is how untrusted input injects a header.
#[derive(Debug, Clone, Default)]
pub struct MessageBuilder {
    from: Option<Mailbox>,
    to: Vec<Mailbox>,
    cc: Vec<Mailbox>,
    bcc: Vec<Mailbox>,
    reply_to: Vec<Mailbox>,
    envelope_sender: Option<String>,
    subject: Option<String>,
    text: Option<String>,
    html: Option<String>,
    headers: Vec<(String, String)>,
    attachments: Vec<(String, String, Vec<u8>)>,
}

impl MessageBuilder {
    pub fn from(mut self, mailbox: impl Into<Mailbox>) -> Self {
        self.from = Some(mailbox.into());
        self
    }

    pub fn to(mut self, mailbox: impl Into<Mailbox>) -> Self {
        self.to.push(mailbox.into());
        self
    }

    pub fn cc(mut self, mailbox: impl Into<Mailbox>) -> Self {
        self.cc.push(mailbox.into());
        self
    }

    /// A recipient in the envelope alone: no `Bcc` header is written.
    pub fn bcc(mut self, mailbox: impl Into<Mailbox>) -> Self {
        self.bcc.push(mailbox.into());
        self
    }

    pub fn reply_to(mut self, mailbox: impl Into<Mailbox>) -> Self {
        self.reply_to.push(mailbox.into());
        self
    }

    /// The `MAIL FROM` address, where bounces go; the `From` address when unset.
    pub fn envelope_sender(mut self, address: impl Into<String>) -> Self {
        self.envelope_sender = Some(address.into());
        self
    }

    pub fn subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    pub fn text(mut self, body: impl Into<String>) -> Self {
        self.text = Some(body.into());
        self
    }

    /// An HTML alternative to the text body.
    pub fn html(mut self, body: impl Into<String>) -> Self {
        self.html = Some(body.into());
        self
    }

    /// Any header the builder does not write itself, such as `List-Unsubscribe`,
    /// `Message-ID` or `References`, each name once.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn attachment(
        mut self,
        filename: impl Into<String>,
        content_type: impl Into<String>,
        content: impl Into<Vec<u8>>,
    ) -> Self {
        self.attachments
            .push((filename.into(), content_type.into(), content.into()));
        self
    }

    pub fn build(self) -> Result<Message, MessageError> {
        let from = self
            .from
            .as_ref()
            .ok_or(MessageErrorKind::NoFrom)?
            .resolve("From")?;
        let text = self.text.ok_or(MessageErrorKind::NoText)?;
        let mut builder = lettre::Message::builder().from(from.clone());
        let mut recipients = Vec::new();
        for entry in &self.to {
            let to = entry.resolve("To")?;
            recipients.push(to.email.clone());
            builder = builder.to(to);
        }
        for entry in &self.cc {
            let cc = entry.resolve("Cc")?;
            recipients.push(cc.email.clone());
            builder = builder.cc(cc);
        }
        for entry in &self.bcc {
            recipients.push(entry.resolve("Bcc")?.email);
        }
        if recipients.is_empty() {
            return Err(MessageErrorKind::NoRecipient.into());
        }
        for entry in &self.reply_to {
            builder = builder.reply_to(entry.resolve("Reply-To")?);
        }
        let sender: Address = match &self.envelope_sender {
            Some(sender) => address("envelope sender", sender)?,
            None => from.email.clone(),
        };
        let envelope = Envelope::new(Some(sender), recipients)
            .map_err(|e| MessageError::caused(MessageErrorKind::Assembly, "envelope", e))?;
        builder = builder.envelope(envelope);
        if let Some(subject) = &self.subject {
            builder = builder.subject(single_line("Subject", subject)?);
        }

        let mut message_id = None;
        let mut named: Vec<String> = Vec::new();
        for (name, value) in self.headers {
            if named.iter().any(|seen| seen.eq_ignore_ascii_case(&name)) {
                return Err(MessageError::at(MessageErrorKind::RepeatedHeader, name));
            }
            let header = header_name(&name)?;
            single_line(&name, &value)?;
            if name.eq_ignore_ascii_case("Message-ID") {
                message_id = Some(value.clone());
            }
            builder = builder.raw_header(HeaderValue::new(header, value));
            named.push(name);
        }
        let message_id = match message_id {
            Some(id) => id,
            None => {
                let id = generated_message_id(from.email.domain());
                builder = builder.message_id(Some(id.clone()));
                id
            }
        };

        let body = match self.html {
            Some(html) => Part::Multi(MultiPart::alternative_plain_html(text, html)),
            None => Part::Single(SinglePart::plain(text)),
        };
        let body = if self.attachments.is_empty() {
            body
        } else {
            let mut mixed = body.into_mixed();
            for (filename, content_type, content) in self.attachments {
                single_line("attachment name", &filename)?;
                let content_type = ContentType::parse(single_line(&filename, &content_type)?)
                    .map_err(|e| {
                        MessageError::caused(MessageErrorKind::ContentType, &filename, e)
                    })?;
                mixed = mixed.singlepart(Attachment::new(filename).body(content, content_type));
            }
            Part::Multi(mixed)
        };
        let inner = match body {
            Part::Single(part) => builder.singlepart(part),
            Part::Multi(part) => builder.multipart(part),
        }
        .map_err(|e| MessageError::caused(MessageErrorKind::Assembly, "message", e))?;
        Ok(Message { inner, message_id })
    }
}

enum Part {
    Single(SinglePart),
    Multi(MultiPart),
}

impl Part {
    fn into_mixed(self) -> MultiPart {
        match self {
            Self::Single(part) => MultiPart::mixed().singlepart(part),
            Self::Multi(part) => MultiPart::mixed().multipart(part),
        }
    }
}

fn single_line<'a>(field: &str, value: &'a str) -> Result<&'a str, MessageError> {
    if value.contains(['\r', '\n']) {
        return Err(MessageError::at(MessageErrorKind::LineBreak, field));
    }
    Ok(value)
}

/// lettre's mailbox or a bare [`Address`].
fn address<T: FromStr<Err = AddressError>>(field: &str, value: &str) -> Result<T, MessageError> {
    single_line(field, value)?
        .parse()
        .map_err(|e| MessageError::caused(MessageErrorKind::Address, field, e))
}

fn header_name(name: &str) -> Result<HeaderName, MessageError> {
    if BUILT_HEADERS
        .iter()
        .any(|built| built.eq_ignore_ascii_case(name))
    {
        return Err(MessageError::at(MessageErrorKind::BuiltHeader, name));
    }
    HeaderName::new_from_ascii(name.to_owned())
        .map_err(|e| MessageError::caused(MessageErrorKind::HeaderName, name, e))
}

fn generated_message_id(domain: &str) -> String {
    let random: String = std::iter::repeat_with(fastrand::alphanumeric)
        .take(32)
        .collect();
    format!("<{random}@{domain}>")
}

/// What is wrong with a message's parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MessageErrorKind {
    NoFrom,
    NoRecipient,
    NoText,
    /// A CR or LF in an address, a header, the subject or an attachment's name or type.
    LineBreak,
    Address,
    HeaderName,
    /// A header the builder writes itself.
    BuiltHeader,
    RepeatedHeader,
    ContentType,
    Assembly,
}

/// A message that cannot be built, and the field at fault.
#[derive(Debug)]
pub struct MessageError {
    kind: MessageErrorKind,
    field: String,
    cause: Option<Box<dyn Error + Send + Sync>>,
}

impl MessageError {
    fn at(kind: MessageErrorKind, field: impl Into<String>) -> Self {
        Self {
            kind,
            field: field.into(),
            cause: None,
        }
    }

    fn caused(
        kind: MessageErrorKind,
        field: impl Into<String>,
        cause: impl Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            cause: Some(Box::new(cause)),
            ..Self::at(kind, field)
        }
    }

    pub fn kind(&self) -> MessageErrorKind {
        self.kind
    }

    /// The field at fault: `To`, a header's name, an attachment's name; empty
    /// for the message as a whole.
    pub fn field(&self) -> &str {
        &self.field
    }
}

impl From<MessageErrorKind> for MessageError {
    fn from(kind: MessageErrorKind) -> Self {
        Self::at(kind, "")
    }
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let field = &self.field;
        match self.kind {
            MessageErrorKind::NoFrom => f.write_str("the message has no From address"),
            MessageErrorKind::NoRecipient => f.write_str("the message has no recipient"),
            MessageErrorKind::NoText => f.write_str("the message has no text body"),
            MessageErrorKind::LineBreak => write!(f, "{field} holds a line break"),
            MessageErrorKind::Address => write!(f, "{field} is not an email address"),
            MessageErrorKind::HeaderName => write!(f, "{field} is not a header name"),
            MessageErrorKind::BuiltHeader => {
                write!(
                    f,
                    "{field} is written by the message builder, not as a header"
                )
            }
            MessageErrorKind::RepeatedHeader => write!(f, "the {field} header is given twice"),
            MessageErrorKind::ContentType => write!(f, "{field}'s content type does not parse"),
            MessageErrorKind::Assembly => write!(f, "the {field} could not be assembled"),
        }
    }
}

impl Error for MessageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.cause
            .as_deref()
            .map(|cause| cause as &(dyn Error + 'static))
    }
}
