use mail_parser::{Message, MessageParser};

use crate::InboundMessage;
use crate::automation::first_word;
use crate::headers::unfold;
use crate::part::content_type;

/// Whether a message reports on the delivery of another (RFC 3464).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bounce {
    NotABounce,
    /// A delivery-status report that names no recipient this crate can read.
    Unreadable {
        /// As [`BounceReport::original_message_id`].
        original_message_id: Option<String>,
    },
    Report(BounceReport),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BounceReport {
    /// At least one.
    pub recipients: Vec<Recipient>,
    /// The Message-ID of the message reported on, without its angle brackets,
    /// when the report returns it or its headers.
    pub original_message_id: Option<String>,
}

/// What a report says of one recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    /// The address the reporting server tried, without its address type.
    pub final_recipient: String,
    /// The address the sender gave, without its address type.
    pub original_recipient: Option<String>,
    pub action: Option<Action>,
    pub status: Option<Status>,
    /// The remote server's answer, its type included, such as `smtp; 550 No such user`.
    pub diagnostic_code: Option<String>,
}

/// RFC 3464 section 2.3.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Failed,
    Delayed,
    Delivered,
    Relayed,
    Expanded,
    /// Lower-cased.
    Other(String),
}

/// An enhanced status code, `class.subject.detail` (RFC 3463).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub class: u8,
    pub subject: u16,
    pub detail: u16,
}

impl Status {
    pub fn is_permanent(&self) -> bool {
        self.class == 5
    }

    pub fn is_temporary(&self) -> bool {
        self.class == 4
    }

    fn parse(value: &str) -> Option<Self> {
        let word = first_word(value)?;
        let mut numbers = word.split('.').map(|number| {
            let digits =
                (1..=3).contains(&number.len()) && number.bytes().all(|byte| byte.is_ascii_digit());
            digits.then(|| number.parse::<u16>().ok()).flatten()
        });
        let class @ (2 | 4 | 5) = numbers.next()?? else {
            return None;
        };
        let status = Self {
            class: class as u8,
            subject: numbers.next()??,
            detail: numbers.next()??,
        };
        numbers.next().is_none().then_some(status)
    }
}

impl InboundMessage<'_> {
    /// Judged from the message alone: a bounce in another form, such as prose
    /// from the null sender, is [`Bounce::NotABounce`].
    pub fn bounce(&self) -> Bounce {
        let root = self.inner.root_part();
        let is_report = root.is_content_type("multipart", "report")
            && root
                .content_type()
                .and_then(|value| value.attribute("report-type"))
                .is_some_and(|kind| kind.eq_ignore_ascii_case("delivery-status"));
        if !is_report {
            return Bounce::NotABounce;
        }
        let mut recipients = Vec::new();
        let mut original_message_id = None;
        for part in root.children() {
            match content_type(&part).as_str() {
                // RFC 6533 names the internationalised forms message/global-*.
                "message/delivery-status" | "message/global-delivery-status" => {
                    recipients.extend(blocks(&part.decoded()).filter_map(recipient));
                }
                "message/rfc822"
                | "text/rfc822-headers"
                | "message/global"
                | "message/global-headers"
                    if original_message_id.is_none() =>
                {
                    original_message_id = MessageParser::new()
                        .parse_headers(&part.decoded())
                        .and_then(|original| original.message_id().map(str::to_owned));
                }
                _ => {}
            }
        }
        if recipients.is_empty() {
            return Bounce::Unreadable {
                original_message_id,
            };
        }
        Bounce::Report(BounceReport {
            recipients,
            original_message_id,
        })
    }
}

/// The groups of fields between blank lines, whose syntax is a header's.
fn blocks(status: &[u8]) -> impl Iterator<Item = Message<'_>> {
    let parser = MessageParser::new();
    let mut rest = status;
    std::iter::from_fn(move || {
        while !rest.is_empty() {
            let mut end = 0;
            let mut next = rest.len();
            for line in rest.split_inclusive(|&byte| byte == b'\n') {
                if line.trim_ascii().is_empty() {
                    next = end + line.len();
                    break;
                }
                end += line.len();
            }
            let (block, after) = (&rest[..end], &rest[next..]);
            rest = after;
            if let Some(fields) = parser.parse_headers(block) {
                return Some(fields);
            }
        }
        None
    })
}

fn recipient(fields: Message<'_>) -> Option<Recipient> {
    let field = |name: &str| {
        let value = unfold(fields.headers().get(name)?.raw_value());
        (!value.is_empty()).then_some(value)
    };
    Some(Recipient {
        final_recipient: field("Final-Recipient").and_then(address)?,
        original_recipient: field("Original-Recipient").and_then(address),
        action: field("Action")
            .and_then(|value| first_word(&value))
            .map(|word| match word.as_str() {
                "failed" => Action::Failed,
                "delayed" => Action::Delayed,
                "delivered" => Action::Delivered,
                "relayed" => Action::Relayed,
                "expanded" => Action::Expanded,
                _ => Action::Other(word),
            }),
        status: field("Status").and_then(|value| Status::parse(&value)),
        diagnostic_code: field("Diagnostic-Code"),
    })
}

/// The address of `address-type; address`.
fn address(value: String) -> Option<String> {
    let address = value
        .split_once(';')
        .map_or(&*value, |(_, address)| address);
    let address = address.trim().trim_matches(['<', '>']);
    (!address.is_empty()).then(|| address.to_owned())
}
