use mail_parser::{Address, AddressList, DateTime, Header, HeaderForm, HeaderName, TextList};

use crate::InboundMessage;

/// An address and its display name, decoded, as the message gives them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    pub name: Option<String>,
    pub address: String,
}

impl Mailbox {
    pub(crate) fn read(mailbox: mail_parser::Mailbox<'_>) -> Option<Self> {
        Some(Self {
            name: mailbox.name().map(str::to_owned),
            address: mailbox.address()?.to_owned(),
        })
    }
}

/// When a message says it was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Date {
    pub unix_seconds: i64,
    /// Seconds east of UTC.
    pub utc_offset: i32,
}

impl InboundMessage<'_> {
    /// Every From address, across every From header, groups flattened.
    pub fn from(&self) -> Vec<Mailbox> {
        mailboxes(self.inner.all_from())
    }

    /// Every To address, groups flattened.
    pub fn to(&self) -> Vec<Mailbox> {
        mailboxes(self.inner.all_to())
    }

    /// Every Cc address, groups flattened.
    pub fn cc(&self) -> Vec<Mailbox> {
        mailboxes(self.inner.all_cc())
    }

    /// The Message-ID, without its angle brackets.
    pub fn message_id(&self) -> Option<&str> {
        self.inner.message_id()
    }

    /// The In-Reply-To ids, without their angle brackets.
    pub fn in_reply_to(&self) -> Vec<&str> {
        ids(self.inner.in_reply_to())
    }

    /// The References ids, oldest first, without their angle brackets.
    pub fn references(&self) -> Vec<&str> {
        ids(self.inner.references())
    }

    /// The Subject, decoded.
    pub fn subject(&self) -> Option<&str> {
        self.inner.subject()
    }

    /// The Date header, `None` when it is missing or not a date.
    pub fn date(&self) -> Option<Date> {
        let date = self.inner.date()?;
        // RFC 5322 section 3.3 allows second 60, which `is_valid` refuses.
        let in_range = date.second <= 60 && DateTime { second: 0, ..date }.is_valid();
        in_range.then(|| {
            let unix_seconds = date.to_timestamp();
            Date {
                unix_seconds,
                utc_offset: (date.to_timestamp_local() - unix_seconds) as i32,
            }
        })
    }

    /// Every value of the headers named `name`, in order, unfolded and trimmed but not decoded.
    ///
    /// Header fields past the parser's limit, 1 MiB of a header block or 65,536
    /// in a message, are not seen here or by any other accessor.
    pub fn header_values(&self, name: &str) -> Vec<String> {
        self.named(name)
            .map(|header| unfold(header.raw_value()))
            .collect()
    }

    /// The first address in the headers named `name`, lower-cased, groups skipped.
    ///
    /// [`InboundMessage::from`], `to` and `cc` keep an address's case as written.
    /// `None` when there is no such header or none holds an address, so callers can chain.
    pub fn header_address(&self, name: &str) -> Option<String> {
        self.named(name).find_map(|header| {
            let parsed = header.parse_as(HeaderForm::Addresses);
            parsed.value().as_address()?.iter().find_map(|item| {
                let Address::Mailbox(mailbox) = item else {
                    return None;
                };
                mailbox.address().and_then(delivery_address)
            })
        })
    }

    /// The first address in a Received header's `for` clause, lower-cased, newest hop first.
    pub fn received_for(&self) -> Option<String> {
        self.inner
            .all_received()
            .find_map(|received| delivery_address(received.for_()?))
    }

    /// The address the message was delivered to: `Delivered-To`, then
    /// `X-Original-To`, then [`InboundMessage::received_for`]; never `To`.
    ///
    /// Lower-cased, where [`InboundMessage::from`], `to` and `cc` are as written.
    pub fn delivered_to(&self) -> Option<String> {
        self.header_address("Delivered-To")
            .or_else(|| self.header_address("X-Original-To"))
            .or_else(|| self.received_for())
    }

    pub(crate) fn named<'m>(&'m self, name: &'m str) -> impl Iterator<Item = Header<'m>> {
        self.inner.headers().all(HeaderName::Other(name.into()))
    }
}

fn mailboxes<'m>(lists: impl Iterator<Item = AddressList<'m>>) -> Vec<Mailbox> {
    lists
        .flat_map(|list| list.mailboxes())
        .filter_map(Mailbox::read)
        .collect()
}

fn ids(list: Option<TextList<'_>>) -> Vec<&str> {
    list.map_or_else(Vec::new, |list| list.iter().collect())
}

fn delivery_address(address: &str) -> Option<String> {
    domain_of(address).map(|_| address.to_ascii_lowercase())
}

/// The domain of `local@domain`. mail-parser joins `<a@b> <c@d>` into one
/// address and keeps the words before a bare one, so both are refused.
pub(crate) fn domain_of(address: &str) -> Option<&str> {
    let (local, domain) = address.split_once('@')?;
    let whole = !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !address.contains(char::is_whitespace);
    whole.then_some(domain)
}

pub(crate) fn unfold(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .replace(['\r', '\n'], "")
        .trim()
        .to_owned()
}
