use mail_parser::{HeaderName, PartFlags};

use crate::headers::domain_of;
use crate::{InboundMessage, Mailbox};

/// One result in an Authentication-Results header (RFC 8601 section 2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthVerdict {
    pub method: AuthMethod,
    pub result: AuthResult,
    properties: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    Dmarc,
    Dkim,
    Spf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthResult {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    None,
    Policy,
    TempError,
    PermError,
    /// Lower-cased.
    Other(String),
}

impl AuthVerdict {
    /// The domain judged: `header.from`, `header.d` or `smtp.mailfrom`, the
    /// last without its local part.
    pub fn domain(&self) -> Option<&str> {
        let value = self.property(match self.method {
            AuthMethod::Dmarc => "header.from",
            AuthMethod::Dkim => "header.d",
            AuthMethod::Spf => "smtp.mailfrom",
        })?;
        Some(value.rsplit_once('@').map_or(value, |(_, domain)| domain))
    }

    /// A property by its name, such as `smtp.helo` or `header.i`.
    pub fn property(&self, name: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

impl InboundMessage<'_> {
    /// The DMARC, DKIM and SPF verdicts of the server that calls itself
    /// `authserv_id`, in header order; other servers' headers are ignored.
    ///
    /// They are only as good as the receiving server's removal of inbound
    /// headers that claim its id (RFC 8601 section 5).
    pub fn authentication(&self, authserv_id: &str) -> Vec<AuthVerdict> {
        self.header_values("Authentication-Results")
            .iter()
            .filter_map(|value| verdicts(value, authserv_id))
            .flatten()
            .collect()
    }

    /// The one From mailbox, when `authserv_id` says DMARC passes for its domain.
    ///
    /// `None` when there are several From addresses, or when any DMARC verdict
    /// of the same server disagrees.
    pub fn dmarc_sender(&self, authserv_id: &str) -> Option<Mailbox> {
        let headers = self.inner.headers();
        let root = self.inner.root_part();
        // Past the parser's header limit, a second From header may have been skipped.
        if headers.all(HeaderName::From).count() != 1
            || root.flags().contains(PartFlags::HEADER_LIMIT)
        {
            return None;
        }
        let mut senders = headers.all_from().flat_map(|list| list.mailboxes());
        let (Some(sender), None) = (senders.next(), senders.next()) else {
            return None;
        };
        let sender = Mailbox::read(sender)?;
        let from = domain_of(&sender.address)?;
        let mut dmarc = self
            .authentication(authserv_id)
            .into_iter()
            .filter(|verdict| verdict.method == AuthMethod::Dmarc)
            .peekable();
        dmarc.peek()?;
        dmarc
            .all(|verdict| {
                verdict.result == AuthResult::Pass
                    && verdict
                        .domain()
                        .is_some_and(|domain| domain.eq_ignore_ascii_case(from))
            })
            .then_some(sender)
    }
}

#[derive(Debug, PartialEq)]
enum Token {
    /// A word, its quoted strings unquoted.
    Word(String),
    Equals,
    Semicolon,
}

/// The header's tokens without its comments, up to any comment or quoted string left open.
fn tokens(value: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        let separator = match c {
            '"' => {
                let Some(quoted) = quoted_string(&mut chars) else {
                    return tokens;
                };
                word.get_or_insert_default().push_str(&quoted);
                continue;
            }
            '(' => {
                if !skip_comment(&mut chars) {
                    tokens.extend(word.map(Token::Word));
                    return tokens;
                }
                None
            }
            '=' => Some(Token::Equals),
            ';' => Some(Token::Semicolon),
            c if c.is_whitespace() => None,
            c => {
                word.get_or_insert_default().push(c);
                continue;
            }
        };
        tokens.extend(word.take().map(Token::Word));
        tokens.extend(separator);
    }
    tokens.extend(word.map(Token::Word));
    tokens
}

fn quoted_string(chars: &mut std::str::Chars<'_>) -> Option<String> {
    let mut text = String::new();
    loop {
        match chars.next()? {
            '"' => return Some(text),
            '\\' => text.push(chars.next()?),
            c => text.push(c),
        }
    }
}

fn skip_comment(chars: &mut std::str::Chars<'_>) -> bool {
    let mut depth = 1usize;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return true;
        }
    }
    false
}

/// The verdicts of one header value, `None` when another server wrote it.
fn verdicts(value: &str, authserv_id: &str) -> Option<Vec<AuthVerdict>> {
    let tokens = tokens(value);
    let mut sections = tokens.split(|token| *token == Token::Semicolon);
    let head = sections.next()?;
    // Some servers leave their id out and start at the first result.
    let [Token::Word(id), version @ ..] = head else {
        return None;
    };
    if version.contains(&Token::Equals) || !id.eq_ignore_ascii_case(authserv_id) {
        return None;
    }
    Some(sections.filter_map(verdict).collect())
}

fn verdict(section: &[Token]) -> Option<AuthVerdict> {
    let mut pairs = pairs(section).into_iter();
    let (method, result) = pairs.next()?;
    let method = method.split('/').next().unwrap_or_default();
    let method = match method.to_ascii_lowercase().as_str() {
        "dmarc" => AuthMethod::Dmarc,
        "dkim" => AuthMethod::Dkim,
        "spf" => AuthMethod::Spf,
        _ => return None,
    };
    let result = result.to_ascii_lowercase();
    let result = match result.as_str() {
        "pass" => AuthResult::Pass,
        "fail" => AuthResult::Fail,
        "softfail" => AuthResult::SoftFail,
        "neutral" => AuthResult::Neutral,
        "none" => AuthResult::None,
        "policy" => AuthResult::Policy,
        "temperror" => AuthResult::TempError,
        "permerror" => AuthResult::PermError,
        _ => AuthResult::Other(result),
    };
    Some(AuthVerdict {
        method,
        result,
        properties: pairs.collect(),
    })
}

/// The section's `name=value` pairs. A name may be spaced around its `.` or
/// `/`, and an unquoted value may run on into further `=` signs, which are dropped.
fn pairs(section: &[Token]) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut name = String::new();
    let mut tokens = section.iter().peekable();
    while let Some(token) = tokens.next() {
        match token {
            Token::Word(word) => {
                if !name.ends_with(['.', '/']) && !word.starts_with(['.', '/']) {
                    name.clear();
                }
                name.push_str(word);
            }
            Token::Equals if !name.is_empty() => {
                let name = std::mem::take(&mut name);
                if let Some(Token::Word(value)) = tokens.peek() {
                    pairs.push((name, value.clone()));
                    tokens.next();
                }
            }
            _ => {}
        }
    }
    pairs
}
