use std::error::Error;
use std::fmt;

use mail_parser::{Message, MessageParser};

/// One received message, parsed; its accessors read it and never fail on malformed input.
#[derive(Debug, Clone)]
pub struct InboundMessage<'x> {
    pub(crate) inner: Message<'x>,
}

impl<'x> InboundMessage<'x> {
    /// Reads `raw`, refused before parsing when it is longer than `limit` bytes.
    pub fn parse(raw: &'x [u8], limit: usize) -> Result<Self, ParseError> {
        // mail-parser's offsets are 32-bit, and it answers a longer input as it does a non-message.
        let limit = limit.min(u32::MAX as usize);
        if raw.len() > limit {
            return Err(ParseError::TooLarge {
                size: raw.len(),
                limit,
            });
        }
        MessageParser::new()
            .max_encoded_nesting(0)
            .parse(raw)
            .filter(|message| {
                message.headers().iter().any(|header| {
                    let name = header.raw_name();
                    !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_graphic())
                })
            })
            .map(|inner| Self { inner })
            .ok_or(ParseError::NotAMessage)
    }
}

/// Bytes that could not be read as a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    TooLarge {
        size: usize,
        limit: usize,
    },
    /// No header at all.
    NotAMessage,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { size, limit } => {
                write!(f, "the message is {size} bytes, over the limit of {limit}")
            }
            Self::NotAMessage => f.write_str("the input has no message header"),
        }
    }
}

impl Error for ParseError {}
