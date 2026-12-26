//! SMTP submission: a [`Message`] handed to the server a [`Mailer`]'s URL
//! names, and what the server answered.
//!
//! The URL chooses the mode, and none of them falls back to clear text:
//! `smtp://` never attempts TLS, `smtp://…?tls=required` refuses a server that
//! does not offer STARTTLS, and `smtps://` speaks TLS from the first byte.

mod mailer;
mod message;
mod send;
#[cfg(test)]
mod tests;

pub use mailer::{ConfigError, ConfigErrorKind, Mailer, Mode};
pub use message::{Mailbox, Message, MessageBuilder, MessageError, MessageErrorKind};
pub use send::{Failure, Reply, SendError, Sent};
