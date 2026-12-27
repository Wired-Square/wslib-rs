//! One received message's raw bytes in, typed facts out: an
//! [`InboundMessage`] reads its headers, text, parts, automation headers,
//! Authentication-Results and bounce report. Nothing here does I/O.

mod authentication;
mod automation;
mod bounce;
mod headers;
mod message;
mod part;
#[cfg(test)]
mod tests;
mod text;

pub use authentication::{AuthMethod, AuthResult, AuthVerdict};
pub use automation::{AutoSubmitted, Automation, Precedence};
pub use bounce::{Action, Bounce, BounceReport, Recipient, Status};
pub use headers::{Date, Mailbox};
pub use message::{InboundMessage, ParseError};
pub use part::{Disposition, Part};
pub use text::{Text, TextSource};
