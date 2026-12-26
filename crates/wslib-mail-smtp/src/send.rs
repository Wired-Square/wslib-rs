use std::error::Error;
use std::fmt;
use std::time::Duration;

use lettre::transport::smtp::Error as SmtpError;
use lettre::transport::smtp::authentication::{Credentials, DEFAULT_MECHANISMS};
use lettre::transport::smtp::client::AsyncSmtpConnection;
use lettre::transport::smtp::response::Severity;
use tokio::time::{Instant, timeout, timeout_at};

#[cfg(feature = "tls")]
use crate::mailer::Security;
use crate::{Mailer, Message};

/// A reply from the server: its code and its text, lines joined with spaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub text: String,
}

/// A message the server accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    /// The server's reply to the message's end, often naming its queue id.
    pub reply: Reply,
    pub message_id: String,
}

impl Mailer {
    /// Hands `message` to the server over a connection of its own.
    pub async fn send(&self, message: &Message) -> Result<Sent, SendError> {
        let mut connection = timeout(self.connect_timeout, self.connect())
            .await
            .map_err(|elapsed| SendError::timed_out(Stage::Connect(self.connect_timeout), elapsed))?
            .map_err(SendError::smtp)?;
        let deadline = Instant::now() + self.exchange_timeout;
        let formatted = message.inner.formatted();
        let reply = timeout_at(
            deadline,
            connection.send(message.inner.envelope(), &formatted),
        )
        .await
        .map_err(|elapsed| SendError::timed_out(Stage::Exchange(self.exchange_timeout), elapsed))?
        .map_err(SendError::smtp)?;
        // The message is the server's now: a QUIT unanswered does not undo that.
        let _ = timeout_at(deadline, connection.quit()).await;
        Ok(Sent {
            reply: Reply {
                code: reply.code().into(),
                text: reply.message().collect::<Vec<_>>().join(" "),
            },
            message_id: message.message_id().to_owned(),
        })
    }

    async fn connect(&self) -> Result<AsyncSmtpConnection, SmtpError> {
        #[cfg(feature = "tls")]
        let implicit = match &self.security {
            Security::Implicit(parameters) => Some(parameters.clone()),
            _ => None,
        };
        #[cfg(not(feature = "tls"))]
        let implicit = None;
        let mut connection = AsyncSmtpConnection::connect_tokio1(
            (self.host.as_str(), self.port),
            None,
            &self.hello,
            implicit,
            None,
        )
        .await?;
        #[cfg(feature = "tls")]
        if let Security::StartTls(parameters) = &self.security {
            connection.starttls(parameters.clone(), &self.hello).await?;
        }
        if let Some((user, password)) = &self.credentials {
            let credentials = Credentials::new(user.clone(), password.expose().to_owned());
            connection.auth(DEFAULT_MECHANISMS, &credentials).await?;
        }
        Ok(connection)
    }
}

/// Whether a send may succeed if tried again later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// A 5xx reply: the server will not take this message, recipient or sign-in.
    Refused,
    /// A 4xx reply: the server will not take it now.
    Deferred,
    /// No answer to act on: connect, TLS, a timeout, I/O, or a reply out of protocol.
    Transport,
}

#[derive(Debug, Clone, Copy)]
enum Stage {
    Connect(Duration),
    Exchange(Duration),
}

#[derive(Debug)]
enum Fault {
    Replied(Failure, Reply),
    TimedOut(Stage),
    Transport,
}

/// A send that failed. The server's reply, when there was one, rides as
/// [`SendError::reply`]; the cause is lettre's error or tokio's `Elapsed`.
#[derive(Debug)]
pub struct SendError {
    fault: Fault,
    cause: Box<dyn Error + Send + Sync>,
}

impl SendError {
    fn timed_out(stage: Stage, elapsed: tokio::time::error::Elapsed) -> Self {
        Self {
            fault: Fault::TimedOut(stage),
            cause: Box::new(elapsed),
        }
    }

    fn smtp(error: SmtpError) -> Self {
        let replied = error.status().and_then(|code| {
            let failure = match code.severity {
                Severity::PermanentNegativeCompletion => Failure::Refused,
                Severity::TransientNegativeCompletion => Failure::Deferred,
                _ => return None,
            };
            // lettre keeps a negative reply's text as the error's source.
            let text = error.source().map(ToString::to_string).unwrap_or_default();
            Some(Fault::Replied(
                failure,
                Reply {
                    code: code.into(),
                    text,
                },
            ))
        });
        Self {
            fault: replied.unwrap_or(Fault::Transport),
            cause: Box::new(error),
        }
    }

    pub fn failure(&self) -> Failure {
        match &self.fault {
            Fault::Replied(failure, _) => *failure,
            Fault::TimedOut(_) | Fault::Transport => Failure::Transport,
        }
    }

    pub fn reply(&self) -> Option<&Reply> {
        match &self.fault {
            Fault::Replied(_, reply) => Some(reply),
            Fault::TimedOut(_) | Fault::Transport => None,
        }
    }

    pub fn is_timeout(&self) -> bool {
        matches!(self.fault, Fault::TimedOut(_))
    }
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.fault {
            Fault::Replied(Failure::Refused, reply) => {
                write!(f, "the SMTP server refused the mail with {}", reply.code)
            }
            Fault::Replied(_, reply) => {
                write!(f, "the SMTP server deferred the mail with {}", reply.code)
            }
            Fault::TimedOut(Stage::Connect(bound)) => {
                write!(f, "the SMTP server was not ready for mail within {bound:?}")
            }
            Fault::TimedOut(Stage::Exchange(bound)) => {
                write!(f, "the SMTP server did not take the mail within {bound:?}")
            }
            Fault::Transport => f.write_str("the SMTP exchange failed"),
        }
    }
}

impl Error for SendError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.cause as &(dyn Error + 'static))
    }
}
