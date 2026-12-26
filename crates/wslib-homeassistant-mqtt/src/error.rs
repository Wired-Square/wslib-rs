use std::error::Error;
use std::fmt;

use rumqttc::{ConnectionError, StateError};

type Cause = Box<dyn Error + Send + Sync>;

/// Why a connection attempt failed or a connection was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectErrorKind {
    /// The resolver gave no broker; its error is the source.
    Resolve,
    /// The broker asks for TLS, and the session was given no `wslib_tls::Outbound`.
    TlsUnavailable,
    /// The broker answered CONNECT with a refusal, such as bad credentials.
    Refused,
    Timeout,
    /// The handshake failed; `wslib_tls::cause` finds a refused certificate in the source.
    Tls,
    /// The broker closed the connection.
    Closed,
    Io,
    /// The broker broke MQTT.
    Protocol,
}

impl fmt::Display for ConnectErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Resolve => "the MQTT broker could not be found",
            Self::TlsUnavailable => "the MQTT broker asks for TLS, and the session has none",
            Self::Refused => "the MQTT broker refused the connection",
            Self::Timeout => "the MQTT broker did not answer in time",
            Self::Tls => "the TLS handshake with the MQTT broker failed",
            Self::Closed => "the MQTT broker closed the connection",
            Self::Io => "the connection to the MQTT broker failed",
            Self::Protocol => "the MQTT broker sent what MQTT does not allow",
        })
    }
}

/// A connection attempt that failed, or a connection lost.
#[derive(Debug)]
pub struct ConnectError {
    kind: ConnectErrorKind,
    cause: Option<Cause>,
}

impl ConnectError {
    pub(crate) fn resolve(cause: impl Error + Send + Sync + 'static) -> Self {
        Self {
            kind: ConnectErrorKind::Resolve,
            cause: Some(Box::new(cause)),
        }
    }

    pub(crate) fn connection(cause: ConnectionError) -> Self {
        let kind = match &cause {
            ConnectionError::NetworkTimeout | ConnectionError::FlushTimeout => {
                ConnectErrorKind::Timeout
            }
            #[cfg(feature = "tls")]
            ConnectionError::Tls(_) => ConnectErrorKind::Tls,
            ConnectionError::ConnectionRefused(_) => ConnectErrorKind::Refused,
            ConnectionError::MqttState(StateError::ConnectionAborted) => ConnectErrorKind::Closed,
            ConnectionError::Io(_) | ConnectionError::MqttState(StateError::Io(_)) => {
                ConnectErrorKind::Io
            }
            _ => ConnectErrorKind::Protocol,
        };
        Self {
            kind,
            cause: Some(Box::new(cause)),
        }
    }

    pub fn kind(&self) -> ConnectErrorKind {
        self.kind
    }
}

impl From<ConnectErrorKind> for ConnectError {
    fn from(kind: ConnectErrorKind) -> Self {
        Self { kind, cause: None }
    }
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)
    }
}

impl Error for ConnectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.cause
            .as_deref()
            .map(|cause| cause as &(dyn Error + 'static))
    }
}

/// Why a message was not queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublishErrorKind {
    /// No connection: everything is republished at the next `Event::Connected`.
    NotConnected,
    /// The request queue is full until the session is polled.
    QueueFull,
    /// A NaN or infinite number, which Home Assistant cannot read.
    NotFinite,
}

impl fmt::Display for PublishErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotConnected => "not connected to the MQTT broker",
            Self::QueueFull => "the MQTT request queue is full",
            Self::NotFinite => "a state that is not a finite number",
        })
    }
}

/// A message that was not queued.
#[derive(Debug)]
pub struct PublishError {
    kind: PublishErrorKind,
    cause: Option<rumqttc::ClientError>,
}

impl PublishError {
    pub(crate) fn full(cause: rumqttc::ClientError) -> Self {
        Self {
            kind: PublishErrorKind::QueueFull,
            cause: Some(cause),
        }
    }

    pub fn kind(&self) -> PublishErrorKind {
        self.kind
    }
}

impl From<PublishErrorKind> for PublishError {
    fn from(kind: PublishErrorKind) -> Self {
        Self { kind, cause: None }
    }
}

impl fmt::Display for PublishError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)
    }
}

impl Error for PublishError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.cause
            .as_ref()
            .map(|cause| cause as &(dyn Error + 'static))
    }
}
