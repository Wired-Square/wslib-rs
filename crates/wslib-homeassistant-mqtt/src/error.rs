use std::error::Error;
use std::fmt;
use std::sync::Arc;

use rumqttc::{ConnectReturnCode, ConnectionError, StateError};

type Cause = Arc<dyn Error + Send + Sync>;

/// Why a connection attempt failed or a connection was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectErrorKind {
    /// The resolver gave no broker; its error is the source.
    Resolve,
    /// The broker asks for TLS, and the session was given no `wslib_tls::Outbound`.
    TlsUnavailable,
    /// The broker answered CONNECT with a refusal; its [`ConnectRefusal`] is the source.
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

/// A connection attempt that failed, or a connection lost; its source is the innermost cause.
#[derive(Debug)]
pub struct ConnectError {
    kind: ConnectErrorKind,
    cause: Option<Cause>,
}

impl ConnectError {
    fn caused(kind: ConnectErrorKind, cause: Cause) -> Self {
        Self {
            kind,
            cause: Some(cause),
        }
    }

    pub(crate) fn resolve(cause: Box<dyn Error + Send + Sync>) -> Self {
        Self::caused(ConnectErrorKind::Resolve, cause.into())
    }

    pub(crate) fn connection(error: ConnectionError) -> Self {
        use ConnectErrorKind::*;
        match error {
            ConnectionError::NetworkTimeout | ConnectionError::FlushTimeout => {
                Self::caused(Timeout, Arc::new(error))
            }
            #[cfg(feature = "tls")]
            ConnectionError::Tls(tls) => Self::caused(Tls, tls_cause(tls)),
            ConnectionError::ConnectionRefused(code) => match ConnectRefusal::from_code(code) {
                Some(refusal) => Self::caused(Refused, Arc::new(refusal)),
                None => Self::caused(Protocol, Arc::new(error)),
            },
            ConnectionError::MqttState(StateError::ConnectionAborted) => {
                Self::caused(Closed, Arc::new(StateError::ConnectionAborted))
            }
            ConnectionError::Io(io) | ConnectionError::MqttState(StateError::Io(io)) => {
                Self::caused(Io, Arc::new(io))
            }
            ConnectionError::MqttState(StateError::Deserialization(codec)) => {
                Self::caused(Protocol, Arc::new(codec))
            }
            ConnectionError::MqttState(state) => Self::caused(Protocol, Arc::new(state)),
            other => Self::caused(Protocol, Arc::new(other)),
        }
    }

    pub fn kind(&self) -> ConnectErrorKind {
        self.kind
    }
}

#[cfg(feature = "tls")]
fn tls_cause(error: rumqttc::TlsError) -> Cause {
    use rumqttc::TlsError;
    match error {
        TlsError::TLS(tls) => rustls_cause(tls),
        TlsError::Io(io) => match io.downcast::<rustls::Error>() {
            Ok(tls) => rustls_cause(tls),
            Err(io) => Arc::new(io),
        },
        TlsError::Addr(addr) => Arc::new(addr),
        TlsError::DNSName(name) => Arc::new(name),
        TlsError::WebPki(webpki) => Arc::new(webpki),
        other => Arc::new(other),
    }
}

// `rustls::Error::Other` writes its inner error into its own text and hides it from `source()`.
#[cfg(feature = "tls")]
fn rustls_cause(error: rustls::Error) -> Cause {
    match error {
        rustls::Error::Other(rustls::OtherError(other)) => other,
        error => Arc::new(error),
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

/// The MQTT 3.1.1 CONNACK return code a broker refused a CONNECT with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectRefusal {
    UnacceptableProtocolVersion,
    IdentifierRejected,
    ServerUnavailable,
    BadUserNameOrPassword,
    NotAuthorised,
}

impl ConnectRefusal {
    fn from_code(code: ConnectReturnCode) -> Option<Self> {
        match code {
            ConnectReturnCode::Success => None,
            ConnectReturnCode::RefusedProtocolVersion => Some(Self::UnacceptableProtocolVersion),
            ConnectReturnCode::BadClientId => Some(Self::IdentifierRejected),
            ConnectReturnCode::ServiceUnavailable => Some(Self::ServerUnavailable),
            ConnectReturnCode::BadUserNamePassword => Some(Self::BadUserNameOrPassword),
            ConnectReturnCode::NotAuthorized => Some(Self::NotAuthorised),
        }
    }
}

impl fmt::Display for ConnectRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnacceptableProtocolVersion => "unacceptable protocol version",
            Self::IdentifierRejected => "client id rejected",
            Self::ServerUnavailable => "server unavailable",
            Self::BadUserNameOrPassword => "bad user name or password",
            Self::NotAuthorised => "not authorised",
        })
    }
}

impl Error for ConnectRefusal {}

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

/// A message, subscription or unsubscription that was not queued.
#[derive(Debug)]
pub struct PublishError {
    kind: PublishErrorKind,
    topic: String,
    cause: Option<rumqttc::ClientError>,
}

impl PublishError {
    pub(crate) fn new(kind: PublishErrorKind, topic: String) -> Self {
        Self {
            kind,
            topic,
            cause: None,
        }
    }

    pub(crate) fn full(topic: String, cause: rumqttc::ClientError) -> Self {
        Self {
            cause: Some(cause),
            ..Self::new(PublishErrorKind::QueueFull, topic)
        }
    }

    pub fn kind(&self) -> PublishErrorKind {
        self.kind
    }

    /// The topic refused: the one published to, or the command topic subscribed to.
    pub fn topic(&self) -> &str {
        &self.topic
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
