use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use lettre::transport::smtp::extension::ClientId;
use url::{Host, Url};
use wslib_secret::Secret;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(60);

/// How the connection to the server is secured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `smtp://`: clear text, and STARTTLS never attempted even when offered.
    Plain,
    /// `smtp://…?tls=required`: STARTTLS before anything else, or no mail.
    StartTls,
    /// `smtps://`: TLS from the first byte.
    ImplicitTls,
}

/// The server mail is handed to, as its URL describes it, and the time each step may take.
pub struct Mailer {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) security: Security,
    pub(crate) credentials: Option<(String, Secret)>,
    pub(crate) hello: ClientId,
    pub(crate) connect_timeout: Duration,
    pub(crate) exchange_timeout: Duration,
}

#[derive(Clone)]
pub(crate) enum Security {
    Plain,
    #[cfg(feature = "tls")]
    StartTls(lettre::transport::smtp::client::TlsParameters),
    #[cfg(feature = "tls")]
    Implicit(lettre::transport::smtp::client::TlsParameters),
}

impl Mailer {
    /// Reads `smtp://[user:password@]host[:port][/ehlo-name][?tls=required]` or
    /// `smtps://user:password@host[:port][/ehlo-name]`.
    ///
    /// The default ports are 25, 587 and 465. Credentials over `smtp://` without
    /// `tls=required` are refused unless the host is a loopback address, and a
    /// TLS mode needs the `tls` feature and a rustls provider installed as the
    /// process default.
    pub fn from_url(url: &Secret) -> Result<Self, ConfigError> {
        let url = Url::parse(url.expose())
            .map_err(|e| ConfigError::caused(ConfigErrorKind::Unparsable, e))?;
        if url.fragment().is_some() {
            return Err(ConfigErrorKind::Parameter.into());
        }
        let mode = mode(&url)?;
        let (host, loopback) = host(&url)?;
        let credentials = credentials(&url)?;
        if credentials.is_some() && mode == Mode::Plain && !loopback {
            return Err(ConfigErrorKind::CredentialsInClear.into());
        }
        let port = url.port().unwrap_or(match mode {
            Mode::Plain => 25,
            Mode::StartTls => 587,
            Mode::ImplicitTls => 465,
        });
        let hello = match url.path().trim_matches('/') {
            "" => ClientId::default(),
            name => ClientId::Domain(name.to_owned()),
        };
        Ok(Self {
            security: security(mode, &host)?,
            host,
            port,
            credentials,
            hello,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            exchange_timeout: DEFAULT_EXCHANGE_TIMEOUT,
        })
    }

    /// The bound from dialling until the server has greeted, answered `EHLO`,
    /// finished TLS and accepted the credentials. 15 s by default.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// The bound from `MAIL FROM` until the server has answered the message's
    /// end. 60 s by default.
    pub fn exchange_timeout(mut self, timeout: Duration) -> Self {
        self.exchange_timeout = timeout;
        self
    }

    pub fn mode(&self) -> Mode {
        match self.security {
            Security::Plain => Mode::Plain,
            #[cfg(feature = "tls")]
            Security::StartTls(_) => Mode::StartTls,
            #[cfg(feature = "tls")]
            Security::Implicit(_) => Mode::ImplicitTls,
        }
    }
}

impl fmt::Debug for Mailer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mailer")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("mode", &self.mode())
            .field("user", &self.credentials.as_ref().map(|(user, _)| user))
            .field("connect_timeout", &self.connect_timeout)
            .field("exchange_timeout", &self.exchange_timeout)
            .finish_non_exhaustive()
    }
}

fn mode(url: &Url) -> Result<Mode, ConfigError> {
    let mut tls = None;
    for (key, value) in url.query_pairs() {
        if key != "tls" || tls.is_some() {
            return Err(ConfigErrorKind::Parameter.into());
        }
        tls = Some(value);
    }
    match (url.scheme(), tls.as_deref()) {
        ("smtp", None) => Ok(Mode::Plain),
        ("smtp", Some("required")) => Ok(Mode::StartTls),
        ("smtps", None) => Ok(Mode::ImplicitTls),
        ("smtp", Some("opportunistic")) => Err(ConfigErrorKind::Opportunistic.into()),
        ("smtp" | "smtps", Some(_)) => Err(ConfigErrorKind::Parameter.into()),
        _ => Err(ConfigErrorKind::Scheme.into()),
    }
}

/// The host to dial and to verify, and whether it is a loopback address.
fn host(url: &Url) -> Result<(String, bool), ConfigError> {
    let ip = match url.host() {
        None | Some(Host::Domain("")) => return Err(ConfigErrorKind::NoHost.into()),
        Some(Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(Host::Ipv6(ip)) => IpAddr::V6(ip),
        // A URL of an unregistered scheme keeps an IPv4 host as an opaque name.
        Some(Host::Domain(name)) => match name.parse() {
            Ok(ip) => ip,
            Err(_) => return Ok((name.to_owned(), false)),
        },
    };
    Ok((ip.to_string(), ip.is_loopback()))
}

fn credentials(url: &Url) -> Result<Option<(String, Secret)>, ConfigError> {
    let decode = |part: &str| {
        percent_encoding::percent_decode_str(part)
            .decode_utf8()
            .map(Cow::into_owned)
            .map_err(|e| ConfigError::caused(ConfigErrorKind::Credentials, e))
    };
    match (url.username(), url.password()) {
        ("", None) => Ok(None),
        (user, Some(password)) if !user.is_empty() => {
            Ok(Some((decode(user)?, Secret::new(decode(password)?))))
        }
        _ => Err(ConfigErrorKind::Credentials.into()),
    }
}

#[cfg(not(feature = "tls"))]
fn security(mode: Mode, _host: &str) -> Result<Security, ConfigError> {
    match mode {
        Mode::Plain => Ok(Security::Plain),
        Mode::StartTls | Mode::ImplicitTls => Err(ConfigErrorKind::TlsNotBuilt.into()),
    }
}

#[cfg(feature = "tls")]
fn security(mode: Mode, host: &str) -> Result<Security, ConfigError> {
    Ok(match mode {
        Mode::Plain => Security::Plain,
        Mode::StartTls => Security::StartTls(tls_parameters(host, &[])?),
        Mode::ImplicitTls => Security::Implicit(tls_parameters(host, &[])?),
    })
}

/// The system's roots, and `anchors` beside them.
#[cfg(feature = "tls")]
pub(crate) fn tls_parameters(
    host: &str,
    anchors: &[&[u8]],
) -> Result<lettre::transport::smtp::client::TlsParameters, ConfigError> {
    use lettre::transport::smtp::client::{Certificate, TlsParameters};

    // lettre panics at the handshake when no provider is installed.
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        return Err(ConfigErrorKind::NoCryptoProvider.into());
    }
    let tls = |e| ConfigError::caused(ConfigErrorKind::Tls, e);
    let mut builder = TlsParameters::builder(host.to_owned());
    for anchor in anchors {
        builder =
            builder.add_root_certificate(Certificate::from_der(anchor.to_vec()).map_err(tls)?);
    }
    builder.build_rustls().map_err(tls)
}

/// What is wrong with an SMTP URL. Its `Display` never shows the URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigErrorKind {
    Unparsable,
    Scheme,
    /// `tls=opportunistic`, which sends in clear text when STARTTLS is stripped.
    Opportunistic,
    /// A query parameter other than one `tls`, or a fragment.
    Parameter,
    NoHost,
    /// A user without a password, a password without a user, or either not UTF-8.
    Credentials,
    CredentialsInClear,
    /// A TLS mode in a build without the `tls` feature.
    TlsNotBuilt,
    NoCryptoProvider,
    Tls,
}

impl fmt::Display for ConfigErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unparsable => "the SMTP URL does not parse",
            Self::Scheme => "the SMTP URL's scheme is neither smtp nor smtps",
            Self::Opportunistic => {
                "opportunistic TLS is not offered: ask for tls=required or smtps"
            }
            Self::Parameter => "the SMTP URL takes no parameter but one tls=required",
            Self::NoHost => "the SMTP URL names no host",
            Self::Credentials => "the SMTP URL's credentials need a user and a password, in UTF-8",
            Self::CredentialsInClear => "credentials go over clear text only to a loopback address",
            Self::TlsNotBuilt => "the SMTP URL asks for TLS, and this build has no tls feature",
            Self::NoCryptoProvider => "no rustls crypto provider is installed for SMTP's TLS",
            Self::Tls => "the TLS client for SMTP could not be set up",
        })
    }
}

/// An SMTP URL that cannot be used.
#[derive(Debug)]
pub struct ConfigError {
    kind: ConfigErrorKind,
    cause: Option<Box<dyn Error + Send + Sync>>,
}

impl ConfigError {
    fn caused(kind: ConfigErrorKind, cause: impl Error + Send + Sync + 'static) -> Self {
        Self {
            kind,
            cause: Some(Box::new(cause)),
        }
    }

    pub fn kind(&self) -> ConfigErrorKind {
        self.kind
    }
}

impl From<ConfigErrorKind> for ConfigError {
    fn from(kind: ConfigErrorKind) -> Self {
        Self { kind, cause: None }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)
    }
}

impl Error for ConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.cause
            .as_deref()
            .map(|cause| cause as &(dyn Error + 'static))
    }
}
