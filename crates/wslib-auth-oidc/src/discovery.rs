use std::error::Error as StdError;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde_json::Value;

use crate::fetch::{self, Cause, Failure};

/// Where an issuer's endpoints are, from its discovery document or set by hand.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Discovered {
    pub issuer: String,
    pub authorisation_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    /// How a client secret is sent to `token_endpoint`.
    pub client_auth: ClientAuth,
}

/// How the token endpoint takes a client secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientAuth {
    /// In the form body (`client_secret_post`).
    Post,
    /// In the `Authorization` header (`client_secret_basic`).
    Basic,
}

impl ClientAuth {
    /// Its name in OpenID Connect, as a discovery document lists it.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Post => "client_secret_post",
            Self::Basic => "client_secret_basic",
        }
    }
}

impl fmt::Display for ClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The inverse of [`ClientAuth::as_str`].
impl FromStr for ClientAuth {
    type Err = UnknownClientAuth;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        [Self::Post, Self::Basic]
            .into_iter()
            .find(|auth| auth.as_str() == name)
            .ok_or_else(|| UnknownClientAuth(name.into()))
    }
}

/// A name that is no [`ClientAuth`]'s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownClientAuth(pub String);

impl fmt::Display for UnknownClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown client authentication method {:?}", self.0)
    }
}

impl StdError for UnknownClientAuth {}

impl Discovered {
    /// A provider configured by hand, for an issuer without a discovery document.
    pub fn new(
        issuer: impl Into<String>,
        authorisation_endpoint: impl Into<String>,
        token_endpoint: impl Into<String>,
        jwks_uri: impl Into<String>,
        client_auth: ClientAuth,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            authorisation_endpoint: authorisation_endpoint.into(),
            token_endpoint: token_endpoint.into(),
            jwks_uri: jwks_uri.into(),
            client_auth,
        }
    }
}

/// Reads `<issuer>/.well-known/openid-configuration`, waiting at most 5 s.
pub async fn discover(http: &reqwest::Client, issuer: &str) -> Result<Discovered, DiscoveryError> {
    discover_within(http, issuer, Duration::from_secs(5)).await
}

/// [`discover`], waiting at most `timeout`.
pub async fn discover_within(
    http: &reqwest::Client,
    issuer: &str,
    timeout: Duration,
) -> Result<Discovered, DiscoveryError> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let body = match fetch::get(http, &url, timeout).await {
        Ok(body) => body,
        Err(Failure {
            why,
            source,
            status,
        }) => {
            return Err(match status {
                Some(status) if status.is_client_error() => {
                    DiscoveryError::NotOidc { url, why, source }
                }
                _ => DiscoveryError::Unreachable { url, why, source },
            });
        }
    };
    let found = read(&body).map_err(|Failure { why, source, .. }| DiscoveryError::NotOidc {
        url,
        why,
        source,
    })?;
    if found.issuer != issuer {
        return Err(DiscoveryError::IssuerMismatch {
            asked: issuer.into(),
            found: found.issuer,
        });
    }
    Ok(found)
}

fn read(document: &[u8]) -> Result<Discovered, Failure> {
    let document: Value =
        serde_json::from_slice(document).map_err(|e| Failure::caused("it is not JSON", e))?;
    let refused = |why: String| Failure {
        why,
        source: None,
        status: None,
    };
    let member = |name: &str| {
        document[name]
            .as_str()
            .map(String::from)
            .ok_or_else(|| refused(format!("it has no `{name}`")))
    };
    let listed = |name: &str, value: &str| {
        document[name]
            .as_array()
            .map(|list| list.iter().any(|entry| entry == value))
    };
    let found = Discovered {
        issuer: member("issuer")?,
        authorisation_endpoint: member("authorization_endpoint")?,
        token_endpoint: member("token_endpoint")?,
        jwks_uri: member("jwks_uri")?,
        client_auth: match listed(
            "token_endpoint_auth_methods_supported",
            ClientAuth::Post.as_str(),
        ) {
            Some(true) => ClientAuth::Post,
            _ => ClientAuth::Basic,
        },
    };
    if listed("id_token_signing_alg_values_supported", "RS256") == Some(false) {
        return Err(refused("it does not offer RS256 ID tokens".into()));
    }
    Ok(found)
}

/// Why an issuer's discovery document wasn't usable.
///
/// `why` is this crate's sentence; `source` is the error of serde_json or
/// reqwest behind it, where there is one.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum DiscoveryError {
    /// The document at `url` couldn't be fetched: no answer, or a status such
    /// as HTTP 5xx.
    Unreachable {
        url: String,
        why: String,
        source: Option<Cause>,
    },
    /// What `url` answers isn't the discovery document of an issuer this crate
    /// can use, or is an HTTP 4xx, as a mistyped issuer gets.
    NotOidc {
        url: String,
        why: String,
        source: Option<Cause>,
    },
    /// The document names another issuer, so its tokens would too.
    IssuerMismatch { asked: String, found: String },
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable { url, why, .. } => {
                write!(f, "the discovery document at {url} is unavailable: {why}")
            }
            Self::NotOidc { url, why, .. } => {
                write!(f, "{url} is not a usable discovery document: {why}")
            }
            Self::IssuerMismatch { asked, found } => write!(
                f,
                "the discovery document is for issuer {found:?}, not {asked:?}"
            ),
        }
    }
}

impl StdError for DiscoveryError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Unreachable { source, .. } | Self::NotOidc { source, .. } => {
                fetch::source(source)
            }
            Self::IssuerMismatch { .. } => None,
        }
    }
}
