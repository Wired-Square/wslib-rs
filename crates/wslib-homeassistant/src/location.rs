//! Where a Home Assistant says it is, read from its `GET /api/config`.
//!
//! ```no_run
//! # async fn run() -> Result<(), wslib_homeassistant::location::Error> {
//! use wslib_homeassistant::location::HomeAssistant;
//!
//! let home_assistant = HomeAssistant::supervisor()?.build()?;
//! let location = home_assistant.location().await?;
//! if let Some(at) = location.coordinates {
//!     println!("{}, {}", at.latitude, at.longitude);
//! }
//! # Ok(())
//! # }
//! ```

use std::any::TypeId;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use reqwest::header::HeaderValue;
use reqwest::{ClientBuilder, StatusCode, Url};
use rustls::crypto::CryptoProvider;
use serde_json::Value;
use wslib_secret::{LoadError, Secret};

const MAX_REPLY_BYTES: usize = 1 << 20;
const MAX_TIME_ZONE_BYTES: usize = 64;

/// A Home Assistant to ask, and the token it knows the app by.
#[derive(Clone)]
pub struct HomeAssistant {
    config: Url,
    token: Secret,
    client: reqwest::Client,
    timeout: Duration,
}

/// Settings for a [`HomeAssistant`].
pub struct HomeAssistantBuilder {
    base_url: String,
    token: Secret,
    client: Option<ClientBuilder>,
    timeout: Duration,
}

impl HomeAssistant {
    /// Where an add-on reaches Home Assistant, through the Supervisor's proxy.
    pub const SUPERVISOR_URL: &str = "http://supervisor/core";

    /// Settings for the Home Assistant whose API is at `<base_url>/api/`.
    ///
    /// The URL is http or https, without credentials, a query or a fragment.
    /// Over http the token crosses the network in the clear.
    pub fn builder(base_url: &str, token: Secret) -> HomeAssistantBuilder {
        HomeAssistantBuilder {
            base_url: base_url.to_owned(),
            token,
            client: None,
            timeout: Duration::from_secs(10),
        }
    }

    /// Settings for an add-on: [`SUPERVISOR_URL`](Self::SUPERVISOR_URL) and the
    /// token in `SUPERVISOR_TOKEN`, as [`Secret::from_env`] reads it.
    ///
    /// The add-on's config needs `homeassistant_api: true`.
    pub fn supervisor() -> Result<HomeAssistantBuilder, Error> {
        supervisor(Secret::from_env("SUPERVISOR_TOKEN"))
    }

    /// Asks once, without a retry.
    pub async fn location(&self) -> Result<Location, Error> {
        let mut response = self
            .client
            .get(self.config.clone())
            .bearer_auth(self.token.expose())
            .timeout(self.timeout)
            .send()
            .await
            .map_err(no_answer)?;
        let status = response.status();
        if status != StatusCode::OK {
            let code = status.as_u16();
            return Err(match status {
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                    Error::Unauthorised { status: code }
                }
                StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT => Error::Unavailable { status: code },
                _ if status.is_redirection() => Error::Redirected { status: code },
                _ => Error::Refused { status: code },
            });
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(no_answer)? {
            if body.len() + chunk.len() > MAX_REPLY_BYTES {
                return Err(Error::TooLarge {
                    limit: MAX_REPLY_BYTES,
                });
            }
            body.extend_from_slice(&chunk);
        }
        let config: Value = serde_json::from_slice(&body).map_err(BadReply::NotJson)?;
        if !config.is_object() {
            return Err(BadReply::NotAnObject.into());
        }
        Ok(Location::read(&config))
    }
}

impl HomeAssistantBuilder {
    /// Starts from `client`, for the app's own roots, crypto provider, DNS or
    /// proxy. Its redirect, retry, https-only and verbose settings are
    /// replaced, and an http base URL drops its proxies.
    pub fn client(mut self, client: ClientBuilder) -> Self {
        self.client = Some(client);
        self
    }

    /// How long to wait for the whole reply; 10 s by default.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The client, without contacting Home Assistant.
    ///
    /// # Panics
    ///
    /// Only with a [`client`](Self::client) of the app's own, when reqwest is
    /// built with rustls and neither that client nor the process has a crypto
    /// provider. Without one this is [`Error::NoCryptoProvider`].
    pub fn build(self) -> Result<HomeAssistant, Error> {
        let config = config_url(&self.base_url)?;
        if is_blank(&self.token) || HeaderValue::from_str(self.token.expose()).is_err() {
            return Err(InvalidSettings::Token.into());
        }
        let client = match self.client {
            Some(client) => client,
            None if reqwest_has_rustls() && CryptoProvider::get_default().is_none() => {
                return Err(Error::NoCryptoProvider);
            }
            None => ClientBuilder::new(),
        };
        let https = config.scheme() == "https";
        // A proxy reads a plain http request whole, token included; https it only tunnels.
        let client = if https { client } else { client.no_proxy() };
        let client = client
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .https_only(https)
            // It would log each request, and so the token.
            .connection_verbose(false)
            .build()
            .map_err(|error| Error::Client(error.without_url()))?;
        Ok(HomeAssistant {
            config,
            token: self.token,
            client,
            timeout: self.timeout,
        })
    }
}

/// The host alone: a path may hold a key.
impl fmt::Debug for HomeAssistant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomeAssistant")
            .field("host", &self.config.host_str())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for HomeAssistantBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomeAssistantBuilder")
            .finish_non_exhaustive()
    }
}

/// What a Home Assistant is configured with. Anything it leaves out, or that
/// does not read as what it should be, is `None` and costs nothing else.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Location {
    /// `None` unless both are numbers in range, and for 0, 0, which is what
    /// Home Assistant starts with.
    pub coordinates: Option<Coordinates>,
    /// An IANA name such as `Australia/Perth`, checked for its form alone.
    /// `UTC` is also what Home Assistant starts with.
    pub time_zone: Option<String>,
    /// Two letters in capitals, as ISO 3166-1 alpha-2 has them.
    pub country: Option<String>,
}

/// A place in WGS 84 degrees. Its `Debug` leaves the numbers out, as they are
/// somebody's home.
#[derive(Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct Coordinates {
    /// Degrees north, from -90 to 90.
    pub latitude: f64,
    /// Degrees east, from -180 to 180.
    pub longitude: f64,
}

impl Location {
    pub(crate) fn read(config: &Value) -> Self {
        let text = |key: &str| config[key].as_str().map(str::trim);
        Self {
            coordinates: Coordinates::read(config),
            time_zone: text("time_zone")
                .filter(|name| is_time_zone(name))
                .map(str::to_owned),
            country: text("country")
                .filter(|code| code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()))
                .map(str::to_ascii_uppercase),
        }
    }
}

impl Coordinates {
    fn read(config: &Value) -> Option<Self> {
        let latitude = config["latitude"].as_f64()?;
        let longitude = config["longitude"].as_f64()?;
        let on_earth = (-90.0..=90.0).contains(&latitude) && (-180.0..=180.0).contains(&longitude);
        (on_earth && (latitude, longitude) != (0.0, 0.0)).then_some(Self {
            latitude,
            longitude,
        })
    }
}

impl fmt::Debug for Coordinates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Coordinates").finish_non_exhaustive()
    }
}

/// Why there is no [`Location`], or no client to ask with.
///
/// Neither it nor its causes hold the token or the reply.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("the settings for Home Assistant are not valid")]
    InvalidSettings(#[from] InvalidSettings),
    /// reqwest is built with rustls, and the process has no default provider.
    #[error("no rustls crypto provider is installed")]
    NoCryptoProvider,
    #[error("the HTTP client could not be built")]
    Client(#[source] reqwest::Error),
    /// The connection failed, or broke before the whole reply was read.
    #[error("Home Assistant did not answer")]
    NoAnswer(#[source] reqwest::Error),
    #[error("Home Assistant did not answer in time")]
    TimedOut(#[source] reqwest::Error),
    /// 401 or 403: the token is wrong, or the add-on lacks `homeassistant_api`.
    #[error("Home Assistant did not accept the token ({status})")]
    Unauthorised { status: u16 },
    /// A redirect, which is never followed.
    #[error("Home Assistant redirected the request ({status})")]
    Redirected { status: u16 },
    /// 502, 503 or 504: a later try may work. The Supervisor answers 502 while
    /// Home Assistant is not up.
    #[error("Home Assistant is not available ({status})")]
    Unavailable { status: u16 },
    /// Any other status than 200.
    #[error("Home Assistant refused the request ({status})")]
    Refused { status: u16 },
    /// The reply passed `limit` bytes, counted once decompressed.
    #[error("Home Assistant's reply is over {limit} bytes")]
    TooLarge { limit: usize },
    #[error("Home Assistant's reply could not be read")]
    BadReply(#[from] BadReply),
}

/// What was wrong with a value the app or its environment gave.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidSettings {
    /// With `url::ParseError`, which reqwest doesn't re-export.
    #[error("the base URL is not a URL")]
    BaseUrl(#[source] <Url as FromStr>::Err),
    #[error("the base URL is neither http nor https")]
    BaseUrlScheme,
    #[error("the base URL has credentials, a query or a fragment")]
    BaseUrlExtras,
    #[error("the token is blank, or has a character no header can carry")]
    Token,
    #[error("SUPERVISOR_TOKEN is not set, or is blank")]
    NoSupervisorToken,
    #[error("the Supervisor's token could not be loaded")]
    SupervisorToken(#[source] LoadError),
}

/// What was wrong with a reply.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BadReply {
    #[error("it is not JSON")]
    NotJson(#[source] serde_json::Error),
    #[error("it is not a JSON object")]
    NotAnObject,
}

fn supervisor(token: Result<Option<Secret>, LoadError>) -> Result<HomeAssistantBuilder, Error> {
    let token = token
        .map_err(InvalidSettings::SupervisorToken)?
        .filter(|token| !is_blank(token))
        .ok_or(InvalidSettings::NoSupervisorToken)?;
    Ok(HomeAssistant::builder(HomeAssistant::SUPERVISOR_URL, token))
}

fn is_blank(token: &Secret) -> bool {
    token.expose().trim().is_empty()
}

fn is_time_zone(name: &str) -> bool {
    (1..=MAX_TIME_ZONE_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_+-".contains(&b))
}

fn config_url(base: &str) -> Result<Url, InvalidSettings> {
    let mut url = Url::parse(base).map_err(InvalidSettings::BaseUrl)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(InvalidSettings::BaseUrlScheme);
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(InvalidSettings::BaseUrlExtras);
    }
    let path = format!("{}/api/config", url.path().trim_end_matches('/'));
    url.set_path(&path);
    Ok(url)
}

/// reqwest's error names the URL, whose path may hold a key.
fn no_answer(error: reqwest::Error) -> Error {
    let error = error.without_url();
    if error.is_timeout() {
        Error::TimedOut(error)
    } else {
        Error::NoAnswer(error)
    }
}

/// Whether any crate in the app's graph has turned on reqwest's rustls, which
/// panics without a crypto provider even for plain http.
///
/// reqwest has its own `tls_backend_rustls` only then, and an inherent method
/// is chosen over a trait's.
fn reqwest_has_rustls() -> bool {
    #[allow(dead_code)]
    trait Otherwise: Sized {
        fn tls_backend_rustls(self) {}
    }
    impl Otherwise for ClientBuilder {}

    fn returns_builder<R: 'static>(_: fn(ClientBuilder) -> R) -> bool {
        TypeId::of::<R>() == TypeId::of::<ClientBuilder>()
    }
    returns_builder(ClientBuilder::tls_backend_rustls)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_config_url_keeps_a_base_path_with_or_without_its_slash() {
        for (base, config) in [
            (
                HomeAssistant::SUPERVISOR_URL,
                "http://supervisor/core/api/config",
            ),
            (
                "http://homeassistant.local:8123",
                "http://homeassistant.local:8123/api/config",
            ),
            (
                "https://[fd00::7]/a/ha/",
                "https://[fd00::7]/a/ha/api/config",
            ),
        ] {
            assert_eq!(config_url(base).unwrap().as_str(), config);
        }
    }

    #[test]
    fn a_base_url_is_http_or_https_and_nothing_but_a_place() {
        use InvalidSettings::{BaseUrl, BaseUrlExtras, BaseUrlScheme};
        assert!(matches!(config_url("supervisor/core"), Err(BaseUrl(_))));
        assert!(matches!(config_url("ws://ha.example"), Err(BaseUrlScheme)));
        for extra in [
            "user@ha.example",
            ":pw@ha.example",
            "ha.example?",
            "ha.example/#a",
        ] {
            let url = format!("http://{extra}");
            assert!(matches!(config_url(&url), Err(BaseUrlExtras)), "{extra}");
        }
    }

    #[test]
    fn an_add_on_has_the_supervisors_url_and_token_or_an_error() {
        let found = supervisor(Ok(Some(Secret::new("the-token")))).unwrap();
        assert_eq!(found.base_url, "http://supervisor/core");
        assert_eq!(found.token.expose(), "the-token");

        for missing in [None, Some(Secret::new(" \t"))] {
            assert!(matches!(
                supervisor(Ok(missing)),
                Err(Error::InvalidSettings(InvalidSettings::NoSupervisorToken))
            ));
        }
        let unread = LoadError::NotUnicode("SUPERVISOR_TOKEN".into());
        assert!(matches!(
            supervisor(Err(unread)),
            Err(Error::InvalidSettings(InvalidSettings::SupervisorToken(
                LoadError::NotUnicode(_)
            )))
        ));
    }

    #[test]
    fn reqwests_rustls_is_seen_when_this_crate_turns_it_on() {
        assert_eq!(reqwest_has_rustls(), cfg!(feature = "tls"));
    }
}
