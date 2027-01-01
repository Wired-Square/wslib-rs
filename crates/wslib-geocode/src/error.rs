use std::time::Duration;

/// A backend's own error, such as [`Nominatim`](crate::Nominatim)'s `reqwest::Error`.
pub type Cause = Box<dyn std::error::Error + Send + Sync>;

/// Why a lookup gave no list of candidates, or a backend could not be built.
///
/// Neither it nor its causes hold the query's text or the service's reply,
/// and a backend that fills in a [`Cause`] keeps to that.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("the input is not valid")]
    InvalidInput(#[from] InvalidInput),
    /// The HTTP client could not be built.
    #[error("the HTTP client could not be built")]
    Client(#[source] Cause),
    /// Earlier lookups held every turn for the whole timeout; nothing was sent.
    #[error("too many lookups are waiting for a turn")]
    Busy,
    /// The connection failed, or broke before the whole reply was read.
    #[error("the geocoding service did not answer")]
    NoAnswer(#[source] Cause),
    #[error("the geocoding service did not answer in time")]
    TimedOut(#[source] Cause),
    /// 429, with the wait the service asked for if it gave one.
    #[error("the geocoding service has had too many requests")]
    TooManyRequests { retry_after: Option<Duration> },
    /// A redirect, which is never followed.
    #[error("the geocoding service redirected the request ({status})")]
    Redirected { status: u16 },
    /// Any other status than 200.
    #[error("the geocoding service refused the request ({status})")]
    Refused { status: u16 },
    /// The reply passed `limit` bytes, counted once decompressed.
    #[error("the geocoding service's reply is over {limit} bytes")]
    TooLarge { limit: usize },
    #[error("the geocoding service's reply could not be read")]
    BadReply(#[from] BadReply),
}

/// What was wrong with a value the app gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidInput {
    #[error("there is no text to look up")]
    BlankText,
    #[error("the text to look up is over {} bytes", crate::MAX_TEXT_BYTES)]
    LongText,
    #[error("the language is not one BCP 47 tag, such as en-AU")]
    Language,
    #[error("the country is not an ISO 3166-1 alpha-2 code, such as AU")]
    Country,
    #[error("the limit is not from 1 to {}", crate::MAX_LIMIT)]
    Limit,
    #[error("the coordinates are not on Earth")]
    Coordinates,
    #[error("the application's name or version is not an HTTP token, such as my-app or 1.2.3")]
    Application,
    #[error("the base URL is not a URL")]
    BaseUrl(#[source] url::ParseError),
    #[error("the base URL is not https")]
    BaseUrlNotHttps,
    #[error("the base URL has credentials, a query or a fragment")]
    BaseUrlExtras,
}

/// What was wrong with a reply.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BadReply {
    #[error("it is not JSON")]
    NotJson(#[source] serde_json::Error),
    #[error("it has no list of features")]
    NoFeatures,
    #[error("a feature is not at a point on Earth")]
    NoPoint,
}
