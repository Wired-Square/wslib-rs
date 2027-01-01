use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use reqwest::header::{HeaderMap, RETRY_AFTER};
use reqwest::{ClientBuilder, StatusCode};
use serde_json::Value;
use url::Url;

use crate::turns::Turns;
use crate::{
    Attribution, BadReply, Candidate, Error, Geocoder, InvalidInput, Lookup, Precision, Query,
};

const MAX_REPLY_BYTES: usize = 1 << 20;

/// A Nominatim service, the public one or the app's own.
///
/// Its requests start at least a second apart, counted with those of every
/// other `Nominatim` for the same host in the process. Another process, or
/// another install of the app, is not counted.
#[derive(Clone)]
pub struct Nominatim {
    search: Url,
    client: reqwest::Client,
    timeout: Duration,
    turns: Arc<Turns>,
}

/// Settings for a [`Nominatim`].
pub struct NominatimBuilder {
    user_agent: Result<String, InvalidInput>,
    base_url: String,
    client: ClientBuilder,
    timeout: Duration,
}

impl Nominatim {
    /// OpenStreetMap's public service, whose usage policy the app must meet:
    /// <https://operations.osmfoundation.org/policies/nominatim/>.
    pub const PUBLIC_URL: &str = "https://nominatim.openstreetmap.org";

    /// Settings for the public service, named to it as `application/version`.
    /// Each is an HTTP token, so without spaces.
    pub fn builder(application: &str, version: &str) -> NominatimBuilder {
        NominatimBuilder {
            user_agent: if is_token(application) && is_token(version) {
                Ok(format!("{application}/{version}"))
            } else {
                Err(InvalidInput::Application)
            },
            base_url: Self::PUBLIC_URL.to_owned(),
            client: ClientBuilder::new(),
            timeout: Duration::from_secs(10),
        }
    }

    async fn look_up(&self, query: &Query) -> Result<Vec<Candidate>, Error> {
        self.turns.take(self.timeout).await.ok_or(Error::Busy)?;
        let mut response = self
            .client
            .get(self.url(query))
            .timeout(self.timeout)
            .send()
            .await
            .map_err(no_answer)?;
        let status = response.status();
        match status {
            StatusCode::OK => {}
            StatusCode::TOO_MANY_REQUESTS => {
                return Err(Error::TooManyRequests {
                    retry_after: retry_after(response.headers(), SystemTime::now()),
                });
            }
            _ if status.is_redirection() => {
                return Err(Error::Redirected {
                    status: status.as_u16(),
                });
            }
            _ => {
                return Err(Error::Refused {
                    status: status.as_u16(),
                });
            }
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
        Ok(candidates(&body, query.limit())?)
    }

    fn url(&self, query: &Query) -> Url {
        let mut url = self.search.clone();
        let mut pairs = url.query_pairs_mut();
        pairs
            .append_pair("q", query.text())
            .append_pair("format", "geocodejson")
            .append_pair("addressdetails", "1")
            .append_pair("limit", &query.limit().to_string());
        if let Some(language) = query.language() {
            pairs.append_pair("accept-language", language);
        }
        if let Some(country) = query.country() {
            pairs.append_pair("countrycodes", &country.to_ascii_lowercase());
        }
        drop(pairs);
        url
    }
}

impl NominatimBuilder {
    /// Where the service is, a path included: `https://maps.example.com/nominatim`.
    /// It is https, without credentials, a query or a fragment, and may be on
    /// a private network.
    pub fn base_url(mut self, base_url: &str) -> Self {
        self.base_url = base_url.to_owned();
        self
    }

    /// Starts from `client`, for the app's own roots, crypto provider or proxy.
    /// Its user agent, redirects, retries, https-only and verbose settings are
    /// replaced.
    pub fn client(mut self, client: ClientBuilder) -> Self {
        self.client = client;
        self
    }

    /// How long to wait for a turn, and then again for the whole reply; 10 s
    /// each by default.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The service, without contacting it.
    ///
    /// # Panics
    ///
    /// If neither the process nor the [`client`](Self::client) has a rustls
    /// crypto provider.
    pub fn build(self) -> Result<Nominatim, Error> {
        let user_agent = self.user_agent?;
        let search = search_url(&self.base_url)?;
        let client = self
            .client
            .user_agent(user_agent)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .https_only(true)
            // It would log each request, and so the query.
            .connection_verbose(false)
            .build()
            .map_err(|error| Error::Client(error.without_url().into()))?;
        Ok(Nominatim {
            turns: Turns::at(search.host_str().unwrap_or_default()),
            search,
            client,
            timeout: self.timeout,
        })
    }
}

impl Geocoder for Nominatim {
    fn attribution(&self) -> Attribution {
        Attribution {
            text: "© OpenStreetMap contributors",
            link: "https://www.openstreetmap.org/copyright",
        }
    }

    fn geocode<'a>(&'a self, query: &'a Query) -> Lookup<'a> {
        Box::pin(self.look_up(query))
    }
}

/// The host alone: a self-hosted path may hold a key.
impl fmt::Debug for Nominatim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Nominatim")
            .field("host", &self.search.host_str())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for NominatimBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NominatimBuilder").finish_non_exhaustive()
    }
}

/// RFC 9110's `token`.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn search_url(base: &str) -> Result<Url, InvalidInput> {
    let mut url = Url::parse(base).map_err(InvalidInput::BaseUrl)?;
    if url.scheme() != "https" {
        return Err(InvalidInput::BaseUrlNotHttps);
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(InvalidInput::BaseUrlExtras);
    }
    let path = format!("{}/search", url.path().trim_end_matches('/'));
    url.set_path(&path);
    Ok(url)
}

/// reqwest's error names the URL, which holds the query.
fn no_answer(error: reqwest::Error) -> Error {
    let error = error.without_url();
    if error.is_timeout() {
        Error::TimedOut(error.into())
    } else {
        Error::NoAnswer(error.into())
    }
}

fn retry_after(headers: &HeaderMap, now: SystemTime) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    // u32, so that adding the wait to an Instant can't overflow.
    if let Ok(seconds) = value.parse::<u32>() {
        return Some(Duration::from_secs(seconds.into()));
    }
    let until = httpdate::parse_http_date(value).ok()?;
    Some(until.duration_since(now).unwrap_or_default())
}

/// Read as a `Value`, as serde's own errors on a typed shape quote the reply,
/// and the reply repeats the query.
fn candidates(body: &[u8], limit: u8) -> Result<Vec<Candidate>, BadReply> {
    let reply: Value = serde_json::from_slice(body).map_err(BadReply::NotJson)?;
    reply["features"]
        .as_array()
        .ok_or(BadReply::NoFeatures)?
        .iter()
        .take(limit.into())
        .map(|feature| candidate(feature).ok_or(BadReply::NoPoint))
        .collect()
}

fn candidate(feature: &Value) -> Option<Candidate> {
    let place = &feature["properties"]["geocoding"];
    // GeoJSON puts longitude first.
    let [longitude, latitude] =
        [0, 1].map(|axis| feature["geometry"]["coordinates"][axis].as_f64());
    Candidate::new(
        latitude?,
        longitude?,
        place["label"].as_str().unwrap_or_default(),
        precision(place["type"].as_str().unwrap_or_default()),
    )
    .ok()
}

fn precision(kind: &str) -> Precision {
    match kind {
        "house" => Precision::House,
        "street" => Precision::Street,
        "locality" => Precision::Locality,
        "district" => Precision::District,
        "city" => Precision::City,
        "county" => Precision::County,
        "state" => Precision::State,
        "country" => Precision::Country,
        _ => Precision::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_search_url_keeps_a_base_path_with_or_without_its_slash() {
        for (base, search) in [
            (
                Nominatim::PUBLIC_URL,
                "https://nominatim.openstreetmap.org/search",
            ),
            (
                "https://maps.example/osm",
                "https://maps.example/osm/search",
            ),
            (
                "https://10.0.0.7:8443/osm/",
                "https://10.0.0.7:8443/osm/search",
            ),
        ] {
            assert_eq!(search_url(base).unwrap().as_str(), search);
        }
    }

    #[test]
    fn a_base_url_is_https_and_nothing_but_a_place() {
        use InvalidInput::{BaseUrl, BaseUrlExtras, BaseUrlNotHttps};
        assert!(matches!(search_url("maps.example"), Err(BaseUrl(_))));
        assert_eq!(search_url("http://maps.example"), Err(BaseUrlNotHttps));
        for extra in [
            "user@maps.example",
            ":pw@maps.example",
            "maps.example?",
            "maps.example/#a",
        ] {
            assert_eq!(
                search_url(&format!("https://{extra}")),
                Err(BaseUrlExtras),
                "{extra}"
            );
        }
    }

    #[test]
    fn a_wait_is_seconds_or_a_date_and_junk_is_none() {
        let now = httpdate::parse_http_date("Fri, 01 Jan 2027 00:00:00 GMT").unwrap();
        let wait = |value: &str| {
            retry_after(
                &HeaderMap::from_iter([(RETRY_AFTER, value.parse().unwrap())]),
                now,
            )
        };
        assert_eq!(wait("120"), Some(Duration::from_secs(120)));
        assert_eq!(
            wait("Fri, 01 Jan 2027 00:01:30 GMT"),
            Some(Duration::from_secs(90))
        );
        assert_eq!(wait("Thu, 31 Dec 2026 00:00:00 GMT"), Some(Duration::ZERO));
        for junk in ["", "soon", "-5", "1.5", "99999999999999999999"] {
            assert_eq!(wait(junk), None, "{junk}");
        }
        assert_eq!(retry_after(&HeaderMap::new(), now), None);
    }

    #[test]
    fn every_documented_type_has_a_precision_and_any_other_is_unknown() {
        let kinds = [
            "house", "street", "district", "city", "county", "state", "country", "locality",
        ];
        for kind in kinds {
            assert_eq!(format!("{:?}", precision(kind)).to_lowercase(), kind);
        }
        for other in ["", "region", "place_of_worship"] {
            assert_eq!(precision(other), Precision::Unknown);
        }
    }
}
