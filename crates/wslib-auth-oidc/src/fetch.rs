use std::error::Error as StdError;
use std::sync::Arc;
use std::time::Duration;

pub(crate) type Cause = Arc<dyn StdError + Send + Sync>;

pub(crate) fn source(cause: &Option<Cause>) -> Option<&(dyn StdError + 'static)> {
    cause.as_deref().map(|e| e as &(dyn StdError + 'static))
}

pub(crate) struct Failure {
    pub why: String,
    pub source: Option<Cause>,
    pub status: Option<reqwest::StatusCode>,
}

impl Failure {
    pub fn status(status: reqwest::StatusCode) -> Self {
        Self {
            why: format!("HTTP {status}"),
            source: None,
            status: Some(status),
        }
    }

    pub fn caused(why: &str, source: impl StdError + Send + Sync + 'static) -> Self {
        Self {
            why: why.into(),
            source: Some(Arc::new(source)),
            status: None,
        }
    }
}

pub(crate) async fn get(
    http: &reqwest::Client,
    url: &str,
    timeout: Duration,
) -> Result<Vec<u8>, Failure> {
    let answer = send(http.get(url), timeout).await?;
    let status = answer.status();
    if !status.is_success() {
        return Err(Failure::status(status));
    }
    body(answer).await
}

pub(crate) async fn send(
    request: reqwest::RequestBuilder,
    timeout: Duration,
) -> Result<reqwest::Response, Failure> {
    request
        .timeout(timeout)
        .send()
        .await
        .map_err(|e| Failure::caused("the request failed", e))
}

pub(crate) async fn body(answer: reqwest::Response) -> Result<Vec<u8>, Failure> {
    answer
        .bytes()
        .await
        .map(Vec::from)
        .map_err(|e| Failure::caused("the body did not arrive", e))
}
