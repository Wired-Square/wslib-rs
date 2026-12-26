use std::error::Error;
use std::fmt;
use std::time::Duration;

use serde_json::Value;
use wslib_secret::Secret;

use crate::{Endpoint, Resolve};

const TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_PORT: u16 = 1883;

/// The Home Assistant Supervisor's Services API, asked for the MQTT broker it offers.
#[derive(Debug, Clone)]
pub struct Supervisor {
    base_url: String,
    token: Secret,
    http: reqwest::Client,
}

impl Supervisor {
    /// Where an add-on reaches the Supervisor; its token is the add-on's `SUPERVISOR_TOKEN`.
    pub const URL: &'static str = "http://supervisor";

    pub fn new(base_url: impl Into<String>, token: Secret) -> Self {
        Self {
            base_url: base_url.into(),
            token,
            http: reqwest::Client::new(),
        }
    }

    /// `GET /services/mqtt`: the broker, or `None` when the Supervisor answers with an error
    /// status, as it does when no broker is installed.
    pub async fn mqtt_service(&self) -> Result<Option<Endpoint>, SupervisorError> {
        let unreachable = |e| SupervisorError::caused(SupervisorErrorKind::Unreachable, e);
        let response = self
            .http
            .get(format!("{}/services/mqtt", self.base_url))
            .bearer_auth(self.token.expose())
            .timeout(TIMEOUT)
            .send()
            .await
            .map_err(unreachable)?;
        if !response.status().is_success() {
            return Ok(None);
        }
        let body = response.bytes().await.map_err(unreachable)?;
        let body: Value = serde_json::from_slice(&body)
            .map_err(|e| SupervisorError::caused(SupervisorErrorKind::Unparsable, e))?;
        parse(&body["data"]).map(Some)
    }
}

fn parse(data: &Value) -> Result<Endpoint, SupervisorError> {
    let text = |key: &str| data[key].as_str().filter(|s| !s.is_empty());
    let host = text("host").ok_or(SupervisorErrorKind::Unparsable)?;
    let port = match &data["port"] {
        Value::Null => Some(DEFAULT_PORT),
        Value::Number(port) => port.as_u64().and_then(|port| port.try_into().ok()),
        Value::String(port) => port.parse().ok(),
        _ => None,
    }
    .ok_or(SupervisorErrorKind::Unparsable)?;
    let mut endpoint = Endpoint::new(host, port).tls(data["ssl"].as_bool().unwrap_or(false));
    endpoint.username = text("username").map(str::to_owned);
    endpoint.password = text("password").map(Secret::new);
    Ok(endpoint)
}

impl Resolve for Supervisor {
    type Error = SupervisorError;

    fn resolve(
        &mut self,
    ) -> impl Future<Output = Result<Endpoint, SupervisorError>> + Send + 'static + use<> {
        let supervisor = self.clone();
        async move {
            supervisor
                .mqtt_service()
                .await?
                .ok_or_else(|| SupervisorErrorKind::NoneOffered.into())
        }
    }
}

/// Why the Supervisor gave no broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SupervisorErrorKind {
    Unreachable,
    /// The answer is not JSON, or names no host or no usable port.
    Unparsable,
    /// It answered with an error status, as it does when no broker is installed.
    NoneOffered,
}

impl fmt::Display for SupervisorErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unreachable => "the Supervisor could not be asked for its MQTT broker",
            Self::Unparsable => "the Supervisor's MQTT service could not be read",
            Self::NoneOffered => "the Supervisor offers no MQTT broker",
        })
    }
}

/// The Supervisor gave no broker.
#[derive(Debug)]
pub struct SupervisorError {
    kind: SupervisorErrorKind,
    cause: Option<Box<dyn Error + Send + Sync>>,
}

impl SupervisorError {
    fn caused(kind: SupervisorErrorKind, cause: impl Error + Send + Sync + 'static) -> Self {
        Self {
            kind,
            cause: Some(Box::new(cause)),
        }
    }

    pub fn kind(&self) -> SupervisorErrorKind {
        self.kind
    }
}

impl From<SupervisorErrorKind> for SupervisorError {
    fn from(kind: SupervisorErrorKind) -> Self {
        Self { kind, cause: None }
    }
}

impl fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)
    }
}

impl Error for SupervisorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.cause
            .as_deref()
            .map(|cause| cause as &(dyn Error + 'static))
    }
}
