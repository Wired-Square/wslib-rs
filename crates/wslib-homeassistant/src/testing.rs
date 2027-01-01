//! For an app's tests: requests as Home Assistant's ingress proxy sends them,
//! and, with the `location` feature, what it says of its location.

use std::net::SocketAddr;

use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request};

use crate::ingress::{DISPLAY_NAME, SUPERVISOR, USER_ID, USER_NAME};
#[cfg(feature = "location")]
pub use config::Config;

#[cfg(feature = "location")]
mod config {
    use serde_json::{Value, json};

    use crate::location::Location;

    /// A Home Assistant's `/api/config`, as far as this crate reads it. What is
    /// set is not checked, so a test can send what Home Assistant should not.
    #[derive(Clone)]
    pub struct Config(Value);

    impl Config {
        /// One that nobody has set up: at 0, 0, on UTC, in no country.
        pub fn new() -> Self {
            Self(json!({ "latitude": 0, "longitude": 0, "time_zone": "UTC", "country": null }))
        }

        pub fn coordinates(mut self, latitude: f64, longitude: f64) -> Self {
            self.0["latitude"] = latitude.into();
            self.0["longitude"] = longitude.into();
            self
        }

        pub fn time_zone(mut self, name: &str) -> Self {
            self.0["time_zone"] = name.into();
            self
        }

        pub fn country(mut self, code: &str) -> Self {
            self.0["country"] = code.into();
            self
        }

        /// The reply's body, for a loopback server of the test's own.
        pub fn json(&self) -> String {
            self.0.to_string()
        }

        /// What a read of it gives, without a server.
        pub fn location(&self) -> Location {
            Location::read(&self.0)
        }
    }

    impl Default for Config {
        fn default() -> Self {
            Self::new()
        }
    }
}

/// `request` as if its connection came from the Supervisor.
pub fn trusted<B>(mut request: Request<B>) -> Request<B> {
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(SUPERVISOR, 40000)));
    request
}

/// The `X-Remote-User-*` headers the proxy names a user with.
#[derive(Clone, Debug)]
pub struct RemoteUser {
    id: String,
    name: Option<String>,
    display_name: Option<String>,
}

impl RemoteUser {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: None,
            display_name: None,
        }
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn display_name(mut self, display_name: impl Into<String>) -> Self {
        self.display_name = Some(display_name.into());
        self
    }

    /// `request` carrying these headers; panics on a value no header can hold.
    pub fn on<B>(self, mut request: Request<B>) -> Request<B> {
        let headers = request.headers_mut();
        for (name, value) in [
            (USER_ID, Some(self.id)),
            (USER_NAME, self.name),
            (DISPLAY_NAME, self.display_name),
        ] {
            if let Some(value) = value {
                let value = HeaderValue::try_from(value).expect("a header value");
                headers.insert(name, value);
            }
        }
        request
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::routing::get;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::ingress::{Caller, Peers, gate};

    #[tokio::test]
    async fn a_trusted_request_naming_a_user_passes_the_gate_as_that_caller() {
        let app = gate(
            Router::new().route(
                "/who",
                get(async |caller: Option<Caller>| format!("{caller:?}")),
            ),
            &Peers::home_assistant(),
        );
        let request = || Request::get("/who").body(Body::empty()).unwrap();

        let refused = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);

        let named = RemoteUser::new("a1").name("admin").display_name("Admin");
        let response = app.oneshot(named.on(trusted(request()))).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            body,
            r#"Some(Caller { id: "a1", name: "admin", display_name: Some("Admin") })"#
        );
    }
}
