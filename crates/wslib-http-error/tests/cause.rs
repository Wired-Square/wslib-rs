#![cfg(feature = "axum")]

use std::error::Error;
use std::{fmt, io};

use axum::Router;
use axum::body::Body;
use axum::response::Response;
use axum::routing::get;
use http_body_util::BodyExt;
use tower::ServiceExt;
use wslib_error::Chain;
use wslib_http_error::ApiError;

#[derive(Debug)]
struct Unsent(io::Error);

impl fmt::Display for Unsent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the hook was not sent")
    }
}

impl Error for Unsent {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0)
    }
}

fn unsent() -> Unsent {
    Unsent(io::Error::other(
        "error sending request for url (https://user:pass@host.invalid/hook)",
    ))
}

async fn answered(error: impl Fn() -> ApiError + Clone + Send + Sync + 'static) -> Response {
    let request = http::Request::get("/").body(Body::empty()).unwrap();
    Router::new()
        .route("/", get(move || std::future::ready(error())))
        .oneshot(request)
        .await
        .unwrap()
}

/// The cause as the README has an app record it.
fn recorded(response: &Response) -> Option<String> {
    let error = response.extensions().get::<ApiError>()?;
    assert_eq!(error.what().is_some(), error.source().is_some());
    let cause = Chain::new(error.source()?);
    Some(wslib_telemetry::foreign_error(&cause))
}

#[tokio::test]
async fn an_app_records_the_whole_cause_of_a_failure_without_its_url_credentials() {
    for error in [
        || ApiError::internal("notify", unsent()),
        || ApiError::unavailable("notify", unsent()),
        || ApiError::bad_gateway("notify", unsent()),
    ] {
        assert_eq!(
            recorded(&answered(error).await).as_deref(),
            Some(
                "the hook was not sent: error sending request for url \
                 (https://redacted@host.invalid/hook)"
            )
        );
    }
}

#[tokio::test]
async fn a_cause_is_never_in_the_body_or_the_headers() {
    for error in [
        || ApiError::internal("notify", unsent()),
        || ApiError::unavailable("notify", unsent()),
        || ApiError::bad_gateway("notify", unsent()),
    ] {
        let response = answered(error).await;
        let headers = format!("{:?}", response.headers());
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, r#"{"error":"could not notify"}"#);
        assert!(!headers.contains("host.invalid"), "{headers}");
    }
}

#[tokio::test]
async fn a_refusal_has_no_cause_to_record() {
    let response = answered(|| ApiError::conflict("taken")).await;
    assert!(response.extensions().get::<ApiError>().is_some());
    assert_eq!(recorded(&response), None);
}
