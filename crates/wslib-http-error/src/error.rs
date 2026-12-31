use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use serde_json::Value;

use crate::ApiErrorBody;

/// A refused request: its status, its [`ApiErrorBody`] and any headers it
/// answers with.
///
/// The cause of an [`internal`](Self::internal),
/// [`unavailable`](Self::unavailable) or [`bad_gateway`](Self::bad_gateway)
/// failure is its `source()`, as it was given, credentials in a URL included.
/// Record it by its `Display`, through `wslib_error::Chain`, and never by its
/// `Debug`, which for a database error can hold the row, as tokio-postgres's
/// `Display` can too. This type's own `Debug` says only that there is one.
#[derive(Clone)]
pub struct ApiError(Box<Parts>);

#[derive(Clone)]
struct Parts {
    status: StatusCode,
    body: ApiErrorBody,
    headers: HeaderMap,
    failure: Option<Failure>,
}

#[derive(Clone)]
struct Failure {
    what: &'static str,
    cause: Arc<dyn Error + Send + Sync>,
}

impl fmt::Debug for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("ApiError");
        debug
            .field("status", &self.0.status)
            .field("body", &self.0.body)
            .field("headers", &self.0.headers);
        if self.0.failure.is_some() {
            debug.field("source", &format_args!("(withheld)"));
        }
        debug.finish()
    }
}

impl ApiError {
    pub fn new(status: StatusCode, sentence: impl Into<String>) -> Self {
        Self(Box::new(Parts {
            status,
            body: ApiErrorBody::new(sentence),
            headers: HeaderMap::new(),
            failure: None,
        }))
    }

    pub fn bad_request(sentence: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, sentence)
    }

    pub fn unauthorised(sentence: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, sentence)
    }

    pub fn forbidden(sentence: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, sentence)
    }

    pub fn not_found(sentence: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, sentence)
    }

    pub fn method_not_allowed(sentence: impl Into<String>) -> Self {
        Self::new(StatusCode::METHOD_NOT_ALLOWED, sentence)
    }

    pub fn conflict(sentence: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, sentence)
    }

    pub fn payload_too_large(sentence: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, sentence)
    }

    pub fn unsupported_media_type(sentence: impl Into<String>) -> Self {
        Self::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, sentence)
    }

    pub fn unprocessable(sentence: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, sentence)
    }

    /// A 429 with `Retry-After` in whole seconds, rounded up.
    pub fn too_many_requests(sentence: impl Into<String>, retry_after: Duration) -> Self {
        let seconds = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
        Self::new(StatusCode::TOO_MANY_REQUESTS, sentence)
            .with_header(header::RETRY_AFTER, HeaderValue::from(seconds))
    }

    /// A 500 answering "could not {what}". `cause` is the error's `source()`
    /// and never reaches the client; nothing records it unless the app does.
    pub fn internal(what: &'static str, cause: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::failed(StatusCode::INTERNAL_SERVER_ERROR, what, cause.into())
    }

    /// A 503 phrased as [`internal`](Self::internal) is, keeping its cause the same way.
    pub fn unavailable(what: &'static str, cause: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::failed(StatusCode::SERVICE_UNAVAILABLE, what, cause.into())
    }

    /// A 502 for an upstream service's failure, phrased as
    /// [`internal`](Self::internal) is and keeping its cause the same way.
    pub fn bad_gateway(what: &'static str, cause: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::failed(StatusCode::BAD_GATEWAY, what, cause.into())
    }

    fn failed(status: StatusCode, what: &'static str, cause: Box<dyn Error + Send + Sync>) -> Self {
        let mut error = Self::new(status, format!("could not {what}"));
        let cause = cause.into();
        error.0.failure = Some(Failure { what, cause });
        error
    }

    /// The app's own `snake_case` code for this refusal.
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.0.body.code = Some(code.into());
        self
    }

    /// A field of the app's own, beside `error` and `code` in the body.
    pub fn with_field(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.0.body.extra.insert(name.into(), value.into());
        self
    }

    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.0.headers.insert(name, value);
        self
    }

    /// What a failure's constructor was told could not be done; `None` for a refusal.
    pub fn what(&self) -> Option<&'static str> {
        self.0.failure.as_ref().map(|failure| failure.what)
    }

    pub fn status(&self) -> StatusCode {
        self.0.status
    }

    pub fn body(&self) -> &ApiErrorBody {
        &self.0.body
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.0.headers
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.body.error)
    }
}

impl Error for ApiError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.failure.as_ref().map(|failure| &*failure.cause as _)
    }
}

/// The response carries the `ApiError` in its extensions, for an outer layer to
/// record its cause, and a clone of its [`ApiErrorBody`], for one to recognise
/// the answer and re-render it.
#[cfg(feature = "axum")]
impl axum::response::IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        let body = self.0.body.clone();
        let mut response =
            (self.0.status, self.0.headers.clone(), axum::Json(&body)).into_response();
        response.extensions_mut().insert(body);
        response.extensions_mut().insert(self);
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_constructor_answers_its_status() {
        for (error, status) in [
            (ApiError::bad_request("x"), StatusCode::BAD_REQUEST),
            (ApiError::unauthorised("x"), StatusCode::UNAUTHORIZED),
            (ApiError::forbidden("x"), StatusCode::FORBIDDEN),
            (ApiError::not_found("x"), StatusCode::NOT_FOUND),
            (
                ApiError::method_not_allowed("x"),
                StatusCode::METHOD_NOT_ALLOWED,
            ),
            (ApiError::conflict("x"), StatusCode::CONFLICT),
            (
                ApiError::payload_too_large("x"),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (
                ApiError::unsupported_media_type("x"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                ApiError::unprocessable("x"),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                ApiError::too_many_requests("x", Duration::ZERO),
                StatusCode::TOO_MANY_REQUESTS,
            ),
            (
                ApiError::internal("x", "y"),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (ApiError::bad_gateway("x", "y"), StatusCode::BAD_GATEWAY),
            (
                ApiError::unavailable("x", "y"),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            assert_eq!(error.status(), status);
        }
    }

    #[test]
    fn an_internal_failure_names_the_attempt_and_not_the_cause() {
        let error = ApiError::internal("read the audit log", "no such column: sekrit in /var/x.db");
        assert_eq!(error.to_string(), "could not read the audit log");
        assert!(error.body().extra.is_empty());
    }

    #[test]
    fn a_failure_keeps_its_cause_typed_through_a_clone_and_a_refusal_has_none() {
        let refused = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let error = ApiError::unavailable("open the port", refused).clone();
        let cause = error
            .source()
            .and_then(|e| e.downcast_ref::<std::io::Error>());
        assert_eq!(
            cause.map(std::io::Error::kind),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        assert!(ApiError::conflict("taken").source().is_none());
    }

    #[test]
    fn a_cause_may_be_plain_text() {
        for error in [
            ApiError::internal("save", "the disk is full"),
            ApiError::internal("save", "the disk is full".to_string()),
        ] {
            let cause = error.source().map(ToString::to_string);
            assert_eq!(cause.as_deref(), Some("the disk is full"));
            assert_eq!(error.to_string(), "could not save");
            assert_eq!(error.what(), Some("save"));
        }
        assert_eq!(ApiError::conflict("taken").what(), None);
    }

    #[test]
    fn debug_shows_neither_the_debug_nor_the_text_of_a_cause() {
        #[derive(Debug)]
        #[allow(dead_code)]
        struct CheckFailed {
            detail: &'static str,
        }
        impl fmt::Display for CheckFailed {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("the row violates a check")
            }
        }
        impl Error for CheckFailed {}

        let detail = "Failing row contains (Jo, 4 Example St)";
        let error = ApiError::internal("save the address", CheckFailed { detail });
        for debug in [format!("{error:?}"), format!("{error:#?}")] {
            assert!(!debug.contains("Example St"), "{debug}");
            assert!(!debug.contains("violates a check"), "{debug}");
            assert!(debug.contains("could not save the address"), "{debug}");
            assert!(debug.contains("withheld"), "{debug}");
        }
    }

    #[test]
    fn retry_after_rounds_up_to_whole_seconds() {
        let error = ApiError::too_many_requests("wait", Duration::from_millis(89_001));
        assert_eq!(error.headers()[header::RETRY_AFTER], "90");
    }

    #[test]
    fn an_error_is_small_enough_to_return_by_value() {
        assert!(size_of::<ApiError>() <= 2 * size_of::<usize>());
    }

    #[cfg(feature = "axum")]
    #[tokio::test]
    async fn a_layer_finds_the_body_on_the_response_and_re_renders_it() {
        use axum::Router;
        use axum::response::{Html, IntoResponse, Response};
        use axum::routing::get;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let as_page = |response: Response| match response.extensions().get::<ApiErrorBody>() {
            Some(body) => {
                let page = Html(format!("<p>{}</p>", body.error));
                (response.status(), page).into_response()
            }
            None => response,
        };
        let app = Router::new()
            .route("/", get(async || ApiError::conflict("taken")))
            .route("/fine", get(async || "fine"))
            .layer(tower::util::MapResponseLayer::new(as_page));

        let request = |uri| {
            http::Request::get(uri)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        let response = app.clone().oneshot(request("/")).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes, "<p>taken</p>");
        let response = app.oneshot(request("/fine")).await.unwrap();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes, "fine");
    }

    #[cfg(feature = "axum")]
    #[tokio::test]
    async fn the_response_carries_status_headers_and_body() {
        use axum::response::IntoResponse;
        use http_body_util::BodyExt;

        let response = ApiError::too_many_requests("slow down", Duration::from_secs(5))
            .with_code("rate_limited")
            .with_field("attempts", 6)
            .into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "5");
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            serde_json::json!({ "error": "slow down", "code": "rate_limited", "attempts": 6 })
        );
    }
}
