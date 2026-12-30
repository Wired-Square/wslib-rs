use std::any::Any;

use axum::Router;
use axum::response::{IntoResponse, Response};
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::compression::CompressionLayer;
use wslib_http_error::ApiError;

use crate::EncoderCap;

/// `router` gzipped with at most [`EncoderCap::DEFAULT`] encoders at once, and
/// answering a panic as a 500 error body, what it said being the `source()` of
/// the [`ApiError`] in the response's extensions.
///
/// Wraps only what `router` already holds, so call it after the last route
/// and the fallback.
pub fn standard_layers<S: Clone + Send + Sync + 'static>(router: Router<S>) -> Router<S> {
    router.layer(
        ServiceBuilder::new()
            .layer(EncoderCap::default())
            .layer(CompressionLayer::new())
            .layer(CatchPanicLayer::custom(panicked)),
    )
}

fn panicked(payload: Box<dyn Any + Send>) -> Response {
    let cause = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("a panic");
    ApiError::internal("answer the request", cause.to_owned()).into_response()
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::extract::Request;
    use axum::http::{StatusCode, header};
    use axum::routing::get;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn a_panic_is_answered_the_error_body() {
        let app = standard_layers(
            Router::new().route("/boom", get(async || -> &'static str { panic!("sekrit") })),
        );
        let response = app
            .oneshot(Request::get("/boom").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({ "error": "could not answer the request" })
        );
    }

    #[tokio::test]
    async fn a_layer_outside_sees_what_a_panic_said() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let record = {
            let recorded = recorded.clone();
            move |response: Response| {
                let error = response.extensions().get::<ApiError>().expect("the error");
                let cause = error.source().expect("its cause").to_string();
                recorded.lock().unwrap().push((error.what(), cause));
                std::future::ready(response)
            }
        };
        let app = standard_layers(
            Router::new()
                .route("/str", get(async || -> &'static str { panic!("sekrit") }))
                .route(
                    "/string",
                    get(async || -> &'static str { panic!("sekrit {}", 2) }),
                ),
        )
        .layer(axum::middleware::map_response(record));
        for path in ["/str", "/string"] {
            let request = Request::get(path).body(Body::empty()).unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(bytes, r#"{"error":"could not answer the request"}"#);
        }
        let what = Some("answer the request");
        assert_eq!(
            *recorded.lock().unwrap(),
            [(what, "sekrit".into()), (what, "sekrit 2".into())]
        );
    }

    #[tokio::test]
    async fn a_large_body_is_gzipped_for_a_client_that_takes_it() {
        let app = standard_layers(Router::new().route("/big", get(async || "x".repeat(4096))));
        let response = app
            .oneshot(
                Request::get("/big")
                    .header(header::ACCEPT_ENCODING, "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers()[header::CONTENT_ENCODING], "gzip");
    }

    #[tokio::test]
    async fn the_encoder_cap_holds_on_the_standard_layers() {
        let app = standard_layers(Router::new().route("/big", get(async || "x".repeat(4096))));
        let gzipped = || {
            app.clone().oneshot(
                Request::get("/big")
                    .header(header::ACCEPT_ENCODING, "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
        };

        let mut held = Vec::new();
        for _ in 0..EncoderCap::DEFAULT {
            let gz = gzipped().await.unwrap();
            assert_eq!(gz.headers()[header::CONTENT_ENCODING], "gzip");
            held.push(gz);
        }
        let past = gzipped().await.unwrap();
        assert!(past.headers().get(header::CONTENT_ENCODING).is_none());

        drop(held);
        let after = gzipped().await.unwrap();
        assert_eq!(after.headers()[header::CONTENT_ENCODING], "gzip");
    }
}
