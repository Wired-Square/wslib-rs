# wslib-http-error

One error body on the wire for every HTTP API, so a frontend handles every
failure the same way:

```json
{ "error": "the username is already taken", "code": "username_taken" }
```

`error` is a sentence for a person. `code` is optional, `snake_case`, and the
app's own vocabulary; no status gets one by default. Any other fields sit
beside them.

```rust
use wslib_http_error::ApiError;
use wslib_http_error::extract::{Json, Path, method_not_allowed};

async fn rename(Path(id): Path<u64>, Json(body): Json<Rename>) -> Result<Json<User>, ApiError> {
    let user = store::user(id)
        .await
        .map_err(|e| ApiError::internal("read the user", e))?;
    let user = user.ok_or_else(|| ApiError::not_found(format!("no such user: {id}")))?;
    if user.name == body.name {
        return Err(ApiError::conflict("that is already its name").with_code("unchanged"));
    }
    // ...
}

let app = Router::new()
    .route("/api/users/{id}", patch(rename))
    .method_not_allowed_fallback(method_not_allowed)
    .layer(axum::middleware::map_response(record));
```

## Recording why a request failed

The client is told only "could not read the user". **The crate logs nothing,
so an app that does not record the cause loses it.** An `ApiError` response
carries the `ApiError` in its extensions: `status()`, `what()`, and the cause
as its `source()`. One middleware records them, with wslib-error and
wslib-telemetry (`default-features = false` is enough):

```rust
use std::error::Error;
use wslib_error::Chain;
use wslib_telemetry::foreign_error;

async fn record(mut response: Response) -> Response {
    if let Some(error) = response.extensions_mut().remove::<ApiError>()
        && let Some(cause) = error.source()
    {
        let (status, what) = (error.status().as_u16(), error.what());
        let cause = foreign_error(&Chain::new(cause));
        tracing::error!(status, what, cause, "request failed");
    }
    response
}
```

- `wslib_telemetry::foreign_error` strips the credentials from every URL in
  the chain and cuts the line at 512 bytes. The cause is as the app gave it,
  and an HTTP client's error can name `https://user:password@host`, so never
  log it without that.
- **Record the cause through `wslib_error::Chain`, never with `{:?}`.** A
  database error's `Debug` can hold the row that failed a check. The
  `ApiError`'s own `Debug` withholds the cause.
- **A cause's `Display` can hold the row too.** sqlx's Postgres error displays
  the server's message alone, but tokio-postgres's `DbError` adds `DETAIL`,
  so `Chain` writes it. An app on tokio-postgres records the `code()` and
  `message()` of `Error::as_db_error` instead. Any cause can name a person or
  a path, so treat the log as private.
- The recorder takes the `ApiError` out of the response, so where a request
  passes two recorders, the inner one records and the outer finds nothing.
  wslib-appliance-core has one round every route mounted on it, so an app
  there needs none of its own.
- Put the layer inside any that builds a new response from this one, such as
  an HTML error page, since the extensions go with the old one.
- An `ApiError` that is handled rather than answered, or converted into a
  response of the app's own, reaches no layer; that code reads `source()`.

## What's here

- **`ApiErrorBody`**: the body, with `extra` flattened beside `error` and
  `code`. Feature `ts` derives its TypeScript with ts-rs 11.
- **`ApiError`**: a status, a body and headers. A constructor per common
  status (`bad_request`, `unauthorised`, `forbidden`, `not_found`,
  `method_not_allowed`, `conflict`, `payload_too_large`,
  `unsupported_media_type`, `unprocessable`, `too_many_requests` with
  `Retry-After`), then `with_code`, `with_field` and `with_header`.
  `internal(what, cause)`, `unavailable` and, for an upstream service's
  failure, `bad_gateway` answer "could not {what}" and keep the cause as
  their `source()`: an error, which stays typed, or a `&'static str` or
  `String` where there is none. It is in neither the body, the `Display` nor
  the `Debug`.
- **`extract`** (feature `axum`, on by default): `Json`, `Query` and `Path`
  whose rejections are `ApiError`s at axum's status (400, 413, 415 or 422),
  and `method_not_allowed` for `Router::method_not_allowed_fallback`.
  `ApiError` is an axum `IntoResponse` under the same feature; its response
  carries the `ApiError` in its extensions, and a clone of the `ApiErrorBody`
  for an outer layer to recognise and re-render it, as an HTML page for a
  browser, say.

Without `axum`, the crate is the body and the error alone, for a types crate
that generates the frontend's TypeScript.
