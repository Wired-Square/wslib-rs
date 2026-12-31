# Changelog

## 0.2.1

- Docs: a database error's `Display` can hold the row that failed a check, as
  its `Debug` can. The README said it could not, which is true of sqlx and not
  of tokio-postgres, whose `DbError` displays `DETAIL`. **An app that records
  a tokio-postgres error through `Chain` may have rows in its log:** the README
  says what to record instead. No code change.

## 0.2.0

- The crate no longer logs, and `tracing` and wslib-telemetry are gone. An app
  that relied on the `request failed` line for the cause of a 500 or 503 now
  records it itself, or nothing does: the README has the layer. An app on
  wslib-appliance-core 0.3.0 has it recorded there.
- `ApiError::internal` and `unavailable` take the cause as `impl Into<Box<dyn
  Error + Send + Sync>>` in place of `impl Display`: an owned error, a
  `&'static str` or a `String`. **A call that passed wslib-error's
  `Chain::new(&e)` passes `e` itself.** An error comes back typed through
  `source()`.
- An `ApiError` response carries the `ApiError` in its extensions, beside its
  `ApiErrorBody`, for a middleware to read its `status()`, `what()` (new) and
  `source()`. The cause is as it was given: URL credentials, which the log
  line had stripped, are the app's to strip, with
  `wslib_telemetry::foreign_error` over wslib-error's `Chain`.
- `ApiError::bad_gateway`: a 502 for an upstream service's failure, worded as
  `internal` is and keeping its cause the same way.
- `ApiError`'s `Debug` says that there is a cause and withholds it, as a
  database error's `Debug` can hold the row. Record a cause by its `Display`,
  never with `{:?}`; for tokio-postgres see 0.2.1.

## 0.1.3

- Docs: `ApiError::internal` and `unavailable` log `cause` by its `Display`,
  so for an error with causes pass wslib-error's `Chain`, which writes them
  all. No code change.

## 0.1.2

- Dependency floor raised to match the crates it shares a graph with:
  axum 0.8.7 (was 0.8). No change to the API.

## 0.1.1

- `internal` and `unavailable` log their cause through
  `wslib_telemetry::foreign_error`: a URL's userinfo is stripped and the cause
  cut to 512 bytes.
- An `ApiError` response carries a clone of its `ApiErrorBody` in its
  extensions, so an outer layer can recognise it and re-render it, as an HTML
  page for a browser, say.
- `ApiError` is boxed inside, one pointer wide, so `Result<_, ApiError>` no
  longer trips clippy's `result_large_err`.

## 0.1.0

- `ApiErrorBody`: `{"error": <sentence>, "code"?: <snake_case>}` with the
  app's own fields flattened beside them. Feature `ts` generates its
  TypeScript with ts-rs 11.
- `ApiError`: a status, its body and its headers, with a constructor per
  common status, `with_code`, `with_field` and `with_header`, and axum's
  `IntoResponse` behind the default feature `axum`. `too_many_requests` sets
  `Retry-After` in whole seconds. `internal` and `unavailable` answer "could
  not {what}" and log the cause.
- `extract`: `Json`, `Query` and `Path` refusing with an `ApiError` at axum's
  status, and `method_not_allowed` for axum's 405 fallback.
