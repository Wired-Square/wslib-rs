# wslib-http-scaffold

The HTTP scaffold under an axum app: its single-page bundle, a health and a
version route, and the standard layers. Every refusal is a
[`wslib-http-error`](../wslib-http-error) body.

```rust
use wslib_http_scaffold::{Spa, health, standard_layers, version};

let app = Router::new()
    .nest("/api", api)
    .merge(health())
    .merge(version(env!("CARGO_PKG_VERSION"), env!("WSLIB_BUILD_ID")))
    .method_not_allowed_fallback(wslib_http_scaffold::wslib_http_error::extract::method_not_allowed)
    .fallback_service(Spa::from_dir("/usr/share/my-app/ui"));
let app = standard_layers(app);
```

## What's here

- **`Spa`**: the bundle as a fallback service, from disk (`from_dir`) or
  compiled in with rust-embed (`embedded::<Ui>()`, feature `embed`). An
  unmatched path answers `index.html`. A path whose first segment is reserved
  (`api` unless `reserving` replaces it) is a 404, judged on the path after
  percent-decoding and `.` and `..`, so `//api/x`, `/%2Fapi/x` and
  `/ui/../api/x` are refused too. `assets/` is `public, max-age=31536000,
  immutable` and a missing asset there is a 404, never the page; everything
  else is `no-store`. A `.gz` beside a file is sent to a client taking gzip.
  `index.html` is read once, when the `Spa` is built, and served from memory
  with a gzip made then; a bundle without one answers the page with a 404,
  and `has_page` says so.
  `from_dir_with_page(dir, page)` serves `page` in place of the
  `index.html` on disk, for an app that read it already.
  `first_segment_is(path, "api")` is the reserved-prefix rule on its own.
- **`Spa::base(base)`**: the page rendered once with `<base href="{base}">`,
  its gzip stored, so it passes the encoder cap.
- **`Spa::base_from(hook)`**: `hook` names a `BasePath` per request (or none),
  and `index.html` is then served with `<base href="{base}">` first in its
  `<head>` (or the page's own `<base>` rewritten to it), so a bundle with
  page-relative asset links runs under any prefix. That page is made per
  request; when `hook` names none, the page is `base`'s or the plain one.
  Assets and other files are untouched; an error from `hook` answers the
  page's requests and no file's.
- **`BasePath`**: `/` or `/`-separated segments of letters, digits, `-`, `.`,
  `_` and `~` ending in `/`, never `.` or `..`, so it needs no escaping in a
  URL, a cookie or an attribute. Deserialises from a string.
- **`health`** and **`health_with(ready)`**: `GET /healthz` answering
  `{"status":"ok"}`, or `ready`'s error while it fails.
- **`version(version, build)`**: `GET /version` answering
  `{"version", "build"}`; `build` is wslib-build-id's `WSLIB_BUILD_ID`.
- **`attachment(content_type, filename, body)`**: a response a browser saves
  as `filename` rather than renders, marked `no-store`.
- **`standard_layers`**: gzip compression, and a panic answered as a 500 error
  body. Call it last; it wraps only what the router already holds. It logs
  nothing. What a panic said is the `source()` of the `ApiError` in the
  response's extensions, so wslib-http-error's recording middleware goes
  outside it, as does an app's own `tower_http::trace::TraceLayer`:
  `standard_layers(app).layer(map_response(record))`.
- **`EncoderCap`**: at most 64 gzip encoders (~235 KB each) live at once, in
  `standard_layers` already. A request that finds none free is served
  uncompressed, not queued. A hand-built stack puts `EncoderCap::new(n)`
  outside `CompressionLayer`; the other way round compiles and caps nothing.
  A handler serving a body stored compressed calls `restore_accept_encoding`
  first and returns through `mark_stored`, so it passes the cap with no
  permit.
- **`accepts_gzip(headers)`**: whether a request takes gzip, by RFC 9110:
  `gzip` or `x-gzip` above `q=0`, else `*` above it when gzip is not named.
- **`BasePath` alone**: `default-features = false` drops the `server`
  feature and with it every HTTP dependency.
