# wslib-appliance-core

The router, the authority and the workers under an appliance's backends:
`wslib-appliance-server` (behind a console or an ingress proxy),
`wslib-appliance-https` (its own TLS listener, with sessions) and
`wslib-appliance-service` (a desktop service). A product names one of those;
this crate supplies what its routes are written against.

## What a product's routes use

- **The rungs**: `Viewer`, `Operator`, `Admin`, `HostAdmin` and `SessionAdmin`
  extract the caller at that role or above, each yielding its `Identity`;
  `Unclaimed` is the first account's offer on a box with none. A control
  socket satisfies `Viewer`, `Operator` and `Admin` up to its ceiling, except
  on routes raised to `HostAdmin`, and never `SessionAdmin` or `HostAdmin`.
  A handler whose answer varies by role asks `Identity::satisfies(role)`.
  `Unclaimed::hold(&store)` begins the first account's write, re-checking
  that nobody claimed the box in between.
- **`Mount`**: routes on a state of the product's own beside
  `ApplianceState`, with any rows they add to Settings › About.
- **`ApiError`**, rendered as `wslib-http-error`'s body, and `audit!`, which
  writes a row to the audit log for a change a route made, or with
  `audit!(warn: ..)` for one it refused. A name of the product's that reaches
  an audit row goes through `clean_name` first. A mounted route may answer
  wslib-http-error's `ApiError` instead. Either way the client reads only what
  was attempted, and the cause is a `Notice` (below). A product adds no
  recorder of its own round the chassis, and one inside a mount takes the
  `ApiError` out of the response, or the failure is told twice.
- **`Logs`**: the ring the Logs screen reads, capturing the product's crates
  named to `logs` and no others. Code with no `ApplianceState` emits an
  `audit` event instead of calling `audit!`, and it becomes a row. Name every
  crate of the product's, the one that logs each `Notice` (below) included:
  what any other logs is not on the screen, and its `audit` events are
  dropped. A field named like a credential is captured as `[redacted]`, a
  backstop behind `wslib_secret::Secret`.
- **`TaskTable`**, which is wslib-tasks's, and `spawn_sweeper`, for work that
  runs beside the routes, and `feed`/`sse` for live views. Both workers take a
  callback for what goes wrong.
- **`tls`**: the serving pair, and outbound trust in the OS store, pinned
  hosts and installed authorities (below).

## What the appliance tells its app

This crate logs nothing. The server and `daemon` each take a callback, called
with a `Notice` for each thing that happens outside an answer: a request that
failed and why, an audit row the store refused, a serving pair replaced, a
registered task that panicked. An app that logs every one:

```rust
fn log_notice(notice: Notice) {
    let cause = notice
        .source()
        .map(|cause| wslib_telemetry::foreign_error(&wslib_error::Chain::new(cause)));
    match notice.severity() {
        Severity::Error => tracing::error!(cause, "{notice}"),
        Severity::Warning => tracing::warn!(cause, "{notice}"),
        Severity::Info => tracing::info!(cause, "{notice}"),
    }
}
```

A cause is raw. `foreign_error` strips the credentials of a URL in it; what a
database driver writes may still quote a row. The callback must not block,
and a panic in it unwinds into the task that raised the notice.

## Asking again

A route whose consequence outlives the request, such as a factory reset,
takes the `Reached` extractor and a `Reauthentication` body and calls
`reauthenticate(&app, &who, &reached, proof, "factory reset")`. A route that
wants a second factor too while TOTP is on takes a `FactorProof` and calls
`prove_caller`. The control socket has nothing to prove and is answered 404,
so a route that must refuse it takes `SessionAdmin`.

A passkey ceremony runs only when the browser's address names the port the
listener serves: every TLS listener puts a `ServingPort` on each request, or
its ceremonies are refused. A console that signs its own callers in nests
`second_factor_routes` over its `HostSessions` and hands what
`authenticate` returned to `password_proved`.

## Dialling out

A product's HTTP client is built on `app.outbound.client_config()`, whose
verifier reads the store's pins and authorities live on every handshake. A
pooled connection outlives a removal, so rebuild clients when the tables
change:

```rust
let client = reqwest::Client::builder()
    .use_preconfigured_tls(app.outbound.client_config())
    .build()?;

let mut trust = app.outbound.subscribe();
while let Some(Ok(())) = stop.run_until_cancelled(trust.changed()).await {
    rebuild_clients();
}
```

- A pin is the whole identity: name and expiry go unchecked, and an expired
  pin still connects. An authority's own dates are not checked either.
- The OS store is read in the background at start and kept for the life of
  the process, so a `ca-certificates` upgrade is seen at the next restart.
  An unpinned dial before that read lands waits for it, at most 30 s.
- A static musl binary never resolves `.local`: dial an mDNS host by
  address.
- `app.outbound.judge(target)` dials once and returns the `Peer` a host
  presents with the `tls::Verdict` that verifier reaches on it: `Pinned`,
  `Trusted` or `Refused`, for showing before a destination is saved.

On a backend with its own TLS listener, `app.tls` is the serving pair:
`replaceable()` says, before a transaction, whether `install_pem` would
refuse, and `pair()` reads both halves for a backup. On a backend with no
pair each answers `TlsError::Unsupported`.

A named pair's directory, such as a Docker volume, is kept `0700` or `0750`
and owned by the service user: where others may write, an interrupted
write's record may have been planted, so every start refuses it. The
product's `main` dispatches `tls discard-pending` to
`tls::discard_pending(&bootstrap.tls)`, which moves the record aside, so a
distroless image recovers with
`docker run --rm -v <vol>:/state <image> tls discard-pending`.

## A crypto provider

This crate enables no rustls provider. Install one before serving, or
building refuses with `ServeError::NoCryptoProvider`:

```rust
let _ = rustls::crypto::ring::default_provider().install_default();
```

## Features

- `testing`: the harness-free half of a backend's test harness (a request
  builder, body readers, a TLS peer to dial, a passkey), for a product's tests.
  Its TLS peers, authorities and `self_signed` need a provider the test
  installs, such as a `rustls` dev-dependency with `ring`.
- `sessions`: `backend::Callers::sessions`, so the rungs take the session
  cookie, for a backend that keeps sessions.
