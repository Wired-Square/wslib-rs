# Changelog

## 0.5.1

- On wslib-appliance-core 0.5.1 and wslib-appliance-auth 0.4.1. The
  dependency on wslib-auth, which nothing here used, is gone.

## 0.5.0

- **Breaking:** on wslib-appliance-core 0.5.0 and wslib-appliance-auth 0.4. A
  route of the product's that calls `authenticate` answers its error through
  `sign_in_failed`, exported here.
- A refused sign-in, password change or password reset is written to the
  audit log directly, and no longer to the journal or the Logs screen. Where
  the reason is one that whoever tried was not told, such as an over-long
  password or a stored hash that cannot be read, a `Notice` gives it as well.
- **Breaking:** `Server::new` and `daemon` take a callback as their last
  argument, handed a `Notice` for each thing wslib-appliance-core logged, the
  serving pair a start mints or replaces included. An app that wants those
  lines logs them there, with the function in `Notice`'s docs: see
  wslib-appliance-core 0.5.0, which lists the other changed signatures
  (`feed`, `spawn_sweeper`, `TaskTable`, `ApiError::internal`).
- `Notice`, `ListenerAddress`, `SocketAccess`, `Severity`, `SweepEvent` and
  `Panicked` are exported, and `testing::Harness::notices` answers those told
  since the last call. `testing::HarnessBuilder::on_notice` calls the app's
  own logger with each as well.
- This crate logs nothing either. An accept error, the connections closed at
  the grace period, and an HTTPS port kept in the settings by an earlier
  release and no longer read are each a `Notice`; the port's comes before
  anything is served.
- "listening", "redirecting to https" and the control socket's line are each a
  `Notice::Listening`, with the address bound.
- On wslib-appliance-config 0.4, whose `Resolver::resolve` returns its
  warnings beside its result.
- **Breaking:** `logs` captures only the crates it is given, and axum's
  `tracing` feature is off: see wslib-appliance-core 0.5.0.
- `testing::HarnessBuilder::logs` names the crates a harness captures, so a
  test can read the row a product's own `audit` event becomes.

## 0.4.0

- **Breaking:** on wslib-appliance-core 0.4.0. `main` prints the `Failure` its daemon
  returns, as the crate's example does.
- The listeners' lines (listening, redirecting, an accept error, and
  connections closed at the grace period, now with how many) come from the
  target `wslib_appliance_https`, since wslib-http-server no longer logs.

## 0.3.0

- On wslib-appliance-core 0.3.0.

## 0.2.3

- On wslib-appliance-core 0.2.3.

## 0.2.2

- On wslib-appliance-core 0.2.2.

## 0.2.1

- On wslib-appliance-core 0.2.1.

## 0.2.0

- Pins `wslib-appliance-core` at 0.2.0. On wslib-appliance-store 0.2,
  wslib-appliance-auth 0.2 and wslib-http-server 0.2.
- A listener's failure is `ServeError::Serving` with wslib-http-server's
  `ServeError` as `source`, and a refused bind `ServeError::Bind` with the
  `io::Error`. The control socket's directory that cannot be made is
  `ServeError::SocketFailed`.
- On wslib-appliance-config 0.2 and wslib-service 0.2.
- A password hash that panicked or was cancelled on the blocking pool
  journals wslib-appliance-auth's `AuthError::Panicked` or `Cancelled`, not
  tokio's text.

## 0.1.6

- Pins `wslib-appliance-core` at 0.1.6.

## 0.1.5

- Pins `wslib-appliance-core` at 0.1.5.

## 0.1.4

- Re-exports `issue_session`, `session_cookie` and `session_token_in`.
  Sign-in, a password change and the first account issue their cookie
  through `issue_session`.
- Pins `wslib-appliance-core` at 0.1.4.

## 0.1.3

- `PUT /api/users/{id}/enabled` and `DELETE /api/users/{id}` take the acting
  administrator's proof over a session, as a role change does: the switch in
  its body's `proof`, the delete as a bare `FactorProof` body. The control
  socket still gives none, and a delete with no body still reads. A browser
  on an appliance-ui before 0.8.0, which sends it, is refused.
- Needs `wslib-appliance-types` 0.1.3.
- An installed or restored pair reaches the browsers already connected: the
  listener drains their connections, which reconnect on the new pair, rather
  than serving the old one until they idle out. `wslib-http-server` >= 0.1.7.
- Pins `wslib-appliance-core` at 0.1.3.
- `axum-server` is no longer a dependency.

## 0.1.2

- Pins `wslib-appliance-core` 0.1.2.

## 0.1.1

- Pins `wslib-appliance-core` 0.1.1.

## 0.1.0

Moved from `appliance-https` 0.17.1 in wslib-appliance-rs; what differs:

- No rustls crypto provider is installed: the consumer installs one before
  serving. `Server::serve` refuses with `ServeError::NoCryptoProvider` when
  none is installed, before loading or minting the serving pair, where 0.17.1
  installed ring itself. A `testing::Harness` needs one too, and panics
  without it.
- The `test-support` feature is `testing`. `testing::TempDir` is gone: use
  `tempfile`. The harness's directory is a `tempfile` one.
- `testing`, `tls` and the other items re-exported from `wslib-appliance-core`
  carry that crate's changes, and `files` is no longer re-exported; see its
  changelog.
- A harness that cannot assemble panics with "the harness assembles: " and
  the refusal (was "the trust tables and session keys load").
- Audit rows carry the `wslib_appliance_https`, `wslib_appliance_core` and
  `wslib_appliance_auth` targets (was `appliance_https`, `appliance_core`,
  `appliance_auth`). The log ring captures
  `wslib_appliance_*` in place of `appliance_*`, so a product's own
  `appliance_*` crates must now be named to `logs` (see
  `wslib-appliance-core`).
