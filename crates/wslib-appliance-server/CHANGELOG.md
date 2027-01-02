# Changelog

## 0.5.1

- Deprecated: the crate is now wslib-appliance-proxied, on the same registry.
  This release re-exports wslib-appliance-proxied 0.1, so the types are the
  same under either name, and the compiler warns where `Server`, `AppSocket`,
  `Ingress`, `ApplianceState`, `Mount`, `Logs`, `logs`, `INGRESS_SOURCE`,
  `audit!`, or `testing`'s `Harness`, `HarnessBuilder` or `Req` is used. An
  app that uses only other items gets no warning.

## 0.5.0

- **Breaking:** on wslib-appliance-core 0.5.0. A refused re-authentication is
  written to the audit log directly, and no longer to the journal or the Logs
  screen. `audit!(warn: ..)` writes a refusal of the product's own.
- **Breaking:** `Server::new` and `daemon` take a callback as their last
  argument, handed a `Notice` for each thing wslib-appliance-core logged. An
  app that wants those lines logs them there, with the function in `Notice`'s
  docs: see wslib-appliance-core 0.5.0, which lists the other changed
  signatures (`feed`, `spawn_sweeper`, `TaskTable`, `ApiError::internal`).
- `Notice`, `ListenerAddress`, `SocketAccess`, `Severity`, `SweepEvent` and
  `Panicked` are exported, and `testing::Harness::notices` answers those told
  since the last call. `testing::HarnessBuilder::on_notice` calls the app's
  own logger with each as well.
- On wslib-appliance-config 0.4, whose `Resolver::resolve` returns its
  warnings beside its result.
- **Breaking:** `logs` captures only the crates it is given, and axum's
  `tracing` feature is off: see wslib-appliance-core 0.5.0.
- `testing::HarnessBuilder::logs` names the crates a harness captures, so a
  test can read the row a product's own `audit` event becomes.

## 0.4.0

- **Breaking:** on wslib-appliance-core 0.4.0. `main` prints the `Failure` its daemon
  returns, as the crate's example does.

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
  wslib-appliance-config 0.2 and wslib-service 0.2.
- A refused ingress bind is `ServeError::Bind` with the `io::Error` as
  `source`.

## 0.1.6

- Pins `wslib-appliance-core` at 0.1.6 and re-exports its `Uncompressed`.

## 0.1.5

- Pins `wslib-appliance-core` at 0.1.5.

## 0.1.4

- `HarnessBuilder::console_app(name, usernames)`: the harness answers
  `GET /api/switcher` at the origin root as the console in front does, with
  the console and then each declared app the asserted caller holds a role
  in. A product's own router still does not answer it.
- Re-exports `HookCaller`, for a product's own routes on
  `BackupHooks::routes`.
- Pins `wslib-appliance-core` at 0.1.4.

## 0.1.3

- Pins `wslib-appliance-core` 0.1.3.

## 0.1.2

- Pins `wslib-appliance-core` 0.1.2.

## 0.1.1

- Pins `wslib-appliance-core` 0.1.1.

## 0.1.0

Moved from `appliance-server` 0.17.1 in wslib-appliance-rs; what differs:

- No rustls crypto provider is installed: the consumer installs one before
  serving. `Server::serve` and `Server::serve_ingress` refuse with
  `ServeError::NoCryptoProvider` when none is installed, where 0.17.1
  installed ring itself. A `testing::Harness` needs one too, and panics
  without it.
- The `test-support` feature is `testing`. `testing::TempDir` is gone: use
  `tempfile`. The harness's directory is a `tempfile` one.
- `testing`, `tls` and the other items re-exported from `wslib-appliance-core`
  carry that crate's changes, and `files` is no longer re-exported; see its
  changelog.
- A harness that cannot assemble panics with "the harness assembles: " and
  the refusal (was "the trust tables load"); a `resolver` harness with no
  provider panics while minting its pair.
- The routes' audit rows carry `wslib_appliance_core` and
  `wslib_appliance_auth` targets (was `appliance_core`, `appliance_auth`).
  The log ring captures `wslib_appliance_*` in place of `appliance_*`, so a
  product's own `appliance_*` crates must now be named to `logs` (see
  `wslib-appliance-core`).
- `wslib-appliance-core`'s reworded refusal for a reserved name in an
  asserted identity ("a user name reserved for the appliance") reaches the
  app and hooks sockets and the ingress front.
