# Changelog

## 0.5.1

- On wslib-auth-session 0.1, wslib-auth's new name, and wslib-appliance-auth
  0.4.1. `Proof`, `session_cookie`'s `SessionCookie` and `session_token_in`'s
  `SessionToken` are the same types as wslib-auth 0.1.7's; in a build with an
  earlier wslib-auth they are different types.

## 0.5.0

- **Breaking:** on wslib-appliance-auth 0.4, whose `authenticate` and
  `Sessions::issue` return a `SignInError`. It does not convert to an
  `ApiError`: where a sign-in route used `?`, answer
  `Err(sign_in_failed(&app, e).await)`, which writes a refusal to the audit
  log. `issue_session` does this itself.
- The family's refusals are written to the audit log directly, with the rows
  they had, rather than as `audit` events. None is lost to a full queue or a
  missing subscriber, and one is written even if the client disconnects. They
  no longer appear in the journal or on the Logs screen. One the store will
  not take is a `Notice` naming its actor and message. A product's own `audit`
  events still become rows.
- **Breaking:** the crate logs nothing. What it logged is a `Notice`, handed
  to a callback that `Chassis::new` and `daemon` now require as their last
  argument. `Display` says what happened, `source()` is the typed cause and
  `severity()` how serious it is. An app that logged through this crate must
  log them itself, or a failed request is silent. `Notice`'s docs
  (`src/notice.rs`) have the function to paste, `log_told`, which logs a
  `SweepEvent`, a `ConfigWarning` and a `ScheduleEvent` too. Those lines carry
  the app's own target, not `wslib_appliance_core`. The callback must not block
  or panic. It may emit an `audit` event.
- **Breaking:** `ApiError::internal` and `unavailable` take the cause by value
  and keep it typed, behind `source()`. `ApiError::Internal` and `Unavailable`
  no longer have `context` and `because`. `Debug` withholds the cause.
- **Breaking:** `TaskTable` and `Reconciled` are wslib-tasks 0.3's.
  `TaskTable::named` is gone, `run` takes a `report` callback, and
  `Reconciled` says which tasks panicked.
- **Breaking:** `spawn_sweeper` takes a last argument, called with a
  `SweepEvent` for each failure, and for a sweep without a synchronised clock.
- **Breaking:** `feed` takes the `ApplianceState` first, and
  `Reached::relying_party` takes it too.
- **Breaking:** `backend::load_or_mint` returns the `Tls` alone, and tells
  the rest. `tls::Started`, `Origin` and `SetAside` are gone. A replacement
  that failed midway returns why, and tells what it had moved aside.
  `backend::value_or_logged_default` is `value_or_default`.
- New notices for what was silent: an account lookup that panicked, a failure
  on the hooks socket that a mounted route answered, and a socket that cannot
  accept, which only axum logged. The connections closed at the grace period
  are counted. Both name the listener by its `ListenerAddress`, a TCP address
  or the path of a socket or pipe. A registered task still running at the
  grace no longer hides another's panic.
- Each listener's "listening" line is `Notice::Listening`, told once it is
  bound and before it accepts: its `ListenerAddress` with the port the OS
  picked, a Unix socket's group id and mode (`SocketAccess`), and a control
  endpoint's role ceiling. The console's uid, the ingress peers and a pipe's
  owner and ACEs are no longer told.
- Gone without a replacement: "signed in" (the audit log has it), the count of
  roots read and of rows swept, a sweep held for the clock, and a peer the
  hooks socket hung up on. A database file that could not be restricted is on
  `Store::unrestricted`, which the app now checks itself.
- `audit!(warn: &app, &who, "refused a restart")` writes a refusal's row, at
  `WARN`.
- `backend::prove_password` takes the `ApplianceState` in place of the
  `Store`.
- What wslib-appliance-auth logged is a `Notice` too: a passkey refused and
  why, a passkey counter that did not move, a stored password hash or TOTP key
  that cannot be read, a password over the length limit, a weak hash left as
  it was, and a session refused because its account's sessions were ended.
  Every answer is as before.
- **Breaking:** `password_proved` takes the `Authenticated` that
  `authenticate` returns, in place of its `Account`.
- On wslib-appliance-config 0.4, whose `Severity` is this crate's.
- **Breaking:** `logs` captures the crates it is given and no others. The
  family no longer logs, so its targets are gone from the list, with
  `wslib_db_sqlite`, `wslib_http_server` and `wslib_tls`. An app that passed
  `&[]` names the crate that logs its notices, or its Logs screen is empty.
- axum's `tracing` feature is off. Its `axum::rejection` lines, one at `TRACE`
  for each request a built-in extractor refuses, stop unless the app turns the
  feature on itself. A failed accept is a notice.
- `Logs::layer`'s bounds are the traits wslib-telemetry 0.1.12 re-exports. A
  subscriber of the app's own takes the layer as before.

## 0.4.0

- **Breaking:** on wslib-service 0.3 and wslib-http-server 0.3, whose types
  `daemon` and `tls` return. The daemon no longer logs or prints how its
  `main` failed, and its `Failure` no longer converts to an `ExitCode`: print
  `wslib_error::Chain::new(&failure)` and return `ExitCode::FAILURE`.
- `daemon` logs what the service manager could not be told or asked, which
  wslib-service logged. The lines come from the target
  `wslib_appliance_core`, and can be replaced with `Daemon::on_fault`.
- The daemon's lines on serving and stopping are gone, and so is its line for
  a panic; the process's own panic hook says where one happened.

## 0.3.0

- `backend::load_or_mint` returns a `tls::Started`: the `tls` it returned
  before, its `origin` (loaded, minted, or replaced, with why and where the
  old files went), and an `interrupted` write set aside. All of it is logged
  too. `tls::Origin` and `tls::SetAside` are wslib-tls's, re-exported.
- The chassis logs the cause of a wslib-http-error `ApiError` that a mounted
  route answers, on every listener, with URL credentials stripped, and takes
  the `ApiError` out of the response's extensions. wslib-http-error logged it
  before and no longer does. An app needs no recorder of its own round the
  chassis.
- These lines now come from the target `wslib_appliance_core`, since the
  crates that wrote them no longer log: a serving pair minted, replaced or set
  aside and a read of the OS trust store, from `wslib_tls`; a database file
  that could not be restricted to its owner and a sweep anchor that would not
  parse, from `wslib_db_sqlite`; and a
  mounted route's failure, from `wslib_http_error`. A filter on the old
  targets misses them.
- `tls::discard_pending`'s sentence names every file it moved.
- On wslib-tls 0.4, wslib-http-error 0.2, wslib-http-scaffold 0.2,
  wslib-homeassistant 0.2, wslib-appliance-auth, -config and -store 0.3, and
  wslib-appliance-types 0.2.

## 0.2.3

- `tls::Outbound::judge(target)`: the `Peer` a host presents and, from the
  same dial, the `Verdict` `client_config` reaches on it, with wslib-tls
  0.3.1's `Verdict`, `Cause` and `Rejection` re-exported under `tls`.

## 0.2.2

- `testing::group_of` reads the group name with wslib-host's `group_name`.
  Before, it called `getgrgid`, whose shared buffer a lookup on another test
  thread could overwrite mid-read, so a test sometimes saw a fragment of
  `/etc/group` as the name. The `testing` feature no longer pulls in libc.

## 0.2.1

- Response bodies and journal lines that write an error's causes use
  wslib-error's `Chain`. A cause that the layer above it already wrote reads
  once, where an error that writes its cause and also returns it from
  `source()` was written twice.

## 0.2.0

- `ApiError::internal` and `ApiError::unavailable` take the cause as
  `&(dyn Error + 'static)`, in place of `&dyn Display`, and journal it with
  each cause its `source()` gives; `redact::foreign` does the same.
  `backend::chain` renders an error and its causes for an operator's
  sentence.
- `TlsError` keeps this crate's own sentences as text (`Pem`, `Unsupported`,
  `Internal`) and every other error behind it as `source`, saying only its
  own layer: `Unloadable`, `Target` and `Unreachable` hold the rustls or
  wslib-tls error, `Unwritable` the `io::Error`, `Unfinished` the recovery's
  error beside `next`. `Unusable` is a certificate or key that did not decode
  or that the crypto provider refused, `RecordRefused` an interrupted write's
  record this appliance will not act on, `Unreadable` a dialled host's
  certificate that cannot be read, `Corrupt` the certificate on disk that
  cannot be read, and `Failed` anything else reading or writing the pair.
  A certificate refusal's response body writes the sentence and each cause,
  a dialled host's redacted and bounded as the journal's are.
- `ServeError::Tls`, `Trust` and `Serving` hold the error behind them as
  `source` in place of its text; `Bind` holds the `io::Error`.
  `ServeError::Tls::named` is a pair named in the configuration whose
  files will not load; its sentence tells the operator to correct them, or
  to unset the setting that names them to have the appliance manage its own
  pair. It is false, and the sentence ends without that, for a refused or
  unrecoverable record of an interrupted write and for a start that
  panicked or was cancelled.
  `ServeError::SocketFailed` is a socket, its directory or its security that
  could not be made, with the error as `source`; `Socket` keeps this crate's
  own sentences. A start whose pair panicked or was cancelled on the
  blocking pool is `Tls` with wslib-tls's `ServingError::Panicked` or
  `Cancelled` as `source`.
- A failed store or sign-in call's journal line, and a failed health
  check's, writes each cause of the `StoreError` or `AuthError` behind it,
  which keep them only through `source()`. A re-authentication's password
  check that panicked or was cancelled journals `AuthError::Panicked` or
  `Cancelled`, not tokio's text.
- On wslib-appliance-store 0.2 and wslib-appliance-auth 0.2, whose
  `StoreError` and `AuthError` its `ApiError` converts from.
- On wslib-tls 0.3, wslib-crypto 0.2, wslib-crypto-x509 0.2,
  wslib-file-atomic 0.2, wslib-http-server 0.2, wslib-appliance-config 0.2
  and wslib-service 0.2.
- Log lines record an error as an error, so a subscriber writes its causes
  too, where they wrote its top layer alone.

## 0.1.6

- `Uncompressed`, set on a response as a part or an extension, keeps it out
  of the chassis compression and holds no encoder: for a body that is
  already compressed, such as an archive download.

## 0.1.5

- A refused proof answers `"proof": "refused"` beside its sentence, so a
  client tells it apart from any other 403: a wrong or used code, a wrong
  password, a refused passkey, a stale proof, and a TOTP account asked for a
  code. Statuses and sentences are unchanged. `ApiError::ProofRefused(sentence)`
  is the new variant; `ApiError::WrongCode` carries the field too, and a
  passkey refused at registration stays an unmarked `Forbidden`.
  A consumer that matches `ApiError::Forbidden(_)` on a proof's result, to
  count a wrong password or code toward a limit, must match `ProofRefused`
  instead, or the limit never trips.

## 0.1.4

- `issue_session(app, user, valid_from, proof)` issues a session as its
  `Set-Cookie` value, in `session_cookie(app)`: `appliance_session` at the
  base path, `Secure`, `HttpOnly`, `SameSite=Strict`, no `Max-Age`. A host
  on its own sessions calls it after checking the credentials.
  `session_token_in(headers)` reads that cookie's token without a state.
- `BackupHooks::routes(routes, state)` mounts a product's own backup routes
  on the hooks socket; `backend::backup_hooks` still works. `HookCaller` is
  exported at the root.

## 0.1.3

- `Tls::install_pem` renews the connections open on the listener after
  reloading it, so a pair installed by an operator or by a restore reaches
  browsers already connected; each connection finishes what it has begun,
  within the listener's grace period. `backend::serving_tls` hands
  `serve_https` the listener's `wslib_http_server::Tls` (>= 0.1.7), which an
  install renews; `backend::tls_config` still reloads only new connections.

## 0.1.2

- libc's floor is 0.2.183, the workspace's.
- windows-sys's floor is 0.61.2.

## 0.1.1

- Every http/1.1 listener serves upgrades; the connection was reset right
  after the 101. h2 is still refused, now at the preface. A peer gets the
  head deadline to begin and the deadline again for its first request head,
  so about twice the deadline in all.
- The minted serving certificate is valid from 1975, which Safari accepts:
  `wslib-crypto-x509` >= 0.1.5.
- `tls::discard_pending(&bootstrap.tls)`: moves aside the record an
  interrupted write of the pair left, answering a line that says what moved,
  for a product's `main` to run as an operator's verb (`tls discard-pending`)
  when a named pair in a directory others may write refuses every start:
  `wslib-tls` >= 0.2.4.

## 0.1.0

Moved from `appliance-core` 0.17.1 in wslib-appliance-rs; what differs:

- No rustls crypto provider is enabled or installed: the consumer installs
  one before serving. `Chassis::build`, and loading or minting the serving
  pair, refuse with the new `ServeError::NoCryptoProvider` when none is
  installed, where 0.17.1 installed ring itself.
  `backend::install_crypto_provider` is gone. `tls::pair_at` needs one
  too: an offline backup in its own process without one fails as
  `TlsError::Internal`. So do `testing`'s TLS peers, `Authority` and
  `self_signed`. Every test that touches TLS installs one itself: one installed
  by another test in the same process hides a missing one.
- `hostname`, `boottime`, `box_id` and the About page's OS and kernel are
  read through `wslib-host`, without `ring`: the same box id for the same
  machine. `hostname` is `wslib_host::hostname` re-exported.
- The log ring captures `wslib_appliance_*`, `wslib_db_sqlite`,
  `wslib_http_server` and `wslib_tls`, and no longer `appliance_*`. This
  crate's own events, the `audit` ones included, are under the
  `wslib_appliance_core` target (was `appliance_core`).
- The `test-support` feature is `testing`. `testing::TempDir` is gone: use
  `tempfile`. `testing::group_of` is defined here, and
  `testing::assert_sentences` is new. `backend::minted_in` takes any
  `AsRef<Path>`.
- A reserved name in an ingress caller's identity, or in the
  `Appliance-Identity` a console or hooks caller asserts, is refused as "a
  user name reserved for the appliance" (was "for the chassis").
- The `sessions` feature turns on nothing else: `wslib-appliance-auth`
  always carries `Sessions`.
- `files` is gone. `keep_mode` is `wslib_file_atomic::keep_mode` (0.1.6),
  which returns the bits it replaced and logs nothing, so the caller writes
  the "was/now" line. `attachment` is `wslib_http_scaffold::attachment`
  (0.1.3), which escapes `\` and `"` in the filename, where 0.17.1's sent
  them as they were, so a `"` ended the quoted name early and a `\` escaped
  what followed.
- On Windows, serving an endpoint `owned_by_service` a name that is no
  installed service's own account, such as `ALL SERVICES` or one containing
  `\` or `/`, fails as "the socket at … could not be created: no service
  account NT SERVICE\<name>: it is not one installed service's account".
