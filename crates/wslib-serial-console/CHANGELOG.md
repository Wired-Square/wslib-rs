# Changelog

## 0.5.0

- Logs nothing, and no longer depends on `tracing`.
- `Monitors::on_line_change` tells the host when a port's line opens or is
  lost, with nobody subscribed, which were log lines. A `LineChange::Lost`
  carries the port's state and a typed `LineError`. It is also told of a port
  that cannot be found or opened, once until the state changes and not at
  each try.
- **Breaking:** `Monitors::revoke` returns `Option<Revoked>` in place of a
  `bool`: the path of the line it closed and how many subscriptions it ended,
  or `None` when no monitor had the port.
- Gone without a replacement: the lines on a port paused, released or closed
  while idle, and on each wait to reopen.
- `monitor` takes wslib-mcu-flash 0.3 to 0.6; `PortIdentity` is the same in
  each.

## 0.4.1

- `monitor` takes wslib-mcu-flash 0.3 to 0.5; `PortIdentity` is the same in
  each.

## 0.4.0

- `Monitors::pause` returns a `Paused` guard that ends the pause when
  dropped; `Monitors::resume` is removed. Hold the guard for the flash. A
  `pause` cancelled at any point leaves no pause behind.
- A port never runs two readers: a pause that ends while the line is still
  closing waits for the close. This holds per port; a `subscribe` while a
  `release` or `revoke` is closing the line creates a new port that can open
  it before the close finishes.
- A port's reader runs on its first subscriber's tokio runtime, which must
  outlive the port. `pause` now runs on any executor; `subscribe` panics
  outside a tokio runtime even when the port is already open.
- `test-support`: `FakePorts::hold_closes` and `FakePorts::most_open`.

## 0.3.2

- A state message's cause is written with wslib-error's `Chain`. A cause that
  the layer above it already wrote reads once, where an error that writes its
  cause and also returns it from `source()` was written twice.

## 0.3.1

- On wslib-serial 0.2.
- `monitor` takes wslib-mcu-flash 0.3 or 0.4; `PortIdentity` is the same in
  both.
- A port's open, read, write or reset failure, and a port listing's, in a
  monitor's state message writes the error and each of its causes.
- `test-support`: `FakeDevice::lose` ends the line with a `SerialError`, as a
  read that failed would. A device that `fail_writes` refuses each write
  and control line with `SerialError::Write`, its cause `WRITES_REFUSED`.

## 0.3.0

- On wslib-mcu-flash 0.3, so `PortKey` is its `PortIdentity`.
  `ws::ConsoleQuery::key` is `PortIdentity::from_parts`, with the same
  precedence and empty-part skipping as before.

## 0.2.0

- `PortKey` is wslib-mcu-flash's `PortIdentity`: `Path` is now `Tty`, a
  `UsbPath` names a port by its `/dev/serial/by-path` entry and resolves at
  every open, and parsing refuses an identity that names no port.
  `PortKey::new` is gone; `ws::ConsoleQuery::key` picks `usb_serial`, then
  the new `usb_path`, then `address`, skipping one that is empty.
- `Monitors::monitored` lists USB-serial keys, then topology keys, then ttys.
- An unresolved key's message names it as `USB device "usb:X" not attached`.
- `test_support::FakePorts::plug_as` plugs a device under any key.

## 0.1.1

- `ws::console` runs `attendee` and `may_open` before it checks for an
  upgrade, so a request the host refuses gets the host's answer, as a plain
  `GET` gets its 401 rather than axum's 400.

- `json`: `Frame`, `frames` and `text`, the frames a console is sent for a
  `ConsoleEvent` and the device bytes it describes, without `monitor`, so a
  relay builds them with no serial port in its graph. `ws::frames` and
  `ws::text_frame` are built on them.

- `ts` marks `ConsoleEvent`, `MonitorState`, `Span`, `Participant` and
  `RefusalReason` `#[ts(export)]`, so `cargo test --features ts` writes them
  to `TS_RS_EXPORT_DIR`. Their TypeScript is unchanged.

- `Monitors::revoke` ends every subscription to a port and closes it, paused
  or not; `Subscription::revoked` gives the reason. A `ws` console is sent
  the reason as an `error` frame, then closed.

- `Monitors::closing_when_idle` closes a port's line when its last
  subscriber leaves, keeping its ring, and reopens it for the next; off by
  default. `Monitors::monitored` lists every port a monitor holds and the
  path of the line it has open.

- `Monitors::resolve` gives the path a key names, the open line's or else
  resolved now, and `Monitors::subscribe_resolved` opens that path next
  rather than resolving again. `ConsoleHooks::may_open_path` is given it, and
  calls `may_open` unless overridden, so the hook checks the path the
  monitor opens.

- `ConsoleHooks::audit` is told as a console attaches and detaches, and of
  each write and reset it sends to the port, with its `Attendee` and key.

- `ws::console` also answers HTTP/2 extended `CONNECT`, for a host serving
  HTTP/2.

- `monitor` needs tokio 1.53.3, as 0.1.0 did, for wslib-serial's
  `AsyncFd::register`. That release deprecates `AsyncFd::new`, `try_new`,
  `with_interest` and `try_with_interest`, so adopting this crate can move a
  consumer's tokio up and turn its own `AsyncFd::new` into a warning, which
  fails a `-D warnings` build; the replacement is
  `unsafe { AsyncFd::register(fd) }`.

## 0.1.0

- The console's wire types, always built: `ConsoleEvent`, `MonitorState`
  and its `label`, `Span`, `Participant`, `ConsoleAction`, `Finished` and
  `EndReason`. `Attached` carries the port's actual `baud`, and `Refused` a
  `RefusalReason` (`paused`, `no_active_reader`, `not_permitted`) with an
  optional `detail`. `ts` derives `ts_rs::TS` (ts-rs 12) on each.

- `monitor`: `Monitors`, one monitor per `PortKey` (a path or a USB serial,
  resolved afresh at every open, parsed from its `Display`), over
  wslib-serial's port task. A
  `Subscription` is told the monitor's state, then the replay its `Bounds`
  ask for from the always-on ring, then live `Update`s until `wait_for`,
  `lines`, `duration_ms` or `timeout_ms` ends it, or a replay without
  `follow` does. A lost line is reopened after a wait doubling from
  `reopen` to `reopen_max`, keeping the ring and every subscriber; a failed
  write or reset loses the line as a failed read does, which
  `FakeDevice::fail_writes` fakes.
  A subscriber more than `broadcast` reads behind misses those reads.
  `join` puts a subscriber in the shared session, as does its `Seat` from
  any task, and either changes its names later: each echo is attributed
  to its writer in a colour of their own, input with no echo within 300 ms
  is a count and its control keys, never the bytes, and the roster reaches
  everyone. `pause` and `resume` let go of the port for a flash, refusing
  input rather than queuing it; `progress` shows the flash's progress;
  `release` closes the port for another program, and `is_monitored` says
  whether a monitor holds it. `write` and `reset`
  attribute and pulse DTR. `test-support`: `FakePorts` and `StopReaders`.
  A port's open, loss, reopen wait, pause, resume and release are traced,
  never its bytes.

- `ws`: `console`, the axum `GET` for `/ws/serial`: device bytes in binary
  frames both ways, `ConsoleEvent` text frames out and `ConsoleAction` in.
  `ConsoleHooks<S>` names the attendee, and whether they write, and may
  refuse a port, each given the router's state for extractors that need
  it. A console with bounds in its `ConsoleQuery` is a read-only stream
  ending with `Finished`. A refused write or reset reaches only the console
  that sent it. A console naming no port is upgraded, sent an `error` frame
  saying so, and closed. `frames` and `text_frame` turn an `Update` or a
  wire type into the frames a console is sent, for a host relaying them.
