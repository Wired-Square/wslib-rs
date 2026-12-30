# Changelog

## 0.3.0

- **Breaking:** logs and prints nothing, but for the Application event log
  under the Windows service control manager. `run`'s `Failure` is the only
  word of how a service failed, and an app that drops it exits silently.
- **Breaking:** `From<Failure> for ExitCode` is gone, so that no app does so
  unawares. In place of `.map_or_else(ExitCode::from, |()| ExitCode::SUCCESS)`,
  print `wslib_error::Chain::new(&failure)` and return `ExitCode::FAILURE`.
  `{failure}` alone leaves the cause out. Where stderr goes nowhere, log it
  too.
- **Breaking:** `Failure::Panicked` holds `Option<PanicMessage>`, the panic's
  text, as its `source()`.
- `run` leaves the process's panic hook alone, where it replaced it while
  `main` ran. Under the service control manager it adds one that records the
  panic in the event log and calls the one before it.
- `Daemon::on_fault` takes a callback told each `Fault`: systemd not
  notified, its watchdog not fed, or a signal that cannot be listened for.
  They were logged; without a callback nobody hears.
- The event log gets the service's warnings whether or not a subscriber is
  installed, and nothing from a service run in a console.
- Gone without a replacement: the lines on serving, which `Stop::manager` and
  the app's own ready tell, and on stopping, which the `Stop` completing
  tells.

## 0.2.1

- The service's log line for a failure uses wslib-error's `Chain`. A cause
  that the layer above it already wrote reads once, where an error that writes
  its cause and also returns it from `source()` was written twice.

## 0.2.0

- `Daemon::run` takes `main` returning `Result<T, E>` with
  `E: Into<Box<dyn Error + Send + Sync>>`, in place of `E: Display`: any
  `Error + Send + Sync + 'static`, or such a box. A `Box<dyn Error>` without
  `Send + Sync` no longer converts.
  `Failure::Ended` holds that error as its `source()`, in place of its text,
  and says only that the service ended in error. The log line writes each
  cause `source()` gives.
- `Failure::Runtime` and `Failure::ServiceManager` say only what failed, and
  give the error through `source()`. `Failure::ServiceManager` holds the
  service control manager's error, boxed, in place of an `io::Error`.
  `Failure::NeverStarted` is the dispatcher returning without having started
  the service.
- On wslib-file-atomic 0.2.
- Log lines record an error as an error, so a subscriber writes its causes
  too, where they wrote its top layer alone.

## 0.1.5

- libc's floor is 0.2.183, the workspace's.
- windows-sys's floor is 0.61.2.

## 0.1.4

- Dependency floor raised to match the crates it shares a graph with:
  tokio-util 0.7.19 (was 0.7.5). No change to the API.

## 0.1.3

- A stop of the service's own logs its `stopping, by the service itself`
  line even when `main` returns at once: the teardown could drop the line
  before it was written.

## 0.1.2

- The grace runs from the later of the stop and the first poll of `Stop`, so a
  stop while starting no longer ends in `Failure::Overran` for a slow start.
  systemd is sent `EXTEND_TIMEOUT_USEC` again when the grace starts late.
- The panic hook is documented as replaced, not chained, while `main` runs.

## 0.1.1

- The stop signal is its own now, not `wslib-shutdown`'s, so a failure to
  listen for one logs under `wslib_service`.

## 0.1.0

- `Daemon::new(name).grace(..).run(main)`: `main` on a runtime of its own,
  under the Windows service control manager, in a Windows console, under
  systemd or stopped by `SIGTERM` and `SIGINT`, handed a `Stop`, and its value
  returned. Ready is the `Stop`'s first poll, or `Ready::send` once
  `Stop::ready` is taken, with `STATUS=` in the same datagram. `Stop::token`
  is cancelled at the stop, and cancelling it is a stop of the app's own, which
  sends systemd nothing. Ending once stopped is success; ending unasked, in
  error, in a panic or past the grace is a `Failure`, logged, with the panic
  hook replaced while `main` runs and the runtime torn down within 1 s.
  Taken from the chassis's `appliance-service` and made generic.
- `private_directory`, `LogFile` and `Layout`: the state directory checked,
  the log file opened, rotated and reopened, and each platform's paths for
  them. Every refusal is a `Refused`, displayed as `refusing <path>: <because>`
  and built with `Refused::new` for a path of the product's own; on unix,
  `no_extended_acl` is the macOS ACL check alone.
- Each stop logs one `info` line with the grace: the signal, the service
  control manager's control, or a stop by the service itself.
- Feature `testing`: `testing::stop()`, a `Stop` under `Manager::Detached` and
  the `Recorder` that stops it, keeps what it was told and awaits ready, for a
  consumer's tests.
