# wslib-service

A background service from one call, under launchd, systemd or the Windows
service control manager, and the checks its own state directory and log file
need.

```rust
use std::process::ExitCode;
use std::time::Duration;

use wslib_error::Chain;

fn main() -> ExitCode {
    let ran = wslib_service::Daemon::new("widgets")
        .grace(Duration::from_secs(15))
        .on_fault(|fault| tracing::warn!("{}", Chain::new(&fault)))
        .run(|stop| async move { serve(stop).await });
    match ran {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("widgets: {}", Chain::new(&failure));
            ExitCode::FAILURE
        }
    }
}
```

**The crate logs and prints nothing**, but for the Application event log under
the service control manager. A failure the app does not tell is a silent exit.
`{failure}` alone says only its own layer, such as "the service ended in
error"; `wslib_error::Chain` writes the causes too. Where stderr goes nowhere,
as under a launchd job that names no file for it, log the failure as well:
`tracing::error!("{}", Chain::new(&failure))`, through the subscriber `main`
installed.

## What's here

- **`Daemon::run(main)`** runs `main` on a multi-thread Tokio runtime of its
  own, the one `#[tokio::main]` builds, so call it from a plain `fn main`. It
  hands `main` a `Stop` and returns what `main` returned. **Ending once
  stopped is `Ok`; ending unasked, an error or a panic, or overrunning the
  grace is a `Failure`**, so exit with a failing code and the service manager
  restarts it. The runtime is torn down, at most 1 s, before `run` returns, so
  a process can re-execute itself after.
- **`Failure`** carries its cause through `source()`. `main`'s error is
  anything that converts into `Box<dyn Error + Send + Sync>`, kept typed under
  `Failure::Ended`. `Failure::Panicked` holds the panic's text, if it was
  text. The process's panic hook is left alone, so the default one still
  prints where a panic happened, on any thread.
- **`Daemon::on_fault`** takes a callback told each `Fault`, what went wrong
  with the service manager without ending the service: `Notify`, systemd was
  not told something; `Watchdog`, it is no longer fed, so systemd will kill
  the service; `Signal`, that signal will not stop it. Without a callback
  nobody hears. One can come before `main` is called, so before a subscriber
  that `main` installs.
- **The first poll of `Stop` means ready**, on every platform: running to the
  service control manager, `READY=1` to systemd. Poll it only once serving,
  or take `stop.ready()` and call `Ready::send(Some("status"))` yourself,
  which sends `READY=1` and `STATUS=` in one datagram, once; `Ready::status`
  updates `STATUS=` after. Take `stop.ready()` before handing the `Stop` down
  to a library: taking it later cannot undo a ready the first poll sent. `Stop::manager()` says which `Manager` ran it.
- **How it stops is the manager's.** Under the service control manager, a
  stop, preshutdown or shutdown control, with checkpoints while starting and
  stopping. On Windows outside it, Ctrl-C in the console.
  Under systemd (`$NOTIFY_SOCKET` on Linux), `SIGTERM`, answered with
  `STOPPING=1` and `EXTEND_TIMEOUT_USEC` in one datagram, so a test expecting
  a bare `STOPPING=1` needs updating. systemd is Linux-only here: unlike
  `wslib-systemd-notify`, which sends on any unix with `$NOTIFY_SOCKET`, `run`
  tells nothing off Linux. Elsewhere, as under launchd, `SIGTERM` or
  `SIGINT`.
- **`Stop::token()`** is cancelled at the stop. Cancelling it yourself is a
  stop of your own: a success, under the same grace, reported as stopping to
  the service control manager and as nothing to systemd, so a process that
  re-executes itself keeps its unit.
- **`grace`**, 15 s unless set, bounds everything `main` does after a stop of
  either kind; past it `main` is dropped and `run` returns
  `Failure::Overran`. Keep any drain timeout of your own inside it. **It runs
  from the later of the stop and the first poll of `Stop`**, so a stop while
  starting does not eat into the drain. The service control manager's
  preshutdown timeout is raised to it plus 5 s, and systemd is sent
  `EXTEND_TIMEOUT_USEC` of the same, again at the first poll if the stop came
  first. Windows' preshutdown timeout still runs from the stop, so a machine
  shutdown can cut a long start short.
- **The systemd watchdog** is fed from a task of its own from the start of
  `run` until `main` returns, so it shows the runtime is alive, not that the
  service serves. `$NOTIFY_SOCKET` and `$WATCHDOG_USEC` are left set.
- **Under the service control manager, a failure is a service-specific exit
  code of 1.** The installer sets what follows: `sc failure <name> reset=
  86400 actions= restart/5000` and `sc failureflag <name> 1`. A service there
  has no stderr, so the Application event log gets, under the service's name,
  the failure with its causes, a panic on any thread, and a warning for each
  thing a start could not set up, or for failure actions nobody set. The name
  is registered as an event source on first start. In a console nothing is
  written there.
- **Feature `testing`**: `testing::stop()` gives a `Stop` under
  `Manager::Detached` and a `Recorder`, for a consumer's tests in any Tokio
  runtime, without `Daemon::run`. `Recorder::stop()` is the manager's stop;
  `Recorder::ready().await` resolves once ready is sent, with its status;
  `Recorder::told()` says whether ready was sent and with what status, the
  statuses sent alone, and whether the service stopped itself.
- **`private_directory(dir)`** refuses a state directory anyone else could
  use: on unix one not owned by this user, a link, group-writable, open to
  others, or with an extended ACL on macOS; on Windows one whose owner or DACL
  admits anyone but this user, SYSTEM and Administrators, or whose parent lets
  them delete from it or resecure it. The `Held` it returns keeps both open on
  Windows, so neither can be renamed.
- **`LogFile::open(path)`** is the log where nothing keeps a daemon's output:
  `0640` whatever the umask (owner, SYSTEM and Administrators on Windows), never
  a link or a FIFO, reopened after newsyslog moves it, and on Windows rotated
  to `.1` at 10 MiB. `Arc<LogFile>` is a `MakeWriter`, so
  `wslib_telemetry::Telemetry::writer` takes it. `LogFile::builder()` sets how
  often it checks its path and the size it rotates at.
- **`Refused`** is every check's error, displayed as `refusing <path>:
  <because>`; `Refused::new` builds one for a path of your own. On unix,
  `no_extended_acl(path)` is the macOS ACL check on its own, `Ok` elsewhere.
- **`Layout::macos`, `windows`, `systemd` and `for_this_os`** name where the
  state directory and log go on each: `/Library/Application Support` and
  `/Library/Logs`, `%ProgramData%`, or systemd's `$STATE_DIRECTORY` and
  `$LOGS_DIRECTORY`, with no log file since journald keeps the output.

## A command instead of the service

A CLI verb that runs and exits, such as `widgets check-config`, is handled
before `Daemon::run`, on a runtime of its own from
`tokio::runtime::Builder::new_multi_thread().enable_all().build()`: `run`
counts an `Ok` without a stop as `Failure::Unasked`.

## Moving from the chassis's `run_as_service`

An error after the stop, or overrunning the grace, is now a `Failure`, and a
service-specific exit code of 1 under the service control manager. The old
wrapper counted any end after a stop as success.

## Running under

- **systemd**: `Type=notify`, `WatchdogSec=` if you want the watchdog,
  `TimeoutStopSec=` at least the grace plus 5 s, `Restart=on-failure`.

  ```ini
  [Service]
  Type=notify
  ExecStart=/usr/bin/widgets
  WatchdogSec=30
  TimeoutStopSec=20
  Restart=on-failure
  ```

- **launchd**: `ExitTimeOut` at least the grace (20 s by default), and
  `KeepAlive` so a failure is restarted.
- **The service control manager**: `sc failure <name> reset= 86400 actions=
  restart/5000` and `sc failureflag <name> 1`.
- **A container or a Home Assistant add-on**: `SIGTERM` is the stop, and the
  `SIGKILL` follows 10 s later by default, so keep the grace under 10 s. Log
  to stdout, where the container's log is.

## Not covered

- Installing, registering or removing the service: the installer's, as are
  the directories `Layout` names.
- A Windows console's close, logoff and shutdown events; only Ctrl-C stops it
  there.
