//! A background service under launchd, systemd or the Windows service control
//! manager from one call: [`Daemon::run`] starts a runtime, hands `main` a
//! [`Stop`] that completes when the service manager asks the service to stop,
//! and judges how it ended. Beside it, the checks a service's own files need:
//! [`private_directory`] for its state, [`LogFile`] for its log where nothing
//! keeps a daemon's output, and the platforms' [`Layout`]s.
//!
//! ```no_run
//! use std::process::ExitCode;
//! use std::sync::Arc;
//! use std::time::Duration;
//!
//! use wslib_error::Chain;
//! use wslib_service::{Daemon, Layout, LogFile, Stop};
//!
//! # async fn serve(stop: Stop) -> std::io::Result<()> { stop.await; Ok(()) }
//! fn main() -> ExitCode {
//!     Daemon::new("widgets")
//!         .grace(Duration::from_secs(15))
//!         .run(|stop: Stop| async move {
//!             let layout = Layout::for_this_os("Widget Monitor", "widgets");
//!             if let Some(path) = &layout.log_file {
//!                 let log = Arc::new(LogFile::open(path)?);
//!                 wslib_telemetry::Telemetry::new("info").writer(log).init();
//!             } else {
//!                 wslib_telemetry::Telemetry::new("info").init();
//!             }
//!             let _held = wslib_service::private_directory(&layout.state_dir)?;
//!             serve(stop).await?;
//!             Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
//!         })
//!         .map_or_else(
//!             |failure| {
//!                 eprintln!("widgets: {}", Chain::new(&failure));
//!                 ExitCode::FAILURE
//!             },
//!             |()| ExitCode::SUCCESS,
//!         )
//! }
//! ```
//!
//! Nothing here logs or prints, but for the Application event log under the
//! service control manager, so the [`Failure`] is the app's to tell. Its own
//! text is one layer and leaves the cause out; `Chain` is `wslib_error`'s and
//! writes both. Where stderr goes nowhere, as under a launchd job that names
//! no file for it, log the failure as well.
//!
//! An app with a serve loop of its own takes `stop` as the future it ends on,
//! polled once it is listening:
//!
//! ```no_run
//! # use wslib_service::{Daemon, Stop};
//! # struct Server;
//! # impl Server {
//! #     async fn bind() -> std::io::Result<Self> { Ok(Server) }
//! #     async fn serve_until(self, stop: impl std::future::Future<Output = ()>) -> std::io::Result<()> {
//! #         stop.await;
//! #         Ok(())
//! #     }
//! # }
//! # fn main() -> Result<(), wslib_service::Failure> {
//! Daemon::new("widgets").run(|stop: Stop| async move {
//!     let server = Server::bind().await?;
//!     server.serve_until(stop).await
//! })
//! # }
//! ```
//!
//! A service that stops itself to apply an update cancels the [`Stop::token`],
//! which is a success and tells systemd nothing, returns why, and re-executes
//! once `run` has torn the runtime down:
//!
//! ```no_run
//! # use wslib_service::CancellationToken;
//! # use wslib_service::{Daemon, Stop};
//! # async fn serve(stop: Stop) -> std::io::Result<()> { stop.await; Ok(()) }
//! # fn stage_updates(token: CancellationToken) -> tokio::task::JoinHandle<bool> {
//! #     tokio::spawn(async move { token.cancel(); true })
//! # }
//! enum Stopped {
//!     Asked,
//!     ToApply,
//! }
//!
//! # #[cfg(unix)]
//! fn main() -> std::process::ExitCode {
//!     use std::os::unix::process::CommandExt;
//!
//!     let ran = Daemon::new("widgets").run(|stop: Stop| async move {
//!         // Cancels the token once an update is staged.
//!         let staging = stage_updates(stop.token());
//!         serve(stop).await?;
//!         let staged = staging.is_finished() && staging.await.unwrap_or(false);
//!         Ok::<_, std::io::Error>(if staged { Stopped::ToApply } else { Stopped::Asked })
//!     });
//!     match ran {
//!         Ok(Stopped::ToApply) => {
//!             let failed = std::process::Command::new("/proc/self/exe").exec();
//!             eprintln!("could not re-execute: {failed}");
//!             std::process::ExitCode::FAILURE
//!         }
//!         Ok(Stopped::Asked) => std::process::ExitCode::SUCCESS,
//!         Err(failure) => {
//!             eprintln!("widgets: {}", wslib_error::Chain::new(&failure));
//!             std::process::ExitCode::FAILURE
//!         }
//!     }
//! }
//! # #[cfg(not(unix))]
//! # fn main() {}
//! ```

mod file_log;
mod layout;
#[cfg(any(windows, test))]
mod progress;
#[cfg(windows)]
mod scm;
mod signal;
#[cfg(any(target_os = "linux", test))]
mod systemd;
#[cfg(test)]
mod test_dir;
#[cfg(feature = "testing")]
pub mod testing;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::any::Any;
use std::error::Error;
use std::fmt::Display;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

pub use file_log::{LogFile, LogFileBuilder};
pub use layout::Layout;
pub use tokio_util::sync::CancellationToken;

const DEFAULT_GRACE: Duration = Duration::from_secs(15);
const TEARDOWN: Duration = Duration::from_secs(1);

type Value = Box<dyn Any + Send>;
type Ended = Box<dyn Error + Send + Sync>;
type Main = Box<dyn FnOnce(Stop) -> Pin<Box<dyn Future<Output = Result<Value, Ended>>>> + Send>;
type OnFault = Arc<dyn Fn(Fault) + Send + Sync>;

/// A service to run as `name`, under whichever service manager started it.
#[derive(Clone)]
#[must_use = "nothing runs until `run`"]
pub struct Daemon {
    name: String,
    grace: Duration,
    on_fault: OnFault,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon")
            .field("name", &self.name)
            .field("grace", &self.grace)
            .finish_non_exhaustive()
    }
}

impl Daemon {
    /// `name` is the service's on Windows, and its event source there.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            grace: DEFAULT_GRACE,
            on_fault: Arc::new(drop),
        }
    }

    /// Call `on` with each [`Fault`], which nothing else reports, in place of
    /// any set before; it can be called before `main` is.
    pub fn on_fault(mut self, on: impl Fn(Fault) + Send + Sync + 'static) -> Self {
        self.on_fault = Arc::new(on);
        self
    }

    /// How long `main` has to return once stopped, by the service manager or
    /// through [`Stop::token`]; 15 s unless set. It bounds everything `main`
    /// still does after the stop, not only a drain: unadvertising, joining
    /// tasks, flushing. It is the outer bound, so a drain timeout of the app's
    /// own, such as an HTTP server's, must sit inside it. Past it, `main` is
    /// dropped and `run` returns [`Failure::Overran`]. It runs from the later
    /// of the stop and the first poll of the [`Stop`], so a stop while
    /// starting leaves the whole grace for the drain. What it tells the
    /// service manager differs:
    ///
    /// - The service control manager: each start raises the service's
    ///   preshutdown timeout to `grace` + 5 s, if it is shorter. That timeout
    ///   runs from the stop, so a machine shutdown can cut a long start short.
    /// - systemd: a stop it sends is answered with `EXTEND_TIMEOUT_USEC` of
    ///   `grace` + 5 s, and again at the first poll if the stop came first, so
    ///   this one setting covers both.
    /// - launchd: nothing. Its `ExitTimeOut` is the plist's, 20 s by default,
    ///   so keep `grace` inside it.
    /// - A container: nothing. Docker and the Home Assistant Supervisor send
    ///   `SIGKILL` 10 s after `SIGTERM` by default, so keep `grace` under 10 s
    ///   there; the 15 s default suits systemd and the service control
    ///   manager.
    pub fn grace(mut self, grace: Duration) -> Self {
        self.grace = grace;
        self
    }

    /// Run `main` on a multi-thread Tokio runtime of its own until it ends,
    /// handing back what it returned.
    ///
    /// No runtime is needed before this, and there must not be one on the
    /// calling thread: call it from a plain `fn main`, not `#[tokio::main]`.
    /// Install telemetry first, there or inside `main`. The runtime is the one
    /// `#[tokio::main]` builds, multi-thread with every driver enabled; the
    /// app's own tokio features still apply, through feature unification. A
    /// CLI verb that runs instead of the service belongs before `run`, on a
    /// runtime of its own, since an `Ok` without a stop is
    /// [`Failure::Unasked`].
    ///
    /// **Ending once stopped is `Ok` with what `main` returned. Ending
    /// unasked, by returning or panicking, is a failure**, so that the service
    /// manager restarts it, and so is an error or a panic after the stop, or
    /// overrunning the [`grace`](Self::grace). The [`Failure`] is the only word
    /// of it, so tell it before exiting. The process's panic hook is left as it
    /// is, and says where a panic happened. Open what can fail, the log file
    /// included, inside `main`, so that its failure is the service's. When
    /// `run` returns, the runtime has been shut down, waiting at most 1 s for
    /// its tasks, so what they held, sockets included, has been dropped. A task
    /// `main` left running gets that second, not the grace.
    ///
    /// The service is ready when `main` first polls its [`Stop`], or, once
    /// [`Stop::ready`] has been taken, when the [`Ready`] says so. How it stops
    /// is the manager's:
    ///
    /// - **Under the Windows service control manager**, the service is reported
    ///   as starting, with a checkpoint each second, until it is ready, then as
    ///   running, then as stopping, with a checkpoint each second, from the
    ///   stop until `main` returns. A stop, a preshutdown or a shutdown control
    ///   is the stop, and so is cancelling [`Stop::token`]. A failure is
    ///   reported with a service-specific exit code; what follows is the
    ///   installer's to set, such as a restart after 5 s with
    ///   `sc failure <name> reset= 86400 actions= restart/5000`, and
    ///   `sc failureflag <name> 1` so that an exit code counts as a failure. A
    ///   stop the manager or the app asked for is not a failure unless `main`
    ///   overruns its grace. The Application event log gets, under `name`, the
    ///   failure with its causes, a panic on any thread with where it happened,
    ///   and a warning for what a start could not set up or found missing, such
    ///   as failure actions. The panic is recorded by a hook that then calls the
    ///   one it found. A start that finds `name` unregistered as that log's
    ///   event source registers it, so that Event Viewer shows each message as
    ///   written, and keeps an installer's registration. Registering needs
    ///   write access to HKLM, as LocalSystem has, so a service under another
    ///   account has its installer register the source.
    /// - **On Windows, not started by the service control manager**, `main`
    ///   runs in the console, and Ctrl-C is the stop.
    /// - **Under systemd**, with `$NOTIFY_SOCKET` set on Linux, ready sends
    ///   `READY=1`, and `SIGTERM` or `SIGINT` is the stop, answered with
    ///   `STOPPING=1` and `EXTEND_TIMEOUT_USEC` of the grace + 5 s. A stop
    ///   through [`Stop::token`] sends nothing, so a process that re-executes
    ///   itself keeps its unit running. When systemd asked for a watchdog, it
    ///   is fed from the start of `run` until `main` returns, the drain
    ///   included, since systemd times it from the process's start. It is fed
    ///   from a task of its own, so it shows the runtime is alive, not that
    ///   the service is serving.
    ///   `$NOTIFY_SOCKET` and `$WATCHDOG_USEC` are left set, for a process
    ///   that re-executes itself.
    /// - **Otherwise, as under launchd**, `SIGTERM` or `SIGINT` is the stop.
    ///   Both handlers are registered before `main` is called, so a signal sent
    ///   while it starts stops it once it is ready.
    pub fn run<F, Fut, T, E>(self, main: F) -> Result<T, Failure>
    where
        F: FnOnce(Stop) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, E>> + 'static,
        T: Send + 'static,
        E: Into<Box<dyn Error + Send + Sync>>,
    {
        let main: Main = Box::new(|stop| {
            Box::pin(async {
                match main(stop).await {
                    Ok(value) => Ok(Box::new(value) as Value),
                    Err(e) => Err(e.into()),
                }
            })
        });
        #[cfg(windows)]
        let ran = match scm::run(&self.name, self.grace, main) {
            Ok(ran) => ran,
            Err(not_a_service) => self.run_signalled(not_a_service),
        };
        #[cfg(not(windows))]
        let ran = self.run_signalled(main);
        ran.map(|value| *value.downcast().expect("the value `main` returned"))
    }

    fn run_signalled(self, main: Main) -> Result<Value, Failure> {
        let Self {
            grace, on_fault, ..
        } = self;
        let manager = CancellationToken::new();
        drive(grace, manager.clone(), main, move |token| {
            #[cfg(target_os = "linux")]
            let systemd = std::env::var_os("NOTIFY_SOCKET")
                .is_some_and(|socket| !socket.is_empty())
                .then(|| {
                    Arc::new(systemd::Systemd {
                        notify: wslib_systemd_notify::notify,
                        on_fault: on_fault.clone(),
                    })
                });
            let signalled = signal::stop_signal(on_fault.clone());
            tokio::spawn({
                #[cfg(target_os = "linux")]
                let systemd = systemd.clone();
                async move {
                    signalled.await;
                    #[cfg(target_os = "linux")]
                    if let Some(systemd) = systemd {
                        systemd.stopping(grace);
                    }
                    manager.cancel();
                }
            });
            #[cfg(target_os = "linux")]
            if let Some(systemd) = systemd {
                tokio::spawn(async move {
                    let fed = wslib_systemd_notify::feed_watchdog(std::future::pending());
                    if let Err(e) = fed.await {
                        on_fault(Fault::Watchdog(e));
                    }
                });
                return Stop::new(Manager::Systemd, token, systemd);
            }
            let manager = if cfg!(windows) {
                Manager::WindowsConsole
            } else {
                Manager::Signals
            };
            Stop::new(manager, token, Untold)
        })
    }
}

/// Runs `main` with the `Stop` that `stop` makes from a child of `manager`,
/// the token the service manager's stop cancels, inside the runtime, and
/// judges how it ended by whether the child was cancelled.
fn drive(
    grace: Duration,
    manager: CancellationToken,
    main: Main,
    stop: impl FnOnce(CancellationToken) -> Stop,
) -> Result<Value, Failure> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(Failure::Runtime)?;
    let token = manager.child_token();
    let ran = std::panic::catch_unwind(AssertUnwindSafe(|| {
        runtime.block_on(async {
            let stop = stop(token.clone());
            let shared = stop.shared.clone();
            let overran = async {
                token.cancelled().await;
                if !shared.started.is_cancelled() {
                    shared.started.cancelled().await;
                    if manager.is_cancelled() {
                        shared.tell.extend(grace);
                    }
                }
                tokio::time::sleep(grace).await;
            };
            tokio::select! {
                biased;
                ended = main(stop) => Some(ended),
                () = overran => None,
            }
        })
    }));
    runtime.shutdown_timeout(TEARDOWN);

    match ran {
        Err(panic) => Err(Failure::Panicked(PanicMessage::of(&*panic))),
        Ok(None) => Err(Failure::Overran(grace)),
        Ok(Some(Err(e))) => Err(Failure::Ended(e)),
        Ok(Some(Ok(value))) if token.is_cancelled() => Ok(value),
        Ok(Some(Ok(_))) => Err(Failure::Unasked),
    }
}

/// How [`Daemon::run`] ran, as the [`Stop`] knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Manager {
    /// Under the Windows service control manager.
    WindowsService,
    /// On Windows, in a console, stopped by Ctrl-C.
    WindowsConsole,
    /// Under systemd, told through `$NOTIFY_SOCKET`.
    Systemd,
    /// Stopped by `SIGTERM` or `SIGINT`, as under launchd.
    Signals,
    /// Under no manager: a `Stop` from `testing::stop`.
    Detached,
}

impl Manager {
    pub fn as_str(&self) -> &'static str {
        match self {
            Manager::WindowsService => "the service control manager",
            Manager::WindowsConsole => "a console",
            Manager::Systemd => "systemd",
            Manager::Signals => "signals",
            Manager::Detached => "no service manager",
        }
    }
}

impl Display for Manager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the service manager is told as the service runs.
trait Tell: Send + Sync {
    fn ready(&self, status: Option<&str>);
    fn status(&self, _: &str) {}
    /// The grace starts now, later than the stop it was announced with.
    fn extend(&self, _: Duration) {}
}

impl<T: Tell + ?Sized> Tell for Arc<T> {
    fn ready(&self, status: Option<&str>) {
        (**self).ready(status);
    }

    fn status(&self, status: &str) {
        (**self).status(status);
    }

    fn extend(&self, grace: Duration) {
        (**self).extend(grace);
    }
}

struct Untold;

impl Tell for Untold {
    fn ready(&self, _: Option<&str>) {}
}

struct Shared {
    manager: Manager,
    tell: Box<dyn Tell>,
    explicit: AtomicBool,
    readied: AtomicBool,
    /// Cancelled at the first poll, ready or drop of the `Stop`, where a grace
    /// for a stop sent earlier starts.
    started: CancellationToken,
}

impl Shared {
    fn ready(&self, status: Option<&str>) {
        self.started.cancel();
        if !self.readied.swap(true, Ordering::SeqCst) {
            self.tell.ready(status);
        } else if let Some(status) = status {
            self.tell.status(status);
        }
    }
}

/// Completes when the service is stopped: by the service manager, or by
/// cancelling its [`token`](Self::token).
///
/// **The first poll tells the service manager the service is ready**, as
/// running to the service control manager and `READY=1` to systemd, so poll it
/// only once serving has started, or take [`ready`](Self::ready) to say so
/// yourself. That holds on every platform.
pub struct Stop {
    shared: Arc<Shared>,
    token: CancellationToken,
    polled: bool,
    stopped: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl Stop {
    fn new(manager: Manager, token: CancellationToken, tell: impl Tell + 'static) -> Self {
        Self {
            shared: Arc::new(Shared {
                manager,
                tell: Box::new(tell),
                explicit: AtomicBool::new(false),
                readied: AtomicBool::new(false),
                started: CancellationToken::new(),
            }),
            stopped: Box::pin({
                let token = token.clone();
                async move { token.cancelled().await }
            }),
            token,
            polled: false,
        }
    }

    pub fn manager(&self) -> Manager {
        self.shared.manager
    }

    /// The handle that says when the service is ready, for when that is not
    /// when this is first polled. Taking it turns ready-on-first-poll off; it
    /// borrows, so take it before `stop` moves into a serve call, or into a
    /// library: once the first poll has said ready, taking it cannot undo
    /// that.
    pub fn ready(&self) -> Ready {
        self.shared.explicit.store(true, Ordering::SeqCst);
        Ready(self.shared.clone())
    }

    /// Cancelled when the service manager asks the service to stop. Cancelling
    /// it is a stop of the app's own: success, under the same grace, and on
    /// systemd sent as nothing, so the unit is not stopped with it.
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }
}

impl Future for Stop {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if !std::mem::replace(&mut self.polled, true) {
            self.shared.started.cancel();
            if !self.shared.explicit.load(Ordering::SeqCst) {
                self.shared.ready(None);
            }
        }
        self.stopped.as_mut().poll(cx)
    }
}

impl Drop for Stop {
    fn drop(&mut self) {
        self.shared.started.cancel();
    }
}

impl std::fmt::Debug for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stop")
            .field("manager", &self.shared.manager)
            .finish_non_exhaustive()
    }
}

/// Tells the service manager the service is ready, taken from
/// [`Stop::ready`]: running to the service control manager, `READY=1` to
/// systemd, and nothing under launchd or in a console. One from a dropped
/// `Stop`, or a test's detached one, tells nobody, which is supported: a
/// harness can take `testing::stop().0.ready()` as a `Ready` that goes nowhere.
#[derive(Clone)]
pub struct Ready(Arc<Shared>);

impl Ready {
    /// The service is ready, with `status` as systemd's `STATUS=` in the same
    /// notification. Ready is said once: a later `send`, or one after the
    /// first poll said it, sends only its `status`, and under the service
    /// control manager nothing. The service control manager has no status
    /// text.
    pub fn send(&self, status: Option<&str>) {
        self.0.ready(status);
    }

    /// A `STATUS=` line for `systemctl status`, at any time; only systemd
    /// shows it.
    pub fn status(&self, status: &str) {
        self.0.tell.status(status);
    }
}

impl std::fmt::Debug for Ready {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Ready").field(&self.0.manager).finish()
    }
}

/// What went wrong between the service and its manager without ending it, told
/// to [`Daemon::on_fault`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Fault {
    /// systemd was not told the service is ready, stopping or its status, so
    /// it may time the service out.
    #[error("could not notify systemd")]
    Notify(#[source] std::io::Error),

    /// The feeding has ended, so systemd will kill the service.
    #[error("could not feed systemd's watchdog")]
    Watchdog(#[source] std::io::Error),

    /// This signal will not stop the service.
    #[error("could not listen for {signal}")]
    Signal {
        signal: &'static str,
        source: std::io::Error,
    },
}

/// The text a panic was raised with.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PanicMessage(String);

impl PanicMessage {
    fn of(panic: &(dyn Any + Send)) -> Option<Self> {
        panic
            .downcast_ref::<&str>()
            .map(|text| text.to_string())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .map(Self)
    }
}

/// How [`Daemon::run`] failed: the service ended unasked, badly or late, or
/// could not run at all.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Failure {
    /// `main` returned this error, before or after the stop.
    #[error("the service ended in error")]
    Ended(#[source] Box<dyn Error + Send + Sync>),

    #[error("the service ended without being asked to stop")]
    Unasked,

    /// `main` panicked, with its message where that was text. Where it happened
    /// is the panic hook's to say.
    #[error("the service panicked")]
    Panicked(#[source] Option<PanicMessage>),

    /// `main` was still running its grace after the stop, and was dropped.
    #[error("the service did not end within its grace of {0:?} once stopped")]
    Overran(Duration),

    #[error("could not start a runtime")]
    Runtime(#[source] std::io::Error),

    /// The service control manager's dispatcher failed, other than by the
    /// process not having been started by it.
    #[error("could not run as a Windows service")]
    ServiceManager(#[source] Box<dyn Error + Send + Sync>),

    /// The service control manager's dispatcher returned without having
    /// started the service.
    #[error("the service control manager never started the service")]
    NeverStarted,
}

/// A directory or file of the service's that fails its check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("refusing {}: {because}", path.display())]
#[non_exhaustive]
pub struct Refused {
    pub path: PathBuf,
    pub because: String,
}

impl Refused {
    /// `because` is the sentence the refusal ends with, such as "it is a
    /// symbolic link".
    pub fn new(path: impl Into<PathBuf>, because: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            because: because.into(),
        }
    }
}

/// The service's state directory, checked rather than trusted.
///
/// On unix: a directory, not a link to one, owned by this process's user, that
/// its group cannot write and others cannot use at all, with no extended ACL on
/// macOS.
///
/// On Windows: a directory, not a link or junction, owned by this process's
/// user, SYSTEM or Administrators, whose DACL grants nobody else anything, in a
/// directory with the same owners that nobody else may delete from, rename or
/// change the security of. Both stay open until the [`Held`] drops, so neither
/// can be renamed; keep it for as long as the directory is used.
pub fn private_directory(dir: impl AsRef<Path>) -> Result<Held, Refused> {
    let dir = dir.as_ref();
    #[cfg(unix)]
    return unix::private_directory(dir)
        .map(|()| Held {})
        .map_err(|because| Refused::new(dir, because));
    #[cfg(windows)]
    return windows::private_directory(dir).map(|handles| Held { _handles: handles });
}

/// Refuses `path` if it carries an extended ACL, as one a group or anyone else
/// could be let in by; `Ok` off macOS, where the mode says it all.
#[cfg(unix)]
pub fn no_extended_acl(path: impl AsRef<Path>) -> Result<(), Refused> {
    let path = path.as_ref();
    unix::no_extended_acl(path).map_err(|because| Refused::new(path, because))
}

/// What [`private_directory`] holds open: on Windows the directory and its
/// parent, and on unix nothing.
#[derive(Debug)]
#[must_use = "on Windows the directory may be renamed once this drops"]
pub struct Held {
    #[cfg(windows)]
    _handles: [std::fs::File; 2],
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use super::*;
    use wslib_error::Chain;

    pub(crate) fn faults() -> (OnFault, Arc<Mutex<Vec<Fault>>>) {
        let told = Arc::new(Mutex::new(Vec::new()));
        let on_fault = Arc::new({
            let told = told.clone();
            move |fault| told.lock().unwrap().push(fault)
        });
        (on_fault, told)
    }

    #[test]
    fn a_refusal_reads_refusing_the_path_because() {
        let refused = Refused::new(Path::new("/var/lib/widgets"), "it is a symbolic link");
        assert_eq!(
            refused.to_string(),
            "refusing /var/lib/widgets: it is a symbolic link"
        );
    }

    #[derive(Clone, Default)]
    struct Told(Arc<Mutex<Vec<String>>>);

    impl Tell for Told {
        fn ready(&self, status: Option<&str>) {
            self.0.lock().unwrap().push(format!("ready {status:?}"));
        }

        fn status(&self, status: &str) {
            self.0.lock().unwrap().push(format!("status {status}"));
        }

        fn extend(&self, grace: Duration) {
            self.0.lock().unwrap().push(format!("extend {grace:?}"));
        }
    }

    const GRACE: Duration = Duration::from_millis(50);

    fn driven(
        manager: CancellationToken,
        told: &Told,
        main: impl AsyncFnOnce(Stop) + Send + 'static,
    ) -> Result<Value, Failure> {
        let told = told.clone();
        drive(
            GRACE,
            manager,
            Box::new(|stop| {
                Box::pin(async move {
                    main(stop).await;
                    Ok(Box::new(()) as Value)
                })
            }),
            |token| Stop::new(Manager::Signals, token, told),
        )
    }

    #[test]
    fn a_stop_while_starting_is_given_its_grace_from_the_first_poll() {
        let manager = CancellationToken::new();
        manager.cancel();
        let told = Told::default();
        let ran = driven(manager, &told, async |stop| {
            tokio::time::sleep(GRACE * 4).await;
            stop.await;
            tokio::time::sleep(GRACE / 5).await;
        });
        assert!(ran.is_ok(), "{ran:?}");
        assert_eq!(*told.0.lock().unwrap(), ["ready None", "extend 50ms"]);
    }

    #[test]
    fn a_stop_once_started_is_given_its_grace_from_the_stop() {
        let manager = CancellationToken::new();
        let told = Told::default();
        let ran = driven(manager.clone(), &told, async move |mut stop| {
            polled_once(&mut stop);
            manager.cancel();
            tokio::time::sleep(GRACE * 4).await;
        });
        assert!(matches!(ran, Err(Failure::Overran(GRACE))), "{ran:?}");
        assert_eq!(*told.0.lock().unwrap(), ["ready None"]);
    }

    fn polled_once(stop: &mut Stop) {
        let waker = std::task::Waker::noop();
        let _ = Pin::new(stop).poll(&mut Context::from_waker(waker));
    }

    #[test]
    fn the_first_poll_says_ready_once_unless_the_handle_was_taken() {
        let told = Told::default();
        let mut stop = Stop::new(Manager::Signals, CancellationToken::new(), told.clone());
        polled_once(&mut stop);
        polled_once(&mut stop);
        stop.ready().send(Some("late"));
        assert_eq!(*told.0.lock().unwrap(), ["ready None", "status late"]);

        let told = Told::default();
        let mut stop = Stop::new(Manager::Signals, CancellationToken::new(), told.clone());
        let ready = stop.ready();
        polled_once(&mut stop);
        ready.send(Some("x"));
        ready.send(None);
        assert_eq!(*told.0.lock().unwrap(), [r#"ready Some("x")"#]);
    }

    #[test]
    fn an_error_main_returns_is_the_source_of_ended() {
        let ran = drive(
            GRACE,
            CancellationToken::new(),
            Box::new(|_stop| {
                Box::pin(async {
                    Err(Box::new(std::io::Error::other("the disk is on fire")) as Ended)
                })
            }),
            |token| Stop::new(Manager::Signals, token, Told::default()),
        );
        let Err(failure @ Failure::Ended(_)) = ran else {
            panic!("ended in error: {ran:?}");
        };
        assert_eq!(failure.to_string(), "the service ended in error");
        let source = failure.source().expect("a source");
        let io = source
            .downcast_ref::<std::io::Error>()
            .expect("main's own error");
        assert_eq!(io.to_string(), "the disk is on fire");
        assert_eq!(
            Chain::new(&failure).to_string(),
            "the service ended in error: the disk is on fire"
        );
    }

    #[test]
    fn a_runtime_that_would_not_start_is_the_source_not_the_sentence() {
        let failure = Failure::Runtime(std::io::Error::other("no threads"));
        assert_eq!(failure.to_string(), "could not start a runtime");
        assert!(
            failure
                .source()
                .and_then(|e| e.downcast_ref::<std::io::Error>())
                .is_some()
        );
    }

    #[test]
    fn a_panics_text_is_the_source_of_panicked_and_a_payload_not_text_has_none() {
        let told = Told::default();
        let said = |main: fn()| {
            let ran = driven(CancellationToken::new(), &told, async move |_stop| main());
            Chain::new(&ran.expect_err("panicked")).to_string()
        };
        assert_eq!(said(|| panic!("boom")), "the service panicked: boom");
        assert_eq!(
            said(|| panic!("boom {}", std::hint::black_box(2))),
            "the service panicked: boom 2"
        );
        assert_eq!(said(|| std::panic::panic_any(7)), "the service panicked");
    }
}
