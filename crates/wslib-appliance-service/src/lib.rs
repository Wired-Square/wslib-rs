//! An appliance as a desktop service: the router served on control endpoints
//! alone, with no network listener, TLS, sign-in or onboarding, so a request
//! may do what its endpoint's ceiling allows. Who may open an endpoint is its
//! directory's group on macOS and the pipe's granted group on Windows.
//!
//! Nothing here logs. `log_told` below is the app's own: paste it from
//! [`Notice`]'s docs, which have it in full.
//!
//! ```no_run
//! # use wslib_appliance_service::{LocalBootstrap, LocalError, Notice, Service};
//! # use wslib_appliance_types::Branding;
//! # fn log_told(_: wslib_appliance_service::Severity, _: &(dyn std::error::Error + 'static)) {}
//! fn main() -> std::process::ExitCode {
//!     let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
//!     let bootstrap = LocalBootstrap::macos("My Appliance", "myappliance");
//!     let on_notice = |notice: Notice| log_told(notice.severity(), &notice);
//!     wslib_appliance_service::daemon("myappliance", on_notice)
//!         .run(move |stop| async move {
//!             let logs = wslib_appliance_service::install_logs(&bootstrap.log_file, &["myappliance"])?;
//!             let store = bootstrap.open_store(None).await?;
//!             Service::new(store, Branding::unbranded(), "1.0.0 (abc1234)", logs, on_notice)
//!                 .serve_local(&bootstrap, stop)
//!                 .await?;
//!             Ok::<_, LocalError>(())
//!         })
//!         .map_or_else(
//!             |failure| {
//!                 let failure = wslib_error::Chain::new(&failure);
//!                 // launchd and Windows keep no stderr by default.
//!                 tracing::error!("{failure}");
//!                 eprintln!("myappliance: {failure}");
//!                 std::process::ExitCode::FAILURE
//!             },
//!             |()| std::process::ExitCode::SUCCESS,
//!         )
//! }
//! ```
//!
//! This crate installs no rustls provider. Install one before serving, or
//! [`Service::serve_local`] refuses with [`ServeError::NoCryptoProvider`].
//! The Logs screen is mounted at `Admin`, so an Admin-ceiling endpoint's group
//! reads the daemon's scrollback; `SessionAdmin` refuses every endpoint.

mod bootstrap;
#[cfg(unix)]
mod checks;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use wslib_appliance_core::backend::{self, LogsRung};
use wslib_appliance_core::{AboveAdmin, Backend, Chassis};
use wslib_appliance_store::{Store, StoreError};
use wslib_appliance_types::Branding;
use wslib_service::{Daemon, LogFile, Refused};
use wslib_telemetry::Telemetry;

pub use bootstrap::{LocalBootstrap, LocalEndpoint};
pub use wslib_appliance_core::{
    About, ApplianceState, CancellationToken, ListenerAddress, LocalMount, Logs, Mount, Notice,
    ServeError, Severity, SocketAccess, logs,
};

/// The [`Daemon`] to run [`Service::serve_local`] under, whose grace outlasts
/// the endpoints' own, so theirs ends the drain. `on_notice` hears what goes
/// wrong with the service manager and the stop signals.
pub fn daemon(name: &str, on_notice: impl Fn(Notice) + Send + Sync + 'static) -> Daemon {
    wslib_appliance_core::daemon(name, on_notice).grace(backend::GRACE + Duration::from_secs(2))
}

/// A ring capturing `crates`, as [`logs`] does, and its subscriber, filtered
/// by `RUST_LOG` (`info` when unset), appending to the [`LogFile`] at `path`.
/// Panics if a global subscriber or `log` logger is already installed.
pub fn install_logs(path: &Path, crates: &[&str]) -> Result<Logs, LocalError> {
    let file = Arc::new(LogFile::open(path)?);
    let logs = backend::logs_writing_to(crates, path);
    logs.feed(Telemetry::new("info").writer(file)).init();
    Ok(logs)
}

/// Why the service would not start, or stopped.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LocalError {
    /// A path of the installer's layout, or the log file, that fails its check.
    #[error("a path of the service's layout was refused")]
    Refused(#[from] Refused),

    /// A control endpoint's directory whose metadata could not be read.
    #[error("could not read the control endpoint directory {}", path.display())]
    Unreadable {
        path: PathBuf,
        source: std::io::Error,
    },

    /// The group a control endpoint is for could not be looked up.
    #[error("looking up the group {group} failed")]
    GroupLookup {
        group: String,
        source: std::io::Error,
    },

    /// The thread looking up a control endpoint's group panicked.
    #[error("looking up the group {group} panicked")]
    GroupLookupPanicked { group: String },

    #[error("there is no control endpoint to serve")]
    NoEndpoints,

    #[error("the store failed")]
    Store(#[from] StoreError),

    #[error("serving failed")]
    Serve(#[from] ServeError),
}

impl LocalError {
    #[cfg(unix)]
    pub(crate) fn refused(path: &Path, because: impl Into<String>) -> Self {
        Self::Refused(Refused::new(path, because))
    }
}

/// The appliance's router, assembled for [`serve_local`](Self::serve_local).
pub struct Service {
    chassis: Chassis,
}

impl Service {
    /// `version` is the product's `wslib_build_id::build_version!()`, expanded
    /// in its own crate; `logs` is what [`install_logs`] handed back.
    /// `on_notice` hears what happens outside any answer; see [`Notice`] for
    /// what it must not do.
    pub fn new(
        store: Store,
        branding: Branding,
        version: &str,
        logs: Logs,
        on_notice: impl Fn(Notice) + Send + Sync + 'static,
    ) -> Self {
        Self {
            chassis: Chassis::new(store, branding, version, logs, on_notice),
        }
    }

    /// As `Server::shutdown`: a child that fires when the service is stopping.
    pub fn shutdown(&self) -> CancellationToken {
        self.chassis.shutdown()
    }

    /// As `Server::logo`.
    pub fn logo(self, bytes: impl Into<Bytes>, content_type: &str) -> Self {
        self.with(|chassis| chassis.logo(bytes, content_type))
    }

    /// As `Server::about`.
    pub fn about(self, rows: impl About) -> Self {
        self.with(|chassis| chassis.about(rows))
    }

    /// As `Server::api`.
    pub fn api(self, routes: impl Into<Mount>) -> Self {
        self.with(|chassis| chassis.api(routes))
    }

    /// Routes that a backend with accounts refuses to serve.
    pub fn local_api(self, routes: LocalMount) -> Self {
        self.with(|chassis| chassis.local_api(routes))
    }

    /// As `Server::task`, except that the grace a task gets once stopped is
    /// the one the endpoints drain in, not a second one after it.
    pub fn task<F, Fut>(self, task: F) -> Self
    where
        F: FnOnce(ApplianceState, CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.with(|chassis| chassis.task(task))
    }

    fn with(self, change: impl FnOnce(Chassis) -> Chassis) -> Self {
        Self {
            chassis: change(self.chassis),
        }
    }

    /// Serve every endpoint of `bootstrap` until `stop` completes or one fails.
    ///
    /// Before anything binds, refuses a layout [`LocalBootstrap`] and
    /// [`LocalEndpoint`] refuse, then a process with no rustls provider. An
    /// unpinned dial before the OS trust store loads waits for it, at most 30 s.
    /// `stop` is first polled once every endpoint listens; from it, connections
    /// and tasks share one grace, inside launchd's default `ExitTimeOut` of
    /// 20 s. Every [`shutdown`](Self::shutdown) handle has fired on return.
    pub async fn serve_local(
        self,
        bootstrap: &LocalBootstrap,
        stop: impl Future<Output = ()>,
    ) -> Result<(), LocalError> {
        bootstrap.check().await?;
        #[cfg(test)]
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let built = self
            .chassis
            .ui(bootstrap.ui.clone())
            .build(Backend {
                callers: backend::Callers::nobody(),
                logs: LogsRung::Admin,
                tls: Arc::new(backend::no_tls()),
                listening: None,
                onboarding: false,
                names_the_box: false,
                above_admin: AboveAdmin::Absent,
                routes: Vec::new(),
                control_routes: Vec::new(),
            })
            .await?;
        let endpoints = bootstrap.control_endpoints();

        let mut stopped_at = None;
        let served = {
            let _stopped = built.stop.clone().drop_guard();
            let serving = backend::serve_control(built.control, endpoints, built.stop.clone());
            let stop = async {
                stop.await;
                stopped_at = Some(tokio::time::Instant::now());
            };
            backend::until_stop(serving, &built.stop, stop).await
        };
        let deadline = stopped_at.unwrap_or_else(tokio::time::Instant::now) + backend::GRACE;
        backend::join_unfinished(&built.state, deadline).await;
        backend::close_audit_queue(backend::logs(&built.state));
        backend::join_tasks(built.tasks, deadline, backend::notices(&built.state)).await;
        Ok(served?)
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[tokio::test]
    async fn stopping_waits_for_work_run_to_completion() {
        let finished = Arc::new(AtomicBool::new(false));
        let builder = testing::Harness::builder();
        let store = builder.bootstrap().open_store(None).await.expect("store");
        let service = Service::new(store, Branding::unbranded(), "0.0.0", logs(&[]), drop).task({
            let finished = finished.clone();
            async move |app, stop| {
                backend::to_completion(&app, async move {
                    stop.cancelled().await;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    finished.store(true, Ordering::SeqCst);
                });
            }
        });
        builder.serve(service).await.stop().await;
        assert!(finished.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_failure_over_an_endpoint_and_a_task_that_panicked_are_each_one_notice() {
        let told = testing::Told::default();
        let builder = testing::Harness::builder();
        let store = builder.bootstrap().open_store(None).await.expect("store");
        let failing = axum::routing::get(async || {
            let unsent = std::io::Error::other("s3cr3t");
            wslib_appliance_core::ApiError::internal("notify", unsent)
        });
        let service = Service::new(
            store,
            Branding::unbranded(),
            "0.0.0",
            logs(&[]),
            told.callback(),
        )
        .api(axum::Router::new().route("/fail", failing))
        .task(async |_, _| panic!("boom"));
        let endpoints = builder.bootstrap().endpoints.len();
        let harness = builder.serve(service).await;
        let bound = told.take();
        assert_eq!(bound.len(), endpoints);
        for notice in &bound {
            assert!(
                matches!(
                    notice,
                    Notice::Listening {
                        ceiling: Some(_),
                        ..
                    }
                ),
                "{notice:?}"
            );
        }

        let admin = wslib_appliance_types::Role::Admin;
        let answer = harness.get(admin, "/api/fail").send().await;
        assert_eq!(answer.status(), 500);
        assert!(!format!("{answer:?}").contains("s3cr3t"));
        let body = testing::body_text(answer).await;
        assert_eq!(body, r#"{"error":"could not notify"}"#);
        let failed = told.take();
        let [notice @ Notice::RequestFailed(_)] = &failed[..] else {
            panic!("{failed:?}");
        };
        assert_eq!(notice.source().expect("a cause").to_string(), "s3cr3t");

        harness.stop().await;
        let stopped = told.take();
        assert!(
            matches!(&stopped[..], [Notice::TaskPanicked(_)]),
            "{stopped:?}"
        );
    }

    #[test]
    fn a_wrapped_error_says_only_its_own_layer_and_is_the_source() {
        let refused = LocalError::from(Refused::new("/var/lib/widgets", "it is a symbolic link"));
        assert_eq!(
            refused.to_string(),
            "a path of the service's layout was refused"
        );
        let inner = refused
            .source()
            .and_then(|e| e.downcast_ref::<Refused>())
            .expect("the refusal");
        assert_eq!(inner.because, "it is a symbolic link");

        let store = LocalError::from(StoreError::NoSuchUser("u1".to_string()));
        assert_eq!(store.to_string(), "the store failed");
        assert!(matches!(
            store.source().and_then(|e| e.downcast_ref::<StoreError>()),
            Some(StoreError::NoSuchUser(_))
        ));

        let serve = LocalError::from(ServeError::NoCryptoProvider);
        assert_eq!(serve.to_string(), "serving failed");
        assert!(matches!(
            serve.source().and_then(|e| e.downcast_ref::<ServeError>()),
            Some(ServeError::NoCryptoProvider)
        ));
    }
}
