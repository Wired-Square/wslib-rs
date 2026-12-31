//! What the appliance has to tell its app and nothing returns: the [`Notice`]s
//! handed to the callback the app builds its server with.

use std::fmt::Display;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinError;
use wslib_appliance_auth::{Ceremony, NotRehashed, PasskeyRefusal, UnreadableHash};
/// Re-exported, because [`Notice::severity`] answers with one.
pub use wslib_appliance_config::Severity;
use wslib_appliance_store::StoreError;
use wslib_appliance_types::{AuditRecord, Role, User};
use wslib_crypto_x509::SubjectAltName;
use wslib_http_server::AcceptError;
use wslib_service::Fault;
use wslib_tls::{OsRead, ServingError};

pub(crate) type Cause = Box<dyn std::error::Error + Send + Sync>;

/// Something that happened outside any answer the app gets.
///
/// `Display` says what happened and `source()` is why, raw: a URL in it keeps
/// its credentials, and a database driver's text may quote a row. Render the
/// cause by its `Display`, never its `Debug`, and strip it. One function logs
/// everything the family has to tell:
///
/// ```
/// use std::error::Error;
/// use wslib_appliance_core::{Notice, Severity, SweepEvent};
///
/// fn log_told(severity: Severity, told: &(dyn Error + 'static)) {
///     let cause = told
///         .source()
///         .map(|cause| wslib_telemetry::foreign_error(&wslib_error::Chain::new(cause)));
///     match severity {
///         Severity::Error => tracing::error!(cause, "{told}"),
///         Severity::Warning => tracing::warn!(cause, "{told}"),
///         Severity::Info => tracing::info!(cause, "{told}"),
///     }
/// }
///
/// // For a server and its daemon, for `spawn_sweeper`, and for what
/// // `Resolver::resolve` returned.
/// # use wslib_appliance_config::ConfigWarning;
/// # fn example(warnings: Vec<ConfigWarning>) -> (impl Fn(Notice), impl Fn(SweepEvent)) {
/// let on_notice = |notice: Notice| log_told(notice.severity(), &notice);
/// let on_sweep = |event: SweepEvent| log_told(event.severity(), &event);
/// for warning in &warnings {
///     log_told(warning.severity(), warning);
/// }
/// # (on_notice, on_sweep)
/// # }
/// ```
///
/// wslib-appliance-backup's `ScheduleEvent` is logged as a `SweepEvent` is.
///
/// The callback runs where the thing happened, on a request's task or an
/// accept loop, so it must not block, and a panic in it unwinds into that
/// task: it is the app's to avoid. It may emit an `audit` event.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Notice {
    /// A request answered 500, 502 or 503 for a failure beneath it; the client
    /// was told the `Display` alone. A route of the app's own that answers
    /// `wslib_http_error::ApiError` is told here too.
    #[error(transparent)]
    RequestFailed(wslib_http_error::ApiError),

    /// The store refused a row; what the row records stands.
    #[error("could not write the audit row {:?} by {:?}", record.message, record.actor)]
    AuditRowRefused {
        record: Box<AuditRecord>,
        source: StoreError,
    },

    /// Rows from `audit` events that are not in the audit log: the queue was
    /// full, or the store refused a row the callback itself caused.
    #[error("lost {}", counted(rows, "audit row"))]
    AuditRowsLost { rows: u64 },

    /// Two servers were built on one [`Logs`](crate::Logs); the first writes
    /// the `audit` events of both.
    #[error("the audit bridge was started twice; the second is ignored")]
    AuditBridgeStartedTwice,

    /// A listener is bound, and accepts nothing before this is told.
    #[error("listening on {listener}{}", bound_as(access, ceiling))]
    Listening {
        listener: ListenerAddress,
        /// Of a Unix socket's file; `None` too where it could not be read.
        access: Option<SocketAccess>,
        /// The highest role a control endpoint grants; no other listener has one.
        ceiling: Option<Role>,
    },

    /// The listener goes on accepting.
    #[error("the listener at {listener} did not take a connection")]
    Accept {
        listener: ListenerAddress,
        source: AcceptError,
    },

    /// Connections closed for outlasting the grace period.
    #[error(
        "closed {} at {listener} still open after {} s",
        counted(connections, "connection"),
        grace.as_secs()
    )]
    OpenAtGrace {
        listener: ListenerAddress,
        connections: usize,
        grace: Duration,
    },

    /// The service manager could not be told something, or a signal not
    /// listened for.
    #[error(transparent)]
    Service(Fault),

    #[error("removed the socket an earlier run left at {}", path.display())]
    StaleSocketRemoved { path: PathBuf },

    /// A control pipe is short of a spare instance, so its next client waits;
    /// it is tried again after `retry`.
    #[cfg(windows)]
    #[error("could not create an instance of the control pipe {}", pipe.display())]
    PipeInstance {
        pipe: PathBuf,
        retry: Duration,
        source: std::io::Error,
    },

    /// The control connection is audited as `peer`, by number.
    #[error("the lookup of the account behind {peer} panicked")]
    AccountLookupPanicked { peer: String, source: JoinError },

    #[error("minted a serving pair at {} for {}", cert.display(), listed(names))]
    PairMinted {
        cert: PathBuf,
        names: Vec<SubjectAltName>,
    },

    /// [`PairSetAside`](Self::PairSetAside) came before it, with why.
    #[error(
        "minted a serving pair at {} for {} in place of the unusable one; its key is new, \
         so a client that pinned the old one refuses it",
        cert.display(),
        listed(names)
    )]
    PairReplaced {
        cert: PathBuf,
        names: Vec<SubjectAltName>,
    },

    /// Files of the serving pair at `cert` that could not be used are now at
    /// `paths`.
    #[error(
        "moved what was unusable of the serving pair at {} aside to {}",
        cert.display(),
        listed(paths.iter().map(|path| path.display()))
    )]
    PairSetAside {
        cert: PathBuf,
        paths: Vec<PathBuf>,
        source: ServingError,
    },

    #[error("could not remove {}, which an earlier version staged", path.display())]
    StagedFileKept {
        path: PathBuf,
        source: std::io::Error,
    },

    /// A name the box answers to is not in the certificate being minted.
    #[error("the name {name:?} cannot go in a certificate and is left out")]
    NameLeftOut {
        name: String,
        source: wslib_crypto_x509::Error,
    },

    #[error(
        "could not read this box's name from {}; the certificate made now covers only loopback \
         and any alias, and a browser reaching the box by name reports a mismatch",
        wslib_host::HOSTNAME_SOURCE
    )]
    HostnameUnreadable,

    #[error(transparent)]
    OsTrustUnread(OsTrustError),

    /// The host is verified as an unpinned one.
    #[error("the pin for {host} holds no usable fingerprint and is ignored")]
    PinIgnored {
        host: String,
        source: BadFingerprint,
    },

    #[error("the installed authority {sha256} is not usable and is ignored")]
    AuthorityIgnored { sha256: String, source: Cause },

    /// Told once serving has stopped and the task is waited for.
    #[error("a registered task panicked")]
    TaskPanicked(#[source] JoinError),

    #[error(
        "stopped waiting for {} after {} s",
        counted(tasks, "registered task"),
        grace.as_secs()
    )]
    TasksOutlastedGrace { tasks: usize, grace: Duration },

    /// Work a disconnected client does not cut short, such as a restore.
    #[error("stopped waiting for work run to completion after {} s", grace.as_secs())]
    WorkOutlastedGrace { grace: Duration },

    #[error("could not read {}, so the page answers 404", path.display())]
    BundleUnreadable {
        path: PathBuf,
        source: std::io::Error,
    },

    /// The logo is served as `application/octet-stream`.
    #[error("the logo's content type {content_type:?} is not a usable header value")]
    LogoType {
        content_type: String,
        source: axum::http::header::InvalidHeaderValue,
    },

    #[error("the stored document {key} will not parse; its default is used")]
    DocumentUnparseable {
        key: String,
        source: serde_json::Error,
    },

    /// `serving` is `None` where no listener set a
    /// [`ServingPort`](crate::ServingPort).
    #[error(
        "refused a passkey on port {port}: {}",
        match serving {
            Some(serving) => format!("this listener serves {serving}"),
            None => "this listener names no port".to_string(),
        }
    )]
    PasskeyOnWrongPort { port: u16, serving: Option<u16> },

    /// Whoever tried was told only that it was not accepted.
    #[error(
        "refused a passkey at {}",
        match ceremony {
            Ceremony::Registration => "its registration",
            Ceremony::SignIn => "a sign-in",
            Ceremony::Reauthentication => "a re-authentication",
        }
    )]
    PasskeyRefused {
        ceremony: Ceremony,
        source: PasskeyRefusal,
    },

    /// Its signature verified. Whoever tried was told only that it was not
    /// accepted.
    #[error(
        "refused the passkey {passkey_id} of account {user_id}: its counter did not move, so it \
         may have been cloned"
    )]
    PasskeyCounterDidNotMove {
        ceremony: Ceremony,
        user_id: String,
        passkey_id: String,
    },

    /// No password is accepted for the account until one is set; whoever tried
    /// was told only that theirs was wrong.
    #[error("the password hash stored for account {user_id} is unreadable")]
    PasswordHashUnreadable {
        user_id: String,
        source: UnreadableHash,
    },

    /// Whoever tried it was told only that it was wrong.
    #[error("a password over the maximum length was tried for account {user_id}")]
    PasswordOverLong { user_id: String },

    /// The sign-in stands.
    #[error("the weak password hash stored for account {user_id} was not re-made")]
    PasswordNotRehashed {
        user_id: String,
        source: NotRehashed,
    },

    /// No code is accepted for the account; whoever tried was told only that
    /// theirs was wrong.
    #[error("the TOTP key stored for account {user_id} is unreadable")]
    TotpKeyUnreadable { user_id: String },

    #[error(
        "refused a session of {:?}: it was proved before the account's sessions were ended",
        user.username
    )]
    EndedSessionRefused { user: User },

    /// An earlier release's Settings moved the port, which only the
    /// configuration does now. Told before anything is served.
    #[error(
        "serving HTTPS on the configured port {configured}, not {moved}, which it was moved to \
         from Settings; to keep {moved}, set https_port = {moved} in config.toml"
    )]
    HttpsPortNotMoved { moved: u16, configured: u16 },

    /// The key is cut to 64 characters.
    #[error("a restore left out the setting {key:?}, whose name is reserved")]
    ReservedSettingLeftOut { key: String },

    /// The restore stands, and its report says to look at the schedule.
    #[error("could not check the restored backup schedule")]
    RestoredScheduleUnchecked(#[source] StoreError),

    /// The subscriber goes on to the next event.
    #[error("could not serialise an event of the {feed:?} feed")]
    EventUnserialisable {
        feed: &'static str,
        source: axum::Error,
    },
}

impl Notice {
    pub fn severity(&self) -> Severity {
        match self {
            Self::RequestFailed(_)
            | Self::AuditRowRefused { .. }
            | Self::AuditBridgeStartedTwice
            | Self::Accept { .. }
            | Self::Service(Fault::Signal { .. })
            | Self::TaskPanicked(_)
            | Self::LogoType { .. }
            | Self::PasskeyRefused {
                source: PasskeyRefusal::UnreadableKey { .. },
                ..
            }
            | Self::PasswordHashUnreadable { .. }
            | Self::TotpKeyUnreadable { .. } => Severity::Error,
            #[cfg(windows)]
            Self::PipeInstance { .. } => Severity::Error,
            Self::Listening { .. }
            | Self::PairMinted { .. }
            | Self::PasswordNotRehashed {
                source: NotRehashed::PasswordChanged,
                ..
            }
            | Self::EndedSessionRefused { .. } => Severity::Info,
            _ => Severity::Warning,
        }
    }
}

fn counted<N: Display + PartialEq + From<u8>>(count: &N, noun: &str) -> String {
    let plural = if *count == N::from(1) { "" } else { "s" };
    format!("{count} {noun}{plural}")
}

fn listed(items: impl IntoIterator<Item: ToString>) -> String {
    let items: Vec<_> = items.into_iter().map(|item| item.to_string()).collect();
    items.join(", ")
}

fn bound_as(access: &Option<SocketAccess>, ceiling: &Option<Role>) -> String {
    let access = access.map(|access| format!(", {access}"));
    let ceiling = ceiling.map(|ceiling| format!(", for roles up to {ceiling}"));
    access.into_iter().chain(ceiling).collect()
}

/// Who may open a Unix socket, as read back from its file: its group is its
/// directory's on macOS, and on Linux the process's unless the directory is
/// setgid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SocketAccess {
    pub gid: u32,
    /// The permission bits alone.
    pub mode: u32,
}

impl SocketAccess {
    #[cfg(unix)]
    fn of(listener: &ListenerAddress) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let ListenerAddress::Local(path) = listener else {
            return None;
        };
        let bound = std::fs::metadata(path).ok()?;
        Some(Self {
            gid: bound.gid(),
            mode: bound.mode() & 0o7777,
        })
    }

    #[cfg(not(unix))]
    fn of(_: &ListenerAddress) -> Option<Self> {
        None
    }
}

impl Display for SocketAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "mode {:04o}, gid {}", self.mode, self.gid)
    }
}

/// Where a listener listens.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListenerAddress {
    /// As bound, with the port the OS picked for port 0.
    Tcp(SocketAddr),
    /// A Unix socket's path, or a named pipe's.
    Local(PathBuf),
}

impl Display for ListenerAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(address) => address.fmt(f),
            Self::Local(path) => path.display().fmt(f),
        }
    }
}

/// One thing the OS trust store could not be read from.
#[derive(Debug)]
pub struct OsTrustError {
    read: OsRead,
    at: usize,
}

impl OsTrustError {
    pub(crate) fn each(read: &OsRead) -> impl Iterator<Item = Self> {
        (0..read.errors.len()).map(|at| Self {
            read: read.clone(),
            at,
        })
    }
}

impl std::fmt::Display for OsTrustError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("could not read all of the OS trust store")
    }
}

impl std::error::Error for OsTrustError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.read.errors[self.at])
    }
}

/// Why a text is no SHA-256 fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BadFingerprint {
    #[error("a sha-256 fingerprint is 64 hex characters, and this is {0}")]
    Length(usize),
    #[error("a sha-256 fingerprint is hexadecimal")]
    NotHex,
}

/// The app's callback, as the family's crates hold it.
#[doc(hidden)]
#[derive(Clone)]
pub struct Notices(Arc<dyn Fn(Notice) + Send + Sync>);

impl Notices {
    pub fn new(on_notice: impl Fn(Notice) + Send + Sync + 'static) -> Self {
        Self(Arc::new(on_notice))
    }

    pub fn tell(&self, notice: Notice) {
        (self.0)(notice);
    }

    pub fn at(&self, listener: ListenerAddress) -> ListenerNotices {
        ListenerNotices {
            notices: self.clone(),
            listener,
        }
    }
}

/// The app's callback, for what one listener has to tell.
#[doc(hidden)]
#[derive(Clone)]
pub struct ListenerNotices {
    notices: Notices,
    listener: ListenerAddress,
}

impl ListenerNotices {
    /// Call once bound and before accepting; `ceiling` is a control endpoint's.
    pub fn listening(&self, ceiling: Option<Role>) {
        self.notices.tell(Notice::Listening {
            listener: self.listener.clone(),
            access: SocketAccess::of(&self.listener),
            ceiling,
        });
    }

    pub fn not_accepted(&self, source: AcceptError) {
        self.notices.tell(Notice::Accept {
            listener: self.listener.clone(),
            source,
        });
    }

    /// Nothing is told of no connections.
    pub fn open_at_grace(&self, connections: usize, grace: Duration) {
        if connections > 0 {
            self.notices.tell(Notice::OpenAtGrace {
                listener: self.listener.clone(),
                connections,
                grace,
            });
        }
    }
}

impl std::fmt::Debug for Notices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Notices")
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;

    fn io() -> std::io::Error {
        std::io::Error::other("planted")
    }

    #[tokio::test]
    async fn a_notice_says_its_own_layer_and_its_severity_and_keeps_its_cause() {
        let panicked = tokio::spawn(async { panic!("boom") }).await.unwrap_err();
        for (notice, severity, said) in [
            (
                Notice::RequestFailed(wslib_http_error::ApiError::internal("notify", io())),
                Severity::Error,
                "could not notify",
            ),
            (
                Notice::Accept {
                    listener: ListenerAddress::Tcp(([127, 0, 0, 1], 8443).into()),
                    source: AcceptError::Accept(io()),
                },
                Severity::Error,
                "the listener at 127.0.0.1:8443 did not take a connection",
            ),
            (
                Notice::TaskPanicked(panicked),
                Severity::Error,
                "a registered task panicked",
            ),
            (
                Notice::BundleUnreadable {
                    path: "/srv/ui/index.html".into(),
                    source: io(),
                },
                Severity::Warning,
                "could not read /srv/ui/index.html, so the page answers 404",
            ),
        ] {
            assert_eq!(notice.severity(), severity, "{notice}");
            assert_eq!(notice.to_string(), said);
            let cause = notice.source().expect("a cause").to_string();
            assert!(!said.contains(&cause), "{said}: {cause}");
        }
    }

    #[test]
    fn a_count_reads_right_for_one_and_for_many() {
        let grace = Duration::from_secs(10);
        let open = |connections| Notice::OpenAtGrace {
            listener: ListenerAddress::Local("/run/box/control.sock".into()),
            connections,
            grace,
        };
        let tasks = |tasks| Notice::TasksOutlastedGrace { tasks, grace };
        for (notice, said) in [
            (Notice::AuditRowsLost { rows: 1 }, "lost 1 audit row"),
            (Notice::AuditRowsLost { rows: 2 }, "lost 2 audit rows"),
            (
                open(1),
                "closed 1 connection at /run/box/control.sock still open after 10 s",
            ),
            (
                open(3),
                "closed 3 connections at /run/box/control.sock still open after 10 s",
            ),
            (tasks(1), "stopped waiting for 1 registered task after 10 s"),
            (
                tasks(2),
                "stopped waiting for 2 registered tasks after 10 s",
            ),
            (
                Notice::WorkOutlastedGrace { grace },
                "stopped waiting for work run to completion after 10 s",
            ),
        ] {
            assert_eq!(notice.to_string(), said);
        }
    }

    #[test]
    fn a_bound_listener_reads_as_one_line_with_its_mode_in_octal() {
        let access = Some(SocketAccess {
            gid: 20,
            mode: 0o660,
        });
        let socket = || ListenerAddress::Local("/run/box.sock".into());
        for (listener, access, ceiling, said) in [
            (
                ListenerAddress::Tcp(([0, 0, 0, 0], 8443).into()),
                None,
                None,
                "listening on 0.0.0.0:8443",
            ),
            (
                socket(),
                access,
                None,
                "listening on /run/box.sock, mode 0660, gid 20",
            ),
            (
                socket(),
                access,
                Some(Role::Admin),
                "listening on /run/box.sock, mode 0660, gid 20, for roles up to admin",
            ),
        ] {
            let notice = Notice::Listening {
                listener,
                access,
                ceiling,
            };
            assert_eq!(notice.to_string(), said);
            assert_eq!(notice.severity(), Severity::Info);
        }
    }

    #[test]
    fn names_and_paths_are_listed_plainly() {
        let cert = || PathBuf::from("/srv/cert.pem");
        let names = || {
            vec![
                SubjectAltName::Dns("box.local".to_string()),
                SubjectAltName::Ip([127, 0, 0, 1].into()),
            ]
        };
        let (minted, replaced) = (
            Notice::PairMinted {
                cert: cert(),
                names: names(),
            },
            Notice::PairReplaced {
                cert: cert(),
                names: names(),
            },
        );
        let said = "minted a serving pair at /srv/cert.pem for box.local, 127.0.0.1";
        assert_eq!(minted.to_string(), said);
        let replaced = replaced.to_string();
        assert!(
            replaced.starts_with(&format!("{said} in place")),
            "{replaced}"
        );

        let aside = Notice::PairSetAside {
            cert: cert(),
            paths: vec!["/srv/a.unusable".into(), "/srv/b.unusable".into()],
            source: ServingError::Mismatched,
        };
        assert_eq!(
            aside.to_string(),
            "moved what was unusable of the serving pair at /srv/cert.pem aside to \
             /srv/a.unusable, /srv/b.unusable"
        );
    }

    #[test]
    fn a_name_from_outside_is_escaped() {
        let left_out = Notice::NameLeftOut {
            name: "box\nforged".to_string(),
            source: "box\nforged".parse::<SubjectAltName>().unwrap_err(),
        };
        assert!(
            left_out.to_string().contains(r#""box\nforged""#),
            "{left_out}"
        );
    }

    #[test]
    fn a_debug_of_a_failed_request_withholds_its_cause() {
        let notice = Notice::RequestFailed(wslib_http_error::ApiError::internal("notify", io()));
        assert!(!format!("{notice:?}").contains("planted"), "{notice:?}");
    }
}
