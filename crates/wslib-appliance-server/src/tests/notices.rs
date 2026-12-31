//! What the app is told: a failure on each real listener, and a task's panic.

use std::error::Error;
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::routing::any;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::Notify;
use wslib_appliance_store::Store;
use wslib_appliance_types::Branding;

use super::WITHIN;
use super::proxied::own_uid;
use crate::testing::{Harness, Told, bootstrap_in};
use crate::{
    ApiError, AppSocket, ApplianceState, BackupHooks, CancellationToken, Ingress, ListenerAddress,
    Notice, Panicked, Server, Severity, TaskTable, logs,
};

fn failing() -> Router<ApplianceState> {
    Router::new().route(
        "/fail",
        any(async || ApiError::internal("notify", std::io::Error::other("s3cr3t"))),
    )
}

async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin, path: &str) -> String {
    let request = format!("GET {path} HTTP/1.1\r\nHost: app\r\nConnection: close\r\n\r\n");
    tokio::time::timeout(WITHIN, async {
        stream.write_all(request.as_bytes()).await.expect("writes");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.expect("reads");
        answer
    })
    .await
    .expect("answered in time")
}

fn is_one_failure(answer: &str, told: &[Notice]) {
    assert!(answer.starts_with("HTTP/1.1 500"), "{answer}");
    assert!(answer.contains("could not notify"), "{answer}");
    assert!(!answer.contains("s3cr3t"), "{answer}");
    let [notice @ Notice::RequestFailed(_)] = told else {
        panic!("{told:?}");
    };
    assert_eq!(notice.severity(), Severity::Error);
    assert_eq!(notice.source().expect("a cause").to_string(), "s3cr3t");
}

#[tokio::test]
async fn a_failure_on_the_app_socket_or_the_hooks_socket_is_one_notice() {
    let app = Harness::builder()
        .api(failing())
        .backup_hooks(BackupHooks::routes(failing(), |state: ApplianceState| {
            state
        }))
        .build()
        .await;
    app.notices();
    let uid = own_uid(app.dir());
    let connect = async |socket: &Path| UnixStream::connect(socket).await.expect("connects");

    let socket = app.serve_app_socket(uid).await;
    app.notices();
    let answer = exchange(connect(&socket).await, "/api/fail").await;
    is_one_failure(&answer, &app.notices());

    let socket = app.serve_hooks_socket(uid).await;
    app.notices();
    let answer = exchange(connect(&socket).await, "/v1/backup/fail").await;
    is_one_failure(&answer, &app.notices());
}

async fn server(told: &Told) -> Server {
    let store = Store::open_in_memory(None).await.expect("store");
    let branding = Branding::unbranded();
    let server = Server::new(
        store,
        branding,
        Harness::VERSION,
        logs(&[]),
        told.callback(),
    );
    Server {
        chassis: server.chassis.without_os_store(),
    }
}

#[tokio::test]
async fn a_failure_behind_ingress_is_one_notice() {
    let told = Told::default();
    let server = server(&told).await.api(failing());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().unwrap();
    let ingress = Ingress::new(address, |_| None).trusted_peers([Ipv4Addr::LOCALHOST.into()]);
    let serving = tokio::spawn(server.serve_ingress_on(listener, ingress, std::future::pending()));

    let stream = TcpStream::connect(address).await.expect("connects");
    let answer = exchange(stream, "/api/fail").await;
    let told = told.take();
    is_listening(&told[..1], &ListenerAddress::Tcp(address));
    is_one_failure(&answer, &told[1..]);
    serving.abort();
}

#[tokio::test]
async fn an_apps_own_callback_hears_what_the_harness_keeps() {
    let (tell, heard) = std::sync::mpsc::channel();
    let app = Harness::builder()
        .api(failing())
        .on_notice(move |notice| {
            let cause = notice.source().map(ToString::to_string);
            drop(tell.send((notice.severity(), notice.to_string(), cause)));
        })
        .build()
        .await;
    app.notices();
    heard.try_iter().for_each(drop);
    let failure = (
        Severity::Error,
        "could not notify".to_string(),
        Some("s3cr3t".to_string()),
    );
    let heard_failures = || {
        let heard = heard.try_iter();
        heard.filter(|told| *told == failure).count()
    };

    app.get("/api/fail").send().await;
    assert_eq!(heard_failures(), 1);
    assert!(matches!(&app.notices()[..], [Notice::RequestFailed(_)]));

    let socket = app.serve_app_socket(own_uid(app.dir())).await;
    app.notices();
    let stream = UnixStream::connect(&socket).await.expect("connects");
    exchange(stream, "/api/fail").await;
    assert_eq!(heard_failures(), 1);
    assert!(matches!(&app.notices()[..], [Notice::RequestFailed(_)]));
}

/// Answers nothing, and says when it is asked.
fn stalling(reached: &Arc<Notify>) -> Router<ApplianceState> {
    let reached = reached.clone();
    let stall = async move || {
        reached.notify_one();
        std::future::pending::<()>().await
    };
    Router::new().route("/stall", any(stall))
}

/// Ask `path` of a stalling route, then leave the clock to run to the grace.
async fn stall<S: AsyncWrite + Unpin>(mut stream: S, path: &str, reached: &Notify) -> S {
    let request = format!("GET {path} HTTP/1.1\r\nHost: app\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("writes");
    let reaches = tokio::time::timeout(WITHIN, reached.notified());
    reaches.await.expect("reaches the route");
    tokio::time::pause();
    stream
}

/// A socket's group and mode are its file's own.
fn is_listening(told: &[Notice], at: &ListenerAddress) {
    let [
        notice @ Notice::Listening {
            listener,
            access,
            ceiling: None,
        },
    ] = told
    else {
        panic!("{told:?}");
    };
    assert_eq!((listener, notice.severity()), (at, Severity::Info));
    let file = match at {
        ListenerAddress::Local(path) => Some(std::fs::metadata(path).expect("the socket")),
        _ => None,
    };
    assert_eq!(
        access.map(|access| (access.gid, access.mode)),
        file.map(|file| (file.gid(), 0o660))
    );
}

fn is_open_at_grace(told: &[Notice], at: &ListenerAddress) {
    assert!(
        matches!(told, [Notice::OpenAtGrace { listener, connections: 1, .. }] if listener == at),
        "{told:?}"
    );
}

#[tokio::test]
async fn a_connection_closed_at_the_grace_names_the_app_socket_or_the_hooks_socket() {
    for (hooks, path) in [(false, "/api/stall"), (true, "/v1/backup/stall")] {
        let reached = Arc::new(Notify::new());
        let app = Harness::builder()
            .api(stalling(&reached))
            .backup_hooks(BackupHooks::routes(
                stalling(&reached),
                |state: ApplianceState| state,
            ))
            .build()
            .await;
        app.notices();
        let uid = own_uid(app.dir());
        let socket = if hooks {
            app.serve_hooks_socket(uid).await
        } else {
            app.serve_app_socket(uid).await
        };
        let at = ListenerAddress::Local(socket.clone());
        is_listening(&app.notices(), &at);
        let stream = UnixStream::connect(&socket).await.expect("connects");
        let _stalled = stall(stream, path, &reached).await;
        app.stop();
        let told = tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let told = app.notices();
                if !told.is_empty() {
                    return told;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let told = told.await.expect("told once the grace is over");
        is_open_at_grace(&told, &at);
        tokio::time::resume();
    }
}

#[tokio::test]
async fn a_connection_closed_at_the_grace_names_the_ingress_address() {
    let told = Told::default();
    let reached = Arc::new(Notify::new());
    let server = server(&told).await.api(stalling(&reached));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().unwrap();
    let ingress = Ingress::new(address, |_| None).trusted_peers([Ipv4Addr::LOCALHOST.into()]);
    let stop = CancellationToken::new();
    let stopped = stop.clone().cancelled_owned();
    let serving = tokio::spawn(server.serve_ingress_on(listener, ingress, stopped));

    let stream = TcpStream::connect(address).await.expect("connects");
    let _stalled = stall(stream, "/api/stall", &reached).await;
    told.take();
    stop.cancel();
    serving.await.expect("joins").expect("serves");
    is_open_at_grace(&told.take(), &ListenerAddress::Tcp(address));
}

#[tokio::test]
async fn a_tables_task_that_panicked_reaches_the_report_of_the_task_that_runs_it() {
    let dir = tempfile::tempdir().unwrap();
    let told = Told::default();
    let (tell, reported) = std::sync::mpsc::channel();
    let started = Arc::new(tokio::sync::Notify::new());
    let stop = started.clone();
    let socket = AppSocket::new(dir.path().join("app.sock"), own_uid(dir.path()));
    server(&told)
        .await
        .task(async move |_, stop| {
            let rows = async || Ok::<_, std::convert::Infallible>([("bench", 1)]);
            let start = |_: &_, _: &_, _| {
                started.notify_one();
                Some(async { panic!("boom") })
            };
            let report = |pass| drop(tell.send(pass));
            TaskTable::default().run(stop, rows, start, report).await;
        })
        .serve(&bootstrap_in(dir.path()), socket, stop.notified())
        .await
        .expect("serves until the row's task has started");

    let panicked: Vec<_> = reported
        .try_iter()
        .flat_map(|Ok(pass)| pass.panicked)
        .collect();
    let [Panicked { key, message, .. }] = &panicked[..] else {
        panic!("{panicked:?}");
    };
    assert_eq!((*key, message.as_deref()), ("bench", Some("boom")));
    let told = told.take();
    assert!(
        matches!(&told[..], [Notice::Listening { .. }]),
        "the task itself ended well: {told:?}"
    );
}

#[tokio::test]
async fn a_registered_task_that_panicked_is_told_even_when_serving_failed() {
    let told = Told::default();
    let dir = tempfile::tempdir().unwrap();
    let outcome = server(&told)
        .await
        .task(|_, _| async { panic!("boom") })
        .serve(
            &bootstrap_in(dir.path()),
            crate::serve::unbindable_socket(&dir),
            std::future::pending(),
        )
        .await;
    assert!(outcome.is_err(), "{outcome:?}");
    let told = told.take();
    let [notice @ Notice::TaskPanicked(_)] = &told[..] else {
        panic!("{told:?}");
    };
    assert_eq!(notice.severity(), Severity::Error);
}
