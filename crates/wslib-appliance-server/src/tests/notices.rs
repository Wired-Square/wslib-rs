//! What the app is told: a failure on each real listener, and a task's panic.

use std::error::Error;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::routing::any;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use wslib_appliance_store::Store;
use wslib_appliance_types::Branding;

use super::WITHIN;
use super::proxied::own_uid;
use crate::testing::{Harness, Told, bootstrap_in};
use crate::{
    ApiError, AppSocket, ApplianceState, BackupHooks, Ingress, Notice, Panicked, Server, Severity,
    TaskTable, logs,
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
    let answer = exchange(connect(&socket).await, "/api/fail").await;
    is_one_failure(&answer, &app.notices());

    let socket = app.serve_hooks_socket(uid).await;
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
    is_one_failure(&answer, &told.take());
    serving.abort();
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
    assert!(told.take().is_empty(), "the task itself ended well");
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
