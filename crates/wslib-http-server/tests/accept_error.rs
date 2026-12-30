//! A binary of its own, because it lowers the process's file descriptor limit.
#![cfg(unix)]

mod support;

use std::os::fd::AsRawFd;
use std::time::Duration;

use axum::Router;
use support::{BRIEF, PATIENT, answered, dial, listener};
use wslib_http_server::{AcceptError, Bounds, serve_http};

fn limit_descriptors(to: libc::rlim_t) -> libc::rlim_t {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a live `rlimit`, which the first call fills.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        let was = std::mem::replace(&mut limit.rlim_cur, to);
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
        was
    }
}

#[tokio::test]
async fn an_accept_the_os_refuses_is_told_and_serving_goes_on() {
    let (told, mut accept_errors) = tokio::sync::mpsc::unbounded_channel();
    let listener = listener(Bounds::SERVING)
        .await
        .on_accept_error(move |e| told.send(e).expect("the test is listening"));
    let address = listener.local_addr();
    let _refused = dial(address).await;

    let lowest_free = std::fs::File::open("/dev/null").expect("opens").as_raw_fd();
    let was = limit_descriptors(lowest_free as libc::rlim_t);
    tokio::spawn(serve_http(listener, Router::new(), std::future::pending()));
    let refused = tokio::time::timeout(PATIENT, accept_errors.recv()).await;
    limit_descriptors(was);

    let refused = refused.expect("told").expect("an error");
    assert!(
        matches!(&refused, AcceptError::Accept(e) if e.raw_os_error() == Some(libc::EMFILE)),
        "{refused:?}"
    );
    assert_eq!(refused.to_string(), "could not accept a connection");
    assert!(std::error::Error::source(&refused).is_some_and(|e| e.is::<std::io::Error>()));
    // macOS drops the peer it refused, so another is asked.
    let mut peer = dial(address).await;
    assert!(answered(&mut peer, Duration::from_secs(1) + BRIEF * 5).await);
}
