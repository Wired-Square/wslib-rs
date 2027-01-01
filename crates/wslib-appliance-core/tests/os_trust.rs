//! An OS trust store that will not read, in a process of its own: where it is
//! read from is an environment variable.

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use wslib_appliance_core::backend::{Callers, LogsRung, no_tls};
use wslib_appliance_core::{AboveAdmin, Backend, Chassis, Notice, logs};
use wslib_appliance_store::Store;
use wslib_appliance_types::Branding;

#[test]
fn an_os_trust_store_that_will_not_read_reaches_the_app() {
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: the binary's one test, before it starts a thread.
    unsafe { std::env::set_var("SSL_CERT_FILE", dir.path().join("missing.pem")) };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tokio::runtime::Runtime::new().unwrap().block_on(told());
}

async fn told() {
    let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
    let store = Store::open_in_memory(None).await.expect("store");
    let on_notice = move |notice| drop(tell.send(notice));
    let _built = Chassis::new(store, Branding::unbranded(), "0.0.0", logs(&[]), on_notice)
        .build(Backend {
            callers: Callers::nobody(),
            logs: LogsRung::Admin,
            tls: Arc::new(no_tls()),
            listening: None,
            onboarding: false,
            names_the_box: false,
            above_admin: AboveAdmin::Absent,
            routes: Vec::new(),
            control_routes: Vec::new(),
        })
        .await
        .expect("builds");

    let notice = tokio::time::timeout(Duration::from_secs(30), told.recv())
        .await
        .expect("told in time")
        .expect("a notice");
    assert!(matches!(notice, Notice::OsTrustUnread(_)), "{notice:?}");
    let source = notice.source().expect("a cause").to_string();
    assert!(source.contains("missing.pem"), "{source}");
}
