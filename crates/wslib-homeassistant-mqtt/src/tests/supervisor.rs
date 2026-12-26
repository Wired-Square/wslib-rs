use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use super::*;

/// A Supervisor on loopback answering every request with `status` and `body`, and handing
/// over each request's head.
async fn fake(status: u16, body: String) -> (Supervisor, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (heads, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let _ = heads.send(String::from_utf8_lossy(&head).into_owned());
            let reply = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    let supervisor = Supervisor::new(format!("http://{addr}"), Secret::new("the-token"));
    (supervisor, rx)
}

fn offering(data: serde_json::Value) -> String {
    json!({ "result": "ok", "data": data }).to_string()
}

#[tokio::test]
async fn the_broker_is_asked_for_with_the_token_and_read() {
    let body = offering(json!({
        "host": "core-mosquitto", "port": 1883, "ssl": false,
        "username": "addon", "password": "secret", "protocol": "3.1.1",
    }));
    let (supervisor, mut heads) = fake(200, body).await;
    let endpoint = within(supervisor.mqtt_service())
        .await
        .unwrap()
        .expect("a broker");
    assert_eq!(endpoint.host, "core-mosquitto");
    assert_eq!(endpoint.port, 1883);
    assert!(!endpoint.tls);
    assert_eq!(endpoint.username.as_deref(), Some("addon"));
    assert_eq!(
        endpoint.password.as_ref().map(Secret::expose),
        Some("secret")
    );
    let head = heads.recv().await.unwrap().to_ascii_lowercase();
    assert!(
        head.starts_with("get /services/mqtt http/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.contains("\r\nauthorization: bearer the-token\r\n"),
        "{head}"
    );
}

#[tokio::test]
async fn a_port_may_be_a_string_or_absent_and_empty_credentials_are_none() {
    let cases = [
        (
            json!({ "host": "b", "port": "8883", "ssl": true }),
            8883,
            true,
        ),
        (
            json!({ "host": "b", "username": "", "password": "" }),
            1883,
            false,
        ),
    ];
    for (data, port, tls) in cases {
        let (supervisor, _) = fake(200, offering(data)).await;
        let endpoint = within(supervisor.mqtt_service()).await.unwrap().unwrap();
        assert_eq!((endpoint.port, endpoint.tls), (port, tls));
        assert!(endpoint.username.is_none() && endpoint.password.is_none());
    }
}

#[tokio::test]
async fn an_error_status_is_no_broker_offered() {
    let (mut supervisor, _) = fake(400, json!({ "result": "error" }).to_string()).await;
    assert!(within(supervisor.mqtt_service()).await.unwrap().is_none());
    let error = within(supervisor.resolve()).await.unwrap_err();
    assert_eq!(error.kind(), SupervisorErrorKind::NoneOffered);
}

#[tokio::test]
async fn an_answer_that_will_not_read_is_unparsable() {
    let (supervisor, _) = fake(200, "not json".into()).await;
    let error = within(supervisor.mqtt_service()).await.unwrap_err();
    assert_eq!(error.kind(), SupervisorErrorKind::Unparsable);
    assert!(
        error
            .source()
            .unwrap()
            .downcast_ref::<serde_json::Error>()
            .is_some()
    );
    for data in [
        json!({ "port": 1883 }),
        json!({ "host": "b", "port": 70000 }),
        json!({ "host": "b", "port": "x" }),
    ] {
        let (supervisor, _) = fake(200, offering(data)).await;
        let error = within(supervisor.mqtt_service()).await.unwrap_err();
        assert_eq!(error.kind(), SupervisorErrorKind::Unparsable);
    }
}

#[tokio::test]
async fn a_supervisor_that_does_not_answer_is_unreachable() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let supervisor = Supervisor::new(format!("http://{addr}"), Secret::new("t"));
    let error = within(supervisor.mqtt_service()).await.unwrap_err();
    assert_eq!(error.kind(), SupervisorErrorKind::Unreachable);
    assert!(
        error
            .source()
            .unwrap()
            .downcast_ref::<reqwest::Error>()
            .is_some()
    );
}

#[tokio::test]
async fn a_closure_resolver_can_return_the_supervisors_lookup() {
    let mut broker = Broker::start().await;
    let port = broker.endpoint().port;
    let (mut supervisor, _) =
        fake(200, offering(json!({ "host": "127.0.0.1", "port": port }))).await;
    let asked = Arc::new(AtomicUsize::new(0));
    let resolver = {
        let asked = asked.clone();
        move || {
            asked.fetch_add(1, Ordering::SeqCst);
            supervisor.resolve()
        }
    };
    let mut session = session(resolver);
    expect_connected(&mut session).await;
    assert!(matches!(broker.next().await, Seen::Connected { .. }));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_session_connects_to_the_broker_the_supervisor_names() {
    let mut broker = Broker::start().await;
    let port = broker.endpoint().port;
    let body =
        offering(json!({ "host": "127.0.0.1", "port": port, "username": "u", "password": "p" }));
    let (supervisor, mut heads) = fake(200, body).await;
    let mut session = session(supervisor);
    expect_connected(&mut session).await;
    assert!(matches!(broker.next().await, Seen::Connected { password: Some(p), .. } if p == "p"));
    broker.drop_connections();
    expect_disconnected(&mut session).await;
    expect_connected(&mut session).await;
    heads.recv().await.unwrap();
    heads.recv().await.unwrap();
}
