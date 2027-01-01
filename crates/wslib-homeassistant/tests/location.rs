use std::error::Error as StdError;
use std::io::Write;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use wslib_homeassistant::location::{
    BadReply, Error, HomeAssistant, HomeAssistantBuilder, InvalidSettings, Location,
};
use wslib_homeassistant::testing::Config;
use wslib_tls::testing::Authority;

const TOKEN: &str = "the-token";

type Heard = Arc<Mutex<Vec<String>>>;

/// Sends `reply` to every request on loopback, and leaves the connection open
/// unless `reply` closes it.
async fn serve(reply: Vec<u8>, tls: Option<TlsAcceptor>) -> (SocketAddr, Heard) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let heard = Heard::default();
    let record = heard.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let (tls, record, reply) = (tls.clone(), record.clone(), reply.clone());
            tokio::spawn(async move {
                match tls {
                    Some(tls) => answer(tls.accept(socket).await.unwrap(), &record, &reply).await,
                    None => answer(socket, &record, &reply).await,
                }
            });
        }
    });
    (address, heard)
}

async fn answer(mut stream: impl AsyncRead + AsyncWrite + Unpin, heard: &Heard, reply: &[u8]) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(stream.read_u8().await.unwrap());
    }
    heard
        .lock()
        .unwrap()
        .push(String::from_utf8(request).unwrap());
    let _ = stream.write_all(reply).await;
    if !String::from_utf8_lossy(reply).contains("Connection: close") {
        std::future::pending::<()>().await;
    }
    let _ = stream.shutdown().await;
}

fn reply(status: &str, headers: &str, body: impl AsRef<[u8]>) -> Vec<u8> {
    let body = body.as_ref();
    let length = body.len();
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n{headers}\r\n"
    );
    [head.as_bytes(), body].concat()
}

fn ok(body: impl AsRef<[u8]>) -> Vec<u8> {
    reply("200 OK", "", body)
}

fn at(base_url: &str) -> HomeAssistantBuilder {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    HomeAssistant::builder(base_url, TOKEN.into())
}

async fn ask(builder: HomeAssistantBuilder) -> Result<Location, Error> {
    builder.build().unwrap().location().await
}

/// What `reply` makes of a read, checked to tell nothing of the token or the reply.
async fn failure(reply: Vec<u8>) -> Error {
    let (address, heard) = serve(reply, None).await;
    let builder = at(&format!("http://{address}/a-key")).timeout(Duration::from_millis(500));
    let error = ask(builder).await.unwrap_err();
    assert_eq!(heard.lock().unwrap().len(), 1, "one request and no retry");
    assert_tells_nothing(&error);
    error
}

fn assert_tells_nothing(error: &Error) {
    let mut link = Some(error as &dyn StdError);
    while let Some(error) = link {
        for text in [error.to_string(), format!("{error:?}")] {
            for word in [TOKEN, "a-key", "Hidden"] {
                assert!(!text.contains(word), "{word} in {text}");
            }
        }
        link = error.source();
    }
}

fn perth() -> Config {
    Config::new()
        .coordinates(-31.95, 115.86)
        .time_zone("Australia/Perth")
        .country("AU")
}

#[tokio::test]
async fn a_plain_home_assistant_and_the_supervisors_proxy_are_asked_with_the_token() {
    for (base, path) in [
        ("", "/api/config"),
        ("/", "/api/config"),
        ("/core", "/core/api/config"),
    ] {
        let (address, heard) = serve(ok(perth().json()), None).await;
        let location = ask(at(&format!("http://{address}{base}"))).await.unwrap();
        let coordinates = location.coordinates.unwrap();
        assert_eq!(
            (coordinates.latitude, coordinates.longitude),
            (-31.95, 115.86)
        );
        assert_eq!(location.time_zone.as_deref(), Some("Australia/Perth"));
        assert_eq!(location.country.as_deref(), Some("AU"));

        let request = heard.lock().unwrap()[0].to_lowercase();
        let first = format!("get {path} http/1.1\r\n");
        assert!(request.starts_with(&first), "{request}");
        assert!(
            request.contains("\r\nauthorization: bearer the-token\r\n"),
            "{request}"
        );
    }
}

#[test]
fn a_proxy_in_the_environment_never_sees_an_http_request() {
    let again = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "a_plain_home_assistant_and_the_supervisors_proxy_are_asked_with_the_token",
        ])
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("http_proxy", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&again.stdout);
    assert!(
        again.status.success() && printed.contains("1 passed"),
        "{printed}"
    );
}

#[tokio::test]
async fn the_apps_own_proxy_is_dropped_for_http() {
    let (proxy, overheard) = serve(ok("{}"), None).await;
    let (address, heard) = serve(ok("{}"), None).await;
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{proxy}")).unwrap())
        .https_only(true);
    ask(at(&format!("http://{address}")).client(client))
        .await
        .unwrap();
    assert_eq!(heard.lock().unwrap().len(), 1);
    assert!(overheard.lock().unwrap().is_empty());
}

#[tokio::test]
async fn https_is_checked_against_the_apps_own_roots() {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let authority = Authority::new(provider.clone(), "Test CA");
    let pair = authority.sign(&["ha.example"]);
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(pair.chain, pair.key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let (address, heard) = serve(ok(perth().json()), Some(acceptor)).await;
    let base = format!("https://ha.example:{}", address.port());
    let root = reqwest::Certificate::from_der(&authority.certificate).unwrap();
    let client = || {
        reqwest::Client::builder()
            .no_proxy()
            .resolve("ha.example", address)
    };

    let trusted = ask(at(&base).client(client().tls_certs_only([root]))).await;
    assert_eq!(trusted.unwrap(), perth().location());
    assert!(heard.lock().unwrap()[0].contains("Bearer the-token"));

    let untrusted = ask(at(&base).client(client().tls_certs_only([])))
        .await
        .unwrap_err();
    assert!(matches!(untrusted, Error::NoAnswer(_)), "{untrusted:?}");
    assert_tells_nothing(&untrusted);
}

#[tokio::test]
async fn coordinates_come_together_or_not_at_all_and_cost_nothing_else() {
    for (latitude, longitude, set) in [
        ("-90", "180", true),
        ("90.0", "-180.0", true),
        ("0", "8.5", true),
        ("45.8", "0", true),
        ("0", "0", false),
        ("0.0", "-0.0", false),
        ("90.1", "8.5", false),
        ("45.8", "-180.1", false),
        ("null", "8.5", false),
        ("45.8", "null", false),
        ("\"45.8\"", "8.5", false),
        ("45.8", "[8.5]", false),
    ] {
        let body = format!(
            r#"{{"latitude": {latitude}, "longitude": {longitude}, "time_zone": "Europe/Zurich", "country": "CH"}}"#
        );
        let (address, _) = serve(ok(body), None).await;
        let location = ask(at(&format!("http://{address}"))).await.unwrap();
        assert_eq!(
            location.coordinates.is_some(),
            set,
            "{latitude}, {longitude}"
        );
        assert_eq!(location.time_zone.as_deref(), Some("Europe/Zurich"));
        assert_eq!(location.country.as_deref(), Some("CH"));
    }
    let (address, _) = serve(ok(r#"{"latitude": 45.8}"#), None).await;
    let location = ask(at(&format!("http://{address}"))).await.unwrap();
    assert_eq!(location.coordinates, None);
}

#[test]
fn a_time_zone_or_country_that_does_not_read_is_absent_alone() {
    let long = "a".repeat(65);
    for odd in ["", " ", "Not A Zone", "Zone\n", "<b>", "é", &long] {
        let location = perth().time_zone(odd).location();
        let expected = (odd == "Zone\n").then_some("Zone");
        assert_eq!(location.time_zone.as_deref(), expected, "{odd:?}");
        assert!(location.coordinates.is_some() && location.country.is_some());
    }
    for odd in ["", "  ", "A", "AUS", "A1", "é"] {
        let location = perth().country(odd).location();
        assert_eq!(location.country, None, "{odd:?}");
        assert!(location.coordinates.is_some() && location.time_zone.is_some());
    }
    for name in ["Etc/GMT+8", "America/Argentina/ComodRivadavia", "UTC"] {
        assert_eq!(
            perth().time_zone(name).location().time_zone.as_deref(),
            Some(name)
        );
    }
    assert_eq!(
        perth().country(" au ").location().country.as_deref(),
        Some("AU")
    );
}

#[tokio::test]
async fn a_status_other_than_200_is_told_apart() {
    for status in [401, 403] {
        let error = failure(reply(&format!("{status} No"), "", "Hidden")).await;
        assert!(matches!(error, Error::Unauthorised { status: s } if s == status));
    }
    for status in [502, 503, 504] {
        let error = failure(reply(&format!("{status} No"), "", "Hidden")).await;
        assert!(matches!(error, Error::Unavailable { status: s } if s == status));
    }
    for status in [204, 400, 404, 500] {
        let error = failure(reply(&format!("{status} No"), "", "")).await;
        assert!(matches!(error, Error::Refused { status: s } if s == status));
    }
}

#[tokio::test]
async fn a_redirect_is_not_followed_even_if_the_apps_client_would() {
    let (elsewhere, reached) = serve(ok("{}"), None).await;
    for status in [301, 302, 303, 307, 308] {
        let headers = format!("Location: http://{elsewhere}/Hidden\r\n");
        let moved = reply(&format!("{status} Moved"), &headers, "");
        let (address, _) = serve(moved, None).await;
        let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::limited(5));
        let error = ask(at(&format!("http://{address}")).client(client))
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Redirected { status: s } if s == status));
        assert_tells_nothing(&error);
    }
    assert!(reached.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_bad_reply_says_what_was_wrong_and_quotes_none_of_it() {
    for body in ["Hidden", r#"{"location_name": "Hidden"#, ""] {
        let error = failure(ok(body)).await;
        assert!(matches!(error, Error::BadReply(BadReply::NotJson(_))));
    }
    for body in [r#"["Hidden"]"#, r#""Hidden""#, "null"] {
        let error = failure(ok(body)).await;
        assert!(matches!(error, Error::BadReply(BadReply::NotAnObject)));
    }
}

#[tokio::test]
async fn a_reply_is_capped_as_sent_and_once_decompressed() {
    let mut body = b"{}".to_vec();
    body.resize(1 << 20, b' ');
    let (address, _) = serve(ok(&body), None).await;
    ask(at(&format!("http://{address}"))).await.unwrap();

    body.push(b' ');
    let large = failure(ok(&body)).await;
    assert!(matches!(large, Error::TooLarge { limit: 1_048_576 }));

    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gzip.write_all(&body).unwrap();
    let small = gzip.finish().unwrap();
    assert!(small.len() < 10_000);
    let bomb = failure(reply("200 OK", "Content-Encoding: gzip\r\n", small)).await;
    assert!(matches!(bomb, Error::TooLarge { limit: 1_048_576 }));
}

#[tokio::test]
async fn a_connection_that_fails_or_breaks_is_no_answer() {
    let broken =
        failure(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\nConnection: close\r\n\r\n{".to_vec())
            .await;
    assert!(matches!(broken, Error::NoAnswer(_)), "{broken:?}");

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    let refused = ask(at(&format!("http://{address}/a-key")))
        .await
        .unwrap_err();
    assert_tells_nothing(&refused);
    let cause = refused.source().unwrap();
    assert!(cause.downcast_ref::<reqwest::Error>().unwrap().is_connect());
}

#[tokio::test]
async fn one_that_never_answers_or_never_finishes_times_out() {
    for reply in ["", "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n{"] {
        let error = failure(reply.into()).await;
        assert!(matches!(error, Error::TimedOut(_)), "{error:?}");
    }
}

#[test]
fn a_token_no_header_can_carry_is_refused_before_anything_is_sent() {
    for token in ["", " ", "the-token\n", "the-token\r\nX: y"] {
        let error = HomeAssistant::builder("http://127.0.0.1", token.into())
            .build()
            .unwrap_err();
        assert!(
            matches!(error, Error::InvalidSettings(InvalidSettings::Token)),
            "{error:?}"
        );
        assert_tells_nothing(&error);
    }
}

#[test]
fn debug_shows_neither_the_token_nor_the_coordinates() {
    let builder = at("http://ha.example/a-key");
    assert_eq!(format!("{builder:?}"), "HomeAssistantBuilder { .. }");
    assert_eq!(
        format!("{:?}", builder.build().unwrap()),
        r#"HomeAssistant { host: Some("ha.example"), .. }"#
    );
    assert_eq!(
        format!("{:?}", perth().location()),
        r#"Location { coordinates: Some(Coordinates { .. }), time_zone: Some("Australia/Perth"), country: Some("AU") }"#
    );
}

#[test]
fn a_home_assistant_nobody_has_set_up_has_no_place_or_country() {
    let location = Config::new().location();
    assert_eq!((location.coordinates, location.country), (None, None));
    assert_eq!(location.time_zone.as_deref(), Some("UTC"));
}
