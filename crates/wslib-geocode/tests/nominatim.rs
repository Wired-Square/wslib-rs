//! Each test's service has a host name of its own, so no two tests share turns.

use std::error::Error as StdError;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use wslib_geocode::{
    BadReply, Candidate, Error, Geocoder, InvalidInput, Nominatim, NominatimBuilder, Precision,
    Query,
};
use wslib_tls::testing::Authority;

const SECRET: &str = "12 Hidden Lane";

struct Service {
    host: String,
    builder: NominatimBuilder,
    heard: Arc<Mutex<Vec<String>>>,
}

impl Service {
    /// A TLS service called `name`.example that sends `reply` to every request,
    /// and leaves the connection open unless `reply` closes it.
    async fn start(name: &str, reply: Vec<u8>) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let host = format!("{name}.example");
        let authority = Authority::new(provider.clone(), "Test CA");
        let pair = authority.sign(&[&host]);
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(pair.chain, pair.key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let heard = Arc::new(Mutex::new(Vec::new()));
        let record = heard.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let (acceptor, record, reply) = (acceptor.clone(), record.clone(), reply.clone());
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(socket).await else {
                        return;
                    };
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        request.push(stream.read_u8().await.unwrap());
                    }
                    record
                        .lock()
                        .unwrap()
                        .push(String::from_utf8(request).unwrap());
                    let _ = stream.write_all(&reply).await;
                    if !String::from_utf8_lossy(&reply).contains("Connection: close") {
                        std::future::pending::<()>().await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        let root = reqwest::Certificate::from_der(&authority.certificate).unwrap();
        let client = reqwest::Client::builder()
            .tls_certs_only([root])
            .no_proxy()
            .resolve(&host, address)
            .user_agent("replaced")
            .redirect(reqwest::redirect::Policy::limited(5));
        Self {
            builder: Nominatim::builder("my-app", "1.2.3")
                .base_url(&format!("https://{host}:{}/osm/", address.port()))
                .client(client),
            host,
            heard,
        }
    }

    async fn ask(self, query: &Query) -> (Result<Vec<Candidate>, Error>, Vec<String>) {
        let answer = self.builder.build().unwrap().geocode(query).await;
        (answer, self.heard.lock().unwrap().clone())
    }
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

fn secret() -> Query {
    Query::new(SECRET).unwrap()
}

/// What `reply` makes of a lookup, checked to tell nothing of the query.
async fn failure(name: &str, reply: Vec<u8>) -> Error {
    let (answer, heard) = Service::start(name, reply).await.ask(&secret()).await;
    assert_eq!(heard.len(), 1, "one request and no retry");
    let error = answer.unwrap_err();
    assert_tells_nothing(&error);
    error
}

fn assert_tells_nothing(error: &Error) {
    let mut link = Some(error as &dyn StdError);
    while let Some(error) = link {
        for text in [
            error.to_string(),
            format!("{error:?}"),
            format!("{error:#?}"),
        ] {
            for word in ["Hidden", "Lane", "q=", "osm/search"] {
                assert!(!text.contains(word), "{word} in {text}");
            }
        }
        link = error.source();
    }
}

const FOUND: &str = r#"{
  "type": "FeatureCollection",
  "geocoding": {"version": "0.1.0", "attribution": "Data", "licence": "ODbL", "query": "x"},
  "features": [
    {"type": "Feature",
     "properties": {"geocoding": {"place_id": 1, "osm_type": "way", "type": "house",
       "label": "1, High Street,\n Fremantle", "name": "", "admin": {"level4": "Western Australia"}}},
     "geometry": {"type": "Point", "coordinates": [115.7439, -32.0541]}},
    {"type": "Feature",
     "properties": {"geocoding": {"type": "planet"}},
     "geometry": {"type": "Point", "coordinates": [0, 1]}},
    {"type": "Feature", "properties": {}, "geometry": null}
  ]
}"#;

#[tokio::test]
async fn a_lookup_sends_the_whole_query_and_reads_the_places_up_to_its_limit() {
    let query = Query::new("Café & Söhne, 1/2 #3 + é=?")
        .unwrap()
        .with_language("en-AU")
        .unwrap()
        .with_country("AU")
        .unwrap()
        .with_limit(2)
        .unwrap();
    let (answer, heard) = Service::start("found", ok(FOUND)).await.ask(&query).await;
    let place = |latitude, longitude, label, precision| {
        Candidate::new(latitude, longitude, label, precision).unwrap()
    };
    let expected = [
        place(
            -32.0541,
            115.7439,
            "1, High Street, Fremantle",
            Precision::House,
        ),
        place(1.0, 0.0, "", Precision::Unknown),
    ];
    assert!(answer.unwrap() == expected);

    let request = heard[0].to_lowercase();
    assert!(
        request.starts_with(
            "get /osm/search?q=caf%c3%a9+%26+s%c3%b6hne%2c+1%2f2+%233+%2b+%c3%a9%3d%3f\
             &format=geocodejson&addressdetails=1&limit=2&accept-language=en-au&countrycodes=au \
             http/1.1\r\n"
        ),
        "{request}"
    );
    assert!(
        request.contains("\r\nuser-agent: my-app/1.2.3\r\n"),
        "{request}"
    );
    assert!(!request.contains("email"), "{request}");
}

#[tokio::test]
async fn no_match_is_an_empty_list() {
    let service = Service::start("nothing", ok(r#"{"features": []}"#)).await;
    let (answer, heard) = service.ask(&secret()).await;
    assert!(answer.unwrap().is_empty());
    assert!(
        heard[0].contains("&limit=5 "),
        "no language or country unasked"
    );
}

#[tokio::test]
async fn a_status_other_than_200_is_told_apart() {
    let refused = failure("refused", reply("403 Forbidden", "", SECRET)).await;
    assert!(matches!(refused, Error::Refused { status: 403 }));

    let headers = "Retry-After: 90\r\n";
    let limited = failure("limited", reply("429 Slow Down", headers, SECRET)).await;
    let wait = Some(Duration::from_secs(90));
    assert!(matches!(limited, Error::TooManyRequests { retry_after } if retry_after == wait));
}

#[tokio::test]
async fn a_redirect_is_not_followed_even_if_the_apps_client_would() {
    let headers = "Location: /osm/search?q=12+Hidden+Lane\r\n";
    let redirected = failure("redirected", reply("302 Found", headers, "")).await;
    assert!(matches!(redirected, Error::Redirected { status: 302 }));
}

#[tokio::test]
async fn a_bad_reply_says_what_was_wrong_and_quotes_none_of_it() {
    for (name, body) in [
        ("text", SECRET.to_owned()),
        ("cut", format!(r#"{{"geocoding": {{"query": "{SECRET}""#)),
    ] {
        let error = failure(name, ok(body)).await;
        assert!(
            matches!(error, Error::BadReply(BadReply::NotJson(_))),
            "{error:?}"
        );
    }
    for (name, body) in [
        ("object", format!(r#"{{"error": "{SECRET}"}}"#)),
        ("string", format!(r#"{{"features": "{SECRET}"}}"#)),
        ("list", format!(r#"["{SECRET}"]"#)),
    ] {
        let error = failure(name, ok(body)).await;
        assert!(
            matches!(error, Error::BadReply(BadReply::NoFeatures)),
            "{error:?}"
        );
    }
    for (name, coordinates) in [
        ("words", format!(r#"["{SECRET}", 1]"#)),
        ("short", "[1]".to_owned()),
        ("line", "[[1, 2], [3, 4]]".to_owned()),
        ("off-earth", "[1, 91]".to_owned()),
    ] {
        let body = format!(r#"{{"features": [{{"geometry": {{"coordinates": {coordinates}}}}}]}}"#);
        let error = failure(name, ok(body)).await;
        assert!(
            matches!(error, Error::BadReply(BadReply::NoPoint)),
            "{error:?}"
        );
    }
}

#[tokio::test]
async fn a_reply_is_capped_as_sent_and_once_decompressed() {
    let mut body = br#"{"features": []}"#.to_vec();
    body.resize(1 << 20, b' ');
    let service = Service::start("full", ok(&body)).await;
    assert!(service.ask(&secret()).await.0.unwrap().is_empty());

    body.push(b' ');
    let large = failure("large", ok(&body)).await;
    assert!(matches!(large, Error::TooLarge { limit: 1_048_576 }));

    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gzip.write_all(&body).unwrap();
    let small = gzip.finish().unwrap();
    assert!(small.len() < 10_000);
    let bomb = failure("bomb", reply("200 OK", "Content-Encoding: gzip\r\n", small)).await;
    assert!(matches!(bomb, Error::TooLarge { limit: 1_048_576 }));
}

#[tokio::test]
async fn a_connection_that_fails_or_breaks_is_no_answer() {
    let broken = failure(
        "broken",
        b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\nConnection: close\r\n\r\n{".to_vec(),
    )
    .await;
    assert!(matches!(broken, Error::NoAnswer(_)), "{broken:?}");

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    let service = Service::start("closed", ok("")).await;
    let refused = service
        .builder
        .base_url(&format!("https://{address}"))
        .build()
        .unwrap()
        .geocode(&secret())
        .await
        .unwrap_err();
    assert_tells_nothing(&refused);
    let Error::NoAnswer(cause) = refused else {
        panic!("{refused:?}");
    };
    assert!(cause.downcast_ref::<reqwest::Error>().unwrap().is_connect());
}

#[tokio::test]
async fn a_service_that_never_answers_or_never_finishes_times_out() {
    for (name, reply) in [
        ("silent", ""),
        ("stalled", "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n{"),
    ] {
        let mut service = Service::start(name, reply.into()).await;
        service.builder = service.builder.timeout(Duration::from_millis(300));
        let (answer, _) = service.ask(&secret()).await;
        let error = answer.unwrap_err();
        assert_tells_nothing(&error);
        assert!(matches!(error, Error::TimedOut(_)), "{error:?}");
    }
}

#[tokio::test]
async fn two_instances_for_one_host_take_turns_and_an_impatient_one_is_busy() {
    let service = Service::start("shared", ok(r#"{"features": []}"#)).await;
    let first = service.builder.build().unwrap();
    let elsewhere = format!("https://{}:1/other", service.host.to_uppercase());
    let second = Nominatim::builder("my-app", "1.2.3")
        .base_url(&elsewhere)
        .timeout(Duration::from_millis(50))
        .build()
        .unwrap();
    let began = Instant::now();
    first.geocode(&secret()).await.unwrap();
    // Port 1 is never reached: the turn is refused first.
    let busy = second.geocode(&secret()).await.unwrap_err();
    if began.elapsed() < Duration::from_secs(1) {
        assert!(matches!(busy, Error::Busy), "{busy:?}");
        assert_tells_nothing(&busy);
    }
    first.geocode(&secret()).await.unwrap();
    assert!(began.elapsed() >= Duration::from_secs(1));
    assert_eq!(service.heard.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn settings_are_checked_before_anything_is_sent() {
    let build = |name: &str, version: &str, base: &str| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        Nominatim::builder(name, version).base_url(base).build()
    };
    for (name, version) in [
        ("", "1"),
        ("my-app", ""),
        ("my app", "1"),
        ("my-app", "1\r\nX: y"),
    ] {
        assert!(matches!(
            build(name, version, Nominatim::PUBLIC_URL),
            Err(Error::InvalidInput(InvalidInput::Application))
        ));
    }
    let error = build("my-app", "1", "http://127.0.0.1").unwrap_err();
    assert!(matches!(
        error,
        Error::InvalidInput(InvalidInput::BaseUrlNotHttps)
    ));
    assert!(error.source().unwrap().is::<InvalidInput>());

    let public = build("my-app", "1", "https://maps.example/a-key").unwrap();
    assert_eq!(
        format!("{public:?}"),
        r#"Nominatim { host: Some("maps.example"), .. }"#
    );
    assert_eq!(
        public.attribution().link,
        "https://www.openstreetmap.org/copyright"
    );
}
