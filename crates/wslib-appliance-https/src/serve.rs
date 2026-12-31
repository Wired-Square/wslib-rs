//! Listening: TLS on the network, a redirect beside it, and the control socket.
//! The socket's authority is a request extension only `wslib-appliance-core`'s
//! `control` module inserts. The redirect serves no routes, only a 307 to the
//! TLS port. Each network listener has its own connection cap, so neither can
//! spend the descriptors the socket needs. All three drain on one token, the
//! root of every [`Server::shutdown`](crate::Server::shutdown) handle, which is
//! cancelled before the drain.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use wslib_appliance_config::Bootstrap;
use wslib_appliance_core::backend::{
    self, ControlEndpoint, ListenerNotices, Notices, serve_control,
};
use wslib_appliance_core::{ApplianceState, ControlRouter, ListenerAddress, Notice};
use wslib_appliance_store::Store;
use wslib_appliance_types::Role;
use wslib_http_server::{Bounds, Listener, Tls};

use crate::ServeError;

/// The configured port, or the OS's pick for 0 once bound.
#[derive(Debug, Clone)]
pub(crate) struct HttpsPort(Arc<watch::Sender<u16>>);

impl HttpsPort {
    pub(crate) fn new(port: u16) -> Self {
        Self(Arc::new(watch::Sender::new(port)))
    }

    pub(crate) fn current(&self) -> u16 {
        *self.0.borrow()
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn set(&self, port: u16) {
        self.0.send_replace(port);
    }
}

impl backend::Listening for HttpsPort {
    fn https_port(&self) -> watch::Receiver<u16> {
        self.0.subscribe()
    }
}

/// Serve until `stop` and the drain; `root` fires on every return.
pub(crate) async fn run(
    https: Router,
    local: ControlRouter,
    state: &ApplianceState,
    bootstrap: &Bootstrap,
    port: HttpsPort,
    root: CancellationToken,
    stop: impl Future<Output = ()>,
) -> Result<(), ServeError> {
    let _stopped = root.clone().drop_guard();
    let tls = backend::serving_tls(&state.tls);
    let notices = backend::notices(state);

    let address = SocketAddr::new(bootstrap.bind_address, bootstrap.https_port);
    let redirect = bootstrap
        .redirect_port
        .map(|port| SocketAddr::new(bootstrap.bind_address, port));
    let serving = port.0.subscribe();

    #[cfg(unix)]
    if let Some(dir) = bootstrap.socket.parent() {
        std::fs::create_dir_all(dir).map_err(|e| ServeError::SocketFailed {
            path: bootstrap.socket.clone(),
            source: Box::new(e),
        })?;
    }

    // The first listener to fail stops the appliance, rather than leaving it half up.
    let listening = async {
        tokio::try_join!(
            serve_tls(port, address, https, tls, notices.clone(), root.clone()),
            serve_redirect(redirect, serving, notices, root.clone()),
            serve_control(
                local,
                vec![ControlEndpoint::new(&bootstrap.socket, Role::Admin)],
                root.clone()
            ),
        )
        .map(drop)
    };
    backend::until_stop(listening, &root, stop).await
}

/// Records the bound port in `port`.
pub(crate) async fn serve_tls(
    port: HttpsPort,
    address: SocketAddr,
    router: Router,
    tls: Tls,
    notices: Notices,
    stop: CancellationToken,
) -> Result<(), ServeError> {
    let (listener, notices) = listening(address, Bounds::SERVING, &notices).await?;
    port.0.send_replace(listener.local_addr().port());
    wslib_http_server::serve_https(listener, router, tls, stop.cancelled_owned())
        .await
        .map(|served| notices.open_at_grace(served.open_at_grace, Bounds::SERVING.grace))
        .map_err(serving_failed)
}

/// `address` is `None` when the redirect is off: the default, and what
/// `redirect_port = 0` resolves to.
async fn serve_redirect(
    address: Option<SocketAddr>,
    https_port: watch::Receiver<u16>,
    notices: &Notices,
    stop: CancellationToken,
) -> Result<(), ServeError> {
    let Some(address) = address else {
        return Ok(());
    };
    let (listener, notices) = listening(address, Bounds::REDIRECT, notices).await?;
    wslib_http_server::serve_redirect(listener, https_port, stop.cancelled_owned())
        .await
        .map(|served| notices.open_at_grace(served.open_at_grace, Bounds::REDIRECT.grace))
        .map_err(serving_failed)
}

async fn listening(
    address: SocketAddr,
    bounds: Bounds,
    notices: &Notices,
) -> Result<(Listener, ListenerNotices), ServeError> {
    let listener = Listener::bind(address, bounds)
        .await
        .map_err(|source| ServeError::Bind {
            address: address.to_string(),
            source,
        })?;
    let notices = notices.at(ListenerAddress::Tcp(listener.local_addr()));
    notices.listening(None);
    let telling = notices.clone();
    let listener = listener.on_accept_error(move |e| telling.not_accepted(e));
    Ok((listener, notices))
}

/// A port an earlier release's Settings moved the listener to, if not the
/// configured one.
pub(crate) async fn moved_port(store: &Store, configured: u16) -> Option<Notice> {
    let moved = store
        .box_state("https.port")
        .await
        .ok()??
        .parse()
        .ok()
        .filter(|&moved| moved != configured)?;
    Some(Notice::HttpsPortNotMoved { moved, configured })
}

fn serving_failed(error: wslib_http_server::ServeError) -> ServeError {
    ServeError::Serving(Box::new(error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Severity;
    use crate::testing::{Harness, Told};
    use std::net::Ipv4Addr;
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use tempfile::TempDir;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

    #[test]
    fn a_listener_failure_says_only_that_and_keeps_the_servers_error() {
        let failed =
            wslib_http_server::ServeError::Io(std::io::Error::other("the listener closed"));
        let failed = serving_failed(failed);
        assert_eq!(failed.to_string(), "serving failed");
        assert!(matches!(
            std::error::Error::source(&failed)
                .and_then(|e| e.downcast_ref::<wslib_http_server::ServeError>()),
            Some(wslib_http_server::ServeError::Io(_))
        ));
    }

    #[tokio::test]
    async fn connections_closed_at_the_grace_are_told_and_a_clean_drain_is_not() {
        let told = Told::default();
        let app = Harness::new().await;
        let reached = Arc::new(tokio::sync::Notify::new());
        let reaching = reached.clone();
        let held = axum::routing::get(async move || {
            reaching.notify_one();
            std::future::pending::<()>().await
        });
        let port = HttpsPort::new(0);
        let mut bound = port.0.subscribe();
        let stop = CancellationToken::new();
        let serving = tokio::spawn(serve_tls(
            port,
            (Ipv4Addr::LOCALHOST, 0).into(),
            Router::new().route("/", held),
            backend::serving_tls(&app.state().tls),
            told.notices(),
            stop.clone(),
        ));
        let port = *bound.wait_for(|&port| port != 0).await.expect("binds");
        let address = (Ipv4Addr::LOCALHOST, port).into();
        let mut peer = crate::tests::dial_tls(app.dir(), address, None).await;
        peer.write_all(b"GET / HTTP/1.1\r\nhost: box\r\n\r\n")
            .await
            .expect("writes");
        peer.flush().await.expect("writes");
        reached.notified().await;
        // The grace then passes as soon as nothing else is left to run.
        tokio::time::pause();
        stop.cancel();
        serving.await.expect("joins").expect("serves");
        let listener = ListenerAddress::Tcp(address);
        let clean = told.notices().at(listener.clone());
        clean.open_at_grace(0, Bounds::SERVING.grace);

        let told = told.take();
        let [
            Notice::Listening {
                listener: bound, ..
            },
            notice @ Notice::OpenAtGrace {
                listener: at,
                connections: 1,
                grace,
            },
        ] = &told[..]
        else {
            panic!("{told:?}");
        };
        assert_eq!((bound, at), (&listener, &listener));
        assert_eq!(*grace, Bounds::SERVING.grace);
        assert_eq!(notice.severity(), Severity::Warning);
    }

    #[tokio::test]
    async fn the_redirect_is_told_with_its_bound_port_and_a_port_taken_is_not() {
        let told = Told::default();
        let redirect = async |port: u16| {
            let stop = CancellationToken::new();
            stop.cancel();
            let address = Some((Ipv4Addr::LOCALHOST, port).into());
            let https = HttpsPort::new(8443).0.subscribe();
            let served = serve_redirect(address, https, &told.notices(), stop).await;
            (served, told.take())
        };
        let (served, bound) = redirect(0).await;
        served.expect("serves");
        assert!(
            matches!(
                &bound[..],
                [Notice::Listening {
                    listener: ListenerAddress::Tcp(address),
                    access: None,
                    ceiling: None,
                }] if address.port() != 0
            ),
            "{bound:?}"
        );

        let holder = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("binds");
        let taken = holder.local_addr().expect("an address").port();
        let (served, told) = redirect(taken).await;
        assert!(matches!(served, Err(ServeError::Bind { .. })), "{served:?}");
        assert!(told.is_empty(), "{told:?}");
    }

    /// Its control socket's parent is a file (on Windows, not a pipe name).
    fn unbindable_bootstrap(dir: &Path) -> Bootstrap {
        let blocked = dir.join("not-a-directory");
        std::fs::write(&blocked, "").expect("write");
        bootstrap(dir, blocked.join("control.sock"))
    }

    /// Loopback on ports the OS picks.
    fn bootstrap(dir: &Path, socket: PathBuf) -> Bootstrap {
        let config = dir.join("config.toml");
        std::fs::write(&config, "").expect("write");
        let pair = wslib_appliance_config::Tls::default_in(dir);
        wslib_appliance_config::Resolver::new("test", "APPLIANCE_HTTPS_TEST_ONLY")
            .serving(&wslib_appliance_config::ServingArgs {
                bind_address: Some(Ipv4Addr::LOCALHOST.into()),
                https_port: Some(0),
                redirect_port: Some(0),
                tls_cert: Some(pair.cert),
                tls_key: Some(pair.key),
            })
            .resolve(&wslib_appliance_config::ApplianceArgs {
                config: Some(config),
                db: Some(dir.join("db")),
                socket: Some(socket),
                ..Default::default()
            })
            .0
            .expect("resolves")
    }

    /// Kind, flags, payload.
    async fn frame(peer: &mut (impl AsyncRead + Unpin)) -> (u8, u8, Vec<u8>) {
        let mut head = [0u8; 9];
        peer.read_exact(&mut head).await.expect("a frame header");
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let mut payload = vec![0u8; length];
        peer.read_exact(&mut payload)
            .await
            .expect("a frame payload");
        (head[3], head[4], payload)
    }

    /// A connection to [`serve_tls`] that has negotiated h2.
    async fn production_h2(dir: &Path) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        crate::install_test_provider();
        let tls = backend::minted_in(dir).await;
        let port = HttpsPort::new(0);
        let mut bound = port.0.subscribe();
        tokio::spawn(serve_tls(
            port,
            (Ipv4Addr::LOCALHOST, 0).into(),
            Router::new(),
            backend::serving_tls(&tls),
            Told::default().notices(),
            CancellationToken::new(),
        ));
        let port = *bound.wait_for(|&port| port != 0).await.expect("binds");
        crate::tests::dial_tls(dir, (Ipv4Addr::LOCALHOST, port).into(), Some(b"h2")).await
    }

    /// The production wiring negotiates h2 and answers over it.
    #[tokio::test]
    async fn the_tls_listener_announces_its_stream_cap_and_answers() {
        const WSLIB_HTTP_SERVER_H2_STREAMS: u32 = 32;
        const HEADERS: u8 = 0x1;
        const END_STREAM_AND_HEADERS: u8 = 0x5;
        const SETTINGS: u8 = 0x4;
        const MAX_CONCURRENT_STREAMS: u16 = 0x3;
        // HPACK's static table: `:method GET`, `:scheme https`, `:path /`, then
        // `:authority` by index with a literal `box`.
        const GET_ROOT: [u8; 8] = [0x82, 0x87, 0x84, 0x01, 3, b'b', b'o', b'x'];
        const STATUS_404: u8 = 0x8d;

        let dir = TempDir::new().expect("a directory");
        let mut peer = production_h2(dir.path()).await;
        peer.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .expect("the h2 preface");
        peer.write_all(&[0, 0, 0, SETTINGS, 0, 0, 0, 0, 0])
            .await
            .expect("an empty SETTINGS");

        let announced = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (kind, _, payload) = frame(&mut peer).await;
                let found = (kind == SETTINGS)
                    .then(|| {
                        payload.as_chunks::<6>().0.iter().find(|setting| {
                            u16::from_be_bytes([setting[0], setting[1]]) == MAX_CONCURRENT_STREAMS
                        })
                    })
                    .flatten();
                if let Some(setting) = found {
                    break u32::from_be_bytes([setting[2], setting[3], setting[4], setting[5]]);
                }
            }
        })
        .await
        .expect("the server announces its settings");

        assert_eq!(announced, WSLIB_HTTP_SERVER_H2_STREAMS);

        let length = u8::try_from(GET_ROOT.len()).expect("a short block");
        peer.write_all(&[0, 0, length, HEADERS, END_STREAM_AND_HEADERS, 0, 0, 0, 1])
            .await
            .expect("a request's headers");
        peer.write_all(&GET_ROOT).await.expect("the header block");

        let answered = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (kind, _, payload) = frame(&mut peer).await;
                if kind == HEADERS {
                    break payload;
                }
            }
        })
        .await
        .expect("the connection is still alive to answer a request");

        assert_eq!(answered.first(), Some(&STATUS_404), "{answered:?}");
    }

    /// A start that fails takes every consumer task with it, without anything
    /// having to remember to cancel on the error path.
    #[tokio::test]
    async fn an_error_exit_from_serving_fires_the_handle_too() {
        let app = Harness::new().await;
        let bootstrap = unbindable_bootstrap(app.dir());

        let stop = CancellationToken::new();
        let consumer = stop.child_token();
        let outcome = run(
            Router::new(),
            ControlRouter::empty(),
            app.state(),
            &bootstrap,
            HttpsPort::new(bootstrap.https_port),
            stop,
            std::future::pending(),
        )
        .await;

        assert!(outcome.is_err(), "{outcome:?}");
        assert!(consumer.is_cancelled());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serving_is_ready_once_listening_and_ends_ok_at_the_stop() {
        let dir = TempDir::new().expect("a directory");
        let socket = dir.path().join("control.sock");
        let bootstrap = bootstrap(dir.path(), socket.clone());
        let store = Store::open_in_memory(None).await.expect("store");
        store.set_box_state("https.port", "9443").await.unwrap();
        let branding = wslib_appliance_types::Branding::unbranded();
        let told = crate::testing::Told::default();
        let server =
            crate::Server::new(store, branding, "0.0.0", crate::logs(&[]), told.callback());
        let (stop, manager) = wslib_service::testing::stop();
        let serving = tokio::spawn(async move { server.serve(&bootstrap, stop).await });
        tokio::time::timeout(crate::tests::WITHIN, manager.ready())
            .await
            .expect("ready once listening");
        tokio::net::UnixStream::connect(&socket)
            .await
            .expect("the control socket listens by the time it is ready");
        let told = told.take();
        assert!(
            told.iter()
                .any(|notice| matches!(notice, crate::Notice::PairMinted { .. })),
            "a pair made before the server is built is told too: {told:?}"
        );
        let listening = told.iter().filter_map(|notice| match notice {
            Notice::Listening {
                listener, ceiling, ..
            } => Some((listener, *ceiling)),
            _ => None,
        });
        assert!(
            matches!(
                &listening.collect::<Vec<_>>()[..],
                [
                    (ListenerAddress::Tcp(https), None),
                    (ListenerAddress::Local(control), Some(Role::Admin)),
                ] if https.port() != 0 && *control == socket
            ),
            "{told:?}"
        );
        let moved = told.iter().find(|notice| {
            matches!(
                notice,
                Notice::HttpsPortNotMoved {
                    moved: 9443,
                    configured: 0
                }
            )
        });
        assert_eq!(moved.expect("told").severity(), Severity::Warning);

        manager.stop();
        let served = tokio::time::timeout(crate::tests::WITHIN, serving)
            .await
            .expect("drained in time")
            .expect("joined");
        assert!(served.is_ok(), "{served:?}");
    }

    #[tokio::test]
    async fn a_port_moved_from_settings_is_reported_only_when_it_differs() {
        let store = Store::open_in_memory(None).await.expect("store");
        assert!(moved_port(&store, 8443).await.is_none());
        store
            .set_box_state("https.port", "8443")
            .await
            .expect("set");
        assert!(moved_port(&store, 8443).await.is_none());
        store
            .set_box_state("https.port", "9443")
            .await
            .expect("set");
        let moved = moved_port(&store, 8443).await;
        assert!(
            matches!(
                moved,
                Some(Notice::HttpsPortNotMoved {
                    moved: 9443,
                    configured: 8443
                })
            ),
            "{moved:?}"
        );
    }
}
