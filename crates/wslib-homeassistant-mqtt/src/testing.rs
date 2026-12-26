//! A loopback broker that records what its clients connect as, publish and subscribe to,
//! and can send them a command or drop them.

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::BytesMut;
use rumqttc::mqttbytes::Error as CodecError;
use rumqttc::{
    ConnAck, ConnectReturnCode, Packet, PubAck, Publish, QoS, SubAck, SubscribeReasonCode, UnsubAck,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::Endpoint;

const DEADLINE: Duration = Duration::from_secs(10);

/// A message as the broker saw it.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    pub topic: String,
    pub payload: Vec<u8>,
    pub retained: bool,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("topic", &self.topic)
            .field("payload", &String::from_utf8_lossy(&self.payload))
            .field("retained", &self.retained)
            .finish()
    }
}

impl Message {
    pub fn text(&self) -> &str {
        std::str::from_utf8(&self.payload).expect("a UTF-8 payload")
    }
}

/// What a client did, in the order the broker read it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Seen {
    Connected {
        client_id: String,
        username: Option<String>,
        password: Option<String>,
        will: Option<Message>,
    },
    Published(Message),
    Subscribed(Vec<String>),
    Unsubscribed(Vec<String>),
    /// A clean DISCONNECT, after which the broker closes the connection.
    Disconnected,
}

enum Control {
    Send(Message),
    Drop,
}

type Connections = Arc<Mutex<Vec<mpsc::UnboundedSender<Control>>>>;

/// An MQTT 3.1.1 broker on `127.0.0.1`, answering every client, until it is dropped.
pub struct Broker {
    addr: SocketAddr,
    tls: bool,
    seen: mpsc::UnboundedReceiver<Seen>,
    connections: Connections,
    accepting: tokio::task::JoinHandle<()>,
    #[cfg(feature = "tls")]
    outbound: Option<Arc<wslib_tls::Outbound>>,
}

impl Broker {
    pub async fn start() -> Self {
        Self::listen(None, ConnectReturnCode::Success).await
    }

    /// A broker that records each CONNECT and refuses it with "bad user name or password".
    pub async fn start_refusing() -> Self {
        Self::listen(None, ConnectReturnCode::BadUserNamePassword).await
    }

    /// A broker on TLS, presenting a certificate for `127.0.0.1` from a test authority that
    /// [`outbound`](Self::outbound) trusts.
    #[cfg(feature = "tls")]
    pub async fn start_tls(provider: Arc<rustls::crypto::CryptoProvider>) -> Self {
        use rumqttc::tokio_rustls::TlsAcceptor;
        use rustls::ServerConfig;

        let authority = wslib_tls::testing::Authority::new(provider.clone(), "MQTT test authority");
        let pair = authority.sign(&["127.0.0.1"]);
        let config = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("TLS 1.2 or 1.3")
            .with_no_client_auth()
            .with_single_cert(pair.chain, pair.key)
            .expect("a pair");
        let mut trust = wslib_tls::Trust::default();
        trust.anchor(&authority.certificate).expect("an authority");
        let outbound = wslib_tls::Outbound::new(provider, trust).expect("a TLS client");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let mut broker = Self::listen(Some(acceptor), ConnectReturnCode::Success).await;
        broker.outbound = Some(Arc::new(outbound));
        broker
    }

    async fn listen(tls: Option<Acceptor>, answer: ConnectReturnCode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let (seen_tx, seen) = mpsc::unbounded_channel();
        let connections = Connections::default();
        let addr = listener.local_addr().expect("an address");
        let is_tls = tls.is_some();
        let accepting = {
            let connections = connections.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let control = register(&connections);
                    let seen = seen_tx.clone();
                    tokio::spawn(connection(stream, tls.clone(), answer, seen, control));
                }
            })
        };
        Self {
            addr,
            tls: is_tls,
            seen,
            connections,
            accepting,
            #[cfg(feature = "tls")]
            outbound: None,
        }
    }

    /// Where to connect, with TLS when the broker speaks it.
    pub fn endpoint(&self) -> Endpoint {
        Endpoint::new(self.addr.ip().to_string(), self.addr.port()).tls(self.tls)
    }

    /// Trusts the test authority alone.
    #[cfg(feature = "tls")]
    pub fn outbound(&self) -> Option<Arc<wslib_tls::Outbound>> {
        self.outbound.clone()
    }

    /// The next thing a client did. Panics after 10 s.
    pub async fn next(&mut self) -> Seen {
        tokio::time::timeout(DEADLINE, self.seen.recv())
            .await
            .expect("the broker saw nothing for 10 s")
            .expect("the broker is listening")
    }

    /// Everything up to and including the first `until` matches. Panics after 10 s.
    pub async fn until(&mut self, until: impl Fn(&Seen) -> bool) -> Vec<Seen> {
        let mut seen = Vec::new();
        let found = tokio::time::timeout(DEADLINE, async {
            while let Some(next) = self.seen.recv().await {
                let done = until(&next);
                seen.push(next);
                if done {
                    return;
                }
            }
        })
        .await;
        assert!(found.is_ok(), "timed out; saw {seen:#?}");
        seen
    }

    /// Whatever arrives within `window`.
    pub async fn during(&mut self, window: Duration) -> Vec<Seen> {
        let mut seen = Vec::new();
        let _ = tokio::time::timeout(window, async {
            while let Some(next) = self.seen.recv().await {
                seen.push(next);
            }
        })
        .await;
        seen
    }

    /// Sends every connected client a message, as Home Assistant sends a command.
    pub fn send(&self, topic: &str, payload: &str, retained: bool) {
        self.control(|| {
            Control::Send(Message {
                topic: topic.to_owned(),
                payload: payload.as_bytes().to_vec(),
                retained,
            })
        });
    }

    /// Closes every connection without a word, as a broker restart does.
    pub fn drop_connections(&self) {
        self.control(|| Control::Drop);
    }

    fn control(&self, control: impl Fn() -> Control) {
        let mut connections = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        connections.retain(|connection| connection.send(control()).is_ok());
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.accepting.abort();
        self.drop_connections();
    }
}

fn register(connections: &Connections) -> mpsc::UnboundedReceiver<Control> {
    let (tx, rx) = mpsc::unbounded_channel();
    connections
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(tx);
    rx
}

#[cfg(feature = "tls")]
type Acceptor = rumqttc::tokio_rustls::TlsAcceptor;
#[cfg(not(feature = "tls"))]
#[derive(Clone)]
enum Acceptor {}

async fn connection(
    stream: tokio::net::TcpStream,
    tls: Option<Acceptor>,
    answer: ConnectReturnCode,
    seen: mpsc::UnboundedSender<Seen>,
    control: mpsc::UnboundedReceiver<Control>,
) {
    match tls {
        None => serve(stream, answer, seen, control).await,
        #[cfg(feature = "tls")]
        Some(tls) => {
            if let Ok(stream) = tls.accept(stream).await {
                serve(stream, answer, seen, control).await;
            }
        }
        #[cfg(not(feature = "tls"))]
        Some(never) => match never {},
    }
}

async fn serve(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    answer: ConnectReturnCode,
    seen: mpsc::UnboundedSender<Seen>,
    mut control: mpsc::UnboundedReceiver<Control>,
) {
    let mut buf = BytesMut::new();
    loop {
        let packet = match Packet::read(&mut buf, usize::MAX) {
            Ok(packet) => packet,
            Err(CodecError::InsufficientBytes(_)) => {
                tokio::select! {
                    read = stream.read_buf(&mut buf) => {
                        if matches!(read, Ok(0) | Err(_)) {
                            return;
                        }
                    }
                    order = control.recv() => match order {
                        Some(Control::Send(message)) => {
                            let mut publish = Publish::new(message.topic, QoS::AtMostOnce, message.payload);
                            publish.retain = message.retained;
                            let mut out = BytesMut::new();
                            publish.write(&mut out).expect("a publish");
                            if stream.write_all(&out).await.is_err() {
                                return;
                            }
                        }
                        Some(Control::Drop) | None => return,
                    },
                }
                continue;
            }
            Err(e) => panic!("the test broker could not read a packet: {e}"),
        };
        let mut reply = BytesMut::new();
        let saw = match packet {
            Packet::Connect(connect) => {
                ConnAck::new(answer, false)
                    .write(&mut reply)
                    .expect("a ConnAck");
                let login = connect.login;
                let connected = Seen::Connected {
                    client_id: connect.client_id,
                    username: login.as_ref().map(|l| l.username.clone()),
                    password: login.map(|l| l.password).filter(|p| !p.is_empty()),
                    will: connect.last_will.map(|will| Message {
                        topic: will.topic,
                        payload: will.message.to_vec(),
                        retained: will.retain,
                    }),
                };
                if answer != ConnectReturnCode::Success {
                    let _ = seen.send(connected);
                    let _ = stream.write_all(&reply).await;
                    return;
                }
                Some(connected)
            }
            Packet::Publish(publish) => {
                if publish.qos == QoS::AtLeastOnce {
                    PubAck::new(publish.pkid)
                        .write(&mut reply)
                        .expect("a PubAck");
                }
                Some(Seen::Published(Message {
                    topic: publish.topic,
                    payload: publish.payload.to_vec(),
                    retained: publish.retain,
                }))
            }
            Packet::Subscribe(subscribe) => {
                let codes = subscribe
                    .filters
                    .iter()
                    .map(|filter| SubscribeReasonCode::Success(filter.qos))
                    .collect();
                SubAck::new(subscribe.pkid, codes)
                    .write(&mut reply)
                    .expect("a SubAck");
                Some(Seen::Subscribed(
                    subscribe.filters.into_iter().map(|f| f.path).collect(),
                ))
            }
            Packet::Unsubscribe(unsubscribe) => {
                UnsubAck::new(unsubscribe.pkid)
                    .write(&mut reply)
                    .expect("an UnsubAck");
                Some(Seen::Unsubscribed(unsubscribe.topics))
            }
            Packet::PingReq => {
                Packet::PingResp
                    .write(&mut reply, usize::MAX)
                    .expect("a PingResp");
                None
            }
            Packet::Disconnect => {
                let _ = seen.send(Seen::Disconnected);
                return;
            }
            _ => None,
        };
        if let Some(saw) = saw {
            let _ = seen.send(saw);
        }
        if stream.write_all(&reply).await.is_err() {
            return;
        }
    }
}
