//! What a session makes of the bytes a device sends: frames the link drops,
//! and a device identified from its replies. The device is a loopback fake.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wslib_framelink::{
    DEFAULT_TX_QUEUE_DEPTH, Error, FrameLinkSession, FramingStats, Peer, SessionConfig,
    TransmitStopped,
};
use wslib_framelink_protocol::PROTOCOL_VERSION;
use wslib_framelink_protocol::frame::{Frame, HEADER_SIZE, build_frame, parse_unstuffed};
use wslib_framelink_protocol::stream::{BatchFrameEntry, FrameMetadata, build_frame_rx_entry};
use wslib_framelink_protocol::types::*;
use wslib_framing::cobs::{self, CobsDecoder};

/// A device that writes `reply(request)` for each frame it reads.
async fn device(reply: impl Fn(&Frame) -> Vec<u8> + Send + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut decoder = CobsDecoder::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = match socket.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            for block in decoder.feed(&buf[..n]) {
                let request = parse_unstuffed(&block.bytes).unwrap();
                if socket.write_all(&reply(&request)).await.is_err() {
                    return;
                }
            }
        }
    });
    addr
}

fn reply(request: &Frame, msg_type: u8, payload: &[u8]) -> Vec<u8> {
    build_frame(msg_type, FLAG_RESPONSE, request.seq, payload)
}

#[tokio::test]
async fn an_oversized_and_a_malformed_block_are_counted_and_the_link_carries_on() {
    let longest_payload = vec![0x11; u16::MAX.into()];
    let expected = longest_payload.clone();
    let addr = device(move |request| {
        let mut wire = vec![0x11; cobs::max_stuffed_len(HEADER_SIZE + u16::MAX as usize) + 1];
        wire.push(0x00);
        wire.extend([0x03, 0x11, 0x00]);
        wire.extend(reply(request, MSG_PONG, &longest_payload));
        wire
    })
    .await;
    let session = FrameLinkSession::connect(addr).await.unwrap();
    assert_eq!(session.framing_stats(), FramingStats::default());

    let pong = session.request(MSG_PING, FLAG_ACK_REQ, &[]).await.unwrap();

    assert_eq!(pong.msg_type, MSG_PONG);
    assert_eq!(pong.payload, expected, "the longest frame fits the cap");
    let stats = session.framing_stats();
    assert_eq!(
        (
            stats.abandoned_frames,
            stats.malformed_frames,
            stats.stream_dropped,
            stats.send_failures
        ),
        (1, 1, 0, 0)
    );
}

fn string_meta(id: u8, value: &str) -> Vec<u8> {
    let mut meta = vec![id, QTY_STRING, value.len() as u8];
    meta.extend_from_slice(value.as_bytes());
    meta
}

fn capabilities(metas: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = vec![metas.len() as u8];
    metas.iter().for_each(|m| payload.extend(m));
    payload.extend([0, 0]);
    payload
}

/// One signal, the first interface's bitrate.
fn signal_list() -> Vec<u8> {
    let mut payload = Vec::new();
    for half in [1u16, 0, 1] {
        payload.extend(half.to_le_bytes());
    }
    payload.extend(0x0100u16.to_le_bytes());
    payload.extend([
        SIGNAL_TARGET_INTERFACE,
        0,
        ROLE_CONFIG,
        QTY_DATARATE,
        ASPECT_DEFAULT,
        SIGNAL_CHANNEL_NONE,
        0,
        0,
        4,
    ]);
    payload.extend(1.0f32.to_le_bytes());
    payload.extend(0.0f32.to_le_bytes());
    payload.extend([0; 16]);
    payload
}

fn identifying_device(caps: Vec<u8>) -> impl Fn(&Frame) -> Vec<u8> + Send + 'static {
    move |request| match request.msg_type {
        MSG_CAPABILITIES_REQ => reply(request, MSG_CAPABILITIES_RESP, &caps),
        MSG_DSIG_LIST => reply(request, MSG_DSIG_LIST_RESP, &signal_list()),
        _ => reply(request, MSG_NACK, &[ERR_UNKNOWN_TYPE]),
    }
}

#[tokio::test]
async fn identify_names_the_board_and_reads_the_signals() {
    let caps = capabilities(&[
        string_meta(META_BOARD_NAME, "wiredflexlink"),
        string_meta(META_BOARD_REVISION, "esp32c6-v0.0.2"),
    ]);
    let addr = device(identifying_device(caps)).await;
    let session = FrameLinkSession::connect(addr).await.unwrap();

    let identity = session.identify().await.unwrap();

    assert_eq!(identity.board_name, "wiredflexlink");
    assert_eq!(identity.board_revision, "esp32c6-v0.0.2");
    assert_eq!(identity.device_id, None);
    assert_eq!(identity.tx_queue_depth, DEFAULT_TX_QUEUE_DEPTH);
    let board = identity.board_def.expect("an embedded board");
    assert_eq!(board.revision, "esp32c6-v0.0.2");
    assert_eq!(identity.signals.len(), 1);
    assert_eq!(
        board.signal_name(&identity.signals[0].key()),
        Some("CAN0 Bitrate")
    );
}

#[tokio::test]
async fn identify_reads_the_reported_queue_depth_and_device_id() {
    let caps = capabilities(&[
        string_meta(META_BOARD_NAME, "unknown-board"),
        string_meta(META_BOARD_REVISION, "a"),
        string_meta(META_DEVICE_ID, "9C1C"),
        vec![META_TX_QUEUE_DEPTH, QTY_COUNT, 2, 16, 0],
    ]);
    let addr = device(identifying_device(caps)).await;
    let session = FrameLinkSession::connect(addr).await.unwrap();

    let identity = session.identify().await.unwrap();

    assert_eq!(identity.device_id.as_deref(), Some("9C1C"));
    assert_eq!(identity.tx_queue_depth, 16);
    assert!(identity.board_def.is_none());
}

#[tokio::test]
async fn a_device_that_names_no_board_is_not_identified() {
    let caps = capabilities(&[string_meta(META_BOARD_REVISION, "a")]);
    let addr = device(identifying_device(caps)).await;
    let session = FrameLinkSession::connect(addr).await.unwrap();

    let err = session.identify().await.unwrap_err();

    assert!(matches!(err, Error::MissingIdentity("board name")), "{err}");
}

/// Well inside any timeout a session would otherwise wait out.
const PROMPTLY: Duration = Duration::from_secs(1);

/// A FRAME_RX of `count` CAN frames, ids counting up from `first_id`.
fn frame_rx(first_id: u32, count: u16) -> Vec<u8> {
    let mut payload = count.to_le_bytes().to_vec();
    for id in first_id..first_id + u32::from(count) {
        let meta = FrameMetadata::Can {
            can_id: id,
            dlc: 1,
            flags: 0,
        };
        build_frame_rx_entry(&mut payload, 0, 0, &meta, &[0xAA]);
    }
    build_frame(MSG_FRAME_RX, FLAG_NONE, 0, &payload)
}

fn can_id(frame: &wslib_framelink_protocol::stream::StreamFrame) -> u32 {
    match frame.metadata {
        FrameMetadata::Can { can_id, .. } => can_id,
        _ => panic!("not CAN: {frame:?}"),
    }
}

#[tokio::test]
async fn a_connect_that_never_completes_times_out() {
    let config = SessionConfig {
        connect_timeout: Duration::from_millis(200),
        ..SessionConfig::default()
    };
    let started = Instant::now();
    // TEST-NET-1: routed nowhere, so a connect either hangs or is refused.
    let result =
        FrameLinkSession::connect_with_config("192.0.2.1:120".parse().unwrap(), config).await;
    assert!(started.elapsed() < PROMPTLY, "{:?}", started.elapsed());
    assert!(
        matches!(result, Err(Error::Timeout(_) | Error::Io(_))),
        "{:?}",
        result.err()
    );
}

#[tokio::test]
async fn a_peer_that_hangs_up_ends_the_session() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let _ = socket.read(&mut buf).await;
    });
    let session = FrameLinkSession::connect(addr).await.unwrap();

    let pending = tokio::time::timeout(PROMPTLY, session.request(MSG_PING, FLAG_ACK_REQ, &[]))
        .await
        .expect("a pending request fails promptly");
    assert!(
        matches!(pending, Err(Error::ConnectionClosed)),
        "{pending:?}"
    );

    let stream = tokio::time::timeout(PROMPTLY, session.recv_stream_frame())
        .await
        .expect("the stream ends promptly");
    assert!(stream.is_none());

    tokio::time::timeout(PROMPTLY, async {
        while session.is_alive() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the session task exits");

    let later = tokio::time::timeout(PROMPTLY, session.request(MSG_PING, FLAG_ACK_REQ, &[]))
        .await
        .expect("a later request fails promptly");
    assert!(matches!(later, Err(Error::ConnectionClosed)), "{later:?}");
}

#[tokio::test]
async fn frames_streamed_ahead_of_a_reply_reach_the_stream() {
    let addr = device(|request| {
        let mut wire = frame_rx(0x100, 1);
        wire.extend(reply(request, MSG_PONG, &[]));
        wire
    })
    .await;
    let session = FrameLinkSession::connect(addr).await.unwrap();

    let pong = session.request(MSG_PING, FLAG_ACK_REQ, &[]).await.unwrap();

    assert_eq!(pong.msg_type, MSG_PONG);
    let streamed = tokio::time::timeout(PROMPTLY, session.recv_stream_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(can_id(&streamed), 0x100);
}

#[tokio::test]
async fn a_request_dropped_mid_flight_leaves_the_session_usable() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut decoder = CobsDecoder::new();
        let mut buf = [0u8; 4096];
        let mut answered = 0;
        loop {
            let n = match socket.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            for block in decoder.feed(&buf[..n]) {
                let request = parse_unstuffed(&block.bytes).unwrap();
                if answered == 0 {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                answered += 1;
                let payload = [answered];
                socket
                    .write_all(&reply(&request, MSG_PONG, &payload))
                    .await
                    .unwrap();
            }
        }
    });
    let session = FrameLinkSession::connect(addr).await.unwrap();

    let abandoned = tokio::time::timeout(
        Duration::from_millis(30),
        session.request(MSG_PING, FLAG_ACK_REQ, &[]),
    )
    .await;
    assert!(abandoned.is_err(), "the first reply is held back");

    let pong = tokio::time::timeout(PROMPTLY, session.request(MSG_PING, FLAG_ACK_REQ, &[]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pong.payload, [2], "the second request gets its own reply");
}

#[tokio::test]
async fn frames_the_stream_has_no_room_for_are_counted() {
    const STREAMED: u32 = 5000;
    const CHANNEL: u32 = 4096;
    let addr = device(|request| {
        let mut wire = Vec::new();
        for first in (0..STREAMED).step_by(100) {
            wire.extend(frame_rx(first, 100));
        }
        wire.extend(reply(request, MSG_PONG, &[]));
        wire
    })
    .await;
    let session = FrameLinkSession::connect(addr).await.unwrap();

    session.request(MSG_PING, FLAG_ACK_REQ, &[]).await.unwrap();

    assert_eq!(
        session.framing_stats().stream_dropped,
        u64::from(STREAMED - CHANNEL)
    );
    let first = session.recv_stream_frame().await.unwrap();
    assert_eq!(can_id(&first), 0, "the oldest frames are kept");
}

#[tokio::test]
async fn a_nack_to_a_typed_request_is_the_devices_error() {
    let addr = device(|request| reply(request, MSG_NACK, &[ERR_UNKNOWN_TYPE])).await;
    let session = FrameLinkSession::connect(addr).await.unwrap();

    let err = session.list_all_signals().await.unwrap_err();

    assert!(
        matches!(
            err,
            Error::Nack {
                request: MSG_DSIG_LIST,
                code: ERR_UNKNOWN_TYPE
            }
        ),
        "{err}"
    );
}

#[tokio::test]
async fn a_signal_page_that_makes_no_progress_ends_the_listing_with_an_error() {
    let mut page = Vec::new();
    for half in [10u16, 0, 2] {
        page.extend(half.to_le_bytes());
    }
    let addr = device(move |request| reply(request, MSG_DSIG_LIST_RESP, &page)).await;
    let session = FrameLinkSession::connect(addr).await.unwrap();

    let err = tokio::time::timeout(PROMPTLY, session.list_all_signals())
        .await
        .expect("the listing ends")
        .unwrap_err();

    assert!(
        matches!(err, Error::SignalListNoProgress { offset: 0 }),
        "{err}"
    );
}

#[tokio::test]
async fn a_reply_of_the_wrong_type_is_named() {
    let addr = device(|request| reply(request, MSG_PONG, &[])).await;
    let session = FrameLinkSession::connect(addr).await.unwrap();

    let err = session.capabilities().await.unwrap_err();

    assert!(
        matches!(
            err,
            Error::UnexpectedReply {
                request: MSG_CAPABILITIES_REQ,
                reply: MSG_PONG
            }
        ),
        "{err}"
    );
}

#[tokio::test]
async fn connect_peer_connects_a_tcp_peer_as_connect_does() {
    let addr = device(|request| reply(request, MSG_PONG, &[])).await;
    let peer = Peer::Tcp(addr);
    let session = FrameLinkSession::connect_peer(&peer, SessionConfig::default())
        .await
        .unwrap();
    assert_eq!(session.addr(), peer);
    let pong = session.request(MSG_PING, FLAG_ACK_REQ, &[]).await.unwrap();
    assert_eq!(pong.msg_type, MSG_PONG);
}

const V3_NACK: [u8; 7] = [0x36, 0x06, 0x0E, 0x02, 0x00, 0x00, 0x0C];
const PEER_V3: u8 = 3;
const LONG_TIMEOUT: Duration = Duration::from_secs(30);
const SHORT_TIMEOUT: Duration = Duration::from_millis(200);
const TOO_SHORT: [u8; 2] = [PROTOCOL_VERSION << 4, MSG_PONG];
const FIRST: usize = 0;
const ROUNDS: usize = 2;

fn patient() -> SessionConfig {
    SessionConfig {
        command_timeout: LONG_TIMEOUT,
        ..SessionConfig::default()
    }
}

#[tokio::test]
async fn a_peer_on_another_protocol_version_fails_the_request_at_once() {
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = requests.clone();
    let addr = device(move |request| {
        if seen.fetch_add(1, Ordering::SeqCst) == FIRST {
            let mut wire = cobs::encode(&V3_NACK);
            wire.extend(frame_rx(0, 1));
            return wire;
        }
        reply(request, MSG_PONG, &[])
    })
    .await;
    let session = FrameLinkSession::connect_with_config(addr, patient())
        .await
        .unwrap();
    let asked = Instant::now();
    let refused = session.capabilities().await;
    assert!(
        matches!(refused, Err(Error::PeerVersion(PEER_V3))),
        "{:?}",
        refused.err()
    );
    assert!(asked.elapsed() < PROMPTLY, "{:?}", asked.elapsed());
    let stats = session.framing_stats();
    assert_eq!(
        (
            stats.other_version_frames,
            stats.last_other_version,
            stats.unparsed_frames
        ),
        (1, Some(PEER_V3), 0)
    );
    let pong = session.request(MSG_PING, FLAG_ACK_REQ, &[]).await.unwrap();
    assert_eq!(pong.msg_type, MSG_PONG);
    assert_eq!(requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn every_request_to_a_peer_on_another_version_is_sent_and_fails_at_once() {
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = requests.clone();
    let addr = device(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        cobs::encode(&V3_NACK)
    })
    .await;
    let session = FrameLinkSession::connect_with_config(addr, patient())
        .await
        .unwrap();
    for _ in 0..ROUNDS {
        let asked = Instant::now();
        let refused = session.request(MSG_PING, FLAG_ACK_REQ, &[]).await;
        assert!(
            matches!(refused, Err(Error::PeerVersion(PEER_V3))),
            "{:?}",
            refused.err()
        );
        assert!(asked.elapsed() < PROMPTLY, "{:?}", asked.elapsed());
    }
    assert_eq!(requests.load(Ordering::SeqCst), ROUNDS);
    let stats = session.framing_stats();
    assert_eq!(
        (stats.other_version_frames, stats.last_other_version),
        (ROUNDS as u64, Some(PEER_V3))
    );
}

#[tokio::test]
async fn a_frame_that_unstuffs_but_does_not_parse_is_counted_and_changes_nothing_else() {
    let addr = device(|request| {
        let mut wire = cobs::encode(&TOO_SHORT);
        wire.extend(reply(request, MSG_PONG, &[]));
        wire
    })
    .await;
    let session = FrameLinkSession::connect(addr).await.unwrap();
    let pong = session.request(MSG_PING, FLAG_ACK_REQ, &[]).await.unwrap();
    assert_eq!(pong.msg_type, MSG_PONG);
    let stats = session.framing_stats();
    assert_eq!(
        (
            stats.unparsed_frames,
            stats.other_version_frames,
            stats.last_other_version
        ),
        (1, 0, None)
    );
    assert_eq!((stats.abandoned_frames, stats.malformed_frames), (0, 0));
}

#[tokio::test]
async fn connect_peer_passes_its_command_timeout_on() {
    let addr = device(|_| Vec::new()).await;
    let config = SessionConfig {
        command_timeout: SHORT_TIMEOUT,
        ..SessionConfig::default()
    };
    let session = FrameLinkSession::connect_peer(&Peer::Tcp(addr), config)
        .await
        .unwrap();
    let refused = session.request(MSG_PING, FLAG_ACK_REQ, &[]).await;
    assert!(
        matches!(refused, Err(Error::Timeout(waited)) if waited == SHORT_TIMEOUT),
        "{:?}",
        refused.err()
    );
}

const STREAM_FRAMES: usize = 10;
const STREAM_QUEUE_DEPTH: usize = 4;
const STREAM_BATCHES: usize = 3;
const REFUSED_FRAME: usize = 6;
const BATCHES_TO_REFUSAL: usize = 2;
const LAST_BATCH_FIRST_FRAME: usize = 8;
const LAST_BATCH_FRAMES: u16 = 2;
const FIRST_CAN_ID: u32 = 0x100;
const FRAME_DLC: u8 = 8;
const LONGER_THAN_A_BATCH: usize = 2000;

fn stream_entries() -> Vec<BatchFrameEntry> {
    (0..STREAM_FRAMES)
        .map(|i| BatchFrameEntry {
            iface_index: 0,
            metadata: FrameMetadata::Can {
                can_id: FIRST_CAN_ID + i as u32,
                dlc: FRAME_DLC,
                flags: 0,
            },
            data: vec![i as u8; usize::from(FRAME_DLC)],
        })
        .collect()
}

fn transmitting_device(
    refuse: Option<usize>,
    refusal: fn(&Frame, u16) -> Vec<u8>,
    batches: Arc<AtomicUsize>,
    offered: Arc<AtomicUsize>,
) -> impl Fn(&Frame) -> Vec<u8> + Send + 'static {
    move |request| {
        assert_eq!(request.msg_type, MSG_FRAME_TX_BATCH);
        batches.fetch_add(1, Ordering::SeqCst);
        let count = usize::from(u16::from_le_bytes([request.payload[0], request.payload[1]]));
        let first = offered.fetch_add(count, Ordering::SeqCst);
        if let Some(index) = refuse.filter(|i| (first..first + count).contains(i)) {
            return refusal(request, u16::try_from(index - first).unwrap());
        }
        if request.flags & FLAG_ACK_REQ == 0 {
            return Vec::new();
        }
        reply(request, MSG_ACK, &[])
    }
}

fn nack(request: &Frame, payload: &[u8]) -> Vec<u8> {
    build_frame(MSG_NACK, FLAG_RESPONSE | FLAG_ERROR, request.seq, payload)
}

fn queue_full(request: &Frame, accepted: u16) -> Vec<u8> {
    let mut payload = vec![ERR_RESOURCE_FULL];
    payload.extend(accepted.to_le_bytes());
    nack(request, &payload)
}

fn unknown_type(request: &Frame, _: u16) -> Vec<u8> {
    nack(request, &[ERR_UNKNOWN_TYPE])
}

fn the_whole_last_batch(request: &Frame, _: u16) -> Vec<u8> {
    let mut payload = vec![ERR_RESOURCE_FULL];
    payload.extend(LAST_BATCH_FRAMES.to_le_bytes());
    nack(request, &payload)
}

fn truncated(request: &Frame, _: u16) -> Vec<u8> {
    nack(request, &[ERR_RESOURCE_FULL, 0])
}

fn silence(_: &Frame, _: u16) -> Vec<u8> {
    Vec::new()
}

fn another_version(_: &Frame, _: u16) -> Vec<u8> {
    cobs::encode(&V3_NACK)
}

struct Streamed {
    outcome: Result<(), Error>,
    batches: usize,
    offered: usize,
}

impl Streamed {
    fn stopped(&self) -> &TransmitStopped {
        match &self.outcome {
            Err(Error::TransmitStopped(stopped)) => stopped,
            other => panic!("{other:?}"),
        }
    }
}

async fn stream_to(
    refuse: Option<usize>,
    refusal: fn(&Frame, u16) -> Vec<u8>,
    config: SessionConfig,
    entries: Vec<BatchFrameEntry>,
    queue_depth: usize,
) -> Streamed {
    let batches = Arc::new(AtomicUsize::new(0));
    let offered = Arc::new(AtomicUsize::new(0));
    let addr = device(transmitting_device(
        refuse,
        refusal,
        batches.clone(),
        offered.clone(),
    ))
    .await;
    let session = FrameLinkSession::connect_with_config(addr, config)
        .await
        .unwrap();

    let outcome = session.transmit_stream(entries, queue_depth).await;

    Streamed {
        outcome,
        batches: batches.load(Ordering::SeqCst),
        offered: offered.load(Ordering::SeqCst),
    }
}

#[tokio::test]
async fn a_stream_refused_mid_batch_stops_and_counts_the_frames_accepted() {
    let streamed = stream_to(
        Some(REFUSED_FRAME),
        queue_full,
        patient(),
        stream_entries(),
        STREAM_QUEUE_DEPTH,
    )
    .await;

    let stopped = streamed.stopped();
    assert_eq!(stopped.accepted(), REFUSED_FRAME);
    assert!(
        matches!(
            stopped.cause(),
            Error::Nack {
                request: MSG_FRAME_TX_BATCH,
                code: ERR_RESOURCE_FULL,
            }
        ),
        "{:?}",
        stopped.cause()
    );
    assert_eq!(streamed.batches, BATCHES_TO_REFUSAL);
}

#[tokio::test]
async fn a_stream_every_batch_of_which_is_acked_is_accepted_whole() {
    let streamed = stream_to(
        None,
        queue_full,
        patient(),
        stream_entries(),
        STREAM_QUEUE_DEPTH,
    )
    .await;

    assert!(streamed.outcome.is_ok(), "{:?}", streamed.outcome);
    assert_eq!(
        (streamed.batches, streamed.offered),
        (STREAM_BATCHES, STREAM_FRAMES)
    );
}

#[tokio::test]
async fn a_stream_of_no_frames_sends_nothing() {
    let streamed = stream_to(None, queue_full, patient(), Vec::new(), STREAM_QUEUE_DEPTH).await;

    assert!(streamed.outcome.is_ok(), "{:?}", streamed.outcome);
    assert_eq!(streamed.batches, 0);
}

#[tokio::test]
async fn a_stream_at_a_queue_depth_of_zero_sends_one_frame_a_batch() {
    let streamed = stream_to(None, queue_full, patient(), stream_entries(), 0).await;

    assert!(streamed.outcome.is_ok(), "{:?}", streamed.outcome);
    assert_eq!(
        (streamed.batches, streamed.offered),
        (STREAM_FRAMES, STREAM_FRAMES)
    );
}

#[tokio::test]
async fn a_batch_nack_of_its_code_alone_stops_the_stream_at_the_batches_acked() {
    let streamed = stream_to(
        Some(REFUSED_FRAME),
        unknown_type,
        patient(),
        stream_entries(),
        STREAM_QUEUE_DEPTH,
    )
    .await;

    let stopped = streamed.stopped();
    assert_eq!(stopped.accepted(), STREAM_QUEUE_DEPTH);
    assert!(
        matches!(
            stopped.cause(),
            Error::Nack {
                request: MSG_FRAME_TX_BATCH,
                code: ERR_UNKNOWN_TYPE,
            }
        ),
        "{:?}",
        stopped.cause()
    );
}

#[tokio::test]
async fn a_malformed_batch_nack_stops_the_stream_at_the_batches_acked() {
    for malformed in [the_whole_last_batch, truncated] {
        let streamed = stream_to(
            Some(LAST_BATCH_FIRST_FRAME),
            malformed,
            patient(),
            stream_entries(),
            STREAM_QUEUE_DEPTH,
        )
        .await;

        let stopped = streamed.stopped();
        assert_eq!(stopped.accepted(), LAST_BATCH_FIRST_FRAME);
        assert!(
            matches!(
                stopped.cause(),
                Error::Frame(wslib_framelink_protocol::Error::InvalidPayload(_))
            ),
            "{:?}",
            stopped.cause()
        );
    }
}

#[tokio::test]
async fn an_unanswered_batch_is_sent_once_and_keeps_the_count_of_those_acked() {
    let impatient = SessionConfig {
        command_timeout: SHORT_TIMEOUT,
        ..SessionConfig::default()
    };

    let streamed = stream_to(
        Some(REFUSED_FRAME),
        silence,
        impatient,
        stream_entries(),
        STREAM_QUEUE_DEPTH,
    )
    .await;

    let stopped = streamed.stopped();
    assert_eq!(stopped.accepted(), STREAM_QUEUE_DEPTH);
    assert!(
        matches!(stopped.cause(), Error::Timeout(waited) if *waited == SHORT_TIMEOUT),
        "{:?}",
        stopped.cause()
    );
    assert_eq!(streamed.batches, BATCHES_TO_REFUSAL);
}

#[tokio::test]
async fn a_stream_answered_on_another_protocol_version_stops_with_that_version() {
    let streamed = stream_to(
        Some(0),
        another_version,
        patient(),
        stream_entries(),
        STREAM_QUEUE_DEPTH,
    )
    .await;

    let stopped = streamed.stopped();
    assert_eq!(stopped.accepted(), 0);
    assert!(
        matches!(stopped.cause(), Error::PeerVersion(PEER_V3)),
        "{:?}",
        stopped.cause()
    );
    assert_eq!(streamed.batches, 1);
}

#[tokio::test]
async fn a_frame_longer_than_a_batch_fails_the_stream_before_anything_is_sent() {
    let mut entries = stream_entries();
    entries[STREAM_FRAMES - 1].data = vec![0; LONGER_THAN_A_BATCH];

    let streamed = stream_to(None, queue_full, patient(), entries, STREAM_QUEUE_DEPTH).await;

    assert!(
        matches!(
            streamed.outcome,
            Err(Error::Frame(wslib_framelink_protocol::Error::FrameTooLong { index, .. }))
                if index == STREAM_FRAMES - 1
        ),
        "{:?}",
        streamed.outcome
    );
    assert_eq!(streamed.batches, 0);
}

#[tokio::test]
async fn a_stopped_stream_says_how_far_it_got_and_keeps_its_cause_as_the_source() {
    use std::error::Error as _;

    let streamed = stream_to(
        Some(REFUSED_FRAME),
        queue_full,
        patient(),
        stream_entries(),
        STREAM_QUEUE_DEPTH,
    )
    .await;

    let failed = streamed.outcome.unwrap_err();
    assert_eq!(
        failed.to_string(),
        "the transmit stream stopped with 6 of its frames known accepted"
    );
    assert!(
        matches!(
            failed.source().and_then(|s| s.downcast_ref::<Error>()),
            Some(Error::Nack { .. })
        ),
        "{:?}",
        failed.source()
    );
}
