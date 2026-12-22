//! A session against the protocol crate's own device end, over loopback TCP.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use wslib_framelink::{Error, FrameLinkSession, SessionConfig};
use wslib_framelink_protocol::device::{
    CanInterface, DeviceEvent, DeviceProfile, DeviceSession, EncodedCapabilities,
};
use wslib_framelink_protocol::frame_def::CAN_FLAG_FD;
use wslib_framelink_protocol::stream::{
    BatchFrameEntry, FrameMetadata, StreamFrame, build_frame_tx,
};
use wslib_framelink_protocol::types::*;

const PROMPTLY: Duration = Duration::from_secs(5);
const CAN0: u8 = 0;
const ABSENT: u8 = 9;
const QUEUE_DEPTH: u16 = 4;
const STREAM_FRAMES: usize = 10;
const REFUSED_FRAME: usize = 6;

const CAN0_MAX_DLC: u8 = 8;

fn capabilities() -> EncodedCapabilities {
    let mut can0 = CanInterface::can(CAN0);
    can0.max_dlc = Some(CAN0_MAX_DLC);
    let mut profile = DeviceProfile::new("unknown-board", "a");
    profile.device_id = Some("9C1C".into());
    profile.tx_queue_depth = Some(QUEUE_DEPTH);
    profile.interfaces = vec![can0];
    EncodedCapabilities::new(&profile.capabilities()).unwrap()
}

/// The transmitted frames from `refuse_at` on are refused with `code`.
#[derive(Clone, Copy)]
struct Policy {
    refuse_at: Option<usize>,
    code: u8,
}

const ACCEPT_ALL: Policy = Policy {
    refuse_at: None,
    code: ERR_NONE,
};

#[derive(Default)]
struct Seen {
    transmitted: Vec<BatchFrameEntry>,
    transmits: usize,
}

/// A device on a [`DeviceSession`] that streams `streamed` once a stream
/// starts on their interface.
async fn device(policy: Policy, streamed: Vec<StreamFrame>) -> (SocketAddr, Arc<Mutex<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let record = seen.clone();
    let capabilities = capabilities();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut session = DeviceSession::new(capabilities);
        let mut buf = [0u8; 4096];
        loop {
            let n = match socket.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            session.receive(&buf[..n]);
            while let Some(event) = session.poll() {
                match event {
                    DeviceEvent::StreamStarted { iface_index, .. } => {
                        for frame in streamed.iter().filter(|f| f.iface_index == iface_index) {
                            assert!(session.queue_frame(frame.clone()));
                        }
                        session.flush_frames();
                    }
                    DeviceEvent::Transmit(transmit) => {
                        let mut seen = record.lock().unwrap();
                        seen.transmits += 1;
                        let first = seen.transmitted.len();
                        let refused = policy
                            .refuse_at
                            .filter(|at| (first..first + transmit.frames.len()).contains(at));
                        match refused {
                            Some(at) => {
                                let accepted = at - first;
                                seen.transmitted
                                    .extend_from_slice(&transmit.frames[..accepted]);
                                session.refuse(transmit, policy.code, accepted);
                            }
                            None => {
                                seen.transmitted.extend_from_slice(&transmit.frames);
                                session.accept(transmit);
                            }
                        }
                    }
                    _ => {}
                }
            }
            if socket.write_all(&session.take_output()).await.is_err() {
                return;
            }
        }
    });
    (addr, seen)
}

async fn connect(addr: SocketAddr) -> Arc<FrameLinkSession> {
    let config = SessionConfig {
        command_timeout: PROMPTLY,
        ..SessionConfig::default()
    };
    timeout(
        PROMPTLY,
        FrameLinkSession::connect_with_config(addr, config),
    )
    .await
    .unwrap()
    .unwrap()
}

fn can(iface_index: u8, can_id: u32) -> BatchFrameEntry {
    BatchFrameEntry {
        iface_index,
        metadata: FrameMetadata::Can {
            can_id,
            dlc: 8,
            flags: 0,
        },
        data: vec![can_id as u8; 8],
    }
}

fn stream_entries() -> Vec<BatchFrameEntry> {
    (0..STREAM_FRAMES as u32)
        .map(|i| can(CAN0, 0x100 + i))
        .collect()
}

fn nack_of(err: &Error) -> (u8, u8) {
    match err {
        Error::Nack { request, code } => (*request, *code),
        other => panic!("{other:?}"),
    }
}

fn stopped(err: Error) -> wslib_framelink::TransmitStopped {
    match err {
        Error::TransmitStopped(stopped) => stopped,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_host_identifies_the_device_from_its_profile() {
    let (addr, _) = device(ACCEPT_ALL, Vec::new()).await;
    let session = connect(addr).await;

    let identity = timeout(PROMPTLY, session.identify())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(identity.board_name, "unknown-board");
    assert_eq!(identity.board_revision, "a");
    assert_eq!(identity.device_id.as_deref(), Some("9C1C"));
    assert_eq!(identity.tx_queue_depth, QUEUE_DEPTH);
    assert!(identity.board_def.is_none());
    assert!(identity.signals.is_empty());
    assert_eq!(identity.capabilities.iface_type(CAN0), Some(IFACE_CAN));
    assert_eq!(
        identity.capabilities.iface_can_max_dlc(CAN0),
        Some(CAN0_MAX_DLC)
    );
}

#[tokio::test]
async fn a_ping_is_ponged() {
    let (addr, _) = device(ACCEPT_ALL, Vec::new()).await;
    let session = connect(addr).await;

    let pong = timeout(PROMPTLY, session.request(MSG_PING, FLAG_ACK_REQ, &[]))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(pong.msg_type, MSG_PONG);
}

#[tokio::test]
async fn a_message_the_device_does_not_hold_is_refused_as_unknown() {
    let (addr, _) = device(ACCEPT_ALL, Vec::new()).await;
    let session = connect(addr).await;

    let err = timeout(PROMPTLY, session.list_frame_defs())
        .await
        .unwrap()
        .unwrap_err();

    assert_eq!(nack_of(&err), (MSG_FRAME_DEF_LIST, ERR_UNKNOWN_TYPE));
}

#[tokio::test]
async fn a_started_stream_delivers_the_frames_the_device_received() {
    let streamed: Vec<StreamFrame> = (0..3u8)
        .map(|i| StreamFrame {
            timestamp_us: 1_000 + u64::from(i),
            iface_index: CAN0,
            metadata: FrameMetadata::Can {
                can_id: 0x200 + u32::from(i),
                dlc: 1,
                flags: 0,
            },
            data: vec![i],
        })
        .collect();
    let (addr, _) = device(ACCEPT_ALL, streamed.clone()).await;
    let session = connect(addr).await;

    let started = timeout(PROMPTLY, session.start_stream(CAN0))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(started.msg_type, MSG_ACK);
    for expected in &streamed {
        let frame = timeout(PROMPTLY, session.recv_stream_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&frame, expected);
    }
    timeout(PROMPTLY, session.stop_stream(CAN0))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn a_stream_on_an_interface_the_device_lacks_is_refused() {
    let (addr, _) = device(ACCEPT_ALL, Vec::new()).await;
    let session = connect(addr).await;

    let refused = timeout(PROMPTLY, session.start_stream(ABSENT))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(refused.msg_type, MSG_NACK);
    assert_eq!(nack_code(&refused.payload), ERR_INVALID_INTERFACE);
}

#[tokio::test]
async fn a_transmit_the_device_accepts_is_acked() {
    let (addr, seen) = device(ACCEPT_ALL, Vec::new()).await;
    let session = connect(addr).await;
    let frame = can(CAN0, 0x7FF);

    timeout(
        PROMPTLY,
        session.transmit(&build_frame_tx(CAN0, &frame.metadata, &frame.data)),
    )
    .await
    .unwrap()
    .unwrap();

    assert_eq!(seen.lock().unwrap().transmitted, [frame]);
}

#[tokio::test]
async fn a_transmit_the_device_refuses_is_the_devices_nack() {
    let policy = Policy {
        refuse_at: Some(0),
        code: ERR_READ_ONLY,
    };
    let (addr, seen) = device(policy, Vec::new()).await;
    let session = connect(addr).await;
    let frame = can(CAN0, 0x7FF);

    let err = timeout(
        PROMPTLY,
        session.transmit(&build_frame_tx(CAN0, &frame.metadata, &frame.data)),
    )
    .await
    .unwrap()
    .unwrap_err();

    assert_eq!(nack_of(&err), (MSG_FRAME_TX, ERR_READ_ONLY));
    assert!(seen.lock().unwrap().transmitted.is_empty());
}

#[tokio::test]
async fn a_transmit_stream_every_batch_of_which_is_accepted_is_whole() {
    let (addr, seen) = device(ACCEPT_ALL, Vec::new()).await;
    let session = connect(addr).await;

    timeout(
        PROMPTLY,
        session.transmit_stream(stream_entries(), usize::from(QUEUE_DEPTH)),
    )
    .await
    .unwrap()
    .unwrap();

    let seen = seen.lock().unwrap();
    assert_eq!(seen.transmitted, stream_entries());
    assert_eq!(
        seen.transmits,
        STREAM_FRAMES.div_ceil(usize::from(QUEUE_DEPTH))
    );
}

#[tokio::test]
async fn a_transmit_stream_refused_part_way_stops_at_the_frames_accepted() {
    let policy = Policy {
        refuse_at: Some(REFUSED_FRAME),
        code: ERR_RESOURCE_FULL,
    };
    let (addr, seen) = device(policy, Vec::new()).await;
    let session = connect(addr).await;

    let err = timeout(
        PROMPTLY,
        session.transmit_stream(stream_entries(), usize::from(QUEUE_DEPTH)),
    )
    .await
    .unwrap()
    .unwrap_err();

    let stopped = stopped(err);
    assert_eq!(stopped.accepted(), REFUSED_FRAME);
    assert_eq!(
        nack_of(stopped.cause()),
        (MSG_FRAME_TX_BATCH, ERR_RESOURCE_FULL)
    );
    assert_eq!(
        seen.lock().unwrap().transmitted,
        stream_entries()[..REFUSED_FRAME]
    );
}

#[tokio::test]
async fn a_transmit_stream_to_an_interface_the_device_lacks_stops_at_none() {
    let (addr, seen) = device(ACCEPT_ALL, Vec::new()).await;
    let session = connect(addr).await;

    let err = timeout(
        PROMPTLY,
        session.transmit_stream(vec![can(CAN0, 1), can(ABSENT, 2)], usize::from(QUEUE_DEPTH)),
    )
    .await
    .unwrap()
    .unwrap_err();

    let stopped = stopped(err);
    assert_eq!(stopped.accepted(), 0);
    assert_eq!(
        nack_of(stopped.cause()),
        (MSG_FRAME_TX_BATCH, ERR_INVALID_INTERFACE)
    );
    assert_eq!(seen.lock().unwrap().transmits, 0);
}

const FD_BYTES: usize = 12;
const FD_CODE: u8 = 9;

fn fd(dlc: u8) -> BatchFrameEntry {
    BatchFrameEntry {
        iface_index: CAN0,
        metadata: FrameMetadata::Can {
            can_id: 0x321,
            dlc,
            flags: CAN_FLAG_FD,
        },
        data: vec![0xC3; FD_BYTES],
    }
}

#[tokio::test]
async fn a_can_fd_transmit_with_its_length_code_is_taken() {
    let (addr, seen) = device(ACCEPT_ALL, Vec::new()).await;
    let session = connect(addr).await;
    let frame = fd(FD_CODE);

    timeout(
        PROMPTLY,
        session.transmit(&build_frame_tx(CAN0, &frame.metadata, &frame.data)),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(PROMPTLY, session.transmit_stream(vec![frame.clone()], 1))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(seen.lock().unwrap().transmitted, [frame.clone(), frame]);
}

#[tokio::test]
async fn a_can_fd_transmit_with_its_byte_length_as_dlc_is_refused() {
    let (addr, seen) = device(ACCEPT_ALL, Vec::new()).await;
    let session = connect(addr).await;
    let frame = fd(FD_BYTES as u8);

    let err = timeout(
        PROMPTLY,
        session.transmit(&build_frame_tx(CAN0, &frame.metadata, &frame.data)),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(nack_of(&err), (MSG_FRAME_TX, ERR_INVALID_PAYLOAD));

    let err = timeout(PROMPTLY, session.transmit_stream(vec![frame], 1))
        .await
        .unwrap()
        .unwrap_err();
    let stopped = stopped(err);
    assert_eq!(stopped.accepted(), 0);
    assert_eq!(
        nack_of(stopped.cause()),
        (MSG_FRAME_TX_BATCH, ERR_INVALID_PAYLOAD)
    );
    assert_eq!(seen.lock().unwrap().transmits, 0);
}
