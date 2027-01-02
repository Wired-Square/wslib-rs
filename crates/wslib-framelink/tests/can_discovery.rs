use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::time::{Instant, sleep, timeout};
use wslib_can::{
    CanEvent, CanFrame, CanOptions, Direction,
    loopback::{LoopbackBus, LoopbackPort},
};
use wslib_can_adapter::OpenError;
use wslib_framelink::{
    CanCapabilities, CanDeviceId, CanDiscovery, CanDiscoveryEvent, Error, Peer, SessionConfig,
    can_link_config, discover_can, discover_can_on,
};
use wslib_framelink_protocol::PROTOCOL_VERSION;
use wslib_framelink_protocol::can_id::{
    CAN_DEVICE_BROADCAST, DISCOVER_FLAG_BOOT, DiscoverReply, SLOT_DISCOVER, can_id,
    discover_probe_id,
};
use wslib_framelink_protocol::frame::{build_frame, parse_unstuffed};
use wslib_framelink_protocol::types::*;
use wslib_framing::cobs::CobsDecoder;
use wslib_isotp::{IsoTpLink, LinkConfig, Messages};

const BUS: &str = "slcan=ttyACM0";
const DEVICE_A: u32 = 0x02_8F08;
const DEVICE_B: u32 = 0x0C_E191;
const DEVICE_C: u32 = 0x0F_FFFE;
const WINDOW: Duration = Duration::from_millis(200);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(2);
const PATIENCE: Duration = Duration::from_secs(30);
const SHORT_CONNECT: Duration = Duration::from_millis(200);
const TICK: Duration = Duration::from_millis(10);
const EVENT_CHANNEL_CAP: usize = 64;

fn dev_id(raw: u32) -> CanDeviceId {
    CanDeviceId::new(raw).unwrap()
}

fn host_options() -> CanOptions {
    let mut options = CanOptions::default();
    options.reopen = None;
    options
}

fn caps_payload(board_name: &str, board_rev: &str, device_id: &str, max_chunk: u16) -> Vec<u8> {
    let mut out = vec![4u8];
    for (id, value) in [
        (META_BOARD_NAME, board_name),
        (META_BOARD_REVISION, board_rev),
        (META_DEVICE_ID, device_id),
    ] {
        out.push(id);
        out.push(QTY_STRING);
        out.push(value.len() as u8);
        out.extend_from_slice(value.as_bytes());
    }
    out.extend_from_slice(&[META_MAX_FILE_CHUNK, QTY_COUNT, 2]);
    out.extend_from_slice(&max_chunk.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

#[derive(Clone)]
struct FakeCanDeviceConfig {
    id: CanDeviceId,
    reply_bytes: Vec<u8>,
    reply_to_probe: bool,
    answer_caps: bool,
    board_name: String,
    board_rev: Arc<Mutex<String>>,
    max_chunk: u16,
    duplicate_probe_reply: bool,
}

impl FakeCanDeviceConfig {
    fn v5(raw_id: u32, board_name: &str, board_rev: &str) -> Self {
        Self {
            id: dev_id(raw_id),
            reply_bytes: DiscoverReply::new(PROTOCOL_VERSION, 0).encode().to_vec(),
            reply_to_probe: true,
            answer_caps: true,
            board_name: board_name.to_owned(),
            board_rev: Arc::new(Mutex::new(board_rev.to_owned())),
            max_chunk: 1024,
            duplicate_probe_reply: false,
        }
    }
}

#[derive(Default)]
struct DeviceObserved {
    probes_seen: Vec<CanFrame>,
    isotp_h2d_frames: usize,
    caps_requests: usize,
}

async fn spawn_fake_device(
    bus: &LoopbackBus,
    cfg: FakeCanDeviceConfig,
) -> (
    LoopbackPort,
    Arc<Mutex<DeviceObserved>>,
    wslib_can::CanWriter,
) {
    let port = bus.port();
    let mut task = port.open(CanOptions::default()).await.unwrap();
    let writer = task.writer();
    let host_link = can_link_config(cfg.id);
    let device_link_cfg = LinkConfig::new(host_link.bus, host_link.rx_id, host_link.tx_id);
    let (isotp_link, mut messages) = IsoTpLink::new(writer.clone(), device_link_cfg);
    let observed = Arc::new(Mutex::new(DeviceObserved::default()));

    let observed_rx = Arc::clone(&observed);
    let cfg_rx = cfg.clone();
    let writer_rx = writer.clone();
    let isotp_rx = isotp_link.clone();
    tokio::spawn(async move {
        while let Some(event) = task.next_event().await {
            let CanEvent::Read(reads) = event else {
                continue;
            };
            for read in reads {
                if read.direction != Direction::Rx {
                    continue;
                }
                let frame = &read.frame;
                if frame.extended && !frame.fd && !frame.rtr && frame.arb_id == discover_probe_id()
                {
                    observed_rx.lock().unwrap().probes_seen.push(frame.clone());
                    if cfg_rx.reply_to_probe {
                        let reply = CanFrame::data(
                            0,
                            cfg_rx.id.discover_reply_id(),
                            true,
                            false,
                            false,
                            cfg_rx.reply_bytes.clone(),
                        );
                        let _ = writer_rx.send_when_ready(reply.clone()).await;
                        if cfg_rx.duplicate_probe_reply {
                            let _ = writer_rx.send_when_ready(reply).await;
                        }
                    }
                    continue;
                }
                if frame.extended && frame.arb_id == host_link.tx_id {
                    observed_rx.lock().unwrap().isotp_h2d_frames += 1;
                }
                isotp_rx.feed(&read);
            }
        }
    });

    let observed_caps = Arc::clone(&observed);
    tokio::spawn(async move {
        answer_caps_loop(isotp_link, &mut messages, cfg, observed_caps).await;
    });

    (port, observed, writer)
}

async fn answer_caps_loop(
    link: IsoTpLink,
    messages: &mut Messages,
    cfg: FakeCanDeviceConfig,
    observed: Arc<Mutex<DeviceObserved>>,
) {
    while let Some(message) = messages.recv().await {
        for block in CobsDecoder::new().feed(&message) {
            let req = parse_unstuffed(&block.bytes).unwrap();
            if req.msg_type == MSG_CAPABILITIES_REQ {
                observed.lock().unwrap().caps_requests += 1;
                if !cfg.answer_caps {
                    continue;
                }
                let rev = cfg.board_rev.lock().unwrap().clone();
                let payload =
                    caps_payload(&cfg.board_name, &rev, &cfg.id.to_string(), cfg.max_chunk);
                let reply = build_frame(MSG_CAPABILITIES_RESP, FLAG_RESPONSE, req.seq, &payload);
                let _ = link.send(&reply).await;
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn one_shot_probes_and_reads_capabilities_from_multiple_devices() {
    let bus = LoopbackBus::default();
    let (_pa, obs_a, _) =
        spawn_fake_device(&bus, FakeCanDeviceConfig::v5(DEVICE_B, "Board-B", "v2")).await;
    let (_pb, obs_b, _) =
        spawn_fake_device(&bus, FakeCanDeviceConfig::v5(DEVICE_A, "Board-A", "v1")).await;

    let host_port = bus.port();
    let host_task = host_port.open(host_options()).await.unwrap();
    let found = timeout(
        PATIENCE,
        discover_can_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT, WINDOW),
    )
    .await
    .expect("in time")
    .unwrap();

    assert_eq!(found.len(), 2);
    assert_eq!(found[0].device, dev_id(DEVICE_A));
    assert_eq!(
        found[0].peer,
        Peer::Can {
            bus: BUS.parse().unwrap(),
            device: dev_id(DEVICE_A),
        }
    );
    assert_eq!(found[0].protocol_version, PROTOCOL_VERSION);
    assert_eq!(found[0].flags, 0);
    assert!(!found[0].is_boot());
    match &found[0].capabilities {
        CanCapabilities::Read(caps) => {
            assert_eq!(caps.board_name(), Some("Board-A"));
            assert_eq!(caps.board_revision(), Some("v1"));
            assert_eq!(caps.max_file_chunk(), Some(1024));
        }
        other => panic!("expected Read capabilities, got {other:?}"),
    }

    assert_eq!(found[1].device, dev_id(DEVICE_B));
    match &found[1].capabilities {
        CanCapabilities::Read(caps) => {
            assert_eq!(caps.board_name(), Some("Board-B"));
            assert_eq!(caps.board_revision(), Some("v2"));
        }
        other => panic!("expected Read capabilities, got {other:?}"),
    }

    let probes = &obs_a.lock().unwrap().probes_seen;
    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0].arb_id, 0x1FFF_FF42);
    assert!(probes[0].extended);
    assert!(!probes[0].fd);
    assert!(!probes[0].rtr);
    assert!(probes[0].data.is_empty());
    assert_eq!(obs_b.lock().unwrap().probes_seen.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn one_shot_ignores_invalid_frames_and_accepts_trailing_bytes_and_unknown_flags() {
    let bus = LoopbackBus::default();
    let mut cfg = FakeCanDeviceConfig::v5(DEVICE_C, "Board-C", "v0.0.5");
    cfg.reply_bytes = vec![PROTOCOL_VERSION, 0xFE, 0xAA, 0xBB];
    let (_p, _obs, noise_writer) = spawn_fake_device(&bus, cfg).await;

    // Emit noise frames right after the probe goes out.
    let noise_task = tokio::spawn(async move {
        sleep(TICK).await;
        let frames = [
            // 11-bit standard frame matching low bits of slot 0x42
            CanFrame::data(0, SLOT_DISCOVER as u32, false, false, false, vec![5, 0]),
            // CAN FD frame on valid reply ID
            CanFrame::data(
                0,
                dev_id(DEVICE_A).discover_reply_id(),
                true,
                true,
                false,
                vec![5, 0],
            ),
            // RTR frame on valid reply ID
            CanFrame::remote(0, dev_id(DEVICE_A).discover_reply_id(), true, 2),
            // Host bit set on slot 0x42
            CanFrame::data(
                0,
                can_id(dev_id(DEVICE_A).in_place(), SLOT_DISCOVER, true),
                true,
                false,
                false,
                vec![5, 0],
            ),
            // Broadcast device id in reply
            CanFrame::data(
                0,
                can_id(CAN_DEVICE_BROADCAST, SLOT_DISCOVER, false),
                true,
                false,
                false,
                vec![5, 0],
            ),
            // Short payloads (0 and 1 bytes)
            CanFrame::data(
                0,
                dev_id(DEVICE_A).discover_reply_id(),
                true,
                false,
                false,
                vec![],
            ),
            CanFrame::data(
                0,
                dev_id(DEVICE_A).discover_reply_id(),
                true,
                false,
                false,
                vec![5],
            ),
            // Wrong slot
            CanFrame::data(
                0,
                can_id(dev_id(DEVICE_A).in_place(), 0x43, false),
                true,
                false,
                false,
                vec![5, 0],
            ),
        ];
        for frame in frames {
            let _ = noise_writer.send_when_ready(frame).await;
        }
    });

    let host_task = bus.port().open(host_options()).await.unwrap();
    let found = timeout(
        PATIENCE,
        discover_can_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT, WINDOW),
    )
    .await
    .expect("in time")
    .unwrap();
    noise_task.await.unwrap();

    assert_eq!(found.len(), 1);
    assert_eq!(found[0].device, dev_id(DEVICE_C));
    assert_eq!(found[0].flags, 0xFE);
    assert!(!found[0].is_boot());
    assert!(matches!(found[0].capabilities, CanCapabilities::Read(_)));
}

#[tokio::test(start_paused = true)]
async fn mismatched_protocol_version_skips_isotp_without_waiting_for_timeout() {
    let bus = LoopbackBus::default();
    let mut old = FakeCanDeviceConfig::v5(DEVICE_A, "Old", "v0");
    old.reply_bytes = DiscoverReply::new(4, 0).encode().to_vec();
    old.answer_caps = false;
    let (_p, obs, _) = spawn_fake_device(&bus, old).await;

    let started = Instant::now();
    let host_task = bus.port().open(host_options()).await.unwrap();
    let found = timeout(
        PATIENCE,
        discover_can_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT, WINDOW),
    )
    .await
    .expect("in time")
    .unwrap();

    assert!(started.elapsed() < COMMAND_TIMEOUT);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].protocol_version, 4);
    assert!(matches!(
        found[0].capabilities,
        CanCapabilities::UnsupportedVersion(4)
    ));
    assert_eq!(obs.lock().unwrap().isotp_h2d_frames, 0);
}

#[tokio::test(start_paused = true)]
async fn a_silent_v5_device_fails_capabilities_without_blocking_others() {
    let bus = LoopbackBus::default();
    let (_pa, _, _) =
        spawn_fake_device(&bus, FakeCanDeviceConfig::v5(DEVICE_A, "Alive", "v1")).await;
    let mut silent = FakeCanDeviceConfig::v5(DEVICE_B, "Silent", "v1");
    silent.answer_caps = false;
    let (_pb, _, _) = spawn_fake_device(&bus, silent).await;

    let host_task = bus.port().open(host_options()).await.unwrap();
    let found = timeout(
        PATIENCE,
        discover_can_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT, WINDOW),
    )
    .await
    .expect("in time")
    .unwrap();

    assert_eq!(found.len(), 2);
    assert_eq!(found[0].device, dev_id(DEVICE_A));
    assert!(matches!(found[0].capabilities, CanCapabilities::Read(_)));
    assert_eq!(found[1].device, dev_id(DEVICE_B));
    assert!(matches!(
        found[1].capabilities,
        CanCapabilities::Failed(Error::Timeout(t)) if t == COMMAND_TIMEOUT
    ));
}

#[tokio::test(start_paused = true)]
async fn one_shot_deduplicates_repeated_replies_from_the_same_device() {
    let bus = LoopbackBus::default();
    let mut cfg = FakeCanDeviceConfig::v5(DEVICE_A, "Dup", "v1");
    cfg.duplicate_probe_reply = true;
    let (_p, obs, _) = spawn_fake_device(&bus, cfg).await;

    let host_task = bus.port().open(host_options()).await.unwrap();
    let found = timeout(
        PATIENCE,
        discover_can_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT, WINDOW),
    )
    .await
    .expect("in time")
    .unwrap();

    assert_eq!(found.len(), 1);
    assert_eq!(obs.lock().unwrap().caps_requests, 1);
}

#[tokio::test(start_paused = true)]
async fn one_shot_fails_when_the_adapter_unplugs_mid_scan() {
    let bus = LoopbackBus::default();
    let host_port = bus.port();
    let host_task = host_port.open(host_options()).await.unwrap();

    let port_unplug = host_port.clone();
    tokio::spawn(async move {
        sleep(TICK).await;
        port_unplug.unplug();
    });

    let started = Instant::now();
    let result = discover_can_on(
        host_task,
        BUS.parse().unwrap(),
        COMMAND_TIMEOUT,
        Duration::from_secs(5),
    )
    .await;
    assert!(
        matches!(result, Err(Error::CanDisconnected(_))),
        "{result:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(host_port.closes(), 1);
}

#[tokio::test(start_paused = true)]
async fn one_shot_fails_on_transient_disconnect_when_reopen_is_enabled() {
    let bus = LoopbackBus::default();
    let host_port = bus.port();
    let mut opts = CanOptions::default();
    opts.reopen = Some(Duration::from_millis(50));
    let host_task = host_port.open(opts).await.unwrap();

    let port_unplug = host_port.clone();
    tokio::spawn(async move {
        sleep(TICK).await;
        port_unplug.unplug();
    });

    let result = discover_can_on(
        host_task,
        BUS.parse().unwrap(),
        COMMAND_TIMEOUT,
        Duration::from_secs(5),
    )
    .await;
    assert!(
        matches!(result, Err(Error::CanDisconnected(_))),
        "{result:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn passive_stream_receives_boot_announce_without_probing_and_requeries_after_reboot() {
    let bus = LoopbackBus::default();
    let mut cfg = FakeCanDeviceConfig::v5(DEVICE_B, "Migrator", "v1");
    cfg.reply_to_probe = true;
    let rev = Arc::clone(&cfg.board_rev);
    let (_p, obs, dev_writer) = spawn_fake_device(&bus, cfg).await;

    let host_task = bus.port().open(host_options()).await.unwrap();
    let discovery = CanDiscovery::start_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT);

    // Passive unsolicited BOOT announce without sending any probe.
    let boot_frame = CanFrame::data(
        0,
        dev_id(DEVICE_B).discover_reply_id(),
        true,
        false,
        false,
        DiscoverReply::new(PROTOCOL_VERSION, DISCOVER_FLAG_BOOT)
            .encode()
            .to_vec(),
    );
    dev_writer
        .send_when_ready(boot_frame.clone())
        .await
        .unwrap()
        .await
        .unwrap()
        .unwrap();

    let event = timeout(PATIENCE, discovery.recv())
        .await
        .expect("in time")
        .expect("event");
    let CanDiscoveryEvent::Discovered(found) = event else {
        panic!("expected Discovered, got {event:?}");
    };
    assert_eq!(found.device, dev_id(DEVICE_B));
    assert!(found.is_boot());
    assert_eq!(obs.lock().unwrap().probes_seen.len(), 0);
    match &found.capabilities {
        CanCapabilities::Read(caps) => assert_eq!(caps.board_revision(), Some("v1")),
        other => panic!("expected Read, got {other:?}"),
    }

    // Active probe on the same stream sees the updated revision.
    *rev.lock().unwrap() = "v2".to_owned();
    discovery.probe().await.unwrap();

    let event = timeout(PATIENCE, discovery.recv())
        .await
        .expect("in time")
        .expect("event");
    let CanDiscoveryEvent::Discovered(found) = event else {
        panic!("expected Discovered, got {event:?}");
    };
    assert!(!found.is_boot());
    assert_eq!(obs.lock().unwrap().probes_seen.len(), 1);
    match &found.capabilities {
        CanCapabilities::Read(caps) => assert_eq!(caps.board_revision(), Some("v2")),
        other => panic!("expected Read, got {other:?}"),
    }

    discovery.stop().await;
    assert!(discovery.recv().await.is_none());
    assert!(matches!(
        discovery.probe().await,
        Err(Error::ConnectionClosed)
    ));
}

#[tokio::test(start_paused = true)]
async fn passive_stream_reports_disconnect_and_ends() {
    let bus = LoopbackBus::default();
    let host_port = bus.port();
    let host_task = host_port.open(host_options()).await.unwrap();
    let discovery = CanDiscovery::start_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT);

    host_port.unplug();

    let mut saw_disconnect = false;
    while let Some(event) = timeout(PATIENCE, discovery.recv()).await.expect("in time") {
        if matches!(
            event,
            CanDiscoveryEvent::Disconnected { retry_in: None, .. }
        ) {
            saw_disconnect = true;
        }
    }
    assert!(saw_disconnect);
}

#[tokio::test(start_paused = true)]
async fn passive_stream_reports_transient_disconnect_and_reconnect() {
    let bus = LoopbackBus::default();
    let mut cfg = FakeCanDeviceConfig::v5(DEVICE_A, "Board-A", "v1");
    cfg.answer_caps = false;
    let (_p_silent, _, _) = spawn_fake_device(&bus, cfg).await;
    let (_p_alive, _, _) =
        spawn_fake_device(&bus, FakeCanDeviceConfig::v5(DEVICE_B, "Board-B", "v1")).await;

    let host_port = bus.port();
    let mut opts = CanOptions::default();
    opts.reopen = Some(Duration::from_millis(50));
    let host_task = host_port.open(opts).await.unwrap();
    let discovery = CanDiscovery::start_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT);

    // Start an in-flight query for silent DEVICE_A, then transiently disconnect.
    discovery.probe().await.unwrap();
    let evt = timeout(PATIENCE, discovery.recv())
        .await
        .expect("alive device")
        .expect("some");
    assert!(
        matches!(&evt, CanDiscoveryEvent::Discovered(d) if d.device == dev_id(DEVICE_B)),
        "{evt:?}"
    );

    // DEVICE_A's CAPABILITIES_REQ is still in flight; unplug transiently.
    host_port.unplug();

    let first = timeout(PATIENCE, discovery.recv())
        .await
        .expect("disconnect")
        .expect("some");
    assert!(
        matches!(
            first,
            CanDiscoveryEvent::Disconnected {
                retry_in: Some(_),
                ..
            }
        ),
        "{first:?}"
    );

    let second = timeout(PATIENCE, discovery.recv())
        .await
        .expect("reconnect")
        .expect("some");
    assert!(
        matches!(second, CanDiscoveryEvent::Reconnected),
        "{second:?}"
    );

    // Immediately after Reconnected, probing finds DEVICE_B without any stale
    // Failed(ConnectionClosed) event from the interrupted query.
    discovery.probe().await.unwrap();
    let third = timeout(PATIENCE, discovery.recv())
        .await
        .expect("post-reconnect discovery")
        .expect("some");
    assert!(
        matches!(
            &third,
            CanDiscoveryEvent::Discovered(d)
                if d.device == dev_id(DEVICE_B)
                    && matches!(d.capabilities, CanCapabilities::Read(_))
        ),
        "{third:?}"
    );

    discovery.stop().await;
    assert_eq!(host_port.closes(), 2);
}

#[tokio::test(start_paused = true)]
async fn passive_stream_delivers_fatal_disconnect_even_when_event_channel_is_full() {
    const BURST: usize = 80;
    let bus = LoopbackBus::default();
    let dev_task = bus.port().open(CanOptions::default()).await.unwrap();
    let dev_writer = dev_task.writer();

    let host_port = bus.port();
    let host_task = host_port.open(host_options()).await.unwrap();
    let discovery = CanDiscovery::start_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT);

    for i in 0..BURST {
        let id = dev_id(0x02_0000 + i as u32);
        let frame = CanFrame::data(
            0,
            id.discover_reply_id(),
            true,
            false,
            false,
            DiscoverReply::new(4, DISCOVER_FLAG_BOOT).encode().to_vec(),
        );
        dev_writer
            .send_when_ready(frame)
            .await
            .unwrap()
            .await
            .unwrap()
            .unwrap();
    }

    timeout(PATIENCE, async {
        while discovery.events_dropped() < (BURST - EVENT_CHANNEL_CAP) as u64 {
            sleep(TICK).await;
        }
    })
    .await
    .expect("all overflow drops recorded");
    assert_eq!(
        discovery.events_dropped(),
        (BURST - EVENT_CHANNEL_CAP) as u64
    );

    host_port.unplug();

    let mut discovered = 0usize;
    let mut fatal_disconnect = false;
    while let Some(event) = timeout(PATIENCE, discovery.recv()).await.expect("in time") {
        match event {
            CanDiscoveryEvent::Discovered(_) => discovered += 1,
            CanDiscoveryEvent::Disconnected { retry_in: None, .. } => fatal_disconnect = true,
            other => panic!("unexpected event: {other:?}"),
        }
    }
    assert_eq!(discovered, EVENT_CHANNEL_CAP);
    assert!(fatal_disconnect);
    drop(dev_task);
}

#[tokio::test(start_paused = true)]
async fn stop_unblocks_fatal_disconnect_parked_on_full_channel_and_is_cancel_safe() {
    const BURST: usize = 80;
    let bus = LoopbackBus::default();
    let dev_task = bus.port().open(CanOptions::default()).await.unwrap();
    let dev_writer = dev_task.writer();

    let host_port = bus.port();
    let host_task = host_port.open(host_options()).await.unwrap();
    let discovery = CanDiscovery::start_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT);

    for i in 0..BURST {
        let id = dev_id(0x02_0000 + i as u32);
        let frame = CanFrame::data(
            0,
            id.discover_reply_id(),
            true,
            false,
            false,
            DiscoverReply::new(4, DISCOVER_FLAG_BOOT).encode().to_vec(),
        );
        dev_writer
            .send_when_ready(frame)
            .await
            .unwrap()
            .await
            .unwrap()
            .unwrap();
    }
    timeout(PATIENCE, async {
        while discovery.events_dropped() < (BURST - EVENT_CHANNEL_CAP) as u64 {
            sleep(TICK).await;
        }
    })
    .await
    .expect("channel filled");

    host_port.unplug();
    sleep(TICK).await;
    timeout(Duration::from_secs(2), discovery.stop())
        .await
        .expect("stop unblocked parked fatal send");
    assert_eq!(host_port.closes(), 1);
    drop(dev_task);

    let host_port = bus.port();
    host_port.stall_next_write(Duration::from_millis(100));
    let host_task = host_port.open(host_options()).await.unwrap();
    let writer = host_task.writer();
    let discovery = CanDiscovery::start_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT);

    let blocker = CanFrame::data(0, 0x123, false, false, false, vec![1]);
    let _ans = writer.send_when_ready(blocker).await.unwrap();
    sleep(TICK).await;

    assert!(
        timeout(Duration::from_millis(10), discovery.stop())
            .await
            .is_err()
    );
    assert_eq!(host_port.closes(), 0);
    timeout(Duration::from_secs(2), discovery.stop())
        .await
        .expect("second stop finishes");
    assert_eq!(host_port.closes(), 1);
}

#[tokio::test(start_paused = true)]
async fn probe_preserves_send_refused_and_write_failed_causes() {
    let bus = LoopbackBus::default();
    let host_port = bus.port();
    let mut opts = host_options();
    opts.listen_only = true;
    let host_task = host_port.open(opts).await.unwrap();
    let discovery = CanDiscovery::start_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT);

    let err = discovery.probe().await.unwrap_err();
    assert!(
        matches!(
            err,
            Error::CanSendRefused(wslib_can::SendRefused::ListenOnly)
        ),
        "{err:?}"
    );
    discovery.stop().await;

    let host_port = bus.port();
    host_port.fail_next_write(wslib_can::WriteFailed::Panicked);
    let host_task = host_port.open(host_options()).await.unwrap();
    let discovery = CanDiscovery::start_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT);

    let err = discovery.probe().await.unwrap_err();
    assert!(matches!(err, Error::CanWrite(_)), "{err:?}");
    discovery.stop().await;

    // A probe sent during a transient disconnect (reopen backoff) surfaces
    // SendRefused::Disconnected from the answer future, not ConnectionClosed.
    let host_port = bus.port();
    let mut opts = CanOptions::default();
    opts.reopen = Some(Duration::from_secs(5));
    let host_task = host_port.open(opts).await.unwrap();
    let discovery = CanDiscovery::start_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT);

    host_port.unplug();
    let evt = timeout(PATIENCE, discovery.recv())
        .await
        .expect("disconnect")
        .expect("some");
    assert!(matches!(
        evt,
        CanDiscoveryEvent::Disconnected {
            retry_in: Some(_),
            ..
        }
    ));

    let err = discovery.probe().await.unwrap_err();
    assert!(
        matches!(
            err,
            Error::CanSendRefused(wslib_can::SendRefused::Disconnected)
        ),
        "{err:?}"
    );
    discovery.stop().await;

    // A probe queued behind a short in-flight write when stop() runs surfaces
    // SendRefused::Stopped from the answer future.
    let host_port = bus.port();
    host_port.stall_next_write(Duration::from_millis(100));
    let host_task = host_port.open(host_options()).await.unwrap();
    let writer = host_task.writer();
    let discovery = Arc::new(CanDiscovery::start_on(
        host_task,
        BUS.parse().unwrap(),
        COMMAND_TIMEOUT,
    ));

    let blocker = CanFrame::data(0, 0x123, false, false, false, vec![1]);
    let _blocker_answer = writer.send_when_ready(blocker).await.unwrap();

    let prober = Arc::clone(&discovery);
    let probe_task = tokio::spawn(async move { prober.probe().await });
    sleep(TICK).await;
    discovery.stop().await;

    let err = probe_task.await.unwrap().unwrap_err();
    assert!(
        matches!(err, Error::CanSendRefused(wslib_can::SendRefused::Stopped)),
        "{err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_releases_adapter_without_hanging_on_multi_thread_runtime() {
    let bus = LoopbackBus::default();
    for _ in 0..50 {
        let host_port = bus.port();
        let host_task = host_port.open(host_options()).await.unwrap();
        let discovery = CanDiscovery::start_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT);
        timeout(Duration::from_secs(2), discovery.stop())
            .await
            .expect("stop returned without lost wakeup");
        assert_eq!(host_port.closes(), 1);
    }

    let host_port = bus.port();
    let host_task = host_port.open(host_options()).await.unwrap();
    let discovery = CanDiscovery::start_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT);
    drop(discovery);
    timeout(Duration::from_secs(2), async {
        while host_port.closes() == 0 {
            sleep(TICK).await;
        }
    })
    .await
    .expect("drop released adapter");
}

#[tokio::test]
async fn discover_can_and_start_surface_open_and_timeout_errors() {
    let bus: wslib_framelink::CanBus = "slcan=wslib-no-such-port".parse().unwrap();
    let refused = discover_can(&bus, SessionConfig::default(), WINDOW).await;
    assert!(
        matches!(refused, Err(Error::CanOpen(OpenError::NoBitrate(_)))),
        "{refused:?}"
    );

    let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = silent.local_addr().unwrap().port();
    tokio::spawn(async move {
        let held = silent.accept().await;
        std::future::pending::<()>().await;
        drop(held);
    });
    let bus: wslib_framelink::CanBus = format!("gvret={}:{port}", Ipv4Addr::LOCALHOST)
        .parse()
        .unwrap();
    let cfg = SessionConfig {
        connect_timeout: SHORT_CONNECT,
        ..SessionConfig::default()
    };
    let refused = CanDiscovery::start(&bus, cfg).await;
    assert!(
        matches!(refused, Err(Error::Timeout(t)) if t == SHORT_CONNECT),
        "{:?}",
        refused.err()
    );
}

#[tokio::test(start_paused = true)]
async fn one_shot_queues_more_devices_than_concurrent_query_limit() {
    const COUNT: usize = 18;
    let bus = LoopbackBus::default();
    let mut guards = Vec::new();
    for i in 0..COUNT {
        let raw_id = 0x01_0000 + i as u32;
        guards.push(
            spawn_fake_device(
                &bus,
                FakeCanDeviceConfig::v5(raw_id, &format!("Board-{i}"), "v1"),
            )
            .await,
        );
    }

    let host_task = bus.port().open(host_options()).await.unwrap();
    let found = timeout(
        PATIENCE,
        discover_can_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT, WINDOW),
    )
    .await
    .expect("in time")
    .unwrap();

    assert_eq!(found.len(), COUNT);
    for (i, dev) in found.iter().enumerate() {
        assert_eq!(dev.device, dev_id(0x01_0000 + i as u32));
        match &dev.capabilities {
            CanCapabilities::Read(caps) => {
                assert_eq!(caps.board_name(), Some(format!("Board-{i}").as_str()));
            }
            other => panic!("expected Read for device {i}, got {other:?}"),
        }
    }
    drop(guards);
}

#[tokio::test(start_paused = true)]
async fn passive_stream_requeries_when_boot_arrives_during_an_in_flight_query() {
    let bus = LoopbackBus::default();
    let port = bus.port();
    let mut dev_task = port.open(CanOptions::default()).await.unwrap();
    let dev_writer = dev_task.writer();
    let id = dev_id(DEVICE_A);
    let host_link = can_link_config(id);
    let (isotp_link, mut messages) = IsoTpLink::new(
        dev_writer.clone(),
        LinkConfig::new(host_link.bus, host_link.rx_id, host_link.tx_id),
    );

    let isotp_rx = isotp_link.clone();
    tokio::spawn(async move {
        while let Some(event) = dev_task.next_event().await {
            if let CanEvent::Read(reads) = event {
                for read in reads {
                    isotp_rx.feed(&read);
                }
            }
        }
    });

    // Gate the first CAPABILITIES_REQ so a BOOT announce arrives while it is in flight.
    let (first_seen_tx, first_seen_rx) = tokio::sync::oneshot::channel();
    let (release_first_tx, release_first_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut first_seen = Some(first_seen_tx);
        let mut release_first = Some(release_first_rx);
        let mut count = 0usize;
        while let Some(message) = messages.recv().await {
            for block in CobsDecoder::new().feed(&message) {
                let req = parse_unstuffed(&block.bytes).unwrap();
                if req.msg_type == MSG_CAPABILITIES_REQ {
                    count += 1;
                    if count == 1 {
                        let _ = first_seen.take().unwrap().send(());
                        let _ = release_first.take().unwrap().await;
                    }
                    let rev = if count == 1 { "v1" } else { "v2" };
                    let payload = caps_payload("Board", rev, &id.to_string(), 1024);
                    let reply =
                        build_frame(MSG_CAPABILITIES_RESP, FLAG_RESPONSE, req.seq, &payload);
                    let _ = isotp_link.send(&reply).await;
                }
            }
        }
    });

    let host_task = bus.port().open(host_options()).await.unwrap();
    let discovery = CanDiscovery::start_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT);
    assert_eq!(discovery.bus().to_string(), BUS);

    // First reply (probe reply) starts an in-flight CAPABILITIES_REQ.
    let probe_reply = CanFrame::data(
        0,
        id.discover_reply_id(),
        true,
        false,
        false,
        DiscoverReply::new(PROTOCOL_VERSION, 0).encode().to_vec(),
    );
    dev_writer
        .send_when_ready(probe_reply)
        .await
        .unwrap()
        .await
        .unwrap()
        .unwrap();

    timeout(PATIENCE, first_seen_rx)
        .await
        .expect("first CAPABILITIES_REQ seen")
        .unwrap();

    // While the first query is in flight, emit an unsolicited BOOT announce.
    let boot_reply = CanFrame::data(
        0,
        id.discover_reply_id(),
        true,
        false,
        false,
        DiscoverReply::new(PROTOCOL_VERSION, DISCOVER_FLAG_BOOT)
            .encode()
            .to_vec(),
    );
    dev_writer
        .send_when_ready(boot_reply)
        .await
        .unwrap()
        .await
        .unwrap()
        .unwrap();
    sleep(TICK).await;
    let _ = release_first_tx.send(());

    let first = timeout(PATIENCE, discovery.recv())
        .await
        .expect("first event")
        .expect("some");
    let second = timeout(PATIENCE, discovery.recv())
        .await
        .expect("second event")
        .expect("some");

    match first {
        CanDiscoveryEvent::Discovered(d) => {
            assert!(!d.is_boot());
            assert!(
                matches!(&d.capabilities, CanCapabilities::Read(c) if c.board_revision() == Some("v1"))
            );
        }
        other => panic!("expected first Discovered, got {other:?}"),
    }
    match second {
        CanDiscoveryEvent::Discovered(d) => {
            assert!(d.is_boot());
            assert!(
                matches!(&d.capabilities, CanCapabilities::Read(c) if c.board_revision() == Some("v2"))
            );
        }
        other => panic!("expected second Discovered, got {other:?}"),
    }

    discovery.stop().await;
}

#[tokio::test(start_paused = true)]
async fn passive_stream_counts_dropped_events_when_reader_falls_behind() {
    const BURST: usize = 80;
    let bus = LoopbackBus::default();
    let dev_task = bus.port().open(CanOptions::default()).await.unwrap();
    let dev_writer = dev_task.writer();

    let host_task = bus.port().open(host_options()).await.unwrap();
    let discovery = CanDiscovery::start_on(host_task, BUS.parse().unwrap(), COMMAND_TIMEOUT);

    // Send BURST mismatched-version replies (emitted immediately) without reading.
    for i in 0..BURST {
        let id = dev_id(0x02_0000 + i as u32);
        let frame = CanFrame::data(
            0,
            id.discover_reply_id(),
            true,
            false,
            false,
            DiscoverReply::new(4, DISCOVER_FLAG_BOOT).encode().to_vec(),
        );
        dev_writer
            .send_when_ready(frame)
            .await
            .unwrap()
            .await
            .unwrap()
            .unwrap();
    }

    timeout(PATIENCE, async {
        while discovery.events_dropped() < (BURST - EVENT_CHANNEL_CAP) as u64 {
            sleep(TICK).await;
        }
    })
    .await
    .expect("overflow recorded");

    assert_eq!(
        discovery.events_dropped(),
        (BURST - EVENT_CHANNEL_CAP) as u64
    );
    let mut received = 0usize;
    discovery.stop().await;
    while let Some(event) = discovery.recv().await {
        assert!(matches!(event, CanDiscoveryEvent::Discovered(_)));
        received += 1;
    }
    assert_eq!(received, EVENT_CHANNEL_CAP);
    drop(dev_task);
}

#[tokio::test(start_paused = true)]
async fn one_shot_drains_buffered_replies_at_window_expiry_and_bounds_window() {
    let bus = LoopbackBus::default();
    let dev_task = bus.port().open(CanOptions::default()).await.unwrap();
    let dev_writer = dev_task.writer();

    let host_task = bus.port().open(host_options()).await.unwrap();
    let reply = CanFrame::data(
        0,
        dev_id(DEVICE_A).discover_reply_id(),
        true,
        false,
        false,
        DiscoverReply::new(4, DISCOVER_FLAG_BOOT).encode().to_vec(),
    );
    dev_writer
        .send_when_ready(reply)
        .await
        .unwrap()
        .await
        .unwrap()
        .unwrap();
    sleep(TICK).await;

    let started = Instant::now();
    let found = timeout(
        PATIENCE,
        discover_can_on(
            host_task,
            BUS.parse().unwrap(),
            COMMAND_TIMEOUT,
            Duration::ZERO,
        ),
    )
    .await
    .expect("in time")
    .unwrap();

    assert!(started.elapsed() < TICK);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].device, dev_id(DEVICE_A));
    assert!(matches!(
        found[0].capabilities,
        CanCapabilities::UnsupportedVersion(4)
    ));
    drop(dev_task);
}
