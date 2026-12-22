//! A device's end of the link, sans-io, for a device that streams its CAN
//! interfaces and holds no rules or signals of its own. Feed it what the link
//! reads with [`DeviceSession::receive`], act on what [`DeviceSession::poll`]
//! returns, and write what [`DeviceSession::take_output`] returns. It reads
//! no clock: a frame's timestamp is the caller's.

use std::collections::{BTreeSet, VecDeque};

use wslib_framing::cobs::{self, CobsDecoder};

use crate::Error;
use crate::capabilities::{Capabilities, Interface, Meta, MetaValue};
use crate::dsig::SignalInfo;
use crate::frame::{self, HEADER_SIZE, build_frame};
use crate::frame_def::{CAN_FLAG_FD, CAN_FLAG_RTR};
use crate::stream::{
    self, BatchFrameEntry, BatchNack, CanFilter, FrameMetadata, Rs485FramingMode, StreamConfig,
    StreamFrame,
};
use crate::types::*;

/// The inverse of `capabilities::decode_capabilities`, an integer in the
/// fewest of 1, 2 or 4 bytes. More than 255 entries in a list, or a value
/// longer than 255 bytes, is refused.
pub fn encode_capabilities(caps: &Capabilities) -> Result<Vec<u8>, Error> {
    fn count(len: usize) -> Result<u8, Error> {
        u8::try_from(len).map_err(|_| Error::InvalidPayload("more than 255 capability entries"))
    }
    fn metas(out: &mut Vec<u8>, metas: &[Meta]) -> Result<(), Error> {
        out.push(count(metas.len())?);
        for meta in metas {
            let value = match meta.value {
                MetaValue::Integer(v) => match (u8::try_from(v), u16::try_from(v)) {
                    (Ok(byte), _) => vec![byte],
                    (_, Ok(half)) => half.to_le_bytes().to_vec(),
                    _ => v.to_le_bytes().to_vec(),
                },
                MetaValue::Bytes(ref bytes) => bytes.clone(),
            };
            let len = u8::try_from(value.len())
                .map_err(|_| Error::InvalidPayload("capability value longer than 255 bytes"))?;
            out.extend_from_slice(&[meta.id, meta.quantity, len]);
            out.extend_from_slice(&value);
        }
        Ok(())
    }

    let mut out = Vec::new();
    metas(&mut out, &caps.device_meta)?;
    out.push(count(caps.interfaces.len())?);
    for iface in &caps.interfaces {
        out.extend_from_slice(&[iface.index, iface.iface_type]);
        metas(&mut out, &iface.meta)?;
    }
    out.push(count(caps.peripherals.len())?);
    for periph in &caps.peripherals {
        out.extend_from_slice(&[periph.index, periph.kind]);
        metas(&mut out, &periph.meta)?;
    }
    Ok(out)
}

/// The inverse of `dsig::parse_list_response`; the caller pages, as a
/// payload holds at most 1872 signals.
pub fn build_list_response(total: u16, offset: u16, signals: &[SignalInfo]) -> Vec<u8> {
    let mut buf = Vec::new();
    for half in [total, offset, signals.len() as u16] {
        buf.extend_from_slice(&half.to_le_bytes());
    }
    for s in signals {
        buf.extend_from_slice(&s.signal_id.to_le_bytes());
        buf.extend_from_slice(&[
            s.target_type,
            s.target_index,
            s.role,
            s.quantity,
            s.aspect,
            s.channel,
            s.flags,
            s.value_type,
            s.value_len,
        ]);
        buf.extend_from_slice(&s.scale.to_le_bytes());
        buf.extend_from_slice(&s.offset.to_le_bytes());
        buf.extend_from_slice(&s.min_raw.to_le_bytes());
        buf.extend_from_slice(&s.max_raw.to_le_bytes());
    }
    buf
}

/// The inverse of `stream::build_stream_start`. A config is told apart by
/// its length: a CAN one is `1 + 9 × count` bytes, an RS-485 one 3.
pub fn parse_stream_start(payload: &[u8]) -> Result<(u8, Option<StreamConfig>), Error> {
    const CAN_FILTER_LEN: usize = 9;

    let [iface_index, config_len, ref rest @ ..] = *payload else {
        return Err(Error::InvalidPayload("truncated: STREAM_START header"));
    };
    let config = rest
        .get(..usize::from(config_len))
        .ok_or(Error::InvalidPayload("truncated: STREAM_START config"))?;
    let config = match *config {
        [] => None,
        [count, ref filters @ ..] if filters.len() == usize::from(count) * CAN_FILTER_LEN => {
            Some(StreamConfig::Can {
                filters: filters
                    .as_chunks::<CAN_FILTER_LEN>()
                    .0
                    .iter()
                    .map(|&[i0, i1, i2, i3, m0, m1, m2, m3, flags]| CanFilter {
                        can_id: u32::from_le_bytes([i0, i1, i2, i3]),
                        can_mask: u32::from_le_bytes([m0, m1, m2, m3]),
                        flags,
                    })
                    .collect(),
            })
        }
        [mode, low, high] => Some(StreamConfig::Rs485 {
            mode: Rs485FramingMode::from_u8(mode)?,
            param: u16::from_le_bytes([low, high]),
        }),
        _ => {
            return Err(Error::InvalidPayload(
                "STREAM_START config of no known shape",
            ));
        }
    };
    Ok((iface_index, config))
}

/// The inverse of `stream::build_stream_stop`.
pub fn parse_stream_stop(payload: &[u8]) -> Result<u8, Error> {
    payload
        .first()
        .copied()
        .ok_or(Error::InvalidPayload("truncated: STREAM_STOP"))
}

const TIMESTAMP_LEN: usize = 8;
const COUNT_LEN: usize = 2;
/// An entry's iface, meta_len and data_len.
const ENTRY_FIXED_LEN: usize = 4;

/// The inverse of `stream::build_frame_tx_batch`.
pub fn parse_frame_tx_batch(payload: &[u8]) -> Result<Vec<BatchFrameEntry>, Error> {
    let [low, high, ref rest @ ..] = *payload else {
        return Err(Error::InvalidPayload("truncated: FRAME_TX_BATCH count"));
    };
    let mut rest = rest;
    (0..u16::from_le_bytes([low, high]))
        .map(|_| {
            let (entry, tail) = rest.split_at(untimed_entry_len(rest).min(rest.len()));
            rest = tail;
            let mut timed = vec![0; TIMESTAMP_LEN];
            timed.extend_from_slice(entry);
            stream::parse_frame_tx(&timed).map(untimed)
        })
        .collect()
}

/// A data length code valid for the frame's flags that carries `data_len`
/// bytes. A remote frame carries the code's length or nothing: the firmware
/// streams one with its code's length of data and sends none.
fn dlc_fits(dlc: u8, flags: u8, data_len: usize) -> bool {
    const MAX_FD_DLC: u8 = 15;
    const MAX_CLASSIC_DLC: u8 = 8;

    let fd = flags & CAN_FLAG_FD != 0;
    if dlc > MAX_FD_DLC || (dlc > MAX_CLASSIC_DLC && !fd) {
        return false;
    }
    data_len == wslib_can::dlc_to_len(dlc, fd) || (flags & CAN_FLAG_RTR != 0 && data_len == 0)
}

fn untimed(frame: StreamFrame) -> BatchFrameEntry {
    BatchFrameEntry {
        iface_index: frame.iface_index,
        metadata: frame.metadata,
        data: frame.data,
    }
}

/// What `entry`'s header says it takes.
fn untimed_entry_len(entry: &[u8]) -> usize {
    let meta_len = entry.get(1).map_or(0, |&len| usize::from(len));
    let data_len = entry
        .get(2 + meta_len..ENTRY_FIXED_LEN + meta_len)
        .map_or(0, |len| usize::from(u16::from_le_bytes([len[0], len[1]])));
    ENTRY_FIXED_LEN + meta_len + data_len
}

const MAX_FRAME_RX_ENTRIES_LEN: usize = u16::MAX as usize - COUNT_LEN;

/// The bytes `frame` takes in a FRAME_RX.
pub fn frame_rx_entry_len(frame: &StreamFrame) -> usize {
    let meta_len = match frame.metadata {
        FrameMetadata::Can { .. } => 6,
        FrameMetadata::Rs485 { .. } => 1,
        _ => 0,
    };
    TIMESTAMP_LEN + ENTRY_FIXED_LEN + meta_len + frame.data.len()
}

/// FRAME_RX payloads holding `frames` in order, each within the u16 length
/// field. A frame that fits none is [`Error::FrameTooLong`].
pub fn split_frame_rx(frames: &[StreamFrame]) -> Result<Vec<Vec<u8>>, Error> {
    let mut payloads = Vec::new();
    let mut start = 0;
    let mut entries_len = 0;
    for (index, frame) in frames.iter().enumerate() {
        let len = frame_rx_entry_len(frame);
        if len > MAX_FRAME_RX_ENTRIES_LEN {
            return Err(Error::FrameTooLong {
                index,
                len,
                max: MAX_FRAME_RX_ENTRIES_LEN,
            });
        }
        if entries_len + len > MAX_FRAME_RX_ENTRIES_LEN {
            payloads.push(stream::build_frame_rx_batch(&frames[start..index]));
            start = index;
            entries_len = 0;
        }
        entries_len += len;
    }
    if start < frames.len() {
        payloads.push(stream::build_frame_rx_batch(&frames[start..]));
    }
    Ok(payloads)
}

/// What a device with no board file reports of itself.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DeviceProfile {
    pub board_name: String,
    pub board_revision: String,
    pub device_id: Option<String>,
    /// The most frames a host puts in one FRAME_TX_BATCH; a host assumes 4
    /// without it.
    pub tx_queue_depth: Option<u16>,
    pub interfaces: Vec<CanInterface>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CanInterface {
    pub index: u8,
    pub fd: bool,
    /// Sent as the interface's `META_CAN_MAX_DLC`, as given.
    pub max_dlc: Option<u8>,
}

impl CanInterface {
    pub fn can(index: u8) -> Self {
        Self {
            index,
            fd: false,
            max_dlc: None,
        }
    }

    pub fn can_fd(index: u8) -> Self {
        Self {
            fd: true,
            ..Self::can(index)
        }
    }
}

impl DeviceProfile {
    /// No device id, queue depth or interfaces; set the fields to add them.
    pub fn new(board_name: impl Into<String>, board_revision: impl Into<String>) -> Self {
        Self {
            board_name: board_name.into(),
            board_revision: board_revision.into(),
            device_id: None,
            tx_queue_depth: None,
            interfaces: Vec::new(),
        }
    }

    pub fn capabilities(&self) -> Capabilities {
        let text = |id, value: &str| Meta {
            id,
            quantity: QTY_STRING,
            value: MetaValue::Bytes(value.as_bytes().to_vec()),
        };
        let mut device_meta = vec![
            text(META_BOARD_NAME, &self.board_name),
            text(META_BOARD_REVISION, &self.board_revision),
        ];
        device_meta.extend(self.device_id.as_deref().map(|id| text(META_DEVICE_ID, id)));
        let count = |id, value: u16| Meta {
            id,
            quantity: QTY_COUNT,
            value: MetaValue::Integer(value.into()),
        };
        device_meta.extend(
            self.tx_queue_depth
                .map(|depth| count(META_TX_QUEUE_DEPTH, depth)),
        );
        Capabilities {
            device_meta,
            interfaces: self
                .interfaces
                .iter()
                .map(|iface| Interface {
                    index: iface.index,
                    iface_type: if iface.fd { IFACE_CANFD } else { IFACE_CAN },
                    meta: iface
                        .max_dlc
                        .map(|dlc| count(META_CAN_MAX_DLC, dlc.into()))
                        .into_iter()
                        .collect(),
                })
                .collect(),
            peripherals: Vec::new(),
        }
    }
}

/// A PONG answering the PING `seq`.
pub fn pong(seq: u8) -> Vec<u8> {
    build_frame(MSG_PONG, FLAG_RESPONSE, seq, &[])
}

pub fn ack(seq: u8) -> Vec<u8> {
    build_frame(MSG_ACK, FLAG_RESPONSE, seq, &[])
}

/// A NACK of the error code alone; to a FRAME_TX_BATCH, it refused the batch
/// unread.
pub fn nack(seq: u8, code: u8) -> Vec<u8> {
    build_frame(MSG_NACK, FLAG_RESPONSE | FLAG_ERROR, seq, &[code])
}

/// A NACK to a FRAME_TX_BATCH that accepted its first `refused.accepted`
/// frames.
pub fn batch_nack(seq: u8, refused: BatchNack) -> Vec<u8> {
    let mut payload = vec![refused.code];
    payload.extend_from_slice(&refused.accepted.to_le_bytes());
    build_frame(MSG_NACK, FLAG_RESPONSE | FLAG_ERROR, seq, &payload)
}

/// What the caller acts on. The session has answered every event but
/// [`DeviceEvent::Transmit`] already.
#[derive(Debug)]
#[non_exhaustive]
pub enum DeviceEvent {
    CapabilitiesAsked,
    /// Also for an interface already streaming. Its filters are the caller's
    /// to apply.
    StreamStarted {
        iface_index: u8,
        config: Option<StreamConfig>,
    },
    StreamStopped {
        iface_index: u8,
    },
    Transmit(Transmit),
    /// A frame of this protocol version, refused with `ERR_VERSION`.
    VersionRefused(u8),
    /// A frame that unstuffed but did not parse, dropped.
    Unreadable(Error),
}

/// CAN frames for the bus, on interfaces the device has, owed
/// [`DeviceSession::accept`] or [`DeviceSession::refuse`]. Never empty. Each
/// frame's `dlc` is a valid data length code for it, carrying exactly its
/// data, or none for a remote frame.
#[derive(Debug)]
#[must_use = "the host waits for the answer"]
pub struct Transmit {
    pub frames: Vec<BatchFrameEntry>,
    seq: u8,
    batch: bool,
    ack_requested: bool,
}

/// Capabilities encoded once, for every session a device serves.
#[derive(Debug, Clone)]
pub struct EncodedCapabilities {
    payload: Vec<u8>,
    interfaces: Vec<(u8, u8)>,
}

impl EncodedCapabilities {
    /// Fails as [`encode_capabilities`] does.
    pub fn new(capabilities: &Capabilities) -> Result<Self, Error> {
        Ok(Self {
            payload: encode_capabilities(capabilities)?,
            interfaces: capabilities
                .interfaces
                .iter()
                .map(|iface| (iface.index, iface.iface_type))
                .collect(),
        })
    }
}

#[derive(Debug)]
pub struct DeviceSession {
    capabilities: EncodedCapabilities,
    decoder: CobsDecoder,
    events: VecDeque<DeviceEvent>,
    streaming: BTreeSet<u8>,
    pending: Vec<StreamFrame>,
    output: Vec<u8>,
}

impl DeviceSession {
    pub fn new(capabilities: EncodedCapabilities) -> Self {
        Self {
            capabilities,
            decoder: CobsDecoder::with_max_frame_len(cobs::max_stuffed_len(
                HEADER_SIZE + usize::from(u16::MAX),
            )),
            events: VecDeque::new(),
            streaming: BTreeSet::new(),
            pending: Vec::new(),
            output: Vec::new(),
        }
    }

    pub fn receive(&mut self, bytes: &[u8]) {
        for block in self.decoder.feed(bytes) {
            self.handle(&block.bytes);
        }
    }

    pub fn poll(&mut self) -> Option<DeviceEvent> {
        self.events.pop_front()
    }

    /// ACKs the frames as sent, if the host asked for an ACK.
    pub fn accept(&mut self, transmit: Transmit) {
        if transmit.ack_requested {
            self.output.extend(ack(transmit.seq));
        }
    }

    /// NACKs with `code`, the first `accepted` frames sent; `accepted` is held
    /// below the frame count, and a lone FRAME_TX's NACK carries no count.
    pub fn refuse(&mut self, transmit: Transmit, code: u8, accepted: usize) {
        let accepted = accepted.min(transmit.frames.len() - 1);
        let accepted = u16::try_from(accepted).expect("a batch counts its frames in a u16");
        self.refuse_transmit(transmit.seq, transmit.batch, code, accepted);
    }

    pub fn is_streaming(&self, iface_index: u8) -> bool {
        self.streaming.contains(&iface_index)
    }

    /// False, and the frame dropped, when its interface is not streaming or
    /// it is longer than one FRAME_RX holds. A CAN frame's `dlc` is its data
    /// length code, which the session sends as given.
    pub fn queue_frame(&mut self, frame: StreamFrame) -> bool {
        let queued = self.is_streaming(frame.iface_index)
            && frame_rx_entry_len(&frame) <= MAX_FRAME_RX_ENTRIES_LEN;
        if queued {
            self.pending.push(frame);
        }
        queued
    }

    pub fn pending_frames(&self) -> usize {
        self.pending.len()
    }

    /// Moves the queued frames to the output, in as few FRAME_RX as hold them.
    pub fn flush_frames(&mut self) {
        let payloads =
            split_frame_rx(&self.pending).expect("queue_frame holds only frames a FRAME_RX holds");
        for payload in payloads {
            self.output
                .extend(build_frame(MSG_FRAME_RX, FLAG_NONE, 0, &payload));
        }
        self.pending.clear();
    }

    /// The bytes to write to the host, in order.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    fn handle(&mut self, block: &[u8]) {
        let request = match frame::parse_unstuffed(block) {
            Ok(request) => request,
            Err(Error::UnsupportedVersion(version)) => {
                const SEQ_OFFSET: usize = 2;
                self.output.extend(nack(block[SEQ_OFFSET], ERR_VERSION));
                self.events.push_back(DeviceEvent::VersionRefused(version));
                return;
            }
            Err(unreadable) => {
                self.events.push_back(DeviceEvent::Unreadable(unreadable));
                return;
            }
        };
        let seq = request.seq;
        let ack_requested = request.flags & FLAG_ACK_REQ != 0;
        match request.msg_type {
            MSG_PING => self.output.extend(pong(seq)),
            MSG_CAPABILITIES_REQ => {
                self.output.extend(build_frame(
                    MSG_CAPABILITIES_RESP,
                    FLAG_RESPONSE,
                    seq,
                    &self.capabilities.payload,
                ));
                self.events.push_back(DeviceEvent::CapabilitiesAsked);
            }
            MSG_DSIG_LIST => self.output.extend(build_frame(
                MSG_DSIG_LIST_RESP,
                FLAG_RESPONSE,
                seq,
                &build_list_response(0, 0, &[]),
            )),
            MSG_STREAM_START => self.start_stream(seq, &request.payload),
            MSG_STREAM_STOP => match parse_stream_stop(&request.payload) {
                Err(_) => self.output.extend(nack(seq, ERR_INVALID_PAYLOAD)),
                Ok(iface_index) => {
                    if self.streaming.remove(&iface_index) {
                        self.drop_pending(iface_index);
                        self.events
                            .push_back(DeviceEvent::StreamStopped { iface_index });
                    }
                    self.output.extend(ack(seq));
                }
            },
            MSG_FRAME_TX => {
                let frames =
                    stream::parse_frame_tx(&request.payload).map(|frame| vec![untimed(frame)]);
                self.transmit(seq, false, ack_requested, frames);
            }
            MSG_FRAME_TX_BATCH => {
                let frames = parse_frame_tx_batch(&request.payload);
                self.transmit(seq, true, ack_requested, frames);
            }
            _ => self.output.extend(nack(seq, ERR_UNKNOWN_TYPE)),
        }
    }

    /// A restart drops what was queued under the old filters, so nothing
    /// queued before it follows its ACK.
    fn start_stream(&mut self, seq: u8, payload: &[u8]) {
        let Ok((iface_index, config)) = parse_stream_start(payload) else {
            self.output.extend(nack(seq, ERR_INVALID_PAYLOAD));
            return;
        };
        let Some(iface_type) = self.iface_type(iface_index) else {
            self.output.extend(nack(seq, ERR_INVALID_INTERFACE));
            return;
        };
        let fits = match config {
            None => true,
            Some(StreamConfig::Can { .. }) => {
                matches!(iface_type, IFACE_CAN | IFACE_CANFD | IFACE_HOST)
            }
            Some(StreamConfig::Rs485 { .. }) => iface_type == IFACE_RS485,
        };
        if !fits {
            self.output.extend(nack(seq, ERR_INVALID_PAYLOAD));
            return;
        }
        self.streaming.insert(iface_index);
        self.drop_pending(iface_index);
        self.output.extend(ack(seq));
        self.events.push_back(DeviceEvent::StreamStarted {
            iface_index,
            config,
        });
    }

    fn drop_pending(&mut self, iface_index: u8) {
        self.pending
            .retain(|frame| frame.iface_index != iface_index);
    }

    fn transmit(
        &mut self,
        seq: u8,
        batch: bool,
        ack_requested: bool,
        frames: Result<Vec<BatchFrameEntry>, Error>,
    ) {
        let Ok(frames) = frames else {
            self.output.extend(nack(seq, ERR_INVALID_PAYLOAD));
            return;
        };
        let transmit = Transmit {
            frames,
            seq,
            batch,
            ack_requested,
        };
        match transmit.frames.iter().find_map(|f| self.refusal(f)) {
            Some(code) => self.refuse_transmit(seq, batch, code, 0),
            None if transmit.frames.is_empty() => self.accept(transmit),
            None => self.events.push_back(DeviceEvent::Transmit(transmit)),
        }
    }

    fn refusal(&self, frame: &BatchFrameEntry) -> Option<u8> {
        if !matches!(
            self.iface_type(frame.iface_index),
            Some(IFACE_CAN | IFACE_CANFD)
        ) {
            return Some(ERR_INVALID_INTERFACE);
        }
        match frame.metadata {
            FrameMetadata::Can { dlc, flags, .. } if dlc_fits(dlc, flags, frame.data.len()) => None,
            _ => Some(ERR_INVALID_PAYLOAD),
        }
    }

    fn refuse_transmit(&mut self, seq: u8, batch: bool, code: u8, accepted: u16) {
        self.output.extend(if batch {
            batch_nack(seq, BatchNack { code, accepted })
        } else {
            nack(seq, code)
        });
    }

    fn iface_type(&self, iface_index: u8) -> Option<u8> {
        self.capabilities
            .interfaces
            .iter()
            .find(|(index, _)| *index == iface_index)
            .map(|(_, iface_type)| *iface_type)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::{Peripheral, decode_capabilities};
    use crate::dsig::{build_list_request, parse_list_response};
    use crate::frame::{Frame, parse_unstuffed};
    use crate::stream::{
        build_frame_tx, build_frame_tx_batch, build_stream_start, build_stream_stop,
        parse_batch_nack, parse_frame_rx,
    };

    const SEQ: u8 = 0x2A;
    const CAN0: u8 = 0;
    const CANFD1: u8 = 1;
    const ABSENT: u8 = 7;

    const CAN0_MAX_DLC: u8 = 8;
    const RS485_2: u8 = 2;

    fn profile() -> DeviceProfile {
        let mut can0 = CanInterface::can(CAN0);
        can0.max_dlc = Some(CAN0_MAX_DLC);
        let mut profile = DeviceProfile::new("Bench Gateway", "r2");
        profile.device_id = Some("9C1C".into());
        profile.tx_queue_depth = Some(16);
        profile.interfaces = vec![can0, CanInterface::can_fd(CANFD1)];
        profile
    }

    fn session() -> DeviceSession {
        DeviceSession::new(EncodedCapabilities::new(&profile().capabilities()).unwrap())
    }

    fn frames_in(wire: &[u8]) -> Vec<Frame> {
        CobsDecoder::new()
            .feed(wire)
            .iter()
            .map(|block| parse_unstuffed(&block.bytes).unwrap())
            .collect()
    }

    fn only_reply(session: &mut DeviceSession) -> Frame {
        let mut replies = frames_in(&session.take_output());
        assert_eq!(replies.len(), 1, "{replies:?}");
        replies.remove(0)
    }

    fn ask(session: &mut DeviceSession, msg_type: u8, flags: u8, payload: &[u8]) -> Frame {
        session.receive(&build_frame(msg_type, flags, SEQ, payload));
        only_reply(session)
    }

    fn assert_nack(reply: &Frame, payload: &[u8]) {
        assert_eq!(
            (reply.msg_type, reply.flags, reply.seq),
            (MSG_NACK, FLAG_RESPONSE | FLAG_ERROR, SEQ)
        );
        assert_eq!(reply.payload, payload);
    }

    fn can(iface_index: u8, can_id: u32) -> BatchFrameEntry {
        BatchFrameEntry {
            iface_index,
            metadata: FrameMetadata::Can {
                can_id,
                dlc: 2,
                flags: 0,
            },
            data: vec![0xAB, 0xCD],
        }
    }

    fn received(iface_index: u8, data_len: usize) -> StreamFrame {
        StreamFrame {
            timestamp_us: 1_234,
            iface_index,
            metadata: FrameMetadata::Can {
                can_id: 0x123,
                dlc: 8,
                flags: 0,
            },
            data: vec![0x55; data_len],
        }
    }

    fn started(session: &mut DeviceSession, iface_index: u8) {
        ask(
            session,
            MSG_STREAM_START,
            FLAG_ACK_REQ,
            &build_stream_start(iface_index, None),
        );
        assert!(matches!(
            session.poll(),
            Some(DeviceEvent::StreamStarted { .. })
        ));
    }

    fn transmit_event(session: &mut DeviceSession) -> Transmit {
        match session.poll() {
            Some(DeviceEvent::Transmit(transmit)) => transmit,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn capabilities_encode_as_they_decode() {
        let mut caps = profile().capabilities();
        caps.device_meta.push(Meta {
            id: META_MAX_FILE_CHUNK,
            quantity: QTY_COUNT,
            value: MetaValue::Integer(70_000),
        });
        caps.interfaces[0].meta.push(Meta {
            id: META_CAN_MAX_DLC,
            quantity: QTY_COUNT,
            value: MetaValue::Integer(0x1FF),
        });
        caps.peripherals.push(Peripheral {
            index: 0,
            kind: PERIPH_KIND_SENSOR,
            meta: Vec::new(),
        });

        let decoded = decode_capabilities(&encode_capabilities(&caps).unwrap()).unwrap();

        assert_eq!(format!("{decoded:?}"), format!("{caps:?}"));
    }

    #[test]
    fn a_capability_value_longer_than_its_length_byte_is_refused() {
        let mut caps = profile().capabilities();
        caps.device_meta[0].value = MetaValue::Bytes(vec![b'x'; 256]);
        assert!(encode_capabilities(&caps).is_err());
        assert!(EncodedCapabilities::new(&caps).is_err());
    }

    #[test]
    fn a_profile_reports_what_a_host_identifies_a_device_by() {
        let caps = profile().capabilities();
        assert_eq!(caps.board_name(), Some("Bench Gateway"));
        assert_eq!(caps.board_revision(), Some("r2"));
        assert_eq!(caps.device_id(), Some("9C1C"));
        assert_eq!(caps.tx_queue_depth(), Some(16));
        assert_eq!(caps.iface_type(CAN0), Some(IFACE_CAN));
        assert_eq!(caps.iface_type(CANFD1), Some(IFACE_CANFD));
        assert_eq!(caps.iface_can_max_dlc(CAN0), Some(CAN0_MAX_DLC));
        assert_eq!(caps.iface_can_max_dlc(CANFD1), None);
        assert!(caps.peripherals.is_empty());
    }

    #[test]
    fn replies_answer_their_request_by_flag_and_seq() {
        for (wire, msg_type, flags) in [
            (pong(SEQ), MSG_PONG, FLAG_RESPONSE),
            (ack(SEQ), MSG_ACK, FLAG_RESPONSE),
            (
                nack(SEQ, ERR_READ_ONLY),
                MSG_NACK,
                FLAG_RESPONSE | FLAG_ERROR,
            ),
        ] {
            let frame = frames_in(&wire).remove(0);
            assert_eq!(
                (frame.msg_type, frame.flags, frame.seq),
                (msg_type, flags, SEQ)
            );
        }
    }

    #[test]
    fn batch_nacks_read_back_as_the_host_reads_them() {
        let refused = BatchNack {
            code: ERR_RESOURCE_FULL,
            accepted: 3,
        };
        let partial = frames_in(&batch_nack(SEQ, refused)).remove(0);
        assert_eq!(parse_batch_nack(&partial.payload, 4), Ok(refused));

        let unread = frames_in(&nack(SEQ, ERR_INVALID_PAYLOAD)).remove(0);
        assert_eq!(
            parse_batch_nack(&unread.payload, 4),
            Ok(BatchNack {
                code: ERR_INVALID_PAYLOAD,
                accepted: 0
            })
        );
    }

    #[test]
    fn a_signal_list_reads_back_whole_empty_or_populated() {
        let empty = parse_list_response(&build_list_response(0, 0, &[])).unwrap();
        assert!(empty.signals.is_empty() && empty.is_complete());

        let signal = SignalInfo {
            signal_id: 0xFF01,
            target_type: SIGNAL_TARGET_INTERFACE,
            target_index: CAN0,
            role: ROLE_CONFIG,
            quantity: QTY_DATARATE,
            aspect: ASPECT_DEFAULT,
            channel: SIGNAL_CHANNEL_NONE,
            flags: DSIG_FLAG_WRITABLE,
            value_type: 4,
            value_len: 4,
            scale: 0.5,
            offset: -1.0,
            min_raw: -7,
            max_raw: 1_000_000,
        };
        let page =
            parse_list_response(&build_list_response(3, 2, std::slice::from_ref(&signal))).unwrap();
        assert_eq!((page.total, page.offset), (3, 2));
        assert_eq!(format!("{:?}", page.signals), format!("{:?}", [signal]));
    }

    #[test]
    fn stream_start_and_stop_parse_what_the_host_builds() {
        let configs = [
            None,
            Some(StreamConfig::Can { filters: vec![] }),
            Some(StreamConfig::Can {
                filters: vec![
                    CanFilter {
                        can_id: 0x100,
                        can_mask: 0x7FF,
                        flags: 0,
                    },
                    CanFilter {
                        can_id: 0x18AB_CDEF,
                        can_mask: 0x1FFF_FFFF,
                        flags: crate::frame_def::CAN_FLAG_EXTENDED,
                    },
                ],
            }),
            Some(StreamConfig::Rs485 {
                mode: Rs485FramingMode::FixedChunk,
                param: 256,
            }),
        ];
        for config in configs {
            let payload = build_stream_start(CANFD1, config.clone());
            assert_eq!(parse_stream_start(&payload), Ok((CANFD1, config)));
        }
        assert_eq!(parse_stream_stop(&build_stream_stop(CANFD1)), Ok(CANFD1));
        assert!(parse_stream_start(&[CAN0, 2, 1]).is_err());
        assert!(parse_stream_start(&[CAN0, 2, 0, 0]).is_err());
        assert!(parse_stream_stop(&[]).is_err());
    }

    #[test]
    fn a_transmit_batch_parses_what_the_host_builds() {
        let frames = vec![can(CAN0, 0x100), can(CANFD1, 0x18FF_00FE)];
        assert_eq!(
            parse_frame_tx_batch(&build_frame_tx_batch(&frames)),
            Ok(frames.clone())
        );
        let mut truncated = build_frame_tx_batch(&frames);
        truncated.pop();
        assert!(parse_frame_tx_batch(&truncated).is_err());
        assert!(parse_frame_tx_batch(&[1]).is_err());
        assert!(parse_frame_tx_batch(&[1, 0]).is_err());
    }

    const LONGEST_ONE_FRAME_DATA: usize = 65_515;

    #[test]
    fn frame_rx_splits_at_the_u16_length() {
        let longest = received(CAN0, LONGEST_ONE_FRAME_DATA);
        let payloads = split_frame_rx(std::slice::from_ref(&longest)).unwrap();
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].len(), usize::from(u16::MAX));

        let too_long = received(CAN0, LONGEST_ONE_FRAME_DATA + 1);
        assert!(matches!(
            split_frame_rx(&[too_long]),
            Err(Error::FrameTooLong { index: 0, .. })
        ));

        let frames = vec![
            received(CAN0, 40_000),
            received(CANFD1, 40_000),
            received(CAN0, 8),
        ];
        let payloads = split_frame_rx(&frames).unwrap();
        assert_eq!(payloads.len(), 2);
        assert!(payloads.iter().all(|p| p.len() <= usize::from(u16::MAX)));
        let reread: Vec<StreamFrame> = payloads
            .iter()
            .flat_map(|p| parse_frame_rx(p).unwrap())
            .collect();
        assert_eq!(reread, frames);
        assert!(split_frame_rx(&[]).unwrap().is_empty());
    }

    #[test]
    fn ping_is_answered_with_pong_on_its_seq() {
        let mut session = session();
        let pong = ask(&mut session, MSG_PING, FLAG_ACK_REQ, &[]);
        assert_eq!(
            (pong.msg_type, pong.flags, pong.seq),
            (MSG_PONG, FLAG_RESPONSE, SEQ)
        );
        assert!(session.poll().is_none());
    }

    #[test]
    fn capabilities_and_an_empty_signal_list_are_answered() {
        let mut session = session();
        let caps = ask(&mut session, MSG_CAPABILITIES_REQ, FLAG_ACK_REQ, &[]);
        assert_eq!((caps.msg_type, caps.seq), (MSG_CAPABILITIES_RESP, SEQ));
        let decoded = decode_capabilities(&caps.payload).unwrap();
        assert_eq!(decoded.board_name(), Some("Bench Gateway"));
        assert!(matches!(
            session.poll(),
            Some(DeviceEvent::CapabilitiesAsked)
        ));

        let list = ask(
            &mut session,
            MSG_DSIG_LIST,
            FLAG_NONE,
            &build_list_request(0),
        );
        assert_eq!(list.msg_type, MSG_DSIG_LIST_RESP);
        assert!(parse_list_response(&list.payload).unwrap().is_complete());
    }

    #[test]
    fn a_frame_on_another_version_is_refused_on_its_seq_at_this_version() {
        let mut session = session();
        let mut raw = vec![(4 << 4) | FLAG_ACK_REQ, MSG_PING, SEQ];
        raw.extend(0u16.to_le_bytes());
        session.receive(&cobs::encode(&raw));

        let refused = only_reply(&mut session);
        assert_nack(&refused, &[ERR_VERSION]);
        assert!(matches!(
            session.poll(),
            Some(DeviceEvent::VersionRefused(4))
        ));
    }

    #[test]
    fn a_frame_that_does_not_parse_is_dropped_and_told() {
        let mut session = session();
        session.receive(&cobs::encode(&[frame::PROTOCOL_VERSION << 4, MSG_PING]));
        assert!(session.take_output().is_empty());
        assert!(matches!(
            session.poll(),
            Some(DeviceEvent::Unreadable(Error::TooShort))
        ));
    }

    #[test]
    fn a_message_the_device_does_not_hold_is_an_unknown_type() {
        let mut session = session();
        for msg_type in [MSG_FRAME_DEF_LIST, MSG_DSIG_READ, MSG_BOARD_DEF_DOWNLOAD] {
            assert_nack(
                &ask(&mut session, msg_type, FLAG_ACK_REQ, &[]),
                &[ERR_UNKNOWN_TYPE],
            );
        }
        assert!(session.poll().is_none());
    }

    #[test]
    fn a_stream_starts_and_stops_on_an_interface_the_device_has() {
        let mut session = session();
        let config = StreamConfig::Can { filters: vec![] };
        let started = ask(
            &mut session,
            MSG_STREAM_START,
            FLAG_ACK_REQ,
            &build_stream_start(CANFD1, Some(config.clone())),
        );
        assert_eq!((started.msg_type, started.seq), (MSG_ACK, SEQ));
        assert!(matches!(
            session.poll(),
            Some(DeviceEvent::StreamStarted { iface_index: CANFD1, config: Some(c) }) if c == config
        ));
        assert!(session.is_streaming(CANFD1) && !session.is_streaming(CAN0));

        let stopped = ask(
            &mut session,
            MSG_STREAM_STOP,
            FLAG_NONE,
            &build_stream_stop(CANFD1),
        );
        assert_eq!(stopped.msg_type, MSG_ACK);
        assert!(matches!(
            session.poll(),
            Some(DeviceEvent::StreamStopped {
                iface_index: CANFD1
            })
        ));
        assert!(!session.is_streaming(CANFD1));

        let again = ask(
            &mut session,
            MSG_STREAM_STOP,
            FLAG_NONE,
            &build_stream_stop(CANFD1),
        );
        assert_eq!(again.msg_type, MSG_ACK);
        assert!(session.poll().is_none(), "nothing was streaming");
    }

    #[test]
    fn a_stream_on_an_interface_the_device_lacks_or_a_bad_start_is_refused() {
        let mut session = session();
        let absent = ask(
            &mut session,
            MSG_STREAM_START,
            FLAG_ACK_REQ,
            &build_stream_start(ABSENT, None),
        );
        assert_nack(&absent, &[ERR_INVALID_INTERFACE]);
        assert_nack(
            &ask(&mut session, MSG_STREAM_START, FLAG_ACK_REQ, &[CAN0]),
            &[ERR_INVALID_PAYLOAD],
        );
        assert_nack(
            &ask(&mut session, MSG_STREAM_STOP, FLAG_NONE, &[]),
            &[ERR_INVALID_PAYLOAD],
        );
        assert!(session.poll().is_none());
    }

    #[test]
    fn a_transmit_batch_accepted_is_acked_when_asked() {
        let mut session = session();
        let frames = vec![can(CAN0, 0x100), can(CANFD1, 0x200)];
        session.receive(&build_frame(
            MSG_FRAME_TX_BATCH,
            FLAG_ACK_REQ,
            SEQ,
            &build_frame_tx_batch(&frames),
        ));
        assert!(session.take_output().is_empty(), "the answer is owed");
        let transmit = transmit_event(&mut session);
        assert_eq!(transmit.frames, frames);
        session.accept(transmit);
        let acked = only_reply(&mut session);
        assert_eq!((acked.msg_type, acked.seq), (MSG_ACK, SEQ));

        session.receive(&build_frame(
            MSG_FRAME_TX_BATCH,
            FLAG_NONE,
            SEQ,
            &build_frame_tx_batch(&frames),
        ));
        let unasked = transmit_event(&mut session);
        session.accept(unasked);
        assert!(session.take_output().is_empty());
    }

    #[test]
    fn a_transmit_refused_part_way_says_how_many_went_out() {
        let mut session = session();
        let frames = vec![can(CAN0, 1), can(CAN0, 2), can(CAN0, 3)];
        session.receive(&build_frame(
            MSG_FRAME_TX_BATCH,
            FLAG_ACK_REQ,
            SEQ,
            &build_frame_tx_batch(&frames),
        ));
        let transmit = transmit_event(&mut session);
        session.refuse(transmit, ERR_RESOURCE_FULL, 2);
        let refused = only_reply(&mut session);
        assert_eq!(
            parse_batch_nack(&refused.payload, frames.len()),
            Ok(BatchNack {
                code: ERR_RESOURCE_FULL,
                accepted: 2
            })
        );

        session.receive(&build_frame(
            MSG_FRAME_TX_BATCH,
            FLAG_ACK_REQ,
            SEQ,
            &build_frame_tx_batch(&frames),
        ));
        let transmit = transmit_event(&mut session);
        session.refuse(transmit, ERR_READ_ONLY, frames.len());
        let held = only_reply(&mut session);
        assert_eq!(
            parse_batch_nack(&held.payload, frames.len()).map(|n| n.accepted),
            Ok(2),
            "accepted is held below the batch"
        );
    }

    #[test]
    fn a_lone_frame_tx_is_answered_with_the_code_alone() {
        let mut session = session();
        let frame = can(CAN0, 0x7FF);
        let payload = build_frame_tx(frame.iface_index, &frame.metadata, &frame.data);
        session.receive(&build_frame(MSG_FRAME_TX, FLAG_ACK_REQ, SEQ, &payload));
        let transmit = transmit_event(&mut session);
        assert_eq!(transmit.frames, [frame]);
        session.refuse(transmit, ERR_READ_ONLY, 0);
        assert_nack(&only_reply(&mut session), &[ERR_READ_ONLY]);

        session.receive(&build_frame(MSG_FRAME_TX, FLAG_ACK_REQ, SEQ, &payload));
        let transmit = transmit_event(&mut session);
        session.accept(transmit);
        assert_eq!(only_reply(&mut session).msg_type, MSG_ACK);
    }

    fn sized(dlc: u8, flags: u8, data_len: usize) -> BatchFrameEntry {
        BatchFrameEntry {
            iface_index: CANFD1,
            metadata: FrameMetadata::Can {
                can_id: 0x123,
                dlc,
                flags,
            },
            data: vec![0x5A; data_len],
        }
    }

    const FD: u8 = CAN_FLAG_FD;
    const RTR: u8 = CAN_FLAG_RTR;

    #[test]
    fn a_dlc_that_is_the_code_for_its_data_is_taken() {
        let mut session = session();
        for frame in [
            sized(8, 0, 8),
            sized(0, 0, 0),
            sized(8, FD, 8),
            sized(9, FD, 12),
            sized(10, FD, 16),
            sized(15, FD, 64),
            sized(4, RTR, 0),
            sized(4, RTR, 4),
        ] {
            session.receive(&build_frame(
                MSG_FRAME_TX_BATCH,
                FLAG_ACK_REQ,
                SEQ,
                &build_frame_tx_batch(std::slice::from_ref(&frame)),
            ));
            assert_eq!(transmit_event(&mut session).frames, [frame]);
        }
    }

    #[test]
    fn a_dlc_that_is_not_the_code_for_its_data_is_refused() {
        let mut session = session();
        for frame in [
            sized(16, FD, 64),
            sized(64, FD, 64),
            sized(9, 0, 8),
            sized(15, 0, 8),
            sized(15, FD, 12),
            sized(8, 0, 3),
            sized(2, 0, 8),
            sized(4, RTR, 2),
        ] {
            let reply = ask(
                &mut session,
                MSG_FRAME_TX_BATCH,
                FLAG_ACK_REQ,
                &build_frame_tx_batch(&[sized(8, FD, 8), frame.clone()]),
            );
            assert_nack(&reply, &[ERR_INVALID_PAYLOAD, 0, 0]);

            let lone = build_frame_tx(frame.iface_index, &frame.metadata, &frame.data);
            assert_nack(
                &ask(&mut session, MSG_FRAME_TX, FLAG_ACK_REQ, &lone),
                &[ERR_INVALID_PAYLOAD],
            );
        }
        assert!(session.poll().is_none());
    }

    #[test]
    fn a_transmit_the_session_cannot_take_is_refused_without_an_event() {
        let mut session = session();
        let refusals: [(Vec<BatchFrameEntry>, &[u8]); 2] = [
            (
                vec![can(CAN0, 1), can(ABSENT, 2)],
                &[ERR_INVALID_INTERFACE, 0, 0],
            ),
            (
                vec![BatchFrameEntry {
                    iface_index: CAN0,
                    metadata: FrameMetadata::Rs485 { framing_mode: 0 },
                    data: vec![1],
                }],
                &[ERR_INVALID_PAYLOAD, 0, 0],
            ),
        ];
        for (frames, payload) in refusals {
            let reply = ask(
                &mut session,
                MSG_FRAME_TX_BATCH,
                FLAG_ACK_REQ,
                &build_frame_tx_batch(&frames),
            );
            assert_nack(&reply, payload);
        }
        assert_nack(
            &ask(
                &mut session,
                MSG_FRAME_TX_BATCH,
                FLAG_ACK_REQ,
                &[2, 0, CAN0],
            ),
            &[ERR_INVALID_PAYLOAD],
        );
        assert!(session.poll().is_none());

        let empty = ask(&mut session, MSG_FRAME_TX_BATCH, FLAG_ACK_REQ, &[0, 0]);
        assert_eq!(empty.msg_type, MSG_ACK);
        assert!(session.poll().is_none());
    }

    #[test]
    fn frames_go_out_only_for_a_streaming_interface_and_only_when_flushed() {
        let mut session = session();
        assert!(!session.queue_frame(received(CAN0, 8)));
        started(&mut session, CAN0);

        assert!(session.queue_frame(received(CAN0, 8)));
        assert!(!session.queue_frame(received(CANFD1, 8)));
        assert!(!session.queue_frame(received(CAN0, LONGEST_ONE_FRAME_DATA + 1)));
        assert_eq!(session.pending_frames(), 1);
        assert!(session.take_output().is_empty());

        session.flush_frames();
        let rx = frames_in(&session.take_output());
        assert_eq!(rx.len(), 1);
        assert_eq!((rx[0].msg_type, rx[0].flags), (MSG_FRAME_RX, FLAG_NONE));
        assert_eq!(parse_frame_rx(&rx[0].payload).unwrap(), [received(CAN0, 8)]);
        assert_eq!(session.pending_frames(), 0);
    }

    #[test]
    fn queued_frames_split_across_frame_rx_at_the_u16_length() {
        let mut session = session();
        started(&mut session, CAN0);
        let frames = [received(CAN0, LONGEST_ONE_FRAME_DATA), received(CAN0, 0)];
        for frame in frames.clone() {
            assert!(session.queue_frame(frame));
        }
        session.flush_frames();
        let rx = frames_in(&session.take_output());
        assert_eq!(rx.len(), 2);
        assert_eq!(rx[0].payload.len(), usize::from(u16::MAX));
        let reread: Vec<StreamFrame> = rx
            .iter()
            .flat_map(|f| parse_frame_rx(&f.payload).unwrap())
            .collect();
        assert_eq!(reread, frames);
    }

    #[test]
    fn stopping_a_stream_drops_its_queued_frames() {
        let mut session = session();
        started(&mut session, CAN0);
        assert!(session.queue_frame(received(CAN0, 8)));
        ask(
            &mut session,
            MSG_STREAM_STOP,
            FLAG_NONE,
            &build_stream_stop(CAN0),
        );
        assert_eq!(session.pending_frames(), 0);
    }

    #[test]
    fn restarting_a_stream_drops_only_its_own_queued_frames() {
        let mut session = session();
        started(&mut session, CAN0);
        started(&mut session, CANFD1);
        assert!(session.queue_frame(received(CAN0, 8)));
        assert!(session.queue_frame(received(CANFD1, 8)));

        let restarted = ask(
            &mut session,
            MSG_STREAM_START,
            FLAG_ACK_REQ,
            &build_stream_start(CAN0, Some(StreamConfig::Can { filters: vec![] })),
        );
        assert_eq!(restarted.msg_type, MSG_ACK);
        assert!(matches!(
            session.poll(),
            Some(DeviceEvent::StreamStarted {
                iface_index: CAN0,
                ..
            })
        ));
        assert!(session.is_streaming(CAN0));

        session.flush_frames();
        let rx = frames_in(&session.take_output());
        assert_eq!(rx.len(), 1);
        assert_eq!(
            parse_frame_rx(&rx[0].payload).unwrap(),
            [received(CANFD1, 8)]
        );
    }

    fn with_rs485() -> DeviceSession {
        let mut caps = profile().capabilities();
        caps.interfaces.push(Interface {
            index: RS485_2,
            iface_type: IFACE_RS485,
            meta: Vec::new(),
        });
        DeviceSession::new(EncodedCapabilities::new(&caps).unwrap())
    }

    #[test]
    fn a_stream_config_that_does_not_fit_its_interface_is_refused_and_changes_nothing() {
        let rs485 = Some(StreamConfig::Rs485 {
            mode: Rs485FramingMode::IdleLine,
            param: 0,
        });
        let can = Some(StreamConfig::Can { filters: vec![] });
        let mut session = with_rs485();
        started(&mut session, CAN0);
        assert!(session.queue_frame(received(CAN0, 8)));

        for (iface_index, config) in [(CAN0, &rs485), (CANFD1, &rs485), (RS485_2, &can)] {
            let refused = ask(
                &mut session,
                MSG_STREAM_START,
                FLAG_ACK_REQ,
                &build_stream_start(iface_index, config.clone()),
            );
            assert_nack(&refused, &[ERR_INVALID_PAYLOAD]);
        }
        assert!(session.poll().is_none());
        assert!(session.is_streaming(CAN0));
        assert!(!session.is_streaming(CANFD1) && !session.is_streaming(RS485_2));
        assert_eq!(session.pending_frames(), 1);

        let fits = ask(
            &mut session,
            MSG_STREAM_START,
            FLAG_ACK_REQ,
            &build_stream_start(RS485_2, rs485),
        );
        assert_eq!(fits.msg_type, MSG_ACK);
    }

    #[test]
    fn one_encoding_serves_a_session_per_client() {
        let capabilities = EncodedCapabilities::new(&profile().capabilities()).unwrap();
        for _ in 0..2 {
            let mut session = DeviceSession::new(capabilities.clone());
            let caps = ask(&mut session, MSG_CAPABILITIES_REQ, FLAG_ACK_REQ, &[]);
            assert_eq!(
                decode_capabilities(&caps.payload).unwrap().board_name(),
                Some("Bench Gateway")
            );
        }
    }

    #[test]
    fn bytes_split_across_reads_make_the_same_requests() {
        let mut session = session();
        let mut wire = build_frame(MSG_PING, FLAG_ACK_REQ, 1, &[]);
        wire.extend(build_frame(MSG_CAPABILITIES_REQ, FLAG_ACK_REQ, 2, &[]));
        for byte in &wire {
            session.receive(std::slice::from_ref(byte));
        }
        let replies = frames_in(&session.take_output());
        assert_eq!(
            replies
                .iter()
                .map(|f| (f.msg_type, f.seq))
                .collect::<Vec<_>>(),
            [(MSG_PONG, 1), (MSG_CAPABILITIES_RESP, 2)]
        );
    }
}
