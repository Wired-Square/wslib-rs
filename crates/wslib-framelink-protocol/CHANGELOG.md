# Changelog

## 0.4.0

- **Breaking:** `0x0FFFFF` (`CAN_DEVICE_BROADCAST = 0x0FFF_FF00`,
  `DEVICE_ID_BROADCAST = 0x0F_FFFF`) is reserved for CAN broadcast.
  `DEVICE_ID_MAX` is now `0x0F_FFFE`, and `DeviceId::new`, `parse_device_id`
  and `DeviceId::from_can_id` refuse `0x0F_FFFF` with `DeviceIdError::Broadcast`.
- CAN discovery wire constants and helpers in `can_id`: `SLOT_DISCOVER`
  (`0x42`), `DISCOVER_REPLY_LEN` (`2`), `DISCOVER_FLAG_BOOT` (`1`),
  `can_device_id_is_broadcast`, `discover_probe_id` (`0x1FFF_FF42`),
  `discover_reply_filter` (`(0x0000_0042, 0x1000_00FF)`),
  `matches_discover_reply`, `DeviceId::from_can_id`, `DeviceId::in_place`,
  `DeviceId::discover_reply_id`, and `DiscoverReply`.

## 0.3.0

- Protocol version 5: `PROTOCOL_VERSION` is 5, and a frame of any other
  version, 4 included, is refused as `Error::UnsupportedVersion`. A host on
  this release talks only to protocol-5 firmware.
- The interface types are renumbered: `IFACE_HOST` (1), the link to the host
  itself, is new; `IFACE_CAN` is 2, `IFACE_CANFD` 3, `IFACE_RS485` 4,
  `IFACE_RS232` 5 and `IFACE_LIN` 6, as are `frame_def::IFACE_TYPE_*`.
  `INTERFACE_NAMES` names the host interface "Host" and `interface_slug`
  gives it `host`. A caller that wrote an interface type as a number uses
  the constant.
- `generator::TRIGGER_ON_WRITE` (3), named "On Write": a generator that fires
  when one of its inputs is written, changed or not.
- `generator::build_gen_add` returns `Result`: it refuses a periodic
  generator whose `period_ms` is 0, as `Error::PeriodicWithoutPeriod`, which
  the device NACKs with INVALID_PAYLOAD. Other triggers take any period.
- `frame_def::build_frame_def_add` refuses a definition whose interface type
  carries no frame header, `IFACE_HOST` or an unknown type, as
  `Error::HeaderlessInterface`, as `parse_frame_def_resp` refuses it.
- `stream::parse_batch_nack` reads a refused FRAME_TX_BATCH's NACK,
  `error(u8) accepted(u16 LE)`, as a `BatchNack`: the error code and how
  many of the batch's frames the device accepted for transmission. A NACK of
  the error code alone accepted none.
- `stream::split_batches` splits frames into FRAME_TX_BATCH batches by a
  frame count and a payload size; `BatchFrameEntry::encoded_len` is an
  entry's size in one. A frame that fits no batch is `Error::FrameTooLong`.
- `types::interface_from_slug` gives the interface type a board-TOML slug
  names.
- `DsigListChunk::is_complete` and `next_offset` no longer overflow for a
  page whose offset and length pass 65 535: such a page is complete.
- `device`, an off-by-default feature: a device's end of the link, for a
  device that streams CAN interfaces and holds no rules or signals.
  `device::DeviceSession` takes the bytes a host sends and gives
  `DeviceEvent`s: it answers PING, CAPABILITIES_REQ, DSIG_LIST (empty),
  STREAM_START and STREAM_STOP itself, refuses another protocol version with
  `ERR_VERSION` and any other message with `ERR_UNKNOWN_TYPE`, and hands a
  FRAME_TX or FRAME_TX_BATCH over as a `Transmit` to `accept` or `refuse`
  with a code and an accepted count. `queue_frame` and `flush_frames` send
  FRAME_RX for streaming interfaces, split within the u16 length. A
  STREAM_START whose config does not fit its interface is refused with
  `ERR_INVALID_PAYLOAD`, and one that restarts a stream drops the frames
  queued for it. A session is built infallibly from `EncodedCapabilities`,
  encoded once and cloned for each client. `DeviceProfile::capabilities`
  describes a device with no board file; it and `CanInterface`, which may
  carry a CAN max DLC, are `#[non_exhaustive]` with constructors. A CAN
  `dlc` is the data length code, not the byte count (a 64-byte CAN FD frame
  has 15): the session refuses with `ERR_INVALID_PAYLOAD` a transmit whose
  `dlc` is above 15, above 8 without the FD flag, or not the code for its
  data, a remote frame carrying its code's length or none. `device` brings
  in wslib-can for the code table.
- The feature's codec: `encode_capabilities`, `build_list_response`,
  `pong`, `ack`, `nack`, `batch_nack`, `parse_stream_start`,
  `parse_stream_stop`, `parse_frame_tx_batch` and `split_frame_rx`, each the
  inverse of the host's parser or builder.

## 0.2.1

- `can_id::device_id_text` writes a device id as `DEVICE_ID_DIGITS` (6)
  upper-case hex digits.
- `can_id::parse_device_id` reads hex after an optional `0x`, up to
  `DEVICE_ID_MAX` (0FFFFF). It fails with `DeviceIdError`, which is
  `#[non_exhaustive]`.
- `can_id::DEVICE_ID_SHIFT` is the device id's bit offset in a CAN id.
- `can_id::DeviceId` is a device id of at most `DEVICE_ID_MAX`. `new` refuses
  a larger one and `get` returns it. It parses and displays as the functions
  above do, and is `Copy`, `Eq`, `Ord` and `Hash`.

## 0.2.0

- A frame definition's signal is 17 bytes on the wire, as the device has
  it: `FrameSignalDef` gains `quantity` (a `types::QTY_*`, or'd with
  `QTY_PER_SECOND` for a rate) after `value_type`. 0.1's 16-byte signals
  were NACKed by FRAME_DEF_ADD and misread FRAME_DEF_RESP.
- `frame_def::build_frame_def_add` returns `Result`: it refuses a signal
  whose `bit_length` is outside 1 to `SIGNAL_MAX_BITS` (64), as
  `Error::SignalBits`, and more signals than `MAX_SIGNALS` (255) fit in the
  count byte, as `Error::TooManySignals`, rather than truncating the count.
  It also refuses `RESERVED_IDS`, the signal store's `FRAME_DEF_ID_USER` and
  `FRAME_DEF_ID_DEVICE`, as `Error::ReservedFrameDefId`;
  `frame_def::next_available_id` skips them.

## 0.1.0

- The FrameLink protocol, version 4 only, moved in with its wire unchanged:
  `frame` (the 5-byte header, COBS from wslib-framing), and every message's
  payload in `types`, `dsig`, `capabilities`, `stream`, `frame_def`,
  `bridge`, `xform`, `generator`, `counter`, `persist`, `file_xfer`,
  `board_def` and `can_id`, with BLE `manufacturer_data`.
- `frame::parse_unstuffed`, the parser `parse_frame` runs after unstuffing,
  for a frame a stream decoder has already released.
- `PROTOCOL_VERSION` (4), `RULE_FORMAT` (2) and `SCHEMA_VERSION_MAX` (1) at
  the root, pinned by a test; changing one is a breaking release.
- `dsig::format_signal_key` and `parse_signal_key`, the board TOML's slug for
  a `SignalKey`, which now serialises.
- `types::INTERFACE_NAMES` and `frame_def::VALUE_TYPE_NAMES`, the tables
  behind `interface_name` and `value_type_name`.
- `file_xfer::file_crc32` is wslib-checksum's `crc32`.
- One `Error` for every parser, the signal key's and the manufacturer data's
  included; each message reads as it did.
- `stream::FrameMetadata` and `StreamFrame` serialise, `FrameMetadata` tagged
  by `kind` as `FrameHeader` is.
- `ts`: `ts_rs::TS` (ts-rs 12) on every serialised type.
- Wire enums are `#[non_exhaustive]`.
- `frame_def::CAN_FLAG_EXTENDED`, `CAN_FLAG_FD`, `CAN_FLAG_BRS` and
  `CAN_FLAG_RTR`, the firmware's CAN frame-def flag bits, pinned by a test.
