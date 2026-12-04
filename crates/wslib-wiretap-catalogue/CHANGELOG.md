# Changelog

## 0.5.0

- `TunnelProtocol::IsoTp`, written `protocol = "iso_tp"`, on the CAN frame of
  the request id. Its `[frame.can.<id>.tunnel]` takes `peer` (the id that
  answers), `addressing` (`normal`, the default, `extended` or `mixed`),
  `address` and `peer_address` (the request's and the peer's address byte,
  the second defaulting to the first), `functional` (a functional request
  id), `carries` (`raw`, the default, or `uds`) and `node`. 29-bit ids and
  CAN FD come from the frame's `extended` and `fd`. An id is a string such as
  `"0x7E8"` or an integer.
- `FrameTunnel` gains `peer`, `addressing` (`TunnelAddressing`), `address`,
  `peerAddress`, `functional`, `carries` (`TunnelPayload`) and `node`, each
  optional. A Modbus tunnel serialises as before. TS declares
  `TunnelAddressing` and `TunnelPayload`.
- `Catalogue::isotp_channels` returns each ISO-TP tunnel that resolves, as an
  `IsoTpChannel`: its request, peer and functional ids, 29-bit or not, the
  tester's `wslib_isotp::Framing`, what it carries and its node.
  `Catalogue::isotp_channels_on` finds the channels sending or answering on
  an id, every one sharing a functional id. `IsoTpChannel::tap_config` and
  `Catalogue::isotp_tap` give the `wslib_isotp` tap, the tester (the request
  id) as side A and the peer as side B, reading CAN FD frames of any length
  and messages up to 64 KiB.
- `validate` reports, under `frame.can.<id>.tunnel`: a missing or malformed
  `peer`; an `addressing`, `carries`, `functional`, `address` or
  `peer_address` it cannot read; extended or mixed addressing with no
  `address`, and an address byte with normal addressing; `carries = "uds"`
  with no `node`, or a `node` the file does not declare; a Modbus key on an
  ISO-TP tunnel and an ISO-TP key on a Modbus one; a peer or functional id
  too wide for the frame's ids; a peer on the request id with the same
  address byte; an id two tunnels claim, a functional id excepted; and a
  `[frame.can.<peer>]` that declares signals. The parser keeps the frame and
  reads a malformed key as absent. A tunnel resolves unless it lacks its
  `peer`, its `address` or its `node`, or one of the last six findings holds.
- Renaming a node rewrites an ISO-TP tunnel's `node` as it does a
  `transmitter`.
- Takes wslib-isotp 0.3.
- `[meta.uds]` names UDS data for every ECU in the file and
  `[node.<name>.uds]` for one, the node's entry winning: `session` by session
  id, `security` by its seed request's odd sub-function, `dtc` by the
  three-byte code and `nrc` by negative response code, each with `name` and
  `notes`; and `service`, by a service id the standard does not define, with
  `name`, `safety` (`read_only`, `state_changing` or `destructive`) and
  `notes`. `[meta.uds]` also takes `default_byte_order`, big when absent,
  and `dtc_format` (`iso14229` or `j2012`), for display. They are served as
  `Catalogue::uds` (`UdsConfig`) and `NodeDef::uds` (`UdsTables`).
  `EffectiveDefaults` gains `udsByteOrder`. The crate formats no DTC for
  display: wslib-uds has no formatter to call, and one here would restate the
  standards' tables.
- `Catalogue::uds_session`, `uds_security_level` (a key request's
  sub-function names its seed request's level), `uds_dtc`, `uds_service` and
  `uds_nrc` look an entry up for a node, else in the file's tables.
- `Catalogue::uds_safety(node, request)` gives a `ServiceSafety`: `class`,
  `wslib_uds::Safety::of`'s and the only one a send or scan acts on, and
  beside it `declared`, the `DeclaredSafety` the catalogue states for a
  vendor service. A declaration is its own type, so it cannot be passed as a
  class, and there is none for a service the standard defines, so a
  catalogue never lowers one's class.
- `validate` reports, under `meta.uds` and `node.<name>.uds`: a key that is
  not a number or is outside its table's range, an even security level, a
  `service` entry for a service the standard defines and a `safety` on one,
  a `safety` it cannot read or outside `service`, a `name` that is not a
  string, a `default_byte_order` or `dtc_format` it cannot read, and either
  on a node. The parser drops such an entry and keeps its table.
- TS: `UdsConfig`, `UdsTables`, `UdsEntry`, `UdsService`,
  `UdsDeclaredSafety`, `UdsServiceSafety` and `UdsDtcFormat`, named apart
  from wslib-uds's own.
- Takes wslib-uds 0.1.1, with no features but `ts` passed through.
- `Protocol::Uds`, served as `uds`: a UDS service instance at
  `[frame.uds.<key>]`, its identity `(Uds, key)`. A UDS frame is never a
  catalogue's own `protocol`.
- A UDS frame's only identifying key is `request`, the hex bytes that name
  it: `"22 F1 90"`, `"31 01 02 03"`, `"BA 01"`. It also takes `node` (with
  none it applies to every ECU in the file, and a frame with the same request
  bytes and a `node` wins for that ECU), `side` (`response`, the default, or
  `request`), `length` (the bytes its layout covers, absent when not known),
  `signals` and `mux` (bit 0 is the first byte after the identifying ones),
  `response`, `session` and `security` (documentation), `name` and `notes`.
  `Frame` gains `udsRequest`, `udsSide` (`UdsSide`), `udsNode`,
  `udsResponse`, `udsSessions` and `udsSecurity`, each optional; other
  frames serialise as before. A UDS frame's `frame_id` is its identifying
  bytes packed big-endian, or `NAME_KEYED_FRAME_ID` past four, for which
  `Frame::is_keyed_by_name` is true.
- `response` declares the prefix a positive response starts with where it is
  not the service id plus 0x40 and the rest of the request: for a vendor
  service, or for a standard one whose response does not echo the
  identifying bytes (0x14, 0x34 and the like), a prefix starting with the
  service id plus 0x40 and shorter than the request.
- `Catalogue::uds_frame(node, message)` finds the frame whose layout
  describes a request or response and the bytes after its identifying
  prefix, for `decode::decode_frame`. The longest prefix wins, then the
  node's own frame, then a frame declared for the message. A request matches
  with its suppress-positive-response bit set. A DID read's frame
  (`22 <did>`) also decodes the record in its write (`2E <did>`); nothing
  else is shared. `Frame::uds_response_prefix` gives the derived or declared
  prefix.
- `Catalogue::uds_did_read(node, response)` splits a positive
  ReadDataByIdentifier response by each DID's `length` into a `DidRead` of
  `DidRecord`s, each with its frame and decoded signals. From the first DID
  with no frame, no `length` or too few bytes, the rest is `opaque`.
- `validate` reports, under `frame.uds.<key>`: a missing, unreadable or
  empty `request`; one starting with a response's service id; a 0x22
  request naming other than one DID; two frames with the same request bytes
  and side for the same node, or both for every ECU; a `node` that is not
  declared; a `side` it cannot read; a `length` under 1; a signal or selector
  past `length`; an unreadable `response`, or one on a standard service that
  is not a shorter prefix as above; a `session` outside 0x01 to 0x7F; and a
  `security` that is not an odd sub-function. Its signals are checked as a
  CAN frame's are. The parser keeps the frame and reads a malformed key as
  absent.
- Renaming a node rewrites a UDS frame's `node`. DBC export leaves UDS
  frames out. A summary counts them in `ProtocolCounts::uds`, after the
  other protocols' rows, and `FrameRow` gains `udsRequest`, `udsSide` and
  `udsNode`, and `tunnel`, a CAN frame's `FrameTunnel`.
- `EditOp::SetFrame` and `AddFrame` take a UDS frame. `FrameFields` gains
  its keys, `name`, `node`, `request`, `side`, `response`, `session` and
  `security`, which other protocols ignore; a UDS frame owns those, `length`
  and `notes`, and no `transmitter` or interval. `request`, which is
  required, and `response` are `HexBytes`, bytes or hex text, and are written
  as upper-case hex pairs separated by spaces, whatever the spelling given.
  A `name` that is the key and a `response` side are not written.
- `EditOp::SetTunnel` writes a `[frame.can.<key>]`'s `tunnel` from
  `TunnelFields`, the frame existing: both protocols' keys, of which it
  writes the chosen one's and removes the other's. Normal addressing, raw
  messages, a peer address equal to the address and a false
  `allow_broadcast` are not written; an id keeps its spelling while its
  value is unchanged, and is otherwise written as `"0x612"`.
- `EditOp::SetUdsConfig` writes `[meta.uds]`'s `default_byte_order` and
  `dtc_format` (`UdsConfigFields`), keeping its tables. `EditOp::SetUdsEntry`
  sets an entry of a `UdsTableName` table, the file's or a declared node's,
  from `UdsEntryFields` (`name`, `notes`, and a service's `safety`), or with
  no `entry` removes it, and its table when that empties. Its key is written
  `0x03`, or `0x0A1F00` for a DTC, and another spelling of the same key is
  folded into it. A key the table cannot hold, or a `safety` outside
  `service`, refuses the op.
- `EditOp::UpsertSignal` and `SetMux`, and `edit::mux_name`, take a UDS
  frame's path. `EditOp::SetMeta` refuses `default_frame = "uds"`.
- Breaking: `Protocol::Uds` and `TunnelProtocol::IsoTp` are new variants, and
  neither enum has a catch-all arm, so a `match` on either grows one; the TS
  `Protocol` and `TunnelProtocol` unions widen. `EditOp` has three new
  variants.
- Breaking, new public fields: `Frame`'s `uds_*`, `FrameTunnel`'s ISO-TP keys,
  `NodeDef::uds`, `Catalogue::uds`, `EffectiveDefaults::uds_byte_order`,
  `FrameRow`'s `tunnel` and `uds_*`, and `FrameFields`' UDS keys. A struct
  literal naming every field no longer compiles.
- Breaking: `EffectiveDefaults::of` takes a fourth argument, the `UdsConfig`.
- Behaviour change: `validate` allows an `ascii`, `utf8` or `hex` signal up
  to 2048 bits wherever it checks a signal's `bit_length`, a CAN frame's and
  its mux cases' as well as a UDS frame's, as `validate_signal_fields`
  already did. It reported such a CAN signal over 64 bits.
- Breaking, JSON: `TunnelProtocol` is served as `modbusRtu` and `isoTp`,
  `FramingMode::ModbusRtu` as `modbusRtu` (a served `SerialConfig::encoding`
  too), and `EditOp`'s fields and those of its field sets are camelCase
  (`managedKeys`, `ownerPath`, `startBit`, `defaultByteOrder` and the rest);
  the TS declarations follow. Every old spelling is still read. A catalogue
  file keeps its own: `protocol = "modbus_rtu"`, `encoding = "modbus_rtu"`.
  `FramingMode`'s `Display` still writes `modbus_rtu`, and `FromStr` reads
  `modbusRtu` as well; a file's `encoding` takes `modbus_rtu` alone, which
  `SetSerialConfig` writes for either.

## 0.4.0

- On wslib-serial 0.2, whose `DelimiterOptions` it re-exports, and
  wslib-modbus 0.3, whose `Finding`, `RegisterType`, `UnknownRegisterType`
  and `WriteBank` it re-exports, and wslib-wiretap-protocol 0.3.
- `DocumentError` is the error of `edit::apply_edit`, `apply_edits` and
  `bump_meta_version`, `migrate::migrate`, `dbc::render_catalogue_as_dbc`
  and its `_with_mode`, and `dbc::import::convert_dbc_to_toml`, in place of
  a `String`: `Refused` for the crate's own sentences, `Toml` and
  `TomlDocument` with toml's and toml_edit's errors, and `Dbc` with
  can-dbc's error, boxed, each the `source()`.
- `CatalogueError::Toml` and `RtuRulesError::Toml` say "catalogue is not
  valid TOML", with toml's error as their `source()`.
- `DocumentError`, `CatalogueError::Toml` and `RtuRulesError::Toml` no longer
  write toml's line and column, or can-dbc's text, in their `Display`. A
  caller that showed `to_string()` now shows less and gets no compile error:
  walk `source()` for the rest.

## 0.3.1

- Takes `wslib-quantity` 0.2.0.

## 0.3.0

- `ChecksumConfig` is gone: `SerialConfig::checksum` is a `FrameChecksum`, so
  a serial-level checksum goes through `verify_frame_checksum` and carries a
  name, parameters and notes. Its byte order is `endianness`, from a
  `byte_order` or `endianness` key; a catalogue with only the legacy
  `big_endian` key reads as before (big when true, otherwise little for a
  checksum wider than a byte). The served and TS `SerialConfig.checksum` is
  now a `FrameChecksum`, with `endianness` in place of `bigEndian`.
- `validate` checks every frame's checksum tables and `[meta.serial.checksum]`,
  at paths such as `frame.serial.0x10.checksum[0].algorithm`: an unknown or
  missing algorithm, a missing or malformed `start_byte`, an out-of-range byte
  length, calculation range or byte order, and a `crc_custom` with no
  polynomial. The parser drops such a table, which before went unreported.
- `SerialChecksumFields` takes a frame checksum's fields (`name`,
  `endianness`, the CRC and offset parameters, `notes`) and drops `big_endian`,
  so a solved checksum set through `SetSerialConfig` reads back unchanged. The
  op writes `endianness` and removes a legacy `big_endian` or `byte_order`.

## 0.2.0

- `Signal::precision`, from a signal's `precision` key beside `unit` and
  `display`: the decimal places its numeric display is fixed to, rounded half
  away from zero. Without it the display keeps every digit, as before. The TS
  `Signal` gains `precision?: number | null`.
- The numeric display goes through wslib-quantity's `format_decimal`.
- `validate` reports a `precision` that is not a whole number from 0 to 28, in
  every section, Modbus included; the parser reads one as no precision.

## 0.1.1

- serde's floor is 1.0.228.
- thiserror's floor is 2.0.20.

## 0.1.0

- The WireTAP catalogue, moved from `wiretap-catalog` at v0.10.2: the model,
  parse, validate, decode, edit, migrate, mirror, layout, mux cases, summary,
  text, serial framing and its detection, DBC, `rtu_rules` and `rtu_decode`,
  and `byte_name` from `wiretap-decode`. The TOML format, the serde shapes and
  the TS declarations are unchanged.
- Rust names say catalogue: `Catalogue` (TS `Catalog`), `CatalogueSummary` (TS
  `CatalogSummary`), `CatalogueError`, `SerialFramer::with_catalogue` and
  `render_catalogue_as_dbc*`.
- The Modbus register map, schedules, sweep and RTU framing are
  wslib-modbus's, and the shared enums (`RegisterType`, `WriteBank`,
  `SignalFormat`, `DisplayHint`, `Endianness`) and `ValidationError` are
  wslib-modbus's and wslib-bits' types, re-exported.
- `validate` takes `[meta]` and `[frame.modbus]` from `wslib_modbus::validate`,
  whose messages say "Catalogue", and which also reports a Modbus signal that
  can't be laid out. A malformed register key's finding now follows the serial
  ones rather than preceding them.
- The RTU adapters: `FrameTunnel::stream` (was `ModbusRtuStream::new`),
  `RtuSettings::options` (was `ModbusRtuOptions::from_settings`),
  `Catalogue::rtu_options` and `Catalogue::tunnel_stream`.
