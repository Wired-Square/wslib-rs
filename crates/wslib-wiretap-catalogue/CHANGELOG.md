# Changelog

## 0.5.0

- `Protocol::Uds`, served as `uds`: a UDS service instance at
  `[frame.uds.<key>]`, its identity `(Uds, key)`. `Protocol` has no
  catch-all arm, so a `match` on it grows one, and the TS `Protocol` union
  widens. A UDS frame is never a catalogue's own `protocol`.
- A UDS frame's only identifying key is `request`, the hex bytes that name
  it: `"22 F1 90"`, `"31 01 02 03"`, `"BA 01"`. It also takes `node` (with
  none it applies to every ECU in the file, and a frame with the same request
  bytes and a `node` wins for that ECU), `side` (`response`, the default, or
  `request`), `length` (the bytes its layout covers, absent when not known),
  `signals` and `mux` (bit 0 is the first byte after the identifying ones),
  `response` (a vendor service's response prefix where it is not the
  service id plus 0x40 and the rest of the request), `session` and
  `security` (documentation), `name` and `notes`. `Frame` gains
  `udsRequest`, `udsSide` (`UdsSide`), `udsNode`, `udsResponse`,
  `udsSessions` and `udsSecurity`, each optional; other frames serialise as
  before. A UDS frame's `frame_id` is its identifying bytes packed
  big-endian, or `NAME_KEYED_FRAME_ID` past four.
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
  past `length`; an unreadable `response`, or one on a service the standard
  defines; a `session` outside 0x01 to 0x7F; and a `security` that is not an
  odd sub-function. Its signals are checked as a CAN frame's are. The parser
  keeps the frame and reads a malformed key as absent.
- `validate` allows an `ascii`, `utf8` or `hex` signal up to 2048 bits, as
  `validate_signal_fields` does, in every section; it reported one over 64.
- Renaming a node rewrites a UDS frame's `node`. DBC export leaves UDS
  frames out, a summary counts them in `ProtocolCounts::uds`, and
  `EditOp::SetFrame` and `AddFrame` refuse one.
- `TunnelProtocol::IsoTp`, written `protocol = "iso_tp"` and served as
  `iso_tp`, on the CAN frame of the request id. Its `[frame.can.<id>.tunnel]`
  takes `peer` (the id that answers), `addressing` (`normal`, the default,
  `extended` or `mixed`), `address` and `peer_address` (the request's and the
  peer's address byte, the second defaulting to the first), `functional` (a
  functional request id), `carries` (`raw`, the default, or `uds`) and
  `node`. 29-bit ids and CAN FD come from the frame's `extended` and `fd`.
  An id is a string such as `"0x7E8"` or an integer. `TunnelProtocol` has no
  catch-all arm, so a `match` on it grows one.
- `FrameTunnel` gains `peer`, `addressing` (`TunnelAddressing`), `address`,
  `peerAddress`, `functional`, `carries` (`TunnelPayload`) and `node`, each
  optional. A Modbus tunnel serialises as before. The TS `TunnelProtocol`
  union widens, and `TunnelAddressing` and `TunnelPayload` are declared.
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
  `EffectiveDefaults` gains `udsByteOrder`, and `EffectiveDefaults::of`
  takes the `UdsConfig`.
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
