# wslib-wiretap-catalogue

WireTAP-format device catalogues: one TOML file describing a device's CAN,
serial, Modbus and UDS frames and how to decode them. This crate parses, validates,
decodes, edits and migrates them, frames a serial line by them, and bridges to
Vector DBC. It takes bytes and returns values, with no I/O and no clock; the
Modbus register map, poll schedules and RTU framing are wslib-modbus's.

```rust
use wslib_wiretap_catalogue::{Catalogue, decode, validate};

let catalogue = Catalogue::parse(&text)?;     // shorthands and mirror/copy resolved
let findings = validate::validate(&text);     // field path and message
let frame = catalogue.frame(0x123).unwrap();
for s in decode::decode_frame(&catalogue, frame, &bytes).signals {
    println!("{} = {}", s.name, s.display);
}
```

- `Catalogue::parse` resolves the four frame sections into one model: mirror
  and copy inheritance, header-field masks, mux trees, and the Modbus authoring
  shorthands through `wslib_modbus::ModbusManifest`.
- `validate::validate` returns `{ field, message }` findings. `[meta]` and
  `[frame.modbus]` are `wslib_modbus::validate`'s, so their messages say
  "Catalogue"; the CAN, serial, tunnel and UDS rules are this crate's. The
  granular `validate_*_fields` check one form's fields.
- `decode`: bytes to signal values, 1 to 64 bits signed or unsigned (to 2048
  for text), scaled exactly, in either byte and word order, through enum, hex,
  text and Unix-time formats and nested mux selection.
- `rtu`: a catalogue's `[meta.modbus.function_code.<code>]` tables as
  `wslib_modbus::ModbusRtuOptions` (`Catalogue::rtu_options`), a Modbus RTU
  tunnel's stream (`FrameTunnel::stream`, and `Catalogue::tunnel_stream` with
  the catalogue's codes; none for an ISO-TP tunnel), and `RtuSettings`, what a user picks for a line, with
  `options(Some(&catalogue))` unioning it with a catalogue's codes. `rtu_rules`
  reads just the codes and the name from a catalogue's text.
- `isotp`: a `[…tunnel]` with `protocol = "iso_tp"` pairs its frame's id, the
  requests, with a `peer` that answers. `Catalogue::isotp_channels` resolves
  each pair, `isotp_channels_on` finds one by any of its ids, and
  `Catalogue::isotp_tap` builds the `wslib_isotp::IsoTpTap` that reassembles
  both directions.
- `uds_frame`: a `[frame.uds.<key>]` is a UDS service instance named by its
  `request` bytes, with the layout of its request or response. `request` is
  the bytes the answer echoes, with no parameters after them: a longer one
  matches its request and no response.
  `Catalogue::uds_frame` finds the frame for a message the tap rebuilt,
  `uds_request_frame` names a request whatever its answer, and
  `uds_did_read` splits a read of several DIDs into its records. UDS frames
  sit in `Catalogue::frames` with their request bytes packed as `frame_id`,
  which is no bus id: `bus_frames` and `uds_frames` keep the two apart.
- `uds`: `[meta.uds]` and `[node.<name>.uds]` name sessions, security levels,
  DTCs, vendor services and vendor negative responses, the node's entry
  winning. `Catalogue::uds_safety` gives `wslib_uds`'s class of a request
  beside what the catalogue declares for a vendor service, never in its
  place.
- `rtu_decode::decode_rtu_message`: a recovered RTU message as signals, named
  `Modbus_{Request|Response}_*`; saved layouts key on those names.
- `serial_framing::SerialFramer` cuts a serial stream into frames by SLIP, a
  delimiter or Modbus RTU, and says where a frame's id sits;
  `framing_detect::detect` says which of them a raw stream uses, and what RTU
  could not frame.
- `edit::apply_edit` and `apply_edits`: in-place edits through `toml_edit`
  that keep comments and formatting; `migrate::migrate` brings a catalogue's
  text to the current schema. The typed ops (`SetFrame`, `UpsertSignal`,
  `SetTunnel`, `SetUdsEntry` and the rest) take form values and own the keys
  they model: one left unset is removed, and one they do not model is never
  touched.
- `mirror::MirrorTracker`: does a mirrored frame still agree with its source?
  Frames go in as `wslib_wiretap_protocol::FrameKey`, as a standard and an
  extended frame can share a number.
- `summary::CatalogueSummary`: counts and resolved per-frame rows for a report.
- `dbc`: import a `.dbc` and export one, extended (`SG_MUL_VAL_`) and
  flattened multiplex alike.
- `text`: the source as text: a line diff, `[meta].name` from a file that may
  not parse, and the filename rules.
- `byte_name` and `parse_byte_name`: the name a field cut without a catalogue
  is saved under.

Catalogues already written read and write unchanged, byte for byte.
`tests/fixtures/uds.toml` shows the ISO-TP tunnel and UDS keys 0.5.0 adds.

The off-by-default `ts` feature derives `ts_rs::TS` on every public serde type,
under the names consumers already import: `Catalogue` as `Catalog`,
`CatalogueSummary` as `CatalogSummary`, `DiffRow` as `DiffLine` and
`RtuSettings` as `ModbusRtuOptions`. `cargo test --features ts` pins the
declarations. The JSON is camelCase but for `ModbusRtuOptions` and
`FrameIdConfig`, which keep the snake_case shapes consumers already hold. The
snake_case an edit op's fields and a tunnel's or framing's values had before
0.5.0, and a `validate_*_fields` input's before 0.6.0, is still read.

```toml
wslib-wiretap-catalogue = { version = "0.7", registry = "wired-square" }
```
