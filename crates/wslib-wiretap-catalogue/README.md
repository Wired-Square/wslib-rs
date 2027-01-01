# wslib-wiretap-catalogue

WireTAP-format device catalogues: one TOML file describing a device's CAN,
serial, Modbus and UDS frames and how to decode them. This crate parses, validates,
decodes, edits and migrates them, frames a serial line by them, and bridges to
Vector DBC. It takes bytes and returns values, with no I/O and no clock; the
Modbus register map, poll schedules and RTU framing are wslib-modbus's.

```rust
use wslib_wiretap_catalogue::{Catalogue, CatalogueError, decode, validate};

fn show(text: &str, bytes: &[u8]) -> Result<(), CatalogueError> {
    let catalogue = Catalogue::parse(text)?;     // shorthands and mirror/copy resolved
    let findings = validate::validate(text);     // field path and message
    let frame = catalogue.frame(0x123).unwrap();
    for s in decode::decode_frame(&catalogue, frame, bytes).signals {
        println!("{} = {}", s.name, s.display);
    }
    Ok(())
}
```

- `Catalogue::parse` resolves the four frame sections into one model: mirror
  and copy inheritance, header-field masks, mux trees, and the Modbus authoring
  shorthands through `wslib_modbus::ModbusManifest`.
- `validate::validate` returns `{ field, message }` findings. `[meta]`, but for
  its `format`, and `[frame.modbus]` are `wslib_modbus::validate`'s, so their
  messages say "Catalogue"; the CAN, serial, tunnel and UDS rules are this
  crate's. The granular `validate_*_fields` check one form's fields.
- `decode`: bytes to signal values, 1 to 64 bits signed or unsigned (to 2048
  for text), scaled exactly, in either byte and word order, through enum, hex,
  text and Unix-time formats and nested mux selection. `model::Signal::word_order`
  has the bytes each of the four orders gives.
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
  touched. `SetNodeAddress` moves a node and its registers to another Modbus
  address together. A renamed frame, signal or enum label takes every device's
  references to it along, and a renamed CAN frame its mirrors' and copies'. An
  op that would make one mean another frame, signal or number, or may do so, is
  refused: send a swap of two labels as one op, swap two signal names through a
  temporary one, and move or rename signals one at a time.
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

## The format number

A catalogue may say `[meta] format = 1`, the rules it was written to. This
version reads up to `NEWEST_FORMAT`, 1, and takes a file without a number. The
number says only that a file is too new, never that it is old, and
`[meta] version` is the file's own and unrelated.

A file with a higher number, or one that isn't a whole number from 1 up, still
parses and decodes what it can, but a sign or a scale could be wrong.
`Meta::unsupported_format` and `CatalogueSummary::unsupported_format` say so,
for the app to mark its values or refuse them. `validate::validate` reports it.
Edits, `bump_meta_version`, `migrate`, DBC export, `command_limits` and `plan`
refuse such a file.

`migrate` writes the current number when it upgrades something else.

## Driving a device

A node that is a product has a `[node.<name>.device]`. It says which model the
product is, where its readings are, what it can handle and the commands that
drive it. Several nodes in one file can each have one, such as an inverter and
its meter on one Modbus line, so every call takes the node's name. A node without
a `device` is a plain peer.

```toml
[meta.modbus]
port = 502

[node.meter]
device_address = 7

[node.meter.device]
kind = "meter"
```

Below, `[…device…]` is short for the path under the node. `[meta.modbus] port`
and `[meta.can] bitrate` and `data_bitrate` are only what the file expects. Never
set a bus from them.

A device's `protocol`, `"modbus"` or `"can"`, says which frames it means. It can
be left out where the node has frames of only one, or has none of its own and
the file has frames of only one. `Catalogue::resolve` gives the frame and signal
that a reading, or any other reference, means, the mux cases the signal is in
and how often the frame comes.

Over Modbus a device uses only its own node's frames: those whose `node` names
it, and those that name none and are read from its `device_address`. A node
without an address has `[meta.modbus]`'s. A reference to another node's frame
doesn't resolve, and a command that writes one is refused, so every request
`plan` gives for a node has that node's address and no other.

A device of any kind can list meters, each a `[[ …device.meter ]]`, served as
`Device::meters`. A meter's totals are running totals, and its voltage and
current never stand in for its power.

`[…device.battery]`, `[…device.solar_total]` and each `[[ …device.solar ]]` can
give running totals of energy. The library adds and subtracts none of them. A
battery's `charged_from_grid` and `charged_from_solar` are inside its `charged`,
so never add them to it. `[…device.solar_total]` wins over the inputs, which add
up to the device's total only where it is left out and every input has one.

This version only listens to a device on CAN: it plans no command for one and
asks it for no value. That is a limit of this version, not of CAN.

A command is planned whole, before anything is sent, and only for a device whose
model is known:

```rust
use std::collections::BTreeMap;
use std::error::Error;

use rust_decimal::Decimal;
use wslib_wiretap_catalogue::Catalogue;
use wslib_wiretap_catalogue::device::{CommandName, FromName, IdentifyValue, WriteRequest};

/// `node` is the one to drive. `code` is what its identify signal just read, on
/// this connection. `ours` is the most this site allows of each amount.
fn charge(
    catalogue: &Catalogue,
    node: &str,
    code: i64,
    ours: &BTreeMap<FromName, Decimal>,
) -> Result<Vec<WriteRequest>, Box<dyn Error>> {
    let device = catalogue.identify(node, &IdentifyValue::Number(code))?;
    let mut amounts = BTreeMap::new();
    for (from, limits) in catalogue.command_limits(node, CommandName::Charge)? {
        let ours = ours.get(&from).ok_or_else(|| format!("no limit of our own for {from}"))?;
        amounts.insert(from, limits.highest.min(*ours));
    }
    Ok(device.plan(CommandName::Charge, &amounts)?)
}
```

`highest` is the most the register takes, not what this battery or this site can
bear, so an amount with no limit of the caller's own is an error and never
`highest`. An amount below `lowest` is left as it is and refused: raising it
would send more than was asked for.

A `WriteRequest` is an enum with a variant for each protocol, `Modbus` so far,
and more can be added. Refuse one you don't know, and send none of its command.

Nothing here sends. Send one `WriteRequest` per call, in order, and stop at the
first failure. Never hand several to `wslib_modbus`'s `write_verified` at once:
it joins neighbouring registers, so two steps would go out as one write.

`validate::validate` reports what is wrong with the section, and
`device::notes` what is only unfinished. `device::COMMANDS` lists the commands
and the amounts each takes, and `device::FROM_NAMES` and `device::CAPABILITIES`
describe the rest of the section's names, each with its unit.

`device::KINDS` lists the kinds of product the library knows, and the commands
and capabilities each takes. A file's `kind` is free text and only steers
`notes`: a command its kind doesn't take is still planned.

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
wslib-wiretap-catalogue = { version = "0.10", registry = "wired-square" }
```
