# Changelog

## 0.10.0

- `[meta] format`, a whole number, says which rules a file was written to. This
  version reads up to `NEWEST_FORMAT`, 1. A file without one is accepted.
- Breaking, new public fields: `Meta::unsupported_format` and
  `CatalogueSummary::unsupported_format`, an `UnsupportedFormat`: `TooNew`, or
  `Unreadable` for one that isn't a whole number from 1 to 4294967295. Such a
  file still parses and decodes as it did. What is decoded may be wrong, so mark
  it or refuse it.
- `validate` reports either at `meta.format`.
- Breaking: `apply_edit`, `apply_edits`, `bump_meta_version`, `migrate` and DBC
  export refuse such a file with `DocumentError::UnsupportedFormat`, and
  `Catalogue::command_limits` and `IdentifiedDevice::plan` with
  `PlanError::UnsupportedFormat`. Identifying a device, its readings and
  `rtu_rules` are unaffected.
- `migrate` sets `[meta] format` when it upgrades something else, with a line
  for it in `Migration::summary`. It adds no `[meta]` to a file without one.
- Breaking, a new public field: `Frame::disabled`, a Modbus frame's
  `disabled = true`, which says not to poll it. Only wslib-modbus's manifest
  gave it. Decoding is unchanged, `validate` doesn't report it, and a frame
  edit keeps it.
- Breaking: a product is described in `[node.<name>.device]`, no longer in a
  top-level `[device]`, so several nodes in one file can each be one. What its
  keys mean is unchanged.
  - To move a file, put `[device]` and its parts under the product's node, adding
    a `[node.<name>]` if it has none, `[device.modbus]`'s `port` in
    `[meta.modbus]`, and `[device.can]`'s `bitrate` and `data_bitrate` in
    `[meta.can]`. In a file that still has its CAN settings in
    `[frame.can.config]`, put the last two there, as a `[meta.can]` would hide the
    rest of it. Nothing moves a file by itself. A top-level `[device]` isn't
    read, and `validate` says where it goes.
  - To move a caller, give the node's name first to `Catalogue::device_protocol`,
    `resolve`, `identify`, `capability` and `command_limits`. Read
    `Catalogue::device` as `NodeDef::device`, `Device::modbus` as
    `ModbusConfig::port`, and `Device::can` as `CanConfig::bitrate` and
    `data_bitrate`. `DeviceModbus` and `DeviceCan` are gone.
- Breaking: `IdentifiedDevice` is of one node, which `node()` gives, and plans
  only for it. Two nodes may have the same identify value or model name.
- `device::NodeError` says that the file has no such node, or that the node has
  no device. It is the `source()` of a new `Node` variant of `ProtocolError`,
  `ReferenceError`, `IdentifyError`, `CapabilityError` and `PlanError`.
  `ProtocolError::NoDevice` is gone.
- Breaking: over Modbus a device uses only its own node's frames. A frame is of
  the node its `node` names, else of the one at its address, and a node without
  an address has the file's. A reference to another node's frame doesn't
  resolve, a command that writes one isn't planned, and `validate` reports both
  with the two addresses. So is a frame whose `node` isn't in the file, or is at
  another address than the frame. Every request `plan` gives has its node's
  address. A command could go to several addresses before.
- Breaking, a new public field: `Frame::modbus_named_node`, the `node` a Modbus
  frame names. `Frame::modbus_node` is still the one at its address.
- Breaking, a new public field: `NodeDef::unreadable_address`, a
  `device_address` that isn't a whole number from 0 to 255. Over Modbus, such a
  node's references and commands, and a frame that names it, are refused with
  `ReferenceError::NodeAddress`. `validate` reports it on any node, and one in
  `[meta.modbus]`.
- Fix: `migrate` leaves a file whose `[meta.modbus] device_address` can't be
  read without a node. It wrote address 1 to the file and its registers.
- A `protocol` left out is that of the node's own frames, then the file's.
- `validate` and `device::notes` cover every described node, and their paths
  start at `node.<name>.device`. `validate` checks the bus settings in every
  file. An unknown key straight in `device` is a note.
- Breaking: every `SetDevice…` op, `RemoveDeviceCommand` and `MoveDeviceStep`
  take a `node`, and `SetDeviceModbus` and `SetDeviceCan` are gone.
  `SetModbusConfig` owns `port`, and `SetCanConfig` `bitrate` and
  `data_bitrate`: not sent keeps them, null removes them.
- `EditOp::SetNodeAddress` changes a node's `device_address` with the
  `node_address` of its registers. It is refused where another node has the
  address, or where it can't be told whose a register is. An address that can't
  be read is replaced on the node alone, and no register's changes.
- `DocumentError::NoNode`: the two kinds of op above refuse a node the text
  doesn't have, and never make it. `parse` makes up a `Slave N` node for an old
  file, which is in the text only after `migrate`.
- Breaking: `RenameKey` never renames a node over another, whatever
  `error_if_exists` says. It deleted the node that was there.
- Fix: `RenameKey` with `update_transmitter_refs` follows a node into frames
  written as inline tables, and where its name is given in quotes. It keeps the
  comment after each reference it rewrites.

## 0.9.0

- Breaking: `UpsertSignal` owns `word_order`, in a new public field
  `edit::SignalFields::word_order`. A form that doesn't send it removes it from
  the file, which changes what a signal over 16 bits that had one decodes to.
  Fill it from `Signal::word_order`, as with `byte_order`.
- `validate` reports a signal's `word_order` that can't be read on CAN, serial
  and UDS, as it did on Modbus. It was read as `big`.
- `Signal::word_order`'s docs give the bytes of each of the four orders.
  Decoding is unchanged.
- Breaking, a new public field: `device::Device::meters`, each
  `[[ device.meter ]]` as a `device::DeviceMeter`, on a device of any kind.
- Breaking: `EditOp` gains `SetDeviceMeter`, which adds, sets or removes a
  meter.
- `validate` checks a meter's references as it does a battery's, that several
  meters have names of their own, that a signed `power` has a `positive`, and
  that each reading's signal is in a unit of its sort. `device::notes` says
  where a meter has neither power nor a running total, and where its power
  signal has no `max`. A renamed frame or signal is followed into a meter.
- `device::KINDS` lists the kinds `inverter`, `hv_battery` and `meter`, each a
  `KindInfo` with the commands and capabilities it takes. `Device::kind` stays
  free text.
- `device::notes` reports a kind that isn't one of them, and a command or
  capability the kind doesn't take. A battery's commands are "Not filled in
  yet" only where the kind takes them. Planning doesn't read the kind.
- Breaking: `device::DeviceReadings` is now `DeviceBattery` and `DeviceSolar`,
  as each has energy totals of its own. `DeviceSolar` has no `positive`, which
  `validate` still reports. It also replaces `edit::SolarFields`.
- Breaking, new public fields: `DeviceBattery`'s `charged`, `discharged`,
  `charged_from_grid` and `charged_from_solar`, `DeviceSolar::generated`, and
  `Device::solar_total`, which is `[device.solar_total]` with a `generated` for
  the whole device. All are running totals, and the library adds up none.
- Breaking: `SetDeviceBattery` and `SetDeviceSolar` own those keys, so a form
  that doesn't send them removes them from the file. `EditOp` gains
  `SetDeviceSolarTotal`.
- `validate` reports an energy total whose signal has no unit of energy.
  `device::notes` says where `charged`, `discharged` or the device's solar total
  is not filled in yet, in a section the file has and its kind takes.
- Fix: DBC export refuses a signal over 16 bits whose `word_order` is little,
  naming it and its frame, as DBC can't express swapped words. It wrote the
  signal without the swap, so a DBC reader read another value.
- Fix: `migrate` keeps a frame's own `interval` where it also has one under
  `[tx]`. It wrote the `[tx]` one as `interval_ms`, which changed a CAN or
  serial frame's interval and stopped every Modbus frame being read.

## 0.8.0

- Breaking, new public fields: `Catalogue::device`, `Signal::writable`,
  `Signal::unreadable_limit` and `edit::SignalFields::writable`. A struct
  literal that names every field needs them.
- Breaking: `EditOp` gains the fourteen `[device]` ops below, which an
  exhaustive match must take.
- Breaking: `UpsertSignal` owns `writable`, so a form that doesn't send it
  removes it from the file, as with `min` and `max`. It is written when true.
  `false` means the same as absent and isn't written.
- Breaking: no op renames a frame onto another one's key. `SetFrame` and
  `UpsertFrame` with `rename_from`, and `RenameKey` under `frame.<protocol>`,
  return an error where the key is taken, in every protocol and whatever
  `error_if_exists` says. They deleted the frame that was there.
- Fix: a parsed Modbus `Signal` has the `min` and `max` the file gives it. It
  had neither, so a form that filled itself from it and saved with
  `UpsertSignal` removed both from the file.
- Fix: the signal a Modbus frame's own keys make has the `min`, `max`,
  `confidence` and `precision` the frame gives.
- Fix: a parsed Modbus `Signal` keeps its `notes`, `confidence` and
  `precision` where another signal in its frame has a layout that is skipped.
  All of them were dropped, and saving such a form removed the first two.
- `[device]` describes the product a catalogue is for: its kind and make, its
  port, how to tell its models apart, where its battery and solar readings
  are, what it can handle, and the commands that drive it.
  `Catalogue::device` is the section as `device::Device`. A part that can't be
  read is left out and reported, and loses nothing else. A file without the
  section reads as it did.
- `[device]`'s `protocol` is `"modbus"` or `"can"`, a `device::DeviceProtocol`.
  Left out, it is the only protocol the file has frames of. Where there are
  more, `validate` asks for it, and nothing resolves or plans until it is there.
  `[meta]`'s `default_frame` is never used for it. `[device.can]` has the
  `bitrate` and the FD `data_bitrate`.
- A device on CAN is only listened to in this version. `IdentifiedDevice::plan`
  refuses its commands with `PlanError::Unsupported`, and `validate` reports
  them.
- `Catalogue::resolve` gives the signal a `SignalRef` means as a
  `ResolvedSignal`: its frame, the signal, the mux cases it is in and the
  frame's interval. A CAN frame is matched by its number and by whether it is
  extended, however it is spelt. A signal can be in the plain list, in a mux case
  at any depth or in the frame this one mirrors. A name used twice in the frame,
  a frame spelt twice, a frame with a tunnel and a UDS frame are errors, and
  `validate` reports them.
- A key this version doesn't know in a reference, a command, a step or a write is
  reported. The reference doesn't resolve and the command isn't planned, as the
  key may change what is meant. An edit op keeps it.
- `validate` reports a CAN `mirror_of` or `copy` that names no frame or its own,
  and a `[frame.can]` key that is no number where `[device]` uses CAN.
- `validate` reports a table under a CAN `mux` that is no case and no key the
  format has. Such a table was skipped without a word. Cases are decimal
  numbers, ranges or lists straight under `mux`.
- A CAN frame's `mirror_of` and `copy` follow the frame they name through every
  op that renames it. An op that would make one mean another frame is refused.
- A signal's `writable = true` is its author's claim that a command may write
  it. No command writes a signal without it.
- `Signal::unreadable_limit` (`unreadableLimit` in JSON and TS) is the
  `LimitKey` of a `min` or `max` that is not a finite number, in any protocol.
  Neither that limit nor `writable` is served then. A command or capability
  that uses the signal is refused by that key, so a limit that can't be read
  never passes for no limit.
- `validate` reports what is wrong with a `[device]`. `device::notes` returns
  what is only unfinished or worth a look, which is no fault.
- `validate` reports `[meta.modbus]`'s `byte_order` in a file with commands and
  no `default_byte_order`. wslib-modbus doesn't read it, so it would poll in
  one order while commands are written in another.
- `device::COMMANDS` lists every command with a description and the `from`
  names it takes. `device::FROM_NAMES` and `device::CAPABILITIES` list every
  `from` and capability with a description and its unit. All three serialise,
  as `CommandInfo`, `FromInfo` and `CapabilityInfo` in TS.
- `Catalogue::identify` matches the value read from a device to one model and
  gives an `IdentifiedDevice`, the only thing that plans a command.
  `IdentifiedDevice::plan` works the whole command out into `WriteRequest`s, or
  gives the first reason none may be sent. `WriteRequest` is a
  `#[non_exhaustive]` enum with a variant for each protocol, `Modbus` so far.
  `Catalogue::command_limits` gives the lowest and highest of each amount a
  command needs, in watts or percent, and `Catalogue::capability` where to read
  what the device can handle. An amount outside its limits is refused, never
  brought inside them. One that fills two signals is held to the range both
  accept.
- `Capability::watts` turns a capability's reading into watts. A reading
  outside the signal's own `min` and `max` is `None`, which is how a device
  says "not available".
- A command to device address 0, a broadcast on a serial line, is refused and
  reported by `validate`. `device::notes` returns an address from 248 to 255
  on a frame a command writes.
- Send one `WriteRequest` per call, in order, and stop at the first failure.
  Don't hand several to wslib-modbus's `write_verified` at once: it joins
  neighbouring registers, and two steps would go out as one write.
- `EditOp::SetDevice`, `SetDeviceModbus`, `SetDeviceCan`, `SetDeviceIdentify`,
  `SetDeviceModel`, `SetDeviceBattery`, `SetDeviceSolar`,
  `SetDeviceCapability`, `SetDeviceCommand`, `RemoveDeviceCommand`,
  `SetDeviceStep`, `MoveDeviceStep`, `SetDeviceLimits` and `SetDeviceTriedOn`
  write each part of `[device]`, in whichever form the file has it. They take
  the parts as `Device` serves them. A part left out is removed. A moved step
  takes its comments along.
- Every op that renames a frame or signal of the protocol `[device]` uses, the
  generic ones too, updates `[device]`'s references to it. Over CAN that takes in
  signals in mux cases, and references through a frame that mirrors the one
  edited. Deleting a frame or signal leaves its references, and `validate`
  reports them.
- An op that would leave the protocol of `[device]` in doubt, such as one that
  adds the first frame of a second protocol, writes the present one down. An op
  that names another is refused where a reference would then mean something else.
- The same ops update a step's `value` and a model's `identify` where a number
  of the signal's `enum` gets a new label, so a command sends the same number as
  before. That holds where the old label is now on another number, as in a swap.
  A label whose number is gone from the `enum` is left alone.
- An op is refused where it would make `[device]` mean another frame, signal or
  number: one that puts a name or label `[device]` uses on a second signal or
  number, or gives one it uses that nothing has to a signal, number or frame
  that was already there. For that rename, point `[device]` at the present name
  first.
  A rewrite of a whole frame that may have either moved a signal `[device]` uses
  or renamed it is refused too: change its signals one at a time. Each op is
  judged alone, so an editor sends a swap of two labels as one op, and swaps two
  signal names through a temporary one. A file that already has such a duplicate
  can still be edited.
- `validate` reports a model whose `identify` is a label on two numbers, and
  `Catalogue::identify` refuses it with `IdentifyError::AmbiguousLabel`.
- A message counts steps, solar inputs and `tried_on` entries from 1. A
  finding's `field`, an op's `index` and `PlanError::Step`'s `step` count from 0.

## 0.7.0

- Breaking: `MirrorTracker` tells a standard frame from an extended one with
  its number, by wslib-wiretap-protocol's `FrameKey`. `observe` takes a
  `FrameKey` for the raw id, and `verdicts` yields one for each mirror. Write
  `tracker.observe(FrameKey::new(id, is_extended), bytes, t)`.
- Breaking: `MirrorTracker::frame_key` replaces `mask_id`. It gives the key
  `verdicts` uses for a delivered frame: the number under `frame_id_mask`, and
  the kind the catalogue declares for that number. Where it declares both
  kinds, or neither, the kind given is kept. So a caller that only guesses the
  kind sees no change unless the catalogue declares both.
- Breaking: `MirrorVerdict` gains `source_is_extended` (`sourceIsExtended` in
  JSON and TS). A struct literal needs the new field.
- Fix: where a catalogue declares a standard and an extended frame with one
  number, or two that share one under `frame_id_mask`, a mirror is compared
  with its own source only. The other frame's bytes could fail a true mirror
  or pass a broken one; of two mirrors with one number only one was tracked;
  and a mirror with its source's number was compared with itself, so always
  valid.
- An extended frame on the bus that the catalogue does not declare is still
  taken for a declared standard frame with its number, and a standard one for
  a declared extended frame. Declare both to keep them apart.

## 0.6.9

- Fix: `validate_frame_fields` takes the catalogue's `default_extended`
  (`defaultExtended` in JSON and TS) for a CAN frame that does not set
  `extended`, before the id's width. With `default_extended = false` it
  passed `0x800`, which no standard frame has. A caller that does not send it
  sees no change.
- Fix: `validate_frame_fields` refuses a CAN frame that is an existing one
  spelt another way, naming its key. `224` beside `0x0E0` passed, as only key
  text was compared. Send each frame's `key` and own `extended` in the new
  `existing_frames` (`existingFrames` in JSON and TS), a list of the new
  `ExistingFrame`. A standard and an extended frame with one number are still
  two frames. A caller that does not send it sees no change. A Rust struct
  literal of `FrameInput` that names every field needs both new ones.
- Fix: DBC export refuses a CAN frame key over 29 bits, naming it.
  `0x20000000` went out as `BO_ 2684354560`, an id no frame has, and
  `0x9800F300` as the id of `0x1800F300`. `0x9800F300` alone, which DBC import
  wrote before 0.6.7, no longer exports: rename the key to `0x1800F300`.
- Fix: DBC import drops `BO_ 3221225472`, which by convention is named
  `VECTOR__INDEPENDENT_SIG_MSG` and holds signals of no message, and every
  `CM_`, `VAL_` and `SG_MUL_VAL_` line for it. It came in as an extended frame
  `0x00000000`, took the comments and value labels of `BO_ 2147483648`, and
  had a file with both refused. Any other id with bit 31 and bit 29 or 30 is
  refused, naming the line, as those bits were dropped and `CM_ BO_ 2684354817`
  landed on `BO_ 2147483905`.
- Fix: DBC import keeps the comment of a signal that has value labels. It wrote
  `notes` inside the signal's `enum` table, where nothing reads it.
- Fix: DBC import writes the selector values of an `SG_MUL_VAL_` line as one
  mux case, such as `"0-3"` or `"0-3,7"`, where they have the same signals. It
  wrote a case for each value with a copy of each signal, which the flattened
  DBC export then wrote as signals that share a name. A range over 1001 values
  is split into parts that decode reads whole. What a frame decodes to is
  unchanged, but the matched case's key is now the whole `"0-3"`.
- Fix: DBC import reads `\"` as `"` and `\\` as `\` in a comment, value label
  or unit, as export writes them. It kept the backslashes, and each export
  and import added more. A `\` before anything else, as in `C:\temp`, stays.

## 0.6.8

- Fix: DBC import refuses an id over 16 bits without bit 31, naming the line
  and the id as the file spells it. It kept the low 16 bits, so
  `BO_ 402715392` came in as `0x0000F300`, and a `CM_`, `VAL_` or
  `SG_MUL_VAL_` line could land on another message.
- Fix: DBC import refuses two `BO_` lines that become one frame, naming each
  id as the file spells it. Two lines with one id wrote one TOML table twice,
  which does not parse.
- Fix: `validate` reports a CAN frame key over 29 bits, such as the
  `0x9800F300` that DBC import wrote before 0.6.7. No frame has that id, and
  nothing said so. The catalogue still loads.
- Fix: where two CAN frame keys share the number a `mirror_of` or `copy`
  names, it takes the key spelt the same, then the frame of its own kind,
  standard or extended, then the first, and itself only when it spells its
  own key or no other frame has the number. It took the first in text order,
  so `mirror_of = "0x0E0"` read an extended `0x000000E0`. DBC export, the
  summary and `MirrorTracker`'s window follow the same rule. The tracker
  still matches delivered frames by number alone.

## 0.6.7

- Fix: DBC export sets bit 31 of an extended frame's id on every line that
  carries it, as DBC marks a 29-bit id. `0x1800F300` went out as
  `402715392`, not `2550199040`. A frame is extended by the parser's rule:
  its own `extended`, then `default_extended`, then an id over `0x7FF`.
- Fix: DBC import reads `BO_ 2550199040` as the extended frame `0x1800F300`.
  It kept bit 31 and wrote `0x9800F300`, an id no frame has. An id over
  `0x7FF` written both with and without bit 31 is refused, as both are one
  frame.
- Fix: `validate` reports two CAN frame keys that spell one frame, such as
  `0x0E0` and `224`, and DBC export refuses them. It wrote two `BO_` lines
  with one id. A standard and an extended frame with one number stay two
  frames.

## 0.6.6

- Fix: DBC export writes each character outside `A-Z`, `a-z`, `0-9` and `_`
  in a signal, message or node name as `_`, so DBC import reads back the
  file export wrote. A space, bracket, `-`, `.` or non-ASCII letter went out
  as it stood. A signal that this gives another signal's name takes a suffix.
- Fix: DBC export writes a frame with no `transmitter` as sent by
  `Vector__XXX`, the DBC name for no sender. It wrote `WireTAP`, a node
  `BU_` did not declare, and DBC import read that back as the frame's
  transmitter.

## 0.6.5

- Fix: DBC export declares in `BU_` a receiver named only on a signal inside
  a mux, at any depth. It was written on the signal's `SG_` line alone.
- Fix: DBC import leaves out `min` and `max` on a signal whose range is the
  one its bit length, scale and offset give, as export writes it. A 64-bit
  signal took an explicit `min` and `max`.

## 0.6.4

- Fix: DBC export writes a signal, message or node name that starts with a
  digit with `_` before it, as a DBC identifier may not start with one. A
  signal that the prefix gives another signal's name takes a suffix.
- Fix: DBC export writes a signal's range exactly where its scale allows,
  so a 64-bit unsigned signal ends at `18446744073709551615`, not
  `9223372036854776000`, and a 64-bit signed one spans all 64 bits.
- Fix: DBC import refuses a signal whose `SG_MUL_VAL_` ranges hold no value,
  and a multiplexed signal in a message with no `M` selector, naming the
  message and signal. Both were dropped. A message whose last `M` is placed
  by an `SG_MUL_VAL_` line takes the `M` that no line places as its root. It
  was refused.
- Fix: DBC import names the same fault every time it refuses a file with
  several: the first by message id, then by name.

## 0.6.3

- Fix: DBC import keeps a nested selector whose dependents' `SG_MUL_VAL_`
  ranges hold no value as a plain signal in its case. It was dropped.
- Fix: DBC import refuses a message with two `M` selectors that no
  `SG_MUL_VAL_` line places, naming the message and both, as a frame holds
  one multiplexer. It kept the last and dropped the other.
- Fix: DBC import refuses a signal whose multiplexer is neither the
  message's `M` selector nor in one of its cases, naming the signal and that
  multiplexer. It was dropped with everything under it.

## 0.6.2

- Fix: DBC import keeps a muxed signal that has no `SG_MUL_VAL_` line in a
  message where others do, in its `m<n>` case of the root selector. It was
  dropped.
- Fix: DBC import no longer takes many seconds over a file with thousands of
  `SG_MUL_VAL_` lines beside a nested selector with a wide range.
- Fix: DBC import refuses a file with two nested selectors in one mux case,
  naming the message, the case and both selectors, as a case holds one. It
  kept the first and dropped the other with every signal under it.
- Fix: DBC import keeps an `m<n>M` signal that nothing depends on as a plain
  signal in its case. In a message with no `SG_MUL_VAL_` lines it was
  dropped.

## 0.6.1

- Fix: a frame with both `signals` and the legacy `signal` is validated, and
  exported to DBC, by its `signals`, the key the parser reads. A finding's
  path still says `.signal[i]`. A Modbus frame's display, scale and layout
  findings follow with wslib-modbus 0.3.1.
- Fix: a `[meta.serial.checksum]` whose legacy `big_endian` isn't a boolean is
  a finding, unless a byte order overrides it. It reads as little-endian, as
  before.
- Fix: a checksum's byte-order finding names `byte_order` when that is the
  file's key, not always `endianness`. `validate_checksum_fields` still says
  `checksum.endianness`.
- Fix: DBC export takes a signal's byte order from `byte_order`, then
  `endianness`, as the parser does, not from `endianness` alone. The default
  is `[meta.can]`'s, not `[meta]`'s `default_endianness`, and a mux selector
  exports in it, as it decodes.
- Fix: a serial frame, and a mux case of any frame, decodes and exports the
  legacy `signal` where it has no `signals`, as a CAN or UDS frame does. A mux
  case's `signal` has its layout validated. A Modbus frame still reads
  `signals` alone.
- Fix: a flattened DBC export tags a nested mux's signals with the value the
  combined selector's bits hold: little-endian, the nested selector's are the
  high bits. A frame no combined selector describes, such as one with signals
  beside a nested mux or selectors that don't adjoin, is written in the
  extended form (`SG_MUL_VAL_`).
- Fix: DBC export writes a mux case keyed by a range or a list, in the
  extended form, under each value that decodes to it. A value two keys share
  goes to the case decode picks, and one the selector can't hold is left out.
  Such a case has its layout validated.
- Fix: a catalogue with `[frame.can.config]` exports to DBC.
- Fix: a signal's `byte_order` that is neither `big` nor `little` is a
  finding, at `.byte_order`, as an `endianness` is.
- Fix: DBC import takes the default byte order from the majority of the mux
  selectors where there are any, since a selector can't state its own, else
  from the majority of the signals.
- Fix: DBC export resolves `mirror_of` by frame id, as the parser does, so
  `256` and `"0X100"` name `[frame.can.0x100]`, and gives a `copy` its
  source's length and transmitter.
- Fix: a DBC frame without a `length` is long enough for the signals under a
  nested mux.
- Fix: a signal's `byte_order` or `endianness` that isn't a string is a
  finding, and a serial frame's signals and mux are validated as a CAN
  frame's are, without the DBC rules for signal names.
- Fix: DBC import refuses a file whose `SG_MUL_VAL_` ranges expand to more
  than 262144 values in all, a nested selector's counted once for each value
  of its own, instead of running out of memory.
- Fix: DBC import refuses a file whose `SG_MUL_VAL_` selectors loop, or nest
  more than 16 deep, instead of overflowing the stack.
- Fix: the extended DBC export merges mux signals, and nested selectors, only
  where they are the same one, not wherever they share a name. The first keeps
  its name and each other gets its lowest case value, as `V_m2`, then `V_m2_2`
  if that is taken, shortened to 32 characters. A mux selector or signal that
  shares a plain signal's name is renamed too, the root selector as `S_M`.

## 0.6.0

- Takes wslib-bits 0.1.3, whose `hex::format_bytes` writes a UDS frame's
  `request` and `response`.
- Fix: every frame op keeps an inline frame table (`vin = { … }`) inline,
  with the keys it does not model and its inline signals. `SetFrame`,
  `UpsertFrame`, `SetTable`, `UpsertArrayItem` and `UpsertSignal` replaced
  it with a standard table, losing those, and `AddFrame` did so rather than
  refuse the key; `SetMux` and `SetTunnel` refused it as missing;
  `RemoveArrayItem`, `DeleteAtPath` and `RenameKey`'s `set_value` did
  nothing under it. A table the ops create is still a standard one.
  `SetFrame` and `UpsertFrame` sort the CAN frames only when they add or
  rename one, and `DeleteAtPath` sorts its parent only when it removes a key.
- `SignalInput` and `ChecksumInput` read camelCase, and the snake_case they
  read before. Their `endianness` is also read as `byteOrder` or
  `byte_order`.
- `summary::FrameRow` gains a UDS frame's `udsResponsePrefix`
  (`Frame::uds_response_prefix`), `udsSessions` and `udsSecurity`, each left
  out when absent.
- `EditOp::SetTunnel`'s `tunnel` is optional: absent, it removes the frame's
  tunnel, and does nothing when there is none. The frame stays, with a header
  of its own where the tunnel's implied it.

## 0.5.0

- `TunnelProtocol::IsoTp`, written `protocol = "iso_tp"`, on the CAN frame of
  the request id. Its `[frame.can.<id>.tunnel]` takes `peer` (the id that
  answers), `addressing` (`normal`, the default, `extended` or `mixed`),
  `address` and `peer_address` (the request's and the peer's address byte,
  the second defaulting to the first), `functional` (a functional request
  id), `carries` (`raw`, the default, or `uds`) and `node`. 29-bit ids and
  CAN FD come from the frame's `extended` and `fd`. An id is a string such as
  `"0x7E8"` or an integer.
- `FrameTunnel` gains `peer`, `addressing` (`IsoTpTunnelAddressing`),
  `address`, `peerAddress`, `functional`, `carries` (`IsoTpTunnelPayload`)
  and `node`, each optional. A Modbus tunnel serialises as before. TS
  declares `IsoTpTunnelAddressing` and `IsoTpTunnelPayload`.
- `Catalogue::isotp_channels` returns each ISO-TP tunnel that resolves, as an
  `IsoTpChannel`: its request, peer and functional ids, 29-bit or not, the
  tester's `wslib_isotp::Framing`, what it carries and its node.
  `Catalogue::isotp_channels_on` finds the channels sending or answering on
  an id, every one sharing a functional id. `IsoTpChannel::tap_config` and
  `Catalogue::isotp_tap` give the `wslib_isotp` tap, the tester (the request
  id) as side A and the peer as side B, reading CAN FD frames of any length
  and messages up to 64 KiB. The tap reassembles the request and peer ids
  only: wslib-isotp's `TapConfig` has no field for a functional id, so a
  functional request is not reassembled.
- `validate` reports, under `frame.can.<id>.tunnel`: an ISO-TP tunnel on a
  frame whose key is not an id; a missing or malformed `peer`; an
  `addressing`, `carries`, `functional`, `address` or `peer_address` it
  cannot read; extended or mixed addressing with no `address`, and an address
  byte with normal addressing; `carries = "uds"` with no `node`, or a `node`
  the file does not declare; a Modbus key on an ISO-TP tunnel and an ISO-TP
  key on a Modbus one; a request, peer or functional id too wide for the
  frame's ids; a peer on the request id with the same address byte; an id
  two tunnels claim, a functional id excepted; and a `[frame.can.<peer>]`
  that declares signals. The parser keeps the frame and reads a malformed
  key as absent, a key of the other protocol too. A tunnel resolves unless
  its frame's key is not an id; it has no readable `peer`; extended or mixed
  addressing has no `address`; `carries = "uds"` has no `node`; an id is too
  wide; the peer is on the request id with the same address byte; another
  tunnel claims an id; the peer's frame declares signals; or its `node` is
  not declared.
- Renaming a node rewrites an ISO-TP tunnel's `node` as it does a
  `transmitter`.
- Fix: renaming a node rewrites a CAN `transmitter` and a Modbus `node` in
  an inline frame table (`0x100 = { transmitter = "BMS" }`) too; it rewrote
  them in standard tables only.
- Takes wslib-isotp 0.3.
- `[meta.uds]` names UDS data for every ECU in the file and
  `[node.<name>.uds]` for one, the node's entry winning: `session` by session
  id, `security` by its seed request's odd sub-function, `dtc` by the
  three-byte code and `nrc` by negative response code, each with `name` and
  `notes`; and `service`, by vendor service id, with
  `name`, `safety` (`read_only`, `state_changing` or `destructive`) and
  `notes`. `[meta.uds]` also takes `default_byte_order`, big when absent,
  and `dtc_format` (`iso14229` or `j2012`), for display. They are served as
  `Catalogue::uds` (`UdsConfig`) and `NodeDef::uds` (`UdsTables`).
  `EffectiveDefaults` gains `udsByteOrder`, so every parsed catalogue's
  `effectiveDefaults` serves it, `big` with no `default_byte_order`, UDS
  frames or not. The crate formats no DTC for
  display: wslib-uds has no formatter to call, and one here would restate the
  standards' tables.
- A vendor service id is a request service id that no standard defines. A
  request service id has bit 6 clear (a set bit 6 is a response's) and is
  not 0x3F or 0xBF, whose responses would be 0x7F and 0xFF. ISO 14229-1's
  services and OBD's, 0x00 to 0x0F, are standard. The `service` table, the
  `uds_service` lookup, `uds_safety` and a UDS frame's `response` all use
  this one rule.
- `Catalogue::uds_session`, `uds_security_level` (a key request's
  sub-function names its seed request's level), `uds_dtc`, `uds_service` and
  `uds_nrc` look an entry up for a node, else in the file's tables.
- `Catalogue::uds_safety(node, request)` gives a `ServiceSafety`: `class`,
  `wslib_uds::Safety::of`'s and the only one a send or scan acts on, and
  beside it `declared`, the `DeclaredSafety` the catalogue states for a
  vendor service. A declaration is its own type, so it cannot be passed as a
  class, and there is none for a service the standard defines, so a
  catalogue never lowers one's class.
- `validate` reports, under `meta.uds` and `node.<name>.uds`: a `uds` that
  is not a table; a key that is not a number or is outside its table's
  range, an even security level, and two spellings of one key (`3` and
  `"0x03"`), of which only one is read; a `service` entry for an id that is
  no vendor service's and a `safety` on one, a `safety` it cannot read or
  outside `service`, a `name` that is not a string, a `default_byte_order` or
  `dtc_format` it cannot read, and either on a node. The parser drops such an
  entry and keeps its table.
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
  `request`), `length` (the bytes its layout covers, absent when not known,
  at most 65536, the longest message a tap reads), `signals` (or the legacy
  `signal`, as a CAN frame reads them) and `mux` (bit 0 is the first byte
  after the identifying ones), `response`, `session` and `security`
  (documentation), `name` and `notes`. A request with the
  suppress-positive-response bit set is the same request as one with it
  clear.
  `Frame` gains `udsRequest`, `udsSide` (`UdsSide`), `udsNode`,
  `udsResponse`, `udsSessions` and `udsSecurity`, each optional; other
  frames serialise as before. A UDS frame's `frame_id` is its identifying
  bytes packed big-endian, or `NAME_KEYED_FRAME_ID` past four, for which
  `Frame::is_keyed_by_name` is true.
- A positive response's prefix is derived: the service id plus 0x40, then
  every other byte of the request, a sub-function's suppress bit clear. Five
  services answer with none of the request's bytes, and derive the response
  id alone: ClearDiagnosticInformation (0x14), ReadMemoryByAddress (0x23),
  RequestDownload (0x34), RequestUpload (0x35) and RequestTransferExit
  (0x37). So `request` is the bytes the answer echoes: `"19 02"`, not
  `"19 02 FF"`, which derives `59 02 FF`; a request with parameters the
  answer does not echo matches its request and no response, never another
  record's answer. `response` declares the prefix for a vendor service
  only, and may not start with 0x7F or with a byte that starts a standard
  service's request or response.
- `Catalogue::uds_frame(node, message)` finds the frame whose layout
  describes a request or response and the bytes after its identifying
  prefix, for `decode::decode_frame`. The longest prefix wins, then the
  node's own frame, then a frame declared for the message, then the first in
  `frames`. A request matches with its suppress-positive-response bit set. A
  frame whose `request` `validate` reports, or an empty one, matches nothing,
  so no frame matches a negative response; a reported or empty `response` is
  ignored for the derived prefix. A DID read's frame (`22 <did>`) also
  decodes the record in its write (`2E <did>`); nothing else is shared.
  `Frame::uds_response_prefix` gives the derived or declared prefix.
- `Catalogue::uds_request_frame(node, request)` names a request by the
  frame its bytes identify, whatever that frame's side, so a request
  answered negatively or not at all is named by a response-side frame. It
  is for naming, not decoding. Precedence is `uds_frame`'s, and a
  request-side frame wins over a response-side one with the same bytes.
- `Catalogue::bus_frames` yields every frame but a UDS one, and
  `Catalogue::uds_frames` the UDS frames. `Catalogue::protocol_frame`, and
  so `frame` and `decode::decode_by_id`, never finds a UDS frame.
- `Catalogue::uds_did_read(node, response)` splits a positive
  ReadDataByIdentifier response by each DID's `length` into a `DidRead` of
  `DidRecord`s, each with its frame and decoded signals. From the first DID
  with no frame, no `length` or too few bytes, the rest is `opaque`.
- `validate` reports, under `frame.uds.<key>`: a missing, unreadable or
  empty `request`; one starting with no request service id (a response's,
  0x3F or 0xBF); a 0x22 request naming other than one DID; two frames with
  the same request bytes, the suppress bit aside, or the same response
  prefix, and side for the same node, or both for every ECU, of which only
  the first ever matches; a `node` that is not declared; a `side` it
  cannot read; a `length` under 1 or over 65536; a signal or selector past
  `length`; an unreadable `response`, one on any service but a vendor one,
  or one starting as above; a `session` outside 0x01 to 0x7F; and a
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
  required, and `response` are `UdsHexBytes`, bytes or hex text, and are written
  as upper-case hex pairs separated by spaces, whatever the spelling given;
  a new or changed request with its suppress-positive-response bit clear. A
  `name` that is the key and a `response` side are not written. A value the
  file already holds keeps its spelling: `"22f190"`, `session = [0x03]`,
  `notes = ["…"]`, and a request that differs from the file's only in the
  suppress bit, `"31 81 02 03"` for `31 01 02 03`. The op refuses what
  `validate` would report of these keys: an undeclared `node` (by the same
  rule `validate` uses), a `request` or `response` as above, a `session`,
  `security` or `length` out of range, and a clash with another frame's
  request bytes or response prefix that the frame did not already have.
- `EditOp::SetTunnel` writes a `[frame.can.<key>]`'s `tunnel` from
  `TunnelFields`, the frame existing: both protocols' keys, of which it
  writes the chosen one's and removes the other's. Normal addressing, raw
  messages, a peer address equal to the address and a false
  `allow_broadcast` are not written unless the file already states them; an
  id keeps its spelling while its value is unchanged, and is otherwise
  written as `"0x612"`. An inline `tunnel = { … }` stays inline, with the
  keys it does not model.
- `EditOp::SetUdsConfig` writes `[meta.uds]`'s `default_byte_order` and
  `dtc_format` (`UdsConfigFields`), keeping its tables. `EditOp::SetUdsEntry`
  sets an entry of a `UdsTableName` table, the file's or a declared node's,
  from `UdsEntryFields` (`name`, `notes`, and a service's `safety`), or with
  no `entry` removes it, and its table when that empties, in a standard
  table or an inline one alike. Its key is written `0x03`, or `0x0A1F00` for
  a DTC, and another spelling of the same key is renamed to it. A key the
  table cannot hold, a `safety` outside `service`, two spellings of the key
  already in the file, or a node that is no table refuse the op. A table is
  sorted only when its keys change.
- Every tunnel and UDS op that changes nothing leaves the file byte for
  byte, inline tables and one-note lists included.
- `EditOp::UpsertSignal` and `SetMux`, and `edit::mux_name`, take a UDS
  frame's path. `EditOp::SetMeta` refuses `default_frame = "uds"`.
- Breaking: `Catalogue::frames` now also holds UDS frames, and a UDS frame's
  `frame_id` is its packed request bytes, not a bus id: `22 F1 90` is
  0x22F190, as is CAN id 0x22F190. A consumer that keys frames by id filters
  by `protocol`, or takes `Catalogue::bus_frames`.
- Breaking: `FrameTunnel::stream` and `Catalogue::tunnel_stream` return an
  `Option<ModbusRtuStream>`, `None` for a tunnel that does not carry Modbus
  RTU.
- Breaking: `Protocol::Uds` and `TunnelProtocol::IsoTp` are new variants, and
  neither enum has a catch-all arm, so a `match` on either grows one; the TS
  `Protocol` and `TunnelProtocol` unions widen. `EditOp` has three new
  variants.
- Breaking, new public fields: `Frame`'s `uds_*`, `FrameTunnel`'s ISO-TP keys,
  `NodeDef::uds`, `Catalogue::uds`, `EffectiveDefaults::uds_byte_order`,
  `ProtocolCounts::uds`, `FrameRow`'s `tunnel` and `uds_*`, and
  `FrameFields`' UDS keys. A struct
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
  `SetSerialConfig` writes for either. A consumer that embeds
  `TunnelProtocol` or `FramingMode` in its own serialised types inherits the
  camelCase values.
- TS: the new declarations a consumer generates beside its own are
  prefixed, `IsoTpTunnelAddressing`, `IsoTpTunnelPayload`, `UdsHexBytes` and
  the `Uds*` types above, so none takes the name of a consumer's file.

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
