# Changelog

## 0.2.0

- `Profile::output_kind` says what each output is: an `OutputKind`
  `LoadSwitch` (high-side, reports its current on 0x38), `LowSideSwitch`
  (measures no current) or `Gpio`. A WiredReader's outputs 0 and 1 are load
  switches and 2, 4 and 5 GPIO; all 21 of a WiredIO's are low-side switches.
- Breaking: `Profile` gains the `load_switches` and `low_side_switches`
  bitmaps, so a struct literal must name them.
- Breaking: 0x38 decodes to `Report::Current` only with a profile that has
  load switches, and is `Report::Other` otherwise, `Profile::default()` and
  the WiredIO's included. Encoding `Report::Current` without one is
  `EncodeError::NoLayout`.
- `CapabilityFlags::IVP` promises at least one of current, voltage and power
  sensing, not all three: a WiredIO sets it and measures voltage only.

## 0.1.0

- `CanId` splits and joins the 29-bit id: the host bit, the 20-bit device
  address and the raw command byte. `CanId::ID_MASK` clears a driver's bits
  above 28 before `decode`, which refuses them. `command` names every code a
  firmware names.
- `DeviceType` (WiredSwitch, WiredIO, WiredReflow, WiredReader) gives a
  `Profile`: input, output and reader counts, and the layouts that differ by
  type (0x32, 0x36, the 0x37 map, 0x01). `profile_at` adds those keyed by
  firmware version (the 0x12 temperature unit). `Profile::default()` knows
  none of them.
- `Capabilities` keeps unknown flag bits and type bytes, and gives its
  device's profile.
- `Report` decodes and encodes a device's frames, typed where the layout is
  known and `Other` otherwise. A typed frame too short for its command is a
  `DecodeError`.
- `Request` builds a host's frames, one variant per payload form.
- `Wiegand26` reads a 0x41 card read and builds a card's 26 bits with
  parity.
- `docs/wiredcan.md` is the written spec, with the test that pins each fact.
