# Changelog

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
