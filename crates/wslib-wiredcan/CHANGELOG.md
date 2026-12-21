# Changelog

## 0.4.0

- Breaking: `Profile` gains `leds`, so a struct literal must name it. A
  WiredTouch has 4; no other type has any.
- `Request::Led` and `Request::SetLed` read and set one LED on 0x11.
  `EncodeError::NoSuchLed` refuses an LED the profile does not have, which
  the device would not answer, and `EncodeError::OutOfRange` a brightness
  over 31, which it would truncate.
- Breaking: `Report` gains `Led`, typed only with a profile that has LEDs. It
  was `Report::Other`.
- A WiredTouch's firmware uses LED 3 for its own status, so a colour set
  there does not last.

## 0.3.0

- Breaking: `DeviceType::WiredSwitch` is `WiredTouch`, named "WiredTouch".
  Its byte is still 0x01.
- The WiredTouch has a profile: 3 touch pads, 0x12 in hundredths of a degree,
  and no alarm inputs, outputs, reader ports or heartbeat.
- Breaking: `Profile` gains `touch_pads` and `relay_boards`, so a struct
  literal must name them.
- `Report::Touch` is a 0xE0 press or hold, with its `TouchKind`.
  `Report::TouchSensitivity` and `Report::TouchWindow` are the two 0xA0
  settings, and `Request` reads and sets each. All are typed only with a
  profile that has touch pads.
- `EncodeError::OutOfRange` refuses to set a sensitivity not strictly between
  0 and 1, or a window below 2 ms. The device checks neither.
- Breaking: `Report` gains variants. `Report::Light` (0x15, raw counts) and
  `Report::Co2` (0x18, ppm) decode with any profile, and were
  `Report::Other`.
- `WireF32` is an `f32` that compares by its bits, so `Report` and `Request`
  stay `Eq`.
- Breaking: on a WiredTouch 0x16 and 0x17 address relay boards, so they are
  `Report::Other`, and an output request or report is
  `EncodeError::NoLayout`.
- A WiredTouch's 0x13 is pascals × 256 and its 0x14 %RH × 1024.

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
