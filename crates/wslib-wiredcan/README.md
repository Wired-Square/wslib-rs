# wslib-wiredcan

WiredCAN with no I/O: the 29-bit id, the device types and what differs
between them, typed reports from a device and requests from a host.
[`docs/wiredcan.md`](docs/wiredcan.md) is the written spec, and names the test
that pins each fact.

```rust
use wslib_wiredcan::{CanId, Capabilities, Report, Request, Voltage, Level};

// A device's boot frame names its type and firmware, and so its profile.
let id = CanId::decode(0x0D2F_0C00)?;
let caps = Capabilities::decode(&[0x3A, 0xA4, 0x04, 0x00, 0x01, 0x00, 0x24])?;
let profile = caps.profile();

// Ask for input 0's level: a WiredReader numbers that channel 1.
let (raw_id, data) = Request::Voltage { input: 0 }.frame(id.address, &profile)?;
assert_eq!((raw_id, data.as_slice()), (0x1D2F_0C32, [0x01].as_slice()));

let reply = Report::decode(0x32, &[0x01, 0x00, 0x00, 0x03, 0x90], &profile)?;
assert_eq!(reply, Report::Voltage(Voltage::Input { input: 0, level: Level::Millivolts(912) }));
# Ok::<(), Box<dyn std::error::Error>>(())
```

- A `Profile` comes from the device type (`DeviceType::profile`), or the
  type and firmware version (`DeviceType::profile_at`, which
  `Capabilities::profile` uses). It carries the input, output, reader,
  touch pad and LED counts and every layout that differs by type: the 0x32 channel numbering
  and unit, the 0x36 threshold width, the 0x37 target map and the 0x01
  heartbeat. A WiredReader's 0x12 temperature unit depends on its firmware
  version, so only `profile_at` knows it.
- `Profile::output_kind` says what an output is: a load switch (high-side,
  reports its current on 0x38), a low-side switch (measures no current) or
  plain GPIO. Only a profile with load switches types 0x38.
- A WiredTouch reports presses and holds as `Report::Touch`. It sends nothing
  when a pad is first touched or when a hold ends. `Request` refuses a touch
  sensitivity or press window the device must not store, since the device
  checks neither.
- `Request::SetLed` colours one of a WiredTouch's 4 LEDs, until it restarts.
  LED 3 is its firmware's status LED, so a colour set there does not last.
- A WiredTouch's 0x16 and 0x17 address relay boards, not outputs
  (`Profile::relay_boards`), so they stay `Report::Other` and an output
  request is refused.
- A transport masks a driver's wider id with `CanId::ID_MASK` before
  `CanId::decode`, which refuses bits above 28.
- `Profile::default()` knows none of those. With it, frames whose layout
  does not differ by type still decode, and the rest are `Report::Other`.
- A typed frame too short for its command is a `DecodeError` naming the
  command and both lengths. A command this crate does not type is
  `Report::Other` with its bytes.
- Inputs are 0-based everywhere in the API; the profile maps them to the
  wire. Wire integers are kept as they come, with the unit in the type
  (`Level::Millivolts` or `Level::Raw`) or the field name.
- `command::name` names every command code this crate types.
- `Wiegand26` reads a 0x41 card read and builds a card's 26 bits with
  parity. `data()` is the card without parity, `facility << 16 | number`,
  and the value to key a card by; `bits()` adds both parity bits and is a
  different number.

```toml
wslib-wiredcan = { version = "0.4", registry = "wired-square" }
```
