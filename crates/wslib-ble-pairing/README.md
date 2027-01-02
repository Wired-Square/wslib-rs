# wslib-ble-pairing

Bluetooth LE pairing on a host with no agent, and forgetting a bond. BlueZ
confirms no pairing, not even one that asks the user nothing, while the host
has no pairing agent, which a headless host has not. This crate supplies one
for the length of a pairing, for one named device. It does no scanning,
connecting or GATT: the BLE library in use keeps those. To pair a client with
a daemon over the network, not Bluetooth, use wslib-pairing.

```rust
use std::time::Duration;

use wslib_ble_pairing::{Address, Pairing, forget};

let address: Address = "AA:BB:CC:DD:EE:FF".parse()?;
forget("hci0", &address).await?; // a reflashed device has lost its keys
// ... discover the device ...
let pairing = Pairing::confirm("hci0", &address).await?;
// ... connect ...
pairing.pair(Duration::from_secs(30)).await?;
pairing.close().await?;
// ... encrypted reads and writes ...
```

## What's here

- **`Pairing::confirm`** registers an `org.bluez.Agent1` object with
  capability `NoInputNoOutput` on a system-bus connection of its own, and
  returns the guard. It never asks to be the default agent and never sets
  `Trusted`. The adapter must have discovered the device first:
  `PairError::UnknownDevice` otherwise. A registration BlueZ refuses or
  leaves unanswered is withdrawn with `UnregisterAgent` before its error is
  returned.
- **`Pairing::pair`** calls `Device1.Pair()` with the caller's limit and
  answers `Paired::New` or `Paired::Existing`. Calls on one guard run one at
  a time. A refusal keeps BlueZ's error name as `Refusal`. A pairing
  unanswered at the limit gets a `CancelPairing` before `pair` answers
  `PairError::TimedOut`; if BlueZ does not accept it, the next `pair` or
  `close` cancels. A bond made as the limit passed stands, and the next
  `pair` answers `Paired::Existing`. `pair` is not cancel-safe: a call
  dropped before it answers leaves BlueZ pairing until the next `pair`, which
  cancels it first, or `close`, or BlueZ's own timeout.
- BlueZ drops its record of a device whose pairing is cancelled:
  `pair` then answers `PairError::UnknownDevice` until the device is
  discovered again.
- **`close`** cancels a pairing a dropped `pair` left running, unregisters
  the agent, and reports. An agent BlueZ no longer holds is no failure.
  **Dropping the guard** sends nothing and starts no task: the guard's own
  connection closes with it, and BlueZ removes the agent of a connection
  that has gone, cancels a pairing that connection left running and drops
  its record of the device.
- **`Pairing::confirm_on`** takes a `zbus::Connection` instead. Its guard
  must be closed with `close`: dropped, its agent stays registered for as
  long as that connection lives. It is not cancel-safe: a call dropped
  before it answers can leave the agent object served on that connection
  and, if it was dropped mid-registration, the agent registered, until the
  connection closes. A dropped `close` of its guard can leave both.
- `confirm` and `close` give each BlueZ call five seconds, then answer
  `PairError::TimedOut`.
- **`forget`** is `Adapter1.RemoveDevice`. A device BlueZ has no record of is
  `Forgotten::NotKnown`. BlueZ drops the device object too, so the device
  must be discovered again.
- **`Address`** parses `AA:BB:CC:DD:EE:FF` in either case and prints upper
  case.
- Nothing is logged. Every failure is a `PairError` or `ForgetError`, with
  the `zbus::Error` behind `source()` where the bus gave one, a refusal's
  included.

## The order, and what the agent does not guard

`confirm`, connect, `pair`, `close`, then the encrypted reads and writes.
An encrypted read or write tried before the pairing can go unanswered until
its caller's own limit.

Measured on BlueZ 5.85: a `Pair()` bonds without asking the agent, yet fails
with `AuthenticationFailed` when no agent exists; a pairing started by an
encrypted read asks the agent through `RequestAuthorization`, whichever
connection the read came from. Each connection registers an agent of its
own, and loses it when it closes. A `CancelPairing` that ends a `Pair()`, or
the caller of that `Pair()` closing its connection, removes the device's
object, and a later `Pair()` answers `UnknownObject`. So the agent
authorises that request for its one device's object path only, and rejects
every other method: `RequestConfirmation` too, since it says a person
compared six digits, which this agent cannot.

While the agent is registered, an explicit `Pair()` by any local process is
confirmed without the agent being asked, for any device whose pairing asks a
person nothing with a `NoInputNoOutput` agent. That is why `close` comes
straight after `pair`.

Not tested: a host where another process already has an agent, a pairing the
peripheral asks for, and any BlueZ but 5.85.

## Off Linux

The operating system pairs by itself. `Pairing::confirm` and `pair` answer
`Paired::ByTheSystem` at once, and the crate has no dependency. `forget`
answers `ForgetError::Unsupported`, since no call removes a bond.

## Testing

The `testing` feature adds `testing::FakeBluez`, a scripted BlueZ over a
socket pair that behaves as measured above, except that an encrypted read
asks only the agent of the connection it is given. It can be told to leave a
call unanswered. The feature also makes
`Pairing::confirm_on` and `forget_on`, which take a `zbus::Connection`,
available on any Unix.

```toml
wslib-ble-pairing = { version = "0.1", registry = "wired-square" }
```
