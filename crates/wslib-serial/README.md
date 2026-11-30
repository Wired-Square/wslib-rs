# wslib-serial

Serial ports: line settings, SLIP (RFC 1055) and delimiter framing, an
exclusive blocking port, and an async port that reconnects when the device
goes away. Line settings and framing need no feature and do no I/O.
[`docs/slip.md`](docs/slip.md) specifies SLIP.

```rust
use wslib_serial::{LineSettings, SerialEvent, SerialOptions};

let line = LineSettings::parse(9600, None, None, Some("even"))?; // 9600 8E1
let mut task = wslib_serial::open("/dev/ttyUSB0", line, SerialOptions::default())?;
while let Some(event) = task.next_event().await {
    if let SerialEvent::Read { bytes, at } = event {
        // raw bytes, and when the read returned
    }
}
```

Each framer reports where each frame ended in its input, so a caller can
timestamp a frame from the line's baud rate.

## Features

None is on by default.

- `claim` (Unix): `ClaimedPort`, a blocking read-write port with exclusive
  access. Depends on `libc` only.
- `task`: `open`, a port read by a tokio task that reopens it after a loss,
  with exponential backoff from `reopen` to `reopen_max`. Enables `claim`. By
  default it opens the port read-only, so it cannot write; on Unix that needs
  neither serialport nor libudev. `SerialOptions::exclusive` (the default) takes exclusive access
  as `ClaimedPort` does.
- `ports`: `ports`, the serial ports the OS lists, with their USB identity.
- `write`: read-write access through serialport: `Access::ReadWrite`,
  `SerialWriter` (writes and DTR/RTS changes served by the task) and
  `SerialPort`. With `exclusive` on Unix, `SerialPort` also checks for other
  holders before and after it opens. Without `write`, no write path is
  compiled.

On Windows every port is opened through serialport, and always exclusively.

## Exclusive access

```rust
use std::time::{Duration, Instant};
use wslib_serial::{ClaimedPort, LineSettings};

let mut port = ClaimedPort::open("/dev/ttyUSB0", LineSettings::eight_n_one(115200))?;
port.write_all(b"status\r", Instant::now() + Duration::from_millis(100))?;
let mut reply = [0; 8];
port.read_exact_by(&mut reply, Instant::now() + Duration::from_millis(500))?;
```

`ClaimedPort::open` refuses the port if anything else is using it. It uses
three mechanisms:

- **Holder scan** (Linux): looks through `/proc/<pid>/fd` for other processes
  that have the device open, before opening and again after. This is a check
  at one moment, not a lock. Requires Linux 4.11 or later (`statx`).
- **`flock(LOCK_EX)`**: an advisory lock; stops other programs that also lock
  the device.
- **`TIOCEXCL`**: terminal exclusive mode; the kernel refuses later opens by
  unprivileged processes.

On Linux the open is also refused if another process has already set
`TIOCEXCL`, or has attached a line discipline other than `N_TTY` (for example
`slattach` or `pppd`). A refused open does not change the port's settings.

### Errors

- `ClaimError::Held { pids }`: the port is in use. `pids` lists the holders
  the scan found; it is empty when the lock, `TIOCEXCL` or a line discipline
  refused the open.
- `ClaimError::Unchecked`: whether the port is in use could not be determined
  (`statx` unavailable, `/proc` unreadable). Never means a holder was found.
- `ClaimError::Open`: the device could not be opened or configured, including
  a path that does not exist (`NotFound`).
- `ClaimError::UnsupportedBaud`, `ClaimError::InvalidSettings`: refused before
  the device is opened.

`rivals()` repeats the scan, ignoring this process's own children, and returns
`Ok`, `Held` or `Unchecked`. `scan()` reports `Scan::NotRun` (no `/proc`, or
an inherited port) or `Scan::Ran { unreadable }`, the number of processes
whose descriptors could not be read. An unprivileged process cannot read other
users' descriptors, so it counts them rather than names them.

### Reads and writes

`write_all` and `read_exact_by` take a deadline and return `PortError` with
the bytes transferred so far (`done` of `total`). A far end that hangs up is
`PortError::HungUp`. The line is configured raw from the `LineSettings` (no
echo, no flow control, no input parity checking, `VMIN = 1`), and pending
input is discarded on open. `discard_output`
drops unsent output, so a close need not wait for it to drain; dropping the
port does not discard it.

### Handing the port to a child process

Pass the child a duplicate of the descriptor (`AsFd`); the child calls
`ClaimedPort::inherit`. The lock lasts until the last descriptor closes, so
the port stays locked throughout. `TIOCEXCL` is a property of the terminal,
not the descriptor: whichever of parent and child closes first clears it for
the other. Only the lock is guaranteed while both are open. `inherit` does not
check where the descriptor came from; verify it before calling.

### Limitations

Exclusive access does not stop:

- a privileged process (`CAP_SYS_ADMIN` bypasses `TIOCEXCL`);
- a holder the scan cannot see: another user's process, another PID
  namespace, `/proc` mounted with `hidepid`, or a process whose main thread
  has exited;
- on macOS, which has no `/proc`, a process that opened the port first without
  locking it;
- a process that opens, writes and closes between the scan and `TIOCEXCL`;
- a `SerialPort` that got past `TIOCEXCL`: serialport clears the flag when it
  closes.

A child forked by another thread during `open` holds a copy of the descriptor
until it execs, and the open is refused naming it.

Tested on Linux and macOS pseudo-terminals only. Not yet tested on a USB
serial adapter: `TIOCEXCL` and `flock` on a real device, what an unplug
reports, and whether a close waits for output to drain. A macOS
pseudo-terminal does not enforce `TIOCEXCL`.
