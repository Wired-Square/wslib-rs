# Changelog

## 0.2.1

- Fix: a send that a full socket doesn't take within 1 s fails with
  `WriteFailed::Io` and `TimedOut`, and is not sent later. It waited without
  end, and the task read nothing meanwhile.

## 0.2.0

- `transport`: `bitrates` fails with `BitratesError`, in place of an
  `io::Error`: `Interface` for a name no interface has, with its
  `io::Error`, and `Netlink` with socketcan's error as its source, not its
  text.
- On wslib-can 0.2: a send the socket doesn't take answers with
  `WriteFailed::Io` and its `io::Error`.

## 0.1.1

- `docs/socketcan.md` gives the SocketCAN frame layouts. No code change.

## 0.1.0

- `Frame`, `parse_frame`, `encode_frame` and the id flags: SocketCAN's classic
  and FD layouts.
- `transport`: on Linux, `open` and `bitrates`, with reads stamped by
  `SO_TIMESTAMPNS` through the crate's own `recvmsg`.
