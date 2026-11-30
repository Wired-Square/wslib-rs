use std::{
    io::{self, Read, Write},
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
    time::{Duration, Instant},
};

use super::{ClaimError, Device, Mode, PortError, Scan, ok};
use crate::LineSettings;

const POLL_TICK: Duration = Duration::from_millis(1);

/// A read-write serial port this process claims outright: refused while any
/// other process is seen to hold it, locked with `flock`, and marked with
/// `TIOCEXCL`, which asks the kernel to refuse later opens by other
/// unprivileged processes.
///
/// A pty on macOS does not enforce `TIOCEXCL`, and macOS cannot be asked
/// whether another holder already set it; on Linux an open finding it set, or a
/// line discipline other than `N_TTY` attached, is refused as [`ClaimError::Held`].
///
/// The claim does not stop a privileged process opening later ([`rivals`] names
/// one only when this process can read its descriptors, and otherwise counts it
/// as unreadable), a holder the scan could not read (see [`Scan`]) or cannot
/// list (in another PID namespace, or hidden by `hidepid`), an earlier holder
/// that took no lock on an OS with no `/proc`, or a process that opens, writes
/// and closes between the first scan and `TIOCEXCL`. A process forked by
/// another thread between the open and the second scan holds a copy of the
/// descriptor until it execs, and the open is then refused naming that child.
///
/// Dropping the port sends `TIOCNXCL` only if its own `TIOCEXCL` took, and never
/// unlocks: the lock lasts until the last descriptor on the open file closes,
/// so a duplicate handed to another process keeps it. A port made by
/// [`inherit`] whose `TIOCEXCL` took sends `TIOCNXCL` too, even while the owner
/// still holds its own port, which is not told; and an owner that drops after
/// its heir inherited clears the flag the heir set. The flag is certain only
/// while exactly one claimed port on the line is alive.
///
/// [`rivals`]: Self::rivals
/// [`inherit`]: Self::inherit
pub struct ClaimedPort {
    device: Device,
}

fn timeout_ms(deadline: Instant) -> libc::c_int {
    let left = deadline.saturating_duration_since(Instant::now());
    libc::c_int::try_from(left.as_nanos().div_ceil(POLL_TICK.as_nanos()))
        .unwrap_or(libc::c_int::MAX)
}

fn retry(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[derive(Debug)]
enum Failure {
    HungUp,
    Io(io::Error),
}

impl Failure {
    fn after(self, done: usize, total: usize) -> PortError {
        match self {
            Self::HungUp => PortError::HungUp { done, total },
            Self::Io(source) => PortError::Io {
                done,
                total,
                source,
            },
        }
    }
}

fn readiness(events: libc::c_short, revents: libc::c_short) -> Result<(), Failure> {
    if revents & libc::POLLNVAL != 0 {
        return Err(Failure::Io(io::Error::from_raw_os_error(libc::EBADF)));
    }
    let hung_up = revents & libc::POLLHUP != 0;
    if hung_up && revents & events & libc::POLLIN == 0 {
        return Err(Failure::HungUp);
    }
    if !hung_up && revents & libc::POLLERR != 0 {
        return Err(Failure::Io(io::Error::from_raw_os_error(libc::EIO)));
    }
    Ok(())
}

fn wrote(result: io::Result<usize>) -> Result<usize, Failure> {
    match result {
        Ok(0) => Err(Failure::Io(io::ErrorKind::WriteZero.into())),
        Ok(n) => Ok(n),
        Err(e) if retry(&e) => Ok(0),
        Err(e) => Err(Failure::Io(e)),
    }
}

fn read(result: io::Result<usize>) -> Result<usize, Failure> {
    match result {
        Ok(0) => Err(Failure::HungUp),
        Ok(n) => Ok(n),
        Err(e) if retry(&e) => Ok(0),
        Err(e) => Err(Failure::Io(e)),
    }
}

fn flush(fd: RawFd, queue: libc::c_int) -> io::Result<()> {
    // SAFETY: the caller's port keeps `fd` open for the call.
    ok(unsafe { libc::tcflush(fd, queue) })
}

impl ClaimedPort {
    /// Claims and opens `path` read-write, shaped to `line`; a bad line or baud
    /// is refused before the path is touched.
    pub fn open(path: &str, line: LineSettings) -> Result<Self, ClaimError> {
        Device::open(path, line, Mode::ReadWrite, true).map(|device| Self { device })
    }

    /// Takes over a duplicate of a claimed port's descriptor: locks it again and sets
    /// `TIOCEXCL` again, and neither shapes, flushes nor scans; `path` only labels errors.
    ///
    /// A lock refusal means the descriptor is not on the claimed open file and is an error;
    /// success does not prove the descriptor came from a claim.
    /// A `TIOCEXCL` refusal is not: it is kept for [`exclusive_refused`](Self::exclusive_refused).
    pub fn inherit(port: OwnedFd, path: &str) -> Result<Self, ClaimError> {
        Device::inherit(port, path).map(|device| Self { device })
    }

    /// The path the port was opened or inherited with.
    pub fn path(&self) -> &str {
        self.device.path()
    }

    /// What the last holder scan at open could read; [`Scan::NotRun`] for an inherited port.
    pub fn scan(&self) -> Scan {
        self.device.scan()
    }

    /// Why [`inherit`](Self::inherit) could not set `TIOCEXCL` again, if it could not.
    pub fn exclusive_refused(&self) -> Option<&io::Error> {
        self.device.exclusive_refused()
    }

    /// Scans again for other holders, less this process's direct children: refuses with
    /// [`ClaimError::Held`] if any remain, or with [`ClaimError::Unchecked`] if the port's own
    /// identity or the process list cannot be read, and with nothing else.
    pub fn rivals(&self) -> Result<Scan, ClaimError> {
        self.device.rivals()
    }

    /// Writes all of `bytes`, or fails with [`PortError::TimedOut`] once `deadline` passes; every
    /// failure says how many bytes were written.
    pub fn write_all(&mut self, bytes: &[u8], deadline: Instant) -> Result<(), PortError> {
        let mut file = self.device.file();
        self.write_all_with(bytes, deadline, |chunk| file.write(chunk))
    }

    fn write_all_with(
        &self,
        bytes: &[u8],
        deadline: Instant,
        mut write: impl FnMut(&[u8]) -> io::Result<usize>,
    ) -> Result<(), PortError> {
        let total = bytes.len();
        let mut written = 0;
        while written < total {
            self.ready(libc::POLLOUT, deadline, written, total)?;
            written +=
                wrote(write(&bytes[written..])).map_err(|failure| failure.after(written, total))?;
        }
        Ok(())
    }

    /// Fills `buf`, or fails with [`PortError::TimedOut`] once `deadline` passes; on any failure
    /// the first `done` bytes of `buf` are the ones read.
    pub fn read_exact_by(&mut self, buf: &mut [u8], deadline: Instant) -> Result<(), PortError> {
        let mut file = self.device.file();
        self.read_exact_by_with(buf, deadline, |into| file.read(into))
    }

    fn read_exact_by_with(
        &self,
        buf: &mut [u8],
        deadline: Instant,
        mut read_into: impl FnMut(&mut [u8]) -> io::Result<usize>,
    ) -> Result<(), PortError> {
        let total = buf.len();
        let mut filled = 0;
        while filled < total {
            self.ready(libc::POLLIN, deadline, filled, total)?;
            filled += read(read_into(&mut buf[filled..]))
                .map_err(|failure| failure.after(filled, total))?;
        }
        Ok(())
    }

    /// Drops whatever has been received and not yet read; a failure is the OS error.
    pub fn discard_input(&mut self) -> io::Result<()> {
        flush(self.device.as_raw_fd(), libc::TCIFLUSH)
    }

    /// Drops whatever has been written and not yet sent, as far as the driver lets it; a failure
    /// is the OS error. Call it after a write fails against a device that stopped taking output,
    /// so a close that would wait for that output has none to wait for: dropping the port does
    /// not discard.
    pub fn discard_output(&mut self) -> io::Result<()> {
        flush(self.device.as_raw_fd(), libc::TCOFLUSH)
    }

    fn ready(
        &self,
        events: libc::c_short,
        deadline: Instant,
        done: usize,
        total: usize,
    ) -> Result<(), PortError> {
        loop {
            if Instant::now() >= deadline {
                return Err(PortError::TimedOut { done, total });
            }
            let mut fds = [libc::pollfd {
                fd: self.device.as_raw_fd(),
                events,
                revents: 0,
            }];
            // SAFETY: `fds` holds `fds.len()` valid pollfds, and their descriptor is open for as
            // long as `self`.
            let ready = unsafe {
                libc::poll(
                    fds.as_mut_ptr(),
                    fds.len() as libc::nfds_t,
                    timeout_ms(deadline),
                )
            };
            if ready == -1 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(Failure::Io(e).after(done, total));
            }
            if ready == 0 {
                continue;
            }
            return readiness(events, fds[0].revents).map_err(|failure| failure.after(done, total));
        }
    }
}

impl AsFd for ClaimedPort {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.device.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DONE: usize = 3;
    const TOTAL: usize = 10;

    fn os_error(verdict: Result<(), Failure>) -> Option<i32> {
        match verdict {
            Err(Failure::Io(e)) => e.raw_os_error(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_read_goes_ahead_while_bytes_wait_behind_a_hang_up() {
        assert!(readiness(libc::POLLIN, libc::POLLIN | libc::POLLHUP).is_ok());
        assert!(readiness(libc::POLLIN, libc::POLLIN | libc::POLLHUP | libc::POLLERR).is_ok());
    }

    #[test]
    fn a_hang_up_with_nothing_to_read_or_on_a_write_is_hung_up() {
        for (events, revents) in [
            (libc::POLLIN, libc::POLLHUP | libc::POLLERR),
            (libc::POLLOUT, libc::POLLOUT | libc::POLLHUP),
            (libc::POLLOUT, libc::POLLIN | libc::POLLHUP),
        ] {
            assert!(matches!(readiness(events, revents), Err(Failure::HungUp)));
        }
    }

    #[test]
    fn an_error_without_a_hang_up_is_eio_and_an_invalid_descriptor_is_ebadf() {
        assert_eq!(
            os_error(readiness(libc::POLLIN, libc::POLLIN | libc::POLLERR)),
            Some(libc::EIO)
        );
        assert_eq!(
            os_error(readiness(libc::POLLOUT, libc::POLLERR)),
            Some(libc::EIO)
        );
        assert_eq!(
            os_error(readiness(libc::POLLIN, libc::POLLNVAL | libc::POLLHUP)),
            Some(libc::EBADF)
        );
    }

    #[test]
    fn readiness_without_a_hang_up_or_error_goes_ahead() {
        assert!(readiness(libc::POLLIN, libc::POLLIN).is_ok());
        assert!(readiness(libc::POLLOUT, libc::POLLOUT).is_ok());
    }

    #[test]
    fn a_write_of_nothing_is_write_zero_and_says_how_far_it_got() {
        let failed = wrote(Ok(0)).map_err(|failure| failure.after(DONE, TOTAL));
        assert!(
            matches!(&failed, Err(PortError::Io { done: DONE, total: TOTAL, source }) if source.kind() == io::ErrorKind::WriteZero),
            "{failed:?}"
        );
    }

    #[test]
    fn a_read_of_nothing_is_a_hang_up_and_says_how_far_it_got() {
        let failed = read(Ok(0)).map_err(|failure| failure.after(DONE, TOTAL));
        assert!(
            matches!(
                failed,
                Err(PortError::HungUp {
                    done: DONE,
                    total: TOTAL
                })
            ),
            "{failed:?}"
        );
    }

    #[test]
    fn a_step_that_would_block_or_was_interrupted_moves_nothing() {
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::Interrupted] {
            assert_eq!(wrote(Err(kind.into())).ok(), Some(0));
            assert_eq!(read(Err(kind.into())).ok(), Some(0));
        }
        assert_eq!(wrote(Ok(DONE)).ok(), Some(DONE));
        assert_eq!(read(Ok(DONE)).ok(), Some(DONE));
    }

    #[test]
    fn an_io_failure_keeps_its_os_error_behind_source() {
        let failed = Failure::Io(io::Error::from_raw_os_error(libc::EIO)).after(DONE, TOTAL);
        assert_eq!(
            failed.to_string(),
            format!("port I/O failed after {DONE} of {TOTAL} bytes")
        );
        let source = std::error::Error::source(&failed)
            .and_then(|e| e.downcast_ref::<io::Error>())
            .and_then(io::Error::raw_os_error);
        assert_eq!(source, Some(libc::EIO));
    }

    #[cfg(target_os = "linux")]
    mod through_a_port {
        use std::time::Duration;

        use super::*;
        use crate::{
            LineSettings,
            claim::pty::{Pty, alone},
        };

        const LINE: LineSettings = LineSettings::eight_n_one(9600);
        const DEADLINE: Duration = Duration::from_secs(5);
        const WELL_BEFORE: Duration = Duration::from_secs(1);
        const ASKED: usize = 10;
        const FIRST: usize = 3;

        fn steps(mut answers: Vec<io::Result<usize>>) -> impl FnMut(usize) -> io::Result<usize> {
            answers.reverse();
            move |_| {
                answers
                    .pop()
                    .expect("a step was asked for after the last answer")
            }
        }

        #[test]
        fn a_write_that_fails_after_some_bytes_says_how_many_went_out() {
            let _alone = alone();
            let pty = Pty::new();
            let port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
            let mut step = steps(vec![
                Ok(FIRST),
                Err(io::Error::from_raw_os_error(libc::EIO)),
            ]);
            let failed = port
                .write_all_with(&[0; ASKED], Instant::now() + DEADLINE, |chunk| {
                    step(chunk.len())
                })
                .unwrap_err();
            assert!(
                matches!(&failed, PortError::Io { done: FIRST, total: ASKED, source } if source.raw_os_error() == Some(libc::EIO)),
                "{failed:?}"
            );
        }

        #[test]
        fn a_write_that_writes_nothing_ends_as_write_zero_without_waiting_for_the_deadline() {
            let _alone = alone();
            let pty = Pty::new();
            let port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
            let mut step = steps(vec![Ok(FIRST), Ok(0)]);
            let start = Instant::now();
            let failed = port
                .write_all_with(&[0; ASKED], start + DEADLINE, |chunk| step(chunk.len()))
                .unwrap_err();
            assert!(start.elapsed() < WELL_BEFORE, "{:?}", start.elapsed());
            assert!(
                matches!(&failed, PortError::Io { done: FIRST, total: ASKED, source } if source.kind() == io::ErrorKind::WriteZero),
                "{failed:?}"
            );
        }

        #[test]
        fn a_read_that_fails_after_some_bytes_says_how_many_came_in() {
            let _alone = alone();
            let mut pty = Pty::new();
            let port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
            pty.master.write_all(b"x").expect("make the port readable");
            let mut step = steps(vec![
                Ok(FIRST),
                Err(io::Error::from_raw_os_error(libc::EIO)),
            ]);
            let failed = port
                .read_exact_by_with(&mut [0; ASKED], Instant::now() + DEADLINE, |into| {
                    step(into.len())
                })
                .unwrap_err();
            assert!(
                matches!(&failed, PortError::Io { done: FIRST, total: ASKED, source } if source.raw_os_error() == Some(libc::EIO)),
                "{failed:?}"
            );
        }
    }
}
