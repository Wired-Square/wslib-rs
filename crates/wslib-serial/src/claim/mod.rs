mod holders;
mod port;
mod termios;

use std::{
    fs::{File, OpenOptions},
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
        unix::fs::OpenOptionsExt,
    },
};

use crate::{InvalidLineSettings, LineSettings};
use holders::Holders;

pub use port::ClaimedPort;

/// How much of the other processes' open descriptors a holder scan could read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Scan {
    /// No scan ran: this OS has no scan, the port was inherited, or there is no `/proc`.
    NotRun,
    /// A scan ran, and the descriptors of `unreadable` processes could not be read.
    Ran { unreadable: usize },
}

/// Why a port could not be claimed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClaimError {
    /// A holder was found, or the kernel refused the claim because of one: its lock, its
    /// exclusive flag, `EBUSY` from the open, or a line discipline it attached. `pids` names
    /// those a scan saw, and is empty when the kernel refused. Never "could not check".
    #[error("{path} is held by another process")]
    Held { path: String, pids: Vec<u32> },
    /// Who holds the port could not be checked: its identity, its exclusive flag or line
    /// discipline, or the list of processes could not be read, and no holder had been found.
    /// Never "found a holder".
    #[error("cannot tell who holds {path}")]
    Unchecked { path: String, source: io::Error },
    /// The device could not be opened, or locked, marked exclusive or shaped for a reason other
    /// than a holder.
    #[error("cannot open {path}")]
    Open { path: String, source: io::Error },
    #[error("{0} baud is not supported")]
    UnsupportedBaud(u32),
    #[error("invalid line settings: {settings:?}")]
    InvalidSettings {
        settings: LineSettings,
        source: InvalidLineSettings,
    },
}

/// Why [`ClaimedPort::write_all`] or [`ClaimedPort::read_exact_by`] failed, after `done` of the
/// `total` bytes asked for.
#[derive(Debug, thiserror::Error)]
pub enum PortError {
    #[error("{done} of {total} bytes before the deadline")]
    TimedOut { done: usize, total: usize },
    #[error("the far end hung up after {done} of {total} bytes")]
    HungUp { done: usize, total: usize },
    #[error("port I/O failed after {done} of {total} bytes")]
    Io {
        done: usize,
        total: usize,
        source: io::Error,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    #[cfg_attr(not(feature = "task"), expect(dead_code))]
    ReadOnly,
    ReadWrite,
}

pub(crate) struct Device {
    file: File,
    path: String,
    claimed: bool,
    scan: Scan,
    exclusive_refused: Option<io::Error>,
}

fn ok(result: libc::c_int) -> io::Result<()> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn lock(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: `fd` is borrowed open for the call.
    ok(unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) })
}

fn set_exclusive(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: `fd` is borrowed open for the call, and TIOCEXCL takes no argument.
    ok(unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCEXCL as _) })
}

#[cfg(target_os = "linux")]
const N_TTY: libc::c_int = 0;

#[cfg(target_os = "linux")]
fn taken_elsewhere(fd: BorrowedFd<'_>) -> io::Result<bool> {
    let mut exclusive: libc::c_int = 0;
    let mut discipline: libc::c_int = N_TTY;
    // SAFETY: `fd` is borrowed open for both calls, and TIOCGEXCL and TIOCGETD each write one
    // int through their pointer.
    unsafe {
        ok(libc::ioctl(fd.as_raw_fd(), libc::TIOCGEXCL, &mut exclusive))?;
        ok(libc::ioctl(fd.as_raw_fd(), libc::TIOCGETD, &mut discipline))?;
    }
    Ok(exclusive != 0 || discipline != N_TTY)
}

#[cfg(not(target_os = "linux"))]
fn taken_elsewhere(_fd: BorrowedFd<'_>) -> io::Result<bool> {
    Ok(false)
}

fn clear_exclusive(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: `fd` is borrowed open for the call, and TIOCNXCL takes no argument.
    ok(unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCNXCL as _) })
}

fn unchecked(path: &str, source: io::Error) -> ClaimError {
    ClaimError::Unchecked {
        path: path.to_owned(),
        source,
    }
}

fn refuse(path: &str, holders: io::Result<Holders>) -> Result<Scan, ClaimError> {
    let holders = holders.map_err(|source| unchecked(path, source))?;
    if !holders.pids.is_empty() {
        return Err(ClaimError::Held {
            path: path.to_owned(),
            pids: holders.pids,
        });
    }
    match holders.cut_short {
        Some(source) => Err(unchecked(path, source)),
        None => Ok(holders.scan),
    }
}

fn unread(path: &str, source: io::Error) -> ClaimError {
    match source.raw_os_error() {
        Some(libc::ENOTTY) => open_failed(path, source),
        _ => unchecked(path, source),
    }
}

#[cfg(feature = "write")]
pub(crate) fn unheld<T: AsRawFd, E: From<ClaimError>>(
    path: &str,
    open: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    unheld_with(path, open, holders::of_fd)
}

#[cfg(feature = "write")]
fn unheld_with<T: AsRawFd, E: From<ClaimError>>(
    path: &str,
    open: impl FnOnce() -> Result<T, E>,
    rescan: impl FnOnce(BorrowedFd<'_>) -> io::Result<Holders>,
) -> Result<T, E> {
    refuse(path, holders::of_path(path))?;
    let opened = open()?;
    // SAFETY: `opened` owns the descriptor and outlives this borrow.
    let fd = unsafe { BorrowedFd::borrow_raw(opened.as_raw_fd()) };
    refuse(path, rescan(fd))?;
    Ok(opened)
}

fn held(path: &str) -> ClaimError {
    ClaimError::Held {
        path: path.to_owned(),
        pids: Vec::new(),
    }
}

fn locked_out(path: &str, source: io::Error) -> ClaimError {
    match source.kind() {
        io::ErrorKind::WouldBlock => held(path),
        _ => open_failed(path, source),
    }
}

fn open_failed(path: &str, source: io::Error) -> ClaimError {
    ClaimError::Open {
        path: path.to_owned(),
        source,
    }
}

impl Device {
    pub(crate) fn open(
        path: &str,
        line: LineSettings,
        mode: Mode,
        claim: bool,
    ) -> Result<Self, ClaimError> {
        Self::open_with(
            path,
            line,
            mode,
            claim,
            taken_elsewhere,
            holders::of_fd,
            termios::shape,
        )
    }

    fn open_with(
        path: &str,
        line: LineSettings,
        mode: Mode,
        claim: bool,
        taken: impl FnOnce(BorrowedFd<'_>) -> io::Result<bool>,
        rescan: impl FnOnce(BorrowedFd<'_>) -> io::Result<Holders>,
        shape: impl FnOnce(BorrowedFd<'_>, LineSettings, libc::speed_t, Mode) -> io::Result<()>,
    ) -> Result<Self, ClaimError> {
        line.validate()
            .map_err(|source| ClaimError::InvalidSettings {
                settings: line,
                source,
            })?;
        let speed = termios::baud(line.baud).ok_or(ClaimError::UnsupportedBaud(line.baud))?;
        if claim {
            refuse(path, holders::of_path(path))?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(mode == Mode::ReadWrite)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| match e.raw_os_error() {
                Some(libc::EBUSY) => held(path),
                _ => open_failed(path, e),
            })?;
        let mut device = Self {
            file,
            path: path.to_owned(),
            claimed: false,
            scan: Scan::NotRun,
            exclusive_refused: None,
        };
        if claim {
            lock(device.as_fd()).map_err(|e| locked_out(path, e))?;
            if taken(device.as_fd()).map_err(|e| unread(path, e))? {
                return Err(held(path));
            }
            set_exclusive(device.as_fd()).map_err(|e| open_failed(path, e))?;
            device.claimed = true;
            device.scan = refuse(path, rescan(device.as_fd()))?;
        }
        shape(device.as_fd(), line, speed, mode).map_err(|e| open_failed(path, e))?;
        Ok(device)
    }

    pub(crate) fn inherit(port: OwnedFd, path: &str) -> Result<Self, ClaimError> {
        Self::inherit_with(port, path, set_exclusive)
    }

    fn inherit_with(
        port: OwnedFd,
        path: &str,
        exclusive: impl FnOnce(BorrowedFd<'_>) -> io::Result<()>,
    ) -> Result<Self, ClaimError> {
        lock(port.as_fd()).map_err(|e| locked_out(path, e))?;
        let exclusive_refused = exclusive(port.as_fd()).err();
        Ok(Self {
            file: port.into(),
            path: path.to_owned(),
            claimed: exclusive_refused.is_none(),
            scan: Scan::NotRun,
            exclusive_refused,
        })
    }

    pub(crate) fn rivals(&self) -> Result<Scan, ClaimError> {
        self.rivals_with(holders::rivals_of_fd)
    }

    fn rivals_with(
        &self,
        scan: impl FnOnce(BorrowedFd<'_>) -> io::Result<Holders>,
    ) -> Result<Scan, ClaimError> {
        refuse(&self.path, scan(self.as_fd()))
    }

    pub(crate) fn scan(&self) -> Scan {
        self.scan
    }

    pub(crate) fn exclusive_refused(&self) -> Option<&io::Error> {
        self.exclusive_refused.as_ref()
    }

    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    pub(crate) fn file(&self) -> &File {
        &self.file
    }
}

impl AsFd for Device {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl AsRawFd for Device {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        if self.claimed {
            let _ = clear_exclusive(self.file.as_fd());
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/common/mod.rs"]
mod pty;

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use super::{
        pty::{Pty, Reaped, alone, exclusive_bites, reopen},
        *,
    };
    use crate::Parity;

    const LINE: LineSettings = LineSettings {
        baud: 9600,
        data_bits: 8,
        parity: Parity::None,
        stop_bits: 1,
    };

    const SCANNED: &str = "/dev/ttyUSB0";
    const MISSING: &str = "/nonexistent/wslib-serial";

    fn exclusive_already(fd: BorrowedFd<'_>) -> bool {
        let mut set: libc::c_int = 0;
        // SAFETY: `fd` is borrowed open for the call, and TIOCGEXCL writes one int through the
        // pointer.
        let read = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCGEXCL, &mut set) };
        assert_eq!(read, 0, "TIOCGEXCL");
        set != 0
    }

    fn nobody() -> io::Result<Holders> {
        Ok(Holders {
            pids: Vec::new(),
            scan: Scan::Ran { unreadable: 0 },
            cut_short: None,
        })
    }

    fn unknowable(code: i32) -> io::Result<Holders> {
        Err(io::Error::from_raw_os_error(code))
    }

    fn unchecked_error(result: Result<Scan, ClaimError>) -> Option<i32> {
        match result {
            Err(ClaimError::Unchecked { path, source }) if path == SCANNED => source.raw_os_error(),
            other => panic!("expected Unchecked naming {SCANNED}, got {other:?}"),
        }
    }

    #[test]
    fn a_target_whose_identity_cannot_be_read_refuses_the_open() {
        for code in [
            libc::EIO,
            libc::EACCES,
            libc::ELOOP,
            libc::ENOSYS,
            libc::ENOENT,
            libc::ENOTDIR,
        ] {
            assert_eq!(
                unchecked_error(refuse(SCANNED, unknowable(code))),
                Some(code)
            );
        }
        let partial = refuse(SCANNED, Err(io::ErrorKind::Unsupported.into()));
        assert!(
            matches!(&partial, Err(ClaimError::Unchecked { source, .. }) if source.kind() == io::ErrorKind::Unsupported),
            "{partial:?}"
        );
    }

    #[test]
    fn a_missing_path_falls_through_the_first_scan_to_the_open() {
        assert_eq!(
            refuse(MISSING, holders::of_path(MISSING)).ok(),
            Some(Scan::NotRun)
        );
        let refused = Device::open(MISSING, LINE, Mode::ReadWrite, true);
        assert!(
            matches!(&refused, Err(ClaimError::Open { source, .. }) if source.kind() == io::ErrorKind::NotFound),
            "{:?}",
            refused.err()
        );
        assert_eq!(
            refuse(SCANNED, nobody()).ok(),
            Some(Scan::Ran { unreadable: 0 })
        );
    }

    #[test]
    fn an_open_that_cannot_read_the_line_s_flag_or_discipline_is_unchecked_and_claims_nothing() {
        let _alone = alone();
        let pty = Pty::new();
        let refused = Device::open_with(
            &pty.path(),
            LINE,
            Mode::ReadWrite,
            true,
            |_| Err(io::Error::from_raw_os_error(libc::EIO)),
            holders::of_fd,
            termios::shape,
        );
        assert!(
            matches!(&refused, Err(ClaimError::Unchecked { source, .. }) if source.raw_os_error() == Some(libc::EIO)),
            "{:?}",
            refused.as_ref().err()
        );
        drop(refused);
        let after = reopen(&pty.path()).expect("reopen");
        assert!(
            !exclusive_already(after.as_fd()),
            "the refused open set TIOCEXCL"
        );
    }

    #[test]
    fn a_failed_read_of_the_line_s_flag_or_discipline_is_unchecked_unless_it_is_no_terminal() {
        let unknown = unread(SCANNED, io::Error::from_raw_os_error(libc::EIO));
        assert!(
            matches!(&unknown, ClaimError::Unchecked { source, .. } if source.raw_os_error() == Some(libc::EIO)),
            "{unknown:?}"
        );
        let not_a_terminal = unread(SCANNED, io::Error::from_raw_os_error(libc::ENOTTY));
        assert!(
            matches!(&not_a_terminal, ClaimError::Open { source, .. } if source.raw_os_error() == Some(libc::ENOTTY)),
            "{not_a_terminal:?}"
        );
    }

    #[test]
    fn an_heir_whose_exclusive_flag_was_refused_does_not_clear_it() {
        let path = std::env::temp_dir().join(format!("wslib-serial-heir-{}", std::process::id()));
        let file = File::create(&path).expect("create");
        let heir = Device::inherit(file.into(), "heir").expect("inherit");
        let _ = fs::remove_file(&path);
        assert!(
            heir.exclusive_refused().is_some(),
            "a regular file took TIOCEXCL, so this test would prove nothing"
        );
        assert!(!heir.claimed);
    }

    #[test]
    fn an_open_whose_shaping_fails_leaves_the_terminal_open_to_the_next_open() {
        let _alone = alone();
        if !exclusive_bites() {
            eprintln!("skipped: TIOCEXCL does not keep this process out");
            return;
        }
        let probe = Pty::new();
        let _probe_holder = reopen(&probe.path()).expect("reopen the probe");
        let _claimed = Device::open(&probe.path(), LINE, Mode::ReadWrite, true).expect("claim");
        assert_eq!(
            reopen(&probe.path()).err().and_then(|e| e.raw_os_error()),
            Some(libc::EBUSY),
            "TIOCEXCL does not keep this user out, so this test would prove nothing"
        );

        let pty = Pty::new();
        let _other_holder = reopen(&pty.path()).expect("reopen");
        let refused = Device::open_with(
            &pty.path(),
            LINE,
            Mode::ReadWrite,
            true,
            taken_elsewhere,
            holders::of_fd,
            |_, _, _, _| Err(io::Error::from_raw_os_error(libc::EIO)),
        );
        assert!(
            matches!(&refused, Err(ClaimError::Open { source, .. }) if source.raw_os_error() == Some(libc::EIO)),
            "the open must fail at the shaping, after TIOCEXCL, or this test proves nothing: {:?}",
            refused.err()
        );
        let after = reopen(&pty.path());
        assert!(
            after.is_ok(),
            "the refused open left TIOCEXCL set on the terminal: {:?}",
            after.err()
        );
    }

    #[test]
    fn a_holder_found_by_the_second_scan_leaves_the_terminal_open_to_the_next_open() {
        let _alone = alone();
        if !exclusive_bites() {
            eprintln!("skipped: TIOCEXCL does not keep this process out");
            return;
        }
        let pty = Pty::new();
        let _other_holder = reopen(&pty.path()).expect("reopen");
        let mut child = None;
        let refused = Device::open_with(
            &pty.path(),
            LINE,
            Mode::ReadWrite,
            true,
            taken_elsewhere,
            |fd| {
                assert_eq!(
                    reopen(&pty.path()).err().and_then(|e| e.raw_os_error()),
                    Some(libc::EBUSY),
                    "TIOCEXCL does not keep this user out, so this test would prove nothing"
                );
                child = Some(Reaped::holding(fd.try_clone_to_owned().expect("dup")));
                holders::of_fd(fd)
            },
            termios::shape,
        );
        let child = child.expect("the hook ran");
        assert!(
            matches!(&refused, Err(ClaimError::Held { pids, .. }) if pids.contains(&child.id())),
            "the second scan must refuse the open, or this test proves nothing: {:?}",
            refused.err()
        );
        let after = reopen(&pty.path());
        assert!(
            after.is_ok(),
            "the open refused by the second scan left TIOCEXCL set: {:?}",
            after.err()
        );
    }

    #[cfg(feature = "write")]
    #[test]
    fn a_holder_that_appears_while_an_unheld_open_runs_refuses_it() {
        let _alone = alone();
        let pty = Pty::new();
        let mut holder = None;
        let refused = unheld(&pty.path(), || {
            let port = reopen(&pty.path()).expect("open the port");
            holder = Some(Reaped::holding(reopen(&pty.path()).expect("reopen")));
            Ok::<_, ClaimError>(port)
        });
        let holder = holder.expect("the open ran");
        assert!(
            matches!(&refused, Err(ClaimError::Held { pids, .. }) if pids.contains(&holder.id())),
            "{refused:?}"
        );
    }

    #[cfg(feature = "write")]
    #[test]
    fn an_unheld_open_s_second_scan_follows_the_descriptor_when_the_path_moves() {
        let _alone = alone();
        let claimed = Pty::new();
        let elsewhere = Pty::new();
        let held = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(&elsewhere.slave)
            .expect("open the other slave");
        let elsewhere_holder = Reaped::holding(held);
        let dir =
            std::env::temp_dir().join(format!("wslib-serial-unheld-moved-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("temp dir");
        let link = dir.join("tty");
        symlink(&claimed.slave, &link).expect("symlink");
        let link = link.to_str().expect("utf-8 path").to_owned();

        let mut claimed_holder = None;
        let refused = unheld(&link, || {
            let port = reopen(&link).expect("open through the link");
            claimed_holder = Some(Reaped::holding(
                port.try_clone().expect("dup the opened port"),
            ));
            fs::remove_file(&link).expect("unlink");
            symlink(&elsewhere.slave, &link).expect("re-point");
            Ok::<_, ClaimError>(port)
        });
        let _ = fs::remove_dir_all(&dir);
        let claimed_holder = claimed_holder.expect("the open ran");
        match refused {
            Err(ClaimError::Held { pids, .. }) => {
                assert!(pids.contains(&claimed_holder.id()), "{pids:?}");
                assert!(!pids.contains(&elsewhere_holder.id()), "{pids:?}");
            }
            other => panic!(
                "expected Held naming the opened device's holder: {:?}",
                other.err()
            ),
        }
    }

    fn unknowable_fd(_: BorrowedFd<'_>) -> io::Result<Holders> {
        Err(io::Error::from_raw_os_error(libc::EIO))
    }

    fn refused_for_eio<T: std::fmt::Debug>(result: Result<T, ClaimError>) {
        assert!(
            matches!(&result, Err(ClaimError::Unchecked { source, .. }) if source.raw_os_error() == Some(libc::EIO)),
            "{result:?}"
        );
    }

    #[test]
    fn an_open_whose_second_scan_cannot_identify_the_line_is_refused() {
        let _alone = alone();
        let pty = Pty::new();
        refused_for_eio(
            Device::open_with(
                &pty.path(),
                LINE,
                Mode::ReadWrite,
                true,
                taken_elsewhere,
                unknowable_fd,
                termios::shape,
            )
            .map(|_| ()),
        );
    }

    #[cfg(feature = "write")]
    #[test]
    fn an_unheld_open_whose_second_scan_cannot_identify_the_line_is_refused() {
        let _alone = alone();
        let pty = Pty::new();
        refused_for_eio(
            unheld_with(
                &pty.path(),
                || Ok::<_, ClaimError>(reopen(&pty.path()).expect("open the port")),
                unknowable_fd,
            )
            .map(|_| ()),
        );
    }

    #[test]
    fn rivals_that_cannot_identify_the_line_is_refused() {
        let _alone = alone();
        let pty = Pty::new();
        let device = Device::open(&pty.path(), LINE, Mode::ReadWrite, true).expect("claim");
        refused_for_eio(device.rivals_with(unknowable_fd));
    }

    #[test]
    fn an_heir_whose_exclusive_flag_was_refused_leaves_another_s_flag_set_when_it_drops() {
        let _alone = alone();
        let pty = Pty::new();
        let holder = reopen(&pty.path()).expect("reopen");
        assert!(set_exclusive(holder.as_fd()).is_ok(), "TIOCEXCL");
        assert!(
            exclusive_already(holder.as_fd()),
            "the holder's TIOCEXCL did not take"
        );
        let heir = Device::inherit_with(
            holder.as_fd().try_clone_to_owned().expect("dup"),
            "heir",
            |_| Err(io::Error::from_raw_os_error(libc::EPERM)),
        )
        .expect("inherit");
        assert!(heir.exclusive_refused().is_some());
        drop(heir);
        assert!(
            exclusive_already(holder.as_fd()),
            "the heir's drop cleared TIOCEXCL"
        );
    }

    #[test]
    fn the_second_scan_follows_the_descriptor_when_the_path_moves() {
        let _alone = alone();
        let claimed = Pty::new();
        let elsewhere = Pty::new();
        let held = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(&elsewhere.slave)
            .expect("open the other slave");
        let holder = Reaped::holding(held);
        let dir = std::env::temp_dir().join(format!("wslib-serial-moved-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("temp dir");
        let link = dir.join("tty");
        symlink(&claimed.slave, &link).expect("symlink");
        let link = link.to_str().expect("utf-8 path").to_owned();

        let mut moved_holders = Vec::new();
        let opened = Device::open_with(
            &link,
            LINE,
            Mode::ReadWrite,
            true,
            taken_elsewhere,
            |fd| {
                fs::remove_file(&link).expect("unlink");
                symlink(&elsewhere.slave, &link).expect("re-point");
                moved_holders = holders::of_path(&link).expect("scan").pids;
                holders::of_fd(fd)
            },
            termios::shape,
        );
        let _ = fs::remove_dir_all(&dir);
        assert!(
            moved_holders.contains(&holder.id()),
            "the moved path must lead to a held terminal, or this test proves nothing: {moved_holders:?}"
        );
        assert!(opened.is_ok(), "{:?}", opened.err());
    }
}
