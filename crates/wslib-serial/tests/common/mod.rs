#![allow(dead_code)]

use std::{
    ffi::{CStr, OsStr},
    fs::{File, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    mem,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    ptr,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

const TTY_NAME_MAX: usize = 128;
const OPENPTY_ATTEMPTS: usize = 100;
const OPENPTY_RETRY: Duration = Duration::from_millis(10);
const HOLD: Duration = Duration::from_secs(30);
const QUEUED_OUTPUT: usize = 16 * 1024;
const OUTPUT_CHUNK: usize = 256;
const OUTPUT_BYTE: u8 = b'x';

#[cfg(target_os = "linux")]
pub const SPEED_BITS: libc::tcflag_t = libc::CBAUD | libc::CIBAUD;
#[cfg(not(target_os = "linux"))]
pub const SPEED_BITS: libc::tcflag_t = 0;

#[cfg(target_os = "macos")]
const CDTR_IFLOW: libc::tcflag_t = 0x0004_0000;
#[cfg(target_os = "macos")]
const CDSR_OFLOW: libc::tcflag_t = 0x0008_0000;
#[cfg(target_os = "macos")]
const CCAR_OFLOW: libc::tcflag_t = 0x0010_0000;

#[cfg(target_os = "macos")]
const PLATFORM_MODEM_FLOW: libc::tcflag_t = libc::MDMBUF | CDTR_IFLOW | CDSR_OFLOW | CCAR_OFLOW;
#[cfg(target_os = "linux")]
const PLATFORM_MODEM_FLOW: libc::tcflag_t = libc::CMSPAR;

pub const INHERITED_MODEM_CONTROL: libc::tcflag_t =
    libc::HUPCL | libc::CRTSCTS | libc::CSTOPB | PLATFORM_MODEM_FLOW;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64"
    )
))]
const EXTPROC: libc::tcflag_t = 0o200_000;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64"
    )
))]
const PLATFORM_LOCAL: libc::tcflag_t = EXTPROC;
#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64"
    )
)))]
const PLATFORM_LOCAL: libc::tcflag_t = 0;

pub const INHERITED_INPUT: libc::tcflag_t = libc::INPCK | libc::IGNPAR;
pub const INHERITED_LOCAL: libc::tcflag_t = libc::ECHO | libc::ICANON | PLATFORM_LOCAL;
pub const INHERITED_OUTPUT: libc::tcflag_t = libc::OPOST | libc::ONLCR;

pub const RAW_EIGHT_N_ONE: libc::tcflag_t = libc::CS8 | libc::CREAD | libc::CLOCAL;

pub struct Pty {
    pub master: File,
    pub slave: PathBuf,
}

static ONE_OPENPTY_AT_A_TIME: Mutex<()> = Mutex::new(());
static ONE_FORK_OR_CLAIM_AT_A_TIME: Mutex<()> = Mutex::new(());

pub fn alone() -> MutexGuard<'static, ()> {
    ONE_FORK_OR_CLAIM_AT_A_TIME
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

pub fn openpty() -> io::Result<(OwnedFd, OwnedFd)> {
    let _alone = ONE_OPENPTY_AT_A_TIME
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: both out-pointers are valid, and the name, termios and window
    // size are optional.
    let opened = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if opened == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openpty returned two descriptors that nothing else owns.
    Ok(unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) })
}

pub fn ttyname(fd: &OwnedFd) -> PathBuf {
    let mut name = [0 as libc::c_char; TTY_NAME_MAX];
    // SAFETY: `fd` is open, and the buffer's length is the one passed.
    let found = unsafe { libc::ttyname_r(fd.as_raw_fd(), name.as_mut_ptr(), name.len()) };
    assert_eq!(found, 0, "ttyname_r");
    // SAFETY: ttyname_r wrote a NUL-terminated name into `name`.
    let name = unsafe { CStr::from_ptr(name.as_ptr()) };
    PathBuf::from(OsStr::from_bytes(name.to_bytes()))
}

impl Pty {
    pub fn new() -> Self {
        let (master, slave) = (0..OPENPTY_ATTEMPTS)
            .find_map(|_| match openpty() {
                Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {
                    std::thread::sleep(OPENPTY_RETRY);
                    None
                }
                opened => Some(opened.expect("openpty")),
            })
            .expect("openpty kept failing ENXIO");
        let slave_path = ttyname(&slave);
        // SAFETY: `master` is open, and F_SETFL takes an int of flags.
        let set = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        assert_ne!(set, -1, "fcntl");
        Self {
            master: master.into(),
            slave: slave_path,
        }
    }

    pub fn path(&self) -> String {
        path(&self.slave)
    }

    pub fn send(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).expect("write to the master");
    }

    pub fn slave_closed(&mut self) -> bool {
        match self.master.read(&mut [0]) {
            Ok(0) => true,
            Err(e) if e.raw_os_error() == Some(libc::EIO) => true,
            Err(e) if e.kind() == ErrorKind::WouldBlock => false,
            other => panic!("{other:?}"),
        }
    }
}

pub fn path(p: &Path) -> String {
    p.to_str().expect("utf-8 path").to_owned()
}

pub fn reopen(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)
}

pub fn queued_output(path: &str) -> (File, usize) {
    let mut holder = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .expect("open the slave");
    let chunk = [OUTPUT_BYTE; OUTPUT_CHUNK];
    let mut queued = 0;
    while queued < QUEUED_OUTPUT {
        match holder.write(&chunk) {
            Ok(n) => queued += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => panic!("{e}"),
        }
    }
    assert!(
        queued > 0,
        "nothing could be queued, so this test would prove nothing"
    );
    (holder, queued)
}

#[cfg(target_os = "linux")]
pub const N_PPP: libc::c_int = 3;

#[cfg(target_os = "linux")]
pub fn attach_discipline(fd: BorrowedFd<'_>, discipline: libc::c_int) {
    // SAFETY: `fd` is open for the call, and TIOCSETD reads one int through the pointer.
    let set = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCSETD, &discipline) };
    assert_eq!(
        set,
        0,
        "TIOCSETD: {}, so this test would prove nothing",
        io::Error::last_os_error()
    );
}

#[cfg(target_os = "linux")]
pub fn discipline(fd: BorrowedFd<'_>) -> libc::c_int {
    let mut attached: libc::c_int = -1;
    // SAFETY: `fd` is open for the call, and TIOCGETD writes one int through the pointer.
    let read = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCGETD, &mut attached) };
    assert_eq!(read, 0, "TIOCGETD");
    attached
}

pub fn flag_words(fd: BorrowedFd<'_>) -> [libc::tcflag_t; 4] {
    let t = termios(fd);
    [t.c_iflag, t.c_oflag, t.c_cflag, t.c_lflag]
}

pub fn termios(fd: BorrowedFd<'_>) -> libc::termios {
    // SAFETY: `fd` is open for the call, and `t` is a termios the kernel fills.
    unsafe {
        let mut t: libc::termios = mem::zeroed();
        assert_eq!(libc::tcgetattr(fd.as_raw_fd(), &mut t), 0, "tcgetattr");
        t
    }
}

pub fn set_termios(fd: BorrowedFd<'_>, t: &libc::termios) {
    // SAFETY: `fd` is open for the call, and `t` is a termios read from it.
    let set = unsafe { libc::tcsetattr(fd.as_raw_fd(), libc::TCSANOW, t) };
    assert_eq!(set, 0, "tcsetattr");
}

pub fn seeded_with_modem_control(path: &str) -> File {
    let slave = reopen(path).expect("reopen");
    let mut seeded = termios(slave.as_fd());
    seeded.c_cflag |= INHERITED_MODEM_CONTROL;
    seeded.c_iflag |= INHERITED_INPUT;
    seeded.c_oflag |= INHERITED_OUTPUT;
    seeded.c_lflag |= INHERITED_LOCAL;
    set_termios(slave.as_fd(), &seeded);
    let kept = termios(slave.as_fd());
    for (word, flags, wanted) in [
        ("control", kept.c_cflag, INHERITED_MODEM_CONTROL),
        ("input", kept.c_iflag, INHERITED_INPUT),
        ("output", kept.c_oflag, INHERITED_OUTPUT),
        ("local", kept.c_lflag, INHERITED_LOCAL),
    ] {
        assert_eq!(
            flags & wanted,
            wanted,
            "the slave did not keep the seeded {word} flags ({flags:#o}), so this test would prove nothing"
        );
    }
    slave
}

pub fn assert_no_line_processing(fd: BorrowedFd<'_>) {
    let t = termios(fd);
    assert_eq!(
        (t.c_iflag, t.c_oflag, t.c_lflag),
        (0, 0, 0),
        "input {:#o}, output {:#o}, local {:#o}",
        t.c_iflag,
        t.c_oflag,
        t.c_lflag
    );
}

pub fn assert_control_flags(fd: BorrowedFd<'_>, expected: libc::tcflag_t, unseen: libc::tcflag_t) {
    let flags = termios(fd).c_cflag;
    assert_eq!(flags & !unseen, expected & !unseen, "{flags:#o}");
}

pub struct Reaped(Child);

impl Reaped {
    pub fn holding(stdin: impl Into<Stdio>) -> Self {
        let child = Command::new("sleep")
            .arg(HOLD.as_secs().to_string())
            .stdin(stdin)
            .spawn()
            .expect("spawn a holder");
        Self(child)
    }

    pub fn adopt(child: Child) -> Self {
        Self(child)
    }

    pub fn id(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn exclusive_bites() -> bool {
    let pty = Pty::new();
    let first = reopen(&pty.path()).expect("reopen");
    // SAFETY: `first` is open for the call, and TIOCEXCL takes no argument.
    let set = unsafe { libc::ioctl(first.as_raw_fd(), libc::TIOCEXCL as _) };
    assert_eq!(set, 0, "TIOCEXCL");
    reopen(&pty.path()).err().and_then(|e| e.raw_os_error()) == Some(libc::EBUSY)
}
