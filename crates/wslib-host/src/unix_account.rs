use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd};
use std::str::Utf8Error;
use std::{fmt, io};

/// Who is at the other end of a Unix socket, as the kernel recorded it at
/// `connect()`: the effective ids, so `sudo` shows as the account it ran as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerCredentials {
    pub uid: u32,
    pub gid: u32,
    /// `None` where the platform does not say, or the peer is in another pid
    /// namespace.
    pub pid: Option<u32>,
}

impl PeerCredentials {
    /// Credentials as given, for a test that cannot open a socket as another account.
    pub fn new(uid: u32, gid: u32, pid: Option<u32>) -> Self {
        Self { uid, gid, pid }
    }
}

/// The [`PeerCredentials`] of a connected Unix socket, std's or tokio's.
pub fn peer_credentials(socket: &impl AsFd) -> io::Result<PeerCredentials> {
    credentials(socket.as_fd().as_raw_fd())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn credentials(fd: libc::c_int) -> io::Result<PeerCredentials> {
    let mut credentials = MaybeUninit::<libc::ucred>::zeroed();
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `credentials` is a live local of the length passed.
    let read = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if read != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: zeroed, then filled in by the call that succeeded.
    let credentials = unsafe { credentials.assume_init() };
    Ok(PeerCredentials {
        uid: credentials.uid,
        gid: credentials.gid,
        pid: positive(credentials.pid),
    })
}

#[cfg(target_vendor = "apple")]
fn credentials(fd: libc::c_int) -> io::Result<PeerCredentials> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: both are live locals.
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut pid: libc::pid_t = 0;
    let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `pid` is a live local of the length passed.
    let read = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &mut len,
        )
    };
    Ok(PeerCredentials {
        uid,
        gid,
        pid: if read == 0 { positive(pid) } else { None },
    })
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn credentials(_: libc::c_int) -> io::Result<PeerCredentials> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "peer credentials are read on Linux and Apple platforms",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn positive(pid: libc::pid_t) -> Option<u32> {
    u32::try_from(pid).ok().filter(|&pid| pid != 0)
}

/// The name of the account `uid`, from the passwd database; `None` for a uid
/// with no entry. Blocking: the database may be a directory service.
pub fn account_name(uid: u32) -> io::Result<Option<String>> {
    // SAFETY: `reentrant_lookup` passes live locals and the buffer's own length.
    reentrant_lookup(
        |entry, buffer, len, found| unsafe { libc::getpwuid_r(uid, entry, buffer, len, found) },
        |entry: &libc::passwd| entry.pw_name,
        "account",
    )
}

/// The name of the group `gid`, from the group database; `None` for a gid
/// with no entry. Blocking: the database may be a directory service.
pub fn group_name(gid: u32) -> io::Result<Option<String>> {
    // SAFETY: `reentrant_lookup` passes live locals and the buffer's own length.
    reentrant_lookup(
        |entry, buffer, len, found| unsafe { libc::getgrgid_r(gid, entry, buffer, len, found) },
        |entry: &libc::group| entry.gr_name,
        "group",
    )
}

fn reentrant_lookup<E>(
    lookup: impl Fn(*mut E, *mut libc::c_char, libc::size_t, *mut *mut E) -> libc::c_int,
    name_of: impl FnOnce(&E) -> *const libc::c_char,
    what: &'static str,
) -> io::Result<Option<String>> {
    const LARGEST: usize = 1 << 20;
    let mut buffer: Vec<libc::c_char> = vec![0; 1024];
    loop {
        let mut entry = MaybeUninit::<E>::uninit();
        let mut found = std::ptr::null_mut();
        let status = lookup(
            entry.as_mut_ptr(),
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut found,
        );
        match status {
            libc::ERANGE if buffer.len() < LARGEST => buffer.resize(buffer.len() * 2, 0),
            0 | libc::ENOENT | libc::ESRCH if found.is_null() => return Ok(None),
            0 => {
                // SAFETY: on success `found` is `entry`, filled in, and its
                // name is a NUL-terminated string inside `buffer`.
                let name = unsafe { CStr::from_ptr(name_of(&*found)) };
                return decoded(name, what).map(Some);
            }
            error => return Err(io::Error::from_raw_os_error(error)),
        }
    }
}

fn decoded(name: &CStr, what: &'static str) -> io::Result<String> {
    name.to_str()
        .map(str::to_owned)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, NotUtf8 { what, error }))
}

#[derive(Debug)]
struct NotUtf8 {
    what: &'static str,
    error: Utf8Error,
}

impl fmt::Display for NotUtf8 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the {} name is not UTF-8", self.what)
    }
}

impl std::error::Error for NotUtf8 {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_that_is_not_utf8_keeps_the_decoders_error() {
        let error = decoded(c"caf\xe9", "account").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "the account name is not UTF-8");
        let source = std::error::Error::source(&error).unwrap();
        assert!(source.is::<Utf8Error>());
    }
}
