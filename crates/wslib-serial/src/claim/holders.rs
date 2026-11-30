use std::io;

use super::Scan;

pub(super) struct Holders {
    pub(super) pids: Vec<u32>,
    pub(super) scan: Scan,
    pub(super) cut_short: Option<io::Error>,
}

impl Holders {
    pub(super) fn not_run() -> Self {
        Self {
            pids: Vec::new(),
            scan: Scan::NotRun,
            cut_short: None,
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) use linux::{of_fd, of_path, rivals_of_fd};
#[cfg(not(target_os = "linux"))]
pub(super) use other::{of_fd, of_path, rivals_of_fd};

#[cfg(not(target_os = "linux"))]
mod other {
    use std::{io, os::fd::BorrowedFd};

    use super::Holders;

    pub(in super::super) fn of_path(_path: &str) -> io::Result<Holders> {
        Ok(Holders::not_run())
    }

    pub(in super::super) fn of_fd(_fd: BorrowedFd<'_>) -> io::Result<Holders> {
        Ok(Holders::not_run())
    }

    pub(in super::super) fn rivals_of_fd(_fd: BorrowedFd<'_>) -> io::Result<Holders> {
        Ok(Holders::not_run())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        ffi::{CStr, CString, OsString},
        fs, io,
        os::{
            fd::{AsRawFd, BorrowedFd},
            unix::ffi::OsStrExt,
        },
        path::Path,
        process,
    };

    use super::{Holders, Scan};

    const PROC: &str = "/proc";
    const PARENT_FIELD: &str = "PPid:";
    const PF_KTHREAD: u32 = 0x0020_0000;
    const FLAGS_AFTER_COMM: usize = 6;

    const AT_STATX_DONT_SYNC: libc::c_int = 0x4000;
    const STATX_TYPE: libc::c_uint = 0x0001;
    const STATX_INO: libc::c_uint = 0x0100;
    const IDENTITY_FIELDS: libc::c_uint = STATX_TYPE | STATX_INO;

    const STATX_SIZE: usize = 256;
    const STATX_MASK_AT: usize = 0;
    const STATX_MODE_AT: usize = 28;
    const STATX_INO_AT: usize = 32;
    const STATX_RDEV_MAJOR_AT: usize = 128;
    const STATX_RDEV_MINOR_AT: usize = 132;
    const STATX_DEV_MAJOR_AT: usize = 136;
    const STATX_DEV_MINOR_AT: usize = 140;

    #[derive(Default)]
    #[repr(C)]
    struct Statx {
        mask: u32,
        _before_mode: [u32; 6],
        mode: u16,
        _spare: u16,
        ino: u64,
        _before_rdev: [u64; 11],
        rdev_major: u32,
        rdev_minor: u32,
        dev_major: u32,
        dev_minor: u32,
        _after_dev: [u64; 14],
    }

    const _: () = {
        assert!(size_of::<Statx>() == STATX_SIZE);
        assert!(std::mem::offset_of!(Statx, mask) == STATX_MASK_AT);
        assert!(std::mem::offset_of!(Statx, mode) == STATX_MODE_AT);
        assert!(std::mem::offset_of!(Statx, ino) == STATX_INO_AT);
        assert!(std::mem::offset_of!(Statx, rdev_major) == STATX_RDEV_MAJOR_AT);
        assert!(std::mem::offset_of!(Statx, rdev_minor) == STATX_RDEV_MINOR_AT);
        assert!(std::mem::offset_of!(Statx, dev_major) == STATX_DEV_MAJOR_AT);
        assert!(std::mem::offset_of!(Statx, dev_minor) == STATX_DEV_MINOR_AT);
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Identity {
        Device(libc::dev_t),
        Inode { dev: libc::dev_t, ino: u64 },
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Seen {
        Holds,
        Clear,
        Unreadable,
    }

    fn statx(dirfd: libc::c_int, path: &CStr, flags: libc::c_int) -> io::Result<Identity> {
        let mut found = Statx::default();
        // SAFETY: `path` is NUL-terminated, and `found` is a writable buffer laid out as the
        // kernel's 256-byte `struct statx`.
        let done = unsafe {
            libc::syscall(
                libc::SYS_statx,
                dirfd,
                path.as_ptr(),
                flags,
                IDENTITY_FIELDS,
                &mut found as *mut Statx,
            )
        };
        if done == -1 {
            return Err(io::Error::last_os_error());
        }
        if found.mask & IDENTITY_FIELDS != IDENTITY_FIELDS {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(
            if libc::mode_t::from(found.mode) & libc::S_IFMT == libc::S_IFCHR {
                Identity::Device(libc::makedev(found.rdev_major, found.rdev_minor))
            } else {
                Identity::Inode {
                    dev: libc::makedev(found.dev_major, found.dev_minor),
                    ino: found.ino,
                }
            },
        )
    }

    pub(super) fn identity_at(path: &Path) -> io::Result<Identity> {
        let path = CString::new(path.as_os_str().as_bytes())?;
        statx(libc::AT_FDCWD, &path, AT_STATX_DONT_SYNC)
    }

    pub(super) fn identity_of_fd(fd: BorrowedFd<'_>) -> io::Result<Identity> {
        statx(
            fd.as_raw_fd(),
            c"",
            libc::AT_EMPTY_PATH | AT_STATX_DONT_SYNC,
        )
    }

    pub(super) fn descriptors(
        pid: u32,
        target: Identity,
        read: impl Fn(&Path) -> io::Result<Identity>,
    ) -> io::Result<Seen> {
        let mut seen = Seen::Clear;
        for fd in fs::read_dir(format!("{PROC}/{pid}/fd"))? {
            let found = fd.and_then(|fd| read(&fd.path()));
            match found {
                Ok(found) if found == target => return Ok(Seen::Holds),
                Ok(_) => {}
                Err(e) if gone(&e) => {}
                Err(_) => seen = Seen::Unreadable,
            }
        }
        Ok(seen)
    }

    pub(in super::super) fn of_path(path: &str) -> io::Result<Holders> {
        path_holders(identity_at(Path::new(path)), holding)
    }

    pub(super) fn path_holders(
        identity: io::Result<Identity>,
        holding: impl FnOnce(Identity) -> io::Result<Holders>,
    ) -> io::Result<Holders> {
        match identity {
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
                Ok(Holders::not_run())
            }
            identity => identity.and_then(holding),
        }
    }

    pub(in super::super) fn of_fd(fd: BorrowedFd<'_>) -> io::Result<Holders> {
        identity_of_fd(fd).and_then(holding)
    }

    pub(in super::super) fn rivals_of_fd(fd: BorrowedFd<'_>) -> io::Result<Holders> {
        of_fd(fd).map(|holders| without_children(holders, process::id(), status))
    }

    pub(super) fn without_children(
        mut holders: Holders,
        me: u32,
        status: impl Fn(u32) -> io::Result<String>,
    ) -> Holders {
        holders.pids.retain(|&pid| rival(me, status(pid)));
        holders
    }

    fn status(pid: u32) -> io::Result<String> {
        fs::read_to_string(format!("{PROC}/{pid}/status"))
    }

    fn stat(pid: u32) -> io::Result<String> {
        fs::read_to_string(format!("{PROC}/{pid}/stat"))
    }

    fn parent(status: &str) -> Option<u32> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(PARENT_FIELD))?
            .trim()
            .parse()
            .ok()
    }

    fn gone(e: &io::Error) -> bool {
        e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
    }

    pub(super) fn rival(me: u32, status: io::Result<String>) -> bool {
        match status {
            Ok(status) => parent(&status) != Some(me),
            Err(e) => !gone(&e),
        }
    }

    fn kernel_thread(stat: &str) -> Option<bool> {
        let (_, after_comm) = stat.rsplit_once(')')?;
        let flags: u32 = after_comm
            .split_whitespace()
            .nth(FLAGS_AFTER_COMM)?
            .parse()
            .ok()?;
        Some(flags & PF_KTHREAD != 0)
    }

    pub(super) fn counts_as_unreadable(
        fds: &io::Error,
        stat: impl FnOnce() -> io::Result<String>,
    ) -> bool {
        if gone(fds) {
            return false;
        }
        match stat() {
            Ok(stat) => kernel_thread(&stat) != Some(true),
            Err(e) => !gone(&e),
        }
    }

    fn holding(target: Identity) -> io::Result<Holders> {
        listed(
            fs::read_dir(PROC)
                .map(|processes| processes.map(|entry| entry.map(|entry| entry.file_name()))),
            process::id(),
            |pid| descriptors(pid, target, identity_at),
            stat,
        )
    }

    pub(super) fn listed(
        listing: io::Result<impl Iterator<Item = io::Result<OsString>>>,
        me: u32,
        seen: impl Fn(u32) -> io::Result<Seen>,
        stat: impl Fn(u32) -> io::Result<String>,
    ) -> io::Result<Holders> {
        match listing {
            Ok(entries) => Ok(tally(entries, me, seen, stat)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Holders::not_run()),
            Err(e) => Err(e),
        }
    }

    pub(super) fn tally(
        entries: impl Iterator<Item = io::Result<OsString>>,
        me: u32,
        seen: impl Fn(u32) -> io::Result<Seen>,
        stat: impl Fn(u32) -> io::Result<String>,
    ) -> Holders {
        let mut pids = Vec::new();
        let mut unreadable = 0;
        let mut cut_short = None;
        for entry in entries {
            let name = match entry {
                Ok(name) => name,
                Err(e) => {
                    cut_short = Some(e);
                    break;
                }
            };
            let Some(pid) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
                continue;
            };
            if pid == me {
                continue;
            }
            match seen(pid) {
                Ok(Seen::Holds) => pids.push(pid),
                Ok(Seen::Clear) => {}
                Ok(Seen::Unreadable) => unreadable += 1,
                Err(e) => {
                    if counts_as_unreadable(&e, || stat(pid)) {
                        unreadable += 1;
                    }
                }
            }
        }
        Holders {
            pids,
            scan: Scan::Ran { unreadable },
            cut_short,
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{
        fs::{self, File, Metadata},
        io,
        os::{
            fd::AsFd,
            unix::fs::{FileTypeExt, MetadataExt},
        },
        path::Path,
        process,
    };

    use super::{
        Scan,
        linux::{
            Identity, Seen, counts_as_unreadable, descriptors, identity_at, identity_of_fd, listed,
            of_path, path_holders, rival, tally, without_children,
        },
    };
    use crate::claim::{ClaimError, refuse};

    const DEV_NULL: &str = "/dev/null";

    const ME: u32 = 4242;
    const USER_STATUS: &str = "Name:\tsleep\nState:\tS (sleeping)\nPPid:\t1\n";
    const CHILD_STATUS: &str = "Name:\tsleep\nState:\tS (sleeping)\nPPid:\t4242\n";
    const USER_STAT: &str = "900 (sleep) S 1 900 900 0 -1 4194560 120 0 0 0 0 0 0 0 20 0 1 0";
    const KERNEL_STAT: &str =
        "12 (kworker/0:1-events) I 2 0 0 0 -1 69238880 0 0 0 0 0 0 0 0 20 0 1 0";
    const KTHREADD_STAT: &str = "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0";
    const CONTAINER_PID_2_STAT: &str = "2 (sh) S 1 2 2 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0";
    const CONTAINER_CHILD_OF_2_STAT: &str =
        "7 (sleep) S 2 2 2 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0";
    const ODD_USER_STAT: &str =
        "901 (a (b) c) 2) S 1 901 901 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0";
    const ODD_KERNEL_STAT: &str =
        "13 (x) 4194560 y) I 2 0 0 0 -1 69238880 0 0 0 0 0 0 0 0 20 0 1 0";
    const TRUNCATED_STAT: &str = "902 (sleep) S 1 902";

    fn err(code: i32) -> io::Error {
        io::Error::from_raw_os_error(code)
    }

    fn reads(text: &str) -> impl FnOnce() -> io::Result<String> {
        let text = text.to_owned();
        move || Ok(text)
    }

    fn missing() -> io::Result<String> {
        Err(err(libc::ENOENT))
    }

    #[test]
    fn a_process_that_exited_is_not_unreadable() {
        assert!(!counts_as_unreadable(&err(libc::ENOENT), reads(USER_STAT)));
        assert!(!counts_as_unreadable(&err(libc::ESRCH), reads(USER_STAT)));
    }

    #[test]
    fn any_other_failure_to_read_a_user_process_is_unreadable() {
        for code in [libc::EACCES, libc::EPERM, libc::EIO, libc::ELOOP] {
            assert!(counts_as_unreadable(&err(code), reads(USER_STAT)), "{code}");
        }
    }

    #[test]
    fn a_kernel_thread_is_not_unreadable() {
        for stat in [KERNEL_STAT, KTHREADD_STAT, ODD_KERNEL_STAT] {
            assert!(
                !counts_as_unreadable(&err(libc::EACCES), reads(stat)),
                "{stat}"
            );
        }
    }

    #[test]
    fn pid_2_and_its_children_are_unreadable_unless_the_kernel_runs_them() {
        for stat in [
            CONTAINER_PID_2_STAT,
            CONTAINER_CHILD_OF_2_STAT,
            ODD_USER_STAT,
        ] {
            assert!(
                counts_as_unreadable(&err(libc::EACCES), reads(stat)),
                "{stat}"
            );
        }
    }

    #[test]
    fn a_stat_too_short_to_carry_flags_leaves_a_process_unreadable() {
        assert!(counts_as_unreadable(
            &err(libc::EACCES),
            reads(TRUNCATED_STAT)
        ));
    }

    #[test]
    fn a_process_that_exits_before_its_stat_is_read_is_not_unreadable() {
        assert!(!counts_as_unreadable(&err(libc::EACCES), missing));
    }

    #[test]
    fn a_stat_that_cannot_be_read_leaves_a_process_unreadable() {
        assert!(counts_as_unreadable(&err(libc::EACCES), || {
            Err(err(libc::EACCES))
        }));
    }

    #[test]
    fn a_direct_child_is_no_rival_and_any_other_holder_is() {
        assert!(!rival(ME, Ok(CHILD_STATUS.to_owned())));
        assert!(rival(ME, Ok(USER_STATUS.to_owned())));
    }

    #[test]
    fn a_holder_that_exited_before_its_parent_was_read_is_no_rival() {
        assert!(!rival(ME, missing()));
        assert!(!rival(ME, Err(err(libc::ESRCH))));
    }

    #[test]
    fn a_holder_whose_parent_cannot_be_read_is_a_rival() {
        assert!(rival(ME, Err(err(libc::EACCES))));
        assert!(rival(ME, Ok(String::new())));
    }

    fn expected(meta: &Metadata) -> Identity {
        if meta.file_type().is_char_device() {
            Identity::Device(meta.rdev())
        } else {
            Identity::Inode {
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
    }

    fn temp_file(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("wslib-serial-{name}-{}", process::id()));
        fs::write(&path, b"").expect("write");
        path
    }

    #[test]
    fn a_regular_file_has_the_identity_its_metadata_gives() {
        let path = temp_file("identity");
        let found = identity_at(&path);
        let meta = fs::metadata(&path).expect("metadata");
        let _ = fs::remove_file(&path);
        assert!(matches!(found, Ok(Identity::Inode { .. })), "{found:?}");
        assert_eq!(found.ok(), Some(expected(&meta)));
    }

    #[test]
    fn a_character_device_has_the_identity_its_metadata_gives() {
        let found = identity_at(Path::new(DEV_NULL));
        let meta = fs::metadata(DEV_NULL).expect("metadata");
        assert!(matches!(found, Ok(Identity::Device(_))), "{found:?}");
        assert_eq!(found.ok(), Some(expected(&meta)));
    }

    #[test]
    fn a_held_descriptor_has_the_identity_of_its_path() {
        let null = File::open(DEV_NULL).expect("open");
        assert_eq!(
            identity_of_fd(null.as_fd()).ok(),
            identity_at(Path::new(DEV_NULL)).ok()
        );
    }

    #[test]
    fn a_descriptor_whose_identity_cannot_be_read_leaves_its_process_unreadable() {
        let target = identity_at(Path::new(DEV_NULL)).expect("identity");
        for code in [libc::ENOSYS, libc::EINVAL, libc::EIO] {
            let seen = descriptors(process::id(), target, |_| Err(err(code)));
            assert_eq!(seen.ok(), Some(Seen::Unreadable), "{code}");
        }
    }

    #[test]
    fn a_descriptor_closed_while_it_is_read_is_skipped() {
        let target = identity_at(Path::new(DEV_NULL)).expect("identity");
        let seen = descriptors(process::id(), target, |_| Err(err(libc::ENOENT)));
        assert_eq!(seen.ok(), Some(Seen::Clear));
    }

    #[test]
    fn a_descriptor_with_the_target_s_identity_is_a_hold() {
        let target = identity_at(Path::new(DEV_NULL)).expect("identity");
        let seen = descriptors(process::id(), target, |_| Ok(target));
        assert_eq!(seen.ok(), Some(Seen::Holds));
    }

    const HOLDER: u32 = 900;
    const CHILD: u32 = 902;
    const SCANNED: &str = "/dev/ttyUSB0";
    const MISSING: &str = "/nonexistent/wslib-serial";
    const UNDER_A_FILE: &str = "/dev/null/wslib-serial";
    const UNREADABLE: u32 = 901;
    const KERNEL: u32 = 12;
    const HIDDEN: u32 = 13;

    fn names(entries: &[io::Result<&str>]) -> impl Iterator<Item = io::Result<std::ffi::OsString>> {
        entries
            .iter()
            .map(|entry| match entry {
                Ok(name) => Ok(name.into()),
                Err(e) => Err(err(e.raw_os_error().unwrap_or_default())),
            })
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn an_error_listing_proc_is_kept_beside_what_was_found() {
        let found = tally(
            names(&[Ok("self"), Err(err(libc::EIO))]),
            ME,
            |_| Ok(Seen::Clear),
            |_| Ok(USER_STAT.to_owned()),
        );
        assert!(found.pids.is_empty());
        assert_eq!(
            found.cut_short.and_then(|e| e.raw_os_error()),
            Some(libc::EIO)
        );
    }

    fn decided(
        entries: &[io::Result<&str>],
        holding: &[u32],
        children: bool,
    ) -> Result<Scan, ClaimError> {
        let found = tally(
            names(entries),
            ME,
            |pid| {
                Ok(if holding.contains(&pid) {
                    Seen::Holds
                } else {
                    Seen::Clear
                })
            },
            |_| Ok(USER_STAT.to_owned()),
        );
        let found = if children {
            without_children(found, ME, |pid| {
                Ok(if pid == CHILD {
                    CHILD_STATUS
                } else {
                    USER_STATUS
                }
                .to_owned())
            })
        } else {
            found
        };
        refuse(SCANNED, Ok(found))
    }

    #[test]
    fn a_holder_found_before_a_listing_error_is_held() {
        let found = decided(
            &[Ok(&HOLDER.to_string()), Err(err(libc::EIO))],
            &[HOLDER],
            false,
        );
        assert!(
            matches!(&found, Err(ClaimError::Held { pids, .. }) if *pids == [HOLDER]),
            "{found:?}"
        );
    }

    #[test]
    fn rivals_over_a_child_and_a_listing_error_is_unchecked() {
        let found = decided(
            &[Ok(&CHILD.to_string()), Err(err(libc::EIO))],
            &[CHILD],
            true,
        );
        assert!(
            matches!(&found, Err(ClaimError::Unchecked { source, .. }) if source.raw_os_error() == Some(libc::EIO)),
            "{found:?}"
        );
    }

    #[test]
    fn rivals_over_a_child_a_rival_and_a_listing_error_names_only_the_rival() {
        let found = decided(
            &[
                Ok(&CHILD.to_string()),
                Ok(&HOLDER.to_string()),
                Err(err(libc::EIO)),
            ],
            &[CHILD, HOLDER],
            true,
        );
        assert!(
            matches!(&found, Err(ClaimError::Held { pids, .. }) if *pids == [HOLDER]),
            "{found:?}"
        );
    }

    #[test]
    fn a_listing_error_that_happens_to_be_enoent_is_unchecked() {
        let found = decided(&[Err(err(libc::ENOENT))], &[], false);
        assert!(
            matches!(&found, Err(ClaimError::Unchecked { source, .. }) if source.raw_os_error() == Some(libc::ENOENT)),
            "{found:?}"
        );
        let reached = refuse(SCANNED, Err(err(libc::ENOENT)));
        assert!(
            matches!(&reached, Err(ClaimError::Unchecked { .. })),
            "{reached:?}"
        );
    }

    #[test]
    fn proc_that_cannot_be_listed_is_an_error_unless_it_is_not_there() {
        let listing = |code| Err::<std::iter::Empty<io::Result<std::ffi::OsString>>, _>(err(code));
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOMEM, libc::EACCES] {
            let found = listed(
                listing(code),
                ME,
                |_| Ok(Seen::Clear),
                |_| Ok(USER_STAT.to_owned()),
            );
            assert_eq!(found.err().and_then(|e| e.raw_os_error()), Some(code));
        }
        let absent = listed(
            listing(libc::ENOENT),
            ME,
            |_| Ok(Seen::Clear),
            |_| Ok(USER_STAT.to_owned()),
        );
        assert_eq!(absent.ok().map(|found| found.scan), Some(Scan::NotRun));
    }

    #[test]
    fn a_tally_names_holders_counts_the_unreadable_and_skips_itself() {
        let found = tally(
            names(&[
                Ok(&HOLDER.to_string()),
                Ok(&ME.to_string()),
                Ok(&UNREADABLE.to_string()),
                Ok(&KERNEL.to_string()),
                Ok(&HIDDEN.to_string()),
            ]),
            ME,
            |pid| match pid {
                HOLDER => Ok(Seen::Holds),
                ME => panic!("the scan read its own process"),
                UNREADABLE => Ok(Seen::Unreadable),
                _ => Err(err(libc::EACCES)),
            },
            |pid| {
                Ok(if pid == KERNEL {
                    KERNEL_STAT.to_owned()
                } else {
                    USER_STAT.to_owned()
                })
            },
        );
        assert_eq!(found.pids, [HOLDER]);
        assert_eq!(found.scan, Scan::Ran { unreadable: 2 });
    }

    #[test]
    fn a_path_that_does_not_exist_is_no_scan_and_no_holder() {
        for missing in [MISSING, UNDER_A_FILE] {
            let found = of_path(missing).expect("a missing path is not an error of the scan");
            assert_eq!(found.scan, Scan::NotRun, "{missing}");
            assert!(
                found.pids.is_empty() && found.cut_short.is_none(),
                "{missing}"
            );
        }
    }

    #[test]
    fn only_the_path_s_own_identity_can_say_the_path_is_missing() {
        for code in [libc::ENOENT, libc::ENOTDIR] {
            let found = path_holders(Err(err(code)), |_| panic!("scanned a missing path"));
            assert_eq!(found.ok().map(|found| found.scan), Some(Scan::NotRun));
        }
        let unknowable = path_holders(Err(err(libc::EIO)), |_| {
            panic!("scanned an unknowable path")
        });
        assert_eq!(
            unknowable.err().and_then(|e| e.raw_os_error()),
            Some(libc::EIO)
        );
        let target = identity_at(Path::new(DEV_NULL)).expect("identity");
        let listing = path_holders(Ok(target), |_| Err(err(libc::ENOENT)));
        assert_eq!(
            listing.err().and_then(|e| e.raw_os_error()),
            Some(libc::ENOENT)
        );
    }
}
