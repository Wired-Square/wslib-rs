#![cfg(target_os = "linux")]

mod common;

use std::{
    fs::{self, File, OpenOptions},
    os::{fd::AsFd, unix::fs::OpenOptionsExt},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use std::{
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use common::{Pty, Reaped, alone, path};
use wslib_serial::{ClaimError, ClaimedPort, LineSettings, Parity, Scan};

const LINE: LineSettings = LineSettings {
    baud: 9600,
    data_bits: 8,
    parity: Parity::None,
    stop_bits: 1,
};

const GRANDCHILD_WITHIN: Duration = Duration::from_secs(5);
const GRANDCHILD_LIFE: Duration = Duration::from_secs(30);
const GRANDCHILD_POLL: Duration = Duration::from_millis(10);
const PARENT_FIELD: &str = "PPid:";

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{name}-{}-{nanos}", std::process::id()));
    fs::create_dir(&dir).expect("temp dir");
    dir
}

fn assert_held_by(result: Result<ClaimedPort, ClaimError>, holder: &Reaped) {
    match result {
        Err(ClaimError::Held { pids, .. }) => assert!(
            pids.contains(&holder.id()),
            "Held named {pids:?}, not the holder {}",
            holder.id()
        ),
        Err(other) => panic!("expected Held, got {other:?}"),
        Ok(_) => panic!("the port was claimed while another process held it"),
    }
}

#[test]
fn a_holder_that_takes_no_lock_is_held_naming_its_pid() {
    let _alone = alone();
    let pty = Pty::new();
    let holder = held_line(&pty);
    assert_held_by(ClaimedPort::open(&pty.path(), LINE), &holder);
}

#[test]
fn a_child_given_the_claimed_port_is_seen_but_is_no_rival() {
    let _alone = alone();
    let pty = Pty::new();
    let port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    let given = port.as_fd().try_clone_to_owned().expect("dup");
    let child = Reaped::holding(given);
    let rescan = port.rivals();
    assert_held_by(ClaimedPort::open(&pty.path(), LINE), &child);
    assert!(
        matches!(rescan, Ok(Scan::Ran { .. })),
        "a direct child holds the port by design: {rescan:?}"
    );
}

#[test]
fn a_holder_through_a_hard_link_is_found_by_identity() {
    let _alone = alone();
    let dir = temp_dir("wslib-serial-holders");
    let original = dir.join("a");
    let alias = dir.join("b");
    fs::write(&original, b"").expect("write");
    fs::hard_link(&original, &alias).expect("hard link");

    let holder = Reaped::holding(File::open(&alias).expect("open the alias"));
    let result = ClaimedPort::open(&path(&original), LINE);
    let _ = fs::remove_dir_all(&dir);
    assert_held_by(result, &holder);
}

#[test]
fn a_claim_reports_that_its_scan_ran() {
    let _alone = alone();
    let pty = Pty::new();
    let port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    assert!(matches!(port.scan(), Scan::Ran { .. }), "{:?}", port.scan());
    let rescan = port.rivals();
    assert!(matches!(rescan, Ok(Scan::Ran { .. })), "{rescan:?}");
}

fn held_line(pty: &Pty) -> Reaped {
    let held = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(&pty.slave)
        .expect("open the slave");
    Reaped::holding(held)
}

fn parent_of(pid: u32) -> Option<u32> {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix(PARENT_FIELD))?
        .trim()
        .parse()
        .ok()
}

struct Killed(u32);

impl Drop for Killed {
    fn drop(&mut self) {
        let pid = libc::pid_t::try_from(self.0).expect("pid");
        // SAFETY: kill has no memory preconditions.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
}

#[test]
fn rivals_names_a_grandchild_that_holds_the_port_and_ignores_a_direct_child() {
    let _alone = alone();
    let pty = Pty::new();
    let port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    let given = port.as_fd().try_clone_to_owned().expect("dup");
    let child = Command::new("sh")
        .args(["-c", &format!("sleep {} & wait", GRANDCHILD_LIFE.as_secs())])
        .stdin(Stdio::null())
        .stdout(File::from(given))
        .spawn()
        .expect("spawn a parent of a holder");
    let child = Reaped::adopt(child);
    let give_up = Instant::now() + GRANDCHILD_WITHIN;
    let named = loop {
        match port.rivals() {
            Err(ClaimError::Held { pids, .. }) => break pids,
            Ok(_) => {
                assert!(Instant::now() < give_up, "no grandchild appeared");
                thread::sleep(GRANDCHILD_POLL);
            }
            Err(other) => panic!("{other:?}"),
        }
    };
    let _grandchildren: Vec<_> = named.iter().map(|&pid| Killed(pid)).collect();
    assert!(
        !named.contains(&child.id()),
        "the direct child was named: {named:?}"
    );
    assert!(
        named.iter().all(|&pid| parent_of(pid) == Some(child.id())),
        "a holder other than the grandchild was named: {named:?}"
    );
}
