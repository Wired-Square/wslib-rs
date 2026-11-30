#![cfg(any(target_os = "macos", target_os = "linux"))]

mod common;

use std::{
    error::Error,
    io::{ErrorKind, Read, Write},
    os::fd::{AsFd, AsRawFd, BorrowedFd},
    thread,
    time::{Duration, Instant},
};

use common::{
    Pty, RAW_EIGHT_N_ONE, SPEED_BITS, assert_control_flags, assert_no_line_processing,
    exclusive_bites, queued_output, reopen, seeded_with_modem_control, set_termios, termios,
};
use wslib_serial::{ClaimError, ClaimedPort, InvalidLineSettings, LineSettings, Parity, PortError};

const LINE: LineSettings = LineSettings {
    baud: 9600,
    data_bits: 8,
    parity: Parity::None,
    stop_bits: 1,
};
const REPLY_BUDGET: Duration = Duration::from_millis(150);
const TIMING_SLACK: Duration = Duration::from_millis(100);
const SETTLE: Duration = Duration::from_millis(50);
const OVERSIZED_WRITE: usize = 1024 * 1024;
const HANGUP_DEADLINE: Duration = Duration::from_secs(1);
const HANGUP_NOTICED_WITHIN: Duration = Duration::from_millis(200);
const RECEIVE_WITHIN: Duration = Duration::from_secs(5);
const RECEIVE_POLL: Duration = Duration::from_millis(5);
const RECEIVE_CHUNK: usize = 64;
const PARTIAL: &[u8] = b"abc";
const ASKED: usize = 7;
const SHORT_READ_DEADLINE: Duration = Duration::from_secs(10);
const UNSUPPORTED_BAUD: u32 = 12_345;
const BAD_DATA_BITS: u8 = 9;
const SAFE_OFF: &[u8] = b"off";
const ACK: &[u8; 3] = b"ack";
const BAD_STOP_BITS: u8 = 3;
const MISSING: &str = "/dev/wslib-serial-does-not-exist";
const CLOSE_WITHIN: Duration = Duration::from_millis(500);
#[cfg(target_os = "linux")]
const INIT_FDS: &str = "/proc/1/fd";

#[cfg(target_os = "linux")]
const PTY_FIXED_FRAMING: libc::tcflag_t = libc::CSIZE | libc::PARENB;
#[cfg(not(target_os = "linux"))]
const PTY_FIXED_FRAMING: libc::tcflag_t = 0;

const SOFTWARE_FLOW: libc::tcflag_t = libc::IXON | libc::IXOFF | libc::IXANY;

fn output_speed(t: &libc::termios) -> libc::speed_t {
    // SAFETY: `t` is a termios read from the kernel.
    unsafe { libc::cfgetospeed(t) }
}

fn rival_lock(fd: BorrowedFd<'_>) -> Option<i32> {
    // SAFETY: `fd` is open for the call.
    let locked = unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    (locked == -1).then(|| {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or_default()
    })
}

fn receive(pty: &mut Pty, len: usize) -> Vec<u8> {
    let give_up = Instant::now() + RECEIVE_WITHIN;
    let mut got = Vec::new();
    while got.len() < len {
        assert!(Instant::now() < give_up, "received only {got:?}");
        let mut buf = [0; RECEIVE_CHUNK];
        match pty.master.read(&mut buf) {
            Ok(n) => got.extend(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(RECEIVE_POLL),
            Err(e) => panic!("{e}"),
        }
    }
    got
}

fn assert_within_slack(elapsed: Duration) {
    assert!(
        elapsed >= REPLY_BUDGET && elapsed < REPLY_BUDGET + TIMING_SLACK,
        "{elapsed:?}"
    );
}

#[test]
fn a_claimed_port_and_its_errors_cross_threads() {
    fn send<T: Send>() {}
    fn error<T: Error + Send + Sync + 'static>() {}
    send::<ClaimedPort>();
    error::<ClaimError>();
    error::<PortError>();
}

#[test]
fn a_second_open_of_the_same_port_is_held() {
    let pty = Pty::new();
    let _first = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    let refused = ClaimedPort::open(&pty.path(), LINE);
    assert!(
        matches!(refused, Err(ClaimError::Held { .. })),
        "{:?}",
        refused.err()
    );
}

#[test]
fn a_read_times_out_at_its_deadline() {
    let pty = Pty::new();
    let mut port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    let start = Instant::now();
    let err = port
        .read_exact_by(&mut [0; ASKED], start + REPLY_BUDGET)
        .unwrap_err();
    assert_within_slack(start.elapsed());
    assert!(
        matches!(
            err,
            PortError::TimedOut {
                done: 0,
                total: ASKED
            }
        ),
        "{err:?}"
    );
}

#[test]
fn a_write_nobody_reads_times_out_at_its_deadline() {
    let mut pty = Pty::new();
    let mut port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    let bytes = vec![0xAA; OVERSIZED_WRITE];
    let start = Instant::now();
    let err = port.write_all(&bytes, start + REPLY_BUDGET).unwrap_err();
    assert_within_slack(start.elapsed());
    match err {
        PortError::TimedOut { done, total } => {
            assert_eq!(total, OVERSIZED_WRITE);
            assert!(done > 0 && done < total, "{done}");
            assert!(
                err.to_string().contains(&format!("{done} of {total}")),
                "{err}"
            );
            assert_eq!(progress(&err), (done, OVERSIZED_WRITE));
            assert_eq!(drain(&mut pty), done);
        }
        other => panic!("{other:?}"),
    }
}

fn drain(pty: &mut Pty) -> usize {
    let mut got = 0;
    let mut quiet_since = Instant::now();
    loop {
        let mut buf = [0; RECEIVE_CHUNK];
        match pty.master.read(&mut buf) {
            Ok(0) => return got,
            Ok(n) => {
                got += n;
                quiet_since = Instant::now();
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if quiet_since.elapsed() >= SETTLE {
                    return got;
                }
                thread::sleep(RECEIVE_POLL);
            }
            Err(e) => panic!("{e}"),
        }
    }
}

#[test]
fn discarding_output_a_timed_out_write_left_lets_the_close_return_promptly() {
    let mut pty = Pty::new();
    let mut port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    let bytes = vec![0xAA; OVERSIZED_WRITE];
    let err = port
        .write_all(&bytes, Instant::now() + REPLY_BUDGET)
        .unwrap_err();
    let PortError::TimedOut { done, .. } = err else {
        panic!("{err:?}");
    };
    let discarded: std::io::Result<()> = port.discard_output();
    discarded.expect("discard output");
    let left = drain(&mut pty);
    assert!(
        left < done,
        "{left} of the {done} bytes written survived the discard"
    );
    let start = Instant::now();
    drop(port);
    assert!(start.elapsed() < CLOSE_WITHIN, "{:?}", start.elapsed());
}

#[test]
fn discard_input_drops_bytes_already_received() {
    let mut pty = Pty::new();
    let mut port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    pty.send(&[1, 2, 3]);
    thread::sleep(SETTLE);
    let discarded: std::io::Result<()> = port.discard_input();
    discarded.expect("discard");
    let err = port
        .read_exact_by(&mut [0; 1], Instant::now() + REPLY_BUDGET)
        .unwrap_err();
    assert!(
        matches!(err, PortError::TimedOut { done: 0, .. }),
        "{err:?}"
    );
}

#[test]
fn a_missing_device_is_an_open_error_naming_the_path() {
    let err = ClaimedPort::open(MISSING, LINE).err().expect("refused");
    match &err {
        ClaimError::Open { path, source } => {
            assert_eq!(path, MISSING);
            assert_eq!(source.kind(), ErrorKind::NotFound);
        }
        other => panic!("{other:?}"),
    }
    assert!(err.to_string().contains(MISSING), "{err}");
}

#[test]
fn a_bad_baud_or_line_is_refused_before_the_path_is_opened() {
    let unsupported = LineSettings {
        baud: UNSUPPORTED_BAUD,
        ..LINE
    };
    let refused = ClaimedPort::open(MISSING, unsupported).err();
    assert!(
        matches!(refused, Some(ClaimError::UnsupportedBaud(UNSUPPORTED_BAUD))),
        "{refused:?}"
    );
    for (bad, cause) in [
        (
            LineSettings {
                data_bits: BAD_DATA_BITS,
                ..LINE
            },
            InvalidLineSettings::DataBits(BAD_DATA_BITS),
        ),
        (
            LineSettings {
                stop_bits: BAD_STOP_BITS,
                ..LINE
            },
            InvalidLineSettings::StopBits(BAD_STOP_BITS),
        ),
    ] {
        let refused = ClaimedPort::open(MISSING, bad).err().expect("refused");
        assert!(
            matches!(&refused, ClaimError::InvalidSettings { settings, source } if *settings == bad && *source == cause),
            "{refused:?}"
        );
        let typed = refused
            .source()
            .and_then(|e| e.downcast_ref::<InvalidLineSettings>());
        assert_eq!(typed, Some(&cause));
        assert_eq!(
            refused.to_string(),
            format!("invalid line settings: {bad:?}")
        );
    }
}

fn progress(failed: &PortError) -> (usize, usize) {
    match failed {
        PortError::TimedOut { done, total }
        | PortError::HungUp { done, total }
        | PortError::Io { done, total, .. } => (*done, *total),
    }
}

#[test]
fn a_port_knows_the_path_it_was_opened_and_inherited_with() {
    let pty = Pty::new();
    let owner = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    assert_eq!(owner.path(), pty.path());
    let heir = ClaimedPort::inherit(owner.as_fd().try_clone_to_owned().expect("dup"), "heir")
        .expect("inherit");
    assert_eq!(heir.path(), "heir");
}

#[test]
fn a_vanished_far_end_is_a_hang_up_not_a_timeout() {
    let pty = Pty::new();
    let mut port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    drop(pty.master);
    let start = Instant::now();
    let err = port
        .read_exact_by(&mut [0; ASKED], start + HANGUP_DEADLINE)
        .unwrap_err();
    let elapsed = start.elapsed();
    assert!(
        matches!(
            err,
            PortError::HungUp {
                done: 0,
                total: ASKED
            }
        ),
        "{err:?}"
    );
    assert!(
        elapsed < HANGUP_NOTICED_WITHIN,
        "hang-up took {elapsed:?} to notice"
    );
}

#[test]
fn control_flags_are_set_from_scratch() {
    let pty = Pty::new();
    let slave = seeded_with_modem_control(&pty.path());

    let port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    drop(slave);
    assert_control_flags(port.as_fd(), RAW_EIGHT_N_ONE, SPEED_BITS);
    assert_no_line_processing(port.as_fd());
    let t = termios(port.as_fd());
    assert_eq!(output_speed(&t), libc::B9600);
    assert_eq!(t.c_cc[libc::VMIN], 1);
    assert_eq!(t.c_cc[libc::VTIME], 0);
}

#[test]
fn a_seven_even_two_line_is_shaped_as_such() {
    let pty = Pty::new();
    let line = LineSettings {
        data_bits: 7,
        parity: Parity::Even,
        stop_bits: 2,
        ..LINE
    };
    let port = ClaimedPort::open(&pty.path(), line).expect("claim");
    assert_control_flags(
        port.as_fd(),
        libc::CS7 | libc::PARENB | libc::CSTOPB | libc::CREAD | libc::CLOCAL,
        SPEED_BITS | PTY_FIXED_FRAMING,
    );
}

#[test]
fn an_inherited_duplicate_beside_a_live_owner_reads_and_writes() {
    let mut pty = Pty::new();
    let owner = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    assert!(
        ClaimedPort::open(&pty.path(), LINE).is_err(),
        "the claim must refuse a second open, or this test proves nothing"
    );
    let duplicate = owner.as_fd().try_clone_to_owned().expect("dup");
    let mut heir = ClaimedPort::inherit(duplicate, &pty.path()).expect("inherit");
    assert!(
        heir.exclusive_refused().is_none(),
        "{:?}",
        heir.exclusive_refused()
    );

    heir.write_all(SAFE_OFF, Instant::now() + REPLY_BUDGET)
        .expect("write");
    assert_eq!(receive(&mut pty, SAFE_OFF.len()), SAFE_OFF);
    pty.send(ACK);
    let mut reply = [0; ACK.len()];
    heir.read_exact_by(&mut reply, Instant::now() + REPLY_BUDGET)
        .expect("read");
    assert_eq!(&reply, ACK);
}

#[test]
fn an_heir_keeps_the_port_claimed_after_its_owner_drops() {
    let pty = Pty::new();
    let rival = reopen(&pty.path()).expect("reopen");
    let owner = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    let duplicate = owner.as_fd().try_clone_to_owned().expect("dup");
    drop(owner);
    let heir = ClaimedPort::inherit(duplicate, &pty.path()).expect("inherit");
    assert!(
        heir.exclusive_refused().is_none(),
        "{:?}",
        heir.exclusive_refused()
    );

    assert_eq!(rival_lock(rival.as_fd()), Some(libc::EWOULDBLOCK));
    if exclusive_bites() {
        assert_eq!(
            reopen(&pty.path()).err().and_then(|e| e.raw_os_error()),
            Some(libc::EBUSY)
        );
    }
}

#[test]
fn inheriting_a_descriptor_from_another_open_of_a_claimed_line_is_held() {
    let pty = Pty::new();
    let other_open = reopen(&pty.path()).expect("reopen");
    let _owner = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    let refused = ClaimedPort::inherit(other_open.into(), &pty.path());
    assert!(
        matches!(&refused, Err(ClaimError::Held { pids, .. }) if pids.is_empty()),
        "{:?}",
        refused.as_ref().err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn an_heir_s_drop_lets_another_holder_s_next_open_succeed() {
    if !exclusive_bites() {
        eprintln!("skipped: TIOCEXCL does not keep this process out");
        return;
    }
    let pty = Pty::new();
    let _other_holder = reopen(&pty.path()).expect("reopen");
    let owner = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    let duplicate = owner.as_fd().try_clone_to_owned().expect("dup");
    drop(owner);
    let heir = ClaimedPort::inherit(duplicate, &pty.path()).expect("inherit");
    assert_eq!(
        reopen(&pty.path()).err().and_then(|e| e.raw_os_error()),
        Some(libc::EBUSY),
        "the heir did not set TIOCEXCL, so this test would prove nothing"
    );

    drop(heir);

    let after = reopen(&pty.path());
    assert!(
        after.is_ok(),
        "the heir's drop left TIOCEXCL set: {:?}",
        after.err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn dropping_the_port_lets_another_holder_s_next_open_succeed() {
    if !exclusive_bites() {
        eprintln!("skipped: TIOCEXCL does not keep this process out");
        return;
    }
    let pty = Pty::new();
    let _other_holder = reopen(&pty.path()).expect("reopen");
    let port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    assert_eq!(
        reopen(&pty.path()).err().and_then(|e| e.raw_os_error()),
        Some(libc::EBUSY),
        "TIOCEXCL was not in force while the port was open, so this test would prove nothing"
    );

    drop(port);

    let after = reopen(&pty.path());
    assert!(
        after.is_ok(),
        "TIOCNXCL was not sent on drop: {:?}",
        after.err()
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn without_proc_no_scan_runs() {
    use wslib_serial::Scan;

    let pty = Pty::new();
    let port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    assert_eq!(port.scan(), Scan::NotRun);
    assert_eq!(port.rivals().ok(), Some(Scan::NotRun));
}

#[test]
fn software_flow_control_is_cleared() {
    let pty = Pty::new();
    let slave = reopen(&pty.path()).expect("reopen");
    let mut seeded = termios(slave.as_fd());
    seeded.c_iflag |= SOFTWARE_FLOW;
    set_termios(slave.as_fd(), &seeded);
    let kept = termios(slave.as_fd()).c_iflag;
    assert_eq!(
        kept & SOFTWARE_FLOW,
        SOFTWARE_FLOW,
        "the slave did not keep the seeded flags ({kept:#o}), so this test would prove nothing"
    );

    let port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    drop(slave);
    let flags = termios(port.as_fd()).c_iflag;
    assert_eq!(flags & SOFTWARE_FLOW, 0, "{flags:#o}");
}

#[test]
fn output_another_holder_queued_before_the_open_is_discarded() {
    let mut pty = Pty::new();
    let (_holder, queued) = queued_output(&pty.path());
    let _port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    let left = drain(&mut pty);
    assert!(
        left < queued,
        "{left} of {queued} queued bytes survived the open"
    );
}

#[test]
fn a_holder_that_took_the_lock_refuses_a_claim_the_scan_cannot_see() {
    let pty = Pty::new();
    let holder = reopen(&pty.path()).expect("reopen");
    assert_eq!(
        rival_lock(holder.as_fd()),
        None,
        "the holder could not take the lock"
    );
    let refused = ClaimedPort::open(&pty.path(), LINE);
    assert!(
        matches!(&refused, Err(ClaimError::Held { pids, .. }) if pids.is_empty()),
        "{:?}",
        refused.as_ref().err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn an_unprivileged_scan_counts_the_processes_it_cannot_read() {
    // SAFETY: geteuid has no preconditions.
    let unprivileged = unsafe { libc::geteuid() } != 0;
    let hidden = std::fs::read_dir(INIT_FDS)
        .err()
        .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);
    if !(unprivileged && hidden) {
        eprintln!("skipped: this process can read {INIT_FDS}");
        return;
    }
    let pty = Pty::new();
    let port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    assert!(
        matches!(port.scan(), wslib_serial::Scan::Ran { unreadable } if unreadable >= 1),
        "{:?}",
        port.scan()
    );
}

#[test]
fn bytes_received_before_the_open_are_not_read_after_it() {
    let mut pty = Pty::new();
    let _other_holder = reopen(&pty.path()).expect("reopen");
    pty.send(b"stale");
    thread::sleep(SETTLE);
    let mut port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    let err = port
        .read_exact_by(&mut [0; 1], Instant::now() + REPLY_BUDGET)
        .unwrap_err();
    assert!(
        matches!(err, PortError::TimedOut { done: 0, .. }),
        "{err:?}"
    );
}

#[test]
fn a_short_read_ends_as_a_hang_up_as_soon_as_the_far_end_goes() {
    let pty = Pty::new();
    let mut port = ClaimedPort::open(&pty.path(), LINE).expect("claim");
    let mut master = pty.master;
    let far_end = thread::spawn(move || {
        master.write_all(PARTIAL).expect("write to the master");
        thread::sleep(SETTLE);
        drop(master);
    });
    let start = Instant::now();
    let err = port
        .read_exact_by(&mut [0; ASKED], start + SHORT_READ_DEADLINE)
        .unwrap_err();
    let elapsed = start.elapsed();
    far_end.join().expect("the far end");
    assert!(matches!(err, PortError::HungUp { .. }), "{err:?}");
    assert_eq!(progress(&err), (PARTIAL.len(), ASKED));
    assert_eq!(
        err.to_string(),
        format!(
            "the far end hung up after {} of {ASKED} bytes",
            PARTIAL.len()
        )
    );
    assert!(
        elapsed < SETTLE + HANGUP_NOTICED_WITHIN,
        "the hang-up took {elapsed:?} to end the read"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_line_another_discipline_is_attached_to_is_held_and_left_as_it_was() {
    use common::{N_PPP, attach_discipline, discipline, flag_words};

    let pty = Pty::new();
    let holder = reopen(&pty.path()).expect("reopen");
    attach_discipline(holder.as_fd(), N_PPP);
    let before = flag_words(holder.as_fd());

    let refused = ClaimedPort::open(&pty.path(), LINE);
    assert!(
        matches!(&refused, Err(ClaimError::Held { pids, .. }) if pids.is_empty()),
        "{:?}",
        refused.as_ref().err()
    );
    drop(refused);
    assert_eq!(discipline(holder.as_fd()), N_PPP);
    assert!(
        !exclusive_flag(holder.as_fd()),
        "the refused open set TIOCEXCL"
    );
    assert_eq!(flag_words(holder.as_fd()), before);
}

#[cfg(target_os = "linux")]
fn exclusive_flag(fd: BorrowedFd<'_>) -> bool {
    let mut set: libc::c_int = 0;
    // SAFETY: `fd` is open for the call, and TIOCGEXCL writes one int through the pointer.
    let read = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCGEXCL, &mut set) };
    assert_eq!(read, 0, "TIOCGEXCL");
    set != 0
}

#[cfg(target_os = "linux")]
#[test]
fn a_port_another_holder_made_exclusive_is_held_and_keeps_its_flag() {
    if exclusive_bites() {
        eprintln!("skipped: only a process TIOCEXCL does not keep out opens past it");
        return;
    }
    let pty = Pty::new();
    let holder = reopen(&pty.path()).expect("reopen");
    // SAFETY: `holder` is open for the call, and TIOCEXCL takes no argument.
    let set = unsafe { libc::ioctl(holder.as_raw_fd(), libc::TIOCEXCL) };
    assert_eq!(set, 0, "TIOCEXCL");
    assert!(exclusive_flag(holder.as_fd()));

    let refused = ClaimedPort::open(&pty.path(), LINE);
    assert!(
        matches!(&refused, Err(ClaimError::Held { pids, .. }) if pids.is_empty()),
        "{:?}",
        refused.as_ref().err()
    );
    drop(refused);
    assert!(
        exclusive_flag(holder.as_fd()),
        "the refused open cleared another holder's TIOCEXCL"
    );
}
