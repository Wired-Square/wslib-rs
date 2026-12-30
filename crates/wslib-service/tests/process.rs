//! How the process ends, run as a child of this test binary: `child` is the
//! service when `WSLIB_SERVICE_CHILD` names what it does, and nothing otherwise.
#![cfg(unix)]

use std::fmt;
use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use wslib_error::Chain;
use wslib_service::Daemon;

const CHILD: &str = "WSLIB_SERVICE_CHILD";

#[derive(Debug)]
struct Said(&'static str, Option<Box<Said>>);

impl fmt::Display for Said {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Said {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.1.as_deref().map(|cause| cause as _)
    }
}

#[test]
fn child() {
    let Ok(does) = std::env::var(CHILD) else {
        return;
    };
    let ran = Daemon::new("widgets")
        .grace(Duration::from_millis(200))
        .on_fault(|fault| println!("fault: {}", Chain::new(&fault)))
        .run(move |mut stop| async move {
            match does.as_str() {
                "serves" => {
                    println!("serving");
                    stop.await;
                    Ok("stopped")
                }
                "ends-in-error-once-stopped" => {
                    println!("serving");
                    stop.await;
                    Err(Said("an error while stopping", None))
                }
                "overruns" => {
                    println!("serving");
                    stop.await;
                    std::future::pending().await
                }
                "says-ready-itself" => {
                    let ready = stop.ready();
                    let early = tokio::time::timeout(Duration::from_millis(50), &mut stop);
                    assert!(early.await.is_err(), "not stopped yet");
                    ready.send(Some("x"));
                    ready.send(Some("y"));
                    println!("serving");
                    stop.await;
                    Ok("stopped")
                }
                "stops-itself" => {
                    stop.token().cancel();
                    stop.await;
                    Ok("to apply")
                }
                "stops-itself-and-overruns" => {
                    stop.token().cancel();
                    stop.await;
                    std::future::pending().await
                }
                "returns" => Ok("unasked"),
                "fails" => Err(Said("boom", Some(Box::new(Said("the cause", None))))),
                "panics" => panic!("boom"),
                other => panic!("no such child: {other}"),
            }
        });
    match ran {
        Ok(value) => {
            println!("returned {value}");
            std::process::exit(0);
        }
        Err(failure) => {
            eprintln!("widgets: {}", Chain::new(&failure));
            std::process::exit(1)
        }
    }
}

fn spawn(does: &str) -> Child {
    spawn_with(does, |command| command.env_remove("NOTIFY_SOCKET"))
}

fn spawn_with(does: &str, set: impl FnOnce(&mut Command) -> &mut Command) -> Child {
    set(Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child", "--nocapture", "--test-threads=1"])
        .env(CHILD, does))
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("spawns")
}

struct Ended {
    code: i32,
    stdout: String,
    stderr: String,
}

fn ended(mut child: Child) -> Ended {
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            child.kill().ok();
            panic!("the child did not end");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let read = |pipe: Option<&mut dyn Read>| {
        let mut text = String::new();
        if let Some(pipe) = pipe {
            pipe.read_to_string(&mut text).unwrap();
        }
        text
    };
    Ended {
        code: status.code().expect("exited"),
        stdout: read(child.stdout.as_mut().map(|pipe| pipe as &mut dyn Read)),
        stderr: read(child.stderr.as_mut().map(|pipe| pipe as &mut dyn Read)),
    }
}

/// The app tells its failure in one line on stderr, and the library nothing.
#[track_caller]
fn assert_failed_saying_only(ended: &Ended, failure: &str) {
    assert_eq!(ended.code, 1);
    assert_eq!(ended.stderr, format!("widgets: {failure}\n"));
}

fn stopped_by_sigterm(does: &str) -> Ended {
    sigterm_once_serving(spawn(does))
}

fn sigterm_once_serving(mut child: Child) -> Ended {
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while !line.trim_end().ends_with("serving") {
        line.clear();
        assert_ne!(stdout.read_line(&mut line).unwrap(), 0, "never served");
    }
    let sent = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    let mut ended = ended(child);
    stdout.read_to_string(&mut ended.stdout).unwrap();
    ended
}

#[test]
fn a_service_stopped_by_sigterm_exits_successfully_with_what_main_returned() {
    let ended = stopped_by_sigterm("serves");
    assert_eq!(ended.code, 0, "{}", ended.stderr);
    assert!(
        ended.stdout.contains("returned stopped"),
        "{}",
        ended.stdout
    );
    assert_eq!(ended.stderr, "", "the library adds nothing");
}

#[test]
fn an_error_once_asked_to_stop_is_a_failure() {
    assert_failed_saying_only(
        &stopped_by_sigterm("ends-in-error-once-stopped"),
        "the service ended in error: an error while stopping",
    );
}

#[test]
fn a_service_still_running_its_grace_after_sigterm_overran() {
    assert_failed_saying_only(
        &stopped_by_sigterm("overruns"),
        "the service did not end within its grace of 200ms once stopped",
    );
}

#[test]
fn a_stop_of_its_own_is_a_success_with_what_main_returned() {
    let ended = ended(spawn("stops-itself"));
    assert_eq!(ended.code, 0, "{}", ended.stderr);
    assert!(
        ended.stdout.contains("returned to apply"),
        "{}",
        ended.stdout
    );
    assert_eq!(ended.stderr, "", "the library adds nothing");
}

#[test]
fn a_stop_of_its_own_that_overruns_its_grace_overran() {
    assert_failed_saying_only(
        &ended(spawn("stops-itself-and-overruns")),
        "the service did not end within its grace of 200ms once stopped",
    );
}

#[test]
fn a_service_that_returns_unasked_fails() {
    assert_failed_saying_only(
        &ended(spawn("returns")),
        "the service ended without being asked to stop",
    );
}

#[test]
fn a_service_that_fails_unasked_fails_with_its_whole_chain() {
    assert_failed_saying_only(
        &ended(spawn("fails")),
        "the service ended in error: boom: the cause",
    );
}

#[test]
fn a_service_that_panics_fails_and_the_default_hook_says_where() {
    let ended = ended(spawn("panics"));
    assert_eq!(ended.code, 1);
    assert!(
        ended.stderr.contains("panicked at ")
            && ended.stderr.contains("process.rs")
            && ended
                .stderr
                .ends_with("widgets: the service panicked: boom\n"),
        "{}",
        ended.stderr
    );
}

#[cfg(target_os = "linux")]
mod systemd {
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;

    use super::*;

    struct Notified {
        dir: PathBuf,
        socket: PathBuf,
        listener: UnixDatagram,
    }

    impl Notified {
        fn bind(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("wslib-service-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let socket = dir.join("notify");
            let listener = UnixDatagram::bind(&socket).unwrap();
            listener
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            Self {
                dir,
                socket,
                listener,
            }
        }

        fn received(&self) -> String {
            let mut buffer = [0; 512];
            let length = self.listener.recv(&mut buffer).expect("a notification");
            String::from_utf8(buffer[..length].to_vec()).unwrap()
        }

        fn rest(&self) -> Vec<String> {
            self.listener.set_nonblocking(true).unwrap();
            let mut buffer = [0; 512];
            std::iter::from_fn(|| {
                let length = self.listener.recv(&mut buffer).ok()?;
                Some(String::from_utf8(buffer[..length].to_vec()).unwrap())
            })
            .collect()
        }

        fn spawn(&self, does: &str, watchdog: Option<&str>) -> Child {
            spawn_with(does, |command| {
                command
                    .env("NOTIFY_SOCKET", &self.socket)
                    .env_remove("WATCHDOG_PID");
                match watchdog {
                    Some(usec) => command.env("WATCHDOG_USEC", usec),
                    None => command.env_remove("WATCHDOG_USEC"),
                }
            })
        }
    }

    impl Drop for Notified {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    #[test]
    fn it_says_ready_feeds_the_watchdog_and_answers_sigterm_with_stopping_and_the_grace() {
        let notified = Notified::bind("notify");
        let child = notified.spawn("serves", Some("200000"));
        let mut said = Vec::new();
        while !said.iter().any(|said| said == "READY=1")
            || !said.iter().any(|said| said == "WATCHDOG=1")
        {
            said.push(notified.received());
        }
        let ended = sigterm_once_serving(child);
        assert_eq!(ended.code, 0, "{}", ended.stderr);
        let stopping = std::iter::repeat_with(|| notified.received())
            .find(|said| said != "WATCHDOG=1")
            .unwrap();
        assert_eq!(stopping, "STOPPING=1\nEXTEND_TIMEOUT_USEC=5200000");
    }

    #[test]
    fn a_taken_ready_says_ready_with_its_status_once_and_the_first_poll_does_not() {
        let notified = Notified::bind("ready");
        let ended = sigterm_once_serving(notified.spawn("says-ready-itself", None));
        assert_eq!(ended.code, 0, "{}", ended.stderr);
        assert_eq!(notified.received(), "READY=1\nSTATUS=x");
        assert_eq!(notified.received(), "STATUS=y");
        assert_eq!(notified.rest(), ["STOPPING=1\nEXTEND_TIMEOUT_USEC=5200000"]);
    }

    #[test]
    fn a_socket_nobody_listens_on_is_told_as_faults_and_the_service_goes_on() {
        let notified = Notified::bind("faults");
        std::fs::remove_file(&notified.socket).unwrap();
        let ended = sigterm_once_serving(notified.spawn("serves", Some("200000")));
        assert_eq!(ended.code, 0, "{}", ended.stderr);
        for fault in [
            "fault: could not notify systemd: ",
            "fault: could not feed systemd's watchdog: ",
        ] {
            assert!(ended.stdout.contains(fault), "{}", ended.stdout);
        }
    }

    #[test]
    fn a_stop_of_its_own_tells_systemd_nothing() {
        let notified = Notified::bind("self-stop");
        let ended = ended(notified.spawn("stops-itself", None));
        assert_eq!(ended.code, 0, "{}", ended.stderr);
        assert!(
            ended.stdout.contains("returned to apply"),
            "{}",
            ended.stdout
        );
        assert_eq!(notified.received(), "READY=1");
        assert_eq!(notified.rest(), Vec::<String>::new());
    }
}
