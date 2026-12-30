//! A binary of its own, because it swaps the process's panic hook.
#![cfg(unix)]

use std::error::Error;
use std::sync::Mutex;

use wslib_service::{Daemon, Failure, PanicMessage};

fn boom() -> std::io::Result<()> {
    panic!("boom")
}

#[test]
fn the_apps_panic_hook_is_left_in_place_and_the_failure_carries_the_panics_text() {
    static HEARD: Mutex<Vec<String>> = Mutex::new(Vec::new());
    std::panic::set_hook(Box::new(|panic| {
        HEARD.lock().unwrap().push(panic.to_string());
    }));

    let failure = Daemon::new("widgets")
        .run(|_stop| async { boom() })
        .expect_err("panicked");
    assert!(matches!(failure, Failure::Panicked(_)), "{failure:?}");
    let text = failure.source().expect("the panic's text");
    assert!(text.is::<PanicMessage>());
    assert_eq!(text.to_string(), "boom");
    std::panic::catch_unwind(|| panic!("after")).unwrap_err();

    let heard = HEARD.lock().unwrap();
    assert!(
        matches!(&heard[..], [main, after]
            if main.contains("panic_hook.rs") && main.ends_with("boom") && after.ends_with("after")),
        "{heard:?}"
    );
}
