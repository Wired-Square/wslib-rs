//! **A registration that fails does not stop the service.** One that refuses
//! to start because it could not install a signal handler is worse than one
//! that has to be killed to stop, so that half tells the app and waits forever.

use std::future::Future;
use std::io;

use crate::{Fault, OnFault};

/// Both handlers are registered at the call, not at the first poll.
#[cfg(unix)]
pub(crate) fn stop_signal(on_fault: OnFault) -> impl Future<Output = ()> + Send + 'static {
    use tokio::signal::unix::{SignalKind, signal};

    let terminate = signal(SignalKind::terminate());
    let interrupt = signal(SignalKind::interrupt());
    async move {
        tokio::select! {
            _ = async { registered("SIGTERM", terminate, &on_fault).await.recv().await } => {}
            _ = async { registered("SIGINT", interrupt, &on_fault).await.recv().await } => {}
        }
    }
}

#[cfg(windows)]
pub(crate) fn stop_signal(on_fault: OnFault) -> impl Future<Output = ()> + Send + 'static {
    let ctrl_c = tokio::signal::windows::ctrl_c();
    async move {
        registered("Ctrl-C", ctrl_c, &on_fault).await.recv().await;
    }
}

async fn registered<S>(signal: &'static str, handler: io::Result<S>, on_fault: &OnFault) -> S {
    match handler {
        Ok(handler) => handler,
        Err(source) => {
            on_fault(Fault::Signal { signal, source });
            std::future::pending().await
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::time::Duration;

    use super::*;
    use crate::tests::faults;

    #[tokio::test]
    async fn a_signal_that_cannot_be_listened_for_is_a_fault_and_stops_nothing() {
        let (on_fault, told) = faults();
        let refused: io::Result<()> = Err(io::ErrorKind::PermissionDenied.into());
        let waiting = registered("SIGTERM", refused, &on_fault);
        let waited = tokio::time::timeout(Duration::from_millis(20), waiting).await;
        assert!(waited.is_err(), "waits forever");

        let told = told.lock().unwrap();
        let [fault @ Fault::Signal { .. }] = &told[..] else {
            panic!("one signal: {told:?}");
        };
        assert_eq!(fault.to_string(), "could not listen for SIGTERM");
        let source = fault.source().and_then(|e| e.downcast_ref::<io::Error>());
        assert_eq!(
            source.expect("the io::Error").kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
