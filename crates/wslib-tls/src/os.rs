use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustls::RootCertStore;
use rustls_native_certs::CertificateResult;
use tokio::sync::watch;

pub(crate) type ReadOs = Arc<dyn Fn() -> CertificateResult + Send + Sync>;

/// What one read of the OS trust store found.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct OsRead {
    /// The roots now trusted.
    pub added: usize,
    /// Certificates that would not parse as roots.
    pub skipped: usize,
    /// What could not be read; any, or no roots, and the store is read again
    /// at the next [`Outbound::set_trust`](crate::Outbound::set_trust).
    pub errors: Arc<[rustls_native_certs::Error]>,
}

/// The operating system's roots, read in the background.
pub(crate) struct OsRoots {
    read: ReadOs,
    state: Mutex<State>,
    landed: Condvar,
    reads: watch::Sender<Option<OsRead>>,
}

#[derive(Default)]
struct State {
    roots: Option<Arc<RootCertStore>>,
    reading: bool,
    kept: bool,
}

impl OsRoots {
    pub(crate) fn new(read: ReadOs) -> Arc<Self> {
        Arc::new(Self {
            read,
            state: Mutex::default(),
            landed: Condvar::new(),
            reads: watch::Sender::new(None),
        })
    }

    pub(crate) fn reads(&self) -> watch::Receiver<Option<OsRead>> {
        self.reads.subscribe()
    }

    /// Starts a read, unless one is running or a whole one is kept.
    pub(crate) fn refresh(self: &Arc<Self>) {
        {
            let mut state = self.lock();
            if state.kept || state.reading {
                return;
            }
            state.reading = true;
        }
        let os = self.clone();
        std::thread::Builder::new()
            .name("os-trust-store".to_string())
            .spawn(move || {
                // A panic must still land something, or every unpinned dial waits it out.
                let (roots, read) =
                    std::panic::catch_unwind(AssertUnwindSafe(|| read_roots(&os.read)))
                        .unwrap_or_else(|_| (RootCertStore::empty(), OsRead::default()));
                let kept = read.errors.is_empty() && read.added > 0;
                os.reads.send_replace(Some(read));
                let mut state = os.lock();
                state.roots = Some(Arc::new(roots));
                state.kept = kept;
                state.reading = false;
                drop(state);
                os.landed.notify_all();
            })
            .expect("a thread to read the OS trust store on");
    }

    pub(crate) fn landed(&self) -> Option<Arc<RootCertStore>> {
        self.lock().roots.clone()
    }

    /// Waits at most `bound` for the first read, handing a multi-threaded runtime's worker on.
    pub(crate) fn within(&self, bound: Duration) -> Option<Arc<RootCertStore>> {
        let wait = || {
            self.landed
                .wait_timeout_while(self.lock(), bound, |state| state.roots.is_none())
                .unwrap_or_else(PoisonError::into_inner)
                .0
                .roots
                .clone()
        };
        match tokio::runtime::Handle::try_current().map(|runtime| runtime.runtime_flavor()) {
            Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(wait),
            _ => wait(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn is_reading(&self) -> bool {
        self.lock().reading
    }
}

fn read_roots(read: &ReadOs) -> (RootCertStore, OsRead) {
    let native = read();
    let mut roots = RootCertStore::empty();
    let (added, skipped) = roots.add_parsable_certificates(native.certs);
    let errors = native.errors.into();
    (
        roots,
        OsRead {
            added,
            skipped,
            errors,
        },
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::testing::Authority;

    #[test]
    fn an_empty_or_failed_read_is_read_again_and_a_whole_one_kept_and_each_is_reported() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let root = Authority::new(provider, "Widget Root").certificate;
        let reads = Arc::new(AtomicUsize::new(0));
        let os = OsRoots::new({
            let reads = reads.clone();
            Arc::new(move || {
                let mut read = CertificateResult::default();
                match reads.fetch_add(1, Ordering::SeqCst) {
                    0 => {}
                    1 => {
                        read.certs.push(root.clone());
                        read.errors.push(rustls_native_certs::Error {
                            context: "the keychain was busy",
                            kind: rustls_native_certs::ErrorKind::Os("busy".into()),
                        });
                    }
                    _ => read.certs.push(root.clone()),
                }
                read
            })
        });
        let settle = || {
            os.refresh();
            while os.is_reading() {
                std::thread::yield_now();
            }
            os.landed().expect("landed").len()
        };
        let reported = os.reads();
        let found = || {
            let read = reported.borrow().clone().expect("a read finished");
            let errors: Vec<_> = read.errors.iter().map(|e| e.context).collect();
            (read.added, errors)
        };

        assert!(reported.borrow().is_none(), "none asked for yet");
        assert_eq!(settle(), 0, "empty");
        assert_eq!(found(), (0, vec![]));
        assert_eq!(settle(), 1, "failed, but what it found is used");
        assert_eq!(found(), (1, vec!["the keychain was busy"]));
        assert_eq!(settle(), 1, "whole");
        assert_eq!(found(), (1, vec![]));
        assert_eq!(settle(), 1, "kept");
        assert_eq!(reads.load(Ordering::SeqCst), 3);
    }
}
