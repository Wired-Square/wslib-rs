//! What the service tells systemd, apart from the socket it is told through,
//! so the messages are tested on every platform.

use std::io;
use std::time::Duration;

use crate::{Fault, OnFault, Tell};

const STOP_MARGIN: Duration = Duration::from_secs(5);

pub(crate) struct Systemd<N> {
    pub(crate) notify: N,
    pub(crate) on_fault: OnFault,
}

impl<N: Fn(&[(&str, &str)]) -> io::Result<()> + Send + Sync> Tell for Systemd<N> {
    fn ready(&self, status: Option<&str>) {
        match status {
            Some(status) => self.tell(&[("READY", "1"), ("STATUS", status)]),
            None => self.tell(&[("READY", "1")]),
        }
    }

    fn status(&self, status: &str) {
        self.tell(&[("STATUS", status)]);
    }

    fn extend(&self, grace: Duration) {
        self.tell(&[("EXTEND_TIMEOUT_USEC", &extend_usec(grace))]);
    }
}

impl<N: Fn(&[(&str, &str)]) -> io::Result<()>> Systemd<N> {
    /// `STOPPING=1`, with the time `grace` needs, in answer to a signal.
    pub(crate) fn stopping(&self, grace: Duration) {
        self.tell(&[
            ("STOPPING", "1"),
            ("EXTEND_TIMEOUT_USEC", &extend_usec(grace)),
        ]);
    }

    fn tell(&self, fields: &[(&str, &str)]) {
        if let Err(e) = (self.notify)(fields) {
            (self.on_fault)(Fault::Notify(e));
        }
    }
}

fn extend_usec(grace: Duration) -> String {
    (grace + STOP_MARGIN).as_micros().to_string()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::tests::faults;

    type Sent = Arc<Mutex<Vec<String>>>;

    type Notify = Box<dyn Fn(&[(&str, &str)]) -> io::Result<()> + Send + Sync>;

    fn recording(sent: &Sent) -> Systemd<Notify> {
        let sent = sent.clone();
        Systemd {
            notify: Box::new(move |fields| {
                let fields = fields.iter().map(|(key, value)| format!("{key}={value}"));
                sent.lock()
                    .unwrap()
                    .push(fields.collect::<Vec<_>>().join("\n"));
                Ok(())
            }),
            on_fault: Arc::new(|fault| panic!("{fault}")),
        }
    }

    #[test]
    fn a_notification_that_cannot_be_sent_is_a_fault_with_its_io_error() {
        let (on_fault, told) = faults();
        let systemd = Systemd {
            notify: |_: &[(&str, &str)]| Err(io::ErrorKind::ConnectionRefused.into()),
            on_fault,
        };
        systemd.ready(None);
        systemd.stopping(Duration::ZERO);

        let told = told.lock().unwrap();
        assert_eq!(told.len(), 2, "{told:?}");
        for fault in told.iter() {
            assert!(
                matches!(fault, Fault::Notify(e) if e.kind() == io::ErrorKind::ConnectionRefused),
                "{fault:?}"
            );
            assert_eq!(fault.to_string(), "could not notify systemd");
        }
    }

    #[test]
    fn ready_carries_its_status_in_the_same_datagram_and_status_goes_alone() {
        let sent = Sent::default();
        let systemd = recording(&sent);
        systemd.ready(Some("serving on :443"));
        systemd.status("draining");
        systemd.ready(None);
        assert_eq!(
            *sent.lock().unwrap(),
            [
                "READY=1\nSTATUS=serving on :443",
                "STATUS=draining",
                "READY=1"
            ]
        );
    }

    #[test]
    fn stopping_extends_the_timeout_by_the_grace_and_the_margin() {
        let sent = Sent::default();
        recording(&sent).stopping(Duration::from_secs(15));
        assert_eq!(
            *sent.lock().unwrap(),
            ["STOPPING=1\nEXTEND_TIMEOUT_USEC=20000000"]
        );
    }

    #[test]
    fn a_late_grace_extends_the_timeout_again_by_the_grace_and_the_margin() {
        let sent = Sent::default();
        recording(&sent).extend(Duration::from_secs(15));
        assert_eq!(*sent.lock().unwrap(), ["EXTEND_TIMEOUT_USEC=20000000"]);
    }
}
