//! The durable audit record. Call [`audit!`](crate::audit!), not [`record`]; a failed
//! write is a [`Notice`] and does not fail the request, whose change usually stands.

use wslib_appliance_store::Store;
use wslib_appliance_types::AuditRecord;
use wslib_telemetry::log::{LOG_TEXT_MAX, TRUNCATED};
use wslib_telemetry::{strip_userinfo, truncate};

use crate::notice::{Notice, Notices};
use crate::state::ApplianceState;

/// Record one event under the caller's `module_path!()`: `audit!(&app, &who, "msg", "k" => v)`.
///
/// `audit!(warn: &app, &who, "msg", "k" => v)` records a refusal, at `WARN`. Its
/// row is written even if the client disconnects, and its actor, who may be
/// nobody this box knows, is stored escaped, bounded and without URL credentials.
#[macro_export]
macro_rules! audit {
    (warn: $app:expr, $who:expr, $message:expr $(, $key:expr => $value:expr)* $(,)?) => {
        $crate::__audit_refusal($app, $who, module_path!(), $message, &[$(($key, $value)),*])
    };
    ($app:expr, $who:expr, $message:expr $(, $key:expr => $value:expr)* $(,)?) => {
        $crate::__audit($app, $who, module_path!(), $message, &[$(($key, $value)),*])
    };
}

/// Who [`audit!`](crate::audit!) records as having done something.
pub trait Actor {
    fn actor(&self) -> &str;

    /// The permanent id of the account behind it, when there is one.
    fn actor_id(&self) -> Option<&str> {
        None
    }
}

/// Machinery behind [`audit!`](crate::audit!), exported only as `__audit`.
pub async fn record(
    app: &ApplianceState,
    who: &(impl Actor + ?Sized),
    target: &str,
    message: impl Into<String>,
    fields: &[(&str, &str)],
) {
    let record = row("INFO", who, target, message, fields);
    write(&app.store, &app.notices, record).await;
}

/// As [`record`], for `audit!(warn: ..)`; exported only as `__audit_refusal`.
pub async fn refusal(
    app: &ApplianceState,
    who: &(impl Actor + ?Sized),
    target: &str,
    message: impl Into<String>,
    fields: &[(&str, &str)],
) {
    let record = AuditRecord {
        actor: legible(who.actor()),
        ..row("WARN", who, target, message, fields)
    };
    let (store, notices) = (app.store.clone(), app.notices.clone());
    let written = app
        .unfinished
        .spawn(async move { write(&store, &notices, record).await });
    written.await.ok();
}

fn row(
    level: &str,
    who: &(impl Actor + ?Sized),
    target: &str,
    message: impl Into<String>,
    fields: &[(&str, &str)],
) -> AuditRecord {
    AuditRecord {
        at: wslib_appliance_store::now(),
        level: level.to_string(),
        actor: who.actor().to_string(),
        actor_id: who.actor_id().map(str::to_string),
        target: target.to_string(),
        message: message.into(),
        fields: fields
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect(),
    }
}

/// As the log ring renders a field, so a name reads the same in either.
fn legible(name: &str) -> String {
    let mut escaped = String::with_capacity(name.len());
    for c in strip_userinfo(name).chars() {
        if c.is_control() {
            escaped.extend(c.escape_default());
        } else {
            escaped.push(c);
        }
    }
    truncate(escaped, LOG_TEXT_MAX, TRUNCATED)
}

async fn write(store: &Store, notices: &Notices, record: AuditRecord) {
    if let Some(refused) = append(store, record).await {
        notices.tell(refused);
    }
}

/// Append one row; if the store refuses it, the notice returned carries the record instead.
pub(crate) async fn append(store: &Store, record: AuditRecord) -> Option<Notice> {
    let source = store.record_audit(&record).await.err()?;
    let record = Box::new(record);
    Some(Notice::AuditRowRefused { record, source })
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;
    use crate::Severity;
    use crate::probe::Probe;

    struct Named(&'static str);

    impl Actor for Named {
        fn actor(&self) -> &str {
            self.0
        }
    }

    #[tokio::test]
    async fn a_row_the_store_refused_is_told_with_who_and_what() {
        let probe = Probe::new().await;
        probe.store().close().await;
        crate::audit!(&probe.state, &Named("admin"), "reset the box", "why" => "sold").await;
        crate::audit!(warn: &probe.state, &Named("mallory"), "refused a restart").await;

        let told = probe.told.take();
        assert_eq!(told.len(), 2, "{told:?}");
        for (notice, who, what) in [
            (&told[0], "admin", "reset the box"),
            (&told[1], "mallory", "refused a restart"),
        ] {
            let Notice::AuditRowRefused { record, .. } = notice else {
                panic!("{notice:?}");
            };
            assert_eq!((&*record.actor, &*record.message), (who, what));
            let said = notice.to_string();
            assert!(said.contains(who) && said.contains(what), "{said}");
            assert_eq!(notice.severity(), Severity::Error);
            let source = notice.source().expect("a cause");
            assert!(source.is::<wslib_appliance_store::StoreError>());
        }
    }
}
