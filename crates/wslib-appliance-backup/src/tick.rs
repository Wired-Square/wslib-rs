//! The scheduled backup: a quarter-hourly check, a sealed file, and a record.
//!
//! The schedule is read at every check, so an edit takes effect at the next. A
//! failure is recorded and reported, never fatal.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use chrono::{DateTime, Utc};
use wslib_appliance_core::backend;
use wslib_appliance_core::{Actor, ApiError, ApplianceState, CancellationToken, Severity, audit};
use wslib_appliance_store::StoreError;
use wslib_appliance_types::backup::BackupSchedule;

use crate::routes::{
    Engine, HostHalf, PASSPHRASE_SECRET, STATE_KEY, stored_schedule, stored_state,
};
use crate::{BackupError, Sections, schedule};

/// What a backup schedule reports; it goes on after each.
///
/// `Display` says what happened and `source()` is why, raw, to render as
/// [`Notice`](wslib_appliance_core::Notice) says.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ScheduleEvent {
    #[error("took the scheduled backup {file}")]
    Taken { file: String },

    /// The schedule's view shows why too, and the next is a whole interval away.
    #[error("the scheduled backup failed")]
    Failed(#[source] ScheduleError),

    #[error("rotated older backups out: {files:?}")]
    Rotated { files: Vec<String> },

    /// The new backup is written all the same.
    #[error("could not rotate older backups out")]
    NotRotated(#[source] io::Error),

    /// The backups' directory was not at the mode the appliance keeps it at.
    #[error("changed the mode of {} from {was:o} to {now:o}", dir.display())]
    DirectoryModeChanged { dir: PathBuf, was: u32, now: u32 },

    /// The check is made again in a quarter of an hour.
    #[error("could not read the backup schedule or record its run")]
    CheckFailed(#[source] StoreError),
}

impl ScheduleEvent {
    pub fn severity(&self) -> Severity {
        match self {
            Self::Taken { .. } | Self::Rotated { .. } | Self::DirectoryModeChanged { .. } => {
                Severity::Info
            }
            _ => Severity::Warning,
        }
    }
}

/// Why a scheduled backup was not taken.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ScheduleError {
    #[error("could not read the schedule's passphrase")]
    PassphraseUnread(#[source] StoreError),

    #[error("no passphrase is set, so there is nothing to seal a backup with")]
    NoPassphrase,

    #[error("could not seal the backup")]
    Unsealed(#[source] ApiError),

    #[error("a factory reset happened while it was being sealed, so it was not written")]
    Reset,

    #[error("could not make the directory {}", dir.display())]
    NoDirectory { dir: PathBuf, source: io::Error },

    #[error("could not write {file}")]
    Unwritten { file: String, source: io::Error },

    /// [`BackupError::Panicked`] or [`BackupError::Cancelled`].
    #[error("the write did not finish")]
    Unfinished(#[source] BackupError),
}

impl ScheduleError {
    /// The prose the schedule's view shows, causes included.
    pub(crate) fn said(&self) -> String {
        match self {
            Self::PassphraseUnread(e) => backend::chain(e),
            Self::Unsealed(e) => e.to_string(),
            Self::NoDirectory { dir, source } => format!("{}: {source}", dir.display()),
            Self::Unwritten { file, source } => format!("{file}: {source}"),
            Self::Unfinished(e) => backend::chain(e),
            Self::NoPassphrase | Self::Reset => self.to_string(),
        }
    }
}

struct Scheduler;

impl Actor for Scheduler {
    fn actor(&self) -> &str {
        "the backup schedule"
    }
}

impl<S, H> Engine<S, H> {
    /// Delete every backup this daemon wrote, for the factory reset: on an
    /// appliance they hold every hash the box had. A scheduled write sealed
    /// before it is not written after. Blocking.
    pub fn erase(&self) -> std::io::Result<()> {
        let mut erasures = self.dir_lock.lock().unwrap_or_else(|e| e.into_inner());
        schedule::rotate(&self.dir, &self.name, 0)?;
        *erasures += 1;
        Ok(())
    }

    /// Blocking.
    pub(crate) fn remove(&self, file: &str) -> std::io::Result<bool> {
        let _writing = self.dir_lock.lock().unwrap_or_else(|e| e.into_inner());
        schedule::remove(&self.dir, &self.name, file)
    }

    pub(crate) fn schedule_runs(&self) -> bool {
        self.schedule_runs.load(Ordering::Relaxed)
    }

    fn erasures(&self) -> u64 {
        *self.dir_lock.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl<S: Sections, H: HostHalf> Engine<S, H> {
    /// Take a scheduled backup whenever one is due, until `stop` fires; until
    /// it has started, the schedule stays off. `report` is called between its
    /// own steps, so it must not block.
    pub async fn run_schedule(
        self,
        app: ApplianceState,
        stop: CancellationToken,
        mut report: impl FnMut(ScheduleEvent) + Send + 'static,
    ) {
        self.schedule_runs.store(true, Ordering::Relaxed);
        // A period first, for a clock that boots behind to be set.
        let first = tokio::time::Instant::now() + schedule::CHECK_EVERY;
        let mut ticks = tokio::time::interval_at(first, schedule::CHECK_EVERY);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        while stop.run_until_cancelled(ticks.tick()).await.is_some() {
            if let Err(e) = self.check(&app, &mut report).await {
                report(ScheduleEvent::CheckFailed(e));
            }
        }
    }

    /// Run if due. The last run is stamped whether it worked or not, so a full
    /// disk is not retried at every check.
    pub(crate) async fn check(
        &self,
        app: &ApplianceState,
        report: &mut (impl FnMut(ScheduleEvent) + Send),
    ) -> Result<(), StoreError> {
        let wanted = stored_schedule(app).await?;
        let mut record = stored_state(app).await?;
        let now = wslib_appliance_store::now();
        if !schedule::due(&wanted, &record, now) {
            return Ok(());
        }

        match self.take_scheduled(app, &wanted, now, report).await {
            Ok(file) => {
                audit!(app, &Scheduler, "took a scheduled backup", "file" => &file).await;
                record.file = Some(file.clone());
                record.error = None;
                report(ScheduleEvent::Taken { file });
            }
            Err(why) => {
                record.error = Some(why.said());
                report(ScheduleEvent::Failed(why));
            }
        }
        record.last_run_at = Some(now);
        app.store.set_box_state_doc(STATE_KEY, &record).await
    }

    pub(crate) async fn take_scheduled(
        &self,
        app: &ApplianceState,
        wanted: &BackupSchedule,
        now: DateTime<Utc>,
        report: &mut (impl FnMut(ScheduleEvent) + Send),
    ) -> Result<String, ScheduleError> {
        let passphrase = app
            .store
            .secret(PASSPHRASE_SECRET)
            .await
            .map_err(ScheduleError::PassphraseUnread)?
            .ok_or(ScheduleError::NoPassphrase)?;
        let erasures_before = self.erasures();
        let sealed = self
            .seal(app, &passphrase, BTreeSet::new())
            .await
            .map_err(ScheduleError::Unsealed)?;

        let file = schedule::file_name(&self.name, now);
        let (this, keep, name) = (self.clone(), wanted.keep, file.clone());
        let (events, written) = tokio::task::spawn_blocking(move || {
            let mut events = Vec::new();
            let written =
                this.write_scheduled(erasures_before, keep, &name, sealed.as_bytes(), &mut events);
            (events, written)
        })
        .await
        .map_err(|e| ScheduleError::Unfinished(BackupError::unjoined(e)))?;
        events.into_iter().for_each(report);
        written.map(|()| file)
    }

    /// Blocking.
    fn write_scheduled(
        &self,
        erasures_before: u64,
        keep: u32,
        file: &str,
        sealed: &[u8],
        events: &mut Vec<ScheduleEvent>,
    ) -> Result<(), ScheduleError> {
        let erasures = self.dir_lock.lock().unwrap_or_else(|e| e.into_inner());
        if *erasures != erasures_before {
            return Err(ScheduleError::Reset);
        }
        let dir = &self.dir;
        std::fs::create_dir_all(dir).map_err(|source| ScheduleError::NoDirectory {
            dir: dir.to_path_buf(),
            source,
        })?;
        // To one fewer before the write, so the new file, which sorts oldest
        // on a clock that is behind, is never the one rotation removes.
        match schedule::rotate(dir, &self.name, keep.saturating_sub(1)) {
            Ok(files) if !files.is_empty() => events.push(ScheduleEvent::Rotated { files }),
            Ok(_) => {}
            Err(e) => events.push(ScheduleEvent::NotRotated(e)),
        }
        write_into(dir, file, sealed, events).map_err(|source| ScheduleError::Unwritten {
            file: file.to_string(),
            source,
        })
    }
}

/// Write `bytes` as `dir/file`, `0600` in a `0700` directory, whole or not at
/// all.
fn write_into(
    dir: &Path,
    file: &str,
    bytes: &[u8],
    events: &mut Vec<ScheduleEvent>,
) -> io::Result<()> {
    let now = 0o700;
    if let Some(was) = wslib_file_atomic::keep_mode(dir, now)? {
        let dir = dir.to_path_buf();
        events.push(ScheduleEvent::DirectoryModeChanged { dir, was, now });
    }
    wslib_file_atomic::replace_private(&dir.join(file), bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stored as the schedule's error and shown to an administrator as it is.
    #[test]
    fn the_schedules_view_is_told_each_failure_with_its_cause() {
        let full = || io::Error::other("disk full");
        for (failure, said) in [
            (
                ScheduleError::NoPassphrase,
                "no passphrase is set, so there is nothing to seal a backup with",
            ),
            (
                ScheduleError::Reset,
                "a factory reset happened while it was being sealed, so it was not written",
            ),
            (
                ScheduleError::NoDirectory {
                    dir: "/srv/backups".into(),
                    source: full(),
                },
                "/srv/backups: disk full",
            ),
            (
                ScheduleError::Unwritten {
                    file: "box.json".into(),
                    source: full(),
                },
                "box.json: disk full",
            ),
            (
                ScheduleError::Unfinished(BackupError::Panicked),
                "work on the backup panicked",
            ),
        ] {
            assert_eq!(failure.said(), said);
        }
    }
}
