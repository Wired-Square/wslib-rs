# Changelog

## 0.6.1

- On wslib-appliance-core 0.5.1.

## 0.6.0

- On wslib-appliance-core 0.5.0. The crate logs nothing. A stored schedule or
  backup state that will not parse, the cause of a backup route's 500, a
  reserved setting that a bundle carried and the restore left out, and a
  restored schedule that could not be checked reach the app as a `Notice`.
- **Breaking:** `run_schedule` takes a last argument, called with a
  `ScheduleEvent` for each scheduled backup taken or failed, each rotation or
  failure to rotate, a change made to the backups' directory's mode, and a
  check of the schedule that failed. `Display` says what happened, `source()`
  is the typed cause and `severity()` how serious it is; a failed backup's is
  a `ScheduleError`. The function in the docs of wslib-appliance-core's
  `Notice` logs one. What the schedule's screen shows is as before.

## 0.5.0

- On wslib-appliance-core 0.4.0.

## 0.4.0

- Two lines that came from the target `wslib_db_sqlite` move, since that crate
  no longer logs: a reserved key that a bundle carried and the restore did not
  apply comes from `wslib_appliance_backup`, and a stored schedule or backup
  state that would not parse, and reads as its default, from
  `wslib_appliance_core`.
- On wslib-appliance-core 0.3.0, wslib-appliance-store 0.3 and
  wslib-appliance-types 0.2.

## 0.3.4

- A proxied restore made while a capture or restore runs is refused before
  its bundle is opened, so it no longer waits out a key derivation, holding
  the derivation permit, to be refused. A bundle that would not open is now
  refused as busy (409) rather than as unopenable while one runs.

## 0.3.3

- On wslib-appliance-core 0.2.3.

## 0.3.2

- On wslib-appliance-core 0.2.2.

## 0.3.1

- On wslib-appliance-core 0.2.1.

## 0.3.0

- Pins `wslib-appliance-core` at 0.2.0. On wslib-appliance-store 0.2 and
  wslib-file-atomic 0.2.
- `BackupError::KdfParameters` and `BackupError::Derive` hold the KDF's
  error as `source` where `Malformed` and `Passphrase` carried its text;
  both keep this crate's own sentences.
- `BackupError::Failed` holds the error behind a fault on the write path as
  `source`, `Unwritten` the `io::Error` of a sealed bundle that could not be
  written to its path, and `Panicked` and `Cancelled` its blocking work;
  `Internal` keeps this crate's own sentences.
- `BackupError::Store` says only that the store failed, and gives the
  `StoreError` through `source()`.
- A refusal's body, a restore report's sentence about the serving pair or
  the outbound trust, and a scheduled backup's failure write each cause of
  the error behind them; an unfinished pair's cause is redacted and bounded
  as the journal's is. A scheduled write that panicked or was cancelled says
  which, without tokio's text, and so does the journal line of a deletion,
  a restore, or a seal or open on the blocking pool that did.
- Log lines record an error as an error, so a subscriber writes its causes
  too, where they wrote its top layer alone.

## 0.2.4

- Pins `wslib-appliance-core` at 0.1.6.

## 0.2.3

- Pins `wslib-appliance-core` at 0.1.5.

## 0.2.2

- `POST /api/onboarding/inspect`: a box with no accounts inspects a bundle
  under the first-run restore's gate and ceiling, and is warned when that
  restore would refuse it for want of an administrator. It writes nothing.
- `Sections::refuses_first_run(from)`, `None` by default: a sentence that
  refuses the first-run restore before anything is written, and warns at the
  first-run inspect.
- `Bundle::carries_enabled_host_admin`, for a product's own first-run refusal.

## 0.2.1

- Pins `wslib-appliance-core` at 0.1.4.

## 0.2.0

- Breaking: `Sections::restore` takes `chosen: &Chosen`, was the chosen
  section names; an implementer reads `chosen.app` where it read `chosen`,
  and may honour `chosen.items` through `Chosen::restores_item`.
- `Sections::items(from)`: the items within each section a restore may
  choose among, empty by default. Inspect, at both routes and the console's
  hook, reports them for the sections the bundle carries and `names` answers.
- A restore hands `restore` the chosen items of the sections it applies.
  Every restore route, first-run and the console's hook included, refuses an
  item outside a chosen section, more than 512 items, an item not named as an
  app is, or one its section does not list; the session and local routes
  refuse the first three before the proof.
- Raises `wslib-appliance-types` to 0.1.7.

## 0.1.3

- Pins `wslib-appliance-core` 0.1.3.

## 0.1.2

- Pins `wslib-appliance-core` 0.1.2.

## 0.1.1

- Pins `wslib-appliance-core` 0.1.1.
- The derived key, argon2's memory, and the plaintext and compressed
  buffers this crate allocates, every one they outgrow included, are wiped
  when dropped. State inside the compression library, and the strings of an
  opened snapshot, are not. `zeroize` (>= 1.8.1) is now a dependency.

## 0.1.0

Moved from `appliance-backup` 0.17.1 in wslib-appliance-rs; what differs:

- The bundle format, its `appliance-backup` tag and the console's
  `appliance-app-sections` are unchanged: a file either version wrote opens
  in the other.
- Audit rows and log lines carry the `wslib_appliance_backup` target (was
  `appliance_backup`). The line a scheduled write logs when it puts the
  backups directory back at `0700` is this crate's (was `appliance_core`'s).
- A take's or download's filename is escaped as an RFC 9110 quoted string
  by `wslib-http-scaffold`'s `attachment`, where 0.17.1 sent a `\` or `"` in
  the product's name as it was.
- `ApplianceState`, `Mount` and the other `wslib-appliance-core` items in
  this crate's signatures carry that crate's changes; see its changelog.
