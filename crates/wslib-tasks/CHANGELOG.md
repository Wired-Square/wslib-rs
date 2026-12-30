# Changelog

## 0.3.1

- Needs tokio-util 0.7.19, as the crates it is used beside do.

## 0.3.0

- `Reconciled` has `panicked`: a `Panicked { key, message }` for each task a
  pass found ended in a panic, or that panicked as the pass stopped it. A task
  that panicked every pass read only as `restarted: 1`. A cancelled task is
  not a panic.
- `Reconciled` is `Reconciled<K>`, by the table's key, and no longer `Copy`.
- `run` also calls `report` after its final stop, if a task panicked in it.

## 0.2.0

- The crate no longer logs, and `tracing` is gone. `run` takes a fourth
  argument, `report: impl FnMut(Result<Reconciled, E>)`, called where it
  logged: with the counts of each pass that changed something, and with the
  error of each failed read, typed as `desired` gave it, which need no longer
  be `Display`.
- `TaskTable::named` is gone, as the name was only for the log lines. Use
  `TaskTable::default()`.

## 0.1.1

- Fix: a pass waits for every task it stops before it starts any. It started
  each row's replacement as soon as that row's old task ended, so two rows
  that swapped a resource could hold it at once.

## 0.1.0

- `TaskTable<K, T>`: one task per row of a desired set, keyed by `K` and
  restarted when its `T` changes or its task has ended. A row's old task ends
  before its replacement starts.
- `run` reconciles at once, on `notify`, and every 60 s otherwise, and stops
  and waits for every task when its token is cancelled; `reconcile` is one
  pass, returning `Reconciled` counts.
