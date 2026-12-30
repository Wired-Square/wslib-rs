# wslib-tasks

Long-lived tasks, one per row of a desired set (a device, a link, a feed),
kept in step with the rows: started for a new row, stopped for a departed
one, restarted when a row's value changes or its task has ended.

```rust
use wslib_tasks::TaskTable;

let links = Arc::new(TaskTable::<DeviceId, LinkConfig>::default());

tokio::spawn({
    let links = links.clone();
    async move {
        links
            .run(
                stop,
                || db.enabled_links(),
                |id, config, cancel| Some(run_link(id.clone(), config.clone(), cancel)),
                |pass| match pass {
                    Ok(done) if !done.panicked.is_empty() => {
                        tracing::error!(?done, "a device link panicked")
                    }
                    Ok(done) => tracing::info!(?done, "reconciled the device links"),
                    Err(e) => tracing::warn!(
                        error = &e as &dyn std::error::Error,
                        "could not read which device links should run"
                    ),
                },
            )
            .await
    }
});

// After a write that changes which links should run:
links.notify();
```

## What's here

- **`run(stop, desired, start, report)`** reads the whole desired set and
  reconciles against it now, on each `notify()`, and 60 s after the last pass
  when nothing notifies, for writes it wasn't told of (another process's,
  say). When `stop` fires it stops every task and waits for each. A failed
  read leaves the running tasks alone. Dropping `run` stops every task
  without waiting.
- **`report`** is called with `Ok(Reconciled)` after a pass that changed
  something, or after the final stop if a task panicked in it, and with `Err`,
  the error `desired` gave, after a failed read. The crate logs nothing, so a
  read that keeps failing, or a task that panics every pass, shows only there.
- **`notify()`** asks for a pass soon. The caller says only that something
  changed, never what.
- **`reconcile(desired, start)`** is one pass, returning `Reconciled`:
  how many tasks were started, stopped and restarted, and in `panicked` the
  key and message of each that panicked, whether found ended or while being
  stopped. All zeros is the steady state. The panic hook still prints where a
  task panicked.
- **`start`** gets the row's key, its value and a `CancellationToken`, and
  returns the task's future, or `None` for a row that can't run now, which
  is tried again next pass.
- **Every task a pass stops has ended before the pass starts any**, so two
  tasks never hold one resource, even when two rows swap it in one pass. A
  pass waits for every task it stops, so a task must end promptly once its
  token is cancelled.
