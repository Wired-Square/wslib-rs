# Changelog

## 0.4.1

- A task cancelled while it waits for `open_in_memory`'s connection no longer
  loses the database, which left later queries failing with `no such table`.

## 0.4.0

The crate no longer logs, and `tracing` is gone. What it warned of is returned,
and an app that wants the line writes it:

- `Database::unrestricted` lists each file an open could not restrict to its
  owner, with the error ("could not restrict the database to its owner").
- `Database::close` returns how many connections were still open ("closing the
  database with connections open").
- `Settings::replace_exportable` returns the reserved keys it skipped ("an
  import carried a key in a reserved namespace"). They are uncut, where the
  log line stopped at 64 characters.
- `Settings::setting_doc` and `local_doc` return a `Document`: the `value`, and
  in `unparseable` the error of a stored document that would not parse ("a
  stored document will not parse; using its default").

## 0.3.0

- `Error::Unreadable` holds the error that made the value unreadable as
  `source`, in place of its text in `because`, and `Error::unreadable` takes
  that error.
- `Error`'s messages no longer repeat their cause: `Db`, `Migrate` and
  `Serialise` give theirs through `source()` only.
- On wslib-file-atomic 0.2.
- Log lines record an error as an error, so a subscriber writes its causes
  too, where they wrote its top layer alone.

## 0.2.4

- A file database's pool closes a connection returned mid-transaction or
  with `query_only` on, rather than hand it out again, and closes idle ones
  after ten minutes and every one after an hour.

- `Tuning::own_writer` gives `begin` a connection of its own,
  `Database::writer`, so writers queue for it in turn and readers holding the
  pool can't keep one out; without it `writer` is the pool.
  `Tuning::wal_limit_kib` sets `journal_size_limit`.

- `Chain::stamps_user_version(offset)` sets `user_version` to the chain's
  version plus `offset` in the transaction that applies it.

## 0.2.3

- `Database::open_with` and `open_existing_with` take a `Tuning`, which sets
  `cache_size` (in KiB) and `temp_store = MEMORY` on every connection.

## 0.2.2

- `Database::open`, `open_existing` and `open_in_memory` return `Send`
  futures, so they can be spawned or boxed.

## 0.2.1

- Migrations run with foreign keys off, so a rebuild of a referenced table
  commits, and a reference one leaves dangling fails that migration.

## 0.2.0

- While a chain is mirrored, every open adopts the `_sqlx_migrations` rows
  an older build wrote after a rollback, and refuses one no mirrored chain
  has (`Unclaimed`); `open_existing` agrees. `Collision::other` is now a
  `String`.
- A reference a migration leaves dangling fails that migration
  (`ExecuteMigration`, a foreign-key violation), not the commit.
- Breaking: chain tables are `_<name>_migrations`, under the reserved
  prefix. A chain whose table would be the crate's own is `ReservedChain`.
- A test pins the file, `-wal` and `-shm` as owner-only on every platform,
  Windows included.

## 0.1.0

- `Database`: `open` (creating, migrating), `open_existing` (neither, and
  refusing a database behind or ahead of a chain), `open_in_memory`, `begin`
  (`BEGIN IMMEDIATE`, foreign keys checked at the commit), `close`, `pool`
  and `chain_version`. On open, WAL is entered on a connection of its own,
  synchronous is `NORMAL`, foreign keys are on, the busy timeout is five
  seconds, and the file, `-wal` and `-shm` are restricted to their owner.
- `Error`, and `stamp`: `format`, `now`, `parse` and `from_row`, fixed-width
  RFC 3339 in UTC that sorts as text. `sqlx` is re-exported.
- `Chain`: a named sqlx `Migrator`, recorded in `<name>_migrations` and
  registered in `_migration_chains`. Every pending migration of every chain
  applies in one transaction; a pending `-- no-transaction` migration, a
  modified applied one, an applied version a chain lacks and a registered
  chain the open isn't given are refused.
- `Chain::mirrored` also records a chain in `_sqlx_migrations`, so an older
  build on sqlx's runner runs on a schema it knows and refuses a newer one;
  a version that would collide there refuses the open.
- A database from sqlx's own runner is imported from `_sqlx_migrations`
  once, in the same transaction, row by row to the chain that has the
  version, and its chains are mirrored. Until then `open_existing` verifies
  against `_sqlx_migrations` without writing.
- `Error::unreadable` builds `Unreadable` for a wrapper's own rows.
- `Settings`: a key/value table the app creates, with secrets
  (`secret.`, through `wslib-secret`) and local state (`local.`, or a prefix
  of the app's) refused by the plain calls, never exported and never
  replaced by `replace_exportable`. Documents as JSON, `init_secret`,
  `secret_names`, the `_in` calls on a transaction, and `changed`/`replaced`.
