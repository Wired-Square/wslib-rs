# Changelog

## 0.1.0

- `Config`: the URL as a `Secret`, never in `Debug` or an error, with
  `max_connections`, `acquire_timeout` and `statement_timeout`.
- `Database`: `connect` (migrating), `connect_existing` (verifying, writing
  nothing), `pool`, `begin`, `chain_version`, and `close`, which reports
  connections still checked out. `Error`, and `sqlx` re-exported.
- `Chain`: a named sqlx `Migrator`, recorded in `_<name>_migrations` and
  registered in `_migration_chains`. Every pending migration of every chain
  applies in one transaction under `pg_advisory_xact_lock`; a pending
  `-- no-transaction` migration, a modified applied one, an applied version a
  chain lacks and a registered chain the connect isn't given are refused.
- Feature `tls-ring`: TLS through rustls with ring and the system's roots,
  chosen by the URL's `sslmode`. Off by default.
