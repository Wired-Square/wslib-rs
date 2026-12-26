# wslib-db-postgres

One Postgres database for an app: a pool from a URL kept secret, every
connection with a statement timeout, and migration chains applied together
in one transaction under an advisory lock.

```rust
use wslib_db_postgres::{Chain, Config, Database};
use wslib_secret::Secret;

static APP: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

let config = Config::new(Secret::from_env("DATABASE_URL")?.expect("DATABASE_URL"))
    .max_connections(20);
let db = Database::connect(&config, &[Chain::new("app", &APP)]).await?;
let mut tx = db.begin().await?;
sqlx::query("INSERT INTO widgets (name) VALUES ($1)").bind(name).execute(&mut *tx).await?;
tx.commit().await?;

// In a process beside the service, which must not migrate:
let db = Database::connect_existing(&config, &[Chain::new("app", &APP)]).await?;
db.close().await?;
```

Queries use sqlx's runtime API (`sqlx::query`), never the `query!` macros.
The crate re-exports `sqlx`, but `sqlx::migrate!` needs `sqlx` in the app's
own manifest, pinned to the same version as this crate's and with `macros`:

```toml
sqlx = { version = "0.8.5", default-features = false, features = ["macros", "migrate", "postgres"] }
```

There is no helper for a unique violation; sqlx's own API tells it:
`e.as_database_error().is_some_and(|e| e.is_unique_violation())`.

## Connecting

- `Config::new(url)` takes a libpq-style URL as a `wslib_secret::Secret`.
  Neither `Config`'s `Debug` nor any `Error` carries it; a URL that does not
  parse, or whose scheme is not `postgres` or `postgresql`, is `Url`.
- The first connection is made directly, within the acquire timeout, and does
  the migrations or their check. A failure to make it is `Connect`, with
  sqlx's error as its source at once: a refused connection is an I/O
  `ConnectionRefused`, a wrong password carries SQLSTATE `28P01`, and the
  timeout is an I/O `TimedOut`. The pool opens its own connections as they
  are needed.
- A unix socket with peer auth is
  `postgres:///app?host=/var/run/postgresql&user=app`. sqlx refuses libpq's
  `postgres://app@/app?host=…` as `Url`.
- Ten connections, a ten-second acquire timeout and a thirty-second
  `statement_timeout` on every connection, unless `max_connections`,
  `acquire_timeout` or `statement_timeout` say otherwise
  (`statement_timeout(None)` leaves the server's own).
- `connect` applies every pending migration. `connect_existing` writes
  nothing: a chain not fully applied is `SchemaBehind`, an applied migration
  a chain lacks or has modified is `Migrate`, and a registered chain not
  given is `UnknownChain`.
- `begin` is a transaction at Postgres's default isolation, read committed.
- `close` refuses new queries and waits up to five seconds for checked-out
  connections; one still out is `StillCheckedOut`, and closes when it is
  returned.
- `chain_version(name)` is the newest version of a chain, for stamping a
  backup.

## TLS

The default build has no TLS. The URL's `sslmode` chooses the mode, and
`prefer`, sqlx's default, connects in plain text; `require`, `verify-ca` and
`verify-full` fail with `Error::Connect(sqlx::Error::Tls(_))`, "TLS upgrade
required by connect options but SQLx was built without TLS support enabled".

| Feature    | What it turns on                                              |
| ---------- | ------------------------------------------------------------- |
| `tls-ring` | rustls with ring, verifying against the system's root store   |

`sslrootcert` in the URL adds a private CA. A certificate that fails to
verify is `Error::Connect(sqlx::Error::Io(_))`, of kind `InvalidData`, wrapping
rustls's error. sqlx 0.8 builds rustls with its own ring provider, not the
process default.

There is no aws-lc-rs feature: sqlx 0.8's aws-lc-rs build verifies against
the roots it bundles, not the system's. Nor is there a native-tls one. A TLS
feature the app turns on in its own `sqlx` reaches this crate too.

## Migration chains

A `Chain` is a name (`[a-z][a-z0-9_]*`, at most 51 characters so its table's
name fits Postgres's 63) and an sqlx `Migrator`, recorded in its own table
`_<name>_migrations` (`version`, `description`, `checksum` as `bytea`,
`installed_on`) and registered in `_migration_chains` (`name`,
`created_on`) when that table is made. Versions are each chain's own. A chain
named `sqlx`, whose table would be `_sqlx_migrations`, is `ReservedChain`.
The tables are made in the connection's `current_schema()`.

- Every pending migration of every chain applies in **one transaction**, in
  the order the chains are given: a failure anywhere leaves the database as
  it was. A pending migration marked `-- no-transaction` is refused.
- The transaction first takes `pg_advisory_xact_lock`, keyed on the schema,
  so instances starting together apply each migration once, and one that
  crashes holds nothing. It runs with no statement timeout.
- A modified applied migration is refused, and so is an applied version its
  chain no longer has, naming the chain and version. A registered chain the
  connect isn't given is `UnknownChain`, from `connect` and
  `connect_existing` alike.
- `connect_existing` checks by the same rules in one read-only, repeatable
  read snapshot.

`_<name>_migrations` and `_migration_chains` are the crate's; an app's
migrations leave them alone.
