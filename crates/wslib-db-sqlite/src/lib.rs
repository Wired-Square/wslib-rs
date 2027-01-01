//! One SQLite database for an app, opened the way it should be.
//!
//! Every query is written with sqlx's runtime API (`sqlx::query`), never the
//! `query!` macros, which need a live database or a checked-in cache to compile.
//!
//! What [`Database::open`] does that a plain `connect` does not:
//!
//! - **WAL is entered once, on a connection of its own**, because it takes an
//!   exclusive lock that `busy_timeout` cannot wait on.
//! - **The file is restricted to its owner on every open**, because SQLite
//!   creates it world-readable and a service manager only restricts a directory
//!   it created itself.
//! - **Every pending migration of every [`Chain`] applies in one transaction.**
//!   See [`migrate`].
//! - **Write transactions take the write lock up front, and check foreign keys
//!   at the commit.** See [`Database::begin`].
//!
//! Every instant is stored through [`stamp`], whose fixed width lets SQLite
//! order and compare the columns as text.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use sqlx::migrate::MigrateError;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use sqlx::{Connection, Sqlite, SqliteConnection, Transaction};

pub mod migrate;
pub mod settings;
pub mod stamp;

pub use migrate::Chain;
pub use settings::{Document, Settings};

/// The whole of sqlx, so an app's own queries need no sqlx of their own.
///
/// **It cannot serve `migrate!`, and no re-export could.** That macro emits
/// `::sqlx::migrate::Migrator { … }`, and a leading `::` resolves only against
/// the extern prelude, where a `use` puts nothing. So an app declares `sqlx` in
/// its own manifest for that one call and **pins the same version this crate
/// does**: the guarantee is the pin, not the re-export.
pub use sqlx;

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const MAX_LIFETIME: Duration = Duration::from_secs(60 * 60);

/// Why a database operation could not be completed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("database query failed")]
    Db(#[from] sqlx::Error),

    /// A migration of `chain` failed, an applied one was modified
    /// (`VersionMismatch`), or one applied is not in the chain (`VersionMissing`).
    #[error("migration chain {chain} failed")]
    Migrate {
        chain: String,
        #[source]
        source: MigrateError,
    },

    /// [`Database::open_existing`] found no file.
    #[error("no database at {0}")]
    NoDatabase(PathBuf),

    /// [`Database::open_existing`] found `chain` not fully applied.
    #[error("the database is behind chain {chain}: migration {version} is not applied")]
    SchemaBehind { chain: String, version: i64 },

    /// A stored value this build cannot read.
    #[error("unreadable {what} in {table}")]
    Unreadable {
        table: &'static str,
        what: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// A chain or table name that is not `[a-z][a-z0-9_]*`.
    #[error("{0:?} is not a plain lower-case name: a letter, then letters, digits or _")]
    InvalidName(String),

    /// A chain whose table would be `_sqlx_migrations` or `_migration_chains`.
    #[error("{0:?} cannot name a chain: its table would be one this crate keeps for itself")]
    ReservedChain(String),

    #[error("two chains are named {0:?}")]
    DuplicateChain(String),

    /// A pending migration marked `-- no-transaction`.
    #[error(
        "migration {version} of chain {chain} is marked no-transaction, and every pending \
         migration applies in one transaction"
    )]
    NoTransaction { chain: String, version: i64 },

    /// A `_sqlx_migrations` row that no mirrored chain has, as sqlx's runner
    /// refuses an applied version it lacks.
    #[error("_sqlx_migrations has migration {version}, which no chain has")]
    Unclaimed { version: i64 },

    /// A `_sqlx_migrations` row that two mirrored chains have.
    #[error("_sqlx_migrations has migration {version}, which chains {chain} and {other} both have")]
    Ambiguous {
        version: i64,
        chain: String,
        other: String,
    },

    /// A migration of a mirrored chain whose version mirrored chain `other` has
    /// applied or is about to apply, in the one version space of `_sqlx_migrations`.
    #[error(
        "migration {version} of chain {chain} cannot be recorded in _sqlx_migrations: chain \
         {other} has that version there too"
    )]
    Collision {
        version: i64,
        chain: String,
        other: String,
    },

    /// A chain registered in the database that the open was not given.
    #[error("the database has migration chain {0:?}, which this build does not")]
    UnknownChain(String),

    /// A chain passed [`Chain::mirrored`] that is registered as not mirrored.
    #[error(
        "migration chain {0:?} asks to be mirrored, but it was registered without; mirroring \
         can only be chosen when the chain is first created"
    )]
    MirroredTooLate(String),

    /// A settings key in the secret or local namespace, handed to a plain setting call.
    #[error(
        "the settings key {0:?} is in the reserved secret or local namespace: use the \
         secret or local accessors, by the name without its prefix"
    )]
    Reserved(String),

    /// A local prefix that is empty, does not end in `.`, or overlaps `secret.`.
    #[error("{0:?} cannot be the local prefix: it ends in '.' and does not overlap \"secret.\"")]
    LocalPrefix(String),

    #[error("the document for {key} will not serialise")]
    Serialise {
        key: String,
        #[source]
        source: serde_json::Error,
    },
}

impl Error {
    /// [`Error::Unreadable`], for a wrapper reading its own rows.
    pub fn unreadable(
        table: &'static str,
        what: &'static str,
        because: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Unreadable {
            table,
            what,
            source: Box::new(because),
        }
    }
}

/// A database file an open could not restrict to its owner, so other accounts
/// may be able to read it.
#[derive(Debug, thiserror::Error)]
#[error("could not restrict {} to its owner", path.display())]
#[non_exhaustive]
pub struct Unrestricted {
    pub path: PathBuf,
    pub source: std::io::Error,
}

/// An app's database: a pool, and the migration chains it was opened with.
#[derive(Debug, Clone)]
pub struct Database {
    pool: SqlitePool,
    writer: SqlitePool,
    chain_versions: Arc<BTreeMap<String, i64>>,
    unrestricted: Arc<[Unrestricted]>,
}

/// Settings an app may add to the crate's own, for [`Database::open_with`]
/// and [`Database::open_existing_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tuning {
    cache_kib: Option<u32>,
    temp_store_in_memory: bool,
    wal_limit_kib: Option<u32>,
    own_writer: bool,
}

impl Tuning {
    /// Each connection's page cache, in KiB, rather than SQLite's default.
    pub fn cache_kib(self, kib: u32) -> Self {
        Self {
            cache_kib: Some(kib),
            ..self
        }
    }

    /// Keep each connection's temporary tables and indices in memory.
    pub fn temp_store_in_memory(self) -> Self {
        Self {
            temp_store_in_memory: true,
            ..self
        }
    }

    /// Truncate the `-wal` back to `kib` KiB whenever SQLite restarts it,
    /// rather than leave it at its largest.
    pub fn wal_limit_kib(self, kib: u32) -> Self {
        Self {
            wal_limit_kib: Some(kib),
            ..self
        }
    }

    /// Give [`Database::begin`] a connection of its own, beside the pool's five,
    /// so writers queue for it in turn and readers holding the pool can't keep
    /// one out.
    ///
    /// The writer goes back to its pool on the runtime that dropped it, so a
    /// current-thread runtime that blocks after a write strands it.
    pub fn own_writer(self) -> Self {
        Self {
            own_writer: true,
            ..self
        }
    }

    fn apply(self, mut opts: SqliteConnectOptions) -> SqliteConnectOptions {
        if let Some(kib) = self.cache_kib {
            // A negative cache_size is in KiB; a positive one is in pages.
            opts = opts.pragma("cache_size", format!("-{kib}"));
        }
        if self.temp_store_in_memory {
            opts = opts.pragma("temp_store", "MEMORY");
        }
        if let Some(kib) = self.wal_limit_kib {
            opts = opts.pragma("journal_size_limit", (u64::from(kib) * 1024).to_string());
        }
        opts
    }
}

#[derive(Debug, Clone, Copy)]
enum Schema {
    Migrate,
    Verify,
}

impl Database {
    /// Open (creating if absent), apply every pending migration of `chains`,
    /// and restrict the file to its owner.
    ///
    /// A file that can't be restricted does not fail the open: it is in
    /// [`unrestricted`](Self::unrestricted).
    pub async fn open(path: impl AsRef<Path>, chains: &[Chain]) -> Result<Self, Error> {
        Self::open_with(path, chains, Tuning::default()).await
    }

    /// [`open`](Self::open), with `tuning` applied to every connection.
    pub async fn open_with(
        path: impl AsRef<Path>,
        chains: &[Chain],
        tuning: Tuning,
    ) -> Result<Self, Error> {
        Self::open_at(path.as_ref(), chains, Schema::Migrate, tuning).await
    }

    /// [`open`](Self::open) for a process beside the one that owns the
    /// database, which neither creates it nor migrates it.
    ///
    /// No file is [`Error::NoDatabase`]. A chain not fully applied is
    /// [`Error::SchemaBehind`]; an applied migration a chain lacks or has
    /// modified is [`Error::Migrate`]; a registered chain not given is
    /// [`Error::UnknownChain`]. Run it as the owner's account: the file is
    /// restricted to its owner.
    pub async fn open_existing(path: impl AsRef<Path>, chains: &[Chain]) -> Result<Self, Error> {
        Self::open_existing_with(path, chains, Tuning::default()).await
    }

    /// [`open_existing`](Self::open_existing), with `tuning` applied to every connection.
    pub async fn open_existing_with(
        path: impl AsRef<Path>,
        chains: &[Chain],
        tuning: Tuning,
    ) -> Result<Self, Error> {
        let path = path.as_ref();
        if !path.try_exists().map_err(sqlx::Error::Io)? {
            return Err(Error::NoDatabase(path.to_path_buf()));
        }
        Self::open_at(path, chains, Schema::Verify, tuning).await
    }

    /// An in-memory database with `chains` applied, for tests.
    ///
    /// **One connection, not a pool**: each connection to `sqlite::memory:` is
    /// its own empty database, and closing it loses it, so idle timeout and
    /// lifetime are off. A query on [`Database::pool`] while a
    /// [`Database::begin`] is held waits for the transaction to end, and fails
    /// with `PoolTimedOut` after 30 seconds; it always does in the same task.
    pub async fn open_in_memory(chains: &[Chain]) -> Result<Self, Error> {
        migrate::check_names(chains)?;
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")
            .expect("a literal in-memory URL parses")
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            // An acquire cancelled during the test drops the connection, and the database with it.
            .test_before_acquire(false)
            .connect_with(opts)
            .await?;
        Self::pooled(pool.clone(), pool, chains, Schema::Migrate).await
    }

    async fn open_at(
        path: &Path,
        chains: &[Chain],
        schema: Schema,
        tuning: Tuning,
    ) -> Result<Self, Error> {
        migrate::check_names(chains)?;
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(matches!(schema, Schema::Migrate))
            // WAL's documented pairing: NORMAL cannot corrupt the database, it
            // risks only the latest commit on power loss, and FULL fsyncs every one.
            .synchronous(sqlx::sqlite::SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(BUSY_TIMEOUT);
        let opts = tuning.apply(opts);

        enter_wal(&opts).await?;
        restrict_to_owner(path);
        let pool = file_pool(5).connect_with(opts.clone()).await?;
        let writer = if tuning.own_writer {
            file_pool(1).connect_with(opts).await?
        } else {
            pool.clone()
        };
        let mut db = Self::pooled(pool, writer, chains, schema).await?;
        db.unrestricted = restrict_to_owner(path).into();
        Ok(db)
    }

    async fn pooled(
        pool: SqlitePool,
        writer: SqlitePool,
        chains: &[Chain],
        schema: Schema,
    ) -> Result<Self, Error> {
        let ready = match schema {
            Schema::Migrate => migrate::apply(&pool, chains).await,
            Schema::Verify => migrate::verify(&pool, chains).await,
        };
        if let Err(e) = ready {
            close_once_returned(&pool).await;
            if !writer.is_closed() {
                close_once_returned(&writer).await;
            }
            return Err(e);
        }
        let chain_versions = chains
            .iter()
            .filter_map(|chain| Some((chain.name().to_string(), chain.version()?)))
            .collect();
        Ok(Self {
            pool,
            writer,
            chain_versions: Arc::new(chain_versions),
            unrestricted: Arc::default(),
        })
    }

    /// The files the open could not restrict to their owner; empty when it
    /// restricted them all.
    pub fn unrestricted(&self) -> &[Unrestricted] {
        &self.unrestricted
    }

    /// The newest version in the chain named `name`, as opened; `None` for a
    /// chain not opened or with no migrations. What a backup is stamped with.
    pub fn chain_version(&self, name: &str) -> Option<i64> {
        self.chain_versions.get(name).copied()
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Where [`begin`](Self::begin) takes its connection: one of its own with
    /// [`Tuning::own_writer`], for a write outside a transaction too, and
    /// otherwise the pool.
    pub fn writer(&self) -> &SqlitePool {
        &self.writer
    }

    /// Begin a write transaction on [`writer`](Self::writer), **taking the
    /// write lock up front**, with foreign keys checked at the commit.
    ///
    /// `BEGIN IMMEDIATE`, not sqlx's plain `BEGIN`: a deferred transaction that
    /// reads before it writes must upgrade its lock, and SQLite answers
    /// `SQLITE_BUSY` to that at once rather than through the busy timeout,
    /// because waiting on an upgrade is how two readers deadlock.
    ///
    /// Deferred foreign keys let one transaction replace parent and child rows
    /// in any order. A violation fails the commit rather than the statement, and
    /// `ON DELETE RESTRICT` acts at the commit too; `SET NULL`, `SET DEFAULT` and
    /// `CASCADE` still act at the statement.
    pub async fn begin(&self) -> Result<Transaction<'_, Sqlite>, Error> {
        let mut tx = self.writer.begin_with("BEGIN IMMEDIATE").await?;
        // Per transaction: SQLite switches it back off at the commit or rollback.
        sqlx::query("PRAGMA defer_foreign_keys = ON")
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }

    /// Close every connection and wait for it, for a process that exits after
    /// its last query, so no `-wal` or `-shm` is left beside the database, and
    /// return how many were still open.
    ///
    /// A connection still checked out is waited for up to five seconds, then
    /// left open and counted. Then one connection is opened and closed alone,
    /// since SQLite removes the two files only when the last connection closes
    /// and the pool can close two at once. On Windows it then waits up to a
    /// second for them to go.
    pub async fn close(&self) -> usize {
        use sqlx::ConnectOptions;

        let mut open = close_once_returned(&self.pool).await;
        if !self.writer.is_closed() {
            open += close_once_returned(&self.writer).await;
        }
        let alone = self
            .pool
            .connect_options()
            .as_ref()
            .clone()
            .create_if_missing(false);
        if let Ok(mut conn) = alone.connect().await {
            // A read, so the WAL is open to remove at the close.
            sqlx::query("PRAGMA schema_version")
                .execute(&mut conn)
                .await
                .ok();
            conn.close().await.ok();
            #[cfg(windows)]
            wait_for_removal(alone.get_filename()).await;
        }
        open
    }
}

/// A file's pool, which closes a connection returned mid-transaction or
/// read-only rather than hand it out again: a future dropped at the wrong
/// await leaves one so, holding the write lock or refusing every write.
fn file_pool(max_connections: u32) -> SqlitePoolOptions {
    SqlitePoolOptions::new()
        .max_connections(max_connections)
        .min_connections(1)
        .idle_timeout(IDLE_TIMEOUT)
        .max_lifetime(MAX_LIFETIME)
        .after_release(|conn, _| Box::pin(reusable(conn)))
}

async fn reusable(conn: &mut SqliteConnection) -> Result<bool, sqlx::Error> {
    // First, so the rollback a dropped `Transaction` queued has run.
    let query_only: bool = sqlx::query_scalar("PRAGMA query_only")
        .fetch_one(&mut *conn)
        .await?;
    Ok(!query_only && !conn.is_in_transaction())
}

fn is_plain_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// WAL is a property of the file, and entering it takes an exclusive lock the
/// busy timeout cannot wait on, so two pooled connections entering it at once
/// on a new database would both fail with `database is locked`.
async fn enter_wal(opts: &SqliteConnectOptions) -> Result<(), Error> {
    use sqlx::ConnectOptions;

    let conn = opts
        .clone()
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .connect()
        .await?;
    conn.close().await?;
    Ok(())
}

/// Closes `pool`, returning how many connections were left open.
async fn close_once_returned(pool: &SqlitePool) -> usize {
    // Shuts out `acquire` at the call; awaited, it waits on checked-out
    // connections without limit, so it is awaited only once every one is idle.
    let close_idle = pool.close();
    let all_returned = async {
        while pool.num_idle() < pool.size() as usize {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    if tokio::time::timeout(Duration::from_secs(5), all_returned)
        .await
        .is_err()
    {
        return pool.size() as usize;
    }
    close_idle.await;
    0
}

/// Run once WAL is entered and again once the pool is up, so `-wal` and `-shm`
/// exist to be restricted; on Windows they inherit the directory's ACL, so the
/// directory must itself be private.
fn restrict_to_owner(path: &Path) -> Vec<Unrestricted> {
    ["", "-wal", "-shm"]
        .into_iter()
        .filter_map(|suffix| {
            let path = sibling(path, suffix);
            let source = wslib_file_atomic::owner_only(&path).err()?;
            (source.kind() != std::io::ErrorKind::NotFound).then_some(Unrestricted { path, source })
        })
        .collect()
}

fn sibling(db: &Path, suffix: &str) -> PathBuf {
    let mut name = db.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(windows)]
async fn wait_for_removal(db: &Path) {
    let [wal, shm] = ["-wal", "-shm"].map(|suffix| sibling(db, suffix));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while (wal.exists() || shm.exists()) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_query_says_only_that_and_keeps_sqlxs_error() {
        let e = Error::from(sqlx::Error::RowNotFound);
        assert_eq!(e.to_string(), "database query failed");
        let source = std::error::Error::source(&e).expect("sqlx's error");
        assert!(
            matches!(
                source.downcast_ref::<sqlx::Error>(),
                Some(sqlx::Error::RowNotFound)
            ),
            "{source:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_restricted_is_named_with_its_error_and_an_absent_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("app.db");
        std::fs::write(&db, "").unwrap();
        let wal = sibling(&db, "-wal");
        std::os::unix::fs::symlink(&wal, &wal).unwrap();

        let unrestricted = restrict_to_owner(&db);
        let [only] = &unrestricted[..] else {
            panic!("{unrestricted:?}");
        };
        assert_eq!(only.path, wal);
        assert_eq!(
            only.to_string(),
            format!("could not restrict {} to its owner", wal.display())
        );
        let source = std::error::Error::source(only).expect("the refusal");
        assert!(source.is::<std::io::Error>(), "{source:?}");
    }
}
