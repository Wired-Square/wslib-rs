//! One Postgres database for an app, connected the way it should be.
//!
//! Every query is written with sqlx's runtime API (`sqlx::query`), never the
//! `query!` macros, which need a live database or a checked-in cache to compile.
//!
//! What [`Database::connect`] does that a plain `connect` does not:
//!
//! - **The URL stays a [`Secret`]**: neither [`Config`]'s `Debug` nor any
//!   [`Error`] carries it.
//! - **Every connection has a statement timeout**, thirty seconds unless
//!   [`Config::statement_timeout`] says otherwise. Migrations run without one.
//! - **Every pending migration of every [`Chain`] applies in one transaction,
//!   under an advisory lock.** See [`migrate`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use sqlx::migrate::MigrateError;
use sqlx::postgres::{PgConnectOptions, PgConnection, PgPool, PgPoolOptions};
use sqlx::{Connection, Postgres, Transaction};
use wslib_secret::Secret;

pub mod migrate;

pub use migrate::Chain;

/// The whole of sqlx, so an app's own queries need no sqlx of their own.
///
/// It cannot serve `migrate!`, which emits `::sqlx::migrate::Migrator { … }`
/// and so resolves only against the app's own `sqlx`: an app declares `sqlx`
/// for that one call and pins the same version this crate does.
pub use sqlx;

const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// Why a database operation could not be completed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("database query failed")]
    Db(#[from] sqlx::Error),

    /// The URL does not parse, or, with no source, its scheme is not
    /// `postgres` or `postgresql`.
    #[error("the database URL is not a Postgres URL")]
    Url(#[source] Option<sqlx::Error>),

    /// The first connection could not be made within the acquire timeout; a
    /// timeout's source is an I/O error of kind `TimedOut`.
    #[error("could not connect to the database")]
    Connect(#[source] sqlx::Error),

    /// A migration of `chain` failed, an applied one was modified
    /// (`VersionMismatch`), or one applied is not in the chain (`VersionMissing`).
    #[error("migration chain {chain} failed")]
    Migrate {
        chain: String,
        #[source]
        source: MigrateError,
    },

    /// [`Database::connect_existing`] found `chain` not fully applied.
    #[error("the database is behind chain {chain}: migration {version} is not applied")]
    SchemaBehind { chain: String, version: i64 },

    /// A chain name that is not `[a-z][a-z0-9_]*`, or too long for its table's name.
    #[error(
        "{0:?} is not a plain lower-case name of at most {max} characters: a letter, then \
         letters, digits or _",
        max = migrate::MAX_NAME_LEN
    )]
    InvalidName(String),

    /// A chain whose table would be `_sqlx_migrations`.
    #[error("{0:?} cannot name a chain: its table would be sqlx's own")]
    ReservedChain(String),

    #[error("two chains are named {0:?}")]
    DuplicateChain(String),

    /// A pending migration marked `-- no-transaction`.
    #[error(
        "migration {version} of chain {chain} is marked no-transaction, and every pending \
         migration applies in one transaction"
    )]
    NoTransaction { chain: String, version: i64 },

    /// A chain registered in the database that the connect was not given.
    #[error("the database has migration chain {0:?}, which this build does not")]
    UnknownChain(String),

    /// [`Database::close`] gave up waiting on connections still checked out;
    /// each closes when it is returned.
    #[error("{checked_out} connections were still checked out when the close stopped waiting")]
    StillCheckedOut { checked_out: u32 },
}

/// Where the database is and how the pool uses it.
#[derive(Clone)]
pub struct Config {
    url: Secret,
    max_connections: u32,
    acquire_timeout: Duration,
    statement_timeout: Option<Duration>,
}

impl Config {
    /// A libpq-style URL; its `sslmode` chooses TLS, which needs the `tls-ring` feature.
    ///
    /// Ten connections, a ten-second acquire timeout and a thirty-second
    /// statement timeout.
    pub fn new(url: Secret) -> Self {
        Self {
            url,
            max_connections: 10,
            acquire_timeout: Duration::from_secs(10),
            statement_timeout: Some(Duration::from_secs(30)),
        }
    }

    pub fn max_connections(self, max_connections: u32) -> Self {
        Self {
            max_connections,
            ..self
        }
    }

    /// How long a query waits for a connection, a new one's connect included.
    pub fn acquire_timeout(self, acquire_timeout: Duration) -> Self {
        Self {
            acquire_timeout,
            ..self
        }
    }

    /// Postgres's `statement_timeout` on every connection, to the millisecond;
    /// `None` leaves the server's own.
    pub fn statement_timeout(self, statement_timeout: Option<Duration>) -> Self {
        Self {
            statement_timeout,
            ..self
        }
    }

    fn connect_options(&self) -> Result<PgConnectOptions, Error> {
        let url = self.url.expose();
        let mut options: PgConnectOptions = url.parse().map_err(|e| Error::Url(Some(e)))?;
        let scheme = url.split_once(':').map(|(s, _)| s.to_ascii_lowercase());
        if !matches!(scheme.as_deref(), Some("postgres" | "postgresql")) {
            return Err(Error::Url(None));
        }
        if let Some(timeout) = self.statement_timeout {
            options = options.options([("statement_timeout", timeout.as_millis())]);
        }
        Ok(options)
    }

    // Not through the pool, whose connect retries a refused connection until
    // the acquire timeout and then reports only the timeout.
    async fn first_connection(&self, options: &PgConnectOptions) -> Result<PgConnection, Error> {
        tokio::time::timeout(self.acquire_timeout, PgConnection::connect_with(options))
            .await
            .unwrap_or_else(|_| Err(sqlx::Error::Io(std::io::ErrorKind::TimedOut.into())))
            .map_err(Error::Connect)
    }

    fn pool(&self, options: PgConnectOptions) -> PgPool {
        PgPoolOptions::new()
            .max_connections(self.max_connections)
            .acquire_timeout(self.acquire_timeout)
            .connect_lazy_with(options)
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("max_connections", &self.max_connections)
            .field("acquire_timeout", &self.acquire_timeout)
            .field("statement_timeout", &self.statement_timeout)
            .finish_non_exhaustive()
    }
}

/// An app's database: a pool, and the migration chains it was connected with.
#[derive(Debug, Clone)]
pub struct Database {
    pool: PgPool,
    chain_versions: Arc<BTreeMap<String, i64>>,
}

#[derive(Debug, Clone, Copy)]
enum Schema {
    Migrate,
    Verify,
}

impl Database {
    /// Connect and apply every pending migration of `chains`.
    pub async fn connect(config: &Config, chains: &[Chain]) -> Result<Self, Error> {
        Self::connect_as(config, chains, Schema::Migrate).await
    }

    /// [`connect`](Self::connect) for a process beside the one that owns the
    /// schema, which writes nothing.
    ///
    /// A chain not fully applied is [`Error::SchemaBehind`]; an applied
    /// migration a chain lacks or has modified is [`Error::Migrate`]; a
    /// registered chain not given is [`Error::UnknownChain`].
    pub async fn connect_existing(config: &Config, chains: &[Chain]) -> Result<Self, Error> {
        Self::connect_as(config, chains, Schema::Verify).await
    }

    async fn connect_as(config: &Config, chains: &[Chain], schema: Schema) -> Result<Self, Error> {
        migrate::check_names(chains)?;
        let options = config.connect_options()?;
        let mut first = config.first_connection(&options).await?;
        let ready = match schema {
            Schema::Migrate => migrate::apply(&mut first, chains).await,
            Schema::Verify => migrate::verify(&mut first, chains).await,
        };
        // Its work is committed or rolled back either way.
        first.close().await.ok();
        ready?;
        let pool = config.pool(options);
        let chain_versions = chains
            .iter()
            .filter_map(|chain| Some((chain.name().to_string(), chain.version()?)))
            .collect();
        Ok(Self {
            pool,
            chain_versions: Arc::new(chain_versions),
        })
    }

    /// The newest version in the chain named `name`, as connected; `None` for
    /// a chain not given or with no migrations. What a backup is stamped with.
    pub fn chain_version(&self, name: &str) -> Option<i64> {
        self.chain_versions.get(name).copied()
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Begin a transaction at Postgres's default isolation, read committed.
    pub async fn begin(&self) -> Result<Transaction<'static, Postgres>, Error> {
        Ok(self.pool.begin().await?)
    }

    /// Refuse new queries, and close every connection once it is returned,
    /// waiting up to five seconds for those checked out.
    pub async fn close(&self) -> Result<(), Error> {
        // Shuts out `acquire` at the call. Awaited, it returns without waiting
        // on checked-out connections, so they are waited for here.
        let close_idle = self.pool.close();
        let checked_out = || self.pool.size() - self.pool.num_idle() as u32;
        let all_returned = async {
            while checked_out() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        if tokio::time::timeout(CLOSE_WAIT, all_returned)
            .await
            .is_err()
        {
            return Err(Error::StillCheckedOut {
                checked_out: checked_out(),
            });
        }
        close_idle.await;
        Ok(())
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
}
