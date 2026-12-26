//! Migration chains, applied together in one transaction.
//!
//! A [`Chain`] is a name and an sqlx `Migrator`, usually an app's own
//! `sqlx::migrate!("./migrations")`, and each records what it has applied in
//! its own table, `_<name>_migrations`. Versions are the chain's own: two chains
//! may both start at 1. Every chain is registered in `_migration_chains` when
//! its table is made, and a connect that does not pass a registered chain is
//! refused ([`Error::UnknownChain`]).
//!
//! [`Database::connect`](crate::Database::connect) applies every pending
//! migration of every chain, in the order the chains are given and each
//! chain's own order, in **one transaction** holding a transaction-scoped
//! advisory lock, so two instances starting together apply each migration once
//! and a crashed one leaves nothing held. A failure anywhere leaves the
//! database as it was, earlier chains included. Migrations run without a
//! statement timeout. A migration marked `-- no-transaction` cannot join the
//! transaction and is refused. A modified applied migration is refused, and so
//! is an applied version its chain no longer has.
//! [`Database::connect_existing`](crate::Database::connect_existing) verifies
//! by the same rules in one read-only snapshot, and writes nothing.
//!
//! The tables live in the connection's `current_schema()`. They,
//! `_<name>_migrations` and `_migration_chains`, are not an app's to create,
//! alter or drop.

use std::collections::BTreeMap;

use sqlx::migrate::{MigrateError, Migration, Migrator};
use sqlx::postgres::{PgConnection, PgPool};
use sqlx::{Connection, Executor};

use crate::Error;

const REGISTRY: &str = "_migration_chains";
/// Kept for sqlx's own runner, whose table a later import would read.
const SQLX_TABLE: &str = "_sqlx_migrations";
/// Postgres truncates an identifier past 63 bytes, so two longer chain names
/// could share a table.
pub(crate) const MAX_NAME_LEN: usize = 63 - "__migrations".len();
/// The advisory lock's first key, "wsdb"; the second is the schema's, so
/// schemas in one database migrate apart.
const LOCK_KEY: i32 = 0x7773_6462;

/// A named migration chain; the name is `[a-z][a-z0-9_]*`, checked at connect.
#[derive(Debug, Clone)]
pub struct Chain {
    name: String,
    migrations: Vec<Migration>,
}

impl Chain {
    pub fn new(name: impl Into<String>, migrator: &Migrator) -> Self {
        Self {
            name: name.into(),
            migrations: migrator
                .iter()
                .filter(|m| m.migration_type.is_up_migration())
                .cloned()
                .collect(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The newest version in the chain, `None` for an empty one.
    pub fn version(&self) -> Option<i64> {
        self.migrations.iter().map(|m| m.version).max()
    }

    fn table(&self) -> String {
        format!("_{}_migrations", self.name)
    }

    fn error(&self, source: MigrateError) -> Error {
        Error::Migrate {
            chain: self.name.clone(),
            source,
        }
    }
}

/// Applied versions and their checksums.
type Applied = BTreeMap<i64, Vec<u8>>;

pub(crate) fn check_names(chains: &[Chain]) -> Result<(), Error> {
    for (i, chain) in chains.iter().enumerate() {
        if !is_plain_name(&chain.name) || chain.name.len() > MAX_NAME_LEN {
            return Err(Error::InvalidName(chain.name.clone()));
        }
        if chain.table() == SQLX_TABLE {
            return Err(Error::ReservedChain(chain.name.clone()));
        }
        if chains[..i].iter().any(|c| c.name == chain.name) {
            return Err(Error::DuplicateChain(chain.name.clone()));
        }
    }
    Ok(())
}

fn is_plain_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub(crate) async fn verify(pool: &PgPool, chains: &[Chain]) -> Result<(), Error> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    if let Some(registered) = registered(&mut tx).await? {
        check_registered(&registered, chains)?;
    }
    for chain in chains {
        let applied = applied(&mut tx, chain).await?;
        if let Some(behind) = chain
            .migrations
            .iter()
            .find(|m| !applied.contains_key(&m.version))
        {
            return Err(Error::SchemaBehind {
                chain: chain.name.clone(),
                version: behind.version,
            });
        }
        check_applied(chain, &applied)?;
    }
    tx.rollback().await?;
    Ok(())
}

pub(crate) async fn apply(pool: &PgPool, chains: &[Chain]) -> Result<(), Error> {
    let mut tx = pool.begin().await?;
    let conn = &mut *tx;
    sqlx::query("SET LOCAL statement_timeout = 0")
        .execute(&mut *conn)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext(current_schema()))")
        .bind(LOCK_KEY)
        .execute(&mut *conn)
        .await?;

    let registered = registered(conn).await?;
    match &registered {
        Some(registered) => check_registered(registered, chains)?,
        None => {
            sqlx::query(&format!(
                "CREATE TABLE {REGISTRY} (
                    name       TEXT PRIMARY KEY,
                    created_on TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
                )"
            ))
            .execute(&mut *conn)
            .await?;
        }
    }
    for chain in chains {
        if registered.as_ref().is_some_and(|r| r.contains(&chain.name)) {
            continue;
        }
        sqlx::query(&format!(
            "CREATE TABLE {} (
                version      BIGINT PRIMARY KEY,
                description  TEXT NOT NULL,
                checksum     BYTEA NOT NULL,
                installed_on TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
            )",
            chain.table()
        ))
        .execute(&mut *conn)
        .await?;
        sqlx::query(&format!("INSERT INTO {REGISTRY} (name) VALUES ($1)"))
            .bind(&chain.name)
            .execute(&mut *conn)
            .await?;
    }

    let mut pending = Vec::new();
    for chain in chains {
        let applied = applied(conn, chain).await?;
        check_applied(chain, &applied)?;
        for m in &chain.migrations {
            if applied.contains_key(&m.version) {
                continue;
            }
            if m.no_tx {
                return Err(Error::NoTransaction {
                    chain: chain.name.clone(),
                    version: m.version,
                });
            }
            pending.push((chain, m));
        }
    }
    for (chain, m) in pending {
        conn.execute(sqlx::raw_sql(&m.sql))
            .await
            .map_err(|e| chain.error(MigrateError::ExecuteMigration(e, m.version)))?;
        sqlx::query(&format!(
            "INSERT INTO {} (version, description, checksum) VALUES ($1, $2, $3)",
            chain.table()
        ))
        .bind(m.version)
        .bind(&*m.description)
        .bind(&*m.checksum)
        .execute(&mut *conn)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

fn check_registered(registered: &[String], chains: &[Chain]) -> Result<(), Error> {
    match registered
        .iter()
        .find(|name| !chains.iter().any(|c| &c.name == *name))
    {
        Some(name) => Err(Error::UnknownChain(name.clone())),
        None => Ok(()),
    }
}

fn check_applied(chain: &Chain, applied: &Applied) -> Result<(), Error> {
    for (&version, checksum) in applied {
        let source = match chain.migrations.iter().find(|m| m.version == version) {
            None => MigrateError::VersionMissing(version),
            Some(m) if *m.checksum != **checksum => MigrateError::VersionMismatch(version),
            Some(_) => continue,
        };
        return Err(chain.error(source));
    }
    Ok(())
}

/// Empty when the chain's table does not exist.
async fn applied(conn: &mut PgConnection, chain: &Chain) -> Result<Applied, Error> {
    if !table_exists(conn, &chain.table()).await? {
        return Ok(Applied::new());
    }
    let rows: Vec<(i64, Vec<u8>)> =
        sqlx::query_as(&format!("SELECT version, checksum FROM {}", chain.table()))
            .fetch_all(conn)
            .await?;
    Ok(rows.into_iter().collect())
}

/// `None` before the registry exists.
async fn registered(conn: &mut PgConnection) -> Result<Option<Vec<String>>, Error> {
    if !table_exists(conn, REGISTRY).await? {
        return Ok(None);
    }
    let names = sqlx::query_scalar(&format!("SELECT name FROM {REGISTRY}"))
        .fetch_all(conn)
        .await?;
    Ok(Some(names))
}

async fn table_exists(conn: &mut PgConnection, name: &str) -> Result<bool, Error> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_tables \
         WHERE schemaname = current_schema() AND tablename = $1)",
    )
    .bind(name)
    .fetch_one(conn)
    .await?)
}
