use std::fmt;

use chrono::{DateTime, Utc};
use sqlx::{Database, Pool, Row};
use wslib_auth_session::{TableName, parse_stamp, stamp};
use wslib_secret::TokenHash;

use crate::proof::{Consumed, EmailProofStore, Issued, Record};

/// An [`EmailProofStore`] in a table of the caller's, on a sqlx pool; the README carries its DDL.
///
/// Times are stored as [`wslib_auth_session::stamp`]s.
pub struct SqlEmailProofStore<DB: Database> {
    pool: Pool<DB>,
    queries: Queries,
}

#[cfg(feature = "sqlite")]
pub type SqliteEmailProofStore = SqlEmailProofStore<sqlx::Sqlite>;

#[cfg(feature = "postgres")]
pub type PgEmailProofStore = SqlEmailProofStore<sqlx::Postgres>;

impl<DB: Database> Clone for SqlEmailProofStore<DB> {
    fn clone(&self) -> Self {
        Self {
            pool: self.pool.clone(),
            queries: self.queries.clone(),
        }
    }
}

impl<DB: Database> fmt::Debug for SqlEmailProofStore<DB> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqlEmailProofStore")
            .field("table", &self.queries.table)
            .finish_non_exhaustive()
    }
}

impl<DB: Database> SqlEmailProofStore<DB> {
    /// Links in `table` of `pool`'s database.
    pub fn new(pool: Pool<DB>, table: TableName) -> Self {
        Self {
            pool,
            queries: Queries::for_table(table),
        }
    }

    pub fn pool(&self) -> &Pool<DB> {
        &self.pool
    }

    fn parse_stamp_of(&self, column: &str, text: &str) -> Result<DateTime<Utc>, sqlx::Error> {
        parse_stamp(text).map_err(|e| sqlx::Error::ColumnDecode {
            index: format!("{}.{column}", self.queries.table.as_str()),
            source: Box::new(e),
        })
    }
}

#[derive(Debug, Clone)]
struct Queries {
    table: TableName,
    insert: String,
    consume: String,
    find: String,
    remove_expired: String,
}

impl Queries {
    fn for_table(table: TableName) -> Self {
        let name = table.as_str();
        Self {
            insert: format!(
                "INSERT INTO {name} \
                 (token_hash, address, purpose, subject, issued_at, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6)"
            ),
            consume: format!(
                "UPDATE {name} SET consumed_at = $3 \
                 WHERE token_hash = $1 AND purpose = $2 \
                 AND consumed_at IS NULL AND expires_at > $3 \
                 RETURNING address, purpose, subject, issued_at, consumed_at"
            ),
            find: format!(
                "SELECT address, purpose, subject, issued_at, expires_at, consumed_at \
                 FROM {name} WHERE token_hash = $1"
            ),
            remove_expired: format!("DELETE FROM {name} WHERE expires_at <= $1"),
            table,
        }
    }
}

macro_rules! email_proof_store_for {
    ($db:ty) => {
        impl SqlEmailProofStore<$db> {
            fn stamp_in(
                &self,
                row: &<$db as Database>::Row,
                column: &str,
            ) -> Result<DateTime<Utc>, sqlx::Error> {
                self.parse_stamp_of(column, row.try_get(column)?)
            }

            fn consumed_from(&self, row: &<$db as Database>::Row) -> Result<Consumed, sqlx::Error> {
                Ok(Consumed {
                    address: row.try_get("address")?,
                    purpose: row.try_get("purpose")?,
                    subject: row.try_get("subject")?,
                    issued_at: self.stamp_in(row, "issued_at")?,
                    consumed_at: self.stamp_in(row, "consumed_at")?,
                })
            }

            fn record_from(&self, row: &<$db as Database>::Row) -> Result<Record, sqlx::Error> {
                Ok(Record {
                    issued: Issued {
                        address: row.try_get("address")?,
                        purpose: row.try_get("purpose")?,
                        subject: row.try_get("subject")?,
                        issued_at: self.stamp_in(row, "issued_at")?,
                        expires_at: self.stamp_in(row, "expires_at")?,
                    },
                    consumed_at: row
                        .try_get::<Option<&str>, _>("consumed_at")?
                        .map(|text| self.parse_stamp_of("consumed_at", text))
                        .transpose()?,
                })
            }
        }

        impl EmailProofStore for SqlEmailProofStore<$db> {
            type Error = sqlx::Error;

            async fn insert(&self, hash: &TokenHash, issued: &Issued) -> Result<(), sqlx::Error> {
                sqlx::query(&self.queries.insert)
                    .bind(hash.as_str())
                    .bind(&issued.address)
                    .bind(&issued.purpose)
                    .bind(issued.subject.as_deref())
                    .bind(stamp(issued.issued_at))
                    .bind(stamp(issued.expires_at))
                    .execute(&self.pool)
                    .await?;
                Ok(())
            }

            async fn consume(
                &self,
                hash: &TokenHash,
                purpose: &str,
                now: DateTime<Utc>,
            ) -> Result<Option<Consumed>, sqlx::Error> {
                sqlx::query(&self.queries.consume)
                    .bind(hash.as_str())
                    .bind(purpose)
                    .bind(stamp(now))
                    .fetch_optional(&self.pool)
                    .await?
                    .map(|row| self.consumed_from(&row))
                    .transpose()
            }

            async fn find(&self, hash: &TokenHash) -> Result<Option<Record>, sqlx::Error> {
                sqlx::query(&self.queries.find)
                    .bind(hash.as_str())
                    .fetch_optional(&self.pool)
                    .await?
                    .map(|row| self.record_from(&row))
                    .transpose()
            }

            async fn remove_expired(&self, now: DateTime<Utc>) -> Result<(), sqlx::Error> {
                sqlx::query(&self.queries.remove_expired)
                    .bind(stamp(now))
                    .execute(&self.pool)
                    .await?;
                Ok(())
            }
        }
    };
}

#[cfg(feature = "sqlite")]
email_proof_store_for!(sqlx::Sqlite);

#[cfg(feature = "postgres")]
email_proof_store_for!(sqlx::Postgres);

#[cfg(test)]
mod store_tests;
