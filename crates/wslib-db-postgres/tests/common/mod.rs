#![allow(dead_code)]

use std::borrow::Cow;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use wslib_db_postgres::sqlx::error::BoxDynError;
use wslib_db_postgres::sqlx::migrate::{Migration, MigrationSource, MigrationType, Migrator};
use wslib_db_postgres::sqlx::postgres::PgPool;
use wslib_db_postgres::{Chain, Config, sqlx};
use wslib_secret::Secret;

pub const URL: &str = "WSLIB_TEST_POSTGRES_URL";
pub const TLS_URL: &str = "WSLIB_TEST_POSTGRES_TLS_URL";

#[derive(Debug)]
struct Resolved(Vec<Migration>);

impl MigrationSource<'static> for Resolved {
    fn resolve(
        self,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<Migration>, BoxDynError>> + Send + 'static>>
    {
        Box::pin(async move { Ok(self.0) })
    }
}

pub fn migration(version: i64, sql: &str) -> Migration {
    Migration::new(
        version,
        Cow::Owned(format!("migration {version}")),
        MigrationType::Simple,
        Cow::Owned(sql.to_string()),
        false,
    )
}

/// A `Migrator` as sqlx's own `migrate!` would build it.
pub async fn migrator(migrations: impl IntoIterator<Item = Migration>) -> Migrator {
    Migrator::new(Resolved(migrations.into_iter().collect()))
        .await
        .expect("migrator")
}

pub async fn chain(name: &str, migrations: &[(i64, &str)]) -> Chain {
    let migrations = migrations.iter().map(|&(v, sql)| migration(v, sql));
    Chain::new(name, &migrator(migrations).await)
}

/// The URL in `var`, or `None` with a line saying the test skipped.
pub fn server(var: &str) -> Option<String> {
    let url = std::env::var(var).ok().filter(|url| !url.is_empty());
    if url.is_none() {
        println!("skipped: {var} names no Postgres server");
    }
    url
}

pub fn with_param(url: &str, param: &str) -> String {
    let separator = if url.contains('?') { '&' } else { '?' };
    format!("{url}{separator}{param}")
}

/// A schema of its own on the server in `WSLIB_TEST_POSTGRES_URL`, which
/// every connection through [`Scratch::config`] works in.
pub struct Scratch {
    admin: PgPool,
    url: String,
    schema: String,
}

impl Scratch {
    pub async fn new() -> Option<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let url = server(URL)?;
        let admin = PgPool::connect(&url).await.expect("the test server");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let schema = format!(
            "wslib_db_test_{}_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            nanos % 1_000_000_000
        );
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&admin)
            .await
            .unwrap();
        Some(Self {
            url: with_param(&url, &format!("options=-c%20search_path%3D{schema}")),
            admin,
            schema,
        })
    }

    pub fn config(&self) -> Config {
        Config::new(Secret::new(self.url.clone()))
    }

    /// The schema's tables, read from outside it.
    pub async fn tables(&self) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT tablename::text FROM pg_catalog.pg_tables WHERE schemaname = $1 \
             ORDER BY tablename",
        )
        .bind(&self.schema)
        .fetch_all(&self.admin)
        .await
        .unwrap()
    }

    pub async fn remove(self) {
        sqlx::query(&format!("DROP SCHEMA {} CASCADE", self.schema))
            .execute(&self.admin)
            .await
            .unwrap();
        self.admin.close().await;
    }
}
