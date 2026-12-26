mod common;

use std::borrow::Cow;

use common::{Scratch, chain, migrator};
use wslib_db_postgres::sqlx::migrate::{MigrateError, Migration, MigrationType};
use wslib_db_postgres::sqlx::postgres::PgPool;
use wslib_db_postgres::{Chain, Database, Error, sqlx};

const LIB: &[(i64, &str)] = &[
    (1, "CREATE TABLE lib_a (x TEXT)"),
    (2, "CREATE TABLE lib_b (x TEXT)"),
];
const APP: &[(i64, &str)] = &[(1000, "CREATE TABLE widgets (name TEXT)")];
const BROKEN: &str = "CREATE TABLE nonsense (";
const GADGETS: &str = "CREATE TABLE gadgets (name TEXT)";

fn with(base: &[(i64, &'static str)], more: &[(i64, &'static str)]) -> Vec<(i64, &'static str)> {
    base.iter().chain(more).copied().collect()
}

async fn chains(lib: &[(i64, &str)], app: &[(i64, &str)]) -> [Chain; 2] {
    [chain("lib", lib).await, chain("app", app).await]
}

async fn connect(
    scratch: &Scratch,
    lib: &[(i64, &str)],
    app: &[(i64, &str)],
) -> Result<Database, Error> {
    Database::connect(&scratch.config(), &chains(lib, app).await).await
}

async fn connect_existing(
    scratch: &Scratch,
    lib: &[(i64, &str)],
    app: &[(i64, &str)],
) -> Result<Database, Error> {
    Database::connect_existing(&scratch.config(), &chains(lib, app).await).await
}

async fn versions(pool: &PgPool, table: &str) -> Vec<i64> {
    sqlx::query_scalar(&format!("SELECT version FROM {table} ORDER BY version"))
        .fetch_all(pool)
        .await
        .unwrap()
}

fn is_migrate(result: &Result<Database, Error>, chain: &str, version: i64) -> bool {
    match result {
        Err(Error::Migrate {
            chain: c,
            source:
                MigrateError::ExecuteMigration(_, v)
                | MigrateError::VersionMismatch(v)
                | MigrateError::VersionMissing(v),
        }) => c == chain && *v == version,
        _ => false,
    }
}

#[tokio::test]
async fn a_fresh_database_takes_every_chain_and_keeps_each_in_its_own_table() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    let db = connect(&scratch, LIB, APP).await.expect("connect");
    assert_eq!(versions(db.pool(), "_lib_migrations").await, [1, 2]);
    assert_eq!(versions(db.pool(), "_app_migrations").await, [1000]);
    assert_eq!(
        scratch.tables().await,
        [
            "_app_migrations",
            "_lib_migrations",
            "_migration_chains",
            "lib_a",
            "lib_b",
            "widgets"
        ]
    );
    let registered: Vec<String> =
        sqlx::query_scalar("SELECT name FROM _migration_chains ORDER BY name")
            .fetch_all(db.pool())
            .await
            .unwrap();
    assert_eq!(registered, ["app", "lib"]);
    db.close().await.unwrap();
    scratch.remove().await;
}

#[tokio::test]
async fn two_chains_may_number_alike() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    let db = connect(&scratch, LIB, &[(1, GADGETS)])
        .await
        .expect("connect");
    assert_eq!(versions(db.pool(), "_app_migrations").await, [1]);
    db.close().await.unwrap();
    scratch.remove().await;
}

#[tokio::test]
async fn a_migration_added_to_an_earlier_chain_after_a_later_one_applied_runs_at_the_next_connect()
{
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    connect(&scratch, LIB, APP)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    let db = connect(&scratch, &with(LIB, &[(3, GADGETS)]), APP)
        .await
        .expect("connect");
    assert_eq!(versions(db.pool(), "_lib_migrations").await, [1, 2, 3]);
    db.close().await.unwrap();
    scratch.remove().await;
}

#[tokio::test]
async fn a_failing_migration_in_a_later_chain_rolls_back_an_earlier_chains_too() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    connect(&scratch, &LIB[..1], APP)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    let failed = connect(&scratch, LIB, &with(APP, &[(1001, BROKEN)])).await;
    assert!(is_migrate(&failed, "app", 1001), "{failed:?}");
    let db = connect_existing(&scratch, &LIB[..1], APP).await.unwrap();
    assert_eq!(versions(db.pool(), "_lib_migrations").await, [1]);
    assert!(!scratch.tables().await.contains(&"lib_b".to_string()));
    db.close().await.unwrap();
    scratch.remove().await;
}

#[tokio::test]
async fn a_failure_on_a_fresh_database_leaves_no_bookkeeping() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    let failed = connect(&scratch, LIB, &[(1000, BROKEN)]).await;
    assert!(is_migrate(&failed, "app", 1000), "{failed:?}");
    assert!(scratch.tables().await.is_empty());
    scratch.remove().await;
}

#[tokio::test]
async fn connect_existing_refuses_a_database_behind_or_ahead_of_a_chain_and_writes_nothing() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    let fresh = connect_existing(&scratch, LIB, APP).await;
    assert!(
        matches!(&fresh, Err(Error::SchemaBehind { chain, version: 1 }) if chain == "lib"),
        "{fresh:?}"
    );
    assert!(scratch.tables().await.is_empty());

    connect(&scratch, LIB, APP)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    connect_existing(&scratch, LIB, APP)
        .await
        .expect("current")
        .close()
        .await
        .unwrap();

    let behind = connect_existing(&scratch, LIB, &with(APP, &[(1001, GADGETS)])).await;
    assert!(
        matches!(&behind, Err(Error::SchemaBehind { chain, version: 1001 }) if chain == "app"),
        "{behind:?}"
    );
    let ahead = connect_existing(&scratch, &LIB[..1], APP).await;
    assert!(is_migrate(&ahead, "lib", 2), "{ahead:?}");
    assert!(!scratch.tables().await.contains(&"gadgets".to_string()));
    scratch.remove().await;
}

#[tokio::test]
async fn a_modified_applied_migration_is_refused_naming_its_chain_and_version() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    connect(&scratch, LIB, APP)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    let modified = [(1000, "CREATE TABLE widgets (name TEXT, colour TEXT)")];
    let refused = connect(&scratch, LIB, &modified).await;
    assert!(
        matches!(
            &refused,
            Err(Error::Migrate { chain, source: MigrateError::VersionMismatch(1000) })
                if chain == "app"
        ),
        "{refused:?}"
    );
    let refused = connect_existing(&scratch, LIB, &modified).await;
    assert!(is_migrate(&refused, "app", 1000), "{refused:?}");
    scratch.remove().await;
}

#[tokio::test]
async fn an_applied_version_its_chain_no_longer_has_is_refused() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    connect(&scratch, LIB, APP)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    let refused = connect(&scratch, &LIB[..1], APP).await;
    assert!(
        matches!(
            &refused,
            Err(Error::Migrate { chain, source: MigrateError::VersionMissing(2) })
                if chain == "lib"
        ),
        "{refused:?}"
    );
    scratch.remove().await;
}

#[tokio::test]
async fn a_registered_chain_the_connect_does_not_name_is_refused() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    connect(&scratch, LIB, APP)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    let only_app = [chain("app", APP).await];
    for refused in [
        Database::connect(&scratch.config(), &only_app).await,
        Database::connect_existing(&scratch.config(), &only_app).await,
    ] {
        assert!(
            matches!(&refused, Err(Error::UnknownChain(name)) if name == "lib"),
            "{refused:?}"
        );
    }
    scratch.remove().await;
}

#[tokio::test]
async fn a_pending_no_transaction_migration_is_refused_and_nothing_applies() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    let concurrently = Migration::new(
        1001,
        Cow::Borrowed("index concurrently"),
        MigrationType::Simple,
        Cow::Borrowed("CREATE INDEX CONCURRENTLY widgets_by_name ON widgets (name)"),
        true,
    );
    let app = Chain::new(
        "app",
        &migrator([common::migration(1000, APP[0].1), concurrently]).await,
    );
    let refused = Database::connect(&scratch.config(), &[chain("lib", LIB).await, app]).await;
    assert!(
        matches!(&refused, Err(Error::NoTransaction { chain, version: 1001 }) if chain == "app"),
        "{refused:?}"
    );
    assert!(scratch.tables().await.is_empty());
    scratch.remove().await;
}

#[tokio::test]
async fn two_connects_at_once_both_succeed_and_apply_each_migration_once() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    let counted = [
        (1, "CREATE TABLE applied (n INT)"),
        (2, "SELECT pg_sleep(0.2); INSERT INTO applied VALUES (2)"),
        (3, "INSERT INTO applied VALUES (3)"),
    ];
    let (first, second) = tokio::join!(
        connect(&scratch, &counted, APP),
        connect(&scratch, &counted, APP)
    );
    let (first, second) = (first.expect("first"), second.expect("second"));
    let applied: Vec<i32> = sqlx::query_scalar("SELECT n FROM applied ORDER BY n")
        .fetch_all(first.pool())
        .await
        .unwrap();
    assert_eq!(applied, [2, 3]);
    assert_eq!(versions(first.pool(), "_lib_migrations").await, [1, 2, 3]);
    first.close().await.unwrap();
    second.close().await.unwrap();
    scratch.remove().await;
}

#[tokio::test]
async fn a_migration_runs_without_the_statement_timeout() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    let config = scratch
        .config()
        .statement_timeout(Some(std::time::Duration::from_millis(50)));
    let slow = chain("app", &[(1, "SELECT pg_sleep(0.3)")]).await;
    let db = Database::connect(&config, &[slow]).await.expect("connect");
    let timed_out = sqlx::query("SELECT pg_sleep(0.3)").execute(db.pool()).await;
    assert!(
        matches!(&timed_out, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("57014")),
        "{timed_out:?}"
    );
    db.close().await.unwrap();
    scratch.remove().await;
}
