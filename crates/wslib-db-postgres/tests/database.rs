mod common;

use std::time::Duration;

use common::{Scratch, chain};
use wslib_db_postgres::{Config, Database, Error, sqlx};
use wslib_secret::Secret;

const PASSWORD: &str = "hunter2-not-for-display";

fn unreachable() -> Config {
    Config::new(Secret::new(format!(
        "postgres://app:{PASSWORD}@127.0.0.1:1/app"
    )))
    .acquire_timeout(Duration::from_millis(500))
}

fn rendered(e: &Error) -> String {
    let mut text = format!("{e:?}");
    let mut cause: Option<&dyn std::error::Error> = Some(e);
    while let Some(c) = cause {
        text.push_str(&format!(" / {c}"));
        cause = c.source();
    }
    text
}

#[test]
fn a_configs_debug_never_shows_the_url() {
    let shown = format!("{:?}", unreachable());
    assert!(
        !shown.contains(PASSWORD) && !shown.contains("127.0.0.1"),
        "{shown}"
    );
}

#[tokio::test]
async fn a_url_that_does_not_parse_is_refused_without_repeating_it() {
    let config = Config::new(Secret::new(format!("not a url {PASSWORD}")));
    let refused = Database::connect(&config, &[]).await.unwrap_err();
    assert!(matches!(refused, Error::Url(_)), "{refused:?}");
    assert!(!rendered(&refused).contains(PASSWORD), "{refused:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn a_url_naming_a_socket_directory_as_host_connects_over_that_unix_socket() {
    let dir = std::env::temp_dir().join(format!("wslib-db-pg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(dir.join(".s.PGSQL.5432")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let encoded = dir.display().to_string().replace('/', "%2F");
    for url in [
        format!("postgres:///app?host={}&user=app", dir.display()),
        format!("postgres://app@{encoded}/app"),
    ] {
        let config = Config::new(Secret::new(url)).acquire_timeout(Duration::from_millis(200));
        let refused = Database::connect(&config, &[]).await;
        let arrived = std::iter::from_fn(|| listener.accept().ok()).count();
        assert!(arrived > 0, "{refused:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn sqlx_refuses_libpqs_user_at_empty_host_form() {
    let url = "postgres://app@/app?host=/var/run/postgresql";
    let refused = Database::connect(&Config::new(Secret::new(url)), &[]).await;
    assert!(matches!(refused, Err(Error::Url(_))), "{refused:?}");
}

#[tokio::test]
async fn a_url_of_another_scheme_is_refused_without_repeating_it() {
    for url in [
        format!("mysql://app:{PASSWORD}@127.0.0.1/app"),
        format!("http://app:{PASSWORD}@127.0.0.1/app"),
    ] {
        let refused = Database::connect(&Config::new(Secret::new(url)), &[])
            .await
            .unwrap_err();
        assert!(matches!(refused, Error::Url(None)), "{refused:?}");
        assert!(!rendered(&refused).contains(PASSWORD), "{refused:?}");
    }
}

#[tokio::test]
async fn a_refused_connection_fails_at_once_as_a_connect_error_without_the_password() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let config = Config::new(Secret::new(format!(
        "postgresql://app:{PASSWORD}@127.0.0.1:{port}/app"
    )))
    .acquire_timeout(Duration::from_secs(10));
    let started = std::time::Instant::now();
    let refused = Database::connect(&config, &[]).await.unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert!(
        matches!(&refused, Error::Connect(sqlx::Error::Io(e))
            if e.kind() == std::io::ErrorKind::ConnectionRefused),
        "{refused:?}"
    );
    assert_eq!(refused.to_string(), "could not connect to the database");
    assert!(!rendered(&refused).contains(PASSWORD), "{refused:?}");
}

#[tokio::test]
async fn a_server_that_never_answers_is_a_connect_timeout() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("postgres://app@{}/app", silent.local_addr().unwrap());
    let config = Config::new(Secret::new(url)).acquire_timeout(Duration::from_millis(200));
    let refused = Database::connect_existing(&config, &[]).await.unwrap_err();
    assert!(
        matches!(&refused, Error::Connect(sqlx::Error::Io(e))
            if e.kind() == std::io::ErrorKind::TimedOut),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_wrong_password_is_a_connect_error_carrying_the_servers_sqlstate() {
    let Some(url) = common::server(common::URL) else {
        return;
    };
    let (scheme, rest) = url.split_once("://").unwrap();
    let (user_info, host) = rest.rsplit_once('@').unwrap();
    let user = user_info.split(':').next().unwrap();
    let wrong = format!("{scheme}://{user}:{PASSWORD}@{host}");
    let refused = Database::connect(&Config::new(Secret::new(wrong)), &[])
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, Error::Connect(sqlx::Error::Database(e))
            if e.code().as_deref() == Some("28P01")),
        "{refused:?}"
    );
    assert!(!rendered(&refused).contains(PASSWORD), "{refused:?}");
}

#[tokio::test]
async fn a_chain_name_that_is_not_plain_or_too_long_or_repeated_or_sqlxs_is_refused_before_connecting()
 {
    let empty = &[];
    let long = "a".repeat(52);
    for (names, expected) in [
        (vec!["App"], "App"),
        (vec!["1app"], "1app"),
        (vec!["app-x"], "app-x"),
        (vec![long.as_str()], long.as_str()),
    ] {
        let chains = [chain(names[0], empty).await];
        let refused = Database::connect(&unreachable(), &chains).await;
        assert!(
            matches!(&refused, Err(Error::InvalidName(n)) if n == expected),
            "{refused:?}"
        );
    }
    let twice = [chain("app", empty).await, chain("app", empty).await];
    let refused = Database::connect(&unreachable(), &twice).await;
    assert!(
        matches!(&refused, Err(Error::DuplicateChain(n)) if n == "app"),
        "{refused:?}"
    );
    let sqlx = [chain("sqlx", empty).await];
    let refused = Database::connect_existing(&unreachable(), &sqlx).await;
    assert!(
        matches!(&refused, Err(Error::ReservedChain(n)) if n == "sqlx"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_chain_name_of_51_characters_is_allowed() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    let longest = [chain(&"a".repeat(51), &[(1, "CREATE TABLE t (x INT)")]).await];
    Database::connect(&scratch.config(), &longest)
        .await
        .expect("connect")
        .close()
        .await
        .unwrap();
    scratch.remove().await;
}

fn spawnable<F: Future + Send + 'static>(future: F) -> F {
    future
}

#[test]
fn connecting_is_spawnable() {
    let config = unreachable();
    drop(spawnable(async move {
        Database::connect(&config, &[]).await.ok();
        Database::connect_existing(&config, &[]).await.ok();
    }));
}

#[tokio::test]
async fn the_newest_version_of_each_chain_is_known() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    let chains = [
        chain(
            "lib",
            &[(1, "CREATE TABLE a (x INT)"), (2, "CREATE TABLE b (x INT)")],
        )
        .await,
        chain("empty", &[]).await,
    ];
    let db = Database::connect(&scratch.config(), &chains)
        .await
        .expect("connect");
    assert_eq!(db.chain_version("lib"), Some(2));
    assert_eq!(db.chain_version("empty"), None);
    assert_eq!(db.chain_version("absent"), None);
    db.close().await.unwrap();
    scratch.remove().await;
}

#[tokio::test]
async fn a_transaction_from_begin_is_seen_only_once_committed() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    let notes = [chain("app", &[(1, "CREATE TABLE notes (body TEXT)")]).await];
    let db = Database::connect(&scratch.config(), &notes)
        .await
        .expect("connect");
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM notes")
            .fetch_one(db.pool())
            .await
            .unwrap()
    };
    let mut tx = db.begin().await.unwrap();
    sqlx::query("INSERT INTO notes VALUES ('hello')")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(count().await, 0);
    tx.commit().await.unwrap();
    assert_eq!(count().await, 1);
    db.close().await.unwrap();
    scratch.remove().await;
}

#[tokio::test]
async fn every_connection_has_the_configured_statement_timeout() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    let show = |config: Config| async move {
        let db = Database::connect(&config, &[]).await.expect("connect");
        let timeout: String = sqlx::query_scalar("SHOW statement_timeout")
            .fetch_one(db.pool())
            .await
            .unwrap();
        db.close().await.unwrap();
        timeout
    };
    assert_eq!(show(scratch.config()).await, "30s");
    let config = scratch
        .config()
        .statement_timeout(Some(Duration::from_millis(1500)));
    assert_eq!(show(config).await, "1500ms");
    assert_eq!(show(scratch.config().statement_timeout(None)).await, "0");
    scratch.remove().await;
}

#[tokio::test]
async fn closing_gives_up_on_a_connection_never_returned_and_says_how_many() {
    let Some(scratch) = Scratch::new().await else {
        return;
    };
    let db = Database::connect(&scratch.config(), &[])
        .await
        .expect("connect");
    let held = db.pool().acquire().await.unwrap();
    let closed = db.close().await;
    assert!(
        matches!(closed, Err(Error::StillCheckedOut { checked_out: 1 })),
        "{closed:?}"
    );
    assert!(db.pool().acquire().await.is_err());
    drop(held);
    scratch.remove().await;
}
