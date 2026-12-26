mod common;

use common::with_param;
use wslib_db_postgres::{Config, Database, Error, sqlx};
use wslib_secret::Secret;

fn config(url: &str, sslmode: &str) -> Config {
    Config::new(Secret::new(with_param(url, &format!("sslmode={sslmode}"))))
}

#[cfg(not(feature = "tls-ring"))]
#[tokio::test]
async fn without_a_tls_feature_sslmode_require_is_refused_as_a_tls_error() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("postgres://app@{}/app", listener.local_addr().unwrap());
    let refused = Database::connect(&config(&url, "require"), &[]).await;
    assert!(
        matches!(&refused, Err(Error::Connect(sqlx::Error::Tls(_)))),
        "{refused:?}"
    );
}

#[cfg(feature = "tls-ring")]
mod with_tls_ring {
    use super::*;
    use common::{TLS_URL, server};

    #[tokio::test]
    async fn sslmode_require_connects_over_tls() {
        let Some(url) = server(TLS_URL) else {
            return;
        };
        let db = Database::connect(&config(&url, "require"), &[])
            .await
            .expect("connect");
        let ssl: bool =
            sqlx::query_scalar("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert!(ssl);
        db.close().await.unwrap();
    }

    #[tokio::test]
    async fn sslmode_verify_full_refuses_a_self_signed_certificate() {
        let Some(url) = server(TLS_URL) else {
            return;
        };
        let refused = Database::connect(&config(&url, "verify-full"), &[]).await;
        assert!(
            matches!(
                &refused,
                Err(Error::Connect(sqlx::Error::Io(e)))
                    if e.kind() == std::io::ErrorKind::InvalidData
                        && e.to_string().contains("UnknownIssuer")
            ),
            "{refused:?}"
        );
    }
}
