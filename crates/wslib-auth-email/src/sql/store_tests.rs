use chrono::TimeDelta;
use wslib_auth_session::now;
use wslib_secret::Encoding;

use super::*;
use crate::{EmailProofs, ProofError, Refused, Secret};

const SIGN_IN: &str = "sign-in";
const CONFIRM: &str = "confirm";

// Expands in a backend's module, which names `Db`, `Backend` and `PROOFS_DDL`.
macro_rules! store_tests {
    () => {
        type Store = SqlEmailProofStore<Db>;

        async fn proofs(db: &Backend) -> EmailProofs<Store> {
            let pool = db.pool().await;
            sqlx::raw_sql(PROOFS_DDL).execute(&pool).await.unwrap();
            EmailProofs::new(Store::new(pool, TableName::new("app_email_proofs")))
        }

        async fn rows(proofs: &EmailProofs<Store>) -> i64 {
            sqlx::query_scalar("SELECT count(*) FROM app_email_proofs")
                .fetch_one(proofs.store().pool())
                .await
                .unwrap()
        }

        async fn issue(proofs: &EmailProofs<Store>, purpose: &str) -> Secret {
            proofs
                .issue("a@example.com", purpose, None, TimeDelta::minutes(15))
                .await
                .unwrap()
                .0
        }

        async fn issued_at(
            proofs: &EmailProofs<Store>,
            issued_at: DateTime<Utc>,
            lifetime: TimeDelta,
        ) -> (Secret, Issued) {
            let token = Secret::random::<32>(Encoding::Base64Url).unwrap();
            let issued = Issued {
                address: "a@example.com".to_owned(),
                purpose: SIGN_IN.to_owned(),
                subject: None,
                issued_at,
                expires_at: issued_at + lifetime,
            };
            proofs.store().insert(&token.hash(), &issued).await.unwrap();
            (token, issued)
        }

        async fn refusal(proofs: &EmailProofs<Store>, token: &Secret, purpose: &str) -> Refused {
            match proofs.consume(token, purpose).await {
                Err(ProofError::Refused(why)) => why,
                other => panic!("a refusal, not {other:?}"),
            }
        }

        store_tests! { @each
            fn the_calls_can_be_awaited_in_a_spawned_task(db) {
                let proofs = proofs(&db).await;
                tokio::spawn(async move {
                    let token = issue(&proofs, SIGN_IN).await;
                    proofs.consume(&token, SIGN_IN).await
                })
                .await
                .unwrap()
                .unwrap();
            }

            fn a_link_proves_its_address_once_and_only_its_tokens_hash_is_kept(db) {
                let proofs = proofs(&db).await;
                let (token, issued) = proofs
                    .issue("a@example.com", CONFIRM, Some("user-7"), TimeDelta::hours(24))
                    .await
                    .unwrap();
                assert_eq!(issued.expires_at - issued.issued_at, TimeDelta::hours(24));

                let stored: String = sqlx::query_scalar("SELECT token_hash FROM app_email_proofs")
                    .fetch_one(proofs.store().pool())
                    .await
                    .unwrap();
                assert_eq!(stored, token.hash().as_str());
                assert_ne!(stored, token.expose());

                let consumed = proofs.consume(&token, CONFIRM).await.unwrap();
                assert_eq!(consumed.address, issued.address);
                assert_eq!(consumed.purpose, CONFIRM);
                assert_eq!(consumed.subject.as_deref(), Some("user-7"));
                assert_eq!(consumed.issued_at, issued.issued_at);
                assert!(consumed.consumed_at >= issued.issued_at);
                assert!(consumed.consumed_at < issued.expires_at);
            }

            fn the_address_and_subject_read_back_exactly_as_given(db) {
                let proofs = proofs(&db).await;
                let (token, _) = proofs
                    .issue(" Alice@Example.COM ", SIGN_IN, None, TimeDelta::minutes(15))
                    .await
                    .unwrap();
                let consumed = proofs.consume(&token, SIGN_IN).await.unwrap();
                assert_eq!(consumed.address, " Alice@Example.COM ");
                assert_eq!(consumed.subject, None);
            }

            fn a_token_no_link_has_is_refused_as_unknown(db) {
                let proofs = proofs(&db).await;
                issue(&proofs, SIGN_IN).await;
                let stranger = Secret::new("stranger");
                assert_eq!(refusal(&proofs, &stranger, SIGN_IN).await, Refused::Unknown);
            }

            fn a_link_offered_for_another_purpose_is_unknown_and_stays_good_for_its_own(db) {
                let proofs = proofs(&db).await;
                let token = issue(&proofs, CONFIRM).await;
                assert_eq!(refusal(&proofs, &token, SIGN_IN).await, Refused::Unknown);
                proofs.consume(&token, CONFIRM).await.unwrap();
            }

            fn a_link_past_its_expiry_is_refused_as_expired(db) {
                let proofs = proofs(&db).await;
                let (token, _) =
                    issued_at(&proofs, now() - TimeDelta::hours(1), TimeDelta::minutes(15)).await;
                assert_eq!(refusal(&proofs, &token, SIGN_IN).await, Refused::Expired);
            }

            fn a_link_is_good_until_the_microsecond_before_its_expiry(db) {
                let proofs = proofs(&db).await;
                let store = proofs.store();
                let at = now();
                let (one, issued) = issued_at(&proofs, at, TimeDelta::minutes(15)).await;
                let (other, _) = issued_at(&proofs, at, TimeDelta::minutes(15)).await;
                let just_before = issued.expires_at - TimeDelta::microseconds(1);
                let consumed = store.consume(&one.hash(), SIGN_IN, just_before).await.unwrap();
                assert_eq!(consumed.map(|c| c.consumed_at), Some(just_before));
                let at_expiry = issued.expires_at;
                assert_eq!(store.consume(&other.hash(), SIGN_IN, at_expiry).await.unwrap(), None);
            }

            fn a_used_link_past_its_expiry_is_still_already_used(db) {
                let proofs = proofs(&db).await;
                let at = now() - TimeDelta::hours(1);
                let (token, _) = issued_at(&proofs, at, TimeDelta::minutes(15)).await;
                let in_time = at + TimeDelta::minutes(1);
                proofs.store().consume(&token.hash(), SIGN_IN, in_time).await.unwrap().unwrap();
                assert_eq!(refusal(&proofs, &token, SIGN_IN).await, Refused::AlreadyUsed);
            }

            fn a_store_failure_is_a_store_error_not_a_refusal(db) {
                let proofs = proofs(&db).await;
                let token = issue(&proofs, SIGN_IN).await;
                sqlx::query("DROP TABLE app_email_proofs")
                    .execute(proofs.store().pool())
                    .await
                    .unwrap();
                assert!(matches!(
                    proofs.consume(&token, SIGN_IN).await,
                    Err(ProofError::Store(sqlx::Error::Database(_)))
                ));
            }

            fn two_consumes_racing_on_one_link_cannot_both_win(db) {
                let proofs = proofs(&db).await;
                let token = issue(&proofs, SIGN_IN).await;
                let (a, b) = tokio::join!(
                    proofs.consume(&token, SIGN_IN),
                    proofs.consume(&token, SIGN_IN)
                );
                let (won, lost) = if a.is_ok() { (a, b) } else { (b, a) };
                won.unwrap();
                assert!(matches!(lost, Err(ProofError::Refused(Refused::AlreadyUsed))));
            }

            fn a_used_link_stays_already_used_until_purged_then_is_unknown(db) {
                let proofs = proofs(&db).await;
                let (token, issued) = proofs
                    .issue("a@example.com", SIGN_IN, None, TimeDelta::minutes(15))
                    .await
                    .unwrap();
                proofs.consume(&token, SIGN_IN).await.unwrap();
                assert_eq!(refusal(&proofs, &token, SIGN_IN).await, Refused::AlreadyUsed);
                proofs.purge_expired().await.unwrap();
                assert_eq!(refusal(&proofs, &token, SIGN_IN).await, Refused::AlreadyUsed);

                proofs.store().remove_expired(issued.expires_at).await.unwrap();
                assert_eq!(refusal(&proofs, &token, SIGN_IN).await, Refused::Unknown);
            }

            fn purging_removes_expired_links_used_or_not_and_keeps_the_rest(db) {
                let proofs = proofs(&db).await;
                let at = now();
                let (used, _) = issued_at(&proofs, at, TimeDelta::minutes(15)).await;
                proofs.consume(&used, SIGN_IN).await.unwrap();
                issued_at(&proofs, at, TimeDelta::minutes(10)).await;
                let (kept, _) = issued_at(&proofs, at, TimeDelta::minutes(20)).await;

                proofs
                    .store()
                    .remove_expired(at + TimeDelta::minutes(15))
                    .await
                    .unwrap();
                assert_eq!(rows(&proofs).await, 1);
                proofs.consume(&kept, SIGN_IN).await.unwrap();
            }

            fn issuing_purges_expired_links_first(db) {
                let proofs = proofs(&db).await;
                issued_at(&proofs, now() - TimeDelta::hours(1), TimeDelta::minutes(15)).await;
                issue(&proofs, SIGN_IN).await;
                assert_eq!(rows(&proofs).await, 1);
            }

            fn a_new_link_leaves_the_earlier_unused_ones_good(db) {
                let proofs = proofs(&db).await;
                let first = issue(&proofs, SIGN_IN).await;
                let second = issue(&proofs, SIGN_IN).await;
                proofs.consume(&first, SIGN_IN).await.unwrap();
                proofs.consume(&second, SIGN_IN).await.unwrap();
            }

            fn an_unreadable_stamp_fails_naming_its_column(db) {
                let proofs = proofs(&db).await;
                let token = issue(&proofs, SIGN_IN).await;
                sqlx::query("UPDATE app_email_proofs SET issued_at = 'x'")
                    .execute(proofs.store().pool())
                    .await
                    .unwrap();
                let Err(ProofError::Store(sqlx::Error::ColumnDecode { index, .. })) =
                    proofs.consume(&token, SIGN_IN).await
                else {
                    panic!("a decode error");
                };
                assert_eq!(index, "app_email_proofs.issued_at");
            }
        }
    };
    (@each $(fn $name:ident($db:ident) $body:block)*) => {
        $(
            #[tokio::test]
            async fn $name() {
                let Some($db) = Backend::connect().await else {
                    return;
                };
                $body
                $db.close().await;
            }
        )*
    };
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use sqlx::sqlite::SqlitePoolOptions;

    use super::*;

    type Db = sqlx::Sqlite;

    const PROOFS_DDL: &str = "CREATE TABLE app_email_proofs (
        token_hash   TEXT PRIMARY KEY NOT NULL,
        address      TEXT NOT NULL,
        purpose      TEXT NOT NULL,
        subject      TEXT,
        issued_at    TEXT NOT NULL,
        expires_at   TEXT NOT NULL,
        consumed_at  TEXT
    ) STRICT;

    CREATE INDEX app_email_proofs_by_expiry ON app_email_proofs (expires_at)";

    struct Backend;

    impl Backend {
        async fn connect() -> Option<Self> {
            Some(Self)
        }

        async fn pool(&self) -> Pool<Db> {
            SqlitePoolOptions::new()
                .max_connections(1)
                .idle_timeout(None)
                .max_lifetime(None)
                .connect("sqlite::memory:")
                .await
                .unwrap()
        }

        async fn close(self) {}
    }

    store_tests!();
}

#[cfg(feature = "postgres")]
mod postgres {
    use std::time::{Duration, Instant};

    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

    use super::*;

    type Db = sqlx::Postgres;

    const URL: &str = "WSLIB_TEST_POSTGRES_URL";

    const PROOFS_DDL: &str = r#"CREATE TABLE app_email_proofs (
        token_hash   TEXT PRIMARY KEY,
        address      TEXT NOT NULL,
        purpose      TEXT NOT NULL,
        subject      TEXT,
        issued_at    TEXT COLLATE "C" NOT NULL,
        expires_at   TEXT COLLATE "C" NOT NULL,
        consumed_at  TEXT COLLATE "C"
    );

    CREATE INDEX app_email_proofs_by_expiry ON app_email_proofs (expires_at)"#;

    struct Backend {
        admin: Pool<Db>,
        options: PgConnectOptions,
        schema: String,
    }

    impl Backend {
        async fn connect() -> Option<Self> {
            let Some(url) = std::env::var(URL).ok().filter(|url| !url.is_empty()) else {
                println!("skipped: {URL} names no Postgres server");
                return None;
            };
            let options: PgConnectOptions = url.parse().unwrap();
            let admin = PgPoolOptions::new()
                .max_connections(1)
                .connect_with(options.clone())
                .await
                .unwrap();
            let schema = format!("wslib_auth_email_test_{:016x}", getrandom::u64().unwrap());
            sqlx::query(&format!("CREATE SCHEMA {schema}"))
                .execute(&admin)
                .await
                .unwrap();
            let options = options
                .application_name(&schema)
                .options([("search_path", schema.as_str())]);
            Some(Self {
                admin,
                options,
                schema,
            })
        }

        async fn pool(&self) -> Pool<Db> {
            PgPoolOptions::new()
                .max_connections(4)
                .connect_with(self.options.clone())
                .await
                .unwrap()
        }

        async fn close(self) {
            sqlx::query(&format!("DROP SCHEMA {} CASCADE", self.schema))
                .execute(&self.admin)
                .await
                .unwrap();
            self.admin.close().await;
        }

        async fn wait_until_blocked_on_a_lock(&self) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                let blocked: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                     WHERE application_name = $1 AND wait_event_type = 'Lock')",
                )
                .bind(&self.schema)
                .fetch_one(&self.admin)
                .await
                .unwrap();
                if blocked {
                    return;
                }
                tokio::task::yield_now().await;
            }
            panic!("nothing blocked on a lock within 10 s");
        }
    }

    store_tests!();

    store_tests! { @each
        fn a_consume_blocked_behind_a_racing_one_finds_the_link_already_used(db) {
            let proofs = proofs(&db).await;
            let token = issue(&proofs, SIGN_IN).await;

            let mut rival = proofs.store().pool().begin().await.unwrap();
            sqlx::query("UPDATE app_email_proofs SET consumed_at = $1")
                .bind(stamp(now()))
                .execute(&mut *rival)
                .await
                .unwrap();
            let consume = tokio::spawn({
                let proofs = proofs.clone();
                async move { proofs.consume(&token, SIGN_IN).await }
            });
            db.wait_until_blocked_on_a_lock().await;
            rival.commit().await.unwrap();

            assert!(matches!(
                consume.await.unwrap(),
                Err(ProofError::Refused(Refused::AlreadyUsed))
            ));
        }
    }
}
