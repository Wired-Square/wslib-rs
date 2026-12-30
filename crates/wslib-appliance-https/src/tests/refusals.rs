//! The row each refusal leaves in the audit log, whole, and that no client can
//! tell one refused password from another or keep its row from being written.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use axum::response::Response;
use chrono::DateTime;
use serde_json::{Value, json};
use wslib_appliance_store::{SESSIONS_TABLE, Store, sqlx};
use wslib_appliance_types::{AuditRecord, MAX_PASSWORD_BYTES, Role};

use super::factors::{
    ORIGIN, at_box, code_at, code_step, harness, now, pending, recovery_step, registered,
    sign_in_options, with_totp,
};
use crate::testing::{Harness, SoftPasskey, body_bytes};

const PASSWORD: &str = "wslib_appliance_auth::password";
const SESSION: &str = "wslib_appliance_auth::session";
const FACTORS: &str = "wslib_appliance_core::factors";
const REAUTH: &str = "wslib_appliance_core::reauth";

struct Expected<'a> {
    actor: &'a str,
    actor_id: Option<&'a str>,
    target: &'a str,
    message: &'a str,
    fields: &'a [(&'a str, &'a str)],
}

/// That `app` holds these rows above INFO and no other, oldest first.
async fn refused(app: &Harness, expected: &[Expected<'_>]) {
    for row in expected {
        app.audit_row(row.message).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut stored = app.store().audit(100, None).await.unwrap().items;
    stored.retain(|row| row.level != "INFO");
    stored.reverse();
    for row in &mut stored {
        row.at = DateTime::UNIX_EPOCH;
    }
    let expected: Vec<_> = expected
        .iter()
        .map(|row| AuditRecord {
            at: DateTime::UNIX_EPOCH,
            level: "WARN".to_string(),
            actor: row.actor.to_string(),
            actor_id: row.actor_id.map(str::to_string),
            target: row.target.to_string(),
            message: row.message.to_string(),
            fields: row
                .fields
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        })
        .collect();
    assert_eq!(stored, expected);
}

async fn sign_in(app: &Harness, username: &str, password: &str) -> Response {
    app.post("/api/session")
        .json(json!({ "username": username, "password": password }))
        .send()
        .await
}

async fn trigger(app: &Harness, after: &str, then: &str) {
    sqlx::query(&format!(
        "CREATE TRIGGER raced AFTER {after} BEGIN {then}; END"
    ))
    .execute(app.store().pool())
    .await
    .unwrap();
}

/// Disables every account the moment a session's row is stored.
async fn disable_at_issue(app: &Harness) {
    let after = format!("INSERT ON {SESSIONS_TABLE}");
    trigger(app, &after, "UPDATE users SET enabled = 0").await;
}

fn garbage_passkey(user_handle: Option<&str>) -> Value {
    json!({
        "id": "AQ", "rawId": "AQ", "type": "public-key",
        "response": {
            "clientDataJSON": "e30", "authenticatorData": "AA", "signature": "AA",
            "userHandle": user_handle,
        },
    })
}

#[tokio::test]
async fn an_unknown_name_is_the_actor_and_quoted_where_it_would_pass_for_another() {
    for (tried, actor) in [
        ("nobody", "nobody"),
        ("control-socket:root", "\"control-socket:root\""),
        (
            "https://nobody:s3cr3t@box.local",
            "\"https://redacted@box.local\"",
        ),
    ] {
        let app = Harness::new().await;
        sign_in(&app, tried, Harness::PASSWORD).await;
        refused(
            &app,
            &[Expected {
                actor,
                actor_id: None,
                target: PASSWORD,
                message: "sign-in refused: no such account",
                fields: &[("method", "password")],
            }],
        )
        .await;
    }
}

#[tokio::test]
async fn a_wrong_password_and_a_disabled_account_name_the_account_and_no_actor_id() {
    let app = Harness::new().await;
    let id = app.create("member", Role::Viewer).await;
    sign_in(&app, "MEMBER", "not it").await;
    app.store().set_enabled(&id, false).await.unwrap();
    sign_in(&app, "member", Harness::PASSWORD).await;

    let fields = [("user_id", id.as_str()), ("method", "password")];
    let row = |message| Expected {
        actor: "member",
        actor_id: None,
        target: PASSWORD,
        message,
        fields: &fields,
    };
    refused(
        &app,
        &[
            row("sign-in refused: wrong password"),
            row("sign-in refused: the account is disabled"),
        ],
    )
    .await;
}

#[tokio::test]
async fn an_account_revoked_while_its_sign_in_was_checked() {
    let app = Harness::new().await;
    let id = app.create("member", Role::Viewer).await;
    disable_at_issue(&app).await;
    let answer = sign_in(&app, "member", Harness::PASSWORD).await;
    assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
    refused(
        &app,
        &[Expected {
            actor: "member",
            actor_id: None,
            target: SESSION,
            message: "sign-in refused: the account was revoked while it was checked",
            fields: &[("user_id", &id)],
        }],
    )
    .await;
}

#[tokio::test]
async fn a_password_accepted_while_another_sign_in_waits() {
    for (required, step) in [(false, "code"), (true, "TOTP enrolment")] {
        let app = harness().await;
        if required {
            let id = app.create("member", Role::Viewer).await;
            app.store().require_totp(&id).await.unwrap();
        } else {
            with_totp(&app, "member").await;
        }
        pending(&app, "member").await;
        pending(&app, "member").await;
        let message = format!(
            "password accepted while another sign-in waits for its {step}, a sign the password \
             is known"
        );
        refused(
            &app,
            &[Expected {
                actor: "member",
                actor_id: None,
                target: FACTORS,
                message: &message,
                fields: &[
                    ("user_id", &app.user_id("member").await),
                    ("method", "password"),
                ],
            }],
        )
        .await;
    }
}

#[tokio::test]
async fn a_refused_code_names_an_actor_id_only_once_signed_in() {
    let app = harness().await;
    let (token, _, _) = with_totp(&app, "member").await;
    let id = app.user_id("member").await;
    let waiting = pending(&app, "member").await;
    code_step(&app, &waiting, "nonsense", now()).await;
    code_step(&app, &waiting, "nonsense", 0).await;
    recovery_step(&app, &waiting, "nonsense").await;
    app.post("/api/session/totp/off")
        .cookie(&token)
        .json(json!({ "code": "nonsense", "browser_time": now() }))
        .send()
        .await;
    app.post("/api/session/recovery-codes")
        .cookie(&token)
        .json(json!({ "code": "nonsense", "recovery": true }))
        .send()
        .await;
    code_step(&app, &waiting, "nonsense", now()).await;

    let fields = [("user_id", id.as_str())];
    let row = |actor_id, message| Expected {
        actor: "member",
        actor_id,
        target: FACTORS,
        message,
        fields: &fields,
    };
    refused(
        &app,
        &[
            row(None, "sign-in with a TOTP code refused: the code is wrong"),
            row(
                None,
                "sign-in with a TOTP code refused: the code is wrong and the clocks disagree",
            ),
            row(
                None,
                "sign-in with a recovery code refused: the code is wrong",
            ),
            row(Some(&id), "turning TOTP off refused: the code is wrong"),
            row(Some(&id), "new recovery codes refused: the code is wrong"),
            row(
                None,
                "sign-in with a TOTP code refused: too many wrong codes, so the password is \
                 likely known",
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn a_refused_enrolment_code_names_an_actor_id_only_once_signed_in() {
    let app = harness().await;
    let token = app.signed_in("member", Role::Viewer).await;
    let id = app.user_id("member").await;
    let enrolled = app
        .post("/api/session/totp")
        .cookie(&token)
        .json(json!({ "password": Harness::PASSWORD }))
        .send()
        .await;
    assert_eq!(enrolled.status(), StatusCode::OK);
    app.post("/api/session/totp/confirm")
        .cookie(&token)
        .json(json!({ "code": "nonsense", "browser_time": now() }))
        .send()
        .await;
    app.store().require_totp(&id).await.unwrap();
    let waiting = pending(&app, "member").await;
    app.post("/api/session/enrolment")
        .json(json!({ "pending": waiting }))
        .send()
        .await;
    app.post("/api/session/enrolment/confirm")
        .json(json!({ "pending": waiting, "code": "nonsense", "browser_time": now() }))
        .send()
        .await;

    let fields = [("user_id", id.as_str())];
    let row = |actor_id, message| Expected {
        actor: "member",
        actor_id,
        target: FACTORS,
        message,
        fields: &fields,
    };
    refused(
        &app,
        &[
            row(Some(&id), "turning TOTP on refused: the code is wrong"),
            row(None, "sign-in enrolling TOTP refused: the code is wrong"),
        ],
    )
    .await;
}

#[tokio::test]
async fn a_refused_passkey_sign_in_names_who_it_claims_or_nobody() {
    let app = harness().await;
    let token = app.signed_in("member", Role::Viewer).await;
    let id = app.user_id("member").await;
    let mut passkey = SoftPasskey::new();
    registered(&app, &token, &mut passkey, "Key").await;
    let mut forged = passkey.answer(&sign_in_options(&app).await, ORIGIN);
    forged.response.signature = "AAAA".into();
    for credential in [json!(forged), garbage_passkey(None)] {
        let answer = at_box(app.post("/api/session/passkey"))
            .json(credential)
            .send()
            .await;
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
    }
    refused(
        &app,
        &[
            Expected {
                actor: "member",
                actor_id: None,
                target: FACTORS,
                message: "sign-in refused: the passkey was not accepted",
                fields: &[
                    ("user_id", &id),
                    ("named_by", "an unverified user handle"),
                    ("method", "passkey"),
                ],
            },
            Expected {
                actor: "passkey:unknown",
                actor_id: None,
                target: FACTORS,
                message: "sign-in refused: the passkey was not accepted",
                fields: &[("method", "passkey")],
            },
        ],
    )
    .await;
}

#[tokio::test]
async fn a_refused_proof_names_the_signed_in_account_and_what_it_was_for() {
    let app = harness().await;
    let token = app.signed_in("member", Role::Viewer).await;
    let id = app.user_id("member").await;
    for proof in [
        json!({ "passkey": garbage_passkey(None) }),
        json!({ "password": "not it" }),
        json!({}),
    ] {
        let answer = at_box(app.post("/api/session/totp"))
            .cookie(&token)
            .json(proof)
            .send()
            .await;
        assert_eq!(answer.status(), StatusCode::FORBIDDEN);
    }
    let fields = |method| {
        [
            ("user_id", id.as_str()),
            ("what", "turning TOTP on"),
            ("method", method),
        ]
    };
    let (by_passkey, by_password) = (fields("passkey"), fields("password"));
    let row = |message, fields| Expected {
        actor: "member",
        actor_id: Some(&id),
        target: REAUTH,
        message,
        fields,
    };
    const WRONG: &str = "re-authentication refused: the password is wrong";
    refused(
        &app,
        &[
            row(
                "re-authentication refused: the passkey was not accepted",
                &by_passkey,
            ),
            row(WRONG, &by_password),
            row(WRONG, &by_password),
        ],
    )
    .await;
}

#[tokio::test]
async fn a_password_changed_under_its_own_change() {
    let app = harness().await;
    let (token, secret, _) = with_totp(&app, "member").await;
    let id = app.user_id("member").await;
    let change = "UPDATE users SET password_hash = 'changed'";
    trigger(&app, "UPDATE ON totp", change).await;
    let answer = app
        .put("/api/session/password")
        .cookie(&token)
        .json(json!({
            "current_password": Harness::PASSWORD, "new_password": Harness::NEW_PASSWORD,
            "code": code_at(&secret, 30), "browser_time": now(),
        }))
        .send()
        .await;
    assert_eq!(answer.status(), StatusCode::CONFLICT);
    refused(
        &app,
        &[Expected {
            actor: "member",
            actor_id: Some(&id),
            target: "wslib_appliance_https::routes::session",
            message: "password change refused: the password changed after it was verified",
            fields: &[("user_id", &id)],
        }],
    )
    .await;
}

#[tokio::test]
async fn a_reset_aimed_at_the_callers_own_account() {
    let app = Harness::builder().users_routes().build().await;
    let token = app.admin("admin").await;
    let id = app.user_id("admin").await;
    let answer = app
        .put(&format!("/api/users/{id}/password"))
        .cookie(&token)
        .json(json!({ "password": Harness::NEW_PASSWORD }))
        .send()
        .await;
    assert_eq!(answer.status(), StatusCode::FORBIDDEN);
    refused(
        &app,
        &[Expected {
            actor: "admin",
            actor_id: Some(&id),
            target: "wslib_appliance_https::routes::users",
            message: "password reset refused: aimed at the caller's own account",
            fields: &[("user_id", &id)],
        }],
    )
    .await;
}

#[tokio::test]
async fn every_refused_password_answers_byte_for_byte_alike() {
    for accept in ["application/json", "text/html"] {
        let app = Harness::new().await;
        app.create("member", Role::Viewer).await;
        let disabled = app.create("disabled", Role::Viewer).await;
        app.store().set_enabled(&disabled, false).await.unwrap();
        let corrupt = app.create("corrupt", Role::Viewer).await;
        let garbage = "not a phc string";
        app.store().set_password(&corrupt, garbage).await.unwrap();
        disable_at_issue(&app).await;
        let over_long = "x".repeat(MAX_PASSWORD_BYTES + 1);

        let mut answers = Vec::new();
        for (username, password) in [
            ("nobody", Harness::PASSWORD),
            ("member", "not it"),
            ("member", &over_long),
            ("corrupt", Harness::PASSWORD),
            ("disabled", Harness::PASSWORD),
            ("member", Harness::PASSWORD),
        ] {
            let answer = app
                .post("/api/session")
                .header("accept", accept)
                .json(json!({ "username": username, "password": password }))
                .send()
                .await;
            let (status, headers) = (answer.status(), answer.headers().clone());
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{username}");
            answers.push((status, headers, body_bytes(answer).await));
        }
        assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_disconnects_mid_refusal_still_leaves_its_row() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Store::open(dir.path().join("appliance.db"), None)
        .await
        .unwrap();
    let app = Harness::builder().store(store.clone()).build().await;

    let held = store.begin().await.expect("the write lock");
    let request = app
        .post("/api/session")
        .json(json!({ "username": "nobody", "password": Harness::PASSWORD }));
    let answering = tokio::spawn(request.send());
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut blocked_since = None;
    while blocked_since.is_none_or(|at: Instant| at.elapsed() < Duration::from_millis(100)) {
        assert!(Instant::now() < deadline, "the row's write never blocked");
        let in_use = store.pool().size() as usize - store.pool().num_idle();
        blocked_since = (in_use >= 2).then(|| blocked_since.unwrap_or_else(Instant::now));
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    answering.abort();
    let _ = answering.await;
    held.commit().await.expect("release");

    app.audit_row("sign-in refused: no such account").await;
}
