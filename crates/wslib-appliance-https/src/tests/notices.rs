//! What sign-in tells the app beside its audit rows, and that no client can
//! read it from the answer.

use std::error::Error;

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde_json::{Value, json};
use wslib_appliance_auth::{AuthError, Ceremony, NotRehashed, PasskeyRefusal, UnreadableHash};
use wslib_appliance_store::sqlx;
use wslib_appliance_types::passkey::CreationOptions;
use wslib_appliance_types::{MAX_PASSWORD_BYTES, Role};

use super::factors::{
    ORIGIN, at_box, code_at, code_step, harness, now, pending, reauthentication_options,
    registered, registration_options, sign_in_options, with_totp,
};
use crate::testing::{Harness, SoftPasskey, body_bytes, body_json};
use crate::{Notice, Severity};

async fn planted(app: &Harness, sql: &str) {
    let changed = sqlx::query(sql).execute(app.store().pool()).await.unwrap();
    assert_eq!(changed.rows_affected(), 1, "{sql}");
}

type Answer = (StatusCode, HeaderMap, Bytes);

async fn whole(answer: Response) -> Answer {
    let (status, headers) = (answer.status(), answer.headers().clone());
    (status, headers, body_bytes(answer).await)
}

/// The one notice told since the last call, at `severity`.
fn told(app: &Harness, severity: Severity) -> Notice {
    let mut told = app.notices();
    assert_eq!(told.len(), 1, "{told:?}");
    let notice = told.remove(0);
    assert_eq!(notice.severity(), severity, "{notice}");
    if let Some(source) = notice.source() {
        assert!(!notice.to_string().contains(&source.to_string()));
    }
    notice
}

async fn sign_in(app: &Harness, password: &str) -> Answer {
    let body = json!({ "username": "member", "password": password });
    whole(app.post("/api/session").json(body).send().await).await
}

#[tokio::test]
async fn an_apps_own_callback_hears_what_the_harness_keeps() {
    let (tell, heard) = std::sync::mpsc::channel();
    let app = Harness::builder()
        .on_notice(move |notice| drop(tell.send(notice.to_string())))
        .build()
        .await;
    app.signed_in("member", Role::Viewer).await;
    app.notices();
    heard.try_iter().for_each(drop);

    sign_in(&app, &"x".repeat(MAX_PASSWORD_BYTES + 1)).await;
    let kept = told(&app, Severity::Warning).to_string();
    assert_eq!(heard.try_iter().filter(|said| *said == kept).count(), 1);
}

#[tokio::test]
async fn a_password_that_cannot_verify_is_told_at_sign_in_and_as_proof() {
    let app = Harness::new().await;
    let token = app.signed_in("member", Role::Viewer).await;
    let id = app.user_id("member").await;
    let prove = async |password: &str| {
        let body = json!({ "current_password": password, "new_password": "a whole new password" });
        let request = app.put("/api/session/password").cookie(&token).json(body);
        whole(request.send().await).await
    };
    app.notices();
    let wrong = (sign_in(&app, "not it").await, prove("not it").await);
    assert!(app.notices().is_empty(), "the audit log has it");

    let over_long = "s3cr3t".repeat(MAX_PASSWORD_BYTES);
    assert_eq!(sign_in(&app, &over_long).await, wrong.0);
    let at_sign_in = told(&app, Severity::Warning);
    assert_eq!(prove(&over_long).await, wrong.1);
    for notice in [at_sign_in, told(&app, Severity::Warning)] {
        assert!(
            matches!(&notice, Notice::PasswordOverLong { user_id } if *user_id == id),
            "{notice:?}"
        );
        assert!(!format!("{notice} {notice:?}").contains("s3cr3t"));
    }

    planted(&app, "UPDATE users SET password_hash = '$argon2id$s3cr3t'").await;
    assert_eq!(sign_in(&app, Harness::PASSWORD).await, wrong.0);
    let at_sign_in = told(&app, Severity::Error);
    assert_eq!(prove(Harness::PASSWORD).await, wrong.1);
    for notice in [at_sign_in, told(&app, Severity::Error)] {
        assert!(
            matches!(&notice, Notice::PasswordHashUnreadable { user_id, .. } if *user_id == id),
            "{notice:?}"
        );
        let source = notice.source().expect("the reason");
        assert!(source.is::<UnreadableHash>(), "{source:?}");
        let because = source.source().expect("the parser's error");
        assert!(!format!("{notice} {notice:?} {because}").contains("s3cr3t"));
    }
}

#[tokio::test]
async fn a_weak_hash_left_as_it_was_is_told_and_the_sign_in_stands() {
    const WEAK: &str = "$argon2id$v=19$m=8192,t=1,p=1$+uybDU2NtBoGgAnkxKZNcw$\
                        1u9I1O+Sy58/3m++vRqSlZxB+w6KChDjox0kKAgquYo";
    let app = Harness::new().await;
    let user = app.store().create_user("member", WEAK, Role::Viewer);
    let id = user.await.unwrap().id;
    let refuse = "CREATE TRIGGER refused BEFORE UPDATE OF password_hash ON users \
                  BEGIN SELECT RAISE(ABORT, 'full'); END";
    sqlx::query(refuse)
        .execute(app.store().pool())
        .await
        .unwrap();
    app.notices();

    assert_eq!(sign_in(&app, Harness::PASSWORD).await.0, StatusCode::OK);
    let notice = told(&app, Severity::Warning);
    let Notice::PasswordNotRehashed { user_id, source } = &notice else {
        panic!("{notice:?}");
    };
    assert_eq!(*user_id, id);
    let cause = source.source().and_then(|e| e.downcast_ref());
    assert!(matches!(cause, Some(AuthError::Store(_))), "{source:?}");
    assert!(!format!("{notice:?}").contains("argon2id"), "{notice:?}");

    let changed = Notice::PasswordNotRehashed {
        user_id: id,
        source: NotRehashed::PasswordChanged,
    };
    assert_eq!(changed.severity(), Severity::Info);
}

#[tokio::test]
async fn an_unreadable_totp_key_is_told_and_answers_as_a_wrong_code_does() {
    let app = harness().await;
    let (token, secret, _) = with_totp(&app, "member").await;
    let id = app.user_id("member").await;
    let waiting = pending(&app, "member").await;
    let off = json!({ "code": "nonsense", "browser_time": now() });
    let turn_off = async || {
        let request = app.post("/api/session/totp/off").cookie(&token);
        whole(request.json(off.clone()).send().await).await
    };
    let wrong = whole(code_step(&app, &waiting, "nonsense", now()).await).await;
    let wrong_off = turn_off().await;
    assert_eq!(wrong.0, StatusCode::FORBIDDEN);
    app.notices();

    planted(&app, "UPDATE totp SET secret = 'AAAA'").await;
    let right = code_at(&secret, 30);
    let unreadable = whole(code_step(&app, &waiting, &right, now()).await).await;
    assert_eq!(unreadable, wrong);
    let at_sign_in = told(&app, Severity::Error);
    assert_eq!(turn_off().await, wrong_off);
    for notice in [at_sign_in, told(&app, Severity::Error)] {
        assert!(
            matches!(&notice, Notice::TotpKeyUnreadable { user_id } if *user_id == id),
            "{notice:?}"
        );
    }
    app.audit_row("sign-in with a TOTP code refused: the code is wrong")
        .await;
}

#[tokio::test]
async fn a_session_proved_before_its_accounts_sessions_ended_is_told_and_answers_as_none() {
    let app = Harness::new().await;
    let token = app.signed_in("member", Role::Viewer).await;
    let ask = async |token: &str| whole(app.get("/api/session").cookie(token).send().await).await;
    app.notices();
    let unknown = ask("nobody's").await;
    assert_eq!(unknown.0, StatusCode::UNAUTHORIZED);
    assert!(app.notices().is_empty(), "nothing but a stale cookie");

    let ended = "UPDATE users SET sessions_valid_from = '2999-01-01T00:00:00.000000Z'";
    planted(&app, ended).await;
    assert_eq!(ask(&token).await, unknown);
    let notice = told(&app, Severity::Info);
    assert!(
        matches!(&notice, Notice::EndedSessionRefused { user } if user.username == "member"),
        "{notice:?}"
    );
    assert!(!format!("{notice:?}").contains(&token));
}

/// The refusal `notice` keeps, and the ceremony it was refused at.
fn refusal(notice: &Notice) -> (Ceremony, &PasskeyRefusal) {
    let Notice::PasskeyRefused { ceremony, .. } = notice else {
        panic!("{notice:?}");
    };
    let source = notice.source().and_then(|e| e.downcast_ref());
    (*ceremony, source.expect("the refusal, typed"))
}

#[tokio::test]
async fn a_refused_passkey_is_told_with_its_check_and_an_unreadable_one_as_an_error() {
    let app = harness().await;
    let token = app.signed_in("member", Role::Viewer).await;
    let mut passkey = SoftPasskey::new();
    let made = registered(&app, &token, &mut passkey, "Key").await;
    let sign_in = async |credential: Value| {
        let request = at_box(app.post("/api/session/passkey")).json(credential);
        whole(request.send().await).await
    };
    let prove = async |credential: Value| {
        let request = at_box(app.post("/api/session/totp")).cookie(&token);
        let proof = json!({ "passkey": credential });
        whole(request.json(proof).send().await).await
    };
    let mut forged = passkey.answer(&sign_in_options(&app).await, ORIGIN);
    forged.response.signature = "AAAA".into();
    let sound = passkey.answer(&sign_in_options(&app).await, ORIGIN);
    let again = passkey.answer(&reauthentication_options(&app, &token).await, ORIGIN);
    app.notices();

    let refused = sign_in(json!(forged)).await;
    assert_eq!(refused.0, StatusCode::UNAUTHORIZED);
    let notice = told(&app, Severity::Warning);
    assert!(
        matches!(
            refusal(&notice),
            (Ceremony::SignIn, PasskeyRefusal::Answer(_))
        ),
        "{notice:?}"
    );

    planted(&app, "UPDATE passkeys SET public_key = x'00'").await;
    assert_eq!(sign_in(json!(sound)).await, refused);
    let at_sign_in = told(&app, Severity::Error);
    assert_eq!(prove(json!(again)).await.0, StatusCode::FORBIDDEN);
    let as_proof = told(&app, Severity::Error);
    for (notice, at) in [
        (at_sign_in, Ceremony::SignIn),
        (as_proof, Ceremony::Reauthentication),
    ] {
        let (ceremony, refusal) = refusal(&notice);
        assert_eq!(ceremony, at);
        assert!(
            matches!(refusal, PasskeyRefusal::UnreadableKey { passkey_id, .. } if made["id"] == **passkey_id),
            "{notice:?}"
        );
    }
}

#[tokio::test]
async fn a_counter_that_did_not_move_is_told_with_the_account_and_the_passkey() {
    let app = harness().await;
    let token = app.signed_in("member", Role::Viewer).await;
    let mut passkey = SoftPasskey::new();
    let made = registered(&app, &token, &mut passkey, "Key").await;
    let earlier = passkey.answer(&sign_in_options(&app).await, ORIGIN);
    let later = passkey.answer(&sign_in_options(&app).await, ORIGIN);
    app.notices();
    for assertion in [later, earlier] {
        let request = at_box(app.post("/api/session/passkey"));
        request.json(json!(assertion)).send().await;
    }
    let id = app.user_id("member").await;
    let notice = told(&app, Severity::Warning);
    assert!(
        matches!(
            &notice,
            Notice::PasskeyCounterDidNotMove { ceremony: Ceremony::SignIn, user_id, passkey_id }
                if *user_id == id && made["id"] == **passkey_id
        ),
        "{notice:?}"
    );
}

#[tokio::test]
async fn a_refused_registration_answers_the_one_sentence_and_is_told_with_its_check() {
    let app = harness().await;
    let token = app.signed_in("member", Role::Viewer).await;
    let proof = json!({ "password": Harness::PASSWORD });
    let options = registration_options(&app, &token, proof).await;
    let options: CreationOptions = serde_json::from_value(body_json(options).await).unwrap();
    let elsewhere = SoftPasskey::new().register(&options, "https://elsewhere.local");
    app.notices();
    let refused = at_box(app.post("/api/session/passkeys"))
        .cookie(&token)
        .json(json!({ "name": "Key", "credential": elsewhere }))
        .send()
        .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let body = body_bytes(refused).await;
    assert_eq!(body, br#"{"error":"the passkey was not accepted"}"#[..]);
    let notice = told(&app, Severity::Warning);
    assert!(
        matches!(
            refusal(&notice),
            (Ceremony::Registration, PasskeyRefusal::Answer(_))
        ),
        "{notice:?}"
    );
}
