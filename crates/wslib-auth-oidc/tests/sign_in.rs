mod common;

use std::collections::HashMap;
use std::error::Error as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{counting, install_providers, serving};
use serde_json::json;
use wslib_auth_oidc::testing::FakeIssuer;
use wslib_auth_oidc::{
    Callback, ClientAuth, Discovered, DiscoveryError, NotPending, Provider, RefusedAt, Secret,
    SignInError, discover,
};

const REDIRECT: &str = "https://app.example/callback?from=issuer";

#[derive(Debug, serde::Deserialize, PartialEq)]
struct Claims {
    sub: String,
    email: Option<String>,
}

async fn started() -> FakeIssuer {
    install_providers();
    FakeIssuer::start().await.unwrap()
}

fn confidential_at(issuer: &FakeIssuer, endpoints: &Discovered) -> Provider {
    Provider::new(
        reqwest::Client::new(),
        endpoints,
        issuer.client_id(),
        REDIRECT,
    )
    .with_client_secret(issuer.client_secret())
}

fn confidential(issuer: &FakeIssuer) -> Provider {
    confidential_at(issuer, &issuer.discovered())
}

fn public(issuer: &FakeIssuer) -> Provider {
    Provider::new(
        reqwest::Client::new(),
        &issuer.discovered(),
        issuer.public_client_id(),
        REDIRECT,
    )
}

async fn sign_in(issuer: &FakeIssuer, provider: &Provider) -> Result<Claims, SignInError> {
    let begun = provider.begin()?;
    let callback = issuer.visit(&begun.url).await;
    provider.finish(&callback, Some(&begun.pending)).await
}

fn why_not_pending(result: Result<Claims, SignInError>) -> NotPending {
    match result {
        Err(SignInError::NotPending { why }) => why,
        other => panic!("{other:?}"),
    }
}

fn why_rejected(result: Result<Claims, SignInError>) -> String {
    match result {
        Err(SignInError::Rejected { why, .. }) => why,
        other => panic!("{other:?}"),
    }
}

/// A sign-in whose token endpoint answers `status` and `body`.
async fn exchanged(status: u16, body: &str) -> SignInError {
    let issuer = started().await;
    let mut endpoints = issuer.discovered();
    endpoints.token_endpoint = serving("/token", status, |_| body.into()).await + "/token";
    sign_in(&issuer, &confidential_at(&issuer, &endpoints))
        .await
        .expect_err(body)
}

#[tokio::test]
async fn the_fake_issuers_document_is_what_it_says_was_discovered() {
    let issuer = started().await;
    let found = discover(&reqwest::Client::new(), issuer.issuer())
        .await
        .unwrap();
    assert_eq!(found, issuer.discovered());
}

#[tokio::test]
async fn a_confidential_client_signs_in_and_gets_its_own_claims_type() {
    let issuer = started().await;
    issuer.sign_in_as(json!({"sub": "user-7", "email": "seven@example.com"}));
    let claims = sign_in(&issuer, &confidential(&issuer)).await.unwrap();
    assert_eq!(
        claims,
        Claims {
            sub: "user-7".into(),
            email: Some("seven@example.com".into()),
        }
    );
}

#[tokio::test]
async fn a_public_client_signs_in_by_pkce_alone() {
    let issuer = started().await;
    let claims = sign_in(&issuer, &public(&issuer)).await.unwrap();
    assert_eq!(claims.sub, "user-1");
}

#[tokio::test]
async fn a_secret_with_reserved_characters_signs_in_by_basic() {
    let issuer = started().await;
    let mut endpoints = issuer.discovered();
    endpoints.client_auth = ClientAuth::Basic;
    sign_in(&issuer, &confidential_at(&issuer, &endpoints))
        .await
        .unwrap();
}

#[tokio::test]
async fn the_authorisation_url_has_the_scopes_and_extra_parameters() {
    let issuer = started().await;
    let mut endpoints = issuer.discovered();
    endpoints.authorisation_endpoint += "?tenant=one";
    let provider = confidential_at(&issuer, &endpoints)
        .with_scopes("openid groups")
        .with_authorise_param("prompt", "select_account")
        .with_authorise_param("login_hint", "a+b@example.com");
    let begun = provider.begin().unwrap();
    let url = reqwest::Url::parse(&begun.url).unwrap();
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    for (name, value) in [
        ("tenant", "one"),
        ("response_type", "code"),
        ("client_id", issuer.client_id()),
        ("redirect_uri", REDIRECT),
        ("scope", "openid groups"),
        ("code_challenge_method", "S256"),
        ("prompt", "select_account"),
        ("login_hint", "a+b@example.com"),
    ] {
        assert_eq!(query[name], value, "{name}");
    }
    let seed = begun.pending.expose().split('.').next().unwrap();
    assert!(!begun.url.contains(seed));
}

#[tokio::test]
async fn a_callback_from_another_browser_is_not_pending() {
    let issuer = started().await;
    let provider = confidential(&issuer);
    let callback = issuer.visit(&provider.begin().unwrap().url).await;
    let theirs = provider.begin().unwrap().pending;
    assert_eq!(
        why_not_pending(provider.finish(&callback, None).await),
        NotPending::Missing
    );
    assert_eq!(
        why_not_pending(provider.finish(&callback, Some(&theirs)).await),
        NotPending::StateMismatch
    );
}

#[tokio::test]
async fn a_callback_without_a_state_is_not_pending() {
    let issuer = started().await;
    let provider = confidential(&issuer);
    let begun = provider.begin().unwrap();
    let callback = Callback {
        state: None,
        ..issuer.visit(&begun.url).await
    };
    assert_eq!(
        why_not_pending(provider.finish(&callback, Some(&begun.pending)).await),
        NotPending::StateMismatch
    );
}

#[tokio::test]
async fn an_expired_sign_in_is_not_pending() {
    let issuer = started().await;
    let provider = confidential(&issuer).with_pending_for(Duration::ZERO);
    assert_eq!(
        why_not_pending(sign_in(&issuer, &provider).await),
        NotPending::Expired
    );
}

#[tokio::test]
async fn a_garbage_cookie_is_unreadable() {
    let issuer = started().await;
    let provider = confidential(&issuer);
    let callback = issuer.visit(&provider.begin().unwrap().url).await;
    for cookie in ["", "garbage", "seed.", "seed.soon", "seed.1.2"] {
        let result = provider.finish(&callback, Some(&Secret::new(cookie))).await;
        assert_eq!(why_not_pending(result), NotPending::Unreadable, "{cookie}");
    }
}

#[tokio::test]
async fn a_forged_error_callback_is_not_the_issuer_refusing() {
    let issuer = started().await;
    let provider = confidential(&issuer);
    let begun = provider.begin().unwrap();
    let forged = Callback {
        state: Some("guessed".into()),
        error: Some("access_denied".into()),
        ..Callback::default()
    };
    assert_eq!(
        why_not_pending(provider.finish(&forged, Some(&begun.pending)).await),
        NotPending::StateMismatch
    );
}

#[tokio::test]
async fn a_user_declining_is_refused_at_authorisation() {
    let issuer = started().await;
    let provider = confidential(&issuer);
    issuer.refuse_next("access_denied");
    let refused = sign_in(&issuer, &provider).await.expect_err("declined");
    assert!(
        matches!(&refused, SignInError::Refused { at: RefusedAt::Authorisation, error, .. }
            if error == "access_denied"),
        "{refused:?}"
    );
    assert_eq!(
        refused.to_string(),
        r#"the issuer's authorisation endpoint refused: "access_denied" ("the fake issuer was told to refuse")"#
    );
    sign_in(&issuer, &provider)
        .await
        .expect("only the next is refused");
}

#[tokio::test]
async fn a_callback_with_neither_a_code_nor_an_error_is_rejected() {
    let issuer = started().await;
    let provider = confidential(&issuer);
    let begun = provider.begin().unwrap();
    let callback = Callback {
        code: None,
        ..issuer.visit(&begun.url).await
    };
    let result = provider.finish(&callback, Some(&begun.pending)).await;
    assert_eq!(
        why_rejected(result),
        "the callback has neither a code nor an error"
    );
}

#[tokio::test]
async fn a_wrong_client_secret_is_refused_at_the_token_endpoint_and_never_shown() {
    let issuer = started().await;
    for client_auth in [ClientAuth::Post, ClientAuth::Basic] {
        let mut endpoints = issuer.discovered();
        endpoints.client_auth = client_auth;
        let provider = confidential_at(&issuer, &endpoints).with_client_secret("hunter2".into());
        let refused = sign_in(&issuer, &provider).await.expect_err("wrong secret");
        assert!(
            matches!(&refused, SignInError::Refused { at: RefusedAt::Token, error, .. }
                if error == "invalid_client"),
            "{refused:?}"
        );
        assert!(!format!("{refused} {refused:?}").contains("hunter2"));
    }
}

#[tokio::test]
async fn a_code_used_twice_is_refused() {
    let issuer = started().await;
    let provider = confidential(&issuer);
    let begun = provider.begin().unwrap();
    let callback = issuer.visit(&begun.url).await;
    let pending = Some(&begun.pending);
    provider.finish::<Claims>(&callback, pending).await.unwrap();
    let refused = provider.finish::<Claims>(&callback, pending).await;
    assert!(
        matches!(&refused, Err(SignInError::Refused { at: RefusedAt::Token, error, .. })
            if error == "invalid_grant"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn an_issuer_down_at_the_exchange_is_unavailable_and_keeps_reqwests_error() {
    let issuer = started().await;
    let provider = confidential(&issuer);
    let begun = provider.begin().unwrap();
    let callback = issuer.visit(&begun.url).await;
    issuer.go_down();
    let failed = provider
        .finish::<Claims>(&callback, Some(&begun.pending))
        .await
        .expect_err("down");
    let url = issuer.discovered().token_endpoint;
    assert_eq!(
        failed.to_string(),
        format!("the issuer at {url} is unavailable: the request failed")
    );
    assert!(failed.source().expect("a cause").is::<reqwest::Error>());
    assert!(!format!("{failed:?}").contains(issuer.client_secret().expose()));
    issuer.come_up();
    provider
        .finish::<Claims>(&callback, Some(&begun.pending))
        .await
        .expect("the code is still good");
}

#[tokio::test]
async fn a_failing_or_unintelligible_token_endpoint_is_unavailable() {
    for (status, body, why) in [
        (
            500,
            r#"{"error":"server_error"}"#,
            "HTTP 500 Internal Server Error",
        ),
        (404, "{}", "HTTP 404 Not Found"),
        (200, "<html>", "it is not JSON"),
    ] {
        match exchanged(status, body).await {
            SignInError::Unavailable { why: found, .. } => assert_eq!(found, why),
            other => panic!("{status} {body}: {other:?}"),
        }
    }
    let not_json = exchanged(200, "<html>").await;
    assert!(
        not_json
            .source()
            .expect("a cause")
            .is::<serde_json::Error>()
    );
}

#[tokio::test]
async fn a_token_response_without_an_id_token_is_rejected() {
    let refused = exchanged(200, r#"{"access_token":"x"}"#).await;
    assert_eq!(
        refused.to_string(),
        "sign-in rejected: the token response has no ID token"
    );
}

#[tokio::test]
async fn an_authorisation_endpoint_that_is_not_a_url_is_unavailable() {
    let issuer = started().await;
    let mut endpoints = issuer.discovered();
    endpoints.authorisation_endpoint = "/authorise".into();
    let failed = confidential_at(&issuer, &endpoints)
        .begin()
        .expect_err("no scheme");
    assert_eq!(
        failed.to_string(),
        "the issuer at /authorise is unavailable: it is not a URL"
    );
    assert!(failed.source().is_some());
}

#[tokio::test]
async fn an_id_token_with_another_nonce_is_rejected() {
    let issuer = started().await;
    issuer.sign_in_as(json!({"nonce": "another"}));
    assert_eq!(
        why_rejected(sign_in(&issuer, &confidential(&issuer)).await),
        "the ID token's nonce is not this sign-in's"
    );
}

#[tokio::test]
async fn an_id_token_for_another_audience_is_rejected_with_jsonwebtokens_error() {
    let issuer = started().await;
    issuer.sign_in_as(json!({"aud": "another-client"}));
    let refused = sign_in(&issuer, &confidential(&issuer))
        .await
        .expect_err("another audience");
    assert_eq!(refused.to_string(), "sign-in rejected: it does not verify");
    let source = refused.source().expect("a cause");
    assert_eq!(
        source
            .downcast_ref::<jsonwebtoken::errors::Error>()
            .expect("typed")
            .kind(),
        &jsonwebtoken::errors::ErrorKind::InvalidAudience
    );
}

#[tokio::test]
async fn claims_that_dont_fit_are_rejected_with_serdes_error() {
    let issuer = started().await;
    issuer.sign_in_as(json!({"email": 7}));
    let refused = sign_in(&issuer, &confidential(&issuer))
        .await
        .expect_err("a number");
    assert_eq!(
        refused.to_string(),
        "sign-in rejected: the claims don't fit"
    );
    assert!(refused.source().expect("a cause").is::<serde_json::Error>());
}

#[tokio::test]
async fn a_sign_in_finishes_on_another_provider_with_the_same_settings() {
    let issuer = started().await;
    let begun = confidential(&issuer).begin().unwrap();
    let callback = issuer.visit(&begun.url).await;
    confidential(&issuer)
        .finish::<Claims>(&callback, Some(&begun.pending))
        .await
        .unwrap();
}

#[tokio::test]
async fn sign_in_survives_the_issuer_rotating_its_key() {
    let issuer = started().await;
    let provider = confidential(&issuer);
    sign_in(&issuer, &provider).await.unwrap();
    issuer.rotate_key();
    sign_in(&issuer, &provider).await.unwrap();
}

/// A provider that has just fetched a JWKS without the issuer's key, and the
/// count of its fetches.
async fn without_the_key(issuer: &FakeIssuer) -> (Provider, Arc<AtomicUsize>) {
    let jwk = include_str!("../src/testing/keys/b.jwk.json");
    let (base, fetches) = counting("/keys", 200, Duration::from_millis(100), |_| {
        format!(r#"{{"keys":[{jwk}]}}"#)
    })
    .await;
    let mut endpoints = issuer.discovered();
    endpoints.jwks_uri = base + "/keys";
    let provider = confidential_at(issuer, &endpoints);
    provider.verifier().refresh().await.unwrap();
    (provider, fetches)
}

#[tokio::test]
async fn a_key_the_fresh_jwks_still_lacks_is_rejected_after_one_fetch() {
    let issuer = started().await;
    let (provider, fetches) = without_the_key(&issuer).await;
    assert_eq!(
        why_rejected(sign_in(&issuer, &provider).await),
        r#"the issuer's JWKS has no key "a""#
    );
    assert_eq!(fetches.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn sign_ins_missing_a_key_together_share_one_fetch() {
    let issuer = started().await;
    let (provider, fetches) = without_the_key(&issuer).await;
    let (one, other) = tokio::join!(sign_in(&issuer, &provider), sign_in(&issuer, &provider));
    why_rejected(one);
    why_rejected(other);
    assert_eq!(fetches.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn a_client_the_issuer_knows_checks_out() {
    let issuer = started().await;
    for client_auth in [ClientAuth::Post, ClientAuth::Basic] {
        let mut endpoints = issuer.discovered();
        endpoints.client_auth = client_auth;
        confidential_at(&issuer, &endpoints)
            .check_client()
            .await
            .unwrap();
    }
    public(&issuer).check_client().await.unwrap();
}

#[tokio::test]
async fn a_wrong_client_secret_does_not_check_out() {
    let issuer = started().await;
    for client_auth in [ClientAuth::Post, ClientAuth::Basic] {
        let mut endpoints = issuer.discovered();
        endpoints.client_auth = client_auth;
        let refused = confidential_at(&issuer, &endpoints)
            .with_client_secret("hunter2".into())
            .check_client()
            .await;
        assert!(
            matches!(&refused, Err(SignInError::Refused { at: RefusedAt::Token, error, .. })
                if error == "invalid_client"),
            "{refused:?}"
        );
    }
}

#[tokio::test]
async fn a_client_cannot_be_checked_while_the_issuer_is_down() {
    let issuer = started().await;
    issuer.go_down();
    let failed = confidential(&issuer).check_client().await;
    assert!(
        matches!(failed, Err(SignInError::Unavailable { .. })),
        "{failed:?}"
    );
}

#[tokio::test]
async fn an_issuer_that_accepts_a_made_up_code_is_rejected() {
    let issuer = started().await;
    let mut endpoints = issuer.discovered();
    endpoints.token_endpoint = serving("/token", 200, |_| "{}".into()).await + "/token";
    let refused = confidential_at(&issuer, &endpoints).check_client().await;
    assert!(
        matches!(&refused, Err(SignInError::Rejected { why, .. })
            if why == "the issuer accepted a made-up code"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn the_fake_issuer_can_answer_discovery_with_something_else() {
    let issuer = started().await;
    issuer.discovery_answers("<html>");
    let failed = discover(&reqwest::Client::new(), issuer.issuer()).await;
    assert!(
        matches!(failed, Err(DiscoveryError::NotOidc { .. })),
        "{failed:?}"
    );
}

#[test]
fn a_provider_is_shared_between_tasks() {
    fn shared<T: Send + Sync>() {}
    shared::<Provider>();
}
