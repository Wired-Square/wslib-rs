mod common;

use std::error::Error as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{install_providers, serving};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use wslib_auth_oidc::{
    ClientAuth, Discovered, DiscoveryError, UnknownClientAuth, Verifier, discover, discover_within,
};

const PATH: &str = "/.well-known/openid-configuration";

fn document(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorise"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/keys"),
        "id_token_signing_alg_values_supported": ["ES256", "RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
    })
}

/// The document less the members `changes` has null, and with its others.
async fn issuer_with(changes: Value) -> String {
    serving(PATH, 200, |issuer| {
        let mut document = document(issuer);
        for (name, value) in changes.as_object().unwrap() {
            document[name] = value.clone();
        }
        document.to_string()
    })
    .await
}

/// An issuer that never answers, or once its listener drops, isn't there.
async fn silent() -> (TcpListener, String) {
    install_providers();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    (listener, issuer)
}

async fn found_at(issuer: &str) -> Result<Discovered, DiscoveryError> {
    discover(&reqwest::Client::new(), issuer).await
}

#[tokio::test]
async fn an_issuers_endpoints_are_read_from_its_document() {
    let issuer = issuer_with(json!({})).await;
    assert_eq!(
        found_at(&issuer).await.unwrap(),
        Discovered::new(
            &issuer,
            format!("{issuer}/authorise"),
            format!("{issuer}/token"),
            format!("{issuer}/keys"),
            ClientAuth::Post,
        )
    );
}

#[tokio::test]
async fn an_issuer_ending_in_a_slash_keeps_it_but_the_url_does_not_double_it() {
    let issuer = serving(PATH, 200, |base| document(&format!("{base}/")).to_string()).await + "/";
    assert_eq!(found_at(&issuer).await.unwrap().issuer, issuer);
}

#[tokio::test]
async fn basic_is_used_when_post_is_not_listed() {
    for methods in [json!(null), json!(["client_secret_basic"]), json!([])] {
        let issuer =
            issuer_with(json!({"token_endpoint_auth_methods_supported": methods.clone()})).await;
        let found = found_at(&issuer).await.unwrap();
        assert_eq!(found.client_auth, ClientAuth::Basic, "{methods}");
    }
}

#[tokio::test]
async fn a_closed_port_is_unreachable_and_keeps_reqwests_error() {
    let (listener, issuer) = silent().await;
    drop(listener);
    let failed = found_at(&issuer).await.expect_err("nothing listens");
    assert!(matches!(failed, DiscoveryError::Unreachable { .. }));
    assert_eq!(
        failed.to_string(),
        format!("the discovery document at {issuer}{PATH} is unavailable: the request failed")
    );
    assert!(failed.source().expect("a cause").is::<reqwest::Error>());
}

#[tokio::test]
async fn a_silent_issuer_is_unreachable_once_the_timeout_passes() {
    let (_listener, issuer) = silent().await;
    let failed = discover_within(&reqwest::Client::new(), &issuer, Duration::from_millis(50))
        .await
        .expect_err("no answer");
    let source = failed.source().expect("a cause");
    assert!(
        source
            .downcast_ref::<reqwest::Error>()
            .expect("typed")
            .is_timeout()
    );
}

#[test]
fn a_client_auth_is_written_and_read_by_its_openid_name() {
    for (auth, name) in [
        (ClientAuth::Post, "client_secret_post"),
        (ClientAuth::Basic, "client_secret_basic"),
    ] {
        assert_eq!(auth.to_string(), name);
        assert_eq!(name.parse(), Ok(auth));
    }
    let unknown = "private_key_jwt".parse::<ClientAuth>().expect_err("other");
    assert_eq!(unknown, UnknownClientAuth("private_key_jwt".into()));
    assert_eq!(
        unknown.to_string(),
        r#"unknown client authentication method "private_key_jwt""#
    );
}

#[tokio::test]
async fn a_mistyped_issuer_path_is_not_oidc() {
    let issuer = issuer_with(json!({})).await + "/mistyped";
    let failed = found_at(&issuer).await.expect_err("a 404");
    assert!(
        matches!(&failed, DiscoveryError::NotOidc { url, why, source: None }
            if *url == format!("{issuer}{PATH}") && why == "HTTP 404 Not Found"),
        "{failed:?}"
    );
}

#[tokio::test]
async fn a_server_error_is_unreachable() {
    let issuer = serving(PATH, 503, |_| "{}".into()).await;
    let failed = found_at(&issuer).await.expect_err("a 503");
    assert!(matches!(failed, DiscoveryError::Unreachable { .. }));
    assert!(failed.to_string().ends_with("HTTP 503 Service Unavailable"));
    assert!(failed.source().is_none());
}

#[tokio::test]
async fn a_page_that_is_not_json_is_not_oidc_and_keeps_serdes_error() {
    let issuer = serving(PATH, 200, |_| "<html>".into()).await;
    let failed = found_at(&issuer).await.expect_err("a page");
    assert!(matches!(failed, DiscoveryError::NotOidc { .. }));
    assert_eq!(
        failed.to_string(),
        format!("{issuer}{PATH} is not a usable discovery document: it is not JSON")
    );
    assert!(failed.source().expect("a cause").is::<serde_json::Error>());
}

#[tokio::test]
async fn a_document_missing_a_member_is_not_oidc_and_names_it() {
    for name in [
        "issuer",
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
    ] {
        let failed = found_at(&issuer_with(json!({name: null})).await)
            .await
            .expect_err(name);
        assert!(
            matches!(&failed, DiscoveryError::NotOidc { why, .. } if *why == format!("it has no `{name}`")),
            "{failed}"
        );
    }
}

#[tokio::test]
async fn an_issuer_that_does_not_offer_rs256_is_not_oidc() {
    let alg = "id_token_signing_alg_values_supported";
    let failed = found_at(&issuer_with(json!({alg: ["ES256"]})).await)
        .await
        .expect_err("no RS256");
    assert!(matches!(failed, DiscoveryError::NotOidc { .. }), "{failed}");
    found_at(&issuer_with(json!({alg: null})).await)
        .await
        .expect("an absent list says nothing");
}

#[tokio::test]
async fn a_document_for_another_issuer_is_a_mismatch() {
    let issuer = issuer_with(json!({"issuer": "https://elsewhere.example"})).await;
    let failed = found_at(&issuer).await.expect_err("another issuer");
    assert!(
        matches!(&failed, DiscoveryError::IssuerMismatch { asked, found }
            if *asked == issuer && found == "https://elsewhere.example"),
        "{failed}"
    );
}

#[tokio::test]
async fn a_discovered_verifier_takes_its_keys_from_the_documents_jwks_uri() {
    let keys = serving("/elsewhere", 200, |_| {
        format!(
            r#"{{"keys":[{}]}}"#,
            include_str!("../src/testing/keys/a.jwk.json")
        )
    })
    .await;
    let issuer = issuer_with(json!({"jwks_uri": format!("{keys}/elsewhere")})).await;
    let found = found_at(&issuer).await.unwrap();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("a".into());
    let expiry = SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + Duration::from_secs(600);
    let token = jsonwebtoken::encode(
        &header,
        &json!({"iss": issuer, "aud": "the-client", "sub": "user-1", "exp": expiry.as_secs()}),
        &EncodingKey::from_rsa_der(include_bytes!("../src/testing/keys/a.der")),
    )
    .unwrap();
    let claims: Value = Verifier::discovered(reqwest::Client::new(), &found, "the-client")
        .verify(&token)
        .await
        .unwrap();
    assert_eq!(claims["sub"], "user-1");
}
