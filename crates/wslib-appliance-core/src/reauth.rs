//! Asking a signed-in caller for their password, or a passkey, again, for a
//! route whose consequence outlives the session: the extractor decided the rung,
//! and this asks whether whoever holds the cookie knows the password behind it.

use std::time::Duration;

use chrono::Utc;
use wslib_appliance_auth::AuthError;
use wslib_appliance_store::Account;
use wslib_appliance_types::STALE_PROOF;
use wslib_appliance_types::passkey::AssertionCredential;
use wslib_appliance_types::session::{Reauthentication, SignInMethod};
use wslib_secret::Secret;

use crate::audit::Actor;
use crate::extract::{Identity, Principal, Vouches};
use crate::factors::{SignedIn, tell_mismatch, tell_passkey};
use crate::{ApiError, ApplianceState, Reached, audit};

/// How long a resolver's [`Principal::reauthenticated_at`] stands in for the
/// password, for an account the store does not hold.
pub const REAUTHENTICATION_WINDOW: Duration = Duration::from_secs(5 * 60);

/// Prove the password or a passkey behind `who`'s session or store account, or
/// refuse; answers the method proved, or `None` where a recent proof stood in.
/// `what` names the action in the audit log, for a refusal and a proof alike.
///
/// A passkey in `proof` answers a challenge from `Passkeys::begin_reauthentication`
/// on the relying party `reached` names. The control socket has nothing to prove
/// and is answered 404; a route that must refuse it uses
/// [`SessionAdmin`](crate::SessionAdmin).
///
/// Under `Callers::resolved_from_store` the window never stands in. Any other
/// resolver's account proves itself only by its [`Principal::reauthenticated_at`],
/// no older than [`REAUTHENTICATION_WINDOW`] and not in the future; neither a
/// password nor a passkey is read for it, and nothing is looked up in the store.
///
/// A wrong or missing proof is 403, not 401, which would send the caller back to
/// sign in; the attempt is audited under the account it was tried against.
pub async fn reauthenticate(
    app: &ApplianceState,
    who: &Identity,
    reached: &Reached,
    proof: Reauthentication,
    what: &'static str,
) -> Proved {
    let id = match who {
        Identity::Resolved(principal) if app.vouches == Vouches::StoreAccounts => &principal.id,
        Identity::Resolved(principal) => {
            return recently(app, who, principal, what).await.map(|()| None);
        }
        _ => &who.signed_in()?.id,
    };
    let method = match proof.passkey {
        Some(credential) => {
            prove_passkey(app, who, id, reached, &credential, what).await?;
            SignInMethod::Passkey
        }
        None => {
            let Some(password) = proof.password.filter(|p| !p.is_empty()) else {
                return Err(wrong_password(app, who, id, what).await);
            };
            prove_password(app, id, password, what).await?;
            SignInMethod::Password
        }
    };
    audit!(app, who, "re-authenticated", "what" => what, "method" => method.as_str()).await;
    Ok(Some(method))
}

/// The method that proved the caller just now, or `None` where a recent proof
/// stood in.
pub type Proved = Result<Option<SignInMethod>, ApiError>;

async fn prove_passkey(
    app: &ApplianceState,
    who: &Identity,
    id: &str,
    reached: &Reached,
    credential: &AssertionCredential,
    what: &'static str,
) -> Result<(), ApiError> {
    let rp = reached.relying_party(app)?;
    let (e, why) = match app
        .passkeys
        .finish_reauthentication(&app.store, &rp, id, credential)
        .await
    {
        Ok(_) => return Ok(()),
        Err(e @ AuthError::PasskeyRefused(..)) => (e, "the passkey was not accepted"),
        Err(e @ AuthError::PasskeyCounterDidNotMove { .. }) => (
            e,
            "the passkey's counter did not move, so it may have been cloned",
        ),
        Err(e) => return Err(e.into()),
    };
    tell_passkey(app, &e);
    audit!(
        warn: app, who, format!("re-authentication refused: {why}"),
        "user_id" => id, "what" => what, "method" => "passkey",
    )
    .await;
    Err(e.into())
}

async fn recently(
    app: &ApplianceState,
    who: &Identity,
    principal: &Principal,
    what: &'static str,
) -> Result<(), ApiError> {
    let now = Utc::now();
    let recent = principal.reauthenticated_at.is_some_and(|at| {
        (now - at)
            .to_std()
            .is_ok_and(|age| age <= REAUTHENTICATION_WINDOW)
    });
    if recent {
        return Ok(());
    }
    audit!(
        warn: app, who, "re-authentication refused: the password was not confirmed recently",
        "user_id" => &principal.id, "what" => what,
    )
    .await;
    Err(ApiError::ProofRefused(format!(
        "{STALE_PROOF} in the last {} minutes",
        REAUTHENTICATION_WINDOW.as_secs() / 60
    )))
}

pub(crate) async fn wrong_password(
    app: &ApplianceState,
    who: &impl Actor,
    id: &str,
    what: &'static str,
) -> ApiError {
    audit!(
        warn: app, who, "re-authentication refused: the password is wrong",
        "user_id" => id, "what" => what, "method" => "password",
    )
    .await;
    ApiError::ProofRefused("the password is incorrect".to_string())
}

/// Prove the password of the caller's own store account `id`, handing back the
/// account, hash included; a wrong password is 403 and audited under `what`.
/// No dummy verification: the caller is already signed in as this account.
pub async fn prove_password(
    app: &ApplianceState,
    id: &str,
    password: Secret,
    what: &'static str,
) -> Result<Account, ApiError> {
    let account = app
        .store
        .user_by_id(id)
        .await?
        .ok_or(ApiError::Unauthenticated)?;

    let tried = account.clone();
    let verified = tokio::task::spawn_blocking(move || {
        wslib_appliance_auth::verify_password(&tried, password.expose())
    })
    .await
    .map_err(|e| unjoined("check the password", e))?;

    match verified {
        Ok(()) => Ok(account),
        Err(why) => {
            let refused = wrong_password(app, &SignedIn(&account.user), id, what).await;
            tell_mismatch(app, account.user.id, why);
            Err(refused)
        }
    }
}

fn unjoined(what: &'static str, e: tokio::task::JoinError) -> ApiError {
    let why = match e.is_panic() {
        true => AuthError::Panicked,
        false => AuthError::Cancelled,
    };
    ApiError::internal(what, why)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::Probe;
    use chrono::{DateTime, TimeDelta};
    use wslib_appliance_types::Role;

    /// An account the store has never heard of, as a resolver vouches for it.
    fn resolved(reauthenticated_at: Option<DateTime<Utc>>) -> Identity {
        Identity::Resolved(Principal {
            id: "console:7".to_string(),
            username: "admin".to_string(),
            role: Role::Admin,
            reauthenticated_at,
        })
    }

    async fn prove(
        probe: &Probe,
        vouches: Vouches,
        who: &Identity,
        proof: Reauthentication,
    ) -> Proved {
        let app = ApplianceState {
            vouches,
            ..probe.state.clone()
        };
        reauthenticate(&app, who, &Reached::at("box.local", 443), proof, "a test").await
    }

    fn password(password: &str) -> Reauthentication {
        Reauthentication {
            password: Some(Secret::new(password)),
            passkey: None,
        }
    }

    async fn attempt(who: &Identity) -> Proved {
        let probe = Probe::new().await;
        prove(&probe, Vouches::Unsaid, who, Reauthentication::default()).await
    }

    /// A store row whose password is `correct horse battery`.
    async fn store_account(reauthenticated_at: Option<DateTime<Utc>>) -> (Probe, Identity) {
        let probe = Probe::new().await;
        let hash = wslib_appliance_auth::hash_password("correct horse battery").expect("hash");
        let user = probe
            .store()
            .create_user("admin", &hash, Role::Admin)
            .await
            .expect("an account");
        let who = Identity::Resolved(Principal {
            id: user.id,
            username: user.username,
            role: Role::Admin,
            reauthenticated_at,
        });
        (probe, who)
    }

    fn is_wrong_password(refused: &ApiError) -> bool {
        matches!(refused, ApiError::ProofRefused(message) if message == "the password is incorrect")
    }

    async fn audited(probe: &Probe) -> Vec<String> {
        let rows = probe.store().audit(10, None).await.expect("read").items;
        rows.into_iter().map(|row| row.message).collect()
    }

    #[tokio::test]
    async fn a_store_accounts_password_is_proved_against_its_own_row_and_a_gone_one_is_signed_out()
    {
        for reauthenticated_at in [None, Some(Utc::now())] {
            let (probe, who) = store_account(reauthenticated_at).await;
            let by = |typed: &str| prove(&probe, Vouches::StoreAccounts, &who, password(typed));

            by("correct horse battery").await.expect("the password");
            let refused = by("not it").await.expect_err("the wrong password");
            assert!(
                is_wrong_password(&refused),
                "{reauthenticated_at:?}: {refused:?}"
            );

            probe
                .store()
                .delete_user(who.account_id().expect("an account"))
                .await
                .expect("delete");
            let gone = by("correct horse battery").await.expect_err("no account");
            assert!(matches!(gone, ApiError::Unauthenticated), "{gone:?}");
        }
    }

    #[tokio::test]
    async fn a_store_accounts_blank_password_is_refused_inside_the_window() {
        let (probe, who) = store_account(Some(Utc::now())).await;
        for blank in [Reauthentication::default(), password("")] {
            let refused = prove(&probe, Vouches::StoreAccounts, &who, blank)
                .await
                .expect_err("no password");
            assert!(is_wrong_password(&refused), "{refused:?}");
        }
        assert_eq!(
            audited(&probe).await,
            ["re-authentication refused: the password is wrong"; 2]
        );
    }

    #[tokio::test]
    async fn a_consoles_account_is_never_proved_by_a_password() {
        let window = TimeDelta::from_std(REAUTHENTICATION_WINDOW).expect("in range");
        let (probe, who) = store_account(Some(Utc::now() - window - TimeDelta::seconds(1))).await;
        let right = password("correct horse battery");
        let refused = prove(&probe, Vouches::Console, &who, right)
            .await
            .expect_err("stale");
        assert!(
            matches!(&refused, ApiError::ProofRefused(message) if message.contains("5 minutes")),
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn a_recent_reauthentication_stands_in_for_the_password() {
        let recent = Utc::now() - TimeDelta::minutes(4);
        let proved = attempt(&resolved(Some(recent)))
            .await
            .expect("re-authenticated four minutes ago");
        assert_eq!(proved, None, "nothing proved just now");
    }

    #[tokio::test]
    async fn none_stale_or_future_is_refused_without_a_store_lookup() {
        let window = TimeDelta::from_std(REAUTHENTICATION_WINDOW).expect("in range");
        let now = Utc::now();
        for at in [
            None,
            Some(now - window - TimeDelta::seconds(1)),
            Some(now + TimeDelta::minutes(1)),
        ] {
            let refused = attempt(&resolved(at)).await.expect_err("not recent");
            assert!(
                matches!(&refused, ApiError::ProofRefused(message) if message.contains("5 minutes")),
                "{at:?}: {refused:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_right_password_proves_an_account_and_a_wrong_one_or_a_gone_one_does_not() {
        let (probe, who) = store_account(None).await;
        let id = who.account_id().expect("an account");
        let by = |typed: &str| prove_password(&probe.state, id, Secret::new(typed), "a test");

        let account = by("correct horse battery").await.expect("the password");
        assert_eq!(account.user.id, id);
        let refused = by("not it").await.expect_err("the wrong password");
        assert!(is_wrong_password(&refused), "{refused:?}");

        probe.store().delete_user(id).await.expect("delete");
        let gone = by("correct horse battery").await.expect_err("no account");
        assert!(matches!(gone, ApiError::Unauthenticated), "{gone:?}");
    }

    fn unverifiable() -> Reauthentication {
        use wslib_appliance_types::passkey::AssertionResponse;
        Reauthentication {
            password: None,
            passkey: Some(AssertionCredential {
                id: "AQ".into(),
                raw_id: "AQ".into(),
                kind: "public-key".into(),
                response: AssertionResponse {
                    client_data_json: "e30".into(),
                    authenticator_data: "AA".into(),
                    signature: "AA".into(),
                    user_handle: None,
                },
            }),
        }
    }

    #[tokio::test]
    async fn a_refused_passkey_is_a_403_audited_under_the_account() {
        let (probe, resolved) = store_account(None).await;
        let id = resolved.account_id().expect("an account");
        let account = probe.store().user_by_id(id).await.unwrap().unwrap();
        let session = Identity::Session(account.user);

        for (vouches, who) in [
            (Vouches::StoreAccounts, &resolved),
            (Vouches::Unsaid, &session),
        ] {
            let refused = prove(&probe, vouches, who, unverifiable())
                .await
                .expect_err("refused");
            assert!(
                matches!(&refused, ApiError::ProofRefused(m) if m == "the passkey was not accepted"),
                "{refused:?}"
            );
        }
        assert_eq!(
            audited(&probe).await,
            ["re-authentication refused: the passkey was not accepted"; 2]
        );
    }

    #[tokio::test]
    async fn a_consoles_account_and_the_socket_are_not_proved_by_a_passkey() {
        let probe = Probe::new().await;
        let by_passkey = |vouches, who| {
            let probe = &probe;
            async move { prove(probe, vouches, &who, unverifiable()).await }
        };
        let stale = by_passkey(Vouches::Console, resolved(None))
            .await
            .expect_err("stale");
        assert!(
            matches!(&stale, ApiError::ProofRefused(m) if m.contains("5 minutes")),
            "{stale:?}"
        );
        let recent = by_passkey(Vouches::Console, resolved(Some(Utc::now())))
            .await
            .expect("the recent proof stands in");
        assert_eq!(recent, None, "and the passkey proved nothing");
        let refused = by_passkey(Vouches::Unsaid, Identity::Local)
            .await
            .expect_err("nobody");
        assert!(matches!(refused, ApiError::NotFound(_)), "{refused:?}");
    }

    #[tokio::test]
    async fn the_control_socket_is_not_anybody_and_has_nothing_to_prove() {
        for socket in [
            Identity::Local,
            Identity::LocalPeer("control-socket:root".into()),
            Identity::Socket {
                ceiling: Role::Admin,
                peer: None,
            },
            Identity::Socket {
                ceiling: Role::Admin,
                peer: Some("control-socket:root".into()),
            },
        ] {
            let refused = attempt(&socket).await.expect_err("nobody");
            assert!(matches!(refused, ApiError::NotFound(_)), "{refused:?}");
        }
    }

    #[tokio::test]
    async fn a_password_check_that_panicked_or_was_cancelled_keeps_which() {
        let because = |error: ApiError| {
            assert_eq!(error.to_string(), "could not check the password");
            let cause = std::error::Error::source(&error).expect("a cause");
            assert!(cause.is::<AuthError>());
            cause.to_string()
        };
        let panicked = tokio::spawn(async { panic!("boom") }).await.unwrap_err();
        assert_eq!(
            because(unjoined("check the password", panicked)),
            "hashing or checking the password panicked"
        );
        let pending = tokio::spawn(std::future::pending::<()>());
        pending.abort();
        let cancelled = pending.await.unwrap_err();
        assert_eq!(
            because(unjoined("check the password", cancelled)),
            "the runtime shut down before the password was hashed or checked"
        );
    }
}
