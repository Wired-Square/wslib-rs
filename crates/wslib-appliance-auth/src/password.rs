//! argon2id through `wslib-auth-password`, and the sign-in path that uses it.
//!
//! The stored value is a PHC string — algorithm, parameters and salt all
//! travel with the hash — so a hash made at parameters weaker than
//! `wslib-auth-password`'s is re-hashed by the next successful password
//! sign-in, without a migration and without ending the account's sessions.

use wslib_appliance_store::{Account, Store};
use wslib_appliance_types::{MAX_PASSWORD_BYTES, MIN_PASSWORD_LEN};
pub use wslib_auth_password::UnreadableHash;
use wslib_auth_password::{PasswordError, Policy};
use wslib_secret::Secret;

use crate::{AuthError, Refusal, SignInError, off_thread};

/// Counted in characters, not bytes, so a passphrase in a language that does
/// not spell its words in ASCII is not held to a longer one.
const POLICY: Policy = Policy::with_min_chars(MIN_PASSWORD_LEN);

impl From<PasswordError> for AuthError {
    fn from(e: PasswordError) -> Self {
        match e {
            PasswordError::TooShort { min_chars } => Self::PasswordTooShort(min_chars),
            PasswordError::TooLong { max_bytes } => Self::PasswordTooLong(max_bytes),
            PasswordError::Hash(e) => Self::Hash(e),
            PasswordError::Cancelled => Self::Cancelled,
            PasswordError::Panicked => Self::Panicked,
        }
    }
}

/// Hash a password for storage. **Blocks.** See the crate doc.
pub fn hash_password(password: &str) -> Result<String, AuthError> {
    Ok(POLICY.hash(password)?)
}

/// Why a password did not verify: for the app, never for whoever is trying,
/// who is told it is wrong whichever this is.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Mismatch {
    #[error("the password is wrong")]
    Wrong,

    /// Over [`MAX_PASSWORD_BYTES`], so it is no account's password.
    #[error("the password tried is over the maximum, so it cannot verify")]
    OverLong,

    /// No password verifies until the account's is set again.
    #[error("the stored password hash is unreadable")]
    UnreadableHash(#[source] UnreadableHash),
}

/// Verify `password` against `account`'s stored PHC string. **Blocks.**
pub fn verify_password(account: &Account, password: &str) -> Result<(), Mismatch> {
    let stored = account.password_hash.expose();
    if wslib_auth_password::verify(stored, password) {
        return Ok(());
    }
    Err(match wslib_auth_password::why_unreadable(stored) {
        Some(why) => Mismatch::UnreadableHash(why),
        None if password.len() > MAX_PASSWORD_BYTES => Mismatch::OverLong,
        None => Mismatch::Wrong,
    })
}

/// Whether no new account may take `name`: one containing `:`, or starting with
/// `control-socket` in any case, would pass for a control socket's audit actor,
/// and `onboarding` in any case for the actor of a write before the box is claimed.
#[doc(hidden)]
pub fn is_reserved_username(name: &str) -> bool {
    const SOCKET: &str = "control-socket";
    name.contains(':')
        || name.eq_ignore_ascii_case("onboarding")
        || name
            .get(..SOCKET.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(SOCKET))
}

/// An account whose password was right.
#[derive(Debug)]
#[non_exhaustive]
pub struct Authenticated {
    pub account: Account,
    /// Set when the stored hash is weaker than new ones and stays so.
    pub not_rehashed: Option<NotRehashed>,
}

/// Why a sign-in left a weak password hash as it was. The sign-in stands.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NotRehashed {
    /// The change stands.
    #[error("the password changed while its hash was re-made")]
    PasswordChanged,

    /// The next sign-in tries again.
    #[error("the password's hash could not be re-made")]
    Failed(#[from] AuthError),
}

/// Check a username and password.
///
/// Every refusal is a [`SignInError::Refused`] for the caller to audit. A
/// success is not a sign-in yet: whatever issues the session stamps the login
/// and writes that row.
///
/// Every path takes one `spawn_blocking` hop and one argon2 call, and the
/// password is verified before the account's enabled-ness, so the three
/// refusals cost the same; answering a disabled account early would not.
///
/// A hash that `needs_rehash` is rewritten once the sign-in has passed every
/// check, and the account is returned with the hash now stored. A rewrite lost
/// to another sign-in's returns that one's hash; one lost to a password change,
/// or failed, returns the account as it was verified, with
/// [`why`](Authenticated::not_rehashed).
pub async fn authenticate(
    store: &Store,
    username: &str,
    password: &str,
) -> Result<Authenticated, SignInError> {
    let account = store
        .user_by_username(username)
        .await
        .map_err(AuthError::from)?;

    let tried = account.clone();
    let candidate = password.to_string();
    let verified = off_thread(move || match &tried {
        Some(tried) => verify_password(tried, &candidate),
        None => {
            wslib_auth_password::verify_absent(&candidate);
            Err(Mismatch::Wrong)
        }
    })
    .await?;

    let Some(account) = account else {
        let tried = if is_reserved_username(username) {
            format!("{username:?}")
        } else {
            username.to_owned()
        };
        return Err(SignInError::Refused(Refusal::NoSuchAccount(tried)));
    };

    if let Err(why) = verified {
        let refusal = Refusal::WrongPassword(account.user, why);
        return Err(SignInError::Refused(refusal));
    }

    if !account.user.enabled {
        return Err(SignInError::Refused(Refusal::Disabled(account.user)));
    }

    Ok(rehashed(store, account, password).await)
}

async fn rehashed(store: &Store, account: Account, password: &str) -> Authenticated {
    let (account, not_rehashed) =
        if !wslib_auth_password::needs_rehash(account.password_hash.expose()) {
            (account, None)
        } else {
            match rewrite(store, &account, password).await {
                Ok(rewritten) => (rewritten, None),
                Err(why) => (account, Some(why)),
            }
        };
    Authenticated {
        account,
        not_rehashed,
    }
}

/// `account` as stored once its hash is re-made, by this write or by a
/// concurrent sign-in's.
async fn rewrite(store: &Store, account: &Account, password: &str) -> Result<Account, NotRehashed> {
    let candidate = password.to_owned();
    let fresh = off_thread(move || wslib_auth_password::rehash(&candidate))
        .await?
        .map_err(AuthError::from)?;
    let (id, verified) = (&account.user.id, account.password_hash.expose());
    let written = store.rehash_password(id, verified, &fresh).await;
    if written.map_err(AuthError::from)? {
        let password_hash = Secret::new(fresh);
        return Ok(Account {
            password_hash,
            ..account.clone()
        });
    }
    let stored = store.user_by_id(id).await.map_err(AuthError::from)?;
    let stored = stored.ok_or(NotRehashed::PasswordChanged)?;
    let candidate = password.to_owned();
    off_thread(move || match verify_password(&stored, &candidate) {
        Ok(()) => Ok(stored),
        Err(_) => Err(NotRehashed::PasswordChanged),
    })
    .await?
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::tests::{
        PASSWORD, STRONG_HASH, WEAK_HASH, hash_of_password, store, user, user_with_hash,
    };
    use wslib_appliance_store::sqlx;
    use wslib_appliance_types::Role;

    async fn stored(store: &Store, id: &str) -> Account {
        store.user_by_id(id).await.expect("read").expect("row")
    }

    #[test]
    fn the_length_bounds_are_the_wire_constants() {
        assert_eq!(MAX_PASSWORD_BYTES, wslib_auth_password::MAX_BYTES);
        assert!(matches!(
            hash_password(&"x".repeat(MIN_PASSWORD_LEN - 1)),
            Err(AuthError::PasswordTooShort(MIN_PASSWORD_LEN))
        ));
        assert!(matches!(
            hash_password(&"x".repeat(MAX_PASSWORD_BYTES + 1)),
            Err(AuthError::PasswordTooLong(MAX_PASSWORD_BYTES))
        ));
    }

    #[tokio::test]
    async fn a_right_password_returns_the_account_and_stamps_no_sign_in() {
        let store = store().await;
        let created = user(&store, "admin", Role::Admin).await;

        let signed_in = authenticate(&store, "admin", PASSWORD)
            .await
            .expect("the password");
        assert_eq!(signed_in.account.user.id, created.id);
        assert!(signed_in.not_rehashed.is_none(), "nothing to re-hash");

        let after = stored(&store, &created.id).await;
        assert_eq!(
            after.user.last_login_at, None,
            "a code may still be asked; the session's issue stamps it"
        );
    }

    #[tokio::test]
    async fn every_refusal_reads_the_same_and_carries_who_was_tried_and_why() {
        let store = store().await;
        let admin = user(&store, "admin", Role::Admin).await;
        let disabled = user(&store, "disabled", Role::Viewer).await;
        store
            .set_enabled(&disabled.id, false)
            .await
            .expect("disable");
        let disabled = stored(&store, &disabled.id).await.user;
        let corrupt = user(&store, "corrupt", Role::Viewer).await;
        store
            .set_password(&corrupt.id, "not a phc string")
            .await
            .expect("corrupt the row");
        let over_long = "x".repeat(MAX_PASSWORD_BYTES + 1);

        type Is<'a> = &'a dyn Fn(&Refusal) -> bool;
        let no_such = |name: &'static str| move |refusal: &Refusal| matches!(refusal, Refusal::NoSuchAccount(tried) if tried == name);
        let cases: [(&str, &str, Is); 6] = [
            ("nobody", PASSWORD, &no_such("nobody")),
            ("Onboarding", PASSWORD, &no_such("\"Onboarding\"")),
            (
                "admin",
                "the wrong password",
                &|refusal| matches!(refusal, Refusal::WrongPassword(user, Mismatch::Wrong) if *user == admin),
            ),
            (
                "admin",
                &over_long,
                &|refusal| matches!(refusal, Refusal::WrongPassword(user, Mismatch::OverLong) if *user == admin),
            ),
            (
                "corrupt",
                PASSWORD,
                &|refusal| matches!(refusal, Refusal::WrongPassword(user, Mismatch::UnreadableHash(_)) if *user == corrupt),
            ),
            (
                "disabled",
                PASSWORD,
                &|refusal| matches!(refusal, Refusal::Disabled(user) if *user == disabled),
            ),
        ];
        for (username, password, is) in cases {
            let e = authenticate(&store, username, password)
                .await
                .expect_err("must refuse");
            assert_eq!(e.to_string(), "the username or password is incorrect");
            assert_eq!(format!("{e:?}"), "Refused(Refusal)");
            assert!(std::error::Error::source(&e).is_none());
            assert!(
                matches!(e, SignInError::Refused(refusal) if is(&refusal)),
                "{username}"
            );
        }
    }

    #[tokio::test]
    async fn an_unreadable_hash_keeps_the_hashers_reason_and_quotes_none_of_it() {
        let store = store().await;
        let corrupt = user_with_hash(&store, "$argon2id$v=19$s3cr3t").await;
        let account = stored(&store, &corrupt.id).await;
        let mismatch = verify_password(&account, PASSWORD).expect_err("unreadable");
        let why = std::error::Error::source(&mismatch).expect("the reason");
        assert!(why.is::<UnreadableHash>(), "{why:?}");
        let because = why.source().expect("the parser's error");
        let said = format!("{mismatch} {mismatch:?} {why} {because}");
        assert!(!said.contains("s3cr3t"), "{said}");
    }

    #[tokio::test]
    async fn a_re_hash_that_fails_leaves_the_sign_in_good_and_says_why() {
        let store = store().await;
        let created = user_with_hash(&store, WEAK_HASH).await;
        sqlx::query(
            "CREATE TRIGGER full BEFORE UPDATE OF password_hash ON users \
             BEGIN SELECT RAISE(ABORT, 'disk full'); END",
        )
        .execute(store.pool())
        .await
        .expect("a store that refuses the write");

        let signed_in = authenticate(&store, "admin", PASSWORD)
            .await
            .expect("not a failed sign-in");
        assert_eq!(signed_in.account.user.id, created.id);
        assert_eq!(signed_in.account.password_hash.expose(), WEAK_HASH);
        let why = signed_in.not_rehashed.expect("why not");
        let cause = std::error::Error::source(&why).and_then(|e| e.downcast_ref());
        assert!(matches!(cause, Some(AuthError::Store(_))), "{why:?}");
    }

    #[tokio::test]
    async fn a_hash_under_weaker_parameters_is_rewritten_on_sign_in() {
        let store = store().await;
        let created = user_with_hash(&store, WEAK_HASH).await;

        let signed_in = authenticate(&store, "admin", PASSWORD)
            .await
            .expect("sign in");
        let rewritten = stored(&store, &created.id).await.password_hash;
        assert_ne!(rewritten.expose(), WEAK_HASH);
        assert_eq!(
            signed_in.account.password_hash.expose(),
            rewritten.expose(),
            "returned as written"
        );
        assert!(signed_in.not_rehashed.is_none(), "re-hashed");
    }

    #[tokio::test]
    async fn a_hash_under_stronger_parameters_is_kept_on_sign_in() {
        let store = store().await;
        let created = user_with_hash(&store, STRONG_HASH).await;

        authenticate(&store, "admin", PASSWORD)
            .await
            .expect("sign in");
        let kept = stored(&store, &created.id).await.password_hash;
        assert_eq!(kept.expose(), STRONG_HASH);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_password_change_while_the_sign_in_re_hashes_wins() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let store = Store::open(dir.path().join("appliance.db"), None)
            .await
            .expect("store");
        let created = user_with_hash(&store, WEAK_HASH).await;

        let mut held = store.begin().await.expect("the change's write lock");
        sqlx::query("UPDATE users SET password_hash = 'changed' WHERE id = ?")
            .bind(&created.id)
            .execute(&mut *held)
            .await
            .expect("the change");
        let signing_in = tokio::spawn({
            let store = store.clone();
            async move { authenticate(&store, "admin", PASSWORD).await }
        });
        // Only the re-hash's write holds a connection this long: the read
        // before it is over in well under a millisecond.
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut blocked_since = None;
        while blocked_since.is_none_or(|at: Instant| at.elapsed() < Duration::from_millis(100)) {
            assert!(Instant::now() < deadline, "the re-hash never blocked");
            let in_use = store.pool().size() as usize - store.pool().num_idle();
            blocked_since = (in_use >= 2).then(|| blocked_since.unwrap_or_else(Instant::now));
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        held.commit().await.expect("commit");

        let signed_in = signing_in
            .await
            .expect("the task")
            .expect("not a failed sign-in");
        assert_eq!(
            signed_in.account.password_hash.expose(),
            WEAK_HASH,
            "the hash it verified"
        );
        assert!(
            matches!(signed_in.not_rehashed, Some(NotRehashed::PasswordChanged)),
            "{signed_in:?}"
        );
        let after = stored(&store, &created.id).await;
        assert_eq!(after.password_hash.expose(), "changed");
    }

    #[test]
    fn the_hashes_the_other_tests_reuse_are_real_ones() {
        for hash in [hash_of_password(), WEAK_HASH, STRONG_HASH] {
            assert!(wslib_auth_password::verify(hash, PASSWORD));
            assert!(!wslib_auth_password::verify(hash, "something else"));
        }
        assert!(wslib_auth_password::needs_rehash(WEAK_HASH));
    }
}
