use std::fmt;
use std::future::Future;

use chrono::{DateTime, TimeDelta, Utc};
use wslib_auth_session::now;
use wslib_secret::{Encoding, Secret, TokenHash};

/// A link sent to `address`, as its store row holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    pub address: String,
    pub purpose: String,
    pub subject: Option<String>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// A link that proved its address: what the app journals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumed {
    pub address: String,
    pub purpose: String,
    pub subject: Option<String>,
    pub issued_at: DateTime<Utc>,
    pub consumed_at: DateTime<Utc>,
}

/// A link's row, consumed or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub issued: Issued,
    pub consumed_at: Option<DateTime<Utc>>,
}

/// Why a link proved nothing. Show the person one message for all three.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// No link has this token, or it was issued for another purpose.
    Unknown,
    Expired,
    AlreadyUsed,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "no link has this token for this purpose",
            Self::Expired => "the link has expired",
            Self::AlreadyUsed => "the link was already used",
        })
    }
}

impl std::error::Error for Refused {}

/// Where links are kept, keyed by their token's [`TokenHash`].
pub trait EmailProofStore: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    fn insert(
        &self,
        hash: &TokenHash,
        issued: &Issued,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Marks the link under `hash` consumed at `now` if it has `purpose`, is
    /// unused and expires after `now`, as one atomic step: of two calls racing
    /// on one link, at most one returns it.
    fn consume(
        &self,
        hash: &TokenHash,
        purpose: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = Result<Option<Consumed>, Self::Error>> + Send;

    fn find(
        &self,
        hash: &TokenHash,
    ) -> impl Future<Output = Result<Option<Record>, Self::Error>> + Send;

    /// Removes every link that expires at or before `now`, consumed or not.
    fn remove_expired(
        &self,
        now: DateTime<Utc>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// Single-use links over an [`EmailProofStore`]: issue one, consume it once.
#[derive(Debug, Clone)]
pub struct EmailProofs<S> {
    store: S,
}

impl<S: EmailProofStore> EmailProofs<S> {
    pub fn new(store: S) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// A new link's token for `address`, good once for `purpose` until
    /// `lifetime` has passed; earlier links stay good. Expired links go first.
    pub async fn issue(
        &self,
        address: &str,
        purpose: &str,
        subject: Option<&str>,
        lifetime: TimeDelta,
    ) -> Result<(Secret, Issued), ProofError<S::Error>> {
        let token = Secret::random::<32>(Encoding::Base64Url).map_err(ProofError::Random)?;
        let at = now();
        let issued = Issued {
            address: address.to_owned(),
            purpose: purpose.to_owned(),
            subject: subject.map(str::to_owned),
            issued_at: at,
            expires_at: at + lifetime,
        };
        self.store.remove_expired(at).await?;
        self.store.insert(&token.hash(), &issued).await?;
        Ok((token, issued))
    }

    /// Spends `token`'s link if it was issued for `purpose`, is unused and unexpired.
    pub async fn consume(
        &self,
        token: &Secret,
        purpose: &str,
    ) -> Result<Consumed, ProofError<S::Error>> {
        let hash = token.hash();
        if let Some(consumed) = self.store.consume(&hash, purpose, now()).await? {
            return Ok(consumed);
        }
        let refused = match self.store.find(&hash).await? {
            Some(record) if record.issued.purpose == purpose => match record.consumed_at {
                Some(_) => Refused::AlreadyUsed,
                // Unused and of this purpose, so the consume's expiry test refused it.
                None => Refused::Expired,
            },
            _ => Refused::Unknown,
        };
        Err(ProofError::Refused(refused))
    }

    pub async fn purge_expired(&self) -> Result<(), ProofError<S::Error>> {
        Ok(self.store.remove_expired(now()).await?)
    }
}

/// Why an [`EmailProofs`] call failed.
#[derive(Debug)]
pub enum ProofError<E> {
    Random(getrandom::Error),
    Refused(Refused),
    Store(E),
}

impl<E> From<E> for ProofError<E> {
    fn from(e: E) -> Self {
        Self::Store(e)
    }
}

impl<E> fmt::Display for ProofError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Random(_) => "no email link token could be made",
            Self::Refused(_) => "the email link was refused",
            Self::Store(_) => "the email proof store failed",
        })
    }
}

impl<E: std::error::Error + 'static> std::error::Error for ProofError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Random(e) => Some(e),
            Self::Refused(e) => Some(e),
            Self::Store(e) => Some(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proof_error_boxes_as_send_and_sync_with_the_stores_error_beneath() {
        let boxed: Box<dyn std::error::Error + Send + Sync> =
            ProofError::Store(std::io::Error::other("down")).into();
        assert_eq!(boxed.to_string(), "the email proof store failed");
        let source = boxed.source().expect("the store's error");
        assert_eq!(
            source
                .downcast_ref::<std::io::Error>()
                .map(ToString::to_string),
            Some("down".to_string())
        );
    }

    #[test]
    fn a_refusal_is_its_own_variant_with_which_refusal_beneath() {
        let e = ProofError::<std::io::Error>::Refused(Refused::Expired);
        assert_eq!(e.to_string(), "the email link was refused");
        let source = std::error::Error::source(&e).expect("the refusal");
        assert_eq!(source.downcast_ref::<Refused>(), Some(&Refused::Expired));
    }

    #[test]
    fn a_failed_random_source_is_its_own_sentence_with_getrandoms_error_beneath() {
        let e = ProofError::<std::io::Error>::Random(getrandom::Error::UNSUPPORTED);
        assert_eq!(e.to_string(), "no email link token could be made");
        let source = std::error::Error::source(&e).expect("getrandom's error");
        assert_eq!(
            source.downcast_ref::<getrandom::Error>(),
            Some(&getrandom::Error::UNSUPPORTED)
        );
    }
}
