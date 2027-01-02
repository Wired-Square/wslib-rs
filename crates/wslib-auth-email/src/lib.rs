//! Proof that someone controls an email address, by a single-use link: to sign
//! in by magic link, or to confirm an address a signed-in person adds.
//!
//! [`EmailProofs`] issues a link's token over an [`EmailProofStore`], which
//! keeps only its SHA-256, and consumes it once; with the `sqlite` or
//! `postgres` feature, a ready store on a sqlx pool. A refused link says
//! which [`Refused`] it was, for the app to journal. Sending the mail,
//! normalising the address and limiting attempts are the caller's.

mod proof;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
mod sql;

pub use proof::{Consumed, EmailProofStore, EmailProofs, Issued, ProofError, Record, Refused};
#[cfg(feature = "postgres")]
pub use sql::PgEmailProofStore;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub use sql::SqlEmailProofStore;
#[cfg(feature = "sqlite")]
pub use sql::SqliteEmailProofStore;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub use wslib_auth_session::{InvalidTableName, TableName};
pub use wslib_secret::{Secret, TokenHash};
