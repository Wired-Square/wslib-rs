//! A refused sign-in and its reason, apart from [`AuthError`] so that no `?`
//! answers one without the audit log hearing why.

use std::fmt;

use wslib_appliance_types::User;

use crate::AuthError;

/// Why a sign-in was refused: for the audit log, never for whoever is trying,
/// so its `Debug` tells nothing.
#[derive(Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The name tried, quoted if [`is_reserved_username`](crate::is_reserved_username)
    /// refuses it, and otherwise as it came.
    NoSuchAccount(String),
    WrongPassword(User),
    Disabled(User),
    /// Disabled, or its sessions ended, since its credential check began.
    Revoked(User),
}

impl fmt::Debug for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Refusal")
    }
}

/// Why [`authenticate`](crate::authenticate) or [`Sessions::issue`](crate::Sessions::issue)
/// signed nobody in.
#[derive(Debug, thiserror::Error)]
pub enum SignInError {
    /// One sentence, whatever the reason.
    #[error("the username or password is incorrect")]
    Refused(Refusal),

    #[error("the sign-in could not be completed")]
    Failed(#[from] AuthError),
}
