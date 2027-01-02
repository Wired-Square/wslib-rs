//! The old name of [`wslib_auth_session`], which this re-exports.

use chrono::{DateTime, ParseError, TimeDelta, Utc};

pub use wslib_auth_session::*;

macro_rules! deprecated {
    ($($item:item)*) => {$(
        #[deprecated(
            since = "0.1.7",
            note = "use the wslib-auth-session crate from the wired-square registry"
        )]
        $item
    )*};
}

// These shadow the glob, as a deprecated `pub use` gives no warning.
deprecated! {
    pub type Attempt<K> = wslib_auth_session::Attempt<K>;
    pub type Attempts<K> = wslib_auth_session::Attempts<K>;
    pub type TooManyAttempts = wslib_auth_session::TooManyAttempts;
    pub type SessionCookie = wslib_auth_session::SessionCookie;
    pub type Proof = wslib_auth_session::Proof;
    pub type Session<U> = wslib_auth_session::Session<U>;
    pub type Sessions<S> = wslib_auth_session::Sessions<S>;
    pub type SessionToken = wslib_auth_session::SessionToken;
    pub type TokenHash = wslib_auth_session::TokenHash;

    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    pub type TableName = wslib_auth_session::TableName;
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    pub type SqlSessionStore<DB, U> = wslib_auth_session::SqlSessionStore<DB, U>;
    #[cfg(feature = "sqlite")]
    pub type SqliteSessionStore<U> = wslib_auth_session::SqliteSessionStore<U>;
    #[cfg(feature = "postgres")]
    pub type PgSessionStore<U> = wslib_auth_session::PgSessionStore<U>;

    pub const BOUND_SECRETS_KEPT: usize = wslib_auth_session::BOUND_SECRETS_KEPT;
    pub const REAUTHENTICATION_WINDOW: TimeDelta = wslib_auth_session::REAUTHENTICATION_WINDOW;
    pub const SESSION_LIFETIME: TimeDelta = wslib_auth_session::SESSION_LIFETIME;

    /// [`wslib_auth_session::now`].
    pub fn now() -> DateTime<Utc> {
        wslib_auth_session::now()
    }

    /// [`wslib_auth_session::stamp`].
    pub fn stamp(at: DateTime<Utc>) -> String {
        wslib_auth_session::stamp(at)
    }

    /// [`wslib_auth_session::parse_stamp`].
    pub fn parse_stamp(stamp: &str) -> Result<DateTime<Utc>, ParseError> {
        wslib_auth_session::parse_stamp(stamp)
    }
}
