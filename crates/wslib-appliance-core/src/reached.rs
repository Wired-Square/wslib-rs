//! The name a browser reached the box by, which a passkey ceremony runs as.
//!
//! Read from `:authority` or `Host`, **never `Forwarded` or `X-Forwarded-Host`**,
//! which any client may write. The port must be the listener's [`ServingPort`]:
//! another HTTPS service on the same name is another origin.

use axum::extract::FromRequestParts;
use axum::http::header;
use axum::http::request::Parts;
use axum::http::uri::Authority;
use wslib_appliance_auth::{AuthError, RelyingParty};

use crate::notice::{Notice, Notices};
use crate::{ApiError, ApplianceState};

/// A request extension the listener inserts: the port a browser's address for
/// it carries. An address with no port reads as 443.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServingPort(pub u16);

/// Extracting it never refuses; [`relying_party`](Self::relying_party) does.
#[derive(Debug, Clone, Default)]
pub struct Reached {
    authority: Option<Authority>,
    serving: Option<ServingPort>,
}

impl Reached {
    /// Refused for no name, an IP address, or a port the listener does not
    /// serve, which `app` is told of too, as [`Notice::PasskeyOnWrongPort`].
    pub fn relying_party(&self, app: &ApplianceState) -> Result<RelyingParty, ApiError> {
        self.telling(&app.notices)
    }

    fn telling(&self, notices: &Notices) -> Result<RelyingParty, ApiError> {
        let authority = self.authority.as_ref().ok_or(AuthError::BadHost)?;
        let port = authority.port_u16().unwrap_or(443);
        if self.serving != Some(ServingPort(port)) {
            let serving = self.serving.map(|ServingPort(serving)| serving);
            notices.tell(Notice::PasskeyOnWrongPort { port, serving });
            return Err(AuthError::BadHost.into());
        }
        Ok(
            RelyingParty::for_host(&format!("{}:{port}", authority.host()))
                .map_err(AuthError::from)?,
        )
    }

    #[cfg(test)]
    pub(crate) fn at(authority: &str, serving: u16) -> Self {
        Self {
            authority: authority.parse().ok(),
            serving: Some(ServingPort(serving)),
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Reached {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let authority = parts.uri.authority().cloned().or_else(|| {
            parts
                .headers
                .get(header::HOST)
                .and_then(|host| host.to_str().ok()?.parse().ok())
        });
        let serving = parts.extensions.get::<ServingPort>().copied();
        Ok(Self { authority, serving })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Told;

    /// Why it was refused, and the ports of each notice.
    fn refused(reached: Reached) -> (String, Vec<(u16, Option<u16>)>) {
        let told = Told::default();
        let refused = reached.telling(&told.notices()).expect_err("refused");
        let ports = told.take().into_iter().map(|notice| match notice {
            Notice::PasskeyOnWrongPort { port, serving } => {
                assert_eq!(notice.severity(), crate::Severity::Warning);
                (port, serving)
            }
            other => panic!("{other:?}"),
        });
        (refused.to_string(), ports.collect())
    }

    #[test]
    fn the_port_is_the_listeners_whatever_host_says() {
        let told = Told::default();
        for (authority, serving) in [("box.local:8443", 8443), ("box.local", 443)] {
            let reached = Reached::at(authority, serving);
            assert!(reached.telling(&told.notices()).is_ok(), "{authority}");
        }
        assert!(told.take().is_empty());

        let bad_host = AuthError::BadHost.to_string();
        for (authority, port) in [
            ("box.local:9443", 9443),
            ("box.local", 443),
            ("box.local:443", 443),
        ] {
            assert_eq!(
                refused(Reached::at(authority, 8443)),
                (bad_host.clone(), vec![(port, Some(8443))]),
                "{authority}"
            );
        }
        let unmarked = Reached {
            serving: None,
            ..Reached::at("box.local:8443", 8443)
        };
        assert_eq!(refused(unmarked), (bad_host, vec![(8443, None)]));
    }

    #[test]
    fn no_name_or_an_address_runs_no_ceremony() {
        let unnamed = refused(Reached::default());
        assert_eq!(unnamed, (AuthError::BadHost.to_string(), vec![]));
        for address in ["192.168.1.20:8443", "[fe80::1]:8443"] {
            assert_eq!(
                refused(Reached::at(address, 8443)),
                (AuthError::NotOnAnIpAddress.to_string(), vec![]),
                "{address}"
            );
        }
    }
}
