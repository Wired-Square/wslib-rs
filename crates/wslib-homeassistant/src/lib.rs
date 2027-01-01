//! An app running as a Home Assistant add-on. [`ingress`] checks that a request
//! came through the ingress proxy, and reads the caller and base path it names.
//!
//! The `location` feature adds `location`: where a Home Assistant says it is,
//! for an add-on or any app with a token.
//!
//! The `testing` feature adds `testing`: requests as the proxy sends them, and
//! what Home Assistant says of its location.

pub mod ingress;
#[cfg(feature = "location")]
pub mod location;
#[cfg(feature = "testing")]
pub mod testing;
