//! Alone in its process, which never installs a rustls crypto provider.

use wslib_homeassistant::location::{Error, HomeAssistant};

#[test]
fn a_missing_provider_is_an_error_with_rustls_and_no_matter_without() {
    let built = HomeAssistant::builder(HomeAssistant::SUPERVISOR_URL, "the-token".into()).build();
    if cfg!(feature = "tls") {
        assert!(matches!(built, Err(Error::NoCryptoProvider)), "{built:?}");
    } else {
        built.unwrap();
    }
}
