//! Its own process, so no test here may install a rustls provider.
#![cfg(feature = "tls")]

use wslib_mail_smtp::{ConfigErrorKind, Mailer, Mode};
use wslib_secret::Secret;

#[test]
fn a_tls_url_is_refused_without_a_provider_and_plain_still_builds() {
    for url in [
        "smtps://user:pw@mail.example.com",
        "smtp://user:pw@mail.example.com?tls=required",
    ] {
        let error = Mailer::from_url(&Secret::new(url)).expect_err(url);
        assert_eq!(error.kind(), ConfigErrorKind::NoCryptoProvider, "{url}");
    }
    let plain = Mailer::from_url(&Secret::new("smtp://127.0.0.1")).expect("plain");
    assert_eq!(plain.mode(), Mode::Plain);
}
