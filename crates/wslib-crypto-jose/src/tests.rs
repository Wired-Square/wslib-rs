use rustls::crypto::{CryptoProvider, aws_lc_rs};

mod acme;
mod rfc;

fn providers() -> [(&'static str, CryptoProvider); 2] {
    [
        ("aws-lc-rs", aws_lc_rs::default_provider()),
        ("openssl", rustls_openssl::default_provider()),
    ]
}
