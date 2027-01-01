use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use rustls_pki_types::{CertificateDer, TrustAnchor};
use wslib_crypto::Fingerprint;
use wslib_crypto_x509::chain::{ChainError, trust_anchor};
use wslib_crypto_x509::pem;

/// What to trust when dialling out: the OS's roots, authorities, and pins by host.
#[derive(Clone, Debug, Default)]
pub struct Trust {
    pub(crate) os_roots: bool,
    pub(crate) anchors: Vec<(CertificateDer<'static>, TrustAnchor<'static>)>,
    pub(crate) pins: HashMap<String, Pin>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Pin {
    Certificate(Fingerprint),
    Key(KeyFingerprint),
}

impl Trust {
    /// The operating system's roots; [`Trust::default`] is nothing at all.
    pub fn os_roots() -> Self {
        Self {
            os_roots: true,
            ..Self::default()
        }
    }

    /// Trusts what `certificate`, an authority's, signs.
    pub fn anchor(&mut self, certificate: &CertificateDer<'_>) -> Result<(), AnchorError> {
        self.anchors.push(authority(certificate)?);
        Ok(())
    }

    /// Trusts what each certificate in `pem` signs, all of them or none.
    pub fn anchor_pem(&mut self, pem: &str) -> Result<(), AnchorError> {
        let anchors = pem::certificates(pem)?
            .iter()
            .map(authority)
            .collect::<Result<Vec<_>, _>>()?;
        self.anchors.extend(anchors);
        Ok(())
    }

    /// The authorities' certificates, in the order anchored.
    pub fn anchors(&self) -> impl Iterator<Item = &CertificateDer<'static>> {
        self.anchors.iter().map(|(certificate, _)| certificate)
    }

    /// Trusts exactly the certificate with `fingerprint` for `host`, replacing any earlier pin.
    pub fn pin(&mut self, host: &str, fingerprint: Fingerprint) {
        self.pins
            .insert(normalise_host(host), Pin::Certificate(fingerprint));
    }

    /// Trusts any certificate over the key with `fingerprint` for `host`, replacing any earlier pin.
    pub fn pin_key(&mut self, host: &str, fingerprint: KeyFingerprint) {
        self.pins
            .insert(normalise_host(host), Pin::Key(fingerprint));
    }
}

/// The SHA-256 of a certificate's DER SubjectPublicKeyInfo, spelt as a
/// [`Fingerprint`] is: it holds while a certificate is re-minted over the same key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyFingerprint(pub Fingerprint);

impl KeyFingerprint {
    pub fn of(certificate: &CertificateDer<'_>) -> Result<Self, wslib_crypto_x509::Error> {
        let view = wslib_crypto_x509::inspect(certificate)?;
        Ok(Self(Fingerprint::of(&view.spki)))
    }
}

impl fmt::Display for KeyFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for KeyFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyFingerprint({self})")
    }
}

impl FromStr for KeyFingerprint {
    type Err = wslib_crypto::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse().map(Self)
    }
}

pub(crate) fn authority(
    certificate: &CertificateDer<'_>,
) -> Result<(CertificateDer<'static>, TrustAnchor<'static>), AnchorError> {
    let view = wslib_crypto_x509::inspect(certificate)?;
    if !view.ca {
        return Err(AnchorError::NotAnAuthority {
            fingerprint: view.fingerprint,
        });
    }
    Ok((certificate.clone().into_owned(), trust_anchor(certificate)?))
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AnchorError {
    #[error("not a readable certificate")]
    Unreadable(#[from] wslib_crypto_x509::Error),
    /// A leaf would otherwise anchor itself and trust the one host presenting it.
    #[error("certificate {fingerprint} is not an authority's: it has no CA:TRUE")]
    NotAnAuthority { fingerprint: Fingerprint },
    #[error("not usable as a trust anchor")]
    Unusable(#[from] ChainError),
    #[error("no authority was given")]
    NoneGiven,
}

/// The one spelling of a host a pin is keyed by, so a pin and the name rustls
/// dialled agree: an address in canonical form, a name in lowercase without a
/// trailing dot.
pub fn normalise_host(host: &str) -> String {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    match host.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => host.trim_end_matches('.').to_ascii_lowercase(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls_pki_types::ServerName;

    use super::*;
    use crate::testing::{Authority, self_signed};

    #[test]
    fn a_pin_is_spelled_the_way_rustls_dials_it() {
        for host in [
            "10.0.50.198",
            "[fe80::1]",
            "[FE80::0001]",
            "widget.example.com",
            "Widget.Example.Com.",
        ] {
            let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
            let name = ServerName::try_from(unbracketed).expect("a name rustls accepts");
            assert_eq!(
                normalise_host(host),
                normalise_host(&name.to_str()),
                "{host}"
            );
        }
        assert_eq!(normalise_host(" [FE80::0001] "), "fe80::1");
        assert_eq!(normalise_host("Widget.Local."), "widget.local");
    }

    #[test]
    fn only_an_authority_anchors() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut trust = Trust::default();
        trust
            .anchor(&Authority::new(provider.clone(), "Widget Root").certificate)
            .expect("an authority");

        let leaf = &self_signed(provider, &["127.0.0.1"]).chain[0];
        assert!(matches!(
            trust.anchor(leaf),
            Err(AnchorError::NotAnAuthority { fingerprint }) if fingerprint == Fingerprint::of(leaf)
        ));
        assert!(matches!(
            trust.anchor(&CertificateDer::from(vec![0x30, 0x00])),
            Err(AnchorError::Unreadable(_))
        ));
        assert_eq!(trust.anchors.len(), 1);
    }

    #[test]
    fn an_anchor_error_says_only_its_own_part_and_carries_its_cause() {
        let unreadable = Trust::default()
            .anchor(&CertificateDer::from(vec![0x30, 0x00]))
            .unwrap_err();
        assert_eq!(unreadable.to_string(), "not a readable certificate");
        let source = std::error::Error::source(&unreadable)
            .and_then(|e| e.downcast_ref::<wslib_crypto_x509::Error>());
        assert!(source.is_some(), "{unreadable:?}");

        let unusable = AnchorError::from(ChainError::Expired);
        assert_eq!(unusable.to_string(), "not usable as a trust anchor");
        let source =
            std::error::Error::source(&unusable).and_then(|e| e.downcast_ref::<ChainError>());
        assert!(matches!(source, Some(ChainError::Expired)), "{unusable:?}");
    }

    #[test]
    fn a_pem_of_several_authorities_anchors_each_and_reads_back_as_der() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let roots = ["Widget Root", "Gadget Root"]
            .map(|name| Authority::new(provider.clone(), name).certificate);
        let bundle: String = roots
            .iter()
            .map(|root| pem::encode(pem::CERTIFICATE, root))
            .collect();

        let mut trust = Trust::default();
        trust.anchor_pem(&bundle.replace('\n', "\r\n")).unwrap();
        assert!(trust.anchors().eq(&roots));

        let leaf = pem::encode(
            pem::CERTIFICATE,
            &self_signed(provider, &["127.0.0.1"]).chain[0],
        );
        assert!(matches!(
            trust.anchor_pem(&format!("{bundle}{leaf}")),
            Err(AnchorError::NotAnAuthority { .. })
        ));
        assert!(matches!(
            trust.anchor_pem("not PEM"),
            Err(AnchorError::Unreadable(_))
        ));
        assert_eq!(trust.anchors().count(), 2, "all or none");
    }
}
