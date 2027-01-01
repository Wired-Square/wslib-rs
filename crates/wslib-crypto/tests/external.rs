use std::convert::Infallible;
use std::sync::Arc;

use p256::ecdsa::signature::Signer as _;
use pkcs8::DecodePrivateKey;
use rustls::crypto::CryptoProvider;
use rustls_pki_types::PrivateKeyDer;
use wslib_crypto::{Error, KeyAlgorithm, Signer};

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn verifies(algorithm: KeyAlgorithm, signer: &Signer, message: &[u8], signature: &[u8]) -> bool {
    let (_, verifiers) = provider()
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == algorithm.signature_scheme())
        .expect("the provider verifies the scheme");
    let public_key = rcgen::PublicKeyData::der_bytes(signer);
    verifiers
        .iter()
        .any(|v| v.verify_signature(public_key, message, signature).is_ok())
}

/// An external signer over a freshly generated key, signing as a platform key store would.
fn external(algorithm: KeyAlgorithm) -> Signer {
    let pkcs8 = algorithm.generate().expect("generates");
    let held = Signer::new(provider(), &PrivateKeyDer::Pkcs8(pkcs8.clone_key())).expect("loads");
    let spki = held.spki().to_vec();
    let der = pkcs8.secret_pkcs8_der().to_vec();
    match algorithm {
        KeyAlgorithm::EcP256 => {
            let key = p256::ecdsa::SigningKey::from_pkcs8_der(&der).unwrap();
            Signer::external(spki, move |message| {
                let signature: p256::ecdsa::Signature = key.sign(message);
                Ok::<_, Infallible>(signature.to_bytes().to_vec())
            })
        }
        KeyAlgorithm::EcP384 => {
            let key = p384::ecdsa::SigningKey::from_pkcs8_der(&der).unwrap();
            Signer::external(spki, move |message| {
                let signature: p384::ecdsa::Signature = key.sign(message);
                Ok::<_, Infallible>(signature.to_bytes().to_vec())
            })
        }
        KeyAlgorithm::Rsa2048 | KeyAlgorithm::Rsa4096 => {
            Signer::external(spki, move |message| rcgen::SigningKey::sign(&held, message))
        }
    }
    .expect("takes the public key")
}

#[test]
fn an_external_key_signs_every_algorithm_in_the_form_its_scheme_verifies() {
    for algorithm in [
        KeyAlgorithm::EcP256,
        KeyAlgorithm::EcP384,
        KeyAlgorithm::Rsa2048,
    ] {
        let signer = external(algorithm);
        assert_eq!(signer.algorithm(), algorithm);
        for n in 0..32u8 {
            let message = [n; 40];
            let signature = rcgen::SigningKey::sign(&signer, &message).expect("signs");
            assert!(
                verifies(algorithm, &signer, &message, &signature),
                "{algorithm}: message {n} does not verify"
            );
        }
    }
}

#[test]
fn a_raw_signature_of_the_wrong_length_or_a_failed_one_is_an_error() {
    let spki = external(KeyAlgorithm::EcP256).spki().to_vec();
    let short = Signer::external(spki.clone(), |_| Ok::<_, Infallible>(vec![1; 63])).unwrap();
    let failing = Signer::external(spki, |_| Err("the key store refused")).unwrap();
    for signer in [short, failing] {
        assert!(matches!(
            rcgen::SigningKey::sign(&signer, b"message"),
            Err(rcgen::Error::RemoteKeyError)
        ));
    }
}

#[test]
fn a_public_key_of_another_algorithm_is_refused() {
    let refused = Signer::external(vec![0x30, 0x00], |_| Ok::<_, Infallible>(Vec::new()));
    assert!(matches!(refused, Err(Error::Unsupported)));
}

#[test]
fn an_external_key_makes_serials_without_a_provider() {
    let signer = external(KeyAlgorithm::EcP256);
    let serials: Vec<[u8; 16]> = (0..64).map(|_| signer.serial().unwrap()).collect();
    assert!(
        serials
            .iter()
            .all(|serial| (0x40..0x80).contains(&serial[0]))
    );
    assert!(serials.windows(2).all(|pair| pair[0] != pair[1]));
}

#[test]
#[should_panic(expected = "no crypto provider")]
fn an_external_key_has_no_provider() {
    external(KeyAlgorithm::EcP256).provider();
}
