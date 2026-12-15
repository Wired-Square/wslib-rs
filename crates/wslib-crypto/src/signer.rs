use std::fmt;
use std::sync::Arc;

use pkcs8::der::asn1::{SequenceOf, UintRef};
use pkcs8::der::{Decode, Encode};
use pkcs8::spki::SubjectPublicKeyInfoRef;
use pkcs8::{DecodePrivateKey, EncodePublicKey};
use rand_core::{OsRng, RngCore};
use rustls::crypto::CryptoProvider;
use rustls::sign::SigningKey;
use rustls_pki_types::PrivateKeyDer;
use sha2::{Digest, Sha256};

use crate::random::{random_serial, serial_of};
use crate::{Error, KeyAlgorithm};

/// A private key that signs for rcgen with its algorithm's one scheme: loaded into a provider, or held elsewhere.
#[derive(Debug)]
pub struct Signer {
    key: Key,
    algorithm: KeyAlgorithm,
    spki: Vec<u8>,
    public_key: Vec<u8>,
}

type ExternalSign = Box<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

enum Key {
    Provider {
        provider: Arc<CryptoProvider>,
        signer: Box<dyn rustls::sign::Signer>,
    },
    External(ExternalSign),
}

impl Signer {
    /// Loads `key` through the provider, reading its algorithm from its public key.
    ///
    /// The public key is the provider's; when it gives none, a PKCS#8 P-256,
    /// P-384 or RSA key's is computed here, and any other key is refused.
    pub fn new(provider: Arc<CryptoProvider>, key: &PrivateKeyDer<'_>) -> Result<Self, Error> {
        let (signing, spki) = load(&provider, key)?;
        let algorithm = KeyAlgorithm::of_spki(&spki).ok_or(Error::Unsupported)?;
        let signer = signing
            .choose_scheme(&[algorithm.signature_scheme()])
            .ok_or(Error::NoScheme(algorithm))?;
        Self::with(Key::Provider { provider, signer }, algorithm, spki)
    }

    /// A key held elsewhere, such as in an OS key store, a TPM or an HSM, whose public key is `spki`.
    ///
    /// `sign` is given the message, hashes it with the algorithm's scheme and
    /// returns the raw signature: IEEE P1363 `r‖s` for ECDSA, which is
    /// converted to DER here, and PKCS#1 v1.5 for RSA. Its error is not kept,
    /// as rcgen has no place for it.
    pub fn external<E>(
        spki: Vec<u8>,
        sign: impl Fn(&[u8]) -> Result<Vec<u8>, E> + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        let algorithm = KeyAlgorithm::of_spki(&spki).ok_or(Error::Unsupported)?;
        let sign = Box::new(move |message: &[u8]| sign(message).ok());
        Self::with(Key::External(sign), algorithm, spki)
    }

    fn with(key: Key, algorithm: KeyAlgorithm, spki: Vec<u8>) -> Result<Self, Error> {
        let public_key = SubjectPublicKeyInfoRef::from_der(&spki)
            .ok()
            .and_then(|info| info.subject_public_key.as_bytes().map(<[u8]>::to_vec))
            .ok_or(Error::Unsupported)?;
        Ok(Self {
            key,
            algorithm,
            spki,
            public_key,
        })
    }

    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    /// The DER SubjectPublicKeyInfo.
    pub fn spki(&self) -> &[u8] {
        &self.spki
    }

    pub fn key_identifier(&self) -> [u8; 20] {
        key_identifier(&self.spki)
    }

    /// The provider the key was loaded into.
    ///
    /// # Panics
    ///
    /// For a [`Signer::external`] key, which has none.
    pub fn provider(&self) -> &Arc<CryptoProvider> {
        match &self.key {
            Key::Provider { provider, .. } => provider,
            Key::External(_) => panic!("an external signer has no crypto provider"),
        }
    }

    /// A certificate serial number as [`random_serial`] makes it, from the provider's randomness or, for an external key, the OS's.
    pub fn serial(&self) -> Result<[u8; 16], Error> {
        match &self.key {
            Key::Provider { provider, .. } => random_serial(provider),
            Key::External(_) => {
                let mut bytes = [0; 16];
                OsRng
                    .try_fill_bytes(&mut bytes)
                    .map_err(|_| Error::Random)?;
                Ok(serial_of(bytes))
            }
        }
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Provider { provider, signer } => f
                .debug_struct("Provider")
                .field("provider", provider)
                .field("signer", signer)
                .finish(),
            Self::External(_) => f.write_str("External"),
        }
    }
}

impl rcgen::PublicKeyData for Signer {
    fn der_bytes(&self) -> &[u8] {
        &self.public_key
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.algorithm.rcgen()
    }
}

impl rcgen::SigningKey for Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        match &self.key {
            Key::Provider { signer, .. } => signer.sign(message).ok(),
            Key::External(sign) => sign(message).and_then(|raw| match self.algorithm {
                KeyAlgorithm::EcP256 => ecdsa_der(&raw, 32),
                KeyAlgorithm::EcP384 => ecdsa_der(&raw, 48),
                KeyAlgorithm::Rsa2048 | KeyAlgorithm::Rsa4096 => Some(raw),
            }),
        }
        .ok_or(rcgen::Error::RemoteKeyError)
    }
}

fn ecdsa_der(p1363: &[u8], width: usize) -> Option<Vec<u8>> {
    if p1363.len() != 2 * width {
        return None;
    }
    let (r, s) = p1363.split_at(width);
    let mut pair = SequenceOf::<UintRef<'_>, 2>::new();
    pair.add(UintRef::new(r).ok()?).ok()?;
    pair.add(UintRef::new(s).ok()?).ok()?;
    pair.to_der().ok()
}

fn load(
    provider: &CryptoProvider,
    key: &PrivateKeyDer<'_>,
) -> Result<(Arc<dyn SigningKey>, Vec<u8>), Error> {
    let signing = provider
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(Error::Load)?;
    let spki = match (signing.public_key(), key) {
        (Some(spki), _) => spki.to_vec(),
        (None, PrivateKeyDer::Pkcs8(der)) => {
            spki_of_pkcs8(der.secret_pkcs8_der()).ok_or(Error::NoPublicKey)?
        }
        (None, _) => return Err(Error::NoPublicKey),
    };
    Ok((signing, spki))
}

fn spki_of_pkcs8(der: &[u8]) -> Option<Vec<u8>> {
    let encoded = if let Ok(key) = p256::SecretKey::from_pkcs8_der(der) {
        key.public_key().to_public_key_der()
    } else if let Ok(key) = p384::SecretKey::from_pkcs8_der(der) {
        key.public_key().to_public_key_der()
    } else {
        rsa::RsaPrivateKey::from_pkcs8_der(der)
            .ok()?
            .to_public_key()
            .to_public_key_der()
    };
    encoded.ok().map(|document| document.into_vec())
}

/// Whether `key`, loaded through the provider, is the private half of `spki`.
pub fn key_matches(
    provider: &CryptoProvider,
    key: &PrivateKeyDer<'_>,
    spki: &[u8],
) -> Result<bool, Error> {
    Ok(load(provider, key)?.1 == spki)
}

/// RFC 7093 method 1: the first 20 bytes of the SHA-256 of a DER SubjectPublicKeyInfo.
pub fn key_identifier(spki: &[u8]) -> [u8; 20] {
    let mut identifier = [0; 20];
    identifier.copy_from_slice(&Sha256::digest(spki)[..20]);
    identifier
}
