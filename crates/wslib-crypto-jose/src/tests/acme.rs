use std::collections::HashSet;
use std::sync::OnceLock;

use rustls::SignatureScheme;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::Signer;
use wslib_crypto::KeyAlgorithm;

use super::providers;
use super::rfc::{RFC_8037_A4_SIGNATURE, RFC_8037_A4_SIGNING_INPUT};
use crate::base64url::{decode, encode};
use crate::{Algorithm, Error, ErrorKind, FlattenedJws, Jwk, JwkError, KeyChange, KeyRef};

const ALGORITHMS: [Algorithm; 4] = [
    Algorithm::Es256,
    Algorithm::Es384,
    Algorithm::Rs256,
    Algorithm::EdDsa,
];

const URL: &str = "https://ca.test/acme/new-order";

/// RFC 8410's PKCS#8 for an Ed25519 seed, before the seed's 32 bytes.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

const RFC_8037_A1_SEED: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";

fn pkcs8(alg: Algorithm) -> PrivatePkcs8KeyDer<'static> {
    static KEYS: [OnceLock<Vec<u8>>; 4] = [const { OnceLock::new() }; 4];
    let generate =
        |algorithm: KeyAlgorithm| algorithm.generate().unwrap().secret_pkcs8_der().to_vec();
    let index = ALGORITHMS.iter().position(|each| *each == alg).unwrap();
    KEYS[index]
        .get_or_init(|| match alg {
            Algorithm::Es256 => generate(KeyAlgorithm::EcP256),
            Algorithm::Es384 => generate(KeyAlgorithm::EcP384),
            Algorithm::Rs256 => generate(KeyAlgorithm::Rsa2048),
            _ => [
                &ED25519_PKCS8_PREFIX[..],
                &decode(RFC_8037_A1_SEED).unwrap(),
            ]
            .concat(),
        })
        .clone()
        .into()
}

struct TestKey {
    alg: Algorithm,
    signer: Box<dyn Signer>,
    jwk: Jwk,
    spki: Vec<u8>,
}

impl TestKey {
    fn new(alg: Algorithm, provider: &CryptoProvider) -> Self {
        let signing = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(pkcs8(alg)))
            .unwrap();
        let scheme = match alg {
            Algorithm::Es256 => SignatureScheme::ECDSA_NISTP256_SHA256,
            Algorithm::Es384 => SignatureScheme::ECDSA_NISTP384_SHA384,
            Algorithm::Rs256 => SignatureScheme::RSA_PKCS1_SHA256,
            _ => SignatureScheme::ED25519,
        };
        let spki = signing.public_key().unwrap().to_vec();
        Self {
            alg,
            jwk: jwk_of_spki(alg, &spki),
            spki,
            signer: signing.choose_scheme(&[scheme]).unwrap(),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature = self.signer.sign(message).unwrap();
        match self.alg {
            Algorithm::Es256 => raw_ecdsa(&signature, 32),
            Algorithm::Es384 => raw_ecdsa(&signature, 48),
            _ => signature,
        }
    }

    fn header(&self) -> String {
        format!(
            r#"{{"alg":"{}","nonce":"bm9uY2U","url":"{URL}","jwk":{}}}"#,
            self.alg,
            self.jwk.to_canonical_json()
        )
    }

    /// The base64url protected header, payload and signature.
    fn parts(&self, header: &str, payload: &[u8]) -> [String; 3] {
        let (protected, payload) = (encode(header.as_bytes()), encode(payload));
        let signature = encode(&self.sign(format!("{protected}.{payload}").as_bytes()));
        [protected, payload, signature]
    }

    fn jws(&self, header: &str, payload: &[u8]) -> String {
        assemble(&self.parts(header, payload))
    }
}

fn assemble([protected, payload, signature]: &[String; 3]) -> String {
    format!(r#"{{"protected":"{protected}","payload":"{payload}","signature":"{signature}"}}"#)
}

fn jwk_of_spki(alg: Algorithm, spki: &[u8]) -> Jwk {
    let (info, _) = der(spki);
    let (_, key) = der(info);
    let key = &der(key).0[1..];
    let json = match alg {
        Algorithm::Es256 | Algorithm::Es384 => {
            let (x, y) = key[1..].split_at(key.len() / 2);
            let crv = if alg == Algorithm::Es256 {
                "P-256"
            } else {
                "P-384"
            };
            format!(
                r#"{{"kty":"EC","crv":"{crv}","x":"{}","y":"{}"}}"#,
                encode(x),
                encode(y)
            )
        }
        Algorithm::Rs256 => {
            let (n, rest) = der(der(key).0);
            let (e, _) = der(rest);
            let (n, e) = (encode(unsigned(n)), encode(unsigned(e)));
            format!(r#"{{"kty":"RSA","n":"{n}","e":"{e}"}}"#)
        }
        _ => format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{}"}}"#, encode(key)),
    };
    Jwk::from_json(&json).unwrap()
}

/// The contents of the DER element at the start of `input`, and what follows it.
fn der(input: &[u8]) -> (&[u8], &[u8]) {
    let (len, header) = match input[1] {
        short @ 0..0x80 => (usize::from(short), 2),
        long => {
            let count = usize::from(long & 0x7f);
            let len = input[2..2 + count]
                .iter()
                .fold(0, |len, &byte| len << 8 | usize::from(byte));
            (len, 2 + count)
        }
    };
    input[header..].split_at(len)
}

fn unsigned(integer: &[u8]) -> &[u8] {
    &integer[integer
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(integer.len())..]
}

fn raw_ecdsa(signature: &[u8], coordinate_len: usize) -> Vec<u8> {
    let (r, rest) = der(der(signature).0);
    let (s, _) = der(rest);
    [r, s]
        .iter()
        .flat_map(|integer| {
            let integer = unsigned(integer);
            std::iter::repeat_n(0, coordinate_len - integer.len()).chain(integer.iter().copied())
        })
        .collect()
}

fn each_key(test: impl Fn(&TestKey, &CryptoProvider)) {
    for (signing_name, signing) in providers() {
        for alg in ALGORITHMS {
            let key = TestKey::new(alg, &signing);
            for (verifying_name, verifying) in providers() {
                eprintln!("{alg} signed by {signing_name}, verified by {verifying_name}");
                test(&key, &verifying);
            }
        }
    }
}

fn parse_with_header(header: &str) -> Result<FlattenedJws, Error> {
    let protected = encode(header.as_bytes());
    FlattenedJws::parse(assemble(&[protected, String::new(), "AAAA".into()]).as_bytes())
}

#[test]
fn each_algorithm_verifies_with_its_header_through_both_providers() {
    each_key(|key, provider| {
        let jws = FlattenedJws::parse(key.jws(&key.header(), br#"{"a":1}"#).as_bytes()).unwrap();
        let header = jws.header();
        assert_eq!(header.alg, key.alg);
        assert_eq!(header.nonce.as_deref(), Some("bm9uY2U"));
        assert_eq!(header.url, URL);
        assert_eq!(header.key, KeyRef::Jwk(key.jwk.clone()));
        assert_eq!(jws.payload(), br#"{"a":1}"#);
        jws.verify(&key.jwk, provider).unwrap();
    });
}

#[test]
fn a_tampered_protected_header_payload_or_signature_fails() {
    each_key(|key, provider| {
        let parts = key.parts(&key.header(), b"{}");
        let mut flipped = decode(&parts[2]).unwrap();
        flipped[10] ^= 1;
        let tampered = [
            [
                encode(key.header().replace("new-order", "new-acct").as_bytes()),
                parts[1].clone(),
                parts[2].clone(),
            ],
            [parts[0].clone(), encode(b"{ }"), parts[2].clone()],
            [parts[0].clone(), parts[1].clone(), encode(&flipped)],
        ];
        for parts in tampered {
            let jws = FlattenedJws::parse(assemble(&parts).as_bytes()).unwrap();
            assert!(matches!(
                jws.verify(&key.jwk, provider),
                Err(Error::BadSignature)
            ));
        }
    });
}

#[test]
fn an_algorithm_that_does_not_suit_the_key_is_refused() {
    let provider = aws_lc_rs::default_provider();
    let keys = ALGORITHMS.map(|alg| TestKey::new(alg, &provider));
    for signer in &keys {
        let jws = FlattenedJws::parse(signer.jws(&signer.header(), b"").as_bytes()).unwrap();
        for other in keys.iter().filter(|other| other.alg != signer.alg) {
            assert!(matches!(
                jws.verify(&other.jwk, &provider),
                Err(Error::KeyMismatch(alg)) if alg == signer.alg
            ));
        }
    }
}

#[test]
fn an_rsa_key_under_2048_bits_is_refused() {
    for (first, len, bits) in [(0xc0, 128, 1024), (0x7f, 256, 2047)] {
        let n = encode(&[vec![first], vec![0xff; len - 1]].concat());
        let header = format!(
            r#"{{"alg":"RS256","url":"{URL}","jwk":{{"kty":"RSA","n":"{n}","e":"AQAB"}}}}"#
        );
        let error = parse_with_header(&header).unwrap_err();
        assert!(matches!(error, Error::Key(JwkError::RsaTooSmall(found)) if found == bits));
        assert_eq!(error.kind(), ErrorKind::BadPublicKey);
    }
}

#[test]
fn a_provider_without_the_algorithm_is_told_apart() {
    let provider = CryptoProvider {
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: &[],
            mapping: &[],
        },
        ..aws_lc_rs::default_provider()
    };
    let key = TestKey::new(Algorithm::Es256, &aws_lc_rs::default_provider());
    let jws = FlattenedJws::parse(key.jws(&key.header(), b"").as_bytes()).unwrap();
    assert!(matches!(
        jws.verify(&key.jwk, &provider),
        Err(Error::NoVerifier(Algorithm::Es256))
    ));
}

#[test]
fn an_ecdsa_signature_of_the_wrong_length_fails() {
    let provider = aws_lc_rs::default_provider();
    let key = TestKey::new(Algorithm::Es256, &provider);
    let mut parts = key.parts(&key.header(), b"");
    parts[2] = encode(&[decode(&parts[2]).unwrap(), vec![0]].concat());
    let jws = FlattenedJws::parse(assemble(&parts).as_bytes()).unwrap();
    assert!(matches!(
        jws.verify(&key.jwk, &provider),
        Err(Error::BadSignature)
    ));
}

#[test]
fn an_empty_payload_is_a_post_as_get_that_verifies() {
    each_key(|key, provider| {
        let header = format!(
            r#"{{"alg":"{}","nonce":"bm9uY2U","url":"{URL}","kid":"https://ca.test/acme/acct/1"}}"#,
            key.alg
        );
        let jws = FlattenedJws::parse(key.jws(&header, b"").as_bytes()).unwrap();
        assert_eq!(jws.payload(), b"");
        assert_eq!(
            jws.header().key,
            KeyRef::Kid("https://ca.test/acme/acct/1".into())
        );
        jws.verify(&key.jwk, provider).unwrap();
    });
}

#[test]
fn the_ed25519_test_key_signs_as_rfc_8037_a4_does() {
    for (_, provider) in providers() {
        let key = TestKey::new(Algorithm::EdDsa, &provider);
        assert_eq!(
            key.sign(RFC_8037_A4_SIGNING_INPUT.as_bytes()),
            decode(RFC_8037_A4_SIGNATURE).unwrap()
        );
    }
}

#[test]
fn jwk_and_kid_together_or_neither_is_refused() {
    let jwk = TestKey::new(Algorithm::EdDsa, &aws_lc_rs::default_provider())
        .jwk
        .to_canonical_json();
    let both =
        format!(r#"{{"alg":"EdDSA","url":"{URL}","jwk":{jwk},"kid":"https://ca.test/a/1"}}"#);
    assert!(matches!(
        parse_with_header(&both),
        Err(Error::BothJwkAndKid)
    ));
    let neither = format!(r#"{{"alg":"EdDSA","url":"{URL}"}}"#);
    assert!(matches!(
        parse_with_header(&neither),
        Err(Error::NeitherJwkNorKid)
    ));
}

#[test]
fn none_hmac_and_unlisted_algorithms_are_refused() {
    for alg in ["none", "HS256", "PS256", "ES512", "es256"] {
        let header = format!(r#"{{"alg":"{alg}","url":"{URL}","kid":"https://ca.test/a/1"}}"#);
        assert!(matches!(
            parse_with_header(&header),
            Err(Error::UnsupportedAlgorithm(found)) if found == alg
        ));
    }
}

#[test]
fn a_critical_extension_is_refused() {
    let header = format!(r#"{{"alg":"ES256","url":"{URL}","kid":"k","crit":["b64"],"b64":false}}"#);
    assert!(matches!(parse_with_header(&header), Err(Error::Critical)));
}

#[test]
fn url_is_required_and_nonce_is_not() {
    let missing_url = r#"{"alg":"ES256","nonce":"bm9uY2U","kid":"k"}"#;
    assert!(matches!(
        parse_with_header(missing_url),
        Err(Error::Missing("url"))
    ));
    let inner = format!(r#"{{"alg":"ES256","url":"{URL}","kid":"k","typ":"ignored"}}"#);
    assert_eq!(parse_with_header(&inner).unwrap().header().nonce, None);
}

#[test]
fn padding_and_the_standard_alphabet_are_refused() {
    let key = TestKey::new(Algorithm::Es256, &aws_lc_rs::default_provider());
    let parts = key.parts(&key.header(), b"{}");
    for (index, member) in ["protected", "payload", "signature"]
        .into_iter()
        .enumerate()
    {
        for bad in [format!("{}=", parts[index]), format!("{}+/", parts[index])] {
            let mut tampered = parts.clone();
            tampered[index] = bad;
            assert!(matches!(
                FlattenedJws::parse(assemble(&tampered).as_bytes()),
                Err(Error::Malformed(found)) if found == member
            ));
        }
    }
}

#[test]
fn an_unprotected_header_or_general_serialisation_is_refused() {
    let key = TestKey::new(Algorithm::Es256, &aws_lc_rs::default_provider());
    let jws = key.jws(&key.header(), b"{}");
    for member in [r#""header":{}"#, r#""signatures":[]"#] {
        let json = jws.replacen('{', &format!("{{{member},"), 1);
        assert!(matches!(
            FlattenedJws::parse(json.as_bytes()),
            Err(Error::UnexpectedMember(_))
        ));
    }
}

#[test]
fn a_private_key_in_the_header_is_refused() {
    let jwk = r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#;
    let header = format!(r#"{{"alg":"EdDSA","url":"{URL}","jwk":{jwk}}}"#);
    assert!(matches!(
        parse_with_header(&header),
        Err(Error::Key(JwkError::PrivateKey))
    ));
}

#[test]
fn keys_equal_by_canonical_form_whatever_the_order_and_extra_members() {
    let key = TestKey::new(Algorithm::Es384, &aws_lc_rs::default_provider()).jwk;
    let canonical = key.to_canonical_json();
    let members: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&canonical).unwrap();
    let reordered = format!(
        r#"{{ "y": {}, "use": "sig", "x": {}, "kid": "k1", "kty": "EC", "key_ops": ["verify"], "crv": "P-384", "alg": "ES384" }}"#,
        members["y"], members["x"]
    );
    let other = Jwk::from_json(&reordered).unwrap();
    assert_eq!(other, key);
    assert_eq!(other.to_canonical_json(), canonical);
    assert_eq!(other.thumbprint(), key.thumbprint());
    assert_eq!(HashSet::from([key.clone(), other]).len(), 1);
    assert_eq!(Jwk::from_json(&canonical).unwrap(), key);
    assert_eq!(serde_json::from_str::<Jwk>(&canonical).unwrap(), key);
}

#[test]
fn malformed_key_members_are_refused() {
    let x32 = encode(&[1; 32]);
    let x31 = encode(&[1; 31]);
    for (json, member) in [
        (
            format!(r#"{{"kty":"EC","crv":"P-256","x":"{x31}","y":"{x32}"}}"#),
            "x",
        ),
        (
            format!(r#"{{"kty":"EC","crv":"P-384","x":"{x32}","y":"{x32}"}}"#),
            "x",
        ),
        (r#"{"kty":"RSA","n":"AAEB","e":"AQAB"}"#.to_owned(), "n"),
        (
            format!(r#"{{"kty":"RSA","n":"{}","e":""}}"#, encode(&[0xc0; 256])),
            "e",
        ),
        (
            format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{x31}"}}"#),
            "x",
        ),
        (r#"{"kty":"OKP","crv":"Ed25519","x":7}"#.to_owned(), "x"),
    ] {
        assert!(
            matches!(Jwk::from_json(&json), Err(JwkError::Malformed(found)) if found == member),
            "{json}"
        );
    }
    assert!(matches!(
        Jwk::from_json(r#"{"kty":"oct"}"#),
        Err(JwkError::Unsupported(_))
    ));
    assert!(matches!(
        Jwk::from_json(r#"{"kty":"OKP","crv":"Ed448","x":""}"#),
        Err(JwkError::Unsupported(_))
    ));
}

#[test]
fn the_spki_and_algorithm_are_those_the_providers_give() {
    for (name, provider) in providers() {
        for alg in ALGORITHMS {
            let key = TestKey::new(alg, &provider);
            assert_eq!(
                key.jwk.subject_public_key_info(),
                key.spki,
                "{alg} by {name}"
            );
            assert_eq!(key.jwk.algorithm(), alg);
        }
    }
}

#[test]
fn all_algorithms_are_listed_by_their_alg_names() {
    assert_eq!(
        Algorithm::ALL.map(Algorithm::as_str),
        ["ES256", "ES384", "RS256", "EdDSA"]
    );
}

#[test]
fn each_error_has_its_acme_kind() {
    for (error, kind) in [
        (Error::Malformed("payload"), ErrorKind::Malformed),
        (Error::Missing("url"), ErrorKind::Malformed),
        (Error::Critical, ErrorKind::Malformed),
        (Error::BothJwkAndKid, ErrorKind::Malformed),
        (Error::UrlMismatch, ErrorKind::Malformed),
        (
            Error::UnsupportedAlgorithm("none".into()),
            ErrorKind::BadSignatureAlgorithm,
        ),
        (
            Error::KeyMismatch(Algorithm::Es256),
            ErrorKind::BadSignatureAlgorithm,
        ),
        (
            Error::Key(JwkError::Malformed("x")),
            ErrorKind::BadPublicKey,
        ),
        (
            Error::Key(JwkError::Unsupported("oct".into())),
            ErrorKind::BadPublicKey,
        ),
        (Error::OldKeyMismatch, ErrorKind::Malformed),
        (Error::BadSignature, ErrorKind::Malformed),
        (
            Error::NoVerifier(Algorithm::Rs256),
            ErrorKind::ServerConfiguration,
        ),
    ] {
        assert_eq!(error.kind(), kind, "{error}");
    }
}

const KEY_CHANGE_URL: &str = "https://ca.test/acme/key-change";
const ACCOUNT: &str = "https://ca.test/acme/acct/1";

fn inner_header(new: &TestKey) -> String {
    format!(
        r#"{{"alg":"{}","url":"{KEY_CHANGE_URL}","jwk":{}}}"#,
        new.alg,
        new.jwk.to_canonical_json()
    )
}

fn key_change_payload(old_key: &Jwk) -> String {
    format!(
        r#"{{"account":"{ACCOUNT}","oldKey":{}}}"#,
        old_key.to_canonical_json()
    )
}

fn outer(old: &TestKey, inner: &str) -> FlattenedJws {
    let header = format!(
        r#"{{"alg":"{}","nonce":"bm9uY2U","url":"{KEY_CHANGE_URL}","kid":"{ACCOUNT}"}}"#,
        old.alg
    );
    FlattenedJws::parse(old.jws(&header, inner.as_bytes()).as_bytes()).unwrap()
}

#[test]
fn a_key_change_gives_the_new_key_and_account() {
    for (_, provider) in providers() {
        for (old_alg, new_alg) in [
            (Algorithm::Es256, Algorithm::EdDsa),
            (Algorithm::Rs256, Algorithm::Es384),
        ] {
            let (old, new) = (
                TestKey::new(old_alg, &provider),
                TestKey::new(new_alg, &provider),
            );
            let inner = new.jws(&inner_header(&new), key_change_payload(&old.jwk).as_bytes());
            let outer = outer(&old, &inner);
            outer.verify(&old.jwk, &provider).unwrap();
            let KeyChange { new_key, account } = outer.key_change(&old.jwk, &provider).unwrap();
            assert_eq!((new_key, account.as_str()), (new.jwk.clone(), ACCOUNT));
            let (header, payload) = outer.into_parts();
            assert_eq!(
                (header.url.as_str(), payload),
                (KEY_CHANGE_URL, inner.into_bytes())
            );
        }
    }
}

#[test]
fn a_key_change_refuses_each_broken_rule() {
    let provider = aws_lc_rs::default_provider();
    let (old, new) = (
        TestKey::new(Algorithm::Es256, &provider),
        TestKey::new(Algorithm::EdDsa, &provider),
    );
    let stranger = TestKey::new(Algorithm::Es384, &provider).jwk;
    let header = inner_header(&new);
    let payload = key_change_payload(&old.jwk);
    let mut flipped = new.parts(&header, payload.as_bytes());
    flipped[2] = encode(
        &decode(&flipped[2])
            .unwrap()
            .iter()
            .map(|byte| byte ^ 1)
            .collect::<Vec<_>>(),
    );
    let private_old_key = payload.replacen(r#""kty""#, r#""d":"AQAB","kty""#, 1);
    let cases: [(String, Error, ErrorKind); 9] = [
        (
            new.jws(
                &header.replacen('{', r#"{"nonce":"bm9uY2U","#, 1),
                payload.as_bytes(),
            ),
            Error::InnerNonce,
            ErrorKind::Malformed,
        ),
        (
            new.jws(
                &format!(r#"{{"alg":"EdDSA","url":"{KEY_CHANGE_URL}","kid":"{ACCOUNT}"}}"#),
                payload.as_bytes(),
            ),
            Error::InnerKid,
            ErrorKind::Malformed,
        ),
        (
            new.jws(
                &header.replace("key-change", "new-order"),
                payload.as_bytes(),
            ),
            Error::UrlMismatch,
            ErrorKind::Malformed,
        ),
        (
            assemble(&flipped),
            Error::BadSignature,
            ErrorKind::Malformed,
        ),
        (
            new.jws(&header, key_change_payload(&stranger).as_bytes()),
            Error::OldKeyMismatch,
            ErrorKind::Malformed,
        ),
        (
            new.jws(&header, private_old_key.as_bytes()),
            Error::Key(JwkError::PrivateKey),
            ErrorKind::BadPublicKey,
        ),
        (
            new.jws(&header, br#"{"oldKey":{}}"#),
            Error::Missing("account"),
            ErrorKind::Malformed,
        ),
        (
            new.jws(&header, format!(r#"{{"account":"{ACCOUNT}"}}"#).as_bytes()),
            Error::Missing("oldKey"),
            ErrorKind::Malformed,
        ),
        (
            "{}".into(),
            Error::Missing("protected"),
            ErrorKind::Malformed,
        ),
    ];
    for (inner, expected, kind) in cases {
        let error = outer(&old, &inner)
            .key_change(&old.jwk, &provider)
            .unwrap_err();
        assert_eq!(error.to_string(), expected.to_string());
        assert_eq!(error.kind(), kind);
    }
}
