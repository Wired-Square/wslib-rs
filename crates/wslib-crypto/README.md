# wslib-crypto

Keys for X.509 through the app's rustls `CryptoProvider`. This crate
generates P-256, P-384, RSA-2048 and RSA-4096 keys in pure Rust
(RustCrypto) as PKCS#8; the provider loads them, signs, verifies and
supplies randomness. No provider is enabled here and any works; the tests run
on aws-lc-rs and rustls-openssl.

```rust
use wslib_crypto::{KeyAlgorithm, Signer};

let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
let key = KeyAlgorithm::EcP256.generate()?; // store this PKCS#8
let signer = Signer::new(provider, &key.into())?;
// `signer` is an rcgen 0.14 SigningKey; wslib-crypto-x509 mints with it.
```

## What's here

- **`KeyAlgorithm`**: `EcP256`, `EcP384`, `Rsa2048` and `Rsa4096`, spelt
  `ec-p256` and so on by `Display` and `FromStr`. `of_spki` reads one from a
  public key. Each has one signature scheme: ECDSA with SHA-256 or SHA-384
  by curve, RSA PKCS#1 with SHA-256.
- **`KeyAlgorithm::generate`**: a new key as PKCS#8 DER. **It blocks**: RSA
  takes seconds, and RSA-4096 has taken over eight; use `spawn_blocking` in
  an async app. Unoptimised, it takes far longer, so a workspace whose tests
  generate RSA keys can set `[profile.dev.package.num-bigint-dig]
  opt-level = 3`.
- **`to_pkcs8(&key)`**: a pasted key as PKCS#8: SEC1 P-256 and P-384 are
  converted, PKCS#1 RSA-2048 and RSA-4096 wrapped, PKCS#8 copied. The
  result implements `Zeroize`, as `generate`'s does, so wrap it in
  `zeroize::Zeroizing` to wipe it on drop.
- **`Signer::new(provider, &key)`**: a key loaded through the provider, as
  rcgen's `SigningKey` and `PublicKeyData`. The algorithm is read from the
  key, and the signer offers its one scheme only. The public key is the
  provider's; when the provider gives none, it is computed from a PKCS#8
  key of the four algorithms, and any other key is refused with
  `Error::NoPublicKey`.
- **`Signer::external(spki, sign)`**: a key held elsewhere, such as a
  non-exportable OS key, a TPM or an HSM. `sign` hashes and signs the
  message and returns the raw signature: P1363 `r‖s` for ECDSA, converted
  to DER here, or PKCS#1 v1.5 for RSA. No provider is needed;
  `provider()` panics on such a signer.
- **`Signer::serial()`**: a serial as `random_serial` makes it, from the
  signer's provider or, for an external key, the OS.
- **`key_matches(provider, &key, spki)`**: whether a private key is the
  other half of a certificate's SubjectPublicKeyInfo, as the provider sees it.
- **`key_identifier(spki)`**: RFC 7093 method 1, the first 20 bytes of the
  SHA-256 of the SubjectPublicKeyInfo, for subject and authority key
  identifiers.
- **`random_serial(provider)`**: a 16-byte positive serial from the
  provider's randomness.
- **`random::<N>(provider)`**: `N` bytes from the provider's randomness.
  `random_default::<N>()` takes them from the process's default provider,
  and returns `Error::NoProvider` when none is installed.
- **`Fingerprint`**: the SHA-256 of some DER. `Display` is lowercase hex,
  `colons()` is `AB:CD:…` as browsers show it, and `FromStr` reads either.
  `as_bytes()` and `From<[u8; 32]>` go to and from the digest.

## What isn't

Certificates themselves: see `wslib-crypto-x509`. Ed25519 and other curves,
and signing schemes other than the one per algorithm above (no RSA-PSS).
