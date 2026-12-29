# Changelog

## 0.2.1

- `discover` reads an issuer's `/.well-known/openid-configuration` into a
  `Discovered`, and refuses a document for another issuer or one that rules
  out RS256. `Discovered::new` sets one by hand, and `Verifier::discovered`
  checks tokens against its `jwks_uri`. `DiscoveryError` keeps `Unreachable`,
  `NotOidc` (an HTTP 4xx included) and `IssuerMismatch` apart. `ClientAuth`
  reads and writes as `client_secret_post` and `client_secret_basic`.
- `sign-in` feature, off by default: `Provider` runs the authorisation-code
  flow with PKCE, `state` and `nonce`, for a public client or one with a
  secret. `begin` gives the URL and a cookie value, `finish` the ID token's
  claims as the caller's type. The cookie is the only state, so another
  `Provider` with the same settings can finish the sign-in. `SignInError`
  keeps `NotPending`, `Refused`, `Unavailable` and `Rejected` apart. A key the
  issuer has just rotated to verifies at once in `finish`; `Verifier::verify`
  keeps its refetch window. `Secret` is wslib-secret's, re-exported.
- `Provider::check_client` tests a client id and secret against the token
  endpoint before anyone signs in.
- `testing` feature, off by default: `testing::FakeIssuer`, an issuer on
  loopback that signs in, refuses, rotates its key, goes down and answers
  discovery with another body when told.

## 0.2.0

- `Error::Rejected` and `Error::Unavailable` are struct variants: `why` is
  the crate's own sentence, `Unavailable`'s `url` is the JWKS's, named in its
  message, and `source()` is the jsonwebtoken, serde_json or reqwest error
  behind it, held in an `Arc` so `Error` stays `Clone` and a cached fetch
  failure keeps its cause. `Error` no longer derives `PartialEq` or `Eq`.

## 0.1.0

- `Verifier`: checks RS256 ID tokens for one issuer and audience (signature,
  `iss`, `aud`, `exp`, `nbf`, and `token_use` when asked) and deserialises the
  claims into the caller's type. `Verifier::cognito` builds the issuer from a
  region and user pool and refuses access tokens.
- Keys from the issuer's JWKS, cached. A token whose key isn't cached refetches
  at most once per 30 s window, after a success or a failure, and concurrent
  misses share the fetch. Keys older than 1 h are refetched on the next token;
  a failed fetch keeps the keys held. Fetches time out after 5 s. All settable.
- Non-RS256 and non-signing keys in the JWKS are skipped.
- `Error` keeps `Rejected` (a bad token) and `Unavailable` (keys couldn't be
  fetched) apart. No logging.
- The app builds the `reqwest::Client` and picks the crypto backend, with the
  `rust-crypto` or `aws-lc-rs` feature or its own jsonwebtoken `CryptoProvider`.
