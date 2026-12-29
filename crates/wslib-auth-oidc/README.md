# wslib-auth-oidc

Signs people in with an OIDC issuer, and hands back the ID token's claims as
the caller's type. It reads the issuer's discovery document, runs the
authorisation-code flow with PKCE, and verifies ID tokens (RS256) against the
issuer's JWKS. Keys are cached and refetched when a token names one the cache
doesn't hold, so a rotation is picked up, without letting a flood of bad
tokens or a failing issuer cause a fetch per request.

## Signing in

With the `sign-in` feature:

```rust
let issuer = wslib_auth_oidc::discover(&http, "https://issuer.example").await?;
let provider = Provider::new(http, &issuer, client_id, "https://app.example/callback")
    .with_client_secret(secret);

// GET /sign-in: redirect to begun.url, and set begun.pending as a cookie.
let begun = provider.begin()?;

// GET /callback: the query deserialises into a Callback. Clear the cookie.
match provider.finish::<Claims>(&callback, pending.as_ref()).await {
    Ok(claims) => { /* signed in as claims.sub */ }
    Err(SignInError::NotPending { .. }) => { /* 400: start again */ }
    Err(SignInError::Refused { .. }) => { /* 401, or a misconfigured client */ }
    Err(SignInError::Unavailable { .. }) => { /* 503: the issuer can't be reached */ }
    Err(_) => { /* 401 */ }
}
```

`begun.pending` ties the callback to the browser that began. Set it with a
`__Host-` name, `HttpOnly`, `Secure`, `Path=/` and `SameSite=Lax`. Not
`Strict`: the callback is a navigation from the issuer's site, and a `Strict`
cookie would not come with it. The `__Host-` prefix stops a sibling subdomain
planting one. It requires `Secure`, so a development server on plain http
needs another name. Use one name per provider: under a shared one, sign-ins
begun at two providers in one browser overwrite each other, and the first
fails `NotPending`.

## Checking a token

With no feature, for an app handed ID tokens:

```rust
#[derive(serde::Deserialize)]
struct Claims {
    sub: String,
    email: Option<String>,
}

let verifier = wslib_auth_oidc::Verifier::cognito(http, "ap-southeast-2", pool_id, client_id);
match verifier.verify::<Claims>(token).await {
    Ok(claims) => { /* signed in as claims.sub */ }
    Err(wslib_auth_oidc::Error::Unavailable { .. }) => { /* 503: the issuer can't be reached */ }
    Err(wslib_auth_oidc::Error::Rejected { .. }) => { /* 401 */ }
    Err(_) => { /* 401 */ }
}
```

## Setting it up

- **The crypto backend is the app's.** Enable exactly one of the
  `rust-crypto` and `aws-lc-rs` features (they pick jsonwebtoken's), or
  install a jsonwebtoken `CryptoProvider`. Without one, or with both, the
  first verify panics.
- **So is the HTTP client.** Pass a `reqwest::Client` (0.13) built with the
  app's TLS provider and roots. An app still on reqwest 0.12 carries both.
  For sign-in, build it with `redirect::Policy::none()`: a token endpoint that
  redirects could otherwise send the client secret on to another host.
- **One `Provider` or `Verifier` per issuer, shared** (in an `Arc` or app
  state): each holds its own key cache. Call `refresh` at start-up to warm it,
  if the first sign-in shouldn't wait on a fetch.
- **The issuer is compared exactly.** `https://x/` and `https://x` are
  different issuers; the one the document states is `IssuerMismatch`'s `found`.
- **Test the client when an administrator saves it**, with `check_client`.

## What's here

- **`discover(&http, issuer)`**: one GET of
  `<issuer>/.well-known/openid-configuration`, within 5 s (`discover_within`
  takes another). The document must name exactly the issuer asked for, and
  must not rule out RS256. `Discovered` holds the endpoints and `client_auth`,
  how a client secret is sent: in the form when the issuer lists
  `client_secret_post`, else by HTTP Basic. `Discovered::new` sets one by hand.
- **`ClientAuth`**: `as_str`, `Display` and `FromStr` use OpenID Connect's
  names, `client_secret_post` and `client_secret_basic`. Another name is
  `UnknownClientAuth`.
- **`DiscoveryError`**: `Unreachable` (no answer, or a status such as 5xx),
  `NotOidc` (a 4xx, as a mistyped issuer gets; not a discovery document, or not
  one this crate can use) and `IssuerMismatch`.
- **`Provider::new(http, &discovered, client_id, redirect_uri)`** (`sign-in`):
  a public client, proving itself by PKCE alone; `with_client_secret` makes it
  a confidential one, given a `Secret` (wslib-secret's, re-exported here).
  `with_scopes` (`openid email profile`),
  `with_authorise_param` (`prompt`, `login_hint`), `with_pending_for` (10 min),
  `with_timeout` (5 s, the token exchange) and `with_verifier` adjust it.
- **`begin` and `finish`** (`sign-in`): the pending cookie is a random seed and
  an expiry, and `state`, `nonce` and the PKCE verifier are hashes of the seed.
  The `Provider` keeps nothing, so one rebuilt from the same settings, or
  another process, finishes a sign-in already begun. The issuer's code is what
  works only once, not the cookie.
- **`check_client`** (`sign-in`): sends the token endpoint a made-up code. The
  issuer refusing only the code (`invalid_grant`) is `Ok`; a wrong id or secret
  is `Refused`, as it would be at sign-in. It relies on the issuer checking the
  client before the code: one that checks the code first passes any client.
- **`SignInError`** (`sign-in`): `NotPending` (no cookie, or an unreadable,
  expired or different one; checked before anything else in the callback is
  believed), `Refused` (the issuer's own `error`, at the authorisation or the
  token endpoint), `Unavailable` (no usable answer), `Rejected` (the callback
  or ID token doesn't check out) and `NoRandomness`.
- **`Verifier::new(http, issuer, audience)`**: the token's `iss` must equal
  `issuer`, its `aud` must be `audience`, and `exp`, `iss` and `aud` must be
  present; `exp` and `nbf` are checked with jsonwebtoken's 60 s leeway. Keys
  come from `<issuer>/.well-known/jwks.json`; `with_jwks_url` names another.
- **`Verifier::discovered(http, &discovered, audience)`**: the same, with keys
  from the document's `jwks_uri`.
- **`Verifier::cognito(http, region, user_pool_id, client_id)`**: the user
  pool's issuer, and `token_use` must be `id`. Cognito access tokens carry
  `client_id` rather than `aud` and are refused anyway; `token_use` makes it
  explicit.
- **`with_token_use`**: refuses tokens whose `token_use` claim is absent or
  different.
- **`verify::<C>(token)`**: the claims as any `DeserializeOwned` type, once the
  checks pass. Claims that don't fit `C` are `Rejected`.
- **The key cache.** A token whose `kid` isn't cached refetches the JWKS, at
  most once per `with_refetch_after` window (30 s), counted from the last
  attempt whether it worked or not; concurrent misses wait on one fetch. Keys
  older than `with_max_key_age` (1 h) are refetched on the next token, so a key
  the issuer withdraws stops verifying; if that fetch fails, the held keys stay
  in use. A fetch that fails, or brings no usable key, keeps the keys already
  held. Each fetch times out after `with_timeout` (5 s). `finish` has its token
  from the issuer itself, so an unknown `kid` there refetches whatever the
  window, and a sign-in follows a rotation at once.
- **Keys used:** RSA keys with a `kid`, whose `alg` is RS256 or absent and whose
  `use` is `sig` or absent. Others are skipped, not refused.
- **`Error`**: `Rejected` (malformed, unknown key, bad signature, wrong
  issuer, audience or use, expired, or claims that don't fit) and
  `Unavailable` (the key isn't cached and the JWKS couldn't be fetched, so the
  token may be good).

Each error says what failed in this crate's words, `Unavailable`'s naming the
URL. `why` is that sentence only: jsonwebtoken's, serde_json's or reqwest's
error is behind `source()`, and wslib-error's `Chain` renders the whole chain
for a log. Show users a fixed message. Nothing is logged.

## Testing against it

The `testing` feature, for dev-dependencies, has `testing::FakeIssuer`: an
issuer over HTTP on a loopback port, with a confidential and a public client.

```rust
let issuer = FakeIssuer::start().await?;
issuer.sign_in_as(json!({"sub": "user-7", "email": "seven@example.com"}));

let provider = Provider::new(http, &issuer.discovered(), issuer.client_id(), redirect_uri)
    .with_client_secret(issuer.client_secret());
let begun = provider.begin()?;
let callback = issuer.visit(&begun.url).await; // the browser's part
let claims: Claims = provider.finish(&callback, Some(&begun.pending)).await?;
```

- **`issuer`, `discovered`, `client_id`, `client_secret`, `public_client_id`**:
  what to configure the app with.
- **`sign_in_as(claims)`**: the claims of each ID token from then on. They
  replace the issuer's own, so `{"nonce": "wrong"}` or `{"aud": "another"}`
  makes a token to refuse.
- **`refuse_next(error)`**: the next authorise request comes back with `error`.
- **`discovery_answers(body)`**: the discovery endpoint answers `body` from then
  on, so `<html>` or `{}` gives `NotOidc`.
- **`rotate_key`**: signs with another key, and serves only that one. A sign-in
  follows at once; `Verifier::verify` waits out `with_refetch_after`.
- **`go_down`, `come_up`**: hangs up on every request in between.

It stops when dropped, and signs with the app's jsonwebtoken crypto backend.
Its private keys are published in this crate, so nothing real may trust it.

## What isn't

Refresh and access tokens: `finish` drops the token response once it has the
ID token. Logout. Sessions: what `finish` returns is for the app to start one
from. Algorithms other than RS256. Requiring `https` of an issuer: refuse
another scheme where the app takes its settings. Roles, groups and what a
claim means to the app.
