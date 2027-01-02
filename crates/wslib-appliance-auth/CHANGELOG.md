# Changelog

## 0.4.1

- On wslib-auth-session 0.1, wslib-auth's new name. `Proof` and
  `SessionToken` are the same types as wslib-auth 0.1.7's; in a build with an
  earlier wslib-auth they are different types, so update a wslib-auth named
  beside this crate, and wslib-appliance-core, with it.

## 0.4.0

- **Breaking:** `authenticate` and `Sessions::issue` return `SignInError`. Its
  `Refused` reads as `AuthError::Refused` did and carries a `Refusal`: who was
  tried, and why. Neither writes an `audit` event any more, so write that to
  the audit log and answer the same thing whatever it says;
  wslib-appliance-core's `sign_in_failed` does both. Every other error is
  `SignInError::Failed`, with the `AuthError` as its `source()`.
- `AuthError::Refused` comes from `Sessions::reauthenticated` alone.
- **Breaking:** the crate logs nothing. What it logged comes back in what each
  call returns. wslib-appliance-core turns each of these into a `Notice`, so a
  product on its routes changes nothing for them:
  - `authenticate` returns an `Authenticated`: the `account` it returned
    before, and `not_rehashed`, why a hash at weaker parameters was left as
    it was. The sign-in stands either way.
  - `verify_password` returns `Result<(), Mismatch>` in place of a `bool`:
    `Wrong`, `OverLong`, or `UnreadableHash` with the hasher's error as its
    `source()`. `Refusal::WrongPassword` carries it. All three cost the same.
  - `AuthError::NoSession { ended }` names the account when the session was
    proved before that account's sessions were ended. A match on `NoSession`
    becomes `NoSession { .. }`.
  - `AuthError::UnreadableTotpKey` is a stored TOTP key that will not decode,
    which was `CodeRefused`. Answer it the same way.
  - `AuthError::PasskeyRefused` carries a `PasskeyRefusal` as its `source()`,
    and `PasskeyCounterDidNotMove` the account and the passkey.

## 0.3.0

- On wslib-appliance-store 0.3 and wslib-appliance-types 0.2. No other change
  to the API.

## 0.2.0

- `AuthError::Hash` holds the hasher's error, boxed, as its `source()`, in
  place of its text. A panic in the password's blocking work is
  `AuthError::Panicked`, and the runtime shutting down before it ran is
  `AuthError::Cancelled`, in place of a `Hash` with tokio's text.
- `AuthError::Store` says the account store failed, and gives the
  `StoreError` through `source()`, rather than being that error.
- On wslib-appliance-store 0.2 and wslib-auth-password 0.2.

## 0.1.3

- `Sessions::resolve_bound` documents that a session never bound resolves
  without a secret, so a host moving its own bound secrets here copies them
  first.
- Floor: `wslib-auth` 0.1.5, whose bound secrets survive a clock step back
  and are read with their session in one query.

## 0.1.2

- `Sessions::bind` mints a secret bound to a session that resolves, kept in
  the store's `SESSION_SECRETS_TABLE` (newest 16), and
  `Sessions::resolve_bound` resolves as `resolve_with_reauthenticated_at`
  but answers `AuthError::NoSession` when the session has a bound secret and
  is not given one of them. A session never bound resolves without one. The
  secrets end with the session's row.
- Floors: `wslib-auth` 0.1.3 and `wslib-appliance-store` 0.1.3, for the
  bound secrets and their table.

## 0.1.1

- Dependency floors: `wslib-secret`, `wslib-appliance-store` and
  `wslib-appliance-types` 0.1.1 (were 0.1.0), the floors the rest of the
  family takes. No change to the API.

## 0.1.0

Moved from `appliance-auth` 0.17.1 in wslib-appliance-rs; what differs:

- `ring` is gone. A pending sign-in's token comes from the OS through
  `getrandom`, and the password-hash digest it keeps from `sha2`, the same
  SHA-256. No crypto provider is needed.
- The `sessions` feature is gone, and `Sessions` is always built: the store
  already carries `wslib-auth`'s session store. A manifest naming the feature
  fails to resolve; drop it.
- Events, the `audit` refusals included, are logged under the
  `wslib_appliance_auth` target (was `appliance_auth`): a subscriber or log
  capture filtering on `appliance_*` no longer sees them, and nothing fails.
- `CodeAttempts` is built on `wslib-auth`'s `Attempts`, at the same five
  wrong codes per fifteen minutes, with the same `TooManyCodes` message.
- `secrets_match` is gone: `wslib_secret::Secret::matches` is the same
  constant-time comparison.
