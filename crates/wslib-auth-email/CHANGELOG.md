# Changelog

## 0.1.0

- `EmailProofs` over an `EmailProofStore`: `issue` a single-use link's token
  for an address, a purpose, an optional subject and a lifetime; `consume` it
  once; `purge_expired`. Tokens are `wslib-secret`'s, 32 bytes in base64url,
  only their SHA-256 at rest.
- `consume` is one atomic statement; a refusal says which (`Refused::Unknown`,
  `Expired` or `AlreadyUsed`) as `ProofError::Refused`, apart from a store
  failure.
- `SqliteEmailProofStore` and `PgEmailProofStore` behind `sqlite` and
  `postgres`, in a table the caller names with `wslib-auth`'s `TableName`,
  re-exported here, and times kept as its `stamp`s.
