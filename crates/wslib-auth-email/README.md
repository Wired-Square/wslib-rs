# wslib-auth-email

Proof that someone controls an email address, by a single-use link: to sign
in by magic link, or to confirm an address a signed-in person adds. A link's
token is 32 random bytes in unpadded base64url; only its SHA-256 is kept.

```rust
use chrono::TimeDelta;
use wslib_auth_email::{EmailProofs, ProofError, Secret, SqliteEmailProofStore, TableName};

const PROOFS: TableName = TableName::new("app_email_proofs"); // checked at compile time
let proofs = EmailProofs::new(SqliteEmailProofStore::new(pool, PROOFS));

// Sign-in: the address as the app normalised it.
let (token, issued) = proofs.issue(&address, "sign-in", None, TimeDelta::minutes(15)).await?;
send_mail(&address, &format!("https://app.example/sign-in?token={}", token.expose()));

// Confirming an added address: the subject is the app's, here the user's id.
proofs.issue(&added, "confirm", Some(&user_id), TimeDelta::hours(24)).await?;

// The link opened:
match proofs.consume(&Secret::new(query_token), "sign-in").await {
    Ok(consumed) => { /* journal `consumed`, then sign `consumed.address` in */ }
    Err(ProofError::Refused(why)) => { /* journal `why`; show one message for all */ }
    Err(e) => return Err(e.into()), // the store or the random source
}
```

## What's here

- **`EmailProofs<S>`** over an `EmailProofStore`: `issue(address, purpose,
  subject, lifetime)` gives the token to put in the link and the `Issued`
  row, and purges expired links first; `consume(token, purpose)` spends it;
  `purge_expired` for a schedule.
- **A link is good once.** Consuming is one `UPDATE … RETURNING` that
  matches only an unused, unexpired link of that purpose, so two requests
  with one link cannot both win. Only when it matches nothing is the row read
  to say why.
- **`Refused`**: `Unknown` (no such link, or one issued for another
  purpose, which stays good for its own), `Expired` or `AlreadyUsed`. It comes
  as `ProofError::Refused`, apart from `ProofError::Store` and
  `ProofError::Random`, so the app journals which and shows one message.
- **`Consumed`**: `address`, `purpose`, `subject`, `issued_at` and
  `consumed_at`, what the app journals. `Issued` carries `issued_at` and
  `expires_at`.
- **A new link leaves earlier ones good**: someone who asks twice and opens
  the first email still gets in. There is no revoke.
- **A used link stays until it expires and is purged**, so it is refused as
  `AlreadyUsed` rather than `Unknown`. Purging removes every link past its
  expiry, used or not.
- **`purpose` and `subject` are the caller's strings**: the purpose names the
  use, and the subject is opaque and optional. **The address is compared and
  returned as given**; normalising it is the caller's.
- **`SqliteEmailProofStore`** and **`PgEmailProofStore`**, features `sqlite`
  and `postgres` (sqlx 0.8, no TLS), in a table named by a `TableName`,
  `wslib-auth-session`'s, re-exported here: `TableName::new` in a const
  refuses a bad literal at compile time, and `TableName::parse` takes a name
  known at run time. Times are stored as `wslib_auth_session::stamp`s,
  fixed-width RFC 3339 text that sorts in time order, as its session stores
  keep them. A row that won't decode fails with `ColumnDecode` naming
  `table.column`.
- **`EmailProofStore`**: an async trait (native `impl Future + Send`), for a
  store of your own. The store methods take the time, so tests need no
  sleeping.

## The table

The app runs this in its own migrations, with the table name it passes to
the store.

SQLite:

```sql
CREATE TABLE app_email_proofs (
    token_hash   TEXT PRIMARY KEY NOT NULL,
    address      TEXT NOT NULL,
    purpose      TEXT NOT NULL,
    subject      TEXT,
    issued_at    TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    consumed_at  TEXT
) STRICT;

CREATE INDEX app_email_proofs_by_expiry ON app_email_proofs (expires_at);
```

PostgreSQL:

```sql
CREATE TABLE app_email_proofs (
    token_hash   TEXT PRIMARY KEY,
    address      TEXT NOT NULL,
    purpose      TEXT NOT NULL,
    subject      TEXT,
    issued_at    TEXT COLLATE "C" NOT NULL,
    expires_at   TEXT COLLATE "C" NOT NULL,
    consumed_at  TEXT COLLATE "C"
);

CREATE INDEX app_email_proofs_by_expiry ON app_email_proofs (expires_at);
```

The stores name every column they read and write, so the table may carry
more of the app's own: generated columns split out of `purpose` or `subject`,
with foreign keys on them, work unchanged. The stamps are RFC 3339 and stay
so: `issued_at::timestamptz` is a cast a trigger or a view may rely on.

The stores hold a pool, so neither `issue` nor `consume` joins a transaction
of the app's: a journal row written from Rust after `consume` is a second
commit. To have the two commit together, journal from a trigger on this
table (`AFTER UPDATE OF consumed_at`), which runs inside the consume's own
statement; a trigger that fails leaves the link unspent.

`issue` purges and inserts in two statements, not one transaction: the purge
is housekeeping. Expired links are purged only on `issue`, so call
`purge_expired` on a schedule if quiet periods should not keep them.

## What isn't

Sending the mail, normalising the address, and rate limiting: the caller's.
Limit issues per address and per client with `wslib_auth_session::Attempts`
before `issue`, and consumes per client before `consume`. Sessions are
`wslib-auth-session`'s.
