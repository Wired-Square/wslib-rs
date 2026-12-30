# Changelog

## 0.2.1

- The crate no longer logs, and `tracing` is gone. A failure is the returned
  `Error`, with `op`'s message in it. To log or time every call, wrap the
  runner: `Call` prints its command line redacted, but an `Output`'s stderr
  can still echo a secret.

## 0.2.0

- `Runner::run` answers the crate's `Error`: `CliNotFound` for no `op`,
  `TimedOut`, or `Io`. `FakeRunner` answers an unscripted call with
  `Error::Unscripted` itself, and `Error`'s `From<io::Error>` no longer
  looks inside the `io::Error` for one.
- A panic in `tokio::blocking`'s call is `Error::Panicked`, in place of a
  resumed panic.
- Log lines record an error as an error, so a subscriber writes its causes
  too, where they wrote its top layer alone.

## 0.1.1

- A 409 is recognised only by op's `(409) (Conflict)`, so a title or label
  mentioning "(conflict)" is no longer a retryable `WriteConflict`.

## 0.1.0

- `Op` for one account, `--account` on every call, `Op::unscoped` to leave
  it off; `sign_in`, `whoami`, `current_user`. `accounts` and `find_account`.
- `Op::call` for any other `op` command, scoped and mapped like the rest;
  `including_archive` on `Op` and `Vault` for listings and gets.
- Vaults: `vaults`, `create_vault`, `delete_vault_permanently`,
  `open_vault`. `Vault` items: `item_exists`, `item`, `item_json`, `items`,
  `items_titled`, `item_count`, `create_item` (values on stdin as a
  template), `edit_item`,
  `rename_item`, `delete_item` (archives), `delete_item_permanently`,
  `reference`. Documents byte for byte: `document`, `create_document`,
  `edit_document`.
- `ItemSummary::created_at` and `updated_at`, RFC 3339 as `op` prints them; a
  listing may round them to whole seconds in UTC.
- `Item::created_at` and `updated_at`, at `op item get`'s full precision.
- `read` byte for byte and `inject`; `is_reference`, `resolve` and
  `ReadReference`, moved from `wslib-cli`'s `op` feature.
- `ItemRef`: an item by id, never matched as a title, or by title, which
  two items sharing it makes `Error::Ambiguous` with their ids.
- `is_item_id`; `Item::field_in`, a field by section id or label;
  `Field::text`, a value only when not empty.
- `Assignment` in `op`'s v2 syntax, never printing its value.
- `Error` mapped from `op`'s output by `map_cli_error`, with
  `NoAccountsConfigured` and `NotApproved` kept apart from `NotSignedIn`.
- `Error::WriteConflict` for the server's 409, and `Error::is_retryable`,
  true only for it.
- `ShellRunner` with concurrent pipes and a 30 s timeout; the `Runner` seam;
  `cli_path`.
- A failed call logs at `warn` with `op`'s stderr, values redacted.
- `tokio` feature: `tokio::blocking`. `testing` feature: `FakeRunner`.
- `FakeRunner` is `Debug`; an unscripted call is `Error::Unscripted`, naming it.
- Moved from a consumer's own wrapper around `op`.
