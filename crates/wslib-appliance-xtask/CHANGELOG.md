# Changelog

## 0.2.17

- Renders for wslib-appliance-store 0.3.1 and wslib-appliance-proxied 0.1.0,
  wslib-appliance-server's new name. `gates` warns on a lock that still holds
  wslib-appliance-server, at any version, and names the new crate.

## 0.2.16

- `app-archive` signs and checks with aws-lc-rs, where it used ring, so
  building the tool on Unix builds aws-lc-sys.
- `gates` takes rustls-openssl as an app's one rustls provider.

## 0.2.15

- Renders for wslib-appliance-config 0.4.0 and wslib-appliance-server 0.5.0.

## 0.2.14

- Renders for wslib-appliance-server 0.4.0.

## 0.2.13

- Renders for wslib-appliance-config, wslib-appliance-store and
  wslib-appliance-server 0.3.0.

## 0.2.12

- Renders for wslib-appliance-server 0.2.3.

## 0.2.11

- Renders for wslib-appliance-server 0.2.2.

## 0.2.10

- Errors are written with wslib-error's `Chain`. A cause that the layer above
  it already wrote reads once, where an error that writes its cause and also
  returns it from `source()` was written twice. Renders for
  wslib-appliance-server 0.2.1.

## 0.2.9

- An error that stops a command writes each of its causes, and a
  certificate, chain or key that will not read writes the decoder's or the
  verifier's own words.
- A file it cannot read, parse or write, an image, entry or key that will
  not read, and an ELF that cannot be scanned keep the error behind them as
  its cause, under what was being read; a gate's or a manifest's problem
  writes each cause.
- Renders for `wslib-appliance-config` 0.2.0, `wslib-appliance-store` 0.2.0
  and `wslib-appliance-server` 0.2.0.
- On wslib-crypto 0.2, wslib-crypto-x509 0.2 and wslib-crypto-ca 0.3.

## 0.2.8

- `app-archive` (Unix): `keys`, `entry`, `verify`, `pack` and `sign` make an
  app source's signed index, alone or packed with its docker-load images,
  as an ApplianceOS console installs from, with no OpenSSL. A P-256, P-384
  or RSA (2048 bits up) key signs over SHA-256; the code-signing chain
  check runs through rustls's `ring` provider.
  Source `wired-square` checks its signer against `--root` or the PEM in
  `WIRED_SQUARE_APPS_ROOT`, and refuses to sign with neither.
- Needs `wslib-crypto` 0.1.3, `wslib-crypto-x509` 0.1.7 and
  `wslib-crypto-ca` 0.2.0.

## 0.2.7

- Renders for `wslib-appliance-server` 0.1.6, so `gates` no longer warns on
  a lock that holds it.

## 0.2.6

- Renders for `wslib-appliance-server` 0.1.5, so `gates` no longer warns on
  a lock that holds it.

## 0.2.5

- Renders for `wslib-appliance-server` 0.1.4, so `gates` no longer warns on
  a lock that holds it.

## 0.2.4

- `manifest.json` may declare `options`, at schema 3, with
  `wslib-appliance-types` 0.1.5.

## 0.2.3

- Renders for `wslib-appliance-store` 0.1.3 and `wslib-appliance-server`
  0.1.3, so `gates` no longer warns on a lock that holds them.

## 0.2.2

- Renders for `wslib-appliance-config` 0.1.2, `wslib-appliance-store` 0.1.2
  and `wslib-appliance-server` 0.1.2, so `gates` no longer warns on a lock
  that holds them.

## 0.2.1

- `manifest.json` may declare `devices`, at schema 2, with
  `wslib-appliance-types` 0.1.2.

## 0.2.0

- The cargo package to build is `BINARY_PACKAGE` (was `PACKAGE`), in
  `build-binary.sh`, `make-deb.sh` and `make-image.sh`, so a `PACKAGE` the
  caller already has no longer picks the package. Rename it where you set it.

## 0.1.3

- `build-binary.sh` builds `$BINARY`'s own package when `PACKAGE` is unset,
  so a script that sources it directly under `set -u` builds as it did before
  0.1.2.

## 0.1.2

- `build-binary.sh` builds with `-p "$PACKAGE"`, so in a virtual workspace the
  binary takes only its own package's features rather than every member's.
- Renders for `wslib-appliance-server` 0.1.1, so `gates` no longer warns on a
  lock that holds it.

## 0.1.1

- `gates`: the rules a product's CI checks with the version of this tool it
  installs; a failed gate exits `1`, one that could not run `2` when none
  failed, and a warning never fails. The default run compiles nothing: the
  product's own forbidden names, no `sqlx::query!`, every `wslib-appliance*`
  crate in `Cargo.lock` from a registry other than crates.io (a warning
  when one is not at the version this tool renders for), exactly one rustls
  provider where rustls is in the graph, and `packaging diff`. `--release`
  adds clippy for `aarch64-unknown-linux-musl` and the host with
  `-D warnings`, and the tests.
- The README gains "The package" and "The image" sections.

## 0.1.0

Moved from `appliance-xtask` 0.17.1 in wslib-appliance-rs; what differs:

- Installed from the registry: `cargo install wslib-appliance-xtask
  --registry wired-square`. The binary is `wslib-appliance-xtask`, and the
  rendered scripts call it by that name.
- The templates, in `templates/`, and `appliance.toml.example` live in the
  crate, so the published crate renders on its own.
- Rendered files name `wslib-appliance-xtask`, `wslib-appliance-config` and
  `wslib-appliance-store` where they named the old crates. A scaffold
  rendered by 0.17.1 shows as drift until rendered again.
- Renders for `wslib-appliance-config` 0.1.1, `wslib-appliance-store` 0.1.1
  and `wslib-appliance-server` 0.1.0.
- Messages and rendered comments that meant this tool say
  `wslib-appliance-xtask` or "this tool" where they said "the chassis" or
  "chassis-owned", and point at
  `cargo install` and this crate's README rather than a tag or a build guide.
  `appliance.toml.example` says "an earlier release's" for "an earlier tag's".
- `--version` names the commit only when built from a checkout; a registry
  install prints `(unknown)` for it.
- No `pins_gate` test: it checked a CI step of the old repository. No test
  that a consumer's scaffold is in step either: no consumer lives here.
