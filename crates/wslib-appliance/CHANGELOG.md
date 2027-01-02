# Changelog

## 0.6.0

- **Breaking:** the `server` feature and module are `proxied`, as
  wslib-appliance-server is now wslib-appliance-proxied. Nothing else in the
  family's API changes.
- Pins `wslib-appliance-proxied` at 0.1.0, `-core`, `-https` and `-service` at
  0.5.1, `-auth` at 0.4.1, `-store` at 0.3.1 and `-backup` at 0.6.1. They are
  on wslib-auth-session, wslib-auth's new name: an app that also names
  wslib-auth needs 0.1.7 of it, or the new crate.

## 0.5.0

- Pins `wslib-appliance-core`, `-https`, `-server` and `-service` at 0.5.0,
  `-auth` and `-config` at 0.4.0 and `-backup` at 0.6.0. A product with a
  sign-in route of its own changes it, and every app passes `Server::new` and
  `daemon` a callback for what the family logged: see wslib-appliance-core
  0.5.0. `Resolver::resolve` returns its warnings, and the backup schedule
  takes a callback too.

## 0.4.0

- Pins `wslib-appliance-core`, `-https`, `-server` and `-service` at 0.4.0,
  and `-backup` at 0.5.0. An app now prints the `Failure` its daemon returns:
  see wslib-service 0.3.0.

## 0.3.0

- Pins `wslib-appliance-core`, `-https`, `-server`, `-service`, `-store`,
  `-auth` and `-config` at 0.3.0, `-backup` at 0.4.0 and `-types` at 0.2.0.

## 0.2.4

- Pins `wslib-appliance-backup` at 0.3.4.

## 0.2.3

- On wslib-appliance-core 0.2.3, and the backup, https, server and service
  crates that take it.

## 0.2.2

- On wslib-appliance-core 0.2.2, and the backup, https, server and service
  crates that take it.

## 0.2.1

- On wslib-appliance-core 0.2.1, and the backup, https, server and service
  crates that take it.

## 0.2.0

- Pins `wslib-appliance-core`, `-https`, `-server`, `-service`, `-store`,
  `-auth` and `-config` at 0.2.0, `-backup` at 0.3.0 and `-client` at 0.1.2.

## 0.1.16

- Pins `wslib-appliance-core`, `-https`, `-server` and `-service` at 0.1.6,
  and `-backup` at 0.2.4.

## 0.1.15

- Pins `wslib-appliance-core`, `-https`, `-server` and `-service` at 0.1.5,
  and `-backup` at 0.2.3.

## 0.1.14

- Pins `wslib-appliance-backup` at 0.2.2.

## 0.1.13

- Pins `wslib-appliance-core`, `-https`, `-server` and `-service` at 0.1.4,
  and `-backup` at 0.2.1.

## 0.1.12

- Pins `wslib-appliance-types` at 0.1.7 and `wslib-appliance-backup` at 0.2.0.

## 0.1.11

- Pins `wslib-appliance-types` at 0.1.6.

## 0.1.10

- Pins `wslib-appliance-types` at 0.1.5.

## 0.1.9

- Pins `wslib-appliance-types` at 0.1.4.

## 0.1.8

- Pins `wslib-appliance-auth` at 0.1.3.

## 0.1.7

- Pins `wslib-appliance-auth` at 0.1.2, and `-backup`, `-core`, `-https`,
  `-server`, `-service` and `-store` at 0.1.3.

## 0.1.6

- Pins `wslib-appliance-types` at 0.1.3.

## 0.1.5

- Pins `wslib-appliance-config` and `wslib-appliance-store` at 0.1.2.

## 0.1.4

- Pins `wslib-appliance-core`, `-service`, `-backup`, `-server` and `-https` at 0.1.2.
- Pins `wslib-appliance-client` at 0.1.1.

## 0.1.3

- Pins `wslib-appliance-types` at 0.1.2.

## 0.1.2

- Pins `wslib-appliance-core`, `-server`, `-https`, `-service` and `-backup`
  at 0.1.1.

## 0.1.1

- `core`: `wslib-appliance-core` 0.1.0, pinned exactly, behind the `core`
  feature, off by default, which turns on `auth`.
- `server`: `wslib-appliance-server` 0.1.0, pinned exactly, behind the
  `server` feature, off by default, which turns on `core`.
- `https`: `wslib-appliance-https` 0.1.0, pinned exactly, behind the `https`
  feature, off by default, which turns on `core`.
- `service`: `wslib-appliance-service` 0.1.0, pinned exactly, behind the
  `service` feature, off by default, which turns on `core`.
- `backup`: `wslib-appliance-backup` 0.1.0, pinned exactly, behind the
  `backup` feature, off by default, which turns on `core`.
- `client`: `wslib-appliance-client` 0.1.0, pinned exactly, behind the
  `client` feature, off by default.
- `wslib-appliance-types`, `-config`, `-store` and `-auth` 0.1.1, pinned
  exactly.
- Each member now keeps its own version, and this crate pins each exactly.

## 0.1.0

- `types`, `config` and `store`: `wslib-appliance-types`,
  `wslib-appliance-config` and `wslib-appliance-store` 0.1.0, pinned exactly.
  `store` is behind the `store` feature, off by default; `ts` turns on the
  types' `ts` feature.
- `auth`: `wslib-appliance-auth` 0.1.0, pinned exactly, behind the `auth`
  feature, off by default, which turns on `store`.
