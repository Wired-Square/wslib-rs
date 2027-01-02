# wslib-auth

Deprecated: this crate is now wslib-auth-session, with the same API and the
same `sqlite` and `postgres` features. This last release re-exports it and
warns where it is used. Replace the dependency, and `wslib_auth` with
`wslib_auth_session`:

```toml
wslib-auth-session = { version = "0.1", registry = "wired-square" }
```
