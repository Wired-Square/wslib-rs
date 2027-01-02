# wslib-appliance-server

Deprecated: this crate is now wslib-appliance-proxied, with the same API and
the same `testing` feature. This last release re-exports it and warns where it
is used. Replace the dependency, and `wslib_appliance_server` with
`wslib_appliance_proxied`:

```toml
wslib-appliance-proxied = { version = "0.1", registry = "wired-square" }
```
