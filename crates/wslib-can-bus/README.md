# wslib-can-bus

Deprecated: this crate is now wslib-can-adapter, with the same API and
features. This last release re-exports it and warns where it is used. Replace
the dependency, and `wslib_can_bus` with `wslib_can_adapter`:

```toml
wslib-can-adapter = { version = "0.1", registry = "wired-square", features = ["slcan"] }
```

A build that names this crate only to switch on an adapter gets no warning,
and must move too.
