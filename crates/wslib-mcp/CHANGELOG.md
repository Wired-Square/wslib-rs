# Changelog

## 0.4.1

- Logs nothing, and no longer depends on `tracing`.
- `ConnectionObserver::refused`, with a default body: told the peer and a
  `Refusal` for each request the address or bearer gate refused, which was a
  warning. Without an observer nobody hears of one.
- Gone without a replacement: the lines on the listener being bound or
  stopped, which `serve` starting and returning tell, and the debug line on
  the stdio server finishing.

## 0.4.0

- **Breaking:** `HttpConfig::bearer_token` is gone; `HttpConfig::auth` takes
  a `BearerAuth`. `bearer_token: Some(t)` becomes `auth: BearerAuth::Token(t)`
  and `None` becomes `BearerAuth::Off`, with unchanged behaviour.
- `BearerAuth::Verifier`: a `BearerVerifier` (or a closure) asked on every
  request, so tokens may be issued and revoked while the listener runs. It
  names the `Caller`, which a `#[tool]` handler reads from its `Extensions`
  with `http::caller`, per request, also on a legacy session.

## 0.3.1

- `http::bind_with_retry_async`: `bind_with_retry` for a tokio runtime. The
  blocking one holds its worker while it waits, so a rebind there could starve
  the task releasing the port and fail with `AddrInUse`.

## 0.3.0

- `StdioError::Panicked` and `StdioError::Cancelled`: the MCP service task
  panicked, or the runtime cancelled it, in place of `Join`, which held
  tokio's `JoinError`. `StdioError` is `#[non_exhaustive]`.
- `StdioError::Initialize` says "MCP initialise failed", with rmcp's
  `ServerInitializeError` as its `source()`. `HttpError::Bind` says "failed
  to bind MCP listener on {addr}" and `HttpError::Io` "MCP listener I/O
  failed"; the `io::Error` is the `source()`.

## 0.2.1

- Rust 1.99 floor.
- tauri 2.12.1 floor, behind `tauri-bridge`.

## 0.2.0

- **Breaking:** `js/`, `dom::OPS_TS` and `tauri_bridge::BRIDGE_TS` are gone.
  The page halves are the npm package `@wired-square/mcp-bridge` from
  wslib-ts, imported as `@wired-square/mcp-bridge/dom-ops` and
  `@wired-square/mcp-bridge/tauri-bridge` (^0.1.0), in place of vendored
  copies and their `include_str!` tests. Names and behaviour are unchanged,
  so switching is an import-path change.
- `dom::OPS` lists the op names the DOM routers register, matching the
  package's `DOM_OPS`; with `tauri_bridge::REQUEST_EVENT` and `REPLY_EVENT`
  it is the contract between the two halves.

## 0.1.1

- Dependency floors raised to what the crate builds against from a fresh
  resolution: serde 1.0.228, serde_json 1.0.127, tracing 0.1.25, ipnet 2.9,
  tauri 2.11, tokio 1.38, tokio-util 0.7.9.

## 0.1.0

- Moved from `wslib-ai-mcp` 0.1.3 in wslib-ai-rs and renamed; the API is
  unchanged.
- Features `bridge` and `tauri-bridge`: `bridge::Pending` correlates a page's
  replies with the requests sent to it over any transport, and
  `tauri_bridge::TauriBridge` is a `DomBridge` over Tauri's `harness:request`
  and `harness:reply` events, with `js/tauri-bridge.ts` as its page half.
