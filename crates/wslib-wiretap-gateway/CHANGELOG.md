# Changelog

## 0.3.1

- Deprecated: the crate is now wslib-wiretap-gateway-api, on the same
  registry. This release re-exports wslib-wiretap-gateway-api 0.1, so the
  types, their JSON and their TS declarations are the same under either name.
  The compiler warns where one struct from each module is used:
  `DatabaseActivityResult`, `DaemonList`, `InventoryResponse`, `Event`,
  `FrameFilter`, `QueryStats`, `Health` and `RowWindow`, and `client`'s
  `GatewayClient`, `Db` and `FrameCursor`.

## 0.3.0

- On wslib-wiretap-protocol 0.3, whose `Protocol` it re-exports, and
  wslib-can 0.2.
- `ClientError::Transport` holds reqwest's error and says "API request
  failed", and `ClientError::Decode` holds reqwest's or serde_json's error,
  boxed, and says "API response decode failed"; each is the `source()`, in
  place of the error and its causes joined as text. `ClientError` is no
  longer `Clone`, `PartialEq` or `Eq`.
- `ClientError::Build`: the HTTP client could not be built, with reqwest's
  error as its `source()`; it was `Transport`.
- `ClientError::BadHex { data_hex, source }` keeps wslib-bits' `HexError`
  as its `source()`.
- `ClientError`'s `Display` no longer writes reqwest's causes, such as the OS
  error behind a refused connection. A caller that showed `to_string()` now
  shows less and gets no compile error: walk `source()` for the rest.

## 0.2.3

- `QueryStats::bus` echoes the bus the gateway filtered on, on every `/query/*`
  answer; absent from gateways that predate bus filters.
- `QueryBody::bus`, the bus a body asks for, and `QueryAnswer`, a result's
  `QueryStats`, on each `/query/*` result type.
- `Db::answer` posts a `QueryBody` and answers `ClientError::BusIgnored` when
  the gateway does not echo the bus asked for. `bus_echoed` is public.
- Struct literals of `QueryStats` gain a field.

## 0.2.2

- `RowWindow::bus` asks for one bus's rows: every `QuerySpec` carries it, sent
  as `/inventory`'s `bus` (`TimeRangeQuery::bus`) and as `bus` in every
  `/query/*` body (`FrameFilter::bus`, `MirrorValidationParams::bus`,
  `PatternSearchParams::bus`). `/payloads` takes it in its `FrameFilter`.
- `InventoryEntry::bus`, absent from gateways that group every bus together.
- `InventoryResponse::bus` and `PayloadsResponse::bus` echo the bus the
  gateway filtered on. The client's `inventory` and `payloads` answer
  `ClientError::BusIgnored` when a gateway does not echo the bus asked for.
- Struct literals of `RowWindow`, `FrameFilter`, `MirrorValidationParams`,
  `PatternSearchParams`, `TimeRangeQuery`, `InventoryEntry`,
  `InventoryResponse` and `PayloadsResponse` gain a field,
  and exhaustive matches on `ClientError` a variant.

## 0.2.1

- serde's floor is 1.0.228.

## 0.2.0

- `client`, off by default: `GatewayClient`, its `Db` and `FrameCursor`, and
  the admin calls, moved from `wiretap-gateway` at v0.10.2. The requests and
  bodies it sends are unchanged. It runs on reqwest 0.12 with no TLS backend;
  the app enables one.
- `InventoryEntry::max_len_for`, under `client`.

## 0.1.0

- The gateway's HTTP types, moved from `wiretap-gateway` at v0.10.2: query
  results, the archive, events, activity, health and admin endpoints, the
  request bodies and query strings, `QuerySpec` and its request. The JSON and
  the TS declarations are unchanged.
- `Protocol` is wslib-wiretap-protocol's archive `Protocol`, re-exported: the
  same serde (`can`, `modbus`, `serial`) and TS name (`ArchiveProtocol`), with
  `ModbusRtu` for the old `Modbus` variant.
- The admin types say catalogue (`ActiveCatalogue`, `AssignCatalogue`,
  `CatalogueFinding` and the rest), each keeping its TS name.
- Left behind: the SQLite row filter (`FrameRowFilter`, `CaptureProtocol`,
  `QuerySpec::row_filters`), which belongs to the capture store, and the HTTP
  client, which comes later.
