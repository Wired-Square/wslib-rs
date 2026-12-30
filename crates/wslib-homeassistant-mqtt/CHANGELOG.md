# Changelog

## 0.2.0

- On wslib-tls 0.4, whose `Outbound` a session takes. No other change to the
  API.

## 0.1.0

- `Device` and `Entity`: lights commanded on and off, binary sensors,
  sensors with a unit, device class and state class, enum sensors, an entity
  category; ids the app chooses; each read back through getters, and each
  entity's discovery `Component`.
- `Bridge` and `Topics`: the default `Layout` under a base, or any layout
  the app gives, down to node ids, `unique_id`s and every topic.
- `Session`: polled by the app's task; `Connected` at each ConnAck,
  `Disconnected` with a typed cause and the wait before the next attempt,
  and `Command` with the ids it was published under. Reconnects with
  backoff, asking its resolver before each connect; the endpoint connected
  to is readable. `Endpoint` with credentials or a user name alone.
- `ConnectError`'s source is the innermost typed cause, so
  `wslib_error::Chain` writes each layer once; a refused CONNECT's is a
  `ConnectRefusal`, the broker's return code.
- Discovery, bridge and device availability (the bridge's being the last
  will), state per entity or one JSON message per device, removal of an
  entity by its ids or of a device, and a clean close; a message that
  cannot be queued is a `PublishError` naming its topic.
- `Secret` and `Backoff` re-exported.
- `tls`: brokers on TLS through `wslib_tls::Outbound`.
- `supervisor`: the Home Assistant Supervisor's MQTT service, as a lookup
  and as a resolver.
- `testing`: a loopback broker that records, sends commands, drops
  connections and refuses a CONNECT, on TLS too.
