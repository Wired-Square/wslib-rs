# Changelog

## 0.1.0

- `Device` and `Entity`: lights commanded on and off, binary sensors,
  sensors with a unit, device class and state class, enum sensors, an entity
  category; ids the app chooses.
- `Bridge` and `Topics`: the default `Layout` under a base, or any layout
  the app gives, down to node ids, `unique_id`s and every topic.
- `Session`: polled by the app's task; `Connected` at each ConnAck,
  `Disconnected` with a typed cause and the wait before the next attempt,
  and `Command` with the ids it was published under. Reconnects with
  backoff, asking its resolver before each connect.
- Discovery, bridge and device availability (the bridge's being the last
  will), state per entity or one JSON message per device, removal of an
  entity or a device, and a clean close; a message that cannot be queued is
  a `PublishError`.
- `tls`: brokers on TLS through `wslib_tls::Outbound`.
- `supervisor`: the Home Assistant Supervisor's MQTT service, as a lookup
  and as a resolver.
- `testing`: a loopback broker that records, sends commands and drops
  connections, on TLS too.
