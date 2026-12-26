# wslib-homeassistant-mqtt

Home Assistant MQTT discovery: describe a device and its entities, publish
their discovery, availability and state, and receive the commands Home
Assistant sends. On rumqttc (MQTT 3.1.1), whose types stay out of the API.

```rust
let bridge = Bridge::new(Id::new("pump_house")?).manufacturer("Example Maker");
let shed = Device::new(Id::new("shed")?, "Shed")
    .entity(Entity::new(Id::new("lamp")?, "Lamp", Light))
    .entity(Entity::new(Id::new("door")?, "Door", BinarySensor::new().device_class("door")));
let mut session = Session::builder(bridge, "pump-house", endpoint).build();
loop {
    match session.next().await {
        Event::Connected => {
            session.publish_discovery(&shed)?;
            session.publish_bridge_availability(Availability::Online)?;
            session.publish_device_availability(shed.id(), Availability::Online)?;
            session.publish_state(shed.id(), &lamp, lamp_is_on)?;
        }
        Event::Command(command) => { /* command.device, command.entity, command.switch() */ }
        Event::Disconnected { error, retry_in } => { /* error.kind(), and its source() */ }
        _ => {}
    }
}
```

## What's here

- **The model.** A `Device` (id, name, model) holds `Entity`s, each with an
  id, a name, an optional `EntityCategory` and a kind: `Light` (on/off, with
  a command topic), `BinarySensor` (with or without a `device_class`),
  `Sensor` (`unit_of_measurement`, `device_class` and `state_class`, each an
  optional string) or `EnumSensor` (`device_class: enum` and its `options`).
  `Kind` is non-exhaustive, so kinds can be added. An `Id` is
  `[A-Za-z0-9_-]+`, chosen by the app and kept across a rename.
- **The topics.** `Bridge::new(base)` uses `Layout`: `<base>/availability`
  for the bridge, `<base>/<device>/availability`,
  `<base>/<device>/<entity>/state` and `/set`, node id `<base>_<device>`,
  `unique_id` `<base>/<device>/<entity>`, and discovery under
  `homeassistant/<component>/<node>/<entity>/config`. `Bridge::with_topics`
  takes any `Topics`, so a layout already live in Home Assistant is
  reproduced exactly. The discovery prefix, `manufacturer` and `sw_version`
  are the bridge's.
- **State.** Each entity on its own topic (`publish_state`), or, for a
  `Device::shared_state()` device, one JSON message the entities read
  through `value_template: {{ value_json['<entity>'] }}`
  (`publish_device_state`), leaving out an entity with no value or a
  non-finite number. `true` is `ON`, `false` is `OFF`.
- **Availability.** Every entity follows both the bridge's topic and its
  device's, with `availability_mode: all`, `online` and `offline`. The
  bridge's `offline` is the session's last will.
- **The session.** `Session::builder(bridge, client_id, resolver)` with
  `queue(capacity)` (1024), `backoff(..)` (wslib-backoff, 1 s to 30 s) and,
  with `tls`, `tls(&outbound)`. The consumer polls `next()` from its own
  task; it is cancel-safe, and nothing is spawned. Each event is `Connected`
  (each ConnAck), `Disconnected { error, retry_in }` (each failed attempt or
  lost connection, typed by `ConnectErrorKind`, the cause as `source()`) or
  `Command` (the device and entity ids, the payload, whether it was
  retained). The resolver is asked before every connect: an `Endpoint`, a
  closure returning a future of one, or `Supervisor`.
- **Publishing.** Every message is retained at QoS 1 and refused with a
  typed `PublishError` when it cannot be queued: `NotConnected` or
  `QueueFull`. The session never echoes a command to state and never
  republishes by itself: at `Connected`, publish discovery, then
  availability, then state. `remove_entity` and `remove_device` empty the
  discovery configs and the retained state and availability;
  `clear_bridge` empties the bridge's availability. `close()` disconnects
  cleanly, so no last will is sent, after what was queued, and returns when
  the broker closes the connection.
- **Features.**
  - `tls`: a broker on TLS, verified through the app's
    `wslib_tls::Outbound` on its own provider and `Trust`. A refused
    certificate reaches `wslib_tls::cause` through `source()`. A TLS
    endpoint for a session given none is `TlsUnavailable`.
  - `supervisor`: `Supervisor::new(Supervisor::URL, token)` and
    `mqtt_service()`, the Supervisor's `GET /services/mqtt` over plain HTTP,
    callable without a session. An error status is `None`; a `port` may be
    a number or a string and is 1883 when absent; an empty user or password
    is none; `ssl` is TLS. As a resolver, no broker offered is
    `NoneOffered`.
  - `testing`: `testing::Broker`, a loopback broker recording each
    connect (client id, credentials, will), publish (topic, payload,
    retained) and subscription, sending a command and dropping every
    connection. With `tls`, `Broker::start_tls(provider)` serves a test
    authority's certificate, and `outbound()` trusts it.

## What isn't

MQTT 5; brightness, colour and the other light schemas; switches, buttons,
locks and alarm panels; device-based discovery (one config per device);
the `origin` block; deciding what to republish when.
