use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::json;

use crate::testing::{Broker, Message, Seen};
use crate::*;

#[cfg(feature = "supervisor")]
mod supervisor;

const DEADLINE: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(300);

fn id(id: &str) -> Id {
    Id::new(id).expect("an id")
}

fn bridge() -> Bridge {
    Bridge::new(id("app"))
        .manufacturer("Example Maker")
        .sw_version("1.2.3")
}

fn shed() -> Device {
    Device::new(id("shed"), "Shed")
        .model("Shed controller")
        .entity(Entity::new(id("lamp"), "Lamp", Light))
        .entity(Entity::new(
            id("door"),
            "Door",
            BinarySensor::new().with_device_class("door"),
        ))
        .entity(
            Entity::new(id("armed"), "Armed", EnumSensor::new(["disarmed", "armed"]))
                .with_category(EntityCategory::Diagnostic),
        )
        .entity(Entity::new(
            id("power"),
            "Power",
            Sensor::new()
                .with_unit("W")
                .with_device_class("power")
                .with_state_class("measurement"),
        ))
}

fn fast() -> Backoff {
    Backoff::new(Duration::from_millis(10), Duration::from_millis(50))
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

fn session(resolver: impl Resolve) -> Session {
    Session::builder(bridge(), "app-test", resolver)
        .backoff(fast())
        .build()
}

async fn connected(broker: &mut Broker) -> Session {
    let mut session = session(broker.endpoint());
    expect_connected(&mut session).await;
    broker
        .until(|seen| matches!(seen, Seen::Connected { .. }))
        .await;
    session
}

async fn expect_connected(session: &mut Session) {
    match within(session.next()).await {
        Event::Connected => {}
        other => panic!("expected Connected, got {other:?}"),
    }
}

async fn expect_disconnected(session: &mut Session) -> ConnectError {
    match within(session.next()).await {
        Event::Disconnected { error, .. } => error,
        other => panic!("expected Disconnected, got {other:?}"),
    }
}

fn messages(seen: &[Seen]) -> Vec<&Message> {
    seen.iter()
        .filter_map(|seen| match seen {
            Seen::Published(message) => Some(message),
            _ => None,
        })
        .collect()
}

fn topics(seen: &[Seen]) -> Vec<&str> {
    messages(seen)
        .into_iter()
        .map(|m| m.topic.as_str())
        .collect()
}

/// Drives the session until the broker has seen what `until` matches, and returns everything
/// it saw up to it.
async fn until(
    session: &mut Session,
    broker: &mut Broker,
    mut until: impl FnMut(&Seen) -> bool,
) -> Vec<Seen> {
    let mut seen = Vec::new();
    within(async {
        loop {
            tokio::select! {
                next = broker.next() => {
                    let done = until(&next);
                    seen.push(next);
                    if done {
                        return;
                    }
                }
                event = session.next() => panic!("unexpected {event:?}"),
            }
        }
    })
    .await;
    seen
}

/// Drives the session until the broker has seen `count` messages published.
async fn published(session: &mut Session, broker: &mut Broker, count: usize) -> Vec<Message> {
    let mut messages = Vec::new();
    until(session, broker, |seen| {
        if let Seen::Published(message) = seen {
            messages.push(message.clone());
        }
        messages.len() == count
    })
    .await;
    messages
}

fn discovered(seen: &Seen) -> bool {
    matches!(seen, Seen::Published(m) if m.topic == REPUBLISHED[3])
}

fn rendered_with_each_layer_once(error: &ConnectError) -> String {
    let layers: Vec<String> =
        std::iter::successors(Some(error as &(dyn Error + 'static)), |&e| e.source())
            .map(ToString::to_string)
            .collect();
    for (at, layer) in layers.iter().enumerate() {
        for below in &layers[at + 1..] {
            assert!(
                !layer.contains(below.as_str()),
                "{layer:?} repeats {below:?}"
            );
        }
    }
    let line = wslib_error::Chain::new(error).to_string();
    assert_eq!(line, layers.join(": "));
    line
}

#[test]
fn the_model_reads_back_what_it_was_given() {
    let device = shed();
    let [lamp, door, armed, power] = device.entities() else {
        panic!("four entities");
    };
    assert_eq!(lamp.kind().component(), Component::Light);
    assert_eq!(lamp.kind().component().as_str(), "light");
    assert_eq!(door.kind().component(), Component::BinarySensor);
    assert_eq!(armed.kind().component(), Component::Sensor);
    assert_eq!((power.name(), power.category()), ("Power", None));
    assert_eq!(armed.category(), Some(EntityCategory::Diagnostic));
    let Kind::BinarySensor(door) = door.kind() else {
        panic!("a binary sensor");
    };
    assert_eq!(door.device_class(), Some("door"));
    let Kind::EnumSensor(armed) = armed.kind() else {
        panic!("an enum sensor");
    };
    assert_eq!(armed.options(), ["disarmed", "armed"]);
    let Kind::Sensor(power) = power.kind() else {
        panic!("a sensor");
    };
    assert_eq!(
        (power.unit(), power.device_class(), power.state_class()),
        (Some("W"), Some("power"), Some("measurement"))
    );
}

#[test]
fn ids_are_home_assistants_characters() {
    for good in ["shed", "Front-door_2", "0"] {
        assert!(Id::new(good).is_ok(), "{good}");
    }
    for bad in ["", "front door", "a/b", "a+b", "#", "café"] {
        assert_eq!(Id::new(bad), Err(IdError), "{bad}");
    }
}

#[test]
fn a_command_reads_on_and_off() {
    let command = |payload: &str| Command {
        device: id("d"),
        entity: id("e"),
        payload: payload.as_bytes().to_vec(),
        retained: false,
    };
    assert_eq!(command("ON").switch(), Some(true));
    assert_eq!(command("OFF").switch(), Some(false));
    assert_eq!(command("on").switch(), None);
}

#[test]
fn discovery_payloads_name_every_field() {
    let device = shed();
    let payload = |entity: usize| bridge().discovery_payload(&device, &device.entities[entity]);
    let common = |name: &str, entity: &str| {
        json!({
            "name": name,
            "unique_id": format!("app/shed/{entity}"),
            "state_topic": format!("app/shed/{entity}/state"),
            "availability": [{ "topic": "app/availability" }, { "topic": "app/shed/availability" }],
            "availability_mode": "all",
            "payload_available": "online",
            "payload_not_available": "offline",
            "device": {
                "identifiers": ["app_shed"],
                "name": "Shed",
                "manufacturer": "Example Maker",
                "model": "Shed controller",
                "sw_version": "1.2.3",
            },
        })
    };
    let with = |mut base: serde_json::Value, extra: serde_json::Value| {
        let map = base.as_object_mut().expect("an object");
        map.extend(extra.as_object().expect("an object").clone());
        base
    };
    assert_eq!(
        payload(0),
        with(
            common("Lamp", "lamp"),
            json!({ "command_topic": "app/shed/lamp/set", "payload_on": "ON", "payload_off": "OFF" })
        )
    );
    assert_eq!(
        payload(1),
        with(
            common("Door", "door"),
            json!({ "device_class": "door", "payload_on": "ON", "payload_off": "OFF" })
        )
    );
    assert_eq!(
        payload(2),
        with(
            common("Armed", "armed"),
            json!({ "device_class": "enum", "options": ["disarmed", "armed"], "entity_category": "diagnostic" })
        )
    );
    assert_eq!(
        payload(3),
        with(
            common("Power", "power"),
            json!({ "device_class": "power", "unit_of_measurement": "W", "state_class": "measurement" })
        )
    );
}

#[test]
fn a_bare_sensor_and_binary_sensor_carry_no_class() {
    let device = Device::new(id("d"), "D")
        .entity(Entity::new(id("note"), "Note", Sensor::new()))
        .entity(Entity::new(id("flag"), "Flag", BinarySensor::new()));
    let bare = Bridge::new(id("app"));
    let note = bare.discovery_payload(&device, &device.entities[0]);
    for key in [
        "device_class",
        "unit_of_measurement",
        "state_class",
        "payload_on",
        "options",
    ] {
        assert!(note.get(key).is_none(), "{key}");
    }
    let flag = bare.discovery_payload(&device, &device.entities[1]);
    assert!(flag.get("device_class").is_none());
    assert_eq!(flag["payload_on"], "ON");
    assert_eq!(
        note["device"],
        json!({ "identifiers": ["app_d"], "name": "D" })
    );
}

#[test]
fn a_shared_state_is_read_through_a_template_on_the_entity_id() {
    let device = shed().shared_state();
    let payload = |entity: usize| bridge().discovery_payload(&device, &device.entities[entity]);
    assert_eq!(payload(3)["state_topic"], "app/shed/state");
    assert_eq!(payload(3)["value_template"], "{{ value_json['power'] }}");
    assert_eq!(
        payload(0)["state_value_template"],
        "{{ value_json['lamp'] }}"
    );
    assert!(payload(0).get("value_template").is_none());
}

struct Legacy;

impl Topics for Legacy {
    fn bridge_availability(&self) -> String {
        "legacy_app/bridge/availability".into()
    }
    fn device_availability(&self, device: &Id) -> String {
        format!("legacy_app/{device}/availability")
    }
    fn device_state(&self, device: &Id) -> String {
        format!("legacy_app/{device}/state")
    }
    fn entity_state(&self, device: &Id, entity: &Id) -> String {
        format!("legacy_app/{device}/{entity}")
    }
    fn command(&self, device: &Id, entity: &Id) -> String {
        format!("legacy_app/{device}/{entity}/set")
    }
    fn node_id(&self, device: &Id) -> String {
        format!("legacy_app_{device}")
    }
    fn unique_id(&self, device: &Id, entity: &Id) -> String {
        format!("{}_{entity}", self.node_id(device))
    }
    fn discovery(&self, prefix: &str, component: &str, device: &Id, entity: &Id) -> String {
        format!(
            "{prefix}/{component}/{}/{entity}/config",
            self.node_id(device)
        )
    }
}

#[tokio::test]
async fn an_existing_layout_is_reproduced_byte_for_byte() {
    let device_id = id("01J0000000000000000000000Z");
    let device = Device::new(device_id.clone(), "Legacy App Inverter")
        .model("Modbus (TCP) Inverter")
        .shared_state()
        .entity(Entity::new(
            id("mppt1_power"),
            "MPPT 1 Power",
            Sensor::new()
                .with_unit("W")
                .with_device_class("power")
                .with_state_class("measurement"),
        ))
        .entity(
            Entity::new(id("compressor_on"), "Compressor", BinarySensor::new())
                .with_category(EntityCategory::Diagnostic),
        );
    let bridge = Bridge::with_topics(Legacy)
        .discovery_prefix("shed")
        .manufacturer("Example Maker")
        .sw_version("9.9.9");
    let expected_power = concat!(
        r#"{"availability":[{"topic":"legacy_app/bridge/availability"},"#,
        r#"{"topic":"legacy_app/01J0000000000000000000000Z/availability"}],"#,
        r#""availability_mode":"all","#,
        r#""device":{"identifiers":["legacy_app_01J0000000000000000000000Z"],"#,
        r#""manufacturer":"Example Maker","model":"Modbus (TCP) Inverter","#,
        r#""name":"Legacy App Inverter","sw_version":"9.9.9"},"#,
        r#""device_class":"power","name":"MPPT 1 Power","#,
        r#""payload_available":"online","payload_not_available":"offline","#,
        r#""state_class":"measurement","#,
        r#""state_topic":"legacy_app/01J0000000000000000000000Z/state","#,
        r#""unique_id":"legacy_app_01J0000000000000000000000Z_mppt1_power","#,
        r#""unit_of_measurement":"W","#,
        r#""value_template":"{{ value_json['mppt1_power'] }}"}"#,
    );
    let expected_binary = concat!(
        r#"{"availability":[{"topic":"legacy_app/bridge/availability"},"#,
        r#"{"topic":"legacy_app/01J0000000000000000000000Z/availability"}],"#,
        r#""availability_mode":"all","#,
        r#""device":{"identifiers":["legacy_app_01J0000000000000000000000Z"],"#,
        r#""manufacturer":"Example Maker","model":"Modbus (TCP) Inverter","#,
        r#""name":"Legacy App Inverter","sw_version":"9.9.9"},"#,
        r#""entity_category":"diagnostic","name":"Compressor","#,
        r#""payload_available":"online","payload_not_available":"offline","#,
        r#""payload_off":"OFF","payload_on":"ON","#,
        r#""state_topic":"legacy_app/01J0000000000000000000000Z/state","#,
        r#""unique_id":"legacy_app_01J0000000000000000000000Z_compressor_on","#,
        r#""value_template":"{{ value_json['compressor_on'] }}"}"#,
    );

    let mut broker = Broker::start().await;
    let mut session = Session::builder(bridge, "legacy", broker.endpoint())
        .backoff(fast())
        .build();
    expect_connected(&mut session).await;
    match broker.next().await {
        Seen::Connected { will, .. } => {
            assert_eq!(
                will.expect("a will").topic,
                "legacy_app/bridge/availability"
            )
        }
        other => panic!("{other:?}"),
    }
    session.publish_discovery(&device).unwrap();
    session
        .publish_bridge_availability(Availability::Online)
        .unwrap();
    session
        .publish_device_availability(&device_id, Availability::Online)
        .unwrap();
    session
        .publish_device_state(
            &device_id,
            [
                (&id("mppt1_power"), Some(State::Number(1234.0))),
                (&id("compressor_on"), Some(State::Switch(true))),
            ],
        )
        .unwrap();
    let seen = published(&mut session, &mut broker, 5).await;
    let wire: Vec<(&str, &str)> = seen.iter().map(|m| (m.topic.as_str(), m.text())).collect();
    assert_eq!(
        wire,
        [
            (
                "shed/sensor/legacy_app_01J0000000000000000000000Z/mppt1_power/config",
                expected_power
            ),
            (
                "shed/binary_sensor/legacy_app_01J0000000000000000000000Z/compressor_on/config",
                expected_binary
            ),
            ("legacy_app/bridge/availability", "online"),
            (
                "legacy_app/01J0000000000000000000000Z/availability",
                "online"
            ),
            (
                "legacy_app/01J0000000000000000000000Z/state",
                r#"{"compressor_on":"ON","mppt1_power":1234.0}"#
            ),
        ]
    );
    assert!(seen.iter().all(|m| m.retained));
}

#[tokio::test]
async fn the_session_connects_with_its_client_id_credentials_and_last_will() {
    let mut broker = Broker::start().await;
    let endpoint = broker.endpoint().credentials("user", Secret::new("pass"));
    let mut session = session(endpoint);
    assert!(session.endpoint().is_none());
    expect_connected(&mut session).await;
    assert_eq!(
        broker.next().await,
        Seen::Connected {
            client_id: "app-test".into(),
            username: Some("user".into()),
            password: Some("pass".into()),
            will: Some(Message {
                topic: "app/availability".into(),
                payload: b"offline".to_vec(),
                retained: true,
            }),
        }
    );
    let endpoint = session.endpoint().expect("connected");
    assert_eq!(endpoint.port, broker.endpoint().port);
    assert_eq!(endpoint.password.as_ref().map(Secret::expose), Some("pass"));
}

#[tokio::test]
async fn a_user_name_may_go_without_a_password() {
    let mut broker = Broker::start().await;
    let mut session = session(broker.endpoint().username("user"));
    expect_connected(&mut session).await;
    match broker.next().await {
        Seen::Connected {
            username, password, ..
        } => assert_eq!((username.as_deref(), password), (Some("user"), None)),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_refused_connect_is_refused() {
    let mut broker = Broker::start_refusing().await;
    let mut session = session(broker.endpoint().credentials("user", Secret::new("wrong")));
    let error = expect_disconnected(&mut session).await;
    assert_eq!(error.kind(), ConnectErrorKind::Refused);
    assert!(matches!(broker.next().await, Seen::Connected { .. }));
    assert!(!session.is_connected());
    assert_eq!(
        error
            .source()
            .and_then(|e| e.downcast_ref::<ConnectRefusal>()),
        Some(&ConnectRefusal::BadUserNameOrPassword)
    );
    assert_eq!(
        rendered_with_each_layer_once(&error),
        "the MQTT broker refused the connection: bad user name or password"
    );
}

#[test]
fn every_refusal_code_is_its_own_cause() {
    use rumqttc::{ConnectReturnCode as Code, ConnectionError};
    for (code, refusal) in [
        (
            Code::RefusedProtocolVersion,
            ConnectRefusal::UnacceptableProtocolVersion,
        ),
        (Code::BadClientId, ConnectRefusal::IdentifierRejected),
        (Code::ServiceUnavailable, ConnectRefusal::ServerUnavailable),
        (
            Code::BadUserNamePassword,
            ConnectRefusal::BadUserNameOrPassword,
        ),
        (Code::NotAuthorized, ConnectRefusal::NotAuthorised),
    ] {
        let error = ConnectError::connection(ConnectionError::ConnectionRefused(code));
        assert_eq!(error.kind(), ConnectErrorKind::Refused);
        assert_eq!(
            error
                .source()
                .and_then(|e| e.downcast_ref::<ConnectRefusal>()),
            Some(&refusal)
        );
        rendered_with_each_layer_once(&error);
    }
}

#[tokio::test]
async fn an_io_error_reads_once_and_downcasts() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut session = session(Endpoint::new("127.0.0.1", port));
    let error = expect_disconnected(&mut session).await;
    assert_eq!(error.kind(), ConnectErrorKind::Io);
    let io = error
        .source()
        .and_then(|e| e.downcast_ref::<std::io::Error>());
    assert_eq!(
        io.map(std::io::Error::kind),
        Some(std::io::ErrorKind::ConnectionRefused)
    );
    let line = rendered_with_each_layer_once(&error);
    assert!(
        line.starts_with("the connection to the MQTT broker failed: "),
        "{line}"
    );
}

async fn republish(session: &mut Session, device: &Device) {
    session.publish_discovery(device).unwrap();
    session
        .publish_bridge_availability(Availability::Online)
        .unwrap();
    session
        .publish_device_availability(device.id(), Availability::Online)
        .unwrap();
    session
        .publish_state(device.id(), &id("lamp"), false)
        .unwrap();
    session
        .publish_state(device.id(), &id("door"), true)
        .unwrap();
    session
        .publish_state(device.id(), &id("armed"), "armed")
        .unwrap();
    session
        .publish_state(device.id(), &id("power"), 12.5)
        .unwrap();
}

const REPUBLISHED: [&str; 10] = [
    "homeassistant/light/app_shed/lamp/config",
    "homeassistant/binary_sensor/app_shed/door/config",
    "homeassistant/sensor/app_shed/armed/config",
    "homeassistant/sensor/app_shed/power/config",
    "app/availability",
    "app/shed/availability",
    "app/shed/lamp/state",
    "app/shed/door/state",
    "app/shed/armed/state",
    "app/shed/power/state",
];

#[tokio::test]
async fn availability_goes_before_state_all_retained_and_a_drop_brings_a_fresh_connect() {
    let mut broker = Broker::start().await;
    let mut session = connected(&mut broker).await;
    let device = shed();
    republish(&mut session, &device).await;
    let seen = until(
        &mut session,
        &mut broker,
        |seen| matches!(seen, Seen::Published(m) if m.topic == "app/shed/power/state"),
    )
    .await;
    assert_eq!(topics(&seen), REPUBLISHED[..10]);
    assert!(messages(&seen).iter().all(|m| m.retained));
    assert!(seen.contains(&Seen::Subscribed(vec!["app/shed/lamp/set".into()])));
    let states: Vec<&str> = messages(&seen)[6..].iter().map(|m| m.text()).collect();
    assert_eq!(states, ["OFF", "ON", "armed", "12.5"]);

    broker.drop_connections();
    let error = expect_disconnected(&mut session).await;
    assert!(
        matches!(
            error.kind(),
            ConnectErrorKind::Closed | ConnectErrorKind::Io
        ),
        "{:?}",
        error.kind()
    );
    assert!(!session.is_connected());
    assert!(session.endpoint().is_none());
    let refused = session
        .publish_state(device.id(), &id("lamp"), true)
        .unwrap_err();
    assert_eq!(refused.kind(), PublishErrorKind::NotConnected);
    assert_eq!(refused.topic(), "app/shed/lamp/state");
    expect_connected(&mut session).await;
    let again = until(&mut session, &mut broker, |seen| {
        matches!(seen, Seen::Subscribed(_))
    })
    .await;
    assert!(matches!(again[0], Seen::Connected { .. }), "{again:?}");
    assert_eq!(
        again.last(),
        Some(&Seen::Subscribed(vec!["app/shed/lamp/set".into()]))
    );
    republish(&mut session, &device).await;
    let seen = published(&mut session, &mut broker, 10).await;
    let topics: Vec<&str> = seen.iter().map(|m| m.topic.as_str()).collect();
    assert_eq!(topics, REPUBLISHED[..10]);
}

#[tokio::test]
async fn a_command_arrives_under_its_ids_and_nothing_is_echoed() {
    let mut broker = Broker::start().await;
    let mut session = connected(&mut broker).await;
    session.publish_discovery(&shed()).unwrap();
    until(&mut session, &mut broker, discovered).await;
    broker.send("app/shed/door/set", "ON", false);
    broker.send("app/shed/lamp/set", "ON", false);
    match within(session.next()).await {
        Event::Command(command) => {
            assert_eq!(command.device, id("shed"));
            assert_eq!(command.entity, id("lamp"));
            assert_eq!(command.switch(), Some(true));
            assert!(!command.retained);
        }
        other => panic!("expected a command, got {other:?}"),
    }
    let quiet = tokio::select! {
        seen = broker.during(QUIET) => seen,
        event = session.next() => panic!("unexpected {event:?}"),
    };
    assert_eq!(quiet, []);
}

#[tokio::test]
async fn a_retained_command_says_so() {
    let mut broker = Broker::start().await;
    let mut session = connected(&mut broker).await;
    session.publish_discovery(&shed()).unwrap();
    until(&mut session, &mut broker, discovered).await;
    broker.send("app/shed/lamp/set", "OFF", true);
    match within(session.next()).await {
        Event::Command(command) => assert!(command.retained && command.switch() == Some(false)),
        other => panic!("expected a command, got {other:?}"),
    }
}

#[tokio::test]
async fn removal_empties_every_retained_message_and_stops_commands() {
    let mut broker = Broker::start().await;
    let mut session = connected(&mut broker).await;
    let device = shed();
    session.publish_discovery(&device).unwrap();
    until(&mut session, &mut broker, discovered).await;

    session
        .remove_entity(device.id(), &id("lamp"), Component::Light)
        .unwrap();
    let seen = until(&mut session, &mut broker, |seen| {
        matches!(seen, Seen::Unsubscribed(_))
    })
    .await;
    assert_eq!(
        messages(&seen)
            .iter()
            .map(|m| (m.topic.as_str(), m.payload.len(), m.retained))
            .collect::<Vec<_>>(),
        [
            ("homeassistant/light/app_shed/lamp/config", 0, true),
            ("app/shed/lamp/state", 0, true),
        ]
    );
    assert_eq!(
        seen.last(),
        Some(&Seen::Unsubscribed(vec!["app/shed/lamp/set".into()]))
    );

    session.remove_device(&device).unwrap();
    let seen = published(&mut session, &mut broker, 9).await;
    assert!(seen.iter().all(|m| m.payload.is_empty() && m.retained));
    let topics: Vec<&str> = seen.iter().map(|m| m.topic.as_str()).collect();
    assert_eq!(
        topics,
        [
            &REPUBLISHED[..4],
            &REPUBLISHED[6..10],
            &["app/shed/availability"]
        ]
        .concat()
    );

    let shared = shed().shared_state();
    session.remove_device(&shared).unwrap();
    let seen = published(&mut session, &mut broker, 6).await;
    assert_eq!(seen[4].topic, "app/shed/state");
    assert_eq!(seen[5].topic, "app/shed/availability");

    session.clear_bridge().unwrap();
    let seen = published(&mut session, &mut broker, 1).await;
    assert_eq!(seen[0].topic, "app/availability");
    assert!(seen[0].payload.is_empty());
}

#[tokio::test]
async fn an_entity_of_a_shared_state_device_is_removed_by_its_ids_alone() {
    let mut broker = Broker::start().await;
    let mut session = connected(&mut broker).await;
    session.publish_discovery(&shed().shared_state()).unwrap();
    until(&mut session, &mut broker, discovered).await;
    session
        .remove_entity(&id("shed"), &id("door"), Component::BinarySensor)
        .unwrap();
    session.clear_bridge().unwrap();
    let seen = published(&mut session, &mut broker, 2).await;
    let topics: Vec<&str> = seen.iter().map(|m| m.topic.as_str()).collect();
    assert_eq!(topics, [REPUBLISHED[1], "app/availability"]);
}

#[tokio::test]
async fn discovery_published_twice_subscribes_once() {
    let mut broker = Broker::start().await;
    let mut session = connected(&mut broker).await;
    session.publish_discovery(&shed()).unwrap();
    session.publish_discovery(&shed()).unwrap();
    let mut configs = 0;
    let seen = until(&mut session, &mut broker, |seen| {
        configs += usize::from(matches!(seen, Seen::Published(_)));
        configs == 8
    })
    .await;
    let subscribed: Vec<&Seen> = seen
        .iter()
        .filter(|seen| matches!(seen, Seen::Subscribed(_)))
        .collect();
    assert_eq!(
        subscribed,
        [&Seen::Subscribed(vec!["app/shed/lamp/set".into()])]
    );
}

#[tokio::test]
async fn a_device_state_leaves_out_what_has_no_value() {
    let mut broker = Broker::start().await;
    let mut session = connected(&mut broker).await;
    let shed = id("shed");
    session
        .publish_device_state(
            &shed,
            [
                (&id("door"), Some(State::from(true))),
                (&id("armed"), None),
                (&id("power"), Some(State::Number(f64::NAN))),
                (&id("energy"), Some(State::Number(f64::INFINITY))),
                (&id("temperature"), Some(State::Number(21.5))),
                (&id("mode"), Some(State::from("auto"))),
            ],
        )
        .unwrap();
    let seen = published(&mut session, &mut broker, 1).await;
    assert_eq!(seen[0].topic, "app/shed/state");
    assert_eq!(
        seen[0].text(),
        r#"{"door":"ON","mode":"auto","temperature":21.5}"#
    );

    session
        .publish_device_state(
            &shed,
            [
                (&id("armed"), None),
                (&id("power"), Some(State::Number(f64::NAN))),
            ],
        )
        .unwrap();
    let quiet = tokio::select! {
        seen = broker.during(QUIET) => seen,
        event = session.next() => panic!("unexpected {event:?}"),
    };
    assert_eq!(quiet, []);

    assert_eq!(
        session
            .publish_state(&shed, &id("power"), f64::NAN)
            .unwrap_err()
            .kind(),
        PublishErrorKind::NotFinite
    );
}

#[tokio::test]
async fn a_full_queue_is_an_error() {
    let mut broker = Broker::start().await;
    let mut session = Session::builder(bridge(), "app-test", broker.endpoint())
        .queue(2)
        .build();
    expect_connected(&mut session).await;
    let online = || session.publish_bridge_availability(Availability::Online);
    online().unwrap();
    online().unwrap();
    let error = online().unwrap_err();
    assert_eq!(error.kind(), PublishErrorKind::QueueFull);
    assert_eq!(error.topic(), "app/availability");
    assert!(error.source().is_some());
    let _ = broker.next().await;
}

#[test]
fn nothing_is_queued_before_a_connection() {
    let session = session(Endpoint::new("127.0.0.1", 9));
    assert_eq!(
        session
            .publish_bridge_availability(Availability::Online)
            .unwrap_err()
            .kind(),
        PublishErrorKind::NotConnected
    );
}

#[tokio::test]
async fn the_resolver_is_asked_before_every_connect() {
    let mut broker = Broker::start().await;
    let endpoint = broker.endpoint();
    let asked = Arc::new(AtomicUsize::new(0));
    let resolver = {
        let asked = asked.clone();
        move || {
            let n = asked.fetch_add(1, Ordering::SeqCst);
            let endpoint = endpoint
                .clone()
                .credentials("user", Secret::new(format!("pw-{n}")));
            async move {
                match n {
                    0 => Err(std::io::Error::other("not yet")),
                    _ => Ok(endpoint),
                }
            }
        }
    };
    let mut session = session(resolver);
    let error = expect_disconnected(&mut session).await;
    assert_eq!(error.kind(), ConnectErrorKind::Resolve);
    let cause = error.source().expect("a source");
    assert!(cause.downcast_ref::<std::io::Error>().is_some());

    expect_connected(&mut session).await;
    let password = |seen| match seen {
        Seen::Connected { password, .. } => password,
        other => panic!("{other:?}"),
    };
    assert_eq!(password(broker.next().await).as_deref(), Some("pw-1"));
    broker.drop_connections();
    expect_disconnected(&mut session).await;
    expect_connected(&mut session).await;
    assert_eq!(password(broker.next().await).as_deref(), Some("pw-2"));
    assert_eq!(asked.load(Ordering::SeqCst), 3);
}

fn counted(mut resolver: impl Resolve, asked: Arc<AtomicUsize>) -> impl Resolve {
    move || {
        asked.fetch_add(1, Ordering::SeqCst);
        resolver.resolve()
    }
}

#[tokio::test]
async fn a_resolver_can_wrap_any_resolver() {
    let mut broker = Broker::start().await;
    let asked = Arc::new(AtomicUsize::new(0));
    let mut session = session(counted(broker.endpoint(), asked.clone()));
    expect_connected(&mut session).await;
    assert!(matches!(broker.next().await, Seen::Connected { .. }));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn next_is_cancel_safe() {
    let mut broker = Broker::start().await;
    let slow = {
        let endpoint = broker.endpoint();
        move || {
            let endpoint = endpoint.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok::<_, std::io::Error>(endpoint)
            }
        }
    };
    let mut session = session(slow);
    let mut cancelled = 0;
    let connected = within(async {
        loop {
            tokio::select! {
                event = session.next() => break event,
                _ = tokio::time::sleep(Duration::from_millis(5)) => cancelled += 1,
            }
        }
    })
    .await;
    assert!(matches!(connected, Event::Connected), "{connected:?}");
    assert!(cancelled > 3);
    assert!(matches!(broker.next().await, Seen::Connected { .. }));
}

#[tokio::test]
async fn a_tls_broker_without_tls_is_refused() {
    let broker = Broker::start().await;
    let mut session = session(broker.endpoint().tls(true));
    let error = expect_disconnected(&mut session).await;
    assert_eq!(error.kind(), ConnectErrorKind::TlsUnavailable);
}

#[tokio::test]
async fn close_disconnects_cleanly_after_what_was_queued() {
    let mut broker = Broker::start().await;
    let session = connected(&mut broker).await;
    session
        .publish_device_availability(&id("shed"), Availability::Offline)
        .unwrap();
    session
        .publish_bridge_availability(Availability::Offline)
        .unwrap();
    within(session.close()).await;
    let seen = broker.until(|seen| *seen == Seen::Disconnected).await;
    assert_eq!(topics(&seen), ["app/shed/availability", "app/availability"]);
    assert!(messages(&seen).iter().all(|m| m.text() == "offline"));
}

#[tokio::test]
async fn close_without_a_connection_returns_at_once() {
    let session = session(Endpoint::new("127.0.0.1", 9));
    within(session.close()).await;
}

#[cfg(feature = "tls")]
mod tls {
    use super::*;
    use rustls::CertificateError;
    use rustls::crypto::CryptoProvider;
    use wslib_crypto::Fingerprint;
    use wslib_tls::{Cause, Outbound, Rejection, Trust};

    fn provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    #[tokio::test]
    async fn a_broker_on_an_anchored_authority_connects() {
        let mut broker = Broker::start_tls(provider()).await;
        let mut session = Session::builder(bridge(), "app-test", broker.endpoint())
            .tls(&broker.outbound().expect("a TLS broker"))
            .build();
        expect_connected(&mut session).await;
        assert!(matches!(broker.next().await, Seen::Connected { .. }));
    }

    #[tokio::test]
    async fn an_untrusted_certificate_is_refused_with_its_cause() {
        let broker = Broker::start_tls(provider()).await;
        let stranger = wslib_tls::testing::Authority::new(provider(), "Another authority");
        let mut trust = Trust::default();
        trust.anchor(&stranger.certificate).unwrap();
        let outbound = Arc::new(Outbound::new(provider(), trust).unwrap());
        let mut session = Session::builder(bridge(), "app-test", broker.endpoint())
            .tls(&outbound)
            .backoff(fast())
            .build();
        let error = expect_disconnected(&mut session).await;
        assert_eq!(error.kind(), ConnectErrorKind::Tls);
        assert_eq!(
            wslib_tls::cause(&error),
            Some(Cause::Certificate(CertificateError::UnknownIssuer))
        );
        assert!(error.source().unwrap().is::<rustls::Error>());
        rendered_with_each_layer_once(&error);
    }

    #[tokio::test]
    async fn a_pin_mismatch_reads_once_and_downcasts_to_its_rejection() {
        let broker = Broker::start_tls(provider()).await;
        let mut trust = Trust::default();
        trust.pin("127.0.0.1", Fingerprint::of(b"another certificate"));
        let outbound = Arc::new(Outbound::new(provider(), trust).unwrap());
        let mut session = Session::builder(bridge(), "app-test", broker.endpoint())
            .tls(&outbound)
            .backoff(fast())
            .build();
        let error = expect_disconnected(&mut session).await;
        assert_eq!(error.kind(), ConnectErrorKind::Tls);
        assert!(matches!(
            wslib_tls::cause(&error),
            Some(Cause::Rejected(Rejection::PinMismatch { .. }))
        ));
        assert!(error.source().unwrap().is::<Rejection>());
        let line = rendered_with_each_layer_once(&error);
        assert!(!line.contains("other error"), "{line}");
    }
}
