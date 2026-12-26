use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::model::{OFF, OFFLINE, ON, ONLINE};
use crate::{Component, Device, Entity, Id, Kind, State};

/// Where everything is published and what Home Assistant keys it by. [`Layout`] is the
/// default; an app reproducing a layout it already has live implements its own.
pub trait Topics: Send + Sync + 'static {
    /// The topic every entity's availability also follows, and the session's last will.
    fn bridge_availability(&self) -> String;
    fn device_availability(&self, device: &Id) -> String;
    /// The JSON state of a [`Device::shared_state`] device.
    fn device_state(&self, device: &Id) -> String;
    fn entity_state(&self, device: &Id, entity: &Id) -> String;
    fn command(&self, device: &Id, entity: &Id) -> String;
    /// The device's `identifiers` entry, and the node of its discovery topics.
    fn node_id(&self, device: &Id) -> String;
    fn unique_id(&self, device: &Id, entity: &Id) -> String;
    fn discovery(&self, prefix: &str, component: &str, device: &Id, entity: &Id) -> String;
}

/// The default topics under one base: `<base>/<device>/<entity>/state` and so on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    base: Id,
}

impl Layout {
    pub fn new(base: Id) -> Self {
        Self { base }
    }
}

impl Topics for Layout {
    fn bridge_availability(&self) -> String {
        format!("{}/availability", self.base)
    }

    fn device_availability(&self, device: &Id) -> String {
        format!("{}/{device}/availability", self.base)
    }

    fn device_state(&self, device: &Id) -> String {
        format!("{}/{device}/state", self.base)
    }

    fn entity_state(&self, device: &Id, entity: &Id) -> String {
        format!("{}/{device}/{entity}/state", self.base)
    }

    fn command(&self, device: &Id, entity: &Id) -> String {
        format!("{}/{device}/{entity}/set", self.base)
    }

    fn node_id(&self, device: &Id) -> String {
        format!("{}_{device}", self.base)
    }

    // `_` is allowed inside an id, so only a `/` keeps device and entity apart.
    fn unique_id(&self, device: &Id, entity: &Id) -> String {
        format!("{}/{device}/{entity}", self.base)
    }

    fn discovery(&self, prefix: &str, component: &str, device: &Id, entity: &Id) -> String {
        format!(
            "{prefix}/{component}/{}/{entity}/config",
            self.node_id(device)
        )
    }
}

/// The app as Home Assistant sees it: its topics, discovery prefix, maker and version.
#[derive(Clone)]
pub struct Bridge {
    pub(crate) topics: Arc<dyn Topics>,
    pub(crate) prefix: String,
    manufacturer: Option<String>,
    sw_version: Option<String>,
}

impl Bridge {
    /// [`Layout`] under `base`, discovered under `homeassistant`.
    pub fn new(base: Id) -> Self {
        Self::with_topics(Layout::new(base))
    }

    pub fn with_topics(topics: impl Topics) -> Self {
        Self {
            topics: Arc::new(topics),
            prefix: "homeassistant".to_owned(),
            manufacturer: None,
            sw_version: None,
        }
    }

    pub fn discovery_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    pub fn manufacturer(mut self, manufacturer: impl Into<String>) -> Self {
        self.manufacturer = Some(manufacturer.into());
        self
    }

    /// The `sw_version` of every device.
    pub fn sw_version(mut self, version: impl Into<String>) -> Self {
        self.sw_version = Some(version.into());
        self
    }

    pub(crate) fn discovery_topic(&self, device: &Id, entity: &Id, component: Component) -> String {
        self.topics
            .discovery(&self.prefix, component.as_str(), device, entity)
    }

    /// The retained discovery config for one of `device`'s entities.
    pub fn discovery_payload(&self, device: &Device, entity: &Entity) -> Value {
        let topics = &self.topics;
        let (d, e) = (&device.id, &entity.id);
        let mut identity = Map::new();
        put(&mut identity, "identifiers", json!([topics.node_id(d)]));
        put(&mut identity, "name", json!(device.name));
        put_some(&mut identity, "manufacturer", &self.manufacturer);
        put_some(&mut identity, "model", &device.model);
        put_some(&mut identity, "sw_version", &self.sw_version);
        let mut config = Map::new();
        put(&mut config, "device", Value::Object(identity));
        put(&mut config, "name", json!(entity.name));
        put(&mut config, "unique_id", json!(topics.unique_id(d, e)));
        put(
            &mut config,
            "availability",
            json!([
                { "topic": topics.bridge_availability() },
                { "topic": topics.device_availability(d) },
            ]),
        );
        put(&mut config, "availability_mode", json!("all"));
        put(&mut config, "payload_available", json!(ONLINE));
        put(&mut config, "payload_not_available", json!(OFFLINE));
        if device.shared_state {
            put(&mut config, "state_topic", json!(topics.device_state(d)));
            let template = match entity.kind {
                Kind::Light(_) => "state_value_template",
                _ => "value_template",
            };
            put(
                &mut config,
                template,
                json!(format!("{{{{ value_json['{e}'] }}}}")),
            );
        } else {
            put(&mut config, "state_topic", json!(topics.entity_state(d, e)));
        }
        if let Some(category) = entity.category {
            put(&mut config, "entity_category", json!(category.as_str()));
        }
        match &entity.kind {
            Kind::Light(_) => {
                put(&mut config, "command_topic", json!(topics.command(d, e)));
                put(&mut config, "payload_on", json!(ON));
                put(&mut config, "payload_off", json!(OFF));
            }
            Kind::BinarySensor(sensor) => {
                put_some(&mut config, "device_class", &sensor.device_class);
                put(&mut config, "payload_on", json!(ON));
                put(&mut config, "payload_off", json!(OFF));
            }
            Kind::Sensor(sensor) => {
                put_some(&mut config, "device_class", &sensor.device_class);
                put_some(&mut config, "unit_of_measurement", &sensor.unit);
                put_some(&mut config, "state_class", &sensor.state_class);
            }
            Kind::EnumSensor(sensor) => {
                put(&mut config, "device_class", json!("enum"));
                put(&mut config, "options", json!(sensor.options));
            }
        }
        Value::Object(config)
    }
}

fn put(map: &mut Map<String, Value>, key: &str, value: Value) {
    map.insert(key.to_owned(), value);
}

fn put_some(map: &mut Map<String, Value>, key: &str, value: &Option<String>) {
    if let Some(value) = value {
        put(map, key, json!(value));
    }
}

impl State {
    /// The payload of an entity's own state topic, or `None` for a non-finite number.
    pub(crate) fn payload(&self) -> Option<String> {
        match self {
            Self::Text(text) => Some(text.clone()),
            Self::Number(number) => number.is_finite().then(|| number.to_string()),
            Self::Switch(on) => Some(switch(*on).to_owned()),
        }
    }

    /// Its value in a device's JSON state, or `None` for a non-finite number.
    pub(crate) fn json(&self) -> Option<Value> {
        match self {
            Self::Text(text) => Some(json!(text)),
            Self::Number(number) => serde_json::Number::from_f64(*number).map(Value::Number),
            Self::Switch(on) => Some(json!(switch(*on))),
        }
    }
}

fn switch(on: bool) -> &'static str {
    if on { ON } else { OFF }
}
