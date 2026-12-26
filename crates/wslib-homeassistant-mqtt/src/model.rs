use crate::Id;

/// One Home Assistant device: its entities, and how their state is published.
#[derive(Debug, Clone, PartialEq)]
pub struct Device {
    pub(crate) id: Id,
    pub(crate) name: String,
    pub(crate) model: Option<String>,
    pub(crate) shared_state: bool,
    pub(crate) entities: Vec<Entity>,
}

impl Device {
    pub fn new(id: Id, name: impl Into<String>) -> Self {
        Self {
            id,
            name: name.into(),
            model: None,
            shared_state: false,
            entities: Vec::new(),
        }
    }

    pub fn model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    /// Every entity reads one JSON state message for the device, through a
    /// `value_template` on its id, in place of a state topic of its own.
    pub fn shared_state(mut self) -> Self {
        self.shared_state = true;
        self
    }

    pub fn entity(mut self, entity: Entity) -> Self {
        self.entities.push(entity);
        self
    }

    pub fn id(&self) -> &Id {
        &self.id
    }

    pub fn entities(&self) -> &[Entity] {
        &self.entities
    }
}

/// One entity of a device.
#[derive(Debug, Clone, PartialEq)]
pub struct Entity {
    pub(crate) id: Id,
    pub(crate) name: String,
    pub(crate) kind: Kind,
    pub(crate) category: Option<EntityCategory>,
}

impl Entity {
    pub fn new(id: Id, name: impl Into<String>, kind: impl Into<Kind>) -> Self {
        Self {
            id,
            name: name.into(),
            kind: kind.into(),
            category: None,
        }
    }

    pub fn with_category(mut self, category: EntityCategory) -> Self {
        self.category = Some(category);
        self
    }

    pub fn id(&self) -> &Id {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn kind(&self) -> &Kind {
        &self.kind
    }

    pub fn category(&self) -> Option<EntityCategory> {
        self.category
    }
}

/// What an entity is to Home Assistant.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Kind {
    Light(Light),
    BinarySensor(BinarySensor),
    Sensor(Sensor),
    EnumSensor(EnumSensor),
}

impl Kind {
    pub fn component(&self) -> Component {
        match self {
            Self::Light(_) => Component::Light,
            Self::BinarySensor(_) => Component::BinarySensor,
            Self::Sensor(_) | Self::EnumSensor(_) => Component::Sensor,
        }
    }
}

/// The discovery component an entity is filed under: `light`, `binary_sensor` or `sensor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Component {
    Light,
    BinarySensor,
    Sensor,
}

impl Component {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::BinarySensor => "binary_sensor",
            Self::Sensor => "sensor",
        }
    }
}

/// A light switched on and off, commanded with `ON` and `OFF`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Light;

/// An `ON` / `OFF` sensor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BinarySensor {
    pub(crate) device_class: Option<String>,
}

impl BinarySensor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Home Assistant's class for it, such as `door`, `lock` or `problem`.
    pub fn with_device_class(mut self, class: impl Into<String>) -> Self {
        self.device_class = Some(class.into());
        self
    }

    pub fn device_class(&self) -> Option<&str> {
        self.device_class.as_deref()
    }
}

/// A sensor reading text or a number.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sensor {
    pub(crate) device_class: Option<String>,
    pub(crate) unit: Option<String>,
    pub(crate) state_class: Option<String>,
}

impl Sensor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_device_class(mut self, class: impl Into<String>) -> Self {
        self.device_class = Some(class.into());
        self
    }

    pub fn with_unit(mut self, unit: impl Into<String>) -> Self {
        self.unit = Some(unit.into());
        self
    }

    pub fn with_state_class(mut self, class: impl Into<String>) -> Self {
        self.state_class = Some(class.into());
        self
    }

    pub fn device_class(&self) -> Option<&str> {
        self.device_class.as_deref()
    }

    pub fn unit(&self) -> Option<&str> {
        self.unit.as_deref()
    }

    pub fn state_class(&self) -> Option<&str> {
        self.state_class.as_deref()
    }
}

/// A sensor whose state is one of a fixed list (`device_class: enum`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumSensor {
    pub(crate) options: Vec<String>,
}

impl EnumSensor {
    pub fn new(options: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            options: options.into_iter().map(Into::into).collect(),
        }
    }

    pub fn options(&self) -> &[String] {
        &self.options
    }
}

impl From<Light> for Kind {
    fn from(light: Light) -> Self {
        Self::Light(light)
    }
}

impl From<BinarySensor> for Kind {
    fn from(sensor: BinarySensor) -> Self {
        Self::BinarySensor(sensor)
    }
}

impl From<Sensor> for Kind {
    fn from(sensor: Sensor) -> Self {
        Self::Sensor(sensor)
    }
}

impl From<EnumSensor> for Kind {
    fn from(sensor: EnumSensor) -> Self {
        Self::EnumSensor(sensor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntityCategory {
    Config,
    Diagnostic,
}

impl EntityCategory {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Diagnostic => "diagnostic",
        }
    }
}

/// An entity's state: `Switch` is `ON` or `OFF`.
#[derive(Debug, Clone, PartialEq)]
pub enum State {
    Text(String),
    Number(f64),
    Switch(bool),
}

impl From<bool> for State {
    fn from(on: bool) -> Self {
        Self::Switch(on)
    }
}

impl From<f64> for State {
    fn from(number: f64) -> Self {
        Self::Number(number)
    }
}

impl From<&str> for State {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

impl From<String> for State {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    Online,
    Offline,
}

impl Availability {
    pub(crate) fn payload(self) -> &'static str {
        match self {
            Self::Online => ONLINE,
            Self::Offline => OFFLINE,
        }
    }
}

pub(crate) const ONLINE: &str = "online";
pub(crate) const OFFLINE: &str = "offline";
pub(crate) const ON: &str = "ON";
pub(crate) const OFF: &str = "OFF";
