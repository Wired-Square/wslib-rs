//! Home Assistant MQTT discovery: describe a [`Device`] and its entities, publish their
//! discovery, availability and state through a [`Session`], and receive the commands Home
//! Assistant sends.
//!
//! ```no_run
//! use wslib_homeassistant_mqtt::{
//!     Availability, BinarySensor, Bridge, Device, Endpoint, Entity, Event, Id, Light, Session,
//! };
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let id = |id: &str| Id::new(id).expect("an id");
//! let bridge = Bridge::new(id("pump_house")).manufacturer("Example Maker");
//! let shed = Device::new(id("shed"), "Shed")
//!     .entity(Entity::new(id("lamp"), "Lamp", Light))
//!     .entity(Entity::new(id("door"), "Door", BinarySensor::new().with_device_class("door")));
//! let mut session = Session::builder(bridge, "pump-house", Endpoint::new("broker.lan", 1883)).build();
//! loop {
//!     match session.next().await {
//!         Event::Connected => {
//!             session.publish_discovery(&shed)?;
//!             session.publish_bridge_availability(Availability::Online)?;
//!             session.publish_device_availability(shed.id(), Availability::Online)?;
//!             session.publish_state(shed.id(), &id("lamp"), false)?;
//!             session.publish_state(shed.id(), &id("door"), true)?;
//!         }
//!         Event::Command(command) => {
//!             if let Some(on) = command.switch() {
//!                 // Switch the lamp, then publish the state it is in.
//!                 session.publish_state(&command.device, &command.entity, on)?;
//!             }
//!         }
//!         _ => {}
//!     }
//! }
//! # }
//! ```

mod bridge;
mod endpoint;
mod error;
mod id;
mod model;
mod session;
#[cfg(feature = "supervisor")]
mod supervisor;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
#[cfg(test)]
mod tests;

pub use bridge::{Bridge, Layout, Topics};
pub use endpoint::{Endpoint, Resolve};
pub use error::{ConnectError, ConnectErrorKind, ConnectRefusal, PublishError, PublishErrorKind};
pub use id::{Id, IdError};
pub use model::{
    Availability, BinarySensor, Component, Device, Entity, EntityCategory, EnumSensor, Kind, Light,
    Sensor, State,
};
pub use session::{Command, Event, Session, SessionBuilder};
#[cfg(feature = "supervisor")]
pub use supervisor::{Supervisor, SupervisorError, SupervisorErrorKind};
pub use wslib_backoff::Backoff;
pub use wslib_secret::Secret;
