//! The old name of [`wslib_can_adapter`], which this re-exports.

pub use wslib_can_adapter::*;

macro_rules! renamed {
    ($($item:item)*) => {$(
        #[deprecated(
            since = "0.3.2",
            note = "use the wslib-can-adapter crate from the wired-square registry"
        )]
        $item
    )*};
}

// These shadow the glob, as a deprecated `pub use` gives no warning. The enums
// can't: an alias breaks `use CanBus::Slcan`.
renamed! {
    pub type BusConfig = wslib_can_adapter::BusConfig;

    pub type SerialPort = wslib_can_adapter::SerialPort;

    /// [`wslib_can_adapter::BUS_FORMS`].
    pub const BUS_FORMS: &[&str] = wslib_can_adapter::BUS_FORMS;

    /// [`wslib_can_adapter::name_the_bus`].
    pub fn name_the_bus(what: &str, forms: &[&str]) -> String {
        wslib_can_adapter::name_the_bus(what, forms)
    }

    /// [`wslib_can_adapter::refusal`].
    pub fn refusal(bus: &CanBus) -> Option<OpenError> {
        wslib_can_adapter::refusal(bus)
    }

    /// [`wslib_can_adapter::open`].
    #[cfg(feature = "task")]
    pub async fn open(
        bus: &CanBus,
        config: wslib_can_adapter::BusConfig,
        options: wslib_can::CanOptions,
    ) -> Result<wslib_can::CanTask, OpenError> {
        wslib_can_adapter::open(bus, config, options).await
    }
}
