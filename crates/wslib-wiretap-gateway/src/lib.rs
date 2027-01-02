//! The old name of [`wslib_wiretap_gateway_api`], which this re-exports.

pub use wslib_wiretap_gateway_api::*;

macro_rules! renamed {
    ($($item:item)*) => {$(
        #[deprecated(
            since = "0.3.1",
            note = "use the wslib-wiretap-gateway-api crate from the wired-square registry"
        )]
        $item
    )*};
}

// One struct from each module shadows the glob, as a deprecated `pub use` gives
// no warning.
renamed! {
    pub type DatabaseActivityResult = wslib_wiretap_gateway_api::DatabaseActivityResult;
    pub type DaemonList = wslib_wiretap_gateway_api::DaemonList;
    pub type InventoryResponse = wslib_wiretap_gateway_api::InventoryResponse;
    pub type Event = wslib_wiretap_gateway_api::Event;
    pub type FrameFilter = wslib_wiretap_gateway_api::FrameFilter;
    pub type QueryStats = wslib_wiretap_gateway_api::QueryStats;
    pub type Health = wslib_wiretap_gateway_api::Health;
    pub type RowWindow = wslib_wiretap_gateway_api::RowWindow;
}

/// [`wslib_wiretap_gateway_api::client`].
#[cfg(feature = "client")]
pub mod client {
    pub use wslib_wiretap_gateway_api::client::*;

    renamed! {
        pub type GatewayClient = wslib_wiretap_gateway_api::client::GatewayClient;
        pub type Db<'a> = wslib_wiretap_gateway_api::client::Db<'a>;
        pub type FrameCursor = wslib_wiretap_gateway_api::client::FrameCursor;
    }
}
