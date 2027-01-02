//! The old name of [`wslib_appliance_proxied`], which this re-exports.

pub use wslib_appliance_proxied::*;

macro_rules! deprecated {
    ($($item:item)*) => {$(
        #[deprecated(
            since = "0.5.1",
            note = "use the wslib-appliance-proxied crate from the wired-square registry"
        )]
        $item
    )*};
}

// These shadow the glob, as a deprecated `pub use` gives no warning.
deprecated! {
    pub type Server = wslib_appliance_proxied::Server;
    #[cfg(unix)]
    pub type AppSocket = wslib_appliance_proxied::AppSocket;
    pub type Ingress = wslib_appliance_proxied::Ingress;
    pub type ApplianceState = wslib_appliance_proxied::ApplianceState;
    pub type Mount = wslib_appliance_proxied::Mount;
    pub type Logs = wslib_appliance_proxied::Logs;

    pub const INGRESS_SOURCE: &str = wslib_appliance_proxied::INGRESS_SOURCE;

    /// [`wslib_appliance_proxied::logs`].
    pub fn logs(crates: &[&str]) -> wslib_appliance_proxied::Logs {
        wslib_appliance_proxied::logs(crates)
    }
}

#[doc(hidden)]
pub use wslib_appliance_proxied::audit as __proxied_audit;

/// [`wslib_appliance_proxied::audit!`].
#[deprecated(
    since = "0.5.1",
    note = "use the wslib-appliance-proxied crate from the wired-square registry"
)]
#[macro_export]
macro_rules! audit {
    ($($args:tt)*) => { $crate::__proxied_audit!($($args)*) };
}

/// [`wslib_appliance_proxied::testing`].
#[cfg(feature = "testing")]
pub mod testing {
    pub use wslib_appliance_proxied::testing::*;

    deprecated! {
        pub type Harness = wslib_appliance_proxied::testing::Harness;
        pub type HarnessBuilder = wslib_appliance_proxied::testing::HarnessBuilder;
        pub type Req = wslib_appliance_proxied::testing::Req;
    }
}
