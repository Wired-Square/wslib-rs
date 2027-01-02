//! The old name of [`wslib_ble_pairing`], which this re-exports.

pub use wslib_ble_pairing::*;

// These shadow the glob, as a deprecated `pub use` gives no warning.

#[deprecated(
    since = "0.1.1",
    note = "use the wslib-ble-pairing crate from the wired-square registry"
)]
pub type Address = wslib_ble_pairing::Address;

#[deprecated(
    since = "0.1.1",
    note = "use the wslib-ble-pairing crate from the wired-square registry"
)]
pub type Pairing = wslib_ble_pairing::Pairing;

/// [`wslib_ble_pairing::forget`].
#[deprecated(
    since = "0.1.1",
    note = "use the wslib-ble-pairing crate from the wired-square registry"
)]
pub async fn forget(
    adapter: &str,
    address: &wslib_ble_pairing::Address,
) -> Result<Forgotten, ForgetError> {
    wslib_ble_pairing::forget(adapter, address).await
}
