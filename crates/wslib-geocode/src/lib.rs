//! Free-text addresses to coordinates behind one trait, [`Geocoder`], so an
//! app picks its backend at run time. [`Nominatim`] is the first.
//!
//! ```no_run
//! # async fn run() -> Result<(), wslib_geocode::Error> {
//! use wslib_geocode::{Geocoder, Nominatim, Query};
//!
//! let geocoder: Box<dyn Geocoder> = Box::new(Nominatim::builder("my-app", "1.2.3").build()?);
//! let query = Query::new("Fremantle")?.with_country("AU")?;
//! for candidate in geocoder.geocode(&query).await? {
//!     println!("{}: {}, {}", candidate.label(), candidate.latitude(), candidate.longitude());
//! }
//! println!("{}", geocoder.attribution().text);
//! # Ok(())
//! # }
//! ```
//!
//! The public Nominatim service has a
//! [usage policy](https://operations.osmfoundation.org/policies/nominatim/)
//! the app must meet; the README lists what this crate leaves to the app.
//!
//! The `testing` feature adds `testing::FakeGeocoder`.

mod candidate;
mod error;
mod nominatim;
mod query;
#[cfg(feature = "testing")]
pub mod testing;
mod turns;

use std::pin::Pin;

pub use candidate::{Candidate, MAX_LABEL_BYTES, Precision};
pub use error::{BadReply, Cause, Error, InvalidInput};
pub use nominatim::{Nominatim, NominatimBuilder};
pub use query::{MAX_LIMIT, MAX_TEXT_BYTES, Query};

/// A lookup in progress; dropping it cancels the lookup.
pub type Lookup<'a> = Pin<Box<dyn Future<Output = Result<Vec<Candidate>, Error>> + Send + 'a>>;

/// A service that turns an address into coordinates.
pub trait Geocoder: Send + Sync {
    /// The credit to show wherever this backend's results are.
    fn attribution(&self) -> Attribution;

    /// The places `query` may mean, best first; empty when there are none.
    fn geocode<'a>(&'a self, query: &'a Query) -> Lookup<'a>;
}

/// A credit, and the page it links to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attribution {
    pub text: &'static str,
    pub link: &'static str,
}
