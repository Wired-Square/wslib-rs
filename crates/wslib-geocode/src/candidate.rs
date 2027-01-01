use std::fmt;

use crate::InvalidInput;

/// The longest label a [`Candidate`] keeps.
pub const MAX_LABEL_BYTES: usize = 300;

/// A place a query may mean. Its `Debug` shows only the precision, as the
/// label and the coordinates can be somebody's address.
#[derive(Clone, PartialEq)]
pub struct Candidate {
    latitude: f64,
    longitude: f64,
    label: String,
    precision: Precision,
}

impl Candidate {
    /// A place in WGS 84 degrees. Control characters are taken out of `label`,
    /// and it is cut to [`MAX_LABEL_BYTES`].
    pub fn new(
        latitude: f64,
        longitude: f64,
        label: &str,
        precision: Precision,
    ) -> Result<Self, InvalidInput> {
        if !(-90.0..=90.0).contains(&latitude) || !(-180.0..=180.0).contains(&longitude) {
            return Err(InvalidInput::Coordinates);
        }
        let mut label: String = label.chars().filter(|c| !c.is_control()).collect();
        label.truncate(label.floor_char_boundary(MAX_LABEL_BYTES));
        Ok(Self {
            latitude,
            longitude,
            label,
            precision,
        })
    }

    /// Degrees north, from -90 to 90.
    pub fn latitude(&self) -> f64 {
        self.latitude
    }

    /// Degrees east, from -180 to 180.
    pub fn longitude(&self) -> f64 {
        self.longitude
    }

    /// The place as plain text, not HTML; empty when the service gave none.
    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn precision(&self) -> Precision {
        self.precision
    }
}

impl fmt::Debug for Candidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Candidate")
            .field("precision", &self.precision)
            .finish_non_exhaustive()
    }
}

/// The kind of place a [`Candidate`] is, and so how closely it is placed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Precision {
    /// A building or other single named place, not always a street address.
    House,
    Street,
    /// A named place of no particular size.
    Locality,
    District,
    City,
    County,
    State,
    Country,
    /// The service said nothing, or a kind this crate doesn't know.
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(latitude: f64, longitude: f64) -> Result<Candidate, InvalidInput> {
        Candidate::new(latitude, longitude, "", Precision::Unknown)
    }

    #[test]
    fn coordinates_are_finite_and_in_range() {
        assert!(at(90.0, -180.0).is_ok() && at(-90.0, 180.0).is_ok());
        for (latitude, longitude) in [
            (90.1, 0.0),
            (-90.1, 0.0),
            (0.0, 180.1),
            (0.0, -180.1),
            (f64::NAN, 0.0),
            (0.0, f64::NAN),
            (f64::INFINITY, 0.0),
            (0.0, f64::NEG_INFINITY),
        ] {
            assert!(at(latitude, longitude).is_err(), "{latitude}, {longitude}");
        }
    }

    #[test]
    fn a_label_loses_control_characters_and_is_cut_between_characters() {
        let label = |text: &str| {
            let candidate = Candidate::new(0.0, 0.0, text, Precision::City).unwrap();
            candidate.label().to_owned()
        };
        assert_eq!(
            label("Αγία\u{1b}[31m\r\n\0\u{85} Τριάδα"),
            "Αγία[31m Τριάδα"
        );
        assert_eq!(label(&"é".repeat(MAX_LABEL_BYTES)), "é".repeat(150));
        assert_eq!(label(&"€a".repeat(MAX_LABEL_BYTES)).len(), 300);
        assert_eq!(label(&format!("aa{}", "€".repeat(200))).len(), 299);
    }

    #[test]
    fn debug_shows_neither_label_nor_coordinates() {
        let candidate = Candidate::new(-32.05, 115.74, "Fremantle", Precision::City).unwrap();
        assert_eq!(
            format!("{candidate:?}"),
            "Candidate { precision: City, .. }"
        );
    }
}
