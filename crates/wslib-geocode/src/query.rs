use std::fmt;

use crate::InvalidInput;

/// The most candidates a [`Query`] may ask for, which is Nominatim's own maximum.
pub const MAX_LIMIT: u8 = 40;
/// The longest text a [`Query`] takes.
pub const MAX_TEXT_BYTES: usize = 1000;

/// What to look up. Its `Debug` leaves the text out.
#[derive(Clone, PartialEq, Eq)]
pub struct Query {
    text: String,
    language: Option<String>,
    country: Option<String>,
    limit: u8,
}

impl Query {
    /// A query for free text, asking for up to 5 candidates.
    pub fn new(text: &str) -> Result<Self, InvalidInput> {
        let text = text.trim();
        if text.is_empty() {
            return Err(InvalidInput::BlankText);
        }
        if text.len() > MAX_TEXT_BYTES {
            return Err(InvalidInput::LongText);
        }
        Ok(Self {
            text: text.to_owned(),
            language: None,
            country: None,
            limit: 5,
        })
    }

    /// Asks for labels in `language`, one BCP 47 tag such as `en-AU`.
    pub fn with_language(mut self, language: &str) -> Result<Self, InvalidInput> {
        let subtag = |part: &str| {
            (1..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_alphanumeric())
        };
        if !language.split('-').all(subtag) {
            return Err(InvalidInput::Language);
        }
        self.language = Some(language.to_owned());
        Ok(self)
    }

    /// Keeps to `country`, an ISO 3166-1 alpha-2 code in either case.
    ///
    /// This is a hard filter, not a preference: a place outside the country is
    /// never returned, however well it matches.
    pub fn with_country(mut self, country: &str) -> Result<Self, InvalidInput> {
        if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(InvalidInput::Country);
        }
        self.country = Some(country.to_ascii_uppercase());
        Ok(self)
    }

    /// Asks for at most `limit` candidates, from 1 to [`MAX_LIMIT`].
    pub fn with_limit(mut self, limit: u8) -> Result<Self, InvalidInput> {
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(InvalidInput::Limit);
        }
        self.limit = limit;
        Ok(self)
    }

    /// The text, trimmed.
    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn language(&self) -> Option<&str> {
        self.language.as_deref()
    }

    /// The country, in capitals.
    pub fn country(&self) -> Option<&str> {
        self.country.as_deref()
    }

    pub fn limit(&self) -> u8 {
        self.limit
    }
}

impl fmt::Debug for Query {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Query")
            .field("language", &self.language)
            .field("country", &self.country)
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query() -> Query {
        Query::new("  Fremantle ").unwrap()
    }

    #[test]
    fn text_is_trimmed_and_neither_blank_nor_overlong() {
        assert_eq!(query().text(), "Fremantle");
        for blank in ["", " \t\n", "\u{3000}"] {
            assert!(matches!(Query::new(blank), Err(InvalidInput::BlankText)));
        }
        assert!(Query::new(&"a".repeat(MAX_TEXT_BYTES)).is_ok());
        assert!(matches!(
            Query::new(&"a".repeat(MAX_TEXT_BYTES + 1)),
            Err(InvalidInput::LongText)
        ));
    }

    #[test]
    fn a_language_is_one_tag() {
        for good in ["en", "en-AU", "zh-Hant-TW"] {
            assert_eq!(query().with_language(good).unwrap().language(), Some(good));
        }
        for bad in ["", "en,de", "en-", "en AU", "en;q=1", "englishes"] {
            assert!(query().with_language(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_country_is_two_letters_kept_in_capitals() {
        assert_eq!(query().with_country("au").unwrap().country(), Some("AU"));
        for bad in ["", "a", "AUS", "a1", "au,nz", "é"] {
            assert!(query().with_country(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_limit_is_from_one_to_the_maximum() {
        assert_eq!(query().limit(), 5);
        assert!(query().with_limit(1).is_ok() && query().with_limit(MAX_LIMIT).is_ok());
        assert!(query().with_limit(0).is_err() && query().with_limit(MAX_LIMIT + 1).is_err());
    }

    #[test]
    fn debug_leaves_the_text_out() {
        assert!(!format!("{:?}", query()).contains("Fremantle"));
    }
}
