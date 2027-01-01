//! `[meta] format`: whether this version knows the rules a file was written to.

use serde::{Deserialize, Serialize};
use toml_edit::Item;

/// The newest `[meta] format` this version reads. It goes up only when an older
/// reader would get something wrong, not for every new key.
pub const NEWEST_FORMAT: u32 = 1;

/// Why a catalogue's `[meta] format` is not one this version knows. What is
/// decoded from such a file may be wrong, and it is never edited or commanded from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "camelCase")]
#[non_exhaustive]
pub enum UnsupportedFormat {
    #[error("the catalogue's [meta] format is {format}, and the newest supported is {newest}")]
    TooNew { format: u32, newest: u32 },
    #[error("the catalogue's [meta] format is not a valid format number, such as 1")]
    Unreadable,
}

impl UnsupportedFormat {
    pub(crate) fn check(meta: Option<&toml::Value>) -> Result<(), Self> {
        let format = meta.and_then(|m| m.get("format"));
        format.map_or(Ok(()), |f| judge(f.as_integer()))
    }

    pub(crate) fn check_document(root: &toml_edit::Table) -> Result<(), Self> {
        let meta = root.get("meta").and_then(Item::as_table_like);
        let format = meta.and_then(|m| m.get("format"));
        format.map_or(Ok(()), |f| judge(f.as_integer()))
    }
}

fn judge(format: Option<i64>) -> Result<(), UnsupportedFormat> {
    match format.and_then(|f| u32::try_from(f).ok()) {
        None | Some(0) => Err(UnsupportedFormat::Unreadable),
        Some(format) if format > NEWEST_FORMAT => Err(UnsupportedFormat::TooNew {
            format,
            newest: NEWEST_FORMAT,
        }),
        Some(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests;
