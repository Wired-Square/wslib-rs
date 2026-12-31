//! Which model a device is, from the value its identify signal gave.

use super::signal::{holds_number, is_text};
use super::{IdentifyValue, ReferenceError};
use crate::model::{Catalogue, Signal, SignalFormat};

/// A device whose model is known. Only [`Catalogue::identify`] makes one, and
/// commands are planned from nothing else. It is only as good as the connection
/// it was identified on, so identify again after each connect, and on CAN after
/// the device goes quiet: a bus stays up while a device on it is swapped.
#[derive(Debug, Clone, PartialEq)]
pub struct IdentifiedDevice {
    catalogue: Catalogue,
    model: String,
}

impl IdentifiedDevice {
    /// The `[device.model.<name>]` it matched.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// The catalogue it was identified with, whose commands it plans.
    pub fn catalogue(&self) -> &Catalogue {
        &self.catalogue
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdentifyError {
    #[error("the catalogue doesn't say how to identify the device")]
    NotDeclared,
    #[error("the identify signal can't be found")]
    Reference(#[source] ReferenceError),
    #[error("no model's identify value matches the device")]
    NoMatch,
    #[error("more than one model's identify value matches the device: {}", .0.join(", "))]
    Ambiguous(Vec<String>),
    #[error("more than one value of the identify signal is named '{0}'")]
    AmbiguousLabel(String),
}

fn unpadded(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || c == '\0')
}

fn label(signal: &Signal, value: i64) -> Option<&str> {
    signal.enum_map.as_ref()?.get(&value).map(String::as_str)
}

/// The name `value` gives, where the signal has it on two numbers.
pub(super) fn ambiguous<'a>(signal: &Signal, value: &'a IdentifyValue) -> Option<&'a str> {
    let IdentifyValue::Text(name) = value else {
        return None;
    };
    let labels = signal.enum_map.iter().flat_map(|labels| labels.values());
    (labels.filter(|label| *label == name).count() > 1).then_some(name)
}

/// Whether two identify values are one: whole numbers exactly, an enum's by
/// name, text without its padding. Padding alone matches nothing. With no
/// signal a number and a name are two.
pub(super) fn matches(signal: Option<&Signal>, a: &IdentifyValue, b: &IdentifyValue) -> bool {
    use IdentifyValue::{Number, Text};
    match (a, b) {
        (Number(a), Number(b)) => a == b,
        (Text(a), Text(b)) => !unpadded(a).is_empty() && unpadded(a) == unpadded(b),
        (Number(number), Text(name)) | (Text(name), Number(number)) => {
            signal.and_then(|signal| label(signal, *number)) == Some(name)
        }
    }
}

/// Whether the identify signal could ever read `value`.
pub(super) fn fits(signal: &Signal, value: &IdentifyValue) -> bool {
    match value {
        IdentifyValue::Number(number) if signal.format == Some(SignalFormat::Enum) => {
            label(signal, *number).is_some()
        }
        IdentifyValue::Number(number) => holds_number(signal, *number),
        IdentifyValue::Text(text) => match &signal.enum_map {
            Some(labels) => labels.values().any(|label| label == text),
            None => is_text(signal) && !unpadded(text).is_empty(),
        },
    }
}

impl Catalogue {
    /// The model whose identify value is `read`, the value just read from the
    /// device's identify signal: scaled, an enum as its number or its name.
    /// A signal in a mux case is read only from a message that holds the case.
    pub fn identify(&self, read: &IdentifyValue) -> Result<IdentifiedDevice, IdentifyError> {
        let device = self.device.as_ref().ok_or(IdentifyError::NotDeclared)?;
        let reference = device.identify.as_ref().ok_or(IdentifyError::NotDeclared)?;
        let found = self.resolve(reference).map_err(IdentifyError::Reference)?;
        let signal = found.signal;
        let mut models = Vec::new();
        for (name, model) in &device.models {
            let value = model.identify.as_ref();
            if let Some(value) = value.filter(|value| matches(Some(signal), value, read)) {
                if let Some(label) = ambiguous(signal, value).or_else(|| ambiguous(signal, read)) {
                    return Err(IdentifyError::AmbiguousLabel(label.to_string()));
                }
                models.push(name.clone());
            }
        }
        match models.len() {
            0 => Err(IdentifyError::NoMatch),
            1 => Ok(IdentifiedDevice {
                catalogue: self.clone(),
                model: models.remove(0),
            }),
            _ => Err(IdentifyError::Ambiguous(models)),
        }
    }
}
