//! What a device is reached over, which says where its references are looked up.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::model::{Catalogue, Protocol};

/// A protocol `[device]` can use, spelt as its `[frame.<protocol>]` section is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum DeviceProtocol {
    Modbus,
    Can,
}

impl DeviceProtocol {
    pub fn as_str(self) -> &'static str {
        self.frames().as_str()
    }

    pub fn parse(name: &str) -> Option<Self> {
        [Self::Modbus, Self::Can]
            .into_iter()
            .find(|protocol| protocol.as_str() == name)
    }

    /// The protocol of the frames it uses.
    pub(crate) fn frames(self) -> Protocol {
        match self {
            Self::Modbus => Protocol::Modbus,
            Self::Can => Protocol::Can,
        }
    }
}

impl fmt::Display for DeviceProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why no protocol can be told, so that no reference means anything.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProtocolError {
    #[error("the protocol '{0}' is not one [device] can use")]
    Unknown(String),
    #[error("the file has frames of more than one protocol, so [device] must name the one it uses")]
    Undecided,
    #[error("the file has no frames, and [device] names no protocol")]
    NoFrames,
    #[error("the file has no [device]")]
    NoDevice,
}

/// The protocol in use: `given`, the file's `protocol`, or where that is absent
/// the only one of `sections`, the `[frame.<protocol>]` that hold a frame.
pub(crate) fn protocol_in_use<'a>(
    given: Option<&str>,
    sections: impl IntoIterator<Item = &'a str>,
) -> Result<DeviceProtocol, ProtocolError> {
    let known = |name: &str| {
        DeviceProtocol::parse(name).ok_or_else(|| ProtocolError::Unknown(name.to_string()))
    };
    if let Some(given) = given {
        return known(given);
    }
    let mut sections = sections.into_iter();
    match (sections.next(), sections.next()) {
        (None, _) => Err(ProtocolError::NoFrames),
        (Some(only), None) => known(only),
        _ => Err(ProtocolError::Undecided),
    }
}

/// The sections of `[frame]` that [`protocol_in_use`] counts, by what gives the
/// keys of one. `config` is a section's settings and no frame.
pub(crate) fn frame_sections<K: AsRef<str>>(
    keys: impl Fn(&str) -> Vec<K>,
) -> impl Iterator<Item = &'static str> {
    let all = [
        Protocol::Can,
        Protocol::Serial,
        Protocol::Modbus,
        Protocol::Uds,
    ];
    all.map(Protocol::as_str)
        .into_iter()
        .filter(move |section| keys(section).iter().any(|key| key.as_ref() != "config"))
}

impl Catalogue {
    /// The protocol `[device]` uses: the one it names, or the only one the file
    /// has frames of. It is never taken from `[meta]`'s `default_frame`.
    pub fn device_protocol(&self) -> Result<DeviceProtocol, ProtocolError> {
        let device = self.device.as_ref().ok_or(ProtocolError::NoDevice)?;
        device
            .protocol_in_use
            .ok_or_else(|| match &device.unknown_protocol {
                Some(unknown) => ProtocolError::Unknown(unknown.clone()),
                None if self.frames.is_empty() => ProtocolError::NoFrames,
                None => ProtocolError::Undecided,
            })
    }
}
