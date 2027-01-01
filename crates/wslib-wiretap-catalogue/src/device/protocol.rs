//! What a device is reached over, which says where its references are looked up.

use std::fmt;

use serde::{Deserialize, Serialize};
use toml::{Table, Value};

use super::NodeError;
use super::product::Product;
use crate::model::{Catalogue, Protocol};
use crate::parse::{as_str, file_device_address, get, given_address, named_node};

/// A protocol a device can use, spelt as its `[frame.<protocol>]` section is.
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
    #[error("the device can't be found")]
    Node(#[source] NodeError),
    #[error("the protocol '{0}' is not one a device can use")]
    Unknown(String),
    #[error("the frames are of more than one protocol, so the device must name the one it uses")]
    Undecided,
    #[error("the file has no frames, and the device names no protocol")]
    NoFrames,
}

/// The protocol in use: `given`, the file's `protocol`, or where that is absent
/// the only one of `sections`, from [`frame_sections`].
pub(crate) fn protocol_in_use(
    given: Option<&str>,
    sections: &[&str],
) -> Result<DeviceProtocol, ProtocolError> {
    let name = match (given, sections) {
        (Some(name), _) => name,
        (None, [only]) => only,
        (None, []) => return Err(ProtocolError::NoFrames),
        (None, _) => return Err(ProtocolError::Undecided),
    };
    DeviceProtocol::parse(name).ok_or_else(|| ProtocolError::Unknown(name.to_string()))
}

/// The frames of a `[frame.<protocol>]`. `config` is its settings and no frame.
pub(crate) fn raw_frames(
    root: &Value,
    protocol: Protocol,
) -> impl Iterator<Item = (&String, &Value)> {
    let section = get(root, "frame").and_then(|f| get(f, protocol.as_str()));
    let frames = section.and_then(Value::as_table).into_iter();
    frames
        .flat_map(Table::iter)
        .filter(|(key, _)| *key != "config")
}

/// The sections of `[frame]` with a frame of `node`'s own, or where it has none
/// anywhere, all that hold a frame. A node with no address of its own may be on
/// another protocol, so a register that names no node doesn't count as its. Where
/// an address can't be read the register may be its, so counts.
pub(crate) fn frame_sections(root: &Value, node: &str) -> Vec<&'static str> {
    let of_file = file_device_address(root);
    let node_address = get(root, "node")
        .and_then(|nodes| get(nodes, node))
        .map_or(Ok(None), |table| given_address(table, "device_address"));
    let is_own = |protocol, frame: &Value| match protocol {
        Protocol::Modbus => match (named_node(frame), node_address) {
            (Some(named), _) => named == node,
            (None, Ok(None)) => false,
            (None, Ok(Some(address))) => given_address(frame, "node_address")
                .and_then(|own| own.map_or(of_file, Ok))
                .map_or(true, |at| at == address),
            (None, Err(_)) => true,
        },
        Protocol::Uds => as_str(frame, "node") == Some(node),
        Protocol::Can | Protocol::Serial => as_str(frame, "transmitter") == Some(node),
    };
    let holding = |counts: &dyn Fn(Protocol, &Value) -> bool| {
        [
            Protocol::Can,
            Protocol::Serial,
            Protocol::Modbus,
            Protocol::Uds,
        ]
        .into_iter()
        .filter(|protocol| raw_frames(root, *protocol).any(|(_, frame)| counts(*protocol, frame)))
        .map(Protocol::as_str)
        .collect::<Vec<_>>()
    };
    let own = holding(&is_own);
    match own.is_empty() {
        true => holding(&|_, _| true),
        false => own,
    }
}

impl Catalogue {
    /// The protocol `node`'s device uses: the one it names, or the only one the
    /// node has frames of, or where it has none, the only one the file has. It
    /// is never taken from `[meta]`'s `default_frame`.
    pub fn device_protocol(&self, node: &str) -> Result<DeviceProtocol, ProtocolError> {
        self.product(node).map_err(ProtocolError::Node)?.protocol()
    }
}

impl Product<'_> {
    pub fn protocol(self) -> Result<DeviceProtocol, ProtocolError> {
        self.device
            .protocol_in_use
            .ok_or_else(|| match &self.device.unknown_protocol {
                Some(unknown) => ProtocolError::Unknown(unknown.clone()),
                None if self.catalogue.frames.is_empty() => ProtocolError::NoFrames,
                None => ProtocolError::Undecided,
            })
    }
}
