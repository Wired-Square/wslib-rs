//! Which frame and signal a device's reference means.

use super::product::Product;
use super::{DeviceProtocol, NodeError, ProtocolError, SignalRef};
use crate::model::{Catalogue, Frame, Mux, Protocol, Signal};
use crate::parse::parse_id;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReferenceError {
    #[error("the device can't be found")]
    Node(#[source] NodeError),
    #[error("the protocol to look a reference up in isn't known")]
    Protocol(#[source] ProtocolError),
    #[error("a reference needs a frame and a signal")]
    Incomplete,
    #[error("the reference has a key this version doesn't know: '{0}'")]
    UnknownKey(String),
    #[error("there is no [frame.{protocol}.{frame}]")]
    NoFrame {
        protocol: DeviceProtocol,
        frame: String,
    },
    #[error(
        "frame '{0}' is both a standard and an extended one; spell it as the key of the one that is meant"
    )]
    EitherKind(String),
    #[error("frame '{0}' is in the file twice, spelt differently")]
    RepeatedFrame(String),
    #[error("frame '{0}' carries a tunnel, which a reference can't reach into yet")]
    Tunnel(String),
    #[error("frame '{0}' is a UDS message, which a reference can't name yet")]
    UdsFrame(String),
    #[error("frame '{frame}' names a node the file doesn't have: '{node}'")]
    FrameNode { frame: String, node: String },
    /// The node's own, or that of the node a frame names.
    #[error("the device address of node '{node}' can't be read: {address}")]
    NodeAddress { node: String, address: String },
    #[error(
        "frame '{frame}' names node '{node}' at device address {node_address}, but is read from {address}"
    )]
    AddressMismatch {
        frame: String,
        /// Where the frame is read from.
        address: u8,
        node: String,
        node_address: u8,
    },
    /// Another node's frame, which a reference or a command never reaches.
    #[error(
        "frame '{frame}' is read from device address {address}{}, and node '{node}' has {node_address}",
        owner.as_ref().map(|owner| format!(", node '{owner}'")).unwrap_or_default()
    )]
    OtherNode {
        frame: String,
        address: u8,
        /// The node the frame is of, where the file has it.
        owner: Option<String>,
        /// The node the reference is in.
        node: String,
        node_address: u8,
    },
    #[error("frame '{frame}' has no signal '{signal}'")]
    NoSignal { frame: String, signal: String },
    #[error("frame '{frame}' has more than one signal '{signal}'")]
    Repeated { frame: String, signal: String },
}

/// The signal a reference means, from [`Catalogue::resolve`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ResolvedSignal<'a> {
    pub frame: &'a Frame,
    /// One of the frame's own, or one it has from the frame it mirrors.
    pub signal: &'a Signal,
    /// The mux case it is in, outermost first, and empty where it is in none. A
    /// message holds the signal only when every selector has its case's value.
    pub mux_path: Vec<MuxSelection<'a>>,
    /// How often the frame is sent or to be read: its own interval, one it
    /// inherits, or its protocol's default. `None` where the file says none, or
    /// 0. A CAN value can be late for other reasons, as some devices send one
    /// only when asked, so silence doesn't prove the device stopped.
    pub interval_ms: Option<u64>,
}

/// One mux on the way to a signal, and the case the signal is in.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct MuxSelection<'a> {
    pub mux: &'a Mux,
    /// The key in [`Mux::cases`], whose values
    /// [`mux_case_values`](crate::mux_case_values) gives.
    pub case: &'a str,
}

/// The CAN frame that `reference` means, by key, of the frames that have its
/// number: each one's key, and whether it is extended.
pub(crate) fn pick_can_frame<'k>(
    reference: &str,
    same_number: &[(&'k str, bool)],
) -> Result<&'k str, ReferenceError> {
    let exact = same_number.iter().find(|(key, _)| *key == reference);
    let Some((_, extended)) = exact.or(same_number.first()) else {
        return Err(ReferenceError::NoFrame {
            protocol: DeviceProtocol::Can,
            frame: reference.to_string(),
        });
    };
    let is_same_kind = |(_, other): &&(&str, bool)| other == extended;
    let mut same_kind = same_number.iter().filter(is_same_kind);
    match (same_kind.next(), same_kind.next()) {
        _ if exact.is_none() && !same_number.iter().all(|f| is_same_kind(&f)) => {
            Err(ReferenceError::EitherKind(reference.to_string()))
        }
        (Some((key, _)), None) => Ok(key),
        _ => Err(ReferenceError::RepeatedFrame(reference.to_string())),
    }
}

impl Catalogue {
    /// The signal a reference in `node`'s device means, looked up in the frames
    /// of [`Self::device_protocol`]. A CAN frame is its number however it is
    /// spelt, and any signal of it can be meant, those in its mux cases and those
    /// it has from the frame it mirrors included. A Modbus frame of another node
    /// is refused.
    pub fn resolve(
        &self,
        node: &str,
        reference: &SignalRef,
    ) -> Result<ResolvedSignal<'_>, ReferenceError> {
        let product = self.product(node).map_err(ReferenceError::Node)?;
        product.resolve(reference)
    }
}

impl<'a> Product<'a> {
    pub fn resolve(self, reference: &SignalRef) -> Result<ResolvedSignal<'a>, ReferenceError> {
        if let Some(key) = reference.unknown_keys.first() {
            return Err(ReferenceError::UnknownKey(key.clone()));
        }
        self.signal(reference.frame.as_deref(), reference.signal.as_deref())
    }

    pub fn signal(
        self,
        frame: Option<&str>,
        signal: Option<&str>,
    ) -> Result<ResolvedSignal<'a>, ReferenceError> {
        let (Some(key), Some(name)) = (frame, signal) else {
            return Err(ReferenceError::Incomplete);
        };
        let frame = self.frame(key)?;
        let mut found = Vec::new();
        push_named(name, &frame.signals, frame.mux.as_ref(), &[], &mut found);
        let (frame_name, signal_name) = (key.to_string(), name.to_string());
        match found.len() {
            0 => Err(ReferenceError::NoSignal {
                frame: frame_name,
                signal: signal_name,
            }),
            1 => {
                let (signal, mux_path) = found.remove(0);
                Ok(ResolvedSignal {
                    frame,
                    signal,
                    mux_path,
                    interval_ms: frame.interval.filter(|ms| *ms > 0),
                })
            }
            _ => Err(ReferenceError::Repeated {
                frame: frame_name,
                signal: signal_name,
            }),
        }
    }

    /// The frame `key` means, which over Modbus is one read from this node's
    /// address.
    pub fn frame(self, key: &str) -> Result<&'a Frame, ReferenceError> {
        match self.protocol().map_err(ReferenceError::Protocol)? {
            DeviceProtocol::Can => self.can_frame(key),
            DeviceProtocol::Modbus => {
                // First, as no register is read from a file with such a node.
                let node_address = self.catalogue.node_address(self.node)?;
                let frame = self.catalogue.frame_by_key(Protocol::Modbus, key);
                let frame = frame.ok_or_else(|| ReferenceError::NoFrame {
                    protocol: DeviceProtocol::Modbus,
                    frame: key.to_string(),
                })?;
                self.owns(frame, node_address)?;
                Ok(frame)
            }
        }
    }

    /// Refuses a Modbus frame that isn't this node's, or that says two things of
    /// whose it is.
    fn owns(self, frame: &Frame, node_address: u8) -> Result<(), ReferenceError> {
        let catalogue = self.catalogue;
        let named = match &frame.modbus_named_node {
            None => None,
            Some(name) => {
                let node = catalogue
                    .node_def(name)
                    .ok_or_else(|| ReferenceError::FrameNode {
                        frame: frame.key.clone(),
                        node: name.clone(),
                    })?;
                Some((name, catalogue.node_address(node)?))
            }
        };
        let address = match (frame.modbus_device_address, named) {
            (Some(address), Some((node, node_address))) if address != node_address => {
                return Err(ReferenceError::AddressMismatch {
                    frame: frame.key.clone(),
                    address,
                    node: node.clone(),
                    node_address,
                });
            }
            (Some(address), _) | (None, Some((_, address))) => address,
            (None, None) => return Ok(()),
        };
        if address == node_address && named.is_none_or(|(name, _)| *name == self.node.name) {
            return Ok(());
        }
        Err(ReferenceError::OtherNode {
            frame: frame.key.clone(),
            address,
            owner: named
                .map(|(name, _)| name)
                .or(frame.modbus_node.as_ref())
                .cloned(),
            node: self.node.name.clone(),
            node_address,
        })
    }

    fn can_frame(self, key: &str) -> Result<&'a Frame, ReferenceError> {
        let catalogue = self.catalogue;
        let id = parse_id(key);
        let same_number: Vec<_> = catalogue
            .frames
            .iter()
            .filter(|f| f.protocol == Protocol::Can && Some(f.frame_id) == id)
            .map(|f| (f.key.as_str(), f.is_extended == Some(true)))
            .collect();
        if same_number.is_empty() && catalogue.frame_by_key(Protocol::Uds, key).is_some() {
            return Err(ReferenceError::UdsFrame(key.to_string()));
        }
        let picked = pick_can_frame(key, &same_number)?;
        let frame = catalogue.frame_by_key(Protocol::Can, picked);
        let frame = frame.expect("a frame picked from the catalogue's own");
        if catalogue.is_tunnelled(frame) {
            return Err(ReferenceError::Tunnel(key.to_string()));
        }
        Ok(frame)
    }
}

fn push_named<'a>(
    name: &str,
    signals: &'a [Signal],
    mux: Option<&'a Mux>,
    path: &[MuxSelection<'a>],
    found: &mut Vec<(&'a Signal, Vec<MuxSelection<'a>>)>,
) {
    let named = signals.iter().filter(|s| s.name.as_deref() == Some(name));
    found.extend(named.map(|signal| (signal, path.to_vec())));
    for (mux, (case, inside)) in mux
        .into_iter()
        .flat_map(|m| m.cases.iter().map(move |c| (m, c)))
    {
        let path = [path, &[MuxSelection { mux, case }]].concat();
        push_named(name, &inside.signals, inside.mux.as_deref(), &path, found);
    }
}
