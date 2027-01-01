//! Which of a catalogue's nodes a question is about.

use super::{Device, ReferenceError};
use crate::model::{Catalogue, NodeDef};

/// Why a node has no device to ask about.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NodeError {
    #[error("there is no [node.{0}]")]
    NoNode(String),
    #[error("node '{0}' has no device")]
    NoDevice(String),
}

/// A node that is a product, in its catalogue.
#[derive(Debug, Clone, Copy)]
pub(super) struct Product<'a> {
    pub catalogue: &'a Catalogue,
    pub node: &'a NodeDef,
    pub device: &'a Device,
}

impl Catalogue {
    pub(super) fn node_def(&self, name: &str) -> Option<&NodeDef> {
        self.nodes.iter().find(|node| node.name == name)
    }

    /// The Modbus address of `node`: its own, else the file's.
    pub(super) fn node_address(&self, node: &NodeDef) -> Result<u8, ReferenceError> {
        if let Some(address) = &node.unreadable_address {
            return Err(ReferenceError::NodeAddress {
                node: node.name.clone(),
                address: address.clone(),
            });
        }
        let of_file = || self.modbus.as_ref()?.device_address;
        Ok(node.device_address.or_else(of_file).unwrap_or(1))
    }

    pub(super) fn product(&self, node: &str) -> Result<Product<'_>, NodeError> {
        let found = self.node_def(node);
        let node = found.ok_or_else(|| NodeError::NoNode(node.to_string()))?;
        let device = node.device.as_ref();
        Ok(Product {
            catalogue: self,
            node,
            device: device.ok_or_else(|| NodeError::NoDevice(node.name.clone()))?,
        })
    }

    pub(super) fn products(&self) -> impl Iterator<Item = Product<'_>> {
        self.nodes.iter().filter_map(|node| {
            Some(Product {
                catalogue: self,
                node,
                device: node.device.as_ref()?,
            })
        })
    }
}

impl Product<'_> {
    /// Where the file has it, as a finding's path starts.
    pub fn path(self) -> String {
        device_path(&self.node.name)
    }
}

pub(super) fn device_path(node: &str) -> String {
    format!("node.{node}.device")
}
