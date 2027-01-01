//! Moves a node to another Modbus address with the registers read from it, so
//! that neither is left at the other's.

use toml::{Table, Value};
use toml_edit::DocumentMut;

use super::sources::plain_table;
use super::typed::{uint, write_field};
use super::{edit_table, item_at_mut};
use crate::device::{DeviceProtocol, frame_sections, protocol_in_use, raw_frames};
use crate::model::Protocol;
use crate::parse::{as_str, file_device_address, get, given_address, named_node, spelt};

/// `node` is one the file has.
pub(super) fn set_node_address(
    doc: &mut DocumentMut,
    node: &str,
    address: Option<u8>,
) -> Result<(), String> {
    let root = plain_table(doc.as_table());
    let nodes = get(&root, "node").and_then(Value::as_table);
    let Some(table) = nodes.and_then(|nodes| nodes.get(node)?.as_table()) else {
        return Err(format!("'node.{node}' is not a table"));
    };
    let registers = match address {
        Some(address) if table.get("device_address") != Some(&i64::from(address).into()) => {
            registers_to_move(&root, node, address)?
        }
        _ => Vec::new(),
    };
    write_address(doc, ["node", node], "device_address", address);
    for register in registers {
        write_address(doc, ["frame", "modbus", register], "node_address", address);
    }
    Ok(())
}

fn write_address<const N: usize>(
    doc: &mut DocumentMut,
    path: [&str; N],
    key: &str,
    address: Option<u8>,
) {
    let table = item_at_mut(doc, &path.map(str::to_string)).expect("a table read above");
    edit_table(table, |table| write_field(table, key, uint(address)));
}

fn registers_to_move<'a>(root: &'a Value, node: &str, address: u8) -> Result<Vec<&'a str>, String> {
    let of_file = file_device_address(root);
    let nodes = get(root, "node").and_then(Value::as_table);
    let others: Vec<(&String, u8)> = nodes
        .into_iter()
        .flat_map(Table::iter)
        .filter(|(other, _)| *other != node)
        .filter_map(|(other, table)| {
            let own = given_address(table, "device_address").ok()?;
            let files = || of_file.ok().filter(|_| has_the_files(root, other, table));
            Some((other, own.or_else(files)?))
        })
        .collect();
    let other_at = |at: u8| others.iter().find(|(_, address)| *address == at);
    if let Some((other, _)) = other_at(address) {
        return Err(format!(
            "node '{other}' already has device address {address}"
        ));
    }
    let table = nodes.and_then(|nodes| nodes.get(node));
    let Ok(was) = table.map_or(Ok(None), |table| given_address(table, "device_address")) else {
        // None is known to be read from it, so each stays at the address it gives.
        return Ok(Vec::new());
    };
    let unread = |what: &str, given: &Value| {
        let given = spelt(given);
        format!("{what} can't be read: {given}; correct it first")
    };
    let of_file = of_file.map_err(|given| unread("[meta.modbus] device_address", given))?;
    let mut registers = Vec::new();
    for (register, frame) in raw_frames(root, Protocol::Modbus).filter(|(_, f)| f.is_table()) {
        let own = given_address(frame, "node_address").map_err(|given| {
            unread(&format!("the node_address of register '{register}'"), given)
        })?;
        let at = own.unwrap_or(of_file);
        match named_node(frame) {
            Some(named) if named == node => {
                let had = was.unwrap_or(of_file);
                if at != had && at != address {
                    return Err(format!(
                        "register '{register}' names node '{node}', whose device address is {had}, but is read from {at}; correct one of them first"
                    ));
                }
            }
            None if was == Some(at) => {
                if let Some((other, _)) = other_at(at) {
                    return Err(format!(
                        "register '{register}' is read from device address {at}, which nodes '{node}' and '{other}' both have; set its node first"
                    ));
                }
            }
            _ => continue,
        }
        registers.push(register.as_str());
    }
    Ok(registers)
}

/// Whether a node without an address of its own is on Modbus, so that the file's
/// is its own. Any other node may be a CAN or serial peer.
fn has_the_files(root: &Value, node: &str, table: &Value) -> bool {
    let is_named = raw_frames(root, Protocol::Modbus).any(|(_, f)| named_node(f) == Some(node));
    is_named
        || get(table, "device").is_some_and(|device| {
            let given = as_str(device, "protocol");
            protocol_in_use(given, &frame_sections(root, node)) == Ok(DeviceProtocol::Modbus)
        })
}

#[cfg(test)]
mod tests;
