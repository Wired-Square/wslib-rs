//! Reads `[device]` leniently: a part that can't be read is a finding and is
//! left out, and an array keeps its length so an index means the same in both.

use toml::{Table, Value};

use super::validate::finding;
use super::*;
use crate::model::ValidationError;
use crate::parse::get;

pub(crate) fn read_device(root: &Value, findings: &mut Vec<ValidationError>) -> Option<Device> {
    let value = get(root, "device")?;
    let Some(device) = value.as_table() else {
        findings.push(finding("device", "Must be a table"));
        return None;
    };
    let frame = get(root, "frame");
    let sections = frame_sections(|section| {
        let frames = frame.and_then(|f| get(f, section)?.as_table());
        frames.into_iter().flat_map(Table::keys).collect()
    });
    let given = device
        .get("protocol")
        .map(|v| v.as_str().unwrap_or(v.type_str()).to_string());
    let in_use = protocol_in_use(given.as_deref(), sections);
    if let Err(error @ (ProtocolError::Unknown(_) | ProtocolError::Undecided)) = &in_use {
        findings.push(finding("device.protocol", error.to_string()));
    }
    let mut device = Reader { findings }.device(device);
    device.protocol = given.as_deref().and_then(DeviceProtocol::parse);
    match in_use {
        Ok(protocol) => device.protocol_in_use = Some(protocol),
        Err(ProtocolError::Unknown(protocol)) => device.unknown_protocol = Some(protocol),
        Err(_) => {}
    }
    Some(device)
}

struct Reader<'f> {
    findings: &'f mut Vec<ValidationError>,
}

impl Reader<'_> {
    fn device(&mut self, device: &Table) -> Device {
        let path = "device";
        Device {
            kind: self.text(device, path, "kind"),
            make: self.text(device, path, "make"),
            modbus: self.table(device, path, "modbus").map(|t| DeviceModbus {
                port: self.at(t, "device.modbus", "port", "1 to 65535", |v| {
                    whole(v).filter(|port| *port > 0)
                }),
            }),
            can: self.table(device, path, "can").map(|t| {
                let mut rate = |key| self.above_zero(t, "device.can", key);
                DeviceCan {
                    bitrate: rate("bitrate"),
                    data_bitrate: rate("data_bitrate"),
                }
            }),
            identify: self.reference(device, path, "identify"),
            models: self
                .named(device, path, "model")
                .into_iter()
                .map(|(name, path, t)| {
                    let identify = self.at(
                        &t,
                        &path,
                        "identify",
                        "a whole number, an enum name or text",
                        identify_value,
                    );
                    if identify.is_none() {
                        self.missing(&path, "identify", "A model needs an identify value");
                    }
                    (name, DeviceModel { identify })
                })
                .collect(),
            battery: self
                .table(device, path, "battery")
                .map(|t| self.battery(t, "device.battery")),
            solar_total: self
                .table(device, path, "solar_total")
                .map(|t| DeviceSolarTotal {
                    generated: self.reference(t, "device.solar_total", "generated"),
                }),
            solar: self
                .list(device, path, "solar")
                .iter()
                .map(|(path, t)| self.solar(t, path))
                .collect(),
            meters: self.meters(device),
            capability: self.capability(device),
            commands: self
                .named(device, path, "command")
                .into_iter()
                .map(|(name, path, t)| (name, self.command(&t, &path)))
                .collect(),
            limits: self.table(device, path, "limits").map(|t| DeviceLimits {
                writes_per_register_per_day: self.above_zero(
                    t,
                    "device.limits",
                    "writes_per_register_per_day",
                ),
            }),
            tried_on: self
                .list(device, path, "tried_on")
                .iter()
                .map(|(path, t)| TriedOn {
                    model: self.text(t, path, "model"),
                    firmware: self.text(t, path, "firmware"),
                })
                .collect(),
            ..Device::default()
        }
    }

    fn battery(&mut self, t: &Table, path: &str) -> DeviceBattery {
        DeviceBattery {
            level: self.reference(t, path, "level"),
            voltage: self.reference(t, path, "voltage"),
            current: self.reference(t, path, "current"),
            power: self.reference(t, path, "power"),
            positive: self.at(
                t,
                path,
                "positive",
                "'charging' or 'discharging'",
                |v| match v.as_str()? {
                    "charging" => Some(FlowDirection::Charging),
                    "discharging" => Some(FlowDirection::Discharging),
                    _ => None,
                },
            ),
            charged: self.reference(t, path, "charged"),
            discharged: self.reference(t, path, "discharged"),
            charged_from_grid: self.reference(t, path, "charged_from_grid"),
            charged_from_solar: self.reference(t, path, "charged_from_solar"),
        }
    }

    fn solar(&mut self, t: &Table, path: &str) -> DeviceSolar {
        if t.contains_key("positive") {
            self.find(
                &format!("{path}.positive"),
                "Only for the battery, as solar flows one way",
            );
        }
        DeviceSolar {
            level: self.reference(t, path, "level"),
            voltage: self.reference(t, path, "voltage"),
            current: self.reference(t, path, "current"),
            power: self.reference(t, path, "power"),
            generated: self.reference(t, path, "generated"),
        }
    }

    fn meters(&mut self, device: &Table) -> Vec<DeviceMeter> {
        let listed = self.list(device, "device", "meter");
        let mut meters: Vec<DeviceMeter> = Vec::new();
        for (path, t) in &listed {
            let meter = self.meter(t, path);
            let name = compared_name(&meter);
            if name.is_empty() && listed.len() > 1 {
                self.missing(path, "name", "Each of several meters needs a name");
            }
            if !name.is_empty() && meters.iter().any(|m| compared_name(m) == name) {
                self.find(&format!("{path}.name"), "Another meter has the same name");
            }
            meters.push(meter);
        }
        meters
    }

    fn meter(&mut self, t: &Table, path: &str) -> DeviceMeter {
        DeviceMeter {
            name: self.text(t, path, "name"),
            power: self.reference(t, path, "power"),
            imported: self.reference(t, path, "imported"),
            exported: self.reference(t, path, "exported"),
            voltage: self.reference(t, path, "voltage"),
            current: self.reference(t, path, "current"),
            frequency: self.reference(t, path, "frequency"),
            positive: self.at(
                t,
                path,
                "positive",
                "'importing' or 'exporting'",
                |v| match v.as_str()? {
                    "importing" => Some(MeterDirection::Importing),
                    "exporting" => Some(MeterDirection::Exporting),
                    _ => None,
                },
            ),
        }
    }

    fn capability(&mut self, device: &Table) -> BTreeMap<CapabilityName, CapabilitySource> {
        let Some(t) = self.table(device, "device", "capability") else {
            return BTreeMap::new();
        };
        for name in t.keys().filter(|n| CapabilityName::parse(n).is_none()) {
            self.find(
                &format!("device.capability.{name}"),
                "Not a known capability, so it limits nothing",
            );
        }
        CapabilityName::ALL
            .iter()
            .filter_map(|name| {
                let (path, key) = ("device.capability", name.as_str());
                let source = if t.get(key).is_some_and(Value::is_table) {
                    CapabilitySource::Signal(self.reference(t, path, key)?)
                } else {
                    let wants = "a frame and signal, or a number of watts";
                    let watts = self.at(t, path, key, wants, |v| {
                        number(v).filter(|watts| *watts >= 0.0)
                    })?;
                    CapabilitySource::Watts(watts)
                };
                Some((*name, source))
            })
            .collect()
    }

    fn command(&mut self, t: &Table, path: &str) -> DeviceCommand {
        let steps = self
            .list(t, path, "step")
            .iter()
            .map(|(path, step)| CommandStep {
                frame: self.text(step, path, "frame"),
                writes: {
                    let writes = self.list(step, path, "write");
                    if writes.is_empty() {
                        self.missing(path, "write", "A step needs a write");
                    }
                    writes
                        .iter()
                        .map(|(path, write)| self.write(write, path))
                        .collect()
                },
                unknown_keys: self.unknown_keys(step, path, &["frame", "write"]),
            })
            .collect::<Vec<_>>();
        if steps.is_empty() {
            self.missing(path, "step", "A command needs a step");
        }
        DeviceCommand {
            steps,
            unknown_keys: self.unknown_keys(t, path, &["step"]),
        }
    }

    fn write(&mut self, t: &Table, path: &str) -> CommandWrite {
        match (t.contains_key("value"), t.contains_key("from")) {
            (true, true) => self.find(path, "A write has a value or a from, not both"),
            (false, false) => self.find(path, "A write needs a value or a from"),
            _ => {}
        }
        let signal = self.text(t, path, "signal");
        let value = self.at(t, path, "value", "a number or an enum name", |v| match v {
            Value::String(name) => Some(WriteValue::Name(name.clone())),
            _ => number(v).map(WriteValue::Number),
        });
        let from = self.text(t, path, "from");
        // With one half unreadable the other must not pass for the whole write.
        let whole =
            value.is_some() == t.contains_key("value") && from.is_some() == t.contains_key("from");
        CommandWrite {
            signal,
            value: value.filter(|_| whole),
            from: from.filter(|_| whole),
            unknown_keys: self.unknown_keys(t, path, &["signal", "value", "from"]),
        }
    }

    /// The keys of `t` that aren't `known`, each a finding.
    fn unknown_keys(&mut self, t: &Table, path: &str, known: &[&str]) -> Vec<String> {
        let unknown: Vec<_> = (t.keys().filter(|key| !known.contains(&key.as_str())))
            .cloned()
            .collect();
        for key in &unknown {
            self.find(
                &format!("{path}.{key}"),
                "Not a key this version knows, so it can't tell what is meant",
            );
        }
        unknown
    }

    fn find(&mut self, field: &str, message: &str) {
        self.findings.push(finding(field, message));
    }

    /// Reports `key` missing, unless what is there was already refused.
    fn missing(&mut self, path: &str, key: &str, message: &str) {
        let field = format!("{path}.{key}");
        if !self.findings.iter().any(|f| f.field == field) {
            self.find(&field, message);
        }
    }

    fn at<'v, T>(
        &mut self,
        t: &'v Table,
        path: &str,
        key: &str,
        wants: &str,
        read: impl Fn(&'v Value) -> Option<T>,
    ) -> Option<T> {
        let value = t.get(key)?;
        let read = read(value);
        if read.is_none() {
            self.find(&format!("{path}.{key}"), &format!("Must be {wants}"));
        }
        read
    }

    fn text(&mut self, t: &Table, path: &str, key: &str) -> Option<String> {
        self.at(t, path, key, "text", |v| v.as_str().map(str::to_string))
    }

    fn table<'v>(&mut self, t: &'v Table, path: &str, key: &str) -> Option<&'v Table> {
        self.at(t, path, key, "a table", Value::as_table)
    }

    fn above_zero(&mut self, t: &Table, path: &str, key: &str) -> Option<u32> {
        self.at(t, path, key, "a whole number above zero", |v| {
            whole(v).filter(|n| *n > 0)
        })
    }

    fn reference(&mut self, t: &Table, path: &str, key: &str) -> Option<SignalRef> {
        let reference = self.at(t, path, key, "a frame and signal", Value::as_table)?;
        let part = |key| reference.get(key).and_then(Value::as_str);
        Some(SignalRef {
            frame: part("frame").map(str::to_string),
            signal: part("signal").map(str::to_string),
            unknown_keys: self.unknown_keys(
                reference,
                &format!("{path}.{key}"),
                &["frame", "signal"],
            ),
        })
    }

    /// The entries of a table of tables, each with its name and path.
    fn named(&mut self, t: &Table, path: &str, key: &str) -> Vec<(String, String, Table)> {
        self.table(t, path, key)
            .into_iter()
            .flatten()
            .map(|(name, value)| {
                let path = format!("{path}.{key}.{name}");
                let entry = self.entry(value, &path);
                (name.clone(), path, entry)
            })
            .collect()
    }

    /// The entries of an array of tables, each with its path.
    fn list(&mut self, t: &Table, path: &str, key: &str) -> Vec<(String, Table)> {
        self.at(t, path, key, "an array of tables", Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
            .map(|(idx, value)| {
                let path = format!("{path}.{key}[{idx}]");
                let entry = self.entry(value, &path);
                (path, entry)
            })
            .collect()
    }

    fn entry(&mut self, value: &Value, path: &str) -> Table {
        value.as_table().cloned().unwrap_or_else(|| {
            self.find(path, "Must be a table");
            Table::new()
        })
    }
}

fn compared_name(meter: &DeviceMeter) -> &str {
    meter.name.as_deref().unwrap_or_default().trim()
}

fn whole<T: TryFrom<i64>>(v: &Value) -> Option<T> {
    v.as_integer().and_then(|i| T::try_from(i).ok())
}

fn number(v: &Value) -> Option<f64> {
    v.as_float()
        .or_else(|| v.as_integer().map(|i| i as f64))
        .filter(|n| n.is_finite())
}

fn identify_value(v: &Value) -> Option<IdentifyValue> {
    match v {
        Value::Integer(n) => Some(IdentifyValue::Number(*n)),
        Value::String(text) => Some(IdentifyValue::Text(text.clone())),
        _ => None,
    }
}
