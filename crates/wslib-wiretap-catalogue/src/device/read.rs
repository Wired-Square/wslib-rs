//! Reads `[device]` leniently: a part that can't be read is a finding and is
//! left out, and an array keeps its length so an index means the same in both.

use toml::{Table, Value};

use super::*;
use crate::model::ValidationError;
use crate::parse::get;
use crate::validate::err;

pub(crate) fn read_device(root: &Value, findings: &mut Vec<ValidationError>) -> Option<Device> {
    let value = get(root, "device")?;
    let Some(device) = value.as_table() else {
        findings.push(err("device", "[device] must be a table"));
        return None;
    };
    Some(Reader { findings }.device(device))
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
                .map(|t| self.readings(t, "device.battery")),
            solar: self
                .list(device, path, "solar")
                .iter()
                .map(|(path, t)| self.readings(t, path))
                .collect(),
            capability: self.capability(device),
            commands: self
                .named(device, path, "command")
                .into_iter()
                .map(|(name, path, t)| (name, self.command(&t, &path)))
                .collect(),
            limits: self.table(device, path, "limits").map(|t| DeviceLimits {
                writes_per_register_per_day: self.at(
                    t,
                    "device.limits",
                    "writes_per_register_per_day",
                    "a whole number above zero",
                    |v| whole(v).filter(|writes| *writes > 0),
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
        }
    }

    fn readings(&mut self, t: &Table, path: &str) -> DeviceReadings {
        DeviceReadings {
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
        }
    }

    fn capability(&mut self, device: &Table) -> BTreeMap<CapabilityName, CapabilitySource> {
        let Some(t) = self.table(device, "device", "capability") else {
            return BTreeMap::new();
        };
        for name in t.keys().filter(|n| CapabilityName::parse(n).is_none()) {
            self.find(
                &format!("device.capability.{name}"),
                &format!("'{name}' is not a known capability, so it limits nothing"),
            );
        }
        CapabilityName::ALL
            .iter()
            .filter_map(|name| {
                let source = self.at(
                    t,
                    "device.capability",
                    name.as_str(),
                    "a frame and signal, or a number of watts",
                    |v| match v {
                        Value::Table(_) => signal_ref(v).map(CapabilitySource::Signal),
                        _ => number(v)
                            .filter(|watts| *watts >= 0.0)
                            .map(CapabilitySource::Watts),
                    },
                )?;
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
            })
            .collect::<Vec<_>>();
        if steps.is_empty() {
            self.missing(path, "step", "A command needs a step");
        }
        DeviceCommand { steps }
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
        }
    }

    fn find(&mut self, field: &str, message: &str) {
        self.findings.push(err(field, message));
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
            self.find(&format!("{path}.{key}"), &format!("{key} must be {wants}"));
        }
        read
    }

    fn text(&mut self, t: &Table, path: &str, key: &str) -> Option<String> {
        self.at(t, path, key, "text", |v| v.as_str().map(str::to_string))
    }

    fn table<'v>(&mut self, t: &'v Table, path: &str, key: &str) -> Option<&'v Table> {
        self.at(t, path, key, "a table", Value::as_table)
    }

    fn reference(&mut self, t: &Table, path: &str, key: &str) -> Option<SignalRef> {
        self.at(t, path, key, "a frame and signal", signal_ref)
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

fn whole<T: TryFrom<i64>>(v: &Value) -> Option<T> {
    v.as_integer().and_then(|i| T::try_from(i).ok())
}

fn number(v: &Value) -> Option<f64> {
    v.as_float()
        .or_else(|| v.as_integer().map(|i| i as f64))
        .filter(|n| n.is_finite())
}

fn signal_ref(v: &Value) -> Option<SignalRef> {
    let part = |key| v.get(key).and_then(Value::as_str).map(str::to_string);
    v.is_table().then(|| SignalRef {
        frame: part("frame"),
        signal: part("signal"),
    })
}

fn identify_value(v: &Value) -> Option<IdentifyValue> {
    match v {
        Value::Integer(n) => Some(IdentifyValue::Number(*n)),
        Value::String(text) => Some(IdentifyValue::Text(text.clone())),
        _ => None,
    }
}
