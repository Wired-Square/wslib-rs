//! What is wrong with a node's `device`, and what is only worth a look.

use std::collections::{BTreeMap, BTreeSet};

use toml::{Table, Value};
use wslib_quantity::Unit;

use super::identify::{ambiguous, fits, matches};
use super::modbus::Span;
use super::product::Product;
use super::read::{ABOVE_ZERO, above_zero};
use super::signal::{Source, Target};
use super::*;
use crate::model::{Catalogue, LimitKey, Protocol, RegisterType, ValidationError};
use crate::parse::{
    as_str, endianness_at, file_device_address, get, given_address, is_unreadable_limit, parse_id,
    raw_signals, spelt,
};
use crate::validate::err;

pub(crate) fn validate_device(root: &Value, text: &str, findings: &mut Vec<ValidationError>) {
    writable_findings(root, findings);
    bus_findings(root, findings);
    if get(root, "device").is_some() {
        findings.push(finding(
            "device",
            "Not read, as a device is now in its node: move this to [node.<name>.device], its modbus port to [meta.modbus], and its can bitrate and data_bitrate to [meta.can]",
        ));
    }
    let mut read = Vec::new();
    let nodes = get(root, "node").and_then(Value::as_table);
    let mut has_device = false;
    for (node, table) in nodes.into_iter().flat_map(Table::iter) {
        if let Err(given) = given_address(table, "device_address") {
            findings.push(bad_address(format!("node.{node}.device_address"), given));
        }
        has_device |= read_device(root, node, &mut read).is_some();
    }
    if !has_device {
        findings.extend(read);
        return;
    }
    let catalogue = Catalogue::parse_root(root, text);
    // Nothing else reports a CAN key that is no number.
    if (catalogue.products()).any(|product| product.protocol() == Ok(DeviceProtocol::Can)) {
        for (key, _) in raw_frames(root, Protocol::Can) {
            if parse_id(key).is_none() {
                findings.push(finding(
                    format!("frame.can.{key}"),
                    "Not a CAN id, so the frame is not read",
                ));
            }
        }
    }
    for product in catalogue.products() {
        // Frames that can't be read are the finding, not each reference to one,
        // and so is a protocol that can't be told.
        let judged = match product.protocol() {
            Ok(DeviceProtocol::Can) => true,
            Ok(DeviceProtocol::Modbus) => {
                raw_frames(root, Protocol::Modbus).next().is_none()
                    || (catalogue.frames.iter()).any(|f| f.protocol == Protocol::Modbus)
            }
            Err(error) => error == ProtocolError::NoFrames,
        };
        if judged {
            Check::new(root, product, &mut read).all();
        }
    }
    findings.extend(read);
}

fn bad_address(field: String, given: &Value) -> ValidationError {
    let given = spelt(given);
    finding(
        field,
        format!("Must be a whole number from 0 to 255, not {given}"),
    )
}

/// What the file expects of its buses, which is checked in every file.
fn bus_findings(root: &Value, findings: &mut Vec<ValidationError>) {
    let section = |outer, inner| get(root, outer).and_then(|t| get(t, inner));
    if let Err(given) = file_device_address(root) {
        findings.push(bad_address("meta.modbus.device_address".into(), given));
    }
    let port = section("meta", "modbus").and_then(|t| get(t, "port"));
    if port.is_some_and(|port| !port.as_integer().is_some_and(|p| (1..=65_535).contains(&p))) {
        findings.push(finding("meta.modbus.port", "Must be 1 to 65535"));
    }
    let legacy = section("frame", "can").and_then(|can| get(can, "config"));
    for (path, can) in [
        ("meta.can", section("meta", "can")),
        ("frame.can.config", legacy),
    ] {
        for key in ["bitrate", "data_bitrate"] {
            let rate = can.and_then(|can| get(can, key));
            if rate.is_some_and(|rate| above_zero(rate).is_none()) {
                findings.push(finding(
                    format!("{path}.{key}"),
                    format!("Must be {ABOVE_ZERO}"),
                ));
            }
        }
    }
}

/// Everything in each node's `device` that is no fault but may be unfinished or
/// unintended. Text that isn't TOML has none, as
/// [`crate::validate::validate`] reports it.
pub fn notes(content: &str) -> Vec<ValidationError> {
    let Ok(root) = toml::from_str::<Value>(content) else {
        return Vec::new();
    };
    let catalogue = Catalogue::parse_root(&root, content);
    let mut notes = Vec::new();
    for product in catalogue.products() {
        for note in product_notes(&root, product) {
            // Two devices can read one frame.
            if !notes.contains(&note) {
                notes.push(note);
            }
        }
    }
    notes
}

const DEVICE_KEYS: &[&str] = &[
    "kind",
    "make",
    "protocol",
    "identify",
    "model",
    "battery",
    "solar_total",
    "solar",
    "meter",
    "capability",
    "command",
    "limits",
    "tried_on",
];

fn product_notes(root: &Value, product: Product) -> Vec<ValidationError> {
    let Product {
        catalogue,
        node,
        device,
    } = product;
    let at = product.path();
    let mut notes = Vec::new();
    let raw = get(root, "node").and_then(|nodes| get(get(nodes, &node.name)?, "device"));
    let keys = raw.and_then(Value::as_table).into_iter();
    for key in keys.flat_map(Table::keys) {
        if !DEVICE_KEYS.contains(&key.as_str()) {
            notes.push(finding(
                format!("{at}.{key}"),
                "Not a key this version knows, so it is not read",
            ));
        }
    }
    for key in unpaced_can_frames(product) {
        notes.push(finding(
            format!("frame.can.{key}.interval_ms"),
            "No interval here or in [meta.can], so nothing tells when a value from it is old",
        ));
    }
    if device.battery.as_ref().is_some_and(|b| b.level.is_none()) {
        notes.push(finding(format!("{at}.battery.level"), "Not filled in yet"));
    }
    let battery = (device.battery.iter())
        .map(|b| (format!("{at}.battery"), [&b.power, &b.voltage, &b.current]));
    let solar = listed_solar(product).map(|(path, s)| (path, [&s.power, &s.voltage, &s.current]));
    for (path, [power, voltage, current]) in battery.chain(solar) {
        if power.is_none() && (voltage.is_none() || current.is_none()) {
            notes.push(finding(
                format!("{path}.power"),
                "Not filled in yet: give power, or voltage and current",
            ));
        }
    }
    let mut none = Vec::new();
    let check = Check::new(root, product, &mut none);
    for (path, meter) in listed_meters(product) {
        let power = format!("{path}.power");
        match &meter.power {
            None if meter.imported.is_none() && meter.exported.is_none() => notes.push(finding(
                power,
                "Not filled in yet: give power, or a running total",
            )),
            Some(reference)
                if (product.resolve(reference)).is_ok_and(|found| check.has_no_max(&found)) =>
            {
                notes.push(finding(
                    power,
                    "Not filled in yet: the signal needs a max, to tell when a running total wraps or jumps",
                ));
            }
            _ => {}
        }
    }
    let has_commands = product.protocol() != Ok(DeviceProtocol::Can);
    let kind = device.kind.as_deref().and_then(KindName::parse);
    let kind = kind.map(KindInfo::of);
    let takes = |name| kind.is_none_or(|kind| kind.commands.contains(&name));
    if device.kind.is_some() && kind.is_none() {
        notes.push(finding(format!("{at}.kind"), "Not a known kind"));
    }
    if device.battery.is_some() && has_commands {
        for name in [
            CommandName::Charge,
            CommandName::Discharge,
            CommandName::SelfConsume,
        ] {
            if takes(name) && !device.commands.contains_key(name.as_str()) {
                notes.push(finding(format!("{at}.command.{name}"), "Not filled in yet"));
            }
        }
    }
    for name in device.commands.keys() {
        let message = match CommandName::parse(name) {
            None => "Not a known command",
            // Over CAN each one is already a finding.
            Some(known) if has_commands && !takes(known) => "Not a command for this kind of device",
            Some(_) => continue,
        };
        notes.push(finding(format!("{at}.command.{name}"), message));
    }
    for name in device.capability.keys() {
        if kind.is_some_and(|kind| !kind.capabilities.contains(name)) {
            notes.push(finding(
                format!("{at}.capability.{name}"),
                "Not a capability of this kind of device",
            ));
        }
    }
    let steps = device.commands.values().flat_map(|c| &c.steps);
    let commanded: BTreeSet<&str> = steps.filter_map(|s| s.frame.as_deref()).collect();
    for key in commanded {
        let frame = product.frame(key).ok();
        if let Some(address @ 248..) = frame.and_then(|f| f.modbus_device_address) {
            notes.push(finding(
                format!("frame.modbus.{key}"),
                format!(
                    "Device address {address} is reserved on a serial line, though some devices use 255 over TCP"
                ),
            ));
        }
    }
    notes.extend(unfilled_energy_totals(product, kind.map(|kind| kind.name)));
    let written = written_spans(catalogue);
    for (name, found) in capability_signals(product) {
        let ResolvedSignal { frame, signal, .. } = found;
        let path = format!("{at}.capability.{name}");
        if frame.modbus_register_type == Some(RegisterType::Holding)
            && Span::of(catalogue, frame, signal)
                .is_some_and(|span| !written.iter().any(|w| w.overlaps(&span)))
        {
            notes.push(finding(
                &path,
                "Read from a holding register, so this may be a setting",
            ));
        }
        if signal.max.is_none() {
            notes.push(finding(
                &path,
                "The signal has no max, so a reading that means 'not available' can't be told apart",
            ));
        }
    }
    notes
}

/// A finding or note, which starts with a capital though an error's text doesn't.
pub(super) fn finding(field: impl Into<String>, message: impl Into<String>) -> ValidationError {
    let mut message = message.into();
    if let Some(first) = message.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    err(field, message)
}

fn listed_solar<'a>(product: Product<'a>) -> impl Iterator<Item = (String, &'a DeviceSolar)> {
    let path = product.path();
    let solar = product.device.solar.iter().enumerate();
    solar.map(move |(idx, input)| (format!("{path}.solar[{idx}]"), input))
}

/// Each running total of the battery and the solar that the file gives.
fn energy_totals<'a>(product: Product<'a>) -> impl Iterator<Item = (String, &'a SignalRef)> {
    let device = product.device;
    let battery = device.battery.iter().flat_map(move |b| {
        [
            ("charged", &b.charged),
            ("discharged", &b.discharged),
            ("charged_from_grid", &b.charged_from_grid),
            ("charged_from_solar", &b.charged_from_solar),
        ]
        .map(|(key, total)| (format!("{}.battery.{key}", product.path()), total))
    });
    let whole = device.solar_total.iter().map(move |t| {
        let path = format!("{}.solar_total.generated", product.path());
        (path, &t.generated)
    });
    let inputs = listed_solar(product).map(|(path, s)| (format!("{path}.generated"), &s.generated));
    (battery.chain(whole).chain(inputs)).filter_map(|(path, total)| Some((path, total.as_ref()?)))
}

fn unfilled_energy_totals(product: Product, kind: Option<KindName>) -> Vec<ValidationError> {
    let (at, device) = (product.path(), product.device);
    let (takes_battery, takes_solar) = match kind {
        None | Some(KindName::Inverter) => (true, true),
        Some(KindName::HvBattery) => (true, false),
        Some(KindName::Meter) => (false, false),
    };
    let mut notes = Vec::new();
    if let Some(battery) = device.battery.as_ref().filter(|_| takes_battery) {
        for (key, total) in [
            ("charged", &battery.charged),
            ("discharged", &battery.discharged),
        ] {
            if total.is_none() {
                notes.push(finding(format!("{at}.battery.{key}"), "Not filled in yet"));
            }
        }
    }
    let has_solar = device.solar_total.is_some() || !device.solar.is_empty();
    let has_whole = (device.solar_total.as_ref()).is_some_and(|total| total.generated.is_some());
    let inputs_add_up =
        !device.solar.is_empty() && device.solar.iter().all(|input| input.generated.is_some());
    if takes_solar && has_solar && !has_whole && !inputs_add_up {
        notes.push(finding(
            format!("{at}.solar_total.generated"),
            "Not filled in yet: give the whole device's, or every input's",
        ));
    }
    notes
}

fn listed_meters<'a>(product: Product<'a>) -> impl Iterator<Item = (String, &'a DeviceMeter)> {
    let path = product.path();
    let meters = product.device.meters.iter().enumerate();
    meters.map(move |(idx, meter)| (format!("{path}.meter[{idx}]"), meter))
}

const POWER_UNITS: &[Unit] = &[Unit::W, Unit::KiloW, Unit::MegaW];
const ENERGY_UNITS: &[Unit] = &[Unit::Wh, Unit::KiloWh, Unit::MegaWh];

/// `W, kW or MW`.
fn any_of(units: &[Unit]) -> String {
    let names: Vec<_> = units.iter().map(Unit::to_string).collect();
    match names.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        _ => names.concat(),
    }
}

/// Each reading the file gives, by its key, and the units it can be in.
fn meter_readings(
    meter: &DeviceMeter,
) -> impl Iterator<Item = (&'static str, &'static [Unit], &SignalRef)> {
    const VOLTS: &[Unit] = &[Unit::V];
    const AMPS: &[Unit] = &[Unit::A];
    const HERTZ: &[Unit] = &[Unit::Hz];
    [
        ("power", POWER_UNITS, &meter.power),
        ("imported", ENERGY_UNITS, &meter.imported),
        ("exported", ENERGY_UNITS, &meter.exported),
        ("voltage", VOLTS, &meter.voltage),
        ("current", AMPS, &meter.current),
        ("frequency", HERTZ, &meter.frequency),
    ]
    .into_iter()
    .filter_map(|(key, units, reference)| Some((key, units, reference.as_ref()?)))
}

fn capability_signals<'a>(
    product: Product<'a>,
) -> impl Iterator<Item = (CapabilityName, ResolvedSignal<'a>)> {
    let capabilities = product.device.capability.iter();
    capabilities.filter_map(move |(name, source)| match source {
        CapabilitySource::Signal(reference) => Some((*name, product.resolve(reference).ok()?)),
        CapabilitySource::Watts(_) => None,
    })
}

/// The CAN frames a device reads that no interval is known for.
fn unpaced_can_frames<'a>(product: Product<'a>) -> BTreeSet<&'a str> {
    let device = product.device;
    let battery = device.battery.iter();
    let battery = battery.flat_map(|b| [&b.level, &b.voltage, &b.current, &b.power]);
    let solar = device.solar.iter();
    let solar = solar.flat_map(|s| [&s.level, &s.voltage, &s.current, &s.power]);
    let readings = (battery.chain(solar).flatten())
        .chain(energy_totals(product).map(|(_, reference)| reference));
    let metered = device.meters.iter().flat_map(meter_readings);
    let found = (device.identify.iter().chain(readings))
        .chain(metered.map(|(_, _, reference)| reference))
        .filter_map(|reference| product.resolve(reference).ok())
        .chain(capability_signals(product).map(|(_, found)| found));
    found
        .filter(|f| f.frame.protocol == Protocol::Can && f.interval_ms.is_none())
        .map(|f| f.frame.key.as_str())
        .collect()
}

/// Where every command of every device writes, sound or not: two nodes can be at
/// one address.
fn written_spans(catalogue: &Catalogue) -> Vec<Span> {
    let steps = catalogue.products().flat_map(|product| {
        let commands = product.device.commands.values();
        commands.flat_map(move |c| c.steps.iter().map(move |step| (product, step)))
    });
    steps
        .flat_map(|(product, step)| step.writes.iter().map(move |write| (product, step, write)))
        .filter_map(|(product, step, write)| {
            let found = product.signal(step.frame.as_deref(), write.signal.as_deref());
            let found = found.ok()?;
            Span::of(catalogue, found.frame, found.signal)
        })
        .collect()
}

fn modbus_signals(frame: &Value) -> &[Value] {
    get(frame, "signals")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn position(signals: &[Value], name: &str) -> Option<usize> {
    signals.iter().position(|s| as_str(s, "name") == Some(name))
}

/// `writable` is checked on every signal, as no older file has it.
fn writable_findings(root: &Value, findings: &mut Vec<ValidationError>) {
    for (key, frame) in raw_frames(root, Protocol::Modbus) {
        let bank = get(frame, "register_type")
            .and_then(Value::as_str)
            .and_then(|t| t.parse::<RegisterType>().ok())
            .unwrap_or_default();
        let signals = modbus_signals(frame);
        let own = signals.is_empty().then(|| (String::new(), frame));
        let listed = signals.iter().enumerate();
        for (at, signal) in listed
            .map(|(idx, signal)| (format!(".signal[{idx}]"), signal))
            .chain(own)
        {
            let message = match get(signal, "writable") {
                None | Some(Value::Boolean(false)) => continue,
                Some(Value::Boolean(true)) if bank.is_writable() => continue,
                Some(Value::Boolean(true)) => {
                    "Only a signal in a holding register or a coil can be writable"
                }
                Some(_) => "Must be true or false",
            };
            findings.push(finding(format!("frame.modbus.{key}{at}.writable"), message));
        }
    }
}

struct Check<'a, 'f> {
    root: &'a Value,
    product: Product<'a>,
    /// Where the file has the device.
    at: String,
    /// Every device's so far, so that what two of them meet is found once.
    findings: &'f mut Vec<ValidationError>,
}

impl<'a, 'f> Check<'a, 'f> {
    fn new(root: &'a Value, product: Product<'a>, findings: &'f mut Vec<ValidationError>) -> Self {
        Self {
            root,
            product,
            at: product.path(),
            findings,
        }
    }

    fn all(&mut self) {
        self.identify();
        self.readings();
        self.meters();
        self.capability();
        let commands = &self.product.device.commands;
        if self.product.protocol() == Ok(DeviceProtocol::Can) {
            for name in commands.keys() {
                self.push(
                    format!("{}.command.{name}", self.at),
                    "A command over CAN is not supported yet",
                );
            }
            return;
        }
        for (name, command) in commands {
            self.command(name, command);
        }
        if !commands.is_empty() {
            self.byte_order();
        }
        let needs_a_way_back = |name: &String| {
            !CommandName::parse(name)
                .is_some_and(|n| n.is_de_rating() || n == CommandName::SelfConsume)
        };
        if commands.keys().any(needs_a_way_back)
            && !commands.contains_key(CommandName::SelfConsume.as_str())
        {
            self.push(
                format!("{}.command.self_consume", self.at),
                "The other commands need self_consume, the way back to normal",
            );
        }
    }

    /// One signal's fault is one finding, however many writes meet it.
    fn push(&mut self, field: impl Into<String>, message: impl Into<String>) {
        let finding = finding(field, message);
        if !self.findings.contains(&finding) {
            self.findings.push(finding);
        }
    }

    /// Reports `field` missing, unless what is there was already refused.
    fn missing(&mut self, field: String, message: impl Into<String>) {
        if !self.findings.iter().any(|f| f.field == field) {
            self.push(field, message);
        }
    }

    fn bad_reference(&mut self, path: &str, error: &ReferenceError) {
        let part = match error {
            // Reported where the key is.
            ReferenceError::UnknownKey(_) | ReferenceError::NodeAddress { .. } => return,
            ReferenceError::Incomplete => "",
            ReferenceError::Node(_)
            | ReferenceError::Protocol(_)
            | ReferenceError::NoFrame { .. }
            | ReferenceError::EitherKind(_)
            | ReferenceError::RepeatedFrame(_)
            | ReferenceError::Tunnel(_)
            | ReferenceError::UdsFrame(_)
            | ReferenceError::FrameNode { .. }
            | ReferenceError::AddressMismatch { .. }
            | ReferenceError::OtherNode { .. } => ".frame",
            ReferenceError::NoSignal { .. } | ReferenceError::Repeated { .. } => ".signal",
        };
        let message = match error {
            ReferenceError::Protocol(reason) => reason.to_string(),
            ReferenceError::NoSignal { frame, signal }
                if self
                    .raw_frame(Protocol::Modbus, frame)
                    .is_some_and(|frame| position(modbus_signals(frame), signal).is_some())
                    && self.product.protocol() == Ok(DeviceProtocol::Modbus) =>
            {
                "The signal is not read, as its layout doesn't fit".to_string()
            }
            _ => error.to_string(),
        };
        self.push(format!("{path}{part}"), message);
    }

    fn raw_frame(&self, protocol: Protocol, key: &str) -> Option<&'a Value> {
        get(get(get(self.root, "frame")?, protocol.as_str())?, key)
    }

    fn reference(&mut self, path: &str, reference: &SignalRef) -> Option<ResolvedSignal<'a>> {
        self.product
            .resolve(reference)
            .map_err(|e| self.bad_reference(path, &e))
            .ok()
    }

    fn reference_in(
        &mut self,
        units: &[Unit],
        path: &str,
        reference: &SignalRef,
    ) -> Option<ResolvedSignal<'a>> {
        let found = self.reference(path, reference)?;
        let given = found.signal.unit.as_deref().unwrap_or_default().trim();
        if !units.contains(&Unit::parse(given)) {
            let wanted = any_of(units);
            let has = match given {
                "" => "has no unit".to_string(),
                given => format!("is in {given}"),
            };
            self.push(path, format!("Needs a signal in {wanted}; this one {has}"));
        }
        Some(found)
    }

    /// The table that gives a signal, and its path: the frame's own where the
    /// signal is the frame's shorthand, and the mirrored frame's where it is
    /// inherited.
    fn raw_signal(&self, found: &ResolvedSignal) -> Option<(String, &'a Value)> {
        let frame = found.frame;
        let name = found.signal.name.as_deref().unwrap_or_default();
        if frame.protocol == Protocol::Modbus {
            let raw = self.raw_frame(frame.protocol, &frame.key)?;
            let path = format!("frame.modbus.{}", frame.key);
            let signals = modbus_signals(raw);
            return Some(match position(signals, name) {
                Some(idx) => (format!("{path}.signal[{idx}]"), &signals[idx]),
                None => (path, raw),
            });
        }
        let mirrored = frame.mirror_of.as_deref();
        let source = mirrored.and_then(|s| self.product.catalogue.source_frame(frame, s));
        [Some(frame), source].into_iter().flatten().find_map(|f| {
            let mut path = format!("frame.can.{}", f.key);
            let mut owner = self.raw_frame(f.protocol, &f.key)?;
            for step in &found.mux_path {
                path = format!("{path}.mux.{}", step.case);
                owner = get(get(owner, "mux")?, step.case)?;
            }
            let signals = raw_signals(owner);
            let idx = position(signals, name)?;
            Some((format!("{path}.signal[{idx}]"), &signals[idx]))
        })
    }

    fn signal_field(&self, found: &ResolvedSignal, key: &str) -> String {
        let path = self.raw_signal(found).map(|(path, _)| path);
        format!("{}{key}", path.unwrap_or_default())
    }

    fn unreadable_limits(&mut self, found: &ResolvedSignal) {
        let Some((path, raw)) = self.raw_signal(found) else {
            return;
        };
        for key in [LimitKey::Min, LimitKey::Max] {
            if is_unreadable_limit(raw, key) {
                self.push(format!("{path}.{}", key.as_str()), "Must be a number");
            }
        }
    }

    /// A `max` that can't be read is a finding of its own.
    fn has_no_max(&self, found: &ResolvedSignal) -> bool {
        found.signal.max.is_none()
            && !(self.raw_signal(found)).is_some_and(|(_, raw)| get(raw, "max").is_some())
    }

    /// wslib-modbus reads `default_byte_order` alone, so what it polls would be
    /// in another order than what a command writes.
    fn byte_order(&mut self) {
        let Some(meta) = get(self.root, "meta").and_then(|m| get(m, "modbus")) else {
            return;
        };
        if endianness_at(meta, "byte_order").is_some() && get(meta, "default_byte_order").is_none()
        {
            self.push(
                "meta.modbus.byte_order",
                "Use default_byte_order, as not every reader of the file knows byte_order",
            );
        }
    }

    fn identify(&mut self) {
        let device = self.product.device;
        let at = format!("{}.identify", self.at);
        let signal = device
            .identify
            .as_ref()
            .and_then(|r| self.reference(&at, r))
            .map(|found| found.signal);
        let mut usable = false;
        let mut earlier: Vec<(&String, &IdentifyValue)> = Vec::new();
        for (name, model) in &device.models {
            let Some(value) = &model.identify else {
                continue;
            };
            let field = format!("{}.model.{name}.identify", self.at);
            if let Some(label) = signal.and_then(|signal| ambiguous(signal, value)) {
                self.push(
                    &field,
                    WriteError::AmbiguousEnumName(label.to_string()).to_string(),
                );
            }
            match signal.map(|signal| fits(signal, value)) {
                Some(true) => usable = true,
                Some(false) => self.push(&field, "The identify signal can never read this value"),
                None => {}
            }
            match earlier.iter().find(|(_, v)| matches(signal, v, value)) {
                Some((first, _)) => {
                    self.push(
                        field,
                        format!("Model '{first}' has the same identify value"),
                    );
                }
                None => earlier.push((name, value)),
            }
        }
        if !usable && !device.commands.is_empty() {
            self.push(
                at,
                "Commands need an identify signal, and a model with a value it can read",
            );
        }
    }

    fn readings(&mut self) {
        if let Some(battery) = &self.product.device.battery {
            let at = format!("{}.battery", self.at);
            for (key, reference) in [("level", &battery.level), ("voltage", &battery.voltage)] {
                if let Some(reference) = reference {
                    self.reference(&format!("{at}.{key}"), reference);
                }
            }
            for (key, reference) in [("current", &battery.current), ("power", &battery.power)] {
                let Some(reference) = reference else { continue };
                let field = format!("{at}.{key}");
                let found = self.reference(&field, reference);
                if found.is_some_and(|found| found.signal.signed != Some(true)) {
                    self.push(
                        field,
                        "Needs a signed signal, for positive to give its direction",
                    );
                }
                if battery.positive.is_none() {
                    self.missing(format!("{at}.positive"), "Needed for current and power");
                }
            }
        }
        // Solar flows one way, so its signals are often unsigned.
        for (path, input) in listed_solar(self.product) {
            for (key, reference) in [
                ("level", &input.level),
                ("voltage", &input.voltage),
                ("current", &input.current),
                ("power", &input.power),
            ] {
                if let Some(reference) = reference {
                    self.reference(&format!("{path}.{key}"), reference);
                }
            }
        }
        for (path, total) in energy_totals(self.product) {
            self.reference_in(ENERGY_UNITS, &path, total);
        }
    }

    fn meters(&mut self) {
        for (path, meter) in listed_meters(self.product) {
            for (key, units, reference) in meter_readings(meter) {
                let field = format!("{path}.{key}");
                let found = self.reference_in(units, &field, reference);
                let Some(power) = found.filter(|_| key == "power") else {
                    continue;
                };
                self.unreadable_limits(&power);
                if power.signal.signed == Some(true) && meter.positive.is_none() {
                    let positive = format!("{path}.positive");
                    self.missing(positive, "Needed for a signed power");
                }
            }
        }
    }

    fn capability(&mut self) {
        let Product {
            catalogue,
            node,
            device,
        } = self.product;
        for (name, source) in &device.capability {
            let field = format!("{}.capability.{name}", self.at);
            match source {
                CapabilitySource::Signal(reference) => {
                    if let Some(found) = self.reference(&field, reference) {
                        self.unreadable_limits(&found);
                    }
                }
                CapabilitySource::Watts(_) if device.models.len() > 1 => {
                    self.push(field, "A number is only for a device with one model");
                }
                CapabilitySource::Watts(_) => {}
            }
        }
        let written = written_spans(catalogue);
        for (name, found) in capability_signals(self.product) {
            let ResolvedSignal { frame, signal, .. } = found;
            let field = format!("{}.capability.{name}", self.at);
            if let Err(error @ (CapabilityError::Unit | CapabilityError::Inexact(_))) =
                catalogue.capability(&node.name, name)
            {
                let key = match error {
                    CapabilityError::Inexact(key) => format!(".{key}"),
                    _ => ".unit".to_string(),
                };
                let at = self.signal_field(&found, &key);
                self.push(at, error.to_string());
            }
            // A CAN signal's is reported whether or not a device uses it.
            if let (Protocol::Modbus, Some(min), Some(max)) =
                (frame.protocol, signal.min, signal.max)
                && min > max
            {
                let at = self.signal_field(&found, ".min");
                self.push(at, format!("Min {min} is above max {max}"));
            }
            if Span::of(catalogue, frame, signal)
                .is_some_and(|span| written.iter().any(|w| w.overlaps(&span)))
            {
                self.push(
                    field,
                    "A command writes this register, so it is a setting and not what the device can do",
                );
            }
        }
    }

    fn command(&mut self, name: &str, command: &DeviceCommand) {
        let known = CommandName::parse(name);
        let mut ranges: BTreeMap<FromName, AmountLimits> = BTreeMap::new();
        for (idx, step) in command.steps.iter().enumerate() {
            self.step(
                known,
                &format!("{}.command.{name}.step[{idx}]", self.at),
                step,
                &mut ranges,
            );
        }
        if known == Some(CommandName::LimitOutput) && command.is_in_watts_and_percent() {
            self.push(
                format!("{}.command.{name}", self.at),
                "Use max_output_power or max_output_percent, not both",
            );
        }
    }

    fn step(
        &mut self,
        command: Option<CommandName>,
        path: &str,
        step: &CommandStep,
        ranges: &mut BTreeMap<FromName, AmountLimits>,
    ) {
        let key = step.frame.as_deref();
        let frame = match key.map(|key| self.product.frame(key)) {
            Some(Ok(frame)) => Some(frame),
            Some(Err(error)) => {
                self.bad_reference(path, &error);
                None
            }
            None => {
                self.missing(format!("{path}.frame"), "A step needs a frame");
                None
            }
        };
        if frame.is_some_and(modbus::is_broadcast) {
            self.push(format!("{path}.frame"), StepError::Broadcast.to_string());
        }
        let mut layout = Some(Vec::new());
        for (idx, write) in step.writes.iter().enumerate() {
            let path = format!("{path}.write[{idx}]");
            let source = Source::of(write);
            if let Err(error @ WriteError::UnknownFrom(_)) = &source {
                self.push(format!("{path}.from"), error.to_string());
            }
            let target = frame.and_then(|frame| {
                let found = (self.product.signal(key, write.signal.as_deref()))
                    .map_err(|e| self.bad_reference(&path, &e))
                    .ok()?;
                self.unreadable_limits(&found);
                Target::new(self.product.catalogue, frame, found.signal)
                    .map_err(|e| self.refused(&path, &found, &e))
                    .ok()
                    .map(|target| (found, target))
            });
            let Some((found, target)) = target else {
                layout = None;
                continue;
            };
            if let (Some(layout), Ok(words)) = (&mut layout, target.encode(0)) {
                layout.extend(words);
            }
            let Ok(source) = source else {
                continue;
            };
            let faults = target.faults(command, &source);
            for fault in &faults {
                self.refused(&path, &found, fault);
            }
            let Some((from, unit)) = source.amount().filter(|_| faults.is_empty()) else {
                continue;
            };
            let Ok(limits) = target.limits(from, unit) else {
                continue;
            };
            match ranges.get(&from).map(|earlier| limits.meet(*earlier)) {
                Some(None) => self.push(
                    format!("{path}.from"),
                    format!("No {from} is accepted by every signal it fills in"),
                ),
                both => {
                    ranges.insert(from, both.flatten().unwrap_or(limits));
                }
            }
        }
        if let (Some(frame), Some(layout)) = (frame, layout.filter(|l| !l.is_empty()))
            && let Err(error) = modbus::join(frame, layout)
        {
            self.push(path, error.to_string());
        }
    }

    /// Puts a refused write on the signal where the signal is at fault, else on
    /// the write.
    fn refused(&mut self, path: &str, found: &ResolvedSignal, error: &WriteError) {
        let on_signal = |key: &str| self.signal_field(found, key);
        let marked = self
            .raw_signal(found)
            .and_then(|(_, raw)| get(raw, "writable"))
            .and_then(Value::as_bool)
            == Some(true);
        let field = match error {
            // Reported on the signal's `writable`, or on the limit that can't be read.
            WriteError::ReadOnly(_) | WriteError::NotWritable if marked => return,
            WriteError::NoMin | WriteError::NoMax => {
                let key = if *error == WriteError::NoMin {
                    ".min"
                } else {
                    ".max"
                };
                return self.missing(on_signal(key), error.to_string());
            }
            WriteError::ReadOnly(_) | WriteError::NotWritable | WriteError::NotANumber => {
                format!("{path}.signal")
            }
            WriteError::Address | WriteError::Layout(_) => on_signal(""),
            WriteError::Inexact("value")
            | WriteError::UnknownEnumName(_)
            | WriteError::AmbiguousEnumName(_)
            | WriteError::OffStep(_)
            | WriteError::DoesNotFit(_)
            | WriteError::OutOfRange(_) => format!("{path}.value"),
            WriteError::Inexact(key) => on_signal(&format!(".{key}")),
            WriteError::MinAboveMax { .. } | WriteError::MinOffStep(_) => on_signal(".min"),
            WriteError::MaxOverPercent(_) => on_signal(".max"),
            WriteError::Unit { .. } => on_signal(".unit"),
            _ => format!("{path}.from"),
        };
        self.push(field, error.to_string());
    }
}
