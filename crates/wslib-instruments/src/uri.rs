use std::{error::Error, fmt, str::FromStr};

use wslib_can_adapter::{BusKind, BusParseError, form_count, forms_of};
use wslib_framelink_protocol::can_id::{
    DEVICE_ID_BROADCAST, DEVICE_ID_MAX, DeviceIdError, device_id_text, parse_device_id,
};

use crate::{
    gw121::{
        METER_NAME, Target,
        decode::{self, STATUS},
    },
    probe::{Probe, StartError},
    sample::Sample,
    selected::Selected,
    signal::{self, SignalKey},
    wiredreflow::{
        self,
        bus::{
            CanBus, DEVICE_SEPARATOR, PATH_SEPARATOR, SLCAN_PREFIX, SerialPort, name_the_bus,
            port_forms,
        },
        link::WiredReflowProbe,
    },
};

/// The probe forms this build opens.
pub const URI_FORMS: &[&str] = &[
    #[cfg(feature = "ble")]
    "121gw",
    #[cfg(feature = "ble")]
    "121gw:<address-or-name>[/<signal>…]",
    #[cfg(any(
        feature = "can-slcan",
        all(feature = "can-socketcan", target_os = "linux"),
        all(
            any(feature = "can-gsusb", feature = "can-pcan"),
            any(target_os = "macos", target_os = "windows")
        ),
        feature = "can-gvret"
    ))]
    "wiredreflow:<bus>[@<device-id>][/<signal>…]",
];

pub(crate) const CAN_KINDS: &[BusKind] = &[
    #[cfg(feature = "can-socketcan")]
    BusKind::SocketCan,
    #[cfg(feature = "can-slcan")]
    BusKind::Slcan,
    #[cfg(feature = "can-gsusb")]
    BusKind::GsUsb,
    #[cfg(feature = "can-pcan")]
    BusKind::Pcan,
    #[cfg(feature = "can-gvret")]
    BusKind::Gvret,
];
const CAN_FORMS: [&str; form_count(CAN_KINDS)] = forms_of(CAN_KINDS);

/// The `<bus>` forms this build opens.
pub const BUS_FORMS: &[&str] = &CAN_FORMS;

const GW121: &str = "121gw";
const WIREDREFLOW: &str = "wiredreflow";
const SCHEME_SEPARATOR: char = ':';
const SELECTOR_SEPARATOR: char = '/';
const STATUS_OK: &str = "ok";
const LIST_SEPARATOR: &str = ", ";

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProbeUri {
    Gw121 {
        target: Target,
        selected: Vec<SignalKey>,
    },
    WiredReflow {
        bus: CanBus,
        device: Option<u32>,
        selected: Vec<SignalKey>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProbeUriError {
    Unrecognised(String),
    Target(String),
    /// A WiredReflow's bus that doesn't parse; the source is why.
    Bus {
        bus: String,
        source: BusParseError,
    },
    Signal(String),
    /// A selector that is neither one of the probe's signal names, which
    /// `why` lists, nor a signal key; the source is the key's parse error.
    UnknownSignal {
        why: String,
        source: wslib_framelink_protocol::Error,
    },
}

impl fmt::Display for ProbeUriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProbeUriError::Unrecognised(text) => {
                write!(f, "unrecognised probe {text:?}; {}", expected())
            }
            ProbeUriError::Bus { bus, .. } => write!(f, "{bus:?} names no CAN bus"),
            ProbeUriError::Target(why)
            | ProbeUriError::Signal(why)
            | ProbeUriError::UnknownSignal { why, .. } => f.write_str(why),
        }
    }
}

impl Error for ProbeUriError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            ProbeUriError::Bus { source, .. } => Some(source),
            ProbeUriError::UnknownSignal { source, .. } => Some(source),
            ProbeUriError::Unrecognised(_)
            | ProbeUriError::Target(_)
            | ProbeUriError::Signal(_) => None,
        }
    }
}

fn expected() -> String {
    if URI_FORMS.is_empty() {
        return "this build opens no probe; enable `ble` or a `can-*` feature".into();
    }
    let mut forms = format!("expected {}", URI_FORMS.join(LIST_SEPARATOR));
    if !BUS_FORMS.is_empty() {
        forms.push_str(&format!(" (bus: {})", BUS_FORMS.join(LIST_SEPARATOR)));
    }
    forms
}

struct Scheme {
    signals: fn() -> Vec<SignalKey>,
    key_named: fn(&str) -> Option<SignalKey>,
    display_name: fn(&SignalKey) -> Option<&'static str>,
}

const GW121_SCHEME: Scheme = Scheme {
    signals: decode::signals,
    key_named: decode::key_named,
    display_name: decode::display_name,
};

const WIREDREFLOW_SCHEME: Scheme = Scheme {
    signals: wiredreflow::frame::signals,
    key_named: wiredreflow::frame::key_named,
    display_name: wiredreflow::frame::display_name,
};

fn selector(scheme: &Scheme, probe: &str, text: &str) -> Result<SignalKey, ProbeUriError> {
    if text.is_empty() {
        return Err(ProbeUriError::Signal(format!(
            "{probe}: empty signal after '{SELECTOR_SEPARATOR}'"
        )));
    }
    let key = match (scheme.key_named)(text) {
        Some(key) => key,
        None => signal::parse(text).map_err(|source| {
            let names: Vec<&str> = (scheme.signals)()
                .iter()
                .filter_map(|key| (scheme.display_name)(key))
                .collect();
            ProbeUriError::UnknownSignal {
                why: format!(
                    "{text} is not one of {} and not a signal key",
                    names.join(LIST_SEPARATOR)
                ),
                source,
            }
        })?,
    };
    if !(scheme.signals)().contains(&key) {
        return Err(ProbeUriError::Signal(format!(
            "{probe} can't produce {}",
            signal::slug(&key)
        )));
    }
    Ok(key)
}

fn selectors<'a>(
    scheme: &Scheme,
    probe: &str,
    parts: impl Iterator<Item = &'a str>,
) -> Result<Vec<SignalKey>, ProbeUriError> {
    let mut keys = Vec::new();
    for text in parts {
        let key = selector(scheme, probe, text)?;
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    Ok(keys)
}

/// Refuses text holding a control character, which no name or path here needs.
pub(crate) fn without_controls(text: &str) -> Result<&str, String> {
    if text.contains(char::is_control) {
        return Err(format!("{text:?} contains a control character"));
    }
    Ok(text)
}

fn device_id(text: &str) -> Result<u32, ProbeUriError> {
    parse_device_id(text).map_err(|err| match err {
        DeviceIdError::Broadcast => ProbeUriError::Target(format!(
            "{text:?} is the reserved CAN broadcast id ({DEVICE_ID_BROADCAST:X}), \
                 not a WiredReflow device id"
        )),
        _ => ProbeUriError::Target(format!(
            "{text:?} is not a WiredReflow device id (hex, up to {DEVICE_ID_MAX:X}); \
                 the device id is everything after the first '{DEVICE_SEPARATOR}'"
        )),
    })
}

fn corrected_slcan(parts: &[&str]) -> Option<String> {
    (1..=parts.len()).rev().find_map(|at| {
        let (path, signals) = parts.split_at_checked(at)?;
        let written: String = path
            .iter()
            .map(|part| format!("{PATH_SEPARATOR}{part}"))
            .collect();
        let (path_text, device) = match written.split_once(DEVICE_SEPARATOR) {
            Some((path_text, id)) => (path_text, Some(device_id(id).ok()?)),
            None => (written.as_str(), None),
        };
        let port = SerialPort::at(path_text)?;
        if !signals
            .iter()
            .all(|text| selector(&WIREDREFLOW_SCHEME, WIREDREFLOW, text).is_ok())
        {
            return None;
        }
        let mut uri = format!("{WIREDREFLOW}{SCHEME_SEPARATOR}{SLCAN_PREFIX}{port}");
        if let Some(id) = device {
            uri.push(DEVICE_SEPARATOR);
            uri.push_str(&device_id_text(id));
        }
        for text in signals {
            uri.push(SELECTOR_SEPARATOR);
            uri.push_str(text);
        }
        Some(uri)
    })
}

fn slcan_path_refusal(s: &str, parts: &[&str]) -> ProbeUriError {
    let why = match corrected_slcan(parts) {
        Some(uri) => format!("write {uri}"),
        None => format!("name the serial port as {}", port_forms()),
    };
    ProbeUriError::Target(format!("{s}: {why}"))
}

fn after_scheme<'a>(s: &'a str, scheme: &str) -> Option<&'a str> {
    s.split_at_checked(scheme.len())
        .filter(|(head, _)| head.eq_ignore_ascii_case(scheme))
        .and_then(|(_, rest)| rest.strip_prefix(SCHEME_SEPARATOR))
}

impl FromStr for ProbeUri {
    type Err = ProbeUriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case(GW121) {
            return Ok(ProbeUri::Gw121 {
                target: Target::Name(METER_NAME.to_owned()),
                selected: vec![],
            });
        }
        if let Some(rest) = after_scheme(s, GW121) {
            let mut parts = rest.split(SELECTOR_SEPARATOR);
            let target_text = parts.next().unwrap_or_default();
            if target_text.is_empty() {
                return Err(ProbeUriError::Target(format!(
                    "{GW121}{SCHEME_SEPARATOR}<address-or-name> needs an address or name after the colon"
                )));
            }
            let target: Target = target_text.parse().map_err(ProbeUriError::Target)?;
            let probe = format!("{GW121}{SCHEME_SEPARATOR}{target}");
            return Ok(ProbeUri::Gw121 {
                selected: selectors(&GW121_SCHEME, &probe, parts)?,
                target,
            });
        }
        if s.eq_ignore_ascii_case(WIREDREFLOW) {
            return Err(ProbeUriError::Target(format!(
                "{WIREDREFLOW} needs a bus after a colon; {}",
                name_the_bus("it")
            )));
        }
        if let Some(rest) = after_scheme(s, WIREDREFLOW) {
            let mut parts = rest.split(SELECTOR_SEPARATOR).peekable();
            let target = parts.next().unwrap_or_default();
            if target == SLCAN_PREFIX && parts.peek().is_some() {
                let path: Vec<&str> = parts.collect();
                return Err(slcan_path_refusal(s, &path));
            }
            let (bus_text, device) = match target.split_once(DEVICE_SEPARATOR) {
                Some((bus, id)) => (bus, Some(device_id(id)?)),
                None => (target, None),
            };
            let bus: CanBus = bus_text.parse().map_err(|why| match why {
                BusParseError::Empty => ProbeUriError::Target(name_the_bus("the CAN bus")),
                source => ProbeUriError::Bus {
                    bus: bus_text.to_owned(),
                    source,
                },
            })?;
            let probe = format!("{WIREDREFLOW}{SCHEME_SEPARATOR}{target}");
            return Ok(ProbeUri::WiredReflow {
                bus,
                device,
                selected: selectors(&WIREDREFLOW_SCHEME, &probe, parts)?,
            });
        }
        Err(ProbeUriError::Unrecognised(s.to_owned()))
    }
}

impl fmt::Display for ProbeUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProbeUri::Gw121 { target, .. } => write!(f, "{GW121}{SCHEME_SEPARATOR}{target}")?,
            ProbeUri::WiredReflow { bus, device, .. } => {
                write!(f, "{WIREDREFLOW}{SCHEME_SEPARATOR}{bus}")?;
                if let Some(id) = device {
                    write!(f, "{DEVICE_SEPARATOR}{}", device_id_text(*id))?;
                }
            }
        }
        for key in self.selected() {
            write!(f, "{SELECTOR_SEPARATOR}{}", signal::slug(key))?;
        }
        Ok(())
    }
}

impl ProbeUri {
    pub fn selected(&self) -> &[SignalKey] {
        match self {
            ProbeUri::Gw121 { selected, .. } | ProbeUri::WiredReflow { selected, .. } => selected,
        }
    }
}

/// Serialises as its text, which parses back to it.
#[cfg(feature = "serde")]
impl serde::Serialize for ProbeUri {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for ProbeUri {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

pub fn narrowed(probe: Box<dyn Probe>, keys: &[SignalKey]) -> Box<dyn Probe> {
    if keys.is_empty() {
        probe
    } else {
        Box::new(Selected::new(probe, keys.to_vec()))
    }
}

/// A backend this build leaves out fails with
/// [`StartError::FeatureDisabled`].
pub fn open(uri: &ProbeUri) -> Result<Box<dyn Probe>, StartError> {
    let probe: Box<dyn Probe> = match uri {
        #[cfg(feature = "ble")]
        ProbeUri::Gw121 { target, .. } => {
            Box::new(crate::gw121::ble::Gw121Probe::start(target.clone())?)
        }
        #[cfg(not(feature = "ble"))]
        ProbeUri::Gw121 { .. } => {
            return Err(StartError::FeatureDisabled("ble"));
        }
        ProbeUri::WiredReflow { bus, device, .. } => {
            Box::new(WiredReflowProbe::start(bus, *device)?)
        }
    };
    Ok(narrowed(probe, uri.selected()))
}

fn status_text(bits: i64) -> String {
    let flags = decode::status_flags(bits);
    if flags.is_empty() {
        STATUS_OK.into()
    } else {
        flags.join(LIST_SEPARATOR)
    }
}

pub fn value_text(uri: &ProbeUri, sample: &Sample) -> String {
    match uri {
        ProbeUri::Gw121 { .. } if sample.key == STATUS => status_text(sample.value.mantissa),
        ProbeUri::Gw121 { .. } | ProbeUri::WiredReflow { .. } => sample.value.to_string(),
    }
}

#[cfg(test)]
mod tests;
