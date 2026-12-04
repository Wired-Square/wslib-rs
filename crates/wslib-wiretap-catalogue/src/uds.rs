//! A catalogue's UDS tables: `[meta.uds]` for every ECU in the file and
//! `[node.<name>.uds]` for one, the node's entry winning.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use toml::Value;
use wslib_uds::{Dtc, Nrc, Safety, sid};

use crate::model::{Catalogue, Endianness, ValidationError};
use crate::parse::{as_str, endianness_at, get, parse_id, parse_notes};
use crate::validate::err;

/// The tables one ECU's UDS data is named by.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct UdsTables {
    /// By session id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(feature = "ts", ts(as = "BTreeMap<String, UdsEntry>"))]
    pub sessions: BTreeMap<u8, UdsEntry>,
    /// By the seed request's sub-function, which is odd.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(feature = "ts", ts(as = "BTreeMap<String, UdsEntry>"))]
    pub security_levels: BTreeMap<u8, UdsEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(feature = "ts", ts(as = "BTreeMap<String, UdsEntry>"))]
    pub dtcs: BTreeMap<u32, UdsEntry>,
    /// Service ids the standard does not define.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(feature = "ts", ts(as = "BTreeMap<String, UdsService>"))]
    pub services: BTreeMap<u8, UdsService>,
    /// Negative response codes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(feature = "ts", ts(as = "BTreeMap<String, UdsEntry>"))]
    pub nrcs: BTreeMap<u8, UdsEntry>,
}

impl UdsTables {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct UdsEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A vendor service.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct UdsService {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety: Option<DeclaredSafety>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A safety class a catalogue declares for a vendor service: shown to a user,
/// never what a client or scan gates on, which is [`Safety::of`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(rename = "UdsDeclaredSafety"))]
#[serde(transparent)]
pub struct DeclaredSafety(Safety);

impl DeclaredSafety {
    pub const fn new(class: Safety) -> Self {
        Self(class)
    }

    pub const fn class(self) -> Safety {
        self.0
    }
}

/// A request's safety class beside what the catalogue declares for its service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(rename = "UdsServiceSafety"))]
#[serde(rename_all = "camelCase")]
pub struct ServiceSafety {
    /// `wslib_uds`'s class, the only one a send or scan may act on.
    pub class: Safety,
    /// Only ever for a service the standard does not define.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared: Option<DeclaredSafety>,
}

/// How a DTC is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(rename = "UdsDtcFormat"))]
#[serde(rename_all = "lowercase")]
pub enum DtcFormat {
    Iso14229,
    J2012,
}

/// `[meta.uds]`: the tables for every ECU in the file, and its defaults.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct UdsConfig {
    #[serde(default, skip_serializing_if = "UdsTables::is_empty")]
    pub tables: UdsTables,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_byte_order: Option<Endianness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dtc_format: Option<DtcFormat>,
}

impl Catalogue {
    /// What `node`'s tables, else the file's, say of session `session`.
    pub fn uds_session(&self, node: Option<&str>, session: u8) -> Option<&UdsEntry> {
        self.uds_lookup(node, |t| t.sessions.get(&session))
    }

    /// The security level a SecurityAccess sub-function belongs to: a seed
    /// request's own, a key's the seed request's before it.
    pub fn uds_security_level(&self, node: Option<&str>, sub_function: u8) -> Option<&UdsEntry> {
        let seed = sub_function & 0x7F;
        let seed = if seed.is_multiple_of(2) {
            seed.checked_sub(1)?
        } else {
            seed
        };
        self.uds_lookup(node, |t| t.security_levels.get(&seed))
    }

    pub fn uds_dtc(&self, node: Option<&str>, dtc: Dtc) -> Option<&UdsEntry> {
        self.uds_lookup(node, |t| t.dtcs.get(&dtc.value()))
    }

    /// `None` for every id that is not a vendor service's.
    pub fn uds_service(&self, node: Option<&str>, service: u8) -> Option<&UdsService> {
        if !is_vendor_service(service) {
            return None;
        }
        self.uds_lookup(node, |t| t.services.get(&service))
    }

    pub fn uds_nrc(&self, node: Option<&str>, nrc: Nrc) -> Option<&UdsEntry> {
        self.uds_lookup(node, |t| t.nrcs.get(&nrc.0))
    }

    /// `request`'s class, with the catalogue's declaration for a vendor service beside it.
    pub fn uds_safety(&self, node: Option<&str>, request: &[u8]) -> ServiceSafety {
        ServiceSafety {
            class: Safety::of(request),
            declared: request
                .first()
                .and_then(|&service| self.uds_service(node, service))
                .and_then(|s| s.safety),
        }
    }

    fn uds_lookup<'a, T>(
        &'a self,
        node: Option<&str>,
        pick: impl Fn(&'a UdsTables) -> Option<&'a T>,
    ) -> Option<&'a T> {
        let own = node
            .and_then(|name| self.nodes.iter().find(|n| n.name == name))
            .and_then(|n| n.uds.as_ref());
        own.and_then(&pick)
            .or_else(|| self.uds.as_ref().and_then(|u| pick(&u.tables)))
    }
}

pub(crate) fn parse_uds_config(root: &Value) -> Option<UdsConfig> {
    let section = get(root, "meta").and_then(|m| get(m, "uds"))?;
    let config = UdsConfig {
        tables: parse_uds_tables(section).unwrap_or_default(),
        default_byte_order: endianness_at(section, "default_byte_order"),
        dtc_format: as_str(section, "dtc_format").and_then(parse_dtc_format),
    };
    (config != UdsConfig::default()).then_some(config)
}

/// An entry under a key a table cannot hold is dropped, for [`validate_uds`] to report.
pub(crate) fn parse_uds_tables(uds: &Value) -> Option<UdsTables> {
    let tables = UdsTables {
        sessions: entries(uds, "session", entry),
        security_levels: entries(uds, "security", entry),
        dtcs: entries(uds, "dtc", entry),
        services: entries(uds, "service", |body| UdsService {
            name: name(body),
            safety: as_str(body, "safety").and_then(parse_safety),
            notes: parse_notes(body),
        }),
        nrcs: entries(uds, "nrc", entry),
    };
    (!tables.is_empty()).then_some(tables)
}

/// The entries whose key fits `table`'s rule in [`TABLES`].
fn entries<K: TryFrom<u32> + Ord, T>(
    uds: &Value,
    table: &str,
    value: impl Fn(&Value) -> T,
) -> BTreeMap<K, T> {
    let fits = rule(table).1;
    let Some(table) = get(uds, table).and_then(Value::as_table) else {
        return BTreeMap::new();
    };
    table
        .iter()
        .filter_map(|(k, body)| {
            let key = parse_id(k).filter(|&k| fits(k))?;
            Some((K::try_from(key).ok()?, value(body)))
        })
        .collect()
}

fn name(body: &Value) -> Option<String> {
    as_str(body, "name").map(str::to_string)
}

fn entry(body: &Value) -> UdsEntry {
    UdsEntry {
        name: name(body),
        notes: parse_notes(body),
    }
}

/// A byte that can start a request: not a response's id (bit 6 set), and not
/// 0x3F or 0xBF, whose positive responses would be 0x7F and 0xFF.
pub(crate) fn is_request_service(id: u8) -> bool {
    id & 0x40 == 0 && id & 0x3F != 0x3F
}

/// ISO 14229-1's services, and OBD's legislated ones, 0x00 to 0x0F.
pub(crate) fn is_standard_service(id: u8) -> bool {
    id <= 0x0F || sid::name(id).is_some()
}

pub(crate) fn is_vendor_service(id: u8) -> bool {
    is_request_service(id) && !is_standard_service(id)
}

pub(crate) fn is_session(id: u32) -> bool {
    (1..=0x7F).contains(&id)
}

/// A seed request's sub-function, which names a security level.
pub(crate) fn is_security_level(id: u32) -> bool {
    is_session(id) && id % 2 == 1
}

fn byte(key: u32) -> Option<u8> {
    u8::try_from(key).ok()
}

fn dtc(key: u32) -> Option<u32> {
    Dtc::new(key).ok().map(Dtc::value)
}

fn parse_safety(s: &str) -> Option<DeclaredSafety> {
    [Safety::ReadOnly, Safety::StateChanging, Safety::Destructive]
        .into_iter()
        .find(|&class| safety_tag(class) == s)
        .map(DeclaredSafety)
}

/// A class as a catalogue file writes it.
pub(crate) fn safety_tag(class: Safety) -> &'static str {
    match class {
        Safety::ReadOnly => "read_only",
        Safety::StateChanging => "state_changing",
        Safety::Destructive => "destructive",
    }
}

impl DtcFormat {
    /// As a catalogue file writes it.
    pub(crate) fn toml_name(self) -> &'static str {
        match self {
            DtcFormat::Iso14229 => "iso14229",
            DtcFormat::J2012 => "j2012",
        }
    }
}

fn parse_dtc_format(s: &str) -> Option<DtcFormat> {
    [DtcFormat::Iso14229, DtcFormat::J2012]
        .into_iter()
        .find(|f| f.toml_name() == s)
}

/// A table, whether a key fits it, and the rule a key that does not breaks.
type KeyRule = (&'static str, fn(u32) -> bool, &'static str);

const TABLES: [KeyRule; 5] = [
    ("session", is_session, "a session id is 0x01 to 0x7F"),
    (
        "security",
        is_security_level,
        "a security level is its seed request's sub-function, odd and 0x01 to 0x7F",
    ),
    (
        "dtc",
        |k| dtc(k).is_some(),
        "a DTC is three bytes, at most 0xFFFFFF",
    ),
    (
        "service",
        |k| byte(k).is_some_and(is_vendor_service),
        "only a vendor service is declared: a request service id that neither ISO 14229-1 nor OBD (0x00 to 0x0F) defines",
    ),
    (
        "nrc",
        |k| byte(k).is_some(),
        "a negative response code is a byte",
    ),
];

pub(crate) fn rule(table: &str) -> KeyRule {
    TABLES
        .into_iter()
        .find(|(name, ..)| *name == table)
        .expect("a rule per table")
}

/// `[meta.uds]` and each `[node.<name>.uds]`: what the parser drops or reads as absent.
pub(crate) fn validate_uds(root: &toml::Table, errors: &mut Vec<ValidationError>) {
    if let Some(meta) = root.get("meta").and_then(|m| m.get("uds"))
        && validate_tables("meta.uds", meta, errors)
    {
        if meta.get("default_byte_order").is_some()
            && endianness_at(meta, "default_byte_order").is_none()
        {
            errors.push(err(
                "meta.uds.default_byte_order",
                "default_byte_order must be 'big' or 'little'",
            ));
        }
        if meta
            .get("dtc_format")
            .is_some_and(|f| f.as_str().and_then(parse_dtc_format).is_none())
        {
            errors.push(err(
                "meta.uds.dtc_format",
                "dtc_format must be 'iso14229' or 'j2012'",
            ));
        }
    }
    let nodes = root.get("node").and_then(Value::as_table);
    for (name, node) in nodes.into_iter().flatten() {
        let Some(uds) = node.get("uds") else { continue };
        let prefix = format!("node.{name}.uds");
        if !validate_tables(&prefix, uds, errors) {
            continue;
        }
        for key in ["default_byte_order", "dtc_format"] {
            if uds.get(key).is_some() {
                errors.push(err(
                    format!("{prefix}.{key}"),
                    format!("{key} is set for the whole file, in [meta.uds]"),
                ));
            }
        }
    }
}

/// False when `uds` is not a table, which is reported.
fn validate_tables(prefix: &str, uds: &Value, errors: &mut Vec<ValidationError>) -> bool {
    if !uds.is_table() {
        errors.push(err(prefix, "uds must be a table"));
        return false;
    }
    for (table, fits, rule) in TABLES {
        let Some(entries) = uds.get(table) else {
            continue;
        };
        let Some(entries) = entries.as_table() else {
            errors.push(err(
                format!("{prefix}.{table}"),
                format!("{table} must be a table of entries"),
            ));
            continue;
        };
        let mut spelt = HashMap::new();
        for (key, body) in entries {
            let field = format!("{prefix}.{table}.{key}");
            match parse_id(key) {
                None => errors.push(err(
                    &field,
                    format!("'{key}' must be a number, as \"0x10\" or \"16\""),
                )),
                Some(k) if !fits(k) => errors.push(err(&field, rule)),
                Some(k) => {
                    if let Some(first) = spelt.insert(k, key) {
                        errors.push(err(
                            &field,
                            format!("'{first}' is the same key; only one is read"),
                        ));
                    }
                }
            }
            if !body.is_table() {
                errors.push(err(field, "An entry must be a table"));
                continue;
            }
            if body.get("name").is_some_and(|n| !n.is_str()) {
                errors.push(err(format!("{field}.name"), "name must be a string"));
            }
            let Some(safety) = body.get("safety") else {
                continue;
            };
            let field = format!("{field}.safety");
            let service = parse_id(key).and_then(byte).filter(|_| table == "service");
            let message = match service {
                Some(s) if is_standard_service(s) => {
                    "The standard classes this service; a catalogue cannot"
                }
                Some(s) if is_vendor_service(s) => {
                    if safety.as_str().and_then(parse_safety).is_some() {
                        continue;
                    }
                    "safety must be 'read_only', 'state_changing' or 'destructive'"
                }
                _ => "safety is declared only for a vendor service",
            };
            errors.push(err(field, message));
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::validate;

    const CATALOGUE: &str = r#"
[meta]
name = "x"
[meta.uds]
dtc_format = "j2012"
[meta.uds.session."0x03"]
name = "extended"
[meta.uds.session."0x60"]
name = "vendor"
[meta.uds.security."0x01"]
name = "file-wide"
[meta.uds.dtc."0x0A1F00"]
name = "Contactor stuck"
[meta.uds.service."0xBA"]
name = "Vendor log read"
safety = "read_only"
[meta.uds.nrc."0xF3"]
name = "Pack too hot"
[node.BMS.uds.session."0x03"]
name = "BMS extended"
notes = "Times out after 2 s"
[node.BMS.uds.service."0xBB"]
name = "Vendor erase"
[node.PCS]
"#;

    fn catalogue() -> Catalogue {
        Catalogue::parse(CATALOGUE).unwrap()
    }

    fn name(entry: Option<&UdsEntry>) -> Option<&str> {
        entry.and_then(|e| e.name.as_deref())
    }

    #[test]
    fn a_node_entry_wins_over_the_files() {
        let c = catalogue();
        assert_eq!(name(c.uds_session(Some("BMS"), 3)), Some("BMS extended"));
        assert_eq!(
            c.uds_session(Some("BMS"), 3).unwrap().notes,
            ["Times out after 2 s"]
        );
        assert_eq!(name(c.uds_session(Some("PCS"), 3)), Some("extended"));
        assert_eq!(name(c.uds_session(None, 3)), Some("extended"));
        assert_eq!(name(c.uds_session(Some("BMS"), 0x60)), Some("vendor"));
        assert_eq!(name(c.uds_session(Some("nobody"), 3)), Some("extended"));
        assert!(c.uds_session(Some("BMS"), 2).is_none());
    }

    #[test]
    fn every_table_is_looked_up() {
        let c = catalogue();
        let dtc = Dtc::new(0x0A1F00).unwrap();
        assert_eq!(name(c.uds_dtc(Some("BMS"), dtc)), Some("Contactor stuck"));
        assert_eq!(
            name(c.uds_nrc(Some("BMS"), Nrc(0xF3))),
            Some("Pack too hot")
        );
        let service = |node, id| c.uds_service(node, id).and_then(|s| s.name.as_deref());
        assert_eq!(service(Some("BMS"), 0xBB), Some("Vendor erase"));
        assert_eq!(service(Some("PCS"), 0xBB), None);
        assert_eq!(service(Some("PCS"), 0xBA), Some("Vendor log read"));
        let config = c.uds.as_ref().unwrap();
        assert_eq!(config.dtc_format, Some(DtcFormat::J2012));
    }

    #[test]
    fn a_key_request_names_the_level_of_its_seed_request() {
        let c = catalogue();
        for sub_function in [0x01, 0x02, 0x81] {
            assert_eq!(
                name(c.uds_security_level(None, sub_function)),
                Some("file-wide"),
                "{sub_function:#X}"
            );
        }
        assert!(c.uds_security_level(None, 0x03).is_none());
        assert!(c.uds_security_level(None, 0x00).is_none());
    }

    #[test]
    fn a_declared_class_stands_beside_the_librarys_and_never_replaces_it() {
        let c = catalogue();
        let vendor = c.uds_safety(Some("BMS"), &[0xBA, 0x01]);
        assert_eq!(vendor.class, Safety::Destructive);
        assert_eq!(
            vendor.declared.map(DeclaredSafety::class),
            Some(Safety::ReadOnly)
        );
        assert_eq!(c.uds_safety(Some("BMS"), &[0xBB]).declared, None);
        let standard = c.uds_safety(None, &[0x22, 0xF1, 0x90]);
        assert_eq!(
            standard,
            ServiceSafety {
                class: Safety::ReadOnly,
                declared: None
            }
        );
    }

    #[test]
    fn a_vendor_service_is_a_request_service_id_no_standard_defines() {
        let vendor: Vec<u8> = (0..=0xFF).filter(|&id| is_vendor_service(id)).collect();
        assert!([0x3B, 0xBA, 0xBE].iter().all(|id| vendor.contains(id)));
        for id in [
            0x00, 0x01, 0x0F, 0x22, 0x3F, 0x62, 0x7F, 0x85, 0xBF, 0xC5, 0xFF,
        ] {
            assert!(!vendor.contains(&id), "{id:#04X}");
        }
        assert!(
            vendor
                .iter()
                .all(|id| id & 0x40 == 0 && sid::name(*id).is_none())
        );
    }

    #[test]
    fn a_service_entry_on_an_id_that_is_no_vendor_service_is_reported_and_never_served() {
        for id in [0x01, 0x3F, 0x62, 0x7F, 0xC5] {
            let text = format!(
                "[meta]\nname = \"x\"\n[meta.uds.service.\"0x{id:02X}\"]\nname = \"ours\"\nsafety = \"read_only\"\n"
            );
            let c = Catalogue::parse(&text).unwrap();
            assert_eq!(c.uds_safety(None, &[id]).declared, None, "{id:#04X}");
            assert!(c.uds_service(None, id).is_none(), "{id:#04X}");
            assert_eq!(validate(&text).len(), 2, "{id:#04X}");
        }
        let mut c = catalogue();
        let tables = &mut c.uds.as_mut().unwrap().tables;
        tables.services.insert(0x62, UdsService::default());
        assert!(c.uds_service(None, 0x62).is_none());
    }

    #[test]
    fn a_uds_key_that_is_not_a_table_is_reported() {
        let findings = |text: &str| -> Vec<String> {
            validate(text)
                .into_iter()
                .map(|f| format!("{}: {}", f.field, f.message))
                .collect()
        };
        assert_eq!(
            findings("[meta]\nname = \"x\"\nuds = 5\n"),
            ["meta.uds: uds must be a table"]
        );
        assert_eq!(
            findings("[meta]\nname = \"x\"\n[node.BMS]\nuds = \"tables\"\n"),
            ["node.BMS.uds: uds must be a table"]
        );
    }

    #[test]
    fn two_spellings_of_one_key_are_reported() {
        let text = "[meta]\nname = \"x\"\n[meta.uds.session.\"3\"]\nname = \"a\"\n[meta.uds.session.\"0x03\"]\nname = \"b\"\n";
        let findings: Vec<String> = validate(text)
            .into_iter()
            .map(|f| format!("{}: {}", f.field, f.message))
            .collect();
        assert_eq!(
            findings,
            ["meta.uds.session.3: '0x03' is the same key; only one is read"]
        );
    }

    #[test]
    fn a_standard_service_is_never_declared_even_in_a_served_model() {
        let mut c = catalogue();
        let config = c.uds.as_mut().unwrap();
        config.tables.services.insert(
            0x2E,
            UdsService {
                safety: Some(DeclaredSafety::new(Safety::ReadOnly)),
                ..Default::default()
            },
        );
        let write = c.uds_safety(None, &[0x2E, 0xF1, 0x90, 0x00]);
        assert_eq!((write.class, write.declared), (Safety::Destructive, None));
        assert!(c.uds_service(None, 0x2E).is_none());
    }

    #[test]
    fn a_bad_entry_is_dropped_and_reported_and_its_table_kept() {
        let text = r#"
[meta]
name = "x"
[meta.uds]
default_byte_order = "middle"
dtc_format = "obd"
[meta.uds.session."0x03"]
name = "extended"
[meta.uds.session."0x80"]
name = "too wide"
[meta.uds.session.extended]
name = "not a number"
[meta.uds.security."0x02"]
name = "a key"
[meta.uds.dtc."0x1000000"]
[meta.uds.service."0x22"]
name = "ours"
safety = "read_only"
[meta.uds.service."0xBA"]
safety = "harmless"
[meta.uds.nrc."0x31"]
name = 7
safety = "read_only"
[node.BMS.uds]
dtc_format = "j2012"
[node.BMS.uds.service."0x2E"]
name = "ours too"
"#;
        let c = Catalogue::parse(text).unwrap();
        let tables = &c.uds.as_ref().unwrap().tables;
        assert_eq!(tables.sessions.keys().collect::<Vec<_>>(), [&3]);
        assert!(tables.security_levels.is_empty() && tables.dtcs.is_empty());
        assert_eq!(tables.services.keys().collect::<Vec<_>>(), [&0xBA]);
        assert_eq!(tables.services[&0xBA].safety, None);
        assert!(c.nodes[0].uds.is_none());

        let findings: Vec<String> = validate(text)
            .into_iter()
            .map(|f| format!("{}: {}", f.field, f.message))
            .collect();
        assert_eq!(
            findings,
            [
                "meta.uds.session.0x80: a session id is 0x01 to 0x7F",
                "meta.uds.session.extended: 'extended' must be a number, as \"0x10\" or \"16\"",
                "meta.uds.security.0x02: a security level is its seed request's sub-function, odd and 0x01 to 0x7F",
                "meta.uds.dtc.0x1000000: a DTC is three bytes, at most 0xFFFFFF",
                "meta.uds.service.0x22: only a vendor service is declared: a request service id that neither ISO 14229-1 nor OBD (0x00 to 0x0F) defines",
                "meta.uds.service.0x22.safety: The standard classes this service; a catalogue cannot",
                "meta.uds.service.0xBA.safety: safety must be 'read_only', 'state_changing' or 'destructive'",
                "meta.uds.nrc.0x31.name: name must be a string",
                "meta.uds.nrc.0x31.safety: safety is declared only for a vendor service",
                "meta.uds.default_byte_order: default_byte_order must be 'big' or 'little'",
                "meta.uds.dtc_format: dtc_format must be 'iso14229' or 'j2012'",
                "node.BMS.uds.service.0x2E: only a vendor service is declared: a request service id that neither ISO 14229-1 nor OBD (0x00 to 0x0F) defines",
                "node.BMS.uds.dtc_format: dtc_format is set for the whole file, in [meta.uds]",
            ]
        );
    }

    #[test]
    fn edits_to_a_node_and_to_meta_leave_the_uds_tables_alone() {
        let ops: Vec<crate::edit::EditOp> = serde_json::from_value(serde_json::json!([
            {
                "op": "SetTable",
                "path": ["node", "BMS"],
                "value": { "notes": "Pack ECU" },
                "managed_keys": ["device_address", "notes"],
            },
            { "op": "SetMeta", "meta": { "name": "y", "version": 2 } },
            { "op": "DeleteAtPath", "path": ["node", "PCS"] },
        ]))
        .unwrap();
        let edited = crate::edit::apply_edits(CATALOGUE, &ops).unwrap();
        let (before, after) = (catalogue(), Catalogue::parse(&edited).unwrap());
        assert_eq!(after.uds, before.uds);
        assert_eq!(after.nodes[0].notes, ["Pack ECU"]);
        assert_eq!(after.nodes[0].uds, before.nodes[0].uds);
    }

    #[test]
    fn the_tables_are_served_camel_case_and_read_back() {
        let c = catalogue();
        let json = serde_json::to_value(&c).unwrap();
        assert_eq!(
            json["uds"]["tables"]["services"]["186"],
            serde_json::json!({ "name": "Vendor log read", "safety": "readOnly" })
        );
        assert_eq!(json["uds"]["dtcFormat"], "j2012");
        assert_eq!(
            json["uds"]["tables"]["securityLevels"]["1"]["name"],
            "file-wide"
        );
        assert_eq!(
            json["nodes"][0]["uds"]["sessions"]["3"]["name"],
            "BMS extended"
        );
        assert_eq!(serde_json::from_value::<Catalogue>(json).unwrap(), c);
    }
}
