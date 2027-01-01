//! The names `[device]` gives a meaning to, each served as the file spells it.

use serde::{Deserialize, Serialize};
use wslib_quantity::Unit;

/// Each variant's one doc line is also its description as data.
macro_rules! file_names {
    (
        $(#[$meta:meta])* $name:ident { $(#[doc = $doc:literal] $variant:ident = $text:literal,)* }
        $(#[$list_meta:meta])* $list:ident: $info:ident
    ) => {
        $(#[$meta])*
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[cfg_attr(feature = "ts", derive(ts_rs::TS))]
        #[serde(rename_all = "snake_case")]
        #[non_exhaustive]
        pub enum $name {
            $(#[doc = $doc] $variant,)*
        }

        $(#[$list_meta])*
        pub const $list: &[$info] = &[$($info::of($name::$variant)),*];

        impl $name {
            pub(crate) const ALL: &[Self] = &[$(Self::$variant),*];

            const fn description(self) -> &'static str {
                match self {
                    $(Self::$variant => $doc.trim_ascii(),)*
                }
            }

            /// As the file spells it.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)*
                }
            }

            pub fn parse(name: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|n| n.as_str() == name)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

file_names! {
    /// A command the library knows; [`COMMANDS`] describes each.
    CommandName {
        /// Charge the battery at a given rate.
        Charge = "charge",
        /// Discharge the battery at a given rate, the building first.
        Discharge = "discharge",
        /// Store spare solar, and supply the building before buying.
        SelfConsume = "self_consume",
        /// Let the battery charge, but never discharge.
        ChargeOnly = "charge_only",
        /// Neither charge nor discharge the battery, to keep what it holds.
        Preserve = "preserve",
        /// Hold the panels to the most they may make.
        LimitSolar = "limit_solar",
        /// Hold the inverter to the most it may put out.
        LimitOutput = "limit_output",
    }
    /// Every known command.
    COMMANDS: CommandInfo
}

file_names! {
    /// Where a write's value comes from when the file doesn't fix it;
    /// [`FROM_NAMES`] describes each. The caller fills in every one but `min`.
    FromName {
        /// The rate for this command; the command gives the direction.
        Power = "power",
        /// The most the battery may charge at now.
        MaxChargePower = "max_charge_power",
        /// The most the battery may discharge at now.
        MaxDischargePower = "max_discharge_power",
        /// The most to send to the grid now.
        MaxExportPower = "max_export_power",
        /// The most to take from the grid now.
        MaxImportPower = "max_import_power",
        /// The most the panels may make.
        MaxSolarPower = "max_solar_power",
        /// The most the inverter may put out.
        MaxOutputPower = "max_output_power",
        /// The most the inverter may put out, as a percentage of its rated output.
        MaxOutputPercent = "max_output_percent",
        /// The signal's own min.
        Min = "min",
    }
    /// Every known `from`.
    FROM_NAMES: FromInfo
}

file_names! {
    /// What a device can handle; [`CAPABILITIES`] describes each.
    CapabilityName {
        /// The AC output it is rated for.
        Rated = "rated",
        /// The most the battery can charge at.
        MaxCharge = "max_charge",
        /// The most the battery can discharge at.
        MaxDischarge = "max_discharge",
        /// The most it can take from the grid.
        MaxImport = "max_import",
        /// The most it can send to the grid.
        MaxExport = "max_export",
    }
    /// Every known capability.
    CAPABILITIES: CapabilityInfo
}

file_names! {
    /// A kind of product the library knows; [`KINDS`] describes each.
    KindName {
        /// An inverter, with or without solar panels and a battery of its own.
        Inverter = "inverter",
        /// A high-voltage battery.
        HvBattery = "hv_battery",
        /// A meter of power, energy or both.
        Meter = "meter",
    }
    /// Every known kind.
    KINDS: KindInfo
}

/// The unit an amount is given in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum AmountUnit {
    Watts,
    Percent,
}

impl AmountUnit {
    pub(super) fn unit(self) -> Unit {
        match self {
            AmountUnit::Watts => Unit::W,
            AmountUnit::Percent => Unit::Percent,
        }
    }
}

impl std::fmt::Display for AmountUnit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.unit().fmt(f)
    }
}

impl FromName {
    /// The unit the caller gives it in; `None` for `min`, which the caller never gives.
    pub const fn unit(self) -> Option<AmountUnit> {
        match self {
            FromName::Min => None,
            FromName::MaxOutputPercent => Some(AmountUnit::Percent),
            _ => Some(AmountUnit::Watts),
        }
    }
}

/// A command, what it does, and the `from` names it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct CommandInfo {
    pub name: CommandName,
    pub description: &'static str,
    #[cfg_attr(feature = "ts", ts(as = "Vec<FromName>"))]
    pub takes: &'static [FromName],
}

const FORCED: &[FromName] = &[
    FromName::Power,
    FromName::MaxChargePower,
    FromName::MaxDischargePower,
    FromName::MaxExportPower,
    FromName::MaxImportPower,
    FromName::Min,
];

const UNFORCED: &[FromName] = FORCED.split_at(1).1;

impl CommandInfo {
    const fn of(name: CommandName) -> Self {
        Self {
            name,
            description: name.description(),
            takes: match name {
                CommandName::Charge | CommandName::Discharge => FORCED,
                CommandName::SelfConsume | CommandName::ChargeOnly | CommandName::Preserve => {
                    UNFORCED
                }
                CommandName::LimitSolar => &[FromName::MaxSolarPower, FromName::Min],
                CommandName::LimitOutput => &[
                    FromName::MaxOutputPower,
                    FromName::MaxOutputPercent,
                    FromName::Min,
                ],
            },
        }
    }
}

/// A `from` name, what it means, and its unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct FromInfo {
    pub name: FromName,
    pub description: &'static str,
    /// [`FromName::unit`].
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts", ts(optional))]
    pub unit: Option<AmountUnit>,
}

impl FromInfo {
    const fn of(name: FromName) -> Self {
        Self {
            name,
            description: name.description(),
            unit: name.unit(),
        }
    }
}

/// A capability, what it means, and its unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct CapabilityInfo {
    pub name: CapabilityName,
    pub description: &'static str,
    pub unit: AmountUnit,
}

impl CapabilityInfo {
    const fn of(name: CapabilityName) -> Self {
        Self {
            name,
            description: name.description(),
            unit: AmountUnit::Watts,
        }
    }
}

/// A kind, what it is, and the commands and capabilities it takes. A device of
/// any kind can have a meter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct KindInfo {
    pub name: KindName,
    pub description: &'static str,
    /// None of them over CAN, where no command is supported yet.
    #[cfg_attr(feature = "ts", ts(as = "Vec<CommandName>"))]
    pub commands: &'static [CommandName],
    #[cfg_attr(feature = "ts", ts(as = "Vec<CapabilityName>"))]
    pub capabilities: &'static [CapabilityName],
}

impl KindInfo {
    pub(super) const fn of(name: KindName) -> Self {
        let (commands, capabilities): (&[_], &[_]) = match name {
            KindName::Inverter => (CommandName::ALL, CapabilityName::ALL),
            KindName::HvBattery => (
                &[
                    CommandName::Charge,
                    CommandName::Discharge,
                    CommandName::SelfConsume,
                    CommandName::ChargeOnly,
                    CommandName::Preserve,
                ],
                &[CapabilityName::MaxCharge, CapabilityName::MaxDischarge],
            ),
            KindName::Meter => (&[], &[]),
        };
        Self {
            name,
            description: name.description(),
            commands,
            capabilities,
        }
    }
}

impl CommandName {
    pub(super) fn takes(self, from: FromName) -> bool {
        CommandInfo::of(self).takes.contains(&from)
    }

    /// Whether it holds a limit rather than telling the battery what to do.
    pub(super) fn is_de_rating(self) -> bool {
        matches!(self, CommandName::LimitSolar | CommandName::LimitOutput)
    }
}
