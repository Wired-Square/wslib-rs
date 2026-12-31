//! The names `[device]` gives a meaning to, each served as the file spells it.

use serde::{Deserialize, Serialize};
use wslib_quantity::Unit;

macro_rules! file_names {
    ($(#[$meta:meta])* $name:ident { $($(#[$doc:meta])* $variant:ident = $text:literal,)* }) => {
        $(#[$meta])*
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[cfg_attr(feature = "ts", derive(ts_rs::TS))]
        #[serde(rename_all = "snake_case")]
        #[non_exhaustive]
        pub enum $name {
            $($(#[$doc])* $variant,)*
        }

        impl $name {
            pub const ALL: &[Self] = &[$(Self::$variant),*];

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
        Charge = "charge",
        Discharge = "discharge",
        SelfConsume = "self_consume",
        ChargeOnly = "charge_only",
        Preserve = "preserve",
        LimitSolar = "limit_solar",
        LimitOutput = "limit_output",
    }
}

file_names! {
    /// Where a write's value comes from when the file doesn't fix it. The caller
    /// fills in every one but `min`.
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
        /// The most the inverter may put out, as a percentage of `rated`.
        MaxOutputPercent = "max_output_percent",
        /// The signal's own `min`.
        Min = "min",
    }
}

file_names! {
    /// What a device can handle.
    CapabilityName {
        /// AC output.
        Rated = "rated",
        MaxCharge = "max_charge",
        MaxDischarge = "max_discharge",
        MaxImport = "max_import",
        MaxExport = "max_export",
    }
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
    pub fn unit(self) -> Option<AmountUnit> {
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

/// Every known command.
pub const COMMANDS: &[CommandInfo] = &[
    CommandInfo {
        name: CommandName::Charge,
        description: "Charge the battery at a given rate.",
        takes: FORCED,
    },
    CommandInfo {
        name: CommandName::Discharge,
        description: "Discharge the battery at a given rate, the building first.",
        takes: FORCED,
    },
    CommandInfo {
        name: CommandName::SelfConsume,
        description: "Store spare solar, and supply the building before buying.",
        takes: UNFORCED,
    },
    CommandInfo {
        name: CommandName::ChargeOnly,
        description: "Let the battery charge, but never discharge.",
        takes: UNFORCED,
    },
    CommandInfo {
        name: CommandName::Preserve,
        description: "Neither charge nor discharge the battery, to keep what it holds.",
        takes: UNFORCED,
    },
    CommandInfo {
        name: CommandName::LimitSolar,
        description: "Hold the panels to the most they may make.",
        takes: &[FromName::MaxSolarPower, FromName::Min],
    },
    CommandInfo {
        name: CommandName::LimitOutput,
        description: "Hold the inverter to the most it may put out.",
        takes: &[
            FromName::MaxOutputPower,
            FromName::MaxOutputPercent,
            FromName::Min,
        ],
    },
];

impl CommandName {
    pub(super) fn takes(self, from: FromName) -> bool {
        COMMANDS
            .iter()
            .any(|c| c.name == self && c.takes.contains(&from))
    }

    /// Whether it holds a limit rather than telling the battery what to do.
    pub(super) fn is_de_rating(self) -> bool {
        matches!(self, CommandName::LimitSolar | CommandName::LimitOutput)
    }
}
