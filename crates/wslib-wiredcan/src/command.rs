//! Command codes, the low byte of a [`CanId`](crate::CanId): every code this crate types.

pub const CAPABILITIES: u8 = 0x00;
pub const HEARTBEAT: u8 = 0x01;
pub const PRESENCE: u8 = 0x05;
pub const LED: u8 = 0x11;
pub const TEMPERATURE: u8 = 0x12;
pub const PRESSURE: u8 = 0x13;
pub const HUMIDITY: u8 = 0x14;
pub const LIGHT: u8 = 0x15;
pub const OUTPUT: u8 = 0x16;
pub const OUTPUTS: u8 = 0x17;
pub const CO2: u8 = 0x18;
pub const VOLTAGE: u8 = 0x32;
pub const ALARM_STATE: u8 = 0x33;
pub const ARM_BULK: u8 = 0x34;
pub const ARM_CHANNEL: u8 = 0x35;
pub const THRESHOLDS: u8 = 0x36;
pub const INPUT_TARGET: u8 = 0x37;
pub const CURRENT: u8 = 0x38;
pub const FAULT_RESET: u8 = 0x40;
pub const CARD_READ: u8 = 0x41;
pub const TOUCH_SETTINGS: u8 = 0xA0;
pub const BLE_POWER: u8 = 0xA3;
pub const BLE_ON_BOOT: u8 = 0xA4;
pub const REPORT_INTERVAL: u8 = 0xA5;
pub const TOUCH: u8 = 0xE0;
pub const OTA: u8 = 0xF0;
pub const OTA_ROLLBACK: u8 = 0xF1;
pub const RESTART: u8 = 0xF2;
pub const ERASE_CONFIG: u8 = 0xF3;
pub const WIFI_START: u8 = 0xF4;
pub const WIFI_STOP: u8 = 0xF5;
pub const PROVISIONING_START: u8 = 0xF6;
pub const PROVISIONING_STOP: u8 = 0xF7;
pub const PROVISIONING_RESET: u8 = 0xF8;
pub const VERSION: u8 = 0xFA;
pub const BUILD: u8 = 0xFB;

/// A command's name, or `None` for a code this crate does not type.
pub fn name(command: u8) -> Option<&'static str> {
    Some(match command {
        CAPABILITIES => "Capabilities",
        HEARTBEAT => "Heartbeat",
        PRESENCE => "Presence",
        LED => "LED",
        TEMPERATURE => "Temperature",
        PRESSURE => "Pressure",
        HUMIDITY => "Humidity",
        LIGHT => "Light",
        OUTPUT => "Output",
        OUTPUTS => "Outputs",
        CO2 => "CO2",
        VOLTAGE => "Voltage",
        ALARM_STATE => "Alarm state",
        ARM_BULK => "Arm bulk",
        ARM_CHANNEL => "Arm channel",
        THRESHOLDS => "Alarm thresholds",
        INPUT_TARGET => "Input target",
        CURRENT => "Current",
        FAULT_RESET => "Fault reset",
        CARD_READ => "Card read",
        TOUCH_SETTINGS => "Touch settings",
        BLE_POWER => "BLE power",
        BLE_ON_BOOT => "BLE on boot",
        REPORT_INTERVAL => "Report interval",
        TOUCH => "Touch",
        OTA => "OTA",
        OTA_ROLLBACK => "OTA rollback",
        RESTART => "Restart",
        ERASE_CONFIG => "Erase config",
        WIFI_START => "Wi-Fi start",
        WIFI_STOP => "Wi-Fi stop",
        PROVISIONING_START => "Provisioning start",
        PROVISIONING_STOP => "Provisioning stop",
        PROVISIONING_RESET => "Provisioning reset",
        VERSION => "Version",
        BUILD => "Build",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_typed_code_has_a_name_and_no_other_does() {
        let named: Vec<u8> = (0..=u8::MAX)
            .filter(|&c| super::name(c).is_some())
            .collect();
        assert_eq!(
            named,
            [
                0x00, 0x01, 0x05, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x32, 0x33, 0x34,
                0x35, 0x36, 0x37, 0x38, 0x40, 0x41, 0xA0, 0xA3, 0xA4, 0xA5, 0xE0, 0xF0, 0xF1, 0xF2,
                0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xFA, 0xFB,
            ]
        );
    }
}
