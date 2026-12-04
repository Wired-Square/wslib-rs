//! The WiredReader firmware's own dispatcher tests, byte for byte (WiredReader-firmware 3fd20c7,
//! core/tests/can_protocol). Its device is at address 0xD2F0C.

use wslib_wiredcan::{
    AlarmChannel, AlarmInputState, AlarmThresholds, BlePower, BuildStamp, Capabilities,
    CapabilityFlags, DeviceType, FirmwareVersion, Level, Profile, Report, Request, Temperature,
    Thresholds, Voltage, Wiegand26,
};

use AlarmInputState::{ContactClosed, ContactOpen, OpenCircuit, ShortCircuit};

const ADDRESS: u32 = 0xD_2F0C;

fn profile() -> Profile {
    DeviceType::WiredReader.profile_at(FirmwareVersion::new(0, 1, 36))
}

fn sends(request: Request, command: u8, data: &[u8]) {
    let frame = request.frame(ADDRESS, &profile());
    assert_eq!(
        frame,
        Ok((0x1D2F_0C00 | u32::from(command), data.to_vec())),
        "{request:?}"
    );
}

fn replies(command: u8, data: &[u8], report: Report) {
    assert_eq!(
        Report::decode(command, data, &profile()),
        Ok(report.clone()),
        "{command:#04x} {data:02x?}"
    );
    assert_eq!(
        report.encode(&profile()),
        Ok((command, data.to_vec())),
        "{report:?}"
    );
}

fn mv(short: u16, contact: u16, open: u16) -> AlarmThresholds {
    AlarmThresholds::Millivolts(Thresholds {
        short,
        contact,
        open,
    })
}

fn alarm_state(first: [AlarmChannel; 3]) -> Report {
    let mut inputs = [AlarmChannel {
        state: ShortCircuit,
        armed: false,
        alarm: false,
    }; 16];
    inputs[..3].copy_from_slice(&first);
    Report::AlarmState(inputs)
}

#[test]
fn capabilities_are_flags_type_and_version_big_endian() {
    sends(Request::Capabilities, 0x00, &[]);
    let caps = |flags, firmware| Capabilities {
        flags: CapabilityFlags(flags),
        device_type: 0x04,
        firmware,
    };
    replies(
        0x00,
        &[0x3A, 0xA4, 0x04, 0x00, 0x01, 0x00, 0x21],
        Report::Capabilities(caps(0x3AA4, FirmwareVersion::new(0, 1, 33))),
    );
    replies(
        0x00,
        &[0x12, 0x34, 0x04, 0x02, 0x03, 0x04, 0x56],
        Report::Capabilities(caps(0x1234, FirmwareVersion::new(2, 3, 0x0456))),
    );
    let flags = CapabilityFlags(0x3AA4);
    let named = CapabilityFlags::IVP
        | CapabilityFlags::RFID
        | CapabilityFlags::TEMPERATURE
        | CapabilityFlags::SWITCH_OUTPUTS
        | CapabilityFlags::ALARM_INPUTS
        | CapabilityFlags::WIFI
        | CapabilityFlags::LEDS;
    assert_eq!(flags, named);
}

#[test]
fn a_reader_announces_0x38a0_temperature_switch_outputs_alarm_inputs_ivp_and_rfid() {
    assert_eq!(
        CapabilityFlags(0x38A0),
        CapabilityFlags::TEMPERATURE
            | CapabilityFlags::SWITCH_OUTPUTS
            | CapabilityFlags::ALARM_INPUTS
            | CapabilityFlags::IVP
            | CapabilityFlags::RFID
    );
}

#[test]
fn presence_is_one_byte() {
    sends(Request::Presence, 0x05, &[]);
    replies(0x05, &[0x00], Report::Presence { present: false });
    replies(0x05, &[0x01], Report::Presence { present: true });
}

#[test]
fn an_output_is_its_channel_and_the_state_read_back() {
    for (output, on) in [(1, true), (0, false), (2, true), (4, true), (5, true)] {
        sends(
            Request::SetOutput { output, on },
            0x16,
            &[output, u8::from(on)],
        );
    }
    replies(
        0x16,
        &[0x01, 0x01],
        Report::Output {
            output: 1,
            on: true,
        },
    );
    replies(
        0x16,
        &[0x00, 0x00],
        Report::Output {
            output: 0,
            on: false,
        },
    );
    replies(
        0x16,
        &[0x02, 0x00],
        Report::Output {
            output: 2,
            on: false,
        },
    );
}

#[test]
fn the_outputs_bitmap_is_byte_0_with_outputs_0_1_2_4_5() {
    sends(Request::SetOutputs { bitmap: 0x37 }, 0x17, &[0x37, 0, 0, 0]);
    sends(Request::SetOutputs { bitmap: 0x02 }, 0x17, &[0x02, 0, 0, 0]);
    replies(0x17, &[0x37, 0, 0, 0], Report::Outputs { bitmap: 0x37 });
    replies(0x17, &[0x00, 0, 0, 0], Report::Outputs { bitmap: 0 });
    assert_eq!(profile().outputs, 0x37);
}

#[test]
fn a_fault_reset_is_answered_empty() {
    sends(Request::FaultReset, 0x40, &[]);
    replies(0x40, &[], Report::FaultReset);
}

#[test]
fn voltage_inputs_are_one_based_on_the_wire_and_channel_0_is_the_supply() {
    sends(Request::Voltage { input: 0 }, 0x32, &[0x01]);
    sends(Request::Voltage { input: 2 }, 0x32, &[0x03]);
    let input = |input, millivolts| {
        Report::Voltage(Voltage::Input {
            input,
            level: Level::Millivolts(millivolts),
        })
    };
    replies(0x32, &[0x01, 0x00, 0x00, 0x03, 0x90], input(0, 912));
    replies(0x32, &[0x03, 0x00, 0x00, 0x01, 0x2C], input(2, 300));
    replies(0x32, &[0x02, 0x80, 0x00, 0x00, 0x00], input(1, i32::MIN));
    replies(
        0x32,
        &[0x00, 0x00, 0x00, 0x2E, 0xE0],
        Report::Voltage(Voltage::Supply { millivolts: 12000 }),
    );
}

#[test]
fn alarm_state_packs_input_0_in_the_high_nibble() {
    sends(Request::AlarmState, 0x33, &[]);
    let channel = |state, armed, alarm| AlarmChannel {
        state,
        armed,
        alarm,
    };
    replies(
        0x33,
        &[0x6D, 0, 0, 0, 0, 0, 0, 0],
        alarm_state([
            channel(ContactOpen, true, false),
            channel(ContactClosed, true, true),
            channel(ShortCircuit, false, false),
        ]),
    );
    replies(
        0x33,
        &[0x66, 0xD0, 0, 0, 0, 0, 0, 0],
        alarm_state([
            channel(ContactOpen, true, false),
            channel(ContactOpen, true, false),
            channel(ContactClosed, true, true),
        ]),
    );
}

#[test]
fn arm_bulk_is_a_little_endian_bitmap() {
    sends(Request::Armed, 0x34, &[]);
    sends(Request::SetArmed { bitmap: 0x0005 }, 0x34, &[0x05, 0x00]);
    replies(0x34, &[0x07, 0x00], Report::Armed { bitmap: 0x0007 });
    replies(0x34, &[0x05, 0x00], Report::Armed { bitmap: 0x0005 });
    replies(0x34, &[0x00, 0x00], Report::Armed { bitmap: 0 });
}

#[test]
fn arm_channel_is_queried_with_one_byte_and_set_with_two() {
    sends(
        Request::SetArmChannel {
            input: 1,
            armed: false,
        },
        0x35,
        &[0x01, 0x00],
    );
    sends(
        Request::SetArmChannel {
            input: 1,
            armed: true,
        },
        0x35,
        &[0x01, 0x01],
    );
    sends(Request::ArmChannel { input: 2 }, 0x35, &[0x02]);
    replies(
        0x35,
        &[0x01, 0x00],
        Report::ArmChannel {
            input: 1,
            armed: false,
        },
    );
    replies(
        0x35,
        &[0x02, 0x00],
        Report::ArmChannel {
            input: 2,
            armed: false,
        },
    );
    replies(
        0x35,
        &[0x02, 0x01],
        Report::ArmChannel {
            input: 2,
            armed: true,
        },
    );
}

#[test]
fn thresholds_are_three_big_endian_millivolts_queried_with_one_byte_and_set_with_seven() {
    sends(Request::Thresholds { input: 2 }, 0x36, &[0x02]);
    let set = Request::SetThresholds {
        input: 1,
        thresholds: mv(0x0123, 0x0456, 0x0789),
    };
    sends(set, 0x36, &[0x01, 0x01, 0x23, 0x04, 0x56, 0x07, 0x89]);
    replies(
        0x36,
        &[0x02, 0x02, 0x40, 0x03, 0x50, 0x04, 0xB0],
        Report::Thresholds {
            input: 2,
            thresholds: mv(576, 848, 1200),
        },
    );
    replies(
        0x36,
        &[0x01, 0x01, 0x23, 0x04, 0x56, 0x07, 0x89],
        Report::Thresholds {
            input: 1,
            thresholds: mv(0x0123, 0x0456, 0x0789),
        },
    );
}

#[test]
fn default_thresholds_are_576_848_1200_mv() {
    assert_eq!(
        profile().alarm.unwrap().default_thresholds,
        mv(576, 848, 1200)
    );
}

#[test]
fn setting_one_target_is_answered_with_the_inputs_state() {
    sends(
        Request::SetTarget {
            input: 1,
            target: ContactClosed,
        },
        0x37,
        &[0x01, 0x01],
    );
    replies(
        0x37,
        &[0x01, 0x02],
        Report::InputState {
            input: 1,
            state: ContactOpen,
        },
    );
    replies(
        0x37,
        &[0x05, 0x00],
        Report::InputState {
            input: 5,
            state: ShortCircuit,
        },
    );
}

#[test]
fn the_target_map_packs_three_inputs_from_bit_4() {
    sends(Request::Targets, 0x37, &[]);
    sends(
        Request::SetTargets(vec![ContactClosed, ContactOpen, OpenCircuit]),
        0x37,
        &[0x1B, 0, 0, 0],
    );
    replies(
        0x37,
        &[0x1B, 0, 0, 0],
        Report::Targets(vec![ContactClosed, ContactOpen, OpenCircuit]),
    );
    replies(
        0x37,
        &[0x2A, 0, 0, 0],
        Report::Targets(vec![ContactOpen; 3]),
    );
}

#[test]
fn ble_power_and_ble_on_boot() {
    sends(Request::BlePower, 0xA3, &[]);
    let power = BlePower {
        advertising: 1,
        connection: 2,
        fallback: 3,
    };
    sends(Request::SetBlePower(power), 0xA3, &[0x01, 0x02, 0x03]);
    replies(0xA3, &[0x01, 0x02, 0x03], Report::BlePower(power));
    replies(
        0xA3,
        &[0x07, 0x06, 0x05],
        Report::BlePower(BlePower {
            advertising: 7,
            connection: 6,
            fallback: 5,
        }),
    );
    sends(Request::BleOnBoot, 0xA4, &[]);
    sends(Request::SetBleOnBoot { enabled: false }, 0xA4, &[0x00]);
    replies(0xA4, &[0x01], Report::BleOnBoot { enabled: true });
    replies(0xA4, &[0x00], Report::BleOnBoot { enabled: false });
}

#[test]
fn version_and_build() {
    sends(Request::Version, 0xFA, &[]);
    sends(Request::Build, 0xFB, &[]);
    replies(
        0xFA,
        &[0x00, 0x01, 0x00, 0x21],
        Report::Version(FirmwareVersion::new(0, 1, 33)),
    );
    replies(
        0xFA,
        &[0x02, 0x03, 0x04, 0x56],
        Report::Version(FirmwareVersion::new(2, 3, 0x0456)),
    );
    let stamp = BuildStamp([0x17, 0x62, 0x56, 0x00, 0x00]);
    replies(0xFB, &stamp.0, Report::Build(stamp));
    assert_eq!(stamp.to_string(), "1762560000");
    assert_eq!(
        BuildStamp([0x12, 0xAB, 0x90, 0xCD, 0xEF]).to_string(),
        "12AB90CDEF"
    );
}

#[test]
fn actions_are_empty_frames() {
    for (request, command) in [
        (Request::OtaStart, 0xF0),
        (Request::OtaRollback, 0xF1),
        (Request::Restart, 0xF2),
        (Request::EraseConfig, 0xF3),
        (Request::WifiStart, 0xF4),
        (Request::WifiStop, 0xF5),
        (Request::ProvisioningStart, 0xF6),
        (Request::ProvisioningStop, 0xF7),
        (Request::ProvisioningReset, 0xF8),
    ] {
        sends(request, command, &[]);
    }
}

#[test]
fn temperature_is_hundredths_of_a_degree_from_0_1_36() {
    for (data, centi) in [
        ([0x00, 0x00, 0x0D, 0xAC], 3500),
        ([0xFF, 0xFF, 0xFE, 0x0C], -500),
        ([0x00, 0x00, 0x3A, 0x98], 15000),
        ([0xFF, 0xFF, 0xF0, 0x60], -4000),
        ([0x00, 0x00, 0x00, 0x00], 0),
    ] {
        replies(
            0x12,
            &data,
            Report::Temperature(Temperature::CentiCelsius(centi)),
        );
    }
}

#[test]
fn temperature_is_whole_degrees_on_0_1_33() {
    let profile = DeviceType::WiredReader.profile_at(FirmwareVersion::new(0, 1, 33));
    let report = Report::decode(0x12, &[0x00, 0x00, 0x00, 0x23], &profile);
    assert_eq!(report, Ok(Report::Temperature(Temperature::Celsius(35))));
}

#[test]
fn pressure_and_humidity_are_big_endian_u32() {
    replies(
        0x13,
        &[0x01, 0x8B, 0x4C, 0x00],
        Report::Pressure(0x018B_4C00),
    );
    replies(0x14, &[0x00, 0x00, 0xC8, 0x00], Report::Humidity(0xC800));
    replies(
        0x13,
        &[0x80, 0x00, 0x00, 0x00],
        Report::Pressure(0x8000_0000),
    );
    replies(
        0x14,
        &[0x80, 0x00, 0x00, 0x00],
        Report::Humidity(0x8000_0000),
    );
}

#[test]
fn current_is_an_output_and_big_endian_milliamps() {
    replies(
        0x38,
        &[0x01, 0x00, 0x00, 0x00, 0x64],
        Report::Current {
            output: 1,
            milliamps: 100,
        },
    );
    replies(
        0x38,
        &[0x01, 0x80, 0x00, 0x00, 0x00],
        Report::Current {
            output: 1,
            milliamps: i32::MIN,
        },
    );
}

#[test]
fn ota_status_is_one_byte_and_progress_five() {
    replies(0xF0, &[0xF4], Report::OtaStatus { status: 0xF4 });
    replies(
        0xF0,
        &[0x03, 0x00, 0x01, 0x23, 0x45],
        Report::OtaProgress {
            state: 3,
            size: 0x0001_2345,
        },
    );
}

#[test]
fn a_card_read_is_the_bit_count_then_the_card_little_endian() {
    replies(
        0x41,
        &[26, 0x78, 0x56, 0x34, 0x02, 0, 0, 0],
        Report::CardRead {
            bit_count: 26,
            data: 0x0234_5678,
        },
    );
    let card = Wiegand26 {
        facility: 123,
        number: 45678,
    };
    replies(
        0x41,
        &[26, 0x6E, 0xB2, 0x7B, 0x00, 0, 0, 0],
        card.card_read(),
    );
    assert_eq!(Wiegand26::from_card_read(26, 0x7B_B26E), Some(card));
    assert_eq!(Wiegand26::from_card_read(26, 0x0234_5678), None);
}
