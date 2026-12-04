//! The WiredIO firmware's own dispatcher tests, byte for byte (WiredIO beaf862, tests/core/src/test_wiredcan.c).
//! Its device is at address 0x34780.

use wslib_wiredcan::{
    AlarmChannel, AlarmInputState, AlarmThresholds, BuildStamp, Capabilities, CapabilityFlags,
    DeviceType, EncodeError, FirmwareVersion, Level, Profile, Report, Request, Thresholds, Voltage,
};

use AlarmInputState::{ContactOpen, OpenCircuit, ShortCircuit};

const ADDRESS: u32 = 0x3_4780;

fn profile() -> Profile {
    DeviceType::WiredIo.profile_at(FirmwareVersion::new(1, 0, 2))
}

fn sends(request: Request, command: u8, data: &[u8]) {
    let frame = request.frame(ADDRESS, &profile());
    assert_eq!(
        frame,
        Ok((0x1347_8000 | u32::from(command), data.to_vec())),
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

fn raw(short: u8, contact: u8, open: u8) -> AlarmThresholds {
    AlarmThresholds::Raw(Thresholds {
        short,
        contact,
        open,
    })
}

#[test]
fn capabilities_are_0x1880_type_2_version_1_0_2() {
    sends(Request::Capabilities, 0x00, &[]);
    let caps = Capabilities {
        flags: CapabilityFlags(0x1880),
        device_type: 0x02,
        firmware: FirmwareVersion::new(1, 0, 2),
    };
    replies(
        0x00,
        &[0x18, 0x80, 0x02, 0x01, 0x00, 0x00, 0x02],
        Report::Capabilities(caps),
    );
    assert_eq!(caps.profile(), profile());
    assert_eq!(
        caps.flags,
        CapabilityFlags::SWITCH_OUTPUTS | CapabilityFlags::ALARM_INPUTS | CapabilityFlags::IVP
    );
}

#[test]
fn an_output_set_is_echoed() {
    sends(
        Request::SetOutput {
            output: 3,
            on: true,
        },
        0x16,
        &[0x03, 0x01],
    );
    sends(
        Request::SetOutput {
            output: 3,
            on: false,
        },
        0x16,
        &[0x03, 0x00],
    );
    replies(
        0x16,
        &[0x03, 0x01],
        Report::Output {
            output: 3,
            on: true,
        },
    );
    replies(
        0x16,
        &[0x03, 0x00],
        Report::Output {
            output: 3,
            on: false,
        },
    );
    replies(
        0x16,
        &[0x15, 0x01],
        Report::Output {
            output: 0x15,
            on: true,
        },
    );
}

#[test]
fn an_echoed_nonzero_level_reads_as_on_and_re_encodes_as_1() {
    let report = Report::decode(0x16, &[0x03, 0xFF], &profile()).unwrap();
    assert_eq!(
        report,
        Report::Output {
            output: 3,
            on: true
        }
    );
    assert_eq!(report.encode(&profile()), Ok((0x16, vec![0x03, 0x01])));
}

#[test]
fn the_outputs_bitmap_is_a_little_endian_u32_of_21_outputs() {
    sends(Request::Outputs, 0x17, &[]);
    sends(
        Request::SetOutputs {
            bitmap: 1 | 1 << 20,
        },
        0x17,
        &[0x01, 0x00, 0x10, 0x00],
    );
    replies(
        0x17,
        &[0x01, 0x00, 0x10, 0x00],
        Report::Outputs {
            bitmap: 1 | 1 << 20,
        },
    );
    replies(
        0x17,
        &[0x20, 0x00, 0x00, 0x00],
        Report::Outputs { bitmap: 1 << 5 },
    );
    replies(
        0x17,
        &[0x00, 0x00, 0x00, 0x00],
        Report::Outputs { bitmap: 0 },
    );
}

#[test]
fn voltage_inputs_are_zero_based_with_the_raw_reading_in_byte_4() {
    sends(Request::Voltage { input: 5 }, 0x32, &[0x05]);
    let report = Report::Voltage(Voltage::Input {
        input: 5,
        level: Level::Raw(0x9A),
    });
    replies(0x32, &[0x05, 0x00, 0x00, 0x00, 0x9A], report);
}

#[test]
fn alarm_state_packs_sixteen_inputs_two_to_a_byte() {
    sends(Request::AlarmState, 0x33, &[]);
    let idle = AlarmChannel {
        state: OpenCircuit,
        armed: false,
        alarm: false,
    };
    replies(0x33, &[0x33; 8], Report::AlarmState([idle; 16]));
    let mut inputs = [idle; 16];
    inputs[0] = AlarmChannel {
        state: OpenCircuit,
        armed: true,
        alarm: true,
    };
    replies(
        0x33,
        &[0xF3, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33],
        Report::AlarmState(inputs),
    );
    let mut inputs = [idle; 16];
    inputs[1] = AlarmChannel {
        state: ShortCircuit,
        armed: true,
        alarm: true,
    };
    replies(
        0x33,
        &[0x3C, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33],
        Report::AlarmState(inputs),
    );
}

#[test]
fn arm_bulk_is_a_little_endian_u16() {
    sends(Request::Armed, 0x34, &[]);
    sends(Request::SetArmed { bitmap: 0x8005 }, 0x34, &[0x05, 0x80]);
    replies(0x34, &[0x05, 0x80], Report::Armed { bitmap: 0x8005 });
    replies(0x34, &[0x02, 0x00], Report::Armed { bitmap: 0x0002 });
}

#[test]
fn arm_channel() {
    sends(
        Request::SetArmChannel {
            input: 4,
            armed: true,
        },
        0x35,
        &[0x04, 0x01],
    );
    sends(Request::ArmChannel { input: 4 }, 0x35, &[0x04]);
    replies(
        0x35,
        &[0x04, 0x01],
        Report::ArmChannel {
            input: 4,
            armed: true,
        },
    );
}

#[test]
fn setting_one_target_is_answered_with_the_inputs_state() {
    sends(
        Request::SetTarget {
            input: 6,
            target: ContactOpen,
        },
        0x37,
        &[0x06, 0x02],
    );
    replies(
        0x37,
        &[0x06, 0x03],
        Report::InputState {
            input: 6,
            state: OpenCircuit,
        },
    );
    replies(
        0x37,
        &[0x10, 0x00],
        Report::InputState {
            input: 16,
            state: ShortCircuit,
        },
    );
}

#[test]
fn the_target_map_packs_four_inputs_a_byte_from_bit_6() {
    sends(Request::Targets, 0x37, &[]);
    let by_quarter: Vec<_> = (0..16).map(|i| AlarmInputState::from_bits(i / 4)).collect();
    sends(
        Request::SetTargets(by_quarter.clone()),
        0x37,
        &[0x00, 0x55, 0xAA, 0xFF],
    );
    replies(0x37, &[0x00, 0x55, 0xAA, 0xFF], Report::Targets(by_quarter));
    let mut defaults = vec![OpenCircuit; 16];
    defaults[0] = ContactOpen;
    defaults[9] = ContactOpen;
    replies(0x37, &[0xBF, 0xFF, 0xEF, 0xFF], Report::Targets(defaults));
}

#[test]
fn thresholds_are_three_raw_bytes_queried_with_one_byte_and_set_with_four() {
    sends(Request::Thresholds { input: 2 }, 0x36, &[0x02]);
    sends(
        Request::SetThresholds {
            input: 2,
            thresholds: raw(0x20, 0x80, 0xC0),
        },
        0x36,
        &[0x02, 0x20, 0x80, 0xC0],
    );
    replies(
        0x36,
        &[0x02, 0x20, 0x80, 0xC0],
        Report::Thresholds {
            input: 2,
            thresholds: raw(0x20, 0x80, 0xC0),
        },
    );
    replies(
        0x36,
        &[0x02, 0x10, 0xB0, 0xDA],
        Report::Thresholds {
            input: 2,
            thresholds: raw(0x10, 0xB0, 0xDA),
        },
    );
}

#[test]
fn default_thresholds_are_0x10_0xb0_0xda() {
    assert_eq!(
        profile().alarm.unwrap().default_thresholds,
        raw(0x10, 0xB0, 0xDA)
    );
}

#[test]
fn the_report_interval_is_queried_with_one_byte_and_set_with_three() {
    sends(
        Request::SetReportInterval {
            input: 7,
            interval_s: 5,
        },
        0xA5,
        &[0x07, 0x00, 0x05],
    );
    sends(Request::ReportInterval { input: 7 }, 0xA5, &[0x07]);
    replies(
        0xA5,
        &[0x07, 0x00, 0x05],
        Report::ReportInterval {
            input: 7,
            interval_s: 5,
        },
    );
}

#[test]
fn version_build_and_restart() {
    sends(Request::Version, 0xFA, &[]);
    sends(Request::Build, 0xFB, &[]);
    sends(Request::Restart, 0xF2, &[]);
    replies(
        0xFA,
        &[0x01, 0x00, 0x00, 0x02],
        Report::Version(FirmwareVersion::new(1, 0, 2)),
    );
    replies(
        0xFB,
        &[0x17, 0x62, 0x56, 0x00, 0x00],
        Report::Build(BuildStamp([0x17, 0x62, 0x56, 0x00, 0x00])),
    );
}

#[test]
fn the_heartbeat_is_signed_die_celsius_then_vref_and_vbat_big_endian() {
    replies(
        0x01,
        &[0xFB, 0x04, 0xBA, 0x0B, 0xC4],
        Report::Heartbeat {
            die_celsius: -5,
            vref_mv: 1210,
            vbat_mv: 3012,
        },
    );
}

#[test]
fn no_output_measures_current_so_0x38_is_other() {
    let data = [0x01, 0x00, 0x00, 0x00, 0x64];
    assert_eq!(
        Report::decode(0x38, &data, &profile()),
        Ok(Report::Other {
            command: 0x38,
            data: data.to_vec()
        })
    );
    let current = Report::Current {
        output: 1,
        milliamps: 100,
    };
    assert_eq!(
        current.encode(&profile()),
        Err(EncodeError::NoLayout { command: 0x38 })
    );
}
