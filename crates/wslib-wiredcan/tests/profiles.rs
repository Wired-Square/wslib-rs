//! Round trips per profile, and the frames a profile cannot type.

use wslib_wiredcan::{
    AlarmChannel, AlarmInputState, AlarmThresholds, BlePower, BuildStamp, Capabilities,
    CapabilityFlags, DecodeError, DeviceType, EncodeError, FirmwareVersion, IdError, LedColour,
    Level, Profile, Report, Request, Temperature, Thresholds, TouchKind, Voltage, WireF32, command,
};

use AlarmInputState::{ContactClosed, ContactOpen, OpenCircuit, ShortCircuit};

fn reader() -> Profile {
    DeviceType::WiredReader.profile_at(FirmwareVersion::new(1, 0, 0))
}

fn io() -> Profile {
    DeviceType::WiredIo.profile()
}

fn touch() -> Profile {
    DeviceType::WiredTouch.profile()
}

fn round_trips(report: Report, profile: &Profile) {
    let (command, data) = report
        .encode(profile)
        .unwrap_or_else(|e| panic!("{report:?}: {e}"));
    assert_eq!(Report::decode(command, &data, profile), Ok(report));
}

fn common_reports() -> Vec<Report> {
    let channel = AlarmChannel {
        state: ContactClosed,
        armed: true,
        alarm: false,
    };
    vec![
        Report::Capabilities(Capabilities {
            flags: CapabilityFlags::RFID | CapabilityFlags(1 << 15),
            device_type: 0x7F,
            firmware: FirmwareVersion::new(3, 2, 0xBEEF),
        }),
        Report::Presence { present: true },
        Report::Pressure(101_325),
        Report::Humidity(51_200),
        Report::Light { counts: 0xF_FFFF },
        Report::Co2 {
            ppm: WireF32::from(412.5),
        },
        Report::AlarmState([channel; 16]),
        Report::Armed { bitmap: 0xA5A5 },
        Report::ArmChannel {
            input: 2,
            armed: true,
        },
        Report::InputState {
            input: 2,
            state: OpenCircuit,
        },
        Report::FaultReset,
        Report::CardRead {
            bit_count: 26,
            data: 0x1A_063C,
        },
        Report::BlePower(BlePower {
            advertising: 9,
            connection: 8,
            fallback: 7,
        }),
        Report::BleOnBoot { enabled: true },
        Report::ReportInterval {
            input: 15,
            interval_s: 255,
        },
        Report::OtaStatus { status: 1 },
        Report::OtaProgress {
            state: 2,
            size: u32::MAX,
        },
        Report::Version(FirmwareVersion::new(0, 1, 36)),
        Report::Build(BuildStamp([0x17, 0x62, 0x56, 0x00, 0x00])),
        Report::Other {
            command: 0x99,
            data: vec![1, 2, 3],
        },
    ]
}

fn output_reports() -> [Report; 2] {
    [
        Report::Output {
            output: 4,
            on: true,
        },
        Report::Outputs { bitmap: 0x1F_FFFF },
    ]
}

#[test]
fn every_report_round_trips_on_the_wired_touch() {
    for report in common_reports().into_iter().chain([
        Report::Temperature(Temperature::CentiCelsius(-4000)),
        Report::Touch {
            pad: 2,
            kind: TouchKind::Hold,
            since_window_ms: u16::MAX,
            status: 0x0380,
        },
        Report::TouchSensitivity {
            sensitivity: WireF32::from(0.5),
        },
        Report::TouchWindow { window_ms: 0xBEEF },
        Report::Led {
            led: 0xFF,
            colour: LedColour {
                red: 1,
                green: 2,
                blue: 3,
                brightness: 0xFF,
            },
        },
    ]) {
        round_trips(report, &touch());
    }
}

#[test]
fn every_report_round_trips_on_the_wired_reader() {
    let mv = AlarmThresholds::Millivolts(Thresholds {
        short: 1,
        contact: 2,
        open: 65535,
    });
    for report in common_reports().into_iter().chain(output_reports()).chain([
        Report::Temperature(Temperature::CentiCelsius(-4000)),
        Report::Voltage(Voltage::Supply { millivolts: 13_744 }),
        Report::Voltage(Voltage::Input {
            input: 2,
            level: Level::Millivolts(812),
        }),
        Report::Thresholds {
            input: 0,
            thresholds: mv,
        },
        Report::Targets(vec![ShortCircuit, ContactClosed, OpenCircuit]),
        Report::Current {
            output: 0,
            milliamps: -1,
        },
    ]) {
        round_trips(report, &reader());
    }
}

#[test]
fn every_report_round_trips_on_the_wired_io() {
    let raw = AlarmThresholds::Raw(Thresholds {
        short: 1,
        contact: 2,
        open: 255,
    });
    let targets = (0..16).map(AlarmInputState::from_bits).collect();
    for report in common_reports().into_iter().chain(output_reports()).chain([
        Report::Heartbeat {
            die_celsius: i8::MIN,
            vref_mv: 0,
            vbat_mv: u16::MAX,
        },
        Report::Voltage(Voltage::Input {
            input: 15,
            level: Level::Raw(0xFF),
        }),
        Report::Thresholds {
            input: 15,
            thresholds: raw,
        },
        Report::Targets(targets),
    ]) {
        round_trips(report, &io());
    }
}

#[test]
fn type_independent_frames_decode_without_a_profile() {
    for report in common_reports().into_iter().chain(output_reports()) {
        round_trips(report, &Profile::default());
    }
}

#[test]
fn per_type_frames_stay_other_without_their_layout() {
    for profile in [Profile::default(), DeviceType::WiredReflow.profile()] {
        for (command, data) in [
            (0x01, vec![0xFB, 0x04, 0xBA, 0x0B, 0xC4]),
            (0x11, vec![0x00, 0x01, 0x02, 0x03, 0x1F]),
            (0x12, vec![0x00, 0x00, 0x0D, 0xAC]),
            (0x32, vec![0x01, 0x00, 0x00, 0x03, 0x90]),
            (0x36, vec![0x02, 0x02, 0x40, 0x03, 0x50, 0x04, 0xB0]),
            (0x37, vec![0x1B, 0x00, 0x00, 0x00]),
            (0x38, vec![0x01, 0x00, 0x00, 0x00, 0x64]),
            (0xA0, vec![0x02, 0x00, 0x64]),
            (0xE0, vec![0x00, 0x01, 0x00, 0x65, 0x00, 0x00]),
        ] {
            assert_eq!(
                Report::decode(command, &data, &profile),
                Ok(Report::Other { command, data })
            );
        }
    }
}

#[test]
fn an_led_frame_is_other_on_a_type_with_no_led_command() {
    let data = vec![0x00, 0x01, 0x02, 0x03, 0x1F];
    for profile in [reader(), io()] {
        assert_eq!(
            Report::decode(0x11, &data, &profile),
            Ok(Report::Other {
                command: 0x11,
                data: data.clone()
            })
        );
    }
}

#[test]
fn the_wired_reader_has_no_heartbeat_and_the_wired_io_no_temperature() {
    let heartbeat = [0xFB, 0x04, 0xBA, 0x0B, 0xC4];
    assert_eq!(
        Report::decode(0x01, &heartbeat, &reader()),
        Ok(Report::Other {
            command: 0x01,
            data: heartbeat.to_vec()
        })
    );
    let temperature = [0x00, 0x00, 0x0D, 0xAC];
    assert_eq!(
        Report::decode(0x12, &temperature, &io()),
        Ok(Report::Other {
            command: 0x12,
            data: temperature.to_vec()
        })
    );
}

#[test]
fn an_unknown_command_is_other_with_its_bytes() {
    assert_eq!(
        Report::decode(0x99, &[0xAA], &reader()),
        Ok(Report::Other {
            command: 0x99,
            data: vec![0xAA]
        })
    );
    assert_eq!(command::name(0x99), None);
    assert_eq!(command::name(0x01), Some("Heartbeat"));
}

#[test]
fn a_typed_frame_too_short_is_an_error_naming_the_command_and_both_lengths() {
    for (command, data, needed, profile) in [
        (0x00, &[0x3A, 0xA4][..], 7, Profile::default()),
        (0x01, &[0xFB, 0x04][..], 5, io()),
        (0x05, &[][..], 1, Profile::default()),
        (0x11, &[][..], 5, touch()),
        (0x11, &[0x02][..], 5, touch()),
        (0x12, &[0x00][..], 4, reader()),
        (0x15, &[0x00, 0x00][..], 4, Profile::default()),
        (0x16, &[0x01][..], 2, Profile::default()),
        (0x17, &[0x37][..], 4, Profile::default()),
        (0x18, &[0x43, 0xCE][..], 4, Profile::default()),
        (0x32, &[0x01, 0x00, 0x00, 0x03][..], 5, reader()),
        (0x33, &[0x6D, 0x00][..], 8, Profile::default()),
        (0x34, &[0x07][..], 2, Profile::default()),
        (0x35, &[0x01][..], 2, Profile::default()),
        (0x36, &[0x02, 0x02, 0x40][..], 7, reader()),
        (0x36, &[0x02, 0x10, 0xB0][..], 4, io()),
        (0x37, &[0x01][..], 2, Profile::default()),
        (0x38, &[0x01, 0x00][..], 5, reader()),
        (0x41, &[26, 0x6E, 0xB2, 0x7B][..], 8, Profile::default()),
        (0xA0, &[][..], 1, touch()),
        (0xA0, &[0x01][..], 5, touch()),
        (0xA0, &[0x02, 0x00][..], 3, touch()),
        (0xA3, &[0x01][..], 3, Profile::default()),
        (0xA4, &[][..], 1, Profile::default()),
        (0xA5, &[0x07][..], 3, Profile::default()),
        (0xE0, &[0x00, 0x01, 0x00, 0x65, 0x00][..], 6, touch()),
        (0xF0, &[][..], 1, Profile::default()),
        (0xFA, &[0x00, 0x01][..], 4, Profile::default()),
        (0xFB, &[0x17][..], 5, Profile::default()),
    ] {
        let got = data.len();
        assert_eq!(
            Report::decode(command, data, &profile),
            Err(DecodeError {
                command,
                needed,
                got
            })
        );
    }
}

#[test]
fn a_value_in_the_wrong_unit_is_refused() {
    let raw = AlarmThresholds::Raw(Thresholds {
        short: 0x10,
        contact: 0xB0,
        open: 0xDA,
    });
    let set = Request::SetThresholds {
        input: 0,
        thresholds: raw,
    };
    assert_eq!(
        set.frame(0x1, &reader()),
        Err(EncodeError::UnitMismatch { command: 0x36 })
    );
    let millivolts = Report::Voltage(Voltage::Input {
        input: 0,
        level: Level::Millivolts(1),
    });
    assert_eq!(
        millivolts.encode(&io()),
        Err(EncodeError::UnitMismatch { command: 0x32 })
    );
}

#[test]
fn a_per_type_frame_without_a_layout_is_refused() {
    let unknown = Profile::default();
    assert_eq!(
        Request::Voltage { input: 0 }.frame(1, &unknown),
        Err(EncodeError::NoLayout { command: 0x32 })
    );
    assert_eq!(
        Request::SetTargets(vec![ContactOpen]).frame(1, &unknown),
        Err(EncodeError::NoLayout { command: 0x37 })
    );
    let supply = Report::Voltage(Voltage::Supply { millivolts: 12000 });
    assert_eq!(
        supply.encode(&io()),
        Err(EncodeError::NoLayout { command: 0x32 })
    );
    let current = Report::Current {
        output: 0,
        milliamps: 100,
    };
    assert_eq!(
        current.encode(&unknown),
        Err(EncodeError::NoLayout { command: 0x38 })
    );
    assert_eq!(
        Request::TouchWindow.frame(1, &unknown),
        Err(EncodeError::NoLayout { command: 0xA0 })
    );
    assert_eq!(
        Request::Led { led: 0 }.frame(1, &unknown),
        Err(EncodeError::NoLayout { command: 0x11 })
    );
    let window = Report::TouchWindow { window_ms: 100 };
    assert_eq!(
        window.encode(&unknown),
        Err(EncodeError::NoLayout { command: 0xA0 })
    );
}

#[test]
fn a_voltage_channel_past_the_profiles_inputs_decodes_as_other() {
    for (profile, channel) in [(reader(), 4), (io(), 16)] {
        let data = vec![channel, 0x00, 0x00, 0x03, 0x90];
        assert_eq!(
            Report::decode(0x32, &data, &profile),
            Ok(Report::Other {
                command: 0x32,
                data
            })
        );
    }
    let last = Report::decode(0x32, &[0x03, 0, 0, 0x03, 0x90], &reader()).unwrap();
    assert!(last.encode(&reader()).is_ok());
}

#[test]
fn a_current_keeps_its_output_byte_as_it_comes() {
    round_trips(
        Report::Current {
            output: 4,
            milliamps: 0,
        },
        &reader(),
    );
}

#[test]
fn an_input_past_the_profile_is_refused() {
    assert_eq!(
        Request::Voltage { input: 3 }.frame(1, &reader()),
        Err(EncodeError::NoSuchInput {
            command: 0x32,
            input: 3
        })
    );
    let four = Request::SetTargets(vec![ContactOpen; 4]);
    assert_eq!(
        four.frame(1, &reader()),
        Err(EncodeError::NoSuchInput {
            command: 0x37,
            input: 3
        })
    );
}

#[test]
fn a_request_to_an_address_over_20_bits_is_refused() {
    let err = Request::Capabilities.frame(0x10_0000, &reader());
    assert_eq!(
        err,
        Err(EncodeError::Id(IdError::AddressTooWide(0x10_0000)))
    );
}

#[test]
fn a_target_map_a_profile_cannot_fit_is_other_and_refused_without_panicking() {
    let with = |alarm_inputs, target_map_first_shift| Profile {
        alarm_inputs,
        alarm: Some(wslib_wiredcan::AlarmLayout {
            target_map_first_shift,
            ..reader().alarm.unwrap()
        }),
        ..reader()
    };
    let map = [0x1B, 0x00, 0x00, 0x00];
    for (profile, input) in [
        (with(17, 6), 16),
        (with(255, 6), 16),
        (with(3, 2), 2),
        (with(1, 7), 0),
    ] {
        assert_eq!(
            Report::decode(0x37, &map, &profile),
            Ok(Report::Other {
                command: 0x37,
                data: map.to_vec()
            })
        );
        let targets = vec![ContactOpen; usize::from(profile.alarm_inputs)];
        let refused = EncodeError::NoSuchInput {
            command: 0x37,
            input,
        };
        assert_eq!(
            Report::Targets(targets.clone()).encode(&profile),
            Err(refused)
        );
        assert_eq!(
            Request::SetTargets(targets).frame(1, &profile),
            Err(refused)
        );
        let state = [0x33; 8];
        assert!(matches!(
            Report::decode(0x33, &state, &profile),
            Ok(Report::AlarmState(_))
        ));
    }
}

#[test]
fn a_request_works_before_the_device_type_is_known() {
    assert_eq!(
        Request::Capabilities.frame(0xD_2F0C, &Profile::default()),
        Ok((0x1D2F_0C00, vec![]))
    );
}
