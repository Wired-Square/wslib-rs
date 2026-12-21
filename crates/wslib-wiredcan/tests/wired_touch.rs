//! The WiredTouch's frames, read from its firmware's source (CANSwitch e76dbe3, version 0.1.19, main/main.c), which has
//! no dispatcher test.

use wslib_wiredcan::{
    Capabilities, CapabilityFlags, DeviceType, EncodeError, FirmwareVersion, LedColour, Profile,
    Report, Request, Temperature, TouchKind, WireF32,
};

const ADDRESS: u32 = 0xD_2F0C;

fn profile() -> Profile {
    DeviceType::WiredTouch.profile_at(FirmwareVersion::new(0, 1, 19))
}

fn sends(command: u8, request: Request, data: &[u8]) {
    assert_eq!(
        request.frame(ADDRESS, &profile()),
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

fn stays_other(command: u8, data: &[u8]) {
    let data = data.to_vec();
    replies(command, &data.clone(), Report::Other { command, data });
}

#[test]
fn capabilities_are_type_1_version_0_1_19() {
    let caps = Capabilities {
        flags: CapabilityFlags::TOUCH_SENSORS | CapabilityFlags::LEDS,
        device_type: 0x01,
        firmware: FirmwareVersion::new(0, 1, 19),
    };
    replies(
        0x00,
        &[0x00, 0x06, 0x01, 0x00, 0x01, 0x00, 0x13],
        Report::Capabilities(caps),
    );
    assert_eq!(caps.profile(), profile());
}

#[test]
fn a_touch_is_its_pad_type_time_since_the_window_and_status_big_endian() {
    for (data, pad, kind, since_window_ms, status) in [
        (
            [0x00, 0x01, 0x00, 0x65, 0x00, 0x00],
            0,
            TouchKind::ShortPress,
            101,
            0,
        ),
        (
            [0x01, 0x02, 0x01, 0x02, 0x00, 0x80],
            1,
            TouchKind::LongPress,
            258,
            0x0080,
        ),
        (
            [0x02, 0x03, 0x00, 0x65, 0x01, 0x00],
            2,
            TouchKind::Hold,
            101,
            0x0100,
        ),
    ] {
        replies(
            0xE0,
            &data,
            Report::Touch {
                pad,
                kind,
                since_window_ms,
                status,
            },
        );
    }
}

#[test]
fn an_unknown_touch_type_and_pad_survive() {
    for kind in [0, 4, 0xFF] {
        replies(
            0xE0,
            &[0x07, kind, 0x00, 0x65, 0x02, 0x00],
            Report::Touch {
                pad: 7,
                kind: TouchKind::Other(kind),
                since_window_ms: 101,
                status: 0x0200,
            },
        );
    }
}

#[test]
fn touch_sensitivity_is_read_with_one_byte_and_set_with_a_big_endian_f32() {
    let sensitivity = WireF32::from(0.97);
    let data = [0x01, 0x3F, 0x78, 0x51, 0xEC];
    sends(0xA0, Request::TouchSensitivity, &[0x01]);
    sends(0xA0, Request::SetTouchSensitivity { sensitivity }, &data);
    replies(0xA0, &data, Report::TouchSensitivity { sensitivity });
}

#[test]
fn the_touch_window_is_read_with_one_byte_and_set_with_big_endian_milliseconds() {
    let data = [0x02, 0x01, 0x2C];
    sends(0xA0, Request::TouchWindow, &[0x02]);
    sends(0xA0, Request::SetTouchWindow { window_ms: 300 }, &data);
    replies(0xA0, &data, Report::TouchWindow { window_ms: 300 });
}

#[test]
fn a_sensitivity_not_strictly_between_0_and_1_or_a_window_below_2_ms_is_refused() {
    let refused = Err(EncodeError::OutOfRange { command: 0xA0 });
    for value in [
        0.0,
        -0.0,
        -0.5,
        1.0,
        1.5,
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
    ] {
        let set = Request::SetTouchSensitivity {
            sensitivity: value.into(),
        };
        assert_eq!(set.frame(ADDRESS, &profile()), refused, "{value}");
    }
    for window_ms in [0, 1] {
        let set = Request::SetTouchWindow { window_ms };
        assert_eq!(set.frame(ADDRESS, &profile()), refused, "{window_ms}");
    }
    sends(
        0xA0,
        Request::SetTouchWindow { window_ms: 2 },
        &[0x02, 0x00, 0x02],
    );
}

#[test]
fn a_stored_setting_a_host_could_not_send_still_decodes() {
    for value in [0.0, 1.0, -2.5, f32::INFINITY, f32::NAN] {
        let [b0, b1, b2, b3] = value.to_be_bytes();
        replies(
            0xA0,
            &[0x01, b0, b1, b2, b3],
            Report::TouchSensitivity {
                sensitivity: value.into(),
            },
        );
    }
    replies(
        0xA0,
        &[0x02, 0x00, 0x00],
        Report::TouchWindow { window_ms: 0 },
    );
}

#[test]
fn an_unknown_touch_setting_is_other() {
    stays_other(0xA0, &[0x03, 0x00, 0x64]);
}

#[test]
fn an_led_is_read_with_one_byte_and_set_with_its_colour_then_brightness() {
    let colour = LedColour {
        red: 0x10,
        green: 0x20,
        blue: 0x30,
        brightness: 31,
    };
    let data = [0x02, 0x10, 0x20, 0x30, 0x1F];
    sends(0x11, Request::Led { led: 2 }, &[0x02]);
    sends(0x11, Request::SetLed { led: 2, colour }, &data);
    replies(0x11, &data, Report::Led { led: 2, colour });
}

#[test]
fn an_led_past_the_fourth_or_a_brightness_over_31_is_refused() {
    let colour = |brightness| LedColour {
        red: 1,
        green: 2,
        blue: 3,
        brightness,
    };
    let set = |led, brightness| Request::SetLed {
        led,
        colour: colour(brightness),
    };
    sends(0x11, Request::Led { led: 3 }, &[3]);
    sends(0x11, set(3, 31), &[3, 1, 2, 3, 31]);
    for request in [Request::Led { led: 4 }, set(4, 31)] {
        assert_eq!(
            request.frame(ADDRESS, &profile()),
            Err(EncodeError::NoSuchLed {
                command: 0x11,
                led: 4
            })
        );
    }
    for brightness in [32, 0xFF] {
        assert_eq!(
            set(0, brightness).frame(ADDRESS, &profile()),
            Err(EncodeError::OutOfRange { command: 0x11 })
        );
    }
}

#[test]
fn temperature_is_hundredths_of_a_degree_at_any_version() {
    let data = [0xFF, 0xFF, 0xFF, 0x9C];
    let report = Report::Temperature(Temperature::CentiCelsius(-100));
    replies(0x12, &data, report.clone());
    assert_eq!(
        Report::decode(0x12, &data, &DeviceType::WiredTouch.profile()),
        Ok(report)
    );
}

#[test]
fn pressure_is_pascals_times_256_and_humidity_percent_times_1024() {
    replies(
        0x13,
        &[0x01, 0x8B, 0xCD, 0x00],
        Report::Pressure(101_325 * 256),
    );
    replies(0x14, &[0x00, 0x00, 0xC8, 0x00], Report::Humidity(50 * 1024));
}

#[test]
fn light_is_a_big_endian_count_and_co2_a_big_endian_f32() {
    replies(
        0x15,
        &[0x00, 0x01, 0x02, 0x03],
        Report::Light { counts: 0x1_0203 },
    );
    replies(
        0x18,
        &[0x43, 0xCE, 0x40, 0x00],
        Report::Co2 { ppm: 412.5.into() },
    );
}

#[test]
fn relay_board_and_raw_adc_frames_are_other() {
    stays_other(0x16, &[0x00]);
    stays_other(0x17, &[0x00, 0x20, 0x01, 0xFF]);
    stays_other(0x32, &[0x0F, 0xFF]);
}

#[test]
fn an_output_request_is_refused_since_it_would_reach_a_relay_board() {
    for (request, command) in [
        (
            Request::SetOutput {
                output: 0,
                on: true,
            },
            0x16,
        ),
        (Request::Outputs, 0x17),
        (Request::SetOutputs { bitmap: 1 }, 0x17),
    ] {
        assert_eq!(
            request.frame(ADDRESS, &profile()),
            Err(EncodeError::NoLayout { command })
        );
    }
}
