# WiredCAN: the wire facts this crate relies on

No other written spec of WiredCAN exists. This one is taken from three
firmwares, which are ground truth:

- **WR**: WiredReader-firmware `3fd20c7`, version 0.1.36, device type 4.
  `core/src/can_protocol.c`, its headers, and its 70-case dispatcher test
  `core/tests/can_protocol`. Readers in the field run 0.1.33.
- **IO**: WiredIO `beaf862`, version 1.0.2, device type 2.
  `src/wio_wiredcan.c`, `src/wio_alarms.c`, `src/wio_health.h` and the
  dispatcher test `tests/core/src/test_wiredcan.c`.
- **WT**: the WiredTouch's CANSwitch firmware `e76dbe3`, version 0.1.19, and
  `d1d064d`, version 0.1.25, device type 1. `main/main.c` and
  `components/bmp280`. It has no dispatcher test, and its light sensor,
  CO2 sensor and LED drivers are submodules not read here. Boards in the field
  run 0.1.24 and 0.1.25.

Each fact names its source and the test that pins it. A test name is
`module::name` for a unit test in `src/`, or `file::name` under `tests/`. The
two firmware test files are rewritten as `wired_reader.rs` and `wired_io.rs`:
every request builds the bytes the firmware test sends, and every reply
decodes to the value it means and encodes back to the same bytes.
`wired_touch.rs` does the same with frames read from WT's source. Anything
marked **unverified** is not in any of the three.

## Bus

- Classic CAN, 29-bit extended ids only. WR and WT at 50 kbit/s
  (`TWAI_TIMING_CONFIG_50KBITS`); IO's bitrate lives in its board
  definition, outside its repo, so is **unverified**.
- A device's acceptance filter passes only its own address with the host bit
  set. There is no broadcast. (WR `wiredcan.c`; IO `wio_link.c`; WT `main/main.c`.)
- Remote frames are ignored. (WR, IO, WT dispatchers.)
- On IO, commands 0x40 to 0x7F are reserved for a firmware-update link and
  never reach the WiredCAN dispatcher. (IO README.)
- **The payload length decides what a request means**, not merely whether it
  has data: 0x36 reads at one byte and writes at seven (WR) or four (IO). So
  `Request` has one variant per form.

## The id

| Bits | Field |
| --- | --- |
| 28 | Set on a frame from a host to a device |
| 8 to 27 | The device's 20-bit address, in both directions |
| 0 to 7 | The command |

`id::bit_28_is_the_host_bit_and_bits_8_to_27_the_address` (WR
`WR_CAN_HOST_BIT`, `WR_CAN_DEVICE_MASK`; IO and WT the same). An id over 29 bits and
an address over 20 bits are refused:
`id::an_id_with_bits_above_28_is_refused`,
`id::an_address_over_20_bits_is_refused`,
`profiles::a_request_to_an_address_over_20_bits_is_refused`. A transport
masks a driver's wider integer with `CanId::ID_MASK` first:
`id::the_id_mask_clears_a_drivers_flag_bits_above_28`.

The command is kept as a raw byte so an unknown one survives.
`command::name` names every code this crate types, and no other:
`command::every_typed_code_has_a_name_and_no_other_does`. WT also answers
0x30 (a GPIO), 0x31 (its 5 V rail), 0xA1 (which sensors
report) and 0xA2 (a temperature offset), which stay `Report::Other`.

## Device types

| Byte | Type | Alarm inputs | Outputs | Reader ports | Touch pads | LEDs | Source |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0x01 | WiredTouch | 0 | 0 | 0 | 3 | 4 | WT |
| 0x02 | WiredIO | 16 | 21, numbered 0 to 20 | 0 | 0 | 0 | IO |
| 0x03 | WiredReflow | none known | none known | none known | none known | none known | names only |
| 0x04 | WiredReader | 3 | 0, 1, 2, 4, 5 (no 3) | 1 | 0 | 0 | WR |

`device::device_type_bytes_and_names`, `device::per_type_counts`. An LED counts
here only if 0x11 addresses it: WR drives one itself, with no command for it.

What each output is, from `Profile::output_kind`:

- **Load switch**: a high-side switch that senses its current and reports
  it on 0x38. WR outputs 0 and 1. (WR `main/main.c`.)
- **Low-side switch**: sinks its load and measures no current. Every IO
  output, 0 to 20. (IO; nothing in its firmware reads a current.)
- **GPIO**: a plain output. WR outputs 2, 4 and 5. What one drives is the
  board's, so the crate does not name it.

`device::the_wired_readers_outputs_0_and_1_are_load_switches_and_2_4_5_gpio`,
`device::every_wired_io_output_is_a_low_side_switch`,
`device::the_default_profile_has_no_output_to_name`. Another
byte is an unknown type, kept raw in `Capabilities`:
`device::an_unknown_type_byte_and_flag_bit_survive_a_round_trip`. Type 0x03
has no firmware here, so every frame whose layout differs by type is
**unverified** for it. It gets `Profile::default()`.

## Commands

DLC is the payload length. "Any" means the device ignores the payload.
Multi-byte values are big-endian unless marked LE. Inputs and outputs are
0-based unless stated. "Both" is WR and IO, and "all" adds WT.

| Code | Name | Host sends | Device sends | Types |
| --- | --- | --- | --- | --- |
| 0x00 | Capabilities | any | 7: flags u16, type u8, major u8, minor u8, patch u16. Also at boot | all |
| 0x01 | Heartbeat | none | 5: die °C i8, Vref mV u16, Vbat mV u16, every 10 s | IO |
| 0x05 | Presence | 0 (WR, and WT from 0.1.20); none (WT at 0.1.19) | 1: 1 when a BLE connection is open. Also on change | WR, WT |
| 0x11 | LED | 1: LED queries; 5: LED, red, green, blue, brightness sets; see below | 5: the same | WT |
| 0x12 | Temperature | none (WR); any (WT) | 4: i32, every 6 s (WR) or about 61 s (WT); see below | WR, WT |
| 0x13 | Pressure | none (WR); 0 (WT) | 4: u32; see Sensors | WR with a BME280, WT |
| 0x14 | Humidity | none (WR); 0 (WT) | 4: u32; see Sensors | WR with a BME280, WT |
| 0x15 | Light | 0 | 4: u32, raw counts, about every 11 s | WT |
| 0x16 | Output | 2: output, on | 2: output, state | both; see below |
| 0x17 | Outputs | 4: bitmap u32 LE sets; 0 queries (IO only) | 4: bitmap u32 LE | both |
| 0x18 | CO2 | 0 | 4: f32, ppm, about every 31 s | WT |
| 0x32 | Voltage | 1: channel | 5: channel, i32 | both; see below |
| 0x33 | Alarm state | any | 8: a nibble per input. Also on change | both |
| 0x34 | Arm bulk | 2: bitmap u16 LE sets; another DLC queries | 2: bitmap u16 LE | both |
| 0x35 | Arm channel | 2: input, armed sets; 1: input queries | 2: input, armed | both |
| 0x36 | Thresholds | 1: input queries; a full payload sets and persists | input then three thresholds | both; see below |
| 0x37 | Input target | 2: input, target; 4: a target map sets; another DLC queries the map | 2: input, its present **state**; or 4: the target map | both; see below |
| 0x38 | Current | none | 5: output, i32 mA, every 2 s for each of outputs 0 and 1; see below | WR |
| 0x40 | Fault reset | any | 0, only if the reset succeeded | WR |
| 0x41 | Card read | none | 8: bit count, card data u32 LE, three zeros | WR |
| 0xA0 | Touch settings | 1: setting queries; 5 or 3 sets and persists; see below | 5 or 3: setting, value | WT |
| 0xA3 | BLE power | 3 sets; another DLC queries | 3: advertising, connection, fallback; none while BLE is off | WR, WT |
| 0xA4 | BLE on boot | 1 sets, persists and restarts; another DLC queries | 1 | WR, WT |
| 0xA5 | Report interval | 3: input, 0, seconds sets, unanswered; 1: input queries | 3: input, 0, seconds | IO |
| 0xE0 | Touch | none | 6: pad, type, ms u16, status u16; see below | WT |
| 0xF0 | OTA | 0 starts, unanswered | 1: status, or 5: state, size u32 | WR, WT |
| 0xF1 to 0xF8 | Actions | 0; never answered | none | WR, WT; IO 0xF2 only |
| 0xFA | Version | 0 (WR, WT); any (IO) | 4: major, minor, patch u16 | all |
| 0xFB | Build | 0 (WR, WT); any (IO) | 5: ten digits, one per nibble. Also at boot (WT) | all |

The actions are 0xF1 OTA rollback, 0xF2 restart, 0xF3 erase every setting
then restart, 0xF4 Wi-Fi start, 0xF5 Wi-Fi stop, 0xF6 provisioning start then
restart, 0xF7 provisioning stop, 0xF8 provisioning reset, which WT ignores. WR
and WT act only on DLC 0; IO restarts on 0xF2 at any DLC, saving its settings first. After a restart
the boot frames are the only sign it happened.

Pinned by `wired_reader::*` and `wired_io::*`, one test per command:

- 0x00: `wired_reader::capabilities_are_flags_type_and_version_big_endian`,
  `wired_io::capabilities_are_0x1880_type_2_version_1_0_2`,
  `wired_touch::capabilities_are_type_1_version_0_1_19`. A short one is an
  error: `device::short_capabilities_are_an_error`. See below for what each
  type sets.
- 0x01: `wired_io::the_heartbeat_is_signed_die_celsius_then_vref_and_vbat_big_endian`.
  WR has none: `profiles::the_wired_reader_has_no_heartbeat_and_the_wired_io_no_temperature`.
- 0x05: `wired_reader::presence_is_one_byte`.
- 0x13, 0x14: `wired_reader::pressure_and_humidity_are_big_endian_u32`,
  `wired_touch::pressure_is_pascals_times_256_and_humidity_percent_times_1024`.
- 0x15, 0x18: `wired_touch::light_is_a_big_endian_count_and_co2_a_big_endian_f32`.
- 0x16: `wired_reader::an_output_is_its_channel_and_the_state_read_back`,
  `wired_io::an_output_set_is_echoed`,
  `wired_io::an_echoed_nonzero_level_reads_as_on_and_re_encodes_as_1`.
- 0x17: `wired_reader::the_outputs_bitmap_is_byte_0_with_outputs_0_1_2_4_5`,
  `wired_io::the_outputs_bitmap_is_a_little_endian_u32_of_21_outputs`.
- 0x33: `wired_reader::alarm_state_packs_input_0_in_the_high_nibble`,
  `wired_io::alarm_state_packs_sixteen_inputs_two_to_a_byte`,
  `alarm::a_nibble_is_state_in_bits_0_and_1_armed_in_bit_2_alarm_in_bit_3`.
- 0x34: `wired_reader::arm_bulk_is_a_little_endian_bitmap`,
  `wired_io::arm_bulk_is_a_little_endian_u16`.
- 0x35: `wired_reader::arm_channel_is_queried_with_one_byte_and_set_with_two`,
  `wired_io::arm_channel`.
- 0x37 one input: `wired_reader::setting_one_target_is_answered_with_the_inputs_state`,
  `wired_io::setting_one_target_is_answered_with_the_inputs_state`.
- 0x38: `wired_reader::current_is_an_output_and_big_endian_milliamps`,
  `wired_io::no_output_measures_current_so_0x38_is_other`.
- 0x40: `wired_reader::a_fault_reset_is_answered_empty`.
- 0x41: `wired_reader::a_card_read_is_the_bit_count_then_the_card_little_endian`.
- 0xA3, 0xA4: `wired_reader::ble_power_and_ble_on_boot`.
- 0xA5: `wired_io::the_report_interval_is_queried_with_one_byte_and_set_with_three`.
- 0xF0: `wired_reader::ota_status_is_one_byte_and_progress_five`.
- 0xF0 to 0xF8: `wired_reader::actions_are_empty_frames`,
  `wired_io::version_build_and_restart`.
- 0xFA, 0xFB: `wired_reader::version_and_build`,
  `wired_io::version_build_and_restart`.

A frame too short for its command is a `DecodeError` naming the command, the
length needed and the length seen:
`profiles::a_typed_frame_too_short_is_an_error_naming_the_command_and_both_lengths`.
A command this crate does not type is `Report::Other` with its bytes:
`profiles::an_unknown_command_is_other_with_its_bytes`.

### Capabilities and current

| Type | Capability word | Flags | What ivp means |
| --- | --- | --- | --- |
| WiredReader | 0x38A0 | temperature, switch outputs, alarm inputs, ivp, RFID | the 0x38 currents and the supply voltage on 0x32 channel 0 |
| WiredIO | 0x1880 | switch outputs, alarm inputs, ivp | voltages only: 0x01 Vref and Vbat, 0x32 per input |

(WR `main/main.c`; IO `wio_wiredcan.h`.) A WiredTouch's word is not fixed: it
sets a flag for each part it finds at boot. Its switch outputs flag means an
I2C relay board answered, not an output on 0x16. (WT `main/main.c`.)
`wired_reader::a_reader_announces_0x38a0_temperature_switch_outputs_alarm_inputs_ivp_and_rfid`,
`wired_io::capabilities_are_0x1880_type_2_version_1_0_2`. The WR dispatcher
test's 0x3AA4 is test data, not what a reader sends. So `CapabilityFlags::IVP`
promises at least one of current, voltage and power sensing, and which one
is the device type's.

WR sends 0x38 only for outputs 0 and 1, its load switches, numbered as 0x16
numbers them, with 0 mA while the output is off; an output whose reading
fails is skipped. In the same pass it sends the supply as 0x32 channel 0.
Both only while its capabilities set ivp. (WR `main/main.c`.) IO's outputs
are low-side switches that measure no current, and it never sends 0x38.

So 0x38 is typed only by a profile with load switches, and is
`Report::Other` otherwise, `Profile::default()` included:
`profiles::per_type_frames_stay_other_without_their_layout`,
`wired_io::no_output_measures_current_so_0x38_is_other`. As 0x16 does, a
typed 0x38 keeps its output byte as it comes, even one that is not a load
switch: `profiles::a_current_keeps_its_output_byte_as_it_comes`.

### Alarm inputs

An input reads one of four states, two bits on the wire: 0 short circuit, 1
contact closed, 2 contact open, 3 open circuit. An armed input not in its
target state is in alarm. (WR `alarm.h`; IO `wio_alarms.h`.)

0x33 carries 16 inputs in 8 bytes, input n in byte n / 2, the high nibble for
even n. Within a nibble: state in bits 0 and 1, armed in bit 2, alarm in bit
3. A device with fewer inputs leaves the rest zero, so the caller keeps its
own count.

Thresholds split a reading: below `short` a short circuit, below `contact`
closed, below `open` open, and the rest open circuit (WR `alarm.c`; IO
`wio_alarms.c`). **Neither firmware checks their order**; a device stores
whatever it is sent. `AlarmThresholds::check_order` refuses thresholds that
do not strictly ascend, since a state would then be unreachable:
`alarm::thresholds_must_strictly_ascend`.

### Touch

WT has three touch pads. Pad 0, 1 and 2 is the chip's touch sensor T7, T9 and
T8, **in that order**. (WT `touch_pins`.)

0xE0 reports a pad: its index, a type, a u16 in ms and a u16 status.

| Type | Meaning | Sent |
| --- | --- | --- |
| 1 | Short press | once, on release |
| 2 | Long press | once, on release |
| 3 | Hold | every second window while the pad is held, about every 0.2 s at the default window |

- **Nothing is sent when a pad is first touched, and nothing when a hold
  ends.** A host sees a hold end only as its repeats stopping. A pad released
  just as it becomes a hold, before the first repeat, sends nothing at all.
- The time is since the device last evaluated its pads, so it is a little over
  one window. It is **not** how long the pad was touched.
- The status is a bitmap of the touch sensors active at that moment: T7
  0x0080, T8 0x0100, T9 0x0200. A pad's own bit is clear in its press.
- A type byte past 3 is kept as `TouchKind::Other`, and the pad byte as it
  comes.

(WT `touch_pad_read_task`, `send_button_press`.)
`wired_touch::a_touch_is_its_pad_type_time_since_the_window_and_status_big_endian`,
`wired_touch::an_unknown_touch_type_and_pad_survive`.

0xA0 carries two settings, each for all the pads, named by byte 0:

| Byte 0 | Setting | Query | Set, and every reply | Default |
| --- | --- | --- | --- | --- |
| 0x01 | Sensitivity | 1 byte | 5 bytes: 0x01, f32 | 0.97 |
| 0x02 | Press window | 1 byte | 3 bytes: 0x02, u16 ms | 100 |

- A pad is touched when its reading falls below its baseline times the
  sensitivity, so nearer 1 is more sensitive. The baseline is measured at boot
  and on each sensitivity write, so no pad may be touched then.
- A set applies at once and is written to flash. **The device checks neither
  value**, so `Request` refuses a sensitivity that is not strictly between 0
  and 1, and a window below 2 ms, as `EncodeError::OutOfRange`. A reply decodes
  whatever is stored.
- The device waits half a window between checks while a pad is touched. Below
  2 ms that is 0 ticks, so its touch task spins until the pad is released.
- The device reads byte 0 without checking the length, so an empty 0xA0 acts
  on a stale byte. No `Request` builds one.
- Another byte 0 is unanswered, and decodes as `Report::Other`.

(WT `twai_read_task`, `touch_pad_set_thresholds`.)
`wired_touch::touch_sensitivity_is_read_with_one_byte_and_set_with_a_big_endian_f32`,
`wired_touch::the_touch_window_is_read_with_one_byte_and_set_with_big_endian_milliseconds`,
`wired_touch::a_sensitivity_not_strictly_between_0_and_1_or_a_window_below_2_ms_is_refused`,
`wired_touch::a_stored_setting_a_host_could_not_send_still_decodes`,
`wired_touch::an_unknown_touch_setting_is_other`.

### LEDs

WT has four LEDs, 0 to 3, and three touch pads. Which LED sits by which pad is
**unverified**.

- 0x11 sets one LED at 5 bytes and reads it at 1. The reply to either is 5
  bytes: LED, red, green, blue, brightness.
- Brightness is 5 bits, 0 to 31. The device drops higher bits without an
  error, so `Request` refuses them as `EncodeError::OutOfRange`.
- An LED past the last is unanswered, so `Request` refuses it as
  `EncodeError::NoSuchLed`.
- The LEDs capability flag says only that the LED driver started. Whether it is
  ever clear on a board with no LEDs fitted is **unverified**, and no command
  reports the count.
- Colours are kept in memory only, and are lost on a restart.
- **LED 3 is the firmware's status LED, so a host's colour there does not
  last.** Each CAN send rewrites its red: 255 on an alert or a failed send,
  otherwise 0. Each frame received, or 30 s without one, switches its green
  between 0 and 128. An OTA rewrites all of it. The reply to a set still
  shows the colour set, since it is built before it is sent. LEDs 0 to 2
  change only by 0x11.
- The device reads byte 0 without checking the length, and any length but 5
  is a read, so an empty 0x11 acts on a stale byte. No `Request` builds one.

(WT `twai_read_task`, `send_twai_message`, `app_main`.) The LED driver is a submodule not
read here, so the colours at boot are **unverified**.
`wired_touch::an_led_is_read_with_one_byte_and_set_with_its_colour_then_brightness`,
`wired_touch::an_led_past_the_fourth_or_a_brightness_over_31_is_refused`.

### Sensors

WT's 0x13 is pascals × 256 and its 0x14 %RH × 1024 (WT `bmp280.h`,
`bmp280_read_fixed`). WR's units for both are **unverified**. WT's 0x15 is the
light sensor's count as read, not lux. Its 0x18 is the CO2 sensor's reading in
ppm; the firmware only labels it CO2, so the unit is the sensor's own and
**unverified**. WT answers a 0x15 or 0x18 query even with no such sensor, or
before its first reading, with 0.

A WT with a BMP280, which has no humidity sensor, still sends 0x14, as 0. Only
the humidity capability flag tells that from a real 0. (WT
`bmp280_read_fixed`.)

0x15 and 0x18 have one known layout, so like 0x13 and 0x14 they decode with
any profile. An f32 is a `WireF32`, which compares by its bits.

## What differs by device type

These are data in `Profile`, from `DeviceType::profile`, or `profile_at` for
the data keyed by firmware version (below). `Profile::default()`
knows none of them, and decoding leaves each such frame `Report::Other`:
`profiles::per_type_frames_stay_other_without_their_layout`,
`profiles::type_independent_frames_decode_without_a_profile`. Encoding one
without its layout is `EncodeError::NoLayout`:
`profiles::a_per_type_frame_without_a_layout_is_refused`.

| Frame | WiredReader | WiredIO | Test |
| --- | --- | --- | --- |
| 0x32 channel | input + 1; channel 0 is the supply | input | `wired_reader::voltage_inputs_are_one_based_on_the_wire_and_channel_0_is_the_supply`, `wired_io::voltage_inputs_are_zero_based_with_the_raw_reading_in_byte_4` |
| 0x32 value | i32 mV at the ADC pin | raw u8 in byte 4 (12-bit ADC >> 4), bytes 1 to 3 zero | the same |
| 0x32 unprompted | channel 0, the supply in mV, every 2 s; inputs only by query | each input every N s once 0xA5 sets N | not pinned: device behaviour |
| 0x36 | 7 bytes: input, three u16 mV | 4 bytes: input, three raw u8 | `wired_reader::thresholds_are_three_big_endian_millivolts_queried_with_one_byte_and_set_with_seven`, `wired_io::thresholds_are_three_raw_bytes_queried_with_one_byte_and_set_with_four` |
| 0x36 defaults | 576, 848, 1200 mV | 0x10, 0xB0, 0xDA | `wired_reader::default_thresholds_are_576_848_1200_mv`, `wired_io::default_thresholds_are_0x10_0xb0_0xda` |
| 0x37 map | three inputs at bits 4, 2, 0 of byte 0 | four inputs a byte at bits 6, 4, 2, 0 | `wired_reader::the_target_map_packs_three_inputs_from_bit_4`, `wired_io::the_target_map_packs_four_inputs_a_byte_from_bit_6` |
| 0x01 heartbeat | none | every 10 s | `profiles::the_wired_reader_has_no_heartbeat_and_the_wired_io_no_temperature` |
| 0x12 temperature | see below | none | the same |
| 0x16 reply | the state read back, 0 or 1; outputs 0, 1, 2, 4, 5 only | the request echoed, any non-zero on | `wired_io::an_echoed_nonzero_level_reads_as_on_and_re_encodes_as_1` |
| 0x17 query | not answered | answered | not pinned: the request is an empty frame either way |
| 0x38 | outputs 0 and 1, the load switches | never sent | `wired_reader::current_is_an_output_and_big_endian_milliamps`, `wired_io::no_output_measures_current_so_0x38_is_other` |

The WiredTouch has none of the alarm frames, no 0x01 and no 0x38. What differs
on it:

| Frame | WiredTouch | Test |
| --- | --- | --- |
| 0x11 | see LEDs; neither other type has it | `profiles::an_led_frame_is_other_on_a_type_with_no_led_command` |
| 0x12 | i32 hundredths of a degree | `wired_touch::temperature_is_hundredths_of_a_degree_at_any_version` |
| 0x16 | 2 bytes set an I2C relay board: board, levels; the reply is 1 byte, the board | `wired_touch::relay_board_and_raw_adc_frames_are_other`, `wired_touch::an_output_request_is_refused_since_it_would_reach_a_relay_board` |
| 0x17 | 1 byte queries a relay board; the reply is 4: board, I2C address, present, levels | the same |
| 0x32 | an empty query; the reply is 2: a raw 12-bit ADC reading, u16 | `wired_touch::relay_board_and_raw_adc_frames_are_other` |
| 0xA0, 0xE0 | see Touch | `profiles::per_type_frames_stay_other_without_their_layout` |

`Profile::relay_boards` marks the 0x16 and 0x17 difference, so both are
`Report::Other` and an output request is `EncodeError::NoLayout`. 0xA0 and
0xE0 are typed only by a profile with touch pads, and 0x11 by one with LEDs.

A value in another unit than its type's is `EncodeError::UnitMismatch`:
`profiles::a_value_in_the_wrong_unit_is_refused`. An input past the profile's
count is `EncodeError::NoSuchInput`: `profiles::an_input_past_the_profile_is_refused`.
Decoding agrees: a 0x32 channel past the inputs, other than the supply's, is
`Report::Other`:
`profiles::a_voltage_channel_past_the_profiles_inputs_decodes_as_other`.
So is an input a profile's target map cannot place (past 16, or a first shift
too small), and such a profile leaves a 0x37 map `Report::Other`:
`profiles::a_target_map_a_profile_cannot_fit_is_other_and_refused_without_panicking`.

Every typed report round-trips on each profile:
`profiles::every_report_round_trips_on_the_wired_touch`,
`profiles::every_report_round_trips_on_the_wired_reader`,
`profiles::every_report_round_trips_on_the_wired_io`.

## What differs by firmware version

The WiredReader's 0x12 is the high-side driver's die temperature, not
ambient. It is hundredths of a degree from 0.1.36 (WR
`WR_CAN_TEMPERATURE_UNITS_PER_C`; its commit says the frame carried whole
degrees before) and whole degrees on 0.1.33. The firmware's history is
squashed, so whether 0.1.34 and 0.1.35 send whole degrees or hundredths is
**unverified**, and their 0x12 stays `Report::Other`.
`device::wired_reader_temperature_is_whole_degrees_to_0_1_33_and_hundredths_from_0_1_36`,
`wired_reader::temperature_is_hundredths_of_a_degree_from_0_1_36`,
`wired_reader::temperature_is_whole_degrees_on_0_1_33`. A profile with no
firmware version (`DeviceType::profile`) leaves 0x12 `Report::Other` too:
`device::a_profile_without_a_firmware_version_has_no_temperature_unit`.

WT was read at 0.1.19 and 0.1.25. Every frame's layout is the same in both, so
its profile does not depend on the version. Two behaviours changed between them:

- From 0.1.20 it answers an empty 0x05. At 0.1.19 it sends 0x05 only on change.
- It restarts when its CAN controller goes bus-off, where 0.1.19 tried to
  recover.

No commit carries version 0.1.24, so what it does is inferred from the commits
either side. Anything before 0.1.19 is **unverified**. These frames have been
seen on a live bus from boards on 0.1.24 and 0.1.25:

- 0x00, and 0x12 to 0x15 at 4 bytes, as this crate decodes them. A length
  does not prove a unit.
- 0x11 at 5 bytes. That an LED then shows the colour set is **unverified**.
- 0xE0 at 6 bytes: a hold on pad 2 with status 0x0100, which is T8.
- 0xA0 answering each one-byte query: `01 3F7851EC` (0.97) and `02 0064` (100).

No 0xA0 write, short press, long press or 0x18 has been seen.

IO was read at 1.0.2. Its 0x01 is also 5 bytes on 0.0.3 and 0.0.6, seen on a
live bus.

The WR dispatcher test's device reports version 0.1.33 while running the
0.1.36 codec; its capabilities and version vectors keep 0.1.33 as data.

Also changed in WR 0.1.34 and 0.1.35, per its PRs #5, #7 and #9 and not
visible in the squashed history: 0x35, 0x16, 0xA4 and which Wiegand reads
are accepted. What 0.1.33 does differently there is **unverified**.

## Card reads and Wiegand-26

0x41 carries the bit count, then the card's data bits with both parity bits
stripped, as a little-endian u32. WR 0.1.36 sends only 26-bit reads whose
parity holds. A 26-bit card's 24 data bits are the facility code (8) above
the number (16). On the wire the 26 bits are even parity over the first 12
data bits, the data, then odd parity over the last 12. (WR `wiegand.c`,
`wiegand.h` and `core/tests/wiegand`.)

- `wiegand::facility_is_the_top_8_data_bits_and_number_the_low_16`
- `wiegand::a_card_read_of_another_width_is_not_wiegand_26`
- `wiegand::leading_parity_is_even_and_trailing_parity_odd`
- `wiegand::a_wrong_parity_bit_or_a_bit_past_26_is_refused`

## Reserved values

WR's tests send 0x80000000 on 0x13, 0x14, 0x32 and 0x38 under the name "no
value is reserved as invalid". Where the firmware sends it is **unverified**,
so the crate keeps it as the integer it is.
