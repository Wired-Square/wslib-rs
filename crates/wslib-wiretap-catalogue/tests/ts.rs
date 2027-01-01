#![cfg(feature = "ts")]
//! Each declaration as a consumer's generated file declares it, under its
//! `Config` (`large_int` as `number`), doc comments aside.

use ts_rs::{Config, TS};
use wslib_modbus::{LengthRule, ModbusSignal, ModbusWrite, Selector, VendorLen};
use wslib_wiretap_catalogue::device::{
    AmountUnit, CapabilityInfo, CapabilityName, CapabilitySource, CommandInfo, CommandName,
    CommandStep, CommandWrite, Device, DeviceBattery, DeviceCan, DeviceCommand, DeviceLimits,
    DeviceMeter, DeviceModbus, DeviceModel, DeviceProtocol, DeviceSolar, DeviceSolarTotal,
    FlowDirection, FromInfo, FromName, IdentifyValue, KindInfo, KindName, MeterDirection,
    SignalRef, TriedOn, WriteValue,
};
use wslib_wiretap_catalogue::model::{
    CanConfig, Catalogue, ChecksumParameters, Confidence, DisplayHint, EffectiveDefaults, Frame,
    FrameChecksum, FrameTunnel, FunctionCode, HeaderField, HeaderFieldPosition,
    IsoTpTunnelAddressing, IsoTpTunnelPayload, LimitKey, Meta, ModbusConfig, Mux, MuxCase, NodeDef,
    Protocol, RegisterType, SerialConfig, Signal, SignalFormat, TunnelProtocol, ValidationError,
};
use wslib_wiretap_catalogue::summary::{CaseRow, CatalogueSummary, FrameRow, MuxRow};
use wslib_wiretap_catalogue::validate::{ChecksumInput, ExistingFrame, FrameInput, SignalInput};
use wslib_wiretap_catalogue::{
    DeclaredSafety, DiffKind, DiffRow, DtcFormat, FrameLayout, LayoutRange, MirrorVerdict,
    RangeKind, RtuSettings, ServiceSafety, UdsConfig, UdsEntry, UdsService, UdsSide, UdsTables,
    UnsupportedFormat,
};

fn decl<T: TS>() -> String {
    T::decl(&Config::new().with_large_int("number"))
        .lines()
        .filter(|line| !line.starts_with("/**") && !line.starts_with(" *"))
        .collect()
}

#[test]
fn a_diff_row_is_the_editors_diff_line() {
    assert_eq!(
        decl::<DiffKind>(),
        r#"type DiffKind = "context" | "add" | "remove";"#
    );
    assert_eq!(
        decl::<DiffRow>(),
        "type DiffLine = { kind: DiffKind, text: string, oldLine: number | null, newLine: number | null, };"
    );
}

#[test]
fn a_register_type_is_its_lower_case_name() {
    assert_eq!(
        decl::<RegisterType>(),
        r#"type RegisterType = "input" | "holding" | "coil" | "discrete";"#
    );
}

/// A consumer's `ModbusRtuOptions.ts`, from its `export type` line on.
#[test]
fn rtu_settings_declare_as_modbus_rtu_options() {
    let full = RtuSettings::decl(&Config::new().with_large_int("number"));
    assert_eq!(
        full,
        r#"type ModbusRtuOptions = { 
/**
 * Device address filter (1-247). `None` syncs on any valid address.
 */
device_address?: number, 
/**
 * Whether a message has to pass its CRC to be framed. `false` is a lenient
 * mode, not "no framing" — see `CrcPolicy::Lenient`.
 */
validate_crc?: boolean, 
/**
 * Function codes the RTU length rules do not model but this line carries.
 * Framed by CRC search instead; empty leaves stock Modbus untouched.
 */
vendor_functions?: Array<number>, 
/**
 * Whether address 0 may start a message, for a master that broadcasts.
 */
allow_broadcast?: boolean, 
/**
 * Frame every function code, declared or not. What a tap on an unknown
 * line wants, at the cost of a fabricated message about once in 260
 * resyncs — see `ModbusRtuStream::frame_any_function`.
 */
any_function?: boolean, };"#
    );
}

/// Served camelCase; a field serde skips when empty is optional.
#[test]
fn a_serial_config_keeps_its_served_camel_case_shape() {
    assert_eq!(
        decl::<SerialConfig>(),
        "type SerialConfig = { encoding?: FramingMode | null, byteOrder?: Endianness | null, \
         frameIdMask?: number | null, headerLength?: number | null, \
         minFrameLength?: number | null, checksum?: FrameChecksum | null, \
         fields?: { [key in string]: HeaderField }, frameIdStartByte?: number | null, \
         frameIdBytes?: number | null, frameIdByteOrder?: Endianness | null, \
         sourceAddressStartByte?: number | null, sourceAddressBytes?: number | null, \
         sourceAddressByteOrder?: Endianness | null, \
         headerFields?: Array<HeaderFieldPosition>, };"
    );
    assert_eq!(
        decl::<HeaderField>(),
        "type HeaderField = { mask?: number | null, shift?: number | null, \
         format?: string | null, endianness?: Endianness | null, startByte?: number | null, \
         bytes?: number | null, };"
    );
    assert_eq!(
        decl::<HeaderFieldPosition>(),
        "type HeaderFieldPosition = { name: string, mask?: number | null, \
         byteOrder: Endianness, format: string, startByte: number, bytes: number, };"
    );
}

/// The resolved catalogue as `catalogue.parse` serves it. A field serde skips when
/// empty is optional; numeric map keys are JSON object keys, so strings.
#[test]
fn the_resolved_model_is_served_camel_case() {
    assert_eq!(
        decl::<Protocol>(),
        "type Protocol = \"can\" | \"serial\" | \"modbus\" | \"uds\";"
    );
    assert_eq!(
        decl::<UdsSide>(),
        "type UdsSide = \"request\" | \"response\";"
    );
    assert_eq!(
        decl::<SignalFormat>(),
        "type SignalFormat = \"ascii\" | \"utf8\" | \"hex\" | \"enum\" | \"unix_time\" | \"other\";"
    );
    assert_eq!(
        decl::<Confidence>(),
        "type Confidence = \"none\" | \"low\" | \"medium\" | \"high\";"
    );
    assert_eq!(
        decl::<DisplayHint>(),
        "type DisplayHint = { widget: string, [option: string]: unknown };"
    );
    assert_eq!(
        decl::<Signal>(),
        "type Signal = { name?: string | null, startBit?: number | null, \
         bitLength?: number | null, signed?: boolean | null, endianness?: Endianness | null, \
         wordOrder?: Endianness | null, factor?: number | null, offset?: number | null, \
         unit?: string | null, precision?: number | null, min?: number | null, \
         max?: number | null, format?: SignalFormat | null, enum?: { [key in string]: string } | null, \
         confidence?: Confidence | null, display?: DisplayHint | null, \
         notes?: Array<string>, inherited?: boolean, modbusRegister?: number | null, \
         modbusRegisterCount?: number | null, writable?: boolean | null, \
         unreadableLimit?: LimitKey | null, };"
    );
    assert_eq!(decl::<LimitKey>(), "type LimitKey = \"min\" | \"max\";");
    assert_eq!(
        decl::<MuxCase>(),
        "type MuxCase = { signals: Array<Signal>, mux?: Mux | null, notes?: Array<string>, };"
    );
    assert_eq!(
        decl::<Mux>(),
        "type Mux = { name?: string | null, startBit: number, bitLength: number, \
         default?: string | null, notes?: Array<string>, \
         cases: { [key in string]: MuxCase }, caseOrder: Array<string>, };"
    );
    assert_eq!(
        decl::<FrameChecksum>(),
        "type FrameChecksum = { name?: string | null, algorithm: string, startByte: number, \
         byteLength: number, endianness?: Endianness | null, calcStartByte: number, \
         calcEndByte?: number | null, notes?: Array<string>, polynomial?: number | null, \
         init?: number | null, xorOut?: number | null, reflectIn?: boolean | null, \
         reflectOut?: boolean | null, offset?: number | null, };"
    );
    assert_eq!(
        decl::<ChecksumParameters>(),
        "type ChecksumParameters = { polynomial?: number | null, init?: number | null, \
         xorOut?: number | null, reflectIn?: boolean | null, reflectOut?: boolean | null, \
         offset?: number | null, };"
    );
    assert_eq!(
        decl::<TunnelProtocol>(),
        "type TunnelProtocol = \"modbusRtu\" | \"isoTp\";"
    );
    assert_eq!(
        decl::<IsoTpTunnelAddressing>(),
        "type IsoTpTunnelAddressing = \"normal\" | \"extended\" | \"mixed\";"
    );
    assert_eq!(
        decl::<IsoTpTunnelPayload>(),
        "type IsoTpTunnelPayload = \"raw\" | \"uds\";"
    );
    assert_eq!(
        decl::<FrameTunnel>(),
        "type FrameTunnel = { protocol: TunnelProtocol, deviceAddress?: number | null, \
         vendorFunctions?: Array<number>, allowBroadcast?: boolean, peer?: number | null, \
         addressing?: IsoTpTunnelAddressing | null, address?: number | null, \
         peerAddress?: number | null, functional?: number | null, \
         carries?: IsoTpTunnelPayload | null, node?: string | null, notes?: Array<string>, };"
    );
    assert_eq!(
        decl::<Frame>(),
        "type Frame = { key: string, frameId: number, protocol: Protocol, \
         name?: string | null, length: number, transmitter?: string | null, \
         interval?: number | null, bus?: number | null, isExtended?: boolean | null, \
         isFd?: boolean | null, signals: Array<Signal>, mux?: Mux | null, \
         tunnel?: FrameTunnel | null, mirrorOf?: string | null, copyFrom?: string | null, \
         disabled?: boolean, modbusRegisterType?: RegisterType | null, modbusRegisterCount?: number | null, \
         modbusNode?: string | null, modbusDeviceAddress?: number | null, \
         udsRequest?: Array<number> | null, udsSide?: UdsSide | null, \
         udsNode?: string | null, udsResponse?: Array<number> | null, \
         udsSessions?: Array<number>, udsSecurity?: number | null, \
         delimiter?: Array<number> | null, notes?: Array<string>, \
         checksums?: Array<FrameChecksum>, inheritedFields?: Array<string>, };"
    );
    assert_eq!(
        decl::<CanConfig>(),
        "type CanConfig = { defaultByteOrder?: Endianness | null, \
         defaultInterval?: number | null, defaultExtended?: boolean | null, \
         defaultFd?: boolean | null, frameIdMask?: number | null, \
         fields?: { [key in string]: HeaderField }, };"
    );
    assert_eq!(
        decl::<ModbusConfig>(),
        "type ModbusConfig = { deviceAddress?: number | null, registerBase?: number | null, \
         defaultInterval?: number | null, defaultByteOrder?: Endianness | null, \
         defaultWordOrder?: Endianness | null, \
         functionCodes?: { [key in string]: FunctionCode }, };"
    );
    assert_eq!(
        decl::<FunctionCode>(),
        "type FunctionCode = { name?: string | null, lengths?: Array<LengthRule>, \
         notes?: Array<string>, };"
    );
    assert_eq!(
        decl::<Meta>(),
        "type Meta = { name: string, version: number, defaultFrame?: Protocol | null, \
         unsupportedFormat?: UnsupportedFormat | null, };"
    );
    assert_eq!(
        decl::<UnsupportedFormat>(),
        r#"type UnsupportedFormat = { "kind": "tooNew", format: number, newest: number, } | { "kind": "unreadable" };"#
    );
    assert_eq!(
        decl::<NodeDef>(),
        "type NodeDef = { name: string, deviceAddress?: number | null, \
         notes?: Array<string>, uds?: UdsTables | null, };"
    );
    assert_eq!(
        decl::<EffectiveDefaults>(),
        "type EffectiveDefaults = { canByteOrder: Endianness, serialByteOrder: Endianness, \
         modbusByteOrder: Endianness, modbusWordOrder: Endianness, \
         modbusRegisterBase: number, udsByteOrder: Endianness, };"
    );
    assert_eq!(
        decl::<Catalogue>(),
        "type Catalog = { meta: Meta, protocol: Protocol, can?: CanConfig | null, \
         serial?: SerialConfig | null, modbus?: ModbusConfig | null, uds?: UdsConfig | null, \
         frames: Array<Frame>, nodes?: Array<NodeDef>, device?: Device | null, \
         effectiveDefaults: EffectiveDefaults, };"
    );
    assert_eq!(
        decl::<ValidationError>(),
        "type ValidationError = { field: string, message: string, };"
    );
}

/// A command, `from` and capability name is served as the file spells it.
#[test]
fn a_device_is_served_camel_case_with_its_names_as_the_file_has_them() {
    assert_eq!(
        decl::<Device>(),
        "type Device = { kind?: string | null, make?: string | null, \
         protocol?: DeviceProtocol | null, protocolInUse?: DeviceProtocol | null, \
         unknownProtocol?: string | null, modbus?: DeviceModbus | null, \
         can?: DeviceCan | null, identify?: SignalRef | null, \
         models?: { [key in string]: DeviceModel }, battery?: DeviceBattery | null, \
         solarTotal?: DeviceSolarTotal | null, solar?: Array<DeviceSolar>, meters?: Array<DeviceMeter>, \
         capability?: { [key in CapabilityName]?: CapabilitySource }, \
         commands?: { [key in string]: DeviceCommand }, limits?: DeviceLimits | null, \
         triedOn?: Array<TriedOn>, };"
    );
    assert_eq!(
        decl::<CommandWrite>(),
        "type CommandWrite = { signal?: string | null, value?: WriteValue | null, \
         from?: string | null, unknownKeys?: Array<string>, };"
    );
    assert_eq!(
        decl::<DeviceProtocol>(),
        "type DeviceProtocol = \"modbus\" | \"can\";"
    );
    assert_eq!(decl::<WriteValue>(), "type WriteValue = number | string;");
    assert_eq!(
        decl::<IdentifyValue>(),
        "type IdentifyValue = number | string;"
    );
    assert_eq!(
        decl::<CommandInfo>(),
        "type CommandInfo = { name: CommandName, description: string, takes: Array<FromName>, };"
    );
    assert_eq!(
        decl::<FromInfo>(),
        "type FromInfo = { name: FromName, description: string, unit?: AmountUnit, };"
    );
    assert_eq!(
        decl::<CapabilityInfo>(),
        "type CapabilityInfo = { name: CapabilityName, description: string, unit: AmountUnit, };"
    );
    assert_eq!(
        decl::<CapabilityName>(),
        "type CapabilityName = \"rated\" | \"max_charge\" | \"max_discharge\" | \"max_import\" | \"max_export\";"
    );
    assert_eq!(
        decl::<CommandName>(),
        "type CommandName = \"charge\" | \"discharge\" | \"self_consume\" | \"charge_only\" | \
         \"preserve\" | \"limit_solar\" | \"limit_output\";"
    );
    assert_eq!(
        decl::<KindInfo>(),
        "type KindInfo = { name: KindName, description: string, commands: Array<CommandName>, \
         capabilities: Array<CapabilityName>, };"
    );
    assert_eq!(
        decl::<KindName>(),
        "type KindName = \"inverter\" | \"hv_battery\" | \"meter\";"
    );
    assert_eq!(
        decl::<FromName>(),
        "type FromName = \"power\" | \"max_charge_power\" | \"max_discharge_power\" | \
         \"max_export_power\" | \"max_import_power\" | \"max_solar_power\" | \
         \"max_output_power\" | \"max_output_percent\" | \"min\";"
    );
    assert_eq!(
        decl::<AmountUnit>(),
        "type AmountUnit = \"watts\" | \"percent\";"
    );
}

#[test]
fn every_part_of_a_device_is_declared() {
    assert_eq!(
        decl::<DeviceModbus>(),
        "type DeviceModbus = { port?: number | null, };"
    );
    assert_eq!(
        decl::<DeviceCan>(),
        "type DeviceCan = { bitrate?: number | null, dataBitrate?: number | null, };"
    );
    assert_eq!(
        decl::<SignalRef>(),
        "type SignalRef = { frame?: string | null, signal?: string | null, \
         unknownKeys?: Array<string>, };"
    );
    assert_eq!(
        decl::<DeviceModel>(),
        "type DeviceModel = { identify?: IdentifyValue | null, };"
    );
    assert_eq!(
        decl::<DeviceBattery>(),
        "type DeviceBattery = { level?: SignalRef | null, voltage?: SignalRef | null, \
         current?: SignalRef | null, power?: SignalRef | null, positive?: FlowDirection | null, \
         charged?: SignalRef | null, discharged?: SignalRef | null, \
         chargedFromGrid?: SignalRef | null, chargedFromSolar?: SignalRef | null, };"
    );
    assert_eq!(
        decl::<DeviceSolarTotal>(),
        "type DeviceSolarTotal = { generated?: SignalRef | null, };"
    );
    assert_eq!(
        decl::<DeviceSolar>(),
        "type DeviceSolar = { level?: SignalRef | null, voltage?: SignalRef | null, \
         current?: SignalRef | null, power?: SignalRef | null, generated?: SignalRef | null, };"
    );
    assert_eq!(
        decl::<FlowDirection>(),
        "type FlowDirection = \"charging\" | \"discharging\";"
    );
    assert_eq!(
        decl::<DeviceMeter>(),
        "type DeviceMeter = { name?: string | null, power?: SignalRef | null, \
         imported?: SignalRef | null, exported?: SignalRef | null, voltage?: SignalRef | null, \
         current?: SignalRef | null, frequency?: SignalRef | null, \
         positive?: MeterDirection | null, };"
    );
    assert_eq!(
        decl::<MeterDirection>(),
        "type MeterDirection = \"importing\" | \"exporting\";"
    );
    assert_eq!(
        decl::<CapabilitySource>(),
        "type CapabilitySource = number | SignalRef;"
    );
    assert_eq!(
        decl::<DeviceCommand>(),
        "type DeviceCommand = { steps: Array<CommandStep>, unknownKeys?: Array<string>, };"
    );
    assert_eq!(
        decl::<CommandStep>(),
        "type CommandStep = { frame?: string | null, writes: Array<CommandWrite>, \
         unknownKeys?: Array<string>, };"
    );
    assert_eq!(
        decl::<DeviceLimits>(),
        "type DeviceLimits = { writesPerRegisterPerDay?: number | null, };"
    );
    assert_eq!(
        decl::<TriedOn>(),
        "type TriedOn = { model?: string | null, firmware?: string | null, };"
    );
}

/// The UDS tables, named apart from wslib-uds's own `Uds…` declarations.
#[test]
fn the_uds_tables_are_served_camel_case() {
    assert_eq!(
        decl::<UdsConfig>(),
        "type UdsConfig = { tables?: UdsTables, defaultByteOrder?: Endianness | null, \
         dtcFormat?: UdsDtcFormat | null, };"
    );
    assert_eq!(
        decl::<UdsTables>(),
        "type UdsTables = { sessions?: { [key in string]: UdsEntry }, \
         securityLevels?: { [key in string]: UdsEntry }, \
         dtcs?: { [key in string]: UdsEntry }, \
         services?: { [key in string]: UdsService }, \
         nrcs?: { [key in string]: UdsEntry }, };"
    );
    assert_eq!(
        decl::<UdsEntry>(),
        "type UdsEntry = { name?: string | null, notes?: Array<string>, };"
    );
    assert_eq!(
        decl::<UdsService>(),
        "type UdsService = { name?: string | null, safety?: UdsDeclaredSafety | null, \
         notes?: Array<string>, };"
    );
    assert_eq!(
        decl::<DeclaredSafety>(),
        "type UdsDeclaredSafety = UdsSafety;"
    );
    assert_eq!(
        decl::<ServiceSafety>(),
        "type UdsServiceSafety = { class: UdsSafety, declared?: UdsDeclaredSafety | null, };"
    );
    assert_eq!(
        decl::<DtcFormat>(),
        "type UdsDtcFormat = \"iso14229\" | \"j2012\";"
    );
}

/// `VendorLen` is served through its catalogue form.
#[test]
fn a_length_rule_is_the_catalogues_function_code_layout() {
    assert_eq!(
        decl::<LengthRule>(),
        "type LengthRule = { when?: Selector | null, len: VendorLen, };"
    );
    assert_eq!(
        decl::<Selector>(),
        "type Selector = { offset: number, value: number, };"
    );
    assert_eq!(
        decl::<VendorLen>(),
        "type VendorLen = { fixed: number } | { countAt: number, overhead: number };"
    );
}

#[test]
fn a_frame_layout_is_the_bit_layout_preview() {
    assert_eq!(
        decl::<FrameLayout>(),
        "type FrameLayout = { byteLength: number, ranges: Array<LayoutRange>, };"
    );
    assert_eq!(
        decl::<LayoutRange>(),
        "type LayoutRange = { name?: string | null, startBit: number, bitLength: number, \
         kind: RangeKind, edited?: boolean, };"
    );
    assert_eq!(
        decl::<RangeKind>(),
        "type RangeKind = \"signal\" | \"selector\" | \"checksum\";"
    );
}

#[test]
fn validation_inputs_may_leave_out_what_serde_defaults() {
    assert_eq!(
        decl::<FrameInput>(),
        "type FrameInput = { protocol?: string, key?: string, length?: number | null, \
         transmitter?: string | null, interval?: number | null, maxLength?: number | null, \
         extended?: boolean | null, defaultExtended?: boolean | null, \
         registerNumber?: number | null, \
         deviceAddress?: number | null, registerType?: string | null, \
         registerBase?: number | null, nodeAddress?: number | null, \
         delimiter?: Array<number> | null, existingKeys?: Array<string>, \
         existingFrames?: Array<ExistingFrame>, originalKey?: string | null, \
         availablePeers?: Array<string>, };"
    );
    assert_eq!(
        decl::<ExistingFrame>(),
        "type ExistingFrame = { key: string, extended?: boolean | null, };"
    );
    assert_eq!(
        decl::<SignalInput>(),
        "type SignalInput = { name?: string, startBit?: number | null, \
         bitLength?: number | null, endianness?: string | null, min?: number | null, \
         max?: number | null, format?: string | null, enum?: unknown, };"
    );
    assert_eq!(
        decl::<ChecksumInput>(),
        "type ChecksumInput = { name?: string, algorithm?: string, startByte?: number | null, \
         byteLength?: number | null, endianness?: string | null, \
         calcStartByte?: number | null, calcEndByte?: number | null, frameLength?: number, };"
    );
}

#[test]
fn a_summary_nests_mux_rows_through_their_cases() {
    assert_eq!(
        decl::<CatalogueSummary>(),
        "type CatalogSummary = { name: string, version: number, \
         unsupportedFormat?: UnsupportedFormat | null, defaults: EffectiveDefaults, \
         counts: SummaryCounts, frames: Array<FrameRow>, };"
    );
    assert_eq!(
        decl::<FrameRow>(),
        "type FrameRow = { protocol: Protocol, key: string, frameId?: number | null, \
         name?: string | null, length: number, transmitter?: string | null, \
         bus?: number | null, interval?: Interval | null, notes?: Array<string>, \
         inheritedFields?: Array<string>, signals: Array<SignalRow>, mux?: MuxRow | null, \
         tunnel?: FrameTunnel | null, udsRequest?: Array<number> | null, \
         udsSide?: UdsSide | null, udsNode?: string | null, \
         udsResponsePrefix?: Array<number> | null, udsSessions?: Array<number>, \
         udsSecurity?: number | null, };"
    );
    assert_eq!(
        decl::<MuxRow>(),
        "type MuxRow = { name?: string | null, startBit: number, bitLength: number, \
         default?: string | null, notes?: Array<string>, cases: Array<CaseRow>, };"
    );
    assert_eq!(
        decl::<CaseRow>(),
        "type CaseRow = { key: string, values: Array<CaseRange>, notes?: Array<string>, \
         signals: Array<SignalRow>, mux?: MuxRow | null, };"
    );
}

#[test]
fn a_mirror_verdict_is_served_camel_case() {
    assert_eq!(
        decl::<MirrorVerdict>(),
        "type MirrorVerdict = { sourceFrameId: number, sourceIsExtended: boolean, \
         isValid: boolean | null, timeDeltaMs: number, mismatchedByteIndices: Array<number>, };"
    );
}

#[test]
fn a_modbus_manifest_is_snake_case() {
    assert_eq!(
        decl::<ModbusSignal>(),
        "type ModbusSignal = { name: string, start_bit: number, bit_length: number, \
         factor: number | null, offset: number | null, unit: string | null, signed: boolean, \
         format: SignalFormat | null, byte_order: Endianness | null, \
         word_order: Endianness | null, enum: { [key in string]: string } | null, \
         display?: DisplayHint | null, };"
    );
    assert_eq!(
        decl::<ModbusWrite>(),
        "type ModbusWrite = { bank: WriteBank, address: number, value: number, mask: number, };"
    );
}
