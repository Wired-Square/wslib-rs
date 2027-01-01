#![cfg(feature = "ts")]
//! The typed edit ops as an edit request deserialises them, under a consumer's
//! `Config`, doc comments aside. Every key serde fills by default is optional.

use ts_rs::{Config, TS};
use wslib_wiretap_catalogue::edit::{
    CanConfigFields, DeviceFields, EditOp, FrameFields, HeaderFieldFields, Mask, MetaFields,
    ModbusConfigFields, MuxFields, SerialChecksumFields, SerialConfigFields, SignalFields,
    TunnelFields, UdsConfigFields, UdsEntryFields, UdsHexBytes, UdsTableName,
};

fn decl<T: TS>() -> String {
    T::decl(&Config::new().with_large_int("number"))
        .lines()
        .filter(|line| !line.trim_start().starts_with("/**") && !line.trim_start().starts_with('*'))
        .collect()
}

/// Blank text and one note or many are accepted where the op folds them.
#[test]
fn the_field_sets_are_camel_case() {
    assert_eq!(
        decl::<SignalFields>(),
        "type SignalFields = { name?: string, startBit?: number, bitLength?: number, \
         factor?: number | null, offset?: number | null, unit?: string | null, \
         signed?: boolean | null, byteOrder?: Endianness | \"\" | null, \
         wordOrder?: Endianness | \"\" | null, \
         min?: number | null, max?: number | null, writable?: boolean | null, \
         format?: string | null, \
         confidence?: Confidence | \"\" | null, enum?: { [key in string]: string }, \
         notes?: string | Array<string> | null, display?: DisplayHint | null, };"
    );
    assert_eq!(
        decl::<FrameFields>(),
        "type FrameFields = { length?: number | null, transmitter?: string | null, \
         intervalMs?: number | null, notes?: string | Array<string> | null, \
         extended?: boolean | null, fd?: boolean | null, bus?: number | null, \
         copy?: string | null, mirrorOf?: string | null, delimiter?: Array<number>, \
         registerNumber?: number | null, nodeAddress?: number | null, \
         registerType?: RegisterType | null, name?: string | null, node?: string | null, \
         request?: UdsHexBytes | null, side?: UdsSide | null, response?: UdsHexBytes | null, \
         session?: Array<number>, security?: number | null, };"
    );
    assert_eq!(
        decl::<UdsHexBytes>(),
        "type UdsHexBytes = Array<number> | string;"
    );
    assert_eq!(
        decl::<MuxFields>(),
        "type MuxFields = { name?: string, startBit?: number, bitLength?: number, \
         notes?: string | Array<string> | null, };"
    );
    assert_eq!(
        decl::<MetaFields>(),
        "type MetaFields = { name: string, version: number, defaultFrame?: Protocol | null, \
         };"
    );
    assert_eq!(
        decl::<ModbusConfigFields>(),
        "type ModbusConfigFields = { deviceAddress?: number | null, \
         registerBase?: number | null, defaultInterval?: number | null, \
         defaultByteOrder?: Endianness | null, defaultWordOrder?: Endianness | null, \
         port?: number | null, };"
    );
}

#[test]
fn a_header_field_is_a_mask_or_a_position() {
    assert_eq!(
        decl::<CanConfigFields>(),
        "type CanConfigFields = { defaultByteOrder?: Endianness | null, \
         defaultInterval?: number | null, defaultExtended?: boolean | null, \
         defaultFd?: boolean | null, frameIdMask?: Mask | null, \
         fields?: { [key in string]: HeaderFieldFields }, \
         bitrate?: number | null, dataBitrate?: number | null, };"
    );
    assert_eq!(
        decl::<SerialConfigFields>(),
        "type SerialConfigFields = { encoding?: string | null, \
         byteOrder?: Endianness | null, frameIdMask?: Mask | null, \
         headerLength?: number | null, minFrameLength?: number | null, \
         checksum?: SerialChecksumFields | null, \
         fields?: { [key in string]: HeaderFieldFields }, };"
    );
    assert_eq!(
        decl::<HeaderFieldFields>(),
        "type HeaderFieldFields = { mask?: Mask, startByte?: number | null, \
         bytes?: number | null, shift?: number | null, format?: string | null, \
         byteOrder?: Endianness | null, };"
    );
    assert_eq!(decl::<Mask>(), "type Mask = number | string;");
    assert_eq!(
        decl::<SerialChecksumFields>(),
        "type SerialChecksumFields = { name?: string | null, algorithm: string, \
         startByte: number, byteLength?: number, calcStartByte?: number, \
         calcEndByte?: number | null, endianness?: Endianness | null, \
         polynomial?: number | null, init?: number | null, xorOut?: number | null, \
         reflectIn?: boolean | null, reflectOut?: boolean | null, offset?: number | null, \
         notes?: string | Array<string> | null, };"
    );
}

#[test]
fn every_edit_op_is_tagged_on_op() {
    assert_eq!(
        decl::<EditOp>(),
        "type EditOp = { \"op\": \"SetTable\", path: Array<string>, \
         value: { [key in string]: unknown }, managedKeys?: Array<string>, \
         replaceContents?: boolean, sortParentNumeric?: boolean, \
         skipIfExists?: boolean, errorIfExists?: boolean, } | { \"op\": \"UpsertFrame\", \
         protocol: string, key: string, value: { [key in string]: unknown }, \
         managedKeys?: Array<string>, renameFrom?: string | null, \
         initialSignals?: Array<{ [key in string]: unknown }>, \
         } | { \"op\": \"UpsertArrayItem\", arrayPath: Array<string>, \
         value: { [key in string]: unknown }, index?: number | null, \
         sortKeys?: Array<string>, } | { \"op\": \"RemoveArrayItem\", \
         arrayPath: Array<string>, index: number, removeIfEmpty?: boolean, \
         } | { \"op\": \"RenameKey\", parentPath: Array<string>, old: string, new: string, \
         setValue?: { [key in string]: unknown } | null, managedKeys?: Array<string>, \
         sortNumeric?: boolean, updateTransmitterRefs?: boolean, \
         errorIfExists?: boolean, } | { \"op\": \"DeleteAtPath\", path: Array<string>, \
         sortParentNumeric?: boolean, } | { \"op\": \"UpsertSignal\", \
         ownerPath: Array<string>, index?: number | null, signal: SignalFields, \
         } | { \"op\": \"SetFrame\", protocol: Protocol, key: string, \
         renameFrom?: string | null, frame: FrameFields, } | { \"op\": \"AddFrame\", \
         protocol: Protocol, key: string, frame: FrameFields, } | { \"op\": \"SetMux\", \
         ownerPath: Array<string>, mux: MuxFields, } | { \"op\": \"SetMeta\", \
         meta: MetaFields, } | { \"op\": \"SetCanConfig\", config: CanConfigFields, \
         } | { \"op\": \"SetSerialConfig\", config: SerialConfigFields, \
         } | { \"op\": \"SetModbusConfig\", config: ModbusConfigFields, \
         } | { \"op\": \"SetTunnel\", key: string, tunnel?: TunnelFields | null, \
         } | { \"op\": \"SetUdsConfig\", config: UdsConfigFields, \
         } | { \"op\": \"SetUdsEntry\", node?: string | null, table: UdsTableName, \
         key: number, entry?: UdsEntryFields | null, \
         } | { \"op\": \"SetNodeAddress\", node: string, address?: number | null, \
         } | { \"op\": \"SetDevice\", node: string, device: DeviceFields, \
         } | { \"op\": \"SetDeviceIdentify\", node: string, identify?: SignalRef | null, \
         } | { \"op\": \"SetDeviceModel\", node: string, name: string, \
         renameFrom?: string | null, model?: DeviceModel | null, \
         } | { \"op\": \"SetDeviceBattery\", node: string, battery?: DeviceBattery | null, \
         } | { \"op\": \"SetDeviceSolarTotal\", node: string, total?: DeviceSolarTotal | null, \
         } | { \"op\": \"SetDeviceSolar\", node: string, index?: number | null, \
         input?: DeviceSolar | null, \
         } | { \"op\": \"SetDeviceMeter\", node: string, index?: number | null, \
         meter?: DeviceMeter | null, \
         } | { \"op\": \"SetDeviceCapability\", node: string, \
         capability: { [key in CapabilityName]?: CapabilitySource }, \
         } | { \"op\": \"SetDeviceCommand\", node: string, name: string, \
         renameFrom?: string | null, \
         } | { \"op\": \"RemoveDeviceCommand\", node: string, name: string, \
         } | { \"op\": \"SetDeviceStep\", node: string, command: string, \
         index?: number | null, step?: CommandStep | null, \
         } | { \"op\": \"MoveDeviceStep\", node: string, command: string, \
         from: number, to: number, \
         } | { \"op\": \"SetDeviceLimits\", node: string, limits?: DeviceLimits | null, \
         } | { \"op\": \"SetDeviceTriedOn\", node: string, index?: number | null, \
         entry?: TriedOn | null, };"
    );
}

#[test]
fn the_device_field_sets_are_optional_throughout() {
    assert_eq!(
        decl::<DeviceFields>(),
        "type DeviceFields = { kind?: string | null, make?: string | null, \
         protocol?: DeviceProtocol | null, };"
    );
}

#[test]
fn the_tunnel_and_uds_field_sets_are_camel_case() {
    assert_eq!(
        decl::<TunnelFields>(),
        "type TunnelFields = { protocol: TunnelProtocol, deviceAddress?: number | null, \
         vendorFunctions?: Array<number>, allowBroadcast?: boolean | null, \
         peer?: number | null, addressing?: IsoTpTunnelAddressing | null, \
         address?: number | null, peerAddress?: number | null, functional?: number | null, \
         carries?: IsoTpTunnelPayload | null, node?: string | null, \
         notes?: string | Array<string> | null, };"
    );
    assert_eq!(
        decl::<UdsConfigFields>(),
        "type UdsConfigFields = { defaultByteOrder?: Endianness | null, \
         dtcFormat?: UdsDtcFormat | null, };"
    );
    assert_eq!(
        decl::<UdsTableName>(),
        "type UdsTableName = \"session\" | \"security\" | \"dtc\" | \"service\" | \"nrc\";"
    );
    assert_eq!(
        decl::<UdsEntryFields>(),
        "type UdsEntryFields = { name?: string | null, safety?: UdsDeclaredSafety | null, \
         notes?: string | Array<string> | null, };"
    );
}
