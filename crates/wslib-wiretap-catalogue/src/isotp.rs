//! A catalogue's ISO-TP tunnels as resolved request and peer pairs, and the
//! [`wslib_isotp`] tap that reassembles each.

use wslib_isotp::{Addressing, FdLength, FrameFormat, Framing, IsoTpTap, TapConfig};

use crate::model::{
    Catalogue, Frame, IsoTpTunnelAddressing, IsoTpTunnelPayload, Protocol, TunnelProtocol,
};
use crate::validate::no_such_node;

/// `wslib_uds::MAX_MESSAGE_BYTES`, so a tunnel reads every message a UDS
/// reader of the same bus reads.
pub(crate) const MAX_MESSAGE: u32 = 0x1_0000;

const MAX_STANDARD_ID: u32 = 0x7FF;
pub(crate) const MAX_EXTENDED_ID: u32 = 0x1FFF_FFFF;

/// An ISO-TP tunnel resolved: a tester sends requests on `request_id`, and the
/// ECU answers on `peer_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IsoTpChannel {
    /// The `[frame.can.<key>]` that declares the tunnel.
    pub key: String,
    pub request_id: u32,
    pub peer_id: u32,
    pub functional_id: Option<u32>,
    /// 29-bit ids, or 11-bit.
    pub extended: bool,
    /// The tester's framing: its addressing's `tx` byte leads the requests and
    /// `rx` the peer's frames.
    pub framing: Framing,
    pub carries: IsoTpTunnelPayload,
    pub node: Option<String>,
}

impl IsoTpChannel {
    /// The tap's conversation, with the tester (the request id) as side A and
    /// the peer as side B.
    pub fn tap_config(&self) -> TapConfig {
        let mut config = TapConfig::new(self.request_id, self.peer_id, self.extended);
        config.framing = self.framing;
        config
    }
}

impl Catalogue {
    /// Every ISO-TP tunnel that resolves, in frame order.
    pub fn isotp_channels(&self) -> Vec<IsoTpChannel> {
        resolve(self)
            .into_iter()
            .filter(|(_, problems)| problems.is_empty())
            .map(|(channel, _)| channel)
            .collect()
    }

    /// The resolved tunnels sending or answering on `id`: one for a request or
    /// peer id, and every tunnel sharing a functional id.
    pub fn isotp_channels_on(&self, id: u32, extended: bool) -> Vec<IsoTpChannel> {
        self.isotp_channels()
            .into_iter()
            .filter(|c| {
                c.extended == extended
                    && (id == c.request_id || id == c.peer_id || c.functional_id == Some(id))
            })
            .collect()
    }

    /// Whether a tunnel declares the CAN `frame`'s id as one of its own, even a
    /// tunnel that does not resolve.
    pub(crate) fn is_tunnelled(&self, frame: &Frame) -> bool {
        let can_frames = self.frames.iter().filter(|f| f.protocol == Protocol::Can);
        can_frames
            .flat_map(claims_of)
            .any(|c| c.id == frame.frame_id && c.extended == (frame.is_extended == Some(true)))
    }

    /// The tap for the tunnel on `[frame.can.<key>]`, with the tester (the
    /// request id) as side A, or `None` unless that tunnel resolves.
    pub fn isotp_tap(&self, key: &str) -> Option<IsoTpTap> {
        let channel = self.isotp_channels().into_iter().find(|c| c.key == key)?;
        IsoTpTap::new(channel.tap_config()).ok()
    }
}

/// Why a tunnel with every key it needs still does not resolve: the key under
/// its `tunnel` table it concerns, or the table itself.
pub(crate) struct Problem {
    pub field: Option<&'static str>,
    pub message: String,
}

/// Every ISO-TP tunnel with the keys it needs, and what stops it resolving.
/// One missing a key is left out: [`crate::validate`] reports that from the text.
pub(crate) fn resolve(catalogue: &Catalogue) -> Vec<(IsoTpChannel, Vec<Problem>)> {
    let can_frames = || {
        catalogue
            .frames
            .iter()
            .filter(|f| f.protocol == Protocol::Can)
    };
    let claims: Vec<Claim> = can_frames().flat_map(claims_of).collect();
    can_frames()
        .filter_map(channel)
        .map(|channel| {
            let problems = problems(catalogue, &claims, &channel);
            (channel, problems)
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Request,
    Peer,
    Functional,
    ModbusRtu,
}

impl Role {
    /// The `tunnel` key that names the id, or none for the frame's own.
    fn field(self) -> Option<&'static str> {
        match self {
            Role::Peer => Some("peer"),
            Role::Functional => Some("functional"),
            Role::Request | Role::ModbusRtu => None,
        }
    }
}

struct Claim<'a> {
    id: u32,
    extended: bool,
    key: &'a str,
    role: Role,
}

fn claims_of(frame: &Frame) -> Vec<Claim<'_>> {
    let Some(tunnel) = &frame.tunnel else {
        return Vec::new();
    };
    let claim = |id, role| Claim {
        id,
        extended: frame.is_extended == Some(true),
        key: &frame.key,
        role,
    };
    match tunnel.protocol {
        TunnelProtocol::ModbusRtu => vec![claim(frame.frame_id, Role::ModbusRtu)],
        TunnelProtocol::IsoTp => [
            Some(claim(frame.frame_id, Role::Request)),
            tunnel.peer.map(|id| claim(id, Role::Peer)),
            tunnel.functional.map(|id| claim(id, Role::Functional)),
        ]
        .into_iter()
        .flatten()
        .collect(),
    }
}

fn channel(frame: &Frame) -> Option<IsoTpChannel> {
    let tunnel = frame
        .tunnel
        .as_ref()
        .filter(|t| t.protocol == TunnelProtocol::IsoTp)?;
    let bytes = || {
        let tx = tunnel.address?;
        Some((tx, tunnel.peer_address.unwrap_or(tx)))
    };
    let addressing = match tunnel.addressing.unwrap_or(IsoTpTunnelAddressing::Normal) {
        IsoTpTunnelAddressing::Normal => Addressing::Normal,
        IsoTpTunnelAddressing::Extended => {
            bytes().map(|(tx, rx)| Addressing::Extended { tx, rx })?
        }
        IsoTpTunnelAddressing::Mixed => bytes().map(|(tx, rx)| Addressing::Mixed { tx, rx })?,
    };
    let carries = tunnel.carries.unwrap_or(IsoTpTunnelPayload::Raw);
    if carries == IsoTpTunnelPayload::Uds && tunnel.node.is_none() {
        return None;
    }
    // A receiver reads a CAN FD frame of any length; the length sets only what it sends.
    let format = match frame.is_fd {
        Some(true) => FrameFormat::Fd {
            length: FdLength::MAX,
        },
        _ => FrameFormat::Classic,
    };
    let mut framing = Framing::new(addressing, format);
    framing.max_message = MAX_MESSAGE;
    Some(IsoTpChannel {
        key: frame.key.clone(),
        request_id: frame.frame_id,
        peer_id: tunnel.peer?,
        functional_id: tunnel.functional,
        extended: frame.is_extended == Some(true),
        framing,
        carries,
        node: tunnel.node.clone(),
    })
}

fn problems(catalogue: &Catalogue, claims: &[Claim], channel: &IsoTpChannel) -> Vec<Problem> {
    let mut out = Vec::new();
    let mut report = |field, message| out.push(Problem { field, message });
    let (max_id, width) = if channel.extended {
        (MAX_EXTENDED_ID, 29)
    } else {
        (MAX_STANDARD_ID, 11)
    };
    let ids = [
        (Role::Request, Some(channel.request_id)),
        (Role::Peer, Some(channel.peer_id)),
        (Role::Functional, channel.functional_id),
    ];
    for (role, id) in ids {
        if let Some(id) = id.filter(|&id| id > max_id) {
            report(
                role.field(),
                format!("{id:#X} does not fit the {width}-bit ids of the tunnel's frame"),
            );
        }
    }

    if channel.peer_id == channel.request_id
        && channel.framing.addressing.peer() == channel.framing.addressing
    {
        report(
            Some("peer"),
            "The peer sends on the request id with the same address byte, so neither side can be told apart".to_string(),
        );
    }

    // Tunnels may share a functional id, but no id is both a functional id and
    // another role, nor a request or peer id of two tunnels.
    for (role, id) in ids {
        let rivals = |c: &&Claim| match role {
            Role::Functional => c.role != Role::Functional,
            _ => c.key != channel.key,
        };
        if let Some(id) = id
            && let Some(claim) = claims
                .iter()
                .filter(|c| c.id == id && c.extended == channel.extended)
                .find(rivals)
        {
            report(role.field(), format!("{id:#X} is also {}", describe(claim)));
        }
    }

    if let Some(peer) = catalogue.frames.iter().find(|f| {
        f.protocol == Protocol::Can
            && f.frame_id == channel.peer_id
            && (f.is_extended == Some(true)) == channel.extended
    }) && (!peer.signals.is_empty() || peer.mux.is_some())
    {
        report(
            Some("peer"),
            format!(
                "[frame.can.{}] declares signals, but its payloads are this tunnel's",
                peer.key
            ),
        );
    }

    if let Some(node) = &channel.node
        && !catalogue.nodes.iter().any(|n| &n.name == node)
    {
        report(Some("node"), no_such_node(node));
    }
    out
}

fn describe(claim: &Claim) -> String {
    let role = match claim.role {
        Role::Request => "the request id of the ISO-TP tunnel",
        Role::Peer => "the peer of the ISO-TP tunnel",
        Role::Functional => "the functional id of the ISO-TP tunnel",
        Role::ModbusRtu => "the Modbus RTU tunnel",
    };
    format!("{role} on frame.can.{}", claim.key)
}

#[cfg(test)]
mod tests {
    use wslib_isotp::testing::{Conversation, Responder};
    use wslib_isotp::{Side, TapEvent, TapMessage};

    use super::*;

    const CATALOGUE: &str = r#"
[meta]
name = "x"
[node.BMS]
[frame.can."0x602".tunnel]
protocol = "iso_tp"
peer = "0x612"
functional = "0x7DF"
carries = "uds"
node = "BMS"
[frame.can."0x603".tunnel]
protocol = "iso_tp"
peer = "0x613"
addressing = "extended"
address = 0x10
peer_address = 0xF1
functional = "0x7DF"
[frame.can."0x18DA10F1"]
extended = true
fd = true
[frame.can."0x18DA10F1".tunnel]
protocol = "iso_tp"
peer = 0x18DAF110
addressing = "mixed"
address = 0x33
[frame.can."0x605".tunnel]
protocol = "iso_tp"
[frame.can."0x1E0".tunnel]
protocol = "modbus_rtu"
"#;

    fn catalogue() -> Catalogue {
        Catalogue::parse(CATALOGUE).unwrap()
    }

    fn keys(channels: &[IsoTpChannel]) -> Vec<&str> {
        channels.iter().map(|c| c.key.as_str()).collect()
    }

    #[test]
    fn each_resolved_tunnel_is_a_channel() {
        let channels = catalogue().isotp_channels();
        assert_eq!(keys(&channels), ["0x18DA10F1", "0x602", "0x603"]);

        let fd = &channels[0];
        assert_eq!((fd.request_id, fd.peer_id), (0x18DA10F1, 0x18DAF110));
        assert!(fd.extended && fd.framing.is_fd());
        assert_eq!(
            fd.framing.addressing,
            Addressing::Mixed { tx: 0x33, rx: 0x33 }
        );
        assert_eq!(fd.carries, IsoTpTunnelPayload::Raw);

        let uds = &channels[1];
        assert_eq!(
            (uds.request_id, uds.peer_id, uds.functional_id),
            (0x602, 0x612, Some(0x7DF))
        );
        assert!(!uds.extended && !uds.framing.is_fd());
        assert_eq!(uds.framing.addressing, Addressing::Normal);
        assert_eq!(
            (uds.carries, uds.node.as_deref()),
            (IsoTpTunnelPayload::Uds, Some("BMS"))
        );

        assert_eq!(
            channels[2].framing.addressing,
            Addressing::Extended { tx: 0x10, rx: 0xF1 }
        );
    }

    #[test]
    fn a_channel_is_found_by_any_id_it_sends_or_answers_on() {
        let c = catalogue();
        assert_eq!(keys(&c.isotp_channels_on(0x602, false)), ["0x602"]);
        assert_eq!(keys(&c.isotp_channels_on(0x612, false)), ["0x602"]);
        assert_eq!(keys(&c.isotp_channels_on(0x7DF, false)), ["0x602", "0x603"]);
        assert_eq!(keys(&c.isotp_channels_on(0x18DAF110, true)), ["0x18DA10F1"]);
        assert!(c.isotp_channels_on(0x612, true).is_empty());
        assert!(c.isotp_channels_on(0x605, false).is_empty());
        assert!(c.isotp_channels_on(0x1E0, false).is_empty());
    }

    #[test]
    fn only_a_resolved_tunnel_has_a_tap() {
        let c = catalogue();
        assert!(c.isotp_tap("0x602").is_some());
        assert!(c.isotp_tap("0x605").is_none());
        assert!(c.isotp_tap("0x1E0").is_none());
        assert!(c.isotp_tap("0x700").is_none());
    }

    fn fields(text: &str) -> Vec<String> {
        crate::validate::validate(text)
            .into_iter()
            .map(|f| f.field)
            .collect()
    }

    #[test]
    fn a_tunnel_that_does_not_resolve_is_reported() {
        let head = "[meta]\nname = \"x\"\n";
        let tunnel = "protocol = \"iso_tp\"\npeer = \"0x612\"\n";
        let cases = [
            format!("{head}[frame.can.zzz.tunnel]\n{tunnel}"),
            format!(
                "{head}[frame.can.\"0x802\"]\nextended = false\n[frame.can.\"0x802\".tunnel]\n{tunnel}"
            ),
        ];
        for text in cases {
            assert!(
                Catalogue::parse(&text).unwrap().isotp_channels().is_empty(),
                "{text}"
            );
            assert_eq!(fields(&text).len(), 1, "{text}");
        }
    }

    /// A key of the other protocol is reported, and read as absent.
    #[test]
    fn a_tunnel_with_a_modbus_key_still_resolves() {
        let text = "[meta]\nname = \"x\"\n[frame.can.\"0x602\".tunnel]\nprotocol = \"iso_tp\"\npeer = \"0x612\"\ndevice_address = 1\n";
        assert_eq!(
            keys(&Catalogue::parse(text).unwrap().isotp_channels()),
            ["0x602"]
        );
        assert_eq!(fields(text), ["frame.can.0x602.tunnel.device_address"]);
    }

    #[test]
    fn a_peer_frame_with_no_extended_flag_is_an_11_bit_one() {
        let text = "[meta]\nname = \"x\"\n[frame.can.\"0x612\"]\n[[ frame.can.\"0x612\".signals ]]\nname = \"a\"\nstart_bit = 0\nbit_length = 8\n[frame.can.\"0x602\".tunnel]\nprotocol = \"iso_tp\"\npeer = \"0x612\"\n";
        let mut c = Catalogue::parse(text).unwrap();
        assert!(c.isotp_channels().is_empty());
        c.frames.iter_mut().for_each(|f| f.is_extended = None);
        assert!(c.isotp_channels().is_empty());
    }

    fn message(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(7) ^ seed).collect()
    }

    /// A tester and the ECU exchange a multi-frame request and response on the
    /// tunnel's ids, and its tap rebuilds both.
    fn assert_the_tap_reassembles(key: &str, len: usize) {
        let c = catalogue();
        let channel = c
            .isotp_channels()
            .into_iter()
            .find(|ch| ch.key == key)
            .unwrap();
        let request = message(len, 0x5A);
        let response = message(len + 3, 0xA5);
        let answer = response.clone();
        let ecu = Responder::new(channel.framing.peer(), move |_: &[u8]| vec![answer.clone()]);
        let mut bus = Conversation::new(
            channel.request_id,
            channel.peer_id,
            channel.extended,
            0,
            ecu,
        );
        assert_eq!(bus.exchange(&request), std::slice::from_ref(&response));
        assert!(bus.frames().len() > 4, "{key}: both messages span frames");

        let mut tap = c.isotp_tap(key).unwrap();
        let messages: Vec<(Side, Vec<u8>)> = bus
            .frames()
            .iter()
            .flat_map(|frame| tap.push(frame))
            .map(|event| match event {
                TapEvent::Message(TapMessage { from, data, .. }) => (from, data),
                other => panic!("{key}: {other:?}"),
            })
            .collect();
        assert_eq!(messages, [(Side::A, request), (Side::B, response)], "{key}");
    }

    #[test]
    fn the_tap_reassembles_both_directions_with_normal_addressing() {
        assert_the_tap_reassembles("0x602", 40);
    }

    #[test]
    fn the_tap_reassembles_both_directions_with_extended_addressing() {
        assert_the_tap_reassembles("0x603", 40);
    }

    #[test]
    fn the_tap_reassembles_both_directions_on_can_fd() {
        assert_the_tap_reassembles("0x18DA10F1", 300);
    }
}
