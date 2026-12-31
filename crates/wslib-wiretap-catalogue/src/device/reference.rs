//! Which frame and signal a `[device]` reference means.

use super::{DeviceProtocol, ProtocolError, SignalRef};
use crate::model::{Catalogue, Frame, Mux, Protocol, Signal};
use crate::parse::parse_id;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReferenceError {
    #[error("the protocol to look a reference up in isn't known")]
    Protocol(#[source] ProtocolError),
    #[error("a reference needs a frame and a signal")]
    Incomplete,
    #[error("the reference has a key this version doesn't know: '{0}'")]
    UnknownKey(String),
    #[error("there is no [frame.{protocol}.{frame}]")]
    NoFrame {
        protocol: DeviceProtocol,
        frame: String,
    },
    #[error(
        "frame '{0}' is both a standard and an extended one; spell it as the key of the one that is meant"
    )]
    EitherKind(String),
    #[error("frame '{0}' is in the file twice, spelt differently")]
    RepeatedFrame(String),
    #[error("frame '{0}' carries a tunnel, which a reference can't reach into yet")]
    Tunnel(String),
    #[error("frame '{0}' is a UDS message, which a reference can't name yet")]
    UdsFrame(String),
    #[error("frame '{frame}' has no signal '{signal}'")]
    NoSignal { frame: String, signal: String },
    #[error("frame '{frame}' has more than one signal '{signal}'")]
    Repeated { frame: String, signal: String },
}

/// The signal a reference means, from [`Catalogue::resolve`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ResolvedSignal<'a> {
    pub frame: &'a Frame,
    /// One of the frame's own, or one it has from the frame it mirrors.
    pub signal: &'a Signal,
    /// The mux case it is in, outermost first, and empty where it is in none. A
    /// message holds the signal only when every selector has its case's value.
    pub mux_path: Vec<MuxSelection<'a>>,
    /// How often the frame is sent or to be read: its own interval, one it
    /// inherits, or its protocol's default. `None` where the file says none, or
    /// 0. A CAN value can be late for other reasons, as some devices send one
    /// only when asked, so silence doesn't prove the device stopped.
    pub interval_ms: Option<u64>,
}

/// One mux on the way to a signal, and the case the signal is in.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct MuxSelection<'a> {
    pub mux: &'a Mux,
    /// The key in [`Mux::cases`], whose values
    /// [`mux_case_values`](crate::mux_case_values) gives.
    pub case: &'a str,
}

/// The CAN frame that `reference` means, by key, of the frames that have its
/// number: each one's key, and whether it is extended.
pub(crate) fn pick_can_frame<'k>(
    reference: &str,
    same_number: &[(&'k str, bool)],
) -> Result<&'k str, ReferenceError> {
    let exact = same_number.iter().find(|(key, _)| *key == reference);
    let Some((_, extended)) = exact.or(same_number.first()) else {
        return Err(ReferenceError::NoFrame {
            protocol: DeviceProtocol::Can,
            frame: reference.to_string(),
        });
    };
    let is_same_kind = |(_, other): &&(&str, bool)| other == extended;
    let mut same_kind = same_number.iter().filter(is_same_kind);
    match (same_kind.next(), same_kind.next()) {
        _ if exact.is_none() && !same_number.iter().all(|f| is_same_kind(&f)) => {
            Err(ReferenceError::EitherKind(reference.to_string()))
        }
        (Some((key, _)), None) => Ok(key),
        _ => Err(ReferenceError::RepeatedFrame(reference.to_string())),
    }
}

impl Catalogue {
    /// The signal a `[device]` reference means, looked up in the frames of
    /// [`Self::device_protocol`]. A CAN frame is its number however it is spelt,
    /// and any signal of it can be meant, those in its mux cases and those it
    /// has from the frame it mirrors included.
    pub fn resolve(&self, reference: &SignalRef) -> Result<ResolvedSignal<'_>, ReferenceError> {
        if let Some(key) = reference.unknown_keys.first() {
            return Err(ReferenceError::UnknownKey(key.clone()));
        }
        self.device_signal(reference.frame.as_deref(), reference.signal.as_deref())
    }

    pub(super) fn device_signal(
        &self,
        frame: Option<&str>,
        signal: Option<&str>,
    ) -> Result<ResolvedSignal<'_>, ReferenceError> {
        let (Some(key), Some(name)) = (frame, signal) else {
            return Err(ReferenceError::Incomplete);
        };
        let frame = self.device_frame(key)?;
        let mut found = Vec::new();
        push_named(name, &frame.signals, frame.mux.as_ref(), &[], &mut found);
        let (frame_name, signal_name) = (key.to_string(), name.to_string());
        match found.len() {
            0 => Err(ReferenceError::NoSignal {
                frame: frame_name,
                signal: signal_name,
            }),
            1 => {
                let (signal, mux_path) = found.remove(0);
                Ok(ResolvedSignal {
                    frame,
                    signal,
                    mux_path,
                    interval_ms: frame.interval.filter(|ms| *ms > 0),
                })
            }
            _ => Err(ReferenceError::Repeated {
                frame: frame_name,
                signal: signal_name,
            }),
        }
    }

    pub(super) fn device_frame(&self, key: &str) -> Result<&Frame, ReferenceError> {
        match self.device_protocol().map_err(ReferenceError::Protocol)? {
            DeviceProtocol::Can => self.device_can_frame(key),
            protocol => {
                self.frame_by_key(protocol.frames(), key)
                    .ok_or_else(|| ReferenceError::NoFrame {
                        protocol,
                        frame: key.to_string(),
                    })
            }
        }
    }

    fn device_can_frame(&self, key: &str) -> Result<&Frame, ReferenceError> {
        let id = parse_id(key);
        let same_number: Vec<_> = self
            .frames
            .iter()
            .filter(|f| f.protocol == Protocol::Can && Some(f.frame_id) == id)
            .map(|f| (f.key.as_str(), f.is_extended == Some(true)))
            .collect();
        if same_number.is_empty() && self.frame_by_key(Protocol::Uds, key).is_some() {
            return Err(ReferenceError::UdsFrame(key.to_string()));
        }
        let picked = pick_can_frame(key, &same_number)?;
        let frame = self.frame_by_key(Protocol::Can, picked);
        let frame = frame.expect("a frame picked from the catalogue's own");
        if self.is_tunnelled(frame) {
            return Err(ReferenceError::Tunnel(key.to_string()));
        }
        Ok(frame)
    }
}

fn push_named<'a>(
    name: &str,
    signals: &'a [Signal],
    mux: Option<&'a Mux>,
    path: &[MuxSelection<'a>],
    found: &mut Vec<(&'a Signal, Vec<MuxSelection<'a>>)>,
) {
    let named = signals.iter().filter(|s| s.name.as_deref() == Some(name));
    found.extend(named.map(|signal| (signal, path.to_vec())));
    for (mux, (case, inside)) in mux
        .into_iter()
        .flat_map(|m| m.cases.iter().map(move |c| (m, c)))
    {
        let path = [path, &[MuxSelection { mux, case }]].concat();
        push_named(name, &inside.signals, inside.mux.as_deref(), &path, found);
    }
}
