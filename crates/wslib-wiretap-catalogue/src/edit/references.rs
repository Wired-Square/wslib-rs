//! A node's `device` names the frames, signals and enum labels of its protocol,
//! so an op that renames one takes its references along, in every node. An op
//! that would leave a reference meaning another frame, signal or number is
//! refused, as a command would go there, or a reading come from there, with
//! nothing to say so. All are compared as the parser compares them: exactly, but
//! for a CAN frame, which is its number. A frame that mirrors another has that
//! one's signals too, so a signal is followed from where it is written to every
//! frame that has it.

use std::collections::BTreeMap;

use toml_edit::{DocumentMut, Item, TableLike, Value};

use super::device::path;
use super::sources::{CanFrames, Numbers, moved_frame, plain_table};
use super::typed::{val, write_field};
use super::{EditOp, edit_table, item_at_mut, norm};
use crate::device::{
    DeviceProtocol, ProtocolError, ReferenceError, frame_sections, pick_can_frame, protocol_in_use,
};
use crate::model::{Protocol, RegisterType};
use crate::mux_case::is_mux_case_key;
use crate::parse::{
    as_i64, as_str, enum_labels, get, id_ref_to_string, parse_enum_map, parse_id, raw_signals,
};

/// What one node's `device` refers to, and the frames of its protocol, before an
/// op.
pub(super) struct References {
    /// The node's name once the op is done.
    node: String,
    /// The section, as a message names it.
    device: String,
    used: Vec<Reference>,
    frames: Frames,
    renamed_frame: Option<(String, String)>,
    renamed_case: Option<RenamedCase>,
    edited: Option<(Owner, Edit)>,
}

/// The frames of one protocol.
#[derive(PartialEq)]
struct Frames {
    protocol: DeviceProtocol,
    numbers: Numbers,
    /// Every frame's own signals, in its mux cases too, by its key.
    own: BTreeMap<String, Vec<Signal>>,
    /// For a frame that mirrors another, that one's key, and where each signal it
    /// has is.
    mirrored: BTreeMap<String, (String, Vec<Place>)>,
}

/// A frame's key, and an index into its own signals.
type Place = (String, usize);

/// A frame's key, and the mux cases that lead to a list of signals in it.
type Owner = (String, Vec<String>);

struct RenamedCase {
    frame: String,
    from: Vec<String>,
    to: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Reference {
    frame: String,
    signal: Option<String>,
    label: Option<String>,
}

/// What an op does to one entry of a list of signals.
#[derive(Clone, Copy)]
enum Edit {
    /// Writes the entry at an index, or a new one, wherever the order puts it.
    Put(Option<usize>),
    Remove(usize),
}

#[derive(Clone, PartialEq)]
struct Signal {
    name: Option<String>,
    /// The mux cases it is in, outermost first.
    cases: Vec<String>,
    /// Made by a frame's own decoding keys, which only show while it lists none.
    own: bool,
    start_bit: Option<i64>,
    bit_length: Option<i64>,
    labels: BTreeMap<i64, String>,
}

/// Which signal from before an op one after it is.
#[derive(Clone, Copy, PartialEq)]
enum Origin {
    Was(usize),
    Added,
    /// It was there, or its bits were another's, and not the one of its name.
    Another,
    /// Either the one of its name, moved, or another renamed to it.
    MovedOrRenamed,
    /// Another frame's, which this one didn't mirror.
    Elsewhere,
    /// The frame's or its source's, which the frame's own signals or mux hid.
    Hidden,
}

impl References {
    /// One for each node whose `device` refers to something that can be told.
    pub fn of(doc: &DocumentMut, op: &EditOp) -> Vec<Self> {
        let nodes = doc.get("node").and_then(Item::as_table_like);
        let nodes = nodes.into_iter().flat_map(|nodes| nodes.iter());
        nodes
            .filter_map(|(node, _)| Self::of_node(doc, node, op))
            .collect()
    }

    fn of_node(doc: &DocumentMut, node: &str, op: &EditOp) -> Option<Self> {
        let used = references(doc, node);
        if used.is_empty() {
            return None;
        }
        let protocol = node_protocol(doc, node, given_protocol(doc, node).as_deref()).ok()?;
        let frames = Frames::of(doc, protocol);
        let section = protocol.frames();
        Some(Self {
            node: renamed_node(op, node).unwrap_or(node).to_string(),
            device: format!("[node.{node}.device]"),
            used,
            renamed_frame: renamed_frame(op, section)
                .filter(|(from, _)| frames.own.contains_key(from)),
            renamed_case: renamed_case(op, section),
            edited: edited(op, section),
            frames,
        })
    }

    /// Takes the references along after the op, or says why it is refused.
    pub fn follow(self, doc: &mut DocumentMut) -> Result<(), String> {
        self.keep_protocol(doc)?;
        let after = Frames::of(doc, self.frames.protocol);
        if after == self.frames {
            return Ok(());
        }
        let moved = self
            .used
            .iter()
            .map(|reference| Ok((reference, self.moved(reference, &after)?)))
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        let device = item_at_mut(doc, &path(&self.node, &[]));
        if let Some(device) = device.and_then(Item::as_table_like_mut) {
            each_reference(device, &mut |reference| {
                moved.get(&reference).unwrap_or(reference).clone()
            });
        }
        Ok(())
    }

    /// `reference` as it is spelt after the op. It then means the same signal
    /// and number as before, one the op added, or nothing.
    fn moved(&self, reference: &Reference, after: &Frames) -> Result<Reference, String> {
        let device = &self.device;
        let mut moved = reference.clone();
        let was = self.frames.find(&reference.frame).ok();
        let Some(is) = self.moved_to(&mut moved, was, after)? else {
            return Ok(moved);
        };
        let Some(name) = &reference.signal else {
            return Ok(moved);
        };
        let frame = &moved.frame;
        let renamed = self.renamed_frame.as_ref();
        let source = was.unwrap_or_else(|| {
            let renamed = renamed.filter(|(_, to)| to == is);
            renamed.map_or(is, |(from, _)| from)
        });
        let (old, new) = (&self.frames.signals(source), &after.signals(is));
        let origins = self.origins(source, is, after);

        let was_said = self.frames.is_spelt(source, &reference.frame);
        let meant = if was_said {
            named(old, name)
        } else {
            Vec::new()
        };
        let kept = match meant[..] {
            [one] => origins
                .iter()
                .position(|origin| *origin == Origin::Was(one)),
            _ => None,
        };
        let name = kept.and_then(|at| new[at].name.as_ref()).unwrap_or(name);
        let means = named(new, name);
        if meant.len() == 1 && means.len() > 1 {
            return Err(format!(
                "frame '{frame}' would have two signals called '{name}', and {device} refers to one of them; rename one to something else first"
            ));
        }
        for at in means {
            match origins[at] {
                Origin::Added => {}
                Origin::Elsewhere if meant.is_empty() => {}
                Origin::Was(was) if meant.contains(&was) => {}
                _ if !was_said => {
                    return Err(format!(
                        "{device} refers to a frame '{frame}', which no frame was called; {}",
                        way_out(device, source)
                    ));
                }
                Origin::MovedOrRenamed => {
                    return Err(format!(
                        "it can't be told whether signal '{name}' of frame '{frame}' was moved or renamed, and {device} refers to it; change the signals one at a time"
                    ));
                }
                Origin::Hidden if meant.is_empty() => {
                    return Err(format!(
                        "{device} refers to a signal '{name}' of frame '{frame}', which it didn't have, and this would uncover one called that, which the frame's own signals or mux hid; rename that one, or take the reference out, first"
                    ));
                }
                Origin::Was(was) if meant.is_empty() && is_only_one_called(old, was) => {
                    let present = old[was].name.as_deref().unwrap_or_default();
                    return Err(format!(
                        "{device} refers to a signal '{name}' of frame '{frame}', which no signal was called; {}",
                        way_out(device, present)
                    ));
                }
                _ => {
                    return Err(format!(
                        "{device} refers to a signal '{name}' of frame '{frame}', and this would make that a different signal; use another name, or change {device} first"
                    ));
                }
            }
        }
        if let (Some(label), [was], Some(is)) = (&reference.label, &meant[..], kept) {
            let signal = format!("signal '{name}' of frame '{frame}'");
            moved.label = Some(moved_label(
                device,
                label,
                &old[*was].labels,
                &new[is].labels,
                &signal,
            )?);
        }
        moved.signal = Some(name.clone());
        Ok(moved)
    }

    /// The key `moved`'s frame has after the op, `None` where it names none, with
    /// `moved` spelt to match. `was` is the key it had.
    fn moved_to<'a>(
        &'a self,
        moved: &mut Reference,
        was: Option<&'a str>,
        after: &'a Frames,
    ) -> Result<Option<&'a str>, String> {
        let device = &self.device;
        let names = after.find(&moved.frame).ok();
        let Some(was) = was else {
            return Ok(names);
        };
        let renamed = self.renamed_frame.as_ref();
        let Some(is) = moved_frame(was, renamed, &self.frames.numbers, &after.numbers) else {
            // With two others left it names neither, until one of them goes.
            let mut left = after.numbers.keys();
            return match left.find(|key| after.is_spelt(key, &moved.frame)) {
                None => Ok(None),
                Some(other) => Err(format!(
                    "{device} refers to frame '{}', and this would leave that to '{other}'; change {device} first",
                    moved.frame
                )),
            };
        };
        if names != Some(is) || moved.frame == was {
            moved.frame = is.to_string();
        }
        match after.find(is) {
            Ok(_) => Ok(Some(is)),
            Err(_) => Err(format!(
                "frame '{is}' would be in the file twice, spelt differently, and {device} refers to it; give one of them another id first"
            )),
        }
    }

    /// Keeps the device on the protocol its references are in, by writing down
    /// one that was only worked out. An op that names another is refused while a
    /// reference would then mean something else.
    fn keep_protocol(&self, doc: &mut DocumentMut) -> Result<(), String> {
        let was = self.frames.protocol;
        let given = given_protocol(doc, &self.node);
        let is = node_protocol(doc, &self.node, given.as_deref());
        if is == Ok(was) || is == Err(ProtocolError::NoFrames) {
            return Ok(());
        }
        let left = references(doc, &self.node);
        let mut kept = left.iter().filter(|r| self.frames.has(r));
        let Some(given) = given else {
            if kept.next().is_some()
                && let Some(device) = item_at_mut(doc, &path(&self.node, &[]))
            {
                edit_table(device, |d| write_field(d, "protocol", val(was.as_str())));
            }
            return Ok(());
        };
        let new = is.ok().map(|protocol| Frames::of(doc, protocol));
        let changed =
            kept.find(|r| self.used.contains(r) && new.as_ref().is_none_or(|new| new.has(r)));
        match changed {
            Some(Reference { frame, signal, .. }) => Err(format!(
                "{} refers to signal '{}' of frame '{frame}' over {was}, and protocol '{given}' would change what that is; take the reference out first",
                self.device,
                signal.as_deref().unwrap_or_default()
            )),
            None => Ok(()),
        }
    }

    /// Which signal the old frame `source` had, each the new frame `is` has is.
    fn origins(&self, source: &str, is: &str, after: &Frames) -> Vec<Origin> {
        let (had, has) = (self.frames.places(source), after.places(is));
        let mirrored = self.frames.mirrored.get(source).map(|(of, _)| of.as_str());
        let mut own = BTreeMap::new();
        for (frame, _) in &has {
            own.entry(frame)
                .or_insert_with(|| (self.old_key(frame, after), self.own_origins(frame, after)));
        }
        let mut origins: Vec<Origin> = has
            .iter()
            .map(|(frame, at)| {
                let (old_key, origins) = &own[frame];
                match origins[*at] {
                    Origin::Was(was) => {
                        match had.iter().position(|(f, at)| f == old_key && *at == was) {
                            Some(at) => Origin::Was(at),
                            None if old_key == source || Some(old_key.as_str()) == mirrored => {
                                Origin::Hidden
                            }
                            None => Origin::Elsewhere,
                        }
                    }
                    origin => origin,
                }
            })
            .collect();
        // A mirror's own signal can stand in for the one it mirrors, or stop to.
        let (old, new) = (self.frames.signals(source), after.signals(is));
        for at in 0..new.len() {
            if matches!(
                origins[at],
                Origin::Elsewhere | Origin::Hidden | Origin::Added
            ) {
                let same = |was: &usize| {
                    old[*was].name == new[at].name
                        && old[*was].same_bits(new[at])
                        && !origins.contains(&Origin::Was(*was))
                };
                if let Some(was) = (0..old.len()).find(same) {
                    origins[at] = Origin::Was(was);
                }
            }
        }
        origins
    }

    fn old_key(&self, frame: &str, after: &Frames) -> String {
        let renamed = self.renamed_frame.as_ref();
        let (before, after) = (&self.frames.numbers, &after.numbers);
        let was = before
            .keys()
            .find(|was| moved_frame(was, renamed, before, after) == Some(frame));
        was.map_or(frame, String::as_str).to_string()
    }

    /// Which of its own signals from before the op each of `frame`'s own is.
    fn own_origins(&self, frame: &str, after: &Frames) -> Vec<Origin> {
        let source = self.old_key(frame, after);
        let mut old = self.frames.own.get(&source).cloned().unwrap_or_default();
        if let Some(renamed) = self.renamed_case.as_ref().filter(|r| r.frame == source) {
            old.iter_mut().for_each(|signal| renamed.apply(signal));
        }
        let new = &after.own[frame];
        if old == *new {
            return (0..old.len()).map(Origin::Was).collect();
        }
        self.edited
            .as_ref()
            .filter(|((edited, _), _)| *edited == source)
            .and_then(|((_, cases), edit)| edit.origins_in(cases, &old, new))
            .unwrap_or_else(|| origins_by_place(&old, new))
    }
}

impl RenamedCase {
    fn apply(&self, signal: &mut Signal) {
        let depth = self.from.len();
        if signal.cases.starts_with(&self.from) {
            signal.cases[..depth].clone_from_slice(&self.to);
        } else if signal.cases.starts_with(&self.to) {
            // The renamed case took the place of this one's. No case has this key.
            signal.cases[depth - 1].clear();
        }
    }
}

impl Frames {
    fn of(doc: &DocumentMut, protocol: DeviceProtocol) -> Self {
        let mut frames = Self {
            protocol,
            numbers: Numbers::new(),
            own: BTreeMap::new(),
            mirrored: BTreeMap::new(),
        };
        if protocol != DeviceProtocol::Can {
            let section = doc.get("frame").and_then(|f| f.get(protocol.as_str()));
            let section = section.and_then(Item::as_table_like);
            for (key, frame) in section.into_iter().flat_map(|frames| frames.iter()) {
                frames.numbers.insert(key.to_string(), None);
                frames.own.insert(key.to_string(), signals(key, frame));
            }
            return frames;
        }
        let can = CanFrames::of(doc);
        frames.numbers = can.numbers();
        for key in frames.numbers.keys() {
            let mut own = Vec::new();
            push_can_signals(&can.frames[key], &[], &mut own);
            frames.own.insert(key.clone(), own);
        }
        for key in frames.numbers.keys() {
            let body = &can.frames[key];
            let mirrored = get(body, "mirror_of").and_then(id_ref_to_string);
            if let Some(source) = mirrored.and_then(|reference| can.source(key, &reference)) {
                let has_mux = get(body, "mux").is_some();
                let has = frames.mirror(key, source, has_mux);
                let mirrored = (source.to_string(), has);
                frames.mirrored.insert(key.clone(), mirrored);
            }
        }
        frames
    }

    /// Where the signals of `key`, which mirrors `source`, are, as the parser
    /// merges them: its own stand in for those of the same bits, and its mux
    /// for the whole of the other.
    fn mirror(&self, key: &str, source: &str, has_mux: bool) -> Vec<Place> {
        let listed = |frame: &str, in_mux: bool| -> Vec<Place> {
            let own = self.own[frame].iter().enumerate();
            own.filter(|(_, signal)| signal.cases.is_empty() != in_mux)
                .map(|(at, _)| (frame.to_string(), at))
                .collect()
        };
        let bits = |(frame, at): &Place| {
            let signal = &self.own[frame][*at];
            let or_0 = |bits: Option<i64>| bits.unwrap_or(0);
            (or_0(signal.start_bit), or_0(signal.bit_length))
        };
        let mine = listed(key, false);
        let theirs = listed(source, false);
        let stands_in = |place: &Place| mine.iter().rfind(|own| bits(own) == bits(place));
        let added = |own: &&Place| !theirs.iter().any(|place| bits(place) == bits(own));
        let inherited = theirs.iter().map(|p| stands_in(p).unwrap_or(p));
        inherited
            .chain(mine.iter().filter(added))
            .cloned()
            .chain(listed(if has_mux { key } else { source }, true))
            .collect()
    }

    /// Where the signals `key` has are, those it mirrors included.
    fn places(&self, key: &str) -> Vec<Place> {
        if let Some((_, places)) = self.mirrored.get(key) {
            return places.clone();
        }
        let own = self.own.get(key).map_or(0, Vec::len);
        (0..own).map(|at| (key.to_string(), at)).collect()
    }

    fn signals(&self, key: &str) -> Vec<&Signal> {
        let places = self.places(key).into_iter();
        places.map(|(frame, at)| &self.own[&frame][at]).collect()
    }

    /// The key of the frame a reference spells `frame`.
    fn find(&self, frame: &str) -> Result<&str, ReferenceError> {
        let same: Vec<_> = (self.numbers.iter())
            .filter(|(key, _)| self.is_spelt(key, frame))
            .map(|(key, number)| (key.as_str(), number.is_some_and(|(_, extended)| extended)))
            .collect();
        pick_can_frame(frame, &same)
    }

    /// Whether `frame` spells the frame `key`: exactly, or for CAN by its number.
    fn is_spelt(&self, key: &str, frame: &str) -> bool {
        match self.numbers.get(key) {
            Some(Some((id, _))) => parse_id(frame) == Some(*id),
            _ => key == frame,
        }
    }

    fn has(&self, reference: &Reference) -> bool {
        let name = reference.signal.as_deref();
        name.zip(self.find(&reference.frame).ok())
            .is_some_and(|(name, frame)| !named(&self.signals(frame), name).is_empty())
    }
}

fn push_can_signals(owner: &toml::Value, cases: &[String], own: &mut Vec<Signal>) {
    own.extend(raw_signals(owner).iter().map(|signal| Signal {
        name: as_str(signal, "name").map(str::to_string),
        cases: cases.to_vec(),
        own: false,
        start_bit: as_i64(signal, "start_bit"),
        bit_length: as_i64(signal, "bit_length"),
        labels: parse_enum_map(get(signal, "enum")).unwrap_or_default(),
    }));
    let mux = get(owner, "mux").and_then(toml::Value::as_table);
    for (key, case) in mux.into_iter().flatten() {
        if is_mux_case_key(key) {
            push_can_signals(case, &[cases, std::slice::from_ref(key)].concat(), own);
        }
    }
}

fn device<'a>(doc: &'a DocumentMut, node: &str) -> Option<&'a Item> {
    doc.get("node")?.get(node)?.get("device")
}

/// Every reference in `node`'s device, by its frame.
fn references(doc: &DocumentMut, node: &str) -> Vec<Reference> {
    let mut used = Vec::new();
    let mut device = device(doc, node).cloned();
    if let Some(device) = device.as_mut().and_then(Item::as_table_like_mut) {
        each_reference(device, &mut |reference| {
            used.push(reference.clone());
            reference.clone()
        });
    }
    used
}

fn given_protocol(doc: &DocumentMut, node: &str) -> Option<String> {
    let given = device(doc, node)?.get("protocol")?;
    Some(given.as_str().unwrap_or(given.type_name()).to_string())
}

fn node_protocol(
    doc: &DocumentMut,
    node: &str,
    given: Option<&str>,
) -> Result<DeviceProtocol, ProtocolError> {
    let sections = match given {
        Some(_) => Vec::new(),
        None => frame_sections(&plain_table(doc.as_table()), node),
    };
    protocol_in_use(given, &sections)
}

impl Edit {
    /// [`Self::origins`] where the edit is of the list in `cases`, and the others
    /// are as they were.
    fn origins_in(self, cases: &[String], old: &[Signal], new: &[Signal]) -> Option<Vec<Origin>> {
        let split = |signals: &[Signal]| -> (Vec<usize>, Vec<usize>) {
            (0..signals.len()).partition(|at| signals[*at].cases == cases)
        };
        let ((old_in, old_out), (new_in, new_out)) = (split(old), split(new));
        let pick = |signals: &[Signal], at: &[usize]| -> Vec<Signal> {
            at.iter().map(|at| signals[*at].clone()).collect()
        };
        if pick(old, &old_out) != pick(new, &new_out) {
            return None;
        }
        let edited = self.origins(&pick(old, &old_in), &pick(new, &new_in))?;
        let mut origins = vec![Origin::Added; new.len()];
        for (at, was) in new_out.iter().zip(&old_out) {
            origins[*at] = Origin::Was(*was);
        }
        for (at, origin) in new_in.iter().zip(edited) {
            origins[*at] = match origin {
                Origin::Was(was) => Origin::Was(old_in[was]),
                origin => origin,
            };
        }
        Some(origins)
    }

    /// `None` where the op did more than this edit.
    fn origins(self, old: &[Signal], new: &[Signal]) -> Option<Vec<Origin>> {
        let edited = match self {
            Edit::Put(Some(at)) if at < old.len() => Origin::Was(at),
            Edit::Put(_) => Origin::Added,
            Edit::Remove(at) => Origin::Was(at),
        };
        let rest: Vec<_> = (0..old.len())
            .map(Origin::Was)
            .filter(|origin| *origin != edited)
            .collect();
        let fits = |origins: &Vec<Origin>| {
            let mut pairs = origins.iter().zip(new);
            origins.len() == new.len()
                && pairs.all(|(origin, new)| match origin {
                    Origin::Was(at) if *origin != edited => old[*at] == *new,
                    _ => true,
                })
        };
        match self {
            Edit::Remove(_) => Some(rest).filter(fits),
            Edit::Put(_) => (0..=rest.len())
                .map(|at| {
                    let mut origins = rest.clone();
                    origins.insert(at, edited);
                    origins
                })
                .find(fits),
        }
    }
}

/// For an op that rewrites a frame's signals whole, where only names and bits
/// tell which is which. A new name on a signal's bits is a rename, and a name on
/// bits nobody had is a move, unless the rest of the rewrite fits the other.
fn origins_by_place(old: &[Signal], new: &[Signal]) -> Vec<Origin> {
    if let [Signal { own: true, .. }] = new {
        return vec![match old {
            [] => Origin::Added,
            [Signal { own: true, .. }] => Origin::Was(0),
            _ => Origin::Another,
        }];
    }
    let mut stayed: Vec<Option<usize>> = Vec::new();
    for signal in new {
        let same = |was: &usize| old[*was].name == signal.name && old[*was].same_bits(signal);
        let was = (0..old.len()).find(|was| same(was) && !stayed.contains(&Some(*was)));
        stayed.push(was);
    }
    let left: Vec<usize> = (0..old.len())
        .filter(|was| !stayed.contains(&Some(*was)))
        .collect();
    let came_to = |place: &Signal| {
        let came = new.iter().zip(&stayed).filter(|(_, was)| was.is_none());
        came.filter(|(signal, _)| signal.same_bits(place)).count()
    };
    let moved = |signal: &Signal, was: usize| {
        let from = &old[was];
        let had = |other: &Signal| {
            signal.same_bits(other) || !signal.starts_with(from) && signal.overlaps(other)
        };
        let mut others = old.iter().enumerate().filter(|(at, _)| *at != was);
        if from.own {
            Origin::Another
        } else if came_to(from) > 0 || others.any(|(_, other)| had(other)) {
            Origin::MovedOrRenamed
        } else {
            Origin::Was(was)
        }
    };
    let renamed = |signal: &Signal| {
        let there: Vec<_> = left
            .iter()
            .filter(|was| old[**was].same_bits(signal))
            .collect();
        match there[..] {
            [was] if came_to(signal) == 1 && new.iter().all(|s| s.name != old[*was].name) => {
                Origin::Was(*was)
            }
            _ if left.iter().any(|was| old[*was].overlaps(signal)) => Origin::Another,
            _ => Origin::Added,
        }
    };
    let origin = |(signal, stayed): (&Signal, &Option<usize>)| {
        if let Some(was) = stayed {
            return Origin::Was(*was);
        }
        let named = |was: &&usize| signal.name.is_some() && old[**was].name == signal.name;
        match left.iter().find(named) {
            Some(was) => moved(signal, *was),
            None => renamed(signal),
        }
    };
    new.iter().zip(&stayed).map(origin).collect()
}

impl Signal {
    fn same_bits(&self, other: &Self) -> bool {
        self.starts_with(other) && self.bit_length == other.bit_length
    }

    fn starts_with(&self, other: &Self) -> bool {
        self.start_bit == other.start_bit && self.cases == other.cases
    }

    fn overlaps(&self, other: &Self) -> bool {
        let span = |signal: &Self| Some((signal.start_bit?, signal.bit_length?));
        let spans = span(self).zip(span(other));
        self.same_bits(other)
            || self.cases == other.cases
                && spans.is_some_and(|((a, a_length), (b, b_length))| {
                    a < b.saturating_add(b_length) && b < a.saturating_add(a_length)
                })
    }
}

/// How to rename `present` to a name only `device` says.
fn way_out(device: &str, present: &str) -> String {
    format!(
        "to rename '{present}' to that, point {device} at '{present}' first, and the reference follows"
    )
}

fn is_only_one_called(signals: &[&Signal], at: usize) -> bool {
    let name = signals[at].name.as_deref();
    name.is_some_and(|name| named(signals, name).len() == 1)
}

/// `label` as it is spelt after an op, so it names the number it named, one
/// that had no label, or nothing.
fn moved_label(
    device: &str,
    label: &str,
    old: &BTreeMap<i64, String>,
    new: &BTreeMap<i64, String>,
    signal: &str,
) -> Result<String, String> {
    let on = |labels: &BTreeMap<i64, String>, label: &str| -> Vec<i64> {
        let named = labels.iter().filter(|(_, l)| *l == label);
        named.map(|(number, _)| *number).collect()
    };
    let meant = on(old, label);
    let label = match meant[..] {
        [number] => new.get(&number).map_or(label, String::as_str),
        _ => label,
    };
    let means = on(new, label);
    if let ([_], [first, second, ..]) = (&meant[..], &means[..]) {
        return Err(format!(
            "{signal} would have the label '{label}' on {first} and {second}, and {device} uses it; give each number its own label in one save"
        ));
    }
    let other = |number: &&i64| old.contains_key(number) && !meant.contains(number);
    if let Some(number) = means.iter().find(other) {
        let present = &old[number];
        if meant.is_empty() && on(old, present).len() == 1 {
            return Err(format!(
                "{device} uses the label '{label}' of {signal}, which no number had; {}",
                way_out(device, present)
            ));
        }
        return Err(format!(
            "{device} uses the label '{label}' of {signal}, and this would put it on {number}, which had a different one; give {number} another label, or change {device} first"
        ));
    }
    Ok(label.to_string())
}

fn named(signals: &[&Signal], name: &str) -> Vec<usize> {
    (0..signals.len())
        .filter(|at| signals[*at].name.as_deref() == Some(name))
        .collect()
}

fn segments(path: &[String]) -> Vec<&str> {
    path.iter().map(|s| norm(s)).collect()
}

/// The frame of `protocol` that `op` renames, and its new key.
pub(super) fn renamed_frame(op: &EditOp, protocol: Protocol) -> Option<(String, String)> {
    let section = protocol.as_str();
    let (from, to) = match op {
        EditOp::UpsertFrame {
            protocol,
            key,
            rename_from,
            ..
        } if norm(protocol) == section => (rename_from.as_deref()?, norm(key)),
        EditOp::SetFrame {
            protocol: of,
            key,
            rename_from,
            ..
        } if *of == protocol => (rename_from.as_deref()?, norm(key).trim()),
        EditOp::RenameKey {
            parent_path,
            old,
            new,
            ..
        } if segments(parent_path) == ["frame", section] => (old.as_str(), norm(new)),
        _ => return None,
    };
    let from = norm(from);
    (from != to).then(|| (from.to_string(), to.to_string()))
}

/// The name `op` gives `node`, where it renames that one.
fn renamed_node<'a>(op: &'a EditOp, node: &str) -> Option<&'a str> {
    match op {
        EditOp::RenameKey {
            parent_path,
            old,
            new,
            ..
        } if segments(parent_path) == ["node"] && norm(old) == node => Some(norm(new)),
        _ => None,
    }
}

fn edited(op: &EditOp, protocol: Protocol) -> Option<(Owner, Edit)> {
    let (path, edit) = match op {
        EditOp::UpsertSignal {
            owner_path, index, ..
        } => (segments(owner_path), Edit::Put(*index)),
        EditOp::UpsertArrayItem {
            array_path, index, ..
        } => (signals_owner(array_path)?, Edit::Put(*index)),
        EditOp::RemoveArrayItem {
            array_path, index, ..
        } => (signals_owner(array_path)?, Edit::Remove(*index)),
        _ => return None,
    };
    Some((owner(&path, protocol)?, edit))
}

/// The frame of `protocol`, and the mux cases in it, that `path` leads to.
fn owner(path: &[&str], protocol: Protocol) -> Option<Owner> {
    let ["frame", section, key, cases @ ..] = path else {
        return None;
    };
    let cases = cases.chunks(2).map(|step| match step {
        ["mux", case] => Some(case.to_string()),
        _ => None,
    });
    (*section == protocol.as_str())
        .then(|| Some((key.to_string(), cases.collect::<Option<_>>()?)))?
}

fn signals_owner(array_path: &[String]) -> Option<Vec<&str>> {
    let mut path = segments(array_path);
    matches!(path.pop()?, "signals" | "signal").then_some(path)
}

fn renamed_case(op: &EditOp, protocol: Protocol) -> Option<RenamedCase> {
    let EditOp::RenameKey {
        parent_path,
        old,
        new,
        ..
    } = op
    else {
        return None;
    };
    let case = |key: &str| {
        let mut path = segments(parent_path);
        path.push(norm(key));
        owner(&path, protocol).filter(|(_, cases)| !cases.is_empty())
    };
    let ((frame, from), (_, to)) = case(old).zip(case(new))?;
    (from != to).then_some(RenamedCase { frame, from, to })
}

fn signals(key: &str, frame: &Item) -> Vec<Signal> {
    const DECODING: [&str; 7] = [
        "name", "format", "factor", "offset", "unit", "signed", "enum",
    ];
    let listed: Vec<Signal> = tables(frame.get("signals"))
        .into_iter()
        .map(|signal| {
            let bits = |key| signal.and_then(|s| s.get(key)?.as_integer());
            Signal {
                name: signal.and_then(|s| text(s, "name")),
                cases: Vec::new(),
                own: false,
                start_bit: bits("start_bit"),
                bit_length: bits("bit_length"),
                labels: signal.map(labels).unwrap_or_default(),
            }
        })
        .collect();
    match frame.as_table_like() {
        Some(frame) if listed.is_empty() && DECODING.iter().any(|k| frame.contains_key(k)) => {
            let bank = text(frame, "register_type").and_then(|t| t.parse::<RegisterType>().ok());
            let length = frame.get("length").and_then(Item::as_integer).unwrap_or(1);
            let bits = i64::from(bank.unwrap_or_default().bits_per_address());
            vec![Signal {
                name: text(frame, "name").or_else(|| Some(key.to_string())),
                cases: Vec::new(),
                own: true,
                start_bit: Some(0),
                bit_length: Some(length.saturating_mul(bits)),
                labels: labels(frame),
            }]
        }
        _ => listed,
    }
}

fn labels(signal: &dyn TableLike) -> BTreeMap<i64, String> {
    let table = signal.get("enum").and_then(Item::as_table_like);
    let entries = table.into_iter().flat_map(|labels| labels.iter());
    enum_labels(entries.filter_map(|(number, label)| Some((number, label.as_str()?))))
}

fn text(table: &dyn TableLike, key: &str) -> Option<String> {
    table.get(key)?.as_str().map(str::to_string)
}

/// The entries of an array of tables in either form, `None` for one that is no
/// table.
fn tables(list: Option<&Item>) -> Vec<Option<&dyn TableLike>> {
    match list {
        Some(Item::ArrayOfTables(tables)) => tables.iter().map(|t| Some(t as _)).collect(),
        Some(Item::Value(Value::Array(array))) => array
            .iter()
            .map(|v| v.as_inline_table().map(|t| t as _))
            .collect(),
        _ => Vec::new(),
    }
}

fn tables_mut(list: Option<&mut Item>) -> Vec<&mut dyn TableLike> {
    match list {
        Some(Item::ArrayOfTables(tables)) => tables.iter_mut().map(|t| t as _).collect(),
        Some(Item::Value(Value::Array(array))) => array
            .iter_mut()
            .filter_map(|v| v.as_inline_table_mut().map(|t| t as _))
            .collect(),
        _ => Vec::new(),
    }
}

fn children(table: Option<&mut Item>) -> impl Iterator<Item = &mut dyn TableLike> {
    table
        .and_then(Item::as_table_like_mut)
        .into_iter()
        .flat_map(|table| table.iter_mut())
        .filter_map(|(_, item)| item.as_table_like_mut())
}

type Respell<'a> = &'a mut dyn FnMut(&Reference) -> Reference;

/// Writes each reference in `device` as `respell` gives it.
fn each_reference(device: &mut dyn TableLike, respell: Respell) {
    let identify = device.get_mut("identify").and_then(Item::as_table_like_mut);
    if let Some(reference) = identify.and_then(|table| respell_table(table, respell)) {
        for model in children(device.get_mut("model")) {
            respell_label(model, "identify", &reference, respell);
        }
    }
    for part in ["battery", "solar_total", "capability"] {
        for table in children(device.get_mut(part)) {
            respell_table(table, respell);
        }
    }
    for list in ["solar", "meter"] {
        for entry in tables_mut(device.get_mut(list)) {
            for (_, reading) in entry.iter_mut() {
                if let Some(reading) = reading.as_table_like_mut() {
                    respell_table(reading, respell);
                }
            }
        }
    }
    for command in children(device.get_mut("command")) {
        for step in tables_mut(command.get_mut("step")) {
            let Some(reference) = respell_table(step, respell) else {
                continue;
            };
            for write in tables_mut(step.get_mut("write")) {
                let reference = Reference {
                    signal: text(write, "signal"),
                    ..reference.clone()
                };
                write_text(write, "signal", respell(&reference).signal);
                respell_label(write, "value", &reference, respell);
            }
        }
    }
}

/// The reference `table` held, `None` where it names no frame, or names a
/// protocol of its own, as a later version may read.
fn respell_table(table: &mut dyn TableLike, respell: Respell) -> Option<Reference> {
    if table.contains_key("protocol") {
        return None;
    }
    let reference = Reference {
        frame: text(table, "frame")?,
        signal: text(table, "signal"),
        label: None,
    };
    let new = respell(&reference);
    write_text(table, "frame", Some(new.frame));
    write_text(table, "signal", new.signal);
    Some(reference)
}

/// Respells the label at `key` of the signal `reference` names.
fn respell_label(table: &mut dyn TableLike, key: &str, reference: &Reference, respell: Respell) {
    if let Some(label) = text(table, key) {
        let reference = Reference {
            label: Some(label),
            ..reference.clone()
        };
        write_text(table, key, respell(&reference).label);
    }
}

fn write_text(table: &mut dyn TableLike, key: &str, text: Option<String>) {
    if let Some(text) = text {
        write_field(table, key, val(text));
    }
}

#[cfg(test)]
mod tests;
