//! Live mirror validation: does a `mirror_of` frame still agree with its source?
//!
//! A catalogue can declare that one frame duplicates another (`mirror_of`), and
//! [`crate::parse`] resolves the source's signals onto the mirror, marking each
//! copied one [`Signal::inherited`](crate::model::Signal::inherited). Only those
//! inherited bytes are compared here: a signal the mirror declares *itself* — at
//! the same `start_bit:bit_length`, which makes it an override rather than an
//! inherited copy — is deliberately different data and must not read as a fault.
//! That is how `sbrxxx.toml` models `0x504`'s negated battery current and
//! `0x005`'s end-stop flag.
//!
//! The two copies arrive milliseconds apart, so a comparison is only meaningful
//! when the samples are close enough in time — see [`MirrorTracker`] for the
//! window and the latch that keep a moving signal from flapping the verdict.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use wslib_wiretap_protocol::FrameKey;

use crate::decode::frame_id_mask;
use crate::model::{Catalogue, Frame, Protocol};

/// Fuzz window basis when the source frame declares no interval. Doubled, as
/// every interval is, to give the pair room to arrive.
const DEFAULT_INTERVAL_MS: u64 = 1000;

/// Consecutive in-window comparisons that must fail before a mirror latches
/// invalid. A single differing sample is usually skew on a moving signal.
const MISMATCH_LATCH: u32 = 3;

/// Payload byte indices covered by a frame's *inherited* signals — the bytes a
/// mirror is expected to reproduce verbatim.
///
/// Signals the frame declares itself are excluded, which is what lets a
/// catalogue document a legitimately different byte. Mux-case signals are not
/// considered, so a mirror of a mux-only frame yields an empty set. Empty
/// means *cannot be compared*, never *compares equal* — see
/// [`MirrorTracker::new`], which refuses to track such a mirror rather than let
/// it report a vacuous match.
pub fn inherited_byte_indices(frame: &Frame) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    for signal in &frame.signals {
        if !signal.inherited {
            continue;
        }
        let (Some(start_bit), Some(bit_length)) = (signal.start_bit, signal.bit_length) else {
            continue;
        };
        if bit_length == 0 {
            continue;
        }
        let first = (start_bit / 8) as usize;
        let last = ((start_bit + bit_length - 1) / 8) as usize;
        for index in first..=last {
            out.insert(index);
        }
    }
    out
}

/// The current state of one mirror relationship, as reported to the UI.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct MirrorVerdict {
    /// Catalogue frame id this mirror is compared against.
    pub source_frame_id: u32,
    /// Whether that source is an extended frame: a standard one can have the
    /// same id.
    pub source_is_extended: bool,
    /// `None` until a first comparison has run inside the fuzz window.
    pub is_valid: Option<bool>,
    /// Gap between the two most recent samples, in milliseconds. Reported even
    /// when it exceeded the window and so produced no comparison.
    pub time_delta_ms: f64,
    /// Inherited byte indices that differed at the last in-window comparison.
    pub mismatched_byte_indices: Vec<usize>,
}

#[derive(Debug, Clone)]
struct MirrorState {
    source: FrameKey,
    inherited: BTreeSet<usize>,
    fuzz_window_ms: f64,
    mirror_bytes: Vec<u8>,
    mirror_ts: Option<f64>,
    source_bytes: Vec<u8>,
    source_ts: Option<f64>,
    is_valid: Option<bool>,
    time_delta_ms: f64,
    mismatched: Vec<usize>,
    consecutive_mismatches: u32,
}

impl MirrorState {
    fn new(source: FrameKey, inherited: BTreeSet<usize>, fuzz_window_ms: f64) -> Self {
        Self {
            source,
            inherited,
            fuzz_window_ms,
            mirror_bytes: Vec::new(),
            mirror_ts: None,
            source_bytes: Vec::new(),
            source_ts: None,
            is_valid: None,
            time_delta_ms: 0.0,
            mismatched: Vec::new(),
            consecutive_mismatches: 0,
        }
    }

    /// Record the newest sample from one side of the pair, then re-compare.
    fn record(&mut self, is_mirror: bool, bytes: &[u8], timestamp_s: f64) {
        let (buffer, timestamp) = if is_mirror {
            (&mut self.mirror_bytes, &mut self.mirror_ts)
        } else {
            (&mut self.source_bytes, &mut self.source_ts)
        };
        buffer.clear();
        buffer.extend_from_slice(bytes);
        *timestamp = Some(timestamp_s);
        self.compare();
    }

    /// Compare the two most recent samples, if both have arrived and are close
    /// enough together. Outside the window the previous verdict stands — a
    /// mirror that stops arriving keeps its last known state rather than
    /// silently reverting to "unknown".
    fn compare(&mut self) {
        let (Some(mirror_ts), Some(source_ts)) = (self.mirror_ts, self.source_ts) else {
            return;
        };
        self.time_delta_ms = (mirror_ts - source_ts).abs() * 1000.0;
        if self.time_delta_ms > self.fuzz_window_ms {
            return;
        }

        self.mismatched = self
            .inherited
            .iter()
            .copied()
            .filter(|&i| self.mirror_bytes.get(i) != self.source_bytes.get(i))
            .collect();

        if self.mismatched.is_empty() {
            self.consecutive_mismatches = 0;
            self.is_valid = Some(true);
        } else {
            self.consecutive_mismatches += 1;
            if self.consecutive_mismatches >= MISMATCH_LATCH {
                self.is_valid = Some(false);
            }
        }
    }

    fn verdict(&self) -> MirrorVerdict {
        MirrorVerdict {
            source_frame_id: self.source.frame_id,
            source_is_extended: self.source.is_extended,
            is_valid: self.is_valid,
            time_delta_ms: self.time_delta_ms,
            mismatched_byte_indices: self.mismatched.clone(),
        }
    }
}

/// Per-session mirror comparison state for one catalogue.
///
/// Built from a resolved [`Catalogue`], fed every frame the session delivers via
/// [`observe`](Self::observe), and read back with [`verdicts`](Self::verdicts).
/// Because the tracker belongs to the catalogue it was built from, re-attaching
/// a catalogue replaces it wholesale — there is no way for a verdict, or the
/// inherited byte set behind it, to outlive the catalogue that produced it.
///
/// The catalogue is needed only to build it: the frame-id mask and the kinds
/// declared are read once here rather than re-derived per frame, so the
/// streaming path never touches the catalogue again and cannot be paired with
/// the wrong one.
#[derive(Debug)]
pub struct MirrorTracker {
    /// The protocol's `frame_id_mask`, applied to every id fed in.
    mask: Option<u32>,
    /// See [`declared_kinds`].
    declared_kinds: BTreeMap<u32, Option<bool>>,
    /// Mirror frame → its comparison state.
    states: BTreeMap<FrameKey, MirrorState>,
    /// Source frame → the mirrors that watch it.
    by_source: BTreeMap<FrameKey, Vec<FrameKey>>,
}

impl MirrorTracker {
    /// Build a tracker for every `mirror_of` frame in the catalogue whose source
    /// resolves **and** which inherits at least one byte. A mirror that inherits
    /// nothing (its source carries only a mux, which is never compared)
    /// is skipped rather than tracked: with no bytes to compare it could only
    /// ever report a match, and a validator that cannot check something must say
    /// nothing rather than pass it.
    pub fn new(catalogue: &Catalogue) -> Self {
        let mut states = BTreeMap::new();
        let mut by_source: BTreeMap<FrameKey, Vec<FrameKey>> = BTreeMap::new();

        for frame in &catalogue.frames {
            let Some(source) = frame
                .mirror_of
                .as_deref()
                .and_then(|reference| catalogue.source_frame(frame, reference))
            else {
                continue;
            };
            let inherited = inherited_byte_indices(frame);
            if inherited.is_empty() {
                continue;
            }
            // `Frame.interval` is already resolved explicit → mirror source →
            // `[meta.can].default_interval` by the parser, so there is no
            // fallback chain to repeat here.
            let interval = source.interval.unwrap_or(DEFAULT_INTERVAL_MS);

            let mirror = declared_key(frame);
            let source = declared_key(source);
            states.insert(
                mirror,
                MirrorState::new(source, inherited, (interval * 2) as f64),
            );
            by_source.entry(source).or_default().push(mirror);
        }

        let mask = frame_id_mask(catalogue);
        Self {
            mask,
            declared_kinds: declared_kinds(catalogue, mask),
            states,
            by_source,
        }
    }

    /// True when the catalogue declares no comparable mirrors, so callers can
    /// skip the per-frame work entirely.
    pub fn is_empty(&self) -> bool {
        self.states.is_empty()
    }

    /// The key [`verdicts`](Self::verdicts) gives a delivered frame: its number
    /// under the catalogue's `frame_id_mask`, and its kind.
    ///
    /// The kind given counts only where the catalogue declares both kinds of
    /// that number, or neither. Where it declares one, that one is taken, as
    /// some inputs guess the kind of a delivered frame.
    pub fn frame_key(&self, raw: FrameKey) -> FrameKey {
        let frame_id = masked(self.mask, raw.frame_id);
        let declared = self.declared_kinds.get(&frame_id).copied().flatten();
        FrameKey::new(frame_id, declared.unwrap_or(raw.is_extended))
    }

    /// Feed in one delivered frame, as either side of a mirror pair.
    ///
    /// Must be called for **every** frame the session delivers, not just the
    /// ones the UI is showing: a mirror can only be judged if its source is
    /// also being seen. `timestamp_s` is the frame's arrival time in seconds.
    pub fn observe(&mut self, raw: FrameKey, bytes: &[u8], timestamp_s: f64) {
        let key = self.frame_key(raw);
        let Self {
            states, by_source, ..
        } = self;

        if let Some(state) = states.get_mut(&key) {
            state.record(true, bytes, timestamp_s);
        }
        if let Some(mirrors) = by_source.get(&key) {
            for mirror in mirrors {
                if let Some(state) = states.get_mut(mirror) {
                    state.record(false, bytes, timestamp_s);
                }
            }
        }
    }

    /// Forget every sample and verdict, keeping the catalogue-derived setup.
    ///
    /// For when the stream restarts under the same catalogue — a cleared
    /// capture, or a replay rewinding — where retained samples would otherwise
    /// re-assert a verdict the user cleared, or sit outside the fuzz window
    /// forever because time went backwards.
    pub fn reset(&mut self) {
        for state in self.states.values_mut() {
            let inherited = std::mem::take(&mut state.inherited);
            *state = MirrorState::new(state.source, inherited, state.fuzz_window_ms);
        }
    }

    /// The current verdict for every tracked mirror, keyed as
    /// [`frame_key`](Self::frame_key) keys a delivered frame.
    ///
    /// Yields one entry per mirror rather than one per observed frame, so a
    /// caller can build its lookup in O(mirrors) instead of walking the batch a
    /// second time.
    pub fn verdicts(&self) -> impl Iterator<Item = (FrameKey, MirrorVerdict)> + '_ {
        self.states
            .iter()
            .map(|(key, state)| (*key, state.verdict()))
    }
}

fn declared_key(frame: &Frame) -> FrameKey {
    FrameKey::new(frame.frame_id, frame.is_extended.unwrap_or(false))
}

fn masked(mask: Option<u32>, frame_id: u32) -> u32 {
    mask.map_or(frame_id, |m| frame_id & m)
}

/// Each masked number the catalogue declares, with whether it is extended, or
/// `None` where it declares both kinds. Only CAN has kinds, so another
/// protocol's frame never makes a CAN frame's number ambiguous.
fn declared_kinds(catalogue: &Catalogue, mask: Option<u32>) -> BTreeMap<u32, Option<bool>> {
    let (can, other): (Vec<&Frame>, Vec<&Frame>) = catalogue
        .bus_frames()
        .filter(|f| !f.is_keyed_by_name())
        .partition(|f| f.protocol == Protocol::Can);

    let mut kinds: BTreeMap<u32, Option<bool>> = BTreeMap::new();
    for key in can.into_iter().map(declared_key) {
        kinds
            .entry(masked(mask, key.frame_id))
            .and_modify(|kind| *kind = kind.filter(|k| *k == key.is_extended))
            .or_insert(Some(key.is_extended));
    }
    for frame in other {
        kinds
            .entry(masked(mask, frame.frame_id))
            .or_insert(Some(false));
    }
    kinds
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A mirror pair where the mirror overrides byte 1, as `sbrxxx.toml`'s
    /// `0x005` does for the SBR end-stop flag.
    const OVERRIDE_TOML: &str = r#"
[meta]
name = "t"
[meta.can]
default_interval = 100

[frame.can."0x705"]
length = 8

[[ frame.can."0x705".signals ]]
name = "op"
start_bit = 0
bit_length = 8

[[ frame.can."0x705".signals ]]
name = "end_stop"
start_bit = 8
bit_length = 8

[[ frame.can."0x705".signals ]]
name = "rest"
start_bit = 16
bit_length = 48

[frame.can."0x005"]
length = 8
mirror_of = "0x705"

[[ frame.can."0x005".signals ]]
name = "local_end_stop"
start_bit = 8
bit_length = 8
"#;

    fn parse(toml: &str) -> Catalogue {
        Catalogue::parse(toml).expect("catalogue parses")
    }

    #[test]
    fn inherited_bytes_exclude_a_positional_override() {
        let cat = parse(OVERRIDE_TOML);

        let mirror = cat.frame(0x005).unwrap();
        // Byte 1 is the mirror's own signal, so it is not compared; bytes 0 and
        // 2..=7 are inherited.
        assert_eq!(
            inherited_byte_indices(mirror),
            BTreeSet::from([0, 2, 3, 4, 5, 6, 7])
        );

        // The source frame owns all of its signals, so nothing is inherited.
        assert!(inherited_byte_indices(cat.frame(0x705).unwrap()).is_empty());
    }

    #[test]
    fn an_overridden_byte_never_invalidates_the_mirror() {
        let cat = parse(OVERRIDE_TOML);
        let mut tracker = MirrorTracker::new(&cat);

        // Byte 1 differs on every sample; every other byte agrees.
        for i in 0..10 {
            let t = i as f64 * 0.1;
            observe_standard(&mut tracker, 0x705, &[2, 0, 1, 2, 3, 4, 5, 6], t);
            observe_standard(&mut tracker, 0x005, &[2, 1, 1, 2, 3, 4, 5, 6], t + 0.01);
        }

        let v = verdict(&tracker, 0x005).unwrap();
        assert_eq!(v.is_valid, Some(true));
        assert!(v.mismatched_byte_indices.is_empty());
        assert_eq!((v.source_frame_id, v.source_is_extended), (0x705, false));
    }

    #[test]
    fn an_inherited_byte_latches_invalid_after_three_comparisons() {
        let cat = parse(OVERRIDE_TOML);
        let mut tracker = MirrorTracker::new(&cat);

        observe_standard(&mut tracker, 0x705, &[2, 0, 1, 0, 0, 0, 0, 0], 0.0);

        // Byte 2 is inherited, so each differing sample counts towards the latch.
        for i in 1..=2 {
            observe_standard(
                &mut tracker,
                0x005,
                &[2, 0, 9, 0, 0, 0, 0, 0],
                i as f64 * 0.01,
            );
            let v = verdict(&tracker, 0x005).unwrap();
            assert_eq!(v.is_valid, None, "must not latch before {MISMATCH_LATCH}");
            assert_eq!(v.mismatched_byte_indices, vec![2]);
        }

        observe_standard(&mut tracker, 0x005, &[2, 0, 9, 0, 0, 0, 0, 0], 0.03);
        assert_eq!(verdict(&tracker, 0x005).unwrap().is_valid, Some(false));

        // One agreeing comparison clears it again.
        observe_standard(&mut tracker, 0x005, &[2, 0, 1, 0, 0, 0, 0, 0], 0.04);
        let v = verdict(&tracker, 0x005).unwrap();
        assert_eq!(v.is_valid, Some(true));
        assert!(v.mismatched_byte_indices.is_empty());
    }

    #[test]
    fn samples_too_far_apart_are_not_compared() {
        let cat = parse(OVERRIDE_TOML);
        let mut tracker = MirrorTracker::new(&cat);

        // Window is the source's interval (100 ms, from [meta.can]) doubled.
        observe_standard(&mut tracker, 0x705, &[0, 0, 0, 0, 0, 0, 0, 0], 0.0);
        observe_standard(&mut tracker, 0x005, &[9, 9, 9, 9, 9, 9, 9, 9], 0.5);

        let v = verdict(&tracker, 0x005).unwrap();
        assert_eq!(v.is_valid, None, "no comparison outside the window");
        assert_eq!(v.time_delta_ms, 500.0, "the gap is still reported");
    }

    /// A 16-bit override spanning two bytes, as `sbrxxx.toml`'s `0x504` does for
    /// the sign-inverted battery current.
    #[test]
    fn a_multi_byte_override_excludes_its_whole_span() {
        let cat = parse(
            r#"
[meta]
name = "t"

[frame.can."0x704"]
length = 8

[[ frame.can."0x704".signals ]]
name = "voltage"
start_bit = 0
bit_length = 16

[[ frame.can."0x704".signals ]]
name = "current"
start_bit = 16
bit_length = 16

[[ frame.can."0x704".signals ]]
name = "temperature"
start_bit = 32
bit_length = 32

[frame.can."0x504"]
length = 8
mirror_of = "0x704"

[[ frame.can."0x504".signals ]]
name = "current_inverted"
start_bit = 16
bit_length = 16
"#,
        );

        assert_eq!(
            inherited_byte_indices(cat.frame(0x504).unwrap()),
            BTreeSet::from([0, 1, 4, 5, 6, 7]),
            "bytes 2-3 carry the override and are excluded"
        );

        let mut tracker = MirrorTracker::new(&cat);
        // Same voltage and temperature, negated current.
        observe_standard(&mut tracker, 0x704, &[1, 2, 0xEC, 0xFF, 5, 6, 7, 8], 0.0);
        observe_standard(&mut tracker, 0x504, &[1, 2, 0x14, 0x00, 5, 6, 7, 8], 0.01);
        assert_eq!(verdict(&tracker, 0x504).unwrap().is_valid, Some(true));
    }

    /// `sbrxxx.toml`'s `0x008`/`0x00a` mirror mux-only frames, so there is no
    /// plain inherited signal and no byte to compare. Reporting a match
    /// there would be a green tick for a check that never ran.
    #[test]
    fn a_mirror_of_a_mux_only_frame_is_not_tracked() {
        let cat = parse(
            r#"
[meta]
name = "t"

[frame.can."0x708"]
length = 8

[frame.can."0x708".mux]
name = "sel"
start_bit = 0
bit_length = 8

[[ frame.can."0x708".mux."0".signals ]]
name = "sn"
start_bit = 8
bit_length = 56

[frame.can."0x008"]
length = 8
mirror_of = "0x708"
"#,
        );

        assert!(inherited_byte_indices(cat.frame(0x008).unwrap()).is_empty());

        let mut tracker = MirrorTracker::new(&cat);
        assert!(tracker.is_empty(), "nothing comparable, so nothing tracked");

        observe_standard(&mut tracker, 0x708, &[0, 1, 2, 3, 4, 5, 6, 7], 0.0);
        observe_standard(&mut tracker, 0x008, &[9, 9, 9, 9, 9, 9, 9, 9], 0.01);
        assert!(
            verdict(&tracker, 0x008).is_none(),
            "no verdict beats a vacuous match"
        );
    }

    /// Real `0x005`/`0x705` traffic from a Sungrow SBR224 (WT Bendigo,
    /// 2026-07-31 05:00Z, a window where the pack sat at 100 % SoC), as
    /// `(frame id, arrival seconds, payload)`.
    ///
    /// Byte 1 is the end-stop flag: `01` on the `0x0NN` copy, `00` on `0x7NN`.
    /// Byte 5 drifts as the pack voltage moves, but both copies agree at each
    /// instant. `0x005` arrives first, `0x705` ~16 ms behind. Five pairs is one
    /// more than [`MISMATCH_LATCH`] needs, so the no-override case latches.
    const REAL_PAIRS: &[(u32, f64, [u8; 8])] = &[
        (
            0x005,
            0.000,
            [0x02, 0x01, 0x01, 0xeb, 0x20, 0x0d, 0x13, 0x00],
        ),
        (
            0x705,
            0.016,
            [0x02, 0x00, 0x01, 0xeb, 0x20, 0x0d, 0x13, 0x00],
        ),
        (
            0x005,
            1.000,
            [0x02, 0x01, 0x01, 0xeb, 0x20, 0x0c, 0x13, 0x00],
        ),
        (
            0x705,
            1.015,
            [0x02, 0x00, 0x01, 0xeb, 0x20, 0x0c, 0x13, 0x00],
        ),
        (
            0x005,
            2.029,
            [0x02, 0x01, 0x01, 0xeb, 0x20, 0x0c, 0x13, 0x00],
        ),
        (
            0x705,
            2.053,
            [0x02, 0x00, 0x01, 0xeb, 0x20, 0x0c, 0x13, 0x00],
        ),
        (
            0x005,
            3.018,
            [0x02, 0x01, 0x01, 0xeb, 0x20, 0x0b, 0x13, 0x00],
        ),
        (
            0x705,
            3.031,
            [0x02, 0x00, 0x01, 0xeb, 0x20, 0x0b, 0x13, 0x00],
        ),
        (
            0x005,
            4.018,
            [0x02, 0x01, 0x01, 0xeb, 0x20, 0x0b, 0x13, 0x00],
        ),
        (
            0x705,
            4.032,
            [0x02, 0x00, 0x01, 0xeb, 0x20, 0x0b, 0x13, 0x00],
        ),
    ];

    /// The `0x705`/`0x005` pair with production signal names, so the test reads
    /// against the real frame rather than a shape.
    ///
    /// Deliberately declares no `[meta.can]`, matching the real `sbrxxx.toml`:
    /// with no interval anywhere, the window is [`DEFAULT_INTERVAL_MS`] doubled
    /// = 2 s, which is what lets the ~1 s *between* [`REAL_PAIRS`] pairs be
    /// compared as well as the 16 ms within one. Do not fold this onto
    /// `OVERRIDE_TOML` — its 100 ms interval would silently drop those.
    const SBR_TOML: &str = r#"
[meta]
name = "sbr"

[frame.can."0x705"]
length = 8

[[ frame.can."0x705".signals ]]
name = "Info_Battery_Operation"
start_bit = 0
bit_length = 8

[[ frame.can."0x705".signals ]]
name = "705_End_Stop"
start_bit = 8
bit_length = 8

[[ frame.can."0x705".signals ]]
name = "Status_Battery_Voltage_Alt_705"
start_bit = 40
bit_length = 16

[frame.can."0x005"]
length = 8
mirror_of = "0x705"
"#;

    /// What the real catalogue adds to `0x005` — an override at byte 1.
    const SBR_END_STOP_OVERRIDE: &str = r#"
[[ frame.can."0x005".signals ]]
name = "Status_Battery_End_Stop"
start_bit = 8
bit_length = 8
"#;

    fn run_real_pairs(toml: &str) -> MirrorVerdict {
        let cat = parse(toml);
        let mut tracker = MirrorTracker::new(&cat);
        for &(frame_id, timestamp, bytes) in REAL_PAIRS {
            observe_standard(&mut tracker, frame_id, &bytes, timestamp);
        }
        verdict(&tracker, 0x005).expect("0x005 is a tracked mirror")
    }

    /// The regression this module exists for: declaring byte 1 locally is what
    /// tells the comparison to leave it alone. Without that the frame reads as
    /// a fault whenever the flag is set, which is what was reported.
    #[test]
    fn real_sbr_traffic_matches_only_because_byte_1_is_overridden() {
        let with = run_real_pairs(&format!("{SBR_TOML}{SBR_END_STOP_OVERRIDE}"));
        assert_eq!(with.is_valid, Some(true), "the override must hold Match");
        assert!(with.mismatched_byte_indices.is_empty());

        let without = run_real_pairs(SBR_TOML);
        assert_eq!(
            without.is_valid,
            Some(false),
            "without the override the same bytes must latch Mismatch"
        );
        assert_eq!(without.mismatched_byte_indices, vec![1]);
    }

    #[test]
    fn a_mirrors_window_is_from_the_frame_the_parser_mirrors() {
        let compared = |reference: &str| {
            let cat = parse(&format!(
                r#"
[meta]
name = "t"
[frame.can.0x000000E0]
extended = true
interval_ms = 10
signals = [{{ name = "Long", start_bit = 0, bit_length = 8 }}]
[frame.can.0x0E0]
interval_ms = 1000
signals = [{{ name = "Short", start_bit = 0, bit_length = 8 }}]
[frame.can.0x200]
mirror_of = {reference}
"#
            ));
            let mut tracker = MirrorTracker::new(&cat);
            observe_standard(&mut tracker, 0x0E0, &[1], 0.0);
            observe_standard(&mut tracker, 0x200, &[1], 0.5);
            verdict(&tracker, 0x200).unwrap().is_valid
        };
        assert_eq!(compared("\"0x0E0\""), Some(true));
        assert_eq!(compared("224"), Some(true));
        assert_eq!(compared("\"0x000000E0\""), None);
    }

    #[test]
    fn a_frame_that_is_not_a_mirror_has_no_verdict() {
        let cat = parse(OVERRIDE_TOML);
        let tracker = MirrorTracker::new(&cat);
        assert!(verdict(&tracker, 0x705).is_none());
        assert!(verdict(&tracker, 0x123).is_none());
    }

    #[test]
    fn a_catalogue_without_mirrors_yields_an_empty_tracker() {
        let cat = parse(
            r#"
[meta]
name = "t"
[frame.can."0x100"]
length = 8
"#,
        );
        assert!(MirrorTracker::new(&cat).is_empty());
    }

    #[test]
    fn ids_are_masked_before_lookup() {
        let cat = parse(&OVERRIDE_TOML.replace(
            "default_interval = 100",
            "default_interval = 100\nframe_id_mask = 0xFFF",
        ));
        let mut tracker = MirrorTracker::new(&cat);

        // The high bits are outside the mask, so these are 0x705 and 0x005.
        observe_standard(&mut tracker, 0x1F000705, &[2, 0, 1, 2, 3, 4, 5, 6], 0.0);
        observe_standard(&mut tracker, 0x1F000005, &[2, 0, 1, 2, 3, 4, 5, 6], 0.01);

        assert_eq!(verdict(&tracker, 0x1F000005).unwrap().is_valid, Some(true));
    }

    const STANDARD_E0: &str = r#"
[frame.can.0x0E0]
signals = [{ name = "Short", start_bit = 0, bit_length = 8 }]
"#;
    const EXTENDED_E0: &str = r#"
[frame.can.0x000000E0]
extended = true
signals = [{ name = "Long", start_bit = 0, bit_length = 8 }]
"#;
    const MIRROR_OF_STANDARD_E0: &str = r#"
[frame.can.0x005]
mirror_of = "0x0E0"
"#;

    fn tracker_of(frames: &[&str]) -> MirrorTracker {
        let frames = frames.concat();
        MirrorTracker::new(&parse(&format!("[meta]\nname = \"t\"\n{frames}")))
    }

    #[test]
    fn an_extended_frame_with_the_sources_number_does_not_fault_a_true_mirror() {
        let mut tracker = tracker_of(&[STANDARD_E0, EXTENDED_E0, MIRROR_OF_STANDARD_E0]);
        tracker.observe(standard(0x0E0), &[1], 0.0);
        tracker.observe(standard(0x005), &[1], 0.01);
        for t in [0.02, 0.03, 0.04] {
            tracker.observe(extended(0x0E0), &[9], t);
        }
        let v = verdict(&tracker, 0x005).unwrap();
        assert_eq!(v.is_valid, Some(true));
        assert!(v.mismatched_byte_indices.is_empty());
    }

    #[test]
    fn an_extended_frame_with_the_sources_number_does_not_pass_a_broken_mirror() {
        let mut tracker = tracker_of(&[STANDARD_E0, EXTENDED_E0, MIRROR_OF_STANDARD_E0]);
        for t in [0.0, 0.1, 0.2, 0.3] {
            tracker.observe(standard(0x0E0), &[1], t);
            tracker.observe(standard(0x005), &[9], t + 0.01);
            tracker.observe(extended(0x0E0), &[9], t + 0.02);
        }
        let v = verdict(&tracker, 0x005).unwrap();
        assert_eq!(v.is_valid, Some(false));
        assert_eq!(v.mismatched_byte_indices, vec![0]);
    }

    #[test]
    fn a_standard_and_an_extended_mirror_with_one_number_are_both_tracked() {
        let mut tracker = tracker_of(&[r#"
[frame.can.0x100]
signals = [{ name = "A", start_bit = 0, bit_length = 8 }]
[frame.can.0x200]
signals = [{ name = "B", start_bit = 0, bit_length = 8 }]
[frame.can.0x0E0]
mirror_of = "0x100"
[frame.can.0x000000E0]
extended = true
mirror_of = "0x200"
"#]);
        for t in [0.0, 0.1, 0.2] {
            tracker.observe(standard(0x100), &[1], t);
            tracker.observe(standard(0x200), &[2], t);
            tracker.observe(standard(0x0E0), &[1], t + 0.01);
            tracker.observe(extended(0x0E0), &[9], t + 0.01);
        }
        let verdicts: Vec<_> = tracker
            .verdicts()
            .map(|(key, v)| (key, v.source_frame_id, v.is_valid))
            .collect();
        assert_eq!(
            verdicts,
            [
                (standard(0x0E0), 0x100, Some(true)),
                (extended(0x0E0), 0x200, Some(false)),
            ]
        );
    }

    #[test]
    fn a_mirror_with_its_sources_number_is_compared_with_the_source() {
        let mut tracker = tracker_of(&[
            STANDARD_E0,
            r#"
[frame.can.0x000000E0]
extended = true
mirror_of = "0x0E0"
"#,
        ]);
        for t in [0.0, 0.1, 0.2] {
            tracker.observe(standard(0x0E0), &[1], t);
            tracker.observe(extended(0x0E0), &[9], t + 0.01);
        }
        let verdicts: Vec<_> = tracker.verdicts().collect();
        let [(key, v)] = verdicts.as_slice() else {
            panic!("one mirror, not {verdicts:?}");
        };
        assert_eq!(*key, extended(0x0E0));
        assert_eq!((v.source_frame_id, v.source_is_extended), (0x0E0, false));
        assert_eq!(v.is_valid, Some(false));

        tracker.observe(extended(0x0E0), &[1], 0.22);
        assert_eq!(tracker.verdicts().next().unwrap().1.is_valid, Some(true));
    }

    #[test]
    fn a_wrong_kind_changes_nothing_where_the_catalogue_declares_one() {
        for declared_extended in [false, true] {
            let mut tracker = tracker_of(&[&format!(
                r#"
[frame.can.0x100]
extended = {declared_extended}
signals = [{{ name = "A", start_bit = 0, bit_length = 8 }}]
[frame.can.0x200]
extended = {declared_extended}
mirror_of = "0x100"
"#
            )]);
            let mirror = FrameKey::new(0x200, declared_extended);
            for given_extended in [false, true] {
                tracker.reset();
                let given = |id| FrameKey::new(id, given_extended);
                let is_valid = |tracker: &MirrorTracker| {
                    let (key, v) = tracker.verdicts().next().unwrap();
                    assert_eq!(key, mirror);
                    assert_eq!(tracker.frame_key(given(0x200)), mirror);
                    assert_eq!(v.source_is_extended, declared_extended);
                    v.is_valid
                };
                tracker.observe(given(0x100), &[1], 0.0);
                tracker.observe(given(0x200), &[1], 0.01);
                assert_eq!(is_valid(&tracker), Some(true));
                for t in [0.02, 0.03, 0.04] {
                    tracker.observe(given(0x200), &[9], t);
                }
                assert_eq!(is_valid(&tracker), Some(false));
            }
        }
    }

    #[test]
    fn a_frame_key_takes_the_only_kind_declared_and_else_keeps_the_kind_given() {
        const FRAMES: &str = r#"
[frame.can.0x001]
[frame.can.0x00000002]
extended = true
[frame.can.0x003]
[frame.can.0x00000003]
extended = true
"#;
        for (mask, high_bits) in [("", 0), ("[meta.can]\nframe_id_mask = 0xFF\n", 0x1F00_0000)] {
            let tracker = tracker_of(&[mask, FRAMES]);
            let key = |id: u32, is_extended| {
                tracker.frame_key(FrameKey::new(high_bits | id, is_extended))
            };
            for given in [false, true] {
                assert_eq!(key(1, given), standard(1));
                assert_eq!(key(2, given), extended(2));
                assert_eq!(key(3, given), FrameKey::new(3, given));
                assert_eq!(key(4, given), FrameKey::new(4, given));
            }
        }
    }

    #[test]
    fn frames_whose_numbers_meet_under_the_mask_are_kept_apart_by_kind() {
        let mut tracker = tracker_of(&[
            "[meta.can]\nframe_id_mask = 0xFFF\n",
            STANDARD_E0,
            MIRROR_OF_STANDARD_E0,
            "[frame.can.0x1F0000E0]\n",
        ]);
        tracker.observe(standard(0x0E0), &[1], 0.0);
        tracker.observe(standard(0x005), &[1], 0.01);
        for t in [0.02, 0.03, 0.04] {
            tracker.observe(extended(0x1F00_00E0), &[9], t);
        }
        assert_eq!(verdict(&tracker, 0x005).unwrap().is_valid, Some(true));
    }

    #[test]
    fn only_a_frame_with_a_bus_id_of_its_own_declares_a_kind() {
        let tracker = tracker_of(&[r#"
[meta.can]
frame_id_mask = 0xFF
[frame.can.0x00000001]
extended = true
[frame.modbus.level]
register_number = 1
register_type = "holding"
[frame.serial.0x02]
length = 1
[frame.serial.status]
length = 1
[frame.uds.reset]
request = "03"
"#]);
        assert_eq!(tracker.frame_key(standard(1)), extended(1), "CAN outranks");
        assert_eq!(tracker.frame_key(extended(2)), standard(2));
        assert_eq!(tracker.frame_key(extended(0xFF)), extended(0xFF), "a name");
        assert_eq!(tracker.frame_key(extended(3)), extended(3), "a request");
    }

    fn standard(frame_id: u32) -> FrameKey {
        FrameKey::new(frame_id, false)
    }

    fn extended(frame_id: u32) -> FrameKey {
        FrameKey::new(frame_id, true)
    }

    fn observe_standard(tracker: &mut MirrorTracker, frame_id: u32, bytes: &[u8], at: f64) {
        tracker.observe(standard(frame_id), bytes, at);
    }

    /// Test helper: the verdict for one standard frame, or `None` if it is not
    /// a tracked mirror.
    fn verdict(tracker: &MirrorTracker, raw_frame_id: u32) -> Option<MirrorVerdict> {
        let key = tracker.frame_key(standard(raw_frame_id));
        tracker.verdicts().find(|(k, _)| *k == key).map(|(_, v)| v)
    }
}
