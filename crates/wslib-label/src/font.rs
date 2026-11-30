use std::sync::OnceLock;

use fontdue::{Font, FontSettings};
use ttf_parser::gpos::{PairAdjustment, PositioningSubtable};
use ttf_parser::{GlyphId, Tag};

use crate::Raster;

const BOLD: &[u8] = include_bytes!("../fonts/AtkinsonHyperlegible-Bold.ttf");
const GEOMETRY_SCALE: f32 = 512.0;
const HALF_COVERAGE: u8 = u8::MAX / 2 + 1;
const CAPITAL: char = 'H';
const ONE_DOT: f32 = 1.0;
const FIRST_FACE: u32 = 0;
const KERNING: Tag = Tag::from_bytes(b"kern");
const SOFT_HYPHEN: char = '\u{ad}';
const MAX_COVERAGE_BYTES: usize = Raster::MAX_BYTES;

struct Face {
    font: Font,
    tables: ttf_parser::Face<'static>,
    kerning_lookups: Vec<u16>,
    capital_per_dot: f32,
}

fn face() -> &'static Face {
    static FACE: OnceLock<Face> = OnceLock::new();
    FACE.get_or_init(|| {
        let settings = FontSettings {
            scale: GEOMETRY_SCALE,
            ..FontSettings::default()
        };
        let font = Font::from_bytes(BOLD, settings).expect("the bundled font parses");
        let tables = ttf_parser::Face::parse(BOLD, FIRST_FACE).expect("the bundled font parses");
        let capital_per_dot = font.metrics(CAPITAL, ONE_DOT).bounds.height;
        Face {
            kerning_lookups: kerning_lookups(&tables),
            font,
            tables,
            capital_per_dot,
        }
    })
}

fn kerning_lookups(tables: &ttf_parser::Face<'_>) -> Vec<u16> {
    let mut lookups: Vec<u16> = tables
        .tables()
        .gpos
        .into_iter()
        .flat_map(|gpos| gpos.features)
        .filter(|feature| feature.tag == KERNING)
        .flat_map(|feature| feature.lookup_indices)
        .collect();
    lookups.sort_unstable();
    lookups.dedup();
    lookups
}

fn pair_advance(pairs: &PairAdjustment<'_>, left: GlyphId, right: GlyphId) -> Option<i16> {
    let (first, _) = match pairs {
        PairAdjustment::Format1 { coverage, sets } => sets.get(coverage.get(left)?)?.get(right)?,
        PairAdjustment::Format2 {
            coverage,
            classes,
            matrix,
        } => {
            coverage.get(left)?;
            matrix.get((classes.0.get(left), classes.1.get(right)))?
        }
    };
    Some(first.x_advance)
}

fn kern_units(left: char, right: char) -> i32 {
    let face = face();
    let glyphs = face
        .tables
        .glyph_index(left)
        .zip(face.tables.glyph_index(right));
    let (Some((left, right)), Some(gpos)) = (glyphs, face.tables.tables().gpos) else {
        return 0;
    };
    face.kerning_lookups
        .iter()
        .filter_map(|index| gpos.lookups.get(*index))
        .filter_map(|lookup| {
            lookup
                .subtables
                .into_iter::<PositioningSubtable>()
                .find_map(|subtable| match subtable {
                    PositioningSubtable::Pair(pairs) => pair_advance(&pairs, left, right),
                    _ => None,
                })
        })
        .map(i32::from)
        .sum()
}

pub(crate) struct Glyph {
    left: i64,
    top: i64,
    width: usize,
    ink: Vec<bool>,
    pub(crate) advance: f32,
}

impl Glyph {
    pub(crate) fn dots(&self) -> impl Iterator<Item = (i64, i64)> + '_ {
        self.ink
            .chunks(self.width.max(1))
            .zip(self.top..)
            .flat_map(move |(row, down)| {
                row.iter()
                    .zip(self.left..)
                    .filter(|(ink, _)| **ink)
                    .map(move |(_, along)| (along, down))
            })
    }
}

pub(crate) fn draws(character: char) -> bool {
    let font = &face().font;
    if character.is_control() || character == SOFT_HYPHEN || !font.has_glyph(character) {
        return false;
    }
    let metrics = font.metrics(character, ONE_DOT);
    let inked = metrics.bounds.width > 0.0 && metrics.bounds.height > 0.0;
    !(inked && metrics.advance_width == 0.0)
}

pub(crate) fn glyph(character: char, size: f32) -> Option<Glyph> {
    let font = &face().font;
    let outline = font.metrics(character, size);
    if outline.width.saturating_mul(outline.height) > MAX_COVERAGE_BYTES {
        return None;
    }
    let (metrics, coverage) = font.rasterize(character, size);
    Some(Glyph {
        left: i64::from(metrics.xmin),
        top: -(i64::from(metrics.ymin) + metrics.height as i64),
        width: metrics.width,
        ink: coverage
            .into_iter()
            .map(|cover| cover >= HALF_COVERAGE)
            .collect(),
        advance: metrics.advance_width,
    })
}

pub(crate) fn kern(left: char, right: char, size: f32) -> f32 {
    kern_units(left, right) as f32 * face().font.scale_factor(size)
}

pub(crate) fn capitals_size(dots: u16) -> f32 {
    f32::from(dots) / face().capital_per_dot
}

pub(crate) fn outline_height(content: &str, size: f32) -> Option<f32> {
    content
        .chars()
        .map(|character| face().font.metrics(character, size).bounds)
        .filter(|bounds| bounds.height > 0.0)
        .map(|bounds| (bounds.ymin, bounds.ymin + bounds.height))
        .reduce(|(low, high), (ymin, ymax)| (low.min(ymin), high.max(ymax)))
        .map(|(low, high)| high - low)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNITS_PER_EM: f32 = 1000.0;
    const GLYPH_PAIRS: [(char, char, i32); 5] = [
        ('A', 'V', -89),
        ('V', 'A', -67),
        ('W', 'e', -23),
        ('7', '4', -37),
        ('4', '4', 20),
    ];
    const CLASS_PAIRS: [(char, char, i32); 4] = [
        ('T', 'o', -86),
        ('Y', 'o', -86),
        ('L', 'T', -96),
        ('A', 'A', 19),
    ];
    const UNLISTED_PAIRS: [(char, char); 6] = [
        ('H', 'H'),
        ('0', 'D'),
        ('4', '7'),
        (' ', '0'),
        ('A', '中'),
        ('中', 'V'),
    ];

    #[test]
    fn a_pair_kerns_by_its_first_glyphs_advance_adjustment() {
        for (left, right, units) in GLYPH_PAIRS.into_iter().chain(CLASS_PAIRS) {
            assert_eq!(kern_units(left, right), units, "{left}{right}");
        }
    }

    #[test]
    fn a_pair_the_font_does_not_list_kerns_nothing() {
        for (left, right) in UNLISTED_PAIRS {
            assert_eq!(kern_units(left, right), 0, "{left}{right}");
            assert_eq!(kern(left, right, UNITS_PER_EM), 0.0);
        }
    }

    #[test]
    fn kerning_scales_with_the_size() {
        assert_eq!(kern('A', 'V', UNITS_PER_EM), -89.0);
        assert_eq!(kern('A', 'V', UNITS_PER_EM / 2.0), -44.5);
        assert_eq!(kern('4', '4', UNITS_PER_EM / 4.0), 5.0);
    }
}
