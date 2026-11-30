use std::error::Error;
use std::fmt;

use qrcode::types::QrError;

use crate::font;
use crate::qr::Symbol;
use crate::{Align, Element, Label, Media, Raster, Text, TextHeight};

const FILL_PRECISION: f32 = 1.0 / 64.0;
const FILL_MAX_SIZE_PER_DOT: f32 = 4.0;
const FILL_DOUBLINGS: u32 = 4;
const FILL_BISECTIONS: u32 = f32::MANTISSA_DIGITS;
const OUTLINE_SLACK: f32 = 2.0;
const ONE_DOT: f32 = 1.0;
const EXACT_DOTS: f64 = (1_u64 << f64::MANTISSA_DIGITS) as f64;

/// Why a label could not be composed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ComposeError {
    /// The label has no element, or its elements have no length.
    Empty,
    /// The media has no printable dots.
    NoPrintableDots,
    /// A character cannot be drawn in a row: the font has no glyph for it, or it is a control character, a line break, a soft hyphen or a combining mark.
    Undrawable {
        /// The character that cannot be drawn.
        character: char,
    },
    /// Text was asked for with capitals no dots tall.
    NoHeight,
    /// Text that draws nothing, at any size or at the largest size that fits the stock, was asked to fill it.
    NoInk,
    /// Text asked to fill the stock has ink so slight that filling needs a size more than four times the printable dots.
    FillTooLarge,
    /// The text's ink is taller than the media's printable dots.
    TextTooTall {
        /// The dots the ink needs across the stock, or its outline's height where a `Capitals` text is too tall to be drawn at all.
        needed_dots: u32,
        /// The media's printable dots.
        printable_dots: u16,
    },
    /// The label, one row of its text, or one of its glyphs, is larger than a raster can be.
    TooLong,
    /// A code was asked for with no data.
    CodeEmpty,
    /// A code was asked for with modules no dots wide.
    CodeNoModuleSize,
    /// The data is longer than any version of the code holds at its error correction.
    CodeDataTooLong,
    /// The data could not be encoded, for a reason other than its length.
    CodeNotEncoded(QrError),
    /// The code and its quiet zone do not fit the printable dots at its smallest module.
    CodeTooSmall {
        /// The dots the code needs across the stock at its smallest module.
        needed_dots: u32,
        /// The media's printable dots.
        printable_dots: u16,
    },
}

impl fmt::Display for ComposeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the label has no length"),
            Self::NoPrintableDots => f.write_str("the media has no printable dots"),
            Self::Undrawable { character } => {
                write!(f, "the character {character:?} cannot be drawn")
            }
            Self::NoHeight => f.write_str("text needs capitals at least one dot tall"),
            Self::NoInk => f.write_str("text that draws nothing cannot fill the stock"),
            Self::FillTooLarge => {
                f.write_str("the text's ink is too slight to fill the stock at any size allowed")
            }
            Self::TextTooTall {
                needed_dots,
                printable_dots,
            } => write!(
                f,
                "the text needs {needed_dots} dots across the stock and {printable_dots} are printable"
            ),
            Self::TooLong => f.write_str("the label is larger than a raster can be"),
            Self::CodeEmpty => f.write_str("a code needs data to encode"),
            Self::CodeNoModuleSize => f.write_str("a code needs modules at least one dot wide"),
            Self::CodeDataTooLong => {
                f.write_str("the data is longer than a code holds at its error correction")
            }
            Self::CodeNotEncoded(_) => f.write_str("the data could not be encoded as a code"),
            Self::CodeTooSmall {
                needed_dots,
                printable_dots,
            } => write!(
                f,
                "the code needs {needed_dots} dots across the stock at its smallest module and {printable_dots} are printable"
            ),
        }
    }
}

impl Error for ComposeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CodeNotEncoded(source) => Some(source),
            _ => None,
        }
    }
}

/// Lays `label` out from the left end of the stock, as a raster exactly as long as its elements.
///
/// Text is set in Atkinson Hyperlegible Bold, each dot marked where a glyph
/// covers half of it or more. A QR code is drawn with the largest whole
/// number of dots to a module at which it fits. Nothing is substituted,
/// shrunk or clipped: a label that cannot be drawn as described is refused.
pub fn compose(label: &Label, media: Media) -> Result<Raster, ComposeError> {
    if media.printable_dots == 0 {
        return Err(ComposeError::NoPrintableDots);
    }
    let mut length = 0_usize;
    let mut placed = Vec::new();
    for element in label.elements() {
        let part = Part::fit(element, media)?;
        let start = length;
        length = length
            .checked_add(part.extent())
            .ok_or(ComposeError::TooLong)?;
        placed.push((start, part));
    }
    if length == 0 {
        return Err(ComposeError::Empty);
    }
    let mut raster = Raster::blank(media, length).map_err(|_| ComposeError::TooLong)?;
    for (start, part) in &placed {
        part.draw(&mut raster, *start);
    }
    Ok(raster)
}

enum Part {
    Blank(usize),
    Text(Run),
    Code(Symbol),
}

impl Part {
    fn fit(element: &Element, media: Media) -> Result<Self, ComposeError> {
        Ok(match element {
            Element::Gap(dots) => Self::Blank(*dots),
            Element::Text(text) => Self::Text(Run::fit(text, media)?),
            Element::Qr(qr) => Self::Code(Symbol::fit(qr, media.printable_dots)?),
        })
    }

    fn extent(&self) -> usize {
        match self {
            Self::Blank(dots) => *dots,
            Self::Text(run) => run.extent(),
            Self::Code(symbol) => symbol.extent(),
        }
    }

    fn draw(&self, raster: &mut Raster, start: usize) {
        match self {
            Self::Blank(_) => {}
            Self::Text(run) => run.draw(raster, start),
            Self::Code(symbol) => symbol.draw(raster, start),
        }
    }
}

struct Run {
    dots: Vec<(i64, i64)>,
    advance: i64,
    shift: i64,
}

impl Run {
    fn fit(text: &Text, media: Media) -> Result<Self, ComposeError> {
        if let Some(character) = text.content.chars().find(|c| !font::draws(*c)) {
            return Err(ComposeError::Undrawable { character });
        }
        let printable = media.printable_dots;
        let longest = longest_run(media);
        let size = match text.height {
            TextHeight::Capitals(0) => return Err(ComposeError::NoHeight),
            TextHeight::Capitals(dots) => drawable_capitals(&text.content, dots, printable)?,
            TextHeight::Fill => fill(&text.content, printable)?,
        };
        let mut run = Self::set(&text.content, size, longest)?;
        let ink = run.rows();
        let (top, bottom) = match text.height {
            TextHeight::Capitals(dots) => (-i64::from(dots), 0),
            TextHeight::Fill => ink.map_or((0, 0), |(first, last)| (first, last + 1)),
        };
        let spare = i64::from(printable) - (bottom - top);
        let offset = match text.align {
            Align::Top => 0,
            Align::Centre => spare.div_euclid(2),
            Align::Bottom => spare,
        };
        run.shift = offset - top;
        let needed_dots = run.height();
        if needed_dots > u32::from(printable) {
            return Err(ComposeError::TextTooTall {
                needed_dots,
                printable_dots: printable,
            });
        }
        if let Some((first, last)) = ink {
            let above = (-(first + run.shift)).max(0);
            let below = (last + run.shift + 1 - i64::from(printable)).max(0);
            run.shift += above - below;
        }
        Ok(run)
    }

    fn set(content: &str, size: f32, longest: f64) -> Result<Self, ComposeError> {
        let mut dots = Vec::new();
        let mut pen = 0.0_f64;
        let mut previous = None;
        for character in content.chars() {
            if let Some(previous) = previous {
                pen = advanced(pen, font::kern(previous, character, size), longest)?;
            }
            let glyph = font::glyph(character, size).ok_or(ComposeError::TooLong)?;
            let origin = pen.round() as i64;
            dots.extend(glyph.dots().map(|(along, down)| (origin + along, down)));
            pen = advanced(pen, glyph.advance, longest)?;
            previous = Some(character);
        }
        Ok(Self {
            dots,
            advance: pen.round() as i64,
            shift: 0,
        })
    }

    fn rows(&self) -> Option<(i64, i64)> {
        let top = self.dots.iter().map(|(_, down)| *down).min()?;
        let bottom = self.dots.iter().map(|(_, down)| *down).max()?;
        Some((top, bottom))
    }

    fn height(&self) -> u32 {
        self.rows()
            .map_or(0, |(top, bottom)| (bottom - top + 1) as u32)
    }

    fn left(&self) -> i64 {
        let ink = self.dots.iter().map(|(along, _)| *along).min();
        ink.map_or(0, |ink| ink.min(0))
    }

    fn right(&self) -> i64 {
        let ink = self.dots.iter().map(|(along, _)| *along + 1).max();
        ink.map_or(self.advance, |ink| ink.max(self.advance))
            .max(self.left())
    }

    fn extent(&self) -> usize {
        (self.right() - self.left()) as usize
    }

    fn draw(&self, raster: &mut Raster, start: usize) {
        let left = self.left();
        for (along, down) in &self.dots {
            let along = start + (along - left) as usize;
            let across = (down + self.shift) as u16;
            raster
                .set(along, across, true)
                .expect("a run's ink lies inside its extent and the printable dots");
        }
    }
}

fn longest_run(media: Media) -> f64 {
    (Raster::longest(media) as f64).min(EXACT_DOTS)
}

fn advanced(pen: f64, by: f32, longest: f64) -> Result<f64, ComposeError> {
    let pen = pen + f64::from(by);
    if pen.abs() < longest {
        Ok(pen)
    } else {
        Err(ComposeError::TooLong)
    }
}

fn drawable_capitals(content: &str, dots: u16, printable: u16) -> Result<f32, ComposeError> {
    let size = font::capitals_size(dots);
    let outline = font::outline_height(content, size).unwrap_or_default();
    if outline > f32::from(printable) + OUTLINE_SLACK {
        return Err(ComposeError::TextTooTall {
            needed_dots: outline.round() as u32,
            printable_dots: printable,
        });
    }
    Ok(size)
}

fn ink_height(content: &str, size: f32) -> Option<u32> {
    let mut rows: Option<(i64, i64)> = None;
    for character in content.chars() {
        for (_, down) in font::glyph(character, size)?.dots() {
            let (first, last) = rows.unwrap_or((down, down));
            rows = Some((first.min(down), last.max(down)));
        }
    }
    Some(rows.map_or(0, |(first, last)| (last - first + 1) as u32))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Probe {
    Fits,
    TooTall,
    TooLarge,
}

fn probe(content: &str, size: f32, printable: u16) -> Probe {
    match ink_height(content, size) {
        Some(height) if height <= u32::from(printable) => Probe::Fits,
        Some(_) => Probe::TooTall,
        None => Probe::TooLarge,
    }
}

fn fill(content: &str, printable: u16) -> Result<f32, ComposeError> {
    let size = largest_fitting(content, printable)?;
    match ink_height(content, size) {
        Some(0) => Err(ComposeError::NoInk),
        _ => Ok(size),
    }
}

fn largest_fitting(content: &str, printable: u16) -> Result<f32, ComposeError> {
    let per_dot = font::outline_height(content, ONE_DOT).ok_or(ComposeError::NoInk)?;
    let largest = f32::from(printable) * FILL_MAX_SIZE_PER_DOT;
    let mut over = f32::from(printable) / per_dot;
    if over > largest {
        return Err(ComposeError::FillTooLarge);
    }
    let mut under = 0.0;
    let mut stopped = probe(content, over, printable);
    if stopped == Probe::TooLarge {
        return Err(ComposeError::TooLong);
    }
    for _ in 0..FILL_DOUBLINGS {
        if stopped != Probe::Fits || over >= largest {
            break;
        }
        under = over;
        over = (over * 2.0).min(largest);
        stopped = probe(content, over, printable);
    }
    if stopped == Probe::Fits {
        return Ok(over);
    }
    for _ in 0..FILL_BISECTIONS {
        if over - under <= FILL_PRECISION {
            break;
        }
        let middle = (under + over) / 2.0;
        match probe(content, middle, printable) {
            Probe::Fits => under = middle,
            refused => (over, stopped) = (middle, refused),
        }
    }
    match stopped {
        Probe::TooLarge => Err(ComposeError::TooLong),
        Probe::Fits | Probe::TooTall => Ok(under),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAST_SINGLE_PRECISION: f64 = (1_u64 << f32::MANTISSA_DIGITS) as f64;
    const SMALL_ADVANCE: f32 = 0.25;
    const NINE_MM: Media = Media::new(52, 180);

    #[test]
    fn a_small_advance_still_moves_a_pen_far_along() {
        assert_eq!(
            advanced(PAST_SINGLE_PRECISION, SMALL_ADVANCE, EXACT_DOTS),
            Ok(PAST_SINGLE_PRECISION + f64::from(SMALL_ADVANCE))
        );
    }

    #[test]
    fn a_pen_past_what_a_run_can_be_is_too_long() {
        assert_eq!(
            advanced(EXACT_DOTS, ONE_DOT, EXACT_DOTS),
            Err(ComposeError::TooLong)
        );
        assert_eq!(
            advanced(-EXACT_DOTS, -ONE_DOT, EXACT_DOTS),
            Err(ComposeError::TooLong)
        );
        for by in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert_eq!(advanced(0.0, by, EXACT_DOTS), Err(ComposeError::TooLong));
        }
    }

    #[test]
    fn a_run_is_no_longer_than_a_raster_or_than_whole_dots_are_exact() {
        let longest = longest_run(NINE_MM);
        assert!(longest <= EXACT_DOTS);
        assert!(longest <= Raster::longest(NINE_MM) as f64);
        assert!(Raster::blank(NINE_MM, Raster::longest(NINE_MM) + 1).is_err());
        let short = longest - f64::from(ONE_DOT);
        assert_eq!(
            advanced(short, ONE_DOT, longest),
            Err(ComposeError::TooLong)
        );
        assert_eq!(advanced(short, -ONE_DOT, longest), Ok(short - 1.0));
    }
}
