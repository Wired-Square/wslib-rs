use crate::Qr;

/// An ordered row of elements along the stock, with no space between them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Label {
    elements: Vec<Element>,
}

impl Label {
    /// A label with no elements.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `text` after the elements already there.
    pub fn text(mut self, text: Text) -> Self {
        self.elements.push(Element::Text(text));
        self
    }

    /// Adds `dots` blank dots along the stock after the elements already there.
    pub fn gap(mut self, dots: usize) -> Self {
        self.elements.push(Element::Gap(dots));
        self
    }

    /// Adds `qr` after the elements already there.
    pub fn qr(mut self, qr: Qr) -> Self {
        self.elements.push(Element::Qr(qr));
        self
    }

    /// The elements, from the left end of the label as it is read.
    pub fn elements(&self) -> &[Element] {
        &self.elements
    }
}

/// One part of a label.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Element {
    /// One row of text.
    Text(Text),
    /// Blank dots along the stock.
    Gap(usize),
    /// A QR code, as long along the stock as its square, quiet zone included.
    Qr(Qr),
}

/// One row of text, as long along the stock as its advances and its ink.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Text {
    /// The characters to set.
    pub content: String,
    /// How tall the text is.
    pub height: TextHeight,
    /// Where the text sits across the stock.
    pub align: Align,
}

impl Text {
    /// Text of `content` at `height`, centred across the stock.
    pub fn new(content: impl Into<String>, height: TextHeight) -> Self {
        Self {
            content: content.into(),
            height,
            align: Align::default(),
        }
    }

    /// The same text at `align`.
    pub fn aligned(mut self, align: Align) -> Self {
        self.align = align;
        self
    }
}

/// How tall text is, and so which box its [`Align`] places.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TextHeight {
    /// The largest size at which this text's own ink fits the media's printable dots.
    ///
    /// The ink is the box that is aligned. Text whose ink is so slight that
    /// filling needs a size more than four times the printable dots is refused.
    Fill,
    /// The size at which the font's capital letters are this many dots tall, whatever the text.
    ///
    /// The box that is aligned is the capital box, from the baseline up to
    /// the capital height. A text whose ink would leave the stock there, by
    /// a descender or an accent, is moved the fewest rows that keep it on,
    /// so texts with the same value and alignment share a baseline whenever
    /// none of them had to move.
    Capitals(u16),
}

/// Where a text's box sits across the stock: its ink for [`TextHeight::Fill`], its capital box for [`TextHeight::Capitals`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Align {
    /// Against across 0, the top of upright text.
    Top,
    /// Midway, with the odd dot below.
    #[default]
    Centre,
    /// Against the last dot across.
    Bottom,
}
