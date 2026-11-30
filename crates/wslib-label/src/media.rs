/// What a printer says about the stock it holds.
///
/// Stock cut to a length, and a resolution that differs across and along the
/// stock, are not yet described.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
#[non_exhaustive]
pub struct Media {
    /// The dots the printer can mark across the stock.
    pub printable_dots: u16,
    /// The dots per inch, across and along the stock.
    pub dots_per_inch: u16,
    /// The stock's nominal width in millimetres as the printer reports it, `None` where it is not known; 3.5 mm tape is taken to be reported as 4, which is unconfirmed.
    pub width_mm: Option<u8>,
}

impl Media {
    /// Media with `printable_dots` across the stock at `dots_per_inch`, of no known width.
    pub const fn new(printable_dots: u16, dots_per_inch: u16) -> Self {
        Self {
            printable_dots,
            dots_per_inch,
            width_mm: None,
        }
    }

    /// The same media, known to be `width_mm` wide.
    pub const fn with_width_mm(self, width_mm: u8) -> Self {
        Self {
            width_mm: Some(width_mm),
            ..self
        }
    }

    /// Whether a raster composed for this media prints on `other`: the same printable dots and resolution, whatever the widths.
    pub fn same_dots(self, other: Self) -> bool {
        self.printable_dots == other.printable_dots && self.dots_per_inch == other.dots_per_inch
    }
}
