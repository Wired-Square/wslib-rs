use std::error::Error;
use std::fmt;

use crate::Media;

const BITS_PER_BYTE: usize = u8::BITS as usize;
const FIRST_BIT: u8 = 1 << (u8::BITS - 1);
const MEBIBYTE: usize = 1 << 20;
const MAX_MEBIBYTES: usize = 16;

/// A 1-bit image as tall as its media's printable dots and any number of dots long.
///
/// Access is checked: a position outside the raster reads as `None` and
/// refuses a write, a raster that cannot be held is refused, and nothing here
/// panics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raster {
    media: Media,
    length: usize,
    dots: Vec<u8>,
}

/// A position outside a raster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfBounds {
    /// The position asked for along the stock.
    pub along: usize,
    /// The position asked for across the stock.
    pub across: u16,
    /// The raster's length along the stock.
    pub length: usize,
    /// The raster's height across the stock.
    pub height: u16,
}

impl fmt::Display for OutOfBounds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "dot ({}, {}) is outside a raster {} long and {} high",
            self.along, self.across, self.length, self.height
        )
    }
}

impl Error for OutOfBounds {}

/// A raster with more dots than [`Raster::MAX_BYTES`] holds, or than memory holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RasterTooLong {
    /// The length asked for along the stock.
    pub length: usize,
    /// The raster's height across the stock.
    pub height: u16,
}

impl fmt::Display for RasterTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a raster {} long and {} high cannot be held",
            self.length, self.height
        )
    }
}

impl Error for RasterTooLong {}

impl Raster {
    /// The most bytes a raster's dots may take, each position along the stock a whole number of bytes.
    pub const MAX_BYTES: usize = MAX_MEBIBYTES * MEBIBYTE;

    /// A raster for `media` with every dot clear, `length` dots along the stock, refused before anything is reserved where its dots take more than [`MAX_BYTES`](Self::MAX_BYTES).
    pub fn blank(media: Media, length: usize) -> Result<Self, RasterTooLong> {
        let refused = RasterTooLong {
            length,
            height: media.printable_dots,
        };
        let bytes = length.checked_mul(column_bytes(media)).ok_or(refused)?;
        if bytes > Self::MAX_BYTES {
            return Err(refused);
        }
        let mut dots = Vec::new();
        dots.try_reserve_exact(bytes).map_err(|_| refused)?;
        dots.resize(bytes, 0);
        Ok(Self {
            media,
            length,
            dots,
        })
    }

    pub(crate) fn longest(media: Media) -> usize {
        Self::MAX_BYTES / column_bytes(media).max(1)
    }

    /// The media this raster was made for.
    pub fn media(&self) -> Media {
        self.media
    }

    /// The number of dots along the stock.
    pub fn length(&self) -> usize {
        self.length
    }

    /// The number of dots across the stock, its media's printable dots.
    pub fn height(&self) -> u16 {
        self.media.printable_dots
    }

    /// Whether the raster has no dots at all.
    pub fn is_empty(&self) -> bool {
        self.length == 0 || self.height() == 0
    }

    /// The dot at `along`, `across`, or `None` outside the raster.
    pub fn get(&self, along: usize, across: u16) -> Option<bool> {
        let (index, mask) = self.locate(along, across)?;
        Some(self.dots.get(index)? & mask != 0)
    }

    /// Sets or clears the dot at `along`, `across`.
    pub fn set(&mut self, along: usize, across: u16, dot: bool) -> Result<(), OutOfBounds> {
        let outside = OutOfBounds {
            along,
            across,
            length: self.length,
            height: self.height(),
        };
        let (index, mask) = self.locate(along, across).ok_or(outside)?;
        let byte = self.dots.get_mut(index).ok_or(outside)?;
        if dot {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
        Ok(())
    }

    /// The dots across the stock at `along`, from across 0, or `None` past the raster's length.
    pub fn column(&self, along: usize) -> Option<impl Iterator<Item = bool> + '_> {
        (along < self.length)
            .then(|| (0..self.height()).filter_map(move |across| self.get(along, across)))
    }

    fn locate(&self, along: usize, across: u16) -> Option<(usize, u8)> {
        if along >= self.length || across >= self.height() {
            return None;
        }
        let across = usize::from(across);
        let index = along
            .checked_mul(column_bytes(self.media))?
            .checked_add(across / BITS_PER_BYTE)?;
        Some((index, FIRST_BIT >> (across % BITS_PER_BYTE)))
    }
}

fn column_bytes(media: Media) -> usize {
    usize::from(media.printable_dots).div_ceil(BITS_PER_BYTE)
}
