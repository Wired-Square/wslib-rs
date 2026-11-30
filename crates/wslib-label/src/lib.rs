//! A label as a row of text, QR codes and gaps, composed into a 1-bit raster
//! on a printer's media.

mod compose;
mod font;
mod label;
mod media;
mod qr;
mod raster;

pub use compose::{ComposeError, compose};
pub use label::{Align, Element, Label, Text, TextHeight};
pub use media::Media;
pub use qr::{ErrorCorrection, Qr};
pub use raster::{OutOfBounds, Raster, RasterTooLong};
