//! A label as a row of text, QR codes and gaps, composed into a 1-bit raster
//! on a printer's media, and the [`Printer`] that prints it.
//!
//! [`ptouch`] is the Brother P-touch raster protocol, sans-io: its codec and
//! the conversation that prints a job. With the `transport` feature,
//! `ptouch::usb` is a [`Printer`] over USB on Linux and macOS; macOS is
//! untested.

mod compose;
mod font;
mod label;
mod media;
mod printer;
pub mod ptouch;
mod qr;
mod raster;
mod session;

pub use compose::{ComposeError, compose};
pub use label::{Align, Element, Label, Text, TextHeight};
pub use media::Media;
pub use printer::{Cut, Failure, FailureKind, JobSent, Phase, Printed, Printer};
pub use qr::{ErrorCorrection, Qr};
pub use raster::{OutOfBounds, Raster, RasterTooLong};
pub use session::{Held, Session};
