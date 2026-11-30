use std::error::Error;
use std::future::Future;

use crate::{Media, Raster};

/// What becomes of a label once it is printed.
///
/// What each choice costs in stock is the printer's own, and its
/// implementation documents it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
#[non_exhaustive]
pub enum Cut {
    /// The label is delivered.
    Each,
    /// The label may stay inside the printer until the next print or a [`Printer::eject`].
    Chain,
}

/// How far a print has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
#[non_exhaustive]
pub enum Phase {
    /// The job is going to the printer.
    Sending,
    /// The printer is printing.
    Printing,
    /// The printer has finished.
    Done,
}

/// Where a printed label is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
#[non_exhaustive]
pub enum Printed {
    /// The label was delivered.
    Cut,
    /// The label is still inside the printer, until the next print or a [`Printer::eject`].
    Held,
}

impl From<Cut> for Printed {
    fn from(cut: Cut) -> Self {
        match cut {
            Cut::Each => Self::Cut,
            Cut::Chain => Self::Held,
        }
    }
}

/// Why a printer failed, as far as code that knows no implementation can act on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
#[non_exhaustive]
pub enum FailureKind {
    /// The printer is not available: absent, asleep, unplugged or turned off; a retry is safe only where [`Failure::job`] is [`JobSent::No`].
    Unavailable,
    /// The printer's stock differs from the raster's; compose again for [`Printer::media`].
    MediaMismatch,
    /// A person must act at the printer: load stock, clear a fault, or change its mode.
    NeedsAttention,
    /// The printer is busy with an earlier job or is held by another user of it; try again.
    Busy,
    /// The printer cannot do what was asked, such as chain.
    Unsupported,
    /// Anything else.
    Other,
}

/// Whether any of a failed operation's job may have reached the printer.
///
/// A job is a print or an eject. A retry after [`Maybe`](Self::Maybe) can
/// print a label twice, or feed blank stock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
#[non_exhaustive]
pub enum JobSent {
    /// No byte of the job was handed to the printer.
    No,
    /// Some or all of the job may have been handed to the printer.
    Maybe,
}

/// An error a generic consumer can act on without knowing the printer.
pub trait Failure: Error {
    /// What kind of failure this is; the error itself says the rest.
    fn kind(&self) -> FailureKind;

    /// Whether any of the job may have reached the printer before it failed.
    fn job(&self) -> JobSent;
}

/// A label printer.
///
/// Progress goes to a sink the caller supplies and may ignore; a consumer
/// that wants a stream sends each [`Phase`] into a channel of its own from
/// the sink.
pub trait Printer {
    /// Why the printer could not do what was asked.
    type Error: Failure + Send + Sync + 'static;

    /// The media the printer holds now.
    fn media(&mut self) -> impl Future<Output = Result<Media, Self::Error>> + Send;

    /// Prints `raster` and says where the label is.
    ///
    /// A raster composed for media of other printable dots or resolution
    /// than the printer holds now is refused before anything is sent, and a
    /// printer that cannot do `cut` refuses with its own error.
    fn print(
        &mut self,
        raster: &Raster,
        cut: Cut,
        progress: &mut (dyn FnMut(Phase) + Send),
    ) -> impl Future<Output = Result<Printed, Self::Error>> + Send;

    /// Delivers whatever label the printer holds.
    fn eject(
        &mut self,
        progress: &mut (dyn FnMut(Phase) + Send),
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

impl<P: Printer + ?Sized> Printer for &mut P {
    type Error = P::Error;

    fn media(&mut self) -> impl Future<Output = Result<Media, Self::Error>> + Send {
        (**self).media()
    }

    fn print(
        &mut self,
        raster: &Raster,
        cut: Cut,
        progress: &mut (dyn FnMut(Phase) + Send),
    ) -> impl Future<Output = Result<Printed, Self::Error>> + Send {
        (**self).print(raster, cut, progress)
    }

    fn eject(
        &mut self,
        progress: &mut (dyn FnMut(Phase) + Send),
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        (**self).eject(progress)
    }
}
