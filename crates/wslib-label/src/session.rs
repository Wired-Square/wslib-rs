use crate::{Cut, Failure, FailureKind, JobSent, Media, Phase, Printed, Printer, Raster};

/// What a [`Session`] knows the printer holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
#[non_exhaustive]
pub enum Held {
    /// No label waits inside the printer.
    Nothing,
    /// A chained label waits inside the printer for the next print or an eject.
    Label,
    /// A label may or may not wait: nothing has been printed yet, a job may have failed after it was sent, a person may have handled the printer or its stock, or a print or an eject was dropped after it started.
    Unknown,
}

/// A printer and what it holds, kept across a run of chained labels.
///
/// It names no runtime, never sleeps and retries nothing, and its futures are
/// `Send` when the printer is. A new session's state is [`Held::Unknown`],
/// since a label chained before it cannot be seen, and a print or an eject
/// whose future is dropped after it has started, and before it completes,
/// leaves it [`Held::Unknown`] too.
#[derive(Debug)]
pub struct Session<P: Printer> {
    printer: P,
    held: Held,
}

impl<P: Printer> Session<P> {
    /// A session on `printer`, not knowing what it holds.
    pub fn new(printer: P) -> Self {
        Self {
            printer,
            held: Held::Unknown,
        }
    }

    /// What the printer holds, as far as the session knows.
    pub fn held(&self) -> Held {
        self.held
    }

    /// The media the printer holds now, as [`Printer::media`] gives it.
    ///
    /// An answer, or a query dropped after it has started, leaves
    /// [`held`](Self::held) as it was; an error changes it as an error from
    /// [`print`](Self::print) does.
    pub async fn media(&mut self) -> Result<Media, P::Error> {
        let media = self.printer.media().await;
        if let Err(error) = &media {
            self.held = after(self.held, error);
        }
        media
    }

    /// The printer, ending the session.
    pub fn into_printer(self) -> P {
        self.printer
    }

    /// Prints `raster` as [`Printer::print`] does, and keeps what the printer then holds.
    ///
    /// An error whose job may have been sent, or whose kind is
    /// [`FailureKind::NeedsAttention`] or [`FailureKind::MediaMismatch`],
    /// since a person may change the stock and a held label with it, leaves
    /// [`held`](Self::held) [`Held::Unknown`]; any other error leaves it as
    /// it was.
    pub async fn print(
        &mut self,
        raster: &Raster,
        cut: Cut,
        progress: &mut (dyn FnMut(Phase) + Send),
    ) -> Result<Printed, P::Error> {
        let before = self.held;
        self.held = Held::Unknown;
        let printed = self.printer.print(raster, cut, progress).await;
        self.held = match &printed {
            Ok(Printed::Held) => Held::Label,
            Ok(Printed::Cut) => Held::Nothing,
            Err(error) => after(before, error),
        };
        printed
    }

    /// Ejects whatever the printer holds, waiting or not, and keeps what it then holds as [`print`](Self::print) does.
    pub async fn eject(
        &mut self,
        progress: &mut (dyn FnMut(Phase) + Send),
    ) -> Result<(), P::Error> {
        let before = self.held;
        self.held = Held::Unknown;
        let ejected = self.printer.eject(progress).await;
        self.held = match &ejected {
            Ok(()) => Held::Nothing,
            Err(error) => after(before, error),
        };
        ejected
    }

    /// Ejects only a label known to wait, and says whether it did.
    ///
    /// An eject with nothing waiting wastes stock, so a printer whose state
    /// is [`Held::Unknown`] is left for the caller to [`eject`](Self::eject)
    /// or not.
    pub async fn finish(
        &mut self,
        progress: &mut (dyn FnMut(Phase) + Send),
    ) -> Result<bool, P::Error> {
        if self.held != Held::Label {
            return Ok(false);
        }
        self.eject(progress).await.map(|()| true)
    }
}

fn after(before: Held, error: &impl Failure) -> Held {
    match (error.kind(), error.job()) {
        (FailureKind::NeedsAttention | FailureKind::MediaMismatch, _) | (_, JobSent::Maybe) => {
            Held::Unknown
        }
        (_, JobSent::No) => before,
    }
}
