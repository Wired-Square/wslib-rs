use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use wslib_label::{Cut, Failure, FailureKind, JobSent, Media, Phase, Printed, Printer, Raster};

const MEDIA: Media = Media::new(52, 180);
const OTHER_MEDIA: Media = Media::new(76, 180);

#[derive(Debug, PartialEq, Eq)]
enum Refused {
    MediaChanged,
    CannotChain,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("refused")
    }
}

impl Error for Refused {}

impl Failure for Refused {
    fn kind(&self) -> FailureKind {
        match self {
            Self::MediaChanged => FailureKind::MediaMismatch,
            Self::CannotChain => FailureKind::Unsupported,
        }
    }

    fn job(&self) -> JobSent {
        JobSent::No
    }
}

struct Bench {
    chains: bool,
    held: bool,
    delivered: usize,
}

impl Printer for Bench {
    type Error = Refused;

    async fn media(&mut self) -> Result<Media, Refused> {
        Ok(MEDIA)
    }

    async fn print(
        &mut self,
        raster: &Raster,
        cut: Cut,
        progress: &mut (dyn FnMut(Phase) + Send),
    ) -> Result<Printed, Refused> {
        if !raster.media().same_dots(MEDIA) {
            return Err(Refused::MediaChanged);
        }
        if cut == Cut::Chain && !self.chains {
            return Err(Refused::CannotChain);
        }
        for phase in [Phase::Sending, Phase::Printing, Phase::Done] {
            progress(phase);
        }
        self.delivered += usize::from(self.held);
        self.held = cut == Cut::Chain;
        self.delivered += usize::from(!self.held);
        Ok(cut.into())
    }

    async fn eject(&mut self, progress: &mut (dyn FnMut(Phase) + Send)) -> Result<(), Refused> {
        progress(Phase::Done);
        self.delivered += usize::from(self.held);
        self.held = false;
        Ok(())
    }
}

fn bench(chains: bool) -> Bench {
    Bench {
        chains,
        held: false,
        delivered: 0,
    }
}

fn finish<T>(future: impl Future<Output = T> + Send) -> T {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a printer with no transport never waits"),
    }
}

async fn run<P: Printer>(printer: &mut P, cuts: &[Cut]) -> Result<Vec<Printed>, P::Error> {
    let media = printer.media().await?;
    let raster = Raster::blank(media, 1).unwrap();
    let mut printed = Vec::new();
    for cut in cuts {
        printed.push(printer.print(&raster, *cut, &mut |_| {}).await?);
    }
    Ok(printed)
}

async fn kind_of_failure<P: Printer>(printer: &mut P, raster: &Raster, cut: Cut) -> FailureKind {
    match printer.print(raster, cut, &mut |_| {}).await {
        Ok(_) => panic!("the print was not refused"),
        Err(error) => error.kind(),
    }
}

#[test]
fn code_that_knows_no_printer_learns_the_kind_of_failure() {
    let mut printer = bench(false);
    let composed = Raster::blank(MEDIA, 1).unwrap();
    let other = Raster::blank(OTHER_MEDIA, 1).unwrap();
    assert_eq!(
        finish(kind_of_failure(&mut printer, &composed, Cut::Chain)),
        FailureKind::Unsupported
    );
    assert_eq!(
        finish(kind_of_failure(&mut printer, &other, Cut::Each)),
        FailureKind::MediaMismatch
    );
}

#[test]
fn a_cut_becomes_where_the_label_is() {
    assert_eq!(Printed::from(Cut::Each), Printed::Cut);
    assert_eq!(Printed::from(Cut::Chain), Printed::Held);
}

#[test]
fn a_run_chained_then_cut_delivers_every_label() {
    let mut printer = bench(true);
    let printed = finish(run(&mut printer, &[Cut::Chain, Cut::Chain, Cut::Each]));
    assert_eq!(
        printed,
        Ok(vec![Printed::Held, Printed::Held, Printed::Cut])
    );
    assert_eq!(printer.delivered, 3);
}

#[test]
fn a_held_label_leaves_on_an_eject() {
    let mut printer = bench(true);
    assert_eq!(
        finish(run(&mut printer, &[Cut::Chain])),
        Ok(vec![Printed::Held])
    );
    assert_eq!(printer.delivered, 0);
    let mut phases = Vec::new();
    assert_eq!(
        finish(printer.eject(&mut |phase| phases.push(phase))),
        Ok(())
    );
    assert_eq!(printer.delivered, 1);
    assert_eq!(phases, [Phase::Done]);
}

#[test]
fn progress_reaches_the_callers_sink_in_order() {
    let mut printer = bench(false);
    let mut phases = Vec::new();
    let printed = finish(printer.print(
        &Raster::blank(MEDIA, 1).unwrap(),
        Cut::Each,
        &mut |phase| phases.push(phase),
    ));
    assert_eq!(printed, Ok(Printed::Cut));
    assert_eq!(phases, [Phase::Sending, Phase::Printing, Phase::Done]);
}

#[test]
fn a_printer_that_cannot_chain_refuses_with_its_own_error() {
    let mut printer = bench(false);
    assert_eq!(
        finish(run(&mut printer, &[Cut::Chain])),
        Err(Refused::CannotChain)
    );
}

#[test]
fn a_raster_for_other_media_is_refused() {
    let mut printer = bench(true);
    let printed = finish(printer.print(
        &Raster::blank(OTHER_MEDIA, 1).unwrap(),
        Cut::Each,
        &mut |_| {},
    ));
    assert_eq!(printed, Err(Refused::MediaChanged));
    assert_eq!(printer.delivered, 0);
}

async fn print_then_eject<P: Printer>(mut printer: P) -> Result<Vec<Printed>, P::Error> {
    let printed = run(&mut printer, &[Cut::Chain]).await?;
    printer.eject(&mut |_| {}).await?;
    Ok(printed)
}

#[test]
fn a_printer_lent_mutably_is_a_printer() {
    let mut printer = bench(true);
    assert_eq!(
        finish(print_then_eject(&mut printer)),
        Ok(vec![Printed::Held])
    );
    assert_eq!(printer.delivered, 1);
    assert!(!printer.held);
}

#[test]
fn media_of_the_same_dots_and_resolution_takes_the_same_raster_whatever_its_width() {
    assert!(MEDIA.same_dots(MEDIA.with_width_mm(9)));
    assert!(MEDIA.with_width_mm(12).same_dots(MEDIA.with_width_mm(9)));
    assert!(!MEDIA.same_dots(OTHER_MEDIA));
    assert!(!MEDIA.same_dots(Media::new(MEDIA.printable_dots, 360)));

    let mut printer = bench(false);
    let raster = Raster::blank(MEDIA.with_width_mm(9), 1).unwrap();
    assert_eq!(
        finish(printer.print(&raster, Cut::Each, &mut |_| {})),
        Ok(Printed::Cut)
    );
}
