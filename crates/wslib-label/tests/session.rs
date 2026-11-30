use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, Waker};

use wslib_label::{
    Cut, Failure, FailureKind, Held, JobSent, Media, Phase, Printed, Printer, Raster, Session,
};

const MEDIA: Media = Media::new(52, 180);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Lost(FailureKind, JobSent);

impl fmt::Display for Lost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("lost")
    }
}

impl Error for Lost {}

impl Failure for Lost {
    fn kind(&self) -> FailureKind {
        self.0
    }

    fn job(&self) -> JobSent {
        self.1
    }
}

#[derive(Default)]
struct Stall {
    stalled: bool,
}

impl Future for Stall {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        if self.stalled {
            Poll::Ready(())
        } else {
            self.stalled = true;
            Poll::Pending
        }
    }
}

struct Turn {
    failure: Option<Lost>,
    stalls: bool,
}

#[derive(Default)]
struct Scripted {
    turns: VecDeque<Turn>,
    prints: usize,
    ejects: usize,
}

impl Scripted {
    fn then(mut self, failure: Option<Lost>) -> Self {
        let stalls = false;
        self.turns.push_back(Turn { failure, stalls });
        self
    }

    fn then_stalled(mut self) -> Self {
        let (failure, stalls) = (None, true);
        self.turns.push_back(Turn { failure, stalls });
        self
    }

    async fn next(&mut self) -> Result<(), Lost> {
        let turn = self.turns.pop_front();
        if turn.as_ref().is_some_and(|turn| turn.stalls) {
            Stall::default().await;
        }
        turn.and_then(|turn| turn.failure).map_or(Ok(()), Err)
    }
}

impl Printer for Scripted {
    type Error = Lost;

    async fn media(&mut self) -> Result<Media, Lost> {
        self.next().await?;
        Ok(MEDIA)
    }

    async fn print(
        &mut self,
        _raster: &Raster,
        cut: Cut,
        progress: &mut (dyn FnMut(Phase) + Send),
    ) -> Result<Printed, Lost> {
        self.prints += 1;
        progress(Phase::Sending);
        self.next().await?;
        progress(Phase::Done);
        Ok(cut.into())
    }

    async fn eject(&mut self, progress: &mut (dyn FnMut(Phase) + Send)) -> Result<(), Lost> {
        self.ejects += 1;
        progress(Phase::Sending);
        self.next().await?;
        progress(Phase::Done);
        Ok(())
    }
}

const GONE: FailureKind = FailureKind::Unavailable;
const NOT_SENT: Option<Lost> = Some(Lost(GONE, JobSent::No));
const MAYBE_SENT: Option<Lost> = Some(Lost(GONE, JobSent::Maybe));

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

fn dropped_after_sending<T>(future: impl Future<Output = T> + Send) {
    let mut future = pin!(future);
    let polled = future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    assert!(polled.is_pending());
}

fn raster() -> Raster {
    Raster::blank(MEDIA, 1).unwrap()
}

fn print(session: &mut Session<Scripted>, cut: Cut) -> Result<Printed, Lost> {
    finish(session.print(&raster(), cut, &mut |_| {}))
}

fn eject(session: &mut Session<Scripted>) -> Result<(), Lost> {
    finish(session.eject(&mut |_| {}))
}

fn finished(session: &mut Session<Scripted>) -> Result<bool, Lost> {
    finish(session.finish(&mut |_| {}))
}

fn holding_a_label(mut printer: Scripted) -> Session<Scripted> {
    let stalls = false;
    printer.turns.push_front(Turn {
        failure: None,
        stalls,
    });
    let mut session = Session::new(printer);
    assert_eq!(print(&mut session, Cut::Chain), Ok(Printed::Held));
    assert_eq!(session.held(), Held::Label);
    session
}

#[test]
fn a_new_session_does_not_know_what_the_printer_holds() {
    let session = Session::new(Scripted::default());
    assert_eq!(session.held(), Held::Unknown);
}

#[test]
fn a_chained_print_holds_a_label_and_a_cut_one_holds_nothing() {
    let mut session = holding_a_label(Scripted::default().then(None));
    assert_eq!(print(&mut session, Cut::Each), Ok(Printed::Cut));
    assert_eq!(session.held(), Held::Nothing);
}

#[test]
fn a_print_that_sent_no_job_leaves_what_is_held() {
    let mut session = holding_a_label(Scripted::default().then(NOT_SENT));
    assert_eq!(print(&mut session, Cut::Each), Err(Lost(GONE, JobSent::No)));
    assert_eq!(session.held(), Held::Label);

    let mut session = Session::new(Scripted::default().then(None).then(NOT_SENT));
    assert_eq!(print(&mut session, Cut::Each), Ok(Printed::Cut));
    assert_eq!(
        print(&mut session, Cut::Chain),
        Err(Lost(GONE, JobSent::No))
    );
    assert_eq!(session.held(), Held::Nothing);
}

#[test]
fn a_failed_chained_print_that_may_have_been_sent_leaves_it_unknown_and_unejected() {
    let mut session = holding_a_label(Scripted::default().then(MAYBE_SENT));
    assert_eq!(
        print(&mut session, Cut::Chain),
        Err(Lost(GONE, JobSent::Maybe))
    );
    assert_eq!(session.held(), Held::Unknown);
    assert_eq!(finished(&mut session), Ok(false));
    assert_eq!(session.held(), Held::Unknown);
    assert_eq!(session.into_printer().ejects, 0);
}

#[test]
fn an_eject_always_ejects_and_then_nothing_is_held() {
    let mut session = Session::new(Scripted::default().then(None));
    assert_eq!(eject(&mut session), Ok(()));
    assert_eq!(session.held(), Held::Nothing);
    assert_eq!(session.into_printer().ejects, 1);

    let mut session = holding_a_label(Scripted::default().then(None));
    assert_eq!(eject(&mut session), Ok(()));
    assert_eq!(session.held(), Held::Nothing);
}

#[test]
fn a_failed_eject_changes_what_is_held_as_a_failed_print_does() {
    let mut session = holding_a_label(Scripted::default().then(NOT_SENT));
    assert_eq!(eject(&mut session), Err(Lost(GONE, JobSent::No)));
    assert_eq!(session.held(), Held::Label);

    let mut session = holding_a_label(Scripted::default().then(MAYBE_SENT));
    assert_eq!(eject(&mut session), Err(Lost(GONE, JobSent::Maybe)));
    assert_eq!(session.held(), Held::Unknown);
}

#[test]
fn finishing_ejects_only_a_held_label() {
    let mut session = holding_a_label(Scripted::default().then(None));
    assert_eq!(finished(&mut session), Ok(true));
    assert_eq!(session.held(), Held::Nothing);
    assert_eq!(finished(&mut session), Ok(false));
    assert_eq!(session.into_printer().ejects, 1);

    let mut session = Session::new(Scripted::default());
    assert_eq!(finished(&mut session), Ok(false));
    assert_eq!(session.held(), Held::Unknown);
    assert_eq!(session.into_printer().ejects, 0);
}

#[test]
fn a_finish_whose_eject_fails_answers_its_error() {
    let mut session = holding_a_label(Scripted::default().then(NOT_SENT));
    assert_eq!(finished(&mut session), Err(Lost(GONE, JobSent::No)));
    assert_eq!(session.held(), Held::Label);

    let mut session = holding_a_label(Scripted::default().then(MAYBE_SENT));
    assert_eq!(finished(&mut session), Err(Lost(GONE, JobSent::Maybe)));
    assert_eq!(session.held(), Held::Unknown);
}

#[test]
fn progress_reaches_the_callers_sink() {
    let mut session = Session::new(Scripted::default().then(None));
    let mut phases = Vec::new();
    let printed = finish(session.print(&raster(), Cut::Each, &mut |phase| phases.push(phase)));
    assert_eq!(printed, Ok(Printed::Cut));
    assert_eq!(phases, [Phase::Sending, Phase::Done]);
}

#[test]
fn a_session_lends_and_returns_its_printer() {
    let mut printer = Scripted::default().then(None);
    {
        let mut session = Session::new(&mut printer);
        assert_eq!(
            finish(session.print(&raster(), Cut::Each, &mut |_| {})),
            Ok(Printed::Cut)
        );
    }
    assert_eq!(printer.prints, 1);
}

#[test]
fn asking_for_the_media_changes_nothing_held() {
    let mut session = Session::new(Scripted::default());
    assert_eq!(finish(session.media()), Ok(MEDIA));
    assert_eq!(session.held(), Held::Unknown);

    let mut session = holding_a_label(Scripted::default());
    assert_eq!(finish(session.media()), Ok(MEDIA));
    assert_eq!(session.held(), Held::Label);
    let printer = session.into_printer();
    assert_eq!((printer.prints, printer.ejects), (1, 0));
}

#[test]
fn a_print_dropped_after_its_job_went_out_leaves_it_unknown() {
    let mut session = holding_a_label(Scripted::default().then_stalled());
    dropped_after_sending(session.print(&raster(), Cut::Each, &mut |_| {}));
    assert_eq!(session.held(), Held::Unknown);

    let mut session = Session::new(Scripted::default().then(None).then_stalled());
    assert_eq!(print(&mut session, Cut::Each), Ok(Printed::Cut));
    dropped_after_sending(session.print(&raster(), Cut::Chain, &mut |_| {}));
    assert_eq!(session.held(), Held::Unknown);
}

#[test]
fn an_eject_or_a_finish_dropped_after_its_job_went_out_leaves_it_unknown() {
    let mut session = holding_a_label(Scripted::default().then_stalled());
    dropped_after_sending(session.eject(&mut |_| {}));
    assert_eq!(session.held(), Held::Unknown);

    let mut session = holding_a_label(Scripted::default().then_stalled());
    dropped_after_sending(session.finish(&mut |_| {}));
    assert_eq!(session.held(), Held::Unknown);
}

#[test]
fn an_error_a_person_must_handle_leaves_it_unknown_even_with_no_job_sent() {
    for kind in [FailureKind::NeedsAttention, FailureKind::MediaMismatch] {
        for job in [JobSent::No, JobSent::Maybe] {
            let lost = Lost(kind, job);
            let mut session = holding_a_label(Scripted::default().then(Some(lost)));
            assert_eq!(print(&mut session, Cut::Each), Err(lost));
            assert_eq!(session.held(), Held::Unknown, "{lost:?}");

            let mut session = holding_a_label(Scripted::default().then(Some(lost)));
            assert_eq!(eject(&mut session), Err(lost));
            assert_eq!(session.held(), Held::Unknown, "{lost:?}");
        }
    }
}

#[test]
fn any_other_error_keeps_what_is_held_unless_the_job_may_have_gone_out() {
    for kind in [
        FailureKind::Busy,
        FailureKind::Unavailable,
        FailureKind::Unsupported,
        FailureKind::Other,
    ] {
        for (job, held) in [(JobSent::No, Held::Label), (JobSent::Maybe, Held::Unknown)] {
            let lost = Lost(kind, job);
            let mut session = holding_a_label(Scripted::default().then(Some(lost)));
            assert_eq!(print(&mut session, Cut::Each), Err(lost));
            assert_eq!(session.held(), held, "{lost:?}");

            let mut session = holding_a_label(Scripted::default().then(Some(lost)));
            assert_eq!(eject(&mut session), Err(lost));
            assert_eq!(session.held(), held, "{lost:?}");
        }
    }
}

#[test]
fn a_media_error_a_person_must_handle_leaves_it_unknown() {
    for kind in [FailureKind::NeedsAttention, FailureKind::MediaMismatch] {
        let lost = Lost(kind, JobSent::No);
        let mut session = holding_a_label(Scripted::default().then(Some(lost)));
        assert_eq!(finish(session.media()), Err(lost));
        assert_eq!(session.held(), Held::Unknown, "{lost:?}");
    }
}

#[test]
fn a_media_query_that_answers_finds_the_printer_busy_or_is_dropped_keeps_a_label() {
    let busy = Lost(FailureKind::Busy, JobSent::No);
    let mut session = holding_a_label(Scripted::default().then(None).then(Some(busy)));
    assert_eq!(finish(session.media()), Ok(MEDIA));
    assert_eq!(session.held(), Held::Label);
    assert_eq!(finish(session.media()), Err(busy));
    assert_eq!(session.held(), Held::Label);

    let mut session = holding_a_label(Scripted::default().then_stalled());
    dropped_after_sending(session.media());
    assert_eq!(session.held(), Held::Label);
}
