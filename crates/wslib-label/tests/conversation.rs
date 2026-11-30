use std::collections::VecDeque;
use std::time::Duration;

use wslib_label::ptouch::{
    self, COOLING_LIMIT, Conversation, ConversationError, DEFAULT_MARGIN_DOTS, Fault,
    JOB_FIXED_LIMIT, JOB_PER_DOT_LIMIT, JobError, JobOptions, PT_P700, READY_LIMIT, STATUS_LENGTH,
    STATUS_REPLY_LIMIT, Status, Step, UNREAD_LIMIT, eject, status_request, tape_media,
};
use wslib_label::{Cut, Failure, FailureKind, JobSent, Media, Phase, Raster};

const EJECT_CAPTURE: &[u8] = include_bytes!("data/pt-p700-eject.bin");
const REPLY: &str = "8020423067300000000009010000000000000000000000000105000000000000";
const CAPTURE_LENGTH: usize = 194;
const LONG_LENGTH: usize = 4096;
const WIDE_MARGIN_DOTS: u16 = 1000;
const MARGINS: u32 = 2;
const NINE_MM: Media = Media::new(52, 180);
const TWELVE_MM: Media = Media::new(76, 180);

const ERROR_1: usize = 8;
const ERROR_2: usize = 9;
const MEDIA_WIDTH: usize = 10;
const MEDIA_TYPE: usize = 11;
const STATUS_TYPE: usize = 18;
const PHASE_TYPE: usize = 19;
const NOTIFICATION: usize = 22;

const PRINTING_COMPLETED: u8 = 0x01;
const ERROR_OCCURRED: u8 = 0x02;
const TURNED_OFF: u8 = 0x04;
const NOTIFIED: u8 = 0x05;
const PHASE_CHANGE: u8 = 0x06;
const PHASE_PRINTING: u8 = 0x01;
const COOLING_STARTED: u8 = 0x03;
const COOLING_FINISHED: u8 = 0x04;
const NO_MEDIA: u8 = 1 << 0;
const INCOMPATIBLE: u8 = 0xff;
const COVER_OPEN: u8 = 1 << 4;
const CUTTER_JAM: u8 = 1 << 2;

const REPLIED: Duration = Duration::from_millis(3);
const PRINTING: Duration = Duration::from_millis(21);
const CUT_COMPLETED: Duration = Duration::from_millis(7190);
const CHAIN_COMPLETED: Duration = Duration::from_millis(4400);
const EJECT_COMPLETED: Duration = Duration::from_millis(6700);

fn record(changes: &[(usize, u8)]) -> Vec<u8> {
    let mut record: Vec<u8> = REPLY
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    for (index, value) in changes {
        record[*index] = *value;
    }
    record
}

fn reply() -> Vec<u8> {
    record(&[])
}

fn printing() -> Vec<u8> {
    record(&[(STATUS_TYPE, PHASE_CHANGE), (PHASE_TYPE, PHASE_PRINTING)])
}

fn completed() -> Vec<u8> {
    record(&[(STATUS_TYPE, PRINTING_COMPLETED)])
}

fn ready() -> Vec<u8> {
    record(&[(STATUS_TYPE, PHASE_CHANGE)])
}

fn status(record: &[u8]) -> Status {
    Status::parse(<&[u8; STATUS_LENGTH]>::try_from(record).unwrap()).unwrap()
}

fn measured(completed_at: Duration) -> Vec<(Duration, Vec<u8>)> {
    vec![
        (REPLIED, reply()),
        (PRINTING, reply()),
        (PRINTING, printing()),
        (completed_at, completed()),
        (completed_at, ready()),
    ]
}

fn raster() -> Raster {
    Raster::blank(NINE_MM, CAPTURE_LENGTH).unwrap()
}

fn print(cut: Cut) -> Conversation {
    Conversation::print(&raster(), PT_P700, JobOptions::new(cut)).unwrap()
}

fn job_bytes(cut: Cut) -> Vec<u8> {
    let mut bytes = status_request();
    bytes.extend(ptouch::job(&raster(), PT_P700, JobOptions::new(cut)).unwrap());
    bytes
}

fn limit(length: usize, margin_dots: u16) -> Duration {
    JOB_FIXED_LIMIT + JOB_PER_DOT_LIMIT * (length as u32 + MARGINS * u32::from(margin_dots))
}

fn job_limit() -> Duration {
    limit(CAPTURE_LENGTH, DEFAULT_MARGIN_DOTS)
}

fn cooling(code: u8) -> Vec<u8> {
    record(&[(STATUS_TYPE, NOTIFIED), (NOTIFICATION, code)])
}

fn after_completion(then: Vec<(Duration, Vec<u8>)>) -> Played {
    let mut arrivals = vec![(PRINTING, printing()), (CUT_COMPLETED, completed())];
    arrivals.extend(then);
    failed_in_job(arrivals)
}

fn sending() -> (Conversation, Duration) {
    let mut conversation = print(Cut::Each);
    assert!(matches!(
        conversation.step(Duration::ZERO),
        Step::Send { .. }
    ));
    conversation.received(&reply(), REPLIED);
    assert_eq!(conversation.step(REPLIED), Step::Report(Phase::Sending));
    let Step::Send { bytes, deadline } = conversation.step(REPLIED) else {
        panic!("the job was not sent");
    };
    assert_eq!(bytes, job_bytes(Cut::Each));
    assert_eq!(deadline, REPLIED + job_limit());
    (conversation, deadline)
}

struct Played {
    sent: Vec<Vec<u8>>,
    phases: Vec<Phase>,
    waits: Vec<Duration>,
    outcome: Result<Status, ConversationError>,
    ended: Duration,
}

fn play(mut conversation: Conversation, arrivals: Vec<(Duration, Vec<u8>)>) -> Played {
    let mut arrivals = VecDeque::from(arrivals);
    let mut now = Duration::ZERO;
    let mut sent = Vec::new();
    let mut phases = Vec::new();
    let mut waits = Vec::new();
    loop {
        match conversation.step(now) {
            Step::Send { bytes, deadline } => {
                assert!(deadline > now);
                sent.push(bytes);
            }
            Step::Report(phase) => phases.push(phase),
            Step::Wait { deadline } => {
                if waits.last() != Some(&deadline) {
                    waits.push(deadline);
                }
                match arrivals.pop_front() {
                    Some((at, bytes)) if at < deadline => {
                        now = now.max(at);
                        conversation.received(&bytes, now);
                    }
                    _ => now = deadline,
                }
            }
            Step::Finished(outcome) => {
                assert_eq!(conversation.step(now), Step::Finished(outcome.clone()));
                return Played {
                    sent,
                    phases,
                    waits,
                    outcome,
                    ended: now,
                };
            }
        }
    }
}

fn refused(conversation: Conversation, first: Vec<u8>) -> ConversationError {
    let played = play(conversation, vec![(REPLIED, first)]);
    assert_eq!(played.sent, [status_request()]);
    assert_eq!(played.phases, []);
    assert_eq!(played.ended, REPLIED);
    let error = played.outcome.unwrap_err();
    assert_eq!(error.job(), JobSent::No, "{error:?}");
    error
}

fn failed_in_job(arrivals: Vec<(Duration, Vec<u8>)>) -> Played {
    let mut all = vec![(REPLIED, reply())];
    all.extend(arrivals);
    let played = play(print(Cut::Each), all);
    assert_eq!(played.sent, [status_request(), job_bytes(Cut::Each)]);
    assert_eq!(
        played.outcome.as_ref().map_err(Failure::job).err(),
        Some(JobSent::Maybe)
    );
    assert!(!played.phases.contains(&Phase::Done));
    played
}

#[test]
fn a_status_conversation_answers_with_the_reply() {
    let played = play(Conversation::status(PT_P700), vec![(REPLIED, reply())]);
    assert_eq!(played.sent, [status_request()]);
    assert_eq!(played.phases, []);
    assert_eq!(played.waits, [STATUS_REPLY_LIMIT]);
    assert_eq!(played.outcome, Ok(status(&reply())));
    assert_eq!(played.ended, REPLIED);
}

#[test]
fn a_status_conversation_answers_with_a_reply_that_reports_faults() {
    let faulty = record(&[(ERROR_2, COVER_OPEN), (MEDIA_WIDTH, 0), (MEDIA_TYPE, 0)]);
    let played = play(
        Conversation::status(PT_P700),
        vec![(REPLIED, faulty.clone())],
    );
    assert_eq!(played.outcome, Ok(status(&faulty)));
}

#[test]
fn a_cut_print_replays_the_measured_records() {
    let played = play(print(Cut::Each), measured(CUT_COMPLETED));
    assert_eq!(played.sent, [status_request(), job_bytes(Cut::Each)]);
    assert_eq!(
        played.phases,
        [Phase::Sending, Phase::Printing, Phase::Done]
    );
    assert_eq!(played.outcome, Ok(status(&reply())));
    assert_eq!(played.ended, CUT_COMPLETED);
}

#[test]
fn a_chained_print_replays_the_measured_records() {
    let played = play(print(Cut::Chain), measured(CHAIN_COMPLETED));
    assert_eq!(played.sent, [status_request(), job_bytes(Cut::Chain)]);
    assert_ne!(job_bytes(Cut::Chain), job_bytes(Cut::Each));
    assert_eq!(
        played.phases,
        [Phase::Sending, Phase::Printing, Phase::Done]
    );
    assert_eq!(played.outcome, Ok(status(&reply())));
    assert_eq!(played.ended, CHAIN_COMPLETED);
}

#[test]
fn an_eject_replays_the_measured_records() {
    let played = play(Conversation::eject(PT_P700), measured(EJECT_COMPLETED));
    assert_eq!(played.sent, [status_request(), EJECT_CAPTURE.to_vec()]);
    assert_eq!(played.sent[1][..status_request().len()], status_request());
    assert_eq!(played.sent[1][status_request().len()..], eject());
    assert_eq!(
        played.phases,
        [Phase::Sending, Phase::Printing, Phase::Done]
    );
    assert_eq!(played.outcome, Ok(status(&reply())));
    assert_eq!(played.ended, EJECT_COMPLETED);
    assert_eq!(
        played.waits,
        [
            STATUS_REPLY_LIMIT,
            REPLIED + JOB_FIXED_LIMIT,
            EJECT_COMPLETED + READY_LIMIT,
        ]
    );
}

#[test]
fn completed_and_ready_in_one_transfer_finish_the_job() {
    let mut both = completed();
    both.extend(ready());
    let played = play(
        print(Cut::Each),
        vec![
            (REPLIED, reply()),
            (PRINTING, printing()),
            (CUT_COMPLETED, both),
        ],
    );
    assert_eq!(played.outcome, Ok(status(&reply())));
    assert_eq!(played.ended, CUT_COMPLETED);
}

#[test]
fn a_printer_that_never_reports_ready_still_finishes() {
    let played = play(
        print(Cut::Each),
        vec![
            (REPLIED, reply()),
            (PRINTING, printing()),
            (CUT_COMPLETED, completed()),
        ],
    );
    assert_eq!(played.outcome, Ok(status(&reply())));
    assert_eq!(played.phases.last(), Some(&Phase::Done));
    assert_eq!(played.ended, CUT_COMPLETED + READY_LIMIT);
}

#[test]
fn a_printer_with_no_tape_is_sent_no_job() {
    for changes in [
        [(MEDIA_WIDTH, 0), (MEDIA_TYPE, 0x01)],
        [(MEDIA_WIDTH, 9), (MEDIA_TYPE, 0x00)],
    ] {
        for conversation in [print(Cut::Each), Conversation::eject(PT_P700)] {
            assert_eq!(
                refused(conversation, record(&changes)),
                ConversationError::NoTape
            );
        }
    }
}

#[test]
fn a_printer_with_an_unknown_tape_is_sent_no_job() {
    for conversation in [print(Cut::Each), Conversation::eject(PT_P700)] {
        assert_eq!(
            refused(conversation, record(&[(MEDIA_WIDTH, 36)])),
            ConversationError::UnknownTape { width: 36 }
        );
    }
}

#[test]
fn a_printer_reporting_a_fault_is_sent_no_job() {
    for conversation in [print(Cut::Chain), Conversation::eject(PT_P700)] {
        let error = refused(conversation, record(&[(ERROR_2, COVER_OPEN)]));
        let ConversationError::NotReady { faults } = error else {
            panic!("{error:?}");
        };
        assert_eq!(faults.iter().collect::<Vec<_>>(), [Fault::CoverOpen]);
    }
}

#[test]
fn a_fault_bit_no_fault_names_still_refuses_the_job() {
    let error = refused(print(Cut::Each), record(&[(ERROR_1, 1 << 7)]));
    let ConversationError::NotReady { faults } = error else {
        panic!("{error:?}");
    };
    assert_eq!(faults.raw(), [1 << 7, 0]);
}

#[test]
fn a_raster_composed_for_other_media_is_sent_no_job() {
    let composed = Raster::blank(TWELVE_MM, 1).unwrap();
    let conversation = Conversation::print(&composed, PT_P700, JobOptions::new(Cut::Each)).unwrap();
    assert_eq!(
        refused(conversation, reply()),
        ConversationError::MediaChanged {
            composed: TWELVE_MM,
            loaded: NINE_MM.with_width_mm(9),
        }
    );
}

#[test]
fn media_is_compared_by_its_dots_and_resolution_alone() {
    let nine = tape_media(9, PT_P700).unwrap();
    for composed in [NINE_MM, nine, NINE_MM.with_width_mm(12)] {
        let raster = Raster::blank(composed, CAPTURE_LENGTH).unwrap();
        let options = JobOptions::new(Cut::Each);
        let conversation = Conversation::print(&raster, PT_P700, options).unwrap();
        let played = play(conversation, measured(CUT_COMPLETED));
        assert_eq!(played.outcome, Ok(status(&reply())), "{composed:?}");
    }
    let composed = TWELVE_MM.with_width_mm(9);
    let raster = Raster::blank(composed, 1).unwrap();
    let conversation = Conversation::print(&raster, PT_P700, JobOptions::new(Cut::Each)).unwrap();
    assert_eq!(
        refused(conversation, reply()),
        ConversationError::MediaChanged {
            composed,
            loaded: nine,
        }
    );
}

#[test]
fn an_eject_asks_nothing_of_the_media_beyond_a_known_tape() {
    let twelve = record(&[(MEDIA_WIDTH, 12)]);
    let played = play(
        Conversation::eject(PT_P700),
        vec![
            (REPLIED, twelve.clone()),
            (PRINTING, printing()),
            (EJECT_COMPLETED, completed()),
            (EJECT_COMPLETED, ready()),
        ],
    );
    assert_eq!(played.outcome, Ok(status(&twelve)));
}

#[test]
fn a_raster_the_head_cannot_print_makes_no_conversation() {
    let empty = Raster::blank(NINE_MM, 0).unwrap();
    let refused = Conversation::print(&empty, PT_P700, JobOptions::new(Cut::Each)).err();
    assert_eq!(
        refused,
        Some(JobError::Empty {
            length: 0,
            height: 52,
        })
    );
}

#[test]
fn an_error_record_during_the_job_is_a_fault() {
    for at_printing in [false, true] {
        let mut arrivals = Vec::new();
        if at_printing {
            arrivals.push((PRINTING, printing()));
        }
        let error = record(&[(STATUS_TYPE, ERROR_OCCURRED), (ERROR_1, CUTTER_JAM)]);
        arrivals.push((CHAIN_COMPLETED, error));
        let played = failed_in_job(arrivals);
        let Err(ConversationError::Faulted { faults }) = played.outcome else {
            panic!("{:?}", played.outcome);
        };
        assert_eq!(faults.iter().collect::<Vec<_>>(), [Fault::CutterJam]);
        assert_eq!(played.ended, CHAIN_COMPLETED);
    }
}

#[test]
fn an_error_record_that_names_no_fault_is_still_a_fault() {
    let played = failed_in_job(vec![(PRINTING, record(&[(STATUS_TYPE, ERROR_OCCURRED)]))]);
    let Err(ConversationError::Faulted { faults }) = played.outcome else {
        panic!("{:?}", played.outcome);
    };
    assert!(faults.is_empty());
}

#[test]
fn a_fault_bit_on_any_record_during_the_job_is_a_fault() {
    let mut completed = completed();
    completed[ERROR_2] = COVER_OPEN;
    let played = failed_in_job(vec![(PRINTING, printing()), (CUT_COMPLETED, completed)]);
    let Err(ConversationError::Faulted { faults }) = played.outcome else {
        panic!("{:?}", played.outcome);
    };
    assert!(faults.contains(Fault::CoverOpen));
}

#[test]
fn cooling_is_a_wait_and_extends_the_deadline() {
    let started = Duration::from_secs(1);
    let finished = Duration::from_secs(60);
    let done = Duration::from_secs(63);
    assert!(finished > REPLIED + job_limit());
    let played = play(
        print(Cut::Each),
        vec![
            (REPLIED, reply()),
            (PRINTING, printing()),
            (started, cooling(COOLING_STARTED)),
            (finished, cooling(COOLING_FINISHED)),
            (done, completed()),
            (done, ready()),
        ],
    );
    assert_eq!(played.outcome, Ok(status(&reply())));
    assert_eq!(
        played.phases,
        [Phase::Sending, Phase::Printing, Phase::Done]
    );
    assert_eq!(played.ended, done);
    assert_eq!(
        played.waits,
        [
            STATUS_REPLY_LIMIT,
            REPLIED + job_limit(),
            started + COOLING_LIMIT,
            finished + job_limit(),
            done + READY_LIMIT,
        ]
    );
}

#[test]
fn cooling_that_never_finishes_times_out_at_its_own_limit() {
    let started = Duration::from_secs(1);
    let played = failed_in_job(vec![
        (PRINTING, printing()),
        (started, cooling(COOLING_STARTED)),
    ]);
    assert_eq!(
        played.outcome,
        Err(ConversationError::TimedOut {
            limit: COOLING_LIMIT,
            job: JobSent::Maybe,
        })
    );
    assert_eq!(played.ended, started + COOLING_LIMIT);
}

#[test]
fn a_printer_turned_off_before_it_replies() {
    let off = record(&[(STATUS_TYPE, TURNED_OFF)]);
    assert_eq!(
        refused(print(Cut::Each), off),
        ConversationError::TurnedOff { job: JobSent::No }
    );
}

#[test]
fn a_printer_turned_off_during_the_job() {
    let off = record(&[(STATUS_TYPE, TURNED_OFF)]);
    let played = failed_in_job(vec![(PRINTING, printing()), (CHAIN_COMPLETED, off)]);
    assert_eq!(
        played.outcome,
        Err(ConversationError::TurnedOff {
            job: JobSent::Maybe
        })
    );
}

#[test]
fn a_record_with_another_header_is_malformed() {
    let mut wrong = reply();
    wrong[0] = 0x81;
    assert_eq!(
        refused(print(Cut::Each), wrong.clone()),
        ConversationError::Malformed {
            bytes: wrong,
            job: JobSent::No
        }
    );
}

#[test]
fn a_short_read_is_malformed() {
    let short = reply()[..10].to_vec();
    assert_eq!(
        refused(Conversation::status(PT_P700), short.clone()),
        ConversationError::Malformed {
            bytes: short,
            job: JobSent::No
        }
    );
}

#[test]
fn a_ragged_tail_after_the_reply_stops_the_job_being_sent() {
    let tail = reply()[..8].to_vec();
    let mut ragged = reply();
    ragged.extend(&tail);
    assert_eq!(
        refused(print(Cut::Each), ragged),
        ConversationError::Malformed {
            bytes: tail,
            job: JobSent::No
        }
    );
}

#[test]
fn a_malformed_record_during_the_job() {
    let garbage = vec![0xff; STATUS_LENGTH];
    let played = failed_in_job(vec![(PRINTING, printing()), (PRINTING, garbage.clone())]);
    assert_eq!(
        played.outcome,
        Err(ConversationError::Malformed {
            bytes: garbage,
            job: JobSent::Maybe
        })
    );
}

#[test]
fn silence_after_the_status_request_times_out() {
    for conversation in [Conversation::status(PT_P700), print(Cut::Each)] {
        let played = play(conversation, Vec::new());
        assert_eq!(played.sent, [status_request()]);
        assert_eq!(
            played.outcome,
            Err(ConversationError::TimedOut {
                limit: STATUS_REPLY_LIMIT,
                job: JobSent::No,
            })
        );
        assert_eq!(played.ended, STATUS_REPLY_LIMIT);
    }
}

#[test]
fn silence_after_the_job_times_out_at_the_jobs_limit() {
    for arrivals in [Vec::new(), vec![(PRINTING, printing())]] {
        let played = failed_in_job(arrivals);
        assert_eq!(
            played.outcome,
            Err(ConversationError::TimedOut {
                limit: job_limit(),
                job: JobSent::Maybe
            })
        );
        assert_eq!(played.ended, REPLIED + job_limit());
    }
}

#[test]
fn an_eject_times_out_at_the_fixed_limit() {
    let played = play(Conversation::eject(PT_P700), vec![(REPLIED, reply())]);
    assert_eq!(
        played.outcome,
        Err(ConversationError::TimedOut {
            limit: JOB_FIXED_LIMIT,
            job: JobSent::Maybe,
        })
    );
}

#[test]
fn a_longer_raster_has_a_longer_limit() {
    let long = Raster::blank(NINE_MM, LONG_LENGTH).unwrap();
    let conversation = Conversation::print(&long, PT_P700, JobOptions::new(Cut::Each)).unwrap();
    let played = play(conversation, vec![(REPLIED, reply())]);
    assert!(limit(LONG_LENGTH, DEFAULT_MARGIN_DOTS) > job_limit());
    assert_eq!(
        played.outcome,
        Err(ConversationError::TimedOut {
            limit: limit(LONG_LENGTH, DEFAULT_MARGIN_DOTS),
            job: JobSent::Maybe,
        })
    );
}

#[test]
fn a_wider_margin_has_a_longer_limit() {
    let options = JobOptions::new(Cut::Each).with_margin_dots(WIDE_MARGIN_DOTS);
    let conversation = Conversation::print(&raster(), PT_P700, options).unwrap();
    let played = play(conversation, vec![(REPLIED, reply())]);
    let wide = limit(CAPTURE_LENGTH, WIDE_MARGIN_DOTS);
    assert_eq!(
        wide - job_limit(),
        JOB_PER_DOT_LIMIT * (MARGINS * u32::from(WIDE_MARGIN_DOTS - DEFAULT_MARGIN_DOTS))
    );
    assert_eq!(
        played.outcome,
        Err(ConversationError::TimedOut {
            limit: wide,
            job: JobSent::Maybe
        })
    );
    assert_eq!(played.ended, REPLIED + wide);
}

#[test]
fn cooling_never_shortens_a_later_deadline() {
    let started = Duration::from_secs(1);
    let long = Raster::blank(NINE_MM, LONG_LENGTH).unwrap();
    let limit = limit(LONG_LENGTH, DEFAULT_MARGIN_DOTS);
    assert!(REPLIED + limit > started + COOLING_LIMIT);
    let conversation = Conversation::print(&long, PT_P700, JobOptions::new(Cut::Each)).unwrap();
    let played = play(
        conversation,
        vec![
            (REPLIED, reply()),
            (PRINTING, printing()),
            (started, cooling(COOLING_STARTED)),
        ],
    );
    assert_eq!(played.waits, [STATUS_REPLY_LIMIT, REPLIED + limit]);
    assert_eq!(
        played.outcome,
        Err(ConversationError::TimedOut {
            limit,
            job: JobSent::Maybe
        })
    );
    assert_eq!(played.ended, REPLIED + limit);
}

#[test]
fn an_error_record_after_completion_is_a_fault() {
    let error = record(&[(STATUS_TYPE, ERROR_OCCURRED), (ERROR_1, CUTTER_JAM)]);
    let played = after_completion(vec![(CUT_COMPLETED, error)]);
    let Err(ConversationError::Faulted { faults }) = played.outcome else {
        panic!("{:?}", played.outcome);
    };
    assert_eq!(faults.iter().collect::<Vec<_>>(), [Fault::CutterJam]);
    assert_eq!(played.ended, CUT_COMPLETED);
}

#[test]
fn an_error_record_that_names_no_fault_after_completion_is_a_fault() {
    let error = record(&[(STATUS_TYPE, ERROR_OCCURRED)]);
    let played = after_completion(vec![(CUT_COMPLETED, error)]);
    let Err(ConversationError::Faulted { faults }) = played.outcome else {
        panic!("{:?}", played.outcome);
    };
    assert!(faults.is_empty());
}

#[test]
fn a_fault_bit_on_the_ready_record_is_a_fault() {
    let mut ready = ready();
    ready[ERROR_2] = COVER_OPEN;
    let played = after_completion(vec![(CUT_COMPLETED, ready)]);
    let Err(ConversationError::Faulted { faults }) = played.outcome else {
        panic!("{:?}", played.outcome);
    };
    assert!(faults.contains(Fault::CoverOpen));
}

#[test]
fn a_fault_bit_on_any_record_after_completion_is_a_fault() {
    for changes in [
        vec![(ERROR_1, CUTTER_JAM)],
        vec![(STATUS_TYPE, NOTIFIED), (ERROR_1, CUTTER_JAM)],
        vec![(STATUS_TYPE, PRINTING_COMPLETED), (ERROR_1, CUTTER_JAM)],
    ] {
        let played = after_completion(vec![(CUT_COMPLETED, record(&changes))]);
        let Err(ConversationError::Faulted { faults }) = played.outcome else {
            panic!("{:?}", played.outcome);
        };
        assert!(faults.contains(Fault::CutterJam));
    }
}

#[test]
fn a_printer_turned_off_after_completion() {
    let off = record(&[(STATUS_TYPE, TURNED_OFF)]);
    let played = after_completion(vec![(CUT_COMPLETED, off)]);
    assert_eq!(
        played.outcome,
        Err(ConversationError::TurnedOff {
            job: JobSent::Maybe
        })
    );
    assert_eq!(played.ended, CUT_COMPLETED);
}

#[test]
fn cooling_after_completion_is_waited_for() {
    let finished = CUT_COMPLETED + Duration::from_secs(30);
    assert!(finished > CUT_COMPLETED + READY_LIMIT);
    let played = play(
        print(Cut::Each),
        vec![
            (REPLIED, reply()),
            (PRINTING, printing()),
            (CUT_COMPLETED, completed()),
            (CUT_COMPLETED, cooling(COOLING_STARTED)),
            (finished, cooling(COOLING_FINISHED)),
            (finished, ready()),
        ],
    );
    assert_eq!(played.outcome, Ok(status(&reply())));
    assert_eq!(played.phases.last(), Some(&Phase::Done));
    assert_eq!(played.ended, finished);
    assert_eq!(
        played.waits,
        [
            STATUS_REPLY_LIMIT,
            REPLIED + job_limit(),
            CUT_COMPLETED + READY_LIMIT,
            CUT_COMPLETED + COOLING_LIMIT,
            finished + READY_LIMIT,
        ]
    );
}

#[test]
fn a_head_that_cooled_after_completion_and_never_reports_ready_still_finishes() {
    let finished = CUT_COMPLETED + Duration::from_secs(30);
    let played = play(
        print(Cut::Each),
        vec![
            (REPLIED, reply()),
            (PRINTING, printing()),
            (CUT_COMPLETED, completed()),
            (CUT_COMPLETED, cooling(COOLING_STARTED)),
            (finished, cooling(COOLING_FINISHED)),
        ],
    );
    assert_eq!(played.outcome, Ok(status(&reply())));
    assert_eq!(played.ended, finished + READY_LIMIT);
}

#[test]
fn cooling_after_completion_that_never_finishes_still_finishes() {
    let played = play(
        print(Cut::Each),
        vec![
            (REPLIED, reply()),
            (PRINTING, printing()),
            (CUT_COMPLETED, completed()),
            (CUT_COMPLETED, cooling(COOLING_STARTED)),
        ],
    );
    assert_eq!(played.outcome, Ok(status(&reply())));
    assert_eq!(played.phases.last(), Some(&Phase::Done));
    assert_eq!(played.ended, CUT_COMPLETED + COOLING_LIMIT);
}

#[test]
fn cooling_that_started_while_printing_does_not_outlast_completion() {
    let started = Duration::from_secs(1);
    let played = play(
        print(Cut::Each),
        vec![
            (REPLIED, reply()),
            (PRINTING, printing()),
            (started, cooling(COOLING_STARTED)),
            (CUT_COMPLETED, completed()),
        ],
    );
    assert_eq!(played.outcome, Ok(status(&reply())));
    assert_eq!(played.phases.last(), Some(&Phase::Done));
    assert_eq!(played.ended, CUT_COMPLETED + READY_LIMIT);
}

#[test]
fn a_fault_while_cooling_after_completion_is_a_fault() {
    let error = record(&[(STATUS_TYPE, ERROR_OCCURRED), (ERROR_2, COVER_OPEN)]);
    let played = after_completion(vec![
        (CUT_COMPLETED, cooling(COOLING_STARTED)),
        (CUT_COMPLETED + READY_LIMIT, error),
    ]);
    assert!(matches!(
        played.outcome,
        Err(ConversationError::Faulted { .. })
    ));
}

#[test]
fn a_printing_phase_change_before_the_reply_is_an_earlier_job() {
    for conversation in [print(Cut::Each), Conversation::eject(PT_P700)] {
        let played = play(
            conversation,
            vec![(Duration::ZERO, printing()), (REPLIED, reply())],
        );
        assert_eq!(played.sent, [status_request()]);
        assert_eq!(played.phases, []);
        assert_eq!(played.outcome, Err(ConversationError::StillPrinting));
    }
}

#[test]
fn an_earlier_job_that_ended_before_the_reply_does_not_refuse_this_one() {
    for ended in [completed(), ready()] {
        let mut arrivals = vec![(Duration::ZERO, printing()), (Duration::ZERO, ended)];
        arrivals.extend(measured(CUT_COMPLETED));
        let played = play(print(Cut::Each), arrivals);
        assert_eq!(played.sent, [status_request(), job_bytes(Cut::Each)]);
        assert_eq!(played.outcome, Ok(status(&reply())));
    }
}

#[test]
fn a_printing_phase_change_before_the_request_is_an_earlier_job() {
    let mut conversation = print(Cut::Each);
    conversation.received(&printing(), Duration::ZERO);
    assert!(matches!(
        conversation.step(Duration::ZERO),
        Step::Send { .. }
    ));
    conversation.received(&reply(), REPLIED);
    assert_eq!(
        conversation.step(REPLIED),
        Step::Finished(Err(ConversationError::StillPrinting))
    );
}

#[test]
fn an_earlier_job_that_completed_before_the_request_does_not_refuse_this_one() {
    for ended in [completed(), ready()] {
        let mut conversation = print(Cut::Each);
        conversation.received(&printing(), Duration::ZERO);
        conversation.received(&ended, Duration::ZERO);
        let played = play(conversation, measured(CUT_COMPLETED));
        assert_eq!(played.sent, [status_request(), job_bytes(Cut::Each)]);
        assert_eq!(played.outcome, Ok(status(&reply())));
    }
}

#[test]
fn leftovers_before_the_request_fail_nothing() {
    let off = record(&[(STATUS_TYPE, TURNED_OFF)]);
    let error = record(&[(STATUS_TYPE, ERROR_OCCURRED), (ERROR_2, COVER_OPEN)]);
    let ragged = reply()[..10].to_vec();
    let garbage = vec![0xff; STATUS_LENGTH];
    let mut conversation = print(Cut::Each);
    for leftover in [off, error, ragged, garbage] {
        conversation.received(&leftover, Duration::ZERO);
    }
    let played = play(conversation, measured(CUT_COMPLETED));
    assert_eq!(played.sent, [status_request(), job_bytes(Cut::Each)]);
    assert_eq!(played.outcome, Ok(status(&reply())));
}

#[test]
fn a_printing_phase_change_among_garbage_before_the_request_is_still_seen() {
    let mut leftovers = vec![0xff; STATUS_LENGTH];
    leftovers.extend(printing());
    leftovers.extend(&reply()[..10]);
    let mut conversation = print(Cut::Each);
    conversation.received(&leftovers, Duration::ZERO);
    let played = play(conversation, vec![(REPLIED, reply())]);
    assert_eq!(played.sent, [status_request()]);
    assert_eq!(played.outcome, Err(ConversationError::StillPrinting));
}

#[test]
fn garbage_after_the_request_is_still_malformed() {
    let garbage = vec![0xff; STATUS_LENGTH];
    assert_eq!(
        refused(Conversation::status(PT_P700), garbage.clone()),
        ConversationError::Malformed {
            bytes: garbage,
            job: JobSent::No
        }
    );
}

#[test]
fn incompatible_tape_is_sent_no_job() {
    for changes in [
        vec![(MEDIA_TYPE, INCOMPATIBLE)],
        vec![(MEDIA_TYPE, INCOMPATIBLE), (MEDIA_WIDTH, 36)],
        vec![(MEDIA_TYPE, INCOMPATIBLE), (ERROR_2, COVER_OPEN)],
        vec![(MEDIA_TYPE, INCOMPATIBLE), (PHASE_TYPE, PHASE_PRINTING)],
    ] {
        for conversation in [print(Cut::Each), Conversation::eject(PT_P700)] {
            assert_eq!(
                refused(conversation, record(&changes)),
                ConversationError::IncompatibleTape
            );
        }
    }
    let none = record(&[(MEDIA_TYPE, INCOMPATIBLE), (ERROR_1, NO_MEDIA)]);
    assert_eq!(refused(print(Cut::Each), none), ConversationError::NoTape);
}

#[test]
fn a_printer_still_printing_an_earlier_job_is_sent_no_job() {
    let busy = record(&[(PHASE_TYPE, PHASE_PRINTING)]);
    for conversation in [print(Cut::Each), Conversation::eject(PT_P700)] {
        assert_eq!(
            refused(conversation, busy.clone()),
            ConversationError::StillPrinting
        );
    }
}

fn together(records: &[Vec<u8>]) -> Vec<u8> {
    records.concat()
}

#[test]
fn a_stale_printing_record_behind_the_reply_cannot_start_a_job_not_yet_sent() {
    for leftovers in [
        together(&[reply(), printing()]),
        together(&[reply(), printing(), completed(), ready()]),
    ] {
        for conversation in [print(Cut::Each), Conversation::eject(PT_P700)] {
            let played = play(conversation, vec![(REPLIED, leftovers.clone())]);
            assert_eq!(played.sent, [status_request()]);
            assert_eq!(played.phases, []);
            assert_eq!(played.outcome, Err(ConversationError::StillPrinting));
            assert_eq!(played.ended, REPLIED);
        }
    }
}

#[test]
fn a_stale_error_or_turned_off_record_behind_the_reply_fails_no_job_not_yet_sent() {
    let error = record(&[(STATUS_TYPE, ERROR_OCCURRED), (ERROR_2, COVER_OPEN)]);
    let off = record(&[(STATUS_TYPE, TURNED_OFF)]);
    for stale in [error, off, completed(), ready()] {
        let mut arrivals = vec![(REPLIED, together(&[reply(), stale]))];
        arrivals.extend(measured(CUT_COMPLETED).split_off(1));
        let played = play(print(Cut::Each), arrivals);
        assert_eq!(played.sent, [status_request(), job_bytes(Cut::Each)]);
        assert_eq!(
            played.phases,
            [Phase::Sending, Phase::Printing, Phase::Done]
        );
        assert_eq!(played.outcome, Ok(status(&reply())));
        assert_eq!(played.ended, CUT_COMPLETED);
    }
}

#[test]
fn a_record_is_this_jobs_only_once_its_send_has_been_handed_out() {
    let mut conversation = print(Cut::Each);
    assert!(matches!(
        conversation.step(Duration::ZERO),
        Step::Send { .. }
    ));
    conversation.received(&reply(), REPLIED);
    assert_eq!(conversation.step(REPLIED), Step::Report(Phase::Sending));
    conversation.received(&completed(), REPLIED);
    assert!(matches!(conversation.step(REPLIED), Step::Send { .. }));
    conversation.received(&printing(), PRINTING);
    assert_eq!(conversation.step(PRINTING), Step::Report(Phase::Printing));
}

#[test]
fn a_step_at_the_end_of_time_returns() {
    for mut conversation in [Conversation::status(PT_P700), print(Cut::Each)] {
        assert!(matches!(
            conversation.step(Duration::ZERO),
            Step::Send { .. }
        ));
        assert_eq!(
            conversation.step(Duration::MAX),
            Step::Finished(Err(ConversationError::TimedOut {
                limit: STATUS_REPLY_LIMIT,
                job: JobSent::No,
            }))
        );
    }
    let (mut conversation, _) = sending();
    assert_eq!(
        conversation.step(Duration::MAX),
        Step::Finished(Err(ConversationError::TimedOut {
            limit: job_limit(),
            job: JobSent::Maybe
        }))
    );
}

#[test]
fn cooling_after_an_abandoned_send_does_not_wait_for_a_job_never_delivered() {
    for notice in [COOLING_STARTED, COOLING_FINISHED] {
        let (mut conversation, deadline) = sending();
        let read_until = deadline + UNREAD_LIMIT;
        assert_eq!(
            conversation.step(deadline),
            Step::Wait {
                deadline: read_until
            }
        );
        conversation.received(&cooling(notice), deadline);
        conversation.received(&printing(), deadline);
        assert_eq!(
            conversation.step(deadline),
            Step::Wait {
                deadline: read_until
            }
        );
        assert_eq!(
            conversation.step(read_until),
            Step::Finished(Err(ConversationError::TimedOut {
                limit: job_limit(),
                job: JobSent::Maybe
            }))
        );
    }
}

#[test]
fn a_turned_off_record_after_an_abandoned_send_is_turned_off() {
    let (mut conversation, deadline) = sending();
    assert!(matches!(conversation.step(deadline), Step::Wait { .. }));
    conversation.received(&record(&[(STATUS_TYPE, TURNED_OFF)]), deadline);
    assert_eq!(
        conversation.step(deadline),
        Step::Finished(Err(ConversationError::TurnedOff {
            job: JobSent::Maybe
        }))
    );
}

#[test]
fn a_status_conversation_answers_with_a_reply_in_the_printing_phase() {
    let busy = record(&[(PHASE_TYPE, PHASE_PRINTING)]);
    let played = play(Conversation::status(PT_P700), vec![(REPLIED, busy.clone())]);
    assert_eq!(played.outcome, Ok(status(&busy)));
}

#[test]
fn no_tape_is_no_tape_however_the_printer_says_it() {
    for changes in [
        vec![(ERROR_1, NO_MEDIA)],
        vec![(ERROR_1, NO_MEDIA), (MEDIA_WIDTH, 0), (MEDIA_TYPE, 0)],
        vec![(ERROR_1, NO_MEDIA | CUTTER_JAM), (ERROR_2, COVER_OPEN)],
        vec![(MEDIA_WIDTH, 0), (ERROR_2, COVER_OPEN)],
        vec![(MEDIA_TYPE, 0), (ERROR_1, CUTTER_JAM)],
        vec![(MEDIA_WIDTH, 0), (PHASE_TYPE, PHASE_PRINTING)],
    ] {
        for conversation in [print(Cut::Each), Conversation::eject(PT_P700)] {
            assert_eq!(
                refused(conversation, record(&changes)),
                ConversationError::NoTape
            );
        }
    }
}

#[test]
fn an_unknown_tape_is_reported_before_a_fault() {
    let unknown = record(&[(MEDIA_WIDTH, 36), (ERROR_2, COVER_OPEN)]);
    for conversation in [print(Cut::Each), Conversation::eject(PT_P700)] {
        assert_eq!(
            refused(conversation, unknown.clone()),
            ConversationError::UnknownTape { width: 36 }
        );
    }
}

#[test]
fn a_fault_is_reported_before_an_earlier_job_or_a_media_mismatch() {
    let composed = Raster::blank(TWELVE_MM, 1).unwrap();
    for changes in [
        vec![(ERROR_2, COVER_OPEN)],
        vec![(ERROR_2, COVER_OPEN), (PHASE_TYPE, PHASE_PRINTING)],
    ] {
        let conversation =
            Conversation::print(&composed, PT_P700, JobOptions::new(Cut::Each)).unwrap();
        let error = refused(conversation, record(&changes));
        let ConversationError::NotReady { faults } = error else {
            panic!("{error:?}");
        };
        assert_eq!(faults.iter().collect::<Vec<_>>(), [Fault::CoverOpen]);
    }
}

#[test]
fn an_earlier_job_is_reported_before_a_media_mismatch() {
    let composed = Raster::blank(TWELVE_MM, 1).unwrap();
    let conversation = Conversation::print(&composed, PT_P700, JobOptions::new(Cut::Each)).unwrap();
    assert_eq!(
        refused(conversation, record(&[(PHASE_TYPE, PHASE_PRINTING)])),
        ConversationError::StillPrinting
    );
}

#[test]
fn a_fault_waiting_after_an_abandoned_send_is_the_fault() {
    let (mut conversation, deadline) = sending();
    assert_eq!(
        conversation.step(deadline),
        Step::Wait {
            deadline: deadline + UNREAD_LIMIT
        }
    );
    let fault = record(&[(STATUS_TYPE, ERROR_OCCURRED), (ERROR_2, COVER_OPEN)]);
    conversation.received(&fault, deadline);
    let Step::Finished(Err(ConversationError::Faulted { faults })) = conversation.step(deadline)
    else {
        panic!("the fault was not the outcome");
    };
    assert_eq!(faults.iter().collect::<Vec<_>>(), [Fault::CoverOpen]);
}

#[test]
fn an_abandoned_send_with_nothing_waiting_times_out_at_the_jobs_limit() {
    let (mut conversation, deadline) = sending();
    let read_until = deadline + UNREAD_LIMIT;
    assert_eq!(
        conversation.step(deadline),
        Step::Wait {
            deadline: read_until
        }
    );
    assert_eq!(
        conversation.step(deadline),
        Step::Wait {
            deadline: read_until
        }
    );
    assert_eq!(
        conversation.step(read_until),
        Step::Finished(Err(ConversationError::TimedOut {
            limit: job_limit(),
            job: JobSent::Maybe
        }))
    );
}

#[test]
fn an_abandoned_status_request_is_read_after_once_and_times_out() {
    let mut conversation = Conversation::status(PT_P700);
    assert!(matches!(
        conversation.step(Duration::ZERO),
        Step::Send { .. }
    ));
    let read_until = STATUS_REPLY_LIMIT + UNREAD_LIMIT;
    assert_eq!(
        conversation.step(STATUS_REPLY_LIMIT),
        Step::Wait {
            deadline: read_until
        }
    );
    assert_eq!(
        conversation.step(read_until),
        Step::Finished(Err(ConversationError::TimedOut {
            limit: STATUS_REPLY_LIMIT,
            job: JobSent::No,
        }))
    );
}

#[test]
fn each_failure_has_its_kind() {
    let faults = status(&record(&[(ERROR_2, COVER_OPEN)])).faults;
    for (error, kind) in [
        (ConversationError::NoTape, FailureKind::NeedsAttention),
        (
            ConversationError::IncompatibleTape,
            FailureKind::NeedsAttention,
        ),
        (
            ConversationError::UnknownTape { width: 36 },
            FailureKind::NeedsAttention,
        ),
        (
            ConversationError::NotReady { faults },
            FailureKind::NeedsAttention,
        ),
        (
            ConversationError::Faulted { faults },
            FailureKind::NeedsAttention,
        ),
        (ConversationError::StillPrinting, FailureKind::Busy),
        (
            ConversationError::MediaChanged {
                composed: TWELVE_MM,
                loaded: NINE_MM,
            },
            FailureKind::MediaMismatch,
        ),
        (
            ConversationError::TurnedOff { job: JobSent::No },
            FailureKind::Unavailable,
        ),
        (
            ConversationError::Malformed {
                bytes: Vec::new(),
                job: JobSent::No,
            },
            FailureKind::Other,
        ),
        (
            ConversationError::TimedOut {
                limit: STATUS_REPLY_LIMIT,
                job: JobSent::No,
            },
            FailureKind::Other,
        ),
    ] {
        assert_eq!(error.kind(), kind, "{error:?}");
    }
}

#[test]
fn each_failure_says_whether_the_job_may_have_been_sent() {
    let faults = status(&record(&[(ERROR_2, COVER_OPEN)])).faults;
    let limit = STATUS_REPLY_LIMIT;
    for (error, job) in [
        (ConversationError::NoTape, JobSent::No),
        (ConversationError::IncompatibleTape, JobSent::No),
        (ConversationError::UnknownTape { width: 36 }, JobSent::No),
        (ConversationError::NotReady { faults }, JobSent::No),
        (ConversationError::StillPrinting, JobSent::No),
        (
            ConversationError::MediaChanged {
                composed: TWELVE_MM,
                loaded: NINE_MM,
            },
            JobSent::No,
        ),
        (ConversationError::Faulted { faults }, JobSent::Maybe),
    ] {
        assert_eq!(error.job(), job, "{error:?}");
    }
    for job in [JobSent::No, JobSent::Maybe] {
        let bytes = Vec::new();
        assert_eq!(ConversationError::TurnedOff { job }.job(), job);
        assert_eq!(ConversationError::Malformed { bytes, job }.job(), job);
        assert_eq!(ConversationError::TimedOut { limit, job }.job(), job);
    }
}

#[test]
fn a_conversation_says_whether_its_job_may_have_been_handed_out() {
    let mut conversation = print(Cut::Each);
    assert_eq!(conversation.job_sent(), JobSent::No);
    assert!(matches!(
        conversation.step(Duration::ZERO),
        Step::Send { .. }
    ));
    assert_eq!(conversation.job_sent(), JobSent::No);
    conversation.received(&reply(), REPLIED);
    assert_eq!(conversation.step(REPLIED), Step::Report(Phase::Sending));
    assert_eq!(conversation.job_sent(), JobSent::No);
    assert!(matches!(conversation.step(REPLIED), Step::Send { .. }));
    assert_eq!(conversation.job_sent(), JobSent::Maybe);

    let mut status = Conversation::status(PT_P700);
    assert!(matches!(status.step(Duration::ZERO), Step::Send { .. }));
    status.received(&reply(), REPLIED);
    assert!(matches!(status.step(REPLIED), Step::Finished(Ok(_))));
    assert_eq!(status.job_sent(), JobSent::No);
}

#[test]
fn a_status_conversation_never_sends_a_job() {
    let off = record(&[(STATUS_TYPE, TURNED_OFF)]);
    let error = refused(Conversation::status(PT_P700), off);
    assert_eq!(error, ConversationError::TurnedOff { job: JobSent::No });
}

#[test]
fn a_failed_eject_may_have_been_sent() {
    let error = record(&[(STATUS_TYPE, ERROR_OCCURRED), (ERROR_2, COVER_OPEN)]);
    let played = play(
        Conversation::eject(PT_P700),
        vec![(REPLIED, reply()), (PRINTING, error)],
    );
    assert_eq!(played.sent, [status_request(), EJECT_CAPTURE.to_vec()]);
    let error = played.outcome.unwrap_err();
    assert!(matches!(error, ConversationError::Faulted { .. }));
    assert_eq!(error.job(), JobSent::Maybe);
}

#[test]
fn records_left_from_an_earlier_job_are_not_the_reply() {
    let mut arrivals = vec![
        (Duration::ZERO, printing()),
        (Duration::ZERO, completed()),
        (Duration::ZERO, ready()),
    ];
    arrivals.extend(measured(CUT_COMPLETED));
    let played = play(print(Cut::Each), arrivals);
    assert_eq!(played.sent, [status_request(), job_bytes(Cut::Each)]);
    assert_eq!(played.outcome, Ok(status(&reply())));
    assert_eq!(played.ended, CUT_COMPLETED);
}

#[test]
fn a_stale_completion_before_this_jobs_printing_phase_is_ignored() {
    let played = play(
        print(Cut::Each),
        vec![
            (REPLIED, reply()),
            (PRINTING, completed()),
            (PRINTING, ready()),
            (PRINTING, printing()),
            (CUT_COMPLETED, completed()),
            (CUT_COMPLETED, ready()),
        ],
    );
    assert_eq!(
        played.phases,
        [Phase::Sending, Phase::Printing, Phase::Done]
    );
    assert_eq!(played.outcome, Ok(status(&reply())));
    assert_eq!(played.ended, CUT_COMPLETED);
}

#[test]
fn a_completion_with_no_printing_phase_never_finishes_the_job() {
    let played = failed_in_job(vec![(PRINTING, completed()), (PRINTING, ready())]);
    assert_eq!(
        played.outcome,
        Err(ConversationError::TimedOut {
            limit: job_limit(),
            job: JobSent::Maybe
        })
    );
}

#[test]
fn bytes_after_the_end_change_nothing() {
    let mut conversation = Conversation::status(PT_P700);
    assert!(matches!(
        conversation.step(Duration::ZERO),
        Step::Send { .. }
    ));
    conversation.received(&reply(), REPLIED);
    conversation.received(&[0xff; 5], REPLIED);
    assert_eq!(
        conversation.step(REPLIED),
        Step::Finished(Ok(status(&reply())))
    );
}

#[test]
fn bytes_before_the_request_are_ignored() {
    let mut conversation = Conversation::status(PT_P700);
    conversation.received(&completed(), Duration::ZERO);
    assert_eq!(
        conversation.step(Duration::ZERO),
        Step::Send {
            bytes: status_request(),
            deadline: STATUS_REPLY_LIMIT,
        }
    );
}

#[test]
fn each_failure_describes_itself() {
    let faults = status(&record(&[(ERROR_1, CUTTER_JAM), (ERROR_2, COVER_OPEN)])).faults;
    for (error, message) in [
        (ConversationError::NoTape, "the printer holds no tape"),
        (
            ConversationError::IncompatibleTape,
            "the printer holds tape it cannot use",
        ),
        (
            ConversationError::UnknownTape { width: 36 },
            "no printable height is known for 36 mm tape",
        ),
        (
            ConversationError::NotReady { faults },
            "the printer reports faults 04 10 and was sent no job",
        ),
        (
            ConversationError::StillPrinting,
            "the printer is still printing an earlier job and was sent no job",
        ),
        (
            ConversationError::MediaChanged {
                composed: TWELVE_MM,
                loaded: NINE_MM,
            },
            "the raster was composed for 76 printable dots at 180 dpi and the printer holds 52 at 180 dpi",
        ),
        (
            ConversationError::Faulted { faults },
            "the printer reported an error during the job, faults 04 10",
        ),
        (
            ConversationError::TurnedOff { job: JobSent::No },
            "the printer was turned off",
        ),
        (
            ConversationError::Malformed {
                bytes: vec![0; 10],
                job: JobSent::No,
            },
            "the printer sent 10 bytes that are not a status record",
        ),
        (
            ConversationError::TimedOut {
                limit: STATUS_REPLY_LIMIT,
                job: JobSent::No,
            },
            "the printer was silent for 3s",
        ),
    ] {
        assert_eq!(error.to_string(), message);
        assert!(std::error::Error::source(&error).is_none());
    }
}
