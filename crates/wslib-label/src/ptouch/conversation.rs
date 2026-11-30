use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::time::Duration;

use super::{
    Faults, Head, JobError, JobOptions, Notification, STATUS_LENGTH, Status, StatusError,
    StatusPhase, StatusType, eject, job, status_request,
};
use crate::{Failure, FailureKind, JobSent, Media, Phase, Raster};

/// How long a printer has to answer a status request.
pub const STATUS_REPLY_LIMIT: Duration = Duration::from_secs(3);
/// The part of a job's time limit that its length does not change.
pub const JOB_FIXED_LIMIT: Duration = Duration::from_secs(20);
/// The part of a job's time limit allowed for each dot it feeds: its raster's length and the margin at each end.
pub const JOB_PER_DOT_LIMIT: Duration = Duration::from_millis(25);
/// How long a head may cool before silence is a timeout, or ends the wait for ready once printing completed.
pub const COOLING_LIMIT: Duration = Duration::from_secs(120);
/// How long a printer has to report ready once printing completed; silence past it still finishes the job.
pub const READY_LIMIT: Duration = Duration::from_secs(1);
/// How long records already waiting are read for when a send was abandoned at its deadline.
pub const UNREAD_LIMIT: Duration = Duration::from_millis(100);

const MARGINS: u32 = 2;

/// What a conversation needs done next.
///
/// Every deadline is a time elapsed since the conversation began.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Send these bytes to the printer, giving up at the deadline.
    Send {
        /// The bytes to send.
        bytes: Vec<u8>,
        /// When to stop trying to send them.
        deadline: Duration,
    },
    /// Tell the consumer the print has reached this phase.
    Report(Phase),
    /// Wait for bytes from the printer until the deadline.
    Wait {
        /// When to stop waiting.
        deadline: Duration,
    },
    /// The conversation is over, with the status the printer answered before any job.
    Finished(Result<Status, ConversationError>),
}

/// Why a conversation with a printer did not finish.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConversationError {
    /// The printer holds no tape; no job was sent.
    NoTape,
    /// The printer holds tape it reports as one it cannot use; no job was sent.
    IncompatibleTape,
    /// No printable height is known for the tape; no job was sent.
    UnknownTape {
        /// The tape width the printer reported, in millimetres.
        width: u8,
    },
    /// The printer reported faults other than no tape before the job; no job was sent.
    NotReady {
        /// The faults reported.
        faults: Faults,
    },
    /// The printer's reply, or the last phase change before it, says an earlier job is still printing; no job was sent, and a consumer retries once it has finished.
    StillPrinting,
    /// The printer holds media of other printable dots or resolution than the raster was composed for; no job was sent.
    MediaChanged {
        /// The media the raster was composed for.
        composed: Media,
        /// The media the printer holds now.
        loaded: Media,
    },
    /// The printer reported an error after the job was sent, whether or not it had reported printing completed.
    Faulted {
        /// The faults reported, empty when the printer named none.
        faults: Faults,
    },
    /// The printer was turned off.
    TurnedOff {
        /// Whether any of the job may have been sent before.
        job: JobSent,
    },
    /// The printer sent bytes that are not a status record.
    Malformed {
        /// The bytes sent.
        bytes: Vec<u8>,
        /// Whether any of the job may have been sent before.
        job: JobSent,
    },
    /// The printer stayed silent past a deadline.
    TimedOut {
        /// How long the printer had.
        limit: Duration,
        /// Whether any of the job may have been sent before.
        job: JobSent,
    },
}

impl fmt::Display for ConversationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTape => f.write_str("the printer holds no tape"),
            Self::IncompatibleTape => f.write_str("the printer holds tape it cannot use"),
            Self::UnknownTape { width } => {
                write!(f, "no printable height is known for {width} mm tape")
            }
            Self::NotReady { faults } => {
                let [first, second] = faults.raw();
                write!(
                    f,
                    "the printer reports faults {first:02x} {second:02x} and was sent no job"
                )
            }
            Self::StillPrinting => {
                f.write_str("the printer is still printing an earlier job and was sent no job")
            }
            Self::MediaChanged { composed, loaded } => write!(
                f,
                "the raster was composed for {} printable dots at {} dpi and the printer holds {} at {} dpi",
                composed.printable_dots,
                composed.dots_per_inch,
                loaded.printable_dots,
                loaded.dots_per_inch
            ),
            Self::Faulted { faults } => {
                let [first, second] = faults.raw();
                write!(
                    f,
                    "the printer reported an error during the job, faults {first:02x} {second:02x}"
                )
            }
            Self::TurnedOff { .. } => f.write_str("the printer was turned off"),
            Self::Malformed { bytes, .. } => write!(
                f,
                "the printer sent {} bytes that are not a status record",
                bytes.len()
            ),
            Self::TimedOut { limit, .. } => write!(f, "the printer was silent for {limit:?}"),
        }
    }
}

impl Error for ConversationError {}

impl Failure for ConversationError {
    fn kind(&self) -> FailureKind {
        match self {
            Self::NoTape
            | Self::IncompatibleTape
            | Self::UnknownTape { .. }
            | Self::NotReady { .. }
            | Self::Faulted { .. } => FailureKind::NeedsAttention,
            Self::StillPrinting => FailureKind::Busy,
            Self::MediaChanged { .. } => FailureKind::MediaMismatch,
            Self::TurnedOff { .. } => FailureKind::Unavailable,
            Self::Malformed { .. } | Self::TimedOut { .. } => FailureKind::Other,
        }
    }

    fn job(&self) -> JobSent {
        match self {
            Self::NoTape
            | Self::IncompatibleTape
            | Self::UnknownTape { .. }
            | Self::NotReady { .. }
            | Self::StillPrinting
            | Self::MediaChanged { .. } => JobSent::No,
            Self::Faulted { .. } => JobSent::Maybe,
            Self::TurnedOff { job } | Self::Malformed { job, .. } | Self::TimedOut { job, .. } => {
                *job
            }
        }
    }
}

impl From<StatusError> for ConversationError {
    fn from(error: StatusError) -> Self {
        match error {
            StatusError::NoTape => Self::NoTape,
            StatusError::IncompatibleTape => Self::IncompatibleTape,
            StatusError::UnknownTape { width } => Self::UnknownTape { width },
            StatusError::NotStatus { header } => Self::Malformed {
                bytes: header.to_vec(),
                job: JobSent::No,
            },
        }
    }
}

#[derive(Debug)]
struct Job {
    bytes: Vec<u8>,
    composed: Option<Media>,
    limit: Duration,
}

#[derive(Debug, Clone, Copy)]
enum Stage {
    Unsent,
    Asked,
    Accepted(Status),
    Started(Status),
    Printing(Status),
    Completed(Status),
}

/// One exchange with a printer, with no transport and no clock of its own.
///
/// The transport calls [`step`](Self::step) with the time elapsed since the
/// conversation began, does what the [`Step`] says, hands every transfer it
/// reads to [`received`](Self::received), and repeats until
/// [`Step::Finished`].
#[derive(Debug)]
pub struct Conversation {
    head: Head,
    job: Option<Job>,
    stage: Stage,
    steps: VecDeque<Step>,
    outcome: Option<Result<Status, ConversationError>>,
    deadline: Duration,
    limit: Duration,
    earlier_printing: bool,
    unread: bool,
    abandoned: bool,
}

impl Conversation {
    /// A conversation that asks a printer on `head` for its status and sends no job.
    pub fn status(head: Head) -> Self {
        Self::new(head, None)
    }

    /// A conversation that prints `raster` on `head`.
    ///
    /// The printer is asked for its status first, and is sent no job while it
    /// holds no tape, holds tape it cannot use or of unknown width, reports a
    /// fault, is still printing an earlier job, or holds media of other
    /// printable dots or resolution than the raster was composed for; the
    /// first of those that holds is the error. The tape's width takes no part
    /// in that comparison.
    pub fn print(raster: &Raster, head: Head, options: JobOptions) -> Result<Self, JobError> {
        let fed = u32::try_from(raster.length())
            .unwrap_or(u32::MAX)
            .saturating_add(MARGINS.saturating_mul(u32::from(options.margin_dots)));
        let job = Job {
            bytes: job(raster, head, options)?,
            composed: Some(raster.media()),
            limit: JOB_FIXED_LIMIT.saturating_add(JOB_PER_DOT_LIMIT.saturating_mul(fed)),
        };
        Ok(Self::new(head, Some(job)))
    }

    /// A conversation that cuts out whatever label waits in a printer on `head`.
    pub fn eject(head: Head) -> Self {
        let job = Job {
            bytes: eject(),
            composed: None,
            limit: JOB_FIXED_LIMIT,
        };
        Self::new(head, Some(job))
    }

    fn new(head: Head, job: Option<Job>) -> Self {
        Self {
            head,
            job,
            stage: Stage::Unsent,
            steps: VecDeque::new(),
            outcome: None,
            deadline: Duration::ZERO,
            limit: Duration::ZERO,
            earlier_printing: false,
            unread: false,
            abandoned: false,
        }
    }

    /// What to do next, `elapsed` after the conversation began.
    ///
    /// Bytes from a [`Step::Send`] count as sent, or as abandoned at their
    /// deadline, by the next call. A send abandoned at its deadline is
    /// followed by one [`Step::Wait`] of [`UNREAD_LIMIT`], so a record the
    /// printer sent while it took no bytes is read before the silence is a
    /// timeout; only a fault, an error record or a turned-off record read in
    /// that wait changes the outcome.
    pub fn step(&mut self, elapsed: Duration) -> Step {
        loop {
            if let Some(step) = self.steps.pop_front() {
                if matches!(step, Step::Send { .. }) {
                    self.unread = true;
                    self.abandoned = false;
                    if let Stage::Accepted(reply) = self.stage {
                        self.stage = Stage::Started(reply);
                    }
                }
                return step;
            }
            if let Some(outcome) = &self.outcome {
                return Step::Finished(outcome.clone());
            }
            match self.stage {
                Stage::Unsent => {
                    self.stage = Stage::Asked;
                    self.arm(elapsed, STATUS_REPLY_LIMIT);
                    self.steps.push_back(Step::Send {
                        bytes: status_request(),
                        deadline: self.deadline,
                    });
                }
                _ if elapsed < self.deadline => {
                    self.unread = false;
                    return Step::Wait {
                        deadline: self.deadline,
                    };
                }
                _ if self.unread => {
                    self.unread = false;
                    self.abandoned = true;
                    self.deadline = elapsed.saturating_add(UNREAD_LIMIT);
                }
                Stage::Completed(reply) => self.finish(reply),
                _ => self.fail(ConversationError::TimedOut {
                    limit: self.limit,
                    job: self.job_sent(),
                }),
            }
        }
    }

    /// Takes the bytes of one transfer read from the printer, `elapsed` after the conversation began.
    ///
    /// A transfer is whole status records; one that is not, or a record with
    /// another header, ends the conversation as
    /// [`ConversationError::Malformed`]. Bytes received before the first
    /// [`step`](Self::step) are what an earlier operation left: they fail
    /// nothing, and only their phase changes and completions are kept, to
    /// tell whether an earlier job is still printing. Records that follow an
    /// accepted reply before the job's [`Step::Send`] has been returned are
    /// an earlier operation's too.
    pub fn received(&mut self, bytes: &[u8], elapsed: Duration) {
        for record in bytes.chunks(STATUS_LENGTH) {
            if self.outcome.is_some() {
                return;
            }
            let status = <&[u8; STATUS_LENGTH]>::try_from(record)
                .ok()
                .and_then(|record| Status::parse(record).ok());
            match (status, self.stage) {
                (Some(status), _) => self.record(status, elapsed),
                (None, Stage::Unsent) => {}
                (None, _) => self.fail(ConversationError::Malformed {
                    bytes: record.to_vec(),
                    job: self.job_sent(),
                }),
            }
        }
    }

    fn record(&mut self, status: Status, elapsed: Duration) {
        let errored = status.status_type == StatusType::ErrorOccurred || !status.faults.is_empty();
        match (self.stage, status.status_type) {
            (Stage::Unsent | Stage::Accepted(_), StatusType::TurnedOff) => {}
            (Stage::Unsent, _) => self.earlier(status),
            (_, StatusType::TurnedOff) => self.fail(ConversationError::TurnedOff {
                job: self.job_sent(),
            }),
            (Stage::Asked, StatusType::Reply) => self.replied(status, elapsed),
            (Stage::Asked, _) => self.earlier(status),
            (Stage::Accepted(_), _) => {
                self.earlier(status);
                if self.earlier_printing {
                    self.fail(ConversationError::StillPrinting);
                }
            }
            _ if errored => self.fail(ConversationError::Faulted {
                faults: status.faults,
            }),
            _ if self.abandoned => {}
            (stage, StatusType::Notification) => match status.notification {
                Some(Notification::CoolingStarted) => self.extend(elapsed, COOLING_LIMIT),
                Some(Notification::CoolingFinished) => {
                    let job = self.job.as_ref().map_or(self.limit, |job| job.limit);
                    let limit = match stage {
                        Stage::Completed(_) => READY_LIMIT,
                        _ => job,
                    };
                    self.arm(elapsed, limit);
                }
                _ => {}
            },
            (Stage::Started(reply), StatusType::PhaseChange)
                if status.phase == StatusPhase::Printing =>
            {
                self.stage = Stage::Printing(reply);
                self.steps.push_back(Step::Report(Phase::Printing));
            }
            (Stage::Printing(reply), StatusType::PrintingCompleted) => {
                self.stage = Stage::Completed(reply);
                self.arm(elapsed, READY_LIMIT);
            }
            (Stage::Completed(reply), StatusType::PhaseChange)
                if status.phase == StatusPhase::Ready =>
            {
                self.finish(reply);
            }
            _ => {}
        }
    }

    /// Whether any of the job may have been handed out yet: [`JobSent::Maybe`] once its [`Step::Send`] has been returned.
    ///
    /// A transport answers its own transfer errors with this.
    pub fn job_sent(&self) -> JobSent {
        match self.stage {
            Stage::Unsent | Stage::Asked | Stage::Accepted(_) => JobSent::No,
            Stage::Started(_) | Stage::Printing(_) | Stage::Completed(_) => JobSent::Maybe,
        }
    }

    fn earlier(&mut self, status: Status) {
        match (status.status_type, status.phase) {
            (StatusType::PhaseChange, StatusPhase::Printing) => self.earlier_printing = true,
            (StatusType::PhaseChange, StatusPhase::Ready) | (StatusType::PrintingCompleted, _) => {
                self.earlier_printing = false;
            }
            _ => {}
        }
    }

    fn replied(&mut self, reply: Status, elapsed: Duration) {
        let Some(job) = &mut self.job else {
            return self.finish(reply);
        };
        let loaded = match reply.media(self.head) {
            Ok(loaded) => loaded,
            Err(error) => return self.fail(error.into()),
        };
        if !reply.faults.is_empty() {
            return self.fail(ConversationError::NotReady {
                faults: reply.faults,
            });
        }
        if reply.phase == StatusPhase::Printing || self.earlier_printing {
            return self.fail(ConversationError::StillPrinting);
        }
        if let Some(composed) = job.composed.filter(|composed| !composed.same_dots(loaded)) {
            return self.fail(ConversationError::MediaChanged { composed, loaded });
        }
        let mut bytes = status_request();
        bytes.append(&mut job.bytes);
        let limit = job.limit;
        self.stage = Stage::Accepted(reply);
        self.arm(elapsed, limit);
        self.steps.push_back(Step::Report(Phase::Sending));
        self.steps.push_back(Step::Send {
            bytes,
            deadline: self.deadline,
        });
    }

    fn arm(&mut self, elapsed: Duration, limit: Duration) {
        self.limit = limit;
        self.deadline = elapsed.saturating_add(limit);
    }

    fn extend(&mut self, elapsed: Duration, limit: Duration) {
        if elapsed.saturating_add(limit) > self.deadline {
            self.arm(elapsed, limit);
        }
    }

    fn finish(&mut self, reply: Status) {
        if self.job.is_some() {
            self.steps.push_back(Step::Report(Phase::Done));
        }
        self.outcome = Some(Ok(reply));
    }

    fn fail(&mut self, error: ConversationError) {
        self.steps.clear();
        self.outcome = Some(Err(error));
    }
}
