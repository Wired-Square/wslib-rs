//! A geocoder for tests, answering what it is told to.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::{Attribution, Candidate, Error, Geocoder, Lookup, Query};

type Answer = Box<dyn Fn() -> Result<Vec<Candidate>, Error> + Send>;

/// A [`Geocoder`] that contacts nothing; clones share its answer and its record.
///
/// ```
/// use wslib_geocode::{Error, testing::FakeGeocoder};
///
/// let fake = FakeGeocoder::new();
/// fake.fail_with(|| Error::TimedOut(Box::new(std::io::Error::from(std::io::ErrorKind::TimedOut))));
/// ```
#[derive(Clone)]
pub struct FakeGeocoder {
    state: Arc<Mutex<State>>,
}

struct State {
    answer: Answer,
    queries: Vec<Query>,
}

impl FakeGeocoder {
    /// A fake that finds nothing until told otherwise.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                answer: Box::new(|| Ok(Vec::new())),
                queries: Vec::new(),
            })),
        }
    }

    /// Answers each lookup from now on with `candidates`, up to the query's limit.
    pub fn answer_with(&self, candidates: Vec<Candidate>) {
        self.state().answer = Box::new(move || Ok(candidates.clone()));
    }

    /// Fails each lookup from now on with the error `make` makes.
    pub fn fail_with(&self, make: impl Fn() -> Error + Send + 'static) {
        self.state().answer = Box::new(move || Err(make()));
    }

    /// The queries asked so far, oldest first.
    pub fn queries(&self) -> Vec<Query> {
        self.state().queries.clone()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for FakeGeocoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Geocoder for FakeGeocoder {
    fn attribution(&self) -> Attribution {
        Attribution {
            text: "Example data",
            link: "https://example.com/attribution",
        }
    }

    fn geocode<'a>(&'a self, query: &'a Query) -> Lookup<'a> {
        Box::pin(async move {
            let mut state = self.state();
            state.queries.push(query.clone());
            let mut candidates = (state.answer)()?;
            candidates.truncate(query.limit().into());
            Ok(candidates)
        })
    }
}

impl fmt::Debug for FakeGeocoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeGeocoder").finish_non_exhaustive()
    }
}
