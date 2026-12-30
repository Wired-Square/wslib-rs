use std::{error::Error, io, sync::Arc};

use wslib_mcu_flash::error::FlashError;
use wslib_serial::SerialError;

use super::PortKey;
use crate::MonitorState;

/// A change of a port's line, told whether or not anyone is subscribed.
#[derive(Debug)]
#[non_exhaustive]
pub enum LineChange {
    Opened {
        key: PortKey,
        path: String,
    },
    /// The line went, or could not be opened, and is tried again; told once
    /// for as long as `state` stays the same, not at each try.
    Lost {
        key: PortKey,
        state: MonitorState,
        reason: LineError,
    },
}

/// Why a port has no line.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LineError {
    #[error("listing ports")]
    Listing(#[source] io::Error),
    /// No attached device answers to the port's key.
    #[error(transparent)]
    Missing(FlashError),
    #[error("open {path}")]
    Open { path: String, source: SerialError },
    #[error("read {path}")]
    Read { path: String, source: SerialError },
    #[error("read {path}: the line closed")]
    Closed { path: String },
    #[error("write {path}")]
    Write {
        path: String,
        source: Box<dyn Error + Send + Sync>,
    },
    #[error("reset {path}")]
    Reset {
        path: String,
        source: Box<dyn Error + Send + Sync>,
    },
}

pub(super) type OnLineChange = Arc<dyn Fn(LineChange) + Send + Sync>;
