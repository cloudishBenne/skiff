#![forbid(unsafe_code)]

pub mod bench;
pub mod guard;
pub mod protocol;
pub mod proxy;
pub mod queue;
pub mod transport;

use std::fmt;
use std::io;

/// Unified error type for `koda-quick-tts` operations.
#[derive(Debug)]
pub enum TtsError {
    /// Input failed validation (length, control characters, unknown voice).
    Validation(&'static str),
    /// Invalid configuration or unsafe filesystem permissions.
    InvalidConfig(String),
    /// Wire protocol framing or serialization error.
    Protocol(String),
    /// Underlying delivery transport failed.
    Transport(String),
    /// I/O error.
    Io(io::Error),
}

impl TtsError {
    /// Returns a compact machine-readable error token matching the bridge contract where applicable.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::Validation(code) => code,
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Transport(_) => "TTS_TRANSPORT_FAILED",
            Self::Io(_) => "IO_ERROR",
        }
    }
}

impl fmt::Display for TtsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(code) => f.write_str(code),
            Self::InvalidConfig(msg) | Self::Protocol(msg) | Self::Transport(msg) => {
                f.write_str(msg)
            }
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for TtsError {}

impl From<io::Error> for TtsError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
