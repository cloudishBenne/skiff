use crate::protocol::{
    ClaspError, RequestFrame, RequestOp, ResponseStatus, TOKEN_LEN, clamp_max_bytes, read_response,
    write_request,
};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

/// Unix-socket client for a running Clasp broker.
#[derive(Clone, Debug)]
pub struct ClaspClient {
    socket_path: PathBuf,
    token: [u8; TOKEN_LEN],
    max_bytes: usize,
    io_timeout: Duration,
}

impl ClaspClient {
    #[must_use]
    pub fn new(socket_path: PathBuf, token: [u8; TOKEN_LEN], max_bytes: usize) -> Self {
        Self {
            socket_path,
            token,
            max_bytes: clamp_max_bytes(max_bytes),
            io_timeout: Duration::from_secs(5),
        }
    }

    /// Overrides the per-request connect/read/write timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    fn exchange(&self, op: RequestOp, payload: Vec<u8>) -> Result<Vec<u8>, ClaspError> {
        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(self.io_timeout))?;
        stream.set_write_timeout(Some(self.io_timeout))?;

        let req = RequestFrame {
            op,
            token: self.token,
            payload,
        };
        write_request(&mut stream, &req, self.max_bytes)?;
        let resp = read_response(&mut stream, self.max_bytes)?;

        match resp.status {
            ResponseStatus::Ok => Ok(resp.payload),
            ResponseStatus::Unauthorized => Err(ClaspError::Unauthorized),
            ResponseStatus::Denied => Err(ClaspError::Denied(
                "broker denied this operation (start broker with --allow-get for explicit reads)"
                    .to_owned(),
            )),
            ResponseStatus::PayloadTooLarge => Err(ClaspError::PayloadTooLarge {
                size: self.max_bytes.saturating_add(1),
                limit: self.max_bytes,
            }),
            ResponseStatus::BackendError => Err(ClaspError::ClipboardUnavailable(
                "broker clipboard backend failed".to_owned(),
            )),
            ResponseStatus::BadRequest => {
                Err(ClaspError::Protocol("broker rejected request".to_owned()))
            }
        }
    }

    /// Checks broker reachability and authentication.
    ///
    /// # Errors
    /// Returns [`ClaspError`] if connection or auth fails.
    pub fn ping(&self) -> Result<(), ClaspError> {
        let _ = self.exchange(RequestOp::Ping, Vec::new())?;
        Ok(())
    }

    /// Writes `data` to the broker's local clipboard.
    ///
    /// # Errors
    /// Returns [`ClaspError`] if payload exceeds bounds or broker fails.
    pub fn set(&self, data: &[u8]) -> Result<(), ClaspError> {
        if data.len() > self.max_bytes {
            return Err(ClaspError::PayloadTooLarge {
                size: data.len(),
                limit: self.max_bytes,
            });
        }
        let _ = self.exchange(RequestOp::Set, data.to_vec())?;
        Ok(())
    }

    /// Explicitly reads bytes from the broker's local clipboard.
    ///
    /// # Errors
    /// Returns [`ClaspError::Denied`] if broker is set-only, or other [`ClaspError`].
    pub fn get(&self) -> Result<Vec<u8>, ClaspError> {
        self.exchange(RequestOp::Get, Vec::new())
    }
}
