use crate::opener::validate_open_url;
use crate::protocol::{
    ClaspError, MAX_OPEN_URL_BYTES, RequestFrame, RequestOp, ResponseStatus, TOKEN_LEN,
    WIRE_ERR_INVALID_URL, WIRE_ERR_OPEN_BUDGET_EXHAUSTED, WIRE_ERR_OPEN_DISABLED,
    WIRE_ERR_OPENER_FAILED, clamp_max_bytes, read_response, write_request,
};
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn current_euid() -> Option<u32> {
    fs::metadata("/proc/self").ok().map(|m| m.uid())
}

/// Verifies that the client socket path lives inside an owner-only `0700` real directory,
/// resolves any symlink strictly within that same directory, and points to a private `0600` socket.
///
/// Prevents sending the 32-byte session token or clipboard payload to an attacker-controlled socket.
///
/// # Errors
/// Returns [`ClaspError::InvalidConfig`] or [`ClaspError::Io`] if ownership, permissions, or
/// symlink containment fail validation.
pub fn verify_client_socket_trust(socket_path: &Path) -> Result<(), ClaspError> {
    let parent = socket_path.parent().ok_or_else(|| {
        ClaspError::InvalidConfig("socket path must include a parent directory".to_owned())
    })?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(ClaspError::InvalidConfig(format!(
            "refusing socket in non-directory or symlink parent {}",
            parent.display()
        )));
    }
    let parent_mode = parent_meta.permissions().mode() & 0o777;
    if (parent_mode & 0o077) != 0 {
        return Err(ClaspError::InvalidConfig(format!(
            "refusing socket in group/world-accessible directory {} (mode {:03o}; expected 0700)",
            parent.display(),
            parent_mode
        )));
    }
    if let Some(euid) = current_euid()
        && parent_meta.uid() != euid
    {
        return Err(ClaspError::InvalidConfig(format!(
            "refusing socket directory {} not owned by current user",
            parent.display()
        )));
    }

    let link_meta = fs::symlink_metadata(socket_path)?;
    let target_path = if link_meta.file_type().is_symlink() {
        let raw_target = fs::read_link(socket_path)?;
        let resolved = if raw_target.is_absolute() {
            raw_target
        } else {
            parent.join(raw_target)
        };
        let parent_canon = fs::canonicalize(parent)?;
        let target_parent = resolved.parent().ok_or_else(|| {
            ClaspError::InvalidConfig("socket symlink target has no parent".to_owned())
        })?;
        let target_parent_canon = fs::canonicalize(target_parent)?;
        if target_parent_canon != parent_canon {
            return Err(ClaspError::InvalidConfig(format!(
                "refusing socket symlink {} escaping private directory",
                socket_path.display()
            )));
        }
        resolved
    } else {
        socket_path.to_path_buf()
    };

    let sock_meta = fs::symlink_metadata(&target_path)?;
    if sock_meta.file_type().is_symlink() || !sock_meta.file_type().is_socket() {
        return Err(ClaspError::InvalidConfig(format!(
            "refusing non-socket path {}",
            target_path.display()
        )));
    }
    let sock_mode = sock_meta.permissions().mode() & 0o777;
    if (sock_mode & 0o077) != 0 {
        return Err(ClaspError::InvalidConfig(format!(
            "refusing group/world-accessible socket {} (mode {:03o}; expected 0600)",
            target_path.display(),
            sock_mode
        )));
    }
    if let Some(euid) = current_euid()
        && sock_meta.uid() != euid
    {
        return Err(ClaspError::InvalidConfig(format!(
            "refusing socket {} not owned by current user",
            target_path.display()
        )));
    }
    Ok(())
}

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

    fn exchange_with_timeout(
        &self,
        op: RequestOp,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>, ClaspError> {
        verify_client_socket_trust(&self.socket_path)?;
        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;

        let frame_limit = if op == RequestOp::Open {
            self.max_bytes.max(MAX_OPEN_URL_BYTES)
        } else {
            self.max_bytes
        };
        let req = RequestFrame {
            op,
            token: self.token,
            payload,
        };
        let resp = match write_request(&mut stream, &req, frame_limit) {
            Ok(()) => read_response(&mut stream, frame_limit)?,
            Err(err) => {
                let early_close = matches!(
                    &err,
                    ClaspError::Io(io_err)
                        if matches!(
                            io_err.kind(),
                            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                        )
                );
                if early_close {
                    match read_response(&mut stream, frame_limit) {
                        Ok(resp) => resp,
                        Err(_) => return Err(err),
                    }
                } else {
                    return Err(err);
                }
            }
        };

        match resp.status {
            ResponseStatus::Ok => Ok(resp.payload),
            ResponseStatus::Unauthorized => Err(ClaspError::Unauthorized),
            ResponseStatus::Denied => match resp.payload.as_slice() {
                b if b == WIRE_ERR_OPEN_DISABLED.as_bytes() => Err(ClaspError::Denied(format!(
                    "{WIRE_ERR_OPEN_DISABLED}: broker denied URL open (start broker with --allow-open)"
                ))),
                b if b == WIRE_ERR_OPEN_BUDGET_EXHAUSTED.as_bytes() => Err(ClaspError::Denied(
                    format!("{WIRE_ERR_OPEN_BUDGET_EXHAUSTED}: broker URL open budget exhausted"),
                )),
                _ => Err(ClaspError::Denied(
                    "broker denied this operation (start broker with --allow-get for explicit reads)"
                        .to_owned(),
                )),
            },
            ResponseStatus::PayloadTooLarge => Err(ClaspError::PayloadTooLarge {
                size: self.max_bytes.saturating_add(1),
                limit: self.max_bytes,
            }),
            ResponseStatus::BackendError => {
                if resp.payload.as_slice() == WIRE_ERR_OPENER_FAILED.as_bytes() {
                    Err(ClaspError::OpenerFailed(format!(
                        "{WIRE_ERR_OPENER_FAILED}: local OS URL opener failed"
                    )))
                } else {
                    Err(ClaspError::ClipboardUnavailable(
                        "broker clipboard backend failed".to_owned(),
                    ))
                }
            }
            ResponseStatus::BadRequest => {
                if resp.payload.as_slice() == WIRE_ERR_INVALID_URL.as_bytes() {
                    Err(ClaspError::InvalidUrl(format!(
                        "{WIRE_ERR_INVALID_URL}: broker rejected URL"
                    )))
                } else {
                    Err(ClaspError::Protocol("broker rejected request".to_owned()))
                }
            }
        }
    }

    fn exchange(&self, op: RequestOp, payload: Vec<u8>) -> Result<Vec<u8>, ClaspError> {
        self.exchange_with_timeout(op, payload, self.io_timeout)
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

    /// Reads existing clipboard bytes from the broker, combines them with `data` using
    /// [`crate::backend::combine_append_payload`], and writes the bounded result back.
    ///
    /// Fails closed with a clear [`ClaspError::Denied`] error if the broker denies `get`
    /// (for example on the default set-only broker or when `--max-gets` is exhausted);
    /// never silently overwrites existing clipboard content.
    ///
    /// # Errors
    /// Returns [`ClaspError::Denied`] if the broker denies `get`, [`ClaspError::PayloadTooLarge`]
    /// if `data` or the combined payload exceeds `max_bytes`, or transport/auth/backend errors.
    pub fn append(&self, data: &[u8]) -> Result<(), ClaspError> {
        if data.len() > self.max_bytes {
            return Err(ClaspError::PayloadTooLarge {
                size: data.len(),
                limit: self.max_bytes,
            });
        }
        let existing = match self.get() {
            Ok(bytes) => bytes,
            Err(ClaspError::Denied(_)) => return Err(append_get_denied_error()),
            Err(err) => return Err(err),
        };
        let combined = crate::backend::combine_append_payload(&existing, data, self.max_bytes)?;
        self.set(&combined)
    }

    /// Validates `url` locally and asks the broker to open it on the local client.
    ///
    /// # Errors
    /// Returns [`ClaspError::InvalidUrl`], [`ClaspError::Denied`], [`ClaspError::OpenerFailed`],
    /// or transport errors.
    pub fn open(&self, url: &str) -> Result<(), ClaspError> {
        validate_open_url(url)?;
        let open_timeout = self.io_timeout.max(Duration::from_secs(12));
        let _ =
            self.exchange_with_timeout(RequestOp::Open, url.as_bytes().to_vec(), open_timeout)?;
        Ok(())
    }
}

/// Returns the fail-closed error emitted when `--append` encounters a broker that denies `get`.
#[must_use]
pub fn append_get_denied_error() -> ClaspError {
    ClaspError::Denied(
        "clasp copy --append requires broker read permission, but broker denied `get` \
         (start broker with --allow-get and a sufficient --max-gets budget; refusing to overwrite clipboard)"
            .to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::{ClaspClient, verify_client_socket_trust};
    use crate::backend::{ClipboardBackend, MemoryClipboard};
    use crate::broker::{BrokerPolicy, start_background};
    use crate::protocol::{ClaspError, DEFAULT_MAX_BYTES, generate_token};
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use tempfile::tempdir;

    #[test]
    fn rejects_world_accessible_parent_and_escaping_socket_symlink() {
        let dir = tempdir().expect("tempdir");
        let sock = dir.path().join("clasp.sock");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
        let _listener = UnixListener::bind(&sock).unwrap();
        fs::set_permissions(&sock, Permissions::from_mode(0o600)).unwrap();

        assert!(matches!(
            verify_client_socket_trust(&sock),
            Err(ClaspError::InvalidConfig(_))
        ));

        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        assert!(verify_client_socket_trust(&sock).is_ok());

        // Same-directory symlink is allowed
        let local_link = dir.path().join("clasp-current.sock");
        symlink("clasp.sock", &local_link).unwrap();
        assert!(verify_client_socket_trust(&local_link).is_ok());

        // Escaping symlink to another directory is rejected
        let other = tempdir().expect("other");
        fs::set_permissions(other.path(), Permissions::from_mode(0o700)).unwrap();
        let other_sock = other.path().join("evil.sock");
        let _other_listener = UnixListener::bind(&other_sock).unwrap();
        fs::set_permissions(&other_sock, Permissions::from_mode(0o600)).unwrap();

        let escape_link = dir.path().join("escape.sock");
        symlink(&other_sock, &escape_link).unwrap();
        assert!(matches!(
            verify_client_socket_trust(&escape_link),
            Err(ClaspError::InvalidConfig(_))
        ));
    }

    #[test]
    fn client_append_succeeds_with_allow_get_and_fails_closed_when_denied() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();

        // 1. Set-only broker: append must fail closed without overwriting existing content.
        let denied_sock = dir.path().join("denied.sock");
        let tok = generate_token().expect("token");
        let denied_clip = Arc::new(MemoryClipboard::with_bytes(b"keep-me"));
        let denied_handle = start_background(
            denied_sock.clone(),
            BrokerPolicy::set_only(tok),
            Arc::clone(&denied_clip) as Arc<dyn ClipboardBackend>,
        )
        .expect("start set-only broker");

        let denied_client = ClaspClient::new(denied_sock, tok, DEFAULT_MAX_BYTES);
        let err = denied_client.append(b"new-text").unwrap_err();
        assert!(matches!(err, ClaspError::Denied(_)));
        assert!(err.to_string().contains("--allow-get"));
        assert!(err.to_string().contains("refusing to overwrite"));
        assert_eq!(denied_clip.snapshot(), b"keep-me");
        denied_handle.shutdown();

        // 2. Broker with allow_get=true and max_gets=2: empty -> first -> second -> 3rd fails closed.
        let allow_sock = dir.path().join("allow.sock");
        let allow_clip = Arc::new(MemoryClipboard::default());
        let mut policy = BrokerPolicy::set_only(tok);
        policy.allow_get = true;
        policy.max_gets = Some(2);
        let allow_handle = start_background(
            allow_sock.clone(),
            policy,
            Arc::clone(&allow_clip) as Arc<dyn ClipboardBackend>,
        )
        .expect("start allow-get broker");

        let allow_client = ClaspClient::new(allow_sock, tok, DEFAULT_MAX_BYTES);
        allow_client.append(b"first\n").expect("append onto empty");
        assert_eq!(allow_clip.snapshot(), b"first\n");

        allow_client
            .append(b"second")
            .expect("append onto existing");
        assert_eq!(allow_clip.snapshot(), b"first\n\nsecond");

        // Budget exhausted: fails closed without overwriting.
        let exhausted = allow_client.append(b"third").unwrap_err();
        assert!(matches!(exhausted, ClaspError::Denied(_)));
        assert_eq!(allow_clip.snapshot(), b"first\n\nsecond");
        allow_handle.shutdown();
    }
}
