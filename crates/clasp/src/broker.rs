use crate::backend::ClipboardBackend;
use crate::protocol::{
    ClaspError, DEFAULT_MAX_BYTES, RequestOp, ResponseFrame, ResponseStatus, TOKEN_LEN,
    clamp_max_bytes, ct_eq, read_request_header, read_request_payload, write_response,
};
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_CONCURRENT_HANDLERS: usize = 8;
const HEADER_DEADLINE: Duration = Duration::from_secs(2);

/// Security and resource policy for a Clasp Unix-socket broker.
#[derive(Clone, Debug)]
pub struct BrokerPolicy {
    /// Whether remote `GET` requests are permitted. Defaults to `false` (set-only).
    pub allow_get: bool,
    /// Mandatory positive finite budget whenever `allow_get == true`.
    pub max_gets: Option<u32>,
    /// Maximum payload size in bytes (clamped to `1..=HARD_MAX_BYTES`).
    pub max_bytes: usize,
    /// Per-session 32-byte shared authentication token.
    pub token: [u8; TOKEN_LEN],
    /// Absolute per-request deadline covering header + payload + response.
    pub io_timeout: Duration,
}

impl BrokerPolicy {
    /// Creates a secure default set-only policy with the provided session token.
    #[must_use]
    pub fn set_only(token: [u8; TOKEN_LEN]) -> Self {
        Self {
            allow_get: false,
            max_gets: None,
            max_bytes: DEFAULT_MAX_BYTES,
            token,
            io_timeout: Duration::from_secs(5),
        }
    }

    /// Validates security invariants: `allow_get` requires a positive finite `max_gets` budget.
    ///
    /// # Errors
    /// Returns [`ClaspError::InvalidConfig`] if `allow_get` is enabled without a positive `max_gets`.
    pub fn validate(&self) -> Result<(), ClaspError> {
        if self.allow_get {
            match self.max_gets {
                Some(n) if n > 0 => {}
                _ => {
                    return Err(ClaspError::InvalidConfig(
                        "allow_get=true requires a positive finite max_gets budget (e.g. --max-gets 1)"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Handle to a background Clasp broker thread. Cleans up the Unix socket on `Drop`.
pub struct BrokerHandle {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl BrokerHandle {
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Gracefully stops the background broker and removes its socket file.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for BrokerHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Ensures the parent directory exists and is strictly owner-only (`0700`) without mutating
/// pre-existing directory permissions.
fn verify_or_create_private_parent(parent: &Path) -> Result<(), ClaspError> {
    if parent.as_os_str().is_empty() {
        return Err(ClaspError::InvalidConfig(
            "socket path must have a private parent directory".to_owned(),
        ));
    }
    if parent.exists() {
        let meta = fs::symlink_metadata(parent)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(ClaspError::InvalidConfig(format!(
                "socket parent {} must be a real directory (not a symlink)",
                parent.display()
            )));
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(ClaspError::InvalidConfig(format!(
                "refusing to bind in group/world-accessible directory {} (mode {:03o}); use an owner-only 0700 directory",
                parent.display(),
                mode
            )));
        }
        return Ok(());
    }
    let mut builder = DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(parent)?;
    // Verify resulting leaf permissions are owner-only even under unexpected umask.
    let meta = fs::symlink_metadata(parent)?;
    if (meta.permissions().mode() & 0o077) != 0 {
        fs::set_permissions(parent, Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Safely binds a mode-`0600` Unix socket inside an owner-only `0700` directory.
/// Rejects symlinks, regular files, and live sockets without deleting unrelated files.
fn bind_secure_socket(socket_path: &Path) -> Result<UnixListener, ClaspError> {
    let parent = socket_path.parent().ok_or_else(|| {
        ClaspError::InvalidConfig("socket path must include a parent directory".to_owned())
    })?;
    verify_or_create_private_parent(parent)?;

    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(ClaspError::InvalidConfig(format!(
                    "refusing to replace non-socket path {}",
                    socket_path.display()
                )));
            }
            // Refuse to steal a live broker socket; only remove a stale socket.
            match UnixStream::connect(socket_path) {
                Ok(_) => {
                    return Err(ClaspError::InvalidConfig(format!(
                        "socket {} is already served by a live broker",
                        socket_path.display()
                    )));
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    fs::remove_file(socket_path)?;
                }
                Err(err) => return Err(ClaspError::Io(err)),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(ClaspError::Io(err)),
    }

    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Wraps a `UnixStream` with an absolute deadline so slowloris trickling cannot reset timeouts.
struct DeadlineReader<'a> {
    stream: &'a mut UnixStream,
    deadline: Instant,
}

impl io::Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request deadline exceeded",
            ));
        }
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.read(buf)
    }
}

fn handle_connection(
    mut stream: UnixStream,
    policy: &BrokerPolicy,
    backend: &dyn ClipboardBackend,
    gets_used: &AtomicU32,
) {
    let started = Instant::now();
    let header_deadline = started + HEADER_DEADLINE.min(policy.io_timeout);
    let total_deadline = started + policy.io_timeout;
    let max_bytes = clamp_max_bytes(policy.max_bytes);

    let response = {
        let mut hdr_reader = DeadlineReader {
            stream: &mut stream,
            deadline: header_deadline,
        };
        match read_request_header(&mut hdr_reader, max_bytes) {
            Ok(header) => {
                if ct_eq(&header.token, &policy.token) {
                    match header.op {
                        RequestOp::Ping => ResponseFrame {
                            status: ResponseStatus::Ok,
                            payload: Vec::new(),
                        },
                        RequestOp::Get => handle_get(policy, backend, gets_used, max_bytes),
                        RequestOp::Set => {
                            let mut body_reader = DeadlineReader {
                                stream: &mut stream,
                                deadline: total_deadline,
                            };
                            match read_request_payload(
                                &mut body_reader,
                                header.payload_len,
                                max_bytes,
                            ) {
                                Ok(payload) => match backend.set(&payload) {
                                    Ok(()) => ResponseFrame {
                                        status: ResponseStatus::Ok,
                                        payload: Vec::new(),
                                    },
                                    Err(ClaspError::PayloadTooLarge { .. }) => ResponseFrame {
                                        status: ResponseStatus::PayloadTooLarge,
                                        payload: Vec::new(),
                                    },
                                    Err(_) => ResponseFrame {
                                        status: ResponseStatus::BackendError,
                                        payload: Vec::new(),
                                    },
                                },
                                Err(ClaspError::PayloadTooLarge { .. }) => ResponseFrame {
                                    status: ResponseStatus::PayloadTooLarge,
                                    payload: Vec::new(),
                                },
                                Err(_) => ResponseFrame {
                                    status: ResponseStatus::BadRequest,
                                    payload: Vec::new(),
                                },
                            }
                        }
                    }
                } else {
                    ResponseFrame {
                        status: ResponseStatus::Unauthorized,
                        payload: Vec::new(),
                    }
                }
            }
            Err(ClaspError::PayloadTooLarge { .. }) => ResponseFrame {
                status: ResponseStatus::PayloadTooLarge,
                payload: Vec::new(),
            },
            Err(_) => ResponseFrame {
                status: ResponseStatus::BadRequest,
                payload: Vec::new(),
            },
        }
    };

    let write_rem = total_deadline.saturating_duration_since(Instant::now());
    if !write_rem.is_zero() {
        let _ = stream.set_write_timeout(Some(write_rem));
        let _ = write_response(&mut stream, &response, max_bytes);
    }
}

fn handle_get(
    policy: &BrokerPolicy,
    backend: &dyn ClipboardBackend,
    gets_used: &AtomicU32,
    max_bytes: usize,
) -> ResponseFrame {
    if !policy.allow_get {
        return ResponseFrame {
            status: ResponseStatus::Denied,
            payload: Vec::new(),
        };
    }
    let Some(budget) = policy.max_gets.filter(|&n| n > 0) else {
        return ResponseFrame {
            status: ResponseStatus::Denied,
            payload: Vec::new(),
        };
    };
    let mut current = gets_used.load(Ordering::SeqCst);
    loop {
        if current >= budget {
            return ResponseFrame {
                status: ResponseStatus::Denied,
                payload: Vec::new(),
            };
        }
        match gets_used.compare_exchange(current, current + 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => break,
            Err(actual) => current = actual,
        }
    }
    match backend.get(max_bytes) {
        Ok(bytes) => ResponseFrame {
            status: ResponseStatus::Ok,
            payload: bytes,
        },
        Err(ClaspError::PayloadTooLarge { .. }) => ResponseFrame {
            status: ResponseStatus::PayloadTooLarge,
            payload: Vec::new(),
        },
        Err(_) => ResponseFrame {
            status: ResponseStatus::BackendError,
            payload: Vec::new(),
        },
    }
}

struct ActiveConnGuard(Arc<AtomicUsize>);
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn dispatch_bounded(
    stream: UnixStream,
    policy: Arc<BrokerPolicy>,
    backend: Arc<dyn ClipboardBackend>,
    gets_used: Arc<AtomicU32>,
    active: Arc<AtomicUsize>,
) {
    let prev = active.fetch_add(1, Ordering::SeqCst);
    if prev >= MAX_CONCURRENT_HANDLERS {
        active.fetch_sub(1, Ordering::SeqCst);
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return;
    }
    let guard = ActiveConnGuard(active);
    let _ = thread::spawn(move || {
        let _guard = guard;
        let _ = stream.set_nonblocking(false);
        handle_connection(stream, &policy, backend.as_ref(), &gets_used);
    });
}

/// Starts a Clasp broker on a background thread with bounded concurrent request handlers
/// and returns a RAII [`BrokerHandle`].
///
/// # Errors
/// Returns [`ClaspError::InvalidConfig`] or [`ClaspError::Io`].
pub fn start_background(
    socket_path: PathBuf,
    policy: BrokerPolicy,
    backend: Arc<dyn ClipboardBackend>,
) -> Result<BrokerHandle, ClaspError> {
    policy.validate()?;
    let listener = bind_secure_socket(&socket_path)?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let policy = Arc::new(policy);
    let gets_used = Arc::new(AtomicU32::new(0));
    let active = Arc::new(AtomicUsize::new(0));

    let thread = thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    dispatch_bounded(
                        stream,
                        Arc::clone(&policy),
                        Arc::clone(&backend),
                        Arc::clone(&gets_used),
                        Arc::clone(&active),
                    );
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    });

    Ok(BrokerHandle {
        socket_path,
        stop,
        thread: Some(thread),
    })
}

struct SocketCleanup<'a>(&'a Path);
impl Drop for SocketCleanup<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
    }
}

/// Runs a Clasp broker in the foreground with bounded concurrency until interrupted.
///
/// # Errors
/// Returns [`ClaspError::InvalidConfig`] or [`ClaspError::Io`].
pub fn serve_forever(
    socket_path: &Path,
    policy: BrokerPolicy,
    backend: &Arc<dyn ClipboardBackend>,
) -> Result<(), ClaspError> {
    policy.validate()?;
    let listener = bind_secure_socket(socket_path)?;
    let policy = Arc::new(policy);
    let gets_used = Arc::new(AtomicU32::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let _cleanup = SocketCleanup(socket_path);

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => dispatch_bounded(
                stream,
                Arc::clone(&policy),
                Arc::clone(backend),
                Arc::clone(&gets_used),
                Arc::clone(&active),
            ),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => break,
            Err(err) => return Err(ClaspError::Io(err)),
        }
    }
    Ok(())
}

/// Verifies that an opened file descriptor belongs to the current user (best-effort on Unix)
/// and has no group/world access bits (`0o077`).
///
/// # Errors
/// Returns [`ClaspError::InvalidConfig`] if the file is group/world-accessible or not regular.
pub fn verify_private_file_metadata(path: &Path, meta: &fs::Metadata) -> Result<(), ClaspError> {
    if !meta.is_file() {
        return Err(ClaspError::InvalidConfig(format!(
            "{} must be a regular file",
            path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(ClaspError::InvalidConfig(format!(
            "{} has unsafe permissions {:03o} (must be 0600)",
            path.display(),
            mode
        )));
    }
    let sym = fs::symlink_metadata(path)?;
    if sym.file_type().is_symlink() || sym.dev() != meta.dev() || sym.ino() != meta.ino() {
        return Err(ClaspError::InvalidConfig(format!(
            "{} must not be a symlink",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{BrokerPolicy, start_background};
    use crate::backend::MemoryClipboard;
    use crate::client::ClaspClient;
    use crate::protocol::{ClaspError, DEFAULT_MAX_BYTES, generate_token};
    use std::fs::{self, Permissions};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tempfile::tempdir;

    #[test]
    fn set_only_policy_denies_remote_get_and_enforces_token() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("clasp.sock");
        let tok = generate_token().expect("token");
        let clip = Arc::new(MemoryClipboard::with_bytes(b"secret-local"));
        let handle = start_background(
            sock.clone(),
            BrokerPolicy::set_only(tok),
            Arc::clone(&clip) as Arc<dyn crate::backend::ClipboardBackend>,
        )
        .expect("start broker");

        let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let client = ClaspClient::new(sock.clone(), tok, DEFAULT_MAX_BYTES);
        client.ping().expect("ping ok");
        assert!(matches!(client.get(), Err(ClaspError::Denied(_))));
        client.set(b"remote-write").expect("set ok");
        assert_eq!(clip.snapshot(), b"remote-write");

        let wrong_tok = [0xff_u8; 32];
        let bad_client = ClaspClient::new(sock, wrong_tok, DEFAULT_MAX_BYTES);
        assert!(matches!(bad_client.ping(), Err(ClaspError::Unauthorized)));

        handle.shutdown();
    }

    #[test]
    fn rejects_unbounded_allow_get_without_max_gets_budget() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("clasp.sock");
        let tok = generate_token().expect("token");
        let mut policy = BrokerPolicy::set_only(tok);
        policy.allow_get = true;
        policy.max_gets = None;

        let res = start_background(sock, policy, Arc::new(MemoryClipboard::default()));
        assert!(matches!(res, Err(ClaspError::InvalidConfig(_))));
    }

    #[test]
    fn allow_get_with_max_gets_budget_enforces_limit() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("clasp.sock");
        let tok = generate_token().expect("token");
        let clip = Arc::new(MemoryClipboard::with_bytes(b"one-shot-paste"));
        let mut policy = BrokerPolicy::set_only(tok);
        policy.allow_get = true;
        policy.max_gets = Some(1);

        let handle = start_background(
            sock.clone(),
            policy,
            Arc::clone(&clip) as Arc<dyn crate::backend::ClipboardBackend>,
        )
        .expect("start broker");

        let client = ClaspClient::new(sock, tok, DEFAULT_MAX_BYTES);
        assert_eq!(client.get().expect("first get ok"), b"one-shot-paste");
        assert!(matches!(client.get(), Err(ClaspError::Denied(_))));

        handle.shutdown();
    }

    #[test]
    fn slow_unauthenticated_client_cannot_starve_authenticated_ping() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("clasp.sock");
        let tok = generate_token().expect("token");
        let handle = start_background(
            sock.clone(),
            BrokerPolicy::set_only(tok),
            Arc::new(MemoryClipboard::default()),
        )
        .expect("start broker");

        // Open a stalled unauthenticated client sending only 2 bytes of header
        let mut slow = UnixStream::connect(&sock).expect("connect slow");
        slow.write_all(b"CL").expect("partial header");

        let started = Instant::now();
        let client = ClaspClient::new(sock, tok, DEFAULT_MAX_BYTES);
        client.ping().expect("authenticated ping must succeed fast");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "stalled client delayed authenticated ping: {:?}",
            started.elapsed()
        );

        drop(slow);
        handle.shutdown();
    }

    #[test]
    fn refuses_regular_file_and_world_accessible_parent_dir() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
        let tok = generate_token().expect("token");
        let err = start_background(
            dir.path().join("clasp.sock"),
            BrokerPolicy::set_only(tok),
            Arc::new(MemoryClipboard::default()),
        )
        .err()
        .expect("must reject 0755 parent");
        assert!(matches!(err, ClaspError::InvalidConfig(_)));
        // Verify parent permissions were NOT mutated
        assert_eq!(
            fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
            0o755
        );

        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let regular = dir.path().join("important.txt");
        fs::write(&regular, b"do not delete").unwrap();
        let err = start_background(
            regular.clone(),
            BrokerPolicy::set_only(tok),
            Arc::new(MemoryClipboard::default()),
        )
        .err()
        .expect("must reject regular file");
        assert!(matches!(err, ClaspError::InvalidConfig(_)));
        assert_eq!(fs::read(&regular).unwrap(), b"do not delete");
    }
}
