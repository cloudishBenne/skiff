use crate::backend::ClipboardBackend;
use crate::opener::{UrlOpener, detect_opener, validate_open_url};
use crate::protocol::{
    ClaspError, DEFAULT_MAX_BYTES, MAX_OPEN_URL_BYTES, RequestOp, ResponseFrame, ResponseStatus,
    TOKEN_LEN, WIRE_ERR_INVALID_URL, WIRE_ERR_OPEN_BUDGET_EXHAUSTED, WIRE_ERR_OPEN_DISABLED,
    WIRE_ERR_OPENER_FAILED, clamp_max_bytes, ct_eq, read_request_header, read_request_payload,
    write_response,
};
use std::collections::VecDeque;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_CONCURRENT_HANDLERS: usize = 8;
const HEADER_DEADLINE: Duration = Duration::from_secs(2);
const READ_TIMEOUT_UPDATE_INTERVAL: Duration = Duration::from_millis(100);

/// Security and resource policy for a Clasp Unix-socket broker.
#[derive(Clone, Debug)]
pub struct BrokerPolicy {
    /// Whether remote `GET` requests are permitted. Defaults to `false` (set-only).
    pub allow_get: bool,
    /// Mandatory positive finite budget whenever `allow_get == true`.
    pub max_gets: Option<u32>,
    /// Whether remote `OPEN` URL requests are permitted. Defaults to `false`.
    pub allow_open: bool,
    /// Mandatory positive finite budget whenever `allow_open == true` (must be `0` when disabled).
    pub max_opens: u32,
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
            allow_open: false,
            max_opens: 0,
            max_bytes: DEFAULT_MAX_BYTES,
            token,
            io_timeout: Duration::from_secs(5),
        }
    }

    /// Validates security invariants: `allow_get` requires a positive finite `max_gets` budget,
    /// and `allow_open` requires a positive finite `max_opens` budget (`0` when disabled).
    ///
    /// # Errors
    /// Returns [`ClaspError::InvalidConfig`] if any policy invariant is violated.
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
        if self.allow_open {
            if self.max_opens == 0 {
                return Err(ClaspError::InvalidConfig(
                    "allow_open=true requires a positive finite max_opens budget (e.g. --max-opens 3)"
                        .to_owned(),
                ));
            }
        } else if self.max_opens != 0 {
            return Err(ClaspError::InvalidConfig(
                "max_opens must be 0 when allow_open=false".to_owned(),
            ));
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
    last_timeout_update: Option<Instant>,
}

impl<'a> DeadlineReader<'a> {
    fn new(stream: &'a mut UnixStream, deadline: Instant) -> Self {
        Self {
            stream,
            deadline,
            last_timeout_update: None,
        }
    }
}

impl io::Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let now = Instant::now();
        let remaining = self.deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request deadline exceeded",
            ));
        }
        let should_update = self
            .last_timeout_update
            .is_none_or(|last| now.saturating_duration_since(last) >= READ_TIMEOUT_UPDATE_INTERVAL);
        if should_update {
            self.stream.set_read_timeout(Some(remaining))?;
            self.last_timeout_update = Some(now);
        }
        self.stream.read(buf)
    }
}

struct BrokerRuntime {
    policy: BrokerPolicy,
    backend: Arc<dyn ClipboardBackend>,
    opener: Option<Arc<dyn UrlOpener>>,
    gets_used: AtomicU32,
    opens_used: AtomicU32,
}

fn handle_connection(mut stream: UnixStream, runtime: &BrokerRuntime) {
    let policy = &runtime.policy;
    let started = Instant::now();
    let header_deadline = started + HEADER_DEADLINE.min(policy.io_timeout);
    let total_deadline = started + policy.io_timeout;
    let clip_max_bytes = clamp_max_bytes(policy.max_bytes);
    // Decouple URL open frame ceiling (4 KiB) from clipboard `max_bytes` so a small
    // clipboard limit never truncates valid HTTPS/loopback URLs while `Set`/`Get` keep
    // enforcing `clip_max_bytes`.
    let header_max_bytes = clip_max_bytes.max(MAX_OPEN_URL_BYTES);

    let (response, extend_write_window) = {
        let mut hdr_reader = DeadlineReader::new(&mut stream, header_deadline);
        match read_request_header(&mut hdr_reader, header_max_bytes) {
            Ok(header) => {
                if ct_eq(&header.token, &policy.token) {
                    match header.op {
                        RequestOp::Ping => (
                            ResponseFrame {
                                status: ResponseStatus::Ok,
                                payload: Vec::new(),
                            },
                            false,
                        ),
                        RequestOp::Get => (
                            handle_get(
                                policy,
                                runtime.backend.as_ref(),
                                &runtime.gets_used,
                                clip_max_bytes,
                            ),
                            false,
                        ),
                        RequestOp::Set => (
                            handle_set(
                                &mut stream,
                                total_deadline,
                                header.payload_len,
                                runtime.backend.as_ref(),
                                clip_max_bytes,
                            ),
                            false,
                        ),
                        RequestOp::Open => (
                            handle_open(
                                &mut stream,
                                total_deadline,
                                header.payload_len,
                                policy,
                                runtime.opener.as_deref(),
                                &runtime.opens_used,
                            ),
                            true,
                        ),
                    }
                } else {
                    (
                        ResponseFrame {
                            status: ResponseStatus::Unauthorized,
                            payload: Vec::new(),
                        },
                        false,
                    )
                }
            }
            Err(ClaspError::PayloadTooLarge { .. }) => (
                ResponseFrame {
                    status: ResponseStatus::PayloadTooLarge,
                    payload: Vec::new(),
                },
                false,
            ),
            Err(_) => (
                ResponseFrame {
                    status: ResponseStatus::BadRequest,
                    payload: Vec::new(),
                },
                false,
            ),
        }
    };

    let write_rem = if extend_write_window {
        total_deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(2))
    } else {
        total_deadline.saturating_duration_since(Instant::now())
    };
    if !write_rem.is_zero() {
        let _ = stream.set_write_timeout(Some(write_rem));
        let _ = write_response(&mut stream, &response, header_max_bytes);
    }
}

fn handle_set(
    stream: &mut UnixStream,
    body_deadline: Instant,
    payload_len: usize,
    backend: &dyn ClipboardBackend,
    max_bytes: usize,
) -> ResponseFrame {
    if payload_len > max_bytes {
        return ResponseFrame {
            status: ResponseStatus::PayloadTooLarge,
            payload: Vec::new(),
        };
    }
    let mut body_reader = DeadlineReader::new(stream, body_deadline);
    match read_request_payload(&mut body_reader, payload_len, max_bytes) {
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

fn handle_open(
    stream: &mut UnixStream,
    body_deadline: Instant,
    payload_len: usize,
    policy: &BrokerPolicy,
    opener: Option<&dyn UrlOpener>,
    opens_used: &AtomicU32,
) -> ResponseFrame {
    if !policy.allow_open || policy.max_opens == 0 {
        return ResponseFrame {
            status: ResponseStatus::Denied,
            payload: WIRE_ERR_OPEN_DISABLED.as_bytes().to_vec(),
        };
    }
    let budget = policy.max_opens;
    if opens_used.load(Ordering::SeqCst) >= budget {
        return ResponseFrame {
            status: ResponseStatus::Denied,
            payload: WIRE_ERR_OPEN_BUDGET_EXHAUSTED.as_bytes().to_vec(),
        };
    }
    if payload_len == 0 || payload_len > MAX_OPEN_URL_BYTES {
        return ResponseFrame {
            status: ResponseStatus::BadRequest,
            payload: WIRE_ERR_INVALID_URL.as_bytes().to_vec(),
        };
    }

    let mut body_reader = DeadlineReader::new(stream, body_deadline);
    let Ok(payload) = read_request_payload(&mut body_reader, payload_len, MAX_OPEN_URL_BYTES)
    else {
        return ResponseFrame {
            status: ResponseStatus::BadRequest,
            payload: WIRE_ERR_INVALID_URL.as_bytes().to_vec(),
        };
    };
    let Ok(url) = std::str::from_utf8(&payload) else {
        return ResponseFrame {
            status: ResponseStatus::BadRequest,
            payload: WIRE_ERR_INVALID_URL.as_bytes().to_vec(),
        };
    };
    if validate_open_url(url).is_err() {
        return ResponseFrame {
            status: ResponseStatus::BadRequest,
            payload: WIRE_ERR_INVALID_URL.as_bytes().to_vec(),
        };
    }

    let mut current = opens_used.load(Ordering::SeqCst);
    loop {
        if current >= budget {
            return ResponseFrame {
                status: ResponseStatus::Denied,
                payload: WIRE_ERR_OPEN_BUDGET_EXHAUSTED.as_bytes().to_vec(),
            };
        }
        match opens_used.compare_exchange(current, current + 1, Ordering::SeqCst, Ordering::SeqCst)
        {
            Ok(_) => break,
            Err(actual) => current = actual,
        }
    }

    let Some(url_opener) = opener else {
        return ResponseFrame {
            status: ResponseStatus::BackendError,
            payload: WIRE_ERR_OPENER_FAILED.as_bytes().to_vec(),
        };
    };
    match url_opener.open(url) {
        Ok(()) => ResponseFrame {
            status: ResponseStatus::Ok,
            payload: Vec::new(),
        },
        Err(_) => ResponseFrame {
            status: ResponseStatus::BackendError,
            payload: WIRE_ERR_OPENER_FAILED.as_bytes().to_vec(),
        },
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

struct WorkerPoolState {
    queue: VecDeque<UnixStream>,
    active: usize,
    closed: bool,
}

struct ActiveSlotGuard<'a> {
    state: &'a Mutex<WorkerPoolState>,
    disarmed: bool,
}

impl Drop for ActiveSlotGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.active = state.active.saturating_sub(1);
        }
    }
}

fn worker_loop(shared: &(Mutex<WorkerPoolState>, Condvar), runtime: &BrokerRuntime) {
    let (lock, cvar) = shared;
    let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        let Some(stream) = state.queue.pop_front() else {
            if state.closed {
                return;
            }
            state = cvar.wait(state).unwrap_or_else(PoisonError::into_inner);
            continue;
        };
        drop(state);

        let mut guard = ActiveSlotGuard {
            state: lock,
            disarmed: false,
        };
        handle_connection(stream, runtime);

        state = lock.lock().unwrap_or_else(PoisonError::into_inner);
        guard.disarmed = true;
        state.active = state.active.saturating_sub(1);
    }
}

struct WorkerPool {
    state: Arc<(Mutex<WorkerPoolState>, Condvar)>,
    runtime: Arc<BrokerRuntime>,
    workers: Vec<JoinHandle<()>>,
}

impl WorkerPool {
    fn new(runtime: Arc<BrokerRuntime>) -> Self {
        Self {
            state: Arc::new((
                Mutex::new(WorkerPoolState {
                    queue: VecDeque::with_capacity(MAX_CONCURRENT_HANDLERS),
                    active: 0,
                    closed: false,
                }),
                Condvar::new(),
            )),
            runtime,
            workers: Vec::with_capacity(MAX_CONCURRENT_HANDLERS),
        }
    }

    fn dispatch(&mut self, stream: UnixStream) {
        let (lock, cvar) = &*self.state;
        let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if state.active >= MAX_CONCURRENT_HANDLERS {
            drop(state);
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        state.active += 1;
        let need_worker =
            state.active > self.workers.len() && self.workers.len() < MAX_CONCURRENT_HANDLERS;
        state.queue.push_back(stream);
        cvar.notify_one();
        drop(state);

        if need_worker {
            let shared = Arc::clone(&self.state);
            let runtime = Arc::clone(&self.runtime);
            let worker_index = self.workers.len();
            match thread::Builder::new()
                .name(format!("clasp-worker-{worker_index}"))
                .spawn(move || worker_loop(&shared, &runtime))
            {
                Ok(handle) => self.workers.push(handle),
                Err(_) if self.workers.is_empty() => {
                    let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(unhandled) = state.queue.pop_back() {
                        state.active = state.active.saturating_sub(1);
                        drop(state);
                        let _ = unhandled.shutdown(Shutdown::Both);
                    }
                }
                Err(_) => {}
            }
        }
    }

    fn shutdown(&mut self) {
        {
            let (lock, cvar) = &*self.state;
            let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
            state.closed = true;
            cvar.notify_all();
        }
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn resolve_policy_opener(
    policy: &BrokerPolicy,
    explicit: Option<Arc<dyn UrlOpener>>,
) -> Result<Option<Arc<dyn UrlOpener>>, ClaspError> {
    if !policy.allow_open {
        return Ok(None);
    }
    if let Some(opener) = explicit {
        return Ok(Some(opener));
    }
    Ok(Some(Arc::from(detect_opener()?)))
}

/// Starts a Clasp broker on a background thread with bounded concurrent request handlers
/// and returns a RAII [`BrokerHandle`]. Auto-detects the OS URL opener if `policy.allow_open`
/// is enabled.
///
/// # Errors
/// Returns [`ClaspError::InvalidConfig`], [`ClaspError::OpenerFailed`], or [`ClaspError::Io`].
pub fn start_background(
    socket_path: PathBuf,
    policy: BrokerPolicy,
    backend: Arc<dyn ClipboardBackend>,
) -> Result<BrokerHandle, ClaspError> {
    start_background_with_opener(socket_path, policy, backend, None)
}

/// Starts a Clasp broker on a background thread with an optional explicit [`UrlOpener`]
/// (useful for deterministic unit tests and custom opener injection).
///
/// # Errors
/// Returns [`ClaspError::InvalidConfig`], [`ClaspError::OpenerFailed`], or [`ClaspError::Io`].
pub fn start_background_with_opener(
    socket_path: PathBuf,
    policy: BrokerPolicy,
    backend: Arc<dyn ClipboardBackend>,
    opener: Option<Arc<dyn UrlOpener>>,
) -> Result<BrokerHandle, ClaspError> {
    policy.validate()?;
    let resolved_opener = resolve_policy_opener(&policy, opener)?;
    let listener = bind_secure_socket(&socket_path)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let runtime = Arc::new(BrokerRuntime {
        policy,
        backend,
        opener: resolved_opener,
        gets_used: AtomicU32::new(0),
        opens_used: AtomicU32::new(0),
    });

    let thread = thread::spawn(move || {
        let mut pool = WorkerPool::new(runtime);
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if stop_flag.load(Ordering::SeqCst) {
                        let _ = stream.shutdown(Shutdown::Both);
                        break;
                    }
                    pool.dispatch(stream);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        pool.shutdown();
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
/// Returns [`ClaspError::InvalidConfig`], [`ClaspError::OpenerFailed`], or [`ClaspError::Io`].
pub fn serve_forever(
    socket_path: &Path,
    policy: BrokerPolicy,
    backend: &Arc<dyn ClipboardBackend>,
) -> Result<(), ClaspError> {
    serve_forever_with_opener(socket_path, policy, backend, None)
}

/// Runs a Clasp broker in the foreground with an explicit optional [`UrlOpener`].
///
/// # Errors
/// Returns [`ClaspError::InvalidConfig`], [`ClaspError::OpenerFailed`], or [`ClaspError::Io`].
pub fn serve_forever_with_opener(
    socket_path: &Path,
    policy: BrokerPolicy,
    backend: &Arc<dyn ClipboardBackend>,
    opener: Option<Arc<dyn UrlOpener>>,
) -> Result<(), ClaspError> {
    policy.validate()?;
    let resolved_opener = resolve_policy_opener(&policy, opener)?;
    let listener = bind_secure_socket(socket_path)?;
    let runtime = Arc::new(BrokerRuntime {
        policy,
        backend: Arc::clone(backend),
        opener: resolved_opener,
        gets_used: AtomicU32::new(0),
        opens_used: AtomicU32::new(0),
    });
    let mut pool = WorkerPool::new(runtime);
    let _cleanup = SocketCleanup(socket_path);

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => pool.dispatch(stream),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => break,
            Err(err) => return Err(ClaspError::Io(err)),
        }
    }
    pool.shutdown();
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
    use super::{BrokerPolicy, start_background, start_background_with_opener};
    use crate::backend::MemoryClipboard;
    use crate::client::ClaspClient;
    use crate::opener::{RecordingUrlOpener, UrlOpener};
    use crate::protocol::{
        ClaspError, DEFAULT_MAX_BYTES, RequestFrame, RequestOp, ResponseStatus,
        WIRE_ERR_INVALID_URL, WIRE_ERR_OPEN_BUDGET_EXHAUSTED, WIRE_ERR_OPEN_DISABLED,
        WIRE_ERR_OPENER_FAILED, generate_token, read_response, write_request,
    };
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

    #[test]
    fn open_policy_validation_and_enforcement_are_fail_closed() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let tok = generate_token().expect("token");

        // 1. allow_open=true with max_opens=0 -> InvalidConfig
        let mut bad_zero = BrokerPolicy::set_only(tok);
        bad_zero.allow_open = true;
        bad_zero.max_opens = 0;
        assert!(matches!(
            start_background_with_opener(
                dir.path().join("zero.sock"),
                bad_zero,
                Arc::new(MemoryClipboard::default()),
                Some(Arc::new(RecordingUrlOpener::new())),
            ),
            Err(ClaspError::InvalidConfig(_))
        ));

        // 2. allow_open=false with max_opens>0 -> InvalidConfig
        let mut bad_nonzero = BrokerPolicy::set_only(tok);
        bad_nonzero.allow_open = false;
        bad_nonzero.max_opens = 2;
        assert!(matches!(
            start_background_with_opener(
                dir.path().join("nonzero.sock"),
                bad_nonzero,
                Arc::new(MemoryClipboard::default()),
                None,
            ),
            Err(ClaspError::InvalidConfig(_))
        ));

        // 3. Default policy (allow_open=false) denies open with wire code `open_disabled`
        let disabled_sock = dir.path().join("disabled.sock");
        let disabled_handle = start_background_with_opener(
            disabled_sock.clone(),
            BrokerPolicy::set_only(tok),
            Arc::new(MemoryClipboard::default()),
            None,
        )
        .expect("start disabled broker");
        let disabled_client = ClaspClient::new(disabled_sock, tok, DEFAULT_MAX_BYTES);
        let err = disabled_client
            .open("https://example.com/login")
            .unwrap_err();
        assert_eq!(err.error_code(), WIRE_ERR_OPEN_DISABLED);
        disabled_handle.shutdown();

        // 4. allow_open=true with max_opens=2 -> 2x ok (exact URL forwarded), 3rd denied (`open_budget_exhausted`)
        let open_sock = dir.path().join("open.sock");
        let opener = Arc::new(RecordingUrlOpener::new());
        let mut open_policy = BrokerPolicy::set_only(tok);
        open_policy.allow_open = true;
        open_policy.max_opens = 2;
        let open_handle = start_background_with_opener(
            open_sock.clone(),
            open_policy,
            Arc::new(MemoryClipboard::default()),
            Some(Arc::clone(&opener) as Arc<dyn UrlOpener>),
        )
        .expect("start open broker");

        let client = ClaspClient::new(open_sock.clone(), tok, DEFAULT_MAX_BYTES);
        let url1 = "https://auth.example.com/oauth?code=s3cr3t&state=abc";
        let url2 = "http://127.0.0.1:53682/callback?code=42";
        let url3 = "https://example.com/third";

        // 4a. Bypass client validation and send raw dangerous URL directly over the wire:
        // broker MUST reject fail-closed with `invalid_url` and MUST NOT consume open budget.
        let mut raw_stream = UnixStream::connect(&open_sock).expect("raw connect");
        let raw_req = RequestFrame {
            op: RequestOp::Open,
            token: tok,
            payload: b"file:///etc/passwd".to_vec(),
        };
        write_request(&mut raw_stream, &raw_req, DEFAULT_MAX_BYTES).expect("write raw open");
        let raw_resp = read_response(&mut raw_stream, DEFAULT_MAX_BYTES).expect("read raw resp");
        assert_eq!(raw_resp.status, ResponseStatus::BadRequest);
        assert_eq!(raw_resp.payload, WIRE_ERR_INVALID_URL.as_bytes());
        assert_eq!(opener.snapshot(), Vec::<String>::new());

        // 4b. Valid opens consume budget up to max_opens=2 and deliver exact URL to opener
        client.open(url1).expect("first open ok");
        client.open(url2).expect("second open ok");
        let err3 = client.open(url3).unwrap_err();
        assert_eq!(err3.error_code(), WIRE_ERR_OPEN_BUDGET_EXHAUSTED);
        assert_eq!(opener.snapshot(), vec![url1.to_owned(), url2.to_owned()]);
        open_handle.shutdown();

        // 5. Failing opener returns wire code `opener_failed`
        let fail_sock = dir.path().join("fail-open.sock");
        let failing_opener = Arc::new(RecordingUrlOpener::failing("boom"));
        let mut fail_policy = BrokerPolicy::set_only(tok);
        fail_policy.allow_open = true;
        fail_policy.max_opens = 1;
        let fail_handle = start_background_with_opener(
            fail_sock.clone(),
            fail_policy,
            Arc::new(MemoryClipboard::default()),
            Some(failing_opener as Arc<dyn UrlOpener>),
        )
        .expect("start failing-opener broker");
        let fail_client = ClaspClient::new(fail_sock, tok, DEFAULT_MAX_BYTES);
        let fail_err = fail_client.open("https://example.com/").unwrap_err();
        assert_eq!(fail_err.error_code(), WIRE_ERR_OPENER_FAILED);
        fail_handle.shutdown();
    }

    #[test]
    fn small_clipboard_max_bytes_does_not_truncate_valid_open_urls_while_set_stays_bounded() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("small-clip.sock");
        let tok = generate_token().expect("token");
        let opener = Arc::new(RecordingUrlOpener::new());

        let mut policy = BrokerPolicy::set_only(tok);
        policy.max_bytes = 32;
        policy.allow_open = true;
        policy.max_opens = 2;

        let handle = start_background_with_opener(
            sock.clone(),
            policy,
            Arc::new(MemoryClipboard::default()),
            Some(Arc::clone(&opener) as Arc<dyn UrlOpener>),
        )
        .expect("start broker");

        let long_url = format!(
            "https://accounts.example.com/oauth2/authorize?state={}",
            "a".repeat(80)
        );
        assert!(long_url.len() > 100);

        let client = ClaspClient::new(sock.clone(), tok, 32);
        client
            .open(&long_url)
            .expect("valid >32-byte URL must succeed despite clipboard max_bytes=32");
        assert_eq!(opener.snapshot(), vec![long_url]);

        // Clipboard `set` > 32 bytes is still rejected both on client and directly on broker wire.
        assert!(matches!(
            client.set(&[b'x'; 33]),
            Err(ClaspError::PayloadTooLarge {
                size: 33,
                limit: 32
            })
        ));
        let mut raw_stream = UnixStream::connect(&sock).expect("raw connect");
        let raw_set = RequestFrame {
            op: RequestOp::Set,
            token: tok,
            payload: vec![b'y'; 33],
        };
        write_request(&mut raw_stream, &raw_set, DEFAULT_MAX_BYTES).expect("write raw set");
        let raw_resp = read_response(&mut raw_stream, DEFAULT_MAX_BYTES).expect("read raw resp");
        assert_eq!(raw_resp.status, ResponseStatus::PayloadTooLarge);

        // Clipboard `set` <= 32 bytes still succeeds.
        client.set(b"within-32-bytes").expect("small set ok");
        handle.shutdown();
    }

    #[test]
    fn sequential_requests_reuse_worker_threads() {
        use crate::backend::ClipboardBackend;
        use std::collections::HashSet;
        use std::sync::Mutex;
        use std::thread::{self, ThreadId};

        struct RecordingBackend {
            threads: Mutex<HashSet<ThreadId>>,
        }

        impl ClipboardBackend for RecordingBackend {
            fn name(&self) -> &'static str {
                "recording"
            }

            fn set(&self, _data: &[u8]) -> Result<(), ClaspError> {
                self.threads.lock().unwrap().insert(thread::current().id());
                Ok(())
            }

            fn get(&self, _max_bytes: usize) -> Result<Vec<u8>, ClaspError> {
                Ok(Vec::new())
            }
        }

        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("reuse.sock");
        let tok = generate_token().expect("token");
        let backend = Arc::new(RecordingBackend {
            threads: Mutex::new(HashSet::new()),
        });
        let handle = start_background(
            sock.clone(),
            BrokerPolicy::set_only(tok),
            Arc::clone(&backend) as Arc<dyn ClipboardBackend>,
        )
        .expect("start broker");

        let client = ClaspClient::new(sock, tok, DEFAULT_MAX_BYTES);
        for _ in 0..30 {
            client.set(b"reuse-check").expect("set ok");
            client.ping().expect("ping ok");
        }

        let distinct_workers = backend.threads.lock().unwrap().len();
        assert!(
            (1..=2).contains(&distinct_workers),
            "expected sequential requests to reuse worker threads, saw {distinct_workers} distinct threads"
        );
        handle.shutdown();
    }

    #[test]
    fn ninth_concurrent_connection_is_rejected_immediately_without_blocking_accept() {
        use crate::backend::ClipboardBackend;
        use std::sync::{Condvar, Mutex};
        use std::thread;

        struct BlockingBackend {
            state: Mutex<(usize, bool)>,
            cvar: Condvar,
        }

        impl ClipboardBackend for BlockingBackend {
            fn name(&self) -> &'static str {
                "blocking"
            }

            fn set(&self, _data: &[u8]) -> Result<(), ClaspError> {
                let mut guard = self.state.lock().unwrap();
                guard.0 += 1;
                self.cvar.notify_all();
                while !guard.1 {
                    guard = self.cvar.wait(guard).unwrap();
                }
                Ok(())
            }

            fn get(&self, _max_bytes: usize) -> Result<Vec<u8>, ClaspError> {
                Ok(Vec::new())
            }
        }

        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("bounded.sock");
        let tok = generate_token().expect("token");
        let backend = Arc::new(BlockingBackend {
            state: Mutex::new((0, false)),
            cvar: Condvar::new(),
        });
        let handle = start_background(
            sock.clone(),
            BrokerPolicy::set_only(tok),
            Arc::clone(&backend) as Arc<dyn ClipboardBackend>,
        )
        .expect("start broker");

        let mut clients = Vec::new();
        for _ in 0..super::MAX_CONCURRENT_HANDLERS {
            let client = ClaspClient::new(sock.clone(), tok, DEFAULT_MAX_BYTES);
            clients.push(thread::spawn(move || client.set(b"hold")));
        }

        // Wait until all 8 workers are actively inside backend.set().
        {
            let mut guard = backend.state.lock().unwrap();
            while guard.0 < super::MAX_CONCURRENT_HANDLERS {
                guard = backend.cvar.wait(guard).unwrap();
            }
        }

        // 9th concurrent connection must be rejected immediately with Shutdown::Both.
        let started = Instant::now();
        let overflow_client = ClaspClient::new(sock.clone(), tok, DEFAULT_MAX_BYTES);
        let overflow_res = overflow_client.ping();
        assert!(
            overflow_res.is_err(),
            "9th concurrent connection must be rejected"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "9th connection rejection took too long: {:?}",
            started.elapsed()
        );

        // Release the 8 blocked handlers and verify recovery.
        {
            let mut guard = backend.state.lock().unwrap();
            guard.1 = true;
            backend.cvar.notify_all();
        }
        for t in clients {
            t.join().expect("client thread").expect("blocked set ok");
        }

        let client = ClaspClient::new(sock, tok, DEFAULT_MAX_BYTES);
        client.ping().expect("broker recovers after load clears");
        handle.shutdown();
    }

    #[test]
    fn stalled_header_disconnects_at_header_deadline() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("hdr-deadline.sock");
        let tok = generate_token().expect("token");
        let handle = start_background(
            sock.clone(),
            BrokerPolicy::set_only(tok),
            Arc::new(MemoryClipboard::default()),
        )
        .expect("start broker");

        let started = Instant::now();
        let mut slow = UnixStream::connect(&sock).expect("connect slow");
        slow.set_read_timeout(Some(Duration::from_secs(4)))
            .expect("read timeout");
        slow.write_all(b"CL").expect("partial header");

        let resp = read_response(&mut slow, DEFAULT_MAX_BYTES).expect("timeout response");
        let elapsed = started.elapsed();
        assert_eq!(resp.status, ResponseStatus::BadRequest);
        assert!(
            elapsed >= Duration::from_millis(1800) && elapsed < Duration::from_millis(3000),
            "expected header timeout near HEADER_DEADLINE (2s), got {elapsed:?}"
        );

        drop(slow);
        handle.shutdown();
    }

    #[test]
    fn trickling_payload_cannot_extend_past_io_timeout_plus_update_interval() {
        use crate::protocol::{HEADER_LEN, MAGIC, VERSION};
        use std::thread;

        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("trickle.sock");
        let tok = generate_token().expect("token");
        let mut policy = BrokerPolicy::set_only(tok);
        policy.io_timeout = Duration::from_millis(400);

        let handle = start_background(sock.clone(), policy, Arc::new(MemoryClipboard::default()))
            .expect("start broker");

        let started = Instant::now();
        let mut stream = UnixStream::connect(&sock).expect("connect trickle");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("read timeout");

        let payload_len: u32 = 100;
        let mut header = [0_u8; HEADER_LEN];
        header[0..4].copy_from_slice(&MAGIC);
        header[4] = VERSION;
        header[5] = RequestOp::Set as u8;
        header[6..38].copy_from_slice(&tok);
        header[38..42].copy_from_slice(&payload_len.to_be_bytes());
        stream.write_all(&header).expect("write header");

        for _ in 0..payload_len {
            thread::sleep(Duration::from_millis(50));
            if stream.write_all(b"a").is_err() {
                break;
            }
            if started.elapsed() > Duration::from_millis(900) {
                break;
            }
        }

        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(750),
            "trickling client extended request too long: {elapsed:?}"
        );

        // Broker should have closed or returned BadRequest (not Ok).
        if let Ok(resp) = read_response(&mut stream, DEFAULT_MAX_BYTES) {
            assert_eq!(resp.status, ResponseStatus::BadRequest);
        }

        drop(stream);
        handle.shutdown();
    }

    #[test]
    fn large_clipboard_set_and_idle_shutdown_succeed() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let tok = generate_token().expect("token");

        // 1. Idle shutdown with zero requests removes socket promptly.
        let idle_sock = dir.path().join("idle.sock");
        let idle_handle = start_background(
            idle_sock.clone(),
            BrokerPolicy::set_only(tok),
            Arc::new(MemoryClipboard::default()),
        )
        .expect("start idle broker");
        let shutdown_start = Instant::now();
        idle_handle.shutdown();
        assert!(
            shutdown_start.elapsed() < Duration::from_millis(500),
            "idle shutdown took too long: {:?}",
            shutdown_start.elapsed()
        );
        assert!(!idle_sock.exists(), "socket file should be removed");

        // 2. Full DEFAULT_MAX_BYTES (1 MiB) Set transfer succeeds cleanly.
        let sock = dir.path().join("large-set.sock");
        let clip = Arc::new(MemoryClipboard::default());
        let handle = start_background(
            sock.clone(),
            BrokerPolicy::set_only(tok),
            Arc::clone(&clip) as Arc<dyn crate::backend::ClipboardBackend>,
        )
        .expect("start broker");
        let payload = vec![b'z'; DEFAULT_MAX_BYTES];
        let client = ClaspClient::new(sock, tok, DEFAULT_MAX_BYTES);
        client.set(&payload).expect("1 MiB set ok");
        assert_eq!(clip.snapshot().len(), DEFAULT_MAX_BYTES);
        handle.shutdown();
    }
}
