use crate::TtsError;
use crate::guard::{MuteGuard, MuteVerdict};
use crate::protocol::{
    EnqueueOutcome, HealthReport, ProxyRequest, ProxyResponse, QueueStatus, read_json_line,
    write_json_line,
};
use crate::queue::{QueuePolicy, TtsQueue};
use crate::transport::{SpeakRequest, TtsTransport};
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_CONCURRENT_HANDLERS: usize = 16;
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Runtime configuration for [`ProxyServer`].
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub socket_path: PathBuf,
    pub queue_policy: QueuePolicy,
    pub mute_channel: String,
    pub io_timeout: Duration,
    pub warm_on_start: bool,
}

impl ProxyConfig {
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            queue_policy: QueuePolicy::default(),
            mute_channel: "tts".to_owned(),
            io_timeout: DEFAULT_IO_TIMEOUT,
            warm_on_start: false,
        }
    }
}

struct SharedState {
    started_at: Instant,
    queue: Mutex<TtsQueue>,
    wake: Condvar,
    stop: AtomicBool,
    active_handlers: AtomicUsize,
    transport: Arc<dyn TtsTransport>,
    mute_guard: Arc<dyn MuteGuard>,
    mute_channel: String,
    io_timeout: Duration,
    sent_total: AtomicU64,
    failed_total: AtomicU64,
    muted_total: AtomicU64,
    fail_closed_total: AtomicU64,
    has_dispatch: AtomicBool,
    last_dispatch_us: AtomicU64,
}

impl SharedState {
    fn health_report(&self, probe_transport: bool) -> HealthReport {
        if probe_transport {
            let _ = self.transport.warm_check();
        }
        let now = Instant::now();
        let (status, dropped_stale_total) = match self.queue.lock() {
            Ok(mut queue) => (queue.status_at(now), queue.dropped_stale_total()),
            Err(poisoned) => {
                let mut queue = poisoned.into_inner();
                (queue.status_at(now), queue.dropped_stale_total())
            }
        };
        let uptime_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last_dispatch_us = self
            .has_dispatch
            .load(Ordering::Relaxed)
            .then(|| self.last_dispatch_us.load(Ordering::Relaxed));

        HealthReport {
            healthy: !self.stop.load(Ordering::SeqCst),
            uptime_ms,
            pending: status.pending,
            max_pending: status.max_pending,
            speaking_s_left: status.speaking_s_left,
            transport_name: self.transport.name().to_owned(),
            transport_warm: self.transport.is_warm(),
            mute_guard_name: self.mute_guard.name().to_owned(),
            sent_total: self.sent_total.load(Ordering::Relaxed),
            failed_total: self.failed_total.load(Ordering::Relaxed),
            muted_total: self.muted_total.load(Ordering::Relaxed),
            fail_closed_total: self.fail_closed_total.load(Ordering::Relaxed),
            dropped_stale_total,
            last_dispatch_us,
        }
    }
}

/// Handle to a running warm Unix-socket TTS proxy. Cleans up socket and threads on `Drop`.
pub struct ProxyHandle {
    socket_path: PathBuf,
    state: Arc<SharedState>,
    accept_thread: Option<JoinHandle<()>>,
    worker_thread: Option<JoinHandle<()>>,
}

impl ProxyHandle {
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Blocks until the proxy shuts down (e.g., via `Shutdown` RPC or another handle).
    pub fn wait(mut self) {
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        self.state.stop.store(true, Ordering::SeqCst);
        self.state.wake.notify_all();
        if let Some(handle) = self.worker_thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }

    /// Gracefully stops the proxy and removes its Unix socket.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.state.stop.store(true, Ordering::SeqCst);
        self.state.wake.notify_all();
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.worker_thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Warm Unix-socket TTS queue proxy server.
pub struct ProxyServer;

impl ProxyServer {
    /// Binds an owner-only Unix socket and starts the warm accept loop + background drain worker.
    ///
    /// # Errors
    /// Returns [`TtsError::InvalidConfig`] on invalid policy or insecure socket path permissions,
    /// or [`TtsError::Io`] if socket binding or thread spawning fails.
    pub fn start(
        config: ProxyConfig,
        transport: Arc<dyn TtsTransport>,
        mute_guard: Arc<dyn MuteGuard>,
    ) -> Result<ProxyHandle, TtsError> {
        let queue = TtsQueue::new(config.queue_policy)?;
        let listener = bind_secure_socket(&config.socket_path)?;
        if config.warm_on_start {
            let _ = transport.warm_check();
        }

        let state = Arc::new(SharedState {
            started_at: Instant::now(),
            queue: Mutex::new(queue),
            wake: Condvar::new(),
            stop: AtomicBool::new(false),
            active_handlers: AtomicUsize::new(0),
            transport,
            mute_guard,
            mute_channel: config.mute_channel,
            io_timeout: config.io_timeout,
            sent_total: AtomicU64::new(0),
            failed_total: AtomicU64::new(0),
            muted_total: AtomicU64::new(0),
            fail_closed_total: AtomicU64::new(0),
            has_dispatch: AtomicBool::new(false),
            last_dispatch_us: AtomicU64::new(0),
        });

        let worker_state = Arc::clone(&state);
        let worker_thread = thread::Builder::new()
            .name("koda-tts-worker".to_owned())
            .spawn(move || drain_worker_loop(&worker_state))?;

        let accept_state = Arc::clone(&state);
        let socket_for_accept = config.socket_path.clone();
        let accept_thread = thread::Builder::new()
            .name("koda-tts-accept".to_owned())
            .spawn(move || accept_loop(&listener, &socket_for_accept, &accept_state))?;

        Ok(ProxyHandle {
            socket_path: config.socket_path,
            state,
            accept_thread: Some(accept_thread),
            worker_thread: Some(worker_thread),
        })
    }
}

fn accept_loop(listener: &UnixListener, socket_path: &Path, state: &Arc<SharedState>) {
    for incoming in listener.incoming() {
        if state.stop.load(Ordering::SeqCst) {
            break;
        }
        let stream = match incoming {
            Ok(stream) => stream,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if state.stop.load(Ordering::SeqCst) {
            break;
        }
        let current = state.active_handlers.fetch_add(1, Ordering::SeqCst);
        if current >= MAX_CONCURRENT_HANDLERS {
            state.active_handlers.fetch_sub(1, Ordering::SeqCst);
            let mut stream = stream;
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            let _ = write_json_line(
                &mut stream,
                &ProxyResponse::Error {
                    code: "OVERLOADED".to_owned(),
                    message: "too many concurrent proxy connections".to_owned(),
                },
            );
            continue;
        }

        let handler_state = Arc::clone(state);
        let wake_socket = socket_path.to_path_buf();
        let spawned = thread::Builder::new()
            .name("koda-tts-conn".to_owned())
            .spawn(move || {
                handle_connection(stream, &wake_socket, &handler_state);
                handler_state.active_handlers.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            state.active_handlers.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

fn handle_connection(mut stream: UnixStream, socket_path: &Path, state: &Arc<SharedState>) {
    let _ = stream.set_read_timeout(Some(state.io_timeout));
    let _ = stream.set_write_timeout(Some(state.io_timeout));

    let request: ProxyRequest = match read_json_line(&stream) {
        Ok(req) => req,
        Err(err) => {
            let _ = write_json_line(
                &mut stream,
                &ProxyResponse::Error {
                    code: err.code().to_owned(),
                    message: err.to_string(),
                },
            );
            return;
        }
    };

    let response = match request {
        ProxyRequest::Health { probe_transport } => {
            ProxyResponse::Health(state.health_report(probe_transport))
        }
        ProxyRequest::Status => {
            let now = Instant::now();
            let status = match state.queue.lock() {
                Ok(mut queue) => queue.status_at(now),
                Err(poisoned) => poisoned.into_inner().status_at(now),
            };
            ProxyResponse::Status(status)
        }
        ProxyRequest::Enqueue {
            text,
            voice,
            sender,
        } => {
            let now = Instant::now();
            let outcome = match state.queue.lock() {
                Ok(mut queue) => queue.enqueue_at(&text, &voice, &sender, now),
                Err(poisoned) => poisoned
                    .into_inner()
                    .enqueue_at(&text, &voice, &sender, now),
            };
            match outcome {
                Ok(res) => {
                    if res.is_queued() {
                        state.wake.notify_one();
                    }
                    ProxyResponse::Enqueue(res)
                }
                Err(err) => ProxyResponse::Error {
                    code: err.code().to_owned(),
                    message: err.to_string(),
                },
            }
        }
        ProxyRequest::Shutdown => {
            state.stop.store(true, Ordering::SeqCst);
            state.wake.notify_all();
            let _ = write_json_line(&mut stream, &ProxyResponse::Ack);
            let _ = UnixStream::connect(socket_path);
            return;
        }
    };

    let _ = write_json_line(&mut stream, &response);
}

fn drain_worker_loop(state: &SharedState) {
    loop {
        if state.stop.load(Ordering::SeqCst) {
            break;
        }

        let (next_msg, gap_duration) = {
            let mut queue = match state.queue.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let gap = queue.policy().gap_duration;
            let taken = queue.take_next_at(Instant::now());
            if taken.is_none() {
                if !state.stop.load(Ordering::SeqCst) {
                    let _ = state.wake.wait_timeout(queue, Duration::from_millis(250));
                }
                continue;
            }
            (taken, gap)
        };

        let Some(msg) = next_msg else {
            continue;
        };

        // Fail-closed mute check immediately before transport emit.
        if !allow_speech(state) {
            finish_speaking(state);
            continue;
        }

        let t0 = Instant::now();
        let req = SpeakRequest {
            id: msg.id,
            text: msg.text,
            voice: msg.voice,
            sender: msg.sender,
        };
        let result = state.transport.speak(&req);
        let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        state.last_dispatch_us.store(elapsed_us, Ordering::Relaxed);
        state.has_dispatch.store(true, Ordering::Relaxed);

        match result {
            Ok(()) => {
                state.sent_total.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                state.failed_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        finish_speaking(state);

        if !gap_duration.is_zero() && !state.stop.load(Ordering::SeqCst) {
            let guard = match state.queue.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let _ = state
                .wake
                .wait_timeout_while(guard, gap_duration, |_| !state.stop.load(Ordering::SeqCst));
        }
    }
}

fn allow_speech(state: &SharedState) -> bool {
    match state.mute_guard.check(&state.mute_channel) {
        MuteVerdict::Allow => true,
        MuteVerdict::Muted => {
            state.muted_total.fetch_add(1, Ordering::Relaxed);
            false
        }
        MuteVerdict::FailClosed(_) => {
            state.fail_closed_total.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

fn finish_speaking(state: &SharedState) {
    match state.queue.lock() {
        Ok(mut queue) => queue.finish_speaking(),
        Err(poisoned) => poisoned.into_inner().finish_speaking(),
    }
}

fn current_euid() -> Option<u32> {
    fs::metadata("/proc/self").ok().map(|m| m.uid())
}

/// Ensures the parent directory exists, is owned by the current user, and is strictly owner-only (`0700`).
fn verify_or_create_private_parent(parent: &Path) -> Result<(), TtsError> {
    verify_or_create_private_parent_with_euid(parent, current_euid())
}

fn verify_or_create_private_parent_with_euid(
    parent: &Path,
    expected_euid: Option<u32>,
) -> Result<(), TtsError> {
    if parent.as_os_str().is_empty() {
        return Err(TtsError::InvalidConfig(
            "socket path must have a private parent directory".to_owned(),
        ));
    }
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(TtsError::InvalidConfig(format!(
                    "socket parent {} must be a real directory (not a symlink)",
                    parent.display()
                )));
            }
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(TtsError::InvalidConfig(format!(
                    "refusing to bind in group/world-accessible directory {} (mode {mode:03o}); use 0700",
                    parent.display()
                )));
            }
            if let Some(euid) = expected_euid
                && meta.uid() != euid
            {
                return Err(TtsError::InvalidConfig(format!(
                    "refusing socket directory {} not owned by current user",
                    parent.display()
                )));
            }
            return Ok(());
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(TtsError::Io(err)),
    }
    let mut builder = DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(parent)?;
    let meta = fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(TtsError::InvalidConfig(format!(
            "socket parent {} must be a real directory (not a symlink)",
            parent.display()
        )));
    }
    if let Some(euid) = expected_euid
        && meta.uid() != euid
    {
        return Err(TtsError::InvalidConfig(format!(
            "refusing socket directory {} not owned by current user",
            parent.display()
        )));
    }
    if (meta.permissions().mode() & 0o077) != 0 {
        fs::set_permissions(parent, Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Safely binds an owner-only (`0600`) Unix socket inside a verified `0700` directory.
fn bind_secure_socket(socket_path: &Path) -> Result<UnixListener, TtsError> {
    let parent = socket_path.parent().ok_or_else(|| {
        TtsError::InvalidConfig("socket path must include a parent directory".to_owned())
    })?;
    verify_or_create_private_parent(parent)?;

    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(TtsError::InvalidConfig(format!(
                    "refusing to replace non-socket path {}",
                    socket_path.display()
                )));
            }
            if UnixStream::connect(socket_path).is_ok() {
                return Err(TtsError::InvalidConfig(format!(
                    "socket {} is already served by a live proxy",
                    socket_path.display()
                )));
            }
            fs::remove_file(socket_path)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(TtsError::Io(err)),
    }

    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Synchronous client talking to a running [`ProxyServer`] over its Unix domain socket.
#[derive(Clone, Debug)]
pub struct ProxyClient {
    socket_path: PathBuf,
    io_timeout: Duration,
}

impl ProxyClient {
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            io_timeout: DEFAULT_IO_TIMEOUT,
        }
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    fn exchange(&self, req: &ProxyRequest) -> Result<(ProxyResponse, Duration), TtsError> {
        let t0 = Instant::now();
        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(self.io_timeout))?;
        stream.set_write_timeout(Some(self.io_timeout))?;
        write_json_line(&mut stream, req)?;
        let resp: ProxyResponse = read_json_line(&stream)?;
        Ok((resp, t0.elapsed()))
    }

    /// Queries proxy health and returns the report plus client-observed round-trip latency.
    ///
    /// # Errors
    /// Returns [`TtsError`] if the proxy is unreachable or responds with an error.
    pub fn health(&self, probe_transport: bool) -> Result<(HealthReport, Duration), TtsError> {
        let (resp, rtt) = self.exchange(&ProxyRequest::Health { probe_transport })?;
        match resp {
            ProxyResponse::Health(report) => Ok((report, rtt)),
            ProxyResponse::Error { code, message } => {
                Err(TtsError::Protocol(format!("{code}: {message}")))
            }
            other => Err(TtsError::Protocol(format!(
                "unexpected response to health: {other:?}"
            ))),
        }
    }

    /// Queries current queue occupancy.
    ///
    /// # Errors
    /// Returns [`TtsError`] if the proxy is unreachable or returns an error.
    pub fn status(&self) -> Result<QueueStatus, TtsError> {
        let (resp, _) = self.exchange(&ProxyRequest::Status)?;
        match resp {
            ProxyResponse::Status(status) => Ok(status),
            ProxyResponse::Error { code, message } => {
                Err(TtsError::Protocol(format!("{code}: {message}")))
            }
            other => Err(TtsError::Protocol(format!(
                "unexpected response to status: {other:?}"
            ))),
        }
    }

    /// Submits a TTS message to the warm proxy queue.
    ///
    /// # Errors
    /// Returns [`TtsError`] on transport/protocol errors or server-side validation failure.
    pub fn enqueue(
        &self,
        text: &str,
        voice: &str,
        sender: &str,
    ) -> Result<(EnqueueOutcome, Duration), TtsError> {
        let (resp, rtt) = self.exchange(&ProxyRequest::Enqueue {
            text: text.to_owned(),
            voice: voice.to_owned(),
            sender: sender.to_owned(),
        })?;
        match resp {
            ProxyResponse::Enqueue(outcome) => Ok((outcome, rtt)),
            ProxyResponse::Error { code, message } => match code.as_str() {
                "STATUS_LENGTH_INVALID" => Err(TtsError::Validation("STATUS_LENGTH_INVALID")),
                "STATUS_CONTROL_CHAR" => Err(TtsError::Validation("STATUS_CONTROL_CHAR")),
                "UNKNOWN_VOICE" => Err(TtsError::Validation("UNKNOWN_VOICE")),
                _ => Err(TtsError::Protocol(format!("{code}: {message}"))),
            },
            other => Err(TtsError::Protocol(format!(
                "unexpected response to enqueue: {other:?}"
            ))),
        }
    }

    /// Requests graceful proxy shutdown.
    ///
    /// # Errors
    /// Returns [`TtsError`] if the proxy is unreachable or rejects the request.
    pub fn shutdown(&self) -> Result<(), TtsError> {
        let (resp, _) = self.exchange(&ProxyRequest::Shutdown)?;
        match resp {
            ProxyResponse::Ack => Ok(()),
            ProxyResponse::Error { code, message } => {
                Err(TtsError::Protocol(format!("{code}: {message}")))
            }
            other => Err(TtsError::Protocol(format!(
                "unexpected response to shutdown: {other:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::StaticMuteGuard;
    use crate::transport::SyntheticTransport;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn private_socket_path(tmp: &TempDir, name: &str) -> PathBuf {
        let dir = tmp.path().join("run");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        dir.join(name)
    }

    fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return true;
            }
            thread::sleep(Duration::from_millis(2));
        }
        pred()
    }

    #[test]
    fn refuses_world_accessible_and_symlink_parent_dirs() {
        let tmp = TempDir::new().unwrap();
        let bad_dir = tmp.path().join("open");
        fs::create_dir_all(&bad_dir).unwrap();
        fs::set_permissions(&bad_dir, Permissions::from_mode(0o755)).unwrap();

        let cfg = ProxyConfig::new(bad_dir.join("tts.sock"));
        let res = ProxyServer::start(
            cfg,
            Arc::new(SyntheticTransport::new(Duration::ZERO)),
            Arc::new(StaticMuteGuard::allow()),
        );
        assert!(matches!(res, Err(TtsError::InvalidConfig(_))));

        // Live symlink parent must fail closed as InvalidConfig.
        let real_dir = tmp.path().join("real");
        fs::create_dir_all(&real_dir).unwrap();
        fs::set_permissions(&real_dir, Permissions::from_mode(0o700)).unwrap();
        let live_link = tmp.path().join("live-link");
        std::os::unix::fs::symlink(&real_dir, &live_link).unwrap();
        let res = ProxyServer::start(
            ProxyConfig::new(live_link.join("tts.sock")),
            Arc::new(SyntheticTransport::new(Duration::ZERO)),
            Arc::new(StaticMuteGuard::allow()),
        );
        assert!(matches!(res, Err(TtsError::InvalidConfig(_))));

        // Dangling symlink parent must also fail closed as InvalidConfig (not raw I/O error).
        let dangling_link = tmp.path().join("dangling-link");
        std::os::unix::fs::symlink(tmp.path().join("missing-target"), &dangling_link).unwrap();
        let res = ProxyServer::start(
            ProxyConfig::new(dangling_link.join("tts.sock")),
            Arc::new(SyntheticTransport::new(Duration::ZERO)),
            Arc::new(StaticMuteGuard::allow()),
        );
        assert!(matches!(res, Err(TtsError::InvalidConfig(_))));
    }

    #[test]
    fn refuses_to_overwrite_regular_file_or_live_socket() {
        let tmp = TempDir::new().unwrap();
        let sock = private_socket_path(&tmp, "tts.sock");
        fs::write(&sock, b"not-a-socket").unwrap();
        assert!(
            ProxyServer::start(
                ProxyConfig::new(sock.clone()),
                Arc::new(SyntheticTransport::new(Duration::ZERO)),
                Arc::new(StaticMuteGuard::allow()),
            )
            .is_err()
        );
        fs::remove_file(&sock).unwrap();

        let handle = ProxyServer::start(
            ProxyConfig::new(sock.clone()),
            Arc::new(SyntheticTransport::new(Duration::ZERO)),
            Arc::new(StaticMuteGuard::allow()),
        )
        .unwrap();
        let mode = fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Second server on same live socket must fail closed.
        assert!(
            ProxyServer::start(
                ProxyConfig::new(sock),
                Arc::new(SyntheticTransport::new(Duration::ZERO)),
                Arc::new(StaticMuteGuard::allow()),
            )
            .is_err()
        );
        handle.shutdown();
    }

    #[test]
    fn warm_proxy_health_enqueue_drain_and_failure_survival() {
        let tmp = TempDir::new().unwrap();
        let sock = private_socket_path(&tmp, "tts.sock");
        let transport = Arc::new(SyntheticTransport::new(Duration::ZERO));
        transport.fail_when_text_contains(Some("boom".to_owned()));

        let mut cfg = ProxyConfig::new(sock.clone());
        cfg.queue_policy.gap_duration = Duration::ZERO;
        let handle = ProxyServer::start(
            cfg,
            Arc::clone(&transport) as Arc<dyn TtsTransport>,
            Arc::new(StaticMuteGuard::allow()),
        )
        .unwrap();

        let client = ProxyClient::new(sock);
        let (health, _) = client.health(true).unwrap();
        assert!(health.healthy);
        assert!(health.transport_warm);
        assert_eq!(health.pending, 0);

        assert!(client.enqueue("m-a", "koda", "a").unwrap().0.is_queued());
        assert!(client.enqueue("boom", "koda", "b").unwrap().0.is_queued());
        assert!(client.enqueue("m-c", "koda", "c").unwrap().0.is_queued());

        assert!(wait_until(Duration::from_secs(2), || {
            transport.call_count() == 3
        }));
        let texts: Vec<String> = transport.snapshot().into_iter().map(|r| r.text).collect();
        assert_eq!(texts, vec!["m-a", "m-c"]);

        let (health_after, _) = client.health(false).unwrap();
        assert_eq!(health_after.sent_total, 2);
        assert_eq!(health_after.failed_total, 1);
        assert!(health_after.last_dispatch_us.is_some());

        handle.shutdown();
    }

    #[test]
    fn fail_closed_mute_guard_blocks_delivery() {
        let tmp = TempDir::new().unwrap();
        let sock = private_socket_path(&tmp, "muted.sock");
        let transport = Arc::new(SyntheticTransport::new(Duration::ZERO));
        let guard = Arc::new(StaticMuteGuard::with_verdict(MuteVerdict::FailClosed(
            "missing_bin".to_owned(),
        )));

        let mut cfg = ProxyConfig::new(sock.clone());
        cfg.queue_policy.gap_duration = Duration::ZERO;
        let handle = ProxyServer::start(
            cfg,
            Arc::clone(&transport) as Arc<dyn TtsTransport>,
            Arc::clone(&guard) as Arc<dyn MuteGuard>,
        )
        .unwrap();

        let client = ProxyClient::new(sock);
        assert!(
            client
                .enqueue("silent", "koda", "s1")
                .unwrap()
                .0
                .is_queued()
        );
        assert!(wait_until(Duration::from_secs(2), || {
            client
                .health(false)
                .is_ok_and(|(h, _)| h.fail_closed_total == 1)
        }));
        assert_eq!(transport.call_count(), 0);

        guard.set(MuteVerdict::Muted);
        assert!(
            client
                .enqueue("also silent", "koda", "s2")
                .unwrap()
                .0
                .is_queued()
        );
        assert!(wait_until(Duration::from_secs(2), || {
            client.health(false).is_ok_and(|(h, _)| h.muted_total == 1)
        }));
        assert_eq!(transport.call_count(), 0);

        handle.shutdown();
    }

    #[test]
    fn verify_or_create_private_parent_rejects_mismatched_uid_and_broken_symlink() {
        use super::{verify_or_create_private_parent, verify_or_create_private_parent_with_euid};
        use std::os::unix::fs::{MetadataExt, symlink};

        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("private");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        let owner_uid = fs::symlink_metadata(&dir).unwrap().uid();

        let err = verify_or_create_private_parent_with_euid(&dir, Some(owner_uid.wrapping_add(1)))
            .unwrap_err();
        assert!(matches!(err, TtsError::InvalidConfig(_)));
        assert!(err.to_string().contains("not owned by current user"));

        let broken = tmp.path().join("broken-parent");
        symlink(tmp.path().join("missing-target"), &broken).unwrap();
        let err = verify_or_create_private_parent(&broken).unwrap_err();
        assert!(matches!(err, TtsError::InvalidConfig(_)));
        assert!(err.to_string().contains("not a symlink"));
    }
}
