//! Roaming-resilient pure-Rust `russh` session multiplexer (`ControlPersist` equivalent).
//!
//! Keeps one authenticated `russh` handle warm per resolved SSH target over an owner-only (`0600`)
//! Unix socket inside a verified `0700` runtime directory so repeated `skiff exec`, `sshclip`, and
//! `skiff sessions` calls open a fresh SSH session channel directly (~20-35 ms) instead of paying
//! full TCP + KEX + host-key + auth + remote PAM startup on every invocation.

use crate::config::SshConfig;
use crate::ssh::{
    NativeCommand, NativeOutput, NativeSession, NativeStatus, ResolvedTarget, RunMode,
    ShutdownSignal,
};
use russh::{ChannelMsg, Disconnect};
use std::env;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, Read, Write as _};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

const MUX_DAEMON_ENV: &str = "SKIFF_INTERNAL_MUX_DAEMON";
const MUX_DISABLE_ENV: &str = "SKIFF_NO_MUX";
const MUX_READY_MAGIC: &[u8; 6] = b"ready\n";
const MUX_MAGIC: &[u8; 4] = b"SKM1";

const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(35);
const CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(4);
const REQUEST_HEADER_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
const MAX_DAEMON_PAYLOAD: usize = 256 * 1024;

// Frame tags (client -> daemon)
const TAG_EXEC: u8 = 1;
const TAG_STDIN: u8 = 2;
const TAG_STDIN_EOF: u8 = 3;
const TAG_SIGNAL: u8 = 4;
const TAG_PING: u8 = 5;

// Frame tags (daemon -> client)
const TAG_STDOUT: u8 = 10;
const TAG_STDERR: u8 = 11;
const TAG_EXIT: u8 = 12;
const TAG_ERROR: u8 = 13;
const TAG_TRANSPORT_DEAD: u8 = 14;
const TAG_PONG: u8 = 15;

#[derive(serde::Serialize, serde::Deserialize)]
struct DaemonLaunchSpec {
    ssh: SshConfig,
    target: String,
    socket_path: PathBuf,
    idle_persist_secs: u64,
}

/// Outcome of attempting to run a command over the background session multiplexer.
pub(crate) enum MuxAttempt {
    /// Command completed through the warm multiplexed session.
    Completed(NativeOutput),
    /// Multiplexer is disabled or not eligible for this command (use direct transport).
    Skip,
    /// Warm session failed due to a dead/roamed transport; caller may fall back once directly.
    Fallback,
    /// Hard fail-closed error (host key mismatch, auth failure, invalid config, etc.).
    Fatal(String),
}

/// Returns whether a command is eligible for session multiplexing.
pub(crate) fn is_eligible(command: &NativeCommand) -> bool {
    if env::var_os(MUX_DISABLE_ENV).is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")) {
        return false;
    }
    command.ssh.control_master
        && command.ssh.control_persist_secs > 0
        && !command.allocate_pty
        && command.clasp.is_none()
        && command.local_forwards.is_empty()
}

/// Deterministic 64-bit FNV-1a fingerprint over the security-relevant target parameters so any
/// change in alias, host, port, user, identities, `known_hosts`, or routes gets a distinct socket.
fn target_fingerprint(resolved: &ResolvedTarget) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    };
    mix(resolved.alias.as_bytes());
    mix(resolved.host.as_bytes());
    mix(&resolved.port.to_be_bytes());
    mix(resolved.user.as_bytes());
    mix(resolved.known_hosts.as_os_str().as_encoded_bytes());
    for id in &resolved.identity_files {
        mix(id.as_os_str().as_encoded_bytes());
    }
    for route in &resolved.routes {
        mix(route.as_bytes());
    }
    let mut out = String::with_capacity(16);
    let _ = write!(out, "{hash:016x}");
    out
}

fn default_mux_dir(configured: Option<&Path>) -> PathBuf {
    if let Some(dir) = configured {
        return dir.to_path_buf();
    }
    if let Some(xdg) = env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("skiff-mux");
    }
    let base = env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
    let user = env::var("USER").unwrap_or_else(|_| "user".to_owned());
    let sanitized: String = user
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    base.join(format!("skiff-mux-{sanitized}"))
}

/// Ensures the mux socket directory exists, is not a symlink, and has strict `0700` permissions.
fn verify_or_create_private_dir(dir: &Path) -> Result<(), String> {
    if dir.exists() {
        let meta = fs::symlink_metadata(dir)
            .map_err(|err| format!("failed to stat mux dir {}: {err}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "refusing mux dir {} (must be a real directory, not a symlink)",
                dir.display()
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "refusing group/world-accessible mux dir {} (mode {mode:03o}; expected 0700)",
                dir.display()
            ));
        }
        return Ok(());
    }
    let mut builder = DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(dir)
        .map_err(|err| format!("failed to create mux dir {}: {err}", dir.display()))?;
    let meta = fs::symlink_metadata(dir)
        .map_err(|err| format!("failed to verify mux dir {}: {err}", dir.display()))?;
    if (meta.permissions().mode() & 0o077) != 0 {
        fs::set_permissions(dir, Permissions::from_mode(0o700))
            .map_err(|err| format!("failed to chmod mux dir {}: {err}", dir.display()))?;
    }
    Ok(())
}

/// Removes a stale socket path only if it is an actual Unix socket (never symlinks or files).
fn evict_stale_socket(socket_path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(format!(
                    "refusing to replace non-socket mux path {}",
                    socket_path.display()
                ));
            }
            match fs::remove_file(socket_path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(format!(
                    "failed to evict stale mux socket {}: {err}",
                    socket_path.display()
                )),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "failed to stat mux socket {}: {err}",
            socket_path.display()
        )),
    }
}

/// Resolves the verified Unix socket path for a resolved target.
fn socket_path_for(ssh: &SshConfig, resolved: &ResolvedTarget) -> Result<PathBuf, String> {
    let dir = default_mux_dir(ssh.control_dir.as_deref());
    verify_or_create_private_dir(&dir)?;
    Ok(dir.join(format!("m-{}.sock", target_fingerprint(resolved))))
}

async fn write_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    tag: u8,
    payload: &[u8],
) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    let mut header = [0_u8; 5];
    header[0] = tag;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await
}

async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0_u8; 5];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("mux frame exceeds {MAX_FRAME_BYTES} byte limit"),
        ));
    }
    let mut payload = vec![0_u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(Some((tag, payload)))
}

fn spawn_mux_daemon(
    ssh: &SshConfig,
    target: &str,
    socket_path: &Path,
) -> Result<(), DaemonSpawnError> {
    let exe = env::current_exe().map_err(|_| DaemonSpawnError::Transient)?;
    let spec = DaemonLaunchSpec {
        ssh: ssh.clone(),
        target: target.to_owned(),
        socket_path: socket_path.to_path_buf(),
        idle_persist_secs: ssh.control_persist_secs,
    };
    let encoded = serde_json::to_vec(&spec).map_err(|_| DaemonSpawnError::Transient)?;

    let mut child = Command::new(exe)
        .env(MUX_DAEMON_ENV, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|_| DaemonSpawnError::Transient)?;

    let mut stdin = child.stdin.take().ok_or(DaemonSpawnError::Transient)?;
    if stdin.write_all(&encoded).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(DaemonSpawnError::Transient);
    }
    drop(stdin);

    let mut stdout = child.stdout.take().ok_or(DaemonSpawnError::Transient)?;
    let stderr = child.stderr.take().ok_or(DaemonSpawnError::Transient)?;

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut ready = [0_u8; MUX_READY_MAGIC.len()];
        let res = stdout.read_exact(&mut ready).map(|()| ready);
        let _ = tx.send(res);
    });

    match rx.recv_timeout(DAEMON_START_TIMEOUT) {
        Ok(Ok(ready)) if &ready == MUX_READY_MAGIC => {
            // Daemon is live and detached in its own process group. Drop child handle without
            // waiting so the daemon persists across invocations.
            drop(stderr);
            Ok(())
        }
        Ok(_) => {
            let mut err_buf = Vec::new();
            let _ = stderr.take(4096).read_to_end(&mut err_buf);
            let _ = child.kill();
            let _ = child.wait();
            let msg = String::from_utf8_lossy(&err_buf).trim().to_owned();
            if is_fatal_ssh_error(&msg) {
                Err(DaemonSpawnError::Fatal(msg))
            } else {
                Err(DaemonSpawnError::Transient)
            }
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(DaemonSpawnError::Transient)
        }
    }
}

enum DaemonSpawnError {
    Transient,
    Fatal(String),
}

fn is_fatal_ssh_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("host key")
        || lower.contains("known_hosts")
        || lower.contains("stricthostkeychecking")
        || lower.contains("authentication failed")
        || lower.contains("proxycommand is refused")
}

/// Connects to an existing live mux daemon or spawns a fresh one (evicting any stale socket).
async fn connect_or_spawn(
    ssh: &SshConfig,
    target: &str,
    socket_path: &Path,
) -> Result<UnixStream, DaemonSpawnError> {
    if let Ok(stream) = UnixStream::connect(socket_path).await {
        return Ok(stream);
    }
    // Stale or missing socket: evict cleanly and spawn a fresh daemon.
    evict_stale_socket(socket_path).map_err(|_| DaemonSpawnError::Transient)?;
    // If another concurrent caller just won the spawn race, connecting succeeds after spawn/retry.
    let spawn_res = {
        let ssh = ssh.clone();
        let target = target.to_owned();
        let path = socket_path.to_path_buf();
        tokio::task::spawn_blocking(move || spawn_mux_daemon(&ssh, &target, &path))
            .await
            .map_err(|_| DaemonSpawnError::Transient)?
    };
    if let Err(err) = spawn_res {
        // Another concurrent caller may have bound the socket simultaneously.
        if let Ok(stream) = UnixStream::connect(socket_path).await {
            return Ok(stream);
        }
        return Err(err);
    }
    UnixStream::connect(socket_path)
        .await
        .map_err(|_| DaemonSpawnError::Transient)
}

/// Runs a non-interactive `NativeCommand` through the warm multiplexer when eligible.
pub(crate) async fn try_run_via_mux(
    command: &NativeCommand,
    mode: RunMode,
    signal: &ShutdownSignal,
) -> MuxAttempt {
    if !is_eligible(command) {
        return MuxAttempt::Skip;
    }
    let resolved = match ResolvedTarget::resolve(&command.ssh, &command.target) {
        Ok(r) => r,
        Err(err) => return MuxAttempt::Fatal(err),
    };
    if resolved.proxy_jump.is_some() {
        return MuxAttempt::Skip;
    }
    let Ok(socket_path) = socket_path_for(&command.ssh, &resolved) else {
        return MuxAttempt::Fallback;
    };

    // Up to 2 attempts: if attempt #1 hits a dead/roamed warm daemon, evict & retry once via a
    // fresh daemon before falling back to direct transport.
    for attempt in 0..2_u8 {
        let mut stream = match connect_or_spawn(&command.ssh, &command.target, &socket_path).await {
            Ok(s) => s,
            Err(DaemonSpawnError::Fatal(msg)) => return MuxAttempt::Fatal(msg),
            Err(DaemonSpawnError::Transient) => return MuxAttempt::Fallback,
        };
        match execute_over_stream(&mut stream, command, mode, signal).await {
            StreamExecOutcome::Completed(output) => return MuxAttempt::Completed(output),
            StreamExecOutcome::TransportDead => {
                let _ = evict_stale_socket(&socket_path);
                if attempt == 0 {
                    continue;
                }
                return MuxAttempt::Fallback;
            }
            StreamExecOutcome::Fatal(err) => return MuxAttempt::Fatal(err),
        }
    }
    MuxAttempt::Fallback
}

enum StreamExecOutcome {
    Completed(NativeOutput),
    TransportDead,
    Fatal(String),
}

async fn execute_over_stream(
    stream: &mut UnixStream,
    command: &NativeCommand,
    mode: RunMode,
    signal: &ShutdownSignal,
) -> StreamExecOutcome {
    if stream.write_all(MUX_MAGIC).await.is_err() {
        return StreamExecOutcome::TransportDead;
    }
    if write_frame(stream, TAG_EXEC, command.remote_command.as_bytes())
        .await
        .is_err()
    {
        return StreamExecOutcome::TransportDead;
    }
    if let Some(input) = command.input.as_deref() {
        for chunk in input.chunks(65_536) {
            if write_frame(stream, TAG_STDIN, chunk).await.is_err() {
                return StreamExecOutcome::TransportDead;
            }
        }
        if write_frame(stream, TAG_STDIN_EOF, &[]).await.is_err() {
            return StreamExecOutcome::TransportDead;
        }
    }

    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut combined_bytes = Vec::new();
    let mut stdout = tokio::io::stdout();
    let mut stderr = tokio::io::stderr();
    let shutdown = signal.notified();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            frame = read_frame(stream) => {
                match frame {
                    Ok(Some((TAG_STDOUT, data))) => {
                        if matches!(mode, RunMode::Live) {
                            if let Err(err) = stdout.write_all(&data).await {
                                return StreamExecOutcome::Fatal(err.to_string());
                            }
                            let _ = stdout.flush().await;
                        } else {
                            stdout_bytes.extend_from_slice(&data);
                            combined_bytes.extend_from_slice(&data);
                        }
                    }
                    Ok(Some((TAG_STDERR, data))) => {
                        if matches!(mode, RunMode::Live) {
                            if let Err(err) = stderr.write_all(&data).await {
                                return StreamExecOutcome::Fatal(err.to_string());
                            }
                            let _ = stderr.flush().await;
                        } else {
                            stderr_bytes.extend_from_slice(&data);
                            combined_bytes.extend_from_slice(&data);
                        }
                    }
                    Ok(Some((TAG_EXIT, payload))) => {
                        let code = if payload.len() == 4 {
                            i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        } else {
                            1
                        };
                        return StreamExecOutcome::Completed(NativeOutput {
                            status: NativeStatus::from_code(code),
                            stdout: stdout_bytes,
                            stderr: stderr_bytes,
                            combined: combined_bytes,
                        });
                    }
                    Ok(Some((TAG_ERROR, payload))) => {
                        let msg = String::from_utf8_lossy(&payload).into_owned();
                        return StreamExecOutcome::Fatal(msg);
                    }
                    Ok(Some((TAG_TRANSPORT_DEAD, _)) | None) | Err(_) => {
                        return StreamExecOutcome::TransportDead;
                    }
                    Ok(Some(_)) => {}
                }
            }
            code = &mut shutdown => {
                let sig_byte = if code == 130 { 2_u8 } else { 15_u8 };
                let _ = write_frame(stream, TAG_SIGNAL, &[sig_byte]).await;
                return StreamExecOutcome::Completed(NativeOutput {
                    status: NativeStatus::from_code(code),
                    stdout: stdout_bytes,
                    stderr: stderr_bytes,
                    combined: combined_bytes,
                });
            }
        }
    }
}

/// Entrypoint hook called first in `skiff::main`. When invoked as a detached mux daemon, runs the
/// persistent `russh` session loop and returns `Some(ExitCode)`.
#[must_use]
pub fn run_mux_daemon_if_requested() -> Option<ExitCode> {
    env::var_os(MUX_DAEMON_ENV)?;
    let code = match run_daemon_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "{err}");
            ExitCode::FAILURE
        }
    };
    Some(code)
}

fn run_daemon_main() -> Result<(), String> {
    let mut raw = Vec::new();
    io::stdin()
        .lock()
        .take((MAX_DAEMON_PAYLOAD + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|err| format!("failed reading mux daemon spec: {err}"))?;
    if raw.len() > MAX_DAEMON_PAYLOAD {
        return Err("mux daemon spec exceeds limit".to_owned());
    }
    let spec: DaemonLaunchSpec =
        serde_json::from_slice(&raw).map_err(|err| format!("invalid mux daemon spec: {err}"))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("failed to build mux async runtime: {err}"))?;

    runtime.block_on(serve_mux_daemon(spec))
}

struct SocketCleanupGuard(PathBuf);
impl Drop for SocketCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

async fn serve_mux_daemon(spec: DaemonLaunchSpec) -> Result<(), String> {
    let parent = spec
        .socket_path
        .parent()
        .ok_or_else(|| "mux socket path missing parent".to_owned())?;
    verify_or_create_private_dir(parent)?;

    // Refuse to steal a live daemon socket; only evict a stale socket.
    if let Ok(meta) = fs::symlink_metadata(&spec.socket_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(format!(
                "refusing to bind mux over non-socket {}",
                spec.socket_path.display()
            ));
        }
        if StdUnixStream::connect(&spec.socket_path).is_ok() {
            return Err("live mux daemon already serving socket".to_owned());
        }
        evict_stale_socket(&spec.socket_path)?;
    }

    let session = NativeSession::connect(&spec.ssh, &spec.target).await?;
    let listener = UnixListener::bind(&spec.socket_path).map_err(|err| {
        format!(
            "failed to bind mux socket {}: {err}",
            spec.socket_path.display()
        )
    })?;
    fs::set_permissions(&spec.socket_path, Permissions::from_mode(0o600))
        .map_err(|err| format!("failed to chmod mux socket: {err}"))?;
    let _cleanup = SocketCleanupGuard(spec.socket_path.clone());

    // Signal readiness to the spawning parent over stdout, then keep serving detached.
    {
        let mut out = io::stdout().lock();
        out.write_all(MUX_READY_MAGIC)
            .and_then(|()| out.flush())
            .map_err(|err| format!("failed signaling mux readiness: {err}"))?;
    }

    let idle_ttl = Duration::from_secs(spec.idle_persist_secs.max(1));
    let handle = Arc::clone(&session.handle);
    run_mux_accept_loop(listener, idle_ttl, move |stream| {
        let handle = Arc::clone(&handle);
        async move { handle_mux_client(stream, handle).await }
    })
    .await;

    let _ = session
        .handle
        .lock()
        .await
        .disconnect(Disconnect::ByApplication, "", "en")
        .await;
    Ok(())
}

async fn run_mux_accept_loop<F, Fut>(listener: UnixListener, idle_ttl: Duration, mut on_client: F)
where
    F: FnMut(UnixStream) -> Fut,
    Fut: std::future::Future<Output = bool> + Send + 'static,
{
    let mut active_clients: usize = 0;
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<bool>();
    let idle_sleep = tokio::time::sleep(idle_ttl);
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        active_clients += 1;
                        let done_tx = done_tx.clone();
                        let client_fut = on_client(stream);
                        tokio::spawn(async move {
                            let dead = client_fut.await;
                            let _ = done_tx.send(dead);
                        });
                    }
                    Err(_) => break,
                }
            }
            Some(dead) = done_rx.recv() => {
                active_clients = active_clients.saturating_sub(1);
                if dead {
                    break;
                }
                if active_clients == 0 {
                    idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_ttl);
                }
            }
            () = &mut idle_sleep, if active_clients == 0 => {
                break;
            }
        }
    }
}

/// Opens a remote SSH session channel and starts `remote_cmd` with a strict roaming ceiling.
async fn open_mux_channel(
    stream: &mut UnixStream,
    handle: &Arc<AsyncMutex<russh::client::Handle<crate::ssh::ClientHandler>>>,
    remote_cmd: Vec<u8>,
) -> Result<russh::Channel<russh::client::Msg>, bool> {
    let open_res = tokio::time::timeout(CHANNEL_OPEN_TIMEOUT, async {
        let guard = handle.lock().await;
        guard.channel_open_session().await
    })
    .await;

    let channel = match open_res {
        Ok(Ok(ch)) => ch,
        Ok(Err(err)) => {
            let msg = format!("mux SSH session dead (channel open failed: {err})");
            let _ = write_frame(stream, TAG_TRANSPORT_DEAD, msg.as_bytes()).await;
            return Err(true);
        }
        Err(_) => {
            let _ = write_frame(
                stream,
                TAG_TRANSPORT_DEAD,
                b"mux SSH session timed out opening channel (roaming blackhole)",
            )
            .await;
            return Err(true);
        }
    };

    if let Err(err) = tokio::time::timeout(CHANNEL_OPEN_TIMEOUT, channel.exec(true, remote_cmd))
        .await
        .map_err(|_| "exec request timed out".to_owned())
        .and_then(|r| r.map_err(|e| e.to_string()))
    {
        let msg = format!("mux SSH exec failed: {err}");
        let _ = write_frame(stream, TAG_TRANSPORT_DEAD, msg.as_bytes()).await;
        return Err(true);
    }

    Ok(channel)
}

/// Pumps stdin/signals/stdout/stderr between a local mux client and its SSH channel.
async fn pump_mux_channel(
    stream: &mut UnixStream,
    mut channel: russh::Channel<russh::client::Msg>,
) -> bool {
    let mut exit_code: Option<i32> = None;
    let mut client_open = true;

    loop {
        tokio::select! {
            client_msg = read_frame(stream), if client_open => {
                match client_msg {
                    Ok(Some((TAG_STDIN, data))) => {
                        if channel.data(&data[..]).await.is_err() {
                            let _ = write_frame(stream, TAG_TRANSPORT_DEAD, b"SSH stdin write failed").await;
                            return true;
                        }
                    }
                    Ok(Some((TAG_STDIN_EOF, _))) => {
                        client_open = false;
                        let _ = channel.eof().await;
                    }
                    Ok(Some((TAG_SIGNAL, payload))) => {
                        let sig = if payload.first() == Some(&2) {
                            russh::Sig::INT
                        } else {
                            russh::Sig::TERM
                        };
                        let _ = channel.signal(sig).await;
                    }
                    Ok(None) | Err(_) => {
                        let _ = channel.close().await;
                        break;
                    }
                    Ok(Some(_)) => {}
                }
            }
            ssh_msg = channel.wait() => {
                let Some(msg) = ssh_msg else {
                    break;
                };
                match msg {
                    ChannelMsg::Data { data } => {
                        if write_frame(stream, TAG_STDOUT, &data).await.is_err() {
                            let _ = channel.close().await;
                            return false;
                        }
                    }
                    ChannelMsg::ExtendedData { data, .. } => {
                        if write_frame(stream, TAG_STDERR, &data).await.is_err() {
                            let _ = channel.close().await;
                            return false;
                        }
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        exit_code = Some(i32::try_from(exit_status).unwrap_or(1));
                    }
                    ChannelMsg::ExitSignal { .. } => {
                        exit_code = Some(128);
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(code) = exit_code {
        let _ = write_frame(stream, TAG_EXIT, &code.to_be_bytes()).await;
        false
    } else {
        let _ = write_frame(
            stream,
            TAG_TRANSPORT_DEAD,
            b"SSH channel closed without exit status",
        )
        .await;
        true
    }
}

/// Handles one local mux client connection. Returns `true` if the upstream SSH transport died
/// (triggering immediate daemon teardown so the next call reconnects cleanly).
async fn handle_mux_client(
    mut stream: UnixStream,
    handle: Arc<AsyncMutex<russh::client::Handle<crate::ssh::ClientHandler>>>,
) -> bool {
    let mut magic = [0_u8; 4];
    if tokio::time::timeout(REQUEST_HEADER_TIMEOUT, stream.read_exact(&mut magic))
        .await
        .is_err()
        || &magic != MUX_MAGIC
    {
        return false;
    }

    let Ok(Ok(Some(first))) =
        tokio::time::timeout(REQUEST_HEADER_TIMEOUT, read_frame(&mut stream)).await
    else {
        return false;
    };

    if first.0 == TAG_PING {
        let _ = write_frame(&mut stream, TAG_PONG, &[]).await;
        return false;
    }
    if first.0 != TAG_EXEC {
        let _ = write_frame(&mut stream, TAG_ERROR, b"unexpected mux request frame").await;
        return false;
    }

    match open_mux_channel(&mut stream, &handle, first.1).await {
        Ok(channel) => pump_mux_channel(&mut stream, channel).await,
        Err(dead) => dead,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MUX_MAGIC, TAG_PING, TAG_PONG, evict_stale_socket, is_eligible, read_frame,
        socket_path_for, target_fingerprint, verify_or_create_private_dir, write_frame,
    };
    use crate::config::SshConfig;
    use crate::ssh::{NativeCommand, ResolvedTarget};
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    fn sample_target(host: &str) -> ResolvedTarget {
        ResolvedTarget {
            alias: "workstation".to_owned(),
            host: host.to_owned(),
            port: 22,
            user: "benne".to_owned(),
            identity_files: vec![PathBuf::from("/tmp/id_ed25519")],
            known_hosts: PathBuf::from("/tmp/known_hosts"),
            proxy_jump: None,
            keepalive_interval: 10,
            keepalive_max: 3,
            routes: vec!["192.168.0.85".to_owned()],
        }
    }

    #[test]
    fn target_fingerprint_changes_with_any_routing_or_identity_field() {
        let a = sample_target("aio-beast.fritz.box");
        let b = sample_target("other.fritz.box");
        assert_ne!(target_fingerprint(&a), target_fingerprint(&b));
        assert_eq!(target_fingerprint(&a), target_fingerprint(&a));
    }

    #[test]
    fn refuses_group_or_world_accessible_mux_directory() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("open");
        fs::create_dir(&dir).expect("mkdir");
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).expect("chmod");
        let err = verify_or_create_private_dir(&dir).unwrap_err();
        assert!(err.contains("group/world-accessible"));
    }

    #[test]
    fn evicts_stale_socket_but_refuses_regular_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sock = tmp.path().join("stale.sock");
        {
            let _listener = UnixListener::bind(&sock).expect("bind socket");
        }
        assert!(sock.exists());
        evict_stale_socket(&sock).expect("evict stale socket");
        assert!(!sock.exists());

        let file = tmp.path().join("not-a-socket");
        fs::write(&file, b"keep").expect("write");
        let err = evict_stale_socket(&file).unwrap_err();
        assert!(err.contains("non-socket"));
        assert!(file.exists());
    }

    #[test]
    fn binary_frame_roundtrip_over_unix_pair() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            let (mut client, mut server) = tokio::net::UnixStream::pair().expect("pair");
            tokio::io::AsyncWriteExt::write_all(&mut client, MUX_MAGIC)
                .await
                .unwrap();
            write_frame(&mut client, TAG_PING, b"hi").await.unwrap();

            let mut magic = [0_u8; 4];
            tokio::io::AsyncReadExt::read_exact(&mut server, &mut magic)
                .await
                .unwrap();
            assert_eq!(&magic, MUX_MAGIC);
            let (tag, payload) = read_frame(&mut server).await.unwrap().unwrap();
            assert_eq!(tag, TAG_PING);
            assert_eq!(payload, b"hi");

            write_frame(&mut server, TAG_PONG, b"").await.unwrap();
            let (tag, payload) = read_frame(&mut client).await.unwrap().unwrap();
            assert_eq!(tag, TAG_PONG);
            assert_eq!(payload, b"");
        });
    }

    #[test]
    fn execute_over_stream_sends_tag_signal_and_exits_immediately_on_shutdown() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            for (trigger_int, expected_sig, expected_code) in
                [(true, 2_u8, 130), (false, 15_u8, 143)]
            {
                let (mut client, mut server) = tokio::net::UnixStream::pair().expect("pair");
                let cmd = crate::ssh::NativeCommand {
                    ssh: crate::config::SshConfig::default(),
                    target: "workstation".to_owned(),
                    remote_command: "sleep 60".to_owned(),
                    allocate_pty: false,
                    input: None,
                    local_forwards: Vec::new(),
                    clasp: None,
                };
                let signal = crate::ssh::ShutdownSignal::new();
                let trigger = signal.clone();

                let server_task = tokio::spawn(async move {
                    let mut magic = [0_u8; 4];
                    tokio::io::AsyncReadExt::read_exact(&mut server, &mut magic)
                        .await
                        .expect("read magic");
                    assert_eq!(&magic, MUX_MAGIC);
                    let (tag, payload) = read_frame(&mut server)
                        .await
                        .expect("read exec")
                        .expect("exec frame");
                    assert_eq!(tag, super::TAG_EXEC);
                    assert_eq!(payload, b"sleep 60");

                    if trigger_int {
                        trigger.trigger_sigint();
                    } else {
                        trigger.trigger_sigterm();
                    }

                    read_frame(&mut server)
                        .await
                        .expect("read signal")
                        .expect("signal frame")
                });

                let outcome = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    super::execute_over_stream(
                        &mut client,
                        &cmd,
                        crate::ssh::RunMode::Capture,
                        &signal,
                    ),
                )
                .await
                .expect("execute_over_stream should exit immediately on signal");

                match outcome {
                    super::StreamExecOutcome::Completed(output) => {
                        assert_eq!(output.status.code(), Some(expected_code));
                    }
                    super::StreamExecOutcome::TransportDead => panic!("unexpected TransportDead"),
                    super::StreamExecOutcome::Fatal(err) => panic!("unexpected Fatal: {err}"),
                }

                let (sig_tag, sig_payload) = server_task.await.expect("server task");
                assert_eq!(sig_tag, super::TAG_SIGNAL);
                assert_eq!(sig_payload, vec![expected_sig]);
            }
        });
    }

    #[test]
    fn mux_accept_loop_stays_alive_while_client_active_resets_idle_deadline_and_exits() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            let tmp = tempfile::tempdir().expect("tempdir");
            let sock = tmp.path().join("idle-test.sock");
            let listener = tokio::net::UnixListener::bind(&sock).expect("bind unix listener");
            let idle_ttl = std::time::Duration::from_millis(120);

            let daemon = tokio::spawn(super::run_mux_accept_loop(
                listener,
                idle_ttl,
                |mut stream| async move {
                    let mut buf = [0_u8; 16];
                    let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
                    false
                },
            ));

            // Hold a client connection longer than idle_ttl; daemon must remain alive.
            let client = tokio::net::UnixStream::connect(&sock)
                .await
                .expect("connect client");
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            assert!(
                !daemon.is_finished(),
                "daemon should stay alive while a client holds a stream"
            );

            // Disconnect client; idle deadline should reset to a fresh idle_ttl.
            drop(client);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            assert!(
                !daemon.is_finished(),
                "daemon should reset idle deadline after client disconnect"
            );

            // Once idle for idle_ttl, daemon should exit cleanly.
            tokio::time::timeout(std::time::Duration::from_secs(2), daemon)
                .await
                .expect("daemon should exit after idle_ttl")
                .expect("daemon task panicked");
        });
    }

    #[test]
    fn mux_accept_loop_exits_immediately_when_client_reports_dead() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            let tmp = tempfile::tempdir().expect("tempdir");
            let sock = tmp.path().join("dead-test.sock");
            let listener = tokio::net::UnixListener::bind(&sock).expect("bind unix listener");

            let daemon = tokio::spawn(super::run_mux_accept_loop(
                listener,
                std::time::Duration::from_secs(60),
                |_stream| async move { true },
            ));

            let _client = tokio::net::UnixStream::connect(&sock)
                .await
                .expect("connect client");

            tokio::time::timeout(std::time::Duration::from_secs(2), daemon)
                .await
                .expect("daemon should exit immediately when client reports dead")
                .expect("daemon task panicked");
        });
    }

    #[test]
    fn mux_honors_ssh_config_control_master_persist_and_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mux_dir = tmp.path().join("custom-mux");
        let ssh = SshConfig {
            control_master: true,
            control_persist_secs: 120,
            control_dir: Some(mux_dir.clone()),
            ..SshConfig::default()
        };
        let command = NativeCommand {
            ssh: ssh.clone(),
            target: "workstation".to_owned(),
            remote_command: "true".to_owned(),
            allocate_pty: false,
            input: None,
            local_forwards: Vec::new(),
            clasp: None,
        };
        assert!(is_eligible(&command));

        let mut disabled = command.clone();
        disabled.ssh.control_master = false;
        assert!(!is_eligible(&disabled));

        let mut zero_persist = command;
        zero_persist.ssh.control_persist_secs = 0;
        assert!(!is_eligible(&zero_persist));

        let resolved = sample_target("workstation.example.test");
        let sock_path = socket_path_for(&ssh, &resolved).expect("socket path");
        assert_eq!(
            sock_path,
            mux_dir.join(format!("m-{}.sock", target_fingerprint(&resolved)))
        );
    }
}
