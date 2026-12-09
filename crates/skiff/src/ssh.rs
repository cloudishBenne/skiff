use crate::config::{ProfileConfig, SshConfig, validate_session_name};
use clasp::backend::{BackendKind, ClipboardBackend, detect_backend};
use clasp::broker::{BrokerHandle, BrokerPolicy, start_background};
use clasp::protocol::{clamp_max_bytes, encode_token_hex, generate_token};
use crossterm::terminal;
use russh::client::{self, ChannelOpenHandle, Handle};
use russh::keys::agent::client::AgentClient;
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, check_known_hosts_path};
use russh::{Channel, ChannelMsg, ChannelOpenFailure, Disconnect};
use signal_hook::consts::{SIGINT, SIGTERM};
use socket2::{SockRef, TcpKeepalive};
use std::env;
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{self, IsTerminal};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::{JoinHandle, JoinSet};

const TRANSPORT_EXIT_CODE: i32 = 255;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Per-route TCP budget when a profile declares several network routes.
const ROUTE_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Bounded kernel TCP retransmit ceiling against half-open Wi-Fi/5G/WireGuard blackholes.
const TCP_USER_TIMEOUT_SECS: u64 = 4;

#[derive(Clone, Debug, Default)]
pub struct ShutdownSignal {
    sigint: Arc<AtomicBool>,
    sigterm: Arc<AtomicBool>,
}

impl ShutdownSignal {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Installs SIGINT and SIGTERM handlers for the current process.
    ///
    /// # Errors
    /// Returns an error when either signal handler cannot be registered.
    pub fn install() -> Result<Self, String> {
        let signal = Self::new();
        signal_hook::flag::register(SIGINT, Arc::clone(&signal.sigint))
            .map_err(|err| format!("failed to install SIGINT handler: {err}"))?;
        signal_hook::flag::register(SIGTERM, Arc::clone(&signal.sigterm))
            .map_err(|err| format!("failed to install SIGTERM handler: {err}"))?;
        Ok(signal)
    }

    pub fn trigger_sigint(&self) {
        self.sigint.store(true, Ordering::SeqCst);
    }

    pub fn trigger_sigterm(&self) {
        self.sigterm.store(true, Ordering::SeqCst);
    }

    #[must_use]
    pub fn exit_code(&self) -> Option<i32> {
        if self.sigterm.load(Ordering::SeqCst) {
            Some(143)
        } else if self.sigint.load(Ordering::SeqCst) {
            Some(130)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeStatus {
    code: i32,
}

impl NativeStatus {
    #[must_use]
    pub(crate) const fn from_code(code: i32) -> Self {
        Self { code }
    }

    #[must_use]
    pub const fn code(self) -> Option<i32> {
        Some(self.code)
    }

    #[must_use]
    pub const fn success(self) -> bool {
        self.code == 0
    }
}

impl fmt::Display for NativeStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "exit status: {}", self.code)
    }
}

#[derive(Debug)]
pub enum WaitOutcome {
    Exited(NativeStatus),
    Interrupted(i32),
}

#[derive(Debug)]
pub struct NativeOutput {
    pub status: NativeStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub combined: Vec<u8>,
}

#[must_use]
pub fn sleep_interruptible(duration: Duration, signal: &ShutdownSignal) -> Option<i32> {
    let deadline = Instant::now() + duration;
    loop {
        if let Some(code) = signal.exit_code() {
            return Some(code);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoopbackHost {
    Ipv4,
    Localhost,
    Ipv6,
}

impl LoopbackHost {
    /// Parses one of the explicitly allowed loopback host spellings.
    ///
    /// # Errors
    /// Returns an error for every non-loopback or malformed host.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "127.0.0.1" => Ok(Self::Ipv4),
            "localhost" => Ok(Self::Localhost),
            "[::1]" | "::1" => Ok(Self::Ipv6),
            _ => Err(format!(
                "refusing non-loopback forward host {raw:?} (allowed: 127.0.0.1, localhost, [::1])"
            )),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "127.0.0.1",
            Self::Localhost => "localhost",
            Self::Ipv6 => "[::1]",
        }
    }

    const fn bind_ip(self) -> IpAddr {
        match self {
            Self::Ipv4 | Self::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
            Self::Ipv6 => IpAddr::V6(Ipv6Addr::LOCALHOST),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoopbackForward {
    pub bind_host: LoopbackHost,
    pub local_port: u16,
    pub remote_host: LoopbackHost,
    pub remote_port: u16,
}

impl LoopbackForward {
    /// Parses a loopback-only local-forward specification.
    ///
    /// # Errors
    /// Returns an error for malformed fields, zero ports, or non-loopback hosts.
    pub fn parse(raw: &str) -> Result<Self, String> {
        raw.parse()
    }

    #[must_use]
    pub fn to_ssh_spec(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.bind_host.as_str(),
            self.local_port,
            self.remote_host.as_str(),
            self.remote_port
        )
    }
}

impl fmt::Display for LoopbackForward {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_ssh_spec())
    }
}

impl std::str::FromStr for LoopbackForward {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let tokens = split_forward_tokens(raw)?;
        match tokens.as_slice() {
            [local_port, remote_host, remote_port] => Ok(Self {
                bind_host: LoopbackHost::Ipv4,
                local_port: parse_forward_port(local_port)?,
                remote_host: LoopbackHost::parse(remote_host)?,
                remote_port: parse_forward_port(remote_port)?,
            }),
            [bind_host, local_port, remote_host, remote_port] => Ok(Self {
                bind_host: LoopbackHost::parse(bind_host)?,
                local_port: parse_forward_port(local_port)?,
                remote_host: LoopbackHost::parse(remote_host)?,
                remote_port: parse_forward_port(remote_port)?,
            }),
            _ => Err("forward must be [bind_host:]local_port:remote_host:remote_port".to_owned()),
        }
    }
}

fn split_forward_tokens(raw: &str) -> Result<Vec<&str>, String> {
    let mut tokens = Vec::new();
    let mut start = 0;
    let mut bracketed = false;
    for (index, byte) in raw.bytes().enumerate() {
        match byte {
            b'[' if !bracketed => bracketed = true,
            b']' if bracketed => bracketed = false,
            b':' if !bracketed => {
                tokens.push(&raw[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if bracketed {
        return Err("unclosed '[' in forward specification".to_owned());
    }
    tokens.push(&raw[start..]);
    if tokens.iter().any(|token| token.is_empty()) {
        return Err("forward specification contains an empty field".to_owned());
    }
    Ok(tokens)
}

fn parse_forward_port(raw: &str) -> Result<u16, String> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| format!("invalid forward port {raw:?}"))?;
    if port == 0 {
        return Err("forward port must be 1..=65535".to_owned());
    }
    Ok(port)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardAttachment {
    Direct,
    ManagedOnLiveMaster,
}

#[derive(Clone, Debug)]
pub struct ControlSocketSpec {
    pub dir: PathBuf,
    pub path: PathBuf,
    pub persist_secs: u64,
}

#[derive(Clone, Debug)]
pub enum ControlSocketState {
    Disabled,
    Fresh(ControlSocketSpec),
    Live(ControlSocketSpec),
}

/// Compatibility shim retained for callers migrating from OpenSSH control sockets.
///
/// # Errors
/// This native implementation currently cannot fail.
pub fn prepare_control_socket(
    _ssh: &SshConfig,
    _destination: &str,
) -> Result<Option<ControlSocketSpec>, String> {
    Ok(None)
}

/// Reports that native sessions do not use an external control socket.
///
/// # Errors
/// This native implementation currently cannot fail.
pub fn prepare_control_socket_state(
    _ssh: &SshConfig,
    _destination: &str,
) -> Result<ControlSocketState, String> {
    Ok(ControlSocketState::Disabled)
}

pub struct LocalForwardGuard;

impl LocalForwardGuard {
    /// Rejects attempts to attach forwarding to a legacy control socket.
    ///
    /// # Errors
    /// Always returns an error because native forwarding belongs to the live russh session.
    pub fn attach(
        _control: &ControlSocketSpec,
        _config_file: Option<&str>,
        _destination: &str,
        _forwards: &[LoopbackForward],
    ) -> Result<Self, String> {
        Err(
            "native russh forwarding is attached to the live session, not a control socket"
                .to_owned(),
        )
    }

    /// Closes the compatibility guard.
    ///
    /// # Errors
    /// This no-op compatibility implementation currently cannot fail.
    pub fn close(&mut self) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ClaspSessionOptions {
    pub allow_get: bool,
    pub max_gets: Option<u32>,
    pub allow_open: bool,
    pub max_opens: u32,
    pub max_bytes: usize,
}

#[derive(Clone)]
pub struct ClaspCommandSpec {
    session_id: String,
    token_hex: String,
    local_socket: PathBuf,
    pub allow_open: bool,
}

impl fmt::Debug for ClaspCommandSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClaspCommandSpec")
            .field("session_id", &self.session_id)
            .field("local_socket", &self.local_socket)
            .field("allow_open", &self.allow_open)
            .finish_non_exhaustive()
    }
}

impl ClaspCommandSpec {
    #[must_use]
    pub fn dry_run_preview(allow_open: bool) -> Self {
        Self {
            session_id: "dry-run".to_owned(),
            token_hex: String::new(),
            local_socket: PathBuf::from("<native-clasp-socket>"),
            allow_open,
        }
    }
}

pub struct ClaspSession {
    _temp_dir: TempDir,
    broker: Option<BrokerHandle>,
    spec: ClaspCommandSpec,
}

impl ClaspSession {
    /// Starts the local Clasp broker used by the native SSH session.
    ///
    /// # Errors
    /// Returns an error for invalid policy, unavailable clipboard, RNG, or broker setup failures.
    pub fn start(
        ssh: &SshConfig,
        _destination: &str,
        options: ClaspSessionOptions,
    ) -> Result<Self, String> {
        validate_clasp_ssh_extra_args(&ssh.extra_args)?;
        let backend: Arc<dyn ClipboardBackend> = Arc::from(
            detect_backend(BackendKind::Auto)
                .map_err(|err| format!("cannot start Clasp bridge: {err}"))?,
        );
        let token = generate_token().map_err(|err| format!("RNG error: {err}"))?;
        let token_hex = encode_token_hex(&token);
        let mut id_bytes = [0_u8; 8];
        getrandom::fill(&mut id_bytes)
            .map_err(|err| format!("failed to generate session id: {err}"))?;
        let mut session_id = String::with_capacity(16);
        for byte in id_bytes {
            let _ = write!(session_id, "{byte:02x}");
        }
        let temp_dir = tempfile::Builder::new()
            .prefix("skiff-clasp-")
            .tempdir()
            .map_err(|err| format!("failed to create Clasp temp dir: {err}"))?;
        fs::set_permissions(temp_dir.path(), fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("failed to secure Clasp temp dir: {err}"))?;
        let local_socket = temp_dir.path().join("clasp.sock");
        let mut policy = BrokerPolicy::set_only(token);
        policy.allow_get = options.allow_get;
        policy.max_gets = options.allow_get.then_some(options.max_gets.unwrap_or(1));
        policy.allow_open = options.allow_open;
        policy.max_opens = if options.allow_open {
            options.max_opens
        } else {
            0
        };
        policy.max_bytes = clamp_max_bytes(options.max_bytes);
        policy
            .validate()
            .map_err(|err| format!("invalid Clasp policy: {err}"))?;
        let broker = start_background(local_socket.clone(), policy, backend)
            .map_err(|err| format!("failed to start Clasp broker: {err}"))?;
        Ok(Self {
            _temp_dir: temp_dir,
            broker: Some(broker),
            spec: ClaspCommandSpec {
                session_id,
                token_hex,
                local_socket,
                allow_open: options.allow_open,
            },
        })
    }

    #[must_use]
    pub fn command_spec(&self) -> ClaspCommandSpec {
        self.spec.clone()
    }

    #[must_use]
    pub const fn control_socket(&self) -> Option<&ControlSocketSpec> {
        None
    }

    /// Stops the local Clasp broker.
    ///
    /// # Errors
    /// This operation currently cannot fail.
    pub fn close(&mut self) -> Result<(), String> {
        if let Some(broker) = self.broker.take() {
            broker.shutdown();
        }
        Ok(())
    }
}

impl Drop for ClaspSession {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// Validates the legacy SSH option list accepted for a Clasp session.
///
/// # Errors
/// Returns an error for options that cannot be represented safely by the native transport.
pub fn validate_clasp_ssh_extra_args(extra_args: &[String]) -> Result<(), String> {
    validate_native_extra_args(extra_args)
}

/// Validates the legacy SSH option list accepted for local forwarding.
///
/// # Errors
/// Returns an error for options that cannot be represented safely by the native transport.
pub fn validate_local_forward_ssh_extra_args(extra_args: &[String]) -> Result<(), String> {
    validate_native_extra_args(extra_args)
}

fn validate_native_extra_args(extra_args: &[String]) -> Result<(), String> {
    let mut index = 0;
    while index < extra_args.len() {
        let arg = &extra_args[index];
        if arg == "-J" {
            index += 2;
            if index > extra_args.len() {
                return Err("ssh.extra_args -J requires a value".to_owned());
            }
            continue;
        }
        if arg.starts_with("-J") || arg.to_ascii_lowercase().starts_with("-oproxyjump=") {
            index += 1;
            continue;
        }
        return Err(format!(
            "ssh.extra_args entry {arg:?} is unsupported by the native transport; use typed config fields"
        ));
    }
    Ok(())
}

#[must_use]
pub fn shell_single_quote(input: &str) -> String {
    format!("'{}'", input.replace('\'', "'\\''"))
}

/// Quotes an argument vector for the remote POSIX shell.
///
/// # Errors
/// Returns an error when the vector is empty.
pub fn quote_remote_argv(argv: &[String]) -> Result<String, String> {
    if argv.is_empty() {
        return Err("remote command must not be empty".to_owned());
    }
    Ok(argv
        .iter()
        .map(|arg| shell_single_quote(arg))
        .collect::<Vec<_>>()
        .join(" "))
}

fn clasp_env_prefix(spec: &ClaspCommandSpec) -> String {
    let browser = if spec.allow_open {
        " export BROWSER='clasp open';"
    } else {
        ""
    };
    format!(
        "export CLASP_SOCKET=\"$HOME/.cache/skiff/clasp-current.sock\"; export CLASP_TOKEN_FILE=\"$HOME/.cache/skiff/clasp-current.tok\";{browser} "
    )
}

/// Builds the remote interactive entrypoint with optional Clasp environment.
///
/// # Errors
/// Returns an error for an invalid Zellij session name.
pub fn build_remote_entrypoint_for_spec(
    profile: &ProfileConfig,
    session_override: Option<&str>,
    clasp: Option<&ClaspCommandSpec>,
) -> Result<String, String> {
    let session = session_override.unwrap_or(&profile.zellij.session);
    validate_session_name(session)?;
    let core = profile.zellij.remote_shell.as_ref().map_or_else(
        || format!("zellij attach -c {}", shell_single_quote(session)),
        Clone::clone,
    );
    Ok(clasp.map_or(core.clone(), |spec| {
        format!("{}{core}", clasp_env_prefix(spec))
    }))
}

/// Builds the remote interactive entrypoint without Clasp.
///
/// # Errors
/// Returns an error for an invalid Zellij session name.
pub fn build_remote_entrypoint(
    profile: &ProfileConfig,
    session_override: Option<&str>,
) -> Result<String, String> {
    build_remote_entrypoint_for_spec(profile, session_override, None)
}

#[derive(Clone)]
pub struct NativeCommand {
    pub(crate) ssh: SshConfig,
    pub(crate) target: String,
    pub(crate) remote_command: String,
    pub(crate) allocate_pty: bool,
    pub(crate) input: Option<Vec<u8>>,
    pub(crate) local_forwards: Vec<LoopbackForward>,
    pub(crate) clasp: Option<ClaspCommandSpec>,
}

impl fmt::Debug for NativeCommand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeRusshCommand")
            .field("target", &self.target)
            .field("allocate_pty", &self.allocate_pty)
            .field("remote_command", &self.remote_command)
            .field("local_forwards", &self.local_forwards)
            .field("clasp", &self.clasp.as_ref().map(|_| "enabled"))
            .finish_non_exhaustive()
    }
}

impl NativeCommand {
    #[must_use]
    pub fn remote_command(&self) -> &str {
        &self.remote_command
    }
    pub fn set_input(&mut self, input: Vec<u8>) {
        self.input = Some(input);
    }
    /// Executes the command and captures its output.
    ///
    /// # Errors
    /// Returns an I/O error wrapping native SSH setup or transport failures.
    pub fn output(&mut self) -> io::Result<NativeOutput> {
        self.run_capture().map_err(io::Error::other)
    }
    /// Executes the command and returns captured native SSH output.
    ///
    /// # Errors
    /// Returns an error for runtime, connection, authentication, or channel failures.
    pub fn run_capture(&mut self) -> Result<NativeOutput, String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("failed to create async runtime: {err}"))?;
        runtime.block_on(run_native(
            self.clone(),
            RunMode::Capture,
            &ShutdownSignal::new(),
        ))
    }
    /// Executes the command with live terminal I/O and signal forwarding.
    ///
    /// # Errors
    /// Returns an error for runtime, connection, authentication, terminal, or channel failures.
    pub fn run_live(&mut self, signal: &ShutdownSignal) -> Result<WaitOutcome, String> {
        if let Some(code) = signal.exit_code() {
            return Ok(WaitOutcome::Interrupted(code));
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("failed to create async runtime: {err}"))?;
        match runtime.block_on(run_native(self.clone(), RunMode::Live, signal)) {
            Ok(output) => signal.exit_code().map_or_else(
                || Ok(WaitOutcome::Exited(output.status)),
                |code| Ok(WaitOutcome::Interrupted(code)),
            ),
            Err(err) if is_transport_error(&err) => Ok(WaitOutcome::Exited(NativeStatus {
                code: TRANSPORT_EXIT_CODE,
            })),
            Err(err) => Err(err),
        }
    }
}

/// Executes a prepared native command with signal forwarding.
///
/// # Errors
/// Returns an error for native SSH or terminal failures.
pub fn run_command_with_signal(
    command: &mut NativeCommand,
    signal: &ShutdownSignal,
) -> Result<WaitOutcome, String> {
    command.run_live(signal)
}

/// Builds an interactive native SSH command with forwarding options.
///
/// # Errors
/// Returns an error for invalid configuration or an unresolved destination.
pub fn build_interactive_ssh_command_with_options(
    profile: &ProfileConfig,
    resolved_host: &str,
    session_override: Option<&str>,
    clasp: Option<&ClaspCommandSpec>,
    local_forwards: &[LoopbackForward],
    _attachment: ForwardAttachment,
) -> Result<(NativeCommand, String), String> {
    validate_native_extra_args(&profile.ssh.extra_args)?;
    let destination = profile
        .ssh
        .destination(Some(resolved_host))
        .ok_or_else(|| "cannot determine SSH destination".to_owned())?;
    let remote_command = build_remote_entrypoint_for_spec(profile, session_override, clasp)?;
    Ok((
        NativeCommand {
            ssh: profile.ssh.clone(),
            target: destination.clone(),
            remote_command,
            allocate_pty: true,
            input: None,
            local_forwards: local_forwards.to_vec(),
            clasp: clasp.cloned(),
        },
        destination,
    ))
}

/// Builds an interactive native SSH command.
///
/// # Errors
/// Returns an error for invalid configuration or an unresolved destination.
pub fn build_interactive_ssh_command(
    profile: &ProfileConfig,
    resolved_host: &str,
    session_override: Option<&str>,
    clasp: Option<&ClaspCommandSpec>,
) -> Result<(NativeCommand, String), String> {
    build_interactive_ssh_command_with_options(
        profile,
        resolved_host,
        session_override,
        clasp,
        &[],
        ForwardAttachment::Direct,
    )
}

/// Builds a native remote-exec command with forwarding options.
///
/// # Errors
/// Returns an error for invalid configuration, destination, or argument vector.
pub fn build_exec_ssh_command_with_options(
    profile: &ProfileConfig,
    resolved_host: Option<&str>,
    allocate_pty: bool,
    argv: &[String],
    clasp: Option<&ClaspCommandSpec>,
    local_forwards: &[LoopbackForward],
    _attachment: ForwardAttachment,
) -> Result<(NativeCommand, String, String), String> {
    validate_native_extra_args(&profile.ssh.extra_args)?;
    let destination = profile
        .ssh
        .destination(resolved_host)
        .ok_or_else(|| "cannot determine SSH destination".to_owned())?;
    let quoted = quote_remote_argv(argv)?;
    let core = format!("export PATH=\"$HOME/.local/bin:$HOME/bin:$PATH\"; exec {quoted}");
    let remote_command = clasp.map_or(core.clone(), |spec| {
        format!("{}{core}", clasp_env_prefix(spec))
    });
    Ok((
        NativeCommand {
            ssh: profile.ssh.clone(),
            target: destination.clone(),
            remote_command: remote_command.clone(),
            allocate_pty,
            input: None,
            local_forwards: local_forwards.to_vec(),
            clasp: clasp.cloned(),
        },
        destination,
        remote_command,
    ))
}

/// Builds a native remote-exec command.
///
/// # Errors
/// Returns an error for invalid configuration, destination, or argument vector.
pub fn build_exec_ssh_command(
    profile: &ProfileConfig,
    resolved_host: Option<&str>,
    allocate_pty: bool,
    argv: &[String],
) -> Result<(NativeCommand, String), String> {
    let (command, destination, _) = build_exec_ssh_command_with_options(
        profile,
        resolved_host,
        allocate_pty,
        argv,
        None,
        &[],
        ForwardAttachment::Direct,
    )?;
    Ok((command, destination))
}

/// Builds the native command used to list remote Zellij sessions.
///
/// # Errors
/// Returns an error for invalid configuration or an unresolved destination.
pub fn build_list_sessions_ssh_command(
    profile: &ProfileConfig,
    resolved_host: Option<&str>,
) -> Result<(NativeCommand, String), String> {
    let argv = vec!["sh".to_owned(), "-lc".to_owned(),
        "command -v zellij >/dev/null 2>&1 || { echo SKIFF_NO_ZELLIJ >&2; exit 127; }; zellij list-sessions 2>&1".to_owned()];
    build_exec_ssh_command(profile, resolved_host, false, &argv)
}

/// Builds the native command used by remote clip modes.
///
/// # Errors
/// Returns an error for unsupported legacy SSH options.
pub fn build_clip_native_command(
    ssh: &SshConfig,
    destination: &str,
    tty: bool,
    remote_command: String,
    input: Option<Vec<u8>>,
) -> Result<NativeCommand, String> {
    validate_native_extra_args(&ssh.extra_args)?;
    Ok(NativeCommand {
        ssh: ssh.clone(),
        target: destination.to_owned(),
        remote_command,
        allocate_pty: tty,
        input,
        local_forwards: Vec::new(),
        clasp: None,
    })
}

#[derive(Clone, Copy)]
pub(crate) enum RunMode {
    Live,
    Capture,
}

#[derive(Clone, Debug)]
struct ForwardBinding {
    remote_socket: String,
    local_socket: PathBuf,
}

#[derive(Clone)]
pub(crate) struct ClientHandler {
    host: String,
    port: u16,
    known_hosts: PathBuf,
    forward: Arc<RwLock<Option<ForwardBinding>>>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        let key = server_public_key.public_key();
        std::future::ready(
            check_known_hosts_path(&self.host, self.port, &key, &self.known_hosts)
                .map_err(Into::into),
        )
    }

    fn server_channel_open_forwarded_streamlocal(
        &mut self,
        channel: Channel<client::Msg>,
        socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        let expected = self.forward.read().ok().and_then(|guard| guard.clone());
        let requested = socket_path.to_owned();
        async move {
            let Some(binding) = expected.filter(|binding| binding.remote_socket == requested)
            else {
                reply
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                return Ok(());
            };
            match UnixStream::connect(&binding.local_socket).await {
                Ok(mut local) => {
                    reply.accept().await;
                    tokio::spawn(async move {
                        let mut remote = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                    });
                }
                Err(_) => reply.reject(ChannelOpenFailure::ConnectFailed).await,
            }
            Ok(())
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ResolvedTarget {
    pub(crate) alias: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) user: String,
    pub(crate) identity_files: Vec<PathBuf>,
    pub(crate) known_hosts: PathBuf,
    pub(crate) proxy_jump: Option<String>,
    pub(crate) keepalive_interval: u16,
    pub(crate) keepalive_max: u8,
    /// Profile routes replacing a configured `ProxyCommand`; empty means connect to `host`.
    pub(crate) routes: Vec<String>,
}

impl ResolvedTarget {
    pub(crate) fn resolve(ssh: &SshConfig, target: &str) -> Result<Self, String> {
        validate_native_extra_args(&ssh.extra_args)?;
        let (target_user, raw_target) = split_user_host(target);
        let alias = ssh.alias.as_deref().unwrap_or(raw_target).to_owned();
        let config_path = ssh
            .config_file
            .as_ref()
            .map_or_else(default_ssh_config, PathBuf::from);
        let parsed = if config_path.is_file() {
            Some(
                russh_config::parse(
                    &crate::ssh_config::load_normalized(
                        &config_path,
                        &home_dir().join(".ssh"),
                        &home_dir(),
                    )?,
                    &alias,
                )
                .map_err(|err| format!("failed to parse {}: {err}", config_path.display()))?,
            )
        } else if ssh.config_file.is_some() {
            return Err(format!(
                "SSH config file {} does not exist",
                config_path.display()
            ));
        } else {
            None
        };
        if parsed
            .as_ref()
            .and_then(|cfg| cfg.host_config.strict_host_key_checking)
            == Some(false)
        {
            return Err(format!(
                "SSH host {alias:?} disables StrictHostKeyChecking; native Skiff requires fail-closed verification"
            ));
        }
        if ssh.routes.is_empty()
            && parsed
                .as_ref()
                .and_then(|cfg| cfg.host_config.proxy_command.as_ref())
                .is_some()
        {
            return Err("ProxyCommand is refused because it would execute an external helper; use ProxyJump".to_owned());
        }
        let host = ssh
            .host
            .as_deref()
            .filter(|_| ssh.alias.is_none())
            .or_else(|| parsed.as_ref().map(russh_config::Config::host))
            .unwrap_or(raw_target)
            .to_owned();
        let port = if ssh.alias.is_some() && ssh.port == 22 {
            parsed.as_ref().map_or(22, russh_config::Config::port)
        } else {
            ssh.port
        };
        let user = ssh
            .user
            .clone()
            .or_else(|| target_user.map(str::to_owned))
            .or_else(|| parsed.as_ref().map(russh_config::Config::user))
            .unwrap_or_else(current_user);
        let mut identity_files = Vec::new();
        if let Some(path) = ssh.identity_file.as_deref() {
            identity_files.push(expand_home(path));
        }
        if let Some(files) = parsed
            .as_ref()
            .and_then(|cfg| cfg.host_config.identity_file.as_ref())
        {
            for path in files {
                if !identity_files.contains(path) {
                    identity_files.push(path.clone());
                }
            }
        }
        let known_hosts = parsed
            .as_ref()
            .and_then(|cfg| cfg.host_config.user_known_hosts_file.clone())
            .unwrap_or_else(default_known_hosts);
        let proxy_jump = proxy_jump_from_extra(&ssh.extra_args).or_else(|| {
            parsed
                .as_ref()
                .and_then(|cfg| cfg.host_config.proxy_jump.clone())
        });
        Ok(Self {
            alias,
            host,
            port,
            user,
            identity_files,
            known_hosts,
            proxy_jump,
            keepalive_interval: ssh.server_alive_interval,
            keepalive_max: ssh.server_alive_count_max,
            routes: ssh.routes.clone(),
        })
    }

    fn handler(&self, forward: Arc<RwLock<Option<ForwardBinding>>>) -> ClientHandler {
        ClientHandler {
            // OpenSSH lowercases the host name before known_hosts lookup and when recording keys.
            host: self.host.to_ascii_lowercase(),
            port: self.port,
            known_hosts: self.known_hosts.clone(),
            forward,
        }
    }

    fn client_config(&self) -> Arc<client::Config> {
        Arc::new(client::Config {
            keepalive_interval: (self.keepalive_interval > 0)
                .then(|| Duration::from_secs(u64::from(self.keepalive_interval))),
            keepalive_max: usize::from(self.keepalive_max),
            inactivity_timeout: None,
            nodelay: true,
            ..Default::default()
        })
    }
}

fn split_user_host(target: &str) -> (Option<&str>, &str) {
    target
        .rsplit_once('@')
        .map_or((None, target), |(user, host)| (Some(user), host))
}
fn home_dir() -> PathBuf {
    env::var_os("HOME").map_or_else(|| PathBuf::from("/nonexistent"), PathBuf::from)
}
fn default_ssh_config() -> PathBuf {
    home_dir().join(".ssh/config")
}
fn default_known_hosts() -> PathBuf {
    home_dir().join(".ssh/known_hosts")
}
fn expand_home(path: &str) -> PathBuf {
    path.strip_prefix("~/")
        .map_or_else(|| PathBuf::from(path), |rest| home_dir().join(rest))
}
fn current_user() -> String {
    env::var("USER").unwrap_or_else(|_| "root".to_owned())
}

fn proxy_jump_from_extra(args: &[String]) -> Option<String> {
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "-J" {
            return args.get(index + 1).cloned();
        }
        if let Some(value) = arg.strip_prefix("-J").filter(|value| !value.is_empty()) {
            return Some(value.to_owned());
        }
        if arg.to_ascii_lowercase().starts_with("-oproxyjump=") {
            return arg.split_once('=').map(|(_, value)| value.to_owned());
        }
        index += 1;
    }
    None
}

pub(crate) struct NativeSession {
    pub(crate) handle: Arc<AsyncMutex<Handle<ClientHandler>>>,
    forward: Arc<RwLock<Option<ForwardBinding>>>,
    jump_handles: Vec<Handle<ClientHandler>>,
}

impl NativeSession {
    pub(crate) async fn connect(ssh: &SshConfig, target: &str) -> Result<Self, String> {
        let resolved = ResolvedTarget::resolve(ssh, target)?;
        let forward = Arc::new(RwLock::new(None));
        if let Some(jump) = resolved.proxy_jump.as_deref() {
            if jump.contains(',') {
                return Err(
                    "multiple ProxyJump hops are not supported; configure one native jump host"
                        .to_owned(),
                );
            }
            let jump_ssh = SshConfig {
                alias: Some(jump.to_owned()),
                config_file: ssh.config_file.clone(),
                server_alive_interval: ssh.server_alive_interval,
                server_alive_count_max: ssh.server_alive_count_max,
                ..SshConfig::default()
            };
            let jump_target = ResolvedTarget::resolve(&jump_ssh, jump)?;
            if jump_target.proxy_jump.is_some() {
                return Err("nested ProxyJump is not supported".to_owned());
            }
            let jump_forward = Arc::new(RwLock::new(None));
            let mut jump_handle = tokio::time::timeout(
                DEFAULT_CONNECT_TIMEOUT,
                client::connect(
                    jump_target.client_config(),
                    (jump_target.host.as_str(), jump_target.port),
                    jump_target.handler(jump_forward),
                ),
            )
            .await
            .map_err(|_| "ProxyJump connection timed out".to_owned())?
            .map_err(|err| format!("ProxyJump connection failed: {err}"))?;
            authenticate(&mut jump_handle, &jump_target).await?;
            let channel = jump_handle
                .channel_open_direct_tcpip(
                    resolved.host.clone(),
                    u32::from(resolved.port),
                    "127.0.0.1",
                    0,
                )
                .await
                .map_err(|err| format!("ProxyJump direct-tcpip failed: {err}"))?;
            let mut handle = client::connect_stream(
                resolved.client_config(),
                channel.into_stream(),
                resolved.handler(Arc::clone(&forward)),
            )
            .await
            .map_err(|err| format!("SSH connection through ProxyJump failed: {err}"))?;
            authenticate(&mut handle, &resolved).await?;
            return Ok(Self {
                handle: Arc::new(AsyncMutex::new(handle)),
                forward,
                jump_handles: vec![jump_handle],
            });
        }
        let stream = if resolved.routes.is_empty() {
            connect_tcp_hardened(&resolved.host, resolved.port, DEFAULT_CONNECT_TIMEOUT).await?
        } else {
            connect_first_route(&resolved.routes, resolved.port).await?
        };
        let mut handle = tokio::time::timeout(
            DEFAULT_CONNECT_TIMEOUT,
            client::connect_stream(
                resolved.client_config(),
                stream,
                resolved.handler(Arc::clone(&forward)),
            ),
        )
        .await
        .map_err(|_| "SSH connection timed out".to_owned())?
        .map_err(|err| format!("SSH connection failed: {err}"))?;
        authenticate(&mut handle, &resolved).await?;
        Ok(Self {
            handle: Arc::new(AsyncMutex::new(handle)),
            forward,
            jump_handles: Vec::new(),
        })
    }

    async fn disconnect(&mut self) {
        let _ = self
            .handle
            .lock()
            .await
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
        for handle in &mut self.jump_handles {
            let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        }
    }
}

/// Configures `TCP_NODELAY`, `SO_KEEPALIVE`, and Linux/Android `TCP_USER_TIMEOUT` so
/// roaming Wi-Fi/5G/WireGuard blackholes fail fast instead of hanging for minutes.
pub(crate) fn harden_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(10))
        .with_interval(Duration::from_secs(3));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let keepalive = keepalive.with_retries(3);
    let _ = sock.set_tcp_keepalive(&keepalive);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let _ = sock.set_tcp_user_timeout(Some(Duration::from_secs(TCP_USER_TIMEOUT_SECS)));
}

async fn connect_tcp_hardened(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| "SSH connection timed out".to_owned())?
        .map_err(|err| format!("SSH connection failed: {err}"))?;
    harden_tcp_stream(&stream);
    Ok(stream)
}

/// Races all declared profile routes concurrently (Happy-Eyeballs style) and returns
/// the first TCP stream that connects, eliminating sequential DNS-miss / dead-route stalls.
async fn connect_first_route(routes: &[String], port: u16) -> Result<TcpStream, String> {
    if routes.len() == 1 {
        return connect_tcp_hardened(&routes[0], port, ROUTE_CONNECT_TIMEOUT).await;
    }
    let mut set = JoinSet::new();
    for route in routes {
        let route = route.clone();
        set.spawn(async move {
            tokio::time::timeout(
                ROUTE_CONNECT_TIMEOUT,
                TcpStream::connect((route.as_str(), port)),
            )
            .await
            .ok()
            .and_then(Result::ok)
        });
    }
    while let Some(joined) = set.join_next().await {
        if let Ok(Some(stream)) = joined {
            set.abort_all();
            harden_tcp_stream(&stream);
            return Ok(stream);
        }
    }
    Err(format!(
        "SSH connection failed: none of {} profile route(s) reachable on port {port}",
        routes.len()
    ))
}

async fn authenticate(
    handle: &mut Handle<ClientHandler>,
    target: &ResolvedTarget,
) -> Result<(), String> {
    let mut cached_rsa_hash: Option<Option<russh::keys::HashAlg>> = None;
    #[cfg(unix)]
    if env::var_os("SSH_AUTH_SOCK").is_some()
        && let Ok(mut agent) = AgentClient::connect_env().await
    {
        if let Some(binding) = handle.agent_session_binding() {
            let _ = agent.bind_session(binding, false).await;
        }
        if let Ok(identities) = agent.request_identities().await {
            for identity in identities {
                let key = identity.public_key().into_owned();
                let hash = if key.algorithm().is_rsa() {
                    if let Some(cached) = cached_rsa_hash {
                        cached
                    } else {
                        let negotiated = handle
                            .best_supported_rsa_hash()
                            .await
                            .map_err(|err| format!("failed to negotiate RSA hash: {err}"))?
                            .flatten();
                        cached_rsa_hash = Some(negotiated);
                        negotiated
                    }
                } else {
                    None
                };
                match handle
                    .authenticate_publickey_with(target.user.clone(), key, hash, &mut agent)
                    .await
                {
                    Ok(result) if result.success() => return Ok(()),
                    Ok(_) | Err(_) => {}
                }
            }
        }
    }
    for path in &target.identity_files {
        let Ok(key) = russh::keys::load_secret_key(path, None) else {
            continue;
        };
        let hash = if key.algorithm().is_rsa() {
            if let Some(cached) = cached_rsa_hash {
                cached
            } else {
                let negotiated = handle
                    .best_supported_rsa_hash()
                    .await
                    .map_err(|err| format!("failed to negotiate RSA hash: {err}"))?
                    .flatten();
                cached_rsa_hash = Some(negotiated);
                negotiated
            }
        } else {
            None
        };
        let result = handle
            .authenticate_publickey(
                target.user.clone(),
                PrivateKeyWithHashAlg::new(Arc::new(key), hash),
            )
            .await
            .map_err(|err| format!("public-key authentication failed: {err}"))?;
        if result.success() {
            return Ok(());
        }
    }
    Err(format!(
        "SSH authentication failed for {} (agent and configured identity files exhausted)",
        target.alias
    ))
}

async fn run_native(
    command: NativeCommand,
    mode: RunMode,
    signal: &ShutdownSignal,
) -> Result<NativeOutput, String> {
    match crate::mux::try_run_via_mux(&command, mode, signal).await {
        crate::mux::MuxAttempt::Completed(output) => return Ok(output),
        crate::mux::MuxAttempt::Fatal(err) => return Err(err),
        crate::mux::MuxAttempt::Skip | crate::mux::MuxAttempt::Fallback => {}
    }
    let mut session = NativeSession::connect(&command.ssh, &command.target).await?;
    let mut remote_clasp_socket = None;
    if let Some(spec) = command.clasp.as_ref() {
        remote_clasp_socket = Some(prepare_native_clasp(&mut session, spec).await?);
    }
    let forward_tasks =
        start_local_forwards(Arc::clone(&session.handle), &command.local_forwards).await?;
    let result = run_channel(Arc::clone(&session.handle), &command, mode, signal).await;
    for task in forward_tasks {
        task.abort();
    }
    if let Some(socket) = remote_clasp_socket {
        let _ = session
            .handle
            .lock()
            .await
            .cancel_streamlocal_forward(socket)
            .await;
        if let Ok(mut guard) = session.forward.write() {
            *guard = None;
        }
    }
    session.disconnect().await;
    result
}

async fn prepare_native_clasp(
    session: &mut NativeSession,
    spec: &ClaspCommandSpec,
) -> Result<String, String> {
    // Provision the remote token/symlinks and return `$HOME` in a single SSH exec roundtrip.
    let provision = format!(
        "umask 077 && dir=\"$HOME/.cache/skiff\" && mkdir -p \"$dir\" && chmod 700 \"$dir\" && tok=\"$dir/clasp-{}.tok\" && cat > \"$tok\" && chmod 600 \"$tok\" && ln -sfn \"$dir/clasp-{}.sock\" \"$dir/clasp-current.sock\" && cp -f \"$tok\" \"$dir/clasp-current.tok.tmp\" && chmod 600 \"$dir/clasp-current.tok.tmp\" && mv -f \"$dir/clasp-current.tok.tmp\" \"$dir/clasp-current.tok\" && printf '%s' \"$HOME\"",
        spec.session_id, spec.session_id
    );
    let token = format!("{}\n", spec.token_hex);
    let provisioned = exec_capture(
        Arc::clone(&session.handle),
        &provision,
        Some(token.into_bytes()),
    )
    .await?;
    if !provisioned.status.success() {
        return Err(format!(
            "remote Clasp provisioning failed ({})",
            provisioned.status
        ));
    }
    let remote_home = String::from_utf8(provisioned.stdout)
        .map_err(|_| "remote HOME is not valid UTF-8".to_owned())?;
    if !remote_home.starts_with('/') || remote_home.contains(['\n', '\r', '\0']) {
        return Err("remote HOME returned an invalid absolute path".to_owned());
    }
    let remote_dir = format!("{remote_home}/.cache/skiff");
    let remote_socket = format!("{remote_dir}/clasp-{}.sock", spec.session_id);
    if let Ok(mut guard) = session.forward.write() {
        *guard = Some(ForwardBinding {
            remote_socket: remote_socket.clone(),
            local_socket: spec.local_socket.clone(),
        });
    } else {
        return Err("Clasp forward state lock poisoned".to_owned());
    }
    session
        .handle
        .lock()
        .await
        .streamlocal_forward(remote_socket.clone())
        .await
        .map_err(|err| format!("native Clasp streamlocal forwarding failed: {err}"))?;
    Ok(remote_socket)
}

async fn start_local_forwards(
    handle: Arc<AsyncMutex<Handle<ClientHandler>>>,
    forwards: &[LoopbackForward],
) -> Result<Vec<JoinHandle<()>>, String> {
    let mut tasks = Vec::new();
    for forward in forwards {
        let listener = TcpListener::bind(SocketAddr::new(
            forward.bind_host.bind_ip(),
            forward.local_port,
        ))
        .await
        .map_err(|err| format!("failed to bind local forward {forward}: {err}"))?;
        let session = Arc::clone(&handle);
        let remote_host = forward
            .remote_host
            .as_str()
            .trim_matches(['[', ']'])
            .to_owned();
        let remote_port = forward.remote_port;
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((mut local, origin)) = listener.accept().await else {
                    break;
                };
                let session = Arc::clone(&session);
                let remote_host = remote_host.clone();
                tokio::spawn(async move {
                    let Ok(channel) = session
                        .lock()
                        .await
                        .channel_open_direct_tcpip(
                            remote_host,
                            u32::from(remote_port),
                            origin.ip().to_string(),
                            u32::from(origin.port()),
                        )
                        .await
                    else {
                        return;
                    };
                    let mut remote = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                });
            }
        }));
    }
    Ok(tasks)
}

async fn exec_capture(
    handle: Arc<AsyncMutex<Handle<ClientHandler>>>,
    remote_command: &str,
    input: Option<Vec<u8>>,
) -> Result<NativeOutput, String> {
    let native = NativeCommand {
        ssh: SshConfig::default(),
        target: String::new(),
        remote_command: remote_command.to_owned(),
        allocate_pty: false,
        input,
        local_forwards: Vec::new(),
        clasp: None,
    };
    run_channel(handle, &native, RunMode::Capture, &ShutdownSignal::new()).await
}

struct RawModeGuard(bool);
impl RawModeGuard {
    fn enable() -> Result<Self, String> {
        terminal::enable_raw_mode()
            .map_err(|err| format!("failed to enable raw terminal: {err}"))?;
        Ok(Self(true))
    }
}
impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.0 {
            let _ = terminal::disable_raw_mode();
        }
    }
}

async fn configure_pty(
    channel: &mut Channel<client::Msg>,
    allocate_pty: bool,
    interactive: bool,
) -> Result<Option<RawModeGuard>, String> {
    if interactive {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err("interactive SSH PTY requires terminal stdin and stdout".to_owned());
        }
        let (columns, rows) = terminal::size().unwrap_or((80, 24));
        channel
            .request_pty(
                true,
                &env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_owned()),
                u32::from(columns),
                u32::from(rows),
                0,
                0,
                &[],
            )
            .await
            .map_err(|err| format!("remote PTY request failed: {err}"))?;
        return RawModeGuard::enable().map(Some);
    }
    if allocate_pty {
        channel
            .request_pty(true, "xterm-256color", 80, 24, 0, 0, &[])
            .await
            .map_err(|err| format!("remote PTY request failed: {err}"))?;
    }
    Ok(None)
}

async fn run_channel(
    handle: Arc<AsyncMutex<Handle<ClientHandler>>>,
    command: &NativeCommand,
    mode: RunMode,
    signal: &ShutdownSignal,
) -> Result<NativeOutput, String> {
    let mut channel = handle
        .lock()
        .await
        .channel_open_session()
        .await
        .map_err(|err| format!("failed to open SSH session channel: {err}"))?;
    let interactive = matches!(mode, RunMode::Live) && command.allocate_pty;
    let _raw = configure_pty(&mut channel, command.allocate_pty, interactive).await?;
    channel
        .exec(true, command.remote_command.as_bytes())
        .await
        .map_err(|err| format!("remote exec request failed: {err}"))?;
    if let Some(input) = command.input.as_deref() {
        channel
            .data(input)
            .await
            .map_err(|err| format!("failed to send remote stdin: {err}"))?;
        channel
            .eof()
            .await
            .map_err(|err| format!("failed to close remote stdin: {err}"))?;
    }
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut combined_bytes = Vec::new();
    let mut exit_code = None;
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut stderr = tokio::io::stderr();
    let mut input_buf = [0_u8; 8192];
    let mut stdin_open = interactive;
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    loop {
        tokio::select! {
            read = stdin.read(&mut input_buf), if stdin_open => {
                match read {
                    Ok(0) => { stdin_open = false; let _ = channel.eof().await; }
                    Ok(count) => channel.data(&input_buf[..count]).await
                        .map_err(|err| format!("failed to send PTY input: {err}"))?,
                    Err(err) => return Err(format!("failed to read terminal input: {err}")),
                }
            }
            message = channel.wait() => {
                let Some(message) = message else { break; };
                match message {
                    ChannelMsg::Data { data } => {
                        if matches!(mode, RunMode::Live) {
                            stdout.write_all(&data).await.map_err(|err| err.to_string())?;
                            stdout.flush().await.map_err(|err| err.to_string())?;
                        } else {
                            stdout_bytes.extend_from_slice(&data);
                            combined_bytes.extend_from_slice(&data);
                        }
                    }
                    ChannelMsg::ExtendedData { data, .. } => {
                        if matches!(mode, RunMode::Live) {
                            stderr.write_all(&data).await.map_err(|err| err.to_string())?;
                            stderr.flush().await.map_err(|err| err.to_string())?;
                        } else {
                            stderr_bytes.extend_from_slice(&data);
                            combined_bytes.extend_from_slice(&data);
                        }
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        exit_code = Some(i32::try_from(exit_status).unwrap_or(1));
                    }
                    ChannelMsg::ExitSignal { .. } => exit_code = Some(128),
                    _ => {}
                }
            }
            _ = tick.tick() => {
                if let Some(code) = signal.exit_code() {
                    let _ = channel.signal(if code == 130 { russh::Sig::INT } else { russh::Sig::TERM }).await;
                    return Ok(NativeOutput { status: NativeStatus { code }, stdout: stdout_bytes, stderr: stderr_bytes, combined: combined_bytes });
                }
            }
        }
    }
    Ok(NativeOutput {
        status: NativeStatus {
            code: exit_code.unwrap_or(TRANSPORT_EXIT_CODE),
        },
        stdout: stdout_bytes,
        stderr: stderr_bytes,
        combined: combined_bytes,
    })
}

fn is_transport_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("disconnect")
        || lower.contains("connection closed")
        || lower.contains("broken pipe")
        || lower.contains("keepalive")
}

#[cfg(test)]
mod tests {
    use super::{LoopbackForward, ShutdownSignal, quote_remote_argv, shell_single_quote};

    #[test]
    fn quotes_remote_arguments_without_shell_injection() {
        assert_eq!(shell_single_quote("a'b"), "'a'\\''b'");
        assert_eq!(
            quote_remote_argv(&["printf".to_owned(), "%s".to_owned(), "$(id)".to_owned()]).unwrap(),
            "'printf' '%s' '$(id)'"
        );
    }

    #[test]
    fn loopback_forward_parser_rejects_lan_and_wildcard_hosts() {
        let parsed: LoopbackForward = "127.0.0.1:8080:localhost:9090".parse().unwrap();
        assert_eq!(parsed.to_string(), "127.0.0.1:8080:localhost:9090");
        assert!(
            "0.0.0.0:8080:localhost:9090"
                .parse::<LoopbackForward>()
                .is_err()
        );
        assert!(
            "127.0.0.1:8080:example.test:9090"
                .parse::<LoopbackForward>()
                .is_err()
        );
    }

    #[test]
    fn shutdown_signal_preserves_conventional_exit_codes() {
        let signal = ShutdownSignal::new();
        assert_eq!(signal.exit_code(), None);
        signal.trigger_sigint();
        assert_eq!(signal.exit_code(), Some(130));
        let term = ShutdownSignal::new();
        term.trigger_sigterm();
        assert_eq!(term.exit_code(), Some(143));
    }
}
