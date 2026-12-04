use crate::config::{ProfileConfig, SshConfig, validate_session_name};
use clasp::backend::{BackendKind, ClipboardBackend, detect_backend};
use clasp::broker::{BrokerHandle, BrokerPolicy, start_background};
use clasp::protocol::{clamp_max_bytes, encode_token_hex, generate_token};
use std::env;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;

/// Safe upper bound for OpenSSH `ControlPath` length in bytes.
///
/// Unix `sun_path` is 108 bytes (107 + NUL) and OpenSSH appends a 17-byte
/// `.XXXXXXXXXXXXXXXX` temporary suffix while binding a `ControlMaster` socket,
/// leaving 90 bytes max. Enforcing `<= 88` guarantees `< 104` even with the suffix.
pub const MAX_CONTROL_PATH_BYTES: usize = 88;

const CONTROL_CHECK_TIMEOUT: Duration = Duration::from_secs(3);
const CONTROL_FORWARD_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_EXIT_TIMEOUT: Duration = Duration::from_secs(1);
const CONTROL_LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const CONTROL_LOCK_STALE_AGE: Duration = Duration::from_secs(15);
const CLASP_PROVISION_TIMEOUT: Duration = Duration::from_secs(90);
const CLASP_PROVISION_MAX_STDOUT_BYTES: usize = 4096;

/// Allowed loopback host literals for fail-closed local port forwarding (`-L`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoopbackHost {
    Ipv4,
    Localhost,
    Ipv6,
}

impl LoopbackHost {
    /// Parses strictly `127.0.0.1`, `localhost`, or `[::1]`. Rejects all wildcard/LAN/DNS hosts.
    ///
    /// # Errors
    /// Returns a descriptive error for any non-loopback host literal.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "127.0.0.1" => Ok(Self::Ipv4),
            "localhost" => Ok(Self::Localhost),
            "[::1]" => Ok(Self::Ipv6),
            _ => Err(format!(
                "refusing non-loopback forward host {raw:?} (allowed strictly: 127.0.0.1, localhost, [::1])"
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
}

/// Strictly validated loopback-only SSH local port forward (`-L`).
///
/// Always renders with an explicit loopback `bind_host` and loopback `remote_host` so OpenSSH
/// can never bind `0.0.0.0`/`*`/`::` or perform lateral remote tunneling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoopbackForward {
    pub bind_host: LoopbackHost,
    pub local_port: u16,
    pub remote_host: LoopbackHost,
    pub remote_port: u16,
}

impl LoopbackForward {
    /// Parses a loopback-only `-L` forward spec:
    /// - `<port>` -> `127.0.0.1:<port>:127.0.0.1:<port>`
    /// - `<local_port>:<remote_port>` -> `127.0.0.1:<local_port>:127.0.0.1:<remote_port>`
    /// - `<local_port>:<remote_host>:<remote_port>` -> `127.0.0.1:<local_port>:<remote_host>:<remote_port>`
    /// - `<bind_host>:<local_port>:<remote_host>:<remote_port>` (including `[::1]`)
    ///
    /// # Errors
    /// Rejects non-loopback hosts (`0.0.0.0`, `*`, `::`, LAN IPs, DNS names), Unix socket paths,
    /// port `0`, leading-zero ports, control characters, whitespace, and leading `-`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() {
            return Err("local forward spec must not be empty".to_owned());
        }
        if raw.starts_with('-') {
            return Err(format!(
                "local forward spec must not start with '-': {raw:?}"
            ));
        }
        if raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '*'))
        {
            return Err(format!(
                "local forward spec contains disallowed characters (no paths, wildcards, whitespace, or control chars): {raw:?}"
            ));
        }

        let tokens = split_forward_tokens(raw)?;
        match tokens.as_slice() {
            [port_raw] => {
                let port = parse_forward_port(port_raw)?;
                Ok(Self {
                    bind_host: LoopbackHost::Ipv4,
                    local_port: port,
                    remote_host: LoopbackHost::Ipv4,
                    remote_port: port,
                })
            }
            [local_raw, remote_raw] => {
                let local_port = parse_forward_port(local_raw)?;
                let remote_port = parse_forward_port(remote_raw)?;
                Ok(Self {
                    bind_host: LoopbackHost::Ipv4,
                    local_port,
                    remote_host: LoopbackHost::Ipv4,
                    remote_port,
                })
            }
            [local_raw, remote_host_raw, remote_raw] => {
                let local_port = parse_forward_port(local_raw)?;
                let remote_host = LoopbackHost::parse(remote_host_raw)?;
                let remote_port = parse_forward_port(remote_raw)?;
                Ok(Self {
                    bind_host: LoopbackHost::Ipv4,
                    local_port,
                    remote_host,
                    remote_port,
                })
            }
            [bind_raw, local_raw, remote_host_raw, remote_raw] => {
                let bind_host = LoopbackHost::parse(bind_raw)?;
                let local_port = parse_forward_port(local_raw)?;
                let remote_host = LoopbackHost::parse(remote_host_raw)?;
                let remote_port = parse_forward_port(remote_raw)?;
                Ok(Self {
                    bind_host,
                    local_port,
                    remote_host,
                    remote_port,
                })
            }
            _ => Err(format!(
                "invalid local forward spec {raw:?}; expected <port>, <local>:<remote>, or <bind_host>:<local>:<remote_host>:<remote>"
            )),
        }
    }

    /// Formats the canonical OpenSSH `-L` argument `<bind_host>:<local_port>:<remote_host>:<remote_port>`.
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

impl std::fmt::Display for LoopbackForward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_ssh_spec())
    }
}

impl std::str::FromStr for LoopbackForward {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn split_forward_tokens(raw: &str) -> Result<Vec<&str>, String> {
    let mut tokens = Vec::new();
    let mut start = 0_usize;
    let mut in_brackets = false;

    for (idx, ch) in raw.char_indices() {
        match ch {
            '[' => {
                if in_brackets || idx != start {
                    return Err(format!("malformed bracket in local forward spec {raw:?}"));
                }
                in_brackets = true;
            }
            ']' => {
                if !in_brackets {
                    return Err(format!("unmatched ']' in local forward spec {raw:?}"));
                }
                in_brackets = false;
                let after = idx + 1;
                if let Some(next_ch) = raw[after..].chars().next()
                    && next_ch != ':'
                {
                    return Err(format!(
                        "unexpected character after ']' in local forward spec {raw:?}"
                    ));
                }
            }
            ':' if !in_brackets => {
                tokens.push(&raw[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }

    if in_brackets {
        return Err(format!("unclosed '[' in local forward spec {raw:?}"));
    }
    tokens.push(&raw[start..]);
    Ok(tokens)
}

fn parse_forward_port(raw: &str) -> Result<u16, String> {
    if raw.is_empty() || raw.len() > 5 || raw.starts_with('0') {
        return Err(format!(
            "invalid forward port {raw:?} (expected 1..=65535 without leading zeros)"
        ));
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid forward port {raw:?} (digits only)"));
    }
    let port = raw
        .parse::<u16>()
        .map_err(|_| format!("forward port out of range (1..=65535): {raw:?}"))?;
    if port == 0 {
        return Err("forward port must be 1..=65535".to_owned());
    }
    Ok(port)
}

/// Result of a bounded OpenSSH `ControlMaster` liveness check (`ssh -O check`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlCheckStatus {
    Live,
    Dead,
    Timeout,
}

/// Outcome of the race-safe control-socket check/eviction state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvictOutcome {
    Missing,
    Live,
    Evicted,
    ReplacedByPeer,
    TimedOut,
}

/// Safe POSIX single-quote escaping (`'` -> `'\''`).
#[must_use]
pub fn shell_single_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Standard POSIX `PATH` suffix appended to remote commands so user-installed
/// binaries in `~/.local/bin` and `~/.cargo/bin` resolve over non-interactive SSH
/// without shadowing trusted system binaries in the inherited `PATH`.
pub const REMOTE_PATH_EXPORT: &str = "export PATH=\"$PATH:$HOME/.local/bin:$HOME/.cargo/bin\";";

/// Resolved OpenSSH `ControlMaster` socket location and persistence settings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlSocketSpec {
    pub dir: PathBuf,
    pub path: PathBuf,
    pub persist_secs: u64,
}

/// Result of preparing a profile's `ControlMaster` socket before launching SSH.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlSocketState {
    Disabled,
    /// A live `ControlMaster` is already listening and verified via `ssh -O check`.
    Live(ControlSocketSpec),
    /// No live master exists yet (socket missing or stale socket was evicted).
    Fresh(ControlSocketSpec),
}

/// Strategy for attaching loopback `-L` forwards without hitting OpenSSH's mux-slave trap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardAttachment {
    /// Pass `-o ExitOnForwardFailure=yes -o GatewayPorts=no -L <spec>` directly on the `ssh`
    /// command (and disable `ControlMaster` if no Clasp master is shared, so OpenSSH always binds
    /// and tears down the port natively in a single connection).
    Direct,
    /// Forwards were explicitly bound on the live `ControlMaster` via [`LocalForwardGuard`]
    /// (`ssh -O forward -o ExitOnForwardFailure=yes -L <spec>`) and will be cancelled on `Drop`;
    /// omit duplicate `-L` flags on the multiplexed session client.
    ManagedOnLiveMaster,
}

/// Configuration options when starting a per-session Clasp broker + tunnel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClaspSessionOptions {
    pub allow_get: bool,
    pub max_gets: Option<u32>,
    pub allow_open: bool,
    pub max_opens: u32,
    pub max_bytes: usize,
}

/// Clasp tunnel parameters passed to interactive/exec SSH command builders (also usable for
/// `--dry-run` previews and unit tests without launching a live broker).
#[derive(Clone, Debug)]
pub struct ClaspCommandSpec {
    pub remote_socket: String,
    pub remote_token_file: String,
    pub stable_socket_link: String,
    pub stable_token_file: String,
    pub local_socket: PathBuf,
    pub allow_open: bool,
    pub control: Option<ControlSocketSpec>,
    /// `true` when `-R` was already bound on the live `ControlMaster` via `ssh -O forward`.
    pub forward_managed_on_master: bool,
}

impl ClaspCommandSpec {
    /// Creates a synthetic preview specification for `--dry-run` output.
    #[must_use]
    pub fn dry_run_preview(allow_open: bool) -> Self {
        Self {
            remote_socket: "$HOME/.cache/skiff/clasp-session.sock".to_owned(),
            remote_token_file: "$HOME/.cache/skiff/clasp-session.tok".to_owned(),
            stable_socket_link: "$HOME/.cache/skiff/clasp-current.sock".to_owned(),
            stable_token_file: "$HOME/.cache/skiff/clasp-current.tok".to_owned(),
            local_socket: PathBuf::from("<local-clasp.sock>"),
            allow_open,
            control: None,
            forward_managed_on_master: false,
        }
    }
}

fn current_euid() -> Option<u32> {
    fs::metadata("/proc/self").ok().map(|m| m.uid())
}

/// Validates that `extra_args` does not enable SSH agent forwarding (`-A` or `ForwardAgent != no`)
/// while Clasp is active, protecting `SSH_AUTH_SOCK` (e.g. Signet) from remote exposure.
///
/// # Errors
/// Returns a clear error if agent forwarding is requested in `extra_args`.
pub fn validate_clasp_ssh_extra_args(extra_args: &[String]) -> Result<(), String> {
    const VALUE_TAKING_FLAGS: &[u8] = b"bBcDEeFIiJLlmOpQRSWw";

    let mut i = 0_usize;
    while i < extra_args.len() {
        let arg = extra_args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "-A" {
            return Err(
                "refusing `-A` (SSH agent forwarding) in ssh.extra_args while Clasp is active"
                    .to_owned(),
            );
        }
        if arg == "-o" {
            if let Some(opt) = extra_args.get(i + 1) {
                reject_forward_agent_option(opt)?;
            }
            i += 2;
            continue;
        }
        if let Some(attached_opt) = arg.strip_prefix("-o")
            && !attached_opt.is_empty()
        {
            reject_forward_agent_option(attached_opt)?;
            i += 1;
            continue;
        }
        if let Some(cluster) = arg.strip_prefix('-')
            && !cluster.is_empty()
            && !cluster.starts_with('-')
        {
            let bytes = cluster.as_bytes();
            let first = bytes[0];
            if VALUE_TAKING_FLAGS.contains(&first) {
                // Either `-i value` (separate arg) or `-ivalue` (attached arg): never scan value as flags.
                i += if bytes.len() == 1 { 2 } else { 1 };
                continue;
            }
            if bytes.contains(&b'A') {
                return Err(format!(
                    "refusing `{arg}` (SSH agent forwarding) in ssh.extra_args while Clasp is active"
                ));
            }
        }
        i += 1;
    }
    Ok(())
}

fn reject_forward_agent_option(raw_opt: &str) -> Result<(), String> {
    let trimmed = raw_opt.trim();
    let split = trimmed
        .find(['=', ' ', '\t'])
        .map(|idx| (&trimmed[..idx], trimmed[idx + 1..].trim()));
    if let Some((key, raw_val)) = split
        && key.eq_ignore_ascii_case("forwardagent")
    {
        let val = raw_val
            .trim()
            .trim_matches(|c| matches!(c, '"' | '\''))
            .trim();
        if !val.eq_ignore_ascii_case("no") {
            return Err(format!(
                "refusing `ForwardAgent={raw_val}` in ssh.extra_args while Clasp is active \
                 (Clasp is clipboard-only and disables remote SSH agent forwarding)"
            ));
        }
    }
    Ok(())
}

/// Pure-Rust FIPS 180-4 SHA-256 digest (zero external dependencies, `#![forbid(unsafe_code)]`).
#[allow(clippy::many_single_char_names)]
#[must_use]
fn sha256(data: &[u8]) -> [u8; 32] {
    #[allow(clippy::unreadable_literal)]
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    #[allow(clippy::unreadable_literal)]
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0_u32; 64];
    for chunk in padded.chunks_exact(64) {
        for (i, word) in w[..16].iter_mut().enumerate() {
            let base = i * 4;
            *word = u32::from_be_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut digest = [0_u8; 32];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// Computes a deterministic short socket filename (`s-<16hex>.sock`, 23 bytes) from the SSH
/// destination, port, config file, identity file, and `extra_args` so distinct profiles
/// (e.g. different `ProxyJump`/`IdentityAgent`) never collide and `ControlPath` fits `sun_path`.
#[must_use]
pub fn compute_control_socket_name(ssh: &SshConfig, destination: &str) -> String {
    let mut material = Vec::new();
    material.extend_from_slice(destination.trim().as_bytes());
    material.push(0);
    material.extend_from_slice(&ssh.port.to_be_bytes());
    material.push(0);
    if let Some(cfg) = &ssh.config_file {
        material.extend_from_slice(cfg.trim().as_bytes());
    }
    material.push(0);
    if let Some(id) = &ssh.identity_file {
        material.extend_from_slice(id.trim().as_bytes());
    }
    material.push(0);
    let extra_count = u64::try_from(ssh.extra_args.len()).unwrap_or(u64::MAX);
    material.extend_from_slice(&extra_count.to_be_bytes());
    for extra in &ssh.extra_args {
        let len = u64::try_from(extra.len()).unwrap_or(u64::MAX);
        material.extend_from_slice(&len.to_be_bytes());
        material.extend_from_slice(extra.as_bytes());
        material.push(0);
    }

    let digest = sha256(&material);
    let mut name = String::with_capacity(23);
    name.push_str("s-");
    for &byte in &digest[..8] {
        let _ = write!(name, "{byte:02x}");
    }
    name.push_str(".sock");
    name
}

fn validate_control_dir_path(dir: &Path) -> Result<(), String> {
    let raw = dir.to_string_lossy();
    if !dir.is_absolute() || raw.contains(['%', '\n', '\r', '\0']) {
        return Err(format!(
            "invalid SSH control dir {}: must be an absolute path without '%' or control characters",
            dir.display()
        ));
    }
    Ok(())
}

/// Pure, deterministic `ControlPath` resolver for unit tests and runtime callers.
///
/// Guarantees the resolved absolute path is `<= MAX_CONTROL_PATH_BYTES` (88 bytes, well below the
/// 108-byte Unix `sun_path` limit even with OpenSSH's 17-byte temporary bind suffix) and contains
/// no `%` tokens or control characters (across `control_dir`, `XDG_RUNTIME_DIR`, `PREFIX`, and fallback).
///
/// # Errors
/// Returns an error if a custom `ssh.control_dir` is invalid or exceeds the `sun_path` limit.
pub fn resolve_control_socket_with_env(
    ssh: &SshConfig,
    destination: &str,
    xdg_runtime_dir: Option<&str>,
    prefix: Option<&str>,
    uid: Option<u32>,
) -> Result<Option<ControlSocketSpec>, String> {
    if !ssh.control_master {
        return Ok(None);
    }
    let filename = compute_control_socket_name(ssh, destination);
    let dir = resolve_control_dir_with_env(
        ssh.control_dir.as_deref(),
        &filename,
        xdg_runtime_dir,
        prefix,
        uid,
    )?;
    let path = dir.join(&filename);
    Ok(Some(ControlSocketSpec {
        dir,
        path,
        persist_secs: ssh.control_persist_secs,
    }))
}

fn resolve_control_dir_with_env(
    custom_dir: Option<&Path>,
    filename: &str,
    xdg_runtime_dir: Option<&str>,
    prefix: Option<&str>,
    uid: Option<u32>,
) -> Result<PathBuf, String> {
    if let Some(custom) = custom_dir {
        validate_control_dir_path(custom)?;
        let candidate = custom.join(filename);
        let byte_len = candidate.as_os_str().len();
        if byte_len > MAX_CONTROL_PATH_BYTES {
            return Err(format!(
                "configured ssh.control_dir produces a ControlPath of {byte_len} bytes \
                 (max {MAX_CONTROL_PATH_BYTES} bytes for Unix 108-byte sun_path + OpenSSH suffix): {}",
                candidate.display()
            ));
        }
        return Ok(custom.to_path_buf());
    }

    let mut candidates = Vec::new();
    if let Some(xdg) = xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push(PathBuf::from(xdg).join("skf"));
    }
    if let Some(pfx) = prefix.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push(PathBuf::from(pfx).join("tmp/skf"));
    }
    let fallback_name = match uid {
        Some(id) => format!("skf-{id}"),
        None => "skf".to_owned(),
    };
    candidates.push(PathBuf::from("/tmp").join(fallback_name));

    for dir in candidates {
        if validate_control_dir_path(&dir).is_ok()
            && dir.join(filename).as_os_str().len() <= MAX_CONTROL_PATH_BYTES
        {
            return Ok(dir);
        }
    }

    Err(format!(
        "unable to find a short control socket directory within {MAX_CONTROL_PATH_BYTES} bytes"
    ))
}

/// Resolves the `ControlMaster` socket path from the current process environment.
///
/// # Errors
/// Returns an error if a custom `ssh.control_dir` is invalid or exceeds the `sun_path` safety limit.
pub fn resolve_control_socket(
    ssh: &SshConfig,
    destination: &str,
) -> Result<Option<ControlSocketSpec>, String> {
    let xdg = env::var("XDG_RUNTIME_DIR").ok();
    let prefix = env::var("PREFIX").ok();
    resolve_control_socket_with_env(
        ssh,
        destination,
        xdg.as_deref(),
        prefix.as_deref(),
        current_euid(),
    )
}

/// Ensures `dir` exists as a real, owner-only (`0700`) directory without mutating pre-existing
/// unsafe directories.
///
/// # Errors
/// Returns an error if `dir` is invalid, a symlink, non-directory, group/world-accessible, or
/// owned by another user.
pub fn ensure_secure_control_dir(dir: &Path) -> Result<(), String> {
    validate_control_dir_path(dir)?;
    if !dir.exists() {
        let mut builder = DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(dir)
            .map_err(|err| format!("failed to create SSH control dir {}: {err}", dir.display()))?;
    }

    let meta = fs::symlink_metadata(dir)
        .map_err(|err| format!("failed to stat SSH control dir {}: {err}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "refusing SSH control dir {}: must be a real directory (not a symlink)",
            dir.display()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(format!(
            "refusing group/world-accessible SSH control dir {} (mode {:03o}; expected 0700)",
            dir.display(),
            mode
        ));
    }
    if let Some(euid) = current_euid()
        && meta.uid() != euid
    {
        return Err(format!(
            "refusing SSH control dir {} not owned by current user",
            dir.display()
        ));
    }
    Ok(())
}

/// RAII per-socket lockfile guard preventing concurrent `skiff` instances from racing check/evict.
struct ControlLockGuard {
    path: PathBuf,
}

impl Drop for ControlLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn acquire_control_lock(
    control_dir: &Path,
    socket_path: &Path,
) -> Result<ControlLockGuard, String> {
    ensure_secure_control_dir(control_dir)?;
    let sock_name = socket_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid control socket path {}", socket_path.display()))?;
    let lock_path = control_dir.join(format!("{sock_name}.lock"));

    let deadline = Instant::now() + CONTROL_LOCK_WAIT_TIMEOUT;
    loop {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lock_path)
        {
            Ok(mut file) => {
                let _ = writeln!(file, "{}", std::process::id());
                return Ok(ControlLockGuard { path: lock_path });
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = fs::symlink_metadata(&lock_path)
                    && !meta.file_type().is_symlink()
                    && meta.is_file()
                    && current_euid().is_none_or(|euid| meta.uid() == euid)
                    && let Ok(modified) = meta.modified()
                    && SystemTime::now()
                        .duration_since(modified)
                        .is_ok_and(|age| age >= CONTROL_LOCK_STALE_AGE)
                {
                    let _ = fs::remove_file(&lock_path);
                    continue;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(format!(
                        "timed out waiting for SSH control socket lock {}",
                        lock_path.display()
                    ));
                }
                thread::sleep(rem.min(Duration::from_millis(25)));
            }
            Err(err) => {
                return Err(format!(
                    "failed to acquire SSH control socket lock {}: {err}",
                    lock_path.display()
                ));
            }
        }
    }
}

/// Safely removes a stale Unix-domain control socket inside our verified `0700` control directory,
/// optionally requiring an exact `(dev, ino)` match so a newly rebound socket is never deleted.
fn safe_remove_stale_socket_inner(
    control_dir: &Path,
    socket_path: &Path,
    expected_identity: Option<(u64, u64)>,
) -> Result<bool, String> {
    ensure_secure_control_dir(control_dir)?;
    if socket_path.parent() != Some(control_dir) {
        return Err(format!(
            "refusing to remove socket {} outside control dir {}",
            socket_path.display(),
            control_dir.display()
        ));
    }
    let meta = match fs::symlink_metadata(socket_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(format!(
                "failed to stat control socket {}: {err}",
                socket_path.display()
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(format!(
            "refusing to remove non-socket path {}",
            socket_path.display()
        ));
    }
    if let Some(euid) = current_euid()
        && meta.uid() != euid
    {
        return Err(format!(
            "refusing to remove control socket {} not owned by current user",
            socket_path.display()
        ));
    }
    if let Some((expected_dev, expected_ino)) = expected_identity
        && (meta.dev() != expected_dev || meta.ino() != expected_ino)
    {
        // A concurrent peer replaced the socket with a fresh inode; do NOT remove it.
        return Ok(false);
    }
    match fs::remove_file(socket_path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!(
            "failed to remove stale control socket {}: {err}",
            socket_path.display()
        )),
    }
}

/// Safely removes a stale Unix-domain control socket inside our verified `0700` control directory.
///
/// Refuses to remove symlinks, regular files, paths outside `control_dir`, or sockets owned by
/// another user.
///
/// # Errors
/// Returns an error if directory trust checks fail or the target path is not an owned Unix socket.
pub fn safe_remove_stale_socket(control_dir: &Path, socket_path: &Path) -> Result<bool, String> {
    safe_remove_stale_socket_inner(control_dir, socket_path, None)
}

/// RAII guard ensuring spawned helper subprocesses are always killed and reaped on early return.
struct ChildReapGuard(Option<Child>);

impl ChildReapGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> Option<&mut Child> {
        self.0.as_mut()
    }

    fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildReapGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

/// Runs a helper command with `stdin/stdout/stderr = null` and a strict wall-clock deadline,
/// distinguishing `Live` (exit 0), `Dead` (non-zero exit), and `Timeout` (killed & reaped).
fn run_bounded_check(cmd: &mut Command, timeout: Duration) -> Result<ControlCheckStatus, String> {
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("failed to spawn control check: {err}"))?;
    let mut guard = ChildReapGuard::new(child);
    let deadline = Instant::now() + timeout;
    loop {
        let Some(child_ref) = guard.as_mut() else {
            return Ok(ControlCheckStatus::Dead);
        };
        if let Some(status) = child_ref
            .try_wait()
            .map_err(|err| format!("failed polling control check: {err}"))?
        {
            guard.0 = None;
            return Ok(if status.success() {
                ControlCheckStatus::Live
            } else {
                ControlCheckStatus::Dead
            });
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            guard.kill_and_reap();
            return Ok(ControlCheckStatus::Timeout);
        }
        thread::sleep(rem.min(Duration::from_millis(20)));
    }
}

/// Runs a subprocess piping `stdin_bytes` privately over stdin, capturing at most
/// `max_stdout_bytes` from stdout, and enforcing a strict wall-clock deadline with RAII cleanup.
fn run_bounded_stdin_stdout(
    cmd: &mut Command,
    stdin_bytes: &[u8],
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<Vec<u8>, String> {
    let child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("failed to spawn ssh for Clasp provisioning: {err}"))?;
    let mut guard = ChildReapGuard::new(child);

    let mut stdin = guard
        .as_mut()
        .and_then(|c| c.stdin.take())
        .ok_or_else(|| "missing stdin pipe for Clasp provisioning".to_owned())?;
    let stdout = guard
        .as_mut()
        .and_then(|c| c.stdout.take())
        .ok_or_else(|| "missing stdout pipe for Clasp provisioning".to_owned())?;

    let payload = stdin_bytes.to_vec();
    let writer = thread::spawn(move || -> io::Result<()> {
        let res = stdin.write_all(&payload).and_then(|()| stdin.flush());
        drop(stdin);
        res
    });

    let cap = u64::try_from(max_stdout_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    let reader = thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        stdout.take(cap).read_to_end(&mut buf)?;
        Ok(buf)
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        let Some(child_ref) = guard.as_mut() else {
            return Err("Clasp provisioning child unexpectedly missing".to_owned());
        };
        if let Some(st) = child_ref
            .try_wait()
            .map_err(|err| format!("failed waiting for Clasp provisioning: {err}"))?
        {
            guard.0 = None;
            break st;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            guard.kill_and_reap();
            let _ = writer.join();
            let _ = reader.join();
            return Err(format!(
                "remote Clasp provisioning timed out after {}s",
                timeout.as_secs()
            ));
        }
        thread::sleep(rem.min(Duration::from_millis(20)));
    };

    let write_res = writer
        .join()
        .map_err(|_| "Clasp token writer thread panicked".to_owned())?;
    let out_bytes = reader
        .join()
        .map_err(|_| "Clasp stdout reader thread panicked".to_owned())?
        .map_err(|err| format!("failed reading Clasp provisioning output: {err}"))?;

    if let Err(err) = write_res
        && err.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(format!("failed to pipe Clasp token: {err}"));
    }
    if out_bytes.len() > max_stdout_bytes {
        return Err(format!(
            "remote Clasp provisioning output exceeded {max_stdout_bytes} bytes"
        ));
    }
    if !status.success() {
        return Err(format!("remote Clasp provisioning failed ({status})"));
    }
    Ok(out_bytes)
}

fn build_control_ctl_command(
    ssh_config_file: Option<&str>,
    socket_path: &Path,
    destination: &str,
    ctl_args: &[&str],
) -> Command {
    let mut cmd = Command::new("ssh");
    cmd.args(["-n", "-o", "BatchMode=yes"]);
    if let Some(cfg) = ssh_config_file.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.args(["-F", cfg]);
    }
    cmd.arg("-S").arg(socket_path);
    cmd.args(ctl_args);
    cmd.arg("--").arg(destination);
    cmd
}

/// Race-safe control-socket check/eviction under a per-socket lockfile:
/// - `Live`: leaves socket intact.
/// - `Timeout`: NEVER deletes socket (returns `EvictOutcome::TimedOut`).
/// - `Dead`: attempts bounded `ssh -O exit`, then removes socket ONLY if `(dev, ino)` still matches.
fn evict_if_stale_with<F>(
    spec: &ControlSocketSpec,
    ssh_config_file: Option<&str>,
    destination: &str,
    check_status: F,
) -> Result<EvictOutcome, String>
where
    F: FnOnce(&Path) -> ControlCheckStatus,
{
    ensure_secure_control_dir(&spec.dir)?;
    let _lock = acquire_control_lock(&spec.dir, &spec.path)?;

    let initial_meta = match fs::symlink_metadata(&spec.path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(EvictOutcome::Missing),
        Err(err) => {
            return Err(format!(
                "failed to stat control socket {}: {err}",
                spec.path.display()
            ));
        }
    };
    if initial_meta.file_type().is_symlink() || !initial_meta.file_type().is_socket() {
        return Err(format!(
            "refusing non-socket path at ControlPath {}",
            spec.path.display()
        ));
    }
    if let Some(euid) = current_euid()
        && initial_meta.uid() != euid
    {
        return Err(format!(
            "refusing ControlPath {} not owned by current user",
            spec.path.display()
        ));
    }
    let expected_identity = (initial_meta.dev(), initial_meta.ino());

    match check_status(&spec.path) {
        ControlCheckStatus::Live => Ok(EvictOutcome::Live),
        ControlCheckStatus::Timeout => Ok(EvictOutcome::TimedOut),
        ControlCheckStatus::Dead => {
            let mut exit_cmd = build_control_ctl_command(
                ssh_config_file,
                &spec.path,
                destination,
                &["-O", "exit"],
            );
            let _ = run_bounded_check(&mut exit_cmd, CONTROL_EXIT_TIMEOUT);
            let removed =
                safe_remove_stale_socket_inner(&spec.dir, &spec.path, Some(expected_identity))?;
            if removed {
                Ok(EvictOutcome::Evicted)
            } else {
                Ok(EvictOutcome::ReplacedByPeer)
            }
        }
    }
}

/// Ensures the `0700` control directory exists and safely evicts confirmed-dead `ControlMaster`
/// sockets (e.g. after Android sleep or Wi-Fi/5G roam) using a bounded `ssh -O check`,
/// distinguishing whether a live `ControlMaster` is already running.
///
/// Refuses to delete a socket whose liveness check timed out (fail-closed against racing active masters).
///
/// # Errors
/// Returns an error if the control directory is untrusted, path limits are exceeded, or the
/// liveness check times out.
pub fn prepare_control_socket_state(
    ssh: &SshConfig,
    destination: &str,
) -> Result<ControlSocketState, String> {
    let Some(spec) = resolve_control_socket(ssh, destination)? else {
        return Ok(ControlSocketState::Disabled);
    };
    let cfg = ssh.config_file.as_deref();
    match evict_if_stale_with(&spec, cfg, destination, |path| {
        let mut check_cmd = build_control_ctl_command(cfg, path, destination, &["-O", "check"]);
        run_bounded_check(&mut check_cmd, CONTROL_CHECK_TIMEOUT)
            .unwrap_or(ControlCheckStatus::Timeout)
    })? {
        EvictOutcome::Live | EvictOutcome::ReplacedByPeer => Ok(ControlSocketState::Live(spec)),
        EvictOutcome::Missing | EvictOutcome::Evicted => Ok(ControlSocketState::Fresh(spec)),
        EvictOutcome::TimedOut => Err(format!(
            "SSH ControlMaster liveness check timed out for {}; refusing to remove socket while state is uncertain",
            spec.path.display()
        )),
    }
}

/// Ensures the `0700` control directory exists and safely evicts confirmed-dead `ControlMaster`
/// sockets (e.g. after Android sleep or Wi-Fi/5G roam) using a bounded `ssh -O check`.
///
/// # Errors
/// Returns an error if the control directory is untrusted, path limits are exceeded, or the
/// liveness check times out.
pub fn prepare_control_socket(
    ssh: &SshConfig,
    destination: &str,
) -> Result<Option<ControlSocketSpec>, String> {
    match prepare_control_socket_state(ssh, destination)? {
        ControlSocketState::Disabled => Ok(None),
        ControlSocketState::Live(spec) | ControlSocketState::Fresh(spec) => Ok(Some(spec)),
    }
}

/// Appends OpenSSH `ControlMaster` multiplexing options for `spec`.
pub fn append_control_master_args(cmd: &mut Command, spec: &ControlSocketSpec) {
    cmd.args(["-o", "ControlMaster=auto"]);
    cmd.args(["-o", &format!("ControlPath={}", spec.path.display())]);
    let persist = if spec.persist_secs > 0 {
        format!("ControlPersist={}", spec.persist_secs)
    } else {
        "ControlPersist=no".to_owned()
    };
    cmd.args(["-o", &persist]);
}

/// Builds `ssh -O forward -L <spec>` targeting a live `ControlMaster` with fail-closed
/// `ExitOnForwardFailure=yes` and `GatewayPorts=no`.
#[must_use]
pub fn build_local_forward_ctl_command(
    ssh_config_file: Option<&str>,
    socket_path: &Path,
    destination: &str,
    forward: &LoopbackForward,
) -> Command {
    let spec = forward.to_ssh_spec();
    build_control_ctl_command(
        ssh_config_file,
        socket_path,
        destination,
        &[
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "GatewayPorts=no",
            "-O",
            "forward",
            "-L",
            &spec,
        ],
    )
}

/// Builds `ssh -O cancel -L <spec>` targeting a live `ControlMaster` to release a forwarded port.
#[must_use]
pub fn build_local_cancel_ctl_command(
    ssh_config_file: Option<&str>,
    socket_path: &Path,
    destination: &str,
    forward: &LoopbackForward,
) -> Command {
    let spec = forward.to_ssh_spec();
    build_control_ctl_command(
        ssh_config_file,
        socket_path,
        destination,
        &["-O", "cancel", "-L", &spec],
    )
}

/// Builds `ssh -O forward -R <remote>:<local>` targeting a live `ControlMaster` for Clasp Unix
/// socket forwarding with `ExitOnForwardFailure=yes` and `StreamLocalBindUnlink=yes`.
#[must_use]
pub fn build_remote_forward_ctl_command(
    ssh_config_file: Option<&str>,
    socket_path: &Path,
    destination: &str,
    remote_socket: &str,
    local_socket: &Path,
) -> Command {
    let spec = format!("{remote_socket}:{}", local_socket.display());
    build_control_ctl_command(
        ssh_config_file,
        socket_path,
        destination,
        &[
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "StreamLocalBindUnlink=yes",
            "-O",
            "forward",
            "-R",
            &spec,
        ],
    )
}

/// Testable control runner for attaching/cancelling `-L` forwards on a live `ControlMaster`.
pub trait ForwardControlRunner {
    /// Requests a loopback `-L` forward on the live `ControlMaster`.
    ///
    /// # Errors
    /// Returns an error if binding failed or timed out.
    fn open_local_forward(&self, forward: &LoopbackForward) -> Result<(), String>;

    /// Best-effort cancellation of a previously bound `-L` forward on `Drop`.
    fn cancel_local_forward(&self, forward: &LoopbackForward);
}

/// Real OpenSSH `-O forward` / `-O cancel` runner for [`LocalForwardGuard`].
pub struct SshForwardControlRunner {
    socket_path: PathBuf,
    destination: String,
    ssh_config_file: Option<String>,
}

impl ForwardControlRunner for SshForwardControlRunner {
    fn open_local_forward(&self, forward: &LoopbackForward) -> Result<(), String> {
        let mut cmd = build_local_forward_ctl_command(
            self.ssh_config_file.as_deref(),
            &self.socket_path,
            &self.destination,
            forward,
        );
        match run_bounded_check(&mut cmd, CONTROL_FORWARD_TIMEOUT)? {
            ControlCheckStatus::Live => Ok(()),
            ControlCheckStatus::Dead => Err(format!(
                "SSH failed to bind loopback local forward {forward} on ControlMaster (ExitOnForwardFailure)"
            )),
            ControlCheckStatus::Timeout => Err(format!(
                "timed out binding loopback local forward {forward} on ControlMaster"
            )),
        }
    }

    fn cancel_local_forward(&self, forward: &LoopbackForward) {
        let mut cmd = build_local_cancel_ctl_command(
            self.ssh_config_file.as_deref(),
            &self.socket_path,
            &self.destination,
            forward,
        );
        let _ = run_bounded_check(&mut cmd, CONTROL_EXIT_TIMEOUT);
    }
}

/// RAII guard managing `-L` loopback forwards on a live OpenSSH `ControlMaster`.
///
/// Opens every forward explicitly via `ssh -O forward -o ExitOnForwardFailure=yes -L <spec>`
/// (avoiding OpenSSH's mux-slave silent `-L` ignore), rolls back any already-bound forwards if a
/// subsequent forward fails, and cancels all forwards via `ssh -O cancel -L <spec>` on `Drop`.
pub struct LocalForwardGuard<R: ForwardControlRunner = SshForwardControlRunner> {
    runner: R,
    active: Vec<LoopbackForward>,
}

impl LocalForwardGuard<SshForwardControlRunner> {
    /// Attaches `forwards` to a live `ControlMaster` at `spec.path` (zero extra SSH auths).
    ///
    /// # Errors
    /// Returns an error if any forward fails to bind (cancelling any previously bound forwards).
    pub fn attach(
        spec: &ControlSocketSpec,
        ssh_config_file: Option<&str>,
        destination: &str,
        forwards: &[LoopbackForward],
    ) -> Result<Self, String> {
        let runner = SshForwardControlRunner {
            socket_path: spec.path.clone(),
            destination: destination.to_owned(),
            ssh_config_file: ssh_config_file.map(str::to_owned),
        };
        Self::attach_with(runner, forwards)
    }
}

impl<R: ForwardControlRunner> LocalForwardGuard<R> {
    /// Attaches `forwards` through `runner` with atomic rollback on partial failure.
    ///
    /// # Errors
    /// Returns an error if any forward fails; all previously opened forwards are cancelled before
    /// returning.
    pub fn attach_with(runner: R, forwards: &[LoopbackForward]) -> Result<Self, String> {
        let mut guard = Self {
            runner,
            active: Vec::with_capacity(forwards.len()),
        };
        for &fwd in forwards {
            guard.runner.open_local_forward(&fwd)?;
            guard.active.push(fwd);
        }
        Ok(guard)
    }

    #[must_use]
    pub fn active_forwards(&self) -> &[LoopbackForward] {
        &self.active
    }
}

impl<R: ForwardControlRunner> Drop for LocalForwardGuard<R> {
    fn drop(&mut self) {
        for fwd in self.active.iter().rev() {
            self.runner.cancel_local_forward(fwd);
        }
    }
}

/// Builds the OpenSSH command used by [`ClaspSession::start`] to provision the remote runtime dir
/// and `0600` token file over stdin while blocking remote SSH agent forwarding (`-a`, `ForwardAgent=no`).
///
/// # Errors
/// Returns an error if `ssh.extra_args` attempts to enable SSH agent forwarding.
pub fn build_clasp_provision_ssh_command(
    ssh: &SshConfig,
    destination: &str,
    control: &ControlSocketSpec,
    provision_cmd: &str,
) -> Result<Command, String> {
    validate_clasp_ssh_extra_args(&ssh.extra_args)?;
    let mut cmd = Command::new("ssh");
    append_base_ssh_args(&mut cmd, ssh, true);
    // Explicitly disable remote agent forwarding after `extra_args` (overrides `~/.ssh/config`).
    cmd.args(["-a", "-o", "ForwardAgent=no"]);
    append_control_master_args(&mut cmd, control);
    cmd.arg("-T").arg("--").arg(destination).arg(provision_cmd);
    Ok(cmd)
}

/// RAII cleanup guard for an ephemeral `ControlMaster` created inside `ClaspSession::start`.
struct EphemeralControlGuard {
    active: bool,
    spec: ControlSocketSpec,
    destination: String,
    ssh_config_file: Option<String>,
}

impl EphemeralControlGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for EphemeralControlGuard {
    fn drop(&mut self) {
        if self.active {
            let mut exit_cmd = build_control_ctl_command(
                self.ssh_config_file.as_deref(),
                &self.spec.path,
                &self.destination,
                &["-O", "exit"],
            );
            let _ = run_bounded_check(&mut exit_cmd, CONTROL_EXIT_TIMEOUT);
            let _ = safe_remove_stale_socket(&self.spec.dir, &self.spec.path);
        }
    }
}

/// Active per-connection Clasp tunnel context.
///
/// Uses an owner-only remote runtime directory (`$HOME/.cache/skiff`, mode `0700`) and updates
/// stable atomic locators (`clasp-current.sock` + `clasp-current.tok`) so existing persistent
/// Zellij panes automatically pick up the refreshed broker after SSH reconnects.
///
/// Shares a single OpenSSH `ControlMaster` connection with [`build_interactive_ssh_command`] so
/// `skiff connect --clasp` performs at most ONE SSH authentication (one Signet prompt), while
/// strictly disabling remote SSH agent forwarding (`-a`, `ForwardAgent=no`).
pub struct ClaspSession {
    _temp_dir: TempDir,
    broker: BrokerHandle,
    pub remote_socket: String,
    pub remote_token_file: String,
    pub stable_socket_link: String,
    pub stable_token_file: String,
    pub allow_open: bool,
    control_socket: Option<ControlSocketSpec>,
    ephemeral_control: bool,
    destination: String,
    ssh_config_file: Option<String>,
}

impl ClaspSession {
    /// Starts a local Clasp Unix-socket broker, provisions an owner-only remote runtime dir,
    /// `0600` token file (over stdin, never in `argv`), and atomic `clasp-current.*` locators
    /// over a shared `ControlMaster` connection (single auth / Signet-ready, bounded deadline),
    /// and binds the remote Unix-socket `-R` forward explicitly via `ssh -O forward`.
    ///
    /// # Errors
    /// Returns an error if agent-forwarding validation, policy validation, clipboard/opener
    /// backend, local socket, remote provisioning, or `-R` forwarding fails or times out.
    #[allow(clippy::too_many_lines)]
    pub fn start(
        ssh: &SshConfig,
        destination: &str,
        opts: ClaspSessionOptions,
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
        let mut id_hex = String::with_capacity(16);
        for b in id_bytes {
            let _ = write!(id_hex, "{b:02x}");
        }

        let temp_dir = tempfile::Builder::new()
            .prefix("skiff-clasp-")
            .tempdir()
            .map_err(|err| format!("failed to create Clasp temp dir: {err}"))?;
        fs::set_permissions(temp_dir.path(), Permissions::from_mode(0o700))
            .map_err(|err| format!("failed to secure Clasp temp dir: {err}"))?;
        let local_sock = temp_dir.path().join("clasp.sock");

        let mut policy = BrokerPolicy::set_only(token);
        policy.allow_get = opts.allow_get;
        policy.max_gets = if opts.allow_get {
            Some(opts.max_gets.unwrap_or(1))
        } else {
            None
        };
        policy.allow_open = opts.allow_open;
        policy.max_opens = if opts.allow_open { opts.max_opens } else { 0 };
        policy.max_bytes = clamp_max_bytes(opts.max_bytes);
        policy
            .validate()
            .map_err(|err| format!("invalid Clasp policy: {err}"))?;

        let broker = start_background(local_sock, policy, backend)
            .map_err(|err| format!("failed to start Clasp broker: {err}"))?;

        // Guarantee single-connection multiplexing for Clasp provisioning + interactive/exec shell:
        // reuse the profile's ControlMaster socket (or create an ephemeral 0700 one if disabled).
        let (control_spec, ephemeral_control) =
            if let Some(mut spec) = prepare_control_socket(ssh, destination)? {
                // Keep master alive across the immediate handoff to the main SSH command.
                if spec.persist_secs < 30 {
                    spec.persist_secs = 30;
                }
                (spec, false)
            } else {
                let xdg = env::var("XDG_RUNTIME_DIR").ok();
                let prefix = env::var("PREFIX").ok();
                let fname = format!("c-{id_hex}.sock");
                let dir = resolve_control_dir_with_env(
                    ssh.control_dir.as_deref(),
                    &fname,
                    xdg.as_deref(),
                    prefix.as_deref(),
                    current_euid(),
                )?;
                ensure_secure_control_dir(&dir)?;
                let path = dir.join(fname);
                (
                    ControlSocketSpec {
                        dir,
                        path,
                        persist_secs: 30,
                    },
                    true,
                )
            };

        let mut ephemeral_guard = EphemeralControlGuard {
            active: ephemeral_control,
            spec: control_spec.clone(),
            destination: destination.to_owned(),
            ssh_config_file: ssh.config_file.clone(),
        };

        // Provision remote owner-only 0700 dir + 0600 token file over stdin + resolve remote $HOME.
        // Run with `interactive = true` (no BatchMode=yes) so Signet/FIDO2/passphrase auth can
        // complete ONCE on `/dev/tty` while the token streams privately over stdin.
        let provision_cmd = format!(
            "umask 077 && \
             dir=\"$HOME/.cache/skiff\" && \
             mkdir -p \"$dir\" && chmod 700 \"$dir\" && \
             tok=\"$dir/clasp-{id_hex}.tok\" && \
             cat > \"$tok\" && chmod 600 \"$tok\" && \
             ln -sfn \"$dir/clasp-{id_hex}.sock\" \"$dir/clasp-current.sock\" && \
             cp -f \"$tok\" \"$dir/clasp-current.tok.tmp\" && chmod 600 \"$dir/clasp-current.tok.tmp\" && \
             mv -f \"$dir/clasp-current.tok.tmp\" \"$dir/clasp-current.tok\" && \
             printf '%s\\n' \"$dir\""
        );
        let mut child_cmd =
            build_clasp_provision_ssh_command(ssh, destination, &control_spec, &provision_cmd)?;
        let token_line = format!("{token_hex}\n");
        let stdout_bytes = run_bounded_stdin_stdout(
            &mut child_cmd,
            token_line.as_bytes(),
            CLASP_PROVISION_TIMEOUT,
            CLASP_PROVISION_MAX_STDOUT_BYTES,
        )?;

        let remote_dir = String::from_utf8_lossy(&stdout_bytes).trim().to_owned();
        if remote_dir.is_empty()
            || !remote_dir.starts_with('/')
            || remote_dir.contains(['\n', '\r', ':', '\0'])
        {
            return Err("remote Clasp provisioning returned invalid directory path".to_owned());
        }

        let remote_socket = format!("{remote_dir}/clasp-{id_hex}.sock");
        // Explicitly bind `-R` on the now-live ControlMaster via `-O forward` so OpenSSH never
        // ignores `-R` on a multiplexed session client and always enforces `ExitOnForwardFailure`.
        let mut fwd_cmd = build_remote_forward_ctl_command(
            ssh.config_file.as_deref(),
            &control_spec.path,
            destination,
            &remote_socket,
            broker.socket_path(),
        );
        match run_bounded_check(&mut fwd_cmd, CONTROL_FORWARD_TIMEOUT)? {
            ControlCheckStatus::Live => {}
            ControlCheckStatus::Dead => {
                return Err(
                    "SSH failed to bind remote Clasp Unix socket forward (-O forward -R)"
                        .to_owned(),
                );
            }
            ControlCheckStatus::Timeout => {
                return Err(
                    "timed out binding remote Clasp Unix socket forward (-O forward -R)".to_owned(),
                );
            }
        }

        ephemeral_guard.disarm();

        Ok(Self {
            _temp_dir: temp_dir,
            broker,
            remote_socket,
            remote_token_file: format!("{remote_dir}/clasp-{id_hex}.tok"),
            stable_socket_link: format!("{remote_dir}/clasp-current.sock"),
            stable_token_file: format!("{remote_dir}/clasp-current.tok"),
            allow_open: opts.allow_open,
            control_socket: Some(control_spec),
            ephemeral_control,
            destination: destination.to_owned(),
            ssh_config_file: ssh.config_file.clone(),
        })
    }

    #[must_use]
    pub fn local_socket_path(&self) -> PathBuf {
        self.broker.socket_path().to_path_buf()
    }

    #[must_use]
    pub fn control_socket(&self) -> Option<&ControlSocketSpec> {
        self.control_socket.as_ref()
    }

    /// Produces a [`ClaspCommandSpec`] for building interactive or exec SSH commands on this
    /// session's live `ControlMaster`.
    #[must_use]
    pub fn command_spec(&self) -> ClaspCommandSpec {
        ClaspCommandSpec {
            remote_socket: self.remote_socket.clone(),
            remote_token_file: self.remote_token_file.clone(),
            stable_socket_link: self.stable_socket_link.clone(),
            stable_token_file: self.stable_token_file.clone(),
            local_socket: self.local_socket_path(),
            allow_open: self.allow_open,
            control: self.control_socket.clone(),
            forward_managed_on_master: true,
        }
    }
}

impl Drop for ClaspSession {
    fn drop(&mut self) {
        if let Some(spec) = &self.control_socket {
            if self.ephemeral_control {
                let mut exit_cmd = build_control_ctl_command(
                    self.ssh_config_file.as_deref(),
                    &spec.path,
                    &self.destination,
                    &["-O", "exit"],
                );
                let _ = run_bounded_check(&mut exit_cmd, CONTROL_EXIT_TIMEOUT);
                let _ = safe_remove_stale_socket(&spec.dir, &spec.path);
            } else {
                // Best-effort cancel of this session's clipboard-only `-R` forward on the shared
                // ControlMaster so the master stays healthy for subsequent `sshclip`/`skiff exec`.
                let forward_spec = format!(
                    "{}:{}",
                    self.remote_socket,
                    self.broker.socket_path().display()
                );
                let mut cancel_cmd = build_control_ctl_command(
                    self.ssh_config_file.as_deref(),
                    &spec.path,
                    &self.destination,
                    &["-O", "cancel", "-R", &forward_spec],
                );
                let _ = run_bounded_check(&mut cancel_cmd, CONTROL_EXIT_TIMEOUT);
            }
        }
    }
}

/// Appends common safe OpenSSH flags (port, config file, identity, keepalives).
///
/// Preserves local `SSH_AUTH_SOCK`, `*-cert.pub`, and FIDO2 resident keys (`id_ed25519_sk_rk`) by
/// never setting `IdentityAgent=none` or `IdentitiesOnly=yes`.
pub fn append_base_ssh_args(cmd: &mut Command, ssh: &SshConfig, interactive: bool) {
    if let Some(cfg) = &ssh.config_file
        && !cfg.trim().is_empty()
    {
        cmd.args(["-F", cfg.trim()]);
    }
    if let Some(id) = &ssh.identity_file
        && !id.trim().is_empty()
    {
        cmd.args(["-i", id.trim()]);
    }
    if ssh.alias.is_none() && ssh.port != 22 {
        cmd.args(["-p", &ssh.port.to_string()]);
    }
    if ssh.server_alive_interval > 0 {
        cmd.args([
            "-o",
            &format!("ServerAliveInterval={}", ssh.server_alive_interval),
            "-o",
            &format!("ServerAliveCountMax={}", ssh.server_alive_count_max),
        ]);
    }
    if !interactive {
        cmd.args(["-o", "BatchMode=yes"]);
    }
    for extra in &ssh.extra_args {
        cmd.arg(extra);
    }
}

fn format_clasp_env_export(spec: &ClaspCommandSpec) -> String {
    let q_stable_sock = shell_single_quote(&spec.stable_socket_link);
    let q_stable_tok = shell_single_quote(&spec.stable_token_file);
    if spec.allow_open {
        let q_browser = shell_single_quote("clasp open");
        format!(
            "export CLASP_SOCKET={q_stable_sock} CLASP_TOKEN_FILE={q_stable_tok} BROWSER={q_browser};"
        )
    } else {
        format!("export CLASP_SOCKET={q_stable_sock} CLASP_TOKEN_FILE={q_stable_tok};")
    }
}

fn wrap_with_clasp_env(core_cmd: &str, spec: &ClaspCommandSpec) -> String {
    let q_sock = shell_single_quote(&spec.remote_socket);
    let q_tok = shell_single_quote(&spec.remote_token_file);
    let env_export = format_clasp_env_export(spec);
    format!(
        "{env_export} \
         cleanup() {{ rm -f {q_tok} {q_sock}; }}; \
         trap cleanup EXIT INT TERM; \
         rc=0; ({core_cmd}) || rc=$?; \
         cleanup; exit \"$rc\""
    )
}

/// Builds the remote shell entrypoint command executed over `ssh -t` using a [`ClaspCommandSpec`].
///
/// Exports `BROWSER='clasp open'` if and only if Clasp is active AND `allow_open == true`.
///
/// # Errors
/// Returns an error if the session name fails strict validation.
pub fn build_remote_entrypoint_for_spec(
    profile: &ProfileConfig,
    session_override: Option<&str>,
    clasp: Option<&ClaspCommandSpec>,
) -> Result<String, String> {
    let session = session_override.unwrap_or(&profile.zellij.session);
    validate_session_name(session)?;

    let core_cmd = if let Some(custom) = &profile.zellij.remote_shell
        && !custom.trim().is_empty()
    {
        custom.trim().to_owned()
    } else {
        let quoted_session = shell_single_quote(session);
        format!(
            "export PATH=\"$HOME/.local/bin:$HOME/.cargo/bin:$PATH\"; \
             if command -v zellij >/dev/null 2>&1; then \
               zellij attach -c {quoted_session}; \
             else \
               \"${{SHELL:-/bin/bash}}\" -l; \
             fi"
        )
    };

    if let Some(spec) = clasp {
        Ok(wrap_with_clasp_env(&core_cmd, spec))
    } else {
        Ok(core_cmd)
    }
}

/// Builds the remote shell entrypoint command executed over `ssh -t`.
///
/// When Clasp is active, runs the entrypoint as a child of a supervising shell (NOT `exec`)
/// so per-connection socket/token cleanup reliably executes on normal exit/detach, while exposing
/// stable locators (`CLASP_SOCKET` + `CLASP_TOKEN_FILE`) that survive reconnects in existing panes.
///
/// # Errors
/// Returns an error if the session name fails strict validation.
pub fn build_remote_entrypoint(
    profile: &ProfileConfig,
    session_override: Option<&str>,
    clasp: Option<&ClaspSession>,
) -> Result<String, String> {
    let spec = clasp.map(ClaspSession::command_spec);
    build_remote_entrypoint_for_spec(profile, session_override, spec.as_ref())
}

fn append_mux_and_forwards(
    cmd: &mut Command,
    control_spec: Option<&ControlSocketSpec>,
    clasp: Option<&ClaspCommandSpec>,
    local_forwards: &[LoopbackForward],
    forward_attachment: ForwardAttachment,
) {
    let has_direct_local_forwards =
        !local_forwards.is_empty() && forward_attachment == ForwardAttachment::Direct;
    let has_clasp_control = clasp.and_then(|c| c.control.as_ref()).is_some();

    // If attaching `-L` directly WITHOUT a shared Clasp ControlMaster, disable ControlMaster on
    // this connection so an existing/new persistent master never silently ignores or leaks `-L`.
    if has_direct_local_forwards && !has_clasp_control {
        cmd.args(["-o", "ControlMaster=no", "-o", "ControlPath=none"]);
    } else if let Some(spec) = control_spec {
        append_control_master_args(cmd, spec);
    }

    if clasp.is_some() || !local_forwards.is_empty() {
        cmd.args(["-o", "ExitOnForwardFailure=yes"]);
    }
    if let Some(c) = clasp
        && !c.forward_managed_on_master
    {
        cmd.args([
            "-o",
            "StreamLocalBindUnlink=yes",
            "-R",
            &format!("{}:{}", c.remote_socket, c.local_socket.display()),
        ]);
    }
    if has_direct_local_forwards {
        cmd.args(["-o", "GatewayPorts=no"]);
        for fwd in local_forwards {
            cmd.args(["-L", &fwd.to_ssh_spec()]);
        }
    }
}

fn build_interactive_ssh_command_inner(
    profile: &ProfileConfig,
    resolved_host: &str,
    remote_cmd: &str,
    clasp: Option<&ClaspCommandSpec>,
    local_forwards: &[LoopbackForward],
    forward_attachment: ForwardAttachment,
) -> Result<(Command, String), String> {
    let destination = profile
        .ssh
        .destination(Some(resolved_host))
        .ok_or_else(|| "cannot determine SSH destination".to_owned())?;

    if clasp.is_some() {
        validate_clasp_ssh_extra_args(&profile.ssh.extra_args)?;
    }

    let control_spec = match clasp.and_then(|c| c.control.clone()) {
        Some(spec) => Some(spec),
        None => resolve_control_socket(&profile.ssh, &destination)?,
    };

    let mut cmd = Command::new("ssh");
    append_base_ssh_args(&mut cmd, &profile.ssh, true);
    if clasp.is_some() {
        // Block remote SSH agent forwarding (Signet/ssh-agent) while keeping local auth intact.
        cmd.args(["-a", "-o", "ForwardAgent=no"]);
    }
    append_mux_and_forwards(
        &mut cmd,
        control_spec.as_ref(),
        clasp,
        local_forwards,
        forward_attachment,
    );
    cmd.arg("-t");
    cmd.arg("--").arg(&destination).arg(remote_cmd);
    Ok((cmd, destination))
}

/// Builds the full interactive OpenSSH `Command` with optional Clasp and loopback `-L` forwards.
///
/// # Errors
/// Returns an error if destination, agent-forwarding check, control socket, or remote entrypoint
/// fails validation.
pub fn build_interactive_ssh_command_with_options(
    profile: &ProfileConfig,
    resolved_host: &str,
    session_override: Option<&str>,
    clasp: Option<&ClaspCommandSpec>,
    local_forwards: &[LoopbackForward],
    forward_attachment: ForwardAttachment,
) -> Result<(Command, String), String> {
    let remote_cmd = build_remote_entrypoint_for_spec(profile, session_override, clasp)?;
    build_interactive_ssh_command_inner(
        profile,
        resolved_host,
        &remote_cmd,
        clasp,
        local_forwards,
        forward_attachment,
    )
}

/// Builds the full interactive OpenSSH `Command` ready to execute.
///
/// Reuses the shared `ControlMaster` socket (and when `clasp` is active, forwards ONLY the Clasp
/// clipboard Unix socket over that same single SSH connection with `-a`, `ForwardAgent=no`, and
/// `ExitOnForwardFailure=yes`).
///
/// # Errors
/// Returns an error if destination, agent-forwarding check, control socket, or remote entrypoint
/// fails validation.
pub fn build_interactive_ssh_command(
    profile: &ProfileConfig,
    resolved_host: &str,
    session_override: Option<&str>,
    clasp: Option<&ClaspSession>,
) -> Result<(Command, String), String> {
    let spec = clasp.map(ClaspSession::command_spec);
    build_interactive_ssh_command_with_options(
        profile,
        resolved_host,
        session_override,
        spec.as_ref(),
        &[],
        ForwardAttachment::Direct,
    )
}

/// Safely joins an arbitrary argv slice into a single POSIX-quoted remote shell command.
///
/// # Errors
/// Returns an error if `argv` is empty.
pub fn quote_remote_argv(argv: &[String]) -> Result<String, String> {
    if argv.is_empty() {
        return Err("remote command must not be empty".to_owned());
    }
    let quoted: Vec<String> = argv.iter().map(|arg| shell_single_quote(arg)).collect();
    Ok(quoted.join(" "))
}

/// Builds a non-interactive (or optional `-t` TTY) OpenSSH command to execute `argv` remotely,
/// with optional Clasp bridge (`-a`, `ForwardAgent=no`, optional `BROWSER='clasp open'`) and
/// loopback-only `-L` port forwarding.
///
/// # Errors
/// Returns an error if destination cannot be determined, `argv` is empty, or `extra_args`
/// enables SSH agent forwarding while Clasp is active.
pub fn build_exec_ssh_command_with_options(
    profile: &ProfileConfig,
    resolved_host: Option<&str>,
    allocate_tty: bool,
    argv: &[String],
    clasp: Option<&ClaspCommandSpec>,
    local_forwards: &[LoopbackForward],
    forward_attachment: ForwardAttachment,
) -> Result<(Command, String, String), String> {
    let destination = profile
        .ssh
        .destination(resolved_host)
        .ok_or_else(|| "cannot determine SSH destination".to_owned())?;
    if clasp.is_some() {
        validate_clasp_ssh_extra_args(&profile.ssh.extra_args)?;
    }

    let quoted_argv = quote_remote_argv(argv)?;
    let remote_cmd = if let Some(spec) = clasp {
        let core = format!("{REMOTE_PATH_EXPORT} {quoted_argv}");
        wrap_with_clasp_env(&core, spec)
    } else {
        format!("{REMOTE_PATH_EXPORT} {quoted_argv}")
    };

    let control_spec = match clasp.and_then(|c| c.control.clone()) {
        Some(spec) => Some(spec),
        None => resolve_control_socket(&profile.ssh, &destination)?,
    };

    let mut cmd = Command::new("ssh");
    append_base_ssh_args(&mut cmd, &profile.ssh, allocate_tty);
    if clasp.is_some() {
        // Block remote SSH agent forwarding (Signet/ssh-agent) after `extra_args`.
        cmd.args(["-a", "-o", "ForwardAgent=no"]);
    }
    append_mux_and_forwards(
        &mut cmd,
        control_spec.as_ref(),
        clasp,
        local_forwards,
        forward_attachment,
    );
    if allocate_tty {
        cmd.arg("-t");
    } else {
        cmd.arg("-T");
    }
    cmd.arg("--").arg(&destination).arg(&remote_cmd);
    Ok((cmd, destination, remote_cmd))
}

/// Builds a non-interactive (or optional `-t` TTY) OpenSSH command to execute `argv` remotely.
///
/// Prepends [`REMOTE_PATH_EXPORT`] so user tools in `~/.local/bin` and `~/.cargo/bin` are found
/// even when OpenSSH invokes a non-login remote shell.
///
/// # Errors
/// Returns an error if destination cannot be determined or `argv` is empty.
pub fn build_exec_ssh_command(
    profile: &ProfileConfig,
    resolved_host: Option<&str>,
    allocate_tty: bool,
    argv: &[String],
) -> Result<(Command, String, String), String> {
    build_exec_ssh_command_with_options(
        profile,
        resolved_host,
        allocate_tty,
        argv,
        None,
        &[],
        ForwardAttachment::Direct,
    )
}

/// Builds an OpenSSH command that lists active remote Zellij sessions without ANSI formatting.
///
/// # Errors
/// Returns an error if destination cannot be determined.
pub fn build_list_sessions_ssh_command(
    profile: &ProfileConfig,
    resolved_host: Option<&str>,
) -> Result<(Command, String), String> {
    let destination = profile
        .ssh
        .destination(resolved_host)
        .ok_or_else(|| "cannot determine SSH destination".to_owned())?;
    let control_spec = resolve_control_socket(&profile.ssh, &destination)?;

    let mut cmd = Command::new("ssh");
    append_base_ssh_args(&mut cmd, &profile.ssh, false);
    if let Some(spec) = &control_spec {
        append_control_master_args(&mut cmd, spec);
    }
    cmd.arg("-T").arg("--").arg(&destination).arg(
        "export PATH=\"$HOME/.local/bin:$HOME/.cargo/bin:$PATH\"; \
             if ! command -v zellij >/dev/null 2>&1; then \
               printf 'SKIFF_NO_ZELLIJ\\n' >&2; exit 127; \
             fi; \
             zellij list-sessions --no-formatting",
    );
    Ok((cmd, destination))
}

#[cfg(test)]
mod tests {
    use super::{
        ClaspCommandSpec, ControlCheckStatus, ControlSocketSpec, EvictOutcome, ForwardAttachment,
        ForwardControlRunner, LocalForwardGuard, LoopbackForward, LoopbackHost,
        MAX_CONTROL_PATH_BYTES, REMOTE_PATH_EXPORT, build_clasp_provision_ssh_command,
        build_exec_ssh_command, build_exec_ssh_command_with_options, build_interactive_ssh_command,
        build_interactive_ssh_command_inner, build_interactive_ssh_command_with_options,
        build_local_cancel_ctl_command, build_local_forward_ctl_command, build_remote_entrypoint,
        build_remote_entrypoint_for_spec, build_remote_forward_ctl_command,
        compute_control_socket_name, ensure_secure_control_dir, evict_if_stale_with,
        quote_remote_argv, resolve_control_socket_with_env, run_bounded_check,
        run_bounded_stdin_stdout, safe_remove_stale_socket, safe_remove_stale_socket_inner, sha256,
        shell_single_quote, validate_clasp_ssh_extra_args,
    };
    use crate::config::{SkiffConfig, SshConfig, synthetic_config_template};
    use std::fmt::Write as _;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tempfile::tempdir;

    #[test]
    fn sha256_matches_nist_test_vectors() {
        let to_hex = |d: [u8; 32]| {
            let mut s = String::with_capacity(64);
            for b in d {
                let _ = write!(s, "{b:02x}");
            }
            s
        };
        assert_eq!(
            to_hex(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn clasp_blocks_agent_forwarding_in_both_commands_and_rejects_extra_args_conflicts() {
        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, mut profile) = cfg.resolve_profile(None).unwrap();
        profile.ssh.extra_args = vec!["-J".to_owned(), "bastion.home.arpa".to_owned()];

        let control = ControlSocketSpec {
            dir: PathBuf::from("/tmp/skf-1000"),
            path: PathBuf::from("/tmp/skf-1000/s-0123456789abcdef.sock"),
            persist_secs: 600,
        };

        // 1. Provisioning command has `-a` and `ForwardAgent=no` AFTER `extra_args`
        let prov = build_clasp_provision_ssh_command(
            &profile.ssh,
            "workstation",
            &control,
            "printf '/home/example/.cache/skiff\\n'",
        )
        .expect("build provision cmd");
        let prov_args: Vec<String> = prov
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let pos_extra = prov_args
            .iter()
            .position(|a| a == "bastion.home.arpa")
            .unwrap();
        let pos_no_fwd_flag = prov_args.iter().position(|a| a == "-a").unwrap();
        let pos_no_fwd_opt = prov_args
            .iter()
            .position(|a| a == "ForwardAgent=no")
            .unwrap();
        assert!(pos_no_fwd_flag > pos_extra);
        assert!(pos_no_fwd_opt > pos_extra);
        assert!(!prov_args.iter().any(|a| a.contains("IdentityAgent=none")));

        // 2. Interactive Clasp command has `-a`, `ForwardAgent=no`, and `ExitOnForwardFailure=yes`
        let fwd = ClaspCommandSpec {
            remote_socket: "/home/example/.cache/skiff/clasp-test.sock".to_owned(),
            remote_token_file: "/home/example/.cache/skiff/clasp-test.tok".to_owned(),
            stable_socket_link: "/home/example/.cache/skiff/clasp-current.sock".to_owned(),
            stable_token_file: "/home/example/.cache/skiff/clasp-current.tok".to_owned(),
            local_socket: PathBuf::from("/tmp/skiff-clasp/clasp.sock"),
            allow_open: false,
            control: Some(control.clone()),
            forward_managed_on_master: false,
        };
        let (inter, _) = build_interactive_ssh_command_inner(
            &profile,
            "192.0.2.10",
            "zellij attach -c 'work'",
            Some(&fwd),
            &[],
            ForwardAttachment::Direct,
        )
        .expect("build interactive clasp cmd");
        let inter_args: Vec<String> = inter
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let inter_extra = inter_args
            .iter()
            .position(|a| a == "bastion.home.arpa")
            .unwrap();
        assert!(inter_args.iter().position(|a| a == "-a").unwrap() > inter_extra);
        assert!(
            inter_args
                .iter()
                .position(|a| a == "ForwardAgent=no")
                .unwrap()
                > inter_extra
        );
        assert!(inter_args.iter().any(|a| a == "ExitOnForwardFailure=yes"));
        assert!(!inter_args.iter().any(|a| a == "ExitOnForwardFailure=no"));

        // 3. Conflicting agent-forwarding flags/options in extra_args are rejected
        for bad in [
            vec!["-A".to_owned()],
            vec!["-vA".to_owned()],
            vec!["-o".to_owned(), "ForwardAgent=yes".to_owned()],
            vec!["-o".to_owned(), "ForwardAgent yes".to_owned()],
            vec!["-oForwardAgent=yes".to_owned()],
            vec!["-o".to_owned(), "ForwardAgent=/tmp/agent.sock".to_owned()],
        ] {
            assert!(
                validate_clasp_ssh_extra_args(&bad).is_err(),
                "expected {bad:?} to be rejected when Clasp is active"
            );
            profile.ssh.extra_args = bad;
            assert!(
                build_clasp_provision_ssh_command(&profile.ssh, "workstation", &control, "true")
                    .is_err()
            );
            assert!(
                build_interactive_ssh_command_inner(
                    &profile,
                    "192.0.2.10",
                    "true",
                    Some(&fwd),
                    &[],
                    ForwardAttachment::Direct,
                )
                .is_err()
            );
        }

        // Safe extra_args (including `-i /tmp/key_A` and explicit `ForwardAgent=no`) are allowed
        for ok in [
            vec!["-i".to_owned(), "/tmp/id_A".to_owned()],
            vec!["-o".to_owned(), "ForwardAgent=no".to_owned()],
            vec!["-J".to_owned(), "jumpA.home.arpa".to_owned()],
        ] {
            assert!(
                validate_clasp_ssh_extra_args(&ok).is_ok(),
                "expected {ok:?} to be accepted"
            );
        }
    }

    #[test]
    fn bounded_provision_enforces_deadline_and_stdout_cap() {
        let started = Instant::now();
        let mut hung = Command::new("sleep");
        hung.arg("30");
        let err = run_bounded_stdin_stdout(&mut hung, b"token\n", Duration::from_millis(120), 4096)
            .unwrap_err();
        assert!(err.contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(2));

        let mut noisy = Command::new("sh");
        noisy.args(["-c", "printf '%05000d' 0"]);
        let err_cap =
            run_bounded_stdin_stdout(&mut noisy, b"", Duration::from_secs(2), 128).unwrap_err();
        assert!(err_cap.contains("exceeded 128 bytes"));

        let mut ok_cmd = Command::new("cat");
        let out = run_bounded_stdin_stdout(
            &mut ok_cmd,
            b"/home/example/.cache/skiff\n",
            Duration::from_secs(2),
            4096,
        )
        .expect("bounded cat ok");
        assert_eq!(out, b"/home/example/.cache/skiff\n");
    }

    #[test]
    fn control_path_stays_well_under_104_bytes_rejects_percent_in_env_and_hashes_extra_args() {
        let ssh = SshConfig {
            port: 2222,
            identity_file: Some(
                "/data/data/com.termux/files/home/.ssh/id_ed25519_sk_rk".to_owned(),
            ),
            extra_args: vec!["-J".to_owned(), "jump-a.home.arpa".to_owned()],
            ..SshConfig::default()
        };
        let long_dest =
            "example-operator@very-long-workstation-hostname.subdomain.internal.home.arpa";
        let spec_a = resolve_control_socket_with_env(
            &ssh,
            long_dest,
            None,
            Some("/data/data/com.termux/files/usr"),
            Some(10234),
        )
        .expect("resolve termux")
        .expect("control master enabled");
        let spec_b = resolve_control_socket_with_env(
            &ssh,
            long_dest,
            None,
            Some("/data/data/com.termux/files/usr"),
            Some(10234),
        )
        .expect("resolve deterministic")
        .expect("control master enabled");

        assert_eq!(spec_a, spec_b);
        assert_eq!(
            spec_a.dir,
            PathBuf::from("/data/data/com.termux/files/usr/tmp/skf")
        );
        let len = spec_a.path.as_os_str().len();
        assert!(
            len <= MAX_CONTROL_PATH_BYTES,
            "Termux ControlPath too long ({len} bytes): {}",
            spec_a.path.display()
        );

        // `%` in XDG_RUNTIME_DIR or PREFIX is skipped cleanly (falls back to clean /tmp/skf-<uid>)
        let sanitized = resolve_control_socket_with_env(
            &ssh,
            long_dest,
            Some("/run/user/%h"),
            Some("/data/data/com.termux/%r/usr"),
            Some(1000),
        )
        .expect("fallback past %-tainted env dirs")
        .expect("spec");
        assert_eq!(sanitized.dir, PathBuf::from("/tmp/skf-1000"));
        assert!(!sanitized.path.to_string_lossy().contains('%'));

        // Distinct extra_args (e.g. different ProxyJump) MUST produce a distinct hash
        let ssh_other_jump = SshConfig {
            extra_args: vec!["-J".to_owned(), "jump-b.home.arpa".to_owned()],
            ..ssh.clone()
        };
        assert_ne!(
            compute_control_socket_name(&ssh, long_dest),
            compute_control_socket_name(&ssh_other_jump, long_dest)
        );

        // Custom control_dir that would exceed sun_path safety limit is rejected
        let too_long_ssh = SshConfig {
            control_dir: Some(PathBuf::from(format!("/tmp/{}", "a".repeat(80)))),
            ..SshConfig::default()
        };
        assert!(
            resolve_control_socket_with_env(&too_long_ssh, long_dest, None, None, Some(1000))
                .is_err()
        );

        // Relative or OpenSSH %-token custom control_dir is rejected
        for bad_dir in ["relative/skf", "/tmp/skf-%h"] {
            let bad_ssh = SshConfig {
                control_dir: Some(PathBuf::from(bad_dir)),
                ..SshConfig::default()
            };
            assert!(
                resolve_control_socket_with_env(&bad_ssh, long_dest, None, None, Some(1000))
                    .is_err(),
                "expected {bad_dir:?} to be rejected"
            );
        }

        // Disabled control_master returns None
        let disabled = SshConfig {
            control_master: false,
            ..SshConfig::default()
        };
        assert_eq!(
            resolve_control_socket_with_env(&disabled, long_dest, None, None, Some(1000)).unwrap(),
            None
        );
    }

    #[test]
    fn stale_socket_eviction_separates_live_dead_timeout_and_checks_inode() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
        assert!(
            ensure_secure_control_dir(dir.path()).is_err(),
            "0755 control dir must be rejected"
        );

        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        ensure_secure_control_dir(dir.path()).expect("0700 control dir valid");

        // Regular file must NEVER be deleted
        let regular = dir.path().join("s-deadbeef00000001.sock");
        fs::write(&regular, b"keep-me").unwrap();
        assert!(safe_remove_stale_socket(dir.path(), &regular).is_err());
        assert_eq!(fs::read(&regular).unwrap(), b"keep-me");

        // Symlink must NEVER be deleted
        let link = dir.path().join("s-deadbeef00000002.sock");
        symlink(&regular, &link).unwrap();
        assert!(safe_remove_stale_socket(dir.path(), &link).is_err());
        assert!(fs::symlink_metadata(&link).is_ok());

        // Real stale Unix socket
        let sock = dir.path().join("s-deadbeef00000003.sock");
        let listener = UnixListener::bind(&sock).expect("bind unix socket");
        drop(listener);
        assert!(sock.exists());

        let spec = ControlSocketSpec {
            dir: dir.path().to_path_buf(),
            path: sock.clone(),
            persist_secs: 600,
        };

        // Live -> kept
        assert_eq!(
            evict_if_stale_with(&spec, None, "workstation", |_| ControlCheckStatus::Live).unwrap(),
            EvictOutcome::Live
        );
        assert!(sock.exists());

        // Timeout -> NEVER deleted!
        assert_eq!(
            evict_if_stale_with(&spec, None, "workstation", |_| ControlCheckStatus::Timeout)
                .unwrap(),
            EvictOutcome::TimedOut
        );
        assert!(
            sock.exists(),
            "timed-out control socket must NEVER be deleted"
        );

        // Mismatched inode -> NEVER deleted (simulates racing peer replacing socket)
        let meta = fs::symlink_metadata(&sock).unwrap();
        let wrong_ino = meta.ino().wrapping_add(1);
        assert!(
            !safe_remove_stale_socket_inner(dir.path(), &sock, Some((meta.dev(), wrong_ino)))
                .unwrap()
        );
        assert!(sock.exists());

        // Dead with matching inode -> safely evicted
        assert_eq!(
            evict_if_stale_with(&spec, None, "workstation", |_| ControlCheckStatus::Dead).unwrap(),
            EvictOutcome::Evicted
        );
        assert!(!sock.exists());
    }

    #[test]
    fn bounded_check_distinguishes_live_dead_and_timeout() {
        let mut ok_cmd = Command::new("true");
        assert_eq!(
            run_bounded_check(&mut ok_cmd, Duration::from_secs(1)).unwrap(),
            ControlCheckStatus::Live
        );

        let mut fail_cmd = Command::new("false");
        assert_eq!(
            run_bounded_check(&mut fail_cmd, Duration::from_secs(1)).unwrap(),
            ControlCheckStatus::Dead
        );

        let started = Instant::now();
        let mut hung = Command::new("sleep");
        hung.arg("30");
        assert_eq!(
            run_bounded_check(&mut hung, Duration::from_millis(120)).unwrap(),
            ControlCheckStatus::Timeout
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "hung liveness probe took too long: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn interactive_and_exec_ssh_args_enable_control_master_and_preserve_agent_signet() {
        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, profile) = cfg.resolve_profile(None).unwrap();
        let (cmd, dest) =
            build_interactive_ssh_command(&profile, "192.0.2.10", None, None).expect("build cmd");
        assert_eq!(dest, "workstation");

        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.iter().any(|a| a == "ControlMaster=auto"));
        assert!(args.iter().any(|a| a.starts_with("ControlPath=")));
        assert!(args.iter().any(|a| a == "ControlPersist=600"));
        assert!(args.iter().any(|a| a == "ServerAliveInterval=15"));
        assert!(args.iter().any(|a| a == "ServerAliveCountMax=3"));
        assert!(!args.iter().any(|a| a == "BatchMode=yes"));
        // Signet / SSH_AUTH_SOCK / FIDO2 resident keys must remain untouched
        assert!(!args.iter().any(|a| a.contains("IdentityAgent=none")));
        assert!(!args.iter().any(|a| a.contains("IdentitiesOnly=yes")));
    }

    #[test]
    fn shell_single_quote_neutralizes_quotes_and_expansions() {
        assert_eq!(shell_single_quote("work"), "'work'");
        assert_eq!(shell_single_quote("a'b$(rm)"), "'a'\\''b$(rm)'");
    }

    #[test]
    fn quote_remote_argv_escapes_each_argument_individually() {
        let args = vec![
            "printf".to_owned(),
            "%s\n".to_owned(),
            "hello $USER; rm -rf /".to_owned(),
        ];
        let quoted = quote_remote_argv(&args).expect("quoted");
        assert_eq!(quoted, "'printf' '%s\n' 'hello $USER; rm -rf /'");
        assert!(quote_remote_argv(&[]).is_err());

        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, profile) = cfg.resolve_profile(None).unwrap();
        let (_, dest, remote) =
            build_exec_ssh_command(&profile, Some("192.0.2.10"), false, &args).unwrap();
        assert_eq!(dest, "workstation");
        assert_eq!(remote, format!("{REMOTE_PATH_EXPORT} {quoted}"));
    }

    #[test]
    fn build_exec_ssh_command_appends_user_path_and_preserves_safe_quoting() {
        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, profile) = cfg.resolve_profile(None).unwrap();
        let args = vec![
            "usage-hub".to_owned(),
            "--note".to_owned(),
            "it's $(id); `uname`".to_owned(),
        ];

        let (cmd, dest, remote) =
            build_exec_ssh_command(&profile, Some("192.0.2.10"), false, &args).unwrap();
        assert_eq!(dest, "workstation");
        assert!(remote.starts_with("export PATH=\"$PATH:$HOME/.local/bin:$HOME/.cargo/bin\"; "));
        assert_eq!(
            remote,
            "export PATH=\"$PATH:$HOME/.local/bin:$HOME/.cargo/bin\"; 'usage-hub' '--note' 'it'\\''s $(id); `uname`'"
        );

        let ssh_args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(ssh_args.iter().any(|a| a == "-T"));
        assert!(ssh_args.iter().any(|a| a == "ControlMaster=auto"));
        assert_eq!(ssh_args.last(), Some(&remote));

        let (tty_cmd, _, _) =
            build_exec_ssh_command(&profile, Some("192.0.2.10"), true, &args).unwrap();
        let tty_args: Vec<String> = tty_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(tty_args.iter().any(|a| a == "-t"));
        assert!(build_exec_ssh_command(&profile, Some("192.0.2.10"), false, &[]).is_err());
    }

    #[test]
    fn remote_entrypoint_uses_safe_zellij_attach_or_custom_shell() {
        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, mut profile) = cfg.resolve_profile(None).unwrap();
        let default_cmd = build_remote_entrypoint(&profile, None, None).unwrap();
        assert!(default_cmd.contains("zellij attach -c 'work'"));
        assert!(!default_cmd.contains("exec zellij"));

        profile.zellij.remote_shell = Some("/usr/local/bin/stub-entry".to_owned());
        let stub_cmd = build_remote_entrypoint(&profile, None, None).unwrap();
        assert_eq!(stub_cmd, "/usr/local/bin/stub-entry");
    }

    #[test]
    fn remote_entrypoint_rejects_invalid_session_name() {
        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, profile) = cfg.resolve_profile(None).unwrap();
        assert!(build_remote_entrypoint(&profile, Some("bad;rm -rf /"), None).is_err());
    }

    #[test]
    fn loopback_forward_parser_accepts_loopback_forms_and_rejects_non_loopback() {
        // 1. Short form `<port>`
        let f1 = LoopbackForward::parse("53682").expect("short port");
        assert_eq!(f1.to_ssh_spec(), "127.0.0.1:53682:127.0.0.1:53682");

        // 2. Two-part `<local>:<remote>`
        let f2 = LoopbackForward::parse("18080:8080").expect("two-part");
        assert_eq!(f2.to_ssh_spec(), "127.0.0.1:18080:127.0.0.1:8080");

        // 3. Three-part `<local>:<loopback_host>:<remote>`
        let f3 = LoopbackForward::parse("53682:localhost:53682").expect("three-part");
        assert_eq!(f3.to_ssh_spec(), "127.0.0.1:53682:localhost:53682");

        // 4. Full four-part including IPv6 loopback `[::1]`
        let f4 = LoopbackForward::parse("[::1]:53682:[::1]:53682").expect("ipv6 full");
        assert_eq!(f4.bind_host, LoopbackHost::Ipv6);
        assert_eq!(f4.remote_host, LoopbackHost::Ipv6);
        assert_eq!(f4.to_ssh_spec(), "[::1]:53682:[::1]:53682");

        let f5 = LoopbackForward::parse("localhost:8080:127.0.0.1:9090").expect("mixed loopback");
        assert_eq!(f5.to_ssh_spec(), "localhost:8080:127.0.0.1:9090");

        // 5. Reject wildcards, LAN/DNS hosts, Unix sockets, port 0, leading zeros, leading `-`
        for bad in [
            "",
            "0",
            "0:8080",
            "8080:0",
            "08080",
            "65536",
            "-8080",
            "0.0.0.0:8080:127.0.0.1:8080",
            "*:8080:127.0.0.1:8080",
            ":8080:127.0.0.1:8080",
            "[::]:8080:127.0.0.1:8080",
            ":::8080:127.0.0.1:8080",
            "::1:8080:127.0.0.1:8080",
            "192.0.2.10:8080:127.0.0.1:8080",
            "127.0.0.1:8080:192.0.2.10:8080",
            "127.0.0.1:8080:example.com:8080",
            "127.0.0.1:8080:localhost.evil.com:8080",
            "8080:192.0.2.10:8080",
            "/tmp/local.sock:/tmp/remote.sock",
            "127.0.0.1:8080:/tmp/remote.sock",
            "127.0.0.1:8080:127.0.0.1:8080\n",
            "127.0.0.1:8080:127.0.0.1: 8080",
            "[::1]foo:8080:127.0.0.1:8080",
            "[::1:8080:127.0.0.1:8080",
        ] {
            assert!(
                LoopbackForward::parse(bad).is_err(),
                "expected invalid local forward to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exec_with_clasp_allow_open_and_local_forward_enforces_security_invariants() {
        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, mut profile) = cfg.resolve_profile(None).unwrap();
        profile.ssh.extra_args = vec!["-J".to_owned(), "bastion.home.arpa".to_owned()];

        let fwd = LoopbackForward::parse("53682").unwrap();
        let clasp_open = ClaspCommandSpec::dry_run_preview(true);
        let argv = vec!["codex".to_owned(), "login".to_owned()];

        let (cmd, dest, remote) = build_exec_ssh_command_with_options(
            &profile,
            Some("192.0.2.10"),
            true,
            &argv,
            Some(&clasp_open),
            &[fwd],
            ForwardAttachment::Direct,
        )
        .expect("build exec clasp open + -L");
        assert_eq!(dest, "workstation");
        assert!(
            remote.contains("BROWSER='clasp open'"),
            "BROWSER must be exported when Clasp + allow_open=true: {remote}"
        );
        assert!(remote.contains("CLASP_SOCKET="));
        assert!(remote.contains("CLASP_TOKEN_FILE="));
        assert!(remote.contains("'codex' 'login'"));

        let ssh_args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let pos_extra = ssh_args
            .iter()
            .position(|a| a == "bastion.home.arpa")
            .unwrap();
        assert!(ssh_args.iter().position(|a| a == "-a").unwrap() > pos_extra);
        assert!(
            ssh_args
                .iter()
                .position(|a| a == "ForwardAgent=no")
                .unwrap()
                > pos_extra
        );
        assert!(ssh_args.iter().any(|a| a == "ExitOnForwardFailure=yes"));
        assert!(ssh_args.iter().any(|a| a == "GatewayPorts=no"));
        assert!(
            ssh_args
                .windows(2)
                .any(|w| w[0] == "-L" && w[1] == "127.0.0.1:53682:127.0.0.1:53682"),
            "expected canonical loopback -L in args: {ssh_args:?}"
        );
        // Without a shared Clasp ControlMaster, direct `-L` disables ControlMaster to avoid mux trap
        assert!(ssh_args.iter().any(|a| a == "ControlMaster=no"));
        assert!(ssh_args.iter().any(|a| a == "ControlPath=none"));

        // When allow_open=false, BROWSER MUST NOT be exported
        let clasp_no_open = ClaspCommandSpec::dry_run_preview(false);
        let (_, _, remote_no_open) = build_exec_ssh_command_with_options(
            &profile,
            Some("192.0.2.10"),
            false,
            &argv,
            Some(&clasp_no_open),
            &[],
            ForwardAttachment::Direct,
        )
        .expect("build exec clasp no-open");
        assert!(
            !remote_no_open.contains("BROWSER="),
            "BROWSER must NOT be set when allow_open=false: {remote_no_open}"
        );

        // Same invariant on interactive connect entrypoint
        let inter_open =
            build_remote_entrypoint_for_spec(&profile, None, Some(&clasp_open)).unwrap();
        assert!(inter_open.contains("BROWSER='clasp open'"));
        let inter_no_open =
            build_remote_entrypoint_for_spec(&profile, None, Some(&clasp_no_open)).unwrap();
        assert!(!inter_no_open.contains("BROWSER="));

        // When managed on a live ControlMaster, reuse ControlMaster and omit duplicate `-L`/`-R`
        let live_ctrl = ControlSocketSpec {
            dir: PathBuf::from("/tmp/skf-1000"),
            path: PathBuf::from("/tmp/skf-1000/s-0123456789abcdef.sock"),
            persist_secs: 600,
        };
        let mut live_clasp = ClaspCommandSpec::dry_run_preview(true);
        live_clasp.control = Some(live_ctrl.clone());
        live_clasp.forward_managed_on_master = true;
        let (mux_cmd, _) = build_interactive_ssh_command_with_options(
            &profile,
            "192.0.2.10",
            None,
            Some(&live_clasp),
            &[fwd],
            ForwardAttachment::ManagedOnLiveMaster,
        )
        .expect("build managed live master cmd");
        let mux_args: Vec<String> = mux_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(mux_args.iter().any(|a| a == "ControlMaster=auto"));
        assert!(mux_args.iter().any(|a| a == "ExitOnForwardFailure=yes"));
        assert!(!mux_args.iter().any(|a| a == "-L"));
        assert!(!mux_args.iter().any(|a| a == "-R"));

        // Conflicting `-A` in extra_args is rejected in `skiff exec --clasp`
        profile.ssh.extra_args = vec!["-A".to_owned()];
        assert!(
            build_exec_ssh_command_with_options(
                &profile,
                Some("192.0.2.10"),
                false,
                &argv,
                Some(&clasp_open),
                &[fwd],
                ForwardAttachment::Direct,
            )
            .is_err()
        );
    }

    #[test]
    fn local_forward_guard_cancels_on_drop_and_rolls_back_partial_failure() {
        struct MockRunner {
            fail_on_port: Option<u16>,
            events: Arc<Mutex<Vec<String>>>,
        }

        impl ForwardControlRunner for MockRunner {
            fn open_local_forward(&self, forward: &LoopbackForward) -> Result<(), String> {
                if self.fail_on_port == Some(forward.local_port) {
                    self.events
                        .lock()
                        .unwrap()
                        .push(format!("fail:{}", forward.local_port));
                    return Err(format!("port {} in use", forward.local_port));
                }
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("open:{}", forward.local_port));
                Ok(())
            }

            fn cancel_local_forward(&self, forward: &LoopbackForward) {
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("cancel:{}", forward.local_port));
            }
        }

        let f1 = LoopbackForward::parse("53682").unwrap();
        let f2 = LoopbackForward::parse("8080").unwrap();

        // 1. Happy path: opens f1, f2 -> Drop cancels f2, f1
        let events = Arc::new(Mutex::new(Vec::new()));
        {
            let guard = LocalForwardGuard::attach_with(
                MockRunner {
                    fail_on_port: None,
                    events: Arc::clone(&events),
                },
                &[f1, f2],
            )
            .expect("attach ok");
            assert_eq!(guard.active_forwards(), &[f1, f2]);
        }
        assert_eq!(
            *events.lock().unwrap(),
            vec!["open:53682", "open:8080", "cancel:8080", "cancel:53682"]
        );

        // 2. Partial failure: f1 opens, f2 fails -> f1 is rolled back automatically
        let rollback_events = Arc::new(Mutex::new(Vec::new()));
        let res = LocalForwardGuard::attach_with(
            MockRunner {
                fail_on_port: Some(8080),
                events: Arc::clone(&rollback_events),
            },
            &[f1, f2],
        );
        assert!(res.is_err());
        assert_eq!(
            *rollback_events.lock().unwrap(),
            vec!["open:53682", "fail:8080", "cancel:53682"]
        );
    }

    #[test]
    fn forward_ctl_commands_enforce_exit_on_forward_failure_and_gateway_ports_no() {
        let f1 = LoopbackForward::parse("53682").unwrap();
        let ctl_sock = PathBuf::from("/tmp/skf-1000/s-0123456789abcdef.sock");
        let fwd_cmd = build_local_forward_ctl_command(None, &ctl_sock, "workstation", &f1);
        let fwd_args: Vec<String> = fwd_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(fwd_args.iter().any(|a| a == "ExitOnForwardFailure=yes"));
        assert!(fwd_args.iter().any(|a| a == "GatewayPorts=no"));
        assert!(fwd_args.windows(2).any(|w| w == ["-O", "forward"]));
        assert!(
            fwd_args
                .windows(2)
                .any(|w| w == ["-L", "127.0.0.1:53682:127.0.0.1:53682"])
        );

        let cancel_cmd = build_local_cancel_ctl_command(None, &ctl_sock, "workstation", &f1);
        let cancel_args: Vec<String> = cancel_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(cancel_args.windows(2).any(|w| w == ["-O", "cancel"]));
        assert!(
            cancel_args
                .windows(2)
                .any(|w| w == ["-L", "127.0.0.1:53682:127.0.0.1:53682"])
        );

        let rem_cmd = build_remote_forward_ctl_command(
            None,
            &ctl_sock,
            "workstation",
            "/home/example/.cache/skiff/clasp-1.sock",
            PathBuf::from("/tmp/clasp.sock").as_path(),
        );
        let rem_args: Vec<String> = rem_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(rem_args.iter().any(|a| a == "ExitOnForwardFailure=yes"));
        assert!(rem_args.iter().any(|a| a == "StreamLocalBindUnlink=yes"));
        assert!(rem_args.windows(2).any(|w| w == ["-O", "forward"]));
        assert!(rem_args.windows(2).any(|w| w
            == [
                "-R",
                "/home/example/.cache/skiff/clasp-1.sock:/tmp/clasp.sock"
            ]));
    }
}
