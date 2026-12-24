use crate::wol::parse_mac;
use clasp::protocol::DEFAULT_MAX_BYTES;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Structured config load errors so callers never swallow invalid/untrusted configs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigLoadError {
    NotFound(PathBuf),
    Untrusted(String),
    Invalid(String),
}

impl std::fmt::Display for ConfigLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(p) => write!(
                f,
                "config not found at {} — run `skiff init` to create one",
                p.display()
            ),
            Self::Untrusted(msg) | Self::Invalid(msg) => write!(f, "{msg}"),
        }
    }
}

/// Top-level Skiff configuration (`~/.config/skiff/config.toml`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SkiffConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub default_profile: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
    // Flat single-profile fields (used when `profiles` is empty).
    #[serde(default)]
    pub home: Option<HomeConfig>,
    #[serde(default)]
    pub target: Option<TargetConfig>,
    #[serde(default)]
    pub ssh: Option<SshConfig>,
    #[serde(default)]
    pub zellij: Option<ZellijConfig>,
    #[serde(default)]
    pub clasp: Option<ClaspConfig>,
    #[serde(default)]
    pub timeouts: Option<TimeoutsConfig>,
}

/// Complete resolved configuration for one named host profile.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProfileConfig {
    #[serde(default)]
    pub home: HomeConfig,
    #[serde(default)]
    pub target: TargetConfig,
    #[serde(default)]
    pub ssh: SshConfig,
    #[serde(default)]
    pub zellij: ZellijConfig,
    #[serde(default)]
    pub clasp: ClaspConfig,
    #[serde(default)]
    pub timeouts: TimeoutsConfig,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum HomeProbeKind {
    #[default]
    None,
    Tcp,
    Dns,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum HomeActivatorKind {
    #[default]
    Manual,
    Command,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HomeConfig {
    #[serde(default)]
    pub probe_kind: HomeProbeKind,
    #[serde(default)]
    pub probe_host: Option<String>,
    #[serde(default = "default_home_port")]
    pub probe_port: u16,
    #[serde(default)]
    pub activator: HomeActivatorKind,
    #[serde(default)]
    pub activator_command: Option<Vec<String>>,
}

impl Default for HomeConfig {
    fn default() -> Self {
        Self {
            probe_kind: HomeProbeKind::None,
            probe_host: None,
            probe_port: default_home_port(),
            activator: HomeActivatorKind::Manual,
            activator_command: None,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct TargetConfig {
    /// Single host (backward compatible with `config.example.toml`).
    #[serde(default)]
    pub host: Option<String>,
    /// Multi-candidate hosts probed concurrently (e.g. dual-boot DNS names + LAN IP).
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default = "default_target_probe_kind")]
    pub probe_kind: String,
    #[serde(default)]
    pub probe_port: Option<u16>,
    #[serde(default)]
    pub wake: Option<WakeConfig>,
}

impl TargetConfig {
    /// Returns deduplicated candidate target hosts, falling back to `ssh_fallback` if empty.
    #[must_use]
    pub fn candidate_hosts(&self, ssh_fallback: Option<&str>) -> Vec<String> {
        let mut out = Vec::new();
        for host in &self.hosts {
            let trimmed = host.trim();
            if !trimmed.is_empty() && !out.iter().any(|h| h == trimmed) {
                out.push(trimmed.to_owned());
            }
        }
        if let Some(single) = &self.host {
            let trimmed = single.trim();
            if !trimmed.is_empty() && !out.iter().any(|h| h == trimmed) {
                out.push(trimmed.to_owned());
            }
        }
        if out.is_empty()
            && let Some(fallback) = ssh_fallback
        {
            let trimmed = fallback.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
        }
        out
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WakeConfig {
    #[serde(default = "default_wake_kind")]
    pub kind: String,
    pub mac: String,
    #[serde(default)]
    pub broadcast: Option<String>,
    #[serde(default)]
    pub broadcasts: Vec<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default = "default_wake_attempts")]
    pub attempts: u8,
    #[serde(default = "default_wake_interval_ms")]
    pub interval_ms: u64,
}

impl WakeConfig {
    #[must_use]
    pub fn resolved_broadcasts(&self) -> Vec<String> {
        let mut out = Vec::new();
        for b in &self.broadcasts {
            let t = b.trim();
            if !t.is_empty() && !out.iter().any(|x| x == t) {
                out.push(t.to_owned());
            }
        }
        if let Some(single) = &self.broadcast {
            let t = single.trim();
            if !t.is_empty() && !out.iter().any(|x| x == t) {
                out.push(t.to_owned());
            }
        }
        if out.is_empty() {
            out.push("255.255.255.255".to_owned());
        }
        out
    }

    #[must_use]
    pub fn resolved_ports(&self) -> Vec<u16> {
        let mut out = Vec::new();
        for &p in &self.ports {
            if p != 0 && !out.contains(&p) {
                out.push(p);
            }
        }
        if let Some(p) = self.port
            && p != 0
            && !out.contains(&p)
        {
            out.push(p);
        }
        if out.is_empty() {
            out.extend_from_slice(&[9, 7]);
        }
        out
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SshConfig {
    /// Optional `~/.ssh/config` host alias parsed by the native russh transport.
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default)]
    pub identity_file: Option<String>,
    #[serde(default)]
    pub config_file: Option<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default = "default_alive_interval")]
    pub server_alive_interval: u16,
    #[serde(default = "default_alive_count_max")]
    pub server_alive_count_max: u8,
    /// Legacy compatibility field; native russh reuses one in-process connection.
    #[serde(default = "default_control_master")]
    pub control_master: bool,
    /// Legacy compatibility field retained for existing configuration files.
    #[serde(default = "default_control_persist_secs")]
    pub control_persist_secs: u64,
    /// Legacy compatibility field retained for existing configuration files.
    #[serde(default)]
    pub control_dir: Option<PathBuf>,
    /// Runtime-only network routes (profile `target.hosts`) tried in order for an aliased target.
    ///
    /// The alias still supplies user, identity, and the `known_hosts` name, so host-key
    /// verification stays pinned to the configured `HostName` whichever route answers.
    #[serde(skip)]
    pub routes: Vec<String>,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            alias: None,
            host: None,
            user: None,
            port: default_ssh_port(),
            identity_file: None,
            config_file: None,
            extra_args: Vec::new(),
            server_alive_interval: default_alive_interval(),
            server_alive_count_max: default_alive_count_max(),
            control_master: default_control_master(),
            control_persist_secs: default_control_persist_secs(),
            control_dir: None,
            routes: Vec::new(),
        }
    }
}

impl SshConfig {
    /// Returns the SSH destination string used by the native transport.
    ///
    /// Precedence:
    /// 1. Explicit `ssh.alias` (when configured for `~/.ssh/config` lookup).
    /// 2. `resolved_host` proven SSH-ready during convergence (so multi-host fallback connects to
    ///    the actually reachable candidate!).
    /// 3. Fallback `ssh.host`.
    #[must_use]
    pub fn destination(&self, resolved_host: Option<&str>) -> Option<String> {
        if let Some(alias) = &self.alias
            && !alias.trim().is_empty()
        {
            return Some(alias.trim().to_owned());
        }
        let host = resolved_host
            .filter(|h| !h.trim().is_empty())
            .or_else(|| self.host.as_deref().filter(|h| !h.trim().is_empty()))?;
        if let Some(user) = &self.user
            && !user.trim().is_empty()
        {
            return Some(format!("{}@{}", user.trim(), host.trim()));
        }
        Some(host.trim().to_owned())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ZellijConfig {
    #[serde(default = "default_session")]
    pub session: String,
    /// Optional custom remote entrypoint command (replaces default `zellij attach -c <session>`).
    #[serde(default)]
    pub remote_shell: Option<String>,
}

impl Default for ZellijConfig {
    fn default() -> Self {
        Self {
            session: default_session(),
            remote_shell: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ClaspConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Explicit opt-in for bounded remote `clasp get` reads (default: `false` = set-only).
    #[serde(default)]
    pub allow_get: bool,
    /// Positive finite read budget required whenever `allow_get = true`.
    #[serde(default)]
    pub max_gets: Option<u32>,
    /// Explicit opt-in for bounded remote `clasp open` URL dispatches (default: `false`).
    #[serde(default)]
    pub allow_open: bool,
    /// Positive finite URL-open budget required whenever `allow_open = true` (default: `0`).
    #[serde(default)]
    pub max_opens: u32,
    #[serde(default = "default_clasp_max_bytes")]
    pub max_bytes: usize,
}

impl Default for ClaspConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_get: false,
            max_gets: None,
            allow_open: false,
            max_opens: 0,
            max_bytes: default_clasp_max_bytes(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TimeoutsConfig {
    #[serde(default = "default_home_seconds")]
    pub home_seconds: u64,
    #[serde(default = "default_probe_ms")]
    pub probe_ms: u64,
    #[serde(default = "default_host_seconds")]
    pub host_seconds: u64,
    #[serde(default = "default_ssh_seconds")]
    pub ssh_seconds: u64,
    #[serde(default = "default_reconnect_backoff_seconds")]
    pub reconnect_backoff_seconds: u64,
    /// Maximum automatic reconnect attempts (`0` = unlimited until clean exit).
    #[serde(default)]
    pub max_reconnects: u32,
}

impl Default for TimeoutsConfig {
    fn default() -> Self {
        Self {
            home_seconds: default_home_seconds(),
            probe_ms: default_probe_ms(),
            host_seconds: default_host_seconds(),
            ssh_seconds: default_ssh_seconds(),
            reconnect_backoff_seconds: default_reconnect_backoff_seconds(),
            max_reconnects: 0,
        }
    }
}

const fn default_schema_version() -> u32 {
    1
}
const fn default_home_port() -> u16 {
    443
}
fn default_target_probe_kind() -> String {
    "tcp".to_owned()
}
fn default_wake_kind() -> String {
    "udp-wol".to_owned()
}
const fn default_wake_attempts() -> u8 {
    3
}
const fn default_wake_interval_ms() -> u64 {
    250
}
const fn default_ssh_port() -> u16 {
    22
}
const fn default_alive_interval() -> u16 {
    15
}
const fn default_alive_count_max() -> u8 {
    3
}
const fn default_control_master() -> bool {
    true
}
const fn default_control_persist_secs() -> u64 {
    600
}
fn default_session() -> String {
    "work".to_owned()
}
const fn default_clasp_max_bytes() -> usize {
    DEFAULT_MAX_BYTES
}
const fn default_home_seconds() -> u64 {
    10
}
const fn default_probe_ms() -> u64 {
    1500
}
const fn default_host_seconds() -> u64 {
    90
}
const fn default_ssh_seconds() -> u64 {
    30
}
const fn default_reconnect_backoff_seconds() -> u64 {
    2
}

/// Validates a hostname or SSH alias (no leading `-`, no whitespace or shell metacharacters).
///
/// # Errors
/// Returns a descriptive validation error if invalid.
pub fn validate_host_token(label: &str, value: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if trimmed.starts_with('-') {
        return Err(format!("{label} must not start with '-': {trimmed:?}"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@' | ':'))
    {
        return Err(format!(
            "{label} contains disallowed characters: {trimmed:?}"
        ));
    }
    Ok(())
}

/// Validates a Zellij session name (`^[A-Za-z0-9._-]+$`).
///
/// # Errors
/// Returns a descriptive validation error if invalid.
pub fn validate_session_name(session: &str) -> Result<(), String> {
    if session.is_empty()
        || session.starts_with('-')
        || !session
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "invalid Zellij session name {session:?}; expected [A-Za-z0-9._-] without leading '-'"
        ));
    }
    Ok(())
}

/// Returns the default XDG path for Skiff's user configuration (`~/.config/skiff/config.toml`).
#[must_use]
pub fn default_config_path() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("skiff/config.toml");
    }
    if let Some(home) = env::var_os("HOME") {
        return PathBuf::from(home).join(".config/skiff/config.toml");
    }
    PathBuf::from("config.toml")
}

impl SkiffConfig {
    /// Opens, verifies write-trust permissions on the opened descriptor, and loads a config file.
    ///
    /// Rejects symlinks, non-regular files, and group/world-writable files (`mode & 0o022 != 0`)
    /// because the configuration controls executable fields (`home.activator_command`,
    /// `ssh.extra_args`, `zellij.remote_shell`).
    ///
    /// # Errors
    /// Returns [`ConfigLoadError`] distinguishing missing files from untrusted/invalid configs.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigLoadError> {
        let file = match File::open(path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(ConfigLoadError::NotFound(path.to_path_buf()));
            }
            Err(err) => {
                return Err(ConfigLoadError::Invalid(format!(
                    "failed to open config {}: {err}",
                    path.display()
                )));
            }
        };

        let meta = file.metadata().map_err(|err| {
            ConfigLoadError::Invalid(format!("failed to stat config {}: {err}", path.display()))
        })?;
        if !meta.is_file() {
            return Err(ConfigLoadError::Untrusted(format!(
                "refusing non-regular config file {}",
                path.display()
            )));
        }
        let sym = fs::symlink_metadata(path).map_err(|err| {
            ConfigLoadError::Invalid(format!("failed to lstat config {}: {err}", path.display()))
        })?;
        if sym.file_type().is_symlink() || sym.dev() != meta.dev() || sym.ino() != meta.ino() {
            return Err(ConfigLoadError::Untrusted(format!(
                "refusing symlink config file {}",
                path.display()
            )));
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o022) != 0 {
            return Err(ConfigLoadError::Untrusted(format!(
                "refusing group/world-writable config {} (mode {:03o}); run `chmod 600 {}`",
                path.display(),
                mode,
                path.display()
            )));
        }
        if let Ok(self_meta) = fs::metadata("/proc/self") {
            let euid = self_meta.uid();
            if meta.uid() != euid && meta.uid() != 0 {
                return Err(ConfigLoadError::Untrusted(format!(
                    "refusing config {} owned by unexpected uid {}",
                    path.display(),
                    meta.uid()
                )));
            }
        }

        let max_config_bytes: u64 = 256 * 1024;
        let initial_cap = usize::try_from(meta.len().min(max_config_bytes)).unwrap_or(0);
        let mut raw = String::with_capacity(initial_cap);
        file.take(max_config_bytes)
            .read_to_string(&mut raw)
            .map_err(|err| {
                ConfigLoadError::Invalid(format!("failed to read config {}: {err}", path.display()))
            })?;
        Self::parse_str(&raw).map_err(ConfigLoadError::Invalid)
    }

    /// Parses and validates Skiff TOML from a string.
    ///
    /// # Errors
    /// Returns a descriptive error on TOML parse or schema validation failure.
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        let cfg: Self =
            toml::from_str(raw).map_err(|err| format!("invalid Skiff config TOML: {err}"))?;
        if cfg.schema_version != 1 {
            return Err(format!(
                "unsupported schema_version {}; expected 1",
                cfg.schema_version
            ));
        }
        Ok(cfg)
    }

    /// Resolves a named profile (or the default profile, or flat single-host config).
    ///
    /// # Errors
    /// Returns an error if the requested profile does not exist or fails validation.
    pub fn resolve_profile(
        &self,
        requested: Option<&str>,
    ) -> Result<(String, ProfileConfig), String> {
        let (name, profile) = if self.profiles.is_empty() {
            let flat = ProfileConfig {
                home: self.home.clone().unwrap_or_default(),
                target: self.target.clone().unwrap_or_default(),
                ssh: self.ssh.clone().unwrap_or_default(),
                zellij: self.zellij.clone().unwrap_or_default(),
                clasp: self.clasp.clone().unwrap_or_default(),
                timeouts: self.timeouts.clone().unwrap_or_default(),
            };
            let label = requested.unwrap_or("default").to_owned();
            (label, flat)
        } else {
            let chosen = requested
                .map(str::to_owned)
                .or_else(|| self.default_profile.clone())
                .or_else(|| self.profiles.keys().next().cloned())
                .ok_or_else(|| "no profiles defined in config".to_owned())?;
            let profile = self.profiles.get(&chosen).cloned().ok_or_else(|| {
                let available: Vec<&str> = self.profiles.keys().map(String::as_str).collect();
                format!(
                    "unknown profile {chosen:?}; available: {}",
                    available.join(", ")
                )
            })?;
            (chosen, profile)
        };

        let target_candidates = profile.validate_with_candidates(&name)?;
        let mut profile = profile;
        if profile.ssh.alias.is_some() {
            profile.ssh.routes = target_candidates;
        }
        Ok((name, profile))
    }
}

impl ProfileConfig {
    /// Validates all endpoints, MAC addresses, ports, Clasp budgets, and timeouts for a profile.
    ///
    /// # Errors
    /// Returns a human-readable validation failure.
    pub fn validate(&self, name: &str) -> Result<(), String> {
        self.validate_with_candidates(name).map(|_| ())
    }

    fn validate_with_candidates(&self, name: &str) -> Result<Vec<String>, String> {
        if self.home.probe_kind != HomeProbeKind::None {
            let host = self.home.probe_host.as_deref().ok_or_else(|| {
                format!("profile {name}: home.probe_host required when home.probe_kind is active")
            })?;
            validate_host_token("home.probe_host", host)?;
            if self.home.probe_kind == HomeProbeKind::Tcp && self.home.probe_port == 0 {
                return Err(format!("profile {name}: home.probe_port must be 1..=65535"));
            }
        }
        if self.ssh.port == 0 {
            return Err(format!("profile {name}: ssh.port must be 1..=65535"));
        }
        if let Some(alias) = &self.ssh.alias {
            validate_host_token("ssh.alias", alias)?;
        }
        if let Some(host) = &self.ssh.host {
            validate_host_token("ssh.host", host)?;
        }
        if let Some(user) = &self.ssh.user {
            validate_host_token("ssh.user", user)?;
        }
        let target_candidates = self.target.candidate_hosts(None);
        for host in &target_candidates {
            validate_host_token("target.hosts", host)?;
        }
        if self
            .ssh
            .destination(target_candidates.first().map(String::as_str))
            .is_none()
        {
            return Err(format!(
                "profile {name}: configure at least one of ssh.alias, ssh.host, or target.hosts"
            ));
        }
        if let Some(wake) = &self.target.wake {
            if wake.kind != "udp-wol" {
                return Err(format!(
                    "profile {name}: unsupported wake.kind {:?}; expected \"udp-wol\"",
                    wake.kind
                ));
            }
            let _ = parse_mac(&wake.mac)
                .map_err(|err| format!("profile {name}: invalid wake.mac: {err}"))?;
            if wake.attempts == 0 {
                return Err(format!("profile {name}: wake.attempts must be >= 1"));
            }
        }
        if self.clasp.allow_get && self.clasp.max_gets.is_none_or(|n| n == 0) {
            return Err(format!(
                "profile {name}: clasp.allow_get = true requires a positive finite clasp.max_gets"
            ));
        }
        if self.clasp.allow_open && self.clasp.max_opens == 0 {
            return Err(format!(
                "profile {name}: clasp.allow_open = true requires a positive finite clasp.max_opens (>= 1)"
            ));
        }
        validate_session_name(&self.zellij.session)?;
        if self.timeouts.probe_ms == 0 || self.timeouts.ssh_seconds == 0 {
            return Err(format!(
                "profile {name}: timeouts.probe_ms and timeouts.ssh_seconds must be > 0"
            ));
        }
        Ok(target_candidates)
    }
}

/// Returns a 100 % synthetic RFC-reserved `config.example.toml` template for `skiff init`.
#[must_use]
pub fn synthetic_config_template() -> &'static str {
    r#"# Skiff user configuration (~/.config/skiff/config.toml)
# Synthetic example only (RFC 5737 / RFC 8375). Fill in your own hosts locally.
schema_version = 1
default_profile = "workstation"

[profiles.workstation.home]
# Set probe_kind = "tcp" or "dns" if you roam across VPN/WireGuard networks.
probe_kind = "none"
probe_host = "gateway.home.arpa"
probe_port = 443
activator = "manual"

[profiles.workstation.target]
# Probed concurrently (useful for dual-boot hosts with multiple DNS names + static LAN IP).
hosts = ["workstation.home.arpa", "192.0.2.10"]
probe_kind = "tcp"

[profiles.workstation.target.wake]
kind = "udp-wol"
mac = "02:00:00:00:00:01"
broadcasts = ["192.0.2.255", "255.255.255.255"]
ports = [9, 7]
attempts = 3
interval_ms = 250

[profiles.workstation.ssh]
# Prefer your existing ~/.ssh/config Host alias when available.
alias = "workstation"
port = 22
server_alive_interval = 15
server_alive_count_max = 3
control_master = true
control_persist_secs = 600

[profiles.workstation.zellij]
session = "work"

[profiles.workstation.clasp]
# Explicit SSH Unix-socket clipboard/URL bridge (set-only by default; allow_get / allow_open require positive budgets).
enabled = false
allow_get = false
allow_open = false
max_opens = 0
max_bytes = 1048576

[profiles.workstation.timeouts]
home_seconds = 10
probe_ms = 1500
host_seconds = 90
ssh_seconds = 30
reconnect_backoff_seconds = 2
max_reconnects = 0
"#
}

#[cfg(test)]
mod tests {
    use super::{
        ConfigLoadError, SkiffConfig, SshConfig, synthetic_config_template, validate_host_token,
    };
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    #[test]
    fn synthetic_template_parses_and_validates() {
        let cfg = SkiffConfig::parse_str(synthetic_config_template()).expect("parse template");
        let (name, profile) = cfg.resolve_profile(None).expect("resolve default");
        assert_eq!(name, "workstation");
        assert_eq!(profile.target.hosts.len(), 2);
        assert_eq!(profile.zellij.session, "work");
    }

    #[test]
    fn parses_config_example_and_legacy_flat_format() {
        let raw = include_str!("../../../config.example.toml");
        let cfg = SkiffConfig::parse_str(raw).expect("parse config.example.toml");
        let (_, profile) = cfg.resolve_profile(None).expect("resolve example");
        assert_eq!(
            profile.target.candidate_hosts(None),
            vec!["workstation.home.arpa", "192.0.2.10"]
        );
        assert_eq!(profile.ssh.port, 22);
    }

    #[test]
    fn destination_prefers_proven_resolved_host_over_stale_fallback_host() {
        let ssh = SshConfig {
            alias: None,
            host: Some("192.0.2.1".to_owned()),
            user: Some("alice".to_owned()),
            ..SshConfig::default()
        };
        assert_eq!(
            ssh.destination(Some("192.0.2.2")).as_deref(),
            Some("alice@192.0.2.2")
        );
        assert_eq!(ssh.destination(None).as_deref(), Some("alice@192.0.2.1"));
    }

    #[test]
    fn rejects_group_or_world_writable_config_file() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        fs::write(&cfg_path, synthetic_config_template()).unwrap();
        fs::set_permissions(&cfg_path, Permissions::from_mode(0o664)).unwrap();
        assert!(matches!(
            SkiffConfig::load_from_path(&cfg_path),
            Err(ConfigLoadError::Untrusted(_))
        ));

        fs::set_permissions(&cfg_path, Permissions::from_mode(0o600)).unwrap();
        assert!(SkiffConfig::load_from_path(&cfg_path).is_ok());
    }

    #[test]
    fn rejects_unbounded_clasp_allow_get_and_option_injection() {
        let bad = r#"
schema_version = 1
[ssh]
host = "workstation.home.arpa"
[clasp]
enabled = true
allow_get = true
"#;
        let cfg = SkiffConfig::parse_str(bad).unwrap();
        assert!(cfg.resolve_profile(None).is_err());
        assert!(validate_host_token("ssh.alias", "-oProxyCommand=evil").is_err());
        assert!(validate_host_token("ssh.host", "host;rm -rf /").is_err());
    }

    #[test]
    fn ssh_control_master_fields_have_backward_compatible_defaults() {
        let minimal = r#"
schema_version = 1
[ssh]
alias = "workstation"
"#;
        let cfg = SkiffConfig::parse_str(minimal).expect("parse minimal config");
        let (_, profile) = cfg.resolve_profile(None).expect("resolve minimal");
        assert!(profile.ssh.control_master);
        assert_eq!(profile.ssh.control_persist_secs, 600);
        assert_eq!(profile.ssh.control_dir, None);
        assert_eq!(profile.ssh.server_alive_interval, 15);
        assert_eq!(profile.ssh.server_alive_count_max, 3);
        assert!(!profile.clasp.allow_open);
        assert_eq!(profile.clasp.max_opens, 0);
    }

    #[test]
    fn aliased_profiles_expose_target_hosts_as_native_routes() {
        let aliased = r#"
schema_version = 1
[target]
hosts = ["route-a.example.invalid", "192.0.2.10", "route-a.example.invalid"]
[ssh]
alias = "workstation"
"#;
        let cfg = SkiffConfig::parse_str(aliased).unwrap();
        let (_, profile) = cfg.resolve_profile(None).unwrap();
        assert_eq!(
            profile.ssh.routes,
            vec![
                "route-a.example.invalid".to_owned(),
                "192.0.2.10".to_owned()
            ]
        );

        let direct = r#"
schema_version = 1
[target]
hosts = ["192.0.2.11"]
[ssh]
host = "192.0.2.11"
"#;
        let cfg = SkiffConfig::parse_str(direct).unwrap();
        let (_, profile) = cfg.resolve_profile(None).unwrap();
        assert_eq!(profile.ssh.routes, Vec::<String>::new());
    }

    #[test]
    fn clasp_allow_open_requires_positive_max_opens() {
        let bad = r#"
schema_version = 1
[ssh]
alias = "workstation"
[clasp]
enabled = true
allow_open = true
"#;
        let cfg = SkiffConfig::parse_str(bad).unwrap();
        assert!(cfg.resolve_profile(None).is_err());

        let good = r#"
schema_version = 1
[ssh]
alias = "workstation"
[clasp]
enabled = true
allow_open = true
max_opens = 3
"#;
        let ok_cfg = SkiffConfig::parse_str(good).unwrap();
        let (_, profile) = ok_cfg.resolve_profile(None).expect("valid allow_open");
        assert!(profile.clasp.allow_open);
        assert_eq!(profile.clasp.max_opens, 3);
    }
}
