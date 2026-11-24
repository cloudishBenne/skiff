use crate::config::{ProfileConfig, SshConfig, validate_session_name};
use clasp::backend::{BackendKind, ClipboardBackend, detect_backend};
use clasp::broker::{BrokerHandle, BrokerPolicy, start_background};
use clasp::protocol::{clamp_max_bytes, encode_token_hex, generate_token};
use std::fmt::Write as _;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use tempfile::TempDir;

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

/// Active per-connection Clasp tunnel context.
///
/// Uses an owner-only remote runtime directory (`$HOME/.cache/skiff`, mode `0700`) and updates
/// stable atomic locators (`clasp-current.sock` + `clasp-current.tok`) so existing persistent
/// Zellij panes automatically pick up the refreshed broker after SSH reconnects.
pub struct ClaspSession {
    _temp_dir: TempDir,
    broker: BrokerHandle,
    pub remote_socket: String,
    pub remote_token_file: String,
    pub stable_socket_link: String,
    pub stable_token_file: String,
}

impl ClaspSession {
    /// Starts a local Clasp Unix-socket broker and provisions an owner-only remote runtime dir,
    /// `0600` token file (over stdin, never in `argv`), and atomic `clasp-current.*` locators.
    ///
    /// # Errors
    /// Returns an error if policy validation, clipboard backend, local socket, or remote
    /// provisioning fails.
    pub fn start(
        ssh: &SshConfig,
        destination: &str,
        allow_get: bool,
        max_gets: Option<u32>,
        max_bytes: usize,
    ) -> Result<Self, String> {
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
        policy.allow_get = allow_get;
        policy.max_gets = if allow_get {
            Some(max_gets.unwrap_or(1))
        } else {
            None
        };
        policy.max_bytes = clamp_max_bytes(max_bytes);
        policy
            .validate()
            .map_err(|err| format!("invalid Clasp policy: {err}"))?;

        let broker = start_background(local_sock, policy, backend)
            .map_err(|err| format!("failed to start Clasp broker: {err}"))?;

        // Provision remote owner-only 0700 dir + 0600 token file over stdin + resolve remote $HOME.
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
        let mut child = Command::new("ssh");
        append_base_ssh_args(&mut child, ssh, false);
        child
            .arg("-T")
            .arg("--")
            .arg(destination)
            .arg(provision_cmd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut spawned = child
            .spawn()
            .map_err(|err| format!("failed to spawn ssh for Clasp provisioning: {err}"))?;
        if let Some(mut stdin) = spawned.stdin.take() {
            stdin
                .write_all(format!("{token_hex}\n").as_bytes())
                .map_err(|err| format!("failed to pipe Clasp token: {err}"))?;
        }
        let output = spawned
            .wait_with_output()
            .map_err(|err| format!("failed waiting for Clasp provisioning: {err}"))?;
        if !output.status.success() {
            return Err(format!(
                "remote Clasp provisioning failed ({})",
                output.status
            ));
        }

        let remote_dir = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if remote_dir.is_empty() || !remote_dir.starts_with('/') {
            return Err("remote Clasp provisioning returned invalid directory path".to_owned());
        }

        Ok(Self {
            _temp_dir: temp_dir,
            broker,
            remote_socket: format!("{remote_dir}/clasp-{id_hex}.sock"),
            remote_token_file: format!("{remote_dir}/clasp-{id_hex}.tok"),
            stable_socket_link: format!("{remote_dir}/clasp-current.sock"),
            stable_token_file: format!("{remote_dir}/clasp-current.tok"),
        })
    }

    #[must_use]
    pub fn local_socket_path(&self) -> PathBuf {
        self.broker.socket_path().to_path_buf()
    }
}

/// Appends common safe OpenSSH flags (port, config file, identity, keepalives).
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
    cmd.args([
        "-o",
        &format!("ServerAliveInterval={}", ssh.server_alive_interval),
        "-o",
        &format!("ServerAliveCountMax={}", ssh.server_alive_count_max),
    ]);
    if !interactive {
        cmd.args(["-o", "BatchMode=yes"]);
    }
    for extra in &ssh.extra_args {
        cmd.arg(extra);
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

    if let Some(c) = clasp {
        let q_sock = shell_single_quote(&c.remote_socket);
        let q_tok = shell_single_quote(&c.remote_token_file);
        let q_stable_sock = shell_single_quote(&c.stable_socket_link);
        let q_stable_tok = shell_single_quote(&c.stable_token_file);
        Ok(format!(
            "export CLASP_SOCKET={q_stable_sock} CLASP_TOKEN_FILE={q_stable_tok}; \
             cleanup() {{ rm -f {q_tok} {q_sock}; }}; \
             trap cleanup EXIT INT TERM; \
             rc=0; ({core_cmd}) || rc=$?; \
             cleanup; exit \"$rc\""
        ))
    } else {
        Ok(core_cmd)
    }
}

/// Builds the full interactive OpenSSH `Command` ready to execute.
///
/// # Errors
/// Returns an error if destination or remote entrypoint cannot be constructed.
pub fn build_interactive_ssh_command(
    profile: &ProfileConfig,
    resolved_host: &str,
    session_override: Option<&str>,
    clasp: Option<&ClaspSession>,
) -> Result<(Command, String), String> {
    let destination = profile
        .ssh
        .destination(Some(resolved_host))
        .ok_or_else(|| "cannot determine SSH destination".to_owned())?;

    let remote_cmd = build_remote_entrypoint(profile, session_override, clasp)?;

    let mut cmd = Command::new("ssh");
    append_base_ssh_args(&mut cmd, &profile.ssh, true);
    cmd.arg("-t");
    if let Some(session) = clasp {
        cmd.args([
            "-o",
            "StreamLocalBindUnlink=yes",
            "-o",
            "ExitOnForwardFailure=no",
            "-R",
            &format!(
                "{}:{}",
                session.remote_socket,
                session.local_socket_path().display()
            ),
        ]);
    }
    cmd.arg("--").arg(&destination).arg(&remote_cmd);
    Ok((cmd, destination))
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
    let destination = profile
        .ssh
        .destination(resolved_host)
        .ok_or_else(|| "cannot determine SSH destination".to_owned())?;
    let quoted_argv = quote_remote_argv(argv)?;
    let remote_cmd = format!("{REMOTE_PATH_EXPORT} {quoted_argv}");
    let mut cmd = Command::new("ssh");
    append_base_ssh_args(&mut cmd, &profile.ssh, allocate_tty);
    if allocate_tty {
        cmd.arg("-t");
    } else {
        cmd.arg("-T");
    }
    cmd.arg("--").arg(&destination).arg(&remote_cmd);
    Ok((cmd, destination, remote_cmd))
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
    let mut cmd = Command::new("ssh");
    append_base_ssh_args(&mut cmd, &profile.ssh, false);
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
        REMOTE_PATH_EXPORT, build_exec_ssh_command, build_remote_entrypoint, quote_remote_argv,
        shell_single_quote,
    };
    use crate::config::{SkiffConfig, synthetic_config_template};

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
}
