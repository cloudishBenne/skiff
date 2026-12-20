use clap::{Args, Parser, Subcommand, ValueEnum};
use clasp::backend::{BackendKind, detect_backend, detect_backend_name};
use clasp::protocol::DEFAULT_MAX_OPENS;
use serde::Serialize;
use skiff::clip::{ClipOptions, ClipTarget, DEFAULT_CLIP_MAX_BYTES, acquire_source, run_clip};
use skiff::completions::{CompletionShell, render_completions};
use skiff::config::{
    ConfigLoadError, ProfileConfig, SkiffConfig, SshConfig, default_config_path,
    synthetic_config_template, validate_host_token,
};
use skiff::converge::{ConvergeOptions, converge};
use skiff::probe::{NetworkProber, SystemProber};
use skiff::ssh::{
    ClaspCommandSpec, ClaspSession, ClaspSessionOptions, ControlSocketState, ForwardAttachment,
    LocalForwardGuard, LoopbackForward, ShutdownSignal, WaitOutcome,
    build_exec_ssh_command_with_options, build_interactive_ssh_command_with_options,
    build_list_sessions_ssh_command, prepare_control_socket, prepare_control_socket_state,
    run_command_with_signal, sleep_interruptible, validate_clasp_ssh_extra_args,
    validate_local_forward_ssh_extra_args,
};
use skiff::style::{Renderer, StyleContext};
use skiff::wakelock::WakeLockGuard;
use skiff::wol::UdpWolSender;
use std::env;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "skiff",
    version,
    about = "Resilient SSH, WoL & clipboard runner",
    long_about = "Skiff converges from roaming networks to your persistent remote Zellij session, \
                  wakes sleeping hosts over UDP WoL, bridges clipboards via Clasp, and unifies \
                  local/SSH clipboard Bash execution (runclip + sshclip)."
)]
struct Cli {
    /// Path to config.toml
    #[arg(
        long,
        global = true,
        long_help = "Path to user configuration (defaults to ~/.config/skiff/config.toml)."
    )]
    config: Option<PathBuf>,

    /// Emit JSON on stdout (zero ANSI)
    #[arg(
        long,
        global = true,
        long_help = "Emit machine-readable JSON on stdout (zero ANSI)."
    )]
    json: bool,

    /// Disable ANSI color output
    #[arg(
        long,
        global = true,
        long_help = "Suppress all ANSI styling on terminal output."
    )]
    no_color: bool,

    /// Show extra diagnostic details
    #[arg(
        short,
        long,
        global = true,
        long_help = "Show additional diagnostic detail."
    )]
    verbose: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum ClipboardBackendArg {
    #[default]
    Auto,
    Termux,
    Wayland,
    X11,
}

impl From<ClipboardBackendArg> for BackendKind {
    fn from(value: ClipboardBackendArg) -> Self {
        match value {
            ClipboardBackendArg::Auto => Self::Auto,
            ClipboardBackendArg::Termux => Self::Termux,
            ClipboardBackendArg::Wayland => Self::Wayland,
            ClipboardBackendArg::X11 => Self::X11,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Connect to remote Zellij session
    #[command(
        long_about = "Converge home path -> host/WoL -> SSH -> persistent Zellij session (default action)."
    )]
    Connect(ConnectArgs),
    #[command(
        about = "Wake host via UDP WoL & wait",
        long_about = "Wake a sleeping host via UDP Wake-on-LAN and wait for host + SSH readiness."
    )]
    Wake(WakeArgs),
    /// Run one remote command over SSH
    #[command(
        override_usage = "skiff exec [OPTS] [PROFILE] -- <CMD>...",
        long_about = "Execute a single remote command over SSH (`skiff exec [PROFILE] -- <CMD...>`)."
    )]
    Exec(ExecArgs),
    /// Run clipboard Bash (local/SSH)
    #[command(
        next_line_help = true,
        long_about = "Execute Bash from clipboard/stdin/arg locally (runclip) or over SSH (sshclip) \
                      and copy the CommonMark transcript."
    )]
    Clip(ClipArgs),
    /// Probe home, host & SSH readiness
    #[command(
        long_about = "Probe home path, target host, and SSH banner readiness without waking or connecting."
    )]
    Status(ProfileArg),
    /// Check local & remote environment
    #[command(
        long_about = "Run full local + remote diagnostic checks (config, ssh, zellij, clipboard, probes)."
    )]
    Doctor(ProfileArg),
    /// List configured host profiles
    #[command(
        alias = "ls",
        long_about = "List configured profiles from config.toml (optionally probing live reachability)."
    )]
    Profiles(ProfilesArgs),
    /// List remote Zellij sessions
    #[command(long_about = "List active remote Zellij sessions on a configured profile.")]
    Sessions(ProfileArg),
    /// Create synthetic config (0600)
    #[command(
        long_about = "Write a clean synthetic ~/.config/skiff/config.toml template (mode 0600)."
    )]
    Init(InitArgs),
    /// Print shell completion script
    #[command(long_about = "Generate shell completion script (bash, fish, zsh).")]
    Completions(CompletionsArgs),
}

#[derive(Args, Debug, Default)]
struct ProfileArg {
    /// Profile name from config.toml (defaults to `default_profile`).
    profile: Option<String>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Args, Debug, Default)]
struct ConnectArgs {
    /// Profile name from config.toml
    #[arg(long_help = "Profile name from config.toml (defaults to `default_profile`).")]
    profile: Option<String>,
    /// Override remote Zellij session
    #[arg(short, long, long_help = "Override remote Zellij session name.")]
    session: Option<String>,
    /// Enable Clasp clipboard/URL bridge
    #[arg(
        long,
        long_help = "Enable per-connection Clasp SSH Unix-socket bridge (set-only by default; disables remote SSH agent forwarding)."
    )]
    clasp: bool,
    /// Allow bounded remote `clasp get`
    #[arg(
        long,
        long_help = "Explicitly allow bounded remote `clasp get` reads (defaults to `--clasp-max-gets 1`)."
    )]
    allow_clasp_get: bool,
    /// Max remote `clasp get` count (>= 1)
    #[arg(
        long,
        long_help = "Finite remote `clasp get` budget when `--allow-clasp-get` is active (must be >= 1)."
    )]
    clasp_max_gets: Option<u32>,
    /// Allow bounded remote `clasp open`
    #[arg(
        long,
        long_help = "Explicitly allow bounded remote `clasp open` URL dispatches and export `BROWSER='clasp open'` remotely (requires `--clasp` or `clasp.enabled = true`)."
    )]
    allow_clasp_open: bool,
    /// Max remote `clasp open` count (>= 1)
    #[arg(
        long,
        long_help = "Finite remote `clasp open` budget (defaults to 3 when `--allow-clasp-open` is active; must be >= 1)."
    )]
    clasp_max_opens: Option<u32>,
    /// Loopback-only local port forward
    #[arg(
        short = 'L',
        long = "local-forward",
        value_name = "SPEC",
        long_help = "Loopback-only SSH local port forward (`<port>`, `<local>:<remote>`, or `<bind_host>:<local>:<remote_host>:<remote>` using strictly `127.0.0.1`, `localhost`, or `[::1]`). Repeatable."
    )]
    local_forward: Vec<String>,
    /// Hold Termux wake lock while running
    #[arg(
        long,
        long_help = "Acquire `termux-wake-lock` before SSH and release via `termux-wake-unlock` on exit (graceful no-op on desktop Linux)."
    )]
    wake_lock: bool,
    /// Print SSH command without connecting
    #[arg(
        long,
        long_help = "Converge prerequisites and print the resolved SSH command without connecting."
    )]
    dry_run: bool,
    /// Disable reconnect on SSH exit 255
    #[arg(
        long,
        long_help = "Disable automatic transport-loss reconvergence on SSH exit 255."
    )]
    no_reconnect: bool,
}

#[derive(Args, Debug, Default)]
struct WakeArgs {
    /// Profile name from config.toml (defaults to `default_profile`).
    profile: Option<String>,
    /// Send Wake-on-LAN packets without waiting for host/SSH readiness.
    #[arg(long)]
    no_wait: bool,
    /// Override wait timeout in seconds.
    #[arg(long)]
    timeout: Option<u64>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Args, Debug)]
struct ClipArgs {
    /// Run Bash locally (runclip)
    #[arg(
        long,
        conflicts_with = "ssh",
        long_help = "Run Bash script locally (replaces `runclip`)."
    )]
    local: bool,
    /// Run Bash remotely via SSH (sshclip)
    #[arg(
        long,
        long_help = "Run Bash script remotely via SSH (replaces `sshclip`)."
    )]
    ssh: bool,
    /// Interactive TTY mode (no I/O capture)
    #[arg(
        short = 't',
        long = "tty",
        long_help = "Run interactively attached to the real TTY (`ssh -t` without BatchMode) for \
                     sudo/keyring/Signet prompts. Live terminal I/O is NEVER copied to clipboard."
    )]
    tty: bool,
    /// Profile or SSH alias for --ssh
    #[arg(
        long,
        long_help = "Profile name or SSH host alias for `--ssh` (defaults to `default_profile` or `$SSHCLIP_HOST`)."
    )]
    target: Option<String>,
    /// Wake target before remote --ssh run
    #[arg(
        long,
        long_help = "Wake & converge target profile before running remote `--ssh` script."
    )]
    wake: bool,
    /// Read Bash script from file
    #[arg(
        short,
        long,
        long_help = "Read script from a file instead of arg/stdin/clipboard."
    )]
    file: Option<PathBuf>,
    /// Omit source block from transcript
    #[arg(
        long,
        long_help = "Omit script source from the copied Markdown transcript."
    )]
    no_source: bool,
    /// Defang http(s) URLs in transcript
    #[arg(
        long,
        long_help = "Defang http:// and https:// URLs inside the transcript only."
    )]
    sanitize_urls: bool,
    /// Disable automatic secret redaction
    #[arg(
        long,
        long_help = "Disable automatic redaction of private keys, API tokens, Bearer headers, and JWTs in the transcript."
    )]
    no_redact: bool,
    /// Do not copy transcript to clipboard
    #[arg(
        long,
        long_help = "Do not write the finished transcript to the system clipboard."
    )]
    no_clipboard: bool,
    /// Select the clipboard implementation explicitly
    #[arg(
        long,
        value_enum,
        value_name = "BACKEND",
        default_value_t,
        long_help = "Clipboard backend: auto (Termux first), termux, wayland, or x11."
    )]
    clipboard_backend: ClipboardBackendArg,
    /// Print formatted Markdown transcript
    #[arg(
        long,
        long_help = "Explicitly include/print the formatted Markdown transcript (required to include transcript in `--json`)."
    )]
    print_transcript: bool,
    /// Max captured output bytes
    #[arg(
        long,
        value_name = "BYTES",
        default_value_t = DEFAULT_CLIP_MAX_BYTES,
        long_help = "Maximum aggregate captured output size in bytes (default 2 MiB)."
    )]
    max_bytes: usize,
    /// Optional inline Bash script argument
    script: Option<String>,
}

#[derive(Args, Debug)]
struct InitArgs {
    /// Target path (defaults to ~/.config/skiff/config.toml).
    #[arg(long)]
    path: Option<PathBuf>,
    /// Overwrite an existing configuration file.
    #[arg(long)]
    force: bool,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Args, Debug)]
struct ExecArgs {
    /// Profile name from config.toml
    #[arg(long_help = "Profile name from config.toml (defaults to `default_profile`).")]
    profile: Option<String>,
    /// Wake & converge target before exec
    #[arg(
        long,
        long_help = "Wake and converge target host before executing the remote command."
    )]
    wake: bool,
    /// Allocate interactive remote TTY
    #[arg(
        short,
        long,
        long_help = "Allocate an interactive remote pseudo-TTY (`ssh -t`)."
    )]
    tty: bool,
    /// Enable Clasp clipboard/URL bridge
    #[arg(
        long,
        long_help = "Enable per-run Clasp SSH Unix-socket bridge (disables remote SSH agent forwarding)."
    )]
    clasp: bool,
    /// Allow bounded remote `clasp open`
    #[arg(
        long,
        long_help = "Explicitly allow bounded remote `clasp open` URL dispatches and export `BROWSER='clasp open'` (requires `--clasp`)."
    )]
    allow_clasp_open: bool,
    /// Max remote `clasp open` count (>= 1)
    #[arg(
        long,
        long_help = "Finite remote `clasp open` budget (defaults to 3 when `--allow-clasp-open` is active; must be >= 1)."
    )]
    clasp_max_opens: Option<u32>,
    /// Loopback-only local port forward
    #[arg(
        short = 'L',
        long = "local-forward",
        value_name = "SPEC",
        long_help = "Loopback-only SSH local port forward (`<port>`, `<local>:<remote>`, or `<bind_host>:<local>:<remote_host>:<remote>` using strictly `127.0.0.1`, `localhost`, or `[::1]`). Repeatable."
    )]
    local_forward: Vec<String>,
    /// Hold Termux wake lock while running
    #[arg(
        long,
        long_help = "Acquire `termux-wake-lock` before SSH and release via `termux-wake-unlock` on exit (graceful no-op on desktop Linux)."
    )]
    wake_lock: bool,
    /// Print SSH command without running
    #[arg(
        long,
        long_help = "Print the resolved SSH command without executing it."
    )]
    dry_run: bool,
    /// Remote command & args (after `--`)
    #[arg(
        required = true,
        last = true,
        value_name = "CMD",
        long_help = "Remote command and arguments (passed after `--`)."
    )]
    command: Vec<String>,
}

#[derive(Args, Debug, Default)]
struct ProfilesArgs {
    /// Probe live reachability (home, host, SSH banner) for every configured profile.
    #[arg(long)]
    probe: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliShell {
    Bash,
    Fish,
    Zsh,
}

impl From<CliShell> for CompletionShell {
    fn from(value: CliShell) -> Self {
        match value {
            CliShell::Bash => Self::Bash,
            CliShell::Fish => Self::Fish,
            CliShell::Zsh => Self::Zsh,
        }
    }
}

#[derive(Args, Debug)]
struct CompletionsArgs {
    /// Target shell dialect.
    #[arg(value_enum)]
    shell: CliShell,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Serialize)]
struct ProfileSummary {
    name: String,
    is_default: bool,
    destination: Option<String>,
    hosts: Vec<String>,
    wol_configured: bool,
    zellij_session: String,
    clasp_enabled: bool,
    clasp_allow_get: bool,
    clasp_allow_open: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<StatusReport>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Serialize)]
struct StatusReport {
    profile: String,
    home_ok: bool,
    host_reachable: bool,
    ssh_ready: bool,
    resolved_host: Option<String>,
    ssh_destination: Option<String>,
    wol_configured: bool,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Serialize)]
struct DoctorReport {
    config_path: String,
    config_valid: bool,
    native_ssh_transport: bool,
    clasp_binary: bool,
    zellij_binary: bool,
    clipboard_backend: Option<String>,
    status: Option<StatusReport>,
}

fn command_in_path(name: &str) -> bool {
    env::var_os("PATH")
        .is_some_and(|paths| env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
}

fn load_profile_strict(
    config_override: Option<&Path>,
    profile_req: Option<&str>,
) -> Result<(PathBuf, String, ProfileConfig), ConfigLoadError> {
    let path = config_override.map_or_else(default_config_path, Path::to_path_buf);
    let cfg = SkiffConfig::load_from_path(&path)?;
    let (name, profile) = cfg
        .resolve_profile(profile_req)
        .map_err(ConfigLoadError::Invalid)?;
    Ok((path, name, profile))
}

fn load_profile(
    config_override: Option<&Path>,
    profile_req: Option<&str>,
) -> Result<(PathBuf, String, ProfileConfig), String> {
    load_profile_strict(config_override, profile_req).map_err(|e| e.to_string())
}

fn probe_status_with_home(
    name: &str,
    profile: &ProfileConfig,
    known_home_ok: Option<bool>,
) -> StatusReport {
    let prober = SystemProber;
    let timeout = Duration::from_millis(profile.timeouts.probe_ms);
    let candidates = profile
        .target
        .candidate_hosts(profile.ssh.host.as_deref().or(profile.ssh.alias.as_deref()));
    let ssh_port = profile.ssh.port;
    let probe_port = profile.target.probe_port.unwrap_or(ssh_port);

    let (home_ok, host_probe) = match known_home_ok {
        Some(false) => (false, None),
        Some(true) => (
            true,
            prober.probe_hosts(&candidates, probe_port, ssh_port, timeout),
        ),
        None => std::thread::scope(|scope| {
            let home_handle = scope.spawn(|| prober.probe_home(&profile.home, timeout));
            let host_probe = prober.probe_hosts(&candidates, probe_port, ssh_port, timeout);
            let home_ok = home_handle.join().unwrap_or(false);
            (home_ok, if home_ok { host_probe } else { None })
        }),
    };

    let resolved_host = host_probe.as_ref().map(|r| r.host.clone());
    let ssh_destination = profile.ssh.destination(resolved_host.as_deref());

    StatusReport {
        profile: name.to_owned(),
        home_ok,
        host_reachable: host_probe.as_ref().is_some_and(|r| r.host_reachable),
        ssh_ready: host_probe.as_ref().is_some_and(|r| r.ssh_ready),
        resolved_host,
        ssh_destination,
        wol_configured: profile.target.wake.is_some(),
    }
}

fn probe_status(name: &str, profile: &ProfileConfig) -> StatusReport {
    probe_status_with_home(name, profile, None)
}

fn cmd_init(args: &InitArgs, r: &Renderer, json: bool) -> Result<i32, String> {
    let target = args.path.clone().unwrap_or_else(default_config_path);
    if target.exists() && !args.force {
        return Err(format!(
            "{} already exists (pass --force to overwrite)",
            target.display()
        ));
    }
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }
    fs::write(&target, synthetic_config_template())
        .map_err(|err| format!("failed to write {}: {err}", target.display()))?;
    let _ = fs::set_permissions(&target, Permissions::from_mode(0o600));

    if json {
        println!(
            "{}",
            serde_json::json!({ "ok": true, "path": target.display().to_string() })
        );
    } else {
        r.emit_stderr_block(&[
            r.header("skiff init", &target.display().to_string()),
            String::new(),
            r.ok_line("synthetic config template created (mode 0600)"),
            String::new(),
            r.section("Next"),
            r.next_line(&format!(
                "edit {} with your real hosts/MAC, then run `skiff doctor`",
                target.display()
            )),
        ]);
    }
    Ok(0)
}

fn cmd_status(
    config: Option<&Path>,
    args: &ProfileArg,
    r: &Renderer,
    json: bool,
) -> Result<i32, String> {
    let (_, name, profile) = load_profile(config, args.profile.as_deref())?;
    let report = probe_status(&name, &profile);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(i32::from(!report.ssh_ready));
    }

    let mut lines = vec![
        r.header("skiff status", &format!("profile {name}")),
        String::new(),
        r.section("Readiness"),
        if report.home_ok {
            r.ok_line("home path reachable")
        } else {
            r.err_line("home path unreachable")
        },
        if report.host_reachable {
            r.ok_line(&format!(
                "host reachable ({})",
                report.resolved_host.as_deref().unwrap_or("unknown")
            ))
        } else {
            r.warn_line("host offline or unreachable")
        },
        if report.ssh_ready {
            r.ok_line(&format!(
                "SSH banner ready ({})",
                report.ssh_destination.as_deref().unwrap_or("unknown")
            ))
        } else {
            r.warn_line("SSH not ready")
        },
        String::new(),
        r.section("Next"),
    ];
    if report.ssh_ready {
        lines.push(r.next_line(&format!("skiff connect {name}")));
    } else if report.wol_configured {
        lines.push(r.next_line(&format!("skiff wake {name}")));
    } else {
        lines.push(r.next_line(&format!("skiff doctor {name}")));
    }
    r.emit_stdout_block(&lines);
    Ok(i32::from(!report.ssh_ready))
}

fn cmd_doctor(
    config: Option<&Path>,
    args: &ProfileArg,
    r: &Renderer,
    json: bool,
) -> Result<i32, String> {
    let cfg_path = config.map_or_else(default_config_path, Path::to_path_buf);
    let clasp_ok = command_in_path("clasp");
    let zellij_ok = command_in_path("zellij");
    let clipboard = detect_backend_name().map(str::to_owned);

    let (config_valid, status, cfg_err) = match load_profile(config, args.profile.as_deref()) {
        Ok((_, name, profile)) => (true, Some(probe_status(&name, &profile)), None),
        Err(err) => (false, None, Some(err)),
    };

    let report = DoctorReport {
        config_path: cfg_path.display().to_string(),
        config_valid,
        native_ssh_transport: true,
        clasp_binary: clasp_ok,
        zellij_binary: zellij_ok,
        clipboard_backend: clipboard.clone(),
        status,
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(i32::from(!config_valid));
    }

    let mut lines = vec![
        r.header("skiff doctor", &cfg_path.display().to_string()),
        String::new(),
        r.section("Local environment"),
        if config_valid {
            r.ok_line("config valid (write-trust verified)")
        } else {
            r.err_line(cfg_err.as_deref().unwrap_or("config invalid"))
        },
        r.ok_line("native russh transport available (no ssh/scp helper)"),
        if zellij_ok {
            r.ok_line("zellij binary available locally")
        } else {
            r.info_line("zellij not installed locally (only required on remote host)")
        },
        if clasp_ok {
            r.ok_line("clasp binary available")
        } else {
            r.info_line("clasp binary not in PATH (optional clipboard bridge)")
        },
        match &clipboard {
            Some(name) => r.ok_line(&format!("clipboard backend: {name}")),
            None => r.warn_line(
                "no clipboard backend detected (Termux API / native Wayland / native X11)",
            ),
        },
    ];

    if let Some(st) = &report.status {
        lines.push(String::new());
        lines.push(r.section(&format!("Profile: {}", st.profile)));
        lines.push(if st.home_ok {
            r.ok_line("home path ok")
        } else {
            r.err_line("home path failed")
        });
        lines.push(if st.ssh_ready {
            r.ok_line(&format!(
                "target SSH ready ({})",
                st.resolved_host.as_deref().unwrap_or("ok")
            ))
        } else if st.host_reachable {
            r.warn_line("target host reachable, SSH not ready")
        } else if st.wol_configured {
            r.info_line("target offline (Wake-on-LAN configured)")
        } else {
            r.warn_line("target offline (no Wake-on-LAN configured)")
        });
    }

    r.emit_stdout_block(&lines);
    Ok(i32::from(!config_valid))
}

fn cmd_wake(
    config: Option<&Path>,
    args: &WakeArgs,
    r: &Renderer,
    json: bool,
) -> Result<i32, String> {
    let (_, name, profile) = load_profile(config, args.profile.as_deref())?;
    let opts = ConvergeOptions {
        no_wait: args.no_wait,
        wait_timeout_override: args.timeout.map(Duration::from_secs),
        poll_interval: Duration::from_secs(2),
    };

    let outcome = converge(&name, &profile, &SystemProber, &UdpWolSender, opts, |msg| {
        if !json {
            eprintln!("{}", r.info_line(msg));
        }
    })?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&outcome).map_err(|e| e.to_string())?
        );
    } else {
        let state = if outcome.woke_host {
            format!(
                "woke {} ({} packets) · ready at {} ({}.{:03}s)",
                name,
                outcome.wol_packets_sent,
                outcome.resolved_host,
                outcome.elapsed_ms / 1000,
                outcome.elapsed_ms % 1000
            )
        } else {
            format!("already online · SSH ready at {}", outcome.resolved_host)
        };
        r.emit_stderr_block(&[
            r.header("skiff wake", &name),
            String::new(),
            r.ok_line(&state),
            String::new(),
            r.section("Next"),
            r.next_line(&format!("skiff connect {name}")),
        ]);
    }
    Ok(0)
}

fn parse_local_forwards(raw: &[String]) -> Result<Vec<LoopbackForward>, String> {
    raw.iter().map(|s| LoopbackForward::parse(s)).collect()
}

fn resolve_clasp_open_policy(
    use_clasp: bool,
    cli_allow_open: bool,
    cli_max_opens: Option<u32>,
    cfg_allow_open: bool,
    cfg_max_opens: u32,
    require_clasp_hint: &str,
) -> Result<(bool, u32), String> {
    if cli_allow_open && !use_clasp {
        return Err(format!("--allow-clasp-open requires {require_clasp_hint}"));
    }
    if cli_max_opens.is_some() && !use_clasp {
        return Err(format!("--clasp-max-opens requires {require_clasp_hint}"));
    }
    let allow_open = use_clasp && (cli_allow_open || cfg_allow_open);
    if cli_max_opens.is_some() && !allow_open {
        return Err(
            "--clasp-max-opens requires --allow-clasp-open (or clasp.allow_open = true)".to_owned(),
        );
    }
    if !allow_open {
        return Ok((false, 0));
    }
    let default_budget = if cfg_max_opens > 0 {
        cfg_max_opens
    } else {
        DEFAULT_MAX_OPENS
    };
    let budget = cli_max_opens.unwrap_or(default_budget);
    if budget == 0 {
        return Err("--clasp-max-opens must be >= 1 when --allow-clasp-open is set".to_owned());
    }
    Ok((true, budget))
}

fn maybe_acquire_wake_lock(enabled: bool, r: &Renderer, json: bool) -> Option<WakeLockGuard> {
    if !enabled {
        return None;
    }
    let (guard, note) = WakeLockGuard::acquire_termux();
    if let Some(msg) = note
        && !json
    {
        r.emit_stderr_line(&r.info_line(&msg));
    }
    Some(guard)
}

fn teardown_session_guards(
    mut forward_guard: Option<LocalForwardGuard>,
    mut clasp_session: Option<ClaspSession>,
    r: &Renderer,
    json: bool,
) {
    if let Some(ref mut fg) = forward_guard
        && let Err(err) = fg.close()
        && !json
    {
        r.emit_stderr_line(&r.warn_line(&format!("local forward teardown warning: {err}")));
    }
    if let Some(ref mut cs) = clasp_session
        && let Err(err) = cs.close()
        && !json
    {
        r.emit_stderr_line(&r.warn_line(&format!("Clasp teardown warning: {err}")));
    }
}

fn teardown_wake_lock(mut wake_lock: Option<WakeLockGuard>, r: &Renderer, json: bool) {
    if let Some(ref mut wl) = wake_lock
        && let Err(err) = wl.release()
        && !json
    {
        r.emit_stderr_line(&r.warn_line(&format!("wake-lock release warning: {err}")));
    }
}

#[allow(clippy::too_many_lines)]
fn cmd_connect(
    config: Option<&Path>,
    args: &ConnectArgs,
    r: &Renderer,
    json: bool,
    verbose: bool,
) -> Result<i32, String> {
    let (_, name, profile) = load_profile(config, args.profile.as_deref())?;
    let local_forwards = parse_local_forwards(&args.local_forward)?;
    let use_clasp = args.clasp || profile.clasp.enabled;
    if use_clasp {
        validate_clasp_ssh_extra_args(&profile.ssh.extra_args)?;
    }
    if !local_forwards.is_empty() {
        validate_local_forward_ssh_extra_args(&profile.ssh.extra_args)?;
    }
    let allow_get = use_clasp && (args.allow_clasp_get || profile.clasp.allow_get);
    let max_gets = if allow_get {
        let budget = args.clasp_max_gets.or(profile.clasp.max_gets).unwrap_or(1);
        if budget == 0 {
            return Err("--clasp-max-gets must be >= 1 when --allow-clasp-get is set".to_owned());
        }
        Some(budget)
    } else {
        None
    };
    let (allow_open, max_opens) = resolve_clasp_open_policy(
        use_clasp,
        args.allow_clasp_open,
        args.clasp_max_opens,
        profile.clasp.allow_open,
        profile.clasp.max_opens,
        "--clasp (or clasp.enabled = true in profile)",
    )?;

    let signal = if args.dry_run {
        ShutdownSignal::new()
    } else {
        ShutdownSignal::install()?
    };
    let wake_lock = if args.dry_run {
        None
    } else {
        maybe_acquire_wake_lock(args.wake_lock, r, json)
    };

    let mut attempt: u32 = 0;
    let mut ever_connected = false;

    loop {
        if let Some(sig_code) = signal.exit_code() {
            teardown_wake_lock(wake_lock, r, json);
            return Ok(sig_code);
        }

        let outcome = match converge(
            &name,
            &profile,
            &SystemProber,
            &UdpWolSender,
            ConvergeOptions::default(),
            |msg| {
                if !json {
                    eprintln!("{}", r.info_line(msg));
                }
            },
        ) {
            Ok(outcome) => outcome,
            Err(err) if ever_connected && !args.no_reconnect => {
                if let Some(sig_code) = signal.exit_code() {
                    teardown_wake_lock(wake_lock, r, json);
                    return Ok(sig_code);
                }
                attempt = attempt.saturating_add(1);
                if profile.timeouts.max_reconnects > 0 && attempt > profile.timeouts.max_reconnects
                {
                    teardown_wake_lock(wake_lock, r, json);
                    return Err(format!(
                        "reconvergence failed after {attempt} attempts (last error: {err})"
                    ));
                }
                let backoff = Duration::from_secs(profile.timeouts.reconnect_backoff_seconds);
                if !json {
                    eprintln!(
                        "{}",
                        r.warn_line(&format!(
                            "reconvergence pending ({err}); retrying in {}s (attempt {attempt})...",
                            backoff.as_secs()
                        ))
                    );
                }
                if let Some(sig_code) = sleep_interruptible(backoff, &signal) {
                    teardown_wake_lock(wake_lock, r, json);
                    return Ok(sig_code);
                }
                continue;
            }
            Err(err) => {
                teardown_wake_lock(wake_lock, r, json);
                return Err(err);
            }
        };

        if args.dry_run {
            let clasp_preview = use_clasp.then(|| ClaspCommandSpec::dry_run_preview(allow_open));
            let (cmd, dest) = build_interactive_ssh_command_with_options(
                &profile,
                &outcome.resolved_host,
                args.session.as_deref(),
                clasp_preview.as_ref(),
                &local_forwards,
                ForwardAttachment::Direct,
            )?;
            let forward_specs: Vec<String> = local_forwards
                .iter()
                .map(LoopbackForward::to_ssh_spec)
                .collect();
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "dry_run": true,
                        "outcome": outcome,
                        "destination": dest,
                        "clasp_enabled": use_clasp,
                        "clasp_allow_get": allow_get,
                        "clasp_max_gets": max_gets,
                        "clasp_allow_open": allow_open,
                        "clasp_max_opens": max_opens,
                        "local_forwards": forward_specs,
                        "wake_lock": args.wake_lock,
                        "command": format!("{cmd:?}"),
                    })
                );
            } else {
                r.emit_stderr_block(&[
                    r.header("skiff connect --dry-run", &name),
                    String::new(),
                    r.ok_line(&format!("destination: {dest}")),
                    r.info_line(&format!("command: {cmd:?}")),
                ]);
            }
            return Ok(0);
        }

        if let Some(sig_code) = signal.exit_code() {
            teardown_wake_lock(wake_lock, r, json);
            return Ok(sig_code);
        }

        let clasp_session = if use_clasp {
            let dest = profile
                .ssh
                .destination(Some(&outcome.resolved_host))
                .ok_or_else(|| "cannot resolve SSH destination for Clasp".to_owned())?;
            if !json && verbose {
                eprintln!(
                    "{}",
                    r.info_line(&format!(
                        "starting Clasp bridge (allow_get={allow_get}, max_gets={max_gets:?}, allow_open={allow_open}, max_opens={max_opens})"
                    ))
                );
            }
            Some(ClaspSession::start(
                &profile.ssh,
                &dest,
                ClaspSessionOptions {
                    allow_get,
                    max_gets,
                    allow_open,
                    max_opens,
                    max_bytes: profile.clasp.max_bytes,
                },
            )?)
        } else {
            None
        };

        let clasp_spec = clasp_session.as_ref().map(ClaspSession::command_spec);
        let dest_for_ctrl = profile
            .ssh
            .destination(Some(&outcome.resolved_host))
            .ok_or_else(|| "cannot determine SSH destination".to_owned())?;

        // Native russh keeps Clasp, local forwards, and the foreground channel on one connection.
        let (forward_guard, forward_attachment) = if local_forwards.is_empty() {
            if clasp_session.is_none() {
                let _ = prepare_control_socket(&profile.ssh, &dest_for_ctrl)?;
            }
            (None, ForwardAttachment::Direct)
        } else if let Some(ctrl) = clasp_session
            .as_ref()
            .and_then(ClaspSession::control_socket)
        {
            let guard = LocalForwardGuard::attach(
                ctrl,
                profile.ssh.config_file.as_deref(),
                &dest_for_ctrl,
                &local_forwards,
            )?;
            (Some(guard), ForwardAttachment::ManagedOnLiveMaster)
        } else {
            match prepare_control_socket_state(&profile.ssh, &dest_for_ctrl)? {
                ControlSocketState::Live(ctrl) => {
                    let guard = LocalForwardGuard::attach(
                        &ctrl,
                        profile.ssh.config_file.as_deref(),
                        &dest_for_ctrl,
                        &local_forwards,
                    )?;
                    (Some(guard), ForwardAttachment::ManagedOnLiveMaster)
                }
                ControlSocketState::Fresh(_) | ControlSocketState::Disabled => {
                    (None, ForwardAttachment::Direct)
                }
            }
        };

        let (mut cmd, dest) = build_interactive_ssh_command_with_options(
            &profile,
            &outcome.resolved_host,
            args.session.as_deref(),
            clasp_spec.as_ref(),
            &local_forwards,
            forward_attachment,
        )?;

        if !json {
            r.emit_stderr_line(&r.ok_line(&format!(
                "connecting to {dest} (session: {})",
                args.session.as_deref().unwrap_or(&profile.zellij.session)
            )));
        }

        ever_connected = true;
        let run_res = run_command_with_signal(&mut cmd, &signal);
        teardown_session_guards(forward_guard, clasp_session, r, json);

        let code = match run_res {
            Ok(WaitOutcome::Interrupted(sig_code)) => {
                teardown_wake_lock(wake_lock, r, json);
                return Ok(sig_code);
            }
            Ok(WaitOutcome::Exited(status)) => status.code().unwrap_or(1),
            Err(err) => {
                teardown_wake_lock(wake_lock, r, json);
                return Err(err);
            }
        };

        if code != 255 || args.no_reconnect {
            teardown_wake_lock(wake_lock, r, json);
            return Ok(code);
        }

        attempt = attempt.saturating_add(1);
        if profile.timeouts.max_reconnects > 0 && attempt > profile.timeouts.max_reconnects {
            teardown_wake_lock(wake_lock, r, json);
            return Err(format!(
                "SSH transport lost (exit 255) and max_reconnects ({}) reached",
                profile.timeouts.max_reconnects
            ));
        }

        let backoff = Duration::from_secs(profile.timeouts.reconnect_backoff_seconds);
        if !json {
            eprintln!(
                "{}",
                r.warn_line(&format!(
                    "transport lost (exit 255); reconverging in {}s (attempt {attempt})...",
                    backoff.as_secs()
                ))
            );
        }
        if let Some(sig_code) = sleep_interruptible(backoff, &signal) {
            teardown_wake_lock(wake_lock, r, json);
            return Ok(sig_code);
        }
    }
}

fn resolve_clip_remote_target(
    config: Option<&Path>,
    args: &ClipArgs,
    r: &Renderer,
    json: bool,
) -> Result<ClipTarget, String> {
    let target_req = args.target.as_deref();
    match load_profile_strict(config, target_req) {
        Ok((_, name, profile)) => {
            let resolved_host = if args.wake {
                let outcome = converge(
                    &name,
                    &profile,
                    &SystemProber,
                    &UdpWolSender,
                    ConvergeOptions::default(),
                    |msg| {
                        if !json {
                            eprintln!("{}", r.info_line(msg));
                        }
                    },
                )?;
                Some(outcome.resolved_host)
            } else {
                None
            };
            let destination = profile
                .ssh
                .destination(resolved_host.as_deref())
                .ok_or_else(|| "cannot determine SSH destination from profile".to_owned())?;
            Ok(ClipTarget::Remote {
                ssh: Box::new(profile.ssh),
                destination,
            })
        }
        // Only fall back to a raw SSH alias when NO explicit --config was passed AND default config is missing.
        Err(ConfigLoadError::NotFound(_)) if config.is_none() => {
            if args.wake {
                return Err(
                    "--wake requires a configured profile in ~/.config/skiff/config.toml"
                        .to_owned(),
                );
            }
            let raw_host = target_req
                .map(str::to_owned)
                .or_else(|| env::var("SSHCLIP_HOST").ok().filter(|v| !v.trim().is_empty()))
                .ok_or_else(|| {
                    "no config.toml found and no --target or SSHCLIP_HOST specified (run `skiff init` or set SSHCLIP_HOST)"
                        .to_owned()
                })?;
            validate_host_token("SSH target", &raw_host)?;
            Ok(ClipTarget::Remote {
                ssh: Box::new(SshConfig {
                    alias: Some(raw_host.clone()),
                    ..SshConfig::default()
                }),
                destination: raw_host,
            })
        }
        Err(err) => Err(err.to_string()),
    }
}

fn cmd_clip_needs_clipboard(args: &ClipArgs) -> bool {
    !args.no_clipboard || (args.script.is_none() && args.file.is_none())
}

fn cmd_clip(
    config: Option<&Path>,
    args: &ClipArgs,
    r: &Renderer,
    json: bool,
) -> Result<i32, String> {
    if args.tty && json {
        return Err(
            "SKIFF_CLIP_TTY_JSON_CONFLICT: --tty cannot be combined with --json".to_owned(),
        );
    }
    let target = if args.ssh {
        resolve_clip_remote_target(config, args, r, json)?
    } else {
        ClipTarget::Local
    };

    let clipboard_backend = if cmd_clip_needs_clipboard(args) {
        let backend_kind = BackendKind::from(args.clipboard_backend);
        match detect_backend(backend_kind) {
            Ok(backend) => Some(backend),
            Err(_) if args.clipboard_backend == ClipboardBackendArg::Auto => None,
            Err(err) => return Err(format!("requested clipboard backend is unavailable: {err}")),
        }
    } else {
        None
    };
    let (source, _from_clipboard) = acquire_source(
        args.script.as_deref(),
        args.file.as_deref(),
        clipboard_backend.as_deref(),
        args.max_bytes,
    )?;

    let no_source = args.no_source || env::var("RUNCLIP_NO_SOURCE").is_ok_and(|v| v == "1");
    let sanitize_urls =
        args.sanitize_urls || env::var("RUNCLIP_SANITIZE_URLS").is_ok_and(|v| v == "1");

    let opts = ClipOptions {
        target,
        tty: args.tty,
        no_source,
        sanitize_urls,
        redact_secrets: !args.no_redact,
        copy_to_clipboard: !args.no_clipboard,
        // Never leak raw command output onto stdout in --json mode!
        live_stream: !json,
        print_transcript: args.print_transcript && !json,
        max_bytes: args.max_bytes,
    };

    let result = run_clip(&source, &opts, clipboard_backend.as_deref())?;

    if json {
        // Security hygiene: omit clipboard source/transcript from JSON unless --print-transcript is explicitly set.
        let mut payload = serde_json::json!({
            "exit_code": result.exit_code,
            "signal": result.signal,
            "duration_ms": result.duration_ms,
            "truncated": result.truncated,
            "redactions": result.redactions,
            "copied": opts.copy_to_clipboard,
        });
        if args.print_transcript
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(
                "transcript".to_owned(),
                serde_json::Value::String(result.transcript),
            );
        }
        println!("{payload}");
    } else {
        let mut msg = format!(
            "exit {} · {}.{:03}s",
            result.exit_code,
            result.duration_ms / 1000,
            result.duration_ms % 1000
        );
        if args.tty {
            msg.push_str(" · interactive TTY (I/O omitted)");
        }
        if result.redactions > 0 {
            let noun = if result.redactions == 1 {
                "secret"
            } else {
                "secrets"
            };
            let _ = std::fmt::Write::write_fmt(
                &mut msg,
                format_args!(" · {} {noun} redacted", result.redactions),
            );
        }
        if opts.copy_to_clipboard {
            msg.push_str(" · transcript copied to clipboard");
        }
        if result.exit_code == 0 {
            r.emit_stderr_line(&r.ok_line(&msg));
        } else {
            r.emit_stderr_line(&r.warn_line(&msg));
        }
    }

    Ok(result.exit_code)
}

#[allow(clippy::too_many_lines)]
fn cmd_exec(
    config: Option<&Path>,
    args: &ExecArgs,
    r: &Renderer,
    json: bool,
    verbose: bool,
) -> Result<i32, String> {
    let (_, name, profile) = load_profile(config, args.profile.as_deref())?;
    let local_forwards = parse_local_forwards(&args.local_forward)?;
    let use_clasp = args.clasp;
    if use_clasp {
        validate_clasp_ssh_extra_args(&profile.ssh.extra_args)?;
    }
    if !local_forwards.is_empty() {
        validate_local_forward_ssh_extra_args(&profile.ssh.extra_args)?;
    }
    let (allow_open, max_opens) = resolve_clasp_open_policy(
        use_clasp,
        args.allow_clasp_open,
        args.clasp_max_opens,
        profile.clasp.allow_open,
        profile.clasp.max_opens,
        "--clasp",
    )?;

    let resolved_host = if args.wake {
        let outcome = converge(
            &name,
            &profile,
            &SystemProber,
            &UdpWolSender,
            ConvergeOptions::default(),
            |msg| {
                if !json {
                    eprintln!("{}", r.info_line(msg));
                }
            },
        )?;
        Some(outcome.resolved_host)
    } else if profile.ssh.alias.is_none() {
        let report = probe_status(&name, &profile);
        report.resolved_host
    } else {
        None
    };

    if args.dry_run {
        let clasp_preview = use_clasp.then(|| ClaspCommandSpec::dry_run_preview(allow_open));
        let (cmd, dest, remote_cmd) = build_exec_ssh_command_with_options(
            &profile,
            resolved_host.as_deref(),
            args.tty,
            &args.command,
            clasp_preview.as_ref(),
            &local_forwards,
            ForwardAttachment::Direct,
        )?;
        let forward_specs: Vec<String> = local_forwards
            .iter()
            .map(LoopbackForward::to_ssh_spec)
            .collect();
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "dry_run": true,
                    "profile": name,
                    "destination": dest,
                    "tty": args.tty,
                    "clasp_enabled": use_clasp,
                    "clasp_allow_open": allow_open,
                    "clasp_max_opens": max_opens,
                    "local_forwards": forward_specs,
                    "wake_lock": args.wake_lock,
                    "remote_command": remote_cmd,
                    "command": format!("{cmd:?}"),
                })
            );
        } else {
            r.emit_stderr_block(&[
                r.header("skiff exec --dry-run", &name),
                String::new(),
                r.ok_line(&format!("destination: {dest}")),
                r.info_line(&format!("remote: {remote_cmd}")),
                r.info_line(&format!("command: {cmd:?}")),
            ]);
        }
        return Ok(0);
    }

    let signal = ShutdownSignal::install()?;
    let wake_lock = maybe_acquire_wake_lock(args.wake_lock, r, json);

    if let Some(sig_code) = signal.exit_code() {
        teardown_wake_lock(wake_lock, r, json);
        return Ok(sig_code);
    }

    let dest_for_ctrl = profile
        .ssh
        .destination(resolved_host.as_deref())
        .ok_or_else(|| "cannot determine SSH destination".to_owned())?;

    let clasp_session = if use_clasp {
        if !json && verbose {
            eprintln!(
                "{}",
                r.info_line(&format!(
                    "starting Clasp bridge (allow_open={allow_open}, max_opens={max_opens})"
                ))
            );
        }
        Some(ClaspSession::start(
            &profile.ssh,
            &dest_for_ctrl,
            ClaspSessionOptions {
                allow_get: false,
                max_gets: None,
                allow_open,
                max_opens,
                max_bytes: profile.clasp.max_bytes,
            },
        )?)
    } else {
        None
    };

    let clasp_spec = clasp_session.as_ref().map(ClaspSession::command_spec);

    let (forward_guard, forward_attachment) = if local_forwards.is_empty() {
        if clasp_session.is_none() {
            let _ = prepare_control_socket(&profile.ssh, &dest_for_ctrl)?;
        }
        (None, ForwardAttachment::Direct)
    } else if let Some(ctrl) = clasp_session
        .as_ref()
        .and_then(ClaspSession::control_socket)
    {
        let guard = LocalForwardGuard::attach(
            ctrl,
            profile.ssh.config_file.as_deref(),
            &dest_for_ctrl,
            &local_forwards,
        )?;
        (Some(guard), ForwardAttachment::ManagedOnLiveMaster)
    } else {
        match prepare_control_socket_state(&profile.ssh, &dest_for_ctrl)? {
            ControlSocketState::Live(ctrl) => {
                let guard = LocalForwardGuard::attach(
                    &ctrl,
                    profile.ssh.config_file.as_deref(),
                    &dest_for_ctrl,
                    &local_forwards,
                )?;
                (Some(guard), ForwardAttachment::ManagedOnLiveMaster)
            }
            ControlSocketState::Fresh(_) | ControlSocketState::Disabled => {
                (None, ForwardAttachment::Direct)
            }
        }
    };

    let (mut cmd, _, _) = build_exec_ssh_command_with_options(
        &profile,
        resolved_host.as_deref(),
        args.tty,
        &args.command,
        clasp_spec.as_ref(),
        &local_forwards,
        forward_attachment,
    )?;

    let run_res = run_command_with_signal(&mut cmd, &signal);
    teardown_session_guards(forward_guard, clasp_session, r, json);
    teardown_wake_lock(wake_lock, r, json);

    match run_res? {
        WaitOutcome::Interrupted(sig_code) => Ok(sig_code),
        WaitOutcome::Exited(status) => Ok(status.code().unwrap_or(1)),
    }
}

fn probe_profiles_concurrent(entries: &[(String, ProfileConfig)]) -> Vec<Option<StatusReport>> {
    // Deduplicate identical home-path probes across profiles and probe all targets concurrently.
    let mut unique_homes: Vec<skiff::config::HomeConfig> = Vec::new();
    let mut home_idx_per_entry: Vec<usize> = Vec::with_capacity(entries.len());
    for (_, profile) in entries {
        let idx = if let Some(pos) = unique_homes.iter().position(|h| {
            h.probe_kind == profile.home.probe_kind
                && h.probe_host == profile.home.probe_host
                && h.probe_port == profile.home.probe_port
        }) {
            pos
        } else {
            unique_homes.push(profile.home.clone());
            unique_homes.len() - 1
        };
        home_idx_per_entry.push(idx);
    }
    let max_probe_ms = entries
        .iter()
        .map(|(_, p)| p.timeouts.probe_ms)
        .max()
        .unwrap_or(1500);
    let home_timeout = Duration::from_millis(max_probe_ms);
    let home_results: Vec<bool> = std::thread::scope(|scope| {
        let handles: Vec<_> = unique_homes
            .iter()
            .map(|home| scope.spawn(move || SystemProber.probe_home(home, home_timeout)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or(false))
            .collect()
    });
    std::thread::scope(|scope| {
        let handles: Vec<_> = entries
            .iter()
            .zip(home_idx_per_entry.iter())
            .map(|((name, profile), &home_idx)| {
                let home_ok = home_results[home_idx];
                scope.spawn(move || Some(probe_status_with_home(name, profile, Some(home_ok))))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or(None))
            .collect()
    })
}

fn cmd_profiles(
    config: Option<&Path>,
    args: &ProfilesArgs,
    r: &Renderer,
    json: bool,
) -> Result<i32, String> {
    let path = config.map_or_else(default_config_path, Path::to_path_buf);
    let cfg = SkiffConfig::load_from_path(&path).map_err(|e| e.to_string())?;

    let mut entries: Vec<(String, ProfileConfig)> = Vec::new();
    let default_name = if cfg.profiles.is_empty() {
        let (name, profile) = cfg.resolve_profile(None)?;
        entries.push((name.clone(), profile));
        Some(name)
    } else {
        let def = cfg
            .default_profile
            .clone()
            .or_else(|| cfg.profiles.keys().next().cloned());
        for (name, profile) in &cfg.profiles {
            profile.validate(name)?;
            entries.push((name.clone(), profile.clone()));
        }
        def
    };

    let probed_statuses: Vec<Option<StatusReport>> = if args.probe {
        probe_profiles_concurrent(&entries)
    } else {
        (0..entries.len()).map(|_| None).collect()
    };

    let summaries: Vec<ProfileSummary> = entries
        .into_iter()
        .zip(probed_statuses)
        .map(|((name, profile), status)| {
            let hosts = profile
                .target
                .candidate_hosts(profile.ssh.host.as_deref().or(profile.ssh.alias.as_deref()));
            let destination = profile.ssh.destination(
                status
                    .as_ref()
                    .and_then(|s| s.resolved_host.as_deref())
                    .or_else(|| hosts.first().map(String::as_str)),
            );
            ProfileSummary {
                is_default: default_name.as_deref() == Some(name.as_str()),
                name,
                destination,
                hosts,
                wol_configured: profile.target.wake.is_some(),
                zellij_session: profile.zellij.session,
                clasp_enabled: profile.clasp.enabled,
                clasp_allow_get: profile.clasp.allow_get,
                clasp_allow_open: profile.clasp.allow_open,
                status,
            }
        })
        .collect();

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "config_path": path.display().to_string(),
                "default_profile": default_name,
                "profiles": summaries,
            }))
            .map_err(|e| e.to_string())?
        );
        return Ok(0);
    }

    let mut lines = vec![
        r.header("skiff profiles", &path.display().to_string()),
        String::new(),
        r.section("Configured profiles"),
    ];
    for p in &summaries {
        let default_tag = if p.is_default { " (default)" } else { "" };
        let wol_tag = if p.wol_configured { "WoL" } else { "no-WoL" };
        let clasp_tag = if p.clasp_enabled {
            if p.clasp_allow_get {
                "clasp:rw"
            } else {
                "clasp:set-only"
            }
        } else {
            "clasp:off"
        };
        let dest = p.destination.as_deref().unwrap_or("unset");
        let summary = format!(
            "{}{} · {} · zellij:{} · {} · {}",
            p.name, default_tag, dest, p.zellij_session, wol_tag, clasp_tag
        );
        if let Some(st) = &p.status {
            if st.ssh_ready {
                lines.push(r.ok_line(&format!("{summary} · SSH ready")));
            } else if st.host_reachable {
                lines.push(r.warn_line(&format!("{summary} · host up, SSH pending")));
            } else {
                lines.push(r.warn_line(&format!("{summary} · offline")));
            }
        } else {
            lines.push(r.info_line(&summary));
        }
    }
    r.emit_stdout_block(&lines);
    Ok(0)
}

fn cmd_sessions(
    config: Option<&Path>,
    args: &ProfileArg,
    r: &Renderer,
    json: bool,
) -> Result<i32, String> {
    let (_, name, profile) = load_profile(config, args.profile.as_deref())?;
    let resolved_host = if profile.ssh.alias.is_none() {
        probe_status(&name, &profile).resolved_host
    } else {
        None
    };
    let (mut cmd, dest) = build_list_sessions_ssh_command(&profile, resolved_host.as_deref())?;
    let _ = prepare_control_socket(&profile.ssh, &dest)?;
    let output = cmd
        .output()
        .map_err(|err| format!("failed to run ssh: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if output.status.code() == Some(127) && stderr.contains("SKIFF_NO_ZELLIJ") {
        return Err(format!("zellij is not installed on {dest}"));
    }

    let no_sessions = stdout.contains("No active zellij sessions")
        || stderr.contains("No active zellij sessions");
    if !output.status.success() && !no_sessions {
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!(
                "failed to list remote Zellij sessions on {dest} ({})",
                output.status
            )
        } else {
            format!("failed to list remote Zellij sessions on {dest}: {detail}")
        });
    }

    let sessions: Vec<String> = if no_sessions {
        Vec::new()
    } else {
        stdout
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "profile": name,
                "destination": dest,
                "default_session": profile.zellij.session,
                "sessions": sessions,
            }))
            .map_err(|e| e.to_string())?
        );
        return Ok(0);
    }

    let mut lines = vec![
        r.header("skiff sessions", &format!("{name} ({dest})")),
        String::new(),
        r.section("Active Zellij sessions"),
    ];
    if sessions.is_empty() {
        lines.push(r.info_line("no active sessions"));
    } else {
        for s in &sessions {
            lines.push(r.ok_line(s));
        }
    }
    lines.push(String::new());
    lines.push(r.section("Next"));
    lines.push(r.next_line(&format!(
        "skiff connect {name} -s {}",
        profile.zellij.session
    )));
    r.emit_stdout_block(&lines);
    Ok(0)
}

fn cmd_completions(args: &CompletionsArgs) -> i32 {
    print!("{}", render_completions(args.shell.into()));
    0
}

/// Multi-call argv0 dispatch so generic symlinks (`runclip`, `sshclip`, `skiff-wake`) work seamlessly.
///
/// Explicit mode overrides win cleanly (`runclip --ssh` -> remote, `sshclip --local` -> local),
/// while passing both `--local` and `--ssh` explicitly remains a clap argument conflict.
fn rewrite_multicall_args(raw: Vec<String>) -> Vec<String> {
    let bin = raw
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("skiff");

    let mut has_explicit_local = false;
    let mut has_explicit_ssh = false;
    for arg in raw.iter().skip(1) {
        if arg == "--" {
            break;
        }
        if arg == "--local" {
            has_explicit_local = true;
        } else if arg == "--ssh" {
            has_explicit_ssh = true;
        }
    }

    match bin {
        "runclip" => {
            let mut out = vec!["skiff".to_owned(), "clip".to_owned()];
            if !has_explicit_local && !has_explicit_ssh {
                out.push("--local".to_owned());
            }
            out.extend(raw.into_iter().skip(1));
            out
        }
        "sshclip" => {
            let mut out = vec!["skiff".to_owned(), "clip".to_owned()];
            if !has_explicit_local && !has_explicit_ssh {
                out.push("--ssh".to_owned());
            }
            out.extend(raw.into_iter().skip(1));
            out
        }
        "skiff-wake" => {
            let mut out = vec!["skiff".to_owned(), "wake".to_owned()];
            out.extend(raw.into_iter().skip(1));
            out
        }
        _ => raw,
    }
}

fn main() -> ExitCode {
    if let Some(code) = skiff::mux::run_mux_daemon_if_requested() {
        return code;
    }
    if let Some(code) = clasp::backend::run_native_owner_if_requested() {
        return code;
    }
    let raw_argv = rewrite_multicall_args(env::args().collect());
    let style_ctx = StyleContext::detect();
    let cli = match style_ctx.parse_cli::<Cli>(&raw_argv) {
        Ok(cli) => cli,
        Err(code) => {
            let byte = u8::try_from(code.clamp(0, 255)).unwrap_or(2);
            return ExitCode::from(byte);
        }
    };
    let renderer = style_ctx.renderer_stderr(cli.no_color);
    let stdout_renderer = style_ctx.renderer_stdout(cli.no_color);

    let result = match cli
        .command
        .unwrap_or(Commands::Connect(ConnectArgs::default()))
    {
        Commands::Connect(sub) => cmd_connect(
            cli.config.as_deref(),
            &sub,
            &renderer,
            cli.json,
            cli.verbose,
        ),
        Commands::Wake(sub) => cmd_wake(cli.config.as_deref(), &sub, &renderer, cli.json),
        Commands::Exec(sub) => cmd_exec(
            cli.config.as_deref(),
            &sub,
            &renderer,
            cli.json,
            cli.verbose,
        ),
        Commands::Clip(sub) => cmd_clip(cli.config.as_deref(), &sub, &renderer, cli.json),
        Commands::Status(sub) => {
            cmd_status(cli.config.as_deref(), &sub, &stdout_renderer, cli.json)
        }
        Commands::Doctor(sub) => {
            cmd_doctor(cli.config.as_deref(), &sub, &stdout_renderer, cli.json)
        }
        Commands::Profiles(sub) => {
            cmd_profiles(cli.config.as_deref(), &sub, &stdout_renderer, cli.json)
        }
        Commands::Sessions(sub) => {
            cmd_sessions(cli.config.as_deref(), &sub, &stdout_renderer, cli.json)
        }
        Commands::Init(sub) => cmd_init(&sub, &renderer, cli.json),
        Commands::Completions(sub) => Ok(cmd_completions(&sub)),
    };

    match result {
        Ok(code) => {
            let byte = u8::try_from(code.clamp(0, 255)).unwrap_or(1);
            ExitCode::from(byte)
        }
        Err(err) => {
            if cli.json {
                println!("{}", serde_json::json!({ "ok": false, "error": err }));
            } else {
                renderer.emit_stderr_line(&renderer.err_line(&err));
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Cli, Commands, rewrite_multicall_args};
    use clap::{CommandFactory, Parser};
    use skiff::style::{Palette, render_clap_error, style_clap_command};

    #[test]
    fn cli_definition_compact_about_and_styles_are_valid() {
        let cmd = Cli::command();
        cmd.clone().debug_assert();
        for sub in cmd.get_subcommands() {
            if let Some(about) = sub.get_about() {
                let text = about.to_string();
                assert!(
                    text.chars().count() <= 50,
                    "skiff subcommand {:?} short about too wide for 47-col Termux: {text:?}",
                    sub.get_name()
                );
            }
        }
        let plain_err = style_clap_command(Cli::command(), &Palette::default(), false)
            .try_get_matches_from(["skiff", "-h"])
            .unwrap_err();
        assert!(!render_clap_error(&plain_err, false).contains('\x1b'));
        let color_err = style_clap_command(Cli::command(), &Palette::default(), true)
            .try_get_matches_from(["skiff", "-h"])
            .unwrap_err();
        assert!(render_clap_error(&color_err, true).contains("38;2;115;154;255"));

        // Verify wrap_help wraps every line within 47 columns for Termux.
        for argv in [
            vec!["skiff", "-h"],
            vec!["skiff", "--help"],
            vec!["skiff", "connect", "-h"],
            vec!["skiff", "exec", "-h"],
            vec!["skiff", "clip", "-h"],
        ] {
            let wrapped_err = style_clap_command(Cli::command(), &Palette::default(), false)
                .term_width(47)
                .try_get_matches_from(argv.clone())
                .unwrap_err();
            let wrapped = render_clap_error(&wrapped_err, false);
            for line in wrapped.lines() {
                assert!(
                    line.chars().count() <= 47,
                    "{argv:?} line exceeds 47 cols ({} chars): {line:?}",
                    line.chars().count()
                );
            }
        }
    }

    #[test]
    fn clip_short_help_wraps_readably_on_narrow_termux_width() {
        let err = style_clap_command(Cli::command(), &Palette::default(), false)
            .term_width(44)
            .try_get_matches_from(["skiff", "clip", "-h"])
            .unwrap_err();
        let rendered = render_clap_error(&err, false);
        assert!(
            rendered.contains("--clipboard-backend <BACKEND>"),
            "expected compact value_name in clip -h:\n{rendered}"
        );
        for line in rendered.lines() {
            assert!(
                line.chars().count() <= 44,
                "clip -h line exceeds 44 cols ({} chars): {line:?}",
                line.chars().count()
            );
        }
        assert!(
            rendered.lines().count() <= 75,
            "clip -h wrapped too tall ({} lines):\n{rendered}",
            rendered.lines().count()
        );
    }

    #[test]
    fn runclip_ssh_and_sshclip_local_overrides_win_while_explicit_both_conflicts() {
        // runclip --ssh -> remote wins cleanly
        let argv = rewrite_multicall_args(vec![
            "/usr/local/bin/runclip".to_owned(),
            "--ssh".to_owned(),
            "-t".to_owned(),
            "sudo id".to_owned(),
        ]);
        let cli = Cli::try_parse_from(argv).expect("runclip --ssh should succeed");
        match cli.command {
            Some(Commands::Clip(clip)) => {
                assert!(clip.ssh);
                assert!(!clip.local);
                assert!(clip.tty);
                assert_eq!(clip.script.as_deref(), Some("sudo id"));
            }
            other => panic!("expected Clip command, got {other:?}"),
        }

        // sshclip --local -> local wins cleanly
        let argv = rewrite_multicall_args(vec![
            "/usr/local/bin/sshclip".to_owned(),
            "--local".to_owned(),
            "--no-redact".to_owned(),
            "echo local".to_owned(),
        ]);
        let cli = Cli::try_parse_from(argv).expect("sshclip --local should succeed");
        match cli.command {
            Some(Commands::Clip(clip)) => {
                assert!(clip.local);
                assert!(!clip.ssh);
                assert!(clip.no_redact);
                assert_eq!(clip.script.as_deref(), Some("echo local"));
            }
            other => panic!("expected Clip command, got {other:?}"),
        }

        // Explicit --local + --ssh remains a clear clap conflict error in all entrypoints
        assert!(Cli::try_parse_from(["skiff", "clip", "--local", "--ssh", "echo hi"]).is_err());
        let runclip_conflict = rewrite_multicall_args(vec![
            "runclip".to_owned(),
            "--local".to_owned(),
            "--ssh".to_owned(),
            "echo hi".to_owned(),
        ]);
        assert!(Cli::try_parse_from(runclip_conflict).is_err());
        let sshclip_conflict = rewrite_multicall_args(vec![
            "sshclip".to_owned(),
            "--local".to_owned(),
            "--ssh".to_owned(),
            "echo hi".to_owned(),
        ]);
        assert!(Cli::try_parse_from(sshclip_conflict).is_err());
    }

    #[test]
    fn sshclip_multicall_keeps_inline_script_unambiguous() {
        let argv = rewrite_multicall_args(vec![
            "/usr/local/bin/sshclip".to_owned(),
            "echo hi".to_owned(),
        ]);
        let cli = Cli::parse_from(argv);
        match cli.command {
            Some(Commands::Clip(clip)) => {
                assert!(clip.ssh);
                assert_eq!(clip.target, None);
                assert_eq!(clip.script.as_deref(), Some("echo hi"));
            }
            other => panic!("expected Clip command, got {other:?}"),
        }
    }

    #[test]
    fn skiff_clip_ssh_accepts_explicit_target_and_inline_script() {
        let cli = Cli::parse_from([
            "skiff",
            "clip",
            "--ssh",
            "--target",
            "workstation",
            "hostname",
        ]);
        match cli.command {
            Some(Commands::Clip(clip)) => {
                assert!(clip.ssh);
                assert_eq!(clip.target.as_deref(), Some("workstation"));
                assert_eq!(clip.script.as_deref(), Some("hostname"));
            }
            other => panic!("expected Clip command, got {other:?}"),
        }
    }

    #[test]
    fn skiff_exec_parses_default_and_named_profile_unambiguously() {
        let default_cli = Cli::parse_from(["skiff", "exec", "--wake", "--", "uname", "-a"]);
        match default_cli.command {
            Some(Commands::Exec(exec)) => {
                assert_eq!(exec.profile, None);
                assert!(exec.wake);
                assert_eq!(exec.command, vec!["uname", "-a"]);
            }
            other => panic!("expected Exec command, got {other:?}"),
        }

        let named_cli = Cli::parse_from([
            "skiff",
            "exec",
            "-t",
            "workstation",
            "--",
            "agy-neon",
            "--status",
        ]);
        match named_cli.command {
            Some(Commands::Exec(exec)) => {
                assert_eq!(exec.profile.as_deref(), Some("workstation"));
                assert!(exec.tty);
                assert_eq!(exec.command, vec!["agy-neon", "--status"]);
            }
            other => panic!("expected Exec command, got {other:?}"),
        }

        let oauth_cli = Cli::parse_from([
            "skiff",
            "exec",
            "--clasp",
            "--allow-clasp-open",
            "--clasp-max-opens",
            "2",
            "-L",
            "53682",
            "-L",
            "[::1]:8080:[::1]:8080",
            "--wake-lock",
            "workstation",
            "--",
            "codex",
            "login",
        ]);
        match oauth_cli.command {
            Some(Commands::Exec(exec)) => {
                assert_eq!(exec.profile.as_deref(), Some("workstation"));
                assert!(exec.clasp);
                assert!(exec.allow_clasp_open);
                assert_eq!(exec.clasp_max_opens, Some(2));
                assert_eq!(exec.local_forward, vec!["53682", "[::1]:8080:[::1]:8080"]);
                assert!(exec.wake_lock);
                assert_eq!(exec.command, vec!["codex", "login"]);
            }
            other => panic!("expected Exec command, got {other:?}"),
        }

        // Verify `skiff clip` remains strictly isolated (no -L / no --allow-clasp-open)
        assert!(Cli::try_parse_from(["skiff", "clip", "-L", "53682", "echo hi"]).is_err());
        assert!(Cli::try_parse_from(["skiff", "clip", "--allow-clasp-open", "echo hi"]).is_err());
    }

    #[test]
    fn resolve_clasp_open_policy_fails_closed() {
        use super::resolve_clasp_open_policy;

        assert!(
            resolve_clasp_open_policy(false, true, None, false, 0, "--clasp").is_err(),
            "--allow-clasp-open without --clasp must fail"
        );
        assert!(
            resolve_clasp_open_policy(true, false, Some(2), false, 0, "--clasp").is_err(),
            "--clasp-max-opens without --allow-clasp-open must fail"
        );
        assert!(
            resolve_clasp_open_policy(true, true, Some(0), false, 0, "--clasp").is_err(),
            "--clasp-max-opens 0 must fail"
        );
        assert_eq!(
            resolve_clasp_open_policy(true, true, None, false, 0, "--clasp").unwrap(),
            (true, 3)
        );
        assert_eq!(
            resolve_clasp_open_policy(true, true, Some(5), false, 0, "--clasp").unwrap(),
            (true, 5)
        );
        assert_eq!(
            resolve_clasp_open_policy(true, false, None, false, 0, "--clasp").unwrap(),
            (false, 0)
        );
    }

    #[test]
    fn cmd_clip_skips_clipboard_detection_with_no_clipboard_and_explicit_source() {
        use super::cmd_clip_needs_clipboard;

        let cli = Cli::parse_from(["skiff", "clip", "--no-clipboard", "echo ok"]);
        let Some(Commands::Clip(args)) = cli.command else {
            panic!("expected Clip");
        };
        assert!(!cmd_clip_needs_clipboard(&args));

        let cli = Cli::parse_from(["skiff", "clip", "--no-clipboard", "--file", "run.sh"]);
        let Some(Commands::Clip(args)) = cli.command else {
            panic!("expected Clip");
        };
        assert!(!cmd_clip_needs_clipboard(&args));

        let cli = Cli::parse_from(["skiff", "clip", "--no-clipboard"]);
        let Some(Commands::Clip(args)) = cli.command else {
            panic!("expected Clip");
        };
        assert!(cmd_clip_needs_clipboard(&args));

        let cli = Cli::parse_from(["skiff", "clip", "echo ok"]);
        let Some(Commands::Clip(args)) = cli.command else {
            panic!("expected Clip");
        };
        assert!(cmd_clip_needs_clipboard(&args));
    }
}
