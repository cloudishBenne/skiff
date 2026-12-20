use clap::{Parser, Subcommand, ValueEnum};
use clasp::backend::{
    BackendKind, ClipboardBackend, append_to_backend, combine_append_payload, detect_backend,
    osc52_sequence,
};
use clasp::broker::{BrokerPolicy, serve_forever_with_opener, verify_private_file_metadata};
use clasp::client::{ClaspClient, append_get_denied_error};
use clasp::opener::{
    UrlOpener, detect_opener, open_url_human_label, open_url_scheme, validate_open_url,
};
use clasp::protocol::{
    ClaspError, DEFAULT_MAX_BYTES, DEFAULT_MAX_OPENS, TOKEN_LEN, clamp_max_bytes, decode_token_hex,
    encode_token_hex, generate_token,
};
use clasp::style::{Renderer, StyleContext};
use std::env;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

const SMART_COPY_BROKER_TIMEOUT: Duration = Duration::from_millis(1500);

#[derive(Parser, Debug)]
#[command(
    name = "clasp",
    version,
    about = "SSH Unix-socket clipboard bridge",
    long_about = "Explicit bounded Android/remote clipboard bridge over SSH Unix-socket forwarding. \
                  Set-only by default; every frame uses a 32-byte CSPRNG session token."
)]
struct Cli {
    /// Disable ANSI color output
    #[arg(long, global = true)]
    no_color: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliBackend {
    Auto,
    Termux,
    Wayland,
    X11,
}

impl From<CliBackend> for BackendKind {
    fn from(value: CliBackend) -> Self {
        match value {
            CliBackend::Auto => Self::Auto,
            CliBackend::Termux => Self::Termux,
            CliBackend::Wayland => Self::Wayland,
            CliBackend::X11 => Self::X11,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run local clipboard socket broker
    #[command(
        alias = "broker",
        long_about = "Run a local Unix-socket clipboard/URL broker (set-only by default). \
                      Enabling reads (`--allow-get`) or URL opens (`--allow-open`) requires a \
                      positive finite budget."
    )]
    Serve {
        /// Unix socket path
        #[arg(
            long,
            long_help = "Unix socket path (defaults to `$CLASP_SOCKET` or an owner-only runtime directory)."
        )]
        socket: Option<PathBuf>,
        /// Session token file (mode 0600)
        #[arg(
            long,
            long_help = "File (mode 0600) to atomically create or read the 64-char hex session token."
        )]
        token_file: Option<PathBuf>,
        /// Allow bounded remote `clasp get` reads
        #[arg(
            long,
            long_help = "Explicitly allow bounded remote `clasp get` clipboard reads (disabled by default)."
        )]
        allow_get: bool,
        /// Finite max remote `clasp get` count
        #[arg(
            long,
            long_help = "Finite maximum number of remote `clasp get` operations (defaults to 1 when `--allow-get` is set)."
        )]
        max_gets: Option<u32>,
        /// Allow bounded remote `clasp open` URLs
        #[arg(
            long,
            long_help = "Explicitly allow bounded remote `clasp open` URL dispatches (disabled by default)."
        )]
        allow_open: bool,
        /// Finite max remote `clasp open` count
        #[arg(
            long,
            long_help = "Finite maximum number of remote `clasp open` operations (defaults to 3 when `--allow-open` is set; requires `--allow-open`)."
        )]
        max_opens: Option<u32>,
        /// Max payload size in bytes (<= 4 MiB)
        #[arg(
            long,
            default_value_t = DEFAULT_MAX_BYTES,
            long_help = "Maximum payload size in bytes (clamped to 4 MiB hard ceiling)."
        )]
        max_bytes: usize,
        /// Clipboard backend selection
        #[arg(long, value_enum, default_value_t = CliBackend::Auto)]
        backend: CliBackend,
    },
    /// Read clipboard bytes from broker
    #[command(
        long_about = "Read clipboard bytes from the Clasp broker and write raw data to stdout."
    )]
    Get {
        /// Unix socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Session token file
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Max payload size in bytes
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        max_bytes: usize,
    },
    /// Write stdin bytes to broker
    #[command(
        long_about = "Read raw bytes from stdin and write them to the Clasp broker (or via OSC 52)."
    )]
    Set {
        /// Unix socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Session token file
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Emit OSC 52 to stdout instead of broker
        #[arg(
            long,
            long_help = "Emit an OSC 52 escape sequence directly to stdout instead of contacting a broker."
        )]
        osc52: bool,
        /// Max payload size in bytes
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        max_bytes: usize,
        /// Allow writing 0-byte empty stdin
        #[arg(
            long,
            long_help = "Explicitly allow writing 0-byte empty stdin (otherwise empty stdin fails fail-closed)."
        )]
        allow_empty: bool,
    },
    /// Smart copy (broker -> local fallback)
    #[command(
        long_about = "Smart copy dispatcher for Zellij (`copy_command \"clasp copy\"`): \
                      sends stdin to an active Clasp broker if reachable, otherwise falls back to local clipboard."
    )]
    Copy {
        /// Unix socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Session token file
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Max payload size in bytes
        #[arg(
            long,
            default_value_t = DEFAULT_MAX_BYTES,
            long_help = "Maximum payload size in bytes (clamped to 4 MiB hard ceiling)."
        )]
        max_bytes: usize,
        /// Allow copying 0-byte empty stdin
        #[arg(
            long,
            long_help = "Explicitly allow copying 0-byte empty stdin (otherwise empty stdin fails fail-closed)."
        )]
        allow_empty: bool,
        /// Append stdin to clipboard (blank-line sep)
        #[arg(
            long,
            long_help = "Append stdin to existing clipboard content separated by a blank line (`\\n\\n`). \
                         Fails closed if an active broker denies `get` reads."
        )]
        append: bool,
        /// Disable local OS clipboard fallback
        #[arg(
            long,
            long_help = "Do not fall back to the local OS clipboard when no Clasp broker is active."
        )]
        no_local_fallback: bool,
        /// Emit OSC 52 if broker & local fail
        #[arg(
            long,
            long_help = "Emit an OSC 52 escape sequence to stdout if neither Clasp nor a local clipboard works."
        )]
        osc52_fallback: bool,
        /// Local fallback clipboard backend
        #[arg(long, value_enum, default_value_t = CliBackend::Auto)]
        backend: CliBackend,
    },
    /// Open URL on client via broker
    #[command(
        long_about = "Validate and dispatch an https:// or loopback http://<host>:<port> URL \
                      to the local client's browser through the Clasp broker."
    )]
    Open {
        /// URL to open (https/loopback http)
        url: String,
        /// Unix socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Session token file
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Emit JSON on stdout (zero ANSI)
        #[arg(long)]
        json: bool,
    },
    /// Check broker reachability & auth
    #[command(long_about = "Verify Clasp broker reachability and session-token authentication.")]
    Ping {
        /// Unix socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Session token file
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
}

fn candidate_runtime_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    // Prefer $HOME/.cache/skiff first because `skiff connect --clasp` writes its canonical
    // remote locators there so pre-existing Zellij sessions discover them even when XDG_RUNTIME_DIR differs.
    if let Some(home) = env::var_os("HOME")
        && !home.is_empty()
    {
        dirs.push(PathBuf::from(home).join(".cache/skiff"));
    }
    if let Ok(runtime) = env::var("XDG_RUNTIME_DIR")
        && !runtime.trim().is_empty()
    {
        let xdg_dir = PathBuf::from(runtime).join("skiff");
        if !dirs.iter().any(|d| d == &xdg_dir) {
            dirs.push(xdg_dir);
        }
    }
    dirs
}

fn default_server_runtime_dir() -> Result<PathBuf, ClaspError> {
    if let Ok(runtime) = env::var("XDG_RUNTIME_DIR")
        && !runtime.trim().is_empty()
    {
        return Ok(PathBuf::from(runtime).join("skiff"));
    }
    if let Some(home) = env::var_os("HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home).join(".cache/skiff"));
    }
    Err(ClaspError::InvalidConfig(
        "cannot determine owner-only runtime directory (set XDG_RUNTIME_DIR or pass --socket)"
            .to_owned(),
    ))
}

fn resolve_server_socket(explicit: Option<PathBuf>) -> Result<PathBuf, ClaspError> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    if let Ok(env_path) = env::var("CLASP_SOCKET")
        && !env_path.trim().is_empty()
    {
        return Ok(PathBuf::from(env_path));
    }
    Ok(default_server_runtime_dir()?.join("clasp-current.sock"))
}

fn resolve_client_socket(explicit: Option<PathBuf>) -> Result<PathBuf, ClaspError> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    if let Ok(env_path) = env::var("CLASP_SOCKET")
        && !env_path.trim().is_empty()
    {
        return Ok(PathBuf::from(env_path));
    }
    let dirs = candidate_runtime_dirs();
    for dir in &dirs {
        let candidate = dir.join("clasp-current.sock");
        if candidate.exists() {
            return Ok(candidate);
        }
    }
    dirs.into_iter()
        .next()
        .map(|d| d.join("clasp-current.sock"))
        .ok_or_else(|| {
            ClaspError::InvalidConfig(
                "cannot determine owner-only runtime directory (set CLASP_SOCKET or pass --socket)"
                    .to_owned(),
            )
        })
}

fn read_verified_token_file(path: &Path) -> Result<[u8; TOKEN_LEN], ClaspError> {
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    verify_private_file_metadata(path, &meta)?;
    let mut content = String::new();
    file.take(256).read_to_string(&mut content)?;
    decode_token_hex(&content)
}

fn read_token_for_client(token_file: Option<&Path>) -> Result<[u8; TOKEN_LEN], ClaspError> {
    if let Some(path) = token_file {
        return read_verified_token_file(path);
    }
    if let Ok(env_file) = env::var("CLASP_TOKEN_FILE")
        && !env_file.trim().is_empty()
    {
        return read_verified_token_file(Path::new(&env_file));
    }
    if let Ok(env_token) = env::var("CLASP_TOKEN")
        && !env_token.trim().is_empty()
    {
        return decode_token_hex(&env_token);
    }
    for dir in candidate_runtime_dirs() {
        let fallback = dir.join("clasp-current.tok");
        if fallback.exists() {
            return read_verified_token_file(&fallback);
        }
    }
    Err(ClaspError::InvalidConfig(
        "missing session token (set CLASP_TOKEN_FILE, CLASP_TOKEN, or pass --token-file)"
            .to_owned(),
    ))
}

fn load_or_create_server_token(token_file: Option<&Path>) -> Result<[u8; TOKEN_LEN], ClaspError> {
    if let Some(path) = token_file {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            let mut builder = DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(parent)?;
        }
        // Atomic create_new(0o600): never follows symlinks, never exposes world-readable window.
        let token = generate_token()?;
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(mut file) => {
                file.write_all(format!("{}\n", encode_token_hex(&token)).as_bytes())?;
                file.flush()?;
                return Ok(token);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                return read_verified_token_file(path);
            }
            Err(err) => return Err(ClaspError::Io(err)),
        }
    }
    if let Ok(env_file) = env::var("CLASP_TOKEN_FILE")
        && !env_file.trim().is_empty()
    {
        return read_verified_token_file(Path::new(&env_file));
    }
    if let Ok(env_token) = env::var("CLASP_TOKEN")
        && !env_token.trim().is_empty()
    {
        return decode_token_hex(&env_token);
    }
    generate_token()
}

fn read_bounded_reader<R: io::Read>(
    reader: R,
    max_bytes: usize,
    allow_empty: bool,
) -> Result<Vec<u8>, ClaspError> {
    let limit = clamp_max_bytes(max_bytes);
    let mut buf = Vec::new();
    let cap = u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX);
    reader.take(cap).read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(ClaspError::PayloadTooLarge {
            size: buf.len(),
            limit,
        });
    }
    if buf.is_empty() && !allow_empty {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty stdin (0 bytes); pass --allow-empty to write an empty clipboard",
        )
        .into());
    }
    Ok(buf)
}

fn read_bounded_stdin(max_bytes: usize, allow_empty: bool) -> Result<Vec<u8>, ClaspError> {
    read_bounded_reader(io::stdin(), max_bytes, allow_empty)
}

struct CopyOptions<'a> {
    socket: Option<PathBuf>,
    token_file: Option<&'a Path>,
    max_bytes: usize,
    append: bool,
    no_local_fallback: bool,
    osc52_fallback: bool,
    backend_kind: BackendKind,
}

fn copy_smart(data: &[u8], opts: CopyOptions<'_>) -> Result<(), ClaspError> {
    copy_smart_with_local(data, opts, detect_backend)
}

fn copy_smart_with_local<F>(
    data: &[u8],
    opts: CopyOptions<'_>,
    detect_local: F,
) -> Result<(), ClaspError>
where
    F: FnOnce(BackendKind) -> Result<Box<dyn ClipboardBackend>, ClaspError>,
{
    let limit = clamp_max_bytes(opts.max_bytes);
    if data.len() > limit {
        return Err(ClaspError::PayloadTooLarge {
            size: data.len(),
            limit,
        });
    }

    // 1. Try active Clasp broker first (short timeout so stale sockets never stall Zellij).
    if let (Ok(sock), Ok(tok)) = (
        resolve_client_socket(opts.socket),
        read_token_for_client(opts.token_file),
    ) {
        let client = ClaspClient::new(sock, tok, limit).with_timeout(SMART_COPY_BROKER_TIMEOUT);
        if opts.append {
            match client.get() {
                Ok(existing) => {
                    // Broker is live and authorized `get`; fail closed from here on.
                    let combined = combine_append_payload(&existing, data, limit)?;
                    return client.set(&combined);
                }
                Err(ClaspError::Denied(_)) => return Err(append_get_denied_error()),
                Err(
                    err @ (ClaspError::PayloadTooLarge { .. }
                    | ClaspError::Unauthorized
                    | ClaspError::ClipboardUnavailable(_)
                    | ClaspError::Protocol(_)),
                ) => return Err(err),
                Err(
                    ClaspError::Io(_)
                    | ClaspError::InvalidConfig(_)
                    | ClaspError::InvalidUrl(_)
                    | ClaspError::OpenerFailed(_),
                ) => {}
            }
        } else {
            match client.set(data) {
                Ok(()) => return Ok(()),
                Err(err @ ClaspError::PayloadTooLarge { .. }) => return Err(err),
                Err(_) => {}
            }
        }
    }

    // 2. Fall back to native Wayland/X11 or the permitted Termux clipboard helper.
    if !opts.no_local_fallback
        && let Ok(local) = detect_local(opts.backend_kind)
    {
        if opts.append {
            return append_to_backend(local.as_ref(), data, limit);
        }
        if local.set(data).is_ok() {
            return Ok(());
        }
    }

    // 3. Optional OSC 52 fallback (write-only; disallowed in --append mode so we never overwrite).
    if opts.osc52_fallback {
        if opts.append {
            return Err(ClaspError::ClipboardUnavailable(
                "clasp copy --append cannot use --osc52-fallback because OSC 52 is write-only \
                 (no active Clasp broker and no local clipboard backend available)"
                    .to_owned(),
            ));
        }
        let seq = osc52_sequence(data, limit)?;
        let mut stdout = io::stdout().lock();
        stdout.write_all(seq.as_bytes())?;
        stdout.flush()?;
        return Ok(());
    }

    Err(ClaspError::ClipboardUnavailable(
        "no active Clasp broker and no local clipboard backend available".to_owned(),
    ))
}

fn json_escape_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_open_success_json(url: &str) -> String {
    let scheme = open_url_scheme(url).unwrap_or("unknown");
    format!("{{\"ok\":true,\"scheme\":{}}}", json_escape_str(scheme))
}

fn format_open_success_human(url: &str) -> String {
    format!("opened {}", open_url_human_label(url))
}

#[allow(clippy::too_many_lines)]
fn run(cli: Cli, renderer: &Renderer) -> Result<(), ClaspError> {
    match cli.command {
        Commands::Serve {
            socket,
            token_file,
            allow_get,
            max_gets,
            allow_open,
            max_opens,
            max_bytes,
            backend,
        } => {
            if max_opens.is_some() && !allow_open {
                return Err(ClaspError::InvalidConfig(
                    "--max-opens requires --allow-open".to_owned(),
                ));
            }
            let opens_budget = if allow_open {
                let n = max_opens.unwrap_or(DEFAULT_MAX_OPENS);
                if n == 0 {
                    return Err(ClaspError::InvalidConfig(
                        "--max-opens must be >= 1 when --allow-open is set".to_owned(),
                    ));
                }
                n
            } else {
                0
            };
            let socket_path = resolve_server_socket(socket)?;
            let token = load_or_create_server_token(token_file.as_deref())?;
            let clip_backend: Arc<dyn clasp::backend::ClipboardBackend> =
                Arc::from(detect_backend(backend.into())?);
            let url_opener: Option<Arc<dyn UrlOpener>> = if allow_open {
                Some(Arc::from(detect_opener()?))
            } else {
                None
            };
            let mut policy = BrokerPolicy::set_only(token);
            policy.allow_get = allow_get;
            policy.max_gets = if allow_get {
                Some(max_gets.unwrap_or(1))
            } else {
                None
            };
            policy.allow_open = allow_open;
            policy.max_opens = opens_budget;
            policy.max_bytes = clamp_max_bytes(max_bytes);
            policy.validate()?;

            renderer.emit_stderr_block(&[
                renderer.header("clasp serve", clip_backend.name()),
                renderer.info_line(&format!("socket: {}", socket_path.display())),
                renderer.info_line(&format!(
                    "policy: allow_get={} ({:?}) · allow_open={} ({}) · max_bytes={}",
                    policy.allow_get,
                    policy.max_gets,
                    policy.allow_open,
                    policy.max_opens,
                    policy.max_bytes
                )),
            ]);
            serve_forever_with_opener(&socket_path, policy, &clip_backend, url_opener)
        }
        Commands::Get {
            socket,
            token_file,
            max_bytes,
        } => {
            let socket_path = resolve_client_socket(socket)?;
            let token = read_token_for_client(token_file.as_deref())?;
            let client = ClaspClient::new(socket_path, token, max_bytes);
            let data = client.get()?;
            let mut stdout = io::stdout().lock();
            stdout.write_all(&data)?;
            stdout.flush()?;
            Ok(())
        }
        Commands::Set {
            socket,
            token_file,
            osc52,
            max_bytes,
            allow_empty,
        } => {
            let data = read_bounded_stdin(max_bytes, allow_empty)?;
            if osc52 {
                let seq = osc52_sequence(&data, max_bytes)?;
                let mut stdout = io::stdout().lock();
                stdout.write_all(seq.as_bytes())?;
                stdout.flush()?;
                return Ok(());
            }
            let socket_path = resolve_client_socket(socket)?;
            let token = read_token_for_client(token_file.as_deref())?;
            let client = ClaspClient::new(socket_path, token, max_bytes);
            client.set(&data)
        }
        Commands::Copy {
            socket,
            token_file,
            max_bytes,
            allow_empty,
            append,
            no_local_fallback,
            osc52_fallback,
            backend,
        } => {
            let data = read_bounded_stdin(max_bytes, allow_empty)?;
            copy_smart(
                &data,
                CopyOptions {
                    socket,
                    token_file: token_file.as_deref(),
                    max_bytes,
                    append,
                    no_local_fallback,
                    osc52_fallback,
                    backend_kind: backend.into(),
                },
            )
        }
        Commands::Open {
            url,
            socket,
            token_file,
            json,
        } => {
            validate_open_url(&url)?;
            let socket_path = resolve_client_socket(socket)?;
            let token = read_token_for_client(token_file.as_deref())?;
            let client = ClaspClient::new(socket_path, token, DEFAULT_MAX_BYTES);
            client.open(&url)?;
            if json {
                println!("{}", format_open_success_json(&url));
            } else {
                renderer.emit_stderr_line(&renderer.ok_line(&format_open_success_human(&url)));
            }
            Ok(())
        }
        Commands::Ping { socket, token_file } => {
            let socket_path = resolve_client_socket(socket)?;
            let token = read_token_for_client(token_file.as_deref())?;
            let client = ClaspClient::new(socket_path, token, DEFAULT_MAX_BYTES);
            client.ping()?;
            renderer.emit_stderr_line(&renderer.ok_line("clasp broker ok"));
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    if let Some(code) = clasp::backend::run_native_owner_if_requested() {
        return code;
    }
    let style_ctx = StyleContext::detect();
    let argv: Vec<String> = env::args().collect();
    let cli = match style_ctx.parse_cli::<Cli>(&argv) {
        Ok(cli) => cli,
        Err(code) => {
            let byte = u8::try_from(code.clamp(0, 255)).unwrap_or(2);
            return ExitCode::from(byte);
        }
    };
    let json_mode = matches!(cli.command, Commands::Open { json: true, .. });
    let renderer = style_ctx.renderer_stderr(cli.no_color);
    match run(cli, &renderer) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if json_mode {
                println!(
                    "{{\"ok\":false,\"code\":{},\"error\":{}}}",
                    json_escape_str(err.error_code()),
                    json_escape_str(&err.to_string())
                );
            } else {
                renderer.emit_stderr_line(&renderer.err_line(&format!("clasp: {err}")));
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Cli, CopyOptions, copy_smart, copy_smart_with_local, read_bounded_reader};
    use clap::CommandFactory;
    use clasp::backend::{BackendKind, ClipboardBackend, MemoryClipboard};
    use clasp::broker::{BrokerPolicy, start_background};
    use clasp::protocol::{ClaspError, DEFAULT_MAX_BYTES, encode_token_hex, generate_token};
    use clasp::style::{Palette, render_clap_error, style_clap_command};
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use tempfile::tempdir;

    #[test]
    fn cli_definition_and_compact_about_strings_are_valid() {
        let cmd = Cli::command();
        cmd.clone().debug_assert();
        for sub in cmd.get_subcommands() {
            if let Some(about) = sub.get_about() {
                let text = about.to_string();
                assert!(
                    text.chars().count() <= 50,
                    "clasp subcommand {:?} short about too wide for 47-col Termux: {text:?}",
                    sub.get_name()
                );
            }
        }
        let plain_err = style_clap_command(Cli::command(), &Palette::default(), false)
            .try_get_matches_from(["clasp", "-h"])
            .unwrap_err();
        assert!(!render_clap_error(&plain_err, false).contains('\x1b'));
        let color_err = style_clap_command(Cli::command(), &Palette::default(), true)
            .try_get_matches_from(["clasp", "-h"])
            .unwrap_err();
        assert!(render_clap_error(&color_err, true).contains("38;2;115;154;255"));

        // Verify wrap_help wraps every line within 47 columns for Termux.
        for argv in [
            vec!["clasp", "-h"],
            vec!["clasp", "--help"],
            vec!["clasp", "serve", "-h"],
            vec!["clasp", "set", "-h"],
            vec!["clasp", "copy", "-h"],
            vec!["clasp", "copy", "--help"],
            vec!["clasp", "open", "-h"],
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
    fn empty_stdin_is_rejected_unless_allow_empty_is_set() {
        let err = read_bounded_reader(&b""[..], DEFAULT_MAX_BYTES, false)
            .expect_err("0-byte stdin must fail by default");
        assert!(
            err.to_string().contains("--allow-empty"),
            "error should hint --allow-empty: {err}"
        );
        let ok = read_bounded_reader(&b""[..], DEFAULT_MAX_BYTES, true)
            .expect("0-byte stdin must succeed with --allow-empty");
        assert_eq!(ok, b"");
        let data = read_bounded_reader(&b"ok"[..], DEFAULT_MAX_BYTES, false)
            .expect("non-empty stdin must succeed");
        assert_eq!(data, b"ok");
    }

    #[test]
    fn copy_smart_prefers_active_clasp_broker() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("clasp-current.sock");
        let tok_path = dir.path().join("clasp-current.tok");
        let tok = generate_token().expect("token");
        fs::write(&tok_path, format!("{}\n", encode_token_hex(&tok))).unwrap();
        fs::set_permissions(&tok_path, Permissions::from_mode(0o600)).unwrap();

        let clip = Arc::new(MemoryClipboard::default());
        let handle = start_background(
            sock.clone(),
            BrokerPolicy::set_only(tok),
            Arc::clone(&clip) as Arc<dyn ClipboardBackend>,
        )
        .expect("start broker");

        copy_smart(
            b"hello-from-zellij",
            CopyOptions {
                socket: Some(sock),
                token_file: Some(&tok_path),
                max_bytes: DEFAULT_MAX_BYTES,
                append: false,
                no_local_fallback: true,
                osc52_fallback: false,
                backend_kind: BackendKind::Auto,
            },
        )
        .expect("smart copy via broker");
        assert_eq!(clip.snapshot(), b"hello-from-zellij");
        handle.shutdown();
    }

    #[test]
    fn copy_smart_fails_cleanly_when_broker_dead_and_fallbacks_disabled() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let missing_sock = dir.path().join("stale.sock");
        let tok_path = dir.path().join("stale.tok");
        let tok = generate_token().expect("token");
        fs::write(&tok_path, format!("{}\n", encode_token_hex(&tok))).unwrap();
        fs::set_permissions(&tok_path, Permissions::from_mode(0o600)).unwrap();

        let err = copy_smart(
            b"payload",
            CopyOptions {
                socket: Some(missing_sock),
                token_file: Some(&tok_path),
                max_bytes: DEFAULT_MAX_BYTES,
                append: false,
                no_local_fallback: true,
                osc52_fallback: false,
                backend_kind: BackendKind::Auto,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("no active Clasp broker"));
    }

    struct SharedClipboard(Arc<MemoryClipboard>);

    impl ClipboardBackend for SharedClipboard {
        fn name(&self) -> &'static str {
            "shared-memory"
        }

        fn get(&self, max_bytes: usize) -> Result<Vec<u8>, ClaspError> {
            self.0.get(max_bytes)
        }

        fn set(&self, data: &[u8]) -> Result<(), ClaspError> {
            self.0.set(data)
        }
    }

    struct FailingReadClipboard(Arc<MemoryClipboard>);

    impl ClipboardBackend for FailingReadClipboard {
        fn name(&self) -> &'static str {
            "failing-read"
        }

        fn get(&self, _max_bytes: usize) -> Result<Vec<u8>, ClaspError> {
            Err(ClaspError::ClipboardUnavailable(
                "simulated read failure".to_owned(),
            ))
        }

        fn set(&self, data: &[u8]) -> Result<(), ClaspError> {
            self.0.set(data)
        }
    }

    #[test]
    fn copy_smart_append_succeeds_via_broker_and_fails_closed_when_budget_exhausted() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("clasp-current.sock");
        let tok_path = dir.path().join("clasp-current.tok");
        let tok = generate_token().expect("token");
        fs::write(&tok_path, format!("{}\n", encode_token_hex(&tok))).unwrap();
        fs::set_permissions(&tok_path, Permissions::from_mode(0o600)).unwrap();

        let clip = Arc::new(MemoryClipboard::default());
        let mut policy = BrokerPolicy::set_only(tok);
        policy.allow_get = true;
        policy.max_gets = Some(3);
        let handle = start_background(
            sock.clone(),
            policy,
            Arc::clone(&clip) as Arc<dyn ClipboardBackend>,
        )
        .expect("start broker");

        let local = Arc::new(MemoryClipboard::with_bytes(b"local-untouched"));

        // 1. Empty existing clipboard: writes without stray `\n\n`.
        copy_smart_with_local(
            b"first",
            CopyOptions {
                socket: Some(sock.clone()),
                token_file: Some(&tok_path),
                max_bytes: DEFAULT_MAX_BYTES,
                append: true,
                no_local_fallback: false,
                osc52_fallback: false,
                backend_kind: BackendKind::Auto,
            },
            |_| Ok(Box::new(SharedClipboard(Arc::clone(&local)))),
        )
        .expect("append to empty broker clipboard");
        assert_eq!(clip.snapshot(), b"first");
        assert_eq!(local.snapshot(), b"local-untouched");

        // 2. Non-empty existing clipboard: separates with `\n\n`.
        copy_smart_with_local(
            b"second\n",
            CopyOptions {
                socket: Some(sock.clone()),
                token_file: Some(&tok_path),
                max_bytes: DEFAULT_MAX_BYTES,
                append: true,
                no_local_fallback: false,
                osc52_fallback: false,
                backend_kind: BackendKind::Auto,
            },
            |_| Ok(Box::new(SharedClipboard(Arc::clone(&local)))),
        )
        .expect("append to non-empty broker clipboard");
        assert_eq!(clip.snapshot(), b"first\n\nsecond\n");

        // 3. Existing ends with single `\n`: produces single blank line `\n\n`, not `\n\n\n`.
        copy_smart_with_local(
            b"third",
            CopyOptions {
                socket: Some(sock.clone()),
                token_file: Some(&tok_path),
                max_bytes: DEFAULT_MAX_BYTES,
                append: true,
                no_local_fallback: false,
                osc52_fallback: false,
                backend_kind: BackendKind::Auto,
            },
            |_| Ok(Box::new(SharedClipboard(Arc::clone(&local)))),
        )
        .expect("append after trailing newline");
        assert_eq!(clip.snapshot(), b"first\n\nsecond\n\nthird");

        // 4. Budget exhausted: fails closed, never overwrites broker or falls back to local.
        let err = copy_smart_with_local(
            b"fourth",
            CopyOptions {
                socket: Some(sock),
                token_file: Some(&tok_path),
                max_bytes: DEFAULT_MAX_BYTES,
                append: true,
                no_local_fallback: false,
                osc52_fallback: true,
                backend_kind: BackendKind::Auto,
            },
            |_| Ok(Box::new(SharedClipboard(Arc::clone(&local)))),
        )
        .unwrap_err();
        assert!(matches!(err, ClaspError::Denied(_)));
        assert!(err.to_string().contains("--allow-get"));
        assert_eq!(clip.snapshot(), b"first\n\nsecond\n\nthird");
        assert_eq!(local.snapshot(), b"local-untouched");

        handle.shutdown();
    }

    #[test]
    fn copy_smart_append_fails_closed_on_set_only_broker_without_local_fallback() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("clasp-current.sock");
        let tok_path = dir.path().join("clasp-current.tok");
        let tok = generate_token().expect("token");
        fs::write(&tok_path, format!("{}\n", encode_token_hex(&tok))).unwrap();
        fs::set_permissions(&tok_path, Permissions::from_mode(0o600)).unwrap();

        let broker_clip = Arc::new(MemoryClipboard::with_bytes(b"existing-broker"));
        let handle = start_background(
            sock.clone(),
            BrokerPolicy::set_only(tok),
            Arc::clone(&broker_clip) as Arc<dyn ClipboardBackend>,
        )
        .expect("start set-only broker");

        let local_clip = Arc::new(MemoryClipboard::with_bytes(b"existing-local"));
        let err = copy_smart_with_local(
            b"incoming",
            CopyOptions {
                socket: Some(sock),
                token_file: Some(&tok_path),
                max_bytes: DEFAULT_MAX_BYTES,
                append: true,
                no_local_fallback: false,
                osc52_fallback: true,
                backend_kind: BackendKind::Auto,
            },
            |_| Ok(Box::new(SharedClipboard(Arc::clone(&local_clip)))),
        )
        .unwrap_err();
        assert!(matches!(err, ClaspError::Denied(_)));
        assert!(err.to_string().contains("refusing to overwrite"));
        assert_eq!(broker_clip.snapshot(), b"existing-broker");
        assert_eq!(local_clip.snapshot(), b"existing-local");

        handle.shutdown();
    }

    #[test]
    fn copy_smart_append_uses_local_backend_when_no_broker_and_fails_closed_on_read_error() {
        let dir = tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let missing_sock = dir.path().join("missing.sock");
        let tok_path = dir.path().join("missing.tok");
        let tok = generate_token().expect("token");
        fs::write(&tok_path, format!("{}\n", encode_token_hex(&tok))).unwrap();
        fs::set_permissions(&tok_path, Permissions::from_mode(0o600)).unwrap();

        let local_clip = Arc::new(MemoryClipboard::default());

        // Empty local clipboard -> no leading `\n\n`.
        copy_smart_with_local(
            b"local-one",
            CopyOptions {
                socket: Some(missing_sock.clone()),
                token_file: Some(&tok_path),
                max_bytes: DEFAULT_MAX_BYTES,
                append: true,
                no_local_fallback: false,
                osc52_fallback: false,
                backend_kind: BackendKind::Auto,
            },
            |_| Ok(Box::new(SharedClipboard(Arc::clone(&local_clip)))),
        )
        .expect("local append to empty");
        assert_eq!(local_clip.snapshot(), b"local-one");

        // Non-empty local clipboard -> separated by `\n\n`.
        copy_smart_with_local(
            b"local-two",
            CopyOptions {
                socket: Some(missing_sock.clone()),
                token_file: Some(&tok_path),
                max_bytes: DEFAULT_MAX_BYTES,
                append: true,
                no_local_fallback: false,
                osc52_fallback: false,
                backend_kind: BackendKind::Auto,
            },
            |_| Ok(Box::new(SharedClipboard(Arc::clone(&local_clip)))),
        )
        .expect("local append to non-empty");
        assert_eq!(local_clip.snapshot(), b"local-one\n\nlocal-two");

        // Read failure on local backend must fail closed and never overwrite or emit OSC 52.
        let read_err = copy_smart_with_local(
            b"local-three",
            CopyOptions {
                socket: Some(missing_sock.clone()),
                token_file: Some(&tok_path),
                max_bytes: DEFAULT_MAX_BYTES,
                append: true,
                no_local_fallback: false,
                osc52_fallback: true,
                backend_kind: BackendKind::Auto,
            },
            |_| Ok(Box::new(FailingReadClipboard(Arc::clone(&local_clip)))),
        )
        .unwrap_err();
        assert!(matches!(read_err, ClaspError::ClipboardUnavailable(_)));
        assert_eq!(local_clip.snapshot(), b"local-one\n\nlocal-two");

        // No broker and no local backend with --osc52-fallback must fail closed.
        let osc_err = copy_smart_with_local(
            b"local-four",
            CopyOptions {
                socket: Some(missing_sock),
                token_file: Some(&tok_path),
                max_bytes: DEFAULT_MAX_BYTES,
                append: true,
                no_local_fallback: true,
                osc52_fallback: true,
                backend_kind: BackendKind::Auto,
            },
            |_| {
                Err(ClaspError::ClipboardUnavailable(
                    "no local backend".to_owned(),
                ))
            },
        )
        .unwrap_err();
        assert!(matches!(osc_err, ClaspError::ClipboardUnavailable(_)));
        assert!(osc_err.to_string().contains("OSC 52 is write-only"));
    }

    #[test]
    fn serve_rejects_max_opens_without_allow_open_and_accepts_broker_alias() {
        use super::{Commands, run};
        use clap::Parser;
        use clasp::protocol::ClaspError;
        use clasp::style::Renderer;

        let renderer = Renderer::with_caps(Palette::default(), false, true, true);
        let bad = Cli::parse_from(["clasp", "serve", "--max-opens", "2"]);
        assert!(matches!(
            run(bad, &renderer),
            Err(ClaspError::InvalidConfig(_))
        ));

        let bad_zero = Cli::parse_from(["clasp", "broker", "--allow-open", "--max-opens", "0"]);
        assert!(matches!(
            run(bad_zero, &renderer),
            Err(ClaspError::InvalidConfig(_))
        ));

        let parsed_open = Cli::parse_from([
            "clasp",
            "open",
            "--json",
            "https://auth.example.com/oauth?code=secret",
        ]);
        assert!(matches!(
            parsed_open.command,
            Commands::Open { json: true, .. }
        ));
    }

    #[test]
    fn open_cli_and_json_outputs_never_echo_url_tokens_in_subdomain_path_query_or_fragment() {
        use super::{format_open_success_human, format_open_success_json};

        let magic =
            "https://tenant-tok.example.com/verify/MAGIC_PATH_SECRET?code=Q_SECRET#FRAG_SECRET";
        let human = format_open_success_human(magic);
        let json = format_open_success_json(magic);

        assert_eq!(human, "opened validated HTTPS URL");
        assert_eq!(json, "{\"ok\":true,\"scheme\":\"https\"}");
        assert!(!json.contains('\x1b'));
        assert!(!json.contains("\"url\""));
        for secret in [
            "tenant-tok",
            "example.com",
            "verify",
            "MAGIC_PATH_SECRET",
            "Q_SECRET",
            "FRAG_SECRET",
        ] {
            assert!(!human.contains(secret), "human output leaked {secret:?}");
            assert!(!json.contains(secret), "json output leaked {secret:?}");
        }

        let loopback = "http://127.0.0.1:53682/cb/LOOP_SECRET?code=999#f";
        assert_eq!(
            format_open_success_human(loopback),
            "opened validated loopback HTTP URL"
        );
        assert_eq!(
            format_open_success_json(loopback),
            "{\"ok\":true,\"scheme\":\"http\"}"
        );
    }
}
