use clap::{Parser, Subcommand, ValueEnum};
use clasp::backend::{BackendKind, detect_backend, osc52_sequence};
use clasp::broker::{BrokerPolicy, serve_forever, verify_private_file_metadata};
use clasp::client::ClaspClient;
use clasp::protocol::{
    ClaspError, DEFAULT_MAX_BYTES, TOKEN_LEN, clamp_max_bytes, decode_token_hex, encode_token_hex,
    generate_token,
};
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
    about = "Explicit bounded clipboard bridge over SSH Unix-socket forwarding"
)]
struct Cli {
    /// Disable ANSI color on stderr status output.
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
    /// Run a local Unix-socket clipboard broker (set-only by default).
    Serve {
        /// Unix socket path (defaults to `$CLASP_SOCKET` or an owner-only runtime directory).
        #[arg(long)]
        socket: Option<PathBuf>,
        /// File (mode 0600) to atomically create or read the 64-char hex session token.
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Explicitly allow bounded remote `clasp get` clipboard reads (disabled by default).
        #[arg(long)]
        allow_get: bool,
        /// Finite maximum number of remote `clasp get` operations (defaults to 1 when `--allow-get` is set).
        #[arg(long)]
        max_gets: Option<u32>,
        /// Maximum payload size in bytes (clamped to 4 MiB hard ceiling).
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        max_bytes: usize,
        /// Clipboard backend selection.
        #[arg(long, value_enum, default_value_t = CliBackend::Auto)]
        backend: CliBackend,
    },
    /// Read clipboard bytes from the Clasp broker and write raw data to stdout.
    Get {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        max_bytes: usize,
    },
    /// Read raw bytes from stdin and write them to the Clasp broker (or via OSC 52).
    Set {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Emit an OSC 52 escape sequence directly to stdout instead of contacting a broker.
        #[arg(long)]
        osc52: bool,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        max_bytes: usize,
    },
    /// Smart copy dispatcher for Zellij (`copy_command "clasp copy"`):
    /// sends stdin to an active Clasp broker if reachable, otherwise falls back to local clipboard.
    Copy {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Maximum payload size in bytes (clamped to 4 MiB hard ceiling).
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        max_bytes: usize,
        /// Do not fall back to the local OS clipboard when no Clasp broker is active.
        #[arg(long)]
        no_local_fallback: bool,
        /// Emit an OSC 52 escape sequence to stdout if neither Clasp nor a local clipboard works.
        #[arg(long)]
        osc52_fallback: bool,
        /// Local fallback clipboard backend selection.
        #[arg(long, value_enum, default_value_t = CliBackend::Auto)]
        backend: CliBackend,
    },
    /// Verify broker reachability and authentication.
    Ping {
        #[arg(long)]
        socket: Option<PathBuf>,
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

fn read_bounded_stdin(max_bytes: usize) -> Result<Vec<u8>, ClaspError> {
    let limit = clamp_max_bytes(max_bytes);
    let mut buf = Vec::new();
    let cap = u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX);
    io::stdin().take(cap).read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(ClaspError::PayloadTooLarge {
            size: buf.len(),
            limit,
        });
    }
    Ok(buf)
}

fn copy_smart(
    data: &[u8],
    socket: Option<PathBuf>,
    token_file: Option<&Path>,
    max_bytes: usize,
    no_local_fallback: bool,
    osc52_fallback: bool,
    backend_kind: BackendKind,
) -> Result<(), ClaspError> {
    let limit = clamp_max_bytes(max_bytes);
    if data.len() > limit {
        return Err(ClaspError::PayloadTooLarge {
            size: data.len(),
            limit,
        });
    }

    // 1. Try active Clasp broker first (short timeout so stale sockets never stall Zellij).
    if let (Ok(sock), Ok(tok)) = (
        resolve_client_socket(socket),
        read_token_for_client(token_file),
    ) {
        let client = ClaspClient::new(sock, tok, limit).with_timeout(SMART_COPY_BROKER_TIMEOUT);
        match client.set(data) {
            Ok(()) => return Ok(()),
            Err(err @ ClaspError::PayloadTooLarge { .. }) => return Err(err),
            Err(_) => {}
        }
    }

    // 2. Fall back to local OS clipboard (wl-copy / xclip / termux-clipboard-set).
    if !no_local_fallback
        && let Ok(local) = detect_backend(backend_kind)
        && local.set(data).is_ok()
    {
        return Ok(());
    }

    // 3. Optional OSC 52 fallback.
    if osc52_fallback {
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

fn run(cli: Cli) -> Result<(), ClaspError> {
    match cli.command {
        Commands::Serve {
            socket,
            token_file,
            allow_get,
            max_gets,
            max_bytes,
            backend,
        } => {
            let socket_path = resolve_server_socket(socket)?;
            let token = load_or_create_server_token(token_file.as_deref())?;
            let clip_backend: Arc<dyn clasp::backend::ClipboardBackend> =
                Arc::from(detect_backend(backend.into())?);
            let mut policy = BrokerPolicy::set_only(token);
            policy.allow_get = allow_get;
            policy.max_gets = if allow_get {
                Some(max_gets.unwrap_or(1))
            } else {
                None
            };
            policy.max_bytes = clamp_max_bytes(max_bytes);
            policy.validate()?;

            eprintln!(
                "clasp serve · socket={} · backend={} · allow_get={} · max_gets={:?} · max_bytes={}",
                socket_path.display(),
                clip_backend.name(),
                policy.allow_get,
                policy.max_gets,
                policy.max_bytes
            );
            serve_forever(&socket_path, policy, &clip_backend)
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
        } => {
            let data = read_bounded_stdin(max_bytes)?;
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
            no_local_fallback,
            osc52_fallback,
            backend,
        } => {
            let data = read_bounded_stdin(max_bytes)?;
            copy_smart(
                &data,
                socket,
                token_file.as_deref(),
                max_bytes,
                no_local_fallback,
                osc52_fallback,
                backend.into(),
            )
        }
        Commands::Ping { socket, token_file } => {
            let socket_path = resolve_client_socket(socket)?;
            let token = read_token_for_client(token_file.as_deref())?;
            let client = ClaspClient::new(socket_path, token, DEFAULT_MAX_BYTES);
            client.ping()?;
            eprintln!("✓ clasp broker ok");
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("✗ clasp: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::copy_smart;
    use clasp::backend::{BackendKind, ClipboardBackend, MemoryClipboard};
    use clasp::broker::{BrokerPolicy, start_background};
    use clasp::protocol::{DEFAULT_MAX_BYTES, encode_token_hex, generate_token};
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use tempfile::tempdir;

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
            Some(sock),
            Some(&tok_path),
            DEFAULT_MAX_BYTES,
            true,
            false,
            BackendKind::Auto,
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
            Some(missing_sock),
            Some(&tok_path),
            DEFAULT_MAX_BYTES,
            true,
            false,
            BackendKind::Auto,
        )
        .unwrap_err();
        assert!(err.to_string().contains("no active Clasp broker"));
    }
}
