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
    /// Verify broker reachability and authentication.
    Ping {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
}

fn default_private_runtime_dir() -> Result<PathBuf, ClaspError> {
    if let Ok(runtime) = env::var("XDG_RUNTIME_DIR")
        && !runtime.trim().is_empty()
    {
        return Ok(PathBuf::from(runtime).join("skiff"));
    }
    if let Some(home) = env::var_os("HOME") {
        return Ok(PathBuf::from(home).join(".cache/skiff"));
    }
    Err(ClaspError::InvalidConfig(
        "cannot determine owner-only runtime directory (set XDG_RUNTIME_DIR or pass --socket)"
            .to_owned(),
    ))
}

fn resolve_socket(explicit: Option<PathBuf>) -> Result<PathBuf, ClaspError> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    if let Ok(env_path) = env::var("CLASP_SOCKET")
        && !env_path.trim().is_empty()
    {
        return Ok(PathBuf::from(env_path));
    }
    Ok(default_private_runtime_dir()?.join("clasp-current.sock"))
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
    if let Ok(default_dir) = default_private_runtime_dir() {
        let fallback = default_dir.join("clasp-current.tok");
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
            let socket_path = resolve_socket(socket)?;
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
            let socket_path = resolve_socket(socket)?;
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
            let socket_path = resolve_socket(socket)?;
            let token = read_token_for_client(token_file.as_deref())?;
            let client = ClaspClient::new(socket_path, token, max_bytes);
            client.set(&data)
        }
        Commands::Ping { socket, token_file } => {
            let socket_path = resolve_socket(socket)?;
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
