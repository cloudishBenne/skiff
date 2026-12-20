use crate::config::SshConfig;
use crate::redact::redact_secrets;
use crate::ssh::{
    ControlSocketSpec, NativeCommand, ShutdownSignal, WaitOutcome, build_clip_native_command,
};
use clasp::backend::{ClipboardBackend, base64_encode};
use std::env;
use std::fmt::Write as _;
use std::fs::{self, Permissions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

pub const DEFAULT_CLIP_MAX_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
/// Safety ceiling for interactive remote `--tty` scripts transmitted via Base64 in SSH `argv`
/// (stays well within kernel `ARG_MAX` / `MAX_ARG_STRLEN` = 128 KiB on Linux).
pub const MAX_TTY_REMOTE_SCRIPT_BYTES: usize = 64 * 1024; // 64 KiB
/// Transcript placeholder emitted in `--tty` mode so password/auth prompts are never copied.
pub const INTERACTIVE_TTY_OUTPUT_MARKER: &str =
    "[SKIFF_CLIP_INTERACTIVE_TTY: live terminal I/O omitted to protect password/auth prompts]";
const MAX_TILDE_FENCE: usize = 240;

/// Execution target for `skiff clip`.
#[derive(Clone, Debug)]
pub enum ClipTarget {
    Local,
    Remote {
        ssh: Box<SshConfig>,
        destination: String,
    },
}

/// Options controlling `skiff clip` execution and Markdown transcript formatting.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug)]
pub struct ClipOptions {
    pub target: ClipTarget,
    pub tty: bool,
    pub no_source: bool,
    pub sanitize_urls: bool,
    pub redact_secrets: bool,
    pub copy_to_clipboard: bool,
    pub live_stream: bool,
    pub print_transcript: bool,
    pub max_bytes: usize,
}

/// Result of a `skiff clip` invocation.
#[derive(Clone, Debug)]
pub struct ClipResult {
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub duration_ms: u128,
    pub truncated: bool,
    pub redactions: usize,
    pub transcript: String,
}

/// Defangs `http://` and `https://` in the transcript ONLY (never mutates execution).
#[must_use]
pub fn sanitize_urls(text: &str) -> String {
    text.replace("https://", "[https]://")
        .replace("http://", "[http]://")
}

/// Computes the longest contiguous run of `~` characters in `text`.
#[must_use]
pub fn max_tilde_run(text: &str) -> usize {
    let mut best = 0_usize;
    let mut cur = 0_usize;
    for ch in text.chars() {
        if ch == '~' {
            cur += 1;
            if cur > best {
                best = cur;
            }
        } else {
            cur = 0;
        }
    }
    best
}

/// Validates script source before execution (rejects empty source and pasted Markdown fences).
///
/// # Errors
/// Returns a clear error explaining why execution was refused.
pub fn validate_source(source: &str) -> Result<(), String> {
    if source.trim().is_empty() {
        return Err("SKIFF_CLIP_EMPTY_SOURCE: nothing executed".to_owned());
    }
    let trimmed_start = source.trim_start_matches(['\u{feff}']);
    if trimmed_start.starts_with("```") || trimmed_start.starts_with("~~~") {
        return Err(
            "SKIFF_CLIP_MARKDOWN_FENCE: copy only the Bash code inside the code block".to_owned(),
        );
    }
    Ok(())
}

/// Maps Unix `ExitStatus` into conventional exit code (`128 + signal` when terminated by signal).
#[must_use]
pub fn status_to_exit_code(status: ExitStatus) -> (i32, Option<i32>) {
    if let Some(code) = status.code() {
        return (code, None);
    }
    if let Some(sig) = status.signal() {
        return (128_i32.saturating_add(sig), Some(sig));
    }
    (1, None)
}

/// Renders a collision-proof `CommonMark` tilde-fenced Bash transcript containing
/// source (unless `no_source`), output, exit code, and duration.
///
/// When `redact` is `true`, unambiguous secrets (private keys, age keys, known API tokens,
/// `Authorization: Bearer` values, JWTs) are redacted before URL defanging.
///
/// Returns `(transcript, redaction_count)`.
///
/// # Errors
/// Returns an error if the source/output contains > 240 consecutive tildes.
pub fn format_transcript(
    source: &str,
    output: &str,
    exit_code: i32,
    duration_ms: u128,
    no_source: bool,
    defang_urls: bool,
    redact: bool,
) -> Result<(String, usize), String> {
    let mut total_redactions = 0_usize;

    let source_view = if no_source {
        "SKIFF_CLIP_SOURCE_OMITTED: --no-source".to_owned()
    } else {
        let step1 = if redact {
            let (redacted, n) = redact_secrets(source);
            total_redactions += n;
            redacted
        } else {
            source.to_owned()
        };
        if defang_urls {
            sanitize_urls(&step1)
        } else {
            step1
        }
    };

    let output_step1 = if redact {
        let (redacted, n) = redact_secrets(output);
        total_redactions += n;
        redacted
    } else {
        output.to_owned()
    };
    let output_view = if defang_urls {
        sanitize_urls(&output_step1)
    } else {
        output_step1
    };

    let footer = format!(
        "\nEXIT_CODE: {exit_code}\nDURATION: {}.{:03}s\n",
        duration_ms / 1000,
        duration_ms % 1000
    );
    let combined_output = format!("{output_view}{footer}");

    let max_tildes = max_tilde_run(&source_view).max(max_tilde_run(&combined_output));
    if max_tildes > MAX_TILDE_FENCE {
        return Err("SKIFF_CLIP_FENCE_TOO_LONG: clipboard unchanged".to_owned());
    }
    let fence_len = (max_tildes + 1).max(8);
    let fence: String = "~".repeat(fence_len);

    let max_line = source_view
        .lines()
        .chain(combined_output.lines())
        .map(|l| l.chars().count())
        .max()
        .unwrap_or(44);
    let width = max_line.clamp(44, 160);
    let rule = format!("# {}", "─".repeat(width.saturating_sub(2)));

    let mut out = String::new();
    out.push_str(&fence);
    out.push_str("bash\n");
    out.push_str(&rule);
    out.push_str("\n# SKIFF_CLIP_SOURCE_BEGIN\n");
    out.push_str(&source_view);
    if !source_view.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("# SKIFF_CLIP_SOURCE_END\n");
    out.push_str(&rule);
    out.push_str("\n# SKIFF_CLIP_OUTPUT_BEGIN\n");
    out.push_str(&combined_output);
    if !combined_output.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("# SKIFF_CLIP_OUTPUT_END\n");
    out.push_str(&rule);
    out.push('\n');
    out.push_str(&fence);
    out.push('\n');
    Ok((out, total_redactions))
}

/// Builds the Base64-encoded remote shell wrapper for interactive `-t`/`--tty` execution so
/// remote `stdin` stays attached to the real TTY (for `sudo`, keyring, and `pam_signet.so`).
///
/// # Errors
/// Returns an error if `source` exceeds [`MAX_TTY_REMOTE_SCRIPT_BYTES`] (64 KiB `ARG_MAX` guard).
pub fn build_clip_tty_remote_wrapper(source: &str) -> Result<String, String> {
    if source.len() > MAX_TTY_REMOTE_SCRIPT_BYTES {
        return Err(format!(
            "SKIFF_CLIP_TTY_SCRIPT_TOO_LARGE: remote --tty script is {} bytes (max {MAX_TTY_REMOTE_SCRIPT_BYTES} bytes for ARG_MAX safety)",
            source.len()
        ));
    }
    let encoded = base64_encode(source.as_bytes());
    Ok(format!(
        "umask 077 && \
         tmp=$(mktemp \"${{TMPDIR:-/tmp}}/skiff-clip.XXXXXX\") && \
         trap 'rm -f -- \"$tmp\"' EXIT && \
         trap 'rm -f -- \"$tmp\"; exit 130' INT && \
         trap 'rm -f -- \"$tmp\"; exit 143' TERM && \
         chmod 600 -- \"$tmp\" && \
         printf '%s' '{encoded}' | base64 -d > \"$tmp\" && \
         SKIFF_CLIP_ACTIVE=1 RUNCLIP_ACTIVE=1 bash -- \"$tmp\""
    ))
}

/// Builds the native russh operation for remote `skiff clip` (batch or interactive PTY).
///
/// In interactive `--tty` mode:
/// - passes `-t` instead of `-T`,
/// - omits `BatchMode=yes`,
/// - uses generous `ConnectTimeout=30` and keepalives (`>= 30s x 6`) for interactive auth prompts,
/// - transmits the script safely via Base64 + `mktemp` (`umask 077`, `chmod 600`, `trap` cleanup)
///   so `stdin` remains the real TTY.
///
/// # Errors
/// Returns an error if the remote `--tty` script exceeds [`MAX_TTY_REMOTE_SCRIPT_BYTES`].
pub fn build_clip_remote_command(
    ssh: &SshConfig,
    destination: &str,
    tty: bool,
    source: &str,
    _control: Option<&ControlSocketSpec>,
) -> Result<NativeCommand, String> {
    if tty {
        let remote_wrapper = build_clip_tty_remote_wrapper(source)?;
        let mut interactive_ssh = ssh.clone();
        if interactive_ssh.server_alive_interval > 0 {
            interactive_ssh.server_alive_interval = interactive_ssh.server_alive_interval.max(30);
            interactive_ssh.server_alive_count_max = interactive_ssh.server_alive_count_max.max(6);
        }
        build_clip_native_command(&interactive_ssh, destination, true, remote_wrapper, None)
    } else {
        let mut payload = source.as_bytes().to_vec();
        if !payload.ends_with(b"\n") {
            payload.push(b'\n');
        }
        build_clip_native_command(
            ssh,
            destination,
            false,
            "SKIFF_CLIP_ACTIVE=1 RUNCLIP_ACTIVE=1 bash -se".to_owned(),
            Some(payload),
        )
    }
}

/// Acquires Bash source from explicit arg, file, piped stdin, or clipboard (read BEFORE any write).
///
/// # Errors
/// Returns an error if reading fails or source is invalid.
pub fn acquire_source(
    arg_script: Option<&str>,
    file_path: Option<&Path>,
    clipboard: Option<&dyn ClipboardBackend>,
    max_bytes: usize,
) -> Result<(String, bool), String> {
    if max_bytes == 0 {
        return Err("max_bytes must be >= 1".to_owned());
    }
    let (raw, from_clipboard) = if let Some(script) = arg_script {
        (script.to_owned(), false)
    } else if let Some(path) = file_path {
        let txt = fs::read_to_string(path)
            .map_err(|err| format!("failed to read script {}: {err}", path.display()))?;
        (txt, false)
    } else if !io::stdin().is_terminal() {
        let mut buf = Vec::new();
        let cap = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
        io::stdin()
            .take(cap)
            .read_to_end(&mut buf)
            .map_err(|err| format!("failed to read stdin: {err}"))?;
        if buf.len() > max_bytes {
            return Err(format!("script exceeds max size ({max_bytes} bytes)"));
        }
        let txt =
            String::from_utf8(buf).map_err(|_| "script on stdin is not valid UTF-8".to_owned())?;
        (txt, false)
    } else {
        let backend = clipboard.ok_or_else(|| {
            "no script argument/stdin and no clipboard backend available".to_owned()
        })?;
        let bytes = backend
            .get(max_bytes)
            .map_err(|err| format!("clipboard read failed: {err}"))?;
        let txt = String::from_utf8(bytes)
            .map_err(|_| "clipboard content is not valid UTF-8".to_owned())?;
        (txt, true)
    };

    validate_source(&raw)?;
    Ok((raw, from_clipboard))
}

/// Shared aggregate bounded buffer preserving chronological order across stdout and stderr.
struct AggregateCapture {
    bytes: Vec<u8>,
    max_bytes: usize,
    truncated: bool,
}

impl AggregateCapture {
    fn new(max_bytes: usize) -> Self {
        Self {
            bytes: Vec::new(),
            max_bytes,
            truncated: false,
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        if self.bytes.len() < self.max_bytes {
            let remaining = self.max_bytes - self.bytes.len();
            let take = chunk.len().min(remaining);
            self.bytes.extend_from_slice(&chunk[..take]);
            if take < chunk.len() {
                self.truncated = true;
            }
        } else if !chunk.is_empty() {
            self.truncated = true;
        }
    }
}

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }
    fn wait(mut self) -> io::Result<ExitStatus> {
        let mut child = self.0.take().expect("child present");
        child.wait()
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn drain_pipe<R: Read, W: Write>(
    mut reader: R,
    mut sink: Option<W>,
    capture: &Mutex<AggregateCapture>,
) -> io::Result<()> {
    let mut buf = [0_u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if let Some(out) = sink.as_mut() {
            let _ = out.write_all(chunk);
            let _ = out.flush();
        }
        if let Ok(mut guard) = capture.lock() {
            guard.push(chunk);
        }
    }
    Ok(())
}

fn run_clip_tty(
    source: &str,
    options: &ClipOptions,
    clipboard: Option<&dyn ClipboardBackend>,
    has_interactive_tty: bool,
) -> Result<ClipResult, String> {
    if !has_interactive_tty {
        return Err(
            "SKIFF_CLIP_NO_TTY: interactive --tty mode requires an interactive terminal (stdin and stdout)"
                .to_owned(),
        );
    }

    let started = Instant::now();
    let temp_dir = tempfile::Builder::new()
        .prefix("skiff-clip-")
        .tempdir()
        .map_err(|err| format!("failed to create temp dir: {err}"))?;
    let _ = fs::set_permissions(temp_dir.path(), Permissions::from_mode(0o700));

    let (exit_code, signal) = match &options.target {
        ClipTarget::Local => {
            let script_file = temp_dir.path().join("input.sh");
            fs::write(&script_file, source)
                .map_err(|err| format!("failed to write temp script: {err}"))?;
            let _ = fs::set_permissions(&script_file, Permissions::from_mode(0o600));
            let mut c = Command::new("bash");
            c.arg(&script_file)
                .env("SKIFF_CLIP_ACTIVE", "1")
                .env("RUNCLIP_ACTIVE", "1");
            c.stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());
            let status = c
                .status()
                .map_err(|err| format!("failed to run interactive runner process: {err}"))?;
            status_to_exit_code(status)
        }
        ClipTarget::Remote { ssh, destination } => {
            let mut command = build_clip_remote_command(ssh, destination, true, source, None)?;
            let shutdown = ShutdownSignal::install()?;
            match command.run_live(&shutdown)? {
                WaitOutcome::Exited(status) => (status.code().unwrap_or(1), None),
                WaitOutcome::Interrupted(code) => (code, code.checked_sub(128)),
            }
        }
    };
    let duration_ms = started.elapsed().as_millis();

    let (transcript, redactions) = format_transcript(
        source,
        INTERACTIVE_TTY_OUTPUT_MARKER,
        exit_code,
        duration_ms,
        options.no_source,
        options.sanitize_urls,
        options.redact_secrets,
    )?;

    finalize_clip_transcript(&transcript, options, clipboard)?;

    Ok(ClipResult {
        exit_code,
        signal,
        duration_ms,
        truncated: false,
        redactions,
        transcript,
    })
}

fn run_remote_clip_batch(
    source: &str,
    options: &ClipOptions,
    clipboard: Option<&dyn ClipboardBackend>,
    ssh: &SshConfig,
    destination: &str,
) -> Result<ClipResult, String> {
    let started = Instant::now();
    let mut command = build_clip_remote_command(ssh, destination, false, source, None)?;
    command.set_max_capture_bytes(options.max_bytes);
    let output = command.run_capture()?;
    if options.live_stream {
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(&output.combined);
        let _ = stdout.flush();
    }
    let mut combined = output.combined;
    let truncated = output.truncated || combined.len() > options.max_bytes;
    if combined.len() > options.max_bytes {
        combined.truncate(options.max_bytes);
    }
    let mut combined = String::from_utf8_lossy(&combined).into_owned();
    if truncated {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        let _ = writeln!(
            combined,
            "[SKIFF_CLIP_TRUNCATED: output exceeded {} bytes]",
            options.max_bytes
        );
    }
    let exit_code = output.status.code().unwrap_or(1);
    let duration_ms = started.elapsed().as_millis();
    let (transcript, redactions) = format_transcript(
        source,
        &combined,
        exit_code,
        duration_ms,
        options.no_source,
        options.sanitize_urls,
        options.redact_secrets,
    )?;
    finalize_clip_transcript(&transcript, options, clipboard)?;
    Ok(ClipResult {
        exit_code,
        signal: None,
        duration_ms,
        truncated,
        redactions,
        transcript,
    })
}

fn finalize_clip_transcript(
    transcript: &str,
    options: &ClipOptions,
    clipboard: Option<&dyn ClipboardBackend>,
) -> Result<(), String> {
    if options.copy_to_clipboard {
        let backend = clipboard.ok_or_else(|| {
            "SKIFF_CLIP_NO_CLIPBOARD: no clipboard backend available (pass --no-clipboard to skip)"
                .to_owned()
        })?;
        backend
            .set(transcript.as_bytes())
            .map_err(|err| format!("SKIFF_CLIP_CLIPBOARD_SET_FAILED: {err}"))?;
    }

    if options.print_transcript {
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(transcript.as_bytes());
        let _ = stdout.flush();
    }
    Ok(())
}

/// Executes `source` locally (`bash`) or remotely (`ssh`), either in captured batch mode or
/// interactive `--tty` mode (inheriting the real TTY without capturing terminal I/O), and writes
/// the finished `CommonMark` transcript to `clipboard` when enabled.
///
/// # Errors
/// Returns an error if nesting is detected, `max_bytes == 0`, `--tty` has no terminal,
/// execution fails, or clipboard write fails.
pub fn run_clip(
    source: &str,
    options: &ClipOptions,
    clipboard: Option<&dyn ClipboardBackend>,
) -> Result<ClipResult, String> {
    run_clip_inner(source, options, clipboard, true)
}

fn validate_clip_request(
    source: &str,
    options: &ClipOptions,
    enforce_nesting_guard: bool,
) -> Result<(), String> {
    if options.max_bytes == 0 {
        return Err("max_bytes must be >= 1".to_owned());
    }
    if enforce_nesting_guard
        && (env::var_os("SKIFF_CLIP_ACTIVE").is_some() || env::var_os("RUNCLIP_ACTIVE").is_some())
    {
        return Err("SKIFF_CLIP_NESTED: recursive clip invocation refused".to_owned());
    }
    validate_source(source)
}

fn run_clip_inner(
    source: &str,
    options: &ClipOptions,
    clipboard: Option<&dyn ClipboardBackend>,
    enforce_nesting_guard: bool,
) -> Result<ClipResult, String> {
    validate_clip_request(source, options, enforce_nesting_guard)?;

    if options.tty {
        let has_tty = io::stdin().is_terminal() && io::stdout().is_terminal();
        return run_clip_tty(source, options, clipboard, has_tty);
    }
    if let ClipTarget::Remote { ssh, destination } = &options.target {
        return run_remote_clip_batch(source, options, clipboard, ssh, destination);
    }

    let started = Instant::now();
    let temp_dir = tempfile::Builder::new()
        .prefix("skiff-clip-")
        .tempdir()
        .map_err(|err| format!("failed to create temp dir: {err}"))?;
    let _ = fs::set_permissions(temp_dir.path(), Permissions::from_mode(0o700));

    let mut cmd = match &options.target {
        ClipTarget::Local => {
            let script_file = temp_dir.path().join("input.sh");
            fs::write(&script_file, source)
                .map_err(|err| format!("failed to write temp script: {err}"))?;
            let _ = fs::set_permissions(&script_file, Permissions::from_mode(0o600));
            let mut c = Command::new("bash");
            c.arg(&script_file)
                .env("SKIFF_CLIP_ACTIVE", "1")
                .env("RUNCLIP_ACTIVE", "1")
                .stdin(Stdio::null());
            c
        }
        ClipTarget::Remote { .. } => unreachable!("remote clip returned above"),
    };

    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|err| format!("failed to start runner process: {err}"))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "missing stdout pipe".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "missing stderr pipe".to_owned())?;
    let guard = ChildGuard::new(child);

    // Spawn BOTH output readers BEFORE feeding remote stdin to eliminate pipe deadlocks!
    let capture = Arc::new(Mutex::new(AggregateCapture::new(options.max_bytes)));
    let live = options.live_stream;

    let cap_out = Arc::clone(&capture);
    let out_handle =
        thread::spawn(move || drain_pipe(stdout_pipe, live.then(io::stdout), &cap_out));
    let cap_err = Arc::clone(&capture);
    let err_handle =
        thread::spawn(move || drain_pipe(stderr_pipe, live.then(io::stderr), &cap_err));

    let status = guard
        .wait()
        .map_err(|err| format!("failed waiting for runner process: {err}"))?;
    out_handle
        .join()
        .map_err(|_| "stdout reader thread panicked".to_owned())?
        .map_err(|err| format!("stdout read error: {err}"))?;
    err_handle
        .join()
        .map_err(|_| "stderr reader thread panicked".to_owned())?
        .map_err(|err| format!("stderr read error: {err}"))?;

    let duration_ms = started.elapsed().as_millis();
    let (exit_code, signal) = status_to_exit_code(status);

    let (raw_bytes, truncated) = {
        let cap = capture
            .lock()
            .map_err(|_| "capture buffer lock poisoned".to_owned())?;
        (cap.bytes.clone(), cap.truncated)
    };
    let mut combined = String::from_utf8_lossy(&raw_bytes).into_owned();
    if truncated {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        let _ = writeln!(
            combined,
            "[SKIFF_CLIP_TRUNCATED: output exceeded {} bytes]",
            options.max_bytes
        );
    }

    let (transcript, redactions) = format_transcript(
        source,
        &combined,
        exit_code,
        duration_ms,
        options.no_source,
        options.sanitize_urls,
        options.redact_secrets,
    )?;

    finalize_clip_transcript(&transcript, options, clipboard)?;

    Ok(ClipResult {
        exit_code,
        signal,
        duration_ms,
        truncated,
        redactions,
        transcript,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        ClipOptions, ClipTarget, DEFAULT_CLIP_MAX_BYTES, INTERACTIVE_TTY_OUTPUT_MARKER,
        MAX_TTY_REMOTE_SCRIPT_BYTES, build_clip_remote_command, build_clip_tty_remote_wrapper,
        format_transcript, run_clip_inner, run_clip_tty, sanitize_urls, validate_source,
    };
    use crate::config::SshConfig;
    use clasp::backend::MemoryClipboard;
    use std::process::Command;

    #[test]
    fn rejects_empty_and_fenced_sources() {
        assert!(validate_source("   \n").is_err());
        assert!(validate_source("```bash\necho hi\n```").is_err());
        assert!(validate_source("~~~\necho hi\n~~~").is_err());
        assert!(validate_source("echo hi").is_ok());
    }

    #[test]
    fn fence_scales_above_embedded_tildes_and_sanitizes_urls() {
        let src = "cat <<'EOF'\n~~~~~~~~~~\nhttps://example.com\nEOF\n";
        let (md, redactions) =
            format_transcript(src, "ok http://a.test", 0, 42, false, true, true).unwrap();
        assert_eq!(redactions, 0);
        assert!(md.starts_with("~~~~~~~~~~~bash\n"));
        assert!(md.contains("[https]://example.com"));
        assert!(md.contains("[http]://a.test"));
        assert!(md.contains("EXIT_CODE: 0"));
        assert!(md.contains("DURATION: 0.042s"));
        assert_eq!(sanitize_urls("https://x"), "[https]://x");
    }

    #[test]
    fn format_transcript_redacts_secrets_by_default_and_respects_opt_out() {
        let secret = format!("{}{}", "ghp_", "AbCdEf0123456789GhIjKlMn");
        let output = format!("token={secret}\nsha=a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\n");

        let (redacted_md, n) =
            format_transcript("echo test", &output, 0, 10, false, false, true).unwrap();
        assert_eq!(n, 1);
        assert!(!redacted_md.contains(&secret));
        assert!(redacted_md.contains("[REDACTED:github-token]"));
        assert!(redacted_md.contains("a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"));

        let (raw_md, n_raw) =
            format_transcript("echo test", &output, 0, 10, false, false, false).unwrap();
        assert_eq!(n_raw, 0);
        assert!(raw_md.contains(&secret));
    }

    #[test]
    fn tty_remote_command_uses_force_tty_no_batchmode_base64_and_enforces_size_limit() {
        let ssh = SshConfig {
            alias: Some("workstation".to_owned()),
            ..SshConfig::default()
        };
        let tricky_script = "echo \"hello 'world' $(id); `uname`\"\nexit 7\n";
        let cmd = build_clip_remote_command(&ssh, "workstation", true, tricky_script, None)
            .expect("build tty command");
        let description = format!("{cmd:?}");
        assert!(description.contains("NativeRusshCommand"));
        assert!(description.contains("allocate_pty: true"));
        assert!(description.contains("target: \"workstation\""));

        let remote_cmd = cmd.remote_command();
        assert!(remote_cmd.contains("umask 077"));
        assert!(remote_cmd.contains("mktemp"));
        assert!(remote_cmd.contains("chmod 600"));
        assert!(remote_cmd.contains("trap 'rm -f -- \"$tmp\"' EXIT"));
        assert!(remote_cmd.contains("SKIFF_CLIP_ACTIVE=1 RUNCLIP_ACTIVE=1 bash -- \"$tmp\""));
        // Verify raw unescaped script metacharacters are NOT present in the wrapper (Base64 only!)
        assert!(!remote_cmd.contains("$(id)"));
        assert!(!remote_cmd.contains("`uname`"));

        // Actually execute the generated wrapper locally via `/bin/sh -c` to prove decoding,
        // temp cleanup, and exact exit-code propagation work end-to-end!
        let wrapper = build_clip_tty_remote_wrapper("printf 'decoded-ok'; exit 7").unwrap();
        let out = Command::new("sh")
            .args(["-c", &wrapper])
            .env_remove("SKIFF_CLIP_ACTIVE")
            .env_remove("RUNCLIP_ACTIVE")
            .output()
            .expect("run wrapper");
        assert_eq!(out.status.code(), Some(7));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "decoded-ok");

        // Enforce 64 KiB ARG_MAX limit
        let huge = "a".repeat(MAX_TTY_REMOTE_SCRIPT_BYTES + 1);
        let err = build_clip_tty_remote_wrapper(&huge).unwrap_err();
        assert!(err.contains("SKIFF_CLIP_TTY_SCRIPT_TOO_LARGE"));
    }

    #[test]
    fn tty_mode_fails_closed_without_terminal_and_never_copies_live_io() {
        let clip = MemoryClipboard::default();
        let opts = ClipOptions {
            target: ClipTarget::Local,
            tty: true,
            no_source: false,
            sanitize_urls: false,
            redact_secrets: true,
            copy_to_clipboard: true,
            live_stream: false,
            print_transcript: false,
            max_bytes: DEFAULT_CLIP_MAX_BYTES,
        };
        let err = run_clip_tty("echo secret-password", &opts, Some(&clip), false).unwrap_err();
        assert!(err.contains("SKIFF_CLIP_NO_TTY"));
        assert_eq!(clip.snapshot(), Vec::<u8>::new());

        // When TTY is present, live output is omitted from transcript (password protection).
        let res = run_clip_tty("true", &opts, Some(&clip), true).expect("tty run ok");
        assert_eq!(res.exit_code, 0);
        let copied = String::from_utf8(clip.snapshot()).unwrap();
        assert!(copied.contains(INTERACTIVE_TTY_OUTPUT_MARKER));
        assert!(copied.contains("EXIT_CODE: 0"));
        assert!(copied.contains("DURATION:"));
    }

    #[test]
    fn executes_local_bash_with_exact_aggregate_limit_and_chronological_order() {
        let clip = MemoryClipboard::default();
        let opts = ClipOptions {
            target: ClipTarget::Local,
            tty: false,
            no_source: false,
            sanitize_urls: false,
            redact_secrets: true,
            copy_to_clipboard: true,
            live_stream: false,
            print_transcript: false,
            max_bytes: DEFAULT_CLIP_MAX_BYTES,
        };
        let res = run_clip_inner(
            "printf 'first\\n' >&2; sleep 0.02; printf 'second\\n'",
            &opts,
            Some(&clip),
            false,
        )
        .expect("run clip");
        assert_eq!(res.exit_code, 0);
        let copied = String::from_utf8(clip.snapshot()).unwrap();
        let pos_first = copied.find("first").expect("first present");
        let pos_second = copied.find("second").expect("second present");
        assert!(
            pos_first < pos_second,
            "stderr before stdout must stay ordered"
        );

        // Exact small aggregate cap (no silent floor to 1024)
        let tiny_opts = ClipOptions {
            max_bytes: 5,
            no_source: true,
            copy_to_clipboard: false,
            ..opts
        };
        let tiny =
            run_clip_inner("printf '1234567890'", &tiny_opts, None, false).expect("tiny cap");
        assert!(tiny.truncated);
        assert!(tiny.transcript.contains("12345"));
        assert!(!tiny.transcript.contains("123456"));
    }

    #[test]
    fn remote_batch_routes_through_native_transport_without_panicking() {
        let opts = ClipOptions {
            target: ClipTarget::Remote {
                ssh: Box::new(SshConfig {
                    extra_args: vec!["-oExternalHelper=yes".to_owned()],
                    ..SshConfig::default()
                }),
                destination: "synthetic.invalid".to_owned(),
            },
            tty: false,
            no_source: true,
            sanitize_urls: false,
            redact_secrets: true,
            copy_to_clipboard: false,
            live_stream: false,
            print_transcript: false,
            max_bytes: DEFAULT_CLIP_MAX_BYTES,
        };
        let err = run_clip_inner("printf ok", &opts, None, false).unwrap_err();
        assert!(err.contains("unsupported by the native transport"));
    }

    #[test]
    fn reports_signal_exit_code_as_128_plus_signal() {
        let opts = ClipOptions {
            target: ClipTarget::Local,
            tty: false,
            no_source: true,
            sanitize_urls: false,
            redact_secrets: true,
            copy_to_clipboard: false,
            live_stream: false,
            print_transcript: false,
            max_bytes: DEFAULT_CLIP_MAX_BYTES,
        };
        let res = run_clip_inner("kill -TERM $$", &opts, None, false).expect("signal run");
        assert_eq!(res.exit_code, 143);
        assert_eq!(res.signal, Some(15));
    }
}
