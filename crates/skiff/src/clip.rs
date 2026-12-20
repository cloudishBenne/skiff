use crate::config::SshConfig;
use crate::redact::redact_secrets;
use crate::ssh::{
    ControlSocketSpec, NativeCommand, ShutdownSignal, WaitOutcome, build_clip_native_command,
};
use clasp::backend::{ClipboardBackend, base64_encode};
use std::borrow::Cow;
use std::env;
use std::fmt::Write as _;
use std::fs::{self, Permissions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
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
const PIPE_READ_CHUNK_BYTES: usize = 64 * 1024;
const MIN_RULE_WIDTH: usize = 44;
const MAX_RULE_WIDTH: usize = 160;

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

/// Single-pass byte-oriented URL defanger returning `Cow::Borrowed` when no URLs appear.
fn sanitize_urls_cow(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut last_copy = 0_usize;
    let mut scan = 0_usize;

    while let Some(rel) = text[scan..].find("://") {
        let pos = scan + rel;
        let replacement = if bytes[..pos].ends_with(b"https") {
            Some((pos - 5, "[https]://"))
        } else if bytes[..pos].ends_with(b"http") {
            Some((pos - 4, "[http]://"))
        } else {
            None
        };

        if let Some((match_start, defanged)) = replacement {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len() + 16));
            buf.push_str(&text[last_copy..match_start]);
            buf.push_str(defanged);
            last_copy = pos + 3;
        }
        scan = pos + 3;
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&text[last_copy..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(text),
    }
}

/// Defangs `http://` and `https://` in the transcript ONLY (never mutates execution).
#[must_use]
pub fn sanitize_urls(text: &str) -> String {
    sanitize_urls_cow(text).into_owned()
}

/// Computes the longest contiguous run of `~` characters in `text`.
#[must_use]
pub fn max_tilde_run(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut best = 0_usize;
    let mut idx = 0_usize;
    while let Some(rel) = text[idx..].find('~') {
        let start = idx + rel;
        let mut end = start + 1;
        while end < bytes.len() && bytes[end] == b'~' {
            end += 1;
        }
        let run = end - start;
        if run > best {
            best = run;
        }
        idx = end;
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

fn prepare_transcript_section<'a>(
    text: &'a str,
    defang_urls: bool,
    redact: bool,
    total_redactions: &mut usize,
) -> Cow<'a, str> {
    let step1: Cow<'a, str> = if redact {
        let (redacted, n) = redact_secrets(text);
        *total_redactions += n;
        Cow::Owned(redacted)
    } else {
        Cow::Borrowed(text)
    };
    if defang_urls {
        match step1 {
            Cow::Borrowed(s) => sanitize_urls_cow(s),
            Cow::Owned(s) => match sanitize_urls_cow(&s) {
                Cow::Borrowed(_) => Cow::Owned(s),
                Cow::Owned(defanged) => Cow::Owned(defanged),
            },
        }
    } else {
        step1
    }
}

fn scan_max_line_width(sections: [&str; 3]) -> usize {
    let mut max_line = MIN_RULE_WIDTH;
    for section in sections {
        for line in section.lines() {
            if line.len() <= max_line {
                continue;
            }
            let char_len = if line.is_ascii() {
                line.len()
            } else {
                line.chars().count()
            };
            if char_len > max_line {
                max_line = char_len;
                if max_line >= MAX_RULE_WIDTH {
                    return MAX_RULE_WIDTH;
                }
            }
        }
    }
    max_line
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

    let source_view: Cow<'_, str> = if no_source {
        Cow::Borrowed("SKIFF_CLIP_SOURCE_OMITTED: --no-source")
    } else {
        prepare_transcript_section(source, defang_urls, redact, &mut total_redactions)
    };
    let output_view =
        prepare_transcript_section(output, defang_urls, redact, &mut total_redactions);

    let mut footer = String::with_capacity(48);
    let _ = writeln!(footer, "\nEXIT_CODE: {exit_code}");
    let _ = writeln!(
        footer,
        "DURATION: {}.{:03}s",
        duration_ms / 1000,
        duration_ms % 1000
    );

    let max_tildes = max_tilde_run(&source_view).max(max_tilde_run(&output_view));
    if max_tildes > MAX_TILDE_FENCE {
        return Err("SKIFF_CLIP_FENCE_TOO_LONG: clipboard unchanged".to_owned());
    }
    let fence_len = (max_tildes + 1).max(8);
    let fence: String = "~".repeat(fence_len);

    // Because `footer` begins with `\n`, a trailing `\r` on `output_view` forms a `\r\n`
    // line terminator in the concatenated output; strip it when measuring line widths.
    let output_for_lines = output_view.strip_suffix('\r').unwrap_or(&output_view);
    let width = scan_max_line_width([&source_view, output_for_lines, &footer]);
    let rule = format!("# {}", "─".repeat(width.saturating_sub(2)));

    let source_needs_nl = usize::from(!source_view.ends_with('\n'));
    let footer_needs_nl = usize::from(!footer.ends_with('\n'));
    let capacity = fence.len() * 2
        + "bash\n".len()
        + rule.len() * 3
        + "\n# SKIFF_CLIP_SOURCE_BEGIN\n".len()
        + source_view.len()
        + source_needs_nl
        + "# SKIFF_CLIP_SOURCE_END\n".len()
        + "\n# SKIFF_CLIP_OUTPUT_BEGIN\n".len()
        + output_view.len()
        + footer.len()
        + footer_needs_nl
        + "# SKIFF_CLIP_OUTPUT_END\n".len()
        + 2;

    let mut out = String::with_capacity(capacity);
    out.push_str(&fence);
    out.push_str("bash\n");
    out.push_str(&rule);
    out.push_str("\n# SKIFF_CLIP_SOURCE_BEGIN\n");
    out.push_str(&source_view);
    if source_needs_nl == 1 {
        out.push('\n');
    }
    out.push_str("# SKIFF_CLIP_SOURCE_END\n");
    out.push_str(&rule);
    out.push_str("\n# SKIFF_CLIP_OUTPUT_BEGIN\n");
    out.push_str(&output_view);
    out.push_str(&footer);
    if footer_needs_nl == 1 {
        out.push('\n');
    }
    out.push_str("# SKIFF_CLIP_OUTPUT_END\n");
    out.push_str(&rule);
    out.push('\n');
    out.push_str(&fence);
    out.push('\n');
    debug_assert_eq!(out.len(), capacity);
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

/// Converts an owned byte buffer into a UTF-8 `String` without copying when valid UTF-8,
/// falling back to lossy UTF-8 replacement on invalid byte sequences.
fn bytes_to_string_lossy_in_place(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(valid) => valid,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    }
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
            bytes: Vec::with_capacity(max_bytes.min(PIPE_READ_CHUNK_BYTES)),
            max_bytes,
            truncated: false,
        }
    }

    fn push(&mut self, chunk: &[u8]) -> bool {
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
        self.truncated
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
    truncated: &AtomicBool,
) -> io::Result<()> {
    let mut buf = vec![0_u8; PIPE_READ_CHUNK_BYTES];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if let Some(out) = sink.as_mut() {
            let _ = out.write_all(chunk);
        }
        if !truncated.load(Ordering::Relaxed) {
            if let Ok(mut guard) = capture.lock() {
                if guard.push(chunk) {
                    truncated.store(true, Ordering::Relaxed);
                }
            }
        }
    }
    if let Some(out) = sink.as_mut() {
        let _ = out.flush();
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
    let output = command.run_capture()?;
    if options.live_stream {
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(&output.combined);
        let _ = stdout.flush();
    }
    let mut combined = output.combined;
    let truncated = combined.len() > options.max_bytes;
    if truncated {
        combined.truncate(options.max_bytes);
    }
    let mut combined = bytes_to_string_lossy_in_place(combined);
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

fn take_captured_bytes(capture: Arc<Mutex<AggregateCapture>>) -> Result<(Vec<u8>, bool), String> {
    match Arc::try_unwrap(capture) {
        Ok(mutex) => {
            let cap = mutex
                .into_inner()
                .map_err(|_| "capture buffer lock poisoned".to_owned())?;
            Ok((cap.bytes, cap.truncated))
        }
        Err(shared) => {
            let mut cap = shared
                .lock()
                .map_err(|_| "capture buffer lock poisoned".to_owned())?;
            Ok((std::mem::take(&mut cap.bytes), cap.truncated))
        }
    }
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
    let truncated_flag = Arc::new(AtomicBool::new(false));
    let live = options.live_stream;

    let cap_out = Arc::clone(&capture);
    let trunc_out = Arc::clone(&truncated_flag);
    let out_handle =
        thread::spawn(move || drain_pipe(stdout_pipe, live.then(io::stdout), &cap_out, &trunc_out));
    let cap_err = Arc::clone(&capture);
    let trunc_err = Arc::clone(&truncated_flag);
    let err_handle =
        thread::spawn(move || drain_pipe(stderr_pipe, live.then(io::stderr), &cap_err, &trunc_err));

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

    let (raw_bytes, truncated) = take_captured_bytes(capture)?;
    let mut combined = bytes_to_string_lossy_in_place(raw_bytes);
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
        AggregateCapture, ClipOptions, ClipTarget, DEFAULT_CLIP_MAX_BYTES,
        INTERACTIVE_TTY_OUTPUT_MARKER, MAX_TILDE_FENCE, MAX_TTY_REMOTE_SCRIPT_BYTES,
        build_clip_remote_command, build_clip_tty_remote_wrapper, bytes_to_string_lossy_in_place,
        drain_pipe, format_transcript, max_tilde_run, run_clip_inner, run_clip_tty, sanitize_urls,
        sanitize_urls_cow, validate_source,
    };
    use crate::config::SshConfig;
    use crate::redact::redact_secrets;
    use clasp::backend::MemoryClipboard;
    use std::borrow::Cow;
    use std::io::Cursor;
    use std::process::Command;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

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

    fn reference_format_transcript(
        source: &str,
        output: &str,
        exit_code: i32,
        duration_ms: u128,
        no_source: bool,
        defang_urls: bool,
        redact: bool,
    ) -> Result<(String, usize), String> {
        let mut total_redactions = 0_usize;
        let defang = |s: &str| {
            s.replace("https://", "[https]://")
                .replace("http://", "[http]://")
        };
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
            if defang_urls { defang(&step1) } else { step1 }
        };
        let output_step1 = if redact {
            let (redacted, n) = redact_secrets(output);
            total_redactions += n;
            redacted
        } else {
            output.to_owned()
        };
        let output_view = if defang_urls {
            defang(&output_step1)
        } else {
            output_step1
        };
        let footer = format!(
            "\nEXIT_CODE: {exit_code}\nDURATION: {}.{:03}s\n",
            duration_ms / 1000,
            duration_ms % 1000
        );
        let combined_output = format!("{output_view}{footer}");
        let ref_tilde = |s: &str| {
            let mut best = 0_usize;
            let mut cur = 0_usize;
            for ch in s.chars() {
                if ch == '~' {
                    cur += 1;
                    best = best.max(cur);
                } else {
                    cur = 0;
                }
            }
            best
        };
        let max_tildes = ref_tilde(&source_view).max(ref_tilde(&combined_output));
        if max_tildes > MAX_TILDE_FENCE {
            return Err("SKIFF_CLIP_FENCE_TOO_LONG: clipboard unchanged".to_owned());
        }
        let fence = "~".repeat((max_tildes + 1).max(8));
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

    #[test]
    fn format_transcript_matches_reference_byte_for_byte() {
        let utf8_over_160_bytes_under_160_chars = "🦀".repeat(55); // 220 bytes, 55 chars
        let utf8_over_160_chars = "é".repeat(175); // 350 bytes, 175 chars
        let ascii_long = "x".repeat(200);
        let trailing_cr = format!("{}\r", "a".repeat(80));
        let cases: &[(&str, &str, i32, u128)] = &[
            ("", "", 0, 0),
            ("echo hi\n", "hello world\n", 0, 1234),
            ("echo hi", "no trailing newline", 1, 5),
            ("echo cr", &trailing_cr, 0, 99),
            ("echo utf8", &utf8_over_160_bytes_under_160_chars, 0, 42),
            ("echo utf8_long", &utf8_over_160_chars, 0, 42),
            ("echo ascii_long", &ascii_long, 2, 1000),
            (
                "curl https://a.test http://b.test ftp://c.test http: https:",
                "http://https://nested https://http://nested hhttp://x 🦀https://u.test🦀",
                0,
                777,
            ),
            (
                "printf '~~~~~~~~~~'\n",
                "output ~~~~~~~~~~~~~~~~ end",
                0,
                10,
            ),
        ];

        for &(src, out, code, dur) in cases {
            for no_source in [false, true] {
                for defang in [false, true] {
                    for redact in [false, true] {
                        let actual =
                            format_transcript(src, out, code, dur, no_source, defang, redact);
                        let expected = reference_format_transcript(
                            src, out, code, dur, no_source, defang, redact,
                        );
                        assert_eq!(
                            actual, expected,
                            "mismatch for no_source={no_source} defang={defang} redact={redact} src={src:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn sanitize_urls_cow_borrows_when_no_urls_and_defangs_edge_cases() {
        assert!(matches!(
            sanitize_urls_cow("plain log line with ftp://host and http: only"),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            sanitize_urls_cow("visit https://example.com"),
            Cow::Owned(_)
        ));
        assert_eq!(
            sanitize_urls("http://https://a https://http://b hhttp://c"),
            "[http]://[https]://a [https]://[http]://b h[http]://c"
        );
    }

    #[test]
    fn max_tilde_run_and_fence_boundaries_match_spec() {
        assert_eq!(max_tilde_run(""), 0);
        assert_eq!(max_tilde_run("no tildes 🦀"), 0);
        assert_eq!(max_tilde_run("a~b~~~c~~"), 3);

        for n in [0_usize, 1, 7, 8, 12, MAX_TILDE_FENCE] {
            let tildes = "~".repeat(n);
            assert_eq!(max_tilde_run(&tildes), n);
            let (md, _) = format_transcript("echo ok", &tildes, 0, 1, false, false, false)
                .expect("fence within limit");
            let expected_fence = format!("{}bash\n", "~".repeat((n + 1).max(8)));
            assert!(md.starts_with(&expected_fence), "failed for n={n}");
        }

        let too_many = "~".repeat(MAX_TILDE_FENCE + 1);
        assert_eq!(max_tilde_run(&too_many), MAX_TILDE_FENCE + 1);
        let err = format_transcript("echo ok", &too_many, 0, 1, false, false, false).unwrap_err();
        assert_eq!(err, "SKIFF_CLIP_FENCE_TOO_LONG: clipboard unchanged");
    }

    #[test]
    fn bytes_to_string_lossy_in_place_reuses_valid_utf8_and_matches_lossy_splits() {
        let valid = b"hello world \xf0\x9f\xa6\x80".to_vec();
        let ptr = valid.as_ptr();
        let converted = bytes_to_string_lossy_in_place(valid);
        assert_eq!(converted.as_ptr(), ptr, "valid UTF-8 must not copy");
        assert_eq!(converted, "hello world 🦀");

        let sample = "héllo🦀world".as_bytes();
        for split in 0..=sample.len() {
            let slice = &sample[..split];
            assert_eq!(
                bytes_to_string_lossy_in_place(slice.to_vec()),
                String::from_utf8_lossy(slice).into_owned()
            );
        }
    }

    #[test]
    fn drain_pipe_sets_atomic_truncation_flag_and_drains_remaining_bytes() {
        let payload = vec![b'x'; 200_000];
        let capture = Mutex::new(AggregateCapture::new(1024));
        let truncated = AtomicBool::new(false);
        let mut sink = Vec::new();

        drain_pipe(Cursor::new(&payload), Some(&mut sink), &capture, &truncated)
            .expect("drain pipe");

        assert!(truncated.load(Ordering::Relaxed));
        assert_eq!(
            sink.len(),
            payload.len(),
            "live sink must receive full stream"
        );
        let guard = capture.lock().unwrap();
        assert!(guard.truncated);
        assert_eq!(guard.bytes.len(), 1024);
    }

    #[test]
    fn local_truncation_mid_utf8_character_matches_lossy_behavior() {
        let opts = ClipOptions {
            target: ClipTarget::Local,
            tty: false,
            no_source: true,
            sanitize_urls: false,
            redact_secrets: false,
            copy_to_clipboard: false,
            live_stream: false,
            print_transcript: false,
            max_bytes: 3, // splits 4-byte UTF-8 sequence after 1 ASCII byte + 2 bytes of 🦀
        };
        let res = run_clip_inner("printf 'a🦀b'", &opts, None, false).expect("run clip");
        assert!(res.truncated);
        assert!(res.transcript.contains("a\u{FFFD}\n"));
        assert!(
            res.transcript
                .contains("[SKIFF_CLIP_TRUNCATED: output exceeded 3 bytes]")
        );
    }
}
