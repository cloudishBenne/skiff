use crate::config::SshConfig;
use crate::ssh::append_base_ssh_args;
use clasp::backend::ClipboardBackend;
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
const MAX_TILDE_FENCE: usize = 240;

/// Execution target for `skiff clip`.
#[derive(Clone, Debug)]
pub enum ClipTarget {
    Local,
    Remote { ssh: SshConfig, destination: String },
}

/// Options controlling `skiff clip` execution and Markdown transcript formatting.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug)]
pub struct ClipOptions {
    pub target: ClipTarget,
    pub no_source: bool,
    pub sanitize_urls: bool,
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
/// # Errors
/// Returns an error if the source/output contains > 240 consecutive tildes.
pub fn format_transcript(
    source: &str,
    output: &str,
    exit_code: i32,
    duration_ms: u128,
    no_source: bool,
    defang_urls: bool,
) -> Result<String, String> {
    let source_view = if no_source {
        "SKIFF_CLIP_SOURCE_OMITTED: --no-source".to_owned()
    } else if defang_urls {
        sanitize_urls(source)
    } else {
        source.to_owned()
    };

    let footer = format!(
        "\nEXIT_CODE: {exit_code}\nDURATION: {}.{:03}s\n",
        duration_ms / 1000,
        duration_ms % 1000
    );
    let combined_output = if defang_urls {
        format!("{}{footer}", sanitize_urls(output))
    } else {
        format!("{output}{footer}")
    };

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
    Ok(out)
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

/// Executes `source` locally (`bash`) or remotely (`ssh -T -- <dest> 'SKIFF_CLIP_ACTIVE=1 ... bash -se'`),
/// concurrently feeds remote stdin and drains stdout+stderr (preventing pipe deadlocks), enforces
/// an exact aggregate `max_bytes` capture budget in chronological order, and writes the finished
/// `CommonMark` transcript to `clipboard` when enabled.
///
/// # Errors
/// Returns an error if nesting is detected, `max_bytes == 0`, execution fails, or clipboard write fails.
#[allow(clippy::too_many_lines)]
pub fn run_clip(
    source: &str,
    options: &ClipOptions,
    clipboard: Option<&dyn ClipboardBackend>,
) -> Result<ClipResult, String> {
    if options.max_bytes == 0 {
        return Err("max_bytes must be >= 1".to_owned());
    }
    if env::var_os("SKIFF_CLIP_ACTIVE").is_some() || env::var_os("RUNCLIP_ACTIVE").is_some() {
        return Err("SKIFF_CLIP_NESTED: recursive clip invocation refused".to_owned());
    }
    validate_source(source)?;

    let started = Instant::now();
    let temp_dir = tempfile::Builder::new()
        .prefix("skiff-clip-")
        .tempdir()
        .map_err(|err| format!("failed to create temp dir: {err}"))?;
    let _ = fs::set_permissions(temp_dir.path(), Permissions::from_mode(0o700));

    let is_remote = matches!(options.target, ClipTarget::Remote { .. });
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
        ClipTarget::Remote { ssh, destination } => {
            let mut c = Command::new("ssh");
            append_base_ssh_args(&mut c, ssh, false);
            c.arg("-T")
                .arg("--")
                .arg(destination)
                // Install recursion guard remotely without relying on SSH SendEnv/AcceptEnv.
                .arg("SKIFF_CLIP_ACTIVE=1 RUNCLIP_ACTIVE=1 bash -se")
                .env("SKIFF_CLIP_ACTIVE", "1")
                .stdin(Stdio::piped());
            c
        }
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
    let remote_stdin = if is_remote { child.stdin.take() } else { None };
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

    let stdin_handle = remote_stdin.map(|mut stdin| {
        let mut payload = source.as_bytes().to_vec();
        if !payload.ends_with(b"\n") {
            payload.push(b'\n');
        }
        thread::spawn(move || -> io::Result<()> {
            let res = stdin.write_all(&payload).and_then(|()| stdin.flush());
            drop(stdin);
            res
        })
    });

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
    if let Some(feeder) = stdin_handle {
        // Ignore BrokenPipe if remote exited early (e.g. `exit 0` before reading trailing comments).
        if let Ok(Err(err)) = feeder.join()
            && err.kind() != io::ErrorKind::BrokenPipe
        {
            return Err(format!("failed to send Bash source over SSH: {err}"));
        }
    }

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

    let transcript = format_transcript(
        source,
        &combined,
        exit_code,
        duration_ms,
        options.no_source,
        options.sanitize_urls,
    )?;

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

    Ok(ClipResult {
        exit_code,
        signal,
        duration_ms,
        truncated,
        transcript,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        ClipOptions, ClipTarget, DEFAULT_CLIP_MAX_BYTES, format_transcript, run_clip,
        sanitize_urls, validate_source,
    };
    use clasp::backend::MemoryClipboard;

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
        let md = format_transcript(src, "ok http://a.test", 0, 42, false, true).unwrap();
        assert!(md.starts_with("~~~~~~~~~~~bash\n"));
        assert!(md.contains("[https]://example.com"));
        assert!(md.contains("[http]://a.test"));
        assert!(md.contains("EXIT_CODE: 0"));
        assert!(md.contains("DURATION: 0.042s"));
        assert_eq!(sanitize_urls("https://x"), "[https]://x");
    }

    #[test]
    fn executes_local_bash_with_exact_aggregate_limit_and_chronological_order() {
        let clip = MemoryClipboard::default();
        let opts = ClipOptions {
            target: ClipTarget::Local,
            no_source: false,
            sanitize_urls: false,
            copy_to_clipboard: true,
            live_stream: false,
            print_transcript: false,
            max_bytes: DEFAULT_CLIP_MAX_BYTES,
        };
        let res = run_clip(
            "printf 'first\\n' >&2; sleep 0.02; printf 'second\\n'",
            &opts,
            Some(&clip),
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
        let tiny = run_clip("printf '1234567890'", &tiny_opts, None).expect("tiny cap");
        assert!(tiny.truncated);
        assert!(tiny.transcript.contains("12345"));
        assert!(!tiny.transcript.contains("123456"));
    }

    #[test]
    fn reports_signal_exit_code_as_128_plus_signal() {
        let opts = ClipOptions {
            target: ClipTarget::Local,
            no_source: true,
            sanitize_urls: false,
            copy_to_clipboard: false,
            live_stream: false,
            print_transcript: false,
            max_bytes: DEFAULT_CLIP_MAX_BYTES,
        };
        let res = run_clip("kill -TERM $$", &opts, None).expect("signal run");
        assert_eq!(res.exit_code, 143);
        assert_eq!(res.signal, Some(15));
    }
}
