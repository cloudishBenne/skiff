use crate::process::{ChildReapGuard, ChildWaitError};
use crate::protocol::{ClaspError, MAX_OPEN_URL_BYTES};
use std::env;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Wall-clock deadline for the local OS URL opener subprocess so a hung browser launcher
/// can never stall the Clasp broker.
pub const OPENER_TIMEOUT: Duration = Duration::from_secs(10);

/// Abstract local URL opener (OS browser launcher or deterministic test double).
pub trait UrlOpener: Send + Sync {
    /// Opens `url` directly via `argv` without invoking a shell.
    ///
    /// # Errors
    /// Returns a diagnostic message that MUST NOT embed raw URL query/fragment parameters.
    fn open(&self, url: &str) -> Result<(), String>;

    /// Human-readable backend name (e.g. `"termux-open-url"`, `"xdg-open"`, `"open"`).
    fn name(&self) -> &'static str;
}

/// Deterministic in-memory URL opener recording every opened URL verbatim for unit tests.
#[derive(Debug, Default)]
pub struct RecordingUrlOpener {
    opened: Mutex<Vec<String>>,
    fail_with: Option<String>,
}

impl RecordingUrlOpener {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn failing(reason: impl Into<String>) -> Self {
        Self {
            opened: Mutex::new(Vec::new()),
            fail_with: Some(reason.into()),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<String> {
        self.opened
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl UrlOpener for RecordingUrlOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        if let Some(reason) = &self.fail_with {
            return Err(reason.clone());
        }
        let mut guard = self
            .opened
            .lock()
            .map_err(|_| "recording opener lock poisoned".to_owned())?;
        guard.push(url.to_owned());
        Ok(())
    }

    fn name(&self) -> &'static str {
        "recording"
    }
}

/// Validates a URL for remote-to-local `clasp open` dispatch (fail-closed).
///
/// Allowed exclusively:
/// 1. `https://<valid-host>[:<port>][/<path>...]` (valid non-empty host, optional port `1..=65535`).
/// 2. Loopback HTTP: `http://127.0.0.1:<port>[/...]`, `http://localhost:<port>[/...]`, or
///    `http://[::1]:<port>[/...]` with an explicit port `1..=65535`.
///
/// Strictly rejects empty/oversized (> 4096 bytes) URLs, leading `-`, whitespace, ASCII/Unicode
/// control characters, Unicode Bidi/line-separator characters, backslashes `\`, userinfo
/// (`user[:pass]@host`), non-allowlisted schemes (`file://`, `javascript:`, `data:`, `intent:`,
/// `content:`, `ssh:`, `tel:`, etc.), non-loopback `http://`, and loopback `http://` without port.
///
/// # Errors
/// Returns [`ClaspError::InvalidUrl`] describing why the URL was rejected (without echoing secrets).
pub fn validate_open_url(url: &str) -> Result<(), ClaspError> {
    if url.is_empty() {
        return Err(ClaspError::InvalidUrl("URL must not be empty".to_owned()));
    }
    if url.len() > MAX_OPEN_URL_BYTES {
        return Err(ClaspError::InvalidUrl(format!(
            "URL exceeds maximum length of {MAX_OPEN_URL_BYTES} bytes"
        )));
    }
    if url.starts_with('-') {
        return Err(ClaspError::InvalidUrl(
            "URL must not start with '-'".to_owned(),
        ));
    }
    for ch in url.chars() {
        if ch == '\\' || ch.is_whitespace() || ch.is_control() || is_disallowed_unicode_format(ch) {
            return Err(ClaspError::InvalidUrl(
                "URL contains disallowed whitespace, control, backslash, or bidi character"
                    .to_owned(),
            ));
        }
    }

    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(ClaspError::InvalidUrl(
            "URL must use explicit https:// or loopback http://<host>:<port> scheme".to_owned(),
        ));
    };

    let is_https = match scheme {
        "https" => true,
        "http" => false,
        _ => {
            return Err(ClaspError::InvalidUrl(
                "unsupported URL scheme (only https:// and loopback http://<host>:<port> allowed)"
                    .to_owned(),
            ));
        }
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(ClaspError::InvalidUrl(
            "URL authority must not be empty".to_owned(),
        ));
    }
    if authority.contains('@') {
        return Err(ClaspError::InvalidUrl(
            "URL userinfo (user@host) is forbidden".to_owned(),
        ));
    }

    let (host, port) = split_authority(authority)?;
    if is_https {
        validate_https_host(host)?;
    } else {
        if port.is_none() {
            return Err(ClaspError::InvalidUrl(
                "loopback http:// URL requires an explicit port (1..=65535)".to_owned(),
            ));
        }
        validate_loopback_http_host(host)?;
    }

    Ok(())
}

/// Returns `true` for Unicode Bidi overrides/isolates, line/paragraph separators, and zero-width
/// formatters that can spoof URLs or split log lines.
const fn is_disallowed_unicode_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{0085}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn parse_strict_port(raw: &str) -> Result<u16, ClaspError> {
    if raw.is_empty() || raw.len() > 5 || raw.starts_with('0') {
        return Err(ClaspError::InvalidUrl(
            "invalid URL port (expected 1..=65535 without leading zeros)".to_owned(),
        ));
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ClaspError::InvalidUrl(
            "URL port must contain ASCII digits only".to_owned(),
        ));
    }
    let port = raw
        .parse::<u16>()
        .map_err(|_| ClaspError::InvalidUrl("URL port out of range (1..=65535)".to_owned()))?;
    if port == 0 {
        return Err(ClaspError::InvalidUrl(
            "URL port must be 1..=65535".to_owned(),
        ));
    }
    Ok(port)
}

fn split_authority(authority: &str) -> Result<(&str, Option<u16>), ClaspError> {
    if authority.starts_with('[') {
        let Some((bracketed, rest)) = authority.split_once(']') else {
            return Err(ClaspError::InvalidUrl(
                "unclosed IPv6 literal bracket in URL authority".to_owned(),
            ));
        };
        let host_with_brackets = &authority[..=bracketed.len()];
        let port = if rest.is_empty() {
            None
        } else if let Some(port_raw) = rest.strip_prefix(':') {
            Some(parse_strict_port(port_raw)?)
        } else {
            return Err(ClaspError::InvalidUrl(
                "unexpected characters after IPv6 literal in URL authority".to_owned(),
            ));
        };
        return Ok((host_with_brackets, port));
    }

    if authority.contains(['[', ']']) {
        return Err(ClaspError::InvalidUrl(
            "unexpected bracket in non-IPv6 URL authority".to_owned(),
        ));
    }

    if let Some((host, port_raw)) = authority.split_once(':') {
        if port_raw.contains(':') {
            return Err(ClaspError::InvalidUrl(
                "multiple colons in URL authority (bracket IPv6 literals)".to_owned(),
            ));
        }
        let port = parse_strict_port(port_raw)?;
        Ok((host, Some(port)))
    } else {
        Ok((authority, None))
    }
}

fn validate_loopback_http_host(host: &str) -> Result<(), ClaspError> {
    if matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        Ok(())
    } else {
        Err(ClaspError::InvalidUrl(
            "http:// is restricted strictly to loopback hosts (127.0.0.1, localhost, [::1])"
                .to_owned(),
        ))
    }
}

fn validate_https_host(host: &str) -> Result<(), ClaspError> {
    if host.is_empty() || host.len() > 253 {
        return Err(ClaspError::InvalidUrl("invalid HTTPS host".to_owned()));
    }

    if let Some(ipv6_raw) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let addr = ipv6_raw
            .parse::<Ipv6Addr>()
            .map_err(|_| ClaspError::InvalidUrl("invalid IPv6 literal in HTTPS URL".to_owned()))?;
        if addr.is_unspecified() {
            return Err(ClaspError::InvalidUrl(
                "unspecified IPv6 address [::] is forbidden".to_owned(),
            ));
        }
        return Ok(());
    }

    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(ClaspError::InvalidUrl(
            "malformed hostname in HTTPS URL".to_owned(),
        ));
    }

    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() == 4
        && labels
            .iter()
            .all(|lbl| !lbl.is_empty() && lbl.bytes().all(|b| b.is_ascii_digit()))
    {
        // Reject leading zeros (e.g. `0177.0.0.1`) to avoid octal IPv4 parser divergence.
        if labels
            .iter()
            .any(|lbl| lbl.len() > 1 && lbl.starts_with('0'))
        {
            return Err(ClaspError::InvalidUrl(
                "leading zeros in IPv4 literal are forbidden".to_owned(),
            ));
        }
        let addr = host
            .parse::<Ipv4Addr>()
            .map_err(|_| ClaspError::InvalidUrl("invalid IPv4 address in HTTPS URL".to_owned()))?;
        if addr.is_unspecified() {
            return Err(ClaspError::InvalidUrl(
                "unspecified IPv4 address 0.0.0.0 is forbidden".to_owned(),
            ));
        }
        return Ok(());
    }

    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(ClaspError::InvalidUrl(
                "invalid hostname label length in HTTPS URL".to_owned(),
            ));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(ClaspError::InvalidUrl(
                "hostname label must start and end with alphanumeric character".to_owned(),
            ));
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ClaspError::InvalidUrl(
                "hostname contains disallowed characters".to_owned(),
            ));
        }
    }

    // Reject purely numeric TLD / decimal-encoded IP tricks like `https://2130706433/`.
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(ClaspError::InvalidUrl(
            "numeric-only TLD / decimal IP host is forbidden".to_owned(),
        ));
    }

    Ok(())
}

/// Returns the allowlisted scheme (`"https"` or `"http"`) for a validated URL, or `None` if
/// invalid. Never exposes host, subdomain, path, query, fragment, or userinfo.
#[must_use]
pub fn open_url_scheme(url: &str) -> Option<&'static str> {
    if validate_open_url(url).is_err() {
        return None;
    }
    if url.starts_with("https://") {
        Some("https")
    } else if url.starts_with("http://") {
        Some("http")
    } else {
        None
    }
}

/// Returns a safe human-readable label for a validated URL without echoing any token-bearing
/// component (no subdomain, host, path, query, fragment, or userinfo).
#[must_use]
pub fn open_url_human_label(url: &str) -> &'static str {
    match open_url_scheme(url) {
        Some("https") => "validated HTTPS URL",
        Some("http") => "validated loopback HTTP URL",
        _ => "redacted URL",
    }
}

/// Redacts a URL to a fixed scheme-only placeholder so secret tokens in subdomains, paths
/// (e.g. magic links like `/verify/<token>`), queries, fragments, or userinfo can NEVER leak
/// into logs, stderr, or `--json` output.
///
/// Examples:
/// - `https://tenant-secret.example.com/verify/MAGIC?code=123#frag` -> `https://[redacted]`
/// - `http://127.0.0.1:53682/callback?code=123` -> `http://[loopback-redacted]`
/// - invalid/unknown input -> `[redacted-url]`
#[must_use]
pub fn redact_url_for_log(url: &str) -> String {
    match open_url_scheme(url) {
        Some("https") => "https://[redacted]".to_owned(),
        Some("http") => "http://[loopback-redacted]".to_owned(),
        _ => "[redacted-url]".to_owned(),
    }
}

/// Native OS URL opener invoking `termux-open-url`, `xdg-open`, or macOS `open` directly via `argv`.
pub struct CommandUrlOpener {
    program: &'static str,
    timeout: Duration,
}

impl CommandUrlOpener {
    #[must_use]
    pub const fn new(program: &'static str, timeout: Duration) -> Self {
        Self { program, timeout }
    }
}

impl UrlOpener for CommandUrlOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        // Defense-in-depth: re-verify URL policy right before process spawn.
        validate_open_url(url).map_err(|err| err.to_string())?;

        let deadline = Instant::now() + self.timeout;
        let child = Command::new(self.program)
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| format!("failed to spawn {}: {err}", self.program))?;
        let mut guard = ChildReapGuard::new(child);
        match guard.wait_until(deadline) {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => Err(format!("{} exited with {status}", self.program)),
            Err(ChildWaitError::AlreadyReaped) => {
                Err(format!("{} child already reaped", self.program))
            }
            Err(ChildWaitError::TimedOut) => Err(format!("{} timed out", self.program)),
            Err(ChildWaitError::Io(err)) => Err(format!("failed polling {}: {err}", self.program)),
        }
    }

    fn name(&self) -> &'static str {
        self.program
    }
}

fn command_exists(program: &str) -> bool {
    if program.contains('/') {
        return Path::new(program).is_file();
    }
    env::var_os("PATH")
        .is_some_and(|paths| env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
}

/// Detects the native OS URL opener (`termux-open-url` on Android/Termux, `open` on macOS,
/// `xdg-open` on Linux).
///
/// # Errors
/// Returns [`ClaspError::OpenerFailed`] when no supported opener binary exists in `PATH`.
pub fn detect_opener() -> Result<Box<dyn UrlOpener>, ClaspError> {
    if env::var_os("TERMUX_VERSION").is_some() && command_exists("termux-open-url") {
        return Ok(Box::new(CommandUrlOpener::new(
            "termux-open-url",
            OPENER_TIMEOUT,
        )));
    }
    #[cfg(target_os = "macos")]
    {
        if command_exists("open") {
            return Ok(Box::new(CommandUrlOpener::new("open", OPENER_TIMEOUT)));
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        if command_exists("termux-open-url") {
            return Ok(Box::new(CommandUrlOpener::new(
                "termux-open-url",
                OPENER_TIMEOUT,
            )));
        }
        if command_exists("xdg-open") {
            return Ok(Box::new(CommandUrlOpener::new("xdg-open", OPENER_TIMEOUT)));
        }
    }
    Err(ClaspError::OpenerFailed(
        "no supported URL opener found in PATH (need termux-open-url, xdg-open, or macOS open)"
            .to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        CommandUrlOpener, RecordingUrlOpener, UrlOpener, open_url_human_label, open_url_scheme,
        redact_url_for_log, validate_open_url,
    };
    use crate::protocol::MAX_OPEN_URL_BYTES;
    use std::time::{Duration, Instant};

    #[test]
    fn allows_valid_https_and_loopback_http_with_explicit_port() {
        for valid in [
            "https://example.com",
            "https://example.com/",
            "https://accounts.example.com/oauth2/authorize?client_id=abc&redirect_uri=http%3A%2F%2F127.0.0.1%3A53682%2Fcb&state=xyz#frag",
            "https://sub-1.example.org:8443/path/to/login",
            "https://localhost:8443/callback",
            "https://192.0.2.10:8443/app",
            "https://[::1]:8443/app",
            "http://127.0.0.1:53682/callback?code=123",
            "http://127.0.0.1:1/",
            "http://127.0.0.1:65535",
            "http://localhost:8080/auth/callback",
            "http://[::1]:53682/callback",
        ] {
            assert!(
                validate_open_url(valid).is_ok(),
                "expected valid URL to pass: {valid:?}"
            );
        }
    }

    #[test]
    fn rejects_dangerous_schemes_userinfo_non_loopback_http_and_tricks() {
        let oversized = format!("https://example.com/{}", "a".repeat(MAX_OPEN_URL_BYTES));
        for bad in [
            "",
            "-https://example.com",
            "--option",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "intent://scan/#Intent;scheme=zxing;end",
            "content://com.android.contacts/contacts",
            "ssh://example.com",
            "tel:+1234567890",
            "HTTPS://example.com/",
            "HTTP://127.0.0.1:8080/",
            // Non-loopback HTTP & loopback tricks
            "http://example.com/",
            "http://example.com:8080/",
            "http://localhost.evil.com:8080/",
            "http://127.0.0.1.evil.com:8080/",
            "http://127.0.0.1/",
            "http://localhost/callback",
            "http://[::1]/callback",
            "http://0.0.0.0:8080/",
            "http://127.0.0.2:8080/",
            "http://127.0.0.1:0/",
            "http://127.0.0.1:08080/",
            "http://127.0.0.1:65536/",
            "http://[0:0:0:0:0:0:0:1]:8080/",
            "http://[::ffff:127.0.0.1]:8080/",
            // Userinfo phishing / parser divergence
            "https://user@example.com/",
            "https://user:pass@example.com/path",
            "http://127.0.0.1@evil.com:8080/",
            "https://example.com@evil.com/",
            // Control chars, whitespace, backslashes, Unicode Bidi/line separators
            "https://example.com/foo bar",
            "https://example.com/\nhttps://evil.com",
            "https://example.com/\r\n",
            "https://example.com/\t",
            "https://example.com/\0",
            "https://example.com/\x7f",
            "https://example.com\\evil.com",
            "https://example.com/\u{202E}evil",
            "https://example.com/\u{2028}evil",
            "https://example.com/\u{2066}evil",
            // Malformed hosts / decimal & octal IPs / unspecified
            "https://",
            "https:///path",
            "https://0.0.0.0/",
            "https://[::]/",
            "https://2130706433/",
            "https://0177.0.0.1/",
            "https://-bad.example.com/",
            "https://bad-.example.com/",
            "https://a..b.example.com/",
            "https://example.com:0/",
            "https://example.com:99999/",
            oversized.as_str(),
        ] {
            assert!(
                validate_open_url(bad).is_err(),
                "expected invalid URL to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn redact_url_for_log_hides_subdomain_path_query_fragment_userinfo_and_controls() {
        let magic_link = "https://sub-secret-tok.example.com/verify/PATH_SECRET_999?code=QUERY_SECRET&state=XYZ#FRAG_SECRET";
        let redacted_https = redact_url_for_log(magic_link);
        assert_eq!(redacted_https, "https://[redacted]");
        assert_eq!(open_url_scheme(magic_link), Some("https"));
        assert_eq!(open_url_human_label(magic_link), "validated HTTPS URL");
        for secret in [
            "sub-secret-tok",
            "example.com",
            "verify",
            "PATH_SECRET_999",
            "QUERY_SECRET",
            "FRAG_SECRET",
        ] {
            assert!(
                !redacted_https.contains(secret),
                "redacted HTTPS string leaked {secret:?}: {redacted_https:?}"
            );
        }

        let loopback = "http://127.0.0.1:53682/cb/LOOPBACK_SECRET?code=12345#frag";
        let redacted_http = redact_url_for_log(loopback);
        assert_eq!(redacted_http, "http://[loopback-redacted]");
        assert_eq!(open_url_scheme(loopback), Some("http"));
        assert_eq!(
            open_url_human_label(loopback),
            "validated loopback HTTP URL"
        );
        assert!(!redacted_http.contains("LOOPBACK_SECRET"));
        assert!(!redacted_http.contains("53682"));
        assert!(!redacted_http.contains("12345"));

        // Invalid / unvalidated inputs with userinfo or ANSI escapes never leak anything
        let bad_userinfo = "https://user:USER_PASS_SECRET@example.com/p?k=v";
        assert_eq!(redact_url_for_log(bad_userinfo), "[redacted-url]");
        assert!(!redact_url_for_log(bad_userinfo).contains("USER_PASS_SECRET"));

        let bad_ansi = "https://example.com/a\x1b[31m?tok=1";
        assert_eq!(redact_url_for_log(bad_ansi), "[redacted-url]");
        assert!(!redact_url_for_log(bad_ansi).contains('\x1b'));
    }

    #[test]
    fn recording_opener_records_exact_url_and_command_opener_enforces_timeout() {
        let rec = RecordingUrlOpener::new();
        let url = "https://auth.example.com/login?code=abc&state=123";
        rec.open(url).expect("record ok");
        assert_eq!(rec.snapshot(), vec![url.to_owned()]);

        let started = Instant::now();
        let hung = CommandUrlOpener::new("sleep", Duration::from_millis(120));
        // `sleep` rejects non-numeric URL quickly or times out if given a slow wrapper;
        // verify non-zero exit is surfaced without echoing URL query secrets.
        let err = hung.open(url).unwrap_err();
        assert!(
            !err.contains("code=abc"),
            "error must not leak URL query: {err}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[test]
    fn command_opener_wakes_promptly_with_grandchild_and_kills_hung_launcher() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let fast_script = dir.path().join("fast-open.sh");
        fs::write(
            &fast_script,
            "#!/bin/sh\n(sleep 5 >/dev/null 2>&1 &)\nexit 0\n",
        )
        .expect("write fast script");
        fs::set_permissions(&fast_script, fs::Permissions::from_mode(0o700)).expect("chmod");

        let hung_script = dir.path().join("hung-open.sh");
        fs::write(
            &hung_script,
            "#!/bin/sh\n(sleep 5 >/dev/null 2>&1 &)\nexec sleep 5\n",
        )
        .expect("write hung script");
        fs::set_permissions(&hung_script, fs::Permissions::from_mode(0o700)).expect("chmod");

        let url = "https://auth.example.com/login?token=SECRET_VALUE";

        let fast_path: &'static str = Box::leak(
            fast_script
                .to_str()
                .expect("utf8 path")
                .to_owned()
                .into_boxed_str(),
        );
        let fast = CommandUrlOpener::new(fast_path, Duration::from_secs(2));
        let started = Instant::now();
        fast.open(url).expect("fast opener should succeed");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "opener must not hang on background grandchild; elapsed {:?}",
            started.elapsed()
        );

        let hung_path: &'static str = Box::leak(
            hung_script
                .to_str()
                .expect("utf8 path")
                .to_owned()
                .into_boxed_str(),
        );
        let hung = CommandUrlOpener::new(hung_path, Duration::from_millis(80));
        let started = Instant::now();
        let err = hung.open(url).unwrap_err();
        assert!(err.contains("timed out"), "expected timeout error: {err}");
        assert!(
            !err.contains("SECRET_VALUE"),
            "timeout error must not leak URL query: {err}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "hung opener must be killed promptly at deadline; elapsed {:?}",
            started.elapsed()
        );
    }
}
