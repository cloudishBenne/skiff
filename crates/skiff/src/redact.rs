//! Deterministic, zero-dependency secret redaction safety net for `skiff clip` transcripts.
//!
//! Redacts only unambiguous high-confidence secret formats (private key blocks, Bech32-verified
//! Classic & Post-Quantum age keys, known token prefixes, `Authorization: Bearer` headers,
//! context-bound AWS secret/session credentials, and JWTs) without touching Git SHAs,
//! SHA-256 digests, UUIDs, public certificates, file paths, or ordinary Base64 output.

// Keep PEM marker halves split so public-repository key-material scanners never flag this module.
const PEM_BEGIN_PREFIX: &str = "-----BEGIN ";
const PEM_END_PREFIX: &str = "-----END ";
const PEM_SUFFIX_KEY: &str = "PRIVATE KEY-----";
const PEM_SUFFIX_PGP: &str = "PRIVATE KEY BLOCK-----";

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const AGE_MIN_DATA_CHARS: usize = 58; // 32-byte key => 52 data chars + 6 checksum chars

/// Scans `text` in linear time and redacts unambiguous secret formats, returning
/// `(redacted_text, redaction_count)`.
#[must_use]
pub fn redact_secrets(text: &str) -> (String, usize) {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0_usize;
    let mut count = 0_usize;

    while i < bytes.len() {
        // 1. Multi-line Private Key blocks (complete or truncated to EOF).
        if bytes[i] == b'-'
            && let Some(end_idx) = match_private_key_block(text, i)
        {
            out.push_str("[REDACTED:private-key]");
            count += 1;
            i = end_idx;
            continue;
        }

        // 2. HTTP `Authorization: Bearer <token>` header (preserves prefix, redacts token only).
        if matches!(bytes[i], b'A' | b'a')
            && is_left_boundary(bytes, i)
            && let Some((prefix_end, token_end)) = match_bearer_header(text, i)
            && let Some(prefix) = text.get(i..prefix_end)
        {
            out.push_str(prefix);
            out.push_str("[REDACTED:bearer]");
            count += 1;
            i = token_end;
            continue;
        }

        // 3. Context-bound AWS secret / session credentials (preserves key/separator/quotes).
        if bytes[i] == b'A'
            && is_left_boundary(bytes, i)
            && let Some((val_start, val_end, label)) = match_aws_env_assignment(text, i)
            && let Some(prefix) = text.get(i..val_start)
        {
            out.push_str(prefix);
            out.push_str("[REDACTED:");
            out.push_str(label);
            out.push(']');
            count += 1;
            i = val_end;
            continue;
        }

        // 4. Unambiguous prefixed secret tokens & JWTs at token boundaries.
        if is_left_boundary(bytes, i)
            && let Some((end_idx, label)) = match_prefixed_token(text, i)
        {
            out.push_str("[REDACTED:");
            out.push_str(label);
            out.push(']');
            count += 1;
            i = end_idx;
            continue;
        }

        // Advance cleanly by one UTF-8 scalar value. Every matcher returns an end index just past
        // an ASCII byte, so `i` stays on a char boundary; `get` keeps that invariant panic-free.
        if let Some(ch) = text.get(i..).and_then(|tail| tail.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    (out, count)
}

/// Byte-level, case-insensitive ASCII prefix test at `idx`.
///
/// Works on raw bytes so it never slices a `&str` inside a multi-byte UTF-8 scalar value
/// (issue #73): a non-ASCII byte simply fails the comparison against the ASCII pattern.
fn starts_with_ignore_ascii_case(bytes: &[u8], idx: usize, pattern: &[u8]) -> bool {
    idx.checked_add(pattern.len())
        .and_then(|end| bytes.get(idx..end))
        .is_some_and(|window| window.eq_ignore_ascii_case(pattern))
}

fn is_left_boundary(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-')
}

fn is_right_word_boundary(bytes: &[u8], idx: usize) -> bool {
    if idx >= bytes.len() {
        return true;
    }
    let next = bytes[idx];
    !(next.is_ascii_alphanumeric() || next == b'_')
}

/// Checks if `text[start..]` starts with a PEM private-key header and returns the end
/// index of the header line (past the trailing `-----`).
fn match_pem_header(text: &str, start: usize, prefix: &str) -> Option<usize> {
    let rest = text.get(start..)?;
    let after_prefix = rest.strip_prefix(prefix)?;
    // Header label must stay on a single line and contain only `[A-Z0-9 ]*` before the suffix.
    let line_end = after_prefix
        .find(['\n', '\r'])
        .unwrap_or(after_prefix.len());
    let line = &after_prefix[..line_end];

    for suffix in [PEM_SUFFIX_KEY, PEM_SUFFIX_PGP] {
        if let Some(label_end) = line.find(suffix) {
            let label = &line[..label_end];
            if label
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
            {
                return Some(start + prefix.len() + label_end + suffix.len());
            }
        }
    }
    None
}

/// Matches a complete or truncated multi-line private key block starting at `start`.
fn match_private_key_block(text: &str, start: usize) -> Option<usize> {
    let begin_end = match_pem_header(text, start, PEM_BEGIN_PREFIX)?;
    let mut search = begin_end;
    while let Some(rel) = text
        .get(search..)
        .and_then(|tail| tail.find(PEM_END_PREFIX))
    {
        let candidate = search + rel;
        if let Some(end_marker_end) = match_pem_header(text, candidate, PEM_END_PREFIX) {
            return Some(end_marker_end);
        }
        search = candidate + PEM_END_PREFIX.len();
    }
    // Truncated / incomplete private key block: redact through end of text (fail-closed).
    Some(text.len())
}

/// Matches `Authorization:\s*Bearer\s+\S{12,}` (case-insensitive header/scheme).
/// Returns `(token_start, token_end)` so the caller retains the header prefix.
fn match_bearer_header(text: &str, start: usize) -> Option<(usize, usize)> {
    const HEADER: &[u8] = b"authorization:";
    const SCHEME: &[u8] = b"bearer";
    let bytes = text.as_bytes();
    if !starts_with_ignore_ascii_case(bytes, start, HEADER) {
        return None;
    }
    let mut idx = start + HEADER.len();
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    if !starts_with_ignore_ascii_case(bytes, idx, SCHEME) {
        return None;
    }
    idx += SCHEME.len();
    let ws_start = idx;
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    if idx == ws_start {
        return None;
    }
    let token_start = idx;
    while idx < bytes.len() && is_bearer_token_byte(bytes[idx]) {
        idx += 1;
    }
    if idx - token_start >= 12 {
        Some((token_start, idx))
    } else {
        None
    }
}

/// Matches context-bound `AWS_SECRET_ACCESS_KEY` or `AWS_SESSION_TOKEN` assignments
/// (`KEY=value`, `KEY: "value"`, etc.), returning `(val_start, val_end, label)`.
fn match_aws_env_assignment(text: &str, start: usize) -> Option<(usize, usize, &'static str)> {
    let rest = text.get(start..)?;
    let (key_len, min_val_len, pred, label): (usize, usize, fn(u8) -> bool, &'static str) =
        if rest.starts_with("AWS_SECRET_ACCESS_KEY") {
            (21, 32, is_aws_secret_char, "aws-secret")
        } else if rest.starts_with("AWS_SESSION_TOKEN") {
            (17, 20, is_aws_session_char, "aws-session-token")
        } else {
            return None;
        };

    let bytes = text.as_bytes();
    let mut idx = start + key_len;
    // Key must end cleanly before separator/whitespace.
    if idx < bytes.len() && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_') {
        return None;
    }
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    if !matches!(bytes.get(idx), Some(b'=' | b':')) {
        return None;
    }
    idx += 1;
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    // Optional opening quote stays visible in the prefix.
    if matches!(bytes.get(idx), Some(b'\'' | b'"')) {
        idx += 1;
    }
    let val_start = idx;
    let val_end = take_while(bytes, val_start, pred);
    if val_end - val_start >= min_val_len {
        Some((val_start, val_end, label))
    } else {
        None
    }
}

const fn is_bearer_token_byte(b: u8) -> bool {
    b > 0x20
        && b < 0x7f
        && !matches!(
            b,
            b'\'' | b'"' | b'`' | b',' | b';' | b')' | b']' | b'}' | b'>' | b'<'
        )
}

fn take_while(bytes: &[u8], start: usize, pred: fn(u8) -> bool) -> usize {
    let mut idx = start;
    while idx < bytes.len() && pred(bytes[idx]) {
        idx += 1;
    }
    idx
}

const fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

const fn is_alnum_underscore(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn is_url_safe_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

const fn is_google_oauth_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

const fn is_upper_alnum(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

const fn is_slack_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

const fn is_aws_secret_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'=')
}

const fn is_aws_session_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'=' | b'_' | b'-')
}

fn bech32_char_value(byte: u8, uppercase_only: bool) -> Option<u8> {
    if uppercase_only && byte.is_ascii_lowercase() {
        return None;
    }
    if !uppercase_only && byte.is_ascii_uppercase() {
        return None;
    }
    let lower = byte.to_ascii_lowercase();
    BECH32_CHARSET
        .iter()
        .position(|&c| c == lower)
        .and_then(|pos| u8::try_from(pos).ok())
}

fn bech32_polymod(values: &[u8]) -> u32 {
    #[allow(clippy::unreadable_literal)]
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk = 1_u32;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (bit, &g) in GEN.iter().enumerate() {
            if ((top >> bit) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn verify_bech32_checksum(hrp_lower: &str, data: &[u8]) -> bool {
    let mut values = Vec::with_capacity(hrp_lower.len() * 2 + 1 + data.len());
    for b in hrp_lower.bytes() {
        values.push(b >> 5);
    }
    values.push(0);
    for b in hrp_lower.bytes() {
        values.push(b & 31);
    }
    values.extend_from_slice(data);
    let polymod = bech32_polymod(&values);
    polymod == BECH32_CONST || polymod == BECH32M_CONST
}

/// Matches Bech32-verified Classic (`AGE-SECRET-KEY-1...`) and Post-Quantum
/// (`AGE-SECRET-KEY-PQ-1...`) age secret keys (uniform uppercase or lowercase).
fn match_age_secret_key(text: &str, start: usize) -> Option<usize> {
    let rest = text.get(start..)?;
    let (prefix_len, hrp_lower, uppercase_only) = if rest.starts_with("AGE-SECRET-KEY-PQ-1") {
        (19, "age-secret-key-pq-", true)
    } else if rest.starts_with("age-secret-key-pq-1") {
        (19, "age-secret-key-pq-", false)
    } else if rest.starts_with("AGE-SECRET-KEY-1") {
        (16, "age-secret-key-", true)
    } else if rest.starts_with("age-secret-key-1") {
        (16, "age-secret-key-", false)
    } else {
        return None;
    };

    let bytes = text.as_bytes();
    let data_start = start + prefix_len;
    let mut idx = data_start;
    let mut data_vals = Vec::new();
    while idx < bytes.len() {
        if let Some(v) = bech32_char_value(bytes[idx], uppercase_only) {
            data_vals.push(v);
            idx += 1;
        } else {
            break;
        }
    }
    if data_vals.len() < AGE_MIN_DATA_CHARS || !is_right_word_boundary(bytes, idx) {
        return None;
    }
    if verify_bech32_checksum(hrp_lower, &data_vals) {
        Some(idx)
    } else {
        None
    }
}

fn match_prefixed_token(text: &str, start: usize) -> Option<(usize, &'static str)> {
    let rest = text.get(start..)?;
    let bytes = text.as_bytes();

    // Classic & Post-Quantum age secret keys (Bech32-verified)
    if (rest.starts_with("AGE-SECRET-KEY-") || rest.starts_with("age-secret-key-"))
        && let Some(end) = match_age_secret_key(text, start)
    {
        return Some((end, "age-key"));
    }

    // GitHub classic + fine-grained PATs
    for pfx in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        if rest.starts_with(pfx) {
            let end = take_while(bytes, start + pfx.len(), is_alnum);
            if end - (start + pfx.len()) >= 20 {
                return Some((end, "github-token"));
            }
        }
    }
    if rest.starts_with("github_pat_") {
        let end = take_while(bytes, start + 11, is_alnum_underscore);
        if end - (start + 11) >= 20 {
            return Some((end, "github-token"));
        }
    }

    // GitLab PAT: glpat-[A-Za-z0-9_-]{20,}
    if rest.starts_with("glpat-") {
        let end = take_while(bytes, start + 6, is_url_safe_token);
        if end - (start + 6) >= 20 {
            return Some((end, "gitlab-token"));
        }
    }

    // Google API Key: AIza[0-9A-Za-z_-]{35}
    if rest.starts_with("AIza") {
        let end = take_while(bytes, start + 4, is_url_safe_token);
        if end - (start + 4) == 35 {
            return Some((end, "google-api-key"));
        }
    }

    // Google OAuth access token: ya29\.[0-9A-Za-z._-]{20,}
    if rest.starts_with("ya29.") {
        let end = take_while(bytes, start + 5, is_google_oauth_char);
        if end - (start + 5) >= 20 {
            return Some((end, "google-oauth"));
        }
    }

    // OpenAI / Anthropic API keys
    if rest.starts_with("sk-proj-") {
        let end = take_while(bytes, start + 8, is_url_safe_token);
        if end - (start + 8) >= 20 {
            return Some((end, "api-key"));
        }
    }
    if rest.starts_with("sk-ant-") {
        let end = take_while(bytes, start + 7, is_url_safe_token);
        if end - (start + 7) >= 20 {
            return Some((end, "api-key"));
        }
    }
    if rest.starts_with("sk-") {
        let end = take_while(bytes, start + 3, is_alnum);
        if end - (start + 3) >= 32 && is_right_word_boundary(bytes, end) {
            return Some((end, "api-key"));
        }
    }

    // Slack tokens: xox[baprse]-..., xoxe.xox[baprs]-..., xapp-...
    if let Some(end) = match_slack_token(rest, bytes, start) {
        return Some((end, "slack-token"));
    }

    // AWS Access Key ID: AKIA[0-9A-Z]{16}
    if rest.starts_with("AKIA") {
        let end = take_while(bytes, start + 4, is_upper_alnum);
        if end - (start + 4) == 16 && is_right_word_boundary(bytes, end) {
            return Some((end, "aws-key"));
        }
    }

    // JWT: eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}
    if rest.starts_with("eyJ")
        && let Some(end) = match_jwt(bytes, start)
    {
        return Some((end, "jwt"));
    }

    None
}

fn match_slack_token(rest: &str, bytes: &[u8], start: usize) -> Option<usize> {
    if rest.starts_with("xapp-") {
        let end = take_while(bytes, start + 5, is_slack_char);
        if end - (start + 5) >= 10 {
            return Some(end);
        }
    }
    if rest.len() >= 20
        && rest.starts_with("xoxe.xox")
        && matches!(bytes[start + 8], b'b' | b'a' | b'p' | b'r' | b's')
        && bytes[start + 9] == b'-'
    {
        let end = take_while(bytes, start + 10, is_slack_char);
        if end - (start + 10) >= 10 {
            return Some(end);
        }
    }
    if rest.len() >= 15
        && rest.starts_with("xox")
        && matches!(bytes[start + 3], b'b' | b'a' | b'p' | b'r' | b's' | b'e')
        && bytes[start + 4] == b'-'
    {
        let end = take_while(bytes, start + 5, is_slack_char);
        if end - (start + 5) >= 10 {
            return Some(end);
        }
    }
    None
}

fn match_jwt(bytes: &[u8], start: usize) -> Option<usize> {
    let seg1_end = take_while(bytes, start + 3, is_url_safe_token);
    if seg1_end - (start + 3) < 10 || bytes.get(seg1_end) != Some(&b'.') {
        return None;
    }
    let seg2_start = seg1_end + 1;
    if bytes.get(seg2_start..seg2_start + 3) != Some(b"eyJ") {
        return None;
    }
    let seg2_end = take_while(bytes, seg2_start + 3, is_url_safe_token);
    if seg2_end - (seg2_start + 3) < 10 || bytes.get(seg2_end) != Some(&b'.') {
        return None;
    }
    let seg3_start = seg2_end + 1;
    let seg3_end = take_while(bytes, seg3_start, is_url_safe_token);
    if seg3_end - seg3_start < 10 {
        return None;
    }
    Some(seg3_end)
}

#[cfg(test)]
mod tests {
    use super::{BECH32_CHARSET, BECH32_CONST, bech32_polymod, redact_secrets};

    fn synthetic_pem(kind: &str, body: &str, closed: bool) -> String {
        let begin = format!("-----BEGIN {kind}PRIVATE KEY-----");
        if closed {
            let end = format!("-----END {kind}PRIVATE KEY-----");
            format!("{begin}\n{body}\n{end}")
        } else {
            format!("{begin}\n{body}")
        }
    }

    /// Encodes a synthetic valid Bech32 age key for testing without embedding real keys.
    fn synthetic_bech32_age_key(hrp_lower: &str, payload_5bit_len: usize) -> String {
        let data: Vec<u8> = (0..payload_5bit_len)
            .map(|i| u8::try_from((i * 7 + 3) % 32).unwrap())
            .collect();
        let mut values = Vec::with_capacity(hrp_lower.len() * 2 + 1 + data.len() + 6);
        for b in hrp_lower.bytes() {
            values.push(b >> 5);
        }
        values.push(0);
        for b in hrp_lower.bytes() {
            values.push(b & 31);
        }
        values.extend_from_slice(&data);
        values.extend_from_slice(&[0; 6]);
        let polymod = bech32_polymod(&values) ^ BECH32_CONST;

        let mut out = format!("{}1", hrp_lower.to_ascii_uppercase());
        for &v in &data {
            out.push(char::from(BECH32_CHARSET[usize::from(v)]).to_ascii_uppercase());
        }
        for i in 0..6 {
            let v = ((polymod >> (5 * (5 - i))) & 31) as usize;
            out.push(char::from(BECH32_CHARSET[v]).to_ascii_uppercase());
        }
        out
    }

    #[test]
    fn redacts_complete_and_truncated_private_key_blocks() {
        let complete = format!(
            "before\n{}\nafter",
            synthetic_pem("OPENSSH ", "b3BlbnNzaC1rZXktdjE=", true)
        );
        let (out, n) = redact_secrets(&complete);
        assert_eq!(n, 1);
        assert_eq!(out, "before\n[REDACTED:private-key]\nafter");

        let pgp_begin = ["-----BEGIN PGP ", "PRIVATE KEY BLOCK-----"].concat();
        let pgp_end = ["-----END PGP ", "PRIVATE KEY BLOCK-----"].concat();
        let pgp = format!("start {pgp_begin}\nsecret-lines\n{pgp_end} end");
        let (out_pgp, n_pgp) = redact_secrets(&pgp);
        assert_eq!(n_pgp, 1);
        assert_eq!(out_pgp, "start [REDACTED:private-key] end");

        let truncated = format!(
            "head\n{}",
            synthetic_pem("RSA ", "partial-body-only", false)
        );
        let (out_trunc, n_trunc) = redact_secrets(&truncated);
        assert_eq!(n_trunc, 1);
        assert_eq!(out_trunc, "head\n[REDACTED:private-key]");
    }

    #[test]
    fn redacts_valid_classic_and_pq_age_keys_without_false_positive_on_short_stub() {
        let stub = "marker AGE-SECRET-KEY-1A should stay untouched";
        let (out_stub, n_stub) = redact_secrets(stub);
        assert_eq!(n_stub, 0);
        assert_eq!(out_stub, stub);

        let classic = synthetic_bech32_age_key("age-secret-key-", 52);
        let (out_c, n_c) = redact_secrets(&format!("key={classic}"));
        assert_eq!(n_c, 1);
        assert_eq!(out_c, "key=[REDACTED:age-key]");

        let pq = synthetic_bech32_age_key("age-secret-key-pq-", 103);
        let (out_pq, n_pq) = redact_secrets(&format!("pq={pq}"));
        assert_eq!(n_pq, 1);
        assert_eq!(out_pq, "pq=[REDACTED:age-key]");
    }

    #[test]
    fn redacts_all_supported_token_formats() {
        let age = format!("key={}", synthetic_bech32_age_key("age-secret-key-", 52));
        let gh_classic = format!("tok={}{}", "ghp_", "AbCdEf0123456789GhIjKlMn");
        let gh_pat = format!("pat={}{}", "github_pat_", "11AAAAAA_bbbbbbbbbbbbbbbb");
        let gl = format!("gl={}{}", "glpat-", "abcdef0123456789_-XYZ1");
        let gapi = format!(
            "url=https://example.test/?k={}{}",
            "AIza", "0123456789abcdefghijKLMNOPQRSTuvwxy"
        );
        let goauth = format!("o={}{}", "ya29.", "a0AfH6SMBxExampleTokenValue12345");
        let oai_proj = format!("p={}{}", "sk-proj-", "abcdEFGH0123456789_xyz");
        let ant = format!("a={}{}", "sk-ant-", "api03-abcdEFGH0123456789_xyz");
        let oai_legacy = format!("l={}{}", "sk-", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        let slack = format!("s={}{}", "xoxb-", "1234567890-abcdef123456");
        let aws = format!("aws={}{}", "AKIA", "0123456789ABCDEF");
        let bearer = format!(
            "curl -H \"Authorization: Bearer {}{}\"",
            "secretToken", "Value123456789"
        );
        let jwt = format!(
            "jwt={}.{}.{}",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkV4YW1wbGUifQ",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        );

        let cases = [
            (age, "[REDACTED:age-key]"),
            (gh_classic, "[REDACTED:github-token]"),
            (gh_pat, "[REDACTED:github-token]"),
            (gl, "[REDACTED:gitlab-token]"),
            (gapi, "[REDACTED:google-api-key]"),
            (goauth, "[REDACTED:google-oauth]"),
            (oai_proj, "[REDACTED:api-key]"),
            (ant, "[REDACTED:api-key]"),
            (oai_legacy, "[REDACTED:api-key]"),
            (slack, "[REDACTED:slack-token]"),
            (aws, "[REDACTED:aws-key]"),
            (bearer, "Authorization: Bearer [REDACTED:bearer]\""),
            (jwt, "[REDACTED:jwt]"),
        ];

        for (input, expected_fragment) in cases {
            let (redacted, count) = redact_secrets(&input);
            assert_eq!(
                count, 1,
                "expected 1 redaction for {input:?}, got {redacted:?}"
            );
            assert!(
                redacted.contains(expected_fragment),
                "expected {expected_fragment:?} in {redacted:?}"
            );
        }
    }

    #[test]
    fn redacts_context_bound_aws_secret_and_session_token_only() {
        let sample = format!(
            "export AWS_SECRET_ACCESS_KEY=\"{}{}\"\n\
             AWS_SESSION_TOKEN: {}{}\n\
             AWS_SECRET_ACCESS_KEY=$INHERITED_VAR\n\
             AWS_SECRET_ACCESS_KEY=short\n",
            "wJalrXUtnFEMI/K7MDEN",
            "G/bPxRfiCYEXAMPLEKEY",
            "IQoJb3JpZ2luX2VjEExample",
            "SessionTokenValue12345=="
        );
        let (out, n) = redact_secrets(&sample);
        assert_eq!(n, 2, "got: {out}");
        assert!(out.contains("export AWS_SECRET_ACCESS_KEY=\"[REDACTED:aws-secret]\""));
        assert!(out.contains("AWS_SESSION_TOKEN: [REDACTED:aws-session-token]"));
        assert!(out.contains("AWS_SECRET_ACCESS_KEY=$INHERITED_VAR"));
        assert!(out.contains("AWS_SECRET_ACCESS_KEY=short"));
    }

    #[test]
    fn preserves_git_shas_sha256_uuids_paths_urls_and_normal_base64() {
        let benign = "\
commit a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\n\
sha256 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n\
uuid   550e8400-e29b-41d4-a716-446655440000\n\
path   /home/example/workspace/sk-demo/run.sh\n\
url    https://example.com/api/v1/status?ok=true\n\
b64    SGVsbG8gd29ybGQhIFRoaXMgaXMgbm9ybWFsIGJhc2U2NCBvdXRwdXQu\n\
stub   AGE-SECRET-KEY-1A\n\
-----BEGIN CERTIFICATE-----\n\
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n\
-----END CERTIFICATE-----\n\
umlaut ÄÖÜäöüß ✓ → ! ✗ · ▎\n";

        let (redacted, count) = redact_secrets(benign);
        assert_eq!(count, 0, "benign output must have 0 redactions");
        assert_eq!(redacted, benign);
    }

    #[test]
    fn redacts_all_github_and_slack_prefix_variants() {
        for pfx in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
            let sample = format!("token={pfx}0123456789abcdefghij");
            let (out, n) = redact_secrets(&sample);
            assert_eq!(n, 1, "failed on {pfx}");
            assert_eq!(out, "token=[REDACTED:github-token]");
        }
        for pfx in [
            "xoxb-",
            "xoxa-",
            "xoxp-",
            "xoxr-",
            "xoxs-",
            "xoxe-",
            "xoxe.xoxp-",
            "xapp-",
        ] {
            let sample = format!("slack={pfx}1234567890-abcdef");
            let (out, n) = redact_secrets(&sample);
            assert_eq!(n, 1, "failed on {pfx}");
            assert_eq!(out, "slack=[REDACTED:slack-token]");
        }
    }
    /// Multi-byte symbols from the shared CLI style palette plus German umlauts (issue #73).
    const UTF8_SYMBOLS: [&str; 10] = ["·", "✓", "→", "✗", "▎", "ä", "ö", "ü", "ß", "Ä"];

    #[test]
    fn issue_73_header_probe_never_splits_multibyte_scalar() {
        // Exact #73 shape: 13 ASCII bytes starting with `A` at a word boundary, then a
        // two-byte U+00B7 at bytes 13..15, so the old fixed 14-byte probe ended inside it.
        let panicking = "Authorization\u{00b7} ok \u{2713}";
        assert_eq!(&panicking.as_bytes()[13..15], "\u{00b7}".as_bytes());
        let (out, n) = redact_secrets(panicking);
        assert_eq!((out.as_str(), n), (panicking, 0));

        for sym in UTF8_SYMBOLS {
            for len in 0..=14 {
                let ascii: String = "authorization:".chars().take(len).collect();
                for head in ["A", "a"] {
                    let tail: String = ascii.chars().skip(1).collect();
                    let sample = format!("{sym}{head}{tail}{sym}{sym} bearer{sym}");
                    let (out, n) = redact_secrets(&sample);
                    assert_eq!(n, 0, "unexpected redaction in {sample:?}");
                    assert_eq!(out, sample);
                }
            }
        }
    }

    #[test]
    fn scheme_probe_never_splits_multibyte_scalar() {
        for sym in UTF8_SYMBOLS {
            for cut in 0..=6 {
                let scheme: String = "Bearer".chars().take(cut).collect();
                let sample = format!("Authorization: {scheme}{sym}tail {sym}");
                let (out, n) = redact_secrets(&sample);
                assert_eq!(n, 0, "unexpected redaction in {sample:?}");
                assert_eq!(out, sample);
            }
        }
    }

    #[test]
    fn redacts_secrets_adjacent_to_multibyte_symbols() {
        let token = ["ghp_", "AbCdEf0123456789GhIjKlMn"].concat();
        let bearer_value = ["secretToken", "Value123456789"].concat();
        let aws_secret = ["wJalrXUtnFEMI/K7MDEN", "G/bPxRfiCYEXAMPLEKEY"].concat();
        for sym in UTF8_SYMBOLS {
            let prefixed = format!("{sym}{token}{sym} ok");
            let (out, n) = redact_secrets(&prefixed);
            assert_eq!(n, 1, "{prefixed:?}");
            assert_eq!(out, format!("{sym}[REDACTED:github-token]{sym} ok"));

            let bearer = format!("{sym} Authorization: Bearer {bearer_value}{sym}");
            let (out, n) = redact_secrets(&bearer);
            assert_eq!(n, 1, "{bearer:?}");
            assert_eq!(
                out,
                format!("{sym} Authorization: Bearer [REDACTED:bearer]{sym}")
            );

            let aws = format!("{sym} AWS_SECRET_ACCESS_KEY={aws_secret}{sym}");
            let (out, n) = redact_secrets(&aws);
            assert_eq!(n, 1, "{aws:?}");
            assert_eq!(
                out,
                format!("{sym} AWS_SECRET_ACCESS_KEY=[REDACTED:aws-secret]{sym}")
            );

            let pem = format!(
                "{sym}{}{sym}",
                synthetic_pem("OPENSSH ", &format!("b3Bl{sym}bnNz"), true)
            );
            let (out, n) = redact_secrets(&pem);
            assert_eq!(n, 1, "{pem:?}");
            assert_eq!(out, format!("{sym}[REDACTED:private-key]{sym}"));
        }
    }

    #[test]
    fn multibyte_symbols_inside_token_runs_end_the_match_cleanly() {
        for sym in UTF8_SYMBOLS {
            // A symbol inside a too-short candidate must neither panic nor redact.
            let short = format!("ghp_0123456789{sym}abcdefghij glpat-abc{sym}def");
            let (out, n) = redact_secrets(&short);
            assert_eq!((out.as_str(), n), (short.as_str(), 0));

            // A symbol right after a full-length run terminates the token at a char boundary.
            let long = format!("sk-ant-api03-abcdEFGH0123456789_xyz{sym}rest");
            let (out, n) = redact_secrets(&long);
            assert_eq!(n, 1, "{long:?}");
            assert_eq!(out, format!("[REDACTED:api-key]{sym}rest"));
        }
    }

    #[test]
    fn every_byte_offset_of_styled_output_is_panic_free() {
        // Typical styled skiff/sshclip transcript; exercising every suffix starts the scan
        // at every scalar boundary next to multi-byte symbols.
        let styled = "▎ skiff · Status\n  ✓ Authorization ok · ÄÖÜäöüß\n  → \
                      AWS_SESSION_TOKEN·x\n  ✗ Authorization:·Bearer·x\n  ! a·b ✓";
        for (offset, _) in styled.char_indices() {
            let (out, n) = redact_secrets(&styled[offset..]);
            assert_eq!(n, 0);
            assert_eq!(out, &styled[offset..]);
        }
    }
}
