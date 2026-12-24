//! Deterministic, zero-dependency secret redaction safety net for `skiff clip` transcripts.
//!
//! Redacts only unambiguous high-confidence secret formats (private key blocks, Bech32-verified
//! Classic & Post-Quantum age keys, known token prefixes, `Authorization: Bearer` headers,
//! context-bound AWS secret/session credentials, and JWTs) without touching Git SHAs,
//! SHA-256 digests, UUIDs, public certificates, file paths, or ordinary Base64 output.

use std::borrow::Cow;

// Keep PEM marker halves split so public-repository key-material scanners never flag this module.
const PEM_BEGIN_PREFIX: &str = "-----BEGIN ";
const PEM_END_PREFIX: &str = "-----END ";
const PEM_SUFFIX_KEY: &str = "PRIVATE KEY-----";
const PEM_SUFFIX_PGP: &str = "PRIVATE KEY BLOCK-----";

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_INVALID: u8 = 0xFF;
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const AGE_MIN_DATA_CHARS: usize = 58; // 32-byte key => 52 data chars + 6 checksum chars

/// Compile-time dispatch table for the 8 ASCII lead bytes that can begin any supported secret:
/// `-` (PEM), `A`/`a` (Authorization Bearer, AWS env, age, `AIza`, `AKIA`), `g` (GitHub/GitLab),
/// `y` (Google OAuth), `s` (OpenAI/Anthropic), `x` (Slack), and `e` (JWT).
///
/// Every enabled entry is strictly ASCII (`< 0x80`), so any byte index `i` where this table hits
/// is guaranteed to be a valid UTF-8 scalar boundary even when scanning raw bytes.
const LEAD_BYTE_TABLE: [bool; 256] = {
    let mut table = [false; 256];
    table[b'-' as usize] = true;
    table[b'A' as usize] = true;
    table[b'a' as usize] = true;
    table[b'g' as usize] = true;
    table[b'y' as usize] = true;
    table[b's' as usize] = true;
    table[b'x' as usize] = true;
    table[b'e' as usize] = true;
    table
};

const BECH32_DECODE_LOWER: [u8; 256] = {
    let mut table = [BECH32_INVALID; 256];
    let mut i = 0_u8;
    while (i as usize) < BECH32_CHARSET.len() {
        table[BECH32_CHARSET[i as usize] as usize] = i;
        i += 1;
    }
    table
};

const BECH32_DECODE_UPPER: [u8; 256] = {
    let mut table = [BECH32_INVALID; 256];
    let mut i = 0_u8;
    while (i as usize) < BECH32_CHARSET.len() {
        table[BECH32_CHARSET[i as usize].to_ascii_uppercase() as usize] = i;
        i += 1;
    }
    table
};

const AGE_CLASSIC_HRP_CHK: u32 = bech32_polymod_hrp(b"age-secret-key-");
const AGE_PQ_HRP_CHK: u32 = bech32_polymod_hrp(b"age-secret-key-pq-");

/// Scans `text` in linear time and redacts unambiguous secret formats, returning
/// `(redacted_text, redaction_count)`.
///
/// Returns `Cow::Borrowed(text)` with zero heap allocations when no secrets match.
#[must_use]
pub fn redact_secrets_cow(text: &str) -> (Cow<'_, str>, usize) {
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut last_copied = 0_usize;
    let mut i = 0_usize;
    let mut count = 0_usize;

    while i < bytes.len() {
        let b = bytes[i];
        if !LEAD_BYTE_TABLE[usize::from(b)] {
            i += 1;
            continue;
        }

        // 1. Multi-line Private Key blocks (complete or truncated to EOF).
        if b == b'-' {
            if let Some(end_idx) = match_private_key_block(text, i) {
                let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
                buf.push_str(&text[last_copied..i]);
                buf.push_str("[REDACTED:private-key]");
                count += 1;
                last_copied = end_idx;
                i = end_idx;
            } else {
                i += 1;
            }
            continue;
        }

        if !is_left_boundary(bytes, i) {
            i += 1;
            continue;
        }

        // 2. HTTP `Authorization: Bearer <token>` header (preserves prefix, redacts token only).
        if matches!(b, b'A' | b'a')
            && let Some((prefix_end, token_end)) = match_bearer_header(bytes, i)
        {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[last_copied..prefix_end]);
            buf.push_str("[REDACTED:bearer]");
            count += 1;
            last_copied = token_end;
            i = token_end;
            continue;
        }

        // 3. Context-bound AWS secret / session credentials (preserves key/separator/quotes).
        if b == b'A'
            && let Some((val_start, val_end, label)) = match_aws_env_assignment(bytes, i)
        {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[last_copied..val_start]);
            buf.push_str("[REDACTED:");
            buf.push_str(label);
            buf.push(']');
            count += 1;
            last_copied = val_end;
            i = val_end;
            continue;
        }

        // 4. Unambiguous prefixed secret tokens & JWTs at token boundaries.
        if let Some((end_idx, label)) = match_prefixed_token(bytes, i) {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[last_copied..i]);
            buf.push_str("[REDACTED:");
            buf.push_str(label);
            buf.push(']');
            count += 1;
            last_copied = end_idx;
            i = end_idx;
            continue;
        }

        i += 1;
    }

    if let Some(mut buf) = out {
        buf.push_str(&text[last_copied..]);
        (Cow::Owned(buf), count)
    } else {
        (Cow::Borrowed(text), 0)
    }
}

/// Scans `text` in linear time and redacts unambiguous secret formats, returning
/// `(redacted_text, redaction_count)`.
#[must_use]
pub fn redact_secrets(text: &str) -> (String, usize) {
    let (cow, count) = redact_secrets_cow(text);
    (cow.into_owned(), count)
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
fn match_bearer_header(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    const HEADER: &[u8] = b"authorization:";
    const SCHEME: &[u8] = b"bearer";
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
fn match_aws_env_assignment(bytes: &[u8], start: usize) -> Option<(usize, usize, &'static str)> {
    let tail = bytes.get(start..)?;
    let (key_len, min_val_len, pred, label): (usize, usize, fn(u8) -> bool, &'static str) =
        if tail.starts_with(b"AWS_SECRET_ACCESS_KEY") {
            (21, 32, is_aws_secret_char, "aws-secret")
        } else if tail.starts_with(b"AWS_SESSION_TOKEN") {
            (17, 20, is_aws_session_char, "aws-session-token")
        } else {
            return None;
        };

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

const fn bech32_char_value(byte: u8, uppercase_only: bool) -> Option<u8> {
    let table = if uppercase_only {
        &BECH32_DECODE_UPPER
    } else {
        &BECH32_DECODE_LOWER
    };
    let val = table[byte as usize];
    if val == BECH32_INVALID {
        None
    } else {
        Some(val)
    }
}

#[allow(clippy::cast_lossless)]
const fn bech32_polymod_step(mut chk: u32, v: u8) -> u32 {
    #[allow(clippy::unreadable_literal)]
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let top = chk >> 25;
    chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
    let mut bit = 0;
    while bit < GEN.len() {
        if ((top >> bit) & 1) != 0 {
            chk ^= GEN[bit];
        }
        bit += 1;
    }
    chk
}

const fn bech32_polymod_hrp(hrp_lower: &[u8]) -> u32 {
    let mut chk = 1_u32;
    let mut i = 0;
    while i < hrp_lower.len() {
        chk = bech32_polymod_step(chk, hrp_lower[i] >> 5);
        i += 1;
    }
    chk = bech32_polymod_step(chk, 0);
    let mut i = 0;
    while i < hrp_lower.len() {
        chk = bech32_polymod_step(chk, hrp_lower[i] & 31);
        i += 1;
    }
    chk
}

#[cfg(test)]
fn bech32_polymod(values: &[u8]) -> u32 {
    values
        .iter()
        .fold(1_u32, |chk, &v| bech32_polymod_step(chk, v))
}

/// Matches Bech32-verified Classic (`AGE-SECRET-KEY-1...`) and Post-Quantum
/// (`AGE-SECRET-KEY-PQ-1...`) age secret keys (uniform uppercase or lowercase).
fn match_age_secret_key(bytes: &[u8], start: usize) -> Option<usize> {
    let tail = bytes.get(start..)?;
    let (prefix_len, initial_chk, uppercase_only) = if tail.starts_with(b"AGE-SECRET-KEY-PQ-1") {
        (19, AGE_PQ_HRP_CHK, true)
    } else if tail.starts_with(b"age-secret-key-pq-1") {
        (19, AGE_PQ_HRP_CHK, false)
    } else if tail.starts_with(b"AGE-SECRET-KEY-1") {
        (16, AGE_CLASSIC_HRP_CHK, true)
    } else if tail.starts_with(b"age-secret-key-1") {
        (16, AGE_CLASSIC_HRP_CHK, false)
    } else {
        return None;
    };

    let data_start = start + prefix_len;
    let mut idx = data_start;
    let mut chk = initial_chk;
    while idx < bytes.len() {
        if let Some(v) = bech32_char_value(bytes[idx], uppercase_only) {
            chk = bech32_polymod_step(chk, v);
            idx += 1;
        } else {
            break;
        }
    }
    if idx - data_start < AGE_MIN_DATA_CHARS || !is_right_word_boundary(bytes, idx) {
        return None;
    }
    if chk == BECH32_CONST || chk == BECH32M_CONST {
        Some(idx)
    } else {
        None
    }
}

fn match_prefixed_token(bytes: &[u8], start: usize) -> Option<(usize, &'static str)> {
    let tail = bytes.get(start..)?;
    let lead = *tail.first()?;

    match lead {
        b'A' => {
            // Classic & Post-Quantum uppercase age secret keys (Bech32-verified)
            if tail.starts_with(b"AGE-SECRET-KEY-")
                && let Some(end) = match_age_secret_key(bytes, start)
            {
                return Some((end, "age-key"));
            }
            // Google API Key: AIza[0-9A-Za-z_-]{35}
            if tail.starts_with(b"AIza") {
                let end = take_while(bytes, start + 4, is_url_safe_token);
                if end - (start + 4) == 35 {
                    return Some((end, "google-api-key"));
                }
            }
            // AWS Access Key ID: AKIA[0-9A-Z]{16}
            if tail.starts_with(b"AKIA") {
                let end = take_while(bytes, start + 4, is_upper_alnum);
                if end - (start + 4) == 16 && is_right_word_boundary(bytes, end) {
                    return Some((end, "aws-key"));
                }
            }
        }
        b'a' => {
            // Classic & Post-Quantum lowercase age secret keys (Bech32-verified)
            if tail.starts_with(b"age-secret-key-")
                && let Some(end) = match_age_secret_key(bytes, start)
            {
                return Some((end, "age-key"));
            }
        }
        b'g' => {
            // GitHub classic + fine-grained PATs
            for pfx in [b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"] {
                if tail.starts_with(pfx) {
                    let end = take_while(bytes, start + pfx.len(), is_alnum);
                    if end - (start + pfx.len()) >= 20 {
                        return Some((end, "github-token"));
                    }
                }
            }
            if tail.starts_with(b"github_pat_") {
                let end = take_while(bytes, start + 11, is_alnum_underscore);
                if end - (start + 11) >= 20 {
                    return Some((end, "github-token"));
                }
            }
            // GitLab PAT: glpat-[A-Za-z0-9_-]{20,}
            if tail.starts_with(b"glpat-") {
                let end = take_while(bytes, start + 6, is_url_safe_token);
                if end - (start + 6) >= 20 {
                    return Some((end, "gitlab-token"));
                }
            }
        }
        b'y' => {
            // Google OAuth access token: ya29\.[0-9A-Za-z._-]{20,}
            if tail.starts_with(b"ya29.") {
                let end = take_while(bytes, start + 5, is_google_oauth_char);
                if end - (start + 5) >= 20 {
                    return Some((end, "google-oauth"));
                }
            }
        }
        b's' => {
            // OpenAI / Anthropic API keys
            if tail.starts_with(b"sk-proj-") {
                let end = take_while(bytes, start + 8, is_url_safe_token);
                if end - (start + 8) >= 20 {
                    return Some((end, "api-key"));
                }
            }
            if tail.starts_with(b"sk-ant-") {
                let end = take_while(bytes, start + 7, is_url_safe_token);
                if end - (start + 7) >= 20 {
                    return Some((end, "api-key"));
                }
            }
            if tail.starts_with(b"sk-") {
                let end = take_while(bytes, start + 3, is_alnum);
                if end - (start + 3) >= 32 && is_right_word_boundary(bytes, end) {
                    return Some((end, "api-key"));
                }
            }
        }
        b'x' => {
            // Slack tokens: xox[baprse]-..., xoxe.xox[baprs]-..., xapp-...
            if let Some(end) = match_slack_token(bytes, start) {
                return Some((end, "slack-token"));
            }
        }
        b'e' => {
            // JWT: eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}
            if tail.starts_with(b"eyJ")
                && let Some(end) = match_jwt(bytes, start)
            {
                return Some((end, "jwt"));
            }
        }
        _ => {}
    }

    None
}

fn match_slack_token(bytes: &[u8], start: usize) -> Option<usize> {
    let tail = bytes.get(start..)?;
    if tail.starts_with(b"xapp-") {
        let end = take_while(bytes, start + 5, is_slack_char);
        if end - (start + 5) >= 10 {
            return Some(end);
        }
    }
    if tail.len() >= 20
        && tail.starts_with(b"xoxe.xox")
        && matches!(tail[8], b'b' | b'a' | b'p' | b'r' | b's')
        && tail[9] == b'-'
    {
        let end = take_while(bytes, start + 10, is_slack_char);
        if end - (start + 10) >= 10 {
            return Some(end);
        }
    }
    if tail.len() >= 15
        && tail.starts_with(b"xox")
        && matches!(tail[3], b'b' | b'a' | b'p' | b'r' | b's' | b'e')
        && tail[4] == b'-'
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
    use super::{
        BECH32_CHARSET, BECH32_CONST, BECH32M_CONST, bech32_polymod, redact_secrets,
        redact_secrets_cow,
    };
    use std::borrow::Cow;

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

    #[test]
    fn redact_secrets_cow_returns_borrowed_on_benign_ascii_and_utf8() {
        let benign_ascii = "cargo test --workspace\nok 42 passed; 0 failed\n\
                            commit a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\n\
                            -A a g y s x e non-matching triggers";
        let (out, n) = redact_secrets_cow(benign_ascii);
        assert_eq!(n, 0);
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out.as_ref(), benign_ascii);

        let benign_utf8 = "▎ skiff · Status ✓ → ✗ ÄÖÜäöüß — no secrets here";
        let (out_utf8, n_utf8) = redact_secrets_cow(benign_utf8);
        assert_eq!(n_utf8, 0);
        assert!(matches!(out_utf8, Cow::Borrowed(_)));
        assert_eq!(out_utf8.as_ref(), benign_utf8);

        let with_secret = format!("tok={}{}", "ghp_", "AbCdEf0123456789GhIjKlMn");
        let (out_secret, n_secret) = redact_secrets_cow(&with_secret);
        assert_eq!(n_secret, 1);
        assert!(matches!(out_secret, Cow::Owned(_)));
        assert_eq!(out_secret.as_ref(), "tok=[REDACTED:github-token]");
    }

    #[test]
    fn all_eight_lead_bytes_adjacent_to_utf8_symbols_are_safe_and_accurate() {
        let pem = synthetic_pem("RSA ", "b3BlbnNzaC1rZXktdjE=", true);
        let age_lower = synthetic_bech32_age_key("age-secret-key-", 52).to_ascii_lowercase();
        let aws_key = ["AKIA", "0123456789ABCDEF"].concat();
        let gh_token = ["ghp_", "AbCdEf0123456789GhIjKlMn"].concat();
        let google_oauth = ["ya29.", "a0AfH6SMBxExampleTokenValue12345"].concat();
        let api_key = ["sk-proj-", "abcdEFGH0123456789_xyz"].concat();
        let slack_token = ["xoxb-", "1234567890-abcdef123456"].concat();
        let jwt = [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkV4YW1wbGUifQ",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ]
        .join(".");

        let secret_cases: [(&str, &str); 8] = [
            (&pem, "[REDACTED:private-key]"),
            (&aws_key, "[REDACTED:aws-key]"),
            (&age_lower, "[REDACTED:age-key]"),
            (&gh_token, "[REDACTED:github-token]"),
            (&google_oauth, "[REDACTED:google-oauth]"),
            (&api_key, "[REDACTED:api-key]"),
            (&slack_token, "[REDACTED:slack-token]"),
            (&jwt, "[REDACTED:jwt]"),
        ];

        for sym in UTF8_SYMBOLS {
            // Non-matching single lead bytes next to UTF-8 symbols must stay borrowed.
            let benign = format!("{sym}-{sym}A{sym}a{sym}g{sym}y{sym}s{sym}x{sym}e{sym}");
            let (out, n) = redact_secrets_cow(&benign);
            assert_eq!(n, 0, "{benign:?}");
            assert!(matches!(out, Cow::Borrowed(_)));
            assert_eq!(out.as_ref(), benign);

            // Real secrets starting with each of the 8 lead bytes next to UTF-8 symbols.
            for (secret, expected) in secret_cases {
                let sample = format!("{sym}{secret}{sym}");
                let (out, n) = redact_secrets_cow(&sample);
                assert_eq!(n, 1, "failed on {sample:?}");
                assert!(matches!(out, Cow::Owned(_)));
                assert_eq!(out.as_ref(), format!("{sym}{expected}{sym}"));
            }
        }
    }

    #[test]
    fn streaming_bech32_validates_classic_and_pq_age_keys_strictly() {
        let classic_upper = synthetic_bech32_age_key("age-secret-key-", 52);
        let classic_lower = classic_upper.to_ascii_lowercase();
        let pq_upper = synthetic_bech32_age_key("age-secret-key-pq-", 103);
        let pq_lower = pq_upper.to_ascii_lowercase();

        for valid in [&classic_upper, &classic_lower, &pq_upper, &pq_lower] {
            let input = format!("k={valid} ok");
            let (out, n) = redact_secrets_cow(&input);
            assert_eq!(n, 1, "expected valid key to redact: {valid}");
            assert_eq!(out.as_ref(), "k=[REDACTED:age-key] ok");
        }

        // Flip the final checksum character -> invalid checksum must not redact.
        for valid in [&classic_upper, &classic_lower, &pq_upper, &pq_lower] {
            let mut corrupted = valid.clone();
            let last = corrupted.pop().unwrap();
            let replacement = if last.eq_ignore_ascii_case(&'q') {
                if last.is_ascii_uppercase() { 'P' } else { 'p' }
            } else if last.is_ascii_uppercase() {
                'Q'
            } else {
                'q'
            };
            corrupted.push(replacement);

            let (out, n) = redact_secrets_cow(&corrupted);
            assert_eq!(n, 0, "corrupted checksum must not redact: {corrupted}");
            assert!(matches!(out, Cow::Borrowed(_)));
        }

        // Mixed-case data must not redact.
        let mut mixed = classic_upper.clone();
        let last = mixed.pop().unwrap().to_ascii_lowercase();
        mixed.push(last);
        let (out_mixed, n_mixed) = redact_secrets_cow(&mixed);
        assert_eq!(n_mixed, 0);
        assert!(matches!(out_mixed, Cow::Borrowed(_)));

        // Non-word right boundary (trailing ASCII alnum outside Bech32 charset) must not redact.
        let bad_boundary = format!("{classic_upper}B");
        let (out_bb, n_bb) = redact_secrets_cow(&bad_boundary);
        assert_eq!(n_bb, 0);
        assert!(matches!(out_bb, Cow::Borrowed(_)));

        // Bech32m checksum variant is also accepted.
        let hrp_lower = "age-secret-key-";
        let data: Vec<u8> = (0..52)
            .map(|i| u8::try_from((i * 5 + 1) % 32).unwrap())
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
        let polymod = bech32_polymod(&values) ^ BECH32M_CONST;
        let mut bech32m_key = format!("{}1", hrp_lower.to_ascii_uppercase());
        for &v in &data {
            bech32m_key.push(char::from(BECH32_CHARSET[usize::from(v)]).to_ascii_uppercase());
        }
        for i in 0..6 {
            let v = ((polymod >> (5 * (5 - i))) & 31) as usize;
            bech32m_key.push(char::from(BECH32_CHARSET[v]).to_ascii_uppercase());
        }
        let (out_m, n_m) = redact_secrets_cow(&bech32m_key);
        assert_eq!(n_m, 1);
        assert_eq!(out_m.as_ref(), "[REDACTED:age-key]");
    }
}
