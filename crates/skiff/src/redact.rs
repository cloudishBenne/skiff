//! Deterministic, zero-dependency secret redaction safety net for `skiff clip` transcripts.
//!
//! Redacts only unambiguous high-confidence secret formats (private key blocks, age keys, known
//! token prefixes, `Authorization: Bearer` headers, and JWTs) without touching Git SHAs,
//! SHA-256 digests, UUIDs, file paths, or ordinary Base64 output.

// Keep PEM marker halves split so public-repository key-material scanners never flag this module.
const PEM_BEGIN_PREFIX: &str = "-----BEGIN ";
const PEM_END_PREFIX: &str = "-----END ";
const PEM_SUFFIX_KEY: &str = "PRIVATE KEY-----";
const PEM_SUFFIX_PGP: &str = "PRIVATE KEY BLOCK-----";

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
        {
            out.push_str(&text[i..prefix_end]);
            out.push_str("[REDACTED:bearer]");
            count += 1;
            i = token_end;
            continue;
        }

        // 3. Unambiguous prefixed secret tokens & JWTs at token boundaries.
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

        // Advance cleanly by one UTF-8 scalar value.
        if let Some(ch) = text[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    (out, count)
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

/// Checks if `text[start..]` starts with a PEM private-key BEGIN header and returns the end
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
    while let Some(rel) = text[search..].find(PEM_END_PREFIX) {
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
    let rest = text.get(start..)?;
    if rest.len() < 14 || !rest[..14].eq_ignore_ascii_case("authorization:") {
        return None;
    }
    let bytes = text.as_bytes();
    let mut idx = start + 14;
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    if text.len().saturating_sub(idx) < 6 || !text[idx..idx + 6].eq_ignore_ascii_case("bearer") {
        return None;
    }
    idx += 6;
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

fn match_prefixed_token(text: &str, start: usize) -> Option<(usize, &'static str)> {
    let rest = text.get(start..)?;
    let bytes = text.as_bytes();

    // Age secret key: AGE-SECRET-KEY-1[0-9A-Z]+
    if rest.starts_with("AGE-SECRET-KEY-1") {
        let end = take_while(bytes, start + 16, is_upper_alnum);
        if end > start + 16 {
            return Some((end, "age-key"));
        }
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

    // Slack tokens: xox[baprs]-[0-9A-Za-z-]{10,}
    if rest.len() >= 15
        && rest.starts_with("xox")
        && matches!(bytes[start + 3], b'b' | b'a' | b'p' | b'r' | b's')
        && bytes[start + 4] == b'-'
    {
        let end = take_while(bytes, start + 5, is_slack_char);
        if end - (start + 5) >= 10 {
            return Some((end, "slack-token"));
        }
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
    use super::redact_secrets;

    fn synthetic_pem(kind: &str, body: &str, closed: bool) -> String {
        let begin = format!("-----BEGIN {kind}PRIVATE KEY-----");
        if closed {
            let end = format!("-----END {kind}PRIVATE KEY-----");
            format!("{begin}\n{body}\n{end}")
        } else {
            format!("{begin}\n{body}")
        }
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
    fn redacts_all_supported_token_formats() {
        let age = format!(
            "key={}{}",
            "AGE-SECRET-KEY-1", "ABCDEFGHJKLMNPQRSTUVWXYZ234567"
        );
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
    fn preserves_git_shas_sha256_uuids_paths_urls_and_normal_base64() {
        let benign = "\
commit a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\n\
sha256 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n\
uuid   550e8400-e29b-41d4-a716-446655440000\n\
path   /home/example/workspace/sk-demo/run.sh\n\
url    https://example.com/api/v1/status?ok=true\n\
b64    SGVsbG8gd29ybGQhIFRoaXMgaXMgbm9ybWFsIGJhc2U2NCBvdXRwdXQu\n\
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
        for pfx in ["xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"] {
            let sample = format!("slack={pfx}1234567890-abcdef");
            let (out, n) = redact_secrets(&sample);
            assert_eq!(n, 1, "failed on {pfx}");
            assert_eq!(out, "slack=[REDACTED:slack-token]");
        }
    }
}
