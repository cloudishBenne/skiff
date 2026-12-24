//! OpenSSH client-config preprocessing for the native russh transport.
//!
//! `russh-config` resolves `Host` blocks with OpenSSH's first-value-wins rule, but it rejects options
//! that appear before the first `Host` line, does not implement `Include`, only accepts a single space
//! between keyword and value, and ignores `Match` lines (so their options would leak into the
//! preceding `Host` block). This module rewrites a user config into the subset `russh-config`
//! understands without changing OpenSSH resolution for the supported keywords:
//!
//! - `Include` is inlined (tilde, relative-to-`~/.ssh`, `*`/`?`/`[...]` globs in the file name,
//!   lexically sorted, depth-limited like OpenSSH);
//! - options before the first block are wrapped in `Host *`, so they keep their precedence;
//! - `Key=Value`, `Key = Value` and tab separators are normalized to `Key Value`;
//! - `Match` blocks become a `Host !*` block that never matches, so their options are ignored
//!   instead of silently applied to another host.

use std::fs;
use std::path::{Path, PathBuf};

/// OpenSSH `READCONF_MAX_DEPTH`.
const MAX_INCLUDE_DEPTH: usize = 16;

/// Loads `path` and returns normalized config text for [`russh_config::parse`].
///
/// `ssh_dir` is the base for relative `Include` paths (OpenSSH uses `~/.ssh` for user configs).
///
/// # Errors
/// Returns an error if the top-level file cannot be read or `Include` nesting is too deep.
pub fn load_normalized(path: &Path, ssh_dir: &Path, home: &Path) -> Result<String, String> {
    let text = fs::read_to_string(path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let mut state = State {
        ssh_dir,
        home,
        out: String::with_capacity(text.len()),
        in_block: false,
    };
    state.process(&text, 0)?;
    Ok(state.out)
}

struct State<'a> {
    ssh_dir: &'a Path,
    home: &'a Path,
    out: String,
    in_block: bool,
}

impl State<'_> {
    fn process(&mut self, text: &str, depth: usize) -> Result<(), String> {
        for raw in text.lines() {
            let Some((key, value)) = split_directive(raw) else {
                continue;
            };
            if key.eq_ignore_ascii_case("include") {
                if depth >= MAX_INCLUDE_DEPTH {
                    return Err("ssh config Include nesting is too deep".to_owned());
                }
                for pattern in value.split_ascii_whitespace() {
                    for file in self.expand_include(strip_quotes(pattern)) {
                        // Missing or unreadable includes are skipped, like OpenSSH globs.
                        if let Ok(included) = fs::read_to_string(&file) {
                            self.out.reserve(included.len());
                            self.process(&included, depth + 1)?;
                        }
                    }
                }
            } else if key.eq_ignore_ascii_case("host") {
                self.push_line("Host", value);
                self.in_block = true;
            } else if key.eq_ignore_ascii_case("match") {
                self.push_line("Host", "!*");
                self.in_block = true;
            } else {
                if !self.in_block {
                    self.push_line("Host", "*");
                    self.in_block = true;
                }
                self.push_line(key, value);
            }
        }
        Ok(())
    }

    fn push_line(&mut self, key: &str, value: &str) {
        self.out.push_str(key);
        self.out.push(' ');
        self.out.push_str(value);
        self.out.push('\n');
    }

    fn expand_include(&self, pattern: &str) -> Vec<PathBuf> {
        let path = if let Some(rest) = pattern.strip_prefix("~/") {
            self.home.join(rest)
        } else if pattern.starts_with('/') {
            PathBuf::from(pattern)
        } else {
            self.ssh_dir.join(pattern)
        };
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return Vec::new();
        };
        if !name.contains(['*', '?', '[']) {
            return vec![path];
        }
        let Some(dir) = path.parent() else {
            return Vec::new();
        };
        let Ok(entries) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let glob = CompiledGlob::new(name);
        let mut matches: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|candidate| glob.matches(candidate))
            })
            .map(|entry| entry.path())
            .filter(|candidate| candidate.is_file())
            .collect();
        matches.sort();
        matches
    }
}

/// Splits an `ssh_config` line into keyword and value (`Key Value`, `Key=Value`, `Key = Value`).
fn split_directive(raw: &str) -> Option<(&str, &str)> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let key_end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let key = &line[..key_end];
    let mut rest = line[key_end..].trim_start();
    if let Some(stripped) = rest.strip_prefix('=') {
        rest = stripped.trim_start();
    }
    if key.is_empty() || rest.is_empty() {
        return None;
    }
    Some((key, rest))
}

fn strip_quotes(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(value)
}

enum GlobToken {
    Star,
    Any,
    Literal(char),
    Class {
        ranges: Vec<(char, char)>,
        negated: bool,
    },
}

impl GlobToken {
    fn matches(&self, ch: char) -> bool {
        match self {
            Self::Star | Self::Any => true,
            Self::Literal(expected) => *expected == ch,
            Self::Class { ranges, negated } => {
                ranges.iter().any(|&(lo, hi)| lo <= ch && ch <= hi) != *negated
            }
        }
    }
}

fn tokenize_glob(pattern: &str) -> Vec<GlobToken> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => tokens.push(GlobToken::Star),
            '?' => tokens.push(GlobToken::Any),
            '[' => {
                let mut j = i + 1;
                let negated = matches!(chars.get(j), Some('!' | '^'));
                if negated {
                    j += 1;
                }
                let class_start = j;
                let mut ranges = Vec::new();
                while j < chars.len() && (chars[j] != ']' || j == class_start) {
                    let lo = chars[j];
                    if chars.get(j + 1) == Some(&'-') && chars.get(j + 2).is_some_and(|&c| c != ']')
                    {
                        ranges.push((lo, chars[j + 2]));
                        j += 3;
                    } else {
                        ranges.push((lo, lo));
                        j += 1;
                    }
                }
                if j < chars.len() {
                    tokens.push(GlobToken::Class { ranges, negated });
                    i = j;
                } else {
                    // Unterminated class: treat '[' literally, like fnmatch.
                    tokens.push(GlobToken::Literal('['));
                }
            }
            ch => tokens.push(GlobToken::Literal(ch)),
        }
        i += 1;
    }
    tokens
}

struct CompiledGlob {
    tokens: Vec<GlobToken>,
}

impl CompiledGlob {
    fn new(pattern: &str) -> Self {
        Self {
            tokens: tokenize_glob(pattern),
        }
    }

    fn matches(&self, candidate: &str) -> bool {
        let candidate: Vec<char> = candidate.chars().collect();
        let (mut t, mut c) = (0, 0);
        let mut star: Option<(usize, usize)> = None;
        while c < candidate.len() {
            match self.tokens.get(t) {
                Some(GlobToken::Star) => {
                    star = Some((t, c));
                    t += 1;
                }
                Some(token) if token.matches(candidate[c]) => {
                    t += 1;
                    c += 1;
                }
                _ => match star {
                    Some((star_t, star_c)) => {
                        t = star_t + 1;
                        c = star_c + 1;
                        star = Some((star_t, star_c + 1));
                    }
                    None => return false,
                },
            }
        }
        self.tokens[t..]
            .iter()
            .all(|token| matches!(token, GlobToken::Star))
    }
}

/// fnmatch-style glob match (`*`, `?`, `[a-z]`, `[!x]`) for `Include` file names.
#[cfg(test)]
fn wildcard_match(pattern: &str, candidate: &str) -> bool {
    CompiledGlob::new(pattern).matches(candidate)
}

#[cfg(test)]
mod tests {
    use super::{load_normalized, split_directive, wildcard_match};
    use std::fs;

    #[test]
    fn splits_all_openssh_separator_forms() {
        assert_eq!(split_directive("Port 22"), Some(("Port", "22")));
        assert_eq!(split_directive("\tPort\t2222  "), Some(("Port", "2222")));
        assert_eq!(split_directive("Port=2200"), Some(("Port", "2200")));
        assert_eq!(split_directive("Port = 2201"), Some(("Port", "2201")));
        assert_eq!(split_directive("# comment"), None);
        assert_eq!(split_directive("   "), None);
    }

    #[test]
    fn wildcard_matches_include_globs() {
        assert!(wildcard_match("[a-z]*.conf", "nuc.conf"));
        assert!(!wildcard_match("[a-z]*.conf", "00-defaults.conf"));
        assert!(wildcard_match("[!0-9]*", "x230t.conf"));
        assert!(!wildcard_match("[!0-9]*", "1.conf"));
        assert!(wildcard_match("*.conf", "host.conf"));
        assert!(wildcard_match("h?st.conf", "host.conf"));
        assert!(!wildcard_match("*.conf", "host.conf.bak"));
        assert!(wildcard_match("*", "anything"));
    }

    #[test]
    fn inlines_includes_and_wraps_top_level_options() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let ssh_dir = home.join(".ssh");
        let conf_d = ssh_dir.join("conf.d");
        fs::create_dir_all(&conf_d).unwrap();
        fs::write(
            conf_d.join("20-b.conf"),
            "Host beta\n  HostName beta.example.invalid\n",
        )
        .unwrap();
        fs::write(
            conf_d.join("10-a.conf"),
            "Host alpha\n\tHostName=alpha.example.invalid\n\tPort 2222\n",
        )
        .unwrap();
        fs::write(conf_d.join("ignored.txt"), "Host ignored\n").unwrap();
        let main = ssh_dir.join("config");
        fs::write(
            &main,
            "Include conf.d/[0-9]*.conf\nServerAliveInterval 15\n\nHost *\n  User fallback\n",
        )
        .unwrap();

        let text = load_normalized(&main, &ssh_dir, home).unwrap();
        assert!(!text.contains("ignored"));
        let alpha_pos = text.find("Host alpha").unwrap();
        let beta_pos = text.find("Host beta").unwrap();
        assert!(alpha_pos < beta_pos, "includes must be sorted: {text}");

        let alpha = russh_config::parse(&text, "alpha").unwrap();
        assert_eq!(alpha.host(), "alpha.example.invalid");
        assert_eq!(alpha.port(), 2222);
        assert_eq!(alpha.user(), "fallback");
        let beta = russh_config::parse(&text, "beta").unwrap();
        assert_eq!(beta.host(), "beta.example.invalid");
        // Unknown hosts resolve to defaults instead of failing.
        let other = russh_config::parse(&text, "unlisted.example.invalid").unwrap();
        assert_eq!(other.host(), "unlisted.example.invalid");
    }

    #[test]
    fn top_level_options_take_precedence_like_openssh() {
        let tmp = tempfile::tempdir().unwrap();
        let main = tmp.path().join("config");
        fs::write(&main, "User first\nHost gamma\n  User second\n").unwrap();
        let text = load_normalized(&main, tmp.path(), tmp.path()).unwrap();
        let gamma = russh_config::parse(&text, "gamma").unwrap();
        assert_eq!(gamma.user(), "first");
    }

    #[test]
    fn match_block_options_never_leak_into_previous_host() {
        let tmp = tempfile::tempdir().unwrap();
        let main = tmp.path().join("config");
        fs::write(
            &main,
            "Host delta\n  HostName delta.example.invalid\nMatch host delta\n  Port 2999\n  StrictHostKeyChecking no\n",
        )
        .unwrap();
        let text = load_normalized(&main, tmp.path(), tmp.path()).unwrap();
        let delta = russh_config::parse(&text, "delta").unwrap();
        assert_eq!(delta.port(), 22);
        assert_eq!(delta.host_config.strict_host_key_checking, None);
    }

    #[test]
    fn include_recursion_is_depth_limited() {
        let tmp = tempfile::tempdir().unwrap();
        let main = tmp.path().join("config");
        fs::write(&main, "Include config\n").unwrap();
        let err = load_normalized(&main, tmp.path(), tmp.path()).unwrap_err();
        assert!(err.contains("too deep"));
    }

    #[test]
    fn normalizes_mixed_case_keywords_includes_top_level_and_match_identically() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let ssh_dir = home.join(".ssh");
        let conf_d = ssh_dir.join("conf.d");
        fs::create_dir_all(&conf_d).unwrap();
        fs::write(conf_d.join("02-b.conf"), "hOsT b\n  Port=2202\n").unwrap();
        fs::write(conf_d.join("01-a.conf"), "HOST a\n  Port = 2201\n").unwrap();
        fs::write(conf_d.join("skip.bak"), "Host skip\n").unwrap();

        let main = ssh_dir.join("config");
        fs::write(
            &main,
            "User=top\niNcLuDe conf.d/[0-9][0-9]-?.conf\nmAtCh host a\n  Port 9999\n",
        )
        .unwrap();

        let text = load_normalized(&main, &ssh_dir, home).unwrap();
        assert_eq!(
            text,
            "Host *\nUser top\nHost a\nPort 2201\nHost b\nPort 2202\nHost !*\nPort 9999\n"
        );
    }
}
