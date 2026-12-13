use crate::TtsError;
use crate::guard::ChildReapGuard;
use crate::protocol::VoiceProfile;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// Default remote command timeout enforced on the phone side (`timeout <secs> ...`).
pub const DEFAULT_REMOTE_SPEAK_TIMEOUT_SECS: u64 = 45;
/// Default local transport timeout enclosing the full remote invocation.
pub const DEFAULT_LOCAL_SPEAK_TIMEOUT_SECS: u64 = 54;
/// Default music stream volume delta during TTS playback (matches `status-tts`).
pub const DEFAULT_MUSIC_BOOST_STEPS: i32 = -2;

/// Request handed to a [`TtsTransport`] for speech delivery.
#[derive(Clone, Debug)]
pub struct SpeakRequest {
    pub id: String,
    pub text: String,
    pub voice: VoiceProfile,
    pub sender: String,
}

/// Pluggable delivery backend for spoken TTS messages.
pub trait TtsTransport: Send + Sync {
    fn name(&self) -> &'static str;

    /// Returns whether the transport is currently known to be warm/reachable.
    fn is_warm(&self) -> bool;

    /// Optionally verifies or pre-warms the transport (e.g., for healthcheck probing).
    ///
    /// # Errors
    /// Returns [`TtsError::Transport`] if the warm check fails.
    fn warm_check(&self) -> Result<(), TtsError>;

    /// Delivers `request` to the speech backend. Text must be passed safely without shell injection.
    ///
    /// # Errors
    /// Returns [`TtsError::Transport`] or [`TtsError::Io`] on failure.
    fn speak(&self, request: &SpeakRequest) -> Result<(), TtsError>;
}

/// Configuration for [`CommandTransport`].
#[derive(Clone, Debug)]
pub struct CommandTransportConfig {
    /// Executable and leading arguments (e.g. `["skiff", "exec", "phone", "--"]`).
    pub command_prefix: Vec<String>,
    /// Optional command arguments appended for `warm_check` (defaults to `["true"]`).
    pub warm_probe_args: Vec<String>,
    /// Remote timeout passed to `timeout <secs>` on the target.
    pub remote_timeout_secs: u64,
    /// Local hard timeout covering the entire subprocess execution.
    pub local_timeout: Duration,
    /// Optional music-stream volume delta applied around `MUSIC`-stream playback and restored after.
    pub music_boost_steps: i32,
}

impl CommandTransportConfig {
    /// Validates command configuration.
    ///
    /// # Errors
    /// Returns [`TtsError::InvalidConfig`] if `command_prefix` is empty.
    pub fn validate(&self) -> Result<(), TtsError> {
        if self.command_prefix.is_empty() || self.command_prefix[0].trim().is_empty() {
            return Err(TtsError::InvalidConfig(
                "transport command prefix must contain an executable".to_owned(),
            ));
        }
        if self.remote_timeout_secs == 0 || self.local_timeout.is_zero() {
            return Err(TtsError::InvalidConfig(
                "transport timeouts must be positive".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Escapes a script for POSIX `sh -c '...'` single quoting.
#[must_use]
pub fn posix_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Builds the remote argv vector for `termux-tts-speak` with optional `MUSIC` volume adjustment.
/// Every element is passed as a distinct argv entry so `skiff exec <profile> --` and direct
/// process runners execute it without broken single-token shell quoting.
/// TTS text is NEVER embedded here; it is always written via `stdin`.
#[must_use]
pub fn build_remote_speak_argv(
    voice: &VoiceProfile,
    remote_timeout_secs: u64,
    music_boost_steps: i32,
) -> Vec<String> {
    if voice.stream == "MUSIC" && music_boost_steps != 0 {
        let timed = format!(
            "timeout {remote_timeout_secs} {}",
            voice.termux_speak_command()
        );
        let script = format!(
            "set -- $(termux-volume </dev/null | awk '/\"stream\"/{{s=($0~/\"music\"/)}} \
s&&/\"volume\"/{{gsub(/[^0-9]/,\"\");v=$0}} s&&/\"max_volume\"/{{gsub(/[^0-9]/,\"\");m=$0}} \
END{{print v, m}}'); v=$1; m=$2; \
if [ -n \"$v\" ] && [ -n \"$m\" ]; then t=$((v + ({music_boost_steps}))); \
[ $t -lt 1 ] && t=1; [ $t -gt $m ] && t=$m; termux-volume music $t </dev/null >/dev/null 2>&1; fi; \
{timed}; rc=$?; \
[ -n \"$v\" ] && termux-volume music $v </dev/null >/dev/null 2>&1; exit $rc"
        );
        vec!["sh".to_owned(), "-c".to_owned(), script]
    } else {
        let mut argv = vec!["timeout".to_owned(), remote_timeout_secs.to_string()];
        argv.extend(voice.termux_speak_argv());
        argv
    }
}

/// Transport invoking an operator-configured command prefix (for example `skiff exec <profile> --`)
/// so `koda-quick-tts` rides an already-warm SSH multiplexer without hardcoding private topology.
#[derive(Debug)]
pub struct CommandTransport {
    config: CommandTransportConfig,
    warm: AtomicBool,
}

impl CommandTransport {
    /// Creates a validated command transport.
    ///
    /// # Errors
    /// Returns [`TtsError::InvalidConfig`] if `config` is invalid.
    pub fn new(config: CommandTransportConfig) -> Result<Self, TtsError> {
        config.validate()?;
        Ok(Self {
            config,
            warm: AtomicBool::new(false),
        })
    }

    fn spawn_and_run(
        &self,
        extra_args: &[String],
        stdin_bytes: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<(), TtsError> {
        let deadline = Instant::now() + timeout;
        let program = &self.config.command_prefix[0];
        let mut cmd = Command::new(program);
        cmd.args(&self.config.command_prefix[1..])
            .args(extra_args)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if stdin_bytes.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let child = cmd
            .spawn()
            .map_err(|err| TtsError::Transport(format!("failed to spawn {program}: {err}")))?;
        let mut guard = ChildReapGuard::new(child);

        if let Some(payload) = stdin_bytes {
            let mut stdin = guard
                .as_mut()
                .and_then(|c| c.stdin.take())
                .ok_or_else(|| TtsError::Transport("missing transport stdin pipe".to_owned()))?;
            let data = payload.to_vec();
            let writer = thread::spawn(move || {
                let res = stdin.write_all(&data).and_then(|()| stdin.flush());
                drop(stdin);
                res
            });
            let status = guard
                .wait_until(deadline)
                .map_err(|reason| TtsError::Transport(format!("transport {reason}")))?;
            let write_res = writer
                .join()
                .map_err(|_| TtsError::Transport("stdin writer thread panicked".to_owned()))?;
            if let Err(err) = write_res
                && err.kind() != std::io::ErrorKind::BrokenPipe
            {
                return Err(TtsError::Io(err));
            }
            if !status.success() {
                return Err(TtsError::Transport(format!(
                    "transport exited with {status}"
                )));
            }
            return Ok(());
        }

        let status = guard
            .wait_until(deadline)
            .map_err(|reason| TtsError::Transport(format!("transport {reason}")))?;
        if !status.success() {
            return Err(TtsError::Transport(format!(
                "transport exited with {status}"
            )));
        }
        Ok(())
    }
}

impl TtsTransport for CommandTransport {
    fn name(&self) -> &'static str {
        "command"
    }

    fn is_warm(&self) -> bool {
        self.warm.load(Ordering::Relaxed)
    }

    fn warm_check(&self) -> Result<(), TtsError> {
        let probe_args = if self.config.warm_probe_args.is_empty() {
            vec!["true".to_owned()]
        } else {
            self.config.warm_probe_args.clone()
        };
        let res = self.spawn_and_run(&probe_args, None, Duration::from_secs(5));
        self.warm.store(res.is_ok(), Ordering::Relaxed);
        res
    }

    fn speak(&self, request: &SpeakRequest) -> Result<(), TtsError> {
        request.voice.validate()?;
        let remote_argv = build_remote_speak_argv(
            &request.voice,
            self.config.remote_timeout_secs,
            self.config.music_boost_steps,
        );
        let res = self.spawn_and_run(
            &remote_argv,
            Some(request.text.as_bytes()),
            self.config.local_timeout,
        );
        self.warm.store(res.is_ok(), Ordering::Relaxed);
        res
    }
}

/// Recorded delivery from [`SyntheticTransport`] for deterministic tests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordedSpeech {
    pub id: String,
    pub text: String,
    pub voice: String,
    pub sender: String,
}

/// Deterministic in-memory transport for self-contained unit/integration tests and latency benchmarks.
#[derive(Debug)]
pub struct SyntheticTransport {
    warm_latency: Duration,
    fail_on_substring: Mutex<Option<String>>,
    warm: AtomicBool,
    calls: AtomicU64,
    recorded: Mutex<Vec<RecordedSpeech>>,
}

impl SyntheticTransport {
    #[must_use]
    pub fn new(warm_latency: Duration) -> Self {
        Self {
            warm_latency,
            fail_on_substring: Mutex::new(None),
            warm: AtomicBool::new(true),
            calls: AtomicU64::new(0),
            recorded: Mutex::new(Vec::new()),
        }
    }

    pub fn fail_when_text_contains(&self, needle: Option<String>) {
        if let Ok(mut guard) = self.fail_on_substring.lock() {
            *guard = needle;
        }
    }

    #[must_use]
    pub fn call_count(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<RecordedSpeech> {
        self.recorded.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl TtsTransport for SyntheticTransport {
    fn name(&self) -> &'static str {
        "synthetic"
    }

    fn is_warm(&self) -> bool {
        self.warm.load(Ordering::Relaxed)
    }

    fn warm_check(&self) -> Result<(), TtsError> {
        self.warm.store(true, Ordering::Relaxed);
        Ok(())
    }

    fn speak(&self, request: &SpeakRequest) -> Result<(), TtsError> {
        if !self.warm_latency.is_zero() {
            thread::sleep(self.warm_latency);
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        let should_fail = self
            .fail_on_substring
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .is_some_and(|needle| request.text.contains(&needle));
        if should_fail {
            return Err(TtsError::Transport("injected synthetic failure".to_owned()));
        }
        if let Ok(mut guard) = self.recorded.lock() {
            guard.push(RecordedSpeech {
                id: request.id.clone(),
                text: request.text.clone(),
                voice: request.voice.name.clone(),
                sender: request.sender.clone(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn builds_remote_argv_without_embedding_text() {
        let koda = VoiceProfile::find_default("koda").unwrap();
        let with_boost = build_remote_speak_argv(&koda, 45, -2);
        assert_eq!(with_boost.len(), 3);
        assert_eq!(with_boost[0], "sh");
        assert_eq!(with_boost[1], "-c");
        assert!(with_boost[2].contains("timeout 45 termux-tts-speak -l de-DE -r 1.3 -s MUSIC"));
        assert!(with_boost[2].contains("termux-volume music"));

        let no_boost = build_remote_speak_argv(&koda, 45, 0);
        assert_eq!(
            no_boost,
            vec![
                "timeout",
                "45",
                "termux-tts-speak",
                "-l",
                "de-DE",
                "-r",
                "1.3",
                "-s",
                "MUSIC",
            ]
        );
    }

    #[test]
    fn command_transport_passes_multi_arg_argv_and_pipes_text_over_stdin() {
        let tmp = TempDir::new().unwrap();
        let out_file = tmp.path().join("captured.txt");
        let arg_file = tmp.path().join("args.txt");
        let runner = tmp.path().join("fake-runner.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$#\" > {}\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> {}; done\ncat > {}\n",
            posix_single_quote(&arg_file.to_string_lossy()),
            posix_single_quote(&arg_file.to_string_lossy()),
            posix_single_quote(&out_file.to_string_lossy()),
        );
        fs::write(&runner, script).unwrap();
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o700)).unwrap();

        let transport = CommandTransport::new(CommandTransportConfig {
            command_prefix: vec![runner.to_string_lossy().into_owned()],
            warm_probe_args: vec!["probe".to_owned()],
            remote_timeout_secs: 45,
            local_timeout: Duration::from_secs(5),
            music_boost_steps: 0,
        })
        .unwrap();

        let req = SpeakRequest {
            id: "0123456789ab".to_owned(),
            text: "hello $(rm -rf /) 'quoted'".to_owned(),
            voice: VoiceProfile::find_default("koda").unwrap(),
            sender: "test".to_owned(),
        };
        transport.speak(&req).unwrap();
        assert!(transport.is_warm());
        assert_eq!(fs::read_to_string(&out_file).unwrap(), req.text);
        let lines: Vec<String> = fs::read_to_string(&arg_file)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            lines,
            vec![
                "9",
                "timeout",
                "45",
                "termux-tts-speak",
                "-l",
                "de-DE",
                "-r",
                "1.3",
                "-s",
                "MUSIC",
            ]
        );

        let boosted = CommandTransport::new(CommandTransportConfig {
            command_prefix: vec![runner.to_string_lossy().into_owned()],
            warm_probe_args: vec!["probe".to_owned()],
            remote_timeout_secs: 45,
            local_timeout: Duration::from_secs(5),
            music_boost_steps: -2,
        })
        .unwrap();
        boosted.speak(&req).unwrap();
        let boost_lines: Vec<String> = fs::read_to_string(&arg_file)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(boost_lines[0], "3");
        assert_eq!(boost_lines[1], "sh");
        assert_eq!(boost_lines[2], "-c");
        assert!(boost_lines[3].contains("termux-tts-speak -l de-DE -r 1.3 -s MUSIC"));
    }
}
