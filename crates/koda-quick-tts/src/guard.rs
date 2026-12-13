use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

/// Exit code indicating the mute guard intentionally muted the channel.
pub const MUTE_EXIT_CODE: i32 = 10;
/// Default bounded timeout for invoking an external mute-guard binary.
pub const DEFAULT_MUTE_TIMEOUT: Duration = Duration::from_secs(2);

/// Result of evaluating a fail-closed mute guard.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MuteVerdict {
    /// Explicitly allowed to speak (exit code `0`).
    Allow,
    /// Explicitly muted (exit code `10`).
    Muted,
    /// Guard missing, timed out, or returned unexpected status — must block speech!
    FailClosed(String),
}

/// Fail-closed mute-guard interface.
pub trait MuteGuard: Send + Sync {
    fn name(&self) -> &'static str;
    fn check(&self, channel: &str) -> MuteVerdict;
}

/// RAII child guard guaranteeing external helpers are killed and reaped on timeout/early exit.
pub(crate) struct ChildReapGuard(Option<Child>);

impl ChildReapGuard {
    pub(crate) fn new(child: Child) -> Self {
        Self(Some(child))
    }

    pub(crate) fn as_mut(&mut self) -> Option<&mut Child> {
        self.0.as_mut()
    }

    pub(crate) fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub(crate) fn wait_until(&mut self, deadline: Instant) -> Result<ExitStatus, String> {
        let Some(child) = self.0.as_mut() else {
            return Err("child already reaped".to_owned());
        };
        let mut poll_ms = 1_u64;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.0 = None;
                    return Ok(status);
                }
                Ok(None) => {}
                Err(err) => {
                    self.kill_and_reap();
                    return Err(format!("try_wait failed: {err}"));
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.kill_and_reap();
                return Err("timeout".to_owned());
            }
            thread::sleep(remaining.min(Duration::from_millis(poll_ms)));
            poll_ms = (poll_ms * 2).min(15);
        }
    }
}

impl Drop for ChildReapGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

/// External executable mute guard (`<bin> check --channel <channel>`).
/// Strictly fail-closed: ONLY exit `0` returns [`MuteVerdict::Allow`].
#[derive(Clone, Debug)]
pub struct CommandMuteGuard {
    bin: PathBuf,
    timeout: Duration,
}

impl CommandMuteGuard {
    #[must_use]
    pub fn new(bin: PathBuf, timeout: Duration) -> Self {
        Self { bin, timeout }
    }
}

impl MuteGuard for CommandMuteGuard {
    fn name(&self) -> &'static str {
        "command"
    }

    fn check(&self, channel: &str) -> MuteVerdict {
        let deadline = Instant::now() + self.timeout;
        let child = match Command::new(&self.bin)
            .args(["check", "--channel", channel])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return MuteVerdict::FailClosed("missing_bin".to_owned());
            }
            Err(err) => {
                return MuteVerdict::FailClosed(format!("spawn:{err}"));
            }
        };

        let mut guard = ChildReapGuard::new(child);
        let status = match guard.wait_until(deadline) {
            Ok(status) => status,
            Err(reason) => return MuteVerdict::FailClosed(reason),
        };

        match status.code() {
            Some(0) => MuteVerdict::Allow,
            Some(MUTE_EXIT_CODE) => MuteVerdict::Muted,
            Some(code) => MuteVerdict::FailClosed(format!("rc={code}")),
            None => MuteVerdict::FailClosed("terminated_by_signal".to_owned()),
        }
    }
}

/// Deterministic in-memory mute guard for tests or explicit operator opt-out (`--no-mute-guard`).
#[derive(Debug)]
pub struct StaticMuteGuard {
    label: &'static str,
    verdict: Mutex<MuteVerdict>,
}

impl StaticMuteGuard {
    #[must_use]
    pub fn allow() -> Self {
        Self {
            label: "disabled",
            verdict: Mutex::new(MuteVerdict::Allow),
        }
    }

    #[must_use]
    pub fn with_verdict(verdict: MuteVerdict) -> Self {
        Self {
            label: "static",
            verdict: Mutex::new(verdict),
        }
    }

    pub fn set(&self, verdict: MuteVerdict) {
        if let Ok(mut guard) = self.verdict.lock() {
            *guard = verdict;
        }
    }
}

impl MuteGuard for StaticMuteGuard {
    fn name(&self) -> &'static str {
        self.label
    }

    fn check(&self, _channel: &str) -> MuteVerdict {
        self.verdict.lock().map_or_else(
            |_| MuteVerdict::FailClosed("lock_poisoned".to_owned()),
            |g| g.clone(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn write_script(dir: &TempDir, name: &str, body: &str) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn command_mute_guard_is_strictly_fail_closed() {
        let tmp = TempDir::new().unwrap();

        let missing =
            CommandMuteGuard::new(tmp.path().join("does-not-exist"), Duration::from_secs(1));
        assert_eq!(
            missing.check("tts"),
            MuteVerdict::FailClosed("missing_bin".to_owned())
        );

        let allow_bin = write_script(&tmp, "allow.sh", "#!/bin/sh\nexit 0\n");
        assert_eq!(
            CommandMuteGuard::new(allow_bin, Duration::from_secs(1)).check("tts"),
            MuteVerdict::Allow
        );

        let muted_bin = write_script(&tmp, "muted.sh", "#!/bin/sh\nexit 10\n");
        assert_eq!(
            CommandMuteGuard::new(muted_bin, Duration::from_secs(1)).check("tts"),
            MuteVerdict::Muted
        );

        let err_bin = write_script(&tmp, "err.sh", "#!/bin/sh\nexit 42\n");
        assert_eq!(
            CommandMuteGuard::new(err_bin, Duration::from_secs(1)).check("tts"),
            MuteVerdict::FailClosed("rc=42".to_owned())
        );

        let slow_bin = write_script(&tmp, "slow.sh", "#!/bin/sh\nsleep 5\nexit 0\n");
        assert_eq!(
            CommandMuteGuard::new(slow_bin, Duration::from_millis(80)).check("tts"),
            MuteVerdict::FailClosed("timeout".to_owned())
        );
    }
}
