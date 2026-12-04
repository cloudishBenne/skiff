use std::io;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const WAKE_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// Outcome of attempting to acquire a Termux wake lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeLockOutcome {
    /// Wake lock was acquired and MUST be released on drop.
    Acquired,
    /// `termux-wake-lock` binary is not installed (e.g. desktop Linux); non-fatal no-op.
    Unavailable,
}

/// Testable interface for acquiring/releasing a wake lock directly via `argv` (never a shell).
pub trait WakeLockRunner {
    /// Attempts to acquire the wake lock.
    ///
    /// # Errors
    /// Returns a diagnostic message if the binary exists but failed or timed out.
    fn acquire(&self) -> Result<WakeLockOutcome, String>;

    /// Releases a previously acquired wake lock.
    ///
    /// # Errors
    /// Returns a diagnostic message if release failed or timed out.
    fn release(&self) -> Result<(), String>;
}

struct ChildReapGuard(Option<Child>);

impl ChildReapGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn wait_bounded(&mut self, timeout: Duration, program: &str) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        let Some(child) = self.0.as_mut() else {
            return Err(format!("{program} already reaped"));
        };
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.0 = None;
                    return if status.success() {
                        Ok(())
                    } else {
                        Err(format!("{program} exited with {status}"))
                    };
                }
                Ok(None) => {}
                Err(err) => {
                    self.kill_and_reap();
                    return Err(format!("failed polling {program}: {err}"));
                }
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                self.kill_and_reap();
                return Err(format!("{program} timed out after {}s", timeout.as_secs()));
            }
            thread::sleep(rem.min(Duration::from_millis(20)));
        }
    }
}

impl Drop for ChildReapGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

/// Real Termux wake-lock runner invoking `termux-wake-lock` / `termux-wake-unlock` directly.
#[derive(Clone, Debug)]
pub struct TermuxWakeLockRunner {
    acquire_bin: &'static str,
    release_bin: &'static str,
    timeout: Duration,
}

impl Default for TermuxWakeLockRunner {
    fn default() -> Self {
        Self {
            acquire_bin: "termux-wake-lock",
            release_bin: "termux-wake-unlock",
            timeout: WAKE_LOCK_TIMEOUT,
        }
    }
}

impl TermuxWakeLockRunner {
    #[must_use]
    pub const fn with_programs(
        acquire_bin: &'static str,
        release_bin: &'static str,
        timeout: Duration,
    ) -> Self {
        Self {
            acquire_bin,
            release_bin,
            timeout,
        }
    }
}

impl WakeLockRunner for TermuxWakeLockRunner {
    fn acquire(&self) -> Result<WakeLockOutcome, String> {
        let child = match Command::new(self.acquire_bin)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(WakeLockOutcome::Unavailable);
            }
            Err(err) => return Err(format!("failed to spawn {}: {err}", self.acquire_bin)),
        };
        let mut guard = ChildReapGuard::new(child);
        guard.wait_bounded(self.timeout, self.acquire_bin)?;
        Ok(WakeLockOutcome::Acquired)
    }

    fn release(&self) -> Result<(), String> {
        let child = match Command::new(self.release_bin)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(format!("failed to spawn {}: {err}", self.release_bin)),
        };
        let mut guard = ChildReapGuard::new(child);
        guard.wait_bounded(self.timeout, self.release_bin)
    }
}

/// RAII wake-lock guard that calls `termux-wake-unlock` on `Drop` if and only if
/// `termux-wake-lock` succeeded.
pub struct WakeLockGuard<R: WakeLockRunner = TermuxWakeLockRunner> {
    runner: R,
    acquired: bool,
}

impl WakeLockGuard<TermuxWakeLockRunner> {
    /// Attempts to acquire `termux-wake-lock`; returns the RAII guard and an optional non-fatal
    /// diagnostic note when the binary is unavailable or fails.
    #[must_use]
    pub fn acquire_termux() -> (Self, Option<String>) {
        Self::acquire_with(TermuxWakeLockRunner::default())
    }
}

impl<R: WakeLockRunner> WakeLockGuard<R> {
    /// Attempts to acquire a wake lock through `runner`. Never aborts the caller on failure.
    #[must_use]
    pub fn acquire_with(runner: R) -> (Self, Option<String>) {
        match runner.acquire() {
            Ok(WakeLockOutcome::Acquired) => (
                Self {
                    runner,
                    acquired: true,
                },
                None,
            ),
            Ok(WakeLockOutcome::Unavailable) => (
                Self {
                    runner,
                    acquired: false,
                },
                Some("termux-wake-lock not found in PATH; continuing without wake lock".to_owned()),
            ),
            Err(err) => (
                Self {
                    runner,
                    acquired: false,
                },
                Some(format!("wake lock unavailable ({err}); continuing")),
            ),
        }
    }

    #[must_use]
    pub const fn is_acquired(&self) -> bool {
        self.acquired
    }

    /// Explicitly releases the wake lock if currently held (idempotent).
    ///
    /// Prefer calling this before exit (including on SIGINT/SIGTERM teardown) so release
    /// failures are surfaced; [`Drop`] remains a fallback if an early return occurs.
    ///
    /// # Errors
    /// Returns an error if releasing the wake lock failed or timed out.
    pub fn release(&mut self) -> Result<(), String> {
        if !self.acquired {
            return Ok(());
        }
        self.acquired = false;
        self.runner.release()
    }
}

impl<R: WakeLockRunner> Drop for WakeLockGuard<R> {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::{TermuxWakeLockRunner, WakeLockGuard, WakeLockOutcome, WakeLockRunner};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct FakeRunner {
        outcome: Result<WakeLockOutcome, String>,
        acquires: Arc<AtomicUsize>,
        releases: Arc<AtomicUsize>,
    }

    impl WakeLockRunner for FakeRunner {
        fn acquire(&self) -> Result<WakeLockOutcome, String> {
            self.acquires.fetch_add(1, Ordering::SeqCst);
            self.outcome.clone()
        }

        fn release(&self) -> Result<(), String> {
            self.releases.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn guard_releases_on_drop_only_when_acquire_succeeded() {
        // 1. Acquired -> Drop releases exactly once
        let acq = Arc::new(AtomicUsize::new(0));
        let rel = Arc::new(AtomicUsize::new(0));
        {
            let (guard, note) = WakeLockGuard::acquire_with(FakeRunner {
                outcome: Ok(WakeLockOutcome::Acquired),
                acquires: Arc::clone(&acq),
                releases: Arc::clone(&rel),
            });
            assert!(guard.is_acquired());
            assert!(note.is_none());
            assert_eq!(acq.load(Ordering::SeqCst), 1);
            assert_eq!(rel.load(Ordering::SeqCst), 0);
        }
        assert_eq!(rel.load(Ordering::SeqCst), 1);

        // 2. Unavailable -> non-fatal note, Drop does NOT release
        let acq2 = Arc::new(AtomicUsize::new(0));
        let rel2 = Arc::new(AtomicUsize::new(0));
        {
            let (guard, note) = WakeLockGuard::acquire_with(FakeRunner {
                outcome: Ok(WakeLockOutcome::Unavailable),
                acquires: Arc::clone(&acq2),
                releases: Arc::clone(&rel2),
            });
            assert!(!guard.is_acquired());
            assert!(note.as_deref().is_some_and(|n| n.contains("not found")));
        }
        assert_eq!(acq2.load(Ordering::SeqCst), 1);
        assert_eq!(rel2.load(Ordering::SeqCst), 0);

        // 3. Error -> non-fatal warning, Drop does NOT release
        let acq3 = Arc::new(AtomicUsize::new(0));
        let rel3 = Arc::new(AtomicUsize::new(0));
        {
            let (guard, note) = WakeLockGuard::acquire_with(FakeRunner {
                outcome: Err("permission denied".to_owned()),
                acquires: Arc::clone(&acq3),
                releases: Arc::clone(&rel3),
            });
            assert!(!guard.is_acquired());
            assert!(
                note.as_deref()
                    .is_some_and(|n| n.contains("permission denied"))
            );
        }
        assert_eq!(acq3.load(Ordering::SeqCst), 1);
        assert_eq!(rel3.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn missing_termux_binary_is_graceful_noop() {
        let runner = TermuxWakeLockRunner::with_programs(
            "/nonexistent-skiff-test-termux-wake-lock",
            "/nonexistent-skiff-test-termux-wake-unlock",
            Duration::from_secs(1),
        );
        let (guard, note) = WakeLockGuard::acquire_with(runner);
        assert!(!guard.is_acquired());
        assert!(note.is_some());
    }

    #[test]
    fn explicit_release_is_idempotent_and_surfaces_errors() {
        struct FailingReleaseRunner {
            releases: Arc<AtomicUsize>,
        }

        impl WakeLockRunner for FailingReleaseRunner {
            fn acquire(&self) -> Result<WakeLockOutcome, String> {
                Ok(WakeLockOutcome::Acquired)
            }

            fn release(&self) -> Result<(), String> {
                self.releases.fetch_add(1, Ordering::SeqCst);
                Err("unlock failed".to_owned())
            }
        }

        let rel = Arc::new(AtomicUsize::new(0));
        {
            let (mut guard, note) = WakeLockGuard::acquire_with(FailingReleaseRunner {
                releases: Arc::clone(&rel),
            });
            assert!(guard.is_acquired());
            assert!(note.is_none());
            let err = guard.release().unwrap_err();
            assert!(err.contains("unlock failed"));
            assert!(!guard.is_acquired());
            // Second explicit release and Drop must not double-release
            guard.release().expect("idempotent second release");
        }
        assert_eq!(rel.load(Ordering::SeqCst), 1);
    }
}
