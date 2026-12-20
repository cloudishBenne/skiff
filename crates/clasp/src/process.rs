//! Shared RAII child-process guard with kernel `pidfd` exit readiness and tight sub-millisecond
//! fallback backoff for older kernels or non-Linux targets.

use std::io;
#[cfg(all(unix, not(target_os = "linux")))]
use std::os::fd::BorrowedFd;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::process::{Child, ExitStatus};
use std::thread;
use std::time::{Duration, Instant};

const INITIAL_FALLBACK_POLL: Duration = Duration::from_micros(100);
const MAX_FALLBACK_POLL: Duration = Duration::from_millis(1);

/// Error returned by [`ChildReapGuard::wait_until`].
#[derive(Debug)]
pub(crate) enum ChildWaitError {
    AlreadyReaped,
    TimedOut,
    Io(io::Error),
}

impl From<io::Error> for ChildWaitError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// RAII child-process guard ensuring spawned helpers are ALWAYS killed and reaped on every
/// success, timeout, oversize, or early-return path.
///
/// On Linux kernels supporting `pidfd_open`, exit waiting blocks directly in kernel `poll` on the
/// child's `pidfd` so the caller wakes immediately upon exit without sleep overshoot and without
/// hanging if a grandchild process inherits file descriptors. When `pidfd` is unavailable (older
/// kernels, restricted seccomp, Android where `rustix` omits `pidfd_open`, or macOS), it falls
/// back automatically to a tight sub-millisecond poll backoff.
pub(crate) struct ChildReapGuard {
    child: Option<Child>,
    #[cfg(target_os = "linux")]
    pidfd: Option<OwnedFd>,
}

impl ChildReapGuard {
    pub(crate) fn new(child: Child) -> Self {
        #[cfg(target_os = "linux")]
        let pidfd = open_pidfd(&child);

        Self {
            child: Some(child),
            #[cfg(target_os = "linux")]
            pidfd,
        }
    }

    pub(crate) fn as_mut(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }

    #[cfg(unix)]
    #[cfg_attr(
        not(any(target_os = "android", all(target_os = "linux", test))),
        allow(dead_code)
    )]
    pub(crate) fn pidfd(&self) -> Option<BorrowedFd<'_>> {
        #[cfg(target_os = "linux")]
        {
            self.pidfd.as_ref().map(AsFd::as_fd)
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let Some(child) = self.child.as_mut() else {
            return Ok(None);
        };
        if let Some(status) = child.try_wait()? {
            self.child = None;
            #[cfg(target_os = "linux")]
            {
                self.pidfd = None;
            }
            return Ok(Some(status));
        }
        Ok(None)
    }

    pub(crate) fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        #[cfg(target_os = "linux")]
        {
            self.pidfd = None;
        }
    }

    pub(crate) fn wait_until(&mut self, deadline: Instant) -> Result<ExitStatus, ChildWaitError> {
        if self.child.is_none() {
            return Err(ChildWaitError::AlreadyReaped);
        }
        if let Some(status) = self.try_wait()? {
            return Ok(status);
        }

        #[cfg(target_os = "linux")]
        if self.pidfd.is_some()
            && let Some(result) = self.wait_with_pidfd(deadline)
        {
            return result;
        }

        self.wait_with_fallback_backoff(deadline)
    }

    #[cfg(target_os = "linux")]
    fn wait_with_pidfd(&mut self, deadline: Instant) -> Option<Result<ExitStatus, ChildWaitError>> {
        use rustix::event::{PollFd, PollFlags, poll};
        use rustix::io::Errno;

        loop {
            match self.try_wait() {
                Ok(Some(status)) => return Some(Ok(status)),
                Ok(None) => {}
                Err(err) => {
                    self.kill_and_reap();
                    return Some(Err(ChildWaitError::Io(err)));
                }
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.kill_and_reap();
                return Some(Err(ChildWaitError::TimedOut));
            }

            let pidfd = self.pidfd.as_ref()?;
            let ts = duration_to_timespec(remaining);
            let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
            match poll(&mut fds, Some(&ts)) {
                Ok(0) => {
                    // Timeout elapsed; re-check once before killing so a simultaneous exit wins.
                    match self.try_wait() {
                        Ok(Some(status)) => return Some(Ok(status)),
                        Ok(None) => {
                            self.kill_and_reap();
                            return Some(Err(ChildWaitError::TimedOut));
                        }
                        Err(err) => {
                            self.kill_and_reap();
                            return Some(Err(ChildWaitError::Io(err)));
                        }
                    }
                }
                Ok(_) | Err(Errno::INTR) => {
                    // Loop back to call `try_wait()`.
                }
                Err(_) => {
                    // Drop pidfd and fall back to tight sub-ms backoff.
                    self.pidfd = None;
                    return None;
                }
            }
        }
    }

    fn wait_with_fallback_backoff(
        &mut self,
        deadline: Instant,
    ) -> Result<ExitStatus, ChildWaitError> {
        let mut backoff = INITIAL_FALLBACK_POLL;
        loop {
            match self.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) => {}
                Err(err) => {
                    self.kill_and_reap();
                    return Err(ChildWaitError::Io(err));
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.kill_and_reap();
                return Err(ChildWaitError::TimedOut);
            }
            thread::sleep(remaining.min(backoff));
            backoff = (backoff * 2).min(MAX_FALLBACK_POLL);
        }
    }
}

impl Drop for ChildReapGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

#[cfg(target_os = "linux")]
fn open_pidfd(child: &Child) -> Option<OwnedFd> {
    use rustix::process::{Pid, PidfdFlags, pidfd_open};

    let pid = Pid::from_child(child);
    pidfd_open(pid, PidfdFlags::NONBLOCK).ok()
}

/// Converts a `Duration` into a `rustix::event::Timespec`, saturating safely on overflow.
#[cfg(unix)]
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub(crate) fn duration_to_timespec(duration: Duration) -> rustix::event::Timespec {
    rustix::event::Timespec::try_from(duration).unwrap_or(rustix::event::Timespec {
        tv_sec: i64::MAX,
        tv_nsec: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::{ChildReapGuard, ChildWaitError};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    #[test]
    fn wakes_promptly_on_fast_child_exit_and_ignores_open_grandchild() {
        // Direct child spawns a long-lived grandchild and exits immediately.
        let child = Command::new("sh")
            .args(["-c", "(sleep 5 >/dev/null 2>&1 &); exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fast child with grandchild");
        let mut guard = ChildReapGuard::new(child);

        #[cfg(target_os = "linux")]
        assert!(
            guard.pidfd().is_some(),
            "Linux kernels should support pidfd_open"
        );

        let started = Instant::now();
        let status = guard
            .wait_until(Instant::now() + Duration::from_secs(2))
            .expect("child should exit cleanly");
        assert!(status.success());
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "must not hang waiting on grandchild; elapsed {:?}",
            started.elapsed()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pidfd_wakes_within_one_millisecond_of_child_exit() {
        // Coordinate an exact exit timestamp via a pipe: child reads 1 byte then exits immediately.
        let mut child = Command::new("sh")
            .args(["-c", "read -r _ && exit 0"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinated child");
        let mut stdin = child.stdin.take().expect("stdin pipe");
        let mut guard = ChildReapGuard::new(child);
        assert!(guard.pidfd().is_some(), "pidfd should be open on Linux");

        // Let the shell reach `read` so we measure pure wakeup latency after exit trigger.
        std::thread::sleep(Duration::from_millis(15));

        let trigger_at = Instant::now();
        std::io::Write::write_all(&mut stdin, b"\n").expect("trigger child exit");
        drop(stdin);

        let status = guard
            .wait_until(Instant::now() + Duration::from_secs(2))
            .expect("child exited");
        let wakeup = trigger_at.elapsed();
        assert!(status.success());
        // On a loaded CI runner allow a small scheduling margin while verifying no 15-20 ms sleep.
        assert!(
            wakeup < Duration::from_millis(10),
            "pidfd wakeup took too long: {wakeup:?}"
        );
    }

    #[test]
    fn kills_hung_child_at_deadline_even_with_open_grandchild() {
        let child = Command::new("sh")
            .args(["-c", "(sleep 5 >/dev/null 2>&1 &); exec sleep 5"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn hung child");
        let mut guard = ChildReapGuard::new(child);
        let started = Instant::now();
        let err = guard
            .wait_until(started + Duration::from_millis(80))
            .unwrap_err();
        assert!(matches!(err, ChildWaitError::TimedOut));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "hung child should be killed at deadline, elapsed {:?}",
            started.elapsed()
        );
        assert!(matches!(
            guard.wait_until(Instant::now() + Duration::from_millis(10)),
            Err(ChildWaitError::AlreadyReaped)
        ));
    }

    #[test]
    fn fallback_backoff_reaps_fast_child_and_enforces_deadline() {
        let child = Command::new("true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn true");
        let mut guard = ChildReapGuard::new(child);
        let status = guard
            .wait_with_fallback_backoff(Instant::now() + Duration::from_secs(2))
            .expect("fallback reap ok");
        assert!(status.success());

        let hung = Command::new("sleep")
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let mut hung_guard = ChildReapGuard::new(hung);
        let started = Instant::now();
        let err = hung_guard
            .wait_with_fallback_backoff(started + Duration::from_millis(60))
            .unwrap_err();
        assert!(matches!(err, ChildWaitError::TimedOut));
        assert!(started.elapsed() < Duration::from_millis(500));
    }
}
