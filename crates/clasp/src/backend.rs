use crate::process::{ChildReapGuard, ChildWaitError};
use crate::protocol::{ClaspError, clamp_max_bytes};
use std::env;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const HELPER_TIMEOUT: Duration = Duration::from_secs(5);

/// Clipboard backend selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendKind {
    Auto,
    Termux,
    Wayland,
    X11,
}

/// Abstract clipboard provider (real OS backends or in-memory test double).
pub trait ClipboardBackend: Send + Sync {
    fn name(&self) -> &'static str;

    /// Reads clipboard bytes up to `max_bytes`.
    ///
    /// # Errors
    /// Returns [`ClaspError::PayloadTooLarge`] or [`ClaspError::ClipboardUnavailable`].
    fn get(&self, max_bytes: usize) -> Result<Vec<u8>, ClaspError>;

    /// Writes `data` to the clipboard.
    ///
    /// # Errors
    /// Returns [`ClaspError::ClipboardUnavailable`] or [`ClaspError::Io`].
    fn set(&self, data: &[u8]) -> Result<(), ClaspError>;
}

/// Thread-safe in-memory clipboard for deterministic tests.
#[derive(Debug, Default)]
pub struct MemoryClipboard {
    data: Mutex<Vec<u8>>,
}

impl MemoryClipboard {
    #[must_use]
    pub fn with_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            data: Mutex::new(bytes.into()),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<u8> {
        self.data
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl ClipboardBackend for MemoryClipboard {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn get(&self, max_bytes: usize) -> Result<Vec<u8>, ClaspError> {
        let limit = clamp_max_bytes(max_bytes);
        let guard = self
            .data
            .lock()
            .map_err(|_| ClaspError::ClipboardUnavailable("memory lock poisoned".to_owned()))?;
        if guard.len() > limit {
            return Err(ClaspError::PayloadTooLarge {
                size: guard.len(),
                limit,
            });
        }
        Ok(guard.clone())
    }

    fn set(&self, data: &[u8]) -> Result<(), ClaspError> {
        let mut guard = self
            .data
            .lock()
            .map_err(|_| ClaspError::ClipboardUnavailable("memory lock poisoned".to_owned()))?;
        guard.clear();
        guard.extend_from_slice(data);
        Ok(())
    }
}

fn map_child_wait_error(err: ChildWaitError) -> ClaspError {
    match err {
        ChildWaitError::AlreadyReaped => {
            ClaspError::ClipboardUnavailable("clipboard helper already reaped".to_owned())
        }
        ChildWaitError::TimedOut => {
            ClaspError::ClipboardUnavailable("clipboard helper timed out".to_owned())
        }
        ChildWaitError::Io(io_err) => ClaspError::Io(io_err),
    }
}

/// Command-backed OS clipboard implementation with bounded execution deadline and zombie-free cleanup.
struct CommandClipboard {
    name: &'static str,
    get_cmd: (&'static str, &'static [&'static str]),
    set_cmd: (&'static str, &'static [&'static str]),
    timeout: Duration,
}

impl ClipboardBackend for CommandClipboard {
    fn name(&self) -> &'static str {
        self.name
    }

    fn get(&self, max_bytes: usize) -> Result<Vec<u8>, ClaspError> {
        let limit = clamp_max_bytes(max_bytes);
        let deadline = Instant::now() + self.timeout;
        let spawned = Command::new(self.get_cmd.0)
            .args(self.get_cmd.1)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| {
                ClaspError::ClipboardUnavailable(format!(
                    "failed to spawn {}: {err}",
                    self.get_cmd.0
                ))
            })?;
        let mut guard = ChildReapGuard::new(spawned);
        let stdout = guard
            .as_mut()
            .and_then(|c| c.stdout.take())
            .ok_or_else(|| {
                ClaspError::ClipboardUnavailable("missing helper stdout pipe".to_owned())
            })?;

        let buf = thread::scope(|scope| {
            let (tx, rx) = mpsc::channel();
            scope.spawn(move || {
                let mut buf = Vec::new();
                let cap = u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX);
                let res = stdout.take(cap).read_to_end(&mut buf).map(|_| buf);
                let _ = tx.send(res);
            });

            let wait_time = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(wait_time) {
                Ok(Ok(data)) => {
                    if data.len() > limit {
                        // Immediately kill & reap on oversize instead of waiting for helper exit.
                        guard.kill_and_reap();
                        Err(ClaspError::PayloadTooLarge {
                            size: data.len(),
                            limit,
                        })
                    } else {
                        Ok(data)
                    }
                }
                Ok(Err(err)) => {
                    guard.kill_and_reap();
                    Err(ClaspError::Io(err))
                }
                Err(_) => {
                    guard.kill_and_reap();
                    Err(ClaspError::ClipboardUnavailable(format!(
                        "{} timed out reading clipboard",
                        self.get_cmd.0
                    )))
                }
            }
        })?;

        let status = guard.wait_until(deadline).map_err(map_child_wait_error)?;
        if !status.success() {
            return Err(ClaspError::ClipboardUnavailable(format!(
                "{} exited with {status}",
                self.get_cmd.0
            )));
        }
        Ok(buf)
    }

    fn set(&self, data: &[u8]) -> Result<(), ClaspError> {
        let deadline = Instant::now() + self.timeout;
        let spawned = Command::new(self.set_cmd.0)
            .args(self.set_cmd.1)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| {
                ClaspError::ClipboardUnavailable(format!(
                    "failed to spawn {}: {err}",
                    self.set_cmd.0
                ))
            })?;
        let mut guard = ChildReapGuard::new(spawned);
        let mut stdin = guard.as_mut().and_then(|c| c.stdin.take()).ok_or_else(|| {
            ClaspError::ClipboardUnavailable("missing helper stdin pipe".to_owned())
        })?;

        thread::scope(|scope| {
            let (tx, rx) = mpsc::channel();
            scope.spawn(move || {
                let res = stdin.write_all(data).and_then(|()| stdin.flush());
                drop(stdin);
                let _ = tx.send(res);
            });

            let wait_time = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(wait_time) {
                Ok(Ok(())) => Ok(()),
                Ok(Err(err)) => {
                    guard.kill_and_reap();
                    Err(ClaspError::Io(err))
                }
                Err(_) => {
                    guard.kill_and_reap();
                    Err(ClaspError::ClipboardUnavailable(format!(
                        "{} timed out writing clipboard",
                        self.set_cmd.0
                    )))
                }
            }
        })?;

        let status = guard.wait_until(deadline).map_err(map_child_wait_error)?;
        if !status.success() {
            return Err(ClaspError::ClipboardUnavailable(format!(
                "{} exited with {status}",
                self.set_cmd.0
            )));
        }
        Ok(())
    }
}

fn command_exists(program: &str) -> bool {
    if program.contains('/') {
        return Path::new(program).is_file();
    }
    env::var_os("PATH")
        .is_some_and(|paths| env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
}

#[cfg(target_os = "android")]
const ANDROID_CMD_BIN: &str = "/system/bin/cmd";

#[cfg(any(target_os = "android", all(target_os = "linux", test)))]
const TERMUX_API_RECEIVER: &str = "com.termux.api/.TermuxApiReceiver";

/// Classification of failures from [`TermuxNativeClipboard::invoke_native`].
#[cfg(any(target_os = "android", all(target_os = "linux", test)))]
enum NativeInvokeError {
    /// Permanent broadcast failure (`NotFound`, `PermissionDenied`, or non-zero command exit)
    /// that trips the fallback latch when a fallback backend is available.
    Permanent(ClaspError),
    /// Transient I/O or deadline failure that falls back for the current call without latching.
    Transient(ClaspError),
    /// Output exceeded `max_output_bytes`; fails closed without fallback and without latching.
    PayloadTooLarge { size: usize, limit: usize },
}

/// Direct Android/Termux clipboard backend using `/system/bin/cmd activity broadcast`
/// and abstract Unix sockets, bypassing the `termux-clipboard-*` shell wrapper and the
/// `$PREFIX/bin/am` ART-JVM cold start (~15 ms instead of ~350 ms). Falls back to
/// `CommandClipboard` automatically if `/system/bin/cmd` fails on a given device, latching
/// permanent broadcast failures so long-lived brokers do not repeat failing broadcasts.
#[cfg(any(target_os = "android", all(target_os = "linux", test)))]
struct TermuxNativeClipboard {
    cmd_bin: std::borrow::Cow<'static, str>,
    fallback: Option<Box<dyn ClipboardBackend>>,
    timeout: Duration,
    native_disabled: std::sync::atomic::AtomicBool,
}

#[cfg(any(target_os = "android", all(target_os = "linux", test)))]
impl TermuxNativeClipboard {
    fn random_socket_name(prefix: &str) -> Result<String, ClaspError> {
        use std::fmt::Write as _;
        let mut bytes = [0_u8; 8];
        getrandom::fill(&mut bytes)
            .map_err(|err| ClaspError::ClipboardUnavailable(format!("RNG failed: {err}")))?;
        let mut name = String::with_capacity(prefix.len() + 16);
        name.push_str(prefix);
        for b in bytes {
            let _ = write!(name, "{b:02x}");
        }
        Ok(name)
    }

    fn bind_abstract(name: &str) -> Result<std::os::unix::net::UnixListener, ClaspError> {
        #[cfg(target_os = "android")]
        use std::os::android::net::SocketAddrExt;
        #[cfg(all(target_os = "linux", test))]
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixListener};

        let addr = SocketAddr::from_abstract_name(name.as_bytes()).map_err(|err| {
            ClaspError::ClipboardUnavailable(format!("abstract socket name error: {err}"))
        })?;
        let listener = UnixListener::bind_addr(&addr).map_err(|err| {
            ClaspError::ClipboardUnavailable(format!("abstract socket bind failed: {err}"))
        })?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    }

    fn flush_in_stream(
        stream: &mut std::os::unix::net::UnixStream,
        payload: &[u8],
        offset: &mut usize,
    ) -> Result<bool, ClaspError> {
        while *offset < payload.len() {
            match stream.write(&payload[*offset..]) {
                Ok(0) => {
                    return Err(ClaspError::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "termux-api input socket write returned 0 bytes",
                    )));
                }
                Ok(written) => *offset += written,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
                Err(err) => return Err(ClaspError::Io(err)),
            }
        }
        let _ = stream.shutdown(std::net::Shutdown::Write);
        Ok(true)
    }

    fn drain_out_stream(
        stream: &mut std::os::unix::net::UnixStream,
        buf: &mut Vec<u8>,
        max_output_bytes: usize,
    ) -> Result<bool, NativeInvokeError> {
        let hard_cap = max_output_bytes.saturating_add(1);
        let mut scratch = [0_u8; 8192];
        loop {
            let remaining = hard_cap.saturating_sub(buf.len());
            if remaining == 0 {
                return Err(NativeInvokeError::PayloadTooLarge {
                    size: buf.len(),
                    limit: max_output_bytes,
                });
            }
            let chunk_len = remaining.min(scratch.len());
            match stream.read(&mut scratch[..chunk_len]) {
                Ok(0) => return Ok(true),
                Ok(read) => {
                    buf.extend_from_slice(&scratch[..read]);
                    if buf.len() > max_output_bytes {
                        return Err(NativeInvokeError::PayloadTooLarge {
                            size: buf.len(),
                            limit: max_output_bytes,
                        });
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
                Err(err) => return Err(NativeInvokeError::Transient(ClaspError::Io(err))),
            }
        }
    }

    fn invoke_native(
        &self,
        extra_args: &[&str],
        stdin_payload: Option<&[u8]>,
        max_output_bytes: usize,
    ) -> Result<Vec<u8>, NativeInvokeError> {
        let deadline = Instant::now() + self.timeout;
        let in_name =
            Self::random_socket_name("clasp_in_").map_err(NativeInvokeError::Transient)?;
        let out_name =
            Self::random_socket_name("clasp_out_").map_err(NativeInvokeError::Transient)?;
        let in_listener = Self::bind_abstract(&in_name).map_err(NativeInvokeError::Transient)?;
        let out_listener = Self::bind_abstract(&out_name).map_err(NativeInvokeError::Transient)?;

        let spawned = Command::new(self.cmd_bin.as_ref())
            .args([
                "activity",
                "broadcast",
                "--user",
                "0",
                "-n",
                TERMUX_API_RECEIVER,
                "--es",
                "api_method",
                "Clipboard",
                "--es",
                "socket_input",
                &in_name,
                "--es",
                "socket_output",
                &out_name,
            ])
            .args(extra_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| {
                let clasp_err = ClaspError::ClipboardUnavailable(format!(
                    "failed to spawn {}: {err}",
                    self.cmd_bin
                ));
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) {
                    NativeInvokeError::Permanent(clasp_err)
                } else {
                    NativeInvokeError::Transient(clasp_err)
                }
            })?;
        let mut guard = ChildReapGuard::new(spawned);

        self.run_ipc_loop(
            in_listener,
            out_listener,
            &mut guard,
            stdin_payload,
            max_output_bytes,
            deadline,
        )
    }

    fn poll_ipc_ready(
        input_listener: Option<&std::os::unix::net::UnixListener>,
        input_stream: Option<&std::os::unix::net::UnixStream>,
        output_listener: Option<&std::os::unix::net::UnixListener>,
        output_stream: Option<&std::os::unix::net::UnixStream>,
        pidfd: Option<std::os::fd::BorrowedFd<'_>>,
        budget: Duration,
    ) -> Result<Option<[bool; 5]>, ClaspError> {
        use crate::process::duration_to_timespec;
        use rustix::event::{PollFd, PollFlags, poll};
        use rustix::io::Errno;

        let mut fds = Vec::with_capacity(5);
        let idx_in_accept = input_listener.map(|listener| {
            let idx = fds.len();
            fds.push(PollFd::new(listener, PollFlags::IN));
            idx
        });
        let idx_in_write = input_stream.map(|stream| {
            let idx = fds.len();
            fds.push(PollFd::new(stream, PollFlags::OUT));
            idx
        });
        let idx_out_accept = output_listener.map(|listener| {
            let idx = fds.len();
            fds.push(PollFd::new(listener, PollFlags::IN));
            idx
        });
        let idx_out_read = output_stream.map(|stream| {
            let idx = fds.len();
            fds.push(PollFd::new(stream, PollFlags::IN));
            idx
        });
        let idx_pidfd = pidfd.map(|fd| {
            let idx = fds.len();
            fds.push(PollFd::from_borrowed_fd(fd, PollFlags::IN));
            idx
        });

        let ts = duration_to_timespec(budget);
        match poll(&mut fds, Some(&ts)) {
            Ok(_) => {}
            Err(Errno::INTR) => return Ok(None),
            Err(err) => return Err(ClaspError::Io(std::io::Error::from(err))),
        }

        let is_ready = |idx: Option<usize>, mask: PollFlags| -> bool {
            idx.is_some_and(|i| fds[i].revents().intersects(mask))
        };
        let rd_mask = PollFlags::IN | PollFlags::HUP | PollFlags::ERR;
        let wr_mask = PollFlags::OUT | PollFlags::HUP | PollFlags::ERR;
        Ok(Some([
            is_ready(idx_in_accept, rd_mask),
            is_ready(idx_in_write, wr_mask),
            is_ready(idx_out_accept, rd_mask),
            is_ready(idx_out_read, rd_mask),
            is_ready(idx_pidfd, rd_mask),
        ]))
    }

    fn check_child_exit(
        &self,
        guard: &mut ChildReapGuard,
        child_status: &mut Option<std::process::ExitStatus>,
    ) -> Result<(), NativeInvokeError> {
        if child_status.is_some() {
            return Ok(());
        }
        if let Some(status) = guard
            .try_wait()
            .map_err(|err| NativeInvokeError::Transient(ClaspError::Io(err)))?
        {
            if !status.success() {
                return Err(NativeInvokeError::Permanent(
                    ClaspError::ClipboardUnavailable(format!(
                        "{} exited with {status}",
                        self.cmd_bin
                    )),
                ));
            }
            *child_status = Some(status);
        }
        Ok(())
    }

    fn accept_in_stream(
        active_listener: &mut Option<std::os::unix::net::UnixListener>,
        in_stream: &mut Option<std::os::unix::net::UnixStream>,
        payload: &[u8],
        in_offset: &mut usize,
        in_done: &mut bool,
    ) -> Result<(), NativeInvokeError> {
        let Some(listener) = active_listener.as_ref() else {
            return Ok(());
        };
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream
                    .set_nonblocking(true)
                    .map_err(|err| NativeInvokeError::Transient(ClaspError::Io(err)))?;
                *active_listener = None;
                match Self::flush_in_stream(&mut stream, payload, in_offset) {
                    Ok(true) => *in_done = true,
                    Ok(false) => *in_stream = Some(stream),
                    Err(err) => return Err(NativeInvokeError::Transient(err)),
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(NativeInvokeError::Transient(ClaspError::Io(err))),
        }
        Ok(())
    }

    fn accept_out_stream(
        active_listener: &mut Option<std::os::unix::net::UnixListener>,
        out_stream: &mut Option<std::os::unix::net::UnixStream>,
        buf: &mut Vec<u8>,
        max_output_bytes: usize,
        out_done: &mut bool,
    ) -> Result<(), NativeInvokeError> {
        let Some(listener) = active_listener.as_ref() else {
            return Ok(());
        };
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream
                    .set_nonblocking(true)
                    .map_err(|err| NativeInvokeError::Transient(ClaspError::Io(err)))?;
                *active_listener = None;
                if Self::drain_out_stream(&mut stream, buf, max_output_bytes)? {
                    *out_done = true;
                } else {
                    *out_stream = Some(stream);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(NativeInvokeError::Transient(ClaspError::Io(err))),
        }
        Ok(())
    }

    fn finish_child_wait(
        &self,
        guard: &mut ChildReapGuard,
        child_status: Option<std::process::ExitStatus>,
        deadline: Instant,
    ) -> Result<(), NativeInvokeError> {
        let status = match child_status {
            Some(status) => status,
            None => guard
                .wait_until(deadline)
                .map_err(|err| NativeInvokeError::Transient(map_child_wait_error(err)))?,
        };
        if !status.success() {
            return Err(NativeInvokeError::Permanent(
                ClaspError::ClipboardUnavailable(format!("{} exited with {status}", self.cmd_bin)),
            ));
        }
        Ok(())
    }

    fn run_ipc_loop(
        &self,
        in_listener: std::os::unix::net::UnixListener,
        out_listener: std::os::unix::net::UnixListener,
        guard: &mut ChildReapGuard,
        stdin_payload: Option<&[u8]>,
        max_output_bytes: usize,
        deadline: Instant,
    ) -> Result<Vec<u8>, NativeInvokeError> {
        use std::os::unix::net::UnixStream;

        let (_keep_in_listener, mut active_in_listener) = if stdin_payload.is_some() {
            (None, Some(in_listener))
        } else {
            (Some(in_listener), None)
        };
        let mut in_stream: Option<UnixStream> = None;
        let mut in_offset: usize = 0;
        let mut in_done = stdin_payload.is_none();

        let mut active_out_listener = Some(out_listener);
        let mut out_stream: Option<UnixStream> = None;
        let mut out_done = false;
        let mut buf = Vec::new();

        let mut child_status: Option<std::process::ExitStatus> = None;
        let mut no_pidfd_cap = Duration::from_micros(250);

        while !(in_done && out_done) {
            self.check_child_exit(guard, &mut child_status)?;

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                guard.kill_and_reap();
                return Err(NativeInvokeError::Transient(
                    ClaspError::ClipboardUnavailable(
                        "termux-api clipboard IPC timed out".to_owned(),
                    ),
                ));
            }

            let pidfd = child_status.is_none().then(|| guard.pidfd()).flatten();
            let poll_budget = if child_status.is_none() && pidfd.is_none() {
                let capped = remaining.min(no_pidfd_cap);
                no_pidfd_cap = (no_pidfd_cap * 2).min(Duration::from_millis(2));
                capped
            } else {
                remaining
            };

            let Some([accept_in, write_in, accept_out, read_out, child_ready]) =
                Self::poll_ipc_ready(
                    active_in_listener.as_ref(),
                    in_stream.as_ref(),
                    active_out_listener.as_ref(),
                    out_stream.as_ref(),
                    pidfd,
                    poll_budget,
                )
                .map_err(|err| {
                    guard.kill_and_reap();
                    NativeInvokeError::Transient(err)
                })?
            else {
                continue;
            };

            if child_ready {
                self.check_child_exit(guard, &mut child_status)?;
            }
            if accept_in {
                Self::accept_in_stream(
                    &mut active_in_listener,
                    &mut in_stream,
                    stdin_payload.unwrap_or_default(),
                    &mut in_offset,
                    &mut in_done,
                )
                .inspect_err(|_| guard.kill_and_reap())?;
            }
            if write_in
                && let Some(stream) = in_stream.as_mut()
                && Self::flush_in_stream(stream, stdin_payload.unwrap_or_default(), &mut in_offset)
                    .map_err(|err| {
                        guard.kill_and_reap();
                        NativeInvokeError::Transient(err)
                    })?
            {
                in_stream = None;
                in_done = true;
            }
            if accept_out {
                Self::accept_out_stream(
                    &mut active_out_listener,
                    &mut out_stream,
                    &mut buf,
                    max_output_bytes,
                    &mut out_done,
                )
                .inspect_err(|_| guard.kill_and_reap())?;
            }
            if read_out
                && let Some(stream) = out_stream.as_mut()
                && Self::drain_out_stream(stream, &mut buf, max_output_bytes)
                    .inspect_err(|_| guard.kill_and_reap())?
            {
                out_stream = None;
                out_done = true;
            }
        }

        self.finish_child_wait(guard, child_status, deadline)?;
        Ok(buf)
    }
}

#[cfg(any(target_os = "android", all(target_os = "linux", test)))]
impl ClipboardBackend for TermuxNativeClipboard {
    fn name(&self) -> &'static str {
        "termux-native"
    }

    fn get(&self, max_bytes: usize) -> Result<Vec<u8>, ClaspError> {
        use std::sync::atomic::Ordering;

        let limit = clamp_max_bytes(max_bytes);
        if self.native_disabled.load(Ordering::Acquire)
            && let Some(fb) = self.fallback.as_deref()
        {
            return fb.get(limit);
        }
        match self.invoke_native(&[], None, limit) {
            Ok(bytes) => Ok(bytes),
            Err(NativeInvokeError::PayloadTooLarge { size, limit }) => {
                Err(ClaspError::PayloadTooLarge { size, limit })
            }
            Err(NativeInvokeError::Permanent(err)) => {
                if let Some(fb) = self.fallback.as_deref() {
                    self.native_disabled.store(true, Ordering::Release);
                    fb.get(limit)
                } else {
                    Err(err)
                }
            }
            Err(NativeInvokeError::Transient(err)) => self
                .fallback
                .as_deref()
                .map_or(Err(err), |fb| fb.get(limit)),
        }
    }

    fn set(&self, data: &[u8]) -> Result<(), ClaspError> {
        use std::sync::atomic::Ordering;

        if self.native_disabled.load(Ordering::Acquire)
            && let Some(fb) = self.fallback.as_deref()
        {
            return fb.set(data);
        }
        match self.invoke_native(
            &["--es", "api_version", "2", "--ez", "set", "true"],
            Some(data),
            4096,
        ) {
            Ok(_) => Ok(()),
            Err(NativeInvokeError::PayloadTooLarge { size, limit }) => {
                Err(ClaspError::PayloadTooLarge { size, limit })
            }
            Err(NativeInvokeError::Permanent(err)) => {
                if let Some(fb) = self.fallback.as_deref() {
                    self.native_disabled.store(true, Ordering::Release);
                    fb.set(data)
                } else {
                    Err(err)
                }
            }
            Err(NativeInvokeError::Transient(err)) => {
                self.fallback.as_deref().map_or(Err(err), |fb| fb.set(data))
            }
        }
    }
}

fn make_termux() -> Result<Box<dyn ClipboardBackend>, ClaspError> {
    let has_wrappers =
        command_exists("termux-clipboard-get") && command_exists("termux-clipboard-set");
    #[cfg(target_os = "android")]
    if Path::new(ANDROID_CMD_BIN).is_file() {
        let fallback: Option<Box<dyn ClipboardBackend>> = has_wrappers.then(|| {
            Box::new(CommandClipboard {
                name: "termux",
                get_cmd: ("termux-clipboard-get", &[]),
                set_cmd: ("termux-clipboard-set", &[]),
                timeout: HELPER_TIMEOUT,
            }) as Box<dyn ClipboardBackend>
        });
        return Ok(Box::new(TermuxNativeClipboard {
            cmd_bin: std::borrow::Cow::Borrowed(ANDROID_CMD_BIN),
            fallback,
            timeout: HELPER_TIMEOUT,
            native_disabled: std::sync::atomic::AtomicBool::new(false),
        }));
    }
    if !has_wrappers {
        return Err(ClaspError::ClipboardUnavailable(
            "termux-clipboard-get/set not found in PATH (install termux-api)".to_owned(),
        ));
    }
    Ok(Box::new(CommandClipboard {
        name: "termux",
        get_cmd: ("termux-clipboard-get", &[]),
        set_cmd: ("termux-clipboard-set", &[]),
        timeout: HELPER_TIMEOUT,
    }))
}

#[cfg(all(unix, not(target_os = "android")))]
#[derive(Debug, Default)]
struct WaylandClipboard;

#[cfg(all(unix, not(target_os = "android")))]
impl ClipboardBackend for WaylandClipboard {
    fn name(&self) -> &'static str {
        "wayland-native"
    }

    fn get(&self, max_bytes: usize) -> Result<Vec<u8>, ClaspError> {
        use wl_clipboard_rs::paste::{ClipboardType, MimeType, Seat, get_contents};

        let limit = clamp_max_bytes(max_bytes);
        let (reader, _) =
            match get_contents(ClipboardType::Regular, Seat::Unspecified, MimeType::Text) {
                Ok(contents) => contents,
                Err(
                    wl_clipboard_rs::paste::Error::ClipboardEmpty
                    | wl_clipboard_rs::paste::Error::NoMimeType,
                ) => return Ok(Vec::new()),
                Err(err) => return Err(ClaspError::ClipboardUnavailable(err.to_string())),
            };
        let mut bytes = Vec::new();
        reader
            .take(u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX))
            .read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(ClaspError::PayloadTooLarge {
                size: bytes.len(),
                limit,
            });
        }
        Ok(bytes)
    }

    fn set(&self, data: &[u8]) -> Result<(), ClaspError> {
        spawn_native_owner(NativeOwner::Wayland, data)
    }
}

fn make_wayland() -> Result<Box<dyn ClipboardBackend>, ClaspError> {
    #[cfg(all(unix, not(target_os = "android")))]
    {
        if env::var_os("WAYLAND_DISPLAY").is_none() {
            return Err(ClaspError::ClipboardUnavailable(
                "WAYLAND_DISPLAY is not set".to_owned(),
            ));
        }
        Ok(Box::new(WaylandClipboard))
    }
    #[cfg(any(not(unix), target_os = "android"))]
    Err(ClaspError::ClipboardUnavailable(
        "native Wayland clipboard is unavailable on this target".to_owned(),
    ))
}

#[cfg(all(unix, not(target_os = "android")))]
#[derive(Debug, Default)]
struct X11Clipboard;

#[cfg(all(unix, not(target_os = "android")))]
impl ClipboardBackend for X11Clipboard {
    fn name(&self) -> &'static str {
        "x11-native"
    }

    fn get(&self, max_bytes: usize) -> Result<Vec<u8>, ClaspError> {
        let limit = clamp_max_bytes(max_bytes);
        let mut clipboard = arboard::Clipboard::new()
            .map_err(|err| ClaspError::ClipboardUnavailable(err.to_string()))?;
        let text = match clipboard.get_text() {
            Ok(text) => text,
            Err(arboard::Error::ContentNotAvailable) => return Ok(Vec::new()),
            Err(err) => return Err(ClaspError::ClipboardUnavailable(err.to_string())),
        };
        let bytes = text.into_bytes();
        if bytes.len() > limit {
            return Err(ClaspError::PayloadTooLarge {
                size: bytes.len(),
                limit,
            });
        }
        Ok(bytes)
    }

    fn set(&self, data: &[u8]) -> Result<(), ClaspError> {
        if std::str::from_utf8(data).is_err() {
            return Err(ClaspError::ClipboardUnavailable(
                "clipboard text is not UTF-8".to_owned(),
            ));
        }
        spawn_native_owner(NativeOwner::X11, data)
    }
}

/// Environment marker that turns a Clasp-embedding binary into a detached native clipboard owner.
#[cfg(all(unix, not(target_os = "android")))]
const NATIVE_OWNER_ENV: &str = "CLASP_INTERNAL_CLIPBOARD_OWNER";

/// Readiness handshake written by the owner after it holds the selection.
#[cfg(all(unix, not(target_os = "android")))]
const NATIVE_OWNER_READY: &[u8; 6] = b"ready\n";

#[cfg(all(unix, not(target_os = "android")))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NativeOwner {
    Wayland,
    X11,
}

#[cfg(all(unix, not(target_os = "android")))]
impl NativeOwner {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Wayland => "wayland",
            Self::X11 => "x11",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "wayland" => Some(Self::Wayland),
            "x11" => Some(Self::X11),
            _ => None,
        }
    }
}

/// Hands `data` to a detached copy of the current executable that owns the native selection.
///
/// X11 and Wayland clipboards are served by the owning process; a short-lived CLI such as
/// `skiff clip` would otherwise lose the content on exit. The owner is the same pure-Rust binary
/// (no `xclip`/`wl-copy`), runs in its own process group, and exits once another client takes the
/// selection.
#[cfg(all(unix, not(target_os = "android")))]
fn spawn_native_owner(owner: NativeOwner, data: &[u8]) -> Result<(), ClaspError> {
    use std::os::unix::process::CommandExt;

    if data.len() > crate::protocol::HARD_MAX_BYTES {
        return Err(ClaspError::PayloadTooLarge {
            size: data.len(),
            limit: crate::protocol::HARD_MAX_BYTES,
        });
    }
    let exe = env::current_exe().map_err(|err| {
        ClaspError::ClipboardUnavailable(format!("cannot locate clipboard owner executable: {err}"))
    })?;
    let mut child = Command::new(exe)
        .env(NATIVE_OWNER_ENV, owner.as_str())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|err| {
            ClaspError::ClipboardUnavailable(format!("failed to start clipboard owner: {err}"))
        })?;
    let handshake = (|| -> Result<(), ClaspError> {
        let mut stdin = child.stdin.take().ok_or_else(|| {
            ClaspError::ClipboardUnavailable("clipboard owner stdin unavailable".to_owned())
        })?;
        stdin.write_all(data)?;
        drop(stdin);
        let mut stdout = child.stdout.take().ok_or_else(|| {
            ClaspError::ClipboardUnavailable("clipboard owner stdout unavailable".to_owned())
        })?;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut ready = [0_u8; NATIVE_OWNER_READY.len()];
            let _ = tx.send(stdout.read_exact(&mut ready).map(|()| ready));
        });
        match rx.recv_timeout(HELPER_TIMEOUT) {
            Ok(Ok(ready)) if &ready == NATIVE_OWNER_READY => Ok(()),
            Ok(_) => Err(ClaspError::ClipboardUnavailable(format!(
                "native {} clipboard owner failed to take the selection",
                owner.as_str()
            ))),
            Err(_) => Err(ClaspError::ClipboardUnavailable(format!(
                "native {} clipboard owner timed out",
                owner.as_str()
            ))),
        }
    })();
    if let Err(err) = handshake {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    // Reap the owner once it loses the selection so long-lived brokers never accumulate zombies;
    // a short-lived caller simply exits and the owner is reparented.
    thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// Serves a native desktop clipboard payload when this process was started as a detached owner.
///
/// Every binary that can construct the native Wayland/X11 backends must call this first in `main`
/// and exit with the returned code when it is `Some`.
#[must_use]
pub fn run_native_owner_if_requested() -> Option<std::process::ExitCode> {
    #[cfg(all(unix, not(target_os = "android")))]
    {
        let raw = env::var_os(NATIVE_OWNER_ENV)?;
        let owner = raw.to_str().and_then(NativeOwner::parse);
        let mut data = Vec::new();
        let limit = crate::protocol::HARD_MAX_BYTES;
        let read = std::io::stdin()
            .lock()
            .take(u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX))
            .read_to_end(&mut data);
        let served = match (owner, read) {
            (Some(_), Ok(_)) if data.len() > limit => Err(()),
            (Some(NativeOwner::Wayland), Ok(_)) => serve_wayland_owner(data),
            (Some(NativeOwner::X11), Ok(_)) => serve_x11_owner(data),
            _ => Err(()),
        };
        Some(if served.is_ok() {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        })
    }
    #[cfg(any(not(unix), target_os = "android"))]
    None
}

#[cfg(all(unix, not(target_os = "android")))]
fn signal_native_owner_ready() -> Result<(), ()> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(NATIVE_OWNER_READY)
        .and_then(|()| stdout.flush())
        .map_err(|_| ())
}

#[cfg(all(unix, not(target_os = "android")))]
fn serve_wayland_owner(data: Vec<u8>) -> Result<(), ()> {
    use wl_clipboard_rs::copy::{MimeType, Options, Source};

    let mut options = Options::new();
    options.foreground(true);
    let prepared = options
        .prepare_copy(Source::Bytes(data.into_boxed_slice()), MimeType::Text)
        .map_err(|_| ())?;
    signal_native_owner_ready()?;
    prepared.serve().map_err(|_| ())
}

#[cfg(all(unix, not(target_os = "android")))]
fn serve_x11_owner(data: Vec<u8>) -> Result<(), ()> {
    use arboard::SetExtLinux;

    let text = String::from_utf8(data).map_err(|_| ())?;
    let mut clipboard = arboard::Clipboard::new().map_err(|_| ())?;
    clipboard.set_text(text.as_str()).map_err(|_| ())?;
    signal_native_owner_ready()?;
    // Re-assert the same content and block until another client replaces the selection.
    clipboard.set().wait().text(text).map_err(|_| ())
}

fn make_x11() -> Result<Box<dyn ClipboardBackend>, ClaspError> {
    #[cfg(all(unix, not(target_os = "android")))]
    {
        if env::var_os("DISPLAY").is_none() {
            return Err(ClaspError::ClipboardUnavailable(
                "DISPLAY is not set".to_owned(),
            ));
        }
        Ok(Box::new(X11Clipboard))
    }
    #[cfg(any(not(unix), target_os = "android"))]
    Err(ClaspError::ClipboardUnavailable(
        "native X11 clipboard is unavailable on this target".to_owned(),
    ))
}

/// Detects and constructs the appropriate OS clipboard backend.
///
/// # Errors
/// Returns [`ClaspError::ClipboardUnavailable`] when no matching backend is available.
pub fn detect_backend(kind: BackendKind) -> Result<Box<dyn ClipboardBackend>, ClaspError> {
    match kind {
        BackendKind::Termux => make_termux(),
        BackendKind::Wayland => make_wayland(),
        BackendKind::X11 => make_x11(),
        BackendKind::Auto => {
            if env::var_os("TERMUX_VERSION").is_some()
                && let Ok(backend) = make_termux()
            {
                return Ok(backend);
            }
            if env::var_os("WAYLAND_DISPLAY").is_some()
                && let Ok(backend) = make_wayland()
            {
                return Ok(backend);
            }
            if env::var_os("DISPLAY").is_some()
                && let Ok(backend) = make_x11()
            {
                return Ok(backend);
            }
            if let Ok(backend) = make_termux() {
                return Ok(backend);
            }
            if let Ok(backend) = make_wayland() {
                return Ok(backend);
            }
            if let Ok(backend) = make_x11() {
                return Ok(backend);
            }
            Err(ClaspError::ClipboardUnavailable(
                "no clipboard backend available (Termux API, native Wayland, or native X11)"
                    .to_owned(),
            ))
        }
    }
}

/// Returns the detected backend name if any backend is available.
#[must_use]
pub fn detect_backend_name() -> Option<&'static str> {
    detect_backend(BackendKind::Auto).ok().map(|b| b.name())
}

/// Combines `existing` clipboard bytes with `incoming` bytes for `--append` mode,
/// separated by a blank line (`\n\n`), while enforcing `max_bytes`.
///
/// Edge-case semantics:
/// - Empty `existing` clipboard: returns `incoming` verbatim without prepending stray `\n\n`.
/// - Empty `incoming` payload (only reachable with `--allow-empty`): returns `existing` verbatim
///   without appending stray `\n\n`.
/// - Trailing newlines on `existing`:
///   - If `existing` already ends with a blank line (`\n\n` or `\r\n\r\n`), inserts no extra
///     newlines so both slices are preserved verbatim without creating triple-newline gaps.
///   - If `existing` ends with a single `\n` (including `\r\n`), inserts a single `\n` so the
///     boundary is one blank line (`\n\n`) rather than `\n\n\n`.
///   - Otherwise inserts `\n\n` (`existing + "\n\n" + incoming`).
/// - Trailing newlines on `incoming` are preserved verbatim.
/// - Combined byte length is validated against `clamp_max_bytes(max_bytes)` before allocating.
///
/// # Errors
/// Returns [`ClaspError::PayloadTooLarge`] if the combined payload exceeds the clamped byte limit.
pub fn combine_append_payload(
    existing: &[u8],
    incoming: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, ClaspError> {
    let limit = clamp_max_bytes(max_bytes);
    if existing.is_empty() {
        if incoming.len() > limit {
            return Err(ClaspError::PayloadTooLarge {
                size: incoming.len(),
                limit,
            });
        }
        return Ok(incoming.to_vec());
    }
    if incoming.is_empty() {
        if existing.len() > limit {
            return Err(ClaspError::PayloadTooLarge {
                size: existing.len(),
                limit,
            });
        }
        return Ok(existing.to_vec());
    }

    let separator: &[u8] = if existing.ends_with(b"\n\n") || existing.ends_with(b"\r\n\r\n") {
        b""
    } else if existing.ends_with(b"\n") {
        b"\n"
    } else {
        b"\n\n"
    };

    let total = existing
        .len()
        .checked_add(separator.len())
        .and_then(|n| n.checked_add(incoming.len()))
        .ok_or(ClaspError::PayloadTooLarge {
            size: usize::MAX,
            limit,
        })?;
    if total > limit {
        return Err(ClaspError::PayloadTooLarge { size: total, limit });
    }

    let mut combined = Vec::with_capacity(total);
    combined.extend_from_slice(existing);
    combined.extend_from_slice(separator);
    combined.extend_from_slice(incoming);
    Ok(combined)
}

/// Reads the current clipboard from `backend`, appends `incoming` via
/// [`combine_append_payload`], and writes the bounded result back to `backend`.
///
/// Fails closed if reading `backend`, checking bounds, or writing back fails.
///
/// # Errors
/// Returns [`ClaspError`] if reading, combining, or writing the clipboard fails.
pub fn append_to_backend(
    backend: &dyn ClipboardBackend,
    incoming: &[u8],
    max_bytes: usize,
) -> Result<(), ClaspError> {
    let limit = clamp_max_bytes(max_bytes);
    if incoming.len() > limit {
        return Err(ClaspError::PayloadTooLarge {
            size: incoming.len(),
            limit,
        });
    }
    let existing = backend.get(limit)?;
    let combined = combine_append_payload(&existing, incoming, limit)?;
    backend.set(&combined)
}

/// Encodes `data` into a standard OSC 52 escape sequence (`\x1b]52;c;<base64>\x07`)
/// for remote-to-local clipboard writes in Termux, `WezTerm`, Kitty, and Zellij.
///
/// # Errors
/// Returns [`ClaspError::PayloadTooLarge`] if `data.len()` exceeds `max_bytes`.
pub fn osc52_sequence(data: &[u8], max_bytes: usize) -> Result<String, ClaspError> {
    let limit = clamp_max_bytes(max_bytes);
    if data.len() > limit {
        return Err(ClaspError::PayloadTooLarge {
            size: data.len(),
            limit,
        });
    }
    let encoded = base64_encode(data);
    Ok(format!("\x1b]52;c;{encoded}\x07"))
}

/// Encodes arbitrary bytes into standard RFC 4648 Base64 without line breaks.
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(char::from(TABLE[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((triple >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(triple & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        ClipboardBackend, CommandClipboard, MemoryClipboard, append_to_backend,
        combine_append_payload, osc52_sequence,
    };
    use crate::protocol::{ClaspError, DEFAULT_MAX_BYTES};
    use std::time::{Duration, Instant};

    #[test]
    fn memory_clipboard_enforces_limit() {
        let clip = MemoryClipboard::default();
        clip.set(b"abcdef").expect("set");
        assert_eq!(clip.get(DEFAULT_MAX_BYTES).expect("get"), b"abcdef");
        assert!(matches!(
            clip.get(3),
            Err(ClaspError::PayloadTooLarge { size: 6, limit: 3 })
        ));
    }

    #[test]
    fn command_clipboard_aborts_immediately_on_oversize_and_timeout() {
        let fast_oversize = CommandClipboard {
            name: "test-oversize",
            get_cmd: ("bash", &["-c", "printf 'abcdef'; sleep 5"]),
            set_cmd: ("true", &[]),
            timeout: Duration::from_secs(2),
        };
        let started = Instant::now();
        let err = fast_oversize.get(2).unwrap_err();
        assert!(matches!(err, ClaspError::PayloadTooLarge { .. }));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "oversize read must terminate helper immediately instead of waiting"
        );
    }

    #[test]
    fn osc52_encodes_rfc4648_base64() {
        assert_eq!(osc52_sequence(b"", 1024).unwrap(), "\x1b]52;c;\x07");
        assert_eq!(osc52_sequence(b"f", 1024).unwrap(), "\x1b]52;c;Zg==\x07");
        assert_eq!(osc52_sequence(b"fo", 1024).unwrap(), "\x1b]52;c;Zm8=\x07");
        assert_eq!(osc52_sequence(b"foo", 1024).unwrap(), "\x1b]52;c;Zm9v\x07");
        assert_eq!(
            osc52_sequence(b"hello", 1024).unwrap(),
            "\x1b]52;c;aGVsbG8=\x07"
        );
        assert!(matches!(
            osc52_sequence(b"toolong", 4),
            Err(ClaspError::PayloadTooLarge { size: 7, limit: 4 })
        ));
    }

    #[test]
    fn combine_append_payload_handles_empty_nonempty_trailing_newlines_and_limits() {
        // Empty existing clipboard: never prepend stray `\n\n`.
        assert_eq!(
            combine_append_payload(b"", b"first", DEFAULT_MAX_BYTES).unwrap(),
            b"first"
        );
        assert_eq!(
            combine_append_payload(b"", b"first\n", DEFAULT_MAX_BYTES).unwrap(),
            b"first\n"
        );

        // Empty incoming payload (with --allow-empty): preserve existing without stray `\n\n`.
        assert_eq!(
            combine_append_payload(b"existing", b"", DEFAULT_MAX_BYTES).unwrap(),
            b"existing"
        );
        assert_eq!(
            combine_append_payload(b"", b"", DEFAULT_MAX_BYTES).unwrap(),
            b""
        );

        // Standard non-empty join: existing + "\n\n" + new.
        assert_eq!(
            combine_append_payload(b"alpha", b"beta", DEFAULT_MAX_BYTES).unwrap(),
            b"alpha\n\nbeta"
        );

        // Single trailing newline on existing avoids triple-newline gap while preserving incoming trailing newline.
        assert_eq!(
            combine_append_payload(b"alpha\n", b"beta\n", DEFAULT_MAX_BYTES).unwrap(),
            b"alpha\n\nbeta\n"
        );
        assert_eq!(
            combine_append_payload(b"alpha\r\n", b"beta\r\n", DEFAULT_MAX_BYTES).unwrap(),
            b"alpha\r\n\nbeta\r\n"
        );

        // Existing already ending with a blank line does not double up blank lines.
        assert_eq!(
            combine_append_payload(b"alpha\n\n", b"beta", DEFAULT_MAX_BYTES).unwrap(),
            b"alpha\n\nbeta"
        );
        assert_eq!(
            combine_append_payload(b"alpha\r\n\r\n", b"beta", DEFAULT_MAX_BYTES).unwrap(),
            b"alpha\r\n\r\nbeta"
        );
        assert_eq!(
            combine_append_payload(b"alpha\n\n\n", b"beta", DEFAULT_MAX_BYTES).unwrap(),
            b"alpha\n\n\nbeta"
        );

        // Enforces combined size limit before allocation.
        assert!(matches!(
            combine_append_payload(b"abc", b"def", 7),
            Err(ClaspError::PayloadTooLarge { size: 8, limit: 7 })
        ));
        assert_eq!(
            combine_append_payload(b"abc", b"def", 8).unwrap(),
            b"abc\n\ndef"
        );
        assert!(matches!(
            combine_append_payload(b"", b"abcdef", 5),
            Err(ClaspError::PayloadTooLarge { size: 6, limit: 5 })
        ));
    }

    #[test]
    fn append_to_backend_updates_memory_clipboard_and_fails_closed_on_oversize() {
        let clip = MemoryClipboard::default();
        append_to_backend(&clip, b"first", DEFAULT_MAX_BYTES).expect("append to empty");
        assert_eq!(clip.snapshot(), b"first");

        append_to_backend(&clip, b"second\n", DEFAULT_MAX_BYTES).expect("append to non-empty");
        assert_eq!(clip.snapshot(), b"first\n\nsecond\n");

        append_to_backend(&clip, b"third", DEFAULT_MAX_BYTES)
            .expect("append after trailing newline");
        assert_eq!(clip.snapshot(), b"first\n\nsecond\n\nthird");

        // Oversize combined payload leaves existing clipboard intact.
        let err = append_to_backend(&clip, b"fourth", 20).unwrap_err();
        assert!(matches!(err, ClaspError::PayloadTooLarge { .. }));
        assert_eq!(clip.snapshot(), b"first\n\nsecond\n\nthird");
    }

    #[cfg(unix)]
    #[test]
    fn command_clipboard_set_streams_large_payload_and_enforces_timeout() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let sink = dir.path().join("captured.bin");
        let set_script = dir.path().join("capture.sh");
        fs::write(
            &set_script,
            format!("#!/bin/sh\ncat > '{}'\n", sink.display()),
        )
        .expect("write capture script");
        fs::set_permissions(&set_script, fs::Permissions::from_mode(0o700)).expect("chmod");

        let script_path: &'static str = Box::leak(
            set_script
                .to_str()
                .expect("utf8 path")
                .to_owned()
                .into_boxed_str(),
        );
        let backend = CommandClipboard {
            name: "test-set",
            get_cmd: ("true", &[]),
            set_cmd: (script_path, &[]),
            timeout: Duration::from_secs(2),
        };
        let payload = vec![b'x'; 256 * 1024];
        backend.set(&payload).expect("set large payload");
        assert_eq!(fs::read(&sink).expect("read sink"), payload);

        let hung = CommandClipboard {
            name: "test-set-timeout",
            get_cmd: ("true", &[]),
            set_cmd: ("sleep", &["5"]),
            timeout: Duration::from_millis(80),
        };
        let started = Instant::now();
        let err = hung.set(&payload).unwrap_err();
        assert!(matches!(err, ClaspError::ClipboardUnavailable(_)));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "hung set helper must be reaped at deadline; elapsed {:?}",
            started.elapsed()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn termux_native_single_threaded_poll_loop_round_trips_large_payload() {
        use super::TermuxNativeClipboard;
        use std::borrow::Cow;
        use std::fs;
        use std::io::{Read as _, Write as _};
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::{SocketAddr, UnixStream};
        use std::sync::atomic::AtomicBool;

        let dir = tempfile::tempdir().expect("tempdir");
        let args_file = dir.path().join("socket_names.txt");
        let script = dir.path().join("fake-cmd.sh");
        // Parse --es socket_input <in> --es socket_output <out> and publish them atomically,
        // then exit 0 immediately (just like Android `/system/bin/cmd activity broadcast`).
        let body = format!(
            "#!/bin/sh\nin_sock=''\nout_sock=''\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    socket_input) in_sock=\"$2\"; shift 2 ;;\n    socket_output) out_sock=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nprintf '%s\\n%s\\n' \"$in_sock\" \"$out_sock\" > '{tmp}'\nmv '{tmp}' '{dst}'\nexit 0\n",
            tmp = dir.path().join("socket_names.tmp").display(),
            dst = args_file.display()
        );
        fs::write(&script, body).expect("write script");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).expect("chmod");

        let backend = TermuxNativeClipboard {
            cmd_bin: Cow::Owned(script.to_string_lossy().into_owned()),
            fallback: None,
            timeout: Duration::from_secs(2),
            native_disabled: AtomicBool::new(false),
        };
        assert_eq!(backend.name(), "termux-native");

        let large_payload: Vec<u8> = (0..(256 * 1024))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let expected_set = large_payload.clone();
        let args_for_peer = args_file.clone();

        // Simulate `com.termux.api/.TermuxApiReceiver` connecting to both abstract sockets.
        let received = std::thread::scope(|scope| {
            let peer = scope.spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(2);
                let content = loop {
                    if let Ok(text) = fs::read_to_string(&args_for_peer) {
                        break text;
                    }
                    assert!(Instant::now() < deadline, "timed out waiting for args file");
                    std::thread::sleep(Duration::from_millis(1));
                };
                let mut lines = content.lines();
                let in_name = lines.next().expect("in_name");
                let out_name = lines.next().expect("out_name");

                let in_addr = SocketAddr::from_abstract_name(in_name.as_bytes()).expect("in addr");
                let out_addr =
                    SocketAddr::from_abstract_name(out_name.as_bytes()).expect("out addr");

                let mut in_conn = UnixStream::connect_addr(&in_addr).expect("connect in");
                let mut got = Vec::new();
                in_conn.read_to_end(&mut got).expect("read payload");

                let out_conn = UnixStream::connect_addr(&out_addr).expect("connect out");
                drop(out_conn);
                got
            });

            backend.set(&large_payload).expect("native set ok");
            peer.join().expect("peer join")
        });
        assert_eq!(received, expected_set);

        // Now test `get` returning bytes over `socket_output`.
        let _ = fs::remove_file(&args_file);
        let args_for_get = args_file.clone();
        let fetched = std::thread::scope(|scope| {
            let peer = scope.spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(2);
                let content = loop {
                    if let Ok(text) = fs::read_to_string(&args_for_get) {
                        break text;
                    }
                    assert!(Instant::now() < deadline, "timed out waiting for args file");
                    std::thread::sleep(Duration::from_millis(1));
                };
                let out_name = content.lines().nth(1).expect("out_name");
                let out_addr =
                    SocketAddr::from_abstract_name(out_name.as_bytes()).expect("out addr");
                let mut out_conn = UnixStream::connect_addr(&out_addr).expect("connect out");
                out_conn
                    .write_all(b"clipboard-from-android")
                    .expect("write clipboard");
            });

            let bytes = backend.get(DEFAULT_MAX_BYTES).expect("native get ok");
            peer.join().expect("peer join");
            bytes
        });
        assert_eq!(fetched, b"clipboard-from-android");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn termux_native_aborts_immediately_on_oversize_without_latching_or_fallback() {
        use super::TermuxNativeClipboard;
        use std::borrow::Cow;
        use std::fs;
        use std::io::Write as _;
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::{SocketAddr, UnixStream};
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::tempdir().expect("tempdir");
        let args_file = dir.path().join("socket_names.txt");
        let script = dir.path().join("hung-cmd.sh");
        // Helper publishes socket names and then hangs for 5s; oversize read must kill it immediately.
        let body = format!(
            "#!/bin/sh\nout_sock=''\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    socket_output) out_sock=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nprintf '%s\\n' \"$out_sock\" > '{tmp}'\nmv '{tmp}' '{dst}'\nexec sleep 5\n",
            tmp = dir.path().join("socket_names.tmp").display(),
            dst = args_file.display()
        );
        fs::write(&script, body).expect("write script");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).expect("chmod");

        let backend = TermuxNativeClipboard {
            cmd_bin: Cow::Owned(script.to_string_lossy().into_owned()),
            fallback: Some(Box::new(MemoryClipboard::with_bytes(b"fallback-sentinel"))),
            timeout: Duration::from_secs(3),
            native_disabled: AtomicBool::new(false),
        };

        let args_for_peer = args_file.clone();
        let started = Instant::now();
        let err = std::thread::scope(|scope| {
            let peer = scope.spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(2);
                let out_name = loop {
                    if let Ok(text) = fs::read_to_string(&args_for_peer) {
                        break text.trim().to_owned();
                    }
                    assert!(Instant::now() < deadline, "timed out waiting for args file");
                    std::thread::sleep(Duration::from_millis(1));
                };
                let out_addr =
                    SocketAddr::from_abstract_name(out_name.as_bytes()).expect("out addr");
                let mut out_conn = UnixStream::connect_addr(&out_addr).expect("connect out");
                let _ = out_conn.write_all(b"0123456789abcdef");
            });

            let res = backend.get(4).unwrap_err();
            peer.join().expect("peer join");
            res
        });

        assert!(matches!(err, ClaspError::PayloadTooLarge { limit: 4, .. }));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "oversize abort must kill hung helper immediately; elapsed {:?}",
            started.elapsed()
        );
        assert!(
            !backend.native_disabled.load(Ordering::Acquire),
            "PayloadTooLarge must never trip the native fallback latch"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn termux_native_latches_permanent_cmd_failure_and_enforces_deadline() {
        use super::TermuxNativeClipboard;
        use std::borrow::Cow;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::tempdir().expect("tempdir");
        let count_file = dir.path().join("invocations.txt");
        let failing_script = dir.path().join("fail-cmd.sh");
        fs::write(
            &failing_script,
            format!("#!/bin/sh\necho x >> '{}'\nexit 1\n", count_file.display()),
        )
        .expect("write failing script");
        fs::set_permissions(&failing_script, fs::Permissions::from_mode(0o700)).expect("chmod");

        let backend = TermuxNativeClipboard {
            cmd_bin: Cow::Owned(failing_script.to_string_lossy().into_owned()),
            fallback: Some(Box::new(MemoryClipboard::with_bytes(b"from-fallback"))),
            timeout: Duration::from_secs(2),
            native_disabled: AtomicBool::new(false),
        };

        // First call invokes failing_script once, trips latch, and falls back.
        assert_eq!(
            backend.get(DEFAULT_MAX_BYTES).expect("fallback get"),
            b"from-fallback"
        );
        assert!(backend.native_disabled.load(Ordering::Acquire));

        // Subsequent set/get calls go straight to fallback without invoking failing_script again.
        backend.set(b"updated").expect("latched fallback set");
        assert_eq!(
            backend
                .get(DEFAULT_MAX_BYTES)
                .expect("latched fallback get"),
            b"updated"
        );
        let invocations = fs::read_to_string(&count_file)
            .expect("read count")
            .lines()
            .count();
        assert_eq!(
            invocations, 1,
            "permanent failure must latch after 1 attempt"
        );

        // Missing binary (NotFound) also trips the latch immediately without leaking threads.
        let missing = TermuxNativeClipboard {
            cmd_bin: Cow::Borrowed("/nonexistent/clasp-cmd-binary"),
            fallback: Some(Box::new(MemoryClipboard::with_bytes(b"missing-fb"))),
            timeout: Duration::from_secs(2),
            native_disabled: AtomicBool::new(false),
        };
        assert_eq!(
            missing.get(DEFAULT_MAX_BYTES).expect("missing fallback"),
            b"missing-fb"
        );
        assert!(missing.native_disabled.load(Ordering::Acquire));

        // Hung helper without fallback enforces hard wall-clock deadline and reaps child.
        let hung = TermuxNativeClipboard {
            cmd_bin: Cow::Borrowed("sleep"),
            fallback: None,
            timeout: Duration::from_millis(80),
            native_disabled: AtomicBool::new(false),
        };
        let started = Instant::now();
        let err = hung.get(DEFAULT_MAX_BYTES).unwrap_err();
        assert!(matches!(err, ClaspError::ClipboardUnavailable(_)));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "deadline must kill hung helper promptly; elapsed {:?}",
            started.elapsed()
        );
    }
}
