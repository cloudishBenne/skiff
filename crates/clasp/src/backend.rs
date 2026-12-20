use crate::protocol::{ClaspError, clamp_max_bytes};
use std::env;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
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

/// RAII child-process guard ensuring spawned helpers are ALWAYS killed and reaped on every
/// early-return or error path (eliminating zombie processes).
struct ChildReapGuard(Option<Child>);

impl ChildReapGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> Option<&mut Child> {
        self.0.as_mut()
    }

    fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn wait_until(&mut self, deadline: Instant) -> Result<ExitStatus, ClaspError> {
        let Some(child) = self.0.as_mut() else {
            return Err(ClaspError::ClipboardUnavailable(
                "clipboard helper already reaped".to_owned(),
            ));
        };
        let mut poll_ms = 1_u64;
        loop {
            if let Some(status) = child.try_wait()? {
                self.0 = None;
                return Ok(status);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.kill_and_reap();
                return Err(ClaspError::ClipboardUnavailable(
                    "clipboard helper timed out".to_owned(),
                ));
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

        let (tx, rx) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut buf = Vec::new();
            let cap = u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX);
            let res = stdout.take(cap).read_to_end(&mut buf).map(|_| buf);
            let _ = tx.send(res);
        });

        let wait_time = deadline.saturating_duration_since(Instant::now());
        let buf = match rx.recv_timeout(wait_time) {
            Ok(Ok(data)) => data,
            Ok(Err(err)) => {
                guard.kill_and_reap();
                let _ = reader.join();
                return Err(ClaspError::Io(err));
            }
            Err(_) => {
                guard.kill_and_reap();
                let _ = reader.join();
                return Err(ClaspError::ClipboardUnavailable(format!(
                    "{} timed out reading clipboard",
                    self.get_cmd.0
                )));
            }
        };

        if buf.len() > limit {
            // Immediately kill & reap on oversize instead of waiting for helper exit.
            guard.kill_and_reap();
            let _ = reader.join();
            return Err(ClaspError::PayloadTooLarge {
                size: buf.len(),
                limit,
            });
        }

        let status = guard.wait_until(deadline)?;
        let _ = reader.join();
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

        let payload = data.to_vec();
        let (tx, rx) = mpsc::channel();
        let writer = thread::spawn(move || {
            let res = stdin.write_all(&payload).and_then(|()| stdin.flush());
            drop(stdin);
            let _ = tx.send(res);
        });

        let wait_time = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(wait_time) {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                guard.kill_and_reap();
                let _ = writer.join();
                return Err(ClaspError::Io(err));
            }
            Err(_) => {
                guard.kill_and_reap();
                let _ = writer.join();
                return Err(ClaspError::ClipboardUnavailable(format!(
                    "{} timed out writing clipboard",
                    self.set_cmd.0
                )));
            }
        }

        let status = guard.wait_until(deadline)?;
        let _ = writer.join();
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

#[cfg(any(target_os = "android", all(target_os = "linux", test)))]
fn peer_uid(stream: &std::os::unix::net::UnixStream) -> std::io::Result<u32> {
    rustix::net::sockopt::socket_peercred(stream)
        .map(|cred| cred.uid.as_raw())
        .map_err(std::io::Error::from)
}

#[cfg(any(target_os = "android", all(target_os = "linux", test)))]
fn current_effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(any(target_os = "android", all(target_os = "linux", test)))]
fn accept_peer_within(
    listener: &std::os::unix::net::UnixListener,
    deadline: Instant,
) -> Result<std::os::unix::net::UnixStream, ClaspError> {
    accept_peer_within_with(listener, deadline, current_effective_uid(), peer_uid)
}

#[cfg(any(target_os = "android", all(target_os = "linux", test)))]
fn accept_peer_within_with<F>(
    listener: &std::os::unix::net::UnixListener,
    deadline: Instant,
    expected_uid: u32,
    mut get_peer_uid: F,
) -> Result<std::os::unix::net::UnixStream, ClaspError>
where
    F: FnMut(&std::os::unix::net::UnixStream) -> std::io::Result<u32>,
{
    listener.set_nonblocking(true)?;
    let mut sleep_ms = 1_u64;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if matches!(get_peer_uid(&stream), Ok(uid) if uid == expected_uid) {
                    stream.set_nonblocking(false)?;
                    return Ok(stream);
                }
                drop(stream);
                if deadline.saturating_duration_since(Instant::now()).is_zero() {
                    return Err(ClaspError::ClipboardUnavailable(
                        "termux-api abstract socket accept timed out".to_owned(),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(ClaspError::ClipboardUnavailable(
                        "termux-api abstract socket accept timed out".to_owned(),
                    ));
                }
                thread::sleep(rem.min(Duration::from_millis(sleep_ms)));
                sleep_ms = (sleep_ms * 2).min(8);
            }
            Err(err) => return Err(ClaspError::Io(err)),
        }
    }
}

#[cfg(target_os = "android")]
const ANDROID_CMD_BIN: &str = "/system/bin/cmd";

#[cfg(target_os = "android")]
const TERMUX_API_RECEIVER: &str = "com.termux.api/.TermuxApiReceiver";

/// Direct Android/Termux clipboard backend using `/system/bin/cmd activity broadcast`
/// and abstract Unix sockets, bypassing the `termux-clipboard-*` shell wrapper and the
/// `$PREFIX/bin/am` ART-JVM cold start (~15 ms instead of ~350 ms). Falls back to
/// `CommandClipboard` automatically if `/system/bin/cmd` fails on a given device.
#[cfg(target_os = "android")]
struct TermuxNativeClipboard {
    fallback: Option<CommandClipboard>,
    timeout: Duration,
}

#[cfg(target_os = "android")]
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
        use std::os::android::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixListener};
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).map_err(|err| {
            ClaspError::ClipboardUnavailable(format!("abstract socket name error: {err}"))
        })?;
        UnixListener::bind_addr(&addr).map_err(|err| {
            ClaspError::ClipboardUnavailable(format!("abstract socket bind failed: {err}"))
        })
    }

    fn accept_within(
        listener: &std::os::unix::net::UnixListener,
        deadline: Instant,
    ) -> Result<std::os::unix::net::UnixStream, ClaspError> {
        accept_peer_within(listener, deadline)
    }

    fn invoke_native(
        &self,
        extra_args: &[&str],
        stdin_payload: Option<&[u8]>,
        max_output_bytes: usize,
    ) -> Result<Vec<u8>, ClaspError> {
        let deadline = Instant::now() + self.timeout;
        let in_name = Self::random_socket_name("clasp_in_")?;
        let out_name = Self::random_socket_name("clasp_out_")?;
        let in_listener = Self::bind_abstract(&in_name)?;
        let out_listener = Self::bind_abstract(&out_name)?;

        let feeder = stdin_payload.map(|bytes| {
            let payload = bytes.to_vec();
            thread::spawn(move || -> Result<(), ClaspError> {
                let mut stream = Self::accept_within(&in_listener, deadline)?;
                let rem = deadline.saturating_duration_since(Instant::now());
                let _ = stream.set_write_timeout(Some(rem.max(Duration::from_millis(1))));
                stream.write_all(&payload)?;
                let _ = stream.shutdown(std::net::Shutdown::Write);
                Ok(())
            })
        });

        let spawned = Command::new(ANDROID_CMD_BIN)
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
                ClaspError::ClipboardUnavailable(format!(
                    "failed to spawn {ANDROID_CMD_BIN}: {err}"
                ))
            })?;
        let mut guard = ChildReapGuard::new(spawned);

        let stream = match Self::accept_within(&out_listener, deadline) {
            Ok(s) => s,
            Err(err) => {
                guard.kill_and_reap();
                return Err(err);
            }
        };
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            guard.kill_and_reap();
            return Err(ClaspError::ClipboardUnavailable(
                "termux-api clipboard read timed out".to_owned(),
            ));
        }
        let _ = stream.set_read_timeout(Some(rem));
        let mut buf = Vec::new();
        let cap = u64::try_from(max_output_bytes.saturating_add(1)).unwrap_or(u64::MAX);
        if let Err(err) = stream.take(cap).read_to_end(&mut buf) {
            guard.kill_and_reap();
            return Err(ClaspError::Io(err));
        }
        if buf.len() > max_output_bytes {
            guard.kill_and_reap();
            return Err(ClaspError::PayloadTooLarge {
                size: buf.len(),
                limit: max_output_bytes,
            });
        }
        if let Some(handle) = feeder {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    guard.kill_and_reap();
                    return Err(err);
                }
                Err(_) => {
                    guard.kill_and_reap();
                    return Err(ClaspError::ClipboardUnavailable(
                        "termux-api input feeder panicked".to_owned(),
                    ));
                }
            }
        }
        let status = guard.wait_until(deadline)?;
        if !status.success() {
            return Err(ClaspError::ClipboardUnavailable(format!(
                "{ANDROID_CMD_BIN} exited with {status}"
            )));
        }
        Ok(buf)
    }
}

#[cfg(target_os = "android")]
impl ClipboardBackend for TermuxNativeClipboard {
    fn name(&self) -> &'static str {
        "termux-native"
    }

    fn get(&self, max_bytes: usize) -> Result<Vec<u8>, ClaspError> {
        let limit = clamp_max_bytes(max_bytes);
        match self.invoke_native(&[], None, limit) {
            Ok(bytes) => Ok(bytes),
            Err(err @ ClaspError::PayloadTooLarge { .. }) => Err(err),
            Err(err) => self.fallback.as_ref().map_or(Err(err), |fb| fb.get(limit)),
        }
    }

    fn set(&self, data: &[u8]) -> Result<(), ClaspError> {
        match self.invoke_native(
            &["--es", "api_version", "2", "--ez", "set", "true"],
            Some(data),
            4096,
        ) {
            Ok(_) => Ok(()),
            Err(err) => self.fallback.as_ref().map_or(Err(err), |fb| fb.set(data)),
        }
    }
}

fn make_termux() -> Result<Box<dyn ClipboardBackend>, ClaspError> {
    let has_wrappers =
        command_exists("termux-clipboard-get") && command_exists("termux-clipboard-set");
    #[cfg(target_os = "android")]
    if Path::new(ANDROID_CMD_BIN).is_file() {
        let fallback = has_wrappers.then_some(CommandClipboard {
            name: "termux",
            get_cmd: ("termux-clipboard-get", &[]),
            set_cmd: ("termux-clipboard-set", &[]),
            timeout: HELPER_TIMEOUT,
        });
        return Ok(Box::new(TermuxNativeClipboard {
            fallback,
            timeout: HELPER_TIMEOUT,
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

    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod peer_uid_tests {
        use super::super::{
            accept_peer_within, accept_peer_within_with, current_effective_uid, peer_uid,
        };
        use crate::protocol::ClaspError;
        use std::io::{Read, Write};
        #[cfg(target_os = "android")]
        use std::os::android::net::SocketAddrExt;
        #[cfg(target_os = "linux")]
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::thread;
        use std::time::{Duration, Instant};

        fn bind_test_abstract(tag: &str) -> (UnixListener, SocketAddr) {
            let mut nonce = [0_u8; 8];
            getrandom::fill(&mut nonce).expect("fill nonce");
            let mut name = format!("clasp_test_{tag}_");
            for byte in nonce {
                use std::fmt::Write as _;
                let _ = write!(name, "{byte:02x}");
            }
            let addr = SocketAddr::from_abstract_name(name.as_bytes()).expect("abstract addr");
            let listener = UnixListener::bind_addr(&addr).expect("bind abstract listener");
            (listener, addr)
        }

        #[test]
        fn accept_peer_within_accepts_same_uid_peer() {
            let (listener, addr) = bind_test_abstract("same_uid");
            let client = thread::spawn(move || {
                let mut stream = UnixStream::connect_addr(&addr).expect("connect");
                stream.write_all(b"ok").expect("write");
            });

            let mut accepted =
                accept_peer_within(&listener, Instant::now() + Duration::from_secs(2))
                    .expect("same-UID peer should be accepted");
            let mut buf = Vec::new();
            accepted.read_to_end(&mut buf).expect("read");
            client.join().expect("client thread");
            assert_eq!(buf, b"ok");
        }

        #[test]
        fn accept_peer_within_drops_mismatched_uid_and_times_out() {
            let (listener, addr) = bind_test_abstract("mismatch_timeout");
            let wrong_expected_uid = current_effective_uid().wrapping_add(1);

            let client = thread::spawn(move || {
                let mut stream = UnixStream::connect_addr(&addr).expect("connect");
                let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                let mut buf = [0_u8; 1];
                // Server must drop the unauthorized stream immediately (EOF or reset).
                assert!(matches!(stream.read(&mut buf), Ok(0) | Err(_)));
            });

            let err = accept_peer_within_with(
                &listener,
                Instant::now() + Duration::from_millis(80),
                wrong_expected_uid,
                peer_uid,
            )
            .expect_err("mismatched peer UID must not be accepted");
            client.join().expect("client thread");
            assert!(matches!(err, ClaspError::ClipboardUnavailable(_)));
        }

        #[test]
        fn accept_peer_within_rejects_unauthorized_peer_then_accepts_authorized_peer() {
            let (listener, addr) = bind_test_abstract("reject_then_accept");
            let expected_uid = current_effective_uid();
            let wrong_uid = expected_uid.wrapping_add(1);
            let addr_legit = addr.clone();

            let attacker = thread::spawn(move || {
                let mut stream = UnixStream::connect_addr(&addr).expect("attacker connect");
                let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                let mut buf = [0_u8; 1];
                assert!(matches!(stream.read(&mut buf), Ok(0) | Err(_)));
            });

            let legit = thread::spawn(move || {
                thread::sleep(Duration::from_millis(25));
                let mut stream = UnixStream::connect_addr(&addr_legit).expect("legit connect");
                stream.write_all(b"legit").expect("legit write");
            });

            let seen = AtomicUsize::new(0);
            let mut accepted = accept_peer_within_with(
                &listener,
                Instant::now() + Duration::from_secs(2),
                expected_uid,
                |stream| {
                    let real_uid = peer_uid(stream)?;
                    assert_eq!(real_uid, expected_uid);
                    if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                        Ok(wrong_uid)
                    } else {
                        Ok(real_uid)
                    }
                },
            )
            .expect("authorized second peer should be accepted");

            let mut buf = Vec::new();
            accepted.read_to_end(&mut buf).expect("read legit payload");
            attacker.join().expect("attacker thread");
            legit.join().expect("legit thread");
            assert_eq!(seen.load(Ordering::SeqCst), 2);
            assert_eq!(buf, b"legit");
        }

        #[test]
        fn accept_peer_within_fails_closed_on_peercred_error_and_respects_deadline() {
            let (listener, addr) = bind_test_abstract("peercred_err");
            let expected_uid = current_effective_uid();

            let client = thread::spawn(move || {
                let mut stream = UnixStream::connect_addr(&addr).expect("connect");
                let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                let mut buf = [0_u8; 1];
                assert!(matches!(stream.read(&mut buf), Ok(0) | Err(_)));
            });

            let started = Instant::now();
            let err = accept_peer_within_with(
                &listener,
                started + Duration::from_millis(80),
                expected_uid,
                |_| Err(std::io::Error::other("SO_PEERCRED unavailable")),
            )
            .expect_err("peercred error must fail closed");
            client.join().expect("client thread");
            assert!(matches!(err, ClaspError::ClipboardUnavailable(_)));
            assert!(started.elapsed() < Duration::from_secs(1));
        }

        #[test]
        fn accept_peer_within_respects_deadline_under_repeated_unauthorized_connects() {
            use std::sync::Arc;
            use std::sync::atomic::AtomicBool;

            let (listener, addr) = bind_test_abstract("flood_deadline");
            let wrong_expected_uid = current_effective_uid().wrapping_add(1);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_flag = Arc::clone(&stop);

            let flooder = thread::spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    if let Ok(stream) = UnixStream::connect_addr(&addr) {
                        drop(stream);
                    }
                }
            });

            let started = Instant::now();
            let err = accept_peer_within_with(
                &listener,
                started + Duration::from_millis(60),
                wrong_expected_uid,
                peer_uid,
            )
            .expect_err("repeated unauthorized connects must still time out at deadline");
            stop.store(true, Ordering::Relaxed);
            drop(listener);
            flooder.join().expect("flooder thread");
            assert!(matches!(err, ClaspError::ClipboardUnavailable(_)));
            assert!(started.elapsed() < Duration::from_secs(1));
        }
    }
}
