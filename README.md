# Skiff v1.2

Skiff is a Rust workspace unifying resilient remote-shell orchestration (`skiff`), pure-Rust
Wake-on-LAN (`skiff wake`), safe remote command execution (`skiff exec`), local/SSH clipboard Bash
execution (`skiff clip`, replacing `runclip` and `sshclip`), and explicit bounded Android/remote
clipboard bridging (`clasp`).

## Highlights

- **Single daily-driver Rust CLI (`skiff`):**
  - `skiff` / `skiff connect [PROFILE]` — prerequisite-driven convergence:
    `home path -> concurrent host/SSH probes -> UDP WoL (only if offline) -> distinct host wait -> distinct SSH wait -> native russh (fail-closed known_hosts + parallel route racing + TCP_USER_TIMEOUT roaming hardening + Clasp forwarding) -> persistent Zellij session`
    with automatic transport-loss reconvergence (`exit 255`).
  - **Roaming-resilient pure-Rust `russh` session multiplexer (`control_master` / `control_persist_secs`):**
    keeps an authenticated `russh` session warm per target over an owner-only (`0600`) Unix socket
    inside a verified `0700` runtime directory so repeated non-interactive `skiff exec`, `sshclip`,
    and `skiff sessions` calls open a fresh SSH channel directly instead of repeating full TCP/KEX/auth
    handshakes. Enforces bounded channel-open ceilings and `TCP_USER_TIMEOUT=4s` against Wi-Fi/5G/VPN
    blackholes, evicts stale sockets deterministically, keeps interactive TTY/`--clasp`/`-L` sessions
    isolated, and can be bypassed anytime with `SKIFF_NO_MUX=1`.
  - **Android VPN / WireGuard:** automatic tunnel activation is intentionally delegated to the Android [WG Tunnel](https://github.com/wgtunnel/wgtunnel) app (auto-tunnel on untrusted Wi-Fi/mobile networks); `skiff` verifies home-path reachability without requiring a custom VPN companion app.
  - `skiff wake [PROFILE]` — pure-Rust multi-broadcast Wake-on-LAN with dual-boot multi-host
    probing.
  - `skiff exec [PROFILE] [--wake] [-t] [--clasp --allow-clasp-open] [-L <SPEC>] [--wake-lock] -- <CMD...>` — safely execute single remote commands over
    SSH with POSIX per-arg quoting, 1-RTT Clasp provisioning + `BROWSER='clasp open'`, loopback-only
    `-L` OAuth callback tunnels, optional `termux-wake-lock`, and exact exit-code passthrough.
  - `skiff clip [--local | --ssh] [-t|--tty] [--target PROFILE] [SCRIPT]` — unified local + remote
    Bash runner with live output streaming, collision-proof CommonMark tilde fences, interactive
    `-t`/`--tty` mode (real TTY for `sudo`/passkey prompts without copying live terminal I/O),
    automatic secret redaction (`--no-redact` opt-out), `--no-source`, `--sanitize-urls`, local &
    remote nesting guards, and exact aggregate capture bounds (replaces both `runclip` and
    `sshclip`; `runclip --ssh` and `sshclip --local` override cleanly).
  - `skiff profiles [--probe]` (`ls`), `skiff sessions [PROFILE]`, `skiff status [PROFILE]`,
    `skiff doctor [PROFILE]` — concurrent deduplicated probing, structured human output
    (`CLI_STYLE.md`), and strict `--json` machine output.
  - `skiff init` — generates a clean `0600` `~/.config/skiff/config.toml` from synthetic defaults.
  - `skiff completions <bash|fish|zsh>` — zero-dependency shell completions with dynamic profile
    lookup.
  - **Multi-call symlinks:** symlinks named `runclip`, `sshclip`, or `skiff-wake` pointing to
    `skiff` dispatch directly into the matching subcommand.
- **Explicit Clipboard Bridge (`clasp`):**
  - Mode-`0600` local Unix-domain socket inside an owner-only `0700` directory forwarded over SSH
    `-R` (never exposes a LAN TCP port).
  - Constant-time 32-byte CSPRNG session token authentication (atomically created `0600`, never
    passed in `argv`), authenticated before payload allocation, with bounded concurrent handlers.
  - Default **set-only** broker (`allow_get = false`, `allow_open = false`); enabling reads
    (`--allow-get`) or remote browser dispatch (`--allow-open`) requires a positive finite budget
    (`--max-gets` default `1`, `--max-opens` default `3`).
  - **Native Android/Termux clipboard fast-path (`termux-native`):** on `aarch64-linux-android`,
    `clasp` communicates directly with `com.termux.api/.TermuxApiReceiver` over abstract Unix
    sockets via `/system/bin/cmd activity broadcast`, avoiding the shell wrapper and ART-JVM cold
    start while falling back automatically to `termux-clipboard-get`/`termux-clipboard-set` if
    `/system/bin/cmd` is unavailable.
  - **`clasp open <URL>`:** strictly allowlists `https://` and loopback `http://127.0.0.1:<port>` /
    `localhost:<port>` / `[::1]:<port>` (rejecting `file://`, `javascript:`, `intent:`, userinfo,
    control/bidi characters, and non-loopback HTTP), launches `termux-open-url` / `xdg-open` /
    macOS `open` directly via `argv` (never a shell), and never echoes URL hosts, paths, queries,
    or fragments to stderr/logs/`--json` (emitting scheme-only status). When `skiff connect`/`exec`
    runs with `--clasp --allow-clasp-open`, `BROWSER='clasp open'` is exported remotely alongside
    loopback-only `-L` port forwarding.
  - **`clasp copy` (Zellij `copy_command "clasp copy"`):** seamlessly routes copies to an active
    Clasp broker (`$HOME/.cache/skiff/clasp-current.sock` / `$XDG_RUNTIME_DIR/skiff/...`) when
    connected remotely, and falls back to pure-Rust Wayland/X11 clipboard access or native Android
    clipboard when sitting locally. On X11/Wayland the same binary keeps serving the selection as a
    detached owner until another application copies, so content survives short-lived `clasp copy` /
    `skiff clip` processes.
  - Hard 4 MiB ceiling, zero clipboard logging, plus `--osc52`.

## Public-repository safety

- Real topology, MAC addresses, hostnames, SSH identities, and credentials live exclusively outside
  this repository in `~/.config/skiff/config.toml` (mode `0600`, write-trust verified on load).
- [`config.example.toml`](config.example.toml) uses RFC-reserved synthetic values only.
- `unsafe_code = "forbid"` workspace-wide; `cargo xtask check` enforces public-repo secret scanning,
  `rustfmt`, `clippy::pedantic -D warnings`, and the full workspace test suite.

## Quick start

```bash
cargo build --release --workspace
skiff init
skiff doctor
skiff profiles --probe
skiff
```

## Building & Cross-Compiling

### Native Linux (`x86_64` / `aarch64`)

```bash
cargo build --release -p skiff -p clasp
```

For older `x86_64` CPUs without AVX2 (for example Ivy Bridge laptops), build into an isolated
target directory with `x86-64-v2` so your default host artifacts are not overwritten:

```bash
RUSTFLAGS="-C target-cpu=x86-64-v2" cargo build --release --target-dir target/x86-64-v2 -p skiff -p clasp
```

### Android / Termux (`aarch64-linux-android`) via Android NDK

Cross-compiling from a Linux host with the Android NDK (r26+ / r29 tested) avoids slow on-device
compiles and links cleanly against Bionic (`/system/bin/linker64`):

```bash
rustup target add aarch64-linux-android

export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$HOME/Android/Sdk/ndk/<version>}"
NDK_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
CLANG="$NDK_BIN/aarch64-linux-android24-clang"

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CLANG"
export CC_aarch64_linux_android="$CLANG"
export CXX_aarch64_linux_android="${CLANG}++"
export AR_aarch64_linux_android="$NDK_BIN/llvm-ar"
export RANLIB_aarch64_linux_android="$NDK_BIN/llvm-ranlib"

# Verify Android-specific code paths (including the termux-native clipboard backend)
cargo clippy --target aarch64-linux-android -p skiff -p clasp --all-targets -- -D warnings

# Build release binaries
cargo build --release --target aarch64-linux-android -p skiff -p clasp

# Sanity-check ELF target before copying to Termux (~/.local/bin)
file target/aarch64-linux-android/release/skiff target/aarch64-linux-android/release/clasp
```

Install atomically on the target host (`cat > bin.new && chmod 755 bin.new && mv -f bin.new bin`)
and optionally create `runclip`, `sshclip`, and `skiff-wake` symlinks pointing to `skiff`.

## Documentation

- See [`SECURITY.md`](SECURITY.md) for the trust model and private vulnerability reporting.
- See [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) for v1.2 latency benchmarks, mux/roaming invariants, and verification commands.

## Verification

```bash
cargo xtask check
```
