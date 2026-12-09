<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/skiff-hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/skiff-hero-light.svg">
  <img alt="Skiff — Pure-Rust SSH, Wake-on-LAN and Clipboard Bridge" src="docs/assets/skiff-hero-dark.svg" width="100%">
</picture>

A fast, pure-Rust toolkit for working on Linux machines from **Android (Termux)** or another Linux
host — no OpenSSH subprocesses, Wake-on-LAN built in, and instant bounded clipboard sync.

- **Two binaries, zero runtime bloat:** `skiff` (SSH/WoL/Zellij orchestrator + clipboard script
  runner) and `clasp` (bounded clipboard & URL bridge).
- **100% safe Rust (`#![forbid(unsafe_code)]`):** native `russh` transport with fail-closed
  `known_hosts`, parallel route racing, and a roaming-resilient session multiplexer.
- **Built for daily Termux <-> Linux workflows:** ~33 ms warm remote commands, ~50 ms Android
  clipboard writes, and ~72 ms end-to-end `sshclip` runs.

## What's inside

| Binary / Symlink | What it does |
| --- | --- |
| `skiff` | Converges network path -> Wake-on-LAN (only if offline) -> native SSH -> persistent Zellij session, with automatic reconnect on transport drop. |
| `skiff exec` | Runs a single remote command safely (POSIX per-arg quoting, warm session mux, optional `--wake`, `-t` TTY, `--clasp`, loopback `-L` tunnels). |
| `runclip` / `sshclip` | Multi-call symlinks to `skiff clip` (`--local` / `--ssh`). Executes Bash from your clipboard, redacts secrets, and copies a fenced transcript back. |
| `clasp` | Forwards a token-authenticated Unix socket over SSH `-R` for remote-to-phone `clasp copy`, opt-in `clasp get`, and opt-in `clasp open <url>`. |

## Everyday commands

```bash
# Connect to your default host (wakes via WoL if needed, attaches to Zellij)
skiff
skiff connect workstation --clasp --allow-clasp-open

# Run one-off remote commands (reuses warm russh mux automatically)
skiff exec workstation -- uname -a
SKIFF_NO_MUX=1 skiff exec workstation -- true   # force cold SSH session

# Execute a Bash snippet from your clipboard locally or remotely
runclip                     # local (Termux or Linux)
sshclip                     # default remote profile
sshclip --target laptop     # explicit profile
sshclip -t                  # interactive TTY (sudo/passkey; never copies live I/O)

# Copy remote output back to your phone/local clipboard (great as Zellij copy_command)
git diff | clasp copy

# Open an OAuth/docs URL on your phone browser (when connected with --allow-clasp-open)
clasp open https://example.com

# Diagnostics & host management
skiff doctor                # check config, transport, clipboard backend & reachability
skiff profiles --probe      # probe all configured hosts concurrently
skiff status                # quick readiness check
skiff wake workstation      # standalone multi-broadcast Wake-on-LAN
skiff sessions              # list remote Zellij sessions
```

Most inspection commands (`doctor`, `profiles`, `status`, `sessions`) write clean plain text to
`stdout` (zero ANSI when piped) and support `--json` for scripts.

## Why it's fast

- **Warm pure-Rust SSH mux:** non-interactive `skiff exec`, `sshclip`, and `skiff sessions` reuse
  an authenticated `russh` session over an owner-only Unix socket (~186 ms -> **~33 ms**; 8
  parallel calls finish in ~72 ms wall time).
- **Native Android clipboard (`termux-native`):** talks directly to `com.termux.api` via
  `/system/bin/cmd activity broadcast` and abstract Unix sockets (~355 ms -> **~50 ms**), falling
  back automatically to `termux-clipboard-get`/`set` if unavailable.
- **Roaming-ready:** parallel route racing across LAN/VPN addresses, `TCP_USER_TIMEOUT=4s`,
  bounded channel-open timeouts, and automatic stale-socket recovery on Wi-Fi/5G switches.

Full benchmarks and architecture notes live in [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md).

## Security at a glance

- **Fail-closed SSH:** native `russh` verifies `~/.ssh/known_hosts` strictly.
- **Set-only clipboard by default:** `clasp` blocks remote reads (`--allow-clasp-get`) and browser
  opens (`--allow-clasp-open`) unless explicitly opted in with a finite per-session budget
  (`--max-gets`, `--max-opens`), authenticated with a 32-byte CSPRNG token over a `0600` socket in
  a `0700` directory — never a LAN TCP port.
- **Safe URL opening:** `clasp open` only allows `https://` and explicit loopback `http://` ports
  (ideal for OAuth callbacks with `-L`) and invokes OS openers directly via `argv`.
- **Automatic redaction:** `runclip` / `sshclip` scrub private keys, API tokens, Bearer headers,
  and JWTs before copying transcripts back (`--no-redact` to opt out; `-t` disables capture
  completely).

See [`SECURITY.md`](SECURITY.md) for the full trust model and private vulnerability reporting.

## Quick setup (Linux + Termux)

1. **Build or cross-compile** `skiff` and `clasp` (see below) and copy them into `~/.local/bin` on
   both your Linux host and Termux.
2. **Create the multi-call symlinks** (optional, recommended):

```bash
ln -sf ~/.local/bin/skiff ~/.local/bin/runclip
ln -sf ~/.local/bin/skiff ~/.local/bin/sshclip
ln -sf ~/.local/bin/skiff ~/.local/bin/skiff-wake
```

3. **Initialize config** (`0600` permissions, generated from [`config.example.toml`](config.example.toml)):

```bash
skiff init
$EDITOR ~/.config/skiff/config.toml
skiff doctor
```

4. **Zellij clipboard integration (optional):** set `copy_command "clasp copy"` in your remote
   Zellij config. When connected through `skiff --clasp`, copies route straight to your phone; when
   sitting at the PC locally, `clasp copy` falls back to native Wayland/X11 clipboard ownership.
5. **Shell completions (optional):**

```bash
skiff completions bash > ~/.local/share/bash-completion/completions/skiff
skiff completions fish > ~/.config/fish/completions/skiff.fish
```

> **Android WireGuard tip:** automatic VPN activation when leaving home Wi-Fi is intentionally
> delegated to the Android [WG Tunnel](https://github.com/wgtunnel/wgtunnel) app rather than a
> custom companion service. Configure WG Tunnel for auto-tunneling and let `skiff` handle host
> readiness and SSH.

## Building & Cross-Compiling

### Native Linux (`x86_64` / `aarch64`)

```bash
cargo build --release -p skiff -p clasp
```

For older `x86_64` CPUs without AVX2 (e.g., Ivy Bridge laptops), build into an isolated target
directory so default host builds stay untouched:

```bash
RUSTFLAGS="-C target-cpu=x86-64-v2" cargo build --release --target-dir target/x86-64-v2 -p skiff -p clasp
```

### Android / Termux (`aarch64-linux-android`) via Android NDK

Cross-compiling from a Linux machine with the Android NDK (r26+ / r29 tested) is much faster than
compiling on-device and links cleanly against Bionic (`/system/bin/linker64`):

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

# Lint Android-specific code paths (including termux-native clipboard)
cargo clippy --target aarch64-linux-android -p skiff -p clasp --all-targets -- -D warnings

# Build release binaries
cargo build --release --target aarch64-linux-android -p skiff -p clasp

# Verify ELF target before copying to Termux (~/.local/bin)
file target/aarch64-linux-android/release/skiff target/aarch64-linux-android/release/clasp
```

Deploy binaries atomically so running sessions are never truncated:

```bash
install -m 755 skiff ~/.local/bin/skiff.new && mv -f ~/.local/bin/skiff.new ~/.local/bin/skiff
```

## Documentation & Development

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — module boundaries and convergence flow
- [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) — v1.2 benchmarks, mux/roaming invariants, and verification harness
- [`SECURITY.md`](SECURITY.md) — trust model and private vulnerability reporting
- [`CHANGELOG.md`](CHANGELOG.md) — release history
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — governance and PR workflow

Run the full local verification suite (public-repo boundary scan, `rustfmt`, `clippy::pedantic`,
and all workspace tests):

```bash
cargo xtask check
```
