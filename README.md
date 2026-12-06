# Skiff v1.1

Skiff is a Rust workspace unifying resilient remote-shell orchestration (`skiff`), pure-Rust
Wake-on-LAN (`skiff wake`), safe remote command execution (`skiff exec`), local/SSH clipboard Bash
execution (`skiff clip`, replacing `runclip` and `sshclip`), and explicit bounded Android/remote
clipboard bridging (`clasp`).

## Highlights

- **Single daily-driver Rust CLI (`skiff`):**
  - `skiff` / `skiff connect [PROFILE]` — prerequisite-driven convergence:
    `home path -> concurrent host/SSH probes -> UDP WoL (only if offline) -> distinct host wait -> distinct SSH wait -> native russh (fail-closed known_hosts + in-process connection reuse + Clasp forwarding) -> persistent Zellij session`
    with automatic transport-loss reconvergence (`exit 255`).
  - `skiff wake [PROFILE]` — pure-Rust multi-broadcast Wake-on-LAN with dual-boot multi-host
    probing.
  - `skiff exec [PROFILE] [--wake] [-t] [--clasp --allow-clasp-open] [-L <SPEC>] [--wake-lock] -- <CMD...>` — safely execute single remote commands over
    SSH with POSIX per-arg quoting, optional Clasp bridge + `BROWSER='clasp open'`, loopback-only `-L` OAuth callback tunnels, optional `termux-wake-lock`, and exact exit-code passthrough.
  - `skiff clip [--local | --ssh] [-t|--tty] [--target PROFILE] [SCRIPT]` — unified local + remote
    Bash runner with live output streaming, collision-proof CommonMark tilde fences, interactive
    `-t`/`--tty` mode (real TTY for `sudo`/Signet prompts without copying live terminal I/O),
    automatic secret redaction (`--no-redact` opt-out), `--no-source`, `--sanitize-urls`, local &
    remote nesting guards, and exact aggregate capture bounds (replaces both `runclip` and
    `sshclip`; `runclip --ssh` and `sshclip --local` override cleanly).
  - `skiff profiles [--probe]` (`ls`), `skiff sessions [PROFILE]`, `skiff status [PROFILE]`,
    `skiff doctor [PROFILE]` — structured human output (`CLI_STYLE.md` +
    `~/.config/cloudishbenne/cli-style.toml`) and strict `--json` machine output.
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
  - **`clasp open <URL>`:** strictly allowlists `https://` and loopback `http://127.0.0.1:<port>` /
    `localhost:<port>` / `[::1]:<port>` (rejecting `file://`, `javascript:`, `intent:`, userinfo,
    control/bidi characters, and non-loopback HTTP), launches `termux-open-url` / `xdg-open` /
    macOS `open` directly via `argv` (never a shell), and never echoes URL hosts, paths, queries,
    or fragments to stderr/logs/`--json` (emitting scheme-only status). When `skiff connect`/`exec`
    runs with `--clasp --allow-clasp-open`, `BROWSER='clasp open'` is exported remotely alongside
    loopback-only `-L` port forwarding.
  - **`clasp copy` (Zellij `copy_command "clasp copy"`):** seamlessly routes copies to an active
    Clasp broker (`$HOME/.cache/skiff/clasp-current.sock` / `$XDG_RUNTIME_DIR/skiff/...`) when
    connected remotely, and falls back to pure-Rust Wayland/X11 clipboard access or the permitted
    `termux-clipboard-set` helper when sitting at the host locally. On X11/Wayland the same binary
    keeps serving the selection as a detached owner until another application copies, so content
    survives the short-lived `clasp copy` / `skiff clip` process.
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

## Verification

```bash
cargo xtask check
```
