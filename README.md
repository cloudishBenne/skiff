# Skiff v1.0

Skiff is a Rust workspace unifying resilient remote-shell orchestration (`skiff`), pure-Rust
Wake-on-LAN (`skiff wake`), local/SSH clipboard Bash execution (`skiff clip`, replacing `runclip`
and `sshclip`), and explicit bounded Android/remote clipboard bridging (`clasp`).

## Highlights

- **Single daily-driver Rust CLI (`skiff`):**
  - `skiff` / `skiff connect [PROFILE]` — prerequisite-driven convergence:
    `home path -> concurrent host/SSH probes -> UDP WoL (only if offline) -> distinct host wait -> distinct SSH wait -> OpenSSH -> persistent Zellij session`
    with automatic transport-loss reconvergence (`exit 255`).
  - `skiff wake [PROFILE]` — pure-Rust multi-broadcast Wake-on-LAN with dual-boot multi-host
    probing.
  - `skiff clip [--local | --ssh] [--target PROFILE] [SCRIPT]` — unified local + remote Bash
    runner with live output streaming, collision-proof CommonMark tilde fences, `--no-source`,
    `--sanitize-urls`, local & remote nesting guards, and exact aggregate capture bounds (replaces
    both `runclip` and `sshclip`).
  - `skiff status [PROFILE]` & `skiff doctor [PROFILE]` — structured human output (`CLI_STYLE.md` +
    `~/.config/cloudishbenne/cli-style.toml`) and strict `--json` machine output.
  - `skiff init` — generates a clean `0600` `~/.config/skiff/config.toml` from synthetic defaults.
  - **Multi-call symlinks:** symlinks named `runclip`, `sshclip`, or `skiff-wake` pointing to
    `skiff` dispatch directly into the matching subcommand.
- **Explicit Clipboard Bridge (`clasp`):**
  - Mode-`0600` local Unix-domain socket inside an owner-only `0700` directory forwarded over SSH
    `-R` (never exposes a LAN TCP port).
  - Constant-time 32-byte CSPRNG session token authentication (atomically created `0600`, never
    passed in `argv`), authenticated before payload allocation, with bounded concurrent handlers.
  - Default **set-only** broker (`allow_get = false`); enabling reads (`--allow-get`) requires a
    positive finite `--max-gets` budget (default `1`).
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
skiff
```

## Verification

```bash
cargo xtask check
```
