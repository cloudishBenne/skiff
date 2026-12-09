# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.0] - 2026-12-09

### Added

- Native Android/Termux clipboard fast-path (`termux-native`) in `clasp` using
  `/system/bin/cmd activity broadcast` and abstract Unix sockets with automatic fallback to
  `termux-clipboard-get`/`set` (~7x faster clipboard writes).
- Roaming-resilient pure-Rust `russh` session multiplexer (`control_master` /
  `control_persist_secs`, `SKIFF_NO_MUX=1` bypass) with owner-only `0700`/`0600` sockets,
  `TCP_USER_TIMEOUT=4s`, bounded channel-open ceilings, and deterministic stale-socket eviction.
- Parallel Happy-Eyeballs SSH route racing, 1-RTT `--clasp` remote provisioning, and concurrent
  deduplicated `skiff profiles --probe` / `status` probing.
- Performance architecture guide (`docs/PERFORMANCE.md`), Linux/Android NDK cross-compilation
  documentation in `README.md`, and public `SECURITY.md`.

### Changed

- Deduplicated workspace dependencies (`anstream` 1.0, `getrandom` 0.4) and refreshed lockfile.

## [1.1.0] - 2026-12-06

### Added

- Native pure-Rust `russh` SSH transport replacing external `ssh`/`scp` subprocess helpers,
  including OpenSSH `Include` and top-level config resolution.
- `clasp copy` smart clipboard dispatcher (active Clasp broker first, falling back to local
  Wayland/X11/Termux clipboards or optional `--osc52-fallback`) and `clasp open` URL allowlist.
- `skiff exec`, `skiff profiles [--probe]`, `skiff sessions`, `skiff completions`, and
  interactive `skiff clip -t/--tty` mode.

### Fixed

- `skiff` read-only listing commands (`profiles`, `sessions`, `status`, `doctor`) write directly to
  `stdout` with automatic 0-ANSI when piped.
- `clasp copy` and `clasp set` fail closed on 0-byte empty `stdin` unless `--allow-empty` is passed.
- `skiff clip -h` wraps cleanly on narrow mobile terminal widths; `redact` handles multibyte UTF-8
  boundaries without panicking.
- `clasp` checks `$HOME/.cache/skiff/clasp-current.{sock,tok}` before `$XDG_RUNTIME_DIR/skiff/...`
  so existing Zellij sessions pick up refreshed brokers on reconnect.

## [1.0.0] - 2026-11-21

### Added

- Initial Rust workspace implementation of `skiff` (`connect`, `wake`, `clip`, `status`, `doctor`,
  `init`, multi-call `runclip`/`sshclip`/`skiff-wake`) and `clasp` (`serve`, `get`, `set`, `ping`).
