# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `clasp copy`: smart clipboard copy dispatcher for Zellij (`copy_command "clasp copy"`) that
  targets an active Clasp broker first (short 1.5s timeout) and falls back cleanly to local OS
  clipboards (`wl-copy` / `xclip` / `termux-clipboard-set`) or optional `--osc52-fallback`.
- `skiff exec [PROFILE] [--wake] [-t] -- <CMD...>`: safe per-arg POSIX-quoted remote command
  execution over SSH with optional convergence/WoL and `--dry-run`.
- `skiff profiles [--probe]` (alias `ls`): list configured host profiles with optional live probing
  and `--json` output.
- `skiff sessions [PROFILE]`: list active remote Zellij sessions with `--json` output.
- `skiff completions <bash|fish|zsh>`: zero-dependency shell completions with dynamic profile
  completion.

### Fixed

- `clasp` client locator resolution now checks `$HOME/.cache/skiff/clasp-current.{sock,tok}` before
  `$XDG_RUNTIME_DIR/skiff/...`, ensuring pre-existing Zellij sessions discover Skiff's forwarded
  Clasp broker immediately on reconnect.

## [1.0.0] - 2026-11-21

### Added

- Complete Rust workspace implementation of `skiff` (`connect`, `wake`, `clip`, `status`, `doctor`,
  `init`, multi-call `runclip`/`sshclip`/`skiff-wake`) and `clasp` (`serve`, `get`, `set`, `ping`).
