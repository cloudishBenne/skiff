# `crates/koda-quick-tts` agent guide

`koda-quick-tts` is a lean, warm, pure-Rust Unix-socket TTS queue proxy and CLI client.

## Invariants

- **Pure Rust, zero `unsafe`:** `#![forbid(unsafe_code)]`, `edition = "2024"`, `clippy::pedantic` clean.
- **Zero new external dependencies:** use `std` plus existing workspace dependencies only (`cargo xtask deps-check --strict` must report zero duplicates).
- **Fail-closed mute guard:** speech delivery is blocked unless the configured mute guard returns exit code `0` (or the operator explicitly opts out via `--no-mute-guard`). The guard is evaluated immediately before transport invocation.
- **Private local transport:** the proxy binds an owner-only `0600` Unix domain socket inside a verified `0700` directory. Never bind a LAN TCP port.
- **Safe text handling:** TTS text is validated (bounded length, no control characters except `\n`/`\t`), delivered exclusively via `stdin` to transport commands (never interpolated into shell arguments), and never logged.
- **Public-repository safety:** never commit real hostnames, IP addresses, user-specific paths, SSH configs, or personal names. All transport commands and mute-guard paths must remain operator-configurable.

## Verification

```bash
cargo test -p koda-quick-tts
cargo clippy -p koda-quick-tts --all-targets -- -D warnings
cargo fmt --all -- --check
```
