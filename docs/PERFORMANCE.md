# Performance Architecture & Learnings (v1.2)

This document records the measured latency wins and architectural invariants introduced in Skiff
and Clasp `v1.2.0` so future refactors preserve them.

## Measured End-to-End Impact (Android `aarch64` -> Linux LAN)

| Operation | Before (`v1.1.0`) | After (`v1.2.0`) | Speedup | Primary Lever |
|---|---:|---:|---:|---|
| `clasp copy` (Android clipboard set) | ~355 ms | 50 ms (min 49 ms) | ~7.1x | `termux-native` (`/system/bin/cmd` + abstract Unix sockets) |
| `runclip` E2E (local exec + clipboard set) | ~725 ms | 56 ms (min 52 ms) | ~12.9x | `termux-native` + adaptive reap backoff |
| `skiff exec <profile> -- true` (warm) | 186 ms | 33 ms (min 31 ms) | ~5.6x | Pure-Rust `russh` session multiplexer (`mux.rs`) |
| `sshclip` E2E (warm mux + clipboard set) | ~890 ms | 72 ms (min 60 ms) | ~12.4x | `russh` mux + `termux-native` |
| `8x` parallel warm `skiff exec` | ~1500 ms | 72 ms wall (`8/8 ok`) | ~20.8x | Single warm TCP/SSH transport, concurrent channels |
| `skiff profiles --probe` | 96 ms (max 184 ms) | 60 ms (`56-64 ms`) | 1.6-3.0x | Concurrent profile probes + deduplicated home probes |
| `skiff exec --clasp .. clasp ping` | 238 ms | 221 ms (min 200 ms) | -17 ms | 1-RTT Clasp remote provisioning |

Hardening verification on Android `aarch64`:
- Subshell capture `$(skiff exec <profile> -- hostname)`: `46 ms`, exit `0`, zero inherited FD hangs.
- Stale-socket recovery after `SIGKILL` on live mux daemon: `187 ms` transparent recovery, `50 ms` warm follow-up.
- Runtime permissions verified on disk: `0700` mux directory (`drwx------`), `0600` per-target socket (`srw-------`).

## Key Learnings & Invariants

### 1. Android Clipboard Fast-Path (`crates/clasp/src/backend.rs`)

- **Bottleneck:** Standard `termux-clipboard-get` / `termux-clipboard-set` shell wrappers invoke
  `termux-api-broadcast` -> `$PREFIX/bin/am`, booting an ART JVM on every single call (~350 ms each,
  ~700 ms for a clipboard read + write cycle).
- **Fix:** `TermuxNativeClipboard` (`#[cfg(target_os = "android")]`) binds two CSPRNG-named
  abstract Unix sockets (`SocketAddrExt::from_abstract_name`) and directly invokes
  `/system/bin/cmd activity broadcast --user 0 -n com.termux.api/.TermuxApiReceiver`, enforcing hard
  deadlines and immediate oversize aborts with zero shell or JVM startup.
- **Fallback invariant:** If `/system/bin/cmd` is missing or exits non-zero on a device, `clasp`
  falls back automatically to `CommandClipboard` (`termux-clipboard-get`/`set`).
- **Child reap polling:** `ChildReapGuard::wait_until` uses exponential backoff (`1 -> 2 -> 4 -> 8 -> 15 ms`)
  instead of a flat `15 ms` poll interval.

### 2. Roaming-Resilient Pure-Rust `russh` Multiplexer (`crates/skiff/src/mux.rs`)

- **Bottleneck:** Every non-interactive `skiff exec`, `sshclip`, or `skiff sessions` call paid full
  TCP connect + SSH KEX + host-key verification + Ed25519 auth + remote PAM startup (~185-235 ms).
- **Architecture (`#![forbid(unsafe_code)]`):**
  - Implements `control_master` / `control_persist_secs` / `control_dir` via a self-exec background
    daemon (`SKIFF_INTERNAL_MUX_DAEMON=1`) isolated with `CommandExt::process_group(0)` and a piped
    `ready\n` startup handshake (no blind sleeps, no inherited caller stdout/stderr FDs).
  - Strictly scoped to non-interactive invocations without PTY, `--clasp`, `-L`, or `ProxyJump`;
    interactive sessions, Clasp token brokers, and port forwards remain isolated on dedicated
    sessions. Set `SKIFF_NO_MUX=1` to force a cold direct SSH session anytime.
  - Per-target socket path is keyed by a deterministic FNV-1a fingerprint over
    `(alias, host, port, user, known_hosts, identity_files, routes)` inside a verified `0700`
    directory (`0600` socket mode; symlinks and group/world-accessible directories fail closed).
- **Roaming & Blackhole Protection:**
  - Every TCP stream is hardened via `socket2` with `TCP_NODELAY`, `SO_KEEPALIVE`, and Linux/Android
    `TCP_USER_TIMEOUT = 4s`.
  - Channel open and exec requests in the daemon enforce a `4 s` ceiling; on half-open Wi-Fi/5G/VPN
    blackholes the daemon reports `TAG_TRANSPORT_DEAD` and exits, stale sockets (verified
    `is_socket() && !is_symlink()`) are deterministically evicted, and the client transparently
    reconnects once.
  - Host-key mismatches and authentication failures remain strictly **fail-closed**.

### 3. Cold-Path & Probing Optimizations (`ssh.rs`, `main.rs`)

- **Happy-Eyeballs route racing (`connect_first_route`):** All declared profile routes race
  concurrently via `tokio::task::JoinSet` instead of sequentially waiting on unreachable LAN/VPN
  routes or DNS misses.
- **1-RTT Clasp provisioning (`prepare_native_clasp`):** Token/symlink provisioning and `$HOME`
  resolution are merged into a single SSH exec roundtrip.
- **Auth & runtime overhead:** `AgentClient::connect_env()` is skipped when `SSH_AUTH_SOCK` is
  unset; `best_supported_rsa_hash()` is only negotiated for RSA keys; short-lived `run_capture` /
  `run_live` invocations use `Builder::new_current_thread()` instead of spawning a multi-thread
  worker pool.
- **Concurrent probing (`main.rs`):** `skiff status` overlaps home-path and target probes;
  `skiff profiles --probe` deduplicates identical home-path configs and probes all profiles in
  parallel.

## Automated Local & CI Verification

Synthetic in-memory microbenchmarks, release binary size budgets, and dependency audits run
deterministically on Linux without network access, external secrets, or Android hardware:

```bash
# Run quick synthetic microbenchmarks for skiff and clasp hot paths
cargo xtask bench --quick

# Measure before/after latency deltas locally around a hot-path edit
cargo xtask bench --save-baseline before
# ... edit redact.rs, ssh_config.rs, clip.rs, protocol.rs, or broker.rs ...
cargo xtask bench --baseline before

# Compile all [[bench]] targets without running full statistical sampling
cargo xtask bench --no-run
cargo test --workspace --benches

# Build --release binaries for skiff and clasp and enforce byte ceilings
cargo xtask size-check

# Inspect duplicate crates across the workspace dependency graph
cargo xtask deps-check
```

Pull requests and pushes to `main` run `cargo xtask deps-check`, `cargo xtask size-check`, and
`cargo test --workspace --benches` in the read-only `release-gates` CI job without gating on
wall-clock timings. Periodic and manual `workflow_dispatch` runs in `.github/workflows/benchmarks.yml`
execute `cargo xtask bench --quick` and archive synthetic reports as workflow artifacts.

## Manual Android Device & Live SSH LAN Verification

Hardware-dependent Android Termux IPC benchmarks and live SSH LAN tests remain outside Linux CI
scope and are verified directly on target devices:

```bash
# Verify active clipboard backend and transport
skiff doctor <profile>

# Compare cold (mux bypassed) vs. warm multiplexed exec
time SKIFF_NO_MUX=1 skiff exec <profile> -- true
time skiff exec <profile> -- true

# Verify 8x concurrent channels over one warm mux daemon
for i in 1 2 3 4 5 6 7 8; do
  skiff exec <profile> -- echo "ok-$i" </dev/null >/dev/null &
done
wait

# Verify subshell capture does not hang on inherited daemon FDs
timeout 4 skiff exec <profile> -- hostname
```
