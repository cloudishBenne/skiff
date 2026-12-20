//! Skiff v1.2 — Resilient remote-shell orchestration, Wake-on-LAN, and unified clipboard runner.
//!
//! Architecture boundaries:
//! - `config`: typed runtime configuration (`~/.config/skiff/config.toml`), never real topology in repo.
//! - `wol`: pure-Rust multi-broadcast UDP Wake-on-LAN magic packets.
//! - `probe` & `converge`: prerequisite-driven state machine (home path -> concurrent host/SSH -> `WoL` -> host wait -> SSH wait).
//! - `ssh`: native russh + persistent Zellij lifecycle with automatic reconvergence and optional Clasp Unix-socket forwarding.
//! - `ssh_config`: OpenSSH config preprocessing (Include, top-level options, Match isolation) for russh-config.
//! - `clip`: unified local (`runclip`) and remote (`sshclip`) Bash clipboard runner with collision-proof `CommonMark` fences.
//! - `style`: `docs/CLI_STYLE.md` + `~/.config/cloudishbenne/cli-style.toml` semantic terminal output.

pub mod clip;
pub mod completions;
pub mod config;
pub mod converge;
pub(crate) mod live_output;
pub mod mux;
pub mod probe;
pub mod redact;
pub mod ssh;
pub mod ssh_config;
pub mod style;
pub mod wakelock;
pub mod wol;
