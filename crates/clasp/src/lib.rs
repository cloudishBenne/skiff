//! Explicit, bounded Android/remote clipboard bridge over SSH Unix-socket forwarding.
//!
//! Security invariants:
//! - Never creates a LAN/TCP listener; broker transport is Unix-domain socket only.
//! - Default broker policy denies remote reads (`allow_get = false`) so remote programs
//!   never receive ambient clipboard-read authority.
//! - Every frame is authenticated with a 32-byte CSPRNG session token compared in constant time.
//! - Every payload is bounded (`DEFAULT_MAX_BYTES` = 1 MiB, `HARD_MAX_BYTES` = 4 MiB) before allocation.
//! - Clipboard bytes are never logged or embedded in error messages.

pub mod backend;
pub mod broker;
pub mod client;
pub mod protocol;
pub mod style;
