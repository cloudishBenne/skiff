# Skiff crate agent guide

Issue #3 owns substantial implementation in this crate.

- Default behavior is prerequisite-driven convergence to the persistent Zellij session.
- Home-path readiness precedes target/WoL checks.
- A successful SSH probe proves the target is online.
- Keep host-ready and SSH-ready waits distinct for diagnostics.
- On transport loss, reconverge from the home-path prerequisite; do not reset remote Zellij state.
- All topology/endpoints/timeouts come from runtime config. No deployment-specific constants.
- `russh` is the sole SSH transport. Keep host-key verification fail-closed and do not shell out to
  OpenSSH, `ssh`, or `scp`; the owner-authorized rationale is recorded on issue #3.
