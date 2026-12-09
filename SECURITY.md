# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.2.x` | Yes |
| `< 1.2.0` | No |

## Reporting a Vulnerability

Please report security issues privately through GitHub **Private Vulnerability Reporting**
(Security tab -> *Report a vulnerability*) instead of opening a public issue.

Include:
- Affected component (`skiff`, `clasp`, or `xtask`) and version (`skiff --version`).
- Reproduction steps or minimal proof of concept.
- Expected vs. observed trust-boundary behavior.

## Security Model & Invariants

- **Memory safety:** `unsafe_code = "forbid"` is enforced workspace-wide.
- **SSH host verification:** `skiff` uses native `russh` with fail-closed `known_hosts` checking.
- **Local socket isolation:** Both the `clasp` broker and the `skiff` `russh` session multiplexer
  bind mode-`0600` Unix sockets inside verified owner-only `0700` directories (symlinks and
  group/world-accessible directories fail closed).
- **Explicit clipboard authority:** `clasp` defaults to **set-only** (`allow_get = false`,
  `allow_open = false`), authenticates with a constant-time 32-byte CSPRNG session token stored
  in a mode-`0600` file (never `argv`), enforces a hard 4 MiB ceiling, and never logs clipboard
  contents.
- **URL opener allowlist:** `clasp open` only permits `https://` and explicit loopback
  `http://127.0.0.1:<port>` / `localhost:<port>` / `[::1]:<port>`, invokes OS openers directly via
  `argv` (never a shell), and redacts URL details from logs and `--json` output.
- **Transcript redaction:** `skiff clip` (`runclip` / `sshclip`) redacts private keys, API tokens,
  Bearer headers, and JWTs by default; `-t`/`--tty` disables live capture completely for `sudo` or
  passkey prompts.
