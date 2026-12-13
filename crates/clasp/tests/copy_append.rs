use clasp::backend::{ClipboardBackend, MemoryClipboard};
use clasp::broker::{BrokerPolicy, start_background};
use clasp::protocol::{encode_token_hex, generate_token};
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use tempfile::tempdir;

fn clasp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_clasp")
}

fn run_clasp(
    args: &[&str],
    stdin_bytes: &[u8],
    home: &Path,
    path_override: Option<&str>,
) -> Output {
    let mut cmd = Command::new(clasp_bin());
    cmd.args(args)
        .env_remove("CLASP_SOCKET")
        .env_remove("CLASP_TOKEN")
        .env_remove("CLASP_TOKEN_FILE")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("DISPLAY")
        .env_remove("TERMUX_VERSION")
        .env_remove("XDG_RUNTIME_DIR")
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(path) = path_override {
        cmd.env("PATH", path);
    }
    let mut child = cmd.spawn().expect("spawn clasp binary");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_bytes).expect("write clasp stdin");
    }
    child.wait_with_output().expect("wait for clasp")
}

fn setup_fake_termux_helpers(dir: &Path, initial: &[u8]) -> (PathBuf, PathBuf, String) {
    let bin_dir = dir.join("bin");
    fs::create_dir_all(&bin_dir).expect("create fake bin dir");
    let store = dir.join("clipboard.dat");
    fs::write(&store, initial).expect("write initial fake clipboard");

    let get_script = bin_dir.join("termux-clipboard-get");
    fs::write(
        &get_script,
        format!("#!/bin/sh\ncat '{}'\n", store.display()),
    )
    .expect("write termux-clipboard-get");
    fs::set_permissions(&get_script, Permissions::from_mode(0o700)).expect("chmod get");

    let set_script = bin_dir.join("termux-clipboard-set");
    fs::write(
        &set_script,
        format!("#!/bin/sh\ncat > '{}'\n", store.display()),
    )
    .expect("write termux-clipboard-set");
    fs::set_permissions(&set_script, Permissions::from_mode(0o700)).expect("chmod set");

    let path_env = format!("{}:/usr/bin:/bin", bin_dir.display());
    (bin_dir, store, path_env)
}

#[test]
fn cli_copy_append_local_termux_backend_end_to_end() {
    let dir = tempdir().expect("tempdir");
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let (_bin_dir, store, path_env) = setup_fake_termux_helpers(dir.path(), b"");

    // 1. Empty existing clipboard: writes incoming verbatim without leading `\n\n`.
    let out = run_clasp(
        &["copy", "--append", "--backend", "termux"],
        b"first",
        dir.path(),
        Some(&path_env),
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&store).unwrap(), b"first");

    // 2. Non-empty existing clipboard: joins with `\n\n` and preserves incoming trailing `\n`.
    let out = run_clasp(
        &["copy", "--append", "--backend", "termux"],
        b"second\n",
        dir.path(),
        Some(&path_env),
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&store).unwrap(), b"first\n\nsecond\n");

    // 3. Existing ends with single `\n`: produces one blank line (`\n\n`), not `\n\n\n`.
    let out = run_clasp(
        &["copy", "--append", "--backend", "termux"],
        b"third",
        dir.path(),
        Some(&path_env),
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&store).unwrap(), b"first\n\nsecond\n\nthird");

    // 4. 0-byte stdin without --allow-empty fails closed and preserves clipboard.
    let out = run_clasp(
        &["copy", "--append", "--backend", "termux"],
        b"",
        dir.path(),
        Some(&path_env),
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--allow-empty"), "stderr: {stderr}");
    assert_eq!(fs::read(&store).unwrap(), b"first\n\nsecond\n\nthird");

    // 5. 0-byte stdin with --allow-empty succeeds and preserves existing content without stray `\n\n`.
    let out = run_clasp(
        &["copy", "--append", "--allow-empty", "--backend", "termux"],
        b"",
        dir.path(),
        Some(&path_env),
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&store).unwrap(), b"first\n\nsecond\n\nthird");

    // 6. Combined payload exceeding --max-bytes fails closed without overwriting.
    let out = run_clasp(
        &[
            "copy",
            "--append",
            "--backend",
            "termux",
            "--max-bytes",
            "20",
        ],
        b"fourth",
        dir.path(),
        Some(&path_env),
    );
    assert!(!out.status.success());
    assert_eq!(fs::read(&store).unwrap(), b"first\n\nsecond\n\nthird");
}

#[test]
fn cli_copy_append_broker_happy_path_and_budget_exhaustion() {
    let dir = tempdir().expect("tempdir");
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let sock = dir.path().join("clasp-current.sock");
    let tok_path = dir.path().join("clasp-current.tok");
    let tok = generate_token().expect("token");
    fs::write(&tok_path, format!("{}\n", encode_token_hex(&tok))).unwrap();
    fs::set_permissions(&tok_path, Permissions::from_mode(0o600)).unwrap();

    let clip = Arc::new(MemoryClipboard::default());
    let mut policy = BrokerPolicy::set_only(tok);
    policy.allow_get = true;
    policy.max_gets = Some(3);
    let handle = start_background(
        sock.clone(),
        policy,
        Arc::clone(&clip) as Arc<dyn ClipboardBackend>,
    )
    .expect("start broker");

    let sock_arg = sock.to_str().unwrap();
    let tok_arg = tok_path.to_str().unwrap();

    for (payload, expected) in [
        (&b"alpha"[..], &b"alpha"[..]),
        (&b"beta\n"[..], &b"alpha\n\nbeta\n"[..]),
        (&b"gamma"[..], &b"alpha\n\nbeta\n\ngamma"[..]),
    ] {
        let out = run_clasp(
            &[
                "copy",
                "--append",
                "--socket",
                sock_arg,
                "--token-file",
                tok_arg,
                "--no-local-fallback",
            ],
            payload,
            dir.path(),
            None,
        );
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(clip.snapshot(), expected);
    }

    // 4th append exceeds max_gets=3 -> must fail closed and preserve clipboard.
    let out = run_clasp(
        &[
            "copy",
            "--append",
            "--socket",
            sock_arg,
            "--token-file",
            tok_arg,
            "--no-local-fallback",
        ],
        b"delta",
        dir.path(),
        None,
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--allow-get"), "stderr: {stderr}");
    assert!(stderr.contains("refusing to overwrite"), "stderr: {stderr}");
    assert_eq!(clip.snapshot(), b"alpha\n\nbeta\n\ngamma");

    handle.shutdown();
}

#[test]
fn cli_copy_append_broker_get_denied_fails_closed_without_local_or_osc52_fallback() {
    let dir = tempdir().expect("tempdir");
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let sock = dir.path().join("clasp-current.sock");
    let tok_path = dir.path().join("clasp-current.tok");
    let tok = generate_token().expect("token");
    fs::write(&tok_path, format!("{}\n", encode_token_hex(&tok))).unwrap();
    fs::set_permissions(&tok_path, Permissions::from_mode(0o600)).unwrap();

    let broker_clip = Arc::new(MemoryClipboard::with_bytes(b"SECRET_BROKER_CLIP"));
    let handle = start_background(
        sock.clone(),
        BrokerPolicy::set_only(tok),
        Arc::clone(&broker_clip) as Arc<dyn ClipboardBackend>,
    )
    .expect("start set-only broker");

    let (_bin_dir, local_store, path_env) = setup_fake_termux_helpers(dir.path(), b"LOCAL_CLIP");
    let sock_arg = sock.to_str().unwrap();
    let tok_arg = tok_path.to_str().unwrap();

    let out = run_clasp(
        &[
            "copy",
            "--append",
            "--socket",
            sock_arg,
            "--token-file",
            tok_arg,
            "--backend",
            "termux",
            "--osc52-fallback",
        ],
        b"SECRET_INCOMING_CLIP",
        dir.path(),
        Some(&path_env),
    );
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "must not emit OSC 52 on failure");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--allow-get"), "stderr: {stderr}");
    assert!(stderr.contains("refusing to overwrite"), "stderr: {stderr}");
    assert!(!stderr.contains("SECRET_BROKER_CLIP"));
    assert!(!stderr.contains("SECRET_INCOMING_CLIP"));
    assert_eq!(broker_clip.snapshot(), b"SECRET_BROKER_CLIP");
    assert_eq!(fs::read(&local_store).unwrap(), b"LOCAL_CLIP");

    handle.shutdown();
}

#[test]
fn cli_copy_append_zero_byte_guard_runs_before_broker_get_and_allow_empty_preserves_existing() {
    let dir = tempdir().expect("tempdir");
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let sock = dir.path().join("clasp-current.sock");
    let tok_path = dir.path().join("clasp-current.tok");
    let tok = generate_token().expect("token");
    fs::write(&tok_path, format!("{}\n", encode_token_hex(&tok))).unwrap();
    fs::set_permissions(&tok_path, Permissions::from_mode(0o600)).unwrap();

    let clip = Arc::new(MemoryClipboard::with_bytes(b"initial"));
    let mut policy = BrokerPolicy::set_only(tok);
    policy.allow_get = true;
    policy.max_gets = Some(2);
    let handle = start_background(
        sock.clone(),
        policy,
        Arc::clone(&clip) as Arc<dyn ClipboardBackend>,
    )
    .expect("start broker");

    let sock_arg = sock.to_str().unwrap();
    let tok_arg = tok_path.to_str().unwrap();

    // 0-byte stdin without --allow-empty fails BEFORE consuming any broker get budget.
    let empty_err = run_clasp(
        &[
            "copy",
            "--append",
            "--socket",
            sock_arg,
            "--token-file",
            tok_arg,
            "--no-local-fallback",
        ],
        b"",
        dir.path(),
        None,
    );
    assert!(!empty_err.status.success());
    assert!(String::from_utf8_lossy(&empty_err.stderr).contains("--allow-empty"));
    assert_eq!(clip.snapshot(), b"initial");

    // 0-byte stdin WITH --allow-empty consumes 1 get and keeps existing content without stray `\n\n`.
    let empty_ok = run_clasp(
        &[
            "copy",
            "--append",
            "--allow-empty",
            "--socket",
            sock_arg,
            "--token-file",
            tok_arg,
            "--no-local-fallback",
        ],
        b"",
        dir.path(),
        None,
    );
    assert!(
        empty_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&empty_ok.stderr)
    );
    assert_eq!(clip.snapshot(), b"initial");

    // Remaining 1 get budget still succeeds for a real append.
    let real_ok = run_clasp(
        &[
            "copy",
            "--append",
            "--socket",
            sock_arg,
            "--token-file",
            tok_arg,
            "--no-local-fallback",
        ],
        b"appended",
        dir.path(),
        None,
    );
    assert!(
        real_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&real_ok.stderr)
    );
    assert_eq!(clip.snapshot(), b"initial\n\nappended");

    handle.shutdown();
}

#[test]
fn cli_copy_append_refuses_osc52_fallback_when_no_broker_or_local_backend() {
    let dir = tempdir().expect("tempdir");
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let missing_sock = dir.path().join("missing.sock");

    let out = run_clasp(
        &[
            "copy",
            "--append",
            "--socket",
            missing_sock.to_str().unwrap(),
            "--no-local-fallback",
            "--osc52-fallback",
        ],
        b"payload",
        dir.path(),
        None,
    );
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "stdout must not emit OSC 52");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("OSC 52"), "stderr: {stderr}");
}
