#![forbid(unsafe_code)]

use koda_quick_tts::bench::BenchReport;
use koda_quick_tts::guard::StaticMuteGuard;
use koda_quick_tts::protocol::{EnqueueOutcome, QueueStatus};
use koda_quick_tts::proxy::{ProxyClient, ProxyConfig, ProxyServer};
use koda_quick_tts::transport::{SyntheticTransport, TtsTransport};
use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_koda-quick-tts");

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn wait_exit(&mut self, timeout: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + timeout;
        let child = self.0.as_mut().expect("child already taken");
        loop {
            if let Some(status) = child.try_wait().expect("try_wait failed") {
                self.0 = None;
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "daemon did not exit within {timeout:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn private_socket(tmp: &TempDir, name: &str) -> PathBuf {
    let dir = tmp.path().join("run");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    dir.join(name)
}

fn spawn_daemon(socket: &Path, extra_args: &[&str]) -> ChildGuard {
    let mut cmd = Command::new(BIN);
    cmd.arg("--socket")
        .arg(socket)
        .arg("serve")
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("failed to spawn koda-quick-tts serve");
    let stdout = child.stdout.take().expect("missing stdout pipe");
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader
        .read_line(&mut ready_line)
        .expect("failed reading readiness line");
    assert!(
        ready_line.starts_with("TTS_PROXY_READY "),
        "unexpected startup output: {ready_line:?}"
    );
    ChildGuard::new(child)
}

#[test]
fn cli_end_to_end_serve_health_queue_cooldown_status_shutdown() {
    let tmp = TempDir::new().unwrap();
    let sock = private_socket(&tmp, "e2e.sock");
    let mut daemon = spawn_daemon(
        &sock,
        &[
            "--synthetic-transport",
            "--no-mute-guard",
            "--gap-secs",
            "0",
        ],
    );

    // Healthcheck succeeds and reports warm transport.
    let health_out = Command::new(BIN)
        .args(["--socket", &sock.to_string_lossy(), "--json", "health"])
        .output()
        .unwrap();
    assert!(health_out.status.success());
    let health_json: serde_json::Value = serde_json::from_slice(&health_out.stdout).unwrap();
    assert_eq!(health_json["healthy"], true);
    assert_eq!(health_json["transport_warm"], true);

    // Queue first message -> exit 0 + TTS_QUEUED.
    let mut q1 = Command::new(BIN)
        .args([
            "--socket",
            &sock.to_string_lossy(),
            "queue",
            "koda",
            "--sender",
            "worker1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    q1.stdin.take().unwrap().write_all(b"build green").unwrap();
    let q1_out = q1.wait_with_output().unwrap();
    assert!(q1_out.status.success());
    let q1_stdout = String::from_utf8(q1_out.stdout).unwrap();
    assert!(q1_stdout.starts_with("TTS_QUEUED id="), "got: {q1_stdout}");

    // Wait briefly until first message drains so second message triggers cooldown (exit 3).
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let out = Command::new(BIN)
            .args(["--socket", &sock.to_string_lossy(), "--json", "health"])
            .output()
            .unwrap();
        let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        if val["sent_total"].as_u64() == Some(1) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for sent_total=1"
        );
        thread::sleep(Duration::from_millis(5));
    }

    let mut q2 = Command::new(BIN)
        .args([
            "--socket",
            &sock.to_string_lossy(),
            "queue",
            "koda",
            "--sender",
            "worker1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    q2.stdin.take().unwrap().write_all(b"too soon").unwrap();
    let q2_out = q2.wait_with_output().unwrap();
    assert_eq!(q2_out.status.code(), Some(3));
    let q2_stdout = String::from_utf8(q2_out.stdout).unwrap();
    assert!(
        q2_stdout.starts_with("TTS_COOLDOWN retry_after_s="),
        "got: {q2_stdout}"
    );

    // Status returns valid JSON matching contract.
    let status_out = Command::new(BIN)
        .args(["--socket", &sock.to_string_lossy(), "status"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status: QueueStatus = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status.max_pending, 3);
    assert_eq!(status.pending, 0);

    // Shutdown cleanly terminates daemon and removes socket.
    let stop_out = Command::new(BIN)
        .args(["--socket", &sock.to_string_lossy(), "shutdown"])
        .output()
        .unwrap();
    assert!(stop_out.status.success());
    let daemon_status = daemon.wait_exit(Duration::from_secs(2));
    assert!(daemon_status.success());
    assert!(!sock.exists());
}

#[test]
fn cli_default_mute_guard_fails_closed_when_binary_missing() {
    let tmp = TempDir::new().unwrap();
    let sock = private_socket(&tmp, "failclosed.sock");
    let missing_bin = tmp.path().join("missing-mute-guard");
    let mut daemon = spawn_daemon(
        &sock,
        &[
            "--synthetic-transport",
            "--mute-guard-bin",
            &missing_bin.to_string_lossy(),
            "--gap-secs",
            "0",
        ],
    );

    let mut q = Command::new(BIN)
        .args(["--socket", &sock.to_string_lossy(), "queue", "koda"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    q.stdin
        .take()
        .unwrap()
        .write_all(b"must not speak")
        .unwrap();
    let q_out = q.wait_with_output().unwrap();
    assert!(q_out.status.success());

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let out = Command::new(BIN)
            .args(["--socket", &sock.to_string_lossy(), "--json", "health"])
            .output()
            .unwrap();
        let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        if val["fail_closed_total"].as_u64() == Some(1) {
            assert_eq!(val["sent_total"].as_u64(), Some(0));
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for fail_closed_total=1"
        );
        thread::sleep(Duration::from_millis(5));
    }

    let _ = Command::new(BIN)
        .args(["--socket", &sock.to_string_lossy(), "shutdown"])
        .output()
        .unwrap();
    assert!(daemon.wait_exit(Duration::from_secs(2)).success());
}

#[test]
fn cli_bench_subcommand_produces_reproducible_latency_report() {
    let out = Command::new(BIN)
        .args([
            "--json",
            "bench",
            "--iterations",
            "20",
            "--max-warm-p95-us",
            "50000",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bench failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: BenchReport = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report.iterations, 20);
    assert_eq!(report.delivered_total, 20);
    assert_eq!(report.failed_total, 0);
    assert!(report.warm_health_rtt.p95_us < 50_000);
    assert!(report.warm_enqueue_to_speak_rtt.p95_us < 50_000);
}

#[test]
fn concurrent_enqueue_respects_max_pending_bound() {
    let tmp = TempDir::new().unwrap();
    let sock = private_socket(&tmp, "concurrent.sock");
    // Slow synthetic delivery keeps the worker busy while 12 producers race to enqueue.
    let transport = Arc::new(SyntheticTransport::new(Duration::from_millis(150)));
    let mut cfg = ProxyConfig::new(sock.clone());
    cfg.queue_policy.gap_duration = Duration::ZERO;
    let handle = ProxyServer::start(
        cfg,
        Arc::clone(&transport) as Arc<dyn TtsTransport>,
        Arc::new(StaticMuteGuard::allow()),
    )
    .unwrap();

    let mut threads = Vec::new();
    for idx in 0..12 {
        let client = ProxyClient::new(sock.clone());
        threads.push(thread::spawn(move || {
            client
                .enqueue(&format!("msg {idx}"), "agent", &format!("s{idx}"))
                .unwrap()
                .0
        }));
    }

    let mut queued = 0usize;
    let mut full = 0usize;
    for t in threads {
        match t.join().unwrap() {
            EnqueueOutcome::Queued { .. } => queued += 1,
            EnqueueOutcome::Full { .. } => full += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    // At most 1 actively taken by worker + 3 waiting in queue = 4 accepted concurrently.
    assert!(
        (3..=4).contains(&queued),
        "expected 3..=4 queued under burst, got queued={queued} full={full}"
    );
    assert_eq!(queued + full, 12);

    handle.shutdown();
}
