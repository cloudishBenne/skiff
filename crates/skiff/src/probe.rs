use crate::config::{HomeConfig, HomeProbeKind};
use std::io::{ErrorKind, Read};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_PREBANNER_LINES: usize = 16;
const MAX_BANNER_BYTES: usize = 4096;

/// Result of probing a candidate target host for TCP reachability and SSH banner readiness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostProbeResult {
    pub host: String,
    pub host_reachable: bool,
    pub ssh_ready: bool,
}

/// Abstract network probing interface for deterministic unit tests and real OS sockets.
pub trait NetworkProber: Sync {
    fn probe_home(&self, home: &HomeConfig, timeout: Duration) -> bool;
    fn probe_hosts(
        &self,
        hosts: &[String],
        probe_port: u16,
        ssh_port: u16,
        timeout: Duration,
    ) -> Option<HostProbeResult>;
}

/// Real OS socket/DNS prober enforcing an absolute deadline across connect + RFC 4253 banner scan.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemProber;

fn resolve_addrs(host: &str, port: u16) -> Vec<SocketAddr> {
    (host, port)
        .to_socket_addrs()
        .map(Iterator::collect)
        .unwrap_or_default()
}

fn tcp_connect_by_deadline(host: &str, port: u16, deadline: Instant) -> Option<TcpStream> {
    let addrs = resolve_addrs(host, port);
    for addr in addrs {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        if let Ok(stream) = TcpStream::connect_timeout(&addr, remaining) {
            return Some(stream);
        }
    }
    None
}

/// Connects to `host:ssh_port` within `deadline` and scans up to `MAX_PREBANNER_LINES`
/// pre-banner lines and an RFC 4253 Section 4.2 SSH identification line (`SSH-`) within 4 KiB.
fn probe_ssh_banner(host: &str, ssh_port: u16, deadline: Instant) -> (bool, bool) {
    let Some(mut stream) = tcp_connect_by_deadline(host, ssh_port, deadline) else {
        return (false, false);
    };
    let mut buf = [0_u8; MAX_BANNER_BYTES];
    let mut total_bytes = 0_usize;
    let mut lines_seen = 0_usize;
    let mut line_prefix = [0_u8; 4];
    let mut line_len = 0_usize;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let remaining_bytes = MAX_BANNER_BYTES.saturating_sub(total_bytes);
        if remaining.is_zero() || remaining_bytes == 0 {
            return (true, false);
        }
        if stream.set_read_timeout(Some(remaining)).is_err() {
            return (true, false);
        }
        let n = match stream.read(&mut buf[..remaining_bytes]) {
            Ok(0) => return (true, false),
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return (true, false),
        };
        total_bytes = total_bytes.saturating_add(n);

        for &byte in &buf[..n] {
            if byte == b'\n' {
                if line_len >= line_prefix.len() && line_prefix == *b"SSH-" {
                    return (true, true);
                }
                lines_seen = lines_seen.saturating_add(1);
                if lines_seen > MAX_PREBANNER_LINES {
                    return (true, false);
                }
                line_len = 0;
            } else {
                if line_len < line_prefix.len() {
                    line_prefix[line_len] = byte;
                }
                line_len = line_len.saturating_add(1);
            }
        }
    }
}

impl NetworkProber for SystemProber {
    fn probe_home(&self, home: &HomeConfig, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        match home.probe_kind {
            HomeProbeKind::None => true,
            HomeProbeKind::Dns => home
                .probe_host
                .as_deref()
                .is_some_and(|h| !resolve_addrs(h, home.probe_port).is_empty()),
            HomeProbeKind::Tcp => home
                .probe_host
                .as_deref()
                .is_some_and(|h| tcp_connect_by_deadline(h, home.probe_port, deadline).is_some()),
        }
    }

    fn probe_hosts(
        &self,
        hosts: &[String],
        probe_port: u16,
        ssh_port: u16,
        timeout: Duration,
    ) -> Option<HostProbeResult> {
        if hosts.is_empty() {
            return None;
        }
        let deadline = Instant::now() + timeout;
        let (tx, rx) = mpsc::channel::<Option<HostProbeResult>>();

        for host in hosts {
            let host = host.clone();
            let tx = tx.clone();
            thread::spawn(move || {
                let (ssh_tcp, ssh_banner) = probe_ssh_banner(&host, ssh_port, deadline);
                if ssh_banner {
                    let _ = tx.send(Some(HostProbeResult {
                        host,
                        host_reachable: true,
                        ssh_ready: true,
                    }));
                    return;
                }
                let host_reachable = ssh_tcp
                    || (probe_port != ssh_port
                        && tcp_connect_by_deadline(&host, probe_port, deadline).is_some());
                let res = host_reachable.then_some(HostProbeResult {
                    host,
                    host_reachable: true,
                    ssh_ready: false,
                });
                let _ = tx.send(res);
            });
        }
        drop(tx);

        let mut best_host_only: Option<HostProbeResult> = None;
        for _ in 0..hosts.len() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match rx.recv_timeout(remaining) {
                Ok(Some(res)) if res.ssh_ready => return Some(res),
                Ok(Some(res)) => {
                    if best_host_only.is_none() {
                        best_host_only = Some(res);
                    }
                }
                Ok(None) => {}
                Err(_) => break,
            }
        }
        best_host_only
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_BANNER_BYTES, MAX_PREBANNER_LINES, NetworkProber, SystemProber, probe_ssh_banner,
    };
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn accepts_rfc4253_pre_banner_lines_before_ssh_identification() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"Welcome to host\r\nSSH-2.0-OpenSSH_9.9\r\n");
            }
        });

        let prober = SystemProber;
        let res = prober
            .probe_hosts(
                &["127.0.0.1".to_owned()],
                port,
                port,
                Duration::from_millis(500),
            )
            .expect("host should be reachable");
        assert!(res.host_reachable);
        assert!(res.ssh_ready);
        let _ = server.join();
    }

    #[test]
    fn accepts_ssh_banner_at_exact_max_banner_bytes_boundary() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut payload = Vec::with_capacity(MAX_BANNER_BYTES);
                for _ in 0..MAX_PREBANNER_LINES {
                    payload.extend_from_slice(b"prebanner\r\n");
                }
                let ssh_prefix = b"SSH-2.0-";
                let suffix = b"\r\n";
                let pad_len = MAX_BANNER_BYTES - payload.len() - ssh_prefix.len() - suffix.len();
                payload.extend_from_slice(ssh_prefix);
                payload.resize(payload.len() + pad_len, b'X');
                payload.extend_from_slice(suffix);
                assert_eq!(payload.len(), MAX_BANNER_BYTES);
                let _ = stream.write_all(&payload);
            }
        });

        let prober = SystemProber;
        let res = prober
            .probe_hosts(
                &["127.0.0.1".to_owned()],
                port,
                port,
                Duration::from_millis(500),
            )
            .expect("host should be reachable");
        assert!(res.host_reachable);
        assert!(res.ssh_ready);
        let _ = server.join();
    }

    #[test]
    fn rejects_oversized_banner_without_newline() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let write_failed_early = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&write_failed_early);
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let chunk = [b'A'; 4096];
                // Attempt to stream 4 MiB without '\n'; client must close well before completion.
                for _ in 0..1024 {
                    if stream.write_all(&chunk).is_err() {
                        flag.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
        });

        let prober = SystemProber;
        let res = prober
            .probe_hosts(
                &["127.0.0.1".to_owned()],
                port,
                port,
                Duration::from_millis(500),
            )
            .expect("host should be reachable");
        assert!(res.host_reachable);
        assert!(!res.ssh_ready);
        let _ = server.join();
        assert!(
            write_failed_early.load(Ordering::Relaxed),
            "probe_ssh_banner should close the socket before draining 4 MiB"
        );
    }

    #[test]
    fn rejects_oversized_ssh_line_without_newline() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut payload = Vec::with_capacity(MAX_BANNER_BYTES + 64);
                payload.extend_from_slice(b"SSH-2.0-");
                payload.resize(MAX_BANNER_BYTES + 64, b'A');
                let _ = stream.write_all(&payload);
            }
        });

        let prober = SystemProber;
        let res = prober
            .probe_hosts(
                &["127.0.0.1".to_owned()],
                port,
                port,
                Duration::from_millis(500),
            )
            .expect("host should be reachable");
        assert!(res.host_reachable);
        assert!(!res.ssh_ready);
        let _ = server.join();
    }

    #[test]
    fn enforces_deadline_across_trickled_writes() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                // Trickle 1 byte every 25ms for up to 2s without '\n'.
                for _ in 0..80 {
                    if stream.write_all(b"A").is_err() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            }
        });

        let timeout = Duration::from_millis(150);
        let start = Instant::now();
        let (tcp_ok, ssh_ready) = probe_ssh_banner("127.0.0.1", port, start + timeout);
        let elapsed = start.elapsed();

        assert!(tcp_ok);
        assert!(!ssh_ready);
        assert!(
            elapsed < Duration::from_millis(600),
            "probe_ssh_banner outlived deadline on trickled stream: {elapsed:?}"
        );
        let _ = server.join();
    }
}
