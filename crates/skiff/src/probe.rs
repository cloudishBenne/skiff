use crate::config::{HomeConfig, HomeProbeKind};
use std::io::{BufRead, BufReader};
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

/// Connects to `host:ssh_port` within `deadline` and scans up to 16 lines / 4 KiB
/// for an RFC 4253 Section 4.2 SSH identification line (`SSH-`), skipping legal pre-banner lines.
fn probe_ssh_banner(host: &str, ssh_port: u16, deadline: Instant) -> (bool, bool) {
    let Some(stream) = tcp_connect_by_deadline(host, ssh_port, deadline) else {
        return (false, false);
    };
    let mut reader = BufReader::new(stream);
    let mut total_bytes = 0_usize;
    let mut line = Vec::new();

    for _ in 0..MAX_PREBANNER_LINES {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || total_bytes >= MAX_BANNER_BYTES {
            return (true, false);
        }
        let _ = reader.get_ref().set_read_timeout(Some(remaining));
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return (true, false),
            Ok(n) => {
                total_bytes = total_bytes.saturating_add(n);
                if line.starts_with(b"SSH-") {
                    return (true, true);
                }
            }
        }
    }
    (true, false)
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
    use super::{NetworkProber, SystemProber};
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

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
}
