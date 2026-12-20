use crate::config::{HomeConfig, HomeProbeKind};
use std::future::Future;
use std::net::SocketAddr;
use std::thread;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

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

fn run_probe_future<F, T>(fut: F) -> T
where
    F: Future<Output = T> + Send,
    T: Send,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| handle.block_on(fut))
        }
        Ok(_) => thread::scope(|scope| {
            scope
                .spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("build current-thread probe runtime");
                    rt.block_on(fut)
                })
                .join()
                .expect("probe runtime thread panicked")
        }),
        Err(_) => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build current-thread probe runtime");
            rt.block_on(fut)
        }
    }
}

async fn resolve_addrs_async(host: &str, port: u16, deadline: Instant) -> Vec<SocketAddr> {
    timeout_at(deadline, tokio::net::lookup_host((host, port)))
        .await
        .ok()
        .and_then(Result::ok)
        .map(Iterator::collect)
        .unwrap_or_default()
}

async fn tcp_connect_addrs_by_deadline(
    addrs: Vec<SocketAddr>,
    deadline: Instant,
) -> Option<TcpStream> {
    if addrs.is_empty() {
        return None;
    }
    if addrs.len() == 1 {
        return timeout_at(deadline, TcpStream::connect(addrs[0]))
            .await
            .ok()
            .and_then(Result::ok);
    }

    let mut set = JoinSet::new();
    for addr in addrs {
        set.spawn(async move { TcpStream::connect(addr).await });
    }
    let connected = timeout_at(deadline, async {
        while let Some(joined) = set.join_next().await {
            if let Ok(Ok(stream)) = joined {
                set.abort_all();
                return Some(stream);
            }
        }
        None
    })
    .await
    .ok()
    .flatten();
    set.abort_all();
    connected
}

async fn tcp_connect_by_deadline_async(
    host: &str,
    port: u16,
    deadline: Instant,
) -> Option<TcpStream> {
    let addrs = resolve_addrs_async(host, port, deadline).await;
    tcp_connect_addrs_by_deadline(addrs, deadline).await
}

/// Scans up to 16 lines / `MAX_BANNER_BYTES` for an RFC 4253 Section 4.2 SSH identification line
/// (`SSH-`) within a single outer deadline timeout, skipping legal pre-banner lines.
async fn probe_ssh_banner_stream(stream: TcpStream, deadline: Instant) -> bool {
    timeout_at(deadline, async {
        let mut reader = BufReader::new(stream.take(MAX_BANNER_BYTES as u64));
        let mut total_bytes = 0_usize;
        let mut line = Vec::new();

        for _ in 0..MAX_PREBANNER_LINES {
            line.clear();
            match reader.read_until(b'\n', &mut line).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => {
                    total_bytes = total_bytes.saturating_add(n);
                    if line.starts_with(b"SSH-") {
                        return true;
                    }
                    if total_bytes >= MAX_BANNER_BYTES {
                        return false;
                    }
                }
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

async fn probe_ssh_banner_async(host: &str, ssh_port: u16, deadline: Instant) -> (bool, bool) {
    let Some(stream) = tcp_connect_by_deadline_async(host, ssh_port, deadline).await else {
        return (false, false);
    };
    let ssh_ready = probe_ssh_banner_stream(stream, deadline).await;
    (true, ssh_ready)
}

async fn probe_hosts_async(
    hosts: &[String],
    probe_port: u16,
    ssh_port: u16,
    timeout: Duration,
) -> Option<HostProbeResult> {
    let deadline = Instant::now() + timeout;
    let mut set = JoinSet::new();

    for host in hosts {
        let host = host.clone();
        set.spawn(async move {
            let (ssh_tcp, ssh_banner) = probe_ssh_banner_async(&host, ssh_port, deadline).await;
            if ssh_banner {
                return Some(HostProbeResult {
                    host,
                    host_reachable: true,
                    ssh_ready: true,
                });
            }
            let host_reachable = ssh_tcp
                || (probe_port != ssh_port
                    && tcp_connect_by_deadline_async(&host, probe_port, deadline)
                        .await
                        .is_some());
            host_reachable.then_some(HostProbeResult {
                host,
                host_reachable: true,
                ssh_ready: false,
            })
        });
    }

    let mut best_host_only: Option<HostProbeResult> = None;
    let _ = timeout_at(deadline, async {
        while let Some(joined) = set.join_next().await {
            if let Ok(Some(res)) = joined {
                if res.ssh_ready {
                    set.abort_all();
                    best_host_only = Some(res);
                    return;
                }
                if best_host_only.is_none() {
                    best_host_only = Some(res);
                }
            }
        }
    })
    .await;
    set.abort_all();
    best_host_only
}

impl NetworkProber for SystemProber {
    fn probe_home(&self, home: &HomeConfig, timeout: Duration) -> bool {
        match home.probe_kind {
            HomeProbeKind::None => true,
            HomeProbeKind::Dns => home.probe_host.as_deref().is_some_and(|h| {
                run_probe_future(async {
                    let deadline = Instant::now() + timeout;
                    !resolve_addrs_async(h, home.probe_port, deadline)
                        .await
                        .is_empty()
                })
            }),
            HomeProbeKind::Tcp => home.probe_host.as_deref().is_some_and(|h| {
                run_probe_future(async {
                    let deadline = Instant::now() + timeout;
                    tcp_connect_by_deadline_async(h, home.probe_port, deadline)
                        .await
                        .is_some()
                })
            }),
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
        run_probe_future(probe_hosts_async(hosts, probe_port, ssh_port, timeout))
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

    #[test]
    fn dual_stack_address_race_falls_back_to_working_address() {
        use super::{run_probe_future, tcp_connect_addrs_by_deadline};
        use std::net::SocketAddr;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind working ipv4 listener");
        let working_addr = listener.local_addr().unwrap();
        let accept_thread = thread::spawn(move || {
            let _ = listener.accept();
        });

        // First address is RFC 5737 TEST-NET-1 (drops packets on routed networks / fails fast
        // in isolated sandboxes); second address is the working local IPv4 listener.
        let blackhole: SocketAddr = "192.0.2.1:22".parse().unwrap();
        let started = std::time::Instant::now();
        let connected = run_probe_future(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            tcp_connect_addrs_by_deadline(vec![blackhole, working_addr], deadline).await
        });
        let stream = connected.expect("should connect to working fallback address");
        assert_eq!(stream.peer_addr().unwrap(), working_addr);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "fallback connect should not stall on first address"
        );
        let _ = accept_thread.join();
    }

    #[test]
    fn enforces_max_banner_bytes_on_long_banner_without_newline() {
        use super::MAX_BANNER_BYTES;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let payload = vec![b'A'; MAX_BANNER_BYTES + 2048];
                let _ = stream.write_all(&payload);
                // Keep socket open briefly so unbounded reads would stall until timeout.
                thread::sleep(Duration::from_millis(400));
            }
        });

        let started = std::time::Instant::now();
        let prober = SystemProber;
        let res = prober
            .probe_hosts(
                &["127.0.0.1".to_owned()],
                port,
                port,
                Duration::from_secs(2),
            )
            .expect("TCP connected so host should be reachable");
        assert!(res.host_reachable);
        assert!(!res.ssh_ready);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "banner scan should stop once MAX_BANNER_BYTES is exceeded"
        );
        let _ = server.join();
    }

    #[test]
    fn cancels_remaining_probe_tasks_when_ssh_ready_host_responds() {
        use std::io::Read;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        // Host 1: accepts TCP and stalls without sending an SSH banner.
        let slow_listener = TcpListener::bind("127.0.0.1:0").expect("bind slow listener");
        let slow_port = slow_listener.local_addr().unwrap().port();
        // Host 2: binds on the same port? Different IPv6/IPv4 loopback addresses can share a port,
        // or we can test probe_hosts with a stalled probe_port vs fast ssh_port, OR bind both
        // 127.0.0.1 and 127.0.0.2 on the same port on Linux!
        let slow_closed = Arc::new(AtomicBool::new(false));
        let slow_closed_clone = Arc::clone(&slow_closed);
        let fast_listener = TcpListener::bind(("127.0.0.2", slow_port));
        if let Ok(fast_listener) = fast_listener {
            let slow_server = thread::spawn(move || {
                if let Ok((mut stream, _)) = slow_listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0_u8; 1];
                    // When the losing task is aborted, its TcpStream is dropped -> peer sees EOF/reset.
                    if matches!(stream.read(&mut buf), Ok(0) | Err(_)) {
                        slow_closed_clone.store(true, Ordering::SeqCst);
                    }
                }
            });
            let fast_server = thread::spawn(move || {
                if let Ok((mut stream, _)) = fast_listener.accept() {
                    let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.9\r\n");
                }
            });

            let started = std::time::Instant::now();
            let res = SystemProber
                .probe_hosts(
                    &["127.0.0.1".to_owned(), "127.0.0.2".to_owned()],
                    slow_port,
                    slow_port,
                    Duration::from_secs(3),
                )
                .expect("fast SSH host should win");
            assert_eq!(res.host, "127.0.0.2");
            assert!(res.ssh_ready);
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "probe_hosts must return immediately once first SSH-ready host responds"
            );
            let _ = fast_server.join();
            let _ = slow_server.join();
            assert!(
                slow_closed.load(Ordering::SeqCst),
                "losing probe task must be aborted and drop its socket"
            );
        }
    }

    #[test]
    fn works_safely_inside_existing_current_thread_tokio_runtime() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.9\r\n");
            }
        });

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build runtime");
        let res = rt.block_on(async {
            SystemProber
                .probe_hosts(
                    &["127.0.0.1".to_owned()],
                    port,
                    port,
                    Duration::from_millis(500),
                )
                .expect("probe should succeed inside current-thread runtime")
        });
        assert!(res.ssh_ready);
        let _ = server.join();
    }
}
