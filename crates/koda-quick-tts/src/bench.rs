use crate::TtsError;
use crate::guard::{MuteGuard, StaticMuteGuard};
use crate::proxy::{ProxyClient, ProxyConfig, ProxyServer};
use crate::transport::{SyntheticTransport, TtsTransport};
use serde::{Deserialize, Serialize};
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Configuration for the self-contained deterministic latency benchmark.
#[derive(Clone, Debug)]
pub struct BenchConfig {
    pub iterations: usize,
    pub max_warm_p95_us: u64,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            iterations: 30,
            max_warm_p95_us: 25_000,
        }
    }
}

/// Summary percentiles (in microseconds) over a sorted latency sample vector.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LatencyStats {
    pub samples: usize,
    pub min_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub max_us: u64,
}

impl LatencyStats {
    /// Computes min / p50 / p95 / max over `values_us`.
    ///
    /// # Errors
    /// Returns [`TtsError::InvalidConfig`] if `values_us` is empty.
    pub fn from_samples(mut values_us: Vec<u64>) -> Result<Self, TtsError> {
        if values_us.is_empty() {
            return Err(TtsError::InvalidConfig(
                "latency stats require at least one sample".to_owned(),
            ));
        }
        values_us.sort_unstable();
        let len = values_us.len();
        let p50_idx = (len - 1) / 2;
        let p95_idx = ((len - 1) * 95) / 100;
        Ok(Self {
            samples: len,
            min_us: values_us[0],
            p50_us: values_us[p50_idx],
            p95_us: values_us[p95_idx],
            max_us: values_us[len - 1],
        })
    }
}

/// Reproducible cold-vs-warm latency measurement report.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BenchReport {
    pub iterations: usize,
    pub cold_start_and_first_health_us: u64,
    pub warm_health_rtt: LatencyStats,
    pub warm_enqueue_ack_rtt: LatencyStats,
    pub warm_enqueue_to_speak_rtt: LatencyStats,
    pub delivered_total: u64,
    pub failed_total: u64,
}

/// Runs a self-contained, zero-network latency benchmark against a local ephemeral warm proxy.
///
/// # Errors
/// Returns [`TtsError`] if setup fails, any delivery drops/fails, or latency exceeds bounds.
pub fn run_latency_benchmark(config: &BenchConfig) -> Result<BenchReport, TtsError> {
    if config.iterations == 0 {
        return Err(TtsError::InvalidConfig(
            "benchmark iterations must be at least 1".to_owned(),
        ));
    }

    let tmp_dir = create_ephemeral_private_dir()?;
    let result = run_benchmark_in_dir(&tmp_dir, config);
    let _ = fs::remove_dir_all(&tmp_dir);
    result
}

fn create_ephemeral_private_dir() -> Result<PathBuf, TtsError> {
    let mut rand = [0_u8; 8];
    getrandom::fill(&mut rand)
        .map_err(|err| TtsError::Io(std::io::Error::other(format!("getrandom failed: {err}"))))?;
    let mut hex = String::with_capacity(16);
    for b in rand {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("koda-quick-tts-bench-{hex}"));
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn run_benchmark_in_dir(
    dir: &std::path::Path,
    config: &BenchConfig,
) -> Result<BenchReport, TtsError> {
    let socket_path = dir.join("bench.sock");
    let transport = Arc::new(SyntheticTransport::new(Duration::ZERO));
    let mute_guard = Arc::new(StaticMuteGuard::allow());

    let mut proxy_cfg = ProxyConfig::new(socket_path.clone());
    proxy_cfg.queue_policy.gap_duration = Duration::ZERO;
    proxy_cfg.warm_on_start = true;

    let cold_t0 = Instant::now();
    let handle = ProxyServer::start(
        proxy_cfg,
        Arc::clone(&transport) as Arc<dyn TtsTransport>,
        mute_guard as Arc<dyn MuteGuard>,
    )?;
    let client = ProxyClient::new(socket_path);
    let (initial_health, _) = client.health(false)?;
    if !initial_health.healthy || !initial_health.transport_warm {
        return Err(TtsError::Transport(
            "proxy failed initial warm healthcheck".to_owned(),
        ));
    }
    let cold_start_and_first_health_us =
        u64::try_from(cold_t0.elapsed().as_micros()).unwrap_or(u64::MAX);

    let mut health_samples = Vec::with_capacity(config.iterations);
    for _ in 0..config.iterations {
        let (report, rtt) = client.health(false)?;
        if !report.healthy {
            return Err(TtsError::Transport(
                "unhealthy during warm bench".to_owned(),
            ));
        }
        health_samples.push(u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX));
    }

    let mut ack_samples = Vec::with_capacity(config.iterations);
    let mut dispatch_samples = Vec::with_capacity(config.iterations);

    for idx in 0..config.iterations {
        let target_count = u64::try_from(idx + 1).unwrap_or(u64::MAX);
        let t0 = Instant::now();
        let (outcome, ack_rtt) =
            client.enqueue(&format!("bench message {idx}"), "koda_room", "bench")?;
        if !outcome.is_queued() {
            return Err(TtsError::Transport(format!(
                "unexpected rejection during benchmark iteration {idx}: {outcome:?}"
            )));
        }
        ack_samples.push(u64::try_from(ack_rtt.as_micros()).unwrap_or(u64::MAX));

        let deadline = Instant::now() + Duration::from_secs(2);
        while transport.call_count() < target_count {
            if Instant::now() >= deadline {
                return Err(TtsError::Transport(format!(
                    "timed out waiting for synthetic dispatch {target_count}"
                )));
            }
            thread::yield_now();
        }
        dispatch_samples.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
    }

    let (final_health, _) = client.health(false)?;
    handle.shutdown();

    let warm_health_rtt = LatencyStats::from_samples(health_samples)?;
    let warm_enqueue_ack_rtt = LatencyStats::from_samples(ack_samples)?;
    let warm_enqueue_to_speak_rtt = LatencyStats::from_samples(dispatch_samples)?;

    if warm_health_rtt.p95_us > config.max_warm_p95_us {
        return Err(TtsError::Transport(format!(
            "warm health p95 {}us exceeded budget {}us",
            warm_health_rtt.p95_us, config.max_warm_p95_us
        )));
    }
    if warm_enqueue_to_speak_rtt.p95_us > config.max_warm_p95_us {
        return Err(TtsError::Transport(format!(
            "warm enqueue-to-speak p95 {}us exceeded budget {}us",
            warm_enqueue_to_speak_rtt.p95_us, config.max_warm_p95_us
        )));
    }

    Ok(BenchReport {
        iterations: config.iterations,
        cold_start_and_first_health_us,
        warm_health_rtt,
        warm_enqueue_ack_rtt,
        warm_enqueue_to_speak_rtt,
        delivered_total: final_health.sent_total,
        failed_total: final_health.failed_total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reproducible_warm_latency_benchmark_passes_under_budget() {
        let report = run_latency_benchmark(&BenchConfig {
            iterations: 25,
            max_warm_p95_us: 50_000,
        })
        .unwrap();
        assert_eq!(report.delivered_total, 25);
        assert_eq!(report.failed_total, 0);
        assert_eq!(report.warm_health_rtt.samples, 25);
        assert_eq!(report.warm_enqueue_ack_rtt.samples, 25);
        assert_eq!(report.warm_enqueue_to_speak_rtt.samples, 25);
        assert!(report.warm_health_rtt.p95_us < 50_000);
        assert!(report.warm_enqueue_to_speak_rtt.p95_us < 50_000);
    }
}
