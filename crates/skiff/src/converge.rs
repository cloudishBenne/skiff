use crate::config::{HomeActivatorKind, HomeProbeKind, ProfileConfig};
use crate::probe::NetworkProber;
use crate::ssh::shared_runtime;
use crate::wol::WolSender;
use serde::Serialize;
use std::thread;
use std::time::{Duration, Instant};

/// Diagnostic stage recorded during prerequisite convergence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ConvergeStep {
    pub phase: String,
    pub ok: bool,
    pub detail: String,
}

/// Outcome of the prerequisite convergence state machine.
#[derive(Clone, Debug, Serialize)]
pub struct ConvergeOutcome {
    pub profile: String,
    pub resolved_host: String,
    pub home_activated_by_skiff: bool,
    pub woke_host: bool,
    pub wol_packets_sent: usize,
    pub elapsed_ms: u128,
    pub steps: Vec<ConvergeStep>,
}

/// Options controlling convergence behavior.
#[derive(Clone, Copy, Debug)]
pub struct ConvergeOptions {
    /// If true, send `WoL` (when offline) and return without waiting for host/SSH readiness.
    pub no_wait: bool,
    /// Optional override for the combined host/SSH wait budget.
    pub wait_timeout_override: Option<Duration>,
    /// Poll interval between probes while waiting.
    pub poll_interval: Duration,
}

impl Default for ConvergeOptions {
    fn default() -> Self {
        Self {
            no_wait: false,
            wait_timeout_override: None,
            poll_interval: Duration::from_secs(2),
        }
    }
}

/// Runs the canonical prerequisite-driven convergence state machine with strict absolute deadlines:
///
/// 1. Home/private path probe (+ optional activator within home budget; tracks ownership).
/// 2. Concurrent target-host & SSH probes (SSH success immediately proves host online).
/// 3. UDP Wake-on-LAN ONLY when home path is ready and target/SSH are offline.
/// 4. Distinct host-ready wait, followed by separate SSH-ready wait.
///
/// # Errors
/// Returns a clear human-readable failure describing which prerequisite timed out or failed.
#[allow(clippy::too_many_lines)]
pub fn converge<P, W, F>(
    profile_name: &str,
    profile: &ProfileConfig,
    prober: &P,
    wol_sender: &W,
    options: ConvergeOptions,
    mut on_event: F,
) -> Result<ConvergeOutcome, String>
where
    P: NetworkProber,
    W: WolSender,
    F: FnMut(&str),
{
    let started = Instant::now();
    let probe_timeout = Duration::from_millis(profile.timeouts.probe_ms);
    let mut steps = Vec::new();
    let mut home_activated_by_skiff = false;

    // 1. Home / private path prerequisite (absolute deadline covers activator + probe wait)
    if profile.home.probe_kind != HomeProbeKind::None {
        let home_deadline = Instant::now() + Duration::from_secs(profile.timeouts.home_seconds);
        let first_slice =
            probe_timeout.min(home_deadline.saturating_duration_since(Instant::now()));
        let mut ready = !first_slice.is_zero() && prober.probe_home(&profile.home, first_slice);
        if !ready && profile.home.activator == HomeActivatorKind::Command {
            if let Some(cmd) = &profile.home.activator_command
                && let Some((program, args)) = cmd.split_first()
            {
                on_event("home path offline; running configured activator");
                let runtime = shared_runtime()?;
                runtime.block_on(async {
                    let mut child = tokio::process::Command::new(program)
                        .args(args)
                        .spawn()
                        .map_err(|err| {
                            format!("home activator {program:?} failed to start: {err}")
                        })?;
                    let deadline = tokio::time::Instant::from_std(home_deadline);
                    match tokio::time::timeout_at(deadline, child.wait()).await {
                        Ok(Ok(status)) => {
                            if !status.success() {
                                return Err(format!(
                                    "home activator {program:?} exited with {status}"
                                ));
                            }
                            Ok(())
                        }
                        Ok(Err(err)) => Err(format!("home activator wait failed: {err}")),
                        Err(_) => {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            Err(format!(
                                "home activator {program:?} exceeded home_seconds ({}s)",
                                profile.timeouts.home_seconds
                            ))
                        }
                    }
                })?;
                home_activated_by_skiff = true;
            }
            while Instant::now() < home_deadline {
                let rem = home_deadline.saturating_duration_since(Instant::now());
                let slice = probe_timeout.min(rem);
                if slice.is_zero() {
                    break;
                }
                if prober.probe_home(&profile.home, slice) && Instant::now() <= home_deadline {
                    ready = true;
                    break;
                }
                let sleep_for = options
                    .poll_interval
                    .min(Duration::from_millis(500))
                    .min(home_deadline.saturating_duration_since(Instant::now()));
                if !sleep_for.is_zero() {
                    thread::sleep(sleep_for);
                }
            }
        }
        if !ready {
            return Err(format!(
                "home path probe failed ({:?} {:?}) — connect to home network or VPN first",
                profile.home.probe_kind, profile.home.probe_host
            ));
        }
        let detail = format!(
            "home path ready ({})",
            profile.home.probe_host.as_deref().unwrap_or("configured")
        );
        on_event(&detail);
        steps.push(ConvergeStep {
            phase: "home".to_owned(),
            ok: true,
            detail,
        });
    }

    // 2. Concurrent host + SSH readiness probe
    let candidates = profile
        .target
        .candidate_hosts(profile.ssh.host.as_deref().or(profile.ssh.alias.as_deref()));
    let ssh_port = profile.ssh.port;
    let probe_port = profile.target.probe_port.unwrap_or(ssh_port);

    if let Some(initial) = prober.probe_hosts(&candidates, probe_port, ssh_port, probe_timeout) {
        if initial.ssh_ready {
            let detail = format!("SSH already ready on {}:{}", initial.host, ssh_port);
            on_event(&detail);
            steps.push(ConvergeStep {
                phase: "ssh".to_owned(),
                ok: true,
                detail,
            });
            return Ok(ConvergeOutcome {
                profile: profile_name.to_owned(),
                resolved_host: initial.host,
                home_activated_by_skiff,
                woke_host: false,
                wol_packets_sent: 0,
                elapsed_ms: started.elapsed().as_millis(),
                steps,
            });
        }
        let host_detail = format!("host reachable ({}), waiting for SSH banner", initial.host);
        on_event(&host_detail);
        steps.push(ConvergeStep {
            phase: "host".to_owned(),
            ok: true,
            detail: host_detail,
        });

        let ssh_budget = options
            .wait_timeout_override
            .unwrap_or_else(|| Duration::from_secs(profile.timeouts.ssh_seconds));
        let ssh_host = wait_for_ssh(
            prober,
            &candidates,
            probe_port,
            ssh_port,
            probe_timeout,
            ssh_budget,
            options.poll_interval,
            &mut on_event,
        )?;
        let ssh_detail = format!("SSH ready on {ssh_host}:{ssh_port}");
        steps.push(ConvergeStep {
            phase: "ssh".to_owned(),
            ok: true,
            detail: ssh_detail,
        });
        return Ok(ConvergeOutcome {
            profile: profile_name.to_owned(),
            resolved_host: ssh_host,
            home_activated_by_skiff,
            woke_host: false,
            wol_packets_sent: 0,
            elapsed_ms: started.elapsed().as_millis(),
            steps,
        });
    }

    // 3. Target & SSH unavailable -> send UDP WoL if configured
    let Some(wake) = &profile.target.wake else {
        return Err(format!(
            "target unreachable ({}) and no Wake-on-LAN configured",
            candidates.join(", ")
        ));
    };

    let packets = wol_sender.send(wake)?;
    let wol_detail = format!("sent {packets} Wake-on-LAN magic packet(s) to {}", wake.mac);
    on_event(&wol_detail);
    steps.push(ConvergeStep {
        phase: "wol".to_owned(),
        ok: true,
        detail: wol_detail,
    });

    if options.no_wait {
        return Ok(ConvergeOutcome {
            profile: profile_name.to_owned(),
            resolved_host: candidates
                .first()
                .cloned()
                .unwrap_or_else(|| profile_name.to_owned()),
            home_activated_by_skiff,
            woke_host: true,
            wol_packets_sent: packets,
            elapsed_ms: started.elapsed().as_millis(),
            steps,
        });
    }

    // 4. Distinct Host-Ready wait (strict absolute deadline)
    let host_budget = options
        .wait_timeout_override
        .unwrap_or_else(|| Duration::from_secs(profile.timeouts.host_seconds));
    let host_deadline = Instant::now() + host_budget;
    let mut host_result = None;
    loop {
        let rem = host_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let slice = probe_timeout.min(rem);
        if let Some(found) = prober.probe_hosts(&candidates, probe_port, ssh_port, slice)
            && Instant::now() <= host_deadline
        {
            host_result = Some(found);
            break;
        }
        let remaining = host_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        on_event(&format!(
            "waiting for host boot ({}s left)",
            remaining.as_secs()
        ));
        thread::sleep(options.poll_interval.min(remaining));
    }

    let Some(found) = host_result else {
        return Err(format!(
            "host did not become reachable within {}s after WoL (check dual-boot / power / WoL BIOS)",
            host_budget.as_secs()
        ));
    };

    let host_detail = format!("host online ({})", found.host);
    on_event(&host_detail);
    steps.push(ConvergeStep {
        phase: "host".to_owned(),
        ok: true,
        detail: host_detail,
    });

    if found.ssh_ready {
        let ssh_detail = format!("SSH ready on {}:{ssh_port}", found.host);
        on_event(&ssh_detail);
        steps.push(ConvergeStep {
            phase: "ssh".to_owned(),
            ok: true,
            detail: ssh_detail,
        });
        return Ok(ConvergeOutcome {
            profile: profile_name.to_owned(),
            resolved_host: found.host,
            home_activated_by_skiff,
            woke_host: true,
            wol_packets_sent: packets,
            elapsed_ms: started.elapsed().as_millis(),
            steps,
        });
    }

    // 5. Distinct SSH-Ready wait (strict absolute deadline)
    let ssh_budget = options
        .wait_timeout_override
        .unwrap_or_else(|| Duration::from_secs(profile.timeouts.ssh_seconds));
    let ssh_host = wait_for_ssh(
        prober,
        &candidates,
        probe_port,
        ssh_port,
        probe_timeout,
        ssh_budget,
        options.poll_interval,
        &mut on_event,
    )?;
    let ssh_detail = format!("SSH ready on {ssh_host}:{ssh_port}");
    on_event(&ssh_detail);
    steps.push(ConvergeStep {
        phase: "ssh".to_owned(),
        ok: true,
        detail: ssh_detail,
    });

    Ok(ConvergeOutcome {
        profile: profile_name.to_owned(),
        resolved_host: ssh_host,
        home_activated_by_skiff,
        woke_host: true,
        wol_packets_sent: packets,
        elapsed_ms: started.elapsed().as_millis(),
        steps,
    })
}

#[allow(clippy::too_many_arguments)]
fn wait_for_ssh<P, F>(
    prober: &P,
    candidates: &[String],
    probe_port: u16,
    ssh_port: u16,
    probe_timeout: Duration,
    budget: Duration,
    poll_interval: Duration,
    on_event: &mut F,
) -> Result<String, String>
where
    P: NetworkProber,
    F: FnMut(&str),
{
    let deadline = Instant::now() + budget;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(format!(
                "host is reachable, but SSH (port {ssh_port}) did not become ready within {}s",
                budget.as_secs()
            ));
        }
        let slice = probe_timeout.min(rem);
        if let Some(found) = prober.probe_hosts(candidates, probe_port, ssh_port, slice)
            && found.ssh_ready
            && Instant::now() <= deadline
        {
            return Ok(found.host);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "host is reachable, but SSH (port {ssh_port}) did not become ready within {}s",
                budget.as_secs()
            ));
        }
        on_event(&format!(
            "waiting for SSH banner ({}s left)",
            remaining.as_secs()
        ));
        thread::sleep(poll_interval.min(remaining));
    }
}

#[cfg(test)]
mod tests {
    use super::{ConvergeOptions, converge};
    use crate::config::{
        HomeConfig, HomeProbeKind, SkiffConfig, WakeConfig, synthetic_config_template,
    };
    use crate::probe::{HostProbeResult, NetworkProber};
    use crate::wol::WolSender;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct ScriptedProber {
        home_ok: bool,
        responses: Mutex<VecDeque<Option<HostProbeResult>>>,
    }

    impl NetworkProber for ScriptedProber {
        fn probe_home(&self, _home: &HomeConfig, _timeout: Duration) -> bool {
            self.home_ok
        }

        fn probe_hosts(
            &self,
            _hosts: &[String],
            _probe_port: u16,
            _ssh_port: u16,
            _timeout: Duration,
        ) -> Option<HostProbeResult> {
            self.responses.lock().unwrap().pop_front().flatten()
        }
    }

    struct CountingWol(AtomicUsize);
    impl WolSender for CountingWol {
        fn send(&self, _wake: &WakeConfig) -> Result<usize, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(6)
        }
    }

    #[test]
    fn skips_wol_when_ssh_is_already_ready() {
        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, profile) = cfg.resolve_profile(None).unwrap();
        let prober = ScriptedProber {
            home_ok: true,
            responses: Mutex::new(VecDeque::from([Some(HostProbeResult {
                host: "workstation.home.arpa".to_owned(),
                host_reachable: true,
                ssh_ready: true,
            })])),
        };
        let wol = CountingWol(AtomicUsize::new(0));
        let outcome = converge(
            "workstation",
            &profile,
            &prober,
            &wol,
            ConvergeOptions {
                poll_interval: Duration::from_millis(1),
                ..ConvergeOptions::default()
            },
            |_| {},
        )
        .expect("converge ok");
        assert!(!outcome.woke_host);
        assert_eq!(wol.0.load(Ordering::SeqCst), 0);
        assert_eq!(outcome.resolved_host, "workstation.home.arpa");
    }

    #[test]
    fn runs_full_wol_then_distinct_host_then_ssh_waits() {
        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, mut profile) = cfg.resolve_profile(None).unwrap();
        profile.home.probe_kind = HomeProbeKind::Tcp;
        let prober = ScriptedProber {
            home_ok: true,
            responses: Mutex::new(VecDeque::from([
                None,
                Some(HostProbeResult {
                    host: "192.0.2.10".to_owned(),
                    host_reachable: true,
                    ssh_ready: false,
                }),
                Some(HostProbeResult {
                    host: "192.0.2.10".to_owned(),
                    host_reachable: true,
                    ssh_ready: true,
                }),
            ])),
        };
        let wol = CountingWol(AtomicUsize::new(0));
        let outcome = converge(
            "workstation",
            &profile,
            &prober,
            &wol,
            ConvergeOptions {
                poll_interval: Duration::from_millis(1),
                ..ConvergeOptions::default()
            },
            |_| {},
        )
        .expect("converge ok");
        assert!(outcome.woke_host);
        assert_eq!(wol.0.load(Ordering::SeqCst), 1);
        assert_eq!(outcome.resolved_host, "192.0.2.10");
        let phases: Vec<&str> = outcome.steps.iter().map(|s| s.phase.as_str()).collect();
        assert_eq!(phases, vec!["home", "wol", "host", "ssh"]);
    }

    #[test]
    fn aborts_before_wol_when_home_path_fails() {
        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, mut profile) = cfg.resolve_profile(None).unwrap();
        profile.home.probe_kind = HomeProbeKind::Tcp;
        let prober = ScriptedProber {
            home_ok: false,
            responses: Mutex::new(VecDeque::new()),
        };
        let wol = CountingWol(AtomicUsize::new(0));
        let err = converge(
            "workstation",
            &profile,
            &prober,
            &wol,
            ConvergeOptions::default(),
            |_| {},
        )
        .unwrap_err();
        assert!(err.contains("home path probe failed"));
        assert_eq!(wol.0.load(Ordering::SeqCst), 0);
    }

    struct FlippingHomeProber {
        home_calls: AtomicUsize,
    }

    impl NetworkProber for FlippingHomeProber {
        fn probe_home(&self, _home: &HomeConfig, _timeout: Duration) -> bool {
            self.home_calls.fetch_add(1, Ordering::SeqCst) >= 1
        }

        fn probe_hosts(
            &self,
            _hosts: &[String],
            _probe_port: u16,
            _ssh_port: u16,
            _timeout: Duration,
        ) -> Option<HostProbeResult> {
            Some(HostProbeResult {
                host: "workstation.home.arpa".to_owned(),
                host_reachable: true,
                ssh_ready: true,
            })
        }
    }

    #[test]
    fn fast_home_activator_completes_without_polling_penalty() {
        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, mut profile) = cfg.resolve_profile(None).unwrap();
        profile.home.probe_kind = HomeProbeKind::Tcp;
        profile.home.activator = crate::config::HomeActivatorKind::Command;
        profile.home.activator_command = Some(vec!["true".to_owned()]);
        profile.timeouts.home_seconds = 5;

        let prober = FlippingHomeProber {
            home_calls: AtomicUsize::new(0),
        };
        let wol = CountingWol(AtomicUsize::new(0));
        let outcome = converge(
            "workstation",
            &profile,
            &prober,
            &wol,
            ConvergeOptions {
                poll_interval: Duration::from_millis(1),
                ..ConvergeOptions::default()
            },
            |_| {},
        )
        .expect("fast activator should succeed");
        assert!(outcome.home_activated_by_skiff);
        assert!(
            outcome.elapsed_ms < 250,
            "fast activator should not incur polling sleep penalty, took {}ms",
            outcome.elapsed_ms
        );
    }

    #[test]
    fn hanging_home_activator_is_killed_and_reaped_on_home_seconds_timeout() {
        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, mut profile) = cfg.resolve_profile(None).unwrap();
        profile.home.probe_kind = HomeProbeKind::Tcp;
        profile.home.activator = crate::config::HomeActivatorKind::Command;
        profile.home.activator_command = Some(vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "sleep 30".to_owned(),
        ]);
        profile.timeouts.home_seconds = 1;
        profile.timeouts.probe_ms = 50;

        let prober = ScriptedProber {
            home_ok: false,
            responses: Mutex::new(VecDeque::new()),
        };
        let wol = CountingWol(AtomicUsize::new(0));
        let started = std::time::Instant::now();
        let err = converge(
            "workstation",
            &profile,
            &prober,
            &wol,
            ConvergeOptions::default(),
            |_| {},
        )
        .unwrap_err();
        assert!(
            err.contains("exceeded home_seconds (1s)"),
            "unexpected error: {err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "hanging activator should be killed and reaped promptly at home_seconds"
        );
    }
}
