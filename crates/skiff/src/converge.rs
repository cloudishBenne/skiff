use crate::config::{HomeActivatorKind, HomeProbeKind, ProfileConfig};
use crate::probe::NetworkProber;
use crate::wol::WolSender;
use serde::Serialize;
use std::process::Command;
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

    let candidates = profile
        .target
        .candidate_hosts(profile.ssh.host.as_deref().or(profile.ssh.alias.as_deref()));
    let ssh_port = profile.ssh.port;
    let probe_port = profile.target.probe_port.unwrap_or(ssh_port);
    let mut initial_probe = None;

    // 1. Home / private path prerequisite (absolute deadline covers activator + probe wait).
    // Overlap the initial home check with the initial target probe while keeping WoL gated on
    // home readiness.
    if profile.home.probe_kind != HomeProbeKind::None {
        let home_deadline = Instant::now() + Duration::from_secs(profile.timeouts.home_seconds);
        let first_slice =
            probe_timeout.min(home_deadline.saturating_duration_since(Instant::now()));
        let (mut ready, overlapped_hosts) = if first_slice.is_zero() {
            (false, None)
        } else {
            thread::scope(|scope| {
                let target_handle = scope
                    .spawn(|| prober.probe_hosts(&candidates, probe_port, ssh_port, first_slice));
                let home_ok = prober.probe_home(&profile.home, first_slice);
                let host_res = target_handle.join().unwrap_or(None);
                (home_ok, Some(host_res))
            })
        };
        if ready {
            initial_probe = overlapped_hosts;
        }
        if !ready && profile.home.activator == HomeActivatorKind::Command {
            if let Some(cmd) = &profile.home.activator_command
                && let Some((program, args)) = cmd.split_first()
            {
                on_event("home path offline; running configured activator");
                let mut child = Command::new(program)
                    .args(args)
                    .spawn()
                    .map_err(|err| format!("home activator {program:?} failed to start: {err}"))?;
                loop {
                    if let Some(status) = child
                        .try_wait()
                        .map_err(|err| format!("home activator wait failed: {err}"))?
                    {
                        if !status.success() {
                            return Err(format!("home activator {program:?} exited with {status}"));
                        }
                        home_activated_by_skiff = true;
                        break;
                    }
                    let rem = home_deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(format!(
                            "home activator {program:?} exceeded home_seconds ({}s)",
                            profile.timeouts.home_seconds
                        ));
                    }
                    thread::sleep(rem.min(Duration::from_millis(50)));
                }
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
    let initial = match initial_probe {
        Some(res) => res,
        None => prober.probe_hosts(&candidates, probe_port, ssh_port, probe_timeout),
    };

    if let Some(initial) = initial {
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
        if let Some(found) = prober.probe_hosts(candidates, ssh_port, ssh_port, slice)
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

    #[test]
    fn overlaps_initial_home_and_target_probes_and_returns_immediately_on_success() {
        use std::sync::Barrier;

        struct BarrierProber {
            barrier: Barrier,
            home_ok: bool,
            host_calls: AtomicUsize,
        }

        impl NetworkProber for BarrierProber {
            fn probe_home(&self, _home: &HomeConfig, _timeout: Duration) -> bool {
                self.barrier.wait();
                self.home_ok
            }

            fn probe_hosts(
                &self,
                _hosts: &[String],
                _probe_port: u16,
                _ssh_port: u16,
                _timeout: Duration,
            ) -> Option<HostProbeResult> {
                self.host_calls.fetch_add(1, Ordering::SeqCst);
                self.barrier.wait();
                Some(HostProbeResult {
                    host: "workstation.home.arpa".to_owned(),
                    host_reachable: true,
                    ssh_ready: true,
                })
            }
        }

        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, mut profile) = cfg.resolve_profile(None).unwrap();
        profile.home.probe_kind = HomeProbeKind::Tcp;

        // If home and target probes were sequential, this 2-party barrier would deadlock.
        let prober = BarrierProber {
            barrier: Barrier::new(2),
            home_ok: true,
            host_calls: AtomicUsize::new(0),
        };
        let wol = CountingWol(AtomicUsize::new(0));
        let outcome = converge(
            "workstation",
            &profile,
            &prober,
            &wol,
            ConvergeOptions::default(),
            |_| {},
        )
        .expect("overlapped converge ok");
        assert!(!outcome.woke_host);
        assert_eq!(wol.0.load(Ordering::SeqCst), 0);
        assert_eq!(outcome.resolved_host, "workstation.home.arpa");
        assert_eq!(
            prober.host_calls.load(Ordering::SeqCst),
            1,
            "overlapped initial target probe result must be reused without re-probing"
        );
        let phases: Vec<&str> = outcome.steps.iter().map(|s| s.phase.as_str()).collect();
        assert_eq!(phases, vec!["home", "ssh"]);

        // When probe_home fails while overlapped with probe_hosts, WoL is never triggered.
        let failing_prober = BarrierProber {
            barrier: Barrier::new(2),
            home_ok: false,
            host_calls: AtomicUsize::new(0),
        };
        let wol_fail = CountingWol(AtomicUsize::new(0));
        let err = converge(
            "workstation",
            &profile,
            &failing_prober,
            &wol_fail,
            ConvergeOptions::default(),
            |_| {},
        )
        .unwrap_err();
        assert!(err.contains("home path probe failed"));
        assert_eq!(wol_fail.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn wait_for_ssh_passes_ssh_port_as_probe_port() {
        struct RecordingProber {
            recorded_ports: Mutex<Vec<(u16, u16)>>,
            responses: Mutex<VecDeque<Option<HostProbeResult>>>,
        }

        impl NetworkProber for RecordingProber {
            fn probe_home(&self, _home: &HomeConfig, _timeout: Duration) -> bool {
                true
            }

            fn probe_hosts(
                &self,
                _hosts: &[String],
                probe_port: u16,
                ssh_port: u16,
                _timeout: Duration,
            ) -> Option<HostProbeResult> {
                self.recorded_ports
                    .lock()
                    .unwrap()
                    .push((probe_port, ssh_port));
                self.responses.lock().unwrap().pop_front().flatten()
            }
        }

        let cfg = SkiffConfig::parse_str(synthetic_config_template()).unwrap();
        let (_, mut profile) = cfg.resolve_profile(None).unwrap();
        profile.home.probe_kind = HomeProbeKind::None;
        profile.ssh.port = 2222;
        profile.target.probe_port = Some(8080);

        let prober = RecordingProber {
            recorded_ports: Mutex::new(Vec::new()),
            responses: Mutex::new(VecDeque::from([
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
        assert_eq!(outcome.resolved_host, "192.0.2.10");
        let ports = prober.recorded_ports.lock().unwrap().clone();
        assert_eq!(ports, vec![(8080, 2222), (2222, 2222)]);
    }
}
