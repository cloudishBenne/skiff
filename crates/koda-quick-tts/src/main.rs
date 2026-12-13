#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use koda_quick_tts::TtsError;
use koda_quick_tts::bench::{BenchConfig, run_latency_benchmark};
use koda_quick_tts::guard::{CommandMuteGuard, DEFAULT_MUTE_TIMEOUT, MuteGuard, StaticMuteGuard};
use koda_quick_tts::protocol::{ROOM_CHAR_LIMIT, VoiceProfile};
use koda_quick_tts::proxy::{ProxyClient, ProxyConfig, ProxyServer};
use koda_quick_tts::transport::{
    CommandTransport, CommandTransportConfig, DEFAULT_LOCAL_SPEAK_TIMEOUT_SECS,
    DEFAULT_MUSIC_BOOST_STEPS, DEFAULT_REMOTE_SPEAK_TIMEOUT_SECS, SyntheticTransport, TtsTransport,
};
use std::env;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

const EXIT_REJECTED: u8 = 3;

#[derive(Debug, Parser)]
#[command(
    name = "koda-quick-tts",
    version,
    about = "Lean, warm pure-Rust Unix-socket TTS queue proxy with fail-closed mute guard"
)]
struct Cli {
    /// Unix socket path (defaults to `KODA_TTS_SOCKET` or `XDG_RUNTIME_DIR`/koda-quick-tts/proxy.sock).
    #[arg(long, global = true)]
    socket: Option<PathBuf>,

    /// Emit machine-readable JSON on stdout where supported.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the persistent warm Unix-socket TTS proxy daemon.
    Serve(ServeArgs),

    /// Check warm proxy liveness, queue state, and round-trip latency.
    Health {
        /// Also trigger an active transport warm probe.
        #[arg(long)]
        probe_transport: bool,
    },

    /// Enqueue short TTS text from stdin into the warm proxy (exit 0 queued, 3 rejected).
    Queue {
        /// Voice profile name (default: `koda`).
        #[arg(default_value = "koda")]
        voice: String,

        /// Override sender identifier (defaults to `KODA_TTS_SENDER` or the voice name).
        #[arg(long)]
        sender: Option<String>,
    },

    /// Query current queue occupancy as JSON.
    Status,

    /// Request graceful shutdown of a running proxy daemon.
    Shutdown,

    /// Run a self-contained, zero-network reproducible cold-vs-warm latency test.
    Bench {
        /// Number of warm health and enqueue-to-speak iterations.
        #[arg(long, default_value_t = 30)]
        iterations: usize,

        /// Fail if warm p95 latency exceeds this threshold in microseconds.
        #[arg(long, default_value_t = 25_000)]
        max_warm_p95_us: u64,
    },
}

#[derive(Debug, clap::Args)]
struct ServeArgs {
    /// External fail-closed mute-guard binary (defaults to `KODA_TTS_MUTE_BIN` or `tts-ruhe` on PATH).
    #[arg(long)]
    mute_guard_bin: Option<PathBuf>,

    /// Explicitly disable the fail-closed mute guard (for local dev/testing only).
    #[arg(long)]
    no_mute_guard: bool,

    /// Mute-guard channel passed to `--channel <channel>`.
    #[arg(long, default_value = "tts")]
    mute_channel: String,

    /// Music stream volume boost delta around playback (0 disables volume wrapper).
    #[arg(long, default_value_t = DEFAULT_MUSIC_BOOST_STEPS, allow_hyphen_values = true)]
    music_boost_steps: i32,

    /// Pause between spoken messages in seconds.
    #[arg(long, default_value_t = 3)]
    gap_secs: u64,

    /// Use an in-memory synthetic no-op transport instead of a command prefix (for testing).
    #[arg(long)]
    synthetic_transport: bool,

    /// Pre-warm the transport once during startup.
    #[arg(long)]
    warm_on_start: bool,

    /// Command prefix for delivering speech (e.g. `-- skiff exec workstation --`).
    #[arg(last = true)]
    transport_cmd: Vec<String>,
}

fn resolve_socket_path(explicit: Option<PathBuf>) -> Result<PathBuf, TtsError> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    if let Some(raw) = env::var_os("KODA_TTS_SOCKET").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(raw));
    }
    if let Some(runtime_dir) = env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(runtime_dir)
            .join("koda-quick-tts")
            .join("proxy.sock"));
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home)
            .join(".local/share/koda-quick-tts")
            .join("proxy.sock"));
    }
    Err(TtsError::InvalidConfig(
        "could not determine socket path; pass --socket or set KODA_TTS_SOCKET".to_owned(),
    ))
}

fn read_bounded_reader<R: Read>(reader: R, max_chars: usize) -> Result<String, TtsError> {
    // Every UTF-8 char is at most 4 bytes, so `max_chars * 4 + 1` bytes is strictly > `max_chars`.
    let cap_usize = max_chars.saturating_mul(4).saturating_add(1);
    let cap_u64 = u64::try_from(cap_usize).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    reader.take(cap_u64).read_to_end(&mut buf)?;
    match String::from_utf8(buf) {
        Ok(text) => Ok(text),
        Err(err) => {
            if err.as_bytes().len() == cap_usize && err.utf8_error().error_len().is_none() {
                // Valid UTF-8 prefix truncated mid-codepoint at `cap > max_chars * 4` -> oversized.
                Err(TtsError::Validation("STATUS_LENGTH_INVALID"))
            } else {
                Err(TtsError::Validation("STATUS_CONTROL_CHAR"))
            }
        }
    }
}

fn read_bounded_stdin(max_chars: usize) -> Result<String, TtsError> {
    read_bounded_reader(io::stdin(), max_chars)
}

fn run_serve(socket: Option<PathBuf>, args: ServeArgs) -> Result<ExitCode, TtsError> {
    let socket_path = resolve_socket_path(socket)?;
    let transport: Arc<dyn TtsTransport> = if args.synthetic_transport {
        Arc::new(SyntheticTransport::new(Duration::ZERO))
    } else {
        if args.transport_cmd.is_empty() {
            return Err(TtsError::InvalidConfig(
                "serve requires a transport command after `--` (e.g. `-- skiff exec phone --`) or `--synthetic-transport`"
                    .to_owned(),
            ));
        }
        Arc::new(CommandTransport::new(CommandTransportConfig {
            command_prefix: args.transport_cmd,
            warm_probe_args: vec!["true".to_owned()],
            remote_timeout_secs: DEFAULT_REMOTE_SPEAK_TIMEOUT_SECS,
            local_timeout: Duration::from_secs(DEFAULT_LOCAL_SPEAK_TIMEOUT_SECS),
            music_boost_steps: args.music_boost_steps,
        })?)
    };

    let mute_guard: Arc<dyn MuteGuard> = if args.no_mute_guard {
        Arc::new(StaticMuteGuard::allow())
    } else {
        let bin = args
            .mute_guard_bin
            .or_else(|| {
                env::var_os("KODA_TTS_MUTE_BIN")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from("tts-ruhe"));
        Arc::new(CommandMuteGuard::new(bin, DEFAULT_MUTE_TIMEOUT))
    };

    let mut cfg = ProxyConfig::new(socket_path);
    cfg.mute_channel = args.mute_channel;
    cfg.queue_policy.gap_duration = Duration::from_secs(args.gap_secs);
    cfg.warm_on_start = args.warm_on_start;

    let handle = ProxyServer::start(cfg, transport, mute_guard)?;
    println!("TTS_PROXY_READY socket={}", handle.socket_path().display());
    handle.wait();
    Ok(ExitCode::SUCCESS)
}

fn run_health(
    socket: Option<PathBuf>,
    probe_transport: bool,
    json: bool,
) -> Result<ExitCode, TtsError> {
    let client = ProxyClient::new(resolve_socket_path(socket)?);
    let (report, rtt) = client.health(probe_transport)?;
    let rtt_us = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX);
    if json {
        let payload = serde_json::json!({
            "healthy": report.healthy,
            "rtt_us": rtt_us,
            "uptime_ms": report.uptime_ms,
            "pending": report.pending,
            "max_pending": report.max_pending,
            "speaking_s_left": report.speaking_s_left,
            "transport_name": report.transport_name,
            "transport_warm": report.transport_warm,
            "mute_guard_name": report.mute_guard_name,
            "sent_total": report.sent_total,
            "failed_total": report.failed_total,
            "muted_total": report.muted_total,
            "fail_closed_total": report.fail_closed_total,
            "dropped_stale_total": report.dropped_stale_total,
            "last_dispatch_us": report.last_dispatch_us,
        });
        println!("{payload}");
    } else {
        println!(
            "TTS_PROXY_OK rtt_us={rtt_us} uptime_ms={} pending={}/{} transport={} warm={} guard={} sent={} failed={} muted={} fail_closed={}",
            report.uptime_ms,
            report.pending,
            report.max_pending,
            report.transport_name,
            report.transport_warm,
            report.mute_guard_name,
            report.sent_total,
            report.failed_total,
            report.muted_total,
            report.fail_closed_total,
        );
    }
    if report.healthy {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

fn run_queue(
    socket: Option<PathBuf>,
    voice: &str,
    sender: Option<String>,
    json: bool,
) -> Result<ExitCode, TtsError> {
    let max_chars = VoiceProfile::find_default(voice).map_or(ROOM_CHAR_LIMIT, |v| v.char_limit);
    let text = read_bounded_stdin(max_chars)?;
    let resolved_sender = sender
        .or_else(|| env::var("KODA_TTS_SENDER").ok().filter(|v| !v.is_empty()))
        .unwrap_or_else(|| voice.to_owned());
    let client = ProxyClient::new(resolve_socket_path(socket)?);
    let (outcome, _) = client.enqueue(&text, voice, &resolved_sender)?;
    if json {
        let encoded = serde_json::to_string(&outcome)
            .map_err(|err| TtsError::Protocol(format!("json encode failed: {err}")))?;
        println!("{encoded}");
    } else {
        println!("{}", outcome.describe());
    }
    if outcome.is_queued() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(EXIT_REJECTED))
    }
}

fn run_bench(iterations: usize, max_warm_p95_us: u64, json: bool) -> Result<ExitCode, TtsError> {
    let report = run_latency_benchmark(&BenchConfig {
        iterations,
        max_warm_p95_us,
    })?;
    if json {
        let encoded = serde_json::to_string_pretty(&report)
            .map_err(|err| TtsError::Protocol(format!("json encode failed: {err}")))?;
        println!("{encoded}");
    } else {
        println!(
            "TTS_BENCH_OK iterations={} cold_start_first_health_us={} warm_health_p50_us={} warm_health_p95_us={} warm_ack_p50_us={} warm_ack_p95_us={} warm_dispatch_p50_us={} warm_dispatch_p95_us={} delivered={} failed={}",
            report.iterations,
            report.cold_start_and_first_health_us,
            report.warm_health_rtt.p50_us,
            report.warm_health_rtt.p95_us,
            report.warm_enqueue_ack_rtt.p50_us,
            report.warm_enqueue_ack_rtt.p95_us,
            report.warm_enqueue_to_speak_rtt.p50_us,
            report.warm_enqueue_to_speak_rtt.p95_us,
            report.delivered_total,
            report.failed_total,
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run(cli: Cli) -> Result<ExitCode, TtsError> {
    match cli.command {
        Command::Serve(args) => run_serve(cli.socket, args),
        Command::Health { probe_transport } => run_health(cli.socket, probe_transport, cli.json),
        Command::Queue { voice, sender } => run_queue(cli.socket, &voice, sender, cli.json),
        Command::Status => {
            let client = ProxyClient::new(resolve_socket_path(cli.socket)?);
            let status = client.status()?;
            let encoded = serde_json::to_string(&status)
                .map_err(|err| TtsError::Protocol(format!("json encode failed: {err}")))?;
            println!("{encoded}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Shutdown => {
            let client = ProxyClient::new(resolve_socket_path(cli.socket)?);
            client.shutdown()?;
            println!("TTS_PROXY_SHUTDOWN");
            Ok(ExitCode::SUCCESS)
        }
        Command::Bench {
            iterations,
            max_warm_p95_us,
        } => run_bench(iterations, max_warm_p95_us, cli.json),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("TTS_STATUS_ERROR={}", err.code());
            if err.code() != err.to_string() {
                eprintln!("koda-quick-tts: {err}");
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::read_bounded_reader;

    #[test]
    fn oversized_multibyte_utf8_reports_length_invalid_even_when_split_mid_codepoint() {
        // 2-byte UTF-8 chars (`ä`, 0xC3 0xA4): `max_chars = 240` -> cap = 961 bytes (odd),
        // which slices right in the middle of the 481st `ä`.
        let german = "ä".repeat(600);
        let err = read_bounded_reader(german.as_bytes(), 240).unwrap_err();
        assert_eq!(err.code(), "STATUS_LENGTH_INVALID");

        // 4-byte UTF-8 chars (`😀`): cap = 961 slices after byte 1 of char 241.
        let emoji = "😀".repeat(250);
        let err = read_bounded_reader(emoji.as_bytes(), 240).unwrap_err();
        assert_eq!(err.code(), "STATUS_LENGTH_INVALID");

        // Genuinely invalid UTF-8 inside the prefix still reports STATUS_CONTROL_CHAR.
        let invalid = [0xff_u8, 0xfe, b'a'];
        let err = read_bounded_reader(invalid.as_slice(), 240).unwrap_err();
        assert_eq!(err.code(), "STATUS_CONTROL_CHAR");
    }
}
