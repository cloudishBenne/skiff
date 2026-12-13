use crate::TtsError;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};

/// Default character limit for regular status voices.
pub const DEFAULT_CHAR_LIMIT: usize = 240;
/// Character limit for full-reply room voice (`koda_room`).
pub const ROOM_CHAR_LIMIT: usize = 1500;
/// Maximum serialized wire frame size in bytes (16 KiB).
pub const MAX_FRAME_BYTES: usize = 16 * 1024;
/// Maximum length of a sanitized sender identifier.
pub const MAX_SENDER_LEN: usize = 40;

/// Voice profile defining character limit, cooldown behavior, and `termux-tts-speak` parameters.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VoiceProfile {
    pub name: String,
    pub language: String,
    pub pitch: Option<String>,
    pub rate: String,
    pub stream: String,
    pub char_limit: usize,
    pub bypass_cooldown: bool,
}

impl VoiceProfile {
    /// Returns the built-in voice profiles matching the status-TTS contract.
    #[must_use]
    pub fn defaults() -> Vec<Self> {
        vec![
            Self {
                name: "koda".to_owned(),
                language: "de-DE".to_owned(),
                pitch: None,
                rate: "1.3".to_owned(),
                stream: "MUSIC".to_owned(),
                char_limit: DEFAULT_CHAR_LIMIT,
                bypass_cooldown: false,
            },
            Self {
                name: "koda_room".to_owned(),
                language: "en-US".to_owned(),
                pitch: None,
                rate: "1.0".to_owned(),
                stream: "MUSIC".to_owned(),
                char_limit: ROOM_CHAR_LIMIT,
                bypass_cooldown: true,
            },
            Self {
                name: "claude".to_owned(),
                language: "de-DE".to_owned(),
                pitch: Some("0.6".to_owned()),
                rate: "1.2".to_owned(),
                stream: "MUSIC".to_owned(),
                char_limit: DEFAULT_CHAR_LIMIT,
                bypass_cooldown: false,
            },
            Self {
                name: "agent".to_owned(),
                language: "de-DE".to_owned(),
                pitch: Some("1.25".to_owned()),
                rate: "1.35".to_owned(),
                stream: "MUSIC".to_owned(),
                char_limit: DEFAULT_CHAR_LIMIT,
                bypass_cooldown: false,
            },
        ]
    }

    /// Looks up a built-in voice profile by name.
    #[must_use]
    pub fn find_default(name: &str) -> Option<Self> {
        Self::defaults().into_iter().find(|v| v.name == name)
    }

    /// Validates that voice parameters contain only safe token characters for command construction.
    ///
    /// # Errors
    /// Returns [`TtsError::InvalidConfig`] if any field contains unsafe characters.
    pub fn validate(&self) -> Result<(), TtsError> {
        let is_token = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        };
        if !is_token(&self.name)
            || !is_token(&self.language)
            || !is_token(&self.rate)
            || !is_token(&self.stream)
            || self.pitch.as_deref().is_some_and(|p| !is_token(p))
        {
            return Err(TtsError::InvalidConfig(format!(
                "voice profile {:?} contains invalid characters",
                self.name
            )));
        }
        if self.char_limit == 0 || self.char_limit > 4096 {
            return Err(TtsError::InvalidConfig(format!(
                "voice profile {:?} has out-of-range char_limit {}",
                self.name, self.char_limit
            )));
        }
        Ok(())
    }

    /// Builds the `termux-tts-speak` argv vector (parameters validated, text passed via stdin).
    #[must_use]
    pub fn termux_speak_argv(&self) -> Vec<String> {
        let mut argv = vec![
            "termux-tts-speak".to_owned(),
            "-l".to_owned(),
            self.language.clone(),
        ];
        if let Some(pitch) = &self.pitch {
            argv.push("-p".to_owned());
            argv.push(pitch.clone());
        }
        argv.push("-r".to_owned());
        argv.push(self.rate.clone());
        argv.push("-s".to_owned());
        argv.push(self.stream.clone());
        argv
    }

    /// Builds the `termux-tts-speak` command line (parameters validated, text passed via stdin).
    #[must_use]
    pub fn termux_speak_command(&self) -> String {
        self.termux_speak_argv().join(" ")
    }
}

/// Validates message text against a voice's character limit and control-character policy.
///
/// # Errors
/// Returns [`TtsError::Validation`] with `STATUS_LENGTH_INVALID` or `STATUS_CONTROL_CHAR`.
pub fn validate_text(text: &str, max_chars: usize) -> Result<(), TtsError> {
    if text.trim().is_empty() || text.chars().count() > max_chars {
        return Err(TtsError::Validation("STATUS_LENGTH_INVALID"));
    }
    if text
        .chars()
        .any(|c| u32::from(c) < 32 && !matches!(c, '\n' | '\t'))
    {
        return Err(TtsError::Validation("STATUS_CONTROL_CHAR"));
    }
    Ok(())
}

/// Sanitizes a sender identifier to `[A-Za-z0-9_.-]{1,40}`, defaulting to `"cli"`.
#[must_use]
pub fn sanitize_sender(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(MAX_SENDER_LEN)
        .collect();
    if cleaned.is_empty() {
        "cli".to_owned()
    } else {
        cleaned
    }
}

/// Wire request sent from CLI client to the warm Unix-socket proxy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ProxyRequest {
    Health {
        #[serde(default)]
        probe_transport: bool,
    },
    Status,
    Enqueue {
        text: String,
        voice: String,
        sender: String,
    },
    Shutdown,
}

/// Outcome of an enqueue admission decision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EnqueueOutcome {
    Queued {
        id: String,
        position: usize,
        eta_s: u64,
    },
    Full {
        retry_after_s: u64,
        pending: usize,
    },
    SenderWaiting {
        retry_after_s: u64,
        pending: usize,
    },
    Cooldown {
        retry_after_s: u64,
        pending: usize,
    },
}

impl EnqueueOutcome {
    /// Returns `true` if the message was accepted into the queue.
    #[must_use]
    pub const fn is_queued(&self) -> bool {
        matches!(self, Self::Queued { .. })
    }

    /// Formats a machine-word-first summary line compatible with the `status-tts` CLI contract.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Queued {
                id,
                position,
                eta_s,
            } => {
                let when = if *eta_s < 5 {
                    "imminent".to_owned()
                } else {
                    format!("in ~{eta_s}s")
                };
                format!(
                    "TTS_QUEUED id={id} position={position} eta_s={eta_s} - scheduled {when}; playback unconfirmed."
                )
            }
            Self::Full {
                retry_after_s,
                pending,
            } => format!(
                "TTS_QUEUE_FULL retry_after_s={retry_after_s} - queue busy ({pending} waiting); retry in ~{retry_after_s}s."
            ),
            Self::SenderWaiting { retry_after_s, .. } => format!(
                "TTS_SENDER_WAITING retry_after_s={retry_after_s} - previous message still waiting; retry in ~{retry_after_s}s."
            ),
            Self::Cooldown { retry_after_s, .. } => format!(
                "TTS_COOLDOWN retry_after_s={retry_after_s} - sender cooldown active; retry in ~{retry_after_s}s."
            ),
        }
    }
}

/// Queue status payload matching `status-tts` `status` schema.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QueueStatus {
    pub pending: usize,
    pub max_pending: usize,
    pub speaking_s_left: u64,
    pub senders_waiting: Vec<String>,
}

/// Healthcheck payload returned by the warm proxy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HealthReport {
    pub healthy: bool,
    pub uptime_ms: u64,
    pub pending: usize,
    pub max_pending: usize,
    pub speaking_s_left: u64,
    pub transport_name: String,
    pub transport_warm: bool,
    pub mute_guard_name: String,
    pub sent_total: u64,
    pub failed_total: u64,
    pub muted_total: u64,
    pub fail_closed_total: u64,
    pub dropped_stale_total: u64,
    pub last_dispatch_us: Option<u64>,
}

/// Wire response sent from the warm Unix-socket proxy back to the client.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProxyResponse {
    Health(HealthReport),
    Status(QueueStatus),
    Enqueue(EnqueueOutcome),
    Ack,
    Error { code: String, message: String },
}

/// Writes one newline-delimited JSON frame bounded by [`MAX_FRAME_BYTES`].
///
/// # Errors
/// Returns [`TtsError::Protocol`] if serialization fails or exceeds [`MAX_FRAME_BYTES`], or
/// [`TtsError::Io`] on write failure.
pub fn write_json_line<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), TtsError> {
    let mut encoded = serde_json::to_vec(value)
        .map_err(|err| TtsError::Protocol(format!("failed to encode frame: {err}")))?;
    if encoded.len() + 1 > MAX_FRAME_BYTES {
        return Err(TtsError::Protocol(format!(
            "encoded frame exceeds limit ({} > {MAX_FRAME_BYTES} bytes)",
            encoded.len() + 1
        )));
    }
    encoded.push(b'\n');
    writer.write_all(&encoded)?;
    writer.flush()?;
    Ok(())
}

/// Reads one newline-delimited JSON frame bounded by [`MAX_FRAME_BYTES`].
///
/// # Errors
/// Returns [`TtsError::Protocol`] on empty EOF, oversize frame, or invalid JSON, or
/// [`TtsError::Io`] on read failure.
pub fn read_json_line<R: Read, T: for<'de> Deserialize<'de>>(reader: R) -> Result<T, TtsError> {
    let mut limited = BufReader::new(reader.take((MAX_FRAME_BYTES + 1) as u64));
    let mut line = Vec::new();
    let n = limited.read_until(b'\n', &mut line)?;
    if n == 0 {
        return Err(TtsError::Protocol(
            "unexpected EOF reading frame".to_owned(),
        ));
    }
    if line.len() > MAX_FRAME_BYTES || !line.ends_with(b"\n") {
        return Err(TtsError::Protocol(format!(
            "frame exceeded {MAX_FRAME_BYTES} bytes or lacked newline delimiter"
        )));
    }
    serde_json::from_slice(&line)
        .map_err(|err| TtsError::Protocol(format!("invalid JSON frame: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_text_limits_and_control_chars() {
        assert!(validate_text("short status", DEFAULT_CHAR_LIMIT).is_ok());
        assert!(validate_text("line1\n\tline2", DEFAULT_CHAR_LIMIT).is_ok());
        assert_eq!(
            validate_text("   \n\t ", DEFAULT_CHAR_LIMIT)
                .unwrap_err()
                .code(),
            "STATUS_LENGTH_INVALID"
        );
        let too_long = "a".repeat(DEFAULT_CHAR_LIMIT + 1);
        assert_eq!(
            validate_text(&too_long, DEFAULT_CHAR_LIMIT)
                .unwrap_err()
                .code(),
            "STATUS_LENGTH_INVALID"
        );
        assert_eq!(
            validate_text("hi\x00there", DEFAULT_CHAR_LIMIT)
                .unwrap_err()
                .code(),
            "STATUS_CONTROL_CHAR"
        );
        assert_eq!(
            validate_text("bell\x07", DEFAULT_CHAR_LIMIT)
                .unwrap_err()
                .code(),
            "STATUS_CONTROL_CHAR"
        );
    }

    #[test]
    fn sanitizes_sender_and_defaults_to_cli() {
        assert_eq!(sanitize_sender("agent_1-ok.v2"), "agent_1-ok.v2");
        assert_eq!(sanitize_sender("bad!@#name$%"), "badname");
        assert_eq!(sanitize_sender("!!!"), "cli");
        assert_eq!(sanitize_sender(""), "cli");
        let long = "a".repeat(60);
        assert_eq!(sanitize_sender(&long).len(), MAX_SENDER_LEN);
    }

    #[test]
    fn voice_defaults_and_commands_match_contract() {
        let koda = VoiceProfile::find_default("koda").unwrap();
        assert_eq!(koda.char_limit, 240);
        assert!(!koda.bypass_cooldown);
        assert_eq!(
            koda.termux_speak_command(),
            "termux-tts-speak -l de-DE -r 1.3 -s MUSIC"
        );

        let room = VoiceProfile::find_default("koda_room").unwrap();
        assert_eq!(room.char_limit, 1500);
        assert!(room.bypass_cooldown);
        assert_eq!(
            room.termux_speak_command(),
            "termux-tts-speak -l en-US -r 1.0 -s MUSIC"
        );

        let claude = VoiceProfile::find_default("claude").unwrap();
        assert_eq!(
            claude.termux_speak_command(),
            "termux-tts-speak -l de-DE -p 0.6 -r 1.2 -s MUSIC"
        );

        let agent = VoiceProfile::find_default("agent").unwrap();
        assert_eq!(
            agent.termux_speak_command(),
            "termux-tts-speak -l de-DE -p 1.25 -r 1.35 -s MUSIC"
        );
    }

    #[test]
    fn wire_frame_roundtrip_and_oversize_rejection() {
        let req = ProxyRequest::Enqueue {
            text: "build green".to_owned(),
            voice: "koda".to_owned(),
            sender: "ci".to_owned(),
        };
        let mut buf = Vec::new();
        write_json_line(&mut buf, &req).unwrap();
        let parsed: ProxyRequest = read_json_line(buf.as_slice()).unwrap();
        assert_eq!(parsed, req);

        let oversized = vec![b'x'; MAX_FRAME_BYTES + 10];
        let err: Result<ProxyRequest, _> = read_json_line(oversized.as_slice());
        assert!(err.is_err());
    }
}
