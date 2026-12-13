use crate::TtsError;
use crate::protocol::{EnqueueOutcome, QueueStatus, VoiceProfile, sanitize_sender, validate_text};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::time::{Duration, Instant};

/// Default queue policy constants matching the `status-tts` contract.
pub const DEFAULT_MAX_PENDING: usize = 3;
pub const DEFAULT_SENDER_COOLDOWN_SECS: u64 = 40;
pub const DEFAULT_STALE_SECS: u64 = 180;
pub const DEFAULT_SLOT_SECS: u64 = 25;
pub const DEFAULT_GAP_SECS: u64 = 3;
const SENDER_HISTORY_TTL: Duration = Duration::from_secs(3600);

/// Configurable admission and timing policy for [`TtsQueue`].
#[derive(Clone, Debug)]
pub struct QueuePolicy {
    pub max_pending: usize,
    pub sender_cooldown: Duration,
    pub stale_after: Duration,
    pub slot_duration: Duration,
    pub gap_duration: Duration,
    pub voices: BTreeMap<String, VoiceProfile>,
}

impl Default for QueuePolicy {
    fn default() -> Self {
        let voices = VoiceProfile::defaults()
            .into_iter()
            .map(|v| (v.name.clone(), v))
            .collect();
        Self {
            max_pending: DEFAULT_MAX_PENDING,
            sender_cooldown: Duration::from_secs(DEFAULT_SENDER_COOLDOWN_SECS),
            stale_after: Duration::from_secs(DEFAULT_STALE_SECS),
            slot_duration: Duration::from_secs(DEFAULT_SLOT_SECS),
            gap_duration: Duration::from_secs(DEFAULT_GAP_SECS),
            voices,
        }
    }
}

impl QueuePolicy {
    /// Validates policy bounds and every registered voice profile.
    ///
    /// # Errors
    /// Returns [`TtsError::InvalidConfig`] if any field is invalid.
    pub fn validate(&self) -> Result<(), TtsError> {
        if self.max_pending == 0 {
            return Err(TtsError::InvalidConfig(
                "max_pending must be at least 1".to_owned(),
            ));
        }
        if self.voices.is_empty() {
            return Err(TtsError::InvalidConfig(
                "at least one voice profile must be configured".to_owned(),
            ));
        }
        for voice in self.voices.values() {
            voice.validate()?;
        }
        Ok(())
    }
}

/// A validated message waiting in or popped from [`TtsQueue`].
#[derive(Clone, Debug)]
pub struct QueuedMessage {
    pub id: String,
    pub text: String,
    pub voice: VoiceProfile,
    pub sender: String,
    pub queued_at: Instant,
}

#[derive(Clone, Debug)]
struct SpeakingState {
    started_at: Instant,
}

/// Bounded, warm in-memory FIFO TTS queue with per-sender fairness and stale eviction.
#[derive(Debug)]
pub struct TtsQueue {
    policy: QueuePolicy,
    pending: VecDeque<QueuedMessage>,
    senders_last_accepted: BTreeMap<String, Instant>,
    speaking: Option<SpeakingState>,
    dropped_stale_total: u64,
}

impl TtsQueue {
    /// Creates a new queue after validating the provided policy.
    ///
    /// # Errors
    /// Returns [`TtsError::InvalidConfig`] if `policy` fails validation.
    pub fn new(policy: QueuePolicy) -> Result<Self, TtsError> {
        policy.validate()?;
        Ok(Self {
            policy,
            pending: VecDeque::new(),
            senders_last_accepted: BTreeMap::new(),
            speaking: None,
            dropped_stale_total: 0,
        })
    }

    #[must_use]
    pub const fn policy(&self) -> &QueuePolicy {
        &self.policy
    }

    #[must_use]
    pub const fn dropped_stale_total(&self) -> u64 {
        self.dropped_stale_total
    }

    fn prune_stale(&mut self, now: Instant) {
        let stale_after = self.policy.stale_after;
        let before = self.pending.len();
        self.pending
            .retain(|msg| now.saturating_duration_since(msg.queued_at) <= stale_after);
        let removed = before.saturating_sub(self.pending.len());
        self.dropped_stale_total = self
            .dropped_stale_total
            .saturating_add(u64::try_from(removed).unwrap_or(u64::MAX));
    }

    fn speaking_left_secs(&self, now: Instant) -> u64 {
        let Some(state) = &self.speaking else {
            return 0;
        };
        self.policy
            .slot_duration
            .saturating_sub(now.saturating_duration_since(state.started_at))
            .as_secs()
    }

    /// Admits one message into the bounded queue or reports why it was rejected.
    ///
    /// # Errors
    /// Returns [`TtsError::Validation`] for unknown voice, invalid length, or forbidden control
    /// characters, or [`TtsError::Io`] if CSPRNG ID generation fails.
    pub fn enqueue_at(
        &mut self,
        text: &str,
        voice_name: &str,
        raw_sender: &str,
        now: Instant,
    ) -> Result<EnqueueOutcome, TtsError> {
        let Some(voice) = self.policy.voices.get(voice_name).cloned() else {
            return Err(TtsError::Validation("UNKNOWN_VOICE"));
        };
        validate_text(text, voice.char_limit)?;
        let sender = sanitize_sender(raw_sender);

        self.prune_stale(now);
        let ahead = self.speaking_left_secs(now);
        let pending_len = self.pending.len();
        let pending_u64 = u64::try_from(pending_len).unwrap_or(u64::MAX);
        let slot_secs = self.policy.slot_duration.as_secs();
        let gap_secs = self.policy.gap_duration.as_secs();

        if self.pending.iter().any(|msg| msg.sender == sender) {
            return Ok(EnqueueOutcome::SenderWaiting {
                retry_after_s: ahead.saturating_add(slot_secs.saturating_mul(pending_u64)),
                pending: pending_len,
            });
        }

        if !voice.bypass_cooldown
            && let Some(last) = self.senders_last_accepted.get(&sender)
        {
            let elapsed = now.saturating_duration_since(*last);
            if elapsed < self.policy.sender_cooldown {
                let remaining = self.policy.sender_cooldown.saturating_sub(elapsed);
                return Ok(EnqueueOutcome::Cooldown {
                    retry_after_s: remaining.as_secs().saturating_add(1),
                    pending: pending_len,
                });
            }
        }

        if pending_len >= self.policy.max_pending {
            return Ok(EnqueueOutcome::Full {
                retry_after_s: ahead.saturating_add(slot_secs),
                pending: pending_len,
            });
        }

        let id = generate_message_id()?;
        self.pending.push_back(QueuedMessage {
            id: id.clone(),
            text: text.to_owned(),
            voice,
            sender: sender.clone(),
            queued_at: now,
        });

        self.senders_last_accepted
            .retain(|_, ts| now.saturating_duration_since(*ts) < SENDER_HISTORY_TTL);
        self.senders_last_accepted.insert(sender, now);

        let position = pending_len + 1;
        let eta_s = ahead.saturating_add(
            slot_secs
                .saturating_add(gap_secs)
                .saturating_mul(pending_u64),
        );
        Ok(EnqueueOutcome::Queued {
            id,
            position,
            eta_s,
        })
    }

    /// Pops the oldest non-stale message and marks the queue as actively speaking.
    pub fn take_next_at(&mut self, now: Instant) -> Option<QueuedMessage> {
        self.prune_stale(now);
        let msg = self.pending.pop_front();
        if msg.is_some() {
            self.speaking = Some(SpeakingState { started_at: now });
        } else {
            self.speaking = None;
        }
        msg
    }

    /// Clears the active speaking state once delivery finishes.
    pub fn finish_speaking(&mut self) {
        self.speaking = None;
    }

    /// Returns a snapshot of queue occupancy after evicting stale entries.
    pub fn status_at(&mut self, now: Instant) -> QueueStatus {
        self.prune_stale(now);
        QueueStatus {
            pending: self.pending.len(),
            max_pending: self.policy.max_pending,
            speaking_s_left: self.speaking_left_secs(now),
            senders_waiting: self.pending.iter().map(|m| m.sender.clone()).collect(),
        }
    }
}

fn generate_message_id() -> Result<String, TtsError> {
    let mut bytes = [0_u8; 6];
    getrandom::fill(&mut bytes)
        .map_err(|err| TtsError::Io(std::io::Error::other(format!("getrandom failed: {err}"))))?;
    let mut out = String::with_capacity(12);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifo_order_and_positions() {
        let mut q = TtsQueue::new(QueuePolicy::default()).unwrap();
        let t0 = Instant::now();
        for (idx, sender) in ["a", "b", "c"].into_iter().enumerate() {
            let res = q
                .enqueue_at(&format!("msg {sender}"), "agent", sender, t0)
                .unwrap();
            match res {
                EnqueueOutcome::Queued { id, position, .. } => {
                    assert_eq!(id.len(), 12);
                    assert_eq!(position, idx + 1);
                }
                other => panic!("expected queued, got {other:?}"),
            }
        }
        let m1 = q.take_next_at(t0).unwrap();
        let m2 = q.take_next_at(t0).unwrap();
        let m3 = q.take_next_at(t0).unwrap();
        assert_eq!(m1.text, "msg a");
        assert_eq!(m2.text, "msg b");
        assert_eq!(m3.text, "msg c");
        assert!(q.take_next_at(t0).is_none());
    }

    #[test]
    fn enforces_max_pending_sender_waiting_and_cooldown() {
        let mut q = TtsQueue::new(QueuePolicy::default()).unwrap();
        let t0 = Instant::now();
        assert!(q.enqueue_at("one", "agent", "a", t0).unwrap().is_queued());
        assert!(matches!(
            q.enqueue_at("two", "agent", "a", t0).unwrap(),
            EnqueueOutcome::SenderWaiting { .. }
        ));
        assert!(q.enqueue_at("b", "agent", "b", t0).unwrap().is_queued());
        assert!(q.enqueue_at("c", "agent", "c", t0).unwrap().is_queued());
        let full = q.enqueue_at("d", "agent", "d", t0).unwrap();
        assert!(matches!(
            full,
            EnqueueOutcome::Full {
                retry_after_s,
                pending: 3
            } if retry_after_s > 0
        ));

        // After sender 'a' is taken, cooldown blocks immediate re-enqueue, but another sender passes.
        let _ = q.take_next_at(t0).unwrap();
        assert!(matches!(
            q.enqueue_at("a2", "agent", "a", t0 + Duration::from_secs(5))
                .unwrap(),
            EnqueueOutcome::Cooldown { .. }
        ));
        assert!(
            q.enqueue_at("d2", "agent", "d", t0 + Duration::from_secs(5))
                .unwrap()
                .is_queued()
        );
        // After cooldown window passes, sender 'a' is allowed again once slot frees.
        let _ = q.take_next_at(t0 + Duration::from_secs(45)).unwrap();
        assert!(
            q.enqueue_at("a3", "agent", "a", t0 + Duration::from_secs(45))
                .unwrap()
                .is_queued()
        );
    }

    #[test]
    fn room_voice_bypasses_cooldown_and_supports_long_text() {
        let mut q = TtsQueue::new(QueuePolicy::default()).unwrap();
        let t0 = Instant::now();
        let long_msg = "x".repeat(1200);
        assert!(
            q.enqueue_at(&long_msg, "koda_room", "room", t0)
                .unwrap()
                .is_queued()
        );
        let _ = q.take_next_at(t0).unwrap();
        assert!(
            q.enqueue_at(
                "follow-up",
                "koda_room",
                "room",
                t0 + Duration::from_secs(1)
            )
            .unwrap()
            .is_queued()
        );
    }

    #[test]
    fn drops_stale_messages_automatically() {
        let mut q = TtsQueue::new(QueuePolicy::default()).unwrap();
        let t0 = Instant::now();
        assert!(q.enqueue_at("old", "koda", "s1", t0).unwrap().is_queued());
        let later = t0 + Duration::from_secs(DEFAULT_STALE_SECS + 1);
        assert!(q.take_next_at(later).is_none());
        assert_eq!(q.dropped_stale_total(), 1);
    }

    #[test]
    fn rejects_invalid_inputs() {
        let mut q = TtsQueue::new(QueuePolicy::default()).unwrap();
        let t0 = Instant::now();
        assert_eq!(
            q.enqueue_at("hi", "unknown", "a", t0).unwrap_err().code(),
            "UNKNOWN_VOICE"
        );
        assert_eq!(
            q.enqueue_at("hi\x00", "koda", "a", t0).unwrap_err().code(),
            "STATUS_CONTROL_CHAR"
        );
        assert_eq!(
            q.enqueue_at(&"a".repeat(241), "koda", "a", t0)
                .unwrap_err()
                .code(),
            "STATUS_LENGTH_INVALID"
        );
    }
}
