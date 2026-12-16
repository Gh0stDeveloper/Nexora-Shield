//! Fase 1 Grupo 6 (A2) — anonymized threat reporting, client hooks.
//!
//! A2 is off by default and only runs when selected. When a RASP
//! or memory signal fires, the client records one anonymized
//! event — threat kind, moment, app version code, and an
//! anonymous device fingerprint (a SHA-256 hash, never a raw
//! identifier) — into a bounded local queue, ready for the
//! Fase 3 server/panel (plan addendum §10: aggregates,
//! percentages, timeline, alerts — all server-side, not built
//! here). No names, no emails, no end-user content, no paths:
//! [`PrivacyAudit::inspect_threat_event`](crate::PrivacyAudit)
//! proves the shape, and the event type has no field that could
//! carry personal data.
//!
//! There is no server in Fase 1, so the transport is a
//! documented hook ([`ThreatReportTransport`]) whose only
//! shipped implementation reports itself unavailable. Events
//! therefore queue locally and stay ready. The queue is bounded
//! so a long offline stretch (or no server at all) cannot grow
//! it without limit: at most [`THREAT_QUEUE_CAP`] events, oldest
//! dropped first with the drop counted in the evidence, and
//! repeats of the same kind inside
//! [`THREAT_COALESCE_WINDOW_MS`] coalesce into one event with an
//! occurrence count — a watchdog ticking every few seconds on
//! the same Frida footprint is one event, not thousands.
//!
//! M4 + A2 ordering (plan §2.3): when capture closes the app,
//! the report is attempted BEFORE the wipe and close, or not at
//! all — [`report_before_close`] enforces report → wipe → close
//! with a short documented timeout
//! ([`REPORT_BEFORE_CLOSE_TIMEOUT`]) so reporting can never
//! meaningfully delay the close the wipe exists to make safe.

use crate::client::TransportError;
use nexora_shield_crypto::ObfuscatedStr;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::time::Duration;

/// Maximum queued threat events. Without a server (Fase 1) or
/// offline, the queue holds the most recent 128 distinct
/// (post-coalescing) events; older ones drop first and the drop
/// is counted, never silent.
pub const THREAT_QUEUE_CAP: usize = 128;

/// Repeats of the same threat kind inside this window coalesce
/// into the queued event's occurrence count instead of queueing
/// again.
pub const THREAT_COALESCE_WINDOW_MS: u64 = 60_000;

/// How long the pre-close report attempt may take before the
/// wipe and close proceed regardless. Short on purpose: the
/// close exists to deny the attacker time, so reporting gets
/// two seconds, never an open-ended network wait.
pub const REPORT_BEFORE_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Exact reason the no-server hook reports.
pub const NO_THREAT_SERVER_REASON: &str =
    "no threat-report server transport is configured (the server and alert panel are Fase 3); events stay queued locally";

/// The threat kinds the panel aggregates (plan addendum §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatKind {
    Root,
    Frida,
    Hooking,
    MemoryTamper,
    AppModification,
    Debugger,
    Emulator,
}

impl ThreatKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Frida => "frida",
            Self::Hooking => "hooking",
            Self::MemoryTamper => "memory_tamper",
            Self::AppModification => "app_modification",
            Self::Debugger => "debugger",
            Self::Emulator => "emulator",
        }
    }
}

/// Map one fired module signal to its threat kind. `None` means
/// the signal has no panel kind (e.g. the R7 overlay signal,
/// which the plan's kind list does not include) and no event is
/// queued for it — never forced into a wrong bucket.
#[must_use]
pub fn threat_kind_for_signal(module: &str, code: &str) -> Option<ThreatKind> {
    let code = code.to_ascii_lowercase();
    if code.contains("frida") {
        return Some(ThreatKind::Frida);
    }
    match module {
        "r4" => Some(ThreatKind::Root),
        "r5" => Some(ThreatKind::Emulator),
        "r1" => Some(ThreatKind::Debugger),
        "r2" | "r3" => Some(ThreatKind::Hooking),
        // M2 code-region mismatch and M1 watchdog tampering are
        // both attacks on the running code/defence in memory.
        "m1" | "m2" => Some(ThreatKind::MemoryTamper),
        "r6" => Some(ThreatKind::AppModification),
        _ if code.starts_with("debug.") => Some(ThreatKind::Debugger),
        _ if code.starts_with("hook.") || code.contains("xposed") => Some(ThreatKind::Hooking),
        _ if code.contains("root") => Some(ThreatKind::Root),
        _ if code.contains("emulator") => Some(ThreatKind::Emulator),
        _ => None,
    }
}

/// The fingerprint domain label, seeded-obfuscated like every
/// runtime literal (the Phase F strings-check rejects any
/// plaintext `nexora-shield` in the `.so`); decodes
/// byte-identically, trailing NUL included, so fingerprints
/// are unchanged.
const DEVICE_DOMAIN: ObfuscatedStr = ObfuscatedStr::new(
    &[
        0xbc, 0x49, 0x7a, 0x81, 0xb4, 0xdd, 0x3c, 0xc2, 0xa0, 0x4f, 0xc1, 0xb6, 0x37, 0x94, 0x69,
        0x34, 0xa9, 0xba, 0x76, 0x2f, 0xab, 0x5c, 0xb5, 0xc0, 0x46, 0x93, 0xba, 0x65, 0x96, 0x95,
        0x41, 0x81, 0x69, 0x48, 0x49, 0x53, 0x55, 0x4c,
    ],
    0x5eed_0000_0000_0127,
);

/// Anonymous device fingerprint: SHA-256 over a domain label,
/// the application id and the raw device id (ANDROID_ID). The
/// raw id is hashed at collection and never stored or sent;
/// the same device+app yields the same fingerprint so the
/// panel can count distinct devices, and a different app yields
/// a different one. `None` when no device id is available —
/// the event then carries no fingerprint rather than a shared
/// placeholder every device would collide on.
#[must_use]
pub fn anonymous_device_fingerprint(android_id: &str, application_id: &str) -> Option<String> {
    let android_id = android_id.trim();
    if android_id.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(DEVICE_DOMAIN.decode());
    hasher.update(application_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(android_id.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    Some(hex)
}

/// One anonymized threat event. Every field is panel data from
/// plan §10 — kind, moment, app version, anonymous fingerprint
/// — and nothing else exists to leak.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThreatEvent {
    pub kind: ThreatKind,
    /// First occurrence, unix milliseconds.
    pub occurred_at_unix_ms: u64,
    /// App version code that was attacked.
    pub app_version_code: u64,
    /// Anonymous device fingerprint (SHA-256 hex), or `None`
    /// when no device id was available at collection.
    pub device_fingerprint: Option<String>,
    /// Occurrences coalesced into this event (≥ 1).
    pub occurrences: u32,
}

impl ThreatEvent {
    #[must_use]
    pub fn new(
        kind: ThreatKind,
        occurred_at_unix_ms: u64,
        app_version_code: u64,
        device_fingerprint: Option<String>,
    ) -> Self {
        Self {
            kind,
            occurred_at_unix_ms,
            app_version_code,
            device_fingerprint,
            occurrences: 1,
        }
    }
}

/// What queueing one event did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatPushOutcome {
    Queued,
    Coalesced,
    /// The queue was full: the oldest event dropped to make
    /// room (counted in [`ThreatEventQueue::dropped`]).
    DroppedOldest,
}

/// The bounded local event queue. In-process in Fase 1 (events
/// do not survive process death — with M4 close the pre-close
/// attempt is the delivery chance, exactly as plan §2.3 says);
/// persisting the queue across boots is a Fase 3 transport
/// decision, not faked here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatEventQueue {
    events: VecDeque<ThreatEvent>,
    cap: usize,
    dropped: u64,
}

impl Default for ThreatEventQueue {
    fn default() -> Self {
        Self::with_cap(THREAT_QUEUE_CAP)
    }
}

impl ThreatEventQueue {
    #[must_use]
    pub fn with_cap(cap: usize) -> Self {
        Self {
            events: VecDeque::new(),
            cap: cap.max(1),
            dropped: 0,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    #[must_use]
    pub const fn cap(&self) -> usize {
        self.cap
    }

    /// Events dropped because the queue was full.
    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    #[must_use]
    pub fn events(&self) -> &VecDeque<ThreatEvent> {
        &self.events
    }

    /// Queue one event, coalescing a same-kind repeat inside
    /// the window and dropping the oldest at the cap.
    pub fn push(&mut self, event: ThreatEvent) -> ThreatPushOutcome {
        if let Some(existing) = self.events.iter_mut().rev().find(|queued| {
            queued.kind == event.kind
                && queued.app_version_code == event.app_version_code
                && queued.device_fingerprint == event.device_fingerprint
                && event
                    .occurred_at_unix_ms
                    .saturating_sub(queued.occurred_at_unix_ms)
                    <= THREAT_COALESCE_WINDOW_MS
        }) {
            existing.occurrences = existing.occurrences.saturating_add(1);
            return ThreatPushOutcome::Coalesced;
        }
        let mut outcome = ThreatPushOutcome::Queued;
        while self.events.len() >= self.cap {
            self.events.pop_front();
            self.dropped = self.dropped.saturating_add(1);
            outcome = ThreatPushOutcome::DroppedOldest;
        }
        self.events.push_back(event);
        outcome
    }

    /// Attempt to deliver the queue through the transport hook.
    /// Only the acknowledged prefix leaves the queue; a failure
    /// keeps everything queued for the next attempt. An empty
    /// queue never touches the transport.
    pub fn flush(
        &mut self,
        transport: &dyn ThreatReportTransport,
        timeout: Duration,
    ) -> ThreatFlushOutcome {
        if self.events.is_empty() {
            return ThreatFlushOutcome {
                sent: 0,
                remaining: 0,
                error: None,
            };
        }
        let batch: Vec<ThreatEvent> = self.events.iter().cloned().collect();
        match transport.send(&batch, timeout) {
            Ok(acked) => {
                let sent = acked.min(batch.len());
                self.events.drain(..sent);
                ThreatFlushOutcome {
                    sent,
                    remaining: self.events.len(),
                    error: None,
                }
            }
            Err(error) => ThreatFlushOutcome {
                sent: 0,
                remaining: self.events.len(),
                error: Some(error.reason().to_owned()),
            },
        }
    }
}

/// Result of one flush attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThreatFlushOutcome {
    pub sent: usize,
    pub remaining: usize,
    pub error: Option<String>,
}

/// The Fase 3 transport hook for threat events. Implementations
/// must honour `timeout` as a hard bound (the pre-close path
/// depends on it) and return how many leading events the server
/// acknowledged.
pub trait ThreatReportTransport {
    /// # Errors
    /// [`TransportError`] when delivery cannot complete; the
    /// queue keeps every event.
    fn send(&self, events: &[ThreatEvent], timeout: Duration) -> Result<usize, TransportError>;
}

/// The Fase 1 transport: no server yet, exact reason, events
/// stay queued.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NoServerThreatTransport;

impl ThreatReportTransport for NoServerThreatTransport {
    fn send(&self, _events: &[ThreatEvent], _timeout: Duration) -> Result<usize, TransportError> {
        Err(TransportError::Unavailable(
            NO_THREAT_SERVER_REASON.to_owned(),
        ))
    }
}

/// M4 + A2 ordering (plan §2.3): attempt the report first —
/// bounded by [`REPORT_BEFORE_CLOSE_TIMEOUT`] — then wipe, then
/// close. Never close-then-report (the process is gone), never
/// report without bound (the close must not wait on the
/// network), and a failed report never prevents the wipe and
/// close. Callbacks so host tests assert the order with mocks
/// and never terminate the test process; production passes the
/// key-material wipe and the process terminator.
pub fn report_before_close<R>(
    queue: &mut ThreatEventQueue,
    transport: &dyn ThreatReportTransport,
    wipe: impl FnOnce(),
    close: impl FnOnce() -> R,
) -> ThreatFlushOutcome {
    let outcome = queue.flush(transport, REPORT_BEFORE_CLOSE_TIMEOUT);
    wipe();
    close();
    outcome
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::privacy::PrivacyAudit;
    use std::cell::RefCell;

    fn event(kind: ThreatKind, at_ms: u64) -> ThreatEvent {
        ThreatEvent::new(kind, at_ms, 52, Some("ab".repeat(32)))
    }

    #[test]
    fn event_passes_the_privacy_audit_with_no_personal_data() {
        let event = ThreatEvent::new(
            ThreatKind::Frida,
            1_800_000_000_000,
            52,
            anonymous_device_fingerprint("9774d56d682e549c", "dev.nexora.runtime"),
        );
        let report = PrivacyAudit::inspect_threat_event(&event);
        assert!(report.uses_minimal_request_shape(), "{report:?}");
        assert_eq!(report.free_form_device_metadata_fields, 0);
        assert_eq!(report.stable_device_identifier_fields, 0);
        // The fingerprint is a hash, never the raw id.
        let fingerprint = event.device_fingerprint.as_deref().unwrap();
        assert_eq!(fingerprint.len(), 64);
        assert!(!fingerprint.contains("9774d56d682e549c"));
        // Same device+app, same fingerprint; other app, other.
        assert_eq!(
            anonymous_device_fingerprint("9774d56d682e549c", "dev.nexora.runtime"),
            event.device_fingerprint
        );
        assert_ne!(
            anonymous_device_fingerprint("9774d56d682e549c", "com.example.other"),
            event.device_fingerprint
        );
        assert_eq!(anonymous_device_fingerprint("", "dev.nexora.runtime"), None);
        // Serialized event carries only the panel fields.
        let json = serde_json::to_string(&event).unwrap();
        for forbidden in ["9774d56d682e549c", "@", "name", "email", "/proc"] {
            assert!(!json.contains(forbidden), "{json}");
        }
    }

    #[test]
    fn queue_caps_drops_oldest_and_coalesces_repeats() {
        let mut queue = ThreatEventQueue::with_cap(3);
        assert_eq!(
            queue.push(event(ThreatKind::Frida, 1_000)),
            ThreatPushOutcome::Queued
        );
        // Same kind inside the window: one event, two hits.
        assert_eq!(
            queue.push(event(ThreatKind::Frida, 2_000)),
            ThreatPushOutcome::Coalesced
        );
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.events()[0].occurrences, 2);
        // Past the window it queues again.
        assert_eq!(
            queue.push(event(
                ThreatKind::Frida,
                1_000 + THREAT_COALESCE_WINDOW_MS + 1
            )),
            ThreatPushOutcome::Queued
        );
        queue.push(event(ThreatKind::Root, 70_000));
        assert_eq!(queue.len(), 3);
        // Full: oldest drops, counted.
        assert_eq!(
            queue.push(event(ThreatKind::Debugger, 80_000)),
            ThreatPushOutcome::DroppedOldest
        );
        assert_eq!(queue.len(), 3);
        assert_eq!(queue.dropped(), 1);
        assert_eq!(queue.events()[0].kind, ThreatKind::Frida);
        assert_eq!(queue.events()[0].occurrences, 1);
    }

    struct AckTransport {
        ack: usize,
        calls: RefCell<Vec<(usize, Duration)>>,
    }

    impl ThreatReportTransport for AckTransport {
        fn send(&self, events: &[ThreatEvent], timeout: Duration) -> Result<usize, TransportError> {
            self.calls.borrow_mut().push((events.len(), timeout));
            Ok(self.ack)
        }
    }

    #[test]
    fn flush_removes_only_the_acknowledged_prefix() {
        let mut queue = ThreatEventQueue::default();
        queue.push(event(ThreatKind::Root, 1_000));
        queue.push(event(ThreatKind::Emulator, 2_000));
        // No server: everything stays queued, exact reason.
        let outcome = queue.flush(&NoServerThreatTransport, Duration::from_secs(2));
        assert_eq!(outcome.sent, 0);
        assert_eq!(outcome.remaining, 2);
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|reason| reason.contains("Fase 3")),
            "{outcome:?}"
        );
        // Partial ack: only the prefix leaves.
        let transport = AckTransport {
            ack: 1,
            calls: RefCell::new(Vec::new()),
        };
        let outcome = queue.flush(&transport, Duration::from_secs(2));
        assert_eq!(outcome.sent, 1);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.events()[0].kind, ThreatKind::Emulator);
        // Empty queue never touches the transport.
        let mut empty = ThreatEventQueue::default();
        let outcome = empty.flush(&transport, Duration::from_secs(2));
        assert_eq!(outcome.sent, 0);
        assert_eq!(transport.calls.borrow().len(), 1);
    }

    struct OrderTransport<'a>(&'a RefCell<Vec<&'static str>>);

    impl ThreatReportTransport for OrderTransport<'_> {
        fn send(
            &self,
            _events: &[ThreatEvent],
            timeout: Duration,
        ) -> Result<usize, TransportError> {
            assert_eq!(timeout, REPORT_BEFORE_CLOSE_TIMEOUT);
            self.0.borrow_mut().push("report");
            // Even a failed report must not stop the close.
            Err(TransportError::Unavailable("offline".to_owned()))
        }
    }

    #[test]
    fn report_is_attempted_before_wipe_and_close_with_short_timeout() {
        let order = RefCell::new(Vec::new());
        let mut queue = ThreatEventQueue::default();
        queue.push(event(ThreatKind::Frida, 1_000));
        let outcome = report_before_close(
            &mut queue,
            &OrderTransport(&order),
            || order.borrow_mut().push("wipe"),
            || order.borrow_mut().push("close"),
        );
        assert_eq!(*order.borrow(), ["report", "wipe", "close"]);
        assert_eq!(outcome.sent, 0);
        assert_eq!(outcome.remaining, 1);
    }

    #[test]
    fn signal_mapping_covers_the_panel_kinds() {
        assert_eq!(
            threat_kind_for_signal("r2", "hook.frida_agent_present"),
            Some(ThreatKind::Frida)
        );
        assert_eq!(
            threat_kind_for_signal("r2", "hook.xposed_framework_present"),
            Some(ThreatKind::Hooking)
        );
        assert_eq!(
            threat_kind_for_signal("r3", "hook.injected_library_present"),
            Some(ThreatKind::Hooking)
        );
        assert_eq!(
            threat_kind_for_signal("r1", "debug.tracer_present"),
            Some(ThreatKind::Debugger)
        );
        assert_eq!(
            threat_kind_for_signal("r4", "root.su_binary_present"),
            Some(ThreatKind::Root)
        );
        assert_eq!(
            threat_kind_for_signal("r5", "emulator.generic_build"),
            Some(ThreatKind::Emulator)
        );
        assert_eq!(
            threat_kind_for_signal("m2", "m2.code_region_mismatch"),
            Some(ThreatKind::MemoryTamper)
        );
        assert_eq!(
            threat_kind_for_signal("r6", "integrity.live_reverify_failed"),
            Some(ThreatKind::AppModification)
        );
        // No panel kind: never forced into a wrong bucket.
        assert_eq!(threat_kind_for_signal("r7", "overlay.window_present"), None);
    }
}
