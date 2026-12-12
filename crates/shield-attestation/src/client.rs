//! Fase 1 Grupo 6 (A1) — the client side of online attestation.
//!
//! A1 is off by default in every preset (permanent rule). When the
//! protector user selects it, the validation mode (plan addendum
//! §8) decides what the client does:
//!
//! * `Local` — on-device checks only (guard.v1, integrity, RASP:
//!   the current Shield behaviour). Online attestation has no
//!   transport in this mode, so A1 records as not applied at
//!   protect time and this core asks nothing of anyone.
//! * `Mixed` — works offline with the local checks; when the
//!   connection returns it verifies with the server, and a server
//!   verdict of manipulation blocks the app immediately and
//!   stickily for the life of the process. A Google-service or
//!   transport failure degrades (recorded, pending verification),
//!   it never kills the app by itself.
//! * `Online` — no connection, no boot (fail-closed). That is the
//!   design the protector user chose by selecting online mode, so
//!   a transport/provider failure denies here even though the
//!   same failure only degrades in mixed mode.
//!
//! There is NO server in Fase 1 (Fase 3 builds it). The transport
//! is therefore a documented hook — [`AttestationTransport`] — and
//! the only implementation shipped is [`NoServerTransport`], which
//! reports itself unavailable with the exact reason instead of
//! pretending a verdict arrived. Consequences, stated plainly:
//! mixed mode runs offline with verification pending, and online
//! mode does not boot until the Fase 3 transport exists. Nothing
//! here invents a server, a verdict, or a Cloud project number:
//! without a configured project number A1 is not applied at all
//! (the protect-time record carries that exact reason).
//!
//! The cached signed verdict (rule D4) stays explicit opt-in with
//! expiry, a complement and never a substitute: this core only
//! consults a cached verdict when the protector user opted in,
//! only while it is inside its validity window and TTL cap (the
//! signature/binding verification itself is
//! [`CachedVerdictVerifier`](crate::CachedVerdictVerifier), not
//! redesigned here), and even then the fresh verification stays
//! pending — a cached verdict buys an offline boot, never a
//! permanent pass.

use crate::attestation::{AttestationEvidence, AttestationProvider};
use crate::cached_verdict::{CachedVerdict, CACHED_VERDICT_DEFAULT_TTL_SECONDS};
use crate::session::AttestationChallenge;
use serde::Serialize;

/// The validation mode as the A1 client core sees it (plan
/// addendum §8). Mirrors `shield-integrity`'s `ValidationMode`
/// (recorded signed in guard.v1); this crate does not depend on
/// shield-integrity, so the runtime maps one to the other.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientValidationMode {
    /// On-device checks only; A1 asks nothing online.
    #[default]
    Local,
    /// Offline with local checks; verify on reconnect, block on
    /// a manipulation verdict.
    Mixed,
    /// Internet required; no verdict, no boot.
    Online,
}

impl ClientValidationMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Mixed => "mixed",
            Self::Online => "online",
        }
    }
}

/// What A1 was configured to do on this build. `applied` is the
/// protect-time record (guard.v1): A1 selected, validation mode
/// mixed/online, Cloud project number configured, attestation
/// control wired, guard bound. Anything else is not applied and
/// this core stays silent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct A1ClientConfig {
    /// A1 recorded as applied in guard.v1.
    pub applied: bool,
    /// Effective validation mode for this build.
    pub mode: ClientValidationMode,
    /// Whether a Google Cloud project number was configured at
    /// protect time (slot 4100 non-zero). The number itself is
    /// the protector user's and never travels in evidence.
    pub cloud_project_configured: bool,
    /// Rule D4: cached verdict accepted only on explicit opt-in.
    pub cached_verdict_opt_in: bool,
    /// Cached-verdict TTL cap in seconds (slot 4108; 0 or
    /// negative means the 24 h default).
    pub cached_verdict_max_ttl_seconds: i64,
}

/// Why the transport hook could not produce a verdict. Fase 3's
/// real transport maps its network failures onto these two: the
/// distinction matters only for the recorded reason — mixed mode
/// degrades on either, online mode denies on either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// No server is reachable/configured (offline, or Fase 1's
    /// no-server hook).
    Unavailable(String),
    /// The server was reached but the exchange failed.
    Failed(String),
}

impl TransportError {
    #[must_use]
    pub fn reason(&self) -> &str {
        match self {
            Self::Unavailable(reason) | Self::Failed(reason) => reason,
        }
    }
}

/// The server's answer to one attestation exchange, as the client
/// acts on it. The verdict itself is decided server-side (Play
/// Integrity decode, signature/hash/package comparison); the
/// client never interprets the opaque token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerVerdict {
    /// The app/device verified. `strong_integrity` is what the
    /// device achieved, reported independently (the STRONG gate
    /// is a separate, pre-existing mechanism — Maximum/STRONG
    /// hardware gating is not A1 and is not conflated with it).
    Verified { strong_integrity: bool },
    /// The server detected manipulation: block immediately and
    /// stickily (plan §8, mixed mode; online mode never got past
    /// boot without a verdict in the first place).
    Manipulation { reason_code: String },
    /// The server rejected the evidence without a manipulation
    /// finding: deny this boot, do not stick.
    Rejected { reason_code: String },
}

/// The Fase 3 transport hook: challenge issuance and evidence
/// submission against the attestation server. Fase 1 ships only
/// [`NoServerTransport`]; the server (challenge issuer, Play
/// Integrity decode, verdict signing, email binding, alert
/// panel) is Fase 3 and is not built or faked here.
pub trait AttestationTransport {
    /// Ask the server for a fresh single-use challenge.
    ///
    /// # Errors
    /// [`TransportError`] when no challenge can be obtained
    /// (offline, no server configured, server failure).
    fn request_challenge(&self) -> Result<AttestationChallenge, TransportError>;

    /// Submit collected evidence and receive the server verdict.
    ///
    /// # Errors
    /// [`TransportError`] when the exchange cannot complete.
    fn submit_evidence(
        &self,
        evidence: &AttestationEvidence,
    ) -> Result<ServerVerdict, TransportError>;
}

/// The Fase 1 transport: there is no server yet, and this says so
/// with the exact reason instead of fabricating a verdict.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NoServerTransport;

/// Exact reason the no-server hook reports. Recorded verbatim in
/// the local A1 evidence so a mixed-mode pending state (or an
/// online-mode refusal) names its cause.
pub const NO_SERVER_REASON: &str =
    "no attestation server transport is configured (the server is Fase 3); no verdict was requested";

impl AttestationTransport for NoServerTransport {
    fn request_challenge(&self) -> Result<AttestationChallenge, TransportError> {
        Err(TransportError::Unavailable(NO_SERVER_REASON.to_owned()))
    }

    fn submit_evidence(
        &self,
        _evidence: &AttestationEvidence,
    ) -> Result<ServerVerdict, TransportError> {
        Err(TransportError::Unavailable(NO_SERVER_REASON.to_owned()))
    }
}

/// What the A1 client decided for one evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum A1DecisionKind {
    /// A1 off or local mode: local checks only, nothing asked.
    AllowLocal,
    /// Mixed mode offline / service failure: run on local
    /// checks, verification still pending.
    AllowPendingVerification,
    /// A fresh opt-in cached verdict covered an offline boot;
    /// fresh verification stays pending (complement, D4).
    AllowCachedVerdict,
    /// The server verified this app/device.
    AllowVerified,
    /// Online mode without a verdict: fail-closed, no boot.
    DenyOnlineWithoutVerdict,
    /// Server manipulation verdict: blocked, sticky.
    DenyManipulation,
    /// Server rejected the evidence: denied, not sticky.
    DenyRejected,
}

impl A1DecisionKind {
    /// Whether the app may run under this decision.
    #[must_use]
    pub const fn allows(self) -> bool {
        matches!(
            self,
            Self::AllowLocal
                | Self::AllowPendingVerification
                | Self::AllowCachedVerdict
                | Self::AllowVerified
        )
    }
}

/// Local evidence of one A1 evaluation: the effective mode, the
/// decision and its exact reason. No token, no challenge, no
/// device data — the record names the outcome, not the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct A1Evidence {
    /// Effective validation mode this evaluation ran under.
    pub validation_mode: ClientValidationMode,
    /// Whether A1 was applied on this build.
    pub applied: bool,
    pub decision: A1DecisionKind,
    pub reason: String,
    /// A fresh server verification is still owed (mixed offline,
    /// cached-verdict boot, service failure).
    pub pending_verification: bool,
    /// A manipulation verdict blocks this process stickily.
    pub blocked: bool,
    /// An opt-in cached verdict covered this evaluation.
    pub cached_verdict_used: bool,
}

/// Per-process A1 state: the sticky manipulation block, the
/// pending-verification flag, and the latest evidence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientAttestationState {
    blocked_reason: Option<String>,
    pending_verification: bool,
    last_evidence: Option<A1Evidence>,
}

impl ClientAttestationState {
    #[must_use]
    pub fn is_blocked(&self) -> bool {
        self.blocked_reason.is_some()
    }

    #[must_use]
    pub const fn pending_verification(&self) -> bool {
        self.pending_verification
    }

    #[must_use]
    pub fn last_evidence(&self) -> Option<&A1Evidence> {
        self.last_evidence.as_ref()
    }
}

/// Whether a parsed cached verdict may cover an offline boot
/// right now: explicit opt-in only (D4), inside its validity
/// window, and inside the TTL cap. An expired verdict never
/// counts, however it was minted; signature and device binding
/// are `CachedVerdictVerifier`'s job, checked before a verdict
/// reaches this gate.
#[must_use]
pub fn cached_verdict_fresh(
    config: &A1ClientConfig,
    cached: Option<&CachedVerdict>,
    now_unix_seconds: i64,
) -> bool {
    if !config.cached_verdict_opt_in {
        return false;
    }
    let Some(verdict) = cached else {
        return false;
    };
    if !verdict.strong {
        return false;
    }
    let cap = if config.cached_verdict_max_ttl_seconds > 0 {
        config.cached_verdict_max_ttl_seconds
    } else {
        CACHED_VERDICT_DEFAULT_TTL_SECONDS
    };
    verdict.issued_at <= now_unix_seconds
        && now_unix_seconds <= verdict.expires_at
        && verdict.expires_at - verdict.issued_at <= cap
}

/// Evaluate A1 once (at startup, and again at protected-use
/// points while verification is pending, throttled by the
/// caller). The transport and provider are only touched when A1
/// is applied in mixed/online mode: A1 off attests nothing, and
/// local mode asks nothing — both are regression-tested with
/// counting doubles.
pub fn evaluate_a1(
    state: &mut ClientAttestationState,
    config: &A1ClientConfig,
    transport: &dyn AttestationTransport,
    provider: &dyn AttestationProvider,
    cached: Option<&CachedVerdict>,
    now_unix_seconds: i64,
) -> A1Evidence {
    let evidence = decide(state, config, transport, provider, cached, now_unix_seconds);
    state.pending_verification = evidence.pending_verification;
    state.last_evidence = Some(evidence.clone());
    evidence
}

fn record(
    config: &A1ClientConfig,
    decision: A1DecisionKind,
    reason: String,
    pending_verification: bool,
    blocked: bool,
    cached_verdict_used: bool,
) -> A1Evidence {
    A1Evidence {
        validation_mode: config.mode,
        applied: config.applied,
        decision,
        reason,
        pending_verification,
        blocked,
        cached_verdict_used,
    }
}

/// The no-verdict path shared by every failure to obtain one
/// (offline, no server, Google service failure, submit failure):
/// a fresh opt-in cached verdict covers the boot in either mode;
/// otherwise mixed degrades to local checks with verification
/// pending, and online fails closed. The app never dies from a
/// service failure except in online mode, where fail-closed is
/// the protector user's chosen design.
fn without_verdict(
    config: &A1ClientConfig,
    cause: &str,
    cached: Option<&CachedVerdict>,
    now_unix_seconds: i64,
) -> A1Evidence {
    if cached_verdict_fresh(config, cached, now_unix_seconds) {
        return record(
            config,
            A1DecisionKind::AllowCachedVerdict,
            format!(
                "{cause}; a fresh opt-in cached verdict covers this boot and fresh verification stays pending"
            ),
            true,
            false,
            true,
        );
    }
    match config.mode {
        ClientValidationMode::Online => record(
            config,
            A1DecisionKind::DenyOnlineWithoutVerdict,
            format!(
                "{cause}; validation mode online requires a server verdict before boot (fail-closed)"
            ),
            true,
            false,
            false,
        ),
        _ => record(
            config,
            A1DecisionKind::AllowPendingVerification,
            format!(
                "{cause}; validation mode mixed runs on local checks with server verification pending"
            ),
            true,
            false,
            false,
        ),
    }
}

fn decide(
    state: &mut ClientAttestationState,
    config: &A1ClientConfig,
    transport: &dyn AttestationTransport,
    provider: &dyn AttestationProvider,
    cached: Option<&CachedVerdict>,
    now_unix_seconds: i64,
) -> A1Evidence {
    // A manipulation verdict blocks for the life of the process:
    // going offline afterwards buys nothing, and no new exchange
    // is attempted.
    if let Some(reason) = &state.blocked_reason {
        return record(
            config,
            A1DecisionKind::DenyManipulation,
            reason.clone(),
            false,
            true,
            false,
        );
    }
    if !config.applied {
        return record(
            config,
            A1DecisionKind::AllowLocal,
            "module a1 is not applied on this build; only on-device checks run".to_owned(),
            false,
            false,
            false,
        );
    }
    if config.mode == ClientValidationMode::Local {
        // Protect time records this as not applied; if a manifest
        // ever says otherwise, local mode still asks nothing.
        return record(
            config,
            A1DecisionKind::AllowLocal,
            "validation mode local: online attestation has no transport; only on-device checks run"
                .to_owned(),
            false,
            false,
            false,
        );
    }
    if !config.cloud_project_configured {
        // Same belt-and-braces: protect time records A1 not
        // applied without a project number, so an applied build
        // always has one. If it somehow does not, degrade/deny
        // by mode instead of inventing a number.
        return without_verdict(
            config,
            "no Google Cloud project number is configured for online attestation",
            cached,
            now_unix_seconds,
        );
    }
    let challenge = match transport.request_challenge() {
        Ok(challenge) => challenge,
        Err(error) => return without_verdict(config, error.reason(), cached, now_unix_seconds),
    };
    let evidence = match provider.collect(&challenge) {
        Ok(evidence) => evidence,
        Err(error) => {
            return without_verdict(
                config,
                &format!("attestation evidence collection failed: {error}"),
                cached,
                now_unix_seconds,
            );
        }
    };
    match transport.submit_evidence(&evidence) {
        Ok(ServerVerdict::Verified { strong_integrity }) => record(
            config,
            A1DecisionKind::AllowVerified,
            format!("server verified this app and device (strong_integrity={strong_integrity})"),
            false,
            false,
            false,
        ),
        Ok(ServerVerdict::Manipulation { reason_code }) => {
            let reason = format!(
                "server reported manipulation ({reason_code}); the app is blocked for this process"
            );
            state.blocked_reason = Some(reason.clone());
            record(
                config,
                A1DecisionKind::DenyManipulation,
                reason,
                false,
                true,
                false,
            )
        }
        Ok(ServerVerdict::Rejected { reason_code }) => record(
            config,
            A1DecisionKind::DenyRejected,
            format!("server rejected the attestation evidence ({reason_code})"),
            false,
            false,
            false,
        ),
        Err(error) => without_verdict(config, error.reason(), cached, now_unix_seconds),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::attestation::EvidenceAvailability;
    use crate::error::{AttestationError, Result};
    use crate::session::{AttestationChallenge, ChallengeNonce, SessionId};
    use std::cell::Cell;

    const NOW: i64 = 1_800_000_000;

    fn challenge() -> AttestationChallenge {
        AttestationChallenge {
            application_id: "dev.nexora.runtime".to_owned(),
            build_id: "shield-0123456789abcdef".to_owned(),
            purpose: "online-attestation".to_owned(),
            session_id: SessionId([0x11; 16]),
            nonce: ChallengeNonce([0x22; 32]),
            issued_unix_ms: 1_800_000_000_000,
            expires_unix_ms: 1_800_000_120_000,
        }
    }

    fn evidence(challenge: &AttestationChallenge) -> AttestationEvidence {
        AttestationEvidence {
            provider: "play-integrity".to_owned(),
            application_id: challenge.application_id.clone(),
            build_id: challenge.build_id.clone(),
            purpose: challenge.purpose.clone(),
            session_id: challenge.session_id,
            nonce: challenge.nonce,
            token: vec![0x42; 32],
        }
    }

    /// Counting transport double: scripted challenge/verdict,
    /// exact call counts for the "asks nothing" regressions.
    struct MockTransport {
        challenge: std::result::Result<AttestationChallenge, TransportError>,
        verdict: std::result::Result<ServerVerdict, TransportError>,
        challenge_calls: Cell<usize>,
        submit_calls: Cell<usize>,
    }

    impl MockTransport {
        fn offline() -> Self {
            Self {
                challenge: Err(TransportError::Unavailable("device is offline".to_owned())),
                verdict: Err(TransportError::Unavailable("device is offline".to_owned())),
                challenge_calls: Cell::new(0),
                submit_calls: Cell::new(0),
            }
        }

        fn verdict(verdict: ServerVerdict) -> Self {
            Self {
                challenge: Ok(challenge()),
                verdict: Ok(verdict),
                challenge_calls: Cell::new(0),
                submit_calls: Cell::new(0),
            }
        }
    }

    impl AttestationTransport for MockTransport {
        fn request_challenge(&self) -> std::result::Result<AttestationChallenge, TransportError> {
            self.challenge_calls.set(self.challenge_calls.get() + 1);
            self.challenge.clone()
        }

        fn submit_evidence(
            &self,
            _evidence: &AttestationEvidence,
        ) -> std::result::Result<ServerVerdict, TransportError> {
            self.submit_calls.set(self.submit_calls.get() + 1);
            self.verdict.clone()
        }
    }

    struct MockProvider {
        fail: bool,
        collect_calls: Cell<usize>,
    }

    impl AttestationProvider for MockProvider {
        fn availability(&self) -> EvidenceAvailability {
            EvidenceAvailability::Available
        }

        fn collect(&self, challenge: &AttestationChallenge) -> Result<AttestationEvidence> {
            self.collect_calls.set(self.collect_calls.get() + 1);
            if self.fail {
                // A Google-service failure (Play unavailable /
                // transient), the case that must not kill the
                // app outside online mode.
                Err(AttestationError::EvidenceUnavailable)
            } else {
                Ok(evidence(challenge))
            }
        }
    }

    fn config(mode: ClientValidationMode) -> A1ClientConfig {
        A1ClientConfig {
            applied: true,
            mode,
            cloud_project_configured: true,
            cached_verdict_opt_in: false,
            cached_verdict_max_ttl_seconds: 0,
        }
    }

    fn provider() -> MockProvider {
        MockProvider {
            fail: false,
            collect_calls: Cell::new(0),
        }
    }

    #[test]
    fn a1_off_attests_nothing() {
        let mut state = ClientAttestationState::default();
        let transport = MockTransport::offline();
        let provider = provider();
        let off = A1ClientConfig {
            applied: false,
            mode: ClientValidationMode::Online,
            ..config(ClientValidationMode::Online)
        };
        let evidence = evaluate_a1(&mut state, &off, &transport, &provider, None, NOW);
        assert_eq!(evidence.decision, A1DecisionKind::AllowLocal);
        assert!(evidence.decision.allows());
        assert_eq!(transport.challenge_calls.get(), 0);
        assert_eq!(transport.submit_calls.get(), 0);
        assert_eq!(provider.collect_calls.get(), 0);
    }

    #[test]
    fn local_mode_asks_nothing() {
        let mut state = ClientAttestationState::default();
        let transport = MockTransport::offline();
        let provider = provider();
        let evidence = evaluate_a1(
            &mut state,
            &config(ClientValidationMode::Local),
            &transport,
            &provider,
            None,
            NOW,
        );
        assert_eq!(evidence.decision, A1DecisionKind::AllowLocal);
        assert_eq!(evidence.validation_mode, ClientValidationMode::Local);
        assert_eq!(transport.challenge_calls.get(), 0);
        assert_eq!(provider.collect_calls.get(), 0);
    }

    #[test]
    fn online_without_connection_does_not_boot() {
        let mut state = ClientAttestationState::default();
        let transport = MockTransport::offline();
        let evidence = evaluate_a1(
            &mut state,
            &config(ClientValidationMode::Online),
            &transport,
            &provider(),
            None,
            NOW,
        );
        assert_eq!(evidence.decision, A1DecisionKind::DenyOnlineWithoutVerdict);
        assert!(!evidence.decision.allows());
        assert!(
            evidence.reason.contains("fail-closed"),
            "{}",
            evidence.reason
        );
    }

    #[test]
    fn mixed_offline_runs_pending_then_manipulation_blocks_stickily() {
        let mut state = ClientAttestationState::default();
        // Offline first: local checks, verification pending.
        let offline = MockTransport::offline();
        let evidence = evaluate_a1(
            &mut state,
            &config(ClientValidationMode::Mixed),
            &offline,
            &provider(),
            None,
            NOW,
        );
        assert_eq!(evidence.decision, A1DecisionKind::AllowPendingVerification);
        assert!(state.pending_verification());
        // Reconnected: the server reports manipulation — block.
        let manipulating = MockTransport::verdict(ServerVerdict::Manipulation {
            reason_code: "app_integrity_failed".to_owned(),
        });
        let evidence = evaluate_a1(
            &mut state,
            &config(ClientValidationMode::Mixed),
            &manipulating,
            &provider(),
            None,
            NOW,
        );
        assert_eq!(evidence.decision, A1DecisionKind::DenyManipulation);
        assert!(state.is_blocked());
        // Going offline afterwards buys nothing and asks nothing.
        let offline_again = MockTransport::offline();
        let evidence = evaluate_a1(
            &mut state,
            &config(ClientValidationMode::Mixed),
            &offline_again,
            &provider(),
            None,
            NOW,
        );
        assert_eq!(evidence.decision, A1DecisionKind::DenyManipulation);
        assert_eq!(offline_again.challenge_calls.get(), 0);
    }

    #[test]
    fn google_service_failure_degrades_in_mixed_and_denies_in_online() {
        let failing = MockProvider {
            fail: true,
            collect_calls: Cell::new(0),
        };
        let transport = MockTransport::verdict(ServerVerdict::Verified {
            strong_integrity: true,
        });
        let mut state = ClientAttestationState::default();
        let evidence = evaluate_a1(
            &mut state,
            &config(ClientValidationMode::Mixed),
            &transport,
            &failing,
            None,
            NOW,
        );
        assert_eq!(
            evidence.decision,
            A1DecisionKind::AllowPendingVerification,
            "a Google-service failure must not kill the app in mixed mode"
        );
        let mut state = ClientAttestationState::default();
        let evidence = evaluate_a1(
            &mut state,
            &config(ClientValidationMode::Online),
            &transport,
            &failing,
            None,
            NOW,
        );
        assert_eq!(
            evidence.decision,
            A1DecisionKind::DenyOnlineWithoutVerdict,
            "online mode is fail-closed by the protector user's design"
        );
    }

    #[test]
    fn verified_verdict_allows_and_clears_pending() {
        let mut state = ClientAttestationState::default();
        let transport = MockTransport::verdict(ServerVerdict::Verified {
            strong_integrity: false,
        });
        let evidence = evaluate_a1(
            &mut state,
            &config(ClientValidationMode::Mixed),
            &transport,
            &provider(),
            None,
            NOW,
        );
        assert_eq!(evidence.decision, A1DecisionKind::AllowVerified);
        assert!(!state.pending_verification());
        assert_eq!(transport.submit_calls.get(), 1);
    }

    #[test]
    fn cached_verdict_is_opt_in_only_and_expired_never_counts() {
        let fresh = CachedVerdict {
            challenge: [0x42; 32],
            issued_at: NOW - 60,
            expires_at: NOW + 3_600,
            strong: true,
        };
        let expired = CachedVerdict {
            issued_at: NOW - 7_200,
            expires_at: NOW - 60,
            ..fresh.clone()
        };
        let transport = MockTransport::offline();
        // Fresh + opt-in: covers an online offline boot, pending.
        let mut opted_in = config(ClientValidationMode::Online);
        opted_in.cached_verdict_opt_in = true;
        let mut state = ClientAttestationState::default();
        let evidence = evaluate_a1(
            &mut state,
            &opted_in,
            &transport,
            &provider(),
            Some(&fresh),
            NOW,
        );
        assert_eq!(evidence.decision, A1DecisionKind::AllowCachedVerdict);
        assert!(evidence.cached_verdict_used);
        assert!(evidence.pending_verification);
        // Fresh without opt-in: never consulted (rule D4).
        let mut state = ClientAttestationState::default();
        let evidence = evaluate_a1(
            &mut state,
            &config(ClientValidationMode::Online),
            &transport,
            &provider(),
            Some(&fresh),
            NOW,
        );
        assert_eq!(evidence.decision, A1DecisionKind::DenyOnlineWithoutVerdict);
        // Expired, even opted in: worthless.
        let mut state = ClientAttestationState::default();
        let evidence = evaluate_a1(
            &mut state,
            &opted_in,
            &transport,
            &provider(),
            Some(&expired),
            NOW,
        );
        assert_eq!(evidence.decision, A1DecisionKind::DenyOnlineWithoutVerdict);
        assert!(!cached_verdict_fresh(&opted_in, Some(&expired), NOW));
    }

    #[test]
    fn no_server_transport_reports_the_exact_reason() {
        let mut state = ClientAttestationState::default();
        let evidence = evaluate_a1(
            &mut state,
            &config(ClientValidationMode::Mixed),
            &NoServerTransport,
            &provider(),
            None,
            NOW,
        );
        assert_eq!(evidence.decision, A1DecisionKind::AllowPendingVerification);
        assert!(evidence.reason.contains("Fase 3"), "{}", evidence.reason);
    }
}
