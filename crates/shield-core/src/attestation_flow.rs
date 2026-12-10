//! Round 10, phase G: the attestation flow driver for the production
//! graph.
//!
//! The graph's seam is [`AttestationVerifier`](crate::AttestationVerifier):
//! one call, `verify_build`, that the orchestrator runs after
//! `final_verify` against the final signed APK. This module supplies
//! the adapter that drives a real provider + server through that one
//! call, over the `shield-attestation` flow — challenge, evidence
//! collection, single-use server verification — so the graph, the
//! runtime provider and the server verifier are exercised on the
//! same code path instead of three separate ones.
//!
//! [`AttestationFlowVerifier`] is generic over the provider (`P:
//! AttestationProvider`) and the server verifier (`V:
//! AttestationEvidenceVerifier`), and it runs the local
//! `SampleRemotePolicyServer` flow against them:
//!
//! 1. issue a challenge for this build (TTL
//!    [`DEFAULT_CHALLENGE_TTL_MS`], 120 s, max 10 min) and register
//!    it with the server — the challenge is consumed exactly once;
//! 2. `provider.collect(challenge)` — on a device, the JNI Play
//!    Integrity adapter (`nexora-shield-native`); in CI, the HMAC
//!    sample authenticator as test double;
//! 3. `server.verify_request(...)` — the server verifier decides;
//!    a `Rejected` verdict is returned as an outcome for the
//!    orchestrator to refuse, and any error fails the run closed.
//!
//! What this adapter is — and is not: it drives the **local,
//! deterministic** server flow, so CI can exercise the exact path
//! the executor uses. It does not invent a production server: the
//! production challenge issuer and the production verifier (Play
//! Integrity, with the `decodeIntegrityToken` call and the
//! service-account credential) live on Pedro's server, outside
//! this repo, and the embedder attaches that server's client to
//! the executor with
//! [`OrdinaryProductionExecutor::with_attestation_verifier`](crate::OrdinaryProductionExecutor::with_attestation_verifier).
//! The challenge key this adapter derives challenges with is
//! caller-supplied and zeroized on drop by `ChallengeDeriver`;
//! for CI it is a test-only key, never a production key.

use crate::attestation_executor::{
    AttestationCheckOutcome, AttestationCheckRequest, AttestationCheckVerdict, AttestationVerifier,
};
use crate::{CoreError, Result};
use nexora_shield_attestation::{
    AttestationChallenge, AttestationEvidenceVerifier, AttestationProvider, AttestationRequest,
    AttestationVerdict, AttestationVerification, ChallengeDeriver, SampleRemotePolicyServer,
    DEFAULT_CHALLENGE_TTL_MS, MAX_CHALLENGE_TTL_MS,
};
use nexora_shield_rasp::RiskLevel;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Purpose bound into every build-time attestation challenge.
pub const DEFAULT_ATTESTATION_PURPOSE: &str = "production-attestation";

/// Feature name recorded in the server request for a build-time check.
pub const BUILD_ATTESTATION_FEATURE: &str = "production-attestation";

/// Clock used by [`AttestationFlowVerifier`]: unix time in
/// milliseconds, or an error — a clock that cannot be read fails
/// the run closed instead of issuing a challenge against a guessed time.
pub type AttestationClock = fn() -> Result<u64>;

/// System clock: unix time in milliseconds.
///
/// # Errors
///
/// Returns `CoreError::Clock` when the system clock is before the
/// unix epoch.
pub fn system_attestation_clock() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .map_err(|error| {
            CoreError::Clock(format!("system clock is before the unix epoch: {error}"))
        })
}

/// Drives one provider + one server through the attestation flow
/// for the production graph's `verify_build` call.
///
/// The provider and the server are fixed at construction; the
/// challenge is issued per build, so each `verify_build` runs a
/// fresh challenge that the server consumes exactly once.
#[derive(Debug)]
pub struct AttestationFlowVerifier<P, V> {
    provider: P,
    server: Mutex<SampleRemotePolicyServer<V>>,
    deriver: Mutex<ChallengeDeriver>,
    provider_name: String,
    server_label: String,
    purpose: String,
    challenge_ttl_ms: u64,
    clock: AttestationClock,
}

impl<P, V> AttestationFlowVerifier<P, V>
where
    P: AttestationProvider + std::fmt::Debug,
    V: AttestationEvidenceVerifier + std::fmt::Debug,
{
    /// Build a flow verifier.
    ///
    /// * `provider` — the evidence provider (JNI Play Integrity on a
    ///   device, the HMAC sample authenticator as CI test double).
    /// * `server_verifier` — the server-side verifier the local
    ///   `SampleRemotePolicyServer` runs (HMAC sample in CI, the
    ///   Play Integrity verdict verifier on Pedro's server).
    /// * `server_label` — the endpoint label the evidence records
    ///   (a label, never a credential; must be non-empty).
    /// * `challenge_key` / `server_instance_id` — the challenge
    ///   derivation key material. Test-only in CI; the production
    ///   server issues challenges remotely and does not use this.
    /// * `challenge_ttl_ms` — challenge validity window, 1 ms to
    ///   `MAX_CHALLENGE_TTL_MS` (10 min); the default is
    ///   `DEFAULT_CHALLENGE_TTL_MS` (120 s).
    ///
    /// # Errors
    ///
    /// Returns an error when the server label is empty or the TTL is
    /// outside `[1, MAX_CHALLENGE_TTL_MS]`.
    pub fn new(
        provider: P,
        server_verifier: V,
        server_label: impl Into<String>,
        challenge_key: [u8; 32],
        server_instance_id: [u8; 16],
        challenge_ttl_ms: u64,
    ) -> Result<Self> {
        let server_label = server_label.into();
        if server_label.trim().is_empty() {
            return Err(CoreError::InvalidRequest(
                "attestation flow verifier needs a non-empty server label; the evidence must name the server it verified against"
                    .into(),
            ));
        }
        if challenge_ttl_ms == 0 || challenge_ttl_ms > MAX_CHALLENGE_TTL_MS {
            return Err(CoreError::InvalidRequest(format!(
                "attestation challenge TTL {challenge_ttl_ms} ms is outside [1, {MAX_CHALLENGE_TTL_MS}]"
            )));
        }
        Ok(Self {
            provider,
            server: Mutex::new(SampleRemotePolicyServer::new(server_verifier, 4096)),
            deriver: Mutex::new(ChallengeDeriver::new(challenge_key, server_instance_id)),
            provider_name: String::new(),
            server_label,
            purpose: DEFAULT_ATTESTATION_PURPOSE.to_owned(),
            challenge_ttl_ms,
            clock: system_attestation_clock,
        })
    }

    /// Build a flow verifier with the phase-G default challenge TTL
    /// (120 s).
    ///
    /// # Errors
    ///
    /// Returns an error when the server label is empty.
    pub fn with_default_ttl(
        provider: P,
        server_verifier: V,
        server_label: impl Into<String>,
        challenge_key: [u8; 32],
        server_instance_id: [u8; 16],
    ) -> Result<Self> {
        Self::new(
            provider,
            server_verifier,
            server_label,
            challenge_key,
            server_instance_id,
            DEFAULT_CHALLENGE_TTL_MS,
        )
    }

    /// The challenge TTL this verifier issues (ms).
    #[must_use]
    pub const fn challenge_ttl_ms(&self) -> u64 {
        self.challenge_ttl_ms
    }

    /// Override the clock (tests only): a fixed unix time in ms.
    #[must_use]
    pub fn with_clock(mut self, clock: AttestationClock) -> Self {
        self.clock = clock;
        self
    }

    /// Override the provider name the evidence records. By default
    /// it is the name the provider's first collected evidence
    /// carries; set it explicitly when the executor asks for the
    /// name before any collection (e.g. `"play-integrity"` or
    /// `"sample-hmac"`).
    #[must_use]
    pub fn with_provider_name(mut self, provider_name: impl Into<String>) -> Self {
        self.provider_name = provider_name.into();
        self
    }

    fn lock_server(&self) -> Result<std::sync::MutexGuard<'_, SampleRemotePolicyServer<V>>> {
        self.server.lock().map_err(|_| {
            CoreError::Transaction(
                "attestation flow server state is poisoned; no verification can be trusted".into(),
            )
        })
    }

    fn lock_deriver(&self) -> Result<std::sync::MutexGuard<'_, ChallengeDeriver>> {
        self.deriver.lock().map_err(|_| {
            CoreError::Transaction(
                "attestation flow challenge state is poisoned; no challenge can be trusted".into(),
            )
        })
    }

    fn issue_challenge(
        &self,
        request: &AttestationCheckRequest,
        now_unix_ms: u64,
    ) -> Result<AttestationChallenge> {
        let challenge = self.lock_deriver()?.issue(
            &request.application_id,
            &request.build_id,
            &self.purpose,
            now_unix_ms,
            self.challenge_ttl_ms,
        )?;
        self.lock_server()?
            .register_challenge(challenge.clone(), now_unix_ms)?;
        Ok(challenge)
    }
}

fn attestation_error(message: &str) -> CoreError {
    CoreError::InvalidRequest(format!("attestation flow failed: {message}"))
}

impl<P, V> AttestationVerifier for AttestationFlowVerifier<P, V>
where
    P: AttestationProvider + std::fmt::Debug + Send + Sync,
    V: AttestationEvidenceVerifier + std::fmt::Debug + Send + Sync,
{
    fn provider_name(&self) -> &str {
        &self.provider_name
    }

    fn server(&self) -> &str {
        &self.server_label
    }

    fn verify_build(&self, request: &AttestationCheckRequest) -> Result<AttestationCheckOutcome> {
        if self.provider_name.trim().is_empty() {
            return Err(CoreError::InvalidRequest(
                "attestation flow verifier has no provider name; set it with with_provider_name before attaching it to the executor"
                    .into(),
            ));
        }
        let now_unix_ms = (self.clock)()?;
        let challenge = self.issue_challenge(request, now_unix_ms)?;
        let evidence = self
            .provider
            .collect(&challenge)
            .map_err(|error| attestation_error(&error.to_string()))?;
        let response = self
            .lock_server()?
            .verify_request(
                &AttestationRequest {
                    challenge,
                    evidence,
                    feature: BUILD_ATTESTATION_FEATURE.to_owned(),
                    local_risk: RiskLevel::Clean,
                },
                now_unix_ms,
            )
            .map_err(|error| attestation_error(&error.to_string()))?;
        let verification: AttestationVerification = response.verification;
        self.provider.report_verification(&verification);
        let verdict = match verification.verdict {
            AttestationVerdict::Verified => AttestationCheckVerdict::Verified,
            AttestationVerdict::Rejected => AttestationCheckVerdict::Rejected,
            AttestationVerdict::Unavailable => {
                return Err(attestation_error(
                    "attestation server returned an unavailable verdict; the build is not verified",
                ));
            }
        };
        Ok(AttestationCheckOutcome {
            provider: verification.provider,
            server: self.server_label.clone(),
            verdict,
            reason_code: verification.reason_code,
            // The level the device achieved, as the server verifier
            // reported it (round 11 Fase D, tarea 2): the graph's
            // STRONG gate reads this field. The sample double
            // reports `false` — it has no device level.
            strong_integrity: verification.strong_integrity,
            verified_at_unix_ms: verification.verified_at_unix_ms,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use nexora_shield_attestation::{
        AttestationError, NoAttestationProvider, SampleHmacEvidenceAuthenticator,
    };

    const NOW: u64 = 1_800_000_000_000;
    const KEY: [u8; 32] = [0x42; 32];
    const INSTANCE: [u8; 16] = [0x24; 16];
    const SERVER_LABEL: &str = "https://attestation.example.invalid/v1/verify";

    #[allow(clippy::unnecessary_wraps)]
    fn fixed_clock() -> Result<u64> {
        Ok(NOW)
    }

    fn request() -> AttestationCheckRequest {
        AttestationCheckRequest {
            application_id: "dev.nexora.runtime".to_owned(),
            build_id: "shield-0123456789abcdef".to_owned(),
            output_sha256: "aa".repeat(32),
        }
    }

    fn sample_flow() -> Result<
        AttestationFlowVerifier<SampleHmacEvidenceAuthenticator, SampleHmacEvidenceAuthenticator>,
    > {
        AttestationFlowVerifier::with_default_ttl(
            SampleHmacEvidenceAuthenticator::new("sample-hmac", KEY)
                .map_err(|error| CoreError::InvalidRequest(error.to_string()))?,
            SampleHmacEvidenceAuthenticator::new("sample-hmac", KEY)
                .map_err(|error| CoreError::InvalidRequest(error.to_string()))?,
            SERVER_LABEL,
            KEY,
            INSTANCE,
        )
        .map(|flow| {
            flow.with_clock(fixed_clock)
                .with_provider_name("sample-hmac")
        })
    }

    #[test]
    fn flow_verifies_a_build_with_the_sample_double() -> Result<()> {
        let flow = sample_flow()?;
        assert_eq!(flow.challenge_ttl_ms(), DEFAULT_CHALLENGE_TTL_MS);
        assert_eq!(flow.provider_name(), "sample-hmac");
        assert_eq!(flow.server(), SERVER_LABEL);
        let outcome = flow.verify_build(&request())?;
        assert_eq!(outcome.verdict, AttestationCheckVerdict::Verified);
        assert_eq!(outcome.provider, "sample-hmac");
        assert_eq!(outcome.server, SERVER_LABEL);
        assert_eq!(outcome.reason_code, "sample_token_verified");
        assert_eq!(outcome.verified_at_unix_ms, NOW);
        assert!(
            !outcome.strong_integrity,
            "the sample double has no device level to report"
        );
        let detail = crate::verify_attestation_outcome(&request(), &outcome)?;
        assert!(detail.contains("verdict=verified"), "{detail}");
        assert!(detail.contains("provider=sample-hmac"), "{detail}");
        Ok(())
    }

    /// Test double for a STRONG device (round 11 Fase D, tarea 2):
    /// verifies the sample token exactly like the sample server,
    /// but reports that the device achieved STRONG. The flow must
    /// pass the level through to the outcome, and the graph's gate
    /// must promote on it.
    #[derive(Debug)]
    struct StrongTestVerifier;

    impl AttestationEvidenceVerifier for StrongTestVerifier {
        fn verify(
            &self,
            challenge: &AttestationChallenge,
            evidence: &nexora_shield_attestation::AttestationEvidence,
            now_unix_ms: u64,
        ) -> std::result::Result<AttestationVerification, AttestationError> {
            let mut verification = SampleHmacEvidenceAuthenticator::new("sample-hmac", KEY)
                .unwrap()
                .verify(challenge, evidence, now_unix_ms)?;
            verification.strong_integrity = true;
            Ok(verification)
        }
    }

    #[test]
    fn flow_passes_a_strong_level_through_to_the_outcome() -> Result<()> {
        let flow = AttestationFlowVerifier::with_default_ttl(
            SampleHmacEvidenceAuthenticator::new("sample-hmac", KEY)
                .map_err(|error| CoreError::InvalidRequest(error.to_string()))?,
            StrongTestVerifier,
            SERVER_LABEL,
            KEY,
            INSTANCE,
        )
        .map(|flow| {
            flow.with_clock(fixed_clock)
                .with_provider_name("sample-hmac")
        })?;
        let outcome = flow.verify_build(&request())?;
        assert_eq!(outcome.verdict, AttestationCheckVerdict::Verified);
        assert!(
            outcome.strong_integrity,
            "a STRONG verification must reach the outcome"
        );
        let detail = crate::verify_strong_gate_outcome(&request(), &outcome, true)?;
        assert!(detail.contains("strong_integrity=true"), "{detail}");
        Ok(())
    }

    #[test]
    fn flow_with_a_strong_gate_refuses_the_sample_double() -> Result<()> {
        let flow = sample_flow()?;
        let outcome = flow.verify_build(&request())?;
        let result = crate::verify_strong_gate_outcome(&request(), &outcome, true);
        assert!(
            result.is_err(),
            "the sample double never achieves STRONG, so the gate must refuse it"
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("MEETS_STRONG_INTEGRITY"));
        Ok(())
    }

    #[test]
    fn flow_rejects_a_ttl_above_the_max() {
        let result = AttestationFlowVerifier::new(
            SampleHmacEvidenceAuthenticator::new("sample-hmac", KEY).unwrap(),
            SampleHmacEvidenceAuthenticator::new("sample-hmac", KEY).unwrap(),
            SERVER_LABEL,
            KEY,
            INSTANCE,
            MAX_CHALLENGE_TTL_MS + 1,
        );
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("outside [1, 600000]"));
    }

    #[test]
    fn flow_without_a_provider_name_refuses_before_collecting() {
        let flow = sample_flow().unwrap();
        let unnamed = AttestationFlowVerifier {
            provider_name: String::new(),
            ..flow
        };
        let result = unnamed.verify_build(&request());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("no provider name"));
    }

    #[test]
    fn flow_with_no_provider_fails_closed() -> Result<()> {
        let flow = AttestationFlowVerifier::with_default_ttl(
            NoAttestationProvider,
            SampleHmacEvidenceAuthenticator::new("sample-hmac", KEY)
                .map_err(|error| CoreError::InvalidRequest(error.to_string()))?,
            SERVER_LABEL,
            KEY,
            INSTANCE,
        )
        .map(|flow| {
            flow.with_clock(fixed_clock)
                .with_provider_name("play-integrity")
        })?;
        let result = flow.verify_build(&request());
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("no attestation provider is available"));
        Ok(())
    }

    #[derive(Debug)]
    struct TamperingProvider;

    impl AttestationProvider for TamperingProvider {
        fn availability(&self) -> nexora_shield_attestation::EvidenceAvailability {
            nexora_shield_attestation::EvidenceAvailability::Available
        }

        fn collect(
            &self,
            challenge: &AttestationChallenge,
        ) -> std::result::Result<nexora_shield_attestation::AttestationEvidence, AttestationError>
        {
            let mut evidence = SampleHmacEvidenceAuthenticator::new("sample-hmac", KEY)
                .unwrap()
                .collect(challenge)?;
            evidence.token[0] ^= 0xff;
            Ok(evidence)
        }
    }

    #[test]
    fn flow_with_a_tampered_token_fails_closed() -> Result<()> {
        let flow = AttestationFlowVerifier::with_default_ttl(
            TamperingProvider,
            SampleHmacEvidenceAuthenticator::new("sample-hmac", KEY)
                .map_err(|error| CoreError::InvalidRequest(error.to_string()))?,
            SERVER_LABEL,
            KEY,
            INSTANCE,
        )
        .map(|flow| {
            flow.with_clock(fixed_clock)
                .with_provider_name("sample-hmac")
        })?;
        let result = flow.verify_build(&request());
        assert!(result.is_err(), "a tampered token must fail closed");
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("sample token MAC mismatch"));
        Ok(())
    }

    #[derive(Debug)]
    struct RejectingVerifier;

    impl AttestationEvidenceVerifier for RejectingVerifier {
        fn verify(
            &self,
            _challenge: &AttestationChallenge,
            _evidence: &nexora_shield_attestation::AttestationEvidence,
            now_unix_ms: u64,
        ) -> std::result::Result<AttestationVerification, AttestationError> {
            Ok(AttestationVerification {
                provider: "sample-hmac".to_owned(),
                verdict: AttestationVerdict::Rejected,
                reason_code: "device_integrity_failed".to_owned(),
                strong_integrity: false,
                checks: vec!["challenge_validity".to_owned()],
                verified_at_unix_ms: now_unix_ms,
            })
        }
    }

    #[test]
    fn flow_returns_a_rejection_for_the_orchestrator_to_refuse() -> Result<()> {
        let flow = AttestationFlowVerifier::with_default_ttl(
            SampleHmacEvidenceAuthenticator::new("sample-hmac", KEY)
                .map_err(|error| CoreError::InvalidRequest(error.to_string()))?,
            RejectingVerifier,
            SERVER_LABEL,
            KEY,
            INSTANCE,
        )
        .map(|flow| {
            flow.with_clock(fixed_clock)
                .with_provider_name("sample-hmac")
        })?;
        let outcome = flow.verify_build(&request())?;
        assert_eq!(outcome.verdict, AttestationCheckVerdict::Rejected);
        assert_eq!(outcome.reason_code, "device_integrity_failed");
        let result = crate::verify_attestation_outcome(&request(), &outcome);
        assert!(result.is_err(), "a rejected verdict must fail closed");
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("attestation verification rejected the protected APK"));
        Ok(())
    }

    #[test]
    fn default_ttl_is_120s_and_max_is_10min() {
        assert_eq!(DEFAULT_CHALLENGE_TTL_MS, 120_000);
        assert_eq!(MAX_CHALLENGE_TTL_MS, 600_000);
    }
}
