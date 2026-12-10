//! Round 9 (R10, `UNIVERSAL-PLAN.md` §R10): the attestation executor seam.
//!
//! Until this round `Attestation` was the one stage that could never
//! promote: "there is no attestation executor and no design for one"
//! (`production.rs`). The wiring now exists — the orchestrator
//! (`execute_production_apk`) evaluates attestation against the final
//! signed APK and promotes the stage on verified evidence — but the
//! *provider* does not: no remote verifier is configured, and the
//! real one is Pedro's G0 decision, with a server that lives outside
//! this repository. So the seam is deliberately two-sided:
//!
//! * [`AttestationVerifier`] is the minimal provider interface the
//!   executor evaluates: name the provider and its server, verify one
//!   build. It mirrors the `shield-attestation` crate's own pair —
//!   `AttestationProvider::collect` (evidence for a challenge) plus
//!   `AttestationEvidenceVerifier::verify` (server-side verdict) —
//!   collapsed to the single call the build-time check needs, so
//!   `shield-core` does not depend on `shield-attestation` (adding
//!   that dependency is a follow-up for the round that lands the real
//!   adapter; this round's scope is `shield-core/src`). The adapter
//!   for the real provider — analyst B's work — implements this
//!   trait against `shield-attestation` (`SampleRemotePolicyServer`
//!   for the CI stub, Play Integrity for the real server) and is
//!   attached to the executor with
//!   [`OrdinaryProductionExecutor::with_attestation_verifier`].
//! * [`NO_ATTESTATION_PROVIDER`] is the exact fail-closed error when
//!   attestation is selected without a provider. It fires before any
//!   executor method runs and before the workspace exists, so a
//!   profile that asks for attestation without a provider produces
//!   no APK and no report — never silence, never an "ok".
//!
//! What is verified, against what, with what result: the request
//! names the final signed APK (`application_id`, `build_id`,
//! `output_sha256`); the outcome names the provider, the server
//! endpoint label, the verdict, the reason code and the verification
//! time. Both travel into the stage evidence detail verbatim, so the
//! evidence says what was checked, where, and how it came out —
//! and the rich evidence document carries the same record instead of
//! `"disabled"` when attestation ran.
//!
//! Degraded mode: there is none. Attestation is `WhenSelected` —
//! without it the stage does not block `ensure_ready()` — but once
//! selected it is `Required` and the run is all-or-nothing: no
//! provider, a rejected verdict, or a verifier error all fail the
//! whole run closed. An APK that cannot prove itself to its server
//! is not shipped as "protected anyway".

use crate::{CoreError, Result};

/// Exact fail-closed error when attestation is selected but no
/// attestation provider is configured for the run.
///
/// The leading clause is pinned by `tests/profile_e2e.rs` (the gated
/// round-8 test asserts the refusal contains "attestation has no
/// production executor"); the rest names the true missing piece — the
/// provider — and the two ways out. A run that hits this produced no
/// APK and no report.
pub const NO_ATTESTATION_PROVIDER: &str = "attestation has no production executor: attestation is selected but no attestation provider is configured for this run; configure an attestation provider or disable attestation — no APK created";

/// What the attestation check verifies: the identity of the final
/// signed APK, as the server is asked about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationCheckRequest {
    /// Application id the runtime image was built for.
    pub application_id: String,
    /// Build id bound into the runtime image.
    pub build_id: String,
    /// SHA-256 of the final signed APK.
    pub output_sha256: String,
}

/// The provider's verdict on one build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationCheckVerdict {
    /// The server verified the build.
    Verified,
    /// The server rejected the build.
    Rejected,
}

impl AttestationCheckVerdict {
    /// Stable lowercase name for evidence and reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Rejected => "rejected",
        }
    }
}

/// The provider's answer for one build: who verified, where, with
/// what verdict and why. Carries no token and no secret — only the
/// facts the evidence needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationCheckOutcome {
    /// Provider name, e.g. `"play-integrity"` or `"sample-hmac"`.
    pub provider: String,
    /// Server endpoint label the check ran against, e.g.
    /// `"https://attestation.example.invalid/v1/verify"` — a label
    /// for the evidence, never a credential.
    pub server: String,
    /// The verdict.
    pub verdict: AttestationCheckVerdict,
    /// Provider reason code, e.g. `"sample_token_verified"`.
    pub reason_code: String,
    /// Whether the verified verdict included `MEETS_STRONG_INTEGRITY`
    /// (round 11 Fase D, tarea 2): what the device achieved, as the
    /// verifier reported it. The graph's STRONG gate reads this
    /// field — a verifier that cannot know the device level (the
    /// sample HMAC double) reports `false`, never a guessed `true`.
    /// Only meaningful alongside `verdict == Verified`.
    pub strong_integrity: bool,
    /// Unix time (ms) the provider verified at.
    pub verified_at_unix_ms: u64,
}

impl AttestationCheckOutcome {
    /// The one-line evidence detail: what was verified, against
    /// which server, with what result.
    #[must_use]
    pub fn detail(&self, request: &AttestationCheckRequest) -> String {
        format!(
            "provider={} server={} verdict={} reason_code={} strong_integrity={} verified_at_unix_ms={} application_id={} build_id={} output_sha256={}",
            self.provider,
            self.server,
            self.verdict.as_str(),
            self.reason_code,
            self.strong_integrity,
            self.verified_at_unix_ms,
            request.application_id,
            request.build_id,
            request.output_sha256,
        )
    }
}

/// The minimal attestation provider interface the executor evaluates.
///
/// One call: verify this build. The implementation owns the
/// challenge, the evidence collection and the server round-trip
/// (`shield-attestation`: `AttestationProvider::collect` +
/// `AttestationEvidenceVerifier::verify`, or the sample server for
/// CI); the executor only supplies the build identity and records
/// the outcome. A `Rejected` verdict is a legitimate outcome, not an
/// error — the orchestrator turns it into the fail-closed refusal.
/// Transport and provider errors are `Err` and fail the run the
/// same way.
pub trait AttestationVerifier: std::fmt::Debug + Send + Sync {
    /// Provider name for the evidence (must be non-empty).
    fn provider_name(&self) -> &str;

    /// Server endpoint label for the evidence (must be non-empty).
    fn server(&self) -> &str;

    /// Verify one build against the provider's server.
    ///
    /// # Errors
    ///
    /// Returns an error when the check cannot be evaluated
    /// (transport failure, malformed challenge, expired session).
    /// A server rejection is an `Ok` outcome with verdict
    /// [`AttestationCheckVerdict::Rejected`], not an error.
    fn verify_build(&self, request: &AttestationCheckRequest) -> Result<AttestationCheckOutcome>;
}

/// Verify an attestation outcome and return its evidence detail.
///
/// Fail-closed: an outcome with no provider or server name, or a
/// verdict other than `Verified`, is refused with the exact reason —
/// the run must never record a nameless or rejected verification as
/// if it had passed.
///
/// # Errors
///
/// Returns the exact rejection reason (provider, server, reason
/// code, final APK hash) when the verdict is not `Verified`, or a
/// missing-name refusal when the outcome names nothing.
pub fn verify_attestation_outcome(
    request: &AttestationCheckRequest,
    outcome: &AttestationCheckOutcome,
) -> Result<String> {
    if outcome.provider.trim().is_empty() {
        return Err(CoreError::InvalidRequest(
            "attestation verification returned no provider name; the outcome cannot be recorded — no APK created"
                .into(),
        ));
    }
    if outcome.server.trim().is_empty() {
        return Err(CoreError::InvalidRequest(
            "attestation verification returned no server name; the outcome cannot be recorded — no APK created"
                .into(),
        ));
    }
    if outcome.verdict != AttestationCheckVerdict::Verified {
        return Err(CoreError::InvalidRequest(format!(
            "attestation verification rejected the protected APK: provider '{}' server '{}' verdict '{}' reason '{}' output_sha256={} — no APK created",
            outcome.provider,
            outcome.server,
            outcome.verdict.as_str(),
            outcome.reason_code,
            request.output_sha256,
        )));
    }
    Ok(outcome.detail(request))
}

/// Verify an attestation outcome against the STRONG gate (round 11
/// Fase D, tarea 2): the phase-G check first, then — only when
/// `require_strong` is true — the level the device achieved.
///
/// The gate is the profile rule, not the verifier's: the verifier
/// reports what the device achieved (`strong_integrity`), and this
/// function refuses a `Verified` outcome that did not achieve
/// STRONG when the profile requires it. With `require_strong`
/// false it behaves exactly like [`verify_attestation_outcome`]
/// (the phase-G regression: attestation on in Standard keeps the
/// DEVICE + `PLAY_RECOGNIZED` bar, no STRONG requirement).
///
/// # Errors
///
/// Returns the exact rejection reason when the verdict is not
/// `Verified`, when the outcome names nothing, or — with the gate
/// on — when the device did not achieve `MEETS_STRONG_INTEGRITY`.
pub fn verify_strong_gate_outcome(
    request: &AttestationCheckRequest,
    outcome: &AttestationCheckOutcome,
    require_strong: bool,
) -> Result<String> {
    let detail = verify_attestation_outcome(request, outcome)?;
    if require_strong && !outcome.strong_integrity {
        return Err(CoreError::InvalidRequest(format!(
            "attestation verification did not achieve MEETS_STRONG_INTEGRITY: provider '{}' server '{}' reason '{}' output_sha256={} — the profile requires STRONG hardware attestation for the decryptor gate; no APK created",
            outcome.provider, outcome.server, outcome.reason_code, request.output_sha256,
        )));
    }
    Ok(detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct FakeVerifier {
        verdict: AttestationCheckVerdict,
    }

    #[allow(clippy::unnecessary_literal_bound)]
    impl AttestationVerifier for FakeVerifier {
        fn provider_name(&self) -> &str {
            "sample-hmac"
        }

        fn server(&self) -> &str {
            "https://attestation.example.invalid/v1/verify"
        }

        fn verify_build(
            &self,
            _request: &AttestationCheckRequest,
        ) -> Result<AttestationCheckOutcome> {
            Ok(AttestationCheckOutcome {
                provider: self.provider_name().to_owned(),
                server: self.server().to_owned(),
                verdict: self.verdict,
                reason_code: "sample_token_verified".to_owned(),
                strong_integrity: false,
                verified_at_unix_ms: 1_700_000_000_000,
            })
        }
    }

    fn request() -> AttestationCheckRequest {
        AttestationCheckRequest {
            application_id: "dev.nexora.runtime".to_owned(),
            build_id: "shield-0123456789abcdef".to_owned(),
            output_sha256: "aa".repeat(32),
        }
    }

    #[test]
    fn no_provider_reason_names_the_missing_provider_and_the_way_out() {
        assert!(
            NO_ATTESTATION_PROVIDER.contains("attestation has no production executor"),
            "the pinned profile_e2e substring must survive: {NO_ATTESTATION_PROVIDER}"
        );
        assert!(
            NO_ATTESTATION_PROVIDER.contains("no attestation provider is configured"),
            "the reason must name the missing provider: {NO_ATTESTATION_PROVIDER}"
        );
        assert!(
            NO_ATTESTATION_PROVIDER.contains("no APK created"),
            "the reason must state that nothing was produced: {NO_ATTESTATION_PROVIDER}"
        );
    }

    #[test]
    fn verified_outcome_records_what_where_and_how() -> Result<()> {
        let verifier = FakeVerifier {
            verdict: AttestationCheckVerdict::Verified,
        };
        let request = request();
        let outcome = verifier.verify_build(&request)?;
        let detail = verify_attestation_outcome(&request, &outcome)?;
        assert!(detail.contains("provider=sample-hmac"), "{detail}");
        assert!(
            detail.contains("server=https://attestation.example.invalid/v1/verify"),
            "{detail}"
        );
        assert!(detail.contains("verdict=verified"), "{detail}");
        assert!(
            detail.contains("reason_code=sample_token_verified"),
            "{detail}"
        );
        assert!(
            detail.contains("application_id=dev.nexora.runtime"),
            "{detail}"
        );
        assert!(
            detail.contains(&format!("output_sha256={}", request.output_sha256)),
            "{detail}"
        );
        Ok(())
    }

    #[test]
    fn rejected_outcome_fails_closed_with_the_exact_reason() -> Result<()> {
        let verifier = FakeVerifier {
            verdict: AttestationCheckVerdict::Rejected,
        };
        let request = request();
        let outcome = verifier.verify_build(&request)?;
        let result = verify_attestation_outcome(&request, &outcome);
        assert!(result.is_err(), "a rejected verdict must fail closed");
        if let Err(error) = result {
            let message = error.to_string();
            assert!(
                message.contains("attestation verification rejected the protected APK"),
                "unexpected error: {message}"
            );
            assert!(message.contains("provider 'sample-hmac'"), "{message}");
            assert!(
                message.contains("reason 'sample_token_verified'"),
                "{message}"
            );
            assert!(message.contains("no APK created"), "{message}");
        }
        Ok(())
    }

    #[test]
    fn nameless_outcome_cannot_be_recorded() {
        let request = request();
        let outcome = AttestationCheckOutcome {
            provider: String::new(),
            server: "https://attestation.example.invalid/v1/verify".to_owned(),
            verdict: AttestationCheckVerdict::Verified,
            reason_code: "sample_token_verified".to_owned(),
            strong_integrity: false,
            verified_at_unix_ms: 1_700_000_000_000,
        };
        let result = verify_attestation_outcome(&request, &outcome);
        assert!(result.is_err(), "a nameless outcome must fail closed");
        if let Err(error) = result {
            assert!(
                error.to_string().contains("no provider name"),
                "unexpected error: {error}"
            );
        }
    }

    fn outcome_with_level(
        verdict: AttestationCheckVerdict,
        strong_integrity: bool,
    ) -> AttestationCheckOutcome {
        AttestationCheckOutcome {
            provider: "play-integrity".to_owned(),
            server: "https://attestation.example.invalid/v1/verify".to_owned(),
            verdict,
            reason_code: "play_integrity_verified".to_owned(),
            strong_integrity,
            verified_at_unix_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn strong_gate_promotes_a_strong_verified_outcome() -> Result<()> {
        let request = request();
        let outcome = outcome_with_level(AttestationCheckVerdict::Verified, true);
        let detail = verify_strong_gate_outcome(&request, &outcome, true)?;
        assert!(detail.contains("strong_integrity=true"), "{detail}");
        assert!(detail.contains("verdict=verified"), "{detail}");
        Ok(())
    }

    #[test]
    fn strong_gate_refuses_a_verified_outcome_without_strong() {
        let request = request();
        let outcome = outcome_with_level(AttestationCheckVerdict::Verified, false);
        let result = verify_strong_gate_outcome(&request, &outcome, true);
        assert!(
            result.is_err(),
            "DEVICE without STRONG must fail the STRONG gate"
        );
        let message = result
            .as_ref()
            .err()
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(
            message.contains("MEETS_STRONG_INTEGRITY"),
            "unexpected error: {message}"
        );
        assert!(message.contains("no APK created"), "{message}");
    }

    #[test]
    fn strong_gate_off_keeps_the_phase_g_bar() -> Result<()> {
        let request = request();
        let outcome = outcome_with_level(AttestationCheckVerdict::Verified, false);
        let detail = verify_strong_gate_outcome(&request, &outcome, false)?;
        assert!(detail.contains("strong_integrity=false"), "{detail}");
        Ok(())
    }

    #[test]
    fn strong_gate_still_refuses_a_rejected_verdict() {
        let request = request();
        let outcome = outcome_with_level(AttestationCheckVerdict::Rejected, true);
        assert!(verify_strong_gate_outcome(&request, &outcome, true).is_err());
        assert!(verify_strong_gate_outcome(&request, &outcome, false).is_err());
    }
}
