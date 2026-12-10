use crate::error::{AttestationError, Result};
use crate::session::{AttestationChallenge, ChallengeNonce, SessionId};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceAvailability {
    Available,
    TemporarilyUnavailable,
    Unsupported,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationEvidence {
    pub provider: String,
    pub application_id: String,
    pub build_id: String,
    pub purpose: String,
    pub session_id: SessionId,
    pub nonce: ChallengeNonce,
    pub token: Vec<u8>,
}

impl AttestationEvidence {
    pub fn validate_binding(&self, challenge: &AttestationChallenge) -> Result<()> {
        if self.provider.trim().is_empty()
            || self.provider.len() > 128
            || self.provider.chars().any(char::is_control)
        {
            return Err(AttestationError::InvalidProvider);
        }
        if self.token.is_empty() {
            return Err(AttestationError::EvidenceUnavailable);
        }

        if self.application_id != challenge.application_id
            || self.build_id != challenge.build_id
            || self.purpose != challenge.purpose
            || self.session_id != challenge.session_id
            || self.nonce != challenge.nonce
        {
            return Err(AttestationError::EvidenceBindingMismatch);
        }
        Ok(())
    }
}

impl Drop for AttestationEvidence {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

impl fmt::Debug for AttestationEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AttestationEvidence")
            .field("provider", &self.provider)
            .field("application_id", &self.application_id)
            .field("build_id", &self.build_id)
            .field("purpose", &self.purpose)
            .field("session_id", &self.session_id)
            .field("nonce", &self.nonce)
            .field("token", &"[REDACTED]")
            .field("token_bytes", &self.token.len())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationVerdict {
    Verified,
    Rejected,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationVerification {
    pub provider: String,
    pub verdict: AttestationVerdict,
    pub reason_code: String,
    /// Whether the verified verdict included `MEETS_STRONG_INTEGRITY`
    /// (round 11 Fase D, tarea 2): what the device achieved, reported
    /// independently of whether the policy required it. The graph's
    /// STRONG gate reads this field — a verifier that cannot know the
    /// device level (the sample HMAC double) reports `false`, never
    /// a guessed `true`. A `Rejected` verdict never reaches a caller
    /// as a verification, so this field is only meaningful alongside
    /// `verdict == Verified`.
    pub strong_integrity: bool,
    /// The checks this verifier actually ran, in order, for this verdict.
    ///
    /// The sample HMAC verifier reports
    /// `["challenge_validity", "evidence_binding", "provider_match",
    /// "token_mac"]`. A rejection is reported as an `AttestationError`,
    /// not as a `Rejected` verdict with a partial check list: a caller
    /// must never read a half-filled check list as "mostly verified".
    /// The `Rejected` variant is reserved for verifiers that return a
    /// verdict object instead of an error (for example a future
    /// Play Integrity JSON verifier that decodes the provider's own
    /// verdict fields).
    pub checks: Vec<String>,
    pub verified_at_unix_ms: u64,
}

/// The client-side attestation provider interface.
///
/// A provider asks the platform (or, in tests, a sample signer) for a
/// verdict about this device/build and returns it as opaque evidence
/// bound to one server challenge. It never decides whether a feature is
/// allowed: that decision lives on the server
/// (`AttestationEvidenceVerifier`) and in the feature policy. The
/// interface is deliberately narrow so a real platform provider — for
/// example Google Play Integrity — can implement it later without any
/// change to this trait:
///
/// * `availability()` is a pure, side-effect-free probe. It answers
///   whether this device/build can produce evidence at all.
/// * `collect()` performs the one provider call: it takes the server
///   challenge and returns evidence bound to it, or a fail-closed
///   error. It never returns an "empty but ok" evidence value.
/// * `report_verification()` is an optional, best-effort hook for
///   providers that can report the server's verdict back to the
///   platform (telemetry / error reporting). It has a no-op default,
///   never affects the verdict, and its failure is ignored by design:
///   reporting must never turn a verified verdict into a rejection
///   or a rejection into an acceptance.
///
/// Fail-closed contract: every failure mode of this trait is an
/// `Err(AttestationError)`. There is no `Ok` value that means
/// "attestation was skipped". When no provider exists at all, use
/// `NoAttestationProvider`, which always fails with
/// `AttestationError::ProviderUnavailable`.
pub trait AttestationProvider {
    fn availability(&self) -> EvidenceAvailability;

    fn collect(&self, challenge: &AttestationChallenge) -> Result<AttestationEvidence>;

    /// Report the server's verification outcome back to the provider.
    ///
    /// Best-effort only: the default implementation does nothing, and
    /// implementors must not let a reporting failure change the
    /// verdict. See the trait documentation.
    fn report_verification(&self, _verification: &AttestationVerification) {}
}

/// A provider that is always absent: no attestation service is
/// configured or installed on this device/build.
///
/// It exists so "no provider" is a value the caller must handle,
/// never a silent `Ok`. `availability()` reports `Unsupported` and
/// `collect()` fails closed with
/// `AttestationError::ProviderUnavailable`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NoAttestationProvider;

impl AttestationProvider for NoAttestationProvider {
    fn availability(&self) -> EvidenceAvailability {
        EvidenceAvailability::Unsupported
    }

    fn collect(&self, _challenge: &AttestationChallenge) -> Result<AttestationEvidence> {
        Err(AttestationError::ProviderUnavailable)
    }
}

pub trait AttestationEvidenceVerifier {
    fn verify(
        &self,
        challenge: &AttestationChallenge,
        evidence: &AttestationEvidence,
        now_unix_ms: u64,
    ) -> Result<AttestationVerification>;
}
