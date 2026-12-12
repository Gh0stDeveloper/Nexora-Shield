//! Nexora Shield Phase I attestation and remote-policy engine.
//!
//! Phase I is optional for fully offline applications. When enabled, remote
//! evidence augments local RASP and integrity decisions; it never replaces
//! local controls or silently converts an offline-capable application into an
//! always-online one.

#![forbid(unsafe_code)]
#![allow(
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::similar_names,
    clippy::struct_excessive_bools,
    clippy::too_many_lines
)]

mod attestation;
mod cached_verdict;
mod client;
mod der;
mod ec;
mod error;
mod local_key;
mod play_integrity;
mod policy;
mod privacy;
mod rsa;
mod server;
mod session;
mod threat_report;
mod x509;

pub use attestation::{
    AttestationEvidence, AttestationEvidenceVerifier, AttestationProvider, AttestationVerdict,
    AttestationVerification, EvidenceAvailability, NoAttestationProvider,
};
pub use cached_verdict::{
    build_canonical_verdict, parse_cached_verdict, CachedVerdict, CachedVerdictVerifier,
    CACHED_VERDICT_DEFAULT_TTL_SECONDS, CACHED_VERDICT_DOMAIN, CACHED_VERDICT_LEN,
};
pub use client::{
    cached_verdict_fresh, evaluate_a1, A1ClientConfig, A1DecisionKind, A1Evidence,
    AttestationTransport, ClientAttestationState, ClientValidationMode, NoServerTransport,
    ServerVerdict, TransportError, NO_SERVER_REASON,
};
pub use error::{AttestationError, Result};
pub use local_key::{
    LocalKeyAttestationVerifier, LocalKeyEvidence, SecurityLevel, GOOGLE_ROOT_P384_SHA256,
    GOOGLE_ROOT_PINS, GOOGLE_ROOT_RSA_SHA256,
};
pub use play_integrity::{
    play_integrity_nonce, PlayIntegrityEvidenceVerifier, PlayIntegrityVerdict,
    PlayIntegrityVerdictPolicy, PLAY_INTEGRITY_DEFAULT_CHALLENGE_TTL_MS,
    PLAY_INTEGRITY_MAX_CHALLENGE_TTL_MS, PLAY_INTEGRITY_PROVIDER,
    SERVICE_ACCOUNT_KEY_ROTATION_DAYS,
};
pub use policy::{
    BuildRevocation, FeatureAccessDecision, FeatureDecisionReason, FeatureEvaluation,
    FeatureEvaluationContext, FeaturePolicy, OfflineAction, OfflinePolicy, PolicyAuthenticator,
    PolicySignatureAlgorithm, PolicySignatureVerifier, PolicySigner, RemotePolicyPayload,
    SampleHmacPolicyAuthenticator, SignedPolicyEnvelope, VerifiedRemotePolicy,
    MAX_OFFLINE_STALENESS_MS, REMOTE_POLICY_SCHEMA,
};
pub use privacy::{PrivacyAudit, PrivacyAuditReport, PrivacyDataCategory};
pub use server::{
    AttestationRequest, SampleHmacEvidenceAuthenticator, SampleRemotePolicyServer,
    ServerAttestationResponse, SAMPLE_TOKEN_DOMAIN, SAMPLE_TOKEN_LEN,
};
pub use session::{
    AttestationChallenge, ChallengeDeriver, ChallengeNonce, ReplayGuard, SessionId,
    DEFAULT_CHALLENGE_TTL_MS, MAX_CHALLENGE_TTL_MS,
};
pub use threat_report::{
    anonymous_device_fingerprint, report_before_close, threat_kind_for_signal,
    NoServerThreatTransport, ThreatEvent, ThreatEventQueue, ThreatFlushOutcome, ThreatKind,
    ThreatPushOutcome, ThreatReportTransport, NO_THREAT_SERVER_REASON, REPORT_BEFORE_CLOSE_TIMEOUT,
    THREAT_COALESCE_WINDOW_MS, THREAT_QUEUE_CAP,
};
