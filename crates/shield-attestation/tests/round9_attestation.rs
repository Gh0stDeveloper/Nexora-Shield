//! Round 9 (G0 attestation) tests for the server-side stub verifier and
//! the provider interface.
//!
//! These tests exercise the decidable part of attestation without any
//! real provider or network: the sample HMAC token format documented in
//! `server.rs`, the fail-closed provider contract, and the "no provider"
//! case. A real provider (for example Play Integrity) is a decision
//! for Pedro and is not covered here.

use nexora_shield_attestation::{
    AttestationChallenge, AttestationError, AttestationProvider, AttestationRequest,
    AttestationVerdict, ChallengeDeriver, EvidenceAvailability, NoAttestationProvider,
    SampleHmacEvidenceAuthenticator, SampleRemotePolicyServer, DEFAULT_CHALLENGE_TTL_MS,
    SAMPLE_TOKEN_LEN,
};
use nexora_shield_rasp::RiskLevel;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NOW: u64 = 1_800_000_000_000;
const KEY: [u8; 32] = [0x42; 32];
const PROVIDER: &str = "sample-provider";

fn fresh_challenge(tag: u8) -> Result<AttestationChallenge, AttestationError> {
    let mut deriver = ChallengeDeriver::new([tag; 32], [tag.wrapping_add(1); 16]);
    deriver.issue(
        "dev.nexora.sample",
        "release-42",
        "feature:billing",
        NOW,
        DEFAULT_CHALLENGE_TTL_MS,
    )
}

fn client() -> Result<SampleHmacEvidenceAuthenticator, AttestationError> {
    SampleHmacEvidenceAuthenticator::new(PROVIDER, KEY)
}

fn fresh_server(
) -> Result<SampleRemotePolicyServer<SampleHmacEvidenceAuthenticator>, AttestationError> {
    Ok(SampleRemotePolicyServer::new(
        SampleHmacEvidenceAuthenticator::new(PROVIDER, KEY)?,
        4096,
    ))
}

fn build_request(challenge: AttestationChallenge) -> Result<AttestationRequest, AttestationError> {
    Ok(AttestationRequest {
        evidence: client()?.collect(&challenge)?,
        challenge,
        feature: "billing.purchase".to_owned(),
        local_risk: RiskLevel::Observed,
    })
}

#[test]
fn r9_valid_token_is_accepted_with_structured_evidence() -> TestResult {
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x11)?;
    server.register_challenge(challenge.clone(), NOW)?;

    let request = build_request(challenge)?;
    assert_eq!(request.evidence.token.len(), SAMPLE_TOKEN_LEN);

    let response = server.verify_request(&request, NOW + 1)?;
    assert_eq!(response.verification.verdict, AttestationVerdict::Verified);
    assert_eq!(response.verification.provider, PROVIDER);
    assert_eq!(response.verification.reason_code, "sample_token_verified");
    assert_eq!(
        response.verification.checks,
        vec![
            "challenge_validity",
            "evidence_binding",
            "provider_match",
            "token_mac",
        ]
    );
    assert_eq!(response.verification.verified_at_unix_ms, NOW + 1);
    assert_eq!(response.session_id, request.challenge.session_id);
    Ok(())
}

#[test]
fn r9_tampered_token_is_rejected() -> TestResult {
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x22)?;
    server.register_challenge(challenge.clone(), NOW)?;

    let mut request = build_request(challenge)?;
    request.evidence.token[0] ^= 0xff;

    assert!(matches!(
        server.verify_request(&request, NOW + 1),
        Err(AttestationError::EvidenceRejected(_))
    ));
    Ok(())
}

#[test]
fn r9_expired_token_is_rejected() -> TestResult {
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x33)?;
    server.register_challenge(challenge.clone(), NOW)?;

    let request = build_request(challenge)?;
    let expired_at = NOW + DEFAULT_CHALLENGE_TTL_MS + 1;
    assert_eq!(
        server.verify_request(&request, expired_at),
        Err(AttestationError::ChallengeExpired)
    );
    Ok(())
}

#[test]
fn r9_malformed_token_is_rejected() -> TestResult {
    // Empty token: no evidence at all.
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x44)?;
    server.register_challenge(challenge.clone(), NOW)?;
    let mut request = build_request(challenge)?;
    request.evidence.token.clear();
    assert_eq!(
        server.verify_request(&request, NOW + 1),
        Err(AttestationError::EvidenceUnavailable)
    );

    // Short garbage token: wrong length, no valid MAC.
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x55)?;
    server.register_challenge(challenge.clone(), NOW)?;
    let mut request = build_request(challenge)?;
    request.evidence.token = vec![0u8; 16];
    assert!(matches!(
        server.verify_request(&request, NOW + 1),
        Err(AttestationError::EvidenceRejected(_))
    ));

    // Right length, random bytes: still not a valid MAC.
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x66)?;
    server.register_challenge(challenge.clone(), NOW)?;
    let mut request = build_request(challenge)?;
    request.evidence.token = vec![0x77; SAMPLE_TOKEN_LEN];
    assert!(matches!(
        server.verify_request(&request, NOW + 1),
        Err(AttestationError::EvidenceRejected(_))
    ));
    Ok(())
}

#[test]
fn r9_absent_provider_fails_closed() -> TestResult {
    let provider = NoAttestationProvider;
    assert_eq!(provider.availability(), EvidenceAvailability::Unsupported);

    assert_eq!(
        provider.collect(&fresh_challenge(0x77)?),
        Err(AttestationError::ProviderUnavailable)
    );

    // The default outcome-reporting hook is a no-op and never changes a
    // verdict: with no provider there is no verdict to report, and
    // calling the hook on a real verification object must not alter it.
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x79)?;
    server.register_challenge(challenge.clone(), NOW)?;
    let request = build_request(challenge)?;
    let verification = server.verify_request(&request, NOW + 1)?.verification;
    provider.report_verification(&verification);
    assert_eq!(verification.verdict, AttestationVerdict::Verified);
    Ok(())
}

#[test]
fn r9_evidence_from_another_provider_is_rejected() -> TestResult {
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x88)?;
    server.register_challenge(challenge.clone(), NOW)?;

    let other = SampleHmacEvidenceAuthenticator::new("other-provider", [0x99; 32])?;
    let request = AttestationRequest {
        evidence: other.collect(&challenge)?,
        challenge,
        feature: "billing.purchase".to_owned(),
        local_risk: RiskLevel::Observed,
    };
    assert_eq!(
        server.verify_request(&request, NOW + 1),
        Err(AttestationError::InvalidProvider)
    );
    Ok(())
}
