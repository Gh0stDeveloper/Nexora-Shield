//! Round 9 (G0 attestation) verification tests: the server-side stub
//! flow under adversarial inputs, written by analyst D against the
//! provider contract analyst B delivered (`NoAttestationProvider`,
//! `SAMPLE_TOKEN_DOMAIN` / `SAMPLE_TOKEN_LEN`, `checks` on the
//! verification).
//!
//! What analyst B's `round9_attestation.rs` already pins (not repeated
//! here): a valid token is accepted, a tampered token is rejected, an
//! expired token is rejected, malformed tokens are rejected, an absent
//! provider fails closed, and evidence from another provider is
//! rejected. This file pins the rest of the server flow: replay,
//! challenge consumption on rejection, unknown sessions, invalid
//! features, not-yet-valid challenges, evidence bound to a different
//! challenge, the provider-name check isolated from the key check, the
//! response echo, the token-format constants, and the no-op reporting
//! hook on the sample provider.
//!
//! No network, no real provider: every token is the deterministic
//! sample HMAC format documented in `server.rs`.

use nexora_shield_attestation::{
    AttestationChallenge, AttestationError, AttestationProvider, AttestationRequest,
    AttestationVerdict, ChallengeDeriver, SampleHmacEvidenceAuthenticator,
    SampleRemotePolicyServer, DEFAULT_CHALLENGE_TTL_MS, SAMPLE_TOKEN_DOMAIN, SAMPLE_TOKEN_LEN,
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

fn fresh_server(
) -> Result<SampleRemotePolicyServer<SampleHmacEvidenceAuthenticator>, AttestationError> {
    Ok(SampleRemotePolicyServer::new(
        SampleHmacEvidenceAuthenticator::new(PROVIDER, KEY)?,
        4096,
    ))
}

fn build_request(challenge: AttestationChallenge) -> Result<AttestationRequest, AttestationError> {
    let provider = SampleHmacEvidenceAuthenticator::new(PROVIDER, KEY)?;
    Ok(AttestationRequest {
        evidence: provider.collect(&challenge)?,
        challenge,
        feature: "billing.purchase".to_owned(),
        local_risk: RiskLevel::Observed,
    })
}

#[test]
fn r9_replay_is_rejected_by_the_server() -> TestResult {
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x11)?;
    server.register_challenge(challenge.clone(), NOW)?;

    let request = build_request(challenge)?;
    let first = server.verify_request(&request, NOW + 1)?;
    assert_eq!(first.verification.verdict, AttestationVerdict::Verified);

    // The same challenge, the same evidence, a second time: the
    // challenge was consumed by the first verification.
    assert_eq!(
        server.verify_request(&request, NOW + 2),
        Err(AttestationError::ReplayDetected)
    );
    Ok(())
}

#[test]
fn r9_rejected_attempt_consumes_the_challenge() -> TestResult {
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x22)?;
    server.register_challenge(challenge.clone(), NOW)?;

    // A tampered token is rejected…
    let mut tampered = build_request(challenge.clone())?;
    tampered.evidence.token[0] ^= 0xff;
    assert!(matches!(
        server.verify_request(&tampered, NOW + 1),
        Err(AttestationError::EvidenceRejected(_))
    ));

    // …and the rejection consumed the challenge: retrying with the
    // correct token for the same challenge must not verify, it must
    // fail as a replay. A rejected attempt never leaves a reusable
    // server challenge behind.
    let retry = build_request(challenge)?;
    assert_eq!(
        server.verify_request(&retry, NOW + 2),
        Err(AttestationError::ReplayDetected)
    );
    Ok(())
}

#[test]
fn r9_unknown_session_is_rejected() -> TestResult {
    let mut server = fresh_server()?;
    // No register_challenge call: the server has never seen this
    // challenge, so there is no session to consume.
    let challenge = fresh_challenge(0x33)?;
    let request = build_request(challenge)?;
    assert_eq!(
        server.verify_request(&request, NOW + 1),
        Err(AttestationError::UnknownSession)
    );
    Ok(())
}

#[test]
fn r9_invalid_feature_is_rejected() -> TestResult {
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x44)?;
    server.register_challenge(challenge.clone(), NOW)?;

    let mut empty = build_request(challenge.clone())?;
    empty.feature.clear();
    assert_eq!(
        server.verify_request(&empty, NOW + 1),
        Err(AttestationError::InvalidFeature)
    );

    let mut too_long = build_request(challenge)?;
    too_long.feature = "f".repeat(257);
    assert_eq!(
        server.verify_request(&too_long, NOW + 1),
        Err(AttestationError::InvalidFeature)
    );
    Ok(())
}

#[test]
fn r9_challenge_not_yet_valid_is_rejected() -> TestResult {
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x55)?;
    server.register_challenge(challenge.clone(), NOW)?;

    let request = build_request(challenge)?;
    // One millisecond before the challenge was issued.
    assert_eq!(
        server.verify_request(&request, NOW - 1),
        Err(AttestationError::ChallengeNotYetValid)
    );
    Ok(())
}

#[test]
fn r9_evidence_bound_to_another_challenge_is_rejected() -> TestResult {
    let mut server = fresh_server()?;
    let issued_for = fresh_challenge(0x66)?;
    let submitted_as = fresh_challenge(0x67)?;
    server.register_challenge(submitted_as.clone(), NOW)?;

    // Evidence minted for one challenge, submitted with another: the
    // binding check (application, build, purpose, session, nonce)
    // must fail before any token comparison happens.
    let provider = SampleHmacEvidenceAuthenticator::new(PROVIDER, KEY)?;
    let request = AttestationRequest {
        evidence: provider.collect(&issued_for)?,
        challenge: submitted_as,
        feature: "billing.purchase".to_owned(),
        local_risk: RiskLevel::Observed,
    };
    assert_eq!(
        server.verify_request(&request, NOW + 1),
        Err(AttestationError::EvidenceBindingMismatch)
    );
    Ok(())
}

#[test]
fn r9_same_key_other_provider_name_is_rejected() -> TestResult {
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x77)?;
    server.register_challenge(challenge.clone(), NOW)?;

    // Same shared key as the server's verifier, different provider
    // name: the token MAC itself is valid, so only the provider-name
    // check can reject this. It must reject with InvalidProvider,
    // not with a MAC error.
    let other = SampleHmacEvidenceAuthenticator::new("other-provider", KEY)?;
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

#[test]
fn r9_server_response_echoes_the_request() -> TestResult {
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x88)?;
    server.register_challenge(challenge.clone(), NOW)?;

    let request = build_request(challenge)?;
    let response = server.verify_request(&request, NOW + 1)?;
    assert_eq!(response.session_id, request.challenge.session_id);
    assert_eq!(response.application_id, request.challenge.application_id);
    assert_eq!(response.build_id, request.challenge.build_id);
    assert_eq!(response.feature, request.feature);
    assert_eq!(response.local_risk, request.local_risk);
    assert_eq!(response.verification.provider, request.evidence.provider);
    Ok(())
}

#[test]
fn r9_sample_token_format_constants() {
    assert_eq!(SAMPLE_TOKEN_LEN, 32);
    assert_eq!(
        SAMPLE_TOKEN_DOMAIN,
        b"nexora-shield/sample-attestation-token/v1"
    );
}

#[test]
fn r9_report_verification_hook_is_a_noop_on_the_sample_provider() -> TestResult {
    let mut server = fresh_server()?;
    let challenge = fresh_challenge(0x99)?;
    server.register_challenge(challenge.clone(), NOW)?;

    let request = build_request(challenge)?;
    let verification = server.verify_request(&request, NOW + 1)?.verification;

    // The default reporting hook must not alter the verification it
    // reports: same verdict, same checks, same timestamp afterwards.
    let provider = SampleHmacEvidenceAuthenticator::new(PROVIDER, KEY)?;
    provider.report_verification(&verification);
    assert_eq!(verification.verdict, AttestationVerdict::Verified);
    assert_eq!(
        verification.checks,
        vec![
            "challenge_validity",
            "evidence_binding",
            "provider_match",
            "token_mac",
        ]
    );
    assert_eq!(verification.verified_at_unix_ms, NOW + 1);
    Ok(())
}
