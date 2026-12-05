//! Round 10, phase G tests: the Play Integrity verdict interface.
//!
//! These tests exercise the server-side Play Integrity seam with no
//! network and no Google credential: the decoded
//! `decodeIntegrityToken` payload is supplied as JSON (the shape
//! Pedro's server produces after calling Google), and the policy
//! evaluates it against the challenge. What is NOT covered here,
//! by design: the HTTP `decodeIntegrityToken` call itself and the
//! service-account credential (both live on Pedro's server,
//! outside this repo), and a real token from a real device with
//! Play (needs a Play-distributed app on a device with Play Store).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use nexora_shield_attestation::{
    play_integrity_nonce, AttestationChallenge, AttestationError, AttestationEvidence,
    AttestationEvidenceVerifier, AttestationVerdict, ChallengeDeriver,
    PlayIntegrityEvidenceVerifier, PlayIntegrityVerdict, PlayIntegrityVerdictPolicy,
    SampleRemotePolicyServer, DEFAULT_CHALLENGE_TTL_MS, PLAY_INTEGRITY_PROVIDER,
};
use nexora_shield_rasp::RiskLevel;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NOW: u64 = 1_800_000_000_000;

fn fresh_challenge() -> Result<AttestationChallenge, AttestationError> {
    let mut deriver = ChallengeDeriver::new([0x31; 32], [0x32; 16]);
    deriver.issue(
        "dev.nexora.runtime",
        "shield-0123456789abcdef",
        "production-attestation",
        NOW,
        DEFAULT_CHALLENGE_TTL_MS,
    )
}

fn verdict_json(challenge: &AttestationChallenge, timestamp_ms: u64) -> String {
    format!(
        r#"{{"tokenPayloadExternal":{{"requestDetails":{{"requestPackageName":"dev.nexora.runtime","timestampMillis":"{timestamp_ms}","nonce":"{}"}},"appIntegrity":{{"appRecognitionVerdict":"PLAY_RECOGNIZED","packageName":"dev.nexora.runtime","certificateSha256Digest":["AA:BB:CC"],"versionCode":"1"}},"deviceIntegrity":{{"deviceRecognitionVerdict":["MEETS_BASIC_INTEGRITY","MEETS_DEVICE_INTEGRITY"]}},"accountDetails":{{"appLicensingVerdict":"LICENSED"}}}}}}"#,
        play_integrity_nonce(challenge),
    )
}

fn evidence_for(challenge: &AttestationChallenge, token: Vec<u8>) -> AttestationEvidence {
    AttestationEvidence {
        provider: PLAY_INTEGRITY_PROVIDER.to_owned(),
        application_id: challenge.application_id.clone(),
        build_id: challenge.build_id.clone(),
        purpose: challenge.purpose.clone(),
        session_id: challenge.session_id,
        nonce: challenge.nonce,
        token,
    }
}

#[test]
fn g_decoded_play_integrity_verdict_verifies_end_to_end() -> TestResult {
    let challenge = fresh_challenge()?;
    let json = verdict_json(&challenge, NOW + 50_000);
    let verdict = PlayIntegrityVerdict::from_decoded_json(json.as_bytes())?;
    assert_eq!(verdict.app_recognition_verdict, "PLAY_RECOGNIZED");
    assert!(verdict
        .device_recognition_verdicts
        .contains(&"MEETS_DEVICE_INTEGRITY".to_owned()));
    assert_eq!(verdict.app_licensing_verdict.as_deref(), Some("LICENSED"));

    let verification =
        PlayIntegrityVerdictPolicy::default().evaluate(&verdict, &challenge, NOW + 60_000)?;
    assert_eq!(verification.verdict, AttestationVerdict::Verified);
    assert_eq!(verification.provider, PLAY_INTEGRITY_PROVIDER);
    assert_eq!(verification.reason_code, "play_integrity_verified");
    assert_eq!(
        verification.checks,
        vec![
            "challenge_validity",
            "request_binding",
            "app_integrity",
            "device_integrity",
            "account_details",
        ]
    );
    Ok(())
}

#[test]
fn g_server_flow_verifies_a_play_integrity_verdict() -> TestResult {
    let challenge = fresh_challenge()?;
    let mut server = SampleRemotePolicyServer::new(PlayIntegrityEvidenceVerifier::new(), 4096);
    server.register_challenge(challenge.clone(), NOW)?;

    let json = verdict_json(&challenge, NOW + 50_000);
    let request = nexora_shield_attestation::AttestationRequest {
        evidence: evidence_for(&challenge, json.into_bytes()),
        challenge: challenge.clone(),
        feature: "production-attestation".to_owned(),
        local_risk: RiskLevel::Clean,
    };
    let response = server.verify_request(&request, NOW + 60_000)?;
    assert_eq!(response.verification.verdict, AttestationVerdict::Verified);
    assert_eq!(response.verification.provider, PLAY_INTEGRITY_PROVIDER);
    assert_eq!(
        response.verification.checks,
        vec![
            "challenge_validity",
            "evidence_binding",
            "provider_match",
            "token_decoded",
            "request_binding",
            "app_integrity",
            "device_integrity",
            "account_details",
        ]
    );
    // The challenge is consumed exactly once: a second use is a replay.
    let replay = server.verify_request(&request, NOW + 61_000);
    assert!(matches!(replay, Err(AttestationError::ReplayDetected)));
    Ok(())
}

#[test]
fn g_verifier_rejects_a_verdict_for_another_challenge() -> TestResult {
    let challenge = fresh_challenge()?;
    let other = {
        let mut deriver = ChallengeDeriver::new([0x41; 32], [0x42; 16]);
        deriver.issue(
            "dev.nexora.runtime",
            "shield-0123456789abcdef",
            "production-attestation",
            NOW,
            DEFAULT_CHALLENGE_TTL_MS,
        )?
    };
    // The verdict carries the OTHER challenge's nonce.
    let json = verdict_json(&other, NOW + 50_000);
    let evidence = evidence_for(&challenge, json.into_bytes());
    let result = PlayIntegrityEvidenceVerifier::new().verify(&challenge, &evidence, NOW + 60_000);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("nonce"));
    Ok(())
}

#[test]
fn g_verifier_rejects_a_verdict_for_another_package() -> TestResult {
    let challenge = fresh_challenge()?;
    let json =
        verdict_json(&challenge, NOW + 50_000).replace("dev.nexora.runtime", "com.someone.else");
    let evidence = evidence_for(&challenge, json.into_bytes());
    let result = PlayIntegrityEvidenceVerifier::new().verify(&challenge, &evidence, NOW + 60_000);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("package"));
    Ok(())
}

#[test]
fn g_verifier_rejects_a_raw_jwt_without_decoding_it() -> TestResult {
    let challenge = fresh_challenge()?;
    let evidence = evidence_for(
        &challenge,
        b"eyJhbGciOiJSUzI1NiJ9.eyJ0b2tlblBheWxvYWRFeHRlcm5hbCI6e319.signature".to_vec(),
    );
    let result = PlayIntegrityEvidenceVerifier::new().verify(&challenge, &evidence, NOW + 60_000);
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("decodeIntegrityToken"));
    Ok(())
}

#[test]
fn g_verifier_rejects_an_expired_challenge() -> TestResult {
    let challenge = fresh_challenge()?;
    let json = verdict_json(&challenge, NOW + 50_000);
    let evidence = evidence_for(&challenge, json.into_bytes());
    let result = PlayIntegrityEvidenceVerifier::new().verify(
        &challenge,
        &evidence,
        NOW + DEFAULT_CHALLENGE_TTL_MS + 1,
    );
    assert!(matches!(result, Err(AttestationError::ChallengeExpired)));
    Ok(())
}
