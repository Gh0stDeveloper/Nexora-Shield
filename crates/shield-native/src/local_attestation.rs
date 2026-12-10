//! Local key attestation: verify-and-register (round 11 Fase D, tarea 3).
//!
//! The runtime side of option (b): the stub hands the native
//! verifier the attestation certificate chain the Keystore issued
//! for this install and the session challenge it was generated
//! with. The chain is verified against the Google roots pinned by
//! [`LocalKeyAttestationVerifier::google_roots`]; on success the
//! leaf binding is registered in the D2 gate slot
//! ([`set_strong_gate_evidence`]), which is what lets a
//! gate-sealed `.dat` open. On any failure nothing is registered
//! — a gated image stays closed — and the caller gets a
//! fail-closed error with no detail.
//!
//! The verifier itself (chain parsing, signature checks, pin,
//! challenge, key properties) lives in `nexora-shield-attestation`
//! and is host-testable; this module is only the thin bridge
//! between that verifier and the process-global evidence slot.

use crate::content_decrypt::set_strong_gate_evidence;
use nexora_shield_attestation::{AttestationError, LocalKeyAttestationVerifier};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum attestation chain size the JNI entry accepts (the
/// verifier itself caps at 64 KiB; the boundary check fails closed
/// before any parsing).
pub const MAX_LOCAL_KEY_CHAIN_BYTES: usize = 65_536;
/// Maximum session challenge size. The stub always passes a
/// 32-byte SHA-256; anything empty or absurd is a caller error.
pub const MAX_LOCAL_KEY_CHALLENGE_BYTES: usize = 256;

/// Verify a chain with an explicit verifier and, on success,
/// register the leaf binding as D2 gate evidence. Returns the
/// binding. `now_unix` is the caller's clock (Unix seconds); the
/// validity window is checked against it.
///
/// # Errors
/// Any verification failure; nothing is registered on failure.
pub fn verify_local_key_attestation_with(
    verifier: &LocalKeyAttestationVerifier,
    chain_der: &[u8],
    challenge: &[u8],
    now_unix: u64,
) -> Result<[u8; 32], AttestationError> {
    if chain_der.is_empty()
        || chain_der.len() > MAX_LOCAL_KEY_CHAIN_BYTES
        || challenge.is_empty()
        || challenge.len() > MAX_LOCAL_KEY_CHALLENGE_BYTES
    {
        return Err(AttestationError::EvidenceRejected(
            "local key attestation: invalid input".to_string(),
        ));
    }
    let evidence = verifier.verify(chain_der, challenge, now_unix)?;
    set_strong_gate_evidence(evidence.leaf_sha256);
    Ok(evidence.leaf_sha256)
}

/// Verify a chain against the production Google pins with the
/// current time, and register the evidence on success. This is
/// what the JNI entry calls; tests use
/// [`verify_local_key_attestation_with`] with test pins.
///
/// # Errors
/// Any verification failure; nothing is registered on failure.
pub fn verify_local_key_attestation(
    chain_der: &[u8],
    challenge: &[u8],
) -> Result<[u8; 32], AttestationError> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    verify_local_key_attestation_with(
        &LocalKeyAttestationVerifier::google_roots(),
        chain_der,
        challenge,
        now_unix,
    )
}
