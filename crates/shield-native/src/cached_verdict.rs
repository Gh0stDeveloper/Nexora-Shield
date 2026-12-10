//! Cached-verdict verification at the native seam (round 11
//! Fase D, tarea 4/5).
//!
//! This module is feature-free on purpose, mirroring
//! `local_attestation.rs`: the host-testable bridge lives here
//! and the Android-only JNI entry (`cached_verdict_jni.rs`,
//! `android-runtime` feature) is only the byte conversion +
//! config layer over it.

use crate::content_decrypt::set_strong_gate_evidence;
use nexora_shield_attestation::{AttestationError, CachedVerdictVerifier};

/// Verify a cached verdict with an explicit server key pin and,
/// on success, register its binding as D2 gate evidence (round
/// 11 Fase D, tarea 5 — tests, PLAN §6.6.6: an expired verdict
/// must apply the chosen policy, i.e. register nothing and leave
/// the gate armed). This is the host-testable bridge the JNI
/// entry calls, mirroring
/// [`crate::local_attestation::verify_local_key_attestation_with`]:
/// the verifier itself lives in `nexora-shield-attestation` and
/// is unit-tested there; this function is only the thin bridge
/// between that verifier and the process-global evidence slot.
/// Returns the binding (SHA-256 of the canonical verdict).
///
/// # Errors
///
/// Any verification failure; nothing is registered on failure.
pub fn verify_cached_verdict_with(
    pin: [u8; 32],
    spki_der: &[u8],
    canonical: &[u8],
    signature: &[u8],
    expected_challenge: &[u8; 32],
    now_unix_seconds: i64,
    max_ttl_seconds: i64,
) -> Result<[u8; 32], AttestationError> {
    let binding = CachedVerdictVerifier::with_pin(pin).verify(
        spki_der,
        canonical,
        signature,
        expected_challenge,
        now_unix_seconds,
        max_ttl_seconds,
    )?;
    set_strong_gate_evidence(binding);
    Ok(binding)
}
