//! Round 11 Fase D, tarea 5 (tests, PLAN §6.6.6): the
//! cached-verdict verify-and-register bridge at the native seam
//! (`verify_cached_verdict_with`, the host-testable bridge the
//! JNI entry `nVerifyCachedVerdict` calls).
//!
//! Scenario 6 of the plan's test list — "veredicto cacheado
//! caducado ⇒ se aplica la política elegida" — was covered at
//! the verifier level (an expired verdict is rejected) and at
//! the stub level (the Smali fall-through is pinned), but the
//! native seam was untested: an expired verdict must register
//! nothing, so the D2 gate stays armed. This test pins that
//! seam: a valid fixture registers the binding
//! (SHA-256 of the canonical verdict) as D2 evidence, an
//! expired verdict registers nothing, and a wrong server-key
//! pin registers nothing.
//!
//! The test runs in its own binary (its own process) on
//! purpose: the evidence slot is process-global, and the D2/D3
//! evidence phases already live in `content_decrypt.rs` for
//! the same reason.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_attestation::{AttestationError, CACHED_VERDICT_DEFAULT_TTL_SECONDS};
use nexora_shield_crypto::sha256;
use nexora_shield_native::{
    clear_strong_gate_evidence, strong_gate_evidence_registered, verify_cached_verdict_with,
};

/// `NOW` sits inside the fixture window (issued `1_799_999_940`,
/// expires `1_800_003_600`); the fixture key and verdict were
/// minted once with OpenSSL, see
/// `crates/shield-attestation/tests/fixtures/cached_verdict/README.md`.
const NOW: i64 = 1_800_000_000;
const CHALLENGE: [u8; 32] = [0x42; 32];
const EXPIRES_AT: i64 = 1_800_003_600;

fn spki() -> &'static [u8] {
    include_bytes!("../../shield-attestation/tests/fixtures/cached_verdict/server-spki.der")
}

fn canonical() -> &'static [u8] {
    include_bytes!("../../shield-attestation/tests/fixtures/cached_verdict/verdict.bin")
}

fn signature() -> &'static [u8] {
    include_bytes!("../../shield-attestation/tests/fixtures/cached_verdict/signature.bin")
}

fn pin() -> [u8; 32] {
    sha256(spki())
}

fn verify(pin: [u8; 32], now: i64) -> Result<[u8; 32], AttestationError> {
    verify_cached_verdict_with(
        pin,
        spki(),
        canonical(),
        signature(),
        &CHALLENGE,
        now,
        CACHED_VERDICT_DEFAULT_TTL_SECONDS,
    )
}

#[test]
fn cached_verdict_registers_evidence_only_when_valid() {
    // A valid verdict registers its binding as D2 evidence.
    clear_strong_gate_evidence();
    let binding = verify(pin(), NOW).expect("a valid fixture verdict must verify");
    assert_eq!(
        binding,
        sha256(canonical()),
        "the binding is SHA-256 of the canonical verdict"
    );
    assert!(
        strong_gate_evidence_registered(),
        "a valid verdict must register gate evidence"
    );

    // An expired verdict registers nothing: the gate stays armed
    // and the chosen policy (fail closed, or fall back to local
    // attestation) applies instead.
    clear_strong_gate_evidence();
    let error = verify(pin(), EXPIRES_AT + 1).expect_err("an expired verdict must not verify");
    assert_eq!(error, AttestationError::ChallengeExpired);
    assert!(
        !strong_gate_evidence_registered(),
        "an expired verdict must not register gate evidence"
    );

    // A verdict from a server key the image does not pin
    // registers nothing either.
    clear_strong_gate_evidence();
    let error =
        verify([0x77; 32], NOW).expect_err("a verdict under an unpinned key must not verify");
    assert_eq!(error, AttestationError::SignatureKeyMismatch);
    assert!(
        !strong_gate_evidence_registered(),
        "an unpinned-key verdict must not register gate evidence"
    );

    clear_strong_gate_evidence();
}
