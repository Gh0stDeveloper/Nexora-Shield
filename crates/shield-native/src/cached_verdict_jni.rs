//! JNI entry for verifying a cached signed server verdict
//! (round 11 Fase D, tarea 4).
//!
//! `NativeShield.nVerifyCachedVerdict(byte[] spkiDer, byte[]
//! canonical, byte[] signature, byte[] expectedChallenge, long
//! nowUnixMs) -> int` verifies the cached verdict against the
//! server public key pinned in the image constants (4104–4107),
//! the device/app binding (the expected challenge the stub
//! computed), the validity window and the TTL cap (constant 4108,
//! default 24 h). On success it registers the verdict's evidence
//! binding in the D2 slot and returns 0; on failure it throws
//! the opaque `SecurityException` (`crate::OPAQUE_RUNTIME_ERROR`)
//! and returns -1. The caller must catch: a failed cached verdict
//! is "no cached verdict", never a boot failure — the loader falls
//! back to local key attestation or denies.

use crate::cached_verdict::verify_cached_verdict_with;
use crate::error::OPAQUE_RUNTIME_ERROR;
use jni::{
    objects::{JByteArray, JClass},
    sys::{jint, jlong},
    JNIEnv,
};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// JNI entry: `NativeShield.nVerifyCachedVerdict([B[B[B[BJ)I`.
/// Round 11 Fase D, tarea 5: this entry is only the byte
/// conversion + config layer; verification and evidence
/// registration live in [`verify_cached_verdict_with`] so the
/// gate behaviour is host-testable without a JVM.
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_verify_cached_verdict(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    spki_der: JByteArray<'_>,
    canonical: JByteArray<'_>,
    signature: JByteArray<'_>,
    expected_challenge: JByteArray<'_>,
    now_unix_ms: jlong,
) -> jint {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let spki = env.convert_byte_array(spki_der).ok()?;
        let canonical = env.convert_byte_array(canonical).ok()?;
        let signature = env.convert_byte_array(signature).ok()?;
        let challenge = env.convert_byte_array(expected_challenge).ok()?;
        let challenge: [u8; 32] = challenge.try_into().ok()?;
        // The pin (slots 4104–4107) and the TTL cap (slot 4108)
        // come from the sealed image, which the native side can
        // read before the reveal; a missing pin fails closed.
        let (pin, max_ttl) = crate::runtime_jni::cached_verdict_config()?;
        let now_seconds = now_unix_ms.div_euclid(1_000);
        verify_cached_verdict_with(
            pin,
            &spki,
            &canonical,
            &signature,
            &challenge,
            now_seconds,
            max_ttl,
        )
        .ok()?;
        Some(())
    }));
    if let Ok(Some(())) = result {
        0
    } else {
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_clear();
        }
        let _ = env.throw_new("java/lang/SecurityException", OPAQUE_RUNTIME_ERROR);
        -1
    }
}
