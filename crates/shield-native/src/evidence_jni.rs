//! JNI entry for reading back the registered STRONG-gate evidence
//! (round 11 Fase D, tarea 4).
//!
//! `NativeShield.nGetStrongGateEvidence() -> byte[]` returns a copy
//! of the 32-byte evidence binding the runtime holds (the leaf
//! SHA-256 registered by the local key attestation verifier, D3, or
//! the canonical-verdict hash registered by the cached-verdict
//! verifier, D4), or `null` when no evidence is registered. The
//! stub reads it to bind the first-boot re-seal to the evidence
//! value (the rewrap AAD): a re-sealed copy opens only under the
//! same evidence. The value is a hash, not a secret — the leaf
//! certificate (or the verdict) is visible to the app itself — so
//! returning it to the stub's trust domain (the same process) leaks
//! nothing the app could not already read.

use jni::{
    objects::{JByteArray, JClass},
    sys::jbyteArray,
    JNIEnv,
};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// JNI entry: `NativeShield.nGetStrongGateEvidence()[B`.
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_get_strong_gate_evidence(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jbyteArray {
    let result = catch_unwind(AssertUnwindSafe(|| {
        crate::content_decrypt::strong_gate_evidence()
    }));
    match result {
        Ok(Some(hash)) => env
            .byte_array_from_slice(&hash)
            .map(JByteArray::into_raw)
            .unwrap_or(std::ptr::null_mut()),
        Ok(None) => std::ptr::null_mut(),
        Err(_) => std::ptr::null_mut(),
    }
}
