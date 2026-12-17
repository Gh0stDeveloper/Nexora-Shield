//! JNI entry for local key attestation verification (round 11 Fase D, tarea 3).
//!
//! `NativeShield.nVerifyLocalKeyAttestation(chainDer, challenge) -> int`
//! receives the concatenated DER attestation chain the stub read
//! from the Android Keystore and the session challenge it was
//! generated with, verifies the chain against the Google roots
//! pinned in `nexora-shield-attestation`, and registers the leaf
//! binding as D2 gate evidence on success. Returns `0` on success,
//! `-1` with a pending `SecurityException` on failure. The stub
//! treats any failure as "local attestation unavailable", never
//! as a boot failure — the profile decides whether that blocks
//! the run (a gate-sealed image refuses to open without evidence).

use jni::{
    objects::{JByteArray, JClass},
    sys::jint,
    JNIEnv,
};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn reject(env: &mut JNIEnv<'_>) {
    // The one opaque runtime error; any pending platform
    // exception is cleared so its message cannot name a cause.
    if env.exception_check().unwrap_or(true) {
        let _ = env.exception_clear();
    }
    let _ = env.throw_new(
        "java/lang/SecurityException",
        crate::error::OPAQUE_RUNTIME_ERROR,
    );
}

/// JNI entry: `NativeShield.nVerifyLocalKeyAttestation([B[B)I`.
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_verify_local_key_attestation(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    chain: JByteArray<'_>,
    challenge: JByteArray<'_>,
) -> jint {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let chain_bytes = env.convert_byte_array(chain).map_err(|_| ())?;
        let challenge_bytes = env.convert_byte_array(challenge).map_err(|_| ())?;
        crate::local_attestation::verify_local_key_attestation(&chain_bytes, &challenge_bytes)
            .map_err(|_| ())?;
        Ok::<(), ()>(())
    }));
    if let Ok(Ok(())) = result {
        0
    } else {
        reject(&mut env);
        -1
    }
}
