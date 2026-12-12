//! JNI entry for the v2 packed-DEX open (round 10 phase A, piece A3).
//!
//! `NativeShield.nOpenPackedDex([[B[BLjava/lang/String;)[B` receives
//! the signing-certificate lineage hashes the stub read from the
//! app's own signature, the encrypted `.dat` bytes, and the unit
//! name — and returns the decrypted DEX bytes. The content key is
//! derived inside the `.so` and never crosses to Java: only the
//! decrypted DEX bytes cross, because the class loader needs them.
//! Every failure throws one generic `SecurityException`
//! (`"packed DEX failed to open"`), naming no internal cause.
use crate::content_decrypt::{
    self, MAX_LINEAGE_CERTIFICATES, MAX_PACKED_DEX_BYTES, PACKED_DEX_V2_HEADER_LEN,
    PACKED_DEX_V2_TAG_LEN,
};
use crate::obfuscated_messages::MSG_PACKED_DEX_FAILED_TO_OPEN;
use crate::RuntimeError;
use jni::{
    objects::{JByteArray, JClass, JObjectArray, JString},
    sys::jbyteArray,
    JNIEnv,
};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Throw the one generic decryption failure, unless an exception
/// is already pending (in which case the pending one stands).
fn fail(env: &mut JNIEnv<'_>) {
    if env.exception_check().unwrap_or(true) {
        return;
    }
    let failure = RuntimeError::obfuscated(MSG_PACKED_DEX_FAILED_TO_OPEN);
    let _ = env.throw_new("java/lang/SecurityException", &failure.0);
}

#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_open_packed(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    certificates: JObjectArray<'_>,
    packed: JByteArray<'_>,
    unit: JString<'_>,
) -> jbyteArray {
    let result = catch_unwind(AssertUnwindSafe(|| {
        open_packed(&mut env, &certificates, &packed, &unit)
    }));
    if let Ok(Ok(bytes)) = result {
        return bytes;
    }
    fail(&mut env);
    std::ptr::null_mut()
}

fn open_packed(
    env: &mut JNIEnv<'_>,
    certificates: &JObjectArray<'_>,
    packed: &JByteArray<'_>,
    unit: &JString<'_>,
) -> Result<jbyteArray, RuntimeError> {
    let unit_name: String = env
        .get_string(unit)
        .map_err(|_| RuntimeError::obfuscated(MSG_PACKED_DEX_FAILED_TO_OPEN))?
        .into();
    let packed_bytes = env
        .convert_byte_array(packed)
        .map_err(|_| RuntimeError::obfuscated(MSG_PACKED_DEX_FAILED_TO_OPEN))?;
    if packed_bytes.len() > MAX_PACKED_DEX_BYTES + PACKED_DEX_V2_HEADER_LEN + PACKED_DEX_V2_TAG_LEN
    {
        return Err(RuntimeError::obfuscated(MSG_PACKED_DEX_FAILED_TO_OPEN));
    }
    let count = env
        .get_array_length(certificates)
        .map_err(|_| RuntimeError::obfuscated(MSG_PACKED_DEX_FAILED_TO_OPEN))?;
    if count <= 0 || count > i32::try_from(MAX_LINEAGE_CERTIFICATES).unwrap_or(i32::MAX) {
        return Err(RuntimeError::obfuscated(MSG_PACKED_DEX_FAILED_TO_OPEN));
    }
    let mut lineage = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    for index in 0..count {
        let element = env
            .get_object_array_element(certificates, index)
            .map_err(|_| RuntimeError::obfuscated(MSG_PACKED_DEX_FAILED_TO_OPEN))?;
        let bytes = env
            .convert_byte_array(JByteArray::from(element))
            .map_err(|_| RuntimeError::obfuscated(MSG_PACKED_DEX_FAILED_TO_OPEN))?;
        let hash: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RuntimeError::obfuscated(MSG_PACKED_DEX_FAILED_TO_OPEN))?;
        lineage.push(hash);
    }
    // Reveal the sealed runtime-image entries with the same lineage
    // that opens the DEX (round 10 phase C): the image key derives
    // from the same content root, and the packed DEXes always load
    // before any protected string or VM program is used. A reveal
    // failure is an artifact-integrity failure and keeps its exact
    // reason, so it is thrown here instead of through the generic
    // DEX-open failure below — the pending exception makes `fail()`
    // stand down.
    if let Err(error) = super::reveal_image(&lineage) {
        let _ = env.throw_new("java/lang/SecurityException", &error.0);
        return Err(error);
    }
    // Grupo 3 (M3): the DEX plaintext must cross to Java
    // (the class loader consumes it), but the native copy
    // wipes the moment the Java array exists.
    let plain = zeroize::Zeroizing::new(content_decrypt::open_packed_dex_v2(
        super::image()?,
        &lineage,
        &packed_bytes,
        &unit_name,
    )?);
    let array = env
        .byte_array_from_slice(&plain)
        .map_err(|_| RuntimeError::obfuscated(MSG_PACKED_DEX_FAILED_TO_OPEN))?;
    Ok(array.into_raw())
}
