//! Bounded access to the actual encrypted asset supplied by Android AssetManager.
use super::{guard, image, reject};
use crate::error::OPAQUE_RUNTIME_ERROR;
use crate::jni_onload::decode_obfuscated;
use crate::obfuscated_messages::{
    MSG_ANDROID_ASSET_CLOSE_FAILED, MSG_ANDROID_ASSET_OPEN_FAILED, MSG_ANDROID_ASSET_READ_FAILED,
    MSG_ASSET_BUFFER_ALLOCATION_FAILED, MSG_ASSET_BYTE_COPY_FAILED,
    MSG_ASSET_EXCEPTION_CLEAR_FAILED, MSG_ASSET_EXCEPTION_UNAVAILABLE,
    MSG_ASSET_READ_BUDGET_EXCEEDED, MSG_ASSET_RESULT_ALLOCATION_FAILED,
    MSG_ASSET_STREAM_ALLOCATION_FAILED, MSG_INVALID_ASSET_NAME, MSG_INVALID_ASSET_READ_RESULT,
    MSG_NULL_ASSET_ARGUMENT,
};
use crate::RuntimeError;
use jni::{
    objects::{JClass, JObject, JString, JValue},
    sys::{jint, jobject},
    JNIEnv,
};
use nexora_shield_crypto::ObfuscatedStr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::Zeroizing;

/// `dev/nexora/shield/ResourceInputStream`, seeded-keystream-obfuscated
/// (round 11 Fase C tarea 2, re-keyed Fase A H5 — the same mechanism as
/// the class name in `jni_onload`): the class is instantiated from the
/// `.so`, and the package name must not appear in the library. Decoded
/// only at the call site, below.
const RESOURCE_INPUT_STREAM_OBFUSCATED: ObfuscatedStr = ObfuscatedStr::new(
    &[
        0x0d, 0x57, 0x98, 0x77, 0x09, 0xa6, 0xa2, 0xb7, 0x3f, 0x37, 0x52, 0x2a, 0xd9, 0x2c, 0x6e,
        0xdc, 0x66, 0xaa, 0x0b, 0xa7, 0x5c, 0xff, 0xc7, 0xaf, 0x79, 0x77, 0xa3, 0xa0, 0x0f, 0xf4,
        0x39, 0x10, 0x9c, 0x7a, 0xdf, 0x32, 0xbb,
    ],
    0x5eed_0000_0000_0011,
);

#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_open_asset(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    manager: JObject<'_>,
    name: JString<'_>,
    mode: jint,
) -> jobject {
    let result = catch_unwind(AssertUnwindSafe(|| {
        open_asset(&mut env, &manager, &name, mode)
    }));
    if let Ok(Ok(object)) = result {
        return object;
    }
    reject(&mut env);
    std::ptr::null_mut()
}
fn open_asset(
    env: &mut JNIEnv<'_>,
    manager: &JObject<'_>,
    name: &JString<'_>,
    mode: jint,
) -> Result<jobject, RuntimeError> {
    guard::check(env)?;
    if manager.is_null() || name.is_null() {
        let _ = env.throw_new("java/lang/NullPointerException", OPAQUE_RUNTIME_ERROR);
        return Err(RuntimeError::obfuscated(MSG_NULL_ASSET_ARGUMENT));
    }
    let filename: String = env
        .get_string(name)
        .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_ASSET_NAME))?
        .into();
    let path = format!("assets/{filename}");
    let slot = image()?.resource_slot(&path)?;
    let stream = env
        .call_method(
            manager,
            "open",
            "(Ljava/lang/String;I)Ljava/io/InputStream;",
            &[JValue::Object(name), JValue::Int(mode)],
        )
        .and_then(jni::objects::JValueGen::l)
        .map_err(|_| RuntimeError::obfuscated(MSG_ANDROID_ASSET_OPEN_FAILED))?;
    let Some(slot) = slot else {
        return Ok(stream.into_raw());
    };
    let result = read_stream(env, &stream);
    // Always release the actual AssetInputStream, including a bounded-read failure.
    let pending = if env.exception_check().unwrap_or(true) {
        let exception = env
            .exception_occurred()
            .map_err(|_| RuntimeError::obfuscated(MSG_ASSET_EXCEPTION_UNAVAILABLE))?;
        env.exception_clear()
            .map_err(|_| RuntimeError::obfuscated(MSG_ASSET_EXCEPTION_CLEAR_FAILED))?;
        Some(exception)
    } else {
        None
    };
    let close = env.call_method(&stream, "close", "()V", &[]);
    if pending.is_some() {
        // The pending platform exception is dropped, never
        // rethrown: its type/message would name the cause. The
        // caller reports the one opaque error instead.
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_clear();
        }
    }
    let encoded = result?;
    close.map_err(|_| RuntimeError::obfuscated(MSG_ANDROID_ASSET_CLOSE_FAILED))?;
    // Grupo 4 (O4): a sealed asset opens through the content
    // derivation (certificate lineage from the installed
    // guard); a clear-but-bound asset keeps the legacy digest
    // check. A sealed asset with no installed guard fails
    // closed — it is never served as clear bytes.
    let plaintext = if image()?.resource_is_encrypted(slot)? {
        let hashes =
            guard::certificate_hashes().ok_or(RuntimeError::obfuscated(MSG_INVALID_ASSET_NAME))?;
        crate::open_encrypted_asset(image()?, &hashes, slot, &encoded)?
    } else {
        image()?.decrypt_resource(slot, &encoded)?
    };
    let array = env
        .byte_array_from_slice(plaintext.as_slice())
        .map_err(|_| RuntimeError::obfuscated(MSG_ASSET_RESULT_ALLOCATION_FAILED))?;
    let object = env
        .new_object(
            decode_obfuscated(RESOURCE_INPUT_STREAM_OBFUSCATED).as_str(),
            "([B)V",
            &[JValue::Object(&array)],
        )
        .map_err(|_| RuntimeError::obfuscated(MSG_ASSET_STREAM_ALLOCATION_FAILED))?;
    Ok(object.into_raw())
}
fn read_stream(
    env: &mut JNIEnv<'_>,
    stream: &JObject<'_>,
) -> Result<Zeroizing<Vec<u8>>, RuntimeError> {
    let buffer = env
        .new_byte_array(4096)
        .map_err(|_| RuntimeError::obfuscated(MSG_ASSET_BUFFER_ALLOCATION_FAILED))?;
    let mut encoded = Zeroizing::new(Vec::new());
    loop {
        let count = env
            .call_method(stream, "read", "([B)I", &[JValue::Object(&buffer)])
            .and_then(jni::objects::JValueGen::i)
            .map_err(|_| RuntimeError::obfuscated(MSG_ANDROID_ASSET_READ_FAILED))?;
        if count == -1 {
            break;
        }
        let count = usize::try_from(count)
            .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_ASSET_READ_RESULT))?;
        if count == 0 || count > 4096 || encoded.len() + count > 1024 * 1024 + 4096 {
            return Err(RuntimeError::obfuscated(MSG_ASSET_READ_BUDGET_EXCEEDED));
        }
        let chunk = env
            .convert_byte_array(&buffer)
            .map_err(|_| RuntimeError::obfuscated(MSG_ASSET_BYTE_COPY_FAILED))?;
        encoded.extend_from_slice(&chunk[..count]);
    }
    Ok(encoded)
}
