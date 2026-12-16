//! JNI owns Android references; all cryptography and VM execution stay in safe Rust.
use crate::content_decrypt;
use crate::jni_onload::Registration;
use crate::native_load;
use crate::obfuscated_messages::{
    MSG_INVALID_CONSTANT_SLOT, MSG_INVALID_RUNTIME_SLOT, MSG_INVALID_VM_ARGUMENTS,
    MSG_REVEALED_RUNTIME_IMAGE_FAILED_TO_SERIALIZE, MSG_REWRAPPED_RUNTIME_IMAGE_IS_MALFORMED,
    MSG_REWRAPPED_RUNTIME_IMAGE_IS_UNREADABLE, MSG_RUNTIME_IMAGE_HAS_NOT_BEEN_REVEALED,
    MSG_RUNTIME_IMAGE_IS_ALREADY_INSTALLED, MSG_RUNTIME_IMAGE_IS_NOT_CONFIGURED,
    MSG_TOO_MANY_VM_ARGUMENTS, MSG_VM_EXECUTION_BOUNDARY_REJECTED,
};
use crate::obfuscated_messages::{MSG_NATIVE_LIBRARY_PRELOAD_FAILED, MSG_RUNTIME_REJECTED};
use crate::{RuntimeError, RuntimeImage};
#[path = "runtime_assets_jni.rs"]
mod assets;
#[path = "content_jni.rs"]
mod content;
#[path = "runtime_guard_jni.rs"]
mod guard;
use jni::{
    objects::{JByteArray, JClass, JIntArray, JObject, JObjectArray, JString, JValue},
    sys::{jbyteArray, jint, jobject, jstring},
    JNIEnv,
};
use std::{
    ffi::c_void,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::OnceLock,
};

/// The Android entries of the `RegisterNatives` table (round 11
/// Fase C tarea 2): the six natives defined here, one each from
/// the `assets`, `content` and `guard` submodules, the Play
/// Integrity installer, and the local key attestation verifier
/// (Fase D tarea 3). The order matches the `symbols` contract
/// (bridge first, then this list in order); the table test in
/// `jni_onload` fails if a (name, signature) pair drifts.
#[must_use]
#[allow(clippy::too_many_lines)] // one registration table, kept in symbols.rs order
pub(crate) fn android_registrations() -> Vec<Registration> {
    vec![
        Registration {
            name: "nBind",
            signature: "(Ljava/lang/String;)V",
            func: nx_bind as *mut c_void,
        },
        Registration {
            name: "nOpenAsset",
            signature:
                "(Landroid/content/res/AssetManager;Ljava/lang/String;I)Ljava/io/InputStream;",
            func: assets::nx_open_asset as *mut c_void,
        },
        Registration {
            name: "nStart",
            signature: "(Landroid/content/Context;)I",
            func: guard::nx_start as *mut c_void,
        },
        Registration {
            name: "nOpenPackedDex",
            signature: "([[B[BLjava/lang/String;)[B",
            func: content::nx_open_packed as *mut c_void,
        },
        Registration {
            name: "nExportRevealedImage",
            signature: "()[B",
            func: nx_export_image as *mut c_void,
        },
        Registration {
            name: "nImportRevealedImage",
            signature: "([B)V",
            func: nx_import_image as *mut c_void,
        },
        Registration {
            name: "nString",
            signature: "(I)Ljava/lang/String;",
            func: nx_string as *mut c_void,
        },
        Registration {
            name: "nInt",
            signature: "(I[I)I",
            func: nx_int as *mut c_void,
        },
        Registration {
            name: "nConstant",
            signature: "(I)Ljava/lang/Object;",
            func: nx_constant as *mut c_void,
        },
        Registration {
            name: "nInstallPlayIntegrity",
            signature: "(Landroid/content/Context;J)I",
            func: crate::play_integrity::nx_install_play_integrity as *mut c_void,
        },
        Registration {
            name: "nPreloadNativeLibraries",
            signature: "([[B[BLjava/lang/String;ILjava/lang/String;)V",
            func: nx_preload_native as *mut c_void,
        },
        Registration {
            name: "nVerifyLocalKeyAttestation",
            signature: "([B[B)I",
            func: crate::local_key_jni::nx_verify_local_key_attestation as *mut c_void,
        },
        Registration {
            name: "nGetStrongGateEvidence",
            signature: "()[B",
            func: crate::evidence_jni::nx_get_strong_gate_evidence as *mut c_void,
        },
        Registration {
            name: "nVerifyCachedVerdict",
            signature: "([B[B[B[BJ)I",
            func: crate::cached_verdict_jni::nx_verify_cached_verdict as *mut c_void,
        },
        Registration {
            name: "nGetR6Evidence",
            signature: "()[B",
            func: guard::nx_get_r6_evidence as *mut c_void,
        },
        Registration {
            name: "nGetRaspEvidence",
            signature: "()[B",
            func: guard::nx_get_rasp_evidence as *mut c_void,
        },
        Registration {
            name: "nSecureWindowEnabled",
            signature: "()Z",
            func: guard::nx_secure_window_enabled as *mut c_void,
        },
        Registration {
            name: "nGetMemoryEvidence",
            signature: "()[B",
            func: guard::nx_get_memory_evidence as *mut c_void,
        },
        Registration {
            name: "nGetAttestationEvidence",
            signature: "()[B",
            func: guard::nx_get_attestation_evidence as *mut c_void,
        },
        Registration {
            name: "nGetThreatReportEvidence",
            signature: "()[B",
            func: guard::nx_get_threat_report_evidence as *mut c_void,
        },
    ]
}

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/runtime_image.rs"));
}
static IMAGE: OnceLock<Option<RuntimeImage>> = OnceLock::new();
/// The revealed runtime image (round 10 phase C): once the sealed
/// entries of the embedded image have opened under the content root,
/// the plaintext image lives here and `image()` serves it. The key
/// itself is never stored — it is derived fresh per reveal and
/// dropped — only the revealed entries persist, exactly as the
/// plaintext image persisted before phase C.
static REVEALED: OnceLock<RuntimeImage> = OnceLock::new();

/// The embedded image as shipped in the `.so`: sealed (schema 3)
/// or plain (schema 2). The reveal step never mutates it; it
/// installs the opened copy in `REVEALED` instead.
fn base_image() -> Result<&'static RuntimeImage, RuntimeError> {
    IMAGE
        .get_or_init(embedded::image)
        .as_ref()
        .ok_or(RuntimeError::obfuscated(
            MSG_RUNTIME_IMAGE_IS_NOT_CONFIGURED,
        ))
}

/// The runtime image as the callers see it: the revealed image
/// once `reveal_image` has installed it, the embedded image
/// before that. A sealed image is usable for the checks that do
/// not need plaintext (commitment, guard binding, constants);
/// sealed String/IntVm entries fail their reads with the exact
/// reason until the reveal runs.
fn image() -> Result<&'static RuntimeImage, RuntimeError> {
    if let Some(revealed) = REVEALED.get() {
        return Ok(revealed);
    }
    base_image()
}

/// The cached-verdict trust configuration from the image
/// (round 11 Fase D, tarea 4): the SHA-256 pin of the server
/// public key (slots 4104–4107, four little-endian `u64` words)
/// and the TTL cap in seconds (slot 4108; 0 means the 24 h
/// default). Constants are readable from the sealed image, so
/// this works before the reveal — the cached-verdict check runs
/// in the loader before `nOpenPackedDex` reveals. Returns `None`
/// when the feature is off (slot 4103, the opt-in flag the
/// executor binds from the policy) or when any pin slot is
/// missing: an image built before this wiring, or a build with
/// the feature off, fails the cached-verdict path closed, never
/// open. The pin is a public-key hash, not a secret, so reading
/// it out of the image leaks nothing.
pub(crate) fn cached_verdict_config() -> Option<([u8; 32], i64)> {
    let image = image().ok()?;
    if image
        .constant_bits(content_decrypt::CACHED_VERDICT_ENABLED_SLOT)
        .ok()
        .unwrap_or(0)
        == 0
    {
        return None;
    }
    let mut pin = [0_u8; 32];
    for (index, slot) in content_decrypt::CACHED_VERDICT_KEY_PIN_SLOTS
        .iter()
        .enumerate()
    {
        let word = image.constant_bits(*slot).ok()?;
        pin[index * 8..(index + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    let max_ttl = image
        .constant_bits(content_decrypt::CACHED_VERDICT_MAX_TTL_SLOT)
        .ok()
        .map_or(0, u64::cast_signed);
    Some((pin, max_ttl))
}

/// Reveal the sealed entries of the embedded image under the
/// signing-certificate lineage (round 10 phase C). Called from
/// the packed-DEX open, which is the one entry point the stub
/// hands the lineage to — and which always runs before any
/// protected string or VM program is used, because the packed
/// DEXes load before the original application code. Idempotent:
/// a second call is a no-op once the revealed image is
/// installed, and an image with nothing sealed reveals to
/// itself. A failure keeps its exact reason (artifact
/// integrity), never the generic DEX-open failure.
fn reveal_image(certificates: &[[u8; 32]]) -> Result<(), RuntimeError> {
    if REVEALED.get().is_some() {
        return Ok(());
    }
    let revealed = content_decrypt::reveal_runtime_image(base_image()?, certificates)?;
    let _ = REVEALED.set(revealed);
    Ok(())
}

/// Export the revealed runtime image for the first-boot rewrap
/// (round 10 phase B): serialize the revealed image (schema 2,
/// the form `RuntimeImage` deserializes) so the stub can re-seal
/// it under the Keystore key. Requires a reveal to have run —
/// the stub calls this after the first `nOpenPackedDex`, which
/// reveals — and fails closed otherwise: exporting before a
/// reveal would hand the stub bytes that skip the authentication
/// the reveal performs. Only the image bytes cross to Java, never
/// a key.
/// # Errors
/// Fails closed when no revealed image is installed or the
/// serialization fails.
pub fn export_revealed_image() -> Result<zeroize::Zeroizing<Vec<u8>>, RuntimeError> {
    let revealed = REVEALED.get().ok_or(RuntimeError::obfuscated(
        MSG_RUNTIME_IMAGE_HAS_NOT_BEEN_REVEALED,
    ))?;
    // Grupo 3 (M3): the serialized revealed image (every
    // plaintext entry) crosses to Java for the rewrap, but
    // the native copy wipes on drop.
    serde_json::to_vec(revealed)
        .map(zeroize::Zeroizing::new)
        .map_err(|_| RuntimeError::obfuscated(MSG_REVEALED_RUNTIME_IMAGE_FAILED_TO_SERIALIZE))
}

/// Install a previously exported revealed image (round 10 phase
/// B): the later-boot counterpart of [`export_revealed_image`].
/// The bytes are deserialized and validated, then installed as
/// the revealed image, so later boots never need the boot-key
/// reveal. Fails closed on malformed bytes, on a failed
/// validation, and when an image is already installed — importing
/// twice in one process would mean two different images, and the
/// first one wins by construction.
/// # Errors
/// Fails closed when an image is already installed, the bytes do
/// not deserialize, or the image does not validate.
pub fn import_revealed_image(bytes: &[u8]) -> Result<(), RuntimeError> {
    if REVEALED.get().is_some() {
        return Err(RuntimeError::obfuscated(
            MSG_RUNTIME_IMAGE_IS_ALREADY_INSTALLED,
        ));
    }
    let image: RuntimeImage = serde_json::from_slice(bytes)
        .map_err(|_| RuntimeError::obfuscated(MSG_REWRAPPED_RUNTIME_IMAGE_IS_MALFORMED))?;
    image.validate()?;
    let _ = REVEALED.set(image);
    Ok(())
}

fn reject(env: &mut JNIEnv<'_>) {
    if env.exception_check().unwrap_or(true) {
        return;
    }
    let _ = env.throw_new(
        "java/lang/SecurityException",
        MSG_RUNTIME_REJECTED.decode_str(),
    );
}

/// Startup-deny variant (Fase 1 Maximum phone-test fix,
/// 2026-12-12): the `nStart` RASP denial names the signal
/// **codes** that fired — codes only, never mapping lines,
/// paths or other evidence detail. The same codes are already
/// readable in-process through `nGetRaspEvidence`; naming them
/// in the startup exception is what lets a crash report (the
/// stub's crash file) say which check refused the start
/// instead of an undiagnosable generic rejection. Every other
/// rejection stays fully generic.
fn reject_with_detail(env: &mut JNIEnv<'_>, detail: &str) {
    if env.exception_check().unwrap_or(true) {
        return;
    }
    let message = format!("{} [{detail}]", MSG_RUNTIME_REJECTED.decode_str());
    let _ = env.throw_new("java/lang/SecurityException", message);
}

#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_bind(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    expected: JString<'_>,
) {
    let valid = env.get_string(&expected).is_ok_and(|value| {
        value
            .to_str()
            .is_ok_and(|value| value == std::hint::black_box(embedded::COMMITMENT))
    }) && image().and_then(RuntimeImage::authenticate).is_ok();
    if !valid {
        reject(&mut env);
    }
}

/// JNI entry for the encrypted-native-library preload (round 11
/// Fase B task 2): `NativeShield.nPreloadNativeLibraries([[B[B
/// Ljava/lang/String;ILjava/lang/String;)V` receives the signing
/// lineage, the device-ABI container bytes, the device ABI string,
/// `Build.VERSION.SDK_INT` and the code-cache path (empty on the
/// memfd path). It decrypts and digest-verifies every entry
/// BEFORE loading any of them, then preloads in recorded load
/// order (memfd + `android_dlopen_ext` on API 26+, temp file +
/// `dlopen` + unlink on API 24–25). Every failure throws the one
/// generic preload `SecurityException`; no partial load happens
/// because loading starts only after the whole container opened.
///
/// # Safety
/// Called by the JVM through `RegisterNatives` with valid JNI
/// references, like every other `nx_*` entry in this module.
#[allow(unsafe_code)]
pub(crate) unsafe extern "system" fn nx_preload_native(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    certificates: JObjectArray<'_>,
    container: JByteArray<'_>,
    abi: JString<'_>,
    sdk_int: jint,
    code_cache_dir: JString<'_>,
) {
    let generic = RuntimeError::obfuscated(MSG_NATIVE_LIBRARY_PRELOAD_FAILED);
    let result = catch_unwind(AssertUnwindSafe(|| {
        preload_native(
            &mut env,
            &certificates,
            &container,
            &abi,
            sdk_int,
            &code_cache_dir,
        )
    }));
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            if !env.exception_check().unwrap_or(true) {
                let _ = env.throw_new("java/lang/SecurityException", &error.0);
            }
        }
        Err(_) => {
            if !env.exception_check().unwrap_or(true) {
                let _ = env.throw_new("java/lang/SecurityException", &generic.0);
            }
        }
    }
}

#[allow(unsafe_code)]
unsafe fn preload_native(
    env: &mut JNIEnv<'_>,
    certificates: &JObjectArray<'_>,
    container: &JByteArray<'_>,
    abi: &JString<'_>,
    sdk_int: jint,
    code_cache_dir: &JString<'_>,
) -> Result<(), RuntimeError> {
    let generic = RuntimeError::obfuscated(MSG_NATIVE_LIBRARY_PRELOAD_FAILED);
    let abi_str: String = env.get_string(abi).map_err(|_| generic.clone())?.into();
    let code_cache: String = env
        .get_string(code_cache_dir)
        .map_err(|_| generic.clone())?
        .into();
    let container_bytes = env
        .convert_byte_array(container)
        .map_err(|_| generic.clone())?;
    let count = env
        .get_array_length(certificates)
        .map_err(|_| generic.clone())?;
    if count <= 0
        || count > i32::try_from(content_decrypt::MAX_LINEAGE_CERTIFICATES).unwrap_or(i32::MAX)
    {
        return Err(generic);
    }
    let mut lineage = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    for index in 0..count {
        let element = env
            .get_object_array_element(certificates, index)
            .map_err(|_| generic.clone())?;
        let bytes = env
            .convert_byte_array(JByteArray::from(element))
            .map_err(|_| generic.clone())?;
        let hash: [u8; 32] = bytes.try_into().map_err(|_| generic.clone())?;
        lineage.push(hash);
    }
    // Reveal the sealed image with the same lineage first (the
    // preload runs before the first packed-DEX open, which would
    // otherwise be the reveal point); a reveal failure keeps its
    // exact reason, as in the DEX open.
    if let Err(error) = reveal_image(&lineage) {
        let _ = env.throw_new("java/lang/SecurityException", &error.0);
        return Err(error);
    }
    let verified = native_load::open_native_container_for_preload(
        image()?,
        &lineage,
        &container_bytes,
        &abi_str,
    )?;
    native_load::load_verified_libraries(&verified, sdk_int, &code_cache)
}

/// JNI entry for the first-boot rewrap export (round 10 phase B):
/// `NativeShield.nExportRevealedImage()[B` returns the serialized
/// revealed image. A failure throws a `SecurityException` with the
/// exact reason (the stub treats any failure as "skip the rewrap",
/// never as a boot failure).
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_export_image(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jbyteArray {
    let result = catch_unwind(AssertUnwindSafe(export_revealed_image));
    match result {
        Ok(Ok(bytes)) => {
            if let Ok(array) = env.byte_array_from_slice(&bytes) {
                array.into_raw()
            } else {
                reject(&mut env);
                std::ptr::null_mut()
            }
        }
        Ok(Err(error)) => {
            let _ = env.throw_new("java/lang/SecurityException", &error.0);
            std::ptr::null_mut()
        }
        Err(_) => {
            reject(&mut env);
            std::ptr::null_mut()
        }
    }
}

/// JNI entry for the later-boot rewrap import (round 10 phase B):
/// `NativeShield.nImportRevealedImage([B)V` installs a
/// previously exported revealed image. A failure throws a
/// `SecurityException` with the exact reason (the stub treats any
/// failure as "discard the rewrapped copies and recover from the
/// boot copies").
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_import_image(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    image: JByteArray<'_>,
) {
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<(), RuntimeError> {
        let bytes = env
            .convert_byte_array(image)
            .map_err(|_| RuntimeError::obfuscated(MSG_REWRAPPED_RUNTIME_IMAGE_IS_UNREADABLE))?;
        import_revealed_image(&bytes)
    }));
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            let _ = env.throw_new("java/lang/SecurityException", &error.0);
        }
        Err(_) => reject(&mut env),
    }
}

#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_string(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    slot: jint,
) -> jstring {
    let result = catch_unwind(AssertUnwindSafe(|| {
        guard::check(&mut env)?;
        let slot =
            u32::try_from(slot).map_err(|_| RuntimeError::obfuscated(MSG_INVALID_RUNTIME_SLOT))?;
        image()?.decrypt_string(slot)
    }));
    if let Ok(Ok(plaintext)) = result {
        if let Ok(value) = env.new_string(plaintext.as_str()) {
            return value.into_raw();
        }
    }
    reject(&mut env);
    std::ptr::null_mut()
}

#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_int(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    slot: jint,
    arguments: JIntArray<'_>,
) -> jint {
    let result = (|| {
        guard::check(&mut env)?;
        let slot =
            u32::try_from(slot).map_err(|_| RuntimeError::obfuscated(MSG_INVALID_RUNTIME_SLOT))?;
        let length = env
            .get_array_length(&arguments)
            .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_VM_ARGUMENTS))?;
        let length = usize::try_from(length)
            .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_VM_ARGUMENTS))?;
        if length > 16 {
            return Err(RuntimeError::obfuscated(MSG_TOO_MANY_VM_ARGUMENTS));
        }
        let mut args = vec![0; length];
        env.get_int_array_region(&arguments, 0, &mut args)
            .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_VM_ARGUMENTS))?;
        catch_unwind(AssertUnwindSafe(|| image()?.execute_int_vm(slot, &args)))
            .map_err(|_| RuntimeError::obfuscated(MSG_VM_EXECUTION_BOUNDARY_REJECTED))?
    })();
    if let Ok(value) = result {
        value
    } else {
        reject(&mut env);
        0
    }
}

#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_constant(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    slot: jint,
) -> jobject {
    let result = catch_unwind(AssertUnwindSafe(|| {
        guard::check(&mut env)?;
        let slot =
            u32::try_from(slot).map_err(|_| RuntimeError::obfuscated(MSG_INVALID_CONSTANT_SLOT))?;
        image()?.constant_value(slot)
    }));
    if let Ok(Ok(value)) = result {
        if let Ok(object) = box_constant(&mut env, &value) {
            return object.into_raw();
        }
    }
    reject(&mut env);
    std::ptr::null_mut()
}

fn box_constant<'local>(
    env: &mut JNIEnv<'local>,
    value: &nexora_shield_crypto::ConstantValue,
) -> jni::errors::Result<JObject<'local>> {
    use nexora_shield_crypto::ConstantValue as C;
    match value {
        C::Bool(v) => env.new_object("java/lang/Boolean", "(Z)V", &[JValue::Bool(u8::from(*v))]),
        C::I32(v) => env.new_object("java/lang/Integer", "(I)V", &[JValue::Int(*v)]),
        C::I64(v) => env.new_object("java/lang/Long", "(J)V", &[JValue::Long(*v)]),
        C::F32(v) => env.new_object("java/lang/Float", "(F)V", &[JValue::Float(*v)]),
        C::F64(v) => env.new_object("java/lang/Double", "(D)V", &[JValue::Double(*v)]),
        C::Bytes(_) => Err(jni::errors::Error::NullPtr("unsupported runtime constant")),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use crate::RuntimeEntry;

    /// The generated `image()` path, end to end (round 10 phase C).
    ///
    /// Runs only with `--features android-runtime` AND a runtime
    /// image configured at build time (`NEXORA_RUNTIME_IMAGE`).
    /// The config is produced by the `write_sealed_config_for_
    /// generated_image_check` test in `tests/image_seal.rs`,
    /// sealed under certificate `0x42 * 32` with the four
    /// diversified constant words bound — the same recipe the
    /// executor uses. The test asserts the generated image is the
    /// sealed image (schema 3, sealed entries, commitment equal
    /// to the sealed fingerprint) and that the lineage reveals it
    /// to an authenticating image. Without a configured image, or
    /// with an unsealed one, it skips: the unit and integration
    /// suites cover those shapes without the generated code.
    #[test]
    fn generated_sealed_image_reveals() {
        let Ok(image) = base_image() else {
            println!("skipped: no runtime image configured");
            return;
        };
        if !image.entries.iter().any(RuntimeEntry::is_sealed) {
            println!("skipped: configured image is not sealed");
            return;
        }
        assert_eq!(image.schema, crate::RUNTIME_IMAGE_SCHEMA_SEALED);
        assert_eq!(
            embedded::COMMITMENT,
            format!(
                "NEXORA_RUNTIME_V1:{}",
                image.fingerprint().expect("sealed fingerprint")
            )
        );
        let revealed = content_decrypt::reveal_runtime_image(image, &[[0x42_u8; 32]])
            .expect("reveal generated sealed image");
        revealed
            .authenticate()
            .expect("authenticate revealed image");
    }
}
