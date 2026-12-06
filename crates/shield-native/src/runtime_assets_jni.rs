//! Bounded access to the actual encrypted asset supplied by Android AssetManager.
use super::{guard, image, reject};
use crate::jni_onload::decode_obfuscated;
use crate::RuntimeError;
use jni::{
    objects::{JClass, JObject, JString, JValue},
    sys::{jint, jobject},
    JNIEnv,
};
use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::Zeroizing;

/// `dev/nexora/shield/ResourceInputStream`, XOR-obfuscated (round
/// 11 Fase C tarea 2, key 0x5A — the same key as the class name in
/// `jni_onload`): the class is instantiated from the `.so`, and
/// the package name must not appear in the library. Decoded only
/// at the call site, below.
const RESOURCE_INPUT_STREAM_OBFUSCATED: &[u8] = &[
    0x3e, 0x3f, 0x2c, 0x75, 0x34, 0x3f, 0x22, 0x35, 0x28, 0x3b, 0x75, 0x29, 0x32, 0x33, 0x3f, 0x36,
    0x3e, 0x75, 0x08, 0x3f, 0x29, 0x35, 0x2f, 0x28, 0x39, 0x3f, 0x13, 0x34, 0x2a, 0x2f, 0x2e, 0x09,
    0x2e, 0x28, 0x3f, 0x3b, 0x37,
];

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
        let _ = env.throw_new(
            "java/lang/NullPointerException",
            "asset manager and name are required",
        );
        return Err(RuntimeError("null asset argument"));
    }
    let filename: String = env
        .get_string(name)
        .map_err(|_| RuntimeError("invalid asset name"))?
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
        .map_err(|_| RuntimeError("Android asset open failed"))?;
    let Some(slot) = slot else {
        return Ok(stream.into_raw());
    };
    let result = read_stream(env, &stream);
    // Always release the actual AssetInputStream, including a bounded-read failure.
    let pending = if env.exception_check().unwrap_or(true) {
        let exception = env
            .exception_occurred()
            .map_err(|_| RuntimeError("asset exception unavailable"))?;
        env.exception_clear()
            .map_err(|_| RuntimeError("asset exception clear failed"))?;
        Some(exception)
    } else {
        None
    };
    let close = env.call_method(&stream, "close", "()V", &[]);
    if let Some(exception) = pending {
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_clear();
        }
        let _ = env.throw(exception);
    }
    let encoded = result?;
    close.map_err(|_| RuntimeError("Android asset close failed"))?;
    let plaintext = image()?.decrypt_resource(slot, &encoded)?;
    let array = env
        .byte_array_from_slice(plaintext.as_slice())
        .map_err(|_| RuntimeError("asset result allocation failed"))?;
    let object = env
        .new_object(
            decode_obfuscated(RESOURCE_INPUT_STREAM_OBFUSCATED).as_str(),
            "([B)V",
            &[JValue::Object(&array)],
        )
        .map_err(|_| RuntimeError("asset stream allocation failed"))?;
    Ok(object.into_raw())
}
fn read_stream(
    env: &mut JNIEnv<'_>,
    stream: &JObject<'_>,
) -> Result<Zeroizing<Vec<u8>>, RuntimeError> {
    let buffer = env
        .new_byte_array(4096)
        .map_err(|_| RuntimeError("asset buffer allocation failed"))?;
    let mut encoded = Zeroizing::new(Vec::new());
    loop {
        let count = env
            .call_method(stream, "read", "([B)I", &[JValue::Object(&buffer)])
            .and_then(jni::objects::JValueGen::i)
            .map_err(|_| RuntimeError("Android asset read failed"))?;
        if count == -1 {
            break;
        }
        let count =
            usize::try_from(count).map_err(|_| RuntimeError("invalid asset read result"))?;
        if count == 0 || count > 4096 || encoded.len() + count > 1024 * 1024 + 4096 {
            return Err(RuntimeError("asset read budget exceeded"));
        }
        let chunk = env
            .convert_byte_array(&buffer)
            .map_err(|_| RuntimeError("asset byte copy failed"))?;
        encoded.extend_from_slice(&chunk[..count]);
    }
    Ok(encoded)
}
