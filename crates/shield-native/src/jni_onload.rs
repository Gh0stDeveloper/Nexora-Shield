//! `JNI_OnLoad` and the `RegisterNatives` table for the runtime `.so`.
//!
//! Round 11 Fase C tarea 2: the runtime `.so` exports no static
//! `Java_*` symbols. The JVM finds the natives because `JNI_OnLoad`
//! registers them explicitly with `RegisterNatives`, under short
//! internal names (`nx_bind`, ...) that never reach the binary —
//! the functions carry no `#[no_mangle]`, so the linker strips
//! them with the rest of the symbols (task 1). What a reader of
//! the binary sees is `JNI_OnLoad` plus the Java method names and
//! signatures the table registers; the package name appears
//! nowhere, because even the class name is stored seeded-obfuscated
//! and decoded only at runtime (task 3 owns string encryption in
//! general — these literals are obfuscated now because the
//! package name must not appear in the `.so` at all after task 2).
//!
//! The table is built at runtime from Rust `&str` fat pointers
//! via the `jni` crate's conversion, so there is no static
//! `JNINativeMethod` array in the binary for a static checker to
//! read back. That is why the executor's static check is only
//! "no `Java_*` in `.dynsym` and `JNI_OnLoad` present" (see
//! `ExportPolicy`), while the table itself is asserted by the
//! unit tests below — `registrations()` against the `symbols`
//! contract — and proven at runtime by the Phase O boot/JNI jobs,
//! which exercise the natives through the JVM.
//!
//! Registration is lenient about WHICH methods the loaded class
//! declares, and strict about failing closed when none match:
//! `JNI_OnLoad` probes each table entry with
//! `GetStaticMethodID` and registers only the methods the class
//! actually declares. The real stub declares all sixteen; the
//! Phase O JNI fixture declares four (`nBind`, `nString`, `nInt`,
//! `nConstant`) and must still load — a strict all-or-nothing
//! registration would break that job. If no entry matches, the
//! load fails (`JNI_ERR`): a library that registers nothing is
//! useless, and a missing native in the real stub still fails
//! closed at first use (`UnsatisfiedLinkError`, thrown from the
//! stub's `<clinit>` for `nBind`).

use std::ffi::c_void;

use jni::sys::{jint, JNI_ERR, JNI_VERSION_1_6};
use jni::{JavaVM, NativeMethod};

use crate::jni_bridge::bridge_registrations;
#[cfg(feature = "android-runtime")]
use crate::runtime_jni::android_registrations;
use crate::symbols::NATIVE_SHIELD_JNI_CLASS;
use nexora_shield_crypto::ObfuscatedStr;

/// The obfuscated class-name literals decode through the shared
/// mechanism (`nexora_shield_crypto::ObfuscatedStr`, seeded keystream —
/// round 11 Fase C tarea 3 centralized the task-2 helper here so every
/// crate linked into the `.so` uses the same mechanism; Fase A H5
/// re-keyed it from the single-byte XOR-0x5A, which fell to a trivial
/// scan, A3.1). A key derivation would be theater — the key would sit
/// next to the ciphertext either way — so the seed stays a plain
/// constant; the guarantee is the one documented in
/// `shield-crypto::obfuscated`.
pub(crate) fn decode_obfuscated(message: ObfuscatedStr) -> String {
    message.decode_str()
}

/// The `NativeShield` class name, seeded-keystream-obfuscated so
/// the package name does not appear in the `.so`. Decoded only at
/// runtime, inside `JNI_OnLoad`.
const NATIVE_SHIELD_JNI_CLASS_OBFUSCATED: ObfuscatedStr = ObfuscatedStr::new(
    &[
        0xb4, 0x41, 0x2b, 0x24, 0x94, 0x32, 0xec, 0x97, 0xfe, 0xcc, 0x8a, 0x7e, 0x8c, 0x94, 0xd7,
        0xed, 0x71, 0x7b, 0xb0, 0x2a, 0x46, 0x38, 0xd7, 0xa7, 0x23, 0x58, 0x27, 0xef, 0xf8, 0xbe,
    ],
    0x5eed_0000_0000_0010,
);

/// One entry of the `RegisterNatives` table: the Java method name
/// and JNI signature `JNI_OnLoad` registers, plus the native
/// function pointer behind it. The pointer is an opaque address —
/// the short internal names (`nx_bind`, ...) never reach the
/// binary, so the table carries no trace of the Rust function
/// behind each entry.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Registration {
    /// Java method name as declared on `NativeShield`.
    pub(crate) name: &'static str,
    /// JNI signature, e.g. `(Ljava/lang/String;)V`.
    pub(crate) signature: &'static str,
    /// Native function pointer.
    pub(crate) func: *mut c_void,
}

/// The full `RegisterNatives` table, in registration order:
/// bridge first, then — in the Android build — the runtime
/// surface. The (name, signature) pairs must match the `symbols`
/// contract exactly; the unit test below enforces it.
#[must_use]
pub(crate) fn registrations() -> Vec<Registration> {
    #[cfg(feature = "android-runtime")]
    {
        let mut table = bridge_registrations();
        table.extend(android_registrations());
        table
    }
    #[cfg(not(feature = "android-runtime"))]
    {
        bridge_registrations()
    }
}

/// The JVM entry point of the runtime `.so`: registers the
/// natives and reports the JNI version. A failure returns
/// `JNI_ERR`, which makes `System.loadLibrary` throw
/// `UnsatisfiedLinkError` — the library never loads half-bound.
///
/// # Safety
/// Called by the JVM with a valid `JavaVM` pointer (the same
/// contract the JVM itself guarantees for `JNI_OnLoad`).
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "system" fn JNI_OnLoad(
    vm: *mut jni::sys::JavaVM,
    _reserved: *mut c_void,
) -> jint {
    match load(vm) {
        Ok(()) => JNI_VERSION_1_6,
        Err(()) => JNI_ERR,
    }
}

#[allow(unsafe_code)]
unsafe fn load(vm: *mut jni::sys::JavaVM) -> Result<(), ()> {
    // SAFETY: the VM passes a valid `JavaVM` pointer to `JNI_OnLoad`.
    let vm = JavaVM::from_raw(vm).map_err(|_| ())?;
    let mut env = vm.get_env().map_err(|_| ())?;
    let class_name = decode_obfuscated(NATIVE_SHIELD_JNI_CLASS_OBFUSCATED);
    debug_assert_eq!(class_name, NATIVE_SHIELD_JNI_CLASS);
    let class = env.find_class(class_name).map_err(|_| ())?;
    let table = registrations();
    let mut methods = Vec::with_capacity(table.len());
    for registration in &table {
        match env.get_static_method_id(&class, registration.name, registration.signature) {
            Ok(_) => methods.push(NativeMethod {
                name: registration.name.into(),
                sig: registration.signature.into(),
                fn_ptr: registration.func,
            }),
            Err(_) => {
                // `GetStaticMethodID` leaves a pending
                // `NoSuchMethodError` for a method the class does
                // not declare; clear it before the next lookup,
                // or the remaining JNI calls are no-ops.
                let _ = env.exception_clear();
            }
        }
    }
    if methods.is_empty() {
        return Err(());
    }
    env.register_native_methods(&class, &methods)
        .map_err(|_| ())?;
    // Round 11 Fase C tarea 4: the natives are registered — now
    // record the load-time debug observation, before any app code
    // runs. Fail-open by construction (`record` never errors):
    // a debugger present at load and gone before `nStart` must
    // still reach the fused decision, and a failed collection
    // must never fail the load.
    crate::load_guard::record(&mut env);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::symbols::registered_jni_methods;

    #[test]
    fn table_matches_the_symbol_contract() {
        let table = registrations();
        let contract = registered_jni_methods();
        // In the Android build the table is the whole contract
        // (sixteen entries); without `android-runtime` it is only
        // the two bridge entries — the runtime surface is not
        // compiled in.
        #[cfg(feature = "android-runtime")]
        assert_eq!(table.len(), contract.len());
        #[cfg(not(feature = "android-runtime"))]
        assert_eq!(table.len(), 2);
        for (entry, expected) in table.iter().zip(contract.iter()) {
            assert_eq!(entry.name, expected.name);
            assert_eq!(entry.signature, expected.signature);
        }
    }

    #[test]
    fn obfuscated_class_name_decodes_to_the_contract() {
        assert_eq!(
            decode_obfuscated(NATIVE_SHIELD_JNI_CLASS_OBFUSCATED),
            NATIVE_SHIELD_JNI_CLASS
        );
        // The obfuscated bytes must not contain the package name
        // in clear: `strings` on the built `.so` must not find it.
        assert!(!NATIVE_SHIELD_JNI_CLASS_OBFUSCATED
            .bytes
            .windows(6)
            .any(|window| window == b"nexora"));
        assert!(!NATIVE_SHIELD_JNI_CLASS_OBFUSCATED
            .bytes
            .windows(6)
            .any(|window| window == b"shield"));
    }

    #[test]
    fn table_has_no_static_java_symbol_names() {
        for entry in registrations() {
            assert!(!entry.name.starts_with("Java_"));
        }
    }
}
