//! JNI bridge for host-side probing of the runtime.
//!
//! Round 11 Fase C tarea 2: the two bridge natives are no longer
//! static `Java_*` exports. They are registered by `JNI_OnLoad`
//! (see `jni_onload`) under short internal names (`nx_api_version`,
//! `nx_abi_code`) that never reach the binary — no `#[no_mangle]`,
//! so the linker strips them with the rest of the symbols. The
//! signatures stay raw pointers (`*mut c_void`): the bridge never
//! touches the `JNIEnv`, it only answers the version/ABI probe.

use crate::abi::Abi;
use crate::jni_onload::Registration;
use crate::runtime::NATIVE_RUNTIME_API_VERSION;
use core::ffi::c_void;

type JInt = i32;
type JniEnv = *mut c_void;
type JClass = *mut c_void;

/// The bridge entries of the `RegisterNatives` table: the runtime
/// ABI version and ABI code. The (name, signature) pairs are the
/// literals the table test in `jni_onload` checks against the
/// `symbols` contract — if a pair drifts, the test fails.
#[must_use]
pub(crate) fn bridge_registrations() -> Vec<Registration> {
    vec![
        Registration {
            name: "nativeRuntimeApiVersion",
            signature: "()I",
            func: nx_api_version as *mut c_void,
        },
        Registration {
            name: "nativeAbiCode",
            signature: "()I",
            func: nx_abi_code as *mut c_void,
        },
    ]
}

/// Native behind `NativeShield.nativeRuntimeApiVersion`: used by
/// host harnesses to verify the runtime API version without
/// instantiating the Android runtime.
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_api_version(_env: JniEnv, _class: JClass) -> JInt {
    i32::try_from(NATIVE_RUNTIME_API_VERSION).unwrap_or(i32::MAX)
}

/// Native behind `NativeShield.nativeAbiCode`: used by host
/// harnesses to verify the runtime ABI code without instantiating
/// the Android runtime.
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_abi_code(_env: JniEnv, _class: JClass) -> JInt {
    abi_code_for_target()
}

const fn abi_code_for_target() -> JInt {
    #[cfg(target_arch = "aarch64")]
    {
        return abi_code(Abi::Arm64V8a);
    }
    #[cfg(target_arch = "x86_64")]
    {
        return abi_code(Abi::X86_64);
    }
    #[cfg(target_arch = "arm")]
    {
        return abi_code(Abi::ArmeabiV7a);
    }
    #[cfg(target_arch = "x86")]
    {
        return abi_code(Abi::X86);
    }
    #[allow(unreachable_code)]
    0
}

const fn abi_code(abi: Abi) -> JInt {
    match abi {
        Abi::Arm64V8a => 64,
        Abi::X86_64 => 65,
        Abi::ArmeabiV7a => 32,
        Abi::X86 => 33,
    }
}
