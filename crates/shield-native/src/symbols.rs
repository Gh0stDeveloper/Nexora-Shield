//! JNI registration surface for the runtime `.so`.
//!
//! Round 11 Fase C tarea 2: the runtime `.so` no longer exports
//! static `Java_*` symbols. `JNI_OnLoad` registers every native
//! explicitly with `RegisterNatives` (see `jni_onload.rs`), so the
//! `.dynsym` of a built `.so` carries no `Java_*` entry at all and
//! the package name does not appear in the library. What the
//! executor verifies statically is therefore no longer the export
//! list but the absence of static JNI exports plus the presence
//! of `JNI_OnLoad`; the registration table itself (Java method
//! names and JNI signatures) is asserted by the `shield-native`
//! unit tests over the constants below and proven at runtime by
//! the Phase O boot/JNI jobs, which exercise the natives through
//! the JVM.

/// The class the natives are registered on, in JNI internal form.
/// The literal is the single source of truth for the registration
/// table; the `.so` itself only carries it seeded-obfuscated (see
/// `jni_onload`), so the package name never appears in the library.
pub const NATIVE_SHIELD_JNI_CLASS: &str = "dev/nexora/shield/NativeShield";

/// One registered native: the Java method name, its JNI signature,
/// and the short internal name of the Rust function behind it. The
/// internal name never reaches the binary — it exists only so a
/// reader can trace a table entry back to its implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegisteredJniMethod {
    /// Java method name as declared on `NativeShield`.
    pub name: &'static str,
    /// JNI signature, e.g. `(Ljava/lang/String;)V`.
    pub signature: &'static str,
    /// Short internal Rust function name (`nx_bind`, ...). Never
    /// emitted into the binary.
    pub function: &'static str,
}

/// Bridge registrations: the runtime ABI version and ABI code.
/// They are not part of the packed application surface; they exist
/// only so a harness can probe which runtime the `.so` is.
pub const BRIDGE_JNI_METHODS: [RegisteredJniMethod; 2] = [
    RegisteredJniMethod {
        name: "nativeRuntimeApiVersion",
        signature: "()I",
        function: "nx_api_version",
    },
    RegisteredJniMethod {
        name: "nativeAbiCode",
        signature: "()I",
        function: "nx_abi_code",
    },
];

/// Runtime registrations bound to the `NativeShield` JNI surface:
/// the entries `JNI_OnLoad` registers before a protected image is
/// sealed or verified.
pub const RUNTIME_JNI_METHODS: [RegisteredJniMethod; 20] = [
    RegisteredJniMethod {
        name: "nBind",
        signature: "(Ljava/lang/String;)V",
        function: "nx_bind",
    },
    RegisteredJniMethod {
        name: "nOpenAsset",
        signature: "(Landroid/content/res/AssetManager;Ljava/lang/String;I)Ljava/io/InputStream;",
        function: "nx_open_asset",
    },
    RegisteredJniMethod {
        name: "nStart",
        signature: "(Landroid/content/Context;)I",
        function: "nx_start",
    },
    RegisteredJniMethod {
        name: "nOpenPackedDex",
        signature: "([[B[BLjava/lang/String;)[B",
        function: "nx_open_packed",
    },
    RegisteredJniMethod {
        name: "nExportRevealedImage",
        signature: "()[B",
        function: "nx_export_image",
    },
    RegisteredJniMethod {
        name: "nImportRevealedImage",
        signature: "([B)V",
        function: "nx_import_image",
    },
    RegisteredJniMethod {
        name: "nString",
        signature: "(I)Ljava/lang/String;",
        function: "nx_string",
    },
    RegisteredJniMethod {
        name: "nInt",
        signature: "(I[I)I",
        function: "nx_int",
    },
    RegisteredJniMethod {
        name: "nConstant",
        signature: "(I)Ljava/lang/Object;",
        function: "nx_constant",
    },
    RegisteredJniMethod {
        name: "nInstallPlayIntegrity",
        signature: "(Landroid/content/Context;J)I",
        function: "nx_install_play_integrity",
    },
    RegisteredJniMethod {
        name: "nPreloadNativeLibraries",
        signature: "([[B[BLjava/lang/String;ILjava/lang/String;)V",
        function: "nx_preload_native",
    },
    RegisteredJniMethod {
        name: "nVerifyLocalKeyAttestation",
        signature: "([B[B)I",
        function: "nx_verify_local_key_attestation",
    },
    RegisteredJniMethod {
        name: "nGetStrongGateEvidence",
        signature: "()[B",
        function: "nx_get_strong_gate_evidence",
    },
    RegisteredJniMethod {
        name: "nVerifyCachedVerdict",
        signature: "([B[B[B[BJ)I",
        function: "nx_verify_cached_verdict",
    },
    RegisteredJniMethod {
        name: "nGetR6Evidence",
        signature: "()[B",
        function: "nx_get_r6_evidence",
    },
    RegisteredJniMethod {
        name: "nGetRaspEvidence",
        signature: "()[B",
        function: "nx_get_rasp_evidence",
    },
    RegisteredJniMethod {
        name: "nSecureWindowEnabled",
        signature: "()Z",
        function: "nx_secure_window_enabled",
    },
    RegisteredJniMethod {
        name: "nGetMemoryEvidence",
        signature: "()[B",
        function: "nx_get_memory_evidence",
    },
    RegisteredJniMethod {
        name: "nGetAttestationEvidence",
        signature: "()[B",
        function: "nx_get_attestation_evidence",
    },
    RegisteredJniMethod {
        name: "nGetThreatReportEvidence",
        signature: "()[B",
        function: "nx_get_threat_report_evidence",
    },
];

/// The full registration table, in registration order: bridge
/// first, then the runtime surface. `JNI_OnLoad` registers exactly
/// these (name, signature) pairs — in the Android build all twenty-two,
/// in a build without `android-runtime` only the two bridge entries
/// (see `jni_onload::registrations`).
#[must_use]
pub fn registered_jni_methods() -> Vec<RegisteredJniMethod> {
    BRIDGE_JNI_METHODS
        .iter()
        .chain(RUNTIME_JNI_METHODS.iter())
        .copied()
        .collect()
}

/// Contract for the JNI registration surface of a built runtime
/// `.so`. The executor verifies the `.so` against this policy:
/// the `.dynsym` must carry NO static `Java_*` export and
/// `JNI_OnLoad` must be present — the single dynamic entry point
/// that performs the registration. The registered table itself
/// (`registered`, the exact (name, signature) pairs) cannot be
/// read back from the binary — the table is built at runtime from
/// Rust `&str` fat pointers, not from a static `JNINativeMethod`
/// array — so it is asserted by the `shield-native` unit tests
/// over `registered_jni_methods` and proven at runtime by the
/// Phase O boot/JNI jobs.
#[derive(Debug)]
pub struct ExportPolicy {
    /// Exact (name, signature, function) triples `JNI_OnLoad`
    /// must register.
    pub registered: Vec<RegisteredJniMethod>,
}

impl Default for ExportPolicy {
    fn default() -> Self {
        Self {
            registered: registered_jni_methods(),
        }
    }
}

impl ExportPolicy {
    /// True when `exports` (the `.dynsym` static JNI names)
    /// carries no `Java_*` entry at all and `has_jni_onload` is
    /// true: with `RegisterNatives` the `.so` has no static JNI
    /// surface left to check, and the registration entry point is
    /// present. Any `Java_*` export is a failure — the old static
    /// surface must be gone entirely.
    #[must_use]
    pub fn is_satisfied_by(&self, exports: &[String], has_jni_onload: bool) -> bool {
        has_jni_onload && exports.iter().all(|name| !name.starts_with("Java_"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_has_twenty_two_entries_in_registration_order() {
        let methods = registered_jni_methods();
        assert_eq!(methods.len(), 22);
        assert_eq!(methods[0].name, "nativeRuntimeApiVersion");
        assert_eq!(methods[1].name, "nativeAbiCode");
        assert_eq!(methods[2].name, "nBind");
        assert_eq!(methods[11].name, "nInstallPlayIntegrity");
        assert_eq!(methods[12].name, "nPreloadNativeLibraries");
        assert_eq!(methods[13].name, "nVerifyLocalKeyAttestation");
        assert_eq!(methods[14].name, "nGetStrongGateEvidence");
        assert_eq!(methods[15].name, "nVerifyCachedVerdict");
        assert_eq!(methods[16].name, "nGetR6Evidence");
        assert_eq!(methods[17].name, "nGetRaspEvidence");
        assert_eq!(methods[18].name, "nSecureWindowEnabled");
        assert_eq!(methods[19].name, "nGetMemoryEvidence");
        assert_eq!(methods[20].name, "nGetAttestationEvidence");
        assert_eq!(methods[21].name, "nGetThreatReportEvidence");
        // No duplicate Java method names: a duplicate would make
        // `RegisterNatives` register the second entry over the
        // first and hide the real implementation.
        let mut names: Vec<&str> = methods.iter().map(|method| method.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 22);
    }

    #[test]
    fn policy_rejects_any_static_java_export() {
        let policy = ExportPolicy::default();
        assert!(policy.is_satisfied_by(&[], true));
        assert!(!policy.is_satisfied_by(
            &["Java_dev_nexora_shield_NativeShield_nBind".to_string()],
            true
        ));
        assert!(!policy.is_satisfied_by(&[], false));
    }
}
