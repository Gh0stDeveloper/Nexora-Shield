use nexora_shield_native::{
    Abi, AbiDecision, AbiPolicy, ExportPolicy, GeneratedNativeData, HardeningFeature,
    HardeningProfile, NativeError, NativeRegion, NativeRuntimeDescriptor,
    NATIVE_RUNTIME_API_VERSION, PRIMARY_ANDROID_ABIS,
};
use std::str::FromStr;

#[test]
fn runtime_descriptor_has_stable_api_version() {
    let descriptor = NativeRuntimeDescriptor::current();
    assert_eq!(descriptor.api_version, NATIVE_RUNTIME_API_VERSION);
    assert_eq!(descriptor.crate_version, env!("CARGO_PKG_VERSION"));
    assert_ne!(descriptor.target_arch, "");
}

#[test]
fn primary_android_abis_are_arm64_and_x86_64() {
    assert_eq!(PRIMARY_ANDROID_ABIS, [Abi::Arm64V8a, Abi::X86_64]);
    assert_eq!(Abi::Arm64V8a.android_name(), "arm64-v8a");
    assert_eq!(Abi::Arm64V8a.rust_target(), "aarch64-linux-android");
    assert_eq!(Abi::X86_64.android_name(), "x86_64");
    assert_eq!(Abi::X86_64.rust_target(), "x86_64-linux-android");
}

#[test]
fn default_abi_policy_rejects_32_bit_fallbacks() {
    let policy = AbiPolicy::default();
    assert_eq!(policy.decision(Abi::Arm64V8a), AbiDecision::Primary);
    assert_eq!(policy.decision(Abi::X86_64), AbiDecision::Primary);
    assert_eq!(policy.decision(Abi::ArmeabiV7a), AbiDecision::Rejected);
    assert_eq!(policy.decision(Abi::X86), AbiDecision::Rejected);
}

#[test]
fn additional_abis_require_explicit_32_bit_policy() {
    let denied = AbiPolicy::with_additional(false, [Abi::ArmeabiV7a]);
    assert!(!denied.allows(Abi::ArmeabiV7a));

    let allowed = AbiPolicy::with_additional(true, [Abi::ArmeabiV7a]);
    assert!(allowed.allow_32_bit());
    assert_eq!(
        allowed.decision(Abi::ArmeabiV7a),
        AbiDecision::AdditionalAllowed
    );
    assert_eq!(allowed.decision(Abi::X86), AbiDecision::Rejected);
}

#[test]
fn abi_parser_is_strict() {
    assert_eq!(Abi::from_str("arm64-v8a"), Ok(Abi::Arm64V8a));
    assert_eq!(Abi::from_str("x86_64"), Ok(Abi::X86_64));
    assert!(matches!(
        Abi::from_str("mips"),
        Err(NativeError::UnsupportedAbi(_))
    ));
}

#[test]
fn native_region_detects_mutation() -> Result<(), NativeError> {
    let clean = b"native-code-region-v1";
    let region = NativeRegion::new(".text:critical", clean)?;

    let clean_check = region.verify(clean);
    assert!(clean_check.matched);

    let tampered_check = region.verify(b"native-code-region-v2");
    assert!(!tampered_check.matched);
    assert_ne!(clean_check.observed, tampered_check.observed);
    Ok(())
}

#[test]
fn native_region_rejects_empty_label() {
    assert_eq!(
        NativeRegion::new("  ", b"bytes"),
        Err(NativeError::EmptyRegionLabel)
    );
}

#[test]
fn generated_native_data_is_deterministic_and_build_specific() -> Result<(), NativeError> {
    let first = GeneratedNativeData::derive("release-100", b"private-seed-a")?;
    let same = GeneratedNativeData::derive("release-100", b"private-seed-a")?;
    let different_build = GeneratedNativeData::derive("release-101", b"private-seed-a")?;
    let different_seed = GeneratedNativeData::derive("release-100", b"private-seed-b")?;

    assert_eq!(first, same);
    assert_ne!(first, different_build);
    assert_ne!(first, different_seed);
    Ok(())
}

#[test]
fn generated_native_data_rejects_missing_inputs() {
    assert_eq!(
        GeneratedNativeData::derive("", b"seed"),
        Err(NativeError::EmptyBuildId)
    );
    assert_eq!(
        GeneratedNativeData::derive("build", b""),
        Err(NativeError::EmptySeed)
    );
}

#[test]
fn production_hardening_profile_is_complete() {
    let profile = HardeningProfile::production();
    assert!(profile.is_production_hardened());
    assert_eq!(profile, HardeningProfile::default());

    for feature in [
        HardeningFeature::PositionIndependent,
        HardeningFeature::Relro,
        HardeningFeature::BindNow,
        HardeningFeature::GarbageCollectSections,
        HardeningFeature::StripSymbols,
        HardeningFeature::HideArchiveSymbols,
        HardeningFeature::DisableBuildId,
    ] {
        assert!(profile.enables(feature));
    }
}

#[test]
fn export_policy_contains_only_registered_jni_surface() {
    // Round 11 Fase C tarea 2: the `.so` exports no static
    // `Java_*` symbols — `JNI_OnLoad` registers the natives with
    // `RegisterNatives`. The policy is satisfied by an empty
    // static export list plus a present `JNI_OnLoad`, and rejects
    // any static `Java_*` export or a missing `JNI_OnLoad`.
    // Round 11 Fase D tarea 3: the fourteenth entry is the local
    // key attestation verifier (`nVerifyLocalKeyAttestation`).
    // Round 11 Fase D tarea 4: the fifteenth is the evidence
    // getter (`nGetStrongGateEvidence`) and the sixteenth the
    // cached-verdict verifier (`nVerifyCachedVerdict`).
    // Round 11 Fase 1 Grupo 1 (R6): the seventeenth is the R6
    // evidence getter (`nGetR6Evidence`). Grupo 2: the
    // eighteenth is the RASP module evidence getter
    // (`nGetRaspEvidence`) and the nineteenth the R7
    // secure-window query (`nSecureWindowEnabled`). Grupo 3:
    // the twentieth is the M1 watchdog evidence getter
    // (`nGetMemoryEvidence`).
    let policy = ExportPolicy::default();
    assert_eq!(policy.registered.len(), 21);
    assert!(policy.is_satisfied_by(&[], true));
    assert!(!policy.is_satisfied_by(
        &["Java_dev_nexora_shield_NativeShield_nBind".to_string()],
        true
    ));
    assert!(!policy.is_satisfied_by(&[], false));
}
