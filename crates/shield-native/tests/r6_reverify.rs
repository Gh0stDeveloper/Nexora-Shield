//! Round 11 Fase 1, Grupo 1 (R6): live integrity re-verification
//! against a real signed `guard.v1` fixture.
//!
//! The fixture is a hand-rolled stored-entry ZIP carrying the
//! opaque-named (`assets/<32 hex>`), AEAD-encrypted guard envelope
//! (sign-then-encrypt, exactly as production builds it), a real
//! DEX, and one resource artifact — exactly what
//! `RuntimeApkGuard::verify` checks at startup and what R6
//! re-runs during use. A clean APK re-verifies clean; a tampered
//! artifact or a guard signed by the wrong key fails the
//! re-verification and is recorded in the evidence, never
//! silently allowed.
//!
//! The JNI wiring itself (`check()` throttle + sticky deny +
//! `nGetR6Evidence`) is `android-runtime`-gated and not
//! host-testable; it is verified on device (Fase 5). What is
//! proven here is the portable core it calls.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use ed25519_dalek::SigningKey;
use nexora_shield_crypto::{
    derive_asset_name_key, derive_content_root, is_opaque_asset_path, BuildIdentity, ConstantValue,
    KeySchedule,
};
use nexora_shield_dex::{refresh_integrity, DEX_ENDIAN_CONSTANT, DEX_HEADER_SIZE};
use nexora_shield_integrity::{
    apk_guard_path, apk_guard_path_opaque, ApkGuardPayload, AppliedModule, ArtifactIntegrity,
    ArtifactKind, CertificateBinding, CertificateObservation, CertificatePolicy, DexIntegrity,
    DistributionConfig, IntegrityManifest, IntegrityManifestInput, ModuleResponse, PackageBinding,
    PackageObservation, ResponsePolicy, Sha256Digest, SignedApkGuard, ValidationMode,
    DEFAULT_DEX_CHUNK_BYTES,
};
use nexora_shield_native::{
    build_constants, reverify, startup_evidence, R6Check, RuntimeApkGuard, RuntimeImage,
};
use nexora_shield_package::crc32_ieee;
use nexora_shield_rasp::PolicySpec;
use std::path::PathBuf;

const APP_ID: &str = "dev.nexora.integrity";
const BUILD_ID: &str = "r6-fixture-build";
const RESOURCE: &[u8] = br#"{"endpoint":"https://example.invalid/api"}"#;

fn signer() -> Sha256Digest {
    Sha256Digest::of(b"r6-fixture-signer")
}

struct Fixture {
    apk_path: PathBuf,
    image: RuntimeImage,
    certificate: CertificateObservation,
    package: PackageObservation,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.apk_path);
    }
}

/// Build the fixture APK. `applied` is what the signed manifest
/// records; `resource` is the artifact bytes actually shipped
/// (tamper by passing different bytes than the manifest hashed);
/// `guard_key` signs `guard.v1` (tamper by signing with a
/// different key than the image pins).
fn fixture(
    name: &str,
    applied: Vec<AppliedModule>,
    resource: &[u8],
    guard_key: &SigningKey,
) -> Fixture {
    fixture_inner(name, applied, resource, guard_key, false)
}

/// Same fixture, but the guard ships in the legacy form: signed
/// plaintext JSON at the revealing legacy path. Production never
/// builds this; the runtime must reject it (no downgrade).
fn fixture_legacy_guard(name: &str, guard_key: &SigningKey) -> Fixture {
    fixture_inner(
        name,
        r6_applied(ModuleResponse::Close),
        RESOURCE,
        guard_key,
        true,
    )
}

fn fixture_inner(
    name: &str,
    applied: Vec<AppliedModule>,
    resource: &[u8],
    guard_key: &SigningKey,
    legacy_guard: bool,
) -> Fixture {
    let dex_bytes = build_test_dex("Ldev/nexora/integrity/Main;", "run");
    let certificate_binding =
        CertificateBinding::new(CertificatePolicy::ExactCurrent, [signer()], [])
            .expect("certificate binding");
    let package_binding = PackageBinding::new(APP_ID, 42, None).expect("package binding");
    let dex = DexIntegrity::build("classes.dex", &dex_bytes, DEFAULT_DEX_CHUNK_BYTES)
        .expect("DEX integrity");
    let resource_integrity =
        ArtifactIntegrity::build("assets/config.json", ArtifactKind::Resource, RESOURCE)
            .expect("resource integrity");
    let manifest = IntegrityManifest::build(IntegrityManifestInput {
        build_id: BUILD_ID.into(),
        certificate: certificate_binding,
        package: package_binding,
        dex_files: vec![dex],
        artifacts: vec![resource_integrity],
        distribution: DistributionConfig::new(b"r6-distribution-seed".to_vec(), 5, 2),
        response_policy: ResponsePolicy::default(),
        applied_modules: applied,
        validation_mode: ValidationMode::Local,
        signed_libraries: Vec::new(),
        watchdog_interval_seconds: 0,
        region_interval_seconds: 0,
    })
    .expect("integrity manifest");
    let runtime_policy = serde_json::to_vec(&PolicySpec::default()).expect("runtime policy");
    let payload = ApkGuardPayload {
        schema: 1,
        manifest,
        runtime_policy: runtime_policy.clone(),
    };
    let image = fixture_image(&runtime_policy);
    let (guard_path, guard_bytes) = if legacy_guard {
        (
            apk_guard_path(),
            SignedApkGuard::sign(&payload, guard_key).expect("legacy sign"),
        )
    } else {
        sealed_guard(&payload, guard_key, &image)
    };

    let apk = stored_zip(&[
        (guard_path.as_str(), &guard_bytes),
        ("classes.dex", &dex_bytes),
        ("assets/config.json", resource),
    ]);
    let apk_path =
        std::env::temp_dir().join(format!("nexora-r6-{name}-{}.apk", std::process::id()));
    std::fs::write(&apk_path, apk).expect("write fixture APK");

    Fixture {
        apk_path,
        image,
        certificate: CertificateObservation::new([signer()], []).expect("certificate observation"),
        package: PackageObservation::new(APP_ID, 42, None).expect("package observation"),
    }
}

/// Seal the guard exactly as production does: opaque per-build
/// entry name + sign-then-encrypt under the ungated root derived
/// from the signer digest + per-build constants + build identity.
/// Returns `(guard_path, guard_bytes)`.
fn sealed_guard(
    payload: &ApkGuardPayload,
    guard_key: &SigningKey,
    image: &RuntimeImage,
) -> (String, Vec<u8>) {
    let identity = BuildIdentity::new(APP_ID, BUILD_ID).expect("identity");
    let constants = build_constants(image).expect("build constants");
    let name_key = derive_asset_name_key(&constants, &identity).expect("name key");
    let guard_path = apk_guard_path_opaque(&name_key, &identity);
    assert!(
        is_opaque_asset_path(&guard_path),
        "guard path must be opaque: {guard_path}"
    );
    assert_ne!(guard_path, apk_guard_path());
    let root = derive_content_root(&signer().0, &constants, &identity).expect("root");
    let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
    let bytes = SignedApkGuard::sign_encrypted(payload, guard_key, &schedule, &guard_path)
        .expect("seal guard");
    assert_ne!(
        bytes.first(),
        Some(&b'{'),
        "guard must not ship as plaintext JSON"
    );
    (guard_path, bytes)
}

fn fixture_image(runtime_policy: &[u8]) -> RuntimeImage {
    let pinned = SigningKey::from_bytes(&[71; 32]);
    let binding = serde_json::to_vec(&(&signer(), 42_u64, runtime_policy)).expect("binding");
    let mut image = RuntimeImage {
        schema: 2,
        application_id: APP_ID.to_owned(),
        build_id: BUILD_ID.to_owned(),
        entries: Vec::new(),
        guard_key: Some(pinned.verifying_key().to_bytes()),
        guard_binding: Some(Sha256Digest::of(&binding).0),
    };
    // Production images always carry entries (diversity/attestation
    // constant slots); `build_constants` validates the image, so the
    // fixture carries one constant entry like a real build.
    image
        .protect_constant(0, &ConstantValue::I64(1))
        .expect("constant entry");
    image
}

fn r6_applied(response: ModuleResponse) -> Vec<AppliedModule> {
    vec![
        AppliedModule::new("o2".to_owned(), 2, ModuleResponse::LogOnly),
        AppliedModule::new("r6".to_owned(), 2, response),
    ]
}

#[test]
fn clean_apk_reverifies_clean_and_records_startup_evidence() {
    let key = SigningKey::from_bytes(&[71; 32]);
    let fixture = fixture("clean", r6_applied(ModuleResponse::Close), RESOURCE, &key);

    // Startup: the guard verifies and exposes the R6 response
    // recorded in the signed manifest.
    let guard = RuntimeApkGuard::verify(
        &fixture.apk_path,
        &fixture.image,
        &fixture.certificate,
        &fixture.package,
    )
    .expect("startup guard verifies");
    assert_eq!(guard.r6_response, Some(ModuleResponse::Close));
    assert!(guard.checks_verified > 0);

    let startup = startup_evidence(&guard, ModuleResponse::Close);
    assert_eq!(startup.check, R6Check::Startup);
    assert!(startup.clean);
    assert_eq!(startup.checks_total, guard.checks_verified);
    assert_eq!(startup.checks_passed, guard.checks_verified);
    assert_eq!(startup.failures, Vec::<String>::new());
    assert_eq!(startup.response, ModuleResponse::Close);

    // Live re-verification of the untouched APK: clean.
    let evidence = reverify(
        &fixture.apk_path,
        &fixture.image,
        &fixture.certificate,
        &fixture.package,
        ModuleResponse::Close,
    );
    assert_eq!(evidence.check, R6Check::Reverify);
    assert!(evidence.clean, "evidence: {evidence:?}");
    assert!(evidence.checks_total > 0);
    assert_eq!(evidence.checks_passed, evidence.checks_total);
    assert_eq!(evidence.failures, Vec::<String>::new());
    assert_eq!(evidence.response, ModuleResponse::Close);
}

#[test]
fn tampered_artifact_fails_reverification_with_recorded_failure() {
    let key = SigningKey::from_bytes(&[71; 32]);
    let mut tampered = RESOURCE.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let fixture = fixture(
        "tampered-artifact",
        r6_applied(ModuleResponse::Notify),
        &tampered,
        &key,
    );

    let evidence = reverify(
        &fixture.apk_path,
        &fixture.image,
        &fixture.certificate,
        &fixture.package,
        ModuleResponse::Notify,
    );
    assert_eq!(evidence.check, R6Check::Reverify);
    assert!(!evidence.clean, "evidence: {evidence:?}");
    assert_eq!(evidence.checks_total, 0);
    assert_eq!(evidence.checks_passed, 0);
    assert_eq!(
        evidence.failures,
        ["live integrity re-verification failed".to_owned()]
    );
    assert_eq!(evidence.response, ModuleResponse::Notify);
}

#[test]
fn guard_signed_by_wrong_key_fails_reverification() {
    let wrong = SigningKey::from_bytes(&[72; 32]);
    let fixture = fixture(
        "wrong-key",
        r6_applied(ModuleResponse::Close),
        RESOURCE,
        &wrong,
    );

    let evidence = reverify(
        &fixture.apk_path,
        &fixture.image,
        &fixture.certificate,
        &fixture.package,
        ModuleResponse::Close,
    );
    assert!(!evidence.clean, "evidence: {evidence:?}");
    assert_eq!(
        evidence.failures,
        ["live integrity re-verification failed".to_owned()]
    );
}

#[test]
fn manifest_without_r6_exposes_no_live_verification() {
    let key = SigningKey::from_bytes(&[71; 32]);
    let fixture = fixture(
        "no-r6",
        vec![AppliedModule::new(
            "o2".to_owned(),
            2,
            ModuleResponse::LogOnly,
        )],
        RESOURCE,
        &key,
    );

    let guard = RuntimeApkGuard::verify(
        &fixture.apk_path,
        &fixture.image,
        &fixture.certificate,
        &fixture.package,
    )
    .expect("startup guard verifies");
    assert_eq!(guard.r6_response, None);
}

/// Minimal stored-entry (method 0) ZIP writer: local headers,
/// central directory, EOCD. No `zip` crate in the lockfile, and
/// the reader side handles stored entries.
fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = u32::try_from(out.len()).expect("offset fits u32");
        let crc = crc32_ieee(data);
        let size = u32::try_from(data.len()).expect("size fits u32");
        let name_len = u16::try_from(name.len()).expect("name fits u16");

        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0_u16.to_le_bytes()); // flags
        out.extend_from_slice(&0_u16.to_le_bytes()); // method: stored
        out.extend_from_slice(&0_u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0_u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // extra len
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        central.extend_from_slice(&20_u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20_u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0_u16.to_le_bytes()); // flags
        central.extend_from_slice(&0_u16.to_le_bytes()); // method: stored
        central.extend_from_slice(&0_u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0_u16.to_le_bytes()); // mod date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0_u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0_u16.to_le_bytes()); // disk number
        central.extend_from_slice(&0_u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0_u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let central_offset = u32::try_from(out.len()).expect("central offset fits u32");
    let central_size = u32::try_from(central.len()).expect("central size fits u32");
    let count = u16::try_from(entries.len()).expect("count fits u16");
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0_u16.to_le_bytes()); // central disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // comment len
    out
}

fn build_test_dex(class_descriptor: &str, method_name: &str) -> Vec<u8> {
    let strings = [
        class_descriptor,
        "Ljava/lang/Object;",
        "V",
        method_name,
        "Main.java",
    ];

    let string_ids_off = DEX_HEADER_SIZE;
    let type_ids_off = string_ids_off + len_u32(strings.len()) * 4;
    let proto_ids_off = type_ids_off + 3 * 4;
    let method_ids_off = proto_ids_off + 12;
    let class_defs_off = method_ids_off + 8;
    let data_off = class_defs_off + 32;

    let mut bytes = vec![0_u8; usize::try_from(data_off).expect("data offset fits usize")];
    let mut string_offsets = Vec::with_capacity(strings.len());

    for value in strings {
        string_offsets.push(len_u32(bytes.len()));
        write_uleb128(&mut bytes, len_u32(value.encode_utf16().count()));
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
    }

    while bytes.len() % 4 != 0 {
        bytes.push(0);
    }

    let code_off = len_u32(bytes.len());
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 1);
    push_u16(&mut bytes, 0x000e);

    let class_data_off = len_u32(bytes.len());
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 1);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0x0009);
    write_uleb128(&mut bytes, code_off);

    let file_size = len_u32(bytes.len());
    bytes[0..8].copy_from_slice(b"dex\n035\0");
    put_u32(&mut bytes, 32, file_size);
    put_u32(&mut bytes, 36, DEX_HEADER_SIZE);
    put_u32(&mut bytes, 40, DEX_ENDIAN_CONSTANT);
    put_u32(&mut bytes, 44, 0);
    put_u32(&mut bytes, 48, 0);
    put_u32(&mut bytes, 52, 0);
    put_u32(&mut bytes, 56, len_u32(strings.len()));
    put_u32(&mut bytes, 60, string_ids_off);
    put_u32(&mut bytes, 64, 3);
    put_u32(&mut bytes, 68, type_ids_off);
    put_u32(&mut bytes, 72, 1);
    put_u32(&mut bytes, 76, proto_ids_off);
    put_u32(&mut bytes, 80, 0);
    put_u32(&mut bytes, 84, 0);
    put_u32(&mut bytes, 88, 1);
    put_u32(&mut bytes, 92, method_ids_off);
    put_u32(&mut bytes, 96, 1);
    put_u32(&mut bytes, 100, class_defs_off);
    put_u32(&mut bytes, 104, file_size - data_off);
    put_u32(&mut bytes, 108, data_off);

    for (index, offset) in string_offsets.iter().enumerate() {
        put_u32(
            &mut bytes,
            usize::try_from(string_ids_off).expect("string table offset") + index * 4,
            *offset,
        );
    }

    let type_base = usize::try_from(type_ids_off).expect("type table offset");
    put_u32(&mut bytes, type_base, 0);
    put_u32(&mut bytes, type_base + 4, 1);
    put_u32(&mut bytes, type_base + 8, 2);

    let proto_base = usize::try_from(proto_ids_off).expect("proto offset");
    put_u32(&mut bytes, proto_base, 2);
    put_u32(&mut bytes, proto_base + 4, 2);
    put_u32(&mut bytes, proto_base + 8, 0);

    let method_base = usize::try_from(method_ids_off).expect("method offset");
    put_u16(&mut bytes, method_base, 0);
    put_u16(&mut bytes, method_base + 2, 0);
    put_u32(&mut bytes, method_base + 4, 3);

    let class_base = usize::try_from(class_defs_off).expect("class offset");
    put_u32(&mut bytes, class_base, 0);
    put_u32(&mut bytes, class_base + 4, 1);
    put_u32(&mut bytes, class_base + 8, 1);
    put_u32(&mut bytes, class_base + 12, 0);
    put_u32(&mut bytes, class_base + 16, 4);
    put_u32(&mut bytes, class_base + 20, 0);
    put_u32(&mut bytes, class_base + 24, class_data_off);
    put_u32(&mut bytes, class_base + 28, 0);

    refresh_integrity(&mut bytes).expect("refresh DEX integrity");
    bytes
}

fn len_u32(value: usize) -> u32 {
    u32::try_from(value).expect("fixture length fits u32")
}

fn write_uleb128(output: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = u8::try_from(value & 0x7f).expect("ULEB chunk fits u8");
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        output.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn push_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(output: &mut [u8], offset: usize, value: u32) {
    output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u16(output: &mut [u8], offset: usize, value: u16) {
    output[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

/// Regression: a guarded entry larger than 64 MiB must verify.
///
/// A native container asset aggregates every sealed library of one
/// ABI into a single entry — `GhostNexoraVPN` 1.0.84's arm64-v8a
/// libraries total ~83.5 MiB (each library individually under the
/// 64 MiB single-library bound). `RuntimeApkGuard::verify` capped
/// every entry read at 64 MiB, so a Maximum-protected build of
/// that APK failed its own integrity graph after signing ("signed
/// final APK failed its actual integrity graph"), and the same
/// check would have failed at startup on device. The per-entry
/// cap is now the shared guard budget; the decoded total and
/// every digest are still verified, as the tampered case proves.
#[test]
fn guarded_entry_larger_than_64_mib_verifies_and_tampering_still_fails() {
    let key = SigningKey::from_bytes(&[71; 32]);
    // Just past the old 64 MiB entry cap.
    let container: Vec<u8> = vec![0x5a; 64 * 1024 * 1024 + 12_345];

    let clean = large_entry_fixture("large-entry-clean", &container, &container, &key);
    let guard = RuntimeApkGuard::verify(
        &clean.apk_path,
        &clean.image,
        &clean.certificate,
        &clean.package,
    )
    .expect("guard with a >64 MiB container entry verifies");
    assert!(guard.checks_verified > 0);

    let mut tampered = container.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let tampered_fixture = large_entry_fixture("large-entry-tampered", &container, &tampered, &key);
    assert!(
        RuntimeApkGuard::verify(
            &tampered_fixture.apk_path,
            &tampered_fixture.image,
            &tampered_fixture.certificate,
            &tampered_fixture.package,
        )
        .is_err(),
        "a tampered >64 MiB entry must still fail the integrity graph"
    );
}

/// Like `fixture`, but the single artifact is a native-container
/// entry: the manifest hashes `manifest_bytes`, the APK ships
/// `shipped_bytes` (tamper by passing different bytes).
fn large_entry_fixture(
    name: &str,
    manifest_bytes: &[u8],
    shipped_bytes: &[u8],
    guard_key: &SigningKey,
) -> Fixture {
    const CONTAINER: &str = "assets/nexora-shield/native/native-arm64-v8a.dat";
    let dex_bytes = build_test_dex("Ldev/nexora/integrity/Main;", "run");
    let certificate_binding =
        CertificateBinding::new(CertificatePolicy::ExactCurrent, [signer()], [])
            .expect("certificate binding");
    let package_binding = PackageBinding::new(APP_ID, 42, None).expect("package binding");
    let dex = DexIntegrity::build("classes.dex", &dex_bytes, DEFAULT_DEX_CHUNK_BYTES)
        .expect("DEX integrity");
    let container_integrity =
        ArtifactIntegrity::build(CONTAINER, ArtifactKind::Resource, manifest_bytes)
            .expect("container integrity");
    let manifest = IntegrityManifest::build(IntegrityManifestInput {
        build_id: BUILD_ID.into(),
        certificate: certificate_binding,
        package: package_binding,
        dex_files: vec![dex],
        artifacts: vec![container_integrity],
        distribution: DistributionConfig::new(b"r6-distribution-seed".to_vec(), 5, 2),
        response_policy: ResponsePolicy::default(),
        applied_modules: Vec::new(),
        validation_mode: ValidationMode::Local,
        signed_libraries: Vec::new(),
        watchdog_interval_seconds: 0,
        region_interval_seconds: 0,
    })
    .expect("integrity manifest");
    let runtime_policy = serde_json::to_vec(&PolicySpec::default()).expect("runtime policy");
    let payload = ApkGuardPayload {
        schema: 1,
        manifest,
        runtime_policy: runtime_policy.clone(),
    };
    let image = fixture_image(&runtime_policy);
    let (guard_path, guard_bytes) = sealed_guard(&payload, guard_key, &image);

    let apk = stored_zip(&[
        (guard_path.as_str(), &guard_bytes),
        ("classes.dex", &dex_bytes),
        (CONTAINER, shipped_bytes),
    ]);
    let apk_path =
        std::env::temp_dir().join(format!("nexora-r6-{name}-{}.apk", std::process::id()));
    std::fs::write(&apk_path, apk).expect("write fixture APK");

    Fixture {
        apk_path,
        image,
        certificate: CertificateObservation::new([signer()], []).expect("certificate observation"),
        package: PackageObservation::new(APP_ID, 42, None).expect("package observation"),
    }
}

#[test]
fn legacy_plaintext_guard_is_rejected_no_downgrade() {
    // A validly signed plaintext guard at the legacy revealing
    // path must fail startup verification: EncryptedOnly, opaque
    // name, no fallback.
    let key = SigningKey::from_bytes(&[71; 32]);
    let fixture = fixture_legacy_guard("legacy-guard", &key);
    assert!(
        RuntimeApkGuard::verify(
            &fixture.apk_path,
            &fixture.image,
            &fixture.certificate,
            &fixture.package,
        )
        .is_err(),
        "legacy plaintext guard must be rejected"
    );
    let evidence = reverify(
        &fixture.apk_path,
        &fixture.image,
        &fixture.certificate,
        &fixture.package,
        ModuleResponse::Close,
    );
    assert!(!evidence.clean);
}
