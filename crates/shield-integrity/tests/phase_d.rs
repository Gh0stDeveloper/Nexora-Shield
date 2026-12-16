#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_dex::{refresh_integrity, DEX_ENDIAN_CONSTANT, DEX_HEADER_SIZE};
use nexora_shield_integrity::{
    AppliedModule, ArtifactIntegrity, ArtifactKind, CertificateBinding, CertificateObservation,
    CertificatePolicy, DexIntegrity, DistributionConfig, DistributionPlan, IntegrityEvidence,
    IntegrityManifest, IntegrityManifestInput, IntegrityResponse, IntegritySeverity,
    IntegrityVerifier, ModuleResponse, PackageBinding, PackageObservation, ResponsePolicy,
    Sha256Digest, ValidationMode, DEFAULT_DEX_CHUNK_BYTES,
};
use std::collections::BTreeMap;

fn signer_a() -> Sha256Digest {
    Sha256Digest::of(b"phase-d-signer-a")
}

fn signer_b() -> Sha256Digest {
    Sha256Digest::of(b"phase-d-signer-b")
}

fn manifest_and_evidence() -> (IntegrityManifest, IntegrityEvidence) {
    let certificate = CertificateBinding::new(CertificatePolicy::ExactCurrent, [signer_a()], [])
        .expect("certificate binding");
    let package = PackageBinding::new("dev.nexora.integrity", 42, None).expect("package binding");

    let dex_bytes = build_test_dex("Ldev/nexora/integrity/Main;", "run");
    let dex = DexIntegrity::build("classes.dex", &dex_bytes, DEFAULT_DEX_CHUNK_BYTES)
        .expect("DEX integrity");

    let resource_bytes = br#"{"endpoint":"https://example.invalid/api"}"#.to_vec();
    let native_bytes = b"ELFphase-d-native-fixture".to_vec();
    let resource = ArtifactIntegrity::build(
        "assets/config.json",
        ArtifactKind::Resource,
        &resource_bytes,
    )
    .expect("resource integrity");
    let native = ArtifactIntegrity::build(
        "lib/arm64-v8a/libnexora.so",
        ArtifactKind::Native,
        &native_bytes,
    )
    .expect("native integrity");

    let manifest = IntegrityManifest::build(IntegrityManifestInput {
        build_id: "phase-d-build".into(),
        certificate,
        package,
        dex_files: vec![dex],
        artifacts: vec![resource, native],
        distribution: DistributionConfig::new(b"phase-d-distribution-seed".to_vec(), 5, 2),
        response_policy: ResponsePolicy::default(),
        applied_modules: Vec::new(),
        validation_mode: ValidationMode::Local,
        signed_libraries: Vec::new(),
        watchdog_interval_seconds: 0,
        region_interval_seconds: 0,
    })
    .expect("integrity manifest");

    let certificate =
        CertificateObservation::new([signer_a()], []).expect("certificate observation");
    let package =
        PackageObservation::new("dev.nexora.integrity", 42, None).expect("package observation");
    let dex_files = BTreeMap::from([("classes.dex".to_owned(), dex_bytes)]);
    let artifacts = BTreeMap::from([
        ("assets/config.json".to_owned(), resource_bytes),
        ("lib/arm64-v8a/libnexora.so".to_owned(), native_bytes),
    ]);

    (
        manifest,
        IntegrityEvidence {
            certificate,
            package,
            dex_files,
            artifacts,
        },
    )
}

#[test]
fn d1_certificate_binding_detects_resign_and_accepts_configured_lineage() {
    let exact = CertificateBinding::new(CertificatePolicy::ExactCurrent, [signer_a()], [])
        .expect("exact binding");
    let original = CertificateObservation::new([signer_a()], []).expect("original observation");
    let resigned = CertificateObservation::new([signer_b()], []).expect("resigned observation");

    assert!(exact.verify(&original).matched);
    assert!(!exact.verify(&resigned).matched);

    let lineage = CertificateBinding::new(CertificatePolicy::CurrentOrLineage, [signer_a()], [])
        .expect("lineage binding");
    let rotated =
        CertificateObservation::new([signer_b()], [signer_a()]).expect("rotated observation");
    assert!(lineage.verify(&rotated).matched);
}

#[test]
fn d2_package_binding_is_exact_for_name_version_and_split() {
    let binding = PackageBinding::new("dev.nexora.integrity", 42, None).expect("package binding");
    let same = PackageObservation::new("dev.nexora.integrity", 42, None).expect("same package");
    let wrong_version =
        PackageObservation::new("dev.nexora.integrity", 43, None).expect("wrong version");
    let wrong_package = PackageObservation::new("dev.other.app", 42, None).expect("wrong package");

    assert!(binding.verify(&same).matched);
    assert!(!binding.verify(&wrong_version).matched);
    assert!(!binding.verify(&wrong_package).matched);
}

#[test]
fn d3_dex_regions_detect_local_patch_without_relying_on_one_digest() {
    let bytes = build_test_dex("Ldev/nexora/integrity/Main;", "run");
    let integrity = DexIntegrity::build("classes.dex", &bytes, 32).expect("DEX integrity");
    assert!(integrity.regions.len() >= 4);

    let clean = integrity.verify(&bytes).expect("clean verification");
    assert!(clean.iter().all(|check| check.matched));

    let mut patched = bytes.clone();
    let index = patched.len() - 1;
    patched[index] ^= 0x01;
    let checks = integrity.verify(&patched).expect("patched verification");
    assert!(checks.iter().any(|check| !check.matched));
    assert!(checks
        .iter()
        .filter(|check| check.label.starts_with("data:"))
        .any(|check| !check.matched));
}

#[test]
fn d4_resource_integrity_detects_content_replacement() {
    let expected = ArtifactIntegrity::build(
        "assets/config.json",
        ArtifactKind::Resource,
        b"trusted-resource",
    )
    .expect("resource");
    assert!(
        expected
            .verify(b"trusted-resource")
            .expect("verify clean")
            .matched
    );
    assert!(
        !expected
            .verify(b"patched-resource")
            .expect("verify patch")
            .matched
    );
}

#[test]
fn d5_native_integrity_detects_library_replacement() {
    let expected = ArtifactIntegrity::build(
        "lib/arm64-v8a/libnexora.so",
        ArtifactKind::Native,
        b"ELForiginal-native",
    )
    .expect("native");
    assert!(
        expected
            .verify(b"ELForiginal-native")
            .expect("verify clean")
            .matched
    );
    assert!(
        !expected
            .verify(b"ELFpatched-native")
            .expect("verify patch")
            .matched
    );
}

#[test]
fn d6_integrity_graph_is_certificate_rooted_and_manifest_is_self_consistent() {
    let (manifest, _) = manifest_and_evidence();
    manifest.validate().expect("manifest valid");
    assert!(!manifest.graph.nodes.is_empty(), "graph contains nodes");

    let json = manifest.to_json_pretty().expect("manifest JSON");
    let round_trip = IntegrityManifest::from_json(&json).expect("manifest parse");
    assert_eq!(round_trip, manifest);

    let mut value: serde_json::Value = serde_json::from_str(&json).expect("JSON value");
    value["artifacts"][0]["digest"] =
        serde_json::Value::String(Sha256Digest::of(b"forged").to_string());
    let tampered = serde_json::to_string(&value).expect("tampered JSON");
    assert!(IntegrityManifest::from_json(&tampered).is_err());
}

#[test]
fn d7_distributed_checks_cover_each_node_with_configured_redundancy() {
    let (manifest, _) = manifest_and_evidence();
    manifest
        .distribution
        .validate(&manifest.graph)
        .expect("distribution valid");

    let different =
        DistributionPlan::compile(&manifest.graph, b"different-distribution-seed", 5, 2)
            .expect("different plan");

    assert_ne!(
        manifest.distribution.seed_fingerprint,
        different.seed_fingerprint
    );
    assert_ne!(manifest.distribution.checks, different.checks);

    for check in &manifest.distribution.checks {
        assert!(manifest
            .distribution
            .nodes_for_check(check.check_id)
            .is_some());
    }
}

#[test]
fn d8_response_api_denies_sensitive_operation_for_critical_tamper() {
    let (manifest, mut evidence) = manifest_and_evidence();
    let clean = IntegrityVerifier::verify_all(&manifest, &evidence).expect("clean verdict");
    assert!(clean.clean);
    assert_eq!(clean.severity, IntegritySeverity::Info);
    assert_eq!(clean.response, IntegrityResponse::Continue);

    evidence
        .artifacts
        .get_mut("lib/arm64-v8a/libnexora.so")
        .expect("native evidence")
        .push(0xff);
    let tampered = IntegrityVerifier::verify_all(&manifest, &evidence).expect("tampered verdict");
    assert!(!tampered.clean);
    assert_eq!(tampered.severity, IntegritySeverity::Critical);
    assert_eq!(tampered.response, IntegrityResponse::DenySensitiveOperation);
}

#[test]
fn d9_resign_evidence_is_critical_even_when_payload_is_unchanged() {
    let (manifest, mut evidence) = manifest_and_evidence();
    evidence.certificate = CertificateObservation::new([signer_b()], []).expect("new signer");

    let verdict = IntegrityVerifier::verify_all(&manifest, &evidence).expect("re-sign verdict");
    assert!(!verdict.clean);
    assert_eq!(verdict.severity, IntegritySeverity::Critical);
    assert!(verdict
        .failures
        .iter()
        .any(|failure| failure.label == "signing-certificate"));
}

#[test]
fn d10_patch_and_repack_variants_are_detected_and_distributed_checks_fail() {
    let (manifest, mut evidence) = manifest_and_evidence();

    evidence.package =
        PackageObservation::new("dev.nexora.repacked", 42, None).expect("repacked package");
    evidence
        .dex_files
        .get_mut("classes.dex")
        .expect("DEX evidence")[20] ^= 0x40;
    evidence
        .artifacts
        .get_mut("assets/config.json")
        .expect("resource evidence")[0] ^= 0x01;

    let full = IntegrityVerifier::verify_all(&manifest, &evidence).expect("full verdict");
    assert!(!full.clean);
    assert!(full.failures.len() >= 3);

    let failing_distributed = manifest
        .distribution
        .checks
        .iter()
        .filter_map(|check| {
            IntegrityVerifier::verify_check(&manifest, &evidence, check.check_id)
                .ok()
                .filter(|verdict| !verdict.clean)
        })
        .count();
    assert!(failing_distributed >= 2);
}

#[test]
fn missing_artifact_and_missing_dex_are_fail_closed() {
    let (manifest, mut evidence) = manifest_and_evidence();
    evidence.dex_files.clear();
    evidence.artifacts.clear();

    let verdict =
        IntegrityVerifier::verify_all(&manifest, &evidence).expect("missing evidence verdict");
    assert!(!verdict.clean);
    assert_eq!(verdict.response, IntegrityResponse::DenySensitiveOperation);
    assert!(verdict.failures.len() > 2);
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

fn put_u16(output: &mut [u8], offset: usize, value: u16) {
    output[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(output: &mut [u8], offset: usize, value: u32) {
    output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn detached_apk_guard_authenticates_graph_and_policy_with_independent_public_key() {
    use ed25519_dalek::SigningKey;
    use nexora_shield_integrity::{apk_guard_path, ApkGuardPayload, SignedApkGuard};
    let (manifest, _) = manifest_and_evidence();
    let payload = ApkGuardPayload {
        schema: 1,
        manifest,
        runtime_policy: b"bound policy".to_vec(),
    };
    let key = SigningKey::from_bytes(&[71; 32]);
    let signed = SignedApkGuard::sign(&payload, &key).expect("sign");
    assert_eq!(
        SignedApkGuard::verify(&signed, &key.verifying_key().to_bytes()).expect("verify"),
        payload
    );
    let wrong = SigningKey::from_bytes(&[72; 32]);
    assert!(SignedApkGuard::verify(&signed, &wrong.verifying_key().to_bytes()).is_err());
    let mut json: serde_json::Value = serde_json::from_slice(&signed).expect("json");
    let byte = json["payload"][10].as_u64().expect("byte");
    json["payload"][10] = serde_json::json!(byte ^ 1);
    assert!(SignedApkGuard::verify(
        &serde_json::to_vec(&json).expect("encode"),
        &key.verifying_key().to_bytes()
    )
    .is_err());
    let mut circular = payload;
    circular.manifest.artifacts[0].path = apk_guard_path();
    assert!(SignedApkGuard::sign(&circular, &key).is_err());
    assert!(SignedApkGuard::verify(
        &vec![0; 4 * 1024 * 1024 + 1],
        &key.verifying_key().to_bytes()
    )
    .is_err());
}

#[test]
fn certificate_digest_parser_rejects_non_ascii_without_panicking() {
    use std::str::FromStr;
    assert!(Sha256Digest::from_str(&format!("a{}b", "é".repeat(31))).is_err());
}

#[test]
fn diversified_certificate_tree_preserves_every_binding_and_executes_all_checks() {
    use nexora_shield_integrity::{
        IntegrityEdge, IntegrityGraph, IntegrityNodeKind, ManifestTopology,
    };
    let (manifest, evidence) = manifest_and_evidence();
    let certificate = manifest
        .graph
        .nodes
        .iter()
        .find(|n| n.kind == IntegrityNodeKind::Certificate)
        .expect("certificate")
        .id;
    let package = manifest
        .graph
        .nodes
        .iter()
        .find(|n| n.kind == IntegrityNodeKind::Package)
        .expect("package")
        .id;
    let mut parent = package;
    let mut edges = vec![IntegrityEdge {
        from: certificate,
        to: package,
    }];
    for node in manifest
        .graph
        .nodes
        .iter()
        .filter(|n| n.id != certificate && n.id != package)
    {
        edges.push(IntegrityEdge {
            from: parent,
            to: node.id,
        });
        parent = node.id;
    }
    let graph =
        IntegrityGraph::from_parts(manifest.graph.nodes.clone(), edges).expect("tree graph");
    let tree = manifest
        .clone()
        .with_certificate_tree(
            graph,
            &DistributionConfig::new(b"private tree distribution", 5, 2),
        )
        .expect("tree manifest");
    assert_eq!(tree.topology, ManifestTopology::CertificateTree);
    assert_ne!(tree.graph, manifest.graph);
    assert_eq!(tree.graph.nodes, manifest.graph.nodes);
    assert!(
        IntegrityVerifier::verify_all(&tree, &evidence)
            .expect("all checks")
            .clean
    );
    let encoded = tree.to_json_pretty().expect("serialize tree");
    assert_eq!(
        IntegrityManifest::from_json(&encoded).expect("parse tree"),
        tree
    );
    let mut canonical_label = tree.clone();
    canonical_label.topology = ManifestTopology::Canonical;
    assert!(canonical_label.validate().is_err());
    let legacy = manifest.to_json_pretty().expect("canonical JSON");
    assert!(!legacy.contains("\"topology\""));
    assert_eq!(
        IntegrityManifest::from_json(&legacy).expect("legacy parse"),
        manifest
    );
    let mut forged_binding = tree.clone();
    forged_binding.graph.nodes[0].expected = Sha256Digest::of(b"forged binding");
    forged_binding.graph = IntegrityGraph::from_parts(
        forged_binding.graph.nodes.clone(),
        forged_binding.graph.edges.clone(),
    )
    .expect("well formed forged graph");
    assert!(forged_binding.validate().is_err());
    let mut corrupted = evidence;
    corrupted
        .artifacts
        .values_mut()
        .next()
        .expect("artifact")
        .push(1);
    assert!(
        !IntegrityVerifier::verify_all(&tree, &corrupted)
            .expect("actual tamper")
            .clean
    );
}

#[test]
fn integrity_graph_rejects_disconnected_cycles_and_tree_rejects_certificate_branching() {
    use nexora_shield_integrity::{IntegrityEdge, IntegrityGraph, IntegrityNodeKind};
    let (manifest, _) = manifest_and_evidence();
    let nodes = &manifest.graph.nodes;
    let cert = nodes
        .iter()
        .find(|n| n.kind == IntegrityNodeKind::Certificate)
        .expect("certificate")
        .id;
    let package = nodes
        .iter()
        .find(|n| n.kind == IntegrityNodeKind::Package)
        .expect("package")
        .id;
    let others = nodes
        .iter()
        .filter(|n| n.id != cert && n.id != package)
        .map(|n| n.id)
        .collect::<Vec<_>>();
    let (a, b) = (others[0], others[1]);
    let mut edges = manifest.graph.edges.clone();
    edges.retain(|e| e.to != a && e.to != b);
    edges.extend([
        IntegrityEdge { from: a, to: b },
        IntegrityEdge { from: b, to: a },
    ]);
    assert!(IntegrityGraph::from_parts(nodes.clone(), edges).is_err());
    let mut edges = manifest.graph.edges.clone();
    edges.retain(|e| e.to != a);
    edges.push(IntegrityEdge { from: cert, to: a });
    let branching = IntegrityGraph::from_parts(nodes.clone(), edges).expect("valid rooted DAG");
    assert!(manifest
        .clone()
        .with_certificate_tree(branching, &DistributionConfig::new(b"seed", 5, 2))
        .is_err());
    let mut edges = manifest.graph.edges.clone();
    edges.push(IntegrityEdge { from: cert, to: a });
    let dag = IntegrityGraph::from_parts(nodes.clone(), edges)
        .expect("multiple parent DAG remains supported");
    assert!(manifest
        .with_certificate_tree(dag, &DistributionConfig::new(b"seed", 5, 2))
        .is_err());
}

/// Round 11 Fase 1: `guard.v1` records the applied modules and
/// the validation mode, round-trips through JSON, rejects
/// duplicate module ids, and stays backward compatible — a
/// pre-Fase-1 manifest (no `applied_modules` / `validation_mode`
/// fields) parses with an empty module list and `local` mode.
#[test]
fn fase1_applied_modules_round_trip_and_backward_compat() {
    let (mut manifest, _) = manifest_and_evidence();
    manifest.applied_modules = vec![
        AppliedModule::new("o1".to_owned(), 1, ModuleResponse::LogOnly),
        AppliedModule::new("m4".to_owned(), 1, ModuleResponse::Close),
    ];
    manifest.validation_mode = ValidationMode::Mixed;
    let json = manifest.to_json_pretty().expect("manifest JSON");
    let round_trip = IntegrityManifest::from_json(&json).expect("manifest parse");
    assert_eq!(round_trip.applied_modules, manifest.applied_modules);
    assert_eq!(round_trip.validation_mode, ValidationMode::Mixed);
    assert_eq!(round_trip.applied_modules[0].id, "o1");
    assert_eq!(
        round_trip.applied_modules[1].response,
        ModuleResponse::Close
    );

    // Duplicate module ids are rejected on parse.
    let mut duplicate = manifest.clone();
    duplicate.applied_modules.push(AppliedModule::new(
        "o1".to_owned(),
        1,
        ModuleResponse::Notify,
    ));
    let duplicate_json = serde_json::to_string(&duplicate).expect("duplicate JSON");
    assert!(IntegrityManifest::from_json(&duplicate_json).is_err());

    // Pre-Fase-1 JSON: the two fields are absent, defaults apply.
    let (plain, _) = manifest_and_evidence();
    let plain_json = plain.to_json_pretty().expect("plain manifest JSON");
    assert!(!plain_json.contains("applied_modules"));
    assert!(!plain_json.contains("validation_mode"));
    let parsed = IntegrityManifest::from_json(&plain_json).expect("plain manifest parse");
    assert_eq!(parsed.applied_modules.len(), 0);
    assert_eq!(parsed.validation_mode, ValidationMode::Local);
}

/// Fase 1 Grupo 2 (R3): `guard.v1` records the signed native
/// library basenames, round-trips them, rejects duplicates and
/// non-basename entries, and stays backward compatible — a
/// pre-Grupo-2 manifest (no `signed_libraries` field) parses
/// with an empty list and serializes without the field.
#[test]
fn grupo2_signed_libraries_round_trip_and_backward_compat() {
    let (mut manifest, _) = manifest_and_evidence();
    manifest.signed_libraries = vec!["libfoo.so".to_owned(), "libnexora_runtime.so".to_owned()];
    let json = manifest.to_json_pretty().expect("manifest JSON");
    let round_trip = IntegrityManifest::from_json(&json).expect("manifest parse");
    assert_eq!(round_trip.signed_libraries, manifest.signed_libraries);

    let mut duplicate = manifest.clone();
    duplicate.signed_libraries.push("libfoo.so".to_owned());
    let duplicate_json = serde_json::to_string(&duplicate).expect("duplicate JSON");
    assert!(IntegrityManifest::from_json(&duplicate_json).is_err());

    let mut path = manifest.clone();
    path.signed_libraries = vec!["lib/arm64-v8a/libfoo.so".to_owned()];
    let path_json = serde_json::to_string(&path).expect("path JSON");
    assert!(IntegrityManifest::from_json(&path_json).is_err());

    let (plain, _) = manifest_and_evidence();
    let plain_json = plain.to_json_pretty().expect("plain manifest JSON");
    assert!(!plain_json.contains("signed_libraries"));
    let parsed = IntegrityManifest::from_json(&plain_json).expect("plain manifest parse");
    assert_eq!(parsed.signed_libraries.len(), 0);
}

/// Fase 1 Grupo 3 (M1): the watchdog interval round-trips
/// through guard.v1 and stays backward compatible — a
/// pre-Grupo-3 manifest (no `watchdog_interval_seconds`)
/// parses as 0 (runtime default) and serializes without the
/// field.
#[test]
fn grupo3_watchdog_interval_round_trip_and_backward_compat() {
    let (mut manifest, _) = manifest_and_evidence();
    manifest.watchdog_interval_seconds = 10;
    manifest.region_interval_seconds = 30;
    let json = manifest.to_json_pretty().expect("manifest JSON");
    assert!(json.contains("watchdog_interval_seconds"));
    let round_trip = IntegrityManifest::from_json(&json).expect("manifest parse");
    assert_eq!(round_trip.watchdog_interval_seconds, 10);
    assert!(json.contains("region_interval_seconds"));
    assert_eq!(round_trip.region_interval_seconds, 30);

    let (plain, _) = manifest_and_evidence();
    let plain_json = plain.to_json_pretty().expect("plain manifest JSON");
    assert!(!plain_json.contains("watchdog_interval_seconds"));
    let parsed = IntegrityManifest::from_json(&plain_json).expect("plain manifest parse");
    assert_eq!(parsed.watchdog_interval_seconds, 0);
    assert!(!plain_json.contains("region_interval_seconds"));
    assert_eq!(parsed.region_interval_seconds, 0);
}

#[test]
fn verify_with_streaming_matches_verify_all_and_pulls_one_entry_at_a_time() {
    let (manifest, evidence) = manifest_and_evidence();
    let expected = IntegrityVerifier::verify_all(&manifest, &evidence).expect("verify_all");
    assert!(expected.clean);

    // The streaming closure serves each entry from the same bytes
    // and records the pull order: every guarded entry exactly
    // once, nothing else, so the runtime can decode-and-drop one
    // entry at a time instead of holding the whole payload.
    let mut pulled: Vec<String> = Vec::new();
    let streamed = IntegrityVerifier::verify_with(
        &manifest,
        &evidence.certificate,
        &evidence.package,
        &mut |name| {
            pulled.push(name.to_owned());
            evidence
                .dex_files
                .get(name)
                .or_else(|| evidence.artifacts.get(name))
                .cloned()
        },
    )
    .expect("verify_with");
    assert_eq!(streamed, expected);
    pulled.sort();
    assert_eq!(
        pulled,
        vec![
            "assets/config.json".to_owned(),
            "classes.dex".to_owned(),
            "lib/arm64-v8a/libnexora.so".to_owned(),
        ]
    );

    // A closure that cannot produce an entry (missing, or past
    // its decoded budget) fails closed with the same verdict
    // shape as missing evidence, never a clean pass.
    let starved = IntegrityVerifier::verify_with(
        &manifest,
        &evidence.certificate,
        &evidence.package,
        &mut |_| None,
    )
    .expect("verify_with starved");
    assert!(!starved.clean);
    assert_eq!(starved.checks_total, expected.checks_total);
    assert!(starved.checks_passed < starved.checks_total);
}

#[test]
#[allow(clippy::too_many_lines)]
fn encrypted_guard_round_trips_hides_manifest_and_fails_closed() {
    use ed25519_dalek::SigningKey;
    use nexora_shield_crypto::{
        derive_asset_name_key, is_opaque_asset_path, BuildIdentity, KeySchedule,
    };
    use nexora_shield_integrity::{
        apk_guard_path, apk_guard_path_opaque, is_encrypted_guard, ApkGuardPayload,
        GuardEnvelopePolicy, SignedApkGuard,
    };
    let (manifest, _) = manifest_and_evidence();
    let payload = ApkGuardPayload {
        schema: 1,
        manifest,
        runtime_policy: b"bound policy".to_vec(),
    };
    let signing = SigningKey::from_bytes(&[71; 32]);
    let pinned = signing.verifying_key().to_bytes();
    let identity = BuildIdentity::new("dev.nexora.integrity", "phase-d-build").expect("identity");
    let name_key =
        derive_asset_name_key(b"per-build constants, phase-d", &identity).expect("name key");
    let guard_path = apk_guard_path_opaque(&name_key, &identity);
    assert!(is_opaque_asset_path(&guard_path));
    assert_ne!(guard_path, apk_guard_path());
    for revealing in ["guard", "nexora", "shield", "dex", "class"] {
        assert!(
            !guard_path.contains(revealing),
            "{guard_path} reveals {revealing}"
        );
    }
    // Root as the server would deliver it (crypto contract only;
    // transport/attestation are the server's scope).
    let schedule =
        KeySchedule::from_delivered_root(&zeroize::Zeroizing::new([0x42_u8; 32]), identity.clone())
            .expect("schedule");

    let sealed = SignedApkGuard::sign_encrypted(&payload, &signing, &schedule, &guard_path)
        .expect("sign encrypted");
    assert!(is_encrypted_guard(&sealed));
    // Nothing of the manifest is readable in the stored bytes.
    for needle in [
        b"dev.nexora.integrity".as_slice(),
        b"phase-d-build",
        b"classes.dex",
        b"assets/config.json",
        b"applied_modules",
        b"bound policy",
        guard_path.as_bytes(),
    ] {
        assert!(
            !sealed.windows(needle.len()).any(|w| w == needle),
            "encrypted guard leaks {needle:?}"
        );
    }
    assert_eq!(
        SignedApkGuard::verify_encrypted(&sealed, &pinned, &schedule, &guard_path)
            .expect("verify encrypted"),
        payload
    );
    assert_eq!(
        SignedApkGuard::verify_with_policy(
            &sealed,
            &pinned,
            Some(&schedule),
            &guard_path,
            GuardEnvelopePolicy::EncryptedOnly,
        )
        .expect("policy verify"),
        payload
    );

    // Fail closed: tamper, wrong root, wrong build, wrong signing
    // key, missing schedule, legacy verifier on encrypted bytes.
    let mut tampered = sealed.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(SignedApkGuard::verify_encrypted(&tampered, &pinned, &schedule, &guard_path).is_err());
    let wrong_root =
        KeySchedule::from_delivered_root(&zeroize::Zeroizing::new([0x43_u8; 32]), identity.clone())
            .expect("wrong root schedule");
    assert!(SignedApkGuard::verify_encrypted(&sealed, &pinned, &wrong_root, &guard_path).is_err());
    let wrong_build = KeySchedule::from_delivered_root(
        &zeroize::Zeroizing::new([0x42_u8; 32]),
        BuildIdentity::new("dev.nexora.integrity", "other-build").expect("identity"),
    )
    .expect("wrong build schedule");
    assert!(SignedApkGuard::verify_encrypted(&sealed, &pinned, &wrong_build, &guard_path).is_err());
    let wrong_signing = SigningKey::from_bytes(&[72; 32]);
    assert!(SignedApkGuard::verify_encrypted(
        &sealed,
        &wrong_signing.verifying_key().to_bytes(),
        &schedule,
        &guard_path
    )
    .is_err());
    assert!(SignedApkGuard::verify_with_policy(
        &sealed,
        &pinned,
        None,
        &guard_path,
        GuardEnvelopePolicy::AllowLegacyPlaintext,
    )
    .is_err());
    assert!(SignedApkGuard::verify(&sealed, &pinned).is_err());

    // No downgrade: a validly signed plaintext guard is rejected
    // under EncryptedOnly and accepted only under the explicit
    // migration policy (compat for already-shipped builds).
    let legacy = SignedApkGuard::sign(&payload, &signing).expect("legacy sign");
    assert!(!is_encrypted_guard(&legacy));
    assert!(SignedApkGuard::verify_with_policy(
        &legacy,
        &pinned,
        Some(&schedule),
        &apk_guard_path(),
        GuardEnvelopePolicy::EncryptedOnly,
    )
    .is_err());
    assert_eq!(
        SignedApkGuard::verify_with_policy(
            &legacy,
            &pinned,
            None,
            &apk_guard_path(),
            GuardEnvelopePolicy::AllowLegacyPlaintext,
        )
        .expect("legacy compat"),
        payload
    );

    // The guard never guards itself, under its opaque name either.
    let mut circular = payload.clone();
    circular.manifest.artifacts[0].path = guard_path.clone();
    assert!(SignedApkGuard::sign_encrypted(&circular, &signing, &schedule, &guard_path).is_err());
}
