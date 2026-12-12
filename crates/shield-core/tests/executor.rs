//! Production executor tests: the executor core (`executor.rs`) driven by a
//! fake executor against the real executor-fixture APK, plus the
//! ordinary-lane wiring in `production.rs` (`protect_production_apk*` with
//! the unregistered executor).
//!
//! The fake executor is deliberately half-real: it rebuilds the fixture
//! APK's ZIP with one DEX string changed (same length, integrity
//! refreshed), prepares a REAL `AndroidRuntimePlan` from the transformed
//! APK (`prepare_android_runtime`, with a real diversity seed when the
//! frozen policy enables Diversity), binds a REAL integrity guard with a
//! fixed test key, and stages a REAL helper DEX (`classes2.dex`). What it
//! fabricates is the native build (fake `.so` bytes, hashed honestly) and
//! the align/sign steps (copies, flagged per the frozen graph) — the real
//! NDK build and apksigner invocation belong to the implementation the
//! runtime/native/integrity analyst wires through this trait.
//!
//! Honest scope: these tests prove the orchestration (evidence
//! verification, per-stage promotion, fail-closed rollback, `ensure_ready`
//! passing end to end) with a fake implementation. They do not prove a
//! real protected APK — no real executor is registered yet, so the
//! ordinary lane still fails closed (see the wrapper test below).

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    check_o1_eligibility, check_production_evidence, execute_production_apk,
    protect_production_apk, AndroidRuntimePlan, CoreError, DexPreflight, DexSelectorPolicy,
    FinalVerification, NativeBuild, NativeBuildEvidence, ObfuscationLevel, ProductionBuildContext,
    ProductionControl, ProductionEvidence, ProductionExecutor, ProductionOverrides,
    ProductionStage, ProtectionProfile, ProtectionRequest, RebuildOutcome,
    RuntimeDiversityEvidence, RuntimeStageEvidence, StageEvidence, StageIntegration,
    StageRequirement, StageSelection, StagedDexResult, TransformedDex,
    UnregisteredProductionExecutor,
};
use nexora_shield_crypto::BuildIdentity;
use nexora_shield_dex::{
    refresh_integrity, DexParser, MultiDexRewriteConfig, Selector, SelectorKind,
};
use nexora_shield_diversity::{DiversityMode, PrivateBuildSeed};
use nexora_shield_package::{read_decoded_entry, read_zip_directory, sha256_file, SigningConfig};
use nexora_shield_rasp::PolicyMode;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex,
};

mod common;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn test_directory(label: &str) -> PathBuf {
    let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "nexora-shield-core-executor-{}-{label}-{counter}",
        std::process::id()
    ));
    if path.exists() {
        fs::remove_dir_all(&path).expect("remove stale test directory");
    }
    fs::create_dir_all(&path).expect("create test directory");
    path
}

fn cleanup(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

fn write_stored_zip(path: &Path, entries: &[(&str, &[u8])]) {
    let mut file = File::create(path).expect("create ZIP fixture");
    let mut central = Vec::new();

    for (name, data) in entries {
        let offset = file.stream_position().expect("local offset");
        let crc = crc32(data);
        let size = u32::try_from(data.len()).expect("fixture size");
        let name_len = u16::try_from(name.len()).expect("fixture name");

        write_u32(&mut file, 0x0403_4b50);
        write_u16(&mut file, 20);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0x0021);
        write_u32(&mut file, crc);
        write_u32(&mut file, size);
        write_u32(&mut file, size);
        write_u16(&mut file, name_len);
        write_u16(&mut file, 0);
        file.write_all(name.as_bytes()).expect("write name");
        file.write_all(data).expect("write payload");

        central.push((
            (*name).to_owned(),
            size,
            crc,
            u32::try_from(offset).expect("fixture offset"),
        ));
    }

    let central_offset = file.stream_position().expect("central offset");
    for (name, size, crc, offset) in &central {
        write_u32(&mut file, 0x0201_4b50);
        write_u16(&mut file, 20);
        write_u16(&mut file, 20);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0x0021);
        write_u32(&mut file, *crc);
        write_u32(&mut file, *size);
        write_u32(&mut file, *size);
        write_u16(&mut file, u16::try_from(name.len()).expect("fixture name"));
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u32(&mut file, 0);
        write_u32(&mut file, *offset);
        file.write_all(name.as_bytes()).expect("write central name");
    }

    let central_end = file.stream_position().expect("central end");
    let central_size = u32::try_from(central_end - central_offset).expect("central size");
    let central_offset = u32::try_from(central_offset).expect("central offset");
    let count = u16::try_from(central.len()).expect("entry count");

    write_u32(&mut file, 0x0605_4b50);
    write_u16(&mut file, 0);
    write_u16(&mut file, 0);
    write_u16(&mut file, count);
    write_u16(&mut file, count);
    write_u32(&mut file, central_size);
    write_u32(&mut file, central_offset);
    write_u16(&mut file, 0);
    file.flush().expect("flush fixture");
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0_u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn write_u16(file: &mut File, value: u16) {
    file.write_all(&value.to_le_bytes()).expect("write u16");
}

fn write_u32(file: &mut File, value: u32) {
    file.write_all(&value.to_le_bytes()).expect("write u32");
}

/// The executor-fixture APK copied into the test directory, so the repo
/// fixture is never mutated (the tamper test rewrites its input).
fn fixture_input(directory: &Path, name: &str) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/executor_fixture/executor_fixture.apk");
    let input = directory.join(name);
    fs::copy(&source, &input).expect("copy executor fixture");
    input
}

/// Two-DEX synthetic input APK, same shape as the `pipeline.rs` fixtures.
fn two_dex_input(directory: &Path, name: &str) -> PathBuf {
    let input = directory.join(name);
    let a = common::build_test_dex("Lcom/test/A;", "run");
    let b = common::build_test_dex("Lcom/test/B;", "work");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &a),
            ("classes2.dex", &b),
        ],
    );
    input
}

/// Method-only selectors for the fixture's eligible methods: the three
/// literal-only `Secrets` string getters and the three straight-line
/// pure-int `Calc` methods. Class-kind selectors would select classes too,
/// which the runtime plan refuses (`methods only`).
fn fixture_selectors() -> DexSelectorPolicy {
    let mut selectors = DexSelectorPolicy::default();
    for (class, member) in [
        ("Ldev/nexora/shield/fixture/Secrets;", "get*"),
        ("Ldev/nexora/shield/fixture/Calc;", "add"),
        ("Ldev/nexora/shield/fixture/Calc;", "mul"),
        ("Ldev/nexora/shield/fixture/Calc;", "score"),
    ] {
        selectors
            .add_include(
                Selector::new(SelectorKind::Method, class, Some(member.to_owned()))
                    .expect("fixture selector"),
            )
            .expect("add fixture selector");
    }
    selectors
}

fn request_for(input: &Path, output: &Path, profile: ProtectionProfile) -> ProtectionRequest {
    ProtectionRequest {
        input: input.to_path_buf(),
        output: output.to_path_buf(),
        profile,
        align: true,
        allow_unsigned: true,
        overwrite: false,
        signing: None,
        signing_cert: None,
        zipalign: None,
        apksigner: None,
        public_report: None,
        private_report: None,
        native_library_selection: None,
    }
}

/// Prepare a context and promote Inspect/Configure, the same readiness
/// sequence the wrapper performs before the executor runs.
fn ready_context(
    input: &Path,
    output: &Path,
    profile: ProtectionProfile,
    overrides: &ProductionOverrides,
    selectors: &DexSelectorPolicy,
) -> (ProductionBuildContext, DexPreflight) {
    let mut context = ProductionBuildContext::prepare_with_selection(
        &request_for(input, output, profile),
        overrides,
        selectors,
    )
    .expect("prepare valid plan");
    let preflight = context.inspect_dex().expect("inspect fixture input");
    let evidence = context
        .verify_readiness_inputs(&preflight)
        .expect("verify readiness inputs");
    context
        .promote_inspect_configure(&evidence)
        .expect("promote inspect/configure");
    (context, preflight)
}

fn integration_of(context: &ProductionBuildContext, stage: ProductionStage) -> StageIntegration {
    context
        .stages()
        .iter()
        .find(|s| s.stage == stage)
        .expect("stage present in graph")
        .integration
}

fn requirement_of(context: &ProductionBuildContext, stage: ProductionStage) -> StageRequirement {
    context
        .stages()
        .iter()
        .find(|s| s.stage == stage)
        .expect("stage present in graph")
        .requirement
}

/// No `.nexora-o1-*` workspace directory may survive a run in the test
/// directory, whether the run succeeded or failed closed.
fn assert_no_workspace_leftovers(directory: &Path) {
    let leftovers: Vec<String> = fs::read_dir(directory)
        .expect("read test directory")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".nexora-o1-"))
        .collect();
    assert!(leftovers.is_empty(), "workspace leftovers: {leftovers:?}");
}

fn invalid<E: std::fmt::Display>(error: E) -> CoreError {
    CoreError::InvalidRequest(error.to_string())
}

/// A fake production executor: real DEX transform, real runtime plan,
/// real guard binding, fabricated native build and align/sign.
///
/// The boolean switches are independent test knobs (one per failure mode
/// under test), not a state machine, so the excessive-bools lint does not
/// apply here.
#[allow(clippy::struct_excessive_bools)]
struct FakeExecutor {
    align: bool,
    sign: bool,
    signer: Option<String>,
    fail_at: Option<&'static str>,
    bad_transform_hash: bool,
    changed_dex_units: usize,
    skipped_rename_units: usize,
    /// Renamed symbols the fake transform claims (round 8): the
    /// orchestrator's rename / foreign-library re-check reads this.
    renamed_symbols: usize,
    no_protected_payloads: bool,
    diversity_mismatch: bool,
    graph_checks: usize,
    rasp_host_verified: bool,
    state: Mutex<FakeState>,
}

struct FakeState {
    calls: Vec<&'static str>,
    transformed_apk: PathBuf,
    transformed_sha256: String,
    native_libraries: BTreeMap<String, String>,
}

impl FakeExecutor {
    fn standard() -> Self {
        Self {
            align: true,
            sign: false,
            signer: None,
            fail_at: None,
            bad_transform_hash: false,
            changed_dex_units: 1,
            skipped_rename_units: 0,
            renamed_symbols: 0,
            no_protected_payloads: false,
            diversity_mismatch: false,
            graph_checks: 1,
            rasp_host_verified: true,
            state: Mutex::new(FakeState {
                calls: Vec::new(),
                transformed_apk: PathBuf::new(),
                transformed_sha256: String::new(),
                native_libraries: BTreeMap::new(),
            }),
        }
    }

    fn calls(&self) -> Vec<&'static str> {
        self.state.lock().expect("fake state lock").calls.clone()
    }

    fn record(&self, step: &'static str) {
        self.state.lock().expect("fake state lock").calls.push(step);
    }

    fn fail_if(&self, step: &'static str) -> Result<(), CoreError> {
        if self.fail_at == Some(step) {
            return Err(CoreError::InvalidRequest(format!(
                "fake executor failure at {step}"
            )));
        }
        Ok(())
    }
}

impl ProductionExecutor for FakeExecutor {
    // `OpaqueBlobCounts` is not re-exported from `nexora_shield_core`, so
    // the fake cannot name it for `opaque_blobs_copied` and uses
    // `Default::default()` instead.
    #[allow(clippy::default_trait_access)]
    fn transform_dex(
        &self,
        context: &ProductionBuildContext,
        _config: &MultiDexRewriteConfig,
        work: &Path,
    ) -> Result<TransformedDex, CoreError> {
        self.record("transform_dex");
        self.fail_if("transform_dex")?;
        // Rebuild the APK with one DEX string changed in place (same
        // length, integrity refreshed): the source-file string of the
        // `Secrets` class. The manifest is copied byte-identical.
        let directory = read_zip_directory(context.input())?;
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        let mut dex_bytes: Vec<u8> = Vec::new();
        for entry in &directory.entries {
            let bytes = read_decoded_entry(context.input(), entry, 64 * 1024 * 1024)?;
            if entry.name == "classes.dex" {
                dex_bytes = bytes;
            } else {
                entries.push((entry.name.clone(), bytes));
            }
        }
        let needle = b"Secrets.java";
        let position = dex_bytes
            .windows(needle.len())
            .position(|window| window == needle)
            .ok_or_else(|| invalid("fixture DEX has no Secrets.java string"))?;
        dex_bytes[position..position + needle.len()].copy_from_slice(b"Secrets.jbva");
        refresh_integrity(&mut dex_bytes).map_err(invalid)?;
        let parsed = DexParser::parse(&dex_bytes).map_err(invalid)?;
        let verified_code_items = parsed.code_items.len();
        entries.push(("classes.dex".to_owned(), dex_bytes));
        let staged = work.join("transformed.apk");
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect();
        write_stored_zip(&staged, &refs);
        let output_sha256 = sha256_file(&staged)?;
        let reported = if self.bad_transform_hash {
            "00".repeat(32)
        } else {
            output_sha256.clone()
        };
        Ok(TransformedDex {
            staged_apk: staged,
            result: StagedDexResult {
                dex_units: 1,
                changed_dex_units: self.changed_dex_units,
                skipped_cross_dex_rename_units: self.skipped_rename_units,
                source_files_removed: 0,
                debug_info_detached: 0,
                name_records: self.renamed_symbols,
                verified_code_items,
                flattened_methods: 0,
                strings_obfuscated: 0,
                rename_disabled_reason: None,
                flow_disabled_reason: None,
                rename_ran: false,
                strings_layer_ran: false,
                strings_layer_disabled_reason: None,

                o3: nexora_shield_core::O3Outcome::default(),
                // The fake does not run the emitter or per-unit audits:
                // no opaque blobs were copied and no verifications ran.
                // The orchestration does not rely on either field.
                opaque_blobs_copied: Default::default(),
                verifications_passed: Vec::new(),
                output_sha256: reported,
                // Round 6 per-DEX evidence: the fake stages one unit
                // without running the emitter, so it records none.
                units: Vec::new(),
                // Round 7 (R4): no manifest/resource relinking runs in
                // the fake, so no diffs or arsc allowlist entries exist.
                manifest_diff: Vec::new(),
                resource_diff: Vec::new(),
                arsc_allowlisted_classes: Vec::new(),
                reflection_allowlist: None,
                obfuscation_inventory: None,
                obfuscation_exclusions: Vec::new(),
                obfuscation_level: ObfuscationLevel::Off,
                assets_renamed_count: 0,
                asset_rename_disabled_reason: None,
                asset_exclusions_by_reason: BTreeMap::new(),
                resources_renamed: 0,
                resource_rename_disabled_reason: None,
                manifest_hygiene_disabled_reason: None,
                resource_exclusions: Vec::new(),
            },
        })
    }

    fn protect_data_and_runtime(
        &self,
        context: &ProductionBuildContext,
        transformed_apk: &Path,
    ) -> Result<AndroidRuntimePlan, CoreError> {
        self.record("protect_data_and_runtime");
        self.fail_if("protect_data_and_runtime")?;
        let align = requirement_of(context, ProductionStage::Align) == StageRequirement::Required;
        let request = ProtectionRequest {
            input: transformed_apk.to_path_buf(),
            output: context.output().to_path_buf(),
            profile: context.profile(),
            align,
            allow_unsigned: true,
            overwrite: false,
            signing: None,
            signing_cert: None,
            zipalign: None,
            apksigner: None,
            public_report: None,
            private_report: None,
            native_library_selection: None,
        };
        let runtime_context = ProductionBuildContext::prepare_with_resolved_policy(
            &request,
            context.policy(),
            context.selectors(),
            context.requested_profile(),
        )?;
        let identity = BuildIdentity::new("dev.nexora.shield.fixture", "executor-test-build")
            .map_err(invalid)?;
        let plan = if context.policy().enabled(ProductionControl::Diversity) {
            let seed = PrivateBuildSeed::new(vec![0x77; 32]).map_err(invalid)?;
            runtime_context.prepare_android_runtime_with_diversity(
                identity,
                &seed,
                DiversityMode::ReproduciblePrivate {
                    reproduction_id: "executor-test".to_owned(),
                },
            )?
        } else {
            runtime_context.prepare_android_runtime(identity)?
        };
        let hash = sha256_file(transformed_apk)?;
        let mut state = self.state.lock().expect("fake state lock");
        state.transformed_apk = transformed_apk.to_path_buf();
        state.transformed_sha256 = hash;
        Ok(plan)
    }

    fn build_native(
        &self,
        _plan: &AndroidRuntimePlan,
        work: &Path,
    ) -> Result<NativeBuild, CoreError> {
        self.record("build_native");
        self.fail_if("build_native")?;
        // Fabricated native libraries: distinct fake bytes per ABI, hashed
        // honestly. A real implementation builds ELF/JNI libraries with an
        // NDK and verifies them (`verify_library`); this fake cannot.
        let directory = work.join("jniLibs");
        let mut libraries = BTreeMap::new();
        for (abi, marker) in [
            ("arm64-v8a", b"fake native runtime arm64".as_slice()),
            ("x86_64", b"fake native runtime x86_64".as_slice()),
        ] {
            let dir = directory.join(abi);
            fs::create_dir_all(&dir).map_err(CoreError::Io)?;
            let path = dir.join("libnexora_runtime.so");
            fs::write(&path, marker).map_err(CoreError::Io)?;
            libraries.insert(abi.to_owned(), sha256_file(&path)?);
        }
        self.state.lock().expect("fake state lock").native_libraries = libraries.clone();
        Ok(NativeBuild {
            directory,
            evidence: NativeBuildEvidence {
                source_sha256: "fake-native-source".to_owned(),
                libraries,
                tool_versions: BTreeMap::from([("fake-toolchain".to_owned(), "0".to_owned())]),
            },
        })
    }

    fn bind_integrity_and_rasp(
        &self,
        plan: AndroidRuntimePlan,
    ) -> Result<AndroidRuntimePlan, CoreError> {
        self.record("bind_integrity_and_rasp");
        self.fail_if("bind_integrity_and_rasp")?;
        plan.bind_apk_guard(&[0x42; 32], [0x11; 32], PolicyMode::ReportOnly)
    }

    fn rebuild_align_sign(
        &self,
        plan: AndroidRuntimePlan,
        native: &NativeBuild,
        work: &Path,
    ) -> Result<RebuildOutcome, CoreError> {
        self.record("rebuild_align_sign");
        self.fail_if("rebuild_align_sign")?;
        let diversity = plan.diversity_evidence();
        let image = plan.image().clone();
        let certificate = plan.guard_certificate().unwrap_or([0u8; 32]);
        let rasp_mode = plan.guard_rasp_mode().unwrap_or(PolicyMode::ReportOnly);
        let diversity_seed = plan.diversity_seed_evidence();
        drop(plan);
        let (transformed_apk, transformed_sha256, native_libraries) = {
            let state = self.state.lock().expect("fake state lock");
            (
                state.transformed_apk.clone(),
                state.transformed_sha256.clone(),
                state.native_libraries.clone(),
            )
        };
        // Stage the runtime: transformed entries + a helper DEX (a real
        // 1-class DEX built the same way the test fixtures are) + the
        // native libraries under `lib/<abi>/`.
        let directory = read_zip_directory(&transformed_apk)?;
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        for entry in &directory.entries {
            let bytes = read_decoded_entry(&transformed_apk, entry, 64 * 1024 * 1024)?;
            entries.push((entry.name.clone(), bytes));
        }
        entries.push((
            "classes2.dex".to_owned(),
            common::build_test_dex("Ldev/nexora/shield/NativeShield;", "probe"),
        ));
        for (abi, hash) in &native_libraries {
            let path = native.directory.join(abi).join("libnexora_runtime.so");
            let bytes = fs::read(&path).map_err(CoreError::Io)?;
            assert_eq!(
                sha256_file(&path)?,
                *hash,
                "native library hash drifted between build and rebuild"
            );
            entries.push((format!("lib/{abi}/libnexora_runtime.so"), bytes));
        }
        let staged = work.join("runtime.apk");
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect();
        write_stored_zip(&staged, &refs);
        let output_sha256 = sha256_file(&staged)?;
        // Align/sign are no-ops in the fake: the flags report what the
        // frozen graph requires, as the implementation must.
        let signed = work.join("signed.apk");
        fs::copy(&staged, &signed).map_err(CoreError::Io)?;
        let sha256 = sha256_file(&signed)?;
        let runtime = RuntimeStageEvidence {
            input_sha256: transformed_sha256,
            output_sha256,
            runtime_fingerprint: "fake-runtime-fingerprint".to_owned(),
            protected_strings: if self.no_protected_payloads { 0 } else { 3 },
            protected_constants: 0,
            protected_resources: 0,
            asset_calls: 0,
            virtualized_methods: if self.no_protected_payloads { 0 } else { 3 },
            dex_units: 2,
            packed_dex_units: 0,
            launcher_exempt_classes: Vec::new(),
            component_factory: false,
            component_factory_delegate: None,
            native_sha256: native_libraries,
            foreign_libraries: Vec::new(),
            native_containers: Vec::new(),
            diversity: if self.diversity_mismatch {
                Some(RuntimeDiversityEvidence {
                    mode: "fake",
                    context_commitment: "mismatch".to_owned(),
                    vm_methods: 0,
                    cfg_methods: 0,
                })
            } else {
                diversity
            },
        };
        Ok(RebuildOutcome {
            signed_apk: signed,
            sha256,
            aligned: self.align,
            signed: self.sign,
            dex_count: 2,
            packed_dex_units: 0,
            runtime,
            image,
            certificate,
            // The fake stages a 1-class helper DEX; its manifest version
            // is the fixture's versionCode (1).
            version: 1,
            rasp_mode,
            tool_versions: BTreeMap::from([("fake-toolchain".to_owned(), "0".to_owned())]),
            diversity_seed,
            packing: None,
        })
    }

    fn final_verify(
        &self,
        signed_apk: &Path,
        rebuild: &RebuildOutcome,
        _work: &Path,
    ) -> Result<FinalVerification, CoreError> {
        self.record("final_verify");
        self.fail_if("final_verify")?;
        let actual = sha256_file(signed_apk)?;
        if actual != rebuild.sha256 {
            return Err(invalid(format!(
                "fake final verification: signed APK hash {actual} does not match rebuild hash {}",
                rebuild.sha256
            )));
        }
        Ok(FinalVerification {
            signed_apk_sha256: rebuild.sha256.clone(),
            graph_checks_verified: self.graph_checks,
            signer_sha256: self.signer.clone(),
            rasp_host_verified: self.rasp_host_verified,
        })
    }
}

fn run_happy_path(
    directory: &Path,
    profile: ProtectionProfile,
    fake: &FakeExecutor,
) -> (ProductionBuildContext, ProductionEvidence) {
    let input = fixture_input(directory, &format!("input-{profile}.apk"));
    let output = directory.join(format!("output-{profile}.apk"));
    let (mut context, preflight) = ready_context(
        &input,
        &output,
        profile,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    );
    let evidence = execute_production_apk(&mut context, &preflight, fake)
        .unwrap_or_else(|error| panic!("{profile:?} happy path failed: {error}"));
    (context, evidence)
}

fn assert_evidence_shape(evidence: &ProductionEvidence, input_sha256: &str) {
    assert_eq!(evidence.protection_scope, "production");
    assert!(evidence.production_protected);
    assert_eq!(evidence.release_decision, "no-go");
    assert_eq!(evidence.input_sha256, input_sha256);
    assert_ne!(evidence.output_sha256, evidence.input_sha256);
    assert_eq!(evidence.output_sha256.len(), 64);
    assert_ne!(evidence.stages.len(), 0);
    let json = evidence.to_json().expect("evidence serializes");
    assert!(json.contains("\"production_protected\": true"));
    assert!(json.contains("\"protection_scope\": \"production\""));
}

/// Per-profile stage assertions for the happy-path test.
fn assert_happy_path_stages(context: &ProductionBuildContext, profile: ProtectionProfile) {
    for stage in [
        ProductionStage::DexParse,
        ProductionStage::Compatibility,
        ProductionStage::Selectors,
        ProductionStage::DexTransform,
        ProductionStage::IntegrityGraph,
        ProductionStage::Rebuild,
        ProductionStage::Align,
        ProductionStage::FinalVerify,
        ProductionStage::Evidence,
    ] {
        assert_eq!(
            integration_of(context, stage),
            StageIntegration::ProductionIntegrated,
            "{profile:?} {stage:?}"
        );
    }
    // Sign stays disabled on the unsigned lane.
    assert_eq!(
        integration_of(context, ProductionStage::Sign),
        StageIntegration::NotIntegrated,
        "{profile:?}"
    );
    // Attestation never promotes.
    assert_ne!(
        integration_of(context, ProductionStage::Attestation),
        StageIntegration::ProductionIntegrated,
        "{profile:?}"
    );
    match profile {
        ProtectionProfile::Standard => {
            for stage in [
                ProductionStage::DataProtection,
                ProductionStage::VmShield,
                ProductionStage::Diversity,
                ProductionStage::NativeShield,
                ProductionStage::RaspRuntime,
            ] {
                assert_ne!(
                    integration_of(context, stage),
                    StageIntegration::ProductionIntegrated,
                    "{profile:?} {stage:?}"
                );
            }
        }
        ProtectionProfile::Hardened => {
            for stage in [
                ProductionStage::DataProtection,
                ProductionStage::Diversity,
                ProductionStage::RaspRuntime,
            ] {
                assert_eq!(
                    integration_of(context, stage),
                    StageIntegration::ProductionIntegrated,
                    "{profile:?} {stage:?}"
                );
            }
            for stage in [ProductionStage::VmShield, ProductionStage::NativeShield] {
                assert_ne!(
                    integration_of(context, stage),
                    StageIntegration::ProductionIntegrated,
                    "{profile:?} {stage:?}"
                );
            }
        }
        ProtectionProfile::Maximum => {
            for stage in [
                ProductionStage::DataProtection,
                ProductionStage::VmShield,
                ProductionStage::Diversity,
                ProductionStage::NativeShield,
                ProductionStage::RaspRuntime,
            ] {
                assert_eq!(
                    integration_of(context, stage),
                    StageIntegration::ProductionIntegrated,
                    "{profile:?} {stage:?}"
                );
            }
        }
    }
}

/// (1) Happy path for every profile: every `Required` stage promotes,
/// `ensure_ready()` passes for real, the evidence is bound to the final
/// APK, all six executor methods ran in order, and no workspace survives.
#[test]
fn executor_happy_path_promotes_all_required_stages_for_every_profile() {
    let directory = test_directory("happy-path");
    for profile in [
        ProtectionProfile::Standard,
        ProtectionProfile::Hardened,
        ProtectionProfile::Maximum,
    ] {
        let fake = FakeExecutor::standard();
        let (context, evidence) = run_happy_path(&directory, profile, &fake);
        let input_sha256 = sha256_file(&directory.join(format!("input-{profile}.apk")))
            .expect("hash fixture input");
        assert_evidence_shape(&evidence, &input_sha256);
        assert_eq!(context.required_unintegrated(), Vec::new(), "{profile:?}");
        context
            .ensure_ready()
            .unwrap_or_else(|error| panic!("{profile:?} ensure_ready failed: {error}"));
        assert_eq!(
            fake.calls(),
            [
                "transform_dex",
                "protect_data_and_runtime",
                "bind_integrity_and_rasp",
                "build_native",
                "rebuild_align_sign",
                "final_verify",
            ],
            "{profile:?}"
        );
        assert_happy_path_stages(&context, profile);
        // The evidence is dropped here; its workspace must go with it.
        drop(evidence);
        drop(context);
    }
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (1) Signed lane: with a signing configuration, `Sign` promotes and
/// the run still passes `ensure_ready()`.
#[test]
fn executor_happy_path_with_signing_promotes_sign() {
    let directory = test_directory("happy-path-signing");
    let keystore = directory.join("keystore.jks");
    fs::write(&keystore, b"fake keystore").expect("write dummy keystore");
    std::env::set_var("NEXORA_SHIELD_EXECUTOR_TEST_KS_PASS", "test");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let mut request = request_for(&input, &output, ProtectionProfile::Standard);
    request.allow_unsigned = false;
    request.signing = Some(SigningConfig {
        keystore,
        key_alias: "test".to_owned(),
        keystore_password_env: "NEXORA_SHIELD_EXECUTOR_TEST_KS_PASS".to_owned(),
        key_password_env: None,
        min_sdk: 24,
        v1: false,
        v2: true,
        v3: false,
    });
    let mut context = ProductionBuildContext::prepare_with_selection(
        &request,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    )
    .expect("prepare signing plan");
    let preflight = context.inspect_dex().expect("inspect fixture input");
    let readiness = context
        .verify_readiness_inputs(&preflight)
        .expect("verify readiness inputs");
    context
        .promote_inspect_configure(&readiness)
        .expect("promote inspect/configure");
    assert_eq!(
        requirement_of(&context, ProductionStage::Sign),
        StageRequirement::Required
    );
    let mut fake = FakeExecutor::standard();
    fake.sign = true;
    fake.signer = Some("fake-signer-sha256".to_owned());
    let evidence =
        execute_production_apk(&mut context, &preflight, &fake).expect("signed happy path");
    assert!(evidence.production_protected);
    assert_eq!(
        integration_of(&context, ProductionStage::Sign),
        StageIntegration::ProductionIntegrated
    );
    assert_eq!(context.required_unintegrated(), Vec::new());
    context
        .ensure_ready()
        .expect("ensure_ready after signing run");
    drop(evidence);
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (2) Attestation selected fails closed before any executor method runs:
/// no stage promotes, no output, no workspace.
#[test]
fn executor_refuses_attestation_before_any_stage_runs() {
    let directory = test_directory("attestation");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let mut overrides = ProductionOverrides::default();
    overrides
        .set(ProductionControl::Attestation, true)
        .expect("enable attestation override");
    let (mut context, preflight) = ready_context(
        &input,
        &output,
        ProtectionProfile::Standard,
        &overrides,
        &fixture_selectors(),
    );
    assert_eq!(
        requirement_of(&context, ProductionStage::Attestation),
        StageRequirement::Required
    );
    let fake = FakeExecutor::standard();
    let error = execute_production_apk(&mut context, &preflight, &fake)
        .expect_err("attestation must fail closed");
    let message = error.to_string();
    assert!(
        message.contains("attestation"),
        "unexpected error: {message}"
    );
    assert_eq!(fake.calls(), Vec::<&str>::new());
    assert_ne!(
        integration_of(&context, ProductionStage::Attestation),
        StageIntegration::ProductionIntegrated
    );
    assert!(!output.exists());
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (2) Tampered transform evidence: a reported hash that is not the staged
/// APK's hash is rejected and `DexTransform` does not promote.
#[test]
fn executor_rejects_tampered_transform_evidence() {
    let directory = test_directory("tampered-transform");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let (mut context, preflight) = ready_context(
        &input,
        &output,
        ProtectionProfile::Standard,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    );
    let mut fake = FakeExecutor::standard();
    fake.bad_transform_hash = true;
    let error = execute_production_apk(&mut context, &preflight, &fake)
        .expect_err("tampered transform hash must fail closed");
    assert!(
        error.to_string().contains("does not match the staged APK"),
        "unexpected error: {error}"
    );
    assert_ne!(
        integration_of(&context, ProductionStage::DexTransform),
        StageIntegration::ProductionIntegrated
    );
    assert!(!output.exists());
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (2) A transform that reports no changed DEX unit is a no-op: rejected.
#[test]
fn executor_rejects_noop_transform() {
    let directory = test_directory("noop-transform");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let (mut context, preflight) = ready_context(
        &input,
        &output,
        ProtectionProfile::Standard,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    );
    let mut fake = FakeExecutor::standard();
    fake.changed_dex_units = 0;
    let error = execute_production_apk(&mut context, &preflight, &fake)
        .expect_err("no-op transform must fail closed");
    assert!(
        error.to_string().contains("changed no DEX units"),
        "unexpected error: {error}"
    );
    assert!(!output.exists());
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (2) A transform that skipped a cross-DEX rename is rejected.
#[test]
fn executor_rejects_skipped_cross_dex_rename() {
    let directory = test_directory("skipped-rename");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let (mut context, preflight) = ready_context(
        &input,
        &output,
        ProtectionProfile::Standard,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    );
    let mut fake = FakeExecutor::standard();
    fake.skipped_rename_units = 1;
    let error = execute_production_apk(&mut context, &preflight, &fake)
        .expect_err("skipped rename must fail closed");
    assert!(
        error.to_string().contains("skipped a cross-DEX rename"),
        "unexpected error: {error}"
    );
    assert!(!output.exists());
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (2) A failure mid-run (native build) leaves no output, no reports, no
/// workspace, and no stage promoted beyond the preflight.
#[test]
fn executor_failure_mid_run_leaves_no_output_and_no_promotion() {
    let directory = test_directory("mid-run-failure");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let (mut context, preflight) = ready_context(
        &input,
        &output,
        ProtectionProfile::Standard,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    );
    let mut fake = FakeExecutor::standard();
    fake.fail_at = Some("build_native");
    let error = execute_production_apk(&mut context, &preflight, &fake)
        .expect_err("mid-run failure must fail closed");
    assert!(
        error
            .to_string()
            .contains("fake executor failure at build_native"),
        "unexpected error: {error}"
    );
    assert_eq!(
        fake.calls(),
        [
            "transform_dex",
            "protect_data_and_runtime",
            "bind_integrity_and_rasp",
            "build_native"
        ]
    );
    // DexTransform promotes only after the runtime chain verifies, so a
    // later failure leaves it unpromoted.
    assert_ne!(
        integration_of(&context, ProductionStage::DexTransform),
        StageIntegration::ProductionIntegrated
    );
    assert_ne!(
        integration_of(&context, ProductionStage::DataProtection),
        StageIntegration::ProductionIntegrated
    );
    assert!(!output.exists());
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (2) Data protection required but no protected payloads: rejected.
#[test]
fn executor_rejects_zero_protected_payloads_when_data_protection_required() {
    let directory = test_directory("no-payloads");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let (mut context, preflight) = ready_context(
        &input,
        &output,
        ProtectionProfile::Hardened,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    );
    let mut fake = FakeExecutor::standard();
    fake.no_protected_payloads = true;
    let error = execute_production_apk(&mut context, &preflight, &fake)
        .expect_err("zero protected payloads must fail closed");
    assert!(
        error.to_string().contains("no protected payloads"),
        "unexpected error: {error}"
    );
    assert_ne!(
        integration_of(&context, ProductionStage::DataProtection),
        StageIntegration::ProductionIntegrated
    );
    assert!(!output.exists());
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (2) Runtime diversity evidence that does not match the frozen plan's
/// diversity is rejected.
#[test]
fn executor_rejects_diversity_mismatch() {
    let directory = test_directory("diversity-mismatch");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let (mut context, preflight) = ready_context(
        &input,
        &output,
        ProtectionProfile::Maximum,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    );
    let mut fake = FakeExecutor::standard();
    fake.diversity_mismatch = true;
    let error = execute_production_apk(&mut context, &preflight, &fake)
        .expect_err("diversity mismatch must fail closed");
    assert!(
        error
            .to_string()
            .contains("diversity evidence does not match"),
        "unexpected error: {error}"
    );
    assert_ne!(
        integration_of(&context, ProductionStage::Diversity),
        StageIntegration::ProductionIntegrated
    );
    assert!(!output.exists());
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (2) Signing required but the final verification reports no signer
/// digest: rejected.
#[test]
fn executor_rejects_missing_signer_when_sign_required() {
    let directory = test_directory("missing-signer");
    let keystore = directory.join("keystore.jks");
    fs::write(&keystore, b"fake keystore").expect("write dummy keystore");
    std::env::set_var("NEXORA_SHIELD_EXECUTOR_TEST_KS_PASS", "test");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let mut request = request_for(&input, &output, ProtectionProfile::Standard);
    request.allow_unsigned = false;
    request.signing = Some(SigningConfig {
        keystore,
        key_alias: "test".to_owned(),
        keystore_password_env: "NEXORA_SHIELD_EXECUTOR_TEST_KS_PASS".to_owned(),
        key_password_env: None,
        min_sdk: 24,
        v1: false,
        v2: true,
        v3: false,
    });
    let mut context = ProductionBuildContext::prepare_with_selection(
        &request,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    )
    .expect("prepare signing plan");
    let preflight = context.inspect_dex().expect("inspect fixture input");
    let readiness = context
        .verify_readiness_inputs(&preflight)
        .expect("verify readiness inputs");
    context
        .promote_inspect_configure(&readiness)
        .expect("promote inspect/configure");
    let mut fake = FakeExecutor::standard();
    fake.sign = true;
    fake.signer = None;
    let error = execute_production_apk(&mut context, &preflight, &fake)
        .expect_err("missing signer must fail closed");
    assert!(
        error.to_string().contains("no signer for a signed APK"),
        "unexpected error: {error}"
    );
    assert_ne!(
        integration_of(&context, ProductionStage::Sign),
        StageIntegration::ProductionIntegrated
    );
    assert!(!output.exists());
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (3) The ordinary lane with an ineligible input fails closed through
/// the executor machinery: the registered executor refuses the
/// synthetic two-DEX input at the eligibility gate (its manifest is
/// text, not binary XML, so no manifest contract can be read), nothing
/// is written, and the input is byte-identical afterwards.
#[test]
fn ordinary_protect_with_ineligible_input_fails_closed_and_creates_nothing() {
    let directory = test_directory("unregistered");
    let input = two_dex_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let public_report = directory.join("public.json");
    let private_report = directory.join("private.json");
    let before = sha256_file(&input).expect("hash input before");
    let mut request = request_for(&input, &output, ProtectionProfile::Standard);
    request.public_report = Some(public_report.clone());
    request.private_report = Some(private_report.clone());
    let error = protect_production_apk(&request)
        .expect_err("ordinary protect must fail closed for an ineligible input");
    assert!(
        error
            .to_string()
            .contains("cannot read the input manifest contract"),
        "unexpected error: {error}"
    );
    assert!(!output.exists());
    assert!(!public_report.exists());
    assert!(!private_report.exists());
    assert_eq!(sha256_file(&input).expect("hash input after"), before);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// The executor-fixture APK rebuilt with one extra `lib/<abi>/` entry
/// of the given bytes, so the eligibility gate can be exercised per ABI
/// without touching the repo fixture.
fn fixture_with_lib_entry(directory: &Path, name: &str, abi: &str) -> PathBuf {
    fixture_with_lib_bytes(
        directory,
        name,
        &format!("lib/{abi}/libfoo.so"),
        b"fake native library",
    )
}

/// The executor-fixture APK rebuilt with one extra native-library
/// entry of the given bytes (round 8: a library that references a DEX
/// class blocks renaming).
fn fixture_with_lib_bytes(directory: &Path, name: &str, entry_name: &str, bytes: &[u8]) -> PathBuf {
    let source = fixture_input(directory, "base.apk");
    let zip = read_zip_directory(&source).expect("read fixture ZIP directory");
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in &zip.entries {
        let bytes =
            read_decoded_entry(&source, entry, 64 * 1024 * 1024).expect("decode fixture entry");
        entries.push((entry.name.clone(), bytes));
    }
    entries.push((entry_name.to_owned(), bytes.to_vec()));
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(name, data)| (name.as_str(), data.as_slice()))
        .collect();
    let input = directory.join(name);
    write_stored_zip(&input, &refs);
    input
}

/// (round 5) The O1 eligibility gate accepts every supported ABI: an
/// input carrying a `lib/<abi>/` entry for each of arm64-v8a,
/// armeabi-v7a, `x86_64` and x86 passes the gate — the 32-bit ABIs are no
/// longer rejected. Only the gate is exercised here; the rest of the
/// pipeline (native build, staging) is covered by the e2e test.
#[test]
fn o1_eligibility_accepts_all_four_supported_abis() {
    for abi in ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"] {
        let directory = test_directory(&format!("gate-accept-{abi}"));
        let input = fixture_with_lib_entry(&directory, "input.apk", abi);
        let output = directory.join("output.apk");
        let (context, preflight) = ready_context(
            &input,
            &output,
            ProtectionProfile::Hardened,
            &ProductionOverrides::default(),
            &fixture_selectors(),
        );
        check_o1_eligibility(&input, &preflight, context.policy())
            .unwrap_or_else(|error| panic!("gate rejected supported ABI {abi}: {error}"));
        cleanup(&directory);
    }
}

/// (round 5) Regression: an ABI outside the supported set is still
/// rejected with the specific reason — the gate opens for the four
/// supported ABIs, not for everything.
#[test]
fn o1_eligibility_still_rejects_an_unknown_abi() {
    let directory = test_directory("gate-reject-mips");
    let input = fixture_with_lib_entry(&directory, "input.apk", "mips");
    let output = directory.join("output.apk");
    let (context, preflight) = ready_context(
        &input,
        &output,
        ProtectionProfile::Hardened,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    );
    let error = check_o1_eligibility(&input, &preflight, context.policy())
        .expect_err("gate must reject an unknown ABI");
    assert!(
        error.to_string().contains(
            "input APK contains native libraries (.so) for ABI 'mips' without a matching runtime"
        ),
        "unexpected error: {error}"
    );
    cleanup(&directory);
}

/// (3) The same fail-closed behaviour through the selection entry point,
/// with the unregistered executor named explicitly.
#[test]
fn unregistered_executor_refuses_every_stage_directly() {
    let executor = UnregisteredProductionExecutor;
    let directory = test_directory("unregistered-direct");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let (context, _preflight) = ready_context(
        &input,
        &output,
        ProtectionProfile::Standard,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    );
    let config = nexora_shield_core::default_transform_config();
    let error = executor
        .transform_dex(&context, &config, &directory)
        .expect_err("unregistered executor must refuse transform_dex");
    assert!(
        error
            .to_string()
            .contains("production executor is not yet integrated"),
        "unexpected error: {error}"
    );
    cleanup(&directory);
}

/// (4) `check_production_evidence` rejects an `Ok` result whose evidence
/// contradicts protection: forged from a real happy-path evidence.
#[test]
fn check_production_evidence_rejects_forged_evidence() {
    let directory = test_directory("forged-evidence");
    let fake = FakeExecutor::standard();
    let (_context, evidence) = run_happy_path(&directory, ProtectionProfile::Standard, &fake);
    assert!(check_production_evidence(&evidence).is_ok());

    let mut forged = evidence.clone();
    forged.production_protected = false;
    assert!(check_production_evidence(&forged).is_err());

    let mut forged = evidence.clone();
    forged.protection_scope = "staging".to_owned();
    assert!(check_production_evidence(&forged).is_err());

    let mut forged = evidence.clone();
    forged.release_decision = "go".to_owned();
    assert!(check_production_evidence(&forged).is_err());

    let mut forged = evidence.clone();
    forged.output_sha256 = forged.input_sha256.clone();
    assert!(check_production_evidence(&forged).is_err());

    let mut forged = evidence.clone();
    forged.stages.clear();
    assert!(check_production_evidence(&forged).is_err());

    let mut forged = evidence.clone();
    if let Some(stage) = forged
        .stages
        .iter_mut()
        .find(|stage| stage.stage == "dex-transform")
    {
        stage.integration = "not-integrated".to_owned();
    }
    assert!(check_production_evidence(&forged).is_err());

    drop(evidence);
    cleanup(&directory);
}

/// (5) `prepare_with_resolved_policy` rejects a policy whose profile
/// differs from the request, and accepts a matching one.
#[test]
fn prepare_with_resolved_policy_rejects_profile_mismatch() {
    let directory = test_directory("resolved-policy");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let selectors = fixture_selectors();
    let maximum = ProductionBuildContext::prepare_with_selection(
        &request_for(&input, &output, ProtectionProfile::Maximum),
        &ProductionOverrides::default(),
        &selectors,
    )
    .expect("prepare maximum plan");
    let standard_request = request_for(&input, &output, ProtectionProfile::Standard);
    let mismatch = ProductionBuildContext::prepare_with_resolved_policy(
        &standard_request,
        maximum.policy(),
        &selectors,
        "standard",
    );
    assert!(mismatch.is_err(), "profile mismatch must be rejected");
    let standard = ProductionBuildContext::prepare_with_selection(
        &standard_request,
        &ProductionOverrides::default(),
        &selectors,
    )
    .expect("prepare standard plan");
    let matching = ProductionBuildContext::prepare_with_resolved_policy(
        &standard_request,
        standard.policy(),
        &selectors,
        "standard",
    );
    assert!(matching.is_ok(), "matching policy must be accepted");
    cleanup(&directory);
}

/// (5) Promotion is scoped and idempotent: the right evidence promotes,
/// wrong evidence does not, `Attestation` never promotes, and a
/// `Disabled` or unselected `WhenSelected` stage cannot promote.
#[test]
fn promotion_rules_are_idempotent_and_scoped() {
    let directory = test_directory("promotion-rules");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let mut context = ProductionBuildContext::prepare_with_selection(
        &request_for(&input, &output, ProtectionProfile::Standard),
        &ProductionOverrides::default(),
        &fixture_selectors(),
    )
    .expect("prepare standard plan");

    let good = StageEvidence {
        stage: "dex-transform".to_owned(),
        requirement: "required".to_owned(),
        integration: "production-integrated".to_owned(),
        artifact_sha256: None,
        detail: "test".to_owned(),
    };
    context
        .promote_executor_stage(ProductionStage::DexTransform, &good)
        .expect("promote with matching evidence");
    assert_eq!(
        integration_of(&context, ProductionStage::DexTransform),
        StageIntegration::ProductionIntegrated
    );
    // Idempotent re-promotion.
    context
        .promote_executor_stage(ProductionStage::DexTransform, &good)
        .expect("re-promotion succeeds");

    // Evidence naming another stage cannot promote this one.
    let wrong_stage = StageEvidence {
        stage: "integrity-graph".to_owned(),
        ..good.clone()
    };
    assert!(context
        .promote_executor_stage(ProductionStage::DexTransform, &wrong_stage)
        .is_err());

    // Evidence not claiming production integration cannot promote.
    let wrong_claim = StageEvidence {
        integration: "not-integrated".to_owned(),
        ..good.clone()
    };
    assert!(context
        .promote_executor_stage(ProductionStage::DexTransform, &wrong_claim)
        .is_err());

    // Attestation never promotes, even with well-formed evidence.
    let attestation = StageEvidence {
        stage: "attestation".to_owned(),
        requirement: "required".to_owned(),
        ..good.clone()
    };
    assert!(context
        .promote_executor_stage(ProductionStage::Attestation, &attestation)
        .is_err());

    // A WhenSelected stage whose control is disabled in Standard cannot
    // promote.
    let data = StageEvidence {
        stage: "data-protection".to_owned(),
        requirement: "when-selected".to_owned(),
        ..good.clone()
    };
    assert!(context
        .promote_executor_stage(ProductionStage::DataProtection, &data)
        .is_err());

    // Align is Disabled on the unsigned lane (align=false): cannot promote.
    let mut no_align_request = request_for(&input, &output, ProtectionProfile::Standard);
    no_align_request.align = false;
    let mut no_align = ProductionBuildContext::prepare_with_selection(
        &no_align_request,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    )
    .expect("prepare no-align plan");
    assert_eq!(
        requirement_of(&no_align, ProductionStage::Align),
        StageRequirement::Disabled
    );
    let align = StageEvidence {
        stage: "align".to_owned(),
        requirement: "disabled".to_owned(),
        ..good
    };
    assert!(no_align
        .promote_executor_stage(ProductionStage::Align, &align)
        .is_err());
    cleanup(&directory);
}

/// Round 8 (R5) — user-chosen profiles: the executor runs only the
/// stages the profile selects, and refuses a stage without its
/// dependency before any executor method runs.
///
/// (6) Guard-only (Standard) runs only the selected stages: the six
/// structural executor methods run — they serve stages that are
/// `Required` in every profile — but no protection stage the profile
/// did not select promotes, and the evidence records the unselected
/// controls as not selected.
#[test]
fn guard_only_standard_profile_runs_only_the_selected_stages() {
    let directory = test_directory("guard-only-standard");
    let fake = FakeExecutor::standard();
    let (context, evidence) = run_happy_path(&directory, ProtectionProfile::Standard, &fake);
    // The public selection contract agrees with the run: nothing
    // beyond DEX obfuscation, the guard, rebuild and verification.
    let selection = StageSelection::resolve(context.policy(), true, false);
    assert!(!selection.data_protection);
    assert!(!selection.vm_shield);
    assert!(!selection.diversity);
    assert!(!selection.native_shield);
    assert!(!selection.rasp_runtime);
    assert_eq!(
        fake.calls(),
        [
            "transform_dex",
            "protect_data_and_runtime",
            "bind_integrity_and_rasp",
            "build_native",
            "rebuild_align_sign",
            "final_verify",
        ]
    );
    for stage in [
        ProductionStage::DexTransform,
        ProductionStage::IntegrityGraph,
        ProductionStage::Rebuild,
        ProductionStage::Align,
        ProductionStage::FinalVerify,
        ProductionStage::Evidence,
    ] {
        assert_eq!(
            integration_of(&context, stage),
            StageIntegration::ProductionIntegrated,
            "{stage:?}"
        );
    }
    for stage in [
        ProductionStage::DataProtection,
        ProductionStage::VmShield,
        ProductionStage::Diversity,
        ProductionStage::NativeShield,
        ProductionStage::RaspRuntime,
    ] {
        assert_ne!(
            integration_of(&context, stage),
            StageIntegration::ProductionIntegrated,
            "{stage:?}"
        );
        // Round 8, R5 (H2): the summary lists only the stages that
        // actually ran — an unselected stage is ABSENT from the
        // evidence entirely, not listed with a "not selected" detail
        // (the rich document still carries the full graph with that
        // detail; the summary is the public report).
        assert!(
            evidence
                .stages
                .iter()
                .find(|recorded| recorded.stage == stage.as_str())
                .is_none(),
            "{stage:?} must be absent from the summary evidence"
        );
    }
    // Unpacked lane: the packer did not run.
    let rebuild = evidence
        .stages
        .iter()
        .find(|recorded| recorded.stage == "rebuild")
        .expect("rebuild present in evidence");
    assert!(
        rebuild.detail.contains("packed_load_order=[]"),
        "unexpected rebuild detail: {}",
        rebuild.detail
    );
    drop(evidence);
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (6) VM without the packer fails closed with the exact reason
/// before any executor method runs: no stage, no output, no workspace.
#[test]
fn executor_rejects_vm_without_packer_before_any_stage_runs() {
    let directory = test_directory("vm-without-packer");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let mut overrides = ProductionOverrides::default();
    overrides
        .set(ProductionControl::VmShield, true)
        .expect("enable vm-shield override");
    let (mut context, preflight) = ready_context(
        &input,
        &output,
        ProtectionProfile::Standard,
        &overrides,
        &fixture_selectors(),
    );
    let fake = FakeExecutor::standard();
    let error = execute_production_apk(&mut context, &preflight, &fake)
        .expect_err("vm-shield without data-protection must fail closed");
    let message = error.to_string();
    assert!(
        message.contains("vm-shield requires data-protection"),
        "unexpected error: {message}"
    );
    assert_eq!(fake.calls(), Vec::<&str>::new());
    assert!(!output.exists());
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (6) VM with the packer is the valid combination: both stages run
/// and promote.
#[test]
fn executor_accepts_vm_with_packer() {
    let directory = test_directory("vm-with-packer");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let mut overrides = ProductionOverrides::default();
    overrides
        .set(ProductionControl::VmShield, true)
        .expect("enable vm-shield override");
    overrides
        .set(ProductionControl::DataProtection, true)
        .expect("enable data-protection override");
    let (mut context, preflight) = ready_context(
        &input,
        &output,
        ProtectionProfile::Standard,
        &overrides,
        &fixture_selectors(),
    );
    let fake = FakeExecutor::standard();
    let evidence = execute_production_apk(&mut context, &preflight, &fake)
        .expect("vm-shield with data-protection must run");
    assert!(evidence.production_protected);
    assert_eq!(
        integration_of(&context, ProductionStage::VmShield),
        StageIntegration::ProductionIntegrated
    );
    assert_eq!(
        integration_of(&context, ProductionStage::DataProtection),
        StageIntegration::ProductionIntegrated
    );
    drop(evidence);
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (6) Renaming that ran although a foreign native library blocks it
/// fails closed right after the transform, with the exact reason: no
/// JNI re-link exists, so the shipped DEX names would no longer
/// resolve for the native library.
#[test]
fn executor_rejects_rename_that_ran_despite_a_blocking_foreign_library() {
    let directory = test_directory("rename-blocked-foreign-lib");
    // Foreign library referencing a DEX class descriptor: the rename
    // gate blocks on it.
    let mut library = common::build_minimal_elf(183, 2);
    library.extend_from_slice(b"Ldev/nexora/shield/fixture/Secrets;");
    let input =
        fixture_with_lib_bytes(&directory, "input.apk", "lib/arm64-v8a/libfoo.so", &library);
    let output = directory.join("output.apk");
    let (mut context, preflight) = ready_context(
        &input,
        &output,
        ProtectionProfile::Standard,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    );
    let mut fake = FakeExecutor::standard();
    fake.renamed_symbols = 1;
    let error = execute_production_apk(&mut context, &preflight, &fake)
        .expect_err("rename despite a blocking foreign library must fail closed");
    let message = error.to_string();
    assert!(
        message
            .contains("DEX renaming renamed 1 symbols although a foreign native library blocks it"),
        "unexpected error: {message}"
    );
    assert!(
        message.contains("renaming without a JNI re-link"),
        "unexpected error: {message}"
    );
    assert_eq!(fake.calls(), ["transform_dex"]);
    assert!(!output.exists());
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// (6) Renaming with no foreign library at all is legitimate: the
/// re-check does not false-positive, and the run completes.
#[test]
fn executor_allows_rename_without_a_foreign_library() {
    let directory = test_directory("rename-without-foreign-lib");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let (mut context, preflight) = ready_context(
        &input,
        &output,
        ProtectionProfile::Standard,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    );
    let mut fake = FakeExecutor::standard();
    fake.renamed_symbols = 1;
    let evidence = execute_production_apk(&mut context, &preflight, &fake)
        .expect("rename with no foreign library must run");
    assert!(evidence.production_protected);
    drop(evidence);
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}
