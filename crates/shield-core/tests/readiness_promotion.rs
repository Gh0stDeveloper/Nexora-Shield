//! Readiness promotion tests: the Inspect/Configure promotion rule
//! (`PROTECT_DESIGN.md` §3.1, `ReadinessEvidence` in `production.rs`).
//!
//! The rule under test: `Inspect` and `Configure` are `Required` but
//! start in `ReadOnlyPlanning`, so `ensure_ready()` can never pass until
//! they are promoted — and they promote only when the plan + validated
//! configuration were verified at the execution boundary
//! (`verify_readiness_inputs` + `promote_inspect_configure`).
//!
//! Honest scope of this round: promoting these two stages alone never
//! makes `ensure_ready()` pass, because the remaining executor stages
//! (`DexTransform`, `Rebuild`, …) are still unintegrated. What this round
//! proves is that the previously *impossible* part — Inspect/Configure
//! promotion — is now defined, explicit and fail-closed, and that after
//! promotion the only remaining blockers are exactly the executor stages.
//! Full `ensure_ready()` passing needs the executor round.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    DexPreflight, DexSelectorPolicy, ProductionBuildContext, ProductionOverrides, ProductionStage,
    ProtectionProfile, ProtectionRequest, StageIntegration,
};
use nexora_shield_dex::{Selector, SelectorKind};
use std::fs::{self, File};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

mod common;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn test_directory(label: &str) -> PathBuf {
    let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "nexora-shield-core-readiness-{}-{label}-{counter}",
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

/// Two-DEX input APK, same shape as the `pipeline.rs` fixtures.
fn two_dex_input(directory: &Path, name: &str) -> PathBuf {
    two_dex_input_with_classes(directory, name, "Lcom/test/A;", "Lcom/test/B;")
}

/// Two-DEX input APK with caller-chosen class descriptors, so two inputs
/// can be made genuinely different (different bytes, different SHA-256).
fn two_dex_input_with_classes(
    directory: &Path,
    name: &str,
    class_a: &str,
    class_b: &str,
) -> PathBuf {
    let input = directory.join(name);
    let a = common::build_test_dex(class_a, "run");
    let b = common::build_test_dex(class_b, "work");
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

fn prepare_context(
    input: &Path,
    output: &Path,
    profile: ProtectionProfile,
    selectors: &DexSelectorPolicy,
) -> ProductionBuildContext {
    ProductionBuildContext::prepare_with_selection(
        &request_for(input, output, profile),
        &ProductionOverrides::default(),
        selectors,
    )
    .expect("prepare valid plan")
}

fn integration_of(context: &ProductionBuildContext, stage: ProductionStage) -> StageIntegration {
    context
        .stages()
        .iter()
        .find(|s| s.stage == stage)
        .expect("stage present in graph")
        .integration
}

/// (a) Without a plan or a validated configuration, readiness fails:
/// a fresh context keeps Inspect/Configure in `ReadOnlyPlanning` and
/// `ensure_ready()` fails for every profile.
#[test]
fn no_evidence_means_ensure_ready_fails_for_every_profile() {
    let directory = test_directory("no-evidence");
    let input = two_dex_input(&directory, "input.apk");
    for profile in [
        ProtectionProfile::Standard,
        ProtectionProfile::Hardened,
        ProtectionProfile::Maximum,
    ] {
        let context = prepare_context(
            &input,
            &directory.join(format!("out-{profile}.apk")),
            profile,
            &DexSelectorPolicy::default(),
        );
        assert_eq!(
            integration_of(&context, ProductionStage::Inspect),
            StageIntegration::ReadOnlyPlanning,
            "{profile:?}"
        );
        assert_eq!(
            integration_of(&context, ProductionStage::Configure),
            StageIntegration::ReadOnlyPlanning,
            "{profile:?}"
        );
        let missing = context.required_unintegrated();
        assert!(missing.contains(&ProductionStage::Inspect), "{profile:?}");
        assert!(missing.contains(&ProductionStage::Configure), "{profile:?}");
        let error = context
            .ensure_ready()
            .expect_err("ensure_ready must fail without readiness evidence");
        let message = error.to_string();
        assert!(message.contains("inspect"), "{profile:?}: {message}");
        assert!(message.contains("configure"), "{profile:?}: {message}");
    }
    cleanup(&directory);
}

/// (a) An invalid configuration produces no plan at all: disabling a
/// mandatory control is rejected at policy resolution, before any APK
/// parsing, so there is nothing to promote.
#[test]
fn invalid_configuration_is_rejected_before_any_plan_exists() {
    use nexora_shield_core::ProductionControl;
    let directory = test_directory("invalid-configuration");
    let input = two_dex_input(&directory, "input.apk");
    for profile in [
        ProtectionProfile::Standard,
        ProtectionProfile::Hardened,
        ProtectionProfile::Maximum,
    ] {
        let mut overrides = ProductionOverrides::default();
        overrides
            .set(ProductionControl::IntegrityGraph, false)
            .expect("set override");
        let result = ProductionBuildContext::prepare_with_selection(
            &request_for(
                &input,
                &directory.join(format!("out-{profile}.apk")),
                profile,
            ),
            &overrides,
            &DexSelectorPolicy::default(),
        );
        assert!(result.is_err(), "{profile:?}: downgrade must be rejected");
    }
    cleanup(&directory);
}

/// (b) With a valid plan + validated configuration, Inspect/Configure
/// promote and drop out of the missing set for every profile. The exact
/// remaining missing set is the executor stages (align on, unsigned, so
/// `Sign` is `Disabled` and Attestation stays `WhenSelected` under the default
/// profiles). Full `ensure_ready()` still fails — correctly — because the
/// production executor does not exist yet; its error must no longer list
/// inspect/configure.
#[test]
fn valid_plan_and_configuration_promote_inspect_and_configure() {
    let directory = test_directory("promote");
    let input = two_dex_input(&directory, "input.apk");
    let cases: [(ProtectionProfile, &[ProductionStage]); 3] = [
        (
            ProtectionProfile::Standard,
            &[
                ProductionStage::DexParse,
                ProductionStage::Compatibility,
                ProductionStage::Selectors,
                ProductionStage::DexTransform,
                ProductionStage::IntegrityGraph,
                ProductionStage::Rebuild,
                ProductionStage::Align,
                ProductionStage::FinalVerify,
                ProductionStage::Evidence,
            ],
        ),
        (
            ProtectionProfile::Hardened,
            &[
                ProductionStage::DexParse,
                ProductionStage::Compatibility,
                ProductionStage::Selectors,
                ProductionStage::DexTransform,
                ProductionStage::DataProtection,
                ProductionStage::Diversity,
                ProductionStage::IntegrityGraph,
                ProductionStage::RaspRuntime,
                ProductionStage::Rebuild,
                ProductionStage::Align,
                ProductionStage::FinalVerify,
                ProductionStage::Evidence,
            ],
        ),
        (
            ProtectionProfile::Maximum,
            &[
                ProductionStage::DexParse,
                ProductionStage::Compatibility,
                ProductionStage::Selectors,
                ProductionStage::DexTransform,
                ProductionStage::DataProtection,
                ProductionStage::NativeShield,
                ProductionStage::VmShield,
                ProductionStage::Diversity,
                ProductionStage::IntegrityGraph,
                ProductionStage::RaspRuntime,
                ProductionStage::Rebuild,
                ProductionStage::Align,
                ProductionStage::FinalVerify,
                ProductionStage::Evidence,
            ],
        ),
    ];
    for (profile, expected_missing) in cases {
        assert_promotion_for_profile(&directory, &input, profile, expected_missing);
    }
    cleanup(&directory);
}

fn assert_promotion_for_profile(
    directory: &Path,
    input: &Path,
    profile: ProtectionProfile,
    expected_missing: &[ProductionStage],
) {
    let mut context = prepare_context(
        input,
        &directory.join(format!("out-{profile}.apk")),
        profile,
        &DexSelectorPolicy::default(),
    );
    let preflight = context.inspect_dex().expect("inspect valid input");
    assert_eq!(preflight.units.len(), 2, "{profile:?}");
    let evidence = context
        .verify_readiness_inputs(&preflight)
        .expect("verify readiness inputs");
    assert_eq!(evidence.inspected_dex_count(), 2);
    assert_eq!(evidence.policy().profile, profile);
    context
        .promote_inspect_configure(&evidence)
        .expect("promote with matching evidence");
    assert_eq!(
        integration_of(&context, ProductionStage::Inspect),
        StageIntegration::ProductionIntegrated,
        "{profile:?}"
    );
    assert_eq!(
        integration_of(&context, ProductionStage::Configure),
        StageIntegration::ProductionIntegrated,
        "{profile:?}"
    );
    // No other stage moved: the promotion is scoped to Inspect/Configure.
    assert_eq!(
        integration_of(&context, ProductionStage::DexTransform),
        StageIntegration::DiagnosticOnly,
        "{profile:?}"
    );
    assert_eq!(
        integration_of(&context, ProductionStage::Evidence),
        StageIntegration::NotIntegrated,
        "{profile:?}"
    );
    assert_eq!(
        context.required_unintegrated(),
        expected_missing,
        "{profile:?}"
    );
    // Promotion is idempotent.
    context
        .promote_inspect_configure(&evidence)
        .expect("re-promotion with matching evidence succeeds");
    assert_eq!(
        integration_of(&context, ProductionStage::Inspect),
        StageIntegration::ProductionIntegrated,
        "{profile:?}"
    );
    // Full readiness still fails: the executor stages are outstanding.
    // This is the honest limit of this round, not a promotion failure.
    let error = context
        .ensure_ready()
        .expect_err("ensure_ready must still fail without the executor");
    let message = error.to_string();
    assert!(!message.contains("inspect"), "{profile:?}: {message}");
    assert!(!message.contains("configure"), "{profile:?}: {message}");
    assert!(message.contains("dex-transform"), "{profile:?}: {message}");
}

/// (c) A preflight computed against a different input snapshot does not
/// verify, so nothing promotes.
#[test]
fn preflight_from_another_snapshot_does_not_verify() {
    let directory = test_directory("wrong-snapshot");
    let input = two_dex_input(&directory, "input.apk");
    let context = prepare_context(
        &input,
        &directory.join("out.apk"),
        ProtectionProfile::Hardened,
        &DexSelectorPolicy::default(),
    );
    let preflight = context.inspect_dex().expect("inspect valid input");
    let mut forged = DexPreflight {
        inspected_input_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
            .to_owned(),
        ..preflight.clone()
    };
    assert!(context.verify_readiness_inputs(&forged).is_err());
    forged = DexPreflight {
        inspected_input_sha256: preflight.inspected_input_sha256.clone(),
        units: preflight.units[..1].to_vec(),
        ..preflight
    };
    assert!(context.verify_readiness_inputs(&forged).is_err());
    assert_eq!(
        integration_of(&context, ProductionStage::Inspect),
        StageIntegration::ReadOnlyPlanning
    );
    assert_eq!(
        integration_of(&context, ProductionStage::Configure),
        StageIntegration::ReadOnlyPlanning
    );
    assert!(context.ensure_ready().is_err());
    cleanup(&directory);
}

/// (c) Input substituted after inspection fails the TOCTOU re-check at
/// the execution boundary, so no evidence is produced.
#[test]
fn input_substituted_after_inspection_does_not_verify() {
    let directory = test_directory("tampered-input");
    let input = two_dex_input(&directory, "input.apk");
    let context = prepare_context(
        &input,
        &directory.join("out.apk"),
        ProtectionProfile::Standard,
        &DexSelectorPolicy::default(),
    );
    let preflight = context.inspect_dex().expect("inspect valid input");
    fs::write(&input, b"source substituted after planning").expect("tamper input");
    let error = context
        .verify_readiness_inputs(&preflight)
        .expect_err("tampered input must fail the boundary re-check");
    assert!(
        error.to_string().contains("changed after production plan"),
        "unexpected error: {error}"
    );
    cleanup(&directory);
}

/// (c) Evidence verified against one plan cannot promote another plan:
/// a different profile (hence a different frozen policy) rejects it,
/// a different selector set rejects it, and a different input rejects it.
#[test]
fn evidence_from_another_plan_does_not_promote() {
    let directory = test_directory("cross-plan-evidence");
    let input = two_dex_input(&directory, "input.apk");
    let other_input =
        two_dex_input_with_classes(&directory, "other.apk", "Lcom/test/C;", "Lcom/test/D;");

    // Source plan: Standard profile, default selectors, `input`.
    let source = prepare_context(
        &input,
        &directory.join("out-source.apk"),
        ProtectionProfile::Standard,
        &DexSelectorPolicy::default(),
    );
    let preflight = source.inspect_dex().expect("inspect valid input");
    let evidence = source
        .verify_readiness_inputs(&preflight)
        .expect("verify source readiness");

    // Different profile => different frozen policy.
    let mut hardened = prepare_context(
        &input,
        &directory.join("out-hardened.apk"),
        ProtectionProfile::Hardened,
        &DexSelectorPolicy::default(),
    );
    assert!(hardened.promote_inspect_configure(&evidence).is_err());
    assert_eq!(
        integration_of(&hardened, ProductionStage::Inspect),
        StageIntegration::ReadOnlyPlanning
    );

    // Different selector set => different frozen configuration.
    let mut selectors = DexSelectorPolicy::default();
    selectors
        .add_exclude(Selector::new(SelectorKind::Any, "Lcom/test/B;", None).expect("selector"))
        .expect("add exclude");
    let mut reselect = prepare_context(
        &input,
        &directory.join("out-reselect.apk"),
        ProtectionProfile::Standard,
        &selectors,
    );
    assert!(reselect.promote_inspect_configure(&evidence).is_err());
    assert_eq!(
        integration_of(&reselect, ProductionStage::Configure),
        StageIntegration::ReadOnlyPlanning
    );

    // Different input => different frozen snapshot.
    let mut other = prepare_context(
        &other_input,
        &directory.join("out-other.apk"),
        ProtectionProfile::Standard,
        &DexSelectorPolicy::default(),
    );
    assert!(other.promote_inspect_configure(&evidence).is_err());
    assert_eq!(
        integration_of(&other, ProductionStage::Inspect),
        StageIntegration::ReadOnlyPlanning
    );
    assert!(other.ensure_ready().is_err());
    cleanup(&directory);
}
