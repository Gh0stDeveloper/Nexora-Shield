//! Round 9 (G0 attestation) plan/profile tests, analyst D.
//!
//! Scope: the attestation contract at the production-plan level
//! after analyst C landed the R10 executor seam (`attestation_executor.rs`,
//! `NO_ATTESTATION_PROVIDER`, `AttestationVerifier`, `attest` on the
//! executor trait). The round-8 rule ("attestation can never
//! promote") is gone: attestation now promotes like any other
//! `WhenSelected` stage — only when the control is enabled — and
//! the orchestrator promotes it only after
//! `verify_attestation_outcome` passed. These tests pin that
//! contract from three angles:
//!
//! * plan: attestation unselected is `WhenSelected` and never blocks
//!   `ensure_ready()`; attestation selected is `Required`, promotes
//!   with well-formed evidence, and unblocks `ensure_ready()`; an
//!   unselected attestation cannot promote, with the generic plan
//!   reason.
//! * profile: a user YAML that selects attestation resolves to an
//!   enabled control, and a YAML that does not select it leaves it off.
//! * executor gate: attestation selected on the ordinary lane with
//!   no provider configured fails closed before any executor method
//!   runs, with the exact `NO_ATTESTATION_PROVIDER` reason and no
//!   output APK.
//!
//! What these tests do NOT cover: the executor-level refusal with a
//! provider attached (already pinned in `registered_executor.rs`
//! unit tests, `attest_without_provider_fails_closed_with_the_exact_reason`
//! and `attest_returns_a_rejection_for_the_orchestrator_to_refuse`),
//! the full-cycle accept/reject with a stub verifier (gated,
//! `tests/attestation_e2e.rs`), the executor-level refusal with the
//! fake executor (already pinned in `tests/executor.rs`,
//! `executor_refuses_attestation_before_any_stage_runs`), and the
//! stub provider itself (covered in `shield-attestation`,
//! `round9_attestation.rs` and `round9_verification.rs`).
//!
//! No production code is touched here: every stage promotion below
//! uses the public promotion API with well-formed evidence, exactly as
//! the executor does for the stages it owns.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    parse_user_profile, protect_production_apk_with_overrides, DexSelectorPolicy,
    ProductionBuildContext, ProductionControl, ProductionOverrides, ProductionStage,
    ProtectionProfile, ProtectionRequest, StageEvidence, StageIntegration, StageRequirement,
    NO_ATTESTATION_PROVIDER,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn test_directory(label: &str) -> PathBuf {
    let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "nexora-shield-core-attestation-{}-{label}-{counter}",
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

fn fixture_input(directory: &Path, name: &str) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/executor_fixture/executor_fixture.apk");
    let input = directory.join(name);
    fs::copy(&source, &input).expect("copy executor fixture");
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

/// Prepare a context and promote Inspect/Configure through the real
/// readiness sequence, the same sequence the wrapper performs before
/// the executor runs.
fn ready_context(
    input: &Path,
    output: &Path,
    profile: ProtectionProfile,
    overrides: &ProductionOverrides,
) -> ProductionBuildContext {
    let mut context = ProductionBuildContext::prepare_with_selection(
        &request_for(input, output, profile),
        overrides,
        &DexSelectorPolicy::default(),
    )
    .expect("prepare valid plan");
    let preflight = context.inspect_dex().expect("inspect fixture input");
    let evidence = context
        .verify_readiness_inputs(&preflight)
        .expect("verify readiness inputs");
    context
        .promote_inspect_configure(&evidence)
        .expect("promote inspect/configure");
    context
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

fn stage_evidence(stage: ProductionStage) -> StageEvidence {
    StageEvidence {
        stage: stage.as_str().to_owned(),
        requirement: StageRequirement::Required.as_str().to_owned(),
        integration: StageIntegration::ProductionIntegrated.as_str().to_owned(),
        artifact_sha256: None,
        detail: "round-9 attestation test".to_owned(),
    }
}

/// Promote every `Required` stage except `Attestation` with
/// well-formed evidence. Inspect/Configure are already promoted by
/// `ready_context` through the readiness rule; the rest promote here
/// through the public executor-stage API, as the executor does.
fn promote_all_required_except_attestation(context: &mut ProductionBuildContext) {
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
            requirement_of(context, stage),
            StageRequirement::Required,
            "{stage:?} must be Required in the Standard unsigned plan"
        );
        context
            .promote_executor_stage(stage, &stage_evidence(stage))
            .expect("promote required stage");
    }
}

/// Attestation not selected: the stage stays `WhenSelected` /
/// `NotIntegrated` and `ensure_ready()` passes once every `Required`
/// stage is promoted. An unselected optional stage must never block
/// readiness.
#[test]
fn attestation_unselected_does_not_block_ensure_ready() {
    let directory = test_directory("unselected");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let mut context = ready_context(
        &input,
        &output,
        ProtectionProfile::Standard,
        &ProductionOverrides::default(),
    );
    assert_eq!(
        requirement_of(&context, ProductionStage::Attestation),
        StageRequirement::WhenSelected
    );
    assert_eq!(
        integration_of(&context, ProductionStage::Attestation),
        StageIntegration::NotIntegrated
    );
    assert!(
        !context.policy().enabled(ProductionControl::Attestation),
        "Standard without overrides must not enable attestation"
    );

    promote_all_required_except_attestation(&mut context);
    assert_eq!(context.required_unintegrated(), Vec::new());
    context
        .ensure_ready()
        .expect("ensure_ready with attestation unselected");
    cleanup(&directory);
}

/// Attestation selected: the stage becomes `Required` and promotes
/// with well-formed evidence like any other `Required` stage, so
/// `ensure_ready()` passes once every `Required` stage is promoted.
/// (Round 9, R10: the "can never promote" rule is gone — the
/// orchestrator promotes attestation only after
/// `verify_attestation_outcome` passed; the promotion API itself no
/// longer special-cases the stage. The fail-closed gate for a run
/// without a provider is pinned in
/// `attestation_selected_without_provider_fails_closed_before_any_output`
/// below, at the executor level.)
#[test]
fn attestation_selected_promotes_and_unblocks_ensure_ready() {
    let directory = test_directory("selected");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let mut overrides = ProductionOverrides::default();
    overrides
        .set(ProductionControl::Attestation, true)
        .expect("enable attestation override");
    let mut context = ready_context(&input, &output, ProtectionProfile::Standard, &overrides);
    assert_eq!(
        requirement_of(&context, ProductionStage::Attestation),
        StageRequirement::Required
    );

    context
        .promote_executor_stage(
            ProductionStage::Attestation,
            &stage_evidence(ProductionStage::Attestation),
        )
        .expect("selected attestation promotes with well-formed evidence");
    assert_eq!(
        integration_of(&context, ProductionStage::Attestation),
        StageIntegration::ProductionIntegrated
    );

    promote_all_required_except_attestation(&mut context);
    assert_eq!(context.required_unintegrated(), Vec::new());
    context
        .ensure_ready()
        .expect("ensure_ready with attestation selected and promoted");
    cleanup(&directory);
}

/// The promotion refusal when attestation is NOT selected: a
/// `WhenSelected` stage whose control is off cannot promote, with
/// the generic plan reason. The stage is not special-cased anymore —
/// it promotes exactly when the frozen policy enables it.
#[test]
fn attestation_unselected_cannot_promote() {
    let directory = test_directory("unselected-cannot-promote");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let mut context = ready_context(
        &input,
        &output,
        ProtectionProfile::Standard,
        &ProductionOverrides::default(),
    );
    let error = context
        .promote_executor_stage(
            ProductionStage::Attestation,
            &stage_evidence(ProductionStage::Attestation),
        )
        .expect_err("unselected attestation must not promote");
    assert_eq!(
        error.to_string(),
        "invalid request: stage 'attestation' cannot promote in this production plan",
        "unselected promotion refusal must name the stage and the plan"
    );
    cleanup(&directory);
}

/// Attestation selected on the ordinary lane, with no provider
/// configured anywhere: the run fails closed at the orchestrator's
/// gate — before any executor method runs, before the workspace
/// exists — with the exact `NO_ATTESTATION_PROVIDER` reason, and
/// produces no output APK. This is the profile-visible form of "no
/// provider": a YAML that selects attestation, run without a
/// provider, never yields an APK.
#[test]
fn attestation_selected_without_provider_fails_closed_before_any_output() {
    let directory = test_directory("no-provider");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("must-not-exist.apk");
    let mut overrides = ProductionOverrides::default();
    overrides
        .set(ProductionControl::Attestation, true)
        .expect("enable attestation override");
    let request = request_for(&input, &output, ProtectionProfile::Standard);
    let error = protect_production_apk_with_overrides(&request, &overrides)
        .expect_err("attestation without a provider must fail closed");
    assert_eq!(
        error.to_string(),
        format!("invalid request: {NO_ATTESTATION_PROVIDER}"),
        "the refusal must be the exact no-provider reason"
    );
    assert!(
        !output.exists(),
        "a refused run must not produce an output APK"
    );
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// A user YAML that selects attestation resolves to an enabled
/// control; a YAML that does not mention it leaves it off. This is
/// the profile side of the fail-closed contract: the refusal in the
/// plan tests above is reachable from a profile the user can write.
#[test]
fn attestation_yaml_profile_resolves_to_an_enabled_control() {
    let selected = parse_user_profile(
        "profile: standard\nprotections:\n  rename: true\n  attestation: true\n",
    )
    .expect("parse attestation profile")
    .resolve()
    .expect("resolve attestation profile");
    assert!(
        selected.policy.enabled(ProductionControl::Attestation),
        "YAML with attestation: true must enable the control"
    );

    let unselected = parse_user_profile("profile: standard\nprotections:\n  rename: true\n")
        .expect("parse plain profile")
        .resolve()
        .expect("resolve plain profile");
    assert!(
        !unselected.policy.enabled(ProductionControl::Attestation),
        "YAML without attestation must leave the control off"
    );
}
