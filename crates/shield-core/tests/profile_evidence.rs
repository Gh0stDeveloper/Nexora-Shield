//! Round 8 (analyst C): the production evidence records the profile
//! faithfully — what was requested, what was actually applied, and
//! every degradation with its exact reason.
//!
//! The contract under test (UNIVERSAL-PLAN §R5 deliverable 3,
//! checklist §10 "Perfil aplicado = perfil pedido"):
//!
//! * the evidence document and the summary list ONLY the stages that
//!   actually ran and verified (`applied_stages`);
//! * a stage the profile did not select is absent, not a degradation;
//! * a stage that ran differently from requested (rename guard,
//!   flow layers off) is still applied, with the guard's exact
//!   reason recorded as a degradation;
//! * requested == applied when nothing degraded;
//! * a build that fails closed produces NO success evidence document.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    applied_stage_names, build_production_evidence, derive_profile_evidence, DiversitySeedEvidence,
    ModuleApplication, ObfuscationLevel, OpaqueBlobCounts, ProductionEvidenceInput,
    ProductionStage, ProductionStageEvidence, ProfileDegradation, RuntimeStageEvidence,
    StageIntegration, StageRequirement, StagedDexResult,
};
use nexora_shield_package::{ApkInspection, DexFileInspection, ManifestFormat, ManifestInspection};
use std::collections::BTreeMap;

fn stage(stage: ProductionStage, verified: bool) -> ProductionStageEvidence {
    ProductionStageEvidence::new(
        stage,
        StageRequirement::Required,
        if verified {
            StageIntegration::ProductionIntegrated
        } else {
            StageIntegration::NotIntegrated
        },
        if verified {
            Some("verified".to_owned())
        } else {
            None
        },
    )
}

fn test_inspection(sha256: &str) -> ApkInspection {
    ApkInspection {
        file_size: 42,
        sha256: sha256.to_owned(),
        entry_count: 3,
        manifest: ManifestInspection {
            format: ManifestFormat::BinaryXml,
            compression_method: 0,
            compressed_size: 1,
            uncompressed_size: 1,
            crc32: 0,
            content_sha256: None,
        },
        dex_files: vec![DexFileInspection {
            name: "classes.dex".to_owned(),
            index: 0,
            compressed_size: 1,
            uncompressed_size: 1,
            crc32: 0,
        }],
        dex_sequence_contiguous: true,
        legacy_signature_entries: Vec::new(),
    }
}

fn dex_result() -> StagedDexResult {
    StagedDexResult {
        dex_units: 1,
        changed_dex_units: 1,
        skipped_cross_dex_rename_units: 0,
        source_files_removed: 0,
        debug_info_detached: 0,
        name_records: 1,
        verified_code_items: 1,
        flattened_methods: 0,
        strings_obfuscated: 0,
        rename_disabled_reason: None,
        flow_disabled_reason: None,
        rename_ran: false,
        strings_layer_ran: false,
        strings_layer_disabled_reason: None,

        o3: nexora_shield_core::O3Outcome::default(),
        opaque_blobs_copied: OpaqueBlobCounts::default(),
        verifications_passed: vec!["dex-verified".to_owned()],
        output_sha256: "bb".to_owned(),
        manifest_diff: Vec::new(),
        resource_diff: Vec::new(),
        arsc_allowlisted_classes: Vec::new(),
        units: Vec::new(),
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
    }
}

fn runtime_evidence() -> RuntimeStageEvidence {
    RuntimeStageEvidence {
        input_sha256: "aa".to_owned(),
        output_sha256: "bb".to_owned(),
        runtime_fingerprint: "fp".to_owned(),
        protected_strings: 0,
        protected_constants: 0,
        protected_resources: 0,
        asset_calls: 0,
        virtualized_methods: 0,
        dex_units: 1,
        packed_dex_units: 0,
        launcher_exempt_classes: Vec::new(),
        component_factory: false,
        component_factory_delegate: None,
        native_sha256: BTreeMap::new(),
        foreign_libraries: Vec::new(),
        native_containers: Vec::new(),
        diversity: None,
    }
}

/// A guard-only (partial) profile: the required stages verified, the
/// optional controls not selected, align/sign disabled for the request.
/// `input`/`output`/`dex`/`runtime` are leaked into statics for the
/// test only (the test binary never frees them anyway).
fn partial_input() -> ProductionEvidenceInput<'static> {
    let input = Box::leak(Box::new(test_inspection("aa")));
    let output = Box::leak(Box::new(test_inspection("bb")));
    let dex = Box::leak(Box::new(dex_result()));
    let runtime = Box::leak(Box::new(runtime_evidence()));
    let native_libraries = Box::leak(Box::new(BTreeMap::new()));
    let tool_versions = Box::leak(Box::new(BTreeMap::new()));
    let modules = Box::leak(Box::new(ModuleApplication::default()));
    let mut executed_controls = BTreeMap::new();
    for control in [
        "data-protection",
        "native-shield",
        "vm-shield",
        "diversity",
        "integrity-graph",
        "rasp-runtime",
        "attestation",
    ] {
        executed_controls.insert(control.to_owned(), false);
    }
    ProductionEvidenceInput {
        build_id: "test-build",
        application_id: "com.test.app",
        profile: "standard",
        input,
        output,
        stages: vec![
            stage(ProductionStage::DexTransform, true),
            stage(ProductionStage::DataProtection, true),
            stage(ProductionStage::VmShield, true),
            stage(ProductionStage::NativeShield, true),
            stage(ProductionStage::IntegrityGraph, true),
            stage(ProductionStage::RaspRuntime, true),
            stage(ProductionStage::Rebuild, true),
            stage(ProductionStage::Align, true),
            stage(ProductionStage::Sign, true),
            stage(ProductionStage::FinalVerify, true),
            stage(ProductionStage::Evidence, true),
        ],
        executed_controls,
        dex,
        runtime,
        native_source_sha256: "cc",
        native_libraries,
        tool_versions,
        diversity: DiversitySeedEvidence::skipped(),
        signer_sha256: "dd",
        graph_checks_verified: 2,
        rasp_mode: "monitor",
        host_rasp_policy_verified: true,
        aligned: true,
        signed: true,
        requested_profile: None,
        additions: &[],
        modules,
    }
}

fn evidence_json(input: &ProductionEvidenceInput) -> serde_json::Value {
    let bytes = build_production_evidence(input).expect("evidence must build");
    serde_json::from_slice(&bytes).expect("evidence JSON must parse")
}

#[test]
fn partial_profile_lists_only_applied_stages() {
    let mut input = partial_input();
    // Guard-only: the optional stages were not selected (control off,
    // not integrated) and align/sign were not requested for this run.
    // A stage the profile did not select is absent — not a
    // degradation, and never listed as applied.
    input.stages = vec![
        stage(ProductionStage::DexTransform, true),
        ProductionStageEvidence::new(
            ProductionStage::DataProtection,
            StageRequirement::WhenSelected,
            StageIntegration::NotIntegrated,
            None,
        ),
        ProductionStageEvidence::new(
            ProductionStage::VmShield,
            StageRequirement::WhenSelected,
            StageIntegration::NotIntegrated,
            None,
        ),
        ProductionStageEvidence::new(
            ProductionStage::Diversity,
            StageRequirement::WhenSelected,
            StageIntegration::NotIntegrated,
            None,
        ),
        stage(ProductionStage::IntegrityGraph, true),
        ProductionStageEvidence::new(
            ProductionStage::Align,
            StageRequirement::Disabled,
            StageIntegration::NotIntegrated,
            None,
        ),
        ProductionStageEvidence::new(
            ProductionStage::Sign,
            StageRequirement::Disabled,
            StageIntegration::NotIntegrated,
            None,
        ),
        stage(ProductionStage::Rebuild, true),
        stage(ProductionStage::FinalVerify, true),
        stage(ProductionStage::Evidence, true),
    ];
    let value = evidence_json(&input);
    let applied = value["applied_stages"]
        .as_array()
        .expect("applied_stages must be an array");
    let names: Vec<&str> = applied
        .iter()
        .map(|entry| entry.as_str().expect("stage names are strings"))
        .collect();
    assert_eq!(
        names,
        [
            "dex-transform",
            "integrity-graph",
            "rebuild",
            "final-verify",
            "evidence"
        ]
    );
    for not_applied in ["data-protection", "vm-shield", "diversity", "align", "sign"] {
        assert!(
            !names.contains(&not_applied),
            "{not_applied} did not run and must not be listed as applied"
        );
    }
    // The same predicate is what the summary must use for its stage
    // list (hook H2): only production-integrated stages.
    assert_eq!(applied_stage_names(&input.stages), names);
    // Nothing was requested-but-not-applied, so no degradation.
    assert_eq!(value["degradations"], serde_json::json!([]));
    assert_eq!(value["additions"], serde_json::json!([]));
}

#[test]
fn requested_equals_applied_without_degradation() {
    let input = partial_input();
    let value = evidence_json(&input);
    assert_eq!(value["requested_profile"], "standard");
    assert_eq!(value["applied_profile"], "standard");
    assert_eq!(value["profile"], "standard");
    assert_eq!(value["requested_profile"], value["applied_profile"]);
    assert_eq!(value["degradations"], serde_json::json!([]));
}

#[test]
fn rename_guard_degradation_recorded_with_exact_reason() {
    let mut input = partial_input();
    // The round-4 rename guard reason, verbatim: renaming disabled
    // because the input ships native methods. The dex-transform stage
    // still ran (without renaming), so it stays applied — with the
    // deviation recorded.
    let reason = "DEX renaming disabled: native methods in classes.dex";
    input.dex = Box::leak(Box::new(StagedDexResult {
        rename_disabled_reason: Some(reason.to_owned()),
        ..dex_result()
    }));
    let value = evidence_json(&input);
    assert_eq!(
        value["degradations"],
        serde_json::json!([{"stage": "dex-transform", "reason": reason}])
    );
    assert_eq!(value["requested_profile"], value["applied_profile"]);
    let applied = value["applied_stages"].as_array().unwrap();
    assert!(
        applied.iter().any(|entry| entry == "dex-transform"),
        "dex-transform ran (without renaming) and stays applied"
    );
}

#[test]
fn flow_layers_disabled_recorded_with_exact_reason() {
    let mut input = partial_input();
    let reason = "flow and string layers need a provisioned diversity seed; none was supplied";
    input.dex = Box::leak(Box::new(StagedDexResult {
        flow_disabled_reason: Some(reason.to_owned()),
        ..dex_result()
    }));
    let value = evidence_json(&input);
    assert_eq!(
        value["degradations"],
        serde_json::json!([{"stage": "dex-transform", "reason": reason}])
    );
}

#[test]
fn both_dex_guards_recorded_in_order() {
    let mut input = partial_input();
    input.dex = Box::leak(Box::new(StagedDexResult {
        rename_disabled_reason: Some(
            "renaming requires a provisioned diversity seed; none was supplied".to_owned(),
        ),
        flow_disabled_reason: Some(
            "flow and string layers need a provisioned diversity seed; none was supplied"
                .to_owned(),
        ),
        ..dex_result()
    }));
    let value = evidence_json(&input);
    let degradations = value["degradations"].as_array().unwrap();
    assert_eq!(degradations.len(), 2);
    assert_eq!(degradations[0]["stage"], "dex-transform");
    assert_eq!(
        degradations[0]["reason"],
        "renaming requires a provisioned diversity seed; none was supplied"
    );
    assert_eq!(degradations[1]["stage"], "dex-transform");
    assert_eq!(
        degradations[1]["reason"],
        "flow and string layers need a provisioned diversity seed; none was supplied"
    );
}

#[test]
fn enabled_but_unverified_when_selected_stage_is_a_degradation() {
    // Defensive branch: today the orchestrator fails the run closed
    // before the evidence builder when an enabled stage does not
    // verify, so a built document never hits this — but if that ever
    // changes, the gap is recorded, never silent.
    let mut stages = vec![stage(ProductionStage::DexTransform, true)];
    stages.push(ProductionStageEvidence::new(
        ProductionStage::DataProtection,
        StageRequirement::WhenSelected,
        StageIntegration::NotIntegrated,
        None,
    ));
    let mut controls = BTreeMap::new();
    controls.insert("data-protection".to_owned(), true);
    let evidence = derive_profile_evidence(
        "standard",
        "standard",
        &stages,
        &controls,
        &dex_result(),
        Vec::new(),
    );
    assert_eq!(evidence.applied_stages, vec!["dex-transform".to_owned()]);
    assert_eq!(evidence.degradations.len(), 1);
    assert_eq!(evidence.degradations[0].stage, "data-protection");
    assert!(
        evidence.degradations[0]
            .reason
            .contains("no verified evidence"),
        "reason must state the missing verification: {}",
        evidence.degradations[0].reason
    );
}

#[test]
fn addition_records_a_stage_the_profile_did_not_ask_for() {
    let stages = vec![stage(ProductionStage::DexTransform, true)];
    let evidence = derive_profile_evidence(
        "standard",
        "standard",
        &stages,
        &BTreeMap::new(),
        &dex_result(),
        vec![ProfileDegradation::new(
            "integrity-graph",
            "auto-included: required by the dex-transform stage",
        )],
    );
    assert_eq!(evidence.degradations, Vec::new());
    assert_eq!(
        evidence.additions,
        vec![ProfileDegradation::new(
            "integrity-graph",
            "auto-included: required by the dex-transform stage",
        )]
    );
}

#[test]
fn failed_build_writes_no_success_evidence() {
    // A Required stage without verified evidence: the builder refuses
    // instead of emitting bytes, so a build that fails closed before
    // protecting has no "success" evidence document at all — only the
    // error. This is the fail-closed side of point 3: an invalid
    // profile (rejected at parse time by analyst A) never reaches a
    // build, and a build that does not complete never reaches this
    // builder with a complete stage list.
    let mut input = partial_input();
    input.stages = vec![
        stage(ProductionStage::DexTransform, true),
        stage(ProductionStage::NativeShield, false),
    ];
    let result = build_production_evidence(&input);
    assert!(
        matches!(&result, Err(error) if error.to_string().contains("native-shield")),
        "refusal must name the unverified stage, got: {result:?}"
    );
}
