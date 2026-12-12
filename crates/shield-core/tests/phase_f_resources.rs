//! Phase F task 4: resource + asset rename round-trips on the two
//! real targets, gated by environment variables (same variables as
//! `phase_f_inventory.rs`; unset → skip, CI stays green).
//!
//! Diagnostic lane (`transform_dex`): file-backed `res/` entries are
//! renamed (zip + arsc key pool + arsc path together), resource ids
//! are unchanged (the writer verifies id stability internally), and
//! the zip res-name diff matches the reported rename count exactly.
//! Production lane (`stage_dex_for_executor`): renames run only when
//! obfuscation is provisioned; the Standard-shaped config records
//! the off reason instead.
//!
//! Player is minSdk 24: filename-only renames have no minSdk gate
//! (the minSdk 28 floor covers the encrypted-asset stream), so the
//! diagnostic leg runs there too.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    DexTransformOptions, ProductionBuildContext, ProductionOverrides, ProtectionProfile,
    ProtectionRequest,
};
use nexora_shield_dex::{FlowLayerConfig, MultiDexRewriteConfig, RenameConfig};
use nexora_shield_package::{read_zip_directory, sha256_file};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn target_path(var: &str) -> Option<PathBuf> {
    match std::env::var(var) {
        Ok(path) if !path.is_empty() => Some(PathBuf::from(path)),
        _ => None,
    }
}

fn test_directory(label: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/phasef-resources-tmp")
        .join(format!(
            "phasef-resources-tmp/nexora-phasef-resources-{}-{label}-{id}",
            std::process::id()
        ));
    fs::create_dir_all(&path).unwrap();
    path
}

fn context_for(input: &Path, directory: &Path) -> ProductionBuildContext {
    let request = ProtectionRequest {
        input: input.to_owned(),
        output: directory.join("planned.apk"),
        profile: ProtectionProfile::Standard,
        align: false,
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
    ProductionBuildContext::prepare_with_selection(
        &request,
        &ProductionOverrides::default(),
        &nexora_shield_core::DexSelectorPolicy::default(),
    )
    .unwrap()
}

fn entry_names(apk: &Path) -> BTreeSet<String> {
    read_zip_directory(apk)
        .expect("read ZIP")
        .entries
        .iter()
        .map(|entry| entry.name.clone())
        .collect()
}

/// Res/ zip-name diff pairs between input and output: each renamed
/// entry removes one old name and adds one new name.
fn res_rename_pairs(before: &BTreeSet<String>, after: &BTreeSet<String>) -> usize {
    let removed = before
        .difference(after)
        .filter(|name| name.starts_with("res/"))
        .count();
    let added = after
        .difference(before)
        .filter(|name| name.starts_with("res/"))
        .count();
    assert_eq!(removed, added, "res/ renames remove and add equally");
    removed
}

fn run_diagnostic(label: &str, apk: &Path) -> (PathBuf, nexora_shield_core::DexTransformReport) {
    let directory = test_directory(label);
    let input = directory.join("input.apk");
    fs::copy(apk, &input).expect("copy target APK to temp dir");
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .expect("diagnostic transform_dex round-trip");
    assert_eq!(report.output_sha256, sha256_file(&staging).unwrap());
    // Measurement aid (Phase F task 4 aapt2 oracle): keep a copy of
    // the diagnostic staging APK when asked.
    if let Ok(keep) = std::env::var("PHASEF_RESOURCES_KEEP_DIR") {
        let _ = fs::create_dir_all(&keep);
        let _ = fs::copy(
            &staging,
            Path::new(&keep).join(format!("{label}-staging.apk")),
        );
    }
    let pairs = res_rename_pairs(&entry_names(&input), &entry_names(&staging));
    println!(
        "{label} task4 diagnostic: resources_renamed={} zip_pairs={} disabled={:?} exclusions={:?}",
        report.resources_renamed,
        pairs,
        report.resource_rename_disabled_reason,
        report
            .resource_exclusions
            .iter()
            .map(|summary| (summary.reason.as_str(), summary.count))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        pairs, report.resources_renamed,
        "zip res-name diff must match the reported resource rename count"
    );
    assert!(
        report.resources_renamed > 0,
        "{label}: expected resource renames to run"
    );
    assert_eq!(report.resource_rename_disabled_reason, None);
    (directory, report)
}

fn provisioned_config() -> MultiDexRewriteConfig {
    MultiDexRewriteConfig {
        rename: Some(RenameConfig {
            seed: 0x51,
            ..RenameConfig::default()
        }),
        strip_metadata: true,
        conservative_cross_dex_reflection: true,
        flow: Some(FlowLayerConfig {
            seed: 0x51,
            flatten_control_flow: false,
            obfuscate_strings: false,
            excluded_methods: Vec::new(),
            o3: None,
        }),
        reflection_allowlist: None,
        rename_selection: None,
        protected_asset_paths: BTreeSet::new(),
    }
}

fn run_production_staging(
    label: &str,
    apk: &Path,
) -> (PathBuf, nexora_shield_core::StagedDexResult) {
    let directory = test_directory(label);
    let input = directory.join("input.apk");
    fs::copy(apk, &input).expect("copy target APK to temp dir");
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let (result, _records) = context
        .stage_dex_for_executor(&staging, &provisioned_config())
        .expect("production-lane staging round-trip");
    let pairs = res_rename_pairs(&entry_names(&input), &entry_names(&staging));
    println!(
        "{label} task4 production: resources_renamed={} zip_pairs={} assets={} asset_disabled={:?} resource_disabled={:?}",
        result.resources_renamed,
        pairs,
        result.assets_renamed_count,
        result.asset_rename_disabled_reason,
        result.resource_rename_disabled_reason
    );
    assert_eq!(pairs, result.resources_renamed);
    assert!(
        result.resources_renamed > 0,
        "{label}: production resource renames must run"
    );
    assert_eq!(result.resource_rename_disabled_reason, None);
    (directory, result)
}

#[test]
fn vpn_diagnostic_resource_round_trip() {
    let Some(apk) = target_path("NEXORA_SHIELD_VPN_APK") else {
        println!("skip: NEXORA_SHIELD_VPN_APK is unset");
        return;
    };
    let (directory, _report) = run_diagnostic("vpn-diag", &apk);
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn player_diagnostic_resource_round_trip() {
    let Some(apk) = target_path("NEXORA_SHIELD_PLAYER_APK") else {
        println!("skip: NEXORA_SHIELD_PLAYER_APK is unset");
        return;
    };
    let (directory, _report) = run_diagnostic("player-diag", &apk);
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn vpn_production_lane_resource_round_trip() {
    let Some(apk) = target_path("NEXORA_SHIELD_VPN_APK") else {
        println!("skip: NEXORA_SHIELD_VPN_APK is unset");
        return;
    };
    let (directory, _result) = run_production_staging("vpn-prod", &apk);
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn player_production_lane_resource_round_trip() {
    // Player is minSdk 24: the production *staging* lane still runs
    // filename-only renames (no minSdk gate on filenames); the full
    // protect eligibility floor is a separate executor concern.
    let Some(apk) = target_path("NEXORA_SHIELD_PLAYER_APK") else {
        println!("skip: NEXORA_SHIELD_PLAYER_APK is unset");
        return;
    };
    let (directory, _result) = run_production_staging("player-prod", &apk);
    let _ = fs::remove_dir_all(&directory);
}
