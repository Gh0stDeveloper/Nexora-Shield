//! Phase F task 2: inventory-driven DEX rename round-trip on the
//! two real targets, gated by environment variables (same variables
//! as `phase_f_inventory.rs`; unset → skip, CI stays green).
//!
//! Diagnostic lane (`transform_dex`): the renamed DEX re-parses and
//! validates, the staged APK verifies inside the stage, the VPN
//! renames > 0 symbols, and Player renames its 4 manifest-component
//! classes (renamable-with-relink since the task 2 correction; the
//! native-method class and the Room pair stay excluded). Inputs are
//! copied to a temp dir and only read.
//!
//! Goldens re-measured in Phase F task 6 (2026-12-07): the task 2
//! correction made manifest components renamable-with-relink, so
//! the VPN renamable count is 16 (`renamed_symbols=120`) and Player
//! renames 6 symbols over 4 renamable classes — the pre-correction
//! goldens (12 / 0) failed this gated run and were updated to the
//! measured values, matching `phase_f_inventory`.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    DexTransformOptions, ObfuscationLevel, ProductionBuildContext, ProductionOverrides,
    ProtectionProfile, ProtectionRequest,
};
use nexora_shield_dex::{DexParser, DexValidator};
use nexora_shield_package::{read_decoded_entry, read_zip_directory, sha256_file};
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
    // Under the target dir, not `/tmp`: real targets are 60–107 MB
    // and the copies plus staging output do not fit a small tmpfs.
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/phasef-rename-tmp")
        .join(format!(
            "phasef-rename-tmp/nexora-phasef-rename-{}-{label}-{id}",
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

fn output_dex_strings(staging: &Path) -> BTreeSet<String> {
    let directory = read_zip_directory(staging).expect("read staged ZIP");
    let entry = directory
        .entries
        .iter()
        .find(|entry| entry.name == "classes.dex")
        .expect("classes.dex in staged APK");
    let bytes = read_decoded_entry(staging, entry, 64 * 1024 * 1024).expect("read staged DEX");
    let parsed = DexParser::parse(&bytes).expect("staged DEX re-parses");
    let _ = DexValidator::validate(&parsed).expect("staged DEX validates");
    parsed
        .strings
        .iter()
        .map(|string| string.value.clone())
        .collect()
}

fn run_transform(label: &str, apk: &Path) -> (PathBuf, nexora_shield_core::DexTransformReport) {
    let directory = test_directory(label);
    let input = directory.join("input.apk");
    fs::copy(apk, &input).expect("copy target APK to temp dir");
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .expect("diagnostic transform_dex round-trip");
    assert_eq!(report.output_sha256, sha256_file(&staging).unwrap());
    (directory, report)
}

#[test]
fn vpn_diagnostic_rename_round_trip() {
    let Some(apk) = target_path("NEXORA_SHIELD_VPN_APK") else {
        println!("skip: NEXORA_SHIELD_VPN_APK is unset");
        return;
    };
    let (directory, report) = run_transform("vpn", &apk);
    println!(
        "VPN task2: renamed_symbols={} reason={:?} level={:?} inventory={:?}",
        report.renamed_symbols,
        report.rename_disabled_reason,
        report.obfuscation_level,
        report.obfuscation_inventory
    );
    assert!(
        report.renamed_symbols > 0,
        "VPN rename must rename > 0 symbols (16 renamable own classes)"
    );
    assert_eq!(report.renamed_symbols, 120);
    assert_eq!(report.rename_disabled_reason, None);
    assert_eq!(report.obfuscation_level, ObfuscationLevel::SafeRename);
    let summary = report.obfuscation_inventory.expect("inventory recorded");
    assert_eq!(summary.renamable_classes, 16);
    assert_eq!(summary.excluded_classes, 6);
    assert_eq!(summary.manifest_component_classes, 4);
    assert_eq!(summary.unresolved_reflection_sites, 28);
    assert!(!summary.native_unparseable);

    let staging = directory.join("staging.apk");
    let strings = output_dex_strings(&staging);
    // Renamable own classes are gone from the shipped DEX...
    for descriptor in [
        "Lcom/ghostnexora/vpn/util/VpnProfileDocument;",
        "Lcom/ghostnexora/vpn/tunnel/JschRuntime;",
        "Lcom/ghostnexora/vpn/data/model/AppRoutingPreferences;",
    ] {
        assert!(
            !strings.contains(descriptor),
            "renamable descriptor {descriptor} survives in output"
        );
    }
    // Manifest components are renamable-with-relink (task 2
    // correction): the launcher descriptor is gone from the DEX
    // (the manifest/alias relink is asserted by phase_f_manifest).
    assert!(
        !strings.contains("Lcom/ghostnexora/vpn/ui/MainActivity;"),
        "renamed-with-relink MainActivity must not survive in output"
    );
    // ...excluded classes survive under their original names.
    for descriptor in [
        "Lcom/ghostnexora/vpn/security/NativeGuard;",
        "Lcom/ghostnexora/vpn/data/local/AppDatabase;",
        "Lcom/ghostnexora/vpn/data/local/AppDatabase_Impl;",
        "Lcom/ghostnexora/vpn/util/VpnProfileJson;",
    ] {
        assert!(
            strings.contains(descriptor),
            "excluded descriptor {descriptor} must survive in output"
        );
    }
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn player_diagnostic_rename_round_trip() {
    let Some(apk) = target_path("NEXORA_SHIELD_PLAYER_APK") else {
        println!("skip: NEXORA_SHIELD_PLAYER_APK is unset");
        return;
    };
    let (directory, report) = run_transform("player", &apk);
    println!(
        "Player task2: renamed_symbols={} reason={:?} level={:?} inventory={:?}",
        report.renamed_symbols,
        report.rename_disabled_reason,
        report.obfuscation_level,
        report.obfuscation_inventory
    );
    // Task 2 correction: the 4 manifest components are
    // renamable-with-relink, so Player renames 6 symbols (the 4
    // class descriptors plus their uniquely-owned member names);
    // NativeMedia (native method) and the Room pair stay excluded.
    assert_eq!(report.renamed_symbols, 6);
    assert_eq!(report.rename_disabled_reason, None);
    assert_eq!(report.obfuscation_level, ObfuscationLevel::SafeRename);
    let summary = report.obfuscation_inventory.expect("inventory recorded");
    assert_eq!(summary.renamable_classes, 4);
    assert_eq!(summary.excluded_classes, 3);
    assert_eq!(summary.manifest_component_classes, 4);
    assert_eq!(summary.own_classes_total, 7);
    assert_eq!(summary.unresolved_reflection_sites, 55);
    assert!(!summary.native_unparseable);

    let staging = directory.join("staging.apk");
    let strings = output_dex_strings(&staging);
    // Renamable-with-relink: the launcher descriptor is gone.
    assert!(
        !strings.contains("Lcom/nexora/player/MainActivity;"),
        "renamed-with-relink MainActivity must not survive in output"
    );
    // Excluded classes survive under their original names.
    for descriptor in [
        "Lcom/nexora/player/media/NativeMedia;",
        "Lcom/nexora/player/data/local/NexoraDatabase;",
        "Lcom/nexora/player/data/local/NexoraDatabase_Impl;",
    ] {
        assert!(
            strings.contains(descriptor),
            "excluded descriptor {descriptor} must survive in output"
        );
    }
    let _ = fs::remove_dir_all(&directory);
}
