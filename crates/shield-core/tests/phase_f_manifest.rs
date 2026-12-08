//! Phase F task 5: manifest hygiene + component-rename completeness
//! on the two real targets, gated by the same environment variables
//! as `phase_f_inventory.rs` / `phase_f_rename.rs` (unset → skip, CI
//! stays green).
//!
//! Diagnostic lane (`transform_dex`): the manifest diff records
//! every hygiene removal (the four aapt2 build stamps on the
//! `<manifest>` root) and, for the VPN, the activity-alias
//! `targetActivity` relinks (six launcher aliases onto the renamed
//! `MainActivity` — one deduped diff entry per distinct
//! field/old/new triple). The staged APK re-opens, its DEX units
//! re-parse and validate, and the stage's internal
//! `verify_staged_apk` has already re-verified the ZIP rebuild.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    DexTransformOptions, ProductionBuildContext, ProductionOverrides, ProtectionProfile,
    ProtectionRequest,
};
use nexora_shield_dex::{canonical_dex_index, DexParser, DexValidator};
use nexora_shield_package::{read_decoded_entry, read_zip_directory};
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
        .join("../../target/phasef-manifest-tmp")
        .join(format!(
            "phasef-manifest-tmp/nexora-phasef-manifest-{}-{label}-{id}",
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

fn run_manifest_roundtrip(label: &str, apk: &Path, expect_alias_target: bool) {
    let directory = test_directory(label);
    let input = directory.join("input.apk");
    fs::copy(apk, &input).expect("copy target APK to temp dir");
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .expect("diagnostic transform_dex round-trip");

    // Hygiene: exactly the four allowlisted build stamps, each
    // recorded in the manifest diff with an empty `new` (removed).
    let removals: Vec<&str> = report
        .manifest_diff
        .iter()
        .filter(|change| change.new.is_empty())
        .map(|change| change.field.as_str())
        .collect();
    println!(
        "{label} task5 hygiene: removals={removals:?} \
         manifest_diff={} entries",
        report.manifest_diff.len()
    );
    assert_eq!(
        removals,
        vec![
            "manifest android:compileSdkVersion",
            "manifest android:compileSdkVersionCodename",
            "manifest platformBuildVersionCode",
            "manifest platformBuildVersionName",
        ],
        "{label}: both targets carry exactly the four aapt2 build stamps"
    );
    assert_eq!(
        report.manifest_hygiene_disabled_reason, None,
        "{label}: hygiene ran in the diagnostic lane"
    );

    // Component relinks recorded by field.
    let alias_targets = report
        .manifest_diff
        .iter()
        .filter(|change| change.field == "activity-alias android:targetActivity")
        .count();
    let provider_names = report
        .manifest_diff
        .iter()
        .filter(|change| change.field == "provider android:name")
        .count();
    println!(
        "{label} task5 relink: alias_targetActivity={alias_targets} \
         provider_name={provider_names} renamed_symbols={}",
        report.renamed_symbols
    );
    if expect_alias_target {
        assert!(
            alias_targets >= 1,
            "{label}: launcher alias targets must follow the MainActivity rename"
        );
    }

    // The staged APK re-opens and every DEX unit re-parses/validates.
    let out_directory = read_zip_directory(&staging).expect("read staged ZIP");
    let mut dex_units = 0_usize;
    for entry in out_directory
        .entries
        .iter()
        .filter(|entry| canonical_dex_index(&entry.name).is_some())
    {
        dex_units += 1;
        let bytes = read_decoded_entry(&staging, entry, 64 * 1024 * 1024).expect("read staged DEX");
        let parsed = DexParser::parse(&bytes).expect("staged DEX re-parses");
        let _ = DexValidator::validate(&parsed).expect("staged DEX validates");
    }
    assert!(dex_units > 0, "{label}: staged APK carries DEX units");
    // Preserve the staging APK for external oracle checks (aapt2
    // xmltree dump of the rewritten manifest) outside the test.
    let keep_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/phasef-manifest-output");
    fs::create_dir_all(&keep_dir).expect("create keep dir");
    fs::copy(&staging, keep_dir.join(format!("{label}-staging.apk")))
        .expect("preserve staging APK for external aapt2 checks");
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn vpn_manifest_hygiene_and_alias_relink() {
    let Some(apk) = target_path("NEXORA_SHIELD_VPN_APK") else {
        println!("skip: NEXORA_SHIELD_VPN_APK is unset");
        return;
    };
    run_manifest_roundtrip("VPN", &apk, true);
}

#[test]
fn player_manifest_hygiene_roundtrip() {
    let Some(apk) = target_path("NEXORA_SHIELD_PLAYER_APK") else {
        println!("skip: NEXORA_SHIELD_PLAYER_APK is unset");
        return;
    };
    run_manifest_roundtrip("Player", &apk, false);
}
