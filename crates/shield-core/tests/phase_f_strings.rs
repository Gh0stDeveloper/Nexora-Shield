//! Phase F task 3: extended string ENCODING coverage on the two
//! real targets, gated by the same environment variables as
//! `phase_f_inventory.rs` / `phase_f_rename.rs` (unset → skip, CI
//! stays green).
//!
//! Diagnostic lane (`transform_dex`): the encoded DEX re-parses and
//! validates, the report still says `string_protection:
//! "encoding-only"`, and the coverage numbers (encoded / skipped,
//! plus the input-side length distribution that justifies the
//! length cap) are printed for the task notes. Inputs are copied
//! to a temp dir and only read.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    DexTransformOptions, ProductionBuildContext, ProductionOverrides, ProtectionProfile,
    ProtectionRequest,
};
use nexora_shield_dex::{
    canonical_dex_index, const_string_sites, is_literal_only_string, non_code_string_refs,
    DexParser, DexValidator, FlowConfig,
};
use nexora_shield_package::{read_decoded_entry, read_zip_directory};
use std::collections::BTreeMap;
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
        .join("../../target/phasef-strings-tmp")
        .join(format!(
            "phasef-strings-tmp/nexora-phasef-strings-{}-{label}-{id}",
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

/// Input-side length distribution of literals that pass every
/// eligibility check except length/encoding (literal-only, not
/// referenced outside code, every loading method structurally
/// rewritable). Printed as (utf16-length bucket, ascii?) counts so
/// the length cap is chosen from data, not guessed.
fn analyze_literal_lengths(apk: &Path) -> BTreeMap<(String, bool), usize> {
    let directory = read_zip_directory(apk).expect("read target ZIP");
    let config = FlowConfig::default();
    let mut buckets: BTreeMap<(String, bool), usize> = BTreeMap::new();
    let mut dex_entries: Vec<_> = directory
        .entries
        .iter()
        .filter(|entry| canonical_dex_index(&entry.name).is_some())
        .collect();
    dex_entries.sort_by_key(|entry| canonical_dex_index(&entry.name).unwrap_or(u32::MAX));
    for entry in dex_entries {
        let bytes = read_decoded_entry(apk, entry, 64 * 1024 * 1024).expect("read input DEX");
        let dex = DexParser::parse(&bytes).expect("input DEX parses");
        let non_code = non_code_string_refs(&dex).unwrap_or_default();
        let rewritable: std::collections::BTreeSet<u32> = (0..u32::try_from(dex.methods.len())
            .expect("method count fits u32"))
            .filter(|method| nexora_shield_dex::structurally_rewritable(&dex, *method, &config))
            .collect();
        for (string_idx, methods) in const_string_sites(&dex) {
            let Some(value) = dex.string(string_idx) else {
                continue;
            };
            if non_code.contains(&string_idx)
                || !is_literal_only_string(&dex, string_idx, &non_code)
                || !methods.iter().all(|method| rewritable.contains(method))
            {
                continue;
            }
            let units = value.encode_utf16().count();
            let bucket = if units < 4 {
                "<4"
            } else if units <= 32 {
                "4..=32"
            } else if units <= 64 {
                "33..=64"
            } else if units <= 128 {
                "65..=128"
            } else if units <= 256 {
                "129..=256"
            } else {
                ">256"
            };
            *buckets
                .entry((bucket.to_owned(), value.is_ascii()))
                .or_default() += 1;
        }
    }
    buckets
}

fn run_coverage(label: &str, apk: &Path) {
    let buckets = analyze_literal_lengths(apk);
    let total: usize = buckets.values().sum();
    let in_cap = |cap: usize| -> usize {
        buckets
            .iter()
            .filter(|((bucket, _), _)| {
                (bucket == "4..=32" && cap >= 32)
                    || (bucket == "33..=64" && cap >= 64)
                    || (bucket == "65..=128" && cap >= 128)
                    || (bucket == "129..=256" && cap >= 256)
            })
            .map(|(_, count)| *count)
            .sum()
    };
    println!(
        "{label} task3 lengths: total_eligible_shape={total} \
         ascii={} non_ascii={} le32={} le64={} le128={} le256={} buckets={buckets:?}",
        buckets
            .iter()
            .filter(|((_, ascii), _)| *ascii)
            .map(|(_, count)| *count)
            .sum::<usize>(),
        buckets
            .iter()
            .filter(|((_, ascii), _)| !*ascii)
            .map(|(_, count)| *count)
            .sum::<usize>(),
        in_cap(32),
        in_cap(64),
        in_cap(128),
        in_cap(256),
    );

    let directory = test_directory(label);
    let input = directory.join("input.apk");
    fs::copy(apk, &input).expect("copy target APK to temp dir");
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .expect("diagnostic transform_dex round-trip");
    println!(
        "{label} task3 coverage: strings_obfuscated={} strings_skipped={} \
         protection={} units={:?}",
        report.strings_obfuscated,
        report.strings_skipped,
        report.string_protection,
        report
            .units
            .iter()
            .map(|unit| (
                unit.dex_name.clone(),
                unit.strings_obfuscated,
                unit.strings_skipped
            ))
            .collect::<Vec<_>>(),
    );
    assert_eq!(report.string_protection, "encoding-only");
    assert!(report.strings_obfuscated > 0, "some literals must encode");
    // The staged DEX re-parses and validates (the stage verifies
    // the staged APK internally too).
    let out_directory = read_zip_directory(&staging).expect("read staged ZIP");
    for entry in out_directory
        .entries
        .iter()
        .filter(|entry| canonical_dex_index(&entry.name).is_some())
    {
        let bytes = read_decoded_entry(&staging, entry, 64 * 1024 * 1024).expect("read staged DEX");
        let parsed = DexParser::parse(&bytes).expect("staged DEX re-parses");
        let _ = DexValidator::validate(&parsed).expect("staged DEX validates");
    }
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn vpn_string_encoding_coverage() {
    let Some(apk) = target_path("NEXORA_SHIELD_VPN_APK") else {
        println!("skip: NEXORA_SHIELD_VPN_APK is unset");
        return;
    };
    run_coverage("VPN", &apk);
}

#[test]
fn player_string_encoding_coverage() {
    let Some(apk) = target_path("NEXORA_SHIELD_PLAYER_APK") else {
        println!("skip: NEXORA_SHIELD_PLAYER_APK is unset");
        return;
    };
    run_coverage("Player", &apk);
}
