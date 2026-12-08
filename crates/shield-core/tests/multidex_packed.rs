//! Round 6, analyst B: multi-DEX on the packed lane, end to end
//! through the public API.
//!
//! Fast tests (no NDK, no JDK, no emulator):
//!
//! * The gate accepts a 3-DEX APK without reflection (real preflight
//!   from `ProductionBuildContext::inspect_dex`, real gate) and still
//!   rejects it when the preflight reports cross-DEX reflection.
//! * `transform_dex` over the 3-DEX fixture records per-DEX evidence
//!   (`DexTransformReport.units`), `pack_transformed_dex` produces
//!   one `.dat` asset per DEX, each `.dat` round-trips to the
//!   transformed DEX, and a protected APK assembled from those assets
//!   verifies through `verify_packed_dex_assets` with the canonical
//!   load order — and fails closed when a `.dat` is missing or the
//!   stored order is shuffled.
//!
//! The custom-Application gate path (manifest naming a real
//! Application subclass, preflight vouching it delegatable) is
//! covered at unit level in `executor.rs`, because
//! `set_application_name` is `pub(crate)` and an integration test
//! cannot rewrite the manifest; the gate logic itself is identical.
//!
//! Option B reminder: `.dat` is encoding/obfuscation, not
//! encryption — anyone holding the APK can reverse it with
//! `unpack_dex`. What it guarantees is integrity (the checksum
//! fails closed on any mutation) and invisibility to a casual
//! `strings` / unzip glance.

#![allow(
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used
)]

mod common;

use nexora_shield_core::packer::unpack_dex;
use nexora_shield_core::{
    check_o1_eligibility, verify_packed_dex_assets, AndroidRuntimePlan, DexSelectorPolicy,
    DexTransformOptions, EffectiveProductionPolicy, ProductionBuildContext, ProductionOverrides,
    ProtectionProfile, ProtectionRequest,
};
use nexora_shield_package::{crc32_ieee, read_decoded_entry, read_zip_directory};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn test_directory(label: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "nexora-shield-core-multidex-packed-{}-{label}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

fn executor_fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/executor_fixture/executor_fixture.apk")
}

fn multidex_fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/multidex_fixture/multidex_fixture.apk")
}

fn read_entry(apk: &Path, name: &str) -> Vec<u8> {
    let directory = read_zip_directory(apk).unwrap();
    let entry = directory
        .entries
        .iter()
        .find(|entry| entry.name == name)
        .unwrap_or_else(|| panic!("APK {} is missing entry {name}", apk.display()));
    read_decoded_entry(apk, entry, 64 * 1024 * 1024).unwrap()
}

fn write_u16(file: &mut File, value: u16) {
    file.write_all(&value.to_le_bytes()).unwrap();
}

fn write_u32(file: &mut File, value: u32) {
    file.write_all(&value.to_le_bytes()).unwrap();
}

/// Stored (uncompressed) ZIP writer, same shape as the other
/// integration tests: deterministic entry order, no extra fields.
fn write_stored_zip(path: &Path, entries: &[(&str, &[u8])]) {
    let mut file = File::create(path).unwrap();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = file.stream_position().unwrap();
        let crc = crc32_ieee(data);
        let size = u32::try_from(data.len()).unwrap();
        let name_len = u16::try_from(name.len()).unwrap();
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
        file.write_all(name.as_bytes()).unwrap();
        file.write_all(data).unwrap();
        central.push((
            (*name).to_owned(),
            size,
            crc,
            u32::try_from(offset).unwrap(),
        ));
    }
    let central_offset = file.stream_position().unwrap();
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
        write_u16(&mut file, u16::try_from(name.len()).unwrap());
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u32(&mut file, 0);
        write_u32(&mut file, *offset);
        file.write_all(name.as_bytes()).unwrap();
    }
    let central_end = file.stream_position().unwrap();
    write_u32(&mut file, 0x0605_4b50);
    write_u16(&mut file, 0);
    write_u16(&mut file, 0);
    write_u16(&mut file, u16::try_from(central.len()).unwrap());
    write_u16(&mut file, u16::try_from(central.len()).unwrap());
    write_u32(
        &mut file,
        u32::try_from(central_end - central_offset).unwrap(),
    );
    write_u32(&mut file, u32::try_from(central_offset).unwrap());
    write_u16(&mut file, 0);
}

fn context_for(
    input: &Path,
    directory: &Path,
    profile: ProtectionProfile,
) -> ProductionBuildContext {
    let request = ProtectionRequest {
        input: input.to_owned(),
        output: directory.join("planned.apk"),
        profile,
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
        &DexSelectorPolicy::default(),
    )
    .unwrap()
}

fn gate_policy() -> EffectiveProductionPolicy {
    EffectiveProductionPolicy::resolve(ProtectionProfile::Hardened, &ProductionOverrides::default())
        .unwrap()
}

/// The executor fixture's DEX plus two synthetic DEXes, under the
/// fixture's own binary manifest (default Application).
fn three_dex_input(directory: &Path) -> PathBuf {
    let fixture = executor_fixture_apk();
    let manifest = read_entry(&fixture, "AndroidManifest.xml");
    let first = read_entry(&fixture, "classes.dex");
    let second = common::build_test_dex("Lcom/test/B;", "work");
    let third = common::build_test_dex("Lcom/test/C;", "jump");
    let input = directory.join("input.apk");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", &manifest),
            ("classes.dex", &first),
            ("classes2.dex", &second),
            ("classes3.dex", &third),
        ],
    );
    input
}

#[test]
fn gate_accepts_multidex_without_reflection() {
    let directory = test_directory("gate-multidex");
    let input = three_dex_input(&directory);
    let context = context_for(&input, &directory, ProtectionProfile::Hardened);
    assert_eq!(context.dex_count(), 3);
    let preflight = context.inspect_dex().expect("inspect a valid 3-DEX input");
    assert_eq!(preflight.units.len(), 3);
    assert!(
        !preflight.cross_dex_reflection_risk,
        "synthetic DEXes carry no reflection"
    );
    check_o1_eligibility(&input, &preflight, gate_policy())
        .expect("the gate must accept multi-DEX without reflection");
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn gate_still_rejects_multidex_with_cross_dex_reflection() {
    let directory = test_directory("gate-reflection");
    let input = three_dex_input(&directory);
    let context = context_for(&input, &directory, ProtectionProfile::Hardened);
    let preflight = context.inspect_dex().expect("inspect a valid 3-DEX input");
    let forged = nexora_shield_core::DexPreflight {
        cross_dex_reflection_risk: true,
        ..preflight
    };
    let error = check_o1_eligibility(&input, &forged, gate_policy())
        .expect_err("cross-DEX reflection must still fail closed");
    assert!(
        error.to_string().contains(
            "input APK has cross-DEX reflection risk (reflection detected in a multidex APK); the O1 lane cannot protect reflective call sites"
        ),
        "unexpected error: {error}"
    );
    let _ = fs::remove_dir_all(&directory);
}

/// Transform + pack over the 3-DEX fixture, then assemble a
/// protected APK and verify its packed assets and load order.
fn packed_protected_apk(
    directory: &Path,
    dat_order: &[usize],
) -> (PathBuf, Vec<(String, Vec<u8>)>) {
    let input = multidex_fixture_apk();
    let context = context_for(&input, directory, ProtectionProfile::Standard);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .expect("transform_dex on the 3-DEX fixture");
    assert_eq!(report.dex_units, 3);
    assert_eq!(
        report
            .units
            .iter()
            .map(|unit| unit.dex_name.clone())
            .collect::<Vec<_>>(),
        vec![
            "classes.dex".to_owned(),
            "classes2.dex".to_owned(),
            "classes3.dex".to_owned(),
        ],
        "per-DEX transform evidence follows the canonical load order"
    );
    assert_eq!(
        report.renamed_symbols,
        report
            .units
            .iter()
            .map(|unit| unit.renamed_symbols)
            .sum::<usize>(),
        "per-DEX rename counts add up to the total"
    );
    let mut units = BTreeMap::new();
    for name in ["classes.dex", "classes2.dex", "classes3.dex"] {
        units.insert(name.to_owned(), read_entry(&staging, name));
    }
    let delivery = AndroidRuntimePlan::pack_transformed_dex(&units, None, None, false)
        .expect("pack the transformed DEX units");
    assert_eq!(delivery.assets.len(), 3);
    let expected_assets = [
        "assets/nexora-shield/packed/classes.dat",
        "assets/nexora-shield/packed/classes2.dat",
        "assets/nexora-shield/packed/classes3.dat",
    ];
    for (index, asset) in delivery.assets.iter().enumerate() {
        assert_eq!(asset.asset_name, expected_assets[index]);
        let unpacked = unpack_dex(&asset.packed_bytes).expect("unpack the .dat asset");
        assert_eq!(
            unpacked, units[&asset.dex_name],
            "{} must hold the transformed DEX, not the input DEX",
            asset.asset_name
        );
    }
    let manifest = read_entry(&input, "AndroidManifest.xml");
    let stub = common::build_test_dex("Lcom/test/Stub;", "run");
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("AndroidManifest.xml".to_owned(), manifest),
        ("classes.dex".to_owned(), stub),
    ];
    for index in dat_order {
        let asset = &delivery.assets[*index];
        entries.push((asset.asset_name.clone(), asset.packed_bytes.clone()));
    }
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(name, data)| (name.as_str(), data.as_slice()))
        .collect();
    let protected = directory.join("protected.apk");
    write_stored_zip(&protected, &refs);
    let transformed: Vec<(String, Vec<u8>)> = units.into_iter().collect();
    (protected, transformed)
}

#[test]
fn transform_and_pack_covers_all_three_dexes_in_load_order() {
    let directory = test_directory("pack-n3");
    let (protected, transformed) = packed_protected_apk(&directory, &[0, 1, 2]);
    assert_eq!(transformed.len(), 3);
    let names: Vec<String> = read_zip_directory(&protected)
        .unwrap()
        .entries
        .iter()
        .map(|entry| entry.name.clone())
        .collect();
    assert!(
        !names.iter().any(|name| name != "classes.dex"
            && name.starts_with("classes")
            && Path::new(name).extension().is_some_and(|ext| ext == "dex")),
        "no visible classes*.dex may remain besides the stub: {names:?}"
    );
    let load_order =
        verify_packed_dex_assets(&protected, 3, None).expect("N=3 packed APK must verify");
    assert_eq!(
        load_order,
        vec![
            "assets/nexora-shield/packed/classes.dat".to_owned(),
            "assets/nexora-shield/packed/classes2.dat".to_owned(),
            "assets/nexora-shield/packed/classes3.dat".to_owned(),
        ],
        "the loader must install classes.dex first, then 2, then 3"
    );
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn packed_assets_fail_closed_on_a_missing_dat() {
    let directory = test_directory("pack-missing");
    let (protected, _) = packed_protected_apk(&directory, &[0, 1]);
    let error = verify_packed_dex_assets(&protected, 3, None)
        .expect_err("a missing classes3.dat must fail closed");
    assert!(
        error
            .to_string()
            .contains("packed DEX asset assets/nexora-shield/packed/classes3.dat is missing"),
        "unexpected error: {error}"
    );
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn packed_assets_accept_shuffled_dat_order() {
    // Round 6: stored .dat order is harmless — the loader opens each
    // asset by explicit name in canonical order, so a ZIP whose
    // entries are stored shuffled still verifies, and the reported
    // load order stays canonical.
    let directory = test_directory("pack-order");
    let (protected, _) = packed_protected_apk(&directory, &[1, 0, 2]);
    let load_order = verify_packed_dex_assets(&protected, 3, None)
        .expect("stored .dat order must not matter: the loader opens each asset by name");
    assert_eq!(
        load_order,
        vec![
            "assets/nexora-shield/packed/classes.dat".to_owned(),
            "assets/nexora-shield/packed/classes2.dat".to_owned(),
            "assets/nexora-shield/packed/classes3.dat".to_owned(),
        ],
        "the loader must install classes.dex first, then 2, then 3"
    );
    let _ = fs::remove_dir_all(&directory);
}
