//! Round 6, analyst C: DEX hiding — one `.dat` per DEX unit.
//!
//! Fast tests (no NDK, no JDK, no emulator). They run the
//! diagnostic `dex-transform` stage on the 3-DEX fixture, then
//! prove, per DEX unit, that the packer layer is an exact,
//! fail-closed round-trip:
//!
//! * `pack_dex(transformed DEX)` carries the `NXPK0001` magic and
//!   unpacks (via the repo's own `unpack_dex`) to the transformed
//!   DEX bytes, byte for byte — the `.dat` holds the OBFUSCATED
//!   DEX, not the input DEX (`pack(unpack(.dat)) == .dat` too, so
//!   the layer is deterministic).
//! * No fixture literal survives in the packed `.dat` bytes.
//! * A corrupted or truncated `.dat` fails closed: flipped magic,
//!   flipped seed, flipped length, flipped body byte, truncated
//!   header, truncated body and empty input all return `Err` —
//!   never a silently corrupted DEX.
//!
//! The end-to-end proof that the protected APK carries exactly
//! these `.dat` assets (and no visible `classes*.dex`) lives in
//! `multidex_packing_e2e.rs` (gated, needs the executor
//! environment).
//!
//! Option B reminder: the `.dat` layer is encoding/obfuscation,
//! not encryption — anyone holding the APK can reverse it with
//! `unpack_dex`. What it guarantees is integrity (the FNV-1a-32
//! checksum fails closed on any mutation) and invisibility to a
//! casual `strings` / unzip glance.

#![allow(
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used
)]

use nexora_shield_core::{
    packer::{pack_dex, unpack_dex, PACKER_HEADER_LEN, PACKER_MAGIC},
    DexTransformOptions, ProductionBuildContext, ProductionOverrides, ProtectionProfile,
    ProtectionRequest,
};
use nexora_shield_package::{read_decoded_entry, read_zip_directory};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// DEX units of the fixture with the literals each one must hide.
const DEX_UNITS: [(&str, &[&str]); 3] = [
    (
        "classes.dex",
        &[
            "api.multidex.nexora.dev",
            "multidex-fixture-token",
            "shield-multidex-v1",
            "hello-multidex",
        ],
    ),
    ("classes2.dex", &["1.0-multidex"]),
    ("classes3.dex", &["Hello, ", "2.0-multidex"]),
];

fn fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/multidex_fixture/multidex_fixture.apk")
}

fn test_directory(label: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "nexora-multidex-packing-{}-{label}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

fn cleanup(path: &Path) {
    let _ = fs::remove_dir_all(path);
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

fn read_dex_from_apk(apk: &Path, name: &str) -> Vec<u8> {
    let directory = read_zip_directory(apk).unwrap();
    let entry = directory
        .entries
        .iter()
        .find(|entry| entry.name == name)
        .unwrap_or_else(|| panic!("APK {} is missing entry {name}", apk.display()));
    read_decoded_entry(apk, entry, 64 * 1024 * 1024).unwrap()
}

/// The transformed DEX units of the fixture, as produced by the
/// diagnostic `transform_dex` stage (the same bytes the production
/// packer receives from staging).
fn transformed_dex_units() -> (PathBuf, Vec<(String, Vec<u8>)>) {
    let input_apk = fixture_apk();
    assert!(
        input_apk.is_file(),
        "fixture APK missing: {}",
        input_apk.display()
    );
    let directory = test_directory("transform");
    let context = context_for(&input_apk, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .expect("transform_dex on the 3-DEX fixture");
    assert_eq!(report.dex_units, 3);
    let units = DEX_UNITS
        .iter()
        .map(|(name, _)| ((*name).to_string(), read_dex_from_apk(&staging, name)))
        .collect();
    (directory, units)
}

#[test]
fn packed_dat_round_trips_per_dex_unit() {
    let (directory, units) = transformed_dex_units();
    let input_apk = fixture_apk();
    for (name, transformed) in &units {
        let literals = DEX_UNITS
            .iter()
            .find(|(unit, _)| unit == name)
            .map(|(_, literals)| *literals)
            .unwrap();
        let packed = pack_dex(transformed).expect("pack transformed DEX");
        assert!(
            packed.starts_with(PACKER_MAGIC),
            "{name}: packed .dat has no NXPK0001 magic"
        );
        assert_eq!(
            packed.len(),
            PACKER_HEADER_LEN + transformed.len(),
            "{name}: packed .dat length must be header + DEX length"
        );
        // The .dat holds the OBFUSCATED DEX, not the input DEX.
        let input = read_dex_from_apk(&input_apk, name);
        assert_ne!(
            transformed, &input,
            "{name}: transform changed no bytes; nothing to pack"
        );
        assert_ne!(
            pack_dex(&input).expect("pack input DEX"),
            packed,
            "{name}: .dat of the transformed DEX must differ from the .dat of the input DEX"
        );
        // Exact round-trip: unpack returns the transformed bytes.
        let unpacked = unpack_dex(&packed).expect("unpack .dat");
        assert_eq!(
            unpacked, *transformed,
            "{name}: unpack(pack(DEX)) must equal the transformed DEX byte for byte"
        );
        // The layer is deterministic: re-packing reproduces the .dat.
        assert_eq!(
            pack_dex(&unpacked).expect("re-pack unpacked DEX"),
            packed,
            "{name}: pack(unpack(.dat)) must reproduce the .dat byte for byte"
        );
        // No fixture literal survives in the packed bytes.
        for literal in literals {
            assert!(
                !packed
                    .windows(literal.len())
                    .any(|window| window == literal.as_bytes()),
                "{name}: fixture literal {literal:?} visible in the packed .dat bytes"
            );
        }
        println!(
            "{name}: transformed={} B packed={} B round-trip exact, literals hidden",
            transformed.len(),
            packed.len()
        );
    }
    cleanup(&directory);
}

#[test]
fn corrupt_or_truncated_dat_fails_closed() {
    let (directory, units) = transformed_dex_units();
    let (_, transformed) = units.first().expect("at least one DEX unit");
    let packed = pack_dex(transformed).expect("pack transformed DEX");
    assert!(packed.len() > PACKER_HEADER_LEN + 16);

    let corrupt = |label: &str, bytes: Vec<u8>| {
        assert!(
            unpack_dex(&bytes).is_err(),
            "{label}: corrupt .dat must fail closed, but unpacked successfully"
        );
        println!("{label}: fails closed as expected");
    };

    // Flipped magic.
    let mut bad_magic = packed.clone();
    bad_magic[0] = b'X';
    corrupt("bad magic", bad_magic);
    // Flipped seed (header bytes 8..12).
    let mut bad_seed = packed.clone();
    bad_seed[8] ^= 0xff;
    corrupt("bad seed", bad_seed);
    // Flipped length (header bytes 12..16).
    let mut bad_len = packed.clone();
    bad_len[12] ^= 0x01;
    corrupt("bad length", bad_len);
    // Flipped body byte (past the 16-byte header): the checksum must
    // catch it — a flipped byte never yields a silently corrupted DEX.
    let mut bad_body = packed.clone();
    bad_body[PACKER_HEADER_LEN] ^= 0xff;
    corrupt("flipped body byte", bad_body);
    // Truncated header, truncated body, empty input.
    corrupt("truncated header (10 B)", packed[..10].to_vec());
    corrupt(
        "truncated body (last byte missing)",
        packed[..packed.len() - 1].to_vec(),
    );
    corrupt("header only (16 B)", packed[..PACKER_HEADER_LEN].to_vec());
    corrupt("empty input", Vec::new());
    // A .dat that is only the magic with a zero length claims a
    // 0-byte DEX: the length check must refuse it, not return empty.
    let mut zero_len = packed.clone();
    zero_len[12..16].copy_from_slice(&0u32.to_le_bytes());
    corrupt("zero length field", zero_len);

    cleanup(&directory);
}
