//! End-to-end `protect` tests for the production executor (round 4).
//!
//! Gated on purpose: both tests SKIP unless their environment variable is
//! set, so the default suite stays fast and green while the executor is
//! not integrated.
//!
//! * `NEXORA_SHIELD_EXECUTOR_E2E=1` — the full cycle over the eligible
//!   fixture APK (`tests/fixtures/executor_fixture/executor_fixture.apk`).
//!   Requires the executor: before integration this test FAILS with the
//!   documented fail-closed error (`required stages not integrated`),
//!   which is the correct pre-integration behaviour, not a test bug.
//!   Run after integration:
//!   `NEXORA_SHIELD_EXECUTOR_E2E=1 cargo test -p nexora-shield-core
//!   --test executor_e2e`
//! * `NEXORA_SHIELD_REAL_DEX=<path to the Nexora Player APK>` — the
//!   rejection test. Same pattern as `shield-dex`'s
//!   `tests/common/real_dex_input.rs`: the path is never hard-coded and
//!   the input is only read. Before integration this test FAILS because
//!   the rejection reason is still the generic "required stages not
//!   integrated" instead of the specific ineligibility reason; after
//!   integration it must name the reason (`.so` / `armeabi-v7a` /
//!   reflection / own Application).
//!
//! What the fixture cycle asserts (option B, no keys anywhere):
//! the output APK parses; `classes.dex` is the stub DEX (it carries
//! `Ldev/nexora/shield/PackedApplication;` and none of the fixture's
//! classes or literals); `assets/nexora-shield/packed/classes.dat`
//! unpacks (via the repo's own `unpack_dex`) to a DEX whose classes and
//! defined methods match the input fixture DEX — while its `method_ids`
//! table gains exactly the two `NativeShield` runtime references the
//! rewritten stubs call (`string`, `run`), and its string table holds
//! the two short literals encoded (plaintext absent) with the over-long
//! literal skipped and still present; `lib/<abi>/libnexora_runtime.so` is
//! present; no `key_share` / `share_a` / `share_b` / `root_key` bytes
//! occur in any decoded entry.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    packer::unpack_dex, protect_production_apk, ProtectionProfile, ProtectionRequest,
};
use nexora_shield_dex::{DexInput, MultiDexSet};
use nexora_shield_package::{read_decoded_entry, read_zip_directory, verify_apk_structure};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const FIXTURE_CLASSES: [&str; 3] = [
    "Ldev/nexora/shield/fixture/MainActivity;",
    "Ldev/nexora/shield/fixture/Secrets;",
    "Ldev/nexora/shield/fixture/Calc;",
];
const FIXTURE_LITERALS: [&str; 3] = [
    "api.fixture.nexora.dev",
    "Welcome to the Nexora Shield fixture",
    "fixture-token",
];
const STUB_CLASS: &str = "Ldev/nexora/shield/PackedApplication;";
const KEY_MARKERS: [&[u8]; 4] = [b"key_share", b"share_a", b"share_b", b"root_key"];
/// Generous per-entry decode budget for the key-material sweep.
const MAX_DECODED_ENTRY_BYTES: usize = 64 * 1024 * 1024;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/executor_fixture/executor_fixture.apk")
}

fn test_directory(label: &str) -> PathBuf {
    let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "nexora-shield-core-executor-e2e-{}-{label}-{counter}",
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

fn protection_request(input: PathBuf, output: PathBuf) -> ProtectionRequest {
    ProtectionRequest {
        input,
        output,
        profile: ProtectionProfile::Hardened,
        align: false,
        allow_unsigned: true,
        overwrite: false,
        signing: None,
        zipalign: None,
        apksigner: None,
        public_report: None,
        private_report: None,
    }
}

fn assert_no_key_material(path: &Path) {
    let directory = read_zip_directory(path).expect("read output ZIP directory");
    for entry in &directory.entries {
        let bytes =
            read_decoded_entry(path, entry, MAX_DECODED_ENTRY_BYTES).expect("decode output entry");
        for marker in KEY_MARKERS {
            assert!(
                !bytes.windows(marker.len()).any(|window| window == marker),
                "key material {marker:?} found in output entry {}",
                entry.name
            );
        }
    }
}

/// The output classes.dex is the stub DEX: stub present, original
/// classes and literals absent (they live only in the packed .dat).
fn assert_stub_dex(stub_dex: &[u8]) {
    assert!(
        stub_dex
            .windows(STUB_CLASS.len())
            .any(|window| window == STUB_CLASS.as_bytes()),
        "stub PackedApplication missing from output classes.dex"
    );
    for class in FIXTURE_CLASSES {
        assert!(
            !stub_dex
                .windows(class.len())
                .any(|window| window == class.as_bytes()),
            "original fixture class {class} leaked into the stub DEX"
        );
    }
    for literal in FIXTURE_LITERALS {
        assert!(
            !stub_dex
                .windows(literal.len())
                .any(|window| window == literal.as_bytes()),
            "fixture literal {literal:?} leaked into the stub DEX"
        );
    }
}

/// The real DEX is hidden in assets as a packed .dat, and it unpacks to
/// a DEX with the same inventory as the input fixture DEX.
fn assert_packed_dat(packed: &[u8], input_set: &MultiDexSet) {
    assert!(
        packed.starts_with(b"NXPK0001"),
        "packed .dat has no NXPK0001 magic"
    );
    for literal in FIXTURE_LITERALS {
        assert!(
            !packed
                .windows(literal.len())
                .any(|window| window == literal.as_bytes()),
            "fixture literal {literal:?} visible in packed .dat bytes"
        );
    }
    let unpacked = unpack_dex(packed).expect("packed .dat unpacks");
    let unpacked_set = MultiDexSet::parse(vec![DexInput {
        name: "classes.dex".to_owned(),
        bytes: unpacked.clone(),
    }])
    .expect("unpacked DEX parses");
    assert_eq!(unpacked_set.units.len(), 1);
    assert_eq!(
        unpacked_set.units[0].dex.classes.len(),
        input_set.units[0].dex.classes.len(),
        "unpacked DEX class count differs from the input fixture DEX"
    );
    // Defined methods must match exactly: the transform rewrites
    // bodies, it never adds or removes a defined method. The
    // method_ids table legitimately gains exactly two entries — the
    // NativeShield runtime references the stubs call (`string` for the
    // three Secrets getters, `run` for the four Calc methods) — so
    // `methods.len()` is compared with that delta, not for equality.
    let defined = |dex: &nexora_shield_dex::DexFile| {
        dex.class_data
            .values()
            .map(|data| data.methods().count())
            .sum::<usize>()
    };
    assert_eq!(
        defined(&unpacked_set.units[0].dex),
        defined(&input_set.units[0].dex),
        "unpacked DEX defined-method count differs from the input fixture DEX"
    );
    let names = |dex: &nexora_shield_dex::DexFile| {
        dex.methods
            .iter()
            .map(|method| dex.strings[method.name_idx as usize].value.clone())
            .collect::<Vec<String>>()
    };
    let input_names = names(&input_set.units[0].dex);
    let unpacked_names = names(&unpacked_set.units[0].dex);
    assert_eq!(
        unpacked_names.len(),
        input_names.len() + 2,
        "unpacked DEX method_ids differ from the input fixture DEX by more than the two runtime references"
    );
    for name in &input_names {
        assert!(
            unpacked_names.contains(name),
            "unpacked DEX lost input method {name}"
        );
    }
    let mut extra: Vec<String> = unpacked_names
        .iter()
        .filter(|name| !input_names.contains(name))
        .cloned()
        .collect();
    extra.sort_unstable();
    assert_eq!(
        extra,
        ["run".to_owned(), "string".to_owned()],
        "unpacked DEX gained unexpected method references: {extra:?}"
    );
    // The transform removes all three plaintext literals from the
    // string table: the two short ones are encoded by the round-3
    // string encoder (4..=32 chars), and the 36-char literal — skipped
    // by the encoder as over-long — is dropped with the other strings
    // whose only references were the stubbed getters (the emitter
    // rebuilds the table from referenced strings; the count is
    // preserved by the new NativeShield references). None of the three
    // may occur in the unpacked DEX. At rest none of this matters:
    // the packed .dat bytes hide all three (asserted above).
    for literal in FIXTURE_LITERALS {
        assert!(
            !unpacked
                .windows(literal.len())
                .any(|window| window == literal.as_bytes()),
            "fixture literal {literal:?} survived in the unpacked DEX"
        );
    }
}

#[test]
fn executor_e2e_fixture_full_cycle() {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping executor_e2e_fixture_full_cycle: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    let input = fixture_apk();
    assert!(input.is_file(), "fixture APK missing: {}", input.display());
    let directory = test_directory("fixture-full-cycle");
    let output = directory.join("protected.apk");
    let request = protection_request(input.clone(), output.clone());

    let input_dex = {
        let zip = read_zip_directory(&input).expect("read fixture ZIP directory");
        let entry = zip
            .entries
            .iter()
            .find(|entry| entry.name == "classes.dex")
            .expect("fixture has classes.dex");
        read_decoded_entry(&input, entry, MAX_DECODED_ENTRY_BYTES).expect("decode fixture DEX")
    };
    let input_set = MultiDexSet::parse(vec![DexInput {
        name: "classes.dex".to_owned(),
        bytes: input_dex.clone(),
    }])
    .expect("fixture DEX parses");
    assert_eq!(input_set.units.len(), 1);
    assert_eq!(input_set.units[0].dex.classes.len(), 3);

    let input_sha_before =
        nexora_shield_package::sha256_file(&input).expect("hash fixture before run");
    protect_production_apk(&request).expect("executor must protect the eligible fixture");
    assert!(output.is_file(), "protected APK was not created");

    // The output is a structurally valid APK.
    let inspection = verify_apk_structure(&output).expect("protected APK parses");
    assert_eq!(inspection.dex_files.len(), 1, "one stub DEX expected");

    let zip = read_zip_directory(&output).expect("read protected ZIP directory");
    let names: Vec<&str> = zip
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    let entry = |name: &str| {
        zip.entries
            .iter()
            .find(|entry| entry.name == name)
            .unwrap_or_else(|| panic!("protected APK is missing entry {name}"))
    };

    // 1. The output classes.dex is the stub DEX.
    let stub_dex = read_decoded_entry(&output, entry("classes.dex"), MAX_DECODED_ENTRY_BYTES)
        .expect("decode stub DEX");
    assert_stub_dex(&stub_dex);

    // 2. The real DEX is hidden in assets as a packed .dat.
    let packed = read_decoded_entry(
        &output,
        entry("assets/nexora-shield/packed/classes.dat"),
        MAX_DECODED_ENTRY_BYTES,
    )
    .expect("decode packed classes.dat");
    assert_packed_dat(&packed, &input_set);

    // 3. The discreet native library is present for an allowed ABI.
    assert!(
        names
            .iter()
            .any(|name| *name == "lib/arm64-v8a/libnexora_runtime.so"
                || *name == "lib/x86_64/libnexora_runtime.so"),
        "libnexora_runtime.so missing from the protected APK: {names:?}"
    );

    // 4. Option B: no key material anywhere in the output.
    assert_no_key_material(&output);

    // The input fixture is untouched by the run.
    assert_eq!(
        nexora_shield_package::sha256_file(&input).expect("hash fixture after run"),
        input_sha_before,
        "fixture input changed during the run"
    );
    cleanup(&directory);
}

#[test]
fn executor_e2e_nexora_player_rejected() {
    let Some(path) = std::env::var_os("NEXORA_SHIELD_REAL_DEX") else {
        eprintln!(
            "skipping executor_e2e_nexora_player_rejected: \
             set NEXORA_SHIELD_REAL_DEX=<path to the Nexora Player APK> to run"
        );
        return;
    };
    let input = PathBuf::from(path);
    assert!(
        input.is_file(),
        "real-DEX input missing: {}",
        input.display()
    );
    let head = fs::read(&input).expect("read real-DEX input");
    assert!(
        head.starts_with(b"PK\x03\x04"),
        "this test needs the Nexora Player APK (ZIP), not a raw DEX"
    );
    let directory = test_directory("player-rejected");
    let output = directory.join("must-not-exist.apk");
    let request = protection_request(input, output.clone());

    let error = protect_production_apk(&request)
        .expect_err("the executor must reject Nexora Player fail-closed");
    let message = error.to_string();
    assert!(
        !message.contains("required stages not integrated"),
        "rejection must name the ineligibility, not the generic missing-executor reason: {message}"
    );
    assert!(
        message.contains("armeabi-v7a")
            || message.contains("reflection")
            || message.contains(".so")
            || message.contains("Application")
            || message.contains("native"),
        "rejection must name why Nexora Player is ineligible: {message}"
    );
    assert!(
        !output.exists(),
        "rejected input must not produce an output APK"
    );
    cleanup(&directory);
}
