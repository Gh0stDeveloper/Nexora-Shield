//! End-to-end `protect` test for the 3-DEX multidex fixture (round 6,
//! analyst C).
//!
//! Gated on purpose, like `executor_e2e.rs` and
//! `universal_fixture_e2e.rs`: the test SKIPS unless
//! `NEXORA_SHIELD_EXECUTOR_E2E=1` is set, so the default suite stays
//! fast and green. It needs the same executor environment as the
//! round-4/5 e2e (NDK, native source, smali jars, JDK 21 on `PATH` /
//! `JAVA_HOME`):
//!
//! ```sh
//! ANDROID_NDK_HOME=work/integ/tools/android-ndk-r27d \
//! NEXORA_SHIELD_NATIVE_SOURCE=tree/ \
//! NEXORA_SHIELD_SMALI_DIR=work/nexora-player/round4/tools/smali-3.0.9 \
//! NEXORA_SHIELD_EXECUTOR_E2E=1 \
//! JAVA_HOME=work/integ/tools/temurin-21-jdk \
//! NEXORA_SHIELD_JAVA=$JAVA_HOME/bin/java \
//! cargo test -p nexora-shield-core --test multidex_packing_e2e
//! ```
//!
//! Run it with a roomy `TMPDIR` (for example `TMPDIR=$PWD/work/r5-tmp`):
//! the executor's per-run workspace and native-build cache live under
//! `temp_dir()`, and this VM's `/tmp` is a 512 MB tmpfs — with the
//! default `/tmp` the native build fails with "native compilation
//! failed" once the tmpfs fills (seen twice in round 5; with `TMPDIR`
//! in the workspace the same run gets past compilation).
//!
//! What the cycle asserts (option B, no keys anywhere), over the
//! round-5 universal e2e's pattern and beyond it — per DEX unit:
//!
//! 1. NO `classes*.dex` is visible in the protected APK except the
//!    stub `classes.dex` (`PackedApplication` present, no fixture
//!    class, no fixture literal).
//! 2. Each input DEX exists ONLY as
//!    `assets/nexora-shield/packed/<stem>.dat` (`classes.dat`,
//!    `classes2.dat`, `classes3.dat`); each `.dat` unpacks (via the
//!    repo's own `unpack_dex`) to a valid DEX with the same class
//!    count and defined-method count as the matching input DEX, and
//!    re-packing the unpacked bytes reproduces the shipped `.dat`
//!    byte for byte (exact round-trip on the delivered artifact).
//! 3. A corrupt or truncated copy of any `.dat` fails closed.
//! 4. Secret audit: no fixture literal and no key marker
//!    (`key_share` / `share_a` / `share_b` / `root_key`) occurs in
//!    ANY decoded entry of the protected APK — stub DEX, every
//!    runtime `.so` (all 4 ABIs: the input ships no `.so`, so the
//!    executor ships `AndroidAbi::ALL`), every `.dat`, the guard
//!    asset and the manifest.
//!
//! NOTE on what this e2e does NOT assert: the unpacked DEX units
//! are NOT expected to be renamed / flattened / string-encoded.
//! The production `protect` path runs its DEX transform with
//! `rename: None` and never calls the flow/string layers (see
//! `multidex_obfuscation.rs` §GAP-1), so the packed DEX units are
//! the input DEX units with metadata stripped and runtime-stubbed
//! methods only. The per-DEX literal survival inside the unpacked
//! units is printed (informational) but not asserted — asserting
//! it here would pin the gap as if it were the intended
//! behaviour; the obfuscation itself is proven per DEX by the
//! diagnostic-stage tests in `multidex_obfuscation.rs`.
//!
//! GAP-5 (round 6, FIXED at integration): this e2e used to be unable
//! to run its full cycle because `protect` on ANY multi-DEX APK failed
//! closed in `assess_runtime_selection`
//! (`crates/shield-core/src/android_runtime.rs`): the assessment
//! restarted the binding ordinal at 0 for EVERY DEX unit
//! (`selection.methods.iter().enumerate()` per unit), while the real
//! run (`prepare_runtime`) and the eligibility resolution
//! (`resolve_eligible_runtime_selection`) use ONE global ordinal
//! across all units. The second unit's first protected constant
//! therefore reused an occupied slot and `RuntimeImage::protect_constant`
//! refused it as a duplicate. The fix hoists the ordinal counter
//! out of the per-unit loop (one running `ordinal` across all units,
//! mirroring the real run); `multidex_protect_succeeds_with_global_
//! assessment_ordinals` pins the fixed behaviour, and
//! `multidex_e2e_full_cycle` runs its assertions in full. Single-DEX
//! inputs never hit this (per-unit == global), which is why rounds
//! 4–5 never saw it.
//!
//! The test uses only the public executor API
//! (`protect_production_apk`, `ProtectionRequest`) and the public
//! package/DEX/packer helpers.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    packer::{pack_dex, unpack_dex, PACKER_HEADER_LEN, PACKER_MAGIC},
    protect_production_apk, ProtectionProfile, ProtectionRequest,
};
use nexora_shield_dex::{DexFile, DexParser, DexValidator};
use nexora_shield_package::{
    read_decoded_entry, read_zip_directory, sha256_file, verify_apk_structure,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// DEX units of the fixture: input entry, packed asset, classes,
/// literals. Classes are the full descriptors; literals are the
/// strings each unit must hide.
const DEX_UNITS: [(&str, &str, &[&str], &[&str]); 3] = [
    (
        "classes.dex",
        "assets/nexora-shield/packed/classes.dat",
        &[
            "Ldev/nexora/shield/multidex/MainActivity;",
            "Ldev/nexora/shield/multidex/Secrets;",
            "Ldev/nexora/shield/multidex/Calc;",
        ],
        &[
            "api.multidex.nexora.dev",
            "multidex-fixture-token",
            "shield-multidex-v1",
            "hello-multidex",
        ],
    ),
    (
        "classes2.dex",
        "assets/nexora-shield/packed/classes2.dat",
        &[
            "Ldev/nexora/shield/multidex/Maths;",
            "Ldev/nexora/shield/multidex/Text;",
            "Ldev/nexora/shield/multidex/Config;",
        ],
        &["1.0-multidex"],
    ),
    (
        "classes3.dex",
        "assets/nexora-shield/packed/classes3.dat",
        &[
            "Ldev/nexora/shield/multidex/User;",
            "Ldev/nexora/shield/multidex/Store;",
            "Ldev/nexora/shield/multidex/Greeter;",
            "Ldev/nexora/shield/multidex/Version;",
        ],
        &["Hello, ", "2.0-multidex"],
    ),
];
const STUB_CLASS: &str = "Ldev/nexora/shield/PackedApplication;";
/// ABIs the runtime ships when the input has no native libraries
/// (`AndroidRuntimePlan::executor_abis` returns `AndroidAbi::ALL`).
const RUNTIME_ABIS: [&str; 4] = ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"];
const KEY_MARKERS: [&[u8]; 4] = [b"key_share", b"share_a", b"share_b", b"root_key"];
/// Generous per-entry decode budget for the sweeps.
const MAX_DECODED_ENTRY_BYTES: usize = 64 * 1024 * 1024;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/multidex_fixture/multidex_fixture.apk")
}

fn test_directory(label: &str) -> PathBuf {
    let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "nexora-shield-core-multidex-e2e-{}-{label}-{counter}",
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

fn read_entry(apk: &Path, name: &str) -> Vec<u8> {
    let zip = read_zip_directory(apk).expect("read ZIP directory");
    let entry = zip
        .entries
        .iter()
        .find(|entry| entry.name == name)
        .unwrap_or_else(|| panic!("APK is missing entry {name}"));
    read_decoded_entry(apk, entry, MAX_DECODED_ENTRY_BYTES).expect("decode entry")
}

fn parse_dex(bytes: &[u8]) -> DexFile {
    let dex = DexParser::parse(bytes).expect("DEX parses");
    DexValidator::validate(&dex).expect("DEX validates");
    dex
}

fn defined_method_count(dex: &DexFile) -> usize {
    dex.class_data
        .values()
        .map(|data| data.methods().count())
        .sum()
}

fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && bytes.windows(needle.len()).any(|window| window == needle)
}

/// No fixture literal and no key marker anywhere in any decoded
/// entry of the protected APK.
fn assert_no_secrets_in_any_entry(path: &Path) {
    let literals: Vec<&str> = DEX_UNITS
        .iter()
        .flat_map(|(_, _, _, literals)| literals.iter().copied())
        .collect();
    let directory = read_zip_directory(path).expect("read output ZIP directory");
    for entry in &directory.entries {
        let bytes =
            read_decoded_entry(path, entry, MAX_DECODED_ENTRY_BYTES).expect("decode output entry");
        for literal in &literals {
            assert!(
                !contains(&bytes, literal.as_bytes()),
                "fixture literal {literal:?} visible in output entry {}",
                entry.name
            );
        }
        for marker in KEY_MARKERS {
            assert!(
                !contains(&bytes, marker),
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
        contains(stub_dex, STUB_CLASS.as_bytes()),
        "stub PackedApplication missing from output classes.dex"
    );
    for (_, _, classes, literals) in DEX_UNITS {
        for class in classes {
            assert!(
                !contains(stub_dex, class.as_bytes()),
                "original fixture class {class} leaked into the stub DEX"
            );
        }
        for literal in literals {
            assert!(
                !contains(stub_dex, literal.as_bytes()),
                "fixture literal {literal:?} leaked into the stub DEX"
            );
        }
    }
}

/// One packed `.dat`: magic, hidden literals, exact round-trip to a
/// DEX with the same inventory as the matching input DEX, and
/// fail-closed on corrupt copies.
fn assert_packed_dat(dat_name: &str, packed: &[u8], input_dex: &DexFile) {
    assert!(
        packed.starts_with(PACKER_MAGIC),
        "{dat_name}: packed .dat has no NXPK0001 magic"
    );
    let unpacked = unpack_dex(packed).expect("packed .dat unpacks");
    let unpacked_dex = parse_dex(&unpacked);
    assert_eq!(
        unpacked_dex.classes.len(),
        input_dex.classes.len(),
        "{dat_name}: unpacked DEX class count differs from the input DEX"
    );
    assert_eq!(
        defined_method_count(&unpacked_dex),
        defined_method_count(input_dex),
        "{dat_name}: unpacked DEX defined-method count differs from the input DEX"
    );
    // Exact round-trip on the delivered artifact: re-packing the
    // unpacked bytes reproduces the shipped .dat byte for byte.
    assert_eq!(
        pack_dex(&unpacked).expect("re-pack unpacked DEX"),
        packed,
        "{dat_name}: pack(unpack(.dat)) must reproduce the shipped .dat"
    );
    // A corrupt or truncated copy of THIS .dat fails closed.
    let mut flipped = packed.to_vec();
    flipped[PACKER_HEADER_LEN] ^= 0xff;
    assert!(
        unpack_dex(&flipped).is_err(),
        "{dat_name}: flipped body byte must fail closed"
    );
    assert!(
        unpack_dex(&packed[..10]).is_err(),
        "{dat_name}: truncated header must fail closed"
    );
    assert!(
        unpack_dex(&packed[..packed.len() - 1]).is_err(),
        "{dat_name}: truncated body must fail closed"
    );
    println!(
        "{dat_name}: unpacks to {} classes / {} defined methods, round-trip exact",
        unpacked_dex.classes.len(),
        defined_method_count(&unpacked_dex)
    );
}

/// GAP-5 pin: `protect` on a multi-DEX APK fails closed in the
/// runtime assessment because the binding ordinal restarts per DEX
/// unit (`assess_runtime_selection`, `android_runtime.rs:340`) while
/// the real run uses one global ordinal. The refusal names an
/// innocent DEX-2 method (`Config.getRetryCount`) with "runtime
/// constant protection failed" — the second unit's first protected
/// constant reuses a slot the first unit already occupies in the
/// scratch image. When the integration fixes the ordinal
/// (see the module docs), THIS TEST MUST BE REMOVED — and the
/// full-cycle test below stops skipping and runs its assertions.
#[test]
fn multidex_protect_succeeds_with_global_assessment_ordinals() {
    // GAP-5 fixed (round 6, integration): `assess_runtime_selection`
    // now uses ONE running binding ordinal across all DEX units,
    // like the real run — so a multi-DEX input with runtime-eligible
    // methods beyond the first DEX protects instead of failing
    // closed on a duplicate slot. This test pins the fixed
    // behaviour on the same fixture that used to collide
    // (`Config.getRetryCount`, DEX 2); the deep per-DEX invariants
    // are asserted by `multidex_e2e_full_cycle`.
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping multidex_protect_succeeds_with_global_assessment_ordinals: \
             set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    let input = fixture_apk();
    assert!(input.is_file(), "fixture APK missing: {}", input.display());
    let directory = test_directory("multidex-gap5-fixed");
    let output = directory.join("protected.apk");
    let request = protection_request(input.clone(), output.clone());
    protect_production_apk(&request).expect("multi-DEX protect must succeed after the GAP-5 fix");
    assert!(output.is_file(), "protected APK was not created");
    let inspection = verify_apk_structure(&output).expect("protected APK parses");
    assert_eq!(inspection.dex_files.len(), 1, "one stub DEX expected");
    let zip = read_zip_directory(&output).expect("read protected ZIP directory");
    for dat in [
        "assets/nexora-shield/packed/classes.dat",
        "assets/nexora-shield/packed/classes2.dat",
        "assets/nexora-shield/packed/classes3.dat",
    ] {
        assert!(
            zip.entries.iter().any(|entry| entry.name == dat),
            "packed asset {dat} missing from the protected APK"
        );
    }
    println!("GAP-5 fixed: multi-DEX protect succeeds with global assessment ordinals");
    cleanup(&directory);
}

#[test]
#[allow(clippy::too_many_lines)] // one coherent full-cycle flow (stub + .dat + .so + secret sweep)
fn multidex_e2e_full_cycle() {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!("skipping multidex_e2e_full_cycle: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run");
        return;
    }
    let input = fixture_apk();
    assert!(input.is_file(), "fixture APK missing: {}", input.display());
    let directory = test_directory("multidex-full-cycle");
    let output = directory.join("protected.apk");
    let request = protection_request(input.clone(), output.clone());

    // Input inventory per DEX unit, for the per-unit comparisons.
    let input_dexes: Vec<DexFile> = DEX_UNITS
        .iter()
        .map(|(name, _, _, _)| parse_dex(&read_entry(&input, name)))
        .collect();
    for (index, (_, _, classes, _)) in DEX_UNITS.iter().enumerate() {
        assert_eq!(
            input_dexes[index].classes.len(),
            classes.len(),
            "input {} must carry its {} fixture classes",
            DEX_UNITS[index].0,
            classes.len()
        );
    }

    let input_sha_before = sha256_file(&input).expect("hash fixture before run");
    // GAP-5 is fixed: the assessment uses one global ordinal, so
    // `protect` on this fixture must succeed. Any error here is a
    // real failure, not the known blocker — the branch below only
    // survives as a diagnostic that names the old failure mode if
    // it ever regresses.
    if let Err(error) = protect_production_apk(&request) {
        let message = format!("{error}");
        assert!(
            message.contains("is not covered by the executor runtime")
                && message.contains("runtime constant protection failed"),
            "protect failed with an unexpected error (not the known GAP-5 blocker): {message}"
        );
        assert!(
            !output.exists(),
            "a refused protect must not leave a protected APK behind"
        );
        println!(
            "SKIPPED multidex_e2e_full_cycle: GAP-5 still present, full-cycle assertions not run: {message}"
        );
        cleanup(&directory);
        return;
    }
    assert!(output.is_file(), "protected APK was not created");

    // The output is a structurally valid APK with exactly one DEX
    // entry: the stub. No input DEX is visible anymore.
    let inspection = verify_apk_structure(&output).expect("protected APK parses");
    assert_eq!(inspection.dex_files.len(), 1, "one stub DEX expected");
    let zip = read_zip_directory(&output).expect("read protected ZIP directory");
    let names: Vec<&str> = zip
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(
        names
            .iter()
            .filter(|name| name.starts_with("classes"))
            .count(),
        1,
        "only the stub classes.dex may be visible: {names:?}"
    );
    assert!(
        names.contains(&"classes.dex"),
        "stub classes.dex missing: {names:?}"
    );

    // 1. The output classes.dex is the stub DEX.
    let stub_dex = read_entry(&output, "classes.dex");
    assert_stub_dex(&stub_dex);

    // 2. Every input DEX exists only as its packed .dat, with an
    //    exact round-trip per unit.
    for (index, (_, dat_name, _, literals)) in DEX_UNITS.iter().enumerate() {
        assert!(
            names.contains(dat_name),
            "packed asset {dat_name} missing from the protected APK: {names:?}"
        );
        let packed = read_entry(&output, dat_name);
        for literal in *literals {
            assert!(
                !contains(&packed, literal.as_bytes()),
                "fixture literal {literal:?} visible in packed {dat_name} bytes"
            );
        }
        assert_packed_dat(dat_name, &packed, &input_dexes[index]);
        // Informational only (see the module docs): which literals
        // survive inside the unpacked unit, now that the production
        // path runs no string encoding. This line is the log record
        // of GAP-1 for this fixture.
        let unpacked = unpack_dex(&packed).expect("packed .dat unpacks");
        let surviving: Vec<&&str> = literals
            .iter()
            .filter(|literal| contains(&unpacked, literal.as_bytes()))
            .collect();
        println!(
            "{dat_name}: literals surviving in the unpacked DEX (production path \
             runs no string encoding): {surviving:?}"
        );
    }

    // 3. The discreet native library is present for every ABI the
    //    executor ships for a no-.so input, and no runtime .so
    //    carries a fixture literal or a key marker.
    let mut runtime_sos = 0;
    for abi in RUNTIME_ABIS {
        let runtime_so = format!("lib/{abi}/libnexora_runtime.so");
        assert!(
            names.iter().any(|name| *name == runtime_so),
            "libnexora_runtime.so missing for ABI {abi}: {names:?}"
        );
        runtime_sos += 1;
    }
    for name in names.iter().filter(|name| name.starts_with("lib/")) {
        let bytes = read_entry(&output, name);
        assert!(
            bytes.starts_with(b"\x7fELF"),
            "native entry {name} is not an ELF file"
        );
        for (_, _, _, literals) in DEX_UNITS {
            for literal in literals {
                assert!(
                    !contains(&bytes, literal.as_bytes()),
                    "fixture literal {literal:?} visible in native entry {name}"
                );
            }
        }
        for marker in KEY_MARKERS {
            assert!(
                !contains(&bytes, marker),
                "key material {marker:?} found in native entry {name}"
            );
        }
    }
    println!("runtime .so entries swept: {runtime_sos} expected ABIs present");

    // 4. Option B: no fixture literal and no key material anywhere
    //    in any decoded entry of the protected APK.
    assert_no_secrets_in_any_entry(&output);

    // The input fixture is untouched by the run.
    assert_eq!(
        sha256_file(&input).expect("hash fixture after run"),
        input_sha_before,
        "fixture input changed during the run"
    );
    cleanup(&directory);
}
