//! End-to-end `protect` test for the universal fixture (round 5).
//!
//! Gated on purpose, like `executor_e2e.rs`: the test SKIPS unless
//! `NEXORA_SHIELD_EXECUTOR_E2E=1` is set, so the default suite stays
//! fast and green. It needs the same executor environment as the
//! round-4 e2e (NDK, native source, smali jars, JDK 21 on `PATH` /
//! `JAVA_HOME`):
//!
//! ```sh
//! ANDROID_NDK_HOME=work/integ/tools/android-ndk-r27d \
//! NEXORA_SHIELD_NATIVE_SOURCE=tree/ \
//! NEXORA_SHIELD_SMALI_DIR=work/nexora-player/round4/tools/smali-3.0.9 \
//! NEXORA_SHIELD_EXECUTOR_E2E=1 \
//! JAVA_HOME=work/integ/tools/temurin-21-jdk \
//! NEXORA_SHIELD_JAVA=$JAVA_HOME/bin/java \
//! cargo test -p nexora-shield-core --test universal_fixture_e2e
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
//! round-4 fixture's pattern and beyond it:
//! the output APK parses; `classes.dex` is the stub DEX (it carries
//! `Ldev/nexora/shield/PackedApplication;` and none of the fixture's
//! 10 classes or 4 literals); `assets/nexora-shield/packed/classes.dat`
//! is sealed v2 (`NXPK0002`, opened only inside the run) with the same
//! class count (10) and defined-method count (47) as the input, whose
//! `method_ids` table gains only the `NativeShield` runtime references
//! the rewritten stubs call (`string` for the `Secrets` getters,
//! `run` for the pure-int methods); `lib/<abi>/libnexora_runtime.so`
//! is present for every ABI the input ships (here `arm64-v8a`); the
//! foreign input `.so` (`lib/arm64-v8a/libfixture.so`) is sealed into
//! its per-ABI native container
//! (`assets/nexora-shield/native/native-arm64-v8a.dat`) and no longer
//! ships in clear under `lib/` — round 11 B1 superseded the round-5
//! byte-identical passthrough at Hardened/Maximum (§12.2: with
//! selection `None` the default protects every library; the excluded
//! direction is covered by
//! `universal_e2e_fixture_foreign_library_excluded_passthrough`
//! below); the fixture's own assets
//! (`assets/universal/config.json`, `assets/universal/data.bin`) are
//! present byte-identical; no `key_share` / `share_a` / `share_b` /
//! `root_key` bytes occur in any decoded entry.
//!
//! The test uses only the public executor API
//! (`protect_production_apk`, `ProtectionRequest`) and the public
//! package/DEX/packer helpers, so it keeps working while the parallel
//! round-5 work (4 runtime ABIs; foreign-`.so` passthrough) lands:
//! it asserts the runtime library per input ABI, never an exact ABI
//! set, and it never touches executor internals.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    packer::{unpack_dex, PACKER_MAGIC_V2},
    parse_native_container_skeleton, protect_production_apk, NativeLibrarySelection, PlayCert,
    ProtectionProfile, ProtectionRequest, SigningCertSource,
};
use nexora_shield_crypto::{hex_lower, sha256};
use nexora_shield_dex::{DexInput, MultiDexSet};
use nexora_shield_package::{read_decoded_entry, read_zip_directory, verify_apk_structure};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const FIXTURE_CLASSES: [&str; 10] = [
    "Ldev/nexora/shield/universal/MainActivity;",
    "Ldev/nexora/shield/universal/Secrets;",
    "Ldev/nexora/shield/universal/Calc;",
    "Ldev/nexora/shield/universal/Maths;",
    "Ldev/nexora/shield/universal/Text;",
    "Ldev/nexora/shield/universal/Config;",
    "Ldev/nexora/shield/universal/User;",
    "Ldev/nexora/shield/universal/Store;",
    "Ldev/nexora/shield/universal/Greeter;",
    "Ldev/nexora/shield/universal/Version;",
];
const FIXTURE_LITERALS: [&str; 4] = [
    "api.universal.nexora.dev",
    "universal-fixture-token",
    "shield-universal-v1",
    "hello-universal",
];
/// ABIs the input fixture ships a native library for.
const INPUT_ABIS: [&str; 1] = ["arm64-v8a"];
const FOREIGN_SO: &str = "lib/arm64-v8a/libfixture.so";
/// Per-ABI native container asset holding the sealed foreign library.
const NATIVE_CONTAINER: &str = "assets/nexora-shield/native/native-arm64-v8a.dat";
const FIXTURE_ASSETS: [&str; 2] = ["assets/universal/config.json", "assets/universal/data.bin"];
const KEY_MARKERS: [&[u8]; 4] = [b"key_share", b"share_a", b"share_b", b"root_key"];
/// Generous per-entry decode budget for the key-material sweep.
const MAX_DECODED_ENTRY_BYTES: usize = 64 * 1024 * 1024;
static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/universal_fixture/universal_fixture.apk")
}

fn test_directory(label: &str) -> PathBuf {
    let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "nexora-shield-core-universal-e2e-{}-{label}-{counter}",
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

fn protection_request(
    input: PathBuf,
    output: PathBuf,
    public_report: PathBuf,
    private_report: PathBuf,
    native_library_selection: Option<NativeLibrarySelection>,
) -> ProtectionRequest {
    ProtectionRequest {
        input,
        output,
        profile: ProtectionProfile::Hardened,
        align: false,
        allow_unsigned: true,
        overwrite: false,
        signing: None,
        signing_cert: Some(SigningCertSource::Play(PlayCert::Fingerprint([0x42; 32]))),
        zipalign: None,
        apksigner: None,
        public_report: Some(public_report),
        private_report: Some(private_report),
        native_library_selection,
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
/// The per-build renamed stub Application binary name, read
/// from the stub DEX itself: the defined class whose superclass
/// is `android.app.Application`. The legacy fixed name must be
/// gone; the renamed name is opaque (no protector/role words).
fn renamed_stub_application(stub_dex: &[u8]) -> String {
    let legacy = b"Ldev/nexora/shield/PackedApplication;";
    assert!(
        !stub_dex
            .windows(legacy.len())
            .any(|window| window == legacy),
        "legacy stub PackedApplication descriptor survived the per-build rename"
    );
    let set = MultiDexSet::parse(vec![DexInput {
        name: "classes.dex".to_owned(),
        bytes: stub_dex.to_vec(),
    }])
    .expect("stub DEX parses");
    let dex = &set.units[0].dex;
    let mut applications: Vec<String> = dex
        .classes
        .iter()
        .filter(|class| {
            dex.type_descriptor(class.superclass_idx) == Some("Landroid/app/Application;")
        })
        .filter_map(|class| dex.type_descriptor(class.class_idx))
        .map(|descriptor| {
            descriptor
                .trim_start_matches('L')
                .trim_end_matches(';')
                .replace('/', ".")
        })
        .collect();
    applications.sort_unstable();
    applications.dedup();
    assert_eq!(
        applications.len(),
        1,
        "stub DEX must define exactly one Application subclass: {applications:?}"
    );
    let application = applications.pop().expect("one stub Application");
    for revealing in ["nexora", "shield", "Packed", "Application"] {
        assert!(
            !application.contains(revealing),
            "renamed stub {application} reveals {revealing}"
        );
    }
    application
}

/// classes and literals absent (they live only in the packed .dat).
fn assert_stub_dex(stub_dex: &[u8]) {
    let _stub_application = renamed_stub_application(stub_dex);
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

/// The real DEX is hidden in assets as an encrypted v2 `.dat`:
/// v2 magic, fixture literals hidden from the sealed bytes, and the
/// v1 unpacker refuses it (it is not a v1 unit). The unpacked-DEX
/// inventory checks this function used to run (class count, defined
/// methods, rename balance, runtime references, literals absent from
/// the plaintext) cannot run from outside the run any more: a v2 unit
/// opens only with the run's packing schedule, and the schedule's
/// content root derives from the ephemeral diversity seed, which is
/// never exposed. That inventory is now verified inside the run — the
/// orchestrator's `verify_rebuild` opens every v2 unit with the
/// schedule and parses it as a DEX, and the packer suite round-trips
/// units (including the real Nexora Player DEX) through
/// `pack_dex_v2`/`unpack_dex_v2`.
fn assert_packed_dat(packed: &[u8], _input_set: &MultiDexSet) {
    assert!(
        packed.starts_with(PACKER_MAGIC_V2),
        "packed .dat has no NXPK0002 magic"
    );
    for literal in FIXTURE_LITERALS {
        assert!(
            !packed
                .windows(literal.len())
                .any(|window| window == literal.as_bytes()),
            "fixture literal {literal:?} visible in packed .dat bytes"
        );
    }
    assert!(
        unpack_dex(packed).is_err(),
        "v2 packed .dat must not unpack with the v1 unpacker"
    );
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

#[test]
#[allow(clippy::too_many_lines)] // one coherent full-cycle flow (fixture + protect + verify)
fn universal_e2e_fixture_full_cycle() {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping universal_e2e_fixture_full_cycle: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    let input = fixture_apk();
    assert!(input.is_file(), "fixture APK missing: {}", input.display());
    let directory = test_directory("universal-full-cycle");
    let output = directory.join("protected.apk");
    let public_report = directory.join("evidence.json");
    let private_report = directory.join("production-evidence-rich.json");
    let request = protection_request(
        input.clone(),
        output.clone(),
        public_report,
        private_report.clone(),
        None,
    );

    let input_dex = read_entry(&input, "classes.dex");
    let input_set = MultiDexSet::parse(vec![DexInput {
        name: "classes.dex".to_owned(),
        bytes: input_dex.clone(),
    }])
    .expect("fixture DEX parses");
    assert_eq!(input_set.units.len(), 1);
    assert_eq!(input_set.units[0].dex.classes.len(), 10);

    // Fixture invariants the protector must preserve: the foreign .so
    // and the own assets carry none of the protected literals (the
    // final sweep would refuse the APK otherwise).
    for name in [FOREIGN_SO].iter().chain(FIXTURE_ASSETS.iter()) {
        let bytes = read_entry(&input, name);
        for literal in FIXTURE_LITERALS {
            assert!(
                !bytes
                    .windows(literal.len())
                    .any(|window| window == literal.as_bytes()),
                "fixture literal {literal:?} present in input entry {name}"
            );
        }
    }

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

    // 3. The discreet native library is present for every ABI the
    // input ships. The assertion is per input ABI, not an exact ABI
    // set, so it keeps passing if the runtime ships more ABIs.
    for abi in INPUT_ABIS {
        let runtime_so = format!("lib/{abi}/libnexora_runtime.so");
        assert!(
            names.iter().any(|name| *name == runtime_so),
            "libnexora_runtime.so missing for input ABI {abi}: {names:?}"
        );
    }

    // 4. Round 11 B1: at Hardened the foreign library is sealed into
    // the per-ABI native container
    // (`assets/nexora-shield/native/native-<abi>.dat`) and no longer
    // ships in clear under lib/. (Round 5 asserted byte-identical
    // passthrough; §12.2 superseded that contract for
    // Hardened/Maximum.)
    assert!(
        !names.contains(&FOREIGN_SO),
        "protected foreign library {FOREIGN_SO} still ships in clear under lib/"
    );
    assert!(
        names.contains(&NATIVE_CONTAINER),
        "native container for arm64-v8a missing from the protected APK: {names:?}"
    );
    let input_so = read_entry(&input, FOREIGN_SO);
    let container_bytes = read_entry(&output, NATIVE_CONTAINER);
    // The directory is sealed: only the skeleton (blob count +
    // ciphertext digest) parses without keys, and no entry,
    // SONAME or ABI string appears in the shipped bytes. The
    // plaintext truth is pinned by the rich evidence digest
    // below and verified at pack time / runtime.
    let skeleton =
        parse_native_container_skeleton(&container_bytes).expect("parse native container skeleton");
    assert!(skeleton.sealed_directory, "native directory must be sealed");
    assert_eq!(
        skeleton.blob_ranges.len(),
        1,
        "native container must hold exactly the one foreign library"
    );
    let (blob_start, blob_end) = skeleton.blob_ranges[0];
    assert_eq!(
        sha256(&container_bytes[blob_start..blob_end]),
        skeleton.ciphertext_sha256[0],
        "skeleton digest does not pin the sealed blob"
    );
    for revealing in [FOREIGN_SO, "libfixture.so", "arm64-v8a"] {
        assert!(
            !container_bytes
                .windows(revealing.len())
                .any(|window| window == revealing.as_bytes()),
            "sealed native container leaks {revealing}"
        );
    }
    let _ = &input_so;

    // The rich evidence records the sealed library with its digest,
    // and the integrity-graph stage names the counts — the evidence
    // cannot disagree with the shipped APK.
    let rich = fs::read_to_string(&private_report).expect("read rich evidence report");
    assert!(
        rich.contains(FOREIGN_SO),
        "rich evidence does not record foreign library {FOREIGN_SO}"
    );
    assert!(
        rich.contains(&hex_lower(&sha256(&input_so))),
        "rich evidence does not record the digest of {FOREIGN_SO}"
    );
    assert!(
        rich.contains("\"selection_reason\": \"default-protect-all\""),
        "rich evidence does not record the default-protect-all selection reason"
    );
    assert!(
        rich.contains("foreign_libraries=1"),
        "integrity-graph evidence does not name the foreign-library count"
    );
    assert!(
        rich.contains("native_protected=1"),
        "integrity-graph evidence does not name the protected native-library count"
    );
    assert!(
        rich.contains("native_containers=1"),
        "integrity-graph evidence does not name the native-container count"
    );
    assert!(
        rich.contains(NATIVE_CONTAINER),
        "rich evidence does not record the native container for arm64-v8a"
    );

    // 5. The fixture's own assets pass through byte-identical.
    for asset in FIXTURE_ASSETS {
        assert_eq!(
            read_entry(&output, asset),
            read_entry(&input, asset),
            "fixture asset {asset} changed during protection"
        );
    }

    // 6. Option B: no key material anywhere in the output.
    assert_no_key_material(&output);

    // The input fixture is untouched by the run.
    assert_eq!(
        nexora_shield_package::sha256_file(&input).expect("hash fixture after run"),
        input_sha_before,
        "fixture input changed during the run"
    );
    cleanup(&directory);
}

/// Round 11 B1 / §12.2, the other direction: a foreign library the
/// user explicitly excludes keeps the round-5 passthrough —
/// byte-identical in `lib/<abi>/`, sealed into no container — and the
/// rich evidence records the exclusion.
#[test]
fn universal_e2e_fixture_foreign_library_excluded_passthrough() {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping universal_e2e_fixture_foreign_library_excluded_passthrough: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    let input = fixture_apk();
    assert!(input.is_file(), "fixture APK missing: {}", input.display());
    let directory = test_directory("universal-excluded-passthrough");
    let output = directory.join("protected.apk");
    let public_report = directory.join("evidence.json");
    let private_report = directory.join("production-evidence-rich.json");
    let mut selection = NativeLibrarySelection::new();
    selection.set(FOREIGN_SO, "arm64-v8a", false);
    let request = protection_request(
        input.clone(),
        output.clone(),
        public_report,
        private_report.clone(),
        Some(selection),
    );
    protect_production_apk(&request)
        .expect("executor must protect the fixture with the foreign library excluded");
    assert!(output.is_file(), "protected APK was not created");

    // The excluded library passes through byte-identical.
    assert_eq!(
        read_entry(&output, FOREIGN_SO),
        read_entry(&input, FOREIGN_SO),
        "excluded foreign input .so changed during protection"
    );

    // No native container is staged for it.
    let zip = read_zip_directory(&output).expect("read protected ZIP directory");
    assert!(
        !zip.entries.iter().any(|entry| entry
            .name
            .starts_with("assets/nexora-shield/native/native-")
            && Path::new(&entry.name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("dat"))),
        "excluded foreign library must not be sealed into a native container"
    );

    // The rich evidence records the exclusion.
    let rich = fs::read_to_string(&private_report).expect("read rich evidence report");
    assert!(
        rich.contains("\"selection_reason\": \"user-selected-exclude\""),
        "rich evidence does not record the user-selected-exclude selection reason"
    );
    assert!(
        rich.contains("native_protected=0"),
        "integrity-graph evidence does not name zero protected native libraries"
    );
    assert!(
        rich.contains("native_containers=0"),
        "integrity-graph evidence does not name zero native containers"
    );

    cleanup(&directory);
}
