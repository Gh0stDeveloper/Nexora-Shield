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
//! unpacks (via the repo's own `unpack_dex`) to a DEX with the same
//! class count (10) and defined-method count (47) as the input, whose
//! `method_ids` table gains only the `NativeShield` runtime references
//! the rewritten stubs call (`string` for the `Secrets` getters,
//! `run` for the pure-int methods); `lib/<abi>/libnexora_runtime.so`
//! is present for every ABI the input ships (here `arm64-v8a`); the
//! foreign input `.so` (`lib/arm64-v8a/libfixture.so`) is present
//! byte-identical to the input; the fixture's own assets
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
    packer::unpack_dex, protect_production_apk, ProtectionProfile, ProtectionRequest,
};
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
const FIXTURE_ASSETS: [&str; 2] = ["assets/universal/config.json", "assets/universal/data.bin"];
const STUB_CLASS: &str = "Ldev/nexora/shield/PackedApplication;";
const KEY_MARKERS: [&[u8]; 4] = [b"key_share", b"share_a", b"share_b", b"root_key"];
/// Generous per-entry decode budget for the key-material sweep.
const MAX_DECODED_ENTRY_BYTES: usize = 64 * 1024 * 1024;
/// `NativeShield` runtime method references the rewritten stubs may gain.
const RUNTIME_REFS: [&str; 5] = ["run", "string", "constant", "intValue", "booleanValue"];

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
    // method_ids table legitimately gains only the NativeShield
    // runtime references the rewritten stubs call (`string` for the
    // Secrets getters, `run` for the pure-int methods) — so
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
    let mut extra: Vec<String> = unpacked_names
        .iter()
        .filter(|name| !input_names.contains(name))
        .cloned()
        .collect();
    extra.sort_unstable();
    extra.dedup();
    // Rename-aware (round 6): renaming substitutes some input method
    // names with fresh ones, so an input name may legitimately be
    // absent. What must hold is the balance: every missing input name
    // is matched by exactly one extra unpacked name (its rename);
    // the remaining extras are exactly the NativeShield runtime
    // references. A lost method or a spurious addition breaks the
    // balance.
    // Distinct names only: the rename plan maps one NAME to one
    // replacement, so two methods sharing a name (e.g. `getName` in
    // two classes) contribute one extra, not two.
    let mut missing: Vec<&String> = input_names
        .iter()
        .filter(|name| !unpacked_names.contains(name))
        .collect();
    missing.sort_unstable();
    missing.dedup();
    let runtime_gained: Vec<&String> = extra
        .iter()
        .filter(|name| RUNTIME_REFS.contains(&name.as_str()))
        .collect();
    assert_eq!(
        extra.len(),
        missing.len() + runtime_gained.len(),
        "unpacked DEX method_ids differ from the input by more than renames + runtime references: missing={missing:?} extra={extra:?}"
    );
    assert!(
        extra.contains(&"string".to_owned()),
        "unpacked DEX lost the NativeShield string reference: {extra:?}"
    );
    assert!(
        extra.contains(&"run".to_owned()),
        "unpacked DEX lost the NativeShield run reference: {extra:?}"
    );
    assert!(
        extra.contains(&"constant".to_owned()),
        "unpacked DEX lost the NativeShield constant reference: {extra:?}"
    );
    assert!(
        extra.contains(&"intValue".to_owned()),
        "unpacked DEX lost the NativeShield intValue reference: {extra:?}"
    );
    assert!(
        extra.contains(&"booleanValue".to_owned()),
        "unpacked DEX lost the NativeShield booleanValue reference: {extra:?}"
    );
    // The transform removes all four plaintext literals from the
    // string table: all four are 16..=24 chars, inside the round-3
    // string encoder's 4..=32 range, so each getter is stubbed and
    // the emitter rebuilds the table from referenced strings. None
    // of the four may occur in the unpacked DEX. At rest none of
    // this matters: the packed .dat bytes hide all four (asserted
    // above).
    for literal in FIXTURE_LITERALS {
        assert!(
            !unpacked
                .windows(literal.len())
                .any(|window| window == literal.as_bytes()),
            "fixture literal {literal:?} survived in the unpacked DEX"
        );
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

#[test]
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
    let request = protection_request(input.clone(), output.clone());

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

    // 4. The foreign input .so passes through byte-identical.
    assert_eq!(
        read_entry(&output, FOREIGN_SO),
        read_entry(&input, FOREIGN_SO),
        "foreign input .so changed during protection"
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
