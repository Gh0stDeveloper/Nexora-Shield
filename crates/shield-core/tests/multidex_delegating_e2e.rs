//! End-to-end `protect` test for the multidex-delegating fixture (round 6, R2).
//!
//! Gated on purpose, like `executor_e2e.rs` and `universal_fixture_e2e.rs`:
//! the tests SKIP unless their gate variable is set, so the default suite
//! stays fast and green. The full cycle needs the same executor
//! environment as the round-5 e2e (NDK, native source, smali jars,
//! JDK 21 on `PATH` / `JAVA_HOME`):
//!
//! ```sh
//! ANDROID_NDK_HOME=work/integ/tools/android-ndk-r27d \
//! NEXORA_SHIELD_NATIVE_SOURCE=tree/ \
//! NEXORA_SHIELD_SMALI_DIR=work/nexora-player/round4/tools/smali-3.0.9 \
//! NEXORA_SHIELD_EXECUTOR_E2E=1 \
//! JAVA_HOME=work/integ/tools/temurin-21-jdk \
//! NEXORA_SHIELD_JAVA=$JAVA_HOME/bin/java \
//! cargo test -p nexora-shield-core --test multidex_delegating_e2e
//! ```
//!
//! Run it with a roomy `TMPDIR` (for example `TMPDIR=$PWD/work/r6-tmp`):
//! the executor's per-run workspace and native-build cache live under
//! `temp_dir()`, and this VM's `/tmp` is a 512 MB tmpfs — with the
//! default `/tmp` the native build fails with "native compilation
//! failed" once the tmpfs fills (seen in round 5; with `TMPDIR` in the
//! workspace the same run gets past compilation).
//!
//! What the cycle asserts (option B, no keys anywhere), over the
//! round-5 universal fixture's pattern and beyond it:
//! the output APK parses; exactly one DEX entry remains and it is the
//! stub DEX (it carries `Ldev/nexora/shield/PackedApplication;` and a
//! reference to the real Application, and none of the fixture's 12
//! classes or 3 getter literals); the manifest names the stub, never
//! the delegate; the three real DEXes are hidden in assets as packed
//! `.dat` files (`classes.dat`, `classes2.dat`, `classes3.dat`), each
//! unpacking (via the repo's own `unpack_dex`) to a DEX with the same
//! class count and defined-method count as its input unit, whose
//! `method_ids` table gains only the `NativeShield` runtime references
//! the rewritten stubs call; `lib/<abi>/libnexora_runtime.so` is
//! present for every ABI the input ships (here `arm64-v8a`); the
//! foreign input `.so` (`lib/arm64-v8a/libmultidex.so`) is present
//! byte-identical to the input; the fixture's own assets
//! (`assets/multidex/config.json`, `assets/multidex/data.bin`) are
//! present byte-identical; no `key_share` / `share_a` / `share_b` /
//! `root_key` bytes occur in any decoded entry.
//!
//! R2 landed during the round (snapshot frozen 2026-12-03 ~23:28 UTC):
//! the gate now accepts a custom Application when the preflight proves
//! it delegatable (`check_o1_eligibility`, `executor.rs`), and
//! `set_application_name` repoints `android:name` at the stub and
//! records the original name in a `<meta-data
//! android:name="dev.nexora.shield.delegateApplication">` child of
//! `<application>`. `protect --plan-only` on this fixture now reports
//! `Production ready: true` (verified with the snapshot CLI). The
//! full-cycle test below is the R2 acceptance test: it must pass on
//! the integrated tree.
//!
//! The second test, `multidex_e2e_nexora_player_status`, is the
//! Nexora Player gate-status pin (gated on `NEXORA_SHIELD_REAL_DEX`,
//! read-only — the APK is never modified). It pins the exact current
//! rejection. History of the pin: at the start of the round the first
//! blocker was the own Application
//! (`com.nexora.player.NexoraApplication`); when R2 landed
//! (~23:28 UTC) the gate started accepting it — the preflight proves
//! it delegatable — and the next blocker surfaced: **minSdk 24**
//! (data-protection requires minSdk 26 under the Hardened profile).
//! Note the correction this records: Nexora Player 3.0.7-build-40 is
//! SINGLE-DEX (one `classes.dex`, 6,806,608 B), so
//! `cross_dex_reflection_risk` never fires for it and reflection was
//! never the first blocker — the round-5 log's "rejected for its
//! reflection risk" wording was loose (that test only asserted a
//! keyword disjunction). The minSdk blocker is profile-dependent: it
//! fires only while data-protection is enabled (Hardened); a profile
//! without data-protection would pass this check and meet the next
//! stage instead. If this pin fails, the printed message is the new
//! exact reason — update the pin to it, do not assume what it is.
//!
//! The tests use only the public executor API
//! (`protect_production_apk`, `ProtectionRequest`) and the public
//! package/DEX/packer helpers.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    packer::unpack_dex, protect_production_apk, ProtectionProfile, ProtectionRequest,
};
use nexora_shield_dex::{DexInput, MultiDexSet};
use nexora_shield_package::{read_decoded_entry, read_zip_directory, verify_apk_structure};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// All 12 fixture classes, in canonical DEX order (DEX1, DEX2, DEX3).
const FIXTURE_CLASSES: [&str; 12] = [
    "Ldev/nexora/shield/multidex/App;",
    "Ldev/nexora/shield/multidex/MainActivity;",
    "Ldev/nexora/shield/multidex/Calc;",
    "Ldev/nexora/shield/multidex/Secrets;",
    "Ldev/nexora/shield/multidex/Version;",
    "Ldev/nexora/shield/multidex/Bootstrap;",
    "Ldev/nexora/shield/multidex/Maths;",
    "Ldev/nexora/shield/multidex/Text;",
    "Ldev/nexora/shield/multidex/Store;",
    "Ldev/nexora/shield/multidex/Config;",
    "Ldev/nexora/shield/multidex/Greeter;",
    "Ldev/nexora/shield/multidex/User;",
];
/// Literals returned by `String()` getters (13..=23 chars — all
/// inside the string encoder's 4..=32 range, so each getter is
/// stubbed and the literal leaves the DEX).
const FIXTURE_LITERALS: [&str; 3] = [
    "api.multidex.nexora.dev",
    "multidex-fixture-token",
    "3.0-multidex",
];
/// `Greeter.greet` and `MainActivity.describe` build these via
/// `StringBuilder.append`, not a `String()` getter return: they are
/// hidden inside the packed `.dat` and absent from the stub DEX
/// either way, but they are NOT asserted absent from the unpacked DEX
/// (the encoder only stubs getter returns — whether an append
/// argument is selected is a coverage question, not a cycle failure).
/// `describe` was a literal-only instance getter until round-6
/// finding R6.3 #4: an instance getter with that body shape is
/// classified runtime-eligible by `protect_binding` but rejected by
/// `binding_identity` ("must be static..."), failing the whole
/// `protect` — so the fixture builds it via `StringBuilder` instead.
const APPEND_LITERALS: [&str; 2] = ["hello-multidex", "multidex-fixture-main"];
/// ABIs the input fixture ships a native library for.
const INPUT_ABIS: [&str; 1] = ["arm64-v8a"];
const FOREIGN_SO: &str = "lib/arm64-v8a/libmultidex.so";
const FIXTURE_ASSETS: [&str; 2] = ["assets/multidex/config.json", "assets/multidex/data.bin"];
const STUB_CLASS: &str = "Ldev/nexora/shield/PackedApplication;";
/// The stub Application as a binary class name (`Class.forName`
/// form): the form the output manifest must carry as
/// `android:name` (a descriptor can never resolve there).
const STUB_BINARY_NAME: &str = "dev.nexora.shield.PackedApplication";
/// Meta-data key under which the rewritten manifest records the
/// original Application (`DELEGATE_APPLICATION_META_KEY`,
/// `android_manifest_guard.rs`): the manifest-side delegation record.
const DELEGATE_META_KEY: &str = "dev.nexora.shield.delegateApplication";
/// The real Application's ORIGINAL names (pre-rename). Used only to
/// assert the original name is GONE from the output manifest (step
/// 3): renaming may have changed the name the stub actually carries
/// (see `assert_stub_dex`), but the manifest must never name the
/// original Application as the application.
const DELEGATE_DESCRIPTOR: &str = "Ldev/nexora/shield/multidex/App;";
const DELEGATE_BINARY_NAME: &str = "dev.nexora.shield.multidex.App";
const KEY_MARKERS: [&[u8]; 4] = [b"key_share", b"share_a", b"share_b", b"root_key"];
/// Generous per-entry decode budget for the key-material sweep.
const MAX_DECODED_ENTRY_BYTES: usize = 64 * 1024 * 1024;
/// `NativeShield` runtime method references the rewritten stubs may gain.
const RUNTIME_METHOD_ALLOWLIST: [&str; 5] =
    ["run", "string", "constant", "intValue", "booleanValue"];

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/multidex_delegating/multidex_delegating.apk")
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

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// A string in a binary-XML manifest pool is UTF-8 or UTF-16: a
/// plain byte search only sees the UTF-8 form, so the manifest
/// checks below try both encodings (round 6: the protected
/// manifests are UTF-16, and the ASCII-only search could never
/// match the stub name).
fn manifest_contains(manifest: &[u8], needle: &str) -> bool {
    if contains(manifest, needle) {
        return true;
    }
    let utf16: Vec<u8> = needle.encode_utf16().flat_map(u16::to_le_bytes).collect();
    manifest
        .windows(utf16.len())
        .any(|window| window == utf16.as_slice())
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

fn defined_methods(dex: &nexora_shield_dex::DexFile) -> usize {
    dex.class_data
        .values()
        .map(|data| data.methods().count())
        .sum::<usize>()
}

fn method_names(dex: &nexora_shield_dex::DexFile) -> Vec<String> {
    dex.methods
        .iter()
        .map(|method| dex.strings[method.name_idx as usize].value.clone())
        .collect::<Vec<String>>()
}

/// The output classes.dex is the stub DEX: stub present, the delegate
/// named, original classes and literals absent (they live only in the
/// packed .dat files). Returns the delegate binary name the stub
/// carries — under its CURRENT name, which renaming may have changed
/// (round 6: the stub names e.g. `dev.nexora.shield.multidex.psh`,
/// not the original `App`); the caller verifies it resolves to the
/// Application subclass in the unpacked DEXes.
fn assert_stub_dex(stub_dex: &[u8]) -> String {
    assert!(
        contains(stub_dex, STUB_CLASS),
        "stub PackedApplication missing from output classes.dex"
    );
    let set = MultiDexSet::parse(vec![DexInput {
        name: "classes.dex".to_owned(),
        bytes: stub_dex.to_owned(),
    }])
    .expect("stub DEX parses");
    let dex = &set.units[0].dex;
    let mut delegates: Vec<String> = dex
        .strings
        .iter()
        .map(|string| string.value.clone())
        .filter(|value| value.starts_with("dev.nexora.shield.multidex."))
        .collect();
    delegates.sort_unstable();
    delegates.dedup();
    assert_eq!(
        delegates.len(),
        1,
        "stub DEX must name exactly one fixture-package delegate: {delegates:?}"
    );
    let delegate = delegates.pop().expect("one delegate");
    for class in FIXTURE_CLASSES {
        assert!(
            !contains(stub_dex, class),
            "original fixture class {class} leaked into the stub DEX"
        );
    }
    for literal in FIXTURE_LITERALS.iter().chain(APPEND_LITERALS.iter()) {
        assert!(
            !contains(stub_dex, literal),
            "fixture literal {literal:?} leaked into the stub DEX"
        );
    }
    delegate
}

/// One packed `.dat` unpacks to a DEX with the same inventory as its
/// input unit. Returns the gained `method_ids` names (for the
/// allowlist check, run by the caller over all three units).
fn assert_packed_dat(
    packed: &[u8],
    dat_name: &str,
    input_dex: &nexora_shield_dex::DexFile,
) -> Vec<String> {
    assert!(
        packed.starts_with(b"NXPK0001"),
        "packed {dat_name} has no NXPK0001 magic"
    );
    for literal in FIXTURE_LITERALS.iter().chain(APPEND_LITERALS.iter()) {
        assert!(
            !contains(packed, literal),
            "fixture literal {literal:?} visible in packed {dat_name} bytes"
        );
    }
    let unpacked = unpack_dex(packed).expect("packed .dat unpacks");
    let unpacked_set = MultiDexSet::parse(vec![DexInput {
        name: "classes.dex".to_owned(),
        bytes: unpacked.clone(),
    }])
    .expect("unpacked DEX parses");
    assert_eq!(unpacked_set.units.len(), 1);
    let unpacked_dex = &unpacked_set.units[0].dex;
    assert_eq!(
        unpacked_dex.classes.len(),
        input_dex.classes.len(),
        "unpacked {dat_name} class count differs from the input unit"
    );
    assert_eq!(
        defined_methods(unpacked_dex),
        defined_methods(input_dex),
        "unpacked {dat_name} defined-method count differs from the input unit"
    );
    let input_names = method_names(input_dex);
    let unpacked_names = method_names(unpacked_dex);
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
        .filter(|name| RUNTIME_METHOD_ALLOWLIST.contains(&name.as_str()))
        .collect();
    assert_eq!(
        extra.len(),
        missing.len() + runtime_gained.len(),
        "unpacked {dat_name} method_ids differ from the input by more than renames + runtime references: missing={missing:?} extra={extra:?}"
    );
    // The string encoder stubs every `String()` getter whose literal
    // is in its 4..=32 range: none of the three getter literals may
    // occur in the unpacked DEX.
    for literal in FIXTURE_LITERALS {
        assert!(
            !contains(&unpacked, literal),
            "fixture literal {literal:?} survived in the unpacked {dat_name}"
        );
    }
    extra
}

#[test]
#[allow(clippy::too_many_lines)] // one coherent full-cycle flow (3 .dat + stub + manifest + .so + secret sweep)
fn multidex_e2e_fixture_full_cycle() {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping multidex_e2e_fixture_full_cycle: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    let input = fixture_apk();
    assert!(input.is_file(), "fixture APK missing: {}", input.display());
    let directory = test_directory("multidex-full-cycle");
    let output = directory.join("protected.apk");
    let request = protection_request(input.clone(), output.clone());

    let input_set = {
        let mut inputs = Vec::new();
        for name in ["classes.dex", "classes2.dex", "classes3.dex"] {
            inputs.push(DexInput {
                name: name.to_owned(),
                bytes: read_entry(&input, name),
            });
        }
        MultiDexSet::parse(inputs).expect("fixture DEXes parse")
    };
    assert_eq!(input_set.units.len(), 3);
    assert_eq!(input_set.units[0].dex.classes.len(), 5);
    assert_eq!(input_set.units[1].dex.classes.len(), 4);
    assert_eq!(input_set.units[2].dex.classes.len(), 3);
    assert_eq!(defined_methods(&input_set.units[0].dex), 27);
    assert_eq!(defined_methods(&input_set.units[1].dex), 19);
    assert_eq!(defined_methods(&input_set.units[2].dex), 10);

    // Fixture invariants the protector must preserve: the foreign .so
    // and the own assets carry none of the protected literals (the
    // final sweep would refuse the APK otherwise).
    for name in [FOREIGN_SO].iter().chain(FIXTURE_ASSETS.iter()) {
        let bytes = read_entry(&input, name);
        for literal in FIXTURE_LITERALS {
            assert!(
                !contains(&bytes, literal),
                "fixture literal {literal:?} present in input entry {name}"
            );
        }
    }

    let input_sha_before =
        nexora_shield_package::sha256_file(&input).expect("hash fixture before run");
    protect_production_apk(&request).expect("executor must protect the eligible fixture");
    assert!(output.is_file(), "protected APK was not created");

    // The output is a structurally valid APK with exactly one DEX entry.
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

    // 1. No original DEX remains visible: the only classes*.dex entry
    // is the stub classes.dex.
    let dex_entries: Vec<&&str> = names
        .iter()
        .filter(|name| {
            name.strip_prefix("classes").is_some_and(|rest| {
                rest.strip_suffix(".dex")
                    .is_some_and(|mid| mid.is_empty() || mid.parse::<u32>().is_ok())
            })
        })
        .collect();
    assert_eq!(
        dex_entries,
        vec![&"classes.dex"],
        "original DEX entries remain visible in the output: {dex_entries:?}"
    );

    // 2. The output classes.dex is the delegating stub DEX.
    let stub_dex = read_decoded_entry(&output, entry("classes.dex"), MAX_DECODED_ENTRY_BYTES)
        .expect("decode stub DEX");
    let delegate = assert_stub_dex(&stub_dex);

    // 3. The manifest names the stub, records the real Application as
    // its delegate, and never names the delegate as the application.
    let manifest = read_decoded_entry(
        &output,
        entry("AndroidManifest.xml"),
        MAX_DECODED_ENTRY_BYTES,
    )
    .expect("decode output manifest");
    assert!(
        manifest_contains(&manifest, STUB_BINARY_NAME),
        "output manifest does not name the stub PackedApplication"
    );
    assert!(
        manifest_contains(&manifest, DELEGATE_META_KEY),
        "output manifest carries no delegate record ({DELEGATE_META_KEY} missing)"
    );
    assert!(
        !manifest_contains(&manifest, DELEGATE_DESCRIPTOR),
        "output manifest still names the real Application instead of the stub"
    );
    assert!(
        !manifest_contains(&manifest, DELEGATE_BINARY_NAME),
        "output manifest still names the real Application instead of the stub"
    );

    // 4. The three real DEXes are hidden in assets as packed .dat
    // files, each unpacking to its input unit's inventory.
    let mut gained: Vec<String> = Vec::new();
    for (dat_name, unit) in [
        ("assets/nexora-shield/packed/classes.dat", 0),
        ("assets/nexora-shield/packed/classes2.dat", 1),
        ("assets/nexora-shield/packed/classes3.dat", 2),
    ] {
        let packed = read_decoded_entry(&output, entry(dat_name), MAX_DECODED_ENTRY_BYTES)
            .unwrap_or_else(|_| panic!("decode packed {dat_name}"));
        gained.extend(assert_packed_dat(
            &packed,
            dat_name,
            &input_set.units[unit].dex,
        ));
    }
    gained.sort_unstable();
    gained.dedup();
    // Across the three units the string getter stub, the int-VM
    // reference and the constant stub (with both unboxings) must all
    // be present: DEX1 carries the Secrets string getters and the
    // Version constant getters, DEX2 the Maths int methods and the
    // Bootstrap constant getter, DEX3 the Config constant getters.
    // (`gained` also carries the renamed method names — round 6 —
    // so this checks presence, not exact equality.)
    for expected in ["string", "run", "constant", "intValue", "booleanValue"] {
        assert!(
            gained.contains(&expected.to_owned()),
            "unpacked DEXes lost the NativeShield {expected} reference: {gained:?}"
        );
    }

    // 4b. The stub's delegate resolves: the binary name the stub
    // carries (renamed by the transform — the original `App` name
    // must NOT appear) is the Application subclass in the unpacked
    // DEXes.
    let packed0 = read_decoded_entry(
        &output,
        entry("assets/nexora-shield/packed/classes.dat"),
        MAX_DECODED_ENTRY_BYTES,
    )
    .expect("decode packed classes.dat");
    let unpacked0 = unpack_dex(&packed0).expect("packed classes.dat unpacks");
    let unpacked_set0 = MultiDexSet::parse(vec![DexInput {
        name: "classes.dex".to_owned(),
        bytes: unpacked0,
    }])
    .expect("unpacked DEX parses");
    let unpacked_dex0 = &unpacked_set0.units[0].dex;
    let mut applications: Vec<String> = Vec::new();
    for class in &unpacked_dex0.classes {
        let Some(super_name) = unpacked_dex0.type_descriptor(class.superclass_idx) else {
            continue;
        };
        if super_name == "Landroid/app/Application;" {
            let Some(descriptor) = unpacked_dex0.type_descriptor(class.class_idx) else {
                continue;
            };
            applications.push(descriptor.to_owned());
        }
    }
    assert_eq!(
        applications.len(),
        1,
        "exactly one Application subclass expected in the unpacked DEXes: {applications:?}"
    );
    let delegate_binary = applications[0]
        .trim_start_matches('L')
        .trim_end_matches(';')
        .replace('/', ".");
    assert_eq!(
        delegate_binary, delegate,
        "stub delegate {delegate} does not resolve to the unpacked Application subclass {delegate_binary}"
    );

    // 5. The discreet native library is present for every ABI the
    // input ships. The assertion is per input ABI, not an exact ABI
    // set, so it keeps passing if the runtime ships more ABIs.
    for abi in INPUT_ABIS {
        let runtime_so = format!("lib/{abi}/libnexora_runtime.so");
        assert!(
            names.iter().any(|name| *name == runtime_so),
            "libnexora_runtime.so missing for input ABI {abi}: {names:?}"
        );
    }

    // 6. The foreign input .so passes through byte-identical.
    assert_eq!(
        read_entry(&output, FOREIGN_SO),
        read_entry(&input, FOREIGN_SO),
        "foreign input .so changed during protection"
    );

    // 7. The fixture's own assets pass through byte-identical.
    for asset in FIXTURE_ASSETS {
        assert_eq!(
            read_entry(&output, asset),
            read_entry(&input, asset),
            "fixture asset {asset} changed during protection"
        );
    }

    // 8. Option B: no key material anywhere in the output.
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
fn multidex_e2e_nexora_player_status() {
    let Some(path) = std::env::var_os("NEXORA_SHIELD_REAL_DEX") else {
        eprintln!(
            "skipping multidex_e2e_nexora_player_status: \\\n             set NEXORA_SHIELD_REAL_DEX=<path to the Nexora Player APK> to run"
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
    let directory = test_directory("player-status");
    let output = directory.join("must-not-exist.apk");
    let request = protection_request(input, output.clone());

    let error = protect_production_apk(&request)
        .expect_err("the executor must reject Nexora Player fail-closed");
    let message = error.to_string();
    eprintln!("Nexora Player gate status: {message}");
    assert!(
        !message.contains("required stages not integrated"),
        "rejection must name the ineligibility, not the generic missing-executor reason: {message}"
    );
    // Current state (2026-12-03 ~23:28 UTC, after R2 landed — verified
    // by `protect --plan-only` on the snapshot CLI and by the
    // round-5 `executor_e2e_nexora_player_rejected` failure, which
    // surfaced the same reason): the first blocker is minSdk 24,
    // because the Hardened profile enables data-protection and the
    // packed DEX loader needs minSdk 26. The Application is no longer
    // a blocker — the preflight proves `NexoraApplication`
    // delegatable. If R2's successor rounds change this again, the
    // printed message above is the new exact reason — update this
    // test to it (do NOT assume "reflection": see the module docs
    // for why the gate cannot reject this single-DEX APK for
    // reflection, and note the minSdk blocker is profile-dependent).
    assert!(
        message.contains("data-protection requires minSdk 26")
            && message.contains("manifest declares minSdk 24"),
        "Nexora Player rejection reason changed — read the gate status line above and update this pin: {message}"
    );
    assert!(
        !output.exists(),
        "rejected input must not produce an output APK"
    );
    cleanup(&directory);
}
