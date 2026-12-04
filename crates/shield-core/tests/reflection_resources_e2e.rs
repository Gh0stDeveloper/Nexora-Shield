//! End-to-end `protect` test for the reflection/resources fixture (round 7, R3/R4).
//!
//! Gated on purpose, like `executor_e2e.rs` and `multidex_delegating_e2e.rs`:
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
//! cargo test -p nexora-shield-core --test reflection_resources_e2e
//! ```
//!
//! Run it with a roomy `TMPDIR` (for example `TMPDIR=$PWD/work/r7-tmp`):
//! the executor's per-run workspace and native-build cache live under
//! `temp_dir()`, and this VM's `/tmp` is a 512 MB tmpfs — with the
//! default `/tmp` the native build fails with "native compilation
//! failed" once the tmpfs fills (seen in round 5; with `TMPDIR` in the
//! workspace the same run gets past compilation).
//!
//! What the cycle asserts (option B, no keys anywhere), over the
//! round-6 multidex pattern and beyond it:
//! the output APK parses; exactly one DEX entry remains and it is the
//! stub DEX (it carries `Ldev/nexora/shield/PackedApplication;` and a
//! reference to the real Application, and none of the fixture's 10
//! classes or getter literals); the manifest names the stub, records
//! the real Application as its delegate in the
//! `dev.nexora.shield.delegateApplication` meta-data, and names the
//! Activity and Service by their CURRENT (possibly renamed) names as
//! found in the unpacked DEXes — the original names are gone; the
//! two real DEXes are hidden in assets as packed `.dat` files
//! (`classes.dat`, `classes2.dat`), each unpacking (via the repo's
//! own `unpack_dex`) to a DEX with the same class count and
//! defined-method count as its input unit, whose `method_ids` table
//! gains only the `NativeShield` runtime references the rewritten
//! stubs call; the reflected symbols are NOT renamed
//! (`Ldev/nexora/shield/reflect/ReflectTarget;` with methods `greet`
//! and `compute`, and the reflection strings — the 39-char dotted
//! class literal, both concatenation fragments, and both
//! method-name literals — are intact in the unpacked DEXes, with
//! the `Class.forName` / `getMethod` call sites still present);
//! the resources are intact except for re-pointed class names (the
//! layout and strings.xml still name `ReflectTarget` unchanged and
//! name `Widget` by its renamed name); the fixture's own assets
//! (`assets/reflect/config.json`, `assets/reflect/data.bin`) are
//! present byte-identical; `lib/<abi>/libnexora_runtime.so` is
//! present for every ABI the input ships (here `arm64-v8a`); the
//! foreign input `.so` (`lib/arm64-v8a/libreflect.so`) is present
//! byte-identical to the input; no `key_share` / `share_a` /
//! `share_b` / `root_key` bytes occur in any decoded entry.
//!
//! Preconditions (the R3/R4 work itself): until the R3 allowlist
//! lands, the gate rejects this fixture fail-closed with the exact
//! cross-DEX reflection reason (`protect --plan-only` on the
//! round-6 snapshot CLI: `Production ready: false`, "input APK has
//! cross-DEX reflection risk (reflection detected in a multidex
//! APK); the O1 lane cannot protect reflective call sites") — that
//! rejection is the pre-R3 state, not a fixture defect, and the
//! fixture's verify script pins it. Until the R4 linked-resource
//! rewrite lands, `protect` fails closed at the O.1.3 text gate on
//! the renamed `Widget` reference in `res/layout/` (and
//! `res/values/`). This test is the R3/R4 acceptance test: it must
//! pass on the integrated tree, and its failure message names which
//! of the two preconditions is still missing.
//!
//! The second test, `reflection_resources_e2e_nexora_player_status`,
//! is the Nexora Player gate-status pin (gated on
//! `NEXORA_SHIELD_REAL_DEX`, read-only — the APK is never
//! modified). It pins the exact current rejection. History of the
//! pin: the first blocker is minSdk 24 (data-protection requires
//! minSdk 26 under the Hardened profile); the Application is no
//! longer a blocker — the preflight proves `NexoraApplication`
//! delegatable. If a later round changes this again, the printed
//! message above is the new exact reason — update this test to it
//! (do NOT assume "reflection": see the round-6 module docs for why
//! the gate cannot reject this single-DEX APK for reflection, and
//! note the minSdk blocker is profile-dependent).
//!
//! The tests use only the public executor API
//! (`protect_production_apk`, `ProtectionRequest`) and the public
//! package/DEX/packer helpers, plus a small independent AXML
//! string-pool/element reader written from the format itself (the
//! same shape as round 4's `parse_axml.py`) for the manifest
//! component names — the repo has no public manifest parser to
//! reuse here.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    packer::unpack_dex, protect_production_apk, ProtectionProfile, ProtectionRequest,
};
use nexora_shield_dex::{DexFile, DexInput, MultiDexSet, ReferenceKind};
use nexora_shield_package::{read_decoded_entry, read_zip_directory, verify_apk_structure};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// All 10 fixture classes, in canonical DEX order (DEX1, DEX2).
const FIXTURE_CLASSES: [&str; 10] = [
    "Ldev/nexora/shield/reflect/ReflectApp;",
    "Ldev/nexora/shield/reflect/ReflectActivity;",
    "Ldev/nexora/shield/reflect/ReflectService;",
    "Ldev/nexora/shield/reflect/Reflector;",
    "Ldev/nexora/shield/reflect/Calc;",
    "Ldev/nexora/shield/reflect/Secrets;",
    "Ldev/nexora/shield/reflect/ReflectTarget;",
    "Ldev/nexora/shield/reflect/Widget;",
    "Ldev/nexora/shield/reflect/Store;",
    "Ldev/nexora/shield/reflect/Config;",
];
/// Literals returned by `String()` getters (21 chars — inside the
/// string encoder's 4..=32 range, so each getter is stubbed and the
/// literal leaves the DEX).
const FIXTURE_LITERALS: [&str; 2] = ["api.reflect.nexora.dev", "reflect-fixture-token"];
/// `describe`, `greet` and `paintLabel` build these via
/// `StringBuilder.append`, not a `String()` getter return: they are
/// hidden inside the packed `.dat` and absent from the stub DEX
/// either way, but they are NOT asserted absent from the unpacked
/// DEX (the encoder only stubs getter returns — whether an append
/// argument is selected is a coverage question, not a cycle
/// failure). `greet` is a literal getter, but it is a REFLECTED
/// method: the R3 allowlist may reserve reflected methods from
/// runtime stubbing, so its literal is deliberately NOT asserted
/// absent from the unpacked DEX either.
const APPEND_LITERALS: [&str; 3] = [
    "reflect-fixture-main",
    "reflect-target-greet",
    "reflect-widget-label",
];
/// The reflected class: descriptor, dotted name, and the reflection
/// strings that must survive intact (PLAN §1.7.2: the allowlist is
/// "no-renombre (y de no-eliminación de strings)").
const REFLECTED_CLASS_DESCRIPTOR: &str = "Ldev/nexora/shield/reflect/ReflectTarget;";
const REFLECTED_CLASS_DOTTED: &str = "dev.nexora.shield.reflect.ReflectTarget";
const REFLECTION_STRINGS: [&str; 4] = [
    "dev.nexora.shield.reflect.ReflectTarget", // literal path, 39 chars
    "dev.nexora.shield.reflect.ReflectTarg",   // concatenation prefix, 37 chars
    "et",                                      // concatenation suffix, 2 chars
    "greet",                                   // reflected method name, literal
];
const REFLECTED_METHODS: [&str; 2] = ["greet", "compute"];
/// ABIs the input fixture ships a native library for.
const INPUT_ABIS: [&str; 1] = ["arm64-v8a"];
const FOREIGN_SO: &str = "lib/arm64-v8a/libreflect.so";
const FIXTURE_ASSETS: [&str; 2] = ["assets/reflect/config.json", "assets/reflect/data.bin"];
const LAYOUT_XML: &str = "res/layout/reflect_main.xml";
const STRINGS_XML: &str = "res/values/strings.xml";
const STUB_CLASS: &str = "Ldev/nexora/shield/PackedApplication;";
const STUB_BINARY_NAME: &str = "dev.nexora.shield.PackedApplication";
/// Meta-data key under which the rewritten manifest records the
/// original Application (`DELEGATE_APPLICATION_META_KEY`,
/// `android_manifest_guard.rs`): the manifest-side delegation record.
const DELEGATE_META_KEY: &str = "dev.nexora.shield.delegateApplication";
/// The real Application's ORIGINAL names (pre-rename). Used only to
/// assert the original name is GONE from the output manifest:
/// renaming may have changed the name the stub actually carries
/// (see `assert_stub_dex`), but the manifest must never name the
/// original Application as the application.
const DELEGATE_DESCRIPTOR: &str = "Ldev/nexora/shield/reflect/ReflectApp;";
const DELEGATE_BINARY_NAME: &str = "dev.nexora.shield.reflect.ReflectApp";
/// The Activity's and Service's ORIGINAL names (pre-rename): the
/// manifest must name them by their CURRENT names (see step 3), and
/// the originals must be gone once renaming has run.
const ACTIVITY_DESCRIPTOR: &str = "Ldev/nexora/shield/reflect/ReflectActivity;";
const ACTIVITY_BINARY_NAME: &str = "dev.nexora.shield.reflect.ReflectActivity";
const SERVICE_DESCRIPTOR: &str = "Ldev/nexora/shield/reflect/ReflectService;";
const SERVICE_BINARY_NAME: &str = "dev.nexora.shield.reflect.ReflectService";
/// The renamed-only layout/strings class: `Widget` is never
/// reflected, so the rename renames it and the resources MUST be
/// re-pointed (R4). Its ORIGINAL names, for the absence checks.
const WIDGET_DESCRIPTOR: &str = "Ldev/nexora/shield/reflect/Widget;";
const WIDGET_DOTTED: &str = "dev.nexora.shield.reflect.Widget";
const KEY_MARKERS: [&[u8]; 4] = [b"key_share", b"share_a", b"share_b", b"root_key"];
/// Generous per-entry decode budget for the key-material sweep.
const MAX_DECODED_ENTRY_BYTES: usize = 64 * 1024 * 1024;
/// `NativeShield` runtime method references the rewritten stubs may gain.
const RUNTIME_METHOD_ALLOWLIST: [&str; 5] =
    ["run", "string", "constant", "intValue", "booleanValue"];

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/reflection_resources/reflection_resources.apk")
}

fn test_directory(label: &str) -> PathBuf {
    let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "nexora-shield-core-reflection-e2e-{}-{label}-{counter}",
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

fn defined_methods(dex: &DexFile) -> usize {
    dex.class_data
        .values()
        .map(|data| data.methods().count())
        .sum::<usize>()
}

fn method_names(dex: &DexFile) -> Vec<String> {
    dex.methods
        .iter()
        .map(|method| dex.strings[method.name_idx as usize].value.clone())
        .collect::<Vec<String>>()
}

fn descriptor_to_binary(descriptor: &str) -> String {
    descriptor
        .trim_start_matches('L')
        .trim_end_matches(';')
        .replace('/', ".")
}

/// Classes in `dex` whose superclass is `super_descriptor`,
/// as descriptors.
fn subclasses(dex: &DexFile, super_descriptor: &str) -> Vec<String> {
    let mut found = Vec::new();
    for class in &dex.classes {
        let Some(super_name) = dex.type_descriptor(class.superclass_idx) else {
            continue;
        };
        if super_name == super_descriptor {
            let Some(descriptor) = dex.type_descriptor(class.class_idx) else {
                continue;
            };
            found.push(descriptor.to_owned());
        }
    }
    found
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
        .filter(|value| value.starts_with("dev.nexora.shield.reflect."))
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
/// allowlist check, run by the caller over both units).
fn assert_packed_dat(packed: &[u8], dat_name: &str, input_dex: &DexFile) -> Vec<String> {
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
    // replacement, so two methods sharing a name contribute one
    // extra, not two.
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
    // is in its 4..=32 range: none of the two Secrets getter literals
    // may occur in the unpacked DEX.
    for literal in FIXTURE_LITERALS {
        assert!(
            !contains(&unpacked, literal),
            "fixture literal {literal:?} survived in the unpacked {dat_name}"
        );
    }
    extra
}

/// Minimal AXML reader (string pool + element walk), written from the
/// format itself — the same shape as round 4's `parse_axml.py`.
/// Returns the android:name values of the <application>, <activity>
/// and <service> elements and the <meta-data> children of
/// <application> as (name, value) pairs. Names are returned exactly
/// as stored (relative names such as `.ReflectActivity` stay
/// relative; the caller resolves them against the package).
struct ManifestComponents {
    application: Vec<String>,
    activities: Vec<String>,
    services: Vec<String>,
    app_meta: Vec<(String, String)>,
}

fn axml_u16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn axml_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn axml_pool_strings(manifest: &[u8]) -> Vec<String> {
    assert!(
        manifest.len() >= 8 && axml_u16(manifest, 0) == 0x0003,
        "manifest is not an AXML document"
    );
    let pool_at = 8;
    assert_eq!(
        axml_u16(manifest, pool_at),
        0x0001,
        "first manifest chunk is not a string pool"
    );
    let header = axml_u16(manifest, pool_at + 2) as usize;
    assert_eq!(header, 28, "string pool header is not 28");
    let count = axml_u32(manifest, pool_at + 8) as usize;
    let flags = axml_u32(manifest, pool_at + 16);
    assert_eq!(
        flags & 0x100,
        0,
        "UTF-8 manifest pools are not supported here"
    );
    let strings_start = axml_u32(manifest, pool_at + 20) as usize;
    let mut strings = Vec::with_capacity(count);
    for index in 0..count {
        let rel = axml_u32(manifest, pool_at + header + 4 * index) as usize;
        let mut at = pool_at + strings_start + rel;
        let len = axml_u16(manifest, at) as usize;
        at += 2;
        let units: Vec<u16> = (0..len).map(|i| axml_u16(manifest, at + 2 * i)).collect();
        strings.push(String::from_utf16_lossy(&units));
    }
    strings
}

fn parse_manifest_components(manifest: &[u8]) -> ManifestComponents {
    let strings = axml_pool_strings(manifest);
    let android_ns = "http://schemas.android.com/apk/res/android";
    let mut out = ManifestComponents {
        application: Vec::new(),
        activities: Vec::new(),
        services: Vec::new(),
        app_meta: Vec::new(),
    };
    let mut stack: Vec<String> = Vec::new();
    let mut offset = 8;
    while offset + 8 <= manifest.len() {
        let kind = axml_u16(manifest, offset);
        let size = axml_u32(manifest, offset + 4) as usize;
        assert!(
            size >= 8 && offset + size <= manifest.len(),
            "bad AXML chunk"
        );
        if kind == 0x0102 {
            // Element start: tag index at +20, attrs at 16 + u16(+24).
            let tag = strings[axml_u32(manifest, offset + 20) as usize].clone();
            let first = 16 + axml_u16(manifest, offset + 24) as usize;
            let count = axml_u16(manifest, offset + 28) as usize;
            let mut attrs: BTreeMap<String, String> = BTreeMap::new();
            for n in 0..count {
                let base = offset + first + n * 20;
                let ns_idx = axml_u32(manifest, base);
                let name_idx = axml_u32(manifest, base + 4);
                let data_type = manifest[base + 15];
                let data = axml_u32(manifest, base + 16);
                if ns_idx != u32::MAX
                    && strings
                        .get(ns_idx as usize)
                        .is_some_and(|ns| ns == android_ns)
                    && data_type == 0x03
                {
                    attrs.insert(
                        strings[name_idx as usize].clone(),
                        strings[data as usize].clone(),
                    );
                }
            }
            match tag.as_str() {
                "application" => {
                    if let Some(name) = attrs.get("name") {
                        out.application.push(name.clone());
                    }
                }
                "activity" if stack.iter().any(|t| t == "application") => {
                    if let Some(name) = attrs.get("name") {
                        out.activities.push(name.clone());
                    }
                }
                "service" if stack.iter().any(|t| t == "application") => {
                    if let Some(name) = attrs.get("name") {
                        out.services.push(name.clone());
                    }
                }
                "meta-data" if stack.iter().any(|t| t == "application") => {
                    if let (Some(name), Some(value)) = (attrs.get("name"), attrs.get("value")) {
                        out.app_meta.push((name.clone(), value.clone()));
                    }
                }
                _ => {}
            }
            stack.push(tag);
        } else if kind == 0x0103 {
            stack.pop();
        }
        offset += size;
    }
    out
}

/// Resolve a manifest component name against the fixture package:
/// `.Relative` -> `dev.nexora.shield.reflect.Relative`, anything
/// else unchanged.
fn resolve_component_name(name: &str) -> String {
    if let Some(relative) = name.strip_prefix('.') {
        format!("dev.nexora.shield.reflect.{relative}")
    } else {
        name.to_owned()
    }
}

#[test]
#[allow(clippy::too_many_lines)] // one coherent full-cycle flow (2 .dat + stub + manifest + res + .so + secret sweep)
fn reflection_resources_e2e_fixture_full_cycle() {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping reflection_resources_e2e_fixture_full_cycle: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    let input = fixture_apk();
    assert!(input.is_file(), "fixture APK missing: {}", input.display());
    let directory = test_directory("reflection-full-cycle");
    let output = directory.join("protected.apk");
    let request = protection_request(input.clone(), output.clone());

    let input_set = {
        let mut inputs = Vec::new();
        for name in ["classes.dex", "classes2.dex"] {
            inputs.push(DexInput {
                name: name.to_owned(),
                bytes: read_entry(&input, name),
            });
        }
        MultiDexSet::parse(inputs).expect("fixture DEXes parse")
    };
    assert_eq!(input_set.units.len(), 2);
    assert_eq!(input_set.units[0].dex.classes.len(), 6);
    assert_eq!(input_set.units[1].dex.classes.len(), 4);
    assert_eq!(defined_methods(&input_set.units[0].dex), 23);
    assert_eq!(defined_methods(&input_set.units[1].dex), 15);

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
    protect_production_apk(&request).expect(
        "executor must protect the eligible fixture (if this fails with the \
         cross-DEX reflection reason, R3 has not landed; if it fails with \
         the O.1.3 external-binding reason on res/layout, R4 has not landed)",
    );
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
    // its delegate, and names the Activity and Service by their
    // CURRENT names in the unpacked DEXes — never the originals.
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
    let components = parse_manifest_components(&manifest);
    assert_eq!(
        components.application,
        vec![STUB_BINARY_NAME.to_owned()],
        "output manifest <application> must name exactly the stub: {:?}",
        components.application
    );
    let delegate_meta: Vec<&(String, String)> = components
        .app_meta
        .iter()
        .filter(|(name, _)| name == DELEGATE_META_KEY)
        .collect();
    assert_eq!(
        delegate_meta.len(),
        1,
        "output manifest must carry exactly one delegate meta-data: {:?}",
        components.app_meta
    );
    assert_eq!(
        delegate_meta[0].1, delegate,
        "delegate meta-data value {} does not match the stub's delegate {delegate}",
        delegate_meta[0].1
    );

    // 4. The two real DEXes are hidden in assets as packed .dat
    // files, each unpacking to its input unit's inventory.
    let mut gained: Vec<String> = Vec::new();
    let mut unpacked_dexes: Vec<DexFile> = Vec::new();
    for (dat_name, unit) in [
        ("assets/nexora-shield/packed/classes.dat", 0),
        ("assets/nexora-shield/packed/classes2.dat", 1),
    ] {
        let packed = read_decoded_entry(&output, entry(dat_name), MAX_DECODED_ENTRY_BYTES)
            .unwrap_or_else(|_| panic!("decode packed {dat_name}"));
        gained.extend(assert_packed_dat(
            &packed,
            dat_name,
            &input_set.units[unit].dex,
        ));
        let unpacked = unpack_dex(&packed).expect("packed .dat unpacks");
        let unpacked_set = MultiDexSet::parse(vec![DexInput {
            name: "classes.dex".to_owned(),
            bytes: unpacked,
        }])
        .expect("unpacked DEX parses");
        unpacked_dexes.push(unpacked_set.units.into_iter().next().unwrap().dex);
    }
    gained.sort_unstable();
    gained.dedup();
    // Across the two units the string getter stub, the int-VM
    // reference and the constant stub (with both unboxings) must all
    // be present: DEX1 carries the Secrets string getters and the
    // Calc int methods, DEX2 the Store int methods and the Config
    // constant getters. (`gained` also carries the renamed method
    // names — round 6 — so this checks presence, not exact
    // equality.)
    for expected in ["string", "run", "constant", "intValue", "booleanValue"] {
        assert!(
            gained.contains(&expected.to_owned()),
            "unpacked DEXes lost the NativeShield {expected} reference: {gained:?}"
        );
    }
    // Renaming must actually have run: at least one method name must
    // be missing from the unpacked DEXes (renamed away). Without
    // this, the "original names are gone" checks below would be
    // vacuous and the R4 re-point test meaningless.
    let any_renamed = input_set
        .units
        .iter()
        .zip(unpacked_dexes.iter())
        .any(|(input, unpacked)| {
            method_names(&input.dex)
                .iter()
                .any(|name| !method_names(unpacked).contains(name))
        });
    assert!(
        any_renamed,
        "no method was renamed — the R3 allowlist must keep the rename running for non-reflected symbols"
    );

    // 4b. The stub's delegate resolves: the binary name the stub
    // carries (renamed by the transform — the original `ReflectApp`
    // name must NOT appear) is the Application subclass in the
    // unpacked DEXes.
    let applications: Vec<String> = unpacked_dexes
        .iter()
        .flat_map(|dex| subclasses(dex, "Landroid/app/Application;"))
        .collect();
    assert_eq!(
        applications.len(),
        1,
        "exactly one Application subclass expected in the unpacked DEXes: {applications:?}"
    );
    assert_eq!(
        descriptor_to_binary(&applications[0]),
        delegate,
        "stub delegate {delegate} does not resolve to the unpacked Application subclass {}",
        applications[0]
    );

    // 4c. The manifest's Activity and Service resolve to the
    // subclasses in the unpacked DEXes, by their CURRENT names.
    let activities: Vec<String> = unpacked_dexes
        .iter()
        .flat_map(|dex| subclasses(dex, "Landroid/app/Activity;"))
        .collect();
    assert_eq!(
        activities.len(),
        1,
        "exactly one Activity subclass expected in the unpacked DEXes: {activities:?}"
    );
    let activity_binary = descriptor_to_binary(&activities[0]);
    assert_eq!(
        components
            .activities
            .iter()
            .map(|name| resolve_component_name(name))
            .collect::<Vec<String>>(),
        vec![activity_binary.clone()],
        "output manifest <activity> must name the unpacked Activity subclass: {:?}",
        components.activities
    );
    assert!(
        activity_binary != ACTIVITY_BINARY_NAME,
        "the Activity was not renamed — the R4 manifest re-point has nothing to prove"
    );
    assert!(
        !manifest_contains(&manifest, ACTIVITY_DESCRIPTOR)
            && !manifest_contains(&manifest, ACTIVITY_BINARY_NAME),
        "output manifest still names the original Activity"
    );
    let services: Vec<String> = unpacked_dexes
        .iter()
        .flat_map(|dex| subclasses(dex, "Landroid/app/Service;"))
        .collect();
    assert_eq!(
        services.len(),
        1,
        "exactly one Service subclass expected in the unpacked DEXes: {services:?}"
    );
    let service_binary = descriptor_to_binary(&services[0]);
    assert_eq!(
        components
            .services
            .iter()
            .map(|name| resolve_component_name(name))
            .collect::<Vec<String>>(),
        vec![service_binary.clone()],
        "output manifest <service> must name the unpacked Service subclass: {:?}",
        components.services
    );
    assert!(
        service_binary != SERVICE_BINARY_NAME,
        "the Service was not renamed — the R4 manifest re-point has nothing to prove"
    );
    assert!(
        !manifest_contains(&manifest, SERVICE_DESCRIPTOR)
            && !manifest_contains(&manifest, SERVICE_BINARY_NAME),
        "output manifest still names the original Service"
    );

    // 5. REFLECTION (R3): the reflected symbols were NOT renamed
    // and their strings are intact — verified statically on the
    // unpacked DEXes (no emulator: the reflective call can only be
    // proven to resolve by execution, which is the R1 job).
    let all_strings: Vec<&str> = unpacked_dexes
        .iter()
        .flat_map(|dex| dex.strings.iter().map(|string| string.value.as_str()))
        .collect();
    let all_method_names: Vec<String> = unpacked_dexes.iter().flat_map(method_names).collect();
    // 5a. The reflected class descriptor is present, unrenamed.
    assert!(
        all_strings.contains(&REFLECTED_CLASS_DESCRIPTOR),
        "reflected class descriptor {REFLECTED_CLASS_DESCRIPTOR} is gone from the unpacked DEXes (it was renamed)"
    );
    // 5b. The reflection strings are intact in the unpacked DEXes.
    for needle in REFLECTION_STRINGS {
        assert!(
            all_strings.contains(&needle),
            "reflection string {needle:?} is gone from the unpacked DEXes (renamed or encoded away)"
        );
    }
    // 5c. The reflected methods exist under their original names on
    // the reflected class.
    let target_dex = unpacked_dexes
        .iter()
        .find(|dex| {
            dex.classes.iter().any(|class| {
                dex.type_descriptor(class.class_idx) == Some(REFLECTED_CLASS_DESCRIPTOR)
            })
        })
        .expect("reflected class present in some unpacked DEX");
    let target_class = target_dex
        .classes
        .iter()
        .find(|class| {
            target_dex.type_descriptor(class.class_idx) == Some(REFLECTED_CLASS_DESCRIPTOR)
        })
        .expect("reflected class def");
    let target_data = target_dex
        .class_data
        .get(&target_class.class_idx)
        .expect("reflected class data");
    let target_methods: Vec<&str> = target_data
        .methods()
        .filter_map(|method| target_dex.method_name(method.method_idx))
        .collect();
    for method in REFLECTED_METHODS {
        assert!(
            target_methods.contains(&method),
            "reflected method {method} was renamed on {REFLECTED_CLASS_DESCRIPTOR}: {target_methods:?}"
        );
    }
    assert!(
        all_method_names.contains(&"greet".to_owned())
            && all_method_names.contains(&"compute".to_owned()),
        "reflected method names greet/compute missing from the unpacked DEXes"
    );
    // 5d. The reflective call sites survive: some defined method in
    // the unpacked DEXes still invokes Class.forName and some still
    // invokes Class.getMethod.
    let mut invokes_for_name = false;
    let mut invokes_get_method = false;
    for dex in &unpacked_dexes {
        for code in dex.code_items.values() {
            for instruction in &code.instructions {
                if let Some((ReferenceKind::Method, method_idx)) = instruction.reference {
                    let Some(method) = dex.methods.get(method_idx as usize) else {
                        continue;
                    };
                    let owner = dex.type_descriptor(method.class_idx.into()).unwrap_or("");
                    let name = dex.string(method.name_idx).unwrap_or("");
                    if owner == "Ljava/lang/Class;" && name == "forName" {
                        invokes_for_name = true;
                    }
                    if owner == "Ljava/lang/Class;" && name == "getMethod" {
                        invokes_get_method = true;
                    }
                }
            }
        }
    }
    assert!(
        invokes_for_name,
        "no unpacked method still invokes Class.forName — the literal reflection path is gone"
    );
    assert!(
        invokes_get_method,
        "no unpacked method still invokes Class.getMethod — the reflection paths are gone"
    );

    // 6. RESOURCES (R4): intact except for re-pointed class names.
    let layout =
        String::from_utf8(read_entry(&output, LAYOUT_XML)).expect("output layout is UTF-8 text");
    let strings_xml = String::from_utf8(read_entry(&output, STRINGS_XML))
        .expect("output strings.xml is UTF-8 text");
    // 6a. The reflected class name is unchanged in both files.
    assert!(
        layout.contains(REFLECTED_CLASS_DOTTED),
        "layout lost the reflected class name {REFLECTED_CLASS_DOTTED}: {layout}"
    );
    assert!(
        strings_xml.contains(REFLECTED_CLASS_DOTTED),
        "strings.xml lost the reflected class name {REFLECTED_CLASS_DOTTED}: {strings_xml}"
    );
    // 6b. The renamed-only class is re-pointed: find Widget's
    // CURRENT name in the unpacked DEXes (the View subclass that is
    // not ReflectTarget) and require both files to name it — and to
    // no longer name the original.
    let views: Vec<String> = unpacked_dexes
        .iter()
        .flat_map(|dex| subclasses(dex, "Landroid/view/View;"))
        .collect();
    assert_eq!(
        views.len(),
        2,
        "exactly two View subclasses expected in the unpacked DEXes (ReflectTarget + Widget): {views:?}"
    );
    let widget_current = views
        .iter()
        .find(|descriptor| *descriptor != REFLECTED_CLASS_DESCRIPTOR)
        .expect("a second View subclass (Widget)");
    assert!(
        widget_current != WIDGET_DESCRIPTOR,
        "Widget was not renamed — the R4 resource re-point has nothing to prove"
    );
    let widget_dotted = descriptor_to_binary(widget_current);
    for (label, text) in [("layout", &layout), ("strings.xml", &strings_xml)] {
        assert!(
            text.contains(&widget_dotted),
            "{label} does not name Widget by its renamed name {widget_dotted}: {text}"
        );
        assert!(
            !text.contains(WIDGET_DOTTED),
            "{label} still names the original Widget {WIDGET_DOTTED}: {text}"
        );
    }

    // 7. The discreet native library is present for every ABI the
    // input ships. The assertion is per input ABI, not an exact ABI
    // set, so it keeps passing if the runtime ships more ABIs.
    for abi in INPUT_ABIS {
        let runtime_so = format!("lib/{abi}/libnexora_runtime.so");
        assert!(
            names.iter().any(|name| *name == runtime_so),
            "libnexora_runtime.so missing for input ABI {abi}: {names:?}"
        );
    }

    // 8. The foreign input .so passes through byte-identical.
    assert_eq!(
        read_entry(&output, FOREIGN_SO),
        read_entry(&input, FOREIGN_SO),
        "foreign input .so changed during protection"
    );

    // 9. The fixture's own assets pass through byte-identical.
    for asset in FIXTURE_ASSETS {
        assert_eq!(
            read_entry(&output, asset),
            read_entry(&input, asset),
            "fixture asset {asset} changed during protection"
        );
    }

    // 10. Option B: no key material anywhere in the output.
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
fn reflection_resources_e2e_nexora_player_status() {
    let Some(path) = std::env::var_os("NEXORA_SHIELD_REAL_DEX") else {
        eprintln!(
            "skipping reflection_resources_e2e_nexora_player_status: \\\n             set NEXORA_SHIELD_REAL_DEX=<path to the Nexora Player APK> to run"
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
    // Current state (round 6, verified 2026-12-04 ~00:00 UTC by
    // `protect --plan-only` on the snapshot CLI and by the round-6
    // `multidex_e2e_nexora_player_status` test): the first blocker
    // is minSdk 24, because the Hardened profile enables
    // data-protection and the packed DEX loader needs minSdk 26.
    // The Application is no longer a blocker — the preflight proves
    // `NexoraApplication` delegatable. If a later round changes
    // this again, the printed message above is the new exact reason
    // — update this test to it (do NOT assume "reflection": see the
    // round-6 module docs for why the gate cannot reject this
    // single-DEX APK for reflection, and note the minSdk blocker is
    // profile-dependent).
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
