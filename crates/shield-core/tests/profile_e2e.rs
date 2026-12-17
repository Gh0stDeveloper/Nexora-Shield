//! End-to-end profile tests (round 8, fase 4: user-selectable profiles, G1/O.5).
//!
//! Gated on purpose, like `reflection_resources_e2e.rs`: the tests SKIP
//! unless their gate variable is set, so the default suite stays fast
//! and green. The full cycle needs the same executor environment as
//! the round-5/7 e2e (NDK, native source, smali jars, JDK 21 on `PATH` /
//! `JAVA_HOME`):
//!
//! ```sh
//! ANDROID_NDK_HOME=work/integ/tools/android-ndk-r27d \
//! NEXORA_SHIELD_NATIVE_SOURCE=tree/ \
//! NEXORA_SHIELD_SMALI_DIR=work/nexora-player/round4/tools/smali-3.0.9 \
//! NEXORA_SHIELD_EXECUTOR_E2E=1 \
//! JAVA_HOME=work/integ/tools/temurin-21-jdk \
//! NEXORA_SHIELD_JAVA=$JAVA_HOME/bin/java \
//! cargo test -p nexora-shield-core --test profile_e2e
//! ```
//!
//! Run it with a roomy `TMPDIR` (for example `TMPDIR=$PWD/work/r8-tmp`):
//! the executor's per-run workspace and native-build cache live under
//! `temp_dir()`, and this VM's `/tmp` is a 512 MB tmpfs.
//!
//! Fixtures: TWO, each for the lane it can take.
//!
//! * `profile_fixture` (round 8, NEW, `tests/fixtures/
//!   profile_fixture/`): 1 DEX, 5 classes, resources naming its own
//!   `Widget`, a manifest with a launcher Activity — and NO custom
//!   Application (the default `android.app.Application`). It is the
//!   unpacked-lane input: the guard's manifest audit only vouches
//!   for the stub Application, so a custom-Application app can
//!   never take the unpacked lane. See its README.md.
//! * `reflection_resources` (round 7, REUSED): 2 DEXes, 10 classes,
//!   real cross-DEX reflection, resources, manifest with a custom
//!   Application + Activity + Service, a foreign `.so`. It is the
//!   packed-lane input (Hardened) and the custom-Application
//!   fail-closed pin (Standard must refuse it).
//!
//! What the cycle asserts, over the SAME input APK protected under
//! two different USER-PROFILE YAML documents (the round-8 loader,
//! `nexora_shield_core::parse_user_profile`), resolved through
//! `ResolvedUserProfile::production_inputs` into the production lane:
//!
//! * `Standard` DEX-only YAML (`profile: standard`, `strings` /
//!   `packer` / `vm` / `rasp` all `false`, `rename` / `control-flow`
//!   `true`) on the `profile_fixture` — the unpacked lane: the
//!   original DEX stays visible (`classes.dex`, plus the helper DEX
//!   the executor always appends as `classes2.dex`), NO packed
//!   `.dat` assets, the DEX is renamed (every fixture class
//!   descriptor is gone from the visible DEXes), the manifest does
//!   NOT name the stub `PackedApplication` and names the launcher
//!   Activity by its CURRENT (renamed) name, the layout and
//!   strings.xml name `Widget` by its CURRENT (renamed) name, and
//!   the evidence says exactly `profile == "standard"` with
//!   `data-protection`, `vm-shield`, `native-shield` and
//!   `rasp-runtime` NOT production-integrated (their
//!   `executed_controls` are all `false`) while `dex-transform` and
//!   `integrity-graph` ARE.
//! * `Standard` DEX-only YAML on the `reflection_resources`
//!   fixture FAILS CLOSED: the fixture's custom Application is not
//!   the stub, so the guard audit refuses with the exact reason and
//!   no output APK is produced. This pins the current limit of the
//!   DEX-only profile — it cannot protect custom-Application apps
//!   until the guard learns an unpacked-lane entry point.
//! * `Hardened` full YAML (`profile: hardened`, `strings` / `packer` /
//!   `vm` / `rasp` / `diversity` all `true`) — the packed lane:
//!   exactly one visible DEX (the stub), both real DEXes hidden as
//!   packed `.dat` assets, the runtime `.so` present for the input
//!   ABI, and the evidence says exactly `profile == "hardened"`
//!   with `data-protection`, `vm-shield`, `diversity` and
//!   `rasp-runtime` all production-integrated (`executed_controls`
//!   all `true`). (`native-shield` is NOT production-integrated
//!   under Hardened — it is mandatory only for `Maximum` — even
//!   though the executor still ships the runtime `.so`; see the
//!   KNOWN GAP note below.)
//! * The two outputs are different artifacts (different SHA-256 and
//!   different entry inventories) — the profile is not a label, it
//!   changes the output.
//! * The rich evidence (private report) records
//!   `requested_profile == applied_profile` for each run, lists
//!   exactly the stages that ran in `applied_stages`, and carries
//!   exactly the degradations the run's own records explain — none
//!   for the profile fixture (its DEX can run every layer), one for
//!   the reflection fixture (its DEXes reference no
//!   `String.<init>([C)V`, so the string layer stays off with its
//!   exact reason). That is the profile contract of UNIVERSAL-PLAN
//!   §R5 deliverable 3 (analyst C's `derive_profile_evidence`,
//!   hook H1 wired in round 8: `requested_profile` carries the YAML
//!   document's base name — `standard` / `hardened` / `custom` —
//!   while `applied_profile` carries the carrier the lane executed
//!   under; for the named bases they coincide, for `custom` they
//!   differ by design: requested `custom`, applied `standard`).
//! * A YAML that turns BOTH DEX layers off (`rename: false`,
//!   `control-flow: false`) still protects the profile fixture:
//!   the transform re-emits the DEX with its metadata stripped (a
//!   real transform — the fixture carries `.java` source names),
//!   every fixture class descriptor SURVIVES in the visible fixture
//!   DEX, the manifest and resources still name the ORIGINAL classes,
//!   and the evidence records exactly the two profile reasons as
//!   degradations. (The Secrets literals do NOT survive: the runtime
//!   stage protects the string literals of the methods it
//!   virtualizes — `runtime.protected_strings=2` in the rich
//!   evidence — independently of the DEX layers. That is
//!   pre-existing round-4/5 behaviour, not a DEX-layer leak: the DEX
//!   layers genuinely did not run, `strings_obfuscated=0`.) The
//!   run's output differs from the Standard run's (different
//!   SHA-256) — the profile is not a label even when it asks for
//!   less.
//! * Invalid profiles fail closed with NO output APK: an unknown
//!   protection/stage name in the YAML, an unknown base profile, an
//!   invalid value, a duplicate key, a YAML that disables a control
//!   its base requires, and a YAML that selects attestation (no
//!   executor exists) are all refused before any output is produced.
//!   Disabling renaming or control-flow is NOT invalid (round 8,
//!   R5: the DEX switch exists) — see the guard-only run above.
//! * Invalid profiles fail closed with NO output APK: an unknown
//!   profile name does not parse, an unknown control/stage name does
//!   not parse, a mandatory control cannot be disabled for its
//!   profile, and selecting attestation (no executor exists) refuses
//!   before any output is produced.
//!
//! KNOWN GAPS pinned here (round-8 fase 4, NOT test defects):
//!
//! 1. The task's "DEX-only" profile (obfuscation only, no
//!    packer/VM/RASP, no runtime `.so`) does NOT exist in this tree
//!    yet. The YAML `standard` + everything-off document below is
//!    the closest profile today and it still ships the native
//!    runtime `.so` and binds the integrity guard — the registered
//!    executor builds the native runtime and binds the guard
//!    unconditionally (`registered_executor.rs`: `build_native` and
//!    `bind_integrity_and_rasp` run for every profile), so the `.so`
//!    is present in the Standard output. The rich evidence NOW
//!    records it as an addition (round 8, R5: `additions` carries
//!    `native-runtime` with the reason, asserted in both the
//!    Standard and the guard-only runs), so the artifact no longer
//!    understates itself — the remaining gap is only that the `.so`
//!    is installed at all. When the profile work lands a real
//!    `dex-only` execution path, its e2e must assert the `.so`
//!    ABSENT and this test's `standard` pin stays as-is
//!    (Standard is not dex-only).
//! 2. CLOSED in round 8, R5: the rich evidence's `additions` list
//!    now records the runtime `.so` whenever the profile requested
//!    none of native-shield, vm-shield or rasp (the Standard and
//!    guard-only runs assert it; Hardened requests vm-shield and
//!    rasp-runtime, so it asserts `additions` empty). The
//!    `native-shield` stage itself stays NOT production-integrated
//!    under Standard and Hardened — the stage and the shipped
//!    library are different facts now, and the evidence says both.
//! 3. CLOSED in round 8, R5 (hook H1): `requested_profile` carries
//!    the YAML document's base name (`standard` / `hardened` /
//!    `custom`) while `applied_profile` carries the carrier the lane
//!    executed under. A `profile: custom` YAML records
//!    `requested_profile == "custom"` and `applied_profile ==
//!    "standard"`; the unit test in `tests/profile.rs` pins it.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    parse_user_profile, protect_production_apk_with_overrides,
    protect_production_apk_with_selection, DexSelectorPolicy, EffectiveProductionPolicy, PlayCert,
    ProductionControl, ProductionEvidence, ProductionOverrides, ProtectionProfile,
    ProtectionRequest, SigningCertSource,
};
use nexora_shield_dex::{DexFile, DexInput, MultiDexSet};
use nexora_shield_package::{read_decoded_entry, read_zip_directory, verify_apk_structure};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// All 5 profile-fixture classes, in DEX order. None is reflected
/// or allowlisted, so the rename must rename every one of them on
/// every profile that renames at all: each descriptor must be GONE
/// from the protected DEXes (visible or unpacked).
const PROFILE_FIXTURE_CLASSES: [&str; 5] = [
    "Ldev/nexora/shield/profile/Calc;",
    "Ldev/nexora/shield/profile/ProfileActivity;",
    "Ldev/nexora/shield/profile/Secrets;",
    "Ldev/nexora/shield/profile/Store;",
    "Ldev/nexora/shield/profile/Widget;",
];
/// The profile fixture's renamable View subclass (layout-only):
/// its CURRENT (renamed) dotted name is what the layout and
/// strings.xml must name after the R4 re-point.
const PROFILE_WIDGET_DESCRIPTOR: &str = "Ldev/nexora/shield/profile/Widget;";
const PROFILE_WIDGET_DOTTED: &str = "dev.nexora.shield.profile.Widget";
/// The profile fixture's launcher Activity (original names, for the
/// absence checks: the manifest must name it by its CURRENT name).
const PROFILE_ACTIVITY_DESCRIPTOR: &str = "Ldev/nexora/shield/profile/ProfileActivity;";
const PROFILE_ACTIVITY_DOTTED: &str = "dev.nexora.shield.profile.ProfileActivity";
/// The launcher Activity as the fixture manifest names it: a RELATIVE
/// name (`.ProfileActivity`), not the full dotted name — the
/// guard-only run must still name exactly this.
const PROFILE_ACTIVITY_RELATIVE: &str = ".ProfileActivity";
/// The stub Application, in binary (manifest) form. No profile's
/// unpacked lane may name it; only the packed lane's manifest does.
const STUB_BINARY_NAME: &str = "dev.nexora.shield.PackedApplication";
/// Packed DEX assets, only on the packed lane.
const PACKED_DAT_DIR: &str = "assets/nexora-shield/packed/";
/// The runtime `.so`, present on every lane today (see header note).
const RUNTIME_SO: &str = "lib/arm64-v8a/libnexora_runtime.so";
/// The ABI the native build ships when the input carries no `.so`
/// of its own (the profile fixture): exactly the documented
/// arm64-v8a default, one runtime `.so`.
const ALL_ABIS: [&str; 1] = ["arm64-v8a"];
/// Generous per-entry decode budget.
const MAX_DECODED_ENTRY_BYTES: usize = 64 * 1024 * 1024;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/reflection_resources/reflection_resources.apk")
}

/// The profile fixture: 1 DEX, 5 classes, NO custom Application —
/// the only input the unpacked lane can protect today.
fn profile_fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/profile_fixture/profile_fixture.apk")
}

fn test_directory(label: &str) -> PathBuf {
    let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "nexora-shield-core-profile-e2e-{}-{label}-{counter}",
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
    profile: ProtectionProfile,
    report_dir: &Path,
) -> ProtectionRequest {
    ProtectionRequest {
        input,
        output,
        profile,
        align: false,
        allow_unsigned: true,
        overwrite: false,
        signing: None,
        signing_cert: Some(SigningCertSource::Play(PlayCert::Fingerprint([0x42; 32]))),
        zipalign: None,
        apksigner: None,
        public_report: Some(report_dir.join("public-report.json")),
        private_report: Some(report_dir.join("private-report.json")),
        native_library_selection: None,
    }
}

/// The two YAML documents under test, in the exact shape
/// `parse_user_profile` accepts (two-space block mappings,
/// `true`/`false` scalars).
const STANDARD_DEX_ONLY_YAML: &str = "profile: standard\nprotections:\n  rename: true\n  control-flow: true\n  strings: false\n  packer: false\n  vm: false\n  rasp: false\n";
const HARDENED_FULL_YAML: &str = "profile: hardened\nprotections:\n  rename: true\n  control-flow: true\n  strings: true\n  packer: true\n  vm: true\n  rasp: true\n  diversity: true\n";
/// Guard-only YAML (round 8, R5): BOTH DEX layers off. The transform
/// still runs — the fixture DEX carries `.java` source names, so the
/// metadata strip is a real transform — but it renames nothing and
/// rewrites no control flow.
const GUARD_ONLY_YAML: &str = "profile: standard\nprotections:\n  rename: false\n  control-flow: false\n  strings: false\n  packer: false\n  vm: false\n  rasp: false\n";

/// Run a user-profile YAML document through the production lane:
/// parse, resolve, translate to the lane's inputs, protect. A YAML
/// document that cannot run fails here, before any APK is read —
/// exactly the fail-closed contract the invalid-profile test pins.
fn protect_with_yaml_profile(
    yaml: &str,
    input: PathBuf,
    output: PathBuf,
    report_dir: &Path,
) -> nexora_shield_core::Result<ProductionEvidence> {
    let parsed = parse_user_profile(yaml).expect("YAML profile under test must parse");
    let resolved = parsed
        .resolve()
        .expect("YAML profile under test must resolve");
    let (profile, overrides) = resolved.production_inputs();
    // Round 8, R5: the DEX layer toggles travel on the selector
    // policy, exactly as the CLI sets them — the YAML's `rename` /
    // `control-flow` choices reach the transform, they are not just
    // parsed. A YAML that leaves both on resolves to the default
    // policy, so the existing lanes run unchanged.
    let mut selectors = DexSelectorPolicy::default();
    selectors.set_dex_layers(resolved.rename, resolved.control_flow);
    let request = protection_request(input, output, profile, report_dir);
    protect_production_apk_with_selection(&request, &overrides, &selectors)
}

fn entry_names(apk: &Path) -> Vec<String> {
    let zip = read_zip_directory(apk).expect("read ZIP directory");
    zip.entries.iter().map(|entry| entry.name.clone()).collect()
}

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

fn read_entry(apk: &Path, name: &str) -> Vec<u8> {
    let zip = read_zip_directory(apk).expect("read ZIP directory");
    let entry = zip
        .entries
        .iter()
        .find(|entry| entry.name == name)
        .unwrap_or_else(|| panic!("APK is missing entry {name}"));
    read_decoded_entry(apk, entry, MAX_DECODED_ENTRY_BYTES).expect("decode entry")
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// A string in a binary-XML manifest pool is UTF-8 or UTF-16: a
/// plain byte search only sees the UTF-8 form, so the manifest
/// checks try both encodings (round 7: the protected manifests are
/// UTF-16).
fn manifest_contains(manifest: &[u8], needle: &str) -> bool {
    if contains(manifest, needle) {
        return true;
    }
    let utf16: Vec<u8> = needle.encode_utf16().flat_map(u16::to_le_bytes).collect();
    manifest
        .windows(utf16.len())
        .any(|window| window == utf16.as_slice())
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

fn dex_entry_names(names: &[String]) -> Vec<&String> {
    names
        .iter()
        .filter(|name| {
            name.strip_prefix("classes").is_some_and(|rest| {
                rest.strip_suffix(".dex")
                    .is_some_and(|mid| mid.is_empty() || mid.parse::<u32>().is_ok())
            })
        })
        .collect()
}

/// The `integration` label the evidence records for `stage`, or
/// `None` when the stage is absent from the evidence entirely.
fn stage_integration(evidence: &ProductionEvidence, stage: &str) -> Option<String> {
    evidence
        .stages
        .iter()
        .find(|entry| entry.stage == stage)
        .map(|entry| entry.integration.clone())
}

fn assert_stage_integrated(evidence: &ProductionEvidence, stage: &str) {
    assert_eq!(
        stage_integration(evidence, stage).as_deref(),
        Some("production-integrated"),
        "stage {stage} must be production-integrated under profile {}: {:?}",
        evidence.profile,
        evidence
            .stages
            .iter()
            .map(|entry| (entry.stage.as_str(), entry.integration.as_str()))
            .collect::<Vec<(&str, &str)>>()
    );
}

fn assert_stage_not_integrated(evidence: &ProductionEvidence, stage: &str) {
    let integration = stage_integration(evidence, stage);
    assert!(
        integration.as_deref() != Some("production-integrated"),
        "stage {stage} must NOT be production-integrated under profile {} (got {integration:?})",
        evidence.profile
    );
}

/// The private (rich) evidence report the run published next to the
/// output APK, parsed as JSON.
fn private_report(directory: &Path) -> serde_json::Value {
    let text = fs::read_to_string(directory.join("private-report.json"))
        .expect("private report was published");
    serde_json::from_str(&text).expect("private report parses as JSON")
}

fn executed_controls(directory: &Path) -> serde_json::Value {
    private_report(directory)
        .get("executed_controls")
        .expect("rich evidence carries executed_controls")
        .clone()
}

/// The rich evidence's profile contract: requested == applied ==
/// `expected`, the applied stage list is exactly `expected_stages`
/// (in graph order), and the degradations are exactly
/// `expected_degradations` (each a `(stage, reason)` pair).
/// A fixture whose DEX cannot run a layer records that layer's
/// exact reason here — the degradation is the evidence working,
/// not a failure — so the caller names it instead of assuming
/// "no degradations".
fn assert_profile_evidence(
    directory: &Path,
    expected_profile: &str,
    expected_stages: &[&str],
    expected_degradations: &[(&str, &str)],
) {
    let report = private_report(directory);
    let requested = report
        .get("requested_profile")
        .and_then(serde_json::Value::as_str)
        .expect("rich evidence carries requested_profile");
    let applied = report
        .get("applied_profile")
        .and_then(serde_json::Value::as_str)
        .expect("rich evidence carries applied_profile");
    assert_eq!(
        requested, expected_profile,
        "requested profile must be {expected_profile}"
    );
    assert_eq!(
        applied, expected_profile,
        "applied profile must be {expected_profile}"
    );
    assert_eq!(
        requested, applied,
        "requested profile must equal applied profile"
    );
    let applied_stages: Vec<&str> = report
        .get("applied_stages")
        .and_then(serde_json::Value::as_array)
        .expect("rich evidence carries applied_stages")
        .iter()
        .map(|value| value.as_str().expect("applied stage is a string"))
        .collect();
    assert_eq!(
        applied_stages, expected_stages,
        "applied stages differ from the {expected_profile} contract"
    );
    let degradations: Vec<(String, String)> = report
        .get("degradations")
        .and_then(serde_json::Value::as_array)
        .expect("rich evidence carries degradations")
        .iter()
        .map(|entry| {
            (
                entry
                    .get("stage")
                    .and_then(serde_json::Value::as_str)
                    .expect("degradation carries a stage")
                    .to_owned(),
                entry
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
                    .expect("degradation carries a reason")
                    .to_owned(),
            )
        })
        .collect();
    let expected: Vec<(String, String)> = expected_degradations
        .iter()
        .map(|(stage, reason)| ((*stage).to_owned(), (*reason).to_owned()))
        .collect();
    assert_eq!(
        degradations, expected,
        "profile {expected_profile} degradations differ from the contract"
    );
}

fn assert_control(controls: &serde_json::Value, name: &str, expected: bool) {
    assert_eq!(
        controls.get(name).and_then(serde_json::Value::as_bool),
        Some(expected),
        "executed control {name} must be {expected}: {controls}"
    );
}

/// The rich evidence's `additions`: stages the executor added on its
/// own, each a `(stage, reason)` pair. Round 8, R5 (D-F2): the native
/// runtime library is installed in every run of this round, so a
/// profile that requested none of native-shield, vm-shield or rasp
/// records exactly one addition (`native-runtime` with its reason);
/// a profile that requested vm-shield or rasp records none.
fn assert_profile_additions(directory: &Path, expected_additions: &[(&str, &str)]) {
    let report = private_report(directory);
    let additions: Vec<(String, String)> = report
        .get("additions")
        .and_then(serde_json::Value::as_array)
        .expect("rich evidence carries additions")
        .iter()
        .map(|entry| {
            (
                entry
                    .get("stage")
                    .and_then(serde_json::Value::as_str)
                    .expect("addition carries a stage")
                    .to_owned(),
                entry
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
                    .expect("addition carries a reason")
                    .to_owned(),
            )
        })
        .collect();
    let expected: Vec<(String, String)> = expected_additions
        .iter()
        .map(|(stage, reason)| ((*stage).to_owned(), (*reason).to_owned()))
        .collect();
    assert_eq!(
        additions, expected,
        "profile additions differ from the contract"
    );
}

/// The native-runtime addition every run records when the profile
/// requested none of native-shield, vm-shield or rasp.
const NATIVE_RUNTIME_ADDITION: (&str, &str) = (
    "native-runtime",
    "native runtime library (libnexora_runtime.so) installed although the requested profile did not ask for native-shield, vm-shield or rasp; this round installs the runtime in every run",
);

/// Shared preconditions for both lanes: the input fixture is intact
/// and the output is a structurally valid APK.
fn assert_fixture_intact_before_and_after(input: &Path, sha_before: &str) {
    assert_eq!(
        nexora_shield_package::sha256_file(input).expect("hash fixture after run"),
        sha_before,
        "fixture input changed during the run"
    );
}

#[test]
#[allow(clippy::too_many_lines)] // one coherent full-cycle flow (inventory + rename + manifest + evidence)
fn profile_e2e_standard_unpacked_lane() {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping profile_e2e_standard_unpacked_lane: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    let input = profile_fixture_apk();
    assert!(input.is_file(), "fixture APK missing: {}", input.display());
    let directory = test_directory("standard");
    let output = directory.join("protected-standard.apk");
    let input_sha_before =
        nexora_shield_package::sha256_file(&input).expect("hash fixture before run");

    let evidence = protect_with_yaml_profile(
        STANDARD_DEX_ONLY_YAML,
        input.clone(),
        output.clone(),
        &directory,
    )
    .expect("Standard DEX-only YAML must protect the eligible fixture");
    assert!(output.is_file(), "protected APK was not created");
    assert!(
        evidence.production_protected,
        "Standard run must be production-protected"
    );
    assert_eq!(
        evidence.profile, "standard",
        "evidence must name the requested profile"
    );

    // 1. The output is a structurally valid APK whose DEX stays
    // visible: the one fixture unit plus the helper DEX the executor
    // always appends — and NO packed `.dat` assets.
    let inspection = verify_apk_structure(&output).expect("protected APK parses");
    assert_eq!(
        inspection.dex_files.len(),
        2,
        "Standard keeps 1 fixture DEX + 1 helper DEX"
    );
    let names = entry_names(&output);
    assert_eq!(
        dex_entry_names(&names),
        vec!["classes.dex", "classes2.dex"],
        "Standard output DEX inventory differs: {names:?}"
    );
    assert!(
        !names.iter().any(|name| name.starts_with(PACKED_DAT_DIR)),
        "Standard must not pack any DEX into .dat assets: {names:?}"
    );

    // 2. The DEX is obfuscated: every fixture class descriptor is
    // gone from the visible DEXes — the rename ran on all of them.
    // The helper DEX (classes2.dex) carries no fixture class either.
    for dex_name in ["classes.dex", "classes2.dex"] {
        let bytes = read_entry(&output, dex_name);
        for class in PROFILE_FIXTURE_CLASSES {
            assert!(
                !contains(&bytes, class),
                "fixture class {class} survived in visible {dex_name} — no rename ran"
            );
        }
    }
    // 2b. RESOURCES (R4): the layout and strings.xml name Widget by
    // its CURRENT name — the single View subclass in the visible
    // fixture DEX, which must be renamed — and never the original.
    let fixture_dex = {
        let bytes = read_entry(&output, "classes.dex");
        let set = MultiDexSet::parse(vec![DexInput {
            name: "classes.dex".to_owned(),
            bytes,
        }])
        .expect("visible fixture DEX parses");
        set.units.into_iter().next().unwrap().dex
    };
    let views: Vec<String> = subclasses(&fixture_dex, "Landroid/view/View;");
    assert_eq!(
        views.len(),
        1,
        "exactly one View subclass expected in the visible fixture DEX (Widget): {views:?}"
    );
    assert!(
        views[0] != PROFILE_WIDGET_DESCRIPTOR,
        "Widget was not renamed — the R4 resource re-point has nothing to prove"
    );
    let widget_dotted = descriptor_to_binary(&views[0]);
    for (label, entry_name) in [
        ("layout", "res/layout/profile_main.xml"),
        ("strings.xml", "res/values/strings.xml"),
    ] {
        let text = String::from_utf8(read_entry(&output, entry_name))
            .unwrap_or_else(|_| panic!("output {label} is UTF-8 text"));
        assert!(
            text.contains(&widget_dotted),
            "{label} does not name Widget by its renamed name {widget_dotted}: {text}"
        );
        assert!(
            !text.contains(PROFILE_WIDGET_DOTTED),
            "{label} still names the original Widget {PROFILE_WIDGET_DOTTED}: {text}"
        );
    }

    // 3. No stub: the manifest must not name PackedApplication on
    // the unpacked lane (there is no delegating stub to name), and
    // it must name the launcher Activity by its CURRENT (renamed)
    // name — never the original.
    let manifest = read_entry(&output, "AndroidManifest.xml");
    assert!(
        !manifest_contains(&manifest, STUB_BINARY_NAME),
        "Standard output manifest names the stub PackedApplication, but no stub DEX exists"
    );
    assert!(
        !manifest_contains(&manifest, PROFILE_ACTIVITY_DESCRIPTOR)
            && !manifest_contains(&manifest, PROFILE_ACTIVITY_DOTTED),
        "Standard output manifest still names the original ProfileActivity"
    );
    assert!(
        manifest_contains(&manifest, "dev.nexora.shield.profile."),
        "Standard output manifest names no renamed fixture class at all"
    );

    // 4. Evidence: the profile asked for is the profile applied.
    // data-protection / vm-shield / native-shield / rasp-runtime are
    // NOT production-integrated; dex-transform and integrity-graph
    // ARE. The rich report's executed_controls agree.
    for stage in [
        "data-protection",
        "vm-shield",
        "native-shield",
        "rasp-runtime",
    ] {
        assert_stage_not_integrated(&evidence, stage);
    }
    assert_stage_integrated(&evidence, "dex-transform");
    assert_stage_integrated(&evidence, "integrity-graph");
    let controls = executed_controls(&directory);
    for (control, expected) in [
        ("data-protection", false),
        ("native-shield", false),
        ("vm-shield", false),
        ("diversity", false),
        ("integrity-graph", true),
        ("rasp-runtime", false),
        ("attestation", false),
    ] {
        assert_control(&controls, control, expected);
    }
    // 4b. The rich evidence's profile contract: requested ==
    // applied == "standard", applied stages exactly the Standard
    // set, no degradations — the profile fixture carries the
    // `String.<init>([C)V` reference, so the string layer runs.
    assert_profile_evidence(
        &directory,
        "standard",
        &[
            "inspect",
            "configure",
            "dex-parse",
            "compatibility",
            "selectors",
            "dex-transform",
            "integrity-graph",
            "rebuild",
            "final-verify",
            "evidence",
        ],
        &[],
    );
    // 4c. The runtime `.so` ships although the profile asked for
    // none of native-shield, vm-shield or rasp — recorded as an
    // addition with its reason (round 8, R5, D-F2), not hidden.
    assert_profile_additions(&directory, &[NATIVE_RUNTIME_ADDITION]);

    // 5. PINNED CURRENT BEHAVIOUR (see header): Standard still
    // ships the native runtime `.so` and the bound integrity guard,
    // because the registered executor builds/binds them for every
    // profile. This is NOT the task's "DEX-only, no runtime .so"
    // profile — that profile does not exist yet. The profile fixture
    // carries no `.so` of its own, so the executor builds only
    // the arm64-v8a default. If this assertion ever fails because the executor
    // learned to skip the native build per profile, update the pin
    // and celebrate in REPORT-D.
    for abi in ALL_ABIS {
        let runtime_so = format!("lib/{abi}/libnexora_runtime.so");
        assert!(
            names.iter().any(|name| name == &runtime_so),
            "runtime .so missing for ABI {abi} in the Standard output — the executor's unconditional native build changed: {names:?}"
        );
    }

    assert_fixture_intact_before_and_after(&input, &input_sha_before);
    cleanup(&directory);
}

#[test]
fn profile_e2e_standard_custom_application_fails_closed() {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping profile_e2e_standard_custom_application_fails_closed: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    // The DEX-only profile on an app WITH a custom Application: the
    // unpacked lane installs no stub, so the guard's manifest audit
    // refuses the renamed Application — the guard only vouches for
    // the stub entry point. This pins the current limit (see the
    // profile_fixture README): until the guard learns an
    // unpacked-lane entry point, the DEX-only profile cannot protect
    // custom-Application apps. The refusal must be exact, and no
    // output APK may be produced.
    let input = fixture_apk();
    assert!(input.is_file(), "fixture APK missing: {}", input.display());
    let directory = test_directory("standard-custom-app");
    let output = directory.join("must-not-exist.apk");
    let input_sha_before =
        nexora_shield_package::sha256_file(&input).expect("hash fixture before run");

    let error = protect_with_yaml_profile(
        STANDARD_DEX_ONLY_YAML,
        input.clone(),
        output.clone(),
        &directory,
    )
    .expect_err("Standard DEX-only YAML on a custom-Application app must fail closed");
    assert!(
        error
            .to_string()
            .contains("is not the Shield stub Application"),
        "custom-Application refusal must name the stub rule: {error}"
    );
    assert!(
        !output.exists(),
        "rejected profile must not produce an output APK"
    );

    assert_fixture_intact_before_and_after(&input, &input_sha_before);
    cleanup(&directory);
}

#[test]
#[allow(clippy::too_many_lines)] // one coherent full-cycle flow (inventory + packing + manifest + evidence)
fn profile_e2e_hardened_packed_lane() {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping profile_e2e_hardened_packed_lane: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    let input = fixture_apk();
    assert!(input.is_file(), "fixture APK missing: {}", input.display());
    let directory = test_directory("hardened");
    let output = directory.join("protected-hardened.apk");
    let input_sha_before =
        nexora_shield_package::sha256_file(&input).expect("hash fixture before run");

    let evidence = protect_with_yaml_profile(
        HARDENED_FULL_YAML,
        input.clone(),
        output.clone(),
        &directory,
    )
    .expect("Hardened full YAML must protect the eligible fixture");
    assert!(output.is_file(), "protected APK was not created");
    assert!(
        evidence.production_protected,
        "Hardened run must be production-protected"
    );
    assert_eq!(
        evidence.profile, "hardened",
        "evidence must name the requested profile"
    );

    // 1. Exactly one visible DEX — the stub — and both real DEXes
    // hidden as packed `.dat` assets.
    let inspection = verify_apk_structure(&output).expect("protected APK parses");
    assert_eq!(
        inspection.dex_files.len(),
        1,
        "Hardened keeps exactly one visible DEX (the stub)"
    );
    let names = entry_names(&output);
    assert_eq!(
        dex_entry_names(&names),
        vec!["classes.dex"],
        "Hardened output DEX inventory differs: {names:?}"
    );
    for dat in [
        "assets/nexora-shield/packed/classes.dat",
        "assets/nexora-shield/packed/classes2.dat",
    ] {
        assert!(
            names.iter().any(|name| name == dat),
            "packed asset {dat} missing from the Hardened output: {names:?}"
        );
        let packed = read_entry(&output, dat);
        assert!(
            packed.starts_with(b"NXPK0002"),
            "packed {dat} has no NXPK0002 magic"
        );
    }
    let stub_dex = read_entry(&output, "classes.dex");
    let stub_application = renamed_stub_application(&stub_dex);

    // 2. The runtime `.so` is present for the input ABI, and the
    // manifest names the stub. (PINNED: the `.so` ships even though
    // the `native-shield` control is off under Hardened — header
    // gap #2. The stage below is deliberately NOT asserted
    // integrated.)
    assert!(
        names.iter().any(|name| name == RUNTIME_SO),
        "libnexora_runtime.so missing for input ABI arm64-v8a: {names:?}"
    );
    let manifest = read_entry(&output, "AndroidManifest.xml");
    assert!(
        manifest_contains(&manifest, &stub_application),
        "Hardened output manifest does not name the renamed stub Application"
    );
    assert!(
        !manifest_contains(&manifest, STUB_BINARY_NAME),
        "Hardened output manifest still names the legacy stub PackedApplication"
    );

    // 3. Evidence: the profile asked for is the profile applied —
    // every control Hardened mandates is production-integrated
    // (`native-shield` is mandatory only for `Maximum`, so it is
    // NOT integrated here even though the `.so` ships — header
    // gap #2), and the rich report's executed_controls agree.
    for stage in [
        "dex-transform",
        "data-protection",
        "vm-shield",
        "diversity",
        "integrity-graph",
        "rasp-runtime",
    ] {
        assert_stage_integrated(&evidence, stage);
    }
    assert_stage_not_integrated(&evidence, "native-shield");
    let controls = executed_controls(&directory);
    for (control, expected) in [
        ("data-protection", true),
        ("native-shield", false),
        ("vm-shield", true),
        ("diversity", true),
        ("integrity-graph", true),
        ("rasp-runtime", true),
        ("attestation", false),
    ] {
        assert_control(&controls, control, expected);
    }
    // 3b. The rich evidence's profile contract: requested ==
    // applied == "hardened", applied stages exactly the Hardened
    // set, and exactly ONE degradation — the reflection fixture's
    // DEXes reference no `String.<init>([C)V`, so the string layer
    // stays off with its exact reason. That degradation is the
    // evidence working (the fixture genuinely cannot do inline
    // string decoding), not a failure; the profile fixture exists
    // precisely so the Standard run can show zero degradations.
    assert_profile_evidence(
        &directory,
        "hardened",
        &[
            "inspect",
            "configure",
            "dex-parse",
            "compatibility",
            "selectors",
            "dex-transform",
            "data-protection",
            "vm-shield",
            "diversity",
            "integrity-graph",
            "rasp-runtime",
            "rebuild",
            "final-verify",
            "evidence",
        ],
        &[(
            "dex-transform",
            "DEX does not reference [C / String.<init>([C)V; no inline decoder is available",
        )],
    );
    // 3c. No addition: Hardened requests vm-shield and rasp-runtime,
    // so the runtime `.so` it ships is asked for, not added.
    assert_profile_additions(&directory, &[]);

    assert_fixture_intact_before_and_after(&input, &input_sha_before);
    cleanup(&directory);
}

#[test]
fn profile_e2e_two_profiles_differ() {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping profile_e2e_two_profiles_differ: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    // Same input for both lanes: the profile fixture is the only
    // fixture the unpacked lane can take (no custom Application).
    let input = profile_fixture_apk();
    assert!(input.is_file(), "fixture APK missing: {}", input.display());
    let directory = test_directory("differ");
    let standard_dir = directory.join("standard");
    let hardened_dir = directory.join("hardened");
    fs::create_dir_all(&standard_dir).expect("create standard report dir");
    fs::create_dir_all(&hardened_dir).expect("create hardened report dir");
    let standard_output = directory.join("protected-standard.apk");
    let hardened_output = directory.join("protected-hardened.apk");

    let standard = protect_with_yaml_profile(
        STANDARD_DEX_ONLY_YAML,
        input.clone(),
        standard_output.clone(),
        &standard_dir,
    )
    .expect("Standard DEX-only YAML must protect the eligible fixture");
    let hardened = protect_with_yaml_profile(
        HARDENED_FULL_YAML,
        input.clone(),
        hardened_output.clone(),
        &hardened_dir,
    )
    .expect("Hardened full YAML must protect the eligible fixture");

    // The profile is not a label: same input, two different artifacts.
    let standard_sha =
        nexora_shield_package::sha256_file(&standard_output).expect("hash Standard output");
    let hardened_sha =
        nexora_shield_package::sha256_file(&hardened_output).expect("hash Hardened output");
    assert_ne!(
        standard_sha, hardened_sha,
        "Standard and Hardened produced byte-identical APKs — the profile changed nothing"
    );
    assert_eq!(standard.output_sha256, standard_sha);
    assert_eq!(hardened.output_sha256, hardened_sha);
    assert_ne!(
        entry_names(&standard_output),
        entry_names(&hardened_output),
        "Standard and Hardened produced identical entry inventories"
    );
    assert_eq!(standard.profile, "standard");
    assert_eq!(hardened.profile, "hardened");
    cleanup(&directory);
}

#[test]
#[allow(clippy::too_many_lines)] // one coherent full-cycle flow (guard-only vs Standard)
fn profile_e2e_dex_layers_off_guard_only() {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping profile_e2e_dex_layers_off_guard_only: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    // Same input, two profiles: Standard (both DEX layers on) and
    // guard-only (both off). The guard-only run must still protect
    // — the transform re-emits the DEX with its metadata stripped —
    // but rename nothing and rewrite no control flow, and its
    // evidence must record exactly the two profile reasons.
    let input = profile_fixture_apk();
    assert!(input.is_file(), "fixture APK missing: {}", input.display());
    let directory = test_directory("guard-only");
    let standard_dir = directory.join("standard");
    let guard_dir = directory.join("guard-only");
    fs::create_dir_all(&standard_dir).expect("create standard report dir");
    fs::create_dir_all(&guard_dir).expect("create guard-only report dir");
    let standard_output = directory.join("protected-standard.apk");
    let guard_output = directory.join("protected-guard-only.apk");
    let input_sha_before =
        nexora_shield_package::sha256_file(&input).expect("hash fixture before run");

    let standard = protect_with_yaml_profile(
        STANDARD_DEX_ONLY_YAML,
        input.clone(),
        standard_output.clone(),
        &standard_dir,
    )
    .expect("Standard DEX-only YAML must protect the eligible fixture");
    let guard = protect_with_yaml_profile(
        GUARD_ONLY_YAML,
        input.clone(),
        guard_output.clone(),
        &guard_dir,
    )
    .expect("Guard-only YAML must protect the eligible fixture");
    assert!(guard_output.is_file(), "protected APK was not created");
    assert!(
        guard.production_protected,
        "Guard-only run must be production-protected"
    );
    assert_eq!(
        guard.profile, "standard",
        "evidence must name the requested profile"
    );
    assert_eq!(standard.profile, "standard");

    // 1. The profile changed the artifact even though it asked for
    // less: different SHA-256, same entry inventory (both unpacked
    // lane), and the guard-only output is a structurally valid APK.
    let standard_sha =
        nexora_shield_package::sha256_file(&standard_output).expect("hash Standard output");
    let guard_sha =
        nexora_shield_package::sha256_file(&guard_output).expect("hash guard-only output");
    assert_ne!(
        standard_sha, guard_sha,
        "guard-only and Standard produced byte-identical APKs — the DEX layers changed nothing"
    );
    assert_eq!(guard.output_sha256, guard_sha);
    let inspection = verify_apk_structure(&guard_output).expect("protected APK parses");
    assert_eq!(
        inspection.dex_files.len(),
        2,
        "Guard-only keeps 1 fixture DEX + 1 helper DEX"
    );
    let names = entry_names(&guard_output);
    assert_eq!(
        dex_entry_names(&names),
        vec!["classes.dex", "classes2.dex"],
        "Guard-only output DEX inventory differs: {names:?}"
    );

    // 2. No rename ran: every fixture class descriptor SURVIVES in
    // the visible fixture DEX — the opposite of the Standard run's
    // absence checks. (classes2.dex is the helper DEX; it carries no
    // fixture class either way, so presence is only asserted here.)
    let fixture_bytes = read_entry(&guard_output, "classes.dex");
    for class in PROFILE_FIXTURE_CLASSES {
        assert!(
            contains(&fixture_bytes, class),
            "fixture class {class} missing from visible classes.dex — a rename ran although the profile turned it off"
        );
    }
    // 2b. Manifest and resources still name the ORIGINAL classes:
    // the manifest names the original launcher Activity by its
    // relative name (`.ProfileActivity`, as the fixture declares
    // it), the layout and strings.xml name the original Widget.
    let manifest = read_entry(&guard_output, "AndroidManifest.xml");
    assert!(
        manifest_contains(&manifest, PROFILE_ACTIVITY_RELATIVE),
        "guard-only manifest does not name the original .ProfileActivity"
    );
    assert!(
        !manifest_contains(&manifest, STUB_BINARY_NAME),
        "guard-only manifest names the stub PackedApplication, but no stub DEX exists"
    );
    for (label, entry_name) in [
        ("layout", "res/layout/profile_main.xml"),
        ("strings.xml", "res/values/strings.xml"),
    ] {
        let text = String::from_utf8(read_entry(&guard_output, entry_name))
            .unwrap_or_else(|_| panic!("output {label} is UTF-8 text"));
        assert!(
            text.contains(PROFILE_WIDGET_DOTTED),
            "{label} does not name the original Widget {PROFILE_WIDGET_DOTTED}: {text}"
        );
    }

    // 3. Evidence: requested == applied == "standard", applied
    // stages exactly the Standard set, and exactly TWO degradations
    // — the profile reasons for the two layers it turned off, in
    // order — plus the runtime `.so` addition.
    assert_profile_evidence(
        &guard_dir,
        "standard",
        &[
            "inspect",
            "configure",
            "dex-parse",
            "compatibility",
            "selectors",
            "dex-transform",
            "integrity-graph",
            "rebuild",
            "final-verify",
            "evidence",
        ],
        &[
            (
                "dex-transform",
                "DEX renaming disabled by the requested user profile",
            ),
            (
                "dex-transform",
                "control-flow rewriting disabled by the requested user profile",
            ),
        ],
    );
    assert_profile_additions(&guard_dir, &[NATIVE_RUNTIME_ADDITION]);

    assert_fixture_intact_before_and_after(&input, &input_sha_before);
    cleanup(&directory);
}

#[test]
#[allow(clippy::too_many_lines)] // one coherent fail-closed flow (YAML + resolve + policy + executor)
fn profile_e2e_invalid_profile_fails_closed() {
    // YAML level: no executor environment needed. An unknown
    // protection/stage name, an unknown base profile, an unknown
    // field, an invalid value and a duplicate key are all rejected
    // by the parser with an exact error — nothing is guessed.
    let yaml_error = parse_user_profile("profile: standard\nprotections:\n  teleport: true\n")
        .expect_err("unknown protection 'teleport' must not parse");
    assert!(
        yaml_error
            .to_string()
            .contains("unknown protection 'teleport'"),
        "unknown protection refusal must name it: {yaml_error}"
    );
    let yaml_error = parse_user_profile("profile: ultra\n")
        .expect_err("unknown base profile 'ultra' must not parse");
    assert!(
        yaml_error
            .to_string()
            .contains("unknown base profile 'ultra'"),
        "unknown base refusal must name it: {yaml_error}"
    );
    let yaml_error = parse_user_profile("profile: standard\nstages:\n  vm: true\n")
        .expect_err("unknown profile field 'stages' must not parse");
    assert!(
        yaml_error
            .to_string()
            .contains("unknown profile field 'stages'"),
        "unknown field refusal must name it: {yaml_error}"
    );
    let yaml_error = parse_user_profile("profile: standard\nprotections:\n  vm: yes\n")
        .expect_err("invalid value 'yes' must not parse");
    assert!(
        yaml_error
            .to_string()
            .contains("invalid value for protection 'vm'"),
        "invalid value refusal must name the protection: {yaml_error}"
    );
    let yaml_error =
        parse_user_profile("profile: standard\nprotections:\n  vm: true\n  vm: false\n")
            .expect_err("duplicate protection 'vm' must not parse");
    assert!(
        yaml_error.to_string().contains("duplicate protection 'vm'"),
        "duplicate refusal must name the protection: {yaml_error}"
    );

    // Resolve level: a YAML that disables a control its base
    // requires fails at resolve — before any APK is read. A YAML
    // that disables renaming does NOT fail at the lane translation
    // anymore (round 8, R5: the DEX switch exists): it translates,
    // and records the requested profile name on the overrides.
    let downgrade_yaml =
        parse_user_profile("profile: hardened\nprotections:\n  strings: false\n  packer: false\n")
            .expect("downgrade YAML parses");
    let resolved_yaml = downgrade_yaml.resolve();
    assert!(
        resolved_yaml.is_err(),
        "disabling data-protection under Hardened must fail"
    );
    assert!(
        resolved_yaml
            .unwrap_err()
            .to_string()
            .contains("profile requires control 'data-protection'"),
        "downgrade refusal must name the control"
    );
    let no_rename_yaml = parse_user_profile("profile: standard\nprotections:\n  rename: false\n")
        .expect("no-rename YAML parses");
    let resolved_yaml = no_rename_yaml.resolve().expect("no-rename YAML resolves");
    let (carrier, overrides) = resolved_yaml.production_inputs();
    assert_eq!(carrier, ProtectionProfile::Standard);
    assert_eq!(overrides.requested_profile.as_deref(), Some("standard"));

    // Parse level (contract parsers): no executor environment needed.
    // An unknown profile name and an unknown control/stage name are
    // both rejected — there is no "closest match" fallback.
    assert!(
        "ultra".parse::<ProtectionProfile>().is_err(),
        "unknown profile name 'ultra' must not parse"
    );
    assert!(
        "dex-only".parse::<ProtectionProfile>().is_err(),
        "profile name 'dex-only' must not parse until the profile work registers it"
    );
    assert!(
        "teleport".parse::<ProductionControl>().is_err(),
        "unknown control/stage name 'teleport' must not parse"
    );
    assert!(
        matches!(
            "vm-shield".parse::<ProductionControl>(),
            Ok(ProductionControl::VmShield)
        ),
        "known control names must keep parsing"
    );

    // Policy level: a mandatory control cannot be disabled for its
    // profile — the downgrade is refused before any APK is read.
    let mut downgrade = ProductionOverrides::default();
    downgrade
        .set(ProductionControl::DataProtection, false)
        .expect("override records");
    let resolved = EffectiveProductionPolicy::resolve(ProtectionProfile::Hardened, &downgrade);
    assert!(
        resolved.is_err(),
        "disabling data-protection under Hardened must fail"
    );
    assert!(
        resolved
            .unwrap_err()
            .to_string()
            .contains("profile requires control 'data-protection'"),
        "downgrade refusal must name the control"
    );

    // Executor level (gated): the same downgrade through the real
    // entry point refuses before any output is produced, and so does
    // a YAML that selects attestation, for which no executor exists.
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping profile_e2e_invalid_profile_fails_closed (executor part): set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    let input = fixture_apk();
    assert!(input.is_file(), "fixture APK missing: {}", input.display());
    let directory = test_directory("invalid");
    let input_sha_before =
        nexora_shield_package::sha256_file(&input).expect("hash fixture before run");

    let downgraded_output = directory.join("must-not-exist-downgrade.apk");
    let request = protection_request(
        input.clone(),
        downgraded_output.clone(),
        ProtectionProfile::Hardened,
        &directory,
    );
    let error = protect_production_apk_with_overrides(&request, &downgrade)
        .expect_err("Hardened with data-protection disabled must fail closed");
    assert!(
        error
            .to_string()
            .contains("profile requires control 'data-protection'"),
        "executor downgrade refusal must name the control: {error}"
    );
    assert!(
        !downgraded_output.exists(),
        "rejected profile must not produce an output APK"
    );

    let attestation_yaml = "profile: standard\nprotections:\n  rename: true\n  attestation: true\n";
    let attestation_output = directory.join("must-not-exist-attestation.apk");
    let error = protect_with_yaml_profile(
        attestation_yaml,
        input.clone(),
        attestation_output.clone(),
        &directory,
    )
    .expect_err("attestation has no executor and must fail closed");
    assert!(
        error
            .to_string()
            .contains("attestation has no production executor"),
        "attestation refusal must name the missing executor: {error}"
    );
    assert!(
        !attestation_output.exists(),
        "rejected profile must not produce an output APK"
    );

    // A YAML that asks for VM without the packer passes parsing and
    // resolving — the dependency is validated at the execution
    // boundary (`StageSelection::validate_dependencies`), before any
    // executor method runs — and is refused with the exact reason.
    let vm_without_packer_yaml =
        "profile: standard\nprotections:\n  rename: true\n  vm: true\n  packer: false\n  strings: false\n";
    let vm_output = directory.join("must-not-exist-vm-no-packer.apk");
    let error = protect_with_yaml_profile(
        vm_without_packer_yaml,
        input.clone(),
        vm_output.clone(),
        &directory,
    )
    .expect_err("VM without data-protection must fail closed");
    assert!(
        error
            .to_string()
            .contains("vm-shield requires data-protection"),
        "VM-without-packer refusal must name the missing dependency: {error}"
    );
    assert!(
        !vm_output.exists(),
        "rejected profile must not produce an output APK"
    );

    assert_fixture_intact_before_and_after(&input, &input_sha_before);
    cleanup(&directory);
}
