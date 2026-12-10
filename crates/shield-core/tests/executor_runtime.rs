#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

//! Executor runtime entry-point tests: the ordinary lane's
//! `prepare_runtime_for_executor` fail-closed gates, on a synthetic
//! APK. No NDK, no smali tools, and no Android execution are involved:
//! these tests prove the seed decision and the eligibility gate refuse
//! with specific reasons before any image, native build, or staging
//! happens. A positive runtime/staging path needs real smali tooling
//! and is not coverable in this VM.

use nexora_shield_core::{
    foreign_native_libraries, verify_foreign_libraries, DexSelectorPolicy, DiversitySeedSource,
    ProductionBuildContext, ProductionOverrides, ProtectionProfile, ProtectionRequest,
};
use nexora_shield_crypto::{hex_lower, sha256, BuildIdentity};
use nexora_shield_dex::{Selection, Selector, SelectorKind};
use nexora_shield_package::{read_decoded_entry, read_zip_directory, rewrite_stored_entries};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

mod common;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn test_directory(label: &str) -> PathBuf {
    let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "nexora-shield-core-executor-runtime-{}-{label}-{counter}",
        std::process::id()
    ));
    if path.exists() {
        fs::remove_dir_all(&path).expect("remove stale test directory");
    }
    fs::create_dir_all(&path).expect("create test directory");
    path
}

fn fixture_context(directory: &Path) -> (ProductionBuildContext, PathBuf) {
    let input = directory.join("input.apk");
    let dex = common::build_test_dex("Lcom/test/A;", "run");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &dex),
        ],
    );
    let request = ProtectionRequest {
        input: input.clone(),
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
    let context = ProductionBuildContext::prepare_with_selection(
        &request,
        &ProductionOverrides::default(),
        &DexSelectorPolicy::default(),
    )
    .unwrap();
    (context, input)
}

/// Method-only selectors for the fixture's eligible methods: the three
/// literal-only `Secrets` string getters and the three straight-line
/// pure-int `Calc` methods (same set as `tests/executor.rs`).
/// Class-kind selectors would select classes too, which the runtime
/// plan refuses (`methods only`).
fn fixture_selectors() -> DexSelectorPolicy {
    let mut selectors = DexSelectorPolicy::default();
    for (class, member) in [
        ("Ldev/nexora/shield/fixture/Secrets;", "get*"),
        ("Ldev/nexora/shield/fixture/Calc;", "add"),
        ("Ldev/nexora/shield/fixture/Calc;", "mul"),
        ("Ldev/nexora/shield/fixture/Calc;", "score"),
    ] {
        selectors
            .add_include(
                Selector::new(SelectorKind::Method, class, Some(member.to_owned()))
                    .expect("fixture selector"),
            )
            .expect("add fixture selector");
    }
    selectors
}

fn identity() -> BuildIdentity {
    BuildIdentity::new("com.test.app", "executor-runtime-test").unwrap()
}

fn method_selection() -> Vec<Selection> {
    vec![Selection {
        classes: BTreeSet::new(),
        methods: [0].into_iter().collect(),
        fields: BTreeSet::new(),
    }]
}

fn empty_selection() -> Vec<Selection> {
    vec![Selection {
        classes: BTreeSet::new(),
        methods: BTreeSet::new(),
        fields: BTreeSet::new(),
    }]
}

#[test]
fn absent_seed_fails_closed_when_diversity_is_required() {
    let directory = test_directory("absent-seed-required");
    let (context, _) = fixture_context(&directory);
    let error = context
        .prepare_runtime_for_executor(
            identity(),
            DiversitySeedSource::Absent,
            true,
            &empty_selection(),
        )
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("diversity is required but no build seed was provided"));
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn attestation_wiring_binds_all_three_slots_and_refuses_second_attach() {
    // Round 11 Fase D, §6.5: the executor binds the attestation
    // flag (slot 4101) and the Cloud project number (slot 4100)
    // as Constant entries in the runtime image before the guard
    // is bound, so the stub reads a uniform shape whether
    // attestation is on or off — a pre-wiring image reads as
    // disabled only if the slots are absent, never as enabled.
    // A second attach is refused with the exact reason. Uses the
    // executor fixture APK: the synthetic DEX's `run` method is
    // not a covered runtime method, so no plan exists for it.
    let directory = test_directory("attestation-wiring");
    let input = directory.join("input.apk");
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/executor_fixture/executor_fixture.apk");
    fs::copy(&source, &input).expect("copy executor fixture");
    let request = ProtectionRequest {
        input: input.clone(),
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
    let context = ProductionBuildContext::prepare_with_selection(
        &request,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    )
    .unwrap();
    let plan = context
        .prepare_android_runtime(
            BuildIdentity::new("dev.nexora.shield.fixture", "executor-test-build").unwrap(),
        )
        .unwrap();
    assert!(plan.attestation_wiring().is_none());
    let plan = plan
        .with_attestation_for_executor(true, 123_456_789_012, true)
        .unwrap();
    let wiring = plan.attestation_wiring().expect("wiring must be attached");
    assert!(wiring.enabled);
    assert_eq!(wiring.cloud_project_number, 123_456_789_012);
    assert!(wiring.strong_gate);
    assert_eq!(plan.image().constant_bits(4101).unwrap(), 1);
    assert_eq!(plan.image().constant_bits(4100).unwrap(), 123_456_789_012);
    assert_eq!(plan.image().constant_bits(4102).unwrap(), 1);
    let error = plan
        .with_attestation_for_executor(false, 0, false)
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("attestation install wiring is already attached"));
    // The disabled defaults bind the same shape: flag 0, number 0,
    // gate 0.
    let plan = context
        .prepare_android_runtime(
            BuildIdentity::new("dev.nexora.shield.fixture", "executor-test-build").unwrap(),
        )
        .unwrap()
        .with_attestation_for_executor(false, 0, false)
        .unwrap();
    let wiring = plan.attestation_wiring().expect("wiring must be attached");
    assert!(!wiring.enabled);
    assert_eq!(wiring.cloud_project_number, 0);
    assert!(!wiring.strong_gate);
    assert_eq!(plan.image().constant_bits(4101).unwrap(), 0);
    assert_eq!(plan.image().constant_bits(4100).unwrap(), 0);
    assert_eq!(plan.image().constant_bits(4102).unwrap(), 0);
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn cached_verdict_wiring_binds_flag_pin_words_and_ttl() {
    // Round 11 Fase D, tarea 4: the cached-verdict wiring binds
    // the opt-in flag (4103), the server key pin as four
    // little-endian u64 words (4104–4107) and the TTL cap (4108)
    // into the image, so the stub and the native verifier read
    // the same values the executor bound. The disabled defaults
    // bind the same shape: flag 0, zero pin, TTL 0.
    let directory = test_directory("cached-verdict-wiring");
    let input = directory.join("input.apk");
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/executor_fixture/executor_fixture.apk");
    fs::copy(&source, &input).expect("copy executor fixture");
    let request = ProtectionRequest {
        input: input.clone(),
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
    let context = ProductionBuildContext::prepare_with_selection(
        &request,
        &ProductionOverrides::default(),
        &fixture_selectors(),
    )
    .unwrap();
    let pin = [0xabu8; 32];
    let plan = context
        .prepare_android_runtime(
            BuildIdentity::new("dev.nexora.shield.fixture", "executor-test-build").unwrap(),
        )
        .unwrap();
    assert!(plan.cached_verdict_wiring().is_none());
    let plan = plan
        .with_cached_verdict_for_executor(true, pin, 3_600)
        .unwrap();
    let wiring = plan
        .cached_verdict_wiring()
        .expect("wiring must be attached");
    assert!(wiring.enabled);
    assert_eq!(wiring.server_key_pin, pin);
    assert_eq!(wiring.max_ttl_seconds, 3_600);
    assert_eq!(plan.image().constant_bits(4103).unwrap(), 1);
    let pin_word = u64::from_le_bytes([0xab; 8]);
    for slot in [4104, 4105, 4106, 4107] {
        assert_eq!(plan.image().constant_bits(slot).unwrap(), pin_word);
    }
    assert_eq!(plan.image().constant_bits(4108).unwrap(), 3_600);
    let error = plan
        .with_cached_verdict_for_executor(false, [0; 32], 0)
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("cached verdict wiring is already attached"));
    // The disabled defaults bind the same shape: flag 0, zero
    // pin, TTL 0.
    let plan = context
        .prepare_android_runtime(
            BuildIdentity::new("dev.nexora.shield.fixture", "executor-test-build").unwrap(),
        )
        .unwrap()
        .with_cached_verdict_for_executor(false, [0; 32], 0)
        .unwrap();
    let wiring = plan
        .cached_verdict_wiring()
        .expect("wiring must be attached");
    assert!(!wiring.enabled);
    assert_eq!(wiring.server_key_pin, [0_u8; 32]);
    assert_eq!(wiring.max_ttl_seconds, 0);
    assert_eq!(plan.image().constant_bits(4103).unwrap(), 0);
    for slot in [4104, 4105, 4106, 4107] {
        assert_eq!(plan.image().constant_bits(slot).unwrap(), 0);
    }
    assert_eq!(plan.image().constant_bits(4108).unwrap(), 0);
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn arbitrary_method_is_refused_with_owner_and_signature() {
    let directory = test_directory("arbitrary-method-refused");
    let (context, _) = fixture_context(&directory);
    let error = context
        .prepare_runtime_for_executor(
            identity(),
            DiversitySeedSource::Ephemeral,
            true,
            &method_selection(),
        )
        .unwrap_err();
    let message = error.to_string();
    assert!(message.contains("Lcom/test/A;"), "{message}");
    assert!(message.contains("run()V"), "{message}");
    assert!(
        message.contains("not covered by the executor runtime"),
        "{message}"
    );
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn ephemeral_seed_reaches_the_selection_gate() {
    let directory = test_directory("ephemeral-seed-selection");
    let (context, _) = fixture_context(&directory);
    // An empty selection passes seed resolution and the eligibility
    // gate, then fails at the explicit-selection requirement: the
    // ephemeral seed was accepted.
    let error = context
        .prepare_runtime_for_executor(
            identity(),
            DiversitySeedSource::Ephemeral,
            true,
            &empty_selection(),
        )
        .unwrap_err();
    assert!(error.to_string().contains("explicit method selection"),);
    let _ = fs::remove_dir_all(&directory);
}

fn write_stored_zip(path: &Path, entries: &[(&str, &[u8])]) {
    let mut file = File::create(path).expect("create ZIP fixture");
    let mut central = Vec::new();

    for (name, data) in entries {
        let offset = file.stream_position().expect("local offset");
        let crc = crc32(data);
        let size = u32::try_from(data.len()).expect("fixture size");
        let name_len = u16::try_from(name.len()).expect("fixture name");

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
        file.write_all(name.as_bytes()).expect("write name");
        file.write_all(data).expect("write payload");

        central.push((
            (*name).to_owned(),
            size,
            crc,
            u32::try_from(offset).expect("fixture offset"),
        ));
    }

    let central_offset = file.stream_position().expect("central offset");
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
        write_u16(&mut file, u16::try_from(name.len()).expect("fixture name"));
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u32(&mut file, 0);
        write_u32(&mut file, *offset);
        file.write_all(name.as_bytes()).expect("write central name");
    }

    let central_end = file.stream_position().expect("central end");
    let central_size = u32::try_from(central_end - central_offset).expect("central size");
    let central_offset = u32::try_from(central_offset).expect("central offset");
    let count = u16::try_from(central.len()).expect("entry count");

    write_u32(&mut file, 0x0605_4b50);
    write_u16(&mut file, 0);
    write_u16(&mut file, 0);
    write_u16(&mut file, count);
    write_u16(&mut file, count);
    write_u32(&mut file, central_size);
    write_u32(&mut file, central_offset);
    write_u16(&mut file, 0);
    file.flush().expect("flush fixture");
}

fn write_u16(file: &mut File, value: u16) {
    file.write_all(&value.to_le_bytes()).expect("write u16");
}

fn write_u32(file: &mut File, value: u32) {
    file.write_all(&value.to_le_bytes()).expect("write u32");
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0_u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

// Round 5, analyst 3 — foreign-library passthrough inventory tests.
// No NDK, no smali tools, no Android execution: these prove the
// inventory, the structural ELF validation and the ZIP-level
// byte-identity passthrough. The full protected-APK cycle (staging +
// guard binding + final verify) is covered by the gated e2e tests in
// `executor_e2e.rs`.

fn foreign_apk(directory: &Path, libraries: &[(&str, &[u8])]) -> PathBuf {
    let input = directory.join("input.apk");
    let dex = common::build_test_dex("Lcom/test/A;", "run");
    let mut entries: Vec<(&str, &[u8])> = vec![
        ("AndroidManifest.xml", b"<manifest/>"),
        ("classes.dex", &dex),
    ];
    entries.extend_from_slice(libraries);
    write_stored_zip(&input, &entries);
    input
}

#[test]
fn foreign_libraries_are_inventoried_with_abi_and_digest() {
    let directory = test_directory("foreign-inventory");
    let arm = common::build_minimal_elf(183, 2);
    let x86 = common::build_minimal_elf(62, 2);
    let input = foreign_apk(
        &directory,
        &[
            ("lib/arm64-v8a/libforeign_arm.so", &arm),
            ("lib/x86_64/libforeign_x86.so", &x86),
        ],
    );
    let libraries = foreign_native_libraries(&input).expect("inventory must succeed");
    assert_eq!(libraries.len(), 2);
    assert_eq!(libraries[0].entry, "lib/arm64-v8a/libforeign_arm.so");
    assert_eq!(libraries[0].abi, "arm64-v8a");
    assert_eq!(libraries[0].sha256, hex_lower(&sha256(&arm)));
    assert_eq!(libraries[0].size_bytes, 256);
    assert_eq!(libraries[0].elf_class, 2);
    assert_eq!(libraries[0].elf_machine, 183);
    assert_eq!(libraries[1].entry, "lib/x86_64/libforeign_x86.so");
    assert_eq!(libraries[1].abi, "x86_64");
    assert_eq!(libraries[1].sha256, hex_lower(&sha256(&x86)));
    assert_eq!(libraries[1].elf_machine, 62);
    // The recomputed inventory matches the staged evidence exactly.
    verify_foreign_libraries(&input, &libraries).expect("final-verify cross-check must pass");
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn verify_foreign_libraries_refuses_a_changed_or_dropped_library() {
    // The staged evidence is the contract: a library whose bytes
    // changed after staging, or one that disappeared, must fail the
    // final-verify cross-check — otherwise the evidence could claim a
    // digest the shipped APK does not carry.
    let directory = test_directory("foreign-mismatch");
    let arm = common::build_minimal_elf(183, 2);
    let x86 = common::build_minimal_elf(62, 2);
    let input = foreign_apk(
        &directory,
        &[
            ("lib/arm64-v8a/libforeign_arm.so", &arm),
            ("lib/x86_64/libforeign_x86.so", &x86),
        ],
    );
    let staged = foreign_native_libraries(&input).expect("inventory must succeed");
    let other = test_directory("foreign-mismatch-changed");
    // Same structure, one payload byte flipped: the digest changes
    // while the ELF stays valid, so only the cross-check can catch it.
    let mut changed_arm = arm.clone();
    changed_arm[200] ^= 0x01;
    let changed = foreign_apk(
        &other,
        &[
            ("lib/arm64-v8a/libforeign_arm.so", &changed_arm),
            ("lib/x86_64/libforeign_x86.so", &x86),
        ],
    );
    let error = verify_foreign_libraries(&changed, &staged)
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    assert!(
        error.contains("differ from the staged evidence"),
        "changed library must fail the cross-check: {error}"
    );
    // A dropped library fails the same way.
    let dropped = foreign_apk(&other, &[("lib/x86_64/libforeign_x86.so", &x86)]);
    let error = verify_foreign_libraries(&dropped, &staged)
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    assert!(
        error.contains("differ from the staged evidence"),
        "dropped library must fail the cross-check: {error}"
    );
    let _ = fs::remove_dir_all(&directory);
    let _ = fs::remove_dir_all(&other);
}

#[test]
fn foreign_library_inventory_ignores_the_runtime_library_name() {
    let directory = test_directory("foreign-runtime-name-ignored");
    let runtime = common::build_minimal_elf(183, 2);
    let foreign = common::build_minimal_elf(183, 2);
    let input = foreign_apk(
        &directory,
        &[
            ("lib/arm64-v8a/libnexora_runtime.so", &runtime),
            ("lib/arm64-v8a/libforeign.so", &foreign),
        ],
    );
    let libraries = foreign_native_libraries(&input).expect("inventory must succeed");
    assert_eq!(libraries.len(), 1);
    assert_eq!(libraries[0].entry, "lib/arm64-v8a/libforeign.so");
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn apk_without_foreign_libraries_has_an_empty_inventory() {
    let directory = test_directory("foreign-empty");
    let input = foreign_apk(&directory, &[]);
    let libraries = foreign_native_libraries(&input).expect("inventory must succeed");
    assert_eq!(libraries.len(), 0);
    verify_foreign_libraries(&input, &libraries).expect("empty inventory verifies");
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn corrupt_foreign_library_fails_closed() {
    let directory = test_directory("foreign-corrupt");
    let truncated = common::build_minimal_elf(183, 2)[..20].to_vec();
    let input = foreign_apk(&directory, &[("lib/arm64-v8a/libbroken.so", &truncated)]);
    let error = foreign_native_libraries(&input)
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    assert!(
        error.contains("foreign native library"),
        "corrupt library must fail closed as a foreign library: {error}"
    );
    // A wrong-machine library fails the same way.
    let wrong_machine = common::build_minimal_elf(62, 2);
    let input = foreign_apk(&directory, &[("lib/arm64-v8a/libwrong.so", &wrong_machine)]);
    assert!(foreign_native_libraries(&input).is_err());
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn unknown_abi_foreign_library_fails_closed() {
    let directory = test_directory("foreign-unknown-abi");
    let library = common::build_minimal_elf(183, 2);
    let input = foreign_apk(&directory, &[("lib/mips/libfoo.so", &library)]);
    let error = foreign_native_libraries(&input)
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    assert!(
        error.contains("mips"),
        "unknown ABI must be refused naming the ABI: {error}"
    );
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn foreign_libraries_survive_a_zip_rebuild_byte_identical() {
    // The ZIP rebuild the DEX transform and the staging step both use
    // (`rewrite_stored_entries`) copies untouched entries without
    // recompressing them: decoded bytes — and therefore digests — must
    // be identical after the rebuild.
    let directory = test_directory("foreign-zip-passthrough");
    let arm = common::build_minimal_elf(183, 2);
    let x86 = common::build_minimal_elf(62, 2);
    let input = foreign_apk(
        &directory,
        &[
            ("lib/arm64-v8a/libforeign_arm.so", &arm),
            ("lib/x86_64/libforeign_x86.so", &x86),
        ],
    );
    let before = foreign_native_libraries(&input).expect("inventory before rebuild");
    let rebuilt = directory.join("rebuilt.apk");
    rewrite_stored_entries(&input, &rebuilt, &std::collections::BTreeMap::new())
        .expect("ZIP rebuild must succeed");
    let directory_after = read_zip_directory(&rebuilt).expect("read rebuilt ZIP directory");
    for (name, expected) in [
        ("lib/arm64-v8a/libforeign_arm.so", arm.as_slice()),
        ("lib/x86_64/libforeign_x86.so", x86.as_slice()),
    ] {
        let entry = directory_after
            .entries
            .iter()
            .find(|entry| entry.name == name)
            .unwrap_or_else(|| panic!("rebuilt APK lost {name}"));
        let bytes =
            read_decoded_entry(&rebuilt, entry, 64 * 1024 * 1024).expect("decode rebuilt entry");
        assert_eq!(
            bytes, expected,
            "foreign library {name} changed bytes in the rebuild"
        );
    }
    let after = foreign_native_libraries(&rebuilt).expect("inventory after rebuild");
    assert_eq!(after, before, "digests must survive the rebuild");
    verify_foreign_libraries(&rebuilt, &before).expect("cross-check must pass after rebuild");
    let _ = fs::remove_dir_all(&directory);
}
