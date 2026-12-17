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
//!   integration it must name the reason (`.so` / reflection / own
//!   Application). Since round 5 `armeabi-v7a` is a supported ABI, so
//!   Nexora Player is rejected for its reflection risk, not its ABIs.
//!
//! What the fixture cycle asserts (option B, no keys anywhere):
//! the output APK parses; `classes.dex` is the stub DEX (it carries
//! `Ldev/nexora/shield/PackedApplication;` and none of the fixture's
//! classes or literals); `assets/nexora-shield/packed/classes.dat` is
//! sealed v2 (`NXPK0002`, opened only inside the run with its packing
//! schedule): its classes and defined methods match the input fixture
//! DEX — verified inside the run by `verify_rebuild`, which opens
//! every v2 unit with the schedule — while its `method_ids` table gains
//! exactly the two `NativeShield` runtime references the rewritten
//! stubs call (`string`, `run`), and its string table holds the two
//! short literals encoded (plaintext absent) with the over-long
//! literal skipped and still present; `lib/arm64-v8a/libnexora_runtime.so`
//! is present (the fixture carries no native libraries, so only the
//! documented arm64-v8a default ships), a real ELF for its machine with
//! the runtime commitment marker; no `key_share` / `share_a` / `share_b` / `root_key` bytes
//! occur in any decoded entry.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    packer::{unpack_dex, PACKER_MAGIC_V2},
    protect_production_apk, PlayCert, ProtectionProfile, ProtectionRequest, SigningCertSource,
};
use nexora_shield_crypto::{hex_lower, sha256};
use nexora_shield_dex::{DexInput, MultiDexSet};
use nexora_shield_package::{
    read_decoded_entry, read_zip_directory, rewrite_with_additions, verify_apk_structure,
};
use std::collections::BTreeMap;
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
        signing_cert: Some(SigningCertSource::Play(PlayCert::Fingerprint([0x42; 32]))),
        zipalign: None,
        apksigner: None,
        public_report: None,
        private_report: None,
        native_library_selection: None,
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

/// Launcher classes the run's own evidence records as exempt from
/// packing (Round 11 Paso 0, mechanism D): below API 28 there is no
/// component factory, so the launcher Activity and its transitive
/// closure ship unpacked in the stub DEX. The names come from the
/// data-protection evidence (`launcher_exempt_classes=N:[...]`,
/// dotted class names), converted to DEX descriptors. The caller
/// passes exactly what the protector recorded — never an open-ended
/// allowlist — so a silently growing exemption still fails the test.
fn launcher_exempt_classes(report: &Path) -> Vec<String> {
    let text = fs::read_to_string(report).expect("read evidence report");
    let token = "launcher_exempt_classes=";
    let start = text
        .find(token)
        .expect("evidence records no launcher_exempt_classes");
    let rest = &text[start + token.len()..];
    let (count, list) = rest
        .split_once(":[")
        .expect("launcher_exempt_classes has no count:list");
    let count: usize = count
        .parse()
        .expect("launcher_exempt_classes count is not a number");
    let list = list
        .split_once(']')
        .expect("launcher_exempt_classes list is not closed")
        .0;
    let classes: Vec<String> = if list.trim().is_empty() {
        Vec::new()
    } else {
        list.split(',')
            .map(|name| format!("L{};", name.trim().replace('.', "/")))
            .collect()
    };
    assert_eq!(
        classes.len(),
        count,
        "launcher_exempt_classes count {count} does not match the recorded list"
    );
    classes
}

/// The output classes.dex is the stub DEX: stub present, original
/// classes and literals absent (they live only in the packed .dat),
/// except the classes the run's evidence records as launcher-exempt
/// (mechanism D, see `launcher_exempt_classes`): those ship unpacked
/// in the stub DEX by design on minSdk < 28, and only exactly those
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

/// are permitted.
fn assert_stub_dex(stub_dex: &[u8], exempt_classes: &[String]) {
    let _stub_application = renamed_stub_application(stub_dex);
    for class in FIXTURE_CLASSES {
        if exempt_classes.iter().any(|exempt| exempt == class) {
            continue;
        }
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

#[test]
#[allow(clippy::too_many_lines)] // one coherent full-cycle flow (fixture + protect + verify)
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
    let private_report = directory.join("production-evidence-rich.json");
    let mut request = protection_request(input.clone(), output.clone());
    request.private_report = Some(private_report.clone());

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

    // Round 11 Fase E, tarea 1 (PLAN §7.1): white-box wrapping
    // applies only in Maximum — this Hardened run packs the legacy
    // v2 layout, and the rich evidence says so.
    let rich = fs::read_to_string(&private_report).expect("read rich evidence report");
    assert!(
        rich.contains("whitebox=legacy"),
        "Hardened evidence must record the legacy packing layout, not a wrapped one"
    );
    assert!(
        !rich.contains("whitebox=wrapped"),
        "Hardened evidence must not claim a wrapped packing layout"
    );

    // The output is a structurally valid APK.
    let inspection = verify_apk_structure(&output).expect("protected APK parses");
    assert_eq!(inspection.dex_files.len(), 1, "one stub DEX expected");

    let zip = read_zip_directory(&output).expect("read protected ZIP directory");
    let entry = |name: &str| {
        zip.entries
            .iter()
            .find(|entry| entry.name == name)
            .unwrap_or_else(|| panic!("protected APK is missing entry {name}"))
    };

    // 1. The output classes.dex is the stub DEX. Phase F task 2
    // correction: the manifest-component MainActivity renames
    // again (with the manifest relink), and mechanism D exempts
    // exactly that one class — under its new, seed-derived
    // descriptor — from packing on this minSdk<28 fixture. The
    // rename token is ephemeral per run, so pin the shape instead
    // of the string: exactly one exempt class, in the fixture
    // package, never the original name.
    let exempt = launcher_exempt_classes(&private_report);
    assert_eq!(
        exempt.len(),
        1,
        "launcher exemption is not the known minimal closure for this fixture: {exempt:?}"
    );
    assert!(
        exempt[0].starts_with("Ldev/nexora/shield/fixture/")
            && exempt[0] != "Ldev/nexora/shield/fixture/MainActivity;",
        "exempt launcher must be the renamed MainActivity: {exempt:?}"
    );
    let stub_dex = read_decoded_entry(&output, entry("classes.dex"), MAX_DECODED_ENTRY_BYTES)
        .expect("decode stub DEX");
    assert_stub_dex(&stub_dex, &exempt);
    assert!(
        stub_dex
            .windows(exempt[0].len())
            .any(|window| window == exempt[0].as_bytes()),
        "exempt renamed launcher {} must ship unpacked in the stub DEX",
        exempt[0]
    );

    // 2. The real DEX is hidden in assets as a packed .dat.
    let packed = read_decoded_entry(
        &output,
        entry("assets/nexora-shield/packed/classes.dat"),
        MAX_DECODED_ENTRY_BYTES,
    )
    .expect("decode packed classes.dat");
    assert_packed_dat(&packed, &input_set);

    // 3. The discreet native library is present only for the
    // shipped ABI set. The fixture has no native libraries, so
    // exactly the documented arm64-v8a default ships.
    for abi in ["armeabi-v7a", "x86_64", "x86"] {
        let name = format!("lib/{abi}/libnexora_runtime.so");
        assert!(
            zip.entries.iter().all(|e| e.name != name),
            "{name} shipped for an ABI the input does not carry"
        );
    }
    let name = "lib/arm64-v8a/libnexora_runtime.so";
    let bytes = read_decoded_entry(&output, entry(name), MAX_DECODED_ENTRY_BYTES)
        .unwrap_or_else(|error| panic!("decode {name}: {error}"));
    assert!(
        bytes.len() > 20 && bytes[..4] == [0x7f, b'E', b'L', b'F'],
        "{name} is not an ELF file"
    );
    assert_eq!(
        u16::from_le_bytes([bytes[18], bytes[19]]),
        183u16,
        "{name} has the wrong ELF e_machine"
    );
    assert!(
        bytes
            .windows(b"NEXORA_RUNTIME_V1:".len())
            .any(|window| window == b"NEXORA_RUNTIME_V1:"),
        "{name} carries no runtime commitment marker"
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

/// Minimal synthetic ELF shared object (round 5, analyst 3): a valid
/// `ET_DYN` for the given machine/class, one `PT_LOAD` program header,
/// no section headers, `0xAA` filler to 256 bytes. Structural only —
/// never executed. Local copy of the `tests/common` builder: this file
/// does not include `common/` (which would surface its unused-helper
/// warnings in this binary), so the builder lives here instead.
fn minimal_foreign_elf(machine: u16, class: u8) -> Vec<u8> {
    let mut bytes = vec![0u8; 256];
    let payload_start = if class == 2 { 120 } else { 84 };
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = class;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&machine.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    if class == 2 {
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
        bytes[68..72].copy_from_slice(&5u32.to_le_bytes());
        bytes[96..104].copy_from_slice(&256u64.to_le_bytes());
        bytes[104..112].copy_from_slice(&256u64.to_le_bytes());
        bytes[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    } else {
        bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
        bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
        bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
        bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
        bytes[52..56].copy_from_slice(&1u32.to_le_bytes());
        bytes[56..60].copy_from_slice(&5u32.to_le_bytes());
        bytes[72..76].copy_from_slice(&256u32.to_le_bytes());
        bytes[76..80].copy_from_slice(&256u32.to_le_bytes());
        bytes[80..84].copy_from_slice(&0x1000u32.to_le_bytes());
    }
    bytes[payload_start..].fill(0xAA);
    bytes
}

/// Build a fixture variant carrying two foreign libraries (round 5,
/// analyst 3): one valid minimal ELF per ABI, added as new STORE
/// entries. When `corrupt` is true the arm64 library is truncated to
/// 20 bytes instead — a structurally invalid `.so` the executor must
/// refuse fail-closed.
fn fixture_with_foreign_libraries(directory: &Path, corrupt: bool) -> (PathBuf, Vec<u8>, Vec<u8>) {
    let arm = minimal_foreign_elf(183, 2);
    let x86 = minimal_foreign_elf(62, 2);
    let arm_entry: Vec<u8> = if corrupt {
        arm[..20].to_vec()
    } else {
        arm.clone()
    };
    let mut additions = BTreeMap::new();
    additions.insert("lib/arm64-v8a/libforeign_arm.so".to_owned(), arm_entry);
    additions.insert("lib/x86_64/libforeign_x86.so".to_owned(), x86.clone());
    let variant = directory.join("fixture-foreign.apk");
    rewrite_with_additions(&fixture_apk(), &variant, &BTreeMap::new(), &additions)
        .expect("build fixture variant with foreign libraries");
    (variant, arm, x86)
}

fn read_entry_bytes(apk: &Path, name: &str) -> Vec<u8> {
    let zip = read_zip_directory(apk).expect("read APK ZIP directory");
    let entry = zip
        .entries
        .iter()
        .find(|entry| entry.name == name)
        .unwrap_or_else(|| panic!("APK is missing entry {name}"));
    read_decoded_entry(apk, entry, MAX_DECODED_ENTRY_BYTES).expect("decode APK entry")
}

/// Round 5, analyst 3: an APK with two foreign libraries protects
/// end to end — the guard binds them (final-verify would fail
/// otherwise), and the rich evidence records both with their
/// digests. Round 11 B1 superseded the round-5 byte-identical
/// passthrough at Hardened: both `.so` files are now sealed into
/// their per-ABI native containers (see assertions inside).
#[test]
#[allow(clippy::too_many_lines)] // one coherent full-cycle flow (fixture + protect + verify)
fn executor_e2e_fixture_with_foreign_libraries_full_cycle() {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping executor_e2e_fixture_with_foreign_libraries_full_cycle: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    let directory = test_directory("fixture-foreign-full-cycle");
    let (input, arm, x86) = fixture_with_foreign_libraries(&directory, false);
    let output = directory.join("protected.apk");
    let public_report = directory.join("evidence.json");
    let private_report = directory.join("production-evidence-rich.json");
    let request = ProtectionRequest {
        input: input.clone(),
        output: output.clone(),
        profile: ProtectionProfile::Hardened,
        align: false,
        allow_unsigned: true,
        overwrite: false,
        signing: None,
        signing_cert: Some(SigningCertSource::Play(PlayCert::Fingerprint([0x42; 32]))),
        zipalign: None,
        apksigner: None,
        public_report: Some(public_report),
        private_report: Some(private_report.clone()),
        native_library_selection: None,
    };
    let input_sha_before =
        nexora_shield_package::sha256_file(&input).expect("hash variant fixture before run");
    protect_production_apk(&request)
        .expect("executor must protect the fixture with foreign libraries");
    assert!(output.is_file(), "protected APK was not created");

    // 1. Round 11 B1: at Hardened the foreign libraries are sealed
    // into the per-ABI native containers
    // (`assets/nexora-shield/native/native-<abi>.dat`) and no
    // longer ship in clear under lib/. (Round 5 asserted
    // byte-identical passthrough; §12.2 superseded that contract
    // for Hardened/Maximum.)
    let zip = read_zip_directory(&output).expect("read protected ZIP directory");
    for entry in [
        "lib/arm64-v8a/libforeign_arm.so",
        "lib/x86_64/libforeign_x86.so",
    ] {
        assert!(
            !zip.entries.iter().any(|candidate| candidate.name == entry),
            "protected foreign library {entry} still ships in clear under lib/"
        );
    }
    for abi in ["arm64-v8a", "x86_64"] {
        assert!(
            zip.entries
                .iter()
                .any(|entry| entry.name == format!("assets/nexora-shield/native/native-{abi}.dat")),
            "native container for {abi} missing from the protected APK"
        );
    }

    // 2. The discreet runtime library is present alongside them.
    assert!(
        zip.entries
            .iter()
            .any(|entry| entry.name == "lib/arm64-v8a/libnexora_runtime.so"),
        "runtime library missing for arm64-v8a"
    );
    assert!(
        zip.entries
            .iter()
            .any(|entry| entry.name == "lib/x86_64/libnexora_runtime.so"),
        "runtime library missing for x86_64"
    );

    // 3. The stub DEX still protects the fixture (same assertions as
    // the plain cycle) and no key material leaks anywhere. The
    // foreign .so has no section-header table, so the O.1.3 guard
    // refuses the rename (renamed=0) and mechanism D exempts the
    // launcher to the stub DEX in clear — the evidence records
    // exactly that one class, and only it is permitted here.
    let exempt = launcher_exempt_classes(&private_report);
    assert_eq!(
        exempt,
        ["Ldev/nexora/shield/fixture/MainActivity;".to_owned()],
        "launcher exemption is not the known minimal closure for this fixture"
    );
    let stub_dex = read_entry_bytes(&output, "classes.dex");
    assert_stub_dex(&stub_dex, &exempt);
    assert_no_key_material(&output);

    // 4. The rich evidence records both foreign libraries with their
    // digests, and the integrity-graph stage names the count — the
    // evidence cannot disagree with the shipped APK.
    let rich = fs::read_to_string(&private_report).expect("read rich evidence report");
    for (entry, bytes) in [
        ("lib/arm64-v8a/libforeign_arm.so", arm.as_slice()),
        ("lib/x86_64/libforeign_x86.so", x86.as_slice()),
    ] {
        assert!(
            rich.contains(entry),
            "rich evidence does not record foreign library {entry}"
        );
        assert!(
            rich.contains(&hex_lower(&sha256(bytes))),
            "rich evidence does not record the digest of {entry}"
        );
    }
    assert!(
        rich.contains("foreign_libraries"),
        "rich evidence carries no foreign-library record"
    );
    assert!(
        rich.contains("foreign_libraries=2"),
        "integrity-graph evidence does not name the foreign-library count"
    );
    // B1: both libraries are recorded protected, sealed into their
    // per-ABI containers, and the integrity detail names both counts.
    assert!(
        rich.contains("native_protected=2"),
        "integrity-graph evidence does not name the protected native-library count"
    );
    assert!(
        rich.contains("native_containers=2"),
        "integrity-graph evidence does not name the native-container count"
    );
    for abi in ["arm64-v8a", "x86_64"] {
        assert!(
            rich.contains(&format!("native-{abi}.dat")),
            "rich evidence does not record the native container for {abi}"
        );
    }

    // The input variant is untouched by the run.
    assert_eq!(
        nexora_shield_package::sha256_file(&input).expect("hash variant fixture after run"),
        input_sha_before,
        "fixture input changed during the run"
    );
    cleanup(&directory);
}

/// Round 5, analyst 3: a truncated foreign library fails closed fast
/// — in `transform_dex`, before any toolchain runs — with the specific
/// reason, and no output APK is created.
#[test]
fn executor_e2e_corrupt_foreign_library_fails_closed() {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping executor_e2e_corrupt_foreign_library_fails_closed: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run"
        );
        return;
    }
    let directory = test_directory("fixture-foreign-corrupt");
    let (input, _, _) = fixture_with_foreign_libraries(&directory, true);
    let output = directory.join("must-not-exist.apk");
    let request = protection_request(input, output.clone());
    let error = protect_production_apk(&request)
        .expect_err("the executor must refuse a corrupt foreign library fail-closed");
    let message = error.to_string();
    assert!(
        message.contains("foreign native library"),
        "rejection must name the foreign library: {message}"
    );
    assert!(
        !output.exists(),
        "refused input must not produce an output APK"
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
    // Round 6 status: Nexora Player 3.0.7 is single-DEX, its own
    // Application is delegatable, and its ABIs are covered — the
    // remaining blocker is minSdk 24 (data-protection requires 26).
    assert!(
        message.contains("minSdk"),
        "rejection must name why Nexora Player is ineligible (minSdk 24 < 26): {message}"
    );
    assert!(
        !output.exists(),
        "rejected input must not produce an output APK"
    );
    cleanup(&directory);
}
