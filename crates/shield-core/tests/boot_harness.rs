//! Round 9 (R1 boot harness) tests, analyst D.
//!
//! What is pinned here — everything that CAN be verified in this VM
//! without an emulator:
//!
//! * the CI job `o1-android-runtime` in `.github/workflows/phase-o.yml`
//!   exists, carries the 45-minute timeout, boots the emulator with
//!   `scripts/testing/start-runtime-emulator.sh`, and runs
//!   `scripts/testing/runtime-device-test.py` against the runtime
//!   fixture directories;
//! * the scripts the job calls exist and are executable, and they
//!   require the documented boot markers (`sys.boot_completed`,
//!   `NEXORA_RUNTIME_OK` / `NEXORA_GUARD_REJECTED`);
//! * the protected-fixture APK the boot would install passes the
//!   structural assertions that run before any boot: it is a valid
//!   ZIP with a binary manifest and a `classes.dex` that starts with
//!   the DEX magic.
//!
//! Honest limits, stated in the tests themselves:
//!
//! * The workflow YAML is checked as text, not parsed into a schema:
//!   no YAML parser exists in this workspace's dependency tree
//!   (no `serde_yaml` in `Cargo.lock`), so a malformed-but-matching
//!   file would pass these checks. Full schema validation belongs to
//!   the CI runner, which parses the file for real.
//! * NO boot test runs here. There is no emulator, no `adb`, no
//!   `/dev/kvm` and no Android SDK in this VM (see
//!   `boot_on_a_device_is_a_documented_skip_without_an_emulator`),
//!   so the boot itself runs only in the CI job. The test says so
//!   explicitly instead of passing silently.
//! * Known gap, narrowed in round 9: the device matrix of
//!   `o1-android-runtime` still installs the runtime-fixture APKs
//!   (`dev.nexora.runtime`, scope `o1-integrated-experimental`,
//!   `production_protected: false`), not a production-protected APK.
//!   The new job `o1-protected-boot` (round 9, R1) closes that gap
//!   on paper — it protects the baseline with the production
//!   executor (Standard profile) and boots the protected APK — but
//!   it has NEVER RUN in CI (marked NOT YET RUN in the YAML) and
//!   needs an emulator this VM cannot run (no `/dev/kvm`, no `adb`,
//!   no Android SDK). Since 2026-12-04 the job no longer gates on
//!   KVM: it detects acceleration and falls back to software
//!   emulation (TCG, `NEXORA_EMULATOR_ACCEL=off`) when `/dev/kvm`
//!   is absent, so it can run on GitHub-hosted `ubuntu-latest`.
//!   A production `protect` output has never been booted anywhere.
//!   These tests pin both jobs as written; they do not claim either
//!   boot has happened.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_package::{read_decoded_entry, read_zip_directory};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn workflow_text() -> String {
    let path = repo_root().join(".github/workflows/phase-o.yml");
    fs::read_to_string(&path).unwrap_or_else(|_| panic!("read {}", path.display()))
}

fn script_text(name: &str) -> String {
    let path = repo_root().join("scripts/testing").join(name);
    fs::read_to_string(&path).unwrap_or_else(|_| panic!("read {}", path.display()))
}

fn assert_exists(name: &str) {
    let path = repo_root().join("scripts/testing").join(name);
    assert!(path.is_file(), "boot script missing: {}", path.display());
}

fn assert_executable(name: &str) {
    let path = repo_root().join("scripts/testing").join(name);
    assert!(path.is_file(), "boot script missing: {}", path.display());
    let mode = fs::metadata(&path)
        .expect("stat boot script")
        .permissions()
        .mode();
    assert!(
        mode & 0o111 != 0,
        "boot script is not executable: {} (mode {mode:o})",
        path.display()
    );
}

fn tool_on_path(name: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| dir.join(name).is_file())
}

/// The CI job exists, carries the 45-minute timeout, boots the
/// emulator, and runs the device test against the runtime fixture.
#[test]
fn boot_job_yaml_names_the_emulator_job_and_its_timeout() {
    let yaml = workflow_text();
    assert!(
        yaml.contains("o1-android-runtime:"),
        "phase-o.yml must define the o1-android-runtime job"
    );
    assert!(
        yaml.contains("timeout-minutes: 45"),
        "the runtime job must carry the 45-minute timeout"
    );
    assert!(
        yaml.contains("scripts/testing/start-runtime-emulator.sh"),
        "the job must boot the emulator with start-runtime-emulator.sh"
    );
    assert!(
        yaml.contains("python scripts/testing/runtime-device-test.py build/o1-runtime"),
        "the job must run the device test on the runtime fixture"
    );
    assert!(
        yaml.contains("Boot representative Android device"),
        "the job must have the emulator boot step"
    );
    // NOTE: the system-image string (`system-images;android-35;…`)
    // lives in start-runtime-emulator.sh, not in the YAML — the YAML
    // only names the boot step and the device-test invocations.
    // The image is pinned in `boot_scripts_require_the_documented_boot_markers`.
    assert!(
        yaml.contains("Stop Android emulator"),
        "the job must stop the emulator when it finishes"
    );
}

/// The new job `o1-protected-boot` exists: it protects the
/// runtime-fixture baseline with the production executor (Standard
/// profile, no attestation) and boots THAT APK in the emulator —
/// the step `o1-android-runtime` never took. Since 2026-12-04 it
/// DETECTS emulator acceleration instead of gating on KVM: the
/// step "Detect emulator acceleration (KVM or software fallback)"
/// sets `NEXORA_EMULATOR_ACCEL=on` when `/dev/kvm` is present and
/// `=off` (software emulation, TCG) when it is not, and the job
/// carries a 90-minute timeout: round 10 phase E added a second
/// emulator boot (API 24, on-disk loader leg) on top of the slow
/// TCG boot. There is NO hard KVM gate anymore — GitHub-hosted
/// `ubuntu-latest` has no `/dev/kvm`, and that is exactly the case
/// the fallback covers.
/// The job is still marked NOT YET RUN: it has never run in CI,
/// and this VM cannot run it either (see the documented-skip test
/// below). The assertions pin the job as written, not as run.
#[test]
fn boot_job_yaml_names_the_protected_boot_job() {
    let yaml = workflow_text();
    assert!(
        yaml.contains("o1-protected-boot:"),
        "phase-o.yml must define the o1-protected-boot job"
    );
    assert!(
        yaml.contains("Detect emulator acceleration (KVM or software fallback)"),
        "the protected-boot job must detect emulator acceleration (KVM or software fallback) instead of gating on KVM"
    );
    assert!(
        yaml.contains("/dev/kvm"),
        "the protected-boot job must check for /dev/kvm to choose the acceleration mode"
    );
    assert!(
        yaml.contains("NEXORA_EMULATOR_ACCEL=on"),
        "the protected-boot job must enable hardware acceleration when /dev/kvm is present"
    );
    assert!(
        yaml.contains("NEXORA_EMULATOR_ACCEL=off"),
        "the protected-boot job must fall back to software emulation (TCG) when /dev/kvm is absent"
    );
    assert!(
        !yaml.contains("Require a KVM-capable runner"),
        "the protected-boot job must NOT reintroduce a hard KVM gate"
    );
    assert!(
        yaml.contains("timeout-minutes: 90"),
        "the protected-boot job must carry the 90-minute timeout for the two boots (API 35 + API 24) under the slow TCG fallback"
    );
    assert!(
        yaml.contains("Protect the baseline with the production executor"),
        "the protected-boot job must protect the baseline with the production executor"
    );
    assert!(
        yaml.contains("--profile standard"),
        "the protected-boot job must protect with the Standard profile"
    );
    // Round 10 phase E: the second leg — API 24 image, minSdk 24
    // baseline, Hardened leg, and the shared launch helper.
    assert!(
        yaml.contains("system-images;android-24;google_apis;x86"),
        "the protected-boot job must install the API 24 google_apis image (aosp_atd does not exist for 24)"
    );
    assert!(
        yaml.contains("--min-sdk 24"),
        "the protected-boot job must build a minSdk 24 baseline for the on-disk loader leg"
    );
    assert!(
        yaml.contains("--profile hardened"),
        "the protected-boot job must also protect with the Hardened profile (in-memory loader)"
    );
    assert!(
        yaml.contains("launch-protected-apk.sh"),
        "the protected-boot job must launch each protected APK through the shared helper"
    );
    assert!(
        yaml.contains("Boot Android 24 device"),
        "the protected-boot job must boot a second emulator on API 24"
    );
    assert!(
        yaml.contains("packed_dex_loader=on-disk"),
        "the protected-boot job must assert the on-disk loader in the API 24 evidence"
    );
    assert!(
        yaml.contains("NOT YET RUN"),
        "the protected-boot job must be marked as never run"
    );
    assert!(
        yaml.contains("Install protected APK, launch, assert boot marker"),
        "the protected-boot job must install the protected APK and assert the boot marker"
    );
    assert!(
        script_text("launch-protected-apk.sh")
            .contains("ClassNotFoundException|VerifyError|UnsatisfiedLinkError"),
        "the launch helper must fail on loader/linker crash classes"
    );
    // Round 11 Paso 0, attempt 10: a first boot has two
    // legitimate outcomes on the Standard leg — the re-seal
    // (NEXORA_REWRAP_FIRST_BOOT:backing=) and the designed
    // no-keystore degrade
    // (NEXORA_REWRAP_NO_KEYSTORE:loaded-with-boot-key). The CI
    // emulator has no usable keystore, so every run there takes
    // the degrade path; the helper must accept either marker
    // rather than failing a boot that reached NEXORA_RUNTIME_OK.
    assert!(
        script_text("launch-protected-apk.sh")
            .contains("NEXORA_REWRAP_NO_KEYSTORE:loaded-with-boot-key"),
        "the launch helper must accept the no-keystore degrade as a first-boot outcome"
    );
    assert!(
        yaml.contains("o1-protected-boot-evidence"),
        "the protected-boot job must publish its evidence artifact"
    );
}
/// the job invokes them via `python scripts/...`, never directly,
/// so executability is not a job requirement. That state is pinned
/// here rather than silently assumed: if CI ever invokes one
/// directly, the 660 mode is what breaks first.
#[test]
fn boot_scripts_exist_and_the_emulator_script_is_executable() {
    assert_executable("start-runtime-emulator.sh");
    // Round 10 phase E: the protected-boot job launches each protected
    // APK through this helper (API 35 and API 24 legs share it).
    assert_executable("launch-protected-apk.sh");
    assert_exists("runtime-device-test.py");
    assert_exists("integrated-runtime-test.py");
    for name in ["runtime-device-test.py", "integrated-runtime-test.py"] {
        let path = repo_root().join("scripts/testing").join(name);
        let mode = fs::metadata(&path)
            .expect("stat boot script")
            .permissions()
            .mode();
        assert!(
            mode & 0o444 != 0,
            "boot script must be readable: {}",
            path.display()
        );
    }
}

/// The scripts require the documented boot markers: the emulator
/// script waits for `sys.boot_completed`, and the device test
/// requires the runtime's OK / rejection markers for the runtime
/// fixture package and binds the proof to the final APK hash.
#[test]
fn boot_scripts_require_the_documented_boot_markers() {
    let emulator = script_text("start-runtime-emulator.sh");
    assert!(
        emulator.contains("sys.boot_completed"),
        "the emulator script must wait for sys.boot_completed"
    );
    assert!(
        emulator.contains("system-images;android-35;aosp_atd;x86_64"),
        "the emulator script must install the documented system image"
    );
    // Round 10 phase E: the API 24 leg overrides the image, AVD and
    // log through the environment (defaults preserve the API 35 leg).
    assert!(
        emulator.contains("NEXORA_RUNTIME_IMAGE"),
        "the emulator script must allow overriding the system image for the API 24 leg"
    );
    assert!(
        emulator.contains("NEXORA_RUNTIME_AVD"),
        "the emulator script must allow overriding the AVD name for the API 24 leg"
    );

    let device = script_text("runtime-device-test.py");
    assert!(
        device.contains("NEXORA_RUNTIME_OK"),
        "the device test must require the NEXORA_RUNTIME_OK marker"
    );
    assert!(
        device.contains("NEXORA_GUARD_REJECTED"),
        "the device test must require the NEXORA_GUARD_REJECTED marker"
    );
    assert!(
        device.contains("dev.nexora.runtime"),
        "the device test installs the runtime fixture package"
    );
    assert!(
        device.contains("production_protected"),
        "the device test must bind the proof to the final APK"
    );
}

/// The fixture APK that a boot would install passes the structural
/// assertions that run before any boot: valid ZIP, a manifest, and a
/// `classes.dex` that starts with the DEX magic. This is the
/// pre-boot gate — it proves the artifact is shaped like an APK, not
/// that it boots.
#[test]
fn boot_fixture_apk_passes_structural_pre_boot_assertions() {
    let apk =
        repo_root().join("crates/shield-core/tests/fixtures/profile_fixture/profile_fixture.apk");
    assert!(apk.is_file(), "boot fixture missing: {}", apk.display());

    let directory = read_zip_directory(&apk).expect("fixture must be a valid ZIP");
    let names: Vec<&str> = directory
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert!(
        names.contains(&"AndroidManifest.xml"),
        "fixture must carry a manifest: {names:?}"
    );
    let dex = directory
        .entries
        .iter()
        .find(|entry| entry.name == "classes.dex")
        .expect("fixture must carry classes.dex");
    assert!(dex.uncompressed_size > 0, "classes.dex must not be empty");
    let dex_bytes = read_decoded_entry(&apk, dex, 64 * 1024 * 1024).expect("decode classes.dex");
    assert!(
        dex_bytes.starts_with(b"dex\n"),
        "classes.dex must start with the DEX magic"
    );
    let manifest = directory
        .entries
        .iter()
        .find(|entry| entry.name == "AndroidManifest.xml")
        .expect("fixture must carry a manifest entry");
    assert!(
        manifest.uncompressed_size > 0,
        "the manifest must not be empty"
    );
}

/// No emulator, no `adb`, no `/dev/kvm`, no Android SDK in this VM:
/// the boot is a DOCUMENTED SKIP here, not a pass. The boot runs
/// only in the CI job `o1-android-runtime`. If the preconditions ever
/// appear in a VM, this test still skips with an explicit message —
/// booting a device belongs to CI, never to `cargo test`.
#[test]
fn boot_on_a_device_is_a_documented_skip_without_an_emulator() {
    let mut missing: Vec<&str> = Vec::new();
    if std::env::var_os("ANDROID_SDK_ROOT").is_none() && std::env::var_os("ANDROID_HOME").is_none()
    {
        missing.push("ANDROID_SDK_ROOT/ANDROID_HOME");
    }
    if !tool_on_path("emulator") {
        missing.push("emulator on PATH");
    }
    if !tool_on_path("adb") {
        missing.push("adb on PATH");
    }
    if !PathBuf::from("/dev/kvm").exists() {
        missing.push("/dev/kvm");
    }
    if missing.is_empty() {
        eprintln!(
            "skipping boot_on_a_device: emulator preconditions are present in this VM, but the boot itself runs only in the CI job o1-android-runtime, never inside cargo test"
        );
    } else {
        eprintln!(
            "skipping boot_on_a_device: no emulator in this VM (missing: {}); the boot runs only in the CI job o1-android-runtime",
            missing.join(", ")
        );
    }
}
