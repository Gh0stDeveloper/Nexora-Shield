//! Round 9 (G0 attestation) CLI tests: the `--plan-only` surface
//! reports attestation selection with the exact reason, and never
//! creates an output APK.
//!
//! The plan is read-only: `protect --plan-only` prints the frozen
//! plan and exits 0 without protecting anything, so these tests run
//! the real binary against the real profile fixture (the same fixture
//! round 8 protected through the CLI) with a user YAML that selects
//! attestation, and with a control YAML that does not.
//!
//! What this does NOT cover: the full `protect` refusal (already
//! pinned in the gated `tests/profile_e2e.rs` invalid-profile test,
//! which runs the real executor path and asserts no output is
//! produced). The plan-only path is the CLI surface a user sees
//! before any run, so its exact wording is pinned here.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nexora-shield"))
}

/// The round-8 profile fixture: a real APK with a binary manifest
/// that passes the O1 eligibility gate, so the plan-only readiness
/// decision is decided by attestation alone, not by the input.
fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("shield-core")
        .join("tests")
        .join("fixtures")
        .join("profile_fixture")
        .join("profile_fixture.apk")
}

fn temp_dir(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "nexora-shield-cli-attestation-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("wall clock")
            .as_nanos()
    ));
    fs::create_dir_all(&path).expect("create temp dir");
    path
}

fn run(args: &[&str]) -> Output {
    Command::new(binary())
        .args(args)
        .output()
        .expect("run nexora-shield")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn cleanup(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

fn write_profile(directory: &Path, name: &str, text: &str) -> PathBuf {
    let path = directory.join(name);
    fs::write(&path, text).expect("write profile YAML");
    path
}

fn plan_only_args<'a>(fixture: &'a str, output: &'a str, profile: &'a str) -> Vec<&'a str> {
    vec![
        "protect",
        fixture,
        "-o",
        output,
        "--profile-file",
        profile,
        "--unsigned",
        "--no-align",
        "--plan-only",
    ]
}

/// A YAML that selects attestation: the plan prints the control as
/// enabled, reports "Production ready: false", and names the exact
/// reason — attestation is selected but no provider is configured
/// for the run (plan-only cannot attach one). No
/// output APK is created: the plan is read-only.
#[test]
fn plan_only_with_attestation_reports_not_ready_with_exact_reason() {
    let directory = temp_dir("attestation");
    let profile = write_profile(
        &directory,
        "attestation.yml",
        "profile: standard\nprotections:\n  rename: true\n  attestation: true\n",
    );
    let output = directory.join("must-not-exist.apk");
    let result = run(&plan_only_args(
        fixture().to_str().expect("fixture path"),
        output.to_str().expect("output path"),
        profile.to_str().expect("profile path"),
    ));
    assert!(
        result.status.success(),
        "plan-only must exit 0; stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let out = stdout(&result);
    assert!(
        out.contains("Effective control attestation: true"),
        "plan must show attestation enabled: {out}"
    );
    assert!(
        out.contains("Production ready: false"),
        "plan must report not ready: {out}"
    );
    assert!(
        out.contains("Not ready: attestation is selected but no attestation provider is configured for this run"),
        "plan must name the exact reason: {out}"
    );
    assert!(!output.exists(), "plan-only must not create an output APK");
    cleanup(&directory);
}

/// Control: the same fixture with a YAML that does not select
/// attestation is ready, and no "Not ready" line is printed. This
/// proves the refusal above is caused by the attestation selection,
/// not by the fixture or the plan-only path.
#[test]
fn plan_only_without_attestation_reports_ready() {
    let directory = temp_dir("no-attestation");
    let profile = write_profile(
        &directory,
        "standard.yml",
        "profile: standard\nprotections:\n  rename: true\n",
    );
    let output = directory.join("must-not-exist.apk");
    let result = run(&plan_only_args(
        fixture().to_str().expect("fixture path"),
        output.to_str().expect("output path"),
        profile.to_str().expect("profile path"),
    ));
    assert!(
        result.status.success(),
        "plan-only must exit 0; stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let out = stdout(&result);
    assert!(
        out.contains("Effective control attestation: false"),
        "plan must show attestation disabled: {out}"
    );
    assert!(
        out.contains("Production ready: true"),
        "plan must report ready without attestation: {out}"
    );
    assert!(
        !out.contains("Not ready:"),
        "plan must not report any not-ready reason: {out}"
    );
    assert!(!output.exists(), "plan-only must not create an output APK");
    cleanup(&directory);
}
