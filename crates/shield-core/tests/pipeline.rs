#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    protect_apk, protect_production_apk, PipelineStage, ProtectionProfile, ProtectionRequest,
};
use std::fs::{self, File};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

mod common;

#[test]
fn o11_frozen_selection_drives_real_staging_and_preserves_excluded_dex() {
    use nexora_shield_core::{DexSelectorPolicy, ProductionBuildContext, ProductionOverrides};
    use nexora_shield_dex::{MultiDexRewriteConfig, RenameConfig, Selector, SelectorKind};
    use nexora_shield_package::{read_decoded_entry, read_zip_directory, sha256_file};

    let directory = test_directory("frozen-execution");
    let input = directory.join("input.apk");
    let a = common::build_test_dex("Lcom/test/A;", "run");
    let b = common::build_test_dex("Lcom/test/B;", "work");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &a),
            ("classes2.dex", &b),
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
        zipalign: None,
        apksigner: None,
        public_report: None,
        private_report: None,
    };
    let mut rules = DexSelectorPolicy::default();
    rules
        .add_exclude(Selector::new(SelectorKind::Any, "Lcom/test/B;", None).unwrap())
        .unwrap();
    let context = ProductionBuildContext::prepare_with_selection(
        &request,
        &ProductionOverrides::default(),
        &rules,
    )
    .unwrap();
    // The caller cannot mutate the prepared execution policy after review.
    rules
        .add_include(Selector::new(SelectorKind::Class, "Lmissing/*;", None).unwrap())
        .unwrap();
    assert_eq!(context.selectors().includes(), []);
    let preflight = context.inspect_dex().unwrap();
    assert_eq!(preflight.units[0].selected_classes, 1);
    assert_eq!(preflight.units[1].selected_classes, 0);
    assert_eq!(preflight.units[1].selected_methods, 0);
    let staging = directory.join("staging.apk");
    let config = MultiDexRewriteConfig {
        rename: Some(RenameConfig::default()),
        strip_metadata: true,
        conservative_cross_dex_reflection: true,
        flow: None,
        // Round 7 (R3, analyst A): no reflection allowlist in this test.
        reflection_allowlist: None,
    };
    let result = context.stage_dex_rewrite(&staging, &config).unwrap();
    assert_eq!(result.changed_dex_units, 1);
    assert_eq!(result.source_files_removed, 1);
    assert_eq!(result.output_sha256, sha256_file(&staging).unwrap());
    let built = read_zip_directory(&staging).unwrap();
    for entry in &built.entries {
        if entry.name == "classes2.dex" {
            assert_eq!(read_decoded_entry(&staging, entry, 4096).unwrap(), b);
        }
    }
    let mut conflicting = config.clone();
    conflicting
        .rename
        .as_mut()
        .unwrap()
        .selectors
        .push(Selector::new(SelectorKind::Class, "Lcom/test/B;", None).unwrap());
    let refused = directory.join("refused.apk");
    assert!(context.stage_dex_rewrite(&refused, &conflicting).is_err());
    assert!(!refused.exists());
    fs::write(&input, b"source substituted after planning").unwrap();
    assert!(context.stage_dex_rewrite(&refused, &config).is_err());
    assert!(!refused.exists());
    assert!(!request.output.exists());
    cleanup(&directory);
}

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

#[test]
fn unsigned_no_align_pipeline_is_transactional_and_reports_are_written() {
    let directory = test_directory("pipeline");
    let input = directory.join("input.apk");
    let output = directory.join("protected.apk");
    let public_report = directory.join("reports/public.json");
    let private_report = directory.join("private/build.json");

    write_stored_zip(
        &input,
        &[
            ("classes.dex", b"dex-one"),
            (
                "AndroidManifest.xml",
                b"<manifest package=\"dev.nexora.test\"/>",
            ),
        ],
    );

    let request = ProtectionRequest {
        input: input.clone(),
        output: output.clone(),
        profile: ProtectionProfile::Hardened,
        align: false,
        allow_unsigned: true,
        overwrite: false,
        signing: None,
        zipalign: None,
        apksigner: None,
        public_report: Some(public_report.clone()),
        private_report: Some(private_report.clone()),
    };

    let result = protect_apk(&request).expect("Phase A pipeline");
    assert!(output.is_file());
    assert!(public_report.is_file());
    assert!(private_report.is_file());
    assert_eq!(result.output_inspection.dex_files.len(), 1);
    assert_eq!(result.stages.last(), Some(&PipelineStage::Published));
    assert!(!result.aligned);
    assert!(!result.signed);

    let public = fs::read_to_string(&public_report).expect("read public report");
    assert!(public.contains(&result.plan.build_id));
    assert!(public.contains("\"signed\": false"));
    assert!(public.contains("\"published\""));

    // The Phase A report must state its scope honestly: packaging only,
    // never protected.
    assert!(public.contains("\"protection_scope\": \"phase-a-packaging-only\""));
    assert!(public.contains("\"production_protected\": false"));
    assert!(!public.contains("\"production_protected\": true"));
    let private = fs::read_to_string(&private_report).expect("read private report");
    assert!(private.contains("\"protection_scope\": \"phase-a-packaging-only\""));
    assert!(private.contains("\"production_protected\": false"));
    assert!(!private.contains("\"production_protected\": true"));

    let second = protect_apk(&request);
    assert!(second.is_err());

    let overwrite_request = ProtectionRequest {
        overwrite: true,
        ..request
    };
    protect_apk(&overwrite_request).expect("transactional overwrite");

    cleanup(&directory);
}

#[test]
fn report_destinations_cannot_clobber_source_or_output() {
    let directory = test_directory("report-alias");
    let input = directory.join("input.apk");
    let output = directory.join("output.apk");
    write_stored_zip(
        &input,
        &[
            ("classes.dex", b"dex-one"),
            ("AndroidManifest.xml", b"<manifest/>"),
        ],
    );
    let before = fs::read(&input).expect("read source");
    let base = ProtectionRequest {
        input: input.clone(),
        output: output.clone(),
        profile: ProtectionProfile::Standard,
        align: false,
        allow_unsigned: true,
        overwrite: false,
        signing: None,
        zipalign: None,
        apksigner: None,
        public_report: None,
        private_report: None,
    };
    let source_collision = ProtectionRequest {
        public_report: Some(directory.join(".").join("input.apk")),
        ..base.clone()
    };
    assert!(protect_apk(&source_collision).is_err());
    assert_eq!(fs::read(&input).expect("source unchanged"), before);
    assert!(!output.exists());

    let output_collision = ProtectionRequest {
        private_report: Some(directory.join(".").join("output.apk")),
        ..base
    };
    assert!(protect_apk(&output_collision).is_err());
    assert!(!output.exists());
    cleanup(&directory);
}

#[test]
fn dex_staging_refuses_aliases_of_source_and_planned_output() {
    let directory = test_directory("dex-stage-alias");
    let input = directory.join("input.apk");
    let output = directory.join("output.apk");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", b"some bytes"),
        ],
    );
    let request = ProtectionRequest {
        input: input.clone(),
        output: output.clone(),
        profile: ProtectionProfile::Standard,
        align: false,
        allow_unsigned: true,
        overwrite: false,
        signing: None,
        zipalign: None,
        apksigner: None,
        public_report: None,
        private_report: None,
    };
    let context = nexora_shield_core::ProductionBuildContext::prepare(&request)
        .expect("read-only production plan");
    let config = nexora_shield_dex::MultiDexRewriteConfig {
        strip_metadata: true,
        ..Default::default()
    };
    let source_alias = directory.join(".").join("input.apk");
    let output_alias = directory.join(".").join("output.apk");
    assert!(context.stage_dex_rewrite(&source_alias, &config).is_err());
    assert!(context.stage_dex_rewrite(&output_alias, &config).is_err());
    assert!(!output.exists());
    cleanup(&directory);
}

#[cfg(unix)]
#[test]
fn staging_rejects_symlink_parent_then_dotdot_alias_of_planned_output() {
    let directory = test_directory("symlink-parent-dotdot");
    let input = directory.join("input.apk");
    let inner = directory.join("target/deep");
    fs::create_dir_all(&inner).expect("create symlink target");
    std::os::unix::fs::symlink(&inner, directory.join("via")).expect("link directory");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", b"source"),
        ],
    );
    let output = directory.join("target/output.apk");
    let request = ProtectionRequest {
        input,
        output: output.clone(),
        profile: ProtectionProfile::Standard,
        align: false,
        allow_unsigned: true,
        overwrite: false,
        signing: None,
        zipalign: None,
        apksigner: None,
        public_report: None,
        private_report: None,
    };
    let context = nexora_shield_core::ProductionBuildContext::prepare(&request)
        .expect("valid read-only plan");
    let config = nexora_shield_dex::MultiDexRewriteConfig {
        strip_metadata: true,
        ..Default::default()
    };
    let alias = directory.join("via/../output.apk");
    assert!(context.stage_dex_rewrite(&alias, &config).is_err());
    assert!(!output.exists());
    cleanup(&directory);
}

#[test]
fn o11_policy_resolution_precedes_source_access_and_never_writes() {
    use nexora_shield_core::{ProductionBuildContext, ProductionControl, ProductionOverrides};
    let directory = test_directory("o11-no-mutation");
    let input = directory.join("missing.apk");
    let output = directory.join("must-not-exist.apk");
    let request = ProtectionRequest {
        input,
        output: output.clone(),
        profile: ProtectionProfile::Maximum,
        align: false,
        allow_unsigned: true,
        overwrite: false,
        signing: None,
        zipalign: None,
        apksigner: None,
        public_report: None,
        private_report: None,
    };
    let mut overrides = ProductionOverrides::default();
    assert!(overrides
        .set(ProductionControl::NativeShield, false)
        .is_ok());
    let error = ProductionBuildContext::prepare_with_overrides(&request, &overrides)
        .expect_err("reject profile downgrade before opening source");
    assert!(error.to_string().contains("native-shield"));
    assert!(!output.exists());
    cleanup(&directory);
}

#[test]
fn o11_rejects_directory_destinations_before_writes() {
    use nexora_shield_core::ProductionBuildContext;
    let directory = test_directory("o11-dir-target");
    let input = directory.join("input.apk");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", b"fixture"),
        ],
    );
    let output = directory.join("output.apk");
    fs::create_dir(&output).expect("directory target fixture");
    let request = ProtectionRequest {
        input: input.clone(),
        output: output.clone(),
        profile: ProtectionProfile::Standard,
        align: false,
        allow_unsigned: true,
        overwrite: true,
        signing: None,
        zipalign: None,
        apksigner: None,
        public_report: None,
        private_report: None,
    };
    assert!(ProductionBuildContext::prepare(&request).is_err());
    assert!(output.is_dir());
    assert!(input.is_file());
    cleanup(&directory);
}

#[cfg(unix)]
#[test]
fn o11_refuses_hardlink_aliases_even_when_force_is_enabled() {
    use nexora_shield_core::ProductionBuildContext;
    let directory = test_directory("o11-hardlink");
    let input = directory.join("input.apk");
    let output = directory.join("output.apk");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", b"fixture"),
        ],
    );
    fs::hard_link(&input, &output).expect("create hard-link alias");
    let before = fs::read(&input).expect("read original");
    let request = ProtectionRequest {
        input: input.clone(),
        output: output.clone(),
        profile: ProtectionProfile::Hardened,
        align: false,
        allow_unsigned: true,
        overwrite: true,
        signing: None,
        zipalign: None,
        apksigner: None,
        public_report: None,
        private_report: None,
    };
    let failure = ProductionBuildContext::prepare(&request).expect_err("reject alias");
    assert!(failure.to_string().contains("hard-link collision"));
    assert_eq!(fs::read(&input).expect("input intact"), before);
    assert_eq!(fs::read(&output).expect("alias intact"), before);

    let report_alias = directory.join("report.json");
    fs::hard_link(&input, &report_alias).expect("create report alias");
    let request = ProtectionRequest {
        output: directory.join("unused.apk"),
        public_report: Some(report_alias),
        ..request
    };
    assert!(ProductionBuildContext::prepare(&request).is_err());
    assert_eq!(fs::read(&input).expect("input intact"), before);
    cleanup(&directory);
}

#[test]
fn ordinary_protect_fails_closed_and_creates_nothing() {
    // `protect` (the ordinary lane) must never print success or leave
    // artifacts without applying protection: the registered executor
    // refuses this synthetic input at the eligibility gate (its
    // manifest is text, not binary XML, so no manifest contract can be
    // read) and fails closed (PLAN.md §5, U1).
    let directory = test_directory("ordinary-fail-closed");
    let input = directory.join("input.apk");
    let a = common::build_test_dex("Lcom/test/A;", "run");
    let b = common::build_test_dex("Lcom/test/B;", "work");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &a),
            ("classes2.dex", &b),
        ],
    );
    let output = directory.join("out.apk");
    let public_report = directory.join("public.json");
    let private_report = directory.join("private.json");
    let before = fs::read(&input).expect("read input");

    let request = ProtectionRequest {
        input: input.clone(),
        output: output.clone(),
        profile: ProtectionProfile::Standard,
        align: false,
        allow_unsigned: true,
        overwrite: false,
        signing: None,
        zipalign: None,
        apksigner: None,
        public_report: Some(public_report.clone()),
        private_report: Some(private_report.clone()),
    };
    let error = protect_production_apk(&request).expect_err("ordinary protect must fail closed");
    let message = error.to_string();
    assert!(
        message.contains("cannot read the input manifest contract"),
        "unexpected error: {message}"
    );
    assert!(!output.exists());
    assert!(!public_report.exists());
    assert!(!private_report.exists());
    assert_eq!(fs::read(&input).expect("input intact"), before);
    cleanup(&directory);
}

fn test_directory(label: &str) -> PathBuf {
    let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "nexora-shield-core-phase-a-{}-{label}-{counter}",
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

fn write_u16(file: &mut File, value: u16) {
    file.write_all(&value.to_le_bytes()).expect("write u16");
}

fn write_u32(file: &mut File, value: u32) {
    file.write_all(&value.to_le_bytes()).expect("write u32");
}
