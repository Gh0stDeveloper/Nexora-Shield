#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

//! Executor runtime entry-point tests: the ordinary lane's
//! `prepare_runtime_for_executor` fail-closed gates, on a synthetic
//! APK. No NDK, no smali tools, and no Android execution are involved:
//! these tests prove the seed decision and the eligibility gate refuse
//! with specific reasons before any image, native build, or staging
//! happens. A positive runtime/staging path needs real smali tooling
//! and is not coverable in this VM.

use nexora_shield_core::{
    DexSelectorPolicy, DiversitySeedSource, ProductionBuildContext, ProductionOverrides,
    ProtectionProfile, ProtectionRequest,
};
use nexora_shield_crypto::BuildIdentity;
use nexora_shield_dex::Selection;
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
        zipalign: None,
        apksigner: None,
        public_report: None,
        private_report: None,
    };
    let context = ProductionBuildContext::prepare_with_selection(
        &request,
        &ProductionOverrides::default(),
        &DexSelectorPolicy::default(),
    )
    .unwrap();
    (context, input)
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
