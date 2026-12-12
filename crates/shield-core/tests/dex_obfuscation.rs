//! Option-B `dex-transform` stage tests: renaming (with retrace
//! reversibility), the native-library guard, honest string encoding, control
//! flow flattening, embedded-asset renaming and fail-closed behaviour.
//! The stage never encrypts: strings are encoded with a visible XOR key, so
//! the report records `string_protection == "encoding-only"`.

#![allow(
    clippy::assert_is_empty,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used
)]
// Casts in this test-only fixture code are over synthetic ZIP sizes
// bounded by construction; the extension comparison mirrors the
// production ZIP-name matching it exercises.

use nexora_shield_core::{
    DexTransformOptions, ProductionBuildContext, ProductionOverrides, ProtectionProfile,
    ProtectionRequest,
};
use nexora_shield_dex::{
    refresh_integrity, DexInput, DexParser, DexValidator, DexWriter, FlowLayerConfig,
    MultiDexRewriteConfig, MultiDexSet, O3FlowSelection, O3Mode, RenameConfig, Selection,
};
use nexora_shield_package::{read_decoded_entry, read_zip_directory, sha256_file};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

mod common;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn test_directory(label: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    // The process id keeps directories from an earlier (possibly failed)
    // run from colliding with this run's directories: transform_dex
    // refuses a destination that already exists.
    let path = std::env::temp_dir().join(format!(
        "nexora-dex-obfuscation-{}-{}-{label}-{id}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

fn cleanup(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

fn write_stored_zip(path: &Path, entries: &[(&str, &[u8])]) {
    let mut file = File::create(path).unwrap();
    let mut central: Vec<(String, u32, u32, u32)> = Vec::new();
    for (name, bytes) in entries {
        let offset = file.stream_position().unwrap() as u32;
        let crc = nexora_shield_package::crc32_ieee(bytes);
        let size = bytes.len() as u32;
        file.write_all(&0x0403_4b50_u32.to_le_bytes()).unwrap();
        file.write_all(&20_u16.to_le_bytes()).unwrap();
        file.write_all(&0x0800_u16.to_le_bytes()).unwrap();
        file.write_all(&0_u16.to_le_bytes()).unwrap();
        file.write_all(&0_u16.to_le_bytes()).unwrap();
        file.write_all(&0_u16.to_le_bytes()).unwrap();
        file.write_all(&crc.to_le_bytes()).unwrap();
        file.write_all(&size.to_le_bytes()).unwrap();
        file.write_all(&size.to_le_bytes()).unwrap();
        file.write_all(&(name.len() as u16).to_le_bytes()).unwrap();
        file.write_all(&0_u16.to_le_bytes()).unwrap();
        file.write_all(name.as_bytes()).unwrap();
        file.write_all(bytes).unwrap();
        central.push(((*name).to_owned(), crc, size, offset));
    }
    let central_offset = file.stream_position().unwrap() as u32;
    for (name, crc, size, offset) in &central {
        file.write_all(&0x0201_4b50_u32.to_le_bytes()).unwrap();
        file.write_all(&20_u16.to_le_bytes()).unwrap();
        file.write_all(&20_u16.to_le_bytes()).unwrap();
        file.write_all(&0x0800_u16.to_le_bytes()).unwrap();
        file.write_all(&0_u16.to_le_bytes()).unwrap();
        file.write_all(&0_u16.to_le_bytes()).unwrap();
        file.write_all(&0_u16.to_le_bytes()).unwrap();
        file.write_all(&crc.to_le_bytes()).unwrap();
        file.write_all(&size.to_le_bytes()).unwrap();
        file.write_all(&size.to_le_bytes()).unwrap();
        file.write_all(&(name.len() as u16).to_le_bytes()).unwrap();
        file.write_all(&0_u16.to_le_bytes()).unwrap();
        file.write_all(&0_u16.to_le_bytes()).unwrap();
        file.write_all(&0_u16.to_le_bytes()).unwrap();
        file.write_all(&0_u16.to_le_bytes()).unwrap();
        file.write_all(&0_u32.to_le_bytes()).unwrap();
        file.write_all(&offset.to_le_bytes()).unwrap();
        file.write_all(name.as_bytes()).unwrap();
    }
    let central_end = file.stream_position().unwrap() as u32;
    file.write_all(&0x0605_4b50_u32.to_le_bytes()).unwrap();
    file.write_all(&0_u16.to_le_bytes()).unwrap();
    file.write_all(&0_u16.to_le_bytes()).unwrap();
    file.write_all(&(central.len() as u16).to_le_bytes())
        .unwrap();
    file.write_all(&(central.len() as u16).to_le_bytes())
        .unwrap();
    file.write_all(&(central_end - central_offset).to_le_bytes())
        .unwrap();
    file.write_all(&central_offset.to_le_bytes()).unwrap();
    file.write_all(&0_u16.to_le_bytes()).unwrap();
}

fn context_for(input: &Path, directory: &Path) -> ProductionBuildContext {
    let request = ProtectionRequest {
        input: input.to_owned(),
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
    ProductionBuildContext::prepare_with_selection(
        &request,
        &ProductionOverrides::default(),
        &nexora_shield_core::DexSelectorPolicy::default(),
    )
    .unwrap()
}

fn read_dex_from_apk(apk: &Path, name: &str) -> Vec<u8> {
    let directory = read_zip_directory(apk).unwrap();
    let entry = directory
        .entries
        .iter()
        .find(|entry| entry.name == name)
        .unwrap();
    read_decoded_entry(apk, entry, 1_048_576).unwrap()
}

fn dex_strings(bytes: &[u8]) -> Vec<String> {
    DexParser::parse(bytes)
        .unwrap()
        .strings
        .iter()
        .map(|string| string.value.clone())
        .collect()
}

// --- Synthetic DEX builders -----------------------------------------------

fn put_u16(output: &mut [u8], offset: usize, value: u16) {
    output[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(output: &mut [u8], offset: usize, value: u32) {
    output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn push_uleb(output: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        output.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn push_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

struct TryFixture {
    start_addr: u32,
    insn_count: u16,
    handler_off: u16,
    handler_bytes: Vec<u8>,
}

struct MethodCode {
    registers: u16,
    insns: Vec<u16>,
    tries: Option<TryFixture>,
}

/// One defined class, one defined method, plus any number of referenced
/// (undefined) methods such as `String.<init>([C)V`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn build_dex(
    strings: &[&str],
    types: &[u32],
    protos: &[(u32, u32, Vec<u32>)],
    methods: &[(u32, u32, u32)],
    class_type: u32,
    superclass_type: u32,
    source_file: u32,
    annotations_off: u32,
    method_idx: u32,
    code: &MethodCode,
) -> Vec<u8> {
    let string_ids_off = 112_u32;
    let type_ids_off = string_ids_off + 4 * strings.len() as u32;
    let proto_ids_off = type_ids_off + 4 * types.len() as u32;
    let method_ids_off = proto_ids_off + 12 * protos.len() as u32;
    let class_defs_off = method_ids_off + 8 * methods.len() as u32;
    let data_off = class_defs_off + 32;

    let mut bytes = vec![0_u8; data_off as usize];
    let mut string_offsets = Vec::with_capacity(strings.len());
    for value in strings {
        string_offsets.push(bytes.len() as u32);
        push_uleb(&mut bytes, value.encode_utf16().count() as u32);
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
    }
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }

    // Parameter type lists for protos that take arguments.
    let mut param_offsets = vec![0_u32; protos.len()];
    for (index, (_, _, params)) in protos.iter().enumerate() {
        if params.is_empty() {
            continue;
        }
        param_offsets[index] = bytes.len() as u32;
        push_u32(&mut bytes, params.len() as u32);
        for param in params {
            push_u16(&mut bytes, u16::try_from(*param).unwrap());
        }
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
    }

    // Code item for the one defined method.
    let code_off = bytes.len() as u32;
    push_u16(&mut bytes, code.registers);
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u16(
        &mut bytes,
        u16::try_from(code.tries.is_some() as usize).unwrap(),
    );
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, code.insns.len() as u32);
    for unit in &code.insns {
        push_u16(&mut bytes, *unit);
    }
    if let Some(tries) = &code.tries {
        if !code.insns.len().is_multiple_of(2) {
            push_u16(&mut bytes, 0);
        }
        push_u32(&mut bytes, tries.start_addr);
        push_u16(&mut bytes, tries.insn_count);
        push_u16(&mut bytes, tries.handler_off);
        bytes.extend_from_slice(&tries.handler_bytes);
    }

    let class_data_off = bytes.len() as u32;
    push_uleb(&mut bytes, 0);
    push_uleb(&mut bytes, 0);
    push_uleb(&mut bytes, 1);
    push_uleb(&mut bytes, 0);
    push_uleb(&mut bytes, method_idx);
    push_uleb(&mut bytes, 0x0009);
    push_uleb(&mut bytes, code_off);

    let file_size = bytes.len() as u32;
    bytes[0..8].copy_from_slice(b"dex\n035\0");
    put_u32(&mut bytes, 32, file_size);
    put_u32(&mut bytes, 36, 112);
    put_u32(&mut bytes, 40, 0x1234_5678);
    put_u32(&mut bytes, 56, strings.len() as u32);
    put_u32(&mut bytes, 60, string_ids_off);
    put_u32(&mut bytes, 64, types.len() as u32);
    put_u32(&mut bytes, 68, type_ids_off);
    put_u32(&mut bytes, 72, protos.len() as u32);
    put_u32(&mut bytes, 76, proto_ids_off);
    put_u32(&mut bytes, 88, methods.len() as u32);
    put_u32(&mut bytes, 92, method_ids_off);
    put_u32(&mut bytes, 96, 1);
    put_u32(&mut bytes, 100, class_defs_off);
    put_u32(&mut bytes, 104, file_size - data_off);
    put_u32(&mut bytes, 108, data_off);

    for (index, offset) in string_offsets.iter().enumerate() {
        put_u32(&mut bytes, string_ids_off as usize + index * 4, *offset);
    }
    for (index, descriptor) in types.iter().enumerate() {
        put_u32(&mut bytes, type_ids_off as usize + index * 4, *descriptor);
    }
    for (index, (shorty, return_type, _)) in protos.iter().enumerate() {
        let base = proto_ids_off as usize + index * 12;
        put_u32(&mut bytes, base, *shorty);
        put_u32(&mut bytes, base + 4, *return_type);
        put_u32(&mut bytes, base + 8, param_offsets[index]);
    }
    for (index, (class_idx, proto_idx, name_idx)) in methods.iter().enumerate() {
        let base = method_ids_off as usize + index * 8;
        put_u16(&mut bytes, base, u16::try_from(*class_idx).unwrap());
        put_u16(&mut bytes, base + 2, u16::try_from(*proto_idx).unwrap());
        put_u32(&mut bytes, base + 4, *name_idx);
    }
    put_u32(&mut bytes, class_defs_off as usize, class_type);
    put_u32(&mut bytes, class_defs_off as usize + 4, 1);
    put_u32(&mut bytes, class_defs_off as usize + 8, superclass_type);
    put_u32(&mut bytes, class_defs_off as usize + 12, 0);
    put_u32(&mut bytes, class_defs_off as usize + 16, source_file);
    put_u32(&mut bytes, class_defs_off as usize + 20, annotations_off);
    put_u32(&mut bytes, class_defs_off as usize + 24, class_data_off);
    put_u32(&mut bytes, class_defs_off as usize + 28, 0);

    refresh_integrity(&mut bytes).expect("refresh fixture integrity");
    bytes
}

/// DEX whose one method loads `literal` with `const-string` and returns.
/// Includes the `[C` / `String.<init>([C)V` references inline decoding
/// needs, so the literal is a genuine string-encoding candidate.
fn build_const_string_dex(literal: &str) -> Vec<u8> {
    let strings = vec![
        "Lcom/test/S;",
        "Ljava/lang/Object;",
        "V",
        "show",
        "S.java",
        "[C",
        "Ljava/lang/String;",
        "<init>",
        "VL",
        "([C)V",
        literal,
    ];
    build_dex(
        &strings,
        &[0, 1, 2, 5, 6],
        &[(2, 2, vec![]), (8, 2, vec![3])],
        &[(0, 0, 3), (4, 1, 7)],
        0,
        1,
        4,
        0,
        0,
        &MethodCode {
            registers: 2,
            // const-string v0, string 10; return-void.
            insns: vec![0x001a, 10, 0x000e],
            tries: None,
        },
    )
}

/// DEX whose one method loads two asset filename literals with
/// `const-string` (`secret-data.bin` at string 10, `config.json` at
/// string 11) and returns. Both literals are genuine
/// literal-only const-string sites, so both assets are rename
/// candidates unless the caller protects one of them.
fn build_two_asset_dex() -> Vec<u8> {
    let strings = vec![
        "Lcom/test/S;",
        "Ljava/lang/Object;",
        "V",
        "show",
        "S.java",
        "[C",
        "Ljava/lang/String;",
        "<init>",
        "VL",
        "([C)V",
        "secret-data.bin",
        "config.json",
    ];
    build_dex(
        &strings,
        &[0, 1, 2, 5, 6],
        &[(2, 2, vec![]), (8, 2, vec![3])],
        &[(0, 0, 3), (4, 1, 7)],
        0,
        1,
        4,
        0,
        0,
        &MethodCode {
            registers: 2,
            // const-string v0, string 10; const-string v0, string 11;
            // return-void.
            insns: vec![0x001a, 10, 0x001a, 11, 0x000e],
            tries: None,
        },
    )
}

/// DEX whose one method has four basic blocks (if-eqz + two returns), the
/// minimal shape control-flow flattening needs.
fn build_flow_dex() -> Vec<u8> {
    build_dex(
        &[
            "Lcom/test/F;",
            "Ljava/lang/Object;",
            "V",
            "branch",
            "F.java",
        ],
        &[0, 1, 2],
        &[(2, 2, vec![])],
        &[(0, 0, 3)],
        0,
        1,
        4,
        0,
        0,
        &MethodCode {
            registers: 1,
            // const/4 v0, #0; if-eqz v0, +3 (target: return at offset 4);
            // const/4 v0, #1; return-void; const/4 v0, #2; return-void.
            insns: vec![0x0012, 0x0038, 0x0003, 0x1012, 0x000e, 0x2012, 0x000e],
            tries: None,
        },
    )
}

/// DEX whose one method is covered by a try/catch handler: the flow layer
/// must refuse it and leave its code untouched.
fn build_tries_dex() -> Vec<u8> {
    build_dex(
        &[
            "Lcom/test/T;",
            "Ljava/lang/Object;",
            "V",
            "guarded",
            "T.java",
        ],
        &[0, 1, 2],
        &[(2, 2, vec![])],
        &[(0, 0, 3)],
        0,
        1,
        4,
        0,
        0,
        &MethodCode {
            registers: 1,
            insns: vec![0x0012, 0x000e],
            tries: Some(TryFixture {
                start_addr: 0,
                insn_count: 2,
                // Handler list starts right after the try item; its count
                // ULEB is one byte, so the first handler sits at offset 1
                // relative to the list start (this parser's convention).
                handler_off: 1,
                // handler count 1; sleb size 1; type Object; address 1.
                handler_bytes: vec![0x01, 0x01, 0x01, 0x01],
            }),
        },
    )
}

// --- Tests ---------------------------------------------------------------

#[test]
fn rename_applied_and_output_dex_parses() {
    let directory = test_directory("rename");
    let input = directory.join("input.apk");
    let dex = common::build_test_dex("Lcom/test/A;", "run");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &dex),
        ],
    );
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    // Default options: the fixture has no encodable literal, no asset and
    // a single-block method, so only renaming (and metadata stripping) act.
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .unwrap();
    assert!(report.renamed_symbols > 0, "rename renamed nothing");
    assert_eq!(report.rename_disabled_reason, None);
    assert_eq!(report.output_sha256, sha256_file(&staging).unwrap());
    let output = read_dex_from_apk(&staging, "classes.dex");
    assert_ne!(output, dex, "output DEX is byte-identical to the input");
    let strings = dex_strings(&output);
    assert!(
        !strings.iter().any(|value| value == "Lcom/test/A;"),
        "original class descriptor still present: {strings:?}"
    );
    assert!(
        !strings.iter().any(|value| value == "run"),
        "original method name still present: {strings:?}"
    );
    let reparsed = DexParser::parse(&output).unwrap();
    assert!(DexValidator::validate(&reparsed).is_ok());
    cleanup(&directory);
}

#[test]
fn rename_is_reversible_through_the_retrace_map() {
    let dex = common::build_test_dex("Lcom/test/A;", "run");
    let parsed = DexParser::parse(&dex).unwrap();
    let selection = Selection {
        classes: parsed.classes.iter().map(|class| class.class_idx).collect(),
        methods: parsed
            .class_data
            .values()
            .flat_map(|data| data.methods().map(|method| method.method_idx))
            .collect(),
        fields: parsed
            .class_data
            .values()
            .flat_map(|data| {
                data.static_fields
                    .iter()
                    .chain(data.instance_fields.iter())
                    .map(|field| field.field_idx)
            })
            .collect(),
    };
    let set = MultiDexSet::parse(vec![DexInput {
        name: "classes.dex".to_owned(),
        bytes: dex.clone(),
    }])
    .unwrap();
    let outputs = set
        .rewrite_selected(
            &MultiDexRewriteConfig {
                rename_selection: None,
                rename: Some(RenameConfig::default()),
                strip_metadata: true,
                conservative_cross_dex_reflection: true,
                flow: None,
                // Round 7 field (analyst A): `None` keeps the
                // pre-round-7 behaviour this test pins.
                reflection_allowlist: None,
                protected_asset_paths: std::collections::BTreeSet::new(),
            },
            &[selection],
        )
        .unwrap();
    let report = outputs[0].rename_report.as_ref().unwrap();
    assert!(!report.records.is_empty());
    let renamed = DexParser::parse(&outputs[0].bytes).unwrap();
    let mut inverse: BTreeMap<u32, String> = BTreeMap::new();
    for record in &report.records {
        inverse.insert(record.string_idx, record.old.clone());
    }
    let restored = DexWriter::patch_strings(&renamed, &inverse).unwrap();
    let reparsed = DexParser::parse(&restored).unwrap();
    let before: Vec<String> = parsed
        .strings
        .iter()
        .map(|string| string.value.clone())
        .collect();
    let after: Vec<String> = reparsed
        .strings
        .iter()
        .map(|string| string.value.clone())
        .collect();
    assert_eq!(
        after, before,
        "inverting the rename map must restore every string"
    );
}

#[test]
fn native_library_disables_rename_but_other_layers_still_run() {
    let directory = test_directory("native-guard");
    let input = directory.join("input.apk");
    let dex = common::build_test_dex("Lcom/test/A;", "run");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &dex),
            ("lib/arm64-v8a/libnexora_media.so", b"fake-native-library"),
        ],
    );
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .unwrap();
    assert_eq!(report.renamed_symbols, 0);
    let reason = report
        .rename_disabled_reason
        .expect("guard must record a reason");
    assert!(
        reason.contains("libnexora_media.so"),
        "reason must name the library found: {reason}"
    );
    let output = read_dex_from_apk(&staging, "classes.dex");
    assert!(
        dex_strings(&output)
            .iter()
            .any(|value| value == "Lcom/test/A;"),
        "with renaming disabled the class descriptor must survive untouched"
    );
    let reparsed = DexParser::parse(&output).unwrap();
    assert!(DexValidator::validate(&reparsed).is_ok());
    cleanup(&directory);
}

#[test]
fn strings_are_encoded_without_any_key_material() {
    let directory = test_directory("strings");
    let input = directory.join("input.apk");
    let dex = build_const_string_dex("secret-data");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &dex),
        ],
    );
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .unwrap();
    assert_eq!(report.strings_obfuscated, 1);
    assert_eq!(report.string_protection, "encoding-only");
    let output = read_dex_from_apk(&staging, "classes.dex");
    assert!(
        !output
            .windows(b"secret-data".len())
            .any(|window| window == b"secret-data"),
        "plaintext literal must not survive anywhere in the output DEX"
    );
    assert!(
        !dex_strings(&output)
            .iter()
            .any(|value| value == "secret-data"),
        "plaintext literal must not survive in the string table"
    );
    let reparsed = DexParser::parse(&output).unwrap();
    assert!(DexValidator::validate(&reparsed).is_ok());
    // The decode is inline: the method that loaded the literal still exists
    // and its code grew with the decoder.
    let code = reparsed.code_for_method(0).expect("method still has code");
    assert!(code.insns_size > 3, "decoder must have been emitted");
    cleanup(&directory);
}

#[test]
fn control_flow_is_flattened_on_a_multi_block_method() {
    let directory = test_directory("flow");
    let input = directory.join("input.apk");
    let dex = build_flow_dex();
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &dex),
        ],
    );
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .unwrap();
    assert_eq!(report.flattened_methods, 1);
    let output = read_dex_from_apk(&staging, "classes.dex");
    let reparsed = DexParser::parse(&output).unwrap();
    assert!(DexValidator::validate(&reparsed).is_ok());
    let code = reparsed.code_for_method(0).expect("method still has code");
    assert!(
        code.insns_size > 7,
        "flattened code must be longer than the original 7 units"
    );
    // Original block contents survive: both const/4 values are still in the
    // rewritten instruction stream.
    let units = &code.insns;
    assert!(units.contains(&0x0012), "const/4 v0, #0 lost");
    assert!(units.contains(&0x1012), "const/4 v0, #1 lost");
    assert!(units.contains(&0x2012), "const/4 v0, #2 lost");
    cleanup(&directory);
}

#[test]
fn embedded_asset_filename_is_renamed_and_content_untouched() {
    let directory = test_directory("assets");
    let input = directory.join("input.apk");
    let dex = build_const_string_dex("config.json");
    let asset_content = b"{\"mode\":\"demo\"}";
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &dex),
            ("assets/config.json", asset_content),
        ],
    );
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .unwrap();
    assert_eq!(report.assets_renamed.len(), 1);
    let renamed = &report.assets_renamed[0];
    assert_eq!(renamed.old_name, "assets/config.json");
    assert_ne!(renamed.new_name, "assets/config.json");
    assert!(renamed.new_name.starts_with("assets/"));
    assert!(renamed.new_name.ends_with(".json"));
    assert_eq!(
        report.strings_obfuscated, 0,
        "asset literal must be excluded from string encoding"
    );
    let final_directory = read_zip_directory(&staging).unwrap();
    assert!(
        !final_directory
            .entries
            .iter()
            .any(|entry| entry.name == "assets/config.json"),
        "old asset entry must be gone"
    );
    let entry = final_directory
        .entries
        .iter()
        .find(|entry| entry.name == renamed.new_name)
        .expect("renamed asset entry present");
    assert_eq!(
        read_decoded_entry(&staging, entry, 1_048_576).unwrap(),
        asset_content,
        "asset content must be byte-identical"
    );
    let output = read_dex_from_apk(&staging, "classes.dex");
    let strings = dex_strings(&output);
    assert!(
        !strings.iter().any(|value| value == "config.json"),
        "old asset filename must not survive in the DEX"
    );
    let reparsed = DexParser::parse(&output).unwrap();
    assert!(DexValidator::validate(&reparsed).is_ok());
    cleanup(&directory);
}

#[test]
fn protected_asset_is_excluded_from_production_asset_renaming() {
    // Phase F task 4 fix (Phase O run 47987786468): an asset the
    // engine selected for encryption is looked up by its ORIGINAL
    // zip path after staging, so the production asset renamer must
    // exclude it (with the reason recorded) while still renaming
    // other eligible assets.
    let directory = test_directory("protected-assets");
    let input = directory.join("input.apk");
    let dex = build_two_asset_dex();
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &dex),
            ("assets/secret-data.bin", b"top-secret-payload"),
            ("assets/config.json", b"{\"mode\":\"demo\"}"),
        ],
    );
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let config = MultiDexRewriteConfig {
        rename: Some(RenameConfig::default()),
        strip_metadata: true,
        protected_asset_paths: ["assets/secret-data.bin".to_owned()].into_iter().collect(),
        ..MultiDexRewriteConfig::default()
    };
    let (result, _retrace) = context.stage_dex_for_executor(&staging, &config).unwrap();
    assert_eq!(
        result.assets_renamed_count, 1,
        "only the unprotected asset may be renamed: {result:?}"
    );
    assert_eq!(
        result.asset_exclusions_by_reason.get("protected-asset"),
        Some(&1),
        "the protected exclusion must be recorded, not silent: {:?}",
        result.asset_exclusions_by_reason
    );
    let final_directory = read_zip_directory(&staging).unwrap();
    assert!(
        final_directory
            .entries
            .iter()
            .any(|entry| entry.name == "assets/secret-data.bin"),
        "protected asset must keep its original zip path"
    );
    assert!(
        !final_directory
            .entries
            .iter()
            .any(|entry| entry.name == "assets/config.json"),
        "unprotected asset must be renamed"
    );
    let output = read_dex_from_apk(&staging, "classes.dex");
    let strings = dex_strings(&output);
    assert!(
        strings.iter().any(|value| value == "secret-data.bin"),
        "protected asset literal must stay untouched in the DEX"
    );
    assert!(
        !strings.iter().any(|value| value == "config.json"),
        "renamed asset literal must be patched in the DEX"
    );
    cleanup(&directory);
}

#[test]
fn method_with_try_catch_is_skipped_not_corrupted() {
    let directory = test_directory("tries");
    let input = directory.join("input.apk");
    let dex = build_tries_dex();
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &dex),
        ],
    );
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .unwrap();
    assert_eq!(report.flattened_methods, 0);
    assert!(
        report.methods_skipped_for_flow >= 1,
        "the try/catch method must be counted as skipped"
    );
    let output = read_dex_from_apk(&staging, "classes.dex");
    let reparsed = DexParser::parse(&output).unwrap();
    assert!(DexValidator::validate(&reparsed).is_ok());
    let code = reparsed.code_for_method(0).expect("method still has code");
    assert_eq!(code.tries_size, 1, "try structure must survive untouched");
    assert_eq!(
        code.insns,
        vec![0x0012, 0x000e],
        "tried code must be byte-identical"
    );
    cleanup(&directory);
}

#[test]
fn non_ascii_string_is_encoded_and_round_trips() {
    // Phase F task 3: non-ASCII literals encode via UTF-16-unit XOR
    // (proven MUTF-8-safe in `strings.rs`: only the low 7 bits of
    // each unit change). The plaintext must leave the table and
    // some key byte 1..=127 must decode the stored value back to
    // the exact original — never a silently mangled literal.
    let directory = test_directory("non-ascii");
    let input = directory.join("input.apk");
    let dex = build_const_string_dex("données");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &dex),
        ],
    );
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .unwrap();
    assert_eq!(report.strings_obfuscated, 1);
    assert_eq!(report.string_protection, "encoding-only");
    let output = read_dex_from_apk(&staging, "classes.dex");
    let strings = dex_strings(&output);
    assert!(
        !strings.iter().any(|value| value == "données"),
        "non-ASCII plaintext must not survive in the string table"
    );
    let round_trips = strings.iter().any(|value| {
        (1u16..=127).any(|key| {
            String::from_utf16(
                &value
                    .encode_utf16()
                    .map(|unit| unit ^ key)
                    .collect::<Vec<u16>>(),
            )
            .is_ok_and(|decoded| decoded == "données")
        })
    });
    assert!(
        round_trips,
        "encoded value must decode back to the original; strings={strings:?}"
    );
    let reparsed = DexParser::parse(&output).unwrap();
    assert!(DexValidator::validate(&reparsed).is_ok());
    cleanup(&directory);
}

#[test]
fn malformed_annotations_disable_string_encoding_for_the_dex() {
    let directory = test_directory("annotations");
    let input = directory.join("input.apk");
    let mut dex = build_const_string_dex("secret-data");
    // Point annotations_off at the string-ids table: in-bounds for the
    // parser, but garbage as an annotation directory, so the string layer
    // must fail closed for this DEX instead of encoding anything.
    let class_defs_off = u32::from_le_bytes(dex[100..104].try_into().unwrap()) as usize;
    put_u32(&mut dex, class_defs_off + 20, 112);
    refresh_integrity(&mut dex).expect("refresh fixture integrity");
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &dex),
        ],
    );
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    // Round 3: the full emitter must inventory annotation directories to
    // relocalise them, so a garbage `annotations_off` is corrupt input
    // and the stage fails closed instead of running. (In round 2 the
    // append-only rewriter never touched annotation directories, so the
    // same garbage only disabled string encoding.) The transform must
    // refuse — never encode, rename or emit anything from a DEX whose
    // annotations cannot be parsed — and the refusal must name the
    // annotation directory, not fail for an unrelated reason.
    let error = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .expect_err("garbage annotations_off must fail closed");
    let message = format!("{error}");
    assert!(
        message.contains("annotation directory"),
        "fail-closed error must name the corrupt annotation directory, got: {message}"
    );
    assert!(
        !staging.exists(),
        "a refused transform must not leave a staging APK behind"
    );
    cleanup(&directory);
}

/// End-to-end `transform_dex` on the real Nexora Player 3.0.7 APK, gated
/// by `NEXORA_SHIELD_REAL_DEX` (same variable as the `shield-dex` gated
/// tests; a raw DEX is skipped here because the stage needs an APK).
/// This is the round-3 proof that the full pipeline — rename guard,
/// metadata strip, flow flattening, string encoding, repack — runs on a
/// real 6.8 MB DEX without corrupting it. Renaming stays disabled by the
/// native-library guard (this APK ships `.so` files); everything else
/// runs. The input APK is copied to a temp dir and only ever read.
#[test]
fn transform_dex_real_nexora_player_apk() {
    let Some(apk) = std::env::var_os("NEXORA_SHIELD_REAL_DEX").map(PathBuf::from) else {
        println!("skipped: NEXORA_SHIELD_REAL_DEX is not set");
        return;
    };
    let head = fs::read(&apk).expect("read real APK head");
    if head.starts_with(b"dex\n") {
        println!("skipped: NEXORA_SHIELD_REAL_DEX is a raw DEX, this test needs an APK");
        return;
    }
    assert!(
        head.starts_with(b"PK\x03\x04"),
        "NEXORA_SHIELD_REAL_DEX must be an APK or a raw DEX"
    );
    println!("NEXORA_SHIELD_REAL_DEX={}", apk.display());

    let directory = test_directory("real-nexora-player");
    let input = directory.join("input.apk");
    fs::copy(&apk, &input).expect("copy real APK to temp dir");
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .expect("transform_dex on the real Nexora Player APK");
    assert!(
        report.rename_disabled_reason.is_some(),
        "rename must stay disabled by the native-library guard, got: {:?}",
        report.rename_disabled_reason
    );
    assert!(
        report.flattened_methods > 0,
        "flow flattening rewrote no methods"
    );
    assert_eq!(report.output_sha256, sha256_file(&staging).unwrap());
    assert_eq!(report.string_protection, "encoding-only");

    // The 1 MB budget of `read_dex_from_apk` fits the synthetic
    // fixtures, not a real 9 MB transformed DEX.
    let output = {
        let directory = read_zip_directory(&staging).expect("read staged APK directory");
        let entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == "classes.dex")
            .expect("classes.dex in staged APK");
        read_decoded_entry(&staging, entry, 64 * 1024 * 1024).expect("read transformed classes.dex")
    };
    let reparsed = DexParser::parse(&output).expect("output DEX must re-parse");
    let _ = DexValidator::validate(&reparsed).expect("output DEX must validate");
    assert_eq!(reparsed.classes.len(), 7844, "class inventory changed");
    assert_eq!(reparsed.methods.len(), 41134, "method inventory changed");
    assert_eq!(reparsed.fields.len(), 29662, "field inventory changed");
    assert_eq!(reparsed.strings.len(), 31348, "string inventory changed");
    assert_eq!(
        reparsed.code_items.len(),
        33564,
        "code-item inventory changed"
    );
    println!(
        "transform_dex real APK OK: flattened={} strings_obfuscated={} renamed_symbols={} output={} bytes reason={:?}",
        report.flattened_methods,
        report.strings_obfuscated,
        report.renamed_symbols,
        output.len(),
        report.rename_disabled_reason
    );
    if let Some(out_dir) = std::env::var_os("NEXORA_SHIELD_REAL_DEX_OUT_DIR") {
        let dest = PathBuf::from(out_dir).join("transform_dex_staged.apk");
        fs::copy(&staging, &dest).expect("copy staged APK to output dir");
        println!("wrote staged APK to {}", dest.display());
    }
    cleanup(&directory);
}

// --- Round 7, R6.3 #13: shared member names -----------------------------

/// DEX 1 of the shared-name collision pair: class `Lcom/test/Text;`
/// defines a static method `concat`, while the same DEX also
/// references the framework `Ljava/lang/String;.concat` — both share
/// the one `"concat"` string ID. A third reference,
/// `Lcom/test/Other;.run`, lives in the second DEX, which routes the
/// rewrite through the linked planner (the single-unit pass would
/// merely skip the shared string).
fn build_shared_name_collision_dex() -> Vec<u8> {
    build_dex(
        &[
            "Lcom/test/Text;",
            "Ljava/lang/Object;",
            "V",
            "concat",
            "Text.java",
            "Ljava/lang/String;",
            "Lcom/test/Other;",
            "run",
        ],
        &[0, 1, 2, 5, 6],
        &[(2, 2, vec![])],
        &[(0, 0, 3), (3, 0, 3), (4, 0, 7)],
        0,
        1,
        4,
        0,
        0,
        &MethodCode {
            registers: 1,
            insns: vec![0x000e],
            tries: None,
        },
    )
}

/// DEX 2 of the pair: class `Lcom/test/Other;` defines `run`.
fn build_shared_name_other_dex() -> Vec<u8> {
    build_dex(
        &[
            "Lcom/test/Other;",
            "Ljava/lang/Object;",
            "V",
            "run",
            "Other.java",
        ],
        &[0, 1, 2],
        &[(2, 2, vec![])],
        &[(0, 0, 3)],
        0,
        1,
        4,
        0,
        0,
        &MethodCode {
            registers: 1,
            insns: vec![0x000e],
            tries: None,
        },
    )
}

fn write_shared_name_collision_apk(input: &Path) {
    write_stored_zip(
        input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &build_shared_name_collision_dex()),
            ("classes2.dex", &build_shared_name_other_dex()),
        ],
    );
}

fn shared_name_selection(set: &MultiDexSet) -> Vec<Selection> {
    set.units
        .iter()
        .map(|unit| nexora_shield_dex::SelectorResolver::resolve(&unit.dex, &[]).unwrap())
        .collect()
}

#[test]
fn shared_member_name_collision_still_rejected_by_the_planner() {
    // The planner's rule is untouched: a shared string ID cannot
    // carry both a renamed defined member and an untouched framework
    // reference. This pins the refusal itself; the tests below pin
    // the product's answer to it (rename off, other layers on).
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".to_owned(),
            bytes: build_shared_name_collision_dex(),
        },
        DexInput {
            name: "classes2.dex".to_owned(),
            bytes: build_shared_name_other_dex(),
        },
    ])
    .unwrap();
    let selected = shared_name_selection(&set);
    let error = set
        .rewrite_selected(
            &MultiDexRewriteConfig {
                rename_selection: None,
                rename: Some(RenameConfig::default()),
                strip_metadata: true,
                conservative_cross_dex_reflection: true,
                flow: None,
                reflection_allowlist: None,
                protected_asset_paths: std::collections::BTreeSet::new(),
            },
            &selected,
        )
        .expect_err("shared defined/framework name must refuse");
    assert!(
        error.to_string().contains("shared member string ID"),
        "planner must refuse on the shared member string ID: {error}"
    );
}

#[test]
fn shared_member_name_collision_protects_with_rename_off() {
    // The diagnostic lane pre-checks the collision in `decide_rename`
    // and protects with renaming disabled instead of failing the
    // whole transform. The colliding member is recorded in the
    // reason; the other layers still run (metadata is stripped).
    let directory = test_directory("shared-name-precheck");
    let input = directory.join("input.apk");
    write_shared_name_collision_apk(&input);
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .unwrap();
    assert_eq!(
        report.renamed_symbols, 0,
        "no symbol may be renamed once the collision disables renaming"
    );
    let reason = report
        .rename_disabled_reason
        .expect("the collision must be recorded as the rename-off reason");
    assert!(
        reason.contains("'concat'"),
        "reason must name the shared member: {reason}"
    );
    assert!(
        reason.contains("Ljava/lang/String;"),
        "reason must name the untouched framework reference: {reason}"
    );
    assert!(
        reason.contains("Lcom/test/Text;"),
        "reason must name the defined member that would be renamed: {reason}"
    );
    let first = read_dex_from_apk(&staging, "classes.dex");
    let strings = dex_strings(&first);
    assert!(
        strings.iter().any(|value| value == "concat"),
        "with renaming disabled the shared name must survive: {strings:?}"
    );
    assert!(
        strings.iter().any(|value| value == "Lcom/test/Text;"),
        "with renaming disabled the class descriptor must survive: {strings:?}"
    );
    let reparsed = DexParser::parse(&first).unwrap();
    assert!(DexValidator::validate(&reparsed).is_ok());
    cleanup(&directory);
}

#[test]
fn staging_retries_without_rename_on_shared_member_name() {
    // The production staging path does not consult `decide_rename`:
    // it runs the rewrite with renaming requested, the planner
    // refuses on the shared name, and staging retries once without
    // renaming instead of failing the whole protect. The retry reason
    // names the colliding member.
    let directory = test_directory("shared-name-retry");
    let input = directory.join("input.apk");
    write_shared_name_collision_apk(&input);
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let config = MultiDexRewriteConfig {
        rename_selection: None,
        rename: Some(RenameConfig {
            seed: 0x4e45_584f_5241_5348,
            ..RenameConfig::default()
        }),
        strip_metadata: true,
        conservative_cross_dex_reflection: true,
        flow: None,
        reflection_allowlist: None,
        protected_asset_paths: std::collections::BTreeSet::new(),
    };
    let (result, _retrace) = context.stage_dex_for_executor(&staging, &config).unwrap();
    assert_eq!(
        result.name_records, 0,
        "the retry must rename nothing: {result:?}"
    );
    assert!(
        result.changed_dex_units > 0,
        "the other layers must still change bytes (metadata stripping): {result:?}"
    );
    let reason = result
        .rename_disabled_reason
        .expect("the retry must record why renaming is off");
    assert!(
        reason.contains("'concat'"),
        "retry reason must name the shared member: {reason}"
    );
    assert!(
        reason.contains("Ljava/lang/String;"),
        "retry reason must name the untouched framework reference: {reason}"
    );
    let first = read_dex_from_apk(&staging, "classes.dex");
    let reparsed = DexParser::parse(&first).unwrap();
    assert!(DexValidator::validate(&reparsed).is_ok());
    cleanup(&directory);
}

// --- Grupo 4 (O3): selective control-flow obfuscation ---------------------

fn o3_config(selection: O3FlowSelection) -> MultiDexRewriteConfig {
    MultiDexRewriteConfig {
        rename: None,
        rename_selection: None,
        strip_metadata: true,
        conservative_cross_dex_reflection: true,
        flow: Some(FlowLayerConfig {
            seed: 0x51,
            flatten_control_flow: true,
            obfuscate_strings: false,
            excluded_methods: Vec::new(),
            o3: Some(selection),
        }),
        reflection_allowlist: None,
        protected_asset_paths: std::collections::BTreeSet::new(),
    }
}

fn stage_flow_apk(
    label: &str,
    selection: O3FlowSelection,
) -> (PathBuf, nexora_shield_core::StagedDexResult) {
    let directory = test_directory(label);
    let input = directory.join("input.apk");
    let dex = build_flow_dex();
    write_stored_zip(
        &input,
        &[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &dex),
        ],
    );
    let context = context_for(&input, &directory);
    let staging = directory.join("staging.apk");
    let (result, _retrace) = context
        .stage_dex_for_executor(&staging, &o3_config(selection))
        .unwrap();
    (directory, result)
}

#[test]
fn o3_marked_only_flattens_exactly_the_marked_function() {
    let (directory, result) = stage_flow_apk(
        "o3-marked",
        O3FlowSelection {
            mode: O3Mode::MarkedOnly,
            functions: [
                "com.test.F.branch".to_owned(),
                "com.test.F.missing".to_owned(),
            ]
            .into_iter()
            .collect(),
            v1_functions: std::collections::BTreeSet::new(),
        },
    );
    assert_eq!(result.o3.mode.as_deref(), Some("marked_only"));
    assert_eq!(result.o3.flattened, ["com.test.F.branch"]);
    assert_eq!(result.o3.opaque_predicates, 1);
    assert_eq!(result.o3.marked_not_found, ["com.test.F.missing"]);
    assert!(result.o3.refused.is_empty(), "{:?}", result.o3.refused);
    assert_eq!(result.flattened_methods, 1);
    cleanup(&directory);
}

#[test]
fn o3_marked_only_leaves_unmarked_methods_untouched() {
    let (directory, result) = stage_flow_apk(
        "o3-unmarked",
        O3FlowSelection {
            mode: O3Mode::MarkedOnly,
            functions: ["com.test.F.other".to_owned()].into_iter().collect(),
            v1_functions: std::collections::BTreeSet::new(),
        },
    );
    assert!(result.o3.flattened.is_empty());
    assert_eq!(result.o3.opaque_predicates, 0);
    assert_eq!(result.o3.marked_not_found, ["com.test.F.other"]);
    assert_eq!(result.flattened_methods, 0);
    assert!(result.o3.not_applied_reason.is_some());
    cleanup(&directory);
}

#[test]
fn o3_all_eligible_excludes_v1_marked_functions() {
    // Maximum shape: flatten eligible methods, but a V1-marked
    // function must never receive O3 (plan §2.3) — excluded at
    // transform time and recorded, even though the preset
    // would flatten it.
    let (directory, result) = stage_flow_apk(
        "o3-v1-excluded",
        O3FlowSelection {
            mode: O3Mode::AllEligible,
            functions: std::collections::BTreeSet::new(),
            v1_functions: ["com.test.F.branch".to_owned()].into_iter().collect(),
        },
    );
    assert_eq!(result.o3.mode.as_deref(), Some("all_eligible"));
    assert!(result.o3.flattened.is_empty());
    assert_eq!(result.o3.excluded_v1, ["com.test.F.branch"]);
    assert_eq!(result.flattened_methods, 0);
    assert!(result.o3.not_applied_reason.is_some());
    cleanup(&directory);
}
