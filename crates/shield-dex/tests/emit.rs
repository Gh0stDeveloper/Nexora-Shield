//! Tests for the full DEX emitter (`emit.rs`): round-trips, renames,
//! code replacement (including the round-2 ULEB-width failure case),
//! fail-closed inputs, MUTF-8, map-list verification, and the real DEX.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

#[path = "common/real_dex_input.rs"]
mod real_dex_input;

use nexora_shield_dex::{
    emit_dex, refresh_integrity, verify_flow_rewrite, ClassData, DexParser, DexValidator,
    MethodFlowReport, NewCode, RewritePlan, StringObfuscationPlan, DEX_ENDIAN_CONSTANT,
    DEX_HEADER_SIZE,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Instant;

#[test]
fn emit_round_trip_minimal_preserves_structure() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse minimal DEX");
    let (out, report) = emit_dex(&dex, &RewritePlan::default()).expect("emit");
    assert_eq!(report.strings_rewritten, 0);
    assert_eq!(report.methods_rewritten, 0);
    assert_eq!(report.code_items, 1);
    assert_eq!(report.output_size, out.len());

    let reparsed = DexParser::parse(&out).expect("re-parse emitted DEX");
    DexValidator::validate(&reparsed).expect("validate emitted DEX");
    assert_eq!(reparsed.strings.len(), dex.strings.len());
    for (before, after) in dex.strings.iter().zip(reparsed.strings.iter()) {
        assert_eq!(before.value, after.value);
    }
    assert_eq!(reparsed.types, dex.types);
    assert_eq!(reparsed.protos.len(), dex.protos.len());
    for (before, after) in dex.protos.iter().zip(reparsed.protos.iter()) {
        assert_eq!(before.shorty_idx, after.shorty_idx);
        assert_eq!(before.return_type_idx, after.return_type_idx);
        assert_eq!(before.parameters, after.parameters);
    }
    assert_eq!(reparsed.fields, dex.fields);
    assert_eq!(reparsed.methods, dex.methods);
    assert_eq!(reparsed.classes.len(), dex.classes.len());
    assert_same_class_data(&dex, &reparsed);
    let before = dex.code_for_method(0).expect("original code");
    let after = reparsed.code_for_method(0).expect("emitted code");
    assert_eq!(before.insns, after.insns);
    assert_eq!(before.registers_size, after.registers_size);
    // The emitted file has a map_list; the fixture had none.
    assert_ne!(reparsed.header.map_off, 0);
}

#[test]
fn emit_round_trip_rich_preserves_annotations_debug_and_tries() {
    let bytes = build_rich_dex();
    let dex = DexParser::parse(&bytes).expect("parse rich DEX");
    let (out, report) = emit_dex(&dex, &RewritePlan::default()).expect("emit");
    assert_eq!(report.code_items, 2);

    let reparsed = DexParser::parse(&out).expect("re-parse emitted DEX");
    DexValidator::validate(&reparsed).expect("validate emitted DEX");
    assert_eq!(reparsed.strings.len(), 13);
    assert_ne!(reparsed.classes[0].annotations_off, 0);
    assert_ne!(reparsed.classes[0].static_values_off, 0);
    assert_ne!(reparsed.classes[0].interfaces_off, 0);

    // Method 0 keeps its try/catch handler and its debug info.
    let code0 = reparsed.code_for_method(0).expect("method 0 code");
    assert_eq!(code0.tries_size, 1);
    assert_eq!(code0.tries.len(), 1);
    assert_eq!(code0.handlers.len(), 1);
    assert_eq!(code0.handlers[0].catch_all_addr, Some(1));
    assert_ne!(code0.debug_info_off, 0);
    assert_eq!(code0.insns, vec![0x0012, 0x000e]);
    // Method 1 keeps its plain code.
    let code1 = reparsed.code_for_method(1).expect("method 1 code");
    assert_eq!(code1.tries_size, 0);
    assert_eq!(code1.debug_info_off, 0);
    assert_eq!(code1.insns, vec![0x000e]);

    // Map list: every section present, with the verified type codes
    // (code items are 0x2001, not 0x1002).
    let map = read_map(&out);
    let counts: BTreeMap<u16, u32> = map.iter().map(|(t, c, _)| (*t, *c)).collect();
    let expected: BTreeMap<u16, u32> = [
        (0x0000, 1),
        (0x0001, 13),
        (0x0002, 5),
        (0x0003, 1),
        (0x0004, 1),
        (0x0005, 2),
        (0x0006, 1),
        (0x1000, 1),
        (0x1001, 2),
        (0x1002, 1),
        (0x1003, 1),
        (0x2000, 1),
        (0x2001, 2),
        (0x2002, 13),
        (0x2003, 1),
        (0x2004, 1),
        (0x2005, 1),
        (0x2006, 1),
    ]
    .into_iter()
    .collect();
    assert_eq!(counts, expected);
    // Entries ordered by offset, strictly increasing.
    let offsets: Vec<u32> = map.iter().map(|(_, _, off)| *off).collect();
    let mut sorted = offsets.clone();
    sorted.sort_unstable();
    assert_eq!(offsets, sorted);
    assert_eq!(
        offsets.len(),
        offsets.iter().collect::<BTreeSet<_>>().len(),
        "map offsets must not repeat"
    );
}

#[test]
fn emit_code_replacement_preserves_unselected_tries() {
    let bytes = build_rich_dex();
    let dex = DexParser::parse(&bytes).expect("parse rich DEX");
    let mut plan = RewritePlan::default();
    plan.code.insert(
        1,
        NewCode {
            registers_size: 1,
            insns: vec![0x0000, 0x0000, 0x000e],
        },
    );
    let (out, report) = emit_dex(&dex, &plan).expect("emit");
    assert_eq!(report.methods_rewritten, 1);
    assert_eq!(report.code_items, 2);

    let reparsed = DexParser::parse(&out).expect("re-parse");
    DexValidator::validate(&reparsed).expect("validate");
    // Replaced method: new body, tries and debug info dropped (a NewCode
    // carries neither).
    let code1 = reparsed.code_for_method(1).expect("method 1 code");
    assert_eq!(code1.insns, vec![0x0000, 0x0000, 0x000e]);
    assert_eq!(code1.tries_size, 0);
    assert_eq!(code1.debug_info_off, 0);
    // Unselected method: tries, handlers and debug info copied whole.
    let code0 = reparsed.code_for_method(0).expect("method 0 code");
    assert_eq!(code0.insns, vec![0x0012, 0x000e]);
    assert_eq!(code0.tries_size, 1);
    assert_eq!(code0.handlers.len(), 1);
    assert_ne!(code0.debug_info_off, 0);
}

#[test]
fn verify_flow_rewrite_accepts_relocated_unselected_method() {
    // Regression test for the round-3 integration gap: `verify_flow_rewrite`
    // used to demand the exact `code_off` for unrewritten methods, so even
    // a no-change emission failed ("flow rewrite moved an unselected
    // method") because the emitter lays sections out canonically. The
    // verifier now compares code items by method (same registers, sizes,
    // insns, tries/handlers, debug-info presence), not by offset. The
    // same relocation tolerance applies to proto parameter lists
    // (`ProtoId.parameters_off` is a file offset, not content): the rename
    // below grows `string_data`, which moves the parameter type list.
    // The rich fixture has two methods: method 0 carries a try/catch and
    // debug info and stays unrewritten; only method 1 is replaced.
    let bytes = build_rich_dex();
    let dex = DexParser::parse(&bytes).expect("parse rich DEX");
    let mut plan = RewritePlan::default();
    plan.renames.insert(3, "runninglongername".to_owned());
    plan.code.insert(
        1,
        NewCode {
            registers_size: 1,
            insns: vec![0x0000, 0x0000, 0x000e],
        },
    );
    let (out, _) = emit_dex(&dex, &plan).expect("emit");
    let reparsed = DexParser::parse(&out).expect("re-parse");
    DexValidator::validate(&reparsed).expect("validate");
    // The unselected method really did move: relocation tolerance is
    // exercised here, not vacuous.
    let original_off = dex.code_for_method(0).expect("method 0 code").offset;
    let rebuilt_off = reparsed.code_for_method(0).expect("method 0 code").offset;
    assert_ne!(
        original_off, rebuilt_off,
        "fixture must relocate the unselected method's code item"
    );
    // The proto's parameter list moved too (string_data grew), while its
    // content stayed identical.
    assert_ne!(
        dex.protos[0].parameters_off, reparsed.protos[0].parameters_off,
        "fixture must relocate the proto parameter list"
    );
    assert_eq!(dex.protos[0].parameters, reparsed.protos[0].parameters);
    let reports = vec![
        MethodFlowReport {
            method_idx: 0,
            flattened: false,
            opaque_predicates: 0,
            strings_decoded: 0,
            blocks_before: 1,
            skipped_reason: Some("not selected for flow rewrite".to_owned()),
        },
        MethodFlowReport {
            method_idx: 1,
            flattened: false,
            opaque_predicates: 0,
            strings_decoded: 0,
            blocks_before: 1,
            skipped_reason: None,
        },
    ];
    let flow_plan = StringObfuscationPlan::default();
    let verified = verify_flow_rewrite(&dex, &reparsed, &reports, &flow_plan)
        .expect("relocation-tolerant flow verification");
    assert!(verified.blocks_after.contains_key(&1));
}

#[test]
fn emit_rename_shorter_and_longer_reparses() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse");
    let mut plan = RewritePlan::default();
    plan.renames.insert(3, "a".to_owned());
    plan.renames
        .insert(0, "Lcom/test/AVeryMuchLongerClassName;".to_owned());
    let (out, report) = emit_dex(&dex, &plan).expect("emit");
    assert_eq!(report.strings_rewritten, 2);

    let reparsed = DexParser::parse(&out).expect("re-parse");
    DexValidator::validate(&reparsed).expect("validate");
    assert_eq!(reparsed.method_name(0), Some("a"));
    assert_eq!(
        reparsed.type_descriptor(0),
        Some("Lcom/test/AVeryMuchLongerClassName;")
    );
    assert_eq!(reparsed.type_descriptor(1), Some("Ljava/lang/Object;"));
    assert_eq!(reparsed.string(2), Some("V"));
    assert_eq!(reparsed.string(4), Some("A.java"));
    assert_eq!(reparsed.methods.len(), dex.methods.len());
    assert_eq!(reparsed.classes.len(), dex.classes.len());
}

#[test]
fn emit_code_replacement_beyond_uleb3() {
    // The round-2 failure, exactly: the method's code lives past
    // 2_097_151 (the largest offset a 3-byte ULEB128 can hold), so the
    // old append-only rebuild refused it. The full emitter re-encodes
    // class_data, so the new code_off takes the 4-byte ULEB it needs.
    let bytes = build_big_dex();
    let dex = DexParser::parse(&bytes).expect("parse big DEX");
    let original_off = dex.encoded_method(0).expect("method 0").code_off;
    assert!(
        original_off > 2_097_151,
        "fixture code_off {original_off} must be past the 3-byte ULEB limit"
    );
    let mut plan = RewritePlan::default();
    plan.code.insert(
        0,
        NewCode {
            registers_size: 0,
            insns: vec![0x0000, 0x0000, 0x000e],
        },
    );
    let (out, _) = emit_dex(&dex, &plan).expect("emit");
    let reparsed = DexParser::parse(&out).expect("re-parse");
    DexValidator::validate(&reparsed).expect("validate");
    let code = reparsed.code_for_method(0).expect("method 0 code");
    assert_eq!(code.insns, vec![0x0000, 0x0000, 0x000e]);
    let new_off = reparsed.encoded_method(0).expect("method 0").code_off;
    assert!(
        new_off > 2_097_151,
        "emitted code_off {new_off} must still be past the 3-byte ULEB limit"
    );
}

#[test]
fn emit_rejects_version_039_and_later_but_accepts_038_without_unmodelled_sections() {
    // Phase F, task 2: `038` is modelled when the file carries no
    // call-site/method-handle sections (the map-list check in the
    // emitter still refuses those); `039`+ stay refused.
    for version in ["039", "040"] {
        let mut bytes = build_test_dex("Lcom/test/A;", "run");
        bytes[4..7].copy_from_slice(version.as_bytes());
        refresh_integrity(&mut bytes).expect("refresh fixture integrity");
        let dex = DexParser::parse(&bytes).expect("parse versioned DEX");
        assert_eq!(dex.header.version, version);
        let error = emit_dex(&dex, &RewritePlan::default()).expect_err("039+ must fail");
        assert!(
            error.to_string().contains(version),
            "error {error} must name the version"
        );
    }
    let mut bytes = build_test_dex("Lcom/test/A;", "run");
    bytes[4..7].copy_from_slice(b"038");
    refresh_integrity(&mut bytes).expect("refresh fixture integrity");
    let dex = DexParser::parse(&bytes).expect("parse 038 DEX");
    let (emitted, _) =
        emit_dex(&dex, &RewritePlan::default()).expect("038 without call sites emits");
    let reparsed = DexParser::parse(&emitted).expect("038 output re-parses");
    assert_eq!(reparsed.header.version, "038", "original version preserved");
}

#[test]
fn emit_rejects_linked_dex() {
    let mut bytes = build_test_dex("Lcom/test/A;", "run");
    put_u32(&mut bytes, 44, 8);
    put_u32(&mut bytes, 48, 0);
    refresh_integrity(&mut bytes).expect("refresh fixture integrity");
    let dex = DexParser::parse(&bytes).expect("parse linked DEX");
    assert_eq!(dex.header.link_size, 8);
    emit_dex(&dex, &RewritePlan::default()).expect_err("linked DEX must fail");
}

#[test]
fn emit_rejects_truncated_dex() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let truncated = &bytes[..bytes.len() / 2];
    DexParser::parse(truncated).expect_err("truncated DEX must fail to parse");
}

#[test]
fn emit_mutf8_nul_and_non_ascii_round_trip() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse");
    let renamed = "héllo\0wörld\u{1F600}";
    let mut plan = RewritePlan::default();
    plan.renames.insert(3, renamed.to_owned());
    plan.renames.insert(4, String::new());
    let (out, _) = emit_dex(&dex, &plan).expect("emit");
    let reparsed = DexParser::parse(&out).expect("re-parse");
    DexValidator::validate(&reparsed).expect("validate");
    assert_eq!(reparsed.method_name(0), Some(renamed));
    assert_eq!(reparsed.string(4), Some(""));
    // The NUL inside the string is encoded as 0xC0 0x80, never as a
    // bare 0x00 inside the string bytes (the terminator is the only
    // bare NUL of the item).
    let data = string_data_bytes(&out, &reparsed, 3);
    assert!(
        data.windows(2).any(|pair| pair == [0xc0, 0x80]),
        "MUTF-8 NUL must be 0xC0 0x80"
    );
    // 'é' (U+00E9) is a two-byte sequence, '😀' a surrogate pair of two
    // three-byte sequences.
    assert!(data.windows(2).any(|pair| pair == [0xc3, 0xa9]));
}

#[test]
fn emit_rejects_unknown_string_and_method() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse");
    let mut plan = RewritePlan::default();
    plan.renames.insert(99, "nope".to_owned());
    emit_dex(&dex, &plan).expect_err("unknown string must fail");

    let mut plan = RewritePlan::default();
    plan.code.insert(
        99,
        NewCode {
            registers_size: 0,
            insns: vec![0x000e],
        },
    );
    emit_dex(&dex, &plan).expect_err("unknown method must fail");
}

#[test]
#[allow(clippy::too_many_lines)]
fn emit_real_dex_round_trip_and_perf() {
    let Some(path) = real_dex_path() else {
        eprintln!("SKIP: real DEX not found (set NEXORA_SHIELD_REAL_DEX)");
        return;
    };
    // The path may be a raw DEX or an APK; the helper sniffs the magic.
    let bytes = real_dex_input::read_real_dex_input(&path);
    let dex = DexParser::parse(&bytes).expect("parse real DEX");
    DexValidator::validate(&dex).expect("validate real DEX");
    assert_eq!(dex.header.version, "037");
    assert_eq!(dex.classes.len(), 7844);
    assert_eq!(dex.methods.len(), 41134);
    assert_eq!(dex.strings.len(), 31348);

    let started = Instant::now();
    let (out, report) = emit_dex(&dex, &RewritePlan::default()).expect("emit real DEX");
    let elapsed = started.elapsed();
    eprintln!(
        "real DEX round-trip emit: {} ms for {} bytes, {} code items, {} map entries",
        elapsed.as_millis(),
        report.output_size,
        report.code_items,
        report.map_entries
    );
    assert!(
        elapsed.as_secs() < 30,
        "emit took {elapsed:?}, must take seconds not minutes"
    );

    let reparsed = DexParser::parse(&out).expect("re-parse emitted real DEX");
    DexValidator::validate(&reparsed).expect("validate emitted real DEX");
    assert_eq!(reparsed.classes.len(), dex.classes.len());
    assert_eq!(reparsed.methods.len(), dex.methods.len());
    assert_eq!(reparsed.strings.len(), dex.strings.len());
    assert_eq!(reparsed.code_items.len(), dex.code_items.len());
    for (before, after) in dex.strings.iter().zip(reparsed.strings.iter()) {
        assert_eq!(before.value, after.value);
    }

    // Second pass with a rename and a code replacement on the real DEX.
    let mut plan = RewritePlan::default();
    let used_by_tables: BTreeSet<u32> = dex
        .types
        .iter()
        .map(|type_id| type_id.descriptor_idx)
        .chain(dex.protos.iter().map(|proto| proto.shorty_idx))
        .chain(dex.fields.iter().map(|field| field.name_idx))
        .chain(
            dex.classes
                .iter()
                .filter(|class| class.source_file_idx != u32::MAX)
                .map(|class| class.source_file_idx),
        )
        .collect();
    let (rename_idx, old_name) = dex
        .methods
        .iter()
        .find_map(|method| {
            if used_by_tables.contains(&method.name_idx) {
                return None;
            }
            let name = dex.string(method.name_idx)?;
            if name.is_empty() || name.starts_with('<') {
                return None;
            }
            Some((method.name_idx, name.to_owned()))
        })
        .expect("a renamable method name");
    let new_name = format!("{old_name}RenamedByEmitTest");
    plan.renames.insert(rename_idx, new_name.clone());
    let (method_idx, original) = dex
        .class_data
        .values()
        .flat_map(ClassData::methods)
        .filter(|method| method.code_off != 0)
        .find_map(|method| {
            let code = dex.code_items.get(&method.code_off)?;
            if code.insns.is_empty() {
                None
            } else {
                Some((method.method_idx, code.clone()))
            }
        })
        .expect("a method with code");
    let mut replacement: Vec<u16> = vec![0x0000; original.insns.len() - 1];
    replacement.push(0x000e);
    plan.code.insert(
        method_idx,
        NewCode {
            registers_size: original.registers_size,
            insns: replacement.clone(),
        },
    );
    let started = Instant::now();
    let (out, _) = emit_dex(&dex, &plan).expect("emit real DEX with transforms");
    eprintln!(
        "real DEX emit with rename+code: {} ms",
        started.elapsed().as_millis()
    );
    let reparsed = DexParser::parse(&out).expect("re-parse transformed real DEX");
    DexValidator::validate(&reparsed).expect("validate transformed real DEX");
    assert_eq!(reparsed.string(rename_idx), Some(new_name.as_str()));
    assert_eq!(
        reparsed
            .code_for_method(method_idx)
            .expect("replaced code")
            .insns,
        replacement
    );
}

fn assert_same_class_data(before: &nexora_shield_dex::DexFile, after: &nexora_shield_dex::DexFile) {
    assert_eq!(before.class_data.len(), after.class_data.len());
    for (class_idx, before_data) in &before.class_data {
        let after_data = after.class_data.get(class_idx).expect("class data present");
        assert_eq!(before_data.static_fields, after_data.static_fields);
        assert_eq!(before_data.instance_fields, after_data.instance_fields);
        let before_methods: Vec<_> = before_data.methods().collect();
        let after_methods: Vec<_> = after_data.methods().collect();
        assert_eq!(before_methods.len(), after_methods.len());
        for (method_before, method_after) in before_methods.iter().zip(after_methods.iter()) {
            assert_eq!(method_before.method_idx, method_after.method_idx);
            assert_eq!(method_before.access_flags, method_after.access_flags);
            // code_off values move; only the has-code pattern must match.
            assert_eq!(method_before.code_off == 0, method_after.code_off == 0);
        }
    }
}

/// The real Nexora Player `classes.dex`, from the environment or from
/// the worktree layout relative to this crate.
fn real_dex_path() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("NEXORA_SHIELD_REAL_DEX") {
        let path = PathBuf::from(path);
        if path.exists() {
            return Some(path);
        }
        return None;
    }
    let candidate = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../work/nexora-player/unpacked_input/classes.dex");
    if candidate.exists() {
        Some(candidate)
    } else {
        None
    }
}

/// `(type, count, offset)` triples of the `map_list` in `bytes`.
fn read_map(bytes: &[u8]) -> Vec<(u16, u32, u32)> {
    let map_off = u32::from_le_bytes(bytes[52..56].try_into().unwrap()) as usize;
    let size = u32::from_le_bytes(bytes[map_off..map_off + 4].try_into().unwrap()) as usize;
    let mut entries = Vec::with_capacity(size);
    for index in 0..size {
        let at = map_off + 4 + index * 12;
        let item_type = u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
        let count = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
        let offset = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap());
        entries.push((item_type, count, offset));
    }
    entries
}

/// Raw bytes of one `string_data_item` in the emitted file.
fn string_data_bytes(bytes: &[u8], dex: &nexora_shield_dex::DexFile, string_idx: u32) -> Vec<u8> {
    let string = &dex.strings[string_idx as usize];
    let start = string.data_offset as usize;
    let end = string.data_start as usize + string.byte_len as usize + 1;
    bytes[start..end].to_vec()
}

// ---------------------------------------------------------------------------
// Fixture builders (minimal DEX files, built the same way as phase_b.rs).
// ---------------------------------------------------------------------------

fn build_test_dex(class_descriptor: &str, method_name: &str) -> Vec<u8> {
    let strings = [
        class_descriptor,
        "Ljava/lang/Object;",
        "V",
        method_name,
        "A.java",
    ];

    let string_ids_off = DEX_HEADER_SIZE;
    let type_ids_off = string_ids_off + len_u32(strings.len()) * 4;
    let proto_ids_off = type_ids_off + 3 * 4;
    let method_ids_off = proto_ids_off + 12;
    let class_defs_off = method_ids_off + 8;
    let data_off = class_defs_off + 32;

    let mut bytes = vec![0_u8; data_off as usize];
    let mut string_offsets = Vec::with_capacity(strings.len());

    for value in strings {
        string_offsets.push(len_u32(bytes.len()));
        write_uleb128(&mut bytes, len_u32(value.encode_utf16().count()));
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
    }

    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }

    let code_off = len_u32(bytes.len());
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 1);
    push_u16(&mut bytes, 0x000e);

    let class_data_off = len_u32(bytes.len());
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 1);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0x0009);
    write_uleb128(&mut bytes, code_off);

    let file_size = len_u32(bytes.len());
    bytes[0..8].copy_from_slice(b"dex\n035\0");
    put_u32(&mut bytes, 32, file_size);
    put_u32(&mut bytes, 36, DEX_HEADER_SIZE);
    put_u32(&mut bytes, 40, DEX_ENDIAN_CONSTANT);
    put_u32(&mut bytes, 44, 0);
    put_u32(&mut bytes, 48, 0);
    put_u32(&mut bytes, 52, 0);
    put_u32(&mut bytes, 56, len_u32(strings.len()));
    put_u32(&mut bytes, 60, string_ids_off);
    put_u32(&mut bytes, 64, 3);
    put_u32(&mut bytes, 68, type_ids_off);
    put_u32(&mut bytes, 72, 1);
    put_u32(&mut bytes, 76, proto_ids_off);
    put_u32(&mut bytes, 80, 0);
    put_u32(&mut bytes, 84, 0);
    put_u32(&mut bytes, 88, 1);
    put_u32(&mut bytes, 92, method_ids_off);
    put_u32(&mut bytes, 96, 1);
    put_u32(&mut bytes, 100, class_defs_off);
    put_u32(&mut bytes, 104, file_size - data_off);
    put_u32(&mut bytes, 108, data_off);

    for (index, offset) in string_offsets.iter().enumerate() {
        put_u32(&mut bytes, string_ids_off as usize + index * 4, *offset);
    }

    put_u32(&mut bytes, type_ids_off as usize, 0);
    put_u32(&mut bytes, type_ids_off as usize + 4, 1);
    put_u32(&mut bytes, type_ids_off as usize + 8, 2);

    put_u32(&mut bytes, proto_ids_off as usize, 2);
    put_u32(&mut bytes, proto_ids_off as usize + 4, 2);
    put_u32(&mut bytes, proto_ids_off as usize + 8, 0);

    put_u16(&mut bytes, method_ids_off as usize, 0);
    put_u16(&mut bytes, method_ids_off as usize + 2, 0);
    put_u32(&mut bytes, method_ids_off as usize + 4, 3);

    put_u32(&mut bytes, class_defs_off as usize, 0);
    put_u32(&mut bytes, class_defs_off as usize + 4, 1);
    put_u32(&mut bytes, class_defs_off as usize + 8, 1);
    put_u32(&mut bytes, class_defs_off as usize + 12, 0);
    put_u32(&mut bytes, class_defs_off as usize + 16, 4);
    put_u32(&mut bytes, class_defs_off as usize + 20, 0);
    put_u32(&mut bytes, class_defs_off as usize + 24, class_data_off);
    put_u32(&mut bytes, class_defs_off as usize + 28, 0);

    refresh_integrity(&mut bytes).expect("refresh fixture integrity");
    bytes
}

/// A DEX with a ~2.2 MB string, so the code item lives past `2_097_151`
/// (the largest offset a 3-byte ULEB128 can hold).
fn build_big_dex() -> Vec<u8> {
    let huge = "a".repeat(2_200_000);
    let strings = [
        "Lcom/test/A;",
        "Ljava/lang/Object;",
        "V",
        "run",
        "A.java",
        huge.as_str(),
    ];

    let string_ids_off = DEX_HEADER_SIZE;
    let type_ids_off = string_ids_off + len_u32(strings.len()) * 4;
    let proto_ids_off = type_ids_off + 3 * 4;
    let method_ids_off = proto_ids_off + 12;
    let class_defs_off = method_ids_off + 8;
    let data_off = class_defs_off + 32;

    let mut bytes = vec![0_u8; data_off as usize];
    let mut string_offsets = Vec::with_capacity(strings.len());
    for value in &strings {
        string_offsets.push(len_u32(bytes.len()));
        write_uleb128(&mut bytes, len_u32(value.encode_utf16().count()));
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
    }
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    let code_off = len_u32(bytes.len());
    assert!(code_off > 2_097_151, "fixture must clear the ULEB3 limit");
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 1);
    push_u16(&mut bytes, 0x000e);

    let class_data_off = len_u32(bytes.len());
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 1);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0x0009);
    write_uleb128(&mut bytes, code_off);

    let file_size = len_u32(bytes.len());
    bytes[0..8].copy_from_slice(b"dex\n035\0");
    put_u32(&mut bytes, 32, file_size);
    put_u32(&mut bytes, 36, DEX_HEADER_SIZE);
    put_u32(&mut bytes, 40, DEX_ENDIAN_CONSTANT);
    put_u32(&mut bytes, 44, 0);
    put_u32(&mut bytes, 48, 0);
    put_u32(&mut bytes, 52, 0);
    put_u32(&mut bytes, 56, len_u32(strings.len()));
    put_u32(&mut bytes, 60, string_ids_off);
    put_u32(&mut bytes, 64, 3);
    put_u32(&mut bytes, 68, type_ids_off);
    put_u32(&mut bytes, 72, 1);
    put_u32(&mut bytes, 76, proto_ids_off);
    put_u32(&mut bytes, 80, 0);
    put_u32(&mut bytes, 84, 0);
    put_u32(&mut bytes, 88, 1);
    put_u32(&mut bytes, 92, method_ids_off);
    put_u32(&mut bytes, 96, 1);
    put_u32(&mut bytes, 100, class_defs_off);
    put_u32(&mut bytes, 104, file_size - data_off);
    put_u32(&mut bytes, 108, data_off);
    for (index, offset) in string_offsets.iter().enumerate() {
        put_u32(&mut bytes, string_ids_off as usize + index * 4, *offset);
    }
    put_u32(&mut bytes, type_ids_off as usize, 0);
    put_u32(&mut bytes, type_ids_off as usize + 4, 1);
    put_u32(&mut bytes, type_ids_off as usize + 8, 2);
    put_u32(&mut bytes, proto_ids_off as usize, 2);
    put_u32(&mut bytes, proto_ids_off as usize + 4, 2);
    put_u32(&mut bytes, proto_ids_off as usize + 8, 0);
    put_u16(&mut bytes, method_ids_off as usize, 0);
    put_u16(&mut bytes, method_ids_off as usize + 2, 0);
    put_u32(&mut bytes, method_ids_off as usize + 4, 3);
    put_u32(&mut bytes, class_defs_off as usize, 0);
    put_u32(&mut bytes, class_defs_off as usize + 4, 1);
    put_u32(&mut bytes, class_defs_off as usize + 8, 1);
    put_u32(&mut bytes, class_defs_off as usize + 12, 0);
    put_u32(&mut bytes, class_defs_off as usize + 16, 4);
    put_u32(&mut bytes, class_defs_off as usize + 20, 0);
    put_u32(&mut bytes, class_defs_off as usize + 24, class_data_off);
    put_u32(&mut bytes, class_defs_off as usize + 28, 0);
    refresh_integrity(&mut bytes).expect("refresh fixture integrity");
    bytes
}

/// A DEX exercising every inventoried data section: proto parameters
/// and interface type lists, an annotation directory (class + method
/// annotations sharing one set item, plus a parameter ref list), a
/// static-values encoded array, debug info, and a try/catch handler.
#[allow(clippy::too_many_lines)]
fn build_rich_dex() -> Vec<u8> {
    // Strings: 0 class, 1 superclass, 2 "V", 3 "run", 4 "A.java",
    // 5 "I", 6 "VI", 7 "x", 8 annotation type, 9 "value", 10 "hello",
    // 11 "count", 12 "other".
    let strings = [
        "Lcom/test/A;",
        "Ljava/lang/Object;",
        "V",
        "run",
        "A.java",
        "I",
        "VI",
        "x",
        "Lcom/test/Anno;",
        "value",
        "hello",
        "count",
        "other",
    ];
    let string_ids_off = DEX_HEADER_SIZE;
    let type_ids_off = string_ids_off + len_u32(strings.len()) * 4;
    let proto_ids_off = type_ids_off + 5 * 4;
    let field_ids_off = proto_ids_off + 12;
    let method_ids_off = field_ids_off + 8;
    let class_defs_off = method_ids_off + 16;
    let data_off = class_defs_off + 32;

    let mut bytes = vec![0_u8; data_off as usize];
    let mut string_offsets = Vec::with_capacity(strings.len());
    for value in strings {
        string_offsets.push(len_u32(bytes.len()));
        write_uleb128(&mut bytes, len_u32(value.encode_utf16().count()));
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
    }

    let align4 = |bytes: &mut Vec<u8>| {
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
    };
    align4(&mut bytes);
    let params_off = len_u32(bytes.len());
    push_u32(&mut bytes, 1);
    push_u16(&mut bytes, 3);
    align4(&mut bytes);
    let interfaces_off = len_u32(bytes.len());
    push_u32(&mut bytes, 1);
    push_u16(&mut bytes, 1);

    // Annotation item: visibility BUILD, type 4, one member "value" = "hello".
    align4(&mut bytes);
    let ann_item_off = len_u32(bytes.len());
    bytes.push(0x00);
    write_uleb128(&mut bytes, 4);
    write_uleb128(&mut bytes, 1);
    write_uleb128(&mut bytes, 9);
    bytes.push(0x17);
    bytes.push(0x0a);
    // Annotation set with that one item.
    align4(&mut bytes);
    let set_item_off = len_u32(bytes.len());
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, ann_item_off);
    // Ref list with that one set.
    align4(&mut bytes);
    let ref_list_off = len_u32(bytes.len());
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, set_item_off);
    // Directory: class annotation = the set, one method annotation
    // (method 0, same set), one parameter annotation (method 0, ref list).
    align4(&mut bytes);
    let dir_off = len_u32(bytes.len());
    push_u32(&mut bytes, set_item_off);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, set_item_off);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, ref_list_off);

    // Encoded array: one string value ("hello").
    let array_off = len_u32(bytes.len());
    write_uleb128(&mut bytes, 1);
    bytes.push(0x17);
    bytes.push(0x0a);

    // Debug info: line 10, one parameter ("x"), prologue end, end.
    align4(&mut bytes);
    let debug_off = len_u32(bytes.len());
    write_uleb128(&mut bytes, 10);
    write_uleb128(&mut bytes, 1);
    write_uleb128(&mut bytes, 7);
    bytes.push(0x07);
    bytes.push(0x00);

    // Code item 0: const/4 v0, 0; return-void; one try, catch-all -> 1.
    align4(&mut bytes);
    let code0_off = len_u32(bytes.len());
    push_u16(&mut bytes, 1);
    push_u16(&mut bytes, 1);
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 1);
    push_u32(&mut bytes, debug_off);
    push_u32(&mut bytes, 2);
    push_u16(&mut bytes, 0x0012);
    push_u16(&mut bytes, 0x000e);
    push_u32(&mut bytes, 0);
    push_u16(&mut bytes, 1);
    push_u16(&mut bytes, 1);
    write_uleb128(&mut bytes, 1);
    bytes.push(0x00);
    write_uleb128(&mut bytes, 1);

    // Code item 1: plain return-void.
    align4(&mut bytes);
    let code1_off = len_u32(bytes.len());
    push_u16(&mut bytes, 1);
    push_u16(&mut bytes, 1);
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 1);
    push_u16(&mut bytes, 0x000e);

    // Class data: 1 static field, 0 instance, 2 direct methods.
    align4(&mut bytes);
    let class_data_off = len_u32(bytes.len());
    write_uleb128(&mut bytes, 1);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 2);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0x0009);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0x0009);
    write_uleb128(&mut bytes, code0_off);
    write_uleb128(&mut bytes, 1);
    write_uleb128(&mut bytes, 0x0009);
    write_uleb128(&mut bytes, code1_off);

    let file_size = len_u32(bytes.len());
    bytes[0..8].copy_from_slice(b"dex\n035\0");
    put_u32(&mut bytes, 32, file_size);
    put_u32(&mut bytes, 36, DEX_HEADER_SIZE);
    put_u32(&mut bytes, 40, DEX_ENDIAN_CONSTANT);
    put_u32(&mut bytes, 44, 0);
    put_u32(&mut bytes, 48, 0);
    put_u32(&mut bytes, 52, 0);
    put_u32(&mut bytes, 56, len_u32(strings.len()));
    put_u32(&mut bytes, 60, string_ids_off);
    put_u32(&mut bytes, 64, 5);
    put_u32(&mut bytes, 68, type_ids_off);
    put_u32(&mut bytes, 72, 1);
    put_u32(&mut bytes, 76, proto_ids_off);
    put_u32(&mut bytes, 80, 1);
    put_u32(&mut bytes, 84, field_ids_off);
    put_u32(&mut bytes, 88, 2);
    put_u32(&mut bytes, 92, method_ids_off);
    put_u32(&mut bytes, 96, 1);
    put_u32(&mut bytes, 100, class_defs_off);
    put_u32(&mut bytes, 104, file_size - data_off);
    put_u32(&mut bytes, 108, data_off);
    for (index, offset) in string_offsets.iter().enumerate() {
        put_u32(&mut bytes, string_ids_off as usize + index * 4, *offset);
    }
    for (index, string_index) in [0, 1, 2, 5, 8].iter().enumerate() {
        put_u32(&mut bytes, type_ids_off as usize + index * 4, *string_index);
    }
    put_u32(&mut bytes, proto_ids_off as usize, 6);
    put_u32(&mut bytes, proto_ids_off as usize + 4, 2);
    put_u32(&mut bytes, proto_ids_off as usize + 8, params_off);
    put_u16(&mut bytes, field_ids_off as usize, 0);
    put_u16(&mut bytes, field_ids_off as usize + 2, 3);
    put_u32(&mut bytes, field_ids_off as usize + 4, 11);
    put_u16(&mut bytes, method_ids_off as usize, 0);
    put_u16(&mut bytes, method_ids_off as usize + 2, 0);
    put_u32(&mut bytes, method_ids_off as usize + 4, 3);
    put_u16(&mut bytes, method_ids_off as usize + 8, 0);
    put_u16(&mut bytes, method_ids_off as usize + 10, 0);
    put_u32(&mut bytes, method_ids_off as usize + 12, 12);
    put_u32(&mut bytes, class_defs_off as usize, 0);
    put_u32(&mut bytes, class_defs_off as usize + 4, 1);
    put_u32(&mut bytes, class_defs_off as usize + 8, 1);
    put_u32(&mut bytes, class_defs_off as usize + 12, interfaces_off);
    put_u32(&mut bytes, class_defs_off as usize + 16, 4);
    put_u32(&mut bytes, class_defs_off as usize + 20, dir_off);
    put_u32(&mut bytes, class_defs_off as usize + 24, class_data_off);
    put_u32(&mut bytes, class_defs_off as usize + 28, array_off);

    refresh_integrity(&mut bytes).expect("refresh fixture integrity");
    bytes
}

fn len_u32(value: usize) -> u32 {
    u32::try_from(value).expect("fixture length fits u32")
}

fn write_uleb128(output: &mut Vec<u8>, mut value: u32) {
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

fn put_u16(output: &mut [u8], offset: usize, value: u16) {
    output[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(output: &mut [u8], offset: usize, value: u32) {
    output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
