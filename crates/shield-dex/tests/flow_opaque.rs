//! Grupo 4 (O3): opaque predicates + false branches for
//! explicitly marked functions.
//!
//! The predicate is the identity `x(x+1) & 1 == 0` (always
//! even, including under int overflow), emitted at method
//! entry with two dedicated temporaries above the original
//! frame: control always reaches the real body with every
//! original register untouched, and the false branch (a
//! const + goto) is verifier-valid but never executed. A
//! marked method that fails the register-type guard is
//! refused whole — predicate included — and keeps its body.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used
)]

use nexora_shield_dex::{
    assess_method, rewrite_method, ClassData, ClassDef, CodeItem, DexFile, DexHeader, DexString,
    EncodedMethod, FlowConfig, Instruction, MethodId, ProtoId, StringObfuscationPlan, TypeId,
    ACC_STATIC, DEX_ENDIAN_CONSTANT,
};

/// One bare instruction for a hand-built test method.
fn test_insn(offset: u32, opcode: u8, width: u32) -> Instruction {
    Instruction {
        offset,
        opcode,
        width,
        pseudo: None,
        branch_targets: vec![],
        reference: None,
        secondary_reference: None,
    }
}

/// Minimal in-memory DEX holding a single method, so `rewrite_method`
/// tests can exercise a real proto (parameter types) and access flags
/// without assembling smali. `params` are the declared parameter type
/// descriptors in order; a non-static method additionally has an
/// implicit `this` parameter. The caller supplies the register frame
/// and the raw instructions.
#[allow(clippy::too_many_arguments)]
fn dex_with_method(
    params: &[&str],
    return_type: &str,
    static_method: bool,
    registers_size: u16,
    ins_size: u16,
    insns: Vec<u16>,
    instructions: Vec<Instruction>,
) -> DexFile {
    let mut string_values: Vec<&str> = vec!["Ltest/Probe;", "sum", "III", "Ljava/lang/Object;"];
    for descriptor in params.iter().chain(std::iter::once(&return_type)) {
        if !string_values.contains(descriptor) {
            string_values.push(descriptor);
        }
    }
    let string_idx = |value: &str| -> u32 {
        match string_values.iter().position(|entry| *entry == value) {
            Some(position) => position as u32,
            None => panic!("test DEX is missing string {value}"),
        }
    };
    let strings: Vec<DexString> = string_values
        .iter()
        .map(|value| DexString {
            value: (*value).to_owned(),
            data_offset: 0,
            data_start: 0,
            byte_len: value.len() as u32,
            utf16_len: value.len() as u32,
        })
        .collect();
    let type_descriptors = ["Ltest/Probe;", "Ljava/lang/Object;"]
        .into_iter()
        .chain(params.iter().copied())
        .chain(std::iter::once(return_type))
        .collect::<Vec<&str>>();
    let types: Vec<TypeId> = type_descriptors
        .iter()
        .map(|descriptor| TypeId {
            descriptor_idx: string_idx(descriptor),
        })
        .collect();
    let type_idx = |descriptor: &str| -> u16 {
        match type_descriptors
            .iter()
            .position(|entry| *entry == descriptor)
        {
            Some(position) => position as u16,
            None => panic!("test DEX is missing type {descriptor}"),
        }
    };
    let class_idx = type_idx("Ltest/Probe;");
    let proto = ProtoId {
        shorty_idx: string_idx("III"),
        return_type_idx: u32::from(type_idx(return_type)),
        parameters_off: 0,
        parameters: params
            .iter()
            .map(|descriptor| type_idx(descriptor))
            .collect(),
    };
    let header = DexHeader {
        version: "035".to_owned(),
        checksum: 0,
        signature: [0; 20],
        file_size: 0,
        header_size: 0x70,
        endian_tag: DEX_ENDIAN_CONSTANT,
        link_size: 0,
        link_off: 0,
        map_off: 0,
        string_ids_size: strings.len() as u32,
        string_ids_off: 0,
        type_ids_size: types.len() as u32,
        type_ids_off: 0,
        proto_ids_size: 1,
        proto_ids_off: 0,
        field_ids_size: 0,
        field_ids_off: 0,
        method_ids_size: 1,
        method_ids_off: 0,
        class_defs_size: 1,
        class_defs_off: 0,
        data_size: 0,
        data_off: 0,
    };
    let code = CodeItem {
        offset: 0,
        registers_size,
        ins_size,
        outs_size: 0,
        tries_size: 0,
        debug_info_off: 0,
        insns_size: insns.len() as u32,
        insns,
        instructions,
        tries: vec![],
        handlers: vec![],
    };
    DexFile {
        bytes: vec![],
        header,
        strings,
        types,
        protos: vec![proto],
        fields: vec![],
        methods: vec![MethodId {
            class_idx,
            proto_idx: 0,
            name_idx: string_idx("sum"),
        }],
        classes: vec![ClassDef {
            class_idx: u32::from(class_idx),
            access_flags: 0,
            superclass_idx: u32::from(type_idx("Ljava/lang/Object;")),
            interfaces_off: 0,
            source_file_idx: 0,
            annotations_off: 0,
            class_data_off: 0,
            static_values_off: 0,
        }],
        class_data: [(
            0,
            ClassData {
                static_fields: vec![],
                instance_fields: vec![],
                direct_methods: vec![EncodedMethod {
                    method_idx: 0,
                    access_flags: if static_method { ACC_STATIC } else { 0 },
                    code_off: 0,
                }],
                virtual_methods: vec![],
            },
        )]
        .into_iter()
        .collect(),
        code_items: [(0, code)].into_iter().collect(),
    }
}

fn marked_config() -> FlowConfig {
    FlowConfig {
        flatten: true,
        decode_strings: false,
        seed: 0x1234,
        opaque_predicates: true,
    }
}

/// The branching int-only control shape from `flow_typecheck`:
/// a marked method flattens AND carries the opaque sequence
/// between the entry moves and the dispatcher prologue.
#[test]
fn marked_method_flattens_with_opaque_predicate() {
    let dex = dex_with_method(
        &["I"],
        "I",
        false,
        3,
        2,
        vec![
            0x0012, 0x0038, 0x0005, 0x0090, 0x0202, 0x000f, 0x1212, 0x0090, 0x0202, 0x000f,
        ],
        vec![
            test_insn(0, 0x12, 1),
            Instruction {
                offset: 1,
                opcode: 0x38,
                width: 2,
                pseudo: None,
                branch_targets: vec![6],
                reference: None,
                secondary_reference: None,
            },
            test_insn(3, 0x90, 2),
            test_insn(5, 0x0f, 1),
            test_insn(6, 0x12, 1),
            test_insn(7, 0x90, 2),
            test_insn(9, 0x0f, 1),
        ],
    );
    let config = marked_config();
    let plan = StringObfuscationPlan::default();
    let (code, report) = rewrite_method(&dex, 0, &config, &plan).expect("rewrite");
    let code = code.expect("marked method is rewritten");
    assert!(report.flattened, "marked method flattens");
    assert_eq!(report.opaque_predicates, 1);
    // Entry moves first (this + int param), then the 15-unit
    // opaque sequence, then the dispatcher prologue.
    let insns = &code.insns;
    let seq = insns
        .windows(15)
        .find(|window| {
            window[4] & 0xff == 0x92 // mul-int
                && window[6] & 0xff == 0xd6 // and-int/lit8
                && window[8] & 0xff == 0x38 // if-eqz
                && window[9] == 7 // branch to the real body
                && window[12] & 0xff == 0x2a // goto/32 false branch
        })
        .expect("opaque sequence present");
    // The identity holds for the emitted immediate: x(x+1)
    // is even, so if-eqz is always taken.
    let x = i32::from(seq[1] as i16);
    let y = i32::from(seq[3] as i16);
    assert_eq!(y, i32::from((x as i16).wrapping_add(1)));
    assert_eq!((x.wrapping_mul(y)) & 1, 0, "predicate is identically true");
    // Original instructions survive in order.
    let original = [0x0012_u16, 0x0090, 0x0202, 0x000f];
    let mut cursor = 0;
    for word in insns {
        if cursor < original.len() && *word == original[cursor] {
            cursor += 1;
        }
    }
    assert_eq!(cursor, original.len(), "original words preserved");
}

/// A marked single-block method gets the predicate on the
/// linear path: no dispatcher, original body byte-identical
/// after the sequence.
#[test]
fn marked_single_block_method_gets_predicate_without_flattening() {
    let dex = dex_with_method(
        &[],
        "I",
        true,
        1,
        0,
        vec![0x7012, 0x000f], // const/4 v0, 7 ; return v0
        vec![test_insn(0, 0x12, 1), test_insn(1, 0x0f, 1)],
    );
    let config = marked_config();
    let plan = StringObfuscationPlan::default();
    let assessment = assess_method(&dex, 0, &config, &plan);
    assert!(assessment.rewritable, "single block + predicate rewrites");
    let (code, report) = rewrite_method(&dex, 0, &config, &plan).expect("rewrite");
    let code = code.expect("rewritten");
    assert!(!report.flattened);
    assert_eq!(report.opaque_predicates, 1);
    assert_eq!(code.insns.len(), 15 + 2);
    assert_eq!(&code.insns[15..], &[0x7012, 0x000f]);
}

/// The register-type guard still refuses a marked method
/// whose flattening would break verification — whole, with
/// no predicate emitted and the body untouched.
#[test]
fn marked_method_failing_type_guard_is_refused_whole() {
    let dex = dex_with_method(
        &["I"],
        "I",
        false,
        3,
        2,
        vec![
            0x0012, 0x2282, 0x0038, 0x0004, 0x0287, 0x000f, 0x1212, 0x0090, 0x0202, 0x000f,
        ],
        vec![
            test_insn(0, 0x12, 1),
            test_insn(1, 0x82, 1),
            Instruction {
                offset: 2,
                opcode: 0x38,
                width: 2,
                pseudo: None,
                branch_targets: vec![6],
                reference: None,
                secondary_reference: None,
            },
            test_insn(4, 0x87, 1),
            test_insn(5, 0x0f, 1),
            test_insn(6, 0x12, 1),
            test_insn(7, 0x90, 2),
            test_insn(9, 0x0f, 1),
        ],
    );
    let config = marked_config();
    let plan = StringObfuscationPlan::default();
    let assessment = assess_method(&dex, 0, &config, &plan);
    assert!(!assessment.rewritable);
    assert!(
        assessment
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("register types"),
        "refusal names register types: {:?}",
        assessment.reason
    );
    let (code, report) = rewrite_method(&dex, 0, &config, &plan).expect("rewrite");
    assert!(code.is_none(), "refused method keeps its body");
    assert_eq!(report.opaque_predicates, 0);
    assert!(!report.flattened);
}
