//! F.20 regression: control-flow flattening must preserve a method's
//! parameters.
//!
//! DEX parameters are always the last `ins_size` registers of the frame,
//! so growing `registers_size` for the rewrite temporaries moves them up
//! — while the emitted body still addresses them at their original
//! indices. Without the entry moves `rewrite_method` emits, a flattened
//! method reads registers that were never written (null for references,
//! zero for primitives): `QA.assertDigest(String, String)` throws on its
//! first parameter use and `QA.assertSum(III)` silently validates zeros,
//! which is the boot step 10 `NEXORA_RUNTIME_UNEXPECTED_FAILURE` of
//! Phase O run 47475236396.
//!
//! These tests build a minimal in-memory DEX holding one method, so the
//! flow pass can be exercised against a real proto (parameter types) and
//! access flags without assembling smali.
#![allow(
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used
)]

use nexora_shield_dex::{
    rewrite_method, ClassData, ClassDef, CodeItem, DexFile, DexHeader, DexString, EncodedMethod,
    EncodedString, FlowConfig, Instruction, MethodFlowReport, MethodId, NewCode, ProtoId,
    ReferenceKind, StringObfuscationPlan, TypeId, ACC_STATIC, DEX_ENDIAN_CONSTANT,
};

/// Whether `needle` occurs in `haystack` in order (not necessarily
/// contiguously).
fn is_subsequence(haystack: &[u16], needle: &[u16]) -> bool {
    let mut cursor = 0_usize;
    for wanted in needle {
        match haystack[cursor..].iter().position(|unit| unit == wanted) {
            Some(found) => cursor += found + 1,
            None => return false,
        }
    }
    true
}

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

/// Rewrite the single method of a hand-built test DEX, failing the
/// test (instead of `expect`, which the workspace lints deny) when
/// the rewrite is refused or returns no new code.
fn rewrite_test_method(
    dex: &DexFile,
    config: &FlowConfig,
    plan: &StringObfuscationPlan,
) -> (NewCode, MethodFlowReport) {
    let Ok((code, report)) = rewrite_method(dex, 0, config, plan) else {
        panic!("rewrite of a straight-line method must succeed");
    };
    let Some(code) = code else {
        panic!("a rewritable method returns new code");
    };
    (code, report)
}

/// Minimal in-memory DEX holding a single method, so `rewrite_method`
/// tests can exercise a real proto (parameter types) and access flags
/// without assembling smali. `params` are the declared parameter type
/// descriptors in order; a non-static method additionally has an
/// implicit `this` parameter. The caller supplies the register frame
/// and the raw instructions.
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

/// F.20 regression: growing the register frame moves the parameter
/// registers to the top of the frame (DEX parameters are always the
/// last `ins_size` registers). The rewrite must copy each parameter
/// from its new slot back to its original slot before the body runs,
/// or the body reads uninitialized registers. This is the fixture's
/// `QA.assertDigest` shape: a static method whose parameters the
/// flattened body must still see.
#[test]
fn flattened_method_with_parameters_keeps_its_arguments() {
    // Static sum(II)I, registers 3, params at v1/v2. Two blocks so
    // the method is flattenable (a single block with no string site
    // is skipped by design):
    //   if-lt v1, v2, :done
    //   add-int v0, v1, v2 ; return v0
    // :done
    //   add-int v0, v2, v1 ; return v0
    let dex = dex_with_method(
        &["I", "I"],
        "I",
        true,
        3,
        2,
        vec![
            0x2135, 0x0005, 0x0090, 0x0201, 0x000f, 0x0090, 0x0102, 0x000f,
        ],
        vec![
            Instruction {
                offset: 0,
                opcode: 0x35,
                width: 2,
                pseudo: None,
                branch_targets: vec![5],
                reference: None,
                secondary_reference: None,
            },
            test_insn(2, 0x90, 2),
            test_insn(4, 0x0f, 1),
            test_insn(5, 0x90, 2),
            test_insn(7, 0x0f, 1),
        ],
    );
    let config = FlowConfig {
        flatten: true,
        decode_strings: true,
        seed: 0x1234,
        opaque_predicates: false,
    };
    let (code, report) = rewrite_test_method(&dex, &config, &StringObfuscationPlan::default());
    assert!(report.flattened, "the method must be flattened");
    // 3 locals + 6 rewrite temporaries + 2 moved parameters.
    assert_eq!(code.registers_size, 11);
    // Entry moves first: move/from16 v1, v9 ; move/from16 v2, v10.
    assert_eq!(&code.insns[..4], &[0x0102, 0x0009, 0x0202, 0x000a]);
    // The original body survives, reading the original slots.
    assert!(
        is_subsequence(&code.insns, &[0x0090, 0x0201, 0x000f]),
        "the original add-int/return must survive: {:?}",
        code.insns
    );
}

/// A reference parameter must be moved with `move-object/from16`,
/// not the plain move.
#[test]
fn flattened_method_with_reference_parameter_uses_move_object() {
    // Static id(Ljava/lang/String;)Ljava/lang/String;, registers 2,
    // param at v1. Three blocks so the method is flattenable. The
    // branch reads a const int local, not the reference parameter:
    // `if-eqz` on a reference would not verify in the original
    // (the flow type check refuses such methods, since ART would
    // reject the original too), and the test is about the parameter
    // move, not the branch condition.
    //   const/4 v0, 0
    //   if-eqz v0, :null
    //   return-object v1
    // :null
    //   return-object v1
    let dex = dex_with_method(
        &["Ljava/lang/String;"],
        "Ljava/lang/String;",
        true,
        2,
        1,
        vec![0x0012, 0x0038, 0x0003, 0x0111, 0x0111],
        vec![
            test_insn(0, 0x12, 1),
            Instruction {
                offset: 1,
                opcode: 0x38,
                width: 2,
                pseudo: None,
                branch_targets: vec![4],
                reference: None,
                secondary_reference: None,
            },
            test_insn(3, 0x11, 1),
            test_insn(4, 0x11, 1),
        ],
    );
    let config = FlowConfig {
        flatten: true,
        decode_strings: true,
        seed: 0x1234,
        opaque_predicates: false,
    };
    let (code, report) = rewrite_test_method(&dex, &config, &StringObfuscationPlan::default());
    assert!(report.flattened);
    // 2 locals + 6 rewrite temporaries + 1 moved parameter.
    assert_eq!(code.registers_size, 9);
    // move-object/from16 v1, v8: opcode 0x08 in the low byte,
    // destination v1 in the high byte, source v8 in the next unit.
    assert_eq!(&code.insns[..2], &[0x0108, 0x0008]);
    assert!(
        is_subsequence(&code.insns, &[0x0111]),
        "the original return-object must survive: {:?}",
        code.insns
    );
}

/// A wide (long/double) parameter occupies two slots and must be
/// moved with `move-wide/from16`.
#[test]
fn flattened_method_with_wide_parameter_uses_move_wide() {
    // Static id(J)J, registers 3, long param at v1/v2. Three blocks
    // so the method is flattenable. The branch reads a const int
    // local, not the long parameter: `if-eqz` on a wide low half
    // would not verify in the original (the flow type check refuses
    // such methods, since ART would reject the original too), and
    // the test is about the parameter move, not the branch condition.
    //   const/4 v0, 0
    //   if-eqz v0, :done
    //   return-wide v1
    // :done
    //   return-wide v1
    let dex = dex_with_method(
        &["J"],
        "J",
        true,
        3,
        2,
        vec![0x0012, 0x0038, 0x0003, 0x0110, 0x0110],
        vec![
            test_insn(0, 0x12, 1),
            Instruction {
                offset: 1,
                opcode: 0x38,
                width: 2,
                pseudo: None,
                branch_targets: vec![4],
                reference: None,
                secondary_reference: None,
            },
            test_insn(3, 0x10, 1),
            test_insn(4, 0x10, 1),
        ],
    );
    let config = FlowConfig {
        flatten: true,
        decode_strings: true,
        seed: 0x1234,
        opaque_predicates: false,
    };
    let (code, report) = rewrite_test_method(&dex, &config, &StringObfuscationPlan::default());
    assert!(report.flattened);
    // 3 locals + 6 rewrite temporaries + 2 moved parameter slots.
    assert_eq!(code.registers_size, 11);
    // move-wide/from16 v1, v9: opcode 0x05 in the low byte,
    // destination v1 in the high byte, source v9 in the next unit.
    assert_eq!(&code.insns[..2], &[0x0105, 0x0009]);
    assert!(
        is_subsequence(&code.insns, &[0x0110]),
        "the original return-wide must survive: {:?}",
        code.insns
    );
}

/// An instance method's implicit `this` is a parameter too: it sits
/// in the frame's last `ins_size` registers and moves with them.
#[test]
fn flattened_instance_method_keeps_this_and_arguments() {
    // Instance add(II)I, registers 4, this at v1, params at v2/v3.
    // Two blocks so the method is flattenable:
    //   if-lt v2, v3, :done
    //   add-int v0, v2, v3 ; return v0
    // :done
    //   add-int v0, v3, v2 ; return v0
    let dex = dex_with_method(
        &["I", "I"],
        "I",
        false,
        4,
        3,
        vec![
            0x3235, 0x0005, 0x0090, 0x0302, 0x000f, 0x0090, 0x0203, 0x000f,
        ],
        vec![
            Instruction {
                offset: 0,
                opcode: 0x35,
                width: 2,
                pseudo: None,
                branch_targets: vec![5],
                reference: None,
                secondary_reference: None,
            },
            test_insn(2, 0x90, 2),
            test_insn(4, 0x0f, 1),
            test_insn(5, 0x90, 2),
            test_insn(7, 0x0f, 1),
        ],
    );
    let config = FlowConfig {
        flatten: true,
        decode_strings: true,
        seed: 0x1234,
        opaque_predicates: false,
    };
    let (code, report) = rewrite_test_method(&dex, &config, &StringObfuscationPlan::default());
    assert!(report.flattened);
    // 4 locals + 6 rewrite temporaries + 3 moved parameters.
    assert_eq!(code.registers_size, 13);
    // move-object/from16 v1, v10 ; move/from16 v2, v11 ;
    // move/from16 v3, v12 (opcode in the low byte, destination in
    // the high byte, source in the next unit).
    assert_eq!(
        &code.insns[..6],
        &[0x0108, 0x000a, 0x0202, 0x000b, 0x0302, 0x000c]
    );
    assert!(
        is_subsequence(&code.insns, &[0x0090, 0x0302, 0x000f]),
        "the original add-int/return must survive: {:?}",
        code.insns
    );
}

/// The linear (unflattened) path grows the frame the same way when
/// string decoding is on, so it needs the same entry moves.
#[test]
fn linear_method_with_parameters_keeps_its_arguments() {
    // Static echo(Ljava/lang/String;)Ljava/lang/String;, registers 3,
    // param at v2: const-string v0, "Ljava/lang/String;" ;
    // return-object v2. The literal is a planned decode site so the
    // method is rewritable in linear mode; the minimal DEX has no
    // [C / String.<init>([C)V prerequisites, so the literal stays
    // verbatim and only the frame growth is exercised.
    let string_idx = 4_u32;
    let dex = dex_with_method(
        &["Ljava/lang/String;"],
        "Ljava/lang/String;",
        true,
        3,
        1,
        vec![0x001a, 0x0004, 0x0211],
        vec![
            Instruction {
                offset: 0,
                opcode: 0x1a,
                width: 2,
                pseudo: None,
                branch_targets: vec![],
                reference: Some((ReferenceKind::String, 4)),
                secondary_reference: None,
            },
            test_insn(2, 0x11, 1),
        ],
    );
    let mut plan = StringObfuscationPlan {
        available: true,
        ..StringObfuscationPlan::default()
    };
    plan.encodings.insert(
        string_idx,
        EncodedString {
            key: 0x5a,
            encoded: "hi".to_owned(),
        },
    );
    let config = FlowConfig {
        flatten: false,
        decode_strings: true,
        seed: 0x1234,
        opaque_predicates: false,
    };
    let (code, report) = rewrite_test_method(&dex, &config, &plan);
    assert!(!report.flattened, "the method must stay linear");
    // 3 locals + 5 decode temporaries + 1 moved parameter.
    assert_eq!(code.registers_size, 9);
    // move-object/from16 v2, v8: opcode 0x08 in the low byte,
    // destination v2 in the high byte, source v8 in the next unit.
    assert_eq!(&code.insns[..2], &[0x0208, 0x0008]);
    assert!(
        is_subsequence(&code.insns, &[0x0211]),
        "the original return-object must survive: {:?}",
        code.insns
    );
}
