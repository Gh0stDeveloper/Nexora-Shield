//! Regression: control-flow flattening must not break register types.
//!
//! Flattening funnels every block through one packed-switch dispatcher,
//! so ART must merge register types from every block end plus the
//! method entry into a single dispatcher state, and every block starts
//! from that merged state. d8 routinely reuses a dead parameter
//! register as scratch of a different type — `MainActivity.rounded`
//! reuses its `int` fill parameter as a `float` (via `int-to-float`)
//! in the entry block and as an `int` (via `move-result`) in the
//! if-branch, and `MainActivity.makeButton` reuses an `int` parameter
//! as a reference in one branch and as an `int` in the other. The
//! original methods verify because ART tracks types flow-sensitively
//! along the original edges; the flattened methods do not, and ART
//! rejects the whole class with `VerifyError` at load time — the
//! real-fixture Maximum APK crashed at startup on Pedro's phone
//! (2026-12-11) while the Standard APK (no flattening) ran fine.
//!
//! These tests build minimal in-memory DEX files holding one method,
//! so the flow pass can be exercised against a real proto (parameter
//! types) and access flags without assembling smali. The shapes below
//! are the two crashing methods reduced to their essence, plus a
//! control that must still flatten.
#![allow(
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used
)]

use nexora_shield_dex::{
    assess_method, flatten_preserves_register_types, rewrite_method, ClassData, ClassDef, CodeItem,
    DexFile, DexHeader, DexString, EncodedMethod, FlowConfig, Instruction, MethodId, ProtoId,
    ReferenceKind, StringObfuscationPlan, TypeId, ACC_STATIC, DEX_ENDIAN_CONSTANT,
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

fn flatten_config() -> FlowConfig {
    FlowConfig {
        flatten: true,
        decode_strings: true,
        seed: 0x1234,
        opaque_predicates: false,
    }
}

/// The `rounded` shape: an instance method `m(I)I` (registers 3,
/// `this` at v1, the `int` parameter at v2) whose parameter register
/// is reused as a `float` in the entry block and as an `int` in the
/// else branch. The original verifies flow-sensitively; the
/// flattened version merges v2 to Conflict and ART rejects it.
///
/// ```text
///   const/4 v0, 0
///   int-to-float v2, v2        ; v2: Int -> Float
///   if-eqz v0, :else
///   float-to-int v0, v2        ; reads v2 as Float
///   return v0
/// :else
///   const/4 v2, 1              ; v2: Float -> Int
///   add-int v0, v2, v2         ; reads v2 as Int
///   return v0
/// ```
#[test]
fn flattening_a_method_that_reuses_a_parameter_as_float_is_refused() {
    let dex = dex_with_method(
        &["I"],
        "I",
        false,
        3,
        2,
        vec![
            0x0012, // const/4 v0, 0
            0x2282, // int-to-float v2, v2
            0x0038, 0x0004, // if-eqz v0, +4
            0x0287, // float-to-int v0, v2
            0x000f, // return v0
            0x1212, // const/4 v2, 1
            0x0090, 0x0202, // add-int v0, v2, v2
            0x000f, // return v0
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
    let config = flatten_config();
    let plan = StringObfuscationPlan::default();

    assert_eq!(
        flatten_preserves_register_types(&dex, 0),
        Ok(false),
        "the int/float parameter reuse must be unsafe to flatten"
    );
    let assessment = assess_method(&dex, 0, &config, &plan);
    assert!(!assessment.rewritable, "the method must be refused");
    assert!(
        assessment
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("register types"),
        "the refusal must name register types: {:?}",
        assessment.reason
    );
    let Ok((code, report)) = rewrite_method(&dex, 0, &config, &plan) else {
        panic!("rewrite of a refused method must return Ok, not Err");
    };
    assert!(code.is_none(), "a refused method returns no new code");
    assert!(
        report
            .skipped_reason
            .as_deref()
            .unwrap_or_default()
            .contains("register types"),
        "the report must carry the refusal reason: {:?}",
        report.skipped_reason
    );
}

/// Control for the `rounded` shape: the same branching structure
/// with the parameter staying an `int` everywhere. Flattening must
/// still happen — the check is conservative, not a blanket refusal.
#[test]
fn flattening_a_method_that_keeps_its_parameter_an_int_still_flattens() {
    let dex = dex_with_method(
        &["I"],
        "I",
        false,
        3,
        2,
        vec![
            0x0012, // const/4 v0, 0
            0x0038, 0x0005, // if-eqz v0, +5
            0x0090, 0x0202, // add-int v0, v2, v2
            0x000f, // return v0
            0x1212, // const/4 v2, 1
            0x0090, 0x0202, // add-int v0, v2, v2
            0x000f, // return v0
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
    let config = flatten_config();
    let plan = StringObfuscationPlan::default();

    assert_eq!(
        flatten_preserves_register_types(&dex, 0),
        Ok(true),
        "an int-only parameter must be safe to flatten"
    );
    let assessment = assess_method(&dex, 0, &config, &plan);
    assert!(assessment.rewritable, "the method must be rewritable");
    let Ok((code, report)) = rewrite_method(&dex, 0, &config, &plan) else {
        panic!("rewrite of a rewritable method must succeed");
    };
    let Some(code) = code else {
        panic!("a rewritable method returns new code");
    };
    assert!(report.flattened, "the method must be flattened");
    assert_eq!(code.registers_size, 11);
}

/// The `makeButton` shape: an instance method `m(I)V` (registers 3,
/// `this` at v1, the `int` parameter at v2) whose parameter register
/// is reused as a reference in one branch (`const-string`, standing
/// in for the `move-result-object` that loads the `Typeface`) and as
/// an `int` in the other. The original verifies flow-sensitively;
/// the flattened version merges v2 to Conflict and ART rejects it.
///
/// ```text
///   const/4 v0, 0
///   if-eqz v0, :else
///   const-string v2, "Ltest/Probe;"   ; v2: Int -> Ref
///   return-void
/// :else
///   add-int v0, v2, v2               ; reads v2 as Int
///   return-void
/// ```
#[test]
fn flattening_a_method_that_reuses_a_parameter_as_a_reference_is_refused() {
    let dex = dex_with_method(
        &["I"],
        "V",
        false,
        3,
        2,
        vec![
            0x0012, // const/4 v0, 0
            0x0038, 0x0005, // if-eqz v0, +5
            0x021a, 0x0000, // const-string v2, string@0
            0x000e, // return-void
            0x0090, 0x0202, // add-int v0, v2, v2
            0x000e, // return-void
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
            Instruction {
                offset: 3,
                opcode: 0x1a,
                width: 2,
                pseudo: None,
                branch_targets: vec![],
                reference: Some((ReferenceKind::String, 0)),
                secondary_reference: None,
            },
            test_insn(5, 0x0e, 1),
            test_insn(6, 0x90, 2),
            test_insn(8, 0x0e, 1),
        ],
    );
    let config = flatten_config();
    let plan = StringObfuscationPlan::default();

    assert_eq!(
        flatten_preserves_register_types(&dex, 0),
        Ok(false),
        "the int/reference parameter reuse must be unsafe to flatten"
    );
    let assessment = assess_method(&dex, 0, &config, &plan);
    assert!(!assessment.rewritable, "the method must be refused");
    assert!(
        assessment
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("register types"),
        "the refusal must name register types: {:?}",
        assessment.reason
    );
    let Ok((code, report)) = rewrite_method(&dex, 0, &config, &plan) else {
        panic!("rewrite of a refused method must return Ok, not Err");
    };
    assert!(code.is_none(), "a refused method returns no new code");
    assert!(
        report
            .skipped_reason
            .as_deref()
            .unwrap_or_default()
            .contains("register types"),
        "the report must carry the refusal reason: {:?}",
        report.skipped_reason
    );
}

/// The check must not fire when flattening is off: a linear
/// string-decoding rewrite of the `rounded` shape keeps the original
/// edges, so the register types stay flow-sensitive and valid.
#[test]
fn typecheck_does_not_block_linear_rewrites() {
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
    let config = FlowConfig {
        flatten: false,
        decode_strings: true,
        seed: 0x1234,
        opaque_predicates: false,
    };
    let plan = StringObfuscationPlan::default();
    let assessment = assess_method(&dex, 0, &config, &plan);
    // No string sites in this method, so the linear path skips it for
    // that reason — but never for register types.
    assert!(!assessment.rewritable);
    assert!(
        !assessment
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("register types"),
        "linear mode must not refuse on register types: {:?}",
        assessment.reason
    );
}
