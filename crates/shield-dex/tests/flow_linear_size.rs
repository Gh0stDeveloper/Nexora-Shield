//! Regression: the linear (non-flattening) rewrite path must refuse
//! a method whose inline string decoding would exceed the
//! branch-offset limit at assessment time, before the string plan
//! is rebuilt against the rewrite set.
//!
//! `GhostNexoraVPN` 1.0.84 (Standard/Hardened profiles, which decode
//! strings without flattening) carries two `<clinit>` string tables
//! with 248/262 planned `const-string` sites; expanding them inline
//! grows each method to ~62-68k code units, past the 32,767 limit.
//! The linear assessment had no size check, so the methods entered
//! the rewrite set, their literals were encoded in the plan, and
//! only `rewrite_method`'s post-emission check refused them —
//! leaving encoded strings loaded by untouched `const-string`
//! sites, which failed the whole DEX transform verification
//! ("encoded string is still loaded by a const-string") instead of
//! simply leaving those methods and literals alone.
#![allow(
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used
)]

use nexora_shield_dex::{
    assess_method, rewrite_method, ClassData, ClassDef, CodeItem, DexFile, DexHeader, DexString,
    EncodedMethod, EncodedString, FlowConfig, Instruction, MethodId, ProtoId, ReferenceKind,
    StringObfuscationPlan, TypeId, ACC_STATIC, DEX_ENDIAN_CONSTANT,
};

/// Minimal in-memory DEX holding one static no-arg method whose body
/// is `sites` loads of string index 0 followed by `return-void`.
fn dex_with_const_string_sites(sites: usize) -> DexFile {
    let strings: Vec<DexString> = ["Ltest/Probe;", "clinit", "V", "Ljava/lang/Object;"]
        .iter()
        .map(|value| DexString {
            value: (*value).to_owned(),
            data_offset: 0,
            data_start: 0,
            byte_len: value.len() as u32,
            utf16_len: value.len() as u32,
        })
        .collect();
    let types: Vec<TypeId> = [0_u32, 3, 2]
        .iter()
        .map(|descriptor_idx| TypeId {
            descriptor_idx: *descriptor_idx,
        })
        .collect();
    let mut insns: Vec<u16> = Vec::new();
    let mut instructions: Vec<Instruction> = Vec::new();
    for site in 0..sites {
        let offset = (site * 2) as u32;
        insns.extend_from_slice(&[0x001a, 0x0000]);
        instructions.push(Instruction {
            offset,
            opcode: 0x1a,
            width: 2,
            pseudo: None,
            branch_targets: vec![],
            reference: Some((ReferenceKind::String, 0)),
            secondary_reference: None,
        });
    }
    insns.push(0x000e);
    instructions.push(Instruction {
        offset: (sites * 2) as u32,
        opcode: 0x0e,
        width: 1,
        pseudo: None,
        branch_targets: vec![],
        reference: None,
        secondary_reference: None,
    });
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
        registers_size: 4,
        ins_size: 0,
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
        protos: vec![ProtoId {
            shorty_idx: 2,
            return_type_idx: 2,
            parameters_off: 0,
            parameters: vec![],
        }],
        fields: vec![],
        methods: vec![MethodId {
            class_idx: 0,
            proto_idx: 0,
            name_idx: 1,
        }],
        classes: vec![ClassDef {
            class_idx: 0,
            access_flags: 0,
            superclass_idx: 1,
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
                    access_flags: ACC_STATIC,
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

/// A plan encoding string 0 as a 128-unit literal (the inline-decode
/// cap): each site expands to at most `22 + 8 * 128 = 1046` units.
fn plan_with_long_literal() -> StringObfuscationPlan {
    let mut plan = StringObfuscationPlan {
        available: true,
        ..StringObfuscationPlan::default()
    };
    plan.encodings.insert(
        0,
        EncodedString {
            key: 0x5a,
            encoded: "x".repeat(128),
        },
    );
    plan
}

fn linear_config() -> FlowConfig {
    FlowConfig {
        flatten: false,
        decode_strings: true,
        seed: 0x5eed,
        opaque_predicates: false,
    }
}

#[test]
fn linear_assessment_refuses_a_method_whose_decoding_exceeds_the_limit() {
    // 40 sites * 1046 units of expansion is far past 32,767, even
    // though the original body is 81 units.
    let dex = dex_with_const_string_sites(40);
    let plan = plan_with_long_literal();
    let assessment = assess_method(&dex, 0, &linear_config(), &plan);
    assert!(
        !assessment.rewritable,
        "a linear method that cannot emit within the limit must be refused at assessment"
    );
    assert_eq!(
        assessment.reason.as_deref(),
        Some("rewritten method would exceed the branch-offset limit")
    );
    assert_eq!(assessment.decode_sites, 40);
    // And the rewrite itself reports the same refusal with no code,
    // so the stage can rebuild the plan without this method's
    // literals instead of encoding them and failing verification.
    let (code, report) = rewrite_method(&dex, 0, &linear_config(), &plan)
        .unwrap_or_else(|error| panic!("rewrite must refuse cleanly, not error: {error}"));
    assert!(code.is_none());
    assert_eq!(
        report.skipped_reason.as_deref(),
        Some("rewritten method would exceed the branch-offset limit")
    );
}

#[test]
fn linear_assessment_still_accepts_a_method_within_the_limit() {
    let dex = dex_with_const_string_sites(2);
    let plan = plan_with_long_literal();
    let assessment = assess_method(&dex, 0, &linear_config(), &plan);
    assert!(
        assessment.rewritable,
        "a small linear method must stay rewritable: {:?}",
        assessment.reason
    );
    assert_eq!(assessment.decode_sites, 2);
}
