#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used
)]

//! Regression tests for the Phase F task 2 selection bug found by
//! Phase O run 47978207033: an inventory-derived `rename_selection`
//! REPLACED the configured (shared) selection in
//! `MultiDexSet::rewrite_selected`, so an explicit configured
//! selector was silently ignored for renaming. The integrated
//! runtime test configures `selectors=[Ldev/nexora/runtime/Probe;]`
//! only, but every renamable own class (incl. the manifest
//! `MainActivity`) renamed anyway; restoring the original manifest
//! over the protected APK then named a class the DEX no longer had
//! (`ClassNotFoundException`, step 14 timeout).
//!
//! Fixed semantics: the effective rename selection is the per-unit
//! INTERSECTION of `rename_selection` and the shared `selected`.
//! `rename_selection=None` keeps the legacy behavior byte-identical;
//! a default-all shared selection makes the intersection a no-op.

use nexora_shield_dex::{
    refresh_integrity, DexInput, DexParser, DexValidator, MultiDexRewriteConfig, MultiDexSet,
    RenameConfig, Selection, Selector, SelectorKind, SelectorResolver, DEX_ENDIAN_CONSTANT,
    DEX_HEADER_SIZE,
};

#[test]
fn explicit_selection_intersects_inventory_rename_selection() {
    let bytes = build_two_class_dex();
    let set = MultiDexSet::parse(vec![DexInput {
        name: "classes.dex".into(),
        bytes,
    }])
    .expect("single-unit set");

    // Inventory selection: both classes renamable.
    let inventory = vec![SelectorResolver::resolve(&set.units[0].dex, &[]).expect("all")];
    assert_eq!(inventory[0].classes.len(), 2);
    // Configured selection: only class A.
    let only_a = Selector::new(SelectorKind::Any, "Lcom/test/A;", None).expect("selector");
    let selected =
        vec![
            SelectorResolver::resolve(&set.units[0].dex, std::slice::from_ref(&only_a))
                .expect("only A"),
        ];
    assert!(selected[0].classes.contains(&0));
    assert!(!selected[0].classes.contains(&1));

    let config = MultiDexRewriteConfig {
        rename: Some(RenameConfig::default()),
        strip_metadata: false,
        conservative_cross_dex_reflection: true,
        flow: None,
        reflection_allowlist: None,
        rename_selection: Some(inventory),
        protected_asset_paths: std::collections::BTreeSet::new(),
    };
    let outputs = set.rewrite_selected(&config, &selected).expect("rewrite");
    let renamed = DexParser::parse(&outputs[0].bytes).expect("parse output");
    let _ = DexValidator::validate(&renamed).expect("validate output");

    let desc_a = renamed
        .type_descriptor(renamed.classes[0].class_idx)
        .expect("A descriptor");
    let desc_b = renamed
        .type_descriptor(renamed.classes[1].class_idx)
        .expect("B descriptor");
    assert_ne!(desc_a, "Lcom/test/A;", "selected class A must rename");
    assert_eq!(
        desc_b, "Lcom/test/B;",
        "class B is in the inventory selection but NOT in the configured \
         selection: it must keep its original name (intersection semantics)"
    );
    let report = outputs[0].rename_report.as_ref().expect("rename report");
    assert!(
        report
            .records
            .iter()
            .all(|record| record.old != "Lcom/test/B;"),
        "no rename record may touch B: {:?}",
        report.records
    );
}

#[test]
fn explicit_selection_intersects_inventory_rename_selection_linked() {
    // Cross-DEX superclass reference forces the linked path.
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: build_test_dex_with_superclass("Lcom/test/Owner;", "run", "Ljava/lang/Object;"),
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: build_test_dex_with_superclass("Lcom/test/Child;", "go", "Lcom/test/Owner;"),
        },
    ])
    .expect("linked set");

    let inventory: Vec<Selection> = set
        .units
        .iter()
        .map(|unit| SelectorResolver::resolve(&unit.dex, &[]).expect("all"))
        .collect();
    // Configured selection: Owner only; nothing in unit 2.
    let selected = vec![inventory[0].clone(), Selection::default()];

    let config = MultiDexRewriteConfig {
        rename: Some(RenameConfig {
            rename_classes: true,
            rename_methods: false,
            rename_fields: false,
            ..RenameConfig::default()
        }),
        strip_metadata: false,
        conservative_cross_dex_reflection: true,
        flow: None,
        reflection_allowlist: None,
        rename_selection: Some(inventory),
        protected_asset_paths: std::collections::BTreeSet::new(),
    };
    let outputs = set
        .rewrite_selected(&config, &selected)
        .expect("linked rewrite");

    let owner = DexParser::parse(&outputs[0].bytes).expect("owner output");
    let child = DexParser::parse(&outputs[1].bytes).expect("child output");
    let renamed_owner = owner
        .type_descriptor(owner.classes[0].class_idx)
        .expect("owner descriptor");
    assert_ne!(
        renamed_owner, "Lcom/test/Owner;",
        "selected Owner must rename"
    );
    let child_desc = child
        .type_descriptor(child.classes[0].class_idx)
        .expect("child descriptor");
    assert_eq!(
        child_desc, "Lcom/test/Child;",
        "Child is inventory-renamable but not configured-selected: \
         its own class name must stay (intersection in the linked path)"
    );
    // The cross-DEX reference to the renamed Owner still updates.
    assert_eq!(
        child.type_descriptor(1),
        Some(renamed_owner),
        "child's Owner type reference must follow the Owner rename"
    );
}

#[test]
fn default_all_selection_keeps_inventory_rename_selection() {
    // No-op case: shared selection = default-all (empty selector
    // rules), so the intersection equals the inventory selection and
    // both classes rename, exactly as today.
    let bytes = build_two_class_dex();
    let set = MultiDexSet::parse(vec![DexInput {
        name: "classes.dex".into(),
        bytes,
    }])
    .expect("single-unit set");
    let inventory = vec![SelectorResolver::resolve(&set.units[0].dex, &[]).expect("all")];
    let selected = inventory.clone();

    let config = MultiDexRewriteConfig {
        rename: Some(RenameConfig::default()),
        strip_metadata: false,
        conservative_cross_dex_reflection: true,
        flow: None,
        reflection_allowlist: None,
        rename_selection: Some(inventory),
        protected_asset_paths: std::collections::BTreeSet::new(),
    };
    let outputs = set.rewrite_selected(&config, &selected).expect("rewrite");
    let renamed = DexParser::parse(&outputs[0].bytes).expect("parse output");
    assert_ne!(
        renamed.type_descriptor(renamed.classes[0].class_idx),
        Some("Lcom/test/A;")
    );
    assert_ne!(
        renamed.type_descriptor(renamed.classes[1].class_idx),
        Some("Lcom/test/B;"),
        "default-all configured selection must not restrict the inventory rename"
    );
}

/// Two classes (A, B), one method each, both extending Object.
/// String indices: 0=A, 1=B, 2=Object, 3=V, 4=runA, 5=runB, 6=A.java, 7=B.java.
/// Type indices: 0=A, 1=B, 2=Object, 3=V.
fn build_two_class_dex() -> Vec<u8> {
    let strings = [
        "Lcom/test/A;",
        "Lcom/test/B;",
        "Ljava/lang/Object;",
        "V",
        "runA",
        "runB",
        "A.java",
        "B.java",
    ];
    let string_ids_off = DEX_HEADER_SIZE;
    let type_ids_off = string_ids_off + len_u32(strings.len()) * 4;
    let proto_ids_off = type_ids_off + 4 * 4;
    let method_ids_off = proto_ids_off + 12;
    let class_defs_off = method_ids_off + 2 * 8;
    let data_off = class_defs_off + 2 * 32;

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

    let mut code_offs = Vec::new();
    for _ in 0..2 {
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        code_offs.push(len_u32(bytes.len()));
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, 1);
        push_u16(&mut bytes, 0x000e);
    }

    let mut class_data_offs = Vec::new();
    for (index, code_off) in code_offs.iter().enumerate() {
        class_data_offs.push(len_u32(bytes.len()));
        write_uleb128(&mut bytes, 0);
        write_uleb128(&mut bytes, 0);
        write_uleb128(&mut bytes, 1);
        write_uleb128(&mut bytes, 0);
        // method_idx_diff: 0 for the first method of each class_data
        // (each class_data encodes its own class's single method;
        // the diff is relative to the previous method in the same
        // class_data, starting from 0 — but method_ids are global,
        // so class B's method (id 1) needs diff 1).
        write_uleb128(&mut bytes, len_u32(index));
        write_uleb128(&mut bytes, 0x0009);
        write_uleb128(&mut bytes, *code_off);
    }

    let file_size = len_u32(bytes.len());
    bytes[0..8].copy_from_slice(b"dex\n035\0");
    put_u32(&mut bytes, 32, file_size);
    put_u32(&mut bytes, 36, DEX_HEADER_SIZE);
    put_u32(&mut bytes, 40, DEX_ENDIAN_CONSTANT);
    put_u32(&mut bytes, 56, len_u32(strings.len()));
    put_u32(&mut bytes, 60, string_ids_off);
    put_u32(&mut bytes, 64, 4);
    put_u32(&mut bytes, 68, type_ids_off);
    put_u32(&mut bytes, 72, 1);
    put_u32(&mut bytes, 76, proto_ids_off);
    put_u32(&mut bytes, 88, 2);
    put_u32(&mut bytes, 92, method_ids_off);
    put_u32(&mut bytes, 96, 2);
    put_u32(&mut bytes, 100, class_defs_off);
    put_u32(&mut bytes, 104, file_size - data_off);
    put_u32(&mut bytes, 108, data_off);

    for (index, offset) in string_offsets.iter().enumerate() {
        put_u32(&mut bytes, string_ids_off as usize + index * 4, *offset);
    }
    for (type_index, string_index) in [0_u32, 1, 2, 3].iter().enumerate() {
        put_u32(
            &mut bytes,
            type_ids_off as usize + type_index * 4,
            *string_index,
        );
    }
    put_u32(&mut bytes, proto_ids_off as usize, 3);
    put_u32(&mut bytes, proto_ids_off as usize + 4, 3);
    put_u32(&mut bytes, proto_ids_off as usize + 8, 0);

    // method 0: class A (type 0), proto 0, name runA (string 4)
    put_u16(&mut bytes, method_ids_off as usize, 0);
    put_u16(&mut bytes, method_ids_off as usize + 2, 0);
    put_u32(&mut bytes, method_ids_off as usize + 4, 4);
    // method 1: class B (type 1), proto 0, name runB (string 5)
    put_u16(&mut bytes, method_ids_off as usize + 8, 1);
    put_u16(&mut bytes, method_ids_off as usize + 10, 0);
    put_u32(&mut bytes, method_ids_off as usize + 12, 5);

    for (index, class_data_off) in class_data_offs.iter().enumerate() {
        let base = class_defs_off as usize + index * 32;
        put_u32(&mut bytes, base, len_u32(index));
        put_u32(&mut bytes, base + 4, 1);
        put_u32(&mut bytes, base + 8, 2);
        put_u32(&mut bytes, base + 12, 0);
        put_u32(&mut bytes, base + 16, len_u32(6 + index));
        put_u32(&mut bytes, base + 20, 0);
        put_u32(&mut bytes, base + 24, *class_data_off);
        put_u32(&mut bytes, base + 28, 0);
    }

    refresh_integrity(&mut bytes).expect("refresh fixture integrity");
    bytes
}

/// Single-class fixture copied from `tests/phase_b.rs`
/// (`build_test_dex_with_superclass`), kept local because each
/// integration test crate is independent.
fn build_test_dex_with_superclass(
    class_descriptor: &str,
    method_name: &str,
    superclass: &str,
) -> Vec<u8> {
    let strings = [class_descriptor, superclass, "V", method_name, "A.java"];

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
