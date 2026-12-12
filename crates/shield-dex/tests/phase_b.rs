#![allow(
    clippy::assert_is_empty,
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used
)]

use nexora_shield_dex::{
    emit_dex, find_shared_member_name_collision, rebuild_with_code, refresh_integrity,
    ControlFlowGraph, DexFile, DexInput, DexParser, DexRewriteVerifier, DexValidator, DexWriter,
    IrMethod, MetadataReducer, MultiDexRewriteConfig, MultiDexSet, NewCode, ReferenceGraph,
    ReferenceKind, RenameConfig, RenamePass, RenameRecord, RenameReport, RewritePlan, Selector,
    SelectorKind, SelectorResolver, TypeAnalyzer, DEX_ENDIAN_CONSTANT, DEX_HEADER_SIZE, NO_INDEX,
};
use std::collections::BTreeMap;
use std::collections::BTreeSet;

#[test]
fn parser_validator_cfg_type_ir_and_graph_cover_a_real_code_item() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse synthetic DEX");
    let report = DexValidator::validate(&dex).expect("validate synthetic DEX");

    assert_eq!(report.classes, 1);
    assert_eq!(report.methods, 1);
    assert_eq!(report.code_items, 1);
    assert_eq!(dex.type_descriptor(0), Some("Lcom/test/A;"));
    assert_eq!(dex.method_name(0), Some("run"));

    let code = dex.code_for_method(0).expect("method code");
    let cfg = ControlFlowGraph::build(code).expect("CFG");
    assert_eq!(cfg.blocks.len(), 1);
    assert_eq!(cfg.blocks[0].instruction_offsets, vec![0]);

    let types = TypeAnalyzer::analyze(&dex, 0).expect("type analysis");
    assert_eq!(types.blocks.len(), 1);

    let ir = IrMethod::build(&dex, 0).expect("SSA IR");
    assert_eq!(ir.blocks.len(), 1);
    assert_eq!(ir.blocks[0].instructions.len(), 1);

    let graph = ReferenceGraph::build(&dex);
    assert!(!graph.nodes.is_empty());
    assert!(!graph.edges.is_empty());
}

#[test]
fn writer_round_trip_is_byte_stable() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse");
    let output = DexWriter::round_trip(&dex).expect("round trip");
    assert_eq!(output, bytes);
}

#[test]
fn selectors_safe_rename_and_metadata_reduction_compose() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse");

    let selector = Selector::new(SelectorKind::Method, "Lcom/test/*;", Some("run".to_owned()))
        .expect("selector");
    let selection =
        SelectorResolver::resolve(&dex, std::slice::from_ref(&selector)).expect("selection");
    assert!(selection.methods.contains(&0));

    let rename = RenamePass::apply(
        &dex,
        &RenameConfig {
            selectors: vec![selector],
            rename_classes: false,
            rename_methods: true,
            rename_fields: false,
            ..RenameConfig::default()
        },
    )
    .expect("rename");
    assert_eq!(rename.report.records.len(), 1);

    let renamed = DexParser::parse(&rename.bytes).expect("parse renamed");
    assert_ne!(renamed.method_name(0), Some("run"));
    assert_eq!(renamed.method_name(0).expect("renamed name").len(), 3);

    let (reduced_bytes, reduction) =
        MetadataReducer::strip_debug_metadata(&renamed).expect("metadata reduction");
    assert_eq!(reduction.source_files_removed, 1);
    let reduced = DexParser::parse(&reduced_bytes).expect("parse reduced");
    assert_eq!(reduced.classes[0].source_file_idx, NO_INDEX);
}

#[test]
fn rename_excluded_class_keeps_its_name_but_renames_its_method() {
    // Round 7 (R4): a class listed in `RenameConfig::excluded_classes`
    // — e.g. named by a `resources.arsc` string the table rewriter
    // cannot safely relink — keeps its descriptor, while its method
    // still renames (the method name is a separate string).
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse DEX");
    let transformed = RenamePass::apply(
        &dex,
        &RenameConfig {
            excluded_classes: [("Lcom/test/A;".to_owned())].into_iter().collect(),
            ..RenameConfig::default()
        },
    )
    .expect("rename with an excluded class");
    assert!(
        transformed
            .report
            .records
            .iter()
            .all(|record| record.old != "Lcom/test/A;"),
        "the excluded class descriptor must not be renamed: {:?}",
        transformed.report.records
    );
    let descriptor_idx = dex.types[dex.classes[0].class_idx as usize].descriptor_idx;
    assert!(
        transformed
            .report
            .skipped_excluded_classes
            .contains(&descriptor_idx),
        "the excluded class string must be recorded as skipped, got {:?}",
        transformed.report.skipped_excluded_classes
    );
    let renamed = DexParser::parse(&transformed.bytes).expect("parse renamed DEX");
    assert_eq!(
        renamed.type_descriptor(renamed.classes[0].class_idx),
        Some("Lcom/test/A;"),
        "the excluded class keeps its original descriptor"
    );
    assert_ne!(renamed.method_name(0), Some("run"));
    let _ = DexValidator::validate(&renamed).expect("renamed DEX validates");
}

#[test]
fn canonical_multidex_round_trip_rewrites_every_unit() {
    let primary = build_test_dex("Lcom/test/A;", "run");
    let secondary = build_test_dex("Lcom/test/B;", "go");

    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes2.dex".into(),
            bytes: secondary,
        },
        DexInput {
            name: "classes.dex".into(),
            bytes: primary,
        },
    ])
    .expect("multidex parse");

    assert_eq!(set.units[0].name, "classes.dex");
    assert_eq!(set.units[1].name, "classes2.dex");

    let outputs = set
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(RenameConfig::default()),
            strip_metadata: true,
            conservative_cross_dex_reflection: true,

            flow: None,
            reflection_allowlist: None,
            protected_asset_paths: std::collections::BTreeSet::new(),
        })
        .expect("multidex rewrite");

    assert_eq!(outputs.len(), 2);
    for output in outputs {
        let parsed = DexParser::parse(&output.bytes).expect("parse rewritten DEX");
        let _ = DexValidator::validate(&parsed).expect("validate rewritten DEX");
    }
}

#[test]
fn o13_rewrite_audit_proves_only_declared_bytes_changed() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let original = DexParser::parse(&bytes).expect("original DEX");
    let transformed =
        RenamePass::apply(&original, &RenameConfig::default()).expect("fixed-layout rename");
    let renamed = DexParser::parse(&transformed.bytes).expect("renamed DEX");
    let (final_bytes, metadata) =
        MetadataReducer::strip_debug_metadata(&renamed).expect("real metadata removal");
    let audit = DexRewriteVerifier::verify(
        &original,
        &final_bytes,
        Some(&transformed.report),
        Some(&metadata),
    )
    .expect("every changed byte accounted for");
    assert!(audit.changed_symbol_strings > 0);
    assert_eq!(audit.source_files_removed, 1);
    assert_eq!(audit.preserved_code_items, 1);
}

#[test]
fn o13_symbol_rename_preserves_const_string_literals() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let mut parsed = DexParser::parse(&bytes).expect("parse DEX");
    let name_index = parsed.methods[0].name_idx;
    let code = parsed.code_items.values_mut().next().expect("test code");
    code.instructions[0].reference = Some((ReferenceKind::String, name_index));
    let transformed = RenamePass::apply(
        &parsed,
        &RenameConfig {
            rename_classes: false,
            rename_methods: true,
            rename_fields: false,
            ..RenameConfig::default()
        },
    )
    .expect("conservatively retain runtime literal");
    assert_eq!(transformed.report.records, Vec::new());
    assert!(transformed.report.skipped_protected.contains(&name_index));
    assert_eq!(transformed.bytes, bytes);
}

#[test]
fn o13_rewrite_audit_rejects_unreported_executable_mutation() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let original = DexParser::parse(&bytes).expect("original DEX");
    let code_offset = usize::try_from(
        original
            .code_items
            .values()
            .next()
            .expect("test method")
            .offset,
    )
    .expect("host offset");
    let mut corrupted = bytes;
    corrupted[code_offset + 16] = 0; // Replace return-void with NOP.
    refresh_integrity(&mut corrupted).expect("refresh tampered DEX checksum");
    assert!(DexRewriteVerifier::verify(&original, &corrupted, None, None).is_err());
}

#[test]
fn o13_multidex_refuses_class_name_collisions_with_foreign_types() {
    let primary = build_test_dex("Lcom/test/Owner;", "run");
    let solo = MultiDexSet::parse(vec![DexInput {
        name: "classes.dex".into(),
        bytes: primary.clone(),
    }])
    .expect("single valid DEX");
    let renamed = solo
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(RenameConfig::default()),
            ..MultiDexRewriteConfig::default()
        })
        .expect("derive a deterministic class name");
    let renamed_dex = DexParser::parse(&renamed[0].bytes).expect("rewritten");
    let future_name = renamed_dex.type_descriptor(0).expect("class descriptor");
    assert_ne!(future_name, "Lcom/test/Owner;");
    let secondary = build_test_dex_with_superclass("Lcom/test/Other;", "go", future_name);
    let linked = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: primary,
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: secondary,
        },
    ])
    .expect("original DEX inputs valid");
    let result = linked.rewrite(&MultiDexRewriteConfig {
        rename_selection: None,
        rename: Some(RenameConfig::default()),
        ..MultiDexRewriteConfig::default()
    });
    assert!(result
        .expect_err("must not capture foreign DEX type")
        .to_string()
        .contains("collides with an existing DEX type reference"));
}

#[test]
fn o13_multidex_refuses_unsafe_cross_unit_renames_but_allows_metadata() {
    let primary = build_test_dex("Lcom/test/Owner;", "run");
    let secondary = build_test_dex_with_superclass("Lcom/test/Other;", "go", "Lcom/test/Owner;");
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: primary,
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: secondary,
        },
    ])
    .expect("valid cross-unit link");
    let linked = set
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(RenameConfig::default()),
            strip_metadata: true,
            ..MultiDexRewriteConfig::default()
        })
        .expect("cross-DEX direct/static method identities can be mapped safely");
    assert_eq!(linked.len(), 2);
    assert!(linked
        .iter()
        .all(|output| output.audit.source_files_removed == 1));
    let metadata_only = set
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: None,
            strip_metadata: true,
            ..MultiDexRewriteConfig::default()
        })
        .expect("metadata-only transformation preserves link");
    assert_eq!(metadata_only.len(), 2);
    assert!(metadata_only
        .iter()
        .all(|item| item.audit.source_files_removed == 1));
}

#[test]
fn o13_linked_class_only_remapping_updates_cross_dex_type_references() {
    let primary = build_test_dex("Lcom/test/Owner;", "run");
    let secondary = build_test_dex_with_superclass("Lcom/test/Child;", "go", "Lcom/test/Owner;");
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: primary,
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: secondary,
        },
    ])
    .expect("linked multidex input");
    let outputs = set
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(RenameConfig {
                rename_classes: true,
                rename_methods: false,
                rename_fields: false,
                ..RenameConfig::default()
            }),
            strip_metadata: true,
            conservative_cross_dex_reflection: true,

            flow: None,
            reflection_allowlist: None,
            protected_asset_paths: std::collections::BTreeSet::new(),
        })
        .expect("class-only binding updates both DEX units");
    assert_eq!(outputs.len(), 2);
    let owner = DexParser::parse(&outputs[0].bytes).expect("owner DEX");
    let child = DexParser::parse(&outputs[1].bytes).expect("child DEX");
    let renamed_owner = owner.type_descriptor(0).expect("owner descriptor");
    assert_ne!(renamed_owner, "Lcom/test/Owner;");
    assert_eq!(child.type_descriptor(1), Some(renamed_owner));
    assert_eq!(owner.method_name(0), Some("run"));
    assert_eq!(child.method_name(0), Some("go"));
    assert!(outputs
        .iter()
        .all(|output| output.audit.preserved_code_items == 1));
    assert!(outputs
        .iter()
        .all(|output| output.audit.source_files_removed == 1));
    assert!(outputs[1].audit.changed_symbol_strings >= 2);
    assert!(!outputs[1].rename_skipped_for_cross_dex_reflection);
}

#[test]
fn o13_linked_class_remapping_is_deterministic() {
    let original = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: build_test_dex("Lcom/test/Owner;", "run"),
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: build_test_dex_with_superclass("Lcom/test/Child;", "go", "Lcom/test/Owner;"),
        },
    ])
    .expect("valid linked set");
    let config = MultiDexRewriteConfig {
        rename_selection: None,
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
        protected_asset_paths: std::collections::BTreeSet::new(),
    };
    let once = original.rewrite(&config).expect("first rewrite");
    let twice = original.rewrite(&config).expect("second rewrite");
    assert_eq!(once, twice);
}

#[test]
fn o13_multidex_rewrites_signature_bound_method_and_field_imports() {
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: build_linked_member_fixture(true),
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: build_linked_member_fixture(false),
        },
    ])
    .expect("canonical cross-DEX member fixture");
    let outputs = set
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(RenameConfig {
                rename_classes: false,
                rename_methods: true,
                rename_fields: true,
                ..RenameConfig::default()
            }),
            strip_metadata: true,
            conservative_cross_dex_reflection: true,

            flow: None,
            reflection_allowlist: None,
            protected_asset_paths: std::collections::BTreeSet::new(),
        })
        .expect("cross-DEX method and field IDs link by identity and signature");
    assert_eq!(outputs.len(), 2);
    let owner = DexParser::parse(&outputs[0].bytes).expect("owner parsed");
    let consumer = DexParser::parse(&outputs[1].bytes).expect("consumer parsed");
    assert_ne!(owner.method_name(0), Some("run"));
    assert_ne!(owner.field_name(0), Some("flag"));
    assert_eq!(owner.method_name(0), consumer.method_name(1));
    assert_eq!(owner.field_name(0), consumer.field_name(0));
    assert_ne!(consumer.method_name(0), Some("go"));
    assert!(outputs
        .iter()
        .all(|output| output.audit.preserved_code_items == 1));
    assert!(outputs
        .iter()
        .all(|output| output.audit.source_files_removed == 1));
    assert_eq!(
        consumer
            .code_items
            .values()
            .next()
            .expect("code")
            .insns
            .len(),
        6
    );
    let repeated = set
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(RenameConfig {
                rename_classes: false,
                rename_methods: true,
                rename_fields: true,
                ..RenameConfig::default()
            }),
            strip_metadata: true,
            conservative_cross_dex_reflection: true,

            flow: None,
            reflection_allowlist: None,
            protected_asset_paths: std::collections::BTreeSet::new(),
        })
        .expect("repeat");
    assert_eq!(outputs, repeated);
}

#[test]
fn o13_member_linking_rejects_alias_to_untouched_import() {
    let primary = build_linked_member_fixture(true);
    let mut secondary = build_linked_member_fixture(false);
    let parsed = DexParser::parse(&secondary).expect("consumer");
    // Give the local method and imported method the *same string ID*
    // but a different method identity (different declaring class).
    let own_method_name_offset = parsed.header.method_ids_off as usize + 4;
    put_u32(&mut secondary, own_method_name_offset, 4);
    // Also make the foreign method signature impossible to bind by using
    // the same name but a different prototype with return I.
    // The actual cross-DEX import is still required by the tests above.
    refresh_integrity(&mut secondary).expect("recalculate fixture");
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: primary,
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: secondary,
        },
    ])
    .expect("input remains structurally valid");
    // A selector that only picks the local Child.run causes the shared
    // string to also name the Owner.run import: conflicting definitions
    // must not be partially rewritten.
    let reject = set.rewrite(&MultiDexRewriteConfig {
        rename_selection: None,
        rename: Some(RenameConfig {
            selectors: vec![Selector::new(
                SelectorKind::Method,
                "Lcom/test/Child;",
                Some("run".to_owned()),
            )
            .expect("selector")],
            rename_classes: false,
            rename_methods: true,
            rename_fields: false,
            ..RenameConfig::default()
        }),
        ..MultiDexRewriteConfig::default()
    });
    assert!(reject
        .expect_err("shared selected/unselected identity must reject")
        .to_string()
        .contains("shared member string ID"));
}

#[test]
fn o13_shared_member_name_probe_matches_the_planner_verdict() {
    // Round 7 (R6.3 #13): the `find_shared_member_name_collision`
    // probe must report exactly the collision the linked planner
    // refuses on — the selector-picked case from the pin test above —
    // and must report nothing for the same set under a full selection,
    // where the planner renames both `run` definitions together.
    let primary = build_linked_member_fixture(true);
    let mut secondary = build_linked_member_fixture(false);
    let parsed = DexParser::parse(&secondary).expect("consumer");
    let own_method_name_offset = parsed.header.method_ids_off as usize + 4;
    put_u32(&mut secondary, own_method_name_offset, 4);
    refresh_integrity(&mut secondary).expect("recalculate fixture");
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: primary,
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: secondary,
        },
    ])
    .expect("input remains structurally valid");
    let config = RenameConfig {
        selectors: vec![Selector::new(
            SelectorKind::Method,
            "Lcom/test/Child;",
            Some("run".to_owned()),
        )
        .expect("selector")],
        rename_classes: false,
        rename_methods: true,
        rename_fields: false,
        ..RenameConfig::default()
    };
    // Resolve the selector the way `MultiDexSet::rewrite` does.
    let selected: Vec<_> = set
        .units
        .iter()
        .map(|unit| {
            SelectorResolver::resolve(&unit.dex, &config.selectors).expect("resolve selector")
        })
        .collect();
    let collision = find_shared_member_name_collision(&set, &config, None, &selected)
        .expect("probe runs")
        .expect("the selector-picked case collides");
    assert_eq!(collision.name, "run");
    assert!(
        collision.renamed.contains("Lcom/test/Child;"),
        "renamed side must be the selected definition: {collision:?}"
    );
    assert!(
        collision.untouched.contains("Lcom/test/Owner;"),
        "untouched side must be the unselected import: {collision:?}"
    );
    // Under a full selection the same set has no collision.
    let full: Vec<_> = set
        .units
        .iter()
        .map(|unit| SelectorResolver::resolve(&unit.dex, &[]).expect("resolve all"))
        .collect();
    assert!(
        find_shared_member_name_collision(&set, &RenameConfig::default(), None, &full)
            .expect("probe runs")
            .is_none(),
        "a full selection renames both definitions together"
    );
}

#[test]
fn o13_member_linker_updates_inherited_method_and_field_aliases() {
    let owner = build_linked_member_fixture(true);
    let mut child = build_linked_member_fixture(false);
    let parsed = DexParser::parse(&child).expect("child fixture");
    // A method/field reference may name Child even though the member is
    // defined in Owner. Neither ID index nor executable instruction changes.
    let method_offset = parsed.header.method_ids_off as usize + 8;
    put_u16(&mut child, method_offset, 0);
    let field_offset = parsed.header.field_ids_off as usize;
    put_u16(&mut child, field_offset, 0);
    refresh_integrity(&mut child).expect("refresh IDs");
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: owner,
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: child,
        },
    ])
    .expect("valid inherited references");
    let outputs = set
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(RenameConfig {
                rename_classes: false,
                rename_methods: true,
                rename_fields: true,
                ..RenameConfig::default()
            }),
            ..MultiDexRewriteConfig::default()
        })
        .expect("inherited aliases use their original defining member");
    let owner_after = DexParser::parse(&outputs[0].bytes).expect("owner");
    let child_after = DexParser::parse(&outputs[1].bytes).expect("child");
    assert_ne!(owner_after.method_name(0), Some("run"));
    assert_ne!(owner_after.field_name(0), Some("flag"));
    assert_eq!(owner_after.method_name(0), child_after.method_name(1));
    assert_eq!(owner_after.field_name(0), child_after.field_name(0));
    assert_code_items_equal_by_method(&set.units[1].dex, &child_after);
}

#[test]
fn o13_virtual_closed_hierarchy_renames_owner_and_inherited_call() {
    let owner = virtual_owner_fixture();
    let mut child = build_linked_member_fixture(false);
    let parsed = DexParser::parse(&child).expect("child fixture");
    put_u16(&mut child, parsed.header.method_ids_off as usize + 8, 0);
    refresh_integrity(&mut child).expect("refresh");
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: owner,
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: child,
        },
    ])
    .expect("valid virtual member fixture");
    let output = set
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(RenameConfig {
                rename_classes: false,
                rename_fields: false,
                ..RenameConfig::default()
            }),
            ..MultiDexRewriteConfig::default()
        })
        .expect("virtual definition and inherited reference share new name");
    let owner_after = DexParser::parse(&output[0].bytes).expect("owner");
    let child_after = DexParser::parse(&output[1].bytes).expect("child");
    assert_ne!(owner_after.method_name(0), Some("run"));
    assert_eq!(owner_after.method_name(0), child_after.method_name(1));
    assert_code_items_equal_by_method(&set.units[1].dex, &child_after);
}

#[test]
fn o13_virtual_method_with_external_superclass_is_kept() {
    let owner = virtual_owner_fixture();
    let parsed = DexParser::parse(&owner).expect("owner");
    assert_eq!(parsed.type_descriptor(1), Some("Ljava/lang/Object;"));
    let replacement = std::collections::BTreeMap::from([(1_u32, "Lcom/test/Unknown;".to_owned())]);
    let altered = DexWriter::patch_strings(&parsed, &replacement)
        .expect("equal-width external superclass descriptor");
    let consumer = build_linked_member_fixture(false);
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: altered,
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: consumer,
        },
    ])
    .expect("local class extends unknown external SDK superclass");
    let outputs = set
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(RenameConfig {
                rename_classes: false,
                rename_methods: true,
                rename_fields: false,
                ..RenameConfig::default()
            }),
            ..MultiDexRewriteConfig::default()
        })
        .expect("external override candidates remain unchanged");
    let result = DexParser::parse(&outputs[0].bytes).expect("output");
    assert_eq!(result.method_name(0), Some("run"));
    assert_eq!(outputs[0].audit.changed_symbol_strings, 0);
}

/// Round 11 regression test (real-fixture `onClick` crash): the
/// single-unit rename pass used to rename virtual methods whose
/// owner class has an open hierarchy — an external superclass or an
/// external interface — so the renamed Activity no longer
/// implemented `View.OnClickListener` and every button tap threw
/// `AbstractMethodError`. The pass must keep such names, mirroring
/// the linked path's `hierarchy.closed()` gate.
#[test]
fn single_dex_virtual_method_with_external_superclass_keeps_name() {
    let mut bytes =
        build_test_dex_with_superclass("Lcom/test/A;", "onClick", "Landroid/app/Activity;");
    virtualize_fixture_method(&mut bytes);
    let dex = DexParser::parse(&bytes).expect("parse virtual fixture");
    let onclick_idx = dex
        .strings
        .iter()
        .position(|string| string.value == "onClick")
        .expect("onClick string") as u32;
    let result = RenamePass::apply(&dex, &RenameConfig::default()).expect("rename");
    let renamed = DexParser::parse(&result.bytes).expect("parse renamed");
    assert_eq!(renamed.method_name(0), Some("onClick"));
    // The class itself is still renamed; only the method name is kept.
    assert_ne!(renamed.type_descriptor(0), Some("Lcom/test/A;"));
    assert!(
        result.report.skipped_open_hierarchy.contains(&onclick_idx),
        "onClick must be reported as skipped for open hierarchy"
    );
}

/// Same name, but the owner only extends `java.lang.Object`: no
/// external dispatch can call it, so renaming stays safe.
#[test]
fn single_dex_virtual_method_with_closed_hierarchy_is_renamed() {
    let mut bytes = build_test_dex("Lcom/test/A;", "onClick");
    virtualize_fixture_method(&mut bytes);
    let dex = DexParser::parse(&bytes).expect("parse virtual fixture");
    let result = RenamePass::apply(&dex, &RenameConfig::default()).expect("rename");
    let renamed = DexParser::parse(&result.bytes).expect("parse renamed");
    assert_ne!(renamed.method_name(0), Some("onClick"));
    assert!(result.report.skipped_open_hierarchy.is_empty());
}

/// A virtual override of a `java.lang.Object` contract method keeps
/// its name even in a closed hierarchy: the framework dispatches
/// `toString`/`equals`/… under the original name.
#[test]
fn single_dex_object_contract_override_keeps_name() {
    let mut bytes = build_test_dex("Lcom/test/A;", "toString");
    virtualize_fixture_method(&mut bytes);
    let dex = DexParser::parse(&bytes).expect("parse virtual fixture");
    let result = RenamePass::apply(&dex, &RenameConfig::default()).expect("rename");
    let renamed = DexParser::parse(&result.bytes).expect("parse renamed");
    assert_eq!(renamed.method_name(0), Some("toString"));
}

/// A native method keeps its name: it is a JNI entry point whose
/// name is ABI, whatever its owner's hierarchy looks like.
#[test]
fn single_dex_native_method_keeps_name() {
    let mut bytes = build_test_dex("Lcom/test/A;", "nativeValue");
    virtualize_fixture_method(&mut bytes);
    nativize_fixture_method(&mut bytes);
    let dex = DexParser::parse(&bytes).expect("parse native fixture");
    let result = RenamePass::apply(&dex, &RenameConfig::default()).expect("rename");
    let renamed = DexParser::parse(&result.bytes).expect("parse renamed");
    assert_eq!(renamed.method_name(0), Some("nativeValue"));
}

/// Move the single method of a `build_test_dex*` fixture from
/// `direct_methods` to `virtual_methods` and drop the static bit
/// from its access flags, so the rename gate sees a virtual method.
/// Layout of the fixture `class_data` (all single-byte ULEBs except
/// the code offset):
/// `[static_fields=0, instance_fields=0, direct=1, virtual=0,
///  method_idx_delta=0, access_flags=0x09, code_off]`.
fn virtualize_fixture_method(bytes: &mut [u8]) {
    let dex = DexParser::parse(bytes).expect("parse fixture for virtualization");
    let at = dex.classes[0].class_data_off as usize;
    assert_eq!(bytes[at], 0, "static fields");
    assert_eq!(bytes[at + 1], 0, "instance fields");
    assert_eq!(bytes[at + 2], 1, "direct methods");
    assert_eq!(bytes[at + 3], 0, "virtual methods");
    assert_eq!(bytes[at + 4], 0, "method index delta");
    assert_eq!(bytes[at + 5], 0x09, "access flags");
    bytes[at + 2] = 0;
    bytes[at + 3] = 1;
    bytes[at + 5] = 0x01; // public, no longer static
                          // A virtual method has an implicit receiver, so its code item
                          // must declare one incoming word (`ins_size` 1): the fixture
                          // code was built for a static method (`ins_size` 0).
    let code_off = *dex.code_items.keys().next().expect("fixture code item") as usize;
    assert_eq!(bytes[code_off], 0, "code registers_size");
    assert_eq!(bytes[code_off + 2], 0, "code ins_size");
    bytes[code_off] = 1;
    bytes[code_off + 2] = 1;
    refresh_integrity(bytes).expect("refresh virtualized fixture integrity");
}

/// Rebuild the fixture's `class_data` tail as a native virtual
/// method (no code item: the validator rejects a native method with
/// `code_off != 0`). `class_data` is the last section of the
/// fixture file, so truncating and re-emitting it only needs the
/// header file/data sizes updated.
fn nativize_fixture_method(bytes: &mut Vec<u8>) {
    let dex = DexParser::parse(bytes).expect("parse fixture for nativization");
    let at = dex.classes[0].class_data_off as usize;
    let data_off = dex.header.data_off;
    bytes.truncate(at);
    write_uleb128(bytes, 0); // static fields
    write_uleb128(bytes, 0); // instance fields
    write_uleb128(bytes, 0); // direct methods
    write_uleb128(bytes, 1); // virtual methods
    write_uleb128(bytes, 0); // method index delta
    write_uleb128(bytes, 0x0101); // public|native
    write_uleb128(bytes, 0); // code_off: none for a native method
    let file_size = len_u32(bytes.len());
    put_u32(bytes, 32, file_size);
    put_u32(bytes, 104, file_size - data_off);
    refresh_integrity(bytes).expect("refresh nativized fixture integrity");
}

#[test]
fn o13_interface_method_and_inherited_implementation_share_one_name() {
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: virtual_owner_fixture(),
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: child_implementing_interface_fixture(),
        },
        DexInput {
            name: "classes3.dex".into(),
            bytes: interface_fixture(),
        },
    ])
    .expect("local parent and interface declarations");
    let outputs = set
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(RenameConfig {
                rename_classes: false,
                rename_fields: false,
                ..RenameConfig::default()
            }),
            ..MultiDexRewriteConfig::default()
        })
        .expect("connected virtual/interface family maps atomically");
    let owner = DexParser::parse(&outputs[0].bytes).expect("owner");
    let implementation = DexParser::parse(&outputs[1].bytes).expect("child");
    let interface = DexParser::parse(&outputs[2].bytes).expect("interface");
    assert_ne!(owner.method_name(0), Some("run"));
    assert_eq!(owner.method_name(0), interface.method_name(0));
    assert_eq!(owner.method_name(0), implementation.method_name(1));
    assert_code_items_equal_by_method(&set.units[1].dex, &implementation);
}

#[test]
fn o13_interface_override_family_rejects_partial_selection() {
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: virtual_owner_fixture(),
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: child_implementing_interface_fixture(),
        },
        DexInput {
            name: "classes3.dex".into(),
            bytes: interface_fixture(),
        },
    ])
    .expect("interfaces");
    let policy = RenameConfig {
        selectors: vec![Selector::new(
            SelectorKind::Method,
            "Lcom/test/Owner;",
            Some("run".to_owned()),
        )
        .expect("only owner")],
        rename_classes: false,
        rename_fields: false,
        ..RenameConfig::default()
    };
    let error = set
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(policy),
            ..MultiDexRewriteConfig::default()
        })
        .expect_err("interface implementer and declaration cannot diverge");
    assert!(error
        .to_string()
        .contains("virtual/interface override family"));
}

#[test]
fn o13_inherited_private_member_does_not_get_public_alias() {
    let mut owner = build_linked_member_fixture(true);
    let owner_before = DexParser::parse(&owner).expect("owner");
    let data_at = owner_before.classes[0].class_data_off as usize;
    owner[data_at + 5] = 0x0a; // static private field
    owner[data_at + 7] = 0x0a; // static private method
    refresh_integrity(&mut owner).expect("private fixture");
    let mut child = build_linked_member_fixture(false);
    let parsed = DexParser::parse(&child).expect("child");
    put_u16(&mut child, parsed.header.method_ids_off as usize + 8, 0);
    put_u16(&mut child, parsed.header.field_ids_off as usize, 0);
    refresh_integrity(&mut child).expect("ref alias");
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: owner,
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: child,
        },
    ])
    .expect("synthetic inputs");
    let err = set
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(RenameConfig {
                rename_classes: false,
                ..RenameConfig::default()
            }),
            ..MultiDexRewriteConfig::default()
        })
        .expect_err("private members are not inherited by subclasses");
    assert!(err.to_string().contains("non-inheritable"));
}

#[test]
fn o13_cyclic_superclass_graph_is_rejected_before_rewrite() {
    let mut owner = virtual_owner_fixture();
    let parsed = DexParser::parse(&owner).expect("owner");
    put_u32(&mut owner, parsed.header.class_defs_off as usize + 8, 0);
    refresh_integrity(&mut owner).expect("cycle");
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: owner,
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: build_linked_member_fixture(false),
        },
    ])
    .expect("structurally accepted input");
    let result = set.rewrite(&MultiDexRewriteConfig {
        rename_selection: None,
        rename: Some(RenameConfig {
            rename_classes: false,
            rename_fields: false,
            ..RenameConfig::default()
        }),
        ..MultiDexRewriteConfig::default()
    });
    assert!(result
        .expect_err("cycle is unsafe")
        .to_string()
        .contains("cyclic DEX class/interface hierarchy"));
}

#[test]
fn multidex_parser_rejects_duplicate_class_ownership() {
    let primary = build_test_dex("Lcom/test/A;", "run");
    let err = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: primary.clone(),
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: primary,
        },
    ])
    .expect_err("two canonical DEX units cannot own the same class");
    assert!(err.to_string().contains("duplicate class definition"));
}

#[test]
fn multidex_parser_rejects_gaps_and_noncanonical_dex_names() {
    let first = build_test_dex("Lcom/test/A;", "run");
    let other = build_test_dex("Lcom/test/B;", "go");
    let missing_second = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: first.clone(),
        },
        DexInput {
            name: "classes3.dex".into(),
            bytes: other.clone(),
        },
    ]);
    assert!(missing_second.is_err());
    let leading_zero = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: first,
        },
        DexInput {
            name: "classes02.dex".into(),
            bytes: other,
        },
    ]);
    assert!(leading_zero.is_err());
}

#[test]
fn selector_resolver_revalidates_public_fields_and_rule_limits() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse synthetic DEX");
    let malformed = Selector {
        kind: SelectorKind::Method,
        class_pattern: "Lcom/test/A;".into(),
        member_pattern: None,
    };
    assert!(SelectorResolver::resolve(&dex, &[malformed]).is_err());
    let control_chars = Selector {
        kind: SelectorKind::Class,
        class_pattern: "Lcom/test/\0;".into(),
        member_pattern: None,
    };
    assert!(SelectorResolver::resolve(&dex, &[control_chars]).is_err());
    let many = vec![
        Selector {
            kind: SelectorKind::Class,
            class_pattern: "Lcom/test/*;".into(),
            member_pattern: None,
        };
        129
    ];
    assert!(SelectorResolver::resolve(&dex, &many).is_err());
}

#[test]
fn o13_resolved_selection_preserves_excluded_dex_bytes_and_metadata() {
    let before_b = build_test_dex("Lcom/test/B;", "work");
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: build_test_dex("Lcom/test/A;", "run"),
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: before_b.clone(),
        },
    ])
    .expect("valid set");
    let selected = vec![
        SelectorResolver::resolve(&set.units[0].dex, &[]).expect("defined symbols"),
        nexora_shield_dex::Selection::default(),
    ];
    let config = MultiDexRewriteConfig {
        rename_selection: None,
        rename: Some(RenameConfig::default()),
        strip_metadata: true,
        conservative_cross_dex_reflection: true,

        flow: None,
        reflection_allowlist: None,
        protected_asset_paths: std::collections::BTreeSet::new(),
    };
    let outputs = set
        .rewrite_selected(&config, &selected)
        .expect("selected rewrite");
    assert_ne!(outputs[0].bytes, set.units[0].dex.bytes);
    assert_eq!(outputs[1].bytes, before_b);
    assert_eq!(outputs[1].audit.changed_symbol_strings, 0);
    assert_eq!(outputs[1].audit.source_files_removed, 0);
    assert_eq!(outputs[1].audit.debug_info_detached, 0);
    assert_eq!(
        set.rewrite_selected(&config, &selected).expect("repeat"),
        outputs
    );
    assert!(set.rewrite_selected(&config, &selected[..1]).is_err());
    let mut invalid = selected;
    invalid[1].methods.insert(u32::MAX);
    assert!(set.rewrite_selected(&config, &invalid).is_err());
}

#[test]
fn o13_resolved_owner_selection_updates_imports_without_renaming_consumer_definitions() {
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: build_linked_member_fixture(true),
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: build_linked_member_fixture(false),
        },
    ])
    .expect("linked set");
    let selected = vec![
        SelectorResolver::resolve(&set.units[0].dex, &[]).expect("owner selection"),
        nexora_shield_dex::Selection::default(),
    ];
    let outputs = set
        .rewrite_selected(
            &MultiDexRewriteConfig {
                rename_selection: None,
                rename: Some(RenameConfig {
                    rename_classes: false,
                    ..RenameConfig::default()
                }),
                strip_metadata: true,
                conservative_cross_dex_reflection: true,

                flow: None,
                reflection_allowlist: None,
                protected_asset_paths: std::collections::BTreeSet::new(),
            },
            &selected,
        )
        .expect("preserved external bindings");
    let owner = DexParser::parse(&outputs[0].bytes).expect("owner");
    let consumer = DexParser::parse(&outputs[1].bytes).expect("consumer");
    assert_ne!(owner.method_name(0), Some("run"));
    assert_eq!(owner.method_name(0), consumer.method_name(1));
    assert_eq!(owner.field_name(0), consumer.field_name(0));
    assert_eq!(consumer.method_name(0), Some("go"));
    assert_eq!(outputs[1].audit.source_files_removed, 0);
    assert_eq!(outputs[1].audit.preserved_code_items, 1);
    let mut invalid = selected;
    invalid[1].methods.insert(1); // imported ID, not a consumer definition
    assert!(set
        .rewrite_selected(&MultiDexRewriteConfig::default(), &invalid)
        .is_err());
}

#[test]
fn o13_resolved_selection_rejects_a_second_selector_policy() {
    let dex = DexParser::parse(&build_test_dex("Lcom/test/A;", "run")).expect("DEX");
    let selection = SelectorResolver::resolve(&dex, &[]).expect("selection");
    let config = RenameConfig {
        selectors: vec![Selector::new(SelectorKind::Class, "Lcom/test/A;", None).expect("rule")],
        ..RenameConfig::default()
    };
    assert!(RenamePass::apply_selected(&dex, &config, &selection).is_err());
}

/// Round 3: the old append-only rebuild refused any method whose new
/// `code_off` needed a wider ULEB than the original. The emitter rebuild
/// re-encodes ULEBs, so the same rewrite now succeeds.
#[test]
fn emitter_rebuild_reencodes_code_offsets_instead_of_failing_on_uleb_width() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse DEX");
    let mut new_code = BTreeMap::new();
    new_code.insert(
        0_u32,
        NewCode {
            registers_size: 0,
            insns: vec![0x000e, 0x0000],
        },
    );
    let (output, report) = rebuild_with_code(&dex, &new_code).expect("emitter rebuild works");
    assert_eq!(report.methods_rewritten, 1);
    assert_eq!(report.code_items_appended, 1);
    let grown = isize::try_from(output.len()).expect("output fits isize")
        - isize::try_from(bytes.len()).expect("input fits isize");
    assert_eq!(report.bytes_grown, grown);
    let rebuilt = DexParser::parse(&output).expect("rebuilt DEX parses");
    let _ = DexValidator::validate(&rebuilt).expect("rebuilt DEX validates");
    let code = rebuilt.code_for_method(0).expect("rewritten method code");
    assert_eq!(code.insns, vec![0x000e, 0x0000]);
}

/// Round 3: an empty rebuild is still the identity, as before.
#[test]
fn emitter_rebuild_with_empty_plan_is_identity() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse DEX");
    let (output, report) = rebuild_with_code(&dex, &BTreeMap::new()).expect("empty rebuild works");
    assert_eq!(output, bytes);
    assert_eq!(report.methods_rewritten, 0);
    assert_eq!(report.code_items_appended, 0);
    assert_eq!(report.bytes_grown, 0);
}

/// Round 3: a rename to a LONGER name — impossible for the fixed-width
/// writer — re-parses, validates, and verifies against its report, with a
/// different output length.
#[test]
fn rename_with_longer_name_reparses_and_verifies() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse DEX");
    let mut renames = BTreeMap::new();
    renames.insert(3_u32, "longerMethodName".to_owned());
    let (output, report) = emit_dex(
        &dex,
        &RewritePlan {
            renames,
            code: BTreeMap::new(),
            ..RewritePlan::default()
        },
    )
    .expect("emitter rename works");
    assert_ne!(output.len(), bytes.len());
    assert_eq!(report.strings_rewritten, 1);
    assert_eq!(report.methods_rewritten, 0);
    let after_rename = DexParser::parse(&output).expect("renamed DEX parses");
    let _ = DexValidator::validate(&after_rename).expect("renamed DEX validates");
    assert_eq!(after_rename.method_name(0), Some("longerMethodName"));
    let rename_report = RenameReport {
        records: vec![RenameRecord {
            string_idx: 3,
            old: "run".to_owned(),
            new: "longerMethodName".to_owned(),
            symbols: vec!["method:0".to_owned()],
        }],
        ..RenameReport::default()
    };
    let audit = DexRewriteVerifier::verify(&dex, &output, Some(&rename_report), None)
        .expect("variable-length rename verifies");
    assert_eq!(audit.changed_symbol_strings, 1);
    assert_eq!(audit.preserved_code_items, 1);
}

/// Round 3: a SHORTER rename also verifies (the output shrinks).
#[test]
fn rename_with_shorter_name_reparses_and_verifies() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse DEX");
    let mut renames = BTreeMap::new();
    renames.insert(3_u32, "go".to_owned());
    let (output, _) = emit_dex(
        &dex,
        &RewritePlan {
            renames,
            code: BTreeMap::new(),
            ..RewritePlan::default()
        },
    )
    .expect("emitter rename works");
    // The file itself need not shrink: the emitter adds a map list the
    // fixture lacked, which outweighs the one-byte string saving. What
    // shrinks is the renamed string.
    let after_rename = DexParser::parse(&output).expect("renamed DEX parses");
    assert_eq!(after_rename.method_name(0), Some("go"));
    let rename_report = RenameReport {
        records: vec![RenameRecord {
            string_idx: 3,
            old: "run".to_owned(),
            new: "go".to_owned(),
            symbols: vec!["method:0".to_owned()],
        }],
        ..RenameReport::default()
    };
    DexRewriteVerifier::verify(&dex, &output, Some(&rename_report), None)
        .expect("shorter rename verifies");
}

/// Round 3: a different-length rename followed by a code rewrite in the
/// same DEX (the `NewCode` stands in for a flow-pass output, whose
/// contract is exactly `NewCode`): the composed output re-parses and
/// validates, with both the new name and the new code in place.
#[test]
fn different_length_rename_then_code_rewrite_reparses_and_validates() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse DEX");
    let mut renames = BTreeMap::new();
    renames.insert(3_u32, "renamedMethod".to_owned());
    let (renamed_bytes, _) = emit_dex(
        &dex,
        &RewritePlan {
            renames,
            code: BTreeMap::new(),
            ..RewritePlan::default()
        },
    )
    .expect("emitter rename works");
    let after_rename = DexParser::parse(&renamed_bytes).expect("renamed DEX parses");
    let mut new_code = BTreeMap::new();
    new_code.insert(
        0_u32,
        NewCode {
            registers_size: 0,
            insns: vec![0x000e, 0x0000, 0x000e],
        },
    );
    let (output, report) =
        rebuild_with_code(&after_rename, &new_code).expect("emitter rebuild works");
    assert_eq!(report.methods_rewritten, 1);
    let rebuilt = DexParser::parse(&output).expect("composed DEX parses");
    let _ = DexValidator::validate(&rebuilt).expect("composed DEX validates");
    assert_eq!(rebuilt.method_name(0), Some("renamedMethod"));
    assert_eq!(
        rebuilt
            .code_for_method(0)
            .expect("rewritten method code")
            .insns,
        vec![0x000e, 0x0000, 0x000e]
    );
}

/// Round 3: the verifier still rejects a changed string with no rename
/// report, even when the output length changed — no silent weakening.
#[test]
fn verifier_rejects_unreported_change_in_variable_length_output() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse DEX");
    let mut renames = BTreeMap::new();
    renames.insert(3_u32, "longerMethodName".to_owned());
    let (output, _) = emit_dex(
        &dex,
        &RewritePlan {
            renames,
            code: BTreeMap::new(),
            ..RewritePlan::default()
        },
    )
    .expect("emitter rename works");
    assert!(DexRewriteVerifier::verify(&dex, &output, None, None).is_err());
    assert!(
        DexRewriteVerifier::verify(&dex, &output, Some(&RenameReport::default()), None).is_err()
    );
}

/// Round 3: an emitter output that carries a map list verifies, and the
/// map's code-item entry uses the real type code `0x2001` with the real
/// count. The fixture map also carries a `0x1002`
/// (`ANNOTATION_SET_REF_LIST`) entry, the exact type the old rewriter
/// confused with the code-item type.
#[test]
fn emitter_output_map_counts_match_emitted_content() {
    let bytes = build_test_dex_with_map();
    let dex = DexParser::parse(&bytes).expect("parse map DEX");
    let mut renames = BTreeMap::new();
    renames.insert(3_u32, "longerMethodName".to_owned());
    let (output, report) = emit_dex(
        &dex,
        &RewritePlan {
            renames,
            code: BTreeMap::new(),
            ..RewritePlan::default()
        },
    )
    .expect("emitter rename works");
    assert!(report.map_entries > 0);
    let code_entry = map_entry(&output, 0x2001).expect("emitted map has a code-item entry");
    assert_eq!(code_entry, 1);
    let rename_report = RenameReport {
        records: vec![RenameRecord {
            string_idx: 3,
            old: "run".to_owned(),
            new: "longerMethodName".to_owned(),
            symbols: vec!["method:0".to_owned()],
        }],
        ..RenameReport::default()
    };
    DexRewriteVerifier::verify(&dex, &output, Some(&rename_report), None)
        .expect("map-bearing emitter output verifies");
}

/// Round 3: a map-list code-item count that disagrees with the emitted
/// content is rejected — the verifier grounds the count instead of
/// trusting the writer.
#[test]
fn verifier_rejects_map_code_count_that_disagrees_with_content() {
    let bytes = build_test_dex_with_map();
    let dex = DexParser::parse(&bytes).expect("parse map DEX");
    let mut renames = BTreeMap::new();
    renames.insert(3_u32, "longerMethodName".to_owned());
    let (mut output, _) = emit_dex(
        &dex,
        &RewritePlan {
            renames,
            code: BTreeMap::new(),
            ..RewritePlan::default()
        },
    )
    .expect("emitter rename works");
    let entry = map_entry_offset(&output, 0x2001).expect("emitted map has a code-item entry");
    let tampered = read_u32(&output, entry + 4) + 1;
    put_u32(&mut output, entry + 4, tampered);
    refresh_integrity(&mut output).expect("refresh tampered DEX checksum");
    let rename_report = RenameReport {
        records: vec![RenameRecord {
            string_idx: 3,
            old: "run".to_owned(),
            new: "longerMethodName".to_owned(),
            symbols: vec!["method:0".to_owned()],
        }],
        ..RenameReport::default()
    };
    let error = DexRewriteVerifier::verify(&dex, &output, Some(&rename_report), None)
        .expect_err("stale map code count must be rejected");
    assert!(error.to_string().contains("map_list"), "{error}");
}

/// Round 4: the linked-class path routes its global patches through
/// the full emitter, so a variable-length rename works there. The
/// fixture forces the rename to grow: the owner class is `L$;`, whose
/// simple name is a single `$` that the token generator preserves, so
/// every same-length candidate equals the original and the generator
/// grows the token by one character. The fixed-width writer refused
/// this (`replacement must preserve MUTF-8 and UTF-16 length`); the
/// emitter renames both units and keeps them in agreement.
#[test]
fn linked_class_variable_length_rename_goes_through_emitter() {
    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes.dex".into(),
            bytes: build_test_dex("L$;", "run"),
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: build_test_dex_with_superclass("Lcom/test/Child;", "go", "L$;"),
        },
    ])
    .expect("linked multidex input");
    let config = MultiDexRewriteConfig {
        rename_selection: None,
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
        protected_asset_paths: std::collections::BTreeSet::new(),
    };
    let outputs = set.rewrite(&config).expect("linked rewrite");
    let once = outputs.clone();
    let twice = set.rewrite(&config).expect("linked rewrite again");
    assert_eq!(
        once, twice,
        "linked variable-length rename is deterministic"
    );
    assert_eq!(outputs.len(), 2);
    let owner = DexParser::parse(&outputs[0].bytes).expect("owner DEX");
    let child = DexParser::parse(&outputs[1].bytes).expect("child DEX");
    let renamed_owner = owner.type_descriptor(0).expect("owner descriptor");
    assert_ne!(renamed_owner, "L$;");
    assert!(
        renamed_owner.len() > "L$;".len(),
        "rename must grow the token, got {renamed_owner}"
    );
    assert_eq!(child.type_descriptor(1), Some(renamed_owner));
    assert_ne!(
        child.type_descriptor(0),
        Some("Lcom/test/Child;"),
        "child class itself is renamed too"
    );
    assert_eq!(child.method_name(0), Some("go"));
    assert!(outputs[0].audit.changed_symbol_strings >= 1);
    assert!(outputs[1].audit.changed_symbol_strings >= 2);
    assert!(!outputs[1].rename_skipped_for_cross_dex_reflection);
}

/// Round 4: the metadata reducer drops debug-info blobs through the
/// emitter instead of detaching them in place. The blob is gone, not
/// just unreferenced: the identity emit keeps it (and counts it), the
/// reduced output has no `0x2003` map entry at all and is smaller than
/// the identity emit.
#[test]
fn metadata_reducer_drops_debug_blobs_through_emitter() {
    let bytes = build_test_dex_with_debug_info();
    let dex = DexParser::parse(&bytes).expect("parse DEX");
    let (kept, kept_report) = emit_dex(&dex, &RewritePlan::default()).expect("identity emit");
    assert_eq!(kept_report.opaque_blobs_copied.debug_info, 1);
    assert_eq!(map_entry(&kept, 0x2003), Some(1));
    let (reduced, reduction) =
        MetadataReducer::strip_debug_metadata(&dex).expect("metadata reduction");
    assert_eq!(reduction.source_files_removed, 1);
    assert_eq!(reduction.debug_info_detached, 1);
    assert_eq!(reduction.opaque_blobs_copied.debug_info, 0);
    assert!(
        reduced.len() < kept.len(),
        "dropped blobs must shrink the DEX (reduced {} vs kept {})",
        reduced.len(),
        kept.len()
    );
    assert_eq!(map_entry(&reduced, 0x2003), None);
    let reparsed = DexParser::parse(&reduced).expect("reduced DEX parses");
    let _ = DexValidator::validate(&reparsed).expect("reduced DEX validates");
    assert_eq!(reparsed.classes[0].source_file_idx, NO_INDEX);
    assert_eq!(
        reparsed
            .code_for_method(0)
            .expect("method code")
            .debug_info_off,
        0
    );
    let audit = DexRewriteVerifier::verify(&dex, &reduced, None, Some(&reduction))
        .expect("reduced DEX verifies");
    assert!(audit.verifications_passed.contains(&"map-list"));
    assert!(audit.verifications_passed.contains(&"metadata-report"));
}

/// Round 4: a code item shared by two methods keeps its debug info
/// when only one owner is selected — the emitter drops a shared item
/// only when every owner asked for the drop, exactly as the old
/// in-place reducer did. Selecting both owners drops it.
#[test]
fn metadata_reducer_keeps_shared_debug_info_when_partially_selected() {
    let bytes = build_test_dex_shared_code_with_debug();
    let dex = DexParser::parse(&bytes).expect("parse DEX");
    let selector = Selector::new(SelectorKind::Method, "Lcom/test/*;", Some("run".to_owned()))
        .expect("selector");
    let selection =
        SelectorResolver::resolve(&dex, std::slice::from_ref(&selector)).expect("selection");
    assert!(selection.methods.contains(&0));
    assert!(!selection.methods.contains(&1));
    let (kept, reduction) =
        MetadataReducer::strip_selected_debug_metadata(&dex, &selection).expect("reduce");
    assert_eq!(reduction.debug_info_detached, 0);
    assert_eq!(reduction.source_files_removed, 0);
    assert_eq!(kept, bytes, "no-op reduction returns the input unchanged");
    let all = SelectorResolver::resolve(&dex, &[]).expect("select all");
    let (reduced, reduction) =
        MetadataReducer::strip_selected_debug_metadata(&dex, &all).expect("reduce all");
    assert_eq!(reduction.debug_info_detached, 1);
    assert_eq!(reduction.source_files_removed, 1);
    let reparsed = DexParser::parse(&reduced).expect("reduced parses");
    assert_eq!(
        reparsed
            .code_for_method(0)
            .expect("method 0 code")
            .debug_info_off,
        0
    );
    assert_eq!(
        reparsed
            .code_for_method(1)
            .expect("method 1 code")
            .debug_info_off,
        0
    );
}

/// Round 4: a drop plan that names a method or class that does not
/// exist fails closed with a specific reason, never silently.
#[test]
fn emitter_drop_plan_rejects_unknown_indices() {
    let bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse DEX");
    let mut drop_debug_info = BTreeSet::new();
    drop_debug_info.insert(999_u32);
    let error = emit_dex(
        &dex,
        &RewritePlan {
            drop_debug_info,
            ..RewritePlan::default()
        },
    )
    .expect_err("unknown method in drop plan must fail closed");
    assert!(error.to_string().contains("999"), "{error}");
    let mut drop_source_files = BTreeSet::new();
    drop_source_files.insert(999_u32);
    let error = emit_dex(
        &dex,
        &RewritePlan {
            drop_source_files,
            ..RewritePlan::default()
        },
    )
    .expect_err("unknown class in drop plan must fail closed");
    assert!(error.to_string().contains("999"), "{error}");
}

/// The fixture DEX plus a correct map list: every section the fixture
/// has, including a `0x1002` `ANNOTATION_SET_REF_LIST` entry (size 1) next to
/// the `0x2001` `CODE_ITEM` entry (size 1).
/// Code items compared by method, ignoring file offsets: the emitter
/// relocates sections, so a code item's file offset and its
/// `debug_info_off` pointer move while the code itself must not. The
/// instruction references (field/method indices) are what these tests
/// pin down.
fn assert_code_items_equal_by_method(before: &DexFile, after: &DexFile) {
    assert_eq!(
        before.code_items.len(),
        after.code_items.len(),
        "code item count must not change"
    );
    for data in before.class_data.values() {
        for method in data.methods() {
            let Some(before_code) = before.code_for_method(method.method_idx) else {
                continue;
            };
            let after_code = after
                .code_for_method(method.method_idx)
                .expect("method keeps its code item");
            assert_eq!(before_code.registers_size, after_code.registers_size);
            assert_eq!(before_code.ins_size, after_code.ins_size);
            assert_eq!(before_code.outs_size, after_code.outs_size);
            assert_eq!(before_code.tries_size, after_code.tries_size);
            assert_eq!(before_code.insns, after_code.insns);
            assert_eq!(
                before_code.instructions, after_code.instructions,
                "executable instruction references retain their original indices"
            );
            assert_eq!(before_code.tries, after_code.tries);
            assert_eq!(before_code.handlers, after_code.handlers);
        }
    }
}

fn build_test_dex_with_map() -> Vec<u8> {
    let mut bytes = build_test_dex("Lcom/test/A;", "run");
    let dex = DexParser::parse(&bytes).expect("parse fixture DEX");
    let first_string_data = dex.strings[0].data_offset;
    let class_data_off = dex.classes[0].class_data_off;
    let code_off = *dex.code_items.keys().next().expect("fixture code item");

    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    // One annotation-set-ref-list (size 1, one zero offset): a real
    // section for the map to index, with no annotations anywhere else.
    let ref_list_off = len_u32(bytes.len());
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 0);

    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    let map_off = len_u32(bytes.len());
    let entries: Vec<(u16, u32, u32)> = vec![
        (0x0000, 1, 0),
        (0x0001, 5, dex.header.string_ids_off),
        (0x0002, 3, dex.header.type_ids_off),
        (0x0003, 1, dex.header.proto_ids_off),
        (0x0005, 1, dex.header.method_ids_off),
        (0x0006, 1, dex.header.class_defs_off),
        (0x2002, 5, first_string_data),
        (0x2000, 1, class_data_off),
        (0x2001, 1, code_off),
        (0x1002, 1, ref_list_off),
        (0x1000, 1, map_off),
    ];
    push_u32(&mut bytes, len_u32(entries.len()));
    for (item_type, size, off) in &entries {
        push_u16(&mut bytes, *item_type);
        push_u16(&mut bytes, 0);
        push_u32(&mut bytes, *size);
        push_u32(&mut bytes, *off);
    }
    let file_size = len_u32(bytes.len());
    put_u32(&mut bytes, 32, file_size);
    put_u32(&mut bytes, 52, map_off);
    put_u32(&mut bytes, 104, file_size - dex.header.data_off);
    refresh_integrity(&mut bytes).expect("refresh map fixture integrity");
    bytes
}

/// The `size` field of a map entry of the given type, if present.
fn map_entry(bytes: &[u8], wanted_type: u16) -> Option<u32> {
    map_entry_offset(bytes, wanted_type).map(|entry| read_u32(bytes, entry + 4))
}

/// Byte offset of a map entry of the given type, if present.
fn map_entry_offset(bytes: &[u8], wanted_type: u16) -> Option<usize> {
    let map_off = read_u32(bytes, 52) as usize;
    if map_off == 0 {
        return None;
    }
    let size = read_u32(bytes, map_off) as usize;
    for index in 0..size {
        let entry = map_off + 4 + index * 12;
        if read_u16(bytes, entry) == wanted_type {
            return Some(entry);
        }
    }
    None
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn virtual_owner_fixture() -> Vec<u8> {
    let mut bytes = build_linked_member_fixture(true);
    let parsed = DexParser::parse(&bytes).expect("owner");
    let class = parsed.classes[0];
    let at = class.class_data_off as usize;
    // The owner has one static field followed by one direct method. Move the
    // method into the virtual_methods list without changing encoded length.
    bytes[at + 2] = 0;
    bytes[at + 3] = 1;
    bytes[at + 7] = 1;
    let code = parsed.code_items.values().next().expect("code");
    put_u16(&mut bytes, code.offset as usize, 1);
    put_u16(&mut bytes, code.offset as usize + 2, 1);
    refresh_integrity(&mut bytes).expect("refresh virtual fixture");
    bytes
}

fn interface_fixture() -> Vec<u8> {
    let bytes = virtual_owner_fixture();
    let parsed = DexParser::parse(&bytes).expect("virtual owner");
    let mut patches = std::collections::BTreeMap::new();
    patches.insert(0_u32, "Lcom/test/Iface;".to_owned());
    let mut renamed = DexWriter::patch_strings(&parsed, &patches)
        .expect("interface descriptor same width as owner descriptor");
    let reparsed = DexParser::parse(&renamed).expect("renamed interface");
    let class_def = reparsed.header.class_defs_off as usize;
    put_u32(&mut renamed, class_def + 4, 0x0201);
    refresh_integrity(&mut renamed).expect("interface fixture integrity");
    renamed
}

fn child_implementing_interface_fixture() -> Vec<u8> {
    let mut child = build_linked_member_fixture(false);
    while !child.len().is_multiple_of(4) {
        child.push(0);
    }
    let interfaces_off = len_u32(child.len());
    push_u32(&mut child, 1);
    push_u16(&mut child, 4);
    push_u16(&mut child, 0);
    let parsed = DexParser::parse(&build_linked_member_fixture(false)).expect("original child");
    let class_off = parsed.header.class_defs_off as usize;
    put_u32(&mut child, class_off + 12, interfaces_off);
    let file_size = len_u32(child.len());
    put_u32(&mut child, 32, file_size);
    put_u32(&mut child, 104, file_size - parsed.header.data_off);
    refresh_integrity(&mut child).expect("interface implementing fixture");
    child
}

fn append_linked_method_data(bytes: &mut Vec<u8>, owner: bool) -> u32 {
    let code_off = len_u32(bytes.len());
    push_u16(bytes, u16::from(!owner));
    push_u16(bytes, 0);
    push_u16(bytes, 0);
    push_u16(bytes, 0);
    push_u32(bytes, 0);
    push_u32(bytes, if owner { 1 } else { 6 });
    if owner {
        push_u16(bytes, 0x000e);
    } else {
        push_u16(bytes, 0x0060);
        push_u16(bytes, 0);
        push_u16(bytes, 0x0071);
        push_u16(bytes, 1);
        push_u16(bytes, 0);
        push_u16(bytes, 0x000e);
    }
    let class_data_off = len_u32(bytes.len());
    write_uleb128(bytes, u32::from(owner));
    write_uleb128(bytes, 0);
    write_uleb128(bytes, 1);
    write_uleb128(bytes, 0);
    if owner {
        write_uleb128(bytes, 0);
        write_uleb128(bytes, 0x0009);
    }
    write_uleb128(bytes, 0);
    write_uleb128(bytes, 0x0009);
    write_uleb128(bytes, code_off);
    class_data_off
}

fn build_linked_member_fixture(owner: bool) -> Vec<u8> {
    let own = if owner {
        "Lcom/test/Owner;"
    } else {
        "Lcom/test/Child;"
    };
    let parent = if owner {
        "Ljava/lang/Object;"
    } else {
        "Lcom/test/Owner;"
    };
    let strings = [
        own,
        parent,
        "V",
        "I",
        "run",
        "go",
        "flag",
        "A.java",
        "Lcom/test/Iface;",
    ];
    let string_ids_off = DEX_HEADER_SIZE;
    let type_ids_off = string_ids_off + len_u32(strings.len()) * 4;
    let proto_ids_off = type_ids_off + 5 * 4;
    let field_ids_off = proto_ids_off + 12;
    let method_ids_off = field_ids_off + 8;
    let method_count = if owner { 1 } else { 2 };
    let class_defs_off = method_ids_off + method_count * 8;
    let data_off = class_defs_off + 32;
    let mut bytes = vec![0_u8; data_off as usize];
    let mut offsets = Vec::new();
    for string in strings {
        offsets.push(len_u32(bytes.len()));
        write_uleb128(&mut bytes, len_u32(string.encode_utf16().count()));
        bytes.extend_from_slice(string.as_bytes());
        bytes.push(0);
    }
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    let class_data_off = append_linked_method_data(&mut bytes, owner);
    let file_size = len_u32(bytes.len());
    bytes[0..8].copy_from_slice(b"dex\n035\0");
    put_u32(&mut bytes, 32, file_size);
    put_u32(&mut bytes, 36, DEX_HEADER_SIZE);
    put_u32(&mut bytes, 40, DEX_ENDIAN_CONSTANT);
    put_u32(&mut bytes, 56, len_u32(strings.len()));
    put_u32(&mut bytes, 60, string_ids_off);
    put_u32(&mut bytes, 64, 5);
    put_u32(&mut bytes, 68, type_ids_off);
    put_u32(&mut bytes, 72, 1);
    put_u32(&mut bytes, 76, proto_ids_off);
    put_u32(&mut bytes, 80, 1);
    put_u32(&mut bytes, 84, field_ids_off);
    put_u32(&mut bytes, 88, method_count);
    put_u32(&mut bytes, 92, method_ids_off);
    put_u32(&mut bytes, 96, 1);
    put_u32(&mut bytes, 100, class_defs_off);
    put_u32(&mut bytes, 104, file_size - data_off);
    put_u32(&mut bytes, 108, data_off);
    for (index, offset) in offsets.iter().enumerate() {
        put_u32(&mut bytes, string_ids_off as usize + index * 4, *offset);
    }
    for (i, string_index) in [0, 1, 2, 3, 8].iter().enumerate() {
        put_u32(&mut bytes, type_ids_off as usize + i * 4, *string_index);
    }
    put_u32(&mut bytes, proto_ids_off as usize, 2);
    put_u32(&mut bytes, proto_ids_off as usize + 4, 2);
    put_u16(&mut bytes, field_ids_off as usize, u16::from(!owner));
    put_u16(&mut bytes, field_ids_off as usize + 2, 3);
    put_u32(&mut bytes, field_ids_off as usize + 4, 6);
    put_u16(&mut bytes, method_ids_off as usize, 0);
    put_u16(&mut bytes, method_ids_off as usize + 2, 0);
    put_u32(
        &mut bytes,
        method_ids_off as usize + 4,
        if owner { 4 } else { 5 },
    );
    if !owner {
        put_u16(&mut bytes, method_ids_off as usize + 8, 1);
        put_u16(&mut bytes, method_ids_off as usize + 10, 0);
        put_u32(&mut bytes, method_ids_off as usize + 12, 4);
    }
    put_u32(&mut bytes, class_defs_off as usize, 0);
    put_u32(&mut bytes, class_defs_off as usize + 4, 1);
    put_u32(&mut bytes, class_defs_off as usize + 8, 1);
    put_u32(&mut bytes, class_defs_off as usize + 16, 7);
    put_u32(&mut bytes, class_defs_off as usize + 24, class_data_off);
    refresh_integrity(&mut bytes).expect("fixture SHA-1 / Adler-32");
    bytes
}

#[test]
fn rename_skips_names_shared_with_primitive_type_descriptors() {
    // The method name IS the void type descriptor string (same
    // string-table entry), as a real deduplicated DEX has it. Renaming
    // it would corrupt the type table: a renamed "V" is not a descriptor
    // at all, and the output fails validation with "unknown descriptor
    // form". The pass must skip it and still rename the class. (On the
    // real Nexora Player DEX the same sharing hits the primitive
    // descriptor "D", string 4034.)
    let bytes = build_test_dex_method_named_like_void();
    let dex = DexParser::parse(&bytes).expect("parse fixture");
    let v_idx = u32::try_from(
        dex.strings
            .iter()
            .position(|string| string.value == "V")
            .expect("V string"),
    )
    .expect("string index fits u32");
    let result =
        RenamePass::apply(&dex, &RenameConfig::default()).expect("rename with shared descriptor");
    assert!(
        result.report.skipped_type_descriptors.contains(&v_idx),
        "shared primitive descriptor must be skipped: {:?}",
        result.report
    );
    let reparsed = DexParser::parse(&result.bytes).expect("re-parse renamed DEX");
    let _ = DexValidator::validate(&reparsed).expect("validate renamed DEX");
    assert_eq!(
        reparsed.type_descriptor(2),
        Some("V"),
        "void type corrupted"
    );
    assert_eq!(
        reparsed.method_name(0),
        Some("V"),
        "method name must be unchanged"
    );
    assert!(
        result
            .report
            .records
            .iter()
            .any(|record| record.old == "Lcom/test/A;"),
        "class rename must still happen"
    );
}

/// Fixture where the method name IS the void type descriptor string
/// (same string-table entry): `build_test_dex` with the method id's
/// `name_idx` repointed at string 2 (`"V"`). A real DEX deduplicates
/// identical strings, so this sharing is the norm there; the plain
/// builder keeps them as separate entries.
fn build_test_dex_method_named_like_void() -> Vec<u8> {
    let mut bytes = build_test_dex("Lcom/test/A;", "run");
    // method_ids_off = 0x70 + 5*4 (string ids) + 3*4 (type ids) + 12
    // (proto ids) = 0x9C; name_idx is the u32 at method_ids_off + 4.
    put_u32(&mut bytes, 0x9C + 4, 2);
    refresh_integrity(&mut bytes).expect("refresh fixture integrity");
    bytes
}

#[test]
fn rename_skips_names_shared_with_proto_shorties() {
    // The method name IS the proto shorty string (same string-table
    // entry): shorty "VL" for a method returning void with one object
    // parameter. Renaming it would corrupt the proto: the validator
    // rejects a shorty that does not match the signature ("proto[600]
    // shorty 'p_' does not match 'L'" on the real Nexora Player DEX).
    // The pass must skip it and still rename the class.
    let bytes = build_test_dex_method_named_like_shorty();
    let dex = DexParser::parse(&bytes).expect("parse fixture");
    let shorty_idx = u32::try_from(
        dex.strings
            .iter()
            .position(|string| string.value == "VL")
            .expect("VL string"),
    )
    .expect("string index fits u32");
    let result =
        RenamePass::apply(&dex, &RenameConfig::default()).expect("rename with shared shorty");
    assert!(
        result
            .report
            .skipped_shorty_descriptors
            .contains(&shorty_idx),
        "shared proto shorty must be skipped: {:?}",
        result.report
    );
    let reparsed = DexParser::parse(&result.bytes).expect("re-parse renamed DEX");
    let _ = DexValidator::validate(&reparsed).expect("validate renamed DEX");
    assert_eq!(
        reparsed.method_name(0),
        Some("VL"),
        "method name must be unchanged"
    );
    assert!(
        result
            .report
            .records
            .iter()
            .any(|record| record.old == "Lcom/test/A;"),
        "class rename must still happen"
    );
}

/// Fixture where the method name IS the proto shorty string (same
/// string-table entry): one method returning void with one object
/// parameter, shorty `"VL"`, `name_idx` pointing at the `"VL"` string.
fn build_test_dex_method_named_like_shorty() -> Vec<u8> {
    let strings = ["Lcom/test/A;", "Ljava/lang/Object;", "V", "VL", "A.java"];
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

    // Type list for the proto's single parameter (the class type, 0).
    let type_list_off = len_u32(bytes.len());
    push_u32(&mut bytes, 1);
    push_u16(&mut bytes, 0);

    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }

    let code_off = len_u32(bytes.len());
    push_u16(&mut bytes, 1);
    push_u16(&mut bytes, 1);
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

    put_u32(&mut bytes, proto_ids_off as usize, 3);
    put_u32(&mut bytes, proto_ids_off as usize + 4, 2);
    put_u32(&mut bytes, proto_ids_off as usize + 8, type_list_off);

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

#[test]
fn rename_grows_tokens_when_short_name_space_is_exhausted() {
    // 26 one-char method names fill the whole same-length token space
    // (first char a-z); a 27th one-char name can only be renamed by
    // growing the token. Before round 3 this failed closed after 10,000
    // salts ("unable to find collision-free replacement").
    let mut names: Vec<String> = ('a'..='z').map(|c| c.to_string()).collect();
    names.push("A".to_owned());
    let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let bytes = build_test_dex_multi_methods("Lcom/test/A;", &name_refs);
    let dex = DexParser::parse(&bytes).expect("parse fixture");
    let result =
        RenamePass::apply(&dex, &RenameConfig::default()).expect("rename with token growth");
    assert!(!result.report.records.is_empty(), "rename renamed nothing");
    let reparsed = DexParser::parse(&result.bytes).expect("re-parse renamed DEX");
    let _ = DexValidator::validate(&reparsed).expect("validate renamed DEX");
    // The 27th name ("A") must have grown: no 1-char replacement exists.
    let grown = result
        .report
        .records
        .iter()
        .find(|record| record.old == "A")
        .expect("rename record for 'A'");
    assert!(
        grown.new.len() > 1,
        "1-char name must grow, got '{}'",
        grown.new
    );
    // Every renamed name is gone from the output and replacements are unique.
    let mut seen = BTreeSet::new();
    for record in &result.report.records {
        assert!(
            !reparsed
                .strings
                .iter()
                .any(|string| string.value == record.old),
            "original name still present after rename: {}",
            record.old
        );
        assert!(
            seen.insert(record.new.clone()),
            "duplicate replacement: {}",
            record.new
        );
    }
}

/// Multi-method variant of `build_test_dex`: one class with `method_names`
/// direct methods sharing a single `return-void` code item. Method ids
/// are in string-index order, so the ids stay sorted.
fn build_test_dex_multi_methods(class_descriptor: &str, method_names: &[&str]) -> Vec<u8> {
    let mut strings: Vec<&str> = vec![class_descriptor, "Ljava/lang/Object;", "V"];
    strings.extend_from_slice(method_names);
    strings.push("A.java");
    let source_file_idx = 3 + len_u32(method_names.len());

    let string_ids_off = DEX_HEADER_SIZE;
    let type_ids_off = string_ids_off + len_u32(strings.len()) * 4;
    let proto_ids_off = type_ids_off + 3 * 4;
    let method_ids_off = proto_ids_off + 12;
    let class_defs_off = method_ids_off + len_u32(method_names.len()) * 8;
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
    write_uleb128(&mut bytes, len_u32(method_names.len()));
    write_uleb128(&mut bytes, 0);
    for (index, _) in method_names.iter().enumerate() {
        write_uleb128(&mut bytes, u32::from(index != 0));
        write_uleb128(&mut bytes, 0x0009);
        write_uleb128(&mut bytes, code_off);
    }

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
    put_u32(&mut bytes, 88, len_u32(method_names.len()));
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

    for (index, _) in method_names.iter().enumerate() {
        let at = method_ids_off as usize + index * 8;
        put_u16(&mut bytes, at, 0);
        put_u16(&mut bytes, at + 2, 0);
        put_u32(&mut bytes, at + 4, len_u32(3 + index));
    }

    put_u32(&mut bytes, class_defs_off as usize, 0);
    put_u32(&mut bytes, class_defs_off as usize + 4, 1);
    put_u32(&mut bytes, class_defs_off as usize + 8, 1);
    put_u32(&mut bytes, class_defs_off as usize + 12, 0);
    put_u32(&mut bytes, class_defs_off as usize + 16, source_file_idx);
    put_u32(&mut bytes, class_defs_off as usize + 20, 0);
    put_u32(&mut bytes, class_defs_off as usize + 24, class_data_off);
    put_u32(&mut bytes, class_defs_off as usize + 28, 0);

    refresh_integrity(&mut bytes).expect("refresh fixture integrity");
    bytes
}

fn build_test_dex(class_descriptor: &str, method_name: &str) -> Vec<u8> {
    build_test_dex_with_superclass(class_descriptor, method_name, "Ljava/lang/Object;")
}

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

fn build_test_dex_with_debug_info() -> Vec<u8> {
    // One class, one method, one 3-byte debug-info blob (line_start=1,
    // parameters_size=0, DBG_END_SEQUENCE) referenced by the code item.
    let strings = ["Lcom/test/A;", "Ljava/lang/Object;", "V", "run", "A.java"];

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
    push_u32(&mut bytes, 0); // debug_info_off, patched below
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

    let debug_off = len_u32(bytes.len());
    bytes.extend_from_slice(&[0x01, 0x00, 0x00]);
    put_u32(&mut bytes, code_off as usize + 8, debug_off);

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

fn build_test_dex_shared_code_with_debug() -> Vec<u8> {
    // One class, two methods sharing ONE code item that carries debug
    // info: the fixture for the shared-code drop rule.
    let strings = [
        "Lcom/test/A;",
        "Ljava/lang/Object;",
        "V",
        "run",
        "go",
        "A.java",
    ];

    let string_ids_off = DEX_HEADER_SIZE;
    let type_ids_off = string_ids_off + len_u32(strings.len()) * 4;
    let proto_ids_off = type_ids_off + 3 * 4;
    let method_ids_off = proto_ids_off + 12;
    let class_defs_off = method_ids_off + 2 * 8;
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
    push_u32(&mut bytes, 0); // debug_info_off, patched below
    push_u32(&mut bytes, 1);
    push_u16(&mut bytes, 0x000e);

    let class_data_off = len_u32(bytes.len());
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 2);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0x0009);
    write_uleb128(&mut bytes, code_off);
    write_uleb128(&mut bytes, 1);
    write_uleb128(&mut bytes, 0x0009);
    write_uleb128(&mut bytes, code_off);

    let debug_off = len_u32(bytes.len());
    bytes.extend_from_slice(&[0x01, 0x00, 0x00]);
    put_u32(&mut bytes, code_off as usize + 8, debug_off);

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
    put_u32(&mut bytes, 88, 2);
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

    for (index, name_idx) in [3_u32, 4_u32].iter().enumerate() {
        let at = method_ids_off as usize + index * 8;
        put_u16(&mut bytes, at, 0);
        put_u16(&mut bytes, at + 2, 0);
        put_u32(&mut bytes, at + 4, *name_idx);
    }

    put_u32(&mut bytes, class_defs_off as usize, 0);
    put_u32(&mut bytes, class_defs_off as usize + 4, 1);
    put_u32(&mut bytes, class_defs_off as usize + 8, 1);
    put_u32(&mut bytes, class_defs_off as usize + 12, 0);
    put_u32(&mut bytes, class_defs_off as usize + 16, 5);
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

/// Round 6 (analyst B): three DEXes rewrite end-to-end and the
/// canonical load order is `classes.dex`, `classes2.dex`,
/// `classes3.dex` even when the inputs arrive out of order — the
/// order the packed loader must install them in.
#[test]
fn multidex_load_order_and_three_unit_rewrite() {
    let first = build_test_dex("Lcom/test/A;", "run");
    let second = build_test_dex("Lcom/test/B;", "go");
    let third = build_test_dex("Lcom/test/C;", "jump");

    let set = MultiDexSet::parse(vec![
        DexInput {
            name: "classes3.dex".into(),
            bytes: third,
        },
        DexInput {
            name: "classes.dex".into(),
            bytes: first,
        },
        DexInput {
            name: "classes2.dex".into(),
            bytes: second,
        },
    ])
    .expect("multidex parse");

    assert_eq!(
        set.load_order(),
        vec![
            "classes.dex".to_owned(),
            "classes2.dex".to_owned(),
            "classes3.dex".to_owned(),
        ]
    );

    let outputs = set
        .rewrite(&MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(RenameConfig::default()),
            strip_metadata: true,
            conservative_cross_dex_reflection: true,

            flow: None,
            reflection_allowlist: None,
            protected_asset_paths: std::collections::BTreeSet::new(),
        })
        .expect("multidex rewrite");

    assert_eq!(outputs.len(), 3);
    assert_eq!(
        outputs
            .iter()
            .map(|output| output.name.clone())
            .collect::<Vec<_>>(),
        set.load_order(),
        "rewrite outputs follow the canonical load order"
    );
    for output in &outputs {
        let parsed = DexParser::parse(&output.bytes).expect("parse rewritten DEX");
        let _ = DexValidator::validate(&parsed).expect("validate rewritten DEX");
        assert!(
            output.rename_report.is_some(),
            "{} must carry a rename report",
            output.name
        );
        assert!(
            output.metadata_report.is_some(),
            "{} must carry a metadata report",
            output.name
        );
    }
}
