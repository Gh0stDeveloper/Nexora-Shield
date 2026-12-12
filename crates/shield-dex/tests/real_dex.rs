//! Real-DEX integration tests, gated by `NEXORA_SHIELD_REAL_DEX`.
//!
//! Set `NEXORA_SHIELD_REAL_DEX` to the path of a real APK or a raw
//! `classes.dex` (the round-3 verification used Nexora Player 3.0.7) to
//! run these tests. When the variable is unset, every test prints a skip
//! note and returns, so CI stays green. The input path is never
//! hardcoded: it comes only from the environment variable, and the input
//! is only read, never modified. APK inputs have `classes.dex` extracted
//! with the system `unzip` binary; no ZIP library is available to this
//! crate, and the test fails loudly if `unzip` is missing.
//!
//! What each test covers, at the `shield-dex` level (the same passes
//! `shield-core::ProductionBuildContext::transform_dex` drives, minus the
//! ZIP staging and the rename guard, which live in `shield-core`):
//!
//! * `real_dex_parse_and_inventory` — the real DEX parses, validates and
//!   carries the known inventory.
//! * `real_dex_metadata_only_rewrite` — rename off, metadata strip only
//!   (round 4: the reducer drops debug-info blobs and source files
//!   through the emitter, so the output is smaller than the input and
//!   carries no `0x2003` map entry; round 3 detached in place with the
//!   fixed-layout writer instead). The control that proves the harness
//!   works and isolates failures to the code path.
//! * `real_dex_emitter_identity` — `emit_dex` with an empty plan: the
//!   re-emitter's inventory, layout and self-check on the real DEX.
//! * `real_dex_emitter_single_rename` — `emit_dex` with one variable-
//!   length rename, isolating the emitter from the rename pass's
//!   same-length token generator.
//! * `real_dex_rename_via_emitter` — the full rename pass over the real
//!   DEX, which now goes through the `emit_dex` re-emitter. No guard is
//!   applied here: this is a probe of the emitter, not a production path
//!   (production disables renaming for this APK because it ships native
//!   libraries).
//! * `real_dex_full_rewrite` — the complete Layer-1b + Layer-2 pipeline
//!   (string plan, fixed-width string patches, control-flow flattening,
//!   `rebuild_with_code`, `verify_flow_rewrite`) with rename skipped, as
//!   production does for this APK. Verifies inventory preservation,
//!   re-parse + validation, and byte-identity of every method the flow
//!   pass did not rewrite.
//!
//! Round-3 status (2026-12-03): all six tests pass on the real DEX
//! (see `work/nexora-player/round3/CASO_REAL_R3.md` for the exact
//! errors they used to hit).

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

#[path = "common/real_dex_input.rs"]
mod real_dex_input;

use nexora_shield_dex::{
    assess_method, emit_dex, rebuild_with_code, rewrite_method, structurally_rewritable,
    verify_flow_rewrite, DexInput, DexParser, DexValidator, DexWriter, FlowConfig,
    MethodFlowReport, MultiDexRewriteConfig, MultiDexSet, NewCode, RenameConfig, RenamePass,
    RewritePlan, SelectorResolver, StringObfuscationPlan,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The APK (or raw DEX) under test, from the environment only. `None`
/// means "skip".
fn real_dex_apk() -> Option<PathBuf> {
    real_dex_input::real_dex_env_path()
}

/// Read `classes.dex` from the APK or raw DEX input (see
/// `real_dex_input.rs`); the input is only read.
fn read_classes_dex(path: &Path) -> Vec<u8> {
    real_dex_input::read_real_dex_input(path)
}

/// Optional output directory for the DEX bytes each test produces, from
/// `NEXORA_SHIELD_REAL_DEX_OUT_DIR`. Used by the round-3 harness to verify
/// the outputs independently (baksmali, inventory.py); unset means "do
/// not write outputs".
fn out_dir() -> Option<PathBuf> {
    std::env::var_os("NEXORA_SHIELD_REAL_DEX_OUT_DIR").map(PathBuf::from)
}

fn maybe_write_output(name: &str, bytes: &[u8]) {
    if let Some(dir) = out_dir() {
        std::fs::create_dir_all(&dir).expect("create output directory");
        let path = dir.join(name);
        std::fs::write(&path, bytes).expect("write test output DEX");
        println!("wrote {name} ({} bytes) to {}", bytes.len(), path.display());
    }
}

fn parse_real_dex() -> Option<(Vec<u8>, nexora_shield_dex::DexFile)> {
    let apk = real_dex_apk()?;
    println!("NEXORA_SHIELD_REAL_DEX={}", apk.display());
    let bytes = read_classes_dex(&apk);
    let dex = DexParser::parse(&bytes).expect("real DEX must parse");
    let _ = DexValidator::validate(&dex).expect("real DEX must validate");
    Some((bytes, dex))
}

/// (classes, methods, fields, strings, code items) for inventory checks.
fn inventory(dex: &nexora_shield_dex::DexFile) -> (usize, usize, usize, usize, usize) {
    (
        dex.classes.len(),
        dex.methods.len(),
        dex.fields.len(),
        dex.strings.len(),
        dex.code_items.len(),
    )
}

fn assert_inventory_kept(
    before: (usize, usize, usize, usize, usize),
    after: (usize, usize, usize, usize, usize),
) {
    assert_eq!(before, after, "inventory changed: {before:?} -> {after:?}");
}

/// ULEB128 width of `value` in bytes.
fn uleb_len(mut value: u32) -> u32 {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// Instruction bytes per method, for the byte-identity check of methods
/// the flow pass did not rewrite.
fn method_insns(dex: &nexora_shield_dex::DexFile) -> BTreeMap<u32, Vec<u16>> {
    let mut map = BTreeMap::new();
    for data in dex.class_data.values() {
        for method in data.methods() {
            if let Some(code) = dex.code_for_method(method.method_idx) {
                map.insert(method.method_idx, code.insns.clone());
            }
        }
    }
    map
}

#[test]
fn real_dex_parse_and_inventory() {
    let Some((_bytes, dex)) = parse_real_dex() else {
        println!("skipped: NEXORA_SHIELD_REAL_DEX is not set");
        return;
    };
    assert_eq!(dex.header.version, "037", "real DEX must be version 037");
    assert_eq!(dex.header.link_size, 0, "real DEX must be unlinked");
    assert_eq!(dex.header.link_off, 0, "real DEX must be unlinked");
    assert_eq!(
        inventory(&dex),
        (7844, 41134, 29662, 31348, 33564),
        "known Nexora Player 3.0.7 inventory"
    );
    let report = DexValidator::validate(&dex).expect("real DEX must validate");
    assert_eq!(report.classes, 7844);
    assert_eq!(report.methods, 41134);
    assert_eq!(report.code_items, 33564);
    println!("real DEX inventory OK: {report:?}");
}

#[test]
fn real_dex_metadata_only_rewrite() {
    let Some((_bytes, dex)) = parse_real_dex() else {
        println!("skipped: NEXORA_SHIELD_REAL_DEX is not set");
        return;
    };
    let before = inventory(&dex);
    let set = MultiDexSet::parse(vec![DexInput {
        name: "classes.dex".to_owned(),
        bytes: dex.bytes.clone(),
    }])
    .expect("multidex parse of the real DEX");
    let selection = SelectorResolver::resolve(&dex, &[]).expect("select all");
    let outputs = set
        .rewrite_selected(
            &MultiDexRewriteConfig {
                rename_selection: None,
                rename: None,
                strip_metadata: true,
                conservative_cross_dex_reflection: true,

                flow: None,
                reflection_allowlist: None,
                protected_asset_paths: BTreeSet::new(),
            },
            &[selection],
        )
        .expect("metadata-only rewrite of the real DEX");
    assert_eq!(outputs.len(), 1);
    let out = &outputs[0];
    maybe_write_output("metadata_only.dex", &out.bytes);
    let reparsed = DexParser::parse(&out.bytes).expect("rewritten DEX must re-parse");
    let _ = DexValidator::validate(&reparsed).expect("rewritten DEX must validate");
    assert_inventory_kept(before, inventory(&reparsed));
    assert_ne!(
        out.bytes, dex.bytes,
        "metadata strip changed no bytes (expected source files / debug info to be removed)"
    );
    let report = out.metadata_report.as_ref().expect("metadata report");
    println!(
        "metadata-only rewrite OK: source_files_removed={} debug_info_detached={} output={} bytes",
        report.source_files_removed,
        report.debug_info_detached,
        out.bytes.len()
    );
}

/// Direct probe of the `emit_dex` re-emitter on the real DEX with an
/// empty plan (no renames, no code). This exercises the emitter's
/// inventory (annotation directories, encoded arrays, debug info),
/// canonical layout, and self-check without any rename generation in
/// the way. The output need not be byte-identical (dead bytes are
/// dropped, layout is canonicalised) but must re-parse, validate, and
/// keep the inventory.
#[test]
fn real_dex_emitter_identity() {
    let Some((_bytes, dex)) = parse_real_dex() else {
        println!("skipped: NEXORA_SHIELD_REAL_DEX is not set");
        return;
    };
    let before = inventory(&dex);
    let (output, report) =
        emit_dex(&dex, &RewritePlan::default()).expect("emitter identity re-emit of the real DEX");
    maybe_write_output("emitter_identity.dex", &output);
    let reparsed = DexParser::parse(&output).expect("emitted DEX must re-parse");
    let _ = DexValidator::validate(&reparsed).expect("emitted DEX must validate");
    assert_inventory_kept(before, inventory(&reparsed));
    println!(
        "emitter identity OK: input={} bytes output={} bytes map_entries={} code_items={}",
        dex.bytes.len(),
        report.output_size,
        report.map_entries,
        report.code_items
    );
}

/// Direct probe of the `emit_dex` re-emitter with a single variable-
/// length rename (one long class descriptor), isolating the emitter
/// from the rename pass's same-length token generator.
#[test]
fn real_dex_emitter_single_rename() {
    let Some((_bytes, dex)) = parse_real_dex() else {
        println!("skipped: NEXORA_SHIELD_REAL_DEX is not set");
        return;
    };
    let before = inventory(&dex);
    // First class descriptor that is long enough to rename unambiguously.
    let (string_idx, old) = dex
        .strings
        .iter()
        .enumerate()
        .find(|(_, string)| {
            string.value.starts_with('L') && string.value.ends_with(';') && string.value.len() > 10
        })
        .map(|(index, string)| {
            (
                u32::try_from(index).expect("string index fits u32"),
                string.value.clone(),
            )
        })
        .expect("real DEX has a long class descriptor");
    let replacement = format!("Lrenamed{};", old.len());
    let mut plan = RewritePlan::default();
    plan.renames.insert(string_idx, replacement.clone());
    let (output, report) = emit_dex(&dex, &plan).expect("emitter single rename of the real DEX");
    maybe_write_output("emitter_single_rename.dex", &output);
    let reparsed = DexParser::parse(&output).expect("renamed DEX must re-parse");
    let _ = DexValidator::validate(&reparsed).expect("renamed DEX must validate");
    assert_inventory_kept(before, inventory(&reparsed));
    assert!(
        !reparsed.strings.iter().any(|string| string.value == old),
        "original descriptor still present after emitter rename"
    );
    assert!(
        reparsed
            .strings
            .iter()
            .any(|string| string.value == replacement),
        "replacement descriptor missing after emitter rename"
    );
    println!(
        "emitter single rename OK: '{old}' -> '{replacement}' strings_rewritten={}",
        report.strings_rewritten
    );
}

#[test]
fn real_dex_rename_via_emitter() {
    let Some((_bytes, dex)) = parse_real_dex() else {
        println!("skipped: NEXORA_SHIELD_REAL_DEX is not set");
        return;
    };
    let before = inventory(&dex);
    let result = RenamePass::apply(&dex, &RenameConfig::default())
        .expect("rename pass over the real DEX (emitter path)");
    assert!(!result.report.records.is_empty(), "rename renamed nothing");
    let reparsed = DexParser::parse(&result.bytes).expect("renamed DEX must re-parse");
    let _ = DexValidator::validate(&reparsed).expect("renamed DEX must validate");
    assert_inventory_kept(before, inventory(&reparsed));
    for record in &result.report.records {
        assert!(
            !reparsed
                .strings
                .iter()
                .any(|string| string.value == record.old),
            "original name still present after rename: {}",
            record.old
        );
    }
    println!(
        "rename via emitter OK: {} symbols renamed, output={} bytes",
        result.report.records.len(),
        result.bytes.len()
    );
}

/// The complete Layer-1b + Layer-2 pipeline at the `shield-dex` level,
/// mirroring `ProductionBuildContext::transform_dex` for one DEX unit
/// with renaming skipped (the production guard disables renaming for
/// this APK because it ships native libraries).
#[test]
#[allow(clippy::too_many_lines)]
fn real_dex_full_rewrite() {
    let Some((_bytes, dex)) = parse_real_dex() else {
        println!("skipped: NEXORA_SHIELD_REAL_DEX is not set");
        return;
    };
    let before = inventory(&dex);
    let insns_before = method_insns(&dex);
    let selection = SelectorResolver::resolve(&dex, &[]).expect("select all");
    let flow_config = FlowConfig::default();

    // String plan, built twice as production does: first against the
    // structurally rewritable set, then against the final rewrite set.
    let structurally: BTreeSet<u32> = selection
        .methods
        .iter()
        .copied()
        .filter(|method| structurally_rewritable(&dex, *method, &flow_config))
        .collect();
    let plan =
        StringObfuscationPlan::build(&dex, &structurally, &BTreeSet::new(), flow_config.seed);
    let rewrite_set: BTreeSet<u32> = structurally
        .iter()
        .copied()
        .filter(|method| assess_method(&dex, *method, &flow_config, &plan).rewritable)
        .collect();
    let plan = StringObfuscationPlan::build(&dex, &rewrite_set, &BTreeSet::new(), flow_config.seed);
    println!(
        "flow plan: structurally_rewritable={} rewrite_set={} strings_encoded={}",
        structurally.len(),
        rewrite_set.len(),
        plan.encodings.len()
    );

    // Fixed-width string table patches (encoded literals only; no asset
    // renames in this DEX-level test).
    let mut patches: BTreeMap<u32, String> = BTreeMap::new();
    for (string_idx, encoded) in &plan.encodings {
        patches.insert(*string_idx, encoded.encoded.clone());
    }
    let patched_bytes = if patches.is_empty() {
        dex.bytes.clone()
    } else {
        DexWriter::patch_strings(&dex, &patches).expect("string table patch")
    };
    let reparsed = DexParser::parse(&patched_bytes).expect("re-parse after string patch");
    let _ = DexValidator::validate(&reparsed).expect("validate after string patch");

    // Flow rewrite of every method in the rewrite set.
    let mut new_code: BTreeMap<u32, NewCode> = BTreeMap::new();
    let mut reports: Vec<MethodFlowReport> = Vec::new();
    let mut flattened = 0_usize;
    for method_idx in &rewrite_set {
        let (code, report) = rewrite_method(&reparsed, *method_idx, &flow_config, &plan)
            .expect("flow rewrite of a selected method");
        if let Some(code) = code {
            flattened += usize::from(report.flattened);
            new_code.insert(*method_idx, code);
        }
        reports.push(report);
    }
    for method_idx in selection.methods.difference(&rewrite_set) {
        let assessment = assess_method(&dex, *method_idx, &flow_config, &plan);
        reports.push(MethodFlowReport {
            method_idx: *method_idx,
            flattened: false,
            opaque_predicates: 0,
            strings_decoded: 0,
            blocks_before: assessment.blocks,
            skipped_reason: assessment.reason,
        });
    }
    println!(
        "flow rewrite: methods_with_new_code={flattened} new_code_items={}",
        new_code.len()
    );

    let (final_bytes, rebuild_report) =
        rebuild_with_code(&reparsed, &new_code).expect("rebuild with rewritten code");
    maybe_write_output("full_rewrite.dex", &final_bytes);
    let rebuilt = DexParser::parse(&final_bytes).expect("rebuilt DEX must re-parse");
    let _ = DexValidator::validate(&rebuilt).expect("rebuilt DEX must validate");
    // Diagnostics for the round-3 report: which table (if any) differs,
    // and the narrowest original code_off ULEB width in the rewrite set
    // (the round-2 failure was a width-3 original meeting a 4-byte need).
    let min_width = rewrite_set
        .iter()
        .filter_map(|method_idx| dex.code_for_method(*method_idx))
        .map(|code| uleb_len(code.offset))
        .min()
        .unwrap_or(0);
    let min_code_off = rewrite_set
        .iter()
        .filter_map(|method_idx| dex.code_for_method(*method_idx))
        .map(|code| code.offset)
        .min()
        .unwrap_or(0);
    println!(
        "rebuild OK: methods_rewritten={} code_items_appended={} bytes_grown={} min_rewrite_code_off={} min_uleb_width={}",
        rebuild_report.methods_rewritten,
        rebuild_report.code_items_appended,
        rebuild_report.bytes_grown,
        min_code_off,
        min_width
    );
    println!(
        "table comparison: strings {}->{} types_eq={} protos_eq={} fields_eq={} methods_eq={} classes {}->{}",
        dex.strings.len(),
        rebuilt.strings.len(),
        dex.types == rebuilt.types,
        dex.protos == rebuilt.protos,
        dex.fields == rebuilt.fields,
        dex.methods == rebuilt.methods,
        dex.classes.len(),
        rebuilt.classes.len()
    );
    // Replicate verify_flow_rewrite's first check condition by condition
    // (it uses an offset-insensitive protos_match, not raw ProtoId ==).
    let protos_match = dex.protos.len() == rebuilt.protos.len()
        && dex
            .protos
            .iter()
            .zip(rebuilt.protos.iter())
            .all(|(before, after)| {
                before.shorty_idx == after.shorty_idx
                    && before.return_type_idx == after.return_type_idx
                    && before.parameters == after.parameters
            });
    println!(
        "first-check conditions: strings_len_eq={} types_eq={} protos_match={} fields_eq={} methods_eq={} classes_len_eq={}",
        dex.strings.len() == rebuilt.strings.len(),
        dex.types == rebuilt.types,
        protos_match,
        dex.fields == rebuilt.fields,
        dex.methods == rebuilt.methods,
        dex.classes.len() == rebuilt.classes.len()
    );
    // And the class_data field comparison (second check) plus the
    // unrewritten-method code comparison inputs, so the report can say
    // exactly which assertion fired.
    let fields_changed = dex.class_data.iter().any(|(class_idx, original_data)| {
        let Some(rebuilt_data) = rebuilt.class_data.get(class_idx) else {
            return true;
        };
        original_data.static_fields != rebuilt_data.static_fields
            || original_data.instance_fields != rebuilt_data.instance_fields
    });
    println!("class_data encoded fields changed: {fields_changed}");
    verify_flow_rewrite(&dex, &rebuilt, &reports, &plan).expect("flow rewrite verification");
    assert_inventory_kept(before, inventory(&rebuilt));
    // Every method the flow pass did not rewrite must be byte-identical.
    let insns_after = method_insns(&rebuilt);
    for (method_idx, before_insns) in &insns_before {
        if new_code.contains_key(method_idx) {
            continue;
        }
        assert_eq!(
            insns_after.get(method_idx),
            Some(before_insns),
            "unrewritten method {method_idx} changed its instructions"
        );
    }
    println!(
        "full rewrite OK: methods_rewritten={} bytes_grown={} output={} bytes",
        rebuild_report.methods_rewritten,
        rebuild_report.bytes_grown,
        final_bytes.len()
    );
}
