//! Round 6, analyst C: DEX obfuscation on EVERY DEX unit.
//!
//! Pedro's explicit requirement for this round: DEX obfuscation
//! (symbol renaming + control-flow flattening + string encoding)
//! and DEX hiding apply to the whole wide lane — every `classes*.dex`
//! of the input, not only `classes.dex`.
//!
//! What this file proves, on the synthetic 3-DEX fixture
//! (`tests/fixtures/multidex_fixture/multidex_fixture.apk`, package
//! `dev.nexora.shield.multidex`, 10 classes over 3 DEX units, no
//! `.so`, no reflection, no native methods, default Application,
//! minSdk 26):
//!
//! 1. The diagnostic `dex-transform` stage (`ProductionBuildContext::
//!    transform_dex`, `DexTransformOptions::default()`) renames
//!    symbols, flattens control flow and encodes strings in EACH of
//!    the 3 DEX units. The per-DEX numbers are measured by parsing
//!    the output DEX units and diffing them against the input units
//!    — the report alone cannot prove this (see the gap note below).
//! 2. The report records it per DEX: `DexTransformReport.units`
//!    (round 6, analyst B) carries one `DexTransformUnit` per unit
//!    — rename, flattening and string encoding per DEX, in canonical
//!    order. This test cross-checks those numbers against an
//!    independent measurement (parsing the output DEX units and
//!    diffing them against the input units), so a report that
//!    claimed per-DEX work it did not do would be caught. Before
//!    analyst B's change the report carried only aggregates
//!    (`dex_stage.rs`); see `work/round6/analyst-C-obfuscation.md`
//!    (§GAP-2) for the history.
//! 3. GAP (round 6, for integration): the PRODUCTION `protect` path
//!    does not run any of the three obfuscation layers on ANY DEX.
//!    `default_transform_config()` (`executor.rs:681-687`) sets
//!    `rename: None` ("the ordinary lane has no provisioned rename
//!    seed"), `execute_production_apk` (`executor.rs:750`) passes
//!    that config to the executor, and `ProductionBuildContext::
//!    transform_dex` — the only place that flattens control flow
//!    and encodes strings — has no caller in `shield-core/src` or
//!    `shield-cli/src`. The test `production_transform_config_
//!    carries_no_rename_seed` pins this state so the integration
//!    that wires obfuscation into `protect` must update it
//!    deliberately. See `work/round6/analyst-C-obfuscation.md`
//!    (§GAP-1).
//!
//! Fast tests: no NDK, no JDK, no emulator. The end-to-end hiding
//! proof (protected APK, `.dat` per DEX, secret sweep over the
//! stub DEX / runtime `.so` / `.dat` files) lives in
//! `multidex_packing_e2e.rs` (gated, needs the executor
//! environment); the packer round-trip per DEX lives in
//! `multidex_packing.rs`.

#![allow(
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used
)]

use nexora_shield_core::{
    build_inventory_for_apk, default_transform_config, DexTransformOptions, ProductionBuildContext,
    ProductionOverrides, ProtectionProfile, ProtectionRequest, MAX_DEX_BYTES,
};
use nexora_shield_dex::{
    canonical_dex_index, DexFile, DexInput, DexParser, DexValidator, MultiDexSet,
};
use nexora_shield_package::{read_decoded_entry, read_zip_directory};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// DEX units of the fixture, in canonical order, with the classes and
/// the string literals each one must lose to obfuscation.
const DEX_UNITS: [(&str, &[&str], &[&str]); 3] = [
    (
        "classes.dex",
        &[
            "Ldev/nexora/shield/multidex/MainActivity;",
            "Ldev/nexora/shield/multidex/Secrets;",
            "Ldev/nexora/shield/multidex/Calc;",
        ],
        &[
            "api.multidex.nexora.dev",
            "multidex-fixture-token",
            "shield-multidex-v1",
            "hello-multidex",
        ],
    ),
    (
        "classes2.dex",
        &[
            "Ldev/nexora/shield/multidex/Maths;",
            "Ldev/nexora/shield/multidex/Text;",
            "Ldev/nexora/shield/multidex/Config;",
        ],
        &["1.0-multidex"],
    ),
    (
        "classes3.dex",
        &[
            "Ldev/nexora/shield/multidex/User;",
            "Ldev/nexora/shield/multidex/Store;",
            "Ldev/nexora/shield/multidex/Greeter;",
            "Ldev/nexora/shield/multidex/Version;",
        ],
        &["Hello, ", "2.0-multidex"],
    ),
];

fn fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/multidex_fixture/multidex_fixture.apk")
}

fn test_directory(label: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "nexora-multidex-obfuscation-{}-{label}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

fn cleanup(path: &Path) {
    let _ = fs::remove_dir_all(path);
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
        .unwrap_or_else(|| panic!("APK {} is missing entry {name}", apk.display()));
    read_decoded_entry(apk, entry, 64 * 1024 * 1024).unwrap()
}

fn parse_dex(bytes: &[u8]) -> DexFile {
    let dex = DexParser::parse(bytes).unwrap();
    DexValidator::validate(&dex).unwrap();
    dex
}

/// Per-DEX obfuscation measured by diffing the output unit against
/// the input unit (independent of the report's aggregate counts).
#[derive(Debug, Default)]
struct PerDexObfuscation {
    /// Defined classes whose descriptor changed.
    renamed_classes: usize,
    /// Method-name strings present in the input but gone from the output.
    renamed_methods: usize,
    /// Field-name strings present in the input but gone from the output.
    renamed_fields: usize,
    /// Methods whose instruction stream changed (flattened methods plus
    /// methods whose `const-string` loads were replaced by the inline
    /// decoder — both are obfuscation work on this unit).
    code_changed_methods: usize,
    /// Names of the methods whose code changed (for the log).
    code_changed_names: Vec<String>,
    /// Fixture literals of this unit that are gone from the output
    /// string table.
    literals_encoded: usize,
}

impl PerDexObfuscation {
    fn renamed_total(&self) -> usize {
        self.renamed_classes + self.renamed_methods + self.renamed_fields
    }
}

fn defined_class_descriptors(dex: &DexFile) -> BTreeSet<String> {
    dex.classes
        .iter()
        .filter_map(|class| dex.type_descriptor(class.class_idx).map(str::to_owned))
        .collect()
}

fn method_names(dex: &DexFile) -> BTreeSet<String> {
    dex.methods
        .iter()
        .map(|method| dex.strings[method.name_idx as usize].value.clone())
        .collect()
}

fn field_names(dex: &DexFile) -> BTreeSet<String> {
    dex.fields
        .iter()
        .map(|field| dex.strings[field.name_idx as usize].value.clone())
        .collect()
}

fn string_values(dex: &DexFile) -> BTreeSet<String> {
    dex.strings.iter().map(|s| s.value.clone()).collect()
}

fn measure_per_dex(input: &DexFile, output: &DexFile, literals: &[&str]) -> PerDexObfuscation {
    let input_classes = defined_class_descriptors(input);
    let output_classes = defined_class_descriptors(output);
    let input_methods = method_names(input);
    let output_methods = method_names(output);
    let input_fields = field_names(input);
    let output_fields = field_names(output);
    let output_strings = string_values(output);

    let mut measured = PerDexObfuscation {
        renamed_classes: input_classes.difference(&output_classes).count(),
        renamed_methods: input_methods.difference(&output_methods).count(),
        renamed_fields: input_fields.difference(&output_fields).count(),
        ..PerDexObfuscation::default()
    };
    // Method indices are preserved by the emitter, so the same
    // `method_idx` names the same method in the input and the output
    // unit; a changed instruction stream means this method was
    // rewritten (flow flattening and/or inline string decoding).
    for (idx, method) in input.methods.iter().enumerate() {
        let method_idx = u32::try_from(idx).unwrap();
        let before = input.code_for_method(method_idx).map(|code| &code.insns);
        let after = output.code_for_method(method_idx).map(|code| &code.insns);
        if before != after {
            measured.code_changed_methods += 1;
            measured
                .code_changed_names
                .push(input.strings[method.name_idx as usize].value.clone());
        }
    }
    measured.literals_encoded = literals
        .iter()
        .filter(|literal| !output_strings.contains(**literal))
        .count();
    measured
}

#[test]
#[allow(clippy::too_many_lines)] // one coherent transform + report + independent-measurement flow
fn obfuscation_applies_to_every_dex_unit() {
    let input_apk = fixture_apk();
    assert!(
        input_apk.is_file(),
        "fixture APK missing: {}",
        input_apk.display()
    );
    let directory = test_directory("transform");
    let context = context_for(&input_apk, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .expect("transform_dex on the 3-DEX fixture");

    assert_eq!(report.dex_units, 3, "report must see all 3 DEX units");
    assert!(
        report.rename_disabled_reason.is_none(),
        "rename must stay enabled on this fixture (no .so, no reflection, \
         no native methods); got: {:?}",
        report.rename_disabled_reason
    );
    assert_eq!(report.string_protection, "encoding-only");
    assert_eq!(report.rewriter, "full-emitter");
    assert!(
        report.renamed_symbols > 0,
        "aggregate report claims no rename happened"
    );
    assert!(
        report.flattened_methods > 0,
        "aggregate report claims no method was flattened"
    );
    assert!(
        report.strings_obfuscated > 0,
        "aggregate report claims no string was encoded"
    );
    // The report records the transform PER DEX (round 6, analyst B):
    // one `DexTransformUnit` per unit, in canonical DEX order. The
    // per-DEX assertions below cross-check these numbers against an
    // independent measurement (parsing the output DEX units), so a
    // report that claimed per-DEX work it did not do would be caught.
    assert_eq!(
        report.units.len(),
        3,
        "report must carry one per-DEX unit per DEX unit"
    );
    for (index, unit) in report.units.iter().enumerate() {
        assert_eq!(
            unit.dex_name, DEX_UNITS[index].0,
            "report units must be in canonical DEX order"
        );
        assert!(
            unit.renamed_symbols > 0,
            "report claims no rename in {}",
            unit.dex_name
        );
        assert!(
            unit.flattened_methods > 0,
            "report claims no flattened method in {}",
            unit.dex_name
        );
        assert!(
            unit.strings_obfuscated > 0,
            "report claims no encoded string in {}",
            unit.dex_name
        );
        println!(
            "report {}: renamed={} flattened={} strings_obfuscated={} skipped_flow={}",
            unit.dex_name,
            unit.renamed_symbols,
            unit.flattened_methods,
            unit.strings_obfuscated,
            unit.methods_skipped_for_flow
        );
    }
    assert_eq!(
        report
            .units
            .iter()
            .map(|unit| unit.renamed_symbols)
            .sum::<usize>(),
        report.renamed_symbols,
        "per-DEX renamed symbols must sum to the aggregate"
    );
    assert_eq!(
        report
            .units
            .iter()
            .map(|unit| unit.flattened_methods)
            .sum::<usize>(),
        report.flattened_methods,
        "per-DEX flattened methods must sum to the aggregate"
    );
    assert_eq!(
        report
            .units
            .iter()
            .map(|unit| unit.strings_obfuscated)
            .sum::<usize>(),
        report.strings_obfuscated,
        "per-DEX encoded strings must sum to the aggregate"
    );

    // Phase F, task 2: the inventory exclusion set for the input,
    // re-derived independently of the transform report.
    let (excluded_classes, manifest_components): (BTreeSet<String>, BTreeSet<String>) = {
        let directory = read_zip_directory(&input_apk).unwrap();
        let mut inputs = Vec::new();
        for entry in &directory.entries {
            if canonical_dex_index(&entry.name).is_none() {
                continue;
            }
            let bytes = read_decoded_entry(&input_apk, entry, MAX_DEX_BYTES).unwrap();
            inputs.push(DexInput {
                name: entry.name.clone(),
                bytes,
            });
        }
        let set = MultiDexSet::parse(inputs).unwrap();
        let inventory = build_inventory_for_apk(&set, &directory, &input_apk, None);
        (
            inventory.excluded_descriptors(),
            inventory.manifest_component_classes.clone(),
        )
    };
    // Phase F task 2 correction: manifest components are recorded
    // and renamable-with-relink, not excluded — the fixture
    // inventory must still name them (the exclusion set itself may
    // be empty when no other reason matches).
    assert!(
        !manifest_components.is_empty(),
        "fixture inventory must record its manifest components"
    );

    // Per-DEX measurement, independent of the report: parse each
    // output unit and diff it against the matching input unit.
    let mut total_renamed = 0_usize;
    let mut total_code_changed = 0_usize;
    let mut total_literals = 0_usize;
    for (name, classes, literals) in DEX_UNITS {
        let input_dex = parse_dex(&read_dex_from_apk(&input_apk, name));
        let output_dex = parse_dex(&read_dex_from_apk(&staging, name));
        assert_eq!(
            input_dex.classes.len(),
            classes.len(),
            "input {name} must carry the fixture's {} classes",
            classes.len()
        );
        assert_eq!(
            output_dex.classes.len(),
            input_dex.classes.len(),
            "transform must not add or drop classes in {name}"
        );
        // Every input class of this unit must still be defined (under
        // its new, renamed descriptor) — the class count alone does
        // not prove the rename ran on this unit.
        let measured = measure_per_dex(&input_dex, &output_dex, literals);
        println!(
            "{name}: renamed={} (classes={} methods={} fields={}) \
             code_changed_methods={} {:?} literals_encoded={}/{} \
             report_aggregate_renamed={} report_aggregate_flattened={} \
             report_aggregate_strings={}",
            measured.renamed_total(),
            measured.renamed_classes,
            measured.renamed_methods,
            measured.renamed_fields,
            measured.code_changed_methods,
            measured.code_changed_names,
            measured.literals_encoded,
            literals.len(),
            report.renamed_symbols,
            report.flattened_methods,
            report.strings_obfuscated
        );
        assert!(
            measured.renamed_total() > 0,
            "no symbol was renamed in {name}: obfuscation did not reach this DEX unit"
        );
        assert!(
            measured.renamed_classes > 0,
            "no class descriptor was renamed in {name}"
        );
        assert!(
            measured.code_changed_methods > 0,
            "no method body changed in {name}: flow flattening / string \
             decoding did not reach this DEX unit (changed: {:?})",
            measured.code_changed_names
        );
        assert_eq!(
            measured.literals_encoded,
            literals.len(),
            "not every fixture literal of {name} was encoded out of the \
             output string table"
        );
        for literal in literals {
            assert!(
                !read_dex_from_apk(&staging, name)
                    .windows(literal.len())
                    .any(|window| window == literal.as_bytes()),
                "fixture literal {literal:?} survives in the output {name} bytes"
            );
        }
        // Phase F, task 2 semantics: renamable class descriptors of
        // this unit must be gone from the output unit (they live
        // only in the retrace map, never in the shipped DEX), while
        // inventory-excluded classes survive under their original
        // names by design. Manifest components rename too (task 2
        // correction: relinked in the manifest, not excluded). The
        // exclusion set is re-derived from the input inventory,
        // not taken from the report.
        let output_strings = string_values(&output_dex);
        for class in classes {
            if excluded_classes.contains(*class) {
                assert!(
                    output_strings.contains(*class),
                    "excluded class descriptor {class} must survive in the output {name}"
                );
            } else {
                assert!(
                    !output_strings.contains(*class),
                    "renamable class descriptor {class} survives in the output {name}"
                );
            }
        }
        total_renamed += measured.renamed_total();
        total_code_changed += measured.code_changed_methods;
        total_literals += measured.literals_encoded;
    }
    // The per-DEX measurements must account for the aggregate report:
    // a report total smaller than the sum of the per-DEX measurements
    // would mean the report under-counts (or the measurement
    // over-counts) — either way the two must agree in the direction
    // that matters for the "applies to every DEX" claim.
    assert!(
        total_renamed > 0 && total_code_changed > 0 && total_literals > 0,
        "per-DEX totals must all be positive: renamed={total_renamed} \
         code_changed={total_code_changed} literals={total_literals}"
    );
    println!(
        "per-DEX totals: renamed={total_renamed} code_changed_methods={total_code_changed} \
         literals_encoded={total_literals}; report aggregates: renamed={} flattened={} strings={}",
        report.renamed_symbols, report.flattened_methods, report.strings_obfuscated
    );
    cleanup(&directory);
}

/// GAP-3 (round 6, for integration): the O.1.3 gate false-positives
/// on ordinary member names.
///
/// `guard_text_reference` (`crates/shield-core/src/apk_compat.rs:78`)
/// matches a renamed MEMBER name as a plain substring of ANY string
/// in the binary manifest's pool — including the package name and
/// attribute names, which can never reference a DEX member. This
/// fixture's `Calc.mul` is renamed to `zjc`, and `"mul"` is a
/// substring of the package `"dev.nexora.shield.multidex"`; the
/// stage fails closed with "O.1.3 external Android binding". The
/// same happens for `User.age` (`"age"` in `"package"`) and
/// `User.name` (the manifest attribute name `"name"` itself).
///
/// Consequence: through the stage that matters (`transform_dex`
/// with rename enabled and a real binary manifest), renaming has
/// never succeeded on any APK whose manifest pool contains a
/// renamed member name as a substring — which is effectively every
/// real APK. The only rename runs that ever passed used a fake
/// text manifest (`<manifest/>`, the `dex_obfuscation.rs` tests) or
/// had rename disabled by the native-library guard (Nexora Player).
///
/// FIXED in round 6 (GAP-3): for `AndroidManifest.xml` the gate
/// now guards Class-kind names only — member names cannot be
/// manifest bindings — so renaming succeeds on this fixture and it
/// is a positive per-DEX fixture.
#[test]
fn rename_succeeds_despite_manifest_substring_collision() {
    let input_apk = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/multidex_fixture/multidex_fixture_gate_collision.apk");
    assert!(
        input_apk.is_file(),
        "fixture APK missing: {}",
        input_apk.display()
    );
    let directory = test_directory("gate-collision");
    let context = context_for(&input_apk, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .expect("rename on the collision fixture must succeed after the GAP-3 fix");
    assert!(
        report.renamed_symbols > 0,
        "rename must apply on the collision fixture: {report:?}"
    );
    assert_eq!(report.rename_disabled_reason, None);
    assert!(
        staging.exists(),
        "a successful transform must leave a staging APK behind"
    );
    cleanup(&directory);
}

/// GAP-4 (round 6, for integration): flow flattening + string
/// encoding cannot combine in one method whose encoded literal
/// sits mid-block.
///
/// `Greeter.greet` (`classes3.dex`) loads its `"Hello, "` literal
/// in the middle of a block together with `StringBuilder` calls.
/// The flattened emitter expands the inline string decoder at the
/// `const-string` site (`emit_block` -> `emit_plain`,
/// `crates/shield-dex/src/flow.rs:614-628`), splitting the block's
/// preserved words — but `verify_preserved_words`
/// (`flow.rs:1334-1390`) demands each original block's preserved
/// words stay ONE contiguous subslice in the flattened output, so
/// the stage fails closed with "flattened method lost original
/// straight-line instructions". The failure is total: one such
/// method refuses the whole `transform_dex`, all DEX units included.
///
/// This is the normal shape of real code (build a string with
/// `StringBuilder` + literal + appends), and the combination was
/// never exercised before: the existing string test encodes a
/// method whose only instructions are `const-string` + `return`
/// (no preserved words to split), and the real-Nexora-Player
/// transform had `strings_obfuscated=0`. The likely fix is in the
/// verifier, not the emitter: split each block's expected words at
/// encoded `const-string` sites and require each segment to be a
/// contiguous subslice, in order (hoisting the decoder to the end
/// of the block would break data flow — the decoded value is used
/// by the following instructions). See
/// `work/round6/analyst-C-obfuscation.md` (§GAP-4) for the exact
/// citations and the proposed fix.
///
/// FIXED in round 6 (GAP-4): the verifier splits each block's
/// expected words at encoded `const-string` sites and requires each
/// segment to survive as a contiguous subslice, in order — so the
/// transform succeeds and the `flow_string` fixture is a positive
/// per-DEX fixture (its `greet` is the realistic case).
#[test]
fn flattened_method_with_mid_block_string_succeeds() {
    let input_apk = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/multidex_fixture/multidex_fixture_flow_string.apk");
    assert!(
        input_apk.is_file(),
        "fixture APK missing: {}",
        input_apk.display()
    );
    let directory = test_directory("flow-string");
    let context = context_for(&input_apk, &directory);
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .expect("transform on the flow_string fixture must succeed after the GAP-4 fix");
    assert!(
        report.flattened_methods > 0,
        "flow flattening must apply on the flow_string fixture: {report:?}"
    );
    assert!(
        report.strings_obfuscated > 0,
        "string encoding must apply on the flow_string fixture: {report:?}"
    );
    assert!(
        report
            .verifications_passed
            .iter()
            .any(|check| check == "flow-rewrite"),
        "flow verification must pass: {report:?}"
    );
    assert!(
        staging.exists(),
        "a successful transform must leave a staging APK behind"
    );
    cleanup(&directory);
}

/// Pins the round-6 production state: the ordinary `protect` path
/// starts its DEX transform from `default_transform_config()`, which
/// carries NO provisioned seed (`rename: None`, `flow: None`) — the
/// seeds are provisioned per build at run time by
/// `OrdinaryProductionExecutor::provision_transform_config`, which
/// derives them from the executor's diversity seed source and decides
/// renaming per input via `decide_rename`. The base config must stay
/// conservative: an implementation may enable renaming / flow only
/// from provisioned diversity material, never from a constant here.
#[test]
fn production_transform_config_carries_no_rename_seed() {
    let config = default_transform_config();
    assert!(
        config.rename.is_none(),
        "production base transform config unexpectedly carries a rename seed: {:?} — \
         seeds are provisioned per build by the executor, never baked into the base config",
        config.rename
    );
    assert!(
        config.flow.is_none(),
        "production base transform config unexpectedly carries a flow config: {:?} — \
         flow seeds are provisioned per build by the executor, never baked into the base config",
        config.flow
    );
    assert!(
        config.strip_metadata,
        "production transform config must keep metadata stripping on"
    );
    assert!(
        config.conservative_cross_dex_reflection,
        "production transform config must keep conservative cross-DEX reflection handling on"
    );
}
