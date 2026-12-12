//! Phase O.1 diagnostic DEX transformation and verified ZIP32 reconstruction.
//! This unsigned staging artifact is never a production protection result.

use crate::apk_compat::ClassReferenceChange;
use crate::dex_selection::DexTransformOptions;
use crate::modules::{MethodSkipped, O3Outcome};
use crate::obfuscation_inventory::{
    build_inventory_for_apk, inventory_rename_selection, unresolvable_reflection_blockers,
    ObfuscationExclusionSummary, ObfuscationInventory, ObfuscationInventorySummary,
    ObfuscationLevel,
};
use crate::{CoreError, ProductionBuildContext, Result, MAX_DEX_BYTES, MAX_TOTAL_DEX_BYTES};
use nexora_shield_crypto::{seal_retrace_map, KeySchedule, RetraceMap, RetraceRecord};
use nexora_shield_dex::{
    assess_method, canonical_dex_index, const_string_sites, find_shared_member_name_collision,
    is_literal_only_string, non_code_string_refs, rebuild_with_code_and_renames, rewrite_method,
    structurally_rewritable, verify_flow_rewrite, CompatibilityAnalyzer, DexInput, DexParser,
    DexRewriteOutput, DexValidator, DexWriter, FlowConfig, FlowLayerConfig, MethodFlowReport,
    MultiDexRewriteConfig, MultiDexSet, NewCode, O3Mode, ReflectionAllowlist, ReflectionSymbol,
    RenameConfig, Selection, StringObfuscationPlan, SHARED_MEMBER_NAME_ERROR,
};
use nexora_shield_package::{
    crc32_ieee, is_legacy_signature_entry, read_decoded_entry, read_stored_entry,
    read_zip_directory, rewrite_stored_entries, rewrite_with_additions_and_deletions, sha256_file,
    verify_apk_structure, verify_preserved_entry_payload, ZipDirectory,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

// Bind the validated multidex input set and its exact source bytes.
type LoadedDexSources = (Vec<DexInput>, BTreeMap<String, Vec<u8>>);
type StagedRewriteRecords = (
    StagedDexResult,
    BTreeMap<String, Vec<u8>>,
    Vec<RetraceRecord>,
);

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StagedDexResult {
    pub dex_units: usize,
    pub changed_dex_units: usize,
    pub skipped_cross_dex_rename_units: usize,
    pub source_files_removed: usize,
    pub debug_info_detached: usize,
    pub name_records: usize,
    pub verified_code_items: usize,
    /// Methods flattened by the flow layers (0 when the staging
    /// config carries no flow layers).
    pub flattened_methods: usize,
    /// String literals encoded by the flow layers (0 when the staging
    /// config carries no flow layers).
    pub strings_obfuscated: usize,
    /// Why renaming did not run (`None` when it ran). Always
    /// recorded — including "not requested" — so the evidence says
    /// why a protected APK carries unrenamed symbols.
    pub rename_disabled_reason: Option<String>,
    /// Why the flow/string layers did not run (`None` when they ran).
    pub flow_disabled_reason: Option<String>,
    /// Whether the rename layer ran for this build (round 11 Fase
    /// 1, Grupo 1): `false` when the rename decision or the
    /// profile disabled it, or when no rename config was
    /// provisioned. The module-application derivation reads this,
    /// not the absence of a reason — a run with renaming
    /// disabled by a missing seed records no reason of its own.
    pub rename_ran: bool,
    /// Whether the string-encoding layer ran for this build
    /// (round 11 Fase 1, Grupo 1, O1): the flow config existed
    /// and asked for string encoding. `false` when O1 was not
    /// selected, when the profile turned the layers off, or when
    /// no flow config was provisioned.
    pub strings_layer_ran: bool,
    /// Why no strings were encoded (`None` when the layer ran and
    /// its plan was available — even when zero literals were
    /// eligible). Set to the plan's own reason when the layer ran
    /// but the plan was unavailable (DEX without the decoder
    /// prerequisites), to the selection/profile reason when the
    /// layer did not run by selection, and to the no-seed reason
    /// when no flow config was provisioned. The executor owns
    /// the selection wording; staging records the layer's own
    /// reason and the executor refines it.
    pub strings_layer_disabled_reason: Option<String>,
    /// Grupo 4 (O3): per-method control-flow record (mode,
    /// flattened, opaque predicates, refused with reasons,
    /// V1-marked excluded, marked names not found).
    pub o3: O3Outcome,
    /// Opaque blobs the emitter copied into the staged DEX units, per
    /// map-list type. Zero when a unit was produced without an emitter
    /// pass (byte-identical round-trip).
    pub opaque_blobs_copied: OpaqueBlobCounts,
    /// Verification checks the per-unit audits actually passed, in
    /// first-seen order, deduplicated.
    pub verifications_passed: Vec<String>,
    pub output_sha256: String,
    /// Manifest class-reference changes applied by the round-7 (R4)
    /// relinker: which manifest field changed, from what name to
    /// what name (UNIVERSAL-PLAN §1.8.1 — the guard records the diff,
    /// not just the Application name).
    pub manifest_diff: Vec<ClassReferenceChange>,
    /// Resource-XML class-reference changes applied by the same
    /// relinker (`res/**/*.xml`).
    pub resource_diff: Vec<ClassReferenceChange>,
    /// DEX classes kept under their original names by an explicit
    /// caller exclusion (`RenameConfig.excluded_classes`). Classes
    /// bound by `resources.arsc` are NOT listed here: since O.1.3
    /// they are renamed and relinked by the bounded table relinker
    /// when safe, and the stage fails closed otherwise.
    pub arsc_allowlisted_classes: Vec<String>,
    /// Per-DEX transform evidence, in canonical DEX order (round 6):
    /// what the transform did to each unit, so the evidence records
    /// the transform per DEX instead of only in aggregate. Serialised
    /// into the rich production evidence with the rest of this struct.
    pub units: Vec<StagedDexUnit>,
    /// The reflection allowlist computed for the set (round 7, R3):
    /// which symbols reflection can name, by which route each name
    /// arrived, and whether an unresolvable name disabled renaming.
    /// `None` only when the allowlist analysis itself failed.
    pub reflection_allowlist: Option<ReflectionAllowlistReport>,
    /// Phase F task 1: the obfuscation inventory (counts by
    /// category), recorded whether or not renaming ran — a run with
    /// exclusions still emits evidence (degradation, not silence).
    /// `None` only on paths that predate the inventory (test
    /// fixtures). The full per-class map is the inventory itself,
    /// consumed by the later passes and the sealed retrace sidecar,
    /// not the public report.
    pub obfuscation_inventory: Option<ObfuscationInventorySummary>,
    /// Exclusions for the public evidence: reason → count + up to
    /// 5 examples, never full name lists (see
    /// `ObfuscationExclusionSummary`).
    pub obfuscation_exclusions: Vec<ObfuscationExclusionSummary>,
    /// The obfuscation level actually recorded for this run
    /// (`InventoryOnly` in task 1: the inventory is computed, the
    /// rename guards are unchanged).
    pub obfuscation_level: ObfuscationLevel,
    /// Phase F task 4: `assets/*` entries renamed (zip entry + DEX
    /// literal together). Filename-only: the minSdk 28 gate covers
    /// the encrypted-asset stream (`runtime_assets.rs`), never
    /// filenames, so this runs below 28 too.
    pub assets_renamed_count: usize,
    /// Why asset renaming did not run (`None` when it was eligible;
    /// Standard — no obfuscation provisioned — records its reason).
    pub asset_rename_disabled_reason: Option<String>,
    /// Asset exclusions by reason (Phase F task 4 fix): entries the
    /// planner deliberately did not rename, counted per reason —
    /// currently `protected-asset` for entries the engine selected
    /// for encryption in this run (looked up by original path after
    /// staging). Recorded, never silent; empty when nothing was
    /// excluded for a recorded reason.
    pub asset_exclusions_by_reason: BTreeMap<String, usize>,
    /// Phase F task 4: file-backed `res/*` entries renamed (zip
    /// entry + arsc key pool + arsc file path; ids unchanged).
    pub resources_renamed: usize,
    /// Why resource renaming did not run (`None` when eligible).
    pub resource_rename_disabled_reason: Option<String>,
    /// Resource exclusions by reason (counts + examples), task 4.
    pub resource_exclusions: Vec<crate::resource_rename::ResourceExclusionSummary>,
    /// Phase F task 5: why manifest hygiene stripping did not run
    /// (`None` when it was eligible and ran — possibly removing
    /// zero attributes; Standard records its reason). Removals
    /// themselves are recorded in `manifest_diff`, one entry per
    /// removed attribute (`new` empty = removed).
    pub manifest_hygiene_disabled_reason: Option<String>,
}

/// One reflective call site in the reflection allowlist report
/// (round 7, R3): what was reflected, how the name arrived, and
/// which defined symbols it reaches.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ReflectionSiteReport {
    /// Canonical DEX entry name, e.g. `classes2.dex`.
    pub dex_name: String,
    /// Index of the method holding the call, in its DEX's `method_ids`.
    pub method_idx: u32,
    /// Instruction offset of the reflective call, in code units.
    pub offset: u32,
    /// Reflective API, e.g. `Ljava/lang/Class;->forName`.
    pub api: String,
    /// What the call reflects: `class`, `method`, `field`,
    /// `constructor` or `proxy`.
    pub kind: String,
    /// The reflected name, when it was resolved statically.
    pub name: Option<String>,
    /// How the name arrived: `literal`, `concatenation`, `array`,
    /// `asset`, `prefix`, `config` or `unresolved`.
    pub via: String,
    /// Known literal prefix, when only a prefix was resolvable.
    pub prefix: Option<String>,
    /// Owner class descriptor, when the receiver class is known.
    pub owner: Option<String>,
    /// Literal string values that built the name.
    pub literal_parts: Vec<String>,
    /// Defined symbols this site reaches, in `describe()` form.
    pub symbols: Vec<String>,
    /// Human-readable reason, when the name could not be resolved.
    pub unresolved_reason: Option<String>,
}

/// The reflection allowlist recorded in the transform report
/// (round 7, R3): every symbol reachable by name, every detected
/// site with how its name arrived, and whether an unresolvable site
/// forced rename off for the whole set.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ReflectionAllowlistReport {
    /// Symbols defined in the DEX set that a reflective call can name.
    pub symbols: Vec<String>,
    /// Every detected reflective call site, in canonical DEX order.
    pub sites: Vec<ReflectionSiteReport>,
    /// True when a site's name cannot be resolved even to a prefix:
    /// it could name any symbol in any unit, so no unit renamed.
    pub rename_disabled: bool,
    /// Which sites force `rename_disabled`, for the report.
    pub rename_disabled_reason: Option<String>,
}

impl ReflectionAllowlistReport {
    /// Convert the analysis result into its serializable report form.
    #[must_use]
    pub fn from_allowlist(allowlist: &ReflectionAllowlist) -> Self {
        Self {
            symbols: allowlist
                .symbols
                .iter()
                .map(ReflectionSymbol::describe)
                .collect(),
            sites: allowlist
                .sites
                .iter()
                .map(|site| ReflectionSiteReport {
                    dex_name: site.dex_name.clone(),
                    method_idx: site.method_idx,
                    offset: site.offset,
                    api: site.api.clone(),
                    kind: match site.kind {
                        nexora_shield_dex::SiteKind::Class => "class".to_owned(),
                        nexora_shield_dex::SiteKind::Method => "method".to_owned(),
                        nexora_shield_dex::SiteKind::Field => "field".to_owned(),
                        nexora_shield_dex::SiteKind::Constructor => "constructor".to_owned(),
                        nexora_shield_dex::SiteKind::Proxy => "proxy".to_owned(),
                        nexora_shield_dex::SiteKind::Resource => "resource".to_owned(),
                    },
                    name: site.name.clone(),
                    via: site.via.to_string(),
                    prefix: site.prefix.clone(),
                    owner: site.owner.clone(),
                    literal_parts: site.literal_parts.clone(),
                    symbols: site
                        .symbols
                        .iter()
                        .map(ReflectionSymbol::describe)
                        .collect(),
                    unresolved_reason: site.unresolved_reason.clone(),
                })
                .collect(),
            rename_disabled: allowlist.rename_disabled,
            rename_disabled_reason: allowlist.rename_disabled_reason.clone(),
        }
    }
}

/// What the DEX transform did to one DEX unit (round 6).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StagedDexUnit {
    /// Canonical DEX entry name, e.g. `classes2.dex`.
    pub dex_name: String,
    /// True when the staged bytes differ from the input bytes.
    pub changed: bool,
    /// Rename records produced for this unit.
    pub renamed_symbols: usize,
    /// True when renaming was skipped for this unit because of
    /// cross-DEX reflection (the rename did not run here).
    pub rename_skipped_for_cross_dex_reflection: bool,
    /// Source files removed from this unit by metadata reduction.
    pub source_files_removed: usize,
    /// Debug-info items detached from this unit by metadata reduction.
    pub debug_info_detached: usize,
    /// Code items the per-unit audit verified as preserved.
    pub verified_code_items: usize,
    /// Methods flattened by the flow layers in this unit.
    pub flattened_methods: usize,
    /// String literals encoded by the flow layers in this unit.
    pub strings_obfuscated: usize,
    /// Selected methods the flow layers skipped in this unit
    /// (structural refusals, plus methods reserved for the executor
    /// runtime).
    pub methods_skipped_for_flow: usize,
}

/// Outcome of the flow + string layers (layers 1b + 2) for one DEX
/// unit, as returned by [`apply_flow_and_string_layers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowLayerUnit {
    /// Canonical DEX entry name.
    pub dex_name: String,
    /// Methods flattened in this unit.
    pub flattened_methods: usize,
    /// Selected methods skipped in this unit.
    pub methods_skipped: usize,
    /// String literals encoded in this unit.
    pub strings_obfuscated: usize,
    /// String literals left as plaintext in this unit.
    pub strings_skipped: usize,
    /// Plaintext literals by skip reason (Phase F task 3 evidence):
    /// the plan's per-literal reasons, counted. Reasons are the
    /// stable strings from `StringObfuscationPlan::build` /
    /// `EncodeSkip::reason`.
    pub strings_skipped_by_reason: BTreeMap<String, usize>,
}

/// Outcome of the flow + string layers (layers 1b + 2) for the whole
/// DEX set, as returned by [`apply_flow_and_string_layers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowLayersOutcome {
    /// Methods flattened across all units.
    pub flattened_methods: usize,
    /// Selected methods skipped across all units.
    pub methods_skipped: usize,
    /// String literals encoded across all units.
    pub strings_obfuscated: usize,
    /// String literals left as plaintext across all units.
    pub strings_skipped: usize,
    /// Plaintext literals by skip reason, across all units (see
    /// [`FlowLayerUnit::strings_skipped_by_reason`]).
    pub strings_skipped_by_reason: BTreeMap<String, usize>,
    /// Set when string encoding was unavailable for a unit.
    pub strings_disabled_reason: Option<String>,
    /// Grupo 4 (O3): per-method outcome across all units.
    pub o3: O3Outcome,
    /// Per-DEX outcome, in canonical DEX order.
    pub units: Vec<FlowLayerUnit>,
}

/// Opaque DEX blobs the full emitter copied into a rewritten DEX, per
/// map-list type. These are the items the emitter copies byte for byte
/// without understanding them (annotation items, encoded arrays, debug
/// info); the counts prove the emitter preserved them instead of
/// silently dropping them. A blob dropped on purpose by metadata
/// reduction is not counted here. This is the serializable mirror of
/// `nexora_shield_dex::OpaqueBlobCounts` (that crate has no serde
/// dependency); convert with [`OpaqueBlobCounts::from_dex`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct OpaqueBlobCounts {
    /// `debug_info_item` blobs (0x2003) copied.
    pub debug_info: usize,
    /// `annotation_item` blobs (0x2004) copied.
    pub annotation_items: usize,
    /// `annotation_set_item` blobs (0x1003) copied.
    pub annotation_sets: usize,
    /// `annotation_set_ref_list` blobs (0x1002) copied.
    pub annotation_set_ref_lists: usize,
    /// `annotations_directory_item` blobs (0x2006) copied.
    pub annotation_directories: usize,
    /// `encoded_array_item` blobs (0x2005) copied.
    pub encoded_arrays: usize,
}

impl OpaqueBlobCounts {
    /// Total opaque blobs copied, across all types.
    #[must_use]
    pub fn total(&self) -> usize {
        self.debug_info
            + self.annotation_items
            + self.annotation_sets
            + self.annotation_set_ref_lists
            + self.annotation_directories
            + self.encoded_arrays
    }

    /// Convert the emitter's counts into the reportable form.
    #[must_use]
    pub fn from_dex(counts: nexora_shield_dex::OpaqueBlobCounts) -> Self {
        Self {
            debug_info: counts.debug_info,
            annotation_items: counts.annotation_items,
            annotation_sets: counts.annotation_sets,
            annotation_set_ref_lists: counts.annotation_set_ref_lists,
            annotation_directories: counts.annotation_directories,
            encoded_arrays: counts.encoded_arrays,
        }
    }

    /// Add another unit's counts into this total.
    pub fn merge(&mut self, other: Self) {
        self.debug_info += other.debug_info;
        self.annotation_items += other.annotation_items;
        self.annotation_sets += other.annotation_sets;
        self.annotation_set_ref_lists += other.annotation_set_ref_lists;
        self.annotation_directories += other.annotation_directories;
        self.encoded_arrays += other.encoded_arrays;
    }
}

/// One renamed embedded asset file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AssetRename {
    pub old_name: String,
    pub new_name: String,
}

/// Outcome of the option-B `dex-transform` stage.
///
/// `string_protection` is always `"encoding-only"`: option B never encrypts
/// strings, because encryption would need key material in the app or in the
/// output. `rename_disabled_reason` is `Some` whenever renaming was turned
/// off by a guard (native libraries, reflection, native methods) — the
/// common case for real apps such as Nexora Player, which ships native
/// libraries. `rewriter` is always `"full-emitter"`: every rewrite in
/// this stage goes through the full DEX emitter (`emit_dex`), never the
/// deleted append-only writer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DexTransformReport {
    pub dex_units: usize,
    pub renamed_symbols: usize,
    pub rename_disabled_reason: Option<String>,
    pub flattened_methods: usize,
    pub methods_skipped_for_flow: usize,
    pub strings_obfuscated: usize,
    pub strings_skipped: usize,
    /// Plaintext literals by skip reason (Phase F task 3): length
    /// bounds, non-literal uses, exclusion categories (reflection
    /// naming, resource names, manifest actions/authorities),
    /// non-rewritable loaders. Never labelled "encrypted".
    pub strings_skipped_by_reason: BTreeMap<String, usize>,
    pub strings_disabled_reason: Option<String>,
    pub string_protection: String,
    /// Always `true`: lazy AEAD string decryption (PLAN-F design
    /// (a)) is designed but NOT implemented — it needs a native
    /// key-lifetime change this stage does not make. See
    /// `docs/PHASE-F-STRING-DECRYPT-DESIGN.md`. Recorded so the
    /// evidence never implies ciphertext strings at rest beyond
    /// the whole-DEX seal option B already provides.
    pub string_aead_deferred: bool,
    pub assets_renamed: Vec<AssetRename>,
    /// Which rewriter produced the output. Always `"full-emitter"`.
    pub rewriter: String,
    /// Opaque blobs the emitter copied into the transformed DEX units.
    pub opaque_blobs_copied: OpaqueBlobCounts,
    /// Verification checks that actually passed during this stage, in
    /// first-seen order, deduplicated: the per-unit audit checks
    /// (`parse`, `validate`, `map-list`, `string-table`,
    /// `structural-tables`, `strings`, `classes-and-code`,
    /// `metadata-report`), plus `flow-rewrite` once the flow
    /// verification passed for every unit, `staged-apk` once the
    /// staged APK re-verified, and `asset-rename` when the asset-rename
    /// pass ran and verified.
    pub verifications_passed: Vec<String>,
    pub output_sha256: String,
    /// Manifest class-reference changes applied by the round-7 (R4)
    /// relinker (see `StagedDexResult::manifest_diff`).
    pub manifest_diff: Vec<ClassReferenceChange>,
    /// Resource-XML class-reference changes applied by the same
    /// relinker (see `StagedDexResult::resource_diff`).
    pub resource_diff: Vec<ClassReferenceChange>,
    /// DEX classes kept under their original names by an explicit
    /// caller exclusion (see
    /// `StagedDexResult::arsc_allowlisted_classes`).
    pub arsc_allowlisted_classes: Vec<String>,
    /// Per-DEX transform evidence, in canonical DEX order (round 6):
    /// rename, flow flattening and string encoding applied to each
    /// unit, so the diagnostic report records the transform per DEX
    /// instead of only in aggregate.
    pub units: Vec<DexTransformUnit>,
    /// The reflection allowlist computed for the set (round 7, R3):
    /// see `StagedDexResult::reflection_allowlist`. `None` only when
    /// the allowlist analysis itself failed.
    pub reflection_allowlist: Option<ReflectionAllowlistReport>,
    /// Phase F task 1: the obfuscation inventory, as in
    /// `StagedDexResult::obfuscation_inventory`.
    pub obfuscation_inventory: Option<ObfuscationInventorySummary>,
    /// Phase F task 1: the exclusions, as in
    /// `StagedDexResult::obfuscation_exclusions`.
    pub obfuscation_exclusions: Vec<ObfuscationExclusionSummary>,
    /// Phase F task 1: the recorded level, as in
    /// `StagedDexResult::obfuscation_level`.
    pub obfuscation_level: ObfuscationLevel,
    /// Phase F task 4: file-backed `res/*` entries renamed (zip
    /// entry + arsc key pool + arsc file path; ids unchanged).
    pub resources_renamed: usize,
    /// Why resource renaming did not run (`None` when eligible).
    pub resource_rename_disabled_reason: Option<String>,
    /// Resource exclusions by reason (counts + examples), task 4.
    pub resource_exclusions: Vec<crate::resource_rename::ResourceExclusionSummary>,
    /// Phase F task 5: why manifest hygiene stripping did not run
    /// (`None` when it was eligible and ran; removals are in
    /// `manifest_diff`).
    pub manifest_hygiene_disabled_reason: Option<String>,
}

/// What the diagnostic DEX transform did to one DEX unit (round 6).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DexTransformUnit {
    /// Canonical DEX entry name, e.g. `classes2.dex`.
    pub dex_name: String,
    /// Rename records produced for this unit.
    pub renamed_symbols: usize,
    /// Methods flattened by control-flow rewriting in this unit.
    pub flattened_methods: usize,
    /// Selected methods skipped by the flow rewrite in this unit.
    pub methods_skipped_for_flow: usize,
    /// String literals encoded in this unit.
    pub strings_obfuscated: usize,
    /// String literals the encoder skipped in this unit.
    pub strings_skipped: usize,
    /// Source files removed from this unit by metadata reduction.
    pub source_files_removed: usize,
    /// Debug-info items detached from this unit by metadata reduction.
    pub debug_info_detached: usize,
}

/// String-table indices in one DEX that name allowlisted symbols
/// (round 7, R3): the exact values the allowlist names (resolved
/// names in every spelling, plus concatenation parts) and any literal
/// under a class prefix. The string layer excludes exactly these
/// indices from encoding, so a reflective lookup still finds its
/// name at runtime.
fn reflection_naming_string_indices(
    dex: &nexora_shield_dex::DexFile,
    allowlist: &ReflectionAllowlist,
) -> BTreeSet<u32> {
    let exact = allowlist.naming_exact_values();
    let prefixes = allowlist.naming_class_prefixes();
    dex.strings
        .iter()
        .enumerate()
        .filter(|(_, string)| {
            exact.contains(&string.value)
                || prefixes
                    .iter()
                    .any(|prefix| string.value.starts_with(prefix.as_str()))
        })
        .map(|(index, _)| u32::try_from(index).unwrap_or(u32::MAX))
        .collect()
}

/// String-table indices in one DEX that name resources resolved by
/// `getIdentifier` (Phase F task 3): the literal names the
/// allowlist's resource sites proved. The string layer excludes
/// exactly these indices from encoding — the task 1 inventory
/// counts the same set as `resource_names`, and
/// `ReflectionAllowlist::naming_resource_names` documents this
/// layer as its consumer. Encoding one would still rebuild the
/// same runtime value, so this is conservative, never correctness-
/// critical; it keeps resource-name literals out of the encoded
/// set by construction.
fn resource_name_string_indices(
    dex: &nexora_shield_dex::DexFile,
    allowlist: &ReflectionAllowlist,
) -> BTreeSet<u32> {
    let names = allowlist.naming_resource_names();
    if names.is_empty() {
        return BTreeSet::new();
    }
    dex.strings
        .iter()
        .enumerate()
        .filter(|(_, string)| names.contains(&string.value))
        .map(|(index, _)| u32::try_from(index).unwrap_or(u32::MAX))
        .collect()
}

/// Manifest string values the string layer must never encode
/// (Phase F task 3, task 1 oracle categories): intent actions
/// (`android.intent.action.*`) and provider-authority-shaped
/// values (dotted, no spaces/slashes/descriptor brackets) from the
/// manifest string pool. Best-effort by design: an unreadable
/// manifest yields an empty set — the core safety of encoding
/// (literal-only + every-site-rewritten) does not depend on this
/// conservative layer, and the APK was already validated upstream.
fn manifest_excluded_string_values(source: &Path, directory: &ZipDirectory) -> BTreeSet<String> {
    let Some(entry) = directory
        .entries
        .iter()
        .find(|entry| entry.name == "AndroidManifest.xml")
    else {
        return BTreeSet::new();
    };
    let Ok(bytes) = read_decoded_entry(source, entry, 16 * 1024 * 1024) else {
        return BTreeSet::new();
    };
    let Ok(pool) = crate::android_binary_xml::inspect_string_pool(&bytes) else {
        return BTreeSet::new();
    };
    pool.into_iter()
        .filter(|value| value.starts_with("android.intent.action.") || is_authority_shaped(value))
        .collect()
}

/// Whether a manifest pool value has the shape of a provider
/// authority: at least one dot, only `[A-Za-z0-9._-]`, and not a
/// class descriptor. Deliberately conservative (over-exclusion is
/// safe; under-exclusion is what the oracle test guards against
/// for the authority category).
fn is_authority_shaped(value: &str) -> bool {
    value.contains('.')
        && !value.starts_with('L')
        && !value.ends_with(';')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Run the flow + string layers (layers 1b + 2) over the staged DEX
/// units and update `replacements` in place.
///
/// Shared by the diagnostic `transform_dex` and the production
/// staging path (`stage_dex_rewrite_internal`): the same code,
/// Grupo 4 (O3): qualified name of a method in the ORIGINAL
/// (pre-rename) DEX: `Lcom/example/C;` + `m` -> `com.example.C.m`.
/// Marked `o3-functions`/`v1-functions` names refer to the
/// app's own names, so matching runs against the original
/// units, never the renamed staging units. All overloads of a
/// marked name match (the name carries no signature).
fn qualified_method_name(dex: &nexora_shield_dex::DexFile, method_idx: u32) -> Option<String> {
    let method = dex.methods.get(method_idx as usize)?;
    let class = dex.types.get(method.class_idx as usize)?;
    let descriptor = &dex.strings.get(class.descriptor_idx as usize)?.value;
    let name = &dex.strings.get(method.name_idx as usize)?.value;
    let class_name = descriptor
        .strip_prefix('L')
        .and_then(|rest| rest.strip_suffix(';'))
        .unwrap_or(descriptor)
        .replace('/', ".");
    Some(format!("{class_name}.{name}"))
}

/// Original qualified method names per unit, in unit order.
fn original_method_names(set: &MultiDexSet) -> Vec<BTreeMap<u32, String>> {
    set.units
        .iter()
        .map(|unit| {
            (0..unit.dex.methods.len())
                .filter_map(|index| {
                    let method_idx = u32::try_from(index).ok()?;
                    qualified_method_name(&unit.dex, method_idx).map(|name| (method_idx, name))
                })
                .collect()
        })
        .collect()
}

/// Normalize a marked function name: accept both the canonical
/// `com.example.C.m` and the descriptor form
/// `Lcom/example/C;.m`.
fn normalize_function_name(marked: &str) -> String {
    let marked = marked.trim();
    if let Some((descriptor, name)) = marked.split_once(';') {
        let class_name = descriptor
            .strip_prefix('L')
            .unwrap_or(descriptor)
            .replace('/', ".");
        format!("{class_name}{name}")
    } else {
        marked.to_owned()
    }
}

/// verification and evidence, so a layer that runs in the diagnostic
/// cannot silently differ in production. `units` are the rewritten
/// (renamed + metadata-stripped) units, re-parsed from
/// `replacements`; `selected` is the per-DEX selection resolved from
/// the original set (method indices are stable across renaming).
/// `flow.excluded_methods` reserves methods the executor runtime
/// claims later by body shape: they are left out of the rewrite set
/// (and the string plan is rebuilt against that set, so their
/// literals are never encoded), and they are reported as skipped
/// with the reservation reason instead of a structural one.
/// `asset_renames` / `asset_excluded` are the layer-3 plan: the
/// diagnostic lane always plans it (option-gated); the production
/// lane plans it only when obfuscation is provisioned (Phase F
/// task 4 — Standard passes empty plans and records why).
/// `reflection_allowlist` (round 7, R3) excludes the string
/// indices that name allowlisted symbols from encoding: encoding a
/// `forName` literal would break the reflective lookup at runtime,
/// whether or not renaming ran.
///
/// # Errors
///
/// Rejects a lost unit, a refused string-table patch, flow rewrite
/// or emitter rebuild, an unparsable or invalid output, and a failed
/// flow verification. A failure leaves `replacements` partially
/// updated; both callers discard the staging artifact on error.
///
/// One function on purpose: the loop is the layer sequence (plan →
/// patch → rewrite → rebuild → verify) and splitting it would hide
/// that order, as in `execute_production_apk`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn apply_flow_and_string_layers(
    units: &[(String, nexora_shield_dex::DexFile)],
    selected: &[Selection],
    replacements: &mut BTreeMap<String, Vec<u8>>,
    flow: &FlowLayerConfig,
    asset_renames: &[PlannedAssetRename],
    asset_excluded: &BTreeMap<String, BTreeSet<u32>>,
    reflection_allowlist: Option<&ReflectionAllowlist>,
    manifest_excluded_values: &BTreeSet<String>,
    opaque_blobs_copied: &mut OpaqueBlobCounts,
    original_names: &[BTreeMap<u32, String>],
) -> Result<FlowLayersOutcome> {
    // Layers 1b + 2 per unit: string plan, table patches, flow
    // rewrite, emitter rebuild, verification. Asset renames stay on
    // `DexWriter::patch_strings` (their producer guarantees
    // same-length replacements by construction). Encoded literals
    // go through the emitter's rename path instead (Phase F task
    // 3): a non-ASCII literal's encoded MUTF-8 byte length may
    // differ from the original's, which the fixed-width writer
    // refuses; `RewritePlan.renames` accepts any length with a
    // stable index, and the code rewrite rides the same rebuild.
    let flow_config = FlowConfig {
        flatten: flow.flatten_control_flow,
        decode_strings: flow.obfuscate_strings,
        seed: flow.seed,
        opaque_predicates: false,
    };
    // Grupo 4 (O3): normalized marked sets, matched against
    // original method names. `None` keeps the legacy lane.
    let o3_sets = flow.o3.as_ref().map(|o3| {
        (
            o3.mode,
            o3.functions
                .iter()
                .map(|name| normalize_function_name(name))
                .collect::<BTreeSet<_>>(),
            o3.v1_functions
                .iter()
                .map(|name| normalize_function_name(name))
                .collect::<BTreeSet<_>>(),
        )
    });
    let mut o3_outcome = O3Outcome {
        mode: o3_sets.as_ref().map(|(mode, _, _)| match mode {
            O3Mode::AllEligible => "all_eligible".to_owned(),
            O3Mode::MarkedOnly => "marked_only".to_owned(),
        }),
        ..O3Outcome::default()
    };
    let mut o3_marked_found: BTreeSet<String> = BTreeSet::new();
    let mut outcome = FlowLayersOutcome {
        flattened_methods: 0,
        methods_skipped: 0,
        strings_obfuscated: 0,
        strings_skipped: 0,
        strings_skipped_by_reason: BTreeMap::new(),
        strings_disabled_reason: None,
        o3: O3Outcome::default(),
        units: Vec::with_capacity(units.len()),
    };
    for (index, (name, dex)) in units.iter().enumerate() {
        let mut unit_flattened = 0_usize;
        let mut unit_methods_skipped = 0_usize;
        let selection = &selected[index];
        let excluded = flow
            .excluded_methods
            .get(index)
            .cloned()
            .unwrap_or_default();
        // Grupo 4 (O3): per-method candidate decision. A
        // V1-marked function never receives O3 (plan §2.3,
        // enforced here at transform time, not only at
        // selection validation) and is recorded as excluded.
        let names_here = original_names.get(index);
        let mut o3_candidates: BTreeSet<u32> = BTreeSet::new();
        if let Some((mode, functions, v1_functions)) = &o3_sets {
            for method_idx in &selection.methods {
                let Some(name) = names_here.and_then(|names| names.get(method_idx)) else {
                    continue;
                };
                if functions.contains(name) {
                    o3_marked_found.insert(name.clone());
                }
                if v1_functions.contains(name) {
                    if !o3_outcome.excluded_v1.contains(name) {
                        o3_outcome.excluded_v1.push(name.clone());
                    }
                    continue;
                }
                let candidate = match mode {
                    O3Mode::AllEligible => true,
                    O3Mode::MarkedOnly => functions.contains(name),
                };
                if candidate {
                    o3_candidates.insert(*method_idx);
                }
            }
        }
        let config_for = |method_idx: u32| -> FlowConfig {
            match &o3_sets {
                None => flow_config.clone(),
                Some((mode, _, _)) => {
                    let candidate = o3_candidates.contains(&method_idx);
                    FlowConfig {
                        flatten: candidate,
                        decode_strings: flow.obfuscate_strings,
                        seed: flow.seed,
                        opaque_predicates: candidate && *mode == O3Mode::MarkedOnly,
                    }
                }
            }
        };
        let structurally: BTreeSet<u32> = selection
            .methods
            .iter()
            .copied()
            .filter(|method| {
                !excluded.contains(method)
                    && structurally_rewritable(dex, *method, &config_for(*method))
            })
            .collect();
        let asset_excluded_here = asset_excluded.get(name).cloned().unwrap_or_default();
        // Round 7 (R3): the naming literals join the asset
        // exclusions, so the string plan never encodes a name
        // reflection can load — the exact values the allowlist names,
        // plus any literal under a class prefix (a prefix match may
        // over-exclude literals that merely share the prefix; that is
        // conservative and safe, never a break).
        let mut excluded = asset_excluded_here;
        if let Some(allowlist) = reflection_allowlist {
            excluded.extend(reflection_naming_string_indices(dex, allowlist));
            // Phase F task 3: `getIdentifier` resource-name literals
            // join the exclusion set (task 1 oracle category).
            excluded.extend(resource_name_string_indices(dex, allowlist));
        }
        // Phase F task 3: manifest intent-action / authority values
        // join the exclusion set by value (task 1 oracle categories).
        if !manifest_excluded_values.is_empty() {
            excluded.extend(
                dex.strings
                    .iter()
                    .enumerate()
                    .filter(|(_, string)| manifest_excluded_values.contains(&string.value))
                    .map(|(index, _)| u32::try_from(index).unwrap_or(u32::MAX)),
            );
        }
        let plan = if flow.obfuscate_strings {
            StringObfuscationPlan::build(dex, &structurally, &excluded, flow.seed)
        } else {
            StringObfuscationPlan::default()
        };
        let rewrite_set: BTreeSet<u32> = structurally
            .iter()
            .copied()
            .filter(|method| assess_method(dex, *method, &config_for(*method), &plan).rewritable)
            .collect();
        // Rebuild the plan against the final rewrite set, so every
        // encoded literal is loaded only by methods that will actually
        // be rewritten.
        let plan = if flow.obfuscate_strings {
            StringObfuscationPlan::build(dex, &rewrite_set, &excluded, flow.seed)
        } else {
            plan
        };
        outcome.strings_obfuscated += plan.encodings.len();
        outcome.strings_skipped += plan.skipped.len();
        let unit_strings_obfuscated = plan.encodings.len();
        let unit_strings_skipped = plan.skipped.len();
        let mut unit_skipped_by_reason: BTreeMap<String, usize> = BTreeMap::new();
        for reason in plan.skipped.values() {
            *unit_skipped_by_reason.entry(reason.clone()).or_default() += 1;
            *outcome
                .strings_skipped_by_reason
                .entry(reason.clone())
                .or_default() += 1;
        }
        if outcome.strings_disabled_reason.is_none() {
            outcome
                .strings_disabled_reason
                .clone_from(&plan.disabled_reason);
        }
        // Table writes, split by producer guarantee (Phase F task
        // 3): asset filenames keep the fixed-width patcher (same
        // length by construction, disjoint indices); encoded
        // literals ride the emitter rebuild below as index-stable
        // renames of any length.
        let mut patches: BTreeMap<u32, String> = BTreeMap::new();
        for rename in asset_renames
            .iter()
            .filter(|rename| rename.unit_name == *name)
        {
            patches.insert(rename.string_idx, rename.new_value.clone());
        }
        let encoding_renames: BTreeMap<u32, String> = plan
            .encodings
            .iter()
            .map(|(string_idx, encoded)| (*string_idx, encoded.encoded.clone()))
            .collect();
        let patched_bytes = if patches.is_empty() {
            replacements.get(name).cloned().ok_or_else(|| {
                CoreError::InvalidRequest(format!("DEX transform lost unit '{name}'"))
            })?
        } else {
            DexWriter::patch_strings(dex, &patches).map_err(|error| {
                CoreError::InvalidRequest(format!("DEX string table patch refused: {error}"))
            })?
        };
        let reparsed = DexParser::parse(&patched_bytes).map_err(|error| {
            CoreError::InvalidRequest(format!("DEX transform re-parse after patch: {error}"))
        })?;
        let mut new_code: BTreeMap<u32, NewCode> = BTreeMap::new();
        let mut reports: Vec<MethodFlowReport> = Vec::new();
        for method_idx in &rewrite_set {
            let (code, report) =
                rewrite_method(&reparsed, *method_idx, &config_for(*method_idx), &plan).map_err(
                    |error| CoreError::InvalidRequest(format!("DEX flow rewrite refused: {error}")),
                )?;
            if o3_candidates.contains(method_idx) {
                let name = names_here
                    .and_then(|names| names.get(method_idx))
                    .cloned()
                    .unwrap_or_default();
                if report.flattened {
                    o3_outcome.flattened.push(name.clone());
                }
                o3_outcome.opaque_predicates += report.opaque_predicates;
                if code.is_none() {
                    o3_outcome.refused.push(MethodSkipped {
                        function: name,
                        reason: report
                            .skipped_reason
                            .clone()
                            .unwrap_or_else(|| "flow rewrite produced no code".into()),
                    });
                }
            }
            if let Some(code) = code {
                outcome.flattened_methods += usize::from(report.flattened);
                unit_flattened += usize::from(report.flattened);
                new_code.insert(*method_idx, code);
            } else {
                outcome.methods_skipped += 1;
                unit_methods_skipped += 1;
            }
            reports.push(report);
        }
        for method_idx in selection.methods.difference(&rewrite_set) {
            // Every selected method that was not rewritten counts as
            // skipped, including structural refusals (tries, payloads,
            // register budget) that never entered the rewrite set —
            // and methods reserved for the executor runtime, which
            // are skipped on purpose and say so.
            let reserved = excluded.contains(method_idx);
            let assessment = assess_method(dex, *method_idx, &config_for(*method_idx), &plan);
            if o3_candidates.contains(method_idx) {
                o3_outcome.refused.push(MethodSkipped {
                    function: names_here
                        .and_then(|names| names.get(method_idx))
                        .cloned()
                        .unwrap_or_default(),
                    reason: if reserved {
                        "reserved for the executor runtime".to_owned()
                    } else {
                        assessment
                            .reason
                            .clone()
                            .unwrap_or_else(|| "not rewritable".into())
                    },
                });
            }
            outcome.methods_skipped += 1;
            unit_methods_skipped += 1;
            reports.push(MethodFlowReport {
                method_idx: *method_idx,
                flattened: false,
                opaque_predicates: 0,
                strings_decoded: 0,
                blocks_before: assessment.blocks,
                skipped_reason: if reserved {
                    Some("reserved for the executor runtime".to_owned())
                } else {
                    assessment.reason
                },
            });
        }
        let (final_bytes, rebuild_report) =
            rebuild_with_code_and_renames(&reparsed, &new_code, &encoding_renames).map_err(
                |error| CoreError::InvalidRequest(format!("DEX rebuild refused: {error}")),
            )?;
        opaque_blobs_copied.merge(OpaqueBlobCounts::from_dex(
            rebuild_report.opaque_blobs_copied,
        ));
        let reparsed = DexParser::parse(&final_bytes).map_err(|error| {
            CoreError::InvalidRequest(format!("DEX transform output unparsable: {error}"))
        })?;
        let _ = DexValidator::validate(&reparsed).map_err(|error| {
            CoreError::InvalidRequest(format!("DEX transform output invalid: {error}"))
        })?;
        // NOTE (round 3): `verify_flow_rewrite` is relocation-tolerant
        // since the emitter reorders sections canonically (flow.rs
        // compares code items by method, not by `code_off`, and
        // protos ignoring `parameters_off`). The call stays as-is:
        // failing closed here is safer than skipping flow verification.
        verify_flow_rewrite(dex, &reparsed, &reports, &plan).map_err(|error| {
            CoreError::InvalidRequest(format!("DEX transform verification failed: {error}"))
        })?;
        replacements.insert(name.clone(), final_bytes);
        outcome.units.push(FlowLayerUnit {
            dex_name: name.clone(),
            flattened_methods: unit_flattened,
            methods_skipped: unit_methods_skipped,
            strings_obfuscated: unit_strings_obfuscated,
            strings_skipped: unit_strings_skipped,
            strings_skipped_by_reason: unit_skipped_by_reason,
        });
    }
    // Grupo 4 (O3): finalize the per-method record — sorted,
    // deduplicated (overloads share a name), marked names that
    // matched nothing named, and an exact not-applied reason
    // when nothing was obfuscated.
    if let Some((mode, functions, _)) = &o3_sets {
        o3_outcome.flattened.sort();
        o3_outcome.flattened.dedup();
        o3_outcome.excluded_v1.sort();
        o3_outcome.excluded_v1.dedup();
        o3_outcome
            .refused
            .sort_by(|a, b| a.function.cmp(&b.function).then(a.reason.cmp(&b.reason)));
        o3_outcome.refused.dedup();
        o3_outcome.marked_not_found = functions.difference(&o3_marked_found).cloned().collect();
        if o3_outcome.flattened.is_empty() && o3_outcome.opaque_predicates == 0 {
            o3_outcome.not_applied_reason = Some(match mode {
                O3Mode::MarkedOnly => format!(
                    "no marked o3 function could be obfuscated ({} refused, {} not found; see the o3 record)",
                    o3_outcome.refused.len(),
                    o3_outcome.marked_not_found.len()
                ),
                O3Mode::AllEligible => {
                    "no eligible method could be flattened (see the o3 record)".into()
                }
            });
        }
    }
    outcome.o3 = o3_outcome;
    Ok(outcome)
}

/// Phase F task 5: manifest hygiene strip, shared by the diagnostic
/// and production lanes so the two can never diverge on it. Operates
/// on the EFFECTIVE manifest bytes (the linked-rewritten manifest
/// when a rename relinked it, the original otherwise) inside
/// `replacements`, and appends one `ClassReferenceChange` per
/// removed attribute to `manifest_diff` (`new` empty = removed).
/// Returns the removal count and a skip reason for the one case
/// that is skipped rather than stripped: a text (non-binary)
/// manifest, which the compiled-XML hygiene strip cannot read —
/// text manifests are never rewritten here.
///
/// # Errors
///
/// Rejects a missing manifest entry and any hygiene-strip refusal.
fn apply_manifest_hygiene(
    source: &Path,
    directory: &ZipDirectory,
    replacements: &mut BTreeMap<String, Vec<u8>>,
    manifest_diff: &mut Vec<ClassReferenceChange>,
) -> Result<(usize, Option<String>)> {
    let entry = directory
        .entries
        .iter()
        .find(|entry| entry.name.eq_ignore_ascii_case("AndroidManifest.xml"))
        .ok_or_else(|| {
            CoreError::InvalidRequest("AndroidManifest.xml vanished during staging".into())
        })?;
    let name = entry.name.clone();
    let effective = match replacements.get(&name) {
        Some(bytes) => bytes.clone(),
        None => read_decoded_entry(source, entry, crate::apk_compat::MAX_CONTRACT_ENTRY_BYTES)?,
    };
    if !effective.starts_with(&[0x03, 0x00, 0x08, 0x00]) {
        return Ok((
            0,
            Some(
                "text manifest; compiled-XML hygiene strip skipped (text manifests are never rewritten)"
                    .to_owned(),
            ),
        ));
    }
    let (hygiened, removals) =
        crate::android_binary_xml::strip_manifest_hygiene_attributes(&effective)?;
    let count = removals.len();
    if count > 0 {
        for removal in removals {
            manifest_diff.push(ClassReferenceChange {
                entry: name.clone(),
                field: removal.field,
                old: removal.value,
                new: String::new(),
            });
        }
        replacements.insert(name, hygiened);
    }
    Ok((count, None))
}

impl ProductionBuildContext {
    /// Rebuilds an unsigned diagnostic APK, not a production-protected APK.
    ///
    /// # Errors
    ///
    /// Rejects unsafe destinations, changed input, invalid DEX data, no-op
    /// transformations and reconstructed artifacts that fail final checks.
    pub fn stage_dex_rewrite(
        &self,
        destination: &Path,
        config: &MultiDexRewriteConfig,
    ) -> Result<StagedDexResult> {
        self.stage_dex_rewrite_internal(destination, config, None, true)
            .map(|(result, _)| result)
    }

    /// Runs the option-B `dex-transform` stage and writes an unsigned staged
    /// APK: renaming (unless a guard disables it), control-flow flattening,
    /// honest string encoding and embedded-asset filename obfuscation.
    ///
    /// Option B forbids any key material in the protected app or in Shield's
    /// output, so strings are *encoded*, never encrypted; the report records
    /// `string_protection: "encoding-only"` to make that machine-readable.
    /// Renaming is disabled with a recorded reason whenever the input
    /// contains any native `.so` (the Nexora Player case) or native
    /// methods, because dynamic JNI contracts cannot be relinked by
    /// a DEX-only writer — and when a reflective name cannot be
    /// resolved statically (round 7, R3: covered reflection no longer
    /// disables renaming, the allowlist protects it instead). Every
    /// other layer still runs; the stage only fails closed when a
    /// transform is refused, verification fails, or nothing changed
    /// at all.
    ///
    /// # Errors
    ///
    /// Rejects unsafe destinations, changed input, invalid DEX data, refused
    /// transforms, failed verification and no-op transformations.
    // The transform is one fixed-point pipeline; splitting it would hide
    // the plan-then-verify discipline, so the length is deliberate.
    #[allow(clippy::too_many_lines)]
    pub fn transform_dex(
        &self,
        destination: &Path,
        options: &DexTransformOptions,
    ) -> Result<DexTransformReport> {
        options.validate()?;
        if fs::symlink_metadata(destination).is_ok()
            || crate::production::normalized_destination(destination)?
                == crate::production::normalized_destination(self.input())?
            || crate::production::normalized_destination(destination)?
                == crate::production::normalized_destination(self.output())?
        {
            return Err(CoreError::InvalidRequest(
                "DEX transform destination must be new and separate from source/output".into(),
            ));
        }
        let _ = self.inspect_dex()?;
        let snapshot =
            crate::input_snapshot::InputSnapshot::capture(self.input(), self.input_sha256())?;
        let source = snapshot.path();
        let directory = read_zip_directory(&source)?;
        let (inputs, originals) = self.load_dex_inputs(&source, &directory)?;
        let set = MultiDexSet::parse(inputs).map_err(|error| {
            CoreError::InvalidRequest(format!("DEX transform validation: {error}"))
        })?;
        let selected = crate::dex_preflight::resolve_effective_selection(&set, self.selectors())?;

        // Layer 1: renaming, unless a guard disables it with a reason.
        // The seed is the diagnostic `options.seed`; the production
        // lane provisions it from diversity material instead (see
        // `stage_dex_rewrite_internal`). The candidate config is built
        // first so `decide_rename` can pre-check it against the linked
        // planner's shared-name criterion with the exact config the
        // rewrite would use. Classes bound by `resources.arsc` are
        // NOT excluded up front: the O.1.3 bounded table relinker
        // rewrites a renamed class name when it sits in the global
        // pool as a `TYPE_STRING`-referenced value of the same length,
        // and fails the stage closed for every other binding
        // (unreferenced, key/type-pool, styled pool, length change,
        // collision) — see `verify_apk_compatibility`.
        let rename_candidate = options.rename.then(|| RenameConfig {
            selectors: Vec::new(),
            seed: options.seed,
            ..RenameConfig::default()
        });
        let rename = decide_rename(
            &set,
            &directory,
            &source,
            rename_candidate.as_ref(),
            &selected,
        );
        // Round 7 (R3): the decision carries the reflection allowlist;
        // the rename candidate and the rewrite config both take it, so
        // the per-unit rename pass and the cross-DEX skip protect the
        // same symbols the decision computed.
        let rewrite_config = MultiDexRewriteConfig {
            // Phase F, task 2: the inventory-derived rename
            // selection + exclusion set from the decision. The
            // shared `selected` still governs metadata/flow.
            rename_selection: rename.rename_selection.clone(),
            rename: if rename.enabled {
                rename_candidate.map(|mut candidate| {
                    candidate
                        .reflection_allowlist
                        .clone_from(&rename.reflection_allowlist);
                    if let Some(inventory) = &rename.inventory {
                        candidate
                            .excluded_classes
                            .clone_from(&inventory.excluded_descriptors());
                    }
                    candidate
                })
            } else {
                None
            },
            strip_metadata: true,
            conservative_cross_dex_reflection: true,
            flow: None,
            reflection_allowlist: rename.reflection_allowlist.clone(),
            // Diagnostic lane: staging only, no encryption follows,
            // so no asset is protected from renaming here.
            protected_asset_paths: BTreeSet::new(),
        };
        let outputs = set
            .rewrite_selected(&rewrite_config, &selected)
            .map_err(|error| {
                CoreError::InvalidRequest(format!("DEX transform refused: {error}"))
            })?;
        let linked = if rename.enabled {
            crate::apk_compat::verify_apk_compatibility(&source, &directory, &set, &outputs)?
        } else {
            crate::apk_compat::LinkedEntries::default()
        };
        let (staged, mut replacements, _) = collect_staged_outputs(outputs, &originals, false);
        let renamed_symbols = staged.name_records;
        let metadata_removed = staged.source_files_removed + staged.debug_info_detached;
        let mut opaque_blobs_copied = staged.opaque_blobs_copied;
        let mut verifications_passed = staged.verifications_passed.clone();
        replacements.extend(linked.entries);

        // Parse the rewritten units once for the remaining layers.
        let mut units: Vec<(String, nexora_shield_dex::DexFile)> =
            Vec::with_capacity(set.units.len());
        for unit in &set.units {
            let bytes = replacements.get(&unit.name).ok_or_else(|| {
                CoreError::InvalidRequest(format!("DEX transform lost unit '{}'", unit.name))
            })?;
            units.push((
                unit.name.clone(),
                DexParser::parse(bytes).map_err(|error| {
                    CoreError::InvalidRequest(format!("DEX transform re-parse: {error}"))
                })?,
            ));
        }

        // Layer 3 planning first: asset filenames are excluded from string
        // encoding, so the two layers never fight over one string.
        let (asset_renames, asset_excluded, _asset_exclusions) = if options.obfuscate_assets {
            // Diagnostic lane: staging only, no encryption follows,
            // so no asset is protected from renaming here.
            plan_asset_renames(&source, &directory, &units, options.seed, &BTreeSet::new())?
        } else {
            (Vec::new(), BTreeMap::new(), BTreeMap::new())
        };

        // Phase F task 4: resource renames (diagnostic lane). Planned
        // against the original arsc (ids and key names are identical
        // in the linked table — the O.1.3 alias relinker preserves
        // both) and applied on top of the effective arsc bytes in
        // `replacements`, so the class-alias rewrite and the
        // key-pool rewrite compose instead of overwriting.
        let (resource_plan, resource_disabled_reason) = if options.obfuscate_resources {
            let dex_values: BTreeSet<String> = units
                .iter()
                .flat_map(|(_, dex)| dex.strings.iter().map(|string| string.value.clone()))
                .collect();
            let resource_names = rename
                .inventory
                .as_ref()
                .map(|inventory| inventory.resource_names.clone())
                .unwrap_or_default();
            let plan = crate::resource_rename::plan_resource_renames(
                &source,
                &directory,
                &dex_values,
                &resource_names,
                options.seed,
            )?;
            if plan.arsc_present {
                (plan, None)
            } else {
                (
                    plan,
                    Some("no resources.arsc in APK; resource renaming skipped".to_owned()),
                )
            }
        } else {
            (
                crate::resource_rename::ResourceRenamePlan::default(),
                Some("resource renaming disabled by options".to_owned()),
            )
        };
        let resources_renamed = resource_plan.renamed_entry_count();
        if !resource_plan.renames.is_empty() {
            let arsc_name = directory
                .entries
                .iter()
                .find(|entry| entry.name.eq_ignore_ascii_case("resources.arsc"))
                .map(|entry| entry.name.clone())
                .ok_or_else(|| {
                    CoreError::InvalidRequest("resources.arsc vanished during DEX transform".into())
                })?;
            let effective_arsc = match replacements.get(&arsc_name) {
                Some(bytes) => bytes.clone(),
                None => crate::resource_rename::read_resources_arsc(&source, &directory)?
                    .ok_or_else(|| {
                        CoreError::InvalidRequest(
                            "resources.arsc vanished during DEX transform".into(),
                        )
                    })?,
            };
            let rewritten =
                crate::resource_rename::apply_resource_renames(&effective_arsc, &resource_plan)?;
            replacements.insert(arsc_name, rewritten);
        }

        // Layers 1b + 2, shared with the production staging path
        // (see `apply_flow_and_string_layers`).
        let flow_layer = FlowLayerConfig {
            seed: options.seed,
            flatten_control_flow: options.flatten_control_flow,
            obfuscate_strings: options.obfuscate_strings,
            excluded_methods: Vec::new(),
            // Diagnostic lane: no module selection, legacy
            // flatten behaviour, no O3 record.
            o3: None,
        };
        let manifest_excluded = manifest_excluded_string_values(&source, &directory);
        let flow_outcome = apply_flow_and_string_layers(
            &units,
            &selected,
            &mut replacements,
            &flow_layer,
            &asset_renames,
            &asset_excluded,
            rename.reflection_allowlist.as_ref(),
            &manifest_excluded,
            &mut opaque_blobs_copied,
            &original_method_names(&set),
        )?;
        let flattened_methods = flow_outcome.flattened_methods;
        let methods_skipped = flow_outcome.methods_skipped;
        let strings_obfuscated = flow_outcome.strings_obfuscated;
        let strings_skipped = flow_outcome.strings_skipped;
        let strings_disabled_reason = flow_outcome.strings_disabled_reason;
        // Per-DEX evidence for the report (round 6): the same counters
        // as the totals above, kept per unit.
        let mut transform_units: Vec<DexTransformUnit> = Vec::with_capacity(set.units.len());
        for unit in &flow_outcome.units {
            // Rename + metadata for this unit come from the staged
            // rewrite that ran before this loop (same canonical order).
            let staged_unit = staged
                .units
                .iter()
                .find(|staged_unit| staged_unit.dex_name == unit.dex_name)
                .ok_or_else(|| {
                    CoreError::InvalidRequest(format!(
                        "DEX transform lost unit '{}'",
                        unit.dex_name
                    ))
                })?;
            transform_units.push(DexTransformUnit {
                dex_name: unit.dex_name.clone(),
                renamed_symbols: staged_unit.renamed_symbols,
                flattened_methods: unit.flattened_methods,
                methods_skipped_for_flow: unit.methods_skipped,
                strings_obfuscated: unit.strings_obfuscated,
                strings_skipped: unit.strings_skipped,
                source_files_removed: staged_unit.source_files_removed,
                debug_info_detached: staged_unit.debug_info_detached,
            });
        }
        // Every unit's flow verification passed (the loop above returns
        // on the first failure), so the check is recorded once.
        verifications_passed.push("flow-rewrite".to_owned());

        // Phase F task 5 (diagnostic lane): manifest hygiene on the
        // effective manifest bytes, behind the options toggle like
        // the resource layer. Removals land in the manifest diff.
        let mut manifest_diff = linked.manifest_diff;
        let mut hygiene_removed = 0_usize;
        let manifest_hygiene_disabled_reason = if options.obfuscate_manifest {
            let (removed, skip) =
                apply_manifest_hygiene(&source, &directory, &mut replacements, &mut manifest_diff)?;
            hygiene_removed = removed;
            skip
        } else {
            Some("manifest hygiene disabled by options".to_owned())
        };

        if renamed_symbols == 0
            && flattened_methods == 0
            && strings_obfuscated == 0
            && asset_renames.is_empty()
            && resource_plan.renames.is_empty()
            && metadata_removed == 0
            && hygiene_removed == 0
        {
            return Err(CoreError::InvalidRequest(
                "dex-transform changed no bytes; no protection claimed".into(),
            ));
        }

        // Commit the DEX + linked XML replacements through the verified
        // staging path, then rename asset entries in a second pass when
        // layer 3 planned any.
        rewrite_stored_entries(&source, destination, &replacements)?;
        let staged_hash =
            match self.verify_staged_apk(&source, destination, &directory, &replacements) {
                Ok(hash) => hash,
                Err(error) => {
                    let _ = fs::remove_file(destination);
                    return Err(error);
                }
            };
        verifications_passed.push("staged-apk".to_owned());
        self.verify_input_unchanged()?;
        let mut output_sha256 = staged_hash;
        // Phase F task 4: asset and resource zip renames share one
        // verified entry-rename pass (the arsc bytes themselves were
        // already committed as a replacement above).
        let mut rename_map: BTreeMap<String, String> = asset_renames
            .iter()
            .map(|rename| (rename.old_entry.clone(), rename.new_entry.clone()))
            .collect();
        rename_map.extend(resource_plan.zip_rename_map());
        if !rename_map.is_empty() {
            let temp = temp_sibling(destination)?;
            if fs::symlink_metadata(&temp).is_ok() {
                let _ = fs::remove_file(destination);
                return Err(CoreError::InvalidRequest(
                    "DEX transform staging path already exists".into(),
                ));
            }
            match rename_zip_entries(destination, &temp, &rename_map)
                .and_then(|()| verify_zip_entry_renames(destination, &temp, &rename_map))
                .and_then(|hash| verify_resource_consistency(&temp, &resource_plan).map(|()| hash))
            {
                Ok(hash) => {
                    if !asset_renames.is_empty() {
                        verifications_passed.push("asset-rename".to_owned());
                    }
                    if !resource_plan.renames.is_empty() {
                        verifications_passed.push("resource-rename".to_owned());
                    }
                    if let Err(error) = fs::rename(&temp, destination) {
                        let _ = fs::remove_file(&temp);
                        let _ = fs::remove_file(destination);
                        return Err(CoreError::Io(error));
                    }
                    output_sha256 = hash;
                }
                Err(error) => {
                    let _ = fs::remove_file(&temp);
                    let _ = fs::remove_file(destination);
                    return Err(error);
                }
            }
        }
        self.verify_input_unchanged()?;
        Ok(DexTransformReport {
            dex_units: set.units.len(),
            renamed_symbols,
            rename_disabled_reason: rename.reason,
            flattened_methods,
            methods_skipped_for_flow: methods_skipped,
            strings_obfuscated,
            strings_skipped,
            strings_skipped_by_reason: flow_outcome.strings_skipped_by_reason.clone(),
            strings_disabled_reason,
            string_protection: "encoding-only".to_owned(),
            string_aead_deferred: true,
            assets_renamed: asset_renames
                .iter()
                .map(|rename| AssetRename {
                    old_name: rename.old_entry.clone(),
                    new_name: rename.new_entry.clone(),
                })
                .collect(),
            rewriter: "full-emitter".to_owned(),
            opaque_blobs_copied,
            verifications_passed: dedup_labels(verifications_passed),
            output_sha256,
            manifest_diff,
            resource_diff: linked.resource_diff,
            arsc_allowlisted_classes: rewrite_config
                .rename
                .as_ref()
                .map(|rename| rename.excluded_classes.iter().cloned().collect())
                .unwrap_or_default(),
            units: transform_units,
            reflection_allowlist: rename
                .reflection_allowlist
                .as_ref()
                .map(ReflectionAllowlistReport::from_allowlist),
            obfuscation_inventory: rename.inventory.as_ref().map(ObfuscationInventory::summary),
            obfuscation_exclusions: rename
                .inventory
                .as_ref()
                .map(ObfuscationInventory::exclusion_summaries)
                .unwrap_or_default(),
            obfuscation_level: if rename.enabled {
                // Phase F, task 2: inventory-driven rename ran.
                ObfuscationLevel::SafeRename
            } else if rename.inventory.is_some() {
                ObfuscationLevel::InventoryOnly
            } else {
                ObfuscationLevel::Off
            },
            resources_renamed,
            resource_rename_disabled_reason: resource_disabled_reason,
            resource_exclusions: resource_plan.excluded.clone(),
            manifest_hygiene_disabled_reason,
        })
    }

    /// Produce an unsigned diagnostic APK and a separate, encrypted retrace
    /// sidecar. A new 0600 Unix file is required; no key/plaintext is written.
    ///
    /// # Errors
    ///
    /// Rejects conflicting destinations, missing key material, no rename
    /// records, unsafe output, failed authentication or sidecar I/O.
    pub fn stage_dex_rewrite_with_protected_retrace(
        &self,
        destination: &Path,
        retrace_destination: &Path,
        config: &MultiDexRewriteConfig,
        key_schedule: &KeySchedule,
    ) -> Result<StagedDexResult> {
        self.stage_dex_rewrite_internal(
            destination,
            config,
            Some((retrace_destination, key_schedule)),
            true,
        )
        .map(|(result, _)| result)
    }

    /// Public `DexTransform` staging entry point for the production
    /// executor (`ProductionExecutor::transform_dex`, see
    /// `PROTECT_DESIGN.md` §3.4). Same guarantees as the integrated
    /// lane's `stage_dex_for_engine`: the rewrite runs through the full
    /// DEX emitter, a no-op rewrite is refused ("requested DEX rewrite
    /// changed no bytes"), the staged APK is re-verified
    /// (`verify_staged_apk`: DEX count, exact-payload ZIP rebuild,
    /// re-parse of every staged DEX unit), and the destination must be
    /// new and separate from the input and the planned output.
    ///
    /// The staged APK is **unsigned** and is not a protected APK: the
    /// executor still has to run data-protection, rebuild, align, sign
    /// and final-verify over it. The executor must refuse the result
    /// when `skipped_cross_dex_rename_units != 0` — a rename skipped
    /// for cross-DEX reflection means the rename did not execute
    /// completely, exactly as the integrated lane refuses it — and when
    /// renaming was requested but the returned retrace records are
    /// empty.
    ///
    /// # Errors
    ///
    /// Rejects unsafe destinations, changed input, invalid DEX data,
    /// refused transforms, failed verification and no-op rewrites.
    pub fn stage_dex_for_executor(
        &self,
        destination: &Path,
        config: &MultiDexRewriteConfig,
    ) -> Result<(StagedDexResult, Vec<RetraceRecord>)> {
        // Production lane: an unparseable `.so` disables renaming
        // with the reason recorded (the executor already refused
        // structurally corrupt foreign libraries up front); the
        // diagnostic gate below is for `stage_dex_rewrite` only.
        self.stage_dex_rewrite_internal(destination, config, None, false)
    }

    pub(crate) fn stage_dex_for_engine(
        &self,
        destination: &Path,
        config: &MultiDexRewriteConfig,
    ) -> Result<(StagedDexResult, Vec<RetraceRecord>)> {
        self.stage_dex_for_executor(destination, config)
    }

    /// `stage_dex_rewrite_internal` is one function on purpose: the
    /// staging sequence (parse → rename → flow/string → commit →
    /// re-verify) reads top to bottom, as in `execute_production_apk`.
    #[allow(clippy::too_many_lines)]
    fn stage_dex_rewrite_internal(
        &self,
        destination: &Path,
        config: &MultiDexRewriteConfig,
        retrace: Option<(&Path, &KeySchedule)>,
        diagnostic_gate: bool,
    ) -> Result<(StagedDexResult, Vec<RetraceRecord>)> {
        if config.rename.is_none() && !config.strip_metadata {
            return Err(CoreError::InvalidRequest(
                "staging requires a real DEX transform".into(),
            ));
        }
        if config
            .rename
            .as_ref()
            .is_some_and(|rename| !rename.selectors.is_empty())
        {
            return Err(CoreError::InvalidRequest(
                "DEX selectors must be frozen in ProductionBuildContext, not supplied at execution"
                    .into(),
            ));
        }
        // Compare resolved paths rather than raw strings: aliases through
        // "./", ".." and symlinked parents must not bypass output isolation.
        // symlink_metadata catches dangling final-component symlinks as well.
        if fs::symlink_metadata(destination).is_ok()
            || crate::production::normalized_destination(destination)?
                == crate::production::normalized_destination(self.input())?
            || crate::production::normalized_destination(destination)?
                == crate::production::normalized_destination(self.output())?
        {
            return Err(CoreError::InvalidRequest(
                "DEX staging destination must be new and separate from source/output".into(),
            ));
        }
        if let Some((map_path, _)) = retrace {
            validate_retrace_destination(map_path, destination, self.input(), self.output())?;
        }
        // The preflight enforces conservative compatibility and class ownership.
        let _ = self.inspect_dex()?;
        let snapshot =
            crate::input_snapshot::InputSnapshot::capture(self.input(), self.input_sha256())?;
        let source = snapshot.path();
        let directory = read_zip_directory(&source)?;
        let (inputs, originals) = self.load_dex_inputs(&source, &directory)?;
        let set = MultiDexSet::parse(inputs).map_err(|error| {
            CoreError::InvalidRequest(format!("DEX staging validation: {error}"))
        })?;
        let selected = crate::dex_preflight::resolve_effective_selection(&set, self.selectors())?;
        // Classes bound by `resources.arsc` are NOT excluded from
        // the rename plan: the O.1.3 bounded table relinker rewrites
        // a renamed class name when it sits in the global pool as a
        // `TYPE_STRING`-referenced value of the same length, and
        // fails the stage closed for every other binding — see
        // `verify_apk_compatibility`. The config is still cloned so
        // the retry below (which re-runs the rewrite from the same
        // config) sees the same plan.
        let mut effective_config = config.clone();
        // Phase F, task 2 (production lane): when renaming was
        // requested, re-derive the inventory decision here so this
        // lane never diverges from the diagnostic one — the rename
        // runs against the inventory selection with the inventory
        // exclusion set, or not at all (reason recorded). The
        // provisioner (`provision_transform_config`) already ran
        // the same decision; the derivation is deterministic on the
        // same input, and re-deriving here keeps direct callers
        // (retrace staging, integrated lane) fail-closed too. The
        // flow/string layers keep the decision's allowlist either
        // way.
        let mut staging_inventory: Option<ObfuscationInventory> = None;
        let mut staging_rename_ran = false;
        let mut staging_rename_disabled_reason: Option<String> = None;
        if let Some(candidate) = effective_config.rename.clone() {
            let decision = decide_rename(&set, &directory, &source, Some(&candidate), &selected);
            // Phase F task 2 correction (diagnostic gate): the
            // diagnostic staging lane refuses the stage outright
            // when a `.so` cannot be parsed as an ELF — its JNI
            // surface is unverifiable, so no renamed output may be
            // produced from it (the O.1.3 contract the Phase O
            // preflight asserts). The production executor lane
            // (`diagnostic_gate == false`) keeps the recorded
            // rename-off degradation instead: it already refused
            // structurally corrupt foreign libraries up front, and
            // shipping unrenamed names breaks no JNI binding.
            if diagnostic_gate {
                if let Some(inventory) = &decision.inventory {
                    if inventory.native_unparseable {
                        return Err(CoreError::InvalidRequest(format!(
                            "O.1.3 {}",
                            inventory.native_audit_blocked.as_deref().unwrap_or(
                                "native library cannot be parsed as an ELF; renaming refused"
                            )
                        )));
                    }
                }
            }
            staging_inventory.clone_from(&decision.inventory);
            if decision.enabled {
                if let Some(rename) = &mut effective_config.rename {
                    rename
                        .reflection_allowlist
                        .clone_from(&decision.reflection_allowlist);
                    if let Some(inventory) = &decision.inventory {
                        rename
                            .excluded_classes
                            .clone_from(&inventory.excluded_descriptors());
                    }
                }
                effective_config
                    .rename_selection
                    .clone_from(&decision.rename_selection);
                effective_config
                    .reflection_allowlist
                    .clone_from(&decision.reflection_allowlist);
                staging_rename_ran = true;
            } else {
                staging_rename_disabled_reason.clone_from(&decision.reason);
                effective_config.rename = None;
                effective_config.rename_selection = None;
                effective_config
                    .reflection_allowlist
                    .clone_from(&decision.reflection_allowlist);
            }
        }
        // Round 7 (R6.3 #13): a planner refusal on a shared member name
        // retries once without renaming instead of failing the whole
        // protect; every other refusal still fails the stage.
        let (outputs, rename_retry_reason) =
            rewrite_with_rename_off_retry(&set, &effective_config, &selected)?;
        let linked =
            crate::apk_compat::verify_apk_compatibility(&source, &directory, &set, &outputs)?;
        let (mut result, mut replacements, retrace_records) =
            collect_staged_outputs(outputs, &originals, true);
        if let Some(reason) = rename_retry_reason {
            result.rename_disabled_reason = Some(reason);
            staging_rename_ran = false;
        } else if let Some(reason) = staging_rename_disabled_reason {
            result.rename_disabled_reason = Some(reason);
        }
        // Round 11 Fase 1, Grupo 1: whether renaming actually ran
        // is its own evidence — the module-application derivation
        // reads this flag, not the absence of a reason.
        result.rename_ran = staging_rename_ran;
        result.manifest_diff = linked.manifest_diff;
        result.resource_diff = linked.resource_diff;
        result.reflection_allowlist = effective_config
            .reflection_allowlist
            .as_ref()
            .map(ReflectionAllowlistReport::from_allowlist);
        // Phase F tasks 1–2: the inventory is computed and recorded
        // here, in the production lane — the renamable set, its
        // exclusions and the level actually applied (degradation,
        // not silence, when renaming stays off). Reuse the decision's
        // inventory when staging derived one above (same input, same
        // deterministic result); build it otherwise.
        let inventory = staging_inventory.unwrap_or_else(|| {
            build_inventory_for_apk(
                &set,
                &directory,
                &source,
                effective_config.reflection_allowlist.as_ref(),
            )
        });
        result.obfuscation_inventory = Some(inventory.summary());
        result.obfuscation_exclusions = inventory.exclusion_summaries();
        result.obfuscation_level = if staging_rename_ran {
            ObfuscationLevel::SafeRename
        } else {
            ObfuscationLevel::InventoryOnly
        };
        result.arsc_allowlisted_classes = effective_config
            .rename
            .as_ref()
            .map(|rename| rename.excluded_classes.iter().cloned().collect())
            .unwrap_or_default();
        // Phase F task 4 (production lane): asset + resource renames
        // run only when obfuscation was provisioned — a rename or
        // flow config supplied from diversity material. Standard
        // provisions neither and records the reason instead. Both
        // layers are filename-only: the minSdk 28 floor in
        // `runtime_assets.rs` covers the encrypted-asset *stream*,
        // never filenames, so they run below 28 as well.
        let obfuscation_provisioned = config.rename.is_some() || config.flow.is_some();
        let entry_seed = config
            .flow
            .as_ref()
            .map(|flow| flow.seed)
            .or_else(|| config.rename.as_ref().map(|rename| rename.seed))
            .unwrap_or(0);
        if !obfuscation_provisioned {
            result.asset_rename_disabled_reason = Some(
                "obfuscation not provisioned (no rename/flow seed); asset renaming off".into(),
            );
            result.resource_rename_disabled_reason = Some(
                "obfuscation not provisioned (no rename/flow seed); resource renaming off".into(),
            );
            result.manifest_hygiene_disabled_reason = Some(
                "obfuscation not provisioned (no rename/flow seed); manifest hygiene off".into(),
            );
        }
        // Parse the staged units once when the flow layers or the
        // entry-rename planners need them.
        let staged_units: Option<Vec<(String, nexora_shield_dex::DexFile)>> =
            if config.flow.is_some() || obfuscation_provisioned {
                let mut unit_names: Vec<&String> = replacements
                    .keys()
                    .filter(|name| canonical_dex_index(name).is_some())
                    .collect();
                unit_names.sort_by_key(|name| canonical_dex_index(name).unwrap_or(u32::MAX));
                Some(
                    unit_names
                        .iter()
                        .map(|name| {
                            let bytes = replacements.get(*name).ok_or_else(|| {
                                CoreError::InvalidRequest(format!("DEX staging lost unit '{name}'"))
                            })?;
                            DexParser::parse(bytes)
                                .map(|dex| ((*name).clone(), dex))
                                .map_err(|error| {
                                    CoreError::InvalidRequest(format!(
                                        "DEX staging re-parse for flow layers: {error}"
                                    ))
                                })
                        })
                        .collect::<Result<Vec<_>>>()?,
                )
            } else {
                None
            };
        let empty_units: Vec<(String, nexora_shield_dex::DexFile)> = Vec::new();
        let units_ref = staged_units.as_ref().unwrap_or(&empty_units);
        // Layer 3 (assets) + task 4 (resources) planning. Asset
        // filenames are excluded from string encoding downstream, so
        // the two layers never fight over one string index.
        let (asset_renames, asset_excluded, asset_exclusions) = if obfuscation_provisioned {
            // Phase F task 4 fix (Phase O run 47987786468): assets
            // selected for encryption in this run (the config's
            // protected set — integrated lane from its engine
            // config, executor lane propagated from its base) are
            // excluded from renaming with the reason recorded in
            // the evidence below.
            plan_asset_renames(
                &source,
                &directory,
                units_ref,
                entry_seed,
                &effective_config.protected_asset_paths,
            )?
        } else {
            (Vec::new(), BTreeMap::new(), BTreeMap::new())
        };
        result.asset_exclusions_by_reason = asset_exclusions;
        let mut resource_plan = crate::resource_rename::ResourceRenamePlan::default();
        if obfuscation_provisioned {
            let dex_values: BTreeSet<String> = staged_units
                .as_ref()
                .map(|units| {
                    units
                        .iter()
                        .flat_map(|(_, dex)| dex.strings.iter().map(|string| string.value.clone()))
                        .collect()
                })
                .unwrap_or_default();
            resource_plan = crate::resource_rename::plan_resource_renames(
                &source,
                &directory,
                &dex_values,
                &inventory.resource_names,
                entry_seed,
            )?;
            if !resource_plan.arsc_present {
                result.resource_rename_disabled_reason =
                    Some("no resources.arsc in APK; resource renaming skipped".into());
            }
        }
        result.assets_renamed_count = asset_renames
            .iter()
            .map(|rename| rename.old_entry.as_str())
            .collect::<BTreeSet<_>>()
            .len();
        result.resources_renamed = resource_plan.renamed_entry_count();
        result
            .resource_exclusions
            .clone_from(&resource_plan.excluded);
        // Layers 1b + 2 (round 6): the same flow + string layers the
        // diagnostic runs, over the staged (renamed) units. `config.flow`
        // carries the seeds provisioned by the executor from diversity
        // material; `None` means no diversity seed was provisioned and
        // the layers stay off, recorded in `flow_disabled_reason`.
        // Methods the executor runtime claims later are reserved in
        // `config.flow.excluded_methods`, so their literals are never
        // encoded and they are reported as skipped, not rewritten.
        if let Some(flow) = &config.flow {
            let units = units_ref;
            let manifest_excluded = manifest_excluded_string_values(&source, &directory);
            let outcome = apply_flow_and_string_layers(
                units,
                &selected,
                &mut replacements,
                flow,
                &asset_renames,
                &asset_excluded,
                effective_config.reflection_allowlist.as_ref(),
                &manifest_excluded,
                &mut result.opaque_blobs_copied,
                &original_method_names(&set),
            )?;
            result.flattened_methods = outcome.flattened_methods;
            result.strings_obfuscated = outcome.strings_obfuscated;
            result.o3 = outcome.o3.clone();
            // Round 11 Fase 1, Grupo 1 (O1): the flow-disabled
            // reason no longer carries the string plan's reason —
            // the string layer has its own evidence. When the flow
            // layers ran, `flow_disabled_reason` stays unset (the
            // executor records the profile reason when flattening
            // itself was off); the string plan's unavailability is
            // the string layer's reason, and a string layer that
            // never ran by configuration records that instead.
            result.strings_layer_ran = flow.obfuscate_strings;
            result.strings_layer_disabled_reason = if flow.obfuscate_strings {
                outcome.strings_disabled_reason.clone()
            } else {
                Some("string encoding disabled by the requested configuration".into())
            };
            for unit in outcome.units {
                if let Some(staged_unit) = result
                    .units
                    .iter_mut()
                    .find(|staged_unit| staged_unit.dex_name == unit.dex_name)
                {
                    staged_unit.flattened_methods = unit.flattened_methods;
                    staged_unit.strings_obfuscated = unit.strings_obfuscated;
                    staged_unit.methods_skipped_for_flow = unit.methods_skipped;
                }
            }
        } else {
            result.flow_disabled_reason = Some(
                "flow and string layers need a provisioned diversity seed; none was supplied"
                    .into(),
            );
            result.strings_layer_disabled_reason = Some(
                "flow and string layers need a provisioned diversity seed; none was supplied"
                    .into(),
            );
            // No flow layers: asset filename literals still patch
            // through the fixed-width writer on their own.
            if !asset_renames.is_empty() {
                apply_asset_string_patches(units_ref, &asset_renames, &mut replacements)?;
            }
        }
        // The flow layers change bytes even when renaming is off, so
        // re-count changed units against the originals after they run.
        for staged_unit in &mut result.units {
            staged_unit.changed =
                replacements.get(&staged_unit.dex_name) != originals.get(&staged_unit.dex_name);
        }
        result.changed_dex_units = result.units.iter().filter(|unit| unit.changed).count();
        // Commit verified DEX and compiled Manifest XML changes through one
        // exclusive staging ZIP transaction, not multiple APK writes.
        replacements.extend(linked.entries);
        // Phase F task 4: apply the resource renames on top of the
        // effective arsc (the linked alias rewrite when present), so
        // both rewrites compose in one committed table.
        if !resource_plan.renames.is_empty() {
            let arsc_name = directory
                .entries
                .iter()
                .find(|entry| entry.name.eq_ignore_ascii_case("resources.arsc"))
                .map(|entry| entry.name.clone())
                .ok_or_else(|| {
                    CoreError::InvalidRequest("resources.arsc vanished during staging".into())
                })?;
            let effective_arsc = match replacements.get(&arsc_name) {
                Some(bytes) => bytes.clone(),
                None => crate::resource_rename::read_resources_arsc(&source, &directory)?
                    .ok_or_else(|| {
                        CoreError::InvalidRequest("resources.arsc vanished during staging".into())
                    })?,
            };
            let rewritten =
                crate::resource_rename::apply_resource_renames(&effective_arsc, &resource_plan)?;
            replacements.insert(arsc_name, rewritten);
        }
        // Phase F task 5 (production lane): manifest hygiene on the
        // effective manifest bytes, behind the same obfuscation
        // provisioning as tasks 2–4 (Standard records its reason
        // above). Hygiene alone does not satisfy the DEX-change
        // requirement below — it rides along with a provisioned
        // rename/flow transform, never instead of one.
        if obfuscation_provisioned {
            let (removed, skip) = apply_manifest_hygiene(
                &source,
                &directory,
                &mut replacements,
                &mut result.manifest_diff,
            )?;
            let _ = removed;
            if let Some(reason) = skip {
                result.manifest_hygiene_disabled_reason = Some(reason);
            }
        }
        if result.changed_dex_units == 0
            && asset_renames.is_empty()
            && resource_plan.renames.is_empty()
        {
            return Err(CoreError::InvalidRequest(
                "requested DEX rewrite changed no bytes; no protection claimed".into(),
            ));
        }
        if retrace.is_some() && retrace_records.is_empty() {
            return Err(CoreError::InvalidRequest(
                "no renamed symbols; an empty protected retrace map is forbidden".into(),
            ));
        }
        self.verify_input_unchanged()?;
        // The ZIP writer exclusively owns the new path and cleans its own
        // partial files; never remove a concurrently created path on refusal.
        rewrite_stored_entries(&source, destination, &replacements)?;
        let reconstruction =
            self.verify_staged_apk(&source, destination, &directory, &replacements);
        match reconstruction {
            Ok(mut output_hash) => {
                // Phase F task 4: second verified pass renaming the
                // asset/resource zip entries themselves (their bytes
                // are already committed above; only names change).
                let mut rename_map: BTreeMap<String, String> = asset_renames
                    .iter()
                    .map(|rename| (rename.old_entry.clone(), rename.new_entry.clone()))
                    .collect();
                rename_map.extend(resource_plan.zip_rename_map());
                if !rename_map.is_empty() {
                    let temp = temp_sibling(destination)?;
                    if fs::symlink_metadata(&temp).is_ok() {
                        let _ = fs::remove_file(destination);
                        return Err(CoreError::InvalidRequest(
                            "DEX staging path already exists".into(),
                        ));
                    }
                    match rename_zip_entries(destination, &temp, &rename_map)
                        .and_then(|()| verify_zip_entry_renames(destination, &temp, &rename_map))
                        .and_then(|hash| {
                            verify_resource_consistency(&temp, &resource_plan).map(|()| hash)
                        }) {
                        Ok(hash) => {
                            if let Err(error) = fs::rename(&temp, destination) {
                                let _ = fs::remove_file(&temp);
                                let _ = fs::remove_file(destination);
                                return Err(CoreError::Io(error));
                            }
                            output_hash = hash;
                            if !result
                                .verifications_passed
                                .contains(&"entry-rename".to_owned())
                            {
                                result.verifications_passed.push("entry-rename".to_owned());
                            }
                        }
                        Err(error) => {
                            let _ = fs::remove_file(&temp);
                            let _ = fs::remove_file(destination);
                            return Err(error);
                        }
                    }
                }
                if let Some((map_path, schedule)) = retrace {
                    if let Err(error) = seal_and_store_retrace(
                        map_path,
                        schedule,
                        &output_hash,
                        retrace_records.clone(),
                    ) {
                        let _ = fs::remove_file(destination);
                        return Err(error);
                    }
                }
                result.output_sha256 = output_hash;
                Ok((result, retrace_records))
            }
            Err(error) => {
                let _ = fs::remove_file(destination);
                Err(error)
            }
        }
    }

    fn load_dex_inputs(&self, source: &Path, directory: &ZipDirectory) -> Result<LoadedDexSources> {
        let mut inputs = Vec::new();
        let mut originals = BTreeMap::new();
        let mut total = 0_usize;
        for entry in &directory.entries {
            if canonical_dex_index(&entry.name).is_none() {
                continue;
            }
            let size = usize::try_from(entry.uncompressed_size).map_err(|_| {
                CoreError::InvalidRequest("DEX size overflows host word width".into())
            })?;
            total = total
                .checked_add(size)
                .ok_or_else(|| CoreError::InvalidRequest("total DEX size overflow".into()))?;
            if size > MAX_DEX_BYTES || total > MAX_TOTAL_DEX_BYTES {
                return Err(CoreError::InvalidRequest(
                    "DEX staging exceeds preflight memory limit".into(),
                ));
            }
            let bytes = read_decoded_entry(source, entry, MAX_DEX_BYTES)?;
            originals.insert(entry.name.clone(), bytes.clone());
            inputs.push(DexInput {
                name: entry.name.clone(),
                bytes,
            });
        }
        self.verify_input_unchanged()?;
        Ok((inputs, originals))
    }

    fn verify_staged_apk(
        &self,
        source_path: &Path,
        destination: &Path,
        source: &ZipDirectory,
        replacements: &BTreeMap<String, Vec<u8>>,
    ) -> Result<String> {
        let inspection = verify_apk_structure(destination)?;
        if inspection.dex_files.len() != self.dex_count() {
            return Err(CoreError::InvalidRequest(
                "staged APK lost a DEX unit".into(),
            ));
        }
        let built = read_zip_directory(destination)?;
        verify_rebuilt_zip(source_path, source, &built, destination, replacements)?;
        let decoded = built
            .entries
            .iter()
            .filter(|entry| {
                replacements.contains_key(&entry.name) && canonical_dex_index(&entry.name).is_some()
            })
            .map(|entry| {
                read_stored_entry(destination, entry, MAX_DEX_BYTES)?
                    .ok_or_else(|| CoreError::InvalidRequest("DEX extraction failed".into()))
                    .map(|bytes| DexInput {
                        name: entry.name.clone(),
                        bytes,
                    })
            })
            .collect::<Result<Vec<_>>>()?;
        let reparsed = MultiDexSet::parse(decoded).map_err(|error| {
            CoreError::InvalidRequest(format!("staged APK DEX verification: {error}"))
        })?;
        if reparsed.units.len()
            != replacements
                .keys()
                .filter(|name| canonical_dex_index(name).is_some())
                .count()
        {
            return Err(CoreError::InvalidRequest(
                "staged DEX count mismatch".into(),
            ));
        }
        self.verify_input_unchanged()?;
        Ok(inspection.sha256)
    }
}

fn collect_staged_outputs(
    outputs: Vec<DexRewriteOutput>,
    originals: &BTreeMap<String, Vec<u8>>,
    wants_retrace: bool,
) -> StagedRewriteRecords {
    let mut result = StagedDexResult {
        dex_units: outputs.len(),
        changed_dex_units: 0,
        skipped_cross_dex_rename_units: 0,
        source_files_removed: 0,
        debug_info_detached: 0,
        name_records: 0,
        verified_code_items: 0,
        flattened_methods: 0,
        strings_obfuscated: 0,
        rename_disabled_reason: None,
        flow_disabled_reason: None,
        rename_ran: false,
        strings_layer_ran: false,
        strings_layer_disabled_reason: None,

        o3: crate::modules::O3Outcome::default(),
        opaque_blobs_copied: OpaqueBlobCounts::default(),
        verifications_passed: Vec::new(),
        output_sha256: String::new(),
        manifest_diff: Vec::new(),
        resource_diff: Vec::new(),
        arsc_allowlisted_classes: Vec::new(),
        units: Vec::new(),
        reflection_allowlist: None,
        // Phase F task 1: the staging path fills these in from the
        // inventory (see `stage_dex_rewrite_internal`); a result
        // built anywhere else records `Off` until it does.
        obfuscation_inventory: None,
        obfuscation_exclusions: Vec::new(),
        obfuscation_level: ObfuscationLevel::Off,
        assets_renamed_count: 0,
        asset_rename_disabled_reason: None,
        asset_exclusions_by_reason: BTreeMap::new(),
        resources_renamed: 0,
        resource_rename_disabled_reason: None,
        manifest_hygiene_disabled_reason: None,
        resource_exclusions: Vec::new(),
    };
    let mut replacements = BTreeMap::new();
    let mut retrace_records = Vec::new();
    for unit in outputs {
        result.verified_code_items += unit.audit.preserved_code_items;
        result
            .opaque_blobs_copied
            .merge(OpaqueBlobCounts::from_dex(unit.audit.opaque_blobs_copied));
        result.verifications_passed.extend(
            unit.audit
                .verifications_passed
                .iter()
                .map(|label| (*label).to_owned()),
        );
        if unit.rename_skipped_for_cross_dex_reflection {
            result.skipped_cross_dex_rename_units += 1;
        }
        let renamed_symbols = unit
            .rename_report
            .as_ref()
            .map_or(0, |report| report.records.len());
        let (source_files_removed, debug_info_detached) =
            unit.metadata_report.as_ref().map_or((0, 0), |report| {
                (report.source_files_removed, report.debug_info_detached)
            });
        if let Some(report) = unit.rename_report {
            result.name_records += report.records.len();
            if wants_retrace {
                retrace_records.extend(report.records.into_iter().map(|record| RetraceRecord {
                    dex_name: unit.name.clone(),
                    string_idx: record.string_idx,
                    original: record.old,
                    obfuscated: record.new,
                    symbols: record.symbols,
                }));
            }
        }
        if let Some(report) = unit.metadata_report {
            result.source_files_removed += report.source_files_removed;
            result.debug_info_detached += report.debug_info_detached;
        }
        let changed = originals.get(&unit.name) != Some(&unit.bytes);
        if changed {
            result.changed_dex_units += 1;
        }
        result.units.push(StagedDexUnit {
            dex_name: unit.name.clone(),
            changed,
            renamed_symbols,
            rename_skipped_for_cross_dex_reflection: unit.rename_skipped_for_cross_dex_reflection,
            source_files_removed,
            debug_info_detached,
            verified_code_items: unit.audit.preserved_code_items,
            flattened_methods: 0,
            strings_obfuscated: 0,
            methods_skipped_for_flow: 0,
        });
        replacements.insert(unit.name, unit.bytes);
    }
    result.verifications_passed = dedup_labels(result.verifications_passed);
    (result, replacements, retrace_records)
}

/// Deduplicate verification labels, preserving first-seen order.
fn dedup_labels(labels: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(labels.len());
    for label in labels {
        if seen.insert(label.clone()) {
            out.push(label);
        }
    }
    out
}

const MAX_ASSET_ENTRY_BYTES: usize = 16 * 1024 * 1024;
const MAX_ASSET_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ASSET_NAME_LEN: usize = 256;
/// Per-entry cap for the entry-rename pass (Phase F task 4): renamed
/// entries are `res/*` / `assets/*` files, loaded whole to be
/// re-added under their new name. 64 MiB is far above any res/asset
/// payload while bounding the load.
const MAX_RENAMED_ENTRY_BYTES: usize = 64 * 1024 * 1024;

pub(crate) struct RenameDecision {
    pub(crate) enabled: bool,
    pub(crate) reason: Option<String>,
    /// The reflection allowlist computed for the set (round 7, R3):
    /// the rename config and the string layer both need it, whether
    /// or not renaming runs.
    pub(crate) reflection_allowlist: Option<ReflectionAllowlist>,
    /// Phase F task 1: the obfuscation inventory for the set. Every
    /// return path carries it, so a run with exclusions still
    /// records the inventory.
    pub(crate) inventory: Option<ObfuscationInventory>,
    /// Phase F, task 2: the inventory-derived rename selection the
    /// caller threads into the rewrite config. `None` on the legacy
    /// no-manifest path (the shared context selection governs, as
    /// before Phase F) and whenever renaming is disabled.
    pub(crate) rename_selection: Option<Vec<Selection>>,
}

/// Class descriptors the effective selection covers, per unit:
/// the legacy-mode native audit's rename candidate set (Phase F
/// task 2 correction). `Selection::classes` holds `class_idx`
/// type indices of defined classes.
fn selected_class_descriptors(set: &MultiDexSet, selected: &[Selection]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (unit, selection) in set.units.iter().zip(selected.iter()) {
        for class_idx in &selection.classes {
            if let Some(descriptor) = unit.dex.type_descriptor(*class_idx) {
                out.insert(descriptor.to_owned());
            }
        }
    }
    out
}

/// Decide whether DEX renaming may run (Phase F, task 2: the
/// inventory-driven gate that replaces the old blanket native gate).
///
/// Renaming is enabled iff the inventory's renamable set is
/// non-empty AND no unresolvable reflective site is owned by an own
/// class. The exclusions that used to disable renaming wholesale
/// now exclude exactly the affected classes:
///
/// * classes declaring `ACC_NATIVE` methods, classes named by a
///   `.so` (static JNI binding or `FindClass` bytes), Room
///   database pairs, serialization/JSON classes and reflectively
///   named classes never rename — the inventory carries each with
///   its reason, and the caller threads both the exclusion set
///   (`RenameConfig::excluded_classes`) and the renamable
///   selection into the rewrite. Manifest components DO rename
///   (Phase F task 2 correction): the O.1.3 relinker rewrites
///   every compiled-XML class reference and the resolution check
///   fails closed when a rewritten reference dangles.
/// * a `.so` that cannot be parsed as an ELF (including a hollow
///   dynamic export) or cannot be read still disables renaming
///   outright: its JNI surface is unverifiable at any granularity.
/// * `JNI_OnLoad` (dynamic registration) alone no longer disables
///   renaming on the inventory path. Dynamic registration can
///   only bind native methods, and renamable classes declare
///   none; `FindClass` references are byte-scanned per class. The
///   dynamic libraries are recorded in the inventory evidence as
///   the residual-risk caveat. On the legacy no-manifest path
///   (below) the per-class exclusions cannot be scoped, so
///   `JNI_OnLoad` — or any library naming a selected class —
///   disables renaming blanket-style instead.
/// * a renamable `NativeActivity` subclass still disables renaming
///   (the framework loads its library at startup by name).
///
/// Reflection keeps its fail-closed core, scoped to the code being
/// renamed: an unresolvable site owned by an own class disables
/// renaming (own code computing a name at runtime plausibly names
/// own renamable symbols). Unresolvable sites in third-party
/// classes do not disable own-package renaming — third-party
/// classes are never renamed, so their reflective targets keep
/// their names — and are counted in the inventory summary as the
/// recorded caveat, never silently ignored. On both real targets
/// every unresolvable site is third-party-owned (measured, task 2
/// notes).
///
/// Legacy fallback: when the manifest cannot be read there is no
/// own-package scope to apply (synthetic/test inputs). The context
/// selection then governs exactly as before Phase F, under the old
/// blanket reflection rule. Real APKs always carry a readable
/// binary manifest — later pipeline stages fail closed without
/// one — so this path never applies to a shippable input.
///
/// The decision is recorded in the report instead of failing the
/// stage, so the other layers still run.
#[allow(clippy::too_many_lines)]
pub(crate) fn decide_rename(
    set: &MultiDexSet,
    directory: &ZipDirectory,
    source: &Path,
    rename: Option<&RenameConfig>,
    selected: &[Selection],
) -> RenameDecision {
    // Round 7 (R3): compute the reflection allowlist first. It is
    // needed even when renaming is off — the string layer must not
    // encode the names it carries. The analysis never fails: a
    // malformed method body degrades that method's sites to
    // unresolvable, it never errors.
    let allowlist = ReflectionAllowlist::analyze_set(set);
    // Phase F: the inventory drives the verdict (task 2); every
    // return path carries it, so the evidence records the renamable
    // set and its exclusions even when renaming stays off.
    let inventory = build_inventory_for_apk(set, directory, source, Some(&allowlist));
    let make = |enabled: bool,
                reason: Option<String>,
                rename_selection: Option<Vec<Selection>>|
     -> RenameDecision {
        RenameDecision {
            enabled,
            reason,
            reflection_allowlist: Some(allowlist.clone()),
            inventory: Some(inventory.clone()),
            rename_selection,
        }
    };
    let Some(config) = rename else {
        return make(
            false,
            Some("renaming requires a provisioned diversity seed; none was supplied".into()),
            None,
        );
    };
    let legacy = inventory.manifest_unavailable;
    if legacy && allowlist.rename_disabled {
        return make(
            false,
            allowlist.rename_disabled_reason.clone().or_else(|| {
                Some("DEX renaming disabled: reflection name not statically resolvable".into())
            }),
            None,
        );
    }
    if inventory.native_unparseable {
        return make(
            false,
            Some(format!(
                "DEX renaming disabled: {}",
                inventory
                    .native_audit_blocked
                    .as_deref()
                    .unwrap_or("native library cannot be parsed as an ELF; renaming refused")
            )),
            None,
        );
    }
    if legacy {
        // Phase F task 2 correction (legacy/no-manifest mode): the
        // inventory cannot scope own classes without a readable
        // manifest, so its per-class native exclusions cannot be
        // trusted to cover the classes the context selection would
        // rename. Fail closed the blanket way instead — dynamic
        // registration (`JNI_OnLoad`) or any library naming a
        // selected class disables renaming with the reason
        // recorded; the other layers still run. Real APKs (readable
        // binary manifest) take the per-class path below.
        if let Some(library) = inventory.dynamic_libraries.first() {
            return make(
                false,
                Some(format!(
                    "DEX renaming disabled: native library {library} has JNI_OnLoad (dynamic registration); without a readable manifest the dynamically bound classes cannot be excluded per class, so renaming is refused in legacy mode"
                )),
                None,
            );
        }
        let selected_descriptors = selected_class_descriptors(set, selected);
        if let Some(reason) =
            renamed_classes_blocked_by_native(set, directory, source, &selected_descriptors)
        {
            return make(
                false,
                Some(format!("DEX renaming disabled: {reason}")),
                None,
            );
        }
    }
    if !legacy {
        let blockers = unresolvable_reflection_blockers(set, &allowlist, &inventory.own_classes);
        if let Some(blocker) = blockers.first() {
            return make(
                false,
                Some(format!(
                    "DEX renaming disabled: reflection name not statically resolvable in own code ({blocker}); {} blocking site(s) total",
                    blockers.len()
                )),
                None,
            );
        }
        if inventory.renamable_classes.is_empty() {
            let counts: Vec<String> = inventory
                .excluded
                .iter()
                .map(|(reason, classes)| format!("{}={}", reason.as_str(), classes.len()))
                .collect();
            let detail = if counts.is_empty() {
                "no own classes defined".to_owned()
            } else {
                format!("all excluded: {}", counts.join(", "))
            };
            return make(
                false,
                Some(format!(
                    "DEX renaming disabled: no renamable own classes ({} own classes, {detail})",
                    inventory.own_classes.len()
                )),
                None,
            );
        }
        if renamable_uses_native_activity(set, &inventory.renamable_classes) {
            return make(
                false,
                Some(
                    "DEX renaming disabled: a renamable class uses NativeActivity (the framework loads its native library at startup)"
                        .to_owned(),
                ),
                None,
            );
        }
    }
    // Compatibility analysis must still succeed per unit; its
    // native-method list no longer disables renaming (excluded
    // classes carry the native methods — see the doc comment).
    for unit in &set.units {
        if CompatibilityAnalyzer::analyze_with_allowlist(&unit.dex, &allowlist).is_err() {
            return make(
                false,
                Some(format!(
                    "DEX renaming disabled: compatibility analysis failed for {}",
                    unit.name
                )),
                None,
            );
        }
    }
    let rename_selection = if legacy {
        None
    } else {
        Some(inventory_rename_selection(set, &inventory))
    };
    // Round 7 (R6.3 #13): pre-check the linked planner's shared member-name
    // criterion before deciding to rename. A defined member that shares its
    // name string with a framework reference in the same DEX (for example a
    // local `Text.concat` next to `java.lang.String.concat`) would make the
    // planner refuse the whole transform at the rewrite step; disabling
    // renaming here, with the colliding member recorded, lets the other
    // layers (flow, strings, packer, VM) still run instead. The probe
    // takes the allowlist computed above and the effective rename
    // selection, so it reads the same plan the planner would.
    let probe_selection: &[Selection] = rename_selection.as_deref().unwrap_or(selected);
    match find_shared_member_name_collision(set, config, Some(&allowlist), probe_selection) {
        Ok(Some(collision)) => {
            return make(
                false,
                Some(format!(
                    "DEX renaming disabled: shared member name '{}' binds both {} (would be renamed) and {} (must stay untouched); renaming the string would also rename the framework reference",
                    collision.name, collision.renamed, collision.untouched
                )),
                None,
            );
        }
        Ok(None) => {}
        Err(error) => {
            return make(
                false,
                Some(format!(
                    "DEX renaming disabled: shared member-name pre-check failed ({error}); renaming refused rather than risking a partial rewrite"
                )),
                None,
            );
        }
    }
    make(true, None, rename_selection)
}

/// True when a renamable class extends `android.app.NativeActivity`
/// (directly or through a chain of classes defined in the set). The
/// framework loads the native library for such an activity at
/// startup, so renaming it is unsafe. Manifest-named activities are
/// already excluded as manifest components; this covers a renamable
/// subclass the manifest does not name directly.
fn renamable_uses_native_activity(
    set: &MultiDexSet,
    renamable: &std::collections::BTreeSet<String>,
) -> bool {
    let mut superclasses: BTreeMap<&str, &str> = BTreeMap::new();
    for unit in &set.units {
        for class in &unit.dex.classes {
            let Some(class_name) = unit.dex.type_descriptor(class.class_idx) else {
                continue;
            };
            if class.superclass_idx == nexora_shield_dex::NO_INDEX {
                continue;
            }
            let Some(super_name) = unit.dex.type_descriptor(class.superclass_idx) else {
                continue;
            };
            superclasses.insert(class_name, super_name);
        }
    }
    for class in renamable {
        let mut current = class.as_str();
        let mut depth = 0_usize;
        while let Some(super_name) = superclasses.get(current) {
            if *super_name == "Landroid/app/NativeActivity;" {
                return true;
            }
            if !superclasses.contains_key(super_name) {
                break;
            }
            current = super_name;
            depth += 1;
            if depth > 1024 {
                break;
            }
        }
    }
    false
}

/// Per-class native check for an explicit set of renamed class
/// descriptors (Phase F, task 2): the scoped replacement for the
/// old blanket foreign-library gate. Returns the blocking reason
/// when a renamed class is unsafe, `None` when every renamed class
/// is proven unrelated to every native library:
///
/// * a `.so` that cannot be parsed as an ELF (including a hollow
///   dynamic export) or cannot be read blocks — its JNI surface is
///   unverifiable at any granularity;
/// * a `.so` that names a renamed class (static JNI binding or a
///   `FindClass` byte reference) blocks — renaming it would break
///   the JNI link with no compile-time error;
/// * a renamed `NativeActivity` subclass blocks — the framework
///   loads its library at startup by name.
///
/// `JNI_OnLoad` alone does not block (see `decide_rename`): dynamic
/// registration can only bind native methods, and the inventory
/// never renames a class that declares one.
///
/// The orchestrator (`crate::executor`) re-checks this after the
/// DEX transform as a fail-closed invariant, with the renamed set
/// re-derived by diffing input and staged DEX class tables instead
/// of trusting the executor implementation's report.
pub(crate) fn renamed_classes_blocked_by_native(
    set: &MultiDexSet,
    directory: &ZipDirectory,
    source: &Path,
    renamed_descriptors: &BTreeSet<String>,
) -> Option<String> {
    // An unparseable `.so` blocks even an empty renamed set: the
    // caller only invokes this when renaming claimed symbols, and
    // an unverifiable JNI surface means renaming must not have run
    // at all (the `decide_rename` rule, re-derived here).
    if renamable_uses_native_activity(set, renamed_descriptors) {
        return Some(
            "a renamed class uses NativeActivity (the framework loads its native library at startup)"
                .to_owned(),
        );
    }
    let descriptor_refs: Vec<&str> = renamed_descriptors.iter().map(String::as_str).collect();
    for entry in &directory.entries {
        if !(entry.name.starts_with("lib/")
            && Path::new(&entry.name)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("so")))
        {
            continue;
        }
        let Ok(bytes) = read_decoded_entry(
            source,
            entry,
            crate::apk_compat::MAX_NATIVE_AUDIT_ENTRY_BYTES,
        ) else {
            return Some(format!(
                "native library {} cannot be inspected; renaming refused",
                entry.name
            ));
        };
        let audit =
            crate::apk_compat::audit_native_library_names(&bytes, &entry.name, &descriptor_refs);
        if audit.unparseable {
            return audit.blocked_reason;
        }
        if let Some(named) = audit.named.iter().next() {
            return Some(format!(
                "native library {} names renamed DEX class {} via JNI; renaming refused without a JNI re-link",
                entry.name, named.class_descriptor
            ));
        }
    }
    None
}

/// Run the DEX rewrite, retrying once without renaming when the
/// linked planner refuses on a shared member name (round 7, R6.3
/// #13). The retry is deliberately narrow: only the planner's
/// shared-string-ID verdict (`SHARED_MEMBER_NAME_ERROR`) triggers
/// it, and only when renaming was requested. Every other refusal —
/// a selector or hierarchy error, a protected-string or type alias,
/// a verification or emitter failure — still fails the stage, and a
/// retry that itself fails reports the retry's error. The planner's
/// rule is untouched: it still refuses the partial rewrite; the
/// product just answers that refusal by protecting without renaming
/// instead of failing the whole protect. Returns the outputs plus
/// the recorded rename-off reason (`None` when renaming ran).
fn rewrite_with_rename_off_retry(
    set: &MultiDexSet,
    config: &MultiDexRewriteConfig,
    selected: &[Selection],
) -> Result<(Vec<DexRewriteOutput>, Option<String>)> {
    match set.rewrite_selected(config, selected) {
        Ok(outputs) => Ok((outputs, None)),
        Err(error)
            if config.rename.is_some() && error.to_string().contains(SHARED_MEMBER_NAME_ERROR) =>
        {
            let reason = shared_name_retry_reason(set, config, selected);
            let retry_config = MultiDexRewriteConfig {
                rename_selection: None,
                rename: None,
                strip_metadata: config.strip_metadata,
                conservative_cross_dex_reflection: config.conservative_cross_dex_reflection,
                flow: config.flow.clone(),
                reflection_allowlist: config.reflection_allowlist.clone(),
                protected_asset_paths: config.protected_asset_paths.clone(),
            };
            let outputs = set
                .rewrite_selected(&retry_config, selected)
                .map_err(|error| {
                    CoreError::InvalidRequest(format!("DEX transform refused: {error}"))
                })?;
            Ok((outputs, Some(reason)))
        }
        Err(error) => Err(CoreError::InvalidRequest(format!(
            "DEX transform refused: {error}"
        ))),
    }
}

/// Identify the colliding member for the retry report, using the
/// same probe `decide_rename` uses. A lookup miss cannot happen when
/// the planner just refused on this criterion, but the retry must not
/// fail on the diagnostic itself: it falls back to the planner's own
/// words, without naming a member it could not prove.
fn shared_name_retry_reason(
    set: &MultiDexSet,
    config: &MultiDexRewriteConfig,
    selected: &[Selection],
) -> String {
    let fallback = format!(
        "DEX renaming disabled after planner refusal: {SHARED_MEMBER_NAME_ERROR}; other layers applied without renaming"
    );
    let Some(rename) = config.rename.as_ref() else {
        return fallback;
    };
    match find_shared_member_name_collision(
        set,
        rename,
        config.reflection_allowlist.as_ref(),
        selected,
    ) {
        Ok(Some(collision)) => format!(
            "DEX renaming disabled after planner refusal: shared member name '{}' binds both {} (would be renamed) and {} (must stay untouched); other layers applied without renaming",
            collision.name, collision.renamed, collision.untouched
        ),
        _ => fallback,
    }
}

struct PlannedAssetRename {
    old_entry: String,
    new_entry: String,
    unit_name: String,
    string_idx: u32,
    new_value: String,
}

/// Plan embedded-asset filename obfuscation (layer 3).
///
/// An `assets/*` file is renamed only when its name is referenced by the DEX
/// exclusively through `const-string` literals — never by a type, method or
/// Planned asset renames plus, per unit name, the string indices the
/// string-encoding plan must leave alone, plus exclusions by reason
/// (counts only; currently `protected-asset`).
type PlannedAssetRenames = (
    Vec<PlannedAssetRename>,
    BTreeMap<String, BTreeSet<u32>>,
    BTreeMap<String, usize>,
);

/// Exclusion reason recorded when an asset the engine selected for
/// encryption in this run is kept out of the asset renaming
/// (Phase F task 4 fix, Phase O run 47987786468).
const ASSET_EXCLUSION_PROTECTED: &str = "protected-asset";

/// field name, never by an annotation, static value or debug-info name, and
/// never by any other ZIP entry (scanned as UTF-8 and UTF-16LE, including
/// the asset's own content). The file content is never touched: content
/// encryption would need a runtime key, which option B forbids. The
/// returned exclusions keep the renamed strings out of the string-encoding
/// plan, so the two layers never fight over one string index.
// Long by construction (one scan pass per safety rule); the cast below
// indexes a 62-letter alphabet with a value already reduced modulo its
// length, so truncation cannot change the result.
#[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
fn plan_asset_renames(
    source: &Path,
    directory: &ZipDirectory,
    units: &[(String, nexora_shield_dex::DexFile)],
    seed: u64,
    protected: &BTreeSet<String>,
) -> Result<PlannedAssetRenames> {
    let mut renames = Vec::new();
    let mut excluded: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    let mut exclusions_by_reason: BTreeMap<String, usize> = BTreeMap::new();
    // String value -> every (unit, index) that holds it.
    let mut by_value: BTreeMap<String, Vec<(String, u32)>> = BTreeMap::new();
    for (name, dex) in units {
        for (index, string) in dex.strings.iter().enumerate() {
            by_value.entry(string.value.clone()).or_default().push((
                name.clone(),
                u32::try_from(index)
                    .map_err(|_| CoreError::InvalidRequest("DEX string index overflow".into()))?,
            ));
        }
    }
    // A literal that names two different entries is ambiguous: skip it.
    let mut value_entry_count: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in &directory.entries {
        if !entry.name.starts_with("assets/") || entry.name.ends_with('/') {
            continue;
        }
        for candidate in asset_name_candidates(&entry.name) {
            *value_entry_count.entry(candidate).or_default() += 1;
        }
    }
    let mut non_code_cache: BTreeMap<String, Option<BTreeSet<u32>>> = BTreeMap::new();
    let mut sites_cache: BTreeMap<String, BTreeMap<u32, BTreeSet<u32>>> = BTreeMap::new();
    let mut planned_new_names: BTreeSet<String> = BTreeSet::new();
    let existing_names: BTreeSet<&str> = directory
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    for entry in &directory.entries {
        if !entry.name.starts_with("assets/") || entry.name.ends_with('/') {
            continue;
        }
        // Phase F task 4 fix (Phase O run 47987786468): an asset the
        // engine selected for encryption in this run is looked up by
        // its ORIGINAL zip path after staging (`runtime_assets.rs`),
        // so renaming it here would make that lookup fail with
        // "selected asset is missing". Exclude it and record the
        // reason — never silently.
        if protected.contains(&entry.name) {
            *exclusions_by_reason
                .entry(ASSET_EXCLUSION_PROTECTED.to_owned())
                .or_default() += 1;
            continue;
        }
        if entry.name.len() > MAX_ASSET_NAME_LEN {
            continue;
        }
        if u64::from(entry.uncompressed_size) > MAX_ASSET_ENTRY_BYTES as u64 {
            continue;
        }
        for candidate in asset_name_candidates(&entry.name) {
            if value_entry_count.get(candidate).copied().unwrap_or(0) != 1 {
                continue;
            }
            let Some(locations) = by_value.get(candidate) else {
                continue;
            };
            // Every location must be a literal-only string with at least one
            // const-string site, or the file is not safely renameable.
            let mut usable = Vec::new();
            let mut ok = true;
            for (unit_name, string_idx) in locations {
                let Some((_, dex)) = units.iter().find(|(name, _)| name == unit_name) else {
                    ok = false;
                    break;
                };
                let non_code = non_code_cache
                    .entry(unit_name.clone())
                    .or_insert_with(|| non_code_string_refs(dex).ok());
                let Some(non_code) = non_code else {
                    ok = false;
                    break;
                };
                if !is_literal_only_string(dex, *string_idx, non_code) {
                    ok = false;
                    break;
                }
                let sites = sites_cache
                    .entry(unit_name.clone())
                    .or_insert_with(|| const_string_sites(dex));
                if !sites.contains_key(string_idx) {
                    ok = false;
                    break;
                }
                usable.push((unit_name.clone(), *string_idx));
            }
            if !ok || usable.is_empty() {
                continue;
            }
            if !asset_name_unreferenced_elsewhere(source, directory, candidate)? {
                continue;
            }
            let Some((new_entry, new_value)) = obfuscated_asset_name(
                &entry.name,
                candidate,
                seed,
                &existing_names,
                &planned_new_names,
            ) else {
                continue;
            };
            planned_new_names.insert(new_entry.clone());
            for (unit_name, string_idx) in usable {
                excluded
                    .entry(unit_name.clone())
                    .or_default()
                    .insert(string_idx);
                renames.push(PlannedAssetRename {
                    old_entry: entry.name.clone(),
                    new_entry: new_entry.clone(),
                    unit_name,
                    string_idx,
                    new_value: new_value.clone(),
                });
            }
            break;
        }
    }
    Ok((renames, excluded, exclusions_by_reason))
}

/// The two spellings a DEX literal may use for an asset entry.
fn asset_name_candidates(entry_name: &str) -> Vec<&str> {
    let mut candidates = vec![entry_name];
    if let Some(relative) = entry_name.strip_prefix("assets/") {
        candidates.push(relative);
    }
    candidates
}

/// True when no non-DEX ZIP entry contains the filename (UTF-8 or
/// UTF-16LE), including the asset's own content: a self-reference inside
/// the file cannot be relinked, so the asset must stay untouched.
fn asset_name_unreferenced_elsewhere(
    source: &Path,
    directory: &ZipDirectory,
    candidate: &str,
) -> Result<bool> {
    let utf8 = candidate.as_bytes();
    let utf16: Vec<u8> = candidate
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut scanned: u64 = 0;
    for entry in &directory.entries {
        if canonical_dex_index(&entry.name).is_some() {
            continue;
        }
        if u64::from(entry.uncompressed_size) > MAX_ASSET_ENTRY_BYTES as u64 {
            return Ok(false);
        }
        scanned = scanned
            .checked_add(u64::from(entry.uncompressed_size))
            .ok_or_else(|| CoreError::InvalidRequest("asset scan size overflow".into()))?;
        if scanned > MAX_ASSET_TOTAL_BYTES {
            return Ok(false);
        }
        let bytes = read_decoded_entry(source, entry, MAX_ASSET_ENTRY_BYTES)?;
        if bytes.windows(utf8.len()).any(|window| window == utf8)
            || bytes.windows(utf16.len()).any(|window| window == utf16)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Build the obfuscated entry name and literal value for one asset. The
/// directory and extension are kept; only the stem is replaced by a
/// deterministic token of exactly the same length, so the fixed-width
/// string patch applies.
fn obfuscated_asset_name(
    entry_name: &str,
    candidate: &str,
    seed: u64,
    existing_names: &BTreeSet<&str>,
    planned_new_names: &BTreeSet<String>,
) -> Option<(String, String)> {
    let basename = entry_name.rsplit('/').next()?;
    let (stem, extension) = match basename.rfind('.') {
        Some(dot) if dot > 0 => (&basename[..dot], &basename[dot..]),
        _ => (basename, ""),
    };
    if stem.len() < 2
        || !stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return None;
    }
    let directory = &entry_name[..entry_name.len() - basename.len()];
    let candidate_directory = &candidate[..candidate.len() - basename.len()];
    let mut salt = 0_u64;
    loop {
        let token = obfuscated_stem(stem, seed, salt);
        if token == stem {
            salt += 1;
            if salt > 1_000 {
                return None;
            }
            continue;
        }
        let new_basename = format!("{token}{extension}");
        let new_entry = format!("{directory}{new_basename}");
        let new_value = format!("{candidate_directory}{new_basename}");
        if new_value.len() != candidate.len()
            || existing_names.contains(new_entry.as_str())
            || planned_new_names.contains(&new_entry)
        {
            salt += 1;
            if salt > 1_000 {
                return None;
            }
            continue;
        }
        return Some((new_entry, new_value));
    }
}

// The index is already reduced modulo the 36-letter alphabet, so the
// `u64`→`usize` cast cannot change the result.
#[allow(clippy::cast_possible_truncation)]
fn obfuscated_stem(stem: &str, seed: u64, salt: u64) -> String {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut state = seed ^ salt.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut output = String::with_capacity(stem.len());
    for (position, _) in stem.chars().enumerate() {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let mixed = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let byte = if position == 0 {
            b'a' + (mixed % 26) as u8
        } else {
            ALPHABET[(mixed % ALPHABET.len() as u64) as usize]
        };
        output.push(char::from(byte));
    }
    output
}

fn temp_sibling(destination: &Path) -> Result<PathBuf> {
    let parent = destination.parent().ok_or_else(|| {
        CoreError::InvalidRequest("DEX transform destination has no parent directory".into())
    })?;
    let name = destination.file_name().ok_or_else(|| {
        CoreError::InvalidRequest("DEX transform destination has no file name".into())
    })?;
    Ok(parent.join(format!(
        ".{}-{}.tmp",
        name.to_string_lossy(),
        std::process::id()
    )))
}

/// Rename ZIP entries in place (asset + resource renames, Phase F
/// task 4): each renamed entry keeps its decoded bytes; only its
/// name changes. Uses shield-package's verified rewrite (delete +
/// STORE-add), so every other entry is preserved byte-for-byte and
/// legacy signature entries are stripped, exactly as in the staging
/// commit. `verify_zip_entry_renames` proves the result.
fn rename_zip_entries(
    source: &Path,
    destination: &Path,
    renames: &BTreeMap<String, String>,
) -> Result<()> {
    let directory = read_zip_directory(source)?;
    let mut additions: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut deletions: BTreeSet<String> = BTreeSet::new();
    for (old, new) in renames {
        let entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == *old)
            .ok_or_else(|| {
                CoreError::InvalidRequest(format!("renamed APK entry '{old}' is missing"))
            })?;
        let bytes = read_decoded_entry(source, entry, MAX_RENAMED_ENTRY_BYTES)?;
        additions.insert(new.clone(), bytes);
        deletions.insert(old.clone());
    }
    rewrite_with_additions_and_deletions(
        source,
        destination,
        &BTreeMap::new(),
        &additions,
        &deletions,
    )?;
    Ok(())
}

/// Verify a ZIP rebuilt with renamed entries: the inventory is the
/// source inventory with renames applied (legacy signature entries
/// stripped), every entry's decoded bytes equal its source
/// counterpart, DEX units still parse and validate, and no stale
/// signature data remains.
fn verify_zip_entry_renames(
    source: &Path,
    renamed: &Path,
    rename_map: &BTreeMap<String, String>,
) -> Result<String> {
    let source_dir = read_zip_directory(source)?;
    let final_dir = read_zip_directory(renamed)?;
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    for entry in &source_dir.entries {
        if is_legacy_signature_entry(&entry.name) {
            continue;
        }
        let final_name = rename_map
            .get(&entry.name)
            .cloned()
            .unwrap_or_else(|| entry.name.clone());
        expected.insert(final_name, entry.name.clone());
    }
    if final_dir.entries.len() != expected.len() {
        return Err(CoreError::InvalidRequest(
            "entry-renamed APK entry inventory mismatch".into(),
        ));
    }
    for entry in &final_dir.entries {
        if is_legacy_signature_entry(&entry.name) {
            return Err(CoreError::InvalidRequest(
                "entry-renamed APK contains stale signature data".into(),
            ));
        }
        let source_name = expected.get(&entry.name).ok_or_else(|| {
            CoreError::InvalidRequest(format!("unexpected APK entry '{}'", entry.name))
        })?;
        let source_entry = source_dir
            .entries
            .iter()
            .find(|candidate| candidate.name == *source_name)
            .ok_or_else(|| {
                CoreError::InvalidRequest(format!("source APK entry '{source_name}' is missing"))
            })?;
        if source_name == &entry.name {
            // Unrenamed: payload preservation is proven streaming by
            // shield-package (no whole-entry load for large `.so`).
            verify_preserved_entry_payload(source, source_entry, renamed, entry)?;
        } else {
            let before = read_decoded_entry(source, source_entry, MAX_RENAMED_ENTRY_BYTES)?;
            let after = read_decoded_entry(renamed, entry, MAX_RENAMED_ENTRY_BYTES)?;
            if before != after {
                return Err(CoreError::InvalidRequest(format!(
                    "entry-renamed APK entry '{}' content differs",
                    entry.name
                )));
            }
        }
        if canonical_dex_index(&entry.name).is_some() {
            let dex_bytes = read_decoded_entry(renamed, entry, MAX_DEX_BYTES)?;
            let dex = DexParser::parse(&dex_bytes).map_err(|error| {
                CoreError::InvalidRequest(format!("entry-renamed DEX unparsable: {error}"))
            })?;
            let _ = DexValidator::validate(&dex).map_err(|error| {
                CoreError::InvalidRequest(format!("entry-renamed DEX invalid: {error}"))
            })?;
        }
    }
    Ok(sha256_file(renamed)?)
}

/// Phase F task 4 cross-check on the entry-renamed APK: every renamed
/// `res/` entry is present in the zip and in the rewritten arsc file
/// paths, and no old name survives in either. Delegates to
/// `apk_compat::verify_resource_rename_consistency`.
fn verify_resource_consistency(
    apk: &Path,
    plan: &crate::resource_rename::ResourceRenamePlan,
) -> Result<()> {
    if plan.renames.is_empty() {
        return Ok(());
    }
    let directory = read_zip_directory(apk)?;
    let names: BTreeSet<String> = directory
        .entries
        .iter()
        .map(|entry| entry.name.clone())
        .collect();
    let arsc = crate::resource_rename::read_resources_arsc(apk, &directory)?
        .ok_or_else(|| CoreError::InvalidRequest("entry-renamed APK lost resources.arsc".into()))?;
    let pairs: Vec<(String, String)> = plan
        .renames
        .iter()
        .flat_map(|rename| rename.entries.iter().cloned())
        .collect();
    crate::apk_compat::verify_resource_rename_consistency(&arsc, &names, &pairs)
}

/// Apply asset filename literal patches without the flow layers
/// (production lane when no diversity seed provisioned flow): the
/// fixed-width string patcher only, re-parsed after patching. The
/// producer guarantees same-length replacements by construction.
fn apply_asset_string_patches(
    units: &[(String, nexora_shield_dex::DexFile)],
    asset_renames: &[PlannedAssetRename],
    replacements: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    for (name, dex) in units {
        let mut string_patches: BTreeMap<u32, String> = BTreeMap::new();
        for rename in asset_renames
            .iter()
            .filter(|rename| rename.unit_name == *name)
        {
            string_patches.insert(rename.string_idx, rename.new_value.clone());
        }
        if string_patches.is_empty() {
            continue;
        }
        let patched_dex = DexWriter::patch_strings(dex, &string_patches).map_err(|error| {
            CoreError::InvalidRequest(format!("DEX staging asset patch refused: {error}"))
        })?;
        let _ = DexParser::parse(&patched_dex).map_err(|error| {
            CoreError::InvalidRequest(format!("DEX staging re-parse after asset patch: {error}"))
        })?;
        replacements.insert(name.clone(), patched_dex);
    }
    Ok(())
}

fn validate_retrace_destination(
    map_path: &Path,
    staging: &Path,
    input: &Path,
    planned_output: &Path,
) -> Result<()> {
    #[cfg(not(unix))]
    return Err(CoreError::InvalidRequest(
        "private retrace file permissions require Unix secure creation".into(),
    ));
    let normalized_map = crate::production::normalized_destination(map_path)?;
    if fs::symlink_metadata(map_path).is_ok()
        || [staging, input, planned_output]
            .iter()
            .map(|path| crate::production::normalized_destination(path))
            .collect::<Result<Vec<_>>>()?
            .contains(&normalized_map)
    {
        return Err(CoreError::InvalidRequest(
            "private retrace destination must be new and disjoint from APK files".into(),
        ));
    }
    Ok(())
}

fn seal_and_store_retrace(
    map_path: &Path,
    schedule: &KeySchedule,
    output_hash: &str,
    records: Vec<RetraceRecord>,
) -> Result<()> {
    let document = RetraceMap::new(schedule, output_hash, records)
        .map_err(|_| CoreError::InvalidRequest("invalid private retrace mapping".into()))?;
    let encrypted = seal_retrace_map(schedule, &document)
        .map_err(|_| CoreError::InvalidRequest("unable to seal private retrace mapping".into()))?;
    write_private_retrace(map_path, &encrypted)
}

/// Atomic no-overwrite semantics for the private sidecar's leaf. Never emit
/// plaintext and never overwrite a preexisting file or symlink.
#[cfg(unix)]
fn write_private_retrace(destination: &Path, ciphertext: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)?;
    let outcome = file.write_all(ciphertext).and_then(|()| file.sync_all());
    if let Err(error) = outcome {
        drop(file);
        let _ = fs::remove_file(destination);
        return Err(CoreError::Io(error));
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_private_retrace(_destination: &Path, _ciphertext: &[u8]) -> Result<()> {
    Err(CoreError::InvalidRequest(
        "private retrace sidecar requires Unix 0600 file permissions".into(),
    ))
}

fn verify_rebuilt_zip(
    source_path: &Path,
    source: &ZipDirectory,
    built: &ZipDirectory,
    destination: &Path,
    replacements: &BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let mut observed = BTreeSet::new();
    for entry in &built.entries {
        if is_legacy_signature_entry(&entry.name) {
            return Err(CoreError::InvalidRequest(
                "staged APK contains stale signature data".into(),
            ));
        }
        if let Some(expected) = replacements.get(&entry.name) {
            let actual =
                read_stored_entry(destination, entry, MAX_DEX_BYTES)?.ok_or_else(|| {
                    CoreError::InvalidRequest("staged replacement entry is not stored".into())
                })?;
            if actual != *expected || crc32_ieee(&actual) != entry.crc32 {
                return Err(CoreError::InvalidRequest(format!(
                    "staged DEX '{}' differs from validated rewrite",
                    entry.name
                )));
            }
            observed.insert(entry.name.clone());
        } else {
            let original = source
                .entries
                .iter()
                .find(|candidate| candidate.name == entry.name)
                .ok_or_else(|| {
                    CoreError::InvalidRequest(format!("unexpected APK entry '{}'", entry.name))
                })?;
            // A CRC/size equality check alone cannot prove untouched bytes.
            // Compare the exact copied compressed payload in bounded chunks.
            verify_preserved_entry_payload(source_path, original, destination, entry)?;
        }
    }
    if observed.len() != replacements.len()
        || built.entries.len()
            != source
                .entries
                .iter()
                .filter(|entry| !is_legacy_signature_entry(&entry.name))
                .count()
    {
        return Err(CoreError::InvalidRequest(
            "staged APK entry inventory mismatch".into(),
        ));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod retrace_tests {
    use super::write_private_retrace;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    fn scratch() -> std::io::Result<std::path::PathBuf> {
        let unique = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nexora-o13-retrace-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&dir)?;
        Ok(dir)
    }

    #[test]
    fn protected_sidecar_is_private_and_never_overwritten() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = scratch()?;
        let path = dir.join("build.retrace.enc");
        write_private_retrace(&path, b"authenticated-container")?;
        let permissions = fs::metadata(&path)?.permissions().mode();
        assert_eq!(permissions & 0o077, 0, "no group or world permissions");
        assert_eq!(fs::read(&path)?, b"authenticated-container");
        assert!(write_private_retrace(&path, b"overwrite-attempt").is_err());
        assert_eq!(fs::read(&path)?, b"authenticated-container");
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn protected_sidecar_rejects_symlink_and_preserves_target(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = scratch()?;
        let target = dir.join("target");
        let link = dir.join("protected-map");
        fs::write(&target, b"unchanged")?;
        symlink(&target, &link)?;
        assert!(write_private_retrace(&link, b"private-data").is_err());
        assert_eq!(fs::read(&target)?, b"unchanged");
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use crate::dex_preflight::resolve_effective_selection;
    use crate::dex_selection::DexSelectorPolicy;
    use nexora_shield_dex::{
        refresh_integrity, ClassData, ClassDef, CodeItem, DexHeader, DexString, EncodedMethod,
        Instruction, MethodId, NameSource, ProtoId, ReferenceKind, ReflectionSite, SiteKind,
        TypeId, ACC_STATIC, DEX_ENDIAN_CONSTANT,
    };
    use std::path::PathBuf;

    fn fixture_apk(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }

    fn load_set(apk: &Path) -> (MultiDexSet, ZipDirectory) {
        let directory = read_zip_directory(apk).expect("read fixture ZIP");
        let mut inputs = Vec::new();
        for entry in &directory.entries {
            if canonical_dex_index(&entry.name).is_none() {
                continue;
            }
            let bytes = read_decoded_entry(apk, entry, MAX_DEX_BYTES).expect("decode fixture DEX");
            inputs.push(DexInput {
                name: entry.name.clone(),
                bytes,
            });
        }
        let set = MultiDexSet::parse(inputs).expect("parse fixture DEX set");
        (set, directory)
    }

    #[test]
    fn decide_rename_enables_covered_multidex_reflection() {
        let fixture = fixture_apk("reflection_resources/reflection_resources.apk");
        let (set, directory) = load_set(&fixture);
        assert!(set.units.len() > 1, "reflection fixture must be multidex");
        let selected = resolve_effective_selection(&set, &DexSelectorPolicy::default())
            .expect("resolve selection");
        let candidate = RenameConfig {
            seed: 0x5eed,
            ..RenameConfig::default()
        };
        let decision = decide_rename(&set, &directory, &fixture, Some(&candidate), &selected);
        let allowlist = decision
            .reflection_allowlist
            .as_ref()
            .expect("allowlist computed");
        assert!(
            !allowlist.sites.is_empty(),
            "fixture must contain reflective sites"
        );
        assert!(
            allowlist
                .symbols
                .iter()
                .any(|symbol| symbol.describe().contains("ReflectTarget")),
            "allowlist must protect ReflectTarget: {:?}",
            allowlist.symbols
        );
        assert!(
            decision.enabled,
            "covered reflection must enable renaming, got reason: {:?}",
            decision.reason
        );
    }

    #[test]
    fn decide_rename_records_inventory_even_when_renaming_runs() {
        // Phase F task 1: the inventory is RECORDING only — the
        // verdict is unchanged (renaming stays enabled here), and
        // the decision carries the inventory for the report.
        let fixture = fixture_apk("reflection_resources/reflection_resources.apk");
        let (set, directory) = load_set(&fixture);
        let selected = resolve_effective_selection(&set, &DexSelectorPolicy::default())
            .expect("resolve selection");
        let candidate = RenameConfig {
            seed: 0x5eed,
            ..RenameConfig::default()
        };
        let decision = decide_rename(&set, &directory, &fixture, Some(&candidate), &selected);
        assert!(
            decision.enabled,
            "renaming must stay enabled: {:?}",
            decision.reason
        );
        let inventory = decision.inventory.expect("inventory recorded");
        let summary = inventory.summary();
        assert_eq!(summary.manifest_package, "dev.nexora.shield.reflect");
        assert_eq!(summary.own_classes_total, 10);
        assert_eq!(
            summary.renamable_classes + summary.excluded_classes,
            summary.own_classes_total
        );
        assert!(!inventory.renamable_classes.is_empty());
        // The verdict did not change: no new disable reason appeared
        // just because the inventory was computed.
        assert_eq!(decision.reason, None);
    }

    #[test]
    fn decide_rename_records_inventory_when_renaming_is_disabled() {
        // The unresolvable-reflection fixture disables renaming; the
        // inventory is still recorded (degradation, not silence).
        let bytes = unresolvable_dex();
        let set = MultiDexSet::parse(vec![DexInput {
            name: "classes.dex".to_owned(),
            bytes,
        }])
        .expect("parse synthetic DEX");
        let selected = resolve_effective_selection(&set, &DexSelectorPolicy::default())
            .expect("resolve selection");
        let fixture = fixture_apk("executor_fixture/executor_fixture.apk");
        let directory = read_zip_directory(&fixture).expect("read fixture ZIP");
        let candidate = RenameConfig {
            seed: 0x5eed,
            ..RenameConfig::default()
        };
        let decision = decide_rename(&set, &directory, &fixture, Some(&candidate), &selected);
        assert!(!decision.enabled);
        assert!(decision.reason.is_some());
        let inventory = decision.inventory.expect("inventory recorded");
        // The synthetic DEX defines no own-package classes (its
        // package is not the fixture manifest's), so the inventory
        // is empty-but-present, not missing.
        assert_eq!(inventory.summary().own_classes_total, 0);
    }

    #[test]
    fn decide_rename_disables_unresolvable_reflection() {
        // Phase F, task 2 scoped rule: the probe class sits in the
        // fixture manifest's own package, so its unresolvable
        // `forName` site is own-code-owned and still disables
        // renaming fail-closed (the pre-Phase-F blanket rule,
        // scoped to the code being renamed).
        let bytes = unresolvable_dex_for("Ldev/nexora/shield/fixture/Probe;");
        let set = MultiDexSet::parse(vec![DexInput {
            name: "classes.dex".to_owned(),
            bytes,
        }])
        .expect("parse synthetic DEX");
        let selected = resolve_effective_selection(&set, &DexSelectorPolicy::default())
            .expect("resolve selection");
        // Directory/source from the plain executor fixture: no `.so`,
        // no NativeActivity, so the only disable reason can be the
        // reflection allowlist.
        let fixture = fixture_apk("executor_fixture/executor_fixture.apk");
        let directory = read_zip_directory(&fixture).expect("read fixture ZIP");
        let candidate = RenameConfig {
            seed: 0x5eed,
            ..RenameConfig::default()
        };
        let decision = decide_rename(&set, &directory, &fixture, Some(&candidate), &selected);
        assert!(
            !decision.enabled,
            "unresolvable reflection in own code must disable renaming"
        );
        let reason = decision.reason.clone().unwrap_or_default();
        assert!(
            reason.contains("not statically resolvable"),
            "unexpected reason: {reason}"
        );
        let allowlist = decision
            .reflection_allowlist
            .as_ref()
            .expect("allowlist computed");
        assert!(allowlist.rename_disabled);
        assert_ne!(allowlist.unresolved_descriptions().len(), 0);
    }

    #[test]
    fn decide_rename_scopes_unresolvable_reflection_to_own_code() {
        // The same unresolvable site in a THIRD-PARTY class (the
        // probe stays under `com.test`, outside the fixture
        // manifest package) must not disable own-package renaming:
        // third-party classes are never renamed, so their
        // reflective targets keep their names. The synthetic set
        // defines no own classes at all here, so renaming is
        // disabled for the empty-renamable reason instead — the
        // assertion pins that the reflection rule did NOT fire.
        let bytes = unresolvable_dex();
        let set = MultiDexSet::parse(vec![DexInput {
            name: "classes.dex".to_owned(),
            bytes,
        }])
        .expect("parse synthetic DEX");
        let selected = resolve_effective_selection(&set, &DexSelectorPolicy::default())
            .expect("resolve selection");
        let fixture = fixture_apk("executor_fixture/executor_fixture.apk");
        let directory = read_zip_directory(&fixture).expect("read fixture ZIP");
        let candidate = RenameConfig {
            seed: 0x5eed,
            ..RenameConfig::default()
        };
        let decision = decide_rename(&set, &directory, &fixture, Some(&candidate), &selected);
        assert!(!decision.enabled, "no own classes to rename in this set");
        let reason = decision.reason.clone().unwrap_or_default();
        assert!(
            reason.contains("no renamable own classes"),
            "third-party unresolvable sites must not be the reason: {reason}"
        );
        assert!(
            !reason.contains("in own code"),
            "third-party unresolvable sites must not block: {reason}"
        );
    }

    // --- Minimal byte-level DEX builder (test-only) -------------------
    //
    // One class set, no fields, no try items: enough for the parser,
    // the validator and the reflection analysis. Mirrors the
    // `shield-dex` reflection test builder, trimmed to this module.

    fn write_uleb(out: &mut Vec<u8>, mut value: u32) {
        loop {
            let mut byte = u8::try_from(value & 0x7f).expect("uleb byte");
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[allow(clippy::too_many_lines)]
    /// Single DEX: `Probe.probe()` calls `Class.forName` on v0, a
    /// register that is never written (a parameter), so the name is
    /// unresolvable and the allowlist disables renaming.
    fn unresolvable_dex() -> Vec<u8> {
        unresolvable_dex_for("Lcom/test/Probe;")
    }

    /// Same DEX with the probe class under `probe_descriptor` (the
    /// task 2 scoped reflection test puts it in the fixture's own
    /// package so the unresolvable site is own-code-owned).
    #[allow(clippy::too_many_lines)] // one synthetic DEX literal: strings, ids and code items
    fn unresolvable_dex_for(probe_descriptor: &str) -> Vec<u8> {
        let mut strings: Vec<String> = Vec::new();
        let intern = |strings: &mut Vec<String>, value: &str| -> u32 {
            if let Some(index) = strings.iter().position(|s| s == value) {
                return u32::try_from(index).expect("string index");
            }
            strings.push(value.to_owned());
            u32::try_from(strings.len() - 1).expect("string index")
        };
        let object = intern(&mut strings, "Ljava/lang/Object;");
        let string = intern(&mut strings, "Ljava/lang/String;");
        let class = intern(&mut strings, "Ljava/lang/Class;");
        let void = intern(&mut strings, "V");
        let foo = intern(&mut strings, "Lcom/test/Foo;");
        let probe = intern(&mut strings, probe_descriptor);
        let for_name_name = intern(&mut strings, "forName");
        let probe_name = intern(&mut strings, "probe");
        let run_name = intern(&mut strings, "run");
        let shorty_ll = intern(&mut strings, "LL");
        let shorty_v = intern(&mut strings, "V");
        // Types (descriptor string indices).
        let types = [object, string, class, void, foo, probe];
        let ty = |descriptor: u32| -> u32 {
            u32::try_from(types.iter().position(|t| *t == descriptor).expect("type"))
                .expect("type index")
        };
        // Protos: (shorty_idx, return_type_idx, params).
        let void_proto = 0u32;
        let for_name_proto = 1u32;
        let protos = [
            (shorty_v, ty(void), Vec::new()),
            (
                shorty_ll,
                ty(class),
                vec![u16::try_from(ty(string)).expect("type")],
            ),
        ];
        // Methods: (class_idx, proto_idx, name_idx).
        let for_name = 0u32;
        let probe_m = 1u32;
        let run_m = 2u32;
        let methods = [
            (
                u16::try_from(ty(class)).expect("type"),
                u16::try_from(for_name_proto).expect("proto"),
                for_name_name,
            ),
            (
                u16::try_from(ty(probe)).expect("type"),
                u16::try_from(void_proto).expect("proto"),
                probe_name,
            ),
            (
                u16::try_from(ty(foo)).expect("type"),
                u16::try_from(void_proto).expect("proto"),
                run_name,
            ),
        ];
        // Code for Probe.probe: invoke-static forName {v0}; return-void.
        let insns: Vec<u16> = vec![
            0x71 | (1 << 12),
            u16::try_from(for_name).expect("method index"),
            0,
            0x0e,
        ];
        // Data section: string data, type list, code item, class data.
        let data_off = 112
            + 4 * strings.len()
            + 4 * types.len()
            + 12 * protos.len()
            + 8 * methods.len()
            + 32 * 2;
        let mut data = Vec::new();
        let mut string_data_off = Vec::with_capacity(strings.len());
        for value in &strings {
            string_data_off.push(u32::try_from(data.len()).expect("data offset"));
            write_uleb(
                &mut data,
                u32::try_from(value.encode_utf16().count()).expect("len"),
            );
            data.extend_from_slice(value.as_bytes());
            data.push(0);
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
        let params_off = u32::try_from(data.len()).expect("data offset");
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&u16::try_from(ty(string)).expect("type").to_le_bytes());
        while data.len() % 4 != 0 {
            data.push(0);
        }
        let code_off =
            u32::try_from(data_off).expect("off") + u32::try_from(data.len()).expect("off");
        data.extend_from_slice(&5u16.to_le_bytes()); // registers
        data.extend_from_slice(&0u16.to_le_bytes()); // ins
        data.extend_from_slice(&1u16.to_le_bytes()); // outs
        data.extend_from_slice(&0u16.to_le_bytes()); // tries
        data.extend_from_slice(&0u32.to_le_bytes()); // debug
        data.extend_from_slice(&u32::try_from(insns.len()).expect("insns").to_le_bytes());
        for word in &insns {
            data.extend_from_slice(&word.to_le_bytes());
        }
        // Class data items (Foo: run; Probe: probe with code).
        let foo_data_off = u32::try_from(data.len()).expect("data offset");
        write_uleb(&mut data, 0); // static fields
        write_uleb(&mut data, 0); // instance fields
        write_uleb(&mut data, 1); // direct methods
        write_uleb(&mut data, 0); // virtual methods
        write_uleb(&mut data, run_m);
        write_uleb(&mut data, 0x0009);
        write_uleb(&mut data, 0);
        let probe_data_off = u32::try_from(data.len()).expect("data offset");
        write_uleb(&mut data, 0);
        write_uleb(&mut data, 0);
        write_uleb(&mut data, 1);
        write_uleb(&mut data, 0);
        write_uleb(&mut data, probe_m);
        write_uleb(&mut data, 0x0009);
        write_uleb(&mut data, code_off);
        // Fixed tables.
        let string_ids_off = 112usize;
        let type_ids_off = string_ids_off + 4 * strings.len();
        let proto_ids_off = type_ids_off + 4 * types.len();
        let field_ids_off = proto_ids_off + 12 * protos.len();
        let method_ids_off = field_ids_off;
        let class_defs_off = method_ids_off + 8 * methods.len();
        let mut bytes = vec![0u8; data_off];
        bytes.extend_from_slice(&data);
        bytes[0..8].copy_from_slice(b"dex\n035\0");
        let file_size = u32::try_from(bytes.len()).expect("file size");
        put_u32(&mut bytes, 32, file_size);
        put_u32(&mut bytes, 36, 112);
        put_u32(&mut bytes, 40, 0x1234_5678);
        put_u32(&mut bytes, 56, u32::try_from(strings.len()).expect("count"));
        put_u32(&mut bytes, 60, u32::try_from(string_ids_off).expect("off"));
        put_u32(&mut bytes, 64, u32::try_from(types.len()).expect("count"));
        put_u32(&mut bytes, 68, u32::try_from(type_ids_off).expect("off"));
        put_u32(&mut bytes, 72, u32::try_from(protos.len()).expect("count"));
        put_u32(&mut bytes, 76, u32::try_from(proto_ids_off).expect("off"));
        put_u32(&mut bytes, 80, 0);
        put_u32(&mut bytes, 84, 0);
        put_u32(&mut bytes, 88, u32::try_from(methods.len()).expect("count"));
        put_u32(&mut bytes, 92, u32::try_from(method_ids_off).expect("off"));
        put_u32(&mut bytes, 96, 2);
        put_u32(&mut bytes, 100, u32::try_from(class_defs_off).expect("off"));
        put_u32(
            &mut bytes,
            104,
            u32::try_from(data.len()).expect("data size"),
        );
        put_u32(&mut bytes, 108, u32::try_from(data_off).expect("off"));
        for (i, off) in string_data_off.iter().enumerate() {
            put_u32(
                &mut bytes,
                string_ids_off + 4 * i,
                u32::try_from(data_off).expect("off") + *off,
            );
        }
        for (i, descriptor_idx) in types.iter().enumerate() {
            put_u32(&mut bytes, type_ids_off + 4 * i, *descriptor_idx);
        }
        for (i, (shorty_idx, ret, _)) in protos.iter().enumerate() {
            let base = proto_ids_off + 12 * i;
            put_u32(&mut bytes, base, *shorty_idx);
            put_u32(&mut bytes, base + 4, *ret);
            put_u32(
                &mut bytes,
                base + 8,
                if i == 1 {
                    u32::try_from(data_off).expect("off") + params_off
                } else {
                    0
                },
            );
        }
        for (i, (class_idx, proto_idx, name_idx)) in methods.iter().enumerate() {
            let base = method_ids_off + 8 * i;
            bytes[base..base + 2].copy_from_slice(&class_idx.to_le_bytes());
            bytes[base + 2..base + 4].copy_from_slice(&proto_idx.to_le_bytes());
            put_u32(&mut bytes, base + 4, *name_idx);
        }
        for (i, (class_idx, data_rel)) in [(ty(foo), foo_data_off), (ty(probe), probe_data_off)]
            .iter()
            .enumerate()
        {
            let base = class_defs_off + 32 * i;
            put_u32(&mut bytes, base, *class_idx);
            put_u32(&mut bytes, base + 4, 0x0001);
            put_u32(&mut bytes, base + 8, ty(object));
            put_u32(&mut bytes, base + 12, 0);
            put_u32(&mut bytes, base + 16, 0xffff_ffff);
            put_u32(&mut bytes, base + 20, 0);
            put_u32(
                &mut bytes,
                base + 24,
                u32::try_from(data_off).expect("off") + *data_rel,
            );
            put_u32(&mut bytes, base + 28, 0);
        }
        refresh_integrity(&mut bytes).expect("refresh integrity");
        bytes
    }

    /// Phase F task 3 oracle: no literal in any exclusion category
    /// (reflection naming, `getIdentifier` resource name, manifest
    /// intent action, manifest authority, type descriptor) is ever
    /// encoded, while plain, long (>32) and non-ASCII literals in
    /// the same method DO encode. The exclusion union is built
    /// with the exact helpers `apply_flow_and_string_layers` uses.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn string_plan_never_encodes_exclusion_categories() {
        let long_literal = "x".repeat(100);
        let literals: Vec<&str> = vec![
            "com.example.ReflectedTarget",
            "probe_resource_name",
            "android.intent.action.VIEW",
            "com.example.provider",
            "Ltest/Probe;",
            "plainsecretvalue",
            long_literal.as_str(),
            "café-secret-€",
        ];
        let mut string_values: Vec<&str> = vec![
            "[C",
            "Ljava/lang/String;",
            "<init>",
            "V",
            "Ltest/Probe;",
            "Ljava/lang/Object;",
            "probe",
        ];
        for literal in &literals {
            if !string_values.contains(literal) {
                string_values.push(literal);
            }
        }
        let string_idx = |value: &str| -> u32 {
            string_values
                .iter()
                .position(|entry| *entry == value)
                .map_or_else(
                    || panic!("fixture string present"),
                    |i| u32::try_from(i).expect("fixture string index"),
                )
        };
        let strings: Vec<DexString> = string_values
            .iter()
            .map(|value| DexString {
                value: (*value).to_owned(),
                data_offset: 0,
                data_start: 0,
                byte_len: u32::try_from(value.len()).expect("fixture byte len"),
                utf16_len: u32::try_from(value.encode_utf16().count()).expect("fixture utf16 len"),
            })
            .collect();
        let type_descriptors = [
            "[C",
            "Ljava/lang/String;",
            "Ltest/Probe;",
            "V",
            "Ljava/lang/Object;",
        ];
        let types: Vec<TypeId> = type_descriptors
            .iter()
            .map(|descriptor| TypeId {
                descriptor_idx: string_idx(descriptor),
            })
            .collect();
        let type_idx = |descriptor: &str| -> u16 {
            type_descriptors
                .iter()
                .position(|entry| *entry == descriptor)
                .map_or_else(
                    || panic!("fixture type present"),
                    |i| u16::try_from(i).expect("fixture type index"),
                )
        };
        let char_array = u32::from(type_idx("[C"));
        let string_type = type_idx("Ljava/lang/String;");
        let probe_type = type_idx("Ltest/Probe;");
        let void_type = type_idx("V");
        let protos = vec![
            ProtoId {
                shorty_idx: string_idx("V"),
                return_type_idx: u32::from(void_type),
                parameters_off: 0,
                parameters: vec![type_idx("[C")],
            },
            ProtoId {
                shorty_idx: string_idx("V"),
                return_type_idx: u32::from(void_type),
                parameters_off: 0,
                parameters: vec![],
            },
        ];
        let methods = vec![
            MethodId {
                class_idx: string_type,
                proto_idx: 0,
                name_idx: string_idx("<init>"),
            },
            MethodId {
                class_idx: probe_type,
                proto_idx: 1,
                name_idx: string_idx("probe"),
            },
        ];
        // One static method: const-string for every literal, then return.
        let mut insns: Vec<u16> = Vec::new();
        let mut instructions: Vec<Instruction> = Vec::new();
        for literal in &literals {
            let offset = u32::try_from(insns.len()).expect("fixture offset");
            insns.push(0x001a);
            insns.push(u16::try_from(string_idx(literal)).expect("string idx fits"));
            instructions.push(Instruction {
                offset,
                opcode: 0x1a,
                width: 2,
                pseudo: None,
                branch_targets: vec![],
                reference: Some((ReferenceKind::String, string_idx(literal))),
                secondary_reference: None,
            });
        }
        let return_offset = u32::try_from(insns.len()).expect("fixture return offset");
        insns.push(0x000e);
        instructions.push(Instruction {
            offset: return_offset,
            opcode: 0x0e,
            width: 1,
            pseudo: None,
            branch_targets: vec![],
            reference: None,
            secondary_reference: None,
        });
        let code = CodeItem {
            offset: 0,
            registers_size: 2,
            ins_size: 0,
            outs_size: 1,
            tries_size: 0,
            debug_info_off: 0,
            insns_size: u32::try_from(insns.len()).expect("fixture insns size"),
            insns,
            instructions,
            tries: vec![],
            handlers: vec![],
        };
        let _ = char_array;
        let dex = nexora_shield_dex::DexFile {
            bytes: vec![],
            header: DexHeader {
                version: "035".to_owned(),
                checksum: 0,
                signature: [0; 20],
                file_size: 0,
                header_size: 0x70,
                endian_tag: DEX_ENDIAN_CONSTANT,
                link_size: 0,
                link_off: 0,
                map_off: 0,
                string_ids_size: u32::try_from(strings.len()).expect("fixture strings size"),
                string_ids_off: 0,
                type_ids_size: u32::try_from(types.len()).expect("fixture types size"),
                type_ids_off: 0,
                proto_ids_size: u32::try_from(protos.len()).expect("fixture protos size"),
                proto_ids_off: 0,
                field_ids_size: 0,
                field_ids_off: 0,
                method_ids_size: u32::try_from(methods.len()).expect("fixture methods size"),
                method_ids_off: 0,
                class_defs_size: 1,
                class_defs_off: 0,
                data_size: 0,
                data_off: 0,
            },
            strings,
            types,
            protos,
            fields: vec![],
            methods,
            classes: vec![ClassDef {
                class_idx: u32::from(probe_type),
                access_flags: ACC_STATIC,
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
                        method_idx: 1,
                        access_flags: ACC_STATIC,
                        code_off: 0,
                    }],
                    virtual_methods: vec![],
                },
            )]
            .into_iter()
            .collect(),
            code_items: [(0, code)].into_iter().collect(),
        };

        let site = |kind: SiteKind, literal: &str| ReflectionSite {
            dex_name: "classes.dex".to_owned(),
            method_idx: 1,
            offset: 0,
            api: "test".to_owned(),
            kind,
            name: Some(literal.to_owned()),
            via: NameSource::Literal,
            prefix: None,
            owner: None,
            literal_parts: vec![literal.to_owned()],
            symbols: vec![],
            unresolved_reason: None,
        };
        let allowlist = ReflectionAllowlist {
            symbols: BTreeSet::new(),
            sites: vec![
                site(SiteKind::Class, "com.example.ReflectedTarget"),
                site(SiteKind::Resource, "probe_resource_name"),
            ],
            rename_disabled: false,
            rename_disabled_reason: None,
        };
        let manifest_values: BTreeSet<String> =
            ["android.intent.action.VIEW", "com.example.provider"]
                .iter()
                .map(|value| (*value).to_owned())
                .collect();
        // The exact exclusion union `apply_flow_and_string_layers`
        // builds (asset exclusions are empty in this fixture).
        let mut excluded = reflection_naming_string_indices(&dex, &allowlist);
        excluded.extend(resource_name_string_indices(&dex, &allowlist));
        excluded.extend(
            dex.strings
                .iter()
                .enumerate()
                .filter(|(_, string)| manifest_values.contains(&string.value))
                .map(|(index, _)| u32::try_from(index).expect("index fits")),
        );
        let rewritable: BTreeSet<u32> = [1].into_iter().collect();
        let plan = StringObfuscationPlan::build(&dex, &rewritable, &excluded, 0x5eed);

        for forbidden in [
            "com.example.ReflectedTarget",
            "probe_resource_name",
            "android.intent.action.VIEW",
            "com.example.provider",
            "Ltest/Probe;",
        ] {
            assert!(
                !plan.encodings.contains_key(&string_idx(forbidden)),
                "exclusion-category literal {forbidden:?} must never encode"
            );
            assert!(
                plan.skipped.contains_key(&string_idx(forbidden)),
                "exclusion-category literal {forbidden:?} must be recorded skipped"
            );
        }
        for allowed in ["plainsecretvalue", long_literal.as_str(), "café-secret-€"] {
            assert!(
                plan.encodings.contains_key(&string_idx(allowed)),
                "eligible literal {allowed:?} must encode"
            );
        }
        assert!(
            plan.available,
            "plan must be available: {:?}",
            plan.disabled_reason
        );
    }

    #[test]
    fn manifest_exclusion_value_filter_covers_action_and_authority_shapes() {
        assert!(is_authority_shaped("com.example.provider"));
        assert!(is_authority_shaped("android.permission.INTERNET"));
        assert!(!is_authority_shaped("Lcom/example/Provider;"));
        assert!(!is_authority_shaped("no dots here"));
        assert!(!is_authority_shaped("two words.com"));
    }
}
