//! Phase O.1 diagnostic DEX transformation and verified ZIP32 reconstruction.
//! This unsigned staging artifact is never a production protection result.

use crate::dex_selection::DexTransformOptions;
use crate::{CoreError, ProductionBuildContext, Result, MAX_DEX_BYTES, MAX_TOTAL_DEX_BYTES};
use nexora_shield_crypto::{seal_retrace_map, KeySchedule, RetraceMap, RetraceRecord};
use nexora_shield_dex::{
    assess_method, canonical_dex_index, const_string_sites, is_literal_only_string,
    non_code_string_refs, rebuild_with_code, rewrite_method, structurally_rewritable,
    verify_flow_rewrite, CompatibilityAnalyzer, DexInput, DexParser, DexRewriteOutput,
    DexValidator, DexWriter, FlowConfig, MethodFlowReport, MultiDexRewriteConfig, MultiDexSet,
    NewCode, RenameConfig, StringObfuscationPlan,
};
use nexora_shield_package::{
    crc32_ieee, is_legacy_signature_entry, read_decoded_entry, read_stored_entry,
    read_zip_directory, rewrite_stored_entries, sha256_file, verify_apk_structure,
    verify_preserved_entry_payload, ZipDirectory,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, Write};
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
    /// Opaque blobs the emitter copied into the staged DEX units, per
    /// map-list type. Zero when a unit was produced without an emitter
    /// pass (byte-identical round-trip).
    pub opaque_blobs_copied: OpaqueBlobCounts,
    /// Verification checks the per-unit audits actually passed, in
    /// first-seen order, deduplicated.
    pub verifications_passed: Vec<String>,
    pub output_sha256: String,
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
    pub strings_disabled_reason: Option<String>,
    pub string_protection: String,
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
        self.stage_dex_rewrite_internal(destination, config, None)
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
    /// contains any native `.so` (the Nexora Player case), reflection, or
    /// native methods, because dynamic JNI contracts cannot be relinked by
    /// a DEX-only writer. Every other layer still runs; the stage only fails
    /// closed when a transform is refused, verification fails, or nothing
    /// changed at all.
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
        let rename = decide_rename(&set, &directory, options.rename);
        let rewrite_config = MultiDexRewriteConfig {
            rename: rename.enabled.then(|| RenameConfig {
                selectors: Vec::new(),
                seed: options.seed,
                ..RenameConfig::default()
            }),
            strip_metadata: true,
            conservative_cross_dex_reflection: true,
        };
        let outputs = set
            .rewrite_selected(&rewrite_config, &selected)
            .map_err(|error| {
                CoreError::InvalidRequest(format!("DEX transform refused: {error}"))
            })?;
        let linked_xml = if rename.enabled {
            crate::apk_compat::verify_apk_compatibility(&source, &directory, &set, &outputs)?
        } else {
            BTreeMap::new()
        };
        let (staged, mut replacements, _) = collect_staged_outputs(outputs, &originals, false);
        let renamed_symbols = staged.name_records;
        let metadata_removed = staged.source_files_removed + staged.debug_info_detached;
        let mut opaque_blobs_copied = staged.opaque_blobs_copied;
        let mut verifications_passed = staged.verifications_passed.clone();
        replacements.extend(linked_xml);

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
        let (asset_renames, asset_excluded) = if options.obfuscate_assets {
            plan_asset_renames(&source, &directory, &units, options.seed)?
        } else {
            (Vec::new(), BTreeMap::new())
        };

        // Layers 1b + 2 per unit: string plan, fixed-width table patches,
        // flow rewrite, emitter rebuild, verification. The table patches
        // below stay on `DexWriter::patch_strings` deliberately: both
        // producers guarantee same-length replacements (encoded literals
        // keep their character count by construction, asset renames keep
        // the entry-name length by construction), so the fixed-width
        // writer still applies. Variable-length work — renames and code
        // rewrites — goes through the emitter (`rebuild_with_code`).
        let flow_config = FlowConfig {
            flatten: options.flatten_control_flow,
            decode_strings: options.obfuscate_strings,
            seed: options.seed,
        };
        let mut flattened_methods = 0_usize;
        let mut methods_skipped = 0_usize;
        let mut strings_obfuscated = 0_usize;
        let mut strings_skipped = 0_usize;
        let mut strings_disabled_reason: Option<String> = None;
        for (index, (name, dex)) in units.iter().enumerate() {
            let selection = &selected[index];
            let structurally: BTreeSet<u32> = selection
                .methods
                .iter()
                .copied()
                .filter(|method| structurally_rewritable(dex, *method, &flow_config))
                .collect();
            let excluded = asset_excluded.get(name).cloned().unwrap_or_default();
            let plan = if options.obfuscate_strings {
                StringObfuscationPlan::build(dex, &structurally, &excluded, options.seed)
            } else {
                StringObfuscationPlan::default()
            };
            let rewrite_set: BTreeSet<u32> = structurally
                .iter()
                .copied()
                .filter(|method| assess_method(dex, *method, &flow_config, &plan).rewritable)
                .collect();
            // Rebuild the plan against the final rewrite set, so every
            // encoded literal is loaded only by methods that will actually
            // be rewritten.
            let plan = if options.obfuscate_strings {
                StringObfuscationPlan::build(dex, &rewrite_set, &excluded, options.seed)
            } else {
                plan
            };
            strings_obfuscated += plan.encodings.len();
            strings_skipped += plan.skipped.len();
            if strings_disabled_reason.is_none() {
                strings_disabled_reason.clone_from(&plan.disabled_reason);
            }
            // Fixed-width string table patches: encoded literals plus asset
            // filenames (disjoint indices by construction).
            let mut patches: BTreeMap<u32, String> = BTreeMap::new();
            for (string_idx, encoded) in &plan.encodings {
                patches.insert(*string_idx, encoded.encoded.clone());
            }
            for rename in asset_renames
                .iter()
                .filter(|rename| rename.unit_name == *name)
            {
                patches.insert(rename.string_idx, rename.new_value.clone());
            }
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
                let (code, report) = rewrite_method(&reparsed, *method_idx, &flow_config, &plan)
                    .map_err(|error| {
                        CoreError::InvalidRequest(format!("DEX flow rewrite refused: {error}"))
                    })?;
                if let Some(code) = code {
                    flattened_methods += usize::from(report.flattened);
                    new_code.insert(*method_idx, code);
                } else {
                    methods_skipped += 1;
                }
                reports.push(report);
            }
            for method_idx in selection.methods.difference(&rewrite_set) {
                // Every selected method that was not rewritten counts as
                // skipped, including structural refusals (tries, payloads,
                // register budget) that never entered the rewrite set.
                let assessment = assess_method(dex, *method_idx, &flow_config, &plan);
                methods_skipped += 1;
                reports.push(MethodFlowReport {
                    method_idx: *method_idx,
                    flattened: false,
                    strings_decoded: 0,
                    blocks_before: assessment.blocks,
                    skipped_reason: assessment.reason,
                });
            }
            let (final_bytes, rebuild_report) =
                rebuild_with_code(&reparsed, &new_code).map_err(|error| {
                    CoreError::InvalidRequest(format!("DEX rebuild refused: {error}"))
                })?;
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
        }
        // Every unit's flow verification passed (the loop above returns
        // on the first failure), so the check is recorded once.
        verifications_passed.push("flow-rewrite".to_owned());

        if renamed_symbols == 0
            && flattened_methods == 0
            && strings_obfuscated == 0
            && asset_renames.is_empty()
            && metadata_removed == 0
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
        if !asset_renames.is_empty() {
            let rename_map: BTreeMap<String, String> = asset_renames
                .iter()
                .map(|rename| (rename.old_entry.clone(), rename.new_entry.clone()))
                .collect();
            let temp = temp_sibling(destination)?;
            if fs::symlink_metadata(&temp).is_ok() {
                let _ = fs::remove_file(destination);
                return Err(CoreError::InvalidRequest(
                    "DEX transform staging path already exists".into(),
                ));
            }
            match rebuild_zip_with_asset_renames(destination, &temp, &rename_map)
                .and_then(|()| verify_asset_renamed_apk(destination, &temp, &rename_map))
            {
                Ok(hash) => {
                    verifications_passed.push("asset-rename".to_owned());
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
            strings_disabled_reason,
            string_protection: "encoding-only".to_owned(),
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
        self.stage_dex_rewrite_internal(destination, config, None)
    }

    pub(crate) fn stage_dex_for_engine(
        &self,
        destination: &Path,
        config: &MultiDexRewriteConfig,
    ) -> Result<(StagedDexResult, Vec<RetraceRecord>)> {
        self.stage_dex_for_executor(destination, config)
    }

    fn stage_dex_rewrite_internal(
        &self,
        destination: &Path,
        config: &MultiDexRewriteConfig,
        retrace: Option<(&Path, &KeySchedule)>,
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
        let outputs = set.rewrite_selected(config, &selected).map_err(|error| {
            CoreError::InvalidRequest(format!("DEX transform refused: {error}"))
        })?;
        let linked_xml =
            crate::apk_compat::verify_apk_compatibility(&source, &directory, &set, &outputs)?;
        let (mut result, mut replacements, retrace_records) =
            collect_staged_outputs(outputs, &originals, true);
        // Commit verified DEX and compiled Manifest XML changes through one
        // exclusive staging ZIP transaction, not multiple APK writes.
        replacements.extend(linked_xml);
        if result.changed_dex_units == 0 {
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
            Ok(output_hash) => {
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
        opaque_blobs_copied: OpaqueBlobCounts::default(),
        verifications_passed: Vec::new(),
        output_sha256: String::new(),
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
        if originals.get(&unit.name) != Some(&unit.bytes) {
            result.changed_dex_units += 1;
        }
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

struct RenameDecision {
    enabled: bool,
    reason: Option<String>,
}

/// Decide whether DEX renaming may run. Any native `.so` in the APK, any
/// reflection indicator, or any native method disables renaming: a DEX-only
/// writer cannot relink the dynamic JNI contracts (`RegisterNatives`,
/// `FindClass` strings, `dlsym`) that native code may use, so renaming a
/// real app such as Nexora Player would risk breaking it at runtime. The
/// decision is recorded in the report instead of failing the stage, so the
/// other layers still run.
fn decide_rename(set: &MultiDexSet, directory: &ZipDirectory, requested: bool) -> RenameDecision {
    if !requested {
        return RenameDecision {
            enabled: false,
            reason: Some("renaming not requested in DexTransformOptions".into()),
        };
    }
    let native_libs: Vec<&str> = directory
        .entries
        .iter()
        .filter(|entry| {
            entry.name.starts_with("lib/")
                && Path::new(&entry.name)
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("so"))
        })
        .map(|entry| entry.name.as_str())
        .collect();
    if !native_libs.is_empty() {
        return RenameDecision {
            enabled: false,
            reason: Some(format!(
                "DEX renaming disabled: APK contains native libraries ({}) whose dynamic JNI contracts (RegisterNatives, FindClass strings, dlsym) cannot be relinked by a DEX-only writer",
                native_libs.join(", ")
            )),
        };
    }
    for unit in &set.units {
        match CompatibilityAnalyzer::analyze(&unit.dex) {
            Ok(report) => {
                if report.reflection_detected {
                    return RenameDecision {
                        enabled: false,
                        reason: Some(format!(
                            "DEX renaming disabled: reflection detected in {}",
                            unit.name
                        )),
                    };
                }
                if !report.native_methods.is_empty() {
                    return RenameDecision {
                        enabled: false,
                        reason: Some(format!(
                            "DEX renaming disabled: native methods in {}",
                            unit.name
                        )),
                    };
                }
            }
            Err(_) => {
                return RenameDecision {
                    enabled: false,
                    reason: Some(format!(
                        "DEX renaming disabled: compatibility analysis failed for {}",
                        unit.name
                    )),
                };
            }
        }
    }
    RenameDecision {
        enabled: true,
        reason: None,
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
/// string-encoding plan must leave alone.
type PlannedAssetRenames = (Vec<PlannedAssetRename>, BTreeMap<String, BTreeSet<u32>>);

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
) -> Result<PlannedAssetRenames> {
    let mut renames = Vec::new();
    let mut excluded: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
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
    Ok((renames, excluded))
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

/// Rebuild a ZIP with asset entries renamed. shield-package exposes no
/// entry-removal API, so this stage writes the renamed archive itself with
/// stored entries; `verify_asset_renamed_apk` proves every entry's decoded
/// bytes are unchanged.
fn rebuild_zip_with_asset_renames(
    source: &Path,
    destination: &Path,
    renames: &BTreeMap<String, String>,
) -> Result<()> {
    let directory = read_zip_directory(source)?;
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .open(destination)?;
    let mut central: Vec<(String, u32, u32, u32)> = Vec::new();
    let mut total: u64 = 0;
    for entry in &directory.entries {
        if is_legacy_signature_entry(&entry.name) {
            continue;
        }
        let bytes = read_decoded_entry(source, entry, MAX_ASSET_ENTRY_BYTES)?;
        total = total
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| CoreError::InvalidRequest("asset rebuild size overflow".into()))?;
        if total > MAX_ASSET_TOTAL_BYTES {
            return Err(CoreError::InvalidRequest(
                "asset rebuild exceeds the bounded size budget".into(),
            ));
        }
        let name = renames
            .get(&entry.name)
            .cloned()
            .unwrap_or_else(|| entry.name.clone());
        write_zip_stored_entry(&mut file, &name, &bytes, &mut central)?;
    }
    let central_offset = u32::try_from(file.stream_position().map_err(CoreError::Io)?)
        .map_err(|_| CoreError::InvalidRequest("renamed APK exceeds ZIP32 offsets".into()))?;
    for (name, crc, size, offset) in &central {
        write_u32(&mut file, 0x0201_4b50)?;
        write_u16(&mut file, 20)?;
        write_u16(&mut file, 20)?;
        write_u16(&mut file, 0x0800)?;
        write_u16(&mut file, 0)?;
        write_u16(&mut file, 0)?;
        write_u16(&mut file, 0)?;
        write_u32(&mut file, *crc)?;
        write_u32(&mut file, *size)?;
        write_u32(&mut file, *size)?;
        write_u16(
            &mut file,
            u16::try_from(name.len())
                .map_err(|_| CoreError::InvalidRequest("renamed APK entry name too long".into()))?,
        )?;
        write_u16(&mut file, 0)?;
        write_u16(&mut file, 0)?;
        write_u16(&mut file, 0)?;
        write_u16(&mut file, 0)?;
        write_u32(&mut file, 0)?;
        write_u32(&mut file, *offset)?;
        file.write_all(name.as_bytes())?;
    }
    let central_end = u32::try_from(file.stream_position().map_err(CoreError::Io)?)
        .map_err(|_| CoreError::InvalidRequest("renamed APK exceeds ZIP32 offsets".into()))?;
    let central_size = central_end.checked_sub(central_offset).ok_or_else(|| {
        CoreError::InvalidRequest("renamed APK central directory underflow".into())
    })?;
    let count = u16::try_from(central.len())
        .map_err(|_| CoreError::InvalidRequest("renamed APK has too many entries".into()))?;
    write_u32(&mut file, 0x0605_4b50)?;
    write_u16(&mut file, 0)?;
    write_u16(&mut file, 0)?;
    write_u16(&mut file, count)?;
    write_u16(&mut file, count)?;
    write_u32(&mut file, central_size)?;
    write_u32(&mut file, central_offset)?;
    write_u16(&mut file, 0)?;
    file.sync_all()?;
    Ok(())
}

fn write_zip_stored_entry(
    file: &mut File,
    name: &str,
    bytes: &[u8],
    central: &mut Vec<(String, u32, u32, u32)>,
) -> Result<()> {
    use std::io::Seek;
    let offset = u32::try_from(file.stream_position().map_err(CoreError::Io)?)
        .map_err(|_| CoreError::InvalidRequest("renamed APK exceeds ZIP32 offsets".into()))?;
    let crc = crc32_ieee(bytes);
    let size = u32::try_from(bytes.len())
        .map_err(|_| CoreError::InvalidRequest("renamed APK entry exceeds ZIP32 size".into()))?;
    let name_len = u16::try_from(name.len())
        .map_err(|_| CoreError::InvalidRequest("renamed APK entry name too long".into()))?;
    write_u32(file, 0x0403_4b50)?;
    write_u16(file, 20)?;
    write_u16(file, 0x0800)?;
    write_u16(file, 0)?;
    write_u16(file, 0)?;
    write_u16(file, 0)?;
    write_u32(file, crc)?;
    write_u32(file, size)?;
    write_u32(file, size)?;
    write_u16(file, name_len)?;
    write_u16(file, 0)?;
    file.write_all(name.as_bytes())?;
    file.write_all(bytes)?;
    central.push((name.to_owned(), crc, size, offset));
    Ok(())
}

/// Verify a ZIP rebuilt with renamed asset entries: inventory matches the
/// staged APK with renames applied, every entry's decoded bytes are equal,
/// DEX units still parse and validate, no stale signatures remain.
fn verify_asset_renamed_apk(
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
            "asset-renamed APK entry inventory mismatch".into(),
        ));
    }
    for entry in &final_dir.entries {
        if is_legacy_signature_entry(&entry.name) {
            return Err(CoreError::InvalidRequest(
                "asset-renamed APK contains stale signature data".into(),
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
        let before = read_decoded_entry(source, source_entry, MAX_ASSET_ENTRY_BYTES)?;
        let after = read_decoded_entry(renamed, entry, MAX_ASSET_ENTRY_BYTES)?;
        if before != after {
            return Err(CoreError::InvalidRequest(format!(
                "asset-renamed APK entry '{}' content differs",
                entry.name
            )));
        }
        if canonical_dex_index(&entry.name).is_some() {
            let dex = DexParser::parse(&after).map_err(|error| {
                CoreError::InvalidRequest(format!("asset-renamed DEX unparsable: {error}"))
            })?;
            let _ = DexValidator::validate(&dex).map_err(|error| {
                CoreError::InvalidRequest(format!("asset-renamed DEX invalid: {error}"))
            })?;
        }
    }
    Ok(sha256_file(renamed)?)
}

fn write_u16(file: &mut File, value: u16) -> Result<()> {
    file.write_all(&value.to_le_bytes()).map_err(CoreError::Io)
}

fn write_u32(file: &mut File, value: u32) -> Result<()> {
    file.write_all(&value.to_le_bytes()).map_err(CoreError::Io)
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
