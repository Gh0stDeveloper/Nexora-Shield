use crate::compatibility::CompatibilityAnalyzer;
use crate::emit::OpaqueBlobCounts;
use crate::error::{DexError, Result};
use crate::model::{DexFile, ReferenceKind};
use crate::parser::DexParser;
use crate::reflection::ReflectionAllowlist;
use crate::selector::{Selection, SelectorResolver};
use crate::transform::{
    DexRewriteAudit, DexRewriteVerifier, DexWriter, MetadataReducer, MetadataReductionReport,
    RenameConfig, RenamePass, RenameReport,
};
use crate::validator::DexValidator;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexInput {
    pub name: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexUnit {
    pub name: String,
    pub index: u32,
    pub dex: DexFile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiDexSet {
    pub units: Vec<DexUnit>,
}

/// Control-flow flattening + string-encoding layer configuration
/// (round 6). `None` on `MultiDexRewriteConfig::flow` keeps the
/// staging path at rename + metadata strip only (the round 4–5
/// behaviour); `Some` runs layers 1b + 2 on the staged units, after
/// renaming and metadata stripping, inside the same verified staging
/// transaction.
/// Grupo 4 (O3): how the flow layer selects methods for
/// control-flow obfuscation.
///
/// * `AllEligible` — the Maximum preset with no marked
///   functions: flatten every eligible method (the behaviour
///   verified on Pedro's phone), except V1-marked functions,
///   which are excluded and recorded. No opaque predicates:
///   the verified behaviour is unchanged.
/// * `MarkedOnly` — an explicit `o3-functions` list restricts
///   O3 to exactly those functions, flattened plus one opaque
///   predicate + false branch each. A marked function that
///   fails the structural/register-type guards is refused
///   whole and recorded with the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum O3Mode {
    AllEligible,
    MarkedOnly,
}

/// Grupo 4 (O3) selection carried on the flow layer: mode
/// plus the marked function names (`a.b.C.m`, all overloads
/// of a marked name) and the V1-marked names O3 must never
/// touch (plan §2.3, enforced at transform time).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct O3FlowSelection {
    pub mode: O3Mode,
    pub functions: BTreeSet<String>,
    pub v1_functions: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowLayerConfig {
    /// Deterministic seed for block order and string keys.
    pub seed: u64,
    /// Flatten control flow of selected methods.
    pub flatten_control_flow: bool,
    /// Encode `const-string` literals (honest obfuscation, not encryption).
    pub obfuscate_strings: bool,
    /// Per-DEX method indices the flow/string layers must leave
    /// untouched, in canonical DEX order (parallel to the set's
    /// units; a missing or short entry means no exclusions for that
    /// unit). The executor reserves the runtime-eligible methods
    /// here: the runtime claims them later by body shape, and
    /// rewriting their bodies would make them unclaimable — an
    /// excluded method keeps its literal, so the string plan (which
    /// only encodes literals loaded solely by rewritten methods)
    /// never touches it either.
    pub excluded_methods: Vec<BTreeSet<u32>>,
    /// Grupo 4 (O3): per-function control-flow selection.
    /// `None` is the legacy/diagnostic lane (flatten follows
    /// `flatten_control_flow` for every selected method, no
    /// opaque predicates, no per-method record).
    pub o3: Option<O3FlowSelection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiDexRewriteConfig {
    pub rename: Option<RenameConfig>,
    pub strip_metadata: bool,
    pub conservative_cross_dex_reflection: bool,
    /// Flow-flattening + string-encoding layers (`None` = off).
    pub flow: Option<FlowLayerConfig>,
    /// Reflection allowlist for the set (round 7, R3). When present,
    /// multi-DEX reflection no longer disables renaming wholesale:
    /// only the allowlisted symbols are protected, and renaming runs
    /// for the rest — unless the allowlist reports `rename_disabled`
    /// (a name no static analysis can resolve), in which case the
    /// rename is skipped exactly as before. `None` keeps the
    /// pre-round-7 behaviour (any reflection skips the rename).
    pub reflection_allowlist: Option<ReflectionAllowlist>,
    /// Inventory-derived rename selection (Phase F, task 2), parallel
    /// to the set's units. The rename pass runs against the
    /// per-unit INTERSECTION of this selection with the shared
    /// `selected` one (fix for Phase O run 47978207033): an explicit
    /// configured selector must restrict renaming even when the
    /// inventory would rename more, and the inventory exclusions
    /// still apply on top of the configured selection. A default-all
    /// shared selection makes the intersection a no-op. The shared
    /// selection still governs metadata stripping and the flow
    /// layers; the rename selection is the obfuscation inventory's
    /// renamable set (own-package classes minus every exclusion),
    /// computed by the caller (`decide_rename` in shield-core).
    /// `None` keeps the legacy behaviour: renaming follows the
    /// shared selection. When `Some`, the caller has already made
    /// the rename decision (including the scoped reflection rule),
    /// so the cross-DEX reflection skip below does not re-decide it.
    pub rename_selection: Option<Vec<Selection>>,
    /// Zip-entry paths (`assets/...`) the engine selected for
    /// encryption in this run (Phase F task 4 fix, Phase O run
    /// 47987786468). The production asset renamer must never rename
    /// one of these entries: the encryption stage looks the asset up
    /// by its ORIGINAL path in the post-stage snapshot, so renaming
    /// it first makes the selected asset "missing" and fails the
    /// whole protect. Empty (the default, and every lane that
    /// selects no assets for encryption) keeps the rename planner's
    /// behaviour unchanged. Populated by the integrated lane from
    /// its engine config and propagated by the executor lane from
    /// its base config; the diagnostic lane leaves it empty
    /// (staging only, no encryption follows).
    pub protected_asset_paths: BTreeSet<String>,
}

impl Default for MultiDexRewriteConfig {
    fn default() -> Self {
        Self {
            rename: None,
            strip_metadata: false,
            conservative_cross_dex_reflection: true,
            flow: None,
            reflection_allowlist: None,
            rename_selection: None,
            protected_asset_paths: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexRewriteOutput {
    pub name: String,
    pub bytes: Vec<u8>,
    pub rename_report: Option<RenameReport>,
    pub metadata_report: Option<MetadataReductionReport>,
    pub rename_skipped_for_cross_dex_reflection: bool,
    pub audit: DexRewriteAudit,
}

impl MultiDexSet {
    pub fn parse(inputs: Vec<DexInput>) -> Result<Self> {
        if inputs.is_empty() {
            return Err(DexError::InvalidMultiDex(
                "at least classes.dex is required".into(),
            ));
        }

        let mut units = Vec::with_capacity(inputs.len());
        for input in inputs {
            let index = canonical_dex_index(&input.name).ok_or_else(|| {
                DexError::InvalidMultiDex(format!(
                    "'{}' is not a canonical classes*.dex name",
                    input.name
                ))
            })?;
            let dex = DexParser::parse(&input.bytes)?;
            let _ = DexValidator::validate(&dex)?;
            units.push(DexUnit {
                name: input.name,
                index,
                dex,
            });
        }

        units.sort_by_key(|unit| unit.index);
        for (offset, unit) in units.iter().enumerate() {
            let expected = u32::try_from(offset + 1)
                .map_err(|_| DexError::InvalidMultiDex("DEX count exceeds u32".into()))?;
            if unit.index != expected {
                return Err(DexError::InvalidMultiDex(format!(
                    "expected {}, found {}",
                    canonical_dex_name(expected),
                    unit.name
                )));
            }
        }

        // An APK cannot resolve competing owners of the same class descriptor.
        // Validate across *all* units here, not only in CLI preflight, so every
        // caller (including diagnostic rewrites) receives the same guarantee.
        let mut owners = std::collections::BTreeMap::new();
        for unit in &units {
            for class in &unit.dex.classes {
                let descriptor = unit.dex.type_descriptor(class.class_idx).ok_or_else(|| {
                    DexError::InvalidMultiDex(format!(
                        "{} has a class without a valid descriptor",
                        unit.name
                    ))
                })?;
                if let Some(previous) = owners.insert(descriptor, unit.name.as_str()) {
                    return Err(DexError::InvalidMultiDex(format!(
                        "duplicate class definition {descriptor} in {previous} and {}",
                        unit.name
                    )));
                }
            }
        }

        Ok(Self { units })
    }

    /// Canonical load order for the units in this set: `classes.dex`
    /// first, then `classes2.dex`, `classes3.dex`, ... Units are
    /// sorted by index at parse time, so this order is the order the
    /// packed loader must install them in (round 6). The first unit
    /// becomes the stub DEX on the packed lane; every unit is packed
    /// as a `.dat` asset named after its original DEX.
    #[must_use]
    pub fn load_order(&self) -> Vec<String> {
        self.units.iter().map(|unit| unit.name.clone()).collect()
    }

    pub fn rewrite(&self, config: &MultiDexRewriteConfig) -> Result<Vec<DexRewriteOutput>> {
        let rules = config
            .rename
            .as_ref()
            .map_or(&[][..], |rename| rename.selectors.as_slice());
        let selected = self
            .units
            .iter()
            .map(|unit| SelectorResolver::resolve(&unit.dex, rules))
            .collect::<Result<Vec<_>>>()?;
        let mut effective = config.clone();
        if let Some(rename) = &mut effective.rename {
            rename.selectors.clear();
        }
        self.rewrite_selected(&effective, &selected)
    }

    /// Use exactly one validated definition selection per canonical DEX unit.
    /// Imported references may change only to retain a selected owner's binding.
    pub fn rewrite_selected(
        &self,
        config: &MultiDexRewriteConfig,
        selected: &[Selection],
    ) -> Result<Vec<DexRewriteOutput>> {
        if config
            .rename
            .as_ref()
            .is_some_and(|rename| !rename.selectors.is_empty())
        {
            return Err(DexError::InvalidSelector(
                "cannot combine resolved selection with rename selector rules".into(),
            ));
        }
        if selected.len() != self.units.len() {
            return Err(DexError::InvalidSelector(
                "resolved selection count does not match canonical DEX inventory".into(),
            ));
        }
        for (unit, selection) in self.units.iter().zip(selected) {
            selection.validate(&unit.dex)?;
        }
        // Phase F, task 2: an inventory-derived rename selection must
        // line up with the units exactly like the shared selection.
        if let Some(rename_selection) = &config.rename_selection {
            if rename_selection.len() != self.units.len() {
                return Err(DexError::InvalidSelector(
                    "rename selection count does not match canonical DEX inventory".into(),
                ));
            }
            for (unit, selection) in self.units.iter().zip(rename_selection) {
                selection.validate(&unit.dex)?;
            }
        }
        // Fix (Phase O run 47978207033): the effective rename
        // selection is the per-unit intersection of the inventory
        // selection with the shared configured selection. Replacing
        // the configured selection outright silently ignored explicit
        // selectors (the integrated runtime test configures only
        // `Probe`, yet every renamable own class renamed). With a
        // default-all shared selection the intersection is the
        // inventory selection unchanged; with `rename_selection ==
        // None` there is no intersection and behaviour is identical
        // to the legacy path.
        let effective_rename_selection: Option<Vec<Selection>> =
            config.rename_selection.as_ref().map(|selections| {
                selections
                    .iter()
                    .zip(selected)
                    .map(|(inventory, configured)| intersect_selections(inventory, configured))
                    .collect()
            });
        // Linked descriptors and signature-bound members share the same owner
        // selection across all units; unresolved contracts still fail closed.
        // Since round 4 the linked path below routes its global patches
        // through the full emitter (`linked_classes.rs`), so a
        // variable-length rename works there exactly as in the
        // single-unit path.
        if config.rename.is_some() && self.has_cross_dex_symbol_references()? {
            // Thread the intersected selection through a cloned
            // config so both linked consumption sites (class rename
            // and member planning) see the effective selection. The
            // `is_none()` skip-rule semantics inside are preserved:
            // `effective_rename_selection` is `Some` exactly when the
            // caller's `rename_selection` is.
            let mut linked_config = config.clone();
            linked_config
                .rename_selection
                .clone_from(&effective_rename_selection);
            return crate::linked_classes::rewrite_linked_classes(self, &linked_config, selected);
        }
        // Round 7 (R3): with a reflection allowlist, multi-DEX
        // reflection no longer skips the rename for every unit. The
        // allowlist protects exactly the symbols reachable by name, so
        // renaming runs for the rest. Only an allowlist that reports
        // `rename_disabled` — a name no static analysis can resolve,
        // which could name any symbol in any unit — skips the rename,
        // exactly as the old blanket rule did. Without an allowlist
        // the old rule stands: any reflection skips the rename.
        // Phase F, task 2: with an inventory-derived rename selection
        // the caller already applied the scoped reflection rule
        // (unresolvable sites block only when their owner is a
        // renamable own class), so the blanket skip must not
        // re-decide it here.
        let cross_dex_reflection = config.rename_selection.is_none()
            && config.conservative_cross_dex_reflection
            && self.units.len() > 1
            && match &config.reflection_allowlist {
                Some(allowlist) => allowlist.rename_disabled,
                None => self
                    .units
                    .iter()
                    .map(|unit| CompatibilityAnalyzer::analyze(&unit.dex))
                    .collect::<Result<Vec<_>>>()?
                    .iter()
                    .any(|report| report.reflection_detected),
            };

        let mut outputs = Vec::with_capacity(self.units.len());
        for (unit_index, unit) in self.units.iter().enumerate() {
            let selection = &selected[unit_index];
            let mut current = DexWriter::round_trip(&unit.dex)?;
            let mut rename_report = None;
            let mut metadata_report = None;
            let mut rename_skipped = false;
            // Opaque blobs the last emitter pass copied into the output
            // (rename emit, then metadata emit if it ran). Zero when no
            // emitter pass ran for this unit.
            let mut opaque_blobs_copied = OpaqueBlobCounts::default();

            if let Some(rename) = &config.rename {
                if cross_dex_reflection {
                    rename_skipped = true;
                } else {
                    let parsed = DexParser::parse(&current)?;
                    // Separate the deterministic rename stream per DEX unit.
                    // Shared seeds formerly generated equal one-letter class
                    // descriptors across classes.dex/classes2.dex.
                    // RenamePass now emits through the full DEX emitter, so
                    // outputs may be variable-length; the verifier below
                    // compares parsed structures, not byte offsets.
                    let mut unique_rename = rename.clone();
                    unique_rename.seed ^= u64::from(unit.index).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                    unique_rename
                        .reflection_allowlist
                        .clone_from(&config.reflection_allowlist);
                    // Phase F, task 2 + intersection fix: with an
                    // inventory-derived rename selection the rename
                    // pass runs against its intersection with the
                    // shared selection; the shared selection above
                    // still governs metadata stripping below.
                    let rename_selection = effective_rename_selection
                        .as_ref()
                        .map_or(selection, |selections| &selections[unit_index]);
                    let result =
                        RenamePass::apply_selected(&parsed, &unique_rename, rename_selection)?;
                    current = result.bytes;
                    opaque_blobs_copied = result.opaque_blobs_copied;
                    rename_report = Some(result.report);
                }
            }

            if config.strip_metadata {
                let parsed = DexParser::parse(&current)?;
                let (bytes, report) =
                    MetadataReducer::strip_selected_debug_metadata(&parsed, selection)?;
                current = bytes;
                // The metadata emit ran last, so its inventory is the one
                // the output carries. A metadata report with no drops
                // means no emitter pass ran there, so the rename emit's
                // counts stand.
                if report.source_files_removed > 0 || report.debug_info_detached > 0 {
                    opaque_blobs_copied = report.opaque_blobs_copied;
                }
                metadata_report = Some(report);
            }

            let mut audit = DexRewriteVerifier::verify(
                &unit.dex,
                &current,
                rename_report.as_ref(),
                metadata_report.as_ref(),
            )?;
            audit.opaque_blobs_copied = opaque_blobs_copied;
            outputs.push(DexRewriteOutput {
                name: unit.name.clone(),
                bytes: current,
                rename_report,
                metadata_report,
                rename_skipped_for_cross_dex_reflection: rename_skipped,
                audit,
            });
        }

        // Reparse the output as a complete set, not independent DEX units.
        // Never publish diagnostics with duplicated class ownership.
        let rewritten_inputs = outputs
            .iter()
            .map(|output| DexInput {
                name: output.name.clone(),
                bytes: output.bytes.clone(),
            })
            .collect();
        let rewritten_set = Self::parse(rewritten_inputs)?;
        // A generated class name must not capture an existing unresolved type
        // reference from *any* original DEX. This includes SDK/library types
        // that are not defined locally, so a class-ownership check alone is
        // insufficient.
        let reserved_types = self
            .units
            .iter()
            .flat_map(|unit| {
                (0..unit.dex.types.len()).filter_map(|index| unit.dex.type_descriptor(index as u32))
            })
            .collect::<std::collections::BTreeSet<_>>();
        for (original, rewritten) in self.units.iter().zip(&rewritten_set.units) {
            for class in &original.dex.classes {
                let before = original.dex.type_descriptor(class.class_idx).ok_or(
                    DexError::InvalidIndex {
                        kind: "type",
                        index: class.class_idx,
                    },
                )?;
                let after = rewritten.dex.type_descriptor(class.class_idx).ok_or(
                    DexError::InvalidIndex {
                        kind: "type",
                        index: class.class_idx,
                    },
                )?;
                if before != after && reserved_types.contains(after) {
                    return Err(DexError::UnsafeRename(format!(
                        "renamed class descriptor {after} collides with an existing DEX type reference"
                    )));
                }
            }
        }
        Ok(outputs)
    }

    pub(crate) fn has_cross_dex_symbol_references(&self) -> Result<bool> {
        if self.units.len() < 2 {
            return Ok(false);
        }
        let mut owners = std::collections::BTreeMap::new();
        for unit in &self.units {
            for class in &unit.dex.classes {
                let descriptor =
                    unit.dex
                        .type_descriptor(class.class_idx)
                        .ok_or(DexError::InvalidIndex {
                            kind: "type",
                            index: class.class_idx,
                        })?;
                owners.insert(descriptor, unit.index);
            }
        }
        for unit in &self.units {
            for index in 0..unit.dex.types.len() {
                let descriptor =
                    unit.dex
                        .type_descriptor(index as u32)
                        .ok_or(DexError::InvalidIndex {
                            kind: "type",
                            index: index as u32,
                        })?;
                // Also recognize array forms referencing another unit's class.
                let component = descriptor.trim_start_matches('[');
                if owners
                    .get(component)
                    .is_some_and(|owner| *owner != unit.index)
                {
                    return Ok(true);
                }
            }
            // Runtime literals can name classes dynamically. Do not assume
            // that only reflection-indicator invocations reveal these links.
            for code in unit.dex.code_items.values() {
                for instruction in &code.instructions {
                    if let Some((ReferenceKind::String, string_idx)) = instruction.reference {
                        if let Some(value) = unit.dex.string(string_idx) {
                            if owners.get(value).is_some_and(|owner| *owner != unit.index) {
                                return Ok(true);
                            }
                        }
                    }
                }
            }
        }
        Ok(false)
    }
}

/// Per-field set intersection of two selections for the same unit:
/// a symbol renames only when both the inventory selection and the
/// configured selection include it.
fn intersect_selections(inventory: &Selection, configured: &Selection) -> Selection {
    Selection {
        classes: inventory
            .classes
            .intersection(&configured.classes)
            .copied()
            .collect(),
        methods: inventory
            .methods
            .intersection(&configured.methods)
            .copied()
            .collect(),
        fields: inventory
            .fields
            .intersection(&configured.fields)
            .copied()
            .collect(),
    }
}

#[must_use]
pub fn canonical_dex_index(name: &str) -> Option<u32> {
    if name == "classes.dex" {
        return Some(1);
    }
    let number = name.strip_prefix("classes")?.strip_suffix(".dex")?;
    if number.is_empty()
        || number.starts_with('0')
        || !number.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let parsed = number.parse::<u32>().ok()?;
    (parsed >= 2).then_some(parsed)
}

#[must_use]
pub fn canonical_dex_name(index: u32) -> String {
    if index == 1 {
        "classes.dex".into()
    } else {
        format!("classes{index}.dex")
    }
}

#[cfg(test)]
mod tests {
    use super::{canonical_dex_index, canonical_dex_name};

    #[test]
    fn canonical_names_are_strict() {
        assert_eq!(canonical_dex_index("classes.dex"), Some(1));
        assert_eq!(canonical_dex_index("classes2.dex"), Some(2));
        assert_eq!(canonical_dex_index("classes02.dex"), None);
        assert_eq!(canonical_dex_index("classes+2.dex"), None);
        assert_eq!(canonical_dex_index("classes-2.dex"), None);
        assert_eq!(canonical_dex_name(1), "classes.dex");
        assert_eq!(canonical_dex_name(3), "classes3.dex");
    }
}
