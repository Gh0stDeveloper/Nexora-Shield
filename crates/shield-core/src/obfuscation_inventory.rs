//! Obfuscation inventory (Phase F, task 1): the renamable set plus
//! the exclusion set, with a machine-readable reason per item.
//!
//! The inventory is evidence first: it is computed before any rename
//! runs, it changes no protect behaviour in this task, and it is the
//! denominator criterion 13 counts against ("0 names in clear in
//! what is renamable"). Both real targets are already R8-obfuscated
//! at build time, so the inventory is small — a handful of own
//! classes — and the exclusions are most of it. That is the honest
//! result: the inventory must show it, not hide it behind a
//! percentage of all DEX names.
//!
//! Reasons are enum variants, never free text: the evidence copies
//! them verbatim, and the rename/string/resource/manifest passes
//! (tasks 2–5) consume the same variants. One class carries exactly
//! one reason — the first match in precedence order
//! `NativeLibrary > NativeMethod > RoomDatabase > RoomEntity >
//! JsonModel > Serialization > Reflection` — so exclusion counts
//! stay additive. The precedence is a reporting rule only: every
//! matching reason excludes the class.
//!
//! Manifest components are NOT an exclusion (Phase F task 2
//! correction): the system resolves them by name, but the O.1.3
//! relinker rewrites every compiled-XML class reference and the
//! resolution check in `verify_apk_compatibility` fails closed when
//! a rewritten reference does not resolve in the output DEX set —
//! the pre-Phase-F behaviour the boot fixture proves. They are
//! recorded separately (`manifest_component_classes`, count in the
//! summary) so the evidence still shows how many renamable classes
//! the manifest names; a manifest component that also matches
//! another reason above is excluded by that reason.
//!
//! The public evidence carries counts plus up to
//! [`MAX_EXCLUSION_EXAMPLES`] example names per reason — never full
//! name lists. The full per-class map lives in this struct and is
//! consumed by the later passes; the sealed retrace sidecar (task 2)
//! is where the complete old→new mapping belongs, not the public
//! report.
//!
//! Determinism: every set is a `BTreeSet`/`BTreeMap`, every list is
//! sorted, and no seed enters the computation — the same input
//! yields the same inventory.

use crate::android_binary_xml::{
    binary_xml_class_references, binary_xml_manifest_package, XmlClassKind,
};
use crate::apk_compat::{native_library_exclusions, NativeLibraryAudit};
use nexora_shield_dex::MultiDexSet;
use nexora_shield_dex::{
    dotted_to_descriptor, is_contract_name, NameSource, Ownership, ReflectionAllowlist,
    ReflectionSymbol, Selection, SerializationKind, SerializationReport, SiteKind, ACC_NATIVE,
    NO_INDEX,
};
use nexora_shield_package::{read_decoded_entry, ZipDirectory};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Examples per exclusion reason in the public evidence. Enough to
/// audit the reason, never a full name list.
pub const MAX_EXCLUSION_EXAMPLES: usize = 5;

/// Why a class (or member) is excluded from renaming. Variants are
/// machine-readable on purpose: the evidence copies them verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub enum ExclusionReason {
    /// Named in `AndroidManifest.xml` (application, activity,
    /// service, receiver, provider, activity-alias target): the
    /// system resolves it by name. No longer assigned as an
    /// exclusion (Phase F task 2 correction): manifest components
    /// rename with the O.1.3 relink under the resolution check;
    /// the variant is kept so historical evidence labels stay
    /// readable.
    ManifestComponent,
    /// Named by a native library: a static JNI binding
    /// (`Java_<class>_<method>`) or a `FindClass` string in the
    /// `.so`'s bytes.
    NativeLibrary,
    /// Declares `ACC_NATIVE` methods: the native side calls them by
    /// name.
    NativeMethod,
    /// Room database pair: a class `X` and its generated `X_Impl`
    /// (direct subclass) are excluded together. Room resolves the
    /// implementation by `Class.forName(name + "_Impl")` at runtime,
    /// and the rename pass generates independent tokens per string,
    /// so renaming either half — or both independently — breaks the
    /// lookup. Excluding the pair is the safe decision (task 2).
    RoomDatabase,
    /// Room `@Entity`: table/column names derive from the class and
    /// field names.
    RoomEntity,
    /// JSON model: field names are wire format (`@SerializedName`,
    /// `@Json`, `@JsonProperty`, kotlinx `@Serializable`).
    JsonModel,
    /// `Serializable` / `Parcelable` / `@Parcelize`: the class name
    /// travels in the serialized stream.
    Serialization,
    /// Named by a reflective call (`Class.forName`, `getMethod`, …).
    Reflection,
}

impl ExclusionReason {
    /// Stable machine-readable label, for evidence and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ManifestComponent => "manifest-component",
            Self::NativeLibrary => "native-library",
            Self::NativeMethod => "native-method",
            Self::RoomDatabase => "room-database",
            Self::RoomEntity => "room-entity",
            Self::JsonModel => "json-model",
            Self::Serialization => "serialization",
            Self::Reflection => "reflection",
        }
    }
}

/// Which obfuscation the run actually applied (recorded level, not
/// the request — see `report.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub enum ObfuscationLevel {
    /// No inventory was computed (legacy paths / test fixtures).
    #[default]
    Off,
    /// Task 1 state: the inventory is computed and recorded, but
    /// renaming still follows the pre-Phase-F guards. The gate
    /// replacement (task 2) moves this to `SafeRename` / `Full`.
    InventoryOnly,
    /// Own-package rename with the exclusion set applied.
    SafeRename,
    /// Full obfuscation: DEX + strings + resources + manifest.
    Full,
}

impl ObfuscationLevel {
    /// Stable machine-readable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::InventoryOnly => "inventory-only",
            Self::SafeRename => "safe-rename",
            Self::Full => "full",
        }
    }
}

/// The inventory as the public evidence records it: counts by
/// category, no full name lists.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ObfuscationInventorySummary {
    /// The manifest `package`, dotted. Empty when the manifest
    /// could not be read (`manifest_unavailable` is then true).
    pub manifest_package: String,
    /// Code packages discovered from the manifest's component
    /// classes (empty when they match the manifest package).
    pub code_packages: Vec<String>,
    /// True when the manifest could not be read at all: the
    /// manifest exclusion is then empty and the counts are a lower
    /// bound, not a proof.
    pub manifest_unavailable: bool,
    /// Own classes in the DEX set (manifest package + code
    /// packages).
    pub own_classes_total: usize,
    /// Third-party classes in the DEX set (counted, never renamed).
    pub third_party_classes_total: usize,
    /// Own classes with no exclusion: the renamable denominator.
    pub renamable_classes: usize,
    /// Own classes with at least one exclusion.
    pub excluded_classes: usize,
    /// Own classes named by the manifest (components): renamable
    /// with the O.1.3 relink unless another exclusion applies
    /// (Phase F task 2 correction). Recorded so the evidence shows
    /// how many renamed classes the manifest binds by name.
    pub manifest_component_classes: usize,
    /// Methods on renamable classes that may be renamed (excludes
    /// native methods, contract names, and reflectively named
    /// methods).
    pub renamable_methods: usize,
    /// Fields on renamable classes that may be renamed (excludes
    /// contract names and reflectively named fields).
    pub renamable_fields: usize,
    /// Reflectively named methods/fields (informational: they are
    /// already subtracted from `renamable_methods` /
    /// `renamable_fields`).
    pub reflected_members: usize,
    /// Reflective call sites whose name could not be resolved
    /// statically (task 2): recorded so the scoped reflection rule
    /// in `decide_rename` never silently ignores them. Sites owned
    /// by a renamable own class disable renaming; sites owned by
    /// third-party classes are counted here as the residual-risk
    /// caveat (their reflective targets are third-party classes,
    /// which the own-package rename never touches).
    pub unresolved_reflection_sites: usize,
    /// `getIdentifier` literal names (resource names that must keep
    /// their names; consumed by the resource pass, task 4).
    pub resource_names: usize,
    /// `.so` entry names that export `JNI_OnLoad` (dynamic
    /// registration): the native named list is a lower bound for
    /// these libraries, because dynamically registered natives name
    /// classes the static audit cannot see.
    pub dynamic_native_registration: Vec<String>,
    /// Set when the serialization detector could not run: the
    /// serialization exclusions are then a lower bound.
    pub serialization_unavailable: Option<String>,
    /// The first native-library gate reason, when any `.so` blocks
    /// renaming under the current binary gate (the gate itself is
    /// unchanged in this task — task 2 consumes the list).
    pub native_audit_blocked: Option<String>,
    /// True when any `.so` could not be parsed as an ELF (or read):
    /// its JNI surface is unverifiable, so renaming fails closed
    /// even under the per-class gate (task 2).
    pub native_unparseable: bool,
}

/// One exclusion reason in the public evidence: the count plus up to
/// [`MAX_EXCLUSION_EXAMPLES`] example class descriptors, in sorted
/// order. No full name lists in the public report.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ObfuscationExclusionSummary {
    pub reason: ExclusionReason,
    pub count: usize,
    pub examples: Vec<String>,
}

/// The full inventory: the renamable set plus the exclusion set with
/// a reason per item. Consumed by the rename/string/resource/
/// manifest passes (tasks 2–5) and by the evidence (which records
/// only [`ObfuscationInventory::summary`] +
/// [`ObfuscationInventory::exclusion_summaries`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObfuscationInventory {
    /// Own classes in the DEX set.
    pub own_classes: BTreeSet<String>,
    /// Third-party classes in the DEX set.
    pub third_party_classes: BTreeSet<String>,
    /// Own classes with no exclusion.
    pub renamable_classes: BTreeSet<String>,
    /// Excluded own classes, by (single, precedence-resolved)
    /// reason.
    pub excluded: BTreeMap<ExclusionReason, BTreeSet<String>>,
    /// Own classes named by the manifest (components), whether or
    /// not another reason also excludes them: the evidence count
    /// for the renamable-with-relink set (Phase F task 2
    /// correction).
    pub manifest_component_classes: BTreeSet<String>,
    /// Reflectively named methods/fields as `(owner descriptor,
    /// member name)`: subtracted from the renamable member counts.
    pub reflected_members: BTreeSet<(String, String)>,
    /// Count of reflective sites whose name could not be resolved
    /// statically (see the summary field of the same name).
    pub unresolved_reflection_sites: usize,
    /// `getIdentifier` literal names.
    pub resource_names: BTreeSet<String>,
    /// Classes named by a native library, with the method when the
    /// `.so` binds a specific method.
    pub native_named_classes: BTreeSet<String>,
    /// Native methods named by a `.so`, as `(class descriptor,
    /// method name)`.
    pub native_named_methods: BTreeSet<(String, String)>,
    /// `.so` entry names that export `JNI_OnLoad`.
    pub dynamic_libraries: Vec<String>,
    /// The manifest package the inventory was built from.
    pub manifest_package: String,
    /// Code packages discovered from the manifest.
    pub code_packages: BTreeSet<String>,
    /// True when the manifest could not be read.
    pub manifest_unavailable: bool,
    /// Set when the serialization detector could not run.
    pub serialization_unavailable: Option<String>,
    /// The first native-library gate reason, when any.
    pub native_audit_blocked: Option<String>,
    /// True when any `.so` is unparseable/unreadable (see summary).
    pub native_unparseable: bool,
    /// (renamable methods, renamable fields) on renamable classes,
    /// computed at build time; read by `summary()`.
    pub renamable_member_counts: (usize, usize),
}

impl ObfuscationInventory {
    /// Build the inventory from its already-computed sources. The
    /// caller supplies the ownership split, the manifest classes
    /// (descriptors defined in the set), the serialization report,
    /// the reflection allowlist and the native audit; this function
    /// only combines them with the documented precedence.
    #[must_use]
    pub(crate) fn build(
        set: &MultiDexSet,
        ownership: &Ownership,
        manifest_classes: &BTreeSet<String>,
        serialization: &SerializationReport,
        allowlist: &ReflectionAllowlist,
        native: &NativeLibraryAudit,
    ) -> Self {
        let own_classes = ownership.own_classes(set);
        let third_party_classes = ownership.third_party_classes(set);

        let mut reflected_classes: BTreeSet<String> = BTreeSet::new();
        let mut reflected_members: BTreeSet<(String, String)> = BTreeSet::new();
        for symbol in &allowlist.symbols {
            match symbol {
                ReflectionSymbol::Class(descriptor) => {
                    reflected_classes.insert(descriptor.clone());
                }
                ReflectionSymbol::Method { owner, name }
                | ReflectionSymbol::Field { owner, name } => {
                    reflected_members.insert((owner.clone(), name.clone()));
                }
            }
        }

        let native_named_classes: BTreeSet<String> = native
            .named
            .iter()
            .map(|symbol| symbol.class_descriptor.clone())
            .collect();
        let native_named_methods: BTreeSet<(String, String)> = native
            .named
            .iter()
            .filter_map(|symbol| {
                symbol
                    .method_name
                    .as_ref()
                    .map(|method| (symbol.class_descriptor.clone(), method.clone()))
            })
            .collect();

        let native_method_classes = native_method_classes(set);
        let room_database_classes = room_database_pair_classes(set, &own_classes);
        let unresolved_reflection_sites = allowlist.unresolved_descriptions().len();
        let resource_names = allowlist.naming_resource_names();

        // Phase F task 2 correction: manifest components are
        // renamable-with-relink (the O.1.3 relinker + resolution
        // check), not excluded. Recorded for the evidence; another
        // reason below can still exclude the same class.
        let manifest_component_classes: BTreeSet<String> = own_classes
            .intersection(manifest_classes)
            .cloned()
            .collect();

        let mut excluded: BTreeMap<ExclusionReason, BTreeSet<String>> = BTreeMap::new();
        let mut renamable_classes = BTreeSet::new();
        for descriptor in &own_classes {
            let reason = if native_named_classes.contains(descriptor) {
                Some(ExclusionReason::NativeLibrary)
            } else if native_method_classes.contains(descriptor) {
                Some(ExclusionReason::NativeMethod)
            } else if room_database_classes.contains(descriptor) {
                Some(ExclusionReason::RoomDatabase)
            } else {
                match serialization.kind_of(descriptor) {
                    Some(SerializationKind::RoomEntity) => Some(ExclusionReason::RoomEntity),
                    Some(SerializationKind::JsonModel) => Some(ExclusionReason::JsonModel),
                    Some(
                        SerializationKind::Serializable
                        | SerializationKind::Parcelable
                        | SerializationKind::Parcelize,
                    ) => Some(ExclusionReason::Serialization),
                    None => {
                        if reflected_classes.contains(descriptor) {
                            Some(ExclusionReason::Reflection)
                        } else {
                            None
                        }
                    }
                }
            };
            match reason {
                Some(reason) => {
                    excluded
                        .entry(reason)
                        .or_default()
                        .insert(descriptor.clone());
                }
                None => {
                    renamable_classes.insert(descriptor.clone());
                }
            }
        }

        let (renamable_methods, renamable_fields) =
            renamable_members(set, &renamable_classes, &reflected_members);

        Self {
            own_classes,
            third_party_classes,
            renamable_classes,
            excluded,
            manifest_component_classes,
            reflected_members,
            unresolved_reflection_sites,
            resource_names,
            native_named_classes,
            native_named_methods,
            dynamic_libraries: native.dynamic_libraries.clone(),
            manifest_package: ownership.manifest_package.clone(),
            code_packages: ownership.code_packages.clone(),
            manifest_unavailable: false,
            serialization_unavailable: serialization.unavailable.clone(),
            native_audit_blocked: native.blocked_reason.clone(),
            native_unparseable: native.unparseable,
            renamable_member_counts: (renamable_methods, renamable_fields),
        }
    }

    /// Counts by category for the public evidence.
    #[must_use]
    pub fn summary(&self) -> ObfuscationInventorySummary {
        ObfuscationInventorySummary {
            manifest_package: self.manifest_package.clone(),
            code_packages: self.code_packages.iter().cloned().collect(),
            manifest_unavailable: self.manifest_unavailable,
            own_classes_total: self.own_classes.len(),
            third_party_classes_total: self.third_party_classes.len(),
            renamable_classes: self.renamable_classes.len(),
            excluded_classes: self.excluded.values().map(BTreeSet::len).sum(),
            manifest_component_classes: self.manifest_component_classes.len(),
            renamable_methods: self.renamable_methods_count(),
            renamable_fields: self.renamable_fields_count(),
            reflected_members: self.reflected_members.len(),
            unresolved_reflection_sites: self.unresolved_reflection_sites,
            resource_names: self.resource_names.len(),
            dynamic_native_registration: self.dynamic_libraries.clone(),
            serialization_unavailable: self.serialization_unavailable.clone(),
            native_audit_blocked: self.native_audit_blocked.clone(),
            native_unparseable: self.native_unparseable,
        }
    }

    /// Exclusions for the public evidence: reason → count + up to
    /// [`MAX_EXCLUSION_EXAMPLES`] examples, in reason order.
    /// Reasons with zero items are omitted.
    #[must_use]
    pub fn exclusion_summaries(&self) -> Vec<ObfuscationExclusionSummary> {
        self.excluded
            .iter()
            .filter(|(_, classes)| !classes.is_empty())
            .map(|(reason, classes)| ObfuscationExclusionSummary {
                reason: *reason,
                count: classes.len(),
                examples: classes
                    .iter()
                    .take(MAX_EXCLUSION_EXAMPLES)
                    .cloned()
                    .collect(),
            })
            .collect()
    }

    /// Every excluded own-class descriptor, across all reasons:
    /// the set the rename pass's `excluded_classes` mechanism
    /// consumes (Phase F, task 2).
    #[must_use]
    pub fn excluded_descriptors(&self) -> BTreeSet<String> {
        self.excluded.values().flatten().cloned().collect()
    }

    /// Methods on renamable classes that may be renamed (recomputed
    /// from the member counts stored at build time).
    #[must_use]
    pub fn renamable_methods_count(&self) -> usize {
        self.renamable_member_counts.0
    }

    /// Fields on renamable classes that may be renamed.
    #[must_use]
    pub fn renamable_fields_count(&self) -> usize {
        self.renamable_member_counts.1
    }
}

/// Classes in the set that declare at least one `ACC_NATIVE` method.
/// A plain access-flag scan, no analyzer: the inventory must not
/// depend on a pass that can refuse the whole set.
fn native_method_classes(set: &MultiDexSet) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for unit in &set.units {
        for class in &unit.dex.classes {
            let Some(descriptor) = unit.dex.type_descriptor(class.class_idx) else {
                continue;
            };
            let Some(data) = unit.dex.class_data.get(&class.class_idx) else {
                continue;
            };
            if data
                .methods()
                .any(|method| method.access_flags & ACC_NATIVE != 0)
            {
                out.insert(descriptor.to_owned());
            }
        }
    }
    out
}

/// Room database pairs (`X` + generated `X_Impl`, a direct subclass
/// of `X`), restricted to own classes. Room resolves the impl at
/// runtime by `Class.forName(name + "_Impl")`; the rename pass
/// generates independent tokens per string, so neither half may
/// rename. The direct-superclass requirement keeps the rule to the
/// generated pair Room actually produces (verified on both real
/// targets: `NexoraDatabase_Impl extends NexoraDatabase`,
/// `AppDatabase_Impl extends AppDatabase`).
fn room_database_pair_classes(
    set: &MultiDexSet,
    own_classes: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for unit in &set.units {
        for class in &unit.dex.classes {
            let Some(descriptor) = unit.dex.type_descriptor(class.class_idx) else {
                continue;
            };
            let Some(base_inner) = descriptor
                .strip_prefix('L')
                .and_then(|inner| inner.strip_suffix("_Impl;"))
            else {
                continue;
            };
            if !own_classes.contains(descriptor) {
                continue;
            }
            let base = format!("L{base_inner};");
            if !own_classes.contains(&base) || class.superclass_idx == NO_INDEX {
                continue;
            }
            if unit.dex.type_descriptor(class.superclass_idx) == Some(base.as_str()) {
                out.insert(descriptor.to_owned());
                out.insert(base);
            }
        }
    }
    out
}

/// The inventory-derived rename selection (Phase F, task 2):
/// per-DEX `Selection`s covering exactly the renamable classes and
/// their renamable members. A member is renamable when it is not
/// native, not a contract name, not reflectively named and not
/// named by a native library — the same subtractions
/// `renamable_members` counts, so the counts and the selection can
/// never drift apart. The rename pass's own protections (shared
/// names, protected strings, contract names) still apply on top.
#[must_use]
pub fn inventory_rename_selection(
    set: &MultiDexSet,
    inventory: &ObfuscationInventory,
) -> Vec<Selection> {
    let mut selections = Vec::with_capacity(set.units.len());
    for unit in &set.units {
        let mut selection = Selection::default();
        for class in &unit.dex.classes {
            let Some(descriptor) = unit.dex.type_descriptor(class.class_idx) else {
                continue;
            };
            if !inventory.renamable_classes.contains(descriptor) {
                continue;
            }
            selection.classes.insert(class.class_idx);
            let Some(data) = unit.dex.class_data.get(&class.class_idx) else {
                continue;
            };
            for encoded in data.methods() {
                let Some(name) = unit.dex.method_name(encoded.method_idx) else {
                    continue;
                };
                if encoded.access_flags & ACC_NATIVE != 0
                    || is_contract_name(name)
                    || inventory
                        .reflected_members
                        .contains(&(descriptor.to_owned(), name.to_owned()))
                    || inventory
                        .native_named_methods
                        .contains(&(descriptor.to_owned(), name.to_owned()))
                {
                    continue;
                }
                selection.methods.insert(encoded.method_idx);
            }
            for encoded in data.static_fields.iter().chain(&data.instance_fields) {
                let Some(name) = unit.dex.field_name(encoded.field_idx) else {
                    continue;
                };
                if is_contract_name(name)
                    || inventory
                        .reflected_members
                        .contains(&(descriptor.to_owned(), name.to_owned()))
                {
                    continue;
                }
                selection.fields.insert(encoded.field_idx);
            }
        }
        selections.push(selection);
    }
    selections
}

/// Unresolvable reflective sites owned by an own class (Phase F,
/// task 2): the scoped replacement for the old blanket
/// `rename_disabled` gate. A site blocks renaming only when the
/// method holding it belongs to an own class — own code computing
/// a class/member name at runtime plausibly names own renamable
/// symbols. Sites in third-party classes do not block: the
/// own-package rename never touches third-party classes, so their
/// reflective targets keep their names, and own classes named by
/// literal are already excluded through the allowlist. The count
/// of all unresolved sites is recorded in the inventory summary
/// as the residual-risk caveat; this list is the blocking subset.
/// Returns one human-readable entry per blocking site.
#[must_use]
pub(crate) fn unresolvable_reflection_blockers(
    set: &MultiDexSet,
    allowlist: &ReflectionAllowlist,
    own_classes: &BTreeSet<String>,
) -> Vec<String> {
    let mut blockers = Vec::new();
    for site in &allowlist.sites {
        if !matches!(site.via, NameSource::Asset | NameSource::Unresolved)
            || matches!(
                site.kind,
                SiteKind::Constructor | SiteKind::Proxy | SiteKind::Resource
            )
        {
            continue;
        }
        let Some(unit) = set.units.iter().find(|unit| unit.name == site.dex_name) else {
            continue;
        };
        let Some(method) = unit.dex.methods.get(site.method_idx as usize) else {
            continue;
        };
        let Some(owner) = unit.dex.type_descriptor(u32::from(method.class_idx)) else {
            continue;
        };
        if own_classes.contains(owner) {
            blockers.push(format!(
                "{}: {} at method {} offset {} (owner {owner})",
                site.dex_name, site.api, site.method_idx, site.offset
            ));
        }
    }
    blockers
}

/// Methods/fields defined on renamable classes that may be renamed:
/// native methods, contract names and reflectively named members are
/// subtracted. Contract names use the rename pass's own rule
/// (`is_contract_name`), so the two can never drift apart.
fn renamable_members(
    set: &MultiDexSet,
    renamable_classes: &BTreeSet<String>,
    reflected_members: &BTreeSet<(String, String)>,
) -> (usize, usize) {
    let mut methods = 0_usize;
    let mut fields = 0_usize;
    for unit in &set.units {
        for class in &unit.dex.classes {
            let Some(descriptor) = unit.dex.type_descriptor(class.class_idx) else {
                continue;
            };
            if !renamable_classes.contains(descriptor) {
                continue;
            }
            let Some(data) = unit.dex.class_data.get(&class.class_idx) else {
                continue;
            };
            for encoded in data.methods() {
                let Some(name) = unit.dex.method_name(encoded.method_idx) else {
                    continue;
                };
                if encoded.access_flags & ACC_NATIVE != 0
                    || is_contract_name(name)
                    || reflected_members.contains(&(descriptor.to_owned(), name.to_owned()))
                {
                    continue;
                }
                methods += 1;
            }
            for encoded in data.static_fields.iter().chain(&data.instance_fields) {
                let Some(name) = unit.dex.field_name(encoded.field_idx) else {
                    continue;
                };
                if is_contract_name(name)
                    || reflected_members.contains(&(descriptor.to_owned(), name.to_owned()))
                {
                    continue;
                }
                fields += 1;
            }
        }
    }
    (methods, fields)
}

/// Build the inventory for an APK from its DEX set, ZIP directory
/// and source path: read the manifest (package + component classes),
/// run the serialization detector, the reflection allowlist and the
/// native audit, then combine them. The manifest is the only input
/// that can fail to read: an unreadable manifest records
/// `manifest_unavailable` instead of failing the inventory — the
/// later pipeline stages fail closed on their own terms for an
/// unreadable manifest.
///
/// Public so the inventory can be measured on a real APK without
/// running a protect (Phase F task 1): the integration test
/// `tests/phase_f_inventory.rs` drives it directly, read-only.
pub fn build_inventory_for_apk(
    set: &MultiDexSet,
    directory: &ZipDirectory,
    source: &Path,
    allowlist: Option<&ReflectionAllowlist>,
) -> ObfuscationInventory {
    let (manifest_package, manifest_dotted, manifest_unavailable) =
        read_manifest_classes(directory, source);
    let code_packages = Ownership::discover_code_packages(&manifest_package, &manifest_dotted);
    let ownership = Ownership::new(manifest_package, code_packages, BTreeSet::new());
    let manifest_classes: BTreeSet<String> = manifest_dotted
        .iter()
        .map(|dotted| dotted_to_descriptor(dotted))
        .filter(|descriptor| {
            set.units.iter().any(|unit| {
                unit.dex.classes.iter().any(|class| {
                    unit.dex.type_descriptor(class.class_idx) == Some(descriptor.as_str())
                })
            })
        })
        .collect();
    let serialization = SerializationReport::analyze(set);
    let owned_allowlist;
    let allowlist = if let Some(allowlist) = allowlist {
        allowlist
    } else {
        owned_allowlist = ReflectionAllowlist::analyze_set(set);
        &owned_allowlist
    };
    // The native audit only ever names classes the rename pass
    // could touch: own classes. Passing every defined descriptor
    // (tens of thousands on a real APK) makes the audit scan each
    // `.so` once per descriptor — minutes in a debug build — for
    // third-party names the inventory can never exclude. The gate
    // itself is unaffected: it audits its own renamed-class list.
    let descriptors: Vec<String> = set
        .units
        .iter()
        .flat_map(|unit| {
            unit.dex
                .classes
                .iter()
                .filter_map(|class| unit.dex.type_descriptor(class.class_idx))
                .filter(|descriptor| ownership.is_own_class(descriptor))
                .map(str::to_owned)
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let descriptor_refs: Vec<&str> = descriptors.iter().map(String::as_str).collect();
    let native = native_library_exclusions(source, directory, &descriptor_refs);
    let mut inventory = ObfuscationInventory::build(
        set,
        &ownership,
        &manifest_classes,
        &serialization,
        allowlist,
        &native,
    );
    inventory.manifest_unavailable = manifest_unavailable;
    inventory
}

/// The manifest package plus the dotted class names it references
/// (component attributes, `targetActivity`, …), and whether the
/// manifest could not be read at all.
fn read_manifest_classes(directory: &ZipDirectory, source: &Path) -> (String, Vec<String>, bool) {
    let Some(entry) = directory
        .entries
        .iter()
        .find(|entry| entry.name == "AndroidManifest.xml")
    else {
        return (String::new(), Vec::new(), true);
    };
    let Ok(bytes) = read_decoded_entry(source, entry, 16 * 1024 * 1024) else {
        return (String::new(), Vec::new(), true);
    };
    let Ok(package) = binary_xml_manifest_package(&bytes) else {
        return (String::new(), Vec::new(), true);
    };
    let Ok(references) = binary_xml_class_references(&bytes, &package, XmlClassKind::Manifest)
    else {
        return (package, Vec::new(), true);
    };
    let mut dotted: Vec<String> = references
        .into_iter()
        .map(|reference| reference.resolved)
        .collect();
    dotted.sort();
    dotted.dedup();
    (package, dotted, false)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use nexora_shield_dex::{DexInput, MultiDexSet};
    use nexora_shield_package::{read_decoded_entry, read_zip_directory};
    use std::path::{Path, PathBuf};

    fn fixture_apk(relative: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join(relative)
    }

    fn load_set(apk: &Path) -> (MultiDexSet, ZipDirectory) {
        let directory = read_zip_directory(apk).expect("read fixture ZIP");
        let mut inputs = Vec::new();
        for entry in &directory.entries {
            if nexora_shield_dex::canonical_dex_index(&entry.name).is_none() {
                continue;
            }
            let bytes =
                read_decoded_entry(apk, entry, 16 * 1024 * 1024).expect("decode fixture DEX");
            inputs.push(DexInput {
                name: entry.name.clone(),
                bytes,
            });
        }
        let set = MultiDexSet::parse(inputs).expect("parse fixture DEX set");
        (set, directory)
    }

    #[test]
    fn inventory_on_reflection_fixture_is_deterministic_and_additive() {
        let fixture = fixture_apk("reflection_resources/reflection_resources.apk");
        let (set, directory) = load_set(&fixture);
        let first = build_inventory_for_apk(&set, &directory, &fixture, None);
        let second = build_inventory_for_apk(&set, &directory, &fixture, None);
        assert_eq!(first.summary(), second.summary());
        assert_eq!(first.exclusion_summaries(), second.exclusion_summaries());
        assert_eq!(first, second);

        let summary = first.summary();
        assert_eq!(summary.manifest_package, "dev.nexora.shield.reflect");
        assert!(!summary.manifest_unavailable);
        // 6 classes in dex1 + 4 in dex2, all under the manifest package.
        assert_eq!(summary.own_classes_total, 10);
        assert_eq!(
            summary.renamable_classes + summary.excluded_classes,
            summary.own_classes_total
        );
        // The fixture .so is inert (no JNI_OnLoad, no bindings), so the
        // binary gate does not block — and the list agrees with it.
        assert_eq!(summary.native_audit_blocked, None);
        assert_eq!(summary.dynamic_native_registration.len(), 0);
        assert!(first.native_named_classes.is_empty());
        // Exclusion summaries add up to the excluded total, with at
        // most MAX_EXCLUSION_EXAMPLES examples each.
        let summaries = first.exclusion_summaries();
        assert_eq!(
            summaries.iter().map(|item| item.count).sum::<usize>(),
            summary.excluded_classes
        );
        for item in &summaries {
            assert!(item.examples.len() <= MAX_EXCLUSION_EXAMPLES);
            assert_eq!(item.examples.len(), item.count.min(MAX_EXCLUSION_EXAMPLES));
        }
        // Phase F task 2 correction: manifest components are
        // recorded, not excluded — application, activity, service
        // are renamable-with-relink (no other reason matches them
        // in this fixture). The reflectively named class stays
        // excluded by reflection.
        assert!(
            first
                .excluded
                .get(&ExclusionReason::ManifestComponent)
                .is_none_or(BTreeSet::is_empty),
            "manifest components must not be excluded any more"
        );
        for class in [
            "Ldev/nexora/shield/reflect/ReflectApp;",
            "Ldev/nexora/shield/reflect/ReflectActivity;",
            "Ldev/nexora/shield/reflect/ReflectService;",
        ] {
            assert!(
                first.manifest_component_classes.contains(class),
                "missing recorded manifest component {class}"
            );
            assert!(
                first.renamable_classes.contains(class),
                "manifest component {class} must be renamable-with-relink"
            );
        }
        assert_eq!(summary.manifest_component_classes, 3);
        let reflection = first
            .excluded
            .get(&ExclusionReason::Reflection)
            .expect("reflection exclusions");
        assert!(reflection.contains("Ldev/nexora/shield/reflect/ReflectTarget;"));
        // Renamable classes keep renamable members: Calc has no
        // exclusions, so it is renamable with methods to rename.
        assert!(first
            .renamable_classes
            .contains("Ldev/nexora/shield/reflect/Calc;"));
        assert!(summary.renamable_methods > 0);
    }

    #[test]
    fn inventory_with_unreadable_manifest_records_the_gap() {
        // The plain executor fixture has a manifest, but a directory
        // without one must still yield an inventory — with the gap
        // recorded, not a failure.
        let fixture = fixture_apk("executor_fixture/executor_fixture.apk");
        let (set, mut directory) = load_set(&fixture);
        directory
            .entries
            .retain(|entry| entry.name != "AndroidManifest.xml");
        let inventory = build_inventory_for_apk(&set, &directory, &fixture, None);
        assert!(inventory.manifest_unavailable);
        assert_eq!(inventory.summary().manifest_package, "");
        assert!(
            inventory.summary().own_classes_total == 0
                || inventory
                    .excluded
                    .get(&ExclusionReason::ManifestComponent)
                    .is_none_or(BTreeSet::is_empty)
        );
    }
}
