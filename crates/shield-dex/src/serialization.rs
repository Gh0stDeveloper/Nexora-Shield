//! Serializable / Parcelable / Room-entity / JSON-model detector
//! (Phase F, task 1).
//!
//! Some class and field names are wire format, not implementation
//! detail: renaming them breaks data that outlives the process.
//!
//! * `java.io.Serializable` / `android.os.Parcelable` — the class
//!   participates in Java/Kotlin serialization; its name travels in
//!   the serialized stream (and `Parcelize` classes additionally
//!   carry a `CREATOR` contract).
//! * Room `@Entity` — table and column names derive from the class
//!   and field names; renaming an entity field changes the schema
//!   and breaks existing user databases on upgrade.
//! * JSON models — a field carrying `@SerializedName` (Gson),
//!   `@Json` (Moshi), `@JsonProperty` (Jackson) or a class carrying
//!   kotlinx `@Serializable` has field names that are wire format
//!   exchanged with servers or peers.
//!
//! Detection is twofold: a hierarchy walk (via `hierarchy.rs` —
//! `Serializable`/`Parcelable` can be inherited, so the whole
//! ancestor closure is checked) plus an annotation scan (via the
//! annotation walker in `strings.rs`, class-level and member-level).
//! A class can match several kinds; exactly one is reported, by
//! precedence `RoomEntity > Parcelize > Parcelable > JsonModel >
//! Serializable`, so exclusion counts stay additive and the
//! inventory can name one reason per class. The precedence is a
//! reporting rule only: every matching kind excludes the class.
//!
//! The detector never fails: a hierarchy or annotation scan that
//! cannot run records `unavailable` instead of returning an error,
//! and the inventory surfaces that gap in the evidence rather than
//! silently treating the classes as safe.

use crate::hierarchy::DexHierarchy;
use crate::multidex::MultiDexSet;
use crate::strings::annotation_types_by_class;
use std::collections::{BTreeMap, BTreeSet};

/// Why a class's names are wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SerializationKind {
    /// `java.io.Serializable` in the ancestor closure.
    Serializable,
    /// `android.os.Parcelable` in the ancestor closure.
    Parcelable,
    /// Kotlin `@Parcelize` (implies `Parcelable`).
    Parcelize,
    /// Room `@Entity` on the class.
    RoomEntity,
    /// JSON field-name sensitivity (`@SerializedName`, `@Json`,
    /// `@JsonProperty`, kotlinx `@Serializable`).
    JsonModel,
}

/// The outcome of the serialization scan for one DEX set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SerializationReport {
    /// Descriptor → the (single, precedence-resolved) kind that
    /// excludes it. Only classes that match at least one kind are
    /// listed.
    pub classes: BTreeMap<String, SerializationKind>,
    /// Set when the hierarchy walk or the annotation scan could not
    /// run: the classes map is then partial and must be read as a
    /// lower bound, never as "no serialization here".
    pub unavailable: Option<String>,
}

const SERIALIZABLE: &str = "Ljava/io/Serializable;";
const PARCELABLE: &str = "Landroid/os/Parcelable;";
const ROOM_ENTITY: &str = "Landroidx/room/Entity;";
const PARCELIZE: &str = "Lkotlinx/android/parcel/Parcelize;";
const JSON_ANNOTATIONS: &[&str] = &[
    "Lcom/google/gson/annotations/SerializedName;",
    "Lcom/squareup/moshi/Json;",
    "Lcom/fasterxml/jackson/annotation/JsonProperty;",
    "Lkotlinx/serialization/Serializable;",
];

impl SerializationReport {
    /// Analyze a whole DEX set. Never fails.
    #[must_use]
    pub fn analyze(set: &MultiDexSet) -> Self {
        let mut report = Self::default();
        let hierarchy = match DexHierarchy::build(set) {
            Ok(hierarchy) => Some(hierarchy),
            Err(error) => {
                report.unavailable = Some(format!("hierarchy walk failed: {error}"));
                None
            }
        };
        let annotations = match annotation_types(set) {
            Ok(annotations) => annotations,
            Err(error) => {
                let reason = format!("annotation scan failed: {error}");
                report.unavailable = Some(match report.unavailable {
                    Some(previous) => format!("{previous}; {reason}"),
                    None => reason,
                });
                BTreeMap::new()
            }
        };
        for unit in &set.units {
            for class in &unit.dex.classes {
                let Some(descriptor) = unit.dex.type_descriptor(class.class_idx) else {
                    continue;
                };
                let kind = classify(descriptor, hierarchy.as_ref(), annotations.get(descriptor));
                if let Some(kind) = kind {
                    report.classes.insert(descriptor.to_owned(), kind);
                }
            }
        }
        report
    }

    /// The excluding kind for a descriptor, if any.
    #[must_use]
    pub fn kind_of(&self, descriptor: &str) -> Option<SerializationKind> {
        self.classes.get(descriptor).copied()
    }
}

/// Annotation type descriptors per class index, merged across the
/// set (class indices are per-DEX, so the map is keyed by
/// descriptor instead of index).
fn annotation_types(set: &MultiDexSet) -> crate::error::Result<BTreeMap<String, BTreeSet<String>>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for unit in &set.units {
        let by_index = annotation_types_by_class(&unit.dex)?;
        // One index per unit: the annotation map is keyed by class
        // index, and a linear scan of `classes` per annotated class
        // would be quadratic on real DEX files (tens of thousands
        // of classes, most of them annotated).
        let descriptors: BTreeMap<u32, &str> = unit
            .dex
            .classes
            .iter()
            .filter_map(|class| {
                unit.dex
                    .type_descriptor(class.class_idx)
                    .map(|descriptor| (class.class_idx, descriptor))
            })
            .collect();
        for (class_idx, types) in by_index {
            let Some(descriptor) = descriptors.get(&class_idx) else {
                continue;
            };
            out.entry((*descriptor).to_owned())
                .or_default()
                .extend(types);
        }
    }
    Ok(out)
}

fn classify(
    descriptor: &str,
    hierarchy: Option<&DexHierarchy>,
    annotations: Option<&BTreeSet<String>>,
) -> Option<SerializationKind> {
    let annotations = annotations.cloned().unwrap_or_default();
    if annotations.contains(ROOM_ENTITY) {
        return Some(SerializationKind::RoomEntity);
    }
    if annotations.contains(PARCELIZE) {
        return Some(SerializationKind::Parcelize);
    }
    if let Some(ancestors) = hierarchy.and_then(|hierarchy| hierarchy.ancestors(descriptor)) {
        if ancestors.contains(PARCELABLE) {
            return Some(SerializationKind::Parcelable);
        }
    }
    if annotations
        .iter()
        .any(|annotation| JSON_ANNOTATIONS.contains(&annotation.as_str()))
    {
        return Some(SerializationKind::JsonModel);
    }
    if let Some(ancestors) = hierarchy.and_then(|hierarchy| hierarchy.ancestors(descriptor)) {
        if ancestors.contains(SERIALIZABLE) {
            return Some(SerializationKind::Serializable);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    #[test]
    fn precedence_is_room_over_parcelable_over_json_over_serializable() {
        // Precedence is a pure function of the inputs; exercise it
        // directly. The hierarchy/annotation paths are covered by the
        // fixture-backed inventory tests in shield-core (which run
        // `analyze` on a real DEX set) and by the real-target
        // inventory counts recorded in PHASE-F-NOTES.md.
        let annotations: BTreeSet<String> =
            BTreeSet::from([ROOM_ENTITY.to_owned(), JSON_ANNOTATIONS[0].to_owned()]);
        assert_eq!(
            classify("Lcom/test/Entity;", None, Some(&annotations)),
            Some(SerializationKind::RoomEntity)
        );
        let annotations: BTreeSet<String> = BTreeSet::from([PARCELIZE.to_owned()]);
        assert_eq!(
            classify("Lcom/test/Parcel;", None, Some(&annotations)),
            Some(SerializationKind::Parcelize)
        );
        let annotations: BTreeSet<String> = BTreeSet::from([JSON_ANNOTATIONS[1].to_owned()]);
        assert_eq!(
            classify("Lcom/test/Model;", None, Some(&annotations)),
            Some(SerializationKind::JsonModel)
        );
        assert_eq!(classify("Lcom/test/Plain;", None, None), None);
        // No annotations and no hierarchy: nothing is excluded.
        let empty_hierarchy = DexHierarchy::build(&empty_set()).expect("empty hierarchy");
        assert_eq!(
            classify("Lcom/test/Plain;", Some(&empty_hierarchy), None),
            None
        );
    }

    fn empty_set() -> MultiDexSet {
        // An empty DEX set: no units, so the hierarchy builds
        // trivially. `MultiDexSet::parse` needs real DEX bytes, so
        // this helper lives only to feed the precedence test above;
        // the real `analyze` path is tested in shield-core.
        MultiDexSet { units: Vec::new() }
    }
}
