//! Signature-bound method and field planning across canonical DEX units.
//!
//! The fixed-width writer cannot split shared string IDs. In ambiguous cases
//! the linked transform refuses to emit a partially-linked diagnostic APK.
use crate::compatibility::{CompatibilityAnalyzer, CompatibilityReport};
use crate::error::{DexError, Result};
use crate::hierarchy::DexHierarchy;
use crate::model::{DexFile, ACC_NATIVE, ACC_STATIC};
use crate::multidex::MultiDexSet;
use crate::reflection::ReflectionAllowlist;
use crate::selector::Selection;
use crate::transform::{is_contract_name, RenameConfig};
use std::collections::{BTreeMap, BTreeSet};

const ACC_PRIVATE: u32 = 0x0002;
const ACC_INHERITABLE: u32 = 0x0005; // public or protected

/// The linked planner's shared member-name refusal, as a stable message
/// so callers can recognise exactly this refusal — and only this one —
/// and retry without renaming instead of failing the whole protect.
pub const SHARED_MEMBER_NAME_ERROR: &str =
    "shared member string ID binds both renamed and untouched identities";

/// One member name the linked planner cannot rename: a defined member
/// selected for renaming shares its DEX string ID with a reference
/// that must keep the original name — typically a framework member
/// such as `java.lang.String.concat` referenced from the same DEX.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedMemberCollision {
    /// The shared member name (the DEX string value).
    pub name: String,
    /// A defined member that would be renamed.
    pub renamed: String,
    /// A reference that must keep the original name.
    pub untouched: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Member {
    Method {
        owner: String,
        name: String,
        signature: String,
    },
    Field {
        owner: String,
        name: String,
        field_type: String,
    },
}

impl Member {
    fn name(&self) -> &str {
        match self {
            Self::Method { name, .. } | Self::Field { name, .. } => name,
        }
    }

    fn owner(&self) -> &str {
        match self {
            Self::Method { owner, .. } | Self::Field { owner, .. } => owner,
        }
    }

    fn with_owner(&self, replacement: &str) -> Self {
        let mut key = self.clone();
        match &mut key {
            Self::Method { owner, .. } | Self::Field { owner, .. } => {
                owner.clear();
                owner.push_str(replacement);
            }
        }
        key
    }

    /// Human-readable identity for reports: `owner->name(signature)` for
    /// methods, `owner->name:type` for fields.
    fn describe(&self) -> String {
        match self {
            Self::Method {
                owner,
                name,
                signature,
            } => format!("{owner}->{name}{signature}"),
            Self::Field {
                owner,
                name,
                field_type,
            } => format!("{owner}->{name}:{field_type}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MemberPatch {
    pub(crate) new: String,
    pub(crate) symbols: Vec<String>,
}

#[derive(Debug, Default)]
pub(crate) struct MemberPlan {
    pub(crate) patches: Vec<BTreeMap<u32, MemberPatch>>,
    pub(crate) skipped: Vec<BTreeSet<u32>>,
}

/// Build one binding table from *definitions*, then apply those identities to
/// every method_id/field_id, including imported IDs in other DEX units.
pub(crate) fn plan(
    set: &MultiDexSet,
    config: &RenameConfig,
    compatibility: &[CompatibilityReport],
    selected: &[Selection],
) -> Result<MemberPlan> {
    let hierarchy = DexHierarchy::build(set)?;
    let defined = collect_defined(set, config, compatibility, selected, &hierarchy)?;
    check_virtual_families(&defined.defined, &defined.virtual_defs, &hierarchy)?;
    let new_by_name = generate_new_names(set, &defined.defined, config.seed)?;

    // Resolve inherited aliases only through validated class/interface
    // identity; direct bytecode call operands and ID table indices stay fixed.
    let mut result = MemberPlan::default();
    for (unit, report) in set.units.iter().zip(compatibility) {
        let usage = collect_usage(unit, &defined.defined, &defined.inheritable, &hierarchy)?;
        let mut patches = BTreeMap::new();
        let mut skipped = BTreeSet::new();
        for (index, uses) in usage {
            let wants_change = uses.iter().any(|(_, change, _)| *change);
            if !wants_change {
                if uses
                    .iter()
                    .any(|(key, _, _)| defined.protected.contains(key))
                {
                    skipped.insert(index);
                }
                continue;
            }
            // A single DEX string ID cannot carry both a renamed local member
            // and an unrenamed external/inherited/other member reference.
            if uses.iter().any(|(_, change, _)| !change) {
                return Err(DexError::UnsafeRename(SHARED_MEMBER_NAME_ERROR.into()));
            }
            if report.protected_string_indices.contains(&index) {
                return Err(DexError::UnsafeRename(
                    "member name aliases an observable const-string or JNI literal".into(),
                ));
            }
            // The same string ID can also be referenced by a type_id; changing
            // it would mutate a class/proto signature outside the member plan.
            if unit.dex.types.iter().any(|ty| ty.descriptor_idx == index)
                || unit
                    .dex
                    .protos
                    .iter()
                    .any(|proto| proto.shorty_idx == index)
            {
                return Err(DexError::UnsafeRename(
                    "member name string ID aliases a type or prototype descriptor".into(),
                ));
            }
            let name = uses[0].0.name();
            let replacement = new_by_name.get(name).ok_or_else(|| {
                DexError::UnsafeRename("missing global member name assignment".into())
            })?;
            patches.insert(
                index,
                MemberPatch {
                    new: replacement.clone(),
                    symbols: uses.iter().map(|(_, _, label)| label.clone()).collect(),
                },
            );
        }
        result.patches.push(patches);
        result.skipped.push(skipped);
    }
    Ok(result)
}

/// Probe the linked planner's shared member-name criterion without
/// rewriting anything: reports the first member name one string ID
/// would have to carry as both renamed and untouched, or `None` when
/// the planner would not refuse on that criterion.
///
/// The probe mirrors `plan()` step for step — same compatibility
/// reports (with the allowlist, when one is given, exactly as
/// `rewrite_linked_classes` computes them), same definition table,
/// same virtual-family check, same generated-name assignment, same
/// per-unit usage walk in the same order — and answers `None`
/// whenever `plan()` would refuse for any *other* reason first (a
/// hierarchy or resolution error, a conflicting virtual family, an
/// unassignable generated name, a protected-string alias, a
/// type/shorty alias). The caller then lets the rewrite fail on its
/// own terms, exactly as before; only a genuine shared-name
/// collision disables renaming. The linked planner only runs when
/// the set has cross-DEX symbol references: the single-unit rename
/// pass skips a partially selected shared string instead of refusing,
/// so there is nothing to pre-check outside the linked path.
pub fn find_shared_member_name_collision(
    set: &MultiDexSet,
    config: &RenameConfig,
    allowlist: Option<&ReflectionAllowlist>,
    selected: &[Selection],
) -> Result<Option<SharedMemberCollision>> {
    if !set.has_cross_dex_symbol_references()? {
        return Ok(None);
    }
    let Ok(hierarchy) = DexHierarchy::build(set) else {
        return Ok(None);
    };
    let Ok(compatibility) = set
        .units
        .iter()
        .map(|unit| match allowlist {
            Some(allowlist) => CompatibilityAnalyzer::analyze_with_allowlist(&unit.dex, allowlist),
            None => CompatibilityAnalyzer::analyze(&unit.dex),
        })
        .collect::<Result<Vec<CompatibilityReport>>>()
    else {
        return Ok(None);
    };
    let Ok(defined) = collect_defined(set, config, &compatibility, selected, &hierarchy) else {
        return Ok(None);
    };
    if check_virtual_families(&defined.defined, &defined.virtual_defs, &hierarchy).is_err() {
        return Ok(None);
    }
    if generate_new_names(set, &defined.defined, config.seed).is_err() {
        return Ok(None);
    }
    for (unit, report) in set.units.iter().zip(&compatibility) {
        let Ok(usage) = collect_usage(unit, &defined.defined, &defined.inheritable, &hierarchy)
        else {
            return Ok(None);
        };
        for (index, uses) in usage {
            let wants_change = uses.iter().any(|(_, change, _)| *change);
            if !wants_change {
                continue;
            }
            if let (Some(renamed), Some(untouched)) = (
                uses.iter().find(|(_, change, _)| *change),
                uses.iter().find(|(_, change, _)| !*change),
            ) {
                let name = unit.dex.string(index).unwrap_or_default().to_owned();
                return Ok(Some(SharedMemberCollision {
                    name,
                    renamed: renamed.0.describe(),
                    untouched: untouched.0.describe(),
                }));
            }
            // `plan()` refuses here, before any later index, so a
            // shared name past this point is never the planner's
            // verdict either.
            if report.protected_string_indices.contains(&index) {
                return Ok(None);
            }
            if unit.dex.types.iter().any(|ty| ty.descriptor_idx == index)
                || unit
                    .dex
                    .protos
                    .iter()
                    .any(|proto| proto.shorty_idx == index)
            {
                return Ok(None);
            }
        }
    }
    Ok(None)
}

/// The planner's definition table: every defined method/field with
/// whether the rename config + selection would rename it, the
/// inheritable members, the virtual definitions (for the family
/// check) and the members that must stay untouched.
struct DefinedMembers {
    defined: BTreeMap<Member, bool>,
    inheritable: BTreeSet<Member>,
    virtual_defs: BTreeSet<Member>,
    protected: BTreeSet<Member>,
}

fn collect_defined(
    set: &MultiDexSet,
    config: &RenameConfig,
    compatibility: &[CompatibilityReport],
    selected: &[Selection],
    hierarchy: &DexHierarchy,
) -> Result<DefinedMembers> {
    let mut defined = BTreeMap::<Member, bool>::new();
    let mut inheritable = BTreeSet::<Member>::new();
    let mut virtual_defs = BTreeSet::<Member>::new();
    let mut protected = BTreeSet::<Member>::new();
    for ((unit, selection), report) in set.units.iter().zip(selected).zip(compatibility) {
        for class in &unit.dex.classes {
            let Some(data) = unit.dex.class_data.get(&class.class_idx) else {
                continue;
            };
            for encoded in &data.direct_methods {
                let method = unit.dex.methods.get(encoded.method_idx as usize).ok_or(
                    DexError::InvalidIndex {
                        kind: "method",
                        index: encoded.method_idx,
                    },
                )?;
                let key = method_key(&unit.dex, encoded.method_idx)?;
                let allowed = config.rename_methods
                    && selection.methods.contains(&encoded.method_idx)
                    && (encoded.access_flags & (ACC_STATIC | ACC_PRIVATE) != 0)
                    && (encoded.access_flags & ACC_NATIVE == 0)
                    && !is_contract_name(key.name())
                    && !report.protected_string_indices.contains(&method.name_idx);
                if defined.insert(key.clone(), allowed).is_some() {
                    return Err(DexError::UnsafeRename(
                        "duplicate defined method identity".into(),
                    ));
                }
                if encoded.access_flags & ACC_INHERITABLE != 0 {
                    inheritable.insert(key.clone());
                }
                if !allowed {
                    protected.insert(key);
                }
            }
            // Virtual/interface methods are eligible only in a closed local
            // superclass/interface graph. Unknown SDK contracts and Android
            // lifecycle/object overrides must retain their original names.
            for encoded in &data.virtual_methods {
                let method = unit.dex.methods.get(encoded.method_idx as usize).ok_or(
                    DexError::InvalidIndex {
                        kind: "method",
                        index: encoded.method_idx,
                    },
                )?;
                let key = method_key(&unit.dex, encoded.method_idx)?;
                let allowed = config.rename_methods
                    && selection.methods.contains(&encoded.method_idx)
                    && hierarchy.closed(key.owner())?
                    && !is_contract_name(key.name())
                    && !is_object_contract_name(key.name())
                    && encoded.access_flags & ACC_NATIVE == 0
                    && !report.protected_string_indices.contains(&method.name_idx);
                if defined.insert(key.clone(), allowed).is_some() {
                    return Err(DexError::UnsafeRename(
                        "duplicate virtual method identity".into(),
                    ));
                }
                virtual_defs.insert(key.clone());
                if encoded.access_flags & ACC_INHERITABLE != 0 {
                    inheritable.insert(key.clone());
                }
                if !allowed {
                    protected.insert(key);
                }
            }
            for encoded in data.static_fields.iter().chain(&data.instance_fields) {
                let field = unit.dex.fields.get(encoded.field_idx as usize).ok_or(
                    DexError::InvalidIndex {
                        kind: "field",
                        index: encoded.field_idx,
                    },
                )?;
                let key = field_key(&unit.dex, encoded.field_idx)?;
                let allowed = config.rename_fields
                    && selection.fields.contains(&encoded.field_idx)
                    && !is_contract_name(key.name())
                    && !report.protected_string_indices.contains(&field.name_idx);
                if defined.insert(key.clone(), allowed).is_some() {
                    return Err(DexError::UnsafeRename(
                        "duplicate defined field identity".into(),
                    ));
                }
                if encoded.access_flags & ACC_INHERITABLE != 0 {
                    inheritable.insert(key.clone());
                }
                if !allowed {
                    protected.insert(key);
                }
            }
        }
    }
    Ok(DefinedMembers {
        defined,
        inheritable,
        virtual_defs,
        protected,
    })
}

fn check_virtual_families(
    defined: &BTreeMap<Member, bool>,
    virtual_defs: &BTreeSet<Member>,
    hierarchy: &DexHierarchy,
) -> Result<()> {
    // Compare only methods sharing the same dispatch name and parameters.
    // Comparing every virtual method pair would be quadratic in the whole APK.
    let mut families = BTreeMap::<(String, String), Vec<&Member>>::new();
    for member in virtual_defs {
        if let Member::Method {
            name, signature, ..
        } = member
        {
            let args = signature
                .split_once(')')
                .map_or(signature.as_str(), |(a, _)| a);
            families
                .entry((name.clone(), args.to_owned()))
                .or_default()
                .push(member);
        }
    }
    for members in families.values() {
        for (index, left) in members.iter().enumerate() {
            for right in members.iter().skip(index + 1) {
                if !same_dispatch_shape(left, right)
                    || !hierarchy.connected(left.owner(), right.owner())
                {
                    continue;
                }
                if !same_virtual_slot(left, right) {
                    if defined.get(*left) == Some(&true) || defined.get(*right) == Some(&true) {
                        return Err(DexError::UnsafeRename(
                            "covariant virtual override requires complete bridge resolution".into(),
                        ));
                    }
                } else if defined.get(*left) != defined.get(*right) {
                    return Err(DexError::UnsafeRename(
                        "virtual/interface override family has inconsistent rename selection"
                            .into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn generate_new_names(
    set: &MultiDexSet,
    defined: &BTreeMap<Member, bool>,
    seed: u64,
) -> Result<BTreeMap<String, String>> {
    // All selected symbols with an original spelling receive the same stable
    // generated spelling. Different overloads and shared string IDs thus
    // cannot accidentally acquire different names.
    let requested = defined
        .iter()
        .filter_map(|(member, eligible)| (*eligible).then_some(member.name().to_owned()))
        .collect::<BTreeSet<_>>();
    let mut reserved = set
        .units
        .iter()
        .flat_map(|unit| unit.dex.strings.iter().map(|s| s.value.clone()))
        .collect::<BTreeSet<_>>();
    let mut new_by_name = BTreeMap::new();
    for old in requested {
        if !old.is_ascii() || old.is_empty() {
            return Err(DexError::UnsafeRename(
                "linked member names must be non-empty ASCII in the fixed-layout writer".into(),
            ));
        }
        let mut salt = 0_u64;
        let replacement = loop {
            let candidate = obfuscated_name(&old, seed, salt);
            if candidate != old && !reserved.contains(&candidate) {
                break candidate;
            }
            salt += 1;
            if salt > 10_000 {
                return Err(DexError::UnsafeRename(
                    "linked member name space exhausted".into(),
                ));
            }
        };
        reserved.insert(replacement.clone());
        new_by_name.insert(old, replacement);
    }
    Ok(new_by_name)
}

/// Method/field references grouped by member-name string index.
/// Each entry names the resolved identity, whether it wants a rename,
/// and the signature that binds it.
type UsageByName = BTreeMap<u32, Vec<(Member, bool, String)>>;

fn collect_usage(
    unit: &crate::multidex::DexUnit,
    defined: &BTreeMap<Member, bool>,
    inheritable: &BTreeSet<Member>,
    hierarchy: &DexHierarchy,
) -> Result<UsageByName> {
    let mut usage = UsageByName::new();
    for (index, method) in unit.dex.methods.iter().enumerate() {
        let key = method_key(&unit.dex, index as u32)?;
        let change = resolve_reference(&key, defined, inheritable, hierarchy)?;
        usage.entry(method.name_idx).or_default().push((
            key,
            change,
            format!("method-ref:{index}"),
        ));
    }
    for (index, field) in unit.dex.fields.iter().enumerate() {
        let key = field_key(&unit.dex, index as u32)?;
        let change = resolve_reference(&key, defined, inheritable, hierarchy)?;
        usage
            .entry(field.name_idx)
            .or_default()
            .push((key, change, format!("field-ref:{index}")));
    }
    Ok(usage)
}

// Round 11: shared with the single-unit rename gate in
// `transform.rs` — a virtual override of a java.lang.Object
// method keeps its name there too, for the same reason (the
// framework dispatches it under its original name).
pub(crate) fn is_object_contract_name(name: &str) -> bool {
    matches!(
        name,
        "toString"
            | "hashCode"
            | "equals"
            | "clone"
            | "finalize"
            | "getClass"
            | "notify"
            | "notifyAll"
            | "wait"
    )
}

fn same_dispatch_shape(first: &Member, second: &Member) -> bool {
    match (first, second) {
        (
            Member::Method {
                name: first_name,
                signature: first_signature,
                ..
            },
            Member::Method {
                name: second_name,
                signature: second_signature,
                ..
            },
        ) => {
            first_name == second_name
                && first_signature.split_once(')').map(|(args, _)| args)
                    == second_signature.split_once(')').map(|(args, _)| args)
        }
        _ => false,
    }
}

fn same_virtual_slot(first: &Member, second: &Member) -> bool {
    match (first, second) {
        (
            Member::Method {
                name: left_name,
                signature: left_signature,
                ..
            },
            Member::Method {
                name: right_name,
                signature: right_signature,
                ..
            },
        ) => left_name == right_name && left_signature == right_signature,
        _ => false,
    }
}

/// Exact defining owner wins; then nearest superclass; finally fully known
/// local interfaces. Ambiguous or conflicting interface bindings fail closed.
fn resolve_reference(
    member: &Member,
    defined: &BTreeMap<Member, bool>,
    inheritable: &BTreeSet<Member>,
    hierarchy: &DexHierarchy,
) -> Result<bool> {
    if let Some(mapped) = defined.get(member) {
        return Ok(*mapped);
    }
    for ancestor in hierarchy.parents(member.owner())? {
        let candidate = member.with_owner(&ancestor);
        if let Some(mapped) = defined.get(&candidate) {
            if *mapped && !inheritable.contains(&candidate) {
                return Err(DexError::UnsafeRename(
                    "inherited reference targets a non-inheritable method or field".into(),
                ));
            }
            return Ok(*mapped);
        }
    }
    let mut found = None;
    for interface in hierarchy.interfaces(member.owner())? {
        let candidate = member.with_owner(&interface);
        if let Some(mapped) = defined.get(&candidate) {
            if *mapped && !inheritable.contains(&candidate) {
                return Err(DexError::UnsafeRename(
                    "interface reference targets an inaccessible method or field".into(),
                ));
            }
            match found {
                Some(previous) if previous != *mapped => {
                    return Err(DexError::UnsafeRename(
                        "conflicting inherited interface method/field rename contracts".into(),
                    ));
                }
                _ => found = Some(*mapped),
            }
        }
    }
    if found == Some(true) && !hierarchy.closed(member.owner())? {
        return Err(DexError::UnsafeRename(
            "interface reference crosses an unresolved external contract".into(),
        ));
    }
    Ok(found.unwrap_or(false))
}

fn method_key(dex: &DexFile, index: u32) -> Result<Member> {
    let method = dex
        .methods
        .get(index as usize)
        .ok_or(DexError::InvalidIndex {
            kind: "method",
            index,
        })?;
    let proto = dex
        .protos
        .get(method.proto_idx as usize)
        .ok_or(DexError::InvalidIndex {
            kind: "proto",
            index: u32::from(method.proto_idx),
        })?;
    let mut signature = String::from("(");
    for parameter in &proto.parameters {
        signature.push_str(type_name(dex, u32::from(*parameter))?);
    }
    signature.push(')');
    signature.push_str(type_name(dex, proto.return_type_idx)?);
    Ok(Member::Method {
        owner: type_name(dex, u32::from(method.class_idx))?.to_owned(),
        name: dex
            .method_name(index)
            .ok_or(DexError::InvalidIndex {
                kind: "method name",
                index,
            })?
            .to_owned(),
        signature,
    })
}

fn field_key(dex: &DexFile, index: u32) -> Result<Member> {
    let field = dex
        .fields
        .get(index as usize)
        .ok_or(DexError::InvalidIndex {
            kind: "field",
            index,
        })?;
    Ok(Member::Field {
        owner: type_name(dex, u32::from(field.class_idx))?.to_owned(),
        name: dex
            .field_name(index)
            .ok_or(DexError::InvalidIndex {
                kind: "field name",
                index,
            })?
            .to_owned(),
        field_type: type_name(dex, u32::from(field.type_idx))?.to_owned(),
    })
}

fn type_name(dex: &DexFile, index: u32) -> Result<&str> {
    dex.type_descriptor(index).ok_or(DexError::InvalidIndex {
        kind: "type",
        index,
    })
}

fn obfuscated_name(original: &str, seed: u64, salt: u64) -> String {
    const FIRST: &[u8; 26] = b"abcdefghijklmnopqrstuvwxyz";
    const REST: &[u8; 37] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
    let mut state = seed ^ salt.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for byte in original.bytes() {
        state ^= u64::from(byte);
        state = state.wrapping_mul(0x100_0000_01b3);
    }
    let mut output = String::with_capacity(original.len());
    for index in 0..original.len() {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let hash = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let alphabet = if index == 0 {
            FIRST.as_slice()
        } else {
            REST.as_slice()
        };
        output.push(char::from(
            alphabet[(hash % alphabet.len() as u64) as usize],
        ));
    }
    output
}
