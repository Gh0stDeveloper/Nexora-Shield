//! String-flow analysis towards reflective call sites (round 7, R3).
//!
//! The compatibility detector only says "there is reflection"
//! (`CompatibilityAnalyzer::analyze`); it never says *what* is reflected.
//! This module follows the string values that flow into dynamic lookup
//! calls — `Class.forName`, `Class.getMethod` / `getDeclaredMethod`,
//! `getField` / `getDeclaredField`, `ClassLoader.loadClass`, `Proxy`
//! creation and `MethodHandles.Lookup.find*` — and builds the set of
//! symbols reachable by name. Those symbols are the reflection
//! allowlist: the rename planner must not rename them (and the strings
//! naming them must not be string-encoded), while everything else keeps
//! renaming.
//!
//! Phase F task 1 extends the same flow analysis to two more
//! name-driven lookups, with the same rules (a resolved name is
//! allowlisted; an unresolvable name blocks renaming only when it
//! could name a DEX symbol):
//!
//! * `Resources.getIdentifier(name, …)` — the name resolves a
//!   resource, not a DEX symbol, so its sites are recorded with
//!   kind `Resource` and never block DEX renaming; their literal
//!   values join the string-encoding exclusion via
//!   `naming_resource_names`, and the resource inventory (task 4)
//!   consumes them.
//! * Config-driven `Class.forName` — a name that arrives from a
//!   configuration accessor (`JSch.getConfig(...)` in the VPN: the
//!   class names come from JSch's config map, not from own code).
//!   Such a site resolves against the string table: the only classes
//!   it can name are the ones whose names appear as string literals
//!   in the DEX set (the config map is initialized from literals),
//!   so exactly those are allowlisted and renaming stays enabled.
//!   When no defined class name appears as a literal at all, the
//!   site stays blocking — fail closed.
//!
//! The analysis is intra-method, over the parsed DEX: a small abstract
//! interpretation over registers, with a block fixpoint (branch merges
//! demote a register to unknown) and `try` handler edges joined from
//! the pre-states of the covered instructions — `Class.forName` in a
//! `try`/`catch` is the idiomatic shape and must still resolve. Only
//! methods that actually invoke a dynamic lookup API are analyzed.
//!
//! What is tracked, in order of precision:
//!
//! * `const-string` literals, and simple `StringBuilder` / `StringBuffer`
//!   concatenations of literals (`append` of a literal, `<init>(String)`,
//!   `toString`, `String.concat`).
//! * `const-class` literals, so `getMethod` on a known receiver resolves
//!   to one owner instead of every class with that member name.
//! * Array literals built with `new-array` + `aput-object` or
//!   `filled-new-array` (proxy interfaces, constructor parameter types).
//! * A known literal *prefix* followed by an unknown rest: the symbols
//!   matching the prefix are allowlisted (the plan's §1.7.3
//!   prefix/pattern rule), and a prefix matching nothing is covered
//!   without disabling anything.
//!
//! What is not resolvable, and what happens to it:
//!
//! * A name built from a method parameter, a field, an array element, a
//!   decrypted/computed value, or a value read from assets, resources,
//!   or the network: the site is recorded with its provenance
//!   (`NameSource::Asset` for asset/resource reads, `Unresolved`
//!   otherwise) and the allowlist reports `rename_disabled`. That is the
//!   conservative tier: a name that could be *anything* can name any
//!   symbol in any DEX unit, so disabling rename for one DEX would be
//!   unsound — the whole set's rename is disabled and the report says
//!   so, instead of the old blanket gate rejection. Every other layer
//!   still runs.
//!
//! The analysis never invents a symbol: a resolved name only
//! allowlists a symbol actually *defined* in the DEX set. A name for a
//! framework class (`java.lang.String`) needs no entry — framework
//! symbols are never renamed.

use crate::compatibility::{is_dynamic_lookup_api, is_resource_lookup_api};
use crate::error::{DexError, Result};
use crate::model::{CodeItem, DexFile, Instruction, ReferenceKind};
use crate::multidex::MultiDexSet;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

/// A symbol reachable by name, and therefore not renameable.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReflectionSymbol {
    /// A class descriptor, e.g. `Lcom/test/Foo;`.
    Class(String),
    /// A method defined under `owner` with this name.
    Method { owner: String, name: String },
    /// A field defined under `owner` with this name.
    Field { owner: String, name: String },
}

impl ReflectionSymbol {
    /// Human-readable form for the transform report, e.g.
    /// `class Lcom/test/Foo;` or `method Lcom/test/Foo;->run`.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Class(descriptor) => format!("class {descriptor}"),
            Self::Method { owner, name } => format!("method {owner}->{name}"),
            Self::Field { owner, name } => format!("field {owner}->{name}"),
        }
    }
}

/// What kind of symbol a reflective call resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SiteKind {
    Class,
    Method,
    Field,
    Constructor,
    Proxy,
    /// `Resources.getIdentifier(name, …)`: the name resolves a
    /// resource, not a DEX symbol. Recorded so the string layer and
    /// the resource inventory know the literal; never a rename
    /// blocker on its own.
    Resource,
}

/// How the reflected name reached the call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameSource {
    /// One `const-string` literal.
    Literal,
    /// A concatenation of literals (`StringBuilder`, `String.concat`).
    Concatenation,
    /// A name taken from a tracked array literal.
    Array,
    /// A name read from assets, resources, or similar runtime input.
    Asset,
    /// A known literal prefix followed by an unknown rest.
    Prefix,
    /// A name read from a configuration accessor (`getConfig` and
    /// friends): the value is data-driven, but the candidate names
    /// are the class-name literals in the DEX string table.
    Config,
    /// No static information about the name at all.
    Unresolved,
}

impl fmt::Display for NameSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Literal => "literal",
            Self::Concatenation => "concatenation",
            Self::Array => "array",
            Self::Asset => "asset",
            Self::Prefix => "prefix",
            Self::Config => "config",
            Self::Unresolved => "unresolved",
        })
    }
}

/// Why a name value could not be resolved statically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnresolvedKind {
    /// A method parameter (or `this`).
    Parameter,
    /// A field load (`iget`/`sget`).
    FieldLoad,
    /// An array element that is not tracked.
    ArrayElement,
    /// Values that differ across control-flow predecessors.
    BranchMerge,
    /// A value read from assets, resources, or similar runtime input.
    AssetOrResource,
    /// A value read from a configuration accessor (`getConfig`).
    ConfigValue,
    /// A decrypted, decoded, or otherwise computed value.
    Computed,
    /// The result of an untracked invoke.
    InvokeResult,
    /// Anything else (unsupported opcode, caught exception, …).
    Other,
}

impl fmt::Display for UnresolvedKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Parameter => "method parameter",
            Self::FieldLoad => "field load",
            Self::ArrayElement => "array element",
            Self::BranchMerge => "control-flow merge",
            Self::AssetOrResource => "asset/resource read",
            Self::ConfigValue => "config value",
            Self::Computed => "decrypted/computed value",
            Self::InvokeResult => "invoke result",
            Self::Other => "untracked value",
        })
    }
}

/// One detected reflective call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflectionSite {
    /// Canonical DEX name, e.g. `classes2.dex`.
    pub dex_name: String,
    /// Index of the method holding the call, in its DEX's `method_ids`.
    pub method_idx: u32,
    /// Code-unit offset of the invoke instruction.
    pub offset: u32,
    /// The lookup API, e.g. `Ljava/lang/Class;->forName`.
    pub api: String,
    /// What the call resolves.
    pub kind: SiteKind,
    /// The resolved name string, when the flow analysis proved one.
    pub name: Option<String>,
    /// How the name reached the call.
    pub via: NameSource,
    /// Known literal prefix, when `via` is `Prefix`.
    pub prefix: Option<String>,
    /// Receiver class descriptor, when the receiver is a known class
    /// object (`const-class`, or a `forName`/`loadClass` result). It
    /// narrows a member lookup to one owner chain; `None` means the
    /// owner is unknown and every same-named member is allowlisted.
    pub owner: Option<String>,
    /// Literal string values that built the name (the literal itself,
    /// or every concatenation part). Used to keep those strings out of
    /// string encoding.
    pub literal_parts: Vec<String>,
    /// Defined symbols this site reaches, resolved against the DEX set.
    /// Empty before set-level resolution, and for sites that need no
    /// symbol (constructors, proxies, framework names).
    pub symbols: Vec<ReflectionSymbol>,
    /// Human-readable reason, when the name could not be resolved.
    pub unresolved_reason: Option<String>,
}

/// The reflection allowlist for a whole DEX set: every symbol reachable
/// by name, every detected site with how its name arrived, and whether
/// an unresolvable site forces rename off for the whole set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReflectionAllowlist {
    /// Symbols defined in the DEX set that a reflective call can name.
    pub symbols: BTreeSet<ReflectionSymbol>,
    /// Every detected reflective call site, in canonical DEX order.
    pub sites: Vec<ReflectionSite>,
    /// True when a site's name cannot be resolved even to a prefix:
    /// it could name any symbol in any unit, so no unit may rename.
    pub rename_disabled: bool,
    /// Which sites force `rename_disabled`, for the report.
    pub rename_disabled_reason: Option<String>,
}

impl ReflectionAllowlist {
    /// Analyze a whole DEX set: per-DEX string flow, then symbol
    /// resolution against the symbols actually defined in the set.
    /// A malformed method body degrades that method's sites to
    /// unresolvable (rename off); the analysis never fails.
    #[must_use]
    pub fn analyze_set(set: &MultiDexSet) -> Self {
        let mut sites = Vec::new();
        for unit in &set.units {
            sites.extend(analyze_dex(&unit.dex, &unit.name));
        }
        let mut allowlist = Self {
            symbols: BTreeSet::new(),
            sites,
            rename_disabled: false,
            rename_disabled_reason: None,
        };
        let defined = DefinedSymbols::collect(set);
        let mut blocking: Vec<String> = Vec::new();
        for site in &mut allowlist.sites {
            resolve_site(site, &defined, &mut allowlist.symbols, &mut blocking);
        }
        if !blocking.is_empty() {
            allowlist.rename_disabled = true;
            allowlist.rename_disabled_reason = Some(format!(
                "reflection name not statically resolvable in: {}",
                blocking.join("; ")
            ));
        }
        allowlist
    }

    /// Analyze one DEX unit: string flow only. Symbols stay empty;
    /// `analyze_set` fills them in against the whole set. A malformed
    /// method body degrades that method's sites to unresolvable
    /// (rename off); it never fails the analysis.
    #[must_use]
    pub fn analyze_dex(dex: &DexFile, dex_name: &str) -> Vec<ReflectionSite> {
        analyze_dex(dex, dex_name)
    }

    /// True when no reflective call site was detected at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sites.is_empty()
    }

    /// Short descriptions of the sites that force rename off, for the
    /// transform report and the preflight.
    #[must_use]
    pub fn unresolved_descriptions(&self) -> Vec<String> {
        self.sites
            .iter()
            .filter(|site| {
                matches!(site.via, NameSource::Asset | NameSource::Unresolved)
                    && !matches!(
                        site.kind,
                        SiteKind::Constructor | SiteKind::Proxy | SiteKind::Resource
                    )
            })
            .map(|site| {
                format!(
                    "{}: {} at method {} offset {} ({})",
                    site.dex_name,
                    site.api,
                    site.method_idx,
                    site.offset,
                    site.unresolved_reason
                        .as_deref()
                        .unwrap_or("unresolvable name")
                )
            })
            .collect()
    }

    /// Exact literal values that name allowlisted symbols: resolved
    /// names in every spelling (as written, descriptor, dotted) plus
    /// every concatenation part. The string-encoding layer excludes
    /// exactly these values.
    #[must_use]
    pub fn naming_exact_values(&self) -> BTreeSet<String> {
        let mut values = BTreeSet::new();
        for site in &self.sites {
            for part in &site.literal_parts {
                values.insert(part.clone());
            }
            if let Some(name) = &site.name {
                values.insert(name.clone());
                if let Some(descriptor) = normalize_class_name(name) {
                    values.insert(descriptor_to_dotted(&descriptor));
                    values.insert(descriptor);
                }
            }
        }
        values
    }

    /// Known literal prefixes of class names (`com.example.`), for
    /// prefix matching in the string-encoding layer. Member-name
    /// prefixes are not included: a two-letter member prefix would
    /// exclude unrelated literals.
    #[must_use]
    pub fn naming_class_prefixes(&self) -> BTreeSet<String> {
        self.sites
            .iter()
            .filter(|site| site.kind == SiteKind::Class && site.via == NameSource::Prefix)
            .filter_map(|site| site.prefix.clone())
            .filter(|prefix| prefix.contains('.') || prefix.contains('/'))
            .collect()
    }

    /// Resource names resolved by `getIdentifier` calls (literal
    /// names plus every concatenation part). The string-encoding
    /// layer excludes exactly these values, and the resource
    /// inventory (Phase F task 4) treats them as resources that must
    /// keep their names. Unresolved `getIdentifier` names contribute
    /// nothing here: a name the analysis cannot see cannot be
    /// allowlisted, and it blocks nothing — it names a resource, not
    /// a DEX symbol.
    #[must_use]
    pub fn naming_resource_names(&self) -> BTreeSet<String> {
        let mut values = BTreeSet::new();
        for site in &self.sites {
            if site.kind != SiteKind::Resource {
                continue;
            }
            for part in &site.literal_parts {
                values.insert(part.clone());
            }
            if let Some(name) = &site.name {
                values.insert(name.clone());
            }
        }
        values
    }
}

/// Symbols actually defined in the DEX set, for set-level resolution.
struct DefinedSymbols {
    classes: BTreeSet<String>,
    superclasses: BTreeMap<String, Option<String>>,
    members: BTreeSet<(String, SiteKind, String)>,
    /// Defined classes whose dotted name appears as a string literal
    /// in the DEX set (dotted name → descriptor). A config-driven
    /// `forName` can only name one of these: the config map is
    /// initialized from literals, so a class no literal names is
    /// unreachable through the config. Descriptor-form strings are
    /// excluded: every class's descriptor is in the string table as
    /// its type id, so they would match every class.
    string_class_names: BTreeMap<String, String>,
}

impl DefinedSymbols {
    fn collect(set: &MultiDexSet) -> Self {
        let mut classes = BTreeSet::new();
        let mut superclasses = BTreeMap::new();
        let mut members = BTreeSet::new();
        for unit in &set.units {
            for class in &unit.dex.classes {
                let Some(descriptor) = unit.dex.type_descriptor(class.class_idx) else {
                    continue;
                };
                classes.insert(descriptor.to_owned());
                let superclass = if class.superclass_idx == crate::model::NO_INDEX {
                    None
                } else {
                    unit.dex
                        .type_descriptor(class.superclass_idx)
                        .map(str::to_owned)
                };
                superclasses.insert(descriptor.to_owned(), superclass);
            }
            for data in unit.dex.class_data.values() {
                for encoded in data.direct_methods.iter().chain(&data.virtual_methods) {
                    let Some(method) = unit.dex.methods.get(encoded.method_idx as usize) else {
                        continue;
                    };
                    let (Some(owner), Some(name)) = (
                        unit.dex.type_descriptor(u32::from(method.class_idx)),
                        unit.dex.method_name(encoded.method_idx),
                    ) else {
                        continue;
                    };
                    members.insert((owner.to_owned(), SiteKind::Method, name.to_owned()));
                }
                for encoded in data.static_fields.iter().chain(&data.instance_fields) {
                    let Some(field) = unit.dex.fields.get(encoded.field_idx as usize) else {
                        continue;
                    };
                    let (Some(owner), Some(name)) = (
                        unit.dex.type_descriptor(u32::from(field.class_idx)),
                        unit.dex.field_name(encoded.field_idx),
                    ) else {
                        continue;
                    };
                    members.insert((owner.to_owned(), SiteKind::Field, name.to_owned()));
                }
            }
        }
        // Config-driven `forName` candidates: defined classes whose
        // dotted (or slash) name appears as a string literal in the
        // DEX set. Descriptor-form strings (`Lcom/foo/Bar;`) are
        // NOT candidates: every defined class's descriptor is in
        // the string table as its type id, so counting them would
        // allowlist every class and make the config arm vacuous —
        // a config value is a dotted class name, never a
        // descriptor (a `forName` on a descriptor fails at
        // runtime). Without this exclusion the JSch config case
        // allowlists all 22 own VPN classes instead of just the
        // JSch implementation classes its config can name.
        let mut string_class_names = BTreeMap::new();
        for unit in &set.units {
            for string in &unit.dex.strings {
                if string.value.starts_with('L') && string.value.ends_with(';') {
                    continue;
                }
                if let Some(descriptor) = normalize_class_name(&string.value) {
                    if classes.contains(&descriptor) {
                        string_class_names.insert(string.value.clone(), descriptor);
                    }
                }
            }
        }
        Self {
            classes,
            superclasses,
            members,
            string_class_names,
        }
    }

    /// Members named `name` of `kind` visible from `owner`: the owner
    /// itself, then its superclass chain while it stays inside the DEX
    /// set. An owner the set does not define contributes nothing — its
    /// members are framework members, never renamed.
    fn visible_members(&self, owner: &str, kind: SiteKind, name: &str) -> Vec<ReflectionSymbol> {
        let mut found = Vec::new();
        let mut current = owner;
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        loop {
            if !visited.insert(current) {
                break;
            }
            if self
                .members
                .contains(&(current.to_owned(), kind, name.to_owned()))
            {
                found.push(match kind {
                    SiteKind::Method => ReflectionSymbol::Method {
                        owner: current.to_owned(),
                        name: name.to_owned(),
                    },
                    SiteKind::Field => ReflectionSymbol::Field {
                        owner: current.to_owned(),
                        name: name.to_owned(),
                    },
                    _ => break,
                });
            }
            match self.superclasses.get(current) {
                Some(Some(superclass)) => current = superclass,
                _ => break,
            }
        }
        found
    }
}

/// Resolve one site's name against the defined symbols. Constructors
/// and proxies need no symbol: `<init>` is a contract name that is
/// never renamed, and proxy interfaces arrive as class objects, not
/// names.
fn resolve_site(
    site: &mut ReflectionSite,
    defined: &DefinedSymbols,
    symbols: &mut BTreeSet<ReflectionSymbol>,
    blocking: &mut Vec<String>,
) {
    match site.kind {
        // Constructors and proxies need no symbol, and a resource
        // name never names a DEX symbol: none of these block renaming.
        SiteKind::Constructor | SiteKind::Proxy | SiteKind::Resource => {}
        SiteKind::Class => {
            if let Some(name) = &site.name {
                if let Some(descriptor) = normalize_class_name(name) {
                    if defined.classes.contains(&descriptor) {
                        let symbol = ReflectionSymbol::Class(descriptor);
                        site.symbols.push(symbol.clone());
                        symbols.insert(symbol);
                    }
                }
            } else if site.via == NameSource::Prefix {
                if let Some(prefix) = &site.prefix {
                    for descriptor in &defined.classes {
                        if class_matches_prefix(descriptor, prefix) {
                            let symbol = ReflectionSymbol::Class(descriptor.clone());
                            site.symbols.push(symbol.clone());
                            symbols.insert(symbol);
                        }
                    }
                }
            } else if site.via == NameSource::Config {
                // Config-driven `forName` (JSch): the name is a config
                // value, so the only classes it can name are the
                // defined classes whose names appear as string
                // literals. Allowlist exactly those; the literal
                // parts carry the candidate names so the string layer
                // keeps them out of encoding too. When no defined
                // class name appears as a literal at all, nothing
                // bounds the name and the site stays blocking.
                if defined.string_class_names.is_empty() {
                    blocking.push(format!(
                        "{}: {} at method {} offset {} (config-driven name with no class-name literal in the DEX set)",
                        site.dex_name,
                        site.api,
                        site.method_idx,
                        site.offset,
                    ));
                } else {
                    for (dotted, descriptor) in &defined.string_class_names {
                        let symbol = ReflectionSymbol::Class(descriptor.clone());
                        site.symbols.push(symbol.clone());
                        symbols.insert(symbol);
                        site.literal_parts.push(dotted.clone());
                    }
                }
            } else {
                blocking.push(format!(
                    "{}: {} at method {} offset {} ({})",
                    site.dex_name,
                    site.api,
                    site.method_idx,
                    site.offset,
                    site.unresolved_reason
                        .as_deref()
                        .unwrap_or("unresolvable name")
                ));
            }
        }
        SiteKind::Method | SiteKind::Field => {
            if let Some(name) = &site.name {
                let found = match &site.owner {
                    Some(owner) => defined.visible_members(owner, site.kind, name),
                    None => defined
                        .members
                        .iter()
                        .filter(|(_, kind, member_name)| *kind == site.kind && member_name == name)
                        .filter_map(|(owner, kind, member_name)| {
                            member_symbol(*kind, owner, member_name)
                        })
                        .collect(),
                };
                for symbol in found {
                    site.symbols.push(symbol.clone());
                    symbols.insert(symbol);
                }
            } else if site.via == NameSource::Prefix {
                if let Some(prefix) = &site.prefix {
                    let found: Vec<ReflectionSymbol> = defined
                        .members
                        .iter()
                        .filter(|(owner, kind, member_name)| {
                            *kind == site.kind
                                && member_name.starts_with(prefix.as_str())
                                && match &site.owner {
                                    None => true,
                                    Some(wanted) => {
                                        owner == wanted
                                            || defined
                                                .visible_members(wanted, site.kind, member_name)
                                                .iter()
                                                .any(|symbol| match symbol {
                                                    ReflectionSymbol::Method {
                                                        owner: o, ..
                                                    }
                                                    | ReflectionSymbol::Field {
                                                        owner: o, ..
                                                    } => o == owner,
                                                    ReflectionSymbol::Class(_) => false,
                                                })
                                    }
                                }
                        })
                        .filter_map(|(owner, kind, member_name)| {
                            member_symbol(*kind, owner, member_name)
                        })
                        .collect();
                    for symbol in found {
                        site.symbols.push(symbol.clone());
                        symbols.insert(symbol);
                    }
                }
            } else {
                blocking.push(format!(
                    "{}: {} at method {} offset {} ({})",
                    site.dex_name,
                    site.api,
                    site.method_idx,
                    site.offset,
                    site.unresolved_reason
                        .as_deref()
                        .unwrap_or("unresolvable name")
                ));
            }
        }
    }
}

/// Build the allowlist symbol for a defined member, or `None` when the
/// kind is not a member kind (defensive: callers already filter by kind).
fn member_symbol(kind: SiteKind, owner: &str, name: &str) -> Option<ReflectionSymbol> {
    match kind {
        SiteKind::Method => Some(ReflectionSymbol::Method {
            owner: owner.to_owned(),
            name: name.to_owned(),
        }),
        SiteKind::Field => Some(ReflectionSymbol::Field {
            owner: owner.to_owned(),
            name: name.to_owned(),
        }),
        _ => None,
    }
}

/// Normalize a reflected class name to a descriptor: `L...;` and
/// slash forms pass through, dotted forms gain `L...;`. Array
/// components resolve to their element class. Primitive names and
/// malformed names resolve to nothing.
fn normalize_class_name(name: &str) -> Option<String> {
    let stripped = name.trim_start_matches('[');
    if matches!(
        stripped,
        "boolean" | "byte" | "char" | "double" | "float" | "int" | "long" | "short" | "void"
    ) {
        return None;
    }
    if stripped.starts_with('L') && stripped.ends_with(';') && valid_descriptor(stripped) {
        return Some(stripped.to_owned());
    }
    if stripped.contains('/')
        && !stripped.contains('.')
        && valid_descriptor(&format!("L{stripped};"))
    {
        return Some(format!("L{stripped};"));
    }
    if !stripped.is_empty()
        && stripped
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '$'))
        && !stripped.starts_with('.')
        && !stripped.ends_with('.')
        && !stripped.contains("..")
    {
        return Some(format!("L{};", stripped.replace('.', "/")));
    }
    None
}

fn valid_descriptor(descriptor: &str) -> bool {
    let Some(inner) = descriptor
        .strip_prefix('L')
        .and_then(|rest| rest.strip_suffix(';'))
    else {
        return false;
    };
    !inner.is_empty()
        && inner.split('/').all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
        })
}

fn descriptor_to_dotted(descriptor: &str) -> String {
    descriptor
        .strip_prefix('L')
        .and_then(|value| value.strip_suffix(';'))
        .unwrap_or(descriptor)
        .replace('/', ".")
}

fn class_matches_prefix(descriptor: &str, prefix: &str) -> bool {
    if let Some(rest) = prefix.strip_prefix('L') {
        descriptor.starts_with(&format!("L{rest}"))
    } else {
        descriptor_to_dotted(descriptor).starts_with(prefix)
    }
}

// ---------------------------------------------------------------------------
// String-flow abstract interpretation
// ---------------------------------------------------------------------------

/// An abstract string-ish value held in a register.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StrVal {
    /// A fully known string, with the string-table indices that built it.
    Literal {
        value: String,
        sources: BTreeSet<u32>,
    },
    /// A `StringBuilder` / `StringBuffer` under construction.
    Builder { parts: Vec<StrVal> },
    /// A `Class` object; `Some` when its descriptor is known.
    ClassObj { descriptor: Option<String> },
    /// An array under construction (`new-array` / `filled-new-array`).
    Array { elements: Vec<StrVal> },
    /// An integer; `Some` when its value is known (array indices,
    /// `append(int)` arguments).
    Num(Option<i64>),
    /// Anything the analysis cannot resolve, with its provenance.
    /// `prefix` keeps a known literal prefix of a partially-known
    /// value (e.g. a `StringBuilder` result whose tail is unknown):
    /// the prefix still allowlists the symbols it can name, instead
    /// of degrading the whole set to rename-off.
    Unknown {
        kind: UnresolvedKind,
        provenance: String,
        prefix: Option<String>,
    },
}

impl StrVal {
    fn unknown(kind: UnresolvedKind, provenance: impl Into<String>) -> Self {
        Self::Unknown {
            kind,
            provenance: provenance.into(),
            prefix: None,
        }
    }

    /// An unknown value that still starts with a known literal
    /// prefix (a partially-known `StringBuilder` / `String.concat`
    /// result). The prefix is what the allowlist matches on.
    fn unknown_with_prefix(
        kind: UnresolvedKind,
        provenance: impl Into<String>,
        prefix: Option<String>,
    ) -> Self {
        Self::Unknown {
            kind,
            provenance: provenance.into(),
            prefix,
        }
    }

    /// Resolve to a concrete string, or `None` when any part is unknown.
    /// Returns the string and every contributing string-table index.
    fn resolve_string(&self) -> Option<(String, BTreeSet<u32>)> {
        match self {
            Self::Literal { value, sources } => Some((value.clone(), sources.clone())),
            Self::Builder { parts } => {
                let mut value = String::new();
                let mut sources = BTreeSet::new();
                for part in parts {
                    let (text, part_sources) = part.resolve_string()?;
                    value.push_str(&text);
                    sources.extend(part_sources);
                }
                Some((value, sources))
            }
            _ => None,
        }
    }

    /// The known literal prefix of a partially-known value: the value
    /// itself for a literal, the leading literal parts of a builder,
    /// `None` otherwise.
    fn literal_prefix(&self) -> Option<String> {
        match self {
            Self::Literal { value, .. } => Some(value.clone()),
            Self::Builder { parts } => {
                let mut prefix = String::new();
                for part in parts {
                    match part {
                        Self::Literal { value, .. } => prefix.push_str(value),
                        _ => break,
                    }
                }
                if prefix.is_empty() {
                    None
                } else {
                    Some(prefix)
                }
            }
            Self::Unknown { prefix, .. } => prefix.clone(),
            _ => None,
        }
    }

    /// The provenance of the first unknown part, for the report.
    fn unknown_provenance(&self) -> Option<String> {
        match self {
            Self::Unknown { provenance, .. } => Some(provenance.clone()),
            Self::Builder { parts } => parts.iter().find_map(Self::unknown_provenance),
            Self::Array { elements } => elements.iter().find_map(Self::unknown_provenance),
            _ => None,
        }
    }

    fn unknown_kind(&self) -> Option<UnresolvedKind> {
        match self {
            Self::Unknown { kind, .. } => Some(*kind),
            Self::Builder { parts } => parts.iter().find_map(Self::unknown_kind),
            Self::Array { elements } => elements.iter().find_map(Self::unknown_kind),
            _ => None,
        }
    }
}

/// What a reflective lookup API needs from its arguments.
enum ReflectiveApi {
    /// `forName` / `loadClass`: the name is argument `name_arg`.
    ClassName { name_arg: usize },
    /// `getMethod` / `getField` / `Lookup.find*`: the name is argument
    /// `name_arg`, the receiver class object (when known) is argument
    /// `owner_arg`.
    MemberName {
        kind: SiteKind,
        name_arg: usize,
        owner_arg: Option<usize>,
    },
    /// `getConstructor` / `getDeclaredConstructor`: no name argument.
    Constructor,
    /// `Proxy.newProxyInstance`: interfaces arrive as class objects.
    Proxy,
    /// `Resources.getIdentifier`: the name is argument `name_arg`
    /// (receiver is argument 0); it resolves a resource, not a DEX
    /// symbol.
    ResourceName { name_arg: usize },
}

fn classify_reflective_api(owner: &str, name: &str) -> Option<ReflectiveApi> {
    match (owner, name) {
        ("Ljava/lang/Class;", "forName") => Some(ReflectiveApi::ClassName { name_arg: 0 }),
        ("Ljava/lang/Class;", "getMethod" | "getDeclaredMethod") => {
            Some(ReflectiveApi::MemberName {
                kind: SiteKind::Method,
                name_arg: 1,
                owner_arg: Some(0),
            })
        }
        ("Ljava/lang/Class;", "getField" | "getDeclaredField") => Some(ReflectiveApi::MemberName {
            kind: SiteKind::Field,
            name_arg: 1,
            owner_arg: Some(0),
        }),
        ("Ljava/lang/Class;", "getConstructor" | "getDeclaredConstructor") => {
            Some(ReflectiveApi::Constructor)
        }
        ("Ljava/lang/ClassLoader;", "loadClass" | "findClass") => {
            Some(ReflectiveApi::ClassName { name_arg: 1 })
        }
        ("Ljava/lang/reflect/Proxy;", "newProxyInstance") => Some(ReflectiveApi::Proxy),
        ("Landroid/content/res/Resources;", "getIdentifier") => {
            Some(ReflectiveApi::ResourceName { name_arg: 1 })
        }
        (
            "Ljava/lang/invoke/MethodHandles$Lookup;",
            "findVirtual" | "findStatic" | "findSpecial",
        ) => Some(ReflectiveApi::MemberName {
            kind: SiteKind::Method,
            name_arg: 2,
            owner_arg: Some(1),
        }),
        (
            "Ljava/lang/invoke/MethodHandles$Lookup;",
            "findGetter" | "findSetter" | "findStaticGetter" | "findStaticSetter",
        ) => Some(ReflectiveApi::MemberName {
            kind: SiteKind::Field,
            name_arg: 2,
            owner_arg: Some(1),
        }),
        _ => None,
    }
}

/// Classify an untracked invoke result by its owner, so the report can
/// tell an asset/resource read from a decryption from a plain call.
fn invoke_unknown_kind(owner: &str, name: &str) -> UnresolvedKind {
    if name == "getConfig" {
        // A configuration accessor (JSch's `JSch.getConfig(...)` in
        // the VPN): the returned value is a config value, and the
        // candidate class names are the literals in the DEX string
        // table — see the `Config` arm of `resolve_site`.
        return UnresolvedKind::ConfigValue;
    }
    if matches!(
        owner,
        "Landroid/content/res/AssetManager;"
            | "Landroid/content/res/Resources;"
            | "Landroid/content/ContentResolver;"
            | "Landroid/content/SharedPreferences;"
            | "Landroid/os/Bundle;"
            | "Landroid/content/Intent;"
            | "Ljava/util/Properties;"
    ) || owner.starts_with("Landroid/content/res/")
        || name == "getStringExtra"
    {
        UnresolvedKind::AssetOrResource
    } else if owner.contains("Cipher")
        || owner == "Landroid/util/Base64;"
        || owner == "Ljava/security/MessageDigest;"
        || matches!(name, "doFinal" | "decrypt" | "decode")
    {
        UnresolvedKind::Computed
    } else {
        UnresolvedKind::InvokeResult
    }
}

// --- Register decoding (Dalvik formats; see the AOSP bytecode table).
// `code.insns` holds the raw units; `instruction.offset` is the index
// of the first unit.

fn unit(code: &CodeItem, index: usize, offset: u32) -> Result<u16> {
    code.insns
        .get(index)
        .copied()
        .ok_or(DexError::InvalidInstruction {
            offset,
            reason: "truncated instruction".into(),
        })
}

/// The register an instruction writes, or `None` when it writes none.
fn dest_register(code: &CodeItem, insn: &Instruction) -> Result<Option<u16>> {
    let offset = insn.offset as usize;
    let first = unit(code, offset, insn.offset)?;
    let a4 = (first >> 8) & 0x0f;
    let a8 = first >> 8;
    // Arms group by destination-field width: a8 for 8-bit formats,
    // a4 for 4-bit formats (and a16 for the 22x/23x wide move, which
    // reads the whole next unit).
    let dest = match insn.opcode {
        0x01
        | 0x04
        | 0x07
        | 0x0a..=0x0d
        | 0x13..=0x1c
        | 0x1f
        | 0x22
        | 0x2d..=0x31
        | 0x44..=0x4a
        | 0x60..=0x66
        | 0x90..=0xaf
        | 0xd0..=0xe2
        | 0xfe
        | 0xff => Some(a8),
        0x02 | 0x03 | 0x05 | 0x06 | 0x08 | 0x09 => Some(unit(code, offset + 1, insn.offset)?),
        0x12 | 0x20 | 0x21 | 0x23 | 0x52..=0x58 | 0x7b..=0x8f | 0xb0..=0xcf => Some(a4),
        _ => None,
    };
    Ok(dest)
}

/// The registers an instruction reads, in argument order.
fn source_registers(code: &CodeItem, insn: &Instruction) -> Result<Vec<u16>> {
    let offset = insn.offset as usize;
    let first = unit(code, offset, insn.offset)?;
    let a4 = (first >> 8) & 0x0f;
    let b4 = (first >> 12) & 0x0f;
    let a8 = first >> 8;
    let second = || unit(code, offset + 1, insn.offset);
    let sources = match insn.opcode {
        0x01 | 0x04 | 0x07 | 0x20 | 0x21 | 0x23 | 0x52..=0x58 | 0x7b..=0x8f => vec![b4],
        0x02 | 0x03 | 0x05 | 0x06 | 0x08 | 0x09 | 0xd0..=0xe2 => vec![second()?],
        0x0f..=0x11
        | 0x1d
        | 0x1e
        | 0x1f
        | 0x26
        | 0x27
        | 0x2b
        | 0x2c
        | 0x38..=0x3d
        | 0x67..=0x6d => {
            vec![a8]
        }
        0x24 | 0x6e..=0x72 | 0xfa | 0xfc => invoke_35c_registers(code, insn.offset)?,
        0x25 | 0x74..=0x78 | 0xfb | 0xfd => invoke_range_registers(code, insn.offset)?,
        0x2d..=0x31 | 0x44..=0x4a | 0x90..=0xaf => {
            let units = second()?;
            vec![units & 0x00ff, units >> 8]
        }
        0x32..=0x37 | 0x59..=0x5f | 0xb0..=0xcf => vec![a4, b4],
        0x4b..=0x51 => {
            let units = second()?;
            vec![a8, units & 0x00ff, units >> 8]
        }
        _ => Vec::new(),
    };
    Ok(sources)
}

fn invoke_35c_registers(code: &CodeItem, offset: u32) -> Result<Vec<u16>> {
    let at = offset as usize;
    let first = unit(code, at, offset)?;
    let count = usize::from((first >> 12) & 0x0f);
    if count > 5 {
        return Err(DexError::InvalidInstruction {
            offset,
            reason: format!("35c register count {count} exceeds 5"),
        });
    }
    let third = unit(code, at + 2, offset)?;
    let registers = [
        third & 0x000f,
        (third >> 4) & 0x000f,
        (third >> 8) & 0x000f,
        (third >> 12) & 0x000f,
        (first >> 8) & 0x000f,
    ];
    Ok(registers[..count].to_vec())
}

fn invoke_range_registers(code: &CodeItem, offset: u32) -> Result<Vec<u16>> {
    let at = offset as usize;
    let first = unit(code, at, offset)?;
    let count = usize::from(first >> 8);
    let start = unit(code, at + 2, offset)?;
    let end = u32::from(start)
        .checked_add(count as u32)
        .ok_or(DexError::InvalidInstruction {
            offset,
            reason: "range register overflow".into(),
        })?;
    if end > u32::from(u16::MAX) + 1 {
        return Err(DexError::InvalidInstruction {
            offset,
            reason: "range register exceeds u16".into(),
        });
    }
    Ok((0..count).map(|delta| start + delta as u16).collect())
}

/// Resolve a method reference to (owner descriptor, name).
fn method_reference(dex: &DexFile, insn: &Instruction) -> Option<(String, String)> {
    let (ReferenceKind::Method, index) = insn.reference? else {
        return None;
    };
    let method = dex.methods.get(index as usize)?;
    let owner = dex.type_descriptor(u32::from(method.class_idx))?;
    let name = dex.method_name(index)?;
    Some((owner.to_owned(), name.to_owned()))
}

fn type_reference(dex: &DexFile, insn: &Instruction) -> Option<String> {
    let (ReferenceKind::Type, index) = insn.reference? else {
        return None;
    };
    dex.type_descriptor(index).map(str::to_owned)
}

fn get_register(state: &[StrVal], register: u16) -> StrVal {
    state
        .get(usize::from(register))
        .cloned()
        .unwrap_or_else(|| StrVal::unknown(UnresolvedKind::Other, "register out of range"))
}

fn set_register(state: &mut [StrVal], register: u16, value: StrVal) {
    if let Some(slot) = state.get_mut(usize::from(register)) {
        *slot = value;
    }
}

/// Record one reflective call site from the current register state.
#[allow(clippy::too_many_arguments)]
fn record_site(
    dex: &DexFile,
    dex_name: &str,
    method_idx: u32,
    insn: &Instruction,
    owner: &str,
    name: &str,
    api: &ReflectiveApi,
    args: &[u16],
    state: &[StrVal],
    sites: &mut Vec<ReflectionSite>,
) {
    let (kind, name_value, receiver) = match api {
        ReflectiveApi::ClassName { name_arg } => (
            SiteKind::Class,
            args.get(*name_arg).map(|reg| get_register(state, *reg)),
            None,
        ),
        ReflectiveApi::ResourceName { name_arg } => (
            SiteKind::Resource,
            args.get(*name_arg).map(|reg| get_register(state, *reg)),
            None,
        ),
        ReflectiveApi::MemberName {
            kind,
            name_arg,
            owner_arg,
        } => (
            *kind,
            args.get(*name_arg).map(|reg| get_register(state, *reg)),
            owner_arg.and_then(|index| args.get(index)).map(|reg| {
                let value = get_register(state, *reg);
                match value {
                    StrVal::ClassObj { descriptor } => descriptor,
                    _ => None,
                }
            }),
        ),
        ReflectiveApi::Constructor => (SiteKind::Constructor, None, None),
        ReflectiveApi::Proxy => (SiteKind::Proxy, None, None),
    };
    // Constructors and proxies carry no name: `<init>` is never
    // renamed and proxy interfaces arrive as class objects.
    if matches!(kind, SiteKind::Constructor | SiteKind::Proxy) {
        sites.push(ReflectionSite {
            dex_name: dex_name.to_owned(),
            method_idx,
            offset: insn.offset,
            api: format!("{owner}->{name}"),
            kind,
            name: None,
            via: NameSource::Literal,
            prefix: None,
            owner: receiver.flatten(),
            literal_parts: Vec::new(),
            symbols: Vec::new(),
            unresolved_reason: None,
        });
        return;
    }
    let Some(value) = name_value else {
        sites.push(unresolved_site(
            dex_name,
            method_idx,
            insn,
            owner,
            name,
            kind,
            receiver.flatten(),
            "reflective call without a name argument register",
        ));
        return;
    };
    if let Some((resolved, sources)) = value.resolve_string() {
        let literal_parts: Vec<String> = sources
            .iter()
            .filter_map(|index| dex.string(*index).map(str::to_owned))
            .collect();
        let via = if literal_parts.len() <= 1 && sources.len() <= 1 {
            NameSource::Literal
        } else {
            NameSource::Concatenation
        };
        sites.push(ReflectionSite {
            dex_name: dex_name.to_owned(),
            method_idx,
            offset: insn.offset,
            api: format!("{owner}->{name}"),
            kind,
            name: Some(resolved),
            via,
            prefix: None,
            owner: receiver.flatten(),
            literal_parts,
            symbols: Vec::new(),
            unresolved_reason: None,
        });
        return;
    }
    if let Some(prefix) = value.literal_prefix() {
        sites.push(ReflectionSite {
            dex_name: dex_name.to_owned(),
            method_idx,
            offset: insn.offset,
            api: format!("{owner}->{name}"),
            kind,
            name: None,
            via: NameSource::Prefix,
            prefix: Some(prefix),
            owner: receiver.flatten(),
            literal_parts: value
                .resolve_string()
                .map_or_else(Vec::new, |(_, sources)| {
                    sources
                        .iter()
                        .filter_map(|index| dex.string(*index).map(str::to_owned))
                        .collect()
                }),
            symbols: Vec::new(),
            unresolved_reason: value.unknown_provenance(),
        });
        return;
    }
    let (via, reason) = match value.unknown_kind() {
        Some(UnresolvedKind::AssetOrResource) => (
            NameSource::Asset,
            value
                .unknown_provenance()
                .unwrap_or_else(|| "name read from assets/resources".to_owned()),
        ),
        Some(UnresolvedKind::ConfigValue) => (
            NameSource::Config,
            value
                .unknown_provenance()
                .unwrap_or_else(|| "name read from a configuration accessor".to_owned()),
        ),
        _ => (
            NameSource::Unresolved,
            value
                .unknown_provenance()
                .unwrap_or_else(|| "name has no statically known value".to_owned()),
        ),
    };
    sites.push(ReflectionSite {
        dex_name: dex_name.to_owned(),
        method_idx,
        offset: insn.offset,
        api: format!("{owner}->{name}"),
        kind,
        name: None,
        via,
        prefix: None,
        owner: receiver.flatten(),
        literal_parts: Vec::new(),
        symbols: Vec::new(),
        unresolved_reason: Some(reason),
    });
}

#[allow(clippy::too_many_arguments)]
fn unresolved_site(
    dex_name: &str,
    method_idx: u32,
    insn: &Instruction,
    owner: &str,
    name: &str,
    kind: SiteKind,
    receiver: Option<String>,
    reason: &str,
) -> ReflectionSite {
    ReflectionSite {
        dex_name: dex_name.to_owned(),
        method_idx,
        offset: insn.offset,
        api: format!("{owner}->{name}"),
        kind,
        name: None,
        via: NameSource::Unresolved,
        prefix: None,
        owner: receiver,
        literal_parts: Vec::new(),
        symbols: Vec::new(),
        unresolved_reason: Some(reason.to_owned()),
    }
}

/// Apply one instruction to the abstract state. `pending` carries an
/// invoke's result for the immediately following `move-result`.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn apply_transfer(
    dex: &DexFile,
    code: &CodeItem,
    insn: &Instruction,
    state: &mut [StrVal],
    pending: &mut Option<StrVal>,
    sites: &mut Vec<ReflectionSite>,
    method_idx: u32,
    dex_name: &str,
) -> Result<()> {
    let opcode = insn.opcode;
    // Every non-`move-result` instruction consumes the pending result:
    // in valid DEX a `move-result` immediately follows its invoke.
    if !matches!(opcode, 0x0a..=0x0c) {
        *pending = None;
    }
    match opcode {
        0x1a | 0x1b => {
            let Some((ReferenceKind::String, index)) = insn.reference else {
                return Err(DexError::InvalidInstruction {
                    offset: insn.offset,
                    reason: "const-string without a string reference".into(),
                });
            };
            let value = dex.string(index).ok_or(DexError::InvalidIndex {
                kind: "string",
                index,
            })?;
            if let Some(dest) = dest_register(code, insn)? {
                set_register(
                    state,
                    dest,
                    StrVal::Literal {
                        value: value.to_owned(),
                        sources: BTreeSet::from([index]),
                    },
                );
            }
        }
        0x1c => {
            if let Some(dest) = dest_register(code, insn)? {
                let descriptor = type_reference(dex, insn);
                set_register(state, dest, StrVal::ClassObj { descriptor });
            }
        }
        0x12 => {
            let first = unit(code, insn.offset as usize, insn.offset)?;
            // The 4-bit literal lives in bits 12-15, sign-extended.
            let raw = i32::from((first >> 12) & 0x0f);
            let literal = if raw & 0x08 != 0 { raw - 16 } else { raw };
            if let Some(dest) = dest_register(code, insn)? {
                set_register(state, dest, StrVal::Num(Some(i64::from(literal))));
            }
        }
        0x13 | 0x16 => {
            let raw = unit(code, insn.offset as usize + 1, insn.offset)?;
            if let Some(dest) = dest_register(code, insn)? {
                set_register(
                    state,
                    dest,
                    StrVal::Num(Some(i64::from(i16::from_le_bytes(raw.to_le_bytes())))),
                );
            }
        }
        0x14 | 0x17 => {
            let low = unit(code, insn.offset as usize + 1, insn.offset)?;
            let high = unit(code, insn.offset as usize + 2, insn.offset)?;
            let raw = u32::from(low) | (u32::from(high) << 16);
            if let Some(dest) = dest_register(code, insn)? {
                set_register(
                    state,
                    dest,
                    StrVal::Num(Some(i64::from(i32::from_le_bytes(raw.to_le_bytes())))),
                );
            }
        }
        0x15 | 0x19 => {
            let raw = unit(code, insn.offset as usize + 1, insn.offset)?;
            if let Some(dest) = dest_register(code, insn)? {
                let shifted = u32::from(raw) << 16;
                set_register(
                    state,
                    dest,
                    StrVal::Num(Some(i64::from(i32::from_le_bytes(shifted.to_le_bytes())))),
                );
            }
        }
        0x01..=0x09 => {
            let sources = source_registers(code, insn)?;
            if let (Some(dest), Some(source)) = (dest_register(code, insn)?, sources.first()) {
                let value = get_register(state, *source);
                set_register(state, dest, value);
            }
        }
        0x0a
        | 0x0b
        | 0x18
        | 0x20
        | 0x21
        | 0x2d..=0x31
        | 0x7b..=0x8f
        | 0x90..=0xaf
        | 0xb0..=0xcf
        | 0xd0..=0xe2 => {
            if let Some(dest) = dest_register(code, insn)? {
                set_register(state, dest, StrVal::Num(None));
            }
        }
        0x0c => {
            if let Some(dest) = dest_register(code, insn)? {
                let value = pending.take().unwrap_or_else(|| {
                    StrVal::unknown(UnresolvedKind::InvokeResult, "move-result without invoke")
                });
                set_register(state, dest, value);
            }
        }
        0x0d => {
            if let Some(dest) = dest_register(code, insn)? {
                set_register(
                    state,
                    dest,
                    StrVal::unknown(UnresolvedKind::Other, "caught exception"),
                );
            }
        }
        0x1f => { /* check-cast keeps the value */ }
        0x22 => {
            if let Some(dest) = dest_register(code, insn)? {
                let value = match type_reference(dex, insn).as_deref() {
                    Some("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;") => {
                        StrVal::Builder { parts: Vec::new() }
                    }
                    _ => StrVal::unknown(UnresolvedKind::Other, "new instance"),
                };
                set_register(state, dest, value);
            }
        }
        0x23 => {
            let sources = source_registers(code, insn)?;
            let size = sources
                .first()
                .map_or(StrVal::Num(None), |reg| get_register(state, *reg));
            let elements = match &size {
                StrVal::Num(Some(count)) if *count >= 0 && *count <= 256 => {
                    vec![
                        StrVal::unknown(UnresolvedKind::ArrayElement, "new array element",);
                        usize::try_from(*count).unwrap_or(0)
                    ]
                }
                _ => Vec::new(),
            };
            if let Some(dest) = dest_register(code, insn)? {
                let is_reference_array =
                    type_reference(dex, insn).is_some_and(|descriptor| descriptor.starts_with('['));
                set_register(
                    state,
                    dest,
                    if is_reference_array {
                        StrVal::Array { elements }
                    } else {
                        StrVal::unknown(UnresolvedKind::Other, "primitive array")
                    },
                );
            }
        }
        0x24 | 0x25 => {
            let args = source_registers(code, insn)?;
            let elements = args.iter().map(|reg| get_register(state, *reg)).collect();
            *pending = Some(StrVal::Array { elements });
        }
        0x44..=0x4a => {
            if opcode == 0x46 {
                let sources = source_registers(code, insn)?;
                let value = match (sources.first(), sources.get(1)) {
                    (Some(array_reg), Some(index_reg)) => {
                        match (
                            get_register(state, *array_reg),
                            get_register(state, *index_reg),
                        ) {
                            (StrVal::Array { elements }, StrVal::Num(Some(index)))
                                if index >= 0
                                    && usize::try_from(index).is_ok_and(|i| i < elements.len()) =>
                            {
                                elements[usize::try_from(index).unwrap_or(0)].clone()
                            }
                            _ => StrVal::unknown(UnresolvedKind::ArrayElement, "array element"),
                        }
                    }
                    _ => StrVal::unknown(UnresolvedKind::ArrayElement, "array element"),
                };
                if let Some(dest) = dest_register(code, insn)? {
                    set_register(state, dest, value);
                }
            } else if let Some(dest) = dest_register(code, insn)? {
                set_register(state, dest, StrVal::Num(None));
            }
        }
        0x4b..=0x51 => {
            if opcode == 0x4d {
                let sources = source_registers(code, insn)?;
                if let (Some(value_reg), Some(array_reg), Some(index_reg)) =
                    (sources.first(), sources.get(1), sources.get(2))
                {
                    let value = get_register(state, *value_reg);
                    let array = get_register(state, *array_reg);
                    let index = get_register(state, *index_reg);
                    let updated = match (array, index) {
                        (StrVal::Array { mut elements }, StrVal::Num(Some(index)))
                            if (0..=1024).contains(&index) =>
                        {
                            let at = usize::try_from(index).unwrap_or(0);
                            while elements.len() <= at {
                                elements.push(StrVal::unknown(
                                    UnresolvedKind::ArrayElement,
                                    "array element",
                                ));
                            }
                            elements[at] = value;
                            StrVal::Array { elements }
                        }
                        (StrVal::Array { .. }, _) => StrVal::unknown(
                            UnresolvedKind::ArrayElement,
                            "array store at unknown index",
                        ),
                        (other, _) => other,
                    };
                    set_register(state, *array_reg, updated);
                }
            }
        }
        0x52..=0x58 => {
            if opcode == 0x54 {
                if let Some(dest) = dest_register(code, insn)? {
                    set_register(
                        state,
                        dest,
                        StrVal::unknown(UnresolvedKind::FieldLoad, "field load"),
                    );
                }
            } else if let Some(dest) = dest_register(code, insn)? {
                set_register(state, dest, StrVal::Num(None));
            }
        }
        0x60..=0x66 => {
            if opcode == 0x62 {
                if let Some(dest) = dest_register(code, insn)? {
                    set_register(
                        state,
                        dest,
                        StrVal::unknown(UnresolvedKind::FieldLoad, "field load"),
                    );
                }
            } else if let Some(dest) = dest_register(code, insn)? {
                set_register(state, dest, StrVal::Num(None));
            }
        }
        0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb | 0xfc | 0xfd => {
            let args = source_registers(code, insn)?;
            let Some((owner, name)) = method_reference(dex, insn) else {
                *pending = Some(StrVal::unknown(
                    UnresolvedKind::InvokeResult,
                    "invoke-custom result",
                ));
                return Ok(());
            };
            if let Some(api) = classify_reflective_api(&owner, &name) {
                record_site(
                    dex, dex_name, method_idx, insn, &owner, &name, &api, &args, state, sites,
                );
                *pending = Some(match &api {
                    ReflectiveApi::ClassName { name_arg } => {
                        let descriptor = args
                            .get(*name_arg)
                            .and_then(|reg| get_register(state, *reg).resolve_string())
                            .and_then(|(name, _)| normalize_class_name(&name));
                        StrVal::ClassObj { descriptor }
                    }
                    _ => StrVal::unknown(UnresolvedKind::InvokeResult, "reflective object result"),
                });
                return Ok(());
            }
            *pending = Some(invoke_result(state, &args, &owner, &name));
        }
        _ => {
            if let Some(dest) = dest_register(code, insn)? {
                set_register(
                    state,
                    dest,
                    StrVal::unknown(
                        UnresolvedKind::Other,
                        format!("unsupported opcode 0x{opcode:02x}"),
                    ),
                );
            }
        }
    }
    Ok(())
}

/// The result value of a non-reflective invoke, by owner/name.
/// `StringBuilder`/`StringBuffer` calls also update the receiver
/// register in place: `append` and `<init>` mutate the builder, so the
/// register must see the new parts, not just the pending result.
fn invoke_result(state: &mut [StrVal], args: &[u16], owner: &str, name: &str) -> StrVal {
    match (owner, name) {
        ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "<init>") => {
            let Some(receiver_reg) = args.first() else {
                return StrVal::unknown(UnresolvedKind::InvokeResult, "builder init");
            };
            let initial = args.get(1).map(|reg| get_register(state, *reg));
            // `<init>(int)` takes a capacity, not content: only a
            // string-ish argument seeds the builder.
            let built = match initial {
                Some(StrVal::Num(_)) | None => StrVal::Builder { parts: Vec::new() },
                Some(part) => StrVal::Builder { parts: vec![part] },
            };
            set_register(state, *receiver_reg, built.clone());
            built
        }
        ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "append") => {
            let Some(receiver_reg) = args.first() else {
                return StrVal::unknown(UnresolvedKind::InvokeResult, "append without receiver");
            };
            let StrVal::Builder { mut parts } = get_register(state, *receiver_reg) else {
                return StrVal::unknown(UnresolvedKind::InvokeResult, "append on unknown value");
            };
            let part = args.get(1).map(|reg| get_register(state, *reg));
            match part {
                Some(StrVal::Builder { parts: other }) => parts.extend(other),
                Some(StrVal::Num(Some(number))) => parts.push(StrVal::Literal {
                    value: number.to_string(),
                    sources: BTreeSet::new(),
                }),
                Some(part) => parts.push(part),
                None => {}
            }
            let built = StrVal::Builder { parts };
            set_register(state, *receiver_reg, built.clone());
            built
        }
        ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "toString") => {
            let Some(receiver_reg) = args.first() else {
                return StrVal::unknown(UnresolvedKind::InvokeResult, "toString without receiver");
            };
            match get_register(state, *receiver_reg) {
                StrVal::Builder { parts } => {
                    let built = StrVal::Builder { parts };
                    match built.resolve_string() {
                        Some((value, sources)) => StrVal::Literal { value, sources },
                        None => StrVal::unknown_with_prefix(
                            built.unknown_kind().unwrap_or(UnresolvedKind::Other),
                            built
                                .unknown_provenance()
                                .unwrap_or_else(|| "builder with unknown parts".to_owned()),
                            built.literal_prefix(),
                        ),
                    }
                }
                other => other,
            }
        }
        ("Ljava/lang/String;", "concat") => {
            let receiver = args.first().map(|reg| get_register(state, *reg));
            let arg = args.get(1).map(|reg| get_register(state, *reg));
            match (receiver, arg) {
                (Some(first), Some(second)) => {
                    match (first.resolve_string(), second.resolve_string()) {
                        (Some((a, mut sources)), Some((b, other))) => {
                            sources.extend(other);
                            StrVal::Literal {
                                value: format!("{a}{b}"),
                                sources,
                            }
                        }
                        _ => StrVal::unknown_with_prefix(
                            UnresolvedKind::Other,
                            "String.concat with unknown part",
                            first.literal_prefix(),
                        ),
                    }
                }
                _ => StrVal::unknown(UnresolvedKind::InvokeResult, "concat without arguments"),
            }
        }
        _ => {
            let kind = invoke_unknown_kind(owner, name);
            StrVal::unknown(kind, format!("{owner}->{name}"))
        }
    }
}

/// Meet two abstract states register-wise: a register keeps its value
/// only when both sides agree; anything else becomes an unknown from
/// a control-flow merge.
fn meet_states(left: &[StrVal], right: &[StrVal]) -> Vec<StrVal> {
    left.iter()
        .zip(right.iter())
        .map(|(a, b)| {
            if a == b {
                a.clone()
            } else {
                StrVal::unknown(UnresolvedKind::BranchMerge, "control-flow merge")
            }
        })
        .collect()
}

/// Meet `incoming` into `existing` in place; true when it changed.
fn meet_into(existing: &mut [StrVal], incoming: &[StrVal]) -> bool {
    let mut changed = false;
    for (slot, value) in existing.iter_mut().zip(incoming.iter()) {
        if slot != value {
            *slot = StrVal::unknown(UnresolvedKind::BranchMerge, "control-flow merge");
            changed = true;
        }
    }
    changed
}

/// One basic block: instructions from a leader up to and including its
/// terminator (or up to the next leader).
struct Block {
    /// Indices into the filtered (non-pseudo) instruction list.
    insns: Vec<usize>,
    successors: Vec<u32>,
}

/// Analyze one method's code with a block fixpoint. Returns the sites
/// found and whether the analysis completed (`false` when the block
/// budget ran out: the caller degrades those sites to unresolvable).
#[allow(clippy::too_many_lines)]
fn analyze_method(
    dex: &DexFile,
    dex_name: &str,
    method_idx: u32,
    code: &CodeItem,
) -> (Vec<ReflectionSite>, bool) {
    let mut sites = Vec::new();
    let instructions: Vec<&Instruction> = code
        .instructions
        .iter()
        .filter(|insn| insn.pseudo.is_none())
        .collect();
    if instructions.is_empty() {
        return (sites, true);
    }
    // Methods with absurdly large bodies are not analyzed precisely:
    // degrading them is conservative and bounds the analysis cost.
    if instructions.len() > 100_000 {
        return (sites, false);
    }
    let index_by_offset: BTreeMap<u32, usize> = instructions
        .iter()
        .enumerate()
        .map(|(index, insn)| (insn.offset, index))
        .collect();
    let mut leaders: BTreeSet<u32> = BTreeSet::from([0]);
    for (index, insn) in instructions.iter().enumerate() {
        for target in &insn.branch_targets {
            leaders.insert(*target);
        }
        if !insn.falls_through() || !insn.branch_targets.is_empty() {
            if let Some(next) = instructions.get(index + 1) {
                leaders.insert(next.offset);
            }
        }
    }
    for handler in &code.handlers {
        for (_, address) in &handler.typed_handlers {
            leaders.insert(*address);
        }
        if let Some(address) = handler.catch_all_addr {
            leaders.insert(address);
        }
    }
    let mut blocks: BTreeMap<u32, Block> = BTreeMap::new();
    for leader in &leaders {
        let Some(&start_index) = index_by_offset.get(leader) else {
            continue;
        };
        let mut insns = Vec::new();
        let mut end = start_index;
        while end < instructions.len() {
            let insn = instructions[end];
            insns.push(end);
            end += 1;
            if !insn.falls_through() || !insn.branch_targets.is_empty() {
                break;
            }
            if end < instructions.len() && leaders.contains(&instructions[end].offset) {
                break;
            }
        }
        let last = instructions[*insns.last().unwrap_or(&start_index)];
        let mut successors: Vec<u32> = last.branch_targets.clone();
        if last.falls_through() {
            if let Some(next) = instructions.get(end) {
                successors.push(next.offset);
            }
        }
        successors.sort_unstable();
        successors.dedup();
        blocks.insert(*leader, Block { insns, successors });
    }
    let registers = usize::from(code.registers_size);
    let initial: Vec<StrVal> = (0..registers)
        .map(|_| StrVal::unknown(UnresolvedKind::Parameter, "method parameter"))
        .collect();
    let mut entry: BTreeMap<u32, Vec<StrVal>> = BTreeMap::from([(0, initial)]);
    let mut pre_states: BTreeMap<u32, Vec<StrVal>> = BTreeMap::new();
    let mut worklist: VecDeque<u32> = VecDeque::from([0]);
    let mut queued: BTreeSet<u32> = BTreeSet::from([0]);
    let mut processings = 0_usize;
    let mut complete = true;
    while let Some(start) = worklist.pop_front() {
        queued.remove(&start);
        processings += 1;
        if processings > 10_000 {
            complete = false;
            break;
        }
        let Some(block) = blocks.get(&start) else {
            continue;
        };
        let Some(mut state) = entry.get(&start).cloned() else {
            continue;
        };
        let mut pending: Option<StrVal> = None;
        let mut failed = false;
        for &index in &block.insns {
            let insn = instructions[index];
            let changed = pre_states
                .get(&insn.offset)
                .is_none_or(|previous| *previous != state);
            if changed {
                pre_states.insert(insn.offset, state.clone());
            }
            if apply_transfer(
                dex,
                code,
                insn,
                &mut state,
                &mut pending,
                &mut sites,
                method_idx,
                dex_name,
            )
            .is_err()
            {
                failed = true;
                break;
            }
        }
        if failed {
            complete = false;
            break;
        }
        for successor in &block.successors {
            if let Some(existing) = entry.get_mut(successor) {
                if meet_into(existing, &state) && queued.insert(*successor) {
                    worklist.push_back(*successor);
                }
            } else {
                entry.insert(*successor, state.clone());
                if queued.insert(*successor) {
                    worklist.push_back(*successor);
                }
            }
        }
        // `try` handler edges: a handler's entry state is the meet of
        // the pre-states of every instruction its range covers. When
        // this block changed a covered pre-state, re-derive the
        // handler entries and re-enqueue them.
        for item in &code.tries {
            let range_start = item.start_addr;
            let range_end = range_start.saturating_add(u32::from(item.insn_count));
            let covers_block = block.insns.iter().any(|&index| {
                let offset = instructions[index].offset;
                offset >= range_start && offset < range_end
            });
            if !covers_block {
                continue;
            }
            let Some(handler) = code
                .handlers
                .iter()
                .find(|handler| handler.relative_offset == u32::from(item.handler_off))
            else {
                continue;
            };
            let mut addresses: Vec<u32> = handler
                .typed_handlers
                .iter()
                .map(|(_, address)| *address)
                .collect();
            if let Some(address) = handler.catch_all_addr {
                addresses.push(address);
            }
            let covered: Vec<&Vec<StrVal>> = pre_states
                .range(range_start..range_end)
                .map(|(_, state)| state)
                .collect();
            if covered.is_empty() {
                continue;
            }
            let mut joined = covered[0].clone();
            for state in &covered[1..] {
                joined = meet_states(&joined, state);
            }
            for address in addresses {
                if let Some(existing) = entry.get_mut(&address) {
                    if meet_into(existing, &joined) && queued.insert(address) {
                        worklist.push_back(address);
                    }
                } else {
                    entry.insert(address, joined.clone());
                    if queued.insert(address) {
                        worklist.push_back(address);
                    }
                }
            }
        }
    }
    (sites, complete)
}

/// Analyze one DEX unit: every method that invokes a dynamic lookup
/// API, with string flow. Symbols stay empty here; `analyze_set`
/// resolves them against the whole set. A malformed method body
/// degrades that method's sites to unresolvable (rename off); it
/// never fails the analysis.
fn analyze_dex(dex: &DexFile, dex_name: &str) -> Vec<ReflectionSite> {
    let mut sites = Vec::new();
    for data in dex.class_data.values() {
        for encoded in data.methods() {
            let Some(code) = dex.code_items.get(&encoded.code_off) else {
                continue;
            };
            if !method_uses_reflection(dex, code) {
                continue;
            }
            let (mut found, complete) = analyze_method(dex, dex_name, encoded.method_idx, code);
            if !complete {
                found.push(ReflectionSite {
                    dex_name: dex_name.to_owned(),
                    method_idx: encoded.method_idx,
                    offset: 0,
                    api: "string-flow analysis".to_owned(),
                    kind: SiteKind::Class,
                    name: None,
                    via: NameSource::Unresolved,
                    prefix: None,
                    owner: None,
                    literal_parts: Vec::new(),
                    symbols: Vec::new(),
                    unresolved_reason: Some(
                        "string-flow analysis did not converge on this method".to_owned(),
                    ),
                });
            }
            sites.append(&mut found);
        }
    }
    // Canonical order: method index, then offset.
    sites.sort_by_key(|site| (site.method_idx, site.offset));
    sites
}

/// True when a method's code invokes any dynamic lookup API (or a
/// resource-name lookup: `getIdentifier` sites are analyzed by the
/// same flow pass).
fn method_uses_reflection(dex: &DexFile, code: &CodeItem) -> bool {
    code.instructions.iter().any(|insn| {
        method_reference(dex, insn).is_some_and(|(owner, name)| {
            is_dynamic_lookup_api(&owner, &name) || is_resource_lookup_api(&owner, &name)
        })
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use crate::checksum::refresh_integrity;
    use crate::compatibility::CompatibilityAnalyzer;
    use crate::multidex::{DexInput, MultiDexRewriteConfig, MultiDexSet};
    use crate::parser::DexParser;
    use crate::selector::SelectorResolver;
    use crate::transform::{RenameConfig, RenamePass};

    const NO_INDEX: u32 = 0xffff_ffff;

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

    fn write_sleb(out: &mut Vec<u8>, mut value: i32) {
        loop {
            let mut byte = u8::try_from(value as u32 & 0x7f).expect("sleb byte");
            value >>= 7;
            let sign = byte & 0x40 != 0;
            if (value == 0 && !sign) || (value == -1 && sign) {
                out.push(byte);
                break;
            }
            byte |= 0x80;
            out.push(byte);
        }
    }

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// One handler of an encoded catch-handler list.
    struct TestHandler {
        typed: Vec<(u32, u32)>,
        catch_all: Option<u32>,
    }

    /// Code item of one defined method, as raw instruction words.
    struct TestCode {
        registers: u16,
        ins: u16,
        outs: u16,
        insns: Vec<u16>,
        /// `(start_addr, insn_count, handler_index)`.
        tries: Vec<(u32, u16, usize)>,
        handlers: Vec<TestHandler>,
    }

    impl TestCode {
        fn simple(insns: Vec<u16>) -> Self {
            Self {
                registers: 5,
                ins: 0,
                outs: 1,
                insns,
                tries: Vec::new(),
                handlers: Vec::new(),
            }
        }
    }

    struct TestMethod {
        idx: u32,
        access: u32,
        code: Option<TestCode>,
    }

    struct TestClass {
        class_idx: u32,
        super_idx: u32,
        direct: Vec<TestMethod>,
        virtual_methods: Vec<TestMethod>,
        instance_fields: Vec<u32>,
    }

    /// Minimal byte-level DEX builder: enough structure for the parser
    /// and the validator (no annotations, no map, no static values).
    struct TestDex {
        strings: Vec<String>,
        types: Vec<u32>,
        protos: Vec<(u32, u32, Vec<u16>)>,
        fields: Vec<(u16, u16, u32)>,
        methods: Vec<(u16, u16, u32)>,
        classes: Vec<TestClass>,
    }

    impl TestDex {
        fn new() -> Self {
            Self {
                strings: Vec::new(),
                types: Vec::new(),
                protos: Vec::new(),
                fields: Vec::new(),
                methods: Vec::new(),
                classes: Vec::new(),
            }
        }

        fn string(&mut self, value: &str) -> u32 {
            if let Some(index) = self.strings.iter().position(|s| s == value) {
                return u32::try_from(index).expect("string index");
            }
            self.strings.push(value.to_owned());
            u32::try_from(self.strings.len() - 1).expect("string index")
        }

        fn ty(&mut self, descriptor: &str) -> u32 {
            let descriptor_idx = self.string(descriptor);
            if let Some(index) = self.types.iter().position(|t| *t == descriptor_idx) {
                return u32::try_from(index).expect("type index");
            }
            self.types.push(descriptor_idx);
            u32::try_from(self.types.len() - 1).expect("type index")
        }

        fn proto(&mut self, shorty: &str, ret: u32, params: &[u16]) -> u32 {
            let shorty_idx = self.string(shorty);
            if let Some(index) = self
                .protos
                .iter()
                .position(|(s, r, p)| *s == shorty_idx && *r == ret && p.as_slice() == params)
            {
                return u32::try_from(index).expect("proto index");
            }
            self.protos.push((shorty_idx, ret, params.to_vec()));
            u32::try_from(self.protos.len() - 1).expect("proto index")
        }

        fn method(&mut self, class: u32, proto: u32, name: &str) -> u32 {
            let name_idx = self.string(name);
            if let Some(index) = self.methods.iter().position(|(c, p, n)| {
                u32::from(*c) == class && u32::from(*p) == proto && *n == name_idx
            }) {
                return u32::try_from(index).expect("method index");
            }
            self.methods.push((
                u16::try_from(class).expect("class index"),
                u16::try_from(proto).expect("proto index"),
                name_idx,
            ));
            u32::try_from(self.methods.len() - 1).expect("method index")
        }

        fn build(self) -> Vec<u8> {
            // The data section offset depends only on the fixed tables,
            // so it is known before laying the data out; code offsets
            // stored in class data are absolute file offsets.
            let string_ids_off = 112usize;
            let type_ids_off = string_ids_off + 4 * self.strings.len();
            let proto_ids_off = type_ids_off + 4 * self.types.len();
            let field_ids_off = proto_ids_off + 12 * self.protos.len();
            let method_ids_off = field_ids_off + 8 * self.fields.len();
            let class_defs_off = method_ids_off + 8 * self.methods.len();
            let data_off = class_defs_off + 32 * self.classes.len();
            let mut data = Vec::new();
            let mut string_data_off = Vec::with_capacity(self.strings.len());
            for value in &self.strings {
                string_data_off.push(data.len() as u32);
                write_uleb(
                    &mut data,
                    u32::try_from(value.encode_utf16().count()).expect("len"),
                );
                data.extend_from_slice(value.as_bytes());
                data.push(0);
            }
            let mut proto_params_off = Vec::with_capacity(self.protos.len());
            for (_, _, params) in &self.protos {
                if params.is_empty() {
                    proto_params_off.push(0);
                } else {
                    // Type lists must be 4-byte aligned.
                    while data.len() % 4 != 0 {
                        data.push(0);
                    }
                    proto_params_off.push(data.len() as u32);
                    data.extend_from_slice(
                        &u32::try_from(params.len()).expect("params").to_le_bytes(),
                    );
                    for param in params {
                        data.extend_from_slice(&param.to_le_bytes());
                    }
                }
            }
            // Code items, 4-byte aligned; remember each method's offset.
            let mut code_off_by_method: BTreeMap<u32, u32> = BTreeMap::new();
            for class in &self.classes {
                for method in class.direct.iter().chain(&class.virtual_methods) {
                    let Some(code) = &method.code else { continue };
                    while data.len() % 4 != 0 {
                        data.push(0);
                    }
                    let off = u32::try_from(data_off).expect("off")
                        + u32::try_from(data.len()).expect("off");
                    code_off_by_method.insert(method.idx, off);
                    data.extend_from_slice(&code.registers.to_le_bytes());
                    data.extend_from_slice(&code.ins.to_le_bytes());
                    data.extend_from_slice(&code.outs.to_le_bytes());
                    data.extend_from_slice(
                        &u16::try_from(code.tries.len())
                            .expect("tries")
                            .to_le_bytes(),
                    );
                    data.extend_from_slice(&0u32.to_le_bytes());
                    data.extend_from_slice(
                        &u32::try_from(code.insns.len())
                            .expect("insns")
                            .to_le_bytes(),
                    );
                    for word in &code.insns {
                        data.extend_from_slice(&word.to_le_bytes());
                    }
                    if code.insns.len() % 2 != 0 {
                        data.extend_from_slice(&0u16.to_le_bytes());
                    }
                    for (start, count, _) in &code.tries {
                        data.extend_from_slice(&start.to_le_bytes());
                        data.extend_from_slice(&count.to_le_bytes());
                        data.extend_from_slice(&0u16.to_le_bytes());
                    }
                    if !code.handlers.is_empty() {
                        // Handler offsets are relative to the list start.
                        let list_start = data.len();
                        let mut handler_offsets = Vec::with_capacity(code.handlers.len());
                        write_uleb(&mut data, u32::try_from(code.handlers.len()).expect("len"));
                        for handler in &code.handlers {
                            handler_offsets.push((data.len() - list_start) as u16);
                            let size = if handler.catch_all.is_some() {
                                -(i32::try_from(handler.typed.len()).expect("typed"))
                            } else {
                                i32::try_from(handler.typed.len()).expect("typed")
                            };
                            write_sleb(&mut data, size);
                            for (ty, addr) in &handler.typed {
                                write_uleb(&mut data, *ty);
                                write_uleb(&mut data, *addr);
                            }
                            if let Some(addr) = handler.catch_all {
                                write_uleb(&mut data, addr);
                            }
                        }
                        // Patch the try items' handler offsets.
                        // list_start already sits past the insns padding.
                        let tries_start = list_start - code.tries.len() * 8;
                        for (i, (_, _, handler)) in code.tries.iter().enumerate() {
                            let at = tries_start + i * 8 + 6;
                            data[at..at + 2]
                                .copy_from_slice(&handler_offsets[*handler].to_le_bytes());
                        }
                    }
                }
            }
            // Class data items.
            let mut class_data_off = Vec::with_capacity(self.classes.len());
            for class in &self.classes {
                class_data_off.push(data.len() as u32);
                write_uleb(&mut data, 0);
                write_uleb(
                    &mut data,
                    u32::try_from(class.instance_fields.len()).expect("fields"),
                );
                write_uleb(
                    &mut data,
                    u32::try_from(class.direct.len()).expect("methods"),
                );
                write_uleb(
                    &mut data,
                    u32::try_from(class.virtual_methods.len()).expect("methods"),
                );
                let mut fields = class.instance_fields.clone();
                fields.sort_unstable();
                let mut prev = 0u32;
                for field in fields {
                    write_uleb(&mut data, field - prev);
                    write_uleb(&mut data, 0x0002); // private
                    prev = field;
                }
                let mut write_methods = |methods: &[TestMethod]| {
                    let mut sorted: Vec<&TestMethod> = methods.iter().collect();
                    sorted.sort_by_key(|m| m.idx);
                    let mut prev = 0u32;
                    for method in sorted {
                        write_uleb(&mut data, method.idx - prev);
                        write_uleb(&mut data, method.access);
                        write_uleb(
                            &mut data,
                            code_off_by_method.get(&method.idx).copied().unwrap_or(0),
                        );
                        prev = method.idx;
                    }
                };
                write_methods(&class.direct);
                write_methods(&class.virtual_methods);
            }
            // Fixed tables (offsets computed at the top of build).
            let mut bytes = vec![0u8; data_off];
            bytes.extend_from_slice(&data);
            bytes[0..8].copy_from_slice(b"dex\n035\0");
            let file_size = u32::try_from(bytes.len()).expect("file size");
            put_u32(&mut bytes, 32, file_size);
            put_u32(&mut bytes, 36, 112);
            put_u32(&mut bytes, 40, 0x1234_5678);
            put_u32(
                &mut bytes,
                56,
                u32::try_from(self.strings.len()).expect("count"),
            );
            put_u32(&mut bytes, 60, u32::try_from(string_ids_off).expect("off"));
            put_u32(
                &mut bytes,
                64,
                u32::try_from(self.types.len()).expect("count"),
            );
            put_u32(&mut bytes, 68, u32::try_from(type_ids_off).expect("off"));
            put_u32(
                &mut bytes,
                72,
                u32::try_from(self.protos.len()).expect("count"),
            );
            put_u32(&mut bytes, 76, u32::try_from(proto_ids_off).expect("off"));
            put_u32(
                &mut bytes,
                80,
                u32::try_from(self.fields.len()).expect("count"),
            );
            // Empty sections must use offset 0.
            put_u32(
                &mut bytes,
                84,
                if self.fields.is_empty() {
                    0
                } else {
                    u32::try_from(field_ids_off).expect("off")
                },
            );
            put_u32(
                &mut bytes,
                88,
                u32::try_from(self.methods.len()).expect("count"),
            );
            put_u32(&mut bytes, 92, u32::try_from(method_ids_off).expect("off"));
            put_u32(
                &mut bytes,
                96,
                u32::try_from(self.classes.len()).expect("count"),
            );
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
            for (i, descriptor_idx) in self.types.iter().enumerate() {
                put_u32(&mut bytes, type_ids_off + 4 * i, *descriptor_idx);
            }
            for (i, (shorty_idx, ret, _)) in self.protos.iter().enumerate() {
                let base = proto_ids_off + 12 * i;
                put_u32(&mut bytes, base, *shorty_idx);
                put_u32(&mut bytes, base + 4, *ret);
                let params_off = if proto_params_off[i] == 0 {
                    0
                } else {
                    u32::try_from(data_off).expect("off") + proto_params_off[i]
                };
                put_u32(&mut bytes, base + 8, params_off);
            }
            for (i, (class_idx, type_idx, name_idx)) in self.fields.iter().enumerate() {
                let base = field_ids_off + 8 * i;
                put_u16(&mut bytes, base, *class_idx);
                put_u16(&mut bytes, base + 2, *type_idx);
                put_u32(&mut bytes, base + 4, *name_idx);
            }
            for (i, (class_idx, proto_idx, name_idx)) in self.methods.iter().enumerate() {
                let base = method_ids_off + 8 * i;
                put_u16(&mut bytes, base, *class_idx);
                put_u16(&mut bytes, base + 2, *proto_idx);
                put_u32(&mut bytes, base + 4, *name_idx);
            }
            for (i, class) in self.classes.iter().enumerate() {
                let base = class_defs_off + 32 * i;
                put_u32(&mut bytes, base, class.class_idx);
                put_u32(&mut bytes, base + 4, 0x0001);
                put_u32(&mut bytes, base + 8, class.super_idx);
                put_u32(&mut bytes, base + 12, 0);
                put_u32(&mut bytes, base + 16, NO_INDEX);
                put_u32(&mut bytes, base + 20, 0);
                put_u32(
                    &mut bytes,
                    base + 24,
                    u32::try_from(data_off).expect("off") + class_data_off[i],
                );
                put_u32(&mut bytes, base + 28, 0);
            }
            refresh_integrity(&mut bytes).expect("refresh integrity");
            bytes
        }
    }

    // Raw instruction-word helpers (35c / 21c / 23x / 11x / 10t / 21t).
    fn w_const_string(dest: u16, idx: u16) -> [u16; 2] {
        [0x1a | (dest << 8), idx]
    }

    fn w_const_class(dest: u16, ty: u16) -> [u16; 2] {
        [0x1c | (dest << 8), ty]
    }

    fn w_new_instance(dest: u16, ty: u16) -> [u16; 2] {
        [0x22 | (dest << 8), ty]
    }

    fn w_new_array(dest: u16, size: u16, ty: u16) -> [u16; 2] {
        [0x23 | (dest << 8) | (size << 12), ty]
    }

    fn w_aput_object(src: u16, array: u16, index: u16) -> [u16; 2] {
        [0x4d | (src << 8), array | (index << 8)]
    }

    fn w_aget_object(dest: u16, array: u16, index: u16) -> [u16; 2] {
        [0x46 | (dest << 8), array | (index << 8)]
    }

    fn w_move_result_object(dest: u16) -> [u16; 1] {
        [0x0c | (dest << 8)]
    }

    fn w_return_void() -> [u16; 1] {
        [0x0e]
    }

    fn w_const_4(dest: u16, literal: i8) -> [u16; 1] {
        [0x12 | (dest << 8) | (((literal as u16) & 0xf) << 12)]
    }

    fn w_invoke(opcode: u8, method_idx: u16, regs: &[u16]) -> [u16; 3] {
        let count = u16::try_from(regs.len()).expect("arg count");
        let fifth = if regs.len() == 5 { regs[4] } else { 0 };
        let mut third = 0u16;
        for (i, reg) in regs.iter().take(4).enumerate() {
            third |= reg << (i * 4);
        }
        [
            u16::from(opcode) | (count << 12) | (fifth << 8),
            method_idx,
            third,
        ]
    }

    fn w_if_eqz(reg: u16, from: u32, target: u32) -> [u16; 2] {
        let delta = i32::try_from(target).expect("target") - i32::try_from(from).expect("from");
        [0x38 | (reg << 8), delta as u16]
    }

    fn parse(bytes: &[u8]) -> DexFile {
        DexParser::parse(bytes).expect("parse test DEX")
    }

    /// Analyze one DEX's bytes as a single-unit set (the only way to
    /// get a full allowlist: `analyze_dex` returns sites only).
    fn analyze_bytes(bytes: &[u8]) -> ReflectionAllowlist {
        let set = MultiDexSet::parse(vec![DexInput {
            name: "classes.dex".to_owned(),
            bytes: bytes.to_vec(),
        }])
        .expect("parse test set");
        ReflectionAllowlist::analyze_set(&set)
    }

    /// Shared fixture: `com.test.Foo` (methods `run`, `other`),
    /// `com.test.Bar` (method `run`), `com.test.Probe` (method
    /// `probe`, whose code each test fills in), plus the framework
    /// method ids the reflective calls resolve to.
    struct Std {
        foo: u32,
        string_array: u32,
        for_name: u32,
        get_method: u32,
        sb_init: u32,
        sb_append: u32,
        sb_to_string: u32,
        get_string: u32,
        foo_literal: u32,
        bar_literal: u32,
        probe_class_pos: usize,
    }

    fn std_dex() -> (TestDex, Std) {
        let mut dex = TestDex::new();
        let object = dex.ty("Ljava/lang/Object;");
        let string = dex.ty("Ljava/lang/String;");
        let int = dex.ty("I");
        let class = dex.ty("Ljava/lang/Class;");
        let sb = dex.ty("Ljava/lang/StringBuilder;");
        let method_ty = dex.ty("Ljava/lang/reflect/Method;");
        let resources = dex.ty("Landroid/content/res/Resources;");
        let string_array = dex.ty("[Ljava/lang/String;");
        let class_array = dex.ty("[Ljava/lang/Class;");
        let void = dex.ty("V");
        let foo = dex.ty("Lcom/test/Foo;");
        let bar = dex.ty("Lcom/test/Bar;");
        let probe = dex.ty("Lcom/test/Probe;");
        let void_proto = dex.proto("V", void, &[]);
        let for_name_proto = dex.proto("LL", class, &[u16::try_from(string).expect("ty")]);
        let get_method_proto = dex.proto(
            "LLL",
            method_ty,
            &[
                u16::try_from(string).expect("ty"),
                u16::try_from(class_array).expect("ty"),
            ],
        );
        let sb_init_proto = dex.proto("V", void, &[]);
        let sb_append_proto = dex.proto("LL", sb, &[u16::try_from(string).expect("ty")]);
        let sb_to_string_proto = dex.proto("L", string, &[]);
        let get_string_proto = dex.proto("LI", string, &[u16::try_from(int).expect("ty")]);
        let for_name = dex.method(class, for_name_proto, "forName");
        let get_method = dex.method(class, get_method_proto, "getMethod");
        let sb_init = dex.method(sb, sb_init_proto, "<init>");
        let sb_append = dex.method(sb, sb_append_proto, "append");
        let sb_to_string = dex.method(sb, sb_to_string_proto, "toString");
        let get_string = dex.method(resources, get_string_proto, "getString");
        let foo_run = dex.method(foo, void_proto, "run");
        let foo_other = dex.method(foo, void_proto, "other");
        let bar_run = dex.method(bar, void_proto, "run");
        let probe_m = dex.method(probe, void_proto, "probe");
        let foo_literal = dex.string("com.test.Foo");
        let bar_literal = dex.string("org.other.Bar");
        dex.classes.push(TestClass {
            class_idx: foo,
            super_idx: object,
            direct: vec![
                TestMethod {
                    idx: foo_run,
                    access: 0x0009,
                    code: None,
                },
                TestMethod {
                    idx: foo_other,
                    access: 0x0009,
                    code: None,
                },
            ],
            virtual_methods: Vec::new(),
            instance_fields: Vec::new(),
        });
        dex.classes.push(TestClass {
            class_idx: bar,
            super_idx: object,
            direct: vec![TestMethod {
                idx: bar_run,
                access: 0x0009,
                code: None,
            }],
            virtual_methods: Vec::new(),
            instance_fields: Vec::new(),
        });
        dex.classes.push(TestClass {
            class_idx: probe,
            super_idx: object,
            direct: vec![TestMethod {
                idx: probe_m,
                access: 0x0009,
                code: None,
            }],
            virtual_methods: Vec::new(),
            instance_fields: Vec::new(),
        });
        let probe_class_pos = dex.classes.len() - 1;
        (
            dex,
            Std {
                foo,
                string_array,
                for_name,
                get_method,
                sb_init,
                sb_append,
                sb_to_string,
                get_string,
                foo_literal,
                bar_literal,
                probe_class_pos,
            },
        )
    }

    fn set_probe(dex: &mut TestDex, std: &Std, code: TestCode) {
        dex.classes[std.probe_class_pos].direct[0].code = Some(code);
    }

    fn words(parts: &[&[u16]]) -> Vec<u16> {
        parts.iter().flat_map(|p| p.iter().copied()).collect()
    }

    #[test]
    fn literal_for_name_resolves_defined_class() {
        let (mut dex, std) = std_dex();
        let code = TestCode::simple(words(&[
            &w_const_string(0, u16::try_from(std.foo_literal).expect("idx")),
            &w_invoke(0x71, u16::try_from(std.for_name).expect("idx"), &[0]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(!allowlist.rename_disabled);
        assert_eq!(allowlist.sites.len(), 1);
        assert_eq!(allowlist.sites[0].via, NameSource::Literal);
        assert_eq!(allowlist.sites[0].kind, SiteKind::Class);
        assert_eq!(
            allowlist.symbols,
            BTreeSet::from([ReflectionSymbol::Class("Lcom/test/Foo;".to_owned())])
        );
    }

    #[test]
    fn get_identifier_literal_is_a_resource_site_not_a_blocker() {
        let (mut dex, std) = std_dex();
        let string_ty = dex.ty("Ljava/lang/String;");
        let string_param = u16::try_from(string_ty).expect("ty");
        let int_ty = dex.ty("I");
        let get_id_proto = dex.proto("ILLL", int_ty, &[string_param, string_param, string_param]);
        let resources_ty = dex.ty("Landroid/content/res/Resources;");
        let get_identifier = dex.method(resources_ty, get_id_proto, "getIdentifier");
        let name_literal = dex.string("app_icon");
        let type_literal = dex.string("drawable");
        let package_literal = dex.string("com.test");
        let code = TestCode::simple(words(&[
            &w_const_string(1, u16::try_from(name_literal).expect("idx")),
            &w_const_string(2, u16::try_from(type_literal).expect("idx")),
            &w_const_string(3, u16::try_from(package_literal).expect("idx")),
            &w_invoke(
                0x6e,
                u16::try_from(get_identifier).expect("idx"),
                &[0, 1, 2, 3],
            ),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(!allowlist.rename_disabled);
        assert_eq!(allowlist.sites.len(), 1);
        assert_eq!(allowlist.sites[0].kind, SiteKind::Resource);
        assert_eq!(allowlist.sites[0].via, NameSource::Literal);
        assert_eq!(allowlist.sites[0].name.as_deref(), Some("app_icon"));
        assert!(allowlist.symbols.is_empty());
        assert_eq!(
            allowlist.naming_resource_names(),
            BTreeSet::from(["app_icon".to_owned()])
        );
    }

    #[test]
    fn get_identifier_with_unknown_name_never_blocks_renaming() {
        let (mut dex, std) = std_dex();
        let string_ty = dex.ty("Ljava/lang/String;");
        let string_param = u16::try_from(string_ty).expect("ty");
        let int_ty = dex.ty("I");
        let get_id_proto = dex.proto("ILLL", int_ty, &[string_param, string_param, string_param]);
        let resources_ty = dex.ty("Landroid/content/res/Resources;");
        let get_identifier = dex.method(resources_ty, get_id_proto, "getIdentifier");
        let type_literal = dex.string("drawable");
        let package_literal = dex.string("com.test");
        // Register 1 (the name) is never written: the name is unknown.
        // It names a resource, not a DEX symbol, so renaming stays on.
        let code = TestCode::simple(words(&[
            &w_const_string(2, u16::try_from(type_literal).expect("idx")),
            &w_const_string(3, u16::try_from(package_literal).expect("idx")),
            &w_invoke(
                0x6e,
                u16::try_from(get_identifier).expect("idx"),
                &[0, 1, 2, 3],
            ),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(!allowlist.rename_disabled);
        assert_eq!(allowlist.sites.len(), 1);
        assert_eq!(allowlist.sites[0].kind, SiteKind::Resource);
        assert_eq!(allowlist.sites[0].via, NameSource::Unresolved);
        assert!(allowlist.naming_resource_names().is_empty());
    }

    #[test]
    fn config_driven_for_name_allowists_string_table_class_names() {
        // The VPN JSch case: `Class.forName(JSch.getConfig(key))`.
        // The provider class names live as string literals in the DEX
        // (JSch's config map is initialized from literals), so the
        // site resolves to exactly those classes and renaming stays on.
        let (mut dex, std) = std_dex();
        let object = dex.ty("Ljava/lang/Object;");
        let string = dex.ty("Ljava/lang/String;");
        let jsch = dex.ty("Lcom/jcraft/jsch/JSch;");
        let provider = dex.ty("Lcom/jcraft/jsch/jce/AES256CTR;");
        let get_config_proto = dex.proto("LL", string, &[u16::try_from(string).expect("ty")]);
        let get_config = dex.method(jsch, get_config_proto, "getConfig");
        // The provider class is defined in the set, and its dotted
        // name is a string literal in the table (the config map's
        // value), as in the real JSch static initializer.
        dex.classes.push(TestClass {
            class_idx: provider,
            super_idx: object,
            direct: Vec::new(),
            virtual_methods: Vec::new(),
            instance_fields: Vec::new(),
        });
        let _provider_literal = dex.string("com.jcraft.jsch.jce.AES256CTR");
        let key_literal = dex.string("aes256-ctr");
        let code = TestCode::simple(words(&[
            &w_const_string(0, u16::try_from(key_literal).expect("idx")),
            &w_invoke(0x71, u16::try_from(get_config).expect("idx"), &[0]),
            &w_move_result_object(1),
            &w_invoke(0x71, u16::try_from(std.for_name).expect("idx"), &[1]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(!allowlist.rename_disabled);
        assert_eq!(allowlist.sites.len(), 1);
        assert_eq!(allowlist.sites[0].via, NameSource::Config);
        assert_eq!(allowlist.sites[0].kind, SiteKind::Class);
        assert!(allowlist.symbols.contains(&ReflectionSymbol::Class(
            "Lcom/jcraft/jsch/jce/AES256CTR;".to_owned()
        )));
        assert!(allowlist
            .naming_exact_values()
            .contains("com.jcraft.jsch.jce.AES256CTR"));
    }

    #[test]
    fn config_driven_for_name_target_survives_rename_unrenamed() {
        // Phase F task 6 fixture case: the JSch shape above, taken
        // through the rename pass. The config-driven `forName`
        // target must survive unrenamed (allowlist path) while
        // renaming stays active for everything else; without the
        // allowlist the same class is renamed (control), which is
        // exactly the breakage the allowlist exists to prevent.
        let (mut dex, std) = std_dex();
        let object = dex.ty("Ljava/lang/Object;");
        let string = dex.ty("Ljava/lang/String;");
        let jsch = dex.ty("Lcom/jcraft/jsch/JSch;");
        let provider = dex.ty("Lcom/jcraft/jsch/jce/AES256CTR;");
        let get_config_proto = dex.proto("LL", string, &[u16::try_from(string).expect("ty")]);
        let get_config = dex.method(jsch, get_config_proto, "getConfig");
        dex.classes.push(TestClass {
            class_idx: provider,
            super_idx: object,
            direct: Vec::new(),
            virtual_methods: Vec::new(),
            instance_fields: Vec::new(),
        });
        let _provider_literal = dex.string("com.jcraft.jsch.jce.AES256CTR");
        let key_literal = dex.string("aes256-ctr");
        let code = TestCode::simple(words(&[
            &w_const_string(0, u16::try_from(key_literal).expect("idx")),
            &w_invoke(0x71, u16::try_from(get_config).expect("idx"), &[0]),
            &w_move_result_object(1),
            &w_invoke(0x71, u16::try_from(std.for_name).expect("idx"), &[1]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let bytes = dex.build();
        let parsed = parse(&bytes);
        let allowlist = analyze_bytes(&bytes);
        assert!(!allowlist.rename_disabled);
        assert_eq!(allowlist.sites.len(), 1);
        assert_eq!(allowlist.sites[0].via, NameSource::Config);
        let config = RenameConfig {
            reflection_allowlist: Some(allowlist),
            ..RenameConfig::default()
        };
        let result = RenamePass::apply(&parsed, &config).expect("rename with allowlist");
        let olds: Vec<&str> = result
            .report
            .records
            .iter()
            .map(|record| record.old.as_str())
            .collect();
        // The config-driven target survives unrenamed...
        assert!(
            !olds.contains(&"Lcom/jcraft/jsch/jce/AES256CTR;"),
            "config-driven forName target must not be renamed: {olds:?}"
        );
        // ...and so does `com.test.Foo`: the Config arm allowlists
        // every dotted class-name literal in the string table (the
        // JSch config map's values are such literals, and the
        // shared fixture carries one for Foo), while classes with
        // no literal (`Bar`) still rename — renaming stays active.
        assert!(
            !olds.contains(&"Lcom/test/Foo;"),
            "string-table class literal must be allowlisted too: {olds:?}"
        );
        assert!(
            olds.contains(&"Lcom/test/Bar;"),
            "classes without a config literal must still rename: {olds:?}"
        );
        let renamed = parse(&result.bytes);
        assert!(
            renamed
                .strings
                .iter()
                .any(|s| s.value == "Lcom/jcraft/jsch/jce/AES256CTR;"),
            "provider descriptor must remain in the renamed DEX"
        );
        // Control: without the allowlist the target is renamed.
        let control = RenamePass::apply(&parsed, &RenameConfig::default()).expect("control rename");
        assert!(
            control
                .report
                .records
                .iter()
                .any(|record| record.old == "Lcom/jcraft/jsch/jce/AES256CTR;"),
            "control run must rename the unprotected target"
        );
    }

    #[test]
    fn string_builder_concatenation_resolves() {
        let (mut dex, std) = std_dex();
        let part_a = dex.string("com.test.");
        let part_b = dex.string("Foo");
        let code = TestCode::simple(words(&[
            &w_new_instance(
                0,
                u16::try_from(dex.ty("Ljava/lang/StringBuilder;")).expect("ty"),
            ),
            &w_invoke(0x70, u16::try_from(std.sb_init).expect("idx"), &[0]),
            &w_const_string(1, u16::try_from(part_a).expect("idx")),
            &w_invoke(0x6e, u16::try_from(std.sb_append).expect("idx"), &[0, 1]),
            &w_const_string(1, u16::try_from(part_b).expect("idx")),
            &w_invoke(0x6e, u16::try_from(std.sb_append).expect("idx"), &[0, 1]),
            &w_invoke(0x6e, u16::try_from(std.sb_to_string).expect("idx"), &[0]),
            &w_move_result_object(2),
            &w_invoke(0x71, u16::try_from(std.for_name).expect("idx"), &[2]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(!allowlist.rename_disabled);
        assert_eq!(allowlist.sites.len(), 1);
        assert_eq!(allowlist.sites[0].via, NameSource::Concatenation);
        assert_eq!(
            allowlist.sites[0].literal_parts,
            vec!["com.test.".to_owned(), "Foo".to_owned()]
        );
        assert_eq!(
            allowlist.symbols,
            BTreeSet::from([ReflectionSymbol::Class("Lcom/test/Foo;".to_owned())])
        );
    }

    #[test]
    fn get_method_with_known_receiver_resolves_defined_member() {
        let (mut dex, std) = std_dex();
        let run_literal = dex.string("run");
        let code = TestCode::simple(words(&[
            &w_const_class(0, u16::try_from(std.foo).expect("ty")),
            &w_const_string(1, u16::try_from(run_literal).expect("idx")),
            &w_invoke(0x6e, u16::try_from(std.get_method).expect("idx"), &[0, 1]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(!allowlist.rename_disabled);
        assert_eq!(
            allowlist.symbols,
            BTreeSet::from([ReflectionSymbol::Method {
                owner: "Lcom/test/Foo;".to_owned(),
                name: "run".to_owned(),
            }])
        );
    }

    #[test]
    fn get_method_with_unknown_receiver_protects_all_same_named_members() {
        let (mut dex, std) = std_dex();
        let run_literal = dex.string("run");
        // v0 is never written: the receiver is a parameter, so the
        // owner is unknown and every defined `run` is protected.
        let code = TestCode::simple(words(&[
            &w_const_string(1, u16::try_from(run_literal).expect("idx")),
            &w_invoke(0x6e, u16::try_from(std.get_method).expect("idx"), &[0, 1]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(!allowlist.rename_disabled);
        assert_eq!(
            allowlist.symbols,
            BTreeSet::from([
                ReflectionSymbol::Method {
                    owner: "Lcom/test/Foo;".to_owned(),
                    name: "run".to_owned(),
                },
                ReflectionSymbol::Method {
                    owner: "Lcom/test/Bar;".to_owned(),
                    name: "run".to_owned(),
                },
            ])
        );
    }

    #[test]
    fn array_literal_resolves() {
        let (mut dex, std) = std_dex();
        let code = TestCode::simple(words(&[
            &w_const_string(0, u16::try_from(std.foo_literal).expect("idx")),
            &w_const_4(1, 1),
            &w_new_array(2, 1, u16::try_from(std.string_array).expect("ty")),
            &w_const_4(3, 0),
            &w_aput_object(0, 2, 3),
            &w_aget_object(4, 2, 3),
            &w_invoke(0x71, u16::try_from(std.for_name).expect("idx"), &[4]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(!allowlist.rename_disabled);
        assert_eq!(allowlist.sites.len(), 1);
        // The array is only transport: the name it carries is the
        // literal, so the site is classified Literal (the task's
        // literal / concatenation / asset taxonomy).
        assert_eq!(allowlist.sites[0].via, NameSource::Literal);
        assert_eq!(
            allowlist.symbols,
            BTreeSet::from([ReflectionSymbol::Class("Lcom/test/Foo;".to_owned())])
        );
    }

    #[test]
    fn unresolvable_parameter_name_disables_rename() {
        let (mut dex, std) = std_dex();
        // v0 is never written: the name comes from a parameter.
        let code = TestCode::simple(words(&[
            &w_invoke(0x71, u16::try_from(std.for_name).expect("idx"), &[0]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(allowlist.rename_disabled);
        assert!(allowlist.symbols.is_empty());
        assert_eq!(allowlist.sites.len(), 1);
        assert_eq!(allowlist.sites[0].via, NameSource::Unresolved);
        assert_eq!(
            allowlist.sites[0].unresolved_reason.as_deref(),
            Some("method parameter")
        );
        assert_ne!(allowlist.unresolved_descriptions().len(), 0);
        assert!(allowlist
            .rename_disabled_reason
            .as_deref()
            .unwrap_or_default()
            .contains("parameter"));
    }

    #[test]
    fn asset_loaded_name_disables_rename() {
        let (mut dex, std) = std_dex();
        // v0 is a Resources object (a parameter); getString's result
        // feeds forName, so the name comes from an asset/resource.
        let code = TestCode::simple(words(&[
            &w_invoke(0x6e, u16::try_from(std.get_string).expect("idx"), &[0]),
            &w_move_result_object(1),
            &w_invoke(0x71, u16::try_from(std.for_name).expect("idx"), &[1]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(allowlist.rename_disabled);
        assert_eq!(allowlist.sites.len(), 1);
        assert_eq!(allowlist.sites[0].via, NameSource::Asset);
    }

    #[test]
    fn known_prefix_allows_rename_for_others() {
        let (mut dex, std) = std_dex();
        let prefix = dex.string("com.test.F");
        // Builder "com.test.F" + a parameter: only the prefix is known.
        let code = TestCode::simple(words(&[
            &w_new_instance(
                0,
                u16::try_from(dex.ty("Ljava/lang/StringBuilder;")).expect("ty"),
            ),
            &w_invoke(0x70, u16::try_from(std.sb_init).expect("idx"), &[0]),
            &w_const_string(1, u16::try_from(prefix).expect("idx")),
            &w_invoke(0x6e, u16::try_from(std.sb_append).expect("idx"), &[0, 1]),
            &w_invoke(0x6e, u16::try_from(std.sb_append).expect("idx"), &[0, 2]),
            &w_invoke(0x6e, u16::try_from(std.sb_to_string).expect("idx"), &[0]),
            &w_move_result_object(3),
            &w_invoke(0x71, u16::try_from(std.for_name).expect("idx"), &[3]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(!allowlist.rename_disabled);
        assert_eq!(allowlist.sites.len(), 1);
        assert_eq!(allowlist.sites[0].via, NameSource::Prefix);
        assert_eq!(allowlist.sites[0].prefix.as_deref(), Some("com.test.F"));
        assert_eq!(
            allowlist.symbols,
            BTreeSet::from([ReflectionSymbol::Class("Lcom/test/Foo;".to_owned())])
        );
    }

    #[test]
    fn external_class_name_needs_no_symbols() {
        let (mut dex, std) = std_dex();
        let external = dex.string("java.lang.String");
        let code = TestCode::simple(words(&[
            &w_const_string(0, u16::try_from(external).expect("idx")),
            &w_invoke(0x71, u16::try_from(std.for_name).expect("idx"), &[0]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(!allowlist.rename_disabled);
        assert!(allowlist.symbols.is_empty());
        assert_eq!(allowlist.sites.len(), 1);
        assert_eq!(allowlist.sites[0].via, NameSource::Literal);
    }

    #[test]
    fn branch_merge_demotes_to_unresolved() {
        let (mut dex, std) = std_dex();
        // 0: const-string v0, "com.test.Foo" (2)
        // 2: if-eqz v1, +4 -> 6 (2)
        // 4: const-string v0, "org.other.Bar" (2)
        // 6: invoke-static forName {v0} (3)
        // 9: return-void (1)
        let code = TestCode::simple(words(&[
            &w_const_string(0, u16::try_from(std.foo_literal).expect("idx")),
            &w_if_eqz(1, 2, 6),
            &w_const_string(0, u16::try_from(std.bar_literal).expect("idx")),
            &w_invoke(0x71, u16::try_from(std.for_name).expect("idx"), &[0]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(allowlist.rename_disabled);
        assert_eq!(allowlist.sites.len(), 1);
        assert_eq!(allowlist.sites[0].via, NameSource::Unresolved);
        assert_eq!(
            allowlist.sites[0].unresolved_reason.as_deref(),
            Some("control-flow merge")
        );
    }

    #[test]
    fn for_name_inside_try_still_resolves() {
        let (mut dex, std) = std_dex();
        // 0: const-string v0, "com.test.Foo" (2)
        // 2: invoke-static forName {v0} (3)
        // 5: move-result-object v1 (1)
        // 6: return-void (1), also the catch-all handler target.
        let code = TestCode {
            registers: 5,
            ins: 0,
            outs: 1,
            insns: words(&[
                &w_const_string(0, u16::try_from(std.foo_literal).expect("idx")),
                &w_invoke(0x71, u16::try_from(std.for_name).expect("idx"), &[0]),
                &w_move_result_object(1),
                &w_return_void(),
            ]),
            tries: vec![(0, 6, 0)],
            handlers: vec![TestHandler {
                typed: Vec::new(),
                catch_all: Some(6),
            }],
        };
        set_probe(&mut dex, &std, code);
        let allowlist = analyze_bytes(&dex.build());
        assert!(!allowlist.rename_disabled);
        assert_eq!(
            allowlist.symbols,
            BTreeSet::from([ReflectionSymbol::Class("Lcom/test/Foo;".to_owned())])
        );
    }

    #[test]
    fn concat_for_name_keeps_class_but_renames_other_members() {
        let (mut dex, std) = std_dex();
        let part_a = dex.string("com.test.");
        let part_b = dex.string("Foo");
        let code = TestCode::simple(words(&[
            &w_new_instance(
                0,
                u16::try_from(dex.ty("Ljava/lang/StringBuilder;")).expect("ty"),
            ),
            &w_invoke(0x70, u16::try_from(std.sb_init).expect("idx"), &[0]),
            &w_const_string(1, u16::try_from(part_a).expect("idx")),
            &w_invoke(0x6e, u16::try_from(std.sb_append).expect("idx"), &[0, 1]),
            &w_const_string(1, u16::try_from(part_b).expect("idx")),
            &w_invoke(0x6e, u16::try_from(std.sb_append).expect("idx"), &[0, 1]),
            &w_invoke(0x6e, u16::try_from(std.sb_to_string).expect("idx"), &[0]),
            &w_move_result_object(2),
            &w_invoke(0x71, u16::try_from(std.for_name).expect("idx"), &[2]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let bytes = dex.build();
        let dex = parse(&bytes);
        let allowlist = analyze_bytes(&bytes);
        assert_eq!(
            allowlist.symbols,
            BTreeSet::from([ReflectionSymbol::Class("Lcom/test/Foo;".to_owned())])
        );
        let config = RenameConfig {
            reflection_allowlist: Some(allowlist),
            ..RenameConfig::default()
        };
        let result = RenamePass::apply(&dex, &config).expect("rename with allowlist");
        let olds: Vec<&str> = result
            .report
            .records
            .iter()
            .map(|record| record.old.as_str())
            .collect();
        // The reflected class is protected; everything else renamed.
        assert!(!olds.contains(&"Lcom/test/Foo;"));
        assert!(olds.contains(&"run"));
        assert!(olds.contains(&"other"));
        let renamed = parse(&result.bytes);
        assert_eq!(
            renamed
                .type_descriptor(renamed.classes[0].class_idx)
                .expect("descriptor"),
            "Lcom/test/Foo;"
        );
    }

    #[test]
    fn concat_get_method_keeps_member_but_renames_others() {
        let (mut dex, std) = std_dex();
        let part_a = dex.string("r");
        let part_b = dex.string("un");
        let code = TestCode::simple(words(&[
            &w_const_class(0, u16::try_from(std.foo).expect("ty")),
            &w_new_instance(
                1,
                u16::try_from(dex.ty("Ljava/lang/StringBuilder;")).expect("ty"),
            ),
            &w_invoke(0x70, u16::try_from(std.sb_init).expect("idx"), &[1]),
            &w_const_string(2, u16::try_from(part_a).expect("idx")),
            &w_invoke(0x6e, u16::try_from(std.sb_append).expect("idx"), &[1, 2]),
            &w_const_string(2, u16::try_from(part_b).expect("idx")),
            &w_invoke(0x6e, u16::try_from(std.sb_append).expect("idx"), &[1, 2]),
            &w_invoke(0x6e, u16::try_from(std.sb_to_string).expect("idx"), &[1]),
            &w_move_result_object(3),
            &w_invoke(0x6e, u16::try_from(std.get_method).expect("idx"), &[0, 3]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let bytes = dex.build();
        let dex = parse(&bytes);
        let allowlist = analyze_bytes(&bytes);
        assert_eq!(
            allowlist.symbols,
            BTreeSet::from([ReflectionSymbol::Method {
                owner: "Lcom/test/Foo;".to_owned(),
                name: "run".to_owned(),
            }])
        );
        let config = RenameConfig {
            reflection_allowlist: Some(allowlist),
            ..RenameConfig::default()
        };
        let result = RenamePass::apply(&dex, &config).expect("rename with allowlist");
        let olds: Vec<&str> = result
            .report
            .records
            .iter()
            .map(|record| record.old.as_str())
            .collect();
        // The reflected member name is protected; the class and the
        // other members are renamed, so renaming stays active.
        assert!(!olds.contains(&"run"));
        assert!(olds.contains(&"other"));
        assert!(olds.contains(&"Lcom/test/Foo;"));
        // Control: without the allowlist the same member is renamed.
        let control = RenamePass::apply(&dex, &RenameConfig::default()).expect("control rename");
        assert!(control
            .report
            .records
            .iter()
            .any(|record| record.old == "run"));
    }

    #[test]
    fn allowlist_protects_reflected_member_strings() {
        let (mut dex, std) = std_dex();
        let run_literal = dex.string("run");
        let code = TestCode::simple(words(&[
            &w_const_class(0, u16::try_from(std.foo).expect("ty")),
            &w_const_string(1, u16::try_from(run_literal).expect("idx")),
            &w_invoke(0x6e, u16::try_from(std.get_method).expect("idx"), &[0, 1]),
            &w_return_void(),
        ]));
        set_probe(&mut dex, &std, code);
        let bytes = dex.build();
        let dex = parse(&bytes);
        let allowlist = analyze_bytes(&bytes);
        let report = CompatibilityAnalyzer::analyze_with_allowlist(&dex, &allowlist)
            .expect("compatibility with allowlist");
        let run_idx = dex
            .strings
            .iter()
            .position(|s| s.value == "run")
            .expect("run string");
        assert!(report
            .protected_string_indices
            .contains(&u32::try_from(run_idx).expect("idx")));
        let other_idx = dex
            .strings
            .iter()
            .position(|s| s.value == "other")
            .expect("other string");
        assert!(!report
            .protected_string_indices
            .contains(&u32::try_from(other_idx).expect("idx")));
    }

    /// DEX1: only `Probe` with a literal `forName("com.test.Foo")`.
    fn probe_only_dex() -> Vec<u8> {
        let mut dex = TestDex::new();
        let object = dex.ty("Ljava/lang/Object;");
        let string = dex.ty("Ljava/lang/String;");
        let class = dex.ty("Ljava/lang/Class;");
        let void = dex.ty("V");
        let probe = dex.ty("Lcom/test/Probe;");
        let void_proto = dex.proto("V", void, &[]);
        let for_name_proto = dex.proto("LL", class, &[u16::try_from(string).expect("ty")]);
        let for_name = dex.method(class, for_name_proto, "forName");
        let probe_m = dex.method(probe, void_proto, "probe");
        let foo_literal = dex.string("com.test.Foo");
        dex.classes.push(TestClass {
            class_idx: probe,
            super_idx: object,
            direct: vec![TestMethod {
                idx: probe_m,
                access: 0x0009,
                code: Some(TestCode::simple(words(&[
                    &w_const_string(0, u16::try_from(foo_literal).expect("idx")),
                    &w_invoke(0x71, u16::try_from(for_name).expect("idx"), &[0]),
                    &w_return_void(),
                ]))),
            }],
            virtual_methods: Vec::new(),
            instance_fields: Vec::new(),
        });
        dex.build()
    }

    /// DEX2: `Foo` (`run`, `other`) and `Bar` (`run`), no probe.
    fn foo_bar_dex() -> Vec<u8> {
        let (mut dex, _) = std_dex();
        dex.classes.pop();
        dex.build()
    }

    #[test]
    fn multidex_literal_for_name_keeps_cross_dex_class() {
        let set = MultiDexSet::parse(vec![
            DexInput {
                name: "classes.dex".to_owned(),
                bytes: probe_only_dex(),
            },
            DexInput {
                name: "classes2.dex".to_owned(),
                bytes: foo_bar_dex(),
            },
        ])
        .expect("parse set");
        let allowlist = ReflectionAllowlist::analyze_set(&set);
        assert_eq!(
            allowlist.symbols,
            BTreeSet::from([ReflectionSymbol::Class("Lcom/test/Foo;".to_owned())])
        );
        assert!(!allowlist.rename_disabled);
        let selected: Vec<_> = set
            .units
            .iter()
            .map(|unit| SelectorResolver::resolve(&unit.dex, &[]).expect("select all"))
            .collect();
        let config = MultiDexRewriteConfig {
            rename_selection: None,
            rename: Some(RenameConfig::default()),
            strip_metadata: false,
            conservative_cross_dex_reflection: true,
            flow: None,
            reflection_allowlist: Some(allowlist),
            protected_asset_paths: BTreeSet::new(),
        };
        let outputs = set.rewrite_selected(&config, &selected).expect("rewrite");
        assert_eq!(outputs.len(), 2);
        assert!(outputs
            .iter()
            .all(|output| !output.rename_skipped_for_cross_dex_reflection));
        let dex2 = parse(&outputs[1].bytes);
        assert_eq!(
            dex2.type_descriptor(dex2.classes[0].class_idx)
                .expect("descriptor"),
            "Lcom/test/Foo;"
        );
        let report = outputs[1].rename_report.as_ref().expect("rename report");
        assert_ne!(report.records.len(), 0);
        assert!(report
            .records
            .iter()
            .all(|record| record.old != "Lcom/test/Foo;"));
        // Control: without the allowlist the old blanket skip applies.
        let control = set
            .rewrite_selected(
                &MultiDexRewriteConfig {
                    rename_selection: None,
                    rename: Some(RenameConfig::default()),
                    ..MultiDexRewriteConfig::default()
                },
                &selected,
            )
            .expect("control rewrite");
        assert!(control
            .iter()
            .all(|output| output.rename_skipped_for_cross_dex_reflection));
    }
}
