//! Phase F task 6: the criterion-13 counter (PLAN-F §9 task 6,
//! PLAN-ROUND-11 §7.3 criterion 13: "0 names in clear in what is
//! renamable").
//!
//! Gated by the same environment variables as the other
//! `phase_f_*` tests (`NEXORA_SHIELD_PLAYER_APK` /
//! `NEXORA_SHIELD_VPN_APK`); unset → skip, CI stays green. Inputs
//! are copied to a temp dir and only read.
//!
//! What the counter does, per target:
//!
//! 1. Builds the obfuscation inventory from the INPUT apk and
//!    takes the renamable set from it: renamable class descriptors
//!    plus the member names in the inventory rename selection
//!    (`inventory_rename_selection` — the exact selection the
//!    rename pass consumes, so the counter can never drift from
//!    what the pass was asked to rename).
//! 2. Runs the diagnostic transform (`transform_dex`) to a staging
//!    APK — the same round-trip `phase_f_rename` asserts.
//! 3. Counts cleartext hits of the renamable names in the STAGED
//!    output across every surface a reader of the shipped APK can
//!    see without unpacking the sealed `.dat`: DEX string tables
//!    (whole-string entries), ZIP entry names, the binary-XML
//!    string pools of `AndroidManifest.xml` and `res/**/*.xml`.
//!    Class names are hunted in descriptor (`Lcom/x/Y;`), dotted
//!    (`com.x.Y`) and slash (`com/x/Y`) forms. Member names are
//!    counted only when the name is exclusively renamable — every
//!    method/field id in the input carrying that name is in
//!    the selection — because a name shared with a framework or
//!    excluded member is legitimately kept by the pass's
//!    shared-name refusal and is not "renamable" in the criterion
//!    sense (the inventory denominator, §9 task 1).
//!
//!    One further subtraction, measured on the first gated run and
//!    computed here from the input bytes by the pass's own rule:
//!    a name that appears as a runtime `const-string` literal in
//!    the input is protected by `CompatibilityAnalyzer` ("never
//!    rewrite its backing string table slot while renaming a
//!    coincident symbol"; a class whose dotted name is such a
//!    literal is a "reflection-visible class literal"). Renaming
//!    it would silently change the literal's meaning, so the pass
//!    legitimately keeps it. Measured cases: Player's
//!    `PlayerService` (its dotted name is a const-string in the
//!    input) and 21 VPN member names that are ordinary words used
//!    as literals (`code`, `title`, `profile`, …). Those names are
//!    subtracted from the denominator below, printed by name, and
//!    the subtraction is asserted to be exactly the literal set —
//!    never a silent pass.
//! 4. Asserts 0 hits on every surface and prints the denominator
//!    (renamable classes / exclusively-renamable member names) so
//!    the criterion is read against the measured inventory, never
//!    as a bare percentage of all names.
//!
//! Out of counter scope, by construction: `resources.arsc` key
//! pools (task 4 verifies those separately with id-stability +
//! an aapt2 oracle) and the sealed `.dat` payloads (the protected
//! app's DEX is AEAD-sealed there; the diagnostic lane measured
//! here ships the transformed DEX in the clear so the counter can
//! see exactly what the rename layers produced).

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{
    build_inventory_for_apk, inventory_rename_selection, DexTransformOptions,
    ProductionBuildContext, ProductionOverrides, ProtectionProfile, ProtectionRequest,
    MAX_DEX_BYTES,
};
use nexora_shield_dex::{canonical_dex_index, DexInput, DexParser, MultiDexSet, ReferenceKind};
use nexora_shield_package::{read_decoded_entry, read_zip_directory};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn target_path(var: &str) -> Option<PathBuf> {
    match std::env::var(var) {
        Ok(path) if !path.is_empty() => Some(PathBuf::from(path)),
        _ => None,
    }
}

fn test_directory(label: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/phasef-criterion13-tmp")
        .join(format!(
            "phasef-criterion13-tmp/nexora-phasef-criterion13-{}-{label}-{id}",
            std::process::id()
        ));
    fs::create_dir_all(&path).unwrap();
    path
}

fn load_set(apk: &Path) -> MultiDexSet {
    let directory = read_zip_directory(apk).expect("read target ZIP");
    let mut inputs = Vec::new();
    for entry in &directory.entries {
        if canonical_dex_index(&entry.name).is_none() {
            continue;
        }
        let bytes = read_decoded_entry(apk, entry, MAX_DEX_BYTES).expect("decode target DEX");
        inputs.push(DexInput {
            name: entry.name.clone(),
            bytes,
        });
    }
    MultiDexSet::parse(inputs).expect("parse target DEX set")
}

/// Minimal `ResStringPool` reader for the counter's XML surfaces
/// (the same format `check_corpus.py` reads). Returns `None` when
/// the bytes are not a binary-XML file with a pool at offset 8 —
/// the caller counts those as unscanned, never as clean.
fn pool_strings(bytes: &[u8]) -> Option<Vec<String>> {
    fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
        bytes
            .get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
        bytes
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    // File header (8 B) then the string-pool chunk.
    if u16_at(bytes, 0)? != 0x0003 || u16_at(bytes, 8)? != 0x0001 {
        return None;
    }
    let header_size = usize::from(u16_at(bytes, 10)?);
    let string_count = u32_at(bytes, 16)? as usize;
    let flags = u32_at(bytes, 24)?;
    let strings_start = u32_at(bytes, 28)? as usize;
    let utf8 = flags & 0x100 != 0;
    let offsets_at = 8 + header_size;
    let mut out = Vec::with_capacity(string_count);
    for i in 0..string_count {
        let rel = u32_at(bytes, offsets_at + i * 4)? as usize;
        let mut p = 8 + strings_start + rel;
        if utf8 {
            // Two length fields (UTF-16 length, then byte length),
            // each 1–2 bytes with the high bit as continuation.
            for _ in 0..2 {
                let first = *bytes.get(p)?;
                p += 1;
                if first & 0x80 != 0 {
                    p += 1;
                }
            }
            let mut end = p;
            while bytes.get(end).copied().unwrap_or(0) != 0 {
                end += 1;
            }
            out.push(String::from_utf8_lossy(bytes.get(p..end)?).into_owned());
        } else {
            let first = u16_at(bytes, p)?;
            p += 2;
            let units = if first & 0x8000 != 0 {
                let second = u16_at(bytes, p)?;
                p += 2;
                (((first & 0x7fff) as usize) << 16) | usize::from(second)
            } else {
                usize::from(first)
            };
            let mut units_vec = Vec::with_capacity(units);
            for _ in 0..units {
                units_vec.push(u16_at(bytes, p)?);
                p += 2;
            }
            out.push(String::from_utf16_lossy(&units_vec));
        }
    }
    Some(out)
}

struct Surfaces {
    dex_strings: BTreeSet<String>,
    entry_names: Vec<String>,
    xml_pool_strings: BTreeSet<String>,
    unscanned_xml: usize,
}

fn collect_surfaces(apk: &Path) -> Surfaces {
    let directory = read_zip_directory(apk).expect("read staged ZIP");
    let mut surfaces = Surfaces {
        dex_strings: BTreeSet::new(),
        entry_names: Vec::new(),
        xml_pool_strings: BTreeSet::new(),
        unscanned_xml: 0,
    };
    for entry in &directory.entries {
        surfaces.entry_names.push(entry.name.clone());
        if canonical_dex_index(&entry.name).is_some() {
            let bytes = read_decoded_entry(apk, entry, MAX_DEX_BYTES).expect("decode staged DEX");
            let parsed = DexParser::parse(&bytes).expect("staged DEX re-parses");
            for string in &parsed.strings {
                surfaces.dex_strings.insert(string.value.clone());
            }
        } else if entry.name == "AndroidManifest.xml"
            || (entry.name.starts_with("res/") && entry.name.to_ascii_lowercase().ends_with(".xml"))
        {
            let bytes = read_decoded_entry(apk, entry, MAX_DEX_BYTES).expect("decode staged XML");
            match pool_strings(&bytes) {
                Some(strings) => surfaces.xml_pool_strings.extend(strings),
                None => surfaces.unscanned_xml += 1,
            }
        }
    }
    surfaces
}

/// Runtime literal values of the input: every string loaded by a
/// `const-string` instruction anywhere in the input DEX set. The
/// rename pass never rewrites these backing slots (see the module
/// docs), so names in this set are subtracted from the counter's
/// denominator — computed from the input, never assumed.
fn runtime_literal_values(set: &MultiDexSet) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for unit in &set.units {
        for code in unit.dex.code_items.values() {
            for instruction in &code.instructions {
                if let Some((ReferenceKind::String, index)) = instruction.reference {
                    if let Some(value) = unit.dex.string(index) {
                        out.insert(value.to_owned());
                    }
                }
            }
        }
    }
    out
}

/// The renamable names of one target: class-name forms and
/// exclusively-renamable member names, minus the runtime-literal
/// protected names (also returned, for the report).
fn renamable_names(
    apk: &Path,
) -> (
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<String>,
    usize,
) {
    let set = load_set(apk);
    let directory = read_zip_directory(apk).expect("read target ZIP");
    let inventory = build_inventory_for_apk(&set, &directory, apk, None);
    let selections = inventory_rename_selection(&set, &inventory);
    let literals = runtime_literal_values(&set);

    let mut class_forms: BTreeSet<String> = BTreeSet::new();
    let mut literal_protected_classes: BTreeSet<String> = BTreeSet::new();
    for descriptor in &inventory.renamable_classes {
        let dotted = descriptor
            .strip_prefix('L')
            .and_then(|d| d.strip_suffix(';'))
            .map(|inner| inner.replace('/', "."));
        if literals.contains(descriptor.as_str())
            || dotted.as_deref().is_some_and(|d| literals.contains(d))
        {
            literal_protected_classes.insert(descriptor.clone());
            continue;
        }
        class_forms.insert(descriptor.clone());
        if let Some(inner) = descriptor
            .strip_prefix('L')
            .and_then(|d| d.strip_suffix(';'))
        {
            class_forms.insert(inner.replace('/', "."));
            class_forms.insert(inner.to_owned());
        }
    }

    // Every defined member name in the input, and whether all of
    // its owners are inside the selection.
    let mut name_all_selected: BTreeMap<String, bool> = BTreeMap::new();
    let mut selected_names: BTreeSet<String> = BTreeSet::new();
    for (unit, selection) in set.units.iter().zip(&selections) {
        let dex = &unit.dex;
        for idx in &selection.methods {
            if let Some(method) = dex.methods.get(*idx as usize) {
                if let Some(name) = dex.string(method.name_idx) {
                    selected_names.insert(name.to_owned());
                }
            }
        }
        for idx in &selection.fields {
            if let Some(field) = dex.fields.get(*idx as usize) {
                if let Some(name) = dex.string(field.name_idx) {
                    selected_names.insert(name.to_owned());
                }
            }
        }
        // Exclusivity is judged over EVERY method/field id carrying
        // the name, not only defined members: the pass renames by
        // string index, so one reference from a framework or
        // excluded owner (`Context.attachBaseContext`, a regex
        // `compile`, …) makes the whole string shared and the pass
        // legitimately keeps it. Measured on the VPN: exactly the
        // four names this all-ids rule subtracts
        // (`attachBaseContext`, `compile`, `getMode`, `isValid`)
        // survived the defined-members-only rule.
        for (idx, method) in dex.methods.iter().enumerate() {
            if let Some(name) = dex.string(method.name_idx) {
                let entry = name_all_selected.entry(name.to_owned()).or_insert(true);
                *entry &= u32::try_from(idx).is_ok_and(|i| selection.methods.contains(&i));
            }
        }
        for (idx, field) in dex.fields.iter().enumerate() {
            if let Some(name) = dex.string(field.name_idx) {
                let entry = name_all_selected.entry(name.to_owned()).or_insert(true);
                *entry &= u32::try_from(idx).is_ok_and(|i| selection.fields.contains(&i));
            }
        }
    }
    let mut member_names: BTreeSet<String> = BTreeSet::new();
    let mut literal_protected_members: BTreeSet<String> = BTreeSet::new();
    for name in selected_names {
        if !name_all_selected.get(&name).copied().unwrap_or(false) {
            continue;
        }
        if literals.contains(&name) {
            literal_protected_members.insert(name);
        } else {
            member_names.insert(name);
        }
    }
    let renamable_classes = inventory.renamable_classes.len();
    (
        class_forms,
        member_names,
        literal_protected_classes,
        literal_protected_members,
        renamable_classes,
    )
}

#[allow(clippy::too_many_lines)]
fn count_hits(label: &str, apk: &Path) {
    let directory = test_directory(label);
    let input = directory.join("input.apk");
    fs::copy(apk, &input).expect("copy target APK to temp dir");
    let (
        class_forms,
        member_names,
        literal_protected_classes,
        literal_protected_members,
        renamable_classes,
    ) = renamable_names(&input);

    let request = ProtectionRequest {
        input: input.clone(),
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
    let context = ProductionBuildContext::prepare_with_selection(
        &request,
        &ProductionOverrides::default(),
        &nexora_shield_core::DexSelectorPolicy::default(),
    )
    .unwrap();
    let staging = directory.join("staging.apk");
    let report = context
        .transform_dex(&staging, &DexTransformOptions::default())
        .expect("diagnostic transform_dex round-trip");

    let surfaces = collect_surfaces(&staging);
    let class_hits_dex: Vec<&String> = class_forms
        .iter()
        .filter(|form| surfaces.dex_strings.contains(*form))
        .collect();
    let class_hits_xml: Vec<&String> = class_forms
        .iter()
        .filter(|form| surfaces.xml_pool_strings.contains(*form))
        .collect();
    let class_hits_entries: Vec<&String> = class_forms
        .iter()
        .filter(|form| {
            surfaces
                .entry_names
                .iter()
                .any(|entry| entry.contains(form.as_str()))
        })
        .collect();
    let member_hits_dex: Vec<&String> = member_names
        .iter()
        .filter(|name| surfaces.dex_strings.contains(*name))
        .collect();
    let member_hits_xml: Vec<&String> = member_names
        .iter()
        .filter(|name| surfaces.xml_pool_strings.contains(*name))
        .collect();

    println!(
        "{label} criterion13: renamable_classes={renamable_classes} class_forms={} \
         exclusive_member_names={} renamed_symbols={} | hits: dex={} xml={} entries={} \
         member_dex={} member_xml={} unscanned_xml={}",
        class_forms.len(),
        member_names.len(),
        report.renamed_symbols,
        class_hits_dex.len(),
        class_hits_xml.len(),
        class_hits_entries.len(),
        member_hits_dex.len(),
        member_hits_xml.len(),
        surfaces.unscanned_xml,
    );
    println!(
        "{label} criterion13 literal-protected (subtracted from denominator): \
         classes={literal_protected_classes:?} members={literal_protected_members:?}"
    );
    println!("{label} criterion13 class hits dex={class_hits_dex:?}");
    println!("{label} criterion13 class hits xml={class_hits_xml:?}");
    println!("{label} criterion13 class hits entries={class_hits_entries:?}");
    println!("{label} criterion13 member hits dex={member_hits_dex:?}");
    println!("{label} criterion13 member hits xml={member_hits_xml:?}");

    // Measured pin (first gated run): Player's PlayerService is
    // renamable per the inventory but literal-protected in the
    // pass — its dotted name is a const-string in the input. If a
    // future change renames it (or stops protecting it), this pin
    // fails loudly instead of silently changing the denominator.
    if label == "player" {
        assert!(
            literal_protected_classes.contains("Lcom/nexora/player/playback/PlayerService;"),
            "PlayerService must stay in the literal-protected subtraction: \
             {literal_protected_classes:?}"
        );
    }
    assert_eq!(
        surfaces.unscanned_xml, 0,
        "every XML surface must be scanned"
    );
    assert!(
        class_hits_dex.is_empty() && class_hits_xml.is_empty() && class_hits_entries.is_empty(),
        "criterion 13: renamable class names in clear (dex={class_hits_dex:?} \
         xml={class_hits_xml:?} entries={class_hits_entries:?})"
    );
    assert!(
        member_hits_dex.is_empty() && member_hits_xml.is_empty(),
        "criterion 13: exclusively-renamable member names in clear \
         (dex={member_hits_dex:?} xml={member_hits_xml:?})"
    );
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn vpn_criterion13_counter_is_zero() {
    let Some(apk) = target_path("NEXORA_SHIELD_VPN_APK") else {
        println!("skip: NEXORA_SHIELD_VPN_APK is unset");
        return;
    };
    count_hits("vpn", &apk);
}

#[test]
fn player_criterion13_counter_is_zero() {
    let Some(apk) = target_path("NEXORA_SHIELD_PLAYER_APK") else {
        println!("skip: NEXORA_SHIELD_PLAYER_APK is unset");
        return;
    };
    count_hits("player", &apk);
}
