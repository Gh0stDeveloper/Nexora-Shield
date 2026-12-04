//! Read-only DEX inspection for the Phase O.1 production planner.
//!
//! Extraction is bounded. ZIP STORE and DEFLATE are decoded with byte limits
//! and checksum verification; unsupported/malformed DEX fails closed.

use crate::{
    android_binary_xml::{runtime_manifest_application, runtime_manifest_contract},
    CoreError, DexSelectorPolicy, ProductionBuildContext, Result,
};
use nexora_shield_dex::{
    canonical_dex_index, CompatibilityAnalyzer, DexInput, MultiDexSet, ReflectionAllowlist,
    Selection, Selector, SelectorResolver, NO_INDEX,
};
use nexora_shield_package::{read_decoded_entry, read_zip_directory, sha256_file, ZipDirectory};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Maximum decoded size accepted for one DEX file in this first O.1 pass.
pub const MAX_DEX_BYTES: usize = 64 * 1024 * 1024;
/// Maximum combined DEX size to cap parser memory consumption.
pub const MAX_TOTAL_DEX_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexUnitPreflight {
    pub name: String,
    pub class_count: usize,
    pub method_count: usize,
    pub field_count: usize,
    pub selected_classes: usize,
    pub selected_methods: usize,
    pub selected_fields: usize,
    pub reflection_detected: bool,
    pub native_method_count: usize,
    pub protected_string_count: usize,
    pub dex_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexPreflight {
    pub units: Vec<DexUnitPreflight>,
    pub total_decoded_bytes: usize,
    pub inspected_input_sha256: String,
    /// Reflection detected in any unit of a multidex APK requires conservative
    /// cross-unit transformation policy; this is only an advisory preflight bit.
    pub cross_dex_reflection_risk: bool,
    /// Reflective call sites detected by the round-7 (R3) string-flow
    /// analysis across the set. The gate uses it together with
    /// `cross_dex_reflection_risk` to tell covered reflection (the
    /// allowlist vouches for every site) from reflection with no
    /// analysis to vouch for it. Zero when there is no reflection, or
    /// when reflection was only indicated by a literal with no call
    /// site found (fail-closed: the gate then treats the risk as
    /// uncovered).
    pub reflection_sites: usize,
    /// Symbols the allowlist protects: defined classes, methods and
    /// fields a reflective call can name.
    pub reflection_allowlist_symbols: usize,
    /// Sites whose name could not be resolved even to a prefix, in
    /// report form. Each one disables renaming for the whole set.
    pub reflection_unresolved_sites: Vec<String>,
    /// Manifest `android:name` as written (usually dotted, e.g.
    /// `com.example.App` or `.App`), when the app declares a custom
    /// Application. `None` for the default Application.
    pub custom_application: Option<String>,
    /// The custom Application's class descriptor, resolved against the
    /// manifest package (`Lcom/example/App;`). `None` when there is no
    /// custom Application or its name does not resolve to a descriptor.
    pub custom_application_descriptor: Option<String>,
    /// True only when the custom Application class is defined in one of
    /// the input DEX units AND its superclass chain reaches
    /// `android.app.Application` without leaving the DEX set. This is
    /// the preflight half of the round-6 delegating-stub contract: the
    /// eligibility gate accepts a custom Application exactly when this
    /// is true, because only then can the stub instantiate it and
    /// forward the lifecycle. False for the default Application.
    pub custom_application_delegatable: bool,
}

impl ProductionBuildContext {
    /// Parses and validates every canonical DEX from the source APK,
    /// checks cross-DEX class ownership, then runs conservative compatibility
    /// and default selector resolution. No files are modified.
    ///
    /// STORE and DEFLATE DEX decoding are bounded and checked against ZIP
    /// size and CRC metadata, but this remains a read-only diagnostic.
    ///
    /// # Errors
    ///
    /// Fails on input substitution, unsupported compression, size limits, malformed DEX,
    /// duplicated class definitions or inconsistent DEX inventory.
    pub fn inspect_dex(&self) -> Result<DexPreflight> {
        self.inspect_dex_with_selectors(self.selectors())
    }

    /// Inspect with bounded, explicit include/exclude rules. Selector matching
    /// is resolved globally across all DEX units; unmatched rules and empty
    /// effective selections are refused, rather than silently ignoring typos.
    ///
    /// # Errors
    ///
    /// Rejects malformed APK/DEX, stale inputs, unsupported selectors or
    /// empty effective selection without creating output or report files.
    pub fn inspect_dex_with_selectors(&self, policy: &DexSelectorPolicy) -> Result<DexPreflight> {
        self.verify_input_unchanged()?;
        let snapshot =
            crate::input_snapshot::InputSnapshot::capture(self.input(), self.input_sha256())?;
        let source = snapshot.path();
        let directory = read_zip_directory(&source)?;
        let mut inputs = Vec::new();
        let mut total_decoded_bytes = 0_usize;

        for entry in &directory.entries {
            if canonical_dex_index(&entry.name).is_none() {
                continue;
            }
            let decoded_size = usize::try_from(entry.uncompressed_size)
                .map_err(|_| CoreError::InvalidRequest("DEX size exceeds host limits".into()))?;
            if decoded_size > MAX_DEX_BYTES {
                return Err(CoreError::InvalidRequest(format!(
                    "DEX '{}' exceeds the {} byte inspection limit",
                    entry.name, MAX_DEX_BYTES
                )));
            }
            total_decoded_bytes = total_decoded_bytes
                .checked_add(decoded_size)
                .ok_or_else(|| CoreError::InvalidRequest("combined DEX size overflow".into()))?;
            if total_decoded_bytes > MAX_TOTAL_DEX_BYTES {
                return Err(CoreError::InvalidRequest(
                    "combined DEX size exceeds preflight memory budget".into(),
                ));
            }
            let bytes = read_decoded_entry(&source, entry, MAX_DEX_BYTES)?;
            inputs.push(DexInput {
                name: entry.name.clone(),
                bytes,
            });
        }

        if inputs.len() != self.dex_count() {
            return Err(CoreError::InvalidRequest(
                "DEX inventory changed after immutable planning".into(),
            ));
        }
        let set = MultiDexSet::parse(inputs)
            .map_err(|error| CoreError::InvalidRequest(format!("DEX validation: {error}")))?;
        let selected = resolve_effective_selection(&set, policy)?;
        let mut units = Vec::with_capacity(set.units.len());
        let mut reflection_count = 0_usize;
        for (unit, selection) in set.units.iter().zip(selected) {
            let compatibility = CompatibilityAnalyzer::analyze(&unit.dex).map_err(|error| {
                CoreError::InvalidRequest(format!(
                    "DEX '{}' compatibility analysis: {error}",
                    unit.name
                ))
            })?;
            if compatibility.reflection_detected {
                reflection_count += 1;
            }
            units.push(DexUnitPreflight {
                name: unit.name.clone(),
                class_count: unit.dex.classes.len(),
                method_count: unit.dex.methods.len(),
                field_count: unit.dex.fields.len(),
                selected_classes: selection.classes.len(),
                selected_methods: selection.methods.len(),
                selected_fields: selection.fields.len(),
                reflection_detected: compatibility.reflection_detected,
                native_method_count: compatibility.native_methods.len(),
                protected_string_count: compatibility.protected_string_indices.len(),
                dex_version: unit.dex.header.version.clone(),
            });
        }

        // Detect ordinary changes to input bytes while analysis was running.
        // Execution still has to repeat identity validation at its boundary.
        self.verify_input_unchanged()?;
        // Round 6: a custom Application is no longer a preflight
        // rejection — it is a delegation target the stub must serve.
        // Record what the manifest declares and whether the DEX set can
        // actually back it; the gate enforces the contract strictly.
        // Lenient on purpose: an unreadable manifest (e.g. a text
        // manifest) yields "no custom Application", and the gate — which
        // re-reads the manifest strictly — refuses that input anyway.
        let (custom_application, custom_application_descriptor, custom_application_delegatable) =
            inspect_custom_application(&source, &directory, &set);
        // Round 7 (R3): the reflection allowlist for the gate. The
        // analysis never fails (a malformed method degrades to
        // unresolvable sites), so there is no failure to record.
        let allowlist = ReflectionAllowlist::analyze_set(&set);
        Ok(DexPreflight {
            units,
            total_decoded_bytes,
            inspected_input_sha256: self.input_sha256().to_owned(),
            cross_dex_reflection_risk: set.units.len() > 1 && reflection_count > 0,
            reflection_sites: allowlist.sites.len(),
            reflection_allowlist_symbols: allowlist.symbols.len(),
            reflection_unresolved_sites: allowlist.unresolved_descriptions(),
            custom_application,
            custom_application_descriptor,
            custom_application_delegatable,
        })
    }

    /// Verify preflight input identity before handing off to a new stage.
    ///
    /// # Errors
    ///
    /// Fails if source APK content changed since creation of the plan.
    pub fn verify_input_unchanged(&self) -> Result<()> {
        let hash = sha256_file(self.input())?;
        if hash != self.input_sha256() {
            return Err(CoreError::InvalidRequest(
                "input APK changed after production plan creation".into(),
            ));
        }
        Ok(())
    }
}

/// Read the manifest's declared Application (if any) and prove — or
/// fail to prove — that the DEX set can back the delegating stub for
/// it. Lenient by design: any unreadable manifest, any unresolvable
/// name, any missing class yields `(None, None, false)` or
/// `(Some(name), None, false)`; the eligibility gate re-reads the
/// manifest strictly and fails closed there, so preflight never invents
/// a delegation target and never breaks inspection of inputs the gate
/// will refuse anyway (e.g. a text manifest).
fn inspect_custom_application(
    source: &Path,
    directory: &ZipDirectory,
    set: &MultiDexSet,
) -> (Option<String>, Option<String>, bool) {
    let application = (|| -> Result<(String, String)> {
        let entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == "AndroidManifest.xml")
            .ok_or_else(|| {
                CoreError::InvalidRequest("input APK has no AndroidManifest.xml".into())
            })?;
        let bytes = read_decoded_entry(source, entry, 16 * 1024 * 1024)?;
        let (package, _) = runtime_manifest_contract(&bytes)
            .map_err(|error| CoreError::InvalidRequest(format!("{error}")))?;
        let application = runtime_manifest_application(&bytes)
            .map_err(|error| CoreError::InvalidRequest(format!("{error}")))?
            .ok_or_else(|| CoreError::InvalidRequest("no custom Application".into()))?;
        Ok((package, application))
    })();
    let Ok((package, application)) = application else {
        return (None, None, false);
    };
    let Some(descriptor) = resolve_application_descriptor(&package, &application) else {
        return (Some(application), None, false);
    };
    let delegatable = application_class_delegatable(set, &descriptor);
    (Some(application), Some(descriptor), delegatable)
}

/// Resolve a manifest `android:name` to a class descriptor.
///
/// Accepts the forms a real manifest uses: a fully qualified dotted
/// name (`com.example.App`), a package-relative name (`.App`), a
/// bare name (`App`, resolved against the package), and an already
/// descriptor-shaped name (`Lcom/example/App;`, passed through when
/// well-formed). Anything else — empty, mixed separators, empty
/// segments, non-identifier characters — resolves to `None`: the
/// delegating stub cannot be asked to instantiate a name that is not
/// a class.
pub(crate) fn resolve_application_descriptor(package: &str, name: &str) -> Option<String> {
    if name.is_empty() || name.chars().any(char::is_whitespace) {
        return None;
    }
    if name.starts_with('L') && name.ends_with(';') {
        return valid_descriptor(name).then(|| name.to_owned());
    }
    if name.contains('/') || name.contains(';') {
        return None;
    }
    let dotted = if let Some(relative) = name.strip_prefix('.') {
        if relative.is_empty() {
            return None;
        }
        format!("{package}.{relative}")
    } else if name.contains('.') {
        name.to_owned()
    } else {
        format!("{package}.{name}")
    };
    if dotted
        .split('.')
        .any(|segment| !valid_java_segment(segment))
    {
        return None;
    }
    Some(format!("L{};", dotted.replace('.', "/")))
}

/// True when every `.`-separated segment of a dotted class name is a
/// non-empty Java identifier (letters, digits after the first
/// character, `_`, `$`).
fn valid_java_segment(segment: &str) -> bool {
    let mut chars = segment.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' || first == '$' => {}
        _ => return false,
    }
    chars.all(|char| char.is_ascii_alphanumeric() || char == '_' || char == '$')
}

/// True when a descriptor is well-formed: `L` + `/`-separated
/// non-empty identifier segments + `;`.
fn valid_descriptor(descriptor: &str) -> bool {
    let Some(inner) = descriptor
        .strip_prefix('L')
        .and_then(|rest| rest.strip_suffix(';'))
    else {
        return false;
    };
    !inner.is_empty() && inner.split('/').all(valid_java_segment)
}

/// True when the class named by `descriptor` is defined in one of the
/// DEX units and its superclass chain reaches
/// `android.app.Application` without leaving the DEX set.
///
/// The chain walk stops at the first superclass it cannot find in the
/// set: an Application subclass whose parent is a library class the
/// APK does not define cannot be proven an Application here, so it is
/// not delegatable (fail closed, never assumed). `android.app.Application`
/// itself is an SDK class, never defined in an app DEX, so reaching it
/// by name is success — the walk does not require it to be defined.
/// Cycles and roots without Application (`java.lang.Object`, no
/// superclass) are not delegatable.
pub(crate) fn application_class_delegatable(set: &MultiDexSet, descriptor: &str) -> bool {
    const APPLICATION: &str = "Landroid/app/Application;";
    let mut superclasses: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    for unit in &set.units {
        for class in &unit.dex.classes {
            let Some(class_descriptor) = unit.dex.type_descriptor(class.class_idx) else {
                continue;
            };
            let superclass = if class.superclass_idx == NO_INDEX {
                None
            } else {
                unit.dex.type_descriptor(class.superclass_idx)
            };
            superclasses.insert(class_descriptor, superclass);
        }
    }
    let mut current = descriptor;
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    loop {
        if !visited.insert(current) {
            return false;
        }
        let Some(superclass) = superclasses.get(current) else {
            return false;
        };
        match superclass {
            Some(superclass) if *superclass == APPLICATION => return true,
            Some(superclass) => current = superclass,
            None => return false,
        }
    }
}

pub(crate) fn resolve_effective_selection(
    set: &MultiDexSet,
    policy: &DexSelectorPolicy,
) -> Result<Vec<Selection>> {
    let mut selected = vec![Selection::default(); set.units.len()];
    if policy.includes().is_empty() {
        for (slot, unit) in selected.iter_mut().zip(&set.units) {
            *slot = SelectorResolver::resolve(&unit.dex, &[]).map_err(|error| {
                CoreError::InvalidRequest(format!("DEX selector resolution: {error}"))
            })?;
        }
    }
    for selector in policy.includes() {
        let matches = resolve_selector_across_dex(set, selector)?;
        if matches.iter().all(Selection::is_empty) {
            return Err(CoreError::InvalidRequest(format!(
                "include selector matched no defined DEX symbols: {}",
                selector.class_pattern
            )));
        }
        for (slot, matches) in selected.iter_mut().zip(matches) {
            slot.union_with(&matches);
        }
    }
    for selector in policy.excludes() {
        let matches = resolve_selector_across_dex(set, selector)?;
        if matches.iter().all(Selection::is_empty) {
            return Err(CoreError::InvalidRequest(format!(
                "exclude selector matched no defined DEX symbols: {}",
                selector.class_pattern
            )));
        }
        for (slot, matches) in selected.iter_mut().zip(matches) {
            slot.subtract(&matches);
        }
    }
    if selected.iter().all(Selection::is_empty) {
        return Err(CoreError::InvalidRequest(
            "effective DEX selector selection is empty".into(),
        ));
    }

    Ok(selected)
}

fn resolve_selector_across_dex(set: &MultiDexSet, selector: &Selector) -> Result<Vec<Selection>> {
    let mut selections = Vec::with_capacity(set.units.len());
    for unit in &set.units {
        let matched = SelectorResolver::resolve(&unit.dex, std::slice::from_ref(selector))
            .map_err(|error| {
                CoreError::InvalidRequest(format!(
                    "DEX '{}' selector resolution: {error}",
                    unit.name
                ))
            })?;
        selections.push(matched);
    }
    Ok(selections)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use crate::android_binary_xml::set_application_name;
    use nexora_shield_dex::{DEX_ENDIAN_CONSTANT, DEX_HEADER_SIZE};
    use nexora_shield_package::rewrite_stored_entries;
    use std::collections::BTreeMap as Map;
    use std::fs;

    const PACKAGE: &str = "dev.nexora.shield.fixture";

    #[test]
    fn resolve_application_descriptor_cases() {
        assert_eq!(
            resolve_application_descriptor(PACKAGE, "com.example.App").as_deref(),
            Some("Lcom/example/App;")
        );
        assert_eq!(
            resolve_application_descriptor(PACKAGE, ".App").as_deref(),
            Some("Ldev/nexora/shield/fixture/App;")
        );
        assert_eq!(
            resolve_application_descriptor(PACKAGE, "App").as_deref(),
            Some("Ldev/nexora/shield/fixture/App;")
        );
        assert_eq!(
            resolve_application_descriptor(PACKAGE, "Lcom/example/App;").as_deref(),
            Some("Lcom/example/App;")
        );
        for bad in [
            "",
            ".",
            "com..App",
            "com.example.",
            ".App.",
            "com/example/App",
            "Lcom/example/App",
            "com.example.App;",
            "com.exam ple.App",
            "L;",
            "Lcom//App;",
            "123App",
        ] {
            assert_eq!(
                resolve_application_descriptor(PACKAGE, bad),
                None,
                "name {bad:?} must not resolve"
            );
        }
    }

    /// Minimal one-class synthetic DEX (adapted from the `build_test_dex`
    /// fixture builder in `tests/common`): the class has one void method
    /// and the chosen superclass, so delegation-chain tests can use a
    /// real `Application` subclass without a JDK.
    fn build_test_dex_with_superclass(
        class_descriptor: &str,
        method_name: &str,
        superclass: &str,
    ) -> Vec<u8> {
        let strings = [class_descriptor, superclass, "V", method_name, "A.java"];
        let string_ids_off = DEX_HEADER_SIZE;
        let type_ids_off = string_ids_off + u32::try_from(strings.len()).expect("len") * 4;
        let proto_ids_off = type_ids_off + 3 * 4;
        let method_ids_off = proto_ids_off + 12;
        let class_defs_off = method_ids_off + 8;
        let data_off = class_defs_off + 32;
        let mut bytes = vec![0_u8; data_off as usize];
        let mut string_offsets = Vec::with_capacity(strings.len());
        for value in strings {
            string_offsets.push(u32::try_from(bytes.len()).expect("len"));
            write_uleb128(
                &mut bytes,
                u32::try_from(value.encode_utf16().count()).expect("len"),
            );
            bytes.extend_from_slice(value.as_bytes());
            bytes.push(0);
        }
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        let code_off = u32::try_from(bytes.len()).expect("len");
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, 1);
        push_u16(&mut bytes, 0x000e);
        let class_data_off = u32::try_from(bytes.len()).expect("len");
        write_uleb128(&mut bytes, 0);
        write_uleb128(&mut bytes, 0);
        write_uleb128(&mut bytes, 1);
        write_uleb128(&mut bytes, 0);
        write_uleb128(&mut bytes, 0);
        write_uleb128(&mut bytes, 0x0009);
        write_uleb128(&mut bytes, code_off);
        let file_size = u32::try_from(bytes.len()).expect("len");
        bytes[0..8].copy_from_slice(b"dex\n035\0");
        put_u32(&mut bytes, 32, file_size);
        put_u32(&mut bytes, 36, DEX_HEADER_SIZE);
        put_u32(&mut bytes, 40, DEX_ENDIAN_CONSTANT);
        put_u32(&mut bytes, 44, 0);
        put_u32(&mut bytes, 48, 0);
        put_u32(&mut bytes, 52, 0);
        put_u32(&mut bytes, 56, u32::try_from(strings.len()).expect("len"));
        put_u32(&mut bytes, 60, string_ids_off);
        put_u32(&mut bytes, 64, 3);
        put_u32(&mut bytes, 68, type_ids_off);
        put_u32(&mut bytes, 72, 1);
        put_u32(&mut bytes, 76, proto_ids_off);
        put_u32(&mut bytes, 80, 0);
        put_u32(&mut bytes, 84, 0);
        put_u32(&mut bytes, 88, 1);
        put_u32(&mut bytes, 92, method_ids_off);
        put_u32(&mut bytes, 96, 1);
        put_u32(&mut bytes, 100, class_defs_off);
        put_u32(&mut bytes, 104, file_size - data_off);
        put_u32(&mut bytes, 108, data_off);
        for (index, offset) in string_offsets.iter().enumerate() {
            put_u32(&mut bytes, string_ids_off as usize + index * 4, *offset);
        }
        put_u32(&mut bytes, type_ids_off as usize, 0);
        put_u32(&mut bytes, type_ids_off as usize + 4, 1);
        put_u32(&mut bytes, type_ids_off as usize + 8, 2);
        put_u32(&mut bytes, proto_ids_off as usize, 2);
        put_u32(&mut bytes, proto_ids_off as usize + 4, 2);
        put_u32(&mut bytes, proto_ids_off as usize + 8, 0);
        put_u16(&mut bytes, method_ids_off as usize, 0);
        put_u16(&mut bytes, method_ids_off as usize + 2, 0);
        put_u32(&mut bytes, method_ids_off as usize + 4, 3);
        put_u32(&mut bytes, class_defs_off as usize, 0);
        put_u32(&mut bytes, class_defs_off as usize + 4, 1);
        put_u32(&mut bytes, class_defs_off as usize + 8, 1);
        put_u32(&mut bytes, class_defs_off as usize + 12, 0);
        put_u32(&mut bytes, class_defs_off as usize + 16, 4);
        put_u32(&mut bytes, class_defs_off as usize + 20, 0);
        put_u32(&mut bytes, class_defs_off as usize + 24, class_data_off);
        put_u32(&mut bytes, class_defs_off as usize + 28, 0);
        nexora_shield_dex::refresh_integrity(&mut bytes).expect("refresh fixture integrity");
        bytes
    }

    fn write_uleb128(output: &mut Vec<u8>, mut value: u32) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            output.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn push_u16(output: &mut Vec<u8>, value: u16) {
        output.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(output: &mut Vec<u8>, value: u32) {
        output.extend_from_slice(&value.to_le_bytes());
    }

    fn put_u16(output: &mut [u8], offset: usize, value: u16) {
        output[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(output: &mut [u8], offset: usize, value: u32) {
        output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn fixture_dex() -> Vec<u8> {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/executor_fixture/executor_fixture.apk");
        let directory = read_zip_directory(&fixture).expect("read fixture ZIP");
        let entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == "classes.dex")
            .expect("fixture classes.dex");
        read_decoded_entry(&fixture, entry, MAX_DEX_BYTES).expect("decode fixture DEX")
    }

    fn parse_set(inputs: Vec<DexInput>) -> MultiDexSet {
        MultiDexSet::parse(inputs).expect("parse synthetic DEX set")
    }

    #[test]
    fn delegatable_rejects_real_fixture_classes() {
        let set = parse_set(vec![DexInput {
            name: "classes.dex".into(),
            bytes: fixture_dex(),
        }]);
        // `Secrets` extends Object, `MainActivity` extends Activity:
        // neither is an Application subclass, so neither is delegatable.
        assert!(!application_class_delegatable(
            &set,
            "Ldev/nexora/shield/fixture/Secrets;"
        ));
        assert!(!application_class_delegatable(
            &set,
            "Ldev/nexora/shield/fixture/MainActivity;"
        ));
        // A class that is not defined at all is not delegatable either.
        assert!(!application_class_delegatable(
            &set,
            "Ldev/nexora/shield/fixture/NoSuchApp;"
        ));
    }

    #[test]
    fn delegatable_accepts_an_application_subclass_and_a_two_level_chain() {
        let app =
            build_test_dex_with_superclass("Lcom/test/MyApp;", "run", "Landroid/app/Application;");
        let set = parse_set(vec![DexInput {
            name: "classes.dex".into(),
            bytes: app,
        }]);
        assert!(application_class_delegatable(&set, "Lcom/test/MyApp;"));

        // Two-level chain across two DEX units: MyApp -> BaseApp (in
        // classes2.dex) -> android.app.Application.
        let derived =
            build_test_dex_with_superclass("Lcom/test/MyApp;", "run", "Lcom/test/BaseApp;");
        let base = build_test_dex_with_superclass(
            "Lcom/test/BaseApp;",
            "run",
            "Landroid/app/Application;",
        );
        let chained = parse_set(vec![
            DexInput {
                name: "classes.dex".into(),
                bytes: derived,
            },
            DexInput {
                name: "classes2.dex".into(),
                bytes: base,
            },
        ]);
        assert!(application_class_delegatable(&chained, "Lcom/test/MyApp;"));
        // The chain must not leave the DEX set: a parent that is not
        // defined anywhere is fail-closed, not assumed.
        let orphan =
            build_test_dex_with_superclass("Lcom/test/OrphanApp;", "run", "Lcom/test/MissingBase;");
        let orphan_set = parse_set(vec![DexInput {
            name: "classes.dex".into(),
            bytes: orphan,
        }]);
        assert!(!application_class_delegatable(
            &orphan_set,
            "Lcom/test/OrphanApp;"
        ));
    }

    fn fixture_manifest() -> Vec<u8> {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/executor_fixture/executor_fixture.apk");
        let directory = read_zip_directory(&fixture).expect("read fixture ZIP");
        let entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == "AndroidManifest.xml")
            .expect("fixture manifest");
        read_decoded_entry(&fixture, entry, 16 * 1024 * 1024).expect("decode fixture manifest")
    }

    fn variant_apk(
        directory: &Path,
        name: &str,
        replacements: &Map<String, Vec<u8>>,
    ) -> std::path::PathBuf {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/executor_fixture/executor_fixture.apk");
        let output = directory.join(name);
        rewrite_stored_entries(&fixture, &output, replacements).expect("rewrite fixture APK");
        output
    }

    fn test_directory(label: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "nexora-shield-core-preflight-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create test directory");
        path
    }

    #[test]
    fn inspect_custom_application_reads_the_manifest_and_the_dex_set() {
        let directory = test_directory("default");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/executor_fixture/executor_fixture.apk");
        let zip = read_zip_directory(&fixture).expect("read fixture ZIP");
        let set = parse_set(vec![DexInput {
            name: "classes.dex".into(),
            bytes: fixture_dex(),
        }]);
        // Default Application: nothing declared, nothing delegatable.
        assert_eq!(
            inspect_custom_application(&fixture, &zip, &set),
            (None, None, false)
        );

        // Manifest naming `Secrets` (defined, but an Object subclass):
        // recorded with its descriptor, not delegatable.
        let manifest =
            set_application_name(&fixture_manifest(), "dev.nexora.shield.fixture.Secrets")
                .expect("name Secrets in the manifest");
        let variant = variant_apk(
            &directory,
            "secrets-app.apk",
            &Map::from([("AndroidManifest.xml".to_owned(), manifest)]),
        );
        let zip = read_zip_directory(&variant).expect("read variant ZIP");
        assert_eq!(
            inspect_custom_application(&variant, &zip, &set),
            (
                Some("dev.nexora.shield.fixture.Secrets".to_owned()),
                Some("Ldev/nexora/shield/fixture/Secrets;".to_owned()),
                false
            )
        );

        // Manifest naming a real Application subclass defined in the
        // DEX set: recorded and delegatable.
        let app_dex = build_test_dex_with_superclass(
            "Ldev/nexora/shield/fixture/MyApp;",
            "run",
            "Landroid/app/Application;",
        );
        let manifest = set_application_name(&fixture_manifest(), "dev.nexora.shield.fixture.MyApp")
            .expect("name MyApp in the manifest");
        let variant = variant_apk(
            &directory,
            "my-app.apk",
            &Map::from([
                ("AndroidManifest.xml".to_owned(), manifest),
                ("classes.dex".to_owned(), app_dex.clone()),
            ]),
        );
        let zip = read_zip_directory(&variant).expect("read variant ZIP");
        let set = parse_set(vec![DexInput {
            name: "classes.dex".into(),
            bytes: app_dex,
        }]);
        assert_eq!(
            inspect_custom_application(&variant, &zip, &set),
            (
                Some("dev.nexora.shield.fixture.MyApp".to_owned()),
                Some("Ldev/nexora/shield/fixture/MyApp;".to_owned()),
                true
            )
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn inspect_custom_application_is_lenient_about_an_unreadable_manifest() {
        // A text manifest cannot carry the contract: preflight records
        // nothing and the gate (which reads it strictly) refuses the
        // input — preflight itself must not fail the inspection.
        let directory = test_directory("text-manifest");
        let variant = variant_apk(
            &directory,
            "text.apk",
            &Map::from([("AndroidManifest.xml".to_owned(), b"<manifest/>".to_vec())]),
        );
        let zip = read_zip_directory(&variant).expect("read variant ZIP");
        let set = parse_set(vec![DexInput {
            name: "classes.dex".into(),
            bytes: fixture_dex(),
        }]);
        assert_eq!(
            inspect_custom_application(&variant, &zip, &set),
            (None, None, false)
        );
        let _ = fs::remove_dir_all(&directory);
    }
}
