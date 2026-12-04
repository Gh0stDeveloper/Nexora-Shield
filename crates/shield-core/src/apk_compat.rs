//! Phase O.1.3 fail-closed APK-level binding gate.
//!
//! Until Android's compiled resource table/XML and native registration are
//! parsed and linked, the DEX-only fixed-layout writer MUST NOT publish
//! renamed symbols whose non-DEX ABI contracts cannot be rewritten.
use crate::{CoreError, Result};
use nexora_shield_dex::{CompatibilityAnalyzer, DexRewriteOutput, MultiDexSet};
use nexora_shield_package::{read_decoded_entry, ZipDirectory, ZipEntry};
use std::collections::BTreeMap;
use std::path::Path;

const MAX_CONTRACT_ENTRY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONTRACT_TOTAL_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NameKind {
    Class,
    Member,
}

fn name_kind(symbols: &[String]) -> NameKind {
    if symbols
        .iter()
        .any(|name| name.starts_with("class:") || name.starts_with("global-type-ref:"))
    {
        NameKind::Class
    } else {
        NameKind::Member
    }
}

#[derive(Debug, Clone)]
struct ChangedName {
    old: String,
    new: String,
    kind: NameKind,
}

fn checked_aliases(changed: &[ChangedName]) -> Result<BTreeMap<String, String>> {
    let mut aliases = BTreeMap::new();
    for record in changed
        .iter()
        .filter(|record| record.kind == NameKind::Class)
    {
        let old = record
            .old
            .strip_prefix('L')
            .and_then(|name| name.strip_suffix(';'));
        let new = record
            .new
            .strip_prefix('L')
            .and_then(|name| name.strip_suffix(';'));
        let (Some(old), Some(new)) = (old, new) else {
            return Err(CoreError::InvalidRequest(
                "O.1.3 requires canonical class descriptors for compiled XML relinking".into(),
            ));
        };
        let old_simple = old.rsplit('/').next().unwrap_or(old);
        let new_simple = new.rsplit('/').next().unwrap_or(new);
        for (before, after) in [
            (record.old.clone(), record.new.clone()),
            (old.replace('/', "."), new.replace('/', ".")),
            (format!(".{old_simple}"), format!(".{new_simple}")),
        ] {
            if aliases
                .insert(before.clone(), after.clone())
                .is_some_and(|previous| previous != after)
            {
                return Err(CoreError::InvalidRequest(format!(
                    "O.1.3 conflicting compiled XML alias for '{before}'"
                )));
            }
        }
    }
    Ok(aliases)
}

fn guard_text_reference(content: &str, changed: &[ChangedName], source: &str) -> Result<()> {
    for name in changed {
        let old = name.old.as_str();
        let mut aliases = vec![old.to_owned()];
        if name.kind == NameKind::Class {
            let core = old
                .trim_start_matches('[')
                .strip_prefix('L')
                .and_then(|s| s.strip_suffix(';'));
            if let Some(core) = core {
                let dotted = core.replace('/', ".");
                aliases.push(dotted);
                if let Some(simple) = core.rsplit('/').next() {
                    // Android manifests permit both .Relative and bare Class
                    // spellings. False positives are safer than breaking
                    // launcher/service/provider entrypoints.
                    aliases.push(format!(".{simple}"));
                    aliases.push(simple.to_owned());
                }
            }
        }
        let referenced = aliases.iter().any(|candidate| {
            let data = content.as_bytes();
            let target = candidate.as_bytes();
            // Full descriptors/dotted classes can appear as literal values.
            // Simple names must be properly quoted to avoid unrelated text.
            if target.len() < old.len() && name.kind == NameKind::Class {
                ["\"", "'"]
                    .iter()
                    .any(|quote| content.contains(&format!("{quote}{candidate}{quote}")))
            } else {
                data.windows(target.len()).any(|window| window == target)
            }
        });
        if referenced {
            return Err(CoreError::InvalidRequest(format!(
                "O.1.3 external Android binding in {source} needs a keep rule or linked resource rewrite"
            )));
        }
    }
    Ok(())
}

/// Validate every proposed rename against opaque, non-DEX APK contracts.
/// This is intentionally restrictive: no class/name rewrite is treated as
/// Android-installable merely because the DEX checksum and CFG are intact.
pub(crate) fn verify_apk_compatibility(
    path: &Path,
    directory: &ZipDirectory,
    set: &MultiDexSet,
    outputs: &[DexRewriteOutput],
) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut changed = Vec::new();
    for output in outputs {
        if let Some(report) = &output.rename_report {
            for record in &report.records {
                changed.push(ChangedName {
                    old: record.old.clone(),
                    new: record.new.clone(),
                    kind: name_kind(&record.symbols),
                });
            }
        }
    }
    if changed.is_empty() {
        return Ok(BTreeMap::new());
    }

    // Reflection API method IDs can exist without literal "forName" strings;
    // the dynamic target is not statically provable from a DEX name table.
    for unit in &set.units {
        let report = CompatibilityAnalyzer::analyze(&unit.dex)
            .map_err(|e| CoreError::InvalidRequest(format!("O.1.3 reflection analysis: {e}")))?;
        if report.reflection_detected {
            return Err(CoreError::InvalidRequest(
                "O.1.3 dynamic reflection prevents safe static symbol relinking".into(),
            ));
        }
        if !report.native_methods.is_empty() {
            return Err(CoreError::InvalidRequest(
                "O.1.3 DEX native-method linkage needs verified JNI registration".into(),
            ));
        }
    }

    verify_non_dex_entries(path, directory, &changed)
}

/// Byte search with a first-byte pre-filter, so a scan over a native
/// library stays cheap: the position loop only compares a full window
/// where the needle's first byte actually occurs.
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let mut offset = 0_usize;
    while let Some(relative) = haystack[offset..].iter().position(|byte| *byte == first) {
        let at = offset + relative;
        if haystack.len() - at < needle.len() {
            return false;
        }
        if &haystack[at..at + needle.len()] == needle {
            return true;
        }
        offset = at + 1;
    }
    false
}

/// Audit one native library against DEX renaming. It blocks renaming
/// when the library registers natives dynamically (`JNI_OnLoad`),
/// exports a static JNI binding for any of `class_descriptors`, or
/// contains any of those descriptors as bytes (a `FindClass` string
/// literal, full `L...;` form or slash form). Returns the blocking
/// reason, or `None` when the library is inert for renaming. Short
/// descriptors (fewer than 4 bytes in the scanned form) are not
/// byte-scanned: they would match everywhere, and their JNI binding
/// is still caught by the export check above.
pub(crate) fn audit_native_library_bytes(
    bytes: &[u8],
    name: &str,
    class_descriptors: &[&str],
) -> Option<String> {
    let Ok(evidence) = crate::android_jni::inspect_native_elf(bytes, name) else {
        return Some(format!(
            "native library {name} cannot be parsed as an ELF; renaming refused"
        ));
    };
    if evidence.has_jni_onload {
        return Some(format!(
            "native library {name} has JNI_OnLoad (dynamic registration); renaming refused"
        ));
    }
    for binding in &evidence.static_jni {
        for descriptor in class_descriptors {
            if crate::android_jni::references_renamed_class(binding, descriptor) {
                return Some(format!(
                    "native library {name} binds DEX class {descriptor} via JNI; renaming refused"
                ));
            }
        }
    }
    for descriptor in class_descriptors {
        let slash = descriptor.trim_start_matches('L').trim_end_matches(';');
        for candidate in [*descriptor, slash] {
            if candidate.len() < 4 {
                continue;
            }
            if contains_bytes(bytes, candidate.as_bytes()) {
                return Some(format!(
                    "native library {name} references DEX class {descriptor}; renaming refused"
                ));
            }
        }
    }
    None
}

/// Audit one native library entry from an APK against DEX renaming
/// (read + [`audit_native_library_bytes`]). Returns the blocking
/// reason, or `None` when the library is inert for renaming. An
/// unreadable or oversized entry blocks renaming (fail closed).
pub(crate) fn native_library_blocks_rename(
    path: &Path,
    entry: &ZipEntry,
    class_descriptors: &[&str],
) -> Option<String> {
    let Ok(bytes) = read_decoded_entry(path, entry, MAX_CONTRACT_ENTRY_BYTES) else {
        return Some(format!(
            "native library {} cannot be inspected; renaming refused",
            entry.name
        ));
    };
    audit_native_library_bytes(&bytes, &entry.name, class_descriptors)
}

fn guard_native_archive_entry(
    path: &Path,
    entry: &ZipEntry,
    total: &mut usize,
    changed: &[ChangedName],
) -> Result<()> {
    let name = entry.name.as_str();
    let size = usize::try_from(entry.uncompressed_size)
        .map_err(|_| CoreError::InvalidRequest("O.1.3 native library size overflow".into()))?;
    *total = total
        .checked_add(size)
        .ok_or_else(|| CoreError::InvalidRequest("O.1.3 native library budget overflow".into()))?;
    if size > MAX_CONTRACT_ENTRY_BYTES || *total > MAX_CONTRACT_TOTAL_BYTES {
        return Err(CoreError::InvalidRequest(
            "O.1.3 native ELF exceeds bounded inspection budget".into(),
        ));
    }
    let elf = read_decoded_entry(path, entry, MAX_CONTRACT_ENTRY_BYTES)?;
    // The renamed class descriptors: a renamed class is unsafe when
    // the library binds it (static JNI or `FindClass` bytes) or
    // registers natives dynamically (JNI_OnLoad). A library that
    // touches none of them is inert for renaming and passes.
    let renamed_classes: Vec<&str> = changed
        .iter()
        .filter(|change| change.kind == NameKind::Class)
        .map(|change| change.old.as_str())
        .collect();
    if let Some(reason) = audit_native_library_bytes(&elf, name, &renamed_classes) {
        return Err(CoreError::InvalidRequest(format!("O.1.3 {reason}")));
    }
    Ok(())
}

fn inspect_resource_entry(
    path: &Path,
    entry: &ZipEntry,
    total: &mut usize,
    changed: &[ChangedName],
    aliases: &BTreeMap<String, String>,
) -> Result<Option<Vec<u8>>> {
    let size = usize::try_from(entry.uncompressed_size)
        .map_err(|_| CoreError::InvalidRequest("O.1.3 resource table size overflow".into()))?;
    *total = total
        .checked_add(size)
        .ok_or_else(|| CoreError::InvalidRequest("O.1.3 resource table budget overflow".into()))?;
    if size > MAX_CONTRACT_ENTRY_BYTES || *total > MAX_CONTRACT_TOTAL_BYTES {
        return Err(CoreError::InvalidRequest(
            "O.1.3 resource table exceeds bounded inspection budget".into(),
        ));
    }
    let bytes = read_decoded_entry(path, entry, MAX_CONTRACT_ENTRY_BYTES)?;
    let rewritten = crate::android_resources::rewrite_resource_string_aliases(&bytes, aliases)?;
    for value in crate::android_resources::inspect_resource_table(&rewritten)? {
        // Reject unresolved class-name bindings in resource keys or values.
        guard_text_reference(&format!("\"{value}\""), changed, &entry.name)?;
    }
    if rewritten == bytes {
        Ok(None)
    } else {
        Ok(Some(rewritten))
    }
}

fn verify_non_dex_entries(
    path: &Path,
    directory: &ZipDirectory,
    changed: &[ChangedName],
) -> Result<BTreeMap<String, Vec<u8>>> {
    let aliases = checked_aliases(changed)?;
    // A manifest value can only bind a class: `android:name` (and
    // the other component attributes) always name a class. A member
    // name (method/field) can never be a manifest binding, so
    // checking members against manifest strings is a false positive
    // — a renamed method called `Main` would "match" the class value
    // `com.example.MainActivity` and refuse an otherwise safe rename.
    // Other text contracts keep the full list: a layout's
    // `android:onClick`, for example, really does bind a method.
    let manifest_changed: Vec<ChangedName> = changed
        .iter()
        .filter(|change| change.kind == NameKind::Class)
        .cloned()
        .collect();
    let mut linked_entries = BTreeMap::new();
    let mut total = 0_usize;
    let mut found_manifest = false;
    for entry in &directory.entries {
        let name = entry.name.as_str();
        let checked = if name == "AndroidManifest.xml" {
            &manifest_changed
        } else {
            changed
        };
        if name == "AndroidManifest.xml" {
            found_manifest = true;
        }
        if nexora_shield_dex::canonical_dex_index(name).is_some() {
            continue;
        }
        let extension = Path::new(name)
            .extension()
            .and_then(|suffix| suffix.to_str());
        if extension.is_some_and(|suffix| suffix.eq_ignore_ascii_case("so"))
            && name.starts_with("lib/")
        {
            // Round 6 carve-out: the guard audits the library against
            // the renamed classes (no JNI_OnLoad, no static JNI
            // binding, no FindClass reference to a renamed class). A
            // library that touches no renamed class is inert for
            // renaming and passes; it is copied byte-for-byte below.
            // Renaming is only enabled when `decide_rename` already
            // proved every library unrelated, so this is the second
            // line of defence, not a blind opt-in.
            guard_native_archive_entry(path, entry, &mut total, changed)?;
            continue;
        }
        if name.eq_ignore_ascii_case("resources.arsc") {
            if let Some(rewritten) =
                inspect_resource_entry(path, entry, &mut total, changed, &aliases)?
            {
                linked_entries.insert(name.to_owned(), rewritten);
            }
            continue;
        }
        let is_xml = name == "AndroidManifest.xml"
            || extension.is_some_and(|suffix| suffix.eq_ignore_ascii_case("xml"));
        let is_text = is_xml
            || extension.is_some_and(|suffix| {
                ["json", "txt", "properties", "cfg", "ini", "pro"]
                    .iter()
                    .any(|candidate| suffix.eq_ignore_ascii_case(candidate))
            });
        if !is_text {
            // All other entries are copied byte-for-byte. Their dynamic code
            // references cannot be certified by this diagnostic gate.
            continue;
        }
        let size = usize::try_from(entry.uncompressed_size)
            .map_err(|_| CoreError::InvalidRequest("O.1.3 external entry size overflow".into()))?;
        total = total.checked_add(size).ok_or_else(|| {
            CoreError::InvalidRequest("O.1.3 external contract total size overflow".into())
        })?;
        if size > MAX_CONTRACT_ENTRY_BYTES || total > MAX_CONTRACT_TOTAL_BYTES {
            return Err(CoreError::InvalidRequest(
                "O.1.3 external Android contracts exceed safe scan limits".into(),
            ));
        }
        let bytes = read_decoded_entry(path, entry, MAX_CONTRACT_ENTRY_BYTES)?;
        if is_xml && bytes.starts_with(&[0x03, 0x00, 0x08, 0x00]) {
            // Only AndroidManifest.xml component class-valued attributes have
            // an eligible linker. All other compiled XML contracts fail closed
            // if a renamed symbol is still referenced.
            let rewritten = if name == "AndroidManifest.xml" {
                crate::android_binary_xml::rewrite_manifest_class_aliases(&bytes, &aliases)?
            } else {
                bytes.clone()
            };
            let strings = crate::android_binary_xml::inspect_binary_xml(&rewritten)?;
            for value in strings {
                guard_text_reference(&format!("\"{value}\""), checked, name)?;
            }
            if rewritten != bytes {
                linked_entries.insert(name.to_owned(), rewritten);
            }
            continue;
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            CoreError::InvalidRequest(
                "O.1.3 non-UTF8 XML/configuration needs a verified reference remapper".into(),
            )
        })?;
        if is_xml && !text.trim_start().starts_with('<') {
            return Err(CoreError::InvalidRequest(
                "O.1.3 unrecognized Android XML format".into(),
            ));
        }
        guard_text_reference(text, checked, name)?;
    }
    if !found_manifest {
        return Err(CoreError::InvalidRequest(
            "O.1.3 AndroidManifest.xml is missing".into(),
        ));
    }
    Ok(linked_entries)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{guard_text_reference, verify_non_dex_entries, ChangedName, NameKind};
    use nexora_shield_package::{crc32_ieee, read_zip_directory};
    use std::fs;
    use std::path::PathBuf;

    fn write_u16(file: &mut fs::File, value: u16) {
        use std::io::Write as _;
        file.write_all(&value.to_le_bytes())
            .expect("write test ZIP");
    }

    fn write_u32(file: &mut fs::File, value: u32) {
        use std::io::Write as _;
        file.write_all(&value.to_le_bytes())
            .expect("write test ZIP");
    }

    /// Minimal stored (uncompressed) ZIP with the given entries, in
    /// order — enough for `read_zip_directory` + `read_decoded_entry`.
    fn write_stored_zip(path: &std::path::Path, entries: &[(&str, &[u8])]) {
        use std::io::Write as _;
        let mut file = fs::File::create(path).expect("create test ZIP");
        let mut central: Vec<u8> = Vec::new();
        let mut offset = 0_u32;
        for (name, data) in entries {
            let crc = crc32_ieee(data);
            let len = u32::try_from(data.len()).expect("entry len");
            file.write_all(&0x0403_4b50_u32.to_le_bytes())
                .expect("write test ZIP");
            write_u16(&mut file, 20);
            write_u16(&mut file, 0x0800);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u32(&mut file, crc);
            write_u32(&mut file, len);
            write_u32(&mut file, len);
            write_u16(&mut file, u16::try_from(name.len()).expect("name len"));
            write_u16(&mut file, 0);
            file.write_all(name.as_bytes()).expect("write test ZIP");
            file.write_all(data).expect("write test ZIP");
            central.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
            central.extend_from_slice(&20_u16.to_le_bytes());
            central.extend_from_slice(&20_u16.to_le_bytes());
            central.extend_from_slice(&0x0800_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central
                .extend_from_slice(&(u16::try_from(name.len()).expect("name len")).to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
            offset += 30 + u32::try_from(name.len()).expect("name len") + len;
        }
        let central_offset = offset;
        let central_len = u32::try_from(central.len()).expect("central len");
        file.write_all(&central).expect("write test ZIP");
        file.write_all(&0x0605_4b50_u32.to_le_bytes())
            .expect("write test ZIP");
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u16(
            &mut file,
            u16::try_from(entries.len()).expect("entry count"),
        );
        write_u16(
            &mut file,
            u16::try_from(entries.len()).expect("entry count"),
        );
        write_u32(&mut file, central_len);
        write_u32(&mut file, central_offset);
        write_u16(&mut file, 0);
    }

    fn class() -> Vec<ChangedName> {
        vec![ChangedName {
            old: "Lcom/test/A;".into(),
            new: "Lcom/test/Z;".into(),
            kind: NameKind::Class,
        }]
    }

    #[test]
    fn o13_manifest_application_and_relative_activity_are_rejected() {
        assert!(guard_text_reference(
            r#"<manifest package="com.test"><application android:name=".A"/></manifest>"#,
            &class(),
            "AndroidManifest.xml"
        )
        .is_err());
        assert!(guard_text_reference(
            r#"<manifest><activity android:name="com.test.A"/></manifest>"#,
            &class(),
            "AndroidManifest.xml"
        )
        .is_err());
        assert!(guard_text_reference(
            r#"<manifest><provider android:name="Lcom/test/A;"/></manifest>"#,
            &class(),
            "AndroidManifest.xml"
        )
        .is_err());
    }

    #[test]
    fn o13_xml_callback_and_config_class_reference_are_rejected() {
        let member = [ChangedName {
            old: "submit".into(),
            new: "abcdxy".into(),
            kind: NameKind::Member,
        }];
        assert!(guard_text_reference(
            r#"<Button android:onClick="submit"/>"#,
            &member,
            "res/layout/login.xml"
        )
        .is_err());
        assert!(
            guard_text_reference(r#"{"class":"com.test.A"}"#, &class(), "assets/config.json")
                .is_err()
        );
    }

    #[test]
    fn o13_unreferenced_plain_manifest_is_allowed() {
        assert!(guard_text_reference(
            r#"<manifest package="com.example"><application android:label="Title"/></manifest>"#,
            &class(),
            "AndroidManifest.xml"
        )
        .is_ok());
    }

    #[test]
    fn o13_manifest_member_substring_is_not_a_binding() {
        // A renamed method called `Main` is a substring of the
        // manifest class value `com.example.MainActivity` — that must
        // not refuse the rename (a manifest value can only bind a
        // class). A real class binding in the same manifest still
        // refuses.
        let manifest = b"<manifest package=\"com.example\"><application android:name=\"com.example.MainActivity\"/></manifest>";
        let directory: PathBuf =
            std::env::temp_dir().join(format!("nexora-shield-o13-manifest-{}", std::process::id()));
        if directory.exists() {
            let _ = fs::remove_dir_all(&directory);
        }
        fs::create_dir_all(&directory).expect("create test directory");
        let apk = directory.join("test.apk");
        write_stored_zip(&apk, &[("AndroidManifest.xml", manifest)]);
        let zip = read_zip_directory(&apk).expect("read test ZIP");
        let member = [ChangedName {
            old: "Main".into(),
            new: "x".into(),
            kind: NameKind::Member,
        }];
        assert!(
            verify_non_dex_entries(&apk, &zip, &member).is_ok(),
            "a member name that is a substring of a manifest class value must not refuse the rename"
        );
        let class = [ChangedName {
            old: "Lcom/example/MainActivity;".into(),
            new: "Lcom/example/Z;".into(),
            kind: NameKind::Class,
        }];
        assert!(
            verify_non_dex_entries(&apk, &zip, &class).is_err(),
            "a real class binding in the manifest must still refuse the rename"
        );
        let _ = fs::remove_dir_all(&directory);
    }
}
