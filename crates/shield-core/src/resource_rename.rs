//! Phase F task 4: resource inventory + rename driver.
//!
//! Plans same-length renames of file-backed `res/` entries: the zip
//! entry name, the per-package arsc key-pool entry name and the
//! global-pool file-path string all change together, while every
//! resource id stays byte-identical (see
//! [`crate::android_resources::rewrite_resource_key_names`]).
//!
//! Only file-backed entries are rename candidates: an entry whose
//! arsc value is a `res/...` path that exists as a zip entry.
//! Value-only entries (`strings`, `colors`, … compiled into the
//! table alone) keep their names — they carry no filename in clear,
//! and name-based lookups against them (other apps, `getIdentifier`
//! with an unproven flow) cannot be ruled out from the DEX alone.
//!
//! Exclusions are recorded with a machine-readable reason each, in
//! the evidence pattern of task 1 (counts + up to
//! [`MAX_RESOURCE_EXAMPLES`] examples, never full lists):
//!
//! * `getidentifier-name` — the key name is a `getIdentifier` literal
//!   the reflection allowlist proved (task 1 oracle); renaming it
//!   would break the by-name lookup at runtime.
//! * `dex-literal-reference` — the entry path or key name appears as
//!   an exact DEX string literal (an unproven by-name use).
//! * `widget-provider-xml` / `fileprovider-paths-xml` — `res/xml`
//!   entries the system resolves as `appwidget-provider` metadata or
//!   `FileProvider` path configuration; their names are contracts.
//! * `custom-view-layout` — layouts carrying a custom-view element:
//!   inflated screens the boot leg never opens stay untouched.
//! * `value-only-entry`, `path-not-under-res`, `missing-zip-entry`,
//!   `shared-key-index`, `unusual-entry-name`, `name-collision` —
//!   structural cases the writer could not rename safely.

use crate::android_resources::{resource_id_map, rewrite_resource_key_names};
use crate::Result;
use nexora_shield_package::{read_decoded_entry, ZipDirectory};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Examples per exclusion reason in the evidence.
pub const MAX_RESOURCE_EXAMPLES: usize = 5;

const MAX_ARSC_BYTES: usize = 16 * 1024 * 1024;
const MAX_RES_XML_BYTES: usize = 16 * 1024 * 1024;

/// Why a resource entry was not renamed. Variants are
/// machine-readable: the evidence copies them verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub enum ResourceExclusionReason {
    /// Key name proven as a `getIdentifier` literal (task 1 oracle).
    GetIdentifierName,
    /// Entry path or key name is an exact DEX string literal.
    DexLiteralReference,
    /// `res/xml` appwidget-provider metadata (system-resolved name).
    WidgetProviderXml,
    /// `res/xml` `FileProvider` paths configuration.
    FileProviderPathsXml,
    /// Layout carrying a custom-view element tag.
    CustomViewLayout,
    /// Value-only arsc entry (no `res/` file behind it).
    ValueOnlyEntry,
    /// File path is not under `res/`.
    PathNotUnderRes,
    /// Arsc file path has no matching zip entry.
    MissingZipEntry,
    /// Key-pool index shared with another entry.
    SharedKeyIndex,
    /// Entry name shape the token generator cannot rename safely.
    UnusualEntryName,
    /// Generated name collided everywhere it was tried.
    NameCollision,
}

impl ResourceExclusionReason {
    /// Stable machine-readable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GetIdentifierName => "getidentifier-name",
            Self::DexLiteralReference => "dex-literal-reference",
            Self::WidgetProviderXml => "widget-provider-xml",
            Self::FileProviderPathsXml => "fileprovider-paths-xml",
            Self::CustomViewLayout => "custom-view-layout",
            Self::ValueOnlyEntry => "value-only-entry",
            Self::PathNotUnderRes => "path-not-under-res",
            Self::MissingZipEntry => "missing-zip-entry",
            Self::SharedKeyIndex => "shared-key-index",
            Self::UnusualEntryName => "unusual-entry-name",
            Self::NameCollision => "name-collision",
        }
    }
}

/// One exclusion reason in the evidence: exact count plus up to
/// [`MAX_RESOURCE_EXAMPLES`] example `type/key` names.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ResourceExclusionSummary {
    pub reason: ResourceExclusionReason,
    pub count: usize,
    pub examples: Vec<String>,
}

/// One planned resource rename: zip entries, arsc key name and arsc
/// file paths change together; the resource id does not. An id with
/// several configurations carries one `(old, new)` zip pair per
/// configuration file (`res/layout/x.xml`, `res/layout-v21/x.xml`, …).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedResourceRename {
    /// Resource id (`0x7fTTNNNN`), unchanged by the rename.
    pub resource_id: u32,
    /// Arsc type name (`layout`, `drawable`, …).
    pub type_name: String,
    pub old_key: String,
    pub new_key: String,
    /// Zip entry old → new pairs, one per configuration file.
    pub entries: Vec<(String, String)>,
}

/// The resource rename plan for one APK.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceRenamePlan {
    /// Planned renames, in resource-id order.
    pub renames: Vec<PlannedResourceRename>,
    /// Exclusions by reason (counts + examples), in reason order.
    pub excluded: Vec<ResourceExclusionSummary>,
    /// False when the APK carries no `resources.arsc` at all: the
    /// caller records the disabled reason instead of renaming.
    pub arsc_present: bool,
}

impl ResourceRenamePlan {
    /// Zip entry old → new map for the entry-rename pass.
    #[must_use]
    pub fn zip_rename_map(&self) -> BTreeMap<String, String> {
        self.renames
            .iter()
            .flat_map(|rename| rename.entries.iter().cloned())
            .collect()
    }

    /// Resource id → new key name, for the arsc writer.
    #[must_use]
    pub fn key_renames(&self) -> BTreeMap<u32, String> {
        self.renames
            .iter()
            .map(|rename| (rename.resource_id, rename.new_key.clone()))
            .collect()
    }

    /// Resource id → (old file path → new file path), for the writer.
    #[must_use]
    pub fn path_renames(&self) -> BTreeMap<u32, BTreeMap<String, String>> {
        self.renames
            .iter()
            .map(|rename| (rename.resource_id, rename.entries.iter().cloned().collect()))
            .collect()
    }

    /// Total zip entries renamed (one per configuration file of each
    /// renamed id). This is the reported `resources_renamed` count:
    /// it equals the zip res-name diff pairs by construction.
    #[must_use]
    pub fn renamed_entry_count(&self) -> usize {
        self.renames.iter().map(|rename| rename.entries.len()).sum()
    }
}

/// Read `resources.arsc` from the APK, when present.
pub(crate) fn read_resources_arsc(
    source: &Path,
    directory: &ZipDirectory,
) -> Result<Option<Vec<u8>>> {
    let Some(entry) = directory
        .entries
        .iter()
        .find(|entry| entry.name.eq_ignore_ascii_case("resources.arsc"))
    else {
        return Ok(None);
    };
    Ok(Some(read_decoded_entry(source, entry, MAX_ARSC_BYTES)?))
}

/// Apply a plan to arsc bytes: the writer verifies id stability and
/// re-parses before returning, so a returned table is proven.
pub(crate) fn apply_resource_renames(arsc: &[u8], plan: &ResourceRenamePlan) -> Result<Vec<u8>> {
    rewrite_resource_key_names(arsc, &plan.key_renames(), &plan.path_renames())
}

#[derive(Default)]
struct ExclusionAccumulator {
    by_reason: BTreeMap<ResourceExclusionReason, (usize, Vec<String>)>,
}

impl ExclusionAccumulator {
    fn record(&mut self, reason: ResourceExclusionReason, example: String) {
        let entry = self.by_reason.entry(reason).or_default();
        entry.0 += 1;
        if entry.1.len() < MAX_RESOURCE_EXAMPLES {
            entry.1.push(example);
        }
    }

    fn summaries(self) -> Vec<ResourceExclusionSummary> {
        self.by_reason
            .into_iter()
            .filter(|(_, (count, _))| *count > 0)
            .map(|(reason, (count, examples))| ResourceExclusionSummary {
                reason,
                count,
                examples,
            })
            .collect()
    }
}

/// Plan resource renames for one APK.
///
/// `dex_string_values` is every DEX string literal value in the set
/// (the by-name backstop); `resource_names` is the task 1
/// `getIdentifier` oracle set. `seed` drives token generation only —
/// the plan's renames/exclusions are otherwise deterministic.
///
/// # Errors
///
/// Propagates arsc read/parse failures: a malformed resource table
/// is a broken APK, and silently skipping the layer would hide it.
// One scan pass per safety rule, in precedence order; the order is
// the exclusion semantics, so it stays in one function.
#[allow(clippy::too_many_lines)]
pub(crate) fn plan_resource_renames(
    source: &Path,
    directory: &ZipDirectory,
    dex_string_values: &BTreeSet<String>,
    resource_names: &BTreeSet<String>,
    seed: u64,
) -> Result<ResourceRenamePlan> {
    let Some(arsc) = read_resources_arsc(source, directory)? else {
        return Ok(ResourceRenamePlan {
            renames: Vec::new(),
            excluded: Vec::new(),
            arsc_present: false,
        });
    };
    let id_map = resource_id_map(&arsc)?;
    let zip_entries: BTreeSet<&str> = directory
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    // Key indices shared between entries (same pool string): renaming
    // one would rename the others, so the whole group stays.
    let mut key_users: BTreeMap<(usize, usize), Vec<u32>> = BTreeMap::new();
    for (id, info) in &id_map {
        key_users
            .entry((info.package_index, info.key_index))
            .or_default()
            .push(*id);
    }
    let shared_groups: BTreeSet<(usize, usize)> = key_users
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|(group, _)| group)
        .collect();
    // Existing (package, type, key) names, for collision checks.
    let existing_keys: BTreeSet<(u32, u8, &str)> = id_map
        .values()
        .map(|info| (info.package_id, info.type_id, info.key_name.as_str()))
        .collect();

    let mut excluded = ExclusionAccumulator::default();
    let mut renames = Vec::new();
    let mut planned_entries: BTreeSet<String> = BTreeSet::new();
    let mut planned_keys: BTreeSet<(u32, u8, String)> = BTreeSet::new();
    for (id, info) in &id_map {
        let example = format!("{}/{}", info.type_name, info.key_name);
        if info.file_paths.is_empty() {
            excluded.record(ResourceExclusionReason::ValueOnlyEntry, example);
            continue;
        }
        if shared_groups.contains(&(info.package_index, info.key_index)) {
            excluded.record(ResourceExclusionReason::SharedKeyIndex, example);
            continue;
        }
        if resource_names.contains(&info.key_name) {
            excluded.record(ResourceExclusionReason::GetIdentifierName, example);
            continue;
        }
        if dex_string_values.contains(&info.key_name) {
            excluded.record(ResourceExclusionReason::DexLiteralReference, example);
            continue;
        }
        // Per-configuration structural checks: the first failing
        // reason excludes the whole id (its configurations rename
        // together or not at all).
        let mut reason: Option<ResourceExclusionReason> = None;
        for path in &info.file_paths {
            if !path.starts_with("res/") {
                reason = Some(ResourceExclusionReason::PathNotUnderRes);
                break;
            }
            if !zip_entries.contains(path.as_str()) {
                reason = Some(ResourceExclusionReason::MissingZipEntry);
                break;
            }
            if dex_string_values.contains(path) {
                reason = Some(ResourceExclusionReason::DexLiteralReference);
                break;
            }
        }
        if let Some(reason) = reason {
            excluded.record(reason, example);
            continue;
        }
        if info.type_name == "xml" {
            let mut widget_reason: Option<ResourceExclusionReason> = None;
            for path in &info.file_paths {
                if let Some(found) = widget_or_paths_reason(source, directory, path)? {
                    widget_reason = Some(found);
                    break;
                }
            }
            if let Some(found) = widget_reason {
                excluded.record(found, example);
                continue;
            }
        }
        if info.type_name == "layout" {
            let mut custom = false;
            for path in &info.file_paths {
                if layout_has_custom_view(source, directory, path)? {
                    custom = true;
                    break;
                }
            }
            if custom {
                excluded.record(ResourceExclusionReason::CustomViewLayout, example);
                continue;
            }
        }
        // Every configuration path must split as dir + stem + suffix.
        // The zip stem and the arsc key name are decoupled: a
        // build-time-obfuscated APK carries short zip stems
        // (`res/pU.xml`) under long key names
        // (`anim/fragment_fast_out_extra_slow_in`), so each gets its
        // own same-length token (measured on the VPN target).
        let mut shapes: Vec<(String, String, String)> = Vec::new();
        let mut unusual = false;
        for path in &info.file_paths {
            if let Some((stem, suffix)) = entry_stem_suffix(path) {
                shapes.push((path.clone(), stem.to_owned(), suffix.to_owned()));
            } else {
                unusual = true;
                break;
            }
        }
        if unusual || !valid_key_name(&info.key_name) {
            excluded.record(ResourceExclusionReason::UnusualEntryName, example);
            continue;
        }
        let Some(new_key) = generate_resource_token(
            &info.key_name,
            seed,
            &existing_keys,
            &planned_keys,
            info.package_id,
            info.type_id,
        ) else {
            excluded.record(ResourceExclusionReason::NameCollision, example);
            continue;
        };
        let mut entries: Vec<(String, String)> = Vec::new();
        let mut collision = false;
        for (path, stem, suffix) in &shapes {
            let directory_part = &path[..path.len() - suffix.len() - stem.len()];
            let Some(new_stem) = generate_zip_stem_token(
                stem,
                seed,
                path,
                &zip_entries,
                &planned_entries,
                directory_part,
                suffix,
                &entries,
            ) else {
                collision = true;
                break;
            };
            entries.push((path.clone(), format!("{directory_part}{new_stem}{suffix}")));
        }
        if collision {
            excluded.record(ResourceExclusionReason::NameCollision, example);
            continue;
        }
        for (_, new) in &entries {
            planned_entries.insert(new.clone());
        }
        planned_keys.insert((info.package_id, info.type_id, new_key.clone()));
        renames.push(PlannedResourceRename {
            resource_id: *id,
            type_name: info.type_name.clone(),
            old_key: info.key_name.clone(),
            new_key,
            entries,
        });
    }
    Ok(ResourceRenamePlan {
        renames,
        excluded: excluded.summaries(),
        arsc_present: true,
    })
}

/// Split a zip entry path into (stem, suffix) for token generation:
/// the basename without its extension (`.9.png` nine-patch suffix
/// kept whole). Returns `None` when the stem is empty or leaves the
/// `[A-Za-z0-9_.-]` charset build-time obfuscators emit — shapes the
/// same-length token cannot rename safely.
fn entry_stem_suffix(path: &str) -> Option<(&str, &str)> {
    let basename = path.rsplit('/').next()?;
    let (stem, suffix) = if let Some(rest) = basename.strip_suffix(".9.png") {
        (rest, ".9.png")
    } else if let Some(rest) = basename.strip_suffix(".9.jpg") {
        (rest, ".9.jpg")
    } else {
        match basename.rfind('.') {
            Some(dot) if dot > 0 => (&basename[..dot], &basename[dot..]),
            _ => (basename, ""),
        }
    };
    if stem.is_empty() || stem.starts_with('.') {
        return None;
    }
    if !stem
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        return None;
    }
    Some((stem, suffix))
}

/// Whether an arsc key name is in the charset a same-length token
/// can replace (the AAPT entry-name charset).
fn valid_key_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.')
        })
}

/// Same-length token for one zip file stem, collision-checked
/// against existing zip entries, already-planned entries and this
/// id's earlier configuration entries.
#[allow(clippy::too_many_arguments)]
fn generate_zip_stem_token(
    stem: &str,
    seed: u64,
    path: &str,
    zip_entries: &BTreeSet<&str>,
    planned_entries: &BTreeSet<String>,
    directory_part: &str,
    suffix: &str,
    already: &[(String, String)],
) -> Option<String> {
    // Mix the full path in, so equal stems in different directories
    // do not share token prefixes.
    let mixed_seed = seed
        ^ path.bytes().fold(0_u64, |acc, byte| {
            acc.wrapping_mul(0x100_0000_01b3) ^ u64::from(byte)
        });
    let mut salt = 0_u64;
    loop {
        let token = resource_token(stem, mixed_seed, salt);
        if token == stem {
            salt += 1;
            if salt > 1_000 {
                return None;
            }
            continue;
        }
        let new_entry = format!("{directory_part}{token}{suffix}");
        if zip_entries.contains(new_entry.as_str())
            || planned_entries.contains(&new_entry)
            || already.iter().any(|(_, taken)| taken == &new_entry)
        {
            salt += 1;
            if salt > 1_000 {
                return None;
            }
            continue;
        }
        return Some(token);
    }
}

/// Same-length token for one resource stem (the asset planner's
/// construction): deterministic in (stem, seed, salt), first char a
/// letter, rest `[a-z0-9]`. Retries on collision with existing or
/// planned key names in the same (package, type); zip-entry
/// collisions are checked by the caller per configuration path.
fn generate_resource_token(
    stem: &str,
    seed: u64,
    existing_keys: &BTreeSet<(u32, u8, &str)>,
    planned_keys: &BTreeSet<(u32, u8, String)>,
    package_id: u32,
    type_id: u8,
) -> Option<String> {
    let mut salt = 0_u64;
    loop {
        let token = resource_token(stem, seed, salt);
        if token == stem {
            salt += 1;
            if salt > 1_000 {
                return None;
            }
            continue;
        }
        if existing_keys.contains(&(package_id, type_id, token.as_str()))
            || planned_keys.contains(&(package_id, type_id, token.clone()))
        {
            salt += 1;
            if salt > 1_000 {
                return None;
            }
            continue;
        }
        return Some(token);
    }
}

// The index is already reduced modulo the 36-letter alphabet, so the
// `u64`→`usize` cast cannot change the result.
#[allow(clippy::cast_possible_truncation)]
fn resource_token(stem: &str, seed: u64, salt: u64) -> String {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut state = seed ^ salt.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    // Mix the stem in, so equal-length stems do not share prefixes.
    for byte in stem.bytes() {
        state ^= u64::from(byte).wrapping_mul(0x100_0000_01b3);
        state = state.rotate_left(7);
    }
    let mut output = String::with_capacity(stem.len());
    for (position, ch) in stem.chars().enumerate() {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let mixed = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let byte = if ch == '.' || ch == '_' {
            // Keep the name's own separators: a token that moves a
            // separator could change how aapt2 parsed the name.
            u8::try_from(ch).unwrap_or(b'_')
        } else if position == 0 {
            b'a' + (mixed % 26) as u8
        } else {
            ALPHABET[(mixed % ALPHABET.len() as u64) as usize]
        };
        output.push(char::from(byte));
    }
    output
}

/// Whether a `res/xml` entry is appwidget-provider metadata or
/// `FileProvider` paths configuration, by filename and pool-string
/// evidence. Conservative: either signal excludes the entry.
fn widget_or_paths_reason(
    source: &Path,
    directory: &ZipDirectory,
    path: &str,
) -> Result<Option<ResourceExclusionReason>> {
    let basename = path.rsplit('/').next().unwrap_or(path);
    if basename.contains("file_paths") || basename.contains("paths") {
        return Ok(Some(ResourceExclusionReason::FileProviderPathsXml));
    }
    let Some(entry) = directory.entries.iter().find(|entry| entry.name == path) else {
        return Ok(None);
    };
    let bytes = read_decoded_entry(source, entry, MAX_RES_XML_BYTES)?;
    let pool_strings: Vec<String> = if bytes.starts_with(&[0x03, 0x00, 0x08, 0x00]) {
        crate::android_binary_xml::inspect_binary_xml(&bytes).unwrap_or_default()
    } else {
        vec![String::from_utf8_lossy(&bytes).into_owned()]
    };
    if pool_strings
        .iter()
        .any(|value| value == "appwidget-provider")
    {
        return Ok(Some(ResourceExclusionReason::WidgetProviderXml));
    }
    if basename.contains("widget") {
        return Ok(Some(ResourceExclusionReason::WidgetProviderXml));
    }
    Ok(None)
}

/// Whether a layout entry carries a custom-view element (a dotted
/// tag name). Compiled layouts go through the binary-XML reference
/// walk; text layouts through a tag scan. An unreadable layout is
/// excluded conservatively (counted as a custom-view exclusion).
fn layout_has_custom_view(source: &Path, directory: &ZipDirectory, path: &str) -> Result<bool> {
    let Some(entry) = directory.entries.iter().find(|entry| entry.name == path) else {
        return Ok(true);
    };
    let bytes = read_decoded_entry(source, entry, MAX_RES_XML_BYTES)?;
    if bytes.starts_with(&[0x03, 0x00, 0x08, 0x00]) {
        return match crate::android_binary_xml::binary_xml_class_references(
            &bytes,
            "",
            crate::android_binary_xml::XmlClassKind::Resource,
        ) {
            Ok(references) => Ok(references
                .iter()
                .any(|reference| reference.field.ends_with("(element tag)"))),
            Err(_) => Ok(true),
        };
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Ok(true);
    };
    Ok(text_has_custom_view_tag(text))
}

/// Text-layout custom-view scan: an element tag whose name contains
/// a dot (`<com.example.Widget …>`), comments/PIs/declarations
/// skipped the same way the O.1.3 text scanner skips them.
fn text_has_custom_view_tag(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0_usize;
    while index < bytes.len() {
        if bytes[index] != b'<' {
            index += 1;
            continue;
        }
        let rest = &text[index..];
        if rest.starts_with("<!--") {
            index = match rest.find("-->") {
                Some(end) => index + end + 3,
                None => return false,
            };
            continue;
        }
        if rest.starts_with("<?") || rest.starts_with("<!") {
            index = match rest.find('>') {
                Some(end) => index + end + 1,
                None => return false,
            };
            continue;
        }
        let name_start = index + if rest.starts_with("</") { 2 } else { 1 };
        let mut end = name_start;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'.' | b'$'))
        {
            end += 1;
        }
        if end > name_start && text[name_start..end].contains('.') {
            return true;
        }
        index = end.max(index + 1);
    }
    false
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn text_layout_custom_view_detection() {
        assert!(text_has_custom_view_tag(
            "<com.example.Widget android:id=\"@id/x\"/>"
        ));
        assert!(!text_has_custom_view_tag(
            "<LinearLayout><TextView/></LinearLayout>"
        ));
        assert!(!text_has_custom_view_tag("<!-- <a.B/> --><FrameLayout/>"));
    }

    #[test]
    fn token_is_same_length_and_keeps_separators() {
        let token = resource_token("my_layout.v2", 42, 0);
        assert_eq!(token.len(), "my_layout.v2".len());
        assert_eq!(token.as_bytes()[2], b'_');
        assert_eq!(token.as_bytes()[9], b'.');
        assert!(token.bytes().next().is_some_and(|b| b.is_ascii_lowercase()));
        assert_ne!(token, resource_token("my_layout.v2", 43, 0));
    }

    #[test]
    fn stem_suffix_splits_extensions_and_nine_patch() {
        assert_eq!(
            entry_stem_suffix("res/layout/main.xml"),
            Some(("main", ".xml"))
        );
        assert_eq!(
            entry_stem_suffix("res/drawable/bg.9.png"),
            Some(("bg", ".9.png"))
        );
        // Build-time-obfuscated stems (mixed case, short) split too:
        // zip stem and arsc key name are decoupled (VPN target).
        assert_eq!(entry_stem_suffix("res/pU.xml"), Some(("pU", ".xml")));
        assert_eq!(entry_stem_suffix("res/layout/a.xml"), Some(("a", ".xml")));
        assert_eq!(entry_stem_suffix("res/layout/.xml"), None);
    }

    fn pool(values: &[&str]) -> Vec<u8> {
        let mut strings = Vec::new();
        let mut indices = Vec::new();
        for value in values {
            indices.extend((u32::try_from(strings.len()).unwrap_or(u32::MAX)).to_le_bytes());
            strings.push(u8::try_from(value.encode_utf16().count()).unwrap_or(0));
            strings.push(u8::try_from(value.len()).unwrap_or(0));
            strings.extend(value.as_bytes());
            strings.push(0);
        }
        let mut out = Vec::new();
        out.extend(1_u16.to_le_bytes());
        out.extend(28_u16.to_le_bytes());
        out.extend(
            (u32::try_from(28 + indices.len() + strings.len()).unwrap_or(u32::MAX)).to_le_bytes(),
        );
        out.extend((u32::try_from(values.len()).unwrap_or(u32::MAX)).to_le_bytes());
        out.extend(0_u32.to_le_bytes());
        out.extend(0x100_u32.to_le_bytes());
        out.extend((u32::try_from(28 + indices.len()).unwrap_or(u32::MAX)).to_le_bytes());
        out.extend(0_u32.to_le_bytes());
        out.extend(indices);
        out.extend(strings);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        let total = u32::try_from(out.len()).unwrap_or(u32::MAX);
        out[4..8].copy_from_slice(&total.to_le_bytes());
        out
    }

    /// Three-entry fixture: `layout/main` and `drawable/icon`
    /// (file-backed) plus `string/title` (value-only). `layout/main`
    /// carries TWO configuration chunks (`layout` + `layout-v21`)
    /// under one id, the shape real APKs have.
    fn synthetic_arsc() -> Vec<u8> {
        let global = pool(&[
            "res/layout/main.xml",
            "res/drawable/icon.png",
            "hello",
            "res/layout-v21/main.xml",
        ]);
        let type_pool = pool(&["layout", "drawable", "string"]);
        let key_pool = pool(&["main", "icon", "title"]);
        let spec = |id: u8| {
            let mut v = Vec::new();
            v.extend(0x0202_u16.to_le_bytes());
            v.extend(16_u16.to_le_bytes());
            v.extend(20_u32.to_le_bytes());
            v.extend([id, 0, 0, 0]);
            v.extend(1_u32.to_le_bytes());
            v.extend(0_u32.to_le_bytes());
            v
        };
        let typ = |id: u8, key: u32, value: u32| {
            let mut v = Vec::new();
            v.extend(0x0201_u16.to_le_bytes());
            v.extend(24_u16.to_le_bytes());
            v.extend(44_u32.to_le_bytes());
            v.extend([id, 0, 0, 0]);
            v.extend(1_u32.to_le_bytes());
            v.extend(28_u32.to_le_bytes());
            v.extend(4_u32.to_le_bytes());
            v.extend(0_u32.to_le_bytes());
            v.extend(8_u16.to_le_bytes());
            v.extend(0_u16.to_le_bytes());
            v.extend(key.to_le_bytes());
            v.extend([8, 0, 0, 3]);
            v.extend(value.to_le_bytes());
            v
        };
        let package_size = 288
            + type_pool.len()
            + key_pool.len()
            + 60
            + typ(1, 0, 0).len()
            + typ(1, 0, 3).len()
            + typ(2, 1, 1).len()
            + typ(3, 2, 2).len();
        let mut package = vec![0_u8; 288];
        package[..2].copy_from_slice(&0x0200_u16.to_le_bytes());
        package[2..4].copy_from_slice(&288_u16.to_le_bytes());
        package[4..8]
            .copy_from_slice(&(u32::try_from(package_size).unwrap_or(u32::MAX)).to_le_bytes());
        package[8..12].copy_from_slice(&0x7f_u32.to_le_bytes());
        package[268..272].copy_from_slice(&288_u32.to_le_bytes());
        package[276..280].copy_from_slice(
            &(u32::try_from(288 + type_pool.len()).unwrap_or(u32::MAX)).to_le_bytes(),
        );
        package.extend(type_pool);
        package.extend(key_pool);
        package.extend(spec(1));
        package.extend(spec(2));
        package.extend(spec(3));
        package.extend(typ(1, 0, 0));
        package.extend(typ(1, 0, 3));
        package.extend(typ(2, 1, 1));
        package.extend(typ(3, 2, 2));
        let mut table = Vec::new();
        table.extend(2_u16.to_le_bytes());
        table.extend(12_u16.to_le_bytes());
        table.extend(
            (u32::try_from(12 + global.len() + package.len()).unwrap_or(u32::MAX)).to_le_bytes(),
        );
        table.extend(1_u32.to_le_bytes());
        table.extend(global);
        table.extend(package);
        table
    }

    fn write_stored_zip(path: &Path, entries: &[(&str, &[u8])]) -> Result<()> {
        use std::io::Write as _;
        let mut file = std::fs::File::create(path)?;
        let mut central: Vec<(String, u32, u32, u64)> = Vec::new();
        for (name, bytes) in entries {
            let offset = file.stream_position()?;
            let crc = nexora_shield_package::crc32_ieee(bytes);
            let size = u32::try_from(bytes.len()).expect("entry fits ZIP32");
            file.write_all(&0x0403_4b50_u32.to_le_bytes())?;
            file.write_all(&20_u16.to_le_bytes())?;
            file.write_all(&0x0800_u16.to_le_bytes())?;
            file.write_all(&0_u16.to_le_bytes())?;
            file.write_all(&0_u16.to_le_bytes())?;
            file.write_all(&0_u16.to_le_bytes())?;
            file.write_all(&crc.to_le_bytes())?;
            file.write_all(&size.to_le_bytes())?;
            file.write_all(&size.to_le_bytes())?;
            file.write_all(&u16::try_from(name.len()).expect("name fits").to_le_bytes())?;
            file.write_all(&0_u16.to_le_bytes())?;
            file.write_all(name.as_bytes())?;
            file.write_all(bytes)?;
            central.push(((*name).to_owned(), crc, size, offset));
        }
        let central_offset = file.stream_position()?;
        for (name, crc, size, offset) in &central {
            file.write_all(&0x0201_4b50_u32.to_le_bytes())?;
            file.write_all(&20_u16.to_le_bytes())?;
            file.write_all(&20_u16.to_le_bytes())?;
            file.write_all(&0x0800_u16.to_le_bytes())?;
            file.write_all(&0_u16.to_le_bytes())?;
            file.write_all(&0_u16.to_le_bytes())?;
            file.write_all(&0_u16.to_le_bytes())?;
            file.write_all(&crc.to_le_bytes())?;
            file.write_all(&size.to_le_bytes())?;
            file.write_all(&size.to_le_bytes())?;
            file.write_all(&u16::try_from(name.len()).expect("name fits").to_le_bytes())?;
            file.write_all(&0_u16.to_le_bytes())?;
            file.write_all(&0_u16.to_le_bytes())?;
            file.write_all(&0_u16.to_le_bytes())?;
            file.write_all(&0_u16.to_le_bytes())?;
            file.write_all(&0_u32.to_le_bytes())?;
            file.write_all(&u32::try_from(*offset).expect("offset fits").to_le_bytes())?;
            file.write_all(name.as_bytes())?;
        }
        let central_end = file.stream_position()?;
        let count = u16::try_from(central.len()).expect("count fits");
        file.write_all(&0x0605_4b50_u32.to_le_bytes())?;
        file.write_all(&0_u16.to_le_bytes())?;
        file.write_all(&0_u16.to_le_bytes())?;
        file.write_all(&count.to_le_bytes())?;
        file.write_all(&count.to_le_bytes())?;
        file.write_all(
            &u32::try_from(central_end - central_offset)
                .expect("central size fits")
                .to_le_bytes(),
        )?;
        file.write_all(
            &u32::try_from(central_offset)
                .expect("central offset fits")
                .to_le_bytes(),
        )?;
        file.write_all(&0_u16.to_le_bytes())?;
        Ok(())
    }

    use std::io::Seek as _;

    fn synthetic_apk(label: &str) -> (PathBuf, Vec<u8>) {
        let arsc = synthetic_arsc();
        let dir = std::env::temp_dir().join(format!(
            "nexora-phasef-resources-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create synthetic dir");
        let apk = dir.join("synthetic.apk");
        write_stored_zip(
            &apk,
            &[
                ("AndroidManifest.xml", b"dummy-manifest"),
                ("resources.arsc", &arsc),
                ("res/layout/main.xml", b"<LinearLayout/>"),
                ("res/layout-v21/main.xml", b"<LinearLayout/>"),
                ("res/drawable/icon.png", b"png-bytes"),
                ("classes.dex", b"dex-bytes"),
            ],
        )
        .expect("write synthetic APK");
        (dir, arsc)
    }

    fn exclusion_count(plan: &ResourceRenamePlan, reason: ResourceExclusionReason) -> usize {
        plan.excluded
            .iter()
            .find(|summary| summary.reason == reason)
            .map_or(0, |summary| summary.count)
    }

    #[test]
    fn getidentifier_named_resource_is_not_renamed() {
        let (dir, arsc) = synthetic_apk("getidentifier");
        let apk = dir.join("synthetic.apk");
        let directory = nexora_shield_package::read_zip_directory(&apk).expect("read zip");
        let resource_names: BTreeSet<String> = ["main".to_owned()].into_iter().collect();
        let dex_values: BTreeSet<String> = ["unrelated".to_owned()].into_iter().collect();
        let plan =
            plan_resource_renames(&apk, &directory, &dex_values, &resource_names, 7).expect("plan");
        assert!(plan.arsc_present);
        // Only `icon` renames; `main` is a proven getIdentifier name.
        assert_eq!(plan.renames.len(), 1);
        assert_eq!(plan.renames[0].old_key, "icon");
        assert_eq!(plan.renames[0].entries.len(), 1);
        assert_eq!(
            plan.renames[0].entries[0].1.len(),
            plan.renames[0].entries[0].0.len()
        );
        assert_eq!(
            exclusion_count(&plan, ResourceExclusionReason::GetIdentifierName),
            1
        );
        let rewritten = apply_resource_renames(&arsc, &plan).expect("apply");
        let before = crate::android_resources::resource_id_map(&arsc).expect("before map");
        let after = crate::android_resources::resource_id_map(&rewritten).expect("after map");
        assert_eq!(
            before.keys().collect::<Vec<_>>(),
            after.keys().collect::<Vec<_>>(),
            "resource ids are byte-identical across the rename"
        );
        let layout = after.get(&0x7f01_0000).expect("layout entry");
        assert_eq!(layout.key_name, "main", "getIdentifier resource untouched");
        assert!(layout.file_paths.contains("res/layout/main.xml"));
        let drawable = after.get(&0x7f02_0000).expect("drawable entry");
        assert_eq!(drawable.key_name, plan.renames[0].new_key);
        assert!(drawable.file_paths.contains(&plan.renames[0].entries[0].1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dex_literal_reference_excludes_and_value_only_never_renames() {
        let (dir, _arsc) = synthetic_apk("dexliteral");
        let apk = dir.join("synthetic.apk");
        let directory = nexora_shield_package::read_zip_directory(&apk).expect("read zip");
        let dex_values: BTreeSet<String> = ["icon".to_owned()].into_iter().collect();
        let plan = plan_resource_renames(&apk, &directory, &dex_values, &BTreeSet::new(), 7)
            .expect("plan");
        // `icon` appears as a DEX literal; `title` is value-only.
        assert_eq!(plan.renames.len(), 1);
        assert_eq!(plan.renames[0].old_key, "main");
        // Both configurations of `layout/main` rename together.
        assert_eq!(plan.renames[0].entries.len(), 2);
        assert_eq!(plan.renamed_entry_count(), 2);
        assert_eq!(
            exclusion_count(&plan, ResourceExclusionReason::DexLiteralReference),
            1
        );
        assert!(
            exclusion_count(&plan, ResourceExclusionReason::ValueOnlyEntry) >= 1
                || exclusion_count(&plan, ResourceExclusionReason::PathNotUnderRes) >= 1,
            "value-only title must be excluded, got {:?}",
            plan.excluded
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
