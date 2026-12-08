//! Phase O.1.3 fail-closed APK-level binding gate.
//!
//! Until Android's compiled resource table/XML and native registration are
//! parsed and linked, the DEX-only fixed-layout writer MUST NOT publish
//! renamed symbols whose non-DEX ABI contracts cannot be rewritten.
use crate::{CoreError, Result};
use nexora_shield_dex::{DexRewriteOutput, MultiDexSet, ReflectionAllowlist, ReflectionSymbol};
use nexora_shield_package::{read_decoded_entry, ZipDirectory, ZipEntry};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub(crate) const MAX_CONTRACT_ENTRY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONTRACT_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Per-entry read cap for the native-library audit (Phase F,
/// task 2). Real `.so` files exceed the 16 MiB contract-scan cap
/// routinely (the VPN's Go libraries are 33–46 MiB per ABI), and
/// the audit must actually read them to name the classes they
/// bind — skipping an oversized library would blind the per-class
/// gate. 64 MiB covers the measured targets with headroom; a
/// larger library fails the audit closed (unparseable) instead of
/// being silently skipped.
pub(crate) const MAX_NATIVE_AUDIT_ENTRY_BYTES: usize = 64 * 1024 * 1024;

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

/// One class-name change applied to a compiled XML entry, for the
/// manifest/resource diff in the evidence (UNIVERSAL-PLAN §1.8.1:
/// the guard records *what* changed, not just the Application name).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ClassReferenceChange {
    /// APK entry, e.g. `AndroidManifest.xml` or `res/layout/main.xml`.
    pub entry: String,
    /// Field that named the class, e.g. `activity android:name` or
    /// `meta-data android:value (dev.nexora.shield.delegateApplication)`.
    pub field: String,
    /// The name as written before the rewrite (relative spellings kept).
    pub old: String,
    /// The name as written after the rewrite, in the same spelling.
    pub new: String,
}

/// Linked (rewritten) non-DEX entries plus the class-reference diff.
/// `entries` is what the staging step commits; the diffs are what
/// the evidence records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LinkedEntries {
    pub entries: BTreeMap<String, Vec<u8>>,
    pub manifest_diff: Vec<ClassReferenceChange>,
    pub resource_diff: Vec<ClassReferenceChange>,
}

fn checked_aliases(changed: &[ChangedName], package: &str) -> Result<BTreeMap<String, String>> {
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
        let package_slash = package.replace('.', "/");
        let mut forms = vec![
            (record.old.clone(), record.new.clone()),
            (old.replace('/', "."), new.replace('/', ".")),
        ];
        // Package-relative spellings (`.App`, `.ui.DetailActivity`):
        // a resource table or manifest may spell the class relative
        // to the package, and the exact-match relinkers only see the
        // spelling as written. The bare `.Simple` form is only valid
        // when the class sits directly in the package — for a
        // sub-package class `.Simple` would resolve to a different
        // class (`package.Simple`), so it must not be emitted there.
        if let (Some(old_rest), Some(new_rest)) = (
            old.strip_prefix(&format!("{package_slash}/")),
            new.strip_prefix(&format!("{package_slash}/")),
        ) {
            forms.push((
                format!(".{}", old_rest.replace('/', ".")),
                format!(".{}", new_rest.replace('/', ".")),
            ));
            if !old_rest.contains('/') {
                forms.push((format!(".{old_simple}"), format!(".{new_simple}")));
            }
        }
        for (before, after) in forms {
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
    let values = reference_values(content, source);
    for name in changed {
        let old = name.old.as_str();
        // Each alias carries whether it is a full form (a class
        // descriptor or dotted class name). Simple class names
        // (`.Simple`, `Simple`) are only bindings in a quoted value
        // position; a bare XML element name such as `Button` must not
        // match a renamed class's simple name.
        let mut aliases: Vec<(String, bool)> = vec![(old.to_owned(), false)];
        if name.kind == NameKind::Class {
            let core = old
                .trim_start_matches('[')
                .strip_prefix('L')
                .and_then(|s| s.strip_suffix(';'));
            if let Some(core) = core {
                let dotted = core.replace('/', ".");
                aliases.push((dotted, true));
                if let Some(simple) = core.rsplit('/').next() {
                    // Android manifests permit both .Relative and bare Class
                    // spellings. False positives are safer than breaking
                    // launcher/service/provider entrypoints.
                    aliases.push((format!(".{simple}"), false));
                    aliases.push((simple.to_owned(), false));
                }
            }
        }
        let referenced = values.iter().any(|value| {
            aliases.iter().any(|(candidate, full_form)| {
                (!value.full_form_only || *full_form) && value_matches(&value.text, candidate)
            })
        });
        if referenced {
            return Err(CoreError::InvalidRequest(format!(
                "O.1.3 external Android binding in {source} needs a keep rule or linked resource rewrite"
            )));
        }
    }
    Ok(())
}

/// Whether `candidate` occurs in `value` as a complete token: the
/// whole value, or delimited on both sides by a character that cannot
/// be part of a Java identifier. A token character is an alphanumeric
/// (any script), `_` or `$`; anything else delimits. A name inside
/// another word never matches: `mul` in `multidex-fixture`, `version`
/// as a JSON key, `Main` in `com.example.MainActivity`.
fn is_token_char(value: char) -> bool {
    value.is_alphanumeric() || value == '_' || value == '$'
}

fn value_matches(value: &str, candidate: &str) -> bool {
    if candidate.is_empty() {
        return false;
    }
    let mut start = 0_usize;
    while let Some(relative) = value[start..].find(candidate) {
        let at = start + relative;
        let before_ok = at == 0
            || value[..at]
                .chars()
                .last()
                .is_none_or(|before| !is_token_char(before));
        let after = at + candidate.len();
        let after_ok = after == value.len()
            || value[after..]
                .chars()
                .next()
                .is_none_or(|after| !is_token_char(after));
        if before_ok && after_ok {
            return true;
        }
        start = after;
    }
    false
}

/// One reference-carrying value extracted from a non-DEX text entry.
struct ReferenceValue {
    text: String,
    /// Only full-form aliases (a class descriptor or dotted class
    /// name) may match this value. Set for XML element names, which
    /// are bare type references, never quoted values.
    full_form_only: bool,
}

fn plain_value(text: String) -> ReferenceValue {
    ReferenceValue {
        text,
        full_form_only: false,
    }
}

/// The reference-carrying values of a non-DEX text entry, by asset
/// type. Structured assets are parsed so a renamed name only matches
/// where it can actually bind: JSON string values (keys are data
/// labels, not bindings), XML attribute values and text nodes,
/// `.properties` values. Anything without a known structure — and any
/// content the structured parser cannot read — falls back to the
/// whole content as one value, still under the complete-token rule,
/// never a plain substring.
fn reference_values(content: &str, source: &str) -> Vec<ReferenceValue> {
    let extension = Path::new(source)
        .extension()
        .and_then(|suffix| suffix.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match extension.as_str() {
        "json" => json_reference_values(content)
            .into_iter()
            .map(plain_value)
            .collect(),
        "xml" => {
            xml_reference_values(content).unwrap_or_else(|| vec![plain_value(content.to_owned())])
        }
        "properties" => properties_reference_values(content)
            .into_iter()
            .map(plain_value)
            .collect(),
        _ => vec![plain_value(content.to_owned())],
    }
}

/// JSON string values only. A string is a key when the next
/// non-whitespace character after its closing quote is `:`; every
/// other string is a value. On malformed input the scan errs toward
/// values (a key misread as a value can only reject, never miss a
/// binding). Content with no quoted string at all is not JSON-shaped
/// and falls back to the whole content as one value.
fn json_reference_values(content: &str) -> Vec<String> {
    let bytes = content.as_bytes();
    let mut values = Vec::new();
    let mut found_string = false;
    let mut index = 0_usize;
    while index < bytes.len() {
        if bytes[index] != b'"' {
            index += 1;
            continue;
        }
        found_string = true;
        let (value, next) = read_json_string(content, index);
        let mut after = next;
        while after < bytes.len() && matches!(bytes[after], b' ' | b'\t' | b'\n' | b'\r') {
            after += 1;
        }
        if after >= bytes.len() || bytes[after] != b':' {
            values.push(value);
        }
        index = next;
    }
    if found_string {
        values
    } else {
        vec![content.to_owned()]
    }
}

/// Read one JSON string literal starting at the `"` at `open`,
/// honouring `\` escapes. Returns the unescaped value and the byte
/// index just past the closing quote (`content.len()` when the
/// string is unterminated). Byte scanning is safe here: `"` and `\`
/// are ASCII, so they never occur inside a multi-byte character.
fn read_json_string(content: &str, open: usize) -> (String, usize) {
    let bytes = content.as_bytes();
    let mut index = open + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => return (unescape_json(&content[open + 1..index]), index + 1),
            b'\\' => index += 2,
            _ => index += 1,
        }
    }
    (unescape_json(&content[open + 1..]), content.len())
}

/// Unescape a JSON string body (without the surrounding quotes).
/// Unknown escapes and malformed `\u` sequences stay literal.
fn unescape_json(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') | None => out.push('\\'),
            Some('/') => out.push('/'),
            Some('b') => out.push('\u{0008}'),
            Some('f') => out.push('\u{000C}'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                if hex.len() == 4 {
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(decoded) = char::from_u32(code) {
                            out.push(decoded);
                            continue;
                        }
                    }
                }
                out.push_str("\\u");
                out.push_str(&hex);
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

/// XML reference values: element names, attribute values and text
/// nodes (including CDATA). Element names only match full-form
/// aliases (see `ReferenceValue::full_form_only`). Returns `None`
/// when the document is malformed, so the caller falls back to the
/// whole content under the complete-token rule. Content that is not
/// a document at all — a single bare value, which is what the
/// binary-XML and resource call sites pass — is returned as that one
/// value.
fn xml_reference_values(content: &str) -> Option<Vec<ReferenceValue>> {
    let trimmed = content.trim();
    if !trimmed.starts_with('<') {
        return Some(vec![plain_value(trimmed.to_owned())]);
    }
    let bytes = content.as_bytes();
    let mut values = Vec::new();
    let mut index = 0_usize;
    while index < bytes.len() {
        if bytes[index] != b'<' {
            let start = index;
            while index < bytes.len() && bytes[index] != b'<' {
                index += 1;
            }
            let text = content[start..index].trim();
            if !text.is_empty() {
                values.push(plain_value(unescape_xml(text)));
            }
            continue;
        }
        let rest = &content[index..];
        if let Some(after) = rest.strip_prefix("<?") {
            let end = after.find("?>")?;
            index += 2 + end + 2;
        } else if let Some(after) = rest.strip_prefix("<!--") {
            let end = after.find("-->")?;
            index += 4 + end + 3;
        } else if let Some(after) = rest.strip_prefix("<![CDATA[") {
            let end = after.find("]]>")?;
            values.push(plain_value(after[..end].to_owned()));
            index += 9 + end + 3;
        } else if let Some(after) = rest.strip_prefix("<!") {
            // DOCTYPE and other declarations: skip to `>`, honouring
            // an internal `[...]` subset.
            let inner = after.as_bytes();
            let mut depth = 0_i32;
            let mut cursor = 0_usize;
            let mut end = None;
            while cursor < inner.len() {
                match inner[cursor] {
                    b'[' => depth += 1,
                    b']' => depth -= 1,
                    b'>' if depth <= 0 => {
                        end = Some(cursor);
                        break;
                    }
                    _ => {}
                }
                cursor += 1;
            }
            let end = end?;
            index += 2 + end + 1;
        } else if rest.starts_with("</") {
            let end = rest.find('>')?;
            index += end + 1;
        } else {
            index = parse_xml_open_tag(content, index, &mut values)?;
        }
    }
    Some(values)
}

/// Parse one `<name attr="value" ...>` open tag starting at `index`
/// (which points at `<`). Records the element name (full-form
/// aliases only) and every attribute value. Returns the index just
/// past the tag, or `None` when the tag is malformed.
fn parse_xml_open_tag(
    content: &str,
    index: usize,
    values: &mut Vec<ReferenceValue>,
) -> Option<usize> {
    let bytes = content.as_bytes();
    let mut cursor = index + 1;
    let name_start = cursor;
    while cursor < bytes.len()
        && !matches!(bytes[cursor], b' ' | b'\t' | b'\n' | b'\r' | b'/' | b'>')
    {
        cursor += 1;
    }
    if cursor == name_start {
        return None;
    }
    values.push(ReferenceValue {
        text: unescape_xml(&content[name_start..cursor]),
        full_form_only: true,
    });
    loop {
        while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b'\n' | b'\r') {
            cursor += 1;
        }
        if cursor >= bytes.len() {
            return None;
        }
        if bytes[cursor] == b'>' {
            return Some(cursor + 1);
        }
        if bytes[cursor] == b'/' {
            if cursor + 1 < bytes.len() && bytes[cursor + 1] == b'>' {
                return Some(cursor + 2);
            }
            return None;
        }
        let attr_start = cursor;
        while cursor < bytes.len()
            && !matches!(
                bytes[cursor],
                b' ' | b'\t' | b'\n' | b'\r' | b'=' | b'/' | b'>'
            )
        {
            cursor += 1;
        }
        if cursor == attr_start {
            return None;
        }
        while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b'\n' | b'\r') {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b'=' {
            return None;
        }
        cursor += 1;
        while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b'\n' | b'\r') {
            cursor += 1;
        }
        if cursor >= bytes.len() || !matches!(bytes[cursor], b'"' | b'\'') {
            return None;
        }
        let quote = bytes[cursor];
        cursor += 1;
        let value_start = cursor;
        while cursor < bytes.len() && bytes[cursor] != quote {
            cursor += 1;
        }
        if cursor >= bytes.len() {
            return None;
        }
        values.push(plain_value(unescape_xml(&content[value_start..cursor])));
        cursor += 1;
    }
}

/// Unescape the five predefined XML entities plus numeric character
/// references. Unknown entities are kept verbatim.
fn unescape_xml(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let Some(semi) = after.find(';') else {
            out.push_str(&rest[at..]);
            return out;
        };
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let code = entity
                    .strip_prefix("#x")
                    .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                    .or_else(|| {
                        entity
                            .strip_prefix('#')
                            .and_then(|dec| dec.parse::<u32>().ok())
                    })
                    .and_then(char::from_u32);
                if let Some(code) = code {
                    out.push(code);
                } else {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

/// `.properties` values only: each logical line's value after the
/// first unescaped `=`, `:` or whitespace separator. Keys are data
/// labels, not bindings. Comment and blank lines carry no value. A
/// trailing unescaped `\` continues the line.
fn properties_reference_values(content: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut logical = String::new();
    for raw_line in content.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        logical.push_str(line);
        if ends_with_unescaped_backslash(&logical) {
            logical.pop();
            continue;
        }
        if let Some(value) = properties_line_value(&logical) {
            values.push(value);
        }
        logical.clear();
    }
    if !logical.is_empty() {
        if let Some(value) = properties_line_value(&logical) {
            values.push(value);
        }
    }
    values
}

fn ends_with_unescaped_backslash(line: &str) -> bool {
    let mut count = 0_usize;
    for byte in line.as_bytes().iter().rev() {
        if *byte == b'\\' {
            count += 1;
        } else {
            break;
        }
    }
    count % 2 == 1
}

fn properties_line_value(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut index = 0_usize;
    // The key: up to the first unescaped `=`, `:` or whitespace.
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'=' | b':' | b' ' | b'\t' | b'\n' | b'\r' => break,
            _ => index += 1,
        }
    }
    if index >= bytes.len() {
        return None;
    }
    // Skip the separator run: whitespace, then one `=`/`:` if
    // present, then whitespace.
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
        index += 1;
    }
    if index < bytes.len() && matches!(bytes[index], b'=' | b':') {
        index += 1;
    }
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
        index += 1;
    }
    Some(unescape_properties(&trimmed[index..]))
}

/// Unescape a `.properties` value: `\` + any character yields that
/// character, except `\n`, `\r`, `\t` and `\uXXXX`.
fn unescape_properties(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                if hex.len() == 4 {
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(decoded) = char::from_u32(code) {
                            out.push(decoded);
                            continue;
                        }
                    }
                }
                out.push_str("\\u");
                out.push_str(&hex);
            }
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// Validate every proposed rename against opaque, non-DEX APK contracts.
/// This is intentionally restrictive: no class/name rewrite is treated as
/// Android-installable merely because the DEX checksum and CFG are intact.
pub(crate) fn verify_apk_compatibility(
    path: &Path,
    directory: &ZipDirectory,
    set: &MultiDexSet,
    outputs: &[DexRewriteOutput],
) -> Result<LinkedEntries> {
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
        return Ok(LinkedEntries::default());
    }

    // Reflection API method IDs can exist without literal "forName" strings;
    // the dynamic target is not statically provable from a DEX name table.
    //
    // Round 7 (R3): reflection no longer blocks relinking wholesale.
    // The allowlist protects exactly the symbols a reflective call can
    // name, so relinking is safe when renaming ran under it. Fail
    // closed only when a renamed record renames an allowlisted symbol
    // (a planner or wiring bug).
    //
    // Phase F, task 2: the old blanket refusals are gone.
    // `ACC_NATIVE` methods no longer block relinking — the inventory
    // excludes every class that declares one, and the rename pass
    // never selects them; a renamed native method is caught below by
    // the allowlisted-symbol check and by the per-library guard in
    // `verify_non_dex_entries`. Likewise `rename_disabled` no longer
    // blocks wholesale: it blocks only when an unresolvable site is
    // owned by an own class (the same scoped rule `decide_rename`
    // applies — see `unresolvable_reflection_blockers`), or, on the
    // legacy no-manifest path, under the old blanket rule.
    let allowlist = ReflectionAllowlist::analyze_set(set);
    let inventory = crate::obfuscation_inventory::build_inventory_for_apk(
        set,
        directory,
        path,
        Some(&allowlist),
    );
    if inventory.manifest_unavailable {
        if allowlist.rename_disabled {
            return Err(CoreError::InvalidRequest(format!(
                "O.1.3 dynamic reflection prevents safe static symbol relinking: {}",
                allowlist
                    .rename_disabled_reason
                    .as_deref()
                    .unwrap_or("reflection name not statically resolvable")
            )));
        }
    } else {
        let blockers = crate::obfuscation_inventory::unresolvable_reflection_blockers(
            set,
            &allowlist,
            &inventory.own_classes,
        );
        if let Some(blocker) = blockers.first() {
            return Err(CoreError::InvalidRequest(format!(
                "O.1.3 dynamic reflection in own code prevents safe static symbol relinking: {blocker}"
            )));
        }
        if inventory.native_unparseable {
            return Err(CoreError::InvalidRequest(format!(
                "O.1.3 {}",
                inventory
                    .native_audit_blocked
                    .as_deref()
                    .unwrap_or("native library cannot be parsed as an ELF; renaming refused")
            )));
        }
    }
    for change in &changed {
        for symbol in &allowlist.symbols {
            if renamed_allowlisted_symbol(change, symbol) {
                return Err(CoreError::InvalidRequest(format!(
                    "O.1.3 renamed an allowlisted reflected symbol: {}",
                    symbol.describe()
                )));
            }
        }
    }

    verify_non_dex_entries(path, directory, &changed, set)
}

/// True when a rename record renamed an allowlisted symbol: a class
/// record carries the descriptor, a member record the bare name.
fn renamed_allowlisted_symbol(change: &ChangedName, symbol: &ReflectionSymbol) -> bool {
    match symbol {
        ReflectionSymbol::Class(descriptor) => change.old == *descriptor,
        ReflectionSymbol::Method { name, .. } | ReflectionSymbol::Field { name, .. } => {
            change.old == *name
        }
    }
}

/// Dotted rename map (`com.example.Old` → `com.example.New`) for the
/// renamed classes, for the package-aware XML relinkers.
fn dotted_renames(changed: &[ChangedName]) -> BTreeMap<String, String> {
    changed
        .iter()
        .filter(|change| change.kind == NameKind::Class)
        .filter_map(|change| {
            let old = change
                .old
                .strip_prefix('L')
                .and_then(|name| name.strip_suffix(';'))?;
            let new = change
                .new
                .strip_prefix('L')
                .and_then(|name| name.strip_suffix(';'))?;
            Some((old.replace('/', "."), new.replace('/', ".")))
        })
        .collect()
}

fn descriptor_to_dotted(descriptor: &str) -> String {
    descriptor
        .trim_start_matches('L')
        .trim_end_matches(';')
        .replace('/', ".")
}

/// DEX classes after the rename, dotted: renamed classes under their
/// new names, untouched classes under their old names. The manifest
/// and resource verifiers check every class reference against this
/// set (plus the framework and the Shield stub).
fn expected_dex_classes(set: &MultiDexSet, changed: &[ChangedName]) -> BTreeSet<String> {
    let renamed: BTreeMap<&str, &str> = changed
        .iter()
        .filter(|change| change.kind == NameKind::Class)
        .map(|change| (change.old.as_str(), change.new.as_str()))
        .collect();
    let mut out = BTreeSet::new();
    for unit in &set.units {
        for class in &unit.dex.classes {
            if let Some(descriptor) = unit.dex.type_descriptor(class.class_idx) {
                if let Some(new) = renamed.get(descriptor) {
                    out.insert(descriptor_to_dotted(new));
                } else {
                    out.insert(descriptor_to_dotted(descriptor));
                }
            }
        }
    }
    out
}

/// Whether a dotted class name resolves without a rename: in the
/// renamed DEX set, in a framework package, or as the Shield stub.
fn class_reference_resolves(resolved: &str, expected: &BTreeSet<String>) -> bool {
    FRAMEWORK_CLASS_PREFIXES
        .iter()
        .any(|prefix| resolved.starts_with(prefix))
        || resolved == "dev.nexora.shield.PackedApplication"
        || expected.contains(resolved)
}

/// Verify that every class reference a relink actually rewrote
/// resolves in the output DEX set (Phase F task 2 correction).
/// Schema slots are already covered by
/// [`verify_xml_class_bindings`] on the rewritten bytes, but
/// candidate slots (meta-data values, CDATA text) are data unless
/// rewritten — a rewritten candidate that does not resolve
/// dangles, so it fails closed here. The alias-name exemption
/// mirrors the bindings check. Scoped to references whose old
/// name was a defined DEX class: in the real flow every renamed
/// class is defined, so a rewritten reference to one must resolve
/// under its new name; a synthetic rename map naming a class the
/// set never defined has no binding to break.
fn verify_rewritten_class_references(
    diff: &[(String, String, String)],
    package: &str,
    expected: &BTreeSet<String>,
    defined_before: &BTreeSet<String>,
    source: &str,
) -> Result<()> {
    for (field, old, new) in diff {
        if field == "activity-alias android:name" {
            continue;
        }
        let old_resolved = crate::android_binary_xml::resolve_xml_class_name(package, old);
        if !defined_before.contains(&old_resolved) {
            continue;
        }
        let resolved = crate::android_binary_xml::resolve_xml_class_name(package, new);
        if !class_reference_resolves(&resolved, expected) {
            return Err(CoreError::InvalidRequest(format!(
                "O.1.3 {source} relinked class reference '{resolved}' ({field}) is not in the renamed DEX set, the framework or the Shield stub; the reference would dangle after renaming"
            )));
        }
    }
    Ok(())
}

/// Framework packages: a manifest/resource class reference to one of
/// these is not a DEX class and needs no rename.
const FRAMEWORK_CLASS_PREFIXES: [&str; 8] = [
    "android.",
    "java.",
    "javax.",
    "kotlin.",
    "dalvik.",
    "com.android.",
    "sun.",
    "jdk.",
];

/// Verify that every class a rewritten manifest or resource file
/// names exists: in the renamed DEX set, in the framework, or as the
/// Shield stub. A schema slot (a component attribute, a layout tag)
/// that names anything else would dangle after renaming, so it fails
/// closed with the exact field. Candidate slots (meta-data values,
/// CDATA text) are data unless they name a class, so an unresolvable
/// candidate is left alone.
///
/// Scoped (Phase F task 2 correction) to references whose resolved
/// name was a defined class before renaming (`defined_before`): a
/// schema-classified slot can also carry non-class strings (a
/// vector `<path android:name>`, a shortcut category) and classes
/// from splits this set does not carry — none of those is a binding
/// this rename could have dangled. A defined class the relinker
/// failed to rewrite still fails here (old name in
/// `defined_before`, absent from `expected`); a wrong respelling
/// fails in [`verify_rewritten_class_references`].
fn verify_xml_class_bindings(
    bytes: &[u8],
    package: &str,
    kind: crate::android_binary_xml::XmlClassKind,
    expected: &BTreeSet<String>,
    defined_before: &BTreeSet<String>,
    source: &str,
) -> Result<()> {
    let refs = crate::android_binary_xml::binary_xml_class_references(bytes, package, kind)?;
    for reference in refs {
        // Phase F, task 2: an `activity-alias`'s own `android:name`
        // is an identifier for the alias, not a class — the system
        // never loads a class by that name. Only its
        // `android:targetActivity` must resolve to a defined class,
        // and that field stays schema-checked below. Requiring the
        // alias name itself to resolve would reject every app with
        // launcher aliases (the VPN declares six).
        if reference.field == "activity-alias android:name" {
            continue;
        }
        let resolved = reference.resolved.as_str();
        if class_reference_resolves(resolved, expected) {
            continue;
        }
        if !reference.schema_class {
            continue;
        }
        if !defined_before.contains(resolved) {
            continue;
        }
        return Err(CoreError::InvalidRequest(format!(
            "O.1.3 {source} names class '{resolved}' ({}) that is not in the renamed DEX set, the framework or the Shield stub; the reference would dangle after renaming",
            reference.field
        )));
    }
    Ok(())
}

/// Rewrite class names in plain-text XML (`res/**/*.xml` left
/// uncompiled): only complete quoted attribute values are replaced,
/// so free text never changes. Bare simple names are deliberately
/// not spellings here — a quoted `"App"` could be a label, while a
/// dotted, descriptor or relative spelling cannot be anything but a
/// class name.
fn rewrite_text_xml_classes(
    text: &str,
    package: &str,
    renames: &BTreeMap<String, String>,
) -> (String, Vec<(String, String, String)>) {
    let mut out = text.to_owned();
    let mut changes = Vec::new();
    for (old_dotted, new_dotted) in renames {
        let mut spellings = vec![
            (old_dotted.clone(), new_dotted.clone()),
            (
                format!("L{};", old_dotted.replace('.', "/")),
                format!("L{};", new_dotted.replace('.', "/")),
            ),
        ];
        if let Some(rest) = old_dotted.strip_prefix(&format!("{package}.")) {
            let new_rest = new_dotted
                .strip_prefix(&format!("{package}."))
                .unwrap_or(new_dotted.as_str());
            spellings.push((format!(".{rest}"), format!(".{new_rest}")));
        }
        for (old, new) in spellings {
            for quote in ['"', '\''] {
                let from = format!("{quote}{old}{quote}");
                let to = format!("{quote}{new}{quote}");
                let count = out.matches(&from).count();
                if count > 0 {
                    out = out.replace(&from, &to);
                    for _ in 0..count {
                        changes.push(("text attribute value".to_owned(), old.clone(), new.clone()));
                    }
                }
            }
        }
        // Plain-text XML also binds classes outside quoted values:
        // custom-view element tag names and dotted names inside text
        // nodes (see `rewrite_text_xml_structure`).
        let (rewritten, tags, texts) = rewrite_text_xml_structure(&out, old_dotted, new_dotted);
        out = rewritten;
        for _ in 0..tags {
            changes.push((
                "text element name".to_owned(),
                old_dotted.clone(),
                new_dotted.clone(),
            ));
        }
        for _ in 0..texts {
            changes.push((
                "text node value".to_owned(),
                old_dotted.clone(),
                new_dotted.clone(),
            ));
        }
    }
    (out, changes)
}

/// Whether a byte can end a custom-view element tag name: whitespace,
/// a self-closing `/`, or the closing `>`. Anything else (a `.`, a
/// letter, `_`, `$`, …) means the name continues — `WidgetFactory`
/// is not `Widget`.
fn is_tag_name_terminator(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | b'/' | b'>')
}

/// Replace whole-token occurrences of `old` with `new` in `text`,
/// using the same token rule as the O.1.3 gate (`value_matches`):
/// the occurrence must be delimited on both sides by a character
/// that cannot be part of a Java identifier (or a text boundary).
/// Returns the rewritten text and the replacement count.
fn replace_whole_tokens(text: &str, old: &str, new: &str) -> (String, usize) {
    if old.is_empty() || !text.contains(old) {
        return (text.to_owned(), 0);
    }
    let mut out = String::with_capacity(text.len());
    let mut count = 0_usize;
    let mut start = 0_usize;
    while let Some(relative) = text[start..].find(old) {
        let at = start + relative;
        let before_ok = at == 0
            || text[..at]
                .chars()
                .last()
                .is_none_or(|before| !is_token_char(before));
        let after = at + old.len();
        let after_ok = after == text.len()
            || text[after..]
                .chars()
                .next()
                .is_none_or(|after| !is_token_char(after));
        if before_ok && after_ok {
            out.push_str(&text[start..at]);
            out.push_str(new);
            count += 1;
            start = after;
        } else {
            out.push_str(&text[start..after]);
            start = after;
        }
    }
    out.push_str(&text[start..]);
    (out, count)
}

/// Rewrite the class references a plain-text resource XML can carry
/// outside quoted attribute values: custom-view element tag names
/// (`<pkg.Widget …>` / `</pkg.Widget>`) and whole-token occurrences
/// of the dotted class name inside text nodes (including CDATA).
/// Comments, processing instructions and DOCTYPE declarations are
/// copied verbatim — the O.1.3 gate does not read them either, so a
/// name mentioned there neither binds nor needs relinking. Returns
/// the rewritten text plus the number of tag and text replacements.
/// Only the full dotted form is rewritten: a bare simple name in
/// prose (`Widget` as a word) is ambiguous and still fails closed
/// in the gate — relinking it would corrupt user-visible strings.
fn rewrite_text_xml_structure(text: &str, old: &str, new: &str) -> (String, usize, usize) {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut tag_count = 0_usize;
    let mut text_count = 0_usize;
    let mut index = 0_usize;
    while index < bytes.len() {
        if bytes[index] != b'<' {
            // A text run: up to the next `<`. Replace whole-token
            // occurrences of the dotted name inside it.
            let start = index;
            while index < bytes.len() && bytes[index] != b'<' {
                index += 1;
            }
            let (rewritten, count) = replace_whole_tokens(&text[start..index], old, new);
            text_count += count;
            out.push_str(&rewritten);
            continue;
        }
        let (next, replaced, handled) = copy_xml_non_element(&mut out, text, index, old, new);
        if handled {
            text_count += replaced;
            index = next;
            continue;
        }
        // An element tag: `<name …>` or `</name>`. Rewrite the name
        // when it is exactly the renamed class (terminator-checked,
        // so `WidgetFactory` never matches `Widget`).
        let rest = &text[index..];
        let (prefix_len, name_start) = if rest.starts_with("</") {
            (2_usize, index + 2)
        } else {
            (1_usize, index + 1)
        };
        if text[name_start..].starts_with(old) {
            let after = name_start + old.len();
            let terminated = after >= bytes.len() || is_tag_name_terminator(bytes[after]);
            if terminated {
                out.push_str(&text[index..index + prefix_len]);
                out.push_str(new);
                index = after;
                tag_count += 1;
                continue;
            }
        }
        // Any other tag: copy through its closing `>` verbatim
        // (attribute values were already relinked by the quoted
        // pass). An unterminated tag copies the rest.
        let start = index;
        index = xml_tag_end(text, index);
        out.push_str(&text[start..index]);
    }
    (out, tag_count, text_count)
}

/// Append `text[index..end]` to `out`, where `end` is just past
/// `terminator` searching from `index + skip`; when unterminated
/// append the rest of the text. Returns the new index.
fn copy_delimited(
    out: &mut String,
    text: &str,
    index: usize,
    skip: usize,
    terminator: &str,
) -> usize {
    if let Some(end) = text[index + skip..].find(terminator) {
        let end = index + skip + end + terminator.len();
        out.push_str(&text[index..end]);
        end
    } else {
        out.push_str(&text[index..]);
        text.len()
    }
}

/// Copy one XML construct that is not an element tag starting at
/// `index` (`<!-- … -->`, `<![CDATA[ … ]]>`, `<? … ?>`,
/// `<! … >`). Appends to `out` and returns the new index, the
/// number of text replacements made (CDATA content only), and
/// whether the text at `index` was such a construct at all. An
/// unterminated construct copies the rest of the text.
fn copy_xml_non_element(
    out: &mut String,
    text: &str,
    index: usize,
    old: &str,
    new: &str,
) -> (usize, usize, bool) {
    let rest = &text[index..];
    if rest.starts_with("<!--") {
        return (copy_delimited(out, text, index, 4, "-->"), 0, true);
    }
    if let Some(after) = rest.strip_prefix("<![CDATA[") {
        if let Some(end) = after.find("]]>") {
            out.push_str("<![CDATA[");
            let (rewritten, count) = replace_whole_tokens(&after[..end], old, new);
            out.push_str(&rewritten);
            out.push_str("]]>");
            return (index + 9 + end + 3, count, true);
        }
        out.push_str(&text[index..]);
        return (text.len(), 0, true);
    }
    if rest.starts_with("<?") {
        return (copy_delimited(out, text, index, 2, "?>"), 0, true);
    }
    if rest.starts_with("<!") {
        // DOCTYPE and other declarations: copy through `>`,
        // honouring an internal `[...]` subset (same rule as the
        // O.1.3 gate's XML scan).
        let inner = &text.as_bytes()[index + 2..];
        let mut depth = 0_i32;
        let mut cursor = 0_usize;
        let mut end = None;
        while cursor < inner.len() {
            match inner[cursor] {
                b'[' => depth += 1,
                b']' => depth -= 1,
                b'>' if depth <= 0 => {
                    end = Some(cursor);
                    break;
                }
                _ => {}
            }
            cursor += 1;
        }
        if let Some(end) = end {
            let end = index + 2 + end + 1;
            out.push_str(&text[index..end]);
            return (end, 0, true);
        }
        out.push_str(&text[index..]);
        return (text.len(), 0, true);
    }
    (index, 0, false)
}

/// The end index (just past `>`) of the tag starting at `index`,
/// honouring quotes so a `>` inside an attribute value does not
/// split the tag; `text.len()` when the tag is unterminated.
fn xml_tag_end(text: &str, index: usize) -> usize {
    let bytes = text.as_bytes();
    let mut cursor = index + 1;
    let mut quote = None;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'"' | b'\'' if quote.is_none() => quote = Some(bytes[cursor]),
            q if Some(q) == quote => quote = None,
            b'>' if quote.is_none() => return cursor + 1,
            _ => {}
        }
        cursor += 1;
    }
    text.len()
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

/// One DEX symbol a native library names (Phase F, task 1): the
/// per-symbol form of the binary the former binary audit gate.
/// The gate's verdict is unchanged — this only records *which*
/// symbols the `.so` binds, so a later task can exclude exactly
/// those instead of disabling renaming for the whole DEX set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct NativeNamedSymbol {
    /// The DEX class descriptor the `.so` names.
    pub class_descriptor: String,
    /// The method the `.so` binds, when it binds a specific method
    /// (a static JNI export `Java_<class>_<method>`); `None` when
    /// only the class is named (a `FindClass` string in the `.so`'s
    /// bytes, where no method is visible).
    pub method_name: Option<String>,
}

/// The result of auditing one native library: the binary gate verdict
/// (exactly what the former binary audit returns) plus the
/// list of DEX symbols the library names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NativeLibraryAudit {
    /// The gate verdict for this library: `Some(reason)` when the
    /// library blocks renaming (unparseable ELF, `JNI_OnLoad`,
    /// static JNI binding, or a `FindClass` byte reference), `None`
    /// when it is inert. The reason strings are byte-identical to
    /// the ones the former binary audit has always returned.
    pub blocked_reason: Option<String>,
    /// DEX symbols this library names, in deterministic order.
    pub named: BTreeSet<NativeNamedSymbol>,
    /// True when the library exports `JNI_OnLoad` (dynamic
    /// registration): the named list is then a lower bound, because
    /// dynamically registered natives name classes the static audit
    /// cannot see.
    pub has_jni_onload: bool,
    /// Entry names of the libraries that export `JNI_OnLoad`
    /// (only populated by [`native_library_exclusions`], which sees
    /// the entry names; a single-library audit leaves it empty).
    pub dynamic_libraries: Vec<String>,
    /// True when the library could not be parsed as an ELF at all
    /// (including a hollow dynamic export, which the inspector
    /// refuses) or could not be read: its JNI surface is then
    /// unverifiable, so renaming fails closed regardless of which
    /// classes were renamed (Phase F, task 2). Distinct from the
    /// other blocking reasons, which name specific classes.
    pub unparseable: bool,
}

/// Audit one native library against DEX renaming, recording which DEX
/// symbols it names. This is the same audit as
/// the former binary audit — same predicates, same order,
/// same blocking reasons — with the named-symbol list attached, so
/// the inventory can turn the binary gate into a per-symbol
/// exclusion list. The fail-closed refusals are unchanged: an
/// unparseable ELF (including a hollow dynamic export) and a
/// `JNI_OnLoad` library still block renaming outright.
pub(crate) fn audit_native_library_names(
    bytes: &[u8],
    name: &str,
    class_descriptors: &[&str],
) -> NativeLibraryAudit {
    let mut audit = NativeLibraryAudit::default();
    let evidence = match crate::android_jni::inspect_native_elf(bytes, name) {
        Ok(evidence) => evidence,
        Err(error) => {
            let detail = match &error {
                CoreError::InvalidRequest(message) => message.clone(),
                other => other.to_string(),
            };
            audit.unparseable = true;
            audit.blocked_reason = Some(format!(
                "native library {name} cannot be parsed as an ELF ({detail}); renaming refused"
            ));
            return audit;
        }
    };
    audit.has_jni_onload = evidence.has_jni_onload;
    if evidence.has_jni_onload {
        audit.blocked_reason = Some(format!(
            "native library {name} has JNI_OnLoad (dynamic registration); renaming refused"
        ));
    }
    // Static JNI bindings name a class *and* a method. The blocking
    // reason is recorded for the first binding in the same order the
    // gate has always used (exports outer, descriptors inner); the
    // named list collects every binding regardless of order.
    for binding in &evidence.static_jni {
        for descriptor in class_descriptors {
            if crate::android_jni::references_renamed_class(binding, descriptor) {
                if audit.blocked_reason.is_none() {
                    audit.blocked_reason = Some(format!(
                        "native library {name} binds DEX class {descriptor} via JNI; renaming refused"
                    ));
                }
                audit.named.insert(NativeNamedSymbol {
                    class_descriptor: (*descriptor).to_owned(),
                    method_name: crate::android_jni::jni_export_method(binding, descriptor),
                });
            }
        }
    }
    // `FindClass` string literals name a class only.
    for descriptor in class_descriptors {
        let slash = descriptor.trim_start_matches('L').trim_end_matches(';');
        for candidate in [*descriptor, slash] {
            if candidate.len() < 4 {
                continue;
            }
            if contains_bytes(bytes, candidate.as_bytes()) {
                if audit.blocked_reason.is_none() {
                    audit.blocked_reason = Some(format!(
                        "native library {name} references DEX class {descriptor}; renaming refused"
                    ));
                }
                audit.named.insert(NativeNamedSymbol {
                    class_descriptor: (*descriptor).to_owned(),
                    method_name: None,
                });
            }
        }
    }
    audit
}

/// Audit every native library entry in the APK (Phase F, task 1):
/// the union of the DEX symbols all `.so` files name, plus the first
/// blocking reason in ZIP order (the same reason
/// the former per-library gate would return for the first
/// blocking library). Unlike the gate, this keeps auditing after the
/// first blocking library: the inventory needs the complete named
/// list, not just the first refusal. An unreadable entry records its
/// blocking reason and is skipped, never trusted as inert.
pub(crate) fn native_library_exclusions(
    source: &Path,
    directory: &ZipDirectory,
    class_descriptors: &[&str],
) -> NativeLibraryAudit {
    let mut combined = NativeLibraryAudit::default();
    for entry in &directory.entries {
        if !(entry.name.starts_with("lib/")
            && Path::new(&entry.name)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("so")))
        {
            continue;
        }
        let Ok(bytes) = read_decoded_entry(source, entry, MAX_NATIVE_AUDIT_ENTRY_BYTES) else {
            combined.unparseable = true;
            if combined.blocked_reason.is_none() {
                combined.blocked_reason = Some(format!(
                    "native library {} cannot be inspected; renaming refused",
                    entry.name
                ));
            }
            continue;
        };
        let audit = audit_native_library_names(&bytes, &entry.name, class_descriptors);
        combined.unparseable |= audit.unparseable;
        if combined.blocked_reason.is_none() {
            combined.blocked_reason = audit.blocked_reason;
        }
        combined.has_jni_onload |= audit.has_jni_onload;
        if audit.has_jni_onload {
            combined.dynamic_libraries.push(entry.name.clone());
        }
        combined.named.extend(audit.named);
    }
    combined
}

fn guard_native_archive_entry(
    path: &Path,
    entry: &ZipEntry,
    changed: &[ChangedName],
) -> Result<()> {
    let name = entry.name.as_str();
    let size = usize::try_from(entry.uncompressed_size)
        .map_err(|_| CoreError::InvalidRequest("O.1.3 native library size overflow".into()))?;
    // Native-audit budget (task 2): per-entry cap only. Real `.so`
    // files exceed the 16 MiB contract-scan cap (33–46 MiB on the
    // VPN target, ~230 MiB across ABIs), so the shared contract
    // total must not count them; the per-entry cap bounds each
    // read, and the entries themselves are bounded by the ZIP
    // directory the pipeline already accepted.
    if size > MAX_NATIVE_AUDIT_ENTRY_BYTES {
        return Err(CoreError::InvalidRequest(
            "O.1.3 native ELF exceeds bounded inspection budget".into(),
        ));
    }
    let elf = read_decoded_entry(path, entry, MAX_NATIVE_AUDIT_ENTRY_BYTES)?;
    // Phase F, task 2 (per-class semantics): a renamed class is
    // unsafe only when THIS library names it (static JNI binding or
    // a `FindClass` byte reference), or when the library cannot be
    // parsed as an ELF at all (its JNI surface is unverifiable).
    // `JNI_OnLoad` alone no longer blocks: dynamic registration can
    // only bind native methods, and a renamable class declares none
    // (classes with `ACC_NATIVE` methods are excluded by the
    // inventory); the dynamic-registration caveat is recorded in
    // the inventory evidence. A library that names no renamed class
    // is inert for renaming and passes.
    let renamed_classes: Vec<&str> = changed
        .iter()
        .filter(|change| change.kind == NameKind::Class)
        .map(|change| change.old.as_str())
        .collect();
    let audit = audit_native_library_names(&elf, name, &renamed_classes);
    if audit.unparseable {
        return Err(CoreError::InvalidRequest(format!(
            "O.1.3 {}",
            audit
                .blocked_reason
                .as_deref()
                .unwrap_or("native library cannot be parsed as an ELF; renaming refused")
        )));
    }
    if let Some(named) = audit.named.iter().next() {
        return Err(CoreError::InvalidRequest(format!(
            "O.1.3 native library {name} names renamed DEX class {} via JNI; renaming refused without a JNI re-link",
            named.class_descriptor
        )));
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
    // Phase F task 4: the bounded alias relink must preserve every
    // resource id and every key binding — only the aliased
    // global-pool class values may change. An entry whose
    // TYPE_STRING value is itself an aliased class name (the
    // synthetic-fixture shape; real file paths are `res/...` and
    // never class names) declares its new path expectation here.
    let mut expected_paths: BTreeMap<u32, BTreeMap<String, String>> = BTreeMap::new();
    for (id, info) in crate::android_resources::resource_id_map(&bytes)? {
        for path in &info.file_paths {
            if let Some(new) = aliases.get(path) {
                expected_paths
                    .entry(id)
                    .or_default()
                    .insert(path.clone(), new.clone());
            }
        }
    }
    crate::android_resources::verify_resource_id_stability(
        &bytes,
        &rewritten,
        &BTreeMap::new(),
        &expected_paths,
    )?;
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

/// Phase F task 4: cross-check a resource-rename result. For every
/// renamed `(old_entry, new_entry)` pair: the new entry is present
/// both as a zip entry and as an arsc file path, and the old name
/// survives in neither. Id stability itself is proven by
/// `android_resources::verify_resource_id_stability` inside the
/// writer; this is the zip↔arsc consistency half.
///
/// # Errors
///
/// Rejects a renamed entry missing from the zip or the arsc, or an
/// old name still present in either.
pub(crate) fn verify_resource_rename_consistency(
    arsc_after: &[u8],
    zip_entries: &BTreeSet<String>,
    renames: &[(String, String)],
) -> Result<()> {
    let paths = crate::android_resources::resource_file_paths(arsc_after)?;
    for (old, new) in renames {
        if !zip_entries.contains(new) {
            return Err(CoreError::InvalidRequest(format!(
                "O.1.3 renamed resource entry '{new}' is missing from the APK"
            )));
        }
        if !paths.contains(new) {
            return Err(CoreError::InvalidRequest(format!(
                "O.1.3 renamed resource entry '{new}' is missing from resources.arsc"
            )));
        }
        if paths.contains(old) {
            return Err(CoreError::InvalidRequest(format!(
                "O.1.3 old resource entry '{old}' still present in resources.arsc"
            )));
        }
        if zip_entries.contains(old) {
            return Err(CoreError::InvalidRequest(format!(
                "O.1.3 old resource entry '{old}' still present in the APK"
            )));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn verify_non_dex_entries(
    path: &Path,
    directory: &ZipDirectory,
    changed: &[ChangedName],
    set: &MultiDexSet,
) -> Result<LinkedEntries> {
    // The package resolves relative class spellings (`.App`,
    // `.ui.DetailActivity`). A text manifest has no package to read —
    // relative names then simply do not resolve and the old
    // fail-closed behaviour stands.
    let package = directory
        .entries
        .iter()
        .find(|entry| entry.name == "AndroidManifest.xml")
        .and_then(|entry| read_decoded_entry(path, entry, MAX_CONTRACT_ENTRY_BYTES).ok())
        .and_then(|bytes| crate::android_binary_xml::binary_xml_manifest_package(&bytes).ok())
        .unwrap_or_default();
    let aliases = checked_aliases(changed, &package)?;
    let dotted = dotted_renames(changed);
    let expected = expected_dex_classes(set, changed);
    // Defined classes under their pre-rename dotted names: the
    // scope for the rewritten-reference check at the relink sites.
    let defined_before: BTreeSet<String> = set
        .units
        .iter()
        .flat_map(|unit| {
            unit.dex
                .classes
                .iter()
                .filter_map(|class| unit.dex.type_descriptor(class.class_idx))
        })
        .map(descriptor_to_dotted)
        .collect();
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
    let mut linked = LinkedEntries::default();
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
            // Round 6 carve-out, Phase F task 2 semantics: the guard
            // audits the library against the renamed classes (no
            // static JNI binding and no FindClass reference to a
            // renamed class; an unparseable ELF always refuses).
            // `JNI_OnLoad` alone no longer refuses — see
            // `guard_native_archive_entry`. A library that names no
            // renamed class is inert for renaming and passes; it is
            // copied byte-for-byte below. This is the second line of
            // defence behind `decide_rename`'s inventory exclusions,
            // not a blind opt-in.
            guard_native_archive_entry(path, entry, changed)?;
            continue;
        }
        if name.eq_ignore_ascii_case("resources.arsc") {
            // Phase F, task 2: the resource table binds classes only
            // (a meta-data `@string` value can name one); no key or
            // value invokes a member by name — `android:onClick`
            // literals live in layout XML, not here. Guarding member
            // names against display strings false-positives on
            // ordinary words (`code`, `profile`, `title`) that
            // collide with renamed members, the same defect the
            // manifest's class-only list already avoids. The alias
            // rewrite keeps the full map.
            if let Some(rewritten) =
                inspect_resource_entry(path, entry, &mut total, &manifest_changed, &aliases)?
            {
                linked.entries.insert(name.to_owned(), rewritten);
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
            if name == "AndroidManifest.xml" {
                // Round 7 (R4): every manifest field that names a class
                // is relinked through the pool rebuild (any length,
                // relative spellings resolved against the package),
                // then verified: each named class must exist in the
                // renamed DEX set, the framework or the Shield stub.
                let (rewritten, diff) = crate::android_binary_xml::rewrite_binary_xml_classes(
                    &bytes,
                    &package,
                    &dotted,
                    crate::android_binary_xml::XmlClassKind::Manifest,
                )?;
                verify_xml_class_bindings(
                    &rewritten,
                    &package,
                    crate::android_binary_xml::XmlClassKind::Manifest,
                    &expected,
                    &defined_before,
                    name,
                )?;
                verify_rewritten_class_references(
                    &diff,
                    &package,
                    &expected,
                    &defined_before,
                    name,
                )?;
                let strings = crate::android_binary_xml::inspect_binary_xml(&rewritten)?;
                for value in strings {
                    guard_text_reference(&format!("\"{value}\""), checked, name)?;
                }
                for (field, old, new) in diff {
                    linked.manifest_diff.push(ClassReferenceChange {
                        entry: name.to_owned(),
                        field,
                        old,
                        new,
                    });
                }
                if rewritten != bytes {
                    linked.entries.insert(name.to_owned(), rewritten);
                }
                continue;
            }
            if name.starts_with("res/") {
                // Round 7 (R4): resource XML relinks the same way —
                // custom-view tags, `android:name`, `class`
                // attributes and class-valued CDATA — and is verified
                // the same way. Only the pool changes; every other
                // chunk stays byte-identical.
                let (rewritten, diff) = crate::android_binary_xml::rewrite_binary_xml_classes(
                    &bytes,
                    &package,
                    &dotted,
                    crate::android_binary_xml::XmlClassKind::Resource,
                )?;
                verify_xml_class_bindings(
                    &rewritten,
                    &package,
                    crate::android_binary_xml::XmlClassKind::Resource,
                    &expected,
                    &defined_before,
                    name,
                )?;
                verify_rewritten_class_references(
                    &diff,
                    &package,
                    &expected,
                    &defined_before,
                    name,
                )?;
                let strings = crate::android_binary_xml::inspect_binary_xml(&rewritten)?;
                for value in strings {
                    guard_text_reference(&format!("\"{value}\""), checked, name)?;
                }
                for (field, old, new) in diff {
                    linked.resource_diff.push(ClassReferenceChange {
                        entry: name.to_owned(),
                        field,
                        old,
                        new,
                    });
                }
                if rewritten != bytes {
                    linked.entries.insert(name.to_owned(), rewritten);
                }
                continue;
            }
            // Any other compiled XML has no eligible linker: fail
            // closed on a renamed reference, exactly as before.
            let strings = crate::android_binary_xml::inspect_binary_xml(&bytes)?;
            for value in strings {
                guard_text_reference(&format!("\"{value}\""), checked, name)?;
            }
            continue;
        }
        // Non-UTF8 text-extension entries (ISO-8859-1 .properties
        // bundles, gzip payloads shipped under a .properties name)
        // cannot be rewritten, but they can still be scanned: lossy
        // decoding preserves every ASCII byte, so renamed class
        // references — ASCII dotted/descriptor forms — remain
        // detectable by the same guard. The entry itself is copied
        // unchanged.
        let Ok(text) = std::str::from_utf8(&bytes) else {
            let lossy = String::from_utf8_lossy(&bytes);
            guard_text_reference(&lossy, checked, name)?;
            continue;
        };
        if is_xml && !text.trim_start().starts_with('<') {
            return Err(CoreError::InvalidRequest(
                "O.1.3 unrecognized Android XML format".into(),
            ));
        }
        if is_xml && name.starts_with("res/") {
            // Plain-text resource XML: only complete quoted attribute
            // values are replaced (see `rewrite_text_xml_classes`).
            let (rewritten, diff) = rewrite_text_xml_classes(text, &package, &dotted);
            verify_rewritten_class_references(&diff, &package, &expected, &defined_before, name)?;
            for (field, old, new) in diff {
                linked.resource_diff.push(ClassReferenceChange {
                    entry: name.to_owned(),
                    field,
                    old,
                    new,
                });
            }
            guard_text_reference(&rewritten, checked, name)?;
            if rewritten != text {
                linked
                    .entries
                    .insert(name.to_owned(), rewritten.into_bytes());
            }
            continue;
        }
        guard_text_reference(text, checked, name)?;
    }
    if !found_manifest {
        return Err(CoreError::InvalidRequest(
            "O.1.3 AndroidManifest.xml is missing".into(),
        ));
    }
    Ok(linked)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{
        audit_native_library_names, guard_text_reference, rewrite_text_xml_classes,
        verify_non_dex_entries, verify_rewritten_class_references, verify_xml_class_bindings,
        ChangedName, NameKind,
    };
    use nexora_shield_package::{crc32_ieee, read_decoded_entry, read_zip_directory};
    use std::fs;
    use std::path::PathBuf;

    /// Phase F, task 2: a manifest component that a (hypothetical
    /// mis-)rename left pointing at a class that is not in the
    /// output DEX set is REJECTED by the resolution check before
    /// delivery — synthetic fixture manifest, never a real app.
    /// Positive control: the same manifest verifies when every
    /// schema reference resolves.
    #[test]
    fn f2_misrenamed_manifest_component_is_rejected_by_resolution_check() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/executor_fixture/executor_fixture.apk");
        let directory = read_zip_directory(&fixture).expect("read fixture ZIP");
        let entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == "AndroidManifest.xml")
            .expect("fixture manifest");
        let bytes =
            read_decoded_entry(&fixture, entry, 16 * 1024 * 1024).expect("decode fixture manifest");
        let package =
            crate::android_binary_xml::binary_xml_manifest_package(&bytes).expect("package");
        let refs = crate::android_binary_xml::binary_xml_class_references(
            &bytes,
            &package,
            crate::android_binary_xml::XmlClassKind::Manifest,
        )
        .expect("collect references");
        let schema_refs: Vec<_> = refs
            .iter()
            .filter(|reference| {
                reference.schema_class && reference.field != "activity-alias android:name"
            })
            .collect();
        assert!(
            !schema_refs.is_empty(),
            "fixture manifest must carry schema class references: {refs:?}"
        );
        // Positive control: every schema reference resolves.
        let expected: std::collections::BTreeSet<String> =
            schema_refs.iter().map(|r| r.resolved.clone()).collect();
        // Pre-rename defined set: the fixture manifest's own
        // classes (the scope of the dangling check).
        let defined_before = expected.clone();
        verify_xml_class_bindings(
            &bytes,
            &package,
            crate::android_binary_xml::XmlClassKind::Manifest,
            &expected,
            &defined_before,
            "AndroidManifest.xml",
        )
        .expect("resolving manifest verifies");
        // Mis-rename: drop one component from the output set (the
        // manifest still names it) — the check must refuse.
        let victim = schema_refs[0].resolved.clone();
        let mut broken = expected.clone();
        assert!(broken.remove(&victim));
        let error = verify_xml_class_bindings(
            &bytes,
            &package,
            crate::android_binary_xml::XmlClassKind::Manifest,
            &broken,
            &defined_before,
            "AndroidManifest.xml",
        )
        .expect_err("dangling manifest component must be rejected");
        let message = error.to_string();
        assert!(
            message.contains(&victim) && message.contains("would dangle"),
            "rejection must name the dangling class: {message}"
        );
    }

    /// Phase F task 2 correction (CI step 14, `native-jni` variant):
    /// a 4-byte truncated ELF must audit as unparseable — never as
    /// "parseable with no named symbols", which would let renaming
    /// proceed past an unverifiable JNI surface.
    #[test]
    fn truncated_elf_stub_is_unparseable_not_empty() {
        let audit = audit_native_library_names(
            b"\x7fELF\x02\x01",
            "lib/arm64-v8a/libexample.so",
            &["Lcom/test/A;"],
        );
        assert!(audit.unparseable, "truncated ELF must be unparseable");
        let reason = audit.blocked_reason.expect("blocked reason recorded");
        assert!(
            reason.contains("not a complete ELF shared object"),
            "reason must carry the inspector detail: {reason}"
        );
        assert!(audit.named.is_empty());
        assert!(!audit.has_jni_onload);
    }

    /// Phase F task 2 correction: a candidate reference (meta-data
    /// value) that the relinker rewrote must resolve in the output
    /// DEX set; a rewritten-to-dangling candidate fails closed.
    #[test]
    fn rewritten_candidate_reference_must_resolve() {
        let expected: std::collections::BTreeSet<String> =
            ["com.example.New".to_owned()].into_iter().collect();
        let defined_before: std::collections::BTreeSet<String> =
            ["com.example.Old".to_owned()].into_iter().collect();
        let resolving = vec![(
            "meta-data android:value (key)".to_owned(),
            "com.example.Old".to_owned(),
            "com.example.New".to_owned(),
        )];
        verify_rewritten_class_references(
            &resolving,
            "com.example",
            &expected,
            &defined_before,
            "AndroidManifest.xml",
        )
        .expect("resolving rewrite verifies");
        let dangling = vec![(
            "meta-data android:value (key)".to_owned(),
            "com.example.Old".to_owned(),
            "com.example.Gone".to_owned(),
        )];
        let error = verify_rewritten_class_references(
            &dangling,
            "com.example",
            &expected,
            &defined_before,
            "AndroidManifest.xml",
        )
        .expect_err("dangling rewritten candidate must be rejected");
        assert!(
            error.to_string().contains("com.example.Gone"),
            "rejection must name the dangling class: {error}"
        );
    }

    // --- Phase F task 5: component-rename completeness fixtures ---
    //
    // Minimal compiled-manifest builder (UTF-16 pool, no resource
    // map). Pool indices:
    //   0 android ns, 1 manifest, 2 package, 3 com.example,
    //   4 application, 5 name, 6 .ui.MainActivity, 7 activity-alias,
    //   8 targetActivity, 9 .LauncherAlias, 10 provider,
    //   11 com.example.ui.MainActivity, 12 authorities,
    //   13 com.example.fileprovider, 14 meta-data, 15 value,
    //   16 key1, 17 <meta-data value>, 18 .ui.App
    fn f5_pool(strings: &[&str]) -> Vec<u8> {
        let count = u32::try_from(strings.len()).expect("pool count");
        let mut payload = Vec::new();
        for word in [count, 0, 0, 28 + 4 * count, 0] {
            payload.extend(word.to_le_bytes());
        }
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for value in strings {
            offsets.push(u32::try_from(data.len()).expect("offset"));
            let units: Vec<u16> = value.encode_utf16().collect();
            data.extend(u16::try_from(units.len()).expect("len").to_le_bytes());
            for unit in units {
                data.extend(unit.to_le_bytes());
            }
            data.extend([0, 0]);
        }
        while (28 + payload.len() + data.len()) % 4 != 0 {
            data.push(0);
        }
        for offset in offsets {
            payload.extend(offset.to_le_bytes());
        }
        payload.extend(data);
        let mut out = Vec::new();
        out.extend(1u16.to_le_bytes());
        out.extend(28u16.to_le_bytes());
        out.extend(
            u32::try_from(payload.len() + 8)
                .expect("pool size")
                .to_le_bytes(),
        );
        out.extend(payload);
        out
    }

    fn f5_start(name_idx: u32, attrs: &[(u32, u32, u32, u8, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(0x0102u16.to_le_bytes());
        out.extend(16u16.to_le_bytes());
        out.extend(
            u32::try_from(36 + attrs.len() * 20)
                .expect("chunk size")
                .to_le_bytes(),
        );
        for word in [0, u32::MAX, u32::MAX, name_idx] {
            out.extend(word.to_le_bytes());
        }
        for word in [
            20u16,
            20u16,
            u16::try_from(attrs.len()).expect("count"),
            0,
            0,
            0,
        ] {
            out.extend(word.to_le_bytes());
        }
        for (ns, name, raw, kind, data) in attrs {
            for word in [*ns, *name, *raw] {
                out.extend(word.to_le_bytes());
            }
            out.extend(8u16.to_le_bytes());
            out.push(0);
            out.push(*kind);
            out.extend(data.to_le_bytes());
        }
        out
    }

    fn f5_end(name_idx: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(0x0103u16.to_le_bytes());
        out.extend(16u16.to_le_bytes());
        out.extend(24u32.to_le_bytes());
        for word in [0, u32::MAX, u32::MAX, name_idx] {
            out.extend(word.to_le_bytes());
        }
        out
    }

    fn f5_manifest(meta_value: &str, with_alias: bool, with_provider: bool) -> Vec<u8> {
        const S: u8 = 0x03;
        let strings: [&str; 19] = [
            "http://schemas.android.com/apk/res/android",
            "manifest",
            "package",
            "com.example",
            "application",
            "name",
            ".ui.MainActivity",
            "activity-alias",
            "targetActivity",
            ".LauncherAlias",
            "provider",
            "com.example.ui.MainActivity",
            "authorities",
            "com.example.fileprovider",
            "meta-data",
            "value",
            "key1",
            meta_value,
            ".ui.App",
        ];
        let mut body = f5_pool(&strings);
        body.extend(f5_start(1, &[(u32::MAX, 2, 3, S, 3)]));
        body.extend(f5_start(4, &[(0, 5, 18, S, 18)]));
        if with_alias {
            body.extend(f5_start(7, &[(0, 5, 9, S, 9), (0, 8, 6, S, 6)]));
            body.extend(f5_end(7));
        }
        if with_provider {
            body.extend(f5_start(10, &[(0, 5, 11, S, 11), (0, 12, 13, S, 13)]));
            body.extend(f5_end(10));
        }
        body.extend(f5_start(14, &[(0, 5, 16, S, 16), (0, 15, 17, S, 17)]));
        body.extend(f5_end(14));
        body.extend(f5_end(4));
        body.extend(f5_end(1));
        let mut out = Vec::new();
        out.extend(3u16.to_le_bytes());
        out.extend(8u16.to_le_bytes());
        out.extend(
            u32::try_from(body.len() + 8)
                .expect("doc size")
                .to_le_bytes(),
        );
        out.extend(body);
        out
    }

    fn f5_changed() -> Vec<ChangedName> {
        vec![ChangedName {
            old: "Lcom/example/ui/MainActivity;".into(),
            new: "Lcom/example/ui/Z;".into(),
            kind: NameKind::Class,
        }]
    }

    /// Phase F task 5 (acceptance ii): alias targetActivity, provider
    /// android:name and an exact meta-data value all follow the
    /// rename; the alias's own android:name (an identifier, not a
    /// class) and the provider authority are untouched. Every
    /// rewritten field is recorded in the manifest diff.
    #[test]
    fn f5_alias_provider_and_metadata_value_follow_rename() {
        let manifest = f5_manifest("com.example.ui.MainActivity", true, true);
        let directory: PathBuf =
            std::env::temp_dir().join(format!("nexora-shield-f5-alias-{}", std::process::id()));
        let apk = write_test_apk(&directory, &[("AndroidManifest.xml", &manifest)]);
        let zip = read_zip_directory(&apk).expect("read test ZIP");
        let set = fixture_dex_set("universal_fixture/universal_fixture.apk", &["classes.dex"]);
        let linked = verify_non_dex_entries(&apk, &zip, &f5_changed(), &set)
            .expect("alias/provider/meta-data relink");
        let fields: Vec<&str> = linked
            .manifest_diff
            .iter()
            .map(|change| change.field.as_str())
            .collect();
        for expected in [
            "activity-alias android:targetActivity",
            "provider android:name",
            "meta-data android:value (key1)",
        ] {
            assert!(
                fields.contains(&expected),
                "diff must record {expected}: {:?}",
                linked.manifest_diff
            );
        }
        assert!(
            !fields.contains(&"activity-alias android:name"),
            "alias identifier must not be rewritten: {:?}",
            linked.manifest_diff
        );
        assert!(
            linked
                .manifest_diff
                .iter()
                .all(|change| change.field != "provider android:authorities"),
            "authorities are never renamed: {:?}",
            linked.manifest_diff
        );
        let rewritten = linked
            .entries
            .get("AndroidManifest.xml")
            .expect("rewritten manifest linked");
        let strings =
            crate::android_binary_xml::inspect_binary_xml(rewritten).expect("rewritten parses");
        assert!(strings.iter().any(|value| value == ".ui.Z"), "{strings:?}");
        assert!(
            strings.iter().any(|value| value == ".LauncherAlias"),
            "alias name untouched: {strings:?}"
        );
        assert!(
            strings
                .iter()
                .any(|value| value == "com.example.fileprovider"),
            "authority untouched: {strings:?}"
        );
        assert!(
            !strings.iter().any(|value| value == ".ui.MainActivity"),
            "old relative spelling gone: {strings:?}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    /// Phase F task 5 (acceptance i): a component renamed while a
    /// meta-data value still names the old class in an unrewritable
    /// form (token-embedded, so the pool relinker cannot rewrite
    /// that string) is REJECTED before delivery.
    #[test]
    fn f5_unrewritable_metadata_reference_is_rejected() {
        let manifest = f5_manifest("loader=com.example.ui.MainActivity;sync", true, true);
        let directory: PathBuf =
            std::env::temp_dir().join(format!("nexora-shield-f5-reject-{}", std::process::id()));
        let apk = write_test_apk(&directory, &[("AndroidManifest.xml", &manifest)]);
        let zip = read_zip_directory(&apk).expect("read test ZIP");
        let set = fixture_dex_set("universal_fixture/universal_fixture.apk", &["classes.dex"]);
        let error = verify_non_dex_entries(&apk, &zip, &f5_changed(), &set)
            .expect_err("stale meta-data class reference must be rejected");
        let message = error.to_string();
        assert!(
            message.contains("AndroidManifest.xml"),
            "rejection names the source entry: {message}"
        );
    }

    /// Phase F task 5 (scope 3): the resolution check explicitly
    /// covers alias targetActivity and provider android:name — a
    /// dangling target/name for a previously defined class fails
    /// closed naming that exact field.
    #[test]
    fn f5_resolution_check_covers_alias_target_and_provider_name() {
        let defined_before: std::collections::BTreeSet<String> = [
            "com.example.ui.App".to_owned(),
            "com.example.ui.MainActivity".to_owned(),
        ]
        .into_iter()
        .collect();
        let expected: std::collections::BTreeSet<String> =
            ["com.example.ui.App".to_owned()].into_iter().collect();
        // Alias case: only the alias target dangles.
        let manifest = f5_manifest("anything", true, false);
        let refs = crate::android_binary_xml::binary_xml_class_references(
            &manifest,
            "com.example",
            crate::android_binary_xml::XmlClassKind::Manifest,
        )
        .expect("collect references");
        assert!(
            refs.iter().any(
                |reference| reference.field == "activity-alias android:targetActivity"
                    && reference.schema_class
            ),
            "alias target is a schema reference: {refs:?}"
        );
        let error = verify_xml_class_bindings(
            &manifest,
            "com.example",
            crate::android_binary_xml::XmlClassKind::Manifest,
            &expected,
            &defined_before,
            "AndroidManifest.xml",
        )
        .expect_err("dangling alias target must be rejected");
        assert!(
            error
                .to_string()
                .contains("activity-alias android:targetActivity"),
            "rejection names the alias field: {error}"
        );
        // Provider case: only the provider name dangles.
        let manifest = f5_manifest("anything", false, true);
        let refs = crate::android_binary_xml::binary_xml_class_references(
            &manifest,
            "com.example",
            crate::android_binary_xml::XmlClassKind::Manifest,
        )
        .expect("collect references");
        assert!(
            refs.iter()
                .any(|reference| reference.field == "provider android:name"
                    && reference.schema_class),
            "provider name is a schema reference: {refs:?}"
        );
        let error = verify_xml_class_bindings(
            &manifest,
            "com.example",
            crate::android_binary_xml::XmlClassKind::Manifest,
            &expected,
            &defined_before,
            "AndroidManifest.xml",
        )
        .expect_err("dangling provider name must be rejected");
        assert!(
            error.to_string().contains("provider android:name"),
            "rejection names the provider field: {error}"
        );
    }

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

    fn fixture_apk_bytes(relative: &str, entry_name: &str) -> Vec<u8> {
        let apk = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(relative);
        let zip = read_zip_directory(&apk).expect("read fixture ZIP");
        let entry = zip
            .entries
            .iter()
            .find(|entry| entry.name == entry_name)
            .expect("fixture entry");
        read_decoded_entry(&apk, entry, 16 * 1024 * 1024).expect("decode fixture entry")
    }

    fn fixture_dex_set(relative: &str, dex_names: &[&str]) -> nexora_shield_dex::MultiDexSet {
        let apk = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(relative);
        let zip = read_zip_directory(&apk).expect("read fixture ZIP");
        let mut inputs = Vec::new();
        for name in dex_names {
            let entry = zip
                .entries
                .iter()
                .find(|entry| entry.name == *name)
                .expect("fixture DEX entry");
            inputs.push(nexora_shield_dex::DexInput {
                name: (*name).to_owned(),
                bytes: read_decoded_entry(&apk, entry, 16 * 1024 * 1024)
                    .expect("decode fixture DEX"),
            });
        }
        nexora_shield_dex::MultiDexSet::parse(inputs).expect("parse fixture DEX set")
    }

    fn write_test_apk(directory: &PathBuf, entries: &[(&str, &[u8])]) -> PathBuf {
        if directory.exists() {
            let _ = fs::remove_dir_all(directory);
        }
        fs::create_dir_all(directory).expect("create test directory");
        let apk = directory.join("test.apk");
        write_stored_zip(&apk, entries);
        apk
    }

    /// Round 7 (R4): a binary manifest with a relative Application and
    /// a relative activity relinks both — including a rename to a much
    /// shorter name — and the diff names each field.
    #[test]
    fn r7_binary_manifest_rewrites_relative_names_and_records_diff() {
        let manifest = fixture_apk_bytes(
            "multidex_delegating/multidex_delegating.apk",
            "AndroidManifest.xml",
        );
        let directory: PathBuf =
            std::env::temp_dir().join(format!("nexora-shield-r7-manifest-{}", std::process::id()));
        let apk = write_test_apk(&directory, &[("AndroidManifest.xml", &manifest)]);
        let zip = read_zip_directory(&apk).expect("read test ZIP");
        let set = fixture_dex_set(
            "multidex_delegating/multidex_delegating.apk",
            &["classes.dex", "classes2.dex", "classes3.dex"],
        );
        let changed = [
            ChangedName {
                old: "Ldev/nexora/shield/multidex/App;".into(),
                new: "Ldev/nexora/shield/multidex/psh;".into(),
                kind: NameKind::Class,
            },
            ChangedName {
                old: "Ldev/nexora/shield/multidex/MainActivity;".into(),
                new: "Ldev/nexora/shield/multidex/M;".into(),
                kind: NameKind::Class,
            },
        ];
        let linked = verify_non_dex_entries(&apk, &zip, &changed, &set)
            .expect("relative manifest names relink");
        assert_eq!(
            linked.manifest_diff.len(),
            2,
            "diff: {:?}",
            linked.manifest_diff
        );
        assert!(
            linked
                .manifest_diff
                .iter()
                .any(|change| change.field.contains("application")
                    && change.old == ".App"
                    && change.new == ".psh"),
            "diff names the Application field: {:?}",
            linked.manifest_diff
        );
        assert!(
            linked
                .manifest_diff
                .iter()
                .any(|change| change.field.contains("activity")
                    && change.old == ".MainActivity"
                    && change.new == ".M"),
            "diff names the activity field: {:?}",
            linked.manifest_diff
        );
        let rewritten = linked
            .entries
            .get("AndroidManifest.xml")
            .expect("rewritten manifest is linked");
        let strings =
            crate::android_binary_xml::inspect_binary_xml(rewritten).expect("rewritten parses");
        assert!(strings.iter().any(|value| value == ".psh"));
        assert!(strings.iter().any(|value| value == ".M"));
        assert!(!strings.iter().any(|value| value == ".App"));
        assert!(!strings.iter().any(|value| value == ".MainActivity"));
        let _ = fs::remove_dir_all(&directory);
    }

    /// Round 7 (R4), scoped by the Phase F task 2 correction: a
    /// manifest that names classes no DEX in the set defines is
    /// pre-existing dangling (a split this set does not carry), not
    /// a binding this rename broke — the relink proceeds and is
    /// recorded. A DEFINED class left dangling by a mis-rename
    /// still fails closed (see
    /// `f2_misrenamed_manifest_component_is_rejected_by_resolution_check`).
    #[test]
    fn r7_manifest_undefined_classes_are_out_of_scope() {
        let manifest = fixture_apk_bytes(
            "multidex_delegating/multidex_delegating.apk",
            "AndroidManifest.xml",
        );
        let directory: PathBuf =
            std::env::temp_dir().join(format!("nexora-shield-r7-dangling-{}", std::process::id()));
        let apk = write_test_apk(&directory, &[("AndroidManifest.xml", &manifest)]);
        let zip = read_zip_directory(&apk).expect("read test ZIP");
        // A DEX set from another package: none of the manifest's
        // classes is defined there.
        let set = fixture_dex_set("universal_fixture/universal_fixture.apk", &["classes.dex"]);
        let changed = [ChangedName {
            old: "Ldev/nexora/shield/multidex/App;".into(),
            new: "Ldev/nexora/shield/multidex/psh;".into(),
            kind: NameKind::Class,
        }];
        let linked = verify_non_dex_entries(&apk, &zip, &changed, &set)
            .expect("undefined manifest classes are out of the rename scope");
        assert!(
            linked
                .manifest_diff
                .iter()
                .any(|change| { change.field.contains("application") && change.new == ".psh" }),
            "manifest relink recorded: {:?}",
            linked.manifest_diff
        );
        let _ = fs::remove_dir_all(&directory);
    }

    /// Round 7 (R4): a compiled XML entry under `res/` relinks the
    /// same way as the manifest and lands in the resource diff, not
    /// the manifest diff.
    #[test]
    fn r7_resource_xml_rewrites_and_records_resource_diff() {
        let manifest = fixture_apk_bytes(
            "multidex_delegating/multidex_delegating.apk",
            "AndroidManifest.xml",
        );
        let directory: PathBuf =
            std::env::temp_dir().join(format!("nexora-shield-r7-resource-{}", std::process::id()));
        let apk = write_test_apk(
            &directory,
            &[
                ("AndroidManifest.xml", &manifest),
                ("res/layout/main.xml", &manifest),
            ],
        );
        let zip = read_zip_directory(&apk).expect("read test ZIP");
        let set = fixture_dex_set(
            "multidex_delegating/multidex_delegating.apk",
            &["classes.dex", "classes2.dex", "classes3.dex"],
        );
        let changed = [ChangedName {
            old: "Ldev/nexora/shield/multidex/MainActivity;".into(),
            new: "Ldev/nexora/shield/multidex/M;".into(),
            kind: NameKind::Class,
        }];
        let linked =
            verify_non_dex_entries(&apk, &zip, &changed, &set).expect("resource XML relinks");
        assert!(
            linked
                .resource_diff
                .iter()
                .any(|change| change.entry == "res/layout/main.xml"
                    && change.old == ".MainActivity"
                    && change.new == ".M"),
            "resource diff: {:?}",
            linked.resource_diff
        );
        assert!(
            linked
                .manifest_diff
                .iter()
                .any(|change| change.entry == "AndroidManifest.xml"),
            "manifest diff: {:?}",
            linked.manifest_diff
        );
        assert!(linked.entries.contains_key("res/layout/main.xml"));
        let _ = fs::remove_dir_all(&directory);
    }

    /// Round 7 (R4 follow-up, e2e failure): a plain-text layout binds
    /// its custom views as element tag names, not quoted attributes —
    /// the quoted-only rewrite missed them and the O.1.3 gate then
    /// (correctly) refused the rename. Tag names and text-node
    /// values must relink too; comments stay byte-identical and a
    /// longer class name sharing the prefix (`WidgetFactory`) is
    /// never touched.
    #[test]
    fn r7_plain_text_xml_relinks_tags_and_text_nodes() {
        let package = "dev.nexora.shield.reflect";
        let mut renames = std::collections::BTreeMap::new();
        renames.insert(
            "dev.nexora.shield.reflect.Widget".to_owned(),
            "dev.nexora.shield.reflect.W".to_owned(),
        );
        let layout = r#"<?xml version="1.0" encoding="utf-8"?>
<!-- <dev.nexora.shield.reflect.Widget /> in a comment stays -->
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">
    <dev.nexora.shield.reflect.Widget
        android:layout_width="match_parent" />
    <dev.nexora.shield.reflect.Widget></dev.nexora.shield.reflect.Widget>
    <dev.nexora.shield.reflect.WidgetFactory
        android:layout_width="match_parent" />
</LinearLayout>
"#;
        let (rewritten, changes) = rewrite_text_xml_classes(layout, package, &renames);
        assert!(
            rewritten.contains("<dev.nexora.shield.reflect.W\n"),
            "opening tag relinked: {rewritten}"
        );
        assert!(
            rewritten.contains("</dev.nexora.shield.reflect.W>"),
            "closing tag relinked: {rewritten}"
        );
        assert!(
            rewritten.contains("<dev.nexora.shield.reflect.WidgetFactory"),
            "prefix decoy untouched: {rewritten}"
        );
        assert!(
            rewritten.contains("<!-- <dev.nexora.shield.reflect.Widget /> in a comment stays -->"),
            "comment untouched: {rewritten}"
        );
        assert!(
            !rewritten.contains("<dev.nexora.shield.reflect.Widget\n"),
            "no old opening tag left: {rewritten}"
        );
        assert_eq!(
            changes
                .iter()
                .filter(|(field, _, _)| field == "text element name")
                .count(),
            3,
            "three tag relinks: {changes:?}"
        );
        // A text node carrying the dotted name relinks; a bare simple
        // name in prose does NOT (ambiguous — still fails closed in
        // the gate by design, it is not a binding).
        let strings = r#"<resources>
    <string name="widget_class">dev.nexora.shield.reflect.Widget</string>
    <string name="welcome">hello Widget world</string>
</resources>"#;
        let (rewritten, changes) = rewrite_text_xml_classes(strings, package, &renames);
        assert!(
            rewritten.contains(">dev.nexora.shield.reflect.W<"),
            "text-node value relinked: {rewritten}"
        );
        assert!(
            rewritten.contains("hello Widget world"),
            "prose simple name untouched: {rewritten}"
        );
        assert_eq!(
            changes
                .iter()
                .filter(|(field, _, _)| field == "text node value")
                .count(),
            1,
            "one text-node relink: {changes:?}"
        );
    }

    /// Round 7 (R4 follow-up, e2e failure): the real
    /// `reflection_resources` fixture files — plain-text layout with
    /// custom-view tags + plain-text strings with a dotted class
    /// value — relink end to end through `verify_non_dex_entries`
    /// instead of failing the O.1.3 gate.
    #[test]
    fn r7_plain_text_fixture_files_relink() {
        let manifest = fixture_apk_bytes(
            "multidex_delegating/multidex_delegating.apk",
            "AndroidManifest.xml",
        );
        let fixture_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/reflection_resources");
        let layout =
            fs::read(fixture_dir.join("res/layout/reflect_main.xml")).expect("fixture layout");
        let strings =
            fs::read(fixture_dir.join("res/values/strings.xml")).expect("fixture strings");
        let directory: PathBuf =
            std::env::temp_dir().join(format!("nexora-shield-r7-plaintext-{}", std::process::id()));
        let apk = write_test_apk(
            &directory,
            &[
                ("AndroidManifest.xml", &manifest),
                ("res/layout/reflect_main.xml", &layout),
                ("res/values/strings.xml", &strings),
            ],
        );
        let zip = read_zip_directory(&apk).expect("read test ZIP");
        let set = fixture_dex_set(
            "multidex_delegating/multidex_delegating.apk",
            &["classes.dex", "classes2.dex", "classes3.dex"],
        );
        let changed = [
            ChangedName {
                old: "Ldev/nexora/shield/multidex/MainActivity;".into(),
                new: "Ldev/nexora/shield/multidex/M;".into(),
                kind: NameKind::Class,
            },
            ChangedName {
                old: "Ldev/nexora/shield/reflect/Widget;".into(),
                new: "Ldev/nexora/shield/reflect/W;".into(),
                kind: NameKind::Class,
            },
        ];
        let linked =
            verify_non_dex_entries(&apk, &zip, &changed, &set).expect("plain-text files relink");
        assert!(
            linked
                .resource_diff
                .iter()
                .any(|change| change.entry == "res/layout/reflect_main.xml"
                    && change.field == "text element name"
                    && change.old == "dev.nexora.shield.reflect.Widget"
                    && change.new == "dev.nexora.shield.reflect.W"),
            "layout tag diff: {:?}",
            linked.resource_diff
        );
        assert!(
            linked
                .resource_diff
                .iter()
                .any(|change| change.entry == "res/values/strings.xml"
                    && change.field == "text node value"
                    && change.old == "dev.nexora.shield.reflect.Widget"
                    && change.new == "dev.nexora.shield.reflect.W"),
            "strings text-node diff: {:?}",
            linked.resource_diff
        );
        let rewritten_layout = linked
            .entries
            .get("res/layout/reflect_main.xml")
            .expect("rewritten layout entry");
        let rewritten_layout =
            std::str::from_utf8(rewritten_layout).expect("rewritten layout is UTF-8");
        assert!(
            rewritten_layout.contains("<dev.nexora.shield.reflect.W\n"),
            "layout tag relinked: {rewritten_layout}"
        );
        assert!(
            rewritten_layout.contains("dev.nexora.shield.reflect.ReflectTarget"),
            "reflected class untouched in layout: {rewritten_layout}"
        );
        assert!(
            rewritten_layout.contains("<!-- Round 7, R4: plain-text layout"),
            "layout comment untouched: {rewritten_layout}"
        );
        let rewritten_strings = linked
            .entries
            .get("res/values/strings.xml")
            .expect("rewritten strings entry");
        let rewritten_strings =
            std::str::from_utf8(rewritten_strings).expect("rewritten strings is UTF-8");
        assert!(
            rewritten_strings.contains(">dev.nexora.shield.reflect.W<"),
            "strings value relinked: {rewritten_strings}"
        );
        assert!(
            rewritten_strings.contains(">dev.nexora.shield.reflect.ReflectTarget<"),
            "reflected class untouched in strings: {rewritten_strings}"
        );
        let _ = fs::remove_dir_all(&directory);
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
        // The DEX set the class bindings are verified against: the
        // executor fixture's own DEX (its classes are the only ones
        // that can be "expected" here; the text manifest below names
        // a class that is not in it, so a real class binding still
        // refuses through the text guard).
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/executor_fixture/executor_fixture.apk");
        let fixture_zip = read_zip_directory(&fixture).expect("read fixture ZIP");
        let fixture_dex = fixture_zip
            .entries
            .iter()
            .find(|entry| entry.name == "classes.dex")
            .expect("fixture DEX");
        let dex_bytes =
            read_decoded_entry(&fixture, fixture_dex, 16 * 1024 * 1024).expect("decode DEX");
        let set = nexora_shield_dex::MultiDexSet::parse(vec![nexora_shield_dex::DexInput {
            name: "classes.dex".into(),
            bytes: dex_bytes,
        }])
        .expect("parse fixture DEX set");
        let member = [ChangedName {
            old: "Main".into(),
            new: "x".into(),
            kind: NameKind::Member,
        }];
        assert!(
            verify_non_dex_entries(&apk, &zip, &member, &set).is_ok(),
            "a member name that is a substring of a manifest class value must not refuse the rename"
        );
        let class = [ChangedName {
            old: "Lcom/example/MainActivity;".into(),
            new: "Lcom/example/Z;".into(),
            kind: NameKind::Class,
        }];
        assert!(
            verify_non_dex_entries(&apk, &zip, &class, &set).is_err(),
            "a real class binding in the manifest must still refuse the rename"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    // --- Round 7, R6.3 #14: structured asset parsing -------------

    fn member(name: &str) -> ChangedName {
        ChangedName {
            old: name.into(),
            new: "zz".into(),
            kind: NameKind::Member,
        }
    }

    #[test]
    fn o14_json_common_words_do_not_reject() {
        // The exact R6.3 #14 fixture content, before its values were
        // de-collided: `mul` occurs only inside the longer word
        // `multidex`, and `version` is only a key — neither is a
        // binding, so neither may refuse the rename.
        let content =
            r#"{"app":"multidex-fixture","endpoint":"config.multidex.local","version":3}"#;
        let changed = [member("mul"), member("version")];
        assert!(
            guard_text_reference(content, &changed, "assets/multidex/config.json").is_ok(),
            "a common word inside another word, and a JSON key, must not refuse the rename"
        );
    }

    #[test]
    fn o14_json_exact_value_still_rejects() {
        // A JSON value that IS a renamed member name is a binding
        // (or needs a keep rule): it still refuses.
        let submit = [member("submit")];
        assert!(
            guard_text_reference(r#"{"handler":"submit"}"#, &submit, "assets/config.json").is_err(),
            "a JSON value equal to a renamed member must still refuse"
        );
        assert!(
            guard_text_reference(r#"{"items":["submit"]}"#, &submit, "assets/config.json").is_err(),
            "a JSON array value equal to a renamed member must still refuse"
        );
        assert!(
            guard_text_reference(r#"{"class":"com.test.A"}"#, &class(), "assets/config.json")
                .is_err(),
            "a JSON value equal to a renamed class must still refuse"
        );
    }

    #[test]
    fn o14_json_value_token_still_rejects_but_word_inside_word_does_not() {
        let submit = [member("submit")];
        assert!(
            guard_text_reference(
                r#"{"label":"press submit to continue"}"#,
                &submit,
                "assets/config.json"
            )
            .is_err(),
            "a renamed member as a delimited token inside a JSON value must still refuse"
        );
        assert!(
            guard_text_reference(r#"{"label":"submitted"}"#, &submit, "assets/config.json").is_ok(),
            "a renamed member inside another word must not refuse"
        );
    }

    #[test]
    fn o14_plain_text_token_match_only() {
        let mul = [member("mul")];
        assert!(
            guard_text_reference("call mul now", &mul, "assets/notes.txt").is_err(),
            "a renamed member as a whole token in plain text must still refuse"
        );
        assert!(
            guard_text_reference("multiply the total", &mul, "assets/notes.txt").is_ok(),
            "a renamed member inside another word in plain text must not refuse"
        );
        assert!(
            guard_text_reference("multidex-fixture", &mul, "assets/notes.txt").is_ok(),
            "a renamed member as a word prefix in plain text must not refuse"
        );
    }

    #[test]
    fn o14_properties_value_only() {
        // Keys are data labels; only the value binds. The R6.3 #14
        // `version` case in properties form must not refuse.
        let changed = [member("version"), member("mul")];
        assert!(
            guard_text_reference(
                "version=3\napp=fixture-three-dex",
                &changed,
                "assets/app.properties"
            )
            .is_ok(),
            "a properties key equal to a renamed member must not refuse"
        );
        let submit = [member("submit")];
        assert!(
            guard_text_reference("handler=submit", &submit, "assets/app.properties").is_err(),
            "a properties value equal to a renamed member must still refuse"
        );
        assert!(
            guard_text_reference("submit=true", &submit, "assets/app.properties").is_ok(),
            "a properties key alone must not refuse"
        );
        assert!(
            guard_text_reference("# submit\nversion=3", &submit, "assets/app.properties").is_ok(),
            "a properties comment must not refuse"
        );
    }

    #[test]
    fn o14_xml_attribute_value_and_text() {
        let submit = [member("submit")];
        assert!(
            guard_text_reference(
                r#"<Button android:onClick="submit"/>"#,
                &submit,
                "res/layout/login.xml"
            )
            .is_err(),
            "an XML attribute value equal to a renamed member must still refuse"
        );
        assert!(
            guard_text_reference(
                r#"<TextView android:text="press submit"/>"#,
                &submit,
                "res/layout/login.xml"
            )
            .is_err(),
            "a renamed member as a token in XML text must still refuse"
        );
        assert!(
            guard_text_reference(
                r#"<TextView android:text="submitted"/>"#,
                &submit,
                "res/layout/login.xml"
            )
            .is_ok(),
            "a renamed member inside another word in XML text must not refuse"
        );
        // An element name is a type reference, not a quoted value: a
        // custom-view tag in dotted form still binds the class, but a
        // bare framework tag must not match the class's simple name.
        assert!(
            guard_text_reference("<com.test.A/>", &class(), "res/layout/main.xml").is_err(),
            "a custom-view tag naming the renamed class must still refuse"
        );
        let button = [ChangedName {
            old: "Lcom/test/Button;".into(),
            new: "Lcom/test/Z;".into(),
            kind: NameKind::Class,
        }];
        assert!(
            guard_text_reference("<Button/>", &button, "res/layout/main.xml").is_ok(),
            "a bare framework tag must not match a renamed class's simple name"
        );
    }

    #[test]
    fn o14_binary_xml_single_value_still_rejects() {
        // The binary-XML and resource call sites pass one quoted
        // value, not a document: it is still checked as a value.
        let submit = [member("submit")];
        assert!(
            guard_text_reference("\"submit\"", &submit, "res/layout/main.xml").is_err(),
            "a single binary-XML value equal to a renamed member must still refuse"
        );
        let main = [member("Main")];
        assert!(
            guard_text_reference("\"com.example.MainActivity\"", &main, "res/layout/main.xml")
                .is_ok(),
            "a renamed member inside a dotted class value must not refuse"
        );
    }

    #[test]
    fn o14_config_json_end_to_end() {
        // The R6.3 #14 case through the whole non-DEX gate: the
        // fixture's own `config.json` values no longer refuse, while
        // a JSON value that really is a renamed member still does.
        let manifest = b"<manifest/>";
        let config =
            br#"{"app":"multidex-fixture","endpoint":"config.multidex.local","version":3}"#;
        let directory: PathBuf =
            std::env::temp_dir().join(format!("nexora-shield-o14-config-{}", std::process::id()));
        let apk = write_test_apk(
            &directory,
            &[
                ("AndroidManifest.xml", manifest),
                ("assets/config.json", config),
            ],
        );
        let zip = read_zip_directory(&apk).expect("read test ZIP");
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/executor_fixture/executor_fixture.apk");
        let fixture_zip = read_zip_directory(&fixture).expect("read fixture ZIP");
        let fixture_dex = fixture_zip
            .entries
            .iter()
            .find(|entry| entry.name == "classes.dex")
            .expect("fixture DEX");
        let dex_bytes =
            read_decoded_entry(&fixture, fixture_dex, 16 * 1024 * 1024).expect("decode DEX");
        let set = nexora_shield_dex::MultiDexSet::parse(vec![nexora_shield_dex::DexInput {
            name: "classes.dex".into(),
            bytes: dex_bytes,
        }])
        .expect("parse fixture DEX set");
        let changed = [member("mul"), member("version")];
        assert!(
            verify_non_dex_entries(&apk, &zip, &changed, &set).is_ok(),
            "the R6.3 #14 config.json values must not refuse the rename"
        );
        let binding = [member("submit")];
        let bound = write_test_apk(
            &directory,
            &[
                ("AndroidManifest.xml", manifest),
                ("assets/config.json", br#"{"handler":"submit"}"#),
            ],
        );
        let bound_zip = read_zip_directory(&bound).expect("read test ZIP");
        assert!(
            verify_non_dex_entries(&bound, &bound_zip, &binding, &set).is_err(),
            "a JSON value equal to a renamed member must still refuse"
        );
        let _ = fs::remove_dir_all(&directory);
    }
}
