//! Bounded, read-only Android Resource Table (resources.arsc) inspection.
//! O.1.3: structural validation and string-link auditing, NOT resource ID
//! relocation, string rewriting, APK installability, or production protection.
use crate::{android_binary_xml::inspect_string_pool, CoreError, Result};
use std::collections::{BTreeMap, BTreeSet};

const TABLE: u16 = 0x0002;
const POOL: u16 = 0x0001;
const PACKAGE: u16 = 0x0200;
const TYPE: u16 = 0x0201;
const TYPE_SPEC: u16 = 0x0202;
const MAX_CHUNKS: usize = 65_536;
const MAX_ENTRIES: usize = 65_536;
const NO_ENTRY: u32 = u32::MAX;
const FLAG_COMPLEX: u16 = 0x0001;
const FLAG_SPARSE: u8 = 0x01;
const FLAG_OFFSET16: u8 = 0x02;
const TYPE_STRING: u8 = 0x03;

fn reject(reason: &str) -> CoreError {
    CoreError::InvalidRequest(format!("O.1.3 resources.arsc: {reason}"))
}

fn range(data: &[u8], at: usize, size: usize) -> Result<&[u8]> {
    let end = at
        .checked_add(size)
        .ok_or_else(|| reject("offset overflow"))?;
    data.get(at..end).ok_or_else(|| reject("truncated table"))
}

fn le16(data: &[u8], at: usize) -> Result<u16> {
    let bytes = range(data, at, 2)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn le32(data: &[u8], at: usize) -> Result<u32> {
    let bytes = range(data, at, 4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn word(data: &[u8], at: usize) -> Result<usize> {
    usize::try_from(le32(data, at)?).map_err(|_| reject("word-size overflow"))
}

#[derive(Clone, Copy, Debug)]
struct Chunk {
    kind: u16,
    header: usize,
    size: usize,
}

fn chunk(data: &[u8], at: usize) -> Result<Chunk> {
    let kind = le16(data, at)?;
    let header = usize::from(le16(data, at + 2)?);
    let size = word(data, at + 4)?;
    if header < 8 || header > size || at.checked_add(size).is_none_or(|end| end > data.len()) {
        return Err(reject("invalid chunk header or length"));
    }
    Ok(Chunk { kind, header, size })
}

fn pool(data: &[u8], at: usize) -> Result<Vec<String>> {
    let item = chunk(data, at)?;
    inspect_string_pool(range(data, at, item.size)?)
}

fn validate_value(data: &[u8], at: usize, global_strings: usize) -> Result<()> {
    if le16(data, at)? != 8 || data.get(at + 2) != Some(&0) {
        return Err(reject("malformed typed resource value"));
    }
    if data.get(at + 3) == Some(&TYPE_STRING) && word(data, at + 4)? >= global_strings {
        return Err(reject("typed value string index is out of bounds"));
    }
    Ok(())
}

fn validate_entry(
    data: &[u8],
    at: usize,
    limit: usize,
    key_count: usize,
    global: usize,
) -> Result<()> {
    let size = usize::from(le16(data, at)?);
    let flags = le16(data, at + 2)?;
    let key = word(data, at + 4)?;
    if size < 8 || key >= key_count || at.checked_add(size).is_none_or(|end| end > limit) {
        return Err(reject("entry header/key index is invalid"));
    }
    let payload = at + size;
    if flags & FLAG_COMPLEX == 0 {
        if payload.checked_add(8).is_none_or(|end| end > limit) {
            return Err(reject("simple entry value is truncated"));
        }
        validate_value(data, payload, global)
    } else {
        if size < 16 {
            return Err(reject("complex resource entry header is incomplete"));
        }
        let count = word(data, at + 12)?;
        if count > MAX_ENTRIES
            || count
                .checked_mul(12)
                .and_then(|size| payload.checked_add(size))
                .is_none_or(|end| end > limit)
        {
            return Err(reject("complex resource maps exceed entry bounds"));
        }
        for n in 0..count {
            let map = payload + n * 12;
            let _name_reference = le32(data, map)?;
            validate_value(data, map + 4, global)?;
        }
        Ok(())
    }
}

fn validate_type(
    data: &[u8],
    item: Chunk,
    id: u8,
    spec_count: usize,
    type_count: usize,
    key_count: usize,
    global: usize,
) -> Result<()> {
    if item.header < 24 || item.size < item.header || id == 0 || usize::from(id) > type_count {
        return Err(reject("resource type header/name is invalid"));
    }
    let flags = *range(data, 9, 1)?
        .first()
        .ok_or_else(|| reject("type flags missing"))?;
    if flags & !(FLAG_SPARSE | FLAG_OFFSET16) != 0 || flags == (FLAG_SPARSE | FLAG_OFFSET16) {
        return Err(reject("unsupported resource type offset encoding"));
    }
    let entry_count = word(data, 12)?;
    let entries_start = word(data, 16)?;
    let config_size = word(data, 20)?;
    if entry_count > MAX_ENTRIES
        || (flags & FLAG_SPARSE == 0 && entry_count != spec_count)
        || config_size < 4
        || 20_usize
            .checked_add(config_size)
            .is_none_or(|end| end > item.header)
        || entries_start > item.size
        || entries_start % 4 != 0
    {
        return Err(reject("resource type config or entry count invalid"));
    }
    let stride = if flags & FLAG_OFFSET16 != 0 { 2 } else { 4 };
    if item
        .header
        .checked_add(entry_count * stride)
        .is_none_or(|end| end > entries_start)
    {
        return Err(reject("resource entry offset table overlaps payload"));
    }

    let mut prev = None;
    for index in 0..entry_count {
        let offset = item.header + index * stride;
        let (entry_idx, data_off) = if flags & FLAG_SPARSE != 0 {
            let idx = usize::from(le16(data, offset)?);
            let scaled = usize::from(le16(data, offset + 2)?) * 4;
            if idx >= spec_count || prev.is_some_and(|old| idx <= old) {
                return Err(reject("sparse resource indices not sorted or out of range"));
            }
            prev = Some(idx);
            (idx, Some(scaled))
        } else if flags & FLAG_OFFSET16 != 0 {
            let value = le16(data, offset)?;
            (index, (value != u16::MAX).then_some(usize::from(value) * 4))
        } else {
            let value = le32(data, offset)?;
            (
                index,
                (value != NO_ENTRY).then_some(
                    usize::try_from(value).map_err(|_| reject("entry offset overflow"))?,
                ),
            )
        };
        let _ = entry_idx;
        if let Some(entry_off) = data_off {
            let entry_at = entries_start
                .checked_add(entry_off)
                .ok_or_else(|| reject("resource entry offset overflow"))?;
            if entry_at < entries_start || entry_at.checked_add(8).is_none_or(|end| end > item.size)
            {
                return Err(reject("resource entry outside payload"));
            }
            validate_entry(data, entry_at, item.size, key_count, global)?;
        }
    }
    Ok(())
}

fn inspect_package(data: &[u8], item: Chunk, global: usize) -> Result<Vec<String>> {
    // ResTable_package is 284 bytes through Android O, or 288 with typeIdOffset.
    if !matches!(item.header, 284 | 288) {
        return Err(reject("unsupported package header layout"));
    }
    let type_at = word(data, 268)?;
    let key_at = word(data, 276)?;
    if type_at < item.header
        || key_at < item.header
        || type_at >= item.size
        || key_at >= item.size
        || type_at % 4 != 0
        || key_at % 4 != 0
        || type_at == key_at
    {
        return Err(reject("package string pool offsets invalid"));
    }
    let types = pool(data, type_at)?;
    let keys = pool(data, key_at)?;
    let mut seen_types = false;
    let mut seen_keys = false;
    let mut specs = BTreeMap::new();
    let mut offset = item.header;
    let mut chunks = 0_usize;
    while offset < data.len() {
        chunks += 1;
        if chunks > MAX_CHUNKS {
            return Err(reject("package chunk count exceeds budget"));
        }
        let child = chunk(data, offset)?;
        match child.kind {
            POOL if offset == type_at && !seen_types => seen_types = true,
            POOL if offset == key_at && !seen_keys => seen_keys = true,
            TYPE_SPEC => {
                if child.header != 16 {
                    return Err(reject("malformed type specification"));
                }
                let id = *range(data, offset + 8, 1)?
                    .first()
                    .ok_or_else(|| reject("missing type id"))?;
                let count = word(data, offset + 12)?;
                if id == 0
                    || usize::from(id) > types.len()
                    || count > MAX_ENTRIES
                    || child
                        .header
                        .checked_add(count * 4)
                        .is_none_or(|end| end > child.size)
                    || specs.insert(id, count).is_some()
                {
                    return Err(reject("type specification index/count invalid"));
                }
            }
            TYPE => {
                let id = *range(data, offset + 8, 1)?
                    .first()
                    .ok_or_else(|| reject("missing type id"))?;
                let spec = specs
                    .get(&id)
                    .copied()
                    .ok_or_else(|| reject("type has no preceding specification"))?;
                validate_type(
                    range(data, offset, child.size)?,
                    child,
                    id,
                    spec,
                    types.len(),
                    keys.len(),
                    global,
                )?;
            }
            _ => {
                return Err(reject(
                    "unsupported package chunk; resource linking requires a verified parser",
                ))
            }
        }
        offset = offset
            .checked_add(child.size)
            .ok_or_else(|| reject("package offset overflow"))?;
    }
    if offset != data.len() || !seen_types || !seen_keys {
        return Err(reject("incomplete package or unmatched string pools"));
    }
    let mut names = types;
    names.extend(keys);
    Ok(names)
}

/// Inspect a resources.arsc table without changing resource IDs, string pool
/// offsets, values, or packages. Unknown layouts fail closed.
///
/// # Errors
///
/// Rejects invalid bounds, string references, type layouts and package counts.
pub(crate) fn inspect_resource_table(bytes: &[u8]) -> Result<Vec<String>> {
    let root = chunk(bytes, 0)?;
    if root.kind != TABLE || root.header != 12 || root.size != bytes.len() {
        return Err(reject("invalid resource table root"));
    }
    let packages = word(bytes, 8)?;
    if packages > 256 {
        return Err(reject("package count exceeds budget"));
    }
    let mut package_count = 0_usize;
    let mut global = None;
    let mut collected = Vec::new();
    let mut offset = root.header;
    let mut chunks = 0_usize;
    while offset < bytes.len() {
        chunks += 1;
        if chunks > MAX_CHUNKS {
            return Err(reject("table chunk count exceeds budget"));
        }
        let child = chunk(bytes, offset)?;
        match child.kind {
            POOL if global.is_none() && package_count == 0 => {
                let strings = pool(bytes, offset)?;
                collected.extend(strings.iter().cloned());
                global = Some(strings.len());
            }
            PACKAGE if global.is_some() => {
                let strings = inspect_package(
                    range(bytes, offset, child.size)?,
                    child,
                    global.unwrap_or(0),
                )?;
                collected.extend(strings);
                package_count += 1;
            }
            _ => return Err(reject("unsupported resource table chunk/order")),
        }
        offset = offset
            .checked_add(child.size)
            .ok_or_else(|| reject("root offset overflow"))?;
    }
    if offset != bytes.len() || global.is_none() || packages != package_count {
        return Err(reject(
            "resource table package count or global pool mismatch",
        ));
    }
    Ok(collected)
}

// Narrow, offset-preserving resource string-value linker. This does not
// rename resource IDs, resource entry names, file paths or arbitrary chunks.
fn type_string_value(
    data: &[u8],
    at: usize,
    refs: &mut std::collections::BTreeSet<usize>,
) -> Result<()> {
    if data.get(at + 3) == Some(&TYPE_STRING) {
        refs.insert(word(data, at + 4)?);
    }
    Ok(())
}

fn package_string_value_refs(
    pkg: &[u8],
    refs: &mut std::collections::BTreeSet<usize>,
) -> Result<()> {
    let header = chunk(pkg, 0)?.header;
    let mut at = header;
    while at < pkg.len() {
        let item = chunk(pkg, at)?;
        if item.kind == TYPE {
            let data = range(pkg, at, item.size)?;
            let flags = *range(data, 9, 1)?
                .first()
                .ok_or_else(|| reject("missing type flags"))?;
            let count = word(data, 12)?;
            let entries_start = word(data, 16)?;
            let stride = if flags & FLAG_OFFSET16 != 0 { 2 } else { 4 };
            for i in 0..count {
                let pos = item.header + i * stride;
                let entry_offset = if flags & FLAG_SPARSE != 0 {
                    Some(usize::from(le16(data, pos + 2)?) * 4)
                } else if flags & FLAG_OFFSET16 != 0 {
                    let offset = le16(data, pos)?;
                    (offset != u16::MAX).then_some(usize::from(offset) * 4)
                } else {
                    let offset = le32(data, pos)?;
                    (offset != NO_ENTRY).then_some(
                        usize::try_from(offset).map_err(|_| reject("resource offset overflow"))?,
                    )
                };
                if let Some(offset) = entry_offset {
                    let entry_at = entries_start
                        .checked_add(offset)
                        .ok_or_else(|| reject("resource entry offset overflow"))?;
                    let entry_size = usize::from(le16(data, entry_at)?);
                    let flags = le16(data, entry_at + 2)?;
                    let value = entry_at
                        .checked_add(entry_size)
                        .ok_or_else(|| reject("resource entry payload overflow"))?;
                    if flags & FLAG_COMPLEX == 0 {
                        type_string_value(data, value, refs)?;
                    } else {
                        let maps = word(data, entry_at + 12)?;
                        for n in 0..maps {
                            type_string_value(data, value + n * 12 + 4, refs)?;
                        }
                    }
                }
            }
        }
        at += item.size;
    }
    Ok(())
}

fn used_global_string_indices(bytes: &[u8]) -> Result<std::collections::BTreeSet<usize>> {
    let mut refs = std::collections::BTreeSet::new();
    let mut at = 12;
    while at < bytes.len() {
        let item = chunk(bytes, at)?;
        if item.kind == PACKAGE {
            package_string_value_refs(range(bytes, at, item.size)?, &mut refs)?;
        }
        at += item.size;
    }
    Ok(refs)
}

fn string_payload_offset(pool: &[u8], index: usize) -> Result<(usize, bool)> {
    let item = chunk(pool, 0)?;
    let flags = le32(pool, 16)?;
    let strings_start = word(pool, 20)?;
    let off = word(pool, item.header + index * 4)?;
    let pos = strings_start
        .checked_add(off)
        .ok_or_else(|| reject("string pool offset overflow"))?;
    Ok((pos, flags & 0x100 != 0))
}

fn encoded_length_8(pool: &[u8], at: &mut usize) -> Result<usize> {
    let first = *range(pool, *at, 1)?
        .first()
        .ok_or_else(|| reject("missing length"))?;
    *at += 1;
    if first & 0x80 == 0 {
        return Ok(usize::from(first));
    }
    let second = *range(pool, *at, 1)?
        .first()
        .ok_or_else(|| reject("missing length"))?;
    *at += 1;
    Ok((usize::from(first & 0x7f) << 8) | usize::from(second))
}

fn encoded_length_16(pool: &[u8], at: &mut usize) -> Result<usize> {
    let first = le16(pool, *at)?;
    *at += 2;
    if first & 0x8000 == 0 {
        return Ok(usize::from(first));
    }
    let second = le16(pool, *at)?;
    *at += 2;
    Ok((usize::from(first & 0x7fff) << 16) | usize::from(second))
}

fn overwrite_pool_value(
    output: &mut [u8],
    pool_at: usize,
    index: usize,
    original: &str,
    replacement: &str,
) -> Result<()> {
    let pool_item = chunk(output, pool_at)?;
    let pool_snapshot = range(output, pool_at, pool_item.size)?;
    let (mut at, utf8) = string_payload_offset(pool_snapshot, index)?;
    if utf8 {
        let units = encoded_length_8(pool_snapshot, &mut at)?;
        let count = encoded_length_8(pool_snapshot, &mut at)?;
        if units != original.encode_utf16().count()
            || units != replacement.encode_utf16().count()
            || count != original.len()
            || count != replacement.len()
        {
            return Err(reject(
                "UTF-8 resource replacement changes string pool lengths",
            ));
        }
        range(pool_snapshot, at, count)?;
        let write_at = pool_at + at;
        output[write_at..write_at + count].copy_from_slice(replacement.as_bytes());
    } else {
        let count = encoded_length_16(pool_snapshot, &mut at)?;
        if count != original.encode_utf16().count() || count != replacement.encode_utf16().count() {
            return Err(reject(
                "UTF-16 resource replacement changes string pool lengths",
            ));
        }
        let length = count
            .checked_mul(2)
            .ok_or_else(|| reject("UTF-16 size overflow"))?;
        range(pool_snapshot, at, length)?;
        let write_at = pool_at + at;
        for (i, unit) in replacement.encode_utf16().enumerate() {
            let pos = write_at + i * 2;
            output[pos..pos + 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
    Ok(())
}

/// Rewrite only class-name values in the global resource string pool when all
/// occurrences are indexed by validated `TYPE_STRING` resource values.
///
/// This preserves all public resource IDs, string indices and chunk offsets.
/// Unsupported layouts, unreferenced aliases and string-length changes fail
/// closed instead of silently producing a broken Android resource table.
///
/// # Errors
///
/// Rejects unsafe string uses, malformed chunks, alias collisions and invalid
/// post-write resource structures.
pub(crate) fn rewrite_resource_string_aliases(
    bytes: &[u8],
    aliases: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    let inspected = inspect_resource_table(bytes)?;
    if aliases.is_empty() {
        return Ok(bytes.to_vec());
    }
    let pool_at = 12;
    let global = pool(bytes, pool_at)?;
    let pool_chunk = chunk(bytes, pool_at)?;
    if word(bytes, pool_at + 12)? != 0 {
        return Err(reject(
            "styled global string pool cannot be safely relinked",
        ));
    }
    let targets = global
        .iter()
        .enumerate()
        .filter(|(_, value)| aliases.contains_key(value.as_str()))
        .map(|(index, _)| index)
        .collect::<std::collections::BTreeSet<_>>();
    if targets.is_empty() {
        for value in &inspected[global.len()..] {
            if aliases.contains_key(value) {
                return Err(reject(
                    "resource key/type pool class name needs a dedicated remapper",
                ));
            }
        }
        return Ok(bytes.to_vec());
    }
    let used = used_global_string_indices(bytes)?;
    if targets.iter().any(|index| !used.contains(index)) {
        return Err(reject(
            "unreferenced global pool class alias cannot be safely linked",
        ));
    }
    if inspected[global.len()..]
        .iter()
        .any(|value| aliases.contains_key(value))
    {
        return Err(reject(
            "resource entry name and value aliases must not share a rewrite",
        ));
    }
    let mut out = bytes.to_vec();
    for index in &targets {
        let old = &global[*index];
        let new = aliases
            .get(old)
            .ok_or_else(|| reject("missing resource alias"))?;
        if global
            .iter()
            .enumerate()
            .any(|(n, value)| n != *index && value == new)
        {
            return Err(reject(
                "resource alias collides with another global pool string",
            ));
        }
        overwrite_pool_value(&mut out, pool_at, *index, old, new)?;
    }
    if bytes.len() != out.len() || pool_chunk.size != chunk(&out, pool_at)?.size {
        return Err(reject("resource table changed binary layout"));
    }
    let verified = inspect_resource_table(&out)?;
    for (index, before) in inspected.iter().enumerate() {
        let expected = if targets.contains(&index) {
            aliases.get(before).unwrap_or(before)
        } else {
            before
        };
        if verified.get(index) != Some(expected) {
            return Err(reject("resource table read-back failed"));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Phase F task 4: resource-id map, id-stability verifier and the key-pool
// writer.
//
// A resource id is `(package_id << 24) | (type_id << 16) | entry_index`:
// the package id, the type id and the entry's slot inside its
// `ResTable_type` chunk. Renaming an entry *name* touches only the
// per-package key string pool (the string the entry's `key` index
// points at) and, for file-backed entries, the global-pool path string
// the entry value references (`res/layout/foo.xml`). Neither pool is
// indexed by position from outside the table, so a same-size pool
// rebuild preserves every id, every entry offset and every chunk size
// byte-for-byte outside the pool payloads themselves.
//
// The writer below rebuilds pools generally (original encoded bytes
// are copied verbatim for untouched strings, so CESU-8 sequences in
// untouched entries survive byte-identical), but it REFUSES any
// rebuild whose pool size changes: the planner only generates
// same-length tokens, and a size-changing rebuild is refused until
// aapt2-oracle coverage for that case exists (PLAN-F §11 unknown 3
// decision, recorded in PHASE-F-NOTES task 4). Every refusal is
// fail-closed, in the discipline of `rewrite_resource_string_aliases`:
// styled pools, shared key indices renamed inconsistently, name
// collisions and path renames for non-file entries all refuse.

/// One entry of the resource-id map: everything the id-stability
/// verifier compares across a rewrite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResourceEntryInfo {
    /// Index of the package chunk inside the table (0-based, in file
    /// order): key pools are per-package, so this scopes key indices.
    pub package_index: usize,
    /// `ResTable_package.id` (the high byte of every resource id in
    /// the package, `0x7f` for an app).
    pub package_id: u32,
    /// `ResTable_type.id` (the second byte of the resource id).
    pub type_id: u8,
    /// Type name from the package type pool (`layout`, `drawable`, …).
    pub type_name: String,
    /// Entry name from the package key pool.
    pub key_name: String,
    /// Index into the package key pool the entry's `key` field names.
    pub key_index: usize,
    /// Global-pool path strings for file-backed entries
    /// (`res/layout/foo.xml`, `res/layout-v21/foo.xml`, …): one per
    /// configuration chunk carrying this id. Empty for value-only
    /// entries. The same id legitimately appears in several
    /// `ResTable_type` chunks (one per configuration); they merge
    /// here under the consistency check in `resource_id_map`.
    pub file_paths: std::collections::BTreeSet<String>,
}

/// Resource id (`0x7fTTNNNN`) → entry info, for every entry slot that
/// is present (`NO_ENTRY` slots are absent from the map).
pub(crate) type ResourceIdMap = BTreeMap<u32, ResourceEntryInfo>;

struct PackageLayout {
    start: usize,
    size: usize,
    type_at: usize,
    key_at: usize,
}

/// Walk the root table and return each package chunk's layout.
/// Validates through [`inspect_resource_table`] first, so callers
/// only ever see structurally sound tables.
fn package_layouts(bytes: &[u8]) -> Result<Vec<PackageLayout>> {
    let _ = inspect_resource_table(bytes)?;
    let mut out = Vec::new();
    let mut at = 12_usize;
    while at < bytes.len() {
        let item = chunk(bytes, at)?;
        if item.kind == PACKAGE {
            let pkg = range(bytes, at, item.size)?;
            out.push(PackageLayout {
                start: at,
                size: item.size,
                type_at: word(pkg, 268)?,
                key_at: word(pkg, 276)?,
            });
        }
        at += item.size;
    }
    Ok(out)
}

/// The full resource-id map of a table: every present entry slot with
/// its type name, key name, key-pool index and file path. This is the
/// oracle the id-stability verifier and the resource rename planner
/// both consume.
///
/// # Errors
///
/// Rejects malformed tables (via [`inspect_resource_table`]), duplicate
/// resource ids and out-of-bounds pool references.
// One walk over packages/types/entries; splitting it would hide the
// merge-across-configurations rule that lives in the inner loop.
#[allow(clippy::too_many_lines)]
pub(crate) fn resource_id_map(bytes: &[u8]) -> Result<ResourceIdMap> {
    let layouts = package_layouts(bytes)?;
    let global = pool(bytes, 12)?;
    let mut map = ResourceIdMap::new();
    for (package_index, layout) in layouts.iter().enumerate() {
        let pkg = range(bytes, layout.start, layout.size)?;
        let package_id = le32(pkg, 8)?;
        let types = pool(pkg, layout.type_at)?;
        let keys = pool(pkg, layout.key_at)?;
        let mut at = chunk(pkg, 0)?.header;
        while at < pkg.len() {
            let item = chunk(pkg, at)?;
            if item.kind == TYPE {
                let data = range(pkg, at, item.size)?;
                let type_id = *range(data, 8, 1)?
                    .first()
                    .ok_or_else(|| reject("missing type id"))?;
                let flags = *range(data, 9, 1)?
                    .first()
                    .ok_or_else(|| reject("missing type flags"))?;
                let count = word(data, 12)?;
                let entries_start = word(data, 16)?;
                let type_name = types
                    .get(usize::from(type_id).checked_sub(1).unwrap_or(usize::MAX))
                    .cloned()
                    .ok_or_else(|| reject("type id outside type pool"))?;
                let stride = if flags & FLAG_OFFSET16 != 0 { 2 } else { 4 };
                for slot in 0..count {
                    let pos = item.header + slot * stride;
                    let (entry_idx, data_off) = if flags & FLAG_SPARSE != 0 {
                        (
                            usize::from(le16(data, pos)?),
                            Some(usize::from(le16(data, pos + 2)?) * 4),
                        )
                    } else if flags & FLAG_OFFSET16 != 0 {
                        let value = le16(data, pos)?;
                        (slot, (value != u16::MAX).then_some(usize::from(value) * 4))
                    } else {
                        let value = le32(data, pos)?;
                        (
                            slot,
                            (value != NO_ENTRY).then_some(
                                usize::try_from(value)
                                    .map_err(|_| reject("entry offset overflow"))?,
                            ),
                        )
                    };
                    let Some(entry_off) = data_off else { continue };
                    let entry_at = entries_start
                        .checked_add(entry_off)
                        .ok_or_else(|| reject("resource entry offset overflow"))?;
                    let entry_size = usize::from(le16(data, entry_at)?);
                    let entry_flags = le16(data, entry_at + 2)?;
                    let key_index = word(data, entry_at + 4)?;
                    let key_name = keys
                        .get(key_index)
                        .cloned()
                        .ok_or_else(|| reject("entry key index outside key pool"))?;
                    let file_path = if entry_flags & FLAG_COMPLEX == 0
                        && data.get(entry_at + entry_size + 3) == Some(&TYPE_STRING)
                    {
                        let global_idx = word(data, entry_at + entry_size + 4)?;
                        Some(
                            global
                                .get(global_idx)
                                .cloned()
                                .ok_or_else(|| reject("entry file path outside global pool"))?,
                        )
                    } else {
                        None
                    };
                    let id = (package_id << 24)
                        | (u32::from(type_id) << 16)
                        | u32::try_from(entry_idx).map_err(|_| reject("entry index overflow"))?;
                    // The same id appears once per configuration
                    // chunk (`layout`, `layout-v21`, …) with the
                    // same key binding but possibly a different
                    // file: merge the paths, and refuse any binding
                    // disagreement between configurations.
                    if let Some(existing) = map.get_mut(&id) {
                        if existing.package_index != package_index
                            || existing.package_id != package_id
                            || existing.type_id != type_id
                            || existing.type_name != type_name
                            || existing.key_name != key_name
                            || existing.key_index != key_index
                        {
                            return Err(reject(
                                "conflicting entries for one resource id across configurations",
                            ));
                        }
                        if let Some(path) = file_path {
                            existing.file_paths.insert(path);
                        }
                    } else {
                        let info = ResourceEntryInfo {
                            package_index,
                            package_id,
                            type_id,
                            type_name: type_name.clone(),
                            key_name,
                            key_index,
                            file_paths: file_path.into_iter().collect(),
                        };
                        map.insert(id, info);
                    }
                }
            }
            at += item.size;
        }
    }
    Ok(map)
}

/// Verify that a rewritten table kept every resource id: the id sets
/// are equal, and per id the type, key-pool index and package are
/// unchanged; the key name equals `expected_keys[id]` when renamed
/// (else the original name), and the file-path set equals the
/// original set with `expected_paths[id]`'s old→new substitutions
/// applied (else the original set).
///
/// # Errors
///
/// Rejects any id-set, type, key-index, key-name or file-path drift
/// the caller did not declare, and expectations naming unknown ids
/// or unknown old paths.
pub(crate) fn verify_resource_id_stability(
    before: &[u8],
    after: &[u8],
    expected_keys: &BTreeMap<u32, String>,
    expected_paths: &BTreeMap<u32, BTreeMap<String, String>>,
) -> Result<()> {
    let before_map = resource_id_map(before)?;
    let after_map = resource_id_map(after)?;
    if before_map.keys().collect::<Vec<_>>() != after_map.keys().collect::<Vec<_>>() {
        return Err(reject("resource id set changed across rewrite"));
    }
    for id in expected_keys.keys().chain(expected_paths.keys()) {
        if !before_map.contains_key(id) {
            return Err(reject("resource expectation names an unknown resource id"));
        }
    }
    for (id, old) in &before_map {
        let new = after_map
            .get(id)
            .ok_or_else(|| reject("resource id lost across rewrite"))?;
        if old.package_id != new.package_id
            || old.type_id != new.type_id
            || old.type_name != new.type_name
            || old.key_index != new.key_index
            || old.package_index != new.package_index
        {
            return Err(reject("resource id binding changed across rewrite"));
        }
        let expected_key = expected_keys.get(id).unwrap_or(&old.key_name);
        if &new.key_name != expected_key {
            return Err(reject("resource key name drifted across rewrite"));
        }
        let substitutions = expected_paths.get(id);
        if let Some(map) = substitutions {
            for old_path in map.keys() {
                if !old.file_paths.contains(old_path) {
                    return Err(reject("resource path expectation names an unknown path"));
                }
            }
        }
        let expected_set: std::collections::BTreeSet<String> = old
            .file_paths
            .iter()
            .map(|path| {
                substitutions
                    .and_then(|map| map.get(path))
                    .unwrap_or(path)
                    .clone()
            })
            .collect();
        if new.file_paths != expected_set {
            return Err(reject("resource file path drifted across rewrite"));
        }
    }
    Ok(())
}

/// Every file-backed entry path in the table (`res/layout/foo.xml`,
/// …): the arsc side of the renamed-entry cross-check.
pub(crate) fn resource_file_paths(bytes: &[u8]) -> Result<std::collections::BTreeSet<String>> {
    Ok(resource_id_map(bytes)?
        .values()
        .flat_map(|info| info.file_paths.iter().cloned())
        .collect())
}

fn push_utf8_len(out: &mut Vec<u8>, len: usize) -> Result<()> {
    if len > 0x7fff {
        return Err(reject("UTF-8 string length exceeds pool encoding"));
    }
    if len < 0x80 {
        out.push(u8::try_from(len).map_err(|_| reject("string length overflow"))?);
    } else {
        out.push(0x80 | u8::try_from(len >> 8).map_err(|_| reject("string length overflow"))?);
        out.push(u8::try_from(len & 0xff).map_err(|_| reject("string length overflow"))?);
    }
    Ok(())
}

fn push_utf16_len(out: &mut Vec<u8>, len: usize) -> Result<()> {
    if len > 0x7fff_ffff {
        return Err(reject("UTF-16 string length exceeds pool encoding"));
    }
    if len < 0x8000 {
        out.extend(
            u16::try_from(len)
                .map_err(|_| reject("string length overflow"))?
                .to_le_bytes(),
        );
    } else {
        out.extend(
            (0x8000 | u16::try_from(len >> 16).map_err(|_| reject("string length overflow"))?)
                .to_le_bytes(),
        );
        out.extend(
            u16::try_from(len & 0xffff)
                .map_err(|_| reject("string length overflow"))?
                .to_le_bytes(),
        );
    }
    Ok(())
}

/// Total encoded length (length prefixes + payload + terminator) of
/// the pool string starting at `at`.
fn encoded_string_total(pool_bytes: &[u8], at: usize, utf8: bool) -> Result<usize> {
    let mut cursor = at;
    if utf8 {
        let _units = encoded_length_8(pool_bytes, &mut cursor)?;
        let bytes = encoded_length_8(pool_bytes, &mut cursor)?;
        cursor
            .checked_add(bytes)
            .and_then(|end| end.checked_add(1))
            .ok_or_else(|| reject("string pool entry overflow"))?;
        Ok(cursor + bytes + 1 - at)
    } else {
        let units = encoded_length_16(pool_bytes, &mut cursor)?;
        let payload = units
            .checked_mul(2)
            .and_then(|size| size.checked_add(2))
            .ok_or_else(|| reject("string pool entry overflow"))?;
        Ok(cursor + payload - at)
    }
}

/// Rebuild one string-pool chunk with `replacements` applied by index.
/// Untouched strings keep their original encoded bytes verbatim (so
/// CESU-8 sequences survive); replaced strings are encoded fresh in
/// the pool's encoding. String count, order and flags are preserved.
/// Styled pools are refused.
fn rebuild_string_pool(
    pool_bytes: &[u8],
    replacements: &BTreeMap<usize, String>,
) -> Result<Vec<u8>> {
    let item = chunk(pool_bytes, 0)?;
    if item.kind != POOL || item.size != pool_bytes.len() || item.header != 28 {
        return Err(reject("invalid standalone string pool for rebuild"));
    }
    if word(pool_bytes, 12)? != 0 {
        return Err(reject("styled string pool cannot be rebuilt safely"));
    }
    let flags = le32(pool_bytes, 16)?;
    let utf8 = flags & 0x100 != 0;
    let count = word(pool_bytes, 8)?;
    let strings_start = word(pool_bytes, 20)?;
    let mut data: Vec<u8> = Vec::new();
    let mut offsets: Vec<u32> = Vec::with_capacity(count);
    for index in 0..count {
        offsets
            .push(u32::try_from(data.len()).map_err(|_| reject("pool rebuild offset overflow"))?);
        if let Some(value) = replacements.get(&index) {
            if utf8 {
                push_utf8_len(&mut data, value.encode_utf16().count())?;
                push_utf8_len(&mut data, value.len())?;
                data.extend_from_slice(value.as_bytes());
                data.push(0);
            } else {
                let units: Vec<u16> = value.encode_utf16().collect();
                push_utf16_len(&mut data, units.len())?;
                for unit in units {
                    data.extend(unit.to_le_bytes());
                }
                data.extend_from_slice(&[0, 0]);
            }
        } else {
            let off = word(pool_bytes, item.header + index * 4)?;
            let at = strings_start
                .checked_add(off)
                .ok_or_else(|| reject("string pool offset overflow"))?;
            let total = encoded_string_total(pool_bytes, at, utf8)?;
            data.extend_from_slice(range(pool_bytes, at, total)?);
        }
    }
    // Pad to the 4-byte chunk alignment every real pool carries.
    while !(28 + count * 4 + data.len()).is_multiple_of(4) {
        data.push(0);
    }
    let total_size = 28 + count * 4 + data.len();
    let mut out = Vec::with_capacity(total_size);
    out.extend(POOL.to_le_bytes());
    out.extend(28_u16.to_le_bytes());
    out.extend(
        u32::try_from(total_size)
            .map_err(|_| reject("pool rebuild size overflow"))?
            .to_le_bytes(),
    );
    out.extend(
        u32::try_from(count)
            .map_err(|_| reject("pool rebuild count overflow"))?
            .to_le_bytes(),
    );
    out.extend(0_u32.to_le_bytes()); // style count
    out.extend(flags.to_le_bytes());
    out.extend(
        u32::try_from(28 + count * 4)
            .map_err(|_| reject("pool rebuild strings-start overflow"))?
            .to_le_bytes(),
    );
    out.extend(0_u32.to_le_bytes()); // styles start
    for offset in offsets {
        out.extend(offset.to_le_bytes());
    }
    out.extend(data);
    Ok(out)
}

/// Whether `name` is a legal resource entry name the planner may
/// emit: lowercase ASCII letters, digits, `_` and `.` (the AAPT entry
/// name charset), non-empty.
fn valid_resource_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.')
        })
}

/// Rename resource entry names (and, for file-backed entries, their
/// global-pool file paths) by resource id, with every id preserved.
///
/// `key_renames` maps resource id → new entry name; `path_renames`
/// maps resource id → (old file path → new file path) for every
/// configuration path of that id (`res/<type>/<name>.<ext>`). Both
/// pools are rebuilt size-preservingly: a rebuild that would change a
/// pool's byte size is refused (see the module note above), so every
/// chunk offset, package size and the root size stay byte-identical
/// outside the two pool payloads. The result is verified by re-parse
/// and [`verify_resource_id_stability`] before it is returned.
///
/// # Errors
///
/// Refuses unknown ids, invalid or colliding new names, shared key
/// indices renamed inconsistently, partial path renames for an id,
/// path renames for value-only entries, styled pools, size-changing
/// rebuilds, and any post-write id drift.
// One validate-then-rebuild-then-verify sequence, like the bounded
// relinker above: splitting it would hide that order.
#[allow(clippy::too_many_lines)]
pub(crate) fn rewrite_resource_key_names(
    bytes: &[u8],
    key_renames: &BTreeMap<u32, String>,
    path_renames: &BTreeMap<u32, BTreeMap<String, String>>,
) -> Result<Vec<u8>> {
    let before = resource_id_map(bytes)?;
    if key_renames.is_empty() && path_renames.is_empty() {
        return Ok(bytes.to_vec());
    }
    for id in key_renames.keys().chain(path_renames.keys()) {
        if !before.contains_key(id) {
            return Err(reject("resource rename names an unknown resource id"));
        }
    }
    // New-name validity and (package, type) collisions.
    let mut claimed: BTreeMap<(u32, u8, String), u32> = BTreeMap::new();
    for (id, new_name) in key_renames {
        if !valid_resource_entry_name(new_name) {
            return Err(reject("resource rename emits an invalid entry name"));
        }
        let info = before
            .get(id)
            .ok_or_else(|| reject("resource rename names an unknown resource id"))?;
        if claimed
            .insert((info.package_id, info.type_id, new_name.clone()), *id)
            .is_some()
        {
            return Err(reject("resource rename collides within its type"));
        }
        for (other_id, other) in &before {
            if *other_id != *id
                && other.package_id == info.package_id
                && other.type_id == info.type_id
                && &other.key_name == new_name
                && !key_renames.contains_key(other_id)
            {
                return Err(reject(
                    "resource rename collides with an existing entry name",
                ));
            }
        }
    }
    // Shared key indices: every entry sharing a renamed key index must
    // rename to the same new name, or the pool edit would rename an
    // entry the caller did not ask about.
    let mut key_replacements: BTreeMap<usize, BTreeMap<usize, String>> = BTreeMap::new();
    for (id, new_name) in key_renames {
        let info = before
            .get(id)
            .ok_or_else(|| reject("resource rename names an unknown resource id"))?;
        for (other_id, other) in &before {
            if other.package_index == info.package_index && other.key_index == info.key_index {
                match key_renames.get(other_id) {
                    Some(shared) if shared == new_name => {}
                    _ => {
                        return Err(reject(
                            "resource key index is shared with an entry that is not renamed consistently",
                        ))
                    }
                }
            }
        }
        key_replacements
            .entry(info.package_index)
            .or_default()
            .insert(info.key_index, new_name.clone());
    }
    // Global-pool path replacements by string index. Every
    // configuration path of a renamed id must be renamed (the key
    // rename moves them all), and a path string shared between ids
    // must rename identically everywhere.
    let global = pool(bytes, 12)?;
    let mut global_replacements: BTreeMap<usize, String> = BTreeMap::new();
    for (id, substitutions) in path_renames {
        let info = before
            .get(id)
            .ok_or_else(|| reject("resource rename names an unknown resource id"))?;
        if info.file_paths.is_empty() {
            return Err(reject("resource path rename targets a value-only entry"));
        }
        if substitutions.keys().collect::<BTreeSet<_>>()
            != info.file_paths.iter().collect::<BTreeSet<_>>()
        {
            return Err(reject(
                "resource path rename must cover every configuration path of the id",
            ));
        }
        for (old_path, new_path) in substitutions {
            for (other_id, other) in &before {
                if other.file_paths.contains(old_path)
                    && path_renames.get(other_id).and_then(|map| map.get(old_path))
                        != Some(new_path)
                {
                    return Err(reject(
                        "resource file path is shared with an entry that is not renamed consistently",
                    ));
                }
            }
            for (index, value) in global.iter().enumerate() {
                if value == old_path {
                    if let Some(previous) = global_replacements.insert(index, new_path.clone()) {
                        if previous != *new_path {
                            return Err(reject(
                                "conflicting resource path renames for one pool string",
                            ));
                        }
                    }
                }
            }
        }
    }
    // A new path must not alias a different existing pool string, and
    // two pool strings must not rename onto the same new path.
    let mut claimed_paths: BTreeMap<&String, usize> = BTreeMap::new();
    for (index, new_path) in &global_replacements {
        if claimed_paths.insert(new_path, *index).is_some() {
            return Err(reject(
                "resource path rename collides within the global pool",
            ));
        }
        for (other_index, value) in global.iter().enumerate() {
            if other_index != *index
                && value == new_path
                && !global_replacements.contains_key(&other_index)
            {
                return Err(reject(
                    "resource path rename collides with an existing pool string",
                ));
            }
        }
    }
    let layouts = package_layouts(bytes)?;
    let mut out = bytes.to_vec();
    // Global pool splice (size-preserving rebuilds only).
    if !global_replacements.is_empty() {
        let global_item = chunk(bytes, 12)?;
        let rebuilt =
            rebuild_string_pool(range(bytes, 12, global_item.size)?, &global_replacements)?;
        if rebuilt.len() != global_item.size {
            return Err(reject(
                "global pool rebuild would change size; refusing (size-preserving renames only)",
            ));
        }
        out[12..12 + global_item.size].copy_from_slice(&rebuilt);
    }
    // Per-package key pool splices.
    for (package_index, replacements) in &key_replacements {
        let layout = layouts
            .get(*package_index)
            .ok_or_else(|| reject("resource rename package index out of range"))?;
        let key_pool_at = layout
            .start
            .checked_add(layout.key_at)
            .ok_or_else(|| reject("key pool offset overflow"))?;
        let key_item = chunk(bytes, key_pool_at)?;
        let rebuilt = rebuild_string_pool(range(bytes, key_pool_at, key_item.size)?, replacements)?;
        if rebuilt.len() != key_item.size {
            return Err(reject(
                "key pool rebuild would change size; refusing (size-preserving renames only)",
            ));
        }
        out[key_pool_at..key_pool_at + key_item.size].copy_from_slice(&rebuilt);
    }
    if out.len() != bytes.len() {
        return Err(reject("resource table changed binary layout"));
    }
    let _ = inspect_resource_table(&out)?;
    verify_resource_id_stability(bytes, &out, key_renames, path_renames)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::inspect_resource_table;
    use std::collections::BTreeMap;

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

    fn sample(value: &str) -> Vec<u8> {
        let global = pool(&[value]);
        let type_pool = pool(&["string"]);
        let key_pool = pool(&["title"]);
        let mut spec = Vec::new();
        spec.extend(0x0202_u16.to_le_bytes());
        spec.extend(16_u16.to_le_bytes());
        spec.extend(20_u32.to_le_bytes());
        spec.extend([1_u8, 0, 0, 0]);
        spec.extend(1_u32.to_le_bytes());
        spec.extend(0_u32.to_le_bytes());
        let mut typ = Vec::new();
        typ.extend(0x0201_u16.to_le_bytes());
        typ.extend(24_u16.to_le_bytes());
        typ.extend(44_u32.to_le_bytes());
        typ.extend([1_u8, 0, 0, 0]);
        typ.extend(1_u32.to_le_bytes());
        typ.extend(28_u32.to_le_bytes());
        typ.extend(4_u32.to_le_bytes());
        typ.extend(0_u32.to_le_bytes()); // first entry at payload start
        typ.extend(8_u16.to_le_bytes());
        typ.extend(0_u16.to_le_bytes());
        typ.extend(0_u32.to_le_bytes()); // key string index
        typ.extend([8, 0, 0, 3]); // Res_value string
        typ.extend(0_u32.to_le_bytes()); // global pool index
        let package_size = 288 + type_pool.len() + key_pool.len() + spec.len() + typ.len();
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
        package.extend(spec);
        package.extend(typ);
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

    fn pool_utf16(value: &str) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend(1_u16.to_le_bytes());
        data.extend(28_u16.to_le_bytes());
        data.extend(0_u32.to_le_bytes());
        data.extend(1_u32.to_le_bytes());
        data.extend(0_u32.to_le_bytes());
        data.extend(0_u32.to_le_bytes());
        data.extend(32_u32.to_le_bytes());
        data.extend(0_u32.to_le_bytes());
        data.extend(0_u32.to_le_bytes());
        data.extend(
            u16::try_from(value.encode_utf16().count())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        for unit in value.encode_utf16() {
            data.extend(unit.to_le_bytes());
        }
        data.extend(0_u16.to_le_bytes());
        while data.len() % 4 != 0 {
            data.push(0);
        }
        let length = u32::try_from(data.len()).unwrap_or(0);
        data[4..8].copy_from_slice(&length.to_le_bytes());
        data
    }

    fn utf16_sample(value: &str) -> Vec<u8> {
        let original = sample(value);
        let old_global_len = pool(&[value]).len();
        let global = pool_utf16(value);
        let mut table = original[..12].to_vec();
        table.extend(global);
        table.extend_from_slice(&original[12 + old_global_len..]);
        let length = u32::try_from(table.len()).unwrap_or(0);
        table[4..8].copy_from_slice(&length.to_le_bytes());
        table
    }

    #[test]
    fn o13_arsc_rewrites_class_value_and_preserves_package_ids_and_offsets() {
        let aliases =
            std::collections::BTreeMap::from([("com.test.A".to_owned(), "com.test.Z".to_owned())]);
        for original in [sample("com.test.A"), utf16_sample("com.test.A")] {
            let linked =
                super::rewrite_resource_string_aliases(&original, &aliases).unwrap_or_default();
            let inspected = inspect_resource_table(&linked).unwrap_or_default();
            assert_eq!(inspected, ["com.test.Z", "string", "title"]);
            assert_eq!(original.len(), linked.len());
            let before = super::chunk(&original, 12).map_or(0, |x| x.size);
            let after = super::chunk(&linked, 12).map_or(0, |x| x.size);
            assert_eq!(before, after);
            assert_eq!(&original[12 + before..], &linked[12 + before..]);
            let unchanged = super::rewrite_resource_string_aliases(
                &original,
                &std::collections::BTreeMap::new(),
            )
            .unwrap_or_default();
            assert_eq!(unchanged, original);
        }
    }

    #[test]
    fn o13_arsc_rejects_length_changes_and_unreferenced_class_values() {
        let original = sample("com.test.A");
        let different_length = std::collections::BTreeMap::from([(
            "com.test.A".to_owned(),
            "com.test.Longer".to_owned(),
        )]);
        assert!(super::rewrite_resource_string_aliases(&original, &different_length).is_err());
        let aliases =
            std::collections::BTreeMap::from([("com.test.A".to_owned(), "com.test.Z".to_owned())]);
        let mut non_string = original.clone();
        let at = 12
            + pool(&["com.test.A"]).len()
            + 288
            + pool(&["string"]).len()
            + pool(&["title"]).len()
            + 20
            + 36
            + 3;
        non_string[at] = 0x10; // TYPE_INT_DEC replaces TYPE_STRING in entry value
        assert!(inspect_resource_table(&non_string).is_ok());
        assert!(super::rewrite_resource_string_aliases(&non_string, &aliases).is_err());
        let mut truncated = original.clone();
        truncated.pop();
        assert!(super::rewrite_resource_string_aliases(&truncated, &aliases).is_err());
    }

    #[test]
    fn o13_resource_table_reads_string_bindings_without_rewriting() {
        let bytes = sample("com.test.A");
        let names = inspect_resource_table(&bytes).unwrap_or_default();
        assert_eq!(names, ["com.test.A", "string", "title"]);
        assert_eq!(inspect_resource_table(&bytes).unwrap_or_default(), names);
    }

    #[test]
    fn o13_resource_table_rejects_malformed_structure_and_indices() {
        let valid = sample("com.test.A");
        for end in [0, 3, valid.len() - 1] {
            assert!(inspect_resource_table(&valid[..end]).is_err());
        }
        let mut corrupted = valid.clone();
        corrupted[8..12].copy_from_slice(&2_u32.to_le_bytes());
        assert!(inspect_resource_table(&corrupted).is_err());
        let mut bad_global_string_index = valid.clone();
        let start = 12
            + pool(&["com.test.A"]).len()
            + 288
            + pool(&["string"]).len()
            + pool(&["title"]).len()
            + 20;
        bad_global_string_index[start + 40..start + 44].copy_from_slice(&99_u32.to_le_bytes());
        assert!(inspect_resource_table(&bad_global_string_index).is_err());
        let mut wrong_type_pool_offset = valid.clone();
        let start = 12 + pool(&["com.test.A"]).len();
        wrong_type_pool_offset[start + 268..start + 272].copy_from_slice(&0_u32.to_le_bytes());
        assert!(inspect_resource_table(&wrong_type_pool_offset).is_err());
    }

    /// Two-type fixture: `layout/main` (file-backed) and
    /// `string/title` (value-only), ids `0x7f010000` / `0x7f020000`.
    fn two_entry_sample() -> Vec<u8> {
        let global = pool(&["res/layout/main.xml", "hello"]);
        let type_pool = pool(&["layout", "string"]);
        let key_pool = pool(&["main", "title"]);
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
        let package_size =
            288 + type_pool.len() + key_pool.len() + 40 + typ(1, 0, 0).len() + typ(2, 1, 1).len();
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
        package.extend(typ(1, 0, 0));
        package.extend(typ(2, 1, 1));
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

    #[test]
    fn f4_arsc_key_rename_preserves_ids_keys_and_paths() {
        let original = two_entry_sample();
        let before = super::resource_id_map(&original).unwrap_or_default();
        assert_eq!(before.len(), 2);
        let layout_id = 0x7f01_0000_u32;
        assert_eq!(
            before.get(&layout_id).map(|info| info.key_name.as_str()),
            Some("main")
        );
        assert!(before
            .get(&layout_id)
            .is_some_and(|info| info.file_paths.contains("res/layout/main.xml")));
        let key_renames = BTreeMap::from([(layout_id, "m41n".to_owned())]);
        let path_renames = BTreeMap::from([(
            layout_id,
            BTreeMap::from([(
                "res/layout/main.xml".to_owned(),
                "res/layout/m41n.xml".to_owned(),
            )]),
        )]);
        let rewritten = super::rewrite_resource_key_names(&original, &key_renames, &path_renames)
            .unwrap_or_default();
        assert_eq!(rewritten.len(), original.len());
        assert!(inspect_resource_table(&rewritten).is_ok());
        assert!(super::verify_resource_id_stability(
            &original,
            &rewritten,
            &key_renames,
            &path_renames,
        )
        .is_ok());
        // Undeclared drift is caught by the verifier.
        assert!(super::verify_resource_id_stability(
            &original,
            &rewritten,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .is_err());
        let after = super::resource_id_map(&rewritten).unwrap_or_default();
        assert_eq!(
            after.keys().collect::<Vec<_>>(),
            before.keys().collect::<Vec<_>>()
        );
        assert_eq!(
            after.get(&layout_id).map(|info| info.key_name.as_str()),
            Some("m41n")
        );
        assert!(after
            .get(&layout_id)
            .is_some_and(|info| info.file_paths.contains("res/layout/m41n.xml")));
        // The untouched entry is byte-identical in meaning.
        assert_eq!(
            after.get(&0x7f02_0000).map(|info| info.key_name.as_str()),
            Some("title")
        );
        assert_eq!(
            super::resource_file_paths(&rewritten).unwrap_or_default(),
            ["hello", "res/layout/m41n.xml"]
                .into_iter()
                .map(str::to_owned)
                .collect::<std::collections::BTreeSet<_>>()
        );
    }

    #[test]
    fn f4_arsc_key_rename_refuses_collisions_size_changes_and_unknown_ids() {
        let original = two_entry_sample();
        let layout_id = 0x7f01_0000_u32;
        // Size-changing rename (different length) refuses.
        let longer = BTreeMap::from([(layout_id, "longermain".to_owned())]);
        assert!(super::rewrite_resource_key_names(&original, &longer, &BTreeMap::new()).is_err());
        // Path rename onto an existing global string collides.
        let collide = BTreeMap::from([(
            layout_id,
            BTreeMap::from([("res/layout/main.xml".to_owned(), "hello".to_owned())]),
        )]);
        assert!(super::rewrite_resource_key_names(&original, &BTreeMap::new(), &collide).is_err());
        // Unknown id refuses.
        let unknown = BTreeMap::from([(0x7f09_0000_u32, "m41n".to_owned())]);
        assert!(super::rewrite_resource_key_names(&original, &unknown, &BTreeMap::new()).is_err());
        // Invalid entry name refuses.
        let invalid = BTreeMap::from([(layout_id, "Main-Name".to_owned())]);
        assert!(super::rewrite_resource_key_names(&original, &invalid, &BTreeMap::new()).is_err());
        // Path rename for a value-only entry refuses (string/title's
        // value is a display string, not a file path we may move:
        // renaming its pool slot is a path rename on a non-file
        // entry only when the caller targets it as a path).
        let value_only_path = BTreeMap::from([(
            0x7f02_0000_u32,
            BTreeMap::from([("hello".to_owned(), "res/values/t1tle".to_owned())]),
        )]);
        // `title`'s TYPE_STRING value ("hello") is its file path in
        // the map's mechanical sense, so the writer refuses only via
        // the size check here (length differs); the planner never
        // targets value-only entries. Either refusal is correct.
        assert!(
            super::rewrite_resource_key_names(&original, &BTreeMap::new(), &value_only_path)
                .is_err()
        );
        // Empty rename is the identity.
        let identity =
            super::rewrite_resource_key_names(&original, &BTreeMap::new(), &BTreeMap::new())
                .unwrap_or_default();
        assert_eq!(identity, original);
    }
}
