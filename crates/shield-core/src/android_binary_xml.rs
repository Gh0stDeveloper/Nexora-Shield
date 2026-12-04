//! Strict, bounded Android `ResXMLTree` reader for O.1.3 name-link auditing.
//! The guard submodule appends one narrowly verified provider; it is not a general resource relinker.
//! A malformed or unknown chunk fails closed rather than being treated as text.
use crate::{CoreError, Result};
#[path = "android_manifest_guard.rs"]
mod guard;
pub(crate) use guard::{
    inject_guard_provider, runtime_manifest_application, runtime_manifest_version,
    set_application_name,
};

const XML_TREE: u16 = 0x0003;
const STRING_POOL: u16 = 0x0001;
const RESOURCE_MAP: u16 = 0x0180;
const NS_START: u16 = 0x0100;
const NS_END: u16 = 0x0101;
const ELEMENT_START: u16 = 0x0102;
const ELEMENT_END: u16 = 0x0103;
const CDATA: u16 = 0x0104;
const TYPE_STRING: u8 = 0x03;
const UTF8_FLAG: u32 = 0x100;
const MAX_POOL_STRINGS: usize = 200_000;
const MAX_STRING_UNITS: usize = 1_048_576;

fn reject(reason: &str) -> CoreError {
    CoreError::InvalidRequest(format!("O.1.3 Android binary XML: {reason}"))
}

fn slice(data: &[u8], start: usize, count: usize) -> Result<&[u8]> {
    let end = start
        .checked_add(count)
        .ok_or_else(|| reject("offset overflow"))?;
    data.get(start..end)
        .ok_or_else(|| reject("truncated structure or invalid offset"))
}

fn u8_at(data: &[u8], at: usize) -> Result<u8> {
    Ok(*slice(data, at, 1)?
        .first()
        .ok_or_else(|| reject("truncated byte"))?)
}

fn u16_at(data: &[u8], at: usize) -> Result<u16> {
    let b = slice(data, at, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Result<u32> {
    let b = slice(data, at, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn usize32(data: &[u8], at: usize) -> Result<usize> {
    usize::try_from(u32_at(data, at)?).map_err(|_| reject("integer overflow"))
}

#[derive(Debug, Clone, Copy)]
struct Chunk {
    kind: u16,
    header: usize,
    size: usize,
}

fn chunk(data: &[u8], at: usize) -> Result<Chunk> {
    let kind = u16_at(data, at)?;
    let header = usize::from(u16_at(data, at + 2)?);
    let size = usize32(data, at + 4)?;
    if header < 8 || size < header {
        return Err(reject("invalid chunk header/size"));
    }
    let _ = slice(data, at, size)?;
    Ok(Chunk { kind, header, size })
}

fn utf8_length(data: &[u8], at: &mut usize) -> Result<usize> {
    let first = u8_at(data, *at)?;
    *at = at.checked_add(1).ok_or_else(|| reject("length overflow"))?;
    if first & 0x80 == 0 {
        return Ok(usize::from(first));
    }
    let next = u8_at(data, *at)?;
    *at = at.checked_add(1).ok_or_else(|| reject("length overflow"))?;
    Ok((usize::from(first & 0x7f) << 8) | usize::from(next))
}

fn utf16_length(data: &[u8], at: &mut usize) -> Result<usize> {
    let first = u16_at(data, *at)?;
    *at = at.checked_add(2).ok_or_else(|| reject("length overflow"))?;
    if first & 0x8000 == 0 {
        return Ok(usize::from(first));
    }
    let next = u16_at(data, *at)?;
    *at = at.checked_add(2).ok_or_else(|| reject("length overflow"))?;
    Ok((usize::from(first & 0x7fff) << 16) | usize::from(next))
}

fn decode_pool_string(bytes: &[u8], at: usize, utf8: bool) -> Result<String> {
    let mut cursor = at;
    if utf8 {
        let utf16_units = utf8_length(bytes, &mut cursor)?;
        let length = utf8_length(bytes, &mut cursor)?;
        if length > MAX_STRING_UNITS || utf16_units > MAX_STRING_UNITS {
            return Err(reject("string exceeds character budget"));
        }
        let text = std::str::from_utf8(slice(bytes, cursor, length)?)
            .map_err(|_| reject("invalid UTF-8 string pool entry"))?;
        cursor = cursor
            .checked_add(length)
            .ok_or_else(|| reject("length overflow"))?;
        if u8_at(bytes, cursor)? != 0 || text.encode_utf16().count() != utf16_units {
            return Err(reject(
                "UTF-8 entry has invalid terminator or UTF-16 length",
            ));
        }
        return Ok(text.to_owned());
    }
    let length = utf16_length(bytes, &mut cursor)?;
    if length > MAX_STRING_UNITS {
        return Err(reject("string exceeds UTF-16 character budget"));
    }
    let units_bytes = length
        .checked_mul(2)
        .ok_or_else(|| reject("length overflow"))?;
    let raw = slice(bytes, cursor, units_bytes)?;
    let units = raw
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    cursor = cursor
        .checked_add(units_bytes)
        .ok_or_else(|| reject("length overflow"))?;
    if u16_at(bytes, cursor)? != 0 {
        return Err(reject("invalid UTF-16 terminator"));
    }
    String::from_utf16(&units).map_err(|_| reject("unpaired UTF-16 surrogate"))
}

fn parse_pool(data: &[u8], at: usize, item: Chunk) -> Result<Vec<String>> {
    if item.header < 28 {
        return Err(reject("string pool header too small"));
    }
    let count = usize32(data, at + 8)?;
    let styles = usize32(data, at + 12)?;
    let flags = u32_at(data, at + 16)?;
    let strings_start = usize32(data, at + 20)?;
    let styles_start = usize32(data, at + 24)?;
    if count > MAX_POOL_STRINGS || styles > MAX_POOL_STRINGS {
        return Err(reject("string/style count exceeds budget"));
    }
    // AAPT2 emits a bounded header-only global pool for resource-free apps.
    if count == 0 {
        if styles != 0
            || styles_start != 0
            || strings_start != item.header
            || item.size != item.header
        {
            return Err(reject("invalid empty string pool layout"));
        }
        return Ok(Vec::new());
    }
    let slots = count
        .checked_add(styles)
        .and_then(|sum| sum.checked_mul(4))
        .ok_or_else(|| reject("pool index overflow"))?;
    let slot_end = item
        .header
        .checked_add(slots)
        .ok_or_else(|| reject("pool overflow"))?;
    if slot_end > item.size
        || strings_start < slot_end
        || strings_start >= item.size
        || (styles > 0 && (styles_start < strings_start || styles_start >= item.size))
        || (styles == 0 && styles_start != 0)
    {
        return Err(reject("invalid string/style table offsets"));
    }
    let end = if styles_start > 0 {
        styles_start
    } else {
        item.size
    };
    let payload = slice(data, at, item.size)?;
    let strings_data = slice(payload, strings_start, end - strings_start)?;
    let mut result = Vec::with_capacity(count);
    for index in 0..count {
        let pos = at
            .checked_add(item.header)
            .and_then(|x| x.checked_add(index * 4))
            .ok_or_else(|| reject("string index overflow"))?;
        let offset = usize32(data, pos)?;
        if offset >= strings_data.len() {
            return Err(reject("string offset outside pool payload"));
        }
        result.push(decode_pool_string(
            strings_data,
            offset,
            flags & UTF8_FLAG != 0,
        )?);
    }
    // Styles are not rewritten here. Validate that every declared style
    // offset remains within the bounds of the chunk.
    if styles > 0 {
        let style_payload = slice(payload, styles_start, item.size - styles_start)?;
        for index in 0..styles {
            let pos = at
                .checked_add(item.header + count * 4)
                .and_then(|x| x.checked_add(index * 4))
                .ok_or_else(|| reject("style offset overflow"))?;
            let offset = usize32(data, pos)?;
            if offset >= style_payload.len() {
                return Err(reject("style span outside chunk"));
            }
        }
    }
    Ok(result)
}

/// Strictly decode a standalone Android `ResStringPool` chunk. Shared by
/// compiled XML and resources.arsc, without allowing either parser to mutate it.
pub(crate) fn inspect_string_pool(bytes: &[u8]) -> Result<Vec<String>> {
    let item = chunk(bytes, 0)?;
    if item.kind != STRING_POOL || item.size != bytes.len() {
        return Err(reject("invalid standalone string pool"));
    }
    parse_pool(bytes, 0, item)
}

fn string_index(data: &[u8], at: usize, count: usize, nullable: bool) -> Result<()> {
    let index = u32_at(data, at)?;
    if nullable && index == u32::MAX {
        return Ok(());
    }
    if usize::try_from(index).map_or(true, |i| i >= count) {
        return Err(reject("XML node string reference outside string pool"));
    }
    Ok(())
}

fn typed_value(data: &[u8], at: usize, count: usize) -> Result<()> {
    if u16_at(data, at)? != 8 || u8_at(data, at + 2)? != 0 {
        return Err(reject("invalid typed-value header"));
    }
    if u8_at(data, at + 3)? == TYPE_STRING {
        string_index(data, at + 4, count, false)?;
    }
    Ok(())
}

fn validate_node(data: &[u8], at: usize, item: Chunk, count: usize) -> Result<()> {
    if item.header != 16 || item.size < 24 {
        return Err(reject("invalid XML tree node header"));
    }
    string_index(data, at + 12, count, true)?; // optional comment index
    match item.kind {
        NS_START | NS_END | ELEMENT_END => {
            string_index(data, at + 16, count, true)?;
            string_index(data, at + 20, count, item.kind != ELEMENT_END)?;
        }
        ELEMENT_START => {
            if item.size < 36 {
                return Err(reject("start element smaller than attribute extension"));
            }
            string_index(data, at + 16, count, true)?;
            string_index(data, at + 20, count, false)?;
            let attr_start = usize::from(u16_at(data, at + 24)?);
            let attr_size = usize::from(u16_at(data, at + 26)?);
            let attr_count = usize::from(u16_at(data, at + 28)?);
            if attr_start < 20 || attr_size != 20 {
                return Err(reject("invalid attribute offset/stride"));
            }
            for special in [at + 30, at + 32, at + 34] {
                if usize::from(u16_at(data, special)?) > attr_count {
                    return Err(reject("attribute special index outside list"));
                }
            }
            let attrs = 16_usize
                .checked_add(attr_start)
                .ok_or_else(|| reject("attribute start overflow"))?;
            let count_bytes = attr_count
                .checked_mul(attr_size)
                .ok_or_else(|| reject("attribute count overflow"))?;
            if attrs
                .checked_add(count_bytes)
                .ok_or_else(|| reject("attribute bounds overflow"))?
                > item.size
            {
                return Err(reject("attribute list outside XML node"));
            }
            for n in 0..attr_count {
                let base = at + attrs + n * attr_size;
                string_index(data, base, count, true)?;
                string_index(data, base + 4, count, false)?;
                string_index(data, base + 8, count, true)?;
                typed_value(data, base + 12, count)?;
            }
        }
        CDATA => {
            if item.size < 28 {
                return Err(reject("truncated CDATA"));
            }
            string_index(data, at + 16, count, true)?;
            typed_value(data, at + 20, count)?;
        }
        _ => return Err(reject("unknown XML tree node type")),
    }
    Ok(())
}

/// Read all structurally valid string-pool entries from compiled Android XML.
/// Returning strings is NOT authorization to rewrite or sign the APK.
/// Unrecognized node layouts, invalid lengths and unknown chunks are refused.
///
/// # Errors
///
/// Fails on malformed XML, unknown chunks, unbounded pools and bad references.
pub(crate) fn inspect_binary_xml(bytes: &[u8]) -> Result<Vec<String>> {
    let root = chunk(bytes, 0)?;
    if root.kind != XML_TREE || root.header != 8 || root.size != bytes.len() {
        return Err(reject("invalid XML root chunk"));
    }
    let mut offset = root.header;
    let mut strings = None;
    let mut saw_start = false;
    let mut depth = 0_usize;
    let mut closed = false;
    while offset < bytes.len() {
        let item = chunk(bytes, offset)?;
        if strings.is_none() {
            if item.kind != STRING_POOL {
                return Err(reject("XML must begin with a string pool"));
            }
            strings = Some(parse_pool(bytes, offset, item)?);
        } else if item.kind == RESOURCE_MAP {
            if item.header != 8 || (item.size - item.header) % 4 != 0 || saw_start {
                return Err(reject("invalid resource map layout/order"));
            }
        } else {
            let count = strings.as_ref().map_or(0, Vec::len);
            validate_node(bytes, offset, item, count)?;
            match item.kind {
                ELEMENT_START => {
                    if closed {
                        return Err(reject("multiple XML document roots"));
                    }
                    depth = depth
                        .checked_add(1)
                        .ok_or_else(|| reject("node depth overflow"))?;
                    if depth > 256 {
                        return Err(reject("XML node depth limit exceeded"));
                    }
                    saw_start = true;
                }
                ELEMENT_END => {
                    if depth == 0 {
                        return Err(reject("unbalanced end element"));
                    }
                    depth -= 1;
                    if depth == 0 {
                        closed = true;
                    }
                }
                CDATA if depth == 0 => return Err(reject("CDATA outside document root")),
                _ => {}
            }
        }
        offset = offset
            .checked_add(item.size)
            .ok_or_else(|| reject("chunk offset overflow"))?;
    }
    if !saw_start || !closed || depth != 0 {
        return Err(reject("XML document root is missing or unbalanced"));
    }
    strings.ok_or_else(|| reject("missing string pool"))
}

type XmlStringIndices = std::collections::BTreeSet<usize>;

/// Read the real package/minSdk contract before injecting an API-24 JNI runtime.
pub(crate) fn runtime_manifest_contract(bytes: &[u8]) -> Result<(String, u32)> {
    let strings = inspect_binary_xml(bytes)?;
    let mut offset = 8usize;
    let mut stack = Vec::new();
    let mut package = None;
    let mut min_sdk = None;
    while offset < bytes.len() {
        let item = chunk(bytes, offset)?;
        if item.kind == ELEMENT_START {
            let tag = &strings[usize32(bytes, offset + 20)?];
            if stack.is_empty() && tag != "manifest" {
                return Err(reject("runtime manifest root is invalid"));
            }
            let root = stack.is_empty();
            let sdk = stack.len() == 1 && tag == "uses-sdk";
            let first = 16 + usize::from(u16_at(bytes, offset + 24)?);
            for n in 0..usize::from(u16_at(bytes, offset + 28)?) {
                let at = offset + first + n * 20;
                let name = &strings[usize32(bytes, at + 4)?];
                let ns = u32_at(bytes, at)?;
                let android = ns != u32::MAX
                    && strings
                        .get(usize::try_from(ns).map_err(|_| reject("invalid namespace"))?)
                        .is_some_and(|v| v == "http://schemas.android.com/apk/res/android");
                let kind = u8_at(bytes, at + 15)?;
                let value = u32_at(bytes, at + 16)?;
                if root && name == "package" && ns == u32::MAX {
                    if kind != TYPE_STRING || package.is_some() {
                        return Err(reject("ambiguous package identity"));
                    }
                    let effective = strings
                        [usize::try_from(value).map_err(|_| reject("invalid package identity"))?]
                    .clone();
                    let raw = u32_at(bytes, at + 8)?;
                    if raw != u32::MAX
                        && strings[usize::try_from(raw)
                            .map_err(|_| reject("invalid raw package identity"))?]
                            != effective
                    {
                        return Err(reject("conflicting package identity"));
                    }
                    package = Some(effective);
                }
                if sdk && name == "minSdkVersion" && android {
                    if !matches!(kind, 0x10 | 0x11)
                        || min_sdk.is_some()
                        || !(24..=1000).contains(&value)
                    {
                        return Err(reject(
                            "runtime requires an unambiguous numeric minSdk >= 24",
                        ));
                    }
                    let raw = u32_at(bytes, at + 8)?;
                    if raw != u32::MAX
                        && strings
                            [usize::try_from(raw).map_err(|_| reject("invalid raw SDK value"))?]
                        .parse::<u32>()
                        .ok()
                            != Some(value)
                    {
                        return Err(reject("conflicting SDK values"));
                    }
                    min_sdk = Some(value);
                }
            }
            stack.push(tag);
        } else if item.kind == ELEMENT_END {
            let tag = &strings[usize32(bytes, offset + 20)?];
            if stack.pop() != Some(tag) {
                return Err(reject("runtime manifest element mismatch"));
            }
        }
        offset += item.size;
    }
    Ok((
        package.ok_or_else(|| reject("missing package identity"))?,
        min_sdk.ok_or_else(|| reject("missing minSdk contract"))?,
    ))
}

fn record_index(
    idx: u32,
    targets: &XmlStringIndices,
    forbidden: &mut XmlStringIndices,
) -> Result<()> {
    if idx != u32::MAX {
        let idx = usize::try_from(idx).map_err(|_| reject("XML string index overflow"))?;
        if targets.contains(&idx) {
            forbidden.insert(idx);
        }
    }
    Ok(())
}

fn audit_component_start(
    bytes: &[u8],
    at: usize,
    strings: &[String],
    targets: &XmlStringIndices,
    permitted: &mut XmlStringIndices,
    forbidden: &mut XmlStringIndices,
) -> Result<()> {
    let tag_idx = usize32(bytes, at + 20)?;
    let tag = strings
        .get(tag_idx)
        .ok_or_else(|| reject("invalid tag index"))?;
    let component = [
        "application",
        "activity",
        "activity-alias",
        "service",
        "receiver",
        "provider",
        "instrumentation",
    ]
    .contains(&tag.as_str());
    let first = 16 + usize::from(u16_at(bytes, at + 24)?);
    let count = usize::from(u16_at(bytes, at + 28)?);
    for n in 0..count {
        let base = at + first + n * 20;
        let name_idx = usize32(bytes, base + 4)?;
        let name = strings
            .get(name_idx)
            .ok_or_else(|| reject("invalid attribute name"))?;
        let ns = u32_at(bytes, base)?;
        let android_ns = ns != u32::MAX
            && strings
                .get(usize::try_from(ns).map_err(|_| reject("namespace offset overflow"))?)
                .is_some_and(|value| value == "http://schemas.android.com/apk/res/android");
        let allowed = component
            && android_ns
            && [
                "name",
                "targetActivity",
                "parentActivityName",
                "backupAgent",
                "appComponentFactory",
                "manageSpaceActivity",
            ]
            .contains(&name.as_str());
        let raw = u32_at(bytes, base + 8)?;
        if raw != u32::MAX {
            let idx = usize::try_from(raw).map_err(|_| reject("raw value overflow"))?;
            if targets.contains(&idx) {
                if u8_at(bytes, base + 15)? != TYPE_STRING {
                    return Err(reject("class attribute is not an effective typed string"));
                }
                if allowed {
                    permitted.insert(idx);
                } else {
                    forbidden.insert(idx);
                }
            }
        }
        if u8_at(bytes, base + 15)? == TYPE_STRING {
            let idx = usize32(bytes, base + 16)?;
            if raw != u32::MAX
                && usize::try_from(raw).map_err(|_| reject("raw index overflow"))? != idx
                && (targets.contains(&idx)
                    || targets
                        .contains(&usize::try_from(raw).map_err(|_| reject("raw index overflow"))?))
            {
                return Err(reject("raw and typed class attribute references disagree"));
            }
            if targets.contains(&idx) {
                if allowed {
                    permitted.insert(idx);
                } else {
                    forbidden.insert(idx);
                }
            }
        }
        record_index(u32_at(bytes, base)?, targets, forbidden)?;
        record_index(u32_at(bytes, base + 4)?, targets, forbidden)?;
    }
    for field in [at + 12, at + 16, at + 20] {
        record_index(u32_at(bytes, field)?, targets, forbidden)?;
    }
    Ok(())
}

fn audit_manifest_alias_references(
    bytes: &[u8],
    strings: &[String],
    targets: &XmlStringIndices,
    pool_size: usize,
) -> Result<()> {
    let mut permitted = XmlStringIndices::new();
    let mut forbidden = XmlStringIndices::new();
    let mut at = 8 + pool_size;
    while at < bytes.len() {
        let item = chunk(bytes, at)?;
        if item.kind == RESOURCE_MAP {
            let count = (item.size - item.header) / 4;
            for idx in targets {
                if *idx < count && u32_at(bytes, at + 8 + idx * 4)? != 0 {
                    forbidden.insert(*idx);
                }
            }
        } else if item.kind == ELEMENT_START {
            audit_component_start(bytes, at, strings, targets, &mut permitted, &mut forbidden)?;
        } else {
            // Namespace, element end and CDATA refs are not class attributes.
            let slots: &[usize] = match item.kind {
                NS_START | NS_END | ELEMENT_END => &[12, 16, 20],
                CDATA => &[12, 16, 24],
                _ => &[],
            };
            for slot in slots {
                record_index(u32_at(bytes, at + slot)?, targets, &mut forbidden)?;
            }
        }
        at += item.size;
    }
    if targets
        .iter()
        .any(|idx| !permitted.contains(idx) || forbidden.contains(idx))
    {
        return Err(reject(
            "class alias has ambiguous or unsupported XML string references",
        ));
    }
    Ok(())
}

/// Rewrite only unambiguous, Android-namespaced component class attribute
/// strings in a compiled manifest. String indices, chunk sizes, style spans,
/// the resource map and every other APK contract remain byte-identical.
///
/// The writer deliberately supports equal-length UTF-8/UTF-16 substitutions
/// only. It cannot perform a general resource or XML name relink.
///
/// # Errors
///
/// Refuses shared pool entries, unsupported contexts, bad references, or
/// substitutions changing the encoded string length.
pub(crate) fn rewrite_manifest_class_aliases(
    bytes: &[u8],
    aliases: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    let strings = inspect_binary_xml(bytes)?;
    if aliases.is_empty() {
        return Ok(bytes.to_vec());
    }
    let targets = strings
        .iter()
        .enumerate()
        .filter(|(_, value)| aliases.contains_key(value.as_str()))
        .map(|(idx, _)| idx)
        .collect::<std::collections::BTreeSet<_>>();
    if targets.is_empty() {
        return Ok(bytes.to_vec());
    }
    let pool = chunk(bytes, 8)?;
    if usize32(bytes, 8 + 12)? != 0 {
        return Err(reject(
            "styled string pools need explicit style-span reference verification",
        ));
    }
    let flags = u32_at(bytes, 8 + 16)?;
    let utf8 = flags & UTF8_FLAG != 0;
    let strings_start = usize32(bytes, 8 + 20)?;
    audit_manifest_alias_references(bytes, &strings, &targets, pool.size)?;
    let mut output = bytes.to_vec();
    for idx in targets {
        let old = &strings[idx];
        let new = aliases.get(old).ok_or_else(|| reject("missing alias"))?;
        if old.len() != new.len() || old.encode_utf16().count() != new.encode_utf16().count() {
            return Err(reject("class alias changes compiled string length"));
        }
        if strings
            .iter()
            .enumerate()
            .any(|(other_idx, value)| other_idx != idx && value == new)
        {
            return Err(reject("replacement collides with an existing XML string"));
        }
        let slot = 8 + pool.header + idx * 4;
        let off = usize32(bytes, slot)?;
        let mut cursor = 8_usize
            .checked_add(strings_start)
            .and_then(|start| start.checked_add(off))
            .ok_or_else(|| reject("string write offset overflow"))?;
        if utf8 {
            let _ = utf8_length(bytes, &mut cursor)?;
            let count = utf8_length(bytes, &mut cursor)?;
            if count != old.len() {
                return Err(reject("string size differs from decoded value"));
            }
            output[cursor..cursor + count].copy_from_slice(new.as_bytes());
        } else {
            let count = utf16_length(bytes, &mut cursor)?;
            if count != old.encode_utf16().count() {
                return Err(reject("UTF-16 string size differs from decoded value"));
            }
            for (i, unit) in new.encode_utf16().enumerate() {
                output[cursor + i * 2..cursor + i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
            }
        }
    }
    let verified = inspect_binary_xml(&output)?;
    for (idx, previous) in strings.iter().enumerate() {
        let expected = aliases.get(previous).unwrap_or(previous);
        if verified.get(idx) != Some(expected) {
            return Err(reject("post-rewrite string pool mismatch"));
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::inspect_binary_xml;

    #[test]
    fn aapt_empty_pool_rejects_corrupt_and_nonempty_boundaries() {
        for flags in [0u32, 0x100] {
            let mut pool = Vec::new();
            pool.extend(1u16.to_le_bytes());
            pool.extend(28u16.to_le_bytes());
            pool.extend(28u32.to_le_bytes());
            for word in [0, 0, flags, 28, 0] {
                pool.extend(word.to_le_bytes());
            }
            assert_eq!(super::inspect_string_pool(&pool).ok(), Some(Vec::new()));
            for (offset, value) in [(8, 1u32), (12, 1), (20, 27), (20, 29), (24, 28)] {
                let mut b = pool.clone();
                b[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
                assert!(super::inspect_string_pool(&b).is_err());
            }
        }
    }

    fn le16(n: u16) -> [u8; 2] {
        n.to_le_bytes()
    }
    fn le32(n: u32) -> [u8; 4] {
        n.to_le_bytes()
    }

    fn chunk(kind: u16, header: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(le16(kind));
        out.extend(le16(header));
        out.extend(le32(u32::try_from(payload.len() + 8).unwrap_or(u32::MAX)));
        out.extend(payload);
        out
    }

    fn sample(utf8: bool, string: &str) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend(le32(1));
        data.extend(le32(0));
        data.extend(le32(if utf8 { 0x100 } else { 0 }));
        data.extend(le32(32));
        data.extend(le32(0));
        data.extend(le32(0));
        if utf8 {
            data.push(u8::try_from(string.encode_utf16().count()).unwrap_or(0));
            data.push(u8::try_from(string.len()).unwrap_or(0));
            data.extend(string.as_bytes());
            data.push(0);
        } else {
            data.extend(le16(
                u16::try_from(string.encode_utf16().count()).unwrap_or(0),
            ));
            for unit in string.encode_utf16() {
                data.extend(le16(unit));
            }
            data.extend(le16(0));
        }
        let pool = chunk(1, 28, &data);
        let mut open = Vec::new();
        open.extend(le32(1));
        open.extend(le32(u32::MAX));
        open.extend(le32(u32::MAX));
        open.extend(le32(0));
        open.extend(le16(20));
        open.extend(le16(20));
        open.extend(le16(0));
        open.extend(le16(0));
        open.extend(le16(0));
        open.extend(le16(0));
        let start = chunk(0x0102, 16, &open);
        let mut close = Vec::new();
        close.extend(le32(2));
        close.extend(le32(u32::MAX));
        close.extend(le32(u32::MAX));
        close.extend(le32(0));
        let end = chunk(0x0103, 16, &close);
        let mut root = Vec::new();
        root.extend(le16(3));
        root.extend(le16(8));
        root.extend(le32(
            u32::try_from(8 + pool.len() + start.len() + end.len()).unwrap_or(u32::MAX),
        ));
        root.extend(pool);
        root.extend(start);
        root.extend(end);
        root
    }

    fn class_manifest(utf8: bool, shared: bool, android_namespace: bool) -> Vec<u8> {
        let values = [
            "manifest",
            "application",
            "name",
            "http://schemas.android.com/apk/res/android",
            "com.test.A",
        ];
        let mut payload = Vec::new();
        payload.extend(le32(u32::try_from(values.len()).unwrap_or(0)));
        payload.extend(le32(0));
        payload.extend(le32(if utf8 { 0x100 } else { 0 }));
        payload.extend(le32(28 + u32::try_from(values.len() * 4).unwrap_or(0)));
        payload.extend(le32(0));
        let mut strings = Vec::new();
        for value in values {
            payload.extend(le32(u32::try_from(strings.len()).unwrap_or(0)));
            if utf8 {
                strings.push(u8::try_from(value.encode_utf16().count()).unwrap_or(0));
                strings.push(u8::try_from(value.len()).unwrap_or(0));
                strings.extend(value.as_bytes());
                strings.push(0);
            } else {
                strings.extend(le16(
                    u16::try_from(value.encode_utf16().count()).unwrap_or(0),
                ));
                for unit in value.encode_utf16() {
                    strings.extend(le16(unit));
                }
                strings.extend(le16(0));
            }
        }
        payload.extend(strings);
        let pool = chunk(1, 28, &payload);
        let make_start = |tag: u32, attribute: bool| -> Vec<u8> {
            let mut node = Vec::new();
            node.extend(le32(1));
            node.extend(le32(u32::MAX));
            node.extend(le32(u32::MAX));
            node.extend(le32(tag));
            node.extend(le16(20));
            node.extend(le16(20));
            node.extend(le16(u16::from(attribute)));
            node.extend(le16(0));
            node.extend(le16(0));
            node.extend(le16(0));
            if attribute {
                node.extend(le32(if android_namespace { 3 } else { u32::MAX }));
                node.extend(le32(2));
                node.extend(le32(4));
                node.extend(le16(8));
                node.push(0);
                node.push(3);
                node.extend(le32(4));
            }
            chunk(0x0102, 16, &node)
        };
        let make_end = |tag: u32| -> Vec<u8> {
            let mut node = Vec::new();
            node.extend(le32(2));
            node.extend(le32(u32::MAX));
            node.extend(le32(u32::MAX));
            node.extend(le32(tag));
            chunk(0x0103, 16, &node)
        };
        let nodes = [
            make_start(if shared { 4 } else { 0 }, false),
            make_start(1, true),
            make_end(1),
            make_end(if shared { 4 } else { 0 }),
        ]
        .concat();
        let mut output = Vec::new();
        output.extend(le16(3));
        output.extend(le16(8));
        output.extend(le32(
            u32::try_from(8 + pool.len() + nodes.len()).unwrap_or(0),
        ));
        output.extend(pool);
        output.extend(nodes);
        output
    }

    #[test]
    fn o13_compiled_manifest_rewrites_only_safe_utf8_utf16_class_values() {
        let aliases =
            std::collections::BTreeMap::from([("com.test.A".to_owned(), "com.test.Z".to_owned())]);
        for utf8 in [true, false] {
            let original = class_manifest(utf8, false, true);
            let written =
                super::rewrite_manifest_class_aliases(&original, &aliases).unwrap_or_default();
            assert_eq!(written.len(), original.len());
            let before = inspect_binary_xml(&original).unwrap_or_default();
            let after = inspect_binary_xml(&written).unwrap_or_default();
            assert_eq!(before.get(4).map(String::as_str), Some("com.test.A"));
            assert_eq!(after.get(4).map(String::as_str), Some("com.test.Z"));
            assert_eq!(after.get(..4), before.get(..4));
            assert_eq!(
                super::rewrite_manifest_class_aliases(
                    &original,
                    &std::collections::BTreeMap::new()
                )
                .unwrap_or_default(),
                original
            );
        }
    }

    #[test]
    fn o13_manifest_refuses_shared_wrong_namespace_and_length_changes() {
        let aliases =
            std::collections::BTreeMap::from([("com.test.A".to_owned(), "com.test.Z".to_owned())]);
        for utf8 in [true, false] {
            for (shared, namespace) in [(true, true), (false, false)] {
                assert!(super::rewrite_manifest_class_aliases(
                    &class_manifest(utf8, shared, namespace),
                    &aliases,
                )
                .is_err());
            }
            let wrong_length = std::collections::BTreeMap::from([(
                "com.test.A".to_owned(),
                "com.test.Longer".to_owned(),
            )]);
            assert!(super::rewrite_manifest_class_aliases(
                &class_manifest(utf8, false, true),
                &wrong_length
            )
            .is_err());
        }
    }

    #[test]
    fn o13_manifest_refuses_non_string_class_attribute_value() {
        let aliases =
            std::collections::BTreeMap::from([("com.test.A".to_owned(), "com.test.Z".to_owned())]);
        let mut manifest = class_manifest(true, false, true);
        let target = [8, 0, 0, 3, 4, 0, 0, 0];
        let value_at = manifest.windows(target.len()).position(|v| v == target);
        assert!(
            value_at.is_some(),
            "typed class-valued attribute fixture is missing"
        );
        if let Some(value_at) = value_at {
            manifest[value_at + 3] = 1; // TYPE_REFERENCE, not TYPE_STRING
            assert!(super::rewrite_manifest_class_aliases(&manifest, &aliases).is_err());
        }
    }

    #[test]
    fn o13_compiled_xml_accepts_valid_utf8_and_utf16_pools() {
        for utf8 in [true, false] {
            let source = sample(utf8, "manifest");
            let pool = inspect_binary_xml(&source);
            assert!(pool
                .as_ref()
                .is_ok_and(|strings| strings.len() == 1 && strings[0] == "manifest"));
        }
    }

    #[test]
    fn o13_compiled_xml_rejects_truncation_offsets_and_bad_references() {
        for utf8 in [true, false] {
            let valid = sample(utf8, "manifest");
            for length in [0, 1, 3, 7, valid.len() - 1] {
                assert!(inspect_binary_xml(&valid[..length]).is_err());
            }
            let mut wrong_root_size = valid.clone();
            wrong_root_size[4] = 0;
            assert!(inspect_binary_xml(&wrong_root_size).is_err());
            let mut bad_string_idx = valid.clone();
            let pool = 8 + usize::try_from(u32::from_le_bytes(
                valid[12..16].try_into().unwrap_or([0; 4]),
            ))
            .unwrap_or(0);
            bad_string_idx[pool + 20..pool + 24].copy_from_slice(&1_u32.to_le_bytes());
            assert!(inspect_binary_xml(&bad_string_idx).is_err());
            let mut trailing = valid.clone();
            trailing.push(0);
            assert!(inspect_binary_xml(&trailing).is_err());
        }
    }
    #[test]
    fn guard_provider_preserves_original_nodes_and_string_indices() -> super::Result<()> {
        for utf8 in [true, false] {
            let original = class_manifest(utf8, false, false);
            let before = inspect_binary_xml(&original)?;
            let guarded = super::inject_guard_provider(&original, "com.test.guard")?;
            let after = inspect_binary_xml(&guarded)?;
            assert_eq!(&after[..before.len()], before.as_slice());
            let original_nodes = guard_node_inventory(&original, false)?;
            assert_eq!(guard_node_inventory(&guarded, true)?, original_nodes);
            assert!(super::inject_guard_provider(&guarded, "com.test.guard").is_err());
        }
        Ok(())
    }

    fn guard_node_inventory(bytes: &[u8], omit_guard: bool) -> super::Result<Vec<Vec<u8>>> {
        let strings = inspect_binary_xml(bytes)?;
        let mut out = Vec::new();
        let mut offset = 8;
        while offset < bytes.len() {
            let item = super::chunk(bytes, offset)?;
            let injected = matches!(item.kind, super::ELEMENT_START | super::ELEMENT_END)
                && strings[super::usize32(bytes, offset + 20)?] == "provider";
            if !(matches!(item.kind, super::STRING_POOL | super::RESOURCE_MAP)
                || omit_guard && injected)
            {
                out.push(bytes[offset..offset + item.size].to_vec());
            }
            offset += item.size;
        }
        Ok(out)
    }

    #[test]
    fn guard_provider_rejects_truncated_manifest_and_namespace_collision() {
        let original = class_manifest(true, false, true);
        assert!(super::inject_guard_provider(&original, "com.test.guard").is_err());
        assert!(
            super::inject_guard_provider(&original[..original.len() - 1], "com.test.guard")
                .is_err()
        );
        assert!(super::inject_guard_provider(&original, "com.test.A").is_err());
    }
}
