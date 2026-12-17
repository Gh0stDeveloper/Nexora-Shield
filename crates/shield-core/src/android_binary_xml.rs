//! Strict, bounded Android `ResXMLTree` reader for O.1.3 name-link auditing.
//! The guard submodule appends one narrowly verified provider; it is not a general resource relinker.
//! A malformed or unknown chunk fails closed rather than being treated as text.
use crate::{CoreError, Result};
#[path = "android_manifest_guard.rs"]
mod guard;
#[allow(unused_imports)] // legacy-name lane re-exports, exercised by tests
pub(crate) use guard::{
    inject_guard_provider, inject_guard_provider_named, runtime_manifest_application,
    runtime_manifest_component_factory, runtime_manifest_launcher_activities,
    runtime_manifest_version, set_app_component_factory_named, set_application_name,
    set_application_name_named, strip_manifest_hygiene_attributes,
};
pub use guard::{manifest_process_facts, ManifestProcessFacts};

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

/// Decode a UTF-8 pool entry's bytes. AAPT2 transcodes UTF-16
/// units into UTF-8 pools, so a supplementary-plane character
/// arrives as two CESU-8 surrogate halves (`ED A0..BF ..` +
/// `ED B0..BF ..`), which `str::from_utf8` rejects (measured:
/// Nexora Player `resources.arsc` global pool, emoji-prefixed
/// strings). Combine each surrogate pair into its scalar value
/// and decode the rest as strict UTF-8; a lone surrogate half is
/// rejected exactly like an unpaired UTF-16 surrogate.
fn decode_pool_utf8(bytes: &[u8]) -> Result<String> {
    let mut units: Vec<u16> = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while !rest.is_empty() {
        let first = rest[0];
        if first < 0x80 {
            units.push(u16::from(first));
            rest = &rest[1..];
            continue;
        }
        // Next scalar as (codepoint, width); overlong forms and
        // stray continuations fall through to the strict decoder
        // below via the error return.
        let (mut cp, width) = if (0xc2..0xe0).contains(&first) {
            (u32::from(first & 0x1f), 2_usize)
        } else if (0xe0..0xf0).contains(&first) {
            (u32::from(first & 0x0f), 3_usize)
        } else if (0xf0..0xf5).contains(&first) {
            (u32::from(first & 0x07), 4_usize)
        } else {
            return Err(reject("invalid UTF-8 string pool entry"));
        };
        if rest.len() < width {
            return Err(reject("invalid UTF-8 string pool entry"));
        }
        for byte in &rest[1..width] {
            if !(0x80..0xc0).contains(byte) {
                return Err(reject("invalid UTF-8 string pool entry"));
            }
            cp = (cp << 6) | u32::from(byte & 0x3f);
        }
        // Canonical ranges only: no overlong forms, nothing past
        // the Unicode ceiling.
        let minimum = match width {
            2 => 0x80,
            3 => 0x800,
            _ => 0x1_0000,
        };
        if cp < minimum || cp > 0x10_ffff {
            return Err(reject("invalid UTF-8 string pool entry"));
        }
        rest = &rest[width..];
        if (0xd800..0xdc00).contains(&cp) {
            // High surrogate: a CESU-8 low half must follow.
            let (low, low_width) = if rest.len() >= 3 && (0xe0..0xf0).contains(&rest[0]) {
                let mut low = u32::from(rest[0] & 0x0f);
                for byte in &rest[1..3] {
                    if !(0x80..0xc0).contains(byte) {
                        return Err(reject("unpaired UTF-16 surrogate"));
                    }
                    low = (low << 6) | u32::from(byte & 0x3f);
                }
                (low, 3_usize)
            } else {
                return Err(reject("unpaired UTF-16 surrogate"));
            };
            if !(0xdc00..0xe000).contains(&low) {
                return Err(reject("unpaired UTF-16 surrogate"));
            }
            rest = &rest[low_width..];
            units.push(u16::try_from(cp).unwrap_or(0));
            units.push(u16::try_from(low).unwrap_or(0));
        } else if (0xdc00..0xe000).contains(&cp) {
            return Err(reject("unpaired UTF-16 surrogate"));
        } else if cp < 0x10000 {
            units.push(u16::try_from(cp).unwrap_or(0));
        } else {
            match char::from_u32(cp) {
                Some(ch) => {
                    let mut pair = [0_u16; 2];
                    units.extend(ch.encode_utf16(&mut pair).iter().copied());
                }
                None => return Err(reject("invalid UTF-8 string pool entry")),
            }
        }
    }
    String::from_utf16(&units).map_err(|_| reject("unpaired UTF-16 surrogate"))
}

fn decode_pool_string(bytes: &[u8], at: usize, utf8: bool) -> Result<String> {
    let mut cursor = at;
    if utf8 {
        let utf16_units = utf8_length(bytes, &mut cursor)?;
        let length = utf8_length(bytes, &mut cursor)?;
        if length > MAX_STRING_UNITS || utf16_units > MAX_STRING_UNITS {
            return Err(reject("string exceeds character budget"));
        }
        let text = decode_pool_utf8(slice(bytes, cursor, length)?)?;
        cursor = cursor
            .checked_add(length)
            .ok_or_else(|| reject("length overflow"))?;
        if u8_at(bytes, cursor)? != 0 || text.encode_utf16().count() != utf16_units {
            return Err(reject(
                "UTF-8 entry has invalid terminator or UTF-16 length",
            ));
        }
        return Ok(text);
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
        .as_chunks::<2>()
        .0
        .iter()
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
            // AAPT2 emits text nodes whose typed value is fully
            // zeroed (TYPE_NULL): the string lives in the data
            // reference alone (measured: Nexora Player res/VZ.xml,
            // hundreds of CDATA chunks). The platform parser
            // tolerates it; only a non-null typed value must be a
            // well-formed ResTable_type.
            let mut null_typed = true;
            for off in 20..28 {
                if u8_at(data, at + off)? != 0 {
                    null_typed = false;
                    break;
                }
            }
            if !null_typed {
                typed_value(data, at + 20, count)?;
            }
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

/// Read just the `package` attribute of a compiled manifest, without
/// the minSdk contract `runtime_manifest_contract` enforces: the O.1.3
/// relinker needs the package to resolve relative class names even
/// for inputs the runtime lane would refuse on other grounds.
pub(crate) fn binary_xml_manifest_package(bytes: &[u8]) -> Result<String> {
    let strings = inspect_binary_xml(bytes)?;
    let mut offset = 8usize;
    while offset < bytes.len() {
        let item = chunk(bytes, offset)?;
        if item.kind == ELEMENT_START {
            let tag = &strings[usize32(bytes, offset + 20)?];
            if tag == "manifest" {
                let first = 16 + usize::from(u16_at(bytes, offset + 24)?);
                for n in 0..usize::from(u16_at(bytes, offset + 28)?) {
                    let at = offset + first + n * 20;
                    let name = &strings[usize32(bytes, at + 4)?];
                    if name == "package"
                        && u32_at(bytes, at)? == u32::MAX
                        && u8_at(bytes, at + 15)? == TYPE_STRING
                    {
                        let value = usize32(bytes, at + 16)?;
                        return strings
                            .get(value)
                            .cloned()
                            .ok_or_else(|| reject("invalid package identity"));
                    }
                }
                return Err(reject("missing package identity"));
            }
            return Err(reject("runtime manifest root is invalid"));
        }
        offset += item.size;
    }
    Err(reject("missing manifest element"))
}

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

/// Whether a compiled XML file is a manifest or a resource file: the
/// permitted class-reference positions differ (a manifest never names a
/// class in an element tag, a layout does exactly that for custom views).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XmlClassKind {
    Manifest,
    Resource,
}

/// One class reference found in compiled XML: the field that names the
/// class, the raw pool string as written, and the dotted fully-qualified
/// name it resolves to against the package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XmlClassReference {
    pub field: String,
    pub raw: String,
    pub resolved: String,
    /// True when the schema says this slot names a class (a component
    /// attribute, a layout tag, a `class` attribute). False for
    /// candidate slots (a meta-data value, CDATA text) that only count
    /// as class references when the value actually names a class.
    pub schema_class: bool,
}

const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

/// Component tags whose Android-namespaced attributes name classes.
const COMPONENT_TAGS: [&str; 7] = [
    "application",
    "activity",
    "activity-alias",
    "service",
    "receiver",
    "provider",
    "instrumentation",
];

/// Android-namespaced attributes of a component tag that name a class.
const COMPONENT_CLASS_ATTRS: [&str; 6] = [
    "name",
    "targetActivity",
    "parentActivityName",
    "backupAgent",
    "appComponentFactory",
    "manageSpaceActivity",
];

/// Resolve a manifest/resource class-name spelling to its dotted
/// fully-qualified form, using Android's `buildClassName` rule (the
/// same rule `packer::resolve_delegate_binary_name` applies for the
/// stub delegate): a descriptor is converted, a leading `'.'` is the
/// package plus the name, a name with no dot at all is the package
/// plus `'.'` plus the name, anything else is taken as written.
#[must_use]
pub(crate) fn resolve_xml_class_name(package: &str, raw: &str) -> String {
    if let Some(inner) = raw
        .strip_prefix('L')
        .and_then(|stripped| stripped.strip_suffix(';'))
    {
        inner.replace('/', ".")
    } else if raw.starts_with('.') {
        format!("{package}{raw}")
    } else if !raw.contains('.') {
        format!("{package}.{raw}")
    } else {
        raw.to_owned()
    }
}

/// Re-spell a renamed dotted class name in the same form `raw` used:
/// a descriptor stays a descriptor, a relative name stays relative
/// with the same prefix, a bare name stays bare, a dotted name stays
/// dotted. The rename itself preserves the package (the DEX renamer
/// only replaces the simple name), so a relative spelling always has
/// a relative spelling to go back to; if it somehow does not, the
/// dotted name is used instead of guessing a prefix.
#[must_use]
pub(crate) fn respell_xml_class_name(package: &str, raw: &str, new_dotted: &str) -> String {
    if raw.starts_with('L') && raw.ends_with(';') {
        format!("L{};", new_dotted.replace('.', "/"))
    } else if raw.starts_with('.') {
        match new_dotted.strip_prefix(&format!("{package}.")) {
            Some(rest) => format!(".{rest}"),
            None => new_dotted.to_owned(),
        }
    } else if !raw.contains('.') {
        new_dotted
            .rsplit('.')
            .next()
            .unwrap_or(new_dotted)
            .to_owned()
    } else {
        new_dotted.to_owned()
    }
}

/// One use of a string-pool index inside compiled XML: `field` names
/// the class-value slot (`None` for every other slot), and
/// `schema_class` says whether the schema guarantees the slot names
/// a class.
struct XmlStringUse {
    index: usize,
    field: Option<String>,
    schema_class: bool,
}

fn xml_use(index: u32, field: Option<String>, schema_class: bool) -> Result<XmlStringUse> {
    Ok(XmlStringUse {
        index: usize::try_from(index).map_err(|_| reject("XML string index overflow"))?,
        field,
        schema_class,
    })
}

/// Walk every chunk of compiled XML and classify each string-pool
/// reference. `targets` are the pool indices being renamed, so a
/// `rawValue` that disagrees with its typed value is refused exactly
/// when one of the two names a renamed class.
#[allow(clippy::too_many_lines)]
fn walk_xml_string_uses(
    bytes: &[u8],
    strings: &[String],
    pool_size: usize,
    kind: XmlClassKind,
    targets: &std::collections::BTreeSet<usize>,
) -> Result<Vec<XmlStringUse>> {
    let mut uses = Vec::new();
    let mut at = 8 + pool_size;
    while at < bytes.len() {
        let item = chunk(bytes, at)?;
        match item.kind {
            RESOURCE_MAP => {
                let count = (item.size - item.header) / 4;
                for idx in 0..count {
                    if u32_at(bytes, at + 8 + idx * 4)? != 0 {
                        uses.push(XmlStringUse {
                            index: idx,
                            field: None,
                            schema_class: false,
                        });
                    }
                }
            }
            ELEMENT_START => {
                let tag_idx = usize32(bytes, at + 20)?;
                let tag = strings
                    .get(tag_idx)
                    .ok_or_else(|| reject("invalid tag index"))?;
                uses.push(xml_use(u32_at(bytes, at + 12)?, None, false)?);
                uses.push(xml_use(u32_at(bytes, at + 16)?, None, false)?);
                if kind == XmlClassKind::Resource && tag.contains('.') {
                    uses.push(XmlStringUse {
                        index: tag_idx,
                        field: Some(format!("{tag} (element tag)")),
                        schema_class: true,
                    });
                } else {
                    uses.push(XmlStringUse {
                        index: tag_idx,
                        field: None,
                        schema_class: false,
                    });
                }
                let first = 16 + usize::from(u16_at(bytes, at + 24)?);
                let count = usize::from(u16_at(bytes, at + 28)?);
                // The meta-data key, for naming a `meta-data
                // android:value` field in the diff.
                let mut metadata_key: Option<String> = None;
                for n in 0..count {
                    let base = at + first + n * 20;
                    let ns = u32_at(bytes, base)?;
                    let name_idx = usize32(bytes, base + 4)?;
                    let name = strings
                        .get(name_idx)
                        .ok_or_else(|| reject("invalid attribute name"))?;
                    let android_ns = ns != u32::MAX
                        && strings
                            .get(usize::try_from(ns).map_err(|_| reject("namespace overflow"))?)
                            .is_some_and(|value| value == ANDROID_NS);
                    if tag == "meta-data"
                        && android_ns
                        && name == "name"
                        && u8_at(bytes, base + 15)? == TYPE_STRING
                    {
                        metadata_key = strings.get(usize32(bytes, base + 16)?).cloned();
                    }
                }
                for n in 0..count {
                    let base = at + first + n * 20;
                    let ns = u32_at(bytes, base)?;
                    let name_idx = usize32(bytes, base + 4)?;
                    let name = strings
                        .get(name_idx)
                        .ok_or_else(|| reject("invalid attribute name"))?;
                    let android_ns = ns != u32::MAX
                        && strings
                            .get(usize::try_from(ns).map_err(|_| reject("namespace overflow"))?)
                            .is_some_and(|value| value == ANDROID_NS);
                    uses.push(xml_use(ns, None, false)?);
                    uses.push(XmlStringUse {
                        index: name_idx,
                        field: None,
                        schema_class: false,
                    });
                    let raw = u32_at(bytes, base + 8)?;
                    let kind_byte = u8_at(bytes, base + 15)?;
                    if kind_byte == TYPE_STRING {
                        let data = usize32(bytes, base + 16)?;
                        if raw != u32::MAX
                            && usize::try_from(raw).map_err(|_| reject("raw index overflow"))?
                                != data
                            && (targets.contains(&data)
                                || targets.contains(
                                    &usize::try_from(raw)
                                        .map_err(|_| reject("raw index overflow"))?,
                                ))
                        {
                            return Err(reject(
                                "raw and typed class attribute references disagree",
                            ));
                        }
                        let schema = match kind {
                            XmlClassKind::Manifest => {
                                COMPONENT_TAGS.contains(&tag.as_str())
                                    && android_ns
                                    && COMPONENT_CLASS_ATTRS.contains(&name.as_str())
                            }
                            XmlClassKind::Resource => {
                                // `<locale android:name="es">` in an
                                // auto-derived locale-config names a
                                // BCP47 language tag, never a class;
                                // every other resource `android:name`
                                // slot (fragment, view, dialog, …)
                                // binds one.
                                //
                                // Phase F task 2 correction:
                                // `android:targetClass` (shortcut
                                // `<intent android:targetClass>`) and
                                // `android:configure` (appwidget
                                // provider's configuration activity)
                                // also name classes unambiguously —
                                // schema slots, so the relinker
                                // rewrites them and the resolution
                                // check covers them, instead of the
                                // relinker failing closed on the
                                // whole stage.
                                (android_ns
                                    && ((name == "name" && tag != "locale")
                                        || name == "targetClass"
                                        || name == "configure"))
                                    || (ns == u32::MAX && name == "class")
                            }
                        };
                        let candidate = tag == "meta-data" && name == "value";
                        let field = if schema {
                            Some(format!("{tag} android:{name}"))
                        } else if candidate {
                            Some(format!(
                                "meta-data android:value ({})",
                                metadata_key.as_deref().unwrap_or("?")
                            ))
                        } else {
                            None
                        };
                        uses.push(XmlStringUse {
                            index: data,
                            field,
                            schema_class: schema,
                        });
                    } else if raw != u32::MAX {
                        // A non-string raw value cannot be relinked.
                        uses.push(xml_use(raw, None, false)?);
                    }
                }
            }
            ELEMENT_END => {
                // The end tag names the same element as its start tag:
                // a custom-view tag is the same class reference here,
                // not a second, unrelated use of the string.
                uses.push(xml_use(u32_at(bytes, at + 12)?, None, false)?);
                uses.push(xml_use(u32_at(bytes, at + 16)?, None, false)?);
                let tag_idx = usize32(bytes, at + 20)?;
                let tag = strings
                    .get(tag_idx)
                    .ok_or_else(|| reject("invalid tag index"))?;
                if kind == XmlClassKind::Resource && tag.contains('.') {
                    uses.push(XmlStringUse {
                        index: tag_idx,
                        field: Some(format!("{tag} (element tag)")),
                        schema_class: true,
                    });
                } else {
                    uses.push(XmlStringUse {
                        index: tag_idx,
                        field: None,
                        schema_class: false,
                    });
                }
            }
            NS_START | NS_END => {
                for slot in [12, 16, 20] {
                    uses.push(xml_use(u32_at(bytes, at + slot)?, None, false)?);
                }
            }
            CDATA => {
                uses.push(xml_use(u32_at(bytes, at + 12)?, None, false)?);
                let data = usize32(bytes, at + 16)?;
                uses.push(XmlStringUse {
                    index: data,
                    field: Some("string value".to_owned()),
                    schema_class: false,
                });
                if u8_at(bytes, at + 23)? == TYPE_STRING {
                    let typed = usize32(bytes, at + 24)?;
                    if typed != data && (targets.contains(&data) || targets.contains(&typed)) {
                        return Err(reject("CDATA raw and typed references disagree"));
                    }
                }
            }
            _ => return Err(reject("unknown XML tree node type")),
        }
        at += item.size;
    }
    Ok(uses)
}

fn encode_utf8_len(out: &mut Vec<u8>, len: usize) -> Result<()> {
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

fn encode_utf16_len(out: &mut Vec<u8>, len: usize) -> Result<()> {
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

/// Rebuild the string pool with `replacements` applied (any length:
/// the pool is re-encoded, so a rename that grows or shrinks a name
/// no longer fails closed the way the old equal-length in-place
/// writer did). String indices, the resource map and every chunk
/// after the pool stay byte-identical; only the pool bytes and the
/// root size change. Styled pools are refused: their style spans
/// index into pool payload offsets the rebuild cannot preserve.
fn rebuild_pool(
    bytes: &[u8],
    strings: &[String],
    replacements: &std::collections::BTreeMap<usize, String>,
) -> Result<Vec<u8>> {
    let pool = chunk(bytes, 8)?;
    let flags = u32_at(bytes, 8 + 16)?;
    let utf8 = flags & UTF8_FLAG != 0;
    let count = strings.len();
    let mut data = Vec::new();
    let mut offsets = Vec::with_capacity(count);
    for (idx, value) in strings.iter().enumerate() {
        let value = replacements.get(&idx).unwrap_or(value);
        offsets.push(u32::try_from(data.len()).map_err(|_| reject("pool size overflow"))?);
        if utf8 {
            let units = value.encode_utf16().count();
            encode_utf8_len(&mut data, units)?;
            encode_utf8_len(&mut data, value.len())?;
            data.extend_from_slice(value.as_bytes());
            data.push(0);
        } else {
            let units: Vec<u16> = value.encode_utf16().collect();
            encode_utf16_len(&mut data, units.len())?;
            for unit in units {
                data.extend(unit.to_le_bytes());
            }
            data.extend_from_slice(&[0, 0]);
        }
    }
    let start = 28 + count * 4;
    // Pad the payload minimally so the rebuilt pool keeps the original
    // chunk's alignment modulo 4: real AAPT pools are 4-aligned, and a
    // rebuild that changes no string length must come out byte-identical
    // to the input pool (the fixture pools in the tests are not aligned,
    // and padding them to 4 would grow the file for no reason).
    let aligned = (start + data.len()) % 4;
    let wanted = pool.size % 4;
    let pad = (wanted + 4 - aligned) % 4;
    data.resize(data.len() + pad, 0);
    let mut pool_bytes = Vec::new();
    pool_bytes.extend(STRING_POOL.to_le_bytes());
    pool_bytes.extend(28u16.to_le_bytes());
    pool_bytes.extend(
        u32::try_from(start + data.len())
            .map_err(|_| reject("pool overflow"))?
            .to_le_bytes(),
    );
    pool_bytes.extend(
        u32::try_from(count)
            .map_err(|_| reject("pool overflow"))?
            .to_le_bytes(),
    );
    pool_bytes.extend(0u32.to_le_bytes());
    pool_bytes.extend(flags.to_le_bytes());
    pool_bytes.extend(
        u32::try_from(start)
            .map_err(|_| reject("pool overflow"))?
            .to_le_bytes(),
    );
    pool_bytes.extend(0u32.to_le_bytes());
    for offset in offsets {
        pool_bytes.extend(offset.to_le_bytes());
    }
    pool_bytes.extend(data);
    let mut output = bytes[..8].to_vec();
    output.extend_from_slice(&pool_bytes);
    output.extend_from_slice(&bytes[8 + pool.size..]);
    let size = u32::try_from(output.len()).map_err(|_| reject("XML size overflow"))?;
    output[4..8].copy_from_slice(&size.to_le_bytes());
    Ok(output)
}

/// Collect every class reference in compiled XML: schema slots
/// (component attributes, layout tags, `class` attributes) and
/// candidate slots (meta-data values, CDATA text) with their raw and
/// resolved spellings. A candidate is listed even when its value is
/// not a renamed class — the caller decides whether it binds one.
pub(crate) fn binary_xml_class_references(
    bytes: &[u8],
    package: &str,
    kind: XmlClassKind,
) -> Result<Vec<XmlClassReference>> {
    let strings = inspect_binary_xml(bytes)?;
    let pool = chunk(bytes, 8)?;
    let uses = walk_xml_string_uses(
        bytes,
        &strings,
        pool.size,
        kind,
        &std::collections::BTreeSet::new(),
    )?;
    let mut out: Vec<XmlClassReference> = Vec::new();
    for use_ in uses {
        if let Some(field) = use_.field {
            let raw = strings
                .get(use_.index)
                .ok_or_else(|| reject("invalid class reference index"))?
                .clone();
            let reference = XmlClassReference {
                resolved: resolve_xml_class_name(package, &raw),
                field,
                raw,
                schema_class: use_.schema_class,
            };
            if !out.contains(&reference) {
                out.push(reference);
            }
        }
    }
    Ok(out)
}

/// Rewrite class names in compiled XML through a pool rebuild, given
/// a resolver from a raw pool string to its replacement (or `None`
/// when the string is not a renamed class). Every occurrence of a
/// renamed string must sit in a class-value slot (schema or
/// candidate); any other occurrence — a label, a comment, a resource
/// id, an attribute name, a namespace URI — fails closed instead of
/// silently rewriting a string the framework reads as something else.
/// A renamed string no node references at all is an unreferenced
/// class alias and fails closed the same way.
/// Returns the rewritten bytes and the applied changes as
/// `(field, old, new)` triples, in file order.
///
/// A compiled-XML rewrite: the new bytes plus the `(field, old, new)`
/// class-reference changes it made.
type BinaryXmlRewrite = (Vec<u8>, Vec<(String, String, String)>);

/// # Errors
///
/// Refuses styled pools, shared pool entries used outside a
/// class-value slot, replacements colliding with an existing pool
/// string, and any post-rewrite verification failure.
fn rewrite_binary_xml_resolved(
    bytes: &[u8],
    kind: XmlClassKind,
    resolver: &dyn Fn(&str) -> Option<String>,
) -> Result<BinaryXmlRewrite> {
    let strings = inspect_binary_xml(bytes)?;
    let pool = chunk(bytes, 8)?;
    if usize32(bytes, 8 + 12)? != 0 {
        return Err(reject(
            "styled string pools need explicit style-span reference verification",
        ));
    }
    let mut replacements = std::collections::BTreeMap::new();
    for (idx, value) in strings.iter().enumerate() {
        if let Some(new) = resolver(value) {
            if strings
                .iter()
                .enumerate()
                .any(|(other, existing)| other != idx && existing == &new)
            {
                return Err(reject("replacement collides with an existing XML string"));
            }
            replacements.insert(idx, new);
        }
    }
    if replacements.is_empty() {
        return Ok((bytes.to_vec(), Vec::new()));
    }
    let targets: std::collections::BTreeSet<usize> = replacements.keys().copied().collect();
    let uses = walk_xml_string_uses(bytes, &strings, pool.size, kind, &targets)?;
    for use_ in &uses {
        if targets.contains(&use_.index) && use_.field.is_none() {
            return Err(reject(
                "class alias has ambiguous or unsupported XML string references",
            ));
        }
    }
    // A renamed string no XML node references at all is an
    // unreferenced class alias: relinking it would silently rewrite a
    // pool name nothing binds (and the post-rewrite guard would only
    // ever see the new name), so it fails closed like the ARSC
    // relinker refuses an unreferenced global pool alias. Only a
    // target with at least one class-value use (a schema slot or a
    // candidate such as a meta-data value or CDATA text) may rewrite.
    for target in &targets {
        if !uses
            .iter()
            .any(|use_| use_.index == *target && use_.field.is_some())
        {
            return Err(reject("unreferenced class alias cannot be safely linked"));
        }
    }
    let mut changes: Vec<(String, String, String)> = Vec::new();
    for use_ in &uses {
        if let (Some(field), Some(new)) = (&use_.field, replacements.get(&use_.index)) {
            let change = (field.clone(), strings[use_.index].clone(), new.clone());
            if !changes.contains(&change) {
                changes.push(change);
            }
        }
    }
    let output = rebuild_pool(bytes, &strings, &replacements)?;
    let verified = inspect_binary_xml(&output)?;
    for (idx, previous) in strings.iter().enumerate() {
        let expected = replacements.get(&idx).unwrap_or(previous);
        if verified.get(idx) != Some(expected) {
            return Err(reject("post-rewrite string pool mismatch"));
        }
    }
    let new_pool = chunk(&output, 8)?;
    if output[8 + new_pool.size..] != bytes[8 + pool.size..] {
        return Err(reject("rewrite changed bytes outside the string pool"));
    }
    Ok((output, changes))
}

/// Rewrite class names in compiled XML (manifest or resource) from a
/// dotted rename map (`com.example.Old` → `com.example.New`),
/// resolving relative spellings against `package` and keeping each
/// name's original spelling form. Returns the rewritten bytes and the
/// applied changes as `(field, old, new)` triples, in file order.
pub(crate) fn rewrite_binary_xml_classes(
    bytes: &[u8],
    package: &str,
    renames: &std::collections::BTreeMap<String, String>,
    kind: XmlClassKind,
) -> Result<BinaryXmlRewrite> {
    rewrite_binary_xml_resolved(bytes, kind, &|raw| {
        let resolved = resolve_xml_class_name(package, raw);
        renames
            .get(&resolved)
            .map(|new| respell_xml_class_name(package, raw, new))
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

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

    /// Measured on Nexora Player `res/VZ.xml`: AAPT2 emits CDATA
    /// text nodes whose typed value is fully zeroed (`TYPE_NULL`);
    /// the string lives in the data reference alone.
    #[test]
    fn cdata_zeroed_typed_value_is_accepted() {
        fn with_cdata(typed: [u8; 8]) -> Vec<u8> {
            let base = sample(false, "text");
            let mut payload = Vec::new();
            payload.extend(le32(0));
            payload.extend(le32(u32::MAX));
            payload.extend(le32(0));
            payload.extend(typed);
            let cdata = chunk(0x0104, 16, &payload);
            // Splice the CDATA chunk before the final END chunk and
            // fix the root size.
            let mut out = base[..base.len() - 24].to_vec();
            out.extend(cdata);
            out.extend_from_slice(&base[base.len() - 24..]);
            let size = u32::try_from(out.len()).unwrap_or(u32::MAX);
            out[4..8].copy_from_slice(&size.to_le_bytes());
            out
        }
        inspect_binary_xml(&with_cdata([0; 8])).expect("zeroed CDATA typed value accepted");
        inspect_binary_xml(&with_cdata([8, 0, 0, 3, 0, 0, 0, 0]))
            .expect("well-formed CDATA typed value accepted");
        assert!(
            inspect_binary_xml(&with_cdata([8, 0, 1, 3, 0, 0, 0, 0])).is_err(),
            "malformed non-null CDATA typed value must be rejected"
        );
    }

    /// Measured on Nexora Player `resources.arsc`: AAPT2 writes
    /// supplementary-plane characters into UTF-8 pools as CESU-8
    /// surrogate halves (U+1F600 as `ED A0 BD ED B8 80`).
    #[test]
    fn utf8_pool_cesu8_surrogate_pair_decodes() {
        fn pool(entry: &[u8]) -> Vec<u8> {
            let mut payload = Vec::new();
            payload.extend(le32(1));
            payload.extend(le32(0));
            payload.extend(le32(0x100));
            payload.extend(le32(32));
            payload.extend(le32(0));
            payload.extend(le32(0));
            payload.extend(entry);
            chunk(1, 28, &payload)
        }
        let pair = pool(&[2, 6, 0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80, 0]);
        assert_eq!(
            super::inspect_string_pool(&pair).expect("CESU-8 pair decodes"),
            ["\u{1f600}"]
        );
        let lone = pool(&[1, 3, 0xed, 0xa0, 0xbd, 0]);
        assert!(
            super::inspect_string_pool(&lone).is_err(),
            "lone surrogate half must be rejected"
        );
        let bad = pool(&[1, 2, 0xed, 0x28, 0]);
        assert!(
            super::inspect_string_pool(&bad).is_err(),
            "invalid continuation must be rejected"
        );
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
            let written = super::rewrite_binary_xml_resolved(
                &original,
                super::XmlClassKind::Manifest,
                &|raw| aliases.get(raw).cloned(),
            )
            .map(|(output, _)| output)
            .unwrap_or_default();
            assert_eq!(written.len(), original.len());
            let before = inspect_binary_xml(&original).unwrap_or_default();
            let after = inspect_binary_xml(&written).unwrap_or_default();
            assert_eq!(before.get(4).map(String::as_str), Some("com.test.A"));
            assert_eq!(after.get(4).map(String::as_str), Some("com.test.Z"));
            assert_eq!(after.get(..4), before.get(..4));
            assert_eq!(
                super::rewrite_binary_xml_resolved(
                    &original,
                    super::XmlClassKind::Manifest,
                    &|_| None::<String>,
                )
                .map(|(output, _)| output)
                .unwrap_or_default(),
                original
            );
        }
    }

    #[test]
    fn o13_manifest_refuses_shared_and_wrong_namespace_but_accepts_length_changes() {
        // Round 7 (R4): the pool is re-encoded, so a rename that grows
        // or shrinks a class name is now a supported rewrite, not a
        // refusal — only the ambiguous contexts still fail closed.
        let aliases =
            std::collections::BTreeMap::from([("com.test.A".to_owned(), "com.test.Z".to_owned())]);
        for utf8 in [true, false] {
            for (shared, namespace) in [(true, true), (false, false)] {
                assert!(super::rewrite_binary_xml_resolved(
                    &class_manifest(utf8, shared, namespace),
                    super::XmlClassKind::Manifest,
                    &|raw| aliases.get(raw).cloned(),
                )
                .is_err());
            }
            let longer = std::collections::BTreeMap::from([(
                "com.test.A".to_owned(),
                "com.test.Longer".to_owned(),
            )]);
            let (written, _) = super::rewrite_binary_xml_resolved(
                &class_manifest(utf8, false, true),
                super::XmlClassKind::Manifest,
                &|raw| longer.get(raw).cloned(),
            )
            .expect("a longer class name rewrites through the pool rebuild");
            let after = inspect_binary_xml(&written).unwrap_or_default();
            assert_eq!(after.get(4).map(String::as_str), Some("com.test.Longer"));
            // Every chunk after the pool is byte-identical.
            let before_pool =
                super::chunk(&class_manifest(utf8, false, true), 8).map_or(0, |item| item.size);
            let after_pool = super::chunk(&written, 8).map_or(0, |item| item.size);
            let original = class_manifest(utf8, false, true);
            assert_eq!(
                &written[8 + after_pool..],
                &original[8 + before_pool..],
                "only the string pool may change"
            );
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
            assert!(super::rewrite_binary_xml_resolved(
                &manifest,
                super::XmlClassKind::Manifest,
                &|raw| aliases.get(raw).cloned(),
            )
            .is_err());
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
    /// Round 7 (R4) test builder: a compiled XML tree from pool strings
    /// (by index) and a node list. Attribute namespaces are pool indices
    /// (`u32::MAX` for none); every string attribute is `TYPE_STRING`.
    struct TestAttr {
        ns: u32,
        name: u32,
        value: u32,
    }

    enum TestNode {
        Start { tag: u32, attrs: Vec<TestAttr> },
        End { tag: u32 },
        CData { value: u32 },
    }

    fn build_tree(utf8: bool, values: &[&str], nodes: &[TestNode]) -> Vec<u8> {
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
        let mut body = Vec::new();
        for node in nodes {
            match node {
                TestNode::Start { tag, attrs } => {
                    let mut open = Vec::new();
                    open.extend(le32(1));
                    open.extend(le32(u32::MAX));
                    open.extend(le32(u32::MAX));
                    open.extend(le32(*tag));
                    open.extend(le16(20));
                    open.extend(le16(20));
                    open.extend(le16(u16::try_from(attrs.len()).unwrap_or(0)));
                    open.extend(le16(0));
                    open.extend(le16(0));
                    open.extend(le16(0));
                    for attr in attrs {
                        open.extend(le32(attr.ns));
                        open.extend(le32(attr.name));
                        open.extend(le32(attr.value));
                        open.extend(le16(8));
                        open.push(0);
                        open.push(3);
                        open.extend(le32(attr.value));
                    }
                    body.extend(chunk(0x0102, 16, &open));
                }
                TestNode::End { tag } => {
                    let mut close = Vec::new();
                    close.extend(le32(2));
                    close.extend(le32(u32::MAX));
                    close.extend(le32(u32::MAX));
                    close.extend(le32(*tag));
                    body.extend(chunk(0x0103, 16, &close));
                }
                TestNode::CData { value } => {
                    let mut cdata = Vec::new();
                    cdata.extend(le32(0));
                    cdata.extend(le32(u32::MAX));
                    cdata.extend(le32(*value));
                    cdata.extend(le16(8));
                    cdata.push(0);
                    cdata.push(3);
                    cdata.extend(le32(*value));
                    body.extend(chunk(0x0104, 16, &cdata));
                }
            }
        }
        let mut output = Vec::new();
        output.extend(le16(3));
        output.extend(le16(8));
        output.extend(le32(
            u32::try_from(8 + pool.len() + body.len()).unwrap_or(0),
        ));
        output.extend(pool);
        output.extend(body);
        output
    }

    /// Round 7 (R4): a manifest with a relative Application, an
    /// activity, a relative sub-package activity, a service, a
    /// receiver, a provider and a delegate meta-data record — every
    /// component field renamed, some to much shorter names.
    #[allow(clippy::too_many_lines)]
    #[test]
    fn r7_manifest_rewrites_every_component_field_and_relative_names() {
        let values = [
            "manifest",
            "application",
            "name",
            "http://schemas.android.com/apk/res/android",
            ".App",
            "activity",
            ".MainActivity",
            ".ui.DetailActivity",
            "service",
            "com.test.SyncService",
            "receiver",
            ".BootReceiver",
            "provider",
            "com.test.DataProvider",
            "meta-data",
            "dev.nexora.shield.delegateApplication",
            "com.test.App",
            "value",
        ];
        let android = 3;
        let attr = |name: u32, value: u32| TestAttr {
            ns: android,
            name,
            value,
        };
        let nodes = [
            TestNode::Start {
                tag: 0,
                attrs: vec![],
            },
            TestNode::Start {
                tag: 1,
                attrs: vec![attr(2, 4)],
            },
            TestNode::Start {
                tag: 5,
                attrs: vec![attr(2, 6)],
            },
            TestNode::End { tag: 5 },
            TestNode::Start {
                tag: 5,
                attrs: vec![attr(2, 7)],
            },
            TestNode::End { tag: 5 },
            TestNode::Start {
                tag: 8,
                attrs: vec![attr(2, 9)],
            },
            TestNode::End { tag: 8 },
            TestNode::Start {
                tag: 10,
                attrs: vec![attr(2, 11)],
            },
            TestNode::End { tag: 10 },
            TestNode::Start {
                tag: 12,
                attrs: vec![attr(2, 13)],
            },
            TestNode::End { tag: 12 },
            TestNode::Start {
                tag: 14,
                attrs: vec![attr(2, 15), attr(17, 16)],
            },
            TestNode::End { tag: 14 },
            TestNode::End { tag: 1 },
            TestNode::End { tag: 0 },
        ];
        let renames = std::collections::BTreeMap::from([
            ("com.test.App".to_owned(), "com.test.Z".to_owned()),
            ("com.test.MainActivity".to_owned(), "com.test.M".to_owned()),
            (
                "com.test.ui.DetailActivity".to_owned(),
                "com.test.ui.D".to_owned(),
            ),
            ("com.test.SyncService".to_owned(), "com.test.S".to_owned()),
            ("com.test.BootReceiver".to_owned(), "com.test.B".to_owned()),
            ("com.test.DataProvider".to_owned(), "com.test.D".to_owned()),
        ]);
        for utf8 in [true, false] {
            let original = build_tree(utf8, &values, &nodes);
            let (written, changes) = super::rewrite_binary_xml_classes(
                &original,
                "com.test",
                &renames,
                super::XmlClassKind::Manifest,
            )
            .expect("manifest class rewrite");
            let after = inspect_binary_xml(&written).unwrap_or_default();
            assert_eq!(after[4], ".Z", "relative Application renames in place");
            assert_eq!(after[6], ".M");
            assert_eq!(
                after[7], ".ui.D",
                "relative sub-package name keeps its prefix"
            );
            assert_eq!(after[9], "com.test.S");
            assert_eq!(after[11], ".B");
            assert_eq!(after[13], "com.test.D");
            assert_eq!(
                after[16], "com.test.Z",
                "the delegate meta-data value follows the rename"
            );
            assert_eq!(changes.len(), 7, "one change per field, got {changes:?}");
            assert!(
                changes
                    .iter()
                    .any(|(field, old, new)| field.contains("application")
                        && old == ".App"
                        && new == ".Z"),
                "diff names the Application field: {changes:?}"
            );
            assert!(
                changes
                    .iter()
                    .any(|(field, _, _)| field.contains("meta-data")
                        && field.contains("delegateApplication")),
                "diff names the delegate meta-data field: {changes:?}"
            );
            // Only the pool changed: every chunk after it is identical.
            let before_pool = super::chunk(&original, 8).map_or(0, |item| item.size);
            let after_pool = super::chunk(&written, 8).map_or(0, |item| item.size);
            assert_eq!(&written[8 + after_pool..], &original[8 + before_pool..]);
            // The reference collector sees the rewritten names.
            let refs = super::binary_xml_class_references(
                &written,
                "com.test",
                super::XmlClassKind::Manifest,
            )
            .expect("references collect");
            assert!(
                refs.iter()
                    .any(|r| r.resolved == "com.test.Z" && r.field.contains("application")),
                "references resolve the renamed Application: {refs:?}"
            );
            assert!(
                refs.iter().all(|r| !r.resolved.contains("MainActivity")),
                "no stale class name survives: {refs:?}"
            );
        }
    }

    /// Phase F, task 2: an `activity-alias`'s `android:targetActivity`
    /// follows a rename of the target activity, while the alias's
    /// own `android:name` (an identifier, not a class) is untouched.
    /// The VPN ships six such aliases targeting `MainActivity`.
    #[test]
    fn f2_activity_alias_target_activity_rewrites_alias_name_untouched() {
        let values = [
            "manifest",                                   // 0
            "application",                                // 1
            "name",                                       // 2
            "http://schemas.android.com/apk/res/android", // 3
            "activity-alias",                             // 4
            "targetActivity",                             // 5
            ".LauncherX",                                 // 6
            ".MainActivity",                              // 7
        ];
        let android = 3;
        let attr = |name: u32, value: u32| TestAttr {
            ns: android,
            name,
            value,
        };
        let nodes = [
            TestNode::Start {
                tag: 0,
                attrs: vec![],
            },
            TestNode::Start {
                tag: 4,
                attrs: vec![attr(2, 6), attr(5, 7)],
            },
            TestNode::End { tag: 4 },
            TestNode::End { tag: 0 },
        ];
        let renames = std::collections::BTreeMap::from([(
            "com.test.MainActivity".to_owned(),
            "com.test.M".to_owned(),
        )]);
        for utf8 in [true, false] {
            let original = build_tree(utf8, &values, &nodes);
            let (written, changes) = super::rewrite_binary_xml_classes(
                &original,
                "com.test",
                &renames,
                super::XmlClassKind::Manifest,
            )
            .expect("alias targetActivity rewrite");
            let after = inspect_binary_xml(&written).unwrap_or_default();
            assert_eq!(after[7], ".M", "targetActivity follows the rename");
            assert_eq!(
                after[6], ".LauncherX",
                "the alias name is an identifier, not a class: untouched"
            );
            assert!(
                changes.iter().any(|(field, old, new)| {
                    field == "activity-alias android:targetActivity"
                        && old == ".MainActivity"
                        && new == ".M"
                }),
                "diff names the targetActivity field: {changes:?}"
            );
            let refs = super::binary_xml_class_references(
                &written,
                "com.test",
                super::XmlClassKind::Manifest,
            )
            .expect("references collect");
            assert!(
                refs.iter().any(|r| r.resolved == "com.test.M"
                    && r.field == "activity-alias android:targetActivity"),
                "rewritten targetActivity resolves to the renamed class: {refs:?}"
            );
            assert!(
                refs.iter().any(|r| r.resolved == "com.test.LauncherX"
                    && r.field == "activity-alias android:name"),
                "alias name reference still collected: {refs:?}"
            );
        }
    }

    /// Round 7 (R4): a layout names classes as a custom-view tag, a
    /// fragment `android:name` and a `<view class="...">` attribute;
    /// an `android:onClick` method name and a framework widget tag
    /// survive untouched.
    #[test]
    fn r7_resource_layout_rewrites_custom_view_fragment_and_class_attr() {
        let values = [
            "LinearLayout",                               // 0
            "com.test.MyView",                            // 1
            "fragment",                                   // 2
            "http://schemas.android.com/apk/res/android", // 3
            "name",                                       // 4
            "com.test.MyFragment",                        // 5
            "view",                                       // 6
            "class",                                      // 7
            "TextView",                                   // 8
            "onClick",                                    // 9
            "submit",                                     // 10
        ];
        let android = 3;
        let nodes = [
            TestNode::Start {
                tag: 0,
                attrs: vec![],
            },
            TestNode::Start {
                tag: 1,
                attrs: vec![],
            },
            TestNode::End { tag: 1 },
            TestNode::Start {
                tag: 2,
                attrs: vec![TestAttr {
                    ns: android,
                    name: 4,
                    value: 5,
                }],
            },
            TestNode::End { tag: 2 },
            TestNode::Start {
                tag: 6,
                attrs: vec![TestAttr {
                    ns: u32::MAX,
                    name: 7,
                    value: 1,
                }],
            },
            TestNode::End { tag: 6 },
            TestNode::Start {
                tag: 8,
                attrs: vec![TestAttr {
                    ns: android,
                    name: 9,
                    value: 10,
                }],
            },
            TestNode::End { tag: 8 },
            TestNode::End { tag: 0 },
        ];
        let renames = std::collections::BTreeMap::from([
            ("com.test.MyView".to_owned(), "com.test.V".to_owned()),
            ("com.test.MyFragment".to_owned(), "com.test.F".to_owned()),
        ]);
        for utf8 in [true, false] {
            let original = build_tree(utf8, &values, &nodes);
            let (written, changes) = super::rewrite_binary_xml_classes(
                &original,
                "com.test",
                &renames,
                super::XmlClassKind::Resource,
            )
            .expect("layout class rewrite");
            let after = inspect_binary_xml(&written).unwrap_or_default();
            assert_eq!(after[1], "com.test.V");
            assert_eq!(after[5], "com.test.F");
            assert_eq!(
                after[10], "submit",
                "the onClick method name is not a class"
            );
            assert_eq!(after[0], "LinearLayout");
            assert_eq!(
                changes.len(),
                3,
                "tag + fragment + class attr, got {changes:?}"
            );
            assert!(
                changes
                    .iter()
                    .any(|(field, _, _)| field.contains("element tag")),
                "diff names the custom-view tag: {changes:?}"
            );
            let before_pool = super::chunk(&original, 8).map_or(0, |item| item.size);
            let after_pool = super::chunk(&written, 8).map_or(0, |item| item.size);
            assert_eq!(&written[8 + after_pool..], &original[8 + before_pool..]);
        }
    }

    /// Round 7 (R4): a `strings.xml` CDATA value that names a class
    /// rewrites; a plain text value does not.
    #[test]
    fn r7_resource_strings_cdata_class_value_rewrites() {
        let values = [
            "resources",  // 0
            "string",     // 1
            "name",       // 2
            "cls",        // 3
            "com.test.A", // 4
            "greeting",   // 5
            "hello",      // 6
        ];
        let nodes = [
            TestNode::Start {
                tag: 0,
                attrs: vec![],
            },
            TestNode::Start {
                tag: 1,
                attrs: vec![TestAttr {
                    ns: u32::MAX,
                    name: 2,
                    value: 3,
                }],
            },
            TestNode::CData { value: 4 },
            TestNode::End { tag: 1 },
            TestNode::Start {
                tag: 1,
                attrs: vec![TestAttr {
                    ns: u32::MAX,
                    name: 2,
                    value: 5,
                }],
            },
            TestNode::CData { value: 6 },
            TestNode::End { tag: 1 },
            TestNode::End { tag: 0 },
        ];
        let renames =
            std::collections::BTreeMap::from([("com.test.A".to_owned(), "com.test.Z".to_owned())]);
        let original = build_tree(false, &values, &nodes);
        let (written, changes) = super::rewrite_binary_xml_classes(
            &original,
            "com.test",
            &renames,
            super::XmlClassKind::Resource,
        )
        .expect("strings.xml class rewrite");
        let after = inspect_binary_xml(&written).unwrap_or_default();
        assert_eq!(after[4], "com.test.Z");
        assert_eq!(after[6], "hello");
        assert_eq!(
            changes.len(),
            1,
            "only the class-valued CDATA, got {changes:?}"
        );
    }

    /// Round 7 (R4): a class name reused as a free-text label is a
    /// shared pool entry outside any class-value slot — the rewrite
    /// fails closed instead of changing the label.
    #[test]
    fn r7_manifest_refuses_class_name_reused_as_label() {
        let values = [
            "manifest",
            "application",
            "name",
            "http://schemas.android.com/apk/res/android",
            "com.test.App",
            "label",
        ];
        let nodes = [
            TestNode::Start {
                tag: 0,
                attrs: vec![],
            },
            TestNode::Start {
                tag: 1,
                attrs: vec![
                    TestAttr {
                        ns: 3,
                        name: 2,
                        value: 4,
                    },
                    TestAttr {
                        ns: 3,
                        name: 5,
                        value: 4,
                    },
                ],
            },
            TestNode::End { tag: 1 },
            TestNode::End { tag: 0 },
        ];
        let renames = std::collections::BTreeMap::from([(
            "com.test.App".to_owned(),
            "com.test.Z".to_owned(),
        )]);
        let original = build_tree(false, &values, &nodes);
        assert!(super::rewrite_binary_xml_classes(
            &original,
            "com.test",
            &renames,
            super::XmlClassKind::Manifest,
        )
        .is_err());
    }

    /// Round 4 (CI fix, preflight step 16): a renamed class name that
    /// sits in the string pool but is referenced by no XML node at all
    /// — the `binary-valid-class-alias` / `binary-valid-relative-alias`
    /// fixtures — is an unreferenced class alias and fails closed
    /// instead of silently rewriting the pool entry with no recorded
    /// change. A pool string that names no renamed class still passes
    /// through byte-identical, as the safe-input fixture requires.
    #[test]
    fn o13_manifest_refuses_unreferenced_class_alias() {
        let renames =
            std::collections::BTreeMap::from([("com.test.A".to_owned(), "com.test.Z".to_owned())]);
        for utf8 in [true, false] {
            for alias in ["com.test.A", ".A"] {
                let original = build_tree(
                    utf8,
                    &["manifest", alias],
                    &[
                        TestNode::Start {
                            tag: 0,
                            attrs: vec![],
                        },
                        TestNode::End { tag: 0 },
                    ],
                );
                assert!(
                    super::rewrite_binary_xml_classes(
                        &original,
                        "com.test",
                        &renames,
                        super::XmlClassKind::Manifest,
                    )
                    .is_err(),
                    "unreferenced alias {alias} must fail closed (utf8={utf8})"
                );
            }
            let safe = build_tree(
                utf8,
                &["manifest", "other_unrelated"],
                &[
                    TestNode::Start {
                        tag: 0,
                        attrs: vec![],
                    },
                    TestNode::End { tag: 0 },
                ],
            );
            let (written, changes) = super::rewrite_binary_xml_classes(
                &safe,
                "com.test",
                &renames,
                super::XmlClassKind::Manifest,
            )
            .expect("an unreferenced non-class string passes through");
            assert_eq!(written, safe, "safe input is preserved byte-identical");
            assert_eq!(changes, []);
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
