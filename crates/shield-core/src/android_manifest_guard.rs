//! Append a private startup provider without re-linking existing Android contracts.
use super::{
    chunk, inspect_binary_xml, reject, u16_at, u32_at, u8_at, usize32, Result, ELEMENT_END,
    ELEMENT_START, MAX_POOL_STRINGS, RESOURCE_MAP, STRING_POOL, TYPE_STRING,
};
use crate::packer::STUB_APPLICATION_CLASS;

const PROVIDER: &str = "dev.nexora.shield.NexoraProvider";
const ANDROID: &str = "http://schemas.android.com/apk/res/android";
/// Android resource id of `android:name` (`android.R.attr.name`).
const ATTR_NAME_ID: u32 = 0x0101_0003;

pub(crate) fn inject_guard_provider(bytes: &[u8], authority: &str) -> Result<Vec<u8>> {
    let mut strings = inspect_binary_xml(bytes)?;
    if strings.iter().any(|s| s == PROVIDER || s == authority) {
        return Err(reject("guard provider namespace collision"));
    }
    let original_count = strings.len();
    let mut chunks = Vec::new();
    let mut offset = 8;
    let mut map = Vec::new();
    while offset < bytes.len() {
        let item = chunk(bytes, offset)?;
        if item.kind == RESOURCE_MAP {
            if !map.is_empty() {
                return Err(reject("multiple resource maps"));
            }
            map = (offset + 8..offset + item.size)
                .step_by(4)
                .map(|at| u32_at(bytes, at))
                .collect::<Result<Vec<_>>>()?;
        }
        if item.kind == STRING_POOL && (u32_at(bytes, offset + 12)? != 0 || item.header != 28) {
            return Err(reject("styled/extended manifest pool unsupported"));
        }
        chunks.push((offset, item));
        offset += item.size;
    }
    if map.len() > original_count {
        return Err(reject("oversized resource map"));
    }
    map.resize(original_count, 0);
    let tag = append(&mut strings, "provider")?;
    let namespace = if let Some(index) = strings.iter().position(|value| value == ANDROID) {
        u32::try_from(index).map_err(|_| reject("namespace index overflow"))?
    } else {
        append(&mut strings, ANDROID)?
    };
    let class = append(&mut strings, PROVIDER)?;
    let authority = append(&mut strings, authority)?;
    // New attribute-name slots prevent changing any existing resource-map binding.
    let attrs = [
        ("name", 0x0101_0003, TYPE_STRING, class),
        ("exported", 0x0101_0010, 0x12, 0),
        ("authorities", 0x0101_0018, TYPE_STRING, authority),
        ("initOrder", 0x0101_001a, 0x10, 0x7fff_ffff),
    ];
    let mut attributes = Vec::new();
    for (name, id, kind, value) in attrs {
        let index = append(&mut strings, name)?;
        map.resize(strings.len(), 0);
        map[index as usize] = id;
        attributes.push((index, kind, value));
    }
    let provider = provider_node(tag, namespace, &attributes)?;
    let mut output = bytes[..8].to_vec();
    output.extend(encode_pool(&strings)?);
    output.extend(encode_map(&map)?);
    let mut stack = Vec::new();
    let mut applications = 0;
    let mut inserted = 0;
    for (at, item) in chunks {
        if matches!(item.kind, STRING_POOL | RESOURCE_MAP) {
            continue;
        }
        if item.kind == ELEMENT_START {
            let name = &strings[usize32(bytes, at + 20)?];
            if name == "application" && stack.len() == 1 {
                applications += 1;
            }
            audit_process_contract(bytes, at, &strings)?;
            stack.push(name.as_str());
        } else if item.kind == ELEMENT_END {
            let name = &strings[usize32(bytes, at + 20)?];
            if stack.pop() != Some(name.as_str()) {
                return Err(reject("manifest hierarchy mismatch"));
            }
            if name == "application" && stack.len() == 1 {
                output.extend_from_slice(&provider);
                inserted += 1;
            }
        }
        output.extend_from_slice(&bytes[at..at + item.size]);
    }
    if applications != 1 || inserted != 1 || !stack.is_empty() {
        return Err(reject("ambiguous application element"));
    }
    let size = u32::try_from(output.len()).map_err(|_| reject("manifest size overflow"))?;
    output[4..8].copy_from_slice(&size.to_le_bytes());
    let result = inspect_binary_xml(&output)?;
    if result[..original_count] != strings[..original_count] {
        return Err(reject("manifest string identity changed"));
    }
    Ok(output)
}

/// Read the `<application>` element's `android:name` attribute, if any.
///
/// Returns the raw manifest string (for example `".App"` or
/// `"com.example.App"`); the caller converts a relative name with the
/// package. `None` means the app uses the default `Application`.
/// A manifest with no (or no exactly-one) `<application>` element, or a
/// non-string `android:name`, fails closed.
///
/// # Errors
///
/// Rejects malformed binary XML, ambiguous `<application>` elements and
/// non-string application names.
pub(crate) fn runtime_manifest_application(bytes: &[u8]) -> Result<Option<String>> {
    let strings = inspect_binary_xml(bytes)?;
    let android = strings
        .iter()
        .position(|value| value == ANDROID)
        .ok_or_else(|| reject("missing android namespace"))?;
    let mut offset = 8usize;
    let mut stack: Vec<&str> = Vec::new();
    let mut applications = 0usize;
    let mut found = None;
    while offset < bytes.len() {
        let item = chunk(bytes, offset)?;
        if item.kind == ELEMENT_START {
            let tag = &strings[usize32(bytes, offset + 20)?];
            if stack.len() == 1 && tag == "application" {
                applications += 1;
                let first = offset + 16 + usize::from(u16_at(bytes, offset + 24)?);
                for n in 0..usize::from(u16_at(bytes, offset + 28)?) {
                    let attr = first + n * 20;
                    let ns = u32_at(bytes, attr)?;
                    let name = &strings[usize32(bytes, attr + 4)?];
                    if ns as usize == android && name == "name" {
                        if u8_at(bytes, attr + 15)? != TYPE_STRING {
                            return Err(reject("application name is not a string"));
                        }
                        let value = usize32(bytes, attr + 16)?;
                        found = Some(
                            strings
                                .get(value)
                                .ok_or_else(|| reject("invalid application name"))?
                                .clone(),
                        );
                    }
                }
            }
            stack.push(tag.as_str());
        } else if item.kind == ELEMENT_END {
            let name = &strings[usize32(bytes, offset + 20)?];
            if stack.pop() != Some(name.as_str()) {
                return Err(reject("manifest hierarchy mismatch"));
            }
        }
        offset += item.size;
    }
    if applications != 1 || !stack.is_empty() {
        return Err(reject("ambiguous application element"));
    }
    Ok(found)
}

/// Set the `<application>` element's `android:name` to the Shield stub
/// Application, so the packed DEX loader runs at startup.
///
/// This is the packer half of the manifest contract: the stub class is
/// written here (the loader Smali is assembled into the stub DEX by the
/// staging step), and the guard provider injection runs afterwards over
/// the rewritten manifest — its audit allows exactly this stub class
/// (see `audit_process_contract`). The rewrite follows the same
/// pool-and-chunk rebuild as `inject_guard_provider`: the string pool
/// gains the stub class, the resource map gains the `android:name`
/// binding, and only the `<application>` start chunk changes (one more
/// attribute); every other string, chunk size and resource binding
/// stays byte-identical.
///
/// # Errors
///
/// Refuses a manifest that already names an Application (a custom
/// Application is ineligible for the O1 lane — the guard cannot vouch
/// for foreign startup code), styled string pools, and any manifest
/// the rewrite cannot verify afterwards.
#[allow(clippy::too_many_lines)]
pub(crate) fn set_application_name(bytes: &[u8], stub_class: &str) -> Result<Vec<u8>> {
    if runtime_manifest_application(bytes)?.is_some() {
        return Err(reject(
            "custom Application startup requires an early-entry binder; the stub Application cannot replace it",
        ));
    }
    let mut strings = inspect_binary_xml(bytes)?;
    let original_count = strings.len();
    let mut chunks = Vec::new();
    let mut offset = 8;
    let mut map = Vec::new();
    let mut application_at = None;
    let mut stack: Vec<&str> = Vec::new();
    while offset < bytes.len() {
        let item = chunk(bytes, offset)?;
        if item.kind == RESOURCE_MAP {
            if !map.is_empty() {
                return Err(reject("multiple resource maps"));
            }
            map = (offset + 8..offset + item.size)
                .step_by(4)
                .map(|at| u32_at(bytes, at))
                .collect::<Result<Vec<_>>>()?;
        }
        if item.kind == STRING_POOL && (u32_at(bytes, offset + 12)? != 0 || item.header != 28) {
            return Err(reject("styled/extended manifest pool unsupported"));
        }
        if item.kind == ELEMENT_START {
            let name = &strings[usize32(bytes, offset + 20)?];
            if name == "application" && stack.len() == 1 {
                if application_at.is_some() {
                    return Err(reject("ambiguous application element"));
                }
                application_at = Some(offset);
            }
            stack.push(name.as_str());
        } else if item.kind == ELEMENT_END {
            let name = &strings[usize32(bytes, offset + 20)?];
            if stack.pop() != Some(name.as_str()) {
                return Err(reject("manifest hierarchy mismatch"));
            }
        }
        chunks.push((offset, item));
        offset += item.size;
    }
    let application_at = application_at.ok_or_else(|| reject("missing application element"))?;
    if map.len() > original_count {
        return Err(reject("oversized resource map"));
    }
    map.resize(original_count, 0);
    let namespace = match strings.iter().position(|value| value == ANDROID) {
        Some(index) => u32::try_from(index).map_err(|_| reject("namespace index overflow"))?,
        None => append(&mut strings, ANDROID)?,
    };
    let name_index = if let Some(index) = strings.iter().position(|value| value == "name") {
        let existing = map.get(index).copied().unwrap_or(0);
        if existing != 0 && existing != ATTR_NAME_ID {
            return Err(reject("android:name resource binding conflict"));
        }
        map[index] = ATTR_NAME_ID;
        u32::try_from(index).map_err(|_| reject("string index overflow"))?
    } else {
        let index = append(&mut strings, "name")?;
        map.resize(strings.len(), 0);
        map[index as usize] = ATTR_NAME_ID;
        index
    };
    let stub_index = append(&mut strings, stub_class)?;
    let application_size = chunks
        .iter()
        .find(|(at, _)| *at == application_at)
        .map(|(_, item)| item.size)
        .ok_or_else(|| reject("missing application chunk"))?;
    let application = &bytes[application_at..application_at + application_size];
    let attr_start = usize::from(u16_at(application, 24)?);
    let attr_count = usize::from(u16_at(application, 28)?);
    let mut rewritten = application.to_vec();
    let new_size =
        u32::try_from(application.len() + 20).map_err(|_| reject("manifest size overflow"))?;
    rewritten[4..8].copy_from_slice(&new_size.to_le_bytes());
    let new_count =
        u16::try_from(attr_count + 1).map_err(|_| reject("attribute count overflow"))?;
    rewritten[28..30].copy_from_slice(&new_count.to_le_bytes());
    let attr_at = 16 + attr_start + attr_count * 20;
    debug_assert_eq!(attr_at, application.len());
    let mut attribute = Vec::with_capacity(20);
    for value in [namespace, name_index, stub_index] {
        attribute.extend(value.to_le_bytes());
    }
    attribute.extend(8u16.to_le_bytes());
    attribute.push(0);
    attribute.push(TYPE_STRING);
    attribute.extend(stub_index.to_le_bytes());
    rewritten.extend(attribute);
    let mut output = bytes[..8].to_vec();
    output.extend(encode_pool(&strings)?);
    output.extend(encode_map(&map)?);
    for (at, item) in chunks {
        if matches!(item.kind, STRING_POOL | RESOURCE_MAP) {
            continue;
        }
        if at == application_at {
            output.extend_from_slice(&rewritten);
        } else {
            output.extend_from_slice(&bytes[at..at + item.size]);
        }
    }
    let size = u32::try_from(output.len()).map_err(|_| reject("manifest size overflow"))?;
    output[4..8].copy_from_slice(&size.to_le_bytes());
    let result = inspect_binary_xml(&output)?;
    if result[..original_count] != strings[..original_count] {
        return Err(reject("manifest string identity changed"));
    }
    if runtime_manifest_application(&output)? != Some(stub_class.to_owned()) {
        return Err(reject("stub Application was not written to the manifest"));
    }
    Ok(output)
}

fn audit_process_contract(bytes: &[u8], at: usize, strings: &[String]) -> Result<()> {
    let tag = &strings[usize32(bytes, at + 20)?];
    if tag == "instrumentation" {
        return Err(reject(
            "instrumentation startup requires a verified early-entry binder",
        ));
    }
    let first = at + 16 + usize::from(u16_at(bytes, at + 24)?);
    for n in 0..usize::from(u16_at(bytes, at + 28)?) {
        let attr = first + n * 20;
        let ns = u32_at(bytes, attr)?;
        if ns == u32::MAX || strings.get(ns as usize).map(String::as_str) != Some(ANDROID) {
            continue;
        }
        let name = &strings[usize32(bytes, attr + 4)?];
        if tag == "application" && name == "name" {
            // The Shield stub Application is the one custom entry point the
            // guard allows: it is Shield's own code (it loads the packed
            // DEX and, for a default Application, delegates to nothing).
            // Any other android:name is a foreign startup class the guard
            // cannot vouch for, and it is refused below.
            if u8_at(bytes, attr + 15)? == TYPE_STRING {
                let value = usize32(bytes, attr + 16)?;
                if strings.get(value).map(String::as_str) == Some(STUB_APPLICATION_CLASS) {
                    continue;
                }
            }
            return Err(reject(
                "custom Application/factory/backup startup requires an early-entry binder",
            ));
        }
        if tag == "application" && matches!(name.as_str(), "appComponentFactory" | "backupAgent") {
            return Err(reject(
                "custom Application/factory/backup startup requires an early-entry binder",
            ));
        }
        if tag == "provider"
            && name == "initOrder"
            && (!matches!(u8_at(bytes, attr + 15)?, 0x10 | 0x11)
                || u32_at(bytes, attr + 16)? == 0x7fff_ffff)
        {
            return Err(reject(
                "existing provider initialization order is ambiguous",
            ));
        }
        if name == "process" || (name == "directBootAware" && u32_at(bytes, attr + 16)? != 0) {
            return Err(reject(
                "guard startup requires a single default unlocked process",
            ));
        }
    }
    Ok(())
}

pub(crate) fn runtime_manifest_version(bytes: &[u8]) -> Result<u64> {
    let strings = inspect_binary_xml(bytes)?;
    let mut offset = 8;
    let mut low = 0;
    let mut high = 0;
    let mut seen = std::collections::BTreeSet::new();
    while offset < bytes.len() {
        let item = chunk(bytes, offset)?;
        if item.kind == ELEMENT_START && strings[usize32(bytes, offset + 20)?] == "manifest" {
            let first = offset + 16 + usize::from(u16_at(bytes, offset + 24)?);
            for n in 0..usize::from(u16_at(bytes, offset + 28)?) {
                let at = first + n * 20;
                let ns = u32_at(bytes, at)?;
                let name = &strings[usize32(bytes, at + 4)?];
                if ns != u32::MAX
                    && strings[ns as usize] == ANDROID
                    && matches!(name.as_str(), "versionCode" | "versionCodeMajor")
                {
                    if !seen.insert(name) || !matches!(u8_at(bytes, at + 15)?, 0x10 | 0x11) {
                        return Err(reject("ambiguous version code"));
                    }
                    if name == "versionCode" {
                        low = u32_at(bytes, at + 16)?;
                    } else {
                        high = u32_at(bytes, at + 16)?;
                    }
                }
            }
        }
        offset += item.size;
    }
    Ok((u64::from(high) << 32) | u64::from(low))
}

fn append(strings: &mut Vec<String>, value: &str) -> Result<u32> {
    if strings.len() >= MAX_POOL_STRINGS {
        return Err(reject("manifest string budget exceeded"));
    }
    let index = u32::try_from(strings.len()).map_err(|_| reject("string index overflow"))?;
    strings.push(value.to_owned());
    Ok(index)
}
fn encode_pool(strings: &[String]) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for string in strings {
        offsets.push(u32::try_from(data.len()).map_err(|_| reject("pool size overflow"))?);
        let units = string.encode_utf16().collect::<Vec<_>>();
        let length = u32::try_from(units.len()).map_err(|_| reject("string overflow"))?;
        if length > 0x7fff {
            data.extend(
                u16::try_from((length >> 16) | 0x8000)
                    .map_err(|_| reject("string overflow"))?
                    .to_le_bytes(),
            );
        }
        data.extend(
            u16::try_from(length & 0xffff)
                .map_err(|_| reject("string overflow"))?
                .to_le_bytes(),
        );
        for unit in units {
            data.extend(unit.to_le_bytes());
        }
        data.extend([0, 0]);
    }
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let start = u32::try_from(28 + strings.len() * 4).map_err(|_| reject("pool overflow"))?;
    let mut out = Vec::new();
    out.extend(STRING_POOL.to_le_bytes());
    out.extend(28u16.to_le_bytes());
    out.extend(
        (start + u32::try_from(data.len()).map_err(|_| reject("pool overflow"))?).to_le_bytes(),
    );
    out.extend(
        u32::try_from(strings.len())
            .map_err(|_| reject("pool overflow"))?
            .to_le_bytes(),
    );
    out.extend(0u32.to_le_bytes());
    out.extend(0u32.to_le_bytes());
    out.extend(start.to_le_bytes());
    out.extend(0u32.to_le_bytes());
    for value in offsets {
        out.extend(value.to_le_bytes());
    }
    out.extend(data);
    Ok(out)
}
fn encode_map(map: &[u32]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend(RESOURCE_MAP.to_le_bytes());
    out.extend(8u16.to_le_bytes());
    out.extend(
        u32::try_from(8 + map.len() * 4)
            .map_err(|_| reject("resource map overflow"))?
            .to_le_bytes(),
    );
    for value in map {
        out.extend(value.to_le_bytes());
    }
    Ok(out)
}
fn provider_node(tag: u32, namespace: u32, attrs: &[(u32, u8, u32)]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend(ELEMENT_START.to_le_bytes());
    out.extend(16u16.to_le_bytes());
    out.extend(
        u32::try_from(36 + attrs.len() * 20)
            .map_err(|_| reject("provider size overflow"))?
            .to_le_bytes(),
    );
    for value in [0, u32::MAX, u32::MAX, tag] {
        out.extend(value.to_le_bytes());
    }
    for value in [
        20,
        20,
        u16::try_from(attrs.len()).map_err(|_| reject("attribute count overflow"))?,
        0,
        0,
        0,
    ] {
        out.extend(value.to_le_bytes());
    }
    for (name, kind, value) in attrs {
        for item in [
            namespace,
            *name,
            if *kind == TYPE_STRING {
                *value
            } else {
                u32::MAX
            },
        ] {
            out.extend(item.to_le_bytes());
        }
        out.extend(8u16.to_le_bytes());
        out.push(0);
        out.push(*kind);
        out.extend(value.to_le_bytes());
    }
    out.extend(ELEMENT_END.to_le_bytes());
    out.extend(16u16.to_le_bytes());
    out.extend(24u32.to_le_bytes());
    for value in [0, u32::MAX, u32::MAX, tag] {
        out.extend(value.to_le_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use nexora_shield_package::{read_decoded_entry, read_zip_directory};

    fn fixture_manifest() -> Vec<u8> {
        let apk = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/executor_fixture/executor_fixture.apk");
        let directory = read_zip_directory(&apk).expect("fixture ZIP directory");
        let entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == "AndroidManifest.xml")
            .expect("fixture manifest");
        read_decoded_entry(&apk, entry, 16 * 1024 * 1024).expect("decode fixture manifest")
    }

    #[test]
    fn fixture_application_is_default() {
        let manifest = fixture_manifest();
        assert_eq!(
            runtime_manifest_application(&manifest).expect("read application"),
            None
        );
        let (_, min_sdk) = crate::android_binary_xml::runtime_manifest_contract(&manifest)
            .expect("manifest contract");
        assert!(min_sdk >= 26, "fixture minSdk is {min_sdk}");
    }

    #[test]
    fn stub_application_name_round_trips() {
        let manifest = fixture_manifest();
        let rewritten = set_application_name(&manifest, STUB_APPLICATION_CLASS)
            .expect("set stub application name");
        assert_eq!(
            runtime_manifest_application(&rewritten).expect("read rewritten application"),
            Some(STUB_APPLICATION_CLASS.to_owned())
        );
        // The pool still parses and the original strings are intact.
        let strings = inspect_binary_xml(&rewritten).expect("rewritten pool parses");
        assert!(strings.iter().any(|value| value == STUB_APPLICATION_CLASS));
        // Setting it twice refuses: the stub is already there, and it is a
        // custom Application as far as the writer is concerned.
        assert!(set_application_name(&rewritten, STUB_APPLICATION_CLASS).is_err());
    }

    #[test]
    fn guard_provider_accepts_stub_but_refuses_foreign_application() {
        let manifest = fixture_manifest();
        let stubbed = set_application_name(&manifest, STUB_APPLICATION_CLASS)
            .expect("set stub application name");
        let with_provider =
            inject_guard_provider(&stubbed, "dev.nexora.shield.fixture.nexora.guard")
                .expect("guard provider accepts the stub Application");
        assert_eq!(
            runtime_manifest_application(&with_provider).expect("read guarded application"),
            Some(STUB_APPLICATION_CLASS.to_owned())
        );
        let foreign = set_application_name(&manifest, "Lcom/example/App;")
            .expect("set foreign application name");
        let error = inject_guard_provider(&foreign, "dev.nexora.shield.fixture.nexora.guard")
            .expect_err("guard provider must refuse a foreign Application");
        assert!(
            error.to_string().contains("custom Application"),
            "unexpected error: {error}"
        );
    }
}
