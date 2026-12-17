//! Append a private startup provider without re-linking existing Android contracts.
use super::{
    chunk, inspect_binary_xml, reject, u16_at, u32_at, u8_at, usize32, Result, ELEMENT_END,
    ELEMENT_START, MAX_POOL_STRINGS, RESOURCE_MAP, STRING_POOL, TYPE_STRING,
};
use crate::packer::{
    resolve_delegate_binary_name, STUB_APPLICATION_BINARY_NAME, STUB_COMPONENT_FACTORY_BINARY_NAME,
};

#[allow(dead_code)] // legacy-name lane, exercised by this module's tests
const PROVIDER: &str = "dev.nexora.shield.NexoraProvider";
const ANDROID: &str = "http://schemas.android.com/apk/res/android";
/// Binary-XML typed value type of a boolean attribute
/// (`Res_value::TYPE_INT_BOOLEAN`); aapt2 compiles
/// `android:directBootAware="true"` to this type with data
/// `0xffff_ffff`, `"false"` with data `0`.
const TYPE_BOOLEAN: u8 = 0x12;
/// Android resource id of `android:name` (`android.R.attr.name`).
const ATTR_NAME_ID: u32 = 0x0101_0003;
/// Android resource id of `android:appComponentFactory`
/// (`android.R.attr.appComponentFactory`, API 28+). Verified against
/// the platform, not guessed: a manifest compiled with aapt2
/// (build-tools 35.0.1, android-35) carrying the attribute renders
/// it as `appComponentFactory(0x0101057a)`.
const ATTR_APP_COMPONENT_FACTORY_ID: u32 = 0x0101_057a;

/// Process facts read from a compiled manifest (Bloqueo 3,
/// multiproceso): the secondary processes components declare
/// with `android:process` (activity/activity-alias/service/
/// receiver, distinct, declaration order, the package's own
/// default process excluded) and the elements that declare
/// `android:directBootAware="true"`. The Fase 2 validation
/// context carries these facts (the Fase 3 server fills them
/// from the uploaded APK's manifest in preflight, never from
/// the client), and `inject_guard_provider` injects one guard
/// provider clone per secondary process so the guard starts
/// in every process the app declares — a `:vpn` `VpnService`
/// process included, with the same Maximum strictness there.
///
/// Direct boot is supported by neutralization, never by
/// running unguarded before unlock: `inject_guard_provider`
/// rewrites every boolean `directBootAware="true"` to
/// `"false"` in the guarded manifest (which `guard.v1`
/// hashes whole, so flipping it back breaks the signed
/// inventory). Allowing the component to start pre-unlock
/// would run app code — the stub loader and the original
/// `Application` included — while only device-encrypted
/// storage exists: the guard provider (not direct-boot
/// aware) is deferred until unlock, and the guard's rewrap
/// copies, native placeholders and Keystore keys live in
/// credential-encrypted storage, so the start would either
/// crash in the loader or execute with no integrity/RASP
/// decision taken — a Maximum weakening. Making the guard
/// itself direct-boot aware cannot fix that (its material
/// is credential-encrypted; it could only kill the process,
/// breaking the component anyway, with crash-loop risk).
/// Neutralizing is the fail-closed equivalent done
/// declaratively: nothing starts before unlock, everything
/// starts normally after it. The honest cost, warned by
/// validation naming each component below: an app that
/// genuinely needs pre-unlock work (`LOCKED_BOOT_COMPLETED`,
/// a direct-boot alarm/VPN) does not get it from a
/// protected build; library services that merely declare
/// the attribute (ML Kit component discovery, Room
/// multi-instance invalidation) are bound on demand and
/// work unchanged after unlock.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestProcessFacts {
    /// Secondary `android:process` values, exact as declared.
    pub secondary_processes: Vec<String>,
    /// Any element declares `android:directBootAware="true"`.
    pub direct_boot_aware: bool,
    /// The elements declaring `directBootAware="true"`, as
    /// `<tag> <android:name>` (name resolved against the
    /// package when relative; `<tag>` alone when unnamed),
    /// declaration order — exactly what neutralization turns
    /// off, so validation can name them in its warning.
    pub direct_boot_components: Vec<String>,
}

/// Component tags whose `android:process` declares a process
/// the guard must start in. `<application android:process>`
/// (renames the default process for everything, stub and
/// guard included) and an app `<provider android:process>`
/// stay refused by `audit_process_contract`, each with its
/// own message, so they never reach this list.
const PROCESS_COMPONENT_TAGS: &[&str] = &["activity", "activity-alias", "service", "receiver"];

/// Bound on injected per-process guard providers: a manifest
/// declaring more distinct secondary processes than this is
/// refused instead of growing the manifest without limit.
const MAX_SECONDARY_PROCESSES: usize = 64;

/// Read the [`ManifestProcessFacts`] of a compiled manifest.
///
/// # Errors
///
/// Rejects malformed binary XML and a component
/// `android:process` that is not a non-empty string (Android
/// could not start such a process either, and guessing one
/// would leave a process without a guard). A manifest with
/// no package identity (synthetic guard fixtures) simply
/// excludes nothing: every declared process counts as
/// secondary, which can only add a guard provider clone,
/// never remove one.
pub fn manifest_process_facts(bytes: &[u8]) -> Result<ManifestProcessFacts> {
    let strings = inspect_binary_xml(bytes)?;
    let package = crate::android_binary_xml::binary_xml_manifest_package(bytes).unwrap_or_default();
    let mut facts = ManifestProcessFacts::default();
    let mut offset = 8usize;
    while offset < bytes.len() {
        let item = chunk(bytes, offset)?;
        if item.kind == ELEMENT_START {
            let tag = &strings[usize32(bytes, offset + 20)?];
            let first = offset + 16 + usize::from(u16_at(bytes, offset + 24)?);
            let mut component_name: Option<&str> = None;
            let mut direct_boot = false;
            for n in 0..usize::from(u16_at(bytes, offset + 28)?) {
                let attr = first + n * 20;
                let ns = u32_at(bytes, attr)?;
                if ns == u32::MAX || strings.get(ns as usize).map(String::as_str) != Some(ANDROID) {
                    continue;
                }
                let name = &strings[usize32(bytes, attr + 4)?];
                if name == "name" && u8_at(bytes, attr + 15)? == TYPE_STRING {
                    component_name = strings.get(usize32(bytes, attr + 16)?).map(String::as_str);
                }
                if name == "directBootAware" && u32_at(bytes, attr + 16)? != 0 {
                    direct_boot = true;
                }
                if name == "process" && PROCESS_COMPONENT_TAGS.contains(&tag.as_str()) {
                    if u8_at(bytes, attr + 15)? != TYPE_STRING {
                        return Err(reject(&format!(
                            "android:process on <{tag}> is not a string; the guard cannot start in a process it cannot name"
                        )));
                    }
                    let value = strings
                        .get(usize32(bytes, attr + 16)?)
                        .ok_or_else(|| reject("invalid android:process value"))?;
                    if value.is_empty() {
                        return Err(reject(&format!(
                            "android:process on <{tag}> is empty; the guard cannot start in a process it cannot name"
                        )));
                    }
                    if value != &package && !facts.secondary_processes.contains(value) {
                        facts.secondary_processes.push(value.clone());
                    }
                }
            }
            if direct_boot {
                facts.direct_boot_aware = true;
                facts.direct_boot_components.push(match component_name {
                    Some(name) if !package.is_empty() => {
                        format!("<{tag}> {}", resolve_delegate_binary_name(&package, name))
                    }
                    Some(name) => format!("<{tag}> {name}"),
                    None => format!("<{tag}>"),
                });
            }
        }
        offset += item.size;
    }
    Ok(facts)
}

/// Deterministic guard authority for one secondary process:
/// `<base>.<proceso saneado>` (`:vpn` → `<base>.vpn`,
/// `com.example:vpn` → `<base>.com.example_vpn`). Sanitizing
/// can collide (`:a-b` vs `:a_b`); the caller disambiguates a
/// collision with a hash suffix of the exact process value,
/// so two processes never share an authority.
fn guard_authority_for_process(base: &str, process: &str) -> String {
    let mut sanitized: String = process
        .trim_start_matches(':')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "process".clone_into(&mut sanitized);
    }
    format!("{base}.{sanitized}")
}

/// FNV-1a 32-bit of the exact process value, only to
/// disambiguate colliding sanitized authorities.
fn process_authority_hash(process: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in process.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Inject the guard provider into the manifest: one
/// `NexoraProvider` in the default process (as always) plus
/// one clone per declared secondary process
/// (`android:process` on a component), each `exported=false`,
/// maximum `initOrder`, a unique deterministic authority and
/// the exact `android:process` value, so `NativeShield.install`
/// runs — and Maximum denies — in every process, `:vpn`
/// included. The whole rewritten manifest is what `guard.v1`
/// hashes (the guard inventory covers `AndroidManifest.xml`
/// as one artifact), so every injected clone is inventoried
/// exactly like the original provider; removing or editing
/// one breaks the signed inventory.
///
/// Every boolean `android:directBootAware="true"` is
/// neutralized to `"false"` in the rewritten manifest (see
/// [`ManifestProcessFacts`] for why running pre-unlock is
/// refused by construction rather than allowed unguarded,
/// and validation for the warning that names each affected
/// component). The flip is inside the hashed manifest, so
/// restoring `"true"` after the fact breaks the inventory.
/// A non-boolean encoding (e.g. a `@bool/…` reference) fails
/// closed in the audit: it cannot be flipped in place
/// without guessing what Android would resolve.
#[allow(dead_code)] // legacy-name lane, exercised by this module's tests
pub(crate) fn inject_guard_provider(bytes: &[u8], authority: &str) -> Result<Vec<u8>> {
    inject_guard_provider_named(
        bytes,
        authority,
        PROVIDER,
        STUB_APPLICATION_BINARY_NAME,
        STUB_COMPONENT_FACTORY_BINARY_NAME,
    )
}

/// [`inject_guard_provider`] with per-build renamed stub class
/// names: the injected provider class is `provider_class`, and
/// the process-contract audit vouches for exactly
/// `application_class` / `factory_class` as the stub entry
/// points (the legacy fixed names are NOT accepted on a renamed
/// build — a manifest naming them is foreign there).
#[allow(clippy::too_many_lines)] // one manifest rewrite: audit, providers, rebuild
pub(crate) fn inject_guard_provider_named(
    bytes: &[u8],
    authority: &str,
    provider_class: &str,
    application_class: &str,
    factory_class: &str,
) -> Result<Vec<u8>> {
    let facts = manifest_process_facts(bytes)?;
    if facts.secondary_processes.len() > MAX_SECONDARY_PROCESSES {
        return Err(reject(&format!(
            "manifest declares {} secondary processes; at most {MAX_SECONDARY_PROCESSES} guard providers are injected",
            facts.secondary_processes.len()
        )));
    }
    // One authority per secondary process, disambiguated on a
    // sanitizing collision (never shared, never guessed).
    let mut process_authorities: Vec<String> = Vec::new();
    for process in &facts.secondary_processes {
        let mut candidate = guard_authority_for_process(authority, process);
        if candidate == authority || process_authorities.contains(&candidate) {
            candidate = format!("{candidate}_{:08x}", process_authority_hash(process));
        }
        if process_authorities.contains(&candidate) {
            return Err(reject(
                "guard provider authority collision between processes",
            ));
        }
        process_authorities.push(candidate);
    }
    let mut strings = inspect_binary_xml(bytes)?;
    if strings.iter().any(|s| {
        s == provider_class || s == authority || process_authorities.iter().any(|a| a == s)
    }) {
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
    let class = append(&mut strings, provider_class)?;
    let authority_index = append(&mut strings, authority)?;
    // New attribute-name slots prevent changing any existing resource-map binding.
    let attrs = [
        ("name", 0x0101_0003, TYPE_STRING, class),
        ("exported", 0x0101_0010, 0x12, 0),
        ("authorities", 0x0101_0018, TYPE_STRING, authority_index),
        ("initOrder", 0x0101_001a, 0x10, 0x7fff_ffff),
    ];
    let mut attributes = Vec::new();
    for (name, id, kind, value) in attrs {
        let index = append(&mut strings, name)?;
        map.resize(strings.len(), 0);
        map[index as usize] = id;
        attributes.push((index, kind, value));
    }
    let mut provider = provider_node(tag, namespace, &attributes)?;
    // One clone per secondary process. The clone's
    // `android:process` attribute reuses the manifest's own
    // `process` name slot and its existing resource-map
    // binding — the binding aapt2 wrote for the components
    // that declared the process — so no resource id is ever
    // guessed here; a manifest whose `process` slot carries
    // no binding is refused (Android would not recognise the
    // declared processes either). The process value reuses
    // the exact pooled string the component declared.
    if !facts.secondary_processes.is_empty() {
        let process_name = strings
            .iter()
            .position(|value| value == "process")
            .ok_or_else(|| reject("secondary processes declared without a process attribute"))?;
        if map.get(process_name).copied().unwrap_or(0) == 0 {
            return Err(reject(
                "android:process carries no resource binding; the guard provider clone could not name its process",
            ));
        }
        let process_name =
            u32::try_from(process_name).map_err(|_| reject("string index overflow"))?;
        for (process, process_authority) in facts
            .secondary_processes
            .iter()
            .zip(process_authorities.iter())
        {
            let clone_authority = append(&mut strings, process_authority)?;
            let process_value = intern(&mut strings, process)?;
            let mut clone_attributes = attributes.clone();
            clone_attributes[2].2 = clone_authority;
            clone_attributes.push((process_name, TYPE_STRING, process_value));
            provider.extend(provider_node(tag, namespace, &clone_attributes)?);
        }
        map.resize(strings.len(), 0);
    }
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
            audit_process_contract(bytes, at, &strings, application_class, factory_class)?;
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
        if item.kind == ELEMENT_START {
            // Neutralize direct boot in the copy that ships:
            // the audit above has already refused any
            // non-boolean encoding, so a boolean `"true"`
            // flips to `"false"` in place and nothing else
            // in the chunk moves.
            let mut node = bytes[at..at + item.size].to_vec();
            neutralize_direct_boot_aware(&mut node, &strings)?;
            output.extend_from_slice(&node);
        } else {
            output.extend_from_slice(&bytes[at..at + item.size]);
        }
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
    // The shipped manifest must carry no direct-boot
    // component at all — verified on the exact output
    // bytes, never assumed from the flip above.
    if manifest_process_facts(&output)?.direct_boot_aware {
        return Err(reject(
            "directBootAware neutralization did not take; refusing to ship a manifest that can start before unlock",
        ));
    }
    Ok(output)
}

/// Flip every boolean `android:directBootAware="true"` in
/// one `ELEMENT_START` chunk (offsets relative to the chunk)
/// to `"false"` in place. Only the typed data word changes;
/// the attribute, its name slot and its resource binding
/// stay exactly as aapt2 wrote them. A non-boolean encoding
/// is refused by `audit_process_contract` before this runs,
/// and refused again here so the flip can never guess.
fn neutralize_direct_boot_aware(node: &mut [u8], strings: &[String]) -> Result<()> {
    let first = 16 + usize::from(u16_at(node, 24)?);
    for n in 0..usize::from(u16_at(node, 28)?) {
        let attr = first + n * 20;
        let ns = u32_at(node, attr)?;
        if ns == u32::MAX || strings.get(ns as usize).map(String::as_str) != Some(ANDROID) {
            continue;
        }
        if strings[usize32(node, attr + 4)?] != "directBootAware" {
            continue;
        }
        if u8_at(node, attr + 15)? != TYPE_BOOLEAN {
            return Err(reject(
                "android:directBootAware is not a boolean; it cannot be neutralized without guessing what Android would resolve",
            ));
        }
        node[attr + 16..attr + 20].copy_from_slice(&0u32.to_le_bytes());
    }
    Ok(())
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

/// Meta-data key under which a rewritten manifest records the original
/// `Application` class the stub delegates to (round 6, R2). The stub
/// Smali carries the same name as its `Class.forName` argument; this
/// meta-data entry is the manifest-side record, so the delegation
/// target survives a manifest-only read and the guard inventory covers
/// it like any other manifest string.
pub(crate) const DELEGATE_APPLICATION_META_KEY: &str = "dev.nexora.shield.delegateApplication";
/// Manifest-side record of the component factory the stub factory
/// replaced (round 11 Fase F task 6), mirroring
/// `DELEGATE_APPLICATION_META_KEY`: when the input APK declared a
/// VERIFIED identity delegate factory (the
/// `CoreComponentFactory` class of the `AndroidX` library,, proven in the DEX to override nothing),
/// the rewritten manifest records it in a `<meta-data>` child of
/// `<application>` so the delegation target survives a manifest-only
/// read and the guard inventory covers it like any other string.
pub(crate) const DELEGATE_COMPONENT_FACTORY_META_KEY: &str =
    "dev.nexora.shield.delegateComponentFactory";
/// Android resource id of `android:value` (`android.R.attr.value`).
const ATTR_VALUE_ID: u32 = 0x0101_0024;

/// Set the `<application>` element's `android:name` to the Shield stub
/// Application, so the packed DEX loader runs at startup. `stub_class`
/// is the stub's BINARY name (`dev.nexora.shield.PackedApplication`):
/// the manifest is read by Android as binary names, and the DEX
/// descriptor form (`L…;`) can never resolve there.
///
/// This is the packer half of the manifest contract: the stub class is
/// written here (the loader Smali is assembled into the stub DEX by the
/// staging step), and the guard provider injection runs afterwards over
/// the rewritten manifest — its audit allows exactly this stub class
/// (see `audit_process_contract`). The rewrite follows the same
/// pool-and-chunk rebuild as `inject_guard_provider`: the string pool
/// gains the stub class, the resource map gains the `android:name`
/// binding, and only the `<application>` start chunk changes; every
/// other string, chunk size and resource binding stays byte-identical.
///
/// A manifest that already names its own `Application` is **not**
/// rejected anymore (round 6, R2): the stub is a delegating
/// `Application`, so the original name is preserved — the existing
/// `android:name` attribute is repointed at the stub in place (no
/// duplicate attribute is added), and a `<meta-data
/// android:name="dev.nexora.shield.delegateApplication"
/// android:value="<original>"/>` child is appended inside
/// `<application>` so the manifest itself still records which class the
/// stub delegates to. The recorded value is the delegate's BINARY
/// name (resolved against the package: `.App` becomes
/// `<package>.App`, a descriptor becomes its dotted form) — the same
/// name the stub Smali passes to `Class.forName`, so the record and
/// the stub always agree. A manifest that already names the stub refuses
/// (rewriting twice would drop the delegation record).
///
/// # Errors
///
/// Refuses a manifest that already names the stub, styled string pools,
/// conflicting `android:name` / `android:value` resource bindings, and
/// any manifest the rewrite cannot verify afterwards.
#[allow(dead_code)] // legacy-name lane, exercised by this module's tests
pub(crate) fn set_application_name(bytes: &[u8], stub_class: &str) -> Result<Vec<u8>> {
    set_application_name_named(bytes, stub_class, DELEGATE_APPLICATION_META_KEY)
}

/// [`set_application_name`] with a per-build delegate meta-data
/// key (the legacy key spells out the protector and the role).
#[allow(clippy::too_many_lines)]
pub(crate) fn set_application_name_named(
    bytes: &[u8],
    stub_class: &str,
    delegate_meta_key: &str,
) -> Result<Vec<u8>> {
    let original_application = runtime_manifest_application(bytes)?;
    // The package resolves the names below: the "already stub" check
    // compares binary names, so a manifest that already names the
    // stub in descriptor form (protected by an older build) refuses
    // exactly like one naming it by binary name.
    let package = crate::android_binary_xml::binary_xml_manifest_package(bytes)?;
    if original_application
        .as_deref()
        .is_some_and(|current| resolve_delegate_binary_name(&package, current) == stub_class)
    {
        return Err(reject(
            "stub Application is already set; refusing to rewrite the manifest twice",
        ));
    }
    let mut strings = inspect_binary_xml(bytes)?;
    let original_count = strings.len();
    let mut chunks = Vec::new();
    let mut offset = 8;
    let mut map = Vec::new();
    let mut application_at = None;
    let mut application_end_at = None;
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
            if name == "application" && stack.len() == 2 {
                application_end_at = Some(offset);
            }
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
    // An existing `android:name` attribute (the custom Application) is
    // repointed at the stub in place: appending a second `android:name`
    // would leave a duplicate attribute on one element.
    let existing_name_attr = (0..attr_count).find(|&n| {
        let attr = 16 + attr_start + n * 20;
        u32_at(application, attr).is_ok_and(|ns| ns == namespace)
            && usize32(application, attr + 4).is_ok_and(|name| name == name_index as usize)
    });
    let mut rewritten = application.to_vec();
    if let Some(n) = existing_name_attr {
        if original_application.is_none() {
            return Err(reject(
                "manifest names an Application the reader did not report",
            ));
        }
        let attr = 16 + attr_start + n * 20;
        // rawValue (string index for a TYPE_STRING attribute) and data.
        rewritten[attr + 8..attr + 12].copy_from_slice(&stub_index.to_le_bytes());
        rewritten[attr + 16..attr + 20].copy_from_slice(&stub_index.to_le_bytes());
    } else {
        if original_application.is_some() {
            return Err(reject(
                "manifest names an Application with no android:name attribute",
            ));
        }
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
    }
    // The manifest keeps the original Application name as the delegate:
    // a `<meta-data>` child of `<application>` recording it, emitted
    // just before the `</application>` end chunk.
    let delegate_node = match &original_application {
        Some(delegate) => {
            if application_end_at.is_none() {
                return Err(reject("missing application end element"));
            }
            let tag = intern(&mut strings, "meta-data")?;
            let key = intern(&mut strings, delegate_meta_key)?;
            let value_index = if let Some(index) = strings.iter().position(|v| v == "value") {
                let existing = map.get(index).copied().unwrap_or(0);
                if existing != 0 && existing != ATTR_VALUE_ID {
                    return Err(reject("android:value resource binding conflict"));
                }
                map[index] = ATTR_VALUE_ID;
                u32::try_from(index).map_err(|_| reject("string index overflow"))?
            } else {
                let index = append(&mut strings, "value")?;
                map.resize(strings.len(), 0);
                map[index as usize] = ATTR_VALUE_ID;
                index
            };
            // The delegate record carries the binary name the stub's
            // `Class.forName` uses (same value the stub Smali
            // carries): the manifest-side name may be relative
            // (`.App`) or a descriptor, and the stub itself cannot
            // resolve either form.
            let delegate_binary = resolve_delegate_binary_name(&package, delegate);
            let delegate_index = intern(&mut strings, &delegate_binary)?;
            Some(element_node(
                tag,
                namespace,
                &[
                    (name_index, TYPE_STRING, key),
                    (value_index, TYPE_STRING, delegate_index),
                ],
            )?)
        }
        None => None,
    };
    let mut output = bytes[..8].to_vec();
    output.extend(encode_pool(&strings)?);
    output.extend(encode_map(&map)?);
    for (at, item) in chunks {
        if matches!(item.kind, STRING_POOL | RESOURCE_MAP) {
            continue;
        }
        if Some(at) == application_end_at {
            if let Some(node) = &delegate_node {
                output.extend_from_slice(node);
            }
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

/// Read the `<application>` element's `android:appComponentFactory`
/// attribute, if any. Returns the raw manifest string (a binary
/// name, e.g. `dev.nexora.shield.PackedComponentFactory`); `None`
/// means the app declares no component factory. A manifest with no
/// (or no exactly-one) `<application>` element, or a non-string
/// factory value, fails closed.
///
/// # Errors
///
/// Rejects malformed binary XML, ambiguous `<application>` elements
/// and non-string factory values.
pub(crate) fn runtime_manifest_component_factory(bytes: &[u8]) -> Result<Option<String>> {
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
                    if ns as usize == android && name == "appComponentFactory" {
                        if u8_at(bytes, attr + 15)? != TYPE_STRING {
                            return Err(reject("component factory is not a string"));
                        }
                        let value = usize32(bytes, attr + 16)?;
                        found = Some(
                            strings
                                .get(value)
                                .ok_or_else(|| reject("invalid component factory"))?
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

/// The launcher activities of a manifest: every `<activity>` (or
/// `<activity-alias>`, by its `android:targetActivity`) directly
/// under `<application>` whose `<intent-filter>` holds both
/// `android.intent.action.MAIN` and
/// `android.intent.category.LAUNCHER`. Returns the raw manifest
/// strings (for example `".MainActivity"`); the caller resolves a
/// relative name against the package, exactly as for the
/// `Application` delegate. An app with no launcher activity returns
/// an empty list — that is legitimate for a manifest with no
/// launchable entry point, not an error.
///
/// # Errors
///
/// Rejects malformed binary XML, a non-string component name, and a
/// launcher alias with no `android:targetActivity`.
pub(crate) fn runtime_manifest_launcher_activities(bytes: &[u8]) -> Result<Vec<String>> {
    let strings = inspect_binary_xml(bytes)?;
    let android = strings
        .iter()
        .position(|value| value == ANDROID)
        .ok_or_else(|| reject("missing android namespace"))?;
    let mut offset = 8usize;
    let mut stack: Vec<&str> = Vec::new();
    let mut launchers = Vec::new();
    // The activity (or alias) currently open, with the two
    // intent-filter facts its filter still has to show.
    let mut current: Option<(String, bool, bool)> = None;
    let mut in_filter = false;
    while offset < bytes.len() {
        let item = chunk(bytes, offset)?;
        if item.kind == ELEMENT_START {
            let tag = &strings[usize32(bytes, offset + 20)?];
            let first = offset + 16 + usize::from(u16_at(bytes, offset + 24)?);
            let attr_count = usize::from(u16_at(bytes, offset + 28)?);
            let android_name = |wanted: &str| -> Result<Option<String>> {
                for n in 0..attr_count {
                    let attr = first + n * 20;
                    let ns = u32_at(bytes, attr)?;
                    let name = &strings[usize32(bytes, attr + 4)?];
                    if ns as usize == android && name == wanted {
                        if u8_at(bytes, attr + 15)? != TYPE_STRING {
                            return Err(reject("component name is not a string"));
                        }
                        let value = usize32(bytes, attr + 16)?;
                        return Ok(Some(
                            strings
                                .get(value)
                                .ok_or_else(|| reject("invalid component name"))?
                                .clone(),
                        ));
                    }
                }
                Ok(None)
            };
            if stack.len() == 2 && (tag == "activity" || tag == "activity-alias") {
                let name = if tag == "activity" {
                    android_name("name")?
                } else {
                    android_name("targetActivity")?
                }
                .ok_or_else(|| reject("launcher component has no class name"))?;
                current = Some((name, false, false));
            } else if stack.len() == 3 && tag == "intent-filter" && current.is_some() {
                in_filter = true;
            } else if in_filter && (tag == "action" || tag == "category") {
                if let Some((_, saw_main, saw_launcher)) = &mut current {
                    if let Some(value) = android_name("name")? {
                        if tag == "action" && value == "android.intent.action.MAIN" {
                            *saw_main = true;
                        } else if tag == "category" && value == "android.intent.category.LAUNCHER" {
                            *saw_launcher = true;
                        }
                    }
                }
            }
            stack.push(tag.as_str());
        } else if item.kind == ELEMENT_END {
            let name = &strings[usize32(bytes, offset + 20)?];
            if stack.pop() != Some(name.as_str()) {
                return Err(reject("manifest hierarchy mismatch"));
            }
            if name == "intent-filter" {
                in_filter = false;
            } else if name == "activity" || name == "activity-alias" {
                if let Some((component, saw_main, saw_launcher)) = current.take() {
                    if saw_main && saw_launcher {
                        launchers.push(component);
                    }
                }
            }
        }
        offset += item.size;
    }
    if !stack.is_empty() {
        return Err(reject("manifest hierarchy mismatch"));
    }
    Ok(launchers)
}

/// Set the `<application>` element's `android:appComponentFactory`
/// to the Shield stub factory (round 11 Paso 0, mechanism A), so the
/// system instantiates the manifest's components from the packed DEX
/// on API 28+. `factory_class` is the factory's BINARY name
/// (`dev.nexora.shield.PackedComponentFactory`). The rewrite follows
/// the same pool-and-chunk rebuild as `set_application_name`: the
/// string pool gains the factory class, the resource map gains the
/// `android:appComponentFactory` binding (resource id `0x0101057a`,
/// verified against aapt2 output — never guessed), and only the
/// `<application>` start chunk changes.
///
/// A manifest that already declares an `appComponentFactory` is
/// refused, with ONE verified exception (round 11 Fase F task 6):
/// when `delegate` names the factory the manifest currently
/// declares, the existing attribute is repointed at the stub in
/// place (no duplicate attribute) and a `<meta-data
/// android:name="dev.nexora.shield.delegateComponentFactory"
/// android:value="<delegate>"/>` child records the replaced factory,
/// mirroring the custom-Application delegation in
/// `set_application_name`. The caller may pass a delegate ONLY after
/// proving from the APK's DEX that the delegate is an identity
/// factory (see `packer::CORE_COMPONENT_FACTORY_BINARY_NAME`): this
/// function performs the manifest rewrite, never the proof, and a
/// foreign factory presented without that proof — or any factory
/// presented where none was declared — still refuses (see
/// `audit_process_contract`). Declaring the factory on an APK whose
/// minSdk is below 28 is harmless — platforms before API 28 ignore
/// an attribute whose resource id they do not know — and it is what
/// lets the same APK use the factory when it runs on API 28+.
///
/// # Errors
///
/// Refuses a manifest that already declares a component factory
/// other than the verified delegate, styled string pools, a
/// conflicting `android:appComponentFactory` resource binding, and
/// any manifest the rewrite cannot verify afterwards.
#[allow(dead_code)] // legacy-name lane, exercised by this module's tests
pub(crate) fn set_app_component_factory(
    bytes: &[u8],
    factory_class: &str,
    delegate: Option<&str>,
) -> Result<Vec<u8>> {
    set_app_component_factory_named(
        bytes,
        factory_class,
        delegate,
        DELEGATE_COMPONENT_FACTORY_META_KEY,
    )
}

/// [`set_app_component_factory`] with a per-build delegate
/// meta-data key.
#[allow(clippy::too_many_lines)]
pub(crate) fn set_app_component_factory_named(
    bytes: &[u8],
    factory_class: &str,
    delegate: Option<&str>,
    delegate_meta_key: &str,
) -> Result<Vec<u8>> {
    let existing = runtime_manifest_component_factory(bytes)?;
    // Repoint in place only for the caller-verified delegate; every
    // other already-declared factory (Shield's own stub included)
    // refuses, exactly as before this round.
    let repoint = match (&existing, delegate) {
        (None, None) => false,
        (Some(current), Some(verified)) if current == verified && verified != factory_class => true,
        (Some(current), _) if current == factory_class => {
            return Err(reject(
                "stub component factory is already set; refusing to rewrite the manifest twice",
            ));
        }
        _ => {
            return Err(reject(
                "manifest already declares an appComponentFactory; a foreign factory requires a verified delegating component factory",
            ));
        }
    };
    let mut strings = inspect_binary_xml(bytes)?;
    let original_count = strings.len();
    let mut chunks = Vec::new();
    let mut offset = 8;
    let mut map = Vec::new();
    let mut application_at = None;
    let mut application_end_at = None;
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
            if name == "application" && stack.len() == 2 {
                application_end_at = Some(offset);
            }
            if stack.pop() != Some(name.as_str()) {
                return Err(reject("manifest hierarchy mismatch"));
            }
        }
        chunks.push((offset, item));
        offset += item.size;
    }
    if !stack.is_empty() {
        return Err(reject("manifest hierarchy mismatch"));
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
    let factory_attr_index = if let Some(index) = strings
        .iter()
        .position(|value| value == "appComponentFactory")
    {
        let existing = map.get(index).copied().unwrap_or(0);
        if existing != 0 && existing != ATTR_APP_COMPONENT_FACTORY_ID {
            return Err(reject(
                "android:appComponentFactory resource binding conflict",
            ));
        }
        map[index] = ATTR_APP_COMPONENT_FACTORY_ID;
        u32::try_from(index).map_err(|_| reject("string index overflow"))?
    } else {
        let index = append(&mut strings, "appComponentFactory")?;
        map.resize(strings.len(), 0);
        map[index as usize] = ATTR_APP_COMPONENT_FACTORY_ID;
        index
    };
    let factory_index = append(&mut strings, factory_class)?;
    let application_size = chunks
        .iter()
        .find(|(at, _)| *at == application_at)
        .map(|(_, item)| item.size)
        .ok_or_else(|| reject("missing application chunk"))?;
    let application = &bytes[application_at..application_at + application_size];
    let attr_start = usize::from(u16_at(application, 24)?);
    let attr_count = usize::from(u16_at(application, 28)?);
    let mut rewritten = application.to_vec();
    if repoint {
        // The verified delegate's attribute is repointed at the stub
        // in place: appending a second `appComponentFactory` would
        // leave a duplicate attribute on one element.
        let verified = delegate.ok_or_else(|| {
            reject("component factory delegate vanished during the manifest rewrite")
        })?;
        if existing.as_deref() != Some(verified) {
            return Err(reject(
                "manifest names a component factory the reader did not report",
            ));
        }
        let existing_factory_attr = (0..attr_count).find(|&n| {
            let attr = 16 + attr_start + n * 20;
            u32_at(application, attr).is_ok_and(|ns| ns == namespace)
                && usize32(application, attr + 4)
                    .is_ok_and(|name| name == factory_attr_index as usize)
        });
        let Some(n) = existing_factory_attr else {
            return Err(reject(
                "manifest names a component factory with no appComponentFactory attribute",
            ));
        };
        let attr = 16 + attr_start + n * 20;
        // rawValue (string index for a TYPE_STRING attribute) and data.
        rewritten[attr + 8..attr + 12].copy_from_slice(&factory_index.to_le_bytes());
        rewritten[attr + 16..attr + 20].copy_from_slice(&factory_index.to_le_bytes());
    } else {
        let new_size =
            u32::try_from(application.len() + 20).map_err(|_| reject("manifest size overflow"))?;
        rewritten[4..8].copy_from_slice(&new_size.to_le_bytes());
        let new_count =
            u16::try_from(attr_count + 1).map_err(|_| reject("attribute count overflow"))?;
        rewritten[28..30].copy_from_slice(&new_count.to_le_bytes());
        let attr_at = 16 + attr_start + attr_count * 20;
        debug_assert_eq!(attr_at, application.len());
        let mut attribute = Vec::with_capacity(20);
        for value in [namespace, factory_attr_index, factory_index] {
            attribute.extend(value.to_le_bytes());
        }
        attribute.extend(8u16.to_le_bytes());
        attribute.push(0);
        attribute.push(TYPE_STRING);
        attribute.extend(factory_index.to_le_bytes());
        rewritten.extend(attribute);
    }
    // The manifest keeps the verified delegate factory as its record:
    // a `<meta-data>` child of `<application>` (same shape as the
    // custom-Application delegate record), emitted just before the
    // `</application>` end chunk.
    let delegate_node = if repoint {
        let verified = delegate.ok_or_else(|| {
            reject("component factory delegate vanished during the manifest rewrite")
        })?;
        if application_end_at.is_none() {
            return Err(reject("missing application end element"));
        }
        let tag = intern(&mut strings, "meta-data")?;
        let key = intern(&mut strings, delegate_meta_key)?;
        let name_index = if let Some(index) = strings.iter().position(|value| value == "name") {
            let existing_binding = map.get(index).copied().unwrap_or(0);
            if existing_binding != 0 && existing_binding != ATTR_NAME_ID {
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
        let value_index = if let Some(index) = strings.iter().position(|value| value == "value") {
            let existing_binding = map.get(index).copied().unwrap_or(0);
            if existing_binding != 0 && existing_binding != ATTR_VALUE_ID {
                return Err(reject("android:value resource binding conflict"));
            }
            map[index] = ATTR_VALUE_ID;
            u32::try_from(index).map_err(|_| reject("string index overflow"))?
        } else {
            let index = append(&mut strings, "value")?;
            map.resize(strings.len(), 0);
            map[index as usize] = ATTR_VALUE_ID;
            index
        };
        let delegate_index = intern(&mut strings, verified)?;
        Some(element_node(
            tag,
            namespace,
            &[
                (name_index, TYPE_STRING, key),
                (value_index, TYPE_STRING, delegate_index),
            ],
        )?)
    } else {
        None
    };
    let mut output = bytes[..8].to_vec();
    output.extend(encode_pool(&strings)?);
    output.extend(encode_map(&map)?);
    for (at, item) in chunks {
        if matches!(item.kind, STRING_POOL | RESOURCE_MAP) {
            continue;
        }
        if Some(at) == application_end_at {
            if let Some(node) = &delegate_node {
                output.extend_from_slice(node);
            }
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
    if runtime_manifest_component_factory(&output)? != Some(factory_class.to_owned()) {
        return Err(reject(
            "stub component factory was not written to the manifest",
        ));
    }
    Ok(output)
}

/// The string value of one attribute (`attr` is the offset of the
/// attribute inside `bytes`), or a placeholder when the attribute is
/// not a string or its index does not resolve — used only to name the
/// offending value in a rejection, never as data.
fn attribute_string_value<'a>(bytes: &[u8], attr: usize, strings: &'a [String]) -> &'a str {
    if u8_at(bytes, attr + 15).unwrap_or(0) != TYPE_STRING {
        return "<non-string>";
    }
    match usize32(bytes, attr + 16) {
        Ok(value) => strings.get(value).map_or("<unresolved>", String::as_str),
        Err(_) => "<unresolved>",
    }
}

fn audit_process_contract(
    bytes: &[u8],
    at: usize,
    strings: &[String],
    application_class: &str,
    factory_class: &str,
) -> Result<()> {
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
            // DEX and delegates to the original Application, if any).
            // Any other android:name means the stub was never installed
            // as the entry point, and the guard cannot vouch for the
            // foreign startup class behind it.
            if u8_at(bytes, attr + 15)? == TYPE_STRING {
                let value = usize32(bytes, attr + 16)?;
                if strings.get(value).map(String::as_str) == Some(application_class) {
                    continue;
                }
                let foreign = strings.get(value).map_or("<unresolved>", String::as_str);
                return Err(reject(&format!(
                    "custom Application '{foreign}' is not the Shield stub Application; the guard only vouches for the stub entry point"
                )));
            }
            return Err(reject(
                "custom Application name is not a string; the guard only vouches for the stub entry point",
            ));
        }
        // `appComponentFactory` and `backupAgent` are rejected
        // separately, never in one block: each field names its own
        // value and its own reason. A foreign factory would need a
        // dedicated delegating class — one that instantiates the
        // original factory (the framework creates the factory before
        // any Application exists, so the stub cannot stand in for
        // it) — and Shield generates no such delegating factory.
        // The Shield stub factory itself (round 11 Paso 0,
        // mechanism A) IS allowed: it is Shield's own code, it
        // instantiates the manifest's components from the packed
        // DEX, and the guard vouches for it exactly like it vouches
        // for the stub Application above.
        if tag == "application" && name == "appComponentFactory" {
            if u8_at(bytes, attr + 15)? == TYPE_STRING {
                let value = usize32(bytes, attr + 16)?;
                if strings.get(value).map(String::as_str) == Some(factory_class) {
                    continue;
                }
            }
            return Err(reject(&format!(
                "custom appComponentFactory '{}' requires a verified delegating component factory; Shield generates only its own component factory, which cannot stand in for a foreign one",
                attribute_string_value(bytes, attr, strings)
            )));
        }
        if tag == "application" && name == "backupAgent" {
            return Err(reject(&format!(
                "custom backupAgent '{}' requires a verified early-entry binder; Shield generates no delegating backup agent in this round",
                attribute_string_value(bytes, attr, strings)
            )));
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
        // Bloqueo 3 (multiproceso): `android:process` on a
        // component (service/receiver/activity/…) is allowed
        // — `inject_guard_provider` injects one guard
        // provider clone per declared secondary process, so
        // the guard starts (and Maximum denies, frida-server
        // presence included) in that process too, `:vpn`
        // included. Two declarations stay refused, each with
        // its own exact reason and value:
        // * `<application android:process>` renames the
        //   default process for EVERY component, the stub
        //   Application and the guard provider included; the
        //   per-component clones cannot vouch for a renamed
        //   default. Declare the process on the components
        //   that need it instead.
        // * an app `<provider android:process>`: a content
        //   provider in a secondary process can be started
        //   by the system or another app before any component
        //   of that process runs, and Shield does not yet
        //   vouch for app providers there.
        if name == "process" && tag == "application" {
            return Err(reject(&format!(
                "android:process='{}' on <application> renames the default process for every component, the Shield stub Application and the guard provider included, and is not supported; declare android:process on the individual components (service, receiver, activity) instead",
                attribute_string_value(bytes, attr, strings)
            )));
        }
        if name == "process" && tag == "provider" {
            return Err(reject(&format!(
                "android:process='{}' on <provider> is not supported: a content provider in a secondary process can be started by the system or another app before any component of that process runs, and Shield does not yet vouch for app providers in secondary processes; declare android:process on service, receiver or activity components instead",
                attribute_string_value(bytes, attr, strings)
            )));
        }
        // `directBootAware="true"` is neutralized, not
        // allowed and not refused: the writer flips the
        // boolean to `"false"` in the shipped (signed)
        // manifest, so the component cannot start before
        // unlock — when only device-encrypted storage
        // exists and the guard's rewrap copies, placeholders
        // and Keystore keys (credential-encrypted) are
        // unavailable — and starts normally after unlock
        // with the guard already installed. Validation
        // warns naming the component; Maximum is not
        // softened in any process. What stays refused is a
        // non-boolean encoding (a `@bool/…` reference, a
        // string): flipping it in place would guess what
        // Android resolves, so it fails closed with its own
        // exact reason.
        if name == "directBootAware" && u8_at(bytes, attr + 15)? != TYPE_BOOLEAN {
            return Err(reject(&format!(
                "android:directBootAware on <{tag}> is not a boolean; it cannot be neutralized to 'false' without guessing what Android would resolve, and a component that can start before the device is unlocked cannot run before the guard (credential-encrypted storage is unavailable then); declare it as a literal boolean"
            )));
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

/// Phase F task 5: one manifest attribute removed by the hygiene
/// strip. `field` names the removed attribute in manifest-diff form
/// (`manifest android:compileSdkVersion`, or `manifest
/// platformBuildVersionName` for the no-namespace build stamps);
/// `value` is the attribute value as written (the pool string for a
/// `TYPE_STRING` attribute, the decimal data otherwise).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManifestHygieneRemoval {
    pub field: String,
    pub value: String,
}

/// Phase F task 5 — the manifest hygiene allowlist: build-stamp
/// attributes aapt2 writes on the `<manifest>` root that no platform
/// code reads at install or runtime (`PackageManager` reads
/// `package`/`versionCode`/`versionName`/`uses-sdk`, never these).
/// Each entry is `(attribute name, android-namespace required)`:
/// `compileSdkVersion`/`compileSdkVersionCodename` carry the android
/// namespace, `platformBuildVersionCode`/`platformBuildVersionName`
/// are written with no namespace. The list is deliberately only
/// these four: every other structure-revealing candidate measured on
/// the real targets (`versionName`, `allowBackup`, `extractNativeLibs`,
/// `fullBackupContent`, `dataExtractionRules`, `networkSecurityConfig`,
/// `appComponentFactory`, authorities, deep-link `data` attributes)
/// is functional — removing it would change install, backup, UI or
/// inter-app contracts — so for those classes the safe allowlist is
/// empty and nothing is stripped. Removal is per-attribute and
/// recorded; there is no blind strip anywhere in this module.
const MANIFEST_HYGIENE_ATTRIBUTES: &[(&str, bool)] = &[
    ("compileSdkVersion", true),
    ("compileSdkVersionCodename", true),
    ("platformBuildVersionCode", false),
    ("platformBuildVersionName", false),
];

/// Whether `(ns_index, name)` on the manifest root matches the
/// hygiene allowlist. `ns_index` is the raw attribute namespace
/// (`u32::MAX` for no namespace); `android_ns` is the pool index of
/// the android namespace URI when the pool carries it.
fn hygiene_attribute_matches(ns_index: u32, name: &str, android_ns: Option<u32>) -> Option<bool> {
    MANIFEST_HYGIENE_ATTRIBUTES
        .iter()
        .find(|(attr, android_required)| {
            *attr == name
                && if *android_required {
                    android_ns.is_some_and(|ns| ns_index == ns)
                } else {
                    ns_index == u32::MAX
                }
        })
        .map(|(_, android_required)| *android_required)
}

/// One root-element attribute as `(namespace index, name index,
/// raw value index, data type, data)`.
type RootAttribute = (u32, u32, u32, u8, u32);

/// The attributes of the root element of a compiled XML document,
/// for the hygiene strip's before/after comparison.
fn root_element_attributes(bytes: &[u8]) -> Result<Vec<RootAttribute>> {
    let mut offset = 8_usize;
    while offset < bytes.len() {
        let item = chunk(bytes, offset)?;
        if item.kind == ELEMENT_START {
            let first = offset + 16 + usize::from(u16_at(bytes, offset + 24)?);
            let mut attrs = Vec::new();
            for n in 0..usize::from(u16_at(bytes, offset + 28)?) {
                let at = first + n * 20;
                attrs.push((
                    u32_at(bytes, at)?,
                    u32_at(bytes, at + 4)?,
                    u32_at(bytes, at + 8)?,
                    u8_at(bytes, at + 15)?,
                    u32_at(bytes, at + 16)?,
                ));
            }
            return Ok(attrs);
        }
        offset += item.size;
    }
    Err(reject("hygiene strip requires a document root element"))
}

/// Phase F task 5: strip the allowlisted build-stamp attributes
/// ([`MANIFEST_HYGIENE_ATTRIBUTES`]) from the `<manifest>` root of a
/// compiled manifest. Only the root start chunk changes (attribute
/// count, special indices and chunk size adjusted; the removed
/// 20-byte attribute records dropped); the string pool, the resource
/// map and every other chunk stay byte-identical, so no other
/// attribute, class reference or resource binding can move. The
/// output is re-parsed and the kept root attributes are compared
/// tuple-for-tuple against the input minus the removals before
/// anything is returned.
///
/// Returns the rewritten bytes (the input verbatim when nothing
/// matched) and one [`ManifestHygieneRemoval`] per removed
/// attribute, in attribute order.
///
/// # Errors
///
/// Rejects malformed binary XML, a non-`manifest` root, and any
/// post-strip verification failure.
#[allow(clippy::too_many_lines)]
pub(crate) fn strip_manifest_hygiene_attributes(
    bytes: &[u8],
) -> Result<(Vec<u8>, Vec<ManifestHygieneRemoval>)> {
    let strings = inspect_binary_xml(bytes)?;
    let android_ns = strings
        .iter()
        .position(|value| value == ANDROID)
        .map(|index| u32::try_from(index).unwrap_or(u32::MAX));
    // Collect every chunk first (the same walk the other guard
    // rewrites use), and locate the root element start chunk.
    let mut chunks = Vec::new();
    let mut offset = 8_usize;
    let mut root_at = None;
    while offset < bytes.len() {
        let item = chunk(bytes, offset)?;
        if item.kind == ELEMENT_START && root_at.is_none() {
            let tag = &strings[usize32(bytes, offset + 20)?];
            if tag != "manifest" {
                return Err(reject("hygiene strip requires a manifest root element"));
            }
            root_at = Some(offset);
        }
        chunks.push((offset, item));
        offset += item.size;
    }
    let root_at = root_at.ok_or_else(|| reject("hygiene strip requires a manifest root"))?;
    let root_size = chunks
        .iter()
        .find(|(at, _)| *at == root_at)
        .map(|(_, item)| item.size)
        .ok_or_else(|| reject("missing manifest root chunk"))?;
    let root = &bytes[root_at..root_at + root_size];
    let attr_start = usize::from(u16_at(root, 24)?);
    let attr_count = usize::from(u16_at(root, 28)?);
    let first = 16 + attr_start;
    let android_required = |ns: u32, name: &str| hygiene_attribute_matches(ns, name, android_ns);
    let mut removals: Vec<ManifestHygieneRemoval> = Vec::new();
    let mut kept: Vec<u8> = Vec::new();
    // Attribute indices (0-based) the special-index fields point at;
    // adjusted below by the number of removals before each.
    let specials = [
        usize::from(u16_at(root, 30)?),
        usize::from(u16_at(root, 32)?),
        usize::from(u16_at(root, 34)?),
    ];
    let mut removed_before: [usize; 3] = [0, 0, 0];
    for n in 0..attr_count {
        let at = first + n * 20;
        let ns = u32_at(root, at)?;
        let name_idx = usize32(root, at + 4)?;
        let name = strings
            .get(name_idx)
            .ok_or_else(|| reject("invalid manifest attribute name"))?;
        if let Some(android_ns_attr) = android_required(ns, name) {
            let kind = u8_at(root, at + 15)?;
            let data = u32_at(root, at + 16)?;
            let value = if kind == TYPE_STRING {
                strings
                    .get(usize::try_from(data).map_err(|_| reject("string index overflow"))?)
                    .cloned()
                    .ok_or_else(|| reject("invalid hygiene attribute value"))?
            } else {
                data.to_string()
            };
            removals.push(ManifestHygieneRemoval {
                field: if android_ns_attr {
                    format!("manifest android:{name}")
                } else {
                    format!("manifest {name}")
                },
                value,
            });
            for (slot, special) in specials.iter().enumerate() {
                if n < *special {
                    removed_before[slot] += 1;
                }
            }
        } else {
            kept.extend_from_slice(&root[at..at + 20]);
        }
    }
    if removals.is_empty() {
        return Ok((bytes.to_vec(), Vec::new()));
    }
    // Rebuild the root chunk: header up to the first attribute, then
    // the kept attributes, with count/specials/size patched.
    let mut rewritten_root = root[..first].to_vec();
    rewritten_root.extend_from_slice(&kept);
    let new_size =
        u32::try_from(rewritten_root.len()).map_err(|_| reject("manifest size overflow"))?;
    rewritten_root[4..8].copy_from_slice(&new_size.to_le_bytes());
    let new_count = u16::try_from(attr_count - removals.len())
        .map_err(|_| reject("attribute count overflow"))?;
    rewritten_root[28..30].copy_from_slice(&new_count.to_le_bytes());
    for (slot, offset) in [30_usize, 32, 34].iter().enumerate() {
        let adjusted = u16::try_from(specials[slot] - removed_before[slot])
            .map_err(|_| reject("special attribute index overflow"))?;
        rewritten_root[*offset..*offset + 2].copy_from_slice(&adjusted.to_le_bytes());
    }
    let mut output = bytes[..8].to_vec();
    output.reserve(bytes.len() - removals.len() * 20);
    for (at, item) in &chunks {
        if *at == root_at {
            output.extend_from_slice(&rewritten_root);
        } else {
            output.extend_from_slice(&bytes[*at..*at + item.size]);
        }
    }
    let size = u32::try_from(output.len()).map_err(|_| reject("manifest size overflow"))?;
    output[4..8].copy_from_slice(&size.to_le_bytes());
    // Verify: the pool is unchanged, no allowlisted attribute
    // remains on the root, and the kept attributes are exactly the
    // input attributes minus the removals (same tuples, same order).
    let verified_strings = inspect_binary_xml(&output)?;
    if verified_strings != strings {
        return Err(reject("hygiene strip changed the manifest string pool"));
    }
    let before = root_element_attributes(bytes)?;
    let after = root_element_attributes(&output)?;
    let mut expected: Vec<RootAttribute> = Vec::new();
    for (ns, name_idx, raw, kind, data) in &before {
        let name = &strings[usize::try_from(*name_idx).map_err(|_| reject("index overflow"))?];
        if hygiene_attribute_matches(*ns, name, android_ns).is_none() {
            expected.push((*ns, *name_idx, *raw, *kind, *data));
        }
    }
    if after != expected {
        return Err(reject(
            "hygiene strip changed a non-allowlisted manifest attribute",
        ));
    }
    Ok((output, removals))
}

fn append(strings: &mut Vec<String>, value: &str) -> Result<u32> {
    if strings.len() >= MAX_POOL_STRINGS {
        return Err(reject("manifest string budget exceeded"));
    }
    let index = u32::try_from(strings.len()).map_err(|_| reject("string index overflow"))?;
    strings.push(value.to_owned());
    Ok(index)
}

/// The pool index of `value`, reusing the existing entry when the
/// string is already pooled (a second copy of the same string would be
/// legal but pointless — the delegate name, for example, is already in
/// the pool as the old `android:name` value).
fn intern(strings: &mut Vec<String>, value: &str) -> Result<u32> {
    if let Some(index) = strings.iter().position(|existing| existing == value) {
        return u32::try_from(index).map_err(|_| reject("string index overflow"));
    }
    append(strings, value)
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
    element_node(tag, namespace, attrs)
}

/// One binary-XML element as a start chunk immediately followed by its
/// end chunk: `<tag ns:attr="value" .../>` with no children. `attrs`
/// are `(attribute-name string index, data type, data)` triples; a
/// `TYPE_STRING` attribute's raw value is its string index, anything
/// else has no raw value. Layout is the same one `provider_node` has
/// always emitted (36-byte start header + 20 bytes per attribute +
/// 24-byte end chunk).
fn element_node(tag: u32, namespace: u32, attrs: &[(u32, u8, u32)]) -> Result<Vec<u8>> {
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
    use crate::packer::CORE_COMPONENT_FACTORY_BINARY_NAME;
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

    fn fixture_manifest_at(relative: &str) -> Vec<u8> {
        let apk = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(relative);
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
        assert_eq!(min_sdk, 26, "fixture minSdk is {min_sdk}");
    }

    /// Round 10 phase E: the minSdk 24/25 fixture family reads its
    /// contract exactly — the minimal fixtures keep the default
    /// Application, the multidex fixture keeps its own `.App` — so
    /// the loader decision downstream is made from real manifest
    /// values, not from a rewritten test double.
    #[test]
    fn minsdk_fixture_family_reads_its_contract() {
        for (relative, expected_min_sdk, expected_application) in [
            ("minsdk24_fixture/executor_fixture_minsdk24.apk", 24, None),
            ("minsdk24_fixture/executor_fixture_minsdk25.apk", 25, None),
            (
                "minsdk24_multidex/multidex_delegating_minsdk24.apk",
                24,
                Some(".App"),
            ),
        ] {
            let manifest = fixture_manifest_at(relative);
            let (_, min_sdk) = crate::android_binary_xml::runtime_manifest_contract(&manifest)
                .unwrap_or_else(|error| panic!("{relative} contract must read: {error}"));
            assert_eq!(min_sdk, expected_min_sdk, "{relative} minSdk is {min_sdk}");
            assert_eq!(
                runtime_manifest_application(&manifest).expect("read application"),
                expected_application.map(str::to_owned),
                "{relative} application"
            );
        }
    }

    #[test]
    fn stub_application_name_round_trips() {
        let manifest = fixture_manifest();
        let rewritten = set_application_name(&manifest, STUB_APPLICATION_BINARY_NAME)
            .expect("set stub application name");
        assert_eq!(
            runtime_manifest_application(&rewritten).expect("read rewritten application"),
            Some(STUB_APPLICATION_BINARY_NAME.to_owned())
        );
        // The pool still parses and the original strings are intact.
        let strings = inspect_binary_xml(&rewritten).expect("rewritten pool parses");
        assert!(strings
            .iter()
            .any(|value| value == STUB_APPLICATION_BINARY_NAME));
        // Setting it twice refuses: the stub is already there, and it is a
        // custom Application as far as the writer is concerned.
        assert!(set_application_name(&rewritten, STUB_APPLICATION_BINARY_NAME).is_err());
    }

    #[test]
    fn stub_component_factory_round_trips_and_refuses_twice() {
        // Round 11 Paso 0, mechanism A: the manifest names the stub
        // factory, and a second write refuses (a duplicate attribute
        // would leave the manifest ambiguous, and a foreign factory
        // needs a delegating factory Shield does not generate).
        let manifest = fixture_manifest();
        assert_eq!(
            runtime_manifest_component_factory(&manifest).expect("read factory"),
            None
        );
        let rewritten =
            set_app_component_factory(&manifest, STUB_COMPONENT_FACTORY_BINARY_NAME, None)
                .expect("set stub component factory");
        assert_eq!(
            runtime_manifest_component_factory(&rewritten).expect("read rewritten factory"),
            Some(STUB_COMPONENT_FACTORY_BINARY_NAME.to_owned())
        );
        // The pool still parses and the original strings are intact.
        let strings = inspect_binary_xml(&rewritten).expect("rewritten pool parses");
        assert!(strings
            .iter()
            .any(|value| value == STUB_COMPONENT_FACTORY_BINARY_NAME));
        assert!(
            set_app_component_factory(&rewritten, STUB_COMPONENT_FACTORY_BINARY_NAME, None,)
                .is_err()
        );
        // The rewritten manifest (stub factory + stub Application)
        // passes the guard provider audit: the audit allows exactly
        // the stub factory value.
        let stubbed = set_application_name(&rewritten, STUB_APPLICATION_BINARY_NAME)
            .expect("set stub application name");
        inject_guard_provider(&stubbed, "dev.nexora.shield.fixture.nexora.guard")
            .expect("guard provider accepts the stub component factory");
    }

    #[test]
    fn verified_delegate_component_factory_repoints_in_place() {
        // Round 11 Fase F task 6: a manifest declaring the VERIFIED
        // delegate (AndroidX CoreComponentFactory — the caller has
        // already proven from the DEX that it overrides nothing)
        // is repointed at the stub factory in place, and the
        // delegate is recorded in a meta-data child, mirroring the
        // custom-Application record. Without the verified delegate
        // argument the same manifest still refuses.
        let manifest = fixture_manifest();
        let with_core =
            set_app_component_factory(&manifest, CORE_COMPONENT_FACTORY_BINARY_NAME, None)
                .expect("declare the delegate factory");
        assert_eq!(
            runtime_manifest_component_factory(&with_core).expect("read delegate factory"),
            Some(CORE_COMPONENT_FACTORY_BINARY_NAME.to_owned())
        );
        // No verified delegate: refuse (the pre-existing behaviour).
        let refused =
            set_app_component_factory(&with_core, STUB_COMPONENT_FACTORY_BINARY_NAME, None)
                .expect_err("an unverified foreign factory must refuse");
        assert!(
            refused.to_string().contains("appComponentFactory"),
            "refusal must name the factory: {refused}"
        );
        // A delegate argument that does not match the declared
        // factory refuses too.
        assert!(set_app_component_factory(
            &with_core,
            STUB_COMPONENT_FACTORY_BINARY_NAME,
            Some("com.example.NotTheDeclaredFactory"),
        )
        .is_err());
        // Verified delegate: repoint in place.
        let rewritten = set_app_component_factory(
            &with_core,
            STUB_COMPONENT_FACTORY_BINARY_NAME,
            Some(CORE_COMPONENT_FACTORY_BINARY_NAME),
        )
        .expect("repoint the verified delegate at the stub factory");
        assert_eq!(
            runtime_manifest_component_factory(&rewritten).expect("read rewritten factory"),
            Some(STUB_COMPONENT_FACTORY_BINARY_NAME.to_owned())
        );
        // The delegate record survives as a meta-data child.
        let children = manifest_application_children(&rewritten);
        assert!(
            children.iter().any(|(tag, attrs)| tag == "meta-data"
                && attrs
                    .iter()
                    .any(|(name, value)| name == "name"
                        && value == DELEGATE_COMPONENT_FACTORY_META_KEY)
                && attrs
                    .iter()
                    .any(|(name, value)| name == "value"
                        && value == CORE_COMPONENT_FACTORY_BINARY_NAME)),
            "rewritten manifest must carry the delegate factory record, got {children:?}"
        );
        // And the rewritten manifest passes the guard provider audit
        // and keeps the record through the injection.
        let stubbed = set_application_name(&rewritten, STUB_APPLICATION_BINARY_NAME)
            .expect("set stub application name");
        let guarded = inject_guard_provider(&stubbed, "dev.nexora.shield.fixture.nexora.guard")
            .expect("guard provider accepts the stubbed delegate factory");
        let children = manifest_application_children(&guarded);
        assert!(
            children.iter().any(|(tag, attrs)| tag == "meta-data"
                && attrs
                    .iter()
                    .any(|(name, value)| name == "name"
                        && value == DELEGATE_COMPONENT_FACTORY_META_KEY)),
            "guard provider must preserve the delegate factory record, got {children:?}"
        );
        // Repointing twice refuses: the stub is already declared.
        assert!(set_app_component_factory(
            &rewritten,
            STUB_COMPONENT_FACTORY_BINARY_NAME,
            Some(CORE_COMPONENT_FACTORY_BINARY_NAME),
        )
        .is_err());
    }

    #[test]
    fn launcher_activities_read_from_fixture() {
        // Round 11 Paso 0, mechanism D: the exemption starts from
        // the manifest's launcher activities, raw as written.
        let manifest = fixture_manifest();
        assert_eq!(
            runtime_manifest_launcher_activities(&manifest).expect("read launchers"),
            vec![".MainActivity".to_owned()]
        );
        // The minSdk 24 fixture declares the same launcher.
        let plain = fixture_manifest_at("minsdk24_fixture/executor_fixture_minsdk24.apk");
        assert_eq!(
            runtime_manifest_launcher_activities(&plain).expect("read launchers"),
            vec![".MainActivity".to_owned()]
        );
    }

    #[test]
    fn set_application_name_keeps_custom_application_as_delegate() {
        let manifest = fixture_manifest();
        let foreign =
            set_application_name(&manifest, "Lcom/example/App;").expect("set foreign application");
        assert_eq!(
            runtime_manifest_application(&foreign).expect("read foreign application"),
            Some("Lcom/example/App;".to_owned())
        );
        let rewritten = set_application_name(&foreign, STUB_APPLICATION_BINARY_NAME)
            .expect("a custom Application is rewritten to the delegating stub, not rejected");
        assert_eq!(
            runtime_manifest_application(&rewritten).expect("read rewritten application"),
            Some(STUB_APPLICATION_BINARY_NAME.to_owned())
        );
        // The manifest itself still records the original Application as
        // the delegate, in a `<meta-data>` child of `<application>` —
        // by its binary name (the descriptor the foreign app was set
        // with resolves to `com.example.App`, the name the stub's
        // `Class.forName` needs).
        let children = manifest_application_children(&rewritten);
        assert!(
            children.iter().any(|(tag, attrs)| tag == "meta-data"
                && attrs
                    .iter()
                    .any(|(name, value)| name == "name" && value == DELEGATE_APPLICATION_META_KEY)
                && attrs
                    .iter()
                    .any(|(name, value)| name == "value" && value == "com.example.App")),
            "rewritten manifest must carry the delegate meta-data, got {children:?}"
        );
        // The rewritten manifest (stub + delegate record) passes the
        // guard provider audit.
        let with_provider =
            inject_guard_provider(&rewritten, "dev.nexora.shield.fixture.nexora.guard")
                .expect("guard provider accepts the stub with a delegated Application");
        assert_eq!(
            runtime_manifest_application(&with_provider).expect("read guarded application"),
            Some(STUB_APPLICATION_BINARY_NAME.to_owned())
        );
        // And the delegate record survives the provider injection.
        let children = manifest_application_children(&with_provider);
        assert!(
            children.iter().any(|(tag, attrs)| tag == "meta-data"
                && attrs
                    .iter()
                    .any(|(name, value)| name == "value" && value == "com.example.App")),
            "guard provider must preserve the delegate meta-data, got {children:?}"
        );
    }

    /// Direct children of `<application>` as `(tag, [(attribute name,
    /// string value)])`, for asserting on the rewritten manifest's
    /// shape without depending on chunk order.
    fn manifest_application_children(manifest: &[u8]) -> Vec<(String, Vec<(String, String)>)> {
        let strings = inspect_binary_xml(manifest).expect("manifest pool parses");
        let mut children = Vec::new();
        let mut offset = 8usize;
        let mut stack: Vec<String> = Vec::new();
        while offset < manifest.len() {
            let item = chunk(manifest, offset).expect("manifest chunk parses");
            if item.kind == ELEMENT_START {
                let tag = strings[usize32(manifest, offset + 20).expect("tag index")].clone();
                if stack.len() == 2 && stack[1] == "application" {
                    let first = offset
                        + 16
                        + usize::from(u16_at(manifest, offset + 24).expect("attr start"));
                    let mut attrs = Vec::new();
                    for n in 0..usize::from(u16_at(manifest, offset + 28).expect("attr count")) {
                        let attr = first + n * 20;
                        if u8_at(manifest, attr + 15).expect("attr type") == TYPE_STRING {
                            let name = strings
                                [usize32(manifest, attr + 4).expect("attr name index")]
                            .clone();
                            let value = strings
                                [usize32(manifest, attr + 16).expect("attr value index")]
                            .clone();
                            attrs.push((name, value));
                        }
                    }
                    children.push((tag.clone(), attrs));
                }
                stack.push(tag);
            } else if item.kind == ELEMENT_END {
                stack.pop().expect("balanced manifest");
            }
            offset += item.size;
        }
        children
    }

    /// One synthetic `ELEMENT_START` chunk for `audit_process_contract`:
    /// `attrs` are `(namespace string index, name string index, data
    /// type, data)`; string values are resolved through `strings`.
    fn audit_start_chunk(tag: u32, attrs: &[(u32, u32, u8, u32)]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(36 + attrs.len() * 20);
        bytes.extend(ELEMENT_START.to_le_bytes());
        bytes.extend(16u16.to_le_bytes());
        bytes.extend(
            u32::try_from(36 + attrs.len() * 20)
                .expect("chunk size fits")
                .to_le_bytes(),
        );
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(u32::MAX.to_le_bytes());
        bytes.extend(u32::MAX.to_le_bytes());
        bytes.extend(tag.to_le_bytes());
        bytes.extend(20u16.to_le_bytes());
        bytes.extend(20u16.to_le_bytes());
        bytes.extend(
            u16::try_from(attrs.len())
                .expect("attr count fits")
                .to_le_bytes(),
        );
        bytes.extend(0u16.to_le_bytes());
        bytes.extend(0u16.to_le_bytes());
        bytes.extend(0u16.to_le_bytes());
        for (namespace, name, kind, value) in attrs {
            bytes.extend(namespace.to_le_bytes());
            bytes.extend(name.to_le_bytes());
            bytes.extend(
                if *kind == TYPE_STRING {
                    *value
                } else {
                    u32::MAX
                }
                .to_le_bytes(),
            );
            bytes.extend(8u16.to_le_bytes());
            bytes.push(0);
            bytes.push(*kind);
            bytes.extend(value.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn audit_accepts_shield_component_factory() {
        // Round 11 Paso 0, mechanism A: the guard audit allows
        // exactly the Shield stub factory — it is Shield's own
        // code, vouched for like the stub Application — while a
        // foreign factory is still refused (see
        // audit_rejects_factory_and_backup_agent_separately).
        let strings = vec![
            ANDROID.to_owned(),
            "application".to_owned(),
            "name".to_owned(),
            STUB_APPLICATION_BINARY_NAME.to_owned(),
            "appComponentFactory".to_owned(),
            STUB_COMPONENT_FACTORY_BINARY_NAME.to_owned(),
        ];
        let android = 0u32;
        let application = 1u32;
        let stub = audit_start_chunk(application, &[(android, 4, TYPE_STRING, 5)]);
        assert!(audit_process_contract(
            &stub,
            0,
            &strings,
            STUB_APPLICATION_BINARY_NAME,
            STUB_COMPONENT_FACTORY_BINARY_NAME
        )
        .is_ok());
    }

    #[test]
    fn audit_rejects_factory_and_backup_agent_separately() {
        let strings = vec![
            ANDROID.to_owned(),
            "application".to_owned(),
            "name".to_owned(),
            STUB_APPLICATION_BINARY_NAME.to_owned(),
            "appComponentFactory".to_owned(),
            "com.example.Factory".to_owned(),
            "backupAgent".to_owned(),
            "com.example.Agent".to_owned(),
        ];
        let android = 0u32;
        let application = 1u32;
        // The stub itself is accepted.
        let stub = audit_start_chunk(application, &[(android, 2, TYPE_STRING, 3)]);
        assert!(audit_process_contract(
            &stub,
            0,
            &strings,
            STUB_APPLICATION_BINARY_NAME,
            STUB_COMPONENT_FACTORY_BINARY_NAME
        )
        .is_ok());
        // A foreign Application is rejected as an Application, not as
        // a factory/backup problem.
        let foreign = audit_start_chunk(application, &[(android, 2, TYPE_STRING, 5)]);
        let error = audit_process_contract(
            &foreign,
            0,
            &strings,
            STUB_APPLICATION_BINARY_NAME,
            STUB_COMPONENT_FACTORY_BINARY_NAME,
        )
        .expect_err("a foreign Application must be refused");
        assert!(
            error.to_string().contains("custom Application"),
            "unexpected error: {error}"
        );
        assert!(
            !error.to_string().contains("appComponentFactory"),
            "Application rejection must not mention the factory: {error}"
        );
        // Each of factory/backupAgent is rejected with its own field
        // name and value — never one shared block message.
        let factory = audit_start_chunk(application, &[(android, 4, TYPE_STRING, 5)]);
        let error = audit_process_contract(
            &factory,
            0,
            &strings,
            STUB_APPLICATION_BINARY_NAME,
            STUB_COMPONENT_FACTORY_BINARY_NAME,
        )
        .expect_err("a custom appComponentFactory must be refused");
        assert!(
            error.to_string().contains("appComponentFactory")
                && error.to_string().contains("com.example.Factory"),
            "unexpected error: {error}"
        );
        assert!(
            !error.to_string().contains("backupAgent"),
            "factory rejection must not mention backupAgent: {error}"
        );
        let backup = audit_start_chunk(application, &[(android, 6, TYPE_STRING, 7)]);
        let error = audit_process_contract(
            &backup,
            0,
            &strings,
            STUB_APPLICATION_BINARY_NAME,
            STUB_COMPONENT_FACTORY_BINARY_NAME,
        )
        .expect_err("a custom backupAgent must be refused");
        assert!(
            error.to_string().contains("backupAgent")
                && error.to_string().contains("com.example.Agent"),
            "unexpected error: {error}"
        );
        assert!(
            !error.to_string().contains("appComponentFactory"),
            "backup rejection must not mention appComponentFactory: {error}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one audit matrix: component processes allowed, application/provider refused
    fn audit_allows_component_processes_and_rejects_the_rest_separately() {
        // Bloqueo 3 (multiproceso): android:process on a
        // component is allowed (the guard provider is cloned
        // into that process); on <application> and on an app
        // <provider> it stays refused, each with its own
        // reason and the exact value; boolean
        // directBootAware passes the audit (the writer
        // neutralizes "true" to "false" in the shipped
        // manifest) while a non-boolean encoding is refused
        // with its own honest reason. No shared block
        // message anywhere.
        let strings = vec![
            ANDROID.to_owned(),           // 0
            "service".to_owned(),         // 1
            "receiver".to_owned(),        // 2
            "activity".to_owned(),        // 3
            "application".to_owned(),     // 4
            "provider".to_owned(),        // 5
            "process".to_owned(),         // 6
            ":vpn".to_owned(),            // 7
            "directBootAware".to_owned(), // 8
        ];
        let android = 0u32;
        for tag in [1u32, 2, 3] {
            let chunk = audit_start_chunk(tag, &[(android, 6, TYPE_STRING, 7)]);
            assert!(
                audit_process_contract(
                    &chunk,
                    0,
                    &strings,
                    STUB_APPLICATION_BINARY_NAME,
                    STUB_COMPONENT_FACTORY_BINARY_NAME
                )
                .is_ok(),
                "component process must be allowed for tag {}",
                strings[tag as usize]
            );
        }
        let application = audit_start_chunk(4, &[(android, 6, TYPE_STRING, 7)]);
        let error = audit_process_contract(
            &application,
            0,
            &strings,
            STUB_APPLICATION_BINARY_NAME,
            STUB_COMPONENT_FACTORY_BINARY_NAME,
        )
        .expect_err("application process must be refused");
        assert!(
            error.to_string().contains("android:process=':vpn'")
                && error.to_string().contains("<application>")
                && error.to_string().contains("renames the default process"),
            "unexpected error: {error}"
        );
        let provider = audit_start_chunk(5, &[(android, 6, TYPE_STRING, 7)]);
        let error = audit_process_contract(
            &provider,
            0,
            &strings,
            STUB_APPLICATION_BINARY_NAME,
            STUB_COMPONENT_FACTORY_BINARY_NAME,
        )
        .expect_err("provider process must be refused");
        assert!(
            error.to_string().contains("android:process=':vpn'")
                && error.to_string().contains("<provider>")
                && !error.to_string().contains("renames the default process"),
            "unexpected error: {error}"
        );
        // directBootAware: a boolean passes on any tag
        // ("true" is neutralized by the writer, "false" is
        // already safe); a non-boolean encoding (here a
        // reference, type 0x01) is refused fail-closed with
        // the pre-unlock reason, never flipped by guessing.
        let aware = audit_start_chunk(1, &[(android, 8, TYPE_BOOLEAN, u32::MAX)]);
        assert!(audit_process_contract(
            &aware,
            0,
            &strings,
            STUB_APPLICATION_BINARY_NAME,
            STUB_COMPONENT_FACTORY_BINARY_NAME
        )
        .is_ok());
        let unaware = audit_start_chunk(1, &[(android, 8, TYPE_BOOLEAN, 0)]);
        assert!(audit_process_contract(
            &unaware,
            0,
            &strings,
            STUB_APPLICATION_BINARY_NAME,
            STUB_COMPONENT_FACTORY_BINARY_NAME
        )
        .is_ok());
        let reference = audit_start_chunk(1, &[(android, 8, 0x01, 0x7f01_0001)]);
        let error = audit_process_contract(
            &reference,
            0,
            &strings,
            STUB_APPLICATION_BINARY_NAME,
            STUB_COMPONENT_FACTORY_BINARY_NAME,
        )
        .expect_err("non-boolean directBootAware must be refused");
        assert!(
            error.to_string().contains("directBootAware")
                && error.to_string().contains("not a boolean")
                && error.to_string().contains("before the device is unlocked")
                && error.to_string().contains("credential-encrypted"),
            "unexpected error: {error}"
        );
        // A component with both a process and boolean
        // directBootAware="true" passes: the clone covers
        // its process and the flip covers direct boot.
        let both = audit_start_chunk(
            1,
            &[
                (android, 6, TYPE_STRING, 7),
                (android, 8, TYPE_BOOLEAN, u32::MAX),
            ],
        );
        assert!(audit_process_contract(
            &both,
            0,
            &strings,
            STUB_APPLICATION_BINARY_NAME,
            STUB_COMPONENT_FACTORY_BINARY_NAME
        )
        .is_ok());
    }

    /// Multiprocess fixture manifest (Bloqueo 3): a
    /// `VpnService` in `:vpn` and a receiver in `:sync`, stub
    /// Application, compiled-XML shape with the resource-map
    /// bindings aapt2 writes (`name`, and `process` bound to
    /// its platform id in the fixture only — production code
    /// reuses whatever binding the manifest carries and
    /// never writes the id itself).
    fn multiprocess_manifest() -> Vec<u8> {
        // Pool indices: 0 android ns, 1 manifest, 2 package,
        // 3 com.example.vpn, 4 application, 5 name, 6 stub,
        // 7 service, 8 .VpnService, 9 process, 10 :vpn,
        // 11 intent-filter, 12 action,
        // 13 android.net.VpnService, 14 receiver,
        // 15 .SyncReceiver, 16 :sync.
        let strings = [
            ANDROID,
            "manifest",
            "package",
            "com.example.vpn",
            "application",
            "name",
            STUB_APPLICATION_BINARY_NAME,
            "service",
            ".VpnService",
            "process",
            ":vpn",
            "intent-filter",
            "action",
            "android.net.VpnService",
            "receiver",
            ".SyncReceiver",
            ":sync",
        ];
        let mut map = vec![0u32; strings.len()];
        map[5] = ATTR_NAME_ID;
        map[9] = 0x0101_0011;
        let mut body = hygiene_pool(&strings);
        body.extend(encode_map(&map).expect("resource map"));
        body.extend(hygiene_start(1, &[(u32::MAX, 2, 3, TYPE_STRING, 3)]));
        body.extend(hygiene_start(4, &[(0, 5, 6, TYPE_STRING, 6)]));
        body.extend(hygiene_start(
            7,
            &[(0, 5, 8, TYPE_STRING, 8), (0, 9, 10, TYPE_STRING, 10)],
        ));
        body.extend(hygiene_start(11, &[]));
        body.extend(hygiene_start(12, &[(0, 5, 13, TYPE_STRING, 13)]));
        body.extend(hygiene_end(12));
        body.extend(hygiene_end(11));
        body.extend(hygiene_end(7));
        body.extend(hygiene_start(
            14,
            &[(0, 5, 15, TYPE_STRING, 15), (0, 9, 16, TYPE_STRING, 16)],
        ));
        body.extend(hygiene_end(14));
        body.extend(hygiene_end(4));
        body.extend(hygiene_end(1));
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

    #[test]
    fn multiprocess_vpn_manifest_gets_one_guard_provider_per_process() {
        // Bloqueo 3 fixture: VpnService in :vpn + receiver in
        // :sync protect without rejection, and the output
        // manifest carries the default-process provider plus
        // one clone per secondary process, each with its
        // exact android:process and a unique authority.
        let manifest = multiprocess_manifest();
        let facts = manifest_process_facts(&manifest).expect("process facts");
        assert_eq!(
            facts.secondary_processes,
            vec![":vpn".to_owned(), ":sync".to_owned()]
        );
        assert!(!facts.direct_boot_aware);
        assert_eq!(facts.direct_boot_components, Vec::<String>::new());
        let guarded = inject_guard_provider(&manifest, "com.example.vpn.nexora.guard")
            .expect("multiprocess manifest must protect");
        let providers: Vec<Vec<(String, String)>> = manifest_application_children(&guarded)
            .into_iter()
            .filter(|(tag, _)| tag == "provider")
            .map(|(_, attrs)| attrs)
            .collect();
        assert_eq!(
            providers.len(),
            3,
            "one provider per process: {providers:?}"
        );
        let attr = |attrs: &[(String, String)], name: &str| {
            attrs
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        };
        for attrs in &providers {
            assert_eq!(attr(attrs, "name").as_deref(), Some(PROVIDER));
        }
        let by_process: Vec<(Option<String>, Option<String>)> = providers
            .iter()
            .map(|attrs| (attr(attrs, "process"), attr(attrs, "authorities")))
            .collect();
        assert_eq!(
            by_process,
            vec![
                (None, Some("com.example.vpn.nexora.guard".to_owned())),
                (
                    Some(":vpn".to_owned()),
                    Some("com.example.vpn.nexora.guard.vpn".to_owned())
                ),
                (
                    Some(":sync".to_owned()),
                    Some("com.example.vpn.nexora.guard.sync".to_owned())
                ),
            ]
        );
        // The original components survive untouched.
        let children = manifest_application_children(&guarded);
        assert!(children
            .iter()
            .any(|(tag, attrs)| tag == "service"
                && attr(attrs, "process").as_deref() == Some(":vpn")));
        assert!(children
            .iter()
            .any(|(tag, attrs)| tag == "receiver"
                && attr(attrs, "process").as_deref() == Some(":sync")));
        // Injecting twice refuses (provider namespace already
        // present), exactly like the single-process case.
        assert!(inject_guard_provider(&guarded, "com.example.vpn.nexora.guard").is_err());
    }

    /// Direct-boot fixture manifest: the `GhostNexoraVPN`
    /// 1.0.84 shape — a `VpnService` in `:vpn` plus two
    /// library services in the main process declaring
    /// `directBootAware="true"` (ML Kit component discovery
    /// and Room multi-instance invalidation, as their library
    /// manifests declare them) — optionally with the
    /// attribute on `<application>` itself (the default for
    /// every component).
    fn direct_boot_manifest(application_aware: bool) -> Vec<u8> {
        // Pool indices: 0 android ns, 1 manifest, 2 package,
        // 3 com.example.vpn, 4 application, 5 name, 6 stub,
        // 7 service, 8 .VpnService, 9 process, 10 :vpn,
        // 11 directBootAware,
        // 12 com.google.mlkit.common.internal.MlKitComponentDiscoveryService,
        // 13 androidx.room.MultiInstanceInvalidationService.
        let strings = [
            ANDROID,
            "manifest",
            "package",
            "com.example.vpn",
            "application",
            "name",
            STUB_APPLICATION_BINARY_NAME,
            "service",
            ".VpnService",
            "process",
            ":vpn",
            "directBootAware",
            "com.google.mlkit.common.internal.MlKitComponentDiscoveryService",
            "androidx.room.MultiInstanceInvalidationService",
        ];
        let mut map = vec![0u32; strings.len()];
        map[5] = ATTR_NAME_ID;
        map[9] = 0x0101_0011;
        // Fixture-only binding (production reuses whatever
        // binding the manifest carries, never writes an id).
        map[11] = 0x0101_ffff;
        let mut body = hygiene_pool(&strings);
        body.extend(encode_map(&map).expect("resource map"));
        body.extend(hygiene_start(1, &[(u32::MAX, 2, 3, TYPE_STRING, 3)]));
        let mut application_attrs = vec![(0, 5, 6, TYPE_STRING, 6)];
        if application_aware {
            application_attrs.push((0, 11, u32::MAX, TYPE_BOOLEAN, u32::MAX));
        }
        body.extend(hygiene_start(4, &application_attrs));
        body.extend(hygiene_start(
            7,
            &[(0, 5, 8, TYPE_STRING, 8), (0, 9, 10, TYPE_STRING, 10)],
        ));
        body.extend(hygiene_end(7));
        for service in [12u32, 13] {
            body.extend(hygiene_start(
                7,
                &[
                    (0, 5, service, TYPE_STRING, service),
                    (0, 11, u32::MAX, TYPE_BOOLEAN, u32::MAX),
                ],
            ));
            body.extend(hygiene_end(7));
        }
        body.extend(hygiene_end(4));
        body.extend(hygiene_end(1));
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

    #[test]
    fn direct_boot_library_services_are_neutralized_not_refused() {
        // The 1.0.84 blocker: boolean directBootAware="true"
        // on library services no longer rejects the build.
        // The facts name both components (what validation
        // warns about), the guarded manifest flips both to
        // "false" — nothing can start before unlock, the
        // guard included — the services themselves survive,
        // and the :vpn guard clone is still injected with
        // Maximum strictness untouched.
        for application_aware in [false, true] {
            let manifest = direct_boot_manifest(application_aware);
            let facts = manifest_process_facts(&manifest).expect("process facts");
            assert!(facts.direct_boot_aware);
            assert_eq!(facts.secondary_processes, vec![":vpn".to_owned()]);
            let expected_components = if application_aware {
                vec![
                    format!("<application> {STUB_APPLICATION_BINARY_NAME}"),
                    "<service> com.google.mlkit.common.internal.MlKitComponentDiscoveryService"
                        .to_owned(),
                    "<service> androidx.room.MultiInstanceInvalidationService".to_owned(),
                ]
            } else {
                vec![
                    "<service> com.google.mlkit.common.internal.MlKitComponentDiscoveryService"
                        .to_owned(),
                    "<service> androidx.room.MultiInstanceInvalidationService".to_owned(),
                ]
            };
            assert_eq!(facts.direct_boot_components, expected_components);
            let guarded = inject_guard_provider(&manifest, "com.example.vpn.nexora.guard")
                .expect("directBootAware library services must protect");
            let shipped = manifest_process_facts(&guarded).expect("shipped facts");
            assert!(
                !shipped.direct_boot_aware,
                "no component may start pre-unlock"
            );
            assert_eq!(shipped.direct_boot_components, Vec::<String>::new());
            assert_eq!(shipped.secondary_processes, vec![":vpn".to_owned()]);
            // The library services and both guard providers
            // (default + :vpn clone) survive; no provider is
            // direct-boot aware.
            let children = manifest_application_children(&guarded);
            let names: Vec<&str> = children
                .iter()
                .filter_map(|(_, attrs)| {
                    attrs
                        .iter()
                        .find(|(key, _)| key == "name")
                        .map(|(_, value)| value.as_str())
                })
                .collect();
            assert!(
                names.contains(&"com.google.mlkit.common.internal.MlKitComponentDiscoveryService")
            );
            assert!(names.contains(&"androidx.room.MultiInstanceInvalidationService"));
            assert_eq!(names.iter().filter(|name| **name == PROVIDER).count(), 2);
        }
    }

    /// Phase F task 5: minimal compiled-XML builder for hygiene
    /// tests (UTF-16 pool, no resource map — the same shape
    /// `android_binary_xml`'s own test builder emits).
    fn hygiene_pool(strings: &[&str]) -> Vec<u8> {
        let mut payload = Vec::new();
        for word in [
            u32::try_from(strings.len()).expect("pool count"),
            0,
            0,
            28 + 4 * u32::try_from(strings.len()).expect("pool count"),
            0,
        ] {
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

    fn hygiene_start(name_idx: u32, attrs: &[(u32, u32, u32, u8, u32)]) -> Vec<u8> {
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

    fn hygiene_end(name_idx: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(0x0103u16.to_le_bytes());
        out.extend(16u16.to_le_bytes());
        out.extend(24u32.to_le_bytes());
        for word in [0, u32::MAX, u32::MAX, name_idx] {
            out.extend(word.to_le_bytes());
        }
        out
    }

    fn hygiene_manifest() -> Vec<u8> {
        // Pool indices: 0 android ns, 1 manifest, 2 package,
        // 3 com.example, 4 versionCode, 5 compileSdkVersion,
        // 6 platformBuildVersionName, 7 application, 8 name,
        // 9 .MainActivity, 10 "16".
        let strings = [
            ANDROID,
            "manifest",
            "package",
            "com.example",
            "versionCode",
            "compileSdkVersion",
            "platformBuildVersionName",
            "application",
            "name",
            ".MainActivity",
            "16",
        ];
        let mut body = hygiene_pool(&strings);
        body.extend(hygiene_start(
            1,
            &[
                (u32::MAX, 2, 3, TYPE_STRING, 3),
                (0, 4, u32::MAX, 0x10, 1),
                (0, 5, u32::MAX, 0x10, 35),
                (u32::MAX, 6, 10, TYPE_STRING, 10),
            ],
        ));
        // The same compileSdkVersion name+namespace on a NON-root
        // element is outside the allowlist scope and must survive.
        body.extend(hygiene_start(
            7,
            &[(0, 8, 9, TYPE_STRING, 9), (0, 5, u32::MAX, 0x10, 35)],
        ));
        body.extend(hygiene_end(7));
        body.extend(hygiene_end(1));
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

    /// Phase F task 5: the hygiene allowlist removes exactly the
    /// two build stamps present on the synthetic root, records each
    /// removal by name+value, and leaves every non-allowlisted
    /// attribute (versionCode, package, the same-named attribute on
    /// a non-root element) untouched. A second strip is a no-op.
    #[test]
    fn hygiene_strip_removes_only_allowlisted_root_attributes() {
        let manifest = hygiene_manifest();
        let (stripped, removals) =
            strip_manifest_hygiene_attributes(&manifest).expect("hygiene strip");
        assert_eq!(
            removals,
            vec![
                ManifestHygieneRemoval {
                    field: "manifest android:compileSdkVersion".to_owned(),
                    value: "35".to_owned(),
                },
                ManifestHygieneRemoval {
                    field: "manifest platformBuildVersionName".to_owned(),
                    value: "16".to_owned(),
                },
            ],
            "each removal named, in attribute order"
        );
        let strings = inspect_binary_xml(&stripped).expect("stripped manifest parses");
        assert_eq!(
            strings,
            inspect_binary_xml(&manifest).expect("original parses"),
            "string pool unchanged"
        );
        let root_names: Vec<String> = root_element_attributes(&stripped)
            .expect("root attributes")
            .iter()
            .map(|(_, name_idx, ..)| strings[*name_idx as usize].clone())
            .collect();
        assert_eq!(
            root_names,
            vec!["package".to_owned(), "versionCode".to_owned()],
            "only the allowlisted root attributes were removed"
        );
        // The non-root compileSdkVersion survived: walk the chunks
        // and count attributes named compileSdkVersion overall.
        let mut remaining = 0_usize;
        let mut offset = 8_usize;
        while offset < stripped.len() {
            let item = chunk(&stripped, offset).expect("chunk");
            if item.kind == ELEMENT_START {
                for n in 0..usize::from(u16_at(&stripped, offset + 28).expect("count")) {
                    let at = offset
                        + 16
                        + usize::from(u16_at(&stripped, offset + 24).expect("start"))
                        + n * 20;
                    if strings[usize32(&stripped, at + 4).expect("name")] == "compileSdkVersion" {
                        remaining += 1;
                    }
                }
            }
            offset += item.size;
        }
        assert_eq!(remaining, 1, "the non-root namesake attribute survives");
        let (again, removals) = strip_manifest_hygiene_attributes(&stripped).expect("second strip");
        assert!(removals.is_empty(), "second strip removes nothing");
        assert_eq!(again, stripped, "second strip is byte-identical");
    }

    /// Phase F task 5: a manifest without build stamps (the
    /// executor fixture) strips nothing and returns the input
    /// byte-identical — hygiene never invents removals.
    #[test]
    fn hygiene_strip_is_noop_without_allowlisted_attributes() {
        let manifest = fixture_manifest();
        let (stripped, removals) =
            strip_manifest_hygiene_attributes(&manifest).expect("hygiene strip");
        assert!(removals.is_empty(), "fixture carries no build stamps");
        assert_eq!(stripped, manifest);
    }

    #[test]
    fn guard_provider_accepts_stub_but_refuses_foreign_application() {
        let manifest = fixture_manifest();
        let stubbed = set_application_name(&manifest, STUB_APPLICATION_BINARY_NAME)
            .expect("set stub application name");
        let with_provider =
            inject_guard_provider(&stubbed, "dev.nexora.shield.fixture.nexora.guard")
                .expect("guard provider accepts the stub Application");
        assert_eq!(
            runtime_manifest_application(&with_provider).expect("read guarded application"),
            Some(STUB_APPLICATION_BINARY_NAME.to_owned())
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
