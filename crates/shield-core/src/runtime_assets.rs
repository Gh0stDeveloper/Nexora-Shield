use super::AndroidRuntimePlan;
use crate::{
    packer::{
        pack_dex, packed_asset_file_name, packed_asset_name, packed_dex_loader_smali_for_profile,
        packed_dex_loader_smali_opaque, stub_application_smali, LoaderAssetNames, PackedDexAsset,
        PackedDexDelivery, PackerError, PackingSchedule,
    },
    runtime_smali::refuse,
    CoreError, Result,
};
use nexora_shield_dex::{DexParser, DexValidator};
use nexora_shield_package::{read_decoded_entry, read_zip_directory};
use std::collections::{BTreeMap, BTreeSet};

/// Grupo 4 (O4) per-asset size bound: the runtime asset
/// stream reads at most this many plaintext bytes (the
/// existing protected-asset contract), so a larger asset
/// cannot be sealed without breaking its reader.
pub const O4_MAX_ASSET_BYTES: u64 = 1024 * 1024;

/// Pack one DEX unit for Option B delivery: the packed bytes go to
/// an opaque `assets/<32 hex>` asset in production (legacy
/// `assets/nexora-shield/packed/<stem>.dat` only without a name
/// key) and are loaded by the
/// generated stub Application through the runtime-chosen loader
/// (`InMemoryDexClassLoader` on API 26+, the on-disk loader on API
/// 24–25; round 10 phase E).
/// There is no key: the layer is encoding/obfuscation, not encryption
/// (see `crate::packer` docs). The original `classes*.dex` entry is dropped
/// from the rebuilt APK by the rebuild stage; this function only produces
/// the `(asset_name, packed_bytes)` pair.
///
/// With a content schedule (`Some`), the unit is packed with the v2
/// AEAD format instead (round 10 phase A): same asset path, same
/// loader contract, but the body is ciphertext under the per-unit
/// content key. `None` keeps the v1 encoding (the integrated lane,
/// which has no content schedule).
///
/// Round 11 Fase A: the packing schedule carries the run's white-box
/// tables when the executor built them, so a `Some` packing packs
/// the wrapped-key v2 layout (`PackingSchedule::pack_unit`); a
/// schedule without tables packs the legacy v2 layout.
/// # Errors
/// Rejects non-canonical DEX names and units over the 64 MiB packer limit.
pub fn pack_dex_asset(
    dex_name: &str,
    dex_bytes: &[u8],
    packing: Option<&PackingSchedule>,
) -> Result<(String, Vec<u8>)> {
    let legacy_asset = packed_asset_name(dex_name).map_err(|error| match error {
        PackerError::TooLarge | PackerError::Corrupt(_) | PackerError::BadName => {
            CoreError::InvalidRequest(error.to_string())
        }
    })?;
    // Opaque production naming: `assets/<32 hex>` per canonical
    // unit index. The token doubles as the v2 logical unit id
    // (file name of the asset path), so the stub, the host
    // verifiers and the native open all derive the same id from
    // the asset name itself — no `classes*.dat` anywhere.
    let asset = match packing.and_then(|packing| {
        let stem = dex_name.strip_suffix(".dex")?;
        let index = if stem == "classes" {
            0
        } else {
            stem.strip_prefix("classes")?.parse::<u32>().ok()? - 1
        };
        packing.packed_asset_path_opaque(index)
    }) {
        Some(opaque) => opaque,
        None => legacy_asset,
    };
    let packed = match packing {
        Some(packing) => {
            let unit_name = packed_asset_file_name(&asset);
            packing.pack_unit(dex_bytes, unit_name)
        }
        None => pack_dex(dex_bytes),
    }
    .map_err(|error| match error {
        PackerError::TooLarge | PackerError::Corrupt(_) | PackerError::BadName => {
            CoreError::InvalidRequest(error.to_string())
        }
    })?;
    Ok((asset, packed))
}

impl AndroidRuntimePlan {
    /// Data-protection entry point for the production executor (round 4):
    /// pack every transformed DEX unit into a `.dat` asset and generate
    /// the stub Application + loader Smali that load it in memory.
    ///
    /// This is the only caller of `pack_dex_asset` — the executor calls
    /// this method, not the primitive, so the packed set is always built
    /// as one validated unit: every input must be a canonical
    /// `classes*.dex` name holding a DEX that still parses and validates
    /// (a transformed DEX that no longer parses is refused, never
    /// packed), and at least one unit is required (packing zero units
    /// and claiming data-protection is a no-op, and no-ops fail closed).
    ///
    /// Option B: there is no key anywhere. The `.dat` layer is
    /// encoding/obfuscation, not encryption (see `crate::packer` docs).
    ///
    /// Round 10 phase A: with a content schedule (`Some`), the proof
    /// bytes are v2 AEAD seals under the per-unit content keys; the
    /// rebuild stage re-packs the call-site-rewritten bytes under the
    /// same schedule (see `AndroidRuntimePlan::packing_schedule`), so
    /// proof and shipped bytes are the same format. `None` keeps the
    /// v1 encoding.
    ///
    /// # Rebuild contract (the executor owns this)
    ///
    /// The returned delivery is not an APK: the rebuild stage must
    /// (1) **delete each original `classes*.dex` entry** from the APK
    /// (the packed asset replaces it — coexisting with the original
    /// protects nothing), (2) add every returned asset at its
    /// `asset_name`, (3) assemble `stub_application_smali` +
    /// `loader_smali` into the APK renamed to the per-build stub
    /// class names (`rename_stub_smali` + `StubClassNames`; the
    /// legacy fixed names in the generated Smali never ship)
    /// and rewrite the manifest's `android:name` to the renamed
    /// stub, and (4) verify the rebuilt APK
    /// (the loader is `InMemoryDexClassLoader` on API 26+, the on-disk
    /// loader on API 24–25 under Standard/Custom).
    /// `original_application` is the app's own `Application` class —
    /// a Smali descriptor (e.g. `Lcom/example/App;`) or a binary name
    /// (e.g. `com.example.App`, as read from the manifest) — or `None`
    /// when the app uses the default `Application`. A manifest-relative
    /// name (`".App"`) must already be resolved to a fully-qualified
    /// binary name by the caller (see
    /// [`crate::packer::resolve_delegate_binary_name`]); the stub
    /// cannot resolve it, because it does not know the package.
    ///
    /// # Errors
    ///
    /// Rejects an empty unit set, non-canonical DEX names, units that do
    /// not parse or validate as DEX, and units over the 64 MiB packer
    /// limit.
    pub fn pack_transformed_dex(
        units: &BTreeMap<String, Vec<u8>>,
        original_application: Option<&str>,
        packing: Option<&PackingSchedule>,
        require_hardware_keystore: bool,
    ) -> Result<PackedDexDelivery> {
        if units.is_empty() {
            return Err(refuse(
                "data-protection requires at least one transformed DEX unit to pack",
            ));
        }
        let mut assets = Vec::with_capacity(units.len());
        for (dex_name, dex_bytes) in units {
            let dex = DexParser::parse(dex_bytes).map_err(|error| {
                CoreError::InvalidRequest(format!(
                    "transformed DEX unit '{dex_name}' does not parse: {error}"
                ))
            })?;
            let _ = DexValidator::validate(&dex).map_err(|error| {
                CoreError::InvalidRequest(format!(
                    "transformed DEX unit '{dex_name}' does not validate: {error}"
                ))
            })?;
            let (asset_name, packed_bytes) = pack_dex_asset(dex_name, dex_bytes, packing)?;
            assets.push(PackedDexAsset {
                dex_name: dex_name.clone(),
                asset_name,
                packed_bytes,
            });
        }
        Ok(PackedDexDelivery {
            assets,
            stub_application_smali: stub_application_smali(original_application),
            // Round 11 keystore diagnostic: bake the run profile
            // into the loader stub so the on-device diagnostic
            // file can name the profile that produced the APK.
            loader_smali: match packing.filter(|schedule| schedule.opaque_asset_names()) {
                Some(schedule) => {
                    let unit_tokens = (0..units.len())
                        .map(|index| {
                            let path = schedule
                                .packed_asset_path_opaque(u32::try_from(index).unwrap_or(u32::MAX))
                                .ok_or_else(|| refuse("opaque packed asset name missing"))?;
                            Ok::<String, CoreError>(
                                path.rsplit('/').next().unwrap_or(&path).to_owned(),
                            )
                        })
                        .collect::<Result<Vec<_>>>()?;
                    let native_tokens = ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"]
                        .iter()
                        .map(|abi| {
                            let path = schedule
                                .native_container_path_opaque(abi)
                                .ok_or_else(|| refuse("opaque native container name missing"))?;
                            Ok::<(String, String), CoreError>((
                                (*abi).to_owned(),
                                path.rsplit('/').next().unwrap_or(&path).to_owned(),
                            ))
                        })
                        .collect::<Result<Vec<_>>>()?;
                    packed_dex_loader_smali_opaque(
                        units.len(),
                        require_hardware_keystore,
                        schedule.loader_profile.as_str(),
                        &LoaderAssetNames {
                            unit_tokens,
                            native_tokens,
                        },
                    )
                }
                None => packed_dex_loader_smali_for_profile(
                    units.len(),
                    require_hardware_keystore,
                    packing.map_or("unknown", |schedule| schedule.loader_profile.as_str()),
                ),
            },
        })
    }
}

pub(super) const STREAM: &str = "Ldev/nexora/shield/ResourceInputStream;";
pub(super) const OPEN: &str =
    "Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;";
pub(super) const OPEN_MODE: &str =
    "Landroid/content/res/AssetManager;->open(Ljava/lang/String;I)Ljava/io/InputStream;";

impl AndroidRuntimePlan {
    /// Encrypt explicit raw assets and bind every direct AssetManager.open use site.
    /// # Errors
    /// Rejects native/reflection/dynamic asset access, unsupported descriptors and unobserved accesses.
    pub fn with_protected_assets(mut self, paths: &[String]) -> Result<Self> {
        if paths.is_empty() || !self.assets.is_empty() || self.guard.is_some() {
            return Err(refuse(
                "assets require one explicit selection before guard binding",
            ));
        }
        let directory = read_zip_directory(&self.snapshot.path())?;
        let manifest = directory
            .entries
            .iter()
            .find(|e| e.name == "AndroidManifest.xml")
            .ok_or_else(|| refuse("missing asset manifest"))?;
        let bytes = read_decoded_entry(&self.snapshot.path(), manifest, 16 * 1024 * 1024)?;
        let (_, sdk) = crate::android_binary_xml::runtime_manifest_contract(&bytes)?;
        if sdk < 28 {
            return Err(refuse("asset stream compatibility requires minSdk 28; older stream contracts are unverified"));
        }
        if directory.entries.iter().any(|e| e.name.starts_with("lib/")) {
            return Err(refuse(
                "asset encryption cannot prove existing native access contracts",
            ));
        }
        let opens = inspect_access(&self.units)?;
        let mut unique = BTreeSet::new();
        for path in paths {
            if !unique.insert(path)
                || !path.starts_with("assets/")
                || path.starts_with("assets/nexora-shield/")
            {
                return Err(refuse("duplicate or reserved asset selection"));
            }
            let entry = directory
                .entries
                .iter()
                .find(|e| &e.name == path)
                .ok_or_else(|| refuse("selected asset is missing"))?;
            let bytes = read_decoded_entry(&self.snapshot.path(), entry, 1024 * 1024)?;
            let slot =
                u32::try_from(256 + self.assets.len()).map_err(|_| refuse("too many assets"))?;
            let slot = self
                .diversity
                .as_ref()
                .map_or(Ok(slot), |d| d.slot(slot - 256, true))?;
            let encrypted = self
                .image
                .protect_resource(slot, path, bytes)
                .map_err(|_| refuse("asset encryption failed"))?;
            self.assets.insert(path.clone(), encrypted);
        }
        self.asset_calls = opens;
        self.context.verify_input_unchanged()?;
        Ok(self)
    }
}

impl AndroidRuntimePlan {
    /// Grupo 4 (O4): AEAD-seal the app's own assets selected
    /// by the resolved module selection, under the build's
    /// content schedule (per-asset key, `KeyDomain::Resource`;
    /// see `RuntimeImage::protect_resource_encrypted`).
    ///
    /// Selection semantics (the user chooses):
    /// * `o4-assets` non-empty: exactly those paths. A named
    ///   asset that is missing, oversized or blocked by a
    ///   global contract (minSdk, native libraries, dynamic
    ///   access) fails the run closed with the exact reason —
    ///   the user named a sensitive file, so shipping it in
    ///   clear silently would be the dishonest outcome.
    /// * `o4-assets` empty: every eligible `assets/` file
    ///   except `o4-exclude`. Ineligible assets (oversized,
    ///   excluded, globally blocked) stay in clear and are
    ///   recorded in the outcome with the exact reason; the
    ///   Android-read resources present in the APK
    ///   (`AndroidManifest.xml`, `resources.arsc`, `res/**`)
    ///   are recorded the same way — Android reads them
    ///   directly, so sealing them would break the app.
    ///
    /// Either way the outcome lands on the plan
    /// (`o4_outcome`) for the module-application derivation:
    /// O4 records applied only when at least one asset was
    /// actually sealed.
    /// # Errors
    /// Rejects sealing after guard binding, a second asset
    /// selection, and (explicit list only) any named asset
    /// that cannot be sealed, with the exact reason.
    #[allow(clippy::too_many_lines)]
    pub fn with_o4_assets(
        mut self,
        selection: &crate::ResolvedModuleSelection,
        schedule: &nexora_shield_crypto::KeySchedule,
    ) -> Result<Self> {
        if !self.assets.is_empty() || self.guard.is_some() {
            return Err(refuse(
                "o4 asset encryption requires one selection before guard binding",
            ));
        }
        let explicit = !selection.o4_assets.is_empty();
        let directory = read_zip_directory(&self.snapshot.path())?;
        let manifest = directory
            .entries
            .iter()
            .find(|e| e.name == "AndroidManifest.xml")
            .ok_or_else(|| refuse("missing asset manifest"))?;
        let manifest_bytes = read_decoded_entry(&self.snapshot.path(), manifest, 16 * 1024 * 1024)?;
        let (_, sdk) = crate::android_binary_xml::runtime_manifest_contract(&manifest_bytes)?;
        // Global blockers of the existing asset-stream
        // contract, kept exact: below minSdk 28 the stream
        // contract is unverified, a native library could read
        // assets outside the rewritten AssetManager.open sites,
        // and dynamic/reflective access cannot be bound.
        let mut blocker: Option<String> = None;
        if sdk < 28 {
            blocker = Some(format!(
                "asset stream compatibility requires minSdk 28; this APK declares minSdk {sdk}, so its assets stay in clear"
            ));
        } else if directory.entries.iter().any(|e| e.name.starts_with("lib/")) {
            blocker = Some(
                "asset encryption cannot prove existing native access contracts (the APK ships lib/ libraries that could read assets outside AssetManager.open)"
                    .into(),
            );
        }
        let opens = match inspect_access(&self.units) {
            Ok(opens) => opens,
            Err(error) => {
                if blocker.is_none() {
                    blocker = Some(error.to_string());
                }
                0
            }
        };
        let mut outcome = crate::O4Outcome::default();
        if !explicit {
            // Record what Android reads directly and O4 must
            // never seal, present in this APK, with the reason.
            for entry in &directory.entries {
                let reason = if entry.name == "AndroidManifest.xml" {
                    Some("Android reads the manifest directly at install and launch; sealing it would break the app")
                } else if entry.name == "resources.arsc" {
                    Some("Android reads resources.arsc directly to resolve every resource id; sealing it would break the app")
                } else if entry.name.starts_with("res/") && !entry.name.ends_with('/') {
                    Some("Android reads res/ resources (layouts, drawables, values) directly through the resource table; sealing them would break the app")
                } else {
                    None
                };
                if let Some(reason) = reason {
                    outcome.skipped.push(crate::AssetSkipped {
                        path: entry.name.clone(),
                        reason: reason.into(),
                    });
                }
            }
        }
        let candidates: Vec<String> = if explicit {
            selection.o4_assets.clone()
        } else {
            let mut all: Vec<String> = directory
                .entries
                .iter()
                .filter(|entry| {
                    entry.name.starts_with("assets/")
                        && !entry.name.starts_with("assets/nexora-shield/")
                        && !entry.name.ends_with('/')
                })
                .map(|entry| entry.name.clone())
                .collect();
            all.sort();
            all
        };
        for path in &candidates {
            if selection.o4_exclude.contains(path) {
                outcome.skipped.push(crate::AssetSkipped {
                    path: path.clone(),
                    reason: "excluded by the user in o4-exclude; ships in clear".into(),
                });
                continue;
            }
            let entry = directory.entries.iter().find(|e| &e.name == path);
            let Some(entry) = entry else {
                // Explicit list only: the all-assets candidate
                // set comes from the directory itself.
                return Err(refuse(&format!(
                    "o4-assets names '{path}' but the APK has no such entry; refusing to ship it unencrypted"
                )));
            };
            if u64::from(entry.uncompressed_size) > O4_MAX_ASSET_BYTES {
                let reason = format!(
                    "asset is {} bytes, over the {O4_MAX_ASSET_BYTES}-byte bound of the runtime asset stream; it stays in clear",
                    entry.uncompressed_size
                );
                if explicit {
                    return Err(refuse(&format!(
                        "o4-assets names '{path}' but {reason}; refusing to ship it unencrypted"
                    )));
                }
                outcome.skipped.push(crate::AssetSkipped {
                    path: path.clone(),
                    reason,
                });
                continue;
            }
            if let Some(reason) = &blocker {
                if explicit {
                    return Err(refuse(&format!(
                        "o4-assets names '{path}' but it cannot be sealed: {reason}; refusing to ship it unencrypted"
                    )));
                }
                outcome.skipped.push(crate::AssetSkipped {
                    path: path.clone(),
                    reason: reason.clone(),
                });
                continue;
            }
            let bytes = read_decoded_entry(
                &self.snapshot.path(),
                entry,
                usize::try_from(O4_MAX_ASSET_BYTES).unwrap_or(usize::MAX),
            )?;
            let slot =
                u32::try_from(256 + self.assets.len()).map_err(|_| refuse("too many assets"))?;
            let slot = self
                .diversity
                .as_ref()
                .map_or(Ok(slot), |d| d.slot(slot - 256, true))?;
            let sealed = self
                .image
                .protect_resource_encrypted(slot, path, &bytes, schedule)
                .map_err(|_| refuse("o4 asset encryption failed"))?;
            self.assets.insert(path.clone(), sealed);
            outcome.encrypted.push(path.clone());
        }
        if outcome.encrypted.is_empty() {
            outcome.not_applied_reason = Some(if candidates.is_empty() {
                "module o4 is selected but the APK has no assets/ files to encrypt".into()
            } else if let Some(reason) = &blocker {
                format!("module o4 encrypted no asset: {reason}")
            } else {
                "module o4 encrypted no asset: every candidate was excluded or ineligible (see the per-asset record)"
                    .into()
            });
        } else {
            self.asset_calls = opens;
        }
        self.o4_outcome = outcome;
        self.context.verify_input_unchanged()?;
        Ok(self)
    }
}

fn inspect_access(units: &[nexora_shield_dex::DexInput]) -> Result<usize> {
    let mut opens = 0;
    for unit in units {
        let dex = DexParser::parse(&unit.bytes).map_err(|_| refuse("invalid asset DEX"))?;
        for t in &dex.types {
            let name = dex
                .string(t.descriptor_idx)
                .ok_or_else(|| refuse("invalid asset type"))?;
            if name == STREAM
                || name.starts_with("Landroid/content/res/AssetManager$")
                || name.starts_with("Ljava/lang/reflect/")
                || name.starts_with("Ljava/lang/invoke/")
                || name.contains("ClassLoader;")
                || name.starts_with("Landroid/webkit/")
                || name.starts_with("Ljava/util/zip/Zip")
                || name.starts_with("Ljava/util/jar/Jar")
            {
                return Err(refuse(
                    "asset stream casts or dynamic access require a verified binder",
                ));
            }
        }
        for method in &dex.methods {
            let owner = dex
                .type_descriptor(u32::from(method.class_idx))
                .ok_or_else(|| refuse("invalid asset owner"))?;
            let name = dex
                .string(method.name_idx)
                .ok_or_else(|| refuse("invalid asset method"))?;
            if owner == "Landroid/content/res/AssetManager;" {
                if name != "open" && name != "list" {
                    return Err(refuse(
                        "unsupported asset file-descriptor or dynamic manager access",
                    ));
                }
                if name == "open" {
                    let proto = &dex.protos[usize::from(method.proto_idx)];
                    let result = dex.type_descriptor(proto.return_type_idx).unwrap_or("");
                    let parameters = proto
                        .parameters
                        .iter()
                        .map(|i| dex.type_descriptor(u32::from(*i)).unwrap_or(""))
                        .collect::<Vec<_>>();
                    if result != "Ljava/io/InputStream;"
                        || !(parameters == ["Ljava/lang/String;"]
                            || parameters == ["Ljava/lang/String;", "I"])
                    {
                        return Err(refuse("unsupported AssetManager.open overload"));
                    }
                }
            }
            if owner == "Ljava/lang/Class;"
                || (owner == "Ljava/lang/Object;" && name == "getClass")
                || name == "createPackageContext"
                || name == "createContextForSplit"
                || name == "getResourcesForApplication"
            {
                return Err(refuse(
                    "foreign or reflective asset manager access requires a verified binder",
                ));
            }
        }
        for code in dex.code_items.values() {
            for instruction in &code.instructions {
                if matches!(instruction.opcode, 0xfa..=0xfd) {
                    return Err(refuse(
                        "dynamic invocation is outside the asset access contract",
                    ));
                }
                if let Some((kind, index)) = instruction.reference {
                    if kind == nexora_shield_dex::ReferenceKind::Method {
                        let m = &dex.methods[index as usize];
                        if dex.type_descriptor(u32::from(m.class_idx))
                            == Some("Landroid/content/res/AssetManager;")
                            && dex.string(m.name_idx) == Some("open")
                        {
                            if !matches!(instruction.opcode, 0x6e | 0x74) {
                                return Err(refuse("unsupported asset dispatch"));
                            }
                            opens += 1;
                        }
                    }
                }
            }
        }
    }
    if opens == 0 {
        return Err(refuse(
            "selected assets have no direct AssetManager.open access",
        ));
    }
    Ok(opens)
}

pub(super) fn rewrite(source: &str) -> Result<(String, usize)> {
    let mut count = 0;
    let mut result = String::new();
    for line in source.lines() {
        let target = if line.trim_end().ends_with(OPEN_MODE) {
            Some((OPEN_MODE,"openAsset(Landroid/content/res/AssetManager;Ljava/lang/String;I)Ljava/io/InputStream;"))
        } else if line.trim_end().ends_with(OPEN) {
            Some((OPEN,"openAsset(Landroid/content/res/AssetManager;Ljava/lang/String;)Ljava/io/InputStream;"))
        } else {
            None
        };
        let line = if let Some((original, replacement)) = target {
            let line = if line.trim_start().starts_with("invoke-virtual/range ") {
                line.replacen("invoke-virtual/range", "invoke-static/range", 1)
            } else if line.trim_start().starts_with("invoke-virtual ") {
                line.replacen("invoke-virtual", "invoke-static", 1)
            } else {
                return Err(refuse("unsupported asset Smali dispatch"));
            };
            count += 1;
            line.replace(
                original,
                &format!("Ldev/nexora/shield/NativeShield;->{replacement}"),
            )
        } else {
            line.to_owned()
        };
        result.push_str(&line);
        result.push('\n');
    }
    Ok((result, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn asset_invocations_preserve_registers_range_and_overload_contracts() -> Result<()> {
        let source=format!(".class LA;\ninvoke-virtual {{v1, v2}}, {OPEN}\ninvoke-virtual/range {{v5 .. v7}}, {OPEN_MODE}\nreturn-object v0\n");
        let (updated, count) = rewrite(&source)?;
        assert_eq!(count, 2);
        assert!(updated.contains("invoke-static {v1, v2}, Ldev/nexora/shield/NativeShield;->openAsset(Landroid/content/res/AssetManager;Ljava/lang/String;)Ljava/io/InputStream;"));
        assert!(updated.contains("invoke-static/range {v5 .. v7}, Ldev/nexora/shield/NativeShield;->openAsset(Landroid/content/res/AssetManager;Ljava/lang/String;I)Ljava/io/InputStream;"));
        assert!(updated.ends_with("return-object v0\n"));
        assert!(rewrite(&format!("invoke-direct {{v1,v2}}, {OPEN}")).is_err());
        Ok(())
    }
}
