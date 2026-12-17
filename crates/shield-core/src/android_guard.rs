use super::{AndroidRuntimePlan, RuntimePayloads};
use crate::{runtime_smali::refuse, Result};
use ed25519_dalek::SigningKey;
use nexora_shield_crypto::{
    derive_asset_name_key, derive_content_root, derive_content_root_gated, hex_lower,
    BuildIdentity, ContentKeyGate, KeySchedule, StubClassNames,
};
use nexora_shield_dex::canonical_dex_index;
use nexora_shield_integrity::{
    apk_guard_path, apk_guard_path_opaque, ApkGuardPayload, ArtifactIntegrity, ArtifactKind,
    CertificateBinding, CertificatePolicy, DexIntegrity, DistributionConfig, IntegrityManifest,
    IntegrityManifestInput, PackageBinding, ResponsePolicy, Sha256Digest, SignedApkGuard,
    DEFAULT_DEX_CHUNK_BYTES, MAX_GUARD_DECODED_BYTES,
};
use nexora_shield_native::RuntimeEntryKind;
use nexora_shield_package::{is_legacy_signature_entry, read_decoded_entry, read_zip_directory};
use nexora_shield_rasp::{CompiledPolicy, PolicyMode, PolicySpec};
use std::collections::BTreeSet;

/// Where the ordinary executor obtains its APK-guard signing key.
///
/// The guard signing key is build-private material, exactly like the
/// diversity seed — and the ordinary lane has no private-input contract
/// for it either (no `.nshield-private` config). The same decision
/// applies (see `DiversitySeedSource`):
///
/// * `Explicit` — caller-supplied 32 bytes. This is the only source that
///   keeps a stable guard identity across builds; the CLI/env plumbing
///   for it is executor-core follow-up work.
/// * `Ephemeral` — fresh OS-entropy bytes per build. The guard still
///   verifies: only the *verifying* key ships in the runtime image, and
///   each build signs its own integrity manifest with its own key. The
///   verifying key fingerprint is recorded in evidence; the signing key
///   never leaves the build machine and is zeroized on drop.
/// * `Absent` — no key. `IntegrityGraph` is Required in every profile, so
///   this always fails closed; there is no skip for the guard.
///
/// Whatever the source, the key must be independent of the private
/// diversity seed material and must not be weak — `bind_apk_guard`
/// enforces both, and `resolve_guard_key` enforces them before the key
/// is ever used.
#[derive(Debug, Clone, Copy)]
pub enum GuardKeySource {
    /// Caller-supplied 32-byte Ed25519 seed.
    Explicit([u8; 32]),
    /// Fresh OS-entropy key per build.
    Ephemeral,
    /// No key supplied and none generated (always fails closed).
    Absent,
}

/// Resolve a guard key source to 32 key bytes.
///
/// # Errors
/// Rejects an absent key, a key that matches the private diversity
/// material, a weak key, and any OS-entropy failure while generating an
/// ephemeral key.
pub fn resolve_guard_key(
    source: GuardKeySource,
    diversity: Option<&super::diversity::RuntimeDiversity>,
) -> Result<[u8; 32]> {
    match source {
        GuardKeySource::Explicit(key) => {
            check_guard_key(&key, diversity)?;
            Ok(key)
        }
        GuardKeySource::Ephemeral => {
            for _ in 0..3 {
                let key = crate::runtime_smali::os_random::<32>()?;
                if check_guard_key(&key, diversity).is_ok() {
                    return Ok(key);
                }
            }
            Err(refuse(
                "ephemeral APK guard key generation failed; no signing key was produced",
            ))
        }
        GuardKeySource::Absent => Err(refuse(
            "integrity graph is required but no APK guard signing key was provided; supply an explicit key or let the executor generate an ephemeral per-build key",
        )),
    }
}

fn check_guard_key(
    key: &[u8; 32],
    diversity: Option<&super::diversity::RuntimeDiversity>,
) -> Result<()> {
    if diversity.is_some_and(|d| d.matches_private_material(key)) {
        return Err(refuse(
            "APK graph signing key must be independent of private diversity key material",
        ));
    }
    if SigningKey::from_bytes(key).verifying_key().is_weak() {
        return Err(refuse("weak APK guard key"));
    }
    Ok(())
}

pub(super) struct GuardBuild {
    key: SigningKey,
    certificate: [u8; 32],
    policy: PolicySpec,
}

impl AndroidRuntimePlan {
    /// Bind a signed startup graph to an independently provisioned build-private key.
    ///
    /// Option B: there is no client root key. The guard signing key must
    /// still be independent of the private diversity seed material and
    /// must not be weak. The guard *verifying* key (public) is what
    /// ships in the runtime image; the signing key never leaves the
    /// build machine.
    /// # Errors
    /// Rejects repeated binding, invalid policy or a weak signing key.
    pub fn bind_apk_guard(
        mut self,
        signing_key: &[u8; 32],
        certificate: [u8; 32],
        mode: PolicyMode,
    ) -> Result<Self> {
        if self.guard.is_some() {
            return Err(refuse("APK guard is already bound"));
        }
        if self
            .diversity
            .as_ref()
            .is_some_and(|d| d.matches_private_material(signing_key))
        {
            return Err(refuse(
                "APK graph signing key must be independent of private diversity key material",
            ));
        }
        let key = SigningKey::from_bytes(signing_key);
        if key.verifying_key().is_weak() {
            return Err(refuse("weak APK guard key"));
        }
        let policy = PolicySpec {
            mode,
            ..PolicySpec::default()
        };
        CompiledPolicy::compile(policy.clone()).map_err(|_| refuse("invalid RASP policy"))?;
        let source = self.snapshot.path();
        let directory = read_zip_directory(&source)?;
        let entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == "AndroidManifest.xml")
            .ok_or_else(|| refuse("missing manifest"))?;
        let bytes = read_decoded_entry(&source, entry, 16 * 1024 * 1024)?;
        let version = crate::android_binary_xml::runtime_manifest_version(&bytes)?;
        let policy_bytes =
            serde_json::to_vec(&policy).map_err(|_| refuse("invalid policy encoding"))?;
        let binding = serde_json::to_vec(&(Sha256Digest(certificate), version, &policy_bytes))
            .map_err(|_| refuse("invalid guard binding"))?;
        // Encrypted, not obfuscated (Pedro): a guard-bound build
        // must never ship String/IntVm image entries in the legacy
        // schema-2 XOR form. The packing lane already sealed them
        // under the content schedule (`with_content_packing_for_executor`);
        // every other lane seals here, at guard bind — before the
        // native build in both executor and integrated lanes, so
        // the sealed fingerprint is the one the `.so` carries. The
        // schedule mirrors the runtime reveal derivation exactly:
        // signer certificate + per-build constants + build
        // identity, STRONG-gated iff this plan's attestation wiring
        // requires the gate (the runtime derives gated only with
        // verified evidence, as in the packing lane). `build.rs`
        // refuses a guard-bound schema-2 string image, so a missed
        // seal fails the build instead of shipping XOR.
        if self.image.entries.iter().any(|entry| {
            matches!(
                entry.kind,
                RuntimeEntryKind::String | RuntimeEntryKind::IntVm
            ) && !entry.is_sealed()
        }) {
            let identity = BuildIdentity::new(&self.image.application_id, &self.image.build_id)
                .map_err(|_| refuse("invalid runtime build identity"))?;
            let constants = zeroize::Zeroizing::new(self.derivation_build_constants()?);
            let gate = if self
                .attestation_wiring
                .as_ref()
                .is_some_and(|wiring| wiring.strong_gate)
            {
                ContentKeyGate::StrongGate
            } else {
                ContentKeyGate::Ungated
            };
            let root = derive_content_root_gated(&certificate, &constants, &identity, gate)
                .map_err(|_| refuse("runtime image seal root derivation failed"))?;
            let schedule = KeySchedule::new(root.as_ref(), identity)
                .map_err(|_| refuse("runtime image seal schedule failed"))?;
            self.image
                .seal_entries(&schedule)
                .map_err(|_| refuse("runtime image sealing failed at guard bind"))?;
        }
        self.image.guard_key = Some(key.verifying_key().to_bytes());
        self.image.guard_binding = Some(Sha256Digest::of(&binding).0);
        self.guard = Some(GuardBuild {
            key,
            certificate,
            policy,
        });
        Ok(self)
    }

    /// Ordinary-executor guard binding: resolves the guard key source
    /// (explicit / ephemeral / absent) and then binds exactly like
    /// `bind_apk_guard`. `certificate` is the SHA-256 of the certificate
    /// that will sign the final APK — the executor must obtain it from
    /// the frozen signing configuration, and the finish step re-checks
    /// signer-digest equality against it, so a wrong certificate fails
    /// closed at sign time instead of shipping a guard bound to a
    /// stranger's key.
    ///
    /// Hooks injected for an arbitrary app when a guard is bound (in
    /// `stage_in_transaction` / `stage_for_executor`): the
    /// renamed guard-provider smali class, a `<provider>` element
    /// in the manifest (per-build opaque class name and authority
    /// suffix, `exported=false`, `initOrder` max), and
    /// the signed integrity-guard entry covering every final payload.
    /// Refused: an input that already carries the provider class or the
    /// guard authority, a manifest with no (or no exactly-one)
    /// `<application>` element, a manifest with `<instrumentation>`, and
    /// an input that already contains the guard entry. The provider does
    /// NOT replace the app's `Application` class: arbitrary apps keep
    /// their own entry point, and the guard runs from the provider's
    /// startup instead.
    /// # Errors
    /// Rejects a repeated binding, an absent key, a key that is weak or
    /// not independent of the diversity material, and an invalid policy.
    pub fn bind_apk_guard_for_executor(
        self,
        key_source: GuardKeySource,
        certificate: [u8; 32],
        mode: PolicyMode,
    ) -> Result<Self> {
        let key = resolve_guard_key(key_source, self.diversity.as_ref())?;
        self.bind_apk_guard(&key, certificate, mode)
    }

    /// Hex of the guard verifying key bound into the runtime image
    /// (public key only; the signing key is never exposed). The
    /// executor records this in evidence so a build's guard identity
    /// is observable without trusting the APK alone.
    #[must_use]
    pub fn guard_verifying_key_hex(&self) -> Option<String> {
        self.image.guard_key.map(|key| hex_lower(&key))
    }

    /// SHA-256 of the certificate bound into the guard, when a guard is
    /// bound. The executor's final verification compares the finished
    /// APK's signer digest against this value; recovering it from the
    /// bound plan (instead of carrying a second copy) keeps the plan
    /// the single authority on what the guard expects.
    #[must_use]
    pub fn guard_certificate(&self) -> Option<[u8; 32]> {
        self.guard.as_ref().map(|guard| guard.certificate)
    }

    /// RASP mode bound into the guard, when a guard is bound. The
    /// executor's final verification evaluates the host RASP contract
    /// against this mode; recovering it from the bound plan keeps the
    /// plan the single authority on the expected response.
    #[must_use]
    pub fn guard_rasp_mode(&self) -> Option<PolicyMode> {
        self.guard.as_ref().map(|guard| guard.policy.mode)
    }

    /// Round 11 Fase 1: attach the resolved Fase 1 module
    /// selection to this plan. The packer records exactly this
    /// selection in `guard.v1` (`applied_modules` +
    /// `validation_mode`) when the guard is added. This is the
    /// hook the executor uses: it takes
    /// `ResolvedUserProfile::modules` and attaches it here, before
    /// staging. Attaching a selection records the modules; it
    /// does not implement them — a selected module with no
    /// behaviour group yet is recorded and does nothing else.
    #[must_use]
    pub fn with_modules(mut self, modules: crate::ResolvedModuleSelection) -> Self {
        self.modules = modules;
        self
    }

    /// Round 11 Fase 1: the module selection attached to this
    /// plan (empty until `with_modules` is called).
    #[must_use]
    pub fn modules(&self) -> &crate::ResolvedModuleSelection {
        &self.modules
    }

    /// Round 11 Fase 1, Grupo 1: attach the honest per-module
    /// application record to this plan. The packer records
    /// exactly `application.applied` in `guard.v1` — never the
    /// raw selection: a selected-but-unimplemented module is
    /// recorded as not applied (in the evidence, with its
    /// reason), never as applied. The orchestrator derives it
    /// from the resolved selection and the staged DEX result and
    /// attaches it after the guard is bound, before staging.
    #[must_use]
    pub fn with_module_application(mut self, application: crate::ModuleApplication) -> Self {
        self.module_application = application;
        self
    }

    /// Round 11 Fase 1, Grupo 1: the application record attached
    /// to this plan (empty until `with_module_application` is
    /// called — a lane that never attaches one records no applied
    /// modules).
    #[must_use]
    pub fn module_application(&self) -> &crate::ModuleApplication {
        &self.module_application
    }

    #[allow(clippy::too_many_lines)] // one coherent guard construction
    pub(super) fn add_guard(
        &self,
        replacements: &mut RuntimePayloads,
        additions: &mut RuntimePayloads,
        deletions: &BTreeSet<String>,
        stub_names: &StubClassNames,
        sealed_library_names: &[String],
    ) -> Result<()> {
        let Some(guard) = &self.guard else {
            return Ok(());
        };
        let source = self.snapshot.path();
        let directory = read_zip_directory(&source)?;
        // Opaque per-build guard name (`assets/<32 hex>`): the
        // listing must not announce which file is the guard. The
        // name key derives from local build material (per-build
        // constants + build identity) — the same recipe the
        // runtime uses to locate it before any server contact.
        let identity = BuildIdentity::new(&self.image.application_id, &self.image.build_id)
            .map_err(|_| refuse("invalid runtime build identity"))?;
        let constants = zeroize::Zeroizing::new(self.derivation_build_constants()?);
        let name_key = derive_asset_name_key(&constants, &identity)
            .map_err(|_| refuse("guard asset name derivation failed"))?;
        let guard_path = apk_guard_path_opaque(&name_key, &identity);
        if directory
            .entries
            .iter()
            .any(|e| e.name == guard_path || e.name == apk_guard_path())
        {
            return Err(refuse("APK guard entry already exists"));
        }
        let entry = directory
            .entries
            .iter()
            .find(|e| e.name == "AndroidManifest.xml")
            .ok_or_else(|| refuse("missing manifest"))?;
        // The guard is computed over the STAGED manifest: when the packer
        // already rewrote `android:name` to the stub Application, that
        // rewrite is part of the guarded payload (rewriting it afterwards
        // would invalidate the guard inventory). Without packing, no
        // replacement exists and the source manifest is used, as before.
        let original = match replacements.get("AndroidManifest.xml") {
            Some(bytes) => bytes.clone(),
            None => read_decoded_entry(&source, entry, 16 * 1024 * 1024)?,
        };
        let version = crate::android_binary_xml::runtime_manifest_version(&original)?;
        // Opaque per-build authority suffix: `<package>.nexora.guard`
        // announced the protector in every manifest listing. The
        // package prefix stays — it is the app identity Android
        // keys authorities on and cannot be hidden.
        let authority = format!(
            "{}.{}",
            self.image.application_id, stub_names.authority_suffix
        );
        let manifest = crate::android_binary_xml::inject_guard_provider_named(
            &original,
            &authority,
            &stub_names.provider,
            &stub_names.application,
            &stub_names.component_factory,
        )?;
        replacements.insert("AndroidManifest.xml".into(), manifest);
        let original_names = directory
            .entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<BTreeSet<_>>();
        if additions
            .keys()
            .any(|name| original_names.contains(name.as_str()))
        {
            return Err(refuse("guard addition collision"));
        }
        // Stream the guarded payload one entry at a time: hash,
        // record, drop. The old code materialised every payload
        // (cloning replacements and additions on top of the copies
        // staging already holds), so peak memory grew with the
        // whole decoded APK and the budget had to double as a
        // memory cap. Now the budget counts exactly what enters
        // the final APK under the guard — surviving source entries
        // at their staged (replacement) size, plus additions
        // (runtime library per shipped ABI, helper/stub DEX,
        // packed assets, native containers) — and nothing else:
        // deleted entries, legacy signature entries and the guard
        // entry itself (added below, never self-hashed) do not
        // count. See `MAX_GUARD_DECODED_BYTES` for why the total
        // is a work bound, not a memory bound.
        let mut guard_payload = GuardPayload::new(MAX_GUARD_DECODED_BYTES, sealed_library_names);
        for entry in &directory.entries {
            if is_legacy_signature_entry(&entry.name) || deletions.contains(&entry.name) {
                continue;
            }
            if let Some(bytes) = replacements.get(&entry.name) {
                guard_payload.feed(&entry.name, bytes)?;
            } else {
                let bytes = read_decoded_entry(&source, entry, 64 * 1024 * 1024)?;
                guard_payload.feed(&entry.name, &bytes)?;
            }
        }
        for (name, bytes) in additions.iter() {
            guard_payload.feed(name, bytes)?;
        }
        let (dex_files, artifacts, signed_libraries) = guard_payload.finish();
        let mut manifest = IntegrityManifest::build(IntegrityManifestInput {
            build_id: self.image.build_id.clone(),
            certificate: CertificateBinding::new(
                CertificatePolicy::ExactCurrent,
                [Sha256Digest(guard.certificate)],
                [],
            )
            .map_err(|_| refuse("invalid signer binding"))?,
            package: PackageBinding::new(&self.image.application_id, version, None)
                .map_err(|_| refuse("invalid package binding"))?,
            dex_files,
            artifacts,
            distribution: DistributionConfig::new(
                self.image
                    .fingerprint()
                    .map_err(|_| refuse("invalid guard seed"))?
                    .into_bytes(),
                5,
                2,
            ),
            response_policy: ResponsePolicy::default(),
            // Round 11 Fase 1, Grupo 1: the honest application
            // record attached to this plan is what guard.v1
            // records (plan §2.5) — exactly the modules that
            // actually applied, with their behaviour versions.
            // A selected-but-unimplemented module is never
            // recorded here; it is recorded as not applied in
            // the production evidence, with its reason.
            applied_modules: self.module_application.applied.clone(),
            validation_mode: self.modules.validation_mode,
            // Fase 1 Grupo 2 (R3): the signed native-library
            // list the runtime compares loaded `.so` mappings
            // against — plaintext libraries plus the sealed
            // container's SONAMEs (see `signed_library_names`).
            signed_libraries,
            // Fase 1 Grupo 3 (M1): the profile's watchdog
            // interval, signed into the manifest (0 = runtime
            // default when the profile did not configure one).
            watchdog_interval_seconds: self.modules.watchdog_interval_seconds,
            region_interval_seconds: self.modules.region_interval_seconds,
        })
        .map_err(|_| refuse("APK graph generation failed"))?;
        if let Some(diversity) = &self.diversity {
            manifest = diversity.integrity_manifest(manifest)?;
        }
        let payload = ApkGuardPayload {
            schema: 1,
            manifest,
            runtime_policy: serde_json::to_vec(&guard.policy)
                .map_err(|_| refuse("RASP policy encoding failed"))?,
        };
        // Sign-then-encrypt: the shipped guard is an AEAD envelope
        // (XChaCha20-Poly1305, `KeyDomain::Guard`), never signed
        // plaintext JSON. The schedule derives UNGATED from the
        // bound signer certificate + per-build constants + build
        // identity — the guard carries the validation mode that
        // decides whether STRONG evidence is required, so its own
        // open cannot be gated on that evidence (the runtime
        // mirrors this derivation and enforces `EncryptedOnly`).
        let root = derive_content_root(&guard.certificate, &constants, &identity)
            .map_err(|_| refuse("APK guard seal root derivation failed"))?;
        let schedule = KeySchedule::new(root.as_ref(), identity)
            .map_err(|_| refuse("APK guard seal schedule failed"))?;
        let signed = SignedApkGuard::sign_encrypted(&payload, &guard.key, &schedule, &guard_path)
            .map_err(|_| refuse("APK graph signing failed"))?;
        SignedApkGuard::verify_encrypted(
            &signed,
            &guard.key.verifying_key().to_bytes(),
            &schedule,
            &guard_path,
        )
        .map_err(|_| refuse("APK graph signature verification failed"))?;
        additions.insert(guard_path, signed);
        Ok(())
    }
}

/// Streaming accumulator for the guarded payload: feed each
/// final entry's bytes once, keep only digests. Peak memory is
/// the largest single entry fed (source entries are capped at
/// 64 MiB decoded by the caller; replacements/additions are
/// already resident in staging and are borrowed, not cloned)
/// plus the digest lists.
struct GuardPayload {
    limit: u64,
    total: u64,
    dex_files: Vec<DexIntegrity>,
    artifacts: Vec<ArtifactIntegrity>,
    signed_libraries: BTreeSet<String>,
    /// Whether staging supplied sealed-container library names:
    /// a sealed (kind-2) container in the payload is only
    /// vouched for when staging sealed it and named its
    /// libraries; otherwise its directory cannot be read
    /// keylessly and the guard refuses rather than sign an
    /// incomplete library list.
    sealed_names_supplied: bool,
}

impl GuardPayload {
    fn new(limit: u64, sealed_library_names: &[String]) -> Self {
        Self {
            limit,
            total: 0,
            dex_files: Vec::new(),
            artifacts: Vec::new(),
            signed_libraries: sealed_library_names.iter().cloned().collect(),
            sealed_names_supplied: !sealed_library_names.is_empty(),
        }
    }

    fn feed(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        self.total = self
            .total
            .checked_add(u64::try_from(bytes.len()).map_err(|_| refuse("guard budget overflow"))?)
            .ok_or_else(|| refuse("guard budget overflow"))?;
        if self.total > self.limit {
            return Err(refuse("guard decoded APK budget exceeded"));
        }
        self.collect_signed_library_names(name, bytes)?;
        if canonical_dex_index(name).is_some() {
            self.dex_files.push(
                DexIntegrity::build(name, bytes, DEFAULT_DEX_CHUNK_BYTES)
                    .map_err(|_| refuse("invalid guard DEX"))?,
            );
        } else {
            let kind = if name.starts_with("lib/") {
                ArtifactKind::Native
            } else {
                ArtifactKind::Resource
            };
            self.artifacts.push(
                ArtifactIntegrity::build(name, kind, bytes)
                    .map_err(|_| refuse("unsupported guard artifact"))?,
            );
        }
        Ok(())
    }

    /// Fase 1 Grupo 2 (R3): the signed native-library basenames
    /// for the guard manifest, collected from the exact payloads
    /// the guard covers: every plaintext `lib/<abi>/*.so` entry
    /// (the runtime library included) plus, for each native
    /// container asset, every sealed entry's SONAME and entry
    /// basename — a sealed library loads under its SONAME (memfd
    /// registration / code cache file), so both names are
    /// signed. A container that does not parse refuses the
    /// guard: signing a library list that silently omits sealed
    /// libraries would make R3 false-positive on the app's own
    /// code.
    fn collect_signed_library_names(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        if name.starts_with("lib/") && name.to_ascii_lowercase().ends_with(".so") {
            if let Some(base) = name.rsplit('/').next() {
                self.signed_libraries.insert(base.to_owned());
            }
        }
        // Opaque container names carry no marker: detect the
        // container by its header magic (section kind + section
        // magic), with the legacy revealing name still recognised
        // for hand-built fixtures. A sealed-directory (kind-2)
        // container gives up no names keylessly: staging supplied
        // its libraries' SONAMEs/basenames at construction, and
        // a sealed container staging did not seal refuses.
        if crate::native_container::is_sealed_native_container_bytes(bytes) {
            if !self.sealed_names_supplied {
                return Err(refuse(
                    "sealed native container in the guarded payload was not staged by this build; its library names cannot be signed",
                ));
            }
        } else if crate::native_container::is_native_container_bytes(bytes)
            || crate::native_container::is_native_container_asset(name)
        {
            let directory = crate::native_container::parse_native_container(bytes)
                .map_err(|_| refuse("native container directory does not parse for guard"))?;
            for entry in directory.entries {
                self.signed_libraries.insert(entry.soname);
                if let Some(base) = entry.entry.rsplit('/').next() {
                    self.signed_libraries.insert(base.to_owned());
                }
            }
        }
        Ok(())
    }

    fn finish(self) -> (Vec<DexIntegrity>, Vec<ArtifactIntegrity>, Vec<String>) {
        (
            self.dex_files,
            self.artifacts,
            self.signed_libraries.into_iter().collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexora_shield_crypto::BuildIdentity;
    use nexora_shield_diversity::{DiversityMode, PrivateBuildSeed};

    fn test_diversity() -> Result<super::super::diversity::RuntimeDiversity> {
        let private = PrivateBuildSeed::new(vec![39; 32]).map_err(|_| refuse("seed"))?;
        let identity =
            BuildIdentity::new("dev.nexora.runtime", "unit").map_err(|_| refuse("identity"))?;
        super::super::diversity::RuntimeDiversity::derive(
            &private,
            &identity,
            "input-sha",
            DiversityMode::UniqueBuild {
                nonce: "private-nonce".into(),
            },
        )
    }

    #[test]
    fn ephemeral_guard_key_is_fresh_and_strong() -> Result<()> {
        let first = resolve_guard_key(GuardKeySource::Ephemeral, None)?;
        let second = resolve_guard_key(GuardKeySource::Ephemeral, None)?;
        assert_ne!(first, second);
        assert!(!SigningKey::from_bytes(&first).verifying_key().is_weak());
        assert!(!SigningKey::from_bytes(&second).verifying_key().is_weak());
        Ok(())
    }

    #[test]
    fn guard_payload_counts_only_what_enters_and_streams() -> Result<()> {
        // Budget is over the entries actually fed (the final
        // APK's guarded payload): three 100-byte entries fit a
        // 300-byte limit exactly, the next byte refuses. Deleted
        // and legacy-signature entries never reach `feed` (see
        // `add_guard`), so they cannot consume budget.
        let mut payload = GuardPayload::new(300, &[]);
        payload.feed("assets/a.bin", &[1u8; 100])?;
        payload.feed("lib/arm64-v8a/libfoo.so", &[2u8; 100])?;
        payload.feed("lib/arm64-v8a/libnexora_runtime.so", &[3u8; 100])?;
        let error = payload
            .feed("assets/b.bin", &[4u8; 1])
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("guard decoded APK budget exceeded"));
        let (dex_files, artifacts, signed_libraries) = payload.finish();
        assert_eq!(dex_files.len(), 0);
        assert_eq!(artifacts.len(), 3);
        // Signed library names come from the same streamed pass.
        assert_eq!(
            signed_libraries,
            vec!["libfoo.so".to_owned(), "libnexora_runtime.so".to_owned()]
        );
        Ok(())
    }

    #[test]
    fn guard_budget_covers_large_legitimate_apks() {
        // The 290 MiB multi-ABI VPN from the multiprocess report
        // must fit with headroom; the cap is a work bound now
        // that both sides stream (see MAX_GUARD_DECODED_BYTES).
        const { assert!(MAX_GUARD_DECODED_BYTES > 290 * 1024 * 1024) };
        assert_eq!(MAX_GUARD_DECODED_BYTES, 1024 * 1024 * 1024);
    }

    #[test]
    fn absent_guard_key_fails_closed() {
        let error = resolve_guard_key(GuardKeySource::Absent, None)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            error.contains("integrity graph is required but no APK guard signing key was provided")
        );
    }

    #[test]
    fn explicit_guard_key_must_be_independent_of_diversity_material() -> Result<()> {
        let diversity = test_diversity()?;
        // The diversity seed bytes themselves must never double as the
        // guard signing key.
        let error = resolve_guard_key(GuardKeySource::Explicit([39; 32]), Some(&diversity))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("must be independent of private diversity key material"));
        // An independent explicit key resolves.
        assert!(resolve_guard_key(GuardKeySource::Explicit([7; 32]), Some(&diversity)).is_ok());
        // An ephemeral key is generated independently of the seed.
        assert!(resolve_guard_key(GuardKeySource::Ephemeral, Some(&diversity)).is_ok());
        Ok(())
    }
}
