//! APK-byte evidence and real policy execution shared with the Android JNI adapter.
use crate::content_decrypt::{build_constants, poison_content_derivation};
use crate::obfuscated_messages::{
    MSG_APK_GUARD_IS_NOT_CONFIGURED, MSG_APK_INTEGRITY_VERIFICATION_FAILED,
};
use crate::{RuntimeError, RuntimeImage};
use nexora_shield_crypto::{
    derive_asset_name_key, derive_content_root, BuildIdentity, KeySchedule,
};
use nexora_shield_integrity::ArtifactKind;
use nexora_shield_integrity::{
    apk_guard_path_opaque, CertificateObservation, GuardEnvelopePolicy, IntegrityVerifier,
    ModuleResponse, PackageObservation, Sha256Digest, SignedApkGuard, ValidationMode,
    MAX_APK_GUARD_BYTES, MAX_GUARD_DECODED_BYTES,
};
use nexora_shield_package::{is_legacy_signature_entry, read_decoded_entry, read_zip_directory};
use nexora_shield_rasp::{
    evaluate_modules, CompiledPolicy, DebugObservation, EmulatorObservation, FridaObservation,
    HookInjectionObservation, ModuleObservation, ModuleOutcome, PolicySpec, RaspModule,
    RaspModuleConfig, ResponseDecision, RiskAssessment, SignalSet,
};
use std::path::Path;

#[derive(Debug)]
pub struct RuntimeApkGuard {
    pub checks_verified: usize,
    /// Round 11 Fase 1, Grupo 1 (R6): the configured R6 response
    /// from the guard manifest's applied modules (`Some` when R6
    /// was selected for this build, `None` otherwise). The JNI
    /// adapter reads it once at startup and applies it to every
    /// live re-verification; a guard without R6 never re-verifies.
    pub r6_response: Option<ModuleResponse>,
    /// Fase 1 Grupo 2: the RASP module selection recorded as
    /// applied in the signed manifest (R1–R5, R7 with their
    /// configured responses). Only these modules' checks run;
    /// a module absent here produces no signal.
    pub rasp_modules: RaspModuleConfig,
    /// Fase 1 Grupo 2 (R3): library basenames signed in the
    /// manifest — the explicit `signed_libraries` list when the
    /// packer wrote one, otherwise the native artifacts'
    /// basenames (pre-Grupo-2 manifests).
    pub signed_libraries: Vec<String>,
    /// Fase 1 Grupo 3: the memory-module selection recorded
    /// as applied in the signed manifest (M1 with its
    /// configured response and watchdog interval). Only
    /// applied modules run; absent means off.
    pub memory_modules: crate::memory_guard::MemoryModuleConfig,
    /// Fase 1 Grupo 6 (A1): whether online attestation was
    /// recorded as applied in the signed manifest. Only then
    /// does the client evaluate validation modes; absent means
    /// A1 off (the default in every preset) and nothing is
    /// attested.
    pub a1_applied: bool,
    /// Fase 1 Grupo 6: the effective validation mode recorded
    /// signed in guard.v1 (plan addendum §8).
    pub validation_mode: ValidationMode,
    /// Fase 1 Grupo 6 (A2): whether anonymized threat
    /// reporting was recorded as applied in the signed
    /// manifest. Only then are events queued; absent means
    /// A2 off (the default) and nothing is recorded for
    /// reporting.
    pub a2_applied: bool,
    policy: CompiledPolicy,
}

impl RuntimeApkGuard {
    #[allow(clippy::too_many_lines)] // one coherent startup verification
    pub fn verify(
        path: &Path,
        image: &RuntimeImage,
        certificate: &CertificateObservation,
        package: &PackageObservation,
    ) -> Result<Self, RuntimeError> {
        let public = image
            .guard_key
            .as_ref()
            .ok_or(RuntimeError::obfuscated(MSG_APK_GUARD_IS_NOT_CONFIGURED))?;
        // Opaque name + encrypted envelope (Pedro: no revealing
        // filenames, guard encrypted, never obfuscation). The name
        // key derives from local build material only (per-build
        // constants + build identity), so the guard can be located
        // — and fail closed — before any server contact. The
        // envelope schedule derives UNGATED from the observed
        // signer certificate + the same constants: the guard
        // carries the validation mode / applied modules that decide
        // whether STRONG evidence is even required, so gating its
        // own open on that evidence would deadlock. Domain
        // separation (`KeyDomain::Guard`) keeps this key distinct
        // from every content key. Policy is `EncryptedOnly`: a
        // legacy signed-plaintext guard (downgrade) or a legacy
        // revealing entry name fails closed — the inventory check
        // below also rejects the legacy path as an unexpected
        // entry. There is no plaintext fallback.
        let identity =
            BuildIdentity::new(&image.application_id, &image.build_id).map_err(|_| failed())?;
        let constants = build_constants(image)?;
        let name_key = derive_asset_name_key(&constants, &identity).map_err(|_| failed())?;
        let guard_path = apk_guard_path_opaque(&name_key, &identity);
        let directory = read_zip_directory(path).map_err(|_| failed())?;
        let entry = directory
            .entries
            .iter()
            .find(|e| e.name == guard_path)
            .ok_or_else(failed)?;
        let bytes = read_decoded_entry(path, entry, MAX_APK_GUARD_BYTES).map_err(|_| failed())?;
        // Try each observed current signer (normally exactly one;
        // the exact-current check below still rejects anything
        // else): a re-signed APK derives the wrong root and the
        // AEAD tag fails before any parsing.
        let mut payload = None;
        for cert in &certificate.current {
            let Ok(root) = derive_content_root(&cert.0, &constants, &identity) else {
                continue;
            };
            let Ok(schedule) = KeySchedule::new(root.as_ref(), identity.clone()) else {
                continue;
            };
            if let Ok(opened) = SignedApkGuard::verify_with_policy(
                &bytes,
                public,
                Some(&schedule),
                &guard_path,
                GuardEnvelopePolicy::EncryptedOnly,
            ) {
                payload = Some(opened);
                break;
            }
        }
        let payload = payload.ok_or_else(failed)?;
        let manifest = &payload.manifest;
        let cert = manifest
            .certificate
            .allowed_current
            .first()
            .ok_or_else(failed)?;
        let binding =
            serde_json::to_vec(&(cert, manifest.package.version_code, &payload.runtime_policy))
                .map_err(|_| failed())?;
        if image.guard_binding != Some(Sha256Digest::of(&binding).0) {
            return Err(failed());
        }
        if manifest.build_id != image.build_id
            || manifest.package.application_id != image.application_id
            || certificate.current != manifest.certificate.allowed_current
            || !certificate.lineage.is_empty()
        {
            return Err(failed());
        }
        // Inventory first, from names alone: the APK must carry
        // exactly the guarded entries (plus the guard entry and
        // legacy signature entries) — no extra, no missing, no
        // duplicate. Only then are bytes pulled, one entry at a
        // time through `verify_with`, and dropped after each
        // check: peak memory is the largest single entry, never
        // the whole guarded payload held at once as the old
        // evidence map did. The total is the shared guard budget
        // (`MAX_GUARD_DECODED_BYTES`, a work bound — see its
        // definition); past it the closure starves the verifier,
        // which fails closed as a mismatch.
        //
        // The per-entry read cap is that same budget, NOT the
        // 64 MiB single-library bound: a native container asset
        // aggregates every sealed library of one ABI into one
        // entry (GhostNexoraVPN 1.0.84: ~83.5 MiB for arm64-v8a,
        // ~79.7 MiB for armeabi-v7a, each library individually
        // under 64 MiB), so a 64 MiB entry cap made every such
        // APK fail its own integrity graph after signing — and
        // would have failed the same check at startup on device.
        // The budget still bounds the work: entries are pulled
        // one at a time, their decoded total must stay within
        // `MAX_GUARD_DECODED_BYTES`, and every entry's digest is
        // verified exactly as before.
        let expected = payload.inventory();
        let mut observed = std::collections::BTreeSet::new();
        for entry in &directory.entries {
            if entry.name == guard_path || is_legacy_signature_entry(&entry.name) {
                continue;
            }
            if !expected.contains(entry.name.as_str()) || !observed.insert(entry.name.as_str()) {
                return Err(failed());
            }
        }
        if observed != expected {
            return Err(failed());
        }
        let by_name: std::collections::BTreeMap<&str, &nexora_shield_package::ZipEntry> = directory
            .entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry))
            .collect();
        let mut total: u64 = 0;
        let verdict = IntegrityVerifier::verify_with(manifest, certificate, package, &mut |name| {
            let entry = by_name.get(name).copied()?;
            let entry_cap = usize::try_from(MAX_GUARD_DECODED_BYTES).unwrap_or(usize::MAX);
            let bytes = read_decoded_entry(path, entry, entry_cap).ok()?;
            total = total.checked_add(u64::try_from(bytes.len()).ok()?)?;
            if total > MAX_GUARD_DECODED_BYTES {
                return None;
            }
            Some(bytes)
        })
        .map_err(|_| failed())?;
        if !verdict.clean || verdict.checks_passed != verdict.checks_total {
            return Err(failed());
        }
        let policy: PolicySpec =
            serde_json::from_slice(&payload.runtime_policy).map_err(|_| failed())?;
        let policy = CompiledPolicy::compile(policy).map_err(|_| failed())?;
        Ok(Self {
            checks_verified: verdict.checks_total,
            // Round 11 Fase 1, Grupo 1 (R6): the manifest is the
            // authority on whether live verification runs — R6
            // recorded as applied here means the build selected
            // it; anything else means it did not.
            r6_response: crate::r6::r6_response(&manifest.applied_modules),
            rasp_modules: RaspModuleConfig::from_applied(&manifest.applied_modules),
            signed_libraries: signed_library_names(manifest),
            memory_modules: crate::memory_guard::MemoryModuleConfig::from_applied(
                &manifest.applied_modules,
                manifest.watchdog_interval_seconds,
                manifest.region_interval_seconds,
            ),
            a1_applied: manifest
                .applied_modules
                .iter()
                .any(|module| module.id == "a1"),
            validation_mode: manifest.validation_mode,
            a2_applied: manifest
                .applied_modules
                .iter()
                .any(|module| module.id == "a2"),
            policy,
        })
    }

    /// Host/lab evaluation without procfs text: the module
    /// selection still gates every check (a traced observation
    /// on a build without R1 is clean, by selection), and the
    /// response follows `response_for` capped by the policy
    /// mode. The production path is `evaluate_procfs`.
    pub fn evaluate(
        &self,
        debug: &DebugObservation,
        emulator: &EmulatorObservation,
        hooks: &HookInjectionObservation,
    ) -> ResponseDecision {
        self.evaluate_modules(&ModuleObservation {
            debug: *debug,
            emulator: *emulator,
            hooks: *hooks,
            signed_libraries: self.signed_libraries.clone(),
            ..ModuleObservation::default()
        })
        .decision
    }

    /// Full procfs evaluation under the module selection
    /// (Fase 1 Grupo 2): only the applied modules' checks run,
    /// the response follows each fired module's configured
    /// response, and the evidence record names every signal
    /// with its module. This is the production runtime path
    /// (the JNI adapter feeds it `/proc/self/*` text plus the
    /// collector probes).
    #[must_use]
    pub fn evaluate_procfs(
        &self,
        debug: &DebugObservation,
        emulator: &EmulatorObservation,
        hooks: &HookInjectionObservation,
        procfs: &FridaObservation,
    ) -> (SignalSet, RiskAssessment, ResponseDecision) {
        let outcome = self.evaluate_observation(debug, emulator, hooks, procfs);
        (outcome.signals, outcome.assessment, outcome.decision)
    }

    /// The production evaluation with its evidence record: the
    /// JNI adapter stores `outcome.evidence` as the local RASP
    /// event record (`nGetRaspEvidence`).
    #[must_use]
    pub fn evaluate_observation(
        &self,
        debug: &DebugObservation,
        emulator: &EmulatorObservation,
        hooks: &HookInjectionObservation,
        procfs: &FridaObservation,
    ) -> ModuleOutcome {
        self.evaluate_modules(&ModuleObservation {
            debug: *debug,
            emulator: *emulator,
            hooks: *hooks,
            procfs: procfs.clone(),
            signed_libraries: self.signed_libraries.clone(),
            ..ModuleObservation::default()
        })
    }

    /// Evaluate a fully collected observation (root and
    /// overlay included) under this guard's module selection
    /// and policy.
    #[must_use]
    pub fn evaluate_modules(&self, observation: &ModuleObservation) -> ModuleOutcome {
        evaluate_modules(&self.rasp_modules, &self.policy, observation)
    }

    /// The configured response of one Grupo 2 module on this
    /// build (`None` when the module was not applied). The
    /// host final-verification contract reads this to compute
    /// the expected traced-observation answer.
    #[must_use]
    pub fn rasp_module_response(&self, module: RaspModule) -> Option<ModuleResponse> {
        self.rasp_modules.response_for(module)
    }

    /// Whether the R7 secure-window prevention applies to this
    /// build (R7 recorded as applied in the manifest). The
    /// stub queries this through `nSecureWindowEnabled` after
    /// `nStart` and registers the `FLAG_SECURE` lifecycle
    /// callbacks only then.
    #[must_use]
    pub fn secure_window_enabled(&self) -> bool {
        self.rasp_modules.is_enabled(RaspModule::R7)
    }

    /// Apply a RASP decision to the native runtime state:
    /// poison the content derivation when the decision says so
    /// (legacy fused corruption, or a module `Close` response).
    /// Denials are the caller's to enforce
    /// (`decision.deny_operation`); this function never logs,
    /// toasts, or names the check — from outside, a poisoned
    /// process looks exactly like an app whose data is corrupt.
    /// It never terminates the process: that is M4.
    pub fn apply_response(decision: &ResponseDecision) {
        if decision.poison_key {
            poison_content_derivation();
        }
    }
}

/// The R3 signed-library list for one manifest: the explicit
/// `signed_libraries` the packer recorded (plaintext libraries
/// plus the sealed container's SONAMEs), or — for a manifest
/// written before Grupo 2 — the native artifacts' basenames.
fn signed_library_names(manifest: &nexora_shield_integrity::IntegrityManifest) -> Vec<String> {
    if !manifest.signed_libraries.is_empty() {
        return manifest.signed_libraries.clone();
    }
    let mut names: Vec<String> = manifest
        .artifacts
        .iter()
        .filter(|artifact| artifact.kind == ArtifactKind::Native)
        .filter_map(|artifact| artifact.path.rsplit('/').next().map(str::to_owned))
        .collect();
    names.sort();
    names.dedup();
    names
}

fn failed() -> RuntimeError {
    RuntimeError::obfuscated(MSG_APK_INTEGRITY_VERIFICATION_FAILED)
}
