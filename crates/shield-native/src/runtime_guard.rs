//! APK-byte evidence and real policy execution shared with the Android JNI adapter.
use crate::content_decrypt::poison_content_derivation;
use crate::obfuscated_messages::{
    MSG_APK_GUARD_IS_NOT_CONFIGURED, MSG_APK_INTEGRITY_VERIFICATION_FAILED,
};
use crate::{RuntimeError, RuntimeImage};
use nexora_shield_integrity::{
    apk_guard_path, CertificateObservation, IntegrityEvidence, IntegrityVerifier, ModuleResponse,
    PackageObservation, Sha256Digest, SignedApkGuard, MAX_APK_GUARD_BYTES,
};
use nexora_shield_package::{is_legacy_signature_entry, read_decoded_entry, read_zip_directory};
use nexora_shield_rasp::{
    CompiledPolicy, DebugEvaluator, DebugObservation, EmulatorEvaluator, EmulatorObservation,
    FridaObservation, HookInjectionEvaluator, HookInjectionObservation, PolicySpec, RaspResponse,
    ResponseDecision, ResponseEngine, RiskAssessment, RiskEngine, SignalSet,
};
use std::{collections::BTreeMap, path::Path};

#[derive(Debug)]
pub struct RuntimeApkGuard {
    pub checks_verified: usize,
    /// Round 11 Fase 1, Grupo 1 (R6): the configured R6 response
    /// from the guard manifest's applied modules (`Some` when R6
    /// was selected for this build, `None` otherwise). The JNI
    /// adapter reads it once at startup and applies it to every
    /// live re-verification; a guard without R6 never re-verifies.
    pub r6_response: Option<ModuleResponse>,
    policy: CompiledPolicy,
}

impl RuntimeApkGuard {
    pub fn verify(
        path: &Path,
        image: &RuntimeImage,
        certificate: CertificateObservation,
        package: PackageObservation,
    ) -> Result<Self, RuntimeError> {
        let public = image
            .guard_key
            .as_ref()
            .ok_or(RuntimeError::obfuscated(MSG_APK_GUARD_IS_NOT_CONFIGURED))?;
        let guard_path = apk_guard_path();
        let directory = read_zip_directory(path).map_err(|_| failed())?;
        let entry = directory
            .entries
            .iter()
            .find(|e| e.name == guard_path)
            .ok_or_else(failed)?;
        let bytes = read_decoded_entry(path, entry, MAX_APK_GUARD_BYTES).map_err(|_| failed())?;
        let payload = SignedApkGuard::verify(&bytes, public).map_err(|_| failed())?;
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
        let expected = payload.inventory();
        let mut observed = std::collections::BTreeSet::new();
        let mut total = 0usize;
        let mut evidence = IntegrityEvidence {
            certificate,
            package,
            dex_files: BTreeMap::new(),
            artifacts: BTreeMap::new(),
        };
        for entry in &directory.entries {
            if entry.name == guard_path || is_legacy_signature_entry(&entry.name) {
                continue;
            }
            if !expected.contains(entry.name.as_str()) || !observed.insert(entry.name.as_str()) {
                return Err(failed());
            }
            let bytes = read_decoded_entry(path, entry, 64 * 1024 * 1024).map_err(|_| failed())?;
            total = total.checked_add(bytes.len()).ok_or_else(failed)?;
            if total > 256 * 1024 * 1024 {
                return Err(failed());
            }
            if manifest.dex_files.iter().any(|dex| dex.name == entry.name) {
                evidence.dex_files.insert(entry.name.clone(), bytes);
            } else {
                evidence.artifacts.insert(entry.name.clone(), bytes);
            }
        }
        if observed != expected {
            return Err(failed());
        }
        let verdict = IntegrityVerifier::verify_all(manifest, &evidence).map_err(|_| failed())?;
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
            policy,
        })
    }

    pub fn evaluate(
        &self,
        debug: &DebugObservation,
        emulator: &EmulatorObservation,
        hooks: &HookInjectionObservation,
    ) -> ResponseDecision {
        let mut signals = DebugEvaluator::evaluate(debug);
        signals.extend(
            EmulatorEvaluator::evaluate(emulator)
                .signals()
                .iter()
                .cloned(),
        );
        signals.extend(
            HookInjectionEvaluator::evaluate(hooks)
                .signals()
                .iter()
                .cloned(),
        );
        let assessment = RiskEngine::new(self.policy.thresholds()).evaluate(&signals);
        ResponseEngine::decide_with_signals(&self.policy, &assessment, &signals)
    }

    /// Full procfs evaluation: Frida/port/maps observations plus
    /// the debug, emulator and hook observations, decided with the
    /// fused corruption gate. This is the production runtime path
    /// (the JNI adapter feeds it `/proc/self/*` text); the
    /// `evaluate` above is the host/lab path without procfs text.
    #[must_use]
    pub fn evaluate_procfs(
        &self,
        debug: &DebugObservation,
        emulator: &EmulatorObservation,
        hooks: &HookInjectionObservation,
        procfs: &FridaObservation,
    ) -> (SignalSet, RiskAssessment, ResponseDecision) {
        let mut signals = nexora_shield_rasp::evaluate_frida(procfs);
        signals.extend(DebugEvaluator::evaluate(debug).signals().iter().cloned());
        signals.extend(
            EmulatorEvaluator::evaluate(emulator)
                .signals()
                .iter()
                .cloned(),
        );
        signals.extend(
            HookInjectionEvaluator::evaluate(hooks)
                .signals()
                .iter()
                .cloned(),
        );
        let assessment = RiskEngine::new(self.policy.thresholds()).evaluate(&signals);
        let decision = ResponseEngine::decide_with_signals(&self.policy, &assessment, &signals);
        (signals, assessment, decision)
    }

    /// Apply a RASP decision to the native runtime state. The only
    /// destructive response is `CorruptKey`: it arms the
    /// process-lifetime poison, so every later content open fails
    /// closed with the generic error and the key can never be
    /// re-derived in this process. Every other response changes
    /// nothing here — the caller enforces denials and
    /// re-verifications itself. This function never logs, toasts,
    /// or names the check: from outside, a poisoned process looks
    /// exactly like an app whose data is corrupt.
    pub fn apply_response(decision: &ResponseDecision) {
        if decision.effective_response == RaspResponse::CorruptKey {
            poison_content_derivation();
        }
    }
}

fn failed() -> RuntimeError {
    RuntimeError::obfuscated(MSG_APK_INTEGRITY_VERIFICATION_FAILED)
}
