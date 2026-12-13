//! The protect step: a trait seam plus the production
//! implementation over the existing pipeline.
//!
//! The queue owns lifecycle, validation, signing custody and
//! cleanup; a [`Protector`] owns turning the input APK at
//! `input_path` into the protected APK at `output_path` plus
//! the Fase 2 result JSON. [`ProductionProtector`] is the
//! real thing — same production lane the CLI runs
//! (`protect_production_apk_with_selection`), same profile
//! resolution, same honest application record. The seam
//! exists so queue/custody/cleanup behaviour is testable
//! without Android tools, never to fake a protection result
//! in production.

use crate::error::{Result, ServerError};
use crate::job::JobState;
use crate::signing::SigningPlan;
use nexora_shield_core::{
    protect_production_apk_with_selection, protection_result_json, DexSelectorPolicy,
    ProtectionRequest, SelectionRequest, SelectionValidation, UserProfile,
};
use nexora_shield_package::AndroidTools;
use std::path::PathBuf;

/// One protect run, as the queue hands it over. The
/// selection is already validated (Fase 2 API) — a protector
/// never re-decides validity — and signing custody is
/// already materialized by the queue.
#[derive(Debug)]
pub struct ProtectJob {
    /// Job id (for messages; never a secret).
    pub job_id: String,
    /// Input APK inside the job directory.
    pub input_path: PathBuf,
    /// Where the protected APK must be published.
    pub output_path: PathBuf,
    /// The parsed selection request.
    pub selection: SelectionRequest,
    /// Its validation (valid, with warnings + resolved).
    pub validation: SelectionValidation,
    /// Resolved signing plan (A/B/C).
    pub signing: SigningPlan,
}

/// What a finished protect run produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectOutcome {
    /// Fase 2 protection-result JSON, derived from the run's
    /// honest application record.
    pub result_json: String,
    /// SHA-256 of the delivered APK, when the protector
    /// knows it.
    pub output_sha256: Option<String>,
    /// Whether the delivered APK is signed.
    pub signed: bool,
}

/// Turns an input APK into a protected APK + result.
/// Implementations report lifecycle progress through
/// `progress` (today: `signing` when signing or its final
/// verification starts); the queue records only real forward
/// transitions.
pub trait Protector: Send + Sync {
    /// Run one protect job.
    ///
    /// # Errors
    ///
    /// Exact reason the run failed; the queue cleans the job
    /// directory and records the failure verbatim.
    fn protect(&self, job: &ProtectJob, progress: &dyn Fn(JobState)) -> Result<ProtectOutcome>;
}

/// The production protector: the existing pipeline, exactly
/// as the CLI's `protect` lane runs it. Tool locations come
/// from server configuration or the SDK environment, the
/// same discovery the CLI uses; the executor's environment
/// contract (NDK, native source, smali, JDK) is the
/// deployment's, unchanged.
#[derive(Debug, Clone, Default)]
pub struct ProductionProtector {
    /// Explicit zipalign path, when configured.
    pub zipalign: Option<PathBuf>,
    /// Explicit apksigner path, when configured.
    pub apksigner: Option<PathBuf>,
}

impl ProductionProtector {
    /// Protector with explicit tool paths (either may be
    /// `None` for SDK discovery).
    #[must_use]
    pub fn new(zipalign: Option<PathBuf>, apksigner: Option<PathBuf>) -> Self {
        Self {
            zipalign,
            apksigner,
        }
    }
}

impl Protector for ProductionProtector {
    fn protect(&self, job: &ProtectJob, progress: &dyn Fn(JobState)) -> Result<ProtectOutcome> {
        // Same profile resolution the CLI profile-file lane
        // uses: preset base + module selection + validation
        // mode, everything else at the base default. The
        // selection was already validated by the queue; the
        // resolved selection's warnings are replaced with the
        // validation warnings (with their stable codes and
        // the server-side context) so the result document
        // reports exactly what validation reported.
        let profile = UserProfile {
            base: job.selection.base,
            modules: job.selection.selection.clone(),
            validation_mode: Some(job.selection.validation_mode),
            ..UserProfile::default()
        };
        let mut resolved = profile.resolve().map_err(|error| {
            protect_failed(job, &format!("selection could not be resolved: {error}"))
        })?;
        resolved
            .modules
            .warning_issues
            .clone_from(&job.validation.warnings);
        resolved.modules.warnings = job
            .validation
            .warnings
            .iter()
            .map(|issue| issue.message.clone())
            .collect();
        let (carrier, overrides) = resolved.production_inputs();
        let (rename, control_flow, strings) = resolved.dex_layers();
        let mut selectors = DexSelectorPolicy::default();
        selectors.set_dex_layers(rename, control_flow);
        selectors.set_strings(strings);
        selectors.set_modules(resolved.modules.clone());

        let request = ProtectionRequest {
            input: job.input_path.clone(),
            output: job.output_path.clone(),
            profile: carrier,
            align: true,
            allow_unsigned: job.signing.allow_unsigned,
            overwrite: false,
            signing: job.signing.signing.clone(),
            signing_cert: job.signing.signing_cert.clone(),
            zipalign: self.zipalign.clone(),
            apksigner: self.apksigner.clone(),
            public_report: None,
            private_report: None,
            native_library_selection: None,
        };
        let evidence = protect_production_apk_with_selection(&request, &overrides, &selectors)
            .map_err(|error| protect_failed(job, &error.to_string()))?;
        if !evidence.production_protected {
            return Err(protect_failed(
                job,
                "production executor returned success without verified protection evidence",
            ));
        }
        // The pipeline protected and signed in one run; this
        // state is the final signature verification, done for
        // real with apksigner before anything is delivered.
        // Unsigned option C has no signature to verify and
        // does not enter the state.
        if job.signing.signed {
            progress(JobState::Signing);
            let tools = AndroidTools::discover(self.zipalign.as_deref(), self.apksigner.as_deref())
                .map_err(|error| {
                    protect_failed(
                        job,
                        &format!("final signature verification could not run: {error}"),
                    )
                })?;
            tools
                .verify_signature(&job.output_path, 24)
                .map_err(|error| {
                    protect_failed(
                        job,
                        &format!("final signature verification failed: {error}"),
                    )
                })?;
        }
        Ok(ProtectOutcome {
            result_json: protection_result_json(&resolved.modules, &evidence.module_application),
            output_sha256: Some(evidence.output_sha256),
            signed: job.signing.signed,
        })
    }
}

/// Map a pipeline failure to the job failure, stripping
/// server-internal paths (job directory, tmpfs keystore)
/// from the message the client sees. The reason stays exact;
/// the filesystem layout is not the client's business and a
/// keystore path must never travel.
fn protect_failed(job: &ProtectJob, message: &str) -> ServerError {
    let mut cleaned = message.to_owned();
    for path in [
        Some(job.input_path.as_path()),
        Some(job.output_path.as_path()),
        job.signing
            .signing
            .as_ref()
            .map(|signing| signing.keystore.as_path()),
    ]
    .into_iter()
    .flatten()
    {
        cleaned = cleaned.replace(&path.display().to_string(), "<server-path>");
    }
    ServerError::new("protect_failed", 422, cleaned)
}
