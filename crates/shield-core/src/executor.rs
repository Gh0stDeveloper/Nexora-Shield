//! Production executor core for the ordinary `protect` lane.
//!
//! This module owns the seam between the frozen production plan
//! (`ProductionBuildContext`) and the code that actually transforms an APK:
//! the [`ProductionExecutor`] trait. Each trait method performs one part of
//! the protection and returns evidence (hashes and counts); the orchestrator
//! ([`execute_production_apk`]) verifies that evidence against the artifact
//! it belongs to and only then promotes the corresponding stage to
//! `ProductionIntegrated` (see `promote_executor_stage` in `production.rs`).
//!
//! Promotion rules (the round-2 `ReadinessEvidence` pattern, extended to the
//! remaining stages; `PROTECT_DESIGN.md` §3.2):
//!
//! * `DexParse`, `Compatibility`, `Selectors` — promote from the frozen
//!   preflight, verified against the plan (same input SHA-256, same DEX
//!   inventory) and re-checked at the execution boundary
//!   (`verify_input_unchanged`).
//! * `DexTransform` — promote when the staged APK parses, keeps the DEX
//!   inventory, hashes to the reported `output_sha256`, and at least one DEX
//!   unit's bytes actually changed; cross-DEX rename skips fail closed.
//! * `DataProtection` / `VmShield` — promote only when the control is
//!   enabled in the frozen policy **and** the rebuilt runtime evidence shows
//!   protected payloads / virtualized methods, chained to the transformed
//!   APK (`runtime.input_sha256 == transform.output_sha256`).
//! * `Diversity` — promote only when enabled **and** the rebuilt runtime
//!   evidence carries diversity evidence identical to the plan's.
//! * `NativeShield` — promote only when enabled **and** every library file
//!   in the built native directory hashes to its recorded SHA-256, and the
//!   rebuilt runtime evidence carries the same map.
//! * `IntegrityGraph` — promote when the final verification reports at
//!   least one graph check and, when signing is required, a signer digest.
//! * `RaspRuntime` — promote only when enabled **and** the final
//!   verification reports the host RASP contract verified.
//! * `Rebuild` — promote when the signed APK hashes to the reported hash,
//!   keeps the DEX inventory, and carries no stale signature entries.
//! * `Align` / `Sign` — promote only when required in the graph **and** the
//!   rebuilt outcome reports the step done; a disabled step never promotes.
//! * `FinalVerify` — promote when the final verification is verified
//!   against the final signed bytes.
//! * `Evidence` — promote last, only when every other `Required` stage is
//!   already promoted; the evidence is then bound to the final APK hash.
//! * `Attestation` — promotes only when the control is enabled in the
//!   frozen policy **and** the executor's configured attestation
//!   provider verified the final signed APK (`attest`, round 9, R10).
//!   Selecting attestation without a configured provider fails closed
//!   before any executor method runs, with the exact reason
//!   (`NO_ATTESTATION_PROVIDER`); a rejected verdict fails closed
//!   after final verification, before any publication. Without
//!   attestation selected the stage stays `WhenSelected` and never
//!   blocks `ensure_ready()`.
//!
//! Guardrails (`PROTECT_DESIGN.md` §3.3):
//!
//! * The executor is not the integrated recipe without `--engine-config`:
//!   the integrated lane stays behind its own entry point and private
//!   config; this executor has no key/seed/tool input contract of its own.
//!   An implementation that needs private material (guard key, diversity
//!   seed, signing configuration, tool paths) receives it at construction
//!   time from its caller; the orchestration never re-reads CLI args, a
//!   config file, or environment secrets at execution time.
//! * The executor never calls `protect_apk` as a fallback: the production
//!   path owns its own rebuild, align and sign inside the transaction.
//! * Every refusal is `CoreError::InvalidRequest` with a specific reason.
//! * On any failure the executor leaves no output and no reports: all
//!   intermediate artifacts live in a [`Workspace`] that is removed
//!   when the run ends; the final APK is published only by the caller, after
//!   every stage verified.

use crate::{
    android_binary_xml::{runtime_manifest_application, runtime_manifest_contract},
    android_runtime::AndroidAbi,
    attestation_executor::{
        verify_strong_gate_outcome, AttestationCheckOutcome, AttestationCheckRequest,
        NO_ATTESTATION_PROVIDER,
    },
    integrated::{private_write, publish, Workspace},
    report::{
        build_production_evidence, ProductionEvidenceInput, ProductionStageEvidence,
        ProfileDegradation,
    },
    AndroidRuntimePlan, CoreError, DexPreflight, DiversitySeedEvidence, EffectiveProductionPolicy,
    ProductionBuildContext, ProductionControl, ProductionStage, Result, RuntimeStageEvidence,
    StageIntegration, StageRequirement, StagedDexResult,
};
use nexora_shield_dex::{canonical_dex_index, DexInput, MultiDexRewriteConfig, MultiDexSet};
use nexora_shield_native::RuntimeImage;
use nexora_shield_package::{
    read_decoded_entry, read_zip_directory, sha256_file, verify_apk_structure,
};
use nexora_shield_rasp::PolicyMode;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// Per-stage evidence, verified by the orchestrator against the artifact
/// the stage produced. Only evidence that passed verification is recorded
/// here; a stage whose evidence failed verification is never promoted and
/// the run fails closed instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StageEvidence {
    /// `ProductionStage::as_str()` of the stage this evidence belongs to.
    pub stage: String,
    /// `"required"`, `"when-selected"` or `"disabled"`.
    pub requirement: String,
    /// `"production-integrated"` once verified; otherwise the graph's
    /// current integration label.
    pub integration: String,
    /// SHA-256 of the artifact the evidence was verified against, when the
    /// stage produced one.
    pub artifact_sha256: Option<String>,
    /// Verified counts and hashes, e.g. `"dex_units=2 changed=2"`.
    pub detail: String,
}

/// Evidence for a completed production run, bound to the final APK hash.
///
/// `production_protected` is `true` only when every `Required` stage was
/// verified against the final artifact. `release_decision` is always
/// `"no-go"`: no code in this crate may write `"go"` (the release gate is a
/// release-process decision, not a code decision).
#[derive(Debug, Clone, Serialize)]
pub struct ProductionEvidence {
    /// Always `"production"`.
    pub protection_scope: String,
    /// `true` only when every `Required` stage verified.
    pub production_protected: bool,
    /// Always `"no-go"`.
    pub release_decision: String,
    /// SHA-256 of the input APK the plan was frozen against.
    pub input_sha256: String,
    /// SHA-256 of the final signed APK.
    pub output_sha256: String,
    /// Profile the run executed under (`"standard"`, `"hardened"`, …).
    pub profile: String,
    /// One entry per stage in the frozen graph, in graph order.
    pub stages: Vec<StageEvidence>,
    /// The honest per-module application record of this run
    /// (Fase 2 Grupo 3): what actually applied and what did
    /// not, with exact reasons — the same record the rich
    /// evidence carries and `guard.v1` was written from.
    /// Skipped in the JSON: the summary document's shape is
    /// unchanged; the client-readable result
    /// (`protection_result_json`) is derived from this record
    /// plus the resolved selection, never re-derived.
    #[serde(skip)]
    pub module_application: crate::ModuleApplication,
    /// Signed APK inside the executor workspace. Skipped in the JSON: it
    /// is a temporary path, not part of the evidence.
    #[serde(skip)]
    pub(crate) signed_apk: Option<PathBuf>,
    /// Rich production evidence document (`report::build_production_evidence`),
    /// bound to the same final APK hash. Skipped in the JSON: it is the
    /// private report's content, published separately from this summary.
    #[serde(skip)]
    pub(crate) rich_evidence: Vec<u8>,
    /// Workspace that owns the intermediate artifacts. Skipped in the JSON.
    /// The workspace directory is removed when the last handle drops.
    #[serde(skip)]
    pub(crate) workspace: Option<Rc<Workspace>>,
}

impl ProductionEvidence {
    /// Serialise the evidence as the production report JSON.
    ///
    /// # Errors
    ///
    /// Returns an error when the evidence cannot be encoded.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self)
            .map_err(|_| CoreError::InvalidRequest("production evidence encoding failed".into()))
    }

    /// Move the signed APK out of the workspace to its final destination,
    /// together with the evidence reports, in one grouped atomic
    /// publication: the signed APK and its evidence can never disagree —
    /// there is no published APK without its evidence, and no evidence for
    /// an APK that was not published. The workspace directory itself is
    /// removed when the evidence drops.
    ///
    /// # Errors
    ///
    /// Returns an error when the signed APK or the workspace is missing,
    /// the evidence cannot be encoded, or publication fails. On failure
    /// the grouped publication rolls back, and the workspace (with the
    /// signed APK inside it) is removed with the evidence, so no partial
    /// output is left behind.
    pub(crate) fn publish_outputs(
        &mut self,
        output: &Path,
        overwrite: bool,
        public_report: Option<&Path>,
        private_report: Option<&Path>,
    ) -> Result<()> {
        let signed = self.signed_apk.take().ok_or_else(|| {
            CoreError::InvalidRequest("production signed APK is no longer available".into())
        })?;
        let work = self
            .workspace
            .as_ref()
            .ok_or_else(|| {
                CoreError::InvalidRequest("production workspace is no longer available".into())
            })?
            .path
            .clone();
        let json = self.to_json()?;
        let evidence_path = work.join("evidence.json");
        private_write(&evidence_path, json.as_bytes())?;
        let rich_path = work.join("production-evidence-rich.json");
        let mut files: Vec<(&Path, &Path)> = vec![(&signed, output)];
        if let Some(public) = public_report {
            files.push((&evidence_path, public));
        }
        if let Some(private) = private_report {
            // The private report carries the rich evidence document (full
            // stage detail, DEX/runtime/native/tool evidence, bound to the
            // same final APK hash); the public report carries this summary.
            // A private report without rich evidence is refused rather
            // than published empty.
            if self.rich_evidence.is_empty() {
                return Err(CoreError::InvalidRequest(
                    "production rich evidence is missing; the private report cannot be published"
                        .into(),
                ));
            }
            private_write(&rich_path, &self.rich_evidence)?;
            files.push((&rich_path, private));
        }
        publish(&files, overwrite)
    }
}

/// Reject a forged or incomplete production-evidence claim.
///
/// This is the `Ok`-with-`production_protected == false` contradiction
/// guard (`PROTECT_DESIGN.md` §4.3): a successful run must carry
/// `production_protected == true` for the final artifact hash, the
/// `"production"` scope, a `"no-go"` release decision, distinct input and
/// output hashes, and every `Required` stage marked
/// `production-integrated`. Anything else is an internal error, never a
/// success receipt.
///
/// # Errors
///
/// Returns an error when the evidence does not satisfy the contract above.
pub fn check_production_evidence(evidence: &ProductionEvidence) -> Result<()> {
    if !evidence.production_protected {
        return Err(CoreError::InvalidRequest(
            "production executor returned success without verified protection evidence".into(),
        ));
    }
    if evidence.protection_scope != "production" {
        return Err(CoreError::InvalidRequest(
            "production evidence carries an unexpected protection scope".into(),
        ));
    }
    if evidence.release_decision != "no-go" {
        return Err(CoreError::InvalidRequest(
            "production evidence carries an unexpected release decision".into(),
        ));
    }
    if evidence.input_sha256.is_empty() || evidence.output_sha256.is_empty() {
        return Err(CoreError::InvalidRequest(
            "production evidence is missing an artifact hash".into(),
        ));
    }
    if evidence.input_sha256 == evidence.output_sha256 {
        return Err(CoreError::InvalidRequest(
            "production evidence claims an unchanged output APK".into(),
        ));
    }
    if evidence.stages.is_empty() {
        return Err(CoreError::InvalidRequest(
            "production evidence lists no stages".into(),
        ));
    }
    for stage in &evidence.stages {
        if stage.requirement == "required" && stage.integration != "production-integrated" {
            return Err(CoreError::InvalidRequest(format!(
                "production evidence leaves required stage '{}' unintegrated",
                stage.stage
            )));
        }
    }
    Ok(())
}

/// Build the rich production evidence document from the same verified
/// pieces the summary evidence was built from: same final APK hash,
/// same per-stage details, same DEX / runtime / native evidence. The
/// two documents are two views of one verified run, never two claims
/// (`build_production_evidence` itself refuses a document whose
/// Required stages lack verified evidence).
///
/// # Errors
/// Returns an error when any Required stage lacks verified evidence or
/// the document cannot be encoded.
#[allow(clippy::too_many_lines)]
fn build_rich_evidence(
    context: &ProductionBuildContext,
    evidence: &ProductionEvidence,
    transformed: &TransformedDex,
    native: &NativeBuild,
    rebuild: &RebuildOutcome,
    verification: &FinalVerification,
    module_application: &crate::ModuleApplication,
) -> Result<Vec<u8>> {
    let input = verify_apk_structure(context.input())?;
    let output = verify_apk_structure(&rebuild.signed_apk)?;
    let stages = evidence
        .stages
        .iter()
        .map(|stage| {
            ProductionStageEvidence::from_strings(
                stage.stage.clone(),
                stage.requirement.clone(),
                stage.integration.clone(),
                Some(stage.detail.clone()),
            )
        })
        .collect();
    let mut executed_controls = BTreeMap::new();
    for control in [
        ProductionControl::DataProtection,
        ProductionControl::NativeShield,
        ProductionControl::VmShield,
        ProductionControl::Diversity,
        ProductionControl::IntegrityGraph,
        ProductionControl::RaspRuntime,
        ProductionControl::Attestation,
    ] {
        executed_controls.insert(
            control.as_str().to_owned(),
            context.policy().enabled(control),
        );
    }
    let rasp_mode = match rebuild.rasp_mode {
        PolicyMode::Enforce => "enforce",
        PolicyMode::ReportOnly => "report-only",
    };
    // Round 8, R5 (D-F2): the native runtime library is installed in
    // every run of this round, although the profile may not have asked
    // for it. When the profile requested none of native-shield,
    // vm-shield or rasp, record the installation as an addition with
    // the reason — the rich document must list what the run actually
    // added, not only what was asked for. The signal is the runtime
    // evidence itself (`native_sha256` non-empty means a runtime
    // library landed in the final APK), never the plan.
    let mut additions = Vec::new();
    if !rebuild.runtime.native_sha256.is_empty()
        && !context.policy().enabled(ProductionControl::NativeShield)
        && !context.policy().enabled(ProductionControl::VmShield)
        && !context.policy().enabled(ProductionControl::RaspRuntime)
    {
        additions.push(ProfileDegradation::new(
            "native-runtime",
            "native runtime library (libnexora_runtime.so) installed although the requested profile did not ask for native-shield, vm-shield or rasp; this round installs the runtime in every run",
        ));
    }
    build_production_evidence(&ProductionEvidenceInput {
        build_id: &rebuild.image.build_id,
        application_id: &rebuild.image.application_id,
        profile: context.profile().as_str(),
        requested_profile: Some(context.requested_profile()),
        additions: &additions,
        modules: module_application,
        input: &input,
        output: &output,
        stages,
        executed_controls,
        dex: &transformed.result,
        runtime: &rebuild.runtime,
        native_source_sha256: &native.evidence.source_sha256,
        native_libraries: &native.evidence.libraries,
        tool_versions: &rebuild.tool_versions,
        diversity: rebuild.diversity_seed.clone(),
        signer_sha256: verification.signer_sha256.as_deref().unwrap_or(""),
        graph_checks_verified: verification.graph_checks_verified,
        rasp_mode,
        host_rasp_policy_verified: verification.rasp_host_verified,
        aligned: rebuild.aligned,
        signed: rebuild.signed,
    })
}

/// The O1 lane's eligibility rule for an input APK (round 4, opened
/// for custom Applications and multi-DEX in round 6).
///
/// The executor refuses an input the O1 lane cannot protect, with the
/// specific reason, before any transform work starts:
///
/// * a `lib/<abi>/*.so` for an ABI outside
///   `{arm64-v8a, armeabi-v7a, x86_64, x86}` (the executor never ships a
///   runtime for another ABI — the allowed set is `AndroidAbi::ALL`,
///   resolved through `AndroidAbi::from_name`);
/// * cross-DEX reflection risk (reflection detected in a multidex APK).
///   Round 7 (R3): the gate no longer rejects covered reflection. The
///   preflight's string-flow analysis allowlists every symbol a
///   reflective call can name, so the transform can rename the rest
///   safely; the gate passes when the analysis found sites. It still
///   rejects, with the exact reason below, when the risk is set but
///   no allowlist analysis vouches for the sites (zero reflection
///   sites) — fail-closed for what cannot be covered. An
///   unresolvable site does not reject at the gate: the rename
///   decision disables renaming for the whole set and records it,
///   while the other layers still run;
/// * a custom `Application` class (round 6): no longer a rejection.
///   Protection proceeds ONLY through the delegating stub
///   (`PackedApplication`, analyst A), which instantiates the declared
///   Application and forwards its lifecycle. The gate requires the
///   preflight to have proven the delegation target delegatable: the
///   declared name must resolve to a class defined in the input DEX
///   units whose superclass chain reaches `android.app.Application`
///   without leaving the DEX set. A name the preflight cannot vouch
///   for fails closed with the specific reason — the stub cannot be
///   asked to instantiate a class that is not there, or not an
///   Application;
/// * `minSdk` below 24 while data-protection is enabled (the packed DEX
///   loader needs API 24 at least — the v2 signing floor), or minSdk
///   24–25 under the Hardened/Maximum profiles (those profiles allow
///   only the in-memory packed DEX loader, minSdk 26+; the on-disk
///   loader for 24–25 is a Standard/Custom allowance, round 10
///   phase E).
///
/// The same function backs `protect --plan-only`'s "Production ready",
/// so the plan and the run can never disagree about eligibility.
/// `policy` is the frozen effective policy: it decides whether
/// data-protection — and therefore the minSdk rule — applies.
///
/// # Errors
/// Returns the specific ineligibility reason; anything else is a pass.
pub fn check_o1_eligibility(
    input: &Path,
    preflight: &DexPreflight,
    policy: EffectiveProductionPolicy,
) -> Result<()> {
    let directory = read_zip_directory(input)?;
    for entry in &directory.entries {
        // Only a real `lib/<abi>/*.so` is an ABI presence (see
        // `AndroidAbi` policy): directory entries and non-`.so`
        // files under `lib/` inject nothing and reject nothing.
        if let Some(abi) = crate::android_runtime::native_library_abi(&entry.name) {
            if AndroidAbi::from_name(abi).is_none() {
                return Err(CoreError::InvalidRequest(format!(
                    "input APK contains native libraries (.so) for ABI '{abi}' without a matching runtime; the O1 lane ships arm64-v8a, armeabi-v7a, x86_64 and x86"
                )));
            }
        }
    }
    // Round 7 (R3): covered multi-DEX reflection passes the gate — the
    // preflight allowlist vouches for every detected site. Only risk
    // with no allowlist analysis behind it (`reflection_sites == 0`)
    // still rejects, with the old exact reason. An unresolvable site
    // is not a gate rejection: `decide_rename` disables renaming and
    // records it, while the other layers still run.
    if preflight.cross_dex_reflection_risk && preflight.reflection_sites == 0 {
        return Err(CoreError::InvalidRequest(
            "input APK has cross-DEX reflection risk (reflection detected in a multidex APK); the O1 lane cannot protect reflective call sites"
                .into(),
        ));
    }
    let manifest_entry = directory
        .entries
        .iter()
        .find(|entry| entry.name == "AndroidManifest.xml")
        .ok_or_else(|| CoreError::InvalidRequest("input APK has no AndroidManifest.xml".into()))?;
    let manifest = read_decoded_entry(input, manifest_entry, 16 * 1024 * 1024)?;
    let (_, min_sdk) = runtime_manifest_contract(&manifest).map_err(|error| {
        CoreError::InvalidRequest(format!("cannot read the input manifest contract: {error}"))
    })?;
    if let Some(application) = runtime_manifest_application(&manifest).map_err(|error| {
        CoreError::InvalidRequest(format!("cannot read the input manifest contract: {error}"))
    })? {
        // Round 6: a custom Application is accepted — but ONLY as a
        // delegation target for the stub. The preflight must record
        // this exact declared name and prove it delegatable; anything
        // else fails closed here, before any transform work starts.
        // (The stub itself — instantiation plus lifecycle forwarding —
        // is analyst A's; `set_application_name` still refuses a
        // foreign Application until that lands, so a run without the
        // stub still fails closed at staging, never silently.)
        if preflight.custom_application.as_deref() != Some(application.as_str()) {
            return Err(CoreError::InvalidRequest(format!(
                "input APK uses a custom Application '{application}' but the preflight does not record it; the delegating stub cannot be verified for this input"
            )));
        }
        if preflight.custom_application_descriptor.is_none() {
            return Err(CoreError::InvalidRequest(format!(
                "input APK uses a custom Application '{application}' whose name does not resolve to a class; the delegating stub cannot instantiate it"
            )));
        }
        if !preflight.custom_application_delegatable {
            return Err(CoreError::InvalidRequest(format!(
                "input APK uses a custom Application '{application}' that is not defined as an Application subclass in the input DEX units; the delegating stub cannot instantiate it"
            )));
        }
    }
    if policy.enabled(ProductionControl::DataProtection) {
        // Round 10 phase E: the packed DEX loader floor is minSdk 24
        // (API 24+), with the on-disk loader for 24–25 allowed only
        // under Standard/Custom — Hardened/Maximum refuse 24–25
        // fail-closed. `packed_dex_loader_for` is the single
        // authority, shared with the runtime plan gate, so the plan
        // and the run can never disagree.
        crate::packer::packed_dex_loader_for(policy.profile, min_sdk)
            .map_err(CoreError::InvalidRequest)?;
    }
    Ok(())
}

/// Staged DEX-transform output: the staged APK plus its transform report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransformedDex {
    /// Staged (unsigned) APK inside the executor workspace.
    pub staged_apk: PathBuf,
    /// Transform report: counts and the staged APK's SHA-256.
    pub result: StagedDexResult,
}

/// A built native runtime: the library directory plus its evidence.
///
/// The directory holds `<abi>/libnexora_runtime.so` for each ABI the
/// runtime stages (only the input APK's present ABIs, or the
/// documented arm64-v8a default) — the layout
/// `integrated::compile_for_executor` produces under `jniLibs/`. The
/// evidence records the SHA-256 of each library file, so the orchestrator
/// can verify the files on disk and cross-check them against the runtime
/// evidence, instead of trusting a report. An implementation built on
/// `integrated::NativeBuild` converts it by hashing each built library
/// into `libraries` and carrying its `versions` as `tool_versions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeBuild {
    /// Directory containing `<abi>/libnexora_runtime.so`.
    pub directory: PathBuf,
    /// Source fingerprint, per-library hashes and tool versions.
    pub evidence: NativeBuildEvidence,
}

/// Evidence for a native build (hashes and counts, no library bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NativeBuildEvidence {
    /// SHA-256 of the native source tree the libraries were built from.
    pub source_sha256: String,
    /// ABI (`"arm64-v8a"`, `"armeabi-v7a"`, `"x86_64"`, `"x86"`) to SHA-256 of the built library.
    pub libraries: BTreeMap<String, String>,
    /// Tool versions (compiler, linker, NDK) recorded at build time.
    pub tool_versions: BTreeMap<String, String>,
}

/// Outcome of the rebuild/align/sign step: the signed APK plus the runtime
/// evidence of the unsigned artifact it was built from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuildOutcome {
    /// Signed APK inside the executor workspace.
    pub signed_apk: PathBuf,
    /// SHA-256 of the signed APK file.
    pub sha256: String,
    /// Whether the final APK was aligned (`zipalign`).
    pub aligned: bool,
    /// Whether the final APK was signed.
    pub signed: bool,
    /// DEX units in the signed APK (input units plus the runtime helper
    /// on the unpacked lane; exactly the stub DEX on the packed lane).
    pub dex_count: usize,
    /// DEX units preserved as packed `.dat` assets instead of DEX
    /// entries (0 on the unpacked lane).
    pub packed_dex_units: usize,
    /// Runtime evidence of the unsigned staged APK (hashes, protected
    /// counts, native hashes, diversity).
    pub runtime: RuntimeStageEvidence,
    /// The frozen runtime image the final APK was built from (application
    /// and build ids, guard verifying key). Needed by `final_verify`
    /// and by the rich evidence document; never serialized.
    pub image: RuntimeImage,
    /// SHA-256 of the certificate bound into the integrity guard: the
    /// real signer digest on a signed run, the zero digest on an
    /// unsigned run (there is no signer to bind; see the executor docs).
    pub certificate: [u8; 32],
    /// Manifest `versionCode` of the staged APK, bound into the guard.
    pub version: u64,
    /// RASP mode bound into the guard (`Enforce` on the production lane).
    pub rasp_mode: PolicyMode,
    /// Tool versions recorded by the native build and the finish step
    /// (compiler, NDK, smali, apksigner, zipalign).
    pub tool_versions: BTreeMap<String, String>,
    /// How the diversity seed was obtained (explicit / ephemeral /
    /// skipped). Never contains seed bytes.
    pub diversity_seed: DiversitySeedEvidence,
    /// Encrypted-packing schedule (round 10 phase A), when the plan
    /// packed v2: the content schedule plus the resolved certificate
    /// binding. `None` is the v1 lane (or the unpacked lane). The
    /// schedule holds the derived root secret in memory only — this
    /// struct is never serialized, and the evidence records only the
    /// public binding facts from it.
    pub packing: Option<crate::packer::PackingSchedule>,
}

/// Final verification of the signed APK, against the final signed bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalVerification {
    /// SHA-256 of the signed APK that was verified.
    pub signed_apk_sha256: String,
    /// Integrity-graph checks that passed on the final APK.
    pub graph_checks_verified: usize,
    /// Signer digest of the final APK, when signing was required.
    pub signer_sha256: Option<String>,
    /// Whether the host RASP contract evaluated correctly.
    pub rasp_host_verified: bool,
}

/// The production executor: one method per protection step, each returning
/// evidence the orchestrator verifies before promoting its stage.
///
/// Implementations receive the frozen plan (`ProductionBuildContext`), the
/// executor workspace for their intermediate artifacts, and — for the steps
/// that need them — the artifacts of the previous step. They must not
/// re-read CLI arguments, a config file, or the input APK from disk
/// mid-flight: every input they need comes from the frozen context or from
/// material supplied at construction time (guard key, diversity seed,
/// signing configuration, tool paths). An implementation that cannot
/// perform a step must refuse with a specific `InvalidRequest` reason,
/// never silently degrade to a subset.
///
/// Method-to-stage mapping: `transform_dex` → `DexTransform`;
/// `protect_data_and_runtime` → `DataProtection`, `VmShield`, `Diversity`
/// (the runtime plan); `build_native` → `NativeShield`;
/// `bind_integrity_and_rasp` → `IntegrityGraph`, `RaspRuntime` (the guard
/// binding); `rebuild_align_sign` → `Rebuild`, `Align`, `Sign`;
/// `final_verify` → `FinalVerify`. `Inspect`, `Configure`,
/// `DexParse`, `Compatibility` and `Selectors` are promoted by the
/// orchestrator itself from the verified preflight, and `Evidence` is
/// promoted by the orchestrator once the evidence is assembled.
pub trait ProductionExecutor {
    /// Run the DEX transform and write the staged (unsigned) APK into the
    /// workspace. Returns the staged path plus the transform report.
    ///
    /// # Errors
    ///
    /// Refuses transforms outside the implementation's envelope, no-op
    /// transforms, and staged artifacts that fail verification.
    fn transform_dex(
        &self,
        context: &ProductionBuildContext,
        config: &MultiDexRewriteConfig,
        work: &Path,
    ) -> Result<TransformedDex>;

    /// Prepare the runtime plan (data protection, VM lowering, diversity)
    /// for the transformed APK. The plan is built against the transformed
    /// APK, never the original input; the implementation re-prepares a
    /// staging context from the frozen policy
    /// (`ProductionBuildContext::prepare_with_resolved_policy`).
    ///
    /// # Errors
    ///
    /// Refuses ineligible selections, unsupported method shapes, and
    /// runtime plans that protect nothing when a control requires it.
    fn protect_data_and_runtime(
        &self,
        context: &ProductionBuildContext,
        transformed_apk: &Path,
    ) -> Result<AndroidRuntimePlan>;

    /// Build the native runtime libraries for the plan's runtime image and
    /// write them under the workspace (`lib/<abi>/libnexora_runtime.so`).
    /// The implementation verifies the built libraries (source fingerprint,
    /// ELF/JNI contract) itself; the orchestrator re-hashes the files.
    /// The plan arrives already guard-bound (the orchestrator binds
    /// before building): the libraries commit to the bound image
    /// fingerprint, so a library built against any other image fails
    /// staging as a binding mismatch.
    ///
    /// # Errors
    ///
    /// Refuses missing toolchains, unverified libraries, and builds whose
    /// fingerprint does not match the runtime image.
    fn build_native(&self, plan: &AndroidRuntimePlan, work: &Path) -> Result<NativeBuild>;

    /// Bind the integrity graph and the RASP policy into the runtime plan.
    /// The guard signing key comes from material supplied at construction
    /// time; it is never read from the APK or from the plan. Runs before
    /// `build_native`: binding mutates the runtime image (guard key and
    /// binding), and the native libraries must commit to the bound image.
    ///
    /// # Errors
    ///
    /// Refuses repeated binding, weak keys, and keys that are not
    /// independent of the diversity seed material.
    fn bind_integrity_and_rasp(&self, plan: AndroidRuntimePlan) -> Result<AndroidRuntimePlan>;

    /// Stage the runtime into an APK, then align and sign it inside the
    /// workspace, following the frozen plan (align/sign only when the
    /// graph requires them). Returns the signed APK and the runtime
    /// evidence of the unsigned artifact it was built from. Signing
    /// configuration and tool paths come from material supplied at
    /// construction time.
    ///
    /// # Errors
    ///
    /// Refuses staging, alignment, signing and publication failures, and
    /// any rebuilt artifact that fails the implementation's own checks.
    fn rebuild_align_sign(
        &self,
        plan: AndroidRuntimePlan,
        native: &NativeBuild,
        work: &Path,
    ) -> Result<RebuildOutcome>;

    /// Verify the final signed APK: integrity-graph verification, RASP
    /// host evaluation, and the unsigned-to-signed payload binding — all
    /// against the final signed bytes, never the staging artifact.
    ///
    /// # Errors
    ///
    /// Refuses any final APK that fails guard verification, the RASP host
    /// contract, or the payload binding.
    fn final_verify(
        &self,
        signed_apk: &Path,
        rebuild: &RebuildOutcome,
        work: &Path,
    ) -> Result<FinalVerification>;

    /// Whether this executor has an attestation provider configured.
    ///
    /// The default is `false`: an executor that was not given a
    /// provider cannot evaluate attestation, so selecting the control
    /// fails closed at the orchestrator's gate before any executor
    /// method runs. An implementation with a provider returns `true`
    /// here and implements [`attest`](Self::attest).
    fn has_attestation_provider(&self) -> bool {
        false
    }

    /// Verify the final signed APK against the configured attestation
    /// provider and return the provider's outcome (who verified, where,
    /// with what verdict and why). Runs after `final_verify`: the
    /// artifact the server is asked about is the artifact that ships.
    ///
    /// The default fails closed with [`NO_ATTESTATION_PROVIDER`]: no
    /// provider, no verification, no silent pass. An implementation
    /// with a provider returns the outcome as-is — a `Rejected`
    /// verdict is a legitimate outcome here, and the orchestrator
    /// turns it into the fail-closed refusal.
    ///
    /// # Errors
    ///
    /// Refuses when no provider is configured, and when the check
    /// cannot be evaluated (transport failure, malformed challenge,
    /// expired session).
    fn attest(&self, _request: &AttestationCheckRequest) -> Result<AttestationCheckOutcome> {
        Err(CoreError::InvalidRequest(NO_ATTESTATION_PROVIDER.into()))
    }
}

/// The ordinary lane has no production executor implementation registered:
/// there is no key/seed/tool input contract for it (`PROTECT_DESIGN.md`
/// §4.4), so every step refuses with the same specific reason. This keeps
/// the ordinary lane fail-closed while the executor machinery (readiness
/// promotion, evidence verification, `ensure_ready`) is real and tested.
#[derive(Debug, Default)]
pub struct UnregisteredProductionExecutor;

fn not_integrated(stage: &str) -> CoreError {
    CoreError::InvalidRequest(format!(
        "production executor is not yet integrated: {stage} has no registered production implementation; no protected APK was created"
    ))
}

impl ProductionExecutor for UnregisteredProductionExecutor {
    fn transform_dex(
        &self,
        _context: &ProductionBuildContext,
        _config: &MultiDexRewriteConfig,
        _work: &Path,
    ) -> Result<TransformedDex> {
        Err(not_integrated("dex-transform"))
    }

    fn protect_data_and_runtime(
        &self,
        _context: &ProductionBuildContext,
        _transformed_apk: &Path,
    ) -> Result<AndroidRuntimePlan> {
        Err(not_integrated("data-protection/runtime"))
    }

    fn build_native(&self, _plan: &AndroidRuntimePlan, _work: &Path) -> Result<NativeBuild> {
        Err(not_integrated("native-shield"))
    }

    fn bind_integrity_and_rasp(&self, _plan: AndroidRuntimePlan) -> Result<AndroidRuntimePlan> {
        Err(not_integrated("integrity-graph/rasp-runtime"))
    }

    fn rebuild_align_sign(
        &self,
        _plan: AndroidRuntimePlan,
        _native: &NativeBuild,
        _work: &Path,
    ) -> Result<RebuildOutcome> {
        Err(not_integrated("rebuild/align/sign"))
    }

    fn final_verify(
        &self,
        _signed_apk: &Path,
        _rebuild: &RebuildOutcome,
        _work: &Path,
    ) -> Result<FinalVerification> {
        Err(not_integrated("final-verify"))
    }
}

/// The conservative DEX rewrite the orchestrator asks for as its
/// base: no renaming (the ordinary lane has no provisioned rename
/// seed; an implementation may enable renaming only from provisioned
/// diversity material), metadata stripping on, conservative
/// cross-DEX reflection handling on, no flow/string layers (the
/// executor provisions rename + flow from its diversity material at
/// run time — see `OrdinaryProductionExecutor::transform_dex`).
#[must_use]
pub fn default_transform_config() -> MultiDexRewriteConfig {
    MultiDexRewriteConfig {
        rename_selection: None,
        rename: None,
        strip_metadata: true,
        conservative_cross_dex_reflection: true,
        flow: None,
        reflection_allowlist: None,
        protected_asset_paths: std::collections::BTreeSet::new(),
    }
}

/// Which executor stages a run executes, resolved once from the frozen
/// effective policy before any executor method runs (round 8, R5:
/// user-chosen profiles).
///
/// The resolution is the contract of "the executor executes only the
/// stages the user chose": the orchestrator resolves it at the top of
/// [`execute_production_apk`], validates the stage dependencies
/// fail-closed ([`StageSelection::validate_dependencies`]), and only
/// then runs the executor. A stage that is not selected never runs
/// its protection work — its graph stage stays unpromoted and the
/// evidence records the default "control not selected" detail.
///
/// Stage map (protection stages are the policy controls; the rest are
/// structural — they serve a stage that is `Required` in every
/// profile, so they always run):
///
/// * `dex_transform` — always: `DexTransform` is `Required` in every
///   profile, and the packer hides the already-obfuscated DEX.
/// * `data_protection` — iff `DataProtection` is enabled: the packer
///   runs inside `protect_data_and_runtime`.
/// * `vm_shield` — iff `VmShield` is enabled: the VM lowering runs
///   inside `protect_data_and_runtime`. Requires `data_protection`
///   (see `validate_dependencies`).
/// * `diversity` — iff `Diversity` is enabled: the runtime-plan
///   diversity (slot permutation, native constants, diversity
///   evidence). The DEX-transform rename/flow layers are
///   `DexTransform` work provisioned from diversity *material*, not
///   this stage — see the note on `validate_dependencies`.
/// * `native_shield` — iff `NativeShield` is enabled: the
///   `NativeShield` graph stage promotes on the verified native
///   build. The native build itself (`native_build`) always runs:
///   the `.so` hosts the integrity guard, so it is structural, not
///   the stage.
/// * `integrity_graph` — always: `Required` in every profile; the
///   guard binding runs inside `bind_integrity_and_rasp`.
/// * `rasp_runtime` — iff `RaspRuntime` is enabled: the guard is
///   bound in `Enforce` mode; otherwise `ReportOnly` (the guard
///   still binds — integrity needs it — but takes no enforcement
///   action for a control the user did not choose).
/// * `rebuild`, `final_verify` — always: `Rebuild` and `FinalVerify`
///   are `Required` in every profile.
/// * `align`, `sign` — iff the frozen graph requires them.
/// * `attestation` — iff `Attestation` is enabled: the final signed
///   APK is verified against the executor's configured provider
///   (`attest`, round 9, R10). It has no stage dependency — the
///   provider check is the orchestrator's gate, not a selection rule:
///   selecting attestation without a provider fails closed before
///   any executor method runs, so a selection that cannot run never
///   reaches the workspace.
///
/// What this selection does NOT yet split is the guard-only vs
/// data/VM runtime plan (PLAN-ROUND-4 §6.8): the runtime plan still
/// binds every runtime-eligible method even in a guard-only profile,
/// and only the promotion — not the binding work — is policy-gated.
/// A guard-only plan with no bindings needs `prepare_runtime` to
/// accept an empty selection and `RuntimeImage::validate` to accept
/// an imageless guard, plus staging/final-verify invariants for a
/// binding-less plan; that change does not fit without breaking the
/// existing suite, so it stays pending (see the round-8 report).
/// The selection above is the contract the split will hang off when
/// it lands: guard-only will resolve `data_protection` and
/// `vm_shield` to false and the plan preparation will take the
/// selection instead of re-deriving it.
///
/// The thirteen booleans are the selection itself: one flag per stage,
/// not a state machine, so the excessive-bools lint does not apply
/// here.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageSelection {
    /// DEX obfuscation (`DexTransform`). Always `true`.
    pub dex_transform: bool,
    /// Packer (`DataProtection`). Iff the policy enables it.
    pub data_protection: bool,
    /// VM lowering (`VmShield`). Iff the policy enables it.
    pub vm_shield: bool,
    /// Runtime-plan diversity (`Diversity`). Iff the policy enables it.
    pub diversity: bool,
    /// Native-shield stage (`NativeShield`). Iff the policy enables it.
    pub native_shield: bool,
    /// Integrity graph (`IntegrityGraph`). Always `true`.
    pub integrity_graph: bool,
    /// RASP (`RaspRuntime`). Iff the policy enables it.
    pub rasp_runtime: bool,
    /// Attestation (`Attestation`). Iff the policy enables it.
    pub attestation: bool,
    /// Native runtime build (`.so` guard host). Always `true`.
    pub native_build: bool,
    /// Rebuild / align / sign (`Rebuild`). Always `true`.
    pub rebuild: bool,
    /// Alignment (`Align`). Iff the frozen graph requires it.
    pub align: bool,
    /// Signing (`Sign`). Iff the frozen graph requires it.
    pub sign: bool,
    /// Final verification (`FinalVerify`). Always `true`.
    pub final_verify: bool,
}

impl StageSelection {
    /// Resolve the selection from the frozen effective policy and the
    /// frozen graph's align/sign requirements.
    #[must_use]
    pub fn resolve(
        policy: EffectiveProductionPolicy,
        align_required: bool,
        sign_required: bool,
    ) -> Self {
        Self {
            dex_transform: true,
            data_protection: policy.enabled(ProductionControl::DataProtection),
            vm_shield: policy.enabled(ProductionControl::VmShield),
            diversity: policy.enabled(ProductionControl::Diversity),
            native_shield: policy.enabled(ProductionControl::NativeShield),
            integrity_graph: true,
            rasp_runtime: policy.enabled(ProductionControl::RaspRuntime),
            attestation: policy.enabled(ProductionControl::Attestation),
            native_build: true,
            rebuild: true,
            align: align_required,
            sign: sign_required,
            final_verify: true,
        }
    }

    /// Validate the stage dependencies, fail-closed (round 8, rule
    /// (a)): when the user asks for a stage without its dependency,
    /// the run is refused with the exact reason before any executor
    /// method runs — the dependency is never silently auto-included,
    /// because auto-inclusion would change the artifact's shape
    /// (packed DEX, minSdk 24+, stub `Application`) behind the user's
    /// back, and the evidence contract is "profile requested ==
    /// profile applied".
    ///
    /// The dependencies:
    ///
    /// * VM needs the packer: the VM lowers methods of the packed
    ///   DEX; virtualizing the visible DEX would leave the lowered
    ///   bodies where the packer was supposed to hide them.
    /// * RASP needs the native runtime `.so`: the RASP policy is
    ///   enforced by the guard hosted in the runtime library. The
    ///   build always runs (it is structural), so this arm is a
    ///   defensive invariant, not a reachable refusal.
    /// * The packer needs the DEX transform: the DEX that is hidden
    ///   is the already-obfuscated one. The transform always runs,
    ///   so this arm is likewise a defensive invariant.
    /// * Native-shield needs the native build: same structural
    ///   invariant as RASP.
    /// * Integrity needs the guard binding, which always runs, and a
    ///   certificate binding: the signed lane binds the real signer
    ///   digest; the unsigned lane binds the zero digest — a
    ///   content-only binding, explicitly consented at plan time
    ///   (`prepare_with_resolved_policy` refuses an unsigned run
    ///   without `allow_unsigned`) and recorded in the evidence as
    ///   `signed: false`. The unsigned lane is therefore a recorded
    ///   substitute, not a missing dependency, and no refusal fires
    ///   for it here.
    ///
    /// What is deliberately NOT a dependency here: DEX renaming
    /// (a `DexTransform` sub-layer provisioned from diversity
    /// material, not a policy stage) against a foreign `.so`
    /// without a JNI re-link. That combination is refused where it
    /// is decided — `decide_rename` disables renaming with the
    /// exact reason, recorded on the staged result — and the
    /// orchestrator re-checks it after the transform with
    /// `validate_rename_against_foreign_libraries`: renaming must
    /// never have run while a foreign library blocked it. The
    /// recorded degradation (rename off, reason in evidence) is
    /// the pre-profile behaviour for a combination real apps hit
    /// legitimately (foreign libraries passed through, renaming
    /// skipped); failing the whole run for it would break the
    /// foreign-library passthrough, so the fail-closed arm is the
    /// invariant re-check, not the degradation itself.
    ///
    /// # Errors
    ///
    /// Returns the exact missing-dependency reason.
    pub fn validate_dependencies(&self) -> Result<()> {
        if self.vm_shield && !self.data_protection {
            return Err(CoreError::InvalidRequest(
                "vm-shield requires data-protection: the VM lowers methods of the packed DEX; enable data-protection or disable vm-shield — no protected APK was created"
                    .into(),
            ));
        }
        if self.rasp_runtime && !self.native_build {
            return Err(CoreError::InvalidRequest(
                "rasp-runtime requires the native runtime (.so): the RASP policy is enforced by the guard hosted in the runtime library; enable the native build or disable rasp-runtime — no protected APK was created"
                    .into(),
            ));
        }
        if self.data_protection && !self.dex_transform {
            return Err(CoreError::InvalidRequest(
                "data-protection requires dex-transform: the packer hides the already-obfuscated DEX; enable dex-transform or disable data-protection — no protected APK was created"
                    .into(),
            ));
        }
        if self.native_shield && !self.native_build {
            return Err(CoreError::InvalidRequest(
                "native-shield requires the native runtime build; enable the native build or disable native-shield — no protected APK was created"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Fail-closed re-check of the rename / foreign-`.so` combination
/// after the DEX transform (round 8, rule (a) — see
/// [`StageSelection::validate_dependencies`]; Phase F, task 2
/// per-class semantics).
///
/// When the transform renamed symbols (`name_records > 0`), the
/// renamed class set is re-derived by diffing the input and staged
/// DEX class tables — input descriptors that no longer exist in the
/// staged output are the renamed classes — and each is re-checked
/// against every native library in the input
/// (`renamed_classes_blocked_by_native`): a `.so` that names a
/// renamed class, an unparseable `.so`, or a renamed
/// `NativeActivity` subclass fails the run closed with the exact
/// reason. The verdict is re-derived from the input and the staged
/// bytes instead of trusting the executor implementation's report,
/// so an implementation that renamed a native-bound class fails
/// here instead of shipping a DEX whose JNI names no longer
/// resolve. Renaming with foreign libraries present but proven
/// unrelated to every renamed class is legitimate and passes (the
/// inventory-driven rename of Phase F depends on exactly that).
///
/// # Errors
///
/// Returns the exact blocking reason when renaming ran although a
/// foreign native library blocks a renamed class, or when the
/// input/staged APKs cannot be re-examined.
pub(crate) fn validate_rename_against_foreign_libraries(
    input: &Path,
    transformed: &TransformedDex,
) -> Result<()> {
    fn load_set(path: &Path) -> Result<(MultiDexSet, nexora_shield_package::ZipDirectory)> {
        let directory = read_zip_directory(path)?;
        let mut inputs = Vec::new();
        for entry in &directory.entries {
            if canonical_dex_index(&entry.name).is_none() {
                continue;
            }
            let bytes = read_decoded_entry(path, entry, crate::MAX_DEX_BYTES)?;
            inputs.push(DexInput {
                name: entry.name.clone(),
                bytes,
            });
        }
        let set = MultiDexSet::parse(inputs).map_err(|error| {
            CoreError::InvalidRequest(format!("DEX transform validation: {error}"))
        })?;
        Ok((set, directory))
    }
    fn defined_descriptors(set: &MultiDexSet) -> std::collections::BTreeSet<String> {
        let mut out = std::collections::BTreeSet::new();
        for unit in &set.units {
            for class in &unit.dex.classes {
                if let Some(descriptor) = unit.dex.type_descriptor(class.class_idx) {
                    out.insert(descriptor.to_owned());
                }
            }
        }
        out
    }
    if transformed.result.name_records == 0 {
        return Ok(());
    }
    let (input_set, directory) = load_set(input)?;
    let (staged_set, _) = load_set(&transformed.staged_apk)?;
    let staged_descriptors = defined_descriptors(&staged_set);
    let renamed: std::collections::BTreeSet<String> = defined_descriptors(&input_set)
        .difference(&staged_descriptors)
        .cloned()
        .collect();
    if let Some(reason) =
        crate::dex_stage::renamed_classes_blocked_by_native(&input_set, &directory, input, &renamed)
    {
        return Err(CoreError::InvalidRequest(format!(
            "DEX renaming renamed {} symbols although a foreign native library blocks it ({reason}); renaming without a JNI re-link would ship DEX names the native library no longer resolves — no protected APK was created",
            transformed.result.name_records
        )));
    }
    Ok(())
}

/// Execute the production stages against the frozen plan and return
/// evidence bound to the final APK hash.
///
/// The caller must already have run `verify_readiness_inputs` and
/// `promote_inspect_configure` on `context`; this function promotes the
/// remaining stages itself, each only after its evidence is verified, and
/// returns `Ok` only when every `Required` stage is promoted (the caller
/// still runs `ensure_ready` as the final gate). On any failure it returns
/// `Err` and leaves no output: intermediate artifacts live in the executor
/// workspace, which is removed when the run ends.
///
/// # Errors
///
/// Returns a specific `InvalidRequest` for attestation selected
/// without a configured provider, for a rejected attestation
/// verdict, for a preflight that does not belong to this plan, for
/// input substitution during the run, and for any stage whose
/// evidence fails verification.
/// Never returns `Ok` with `production_protected == false`.
///
/// The orchestration is deliberately one linear pipeline (preflight,
/// attestation gate, the six executor stages, final verification,
/// attestation evaluation against the final APK, promotion) so the
/// order — and the fail-closed point of each step — reads top to
/// bottom; splitting it would hide that order.
#[allow(clippy::too_many_lines)]
pub fn execute_production_apk(
    context: &mut ProductionBuildContext,
    preflight: &DexPreflight,
    executor: &dyn ProductionExecutor,
) -> Result<ProductionEvidence> {
    // Execution-boundary TOCTOU re-check, then the preflight promotion
    // (DexParse / Compatibility / Selectors, round-2 pattern).
    context.verify_input_unchanged()?;
    let mut details: BTreeMap<ProductionStage, String> = BTreeMap::new();
    verify_preflight_matches_plan(context, preflight)?;
    let preflight_detail = preflight_detail(preflight);
    for stage in [
        ProductionStage::DexParse,
        ProductionStage::Compatibility,
        ProductionStage::Selectors,
    ] {
        context.promote_executor_stage(
            stage,
            &stage_evidence(context, stage, None, &preflight_detail),
        )?;
        details.insert(stage, preflight_detail.clone());
    }

    // Attestation gate (round 9, R10): the wiring exists now, but only
    // a provider-backed executor can evaluate it. Selecting
    // attestation without a configured provider fails closed before
    // any executor method runs — and before the workspace exists —
    // with the exact reason; it is never promoted, never silent,
    // never "ok". Without attestation selected this gate does nothing
    // and the stage stays `WhenSelected`.
    if context.policy().enabled(ProductionControl::Attestation)
        && !executor.has_attestation_provider()
    {
        return Err(CoreError::InvalidRequest(NO_ATTESTATION_PROVIDER.into()));
    }

    // Round 8 (R5): resolve which stages this run executes from the
    // frozen effective policy, and validate the stage dependencies
    // fail-closed — before any executor method runs, before the
    // workspace exists. A profile that asks for a stage without its
    // dependency (VM without the packer) is refused here with the
    // exact reason; the executor never starts a run it cannot
    // execute as requested.
    let selection = StageSelection::resolve(
        context.policy(),
        requirement_of(context, ProductionStage::Align) == StageRequirement::Required,
        requirement_of(context, ProductionStage::Sign) == StageRequirement::Required,
    );
    selection.validate_dependencies()?;

    let workspace = Rc::new(Workspace::create(
        context.output().parent().unwrap_or_else(|| Path::new(".")),
    )?);
    let work = workspace.path.as_path();

    // DexTransform.
    let transformed = executor.transform_dex(context, &default_transform_config(), work)?;
    verify_transformed_dex(context, work, &transformed)?;
    // Round 8 (R5): renaming must never have run while a foreign
    // native library blocks it (no JNI re-link exists). The verdict
    // is re-derived from the input, not trusted from the report.
    validate_rename_against_foreign_libraries(context.input(), &transformed)?;
    let transform_detail = format!(
        "dex_units={} changed={} renamed={} output_sha256={} units=[{}]",
        transformed.result.dex_units,
        transformed.result.changed_dex_units,
        transformed.result.name_records,
        transformed.result.output_sha256,
        staged_units_detail(&transformed.result)
    );
    details.insert(ProductionStage::DexTransform, transform_detail);

    // Data protection / VM / diversity (runtime plan).
    let plan = executor.protect_data_and_runtime(context, &transformed.staged_apk)?;

    // Integrity graph + RASP binding — BEFORE the native build: the
    // runtime image fingerprint commits to the guard key and binding,
    // so the native libraries must be built against the BOUND image
    // (the integrated lane binds first for the same reason). Building
    // first would embed a pre-binding fingerprint the staging check
    // then refuses as a binding mismatch.
    let plan = executor.bind_integrity_and_rasp(plan)?;
    let plan_diversity = plan.diversity_evidence();
    // Round 11 Fase 1, Grupo 1: derive the honest per-module
    // application record from the resolved selection the CLI
    // attached and what the transform actually did, and attach it
    // to the plan — the packer records exactly this in `guard.v1`
    // at staging, and the same record goes into the production
    // evidence below. Derived here, after the guard is bound, so
    // the record describes the build that ships.
    let module_application = crate::ModuleApplication::from_selection_transform_assets_v1_a1_and_a2(
        context.selectors().modules(),
        &crate::TransformModuleOutcome::from_staged_dex(&transformed.result),
        // R6 applies only when the signed guard is bound (it is,
        // here, after bind_integrity_and_rasp; other lanes that
        // never bind record R6 as not applied).
        plan.guard_certificate().is_some(),
        // Grupo 4 (O4): the per-asset outcome the plan
        // recorded while sealing (or refusing to seal).
        plan.o4_outcome().clone(),
        // Grupo 5 (V1): the per-function virtualization
        // outcome the runtime-selection planner recorded.
        plan.v1_outcome().clone(),
        // Grupo 6 (A1): the online-attestation wiring the
        // plan actually bound — effective validation mode,
        // whether a Cloud project number was configured
        // (never the number itself), the attestation control
        // and the cached-verdict opt-in. A1 records applied
        // only when all of it can actually run.
        crate::A1Outcome {
            validation_mode: context
                .selectors()
                .modules()
                .validation_mode
                .as_str()
                .to_owned(),
            cloud_project_configured: plan
                .attestation_wiring()
                .is_some_and(|wiring| wiring.cloud_project_number != 0),
            attestation_control_enabled: plan
                .attestation_wiring()
                .is_some_and(|wiring| wiring.enabled),
            cached_verdict_opt_in: plan
                .cached_verdict_wiring()
                .is_some_and(|wiring| wiring.enabled),
            transport: "none_fase3_hook".to_owned(),
            not_applied_reason: None,
        },
        // Grupo 6 (A2): queue bound, coalescing window and
        // pre-close timeout from the client core constants.
        crate::A2Outcome::default(),
    );
    let plan = plan.with_module_application(module_application.clone());

    // Native runtime, built against the bound image.
    let native = executor.build_native(&plan, work)?;
    let native_libraries = verify_native_build(work, &native)?;

    // Rebuild / align / sign.
    let rebuild = executor.rebuild_align_sign(plan, &native, work)?;
    let packed_load_order =
        verify_rebuild(context, work, &transformed, &native_libraries, &rebuild)?;
    let rebuild_detail = format!(
        "output_sha256={} dex_count={} aligned={} signed={} packed_load_order=[{}]",
        rebuild.sha256,
        rebuild.dex_count,
        rebuild.aligned,
        rebuild.signed,
        packed_load_order.join(",")
    );
    details.insert(ProductionStage::Rebuild, rebuild_detail);

    // Final verification, against the final signed bytes.
    let verification = executor.final_verify(&rebuild.signed_apk, &rebuild, work)?;
    verify_final(context, &rebuild, &verification)?;
    let final_detail = format!(
        "graph_checks_verified={} signer_sha256={} rasp_host_verified={}",
        verification.graph_checks_verified,
        verification.signer_sha256.as_deref().unwrap_or("none"),
        verification.rasp_host_verified
    );
    details.insert(ProductionStage::FinalVerify, final_detail);

    // Attestation (round 9, R10): evaluated against the FINAL signed
    // APK — the artifact the server is asked about is the artifact
    // that ships. The outcome's detail is the evidence (provider,
    // server, verdict, reason, time, APK hash); a rejected verdict
    // or a nameless outcome fails closed here, before any
    // publication. Round 11 Fase D, tarea 2: when the resolved
    // profile requires the STRONG gate (attestation on in Hardened
    // or Maximum), the stage promotes only on a verified outcome
    // that achieved `MEETS_STRONG_INTEGRITY` — a DEVICE-only
    // verdict fails the run closed with the exact reason, and no
    // APK is published. Without attestation selected nothing runs
    // and the stage stays `WhenSelected`.
    if context.policy().enabled(ProductionControl::Attestation) {
        let request = AttestationCheckRequest {
            application_id: rebuild.image.application_id.clone(),
            build_id: rebuild.image.build_id.clone(),
            output_sha256: rebuild.sha256.clone(),
        };
        let outcome = executor.attest(&request)?;
        let detail = verify_strong_gate_outcome(
            &request,
            &outcome,
            context.policy().requires_strong_attestation(),
        )?;
        details.insert(ProductionStage::Attestation, detail);
    }

    // The input must still be byte-identical after all the work: a
    // substitution mid-run invalidates every verification above.
    context.verify_input_unchanged()?;

    // Promote the remaining stages now that their evidence is verified
    // against the final artifact. A stage whose control is not enabled
    // stays unpromoted (and is not Required, so readiness does not need
    // it); a Required stage whose evidence is missing fails closed here.
    promote_runtime_stages(
        context,
        &rebuild,
        &native,
        &native_libraries,
        &verification,
        plan_diversity.as_ref(),
        &module_application,
        &mut details,
    )?;

    // Evidence promotes last, only when every other Required stage is
    // already promoted; then readiness must genuinely pass.
    let remaining: Vec<ProductionStage> = context
        .required_unintegrated()
        .into_iter()
        .filter(|stage| *stage != ProductionStage::Evidence)
        .collect();
    if !remaining.is_empty() {
        let names = remaining
            .iter()
            .map(|stage| stage.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(CoreError::InvalidRequest(format!(
            "production executor left required stages unverified: {names}"
        )));
    }
    context.promote_executor_stage(
        ProductionStage::Evidence,
        &stage_evidence(
            context,
            ProductionStage::Evidence,
            Some(&rebuild.sha256),
            "evidence bound to the final APK hash",
        ),
    )?;
    details.insert(
        ProductionStage::Evidence,
        "evidence bound to the final APK hash".to_owned(),
    );
    context.ensure_ready()?;

    let evidence = ProductionEvidence {
        protection_scope: "production".to_owned(),
        production_protected: true,
        release_decision: "no-go".to_owned(),
        input_sha256: context.input_sha256().to_owned(),
        output_sha256: rebuild.sha256.clone(),
        profile: context.profile().as_str().to_owned(),
        stages: context
            .stages()
            .iter()
            .map(|planned| StageEvidence {
                stage: planned.stage.as_str().to_owned(),
                requirement: planned.requirement.as_str().to_owned(),
                integration: planned.integration.as_str().to_owned(),
                artifact_sha256: artifact_for_stage(planned.stage, &rebuild),
                detail: details
                    .get(&planned.stage)
                    .cloned()
                    .unwrap_or_else(|| default_stage_detail(planned.stage)),
            })
            .collect(),
        module_application: module_application.clone(),
        signed_apk: Some(rebuild.signed_apk.clone()),
        rich_evidence: Vec::new(),
        workspace: Some(workspace),
    };
    check_production_evidence(&evidence)?;
    // Reconcile the two evidence documents: the rich document
    // (`report::build_production_evidence`) is built from the same
    // verified pieces the summary above was built from — same final APK
    // hash, same stage details, same DEX/runtime/native evidence — so
    // the two can never disagree about what was verified. It is the
    // private report's content; the summary is the public report's.
    let mut evidence = evidence;
    evidence.rich_evidence = build_rich_evidence(
        context,
        &evidence,
        &transformed,
        &native,
        &rebuild,
        &verification,
        &module_application,
    )?;
    // Round 8, R5 (H2): the summary (public report) lists only the
    // stages that actually ran and verified — a stage whose
    // integration is anything other than `production-integrated` was
    // planned but did not run. The rich document above was built from
    // the full graph first, so the filter cannot hide anything the
    // rich document records; and every Required stage is integrated
    // (checked above), so the filtered summary still passes
    // `check_production_evidence` in the caller.
    evidence
        .stages
        .retain(|stage| stage.integration == StageIntegration::ProductionIntegrated.as_str());
    Ok(evidence)
}

/// Build the `StageEvidence` for one stage from the graph's current
/// requirement. The evidence always claims `ProductionIntegrated`: the
/// orchestrator only builds it for a stage it is about to promote, after
/// verifying the evidence, and `promote_executor_stage` rejects any other
/// claim.
fn stage_evidence(
    context: &ProductionBuildContext,
    stage: ProductionStage,
    artifact_sha256: Option<&str>,
    detail: &str,
) -> StageEvidence {
    let requirement = context
        .stages()
        .iter()
        .find(|planned| planned.stage == stage)
        .map_or(StageRequirement::Disabled, |planned| planned.requirement);
    StageEvidence {
        stage: stage.as_str().to_owned(),
        requirement: requirement.as_str().to_owned(),
        integration: StageIntegration::ProductionIntegrated.as_str().to_owned(),
        artifact_sha256: artifact_sha256.map(str::to_owned),
        detail: detail.to_owned(),
    }
}

/// Detail recorded for stages the run did not execute (control not
/// selected, or step disabled for this request).
fn default_stage_detail(stage: ProductionStage) -> String {
    match stage {
        ProductionStage::Inspect | ProductionStage::Configure => {
            "input snapshot and frozen policy re-verified at the execution boundary".to_owned()
        }
        ProductionStage::Align | ProductionStage::Sign => {
            "step disabled for this request".to_owned()
        }
        _ => "control not selected for this profile".to_owned(),
    }
}

/// The artifact hash a stage's evidence is bound to, when it produced one.
fn artifact_for_stage(stage: ProductionStage, rebuild: &RebuildOutcome) -> Option<String> {
    match stage {
        ProductionStage::Rebuild
        | ProductionStage::Align
        | ProductionStage::Sign
        | ProductionStage::FinalVerify
        | ProductionStage::Attestation
        | ProductionStage::Evidence => Some(rebuild.sha256.clone()),
        ProductionStage::DataProtection
        | ProductionStage::VmShield
        | ProductionStage::Diversity
        | ProductionStage::NativeShield
        | ProductionStage::IntegrityGraph
        | ProductionStage::RaspRuntime => Some(rebuild.runtime.output_sha256.clone()),
        _ => None,
    }
}

/// Human-readable summary of the verified preflight. The custom
/// Application is recorded explicitly — `default` or the delegating
/// stub's target descriptor — so the evidence states which startup
/// the run was approved for, never just that a gate passed.
fn preflight_detail(preflight: &DexPreflight) -> String {
    let selected_methods: usize = preflight
        .units
        .iter()
        .map(|unit| unit.selected_methods)
        .sum();
    let selected_classes: usize = preflight
        .units
        .iter()
        .map(|unit| unit.selected_classes)
        .sum();
    let custom_application = preflight
        .custom_application_descriptor
        .as_deref()
        .unwrap_or("default");
    format!(
        "dex_units={} selected_classes={selected_classes} selected_methods={selected_methods} reflection_risk={} custom_application={custom_application}",
        preflight.units.len(),
        preflight.cross_dex_reflection_risk
    )
}

/// Per-DEX transform evidence, one `name:changed,renamed,metadata`
/// record per unit in canonical DEX order, for the stage evidence
/// detail. The structured records live in `StagedDexResult.units`;
/// this is their one-line rendering.
fn staged_units_detail(result: &StagedDexResult) -> String {
    result
        .units
        .iter()
        .map(|unit| {
            format!(
                "{}:changed={} renamed={} metadata_removed={}",
                unit.dex_name,
                usize::from(unit.changed),
                unit.renamed_symbols,
                unit.source_files_removed + unit.debug_info_detached
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// The preflight must belong to this exact frozen plan: same input
/// SHA-256, same DEX inventory, every unit a canonical DEX name.
fn verify_preflight_matches_plan(
    context: &ProductionBuildContext,
    preflight: &DexPreflight,
) -> Result<()> {
    if preflight.inspected_input_sha256 != context.input_sha256() {
        return Err(CoreError::InvalidRequest(
            "readiness preflight was computed against a different input snapshot".into(),
        ));
    }
    if preflight.units.len() != context.dex_count() {
        return Err(CoreError::InvalidRequest(
            "readiness preflight DEX inventory does not match the frozen plan".into(),
        ));
    }
    for unit in &preflight.units {
        if canonical_dex_index(&unit.name).is_none() {
            return Err(CoreError::InvalidRequest(format!(
                "readiness preflight lists a non-DEX unit '{}'",
                unit.name
            )));
        }
    }
    Ok(())
}

/// Verify the staged DEX transform against its own artifact: the staged
/// APK exists inside the workspace, parses, keeps the DEX inventory,
/// hashes to the reported SHA-256, differs from the input, and actually
/// changed at least one DEX unit with no cross-DEX rename skipped.
fn verify_transformed_dex(
    context: &ProductionBuildContext,
    work: &Path,
    transformed: &TransformedDex,
) -> Result<()> {
    if !transformed.staged_apk.starts_with(work) || !transformed.staged_apk.is_file() {
        return Err(CoreError::InvalidRequest(
            "dex-transform staged APK is outside the executor workspace".into(),
        ));
    }
    let staged_hash = sha256_file(&transformed.staged_apk)?;
    if staged_hash != transformed.result.output_sha256 {
        return Err(CoreError::InvalidRequest(
            "dex-transform evidence hash does not match the staged APK".into(),
        ));
    }
    if staged_hash == context.input_sha256() {
        return Err(CoreError::InvalidRequest(
            "dex-transform changed no bytes; no protection claimed".into(),
        ));
    }
    if transformed.result.dex_units != context.dex_count() {
        return Err(CoreError::InvalidRequest(
            "dex-transform DEX inventory does not match the frozen plan".into(),
        ));
    }
    if transformed.result.changed_dex_units == 0 {
        return Err(CoreError::InvalidRequest(
            "dex-transform changed no DEX units; no protection claimed".into(),
        ));
    }
    if transformed.result.skipped_cross_dex_rename_units != 0 {
        return Err(CoreError::InvalidRequest(
            "dex-transform skipped a cross-DEX rename; no protection claimed".into(),
        ));
    }
    let inspection = verify_apk_structure(&transformed.staged_apk)?;
    if inspection.dex_files.len() != context.dex_count() {
        return Err(CoreError::InvalidRequest(
            "staged APK lost a DEX unit".into(),
        ));
    }
    if !dex_bytes_changed(context.input(), &transformed.staged_apk)? {
        return Err(CoreError::InvalidRequest(
            "dex-transform changed no DEX bytes; no protection claimed".into(),
        ));
    }
    Ok(())
}

/// True when at least one DEX entry's decoded bytes differ between the two
/// APKs. The entry inventories must match exactly at this stage (the
/// runtime helper DEX is added later, by the rebuild step).
fn dex_bytes_changed(before: &Path, after: &Path) -> Result<bool> {
    let before_dir = read_zip_directory(before)?;
    let after_dir = read_zip_directory(after)?;
    let before_dex: BTreeMap<&str, _> = before_dir
        .entries
        .iter()
        .filter(|entry| canonical_dex_index(&entry.name).is_some())
        .map(|entry| (entry.name.as_str(), entry))
        .collect();
    let after_dex: BTreeMap<&str, _> = after_dir
        .entries
        .iter()
        .filter(|entry| canonical_dex_index(&entry.name).is_some())
        .map(|entry| (entry.name.as_str(), entry))
        .collect();
    if before_dex.len() != after_dex.len() || !before_dex.keys().eq(after_dex.keys()) {
        return Err(CoreError::InvalidRequest(
            "dex-transform changed the DEX entry inventory".into(),
        ));
    }
    for (name, before_entry) in &before_dex {
        let after_entry = after_dex[name];
        let before_bytes = read_decoded_entry(before, before_entry, crate::MAX_DEX_BYTES)?;
        let after_bytes = read_decoded_entry(after, after_entry, crate::MAX_DEX_BYTES)?;
        if before_bytes != after_bytes {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Verify the native build against its files: the directory is inside the
/// workspace, the source fingerprint is recorded, and every library file
/// exists and hashes to its recorded SHA-256. Returns the verified
/// ABI-to-hash map, for the cross-check against the runtime evidence.
fn verify_native_build(work: &Path, native: &NativeBuild) -> Result<BTreeMap<String, String>> {
    if !native.directory.starts_with(work) || !native.directory.is_dir() {
        return Err(CoreError::InvalidRequest(
            "native build directory is outside the executor workspace".into(),
        ));
    }
    if native.evidence.source_sha256.is_empty() {
        return Err(CoreError::InvalidRequest(
            "native build evidence is missing the source fingerprint".into(),
        ));
    }
    if native.evidence.libraries.is_empty() {
        return Err(CoreError::InvalidRequest(
            "native build evidence lists no libraries".into(),
        ));
    }
    let mut verified = BTreeMap::new();
    for (abi, expected) in &native.evidence.libraries {
        if AndroidAbi::from_name(abi).is_none() {
            return Err(CoreError::InvalidRequest(format!(
                "native build evidence lists unsupported ABI '{abi}'"
            )));
        }
        let path = native.directory.join(abi).join("libnexora_runtime.so");
        if !path.is_file() {
            return Err(CoreError::InvalidRequest(format!(
                "native build evidence lists a missing library for ABI '{abi}'"
            )));
        }
        let actual = sha256_file(&path)?;
        if actual != *expected {
            return Err(CoreError::InvalidRequest(format!(
                "native library hash mismatch for ABI '{abi}'"
            )));
        }
        verified.insert(abi.clone(), actual);
    }
    Ok(verified)
}

/// Verify the rebuild against the final artifact: the signed APK is inside
/// the workspace and hashes to the reported hash, the runtime chain starts
/// at the transformed APK, the native hashes agree with the build, the
/// DEX inventory is preserved (plus the runtime helper), no stale
/// signature entries remain, and the align/sign flags match the graph.
///
/// Returns the packed `.dat` load order on the packed lane (canonical
/// asset names, `classes.dat` first), and an empty list on the unpacked
/// lane. The packed invariant is generalised to N input DEXes (round 6):
/// the signed APK carries exactly one visible DEX — the stub — plus one
/// `.dat` asset per input DEX, in canonical load order, each unpacking
/// to a valid DEX. A missing `.dat`, an extra `.dat`, a visible
/// `classes*.dex` beyond the stub, or a `.dat` out of load order fails
/// closed here (see `verify_packed_dex_assets`).
fn verify_rebuild(
    context: &ProductionBuildContext,
    work: &Path,
    transformed: &TransformedDex,
    native_libraries: &BTreeMap<String, String>,
    rebuild: &RebuildOutcome,
) -> Result<Vec<String>> {
    if !rebuild.signed_apk.starts_with(work) || !rebuild.signed_apk.is_file() {
        return Err(CoreError::InvalidRequest(
            "rebuild signed APK is outside the executor workspace".into(),
        ));
    }
    if sha256_file(&rebuild.signed_apk)? != rebuild.sha256 {
        return Err(CoreError::InvalidRequest(
            "rebuild evidence hash does not match the signed APK".into(),
        ));
    }
    if rebuild.runtime.input_sha256 != transformed.result.output_sha256 {
        return Err(CoreError::InvalidRequest(
            "runtime evidence was not staged from the transformed APK".into(),
        ));
    }
    if rebuild.runtime.output_sha256.is_empty()
        || rebuild.runtime.output_sha256 == rebuild.runtime.input_sha256
    {
        return Err(CoreError::InvalidRequest(
            "runtime staging produced no new artifact".into(),
        ));
    }
    if rebuild.runtime.runtime_fingerprint.is_empty() {
        return Err(CoreError::InvalidRequest(
            "runtime evidence is missing the runtime fingerprint".into(),
        ));
    }
    if rebuild.runtime.native_sha256 != *native_libraries {
        return Err(CoreError::InvalidRequest(
            "runtime evidence native hashes do not match the native build".into(),
        ));
    }
    let inspection = verify_apk_structure(&rebuild.signed_apk)?;
    if inspection.dex_files.len() != rebuild.dex_count {
        return Err(CoreError::InvalidRequest(
            "rebuild evidence DEX count does not match the signed APK".into(),
        ));
    }
    let mut packed_load_order = Vec::new();
    if rebuild.packed_dex_units > 0 {
        // Packed lane, generalised to N input DEXes: every input DEX
        // unit survives as a `.dat` asset and the signed APK carries
        // exactly the stub DEX. The counts alone are not the invariant
        // — the signed APK itself must carry the full `.dat` set, in
        // canonical load order, each unpacking to a valid DEX, with no
        // visible `classes*.dex` beyond the stub.
        if rebuild.packed_dex_units != context.dex_count() {
            return Err(CoreError::InvalidRequest(
                "rebuild packed fewer DEX units than the frozen plan".into(),
            ));
        }
        if rebuild.dex_count != 1 {
            return Err(CoreError::InvalidRequest(
                "packed rebuild must carry exactly the stub DEX".into(),
            ));
        }
        packed_load_order = crate::integrated::verify_packed_dex_assets(
            &rebuild.signed_apk,
            context.dex_count(),
            rebuild.packing.as_ref(),
        )?;
    } else if rebuild.dex_count < context.dex_count() {
        return Err(CoreError::InvalidRequest("rebuild lost a DEX unit".into()));
    }
    if !inspection.legacy_signature_entries.is_empty() {
        return Err(CoreError::InvalidRequest(
            "signed APK carries stale signature entries".into(),
        ));
    }
    let align_required =
        requirement_of(context, ProductionStage::Align) == StageRequirement::Required;
    if rebuild.aligned != align_required {
        return Err(CoreError::InvalidRequest(
            "rebuild alignment does not match the frozen plan".into(),
        ));
    }
    let sign_required =
        requirement_of(context, ProductionStage::Sign) == StageRequirement::Required;
    if rebuild.signed != sign_required {
        return Err(CoreError::InvalidRequest(
            "rebuild signing does not match the frozen plan".into(),
        ));
    }
    Ok(packed_load_order)
}

/// Verify the final verification against the final signed bytes: the
/// reported hash is the signed APK's hash, at least one graph check
/// passed, a signer digest is present when signing was required, and the
/// host RASP contract verified when RASP was selected.
fn verify_final(
    context: &ProductionBuildContext,
    rebuild: &RebuildOutcome,
    verification: &FinalVerification,
) -> Result<()> {
    if verification.signed_apk_sha256 != rebuild.sha256 {
        return Err(CoreError::InvalidRequest(
            "final verification was not run against the signed APK".into(),
        ));
    }
    if verification.graph_checks_verified == 0 {
        return Err(CoreError::InvalidRequest(
            "final verification reports no integrity-graph checks".into(),
        ));
    }
    let sign_required =
        requirement_of(context, ProductionStage::Sign) == StageRequirement::Required;
    if sign_required && matches!(verification.signer_sha256.as_deref(), None | Some("")) {
        return Err(CoreError::InvalidRequest(
            "final verification reports no signer for a signed APK".into(),
        ));
    }
    if context.policy().enabled(ProductionControl::RaspRuntime) && !verification.rasp_host_verified
    {
        return Err(CoreError::InvalidRequest(
            "final verification reports an unverified RASP host contract".into(),
        ));
    }
    Ok(())
}

/// Requirement of one stage in the frozen graph (`Disabled` when absent).
pub(crate) fn requirement_of(
    context: &ProductionBuildContext,
    stage: ProductionStage,
) -> StageRequirement {
    context
        .stages()
        .iter()
        .find(|planned| planned.stage == stage)
        .map_or(StageRequirement::Disabled, |planned| planned.requirement)
}

/// Promote the runtime, integrity, rebuild and final-verify stages whose
/// evidence verified. A `Required` stage whose evidence is missing or
/// below its threshold fails closed; a stage whose control is not enabled
/// stays unpromoted (and is not `Required`, so readiness does not need it).
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn promote_runtime_stages(
    context: &mut ProductionBuildContext,
    rebuild: &RebuildOutcome,
    native: &NativeBuild,
    native_libraries: &BTreeMap<String, String>,
    verification: &FinalVerification,
    plan_diversity: Option<&crate::RuntimeDiversityEvidence>,
    module_application: &crate::ModuleApplication,
    details: &mut BTreeMap<ProductionStage, String>,
) -> Result<()> {
    let policy = context.policy();
    let runtime = &rebuild.runtime;

    // DexTransform promotes here, not at transform time: its evidence is
    // only bound to the final artifact once the runtime chain check
    // (`runtime.input_sha256 == transform.output_sha256`, verified in
    // `verify_rebuild`) has passed.
    let transform_detail = details
        .get(&ProductionStage::DexTransform)
        .cloned()
        .unwrap_or_default();
    promote_verified(
        context,
        ProductionStage::DexTransform,
        Some(&runtime.input_sha256),
        &transform_detail,
        details,
    )?;

    if policy.enabled(ProductionControl::DataProtection) {
        let protected =
            runtime.protected_strings + runtime.protected_constants + runtime.protected_resources;
        if protected == 0 {
            return Err(CoreError::InvalidRequest(
                "data-protection produced no protected payloads; no protection claimed".into(),
            ));
        }
        // Round 10 phase A — requested vs applied encryption: the
        // evidence records the packing schedule's public facts when
        // the run packed v2, and says so honestly when the run
        // attached no schedule (test fakes take this lane; a real
        // run derives one before this point).
        let encryption = match rebuild.packing.as_ref() {
            Some(packing) => packing.evidence_line(),
            None => "data-protection requested=true applied=none (no packing schedule attached)"
                .to_string(),
        };
        // Round 11 Fase F task 6: when the input declared the
        // verified identity delegate factory, the detail records
        // it (`component_factory_delegate=<binary name>`) so the
        // evidence never silently drops the replaced factory.
        let detail = format!(
            "protected_strings={} protected_constants={} protected_resources={} output_sha256={} {} component_factory={} launcher_exempt_classes={}:[{}]",
            runtime.protected_strings,
            runtime.protected_constants,
            runtime.protected_resources,
            runtime.output_sha256,
            encryption,
            if runtime.component_factory {
                // Per-build renamed stub factory: the evidence
                // records that it is wired, never a fixed name
                // the shipped APK no longer carries.
                "renamed-per-build"
            } else {
                "none"
            },
            runtime.launcher_exempt_classes.len(),
            runtime.launcher_exempt_classes.join(","),
        );
        let detail = match &runtime.component_factory_delegate {
            Some(delegate) => format!("{detail} component_factory_delegate={delegate}"),
            None => detail,
        };
        promote_verified(
            context,
            ProductionStage::DataProtection,
            Some(&runtime.output_sha256),
            &detail,
            details,
        )?;
    }
    if policy.enabled(ProductionControl::VmShield) {
        if runtime.virtualized_methods == 0 {
            // Grupo 5 (V1): zero virtualized methods is not
            // always a failed stage. When module V1 was
            // selected, its outcome explains the zero exactly
            // (no marked functions — the scaffold's warning,
            // so Maximum keeps resolving — or every marked
            // function refused/not found/O3-excluded, recorded
            // per function). The stage then promotes with the
            // honest zero and the reason in its detail, and
            // V1 records not applied — never as applied. An
            // explicit legacy `vm: true` with V1 not selected
            // still fails closed: the user asked the legacy
            // control for virtualization and got none.
            let v1_explains_zero = context
                .selectors()
                .modules()
                .is_enabled(crate::ModuleId::V1)
                && module_application.v1.virtualized.is_empty()
                && module_application.v1.not_applied_reason.is_some();
            if !v1_explains_zero {
                return Err(CoreError::InvalidRequest(
                    "vm-shield virtualized no methods; no protection claimed".into(),
                ));
            }
            let reason = module_application
                .v1
                .not_applied_reason
                .clone()
                .unwrap_or_default();
            promote_verified(
                context,
                ProductionStage::VmShield,
                Some(&runtime.output_sha256),
                &format!(
                    "virtualized_methods=0 output_sha256={} v1_not_applied={reason}",
                    runtime.output_sha256
                ),
                details,
            )?;
        } else {
            promote_verified(
                context,
                ProductionStage::VmShield,
                Some(&runtime.output_sha256),
                &format!(
                    "virtualized_methods={} output_sha256={}",
                    runtime.virtualized_methods, runtime.output_sha256
                ),
                details,
            )?;
        }
    }
    if policy.enabled(ProductionControl::Diversity) {
        match (&runtime.diversity, plan_diversity) {
            (Some(reported), Some(planned)) if reported == planned => {
                promote_verified(
                    context,
                    ProductionStage::Diversity,
                    Some(&runtime.output_sha256),
                    &format!(
                        "mode={} context_commitment={} vm_methods={} cfg_methods={}",
                        reported.mode,
                        reported.context_commitment,
                        reported.vm_methods,
                        reported.cfg_methods
                    ),
                    details,
                )?;
            }
            _ => {
                return Err(CoreError::InvalidRequest(
                    "diversity evidence does not match the frozen plan".into(),
                ));
            }
        }
    }
    if policy.enabled(ProductionControl::NativeShield) {
        let libraries = native_libraries
            .iter()
            .map(|(abi, hash)| format!("{abi}={hash}"))
            .collect::<Vec<_>>()
            .join(" ");
        promote_verified(
            context,
            ProductionStage::NativeShield,
            Some(&runtime.output_sha256),
            &format!(
                "source_sha256={} libraries: {libraries}",
                native.evidence.source_sha256
            ),
            details,
        )?;
    }

    // IntegrityGraph is Required in every profile.
    // Round 5, analyst 3: the detail records how many foreign
    // libraries the guard bound, so the summary evidence names the
    // passthrough count while the rich evidence carries the full
    // per-library records (`runtime.foreign_libraries`).
    promote_verified(
        context,
        ProductionStage::IntegrityGraph,
        Some(&runtime.output_sha256),
        &format!(
            "graph_checks_verified={} signer_sha256={} foreign_libraries={} native_protected={} native_containers={}",
            verification.graph_checks_verified,
            verification.signer_sha256.as_deref().unwrap_or("none"),
            runtime.foreign_libraries.len(),
            runtime
                .foreign_libraries
                .iter()
                .filter(|record| record.protected)
                .count(),
            runtime.native_containers.len()
        ),
        details,
    )?;
    if policy.enabled(ProductionControl::RaspRuntime) {
        promote_verified(
            context,
            ProductionStage::RaspRuntime,
            Some(&runtime.output_sha256),
            "host RASP contract verified against the final APK",
            details,
        )?;
    }
    if policy.enabled(ProductionControl::Attestation) {
        // Round 9 (R10): the outcome was verified by the orchestrator
        // after final verification (provider, server, verdict, reason,
        // time, final APK hash); the detail must be present here, or
        // the run fails closed instead of promoting an unverified
        // attestation. The artifact is the final signed APK.
        let detail = details
            .get(&ProductionStage::Attestation)
            .cloned()
            .ok_or_else(|| {
                CoreError::InvalidRequest(
                    "attestation was selected but produced no verified outcome; no protection claimed"
                        .into(),
                )
            })?;
        promote_verified(
            context,
            ProductionStage::Attestation,
            Some(&rebuild.sha256),
            &detail,
            details,
        )?;
    }

    // The Rebuild detail was already recorded by the orchestrator
    // after `verify_rebuild` (including the packed `.dat` load order
    // on the packed lane); reuse it verbatim so the promoted evidence
    // carries the same per-DEX packed records the verification saw.
    let rebuild_detail = details
        .get(&ProductionStage::Rebuild)
        .cloned()
        .unwrap_or_else(|| {
            format!(
                "output_sha256={} dex_count={} aligned={} signed={}",
                rebuild.sha256, rebuild.dex_count, rebuild.aligned, rebuild.signed
            )
        });
    promote_verified(
        context,
        ProductionStage::Rebuild,
        Some(&rebuild.sha256),
        &rebuild_detail,
        details,
    )?;
    if requirement_of(context, ProductionStage::Align) == StageRequirement::Required {
        promote_verified(
            context,
            ProductionStage::Align,
            Some(&rebuild.sha256),
            "final APK aligned",
            details,
        )?;
    }
    if requirement_of(context, ProductionStage::Sign) == StageRequirement::Required {
        promote_verified(
            context,
            ProductionStage::Sign,
            Some(&rebuild.sha256),
            &format!(
                "final APK signed, signer_sha256={}",
                verification.signer_sha256.as_deref().unwrap_or("none")
            ),
            details,
        )?;
    }
    promote_verified(
        context,
        ProductionStage::FinalVerify,
        Some(&rebuild.sha256),
        &format!(
            "graph_checks_verified={} signer_sha256={} rasp_host_verified={}",
            verification.graph_checks_verified,
            verification.signer_sha256.as_deref().unwrap_or("none"),
            verification.rasp_host_verified
        ),
        details,
    )?;
    Ok(())
}

/// Promote one stage with its verified evidence and record the detail for
/// the final evidence list.
fn promote_verified(
    context: &mut ProductionBuildContext,
    stage: ProductionStage,
    artifact_sha256: Option<&str>,
    detail: &str,
    details: &mut BTreeMap<ProductionStage, String>,
) -> Result<()> {
    context.promote_executor_stage(
        stage,
        &stage_evidence(context, stage, artifact_sha256, detail),
    )?;
    details.insert(stage, detail.to_owned());
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use crate::android_binary_xml::set_application_name;
    use crate::dex_stage::OpaqueBlobCounts;
    use crate::packer::{pack_dex, PACKED_DEX_ASSET_DIR};
    use crate::{
        DexSelectorPolicy, ObfuscationLevel, ProductionOverrides, ProtectionProfile,
        ProtectionRequest, StagedDexUnit,
    };
    use nexora_shield_crypto::BuildIdentity;
    use nexora_shield_dex::{DEX_ENDIAN_CONSTANT, DEX_HEADER_SIZE};
    use nexora_shield_package::{crc32_ieee, rewrite_stored_entries};
    use std::collections::BTreeMap as Map;
    use std::fs::{self, File};
    use std::io::{Seek, Write};

    fn test_directory(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "nexora-shield-core-gate-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create test directory");
        path
    }

    fn fixture_apk() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/executor_fixture/executor_fixture.apk")
    }

    fn fixture_bytes(entry_name: &str) -> Vec<u8> {
        let fixture = fixture_apk();
        let directory = read_zip_directory(&fixture).expect("read fixture ZIP");
        let entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == entry_name)
            .expect("fixture entry");
        read_decoded_entry(&fixture, entry, 64 * 1024 * 1024).expect("decode fixture entry")
    }

    fn gate_policy() -> EffectiveProductionPolicy {
        EffectiveProductionPolicy::resolve(
            ProtectionProfile::Hardened,
            &ProductionOverrides::default(),
        )
        .expect("resolve Hardened policy")
    }

    fn gate_preflight(
        custom_application: Option<&str>,
        descriptor: Option<&str>,
        delegatable: bool,
        reflection_risk: bool,
    ) -> DexPreflight {
        DexPreflight {
            units: Vec::new(),
            total_decoded_bytes: 0,
            inspected_input_sha256: String::new(),
            cross_dex_reflection_risk: reflection_risk,
            // Round 7 (R3): the gate helper defaults to "no allowlist
            // analysis" (0 sites); the covered-reflection test sets
            // the fields explicitly.
            reflection_sites: 0,
            reflection_allowlist_symbols: 0,
            reflection_unresolved_sites: Vec::new(),
            custom_application: custom_application.map(str::to_owned),
            custom_application_descriptor: descriptor.map(str::to_owned),
            custom_application_delegatable: delegatable,
        }
    }

    /// The fixture APK with its manifest rewritten to name a custom
    /// Application. The class is `Secrets` (defined in the fixture DEX
    /// but an `Object` subclass): the gate tests below vouch for it by
    /// hand in the preflight, so the gate's own accept/reject logic is
    /// what is exercised — whether the preflight's voucher is true is
    /// covered by the `dex_preflight` tests on real DEX data.
    fn manifest_variant(directory: &Path, application: &str) -> PathBuf {
        let manifest = set_application_name(&fixture_bytes("AndroidManifest.xml"), application)
            .expect("name a custom Application in the manifest");
        let output = directory.join("variant.apk");
        rewrite_stored_entries(
            &fixture_apk(),
            &output,
            &Map::from([("AndroidManifest.xml".to_owned(), manifest)]),
        )
        .expect("rewrite fixture APK");
        output
    }

    #[test]
    fn gate_accepts_a_custom_application_the_preflight_vouches_for() {
        let directory = test_directory("gate-accept-app");
        let input = manifest_variant(&directory, "dev.nexora.shield.fixture.Secrets");
        let preflight = gate_preflight(
            Some("dev.nexora.shield.fixture.Secrets"),
            Some("Ldev/nexora/shield/fixture/Secrets;"),
            true,
            false,
        );
        check_o1_eligibility(&input, &preflight, gate_policy())
            .expect("gate must accept a delegatable custom Application");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn gate_rejects_a_custom_application_the_preflight_cannot_vouch_for() {
        let directory = test_directory("gate-reject-app");
        let input = manifest_variant(&directory, "dev.nexora.shield.fixture.Secrets");
        let preflight = gate_preflight(
            Some("dev.nexora.shield.fixture.Secrets"),
            Some("Ldev/nexora/shield/fixture/Secrets;"),
            false,
            false,
        );
        let error = check_o1_eligibility(&input, &preflight, gate_policy())
            .expect_err("a non-delegatable custom Application must fail closed");
        assert!(
            error.to_string().contains(
                "not defined as an Application subclass in the input DEX units; the delegating stub cannot instantiate it"
            ),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn gate_rejects_a_custom_application_with_an_unresolvable_name() {
        let directory = test_directory("gate-unresolvable-app");
        let input = manifest_variant(&directory, "dev.nexora.shield.fixture.Secrets");
        let preflight = gate_preflight(
            Some("dev.nexora.shield.fixture.Secrets"),
            None,
            false,
            false,
        );
        let error = check_o1_eligibility(&input, &preflight, gate_policy())
            .expect_err("an unresolvable custom Application name must fail closed");
        assert!(
            error
                .to_string()
                .contains("does not resolve to a class; the delegating stub cannot instantiate it"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn gate_rejects_a_custom_application_missing_from_the_preflight() {
        let directory = test_directory("gate-missing-app");
        let input = manifest_variant(&directory, "dev.nexora.shield.fixture.Secrets");
        let preflight = gate_preflight(None, None, false, false);
        let error = check_o1_eligibility(&input, &preflight, gate_policy())
            .expect_err("a custom Application the preflight does not record must fail closed");
        assert!(
            error.to_string().contains(
                "the preflight does not record it; the delegating stub cannot be verified"
            ),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn gate_still_rejects_cross_dex_reflection_without_allowlist_with_the_exact_reason() {
        let directory = test_directory("gate-reflection");
        let input = fixture_apk();
        // Risk set, zero sites: no allowlist analysis vouches for the
        // reflection, so the gate still fails closed with the old
        // exact reason.
        let preflight = gate_preflight(None, None, false, true);
        let error = check_o1_eligibility(&input, &preflight, gate_policy())
            .expect_err("cross-DEX reflection without an allowlist must still fail closed");
        assert!(
            error.to_string().contains(
                "input APK has cross-DEX reflection risk (reflection detected in a multidex APK); the O1 lane cannot protect reflective call sites"
            ),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn gate_accepts_cross_dex_reflection_covered_by_the_allowlist() {
        let directory = test_directory("gate-reflection-covered");
        let input = fixture_apk();
        // Risk set, but the preflight allowlist analysis ran and found
        // a site: covered reflection passes the gate (renaming may
        // still be disabled downstream when a site is unresolvable).
        let preflight = DexPreflight {
            reflection_sites: 1,
            reflection_allowlist_symbols: 1,
            ..gate_preflight(None, None, false, true)
        };
        check_o1_eligibility(&input, &preflight, gate_policy())
            .expect("covered cross-DEX reflection must pass the gate");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn gate_still_accepts_the_default_application() {
        let directory = test_directory("gate-default-app");
        let input = fixture_apk();
        let preflight = gate_preflight(None, None, false, false);
        check_o1_eligibility(&input, &preflight, gate_policy())
            .expect("default Application must still pass the gate");
        let _ = fs::remove_dir_all(&directory);
    }

    // --- Round 10 phase E: the minSdk 24-25 gate --------------------
    //
    // The new fixtures are the round-4 executor fixture with only the
    // manifest minSdk changed (24/25/23) and the round-6
    // multidex-delegating fixture with minSdk 24; see their READMEs.

    fn minsdk_fixture_apk(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/minsdk24_fixture")
            .join(name)
    }

    fn multidex24_fixture_apk() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/minsdk24_multidex/multidex_delegating_minsdk24.apk")
    }

    fn policy_for(profile: ProtectionProfile) -> EffectiveProductionPolicy {
        EffectiveProductionPolicy::resolve(profile, &ProductionOverrides::default())
            .expect("resolve test policy")
    }

    #[test]
    fn gate_accepts_minsdk24_and_25_under_standard_with_the_on_disk_loader() {
        for name in [
            "executor_fixture_minsdk24.apk",
            "executor_fixture_minsdk25.apk",
        ] {
            let directory = test_directory("gate-minsdk-standard");
            let input = minsdk_fixture_apk(name);
            let preflight = gate_preflight(None, None, false, false);
            check_o1_eligibility(&input, &preflight, policy_for(ProtectionProfile::Standard))
                .unwrap_or_else(|error| {
                    panic!("Standard must accept {name} through the on-disk loader: {error}")
                });
            let _ = fs::remove_dir_all(&directory);
        }
    }

    #[test]
    fn gate_rejects_minsdk24_and_25_under_hardened_and_maximum_with_the_exact_profile_reason() {
        for (name, min_sdk) in [
            ("executor_fixture_minsdk24.apk", 24),
            ("executor_fixture_minsdk25.apk", 25),
        ] {
            for profile in [ProtectionProfile::Hardened, ProtectionProfile::Maximum] {
                let directory = test_directory("gate-minsdk-profile");
                let input = minsdk_fixture_apk(name);
                let preflight = gate_preflight(None, None, false, false);
                let error = check_o1_eligibility(&input, &preflight, policy_for(profile))
                    .expect_err("Hardened/Maximum must refuse minSdk 24-25");
                assert!(
                    error.to_string().contains(&format!(
                        "data-protection requires minSdk 26 for profile '{}'",
                        profile.as_str()
                    )) && error
                        .to_string()
                        .contains(&format!("manifest declares minSdk {min_sdk}")),
                    "unexpected error: {error}"
                );
                let _ = fs::remove_dir_all(&directory);
            }
        }
    }

    #[test]
    fn gate_rejects_minsdk_below_24_at_the_manifest_contract() {
        // minSdk 23 never reaches the loader decision: the manifest
        // contract itself requires an unambiguous numeric minSdk >= 24
        // (the v2 signing floor), so the gate refuses while reading
        // the contract — still fail-closed, with the contract's exact
        // reason.
        let directory = test_directory("gate-minsdk-23");
        let input = minsdk_fixture_apk("executor_fixture_minsdk23.apk");
        let preflight = gate_preflight(None, None, false, false);
        let error =
            check_o1_eligibility(&input, &preflight, policy_for(ProtectionProfile::Standard))
                .expect_err("minSdk 23 must fail closed");
        assert!(
            error
                .to_string()
                .contains("cannot read the input manifest contract")
                && error.to_string().contains("minSdk >= 24"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn gate_accepts_multidex_delegating_minsdk24_under_standard() {
        // The multidex fixture declares its Application relatively
        // (`.App`); the gate compares the raw manifest value, so the
        // preflight vouches for `.App` with the resolved descriptor.
        let directory = test_directory("gate-multidex24-standard");
        let input = multidex24_fixture_apk();
        let preflight = gate_preflight(
            Some(".App"),
            Some("Ldev/nexora/shield/multidex/App;"),
            true,
            false,
        );
        check_o1_eligibility(&input, &preflight, policy_for(ProtectionProfile::Standard))
            .expect("Standard must accept the multidex fixture on minSdk 24");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn gate_rejects_multidex_delegating_minsdk24_under_hardened() {
        let directory = test_directory("gate-multidex24-hardened");
        let input = multidex24_fixture_apk();
        let preflight = gate_preflight(
            Some(".App"),
            Some("Ldev/nexora/shield/multidex/App;"),
            true,
            false,
        );
        let error =
            check_o1_eligibility(&input, &preflight, policy_for(ProtectionProfile::Hardened))
                .expect_err("Hardened must refuse the multidex fixture on minSdk 24");
        assert!(
            error
                .to_string()
                .contains("data-protection requires minSdk 26 for profile 'hardened'")
                && error.to_string().contains("manifest declares minSdk 24"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    // --- Round 6: `verify_rebuild` on the packed lane, N = 3 --------

    /// Minimal one-class synthetic DEX (same builder shape as the
    /// `dex_preflight` tests): one void method, chosen superclass.
    fn build_test_dex(class_descriptor: &str, method_name: &str) -> Vec<u8> {
        build_test_dex_with_superclass(class_descriptor, method_name, "Ljava/lang/Object;")
    }

    fn build_test_dex_with_superclass(
        class_descriptor: &str,
        method_name: &str,
        superclass: &str,
    ) -> Vec<u8> {
        let strings = [class_descriptor, superclass, "V", method_name, "A.java"];
        let string_ids_off = DEX_HEADER_SIZE;
        let type_ids_off = string_ids_off + u32::try_from(strings.len()).expect("len") * 4;
        let proto_ids_off = type_ids_off + 3 * 4;
        let method_ids_off = proto_ids_off + 12;
        let class_defs_off = method_ids_off + 8;
        let data_off = class_defs_off + 32;
        let mut bytes = vec![0_u8; data_off as usize];
        let mut string_offsets = Vec::with_capacity(strings.len());
        for value in strings {
            string_offsets.push(u32::try_from(bytes.len()).expect("len"));
            write_uleb128(
                &mut bytes,
                u32::try_from(value.encode_utf16().count()).expect("len"),
            );
            bytes.extend_from_slice(value.as_bytes());
            bytes.push(0);
        }
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        let code_off = u32::try_from(bytes.len()).expect("len");
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, 1);
        push_u16(&mut bytes, 0x000e);
        let class_data_off = u32::try_from(bytes.len()).expect("len");
        write_uleb128(&mut bytes, 0);
        write_uleb128(&mut bytes, 0);
        write_uleb128(&mut bytes, 1);
        write_uleb128(&mut bytes, 0);
        write_uleb128(&mut bytes, 0);
        write_uleb128(&mut bytes, 0x0009);
        write_uleb128(&mut bytes, code_off);
        let file_size = u32::try_from(bytes.len()).expect("len");
        bytes[0..8].copy_from_slice(b"dex\n035\0");
        put_u32(&mut bytes, 32, file_size);
        put_u32(&mut bytes, 36, DEX_HEADER_SIZE);
        put_u32(&mut bytes, 40, DEX_ENDIAN_CONSTANT);
        put_u32(&mut bytes, 44, 0);
        put_u32(&mut bytes, 48, 0);
        put_u32(&mut bytes, 52, 0);
        put_u32(&mut bytes, 56, u32::try_from(strings.len()).expect("len"));
        put_u32(&mut bytes, 60, string_ids_off);
        put_u32(&mut bytes, 64, 3);
        put_u32(&mut bytes, 68, type_ids_off);
        put_u32(&mut bytes, 72, 1);
        put_u32(&mut bytes, 76, proto_ids_off);
        put_u32(&mut bytes, 80, 0);
        put_u32(&mut bytes, 84, 0);
        put_u32(&mut bytes, 88, 1);
        put_u32(&mut bytes, 92, method_ids_off);
        put_u32(&mut bytes, 96, 1);
        put_u32(&mut bytes, 100, class_defs_off);
        put_u32(&mut bytes, 104, file_size - data_off);
        put_u32(&mut bytes, 108, data_off);
        for (index, offset) in string_offsets.iter().enumerate() {
            put_u32(&mut bytes, string_ids_off as usize + index * 4, *offset);
        }
        put_u32(&mut bytes, type_ids_off as usize, 0);
        put_u32(&mut bytes, type_ids_off as usize + 4, 1);
        put_u32(&mut bytes, type_ids_off as usize + 8, 2);
        put_u32(&mut bytes, proto_ids_off as usize, 2);
        put_u32(&mut bytes, proto_ids_off as usize + 4, 2);
        put_u32(&mut bytes, proto_ids_off as usize + 8, 0);
        put_u16(&mut bytes, method_ids_off as usize, 0);
        put_u16(&mut bytes, method_ids_off as usize + 2, 0);
        put_u32(&mut bytes, method_ids_off as usize + 4, 3);
        put_u32(&mut bytes, class_defs_off as usize, 0);
        put_u32(&mut bytes, class_defs_off as usize + 4, 1);
        put_u32(&mut bytes, class_defs_off as usize + 8, 1);
        put_u32(&mut bytes, class_defs_off as usize + 12, 0);
        put_u32(&mut bytes, class_defs_off as usize + 16, 4);
        put_u32(&mut bytes, class_defs_off as usize + 20, 0);
        put_u32(&mut bytes, class_defs_off as usize + 24, class_data_off);
        put_u32(&mut bytes, class_defs_off as usize + 28, 0);
        nexora_shield_dex::refresh_integrity(&mut bytes).expect("refresh fixture integrity");
        bytes
    }

    fn write_uleb128(output: &mut Vec<u8>, mut value: u32) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            output.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn push_u16(output: &mut Vec<u8>, value: u16) {
        output.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(output: &mut Vec<u8>, value: u32) {
        output.extend_from_slice(&value.to_le_bytes());
    }

    fn put_u16(output: &mut [u8], offset: usize, value: u16) {
        output[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(output: &mut [u8], offset: usize, value: u32) {
        output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u16(file: &mut File, value: u16) {
        file.write_all(&value.to_le_bytes()).expect("write u16");
    }

    fn write_u32(file: &mut File, value: u32) {
        file.write_all(&value.to_le_bytes()).expect("write u32");
    }

    fn write_stored_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let mut file = File::create(path).expect("create ZIP fixture");
        let mut central = Vec::new();
        for (name, data) in entries {
            let offset = file.stream_position().expect("local offset");
            let crc = crc32_ieee(data);
            let size = u32::try_from(data.len()).expect("fixture size");
            let name_len = u16::try_from(name.len()).expect("fixture name");
            write_u32(&mut file, 0x0403_4b50);
            write_u16(&mut file, 20);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0x0021);
            write_u32(&mut file, crc);
            write_u32(&mut file, size);
            write_u32(&mut file, size);
            write_u16(&mut file, name_len);
            write_u16(&mut file, 0);
            file.write_all(name.as_bytes()).expect("write name");
            file.write_all(data).expect("write payload");
            central.push((
                (*name).to_owned(),
                size,
                crc,
                u32::try_from(offset).expect("fixture offset"),
            ));
        }
        let central_offset = file.stream_position().expect("central offset");
        for (name, size, crc, offset) in &central {
            write_u32(&mut file, 0x0201_4b50);
            write_u16(&mut file, 20);
            write_u16(&mut file, 20);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0x0021);
            write_u32(&mut file, *crc);
            write_u32(&mut file, *size);
            write_u32(&mut file, *size);
            write_u16(&mut file, u16::try_from(name.len()).expect("fixture name"));
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u32(&mut file, 0);
            write_u32(&mut file, *offset);
            file.write_all(name.as_bytes()).expect("write name");
        }
        let central_end = file.stream_position().expect("central end");
        write_u32(&mut file, 0x0605_4b50);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u16(
            &mut file,
            u16::try_from(central.len()).expect("entry count"),
        );
        write_u16(
            &mut file,
            u16::try_from(central.len()).expect("entry count"),
        );
        write_u32(
            &mut file,
            u32::try_from(central_end - central_offset).expect("central size"),
        );
        write_u32(
            &mut file,
            u32::try_from(central_offset).expect("central offset"),
        );
        write_u16(&mut file, 0);
    }

    /// Three synthetic DEX units with distinct classes, plus the
    /// fixture's binary manifest (package
    /// `dev.nexora.shield.fixture`, minSdk 26, default Application).
    fn three_dexes() -> Vec<(String, Vec<u8>)> {
        vec![
            (
                "classes.dex".to_owned(),
                build_test_dex("Lcom/test/A;", "run"),
            ),
            (
                "classes2.dex".to_owned(),
                build_test_dex("Lcom/test/B;", "work"),
            ),
            (
                "classes3.dex".to_owned(),
                build_test_dex("Lcom/test/C;", "jump"),
            ),
        ]
    }

    fn three_dex_input(directory: &Path) -> PathBuf {
        let manifest = fixture_bytes("AndroidManifest.xml");
        let dexes = three_dexes();
        let mut entries: Vec<(&str, &[u8])> = vec![("AndroidManifest.xml", &manifest)];
        for (name, bytes) in &dexes {
            entries.push((name.as_str(), bytes.as_slice()));
        }
        let input = directory.join("input.apk");
        write_stored_zip(&input, &entries);
        input
    }

    fn three_dex_context(
        directory: &Path,
    ) -> (ProductionBuildContext, PathBuf, Vec<(String, Vec<u8>)>) {
        let input = three_dex_input(directory);
        let output = directory.join("output.apk");
        let request = ProtectionRequest {
            input: input.clone(),
            output,
            profile: ProtectionProfile::Hardened,
            align: true,
            allow_unsigned: true,
            overwrite: false,
            signing: None,
            signing_cert: None,
            zipalign: None,
            apksigner: None,
            public_report: None,
            private_report: None,
            native_library_selection: None,
        };
        let context = ProductionBuildContext::prepare_with_selection(
            &request,
            &ProductionOverrides::default(),
            &DexSelectorPolicy::default(),
        )
        .expect("prepare a 3-DEX plan");
        assert_eq!(context.dex_count(), 3);
        (context, input, three_dexes())
    }

    /// A fake packed rebuild for `verify_rebuild`: the signed APK
    /// carries the stub DEX plus the `.dat` assets listed in
    /// `dat_order` (indices into the three DEX units), in that stored
    /// order; `extra_dex` adds a visible `classes2.dex` entry.
    #[allow(clippy::too_many_lines)]
    fn packed_rebuild(
        context: &ProductionBuildContext,
        work: &Path,
        dexes: &[(String, Vec<u8>)],
        dat_order: &[usize],
        extra_dex: bool,
    ) -> (TransformedDex, BTreeMap<String, String>, RebuildOutcome) {
        let staged = work.join("staged.apk");
        fs::copy(context.input(), &staged).expect("stage the input APK");
        let staged_sha256 = sha256_file(&staged).expect("hash the staged APK");
        let transformed = TransformedDex {
            staged_apk: staged,
            result: StagedDexResult {
                dex_units: 3,
                changed_dex_units: 3,
                skipped_cross_dex_rename_units: 0,
                source_files_removed: 0,
                debug_info_detached: 0,
                name_records: 0,
                verified_code_items: 3,
                flattened_methods: 0,
                strings_obfuscated: 0,
                rename_disabled_reason: None,
                flow_disabled_reason: None,
                rename_ran: false,
                strings_layer_ran: false,
                strings_layer_disabled_reason: None,

                o3: crate::modules::O3Outcome::default(),
                opaque_blobs_copied: OpaqueBlobCounts::default(),
                verifications_passed: Vec::new(),
                output_sha256: staged_sha256.clone(),
                manifest_diff: Vec::new(),
                resource_diff: Vec::new(),
                arsc_allowlisted_classes: Vec::new(),
                units: dexes
                    .iter()
                    .map(|(name, _)| StagedDexUnit {
                        dex_name: name.clone(),
                        changed: true,
                        renamed_symbols: 0,
                        rename_skipped_for_cross_dex_reflection: false,
                        source_files_removed: 0,
                        debug_info_detached: 0,
                        verified_code_items: 1,
                        flattened_methods: 0,
                        strings_obfuscated: 0,
                        methods_skipped_for_flow: 0,
                    })
                    .collect(),
                reflection_allowlist: None,
                obfuscation_inventory: None,
                obfuscation_exclusions: Vec::new(),
                obfuscation_level: ObfuscationLevel::Off,
                assets_renamed_count: 0,
                asset_rename_disabled_reason: None,
                asset_exclusions_by_reason: BTreeMap::new(),
                resources_renamed: 0,
                resource_rename_disabled_reason: None,
                manifest_hygiene_disabled_reason: None,
                resource_exclusions: Vec::new(),
            },
        };
        let manifest = fixture_bytes("AndroidManifest.xml");
        let mut entries: Vec<(String, Vec<u8>)> = vec![
            ("AndroidManifest.xml".to_owned(), manifest),
            ("classes.dex".to_owned(), dexes[0].1.clone()),
        ];
        if extra_dex {
            entries.push(("classes2.dex".to_owned(), dexes[1].1.clone()));
        }
        for index in dat_order {
            let asset = if *index == 0 {
                format!("{PACKED_DEX_ASSET_DIR}/classes.dat")
            } else {
                format!("{PACKED_DEX_ASSET_DIR}/classes{}.dat", index + 1)
            };
            entries.push((asset, pack_dex(&dexes[*index].1).expect("pack DEX unit")));
        }
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect();
        let signed = work.join("signed.apk");
        write_stored_zip(&signed, &refs);
        let signed_sha256 = sha256_file(&signed).expect("hash the signed APK");
        let image = RuntimeImage::new(
            BuildIdentity::new("dev.nexora.shield.fixture", "shield-test")
                .expect("test build identity"),
        )
        .expect("test runtime image");
        let runtime = RuntimeStageEvidence {
            input_sha256: staged_sha256,
            output_sha256: "ff".repeat(32),
            runtime_fingerprint: "fake-fingerprint".to_owned(),
            protected_strings: 0,
            protected_constants: 0,
            protected_resources: 0,
            asset_calls: 0,
            virtualized_methods: 0,
            dex_units: 3,
            packed_dex_units: 3,
            launcher_exempt_classes: Vec::new(),
            component_factory: false,
            component_factory_delegate: None,
            native_sha256: BTreeMap::new(),
            foreign_libraries: Vec::new(),
            native_containers: Vec::new(),
            diversity: None,
        };
        let rebuild = RebuildOutcome {
            signed_apk: signed,
            sha256: signed_sha256,
            aligned: requirement_of(context, ProductionStage::Align) == StageRequirement::Required,
            signed: requirement_of(context, ProductionStage::Sign) == StageRequirement::Required,
            dex_count: 1,
            packed_dex_units: 3,
            runtime,
            image,
            certificate: [0u8; 32],
            version: 1,
            rasp_mode: PolicyMode::ReportOnly,
            tool_versions: BTreeMap::new(),
            diversity_seed: DiversitySeedEvidence::skipped(),
            packing: None,
        };
        (transformed, BTreeMap::new(), rebuild)
    }

    #[test]
    fn verify_rebuild_packed_lane_passes_for_three_dexes() {
        let directory = test_directory("rebuild-n3-ok");
        let work = directory.join("work");
        fs::create_dir_all(&work).expect("create work directory");
        let (context, _input, dexes) = three_dex_context(&directory);
        let (transformed, native_libraries, rebuild) =
            packed_rebuild(&context, &work, &dexes, &[0, 1, 2], false);
        let load_order = verify_rebuild(&context, &work, &transformed, &native_libraries, &rebuild)
            .expect("N=3 packed rebuild must verify");
        assert_eq!(
            load_order,
            vec![
                "assets/nexora-shield/packed/classes.dat".to_owned(),
                "assets/nexora-shield/packed/classes2.dat".to_owned(),
                "assets/nexora-shield/packed/classes3.dat".to_owned(),
            ]
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn verify_rebuild_packed_lane_fails_closed_on_a_missing_dat() {
        let directory = test_directory("rebuild-n3-missing");
        let work = directory.join("work");
        fs::create_dir_all(&work).expect("create work directory");
        let (context, _input, dexes) = three_dex_context(&directory);
        let (transformed, native_libraries, rebuild) =
            packed_rebuild(&context, &work, &dexes, &[0, 1], false);
        let error = verify_rebuild(&context, &work, &transformed, &native_libraries, &rebuild)
            .expect_err("a missing classes3.dat must fail closed");
        assert!(
            error
                .to_string()
                .contains("packed DEX asset assets/nexora-shield/packed/classes3.dat is missing"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn verify_rebuild_packed_lane_fails_closed_on_a_visible_second_dex() {
        let directory = test_directory("rebuild-n3-visible");
        let work = directory.join("work");
        fs::create_dir_all(&work).expect("create work directory");
        let (context, _input, dexes) = three_dex_context(&directory);
        let (transformed, native_libraries, rebuild) =
            packed_rebuild(&context, &work, &dexes, &[0, 1, 2], true);
        let error = verify_rebuild(&context, &work, &transformed, &native_libraries, &rebuild)
            .expect_err("a visible classes2.dex must fail closed");
        assert!(
            error
                .to_string()
                .contains("rebuild evidence DEX count does not match the signed APK"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn verify_rebuild_packed_lane_accepts_out_of_order_dat() {
        // Round 6: stored .dat order is harmless — the loader opens
        // each asset by explicit name in canonical order, so a ZIP
        // whose entries are stored out of load order still verifies.
        let directory = test_directory("rebuild-n3-order");
        let work = directory.join("work");
        fs::create_dir_all(&work).expect("create work directory");
        let (context, _input, dexes) = three_dex_context(&directory);
        let (transformed, native_libraries, rebuild) =
            packed_rebuild(&context, &work, &dexes, &[1, 0, 2], false);
        let _ = verify_rebuild(&context, &work, &transformed, &native_libraries, &rebuild)
            .expect("stored .dat order must not matter: the loader opens each asset by name");
        let _ = fs::remove_dir_all(&directory);
    }

    // --- Round 8 (R5): stage selection + dependency validation -----

    fn resolve_for(profile: ProtectionProfile, overrides: &ProductionOverrides) -> StageSelection {
        let policy = EffectiveProductionPolicy::resolve(profile, overrides)
            .expect("resolve policy for selection test");
        StageSelection::resolve(policy, true, false)
    }

    #[test]
    fn stage_selection_resolves_only_the_selected_stages_per_profile() {
        let standard = resolve_for(ProtectionProfile::Standard, &ProductionOverrides::default());
        assert!(standard.dex_transform);
        assert!(!standard.data_protection);
        assert!(!standard.vm_shield);
        assert!(!standard.diversity);
        assert!(!standard.native_shield);
        assert!(standard.integrity_graph);
        assert!(!standard.rasp_runtime);
        assert!(standard.native_build);
        assert!(standard.rebuild);
        assert!(standard.align);
        assert!(!standard.sign);
        assert!(standard.final_verify);
        standard
            .validate_dependencies()
            .expect("standard selection is valid");

        let hardened = resolve_for(ProtectionProfile::Hardened, &ProductionOverrides::default());
        assert!(hardened.data_protection);
        assert!(!hardened.vm_shield);
        assert!(hardened.diversity);
        assert!(!hardened.native_shield);
        assert!(hardened.rasp_runtime);
        hardened
            .validate_dependencies()
            .expect("hardened selection is valid");

        let maximum = resolve_for(ProtectionProfile::Maximum, &ProductionOverrides::default());
        assert!(maximum.data_protection);
        assert!(maximum.vm_shield);
        assert!(maximum.diversity);
        assert!(maximum.native_shield);
        assert!(maximum.rasp_runtime);
        maximum
            .validate_dependencies()
            .expect("maximum selection is valid");
    }

    #[test]
    fn stage_selection_rejects_vm_without_packer_with_the_exact_reason() {
        let mut overrides = ProductionOverrides::default();
        overrides
            .set(ProductionControl::VmShield, true)
            .expect("enable vm-shield override");
        let selection = resolve_for(ProtectionProfile::Standard, &overrides);
        assert!(selection.vm_shield);
        assert!(!selection.data_protection);
        let error = selection
            .validate_dependencies()
            .expect_err("vm-shield without data-protection must fail closed");
        assert!(
            error.to_string().contains(
                "vm-shield requires data-protection: the VM lowers methods of the packed DEX"
            ),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn stage_selection_accepts_vm_with_packer() {
        let mut overrides = ProductionOverrides::default();
        overrides
            .set(ProductionControl::VmShield, true)
            .expect("enable vm-shield override");
        overrides
            .set(ProductionControl::DataProtection, true)
            .expect("enable data-protection override");
        let selection = resolve_for(ProtectionProfile::Standard, &overrides);
        assert!(selection.vm_shield && selection.data_protection);
        selection
            .validate_dependencies()
            .expect("vm-shield with data-protection is valid");
    }

    #[test]
    fn stage_selection_structural_invariants_fail_closed() {
        // RASP without the native runtime that hosts it.
        let mut selection =
            resolve_for(ProtectionProfile::Hardened, &ProductionOverrides::default());
        selection.native_build = false;
        let error = selection
            .validate_dependencies()
            .expect_err("rasp-runtime without a native build must fail closed");
        assert!(
            error
                .to_string()
                .contains("rasp-runtime requires the native runtime (.so)"),
            "unexpected error: {error}"
        );
        // Packer without the DEX transform it hides.
        let mut selection =
            resolve_for(ProtectionProfile::Hardened, &ProductionOverrides::default());
        selection.dex_transform = false;
        let error = selection
            .validate_dependencies()
            .expect_err("data-protection without dex-transform must fail closed");
        assert!(
            error
                .to_string()
                .contains("data-protection requires dex-transform"),
            "unexpected error: {error}"
        );
        // Native-shield without the native build it promotes (RASP
        // cleared so this arm, not the RASP arm, is the one that fires).
        let mut selection =
            resolve_for(ProtectionProfile::Maximum, &ProductionOverrides::default());
        selection.native_build = false;
        selection.rasp_runtime = false;
        let error = selection
            .validate_dependencies()
            .expect_err("native-shield without a native build must fail closed");
        assert!(
            error
                .to_string()
                .contains("native-shield requires the native runtime build"),
            "unexpected error: {error}"
        );
    }

    /// A staged result that claims `name_records` renames, for the
    /// rename re-check: only the count is read, so the remaining
    /// fields are inert.
    fn renamed_result(name_records: usize) -> StagedDexResult {
        StagedDexResult {
            dex_units: 1,
            changed_dex_units: 1,
            skipped_cross_dex_rename_units: 0,
            source_files_removed: 0,
            debug_info_detached: 0,
            name_records,
            verified_code_items: 0,
            flattened_methods: 0,
            strings_obfuscated: 0,
            rename_disabled_reason: None,
            flow_disabled_reason: None,
            rename_ran: false,
            strings_layer_ran: false,
            strings_layer_disabled_reason: None,

            o3: crate::modules::O3Outcome::default(),
            opaque_blobs_copied: OpaqueBlobCounts::default(),
            verifications_passed: Vec::new(),
            output_sha256: String::new(),
            units: Vec::new(),
            manifest_diff: Vec::new(),
            resource_diff: Vec::new(),
            arsc_allowlisted_classes: Vec::new(),
            reflection_allowlist: None,
            obfuscation_inventory: None,
            obfuscation_exclusions: Vec::new(),
            obfuscation_level: ObfuscationLevel::Off,
            assets_renamed_count: 0,
            asset_rename_disabled_reason: None,
            asset_exclusions_by_reason: BTreeMap::new(),
            resources_renamed: 0,
            resource_rename_disabled_reason: None,
            manifest_hygiene_disabled_reason: None,
            resource_exclusions: Vec::new(),
        }
    }

    #[test]
    fn rename_recheck_passes_when_no_rename_ran() {
        // No rename claimed: the input is never re-examined, so even
        // an input carrying a foreign library passes here (renaming
        // off is the recorded degradation, not a violation).
        let directory = test_directory("rename-recheck-pass");
        let manifest = fixture_bytes("AndroidManifest.xml");
        let dex = fixture_bytes("classes.dex");
        let input = directory.join("input.apk");
        write_stored_zip(
            &input,
            &[
                ("AndroidManifest.xml", &manifest),
                ("classes.dex", &dex),
                ("lib/arm64-v8a/libfoo.so", b"not an ELF at all"),
            ],
        );
        let transformed = TransformedDex {
            staged_apk: input.clone(),
            result: renamed_result(0),
        };
        validate_rename_against_foreign_libraries(&input, &transformed)
            .expect("no rename ran, so no foreign-library block applies");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn rename_recheck_fails_closed_when_rename_ran_despite_a_foreign_library() {
        // The foreign library cannot even be parsed as an ELF, so the
        // rename gate blocks on it; a transform that still renamed
        // symbols fails closed here with the exact reason.
        let directory = test_directory("rename-recheck-block");
        let manifest = fixture_bytes("AndroidManifest.xml");
        let dex = fixture_bytes("classes.dex");
        let input = directory.join("input.apk");
        write_stored_zip(
            &input,
            &[
                ("AndroidManifest.xml", &manifest),
                ("classes.dex", &dex),
                ("lib/arm64-v8a/libfoo.so", b"not an ELF at all"),
            ],
        );
        let transformed = TransformedDex {
            staged_apk: input.clone(),
            result: renamed_result(3),
        };
        let error = validate_rename_against_foreign_libraries(&input, &transformed)
            .expect_err("rename despite a blocking foreign library must fail closed");
        let message = error.to_string();
        assert!(
            message.contains(
                "DEX renaming renamed 3 symbols although a foreign native library blocks it"
            ),
            "unexpected error: {message}"
        );
        assert!(
            message.contains("renaming without a JNI re-link"),
            "unexpected error: {message}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn rename_recheck_passes_when_rename_ran_without_a_foreign_library() {
        // Renaming with no foreign library at all is legitimate.
        let directory = test_directory("rename-recheck-clean");
        let input = fixture_apk();
        let transformed = TransformedDex {
            staged_apk: input.clone(),
            result: renamed_result(3),
        };
        validate_rename_against_foreign_libraries(&input, &transformed)
            .expect("rename with no foreign library must pass");
        let _ = fs::remove_dir_all(&directory);
    }
}
