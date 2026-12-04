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
//! * `Attestation` — **never promotes.** There is no attestation code to
//!   wire (`shield-core` does not depend on `shield-attestation`); selecting
//!   attestation fails closed before any executor method runs.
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
    integrated::{private_write, publish, Workspace},
    report::{build_production_evidence, ProductionEvidenceInput, ProductionStageEvidence},
    AndroidRuntimePlan, CoreError, DexPreflight, DiversitySeedEvidence, EffectiveProductionPolicy,
    ProductionBuildContext, ProductionControl, ProductionStage, Result, RuntimeStageEvidence,
    StageIntegration, StageRequirement, StagedDexResult,
};
use nexora_shield_dex::{canonical_dex_index, MultiDexRewriteConfig};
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
    build_production_evidence(&ProductionEvidenceInput {
        build_id: &rebuild.image.build_id,
        application_id: &rebuild.image.application_id,
        profile: context.profile().as_str(),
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

/// The O1 lane's eligibility rule for an input APK (round 4).
///
/// The executor refuses an input the O1 lane cannot protect, with the
/// specific reason, before any transform work starts:
///
/// * a `lib/<abi>/` entry for an ABI outside
///   `{arm64-v8a, armeabi-v7a, x86_64, x86}` (the executor never ships a
///   runtime for another ABI — the allowed set is `AndroidAbi::ALL`,
///   resolved through `AndroidAbi::from_name`);
/// * cross-DEX reflection risk (reflection detected in a multidex APK —
///   the runtime cannot vouch for reflective call sites);
/// * a custom `Application` class (the guard cannot vouch for foreign
///   startup code; only the default Application may start the app —
///   the Shield stub replaces it at staging time);
/// * `minSdk` below 26 while data-protection is enabled (the packed DEX
///   loader needs `InMemoryDexClassLoader`, API 26+).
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
        if let Some(rest) = entry.name.strip_prefix("lib/") {
            if let Some(abi) = rest.split('/').next().filter(|abi| !abi.is_empty()) {
                if AndroidAbi::from_name(abi).is_none() {
                    return Err(CoreError::InvalidRequest(format!(
                        "input APK contains native libraries (.so) for ABI '{abi}' without a matching runtime; the O1 lane ships arm64-v8a, armeabi-v7a, x86_64 and x86"
                    )));
                }
            }
        }
    }
    if preflight.cross_dex_reflection_risk {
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
        return Err(CoreError::InvalidRequest(format!(
            "input APK uses a custom Application '{application}'; the O1 lane requires the default Application (custom Application startup requires an early-entry binder)"
        )));
    }
    if policy.enabled(ProductionControl::DataProtection) && min_sdk < 26 {
        return Err(CoreError::InvalidRequest(format!(
            "data-protection requires minSdk 26 (packed DEX loader needs InMemoryDexClassLoader); manifest declares minSdk {min_sdk}"
        )));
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
/// runtime stages (the four supported ABIs) — the layout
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

/// The conservative DEX rewrite the orchestrator asks for: no renaming
/// (the ordinary lane has no provisioned rename seed; an implementation
/// may enable renaming only from provisioned diversity material), metadata
/// stripping on, conservative cross-DEX reflection handling on.
#[must_use]
pub fn default_transform_config() -> MultiDexRewriteConfig {
    MultiDexRewriteConfig {
        rename: None,
        strip_metadata: true,
        conservative_cross_dex_reflection: true,
    }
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
/// Returns a specific `InvalidRequest` for attestation selection, for a
/// preflight that does not belong to this plan, for input substitution
/// during the run, and for any stage whose evidence fails verification.
/// Never returns `Ok` with `production_protected == false`.
///
/// The orchestration is deliberately one linear pipeline (preflight,
/// attestation gate, the six executor stages, final verification,
/// promotion) so the order — and the fail-closed point of each step —
/// reads top to bottom; splitting it would hide that order.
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

    // Attestation gate: no code to wire, so selecting it fails closed
    // before any executor method runs. It is never promoted.
    if context.policy().enabled(ProductionControl::Attestation) {
        return Err(CoreError::InvalidRequest(
            "selected attestation has no production executor; attestation requires a remote verifier design that does not exist yet — no APK created"
                .into(),
        ));
    }

    let workspace = Rc::new(Workspace::create(
        context.output().parent().unwrap_or_else(|| Path::new(".")),
    )?);
    let work = workspace.path.as_path();

    // DexTransform.
    let transformed = executor.transform_dex(context, &default_transform_config(), work)?;
    verify_transformed_dex(context, work, &transformed)?;
    let transform_detail = format!(
        "dex_units={} changed={} renamed={} output_sha256={}",
        transformed.result.dex_units,
        transformed.result.changed_dex_units,
        transformed.result.name_records,
        transformed.result.output_sha256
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

    // Native runtime, built against the bound image.
    let native = executor.build_native(&plan, work)?;
    let native_libraries = verify_native_build(work, &native)?;

    // Rebuild / align / sign.
    let rebuild = executor.rebuild_align_sign(plan, &native, work)?;
    verify_rebuild(context, work, &transformed, &native_libraries, &rebuild)?;
    let rebuild_detail = format!(
        "output_sha256={} dex_count={} aligned={} signed={}",
        rebuild.sha256, rebuild.dex_count, rebuild.aligned, rebuild.signed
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
    )?;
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

/// Human-readable summary of the verified preflight.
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
    format!(
        "dex_units={} selected_classes={selected_classes} selected_methods={selected_methods} reflection_risk={}",
        preflight.units.len(),
        preflight.cross_dex_reflection_risk
    )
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
fn verify_rebuild(
    context: &ProductionBuildContext,
    work: &Path,
    transformed: &TransformedDex,
    native_libraries: &BTreeMap<String, String>,
    rebuild: &RebuildOutcome,
) -> Result<()> {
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
    if rebuild.packed_dex_units > 0 {
        // Packed lane: every input DEX unit survives as a `.dat` asset
        // and the signed APK carries exactly the stub DEX.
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
    Ok(())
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
#[allow(clippy::too_many_lines)]
fn promote_runtime_stages(
    context: &mut ProductionBuildContext,
    rebuild: &RebuildOutcome,
    native: &NativeBuild,
    native_libraries: &BTreeMap<String, String>,
    verification: &FinalVerification,
    plan_diversity: Option<&crate::RuntimeDiversityEvidence>,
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
        promote_verified(
            context,
            ProductionStage::DataProtection,
            Some(&runtime.output_sha256),
            &format!(
                "protected_strings={} protected_constants={} protected_resources={} output_sha256={}",
                runtime.protected_strings,
                runtime.protected_constants,
                runtime.protected_resources,
                runtime.output_sha256
            ),
            details,
        )?;
    }
    if policy.enabled(ProductionControl::VmShield) {
        if runtime.virtualized_methods == 0 {
            return Err(CoreError::InvalidRequest(
                "vm-shield virtualized no methods; no protection claimed".into(),
            ));
        }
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
            "graph_checks_verified={} signer_sha256={} foreign_libraries={}",
            verification.graph_checks_verified,
            verification.signer_sha256.as_deref().unwrap_or("none"),
            runtime.foreign_libraries.len()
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

    promote_verified(
        context,
        ProductionStage::Rebuild,
        Some(&rebuild.sha256),
        &format!(
            "output_sha256={} dex_count={} aligned={} signed={}",
            rebuild.sha256, rebuild.dex_count, rebuild.aligned, rebuild.signed
        ),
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
