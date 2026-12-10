//! Phase O.1 typed production stage contract (planning only).
//! No stage is reported as executed without final-artifact evidence.

use crate::{
    executor::{
        check_production_evidence, execute_production_apk, ProductionEvidence, StageEvidence,
    },
    CoreError, DexPreflight, DexSelectorPolicy, EffectiveProductionPolicy,
    OrdinaryProductionExecutor, ProductionControl, ProductionOverrides, ProtectionProfile,
    ProtectionRequest, Result, SigningCertSource,
};
use nexora_shield_package::{sha256_file, verify_apk_structure};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageRequirement {
    Required,
    WhenSelected,
    Disabled,
}

impl StageRequirement {
    /// Stable lowercase name for evidence and reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::WhenSelected => "when-selected",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageIntegration {
    /// Available only to inspect a request; never sufficient for publication.
    ReadOnlyPlanning,
    /// Exercised on a diagnostic artifact without end-to-end Android defenses.
    DiagnosticOnly,
    /// No usable executor for this required production capability.
    NotIntegrated,
    /// Requires validated final-artifact evidence from the production executor.
    ProductionIntegrated,
}

impl StageIntegration {
    /// Stable lowercase name for evidence and reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnlyPlanning => "read-only-planning",
            Self::DiagnosticOnly => "diagnostic-only",
            Self::NotIntegrated => "not-integrated",
            Self::ProductionIntegrated => "production-integrated",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProductionStage {
    Inspect,
    Configure,
    DexParse,
    Compatibility,
    Selectors,
    DexTransform,
    DataProtection,
    NativeShield,
    VmShield,
    Diversity,
    IntegrityGraph,
    RaspRuntime,
    Attestation,
    Rebuild,
    Align,
    Sign,
    FinalVerify,
    Evidence,
}

impl ProductionStage {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Configure => "configure",
            Self::DexParse => "dex-parse",
            Self::Compatibility => "compatibility",
            Self::Selectors => "selectors",
            Self::DexTransform => "dex-transform",
            Self::DataProtection => "data-protection",
            Self::NativeShield => "native-shield",
            Self::VmShield => "vm-shield",
            Self::Diversity => "diversity",
            Self::IntegrityGraph => "integrity-graph",
            Self::RaspRuntime => "rasp-runtime",
            Self::Attestation => "attestation",
            Self::Rebuild => "rebuild",
            Self::Align => "align",
            Self::Sign => "sign",
            Self::FinalVerify => "final-verify",
            Self::Evidence => "evidence",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannedStage {
    pub stage: ProductionStage,
    pub requirement: StageRequirement,
    pub integration: StageIntegration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductionBuildContext {
    input: PathBuf,
    output: PathBuf,
    input_sha256: String,
    dex_count: usize,
    profile: ProtectionProfile,
    /// The profile name as asked for (round 8, R5). When the run came
    /// from a YAML profile file this is the file's base name
    /// (`custom` when the file chose every protection explicitly);
    /// otherwise it is the named `--profile`. The evidence records
    /// this as `requested_profile`, next to the `applied_profile`
    /// the run executed under.
    requested_profile: String,
    policy: EffectiveProductionPolicy,
    selectors: DexSelectorPolicy,
    stages: Vec<PlannedStage>,
}

/// Public production entry point. It can NEVER silently fall back to Phase A
/// ZIP normalization when mandatory protection controls are unavailable.
///
/// The run executes the production executor
/// (`crate::executor::execute_production_apk`): readiness is verified and
/// `Inspect`/`Configure` promote, the executor runs every stage with its
/// evidence verified against the final artifact, `ensure_ready` must pass,
/// and only then are the signed APK published and the production evidence
/// written. On any failure no APK and no report are published.
///
/// # Errors
///
/// Returns a fail-closed error when the plan, the preflight, or any stage
/// fails. The ordinary lane has no registered production executor
/// implementation yet, so it fails closed at the first executor stage.
pub fn protect_production_apk(request: &ProtectionRequest) -> Result<ProductionEvidence> {
    protect_production_apk_with_overrides(request, &ProductionOverrides::default())
}

/// Production entry point with explicit policy overrides; always fail-closed
/// until a registered production executor verifies every required stage.
///
/// # Errors
///
/// Rejects unsafe configuration and unavailable production integrations.
pub fn protect_production_apk_with_overrides(
    request: &ProtectionRequest,
    overrides: &ProductionOverrides,
) -> Result<ProductionEvidence> {
    protect_production_apk_with_selection(request, overrides, &DexSelectorPolicy::default())
}

/// Shared immutable selector-aware preflight used by production calls and CLI.
///
/// Runs the production executor end to end and returns the evidence bound
/// to the final APK hash. The signed APK is published and the evidence
/// reports written only after every required stage verified; on any failure
/// nothing is published and any partially written report is removed.
///
/// # Errors
///
/// Returns an error for invalid inputs/selection, missing production stages,
/// or any executor stage whose evidence fails verification.
pub fn protect_production_apk_with_selection(
    request: &ProtectionRequest,
    overrides: &ProductionOverrides,
    selectors: &DexSelectorPolicy,
) -> Result<ProductionEvidence> {
    let mut plan = ProductionBuildContext::prepare_with_selection(request, overrides, selectors)?;
    let preflight = plan.inspect_dex()?;
    let readiness = plan.verify_readiness_inputs(&preflight)?;
    plan.promote_inspect_configure(&readiness)?;
    // The ordinary lane's registered production executor (round 4):
    // constructed from this request plus the environment tool contract
    // (NDK, native source, smali jars, JDK). It owns the thirteen
    // `Required` stages; there is no fallback to Phase A packaging and
    // no unregistered-executor refusal anymore. A run that cannot
    // obtain its tools fails closed inside the executor, with the
    // specific reason.
    let executor = OrdinaryProductionExecutor::from_request_and_environment(request);
    let mut evidence = execute_production_apk(&mut plan, &preflight, &executor)?;
    // Final gate, evaluated for real: it must pass after the executor ran.
    plan.ensure_ready()?;
    check_production_evidence(&evidence)?;
    // Grouped atomic publication: the signed APK and its evidence reports
    // move together, so a published APK never lacks its evidence.
    evidence.publish_outputs(
        plan.output(),
        request.overwrite,
        request.public_report.as_deref(),
        request.private_report.as_deref(),
    )?;
    let published = sha256_file(plan.output())?;
    if published != evidence.output_sha256 {
        let _ = fs::remove_file(plan.output());
        if let Some(public) = &request.public_report {
            let _ = fs::remove_file(public);
        }
        if let Some(private) = &request.private_report {
            let _ = fs::remove_file(private);
        }
        return Err(CoreError::InvalidRequest(
            "published APK hash does not match the production evidence".into(),
        ));
    }
    Ok(evidence)
}

/// Resolve an intended file path, including symlinked ancestors, without
/// requiring the final file to exist. Reject dangling symlinks.
pub(crate) fn normalized_destination(path: &Path) -> Result<PathBuf> {
    if fs::symlink_metadata(path).is_ok() {
        return Ok(fs::canonicalize(path)?);
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    // Resolve the longest EXISTING prefix using OS path semantics before
    // appending any missing suffix. Lexical '..' collapsing before symlink
    // resolution is incorrect and may miss a clobbering alias.
    let mut cursor = absolute.as_path();
    let mut suffix = Vec::new();
    while !cursor.exists() {
        let name = cursor
            .file_name()
            .ok_or_else(|| CoreError::InvalidRequest("cannot resolve destination path".into()))?;
        suffix.push(name.to_os_string());
        cursor = cursor
            .parent()
            .ok_or_else(|| CoreError::InvalidRequest("destination has no parent".into()))?;
    }
    let mut canonical = fs::canonicalize(cursor)?;
    for name in suffix.iter().rev() {
        canonical.push(name);
    }
    Ok(canonical)
}

/// Disallow output/report clobbering of input, signing keys or each other.
/// This runs before any publication or report writes.
pub(crate) fn validate_reserved_paths(request: &ProtectionRequest) -> Result<()> {
    let mut paths = vec![
        ("input APK", &request.input),
        ("output APK", &request.output),
    ];
    if let Some(signing) = &request.signing {
        paths.push(("signing keystore", &signing.keystore));
    }
    if let Some(path) = &request.zipalign {
        paths.push(("zipalign executable", path));
    }
    if let Some(path) = &request.apksigner {
        paths.push(("apksigner executable", path));
    }
    if let Some(path) = &request.public_report {
        paths.push(("public report", path));
    }
    if let Some(path) = &request.private_report {
        paths.push(("private report", path));
    }
    let mut identities = std::collections::BTreeMap::new();
    let mut existing = Vec::new();
    for (label, path) in paths {
        let identity = normalized_destination(path)?;
        if let Some(previous) = identities.insert(identity, label) {
            return Err(CoreError::InvalidRequest(format!(
                "artifact path collision between {previous} and {label}"
            )));
        }
        let metadata = match fs::metadata(path) {
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => {
                return Err(CoreError::InvalidRequest(format!(
                    "cannot inspect {label} destination metadata"
                )));
            }
        };
        if let Some(metadata) = metadata {
            if !metadata.is_file() {
                return Err(CoreError::InvalidRequest(format!(
                    "{label} is not a regular file"
                )));
            }
            existing.push((label, metadata));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for (index, (label, metadata)) in existing.iter().enumerate() {
            for (other_label, other_metadata) in &existing[..index] {
                if metadata.dev() == other_metadata.dev() && metadata.ino() == other_metadata.ino()
                {
                    return Err(CoreError::InvalidRequest(format!(
                        "artifact hard-link collision between {other_label} and {label}"
                    )));
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = existing;
    Ok(())
}

/// Verified evidence that the Inspect and Configure inputs are complete
/// and were re-checked at the execution boundary.
///
/// # Promotion rule (`PROTECT_DESIGN.md` §3.1)
///
/// `Inspect` and `Configure` are `Required` for every profile, but the
/// stage graph maps them to `ReadOnlyPlanning` by default, so
/// `ensure_ready()` can never pass until they are promoted. They promote
/// to `ProductionIntegrated` **only** when all of the following hold:
///
/// * **Inspect** — `inspect_dex()` ran against the frozen
///   `InputSnapshot` (the preflight's `inspected_input_sha256` equals the
///   plan's frozen `input_sha256`, and the preflight's DEX inventory equals
///   the plan's frozen `dex_count`), **and** `verify_input_unchanged()`
///   passes again at the execution boundary, i.e. the input bytes still
///   hash to the frozen SHA-256 immediately before execution starts
///   (the TOCTOU re-check the O1 docs require).
/// * **Configure** — the `EffectiveProductionPolicy` was resolved before
///   any APK parsing (`prepare_with_selection` resolves the policy first)
///   and is re-asserted at execution time from the frozen
///   `ProductionBuildContext::policy()` — never re-read from CLI args or
///   a config file — together with the frozen `DexSelectorPolicy`.
///
/// The promotion is fail-closed: without a matching preflight, or with a
/// preflight/evidence that does not match this exact frozen plan (different
/// input hash, DEX inventory, policy or selectors), the two stages stay in
/// `ReadOnlyPlanning` and `ensure_ready()` keeps failing.
///
/// Constructing this struct proves nothing on its own; only
/// `ProductionBuildContext::promote_inspect_configure` validates it
/// against the frozen plan, and only
/// `ProductionBuildContext::verify_readiness_inputs` produces evidence
/// that has actually been verified. The promotion is invoked by the
/// production executor at its boundary (see the `execute_production_apk`
/// skeleton in `PROTECT_DESIGN.md` §3.4); the ordinary `protect` lane does
/// not promote anything, so it stays fail-closed until the executor
/// exists. Promoting these two stages alone never makes `ensure_ready()`
/// pass while the remaining executor stages are still unintegrated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessEvidence {
    inspected_input_sha256: String,
    inspected_dex_count: usize,
    policy: EffectiveProductionPolicy,
    selectors: DexSelectorPolicy,
}

impl ReadinessEvidence {
    /// The input SHA-256 the preflight was computed against.
    #[must_use]
    pub fn inspected_input_sha256(&self) -> &str {
        &self.inspected_input_sha256
    }

    /// The DEX inventory the preflight saw.
    #[must_use]
    pub const fn inspected_dex_count(&self) -> usize {
        self.inspected_dex_count
    }

    /// The frozen effective policy re-asserted at the execution boundary.
    #[must_use]
    pub const fn policy(&self) -> EffectiveProductionPolicy {
        self.policy
    }

    /// The frozen DEX selector policy re-asserted at the execution boundary.
    #[must_use]
    pub fn selectors(&self) -> &DexSelectorPolicy {
        &self.selectors
    }
}

impl ProductionBuildContext {
    /// The inspected input path. The snapshot must be revalidated at execution.
    #[must_use]
    pub fn input(&self) -> &Path {
        &self.input
    }

    #[must_use]
    pub fn output(&self) -> &Path {
        &self.output
    }

    #[must_use]
    pub fn input_sha256(&self) -> &str {
        &self.input_sha256
    }

    #[must_use]
    pub const fn dex_count(&self) -> usize {
        self.dex_count
    }

    #[must_use]
    pub const fn profile(&self) -> ProtectionProfile {
        self.profile
    }

    /// The profile name as asked for (round 8, R5): the YAML file's
    /// base name, or the named `--profile` when no file was used.
    #[must_use]
    pub fn requested_profile(&self) -> &str {
        &self.requested_profile
    }

    #[must_use]
    pub const fn policy(&self) -> EffectiveProductionPolicy {
        self.policy
    }

    /// Policy cloned at planning; mutating the caller's rules cannot alter execution.
    #[must_use]
    pub fn selectors(&self) -> &DexSelectorPolicy {
        &self.selectors
    }

    #[must_use]
    pub fn stages(&self) -> &[PlannedStage] {
        &self.stages
    }

    /// Creates an immutable, read-only plan; never creates an output or report.
    ///
    /// # Errors
    ///
    /// Rejects malformed APK inputs, invalid output targets and unsafe signing policy.
    pub fn prepare(request: &ProtectionRequest) -> Result<Self> {
        Self::prepare_with_overrides(request, &ProductionOverrides::default())
    }

    /// Freeze effective profile controls and signing policy before inspecting APK bytes.
    ///
    /// # Errors
    ///
    /// Rejects unsafe downgrades, conflicts, malformed sources and unsafe destinations.
    pub fn prepare_with_overrides(
        request: &ProtectionRequest,
        overrides: &ProductionOverrides,
    ) -> Result<Self> {
        Self::prepare_with_selection(request, overrides, &DexSelectorPolicy::default())
    }

    /// Freeze the effective controls and DEX selector policy together.
    ///
    /// # Errors
    ///
    /// Rejects the same unsafe inputs as `prepare_with_overrides`.
    pub fn prepare_with_selection(
        request: &ProtectionRequest,
        overrides: &ProductionOverrides,
        selectors: &DexSelectorPolicy,
    ) -> Result<Self> {
        let policy = EffectiveProductionPolicy::resolve(request.profile, overrides)?;
        Self::prepare_with_resolved_policy(
            request,
            policy,
            selectors,
            overrides
                .requested_profile
                .as_deref()
                .unwrap_or_else(|| request.profile.as_str()),
        )
    }

    /// Freeze a plan against an already-resolved effective policy.
    ///
    /// This is the constructor the executor uses when it re-prepares a
    /// staging context (for example the runtime context, whose input is the
    /// transformed APK): the frozen policy is re-asserted, never re-resolved
    /// from CLI arguments or a config file at execution time.
    ///
    /// # Errors
    ///
    /// Rejects a policy that does not belong to the requested profile, and
    /// the same unsafe inputs as `prepare_with_selection`.
    pub fn prepare_with_resolved_policy(
        request: &ProtectionRequest,
        policy: EffectiveProductionPolicy,
        selectors: &DexSelectorPolicy,
        requested_profile: &str,
    ) -> Result<Self> {
        if policy.profile != request.profile {
            return Err(CoreError::InvalidRequest(
                "resolved production policy does not match the requested profile".into(),
            ));
        }
        // Round 10 phase A: a protector-generated certificate
        // (`--signing-cert generate`) signs the output, so the run
        // signs even with no `--keystore`: `Sign` is Required and
        // `--unsigned` cannot combine with it, exactly as with an
        // explicit signing configuration.
        let signs = request.signing.is_some()
            || matches!(
                request.signing_cert,
                Some(SigningCertSource::Generate { .. })
            );
        if request.allow_unsigned && signs {
            return Err(CoreError::InvalidRequest(
                "unsigned consent cannot be combined with signing".into(),
            ));
        }
        if let Some(signing) = &request.signing {
            if signing.min_sdk < 24 || (!signing.v2 && !signing.v3) {
                return Err(CoreError::InvalidRequest(
                    "production signing requires minSdk >= 24 and APK Signature Scheme v2 or v3"
                        .into(),
                ));
            }
            signing.validate()?;
        }
        if !request.input.is_file() {
            return Err(CoreError::InvalidRequest("input APK is not a file".into()));
        }
        validate_reserved_paths(request)?;
        if request.input == request.output
            || (request.output.exists()
                && fs::canonicalize(&request.input)? == fs::canonicalize(&request.output)?)
        {
            return Err(CoreError::InvalidRequest(
                "input/output refer to the same file".into(),
            ));
        }
        if request.output.exists() && !request.overwrite {
            return Err(CoreError::InvalidRequest("output already exists".into()));
        }
        if !signs && !request.allow_unsigned {
            return Err(CoreError::InvalidRequest(
                "unsigned production output requires explicit consent".into(),
            ));
        }
        if request.public_report.is_some() && request.public_report == request.private_report {
            return Err(CoreError::InvalidRequest("report paths must differ".into()));
        }
        let inspected = verify_apk_structure(&request.input)?;
        if inspected.dex_files.is_empty() {
            return Err(CoreError::InvalidRequest(
                "APK contains no DEX for production code protection".into(),
            ));
        }
        Ok(Self {
            input: fs::canonicalize(&request.input)?,
            output: normalized_destination(&request.output)?,
            input_sha256: inspected.sha256,
            dex_count: inspected.dex_files.len(),
            profile: request.profile,
            requested_profile: requested_profile.to_owned(),
            policy,
            selectors: selectors.clone(),
            stages: Self::stage_graph_for_policy(policy, request.align, signs),
        })
    }

    /// Mandatory stages that are not yet implemented in the production pipeline.
    #[must_use]
    pub fn required_unintegrated(&self) -> Vec<ProductionStage> {
        self.stages
            .iter()
            .filter(|s| {
                s.requirement == StageRequirement::Required
                    && s.integration != StageIntegration::ProductionIntegrated
            })
            .map(|s| s.stage)
            .collect()
    }

    /// Fails closed until mandatory integrations are implemented and verified.
    ///
    /// # Errors
    ///
    /// Returns an explicit error listing unavailable mandatory controls.
    pub fn ensure_ready(&self) -> Result<()> {
        let missing = self.required_unintegrated();
        if missing.is_empty() {
            return Ok(());
        }
        let missing_names = missing
            .iter()
            .map(|stage| stage.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        Err(CoreError::InvalidRequest(format!(
            "production protection unavailable; required stages not integrated: {missing_names}"
        )))
    }

    /// Verify the Inspect and Configure inputs at the execution boundary
    /// and return the evidence that promotes them (see the promotion rule
    /// on `ReadinessEvidence`).
    ///
    /// The preflight must have been computed against this plan's frozen
    /// snapshot (same input SHA-256, same DEX inventory), and the input
    /// must still be byte-identical to the frozen snapshot right now.
    /// Any mismatch fails closed with no evidence produced.
    ///
    /// # Errors
    ///
    /// Returns an error when the preflight does not belong to this plan
    /// or the input changed after planning.
    pub fn verify_readiness_inputs(&self, preflight: &DexPreflight) -> Result<ReadinessEvidence> {
        if preflight.inspected_input_sha256 != self.input_sha256 {
            return Err(CoreError::InvalidRequest(
                "readiness preflight was computed against a different input snapshot".into(),
            ));
        }
        if preflight.units.len() != self.dex_count {
            return Err(CoreError::InvalidRequest(
                "readiness preflight DEX inventory does not match the frozen plan".into(),
            ));
        }
        // TOCTOU re-check at the execution boundary: the input must still
        // hash to the frozen SHA-256 immediately before execution starts.
        self.verify_input_unchanged()?;
        Ok(ReadinessEvidence {
            inspected_input_sha256: self.input_sha256.clone(),
            inspected_dex_count: self.dex_count,
            policy: self.policy,
            selectors: self.selectors.clone(),
        })
    }

    /// Promote `Inspect` and `Configure` to `ProductionIntegrated`, but
    /// only when the evidence matches this exact frozen plan: same input
    /// SHA-256, same DEX inventory, same effective policy and same DEX
    /// selector policy. Evidence verified against another plan (another
    /// input, profile, override set or selector set) is rejected and the
    /// stages stay in `ReadOnlyPlanning`.
    ///
    /// Promoting is idempotent: calling it again with still-matching
    /// evidence succeeds and leaves the stages promoted.
    ///
    /// # Errors
    ///
    /// Returns an error when the evidence does not match the frozen plan.
    pub fn promote_inspect_configure(&mut self, evidence: &ReadinessEvidence) -> Result<()> {
        if evidence.inspected_input_sha256 != self.input_sha256
            || evidence.inspected_dex_count != self.dex_count
            || evidence.policy != self.policy
            || evidence.selectors != self.selectors
        {
            return Err(CoreError::InvalidRequest(
                "readiness evidence does not match the frozen production plan".into(),
            ));
        }
        for stage in &mut self.stages {
            if matches!(
                stage.stage,
                ProductionStage::Inspect | ProductionStage::Configure
            ) {
                stage.integration = StageIntegration::ProductionIntegrated;
            }
        }
        Ok(())
    }

    /// Promote one executor stage to `ProductionIntegrated` with verified
    /// evidence (see the promotion rules in `crate::executor`).
    ///
    /// The evidence must name this stage and claim `ProductionIntegrated`.
    /// `Attestation` promotes like any other `WhenSelected` stage (round
    /// 9, R10): only when the control is enabled in the frozen policy
    /// and the executor's provider verified the final signed APK — the
    /// orchestrator is the only caller that promotes it, after
    /// `verify_attestation_outcome` passed. A `Disabled` stage, or a
    /// `WhenSelected` stage whose control is not enabled in the frozen
    /// policy, can never promote either. Promoting is idempotent:
    /// calling it again with still-matching evidence succeeds and
    /// leaves the stage promoted.
    ///
    /// # Errors
    ///
    /// Returns an error when the evidence does not name this stage, claims
    /// another integration, or the stage cannot promote in this graph.
    pub fn promote_executor_stage(
        &mut self,
        stage: ProductionStage,
        evidence: &StageEvidence,
    ) -> Result<()> {
        if evidence.stage != stage.as_str() {
            return Err(CoreError::InvalidRequest(
                "stage evidence does not name the stage it would promote".into(),
            ));
        }
        if evidence.integration != StageIntegration::ProductionIntegrated.as_str() {
            return Err(CoreError::InvalidRequest(
                "stage evidence does not claim verified production integration".into(),
            ));
        }
        if !self.promotion_allowed(stage) {
            return Err(CoreError::InvalidRequest(format!(
                "stage '{}' cannot promote in this production plan",
                stage.as_str()
            )));
        }
        for planned in &mut self.stages {
            if planned.stage == stage {
                planned.integration = StageIntegration::ProductionIntegrated;
            }
        }
        Ok(())
    }

    /// Whether a stage may promote in this graph: `Required` stages always
    /// may; `WhenSelected` stages only when their control is enabled in the
    /// frozen policy; `Disabled` stages (Align/Sign when not requested)
    /// never.
    fn promotion_allowed(&self, stage: ProductionStage) -> bool {
        let Some(planned) = self.stages.iter().find(|planned| planned.stage == stage) else {
            return false;
        };
        match planned.requirement {
            StageRequirement::Required => true,
            StageRequirement::Disabled => false,
            StageRequirement::WhenSelected => match stage {
                ProductionStage::DataProtection => {
                    self.policy.enabled(ProductionControl::DataProtection)
                }
                ProductionStage::NativeShield => {
                    self.policy.enabled(ProductionControl::NativeShield)
                }
                ProductionStage::VmShield => self.policy.enabled(ProductionControl::VmShield),
                ProductionStage::Diversity => self.policy.enabled(ProductionControl::Diversity),
                ProductionStage::IntegrityGraph => {
                    self.policy.enabled(ProductionControl::IntegrityGraph)
                }
                ProductionStage::RaspRuntime => self.policy.enabled(ProductionControl::RaspRuntime),
                ProductionStage::Attestation => self.policy.enabled(ProductionControl::Attestation),
                _ => false,
            },
        }
    }

    #[cfg(test)]
    fn stage_graph(profile: ProtectionProfile, align: bool, sign: bool) -> Vec<PlannedStage> {
        let policy = EffectiveProductionPolicy::resolve(profile, &ProductionOverrides::default())
            .unwrap_or_else(|_| unreachable!());
        Self::stage_graph_for_policy(policy, align, sign)
    }

    fn stage_graph_for_policy(
        policy: EffectiveProductionPolicy,
        align: bool,
        sign: bool,
    ) -> Vec<PlannedStage> {
        use ProductionControl as C;
        use ProductionStage as S;
        use StageIntegration as I;
        use StageRequirement as R;
        let order = [
            S::Inspect,
            S::Configure,
            S::DexParse,
            S::Compatibility,
            S::Selectors,
            S::DexTransform,
            S::DataProtection,
            S::NativeShield,
            S::VmShield,
            S::Diversity,
            S::IntegrityGraph,
            S::RaspRuntime,
            S::Attestation,
            S::Rebuild,
            S::Align,
            S::Sign,
            S::FinalVerify,
            S::Evidence,
        ];
        order
            .into_iter()
            .map(|stage| {
                let requirement = match stage {
                    S::DataProtection if !policy.enabled(C::DataProtection) => R::WhenSelected,
                    S::Diversity if !policy.enabled(C::Diversity) => R::WhenSelected,
                    S::RaspRuntime if !policy.enabled(C::RaspRuntime) => R::WhenSelected,
                    S::NativeShield if !policy.enabled(C::NativeShield) => R::WhenSelected,
                    S::VmShield if !policy.enabled(C::VmShield) => R::WhenSelected,
                    S::Attestation if !policy.enabled(C::Attestation) => R::WhenSelected,
                    S::Align if !align => R::Disabled,
                    S::Sign if !sign => R::Disabled,
                    _ => R::Required,
                };
                // Default integration: Inspect/Configure are planning-only
                // until the promotion rule on `ReadinessEvidence` is
                // satisfied at the execution boundary
                // (`verify_readiness_inputs` +
                // `promote_inspect_configure`, PROTECT_DESIGN.md §3.1).
                // No stage starts as ProductionIntegrated.
                let integration = match stage {
                    S::Inspect | S::Configure => I::ReadOnlyPlanning,
                    S::DexParse
                    | S::Compatibility
                    | S::Selectors
                    | S::DexTransform
                    | S::Rebuild
                    | S::FinalVerify => I::DiagnosticOnly,
                    _ => I::NotIntegrated,
                };
                PlannedStage {
                    stage,
                    requirement,
                    integration,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ProductionBuildContext, ProductionStage as S, StageEvidence, StageIntegration,
        StageRequirement as R,
    };
    use crate::{EffectiveProductionPolicy, ProductionOverrides, ProtectionProfile};

    #[test]
    fn graph_is_ordered_and_complete() {
        let stages = ProductionBuildContext::stage_graph(ProtectionProfile::Maximum, true, true);
        assert_eq!(stages.len(), 18);
        assert_eq!(stages.first().map(|s| s.stage), Some(S::Inspect));
        assert_eq!(stages.last().map(|s| s.stage), Some(S::Evidence));
        assert!(stages.iter().all(|s| !s.stage.as_str().is_empty()));
    }

    #[test]
    fn profiles_differ_without_claiming_executed_protections() {
        let base = ProductionBuildContext::stage_graph(ProtectionProfile::Standard, false, false);
        let strict = ProductionBuildContext::stage_graph(ProtectionProfile::Hardened, false, false);
        assert!(base
            .iter()
            .any(|s| s.stage == S::DataProtection && s.requirement == R::WhenSelected));
        assert!(strict
            .iter()
            .any(|s| s.stage == S::DataProtection && s.requirement == R::Required));
        assert!(strict.iter().any(|s| {
            s.stage == S::DexTransform && s.integration == super::StageIntegration::DiagnosticOnly
        }));
        assert!(base
            .iter()
            .any(|s| s.stage == S::Sign && s.requirement == R::Disabled));
        let maximum = ProductionBuildContext::stage_graph(ProtectionProfile::Maximum, true, true);
        assert!(maximum
            .iter()
            .any(|s| s.stage == S::VmShield && s.requirement == R::Required));
        assert!(maximum
            .iter()
            .any(|s| s.stage == S::NativeShield && s.requirement == R::Required));
    }

    #[test]
    fn selecting_optional_defenses_makes_them_mandatory() {
        let mut overrides = ProductionOverrides::default();
        assert!(overrides
            .set(crate::ProductionControl::Attestation, true)
            .is_ok());
        assert!(overrides
            .set(crate::ProductionControl::VmShield, true)
            .is_ok());
        let policy = EffectiveProductionPolicy::resolve(ProtectionProfile::Standard, &overrides)
            .unwrap_or_else(|_| unreachable!());
        let graph = ProductionBuildContext::stage_graph_for_policy(policy, true, true);
        assert!(graph
            .iter()
            .any(|s| s.stage == S::Attestation && s.requirement == R::Required));
        assert!(graph
            .iter()
            .any(|s| s.stage == S::VmShield && s.requirement == R::Required));
    }

    #[test]
    fn attestation_promotes_only_when_the_profile_selects_it() {
        // Round 9 (R10): attestation promotes like any other
        // `WhenSelected` stage once the control is enabled and the
        // evidence is verified — and is still refused when the
        // profile did not select it. The orchestrator is the only
        // caller that promotes it, after `verify_attestation_outcome`
        // passed; this test pins the graph rule it relies on.
        let overrides = ProductionOverrides {
            attestation: Some(true),
            ..ProductionOverrides::default()
        };
        let policy = EffectiveProductionPolicy::resolve(ProtectionProfile::Standard, &overrides)
            .unwrap_or_else(|_| unreachable!());
        let mut selected = ProductionBuildContext {
            input: "input.apk".into(),
            output: "out.apk".into(),
            input_sha256: "fixture".into(),
            dex_count: 1,
            profile: ProtectionProfile::Standard,
            requested_profile: "standard".to_owned(),
            policy,
            stages: ProductionBuildContext::stage_graph_for_policy(policy, true, true),
            selectors: crate::DexSelectorPolicy::default(),
        };
        assert!(selected
            .stages()
            .iter()
            .any(|s| s.stage == S::Attestation && s.requirement == R::Required));
        let evidence = StageEvidence {
            stage: "attestation".to_owned(),
            requirement: "required".to_owned(),
            integration: "production-integrated".to_owned(),
            artifact_sha256: Some("bb".to_owned()),
            detail: "provider=sample-hmac server=https://attestation.example.invalid/v1/verify verdict=verified reason_code=sample_token_verified strong_integrity=false verified_at_unix_ms=1700000000000 application_id=com.test.app build_id=test-build output_sha256=bb"
                .to_owned(),
        };
        assert!(selected
            .promote_executor_stage(S::Attestation, &evidence)
            .is_ok());
        assert!(selected.stages().iter().any(|s| s.stage == S::Attestation
            && s.integration == StageIntegration::ProductionIntegrated));

        let mut unselected = ProductionBuildContext {
            input: "input.apk".into(),
            output: "out.apk".into(),
            input_sha256: "fixture".into(),
            dex_count: 1,
            profile: ProtectionProfile::Standard,
            requested_profile: "standard".to_owned(),
            policy: EffectiveProductionPolicy::resolve(
                ProtectionProfile::Standard,
                &ProductionOverrides::default(),
            )
            .unwrap_or_else(|_| unreachable!()),
            stages: ProductionBuildContext::stage_graph(ProtectionProfile::Standard, true, true),
            selectors: crate::DexSelectorPolicy::default(),
        };
        assert!(unselected
            .promote_executor_stage(S::Attestation, &evidence)
            .is_err());
    }

    #[test]
    fn missing_mandatory_stages_fail_closed() {
        // Without verified readiness evidence, Inspect and Configure are
        // Required but hard-mapped to ReadOnlyPlanning, so no profile can
        // reach readiness (PROTECT_DESIGN.md §3.1). The promotion rule on
        // `ReadinessEvidence` (`verify_readiness_inputs` +
        // `promote_inspect_configure`) is the only path that moves them to
        // `ProductionIntegrated`; see
        // `crates/shield-core/tests/readiness_promotion.rs` for the
        // per-profile promotion cases.
        for profile in [
            ProtectionProfile::Standard,
            ProtectionProfile::Hardened,
            ProtectionProfile::Maximum,
        ] {
            let ctx = ProductionBuildContext {
                input: "input.apk".into(),
                output: "out.apk".into(),
                input_sha256: "fixture".into(),
                dex_count: 1,
                profile,
                requested_profile: profile.as_str().to_owned(),
                policy: EffectiveProductionPolicy::resolve(
                    profile,
                    &ProductionOverrides::default(),
                )
                .unwrap_or_else(|_| unreachable!()),
                stages: ProductionBuildContext::stage_graph(profile, true, true),
                selectors: crate::DexSelectorPolicy::default(),
            };
            let missing = ctx.required_unintegrated();
            assert!(missing.contains(&S::DexTransform), "{profile:?}");
            assert!(missing.contains(&S::Inspect), "{profile:?}");
            assert!(missing.contains(&S::Configure), "{profile:?}");
            assert!(missing.contains(&S::Rebuild), "{profile:?}");
            assert!(ctx.ensure_ready().is_err(), "{profile:?}");
        }
    }
}
