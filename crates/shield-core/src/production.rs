//! Phase O.1 typed production stage contract (planning only).
//! No stage is reported as executed without final-artifact evidence.

use crate::{
    CoreError, DexPreflight, DexSelectorPolicy, EffectiveProductionPolicy, PipelineResult,
    ProductionControl, ProductionOverrides, ProtectionProfile, ProtectionRequest, Result,
};
use nexora_shield_package::verify_apk_structure;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageRequirement {
    Required,
    WhenSelected,
    Disabled,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    policy: EffectiveProductionPolicy,
    selectors: DexSelectorPolicy,
    stages: Vec<PlannedStage>,
}

/// Public production entry point. It can NEVER silently fall back to Phase A
/// ZIP normalization when mandatory protection controls are unavailable.
///
/// # Errors
///
/// Returns a fail-closed error until the entire release production path is
/// implemented and verified. No output or reports are published on failure.
pub fn protect_production_apk(request: &ProtectionRequest) -> Result<PipelineResult> {
    protect_production_apk_with_overrides(request, &ProductionOverrides::default())
}

/// Production entry point with explicit policy overrides; always fail-closed
/// until every required stage has final-artifact evidence.
///
/// # Errors
///
/// Rejects unsafe configuration and unavailable production integrations.
pub fn protect_production_apk_with_overrides(
    request: &ProtectionRequest,
    overrides: &ProductionOverrides,
) -> Result<PipelineResult> {
    protect_production_apk_with_selection(request, overrides, &DexSelectorPolicy::default())
}

/// Shared immutable selector-aware preflight used by production calls and CLI.
/// This does not authorize output creation until downstream controls exist.
///
/// # Errors
///
/// Returns an error for invalid inputs/selection or missing production stages.
pub fn protect_production_apk_with_selection(
    request: &ProtectionRequest,
    overrides: &ProductionOverrides,
    selectors: &DexSelectorPolicy,
) -> Result<PipelineResult> {
    let plan = ProductionBuildContext::prepare_with_selection(request, overrides, selectors)?;
    let _ = plan.inspect_dex()?;
    plan.ensure_ready()?;
    // Even if the stage-status graph is mistakenly marked complete in future,
    // no output may be published until the actual executor is implemented.
    Err(CoreError::InvalidRequest(
        "production executor is not yet integrated: no protected APK was created".into(),
    ))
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
        if request.allow_unsigned && request.signing.is_some() {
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
        if request.signing.is_none() && !request.allow_unsigned {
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
            policy,
            selectors: selectors.clone(),
            stages: Self::stage_graph_for_policy(policy, request.align, request.signing.is_some()),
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
    use super::{ProductionBuildContext, ProductionStage as S, StageRequirement as R};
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
