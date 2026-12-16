use crate::artifact::ArtifactIntegrity;
use crate::distributed::DistributionPlan;
use crate::error::{IntegrityError, Result};
use crate::graph::{IntegrityGraph, IntegrityNodeKind};
use crate::identity::{CertificateBinding, PackageBinding};
use crate::region::DexIntegrity;
use crate::response::{ModuleResponse, ResponsePolicy};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const INTEGRITY_MANIFEST_SCHEMA: u32 = 1;

/// Fase 1, plan addendum §8: how the protected app validates
/// itself. The mode is chosen by the user who protects the app
/// (not by the app's end user) and is recorded in `guard.v1`.
///
/// * `Local` — on-device checks only (guard.v1, integrity, RASP).
///   This is Shield's current behaviour and the default.
/// * `Mixed` — works offline with local checks; when the connection
///   returns, it verifies everything with the server, which blocks
///   the app immediately on manipulation. A cached verdict is
///   explicit opt-in with expiry (rule D4, unchanged).
/// * `Online` — only works with internet; no connection, no boot
///   (fail-closed); the server verifies signature, hashes and
///   package on every start.
///
/// Fase 1 has NO server (Fase 3): `Online` and `Mixed` only record
/// the mode and the client hooks here. Local behaviour does not
/// change. The crypto contract for a server-delivered root now
/// exists (`nexora_shield_crypto::sealed::wrap_delivered_root`,
/// `KeySchedule::from_delivered_root`, encrypted guard envelope in
/// `guard.rs`); the server transport/attestation that delivers it
/// is separate work, not implemented in this crate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationMode {
    #[default]
    Local,
    Mixed,
    Online,
}

impl ValidationMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Mixed => "mixed",
            Self::Online => "online",
        }
    }

    fn is_local(self) -> bool {
        self == Self::Local
    }
}

// Serde calls `skip_serializing_if` with a reference, so this
// takes `&ValidationMode` even though the enum is `Copy`.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn validation_mode_is_local(mode: &ValidationMode) -> bool {
    mode.is_local()
}

impl core::fmt::Display for ValidationMode {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::str::FromStr for ValidationMode {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "local" => Ok(Self::Local),
            "mixed" => Ok(Self::Mixed),
            "online" => Ok(Self::Online),
            _ => Err(format!(
                "unknown validation mode '{value}': expected 'local', 'mixed' or 'online'"
            )),
        }
    }
}

/// Fase 1, plan §2.5: one Fase 1 module recorded in `guard.v1`.
/// The manifest says exactly which modules (and which version of
/// each, and with which configured response) a protected APK
/// carries, so a failure can be traced to what the build applied.
/// The module id is the registry id (`o1`..`a2`, see
/// `shield-core::modules::ModuleId`); the version is the module
/// version (`MODULE_VERSION`, 1 for every module in this scaffold —
/// behaviour modules do not exist yet, only the record).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedModule {
    pub id: String,
    pub version: u32,
    pub response: ModuleResponse,
}

impl AppliedModule {
    #[must_use]
    pub const fn new(id: String, version: u32, response: ModuleResponse) -> Self {
        Self {
            id,
            version,
            response,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestTopology {
    #[default]
    Canonical,
    CertificateTree,
}
impl ManifestTopology {
    fn is_canonical(&self) -> bool {
        *self == Self::Canonical
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistributionConfig {
    pub seed: Vec<u8>,
    pub check_count: u32,
    pub redundancy: u8,
}

impl DistributionConfig {
    #[must_use]
    pub fn new(seed: impl Into<Vec<u8>>, check_count: u32, redundancy: u8) -> Self {
        Self {
            seed: seed.into(),
            check_count,
            redundancy,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityManifestInput {
    pub build_id: String,
    pub certificate: CertificateBinding,
    pub package: PackageBinding,
    pub dex_files: Vec<DexIntegrity>,
    pub artifacts: Vec<ArtifactIntegrity>,
    pub distribution: DistributionConfig,
    pub response_policy: ResponsePolicy,
    /// Fase 1 modules applied to this build, in id order (the
    /// builder sorts them). Empty means no Fase 1 module was
    /// selected: the pre-Fase-1 build.
    pub applied_modules: Vec<AppliedModule>,
    /// Fase 1 validation mode chosen for this build.
    pub validation_mode: ValidationMode,
    /// Fase 1 Grupo 2 (R3): basenames of the app's own native
    /// libraries — plaintext `lib/<abi>/*.so` entries plus the
    /// SONAMEs sealed in the native container. The runtime
    /// compares loaded `.so` mappings against this signed list;
    /// a loaded library outside it (and outside the system
    /// locations) is an injection. Empty for a pre-Grupo-2
    /// build, where the runtime falls back to the native
    /// artifacts' basenames.
    pub signed_libraries: Vec<String>,
    /// Fase 1 Grupo 3 (M1): watchdog tick interval in seconds
    /// (`m1-interval-seconds` in the profile). 0 means the
    /// runtime default (5 s). Signed like the rest of the
    /// manifest, so the interval cannot be stretched by
    /// editing guard.v1.
    pub watchdog_interval_seconds: u64,
    /// Fase 1 Grupo 3 (M2): code-region re-hash interval in
    /// seconds (`m2-interval-seconds` in the profile). 0
    /// means the runtime default (15 s). Signed like the
    /// rest of the manifest.
    pub region_interval_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityManifest {
    pub schema: u32,
    pub build_id: String,
    pub certificate: CertificateBinding,
    pub package: PackageBinding,
    pub dex_files: Vec<DexIntegrity>,
    pub artifacts: Vec<ArtifactIntegrity>,
    pub graph: IntegrityGraph,
    #[serde(default, skip_serializing_if = "ManifestTopology::is_canonical")]
    pub topology: ManifestTopology,
    pub distribution: DistributionPlan,
    pub response_policy: ResponsePolicy,
    /// Fase 1, plan §2.5: the Fase 1 modules applied to this build,
    /// sorted by id, each with its module version and configured
    /// response. Empty for a pre-Fase-1 build. Pedro decided the
    /// guard is encrypted, not signed plaintext: this manifest
    /// (digests, sizes, policy, module list, entry names) now ships
    /// inside the AEAD-sealed envelope
    /// (`SignedApkGuard::sign_encrypted`) under an opaque per-build
    /// filename, so a listing of the APK reveals none of it. The
    /// signed-plaintext form remains only to open already-shipped
    /// builds, gated by `GuardEnvelopePolicy`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_modules: Vec<AppliedModule>,
    /// Fase 1, plan addendum §8: the validation mode chosen for
    /// this build. `Local` (the default) serializes away, so a
    /// pre-Fase-1 manifest parses unchanged.
    #[serde(default, skip_serializing_if = "validation_mode_is_local")]
    pub validation_mode: ValidationMode,
    /// Fase 1 Grupo 2 (R3): the signed native-library basenames
    /// (see `IntegrityManifestInput::signed_libraries`), sorted,
    /// without duplicates. Empty serializes away, so a
    /// pre-Grupo-2 manifest parses unchanged and a build that
    /// records no libraries keeps the old shape.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signed_libraries: Vec<String>,
    /// Fase 1 Grupo 3 (M1): watchdog tick interval in seconds
    /// (see `IntegrityManifestInput::watchdog_interval_seconds`).
    /// 0 (the default) serializes away, so a pre-Grupo-3
    /// manifest parses unchanged and means the runtime default.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub watchdog_interval_seconds: u64,
    /// Fase 1 Grupo 3 (M2): code-region re-hash interval in
    /// seconds (see
    /// `IntegrityManifestInput::region_interval_seconds`).
    /// 0 serializes away, so older manifests parse unchanged.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub region_interval_seconds: u64,
}

// serde's `skip_serializing_if` passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

impl IntegrityManifest {
    pub fn build(mut input: IntegrityManifestInput) -> Result<Self> {
        if input.build_id.trim().is_empty() || input.build_id.as_bytes().contains(&0) {
            return Err(IntegrityError::InvalidManifest(
                "build_id must be non-empty and contain no NUL".into(),
            ));
        }

        input
            .dex_files
            .sort_by(|left, right| left.name.cmp(&right.name));
        input
            .artifacts
            .sort_by(|left, right| left.path.cmp(&right.path));
        validate_unique_inputs(&input.dex_files, &input.artifacts)?;
        input
            .applied_modules
            .sort_by(|left, right| left.id.cmp(&right.id));
        validate_applied_modules(&input.applied_modules)?;
        input.signed_libraries.sort();
        input.signed_libraries.dedup();
        validate_signed_libraries(&input.signed_libraries)?;

        let graph = IntegrityGraph::build(
            &input.certificate,
            &input.package,
            &input.dex_files,
            &input.artifacts,
        )?;
        let distribution = DistributionPlan::compile(
            &graph,
            &input.distribution.seed,
            input.distribution.check_count,
            input.distribution.redundancy,
        )?;

        let manifest = Self {
            schema: INTEGRITY_MANIFEST_SCHEMA,
            build_id: input.build_id,
            certificate: input.certificate,
            package: input.package,
            dex_files: input.dex_files,
            artifacts: input.artifacts,
            graph,
            topology: ManifestTopology::Canonical,
            distribution,
            response_policy: input.response_policy,
            applied_modules: input.applied_modules,
            validation_mode: input.validation_mode,
            signed_libraries: input.signed_libraries,
            watchdog_interval_seconds: input.watchdog_interval_seconds,
            region_interval_seconds: input.region_interval_seconds,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != INTEGRITY_MANIFEST_SCHEMA {
            return Err(IntegrityError::InvalidManifest(format!(
                "unsupported schema {}",
                self.schema
            )));
        }
        if self.build_id.trim().is_empty() || self.build_id.as_bytes().contains(&0) {
            return Err(IntegrityError::InvalidManifest(
                "build_id must be non-empty and contain no NUL".into(),
            ));
        }
        validate_unique_inputs(&self.dex_files, &self.artifacts)?;
        validate_applied_modules(&self.applied_modules)?;
        validate_signed_libraries(&self.signed_libraries)?;

        let rebuilt = IntegrityGraph::build(
            &self.certificate,
            &self.package,
            &self.dex_files,
            &self.artifacts,
        )?;
        if rebuilt.nodes != self.graph.nodes
            || (self.topology == ManifestTopology::Canonical && rebuilt != self.graph)
        {
            return Err(IntegrityError::InvalidManifest(
                "integrity graph does not match manifest bindings/artifacts".into(),
            ));
        }
        self.graph.validate()?;
        if self.topology == ManifestTopology::CertificateTree {
            validate_tree(&self.graph)?;
        }
        self.distribution.validate(&self.graph)?;
        Ok(())
    }

    /// Replace only the topology; every identity/artifact node remains independently reconstructed.
    /// Every node must remain reachable from the certificate, with one parent and the package first.
    pub fn with_certificate_tree(
        mut self,
        graph: IntegrityGraph,
        distribution: &DistributionConfig,
    ) -> Result<Self> {
        self.validate()?;
        self.graph = graph;
        self.topology = ManifestTopology::CertificateTree;
        self.distribution = DistributionPlan::compile(
            &self.graph,
            &distribution.seed,
            distribution.check_count,
            distribution.redundancy,
        )?;
        self.validate()?;
        Ok(self)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        self.validate()?;
        serde_json::to_string_pretty(self).map_err(Into::into)
    }

    pub fn from_json(value: &str) -> Result<Self> {
        let manifest: Self = serde_json::from_str(value)?;
        manifest.validate()?;
        Ok(manifest)
    }
}

fn validate_tree(graph: &IntegrityGraph) -> Result<()> {
    let certificate = graph
        .nodes
        .iter()
        .find(|n| n.kind == IntegrityNodeKind::Certificate)
        .ok_or_else(|| IntegrityError::InvalidGraph("missing tree certificate".into()))?;
    let package = graph
        .nodes
        .iter()
        .find(|n| n.kind == IntegrityNodeKind::Package)
        .ok_or_else(|| IntegrityError::InvalidGraph("missing tree package".into()))?;
    if graph.edges.len() + 1 != graph.nodes.len()
        || !graph
            .edges
            .iter()
            .any(|e| e.from == certificate.id && e.to == package.id)
        || graph
            .edges
            .iter()
            .filter(|e| e.from == certificate.id)
            .count()
            != 1
    {
        return Err(IntegrityError::InvalidGraph(
            "invalid certificate tree topology".into(),
        ));
    }
    Ok(())
}

fn validate_applied_modules(modules: &[AppliedModule]) -> Result<()> {
    let mut seen = BTreeSet::new();
    for module in modules {
        if module.id.trim().is_empty() {
            return Err(IntegrityError::InvalidManifest(
                "applied module id must be non-empty".into(),
            ));
        }
        if module.version == 0 {
            return Err(IntegrityError::InvalidManifest(format!(
                "applied module '{}' has version 0",
                module.id
            )));
        }
        if !seen.insert(module.id.as_str()) {
            return Err(IntegrityError::InvalidManifest(format!(
                "duplicate applied module '{}'",
                module.id
            )));
        }
    }
    Ok(())
}

fn validate_signed_libraries(libraries: &[String]) -> Result<()> {
    let mut seen = BTreeSet::new();
    for library in libraries {
        if library.trim().is_empty()
            || library.contains('/')
            || library.contains('\\')
            || library.as_bytes().contains(&0)
        {
            return Err(IntegrityError::InvalidManifest(format!(
                "signed library '{library}' is not a plain basename"
            )));
        }
        if !seen.insert(library.as_str()) {
            return Err(IntegrityError::InvalidManifest(format!(
                "duplicate signed library '{library}'"
            )));
        }
    }
    Ok(())
}

fn validate_unique_inputs(
    dex_files: &[DexIntegrity],
    artifacts: &[ArtifactIntegrity],
) -> Result<()> {
    let dex_names = dex_files
        .iter()
        .map(|dex| dex.name.as_str())
        .collect::<BTreeSet<_>>();
    if dex_names.len() != dex_files.len() {
        return Err(IntegrityError::InvalidManifest(
            "duplicate DEX names in integrity manifest".into(),
        ));
    }
    let artifact_paths = artifacts
        .iter()
        .map(|artifact| artifact.path.as_str())
        .collect::<BTreeSet<_>>();
    if artifact_paths.len() != artifacts.len() {
        return Err(IntegrityError::InvalidManifest(
            "duplicate artifact paths in integrity manifest".into(),
        ));
    }
    Ok(())
}
