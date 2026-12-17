//! Core orchestration contracts for Nexora Shield.
//!
//! Phase A adds immutable build planning, transactional APK packaging and
//! public/private build reports. DEX transformations start in Phase B.

#![forbid(unsafe_code)]

mod android_binary_xml;
mod android_jni;
mod android_resources;
mod android_runtime;
mod apk_compat;
mod attestation_executor;
mod attestation_flow;
mod catalog;
mod dex_preflight;
mod dex_selection;
mod dex_stage;
mod error;
mod executor;
mod input_snapshot;
mod integrated;
mod keystore_rewrap;
mod modules;
pub mod native_container;
mod obfuscation_inventory;
// The packer is wired into data-protection by the registered executor
// (round 4): `AndroidRuntimePlan::pack_transformed_dex` packs the
// transformed DEX units and `with_packed_dex_for_executor` attaches the
// delivery to the plan; staging packs the call-site-rewritten bytes.
pub mod packer;
mod pipeline;
mod plan;
mod policy;
mod production;
mod profile;
mod protection_result;
mod registered_executor;
mod report;
mod resource_rename;
mod runtime_smali;
mod selection_validation;
mod signing_cert;

use core::fmt;
use core::str::FromStr;

pub use android_binary_xml::{manifest_process_facts, ManifestProcessFacts};
pub use android_runtime::{
    foreign_native_libraries, plan_native_encryption, resolve_executor_runtime_selection,
    verify_foreign_libraries, AndroidAbi, AndroidRuntimePlan, AttestationWiring,
    CachedVerdictWiring, DiversitySeedEvidence, DiversitySeedSource, ForeignNativeLibrary,
    GuardKeySource, NativeContainerEvidence, NativeEncryptionPlan, NativeLibraryDecision,
    RuntimeDiversityEvidence, RuntimeStageEvidence, SmaliTools,
};
pub use attestation_executor::{
    verify_attestation_outcome, verify_strong_gate_outcome, AttestationCheckOutcome,
    AttestationCheckRequest, AttestationCheckVerdict, AttestationVerifier, NO_ATTESTATION_PROVIDER,
};
pub use attestation_flow::{
    system_attestation_clock, AttestationClock, AttestationFlowVerifier, BUILD_ATTESTATION_FEATURE,
    DEFAULT_ATTESTATION_PURPOSE,
};
pub use catalog::{
    catalog_compatibility_rules, catalog_module_for, catalog_responses, catalog_validation_modes,
    client_catalog, client_catalog_json, CatalogCompatibilityRule, CatalogDefaultResponses,
    CatalogInterval, CatalogModule, CatalogPreset, CatalogPresetModule, CatalogRequirements,
    CatalogResponse, CatalogValidationMode, ClientCatalog, CLIENT_CATALOG_SCHEMA_VERSION,
};
pub use dex_preflight::{DexPreflight, DexUnitPreflight, MAX_DEX_BYTES, MAX_TOTAL_DEX_BYTES};
pub use dex_selection::{DexSelectorPolicy, DexTransformOptions, MAX_DEX_SELECTOR_RULES};
pub use dex_stage::{
    DexTransformReport, DexTransformUnit, OpaqueBlobCounts, ReflectionAllowlistReport,
    ReflectionSiteReport, StagedDexResult, StagedDexUnit,
};
pub use error::{CoreError, Result};
pub use executor::{
    check_o1_eligibility, check_production_evidence, default_transform_config,
    execute_production_apk, FinalVerification, NativeBuild, NativeBuildEvidence,
    ProductionEvidence, ProductionExecutor, RebuildOutcome, StageEvidence, StageSelection,
    TransformedDex, UnregisteredProductionExecutor,
};
pub use integrated::{
    compile_for_executor, final_alignment, final_guard_for_abis, finish_production_apk,
    finish_production_apk_with_tools, packed_load_order, private_write, protect_integrated_apk,
    publish, signer_digest, signing_payloads, verify_library, verify_packed_dex_assets,
    verify_signature_schemes, IntegratedBuildResult, NativeBuild as IntegratedNativeBuild,
    NativeToolchain, Workspace,
};
pub use keystore_rewrap::{
    require_hardware_keystore_for, rewrapped_file_name, MarkerEvidenceError, RewrapBacking,
    RewrapError, RewrapEvidence, RewrapLoad, RewrapStore, HARDWARE_REQUIRED_NO_KEYSTORE_REASON,
    HARDWARE_REQUIRED_SOFTWARE_REASON, REWRAP_DIR_NAME, REWRAP_FILE_SUFFIX, REWRAP_GCM_IV_LEN,
    REWRAP_IMAGE_FILE, REWRAP_KEY_ALIAS, REWRAP_KEY_VERSION, REWRAP_MARKER_FILE,
};
pub use modules::{
    default_response_for, module_card, module_version, preset_card, preset_modules,
    resolve_modules, A1Outcome, A2Outcome, AssetSkipped, IntervalRequirement, MethodSkipped,
    ModuleApplication, ModuleCard, ModuleChoice, ModuleId, ModuleKind, ModuleNotApplied,
    ModuleRequirements, ModuleSelection, O3Outcome, O4Outcome, PresetCard, ResolvedModuleSelection,
    SelectionIssue, SelectionValidationContext, TransformModuleOutcome, V1Outcome, MODULE_REGISTRY,
    MODULE_VERSION, PRESET_BASES, PRESET_CARDS,
};
pub use native_container::{
    elf_dynamic_info, is_native_container_asset, is_native_container_bytes,
    is_sealed_native_container_bytes, is_system_library, native_container_asset_name,
    native_load_order, open_native_container, open_native_container_directory,
    pack_native_container, parse_native_container, parse_native_container_skeleton,
    suggest_classification, validate_selection_against, ElfDynamicInfo, NativeContainerDirectory,
    NativeContainerEntryInfo, NativeContainerError, NativeContainerSkeleton, NativeLibraryNode,
    NativeLibrarySealInput, NativeLibrarySelection, OpenedNativeLibrary, PackedNativeContainer,
    SuggestedClassification,
};
pub use nexora_shield_integrity::{AppliedModule, ModuleResponse, ValidationMode};
pub use obfuscation_inventory::{
    build_inventory_for_apk, inventory_rename_selection, ExclusionReason,
    ObfuscationExclusionSummary, ObfuscationInventory, ObfuscationInventorySummary,
    ObfuscationLevel, MAX_EXCLUSION_EXAMPLES,
};
pub use pipeline::{protect_apk, PipelineResult, PipelineStage, ProtectionRequest};
pub use plan::BuildPlan;
pub use policy::{EffectiveProductionPolicy, ProductionControl, ProductionOverrides};
pub use production::{
    protect_production_apk, protect_production_apk_with_overrides,
    protect_production_apk_with_selection, PlannedStage, ProductionBuildContext, ProductionStage,
    StageIntegration, StageRequirement,
};
pub use profile::{
    default_dex_layers, default_dex_layers_for_base, parse_user_profile, ProfileBase,
    ResolvedUserProfile, UserProfile,
};
pub use protection_result::{
    protection_result, protection_result_json, ProtectionResult, ProtectionResultApplied,
    ProtectionResultCounts, ProtectionResultModule, ProtectionResultNotApplied,
    ProtectionResultRequested, ProtectionResultRequestedModule, ProtectionResultWarning,
    PROTECTION_RESULT_SCHEMA_VERSION,
};
pub use registered_executor::{OrdinaryExecutorMaterial, OrdinaryProductionExecutor};
pub use report::{
    apk_inspection_json, applied_stage_names, build_production_evidence, derive_profile_evidence,
    write_report_atomic, PrivateBuildReport, ProductionEvidenceInput, ProductionStageEvidence,
    ProfileDegradation, ProfileEvidence, PublicBuildReport,
};
pub use resource_rename::{
    PlannedResourceRename, ResourceExclusionReason, ResourceExclusionSummary, ResourceRenamePlan,
};
pub use selection_validation::{
    parse_selection_request_json, validate_selection_json, validate_selection_request,
    CompatibilityRule, SelectionRequest, SelectionValidation, COMPATIBILITY_RULES,
    SELECTION_VALIDATION_SCHEMA_VERSION,
};
pub use signing_cert::{
    GeneratedKeystore, PlayCert, ResolvedSigningCert, SigningCertSource,
    GENERATED_KEYSTORE_PASSWORD_ENV, INPUT_SIGNATURE_WARNING, ROTATION_LINEAGE_NOTE,
    USER_KEYSTORE_PLAY_WARNING,
};

/// Current configuration schema supported by the foundation.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Protection profiles exposed by the public configuration contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtectionProfile {
    /// Baseline hardening with conservative runtime cost.
    Standard,
    /// Multi-layer hardening intended for production applications.
    Hardened,
    /// Selective maximum-strength hardening for high-value code paths.
    Maximum,
}

impl ProtectionProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Hardened => "hardened",
            Self::Maximum => "maximum",
        }
    }
}

impl fmt::Display for ProtectionProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Error returned when a profile name is not part of the stable contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseProtectionProfileError;

impl fmt::Display for ParseProtectionProfileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("unknown Nexora Shield protection profile")
    }
}

impl std::error::Error for ParseProtectionProfileError {}

impl FromStr for ProtectionProfile {
    type Err = ParseProtectionProfileError;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "standard" => Ok(Self::Standard),
            "hardened" => Ok(Self::Hardened),
            "maximum" => Ok(Self::Maximum),
            _ => Err(ParseProtectionProfileError),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ProtectionProfile, CONFIG_SCHEMA_VERSION};

    #[test]
    fn schema_starts_at_one() {
        assert_eq!(CONFIG_SCHEMA_VERSION, 1);
    }

    #[test]
    fn profiles_have_stable_names() {
        assert_eq!(ProtectionProfile::Standard.as_str(), "standard");
        assert_eq!(ProtectionProfile::Hardened.as_str(), "hardened");
        assert_eq!(ProtectionProfile::Maximum.as_str(), "maximum");
    }

    #[test]
    fn profile_parser_accepts_only_contract_values() {
        assert_eq!(
            "hardened".parse::<ProtectionProfile>(),
            Ok(ProtectionProfile::Hardened)
        );
        assert!("aggressive".parse::<ProtectionProfile>().is_err());
    }
}
