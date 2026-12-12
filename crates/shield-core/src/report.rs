use crate::android_runtime::{DiversitySeedEvidence, RuntimeStageEvidence};
use crate::dex_stage::StagedDexResult;
use crate::pipeline::{PipelineResult, PipelineStage};
use crate::production::{ProductionStage, StageIntegration, StageRequirement};
use nexora_shield_package::ApkInspection;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicBuildReport {
    pub build_id: String,
    pub schema_version: u32,
    pub profile: String,
    pub input_sha256: String,
    pub output_sha256: String,
    pub input_size: u64,
    pub output_size: u64,
    pub entry_count: usize,
    pub dex_count: usize,
    pub manifest_format: String,
    pub aligned: bool,
    pub signed: bool,
    pub stripped_signature_entries: usize,
    pub stages: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateBuildReport {
    pub build_id: String,
    pub input_path: String,
    pub output_path: String,
    pub created_unix_ms: u128,
    pub dex_files: Vec<String>,
    pub stripped_signature_entries: Vec<String>,
    pub stages: Vec<String>,
}

impl PublicBuildReport {
    #[must_use]
    pub fn from_pipeline(result: &PipelineResult) -> Self {
        Self {
            build_id: result.plan.build_id.clone(),
            schema_version: result.plan.schema_version,
            profile: result.plan.profile.to_string(),
            input_sha256: result.input_inspection.sha256.clone(),
            output_sha256: result.output_inspection.sha256.clone(),
            input_size: result.input_inspection.file_size,
            output_size: result.output_inspection.file_size,
            entry_count: result.output_inspection.entry_count,
            dex_count: result.output_inspection.dex_files.len(),
            manifest_format: result.output_inspection.manifest.format.as_str().to_owned(),
            aligned: result.aligned,
            signed: result.signed,
            stripped_signature_entries: result.normalization.stripped_signature_entries.len(),
            stages: stage_names(&result.stages),
        }
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\n",
                "  \"build_id\": \"{}\",\n",
                "  \"schema_version\": {},\n",
                "  \"profile\": \"{}\",\n",
                "  \"input_sha256\": \"{}\",\n",
                "  \"output_sha256\": \"{}\",\n",
                "  \"input_size\": {},\n",
                "  \"output_size\": {},\n",
                "  \"entry_count\": {},\n",
                "  \"dex_count\": {},\n",
                "  \"manifest_format\": \"{}\",\n",
                "  \"aligned\": {},\n",
                "  \"signed\": {},\n",
                "  \"stripped_signature_entries\": {},\n",
                "  \"protection_scope\": \"phase-a-packaging-only\",\n",
                "  \"production_protected\": false,\n",
                "  \"stages\": {}\n",
                "}}\n"
            ),
            json_escape(&self.build_id),
            self.schema_version,
            json_escape(&self.profile),
            json_escape(&self.input_sha256),
            json_escape(&self.output_sha256),
            self.input_size,
            self.output_size,
            self.entry_count,
            self.dex_count,
            json_escape(&self.manifest_format),
            self.aligned,
            self.signed,
            self.stripped_signature_entries,
            json_string_array(&self.stages)
        )
    }
}

impl PrivateBuildReport {
    #[must_use]
    pub fn from_pipeline(result: &PipelineResult) -> Self {
        Self {
            build_id: result.plan.build_id.clone(),
            input_path: result.plan.input.display().to_string(),
            output_path: result.plan.output.display().to_string(),
            created_unix_ms: result.plan.created_unix_ms,
            dex_files: result
                .output_inspection
                .dex_files
                .iter()
                .map(|dex| dex.name.clone())
                .collect(),
            stripped_signature_entries: result.normalization.stripped_signature_entries.clone(),
            stages: stage_names(&result.stages),
        }
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\n",
                "  \"build_id\": \"{}\",\n",
                "  \"input_path\": \"{}\",\n",
                "  \"output_path\": \"{}\",\n",
                "  \"created_unix_ms\": {},\n",
                "  \"dex_files\": {},\n",
                "  \"stripped_signature_entries\": {},\n",
                "  \"protection_scope\": \"phase-a-packaging-only\",\n",
                "  \"production_protected\": false,\n",
                "  \"stages\": {}\n",
                "}}\n"
            ),
            json_escape(&self.build_id),
            json_escape(&self.input_path),
            json_escape(&self.output_path),
            self.created_unix_ms,
            json_string_array(&self.dex_files),
            json_string_array(&self.stripped_signature_entries),
            json_string_array(&self.stages)
        )
    }
}

#[must_use]
pub fn apk_inspection_json(inspection: &ApkInspection) -> String {
    let dex_names = inspection
        .dex_files
        .iter()
        .map(|dex| dex.name.clone())
        .collect::<Vec<_>>();
    let manifest_sha = inspection.manifest.content_sha256.as_ref().map_or_else(
        || "null".to_owned(),
        |value| format!("\"{}\"", json_escape(value)),
    );

    format!(
        concat!(
            "{{\n",
            "  \"sha256\": \"{}\",\n",
            "  \"file_size\": {},\n",
            "  \"entry_count\": {},\n",
            "  \"manifest\": {{\n",
            "    \"format\": \"{}\",\n",
            "    \"compression_method\": {},\n",
            "    \"compressed_size\": {},\n",
            "    \"uncompressed_size\": {},\n",
            "    \"crc32\": {},\n",
            "    \"content_sha256\": {}\n",
            "  }},\n",
            "  \"dex_files\": {},\n",
            "  \"dex_sequence_contiguous\": {},\n",
            "  \"legacy_signature_entries\": {}\n",
            "}}\n"
        ),
        json_escape(&inspection.sha256),
        inspection.file_size,
        inspection.entry_count,
        inspection.manifest.format.as_str(),
        inspection.manifest.compression_method,
        inspection.manifest.compressed_size,
        inspection.manifest.uncompressed_size,
        inspection.manifest.crc32,
        manifest_sha,
        json_string_array(&dex_names),
        inspection.dex_sequence_contiguous,
        json_string_array(&inspection.legacy_signature_entries)
    )
}

/// Writes a report through a temporary sibling before replacing the destination.
///
/// # Errors
///
/// Returns an I/O error when directories/files cannot be created, flushed,
/// removed, or atomically renamed.
pub fn write_report_atomic(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let temporary = path.with_extension("nexora-shield.tmp");
    {
        let mut file = fs::File::create(&temporary)?;
        file.write_all(content.as_bytes())?;
        file.flush()?;
        file.sync_all()?;
    }

    if path.exists() {
        fs::remove_file(path)?;
    }
    fs::rename(temporary, path)?;
    Ok(())
}

/// One production stage with its requirement, its integration, and the
/// evidence that verified it against the final artifact.
///
/// This is the per-stage field the Phase A report shape cannot express:
/// a flat stage-name list cannot say "this stage ran and verified"
/// versus "this stage was only planned". `evidence` names what verified
/// the stage (a hash, a count, or a check name); a Required stage with
/// no evidence is not verified, and the production builder refuses to
/// emit a report for it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProductionStageEvidence {
    pub stage: String,
    pub requirement: String,
    pub integration: String,
    pub evidence: Option<String>,
}

impl ProductionStageEvidence {
    #[must_use]
    pub fn new(
        stage: ProductionStage,
        requirement: StageRequirement,
        integration: StageIntegration,
        evidence: Option<String>,
    ) -> Self {
        Self {
            stage: stage.as_str().to_owned(),
            requirement: requirement_label(requirement).to_owned(),
            integration: integration_label(integration).to_owned(),
            evidence,
        }
    }

    /// Build from plain strings — the mapping the executor's own stage
    /// evidence uses (`stage` / `requirement` / `integration` /
    /// `detail` as the evidence text).
    #[must_use]
    pub fn from_strings(
        stage: String,
        requirement: String,
        integration: String,
        evidence: Option<String>,
    ) -> Self {
        Self {
            stage,
            requirement,
            integration,
            evidence,
        }
    }
}

/// One profile deviation: a stage the requested profile asked for that
/// ran differently — or did not run at all — with the exact reason the
/// guard or stage recorded. The reason is copied verbatim from the
/// record that decided it (`StagedDexResult::rename_disabled_reason`,
/// `StagedDexResult::flow_disabled_reason`, or the stage's own
/// decision); it is never paraphrased, so the evidence names the same
/// reason the run itself saw.
///
/// A degradation entry does NOT mean the stage is absent from
/// `applied_stages`: a stage can run partially (for example
/// `dex-transform` without renaming) and still be applied, with the
/// deviation recorded here. A stage that did not run at all is absent
/// from `applied_stages` instead.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProfileDegradation {
    /// Stage name (`ProductionStage::as_str()`).
    pub stage: String,
    /// Exact reason the stage degraded, as recorded by the guard.
    pub reason: String,
}

impl ProfileDegradation {
    #[must_use]
    pub fn new(stage: &str, reason: &str) -> Self {
        Self {
            stage: stage.to_owned(),
            reason: reason.to_owned(),
        }
    }
}

/// What a profile asked for versus what the build actually applied.
///
/// `requested_profile` is the profile as asked for — the profile name
/// today, the YAML profile name (or content label) once user profiles
/// land. `applied_profile` is the profile the run executed under.
/// `applied_stages` lists ONLY the stages that actually ran and
/// verified against the final artifact — never a stage that was
/// planned but did not run. `degradations` explains every difference
/// between the two; `additions` lists stages that ran although the
/// requested profile did not ask for them (for example a dependency
/// auto-included by the executor), with the reason for each.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProfileEvidence {
    pub requested_profile: String,
    pub applied_profile: String,
    pub applied_stages: Vec<String>,
    pub degradations: Vec<ProfileDegradation>,
    pub additions: Vec<ProfileDegradation>,
}

/// Names of the stages that actually ran and verified, in graph order.
///
/// The summary evidence (the public report) must list only these: a
/// stage whose integration is anything other than
/// `"production-integrated"` was planned but did not run, and must
/// never appear in the summary's stage list.
#[must_use]
pub fn applied_stage_names(stages: &[ProductionStageEvidence]) -> Vec<String> {
    stages
        .iter()
        .filter(|stage| stage.integration == "production-integrated")
        .map(|stage| stage.stage.clone())
        .collect()
}

/// Derive the profile evidence for a build from the records the run
/// already produced. No reason is invented: every degradation comes
/// from a record the run itself wrote.
///
/// * the DEX rename guard (`dex.rename_disabled_reason`) — the round-4
///   rename guard reason, elevated here to a profile contract: the
///   `dex-transform` stage ran without renaming, with the guard's
///   exact reason;
/// * the flow/string layers (`dex.flow_disabled_reason`) — the
///   `dex-transform` stage ran without the flow and string layers,
///   with the exact reason (today: no provisioned diversity seed).
///   The layers live in the DEX staging step, so the degradation is
///   attributed to `dex-transform`, the stage that recorded it;
/// * the string layer alone (`dex.strings_layer_disabled_reason`,
///   round 11 Fase 1 Grupo 1, O1) — the stage ran without encoding
///   strings, with the exact reason (O1 not selected, the layer off
///   by profile, no provisioned seed, or the DEX lacking the
///   inline-decoder prerequisites). Its own degradation, so a
///   selected-but-unapplied O1 stays visible instead of hiding
///   behind the flow reason;
/// * a `when-selected` stage whose control is enabled in the frozen
///   policy (`executed_controls`) but which has no verified evidence
///   against the final artifact. Today this branch is unreachable in
///   a built document — the orchestrator fails the run closed first
///   when an enabled stage does not verify — but if that ever
///   changes, the evidence records the gap instead of staying silent.
///
/// Stages the requested profile simply did not select (control
/// disabled, requirement `when-selected` or `disabled`) are NOT
/// degradations: they were never asked for, so their absence from
/// `applied_stages` needs no reason. `additions` is supplied by the
/// caller: stages the executor added on its own, with the reason for
/// each (round 8, R5: the native runtime library, installed in every
/// run of this round although the profile may not have asked for
/// native-shield, vm-shield or rasp).
#[must_use]
pub fn derive_profile_evidence(
    requested_profile: &str,
    applied_profile: &str,
    stages: &[ProductionStageEvidence],
    executed_controls: &BTreeMap<String, bool>,
    dex: &StagedDexResult,
    additions: Vec<ProfileDegradation>,
) -> ProfileEvidence {
    let mut degradations = Vec::new();
    if let Some(reason) = &dex.rename_disabled_reason {
        degradations.push(ProfileDegradation::new("dex-transform", reason));
    }
    if let Some(reason) = &dex.flow_disabled_reason {
        degradations.push(ProfileDegradation::new("dex-transform", reason));
    }
    // Round 11 Fase 1, Grupo 1 (O1): the string layer has its own
    // degradation — O1 not selected, the layer off by profile, no
    // provisioned seed, or the DEX lacking the inline-decoder
    // prerequisites. A selected-but-unapplied O1 stays visible
    // here instead of hiding behind the flow reason.
    if let Some(reason) = &dex.strings_layer_disabled_reason {
        degradations.push(ProfileDegradation::new("dex-transform", reason));
    }
    for stage in stages {
        if stage.requirement == "when-selected"
            && executed_controls
                .get(&stage.stage)
                .copied()
                .unwrap_or(false)
            && stage.integration != "production-integrated"
        {
            degradations.push(ProfileDegradation::new(
                &stage.stage,
                "control enabled in the requested profile but the stage has no verified evidence against the final artifact",
            ));
        }
    }
    ProfileEvidence {
        requested_profile: requested_profile.to_owned(),
        applied_profile: applied_profile.to_owned(),
        applied_stages: applied_stage_names(stages),
        degradations,
        additions,
    }
}
const fn requirement_label(requirement: StageRequirement) -> &'static str {
    match requirement {
        StageRequirement::Required => "required",
        StageRequirement::WhenSelected => "when-selected",
        StageRequirement::Disabled => "disabled",
    }
}

/// Canonical label for a stage integration (see `requirement_label`).
const fn integration_label(integration: StageIntegration) -> &'static str {
    match integration {
        StageIntegration::ReadOnlyPlanning => "read-only-planning",
        StageIntegration::DiagnosticOnly => "diagnostic-only",
        StageIntegration::NotIntegrated => "not-integrated",
        StageIntegration::ProductionIntegrated => "production-integrated",
    }
}

/// Inputs to the production evidence builder. Every value here is
/// measured against the final signed APK, never against a staging
/// artifact.
#[derive(Debug)]
pub struct ProductionEvidenceInput<'a> {
    pub build_id: &'a str,
    pub application_id: &'a str,
    pub profile: &'a str,
    pub input: &'a ApkInspection,
    pub output: &'a ApkInspection,
    pub stages: Vec<ProductionStageEvidence>,
    pub executed_controls: BTreeMap<String, bool>,
    pub dex: &'a StagedDexResult,
    pub runtime: &'a RuntimeStageEvidence,
    pub native_source_sha256: &'a str,
    pub native_libraries: &'a BTreeMap<String, String>,
    pub tool_versions: &'a BTreeMap<String, String>,
    pub diversity: DiversitySeedEvidence,
    pub signer_sha256: &'a str,
    pub graph_checks_verified: usize,
    pub rasp_mode: &'a str,
    pub host_rasp_policy_verified: bool,
    pub aligned: bool,
    pub signed: bool,
    /// The profile name as asked for (round 8, R5): the YAML file's
    /// base name, or `None` when the run came from a named `--profile`
    /// (then the requested profile is `profile`).
    pub requested_profile: Option<&'a str>,
    /// Stages that ran although the requested profile did not ask for
    /// them, with the reason for each (round 8, R5: the native runtime
    /// library, installed in every run of this round).
    pub additions: &'a [ProfileDegradation],
    /// The honest per-module application record for this build
    /// (round 11 Fase 1, Grupo 1): what actually applied and what
    /// did not, with the exact reason each one did not. The
    /// orchestrator derives it from the resolved selection and
    /// the staged DEX result; the evidence carries it so the
    /// report says what ran, not only what was selected.
    pub modules: &'a crate::ModuleApplication,
}

/// The attestation record for the rich evidence document (round 9,
/// R10): the verified stage's own detail — provider, server, verdict,
/// reason, time and final APK hash — when attestation ran and
/// verified; `"disabled"` when it was not selected. The evidence
/// lists only what ran: an unselected control is not a claim, and a
/// selected-but-unverified attestation can never reach this document
/// (the orchestrator fails the run closed first).
fn attestation_record(stages: &[ProductionStageEvidence]) -> String {
    stages
        .iter()
        .find(|stage| stage.stage == "attestation" && stage.integration == "production-integrated")
        .and_then(|stage| stage.evidence.clone())
        .unwrap_or_else(|| "disabled".to_owned())
}

/// Required stages without verified final-artifact evidence.
fn missing_required_evidence(stages: &[ProductionStageEvidence]) -> Vec<String> {
    stages
        .iter()
        .filter(|stage| {
            stage.requirement == "required"
                && (stage.integration != "production-integrated" || stage.evidence.is_none())
        })
        .map(|stage| stage.stage.clone())
        .collect()
}

/// Build the production evidence document (scope `"production"`).
///
/// The document is bound to the final APK hash: `output_sha256` is the
/// published APK's hash, and every Required stage carries evidence
/// verified against that artifact. `production_protected` is `true`
/// ONLY when every Required stage verified — the builder refuses to
/// emit a production-scope document otherwise, naming the missing
/// stages, instead of emitting a report that claims protection it did
/// not verify. `release_decision` is always `"no-go"`: the release gate
/// is a release-process decision outside this round, and no code here
/// may write `"go"`.
///
/// The document is emitted ONLY on success, atomically with the APK:
/// the caller writes it after the APK is published and verified (or
/// publishes both together through the grouped publication), and a
/// failed run writes no evidence at all. A consumer must treat a
/// missing `production_protected` as `false`. A build that fails
/// closed before protecting (invalid profile, ineligible input, any
/// stage without verified evidence) produces NO success document:
/// this builder returns the error instead of bytes, so there is never
/// a `production_protected: true` document for a build that did not
/// happen.
///
/// The document records the profile faithfully: `requested_profile`
/// (the YAML file's base name when the run came from a profile file,
/// otherwise the frozen named profile) and `applied_profile` (the
/// profile the run executed under), `applied_stages` (only the stages
/// that actually ran and verified), and `degradations` / `additions`
/// (see `derive_profile_evidence`). The summary (public report) is
/// built from the same pieces by `build_rich_evidence`, so the two
/// documents can never disagree about what was applied.
///
/// # Errors
/// Rejects an incomplete stage list (a Required stage without verified
/// evidence) and any encoding failure.
pub fn build_production_evidence(input: &ProductionEvidenceInput) -> crate::Result<Vec<u8>> {
    let missing = missing_required_evidence(&input.stages);
    if !missing.is_empty() {
        return Err(crate::CoreError::InvalidRequest(format!(
            "production evidence requires every Required stage verified; missing: {}",
            missing.join(", ")
        )));
    }
    // Profile fidelity, derived from the records this run produced
    // (see `derive_profile_evidence`). The requested profile is the
    // YAML file's base name when the run came from a profile file,
    // otherwise the frozen named profile; the additions are the stages
    // the executor added on its own, with the reason for each.
    let profile_evidence = derive_profile_evidence(
        input.requested_profile.unwrap_or(input.profile),
        input.profile,
        &input.stages,
        &input.executed_controls,
        input.dex,
        input.additions.to_vec(),
    );
    // Grupo 6 (A1): inserted after the literal below — the
    // json! macro is at its recursion limit with the existing
    // keys, and the evidence must still carry the effective
    // validation mode and the A1 wiring record.
    let mut value = serde_json::json!({"schema_version":1,"build_id":input.build_id,"application_id":input.application_id,"profile":input.profile,
 "requested_profile":profile_evidence.requested_profile,"applied_profile":profile_evidence.applied_profile,
 "applied_stages":profile_evidence.applied_stages,"degradations":profile_evidence.degradations,"additions":profile_evidence.additions,
 "modules_applied":input.modules.applied,"modules_not_applied":input.modules.not_applied,"o4_assets":input.modules.o4,"o3_flow":input.modules.o3,"v1_virtualization":input.modules.v1,
 "protection_scope":"production","production_protected":true,"release_decision":"no-go",
 "input_sha256":input.input.sha256,"input_size":input.input.file_size,"output_sha256":input.output.sha256,"output_size":input.output.file_size,
 "entry_count":input.output.entry_count,"dex_count":input.output.dex_files.len(),
 "aligned":input.aligned,"signed":input.signed,"signer_sha256":input.signer_sha256,
 "graph_checks_verified":input.graph_checks_verified,"rasp_mode":input.rasp_mode,"host_rasp_policy_verified":input.host_rasp_policy_verified,
 "android_execution":"not-run","attestation":attestation_record(&input.stages),"executed_controls":input.executed_controls,"stages":input.stages,
 "dex":input.dex,"runtime":input.runtime,"native_source_sha256":input.native_source_sha256,"native_libraries":input.native_libraries,
 "tool_versions":input.tool_versions,"diversity":input.diversity,
 "source_commit":option_env!("NEXORA_SOURCE_COMMIT").unwrap_or("not-recorded")});
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "a1_attestation".to_owned(),
            serde_json::to_value(&input.modules.a1).map_err(|_| {
                crate::CoreError::InvalidRequest("production evidence encoding failed".into())
            })?,
        );
        object.insert(
            "a2_threat_report".to_owned(),
            serde_json::to_value(&input.modules.a2).map_err(|_| {
                crate::CoreError::InvalidRequest("production evidence encoding failed".into())
            })?,
        );
        object.insert(
            "validation_mode".to_owned(),
            serde_json::Value::String(input.modules.a1.validation_mode.clone()),
        );
    }
    serde_json::to_vec_pretty(&value)
        .map_err(|_| crate::CoreError::InvalidRequest("production evidence encoding failed".into()))
}

fn stage_names(stages: &[PipelineStage]) -> Vec<String> {
    stages
        .iter()
        .map(|stage| stage.as_str().to_owned())
        .collect()
}

fn json_string_array(values: &[String]) -> String {
    let body = values
        .iter()
        .map(|value| format!("\"{}\"", json_escape(value)))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{body}]")
}

fn json_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            character if character.is_control() => {
                let _ = write!(escaped, "\\u{:04x}", u32::from(character));
            }
            character => escaped.push(character),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::json_escape;
    use super::{
        build_production_evidence, missing_required_evidence, ProductionEvidenceInput,
        ProductionStageEvidence,
    };
    use crate::android_runtime::{DiversitySeedEvidence, RuntimeStageEvidence};
    use crate::dex_stage::{OpaqueBlobCounts, StagedDexResult};
    use crate::obfuscation_inventory::ObfuscationLevel;
    use crate::production::{ProductionStage, StageIntegration, StageRequirement};
    use nexora_shield_package::{
        ApkInspection, DexFileInspection, ManifestFormat, ManifestInspection,
    };
    use std::collections::BTreeMap;

    #[test]
    fn json_escape_covers_control_characters() {
        assert_eq!(json_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
    }

    fn stage(stage: ProductionStage, verified: bool) -> ProductionStageEvidence {
        ProductionStageEvidence::new(
            stage,
            StageRequirement::Required,
            if verified {
                StageIntegration::ProductionIntegrated
            } else {
                StageIntegration::NotIntegrated
            },
            if verified {
                Some("verified".to_owned())
            } else {
                None
            },
        )
    }

    fn test_inspection(sha256: &str) -> ApkInspection {
        ApkInspection {
            file_size: 42,
            sha256: sha256.to_owned(),
            entry_count: 3,
            manifest: ManifestInspection {
                format: ManifestFormat::BinaryXml,
                compression_method: 0,
                compressed_size: 1,
                uncompressed_size: 1,
                crc32: 0,
                content_sha256: None,
            },
            dex_files: vec![DexFileInspection {
                name: "classes.dex".to_owned(),
                index: 0,
                compressed_size: 1,
                uncompressed_size: 1,
                crc32: 0,
            }],
            dex_sequence_contiguous: true,
            legacy_signature_entries: Vec::new(),
        }
    }

    fn complete_input() -> ProductionEvidenceInput<'static> {
        // `input`/`output`/`dex`/`runtime` are owned by the helper so
        // the returned input borrows locals: leak them into statics
        // for the test only (the test binary never frees them anyway).
        let input = Box::leak(Box::new(test_inspection("aa")));
        let output = Box::leak(Box::new(test_inspection("bb")));
        let dex = Box::leak(Box::new(StagedDexResult {
            dex_units: 1,
            changed_dex_units: 1,
            skipped_cross_dex_rename_units: 0,
            source_files_removed: 0,
            debug_info_detached: 0,
            name_records: 1,
            verified_code_items: 1,
            flattened_methods: 0,
            strings_obfuscated: 0,
            rename_disabled_reason: None,
            flow_disabled_reason: None,
            rename_ran: false,
            strings_layer_ran: false,
            strings_layer_disabled_reason: None,

            o3: crate::modules::O3Outcome::default(),
            opaque_blobs_copied: OpaqueBlobCounts::default(),
            verifications_passed: vec!["dex-verified".to_owned()],
            output_sha256: "bb".to_owned(),
            // Round 6 per-DEX evidence: this fixture predates it.
            manifest_diff: Vec::new(),
            resource_diff: Vec::new(),
            arsc_allowlisted_classes: Vec::new(),
            units: Vec::new(),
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
        }));
        let runtime = Box::leak(Box::new(RuntimeStageEvidence {
            input_sha256: "aa".to_owned(),
            output_sha256: "bb".to_owned(),
            runtime_fingerprint: "fp".to_owned(),
            protected_strings: 0,
            protected_constants: 0,
            protected_resources: 0,
            asset_calls: 0,
            virtualized_methods: 0,
            dex_units: 1,
            packed_dex_units: 0,
            launcher_exempt_classes: Vec::new(),
            component_factory: false,
            component_factory_delegate: None,
            native_sha256: BTreeMap::new(),
            foreign_libraries: Vec::new(),
            native_containers: Vec::new(),
            diversity: None,
        }));
        let native_libraries = Box::leak(Box::new(BTreeMap::new()));
        let tool_versions = Box::leak(Box::new(BTreeMap::new()));
        let modules = Box::leak(Box::new(crate::ModuleApplication::default()));
        ProductionEvidenceInput {
            build_id: "test-build",
            application_id: "com.test.app",
            profile: "standard",
            input,
            output,
            stages: vec![
                stage(ProductionStage::DexTransform, true),
                stage(ProductionStage::DataProtection, true),
                stage(ProductionStage::VmShield, true),
                stage(ProductionStage::NativeShield, true),
                stage(ProductionStage::IntegrityGraph, true),
                stage(ProductionStage::RaspRuntime, true),
                stage(ProductionStage::Rebuild, true),
                stage(ProductionStage::Align, true),
                stage(ProductionStage::Sign, true),
                stage(ProductionStage::FinalVerify, true),
                stage(ProductionStage::Evidence, true),
            ],
            executed_controls: BTreeMap::new(),
            dex,
            runtime,
            native_source_sha256: "cc",
            native_libraries,
            tool_versions,
            diversity: DiversitySeedEvidence::skipped(),
            signer_sha256: "dd",
            graph_checks_verified: 2,
            rasp_mode: "monitor",
            host_rasp_policy_verified: true,
            aligned: true,
            signed: true,
            requested_profile: None,
            additions: &[],
            modules,
        }
    }

    #[test]
    fn missing_required_evidence_names_unverified_stages() {
        let stages = vec![
            stage(ProductionStage::DexTransform, true),
            stage(ProductionStage::NativeShield, false),
        ];
        let missing = missing_required_evidence(&stages);
        assert_eq!(missing, vec!["native-shield".to_owned()]);
        let optional = ProductionStageEvidence::new(
            ProductionStage::Diversity,
            StageRequirement::WhenSelected,
            StageIntegration::NotIntegrated,
            None,
        );
        assert_eq!(missing_required_evidence(&[optional]), Vec::<String>::new());
    }

    #[test]
    fn production_evidence_document_is_protected_and_no_go() -> crate::Result<()> {
        let input = complete_input();
        let bytes = build_production_evidence(&input)?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| crate::CoreError::InvalidRequest("evidence JSON invalid".into()))?;
        assert_eq!(value["protection_scope"], "production");
        assert_eq!(value["production_protected"], true);
        assert_eq!(value["release_decision"], "no-go");
        assert_eq!(value["input_sha256"], "aa");
        assert_eq!(value["output_sha256"], "bb");
        assert_eq!(value["diversity"]["seed_source"], "skipped");
        assert_eq!(value["attestation"], "disabled");
        assert_eq!(value["android_execution"], "not-run");
        Ok(())
    }

    #[test]
    fn attestation_record_carries_the_verified_stage_detail() -> crate::Result<()> {
        // Round 9 (R10): when the attestation stage ran and verified,
        // the rich document carries its detail (provider, server,
        // verdict, reason, time, final APK hash) instead of
        // "disabled" — and the stage joins `applied_stages`, so the
        // evidence lists attestation only when it was applied.
        let mut input = complete_input();
        input.stages.push(ProductionStageEvidence::new(
            ProductionStage::Attestation,
            StageRequirement::Required,
            StageIntegration::ProductionIntegrated,
            Some(
                "provider=sample-hmac server=https://attestation.example.invalid/v1/verify verdict=verified reason_code=sample_token_verified verified_at_unix_ms=1700000000000 application_id=com.test.app build_id=test-build output_sha256=bb"
                    .to_owned(),
            ),
        ));
        let bytes = build_production_evidence(&input)?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| crate::CoreError::InvalidRequest("evidence JSON invalid".into()))?;
        assert!(
            value["attestation"]
                .as_str()
                .is_some_and(|record| record.contains("provider=sample-hmac")
                    && record.contains("verdict=verified")),
            "attestation record must carry the verification: {}",
            value["attestation"]
        );
        assert!(
            value["applied_stages"]
                .as_array()
                .is_some_and(|stages| stages.iter().any(|stage| stage == "attestation")),
            "applied stages must list attestation when it ran"
        );
        Ok(())
    }

    #[test]
    fn production_evidence_refuses_incomplete_required_stages() {
        let mut input = complete_input();
        input.stages = vec![
            stage(ProductionStage::DexTransform, true),
            stage(ProductionStage::NativeShield, false),
        ];
        assert!(
            matches!(build_production_evidence(&input), Err(error) if error.to_string().contains("native-shield"))
        );
    }
}
