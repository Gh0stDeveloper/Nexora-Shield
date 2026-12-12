//! Fase 2 Grupo 3 — the client-readable protection result:
//! what was asked for, what actually applied, what did not
//! and why, as one versioned JSON document.
//!
//! This is the document the Fase 3 server returns next to the
//! protected APK and the Fase 4 client app renders. The client
//! is a **native Android app, almost all C++ with the minimum
//! indispensable Kotlin**, so the contract follows the same
//! rules as the catalog and the selection-validation API
//! (`docs/CLIENT-CATALOG.md`): plain fields, every enum as a
//! stable string (`"applied"`, `"not_applied"`,
//! `"not_selected"`, `"close"`, `"mixed"`), one fixed shape per
//! schema version — a field that does not apply is `null` or
//! `[]`, never absent.
//!
//! Everything is **derived** from the records the run itself
//! produced: the resolved selection
//! ([`ResolvedModuleSelection`], including its validation
//! warnings with stable codes), the honest application record
//! ([`ModuleApplication`]: `applied` with behaviour version and
//! effective response, `not_applied` with the exact reason the
//! run recorded) and the module/preset cards for the visible
//! names. There is no second copy of any fact to drift: the
//! per-module summary, the `applied`/`not_applied` lists and
//! the counts all come from one pass over the registry, and a
//! selected module that did not apply is never presented as
//! applied — its exact reason travels in the document.
//!
//! The field-by-field contract lives in
//! `docs/CLIENT-CATALOG.md` §12. No price or billing model is
//! baked in (pricing is undecided) and no Google Cloud project
//! number travels in it (A1 records not applied without the
//! protector user's own number, which is never invented).

use crate::catalog::catalog_validation_modes;
use crate::modules::{module_card, preset_card, ModuleApplication, ModuleId};
use crate::ResolvedModuleSelection;
use serde::Serialize;

/// Version of the protection-result JSON shape. Independent of
/// the catalog and selection-validation schema versions; bump
/// on any breaking change, additive fields included, so the
/// native client pins the exact shape it was built against.
pub const PROTECTION_RESULT_SCHEMA_VERSION: u32 = 1;

/// The whole result document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectionResult {
    pub schema_version: u32,
    /// Preset the selection started from (`standard`,
    /// `hardened`, `maximum`, `custom`).
    pub preset: &'static str,
    /// Visible preset name, from the preset card.
    pub preset_name: &'static str,
    /// Validation mode the build shipped with (`local`,
    /// `mixed`, `online`).
    pub validation_mode: &'static str,
    /// Visible validation-mode name, from the catalog.
    pub validation_mode_name: &'static str,
    /// Cached-verdict opt-in as wired for this build (rule D4:
    /// explicit opt-in, off by default, complement only).
    pub cached_verdict_opt_in: bool,
    /// One plain-words line: preset, mode and how many of the
    /// selected modules actually applied.
    pub summary: String,
    pub counts: ProtectionResultCounts,
    /// The selection that was asked for, resolved: modules
    /// with their effective response, lists and intervals.
    pub requested: ProtectionResultRequested,
    /// Validation warnings from resolving the selection, with
    /// the same stable codes the compatibility matrix carries.
    pub warnings: Vec<ProtectionResultWarning>,
    /// Modules that actually applied, registry order, with
    /// behaviour version and effective response — exactly the
    /// record `guard.v1` carries.
    pub applied: Vec<ProtectionResultApplied>,
    /// Selected modules that did not apply, registry order,
    /// each with the exact reason the run recorded.
    pub not_applied: Vec<ProtectionResultNotApplied>,
    /// Every module in the registry with its status in this
    /// build (`applied` / `not_applied` / `not_selected`) and
    /// a plain-words summary line, so the client can render
    /// the full list without joining anything itself.
    pub modules: Vec<ProtectionResultModule>,
}

/// How many modules were selected, applied, not applied and
/// not selected. In a record derived from a real run,
/// `selected == applied + not_applied` and the three status
/// counts add up to the registry size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProtectionResultCounts {
    pub selected: usize,
    pub applied: usize,
    pub not_applied: usize,
    pub not_selected: usize,
}

/// The resolved selection that was asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectionResultRequested {
    /// Selected modules, registry order, each with its
    /// effective response (Maximum already applied).
    pub modules: Vec<ProtectionResultRequestedModule>,
    pub o3_functions: Vec<String>,
    pub v1_functions: Vec<String>,
    pub o4_assets: Vec<String>,
    pub o4_exclude: Vec<String>,
    /// Effective intervals (the runtime default when omitted).
    pub m1_interval_seconds: u64,
    pub m2_interval_seconds: u64,
}

/// One selected module in the requested selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProtectionResultRequestedModule {
    pub id: &'static str,
    pub name: &'static str,
    pub response: &'static str,
}

/// One validation warning: stable code (the compatibility
/// rule id), the module it names or `null`, exact message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectionResultWarning {
    pub code: &'static str,
    pub module: Option<&'static str>,
    pub message: String,
}

/// One module that actually applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectionResultApplied {
    pub id: &'static str,
    pub name: &'static str,
    /// Behaviour version recorded in `guard.v1`.
    pub version: u32,
    /// Effective response recorded in `guard.v1`.
    pub response: &'static str,
    /// Plain-words line for the client to show as-is.
    pub summary: String,
}

/// One selected module that did not apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectionResultNotApplied {
    pub id: &'static str,
    pub name: &'static str,
    /// Response that was configured for it (it never took
    /// effect, because the module did not apply); `null` only
    /// for a record naming a module that was not selected,
    /// which a real run never produces.
    pub response: Option<&'static str>,
    /// Exact reason the run recorded, verbatim.
    pub reason: String,
    /// Plain-words line for the client to show as-is.
    pub summary: String,
}

/// One registry module with its status in this build. Fixed
/// shape: `version` is set exactly when applied, `reason`
/// exactly when not applied, `response` when selected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectionResultModule {
    pub id: &'static str,
    pub name: &'static str,
    /// Stable family string, as in the catalog.
    pub kind: &'static str,
    /// `applied`, `not_applied` or `not_selected`.
    pub status: &'static str,
    pub version: Option<u32>,
    pub response: Option<&'static str>,
    pub reason: Option<String>,
    /// Plain-words line for the client to show as-is.
    pub summary: String,
}

/// Effective periodic interval: the configured value, or the
/// module card's documented default when omitted (0). Derived
/// from the card so the result cannot drift from the catalog.
fn effective_interval(configured: u64, id: ModuleId) -> u64 {
    if configured == 0 {
        module_card(id)
            .requirements
            .interval
            .map_or(0, |interval| interval.default_seconds)
    } else {
        configured
    }
}

/// One pass over the registry deriving the applied list, the
/// not-applied list and the full per-module summary from the
/// same records, so the three can never disagree.
fn module_entries(
    resolved: &ResolvedModuleSelection,
    application: &ModuleApplication,
) -> (
    Vec<ProtectionResultApplied>,
    Vec<ProtectionResultNotApplied>,
    Vec<ProtectionResultModule>,
) {
    let mut applied = Vec::new();
    let mut not_applied = Vec::new();
    let mut modules = Vec::with_capacity(ModuleId::ALL.len());
    for id in ModuleId::ALL {
        let card = module_card(id);
        let applied_record = application
            .applied
            .iter()
            .find(|entry| entry.id == id.as_str());
        let not_applied_record = application.not_applied.iter().find(|entry| entry.id == id);
        let selected = resolved.is_enabled(id);
        let (status, version, response, reason, summary) = if let Some(record) = applied_record {
            let summary = format!(
                "Aplicado: {} (v{}, respuesta {}).",
                card.name,
                record.version,
                record.response.as_str()
            );
            applied.push(ProtectionResultApplied {
                id: id.as_str(),
                name: card.name,
                version: record.version,
                response: record.response.as_str(),
                summary: summary.clone(),
            });
            (
                "applied",
                Some(record.version),
                Some(record.response.as_str()),
                // A record naming the module in both lists
                // cannot come from a real run; if one ever
                // did, the reason stays visible instead of
                // being silently dropped.
                not_applied_record.map(|entry| entry.reason.clone()),
                summary,
            )
        } else if let Some(record) = not_applied_record {
            let summary = format!("No aplicado: {}. Motivo: {}", card.name, record.reason);
            let response = selected.then(|| resolved.response_for(id).as_str());
            not_applied.push(ProtectionResultNotApplied {
                id: id.as_str(),
                name: card.name,
                response,
                reason: record.reason.clone(),
                summary: summary.clone(),
            });
            (
                "not_applied",
                None,
                response,
                Some(record.reason.clone()),
                summary,
            )
        } else {
            (
                "not_selected",
                None,
                None,
                None,
                format!("No seleccionado: {}.", card.name),
            )
        };
        modules.push(ProtectionResultModule {
            id: id.as_str(),
            name: card.name,
            kind: card.kind.as_str(),
            status,
            version,
            response,
            reason,
            summary,
        });
    }
    (applied, not_applied, modules)
}

/// Build the client-readable result from the resolved
/// selection and the honest application record of one run.
///
/// The application record is the truth for what applied: a
/// module counts as applied exactly when the record lists it,
/// with the version and response the record carries (the same
/// entries `guard.v1` holds), and as not applied exactly when
/// the record lists it there, with its reason verbatim. A
/// module in neither list was not selected. Warnings come
/// from the resolved selection, so they are the same findings
/// (codes included) the validation API reported for it.
#[must_use]
pub fn protection_result(
    resolved: &ResolvedModuleSelection,
    application: &ModuleApplication,
) -> ProtectionResult {
    let (applied, not_applied, modules) = module_entries(resolved, application);
    let counts = ProtectionResultCounts {
        selected: resolved.enabled.len(),
        applied: applied.len(),
        not_applied: not_applied.len(),
        not_selected: modules
            .iter()
            .filter(|module| module.status == "not_selected")
            .count(),
    };
    let preset = preset_card(resolved.base);
    let validation_mode = resolved.validation_mode.as_str();
    let validation_mode_name = catalog_validation_modes()
        .into_iter()
        .find(|mode| mode.id == validation_mode)
        .map_or(validation_mode, |mode| mode.name);
    ProtectionResult {
        schema_version: PROTECTION_RESULT_SCHEMA_VERSION,
        preset: resolved.base.as_str(),
        preset_name: preset.name,
        validation_mode,
        validation_mode_name,
        cached_verdict_opt_in: application.a1.cached_verdict_opt_in,
        summary: format!(
            "Preset {} ({}), validación {}: {} de {} módulos seleccionados aplicados, {} no aplicados. Avisos de validación: {}.",
            preset.name,
            resolved.base.as_str(),
            validation_mode_name,
            counts.applied,
            counts.selected,
            counts.not_applied,
            resolved.warning_issues.len()
        ),
        counts,
        requested: ProtectionResultRequested {
            modules: resolved
                .enabled
                .iter()
                .map(|id| ProtectionResultRequestedModule {
                    id: id.as_str(),
                    name: module_card(*id).name,
                    response: resolved.response_for(*id).as_str(),
                })
                .collect(),
            o3_functions: resolved.o3_functions.clone(),
            v1_functions: resolved.v1_functions.clone(),
            o4_assets: resolved.o4_assets.clone(),
            o4_exclude: resolved.o4_exclude.clone(),
            m1_interval_seconds: effective_interval(
                resolved.watchdog_interval_seconds,
                ModuleId::M1,
            ),
            m2_interval_seconds: effective_interval(resolved.region_interval_seconds, ModuleId::M2),
        },
        warnings: resolved
            .warning_issues
            .iter()
            .map(|issue| ProtectionResultWarning {
                code: issue.code,
                module: issue.module.map(ModuleId::as_str),
                message: issue.message.clone(),
            })
            .collect(),
        applied,
        not_applied,
        modules,
    }
}

/// The result as pretty JSON with a trailing newline — the
/// exact bytes the Fase 3 server returns next to the APK.
///
/// # Panics
///
/// Never in practice: the result contains only strings,
/// numbers, booleans and lists of them, which always
/// serialize. A panic here would be a programming error in
/// this crate, not bad input.
#[must_use]
pub fn protection_result_json(
    resolved: &ResolvedModuleSelection,
    application: &ModuleApplication,
) -> String {
    let mut json = serde_json::to_string_pretty(&protection_result(resolved, application))
        .unwrap_or_else(|_| unreachable!("protection result serialization cannot fail"));
    json.push('\n');
    json
}

#[cfg(test)]
mod tests {
    use super::{protection_result, protection_result_json, PROTECTION_RESULT_SCHEMA_VERSION};
    use crate::modules::{
        module_card, resolve_modules, ModuleApplication, ModuleChoice, ModuleId, ModuleSelection,
        TransformModuleOutcome, PRESET_BASES,
    };
    use crate::ProfileBase;
    use nexora_shield_integrity::ValidationMode;

    fn scan_keys(value: &serde_json::Value) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    let lower = key.to_lowercase();
                    assert!(
                        !lower.contains("price")
                            && !lower.contains("precio")
                            && !lower.contains("billing")
                            && !lower.contains("cloud_project_number"),
                        "forbidden key {key}"
                    );
                    scan_keys(child);
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(scan_keys),
            _ => {}
        }
    }

    fn resolved_maximum() -> crate::ResolvedModuleSelection {
        resolve_modules(
            ProfileBase::Maximum,
            &ModuleSelection::default(),
            ValidationMode::Local,
        )
        .unwrap_or_else(|_| unreachable!())
    }

    #[test]
    fn result_derives_from_selection_and_application_record() {
        // Maximum with a transform that ran rename but not
        // strings: o2 applies, o1 records not applied with the
        // run's reason, guard-bound modules apply.
        let resolved = resolved_maximum();
        let transform = TransformModuleOutcome {
            rename_ran: true,
            strings_ran: false,
            strings_disabled_reason: Some("no [C reference in DEX".to_owned()),
            ..TransformModuleOutcome::default()
        };
        let application =
            ModuleApplication::from_selection_and_transform(&resolved, &transform, true);
        let result = protection_result(&resolved, &application);

        assert_eq!(result.schema_version, PROTECTION_RESULT_SCHEMA_VERSION);
        assert_eq!(result.preset, "maximum");
        assert_eq!(
            result.preset_name,
            crate::preset_card(ProfileBase::Maximum).name
        );
        assert_eq!(result.validation_mode, "local");
        assert!(!result.cached_verdict_opt_in);
        // Counts reconcile with the record and the registry.
        assert_eq!(result.counts.selected, resolved.enabled.len());
        assert_eq!(result.counts.applied, application.applied.len());
        assert_eq!(result.counts.not_applied, application.not_applied.len());
        assert_eq!(
            result.counts.selected,
            result.counts.applied + result.counts.not_applied
        );
        assert_eq!(result.modules.len(), 18);
        assert_eq!(
            result.counts.applied + result.counts.not_applied + result.counts.not_selected,
            18
        );
        // Requested mirrors the resolved selection exactly.
        let requested_ids: Vec<&str> = result.requested.modules.iter().map(|m| m.id).collect();
        let enabled_ids: Vec<&str> = resolved.enabled.iter().map(|id| id.as_str()).collect();
        assert_eq!(requested_ids, enabled_ids);
        for module in &result.requested.modules {
            let id = module
                .id
                .parse::<ModuleId>()
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(module.name, module_card(id).name);
            assert_eq!(module.response, resolved.response_for(id).as_str());
        }
        assert_eq!(result.requested.m1_interval_seconds, 5);
        assert_eq!(result.requested.m2_interval_seconds, 15);
        // Applied entries are the guard.v1 record verbatim.
        for (entry, record) in result.applied.iter().zip(&application.applied) {
            assert_eq!(entry.id, record.id);
            assert_eq!(entry.version, record.version);
            assert_eq!(entry.response, record.response.as_str());
            assert!(entry.summary.starts_with("Aplicado: "));
            assert!(entry.summary.contains(entry.name));
        }
        // Not-applied entries keep the exact reason.
        for (entry, record) in result.not_applied.iter().zip(&application.not_applied) {
            assert_eq!(entry.id, record.id.as_str());
            assert_eq!(entry.reason, record.reason);
            assert!(entry.summary.contains(&record.reason));
        }
        let o1 = result
            .modules
            .iter()
            .find(|module| module.id == "o1")
            .unwrap_or_else(|| unreachable!());
        assert_eq!(o1.status, "not_applied");
        assert_eq!(o1.version, None);
        assert_eq!(o1.reason.as_deref(), Some("no [C reference in DEX"));
        // A module outside the preset is not_selected, with
        // null version/response/reason (fixed shape).
        let a1 = result
            .modules
            .iter()
            .find(|module| module.id == "a1")
            .unwrap_or_else(|| unreachable!());
        assert_eq!(a1.status, "not_selected");
        assert_eq!(a1.version, None);
        assert_eq!(a1.response, None);
        assert_eq!(a1.reason, None);
        // Warnings are the selection's findings, codes kept.
        assert_eq!(result.warnings.len(), resolved.warning_issues.len());
        for (warning, issue) in result.warnings.iter().zip(&resolved.warning_issues) {
            assert_eq!(warning.code, issue.code);
            assert_eq!(warning.message, issue.message);
        }
        assert!(result.summary.contains("maximum"));
    }

    #[test]
    fn result_json_is_valid_deterministic_and_fixed_shape() {
        let resolved = resolved_maximum();
        let application = ModuleApplication::from_selection_and_transform(
            &resolved,
            &TransformModuleOutcome::default(),
            false,
        );
        let first = protection_result_json(&resolved, &application);
        let second = protection_result_json(&resolved, &application);
        assert_eq!(first, second, "result emission must be deterministic");
        assert!(first.ends_with('\n'));
        let value: serde_json::Value =
            serde_json::from_str(&first).unwrap_or_else(|_| unreachable!());
        for field in [
            "schema_version",
            "preset",
            "preset_name",
            "validation_mode",
            "validation_mode_name",
            "cached_verdict_opt_in",
            "summary",
            "counts",
            "requested",
            "warnings",
            "applied",
            "not_applied",
            "modules",
        ] {
            assert!(value.get(field).is_some(), "result missing {field}");
        }
        assert_eq!(value["modules"].as_array().map(Vec::len), Some(18));
        for module in value["modules"]
            .as_array()
            .unwrap_or_else(|| unreachable!())
        {
            for field in [
                "id", "name", "kind", "status", "version", "response", "reason", "summary",
            ] {
                assert!(
                    module.get(field).is_some(),
                    "module {} missing {field}",
                    module["id"]
                );
            }
            assert!(matches!(
                module["status"].as_str(),
                Some("applied" | "not_applied" | "not_selected")
            ));
        }
        // No pricing, no Cloud project number anywhere.
        scan_keys(&value);
    }

    #[test]
    fn result_for_every_preset_reconciles_and_never_fakes_applied() {
        // Each preset, guard bound and unbound: selected ==
        // applied + not_applied, disjoint, and every applied
        // entry was selected. An empty Custom selection
        // applies nothing and says so.
        for base in PRESET_BASES {
            let resolved =
                resolve_modules(base, &ModuleSelection::default(), ValidationMode::Local)
                    .unwrap_or_else(|_| unreachable!());
            for guard_bound in [true, false] {
                let application = ModuleApplication::from_selection_and_transform(
                    &resolved,
                    &TransformModuleOutcome::default(),
                    guard_bound,
                );
                let result = protection_result(&resolved, &application);
                assert_eq!(result.preset, base.as_str());
                assert_eq!(
                    result.counts.selected,
                    result.counts.applied + result.counts.not_applied,
                    "{base} guard_bound={guard_bound}"
                );
                for entry in &result.applied {
                    assert!(
                        result.requested.modules.iter().any(|m| m.id == entry.id),
                        "{base}: applied {} was not selected",
                        entry.id
                    );
                    assert!(
                        !result.not_applied.iter().any(|m| m.id == entry.id),
                        "{base}: {} in both lists",
                        entry.id
                    );
                }
                for entry in &result.not_applied {
                    assert!(!entry.reason.is_empty(), "{base}: {} reason", entry.id);
                }
            }
        }
        // A1 selected in local mode: not applied with its
        // exact reason, warnings carry the stable code, and
        // the mode name comes from the catalog.
        let mut selection = ModuleSelection::default();
        selection
            .set(
                ModuleId::A1,
                ModuleChoice {
                    enabled: true,
                    response: None,
                },
            )
            .unwrap_or_else(|_| unreachable!());
        let resolved = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Mixed)
            .unwrap_or_else(|_| unreachable!());
        let application = ModuleApplication::from_selection_and_transform(
            &resolved,
            &TransformModuleOutcome::default(),
            true,
        );
        let result = protection_result(&resolved, &application);
        assert_eq!(result.validation_mode, "mixed");
        assert_eq!(result.validation_mode_name, "Mixta");
        assert!(result
            .warnings
            .iter()
            .any(|warning| warning.code == "a1_mixed_pending_no_server"));
        let a1 = result
            .modules
            .iter()
            .find(|module| module.id == "a1")
            .unwrap_or_else(|| unreachable!());
        assert_eq!(a1.status, "not_applied");
        assert!(a1
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("Cloud project number")));
    }
}
