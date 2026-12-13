//! Fase 2 Grupo 2 — the reusable selection-validation API and
//! the compatibility matrix as data.
//!
//! One entry point, [`validate_selection_request`], takes a
//! selection (preset + per-module toggles/responses + function
//! and asset lists + intervals + validation mode + cached-
//! verdict opt-in) plus the optional APK facts in
//! [`SelectionValidationContext`], and returns a structured
//! result: valid or not, every exact error, every warning, and
//! the resolved selection (modules with their effective
//! responses, lists, mode). The Fase 3 server calls it to
//! reject invalid combinations **before** protecting; the
//! Fase 4 native client (almost all C++) consumes the same
//! contract as versioned JSON ([`validate_selection_json`]),
//! plain fields and stable enum strings, fixed shape.
//!
//! The matrix itself is data: [`COMPATIBILITY_RULES`] lists
//! every rule with a stable id (the same code validation
//! findings carry), its severity, the modules involved, a
//! stable condition string and a plain-words description. It
//! is exported in the client catalog (`compatibility_rules`,
//! catalog schema 2) so the client can show incompatibilities
//! without reimplementing rules. What the data deliberately
//! does not do is evaluate: several rules depend on preset
//! defaults, list contents or APK facts, so exact evaluation
//! stays here — one implementation, server-side — and the
//! client displays rules and findings, never its own verdict.
//! A test pins that every code the validator can emit has a
//! rule and every rule is reachable.
//!
//! Severity criterion (documented decision, Fase 2 Grupo 2):
//! **error** only for what cannot be honoured as written
//! (overlap, malformed names/paths, out-of-range intervals, a
//! named asset already known unsealable). Everything else that
//! is legitimate but inert or misleading is a **warning** with
//! the exact consequence — including disabling a preset module
//! under Maximum: each method is the user's option and
//! Maximum+STRONG fixes responses, not membership, so it is
//! allowed and recorded, never silently accepted and never
//! hardened into a rejection without a registered reason.
//! Nothing in the matrix passes in silence.

use crate::modules::{
    resolve_modules_with_context, ModuleChoice, ModuleId, ModuleSelection, ResolvedModuleSelection,
    SelectionIssue, SelectionValidationContext,
};
use crate::ProfileBase;
use nexora_shield_integrity::{ModuleResponse, ValidationMode};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// Version of the selection-validation JSON shape (request and
/// result). Independent of the catalog schema version; bump on
/// any breaking change, additive fields included, so the
/// native client pins the exact shape it was built against.
/// Schema 2 (Bloqueo 3, multiproceso): the matrix gains the
/// multiprocess warning and the direct-boot error; the
/// process facts behind them come from the APK manifest in
/// server preflight, never from the client, so the request
/// shape itself gains no field. Schema 3: the direct-boot
/// error becomes the `direct_boot_aware_neutralized`
/// warning — the protector rewrites boolean
/// `directBootAware="true"` to `"false"` in the guarded
/// manifest instead of refusing the build (pre-unlock
/// startup still never runs unguarded; the components
/// start after unlock, named in the warning).
pub const SELECTION_VALIDATION_SCHEMA_VERSION: u32 = 3;

/// A selection to validate: preset, explicit choices, lists,
/// mode, cached-verdict opt-in and the optional APK context.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectionRequest {
    pub base: ProfileBase,
    pub selection: ModuleSelection,
    pub validation_mode: ValidationMode,
    pub context: SelectionValidationContext,
}

/// The structured validation result. `resolved` is present
/// exactly when `valid` is true; errors and warnings always
/// carry stable codes and exact messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionValidation {
    pub valid: bool,
    pub errors: Vec<SelectionIssue>,
    pub warnings: Vec<SelectionIssue>,
    pub resolved: Option<ResolvedModuleSelection>,
    /// Echoed from the request so the caller can record the
    /// explicit opt-in next to the resolved selection.
    pub cached_verdict_opt_in: bool,
}

/// Validate a selection request. Never panics on user input;
/// every invalid combination is an error entry, every inert
/// or misleading one a warning entry (see module docs).
#[must_use]
pub fn validate_selection_request(request: &SelectionRequest) -> SelectionValidation {
    let (resolved, errors, warnings) = resolve_modules_with_context(
        request.base,
        &request.selection,
        request.validation_mode,
        &request.context,
    );
    let valid = errors.is_empty();
    SelectionValidation {
        valid,
        errors,
        warnings,
        resolved: valid.then_some(resolved),
        cached_verdict_opt_in: request.context.cached_verdict_opt_in,
    }
}

/// One compatibility rule as data (see module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompatibilityRule {
    /// Stable id; validation findings carry it as `code`.
    pub id: &'static str,
    /// `error` (rejected) or `warning` (allowed, recorded).
    pub severity: &'static str,
    /// Modules the rule involves, registry ids.
    pub module_ids: &'static [&'static str],
    /// Stable condition string naming when the rule fires.
    /// Display/pre-warning aid for the client; exact
    /// evaluation is the validation API's job.
    pub condition: &'static str,
    /// What it means, in plain words, for the client to show.
    pub description: &'static str,
}

const fn rule(
    id: &'static str,
    severity: &'static str,
    module_ids: &'static [&'static str],
    condition: &'static str,
    description: &'static str,
) -> CompatibilityRule {
    CompatibilityRule {
        id,
        severity,
        module_ids,
        condition,
        description,
    }
}

/// The full compatibility matrix: 18 modules, 4 presets, the
/// configurable responses and the 3 validation modes, as
/// declarative rules. Order is stable (errors first, then
/// warnings, each in validator order).
pub const COMPATIBILITY_RULES: &[CompatibilityRule] = &[
    rule("interval_out_of_range", "error", &["m1", "m2"], "interval_outside_1_to_max_or_explicit_zero", "El intervalo de M1 (1–300 s) o M2 (1–3600 s) está fuera de rango; un 0 explícito también se rechaza, no se convierte en el defecto en silencio."),
    rule("o4_asset_path_invalid", "error", &["o4"], "o4_list_entry_not_encryptable_assets_path", "Una ruta de o4-assets/o4-exclude no es un asset propio cifrable (fuera de assets/, reservada o mal formada)."),
    rule("o4_asset_in_both_lists", "error", &["o4"], "asset_in_o4_assets_and_o4_exclude", "El mismo asset está en o4-assets y en o4-exclude: hay que elegir una."),
    rule("o4_named_asset_cannot_seal", "error", &["o4"], "o4_named_list_and_known_contract_blocker", "Con lista nombrada, un bloqueo conocido del contrato O4 (minSdk menor que 28, librerías lib/, data-protection apagado, sin assets elegibles) rechaza antes de proteger: un asset nombrado nunca se entrega en claro."),
    rule("function_name_malformed", "error", &["o3", "v1"], "function_name_not_canonical_or_descriptor", "Un nombre de o3-functions/v1-functions no tiene forma de función (com.example.Clase.metodo o Lcom/example/Clase;.metodo): nunca casaría con un método."),
    rule("o3_v1_same_function", "error", &["o3", "v1"], "same_function_in_o3_and_v1_lists", "O3 y V1 no pueden cubrir la misma función: cada función lleva una de las dos, nunca ambas."),
    rule("interval_without_module", "warning", &["m1", "m2"], "interval_set_module_disabled", "El intervalo está configurado pero su módulo está apagado: no tiene efecto."),
    rule("m2_without_m1", "warning", &["m2", "m1"], "m2_enabled_m1_disabled", "Sin M1, M2 revisa en los puntos de uso protegido con su intervalo como throttle, no en segundo plano."),
    rule("m4_without_m1", "warning", &["m4", "m1"], "m4_enabled_m1_disabled", "Sin M1, la respuesta ante captura de M4 solo salta en los puntos de uso protegido, no en segundo plano."),
    rule("o4_lists_without_o4", "warning", &["o4"], "o4_lists_set_o4_disabled", "Las listas de O4 están puestas pero O4 está apagado: no se cifra ningún asset."),
    rule("o4_will_not_apply", "warning", &["o4"], "o4_enabled_known_contract_blocker_no_named_list", "O4 está activado pero un bloqueo conocido de su contrato hace que no cifre nada y quede registrado como no aplicado con el motivo."),
    rule("o4_contract_unverified", "warning", &["o4"], "o4_enabled_contract_facts_unknown", "O4 está activado sin verificar su contrato (minSdk 28, sin lib/, data-protection, assets elegibles leídos solo con AssetManager.open): se decide contra el APK al proteger y queda en la evidencia."),
    rule("duplicate_list_entry", "warning", &["o3", "v1", "o4"], "duplicate_entry_in_list", "Una entrada de lista está duplicada (también en su forma gemela descriptor/canónica): cuenta una vez."),
    rule("o3_no_list_v1_marked_exclusion", "warning", &["o3", "v1"], "o3_no_list_v1_list_present", "O3 sin lista y V1 con funciones marcadas: si el perfil aplana elegibles, las marcadas V1 se excluyen de O3 al transformar y quedan registradas."),
    rule("o3_without_functions_all_eligible", "warning", &["o3"], "o3_enabled_no_list_profile_flattens", "O3 sin lista en un perfil que aplana elegibles (Custom por defecto) se aplica a todo método elegible, con su coste; la lista lo restringe."),
    rule("o3_without_functions_inert", "warning", &["o3"], "o3_enabled_no_list_profile_does_not_flatten", "O3 sin lista fuera de Maximum y sin aplanado de elegibles no se aplica a nada y queda registrado como no aplicado."),
    rule("o3_functions_without_o3", "warning", &["o3"], "o3_list_set_o3_disabled", "o3-functions está puesta pero O3 está apagado: la lista no tiene efecto."),
    rule("v1_without_functions", "warning", &["v1"], "v1_enabled_no_list", "V1 sin funciones marcadas no virtualiza nada (la VM automática legacy es otro camino y no cuenta como V1)."),
    rule("v1_functions_without_v1", "warning", &["v1"], "v1_list_set_v1_disabled", "v1-functions está puesta pero V1 está apagado: la lista no tiene efecto."),
    rule("signal_only_response_capped", "warning", &["r4", "r5"], "signal_only_module_close_or_degrade", "R4/R5 son señal sola: close/degrade nunca bloquea solo con root o emulador; solo participa combinado con una señal grave de otro módulo."),
    rule("r7_prevention_regardless_of_response", "warning", &["r7"], "r7_enabled_any_response", "La prevención de R7 (FLAG_SECURE y toques oscurecidos) se aplica con cualquier respuesta; la respuesta solo gobierna la señal de overlay, que hoy ningún colector de producción rellena: R7 previene, no detecta overlays."),
    rule("preset_module_disabled", "warning", &["o1", "o2", "o3", "v1", "r1", "r2", "r3", "r6", "m1", "m2", "m3", "m4"], "preset_module_explicitly_disabled", "Un módulo del preset está desactivado a mano: se permite (cada método es opción del usuario), pero el build ya no coincide con el preset cuyo nombre lleva; en Maximum, close y STRONG siguen aplicando a lo que queda."),
    rule("response_on_disabled_module", "warning", &[], "response_configured_module_disabled", "Hay una respuesta configurada en un módulo apagado: no tiene efecto."),
    rule("maximum_response_overridden", "warning", &["r1", "r2", "r3", "r4", "r5", "r6", "r7", "m1", "m2", "m3", "m4"], "softer_response_under_maximum", "Maximum fija close en toda la defensa: una respuesta más suave configurada a mano se sobrescribe, no se aplica."),
    rule("response_not_configurable_inert", "warning", &["o1", "o2", "o3", "o4", "v1", "m3", "a1", "a2"], "response_on_non_configurable_module", "La respuesta de este módulo no cambia ningún comportamiento (en M3 el borrado es incondicional): queda registrada en guard.v1 pero es inerte."),
    rule("m3_disabled_zeroization_unconditional", "warning", &["m3"], "m3_explicitly_disabled", "Desactivar M3 no vuelve a dejar buffers en claro: el borrado de material es incondicional, solo deja de registrarse."),
    rule("a1_needs_internet", "warning", &["a1"], "a1_enabled", "A1 necesita internet para verificar; sin conexión no verifica nada."),
    rule("a1_local_not_applied", "warning", &["a1"], "a1_enabled_local_mode", "En modo local A1 no verifica y queda registrado como no aplicado; necesita mixed u online."),
    rule("a1_online_fail_closed_no_server", "warning", &["a1"], "a1_enabled_online_mode", "En modo online sin veredicto del servidor la app no arranca, y el servidor es Fase 3: hoy ese build no arrancará."),
    rule("a1_mixed_pending_no_server", "warning", &["a1"], "a1_enabled_mixed_mode", "En modo mixed la verificación queda pendiente hasta que exista el transporte de la Fase 3; un veredicto de manipulación bloqueará la app."),
    rule("a1_will_not_apply_no_cloud_project", "warning", &["a1"], "a1_enabled_no_cloud_project_number", "Sin el número de proyecto de Google Cloud del usuario, A1 queda registrado como no aplicado con ese motivo; el número nunca se inventa."),
    rule("validation_mode_without_a1", "warning", &["a1", "a2"], "mixed_or_online_without_a1", "El modo mixed/online solo gobierna A1: sin A1 no cambia nada (A2 encola en local en todo modo hasta la Fase 3)."),
    rule("cached_verdict_without_a1", "warning", &["a1"], "cached_verdict_opt_in_a1_disabled", "El opt-in de veredicto en caché sin A1 no tiene efecto: nunca se pide ni se cachea un veredicto."),
    rule("cached_verdict_local_mode", "warning", &["a1"], "cached_verdict_opt_in_local_mode", "El opt-in de veredicto en caché en modo local no cubre nada: A1 no verifica en local."),
    rule("cached_verdict_complement_only", "warning", &["a1"], "cached_verdict_opt_in_with_a1_mixed_or_online", "Un veredicto firmado en caché puede cubrir un arranque sin internet solo dentro de su TTL (tope 24 h) y la verificación fresca queda pendiente: complemento, nunca sustituto; necesita el servidor de la Fase 3."),
    rule("a2_queue_local_no_delivery", "warning", &["a2"], "a2_enabled_any_mode", "Los eventos de A2 se encolan en el proceso y no se entregan hasta que exista el servidor de la Fase 3; lo encolado no sobrevive al cierre."),
    rule("m4_close_a2_report_order", "warning", &["m4", "a2"], "m4_close_and_a2_enabled", "Con M4 en close y A2 activado, el reporte se intenta antes de borrar y cerrar, acotado a 2 segundos, o no se envía."),
    rule("module_will_not_apply_without_guard", "warning", &["r1", "r2", "r3", "r4", "r5", "r6", "r7", "m1", "m2", "m4", "a1", "a2"], "guard_bound_module_guard_not_bound", "El módulo exige el manifiesto guard.v1 vinculado; sin él queda registrado como no aplicado con ese motivo (R6 incluido: sin manifiesto firmado no hay contra qué re-verificar)."),
    rule("multiprocess_guard_per_process", "warning", &["a2", "m1"], "manifest_declares_secondary_processes", "La app declara procesos secundarios (p. ej. un servicio VPN en :vpn): se soporta con un provider del guard por proceso y la decisión completa en cada uno (la estrictura de Maximum incluida, también en :vpn), con el coste de que la verificación del guard corre por proceso y la cola de eventos de A2 vive por proceso."),
    rule("direct_boot_aware_neutralized", "warning", &[], "manifest_direct_boot_aware_true", "El manifiesto declara android:directBootAware=\"true\" (p. ej. servicios de librería como el descubrimiento de componentes de ML Kit o la invalidación multi-instancia de Room): el protector lo reescribe a \"false\" en el manifiesto protegido, porque un componente que arranca antes de desbloquear el dispositivo correría antes que el guard, cuando solo hay almacenamiento cifrado por dispositivo y las copias rewrap, los placeholders nativos y las llaves del Keystore del guard viven en almacenamiento cifrado por credencial. Esos componentes arrancarán después del desbloqueo en vez de antes (los servicios de librería que se enlazan bajo demanda funcionan igual entonces); una app que de verdad necesita trabajar antes del desbloqueo no lo obtiene de un build protegido."),
    rule("empty_selection", "warning", &[], "no_module_enabled", "Ningún módulo seleccionado: el build no aplica ninguna protección de módulos (las etapas propias de la política base son otra cosa)."),
];

/// JSON request shape (fixed, plain fields; see
/// `docs/CLIENT-CATALOG.md` §11). Unknown fields are rejected
/// so a client typo cannot pass in silence.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SelectionRequestJson {
    schema_version: Option<u32>,
    preset: Option<String>,
    validation_mode: Option<String>,
    cached_verdict_opt_in: bool,
    modules: Vec<ModuleChoiceJson>,
    o3_functions: Vec<String>,
    v1_functions: Vec<String>,
    o4_assets: Vec<String>,
    o4_exclude: Vec<String>,
    m1_interval_seconds: Option<u64>,
    m2_interval_seconds: Option<u64>,
    context: SelectionContextJson,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleChoiceJson {
    id: String,
    enabled: bool,
    #[serde(default)]
    response: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SelectionContextJson {
    control_flow: Option<bool>,
    apk_min_sdk: Option<u32>,
    has_native_libraries: Option<bool>,
    eligible_asset_count: Option<usize>,
    guard_bound: Option<bool>,
    data_protection: Option<bool>,
    cloud_project_configured: Option<bool>,
}

/// JSON result shape: fixed fields, `resolved` is `null`
/// exactly when `valid` is false.
#[derive(Debug, Serialize)]
struct SelectionValidationJson {
    schema_version: u32,
    valid: bool,
    errors: Vec<IssueJson>,
    warnings: Vec<IssueJson>,
    resolved: Option<ResolvedJson>,
}

#[derive(Debug, Serialize)]
struct IssueJson {
    code: &'static str,
    module: Option<&'static str>,
    message: String,
}

#[derive(Debug, Serialize)]
struct ResolvedJson {
    preset: &'static str,
    validation_mode: &'static str,
    cached_verdict_opt_in: bool,
    modules: Vec<ResolvedModuleJson>,
    o3_functions: Vec<String>,
    v1_functions: Vec<String>,
    o4_assets: Vec<String>,
    o4_exclude: Vec<String>,
    /// Effective intervals (the runtime default when omitted).
    m1_interval_seconds: u64,
    m2_interval_seconds: u64,
}

#[derive(Debug, Serialize)]
struct ResolvedModuleJson {
    id: &'static str,
    response: &'static str,
}

fn issue_json(issue: &SelectionIssue) -> IssueJson {
    IssueJson {
        code: issue.code,
        module: issue.module.map(ModuleId::as_str),
        message: issue.message.clone(),
    }
}

fn validation_json(validation: &SelectionValidation) -> String {
    let document = SelectionValidationJson {
        schema_version: SELECTION_VALIDATION_SCHEMA_VERSION,
        valid: validation.valid,
        errors: validation.errors.iter().map(issue_json).collect(),
        warnings: validation.warnings.iter().map(issue_json).collect(),
        resolved: validation.resolved.as_ref().map(|resolved| ResolvedJson {
            preset: resolved.base.as_str(),
            validation_mode: resolved.validation_mode.as_str(),
            cached_verdict_opt_in: validation.cached_verdict_opt_in,
            modules: resolved
                .enabled
                .iter()
                .map(|id| ResolvedModuleJson {
                    id: id.as_str(),
                    response: resolved.response_for(*id).as_str(),
                })
                .collect(),
            o3_functions: resolved.o3_functions.clone(),
            v1_functions: resolved.v1_functions.clone(),
            o4_assets: resolved.o4_assets.clone(),
            o4_exclude: resolved.o4_exclude.clone(),
            m1_interval_seconds: if resolved.watchdog_interval_seconds == 0 {
                5
            } else {
                resolved.watchdog_interval_seconds
            },
            m2_interval_seconds: if resolved.region_interval_seconds == 0 {
                15
            } else {
                resolved.region_interval_seconds
            },
        }),
    };
    let mut json = serde_json::to_string_pretty(&document)
        .unwrap_or_else(|_| unreachable!("validation result serialization cannot fail"));
    json.push('\n');
    json
}

fn request_error(code: &'static str, module: Option<ModuleId>, message: String) -> String {
    validation_json(&SelectionValidation {
        valid: false,
        errors: vec![SelectionIssue {
            code,
            module,
            message,
        }],
        warnings: Vec::new(),
        resolved: None,
        cached_verdict_opt_in: false,
    })
}

/// Parse a selection request given as JSON (the fixed shape of
/// `docs/CLIENT-CATALOG.md` §11) into the structured request
/// [`validate_selection_request`] consumes. Fase 3 Grupo 1: the
/// server parses once with this and then validates and protects
/// from the same structured request, instead of re-reading the
/// JSON or reimplementing the shape. Malformed requests
/// (unknown preset/module/response/mode, duplicate module,
/// wrong schema version, unknown field) come back as the exact
/// [`SelectionIssue`] [`validate_selection_json`] reports, with
/// the same stable code and message; nothing is guessed.
///
/// # Errors
///
/// Returns the exact issue for a malformed request.
// Long because every malformed shape maps to its exact
// stable code in one place; splitting it would scatter the
// code/message contract validate_selection_json answers.
#[allow(clippy::too_many_lines)]
pub fn parse_selection_request_json(
    request_json: &str,
) -> Result<SelectionRequest, SelectionIssue> {
    let parsed: SelectionRequestJson =
        serde_json::from_str(request_json).map_err(|error| SelectionIssue {
            code: "malformed_request",
            module: None,
            message: format!("selection request is not the documented JSON shape: {error}"),
        })?;
    if parsed.schema_version != Some(SELECTION_VALIDATION_SCHEMA_VERSION) {
        return Err(SelectionIssue {
            code: "unsupported_schema_version",
            module: None,
            message: format!(
                "selection request schema_version must be {SELECTION_VALIDATION_SCHEMA_VERSION} (got {})",
                parsed
                    .schema_version
                    .map_or_else(|| "none".to_owned(), |version| version.to_string())
            ),
        });
    }
    let base = match parsed.preset.as_deref().unwrap_or("standard") {
        "standard" => ProfileBase::Standard,
        "hardened" => ProfileBase::Hardened,
        "maximum" => ProfileBase::Maximum,
        "custom" => ProfileBase::Custom,
        other => {
            return Err(SelectionIssue {
                code: "unknown_preset",
                module: None,
                message: format!(
                    "unknown preset '{other}': expected standard, hardened, maximum or custom"
                ),
            });
        }
    };
    let validation_mode = match parsed.validation_mode.as_deref().unwrap_or("local") {
        "local" => ValidationMode::Local,
        "mixed" => ValidationMode::Mixed,
        "online" => ValidationMode::Online,
        other => {
            return Err(SelectionIssue {
                code: "unknown_validation_mode",
                module: None,
                message: format!(
                    "unknown validation mode '{other}': expected local, mixed or online"
                ),
            });
        }
    };
    let mut selection = ModuleSelection {
        o3_functions: parsed.o3_functions,
        v1_functions: parsed.v1_functions,
        o4_assets: parsed.o4_assets,
        o4_exclude: parsed.o4_exclude,
        watchdog_interval_seconds: parsed.m1_interval_seconds,
        region_interval_seconds: parsed.m2_interval_seconds,
        ..ModuleSelection::default()
    };
    for choice in parsed.modules {
        let id = ModuleId::from_str(&choice.id).map_err(|error| SelectionIssue {
            code: "unknown_module",
            module: None,
            message: error.to_string(),
        })?;
        let response = match choice.response.as_deref() {
            None => None,
            Some(word) => {
                Some(
                    ModuleResponse::from_str(word).map_err(|message| SelectionIssue {
                        code: "unknown_response",
                        module: Some(id),
                        message,
                    })?,
                )
            }
        };
        selection
            .set(
                id,
                ModuleChoice {
                    enabled: choice.enabled,
                    response,
                },
            )
            .map_err(|error| SelectionIssue {
                code: "duplicate_module",
                module: Some(id),
                message: error.to_string(),
            })?;
    }
    Ok(SelectionRequest {
        base,
        selection,
        validation_mode,
        context: SelectionValidationContext {
            control_flow: parsed.context.control_flow,
            cached_verdict_opt_in: parsed.cached_verdict_opt_in,
            apk_min_sdk: parsed.context.apk_min_sdk,
            has_native_libraries: parsed.context.has_native_libraries,
            eligible_asset_count: parsed.context.eligible_asset_count,
            guard_bound: parsed.context.guard_bound,
            data_protection: parsed.context.data_protection,
            cloud_project_configured: parsed.context.cloud_project_configured,
            // Process facts are manifest facts: the client
            // request shape has no field for them, and the
            // server fills them from the APK in preflight.
            declared_processes: None,
            direct_boot_aware: None,
            direct_boot_components: None,
        },
    })
}

/// Validate a selection given as JSON and return the result as
/// JSON — the exact bytes the Fase 3 server answers and the
/// native C++ client parses. Malformed requests (unknown
/// preset/module/response/mode, duplicate module, wrong
/// schema version, unknown field) come back as `valid: false`
/// with a stable code, never as a panic or a guess.
#[must_use]
pub fn validate_selection_json(request_json: &str) -> String {
    match parse_selection_request_json(request_json) {
        Ok(request) => validation_json(&validate_selection_request(&request)),
        Err(issue) => request_error(issue.code, issue.module, issue.message),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        parse_selection_request_json, validate_selection_json, validate_selection_request,
        SelectionRequest, COMPATIBILITY_RULES,
    };
    use crate::modules::{
        module_card, preset_modules, ModuleChoice, ModuleId, ModuleSelection,
        SelectionValidationContext, PRESET_BASES,
    };
    use crate::ProfileBase;
    use nexora_shield_integrity::{ModuleResponse, ValidationMode};
    use std::collections::BTreeSet;

    fn request(
        base: ProfileBase,
        choices: &[(ModuleId, bool, Option<ModuleResponse>)],
        mode: ValidationMode,
    ) -> SelectionRequest {
        let mut selection = ModuleSelection::default();
        for (id, enabled, response) in choices {
            selection
                .set(
                    *id,
                    ModuleChoice {
                        enabled: *enabled,
                        response: *response,
                    },
                )
                .unwrap_or_else(|_| unreachable!());
        }
        SelectionRequest {
            base,
            selection,
            validation_mode: mode,
            context: SelectionValidationContext::default(),
        }
    }

    fn codes(issues: &[crate::modules::SelectionIssue]) -> Vec<&'static str> {
        issues.iter().map(|issue| issue.code).collect()
    }

    #[test]
    fn matrix_each_module_alone_in_custom_is_never_silent_when_inert() {
        // Every module alone in Custom resolves or warns with
        // its exact inertness; none errors, none is silent
        // where it cannot act alone.
        for id in ModuleId::ALL {
            let mut req = request(
                ProfileBase::Custom,
                &[(id, true, None)],
                ValidationMode::Local,
            );
            if id == ModuleId::V1 {
                req.selection.v1_functions = vec!["com.example.Lic.check".to_owned()];
            }
            let result = validate_selection_request(&req);
            assert!(result.valid, "{id} alone must resolve: {:?}", result.errors);
            let resolved = result.resolved.unwrap_or_else(|| unreachable!());
            assert!(resolved.is_enabled(id));
            let warning_codes = codes(&result.warnings);
            match id {
                ModuleId::O3 => {
                    assert!(warning_codes.contains(&"o3_without_functions_all_eligible"));
                }
                ModuleId::O4 => assert!(warning_codes.contains(&"o4_contract_unverified")),
                ModuleId::R7 => {
                    assert!(warning_codes.contains(&"r7_prevention_regardless_of_response"));
                }
                ModuleId::M2 => assert!(warning_codes.contains(&"m2_without_m1")),
                ModuleId::M4 => assert!(warning_codes.contains(&"m4_without_m1")),
                ModuleId::A1 => {
                    assert!(warning_codes.contains(&"a1_local_not_applied"));
                    assert!(warning_codes.contains(&"a1_needs_internet"));
                }
                ModuleId::A2 => assert!(warning_codes.contains(&"a2_queue_local_no_delivery")),
                _ => {}
            }
        }
        // V1 alone without a list warns; empty Custom warns.
        let v1 = validate_selection_request(&request(
            ProfileBase::Custom,
            &[(ModuleId::V1, true, None)],
            ValidationMode::Local,
        ));
        assert!(codes(&v1.warnings).contains(&"v1_without_functions"));
        let empty =
            validate_selection_request(&request(ProfileBase::Custom, &[], ValidationMode::Local));
        assert!(empty.valid);
        assert!(codes(&empty.warnings).contains(&"empty_selection"));
    }

    #[test]
    fn matrix_presets_with_each_toggle_and_response() {
        // Each preset as-is: valid, no preset-deviation noise.
        for base in PRESET_BASES {
            let result = validate_selection_request(&request(base, &[], ValidationMode::Local));
            assert!(result.valid, "{base}: {:?}", result.errors);
            assert!(
                !codes(&result.warnings).contains(&"preset_module_disabled"),
                "{base} untouched must not warn deviation"
            );
        }
        // Each preset module toggled off: allowed, warned by
        // name (Maximum included — membership is the user's
        // option, responses are what Maximum fixes).
        for base in [
            ProfileBase::Standard,
            ProfileBase::Hardened,
            ProfileBase::Maximum,
        ] {
            for id in preset_modules(base) {
                let result = validate_selection_request(&request(
                    base,
                    &[(id, false, None)],
                    ValidationMode::Local,
                ));
                assert!(result.valid, "{base} without {id} must resolve");
                assert!(
                    result
                        .warnings
                        .iter()
                        .any(|w| w.code == "preset_module_disabled" && w.module == Some(id)),
                    "{base} without {id} must warn deviation: {:?}",
                    result.warnings
                );
            }
        }
        // Softer response under Maximum: overridden + warned;
        // effective response stays close (phone-verified rule).
        let softer = validate_selection_request(&request(
            ProfileBase::Maximum,
            &[(ModuleId::R2, true, Some(ModuleResponse::Notify))],
            ValidationMode::Local,
        ));
        assert!(codes(&softer.warnings).contains(&"maximum_response_overridden"));
        assert_eq!(
            softer
                .resolved
                .unwrap_or_else(|| unreachable!())
                .response_for(ModuleId::R2),
            ModuleResponse::Close
        );
        // Response on every non-configurable module warns
        // inert; on a disabled module warns separately.
        for id in ModuleId::ALL {
            if module_card(id).response_configurable {
                continue;
            }
            let result = validate_selection_request(&request(
                ProfileBase::Custom,
                &[(id, true, Some(ModuleResponse::Close))],
                ValidationMode::Local,
            ));
            assert!(
                codes(&result.warnings).contains(&"response_not_configurable_inert"),
                "{id} response must warn inert"
            );
        }
        let disabled = validate_selection_request(&request(
            ProfileBase::Custom,
            &[(ModuleId::R1, false, Some(ModuleResponse::Close))],
            ValidationMode::Local,
        ));
        assert!(codes(&disabled.warnings).contains(&"response_on_disabled_module"));
    }

    #[test]
    fn matrix_modes_crossed_with_a1_a2_and_cached_verdict() {
        for mode in [
            ValidationMode::Local,
            ValidationMode::Mixed,
            ValidationMode::Online,
        ] {
            // Mode alone (no A1/A2): mixed/online warn inert.
            let alone = validate_selection_request(&request(ProfileBase::Custom, &[], mode));
            assert_eq!(
                codes(&alone.warnings).contains(&"validation_mode_without_a1"),
                mode != ValidationMode::Local,
                "mode {mode} alone"
            );
            // A2 in every mode: queue warning, mode still inert.
            let a2 = validate_selection_request(&request(
                ProfileBase::Custom,
                &[(ModuleId::A2, true, None)],
                mode,
            ));
            assert!(codes(&a2.warnings).contains(&"a2_queue_local_no_delivery"));
            assert_eq!(
                codes(&a2.warnings).contains(&"validation_mode_without_a1"),
                mode != ValidationMode::Local
            );
            // A1 in every mode: exact per-mode warning.
            let a1 = validate_selection_request(&request(
                ProfileBase::Custom,
                &[(ModuleId::A1, true, None)],
                mode,
            ));
            let expected = match mode {
                ValidationMode::Local => "a1_local_not_applied",
                ValidationMode::Mixed => "a1_mixed_pending_no_server",
                ValidationMode::Online => "a1_online_fail_closed_no_server",
            };
            assert!(codes(&a1.warnings).contains(&expected), "a1 {mode}");
            assert!(!codes(&a1.warnings).contains(&"validation_mode_without_a1"));
            // Cached-verdict opt-in crossed with A1 presence.
            for a1_on in [false, true] {
                let mut req = request(ProfileBase::Custom, &[(ModuleId::A1, a1_on, None)], mode);
                req.context.cached_verdict_opt_in = true;
                let result = validate_selection_request(&req);
                let expected = if !a1_on {
                    "cached_verdict_without_a1"
                } else if mode == ValidationMode::Local {
                    "cached_verdict_local_mode"
                } else {
                    "cached_verdict_complement_only"
                };
                assert!(
                    codes(&result.warnings).contains(&expected),
                    "cached opt-in a1={a1_on} mode={mode}: {:?}",
                    codes(&result.warnings)
                );
            }
        }
        // A1 known to lack the Cloud project number.
        let mut no_cloud = request(
            ProfileBase::Custom,
            &[(ModuleId::A1, true, None)],
            ValidationMode::Mixed,
        );
        no_cloud.context.cloud_project_configured = Some(false);
        assert!(codes(&validate_selection_request(&no_cloud).warnings)
            .contains(&"a1_will_not_apply_no_cloud_project"));
    }

    #[test]
    #[allow(clippy::too_many_lines)] // systematic matrix: one block per candidate family
    fn matrix_lists_intervals_and_o4_context() {
        // Malformed function names reject, naming the entry;
        // descriptor form is accepted; duplicates warn.
        for bad in [
            "check",
            "com.example..check",
            "com.example.Lic.*",
            "com.example.Lic.check()",
            "com/example/Lic.check",
            "9com.example.Lic.check",
        ] {
            let mut req = request(
                ProfileBase::Custom,
                &[(ModuleId::V1, true, None)],
                ValidationMode::Local,
            );
            req.selection.v1_functions = vec![bad.to_owned()];
            let result = validate_selection_request(&req);
            assert!(!result.valid, "{bad} must reject");
            assert!(codes(&result.errors).contains(&"function_name_malformed"));
            assert!(result.errors[0].message.contains(bad));
        }
        let mut dup = request(
            ProfileBase::Custom,
            &[(ModuleId::O3, true, None), (ModuleId::V1, true, None)],
            ValidationMode::Local,
        );
        dup.selection.o3_functions = vec![
            "com.example.Lic.check".to_owned(),
            "Lcom/example/Lic;.check".to_owned(),
        ];
        dup.selection.v1_functions = vec!["com.example.Other.run".to_owned()];
        let dup_result = validate_selection_request(&dup);
        assert!(dup_result.valid, "{:?}", dup_result.errors);
        assert!(codes(&dup_result.warnings).contains(&"duplicate_list_entry"));
        // O3 list without O3 warns (the Fase 1 gap).
        let mut orphan = request(ProfileBase::Custom, &[], ValidationMode::Local);
        orphan.selection.o3_functions = vec!["com.example.Lic.check".to_owned()];
        assert!(codes(&validate_selection_request(&orphan).warnings)
            .contains(&"o3_functions_without_o3"));
        // Explicit interval 0 rejects instead of defaulting.
        let mut zero = request(
            ProfileBase::Custom,
            &[(ModuleId::M1, true, None)],
            ValidationMode::Local,
        );
        zero.selection.watchdog_interval_seconds = Some(0);
        let zero_result = validate_selection_request(&zero);
        assert!(!zero_result.valid);
        assert!(codes(&zero_result.errors).contains(&"interval_out_of_range"));
        // O4 context: known blocker warns (no list) or rejects
        // (named list); clean context is silent on the contract.
        for (context, named, valid, code) in [
            (
                SelectionValidationContext {
                    apk_min_sdk: Some(26),
                    ..Default::default()
                },
                false,
                true,
                "o4_will_not_apply",
            ),
            (
                SelectionValidationContext {
                    has_native_libraries: Some(true),
                    ..Default::default()
                },
                true,
                false,
                "o4_named_asset_cannot_seal",
            ),
            (
                SelectionValidationContext {
                    data_protection: Some(false),
                    ..Default::default()
                },
                false,
                true,
                "o4_will_not_apply",
            ),
            (
                SelectionValidationContext {
                    eligible_asset_count: Some(0),
                    ..Default::default()
                },
                false,
                true,
                "o4_will_not_apply",
            ),
        ] {
            let mut req = request(
                ProfileBase::Custom,
                &[(ModuleId::O4, true, None)],
                ValidationMode::Local,
            );
            req.context = context;
            if named {
                req.selection.o4_assets = vec!["assets/a.bin".to_owned()];
            }
            let result = validate_selection_request(&req);
            assert_eq!(result.valid, valid, "{code}");
            let all: Vec<&str> = codes(&result.errors)
                .into_iter()
                .chain(codes(&result.warnings))
                .collect();
            assert!(all.contains(&code), "{code} in {all:?}");
        }
        let mut clean = request(
            ProfileBase::Custom,
            &[(ModuleId::O4, true, None)],
            ValidationMode::Local,
        );
        clean.context = SelectionValidationContext {
            apk_min_sdk: Some(28),
            has_native_libraries: Some(false),
            eligible_asset_count: Some(3),
            data_protection: Some(true),
            ..SelectionValidationContext::default()
        };
        let clean_result = validate_selection_request(&clean);
        assert!(clean_result.valid);
        assert!(!codes(&clean_result.warnings)
            .iter()
            .any(|c| c.starts_with("o4_")));
        // Guard known unbound: R6 (and every guard-bound
        // module) warns will-not-apply.
        let mut unbound = request(
            ProfileBase::Custom,
            &[(ModuleId::R6, true, None)],
            ValidationMode::Local,
        );
        unbound.context.guard_bound = Some(false);
        assert!(codes(&validate_selection_request(&unbound).warnings)
            .contains(&"module_will_not_apply_without_guard"));
        // O3 scope by preset: Standard inert, Custom
        // all-eligible, Maximum silent (verified behaviour).
        for (base, expected) in [
            (ProfileBase::Standard, Some("o3_without_functions_inert")),
            (ProfileBase::Hardened, Some("o3_without_functions_inert")),
            (
                ProfileBase::Custom,
                Some("o3_without_functions_all_eligible"),
            ),
            (ProfileBase::Maximum, None),
        ] {
            let result = validate_selection_request(&request(
                base,
                &[(ModuleId::O3, true, None)],
                ValidationMode::Local,
            ));
            let found = codes(&result.warnings)
                .into_iter()
                .find(|c| c.starts_with("o3_without_functions"));
            assert_eq!(found, expected, "{base}");
        }
    }

    #[test]
    fn compatibility_rules_cover_every_validator_code_and_are_reachable() {
        // Every code in the matrix has a rule with severity,
        // condition and description; ids are unique.
        let mut ids = BTreeSet::new();
        for rule in COMPATIBILITY_RULES {
            assert!(ids.insert(rule.id), "duplicate rule {}", rule.id);
            assert!(matches!(rule.severity, "error" | "warning"), "{}", rule.id);
            assert!(!rule.condition.is_empty() && !rule.description.is_empty());
            for module in rule.module_ids {
                assert!(
                    ModuleId::ALL.iter().any(|id| id.as_str() == *module),
                    "rule {} names unknown module {module}",
                    rule.id
                );
            }
        }
        // The validator's code set, pinned: adding a code
        // without a rule (or a rule without a code) fails here.
        let expected: BTreeSet<&str> = [
            "interval_out_of_range",
            "o4_asset_path_invalid",
            "o4_asset_in_both_lists",
            "o4_named_asset_cannot_seal",
            "function_name_malformed",
            "o3_v1_same_function",
            "interval_without_module",
            "m2_without_m1",
            "m4_without_m1",
            "o4_lists_without_o4",
            "o4_will_not_apply",
            "o4_contract_unverified",
            "duplicate_list_entry",
            "o3_no_list_v1_marked_exclusion",
            "o3_without_functions_all_eligible",
            "o3_without_functions_inert",
            "o3_functions_without_o3",
            "v1_without_functions",
            "v1_functions_without_v1",
            "signal_only_response_capped",
            "r7_prevention_regardless_of_response",
            "preset_module_disabled",
            "response_on_disabled_module",
            "maximum_response_overridden",
            "response_not_configurable_inert",
            "m3_disabled_zeroization_unconditional",
            "a1_needs_internet",
            "a1_local_not_applied",
            "a1_online_fail_closed_no_server",
            "a1_mixed_pending_no_server",
            "a1_will_not_apply_no_cloud_project",
            "validation_mode_without_a1",
            "cached_verdict_without_a1",
            "cached_verdict_local_mode",
            "cached_verdict_complement_only",
            "a2_queue_local_no_delivery",
            "m4_close_a2_report_order",
            "module_will_not_apply_without_guard",
            "multiprocess_guard_per_process",
            "direct_boot_aware_neutralized",
            "empty_selection",
        ]
        .into_iter()
        .collect();
        assert_eq!(ids, expected);
        // Source pin: each rule id appears in the validator.
        let validator_source = include_str!("modules.rs");
        for id in &ids {
            assert!(
                validator_source.contains(&format!("\"{id}\"")),
                "rule {id} has no validator code"
            );
        }
    }

    #[test]
    fn multiprocess_facts_warn_and_direct_boot_neutralizes() {
        // Bloqueo 3: declared secondary processes (a manifest
        // fact, filled by server preflight) validate with the
        // honest per-process warning naming them; a known
        // single-process app is silent; directBootAware
        // validates with the neutralization warning naming
        // each component (it is rewritten to "false" in the
        // guarded manifest, never allowed pre-unlock and
        // never a build refusal). Unknown facts say nothing.
        let mut multi = request(ProfileBase::Standard, &[], ValidationMode::Local);
        multi.context.declared_processes = Some(vec![":vpn".to_owned(), ":sync".to_owned()]);
        multi.context.direct_boot_aware = Some(false);
        let result = validate_selection_request(&multi);
        assert!(result.valid, "{:?}", result.errors);
        let warning = result
            .warnings
            .iter()
            .find(|w| w.code == "multiprocess_guard_per_process")
            .unwrap_or_else(|| unreachable!());
        assert!(warning.message.contains(":vpn") && warning.message.contains(":sync"));
        assert!(warning.message.contains("per process"));
        let mut single = request(ProfileBase::Standard, &[], ValidationMode::Local);
        single.context.declared_processes = Some(Vec::new());
        single.context.direct_boot_aware = Some(false);
        let result = validate_selection_request(&single);
        assert!(result.valid);
        assert!(!codes(&result.warnings).contains(&"multiprocess_guard_per_process"));
        let mut aware = request(ProfileBase::Maximum, &[], ValidationMode::Local);
        aware.context.direct_boot_aware = Some(true);
        aware.context.direct_boot_components = Some(vec![
            "<service> com.google.mlkit.common.internal.MlKitComponentDiscoveryService".to_owned(),
            "<service> androidx.room.MultiInstanceInvalidationService".to_owned(),
        ]);
        let result = validate_selection_request(&aware);
        assert!(result.valid, "{:?}", result.errors);
        let warning = result
            .warnings
            .iter()
            .find(|w| w.code == "direct_boot_aware_neutralized")
            .unwrap_or_else(|| unreachable!());
        assert!(warning.message.contains("directBootAware"));
        assert!(warning.message.contains("MlKitComponentDiscoveryService"));
        assert!(warning.message.contains("MultiInstanceInvalidationService"));
        assert!(warning.message.contains("after unlock"));
        // Known-no-direct-boot is silent on the rule.
        assert!(!codes(&validate_selection_request(&single).warnings)
            .contains(&"direct_boot_aware_neutralized"));
        // The client JSON shape carries no process fact: a
        // client claiming one is a malformed request, and a
        // parsed request starts with unknown facts.
        let claimed = validate_selection_json(
            r#"{"schema_version":3,"preset":"standard","context":{"declared_processes":[":vpn"]}}"#,
        );
        let value: serde_json::Value =
            serde_json::from_str(&claimed).unwrap_or_else(|_| unreachable!());
        assert_eq!(value["valid"], false);
        assert_eq!(value["errors"][0]["code"], "malformed_request");
        let parsed = parse_selection_request_json(r#"{"schema_version":3,"preset":"standard"}"#)
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(parsed.context.declared_processes, None);
        assert_eq!(parsed.context.direct_boot_aware, None);
        assert_eq!(parsed.context.direct_boot_components, None);
    }

    #[test]
    fn validation_json_contract_is_fixed_and_never_guesses() {
        let ok = validate_selection_json(
            r#"{"schema_version":3,"preset":"custom","validation_mode":"mixed",
                "cached_verdict_opt_in":true,
                "modules":[{"id":"a1","enabled":true},{"id":"r2","enabled":true,"response":"degrade"}],
                "context":{"cloud_project_configured":false}}"#,
        );
        let value: serde_json::Value = serde_json::from_str(&ok).unwrap_or_else(|_| unreachable!());
        assert_eq!(value["schema_version"], 3);
        assert_eq!(value["valid"], true);
        assert_eq!(value["resolved"]["preset"], "custom");
        assert_eq!(value["resolved"]["validation_mode"], "mixed");
        assert_eq!(value["resolved"]["cached_verdict_opt_in"], true);
        assert_eq!(value["resolved"]["m1_interval_seconds"], 5);
        let warning_codes: Vec<&str> = value["warnings"]
            .as_array()
            .unwrap_or_else(|| unreachable!())
            .iter()
            .map(|w| w["code"].as_str().unwrap_or_else(|| unreachable!()))
            .collect();
        assert!(warning_codes.contains(&"a1_will_not_apply_no_cloud_project"));
        assert!(warning_codes.contains(&"cached_verdict_complement_only"));
        // Invalid combination: resolved null, exact error code.
        let overlap = validate_selection_json(
            r#"{"schema_version":3,"preset":"custom",
                "modules":[{"id":"o3","enabled":true},{"id":"v1","enabled":true}],
                "o3_functions":["com.example.Lic.check"],
                "v1_functions":["Lcom/example/Lic;.check"]}"#,
        );
        let value: serde_json::Value =
            serde_json::from_str(&overlap).unwrap_or_else(|_| unreachable!());
        assert_eq!(value["valid"], false);
        assert_eq!(value["resolved"], serde_json::Value::Null);
        assert_eq!(value["errors"][0]["code"], "o3_v1_same_function");
        // Malformed requests: stable codes, never a guess.
        for (input, code) in [
            (r#"{"schema_version":1}"#, "unsupported_schema_version"),
            (r#"{"schema_version":3,"preset":"ultra"}"#, "unknown_preset"),
            (
                r#"{"schema_version":3,"validation_mode":"sometimes"}"#,
                "unknown_validation_mode",
            ),
            (
                r#"{"schema_version":3,"modules":[{"id":"z9","enabled":true}]}"#,
                "unknown_module",
            ),
            (
                r#"{"schema_version":3,"modules":[{"id":"r1","enabled":true,"response":"explode"}]}"#,
                "unknown_response",
            ),
            (
                r#"{"schema_version":3,"modules":[{"id":"r1","enabled":true},{"id":"r1","enabled":false}]}"#,
                "duplicate_module",
            ),
            (r#"{"schema_version":3,"price":3}"#, "malformed_request"),
            ("not json", "malformed_request"),
        ] {
            let value: serde_json::Value = serde_json::from_str(&validate_selection_json(input))
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(value["valid"], false, "{input}");
            assert_eq!(value["errors"][0]["code"], code, "{input}");
        }
    }

    #[test]
    fn parse_selection_request_json_matches_the_json_contract() {
        // Fase 3 Grupo 1: the server parses the same document
        // validate_selection_json answers, then validates and
        // protects from the structured request. Both paths must
        // agree on the request and on every malformed code.
        let parsed = parse_selection_request_json(
            r#"{"schema_version":3,"preset":"custom","validation_mode":"mixed",
                "cached_verdict_opt_in":true,
                "modules":[{"id":"r2","enabled":true,"response":"degrade"}],
                "v1_functions":["com.example.Lic.check"],
                "m1_interval_seconds":9,
                "context":{"cloud_project_configured":false}}"#,
        )
        .unwrap_or_else(|_| unreachable!());
        assert_eq!(parsed.base, ProfileBase::Custom);
        assert_eq!(parsed.validation_mode, ValidationMode::Mixed);
        assert!(parsed.context.cached_verdict_opt_in);
        assert_eq!(parsed.context.cloud_project_configured, Some(false));
        assert_eq!(parsed.selection.watchdog_interval_seconds, Some(9));
        assert_eq!(
            parsed.selection.v1_functions,
            vec!["com.example.Lic.check".to_owned()]
        );
        let choice = parsed
            .selection
            .choices
            .get(&ModuleId::R2)
            .unwrap_or_else(|| unreachable!());
        assert!(choice.enabled);
        assert_eq!(choice.response, Some(ModuleResponse::Degrade));
        for (input, code) in [
            (r#"{"schema_version":1}"#, "unsupported_schema_version"),
            (r#"{"schema_version":3,"preset":"ultra"}"#, "unknown_preset"),
            ("not json", "malformed_request"),
        ] {
            let issue = parse_selection_request_json(input)
                .err()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(issue.code, code, "{input}");
            let value: serde_json::Value = serde_json::from_str(&validate_selection_json(input))
                .unwrap_or_else(|_| unreachable!());
            assert_eq!(value["errors"][0]["code"], code, "{input}");
            assert_eq!(value["errors"][0]["message"], issue.message, "{input}");
        }
    }
}
