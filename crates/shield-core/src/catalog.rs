//! Fase 2 Grupo 1 — the client catalog: modules, presets,
//! responses and validation modes as one versioned JSON
//! document.
//!
//! This is the data contract the Fase 3 server serves and the
//! Fase 4 client app renders. The client is a **native Android
//! app, almost all C++ with the minimum indispensable Kotlin**,
//! so the contract is deliberately plain: simple stable fields,
//! every enum as a stable string (`"close"`, `"mixed"`,
//! `"obfuscation"`), no Rust- or Kotlin-only types, no optional
//! fields that come and go — a field that does not apply is
//! `null`, `false` or `[]`, never absent, so a C++ parser can
//! rely on one fixed shape per schema version.
//!
//! Everything here is **derived** from the registry
//! ([`MODULE_REGISTRY`]), the preset cards ([`PRESET_CARDS`]),
//! [`preset_modules`] and [`default_response_for`]: the catalog
//! cannot diverge from what a build actually selects, because
//! there is no second copy of the facts to drift. Emission is
//! deterministic — same registry, same bytes — so the server
//! can cache and diff it.
//!
//! The field-by-field contract lives in
//! `docs/CLIENT-CATALOG.md`. Two rules the catalog never
//! breaks: no price or billing model is baked in (pricing is
//! undecided), and no Google Cloud project number travels in
//! it (A1 records not applied without the protector user's own
//! number, which is never invented).

use crate::modules::{
    default_response_for, module_card, module_version, preset_modules, IntervalRequirement,
    ModuleCard, ModuleId, ModuleRequirements, PresetCard, MODULE_REGISTRY, PRESET_BASES,
    PRESET_CARDS,
};
use crate::ProfileBase;
use nexora_shield_integrity::{ModuleResponse, ValidationMode};
use serde::Serialize;

/// Version of the catalog JSON shape. Bump on any breaking
/// change (field removed/renamed, enum string changed,
/// semantics changed); additive fields still bump it so the
/// native client can pin the exact shape it was built against.
/// Schema 2 (Fase 2 Grupo 2) adds `compatibility_rules`: the
/// selection matrix as declarative data. Schema 3 (Bloqueo
/// 3, multiproceso) adds the multiprocess warning and the
/// direct-boot error to that matrix and states the
/// per-process limits on the A2/M1 cards. Schema 4: the
/// direct-boot error becomes the
/// `direct_boot_aware_neutralized` warning (boolean
/// `directBootAware="true"` is rewritten to `"false"` in
/// the guarded manifest; the components start after
/// unlock, named in the warning).
pub const CLIENT_CATALOG_SCHEMA_VERSION: u32 = 4;

/// The whole catalog document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientCatalog {
    pub schema_version: u32,
    pub modules: Vec<CatalogModule>,
    pub presets: Vec<CatalogPreset>,
    pub responses: Vec<CatalogResponse>,
    pub validation_modes: Vec<CatalogValidationMode>,
    /// Fase 2 Grupo 2: the compatibility matrix as data, so
    /// the client can show incompatibilities without
    /// reimplementing rules. Exact evaluation stays in the
    /// selection-validation API (several rules depend on
    /// preset defaults, list contents or APK facts).
    pub compatibility_rules: Vec<CatalogCompatibilityRule>,
}

/// One compatibility rule in the catalog: stable id (the code
/// validation findings carry), severity, modules involved,
/// stable condition string and plain-words description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CatalogCompatibilityRule {
    pub id: &'static str,
    pub severity: &'static str,
    pub module_ids: Vec<&'static str>,
    pub condition: &'static str,
    pub description: &'static str,
}

/// The compatibility matrix as catalog data, derived from
/// [`crate::selection_validation::COMPATIBILITY_RULES`] so the
/// catalog and the validator cannot diverge.
#[must_use]
pub fn catalog_compatibility_rules() -> Vec<CatalogCompatibilityRule> {
    crate::selection_validation::COMPATIBILITY_RULES
        .iter()
        .map(|rule| CatalogCompatibilityRule {
            id: rule.id,
            severity: rule.severity,
            module_ids: rule.module_ids.to_vec(),
            condition: rule.condition,
            description: rule.description,
        })
        .collect()
}

/// One module card in the catalog: the registry card plus the
/// derived preset membership and default responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CatalogModule {
    /// Stable id (`o1` … `a2`), as written in a profile and
    /// recorded in `guard.v1`.
    pub id: &'static str,
    /// Stable family string (`obfuscation`, `virtualization`,
    /// `rasp`, `memory`, `attestation`).
    pub kind: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    /// What it does NOT do — always present, never empty.
    pub limits: &'static str,
    pub cost: &'static str,
    pub requires: &'static str,
    pub incompatible_with: &'static str,
    /// Module ids it cannot cover the same function as.
    pub incompatible_module_ids: Vec<&'static str>,
    /// Root/emulator: the signal alone never blocks.
    pub signal_only: bool,
    /// Whether the client may offer a response picker. When
    /// false, a configured response is recorded but inert.
    pub response_configurable: bool,
    /// Responses the client may offer, stable strings.
    pub allowed_responses: Vec<&'static str>,
    /// Behaviour version recorded in `guard.v1`.
    pub module_version: u32,
    /// Presets that include this module by default, in preset
    /// order. Derived from [`preset_modules`].
    pub presets_included: Vec<&'static str>,
    /// Default response under each preset. Derived from
    /// [`default_response_for`]; meaningful even for a preset
    /// that does not include the module (the default if the
    /// user adds it there).
    pub default_response_by_preset: CatalogDefaultResponses,
    pub requirements: CatalogRequirements,
}

/// Default response per preset, fixed shape for the C++ client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CatalogDefaultResponses {
    pub standard: &'static str,
    pub hardened: &'static str,
    pub maximum: &'static str,
    pub custom: &'static str,
}

/// Structured module requirements, fixed shape: a field that
/// does not apply is `null` / `false` / `[]`, never absent.
/// Field semantics are documented on
/// [`crate::modules::ModuleRequirements`] and in
/// `docs/CLIENT-CATALOG.md`.
// Same plain-contract bools as `ModuleRequirements`, mirrored
// one-to-one into JSON for the native client.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CatalogRequirements {
    pub min_sdk: Option<u32>,
    pub requires_guard_bound: bool,
    pub requires_data_protection: bool,
    pub requires_internet: bool,
    pub requires_server_transport: bool,
    pub requires_cloud_project_number: bool,
    /// Validation modes in which the module can apply; empty
    /// means any mode.
    pub validation_modes: Vec<&'static str>,
    /// Profile keys the module reads besides its `modules:`
    /// entry.
    pub profile_keys: Vec<&'static str>,
    pub function_list_required: bool,
    pub interval: Option<CatalogInterval>,
    pub max_asset_bytes: Option<u64>,
    pub no_native_libraries: bool,
    pub direct_asset_manager_open_only: bool,
    pub vm_max_registers: Option<u32>,
    pub vm_max_instructions: Option<u32>,
    pub vm_max_int_parameters: Option<u32>,
}

/// A configurable periodic interval (M1, M2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CatalogInterval {
    pub profile_key: &'static str,
    pub default_seconds: u64,
    pub min_seconds: u64,
    pub max_seconds: u64,
}

/// One preset as a product, with its derived module list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CatalogPreset {
    /// Stable id (`standard`, `hardened`, `maximum`, `custom`).
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub audience: &'static str,
    pub response_summary: &'static str,
    pub warnings: Vec<&'static str>,
    pub min_sdk: u32,
    /// Derived from the module set: false in every preset
    /// today (attestation is off by default, always).
    pub attestation_on_by_default: bool,
    /// Validation mode a build starts in unless the user picks
    /// another: `local` (no server round-trip by default).
    pub validation_mode_default: &'static str,
    /// Modules included by default, registry order, each with
    /// its derived default response under this preset.
    pub modules: Vec<CatalogPresetModule>,
}

/// One module inside a preset, with its default response there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CatalogPresetModule {
    pub id: &'static str,
    pub default_response: &'static str,
}

/// One configurable response, in plain words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CatalogResponse {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
}

/// One validation mode, in plain words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CatalogValidationMode {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
}

fn catalog_requirements(requirements: &ModuleRequirements) -> CatalogRequirements {
    CatalogRequirements {
        min_sdk: requirements.min_sdk,
        requires_guard_bound: requirements.requires_guard_bound,
        requires_data_protection: requirements.requires_data_protection,
        requires_internet: requirements.requires_internet,
        requires_server_transport: requirements.requires_server_transport,
        requires_cloud_project_number: requirements.requires_cloud_project_number,
        validation_modes: requirements
            .validation_modes
            .iter()
            .map(|mode| mode.as_str())
            .collect(),
        profile_keys: requirements.profile_keys.to_vec(),
        function_list_required: requirements.function_list_required,
        interval: requirements
            .interval
            .map(|interval: IntervalRequirement| CatalogInterval {
                profile_key: interval.profile_key,
                default_seconds: interval.default_seconds,
                min_seconds: interval.min_seconds,
                max_seconds: interval.max_seconds,
            }),
        max_asset_bytes: requirements.max_asset_bytes,
        no_native_libraries: requirements.no_native_libraries,
        direct_asset_manager_open_only: requirements.direct_asset_manager_open_only,
        vm_max_registers: requirements.vm_max_registers,
        vm_max_instructions: requirements.vm_max_instructions,
        vm_max_int_parameters: requirements.vm_max_int_parameters,
    }
}

fn catalog_module(card: &ModuleCard) -> CatalogModule {
    CatalogModule {
        id: card.id.as_str(),
        kind: card.kind.as_str(),
        name: card.name,
        description: card.description,
        limits: card.limits,
        cost: card.cost,
        requires: card.requires,
        incompatible_with: card.incompatible_with,
        incompatible_module_ids: card
            .incompatible_module_ids
            .iter()
            .map(|id| id.as_str())
            .collect(),
        signal_only: card.signal_only,
        response_configurable: card.response_configurable,
        allowed_responses: card
            .allowed_responses
            .iter()
            .map(|response| response.as_str())
            .collect(),
        module_version: module_version(card.id),
        presets_included: PRESET_BASES
            .iter()
            .filter(|base| preset_modules(**base).contains(&card.id))
            .map(|base| base.as_str())
            .collect(),
        default_response_by_preset: CatalogDefaultResponses {
            standard: default_response_for(card.id, ProfileBase::Standard).as_str(),
            hardened: default_response_for(card.id, ProfileBase::Hardened).as_str(),
            maximum: default_response_for(card.id, ProfileBase::Maximum).as_str(),
            custom: default_response_for(card.id, ProfileBase::Custom).as_str(),
        },
        requirements: catalog_requirements(&card.requirements),
    }
}

fn catalog_preset(card: &PresetCard) -> CatalogPreset {
    CatalogPreset {
        id: card.base.as_str(),
        name: card.name,
        description: card.description,
        audience: card.audience,
        response_summary: card.response_summary,
        warnings: card.warnings.to_vec(),
        min_sdk: card.min_sdk,
        attestation_on_by_default: card.attestation_on_by_default(),
        validation_mode_default: ValidationMode::Local.as_str(),
        modules: card
            .modules()
            .iter()
            .map(|id| CatalogPresetModule {
                id: id.as_str(),
                default_response: card.default_response(*id).as_str(),
            })
            .collect(),
    }
}

/// The four responses, strongest first, in plain words. The
/// descriptions state what the runtime actually does — in
/// particular `close` denies and poisons, and only M4 with a
/// grave signal terminates the process.
#[must_use]
pub fn catalog_responses() -> Vec<CatalogResponse> {
    vec![
        CatalogResponse {
            id: ModuleResponse::Close.as_str(),
            name: "Cerrar / denegar",
            description: "La operación protegida se deniega y la derivación de contenido se envenena. Si además M4 está aplicado y la señal es grave, se borra el material de llave vivo y el proceso se cierra de inmediato y en silencio.",
        },
        CatalogResponse {
            id: ModuleResponse::Degrade.as_str(),
            name: "Degradar",
            description: "La operación protegida se deniega y la app sigue viva en estado degradado.",
        },
        CatalogResponse {
            id: ModuleResponse::Notify.as_str(),
            name: "Avisar",
            description: "Se registra el evento. En los módulos de detección la operación sigue; en M4 (respuesta ante captura) notify degrada: las operaciones protegidas se deniegan y la app sigue viva.",
        },
        CatalogResponse {
            id: ModuleResponse::LogOnly.as_str(),
            name: "Solo registrar",
            description: "Se registra el evento y nada más cambia.",
        },
    ]
}

/// The three validation modes, in plain words, with the Fase 3
/// server limit stated where it applies.
#[must_use]
pub fn catalog_validation_modes() -> Vec<CatalogValidationMode> {
    vec![
        CatalogValidationMode {
            id: ValidationMode::Local.as_str(),
            name: "Local",
            description: "Solo comprobaciones en el dispositivo, sin servidor. Es el modo por defecto. A1 no verifica nada en este modo y queda registrado como no aplicado si se selecciona.",
        },
        CatalogValidationMode {
            id: ValidationMode::Mixed.as_str(),
            name: "Mixta",
            description: "La app funciona sin internet con las comprobaciones locales y verifica con el servidor al reconectar; si el servidor detecta manipulación, la bloquea. El servidor es Fase 3 y aún no existe: hoy la verificación queda pendiente.",
        },
        CatalogValidationMode {
            id: ValidationMode::Online.as_str(),
            name: "En línea",
            description: "Sin veredicto del servidor la app no arranca (fail-closed). El servidor es Fase 3 y aún no existe: hoy un build en línea con A1 no arrancará hasta que exista el transporte.",
        },
    ]
}

/// Build the full catalog from the registry and preset cards.
/// Deterministic: registry order for modules, preset order for
/// presets, fixed order for responses and validation modes.
#[must_use]
pub fn client_catalog() -> ClientCatalog {
    ClientCatalog {
        schema_version: CLIENT_CATALOG_SCHEMA_VERSION,
        modules: MODULE_REGISTRY.iter().map(catalog_module).collect(),
        presets: PRESET_CARDS.iter().map(catalog_preset).collect(),
        responses: catalog_responses(),
        validation_modes: catalog_validation_modes(),
        compatibility_rules: catalog_compatibility_rules(),
    }
}

/// The catalog as pretty JSON with a trailing newline — the
/// exact bytes the Fase 3 server serves. Deterministic for a
/// given registry, so two emissions are byte-identical.
///
/// # Panics
///
/// Never in practice: the catalog contains only strings,
/// numbers, booleans and lists of them, which always
/// serialize. A panic here would be a programming error in
/// this crate, not bad input.
#[must_use]
pub fn client_catalog_json() -> String {
    let mut json = serde_json::to_string_pretty(&client_catalog())
        .unwrap_or_else(|_| unreachable!("catalog serialization cannot fail"));
    json.push('\n');
    json
}

/// The catalog entry for one module id (same derivation as
/// [`client_catalog`], for callers that need a single card).
#[must_use]
pub fn catalog_module_for(id: ModuleId) -> CatalogModule {
    catalog_module(module_card(id))
}

#[cfg(test)]
mod tests {
    use super::{client_catalog, client_catalog_json, CLIENT_CATALOG_SCHEMA_VERSION};
    use crate::modules::{default_response_for, preset_modules, ModuleId, PRESET_BASES};
    use crate::ProfileBase;

    #[test]
    fn catalog_json_is_valid_deterministic_and_versioned() {
        let first = client_catalog_json();
        let second = client_catalog_json();
        assert_eq!(first, second, "catalog emission must be deterministic");
        assert!(first.ends_with('\n'));
        let value: serde_json::Value =
            serde_json::from_str(&first).unwrap_or_else(|_| unreachable!());
        assert_eq!(value["schema_version"], CLIENT_CATALOG_SCHEMA_VERSION);
        assert_eq!(value["modules"].as_array().map(Vec::len), Some(18));
        assert_eq!(value["presets"].as_array().map(Vec::len), Some(4));
        assert_eq!(value["responses"].as_array().map(Vec::len), Some(4));
        assert_eq!(value["validation_modes"].as_array().map(Vec::len), Some(3));
        assert_eq!(
            value["compatibility_rules"].as_array().map(Vec::len),
            Some(crate::selection_validation::COMPATIBILITY_RULES.len())
        );
        for rule in value["compatibility_rules"]
            .as_array()
            .unwrap_or_else(|| unreachable!())
        {
            for field in ["id", "severity", "module_ids", "condition", "description"] {
                assert!(rule.get(field).is_some(), "rule missing {field}");
            }
        }
        // Fixed shape: every module carries every field, with
        // null/false/[] instead of absence (native C++ client).
        for module in value["modules"]
            .as_array()
            .unwrap_or_else(|| unreachable!())
        {
            for field in [
                "id",
                "kind",
                "name",
                "description",
                "limits",
                "cost",
                "requires",
                "incompatible_with",
                "incompatible_module_ids",
                "signal_only",
                "response_configurable",
                "allowed_responses",
                "module_version",
                "presets_included",
                "default_response_by_preset",
                "requirements",
            ] {
                assert!(
                    module.get(field).is_some(),
                    "module {} missing field {field}",
                    module["id"]
                );
            }
            assert_ne!(module["limits"], "", "limits empty for {}", module["id"]);
            let requirements = &module["requirements"];
            for field in [
                "min_sdk",
                "requires_guard_bound",
                "requires_data_protection",
                "requires_internet",
                "requires_server_transport",
                "requires_cloud_project_number",
                "validation_modes",
                "profile_keys",
                "function_list_required",
                "interval",
                "max_asset_bytes",
                "no_native_libraries",
                "direct_asset_manager_open_only",
                "vm_max_registers",
                "vm_max_instructions",
                "vm_max_int_parameters",
            ] {
                assert!(
                    requirements.get(field).is_some(),
                    "module {} requirements missing {field}",
                    module["id"]
                );
            }
        }
    }

    #[test]
    fn catalog_derives_from_registry_and_presets_without_diverging() {
        let catalog = client_catalog();
        // Modules in registry order, ids round-trip.
        for (entry, id) in catalog.modules.iter().zip(ModuleId::ALL) {
            assert_eq!(entry.id, id.as_str());
            assert_eq!(entry.module_version, 2);
            // presets_included and defaults match the functions.
            for base in PRESET_BASES {
                let included = preset_modules(base).contains(&id);
                assert_eq!(
                    entry.presets_included.contains(&base.as_str()),
                    included,
                    "{id} preset membership for {}",
                    base.as_str()
                );
                let derived = match base {
                    ProfileBase::Standard => entry.default_response_by_preset.standard,
                    ProfileBase::Hardened => entry.default_response_by_preset.hardened,
                    ProfileBase::Maximum => entry.default_response_by_preset.maximum,
                    ProfileBase::Custom => entry.default_response_by_preset.custom,
                };
                assert_eq!(derived, default_response_for(id, base).as_str());
            }
        }
        // Presets in order; module lists and defaults derived.
        for (preset, base) in catalog.presets.iter().zip(PRESET_BASES) {
            assert_eq!(preset.id, base.as_str());
            assert!(!preset.attestation_on_by_default);
            assert_eq!(preset.validation_mode_default, "local");
            let expected: Vec<&str> = preset_modules(base).iter().map(|id| id.as_str()).collect();
            let actual: Vec<&str> = preset.modules.iter().map(|m| m.id).collect();
            assert_eq!(actual, expected, "preset {} modules", preset.id);
            for module in &preset.modules {
                let id = module
                    .id
                    .parse::<ModuleId>()
                    .unwrap_or_else(|_| unreachable!());
                assert_eq!(
                    module.default_response,
                    default_response_for(id, base).as_str()
                );
            }
        }
        // Responses and validation modes are the stable strings.
        let response_ids: Vec<&str> = catalog.responses.iter().map(|r| r.id).collect();
        assert_eq!(response_ids, ["close", "degrade", "notify", "log-only"]);
        let mode_ids: Vec<&str> = catalog.validation_modes.iter().map(|m| m.id).collect();
        assert_eq!(mode_ids, ["local", "mixed", "online"]);
    }

    #[test]
    fn catalog_bakes_in_no_pricing_and_no_cloud_project_number() {
        // Pricing is undecided: no price-shaped key anywhere.
        fn scan_keys(value: &serde_json::Value, path: &str) {
            match value {
                serde_json::Value::Object(map) => {
                    for (key, child) in map {
                        let lower = key.to_lowercase();
                        assert!(
                            !lower.contains("price")
                                && !lower.contains("precio")
                                && !lower.contains("billing")
                                && !lower.contains("subscription"),
                            "pricing key {key} at {path}"
                        );
                        scan_keys(child, &format!("{path}.{key}"));
                    }
                }
                serde_json::Value::Array(items) => {
                    for (index, item) in items.iter().enumerate() {
                        scan_keys(item, &format!("{path}[{index}]"));
                    }
                }
                _ => {}
            }
        }
        let value: serde_json::Value =
            serde_json::from_str(&client_catalog_json()).unwrap_or_else(|_| unreachable!());
        scan_keys(&value, "$");
        // A1 needs the protector user's own Cloud project
        // number; the catalog states the requirement and
        // carries no number of its own.
        let a1 = client_catalog()
            .modules
            .into_iter()
            .find(|module| module.id == "a1")
            .unwrap_or_else(|| unreachable!());
        assert!(a1.requirements.requires_cloud_project_number);
        assert_eq!(a1.requirements.validation_modes, ["mixed", "online"]);
        assert_eq!(a1.presets_included, Vec::<&str>::new());
    }
}
