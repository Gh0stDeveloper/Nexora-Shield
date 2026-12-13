//! Fase 1 module registry, selection, presets and validation —
//! the scaffold the behaviour groups build against (plan
//! `plan-protecciones-nivel-top.md` §1, §2).
//!
//! This module contains NO module behaviour. It is the contract:
//!
//! * the **registry** ([`MODULE_REGISTRY`]) — one card per module
//!   with id, plain-words name, what it does, what it costs, what
//!   it needs and what it does not combine with. This is the card
//!   the client app shows the user (plan §2.1).
//! * the **selection** ([`ModuleSelection`], parsed from the
//!   `modules:` section of a user profile) and the **resolved
//!   selection** ([`ResolvedModuleSelection`], preset defaults +
//!   explicit overrides + validation).
//! * the **presets** (plan §2.2): Standard, Hardened, Maximum,
//!   Custom — see [`preset_modules`].
//! * the **compatibility validation** (plan §2.3):
//!   [`validate_selection`], with exact errors for what is
//!   rejected and recorded warnings for what is only advised.
//! * the **preset cards** ([`PRESET_CARDS`], Fase 2 Grupo 1):
//!   Standard/Hardened/Maximum/Custom as a product — name, what
//!   it includes and why, who it is for, which response it uses
//!   and its honest warnings. The module list and the default
//!   responses are always derived from [`preset_modules`] and
//!   [`default_response_for`]; the card never duplicates them.
//! * the **client catalog** (`crate::catalog`, Fase 2 Grupo 1):
//!   the versioned JSON contract the Fase 3 server and the
//!   Fase 4 native client app consume, emitted from this
//!   registry so cards, presets and catalog cannot diverge.
//!
//! # Where the behaviour groups hook in
//!
//! * The executor receives the resolved selection on
//!   [`ResolvedUserProfile::modules`](crate::ResolvedUserProfile)
//!   and attaches it to the runtime plan with
//!   `AndroidRuntimePlan::with_modules`. The packer records it in
//!   `guard.v1` through [`ResolvedModuleSelection::applied_modules`]
//!   — that is the only thing the scaffold wires end to end.
//! * A module group reads the selection at its own stage with
//!   [`ResolvedModuleSelection::is_enabled`] (its module id) and
//!   [`ResolvedModuleSelection::response_for`] (what to do when
//!   its signal fires). O3 and V1 read the marked functions with
//!   [`ResolvedModuleSelection::functions_for`].
//! * `is_enabled` returning `true` means **selected, not
//!   implemented**: until a group's behaviour lands, the module is
//!   recorded in `guard.v1` and nothing else happens. A group must
//!   never present a selected-but-unimplemented module as applied.
//! * The runtime side (stub/native verifier) reads the recorded
//!   list from `guard.v1` (`applied_modules` + `validation_mode`);
//!   no runtime code is added here.
//!
//! # Rules the scaffold enforces (and does not redesign)
//!
//! * Every module is opt-in and off by default; an explicit
//!   `modules:` entry overrides its preset default, an omitted
//!   entry keeps it.
//! * Attestation (A1) stays off by default; a cached verdict stays
//!   explicit opt-in with expiry (rule D4, owned by the
//!   attestation wiring, not redesigned here).
//! * Maximum fixes the response of every RASP/memory module to
//!   close + wipe (the pre-existing Maximum exception). "Wipe" is
//!   M4 behaviour, implemented by the M4 group; this scaffold only
//!   records `close`.
//! * O3 and V1 never apply to the same function. The selection
//!   validator rejects overlapping `o3-functions` / `v1-functions`
//!   sets; the fine per-function check inside a method body is the
//!   O3/V1 groups' job — the hook is
//!   [`ResolvedModuleSelection::functions_for`].
//! * No server exists in Fase 1 (Fase 3): `online` / `mixed`
//!   validation modes only record the mode. Server key delivery
//!   is NOT designed here (Pedro: planned later).

use crate::{CoreError, ProfileBase, Result};
use nexora_shield_integrity::{AppliedModule, ModuleResponse, ValidationMode};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

/// Version recorded in `guard.v1` for a Fase 1 module whose
/// behaviour is still the scaffold's (registered and selected,
/// nothing implemented yet). Behaviour groups bump their module's
/// version when their implementation changes what the module does;
/// see [`module_version`].
pub const MODULE_VERSION: u32 = 1;

/// The `guard.v1` version of one module's behaviour.
///
/// * O1, O2 and R6 are at version 2: Grupo 1 (Fase 1)
///   implemented their behaviour — the honest string-encoding
///   layer, the rename layer, and live integrity re-verification,
///   all selection-gated.
/// * R1–R7 are at version 2: Grupo 2 implemented the RASP
///   selection wiring (only applied modules' checks run, the
///   response follows `response_for`, evidence recorded
///   locally) with the anti-debugging, anti-hooking,
///   anti-injection, root and emulator checks. Root/emulator
///   are signal-only: alone they never block, whatever response
///   was configured.
/// * M1 is at version 2: Grupo 3 implemented the watchdog
///   (dual native threads re-running the RASP module
///   evaluation every few seconds, peer heartbeat, use-point
///   heartbeat degrade).
/// * M4 is at version 2: Grupo 3 implemented the capture
///   response (grave signal by the existing fusion; `close`
///   wipes live key material and terminates the process,
///   `notify` records and degrades).
/// * M2 is at version 2: Grupo 3 implemented continuous
///   code-region integrity (signed executable mappings
///   re-hashed in the watchdog tick, baseline on first
///   sight, hot patch is a grave signal).
/// * O3 is at version 2: Grupo 4 wired the flattening layer
///   to the O3 selection (Maximum preset flattens eligible
///   methods, V1-marked excluded; an explicit `o3-functions`
///   list restricts O3 to those functions and adds opaque
///   predicates + false branches).
/// * O4 is at version 2: Grupo 4 implemented asset
///   encryption (AEAD container under the per-asset content
///   key, `KeyDomain::Resource`, decrypted on
///   `AssetManager.open` in the native runtime).
/// * V1 is at version 2: Grupo 5 wired the marked-function
///   selection (`v1-functions`) to the native int-VM tier.
///   Marked mode virtualizes exactly the marked eligible
///   overloads and suppresses the legacy auto-eligible VM
///   selection; a marked function the tier cannot execute
///   is refused whole with the exact reason, never
///   virtualized in part and never replaced by another
///   function. Without marked functions V1 applies to
///   nothing (recorded warning, not an error, so the
///   Maximum preset still resolves).
/// * A1 is at version 2: Grupo 6 wired the selection to the
///   client side of online attestation (validation modes
///   local/mixed/online, verdict handling with a sticky
///   manipulation block, service-failure degradation outside
///   online mode, cached verdict strictly opt-in with expiry).
///   The server transport is a documented Fase 3 hook
///   (`NoServerTransport` in shield-attestation): A1 applies
///   only in mixed/online mode with a configured Cloud project
///   number, and online mode does not boot until that transport
///   exists — fail-closed by the protector user's design.
/// * A2 is at version 2: Grupo 6 implemented the client hooks
///   of anonymized threat reporting (panel-kind events, bounded
///   local queue with coalescing and counted drops, report
///   attempted before M4 wipe+close with a 2 s bound). The
///   server/panel transport is a documented Fase 3 hook; events
///   queue locally until it exists.
/// * M3 is at version 2: Grupo 3 audited every site where
///   key/plaintext material outlived its use and shortened
///   the window (volatile table wipe, zeroizing library
///   plaintext, sealed-entry zeroize, JNI copy wipe). The
///   zeroization itself is unconditional in the runtime —
///   gating a wipe by selection would be perverse — so
///   selecting M3 records it as applied; not selecting it
///   does not reintroduce plain buffers.
///
/// A module recorded at version 2 means the behaviour exists; a
/// module recorded at version 1 means only the selection was
/// recorded (see [`ModuleApplication`]: a selected module whose
/// group has not landed is recorded as *not applied*, never as
/// applied).
#[must_use]
pub const fn module_version(id: ModuleId) -> u32 {
    match id {
        ModuleId::O1
        | ModuleId::O2
        | ModuleId::O3
        | ModuleId::O4
        | ModuleId::V1
        | ModuleId::R1
        | ModuleId::R2
        | ModuleId::R3
        | ModuleId::R4
        | ModuleId::R5
        | ModuleId::R6
        | ModuleId::R7
        | ModuleId::M1
        | ModuleId::M2
        | ModuleId::M3
        | ModuleId::M4
        | ModuleId::A1
        | ModuleId::A2 => 2,
    }
}

/// The 18 Fase 1 modules (plan §1). The id is what the user
/// writes in the profile (`modules: { o1: true }`) and what
/// `guard.v1` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleId {
    O1,
    O2,
    O3,
    O4,
    V1,
    R1,
    R2,
    R3,
    R4,
    R5,
    R6,
    R7,
    M1,
    M2,
    M3,
    M4,
    A1,
    A2,
}

impl ModuleId {
    /// All 18 module ids, in registry order.
    pub const ALL: [Self; 18] = [
        Self::O1,
        Self::O2,
        Self::O3,
        Self::O4,
        Self::V1,
        Self::R1,
        Self::R2,
        Self::R3,
        Self::R4,
        Self::R5,
        Self::R6,
        Self::R7,
        Self::M1,
        Self::M2,
        Self::M3,
        Self::M4,
        Self::A1,
        Self::A2,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::O1 => "o1",
            Self::O2 => "o2",
            Self::O3 => "o3",
            Self::O4 => "o4",
            Self::V1 => "v1",
            Self::R1 => "r1",
            Self::R2 => "r2",
            Self::R3 => "r3",
            Self::R4 => "r4",
            Self::R5 => "r5",
            Self::R6 => "r6",
            Self::R7 => "r7",
            Self::M1 => "m1",
            Self::M2 => "m2",
            Self::M3 => "m3",
            Self::M4 => "m4",
            Self::A1 => "a1",
            Self::A2 => "a2",
        }
    }

    /// Whether this module belongs to a runtime family (RASP or
    /// memory): the preset defaults answer `notify` for it and
    /// Maximum fixes `close`. M3 is in this set for the recorded
    /// default only — its zeroization is unconditional and no
    /// runtime code reads its response, so the response is
    /// recorded but inert (see
    /// [`ModuleCard::response_configurable`]). Obfuscation,
    /// virtualization and reporting modules record `log-only`
    /// unless the user configures otherwise.
    #[must_use]
    pub const fn is_runtime_response_module(self) -> bool {
        matches!(
            self,
            Self::R1
                | Self::R2
                | Self::R3
                | Self::R4
                | Self::R5
                | Self::R6
                | Self::R7
                | Self::M1
                | Self::M2
                | Self::M3
                | Self::M4
        )
    }
}

impl core::fmt::Display for ModuleId {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for ModuleId {
    type Err = CoreError;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "o1" => Ok(Self::O1),
            "o2" => Ok(Self::O2),
            "o3" => Ok(Self::O3),
            "o4" => Ok(Self::O4),
            "v1" => Ok(Self::V1),
            "r1" => Ok(Self::R1),
            "r2" => Ok(Self::R2),
            "r3" => Ok(Self::R3),
            "r4" => Ok(Self::R4),
            "r5" => Ok(Self::R5),
            "r6" => Ok(Self::R6),
            "r7" => Ok(Self::R7),
            "m1" => Ok(Self::M1),
            "m2" => Ok(Self::M2),
            "m3" => Ok(Self::M3),
            "m4" => Ok(Self::M4),
            "a1" => Ok(Self::A1),
            "a2" => Ok(Self::A2),
            _ => Err(CoreError::InvalidRequest(format!(
                "unknown Fase 1 module '{value}': expected one of o1, o2, o3, o4, v1, r1, r2, r3, r4, r5, r6, r7, m1, m2, m3, m4, a1, a2"
            ))),
        }
    }
}

/// Which family a module belongs to (plan §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleKind {
    /// Ofuscación (O1–O4).
    Obfuscation,
    /// Virtualización (V1).
    Virtualization,
    /// Defensa en ejecución — RASP (R1–R7).
    Rasp,
    /// Defensa de memoria (M1–M4).
    Memory,
    /// Atestación y monitoreo (A1–A2).
    Attestation,
}

impl ModuleKind {
    /// Stable machine-readable id, as the client catalog emits
    /// it. These strings are contract: they never change spelling
    /// within a catalog schema version.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Obfuscation => "obfuscation",
            Self::Virtualization => "virtualization",
            Self::Rasp => "rasp",
            Self::Memory => "memory",
            Self::Attestation => "attestation",
        }
    }
}

/// A configurable periodic interval a module reads from the
/// profile (M1 watchdog, M2 region re-hash). The bounds are the
/// exact ones [`validate_selection`] enforces: outside them the
/// profile is rejected, never silently clamped at protect time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntervalRequirement {
    /// Profile key that configures it (`m1-interval-seconds`).
    pub profile_key: &'static str,
    /// Seconds used when the key is omitted.
    pub default_seconds: u64,
    /// Smallest accepted value, in seconds.
    pub min_seconds: u64,
    /// Largest accepted value, in seconds.
    pub max_seconds: u64,
}

/// The structured requirements of one module (Fase 2 Grupo 1):
/// the machine-readable half of [`ModuleCard::requires`], so the
/// Fase 3 server and the Fase 4 native client can validate a
/// selection without parsing prose. Every field is a plain
/// boolean, number, stable string or list of stable strings —
/// no Rust-only types cross into the catalog JSON.
///
/// Semantics, field by field (the catalog contract in
/// `docs/CLIENT-CATALOG.md` repeats them for the client):
/// * `min_sdk`: module-specific Android API floor, `None` when
///   the module adds none beyond the preset's own floor.
/// * `requires_guard_bound`: the module only applies when the
///   signed `guard.v1` manifest is bound for the build (the
///   runtime reads the applied list from it); without it the
///   module records not applied with that exact reason.
/// * `requires_data_protection`: the data-protection stage must
///   be on (O4's per-asset key comes from its schedule).
/// * `requires_internet`: the module cannot do its job offline
///   (A1 verification). A2 queues offline, so it is `false`
///   there even though delivery needs the network.
/// * `requires_server_transport`: full effect needs the Fase 3
///   server transport, which does not exist yet (A1 verdict,
///   A2 delivery). The client hooks exist; nothing is faked.
/// * `requires_cloud_project_number`: A1 only. Without the
///   protector user's own Google Cloud project number A1
///   records not applied with the exact reason; the number is
///   never invented and never travels in the catalog.
/// * `validation_modes`: modes in which the module can apply;
///   empty means any mode (A1: `mixed`/`online` only).
/// * `profile_keys`: profile keys the module reads besides its
///   own `modules:` entry (`o3-functions`, `o4-assets`, …).
/// * `function_list_required`: the module applies to nothing
///   until functions are marked (V1). O3 also reads a list but
///   Maximum flattens eligible methods without one, so `false`.
/// * `interval`: periodic-interval contract, when the module
///   has one (M1, M2).
/// * `max_asset_bytes` / `no_native_libraries` /
///   `direct_asset_manager_open_only`: the O4 contract bounds.
/// * `vm_max_registers` / `vm_max_instructions` /
///   `vm_max_int_parameters`: the V1 native int-VM tier bounds.
// The bools are the plain contract fields the native client
// reads one by one; folding them into flags would hide the
// contract behind bit positions.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleRequirements {
    pub min_sdk: Option<u32>,
    pub requires_guard_bound: bool,
    pub requires_data_protection: bool,
    pub requires_internet: bool,
    pub requires_server_transport: bool,
    pub requires_cloud_project_number: bool,
    pub validation_modes: &'static [ValidationMode],
    pub profile_keys: &'static [&'static str],
    pub function_list_required: bool,
    pub interval: Option<IntervalRequirement>,
    pub max_asset_bytes: Option<u64>,
    pub no_native_libraries: bool,
    pub direct_asset_manager_open_only: bool,
    pub vm_max_registers: Option<u32>,
    pub vm_max_instructions: Option<u32>,
    pub vm_max_int_parameters: Option<u32>,
}

impl ModuleRequirements {
    /// No structured requirement beyond the preset's own.
    pub const NONE: Self = Self {
        min_sdk: None,
        requires_guard_bound: false,
        requires_data_protection: false,
        requires_internet: false,
        requires_server_transport: false,
        requires_cloud_project_number: false,
        validation_modes: &[],
        profile_keys: &[],
        function_list_required: false,
        interval: None,
        max_asset_bytes: None,
        no_native_libraries: false,
        direct_asset_manager_open_only: false,
        vm_max_registers: None,
        vm_max_instructions: None,
        vm_max_int_parameters: None,
    };
}

/// One registry card (plan §2.1): the fact sheet the client app
/// shows the user. Costs are qualitative on purpose — the plan
/// says O3 and V1 raise size and lower performance, but no
/// numbers are invented here; the corpus (Fase 5) measures them.
///
/// Fase 2 Grupo 1 made the card structured: `limits` is the
/// explicit "what it does NOT do" half, kept separate from
/// `description` so neither can quietly overpromise, and the
/// remaining fields are the machine-readable contract the
/// Fase 3 server and Fase 4 native client consume through the
/// catalog JSON (`crate::catalog`). Preset membership and
/// default responses are NOT stored on the card: they derive
/// from [`preset_modules`] / [`default_response_for`] at catalog
/// emission, one source of truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleCard {
    pub id: ModuleId,
    pub kind: ModuleKind,
    /// Plain-words name, as the client app shows it.
    pub name: &'static str,
    /// What it does, in plain words.
    pub description: &'static str,
    /// What it does NOT do — the honest limits, in plain words.
    /// Every card carries them; a card without limits would be
    /// marketing, not a fact sheet.
    pub limits: &'static str,
    /// What it costs (APK size, performance), in words.
    pub cost: &'static str,
    /// What it needs (minimum API, hardware, internet), in
    /// words. The structured form is [`Self::requirements`].
    pub requires: &'static str,
    /// What it does not combine with, in words. The structured
    /// form is [`Self::incompatible_module_ids`].
    pub incompatible_with: &'static str,
    /// Modules this one cannot cover the same function as
    /// (O3/V1). Empty for every other module.
    pub incompatible_module_ids: &'static [ModuleId],
    /// Signal-only modules (R4 root, R5 emulator): their signal
    /// alone never blocks, whatever response was configured;
    /// they only take part in a blocking response combined
    /// with a grave signal from another module.
    pub signal_only: bool,
    /// Whether configuring a response changes runtime
    /// behaviour. True exactly where runtime code reads the
    /// recorded response (R1–R7, M1, M2, M4). False for the
    /// obfuscation/virtualization/reporting modules and for
    /// M3 (unconditional zeroization): a response configured
    /// for them is recorded in `guard.v1` but inert, and
    /// [`resolve_modules`] warns instead of letting it look
    /// effective. The client must not offer a response picker
    /// for a non-configurable module.
    pub response_configurable: bool,
    /// Responses the client may offer for this module. All four
    /// for a configurable module; `log-only` alone otherwise
    /// (the only meaningful recorded value — M3's preset
    /// default still records `notify`/`close` by the runtime-
    /// family rule, inert either way).
    pub allowed_responses: &'static [ModuleResponse],
    /// Structured requirements (see [`ModuleRequirements`]).
    pub requirements: ModuleRequirements,
}

/// The full registry: 18 cards, one per Fase 1 module, in
/// [`ModuleId::ALL`] order.
pub const MODULE_REGISTRY: [ModuleCard; 18] = [
    ModuleCard {
        id: ModuleId::O1,
        kind: ModuleKind::Obfuscation,
        name: "Ofuscación de strings",
        description: "Los textos del código (URLs, nombres, mensajes) van codificados en el DEX y se reconstruyen solo cuando se usan.",
        limits: "No es cifrado: la codificación es reversible por quien lea el DEX (sin material de llave en la app), así que un atacante paciente recupera los textos. Solo cubre literales de 4 a 128 unidades UTF-16; el resto queda en claro. No hay caché de descifrado: la misma cadena se reconstruye en claro en memoria cada vez que se usa.",
        cost: "Tamaño algo mayor; rendimiento casi igual.",
        requires: "Nada especial. El DEX debe referenciar [C y String.<init>([C)V para el decodificador en línea; si no, O1 queda registrado como no aplicado con ese motivo.",
        incompatible_with: "Nada.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: false,
        allowed_responses: &[ModuleResponse::LogOnly],
        requirements: ModuleRequirements::NONE,
    },
    ModuleCard {
        id: ModuleId::O2,
        kind: ModuleKind::Obfuscation,
        name: "Ofuscación de nombres",
        description: "Renombra clases, métodos y campos a nombres sin sentido, para que el código no revele lo que hace.",
        limits: "No oculta la lógica: el código renombrado sigue siendo legible y analizable, solo cuesta más seguirlo. Lo que Android exige que no se renombre (Activities y demás componentes, recursos) se respeta siempre y queda con su nombre real.",
        cost: "Sin coste apreciable de tamaño ni rendimiento.",
        requires: "Nada especial.",
        incompatible_with: "Nada.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: false,
        allowed_responses: &[ModuleResponse::LogOnly],
        requirements: ModuleRequirements::NONE,
    },
    ModuleCard {
        id: ModuleId::O3,
        kind: ModuleKind::Obfuscation,
        name: "Ofuscación de flujo de control",
        description: "Aplana el flujo de control para que el código se lea como un laberinto. En Maximum sin lista aplana los métodos elegibles (el comportamiento ya verificado en el teléfono), excluyendo siempre las funciones marcadas para V1. Con o3-functions explícito se restringe a esas funciones y añade un predicado opaco con rama falsa a cada una.",
        limits: "Es ofuscación, no cifrado: el flujo aplanado se puede seguir con análisis, y el predicado opaco es evaluable conociendo su identidad. Un método que no verifica tipos se rehúsa entero, queda sin aplanar y registrado con su motivo. Sin lista y sin Maximum no aplana nada y queda registrado como no aplicado.",
        cost: "Sube el tamaño y baja el rendimiento de las funciones aplanadas.",
        requires: "En Maximum viene activado; fuera de Maximum, funciones marcadas en o3-functions.",
        incompatible_with: "V1 sobre la misma función: una función lleva O3 o V1, nunca las dos.",
        incompatible_module_ids: &[ModuleId::V1],
        signal_only: false,
        response_configurable: false,
        allowed_responses: &[ModuleResponse::LogOnly],
        requirements: ModuleRequirements {
            profile_keys: &["o3-functions"],
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::O4,
        kind: ModuleKind::Obfuscation,
        name: "Cifrado de assets y recursos",
        description: "Cifra los assets propios de la app (assets/) con AEAD bajo una llave por asset derivada de la llave de contenido del build; se descifran en uso al abrirlos con AssetManager.open. Con o4-assets se eligen archivos concretos; sin lista se cifran todos los assets elegibles salvo o4-exclude.",
        limits: "No cifra lo que Android lee directamente (el manifiesto, resources.arsc y res/, layouts incluidos) ni lo que queda fuera de contrato: eso queda en claro y registrado con su motivo, nunca fingido como cifrado. El asset descifrado existe en claro en memoria mientras se usa. No viene en ningún preset: es opt-in.",
        cost: "Tamaño algo mayor por asset (cabecera y tag AEAD); pequeño coste al abrir cada asset cifrado.",
        requires: "minSdk 28, sin librerías nativas propias (lib/), assets de hasta 1 MiB leídos solo con AssetManager.open directo y data-protection activado (la llave sale de su schedule).",
        incompatible_with: "Nada.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: false,
        allowed_responses: &[ModuleResponse::LogOnly],
        requirements: ModuleRequirements {
            min_sdk: Some(28),
            requires_data_protection: true,
            profile_keys: &["o4-assets", "o4-exclude"],
            max_asset_bytes: Some(1024 * 1024),
            no_native_libraries: true,
            direct_asset_manager_open_only: true,
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::V1,
        kind: ModuleKind::Virtualization,
        name: "Virtualización de funciones críticas",
        description: "Convierte las funciones marcadas en v1-functions en instrucciones de una máquina virtual propia: el cuerpo original se sustituye por un stub y solo queda el bytecode de la VM en la imagen runtime. Con funciones marcadas se virtualizan esas y solo esas (la selección automática legacy de la VM queda suprimida).",
        limits: "Hoy la VM nativa ejecuta solo métodos estáticos puros de enteros (parámetros y retorno int, hasta 16 parámetros, sin llamadas, sin campos, sin excepciones, hasta 128 registros y 4096 instrucciones): una función típica de licencia o descifrado — que llama a otras funciones, lee campos o devuelve boolean/String — NO es virtualizable aún y se rehúsa entera con el motivo exacto registrado, nunca a medias. Sin funciones marcadas, V1 no virtualiza nada y queda registrado como no aplicado con advertencia; la virtualización automática legacy es otro camino y no cuenta como V1. La anotación @Virtualize no está cableada: el mecanismo es la lista v1-functions.",
        cost: "Sube el tamaño (bytecode VM + programa en la imagen runtime por función; la evidencia registra los bytes medidos de cada corrida) y baja el rendimiento de las funciones virtualizadas, que corren interpretadas. Es la protección más costosa por función.",
        requires: "Funciones críticas marcadas en v1-functions que cumplan el contrato entero puro de la VM nativa; nunca se aplica a todo el DEX.",
        incompatible_with: "O3 sobre la misma función: una función lleva V1 o O3, nunca las dos.",
        incompatible_module_ids: &[ModuleId::O3],
        signal_only: false,
        response_configurable: false,
        allowed_responses: &[ModuleResponse::LogOnly],
        requirements: ModuleRequirements {
            profile_keys: &["v1-functions"],
            function_list_required: true,
            vm_max_registers: Some(128),
            vm_max_instructions: Some(4096),
            vm_max_int_parameters: Some(16),
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::R1,
        kind: ModuleKind::Rasp,
        name: "Anti-debugging",
        description: "Detecta un depurador enganchado a la app mientras corre: TracerPid, depurador JDWP conectado o en espera, agente JDWP en memoria, doble ptrace y herramientas conocidas (gdbserver, lldb, IDA).",
        limits: "Detecta depuradores conocidos y enganches observables; no hace imposible depurar con root total, solo sube el coste. Con respuesta close, un falso positivo deniega la operación protegida (en Maximum, el arranque): para depurar la propia app en pruebas se usa una respuesta suave o un perfil sin R1.",
        cost: "Sin coste apreciable.",
        requires: "El manifiesto guard.v1 vinculado: el runtime lee de él los módulos aplicados y su respuesta.",
        incompatible_with: "Nada.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: true,
        allowed_responses: &[
            ModuleResponse::Close,
            ModuleResponse::Degrade,
            ModuleResponse::Notify,
            ModuleResponse::LogOnly,
        ],
        requirements: ModuleRequirements {
            requires_guard_bound: true,
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::R2,
        kind: ModuleKind::Rasp,
        name: "Anti-hooking (Frida / Xposed)",
        description: "Busca huellas de Frida, Xposed y LSPosed: librerías inyectadas en /proc/self/maps, puerto 27042, archivo frida-server, artefactos de Xposed/LSPosed, contenedores virtuales y mapeos escribibles+ejecutables.",
        limits: "Las huellas cambian con cada versión de Frida y hay que actualizarlas: una variante nueva o bien escondida puede no verse. La mera presencia del archivo frida-server en el dispositivo ya es señal: en Maximum la app deniega el arranque aunque el servidor no esté corriendo (decisión estricta, verificada en teléfono). Con root total no hay prevención absoluta, solo coste y tiempo del atacante.",
        cost: "Sin coste apreciable.",
        requires: "El manifiesto guard.v1 vinculado: el runtime lee de él los módulos aplicados y su respuesta.",
        incompatible_with: "Nada.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: true,
        allowed_responses: &[
            ModuleResponse::Close,
            ModuleResponse::Degrade,
            ModuleResponse::Notify,
            ModuleResponse::LogOnly,
        ],
        requirements: ModuleRequirements {
            requires_guard_bound: true,
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::R3,
        kind: ModuleKind::Rasp,
        name: "Anti-inyección de .so",
        description: "Compara las librerías cargadas en /proc/self/maps contra la lista firmada en guard.v1 (incluidas las selladas en el contenedor nativo): una .so que no estaba en el APK original y no es del sistema es inyección.",
        limits: "Las librerías del sistema y de proveedores conocidos (WebView, Play services, particiones del fabricante) se excluyen por ruta: esa lista de exclusión hay que mantenerla, y una librería inyectada que se disfrace de ruta del sistema con root puede escapar. No ve código inyectado sin librería propia (eso lo cubren R2 y M2).",
        cost: "Sin coste apreciable.",
        requires: "La lista firmada de guard.v1 completa y el manifiesto vinculado.",
        incompatible_with: "Nada.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: true,
        allowed_responses: &[
            ModuleResponse::Close,
            ModuleResponse::Degrade,
            ModuleResponse::Notify,
            ModuleResponse::LogOnly,
        ],
        requirements: ModuleRequirements {
            requires_guard_bound: true,
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::R4,
        kind: ModuleKind::Rasp,
        name: "Detección de root",
        description: "Detecta señales de root: binarios su, artefactos de Magisk/KernelSU/APatch, bootloader desbloqueado, verified boot no verde, SELinux permisivo y /system escribible.",
        limits: "Es una señal, nunca bloquea sola: aunque se configure close o degrade, la señal de root sola se capa a aviso y solo participa en un bloqueo combinado con una señal grave de otro módulo. El root bien escondido puede no dejar ninguna de estas huellas.",
        cost: "Sin coste apreciable.",
        requires: "El manifiesto guard.v1 vinculado: el runtime lee de él los módulos aplicados y su respuesta.",
        incompatible_with: "Nada.",
        incompatible_module_ids: &[],
        signal_only: true,
        response_configurable: true,
        allowed_responses: &[
            ModuleResponse::Close,
            ModuleResponse::Degrade,
            ModuleResponse::Notify,
            ModuleResponse::LogOnly,
        ],
        requirements: ModuleRequirements {
            requires_guard_bound: true,
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::R5,
        kind: ModuleKind::Rasp,
        name: "Detección de emulador",
        description: "Detecta huellas de emulador: perfil de build genérico, modelo de emulador, transporte QEMU, hardware ranchu/goldfish, sensores escasos y telefonía ausente.",
        limits: "Es una señal, nunca bloquea sola: aunque se configure close o degrade, la señal de emulador sola se capa a aviso y solo participa en un bloqueo combinado con una señal grave de otro módulo. Un emulador que imita bien un teléfono real puede no dejar huellas.",
        cost: "Sin coste apreciable.",
        requires: "El manifiesto guard.v1 vinculado: el runtime lee de él los módulos aplicados y su respuesta.",
        incompatible_with: "Nada.",
        incompatible_module_ids: &[],
        signal_only: true,
        response_configurable: true,
        allowed_responses: &[
            ModuleResponse::Close,
            ModuleResponse::Degrade,
            ModuleResponse::Notify,
            ModuleResponse::LogOnly,
        ],
        requirements: ModuleRequirements {
            requires_guard_bound: true,
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::R6,
        kind: ModuleKind::Rasp,
        name: "Verificación de firma e integridad en ejecución",
        description: "Comprueba al arrancar y durante el uso que la firma y los hashes del APK no cambiaron.",
        limits: "Re-verifica como máximo una vez por minuto y en puntos de uso, sin hilo en segundo plano (eso es M1): un cambio entre verificaciones se nota en la siguiente, no al instante. Verifica el APK contra el manifiesto firmado; no verifica el código ya cargado en memoria (eso es M2).",
        cost: "Una re-verificación completa del APK como máximo una vez por minuto.",
        requires: "El manifiesto guard.v1 firmado y vinculado.",
        incompatible_with: "Nada.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: true,
        allowed_responses: &[
            ModuleResponse::Close,
            ModuleResponse::Degrade,
            ModuleResponse::Notify,
            ModuleResponse::LogOnly,
        ],
        requirements: ModuleRequirements {
            requires_guard_bound: true,
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::R7,
        kind: ModuleKind::Rasp,
        name: "Anti-overlay / anti-captura",
        description: "Bloquea capturas y grabación de pantalla (FLAG_SECURE en cada Activity de la app protegida) y descarta toques que llegan a través de una ventana superpuesta.",
        limits: "Previene, no detecta: Android no ofrece API pública para enumerar overlays de otras apps, así que R7 no detecta overlays ni avisa de ellos. Si la app quita FLAG_SECURE después de onResume, puede deshacer la prevención. No impide fotografiar la pantalla con otra cámara. No viene en ningún preset: es opt-in y puede molestar al usuario legítimo que graba su pantalla.",
        cost: "Sin coste apreciable.",
        requires: "El manifiesto guard.v1 vinculado: sin él los callbacks de FLAG_SECURE no se registran y R7 queda registrado como no aplicado.",
        incompatible_with: "Nada.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: true,
        allowed_responses: &[
            ModuleResponse::Close,
            ModuleResponse::Degrade,
            ModuleResponse::Notify,
            ModuleResponse::LogOnly,
        ],
        requirements: ModuleRequirements {
            requires_guard_bound: true,
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::M1,
        kind: ModuleKind::Memory,
        name: "Hilo vigilante",
        description: "Dos hilos nativos que se vigilan entre sí revisan cada pocos segundos (5 s por defecto, configurable con m1-interval-seconds) si algo cambió en la app: depurador enganchado, librerías cargadas contra la lista firmada y huellas de Frida/Xposed. Si un vigilante se para, el otro lo nota y el siguiente uso protegido se degrada.",
        limits: "Con root total un atacante puede parar ambos hilos: la doble vigilancia sube el coste, no lo hace imposible. Entre tick y tick hay una ventana ciega del tamaño del intervalo. El tick no tiene JNIEnv: algunas señales solo se ven en los puntos de uso. En una app multiproceso los vigilantes corren en cada proceso declarado, con su coste por proceso.",
        cost: "Pequeño coste de CPU y de despertares cada pocos segundos (una lectura de /proc por tick).",
        requires: "El manifiesto guard.v1 vinculado. El intervalo se configura en el perfil (m1-interval-seconds, 1 a 300) y queda firmado en guard.v1.",
        incompatible_with: "Nada. Sin M1, la respuesta ante captura (M4) solo se dispara en los puntos de uso protegido, no en segundo plano.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: true,
        allowed_responses: &[
            ModuleResponse::Close,
            ModuleResponse::Degrade,
            ModuleResponse::Notify,
            ModuleResponse::LogOnly,
        ],
        requirements: ModuleRequirements {
            requires_guard_bound: true,
            profile_keys: &["m1-interval-seconds"],
            interval: Some(IntervalRequirement {
                profile_key: "m1-interval-seconds",
                default_seconds: 5,
                min_seconds: 1,
                max_seconds: 300,
            }),
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::M2,
        kind: ModuleKind::Memory,
        name: "Integridad continua de memoria",
        description: "Vuelve a hashear las páginas ejecutables de las librerías firmadas cada 15 segundos por defecto (configurable con m2-interval-seconds), no solo al arrancar ni en puntos de uso: si alguien parchea el código en memoria en caliente, el hash cambia y salta como señal grave.",
        limits: "Ciego al parcheo anterior a la primera pasada: la primera pasada fija la línea base, así que código ya parcheado antes de ella no lo nota M2 (eso lo cubren R3/R6 al cargar). Las regiones anónimas del JIT no se hashean porque cambian legítimamente. Entre pasada y pasada hay una ventana ciega del tamaño del intervalo.",
        cost: "CPU proporcional a los bytes ejecutables firmados por intervalo: unos pocos MiB cada 15 s son milisegundos; librerías extranjeras selladas grandes suben el coste en proporción.",
        requires: "El manifiesto guard.v1 vinculado y M1 para correr en segundo plano. Sin M1, corre en los puntos de uso protegido con el mismo intervalo como throttle. El intervalo se configura con m2-interval-seconds (1 a 3600) y queda firmado en guard.v1.",
        incompatible_with: "Nada.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: true,
        allowed_responses: &[
            ModuleResponse::Close,
            ModuleResponse::Degrade,
            ModuleResponse::Notify,
            ModuleResponse::LogOnly,
        ],
        requirements: ModuleRequirements {
            requires_guard_bound: true,
            profile_keys: &["m2-interval-seconds"],
            interval: Some(IntervalRequirement {
                profile_key: "m2-interval-seconds",
                default_seconds: 15,
                min_seconds: 1,
                max_seconds: 3600,
            }),
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::M3,
        kind: ModuleKind::Memory,
        name: "Ventana mínima de exposición + wipe",
        description: "Las llaves solo existen mientras se usan: se derivan por operación en buffers que se borran al terminar, las tablas white-box se reconstruyen por apertura y se borran con escritura volátil en cuanto sirven, el texto plano de las librerías descifradas y las copias que cruzan a Java se borran tras su uso.",
        limits: "Lo que no se puede acortar: la imagen runtime revelada vive en memoria para servir lecturas concurrentes (re-descifrar por uso obligaría a guardar los ingredientes de derivación, peor), el DEX ya entregado al cargador de clases de Java y la librería ya cargada por el linker. El borrado es incondicional en el runtime: desactivar M3 no vuelve a dejar buffers en claro, solo deja de registrarlo, y su respuesta registrada no cambia ningún comportamiento.",
        cost: "Pequeño coste al descifrar y borrar en cada uso.",
        requires: "Nada especial. Se registra como aplicado al seleccionarlo, sin exigir guard vinculado, porque el borrado va compilado en el runtime.",
        incompatible_with: "Nada.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: false,
        allowed_responses: &[ModuleResponse::LogOnly],
        requirements: ModuleRequirements::NONE,
    },
    ModuleCard {
        id: ModuleId::M4,
        kind: ModuleKind::Memory,
        name: "Respuesta ante captura",
        description: "Cuando salta una señal grave (la fusión de señales existente lo decide: riesgo crítico o dos familias de evidencia; root o emulador solos nunca): con respuesta close, borra el material de llave vivo y cierra el proceso de inmediato y en silencio; con notify, registra el evento y degrada (las operaciones protegidas se deniegan y la app sigue viva). Maximum cierra y borra; Hardened avisa y degrada.",
        limits: "Solo actúa ante señal grave: una señal leve o sola no dispara el wipe. Sin M1 solo se dispara en los puntos de uso protegido, no en segundo plano. El cierre es silencioso: si debe avisar antes al usuario es una decisión aún pendiente. Con root total el atacante puede intentar capturar el material antes de que salte la señal: M4 sube el coste, no garantiza que nada se capture.",
        cost: "Sin coste hasta que salta.",
        requires: "El manifiesto guard.v1 vinculado y M1 (el hilo vigilante) para detectar la captura en segundo plano.",
        incompatible_with: "Nada. Con A2 (reporte): el reporte se intenta antes de cerrar, acotado a 2 segundos, o no se envía.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: true,
        allowed_responses: &[
            ModuleResponse::Close,
            ModuleResponse::Degrade,
            ModuleResponse::Notify,
            ModuleResponse::LogOnly,
        ],
        requirements: ModuleRequirements {
            requires_guard_bound: true,
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::A1,
        kind: ModuleKind::Attestation,
        name: "Atestación en línea",
        description: "El servidor pregunta si la app que corre es la original y no está manipulada (Play Integrity o servidor propio). Apagada por defecto en todos los perfiles. Con validación mixta la app funciona sin internet con las comprobaciones locales y verifica al reconectar: si el servidor detecta manipulación, la bloquea. Con validación en línea sin internet no arranca.",
        limits: "El servidor es Fase 3 y aún no existe: hoy el cliente lleva los ganchos, el modo mixto queda con la verificación pendiente y el modo en línea no arranca hasta que exista el transporte del servidor. Sin el número de proyecto de Google Cloud del usuario que protege, A1 no se aplica y el motivo queda registrado: ese número nunca se inventa. En modo local no verifica nada. El veredicto en caché es opt-in explícito con caducidad, complemento y nunca sustituto.",
        cost: "Una llamada de red en cada verificación. Si el servicio de Google falla, la app no muere por eso salvo en modo en línea, donde no arrancar sin veredicto es el diseño elegido.",
        requires: "Internet, modo de validación mixed u online, el número de proyecto de Google Cloud configurado y el manifiesto guard.v1 vinculado.",
        incompatible_with: "Nada. En modo local no verifica nada: necesita modo mixed u online para actuar.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: false,
        allowed_responses: &[ModuleResponse::LogOnly],
        requirements: ModuleRequirements {
            requires_guard_bound: true,
            requires_internet: true,
            requires_server_transport: true,
            requires_cloud_project_number: true,
            validation_modes: &[ValidationMode::Mixed, ValidationMode::Online],
            profile_keys: &["validation", "attestation"],
            ..ModuleRequirements::NONE
        },
    },
    ModuleCard {
        id: ModuleId::A2,
        kind: ModuleKind::Attestation,
        name: "Reporte de amenazas",
        description: "La app registra qué señales saltaron y cuándo, anonimizado (tipo de amenaza, momento, versión de la app y huella anónima del dispositivo como hash; sin nombres, correos ni contenido de usuarios), para que el desarrollador vea los ataques en el panel. Apagado por defecto.",
        limits: "El servidor y el panel son Fase 3 y aún no existen: hoy los eventos se encolan en el dispositivo (tope de 128, los repetidos se agrupan, el exceso descarta los más viejos contándolo) y quedan listos para enviar. La cola vive en el proceso: no sobrevive al cierre de la app, así que un cierre de M4 puede perder lo encolado si el envío previo no cabe en su límite de 2 segundos. En una app multiproceso (p. ej. un servicio VPN en :vpn) cada proceso tiene su propia cola: lo encolado en un proceso no lo ve otro.",
        cost: "Una llamada de red por envío cuando exista el servidor; en el dispositivo, una cola acotada en memoria.",
        requires: "El manifiesto guard.v1 vinculado para registrar; internet y el servidor de Fase 3 para enviar.",
        incompatible_with: "Nada. Con M4 (cierre): el reporte se intenta antes de cerrar, acotado a 2 segundos, o no se envía.",
        incompatible_module_ids: &[],
        signal_only: false,
        response_configurable: false,
        allowed_responses: &[ModuleResponse::LogOnly],
        requirements: ModuleRequirements {
            requires_guard_bound: true,
            requires_server_transport: true,
            ..ModuleRequirements::NONE
        },
    },
];

/// The registry card for one module id.
#[must_use]
pub fn module_card(id: ModuleId) -> &'static ModuleCard {
    &MODULE_REGISTRY[id as usize]
}

/// One explicit per-module choice from the profile: whether the
/// module is on, and — for runtime-response modules — what it does
/// when its signal fires. `response: None` means "the preset
/// default for this module".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct ModuleChoice {
    pub enabled: bool,
    pub response: Option<ModuleResponse>,
}

/// The `modules:` section of a user profile, as parsed. Every field
/// is explicit-only: anything omitted keeps the preset default
/// (see [`resolve_modules`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ModuleSelection {
    /// Explicit per-module choices, keyed by module id. An entry
    /// here overrides the preset default for that module only.
    pub choices: BTreeMap<ModuleId, ModuleChoice>,
    /// Functions O3 applies to, as written in
    /// `o3-functions: a.b.C.m, ...`. Empty means "none marked".
    pub o3_functions: Vec<String>,
    /// Functions V1 applies to, as written in
    /// `v1-functions: a.b.C.m, ...`. Empty means "none marked".
    pub v1_functions: Vec<String>,
    /// Grupo 4 (O4): explicit asset paths to encrypt, as
    /// written in `o4-assets: assets/a.bin, ...`. Empty with
    /// O4 enabled means every eligible `assets/` file.
    pub o4_assets: Vec<String>,
    /// Grupo 4 (O4): asset paths never encrypted, as written
    /// in `o4-exclude: assets/keep.bin, ...`.
    pub o4_exclude: Vec<String>,
    /// Watchdog interval as written in
    /// `m1-interval-seconds: 5`. `None` means the runtime
    /// default (5 s).
    pub watchdog_interval_seconds: Option<u64>,
    /// Region re-hash interval as written in
    /// `m2-interval-seconds: 15`. `None` means the runtime
    /// default (15 s).
    pub region_interval_seconds: Option<u64>,
}

impl ModuleSelection {
    /// Record an explicit choice. A second choice for the same
    /// module is an error (the profile parser rejects duplicates
    /// with an exact message instead of last-value-wins).
    ///
    /// # Errors
    ///
    /// Returns an error when the module already has a choice.
    pub fn set(&mut self, id: ModuleId, choice: ModuleChoice) -> Result<()> {
        if self.choices.insert(id, choice).is_some() {
            return Err(CoreError::InvalidRequest(format!(
                "duplicate module '{}'",
                id.as_str()
            )));
        }
        Ok(())
    }
}

/// The preset module sets (plan §2.2). These are the modules a
/// base profile enables before any explicit `modules:` entry.
#[must_use]
pub fn preset_modules(base: ProfileBase) -> BTreeSet<ModuleId> {
    match base {
        // Standard: the current base + O1 + O2.
        ProfileBase::Standard => [ModuleId::O1, ModuleId::O2].into_iter().collect(),
        // Hardened: Standard + R1 + R2 + R3 + R6 + M1 + M4.
        ProfileBase::Hardened => [
            ModuleId::O1,
            ModuleId::O2,
            ModuleId::R1,
            ModuleId::R2,
            ModuleId::R3,
            ModuleId::R6,
            ModuleId::M1,
            ModuleId::M4,
        ]
        .into_iter()
        .collect(),
        // Maximum: Hardened + M2 + M3 + O3 + V1 (critical
        // functions only).
        ProfileBase::Maximum => [
            ModuleId::O1,
            ModuleId::O2,
            ModuleId::R1,
            ModuleId::R2,
            ModuleId::R3,
            ModuleId::R6,
            ModuleId::M1,
            ModuleId::M4,
            ModuleId::M2,
            ModuleId::M3,
            ModuleId::O3,
            ModuleId::V1,
        ]
        .into_iter()
        .collect(),
        // Custom: everything explicit, nothing by default (except
        // the integrity guard, which the policy already requires).
        ProfileBase::Custom => BTreeSet::new(),
    }
}

/// Default response for a module under a base profile, when the
/// user did not configure one explicitly. Runtime-response
/// modules warn (notify) by default and close under Maximum;
/// every other module only records (`log-only`).
#[must_use]
pub fn default_response_for(id: ModuleId, base: ProfileBase) -> ModuleResponse {
    if !id.is_runtime_response_module() {
        return ModuleResponse::LogOnly;
    }
    if base == ProfileBase::Maximum {
        ModuleResponse::Close
    } else {
        ModuleResponse::Notify
    }
}

/// The four preset bases, in catalog order.
pub const PRESET_BASES: [ProfileBase; 4] = [
    ProfileBase::Standard,
    ProfileBase::Hardened,
    ProfileBase::Maximum,
    ProfileBase::Custom,
];

/// One preset as a product (Fase 2 Grupo 1): the card the
/// client shows before the user touches individual modules —
/// what it includes and why, who it is for, which response it
/// uses, and its honest warnings.
///
/// The card deliberately does NOT store the module list or the
/// default responses: [`Self::modules`] derives from
/// [`preset_modules`] and [`Self::default_response`] from
/// [`default_response_for`], so the product text can never
/// diverge from what a build actually selects. A test pins
/// that derivation. No price or billing model lives here:
/// pricing is undecided and nothing in the catalog may bake
/// one in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetCard {
    pub base: ProfileBase,
    /// Visible name, as the client app shows it.
    pub name: &'static str,
    /// What it includes and why, in plain words.
    pub description: &'static str,
    /// Who it is for, in plain words.
    pub audience: &'static str,
    /// Which response it uses when a signal fires, in words.
    /// The per-module values derive from
    /// [`default_response_for`]; this is their summary.
    pub response_summary: &'static str,
    /// Honest warnings the user must see before choosing it.
    pub warnings: &'static [&'static str],
    /// Android API floor the preset's data-protection stage
    /// enforces (Standard keeps the API 24-25 on-disk loader;
    /// Hardened/Maximum require the in-memory loader, API 26+;
    /// Custom adds no floor of its own beyond the manifest
    /// contract, API 24).
    pub min_sdk: u32,
}

impl PresetCard {
    /// Modules this preset enables before explicit overrides —
    /// derived, never duplicated on the card.
    #[must_use]
    pub fn modules(&self) -> BTreeSet<ModuleId> {
        preset_modules(self.base)
    }

    /// Default response of one module under this preset —
    /// derived from [`default_response_for`].
    #[must_use]
    pub fn default_response(&self, id: ModuleId) -> ModuleResponse {
        default_response_for(id, self.base)
    }

    /// Whether online attestation (A1) is on by default.
    /// Derived from the module set: it is off in every preset
    /// today, and stays off until a preset deliberately adds
    /// it — the card cannot claim otherwise.
    #[must_use]
    pub fn attestation_on_by_default(&self) -> bool {
        self.modules().contains(&ModuleId::A1)
    }
}

/// The four preset cards, in [`PRESET_BASES`] order.
pub const PRESET_CARDS: [PresetCard; 4] = [
    PresetCard {
        base: ProfileBase::Standard,
        name: "Standard",
        description: "La base de siempre más ofuscación de strings y de nombres (O1 + O2): el código deja de leerse a simple vista sin cambiar cómo se comporta la app en ejecución.",
        audience: "Apps que quieren dificultar la lectura del código sin arriesgar falsos positivos en producción.",
        response_summary: "Sin defensa en ejecución: ningún módulo detecta ni responde a ataques mientras la app corre.",
        warnings: &[
            "No detecta depuradores, Frida/Xposed, root ni inyección: solo ofusca.",
            "La ofuscación de strings no es cifrado y puede quedar registrada como no aplicada si el DEX no trae los prerrequisitos del decodificador en línea.",
            "La atestación en línea viene apagada, como en todos los presets.",
        ],
        min_sdk: 24,
    },
    PresetCard {
        base: ProfileBase::Hardened,
        name: "Hardened",
        description: "Standard más defensa en ejecución que avisa y degrada: anti-debugging, anti-hooking, anti-inyección, verificación de integridad en ejecución, hilo vigilante y respuesta ante captura (R1 + R2 + R3 + R6 + M1 + M4).",
        audience: "Apps en producción que quieren detectar manipulación y degradar las operaciones protegidas sin cerrar la app ante un falso positivo.",
        response_summary: "Notify: ante una señal grave se registra el evento y las operaciones protegidas se degradan; la app sigue viva y no se cierra sola.",
        warnings: &[
            "No cierra ni borra llaves ante una captura: degrada. Quien quiera cierre inmediato necesita Maximum o subir la respuesta de M4 a mano.",
            "Root y emulador no vienen incluidos; se pueden añadir como módulos sueltos y nunca bloquean solos.",
            "Exige minSdk 26 (cargador en memoria); en API 24-25 el build falla cerrado con ese motivo.",
            "La atestación en línea viene apagada, como en todos los presets.",
        ],
        min_sdk: 26,
    },
    PresetCard {
        base: ProfileBase::Maximum,
        name: "Maximum",
        description: "Hardened más integridad continua de memoria, ventana mínima de exposición, ofuscación de flujo de control y virtualización de funciones críticas marcadas (M2 + M3 + O3 + V1), con la respuesta fijada a cierre inmediato en todos los módulos de defensa.",
        audience: "Apps donde una captura debe costar el proceso entero y se acepta que un falso positivo cierre la app.",
        response_summary: "Close fijado: toda señal de defensa deniega, y ante una señal grave M4 borra el material de llave vivo y cierra el proceso de inmediato y en silencio. Una respuesta más suave configurada a mano se sobrescribe.",
        warnings: &[
            "Un falso positivo cierra la app: por ejemplo, la mera presencia del archivo frida-server en el dispositivo deniega el arranque aunque el servidor no esté corriendo (comportamiento estricto verificado en teléfono).",
            "V1 sin funciones marcadas en v1-functions no virtualiza nada y queda registrado como no aplicado; hoy solo virtualiza métodos estáticos puros de enteros, no una función típica de licencia o descifrado.",
            "O3 aplana los métodos elegibles: sube el tamaño y baja el rendimiento de lo aplanado.",
            "Exige minSdk 26 (cargador en memoria); en API 24-25 el build falla cerrado con ese motivo.",
            "La atestación en línea viene apagada, como en todos los presets; si se activa, Maximum exige el veredicto STRONG.",
            "Con root total no hay prevención absoluta: Maximum sube el coste y el tiempo del atacante, no lo hace imposible.",
        ],
        min_sdk: 26,
    },
    PresetCard {
        base: ProfileBase::Custom,
        name: "Custom",
        description: "Parte de nada: ningún módulo viene activado y cada protección se elige una a una. El guard de integridad que la política ya exige sigue presente; lo que no se elige, no se aplica.",
        audience: "Quien sabe exactamente qué módulos quiere y acepta revisar las advertencias de combinación una a una.",
        response_summary: "La que se configure por módulo; sin configurar, los módulos de defensa responden notify y el resto solo registra.",
        warnings: &[
            "Sin módulos elegidos no hay protección de módulos: Custom vacío no ofusca ni defiende.",
            "Las combinaciones se validan al proteger (O3 y V1 no pueden cubrir la misma función; A1 necesita modo mixed u online y número de proyecto de Google Cloud), pero elegir mal sigue siendo posible: las advertencias registradas hay que leerlas.",
            "La atestación en línea viene apagada, como en todos los presets.",
        ],
        min_sdk: 24,
    },
];

/// The preset card for one base profile.
#[must_use]
pub fn preset_card(base: ProfileBase) -> &'static PresetCard {
    &PRESET_CARDS[base as usize]
}

/// A user profile resolved to the executable module contract.
/// This is what the executor attaches to the runtime plan and
/// what the packer records in `guard.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedModuleSelection {
    /// Base the selection started from.
    pub base: ProfileBase,
    /// Modules on after preset defaults + explicit overrides.
    pub enabled: BTreeSet<ModuleId>,
    /// Configured response per enabled module (every enabled
    /// module has one: explicit, preset default, or — under
    /// Maximum — forced `close` for runtime-response modules).
    pub responses: BTreeMap<ModuleId, ModuleResponse>,
    /// Functions O3 applies to (sorted, de-duplicated).
    pub o3_functions: Vec<String>,
    /// Functions V1 applies to (sorted, de-duplicated).
    pub v1_functions: Vec<String>,
    /// Grupo 4 (O4): explicit assets to encrypt (sorted,
    /// de-duplicated); empty means all eligible assets.
    pub o4_assets: Vec<String>,
    /// Grupo 4 (O4): assets excluded from encryption
    /// (sorted, de-duplicated).
    pub o4_exclude: Vec<String>,
    /// Validation mode chosen for this build (plan addendum §8).
    pub validation_mode: ValidationMode,
    /// Grupo 3 (M1): watchdog interval in seconds as
    /// configured (`m1-interval-seconds`); 0 means the
    /// runtime default (5 s). Recorded signed in guard.v1.
    pub watchdog_interval_seconds: u64,
    /// Grupo 3 (M2): region re-hash interval in seconds as
    /// configured (`m2-interval-seconds`); 0 means the
    /// runtime default (15 s). Recorded signed in guard.v1.
    pub region_interval_seconds: u64,
    /// Non-fatal notes from validation (see
    /// [`validate_selection`]): the user was warned, the run was
    /// not refused. Messages only; the same findings with
    /// their stable codes are in `warning_issues`.
    pub warnings: Vec<String>,
    /// The same validation warnings as `warnings`, with the
    /// stable code and named module of each finding (Fase 2
    /// Grupo 3): the client-readable protection result carries
    /// these so the client can switch on codes, not parse
    /// messages. Populated from the same findings list as
    /// `warnings` in both resolution paths, so the two can
    /// never disagree.
    pub warning_issues: Vec<SelectionIssue>,
    /// Fase 3 Grupo 3 (defect fix): whether the Play Integrity
    /// install wiring is bound into the runtime image. This
    /// follows module A1's selection — NOT the legacy
    /// `attestation` production control, whose build-time
    /// provider gate (`NO_ATTESTATION_PROVIDER`) used to make
    /// every A1-selected protect run fail before producing an
    /// APK, contradicting the Fase 2 contract (A1 without a
    /// Cloud project number records not-applied with its exact
    /// reason and the build ships). Defaults to A1 selected;
    /// a profile file's explicit `attestation: true/false`
    /// overrides it in `UserProfile::resolve` (false refuses
    /// the wiring and A1 records not applied with that reason;
    /// true binds the legacy wiring without selecting A1).
    pub attestation_wiring_enabled: bool,
}

impl ResolvedModuleSelection {
    /// Whether a module is selected. Selected means the profile
    /// asked for it — NOT that its behaviour exists yet (see the
    /// module docs at the top of this file).
    #[must_use]
    pub fn is_enabled(&self, id: ModuleId) -> bool {
        self.enabled.contains(&id)
    }

    /// The effective DEX-transform layer toggles this selection
    /// implies, given the legacy rename/control-flow toggles of
    /// the profile that carries it: (rename, control-flow
    /// flattening, string encoding), as the executor's selector
    /// policy consumes them.
    ///
    /// Round 11 Fase 1, Grupo 1: each layer follows its module.
    /// * `rename` runs only when the profile asked for it AND O2
    ///   is selected — an explicit legacy `rename: true` under a
    ///   profile without O2 (e.g. Custom with no modules) leaves
    ///   renaming off; the Fase 1 way to enable it is
    ///   `modules: { o2: true }`.
    /// * `strings` follows O1 exactly — O1 on means the string
    ///   layer applies, O1 off means it does not. The legacy
    ///   `control-flow` toggle no longer bundles the strings
    ///   layer; it controls flattening only.
    /// * flattening follows O3 (Grupo 4): O3 off means no
    ///   flattening whatever the legacy toggle says (the O2
    ///   wart, closed for O3 the same way). O3 on flattens
    ///   when the profile flattens eligible methods (Maximum's
    ///   default, no marked functions — the phone-verified
    ///   behaviour) or when functions are marked in
    ///   `o3-functions` (which restricts O3 to them). O3 on
    ///   with neither flattens nothing and records why.
    #[must_use]
    pub fn dex_layers(&self, rename: bool, control_flow: bool) -> (bool, bool, bool) {
        (
            rename && self.is_enabled(ModuleId::O2),
            self.is_enabled(ModuleId::O3) && (control_flow || !self.o3_functions.is_empty()),
            self.is_enabled(ModuleId::O1),
        )
    }

    /// The configured response for a module. `LogOnly` when the
    /// module is not enabled (nothing to respond to).
    #[must_use]
    pub fn response_for(&self, id: ModuleId) -> ModuleResponse {
        self.responses
            .get(&id)
            .copied()
            .unwrap_or(ModuleResponse::LogOnly)
    }

    /// The functions a function-scoped module (O3, V1) applies
    /// to. Any other id returns an empty list: only O3 and V1
    /// take function sets.
    #[must_use]
    pub fn functions_for(&self, id: ModuleId) -> &[String] {
        match id {
            ModuleId::O3 => &self.o3_functions,
            ModuleId::V1 => &self.v1_functions,
            _ => &[],
        }
    }

    /// Grupo 5 (V1): whether V1 runs in marked mode — the
    /// module is selected AND at least one critical function
    /// is marked in `v1-functions`. Marked mode virtualizes
    /// exactly the marked eligible overloads and suppresses
    /// the legacy auto-eligible VM selection (the
    /// pre-existing runtime binding that claims every
    /// pure-integer method it covers, governed by the
    /// `vm`/`vm-shield` control, not by this module).
    /// Selected with no marked functions is not marked
    /// mode: V1 virtualizes nothing, records not applied
    /// with the warning, and the legacy selection is
    /// untouched — the Maximum preset keeps resolving and
    /// keeps its phone-verified behaviour.
    #[must_use]
    pub fn v1_marked_mode(&self) -> bool {
        self.is_enabled(ModuleId::V1) && !self.v1_functions.is_empty()
    }

    /// The `guard.v1` record for this selection: one entry per
    /// enabled module, in id order, with the module's behaviour
    /// version and the configured response. The packer writes
    /// exactly this into the manifest — for a selection whose
    /// behaviour is known to have applied (see
    /// [`ModuleApplication`]); a selected-but-unimplemented
    /// module is never recorded through this list.
    #[must_use]
    pub fn applied_modules(&self) -> Vec<AppliedModule> {
        self.enabled
            .iter()
            .map(|id| {
                AppliedModule::new(
                    id.as_str().to_owned(),
                    module_version(*id),
                    self.response_for(*id),
                )
            })
            .collect()
    }
}

/// What the DEX transform actually did, as far as the Fase 1
/// modules are concerned. The orchestrator builds this from the
/// staged DEX result and hands it to
/// [`ModuleApplication::from_selection_and_transform`]; the
/// packer records exactly the resulting application in `guard.v1`.
/// The reasons are copied verbatim from the records the run
/// itself wrote — never paraphrased, never invented.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransformModuleOutcome {
    /// Whether the rename layer ran for this build.
    pub rename_ran: bool,
    /// Why renaming did not run (`None` when it ran).
    pub rename_disabled_reason: Option<String>,
    /// Whether the string-encoding layer ran for this build.
    pub strings_ran: bool,
    /// Why no strings were encoded (`None` when the layer ran
    /// and its plan was available — even when zero literals were
    /// eligible).
    pub strings_disabled_reason: Option<String>,
    /// Grupo 4 (O3): per-method outcome from the staged DEX
    /// result.
    pub o3: O3Outcome,
}

impl TransformModuleOutcome {
    /// Build the outcome from the staged DEX result's own
    /// evidence fields.
    #[must_use]
    pub fn from_staged_dex(result: &crate::dex_stage::StagedDexResult) -> Self {
        Self {
            rename_ran: result.rename_ran,
            rename_disabled_reason: result.rename_disabled_reason.clone(),
            strings_ran: result.strings_layer_ran,
            strings_disabled_reason: result.strings_layer_disabled_reason.clone(),
            o3: result.o3.clone(),
        }
    }
}

/// Grupo 4 (O4): one asset that was NOT encrypted, with the
/// exact reason. The asset ships in clear; the evidence says
/// so instead of presenting it as protected.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AssetSkipped {
    pub path: String,
    pub reason: String,
}

/// Grupo 4 (O4): what asset encryption actually did in a
/// build — which assets were AEAD-sealed and which were not,
/// with the exact reason each one was not. `not_applied_reason`
/// is set when no asset was encrypted at all (the module then
/// records as not applied with that reason).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct O4Outcome {
    pub encrypted: Vec<String>,
    pub skipped: Vec<AssetSkipped>,
    pub not_applied_reason: Option<String>,
}

/// Grupo 4 (O3): one candidate method that was NOT
/// obfuscated, with the exact reason (structural refusal,
/// register-type guard, runtime reservation). Its body ships
/// untouched; the evidence says so.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct MethodSkipped {
    pub function: String,
    pub reason: String,
}

/// Grupo 4 (O3): what control-flow obfuscation actually did
/// in a build, per method. `mode` is `all_eligible`
/// (Maximum preset, no marked functions) or `marked_only`
/// (explicit `o3-functions`), `None` when the layer never
/// ran. V1-marked functions excluded from an all-eligible
/// run are named in `excluded_v1`; marked names that match
/// no method are named in `marked_not_found` — neither is
/// silently dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct O3Outcome {
    pub mode: Option<String>,
    pub flattened: Vec<String>,
    pub opaque_predicates: usize,
    pub refused: Vec<MethodSkipped>,
    pub excluded_v1: Vec<String>,
    pub marked_not_found: Vec<String>,
    pub not_applied_reason: Option<String>,
}

/// Grupo 5 (V1): what virtualization actually did in a
/// build, per function, with the measured cost.
///
/// `mode` is `marked_only` (V1 selected with marked
/// functions: exactly those overloads were candidates and
/// the legacy auto-eligible VM selection was suppressed),
/// `legacy_auto` (no marked mode: the pre-existing runtime
/// binding claimed the auto-eligible pure-integer methods
/// it covers — that is the `vm`/`vm-shield` legacy path,
/// NOT module V1, and `legacy_virtualized` counts it so
/// the two are never confused), or `None` when no runtime
/// selection ran at all (a lane that never planned one).
///
/// `virtualized` names only functions module V1 itself
/// virtualized (original pre-rename names, all overloads
/// of a marked name). A marked function the native int-VM
/// tier cannot execute is in `refused` with the exact
/// reason; a marked name matching no defined method is in
/// `marked_not_found`; a marked function also marked for
/// O3 is in `excluded_o3` (plan §2.3, enforced at
/// transform time as well as at selection validation).
/// The cost fields are measured on the lowered programs
/// of this run (`PerformanceEstimator` + encoded opcode
/// stream bytes + original DEX code bytes), never
/// estimated from a table.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct V1Outcome {
    pub mode: Option<String>,
    pub virtualized: Vec<String>,
    pub refused: Vec<MethodSkipped>,
    pub marked_not_found: Vec<String>,
    pub excluded_o3: Vec<String>,
    pub legacy_virtualized: usize,
    pub vm_bytecode_bytes: usize,
    pub dex_code_bytes: usize,
    pub vm_instructions: usize,
    pub weighted_cost: u64,
    pub relative_cost_basis_points: u32,
    pub not_applied_reason: Option<String>,
}

/// Grupo 6 (A1): what online-attestation wiring this build
/// actually carries, for the production evidence. The effective
/// validation mode is always recorded, selected or not, so the
/// evidence names the mode the build shipped with. The Cloud
/// project number itself never travels here — only whether one
/// was configured. `transport` names the Fase 3 hook honestly:
/// Fase 1 has no server, so no verdict can arrive yet.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct A1Outcome {
    /// Effective validation mode of this build (`local` /
    /// `mixed` / `online`), recorded signed in guard.v1.
    pub validation_mode: String,
    /// Whether a Google Cloud project number was configured
    /// (slot 4100 non-zero). Without one A1 cannot apply.
    pub cloud_project_configured: bool,
    /// Whether the legacy `attestation` production control is
    /// on (A1 selection turns it on unless explicitly refused;
    /// the legacy control alone never applies A1).
    pub attestation_control_enabled: bool,
    /// Rule D4: cached verdict opt-in as wired (slot 4103).
    pub cached_verdict_opt_in: bool,
    /// Transport state: `none_fase3_hook` in Fase 1.
    pub transport: String,
    /// Exact reason A1 did not apply, when selected but not
    /// applied (`None` when applied or not selected).
    pub not_applied_reason: Option<String>,
}

impl Default for A1Outcome {
    fn default() -> Self {
        Self {
            validation_mode: ValidationMode::Local.as_str().to_owned(),
            cloud_project_configured: false,
            attestation_control_enabled: false,
            cached_verdict_opt_in: false,
            transport: "none_fase3_hook".to_owned(),
            not_applied_reason: None,
        }
    }
}

/// Grupo 6 (A2): what threat-reporting wiring this build
/// carries, for the production evidence. The queue bound and
/// coalescing window are the client core's constants; the
/// transport names the Fase 3 hook honestly.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct A2Outcome {
    /// Maximum queued events (oldest dropped first, counted).
    pub queue_cap: usize,
    /// Same-kind repeats inside this window coalesce.
    pub coalesce_window_ms: u64,
    /// Pre-close report attempt bound, in seconds (M4 + A2).
    pub report_before_close_timeout_seconds: u64,
    /// Transport state: `none_fase3_hook` in Fase 1.
    pub transport: String,
    /// Exact reason A2 did not apply, when selected but not
    /// applied (`None` when applied or not selected).
    pub not_applied_reason: Option<String>,
}

impl Default for A2Outcome {
    fn default() -> Self {
        Self {
            queue_cap: nexora_shield_attestation::THREAT_QUEUE_CAP,
            coalesce_window_ms: nexora_shield_attestation::THREAT_COALESCE_WINDOW_MS,
            report_before_close_timeout_seconds:
                nexora_shield_attestation::REPORT_BEFORE_CLOSE_TIMEOUT.as_secs(),
            transport: "none_fase3_hook".to_owned(),
            not_applied_reason: None,
        }
    }
}

/// One selected module that did NOT apply, with the exact reason
/// the run itself recorded. This is the evidence that a selected
/// module is never silently presented as applied: a selected
/// module with no behaviour yet lands here, not in `applied`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ModuleNotApplied {
    pub id: ModuleId,
    pub reason: String,
}

/// What a build actually applied, per Fase 1 module: the honest
/// record. The packer writes `applied` into `guard.v1` and the
/// production evidence carries `not_applied` with its reasons, so
/// a build's report says what ran and what did not — and why.
///
/// The rule: `is_enabled == true` means *selected*, not
/// *implemented*. A selected module whose behaviour group has
/// not landed yet is recorded in `not_applied`, never in
/// `applied`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ModuleApplication {
    /// Modules that actually applied, in id order, with their
    /// behaviour version and configured response — exactly what
    /// `guard.v1` records.
    pub applied: Vec<AppliedModule>,
    /// Selected modules that did not apply, with the exact
    /// reason each one did not.
    pub not_applied: Vec<ModuleNotApplied>,
    /// Grupo 4 (O4): per-asset encryption record for this
    /// build (empty when O4 was not selected or the lane never
    /// ran it). Carried into the production evidence; guard.v1
    /// records only the applied list above.
    pub o4: O4Outcome,
    /// Grupo 4 (O3): per-method control-flow record for this
    /// build, carried into the production evidence.
    pub o3: O3Outcome,
    /// Grupo 5 (V1): per-function virtualization record for
    /// this build (marked mode vs the legacy auto-eligible
    /// VM path, refused/not-found with exact reasons, and
    /// the measured cost), carried into the production
    /// evidence. Present even when V1 was not selected, so
    /// legacy virtualization is never silent and never
    /// presented as module V1.
    pub v1: V1Outcome,
    /// Grupo 6 (A1): online-attestation wiring record for this
    /// build (effective validation mode always recorded),
    /// carried into the production evidence.
    pub a1: A1Outcome,
    /// Grupo 6 (A2): threat-reporting wiring record for this
    /// build, carried into the production evidence.
    pub a2: A2Outcome,
}

impl ModuleApplication {
    /// Derive the honest record from the resolved selection, what
    /// the transform actually did, and whether the signed
    /// integrity guard was bound for this build.
    ///
    /// * O1 applies when it was selected, the string layer ran,
    ///   and its plan was available (no disabled reason). When
    ///   the layer did not run or its plan was unavailable, O1 is
    ///   recorded as not applied with the run's own reason.
    /// * O2 applies when it was selected and the rename layer
    ///   ran; otherwise it is recorded as not applied with the
    ///   run's own reason.
    /// * R6 applies when it was selected and the integrity guard
    ///   was bound (`guard_bound`): the runtime re-verifies the
    ///   APK against the signed `guard.v1` manifest at startup
    ///   and at protected-use points. Without a bound guard there
    ///   is no signed manifest to check against, so R6 is
    ///   recorded as not applied with that reason.
    /// * R1/R2 (Grupo 2) apply under the same guard rule: the
    ///   runtime reads the applied-module list from the signed
    ///   manifest, so without a bound guard there is no signed
    ///   selection to run the checks from.
    /// * Every other selected module: its behaviour group has not
    ///   landed yet, so it is recorded as not applied with the
    ///   pending-group reason. Each group adds its own derivation
    ///   branch when it lands.
    /// * A module that was not selected is recorded nowhere.
    #[must_use]
    pub fn from_selection_and_transform(
        selection: &ResolvedModuleSelection,
        transform: &TransformModuleOutcome,
        guard_bound: bool,
    ) -> Self {
        Self::from_selection_transform_and_assets(
            selection,
            transform,
            guard_bound,
            O4Outcome::default(),
        )
    }

    /// [`Self::from_selection_and_transform`] plus the Grupo 4
    /// O4 per-asset outcome: O4 applies only when at least one
    /// asset was actually AEAD-sealed; otherwise it records
    /// not applied with the outcome's exact reason.
    #[must_use]
    pub fn from_selection_transform_and_assets(
        selection: &ResolvedModuleSelection,
        transform: &TransformModuleOutcome,
        guard_bound: bool,
        o4: O4Outcome,
    ) -> Self {
        Self::from_selection_transform_assets_and_v1(
            selection,
            transform,
            guard_bound,
            o4,
            V1Outcome::default(),
        )
    }

    /// [`Self::from_selection_transform_and_assets`] plus the
    /// Grupo 5 V1 per-function outcome: V1 applies only when
    /// at least one marked function was actually virtualized
    /// by the module; a selection that virtualized nothing
    /// (no marked functions, or every marked function
    /// refused / not found / O3-excluded) records not
    /// applied with the outcome's exact reason. Legacy
    /// auto-eligible virtualization never counts here.
    #[must_use]
    #[allow(clippy::too_many_lines)] // one branch per module, kept together so the record rules read in one place
    pub fn from_selection_transform_assets_and_v1(
        selection: &ResolvedModuleSelection,
        transform: &TransformModuleOutcome,
        guard_bound: bool,
        o4: O4Outcome,
        v1: V1Outcome,
    ) -> Self {
        Self::from_selection_transform_assets_v1_and_a1(
            selection,
            transform,
            guard_bound,
            o4,
            v1,
            A1Outcome {
                validation_mode: selection.validation_mode.as_str().to_owned(),
                ..A1Outcome::default()
            },
        )
    }

    /// [`Self::from_selection_transform_assets_and_v1`] plus
    /// the Grupo 6 A1 wiring outcome: A1 applies only when it
    /// was selected in mixed/online validation mode with a
    /// configured Cloud project number, the attestation control
    /// wired, and the guard bound (the runtime reads the
    /// applied list and the mode from the signed manifest).
    /// Local mode, a missing project number, a refused control
    /// or an unbound guard each record not applied with the
    /// exact reason — the number is the protector user's and is
    /// never invented to make A1 apply.
    #[must_use]
    #[allow(clippy::too_many_lines)] // one branch per module, kept together so the record rules read in one place
    pub fn from_selection_transform_assets_v1_and_a1(
        selection: &ResolvedModuleSelection,
        transform: &TransformModuleOutcome,
        guard_bound: bool,
        o4: O4Outcome,
        v1: V1Outcome,
        a1: A1Outcome,
    ) -> Self {
        Self::from_selection_transform_assets_v1_a1_and_a2(
            selection,
            transform,
            guard_bound,
            o4,
            v1,
            a1,
            A2Outcome::default(),
        )
    }

    /// [`Self::from_selection_transform_assets_v1_and_a1`] plus
    /// the Grupo 6 A2 wiring outcome: A2 applies when selected
    /// and the guard is bound (the runtime reads the applied
    /// list from the signed manifest and only then queues
    /// events). No server is required to apply — queueing is
    /// the Fase 1 behaviour; delivery is the Fase 3 hook.
    #[must_use]
    #[allow(clippy::too_many_lines)] // one branch per module, kept together so the record rules read in one place
    pub fn from_selection_transform_assets_v1_a1_and_a2(
        selection: &ResolvedModuleSelection,
        transform: &TransformModuleOutcome,
        guard_bound: bool,
        o4: O4Outcome,
        v1: V1Outcome,
        a1: A1Outcome,
        a2: A2Outcome,
    ) -> Self {
        let mut application = Self {
            o4,
            o3: transform.o3.clone(),
            v1,
            a1,
            a2,
            ..Self::default()
        };
        for id in &selection.enabled {
            match id {
                ModuleId::O1 => {
                    if transform.strings_ran && transform.strings_disabled_reason.is_none() {
                        application.applied.push(AppliedModule::new(
                            id.as_str().to_owned(),
                            module_version(*id),
                            selection.response_for(*id),
                        ));
                    } else {
                        let reason =
                            transform
                                .strings_disabled_reason
                                .clone()
                                .unwrap_or_else(|| {
                                    "string layer did not run although module o1 was selected"
                                        .into()
                                });
                        application
                            .not_applied
                            .push(ModuleNotApplied { id: *id, reason });
                    }
                }
                ModuleId::O2 => {
                    if transform.rename_ran {
                        application.applied.push(AppliedModule::new(
                            id.as_str().to_owned(),
                            module_version(*id),
                            selection.response_for(*id),
                        ));
                    } else {
                        let reason =
                            transform.rename_disabled_reason.clone().unwrap_or_else(|| {
                                "rename layer did not run (no diversity seed was provisioned)"
                                    .into()
                            });
                        application
                            .not_applied
                            .push(ModuleNotApplied { id: *id, reason });
                    }
                }
                ModuleId::R1
                | ModuleId::R2
                | ModuleId::R3
                | ModuleId::R4
                | ModuleId::R5
                | ModuleId::R6
                | ModuleId::R7
                | ModuleId::M1
                | ModuleId::M2
                | ModuleId::M4 => {
                    if guard_bound {
                        application.applied.push(AppliedModule::new(
                            id.as_str().to_owned(),
                            module_version(*id),
                            selection.response_for(*id),
                        ));
                    } else {
                        application.not_applied.push(ModuleNotApplied {
                            id: *id,
                            reason: "integrity guard was not bound for this build; the runtime has no signed manifest to read the applied modules from"
                                .into(),
                        });
                    }
                }
                // Grupo 4 (O3): applied only when a method was
                // actually flattened or received an opaque
                // predicate; otherwise the exact reason.
                ModuleId::O3 => {
                    if transform.o3.flattened.is_empty() && transform.o3.opaque_predicates == 0 {
                        let reason = transform.o3.not_applied_reason.clone().unwrap_or_else(|| {
                            "no method was flattened although module o3 was selected".into()
                        });
                        application
                            .not_applied
                            .push(ModuleNotApplied { id: *id, reason });
                    } else {
                        application.applied.push(AppliedModule::new(
                            id.as_str().to_owned(),
                            module_version(*id),
                            selection.response_for(*id),
                        ));
                    }
                }
                // Grupo 4 (O4): applied only when an asset was
                // actually sealed; a selection that encrypted
                // nothing records the exact reason.
                ModuleId::O4 => {
                    if application.o4.encrypted.is_empty() {
                        let reason =
                            application
                                .o4
                                .not_applied_reason
                                .clone()
                                .unwrap_or_else(|| {
                                    "no asset was encrypted although module o4 was selected".into()
                                });
                        application
                            .not_applied
                            .push(ModuleNotApplied { id: *id, reason });
                    } else {
                        application.applied.push(AppliedModule::new(
                            id.as_str().to_owned(),
                            module_version(*id),
                            selection.response_for(*id),
                        ));
                    }
                }
                // Grupo 5 (V1): applied only when a marked
                // function was actually virtualized by the
                // module; legacy auto-eligible virtualization
                // (counted in the outcome) never applies it.
                ModuleId::V1 => {
                    if application.v1.virtualized.is_empty() {
                        let reason =
                            application
                                .v1
                                .not_applied_reason
                                .clone()
                                .unwrap_or_else(|| {
                                    "no marked v1 function was virtualized although module v1 was selected"
                                        .into()
                                });
                        application
                            .not_applied
                            .push(ModuleNotApplied { id: *id, reason });
                    } else {
                        application.applied.push(AppliedModule::new(
                            id.as_str().to_owned(),
                            module_version(*id),
                            selection.response_for(*id),
                        ));
                    }
                }
                // Grupo 6 (A1): applied only when the client
                // hooks can actually run — mixed/online mode,
                // Cloud project configured, attestation control
                // wired, guard bound. Each missing piece records
                // its exact reason; the Fase 3 transport hook
                // being absent does not un-apply the client
                // behaviour (mixed pending / online fail-closed
                // is exactly what the client does without it),
                // and the evidence says so.
                ModuleId::A1 => {
                    let reason = if selection.validation_mode == ValidationMode::Local {
                        Some(
                            "module a1 selected with validation mode local: online attestation has no transport in local mode; only on-device checks run"
                                .to_owned(),
                        )
                    } else if !application.a1.cloud_project_configured {
                        Some(
                            "module a1 selected but no Google Cloud project number is configured: online attestation cannot be applied without it (the number is the protector user's and is never invented)"
                                .to_owned(),
                        )
                    } else if !application.a1.attestation_control_enabled {
                        Some(
                            "module a1 selected but the attestation control is off (attestation: false): the Play Integrity install wiring is disabled, so a1 cannot attest"
                                .to_owned(),
                        )
                    } else if !guard_bound {
                        Some(
                            "integrity guard was not bound for this build; the runtime has no signed manifest to read the applied modules from"
                                .to_owned(),
                        )
                    } else {
                        None
                    };
                    match reason {
                        None => application.applied.push(AppliedModule::new(
                            id.as_str().to_owned(),
                            module_version(*id),
                            selection.response_for(*id),
                        )),
                        Some(reason) => {
                            application.a1.not_applied_reason = Some(reason.clone());
                            application
                                .not_applied
                                .push(ModuleNotApplied { id: *id, reason });
                        }
                    }
                }
                // Grupo 3 (M3): zeroization is compiled into
                // the runtime unconditionally, so selecting
                // M3 records it applied even without a bound
                // guard — there is no manifest to read it
                // from because there is nothing to switch on.
                ModuleId::M3 => {
                    application.applied.push(AppliedModule::new(
                        id.as_str().to_owned(),
                        module_version(*id),
                        selection.response_for(*id),
                    ));
                }
                // Grupo 6 (A2): applied when selected and the
                // guard is bound — the runtime then queues
                // anonymized events for the Fase 3 transport
                // hook. Without a bound guard there is no
                // signed selection to queue from.
                ModuleId::A2 => {
                    if guard_bound {
                        application.applied.push(AppliedModule::new(
                            id.as_str().to_owned(),
                            module_version(*id),
                            selection.response_for(*id),
                        ));
                    } else {
                        let reason = "integrity guard was not bound for this build; the runtime has no signed manifest to read the applied modules from"
                            .to_owned();
                        application.a2.not_applied_reason = Some(reason.clone());
                        application
                            .not_applied
                            .push(ModuleNotApplied { id: *id, reason });
                    }
                }
            }
        }
        application
    }
}

/// Resolve a parsed module selection against a base profile:
/// preset defaults, explicit overrides, Maximum's forced
/// close response, then compatibility validation (plan §2.3).
///
/// # Errors
///
/// Returns an exact error when the selection is incompatible
/// (O3 and V1 covering the same function). Warnings (A1 needs
/// internet, M4 + A2 ordering, V1 without marked functions) are
/// recorded on the resolved selection, not rejected.
pub fn resolve_modules(
    base: ProfileBase,
    selection: &ModuleSelection,
    validation_mode: ValidationMode,
) -> Result<ResolvedModuleSelection> {
    let mut enabled = preset_modules(base);
    for (id, choice) in &selection.choices {
        if choice.enabled {
            enabled.insert(*id);
        } else {
            enabled.remove(id);
        }
    }
    let mut responses = BTreeMap::new();
    for id in &enabled {
        let explicit = selection.choices.get(id).and_then(|choice| choice.response);
        let response = if base == ProfileBase::Maximum && id.is_runtime_response_module() {
            // Maximum fixes the response to close + wipe (the
            // pre-existing Maximum exception, plan §2.4): an
            // explicit softer response under Maximum is refused
            // by overriding it, not by failing — the profile
            // definition wins over the per-module choice.
            ModuleResponse::Close
        } else {
            explicit.unwrap_or_else(|| default_response_for(*id, base))
        };
        responses.insert(*id, response);
    }
    let mut resolved = ResolvedModuleSelection {
        base,
        attestation_wiring_enabled: enabled.contains(&ModuleId::A1),
        enabled,
        responses,
        o3_functions: sorted_unique(&selection.o3_functions),
        v1_functions: sorted_unique(&selection.v1_functions),
        o4_assets: sorted_unique(&selection.o4_assets),
        o4_exclude: sorted_unique(&selection.o4_exclude),
        validation_mode,
        watchdog_interval_seconds: selection.watchdog_interval_seconds.unwrap_or(0),
        region_interval_seconds: selection.region_interval_seconds.unwrap_or(0),
        warnings: Vec::new(),
        warning_issues: Vec::new(),
    };
    let (errors, warnings) =
        validate_selection_collect(&resolved, selection, &SelectionValidationContext::default());
    if let Some(first) = errors.into_iter().next() {
        return Err(CoreError::InvalidRequest(first.message));
    }
    resolved.warnings = warnings.iter().map(|issue| issue.message.clone()).collect();
    resolved.warning_issues = warnings;
    Ok(resolved)
}

/// Resolve with an explicit validation context (Fase 2 Grupo 2):
/// the reusable validation API (`crate::selection_validation`)
/// calls this so the Fase 3 server rejects invalid combinations
/// before protecting, with every error and warning collected
/// instead of only the first error. `resolve_modules` is this
/// same path with the default (unknown) context, so the two can
/// never disagree about what a selection means.
pub(crate) fn resolve_modules_with_context(
    base: ProfileBase,
    selection: &ModuleSelection,
    validation_mode: ValidationMode,
    context: &SelectionValidationContext,
) -> (
    ResolvedModuleSelection,
    Vec<SelectionIssue>,
    Vec<SelectionIssue>,
) {
    // Rebuild the resolved selection exactly as resolve_modules
    // does, then collect instead of failing on the first error.
    let mut enabled = preset_modules(base);
    for (id, choice) in &selection.choices {
        if choice.enabled {
            enabled.insert(*id);
        } else {
            enabled.remove(id);
        }
    }
    let mut responses = BTreeMap::new();
    for id in &enabled {
        let explicit = selection.choices.get(id).and_then(|choice| choice.response);
        let response = if base == ProfileBase::Maximum && id.is_runtime_response_module() {
            ModuleResponse::Close
        } else {
            explicit.unwrap_or_else(|| default_response_for(*id, base))
        };
        responses.insert(*id, response);
    }
    let mut resolved = ResolvedModuleSelection {
        base,
        attestation_wiring_enabled: enabled.contains(&ModuleId::A1),
        enabled,
        responses,
        o3_functions: sorted_unique(&selection.o3_functions),
        v1_functions: sorted_unique(&selection.v1_functions),
        o4_assets: sorted_unique(&selection.o4_assets),
        o4_exclude: sorted_unique(&selection.o4_exclude),
        validation_mode,
        watchdog_interval_seconds: selection.watchdog_interval_seconds.unwrap_or(0),
        region_interval_seconds: selection.region_interval_seconds.unwrap_or(0),
        warnings: Vec::new(),
        warning_issues: Vec::new(),
    };
    let (errors, warnings) = validate_selection_collect(&resolved, selection, context);
    resolved.warnings = warnings.iter().map(|issue| issue.message.clone()).collect();
    resolved.warning_issues.clone_from(&warnings);
    (resolved, errors, warnings)
}

/// One validation finding (Fase 2 Grupo 2): a stable machine
/// code the native C++ client can switch on, the module it
/// names (`None` for a whole-selection finding), and the exact
/// human message. Codes are contract: they never change
/// spelling within a catalog schema version, and every code
/// has a declarative rule in
/// `crate::selection_validation::COMPATIBILITY_RULES`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionIssue {
    pub code: &'static str,
    pub module: Option<ModuleId>,
    pub message: String,
}

impl SelectionIssue {
    fn new(code: &'static str, module: Option<ModuleId>, message: String) -> Self {
        Self {
            code,
            module,
            message,
        }
    }
}

/// Facts outside the selection itself that decide whether a
/// selected module can apply (Fase 2 Grupo 2). Every field is
/// optional: `None` means "not known yet" and the validator
/// says so where the unknown matters (O4's contract), instead
/// of guessing. The Fase 3 server fills these from the uploaded
/// APK's preflight before protecting; `resolve_modules` (the
/// profile path) passes the default unknown context.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectionValidationContext {
    /// Legacy `control-flow` toggle, when known. `None` uses
    /// the base profile's default (Maximum/Custom on,
    /// Standard/Hardened off) — the same default the profile
    /// resolver applies.
    pub control_flow: Option<bool>,
    /// Rule D4 cached-verdict opt-in. Explicit opt-in only,
    /// default off; a complement, never a substitute for a
    /// fresh verdict.
    pub cached_verdict_opt_in: bool,
    /// The APK's declared minSdk, when known.
    pub apk_min_sdk: Option<u32>,
    /// Whether the APK ships its own `lib/` libraries.
    pub has_native_libraries: Option<bool>,
    /// Assets eligible for O4 sealing, when counted.
    pub eligible_asset_count: Option<usize>,
    /// Whether the signed `guard.v1` will be bound.
    pub guard_bound: Option<bool>,
    /// Whether the data-protection stage is on (O4's key).
    pub data_protection: Option<bool>,
    /// Whether the protector user's own Google Cloud project
    /// number is configured (A1). The number itself never
    /// travels here; only whether it exists.
    pub cloud_project_configured: Option<bool>,
    /// Bloqueo 3 (multiproceso): the secondary processes the
    /// APK's manifest declares with `android:process` on a
    /// component (`:vpn`, …), exact values, when known.
    /// `Some(vec![])` is a known single-process app; `None`
    /// is unknown. This fact comes from the APK manifest
    /// (server preflight), never from the client: the JSON
    /// request shape carries no such field.
    pub declared_processes: Option<Vec<String>>,
    /// Bloqueo 3: whether any manifest element declares
    /// `android:directBootAware="true"`, when known. Also
    /// a manifest fact, never a client claim. `Some(true)`
    /// is a warning, not an error: the protector
    /// neutralizes the attribute to `"false"` in the
    /// guarded manifest (pre-unlock startup would run app
    /// code before the guard, with credential-encrypted
    /// storage unavailable), so those components start
    /// after unlock instead of before it.
    pub direct_boot_aware: Option<bool>,
    /// The elements declaring `directBootAware="true"`
    /// (`<tag> <name>`), when known, so the neutralization
    /// warning names exactly what stops starting before
    /// unlock. Same manifest-fact provenance as above.
    pub direct_boot_components: Option<Vec<String>>,
}

/// Compatibility validation (plan §2.3), Fase 2 Grupo 2 matrix:
/// collects every error and warning instead of stopping at the
/// first, each with a stable code (see [`SelectionIssue`]).
///
/// Rejected (exact error, module/function named):
/// * interval outside its range, including an explicit 0
///   (0 used to read as "omitted" and silently default);
/// * malformed/reserved/contradictory O4 asset lists;
/// * malformed `o3-functions`/`v1-functions` names (they could
///   never match a method and used to pass silently to a
///   not-found record at transform time);
/// * O3 and V1 covering the same function;
/// * O4 with a named asset list when known APK facts already
///   prove a named asset cannot seal (protect would refuse
///   closed later; the server rejects before protecting).
///
/// Warned, not rejected (legitimate but inert or misleading —
/// nothing passes in silence):
/// * everything Fase 1/2 Grupo 1 already warned about;
/// * O3 without a list outside Maximum (inert, or all-eligible
///   under Custom's default control-flow), O3 list without O3;
/// * O4 selected while its contract is unverified or known to
///   fail (minSdk, `lib/`, data-protection, no eligible asset);
/// * a preset module explicitly disabled (allowed — each
///   method is the user's option — but the build no longer
///   matches the preset it is named after, Maximum above all);
/// * a softer response configured under Maximum (overridden
///   to `close` by the preset definition);
/// * a response on a disabled module, duplicate list entries;
/// * `mixed`/`online` without A1 (the mode then changes
///   nothing), A2's local in-process queue (delivery is
///   Fase 3), cached-verdict opt-in without A1 or in local
///   mode, and its complement-only meaning with A1;
/// * R7's prevention applying whatever response was set, M3
///   explicitly disabled (zeroization is unconditional);
/// * an empty selection, and guard-bound modules when the
///   guard is known not to bind.
#[allow(clippy::too_many_lines)] // one validation block per module family, kept in selection order
pub(crate) fn validate_selection_collect(
    resolved: &ResolvedModuleSelection,
    selection: &ModuleSelection,
    context: &SelectionValidationContext,
) -> (Vec<SelectionIssue>, Vec<SelectionIssue>) {
    let mut errors: Vec<SelectionIssue> = Vec::new();
    let mut warnings: Vec<SelectionIssue> = Vec::new();
    let enabled = |id: ModuleId| resolved.enabled.contains(&id);
    // Grupo 3 (M1/M2): intervals are bounded; an explicit 0 is
    // outside the range, not a silent default.
    for (id, key, value, max, default) in [
        (
            ModuleId::M1,
            "m1-interval-seconds",
            selection.watchdog_interval_seconds,
            300_u64,
            5_u64,
        ),
        (
            ModuleId::M2,
            "m2-interval-seconds",
            selection.region_interval_seconds,
            3600_u64,
            15_u64,
        ),
    ] {
        if let Some(seconds) = value {
            if !(1..=max).contains(&seconds) {
                errors.push(SelectionIssue::new(
                    "interval_out_of_range",
                    Some(id),
                    format!(
                        "{key} must be between 1 and {max} (got {seconds}): omit it for the {default} second default"
                    ),
                ));
            } else if !enabled(id) {
                warnings.push(SelectionIssue::new(
                    "interval_without_module",
                    Some(id),
                    format!(
                        "{key} is set but {} is not enabled: the interval has no effect",
                        id.as_str()
                    ),
                ));
            }
        }
    }
    if enabled(ModuleId::M2) && !enabled(ModuleId::M1) {
        warnings.push(SelectionIssue::new(
            "m2_without_m1",
            Some(ModuleId::M2),
            "m2 is enabled without m1: code-region re-hash runs at protected-use points throttled by m2-interval-seconds, not in the background (no watchdog thread runs)".to_owned(),
        ));
    }
    if enabled(ModuleId::M4) && !enabled(ModuleId::M1) {
        warnings.push(SelectionIssue::new(
            "m4_without_m1",
            Some(ModuleId::M4),
            "m4 is enabled without m1: capture response only fires at protected-use points, not in the background (no watchdog thread runs)".to_owned(),
        ));
    }
    // Grupo 4 (O4): malformed, reserved or contradictory lists
    // are rejected here with the exact path.
    for (key, paths) in [
        ("o4-assets", &resolved.o4_assets),
        ("o4-exclude", &resolved.o4_exclude),
    ] {
        for path in paths {
            if !path.starts_with("assets/")
                || path.starts_with("assets/nexora-shield/")
                || path.ends_with('/')
                || path
                    .split('/')
                    .any(|segment| segment.is_empty() || segment == "." || segment == "..")
            {
                errors.push(SelectionIssue::new(
                    "o4_asset_path_invalid",
                    Some(ModuleId::O4),
                    format!(
                        "{key} entry '{path}' is not an encryptable assets/ path: o4 encrypts only the app's own assets/ files, never assets/nexora-shield/ and never Android-read resources (AndroidManifest.xml, resources.arsc, res/)"
                    ),
                ));
            }
        }
    }
    if let Some(path) = resolved
        .o4_assets
        .iter()
        .find(|path| resolved.o4_exclude.contains(path))
    {
        errors.push(SelectionIssue::new(
            "o4_asset_in_both_lists",
            Some(ModuleId::O4),
            format!("asset '{path}' is in both o4-assets and o4-exclude: choose one"),
        ));
    }
    if (!resolved.o4_assets.is_empty() || !resolved.o4_exclude.is_empty()) && !enabled(ModuleId::O4)
    {
        warnings.push(SelectionIssue::new(
            "o4_lists_without_o4",
            Some(ModuleId::O4),
            "o4-assets/o4-exclude are set but o4 is not enabled: no asset is encrypted, so the lists have no effect".to_owned(),
        ));
    }
    // Fase 2 Grupo 2 (O4 contract): selection alone cannot know
    // minSdk / lib/ / eligible assets / data-protection. Unknown
    // is warned as unverified; known-bad is warned as will-not-
    // apply, and with a named list it is rejected, mirroring
    // the protect-time refusal for a named asset.
    if enabled(ModuleId::O4) {
        let mut blockers: Vec<String> = Vec::new();
        if let Some(sdk) = context.apk_min_sdk {
            if sdk < 28 {
                blockers.push(format!(
                    "the APK declares minSdk {sdk} and o4 requires minSdk 28"
                ));
            }
        }
        if context.has_native_libraries == Some(true) {
            blockers.push(
                "the APK ships lib/ libraries and o4 cannot prove their asset access stays on AssetManager.open".to_owned(),
            );
        }
        if context.data_protection == Some(false) {
            blockers.push(
                "data-protection is off and o4's per-asset key comes from its schedule".to_owned(),
            );
        }
        if context.eligible_asset_count == Some(0) {
            blockers.push("the APK has no eligible assets/ files to encrypt".to_owned());
        }
        if !blockers.is_empty() {
            let joined = blockers.join("; ");
            if resolved.o4_assets.is_empty() {
                warnings.push(SelectionIssue::new(
                    "o4_will_not_apply",
                    Some(ModuleId::O4),
                    format!(
                        "o4 is enabled but will encrypt nothing and record as not applied: {joined}"
                    ),
                ));
            } else {
                errors.push(SelectionIssue::new(
                    "o4_named_asset_cannot_seal",
                    Some(ModuleId::O4),
                    format!(
                        "o4-assets names assets that cannot be sealed: {joined}; refusing to ship them unencrypted"
                    ),
                ));
            }
        } else if context.apk_min_sdk.is_none()
            || context.has_native_libraries.is_none()
            || context.data_protection.is_none()
            || context.eligible_asset_count.is_none()
        {
            warnings.push(SelectionIssue::new(
                "o4_contract_unverified",
                Some(ModuleId::O4),
                "o4 is enabled but its contract is not verified yet (minSdk 28, no lib/ libraries, data-protection on, at least one eligible assets/ file read only with AssetManager.open): whether it applies is decided against the APK at protect time and recorded in the evidence".to_owned(),
            ));
        }
    }
    // Function lists: malformed names can never match a method;
    // duplicates (including descriptor/canonical twins) are
    // de-duplicated but no longer silently.
    for (id, key, names) in [
        (ModuleId::O3, "o3-functions", &selection.o3_functions),
        (ModuleId::V1, "v1-functions", &selection.v1_functions),
    ] {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for name in names {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !valid_function_name(trimmed) {
                errors.push(SelectionIssue::new(
                    "function_name_malformed",
                    Some(id),
                    format!(
                        "{key} entry '{trimmed}' is not a function name: expected com.example.Class.method or Lcom/example/Class;.method (no wildcards, signatures or spaces); it could never match a method"
                    ),
                ));
                continue;
            }
            if !seen.insert(normalize_function_name(trimmed)) {
                warnings.push(SelectionIssue::new(
                    "duplicate_list_entry",
                    Some(id),
                    format!("{key} entry '{trimmed}' is duplicated: it is counted once"),
                ));
            }
        }
    }
    for (key, paths) in [
        ("o4-assets", &selection.o4_assets),
        ("o4-exclude", &selection.o4_exclude),
    ] {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for path in paths {
            let trimmed = path.trim();
            if !trimmed.is_empty() && !seen.insert(trimmed) {
                warnings.push(SelectionIssue::new(
                    "duplicate_list_entry",
                    Some(ModuleId::O4),
                    format!("{key} entry '{trimmed}' is duplicated: it is counted once"),
                ));
            }
        }
    }
    if enabled(ModuleId::O3) && enabled(ModuleId::V1) {
        let v1_normalized: BTreeSet<String> = resolved
            .v1_functions
            .iter()
            .map(|name| normalize_function_name(name))
            .collect();
        let overlap: Vec<&String> = resolved
            .o3_functions
            .iter()
            .filter(|name| v1_normalized.contains(&normalize_function_name(name)))
            .collect();
        if !overlap.is_empty() {
            let names = overlap
                .iter()
                .map(|name| format!("'{name}'"))
                .collect::<Vec<_>>()
                .join(", ");
            errors.push(SelectionIssue::new(
                "o3_v1_same_function",
                Some(ModuleId::O3),
                format!(
                    "modules o3 and v1 must not cover the same function: {names} is in both o3-functions and v1-functions; apply o3 or v1 to each function, never both"
                ),
            ));
        }
        if resolved.o3_functions.is_empty() && !resolved.v1_functions.is_empty() {
            warnings.push(SelectionIssue::new(
                "o3_no_list_v1_marked_exclusion",
                Some(ModuleId::O3),
                "o3 has no marked functions and v1 does: if the profile flattens eligible methods (Maximum), v1-marked functions are excluded from o3 at transform time and recorded in the evidence".to_owned(),
            ));
        }
    }
    // Fase 2 Grupo 2 (O3 scope): without a list O3 flattens
    // all eligible methods only where the profile flattens
    // (Maximum, or Custom's default control-flow); elsewhere
    // it applies to nothing. Neither passes in silence now.
    if enabled(ModuleId::O3) && resolved.o3_functions.is_empty() {
        let control_flow = context
            .control_flow
            .unwrap_or_else(|| crate::default_dex_layers_for_base(resolved.base).1);
        if resolved.base != ProfileBase::Maximum {
            if control_flow {
                warnings.push(SelectionIssue::new(
                    "o3_without_functions_all_eligible",
                    Some(ModuleId::O3),
                    "o3 is enabled without o3-functions and the profile flattens eligible methods: o3 applies to every eligible method (v1-marked excluded), with its size and performance cost; mark functions in o3-functions to restrict it".to_owned(),
                ));
            } else {
                warnings.push(SelectionIssue::new(
                    "o3_without_functions_inert",
                    Some(ModuleId::O3),
                    "o3 is enabled without o3-functions and this profile does not flatten eligible methods: o3 applies to nothing and records as not applied; mark functions in o3-functions or use Maximum".to_owned(),
                ));
            }
        }
    }
    if !resolved.o3_functions.is_empty() && !enabled(ModuleId::O3) {
        warnings.push(SelectionIssue::new(
            "o3_functions_without_o3",
            Some(ModuleId::O3),
            "o3-functions are set but o3 is not enabled: no function is flattened by module o3, so the list has no effect".to_owned(),
        ));
    }
    if enabled(ModuleId::V1) && resolved.v1_functions.is_empty() {
        warnings.push(SelectionIssue::new(
            "v1_without_functions",
            Some(ModuleId::V1),
            "v1 is enabled without marked critical functions: v1 applies to no function until critical functions are marked in v1-functions".to_owned(),
        ));
    }
    if !resolved.v1_functions.is_empty() && !enabled(ModuleId::V1) {
        warnings.push(SelectionIssue::new(
            "v1_functions_without_v1",
            Some(ModuleId::V1),
            "v1-functions are set but v1 is not enabled: no function is virtualized by module v1, so the list has no effect".to_owned(),
        ));
    }
    // Grupo 2 (R4/R5): signal-only cap.
    for id in [ModuleId::R4, ModuleId::R5] {
        if enabled(id)
            && matches!(
                resolved.response_for(id),
                ModuleResponse::Close | ModuleResponse::Degrade
            )
        {
            warnings.push(SelectionIssue::new(
                "signal_only_response_capped",
                Some(id),
                format!(
                    "{} is signal-only: root/emulator signals alone never block, so its {} response only takes part in a blocking response combined with a grave signal from another module",
                    id.as_str(),
                    resolved.response_for(id).as_str()
                ),
            ));
        }
    }
    // Fase 2 Grupo 2 (R7): prevention is unconditional once
    // applied; the response only governs the overlay signal,
    // which no production collector fills today.
    if enabled(ModuleId::R7) {
        warnings.push(SelectionIssue::new(
            "r7_prevention_regardless_of_response",
            Some(ModuleId::R7),
            format!(
                "r7 prevention (FLAG_SECURE and obscured-touch filtering) applies whatever response is configured ({}): the response only governs the overlay.window_present signal, and no production collector fills that observation today, so close/degrade do not make r7 detect overlays",
                resolved.response_for(ModuleId::R7).as_str()
            ),
        ));
    }
    // Fase 2 Grupo 2 (preset deviation): disabling a preset
    // module is allowed (each method is the user's option,
    // Maximum+STRONG fixes responses, not membership) but the
    // build no longer matches the preset it is named after.
    if resolved.base != ProfileBase::Custom {
        for id in preset_modules(resolved.base) {
            if selection
                .choices
                .get(&id)
                .is_some_and(|choice| !choice.enabled)
            {
                warnings.push(SelectionIssue::new(
                    "preset_module_disabled",
                    Some(id),
                    format!(
                        "module {} is disabled although the {} preset includes it: the build keeps the {} name and its other defaults but no longer matches the preset{}",
                        id.as_str(),
                        resolved.base.as_str(),
                        resolved.base.as_str(),
                        if resolved.base == ProfileBase::Maximum {
                            "; Maximum's close responses and STRONG gating still apply to what remains"
                        } else {
                            ""
                        }
                    ),
                ));
            }
        }
    }
    // Fase 2 Grupo 2 (Maximum override + response placement).
    for (id, choice) in &selection.choices {
        if let Some(response) = choice.response {
            if !choice.enabled || !enabled(*id) {
                warnings.push(SelectionIssue::new(
                    "response_on_disabled_module",
                    Some(*id),
                    format!(
                        "a {} response is configured for module {} but the module is disabled: the response has no effect",
                        response.as_str(),
                        id.as_str()
                    ),
                ));
            } else if resolved.base == ProfileBase::Maximum
                && id.is_runtime_response_module()
                && response != ModuleResponse::Close
            {
                warnings.push(SelectionIssue::new(
                    "maximum_response_overridden",
                    Some(*id),
                    format!(
                        "module {} is configured with response {} but Maximum fixes every defence response to close: the configured response is overridden, not applied",
                        id.as_str(),
                        response.as_str()
                    ),
                ));
            } else if !module_card(*id).response_configurable {
                warnings.push(SelectionIssue::new(
                    "response_not_configurable_inert",
                    Some(*id),
                    format!(
                        "a response is configured for module {} but its response has no runtime effect ({}): it is recorded in guard.v1 only; remove the response or accept that it changes nothing",
                        id.as_str(),
                        if *id == ModuleId::M3 {
                            "zeroization is unconditional"
                        } else {
                            "the module detects nothing at runtime"
                        }
                    ),
                ));
            }
        }
    }
    // Fase 2 Grupo 2 (M3 off): zeroization is compiled in.
    if selection
        .choices
        .get(&ModuleId::M3)
        .is_some_and(|choice| !choice.enabled)
    {
        warnings.push(SelectionIssue::new(
            "m3_disabled_zeroization_unconditional",
            Some(ModuleId::M3),
            "m3 is disabled but key/plaintext zeroization is unconditional in the runtime: disabling m3 only stops recording it, it does not reintroduce plain buffers".to_owned(),
        ));
    }
    // A1 + validation mode (Grupo 6), plus the mode without A1.
    if enabled(ModuleId::A1) {
        warnings.push(SelectionIssue::new(
            "a1_needs_internet",
            Some(ModuleId::A1),
            "a1 attestation needs internet: if the protected app is meant to work offline, a1 cannot verify anything while offline".to_owned(),
        ));
        match resolved.validation_mode {
            ValidationMode::Local => warnings.push(SelectionIssue::new(
                "a1_local_not_applied",
                Some(ModuleId::A1),
                "a1 is enabled with validation mode local: online attestation has no transport in local mode, so a1 records as not applied and only on-device checks run; choose validation mixed or online for a1 to act".to_owned(),
            )),
            ValidationMode::Online => warnings.push(SelectionIssue::new(
                "a1_online_fail_closed_no_server",
                Some(ModuleId::A1),
                "a1 with validation mode online does not boot without a server verdict (fail-closed), and the attestation server is Fase 3: until that transport exists an online build will not start".to_owned(),
            )),
            ValidationMode::Mixed => warnings.push(SelectionIssue::new(
                "a1_mixed_pending_no_server",
                Some(ModuleId::A1),
                "a1 with validation mode mixed runs offline on local checks with server verification pending until the Fase 3 transport exists; a manipulation verdict then blocks the app".to_owned(),
            )),
        }
        if context.cloud_project_configured == Some(false)
            && resolved.validation_mode != ValidationMode::Local
        {
            warnings.push(SelectionIssue::new(
                "a1_will_not_apply_no_cloud_project",
                Some(ModuleId::A1),
                "a1 is enabled but no Google Cloud project number is configured: a1 records as not applied with that exact reason (the number is the protector user's and is never invented)".to_owned(),
            ));
        }
    } else if resolved.validation_mode != ValidationMode::Local {
        warnings.push(SelectionIssue::new(
            "validation_mode_without_a1",
            None,
            format!(
                "validation mode {} is chosen but a1 is not enabled: the mode only governs a1 online attestation, so it changes nothing{}",
                resolved.validation_mode.as_str(),
                if enabled(ModuleId::A2) {
                    " (a2 queues locally in every mode until the Fase 3 transport exists)"
                } else {
                    ""
                }
            ),
        ));
    }
    // Cached verdict (rule D4): explicit opt-in, complement only.
    if context.cached_verdict_opt_in {
        if !enabled(ModuleId::A1) {
            warnings.push(SelectionIssue::new(
                "cached_verdict_without_a1",
                Some(ModuleId::A1),
                "cached-verdict opt-in is set but a1 is not enabled: no verdict is ever requested or cached, so the opt-in has no effect".to_owned(),
            ));
        } else if resolved.validation_mode == ValidationMode::Local {
            warnings.push(SelectionIssue::new(
                "cached_verdict_local_mode",
                Some(ModuleId::A1),
                "cached-verdict opt-in is set with validation mode local: a1 does not verify in local mode, so no cached verdict can cover anything".to_owned(),
            ));
        } else {
            warnings.push(SelectionIssue::new(
                "cached_verdict_complement_only",
                Some(ModuleId::A1),
                "cached-verdict opt-in is set: a fresh signed verdict may cover an offline boot only within its TTL (24 h cap) and fresh verification stays pending; it is a complement, never a substitute, and needs the Fase 3 server to issue verdicts".to_owned(),
            ));
        }
    }
    // A2 delivery is Fase 3 in every mode; the queue is local
    // and in-process.
    if enabled(ModuleId::A2) {
        warnings.push(SelectionIssue::new(
            "a2_queue_local_no_delivery",
            Some(ModuleId::A2),
            format!(
                "a2 events queue locally in-process (validation mode {}): nothing is delivered until the Fase 3 server transport exists, and queued events do not survive the process closing",
                resolved.validation_mode.as_str()
            ),
        ));
    }
    if enabled(ModuleId::M4)
        && resolved.response_for(ModuleId::M4) == ModuleResponse::Close
        && enabled(ModuleId::A2)
    {
        warnings.push(SelectionIssue::new(
            "m4_close_a2_report_order",
            Some(ModuleId::M4),
            "m4 closes the app on capture and a2 is enabled: the a2 report is attempted before the wipe and close, bounded to 2 seconds, or not sent at all (queued events do not survive the close)".to_owned(),
        ));
    }
    // Guard-bound modules with a known-unbound guard (R6 is
    // the named candidate; the rule is the registry's).
    if context.guard_bound == Some(false) {
        for id in &resolved.enabled {
            if module_card(*id).requirements.requires_guard_bound {
                warnings.push(SelectionIssue::new(
                    "module_will_not_apply_without_guard",
                    Some(*id),
                    format!(
                        "module {} requires the signed guard.v1 manifest bound and this build does not bind it: {} records as not applied with that reason",
                        id.as_str(),
                        id.as_str()
                    ),
                ));
            }
        }
    }
    // Bloqueo 3 (multiproceso): declared secondary
    // processes are supported — one guard provider clone
    // per process, full decision in each (Maximum denies
    // in :vpn exactly like in the main process) — and the
    // honest costs are warned, never silent: verification
    // runs (and costs) per process, and the A2 queue is
    // per process. directBootAware is neutralized to
    // "false" in the guarded manifest and warned by name:
    // allowing pre-unlock startup would run app code
    // before the guard with only device-encrypted storage
    // (the guard's rewrap, placeholders and Keystore keys
    // are credential-encrypted), and a direct-boot guard
    // could only kill the process; neutralization is the
    // fail-closed equivalent, at the honest cost that a
    // component which genuinely needs pre-unlock work
    // does not get it from a protected build.
    if let Some(processes) = &context.declared_processes {
        if !processes.is_empty() {
            warnings.push(SelectionIssue::new(
                "multiprocess_guard_per_process",
                None,
                format!(
                    "the APK declares secondary processes ({}): supported with one guard provider per process and the full guard decision in each process (Maximum strictness included), at the cost of guard verification running per process and the a2 event queue living per process (queued events in one process are not visible to another)",
                    processes.join(", ")
                ),
            ));
        }
    }
    if context.direct_boot_aware == Some(true) {
        let components = context
            .direct_boot_components
            .as_ref()
            .filter(|components| !components.is_empty())
            .map_or_else(String::new, |components| {
                format!(" ({})", components.join(", "))
            });
        warnings.push(SelectionIssue::new(
            "direct_boot_aware_neutralized",
            None,
            format!(
                "the APK declares android:directBootAware=\"true\"{components}: the protector rewrites it to \"false\" in the protected manifest, because a component starting before the device is unlocked would run before the guard, when only device-encrypted storage is available and the guard's rewrap copies, native placeholders and Keystore keys live in credential-encrypted storage; those components will start after unlock instead of before it (library services bound on demand, such as ML Kit discovery or Room invalidation, work unchanged then), and an app that genuinely needs pre-unlock work does not get it from a protected build"
            ),
        ));
    }
    if resolved.enabled.is_empty() {
        warnings.push(SelectionIssue::new(
            "empty_selection",
            None,
            "no module is selected: the build applies no Fase 1 module protection (the base policy's own stages are separate); select modules or choose a preset".to_owned(),
        ));
    }
    (errors, warnings)
}

/// Whether a marked function name can ever match a method:
/// canonical `com.example.Class.method` or descriptor
/// `Lcom/example/Class;.method`, identifier segments only.
/// Wildcards, signatures, spaces and empty segments are
/// malformed and rejected at selection time instead of
/// surfacing as a silent not-found at transform time.
fn valid_function_name(name: &str) -> bool {
    let normalized = normalize_function_name(name);
    if normalized != name && !name.starts_with('L') {
        return false;
    }
    let segments: Vec<&str> = normalized.split('.').collect();
    segments.len() >= 2
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .next()
                    .is_some_and(|first| first.is_alphabetic() || first == '_' || first == '$')
                && segment
                    .chars()
                    .all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '$')
        })
}

/// Normalize a marked function name: accept both the
/// canonical `com.example.C.m` and the descriptor form
/// `Lcom/example/C;.m`. One rule for selection validation
/// and both transform-time checks (O3 exclusion and V1
/// planning), so the forms can never disagree.
pub(crate) fn normalize_function_name(marked: &str) -> String {
    let marked = marked.trim();
    if let Some((descriptor, name)) = marked.split_once(';') {
        let class_name = descriptor
            .strip_prefix('L')
            .unwrap_or(descriptor)
            .replace('/', ".");
        format!("{class_name}{name}")
    } else {
        marked.to_owned()
    }
}

fn sorted_unique(names: &[String]) -> Vec<String> {
    let mut sorted: Vec<String> = names
        .iter()
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .collect();
    sorted.sort();
    sorted.dedup();
    sorted
}

#[cfg(test)]
mod tests {
    use super::{
        default_response_for, module_card, module_version, preset_card, preset_modules,
        resolve_modules, A1Outcome, AssetSkipped, MethodSkipped, ModuleApplication, ModuleChoice,
        ModuleId, ModuleResponse, ModuleSelection, O3Outcome, O4Outcome, ProfileBase,
        TransformModuleOutcome, V1Outcome, ValidationMode, MODULE_REGISTRY, PRESET_BASES,
        PRESET_CARDS,
    };

    fn selection_with(choice: ModuleId, enabled: bool) -> ModuleSelection {
        let mut selection = ModuleSelection::default();
        selection
            .set(
                choice,
                ModuleChoice {
                    enabled,
                    response: None,
                },
            )
            .unwrap_or_else(|_| unreachable!());
        selection
    }

    #[test]
    fn registry_has_eighteen_modules_with_distinct_ids_and_cards() {
        assert_eq!(MODULE_REGISTRY.len(), 18);
        assert_eq!(ModuleId::ALL.len(), 18);
        let mut ids = std::collections::BTreeSet::new();
        for card in &MODULE_REGISTRY {
            assert!(ids.insert(card.id), "duplicate card {}", card.id);
            assert_ne!(card.name, "");
            assert_ne!(card.description, "");
            assert_ne!(card.limits, "", "card {} has no honest limits", card.id);
            assert_ne!(card.cost, "");
            assert_ne!(card.requires, "");
            assert_ne!(card.incompatible_with, "");
            assert_eq!(module_card(card.id).id, card.id);
        }
        for id in ModuleId::ALL {
            assert!(ids.contains(&id), "missing card for {id}");
            assert_eq!(id.as_str(), module_card(id).id.as_str());
            assert_eq!(
                id,
                id.as_str()
                    .parse::<ModuleId>()
                    .unwrap_or_else(|_| unreachable!())
            );
        }
        assert!("zz".parse::<ModuleId>().is_err());
    }

    #[test]
    fn presets_match_plan_section_2_2() {
        let standard = preset_modules(ProfileBase::Standard);
        assert_eq!(standard, [ModuleId::O1, ModuleId::O2].into_iter().collect());
        let hardened = preset_modules(ProfileBase::Hardened);
        assert_eq!(
            hardened,
            [
                ModuleId::O1,
                ModuleId::O2,
                ModuleId::R1,
                ModuleId::R2,
                ModuleId::R3,
                ModuleId::R6,
                ModuleId::M1,
                ModuleId::M4,
            ]
            .into_iter()
            .collect()
        );
        let maximum = preset_modules(ProfileBase::Maximum);
        assert!(hardened.is_subset(&maximum));
        assert!(maximum.contains(&ModuleId::M2));
        assert!(maximum.contains(&ModuleId::M3));
        assert!(maximum.contains(&ModuleId::O3));
        assert!(maximum.contains(&ModuleId::V1));
        assert!(
            !maximum.contains(&ModuleId::A1),
            "attestation stays off by default"
        );
        assert!(!maximum.contains(&ModuleId::A2));
        assert!(preset_modules(ProfileBase::Custom).is_empty());
    }

    #[test]
    fn explicit_choice_overrides_only_that_module_preset() {
        // Hardened without M4: the rest of the preset survives.
        let without_m4 = resolve_modules(
            ProfileBase::Hardened,
            &selection_with(ModuleId::M4, false),
            ValidationMode::Local,
        )
        .unwrap_or_else(|_| unreachable!());
        assert!(!without_m4.is_enabled(ModuleId::M4));
        assert!(without_m4.is_enabled(ModuleId::M1));
        assert!(without_m4.is_enabled(ModuleId::R1));
        // Custom with only R2 on: nothing else comes along.
        let custom = resolve_modules(
            ProfileBase::Custom,
            &selection_with(ModuleId::R2, true),
            ValidationMode::Local,
        )
        .unwrap_or_else(|_| unreachable!());
        assert_eq!(custom.enabled.len(), 1);
        assert!(custom.is_enabled(ModuleId::R2));
        // A duplicate choice is an error, not last-value-wins.
        let mut selection = selection_with(ModuleId::R2, true);
        assert!(selection
            .set(
                ModuleId::R2,
                ModuleChoice {
                    enabled: false,
                    response: None,
                },
            )
            .is_err());
    }

    #[test]
    fn responses_default_by_profile_and_maximum_forces_close() {
        // Hardened M4 warns (notify), per plan §2.2.
        let hardened = resolve_modules(
            ProfileBase::Hardened,
            &ModuleSelection::default(),
            ValidationMode::Local,
        )
        .unwrap_or_else(|_| unreachable!());
        assert_eq!(hardened.response_for(ModuleId::M4), ModuleResponse::Notify);
        assert_eq!(hardened.response_for(ModuleId::R1), ModuleResponse::Notify);
        assert_eq!(hardened.response_for(ModuleId::O1), ModuleResponse::LogOnly);
        // Maximum fixes every runtime-response module to close,
        // even an explicit softer choice.
        let mut selection = ModuleSelection::default();
        selection
            .set(
                ModuleId::M4,
                ModuleChoice {
                    enabled: true,
                    response: Some(ModuleResponse::Notify),
                },
            )
            .unwrap_or_else(|_| unreachable!());
        let maximum = resolve_modules(ProfileBase::Maximum, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(maximum.response_for(ModuleId::M4), ModuleResponse::Close);
        assert_eq!(maximum.response_for(ModuleId::R2), ModuleResponse::Close);
        assert_eq!(maximum.response_for(ModuleId::V1), ModuleResponse::LogOnly);
        // An explicit response under Standard is honoured.
        let mut selection = ModuleSelection::default();
        selection
            .set(
                ModuleId::R1,
                ModuleChoice {
                    enabled: true,
                    response: Some(ModuleResponse::Degrade),
                },
            )
            .unwrap_or_else(|_| unreachable!());
        let standard = resolve_modules(ProfileBase::Standard, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(standard.response_for(ModuleId::R1), ModuleResponse::Degrade);
        assert_eq!(
            default_response_for(ModuleId::A1, ProfileBase::Maximum),
            ModuleResponse::LogOnly
        );
    }

    #[test]
    fn o3_v1_overlap_is_rejected_with_the_function_named() {
        let selection = ModuleSelection {
            o3_functions: vec!["com.example.Lic.check".to_owned()],
            v1_functions: vec![
                "com.example.Other.run".to_owned(),
                "com.example.Lic.check".to_owned(),
            ],
            ..Default::default()
        };
        let Err(error) = resolve_modules(ProfileBase::Maximum, &selection, ValidationMode::Local)
        else {
            unreachable!()
        };
        assert!(
            error.to_string().contains("com.example.Lic.check"),
            "overlap must name the function: {error}"
        );
        assert!(error.to_string().contains("o3 and v1"));
        // Disjoint sets pass.
        let selection = ModuleSelection {
            o3_functions: vec!["com.example.Lic.check".to_owned()],
            v1_functions: vec!["com.example.Other.run".to_owned()],
            ..Default::default()
        };
        assert!(resolve_modules(ProfileBase::Maximum, &selection, ValidationMode::Local).is_ok());
    }

    #[test]
    fn validation_warnings_are_recorded_not_rejected() {
        // A1: internet warning.
        let a1 = resolve_modules(
            ProfileBase::Custom,
            &selection_with(ModuleId::A1, true),
            ValidationMode::Local,
        )
        .unwrap_or_else(|_| unreachable!());
        assert!(
            a1.warnings
                .iter()
                .any(|w| w.contains("a1 attestation needs internet")),
            "warnings: {:?}",
            a1.warnings
        );
        // Grupo 2: R4 configured close warns that root alone
        // never blocks.
        let mut selection = ModuleSelection::default();
        selection
            .set(
                ModuleId::R4,
                ModuleChoice {
                    enabled: true,
                    response: Some(ModuleResponse::Close),
                },
            )
            .unwrap_or_else(|_| unreachable!());
        let r4_close = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        assert!(
            r4_close
                .warnings
                .iter()
                .any(|w| w.contains("r4 is signal-only")),
            "warnings: {:?}",
            r4_close.warnings
        );
        // Maximum enables V1 with no marked functions: warned.
        let maximum = resolve_modules(
            ProfileBase::Maximum,
            &ModuleSelection::default(),
            ValidationMode::Local,
        )
        .unwrap_or_else(|_| unreachable!());
        assert!(
            maximum
                .warnings
                .iter()
                .any(|w| w.contains("v1 is enabled without marked critical functions")),
            "warnings: {:?}",
            maximum.warnings
        );
        // M4 close + A2: ordering warning.
        let mut selection = ModuleSelection::default();
        selection
            .set(
                ModuleId::A2,
                ModuleChoice {
                    enabled: true,
                    response: None,
                },
            )
            .unwrap_or_else(|_| unreachable!());
        let maximum_a2 = resolve_modules(ProfileBase::Maximum, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        assert!(
            maximum_a2
                .warnings
                .iter()
                .any(|w| w.contains("m4 closes the app on capture")),
            "warnings: {:?}",
            maximum_a2.warnings
        );
    }

    #[test]
    fn applied_modules_record_id_version_and_response_in_order() {
        let resolved = resolve_modules(
            ProfileBase::Standard,
            &ModuleSelection::default(),
            ValidationMode::Mixed,
        )
        .unwrap_or_else(|_| unreachable!());
        let applied = resolved.applied_modules();
        assert_eq!(applied.len(), 2);
        assert_eq!(applied[0].id, "o1");
        assert_eq!(applied[1].id, "o2");
        // O1 and O2 behaviour both landed in Grupo 1 (version 2).
        assert_eq!(applied[0].version, module_version(ModuleId::O1));
        assert_eq!(applied[0].version, 2);
        assert_eq!(applied[1].version, module_version(ModuleId::O2));
        assert_eq!(applied[1].version, 2);
        assert!(applied
            .iter()
            .all(|m| m.response == ModuleResponse::LogOnly));
        assert_eq!(resolved.validation_mode, ValidationMode::Mixed);
        // O3/V1 function sets are what the groups read.
        // Fase 2 Grupo 2: names must be real function names
        // (single-segment placeholders are malformed and
        // rejected); sorting/de-duplication is unchanged.
        let selection = ModuleSelection {
            o3_functions: vec![
                "com.example.B.b".to_owned(),
                "com.example.A.a".to_owned(),
                "com.example.A.a".to_owned(),
            ],
            v1_functions: vec!["com.example.C.c".to_owned()],
            ..Default::default()
        };
        let resolved = resolve_modules(ProfileBase::Maximum, &selection, ValidationMode::Online)
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(
            resolved.functions_for(ModuleId::O3),
            ["com.example.A.a", "com.example.B.b"]
        );
        assert_eq!(resolved.functions_for(ModuleId::V1), ["com.example.C.c"]);
        assert_eq!(resolved.functions_for(ModuleId::R1).len(), 0);
        assert!(resolved
            .functions_for(ModuleId::O3)
            .windows(2)
            .all(|w| w[0] < w[1]));
    }

    /// Grupo 1 (O1): the honest application record — O1 applies
    /// only when its layer ran with an available plan; anything
    /// else selected is recorded as not applied with its reason,
    /// never as applied.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn module_application_records_o1_and_o2_when_their_layers_ran() {
        let standard = resolve_modules(
            ProfileBase::Standard,
            &ModuleSelection::default(),
            ValidationMode::Local,
        )
        .unwrap_or_else(|_| unreachable!());
        // O1 + O2 selected, both layers ran: both applied at v2.
        let ran = TransformModuleOutcome {
            rename_ran: true,
            rename_disabled_reason: None,
            strings_ran: true,
            strings_disabled_reason: None,
            o3: O3Outcome::default(),
        };
        let application = ModuleApplication::from_selection_and_transform(&standard, &ran, true);
        assert_eq!(application.applied.len(), 2);
        assert_eq!(application.applied[0].id, "o1");
        assert_eq!(application.applied[0].version, 2);
        assert_eq!(application.applied[0].response, ModuleResponse::LogOnly);
        assert_eq!(application.applied[1].id, "o2");
        assert_eq!(application.applied[1].version, 2);
        assert_eq!(application.applied[1].response, ModuleResponse::LogOnly);
        assert_eq!(application.not_applied.len(), 0);
        // O1 selected, layer ran, but the plan was unavailable
        // (DEX without the decoder prerequisites): O1 not applied,
        // with the run's own reason; O2 still applied.
        let plan_missing = TransformModuleOutcome {
            strings_disabled_reason: Some(
                "DEX does not reference [C / String.<init>([C)V; no inline decoder is available"
                    .to_owned(),
            ),
            ..ran.clone()
        };
        let application =
            ModuleApplication::from_selection_and_transform(&standard, &plan_missing, true);
        assert_eq!(application.applied.len(), 1);
        assert_eq!(application.applied[0].id, "o2");
        assert!(
            application
                .not_applied
                .iter()
                .any(|entry| entry.id == ModuleId::O1
                    && entry.reason.contains("no inline decoder is available")),
            "not applied: {:?}",
            application.not_applied
        );
        // O1 selected, layer never ran: not applied with the
        // fallback reason (the run's reason when it has one is
        // used verbatim instead).
        let never_ran = TransformModuleOutcome {
            strings_ran: false,
            strings_disabled_reason: None,
            ..ran
        };
        let application =
            ModuleApplication::from_selection_and_transform(&standard, &never_ran, true);
        assert_eq!(application.applied.len(), 1);
        assert_eq!(application.applied[0].id, "o2");
        assert!(
            application
                .not_applied
                .iter()
                .any(|entry| entry.id == ModuleId::O1 && entry.reason.contains("did not run")),
            "not applied: {:?}",
            application.not_applied
        );
        // O2 selected, rename never ran with a reason: not
        // applied with the run's reason verbatim.
        let rename_off = TransformModuleOutcome {
            rename_ran: false,
            rename_disabled_reason: Some(
                "DEX renaming disabled: module o2 is not selected for this profile".to_owned(),
            ),
            strings_ran: true,
            strings_disabled_reason: None,
            o3: O3Outcome::default(),
        };
        let application =
            ModuleApplication::from_selection_and_transform(&standard, &rename_off, true);
        assert_eq!(application.applied.len(), 1);
        assert_eq!(application.applied[0].id, "o1");
        assert!(
            application
                .not_applied
                .iter()
                .any(|entry| entry.id == ModuleId::O2
                    && entry.reason.contains("module o2 is not selected")),
            "not applied: {:?}",
            application.not_applied
        );
        // O2 selected, rename never ran with no reason (no seed
        // provisioned): not applied with the fallback reason.
        let rename_no_reason = TransformModuleOutcome {
            rename_ran: false,
            rename_disabled_reason: None,
            strings_ran: true,
            strings_disabled_reason: None,
            o3: O3Outcome::default(),
        };
        let application =
            ModuleApplication::from_selection_and_transform(&standard, &rename_no_reason, true);
        assert_eq!(application.applied.len(), 1);
        assert!(
            application
                .not_applied
                .iter()
                .any(|entry| entry.id == ModuleId::O2
                    && entry.reason.contains("no diversity seed was provisioned")),
            "not applied: {:?}",
            application.not_applied
        );
        // Hardened selects R1/R2/R3/R6/M1/M4 too: R1/R2/R3
        // (Grupo 2), R6 (Grupo 1) and M1/M4 (Grupo 3) apply
        // when the guard is bound — the whole Hardened preset
        // applies, nothing lands in not_applied.
        let hardened = resolve_modules(
            ProfileBase::Hardened,
            &ModuleSelection::default(),
            ValidationMode::Local,
        )
        .unwrap_or_else(|_| unreachable!());
        let both_ran = TransformModuleOutcome {
            rename_ran: true,
            rename_disabled_reason: None,
            strings_ran: true,
            strings_disabled_reason: None,
            o3: O3Outcome::default(),
        };
        let application =
            ModuleApplication::from_selection_and_transform(&hardened, &both_ran, true);
        assert_eq!(
            application.applied.len(),
            8,
            "o1+o2+r1+r2+r3+r6+m1+m4: {application:?}"
        );
        assert_eq!(application.applied[2].id, "r1");
        assert_eq!(application.applied[2].version, 2);
        assert_eq!(application.applied[3].id, "r2");
        assert_eq!(application.applied[4].id, "r3");
        assert_eq!(application.applied[5].id, "r6");
        assert_eq!(application.applied[5].version, 2);
        assert_eq!(
            application.applied[5].response,
            ModuleResponse::Notify,
            "Hardened defaults R6 to notify"
        );
        assert_eq!(application.applied[6].id, "m1");
        assert_eq!(application.applied[6].version, 2);
        assert_eq!(
            application.applied[6].response,
            ModuleResponse::Notify,
            "Hardened defaults M1 to notify"
        );
        assert_eq!(application.applied[7].id, "m4");
        assert_eq!(application.applied[7].version, 2);
        assert_eq!(
            application.applied[7].response,
            ModuleResponse::Notify,
            "Hardened defaults M4 to notify (avisa y degrada)"
        );
        assert_eq!(
            application.not_applied.len(),
            hardened.enabled.len() - 8,
            "every other selected module is not applied: {application:?}"
        );
        assert!(
            application
                .not_applied
                .iter()
                .all(|entry| entry.reason.contains("not implemented yet")),
            "not applied: {:?}",
            application.not_applied
        );
        // R6 selected but the guard was not bound: not applied,
        // with the exact reason — never presented as applied.
        let application =
            ModuleApplication::from_selection_and_transform(&hardened, &both_ran, false);
        assert_eq!(application.applied.len(), 2, "only o1+o2: {application:?}");
        assert!(
            application
                .not_applied
                .iter()
                .any(|entry| entry.id == ModuleId::R6
                    && entry.reason.contains("integrity guard was not bound")),
            "not applied: {:?}",
            application.not_applied
        );
        // Maximum forces R6 to close.
        let maximum = resolve_modules(
            ProfileBase::Maximum,
            &ModuleSelection::default(),
            ValidationMode::Local,
        )
        .unwrap_or_else(|_| unreachable!());
        let application =
            ModuleApplication::from_selection_and_transform(&maximum, &both_ran, true);
        let r6 = application
            .applied
            .iter()
            .find(|entry| entry.id == "r6")
            .unwrap_or_else(|| unreachable!());
        assert_eq!(r6.version, 2);
        assert_eq!(r6.response, ModuleResponse::Close);
    }

    /// Grupo 3 (M1): the watchdog interval resolves from the
    /// selection, out-of-range values are rejected with the
    /// exact range, and an interval without M1 warns.
    #[test]
    fn watchdog_interval_resolves_validates_and_warns() {
        let mut selection = selection_with(ModuleId::M1, true);
        selection.watchdog_interval_seconds = Some(10);
        let resolved = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(resolved.watchdog_interval_seconds, 10);
        // Omitted: 0 = runtime default.
        let resolved = resolve_modules(
            ProfileBase::Hardened,
            &ModuleSelection::default(),
            ValidationMode::Local,
        )
        .unwrap_or_else(|_| unreachable!());
        assert_eq!(resolved.watchdog_interval_seconds, 0);
        // Out of range: rejected, naming the bounds. (0 in
        // the resolved selection is the documented "runtime
        // default" marker, not a configured interval.)
        let mut selection = selection_with(ModuleId::M1, true);
        selection.watchdog_interval_seconds = Some(301);
        let Err(error) = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Local)
        else {
            unreachable!()
        };
        assert!(error.to_string().contains("between 1 and 300"), "{error}");
        // Interval without M1: warned, not rejected.
        let selection = ModuleSelection {
            watchdog_interval_seconds: Some(10),
            ..Default::default()
        };
        let resolved = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        assert!(
            resolved
                .warnings
                .iter()
                .any(|w| w.contains("m1-interval-seconds is set but m1 is not enabled")),
            "warnings: {:?}",
            resolved.warnings
        );
    }

    /// Grupo 3 drive-by fix: R7 (Grupo 2) was missing from
    /// `module_version` and from the application derivation, so
    /// a build selecting R7 recorded it as not applied at
    /// version 1 — and since the runtime reads the applied
    /// list from guard.v1, the secure-window callbacks never
    /// registered. R7 selected + guard bound must record
    /// applied at version 2, like R1–R6.
    #[test]
    fn region_interval_resolves_validates_and_warns() {
        // Grupo 3 (M2): interval resolves, out-of-range
        // rejected with the exact range, M2 without M1 warns
        // (use-point fallback), interval without M2 warns.
        let mut selection = selection_with(ModuleId::M2, true);
        selection.region_interval_seconds = Some(30);
        let resolved = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(resolved.region_interval_seconds, 30);
        assert!(resolved
            .warnings
            .iter()
            .any(|warning| warning.contains("m2 is enabled without m1")));
        let mut selection = selection_with(ModuleId::M2, true);
        selection.region_interval_seconds = Some(3601);
        let error = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Local)
            .err()
            .unwrap_or_else(|| unreachable!());
        assert!(format!("{error}").contains("m2-interval-seconds must be between 1 and 3600"));
    }

    #[test]
    fn m3_selected_records_applied_v2_even_without_guard() {
        // Grupo 3 (M3): zeroization is unconditional in the
        // runtime, so the honest record is applied on
        // selection alone — no guard binding required.
        let selection = selection_with(ModuleId::M3, true);
        let resolved = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        let application = ModuleApplication::from_selection_and_transform(
            &resolved,
            &TransformModuleOutcome::default(),
            false,
        );
        assert_eq!(application.applied.len(), 1);
        assert_eq!(application.applied[0].id, "m3");
        assert_eq!(application.applied[0].version, 2);
        assert_eq!(application.not_applied.len(), 0);
    }

    #[test]
    fn r7_selected_with_guard_bound_records_applied_v2() {
        let selection = selection_with(ModuleId::R7, true);
        let resolved = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        let application = ModuleApplication::from_selection_and_transform(
            &resolved,
            &TransformModuleOutcome::default(),
            true,
        );
        assert_eq!(application.applied.len(), 1, "{application:?}");
        assert_eq!(application.applied[0].id, "r7");
        assert_eq!(application.applied[0].version, 2);
        assert_eq!(application.not_applied.len(), 0);
        assert_eq!(module_version(ModuleId::R7), 2);
    }

    /// Grupo 4 (O4): applied only when an asset was actually
    /// sealed; the per-asset record (encrypted + skipped with
    /// reasons) rides the application, and a selection that
    /// sealed nothing records not applied with its reason.
    #[test]
    fn o3_records_applied_only_when_a_method_was_obfuscated() {
        let mut selection = selection_with(ModuleId::O3, true);
        selection.o3_functions = vec!["com.example.Lic.check".into()];
        let resolved = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        let base = TransformModuleOutcome {
            rename_ran: false,
            rename_disabled_reason: None,
            strings_ran: false,
            strings_disabled_reason: None,
            o3: O3Outcome::default(),
        };
        // Nothing obfuscated: not applied, exact reason kept.
        let refused = TransformModuleOutcome {
            o3: O3Outcome {
                mode: Some("marked_only".into()),
                not_applied_reason: Some(
                    "no marked o3 function could be obfuscated (1 refused, 0 not found; see the o3 record)"
                        .into(),
                ),
                ..O3Outcome::default()
            },
            ..base.clone()
        };
        let application =
            ModuleApplication::from_selection_and_transform(&resolved, &refused, true);
        assert_eq!(application.applied, []);
        assert_eq!(application.not_applied.len(), 1);
        assert_eq!(application.not_applied[0].id, ModuleId::O3);
        assert!(application.not_applied[0].reason.contains("no marked"));
        // A flattened marked method: applied at v2, record kept.
        let done = TransformModuleOutcome {
            o3: O3Outcome {
                mode: Some("marked_only".into()),
                flattened: vec!["com.example.Lic.check".into()],
                opaque_predicates: 1,
                ..O3Outcome::default()
            },
            ..base
        };
        let application = ModuleApplication::from_selection_and_transform(&resolved, &done, true);
        assert_eq!(application.applied.len(), 1);
        assert_eq!(application.applied[0].id, "o3");
        assert_eq!(application.applied[0].version, 2);
        assert_eq!(application.o3.flattened, ["com.example.Lic.check"]);
        assert_eq!(application.o3.opaque_predicates, 1);
    }

    #[test]
    fn o4_records_applied_only_when_an_asset_was_sealed() {
        let resolved = resolve_modules(
            ProfileBase::Custom,
            &selection_with(ModuleId::O4, true),
            ValidationMode::Local,
        )
        .unwrap_or_else(|_| unreachable!());
        assert_eq!(module_version(ModuleId::O4), 2);
        let outcome = O4Outcome {
            encrypted: vec!["assets/data.bin".into()],
            skipped: vec![AssetSkipped {
                path: "resources.arsc".into(),
                reason: "Android reads resources.arsc directly".into(),
            }],
            not_applied_reason: None,
        };
        let application = ModuleApplication::from_selection_transform_and_assets(
            &resolved,
            &TransformModuleOutcome::default(),
            true,
            outcome,
        );
        assert_eq!(application.applied.len(), 1);
        assert_eq!(application.applied[0].id, "o4");
        assert_eq!(application.applied[0].version, 2);
        assert_eq!(application.o4.encrypted, ["assets/data.bin"]);
        assert_eq!(application.o4.skipped[0].path, "resources.arsc");
        // Nothing sealed: not applied, exact reason, never faked.
        let empty = O4Outcome {
            encrypted: Vec::new(),
            skipped: Vec::new(),
            not_applied_reason: Some(
                "module o4 is selected but the APK has no assets/ files to encrypt".into(),
            ),
        };
        let application = ModuleApplication::from_selection_transform_and_assets(
            &resolved,
            &TransformModuleOutcome::default(),
            true,
            empty,
        );
        assert_eq!(application.applied, []);
        assert_eq!(application.not_applied.len(), 1);
        assert_eq!(application.not_applied[0].id, ModuleId::O4);
        assert!(application.not_applied[0]
            .reason
            .contains("no assets/ files"));
        // No preset enables O4: it is opt-in only.
        for base in [
            ProfileBase::Standard,
            ProfileBase::Hardened,
            ProfileBase::Maximum,
        ] {
            assert!(!preset_modules(base).contains(&ModuleId::O4));
        }
    }

    /// Grupo 4 (O4): asset-list validation — reserved and
    /// Android-read paths rejected with the path named, a
    /// path in both lists rejected, lists without O4 warned.
    #[test]
    fn o4_asset_lists_are_validated_with_exact_reasons() {
        let bad = ModuleSelection {
            o4_assets: vec!["resources.arsc".into()],
            ..selection_with(ModuleId::O4, true)
        };
        let error = resolve_modules(ProfileBase::Custom, &bad, ValidationMode::Local)
            .err()
            .unwrap_or_else(|| unreachable!());
        assert!(error.to_string().contains("resources.arsc"), "{error}");
        let reserved = ModuleSelection {
            o4_assets: vec!["assets/nexora-shield/packed/classes.dat".into()],
            ..selection_with(ModuleId::O4, true)
        };
        assert!(resolve_modules(ProfileBase::Custom, &reserved, ValidationMode::Local).is_err());
        let both = ModuleSelection {
            o4_assets: vec!["assets/a.bin".into()],
            o4_exclude: vec!["assets/a.bin".into()],
            ..selection_with(ModuleId::O4, true)
        };
        let error = resolve_modules(ProfileBase::Custom, &both, ValidationMode::Local)
            .err()
            .unwrap_or_else(|| unreachable!());
        assert!(error.to_string().contains("both o4-assets and o4-exclude"));
        let orphan = ModuleSelection {
            o4_assets: vec!["assets/a.bin".into()],
            ..Default::default()
        };
        let resolved = resolve_modules(ProfileBase::Custom, &orphan, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        assert!(resolved
            .warnings
            .iter()
            .any(|w| w.contains("o4 is not enabled")));
        // Sorted + de-duplicated like the function lists.
        let listed = ModuleSelection {
            o4_assets: vec![
                "assets/b.bin".into(),
                "assets/a.bin".into(),
                "assets/a.bin".into(),
            ],
            ..selection_with(ModuleId::O4, true)
        };
        let resolved = resolve_modules(ProfileBase::Custom, &listed, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(resolved.o4_assets, ["assets/a.bin", "assets/b.bin"]);
    }

    #[test]
    fn v1_records_applied_only_when_a_marked_function_virtualized() {
        // Grupo 5: version 2, applied exactly when the
        // outcome carries a virtualized marked function;
        // refused/not-found and the legacy auto count never
        // apply it.
        assert_eq!(module_version(ModuleId::V1), 2);
        let mut selection = selection_with(ModuleId::V1, true);
        selection.v1_functions = vec!["com.example.Lic.check".to_owned()];
        let resolved = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        let applied = ModuleApplication::from_selection_transform_assets_and_v1(
            &resolved,
            &TransformModuleOutcome::default(),
            true,
            O4Outcome::default(),
            V1Outcome {
                mode: Some("marked_only".to_owned()),
                virtualized: vec!["com.example.Lic.check".to_owned()],
                vm_bytecode_bytes: 9,
                ..V1Outcome::default()
            },
        );
        assert!(
            applied
                .applied
                .iter()
                .any(|module| module.id == "v1" && module.version == 2),
            "{applied:?}"
        );
        let refused = ModuleApplication::from_selection_transform_assets_and_v1(
            &resolved,
            &TransformModuleOutcome::default(),
            true,
            O4Outcome::default(),
            V1Outcome {
                mode: Some("marked_only".to_owned()),
                refused: vec![MethodSkipped {
                    function: "com.example.Lic.check".to_owned(),
                    reason: "marked function is not virtualizable".to_owned(),
                }],
                legacy_virtualized: 3,
                not_applied_reason: Some("v1 virtualized no marked function".to_owned()),
                ..V1Outcome::default()
            },
        );
        assert!(
            refused.applied.iter().all(|module| module.id != "v1"),
            "{refused:?}"
        );
        assert!(
            refused.not_applied.iter().any(|module| {
                module.id == ModuleId::V1 && module.reason == "v1 virtualized no marked function"
            }),
            "{refused:?}"
        );
        // The O3/V1 overlap is rejected on normalized
        // names: descriptor form cannot bypass canonical.
        let mut overlap = selection_with(ModuleId::O3, true);
        overlap
            .set(
                ModuleId::V1,
                ModuleChoice {
                    enabled: true,
                    response: None,
                },
            )
            .unwrap_or_else(|_| unreachable!());
        overlap.o3_functions = vec!["Lcom/example/Lic;.check".to_owned()];
        overlap.v1_functions = vec!["com.example.Lic.check".to_owned()];
        assert!(
            resolve_modules(ProfileBase::Custom, &overlap, ValidationMode::Local).is_err(),
            "normalized o3/v1 overlap must reject"
        );
    }

    /// Grupo 6 (A1): applied v2 only when selected in
    /// mixed/online mode with a configured Cloud project
    /// number, the attestation control wired and the guard
    /// bound; local mode and a missing project number record
    /// not applied with the exact reason (the number is never
    /// invented). A1 is in no preset.
    #[test]
    #[allow(clippy::too_many_lines)] // one derivation matrix, kept together
    fn a1_applies_only_with_mode_project_control_and_guard() {
        assert_eq!(module_version(ModuleId::A1), 2);
        for base in [
            ProfileBase::Standard,
            ProfileBase::Hardened,
            ProfileBase::Maximum,
            ProfileBase::Custom,
        ] {
            assert!(
                !preset_modules(base).contains(&ModuleId::A1),
                "a1 stays off by default in {base:?}"
            );
        }
        let derive = |mode: ValidationMode, a1: A1Outcome, guard_bound: bool| {
            let resolved = resolve_modules(
                ProfileBase::Custom,
                &selection_with(ModuleId::A1, true),
                mode,
            )
            .unwrap_or_else(|_| unreachable!());
            ModuleApplication::from_selection_transform_assets_v1_and_a1(
                &resolved,
                &TransformModuleOutcome::default(),
                guard_bound,
                O4Outcome::default(),
                V1Outcome::default(),
                a1,
            )
        };
        let wired = A1Outcome {
            validation_mode: "mixed".to_owned(),
            cloud_project_configured: true,
            attestation_control_enabled: true,
            ..A1Outcome::default()
        };
        let applied = derive(ValidationMode::Mixed, wired.clone(), true);
        assert!(
            applied
                .applied
                .iter()
                .any(|module| module.id == "a1" && module.version == 2),
            "{applied:?}"
        );
        assert_eq!(applied.a1.validation_mode, "mixed");
        // No Cloud project number: not applied, exact reason.
        let no_project = derive(
            ValidationMode::Mixed,
            A1Outcome {
                cloud_project_configured: false,
                ..wired.clone()
            },
            true,
        );
        assert!(no_project.applied.iter().all(|module| module.id != "a1"));
        assert!(
            no_project.not_applied.iter().any(|module| {
                module.id == ModuleId::A1
                    && module
                        .reason
                        .contains("no Google Cloud project number is configured")
            }),
            "{no_project:?}"
        );
        assert!(no_project
            .a1
            .not_applied_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("never invented")));
        // Local mode: no transport, not applied.
        let local = derive(
            ValidationMode::Local,
            A1Outcome {
                validation_mode: "local".to_owned(),
                ..wired.clone()
            },
            true,
        );
        assert!(
            local.not_applied.iter().any(|module| {
                module.id == ModuleId::A1 && module.reason.contains("validation mode local")
            }),
            "{local:?}"
        );
        // Control refused / guard unbound: exact reasons.
        let refused = derive(
            ValidationMode::Online,
            A1Outcome {
                attestation_control_enabled: false,
                ..wired.clone()
            },
            true,
        );
        assert!(
            refused.not_applied.iter().any(|module| {
                module.id == ModuleId::A1 && module.reason.contains("attestation control is off")
            }),
            "{refused:?}"
        );
        let unbound = derive(ValidationMode::Mixed, wired, false);
        assert!(
            unbound.not_applied.iter().any(|module| {
                module.id == ModuleId::A1 && module.reason.contains("guard was not bound")
            }),
            "{unbound:?}"
        );
        // Mode warnings name the consequence.
        let online = resolve_modules(
            ProfileBase::Custom,
            &selection_with(ModuleId::A1, true),
            ValidationMode::Online,
        )
        .unwrap_or_else(|_| unreachable!());
        assert!(
            online
                .warnings
                .iter()
                .any(|warning| warning.contains("will not start")),
            "{:?}",
            online.warnings
        );
    }

    /// Grupo 6 (A2): applied v2 when selected with the guard
    /// bound (queueing is the Fase 1 behaviour; delivery is
    /// the Fase 3 hook), not applied with the exact reason
    /// without it, and off in every preset.
    #[test]
    fn a2_applies_when_selected_with_guard_bound() {
        assert_eq!(module_version(ModuleId::A2), 2);
        for base in [
            ProfileBase::Standard,
            ProfileBase::Hardened,
            ProfileBase::Maximum,
            ProfileBase::Custom,
        ] {
            assert!(
                !preset_modules(base).contains(&ModuleId::A2),
                "a2 stays off by default in {base:?}"
            );
        }
        let resolved = resolve_modules(
            ProfileBase::Custom,
            &selection_with(ModuleId::A2, true),
            ValidationMode::Local,
        )
        .unwrap_or_else(|_| unreachable!());
        let applied = ModuleApplication::from_selection_and_transform(
            &resolved,
            &TransformModuleOutcome::default(),
            true,
        );
        assert!(
            applied
                .applied
                .iter()
                .any(|module| module.id == "a2" && module.version == 2),
            "{applied:?}"
        );
        assert_eq!(applied.a2.queue_cap, 128);
        assert_eq!(applied.a2.report_before_close_timeout_seconds, 2);
        let unbound = ModuleApplication::from_selection_and_transform(
            &resolved,
            &TransformModuleOutcome::default(),
            false,
        );
        assert!(unbound.applied.iter().all(|module| module.id != "a2"));
        assert!(
            unbound.not_applied.iter().any(|module| {
                module.id == ModuleId::A2 && module.reason.contains("guard was not bound")
            }),
            "{unbound:?}"
        );
    }
    /// Fase 2 Grupo 1: every card is complete and structured —
    /// no empty field, limits on all 18, and the machine-readable
    /// fields agree with the implementation they describe.
    #[test]
    fn cards_are_complete_structured_and_consistent() {
        for card in &MODULE_REGISTRY {
            assert_ne!(card.cost, "", "{}", card.id);
            assert_ne!(card.requires, "", "{}", card.id);
            assert_ne!(card.incompatible_with, "", "{}", card.id);
            assert!(
                !card.allowed_responses.is_empty(),
                "{} offers no response",
                card.id
            );
            // Configurable <=> the client may offer all four.
            assert_eq!(
                card.response_configurable,
                card.allowed_responses.len() == 4,
                "{}",
                card.id
            );
            if !card.response_configurable {
                assert_eq!(card.allowed_responses, [ModuleResponse::LogOnly]);
            }
            // Signal-only is exactly R4/R5 (permanent rule).
            assert_eq!(
                card.signal_only,
                matches!(card.id, ModuleId::R4 | ModuleId::R5),
                "{}",
                card.id
            );
            // Incompatibility is symmetric and only O3/V1.
            for other in card.incompatible_module_ids {
                assert!(module_card(*other)
                    .incompatible_module_ids
                    .contains(&card.id));
            }
            assert_eq!(
                !card.incompatible_module_ids.is_empty(),
                matches!(card.id, ModuleId::O3 | ModuleId::V1),
                "{}",
                card.id
            );
            // Interval contract matches the profile key list.
            if let Some(interval) = card.requirements.interval {
                assert!(card
                    .requirements
                    .profile_keys
                    .contains(&interval.profile_key));
                assert!(interval.min_seconds <= interval.default_seconds);
                assert!(interval.default_seconds <= interval.max_seconds);
            }
        }
        // The exact structured contracts Fase 3/4 validate with.
        let o4 = module_card(ModuleId::O4).requirements;
        assert_eq!(o4.min_sdk, Some(28));
        assert_eq!(o4.max_asset_bytes, Some(1024 * 1024));
        assert!(o4.no_native_libraries);
        assert!(o4.direct_asset_manager_open_only);
        assert!(o4.requires_data_protection);
        let v1 = module_card(ModuleId::V1).requirements;
        assert!(v1.function_list_required);
        assert_eq!(v1.vm_max_registers, Some(128));
        assert_eq!(v1.vm_max_instructions, Some(4096));
        assert_eq!(v1.vm_max_int_parameters, Some(16));
        let a1 = module_card(ModuleId::A1).requirements;
        assert!(a1.requires_cloud_project_number);
        assert!(a1.requires_internet);
        assert!(a1.requires_server_transport);
        assert_eq!(
            a1.validation_modes,
            [ValidationMode::Mixed, ValidationMode::Online]
        );
        let m1 = module_card(ModuleId::M1)
            .requirements
            .interval
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            (m1.default_seconds, m1.min_seconds, m1.max_seconds),
            (5, 1, 300)
        );
        let m2 = module_card(ModuleId::M2)
            .requirements
            .interval
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            (m2.default_seconds, m2.min_seconds, m2.max_seconds),
            (15, 1, 3600)
        );
        // Guard-bound requirement matches the application record:
        // R1-R7/M1/M2/M4/A1/A2 need the signed manifest, M3 and
        // the transform modules do not.
        for id in ModuleId::ALL {
            assert_eq!(
                module_card(id).requirements.requires_guard_bound,
                matches!(
                    id,
                    ModuleId::R1
                        | ModuleId::R2
                        | ModuleId::R3
                        | ModuleId::R4
                        | ModuleId::R5
                        | ModuleId::R6
                        | ModuleId::R7
                        | ModuleId::M1
                        | ModuleId::M2
                        | ModuleId::M4
                        | ModuleId::A1
                        | ModuleId::A2
                ),
                "{id}"
            );
        }
    }

    /// Fase 2 Grupo 1: the key honest limits of Fase 1 are
    /// asserted on the cards, so no edit can quietly drop them
    /// and let a card promise what the implementation does not do.
    #[test]
    fn cards_state_the_key_honest_limits() {
        let limits = |id: ModuleId| module_card(id).limits;
        // O1 is obfuscation, not encryption, with no decrypt cache.
        assert!(limits(ModuleId::O1).contains("No es cifrado"));
        assert!(limits(ModuleId::O1).contains("No hay caché de descifrado"));
        // R7 prevents screenshots/overlay touches, detects nothing.
        assert!(limits(ModuleId::R7).contains("no detecta overlays"));
        assert!(limits(ModuleId::R7).contains("Previene, no detecta"));
        // V1: pure int->int only; a typical license function is
        // not virtualizable yet.
        assert!(limits(ModuleId::V1).contains("NO es virtualizable aún"));
        assert!(limits(ModuleId::V1).contains("licencia"));
        assert!(limits(ModuleId::V1).contains("puros de enteros"));
        // A1: no Cloud project number = not applied, never
        // invented; the server transport is Fase 3.
        assert!(limits(ModuleId::A1).contains("nunca se inventa"));
        assert!(limits(ModuleId::A1).contains("Fase 3"));
        // A2: in-process queue, does not survive process death.
        assert!(limits(ModuleId::A2).contains("no sobrevive al cierre"));
        // R4/R5: signal alone never blocks.
        assert!(limits(ModuleId::R4).contains("nunca bloquea sola"));
        assert!(limits(ModuleId::R5).contains("nunca bloquea sola"));
        // M2: blind to patching before the first pass.
        assert!(limits(ModuleId::M2).contains("anterior a la primera pasada"));
        // R2/Maximum: frida-server presence alone denies.
        assert!(limits(ModuleId::R2).contains("frida-server"));
        // Root total: cost/time, never absolute prevention.
        assert!(limits(ModuleId::M1).contains("root total"));
        assert!(limits(ModuleId::M4).contains("root total"));
        let maximum = preset_card(ProfileBase::Maximum);
        assert!(maximum
            .warnings
            .iter()
            .any(|w| w.contains("frida-server") && w.contains("deniega el arranque")));
        assert!(maximum
            .warnings
            .iter()
            .any(|w| w.contains("root total") && w.contains("no hay prevención absoluta")));
    }

    /// Fase 2 Grupo 1: preset cards derive their module list
    /// and default responses from `preset_modules` /
    /// `default_response_for` — one source of truth, pinned here.
    #[test]
    fn preset_cards_derive_from_preset_modules_and_defaults() {
        assert_eq!(PRESET_CARDS.len(), 4);
        for (card, base) in PRESET_CARDS.iter().zip(PRESET_BASES) {
            assert_eq!(card.base, base);
            assert_eq!(preset_card(base).base, base);
            assert_eq!(card.modules(), preset_modules(base));
            assert_ne!(card.name, "");
            assert_ne!(card.description, "");
            assert_ne!(card.audience, "");
            assert_ne!(card.response_summary, "");
            assert!(!card.warnings.is_empty(), "{}", card.name);
            assert!(card.warnings.iter().all(|w| !w.is_empty()));
            // Attestation off by default in every preset.
            assert!(!card.attestation_on_by_default(), "{}", card.name);
            assert!(!card.modules().contains(&ModuleId::A1));
            assert!(!card.modules().contains(&ModuleId::A2));
            for id in ModuleId::ALL {
                assert_eq!(card.default_response(id), default_response_for(id, base));
            }
        }
        // Product facts the cards state, checked against code.
        assert_eq!(preset_card(ProfileBase::Standard).min_sdk, 24);
        assert_eq!(preset_card(ProfileBase::Hardened).min_sdk, 26);
        assert_eq!(preset_card(ProfileBase::Maximum).min_sdk, 26);
        assert_eq!(preset_card(ProfileBase::Custom).min_sdk, 24);
        assert!(preset_card(ProfileBase::Custom).modules().is_empty());
        // Maximum fixes close for every runtime-family module it
        // includes; Hardened answers notify.
        for id in preset_modules(ProfileBase::Maximum) {
            if id.is_runtime_response_module() {
                assert_eq!(
                    preset_card(ProfileBase::Maximum).default_response(id),
                    ModuleResponse::Close,
                    "{id}"
                );
            }
        }
        for id in preset_modules(ProfileBase::Hardened) {
            if id.is_runtime_response_module() {
                assert_eq!(
                    preset_card(ProfileBase::Hardened).default_response(id),
                    ModuleResponse::Notify,
                    "{id}"
                );
            }
        }
    }

    /// Fase 2 Grupo 1: `response_configurable` is exactly the set
    /// whose recorded response runtime code reads (R1-R7, M1,
    /// M2, M4). M3's recorded default is the one inert
    /// exception, asserted so it stays visible.
    #[test]
    fn response_configurable_matches_what_the_runtime_reads() {
        for id in ModuleId::ALL {
            assert_eq!(
                module_card(id).response_configurable,
                matches!(
                    id,
                    ModuleId::R1
                        | ModuleId::R2
                        | ModuleId::R3
                        | ModuleId::R4
                        | ModuleId::R5
                        | ModuleId::R6
                        | ModuleId::R7
                        | ModuleId::M1
                        | ModuleId::M2
                        | ModuleId::M4
                ),
                "{id}"
            );
            for base in PRESET_BASES {
                let default = default_response_for(id, base);
                if module_card(id).response_configurable {
                    assert!(
                        module_card(id).allowed_responses.contains(&default),
                        "{id} default under {} not allowed",
                        base.as_str()
                    );
                } else if id == ModuleId::M3 {
                    // Recorded by the runtime-family rule, inert:
                    // notify by default, close under Maximum.
                    assert_eq!(
                        default,
                        if base == ProfileBase::Maximum {
                            ModuleResponse::Close
                        } else {
                            ModuleResponse::Notify
                        }
                    );
                } else {
                    assert_eq!(default, ModuleResponse::LogOnly, "{id}");
                }
            }
        }
    }

    /// Fase 2 Grupo 1: configuring a response the runtime never
    /// reads warns instead of looking effective.
    #[test]
    fn inert_configured_response_warns() {
        let mut selection = ModuleSelection::default();
        selection
            .set(
                ModuleId::O1,
                ModuleChoice {
                    enabled: true,
                    response: Some(ModuleResponse::Close),
                },
            )
            .unwrap_or_else(|_| unreachable!());
        let resolved = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        assert!(
            resolved
                .warnings
                .iter()
                .any(|w| w.contains("module o1") && w.contains("no runtime effect")),
            "warnings: {:?}",
            resolved.warnings
        );
        // A configurable module's response does not warn.
        let mut selection = ModuleSelection::default();
        selection
            .set(
                ModuleId::R1,
                ModuleChoice {
                    enabled: true,
                    response: Some(ModuleResponse::Close),
                },
            )
            .unwrap_or_else(|_| unreachable!());
        let resolved = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        assert!(
            !resolved
                .warnings
                .iter()
                .any(|w| w.contains("no runtime effect")),
            "warnings: {:?}",
            resolved.warnings
        );
        // M3 names its exact reason.
        let mut selection = ModuleSelection::default();
        selection
            .set(
                ModuleId::M3,
                ModuleChoice {
                    enabled: true,
                    response: Some(ModuleResponse::Notify),
                },
            )
            .unwrap_or_else(|_| unreachable!());
        let resolved = resolve_modules(ProfileBase::Custom, &selection, ValidationMode::Local)
            .unwrap_or_else(|_| unreachable!());
        assert!(
            resolved
                .warnings
                .iter()
                .any(|w| w.contains("module m3") && w.contains("zeroization is unconditional")),
            "warnings: {:?}",
            resolved.warnings
        );
    }
}
