//! User-supplied protection profiles (round 8, `UNIVERSAL-PLAN.md` §R5).
//!
//! A profile is a small YAML document with three top-level keys:
//!
//! ```yaml
//! profile: hardened
//! validation: mixed
//! protections:
//!   rename: true
//!   vm: false
//! modules:
//!   o1: true
//!   m4: notify
//!   o3-functions: com.example.Lic.check
//! ```
//!
//! `profile` is the optional base (`standard`, `hardened`, `maximum` or
//! `custom`; omitted means `standard`). Each entry under `protections` is
//! one protection the user asks for in plain words; an omitted entry keeps
//! the base default. The profile resolves to the existing
//! [`EffectiveProductionPolicy`] plus the two DEX-transform selections
//! (`rename`, `control-flow`) that no production control covers: they
//! travel on the `DexSelectorPolicy` the CLI sets from the resolved
//! profile, and the transform records the exact reason when a layer is
//! off instead of refusing the profile.
//!
//! Round 11 Fase 1 adds two more top-level keys, parsed by the same
//! strict parser (no YAML crate is in `Cargo.lock`, so only the
//! documented shape is accepted):
//!
//! * `validation` — the validation mode (`local`, `mixed` or `online`;
//!   omitted means `local`, the current behaviour). Recorded in
//!   `guard.v1`; in Fase 1 there is no server, so `mixed`/`online`
//!   only record the mode and the client hooks.
//! * `modules:` — one entry per Fase 1 module (`o1`..`a2`). The
//!   value is `true` / `false`, or a response word (`close`,
//!   `degrade`, `notify`, `log-only`) which enables the module with
//!   that response. An omitted module keeps its preset default
//!   (see `shield-core::modules::preset_modules`). `o3-functions`
//!   and `v1-functions` take comma-separated function names;
//!   `m1-interval-seconds` takes the M1 watchdog interval
//!   (1–300, default 5).
//!
//! Only a strict subset of YAML is accepted on purpose: the workspace builds
//! offline with `--locked` and no YAML crate is in `Cargo.lock`, so the
//! parser below accepts exactly the shape above (two-space block mappings,
//! `true`/`false` scalars, `#` comments, quoted strings for the base name)
//! and rejects anything else with an exact error instead of guessing.

use crate::{
    modules::{resolve_modules, ModuleChoice, ModuleSelection, ResolvedModuleSelection},
    CoreError, EffectiveProductionPolicy, ProductionControl, ProductionOverrides,
    ProtectionProfile, Result, ValidationMode,
};

/// Base profile a user profile starts from.
///
/// `Custom` means no named base: every protection is chosen explicitly and
/// anything omitted stays off (except the integrity guard, which the
/// effective policy requires in every profile).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub enum ProfileBase {
    #[default]
    Standard,
    Hardened,
    Maximum,
    Custom,
}

impl ProfileBase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Hardened => "hardened",
            Self::Maximum => "maximum",
            Self::Custom => "custom",
        }
    }
}

impl core::fmt::Display for ProfileBase {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A user-supplied protection profile, as parsed from YAML.
///
/// Every option is `None` when omitted, which means "keep the base default".
/// The plain-language meaning of each option:
///
/// * `rename` — rename DEX classes, methods and fields so names no longer
///   reveal what the code does.
/// * `control-flow` — rewrite method control flow so the shape of the code
///   is harder to follow.
/// * `strings` — encode string literals so readable text is not visible in
///   the DEX. Honest obfuscation, not encryption (option B): the literals
///   are XOR-encoded with a public per-string byte and rebuilt at use;
///   anyone reading the DEX can undo it.
/// * `packer` — hide the DEX inside the APK (pack it) so it is not directly
///   readable.
/// * `vm` — the legacy VM control: run the auto-eligible
///   pure-integer methods inside the Shield virtual machine
///   instead of as plain DEX. Grupo 5 (V1): this is NOT
///   module V1 and does not select it. Module V1
///   (`modules: { v1: true }` + `v1-functions`) virtualizes
///   exactly the marked eligible functions and suppresses
///   the legacy auto-eligible selection; without marked
///   functions V1 virtualizes nothing and records not
///   applied with a warning, whatever `vm` says.
/// * `guard` — check the APK integrity at runtime; the app refuses to run
///   tampered code.
/// * `rasp` — runtime application self-protection: detect root, hooks,
///   debuggers and tampering while the app runs.
/// * `diversity` — make each build different so one cracked build does not
///   crack all builds.
/// * `attestation` — the legacy attestation control: ask a remote
///   attestation service to confirm the device and app are genuine
///   before sensitive work runs. Grupo 6 (A1), corrected in Fase 3
///   Grupo 3: selecting module `a1` binds the Play Integrity
///   install wiring (see
///   `ResolvedModuleSelection::attestation_wiring_enabled`) but
///   does NOT turn this legacy control on — its build-time
///   provider gate made every A1-selected run fail with no APK,
///   contradicting the Fase 2 contract (A1 without a Cloud
///   project number records not-applied and the build ships).
///   Explicit `attestation: false` refuses the wiring (A1
///   records not applied with that reason); explicit
///   `attestation: true` runs the legacy stage and binds the
///   wiring without selecting A1, exactly as `vm` does not
///   select V1.
/// * `require-hardware-keystore` — round 10 phase B: the first boot
///   refuses fail-closed when the device cannot provide hardware
///   Keystore (TEE or `StrongBox`). Omitted means the base default
///   (`Hardened`/`Maximum` require hardware, `Standard`/`Custom`
///   degrade with evidence).
/// * `modules` — round 11 Fase 1: explicit per-module choices; an
///   omitted module keeps its preset default (see
///   `shield-core::modules::preset_modules`).
/// * `validation_mode` — round 11 Fase 1: the validation mode
///   (`local` by default); recorded in `guard.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct UserProfile {
    pub base: ProfileBase,
    pub rename: Option<bool>,
    pub control_flow: Option<bool>,
    pub strings: Option<bool>,
    pub packer: Option<bool>,
    pub vm: Option<bool>,
    pub guard: Option<bool>,
    pub rasp: Option<bool>,
    pub diversity: Option<bool>,
    pub attestation: Option<bool>,
    pub require_hardware_keystore: Option<bool>,
    pub modules: ModuleSelection,
    pub validation_mode: Option<ValidationMode>,
}

/// A user profile resolved to the executable contract.
///
/// `policy` is the existing effective policy; `rename` and `control_flow`
/// are DEX-transform selections that no [`ProductionControl`] covers yet,
/// so they travel alongside the policy instead of being silently dropped.
/// The native shield has no à-la-carte option in this round: it follows
/// the base profile (`Maximum` only) or `--enable-control`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUserProfile {
    /// Base the profile started from (`custom` means no named base).
    pub base: ProfileBase,
    /// Effective production policy: the executable contract.
    pub policy: EffectiveProductionPolicy,
    /// Whether DEX renaming is requested.
    pub rename: bool,
    /// Whether control-flow rewriting is requested.
    pub control_flow: bool,
    /// Round 10 phase B: whether the first boot must refuse
    /// fail-closed when the device cannot provide hardware
    /// Keystore. Resolved from the explicit option or the base
    /// default.
    pub require_hardware_keystore: bool,
    /// Round 11 Fase 1: the resolved Fase 1 module selection
    /// (preset defaults + explicit `modules:` overrides +
    /// compatibility validation). The executor attaches it to the
    /// runtime plan (`AndroidRuntimePlan::with_modules`); the
    /// packer records it in `guard.v1`.
    pub modules: ResolvedModuleSelection,
    /// Round 11 Fase 1, plan addendum §8: the validation mode
    /// chosen for this build, recorded in `guard.v1`.
    pub validation_mode: ValidationMode,
    carrier: ProtectionProfile,
    overrides: ProductionOverrides,
}

/// Round 11 Fase E, tarea 1 (PLAN §7.1/§8.4): the DEX-transform layer
/// defaults per base profile. Maximum runs the full obfuscation
/// (rename + control-flow/string layers); Hardened runs safe rename
/// only by default — the user opts into the full obfuscation
/// explicitly (`control-flow: true` in the profile file); Standard
/// runs safe rename only — its round-10 behaviour (rename ran; the
/// flow layers stayed off for want of a Diversity seed, and the
/// profile now records that directly). PLAN §7.1: "Standard/Custom
/// no cambian". Custom keeps the pre-E1 always-on default, for the
/// same reason. An explicit option in the profile file (or, for
/// built-in profiles, the CLI) overrides its default.
#[must_use]
pub const fn default_dex_layers_for_base(base: ProfileBase) -> (bool, bool) {
    // Maximum and Custom share the always-on default (Custom keeps
    // its pre-E1 default); Hardened and Standard share safe-rename-
    // only (Standard keeps its round-10 behaviour).
    match base {
        ProfileBase::Maximum | ProfileBase::Custom => (true, true),
        ProfileBase::Hardened | ProfileBase::Standard => (true, false),
    }
}

/// Same defaults keyed by the resolved carrier profile (the CLI
/// `--profile` path has no Custom base to key on; Custom profiles
/// only arrive via a profile file, which uses
/// `default_dex_layers_for_base`).
#[must_use]
pub const fn default_dex_layers(profile: ProtectionProfile) -> (bool, bool) {
    match profile {
        ProtectionProfile::Maximum => (true, true),
        ProtectionProfile::Hardened | ProtectionProfile::Standard => (true, false),
    }
}

impl UserProfile {
    /// Resolve the profile to the effective policy.
    ///
    /// Options override the base defaults through the existing control
    /// overrides, so a request that disables a base-mandatory control fails
    /// with the policy's own exact error. `strings` and `packer` both feed
    /// the single data-protection control: either one set to `true` enables
    /// it (the packer is wired into data-protection), and it is disabled
    /// only when both are explicitly `false`.
    ///
    /// # Errors
    ///
    /// Returns an error when an explicit option disables a control the base
    /// profile requires.
    pub fn resolve(&self) -> Result<ResolvedUserProfile> {
        let carrier = match self.base {
            ProfileBase::Standard | ProfileBase::Custom => ProtectionProfile::Standard,
            ProfileBase::Hardened => ProtectionProfile::Hardened,
            ProfileBase::Maximum => ProtectionProfile::Maximum,
        };
        // Round 11 Fase 1: the module selection resolves first
        // (preset defaults + explicit `modules:` overrides,
        // validated here so an incompatible selection fails at
        // resolve time with an exact error, before any build work
        // starts). The validation mode defaults to `local`
        // (current behaviour).
        let validation_mode = self.validation_mode.unwrap_or_default();
        let mut modules = resolve_modules(self.base, &self.modules, validation_mode)?;
        // Fase 3 Grupo 3 (defect fix): module A1 no longer turns
        // the legacy `attestation` control on. That coupling made
        // the executor's build-time provider gate refuse every
        // A1-selected protect run (no provider is ever attached
        // in the production lane), so a selection the Fase 2 API
        // validates — with the warning that A1 records
        // not-applied without a Cloud project number — could
        // never produce an APK, and a Fase 3 job could never
        // bind a package with A1 selected. The legacy control
        // now follows only the profile's explicit toggle; the
        // Play Integrity install wiring follows A1's selection
        // unless the profile explicitly refused it
        // (`attestation: false`) or explicitly asked for the
        // legacy wiring (`attestation: true`).
        let attestation = self.attestation;
        if let Some(explicit) = self.attestation {
            modules.attestation_wiring_enabled = explicit;
        }
        let mut overrides = ProductionOverrides::default();
        let selections = [
            (
                ProductionControl::DataProtection,
                either_enabled(self.strings, self.packer),
            ),
            (ProductionControl::VmShield, self.vm),
            (ProductionControl::Diversity, self.diversity),
            (ProductionControl::IntegrityGraph, self.guard),
            (ProductionControl::RaspRuntime, self.rasp),
            (ProductionControl::Attestation, attestation),
        ];
        for (control, value) in selections {
            if let Some(enabled) = value {
                overrides.set(control, enabled)?;
            }
        }
        // Round 10 phase B: the hardware-Keystore requirement
        // resolves from the explicit option or the base default
        // (`Hardened`/`Maximum` require hardware, `Standard`/
        // `Custom` degrade with evidence). Only an explicit option
        // travels on the overrides — the policy resolves the
        // default itself (`policy.rs`), so an unspecified option
        // leaves the overrides at their default and the evidence
        // can still tell "the user asked for this" from "the base
        // decided it". The resolved value is what the executor
        // bakes into the generated stub.
        let require_hardware_keystore = self
            .require_hardware_keystore
            .unwrap_or_else(|| crate::keystore_rewrap::require_hardware_keystore_for(carrier));
        if let Some(explicit) = self.require_hardware_keystore {
            overrides.require_hardware_keystore = Some(explicit);
        }
        let policy = EffectiveProductionPolicy::resolve(carrier, &overrides)?;
        // Round 11 Fase E, tarea 1 (PLAN §7.1/§8.4): the DEX layer
        // toggles default from the base profile
        // (`default_dex_layers_for_base`), not always on — an
        // omitted entry keeps the base default, an explicit entry
        // overrides it. Custom resolves through its own base (not
        // the Standard carrier) so its pre-E1 always-on default
        // survives: PLAN §7.1, "Standard/Custom no cambian".
        let (default_rename, default_control_flow) = default_dex_layers_for_base(self.base);
        // Grupo 5 (V1) coherence between the legacy `vm`
        // toggle and module V1 — two paths, documented, never
        // silently conflated:
        // * `vm: true` with V1 explicitly off: the legacy
        //   auto-eligible VM still runs; V1 is not selected
        //   and is never recorded as applied because of it.
        // * `vm: false` with V1 in marked mode: the marked
        //   functions still virtualize by module V1 (the
        //   module selection is the user's explicit choice);
        //   `vm` governs only the legacy auto selection,
        //   which marked mode suppresses anyway.
        let v1_explicitly_off = self
            .modules
            .choices
            .get(&crate::ModuleId::V1)
            .is_some_and(|choice| !choice.enabled);
        if self.vm == Some(true) && v1_explicitly_off {
            modules.warnings.push(
                "vm: true with module v1 disabled: the legacy auto-eligible VM path still virtualizes the pure-integer methods it covers; module v1 is not selected and will not be recorded as applied"
                    .to_owned(),
            );
        }
        if self.vm == Some(false) && modules.v1_marked_mode() {
            modules.warnings.push(
                "vm: false with module v1 marked functions: the marked functions still virtualize by module v1; vm governs only the legacy auto-eligible VM path, which marked mode suppresses"
                    .to_owned(),
            );
        }
        // Grupo 6 (A1) coherence between the legacy
        // `attestation` toggle and module A1 — same two-path
        // rule as vm/V1, never silently conflated (Fase 3
        // Grupo 3: A1 alone binds the install wiring, never
        // the legacy stage):
        // * `attestation: false` with A1 selected: the wiring
        //   stays off and A1 records not applied with that
        //   exact reason.
        // * `attestation: true` with A1 explicitly off: the
        //   legacy attestation stage still runs; A1 is not
        //   selected and is never recorded as applied.
        let a1_explicitly_off = self
            .modules
            .choices
            .get(&crate::ModuleId::A1)
            .is_some_and(|choice| !choice.enabled);
        if self.attestation == Some(false) && modules.is_enabled(crate::ModuleId::A1) {
            modules.warnings.push(
                "attestation: false with module a1 enabled: the attestation control stays off, so module a1 records as not applied with that reason"
                    .to_owned(),
            );
        }
        if self.attestation == Some(true) && a1_explicitly_off {
            modules.warnings.push(
                "attestation: true with module a1 disabled: the legacy attestation stage still runs; module a1 is not selected and will not be recorded as applied"
                    .to_owned(),
            );
        }
        Ok(ResolvedUserProfile {
            base: self.base,
            policy,
            rename: self.rename.unwrap_or(default_rename),
            control_flow: self.control_flow.unwrap_or(default_control_flow),
            require_hardware_keystore,
            modules,
            validation_mode,
            carrier,
            overrides,
        })
    }

    fn set_protection(&mut self, key: &str, enabled: bool) -> Result<()> {
        let slot = match key {
            "rename" => &mut self.rename,
            "control-flow" => &mut self.control_flow,
            "strings" => &mut self.strings,
            "packer" => &mut self.packer,
            "vm" => &mut self.vm,
            "guard" => &mut self.guard,
            "rasp" => &mut self.rasp,
            "diversity" => &mut self.diversity,
            "attestation" => &mut self.attestation,
            "require-hardware-keystore" => &mut self.require_hardware_keystore,
            _ => {
                return Err(CoreError::InvalidRequest(format!(
                    "unknown protection '{key}'"
                )));
            }
        };
        if slot.is_some() {
            return Err(CoreError::InvalidRequest(format!(
                "duplicate protection '{key}'"
            )));
        }
        *slot = Some(enabled);
        Ok(())
    }

    /// Round 11 Fase 1: record one explicit module choice from a
    /// `modules:` entry. `value` is `true` / `false`, or a response
    /// word (`close`, `degrade`, `notify`, `log-only`) which
    /// enables the module with that response. The `o3-functions`
    /// / `v1-functions` lists are handled by
    /// [`UserProfile::set_module_functions`].
    fn set_module(&mut self, key: &str, value: &str) -> Result<()> {
        use std::str::FromStr;
        let id = crate::ModuleId::from_str(key)?;
        let choice = match value {
            "true" => ModuleChoice {
                enabled: true,
                response: None,
            },
            "false" => ModuleChoice {
                enabled: false,
                response: None,
            },
            _ => ModuleChoice {
                enabled: true,
                response: Some(crate::ModuleResponse::from_str(value).map_err(|message| {
                    CoreError::InvalidRequest(format!(
                        "invalid value for module '{key}': {message}"
                    ))
                })?),
            },
        };
        self.modules.set(id, choice)
    }

    /// Round 11 Fase 1: record the comma-separated function list
    /// for `o3-functions` / `v1-functions`. A second list for the
    /// same key is an error.
    fn set_module_functions(&mut self, key: &str, value: &str) -> Result<()> {
        let slot = match key {
            "o3-functions" => &mut self.modules.o3_functions,
            "v1-functions" => &mut self.modules.v1_functions,
            _ => {
                return Err(CoreError::InvalidRequest(format!(
                    "unknown module key '{key}'"
                )))
            }
        };
        if !slot.is_empty() {
            return Err(CoreError::InvalidRequest(format!(
                "duplicate module key '{key}'"
            )));
        }
        let names: Vec<String> = value
            .split(',')
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
            .collect();
        if names.is_empty() {
            return Err(CoreError::InvalidRequest(format!(
                "invalid value for module key '{key}': expected a comma-separated function list"
            )));
        }
        *slot = names;
        Ok(())
    }

    /// Grupo 3 (M1): record `m1-interval-seconds`. A second
    /// value is an error, and a non-integer is rejected with
    /// the exact expected shape; the 1–300 range itself is
    /// validated at resolve time (`validate_selection`).
    fn set_watchdog_interval(&mut self, value: &str) -> Result<()> {
        if self.modules.watchdog_interval_seconds.is_some() {
            return Err(CoreError::InvalidRequest(
                "duplicate module key 'm1-interval-seconds'".into(),
            ));
        }
        let seconds: u64 = value.parse().map_err(|_| {
            CoreError::InvalidRequest(format!(
                "invalid value for module key 'm1-interval-seconds': expected an integer number of seconds, got '{value}'"
            ))
        })?;
        self.modules.watchdog_interval_seconds = Some(seconds);
        Ok(())
    }

    /// Grupo 3 (M2): record `m2-interval-seconds`, same
    /// duplicate/shape discipline as the watchdog interval;
    /// the 1-3600 range is validated at resolve time.
    /// Grupo 4 (O4): record the comma-separated asset list
    /// for `o4-assets` / `o4-exclude`. A second list for the
    /// same key is an error; path shape is validated at
    /// resolve time (`validate_selection`).
    fn set_module_asset_paths(&mut self, key: &str, value: &str) -> Result<()> {
        let slot = match key {
            "o4-assets" => &mut self.modules.o4_assets,
            "o4-exclude" => &mut self.modules.o4_exclude,
            _ => {
                return Err(CoreError::InvalidRequest(format!(
                    "unknown module key '{key}'"
                )))
            }
        };
        if !slot.is_empty() {
            return Err(CoreError::InvalidRequest(format!(
                "duplicate module key '{key}'"
            )));
        }
        let paths: Vec<String> = value
            .split(',')
            .map(|path| path.trim().to_owned())
            .filter(|path| !path.is_empty())
            .collect();
        if paths.is_empty() {
            return Err(CoreError::InvalidRequest(format!(
                "invalid value for module key '{key}': expected a comma-separated assets/ path list"
            )));
        }
        *slot = paths;
        Ok(())
    }

    fn set_region_interval(&mut self, value: &str) -> Result<()> {
        if self.modules.region_interval_seconds.is_some() {
            return Err(CoreError::InvalidRequest(
                "duplicate module key 'm2-interval-seconds'".into(),
            ));
        }
        let seconds: u64 = value.parse().map_err(|_| {
            CoreError::InvalidRequest(format!(
                "invalid value for module key 'm2-interval-seconds': expected an integer number of seconds, got '{value}'"
            ))
        })?;
        self.modules.region_interval_seconds = Some(seconds);
        Ok(())
    }
}

impl ResolvedUserProfile {
    /// Translate the resolved profile into the inputs the production lane
    /// already accepts: a named base profile plus control overrides.
    ///
    /// This cannot fail: every fail-closed check already happened at
    /// parse (`parse_user_profile`) and resolve (`UserProfile::resolve`).
    /// The DEX-transform selections (`rename`, `control-flow`) travel
    /// separately, on the `DexSelectorPolicy` the CLI sets from this
    /// resolved profile (round 8, R5: the `DexTransform` stage runs
    /// with the requested layers off and records the exact reason,
    /// instead of refusing the profile). The requested base name is
    /// recorded on the returned overrides (`requested_profile`) so the
    /// evidence can tell the profile as asked for from the profile the
    /// run executed under.
    #[must_use]
    pub fn production_inputs(&self) -> (ProtectionProfile, ProductionOverrides) {
        let mut overrides = self.overrides.clone();
        overrides.requested_profile = Some(self.base.as_str().to_owned());
        (self.carrier, overrides)
    }

    /// The effective DEX-transform layer toggles for this run
    /// (rename, control-flow flattening, string encoding), as the
    /// executor's selector policy consumes them. Delegates to
    /// `ResolvedModuleSelection::dex_layers` (the one rule for
    /// both the profile-file and the built-in paths).
    #[must_use]
    pub fn dex_layers(&self) -> (bool, bool, bool) {
        self.modules.dex_layers(self.rename, self.control_flow)
    }
}

/// Parse a user profile YAML document.
///
/// An empty document (or one with only comments) is a valid minimal
/// profile: the `Standard` base with every default.
///
/// # Errors
///
/// Returns an exact [`CoreError::InvalidRequest`] for an unknown field,
/// unknown protection, unknown base profile, invalid value, duplicate key
/// or malformed YAML (with line number). Nothing is guessed: a document
/// that is not exactly the documented shape is rejected.
// The parser is long because it is a hand-written strict parser
// for three block sections (`profile` / `protections` / `modules`)
// with exact per-line errors; splitting it would scatter the
// line-number bookkeeping.
#[allow(clippy::too_many_lines)]
pub fn parse_user_profile(text: &str) -> Result<UserProfile> {
    let mut parsed = UserProfile::default();
    let mut seen_profile = false;
    let mut seen_protections = false;
    let mut seen_validation = false;
    let mut seen_modules = false;
    let mut in_protections = false;
    let mut in_modules = false;

    for (index, raw_line) in text.lines().enumerate() {
        let line_no = index + 1;
        let without_comment =
            strip_comment(raw_line).map_err(|()| malformed(line_no, "unbalanced quote"))?;
        if without_comment.trim().is_empty() {
            continue;
        }
        if without_comment.starts_with('\t') {
            return Err(malformed(line_no, "tabs are not allowed for indentation"));
        }
        let indent = without_comment.len() - without_comment.trim_start_matches(' ').len();
        let content = without_comment.trim();
        if indent == 0 {
            in_protections = false;
            in_modules = false;
            let (key, value) = split_key_value(content, line_no)?;
            match key {
                "profile" => {
                    if seen_profile {
                        return Err(CoreError::InvalidRequest(
                            "duplicate profile field 'profile'".into(),
                        ));
                    }
                    seen_profile = true;
                    let scalar = parse_scalar(value, line_no)?;
                    parsed.base = match scalar.as_str() {
                        "standard" => ProfileBase::Standard,
                        "hardened" => ProfileBase::Hardened,
                        "maximum" => ProfileBase::Maximum,
                        "custom" => ProfileBase::Custom,
                        _ => {
                            return Err(CoreError::InvalidRequest(format!(
                                "unknown base profile '{scalar}'"
                            )));
                        }
                    };
                }
                "validation" => {
                    if seen_validation {
                        return Err(CoreError::InvalidRequest(
                            "duplicate profile field 'validation'".into(),
                        ));
                    }
                    seen_validation = true;
                    let scalar = parse_scalar(value, line_no)?;
                    parsed.validation_mode = Some(
                        scalar
                            .parse::<ValidationMode>()
                            .map_err(CoreError::InvalidRequest)?,
                    );
                }
                "protections" => {
                    if seen_protections {
                        return Err(CoreError::InvalidRequest(
                            "duplicate profile field 'protections'".into(),
                        ));
                    }
                    seen_protections = true;
                    if value.is_empty() {
                        in_protections = true;
                    } else if value != "{}" {
                        return Err(malformed(
                            line_no,
                            "protections must use a block mapping with two-space indented entries",
                        ));
                    }
                }
                "modules" => {
                    if seen_modules {
                        return Err(CoreError::InvalidRequest(
                            "duplicate profile field 'modules'".into(),
                        ));
                    }
                    seen_modules = true;
                    if value.is_empty() {
                        in_modules = true;
                    } else if value != "{}" {
                        return Err(malformed(
                            line_no,
                            "modules must use a block mapping with two-space indented entries",
                        ));
                    }
                }
                _ => {
                    return Err(CoreError::InvalidRequest(format!(
                        "unknown profile field '{key}'"
                    )));
                }
            }
        } else {
            if !in_protections && !in_modules {
                return Err(malformed(
                    line_no,
                    "unexpected indentation; only 'protections' and 'modules' entries may be indented",
                ));
            }
            if indent != 2 {
                return Err(malformed(
                    line_no,
                    if in_modules {
                        "modules entries must be indented with two spaces"
                    } else {
                        "protections entries must be indented with two spaces"
                    },
                ));
            }
            let (key, value) = split_key_value(content, line_no)?;
            if value.is_empty() {
                return Err(malformed(line_no, &format!("'{key}' requires a value")));
            }
            if in_modules {
                // Round 11 Fase 1: `o3-functions` / `v1-functions`
                // take comma-separated function lists; every other
                // key is a module id with `true` / `false` or a
                // response word.
                if key == "o3-functions" || key == "v1-functions" {
                    parsed.set_module_functions(key, value)?;
                } else if key == "o4-assets" || key == "o4-exclude" {
                    parsed.set_module_asset_paths(key, value)?;
                } else if key == "m1-interval-seconds" {
                    parsed.set_watchdog_interval(value)?;
                } else if key == "m2-interval-seconds" {
                    parsed.set_region_interval(value)?;
                } else {
                    parsed.set_module(key, value)?;
                }
                continue;
            }
            let enabled = match value {
                "true" => true,
                "false" => false,
                _ => {
                    return Err(CoreError::InvalidRequest(format!(
                        "invalid value for protection '{key}': expected 'true' or 'false', got '{value}'"
                    )));
                }
            };
            parsed.set_protection(key, enabled)?;
        }
    }
    Ok(parsed)
}

/// `true` when either option enables the shared control, `false` when
/// either explicitly disables it and neither enables it, `None` when both
/// are omitted.
fn either_enabled(first: Option<bool>, second: Option<bool>) -> Option<bool> {
    match (first, second) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), _) | (_, Some(false)) => Some(false),
        (None, None) => None,
    }
}

fn invalid_request(message: String) -> CoreError {
    CoreError::InvalidRequest(message)
}

fn malformed(line: usize, detail: &str) -> CoreError {
    invalid_request(format!("malformed profile YAML at line {line}: {detail}"))
}

/// Remove a `#` comment; the `#` must be outside quotes. A quoted scalar
/// may not contain its own quote character.
fn strip_comment(line: &str) -> std::result::Result<String, ()> {
    let mut in_single = false;
    let mut in_double = false;
    let mut out = String::with_capacity(line.len());
    for ch in line.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                out.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                out.push(ch);
            }
            '#' if !in_single && !in_double => break,
            _ => out.push(ch),
        }
    }
    if in_single || in_double {
        return Err(());
    }
    Ok(out)
}

fn split_key_value(content: &str, line: usize) -> Result<(&str, &str)> {
    let (key, value) = content
        .split_once(':')
        .ok_or_else(|| malformed(line, "expected 'key: value'"))?;
    let key = key.trim();
    if key.is_empty() || key.contains(char::is_whitespace) {
        return Err(malformed(line, "expected 'key: value'"));
    }
    Ok((key, value.trim()))
}

/// Parse a bare or quoted scalar for the `profile` value.
fn parse_scalar(value: &str, line: usize) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(malformed(line, "profile requires a value"));
    }
    for quote in ['"', '\''] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|stripped| stripped.strip_suffix(quote))
        {
            if inner.contains(quote) {
                return Err(malformed(line, "unbalanced quote in profile value"));
            }
            return Ok(inner.to_owned());
        }
    }
    if value.starts_with('"') || value.starts_with('\'') {
        return Err(malformed(line, "unbalanced quote in profile value"));
    }
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{either_enabled, parse_user_profile, ProfileBase};
    use crate::ProductionControl;

    #[test]
    fn empty_document_is_the_standard_default() {
        let parsed = parse_user_profile("# only a comment\n").unwrap_or_else(|_| unreachable!());
        assert_eq!(parsed.base, ProfileBase::Standard);
        assert_eq!(parsed, super::UserProfile::default());
    }

    #[test]
    fn either_enabled_prefers_an_explicit_true() {
        assert_eq!(either_enabled(Some(true), Some(false)), Some(true));
        assert_eq!(either_enabled(Some(false), None), Some(false));
        assert_eq!(either_enabled(None, None), None);
    }

    #[test]
    fn custom_base_with_everything_on_enables_six_of_seven_controls() {
        let parsed = parse_user_profile(
            "profile: custom\nprotections:\n  rename: true\n  control-flow: true\n  strings: true\n  packer: true\n  vm: true\n  guard: true\n  rasp: true\n  diversity: true\n  attestation: true\n",
        )
        .unwrap_or_else(|_| unreachable!());
        let resolved = parsed.resolve().unwrap_or_else(|_| unreachable!());
        assert!(resolved.policy.enabled(ProductionControl::DataProtection));
        assert!(resolved.policy.enabled(ProductionControl::VmShield));
        assert!(resolved.policy.enabled(ProductionControl::Diversity));
        assert!(resolved.policy.enabled(ProductionControl::IntegrityGraph));
        assert!(resolved.policy.enabled(ProductionControl::RaspRuntime));
        assert!(resolved.policy.enabled(ProductionControl::Attestation));
        // No a-la-carte option maps to the native shield in this round.
        assert!(!resolved.policy.enabled(ProductionControl::NativeShield));
    }

    /// Round 11 Fase E, tarea 1 (PLAN §7.1/§8.4): the DEX-transform
    /// layer defaults follow the base profile — Maximum full,
    /// Hardened safe-rename-only, Standard safe-rename-only (its
    /// round-10 behaviour: rename ran, flow stayed off for want of
    /// a Diversity seed), Custom always-on (its pre-E1 default;
    /// PLAN §7.1: "Standard/Custom no cambian") — and an explicit
    /// option overrides its default.
    #[test]
    fn dex_layer_defaults_follow_the_base_profile() {
        use super::default_dex_layers;
        use crate::ProtectionProfile;
        assert_eq!(default_dex_layers(ProtectionProfile::Maximum), (true, true));
        assert_eq!(
            default_dex_layers(ProtectionProfile::Hardened),
            (true, false)
        );
        assert_eq!(
            default_dex_layers(ProtectionProfile::Standard),
            (true, false)
        );
        // Custom resolves through its own base, not the Standard
        // carrier: its pre-E1 always-on default survives.
        let custom = parse_user_profile("profile: custom\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert!(custom.rename);
        assert!(custom.control_flow);
        // An explicit `control-flow: true` under Hardened opts
        // into the full obfuscation.
        let full_hardened =
            parse_user_profile("profile: hardened\nprotections:\n  control-flow: true\n")
                .unwrap_or_else(|_| unreachable!())
                .resolve()
                .unwrap_or_else(|_| unreachable!());
        assert!(full_hardened.rename);
        assert!(full_hardened.control_flow);
        // An explicit `rename: true` under Standard turns renaming
        // on for that run (recorded in evidence).
        let renamed_standard =
            parse_user_profile("profile: standard\nprotections:\n  rename: true\n")
                .unwrap_or_else(|_| unreachable!())
                .resolve()
                .unwrap_or_else(|_| unreachable!());
        assert!(renamed_standard.rename);
        assert!(!renamed_standard.control_flow);
    }

    /// Round 11 Fase 1: the `modules:` section and the
    /// `validation:` key parse, resolve to the preset defaults
    /// with explicit overrides, and the validation mode is
    /// recorded on the resolved profile.
    #[test]
    fn fase1_modules_section_and_validation_mode_parse_and_resolve() {
        use crate::{ModuleId, ModuleResponse, ValidationMode};
        // Hardened + M4 with an explicit `notify` response (its
        // preset default) and A1 on: A1 warns, it does not fail.
        let parsed = parse_user_profile(
            "profile: hardened\nvalidation: mixed\nmodules:\n  m4: notify\n  a1: true\n  m1-interval-seconds: 10\n  m2-interval-seconds: 30\n",
        )
        .unwrap_or_else(|_| unreachable!());
        let resolved = parsed.resolve().unwrap_or_else(|_| unreachable!());
        assert_eq!(resolved.validation_mode, ValidationMode::Mixed);
        assert_eq!(resolved.modules.validation_mode, ValidationMode::Mixed);
        assert!(resolved.modules.is_enabled(ModuleId::M4));
        assert_eq!(
            resolved.modules.response_for(ModuleId::M4),
            ModuleResponse::Notify
        );
        assert!(resolved.modules.is_enabled(ModuleId::A1));
        assert!(resolved.modules.is_enabled(ModuleId::R1), "preset kept");
        // Grupo 3 (M1): the watchdog interval parses and resolves.
        assert_eq!(resolved.modules.watchdog_interval_seconds, 10);
        assert_eq!(resolved.modules.region_interval_seconds, 30);
        assert!(
            resolved.modules.warnings.iter().any(|w| w.contains("a1")),
            "warnings: {:?}",
            resolved.modules.warnings
        );
        // Standard keeps its preset (O1 + O2) with no modules:.
        let standard = parse_user_profile("profile: standard\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(standard.validation_mode, ValidationMode::Local);
        assert!(standard.modules.is_enabled(ModuleId::O1));
        assert!(standard.modules.is_enabled(ModuleId::O2));
        assert!(!standard.modules.is_enabled(ModuleId::R1));
        // Custom with a single explicit module and function lists.
        let custom = parse_user_profile(
            "profile: custom\nmodules:\n  o3: true\n  v1: true\n  o3-functions: com.example.Lic.check\n  v1-functions: com.example.Other.run\n",
        )
        .unwrap_or_else(|_| unreachable!())
        .resolve()
        .unwrap_or_else(|_| unreachable!());
        assert_eq!(custom.modules.enabled.len(), 2);
        assert_eq!(
            custom.modules.functions_for(ModuleId::O3),
            ["com.example.Lic.check"]
        );
        assert_eq!(
            custom.modules.functions_for(ModuleId::V1),
            ["com.example.Other.run"]
        );
        // Grupo 4 (O4): asset lists parse like function lists.
        let o4 = parse_user_profile(
            "profile: custom\nmodules:\n  o4: true\n  o4-assets: assets/a.bin, assets/b.bin\n  o4-exclude: assets/keep.bin\n",
        )
        .unwrap_or_else(|_| unreachable!())
        .resolve()
        .unwrap_or_else(|_| unreachable!());
        assert_eq!(o4.modules.o4_assets, ["assets/a.bin", "assets/b.bin"]);
        assert_eq!(o4.modules.o4_exclude, ["assets/keep.bin"]);
        assert!(parse_user_profile(
            "modules:\n  o4-assets: assets/a.bin\n  o4-assets: assets/b.bin\n"
        )
        .is_err());
    }

    /// Round 11 Fase 1: the parser rejects unknown modules,
    /// unknown validation modes, bad module values and duplicate
    /// module entries — and resolve rejects an O3/V1 overlap
    /// written in the profile file.
    #[test]
    fn fase1_module_parse_and_overlap_errors_are_exact() {
        assert!(parse_user_profile("modules:\n  z9: true\n").is_err());
        assert!(parse_user_profile("modules:\n  o1: maybe\n").is_err());
        assert!(parse_user_profile("validation: sometimes\n").is_err());
        assert!(parse_user_profile("modules:\n  o1: true\n  o1: false\n").is_err());
        assert!(
            parse_user_profile("modules:\n  o3-functions: a.b.C.m\n  o3-functions: a.b.D.n\n")
                .is_err()
        );
        let overlapping = parse_user_profile(
            "profile: custom\nmodules:\n  o3: true\n  v1: true\n  o3-functions: com.example.Lic.check\n  v1-functions: com.example.Lic.check\n",
        )
        .unwrap_or_else(|_| unreachable!());
        let Err(error) = overlapping.resolve() else {
            unreachable!()
        };
        assert!(
            error.to_string().contains("com.example.Lic.check"),
            "{error}"
        );
    }

    /// Round 11 Fase 1, Grupo 1 (O1): the effective DEX layers
    /// follow the module selection for strings — O1 on means the
    /// string layer applies, O1 off means it does not — while
    /// rename and control-flow still follow the legacy toggles
    /// (O2 gates rename in its own commit).
    #[test]
    fn dex_layers_follow_o1_o2_and_o3() {
        // Standard: rename on, flatten off, strings ON (O1 is in
        // the Standard preset — this is the behaviour change O1
        // lands: Standard used to run no string layer at all).
        let standard = parse_user_profile("profile: standard\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(standard.dex_layers(), (true, false, true));
        let hardened = parse_user_profile("profile: hardened\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(hardened.dex_layers(), (true, false, true));
        let maximum = parse_user_profile("profile: maximum\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(maximum.dex_layers(), (true, true, true));
        // Custom: the legacy layers keep their always-on default,
        // but no module is selected — rename (O2), flattening
        // (O3, Grupo 4) and strings (O1) all stay off.
        let custom = parse_user_profile("profile: custom\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(custom.dex_layers(), (false, false, false));
        // An explicit `o1: false` turns the string layer off
        // under Standard; the other layers are untouched.
        let no_strings = parse_user_profile("profile: standard\nmodules:\n  o1: false\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(no_strings.dex_layers(), (true, false, false));
        // An explicit `o1: true` turns it on under Custom; rename
        // stays off — O2 is not selected there.
        let with_strings = parse_user_profile("profile: custom\nmodules:\n  o1: true\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(with_strings.dex_layers(), (false, false, true));
        // An explicit `o2: false` turns renaming off under
        // Standard; the string layer is untouched.
        let no_rename = parse_user_profile("profile: standard\nmodules:\n  o2: false\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(no_rename.dex_layers(), (false, false, true));
        // An explicit `o2: true` turns renaming on under Custom;
        // strings stay off — O1 is not selected there.
        let with_rename = parse_user_profile("profile: custom\nmodules:\n  o2: true\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(with_rename.dex_layers(), (true, false, false));
        // Grupo 4 (O3): `control-flow: true` under Standard no
        // longer flattens on its own — flattening is O3's layer
        // and O3 is not in the Standard preset (the O2 wart,
        // closed for O3 the same way).
        let full_standard =
            parse_user_profile("profile: standard\nprotections:\n  control-flow: true\n")
                .unwrap_or_else(|_| unreachable!())
                .resolve()
                .unwrap_or_else(|_| unreachable!());
        assert_eq!(full_standard.dex_layers(), (true, false, true));
        // Grupo 4 (O3): marked functions turn flattening on
        // under Standard (marked-only mode).
        let marked = parse_user_profile(
            "profile: standard\nmodules:\n  o3: true\n  o3-functions: com.example.Lic.check\n",
        )
        .unwrap_or_else(|_| unreachable!())
        .resolve()
        .unwrap_or_else(|_| unreachable!());
        assert_eq!(marked.dex_layers(), (true, true, true));
        // O3 selected with nothing marked and no flattening
        // profile flattens nothing (recorded with its reason).
        let unmarked = parse_user_profile("profile: standard\nmodules:\n  o3: true\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(unmarked.dex_layers(), (true, false, true));
        // An explicit `o3: false` turns Maximum's flattening
        // off; the preset default no longer overrides it.
        let no_o3 = parse_user_profile("profile: maximum\nmodules:\n  o3: false\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(no_o3.dex_layers(), (true, false, true));
    }

    /// Round 10 phase B: `require-hardware-keystore` parses as a
    /// profile option, defaults by base, and an explicit value
    /// overrides the default — and the policy and the resolved
    /// profile agree on the value the executor bakes into the stub.
    #[test]
    fn hardware_keystore_option_defaults_by_base_and_overrides() {
        // Standard defaults to degrading with evidence.
        let standard = parse_user_profile("profile: standard\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert!(!standard.require_hardware_keystore);
        assert!(!standard.policy.require_hardware_keystore());
        // Hardened defaults to requiring hardware.
        let hardened = parse_user_profile("profile: hardened\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert!(hardened.require_hardware_keystore);
        assert!(hardened.policy.require_hardware_keystore());
        // An explicit true under Standard requires hardware.
        let strict = parse_user_profile(
            "profile: standard\nprotections:\n  require-hardware-keystore: true\n",
        )
        .unwrap_or_else(|_| unreachable!())
        .resolve()
        .unwrap_or_else(|_| unreachable!());
        assert!(strict.require_hardware_keystore);
        assert!(strict.policy.require_hardware_keystore());
        let (_, overrides) = strict.production_inputs();
        assert_eq!(overrides.require_hardware_keystore, Some(true));
        // An explicit false under Hardened degrades.
        let lenient = parse_user_profile(
            "profile: hardened\nprotections:\n  require-hardware-keystore: false\n",
        )
        .unwrap_or_else(|_| unreachable!())
        .resolve()
        .unwrap_or_else(|_| unreachable!());
        assert!(!lenient.require_hardware_keystore);
        assert!(!lenient.policy.require_hardware_keystore());
        // Custom (no named base) defaults to degrading.
        let custom = parse_user_profile("profile: custom\n")
            .unwrap_or_else(|_| unreachable!())
            .resolve()
            .unwrap_or_else(|_| unreachable!());
        assert!(!custom.require_hardware_keystore);
    }

    /// Grupo 5 (V1): the legacy `vm` toggle and module V1
    /// are two paths; contradictory explicit choices warn
    /// with the exact semantics instead of silently
    /// conflating them.
    #[test]
    fn fase1_v1_and_legacy_vm_coherence_warnings() {
        let legacy_only = parse_user_profile(
            "profile: custom\nprotections:\n  vm: true\nmodules:\n  v1: false\n",
        )
        .unwrap_or_else(|_| unreachable!())
        .resolve()
        .unwrap_or_else(|_| unreachable!());
        assert!(
            legacy_only
                .modules
                .warnings
                .iter()
                .any(|warning| warning.contains("legacy auto-eligible VM path still")),
            "{:?}",
            legacy_only.modules.warnings
        );
        assert!(!legacy_only.modules.is_enabled(crate::ModuleId::V1));
        let marked = parse_user_profile(
            "profile: custom\nprotections:\n  vm: false\nmodules:\n  v1: true\n  v1-functions: com.example.Lic.check\n",
        )
        .unwrap_or_else(|_| unreachable!())
        .resolve()
        .unwrap_or_else(|_| unreachable!());
        assert!(
            marked
                .modules
                .warnings
                .iter()
                .any(|warning| warning.contains("still virtualize by module v1")),
            "{:?}",
            marked.modules.warnings
        );
        assert!(marked.modules.v1_marked_mode());
    }

    /// Grupo 6 (A1), corrected in Fase 3 Grupo 3: selecting
    /// A1 binds the Play Integrity install wiring but does
    /// NOT turn the legacy attestation control on (its
    /// build-time provider gate refused every A1-selected
    /// protect run with no APK — the defect the Fase 3
    /// end-to-end run found). Explicit contradictions warn
    /// with the exact semantics (attestation: false refuses
    /// the wiring and records A1 not applied; attestation:
    /// true alone runs the legacy stage and never applies
    /// A1).
    #[test]
    fn fase1_a1_and_legacy_attestation_coherence() {
        let selected =
            parse_user_profile("profile: custom\nvalidation: mixed\nmodules:\n  a1: true\n")
                .unwrap_or_else(|_| unreachable!())
                .resolve()
                .unwrap_or_else(|_| unreachable!());
        assert!(selected.modules.is_enabled(crate::ModuleId::A1));
        assert!(
            !selected
                .policy
                .enabled(crate::ProductionControl::Attestation),
            "selecting a1 must not turn the legacy attestation control on"
        );
        assert!(
            selected.modules.attestation_wiring_enabled,
            "selecting a1 binds the Play Integrity install wiring"
        );
        let refused = parse_user_profile(
            "profile: custom\nvalidation: mixed\nprotections:\n  attestation: false\nmodules:\n  a1: true\n",
        )
        .unwrap_or_else(|_| unreachable!())
        .resolve()
        .unwrap_or_else(|_| unreachable!());
        assert!(!refused
            .policy
            .enabled(crate::ProductionControl::Attestation));
        assert!(
            !refused.modules.attestation_wiring_enabled,
            "attestation: false refuses the install wiring"
        );
        assert!(
            refused
                .modules
                .warnings
                .iter()
                .any(|warning| warning.contains("records as not applied")),
            "{:?}",
            refused.modules.warnings
        );
        let legacy_only = parse_user_profile(
            "profile: custom\nprotections:\n  attestation: true\nmodules:\n  a1: false\n",
        )
        .unwrap_or_else(|_| unreachable!())
        .resolve()
        .unwrap_or_else(|_| unreachable!());
        assert!(legacy_only
            .policy
            .enabled(crate::ProductionControl::Attestation));
        assert!(
            legacy_only.modules.attestation_wiring_enabled,
            "attestation: true binds the legacy install wiring"
        );
        assert!(!legacy_only.modules.is_enabled(crate::ModuleId::A1));
        assert!(
            legacy_only
                .modules
                .warnings
                .iter()
                .any(|warning| warning.contains("legacy attestation stage still runs")),
            "{:?}",
            legacy_only.modules.warnings
        );
    }
}
