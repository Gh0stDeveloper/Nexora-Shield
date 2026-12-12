//! Immutable, bounded include/exclude selectors for APK DEX preflight.
//! A selector that matches nothing across all DEX units is a configuration error.

use crate::{CoreError, Result};
use nexora_shield_dex::Selector;

pub const MAX_DEX_SELECTOR_RULES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexSelectorPolicy {
    includes: Vec<Selector>,
    excludes: Vec<Selector>,
    /// Whether the `dex-transform` stage renames symbols (round 8, R5).
    /// `true` by default; a user profile may turn it off, in which case
    /// the transform re-emits the DEX units without renaming and records
    /// the exact reason (`rename_disabled_reason`). This is a layer
    /// toggle, not a selector rule, so it does not affect `is_empty`.
    rename: bool,
    /// Whether the `dex-transform` stage runs the control-flow +
    /// string-encoding layers (round 8, R5). `true` by default; a user
    /// profile may turn them off, in which case the transform runs
    /// without the layers and records the exact reason
    /// (`flow_disabled_reason`). Like `rename`, not a selector rule.
    control_flow: bool,
    /// Whether the `dex-transform` stage runs the string-encoding
    /// layer (round 11 Fase 1, Grupo 1, O1). `true` by default; the
    /// CLI sets it from the resolved profile's O1 selection
    /// (`ResolvedUserProfile::dex_layers`), so O1 on means the
    /// layer applies and O1 off means it does not. Split from
    /// `control_flow` in Grupo 1: the legacy toggle used to bundle
    /// flattening and strings, which would have vetoed O1 in its
    /// own Standard/Hardened presets (whose `control-flow`
    /// default is off). `control_flow` now controls flattening
    /// only (O3's layer, wired by its group later).
    strings: bool,
    /// The resolved Fase 1 module selection this policy carries
    /// (round 11 Fase 1, Grupo 1). Empty until the CLI attaches
    /// the resolved profile's selection: the executor reads it
    /// to attach to the runtime plan (`with_modules`, for the
    /// `guard.v1` record) and to name the operative reason when
    /// a module-gated layer is off. The layer toggles above stay
    /// the authority on whether a layer runs; this selection is
    /// the evidence of *why*.
    modules: crate::ResolvedModuleSelection,
}

impl Default for DexSelectorPolicy {
    fn default() -> Self {
        Self {
            includes: Vec::new(),
            excludes: Vec::new(),
            // Layer toggles default to ON: existing callers (and every
            // profile that does not mention them) keep the round-7
            // behaviour exactly.
            rename: true,
            control_flow: true,
            strings: true,
            modules: crate::ResolvedModuleSelection::default(),
        }
    }
}
impl DexSelectorPolicy {
    /// Set the `dex-transform` layer toggles from a resolved user
    /// profile. Both default to `true` (`Default`); calling this with
    /// `false` asks the transform to skip that layer, never to
    /// silently protect more than asked. The string layer has its
    /// own toggle (`set_strings`, from O1) and is not set here:
    /// bundling it with `control_flow` would veto O1 in its own
    /// presets.
    pub fn set_dex_layers(&mut self, rename: bool, control_flow: bool) {
        self.rename = rename;
        self.control_flow = control_flow;
    }

    /// Whether DEX renaming is requested for this run.
    #[must_use]
    pub const fn rename_enabled(&self) -> bool {
        self.rename
    }

    /// Whether control-flow flattening is requested. (Grupo 1:
    /// the string-encoding layer split off into its own toggle,
    /// `strings_enabled`, following O1.)
    #[must_use]
    pub const fn control_flow_enabled(&self) -> bool {
        self.control_flow
    }

    /// Set whether the string-encoding layer runs (Grupo 1, O1).
    /// The CLI sets this from the resolved profile's O1 selection;
    /// direct callers keep the default (`true`).
    pub fn set_strings(&mut self, strings: bool) {
        self.strings = strings;
    }

    /// Whether the string-encoding layer is requested for this run.
    #[must_use]
    pub const fn strings_enabled(&self) -> bool {
        self.strings
    }

    /// Attach the resolved Fase 1 module selection to this policy
    /// (Grupo 1). The executor attaches it to the runtime plan for
    /// the `guard.v1` record and reads it to name the reason when
    /// a module-gated layer is off.
    pub fn set_modules(&mut self, modules: crate::ResolvedModuleSelection) {
        self.modules = modules;
    }

    /// The attached Fase 1 module selection (empty until the CLI
    /// attaches the resolved profile's selection).
    #[must_use]
    pub const fn modules(&self) -> &crate::ResolvedModuleSelection {
        &self.modules
    }
    /// Add one positive selector. Duplicate and oversized policies fail closed.
    ///
    /// # Errors
    ///
    /// Rejects invalid patterns, duplicates and more than 128 rules.
    pub fn add_include(&mut self, selector: Selector) -> Result<()> {
        self.add(selector, false)
    }

    /// Add one negative selector. It is applied after all positive selectors.
    ///
    /// # Errors
    ///
    /// Rejects invalid patterns, duplicates and more than 128 rules.
    pub fn add_exclude(&mut self, selector: Selector) -> Result<()> {
        self.add(selector, true)
    }

    fn add(&mut self, selector: Selector, excluded: bool) -> Result<()> {
        // Re-validate public Selector fields: callers may construct a Selector
        // without using Selector::new.
        nexora_shield_dex::Selector::new(
            selector.kind,
            selector.class_pattern.clone(),
            selector.member_pattern.clone(),
        )
        .map_err(|error| CoreError::InvalidRequest(error.to_string()))?;
        if self.includes.len() + self.excludes.len() >= MAX_DEX_SELECTOR_RULES {
            return Err(CoreError::InvalidRequest(format!(
                "maximum {MAX_DEX_SELECTOR_RULES} DEX selector rules exceeded"
            )));
        }
        let target = if excluded {
            &mut self.excludes
        } else {
            &mut self.includes
        };
        if target.contains(&selector) {
            return Err(CoreError::InvalidRequest(
                "duplicate DEX selector rule".into(),
            ));
        }
        target.push(selector);
        Ok(())
    }

    #[must_use]
    pub fn includes(&self) -> &[Selector] {
        &self.includes
    }

    #[must_use]
    pub fn excludes(&self) -> &[Selector] {
        &self.excludes
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.includes.is_empty() && self.excludes.is_empty()
    }
}

/// Options for the `dex-transform` stage (`ProductionBuildContext::transform_dex`).
///
/// The stage is option B: no key material anywhere. String "protection" is
/// honest encoding, never encryption (see `nexora_shield_dex::strings`); the
/// report records that explicitly. Renaming is disabled, with a recorded
/// reason, whenever the input cannot prove that no non-DEX contract can
/// observe a renamed symbol — most importantly when the APK contains any
/// native `.so` (Nexora Player does), because dynamic JNI registration
/// (`RegisterNatives`, `FindClass` strings, `dlsym`) cannot be relinked by a
/// DEX-only writer.
// The four layer toggles are the stage's contract; a builder would hide
// them, so the bools stay explicit.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexTransformOptions {
    /// Rename classes/methods/fields (disabled with a recorded reason when
    /// the native-library, reflection or native-method guards trip).
    pub rename: bool,
    /// Flatten control flow of selected methods.
    pub flatten_control_flow: bool,
    /// Encode `const-string` literals (honest obfuscation, not encryption).
    pub obfuscate_strings: bool,
    /// Rename `assets/*` files referenced only by DEX string literals.
    pub obfuscate_assets: bool,
    /// Rename file-backed `res/*` entries (zip entry, arsc key pool
    /// and arsc file path together, resource ids unchanged). Phase F
    /// task 4. Filename-only: no minSdk gate applies (the minSdk 28
    /// floor covers the encrypted-asset stream, not filenames).
    pub obfuscate_resources: bool,
    /// Strip the allowlisted manifest build-stamp attributes
    /// (Phase F task 5: `compileSdkVersion`, `compileSdkVersionCodename`,
    /// `platformBuildVersionCode`, `platformBuildVersionName` on the
    /// `<manifest>` root — aapt2 stamps no platform code reads).
    /// Each removal is recorded in `manifest_diff`; nothing else in
    /// the manifest is touched.
    pub obfuscate_manifest: bool,
    /// Deterministic seed for generated names, block order and string keys.
    pub seed: u64,
}

impl Default for DexTransformOptions {
    fn default() -> Self {
        Self {
            rename: true,
            flatten_control_flow: true,
            obfuscate_strings: true,
            obfuscate_assets: true,
            obfuscate_resources: true,
            obfuscate_manifest: true,
            seed: 0x4e45_584f_5241_5348,
        }
    }
}

impl DexTransformOptions {
    /// At least one layer must be enabled; a stage that does nothing must
    /// not claim a transform.
    ///
    /// # Errors
    ///
    /// Rejects an all-disabled option set.
    pub fn validate(&self) -> Result<()> {
        if !self.rename
            && !self.flatten_control_flow
            && !self.obfuscate_strings
            && !self.obfuscate_assets
            && !self.obfuscate_resources
            && !self.obfuscate_manifest
        {
            return Err(CoreError::InvalidRequest(
                "dex-transform requires at least one enabled layer".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{DexSelectorPolicy, MAX_DEX_SELECTOR_RULES};
    use nexora_shield_dex::{Selector, SelectorKind};

    #[test]
    fn accepts_unique_bounded_rules_and_rejects_duplicates() {
        let mut policy = DexSelectorPolicy::default();
        let selector = Selector::new(SelectorKind::Class, "Lcom/example/*;", None)
            .unwrap_or_else(|_| unreachable!());
        assert!(policy.add_include(selector.clone()).is_ok());
        assert!(policy.add_include(selector).is_err());
        assert_eq!(policy.includes().len(), 1);
        assert!(policy
            .add_exclude(Selector {
                kind: SelectorKind::Class,
                class_pattern: "bad\0pattern".into(),
                member_pattern: None,
            })
            .is_err());
        for i in 1..MAX_DEX_SELECTOR_RULES {
            let selector = Selector::new(SelectorKind::Class, format!("Lcom/example/C{i};"), None)
                .unwrap_or_else(|_| unreachable!());
            assert!(policy.add_include(selector).is_ok());
        }
        let overflow = Selector::new(SelectorKind::Class, "Lcom/example/Extra;", None)
            .unwrap_or_else(|_| unreachable!());
        assert!(policy.add_include(overflow).is_err());
    }

    /// Round 11 Fase 1, Grupo 1 (O1): the string layer has its own
    /// toggle (default on, so existing callers keep the round-7
    /// behaviour) and the policy carries the resolved module
    /// selection the executor attaches to the runtime plan.
    #[test]
    fn strings_toggle_defaults_on_and_modules_selection_attaches() {
        use crate::{ModuleId, ModuleSelection, ProfileBase, ValidationMode};
        let policy = DexSelectorPolicy::default();
        assert!(policy.strings_enabled());
        assert!(policy.modules().enabled.is_empty());
        let mut policy = DexSelectorPolicy::default();
        policy.set_strings(false);
        assert!(!policy.strings_enabled());
        let modules = crate::resolve_modules(
            ProfileBase::Standard,
            &ModuleSelection::default(),
            ValidationMode::Local,
        )
        .unwrap_or_else(|_| unreachable!());
        policy.set_modules(modules);
        assert!(policy.modules().is_enabled(ModuleId::O1));
        assert!(policy.modules().is_enabled(ModuleId::O2));
        assert!(!policy.modules().is_enabled(ModuleId::R6));
    }
}
