//! Resolved, immutable production policy; no artifact or secret material is created.
//! CLI overrides are typed. A selected control becomes required, never best-effort.

use crate::{CoreError, ProtectionProfile, Result};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductionControl {
    DataProtection,
    NativeShield,
    VmShield,
    Diversity,
    IntegrityGraph,
    RaspRuntime,
    Attestation,
}

impl ProductionControl {
    #[must_use]
    const fn mask(self) -> u8 {
        match self {
            Self::DataProtection => 1,
            Self::NativeShield => 2,
            Self::VmShield => 4,
            Self::Diversity => 8,
            Self::IntegrityGraph => 16,
            Self::RaspRuntime => 32,
            Self::Attestation => 64,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DataProtection => "data-protection",
            Self::NativeShield => "native-shield",
            Self::VmShield => "vm-shield",
            Self::Diversity => "diversity",
            Self::IntegrityGraph => "integrity-graph",
            Self::RaspRuntime => "rasp-runtime",
            Self::Attestation => "attestation",
        }
    }
}

impl FromStr for ProductionControl {
    type Err = CoreError;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "data-protection" => Ok(Self::DataProtection),
            "native-shield" => Ok(Self::NativeShield),
            "vm-shield" => Ok(Self::VmShield),
            "diversity" => Ok(Self::Diversity),
            "integrity-graph" => Ok(Self::IntegrityGraph),
            "rasp-runtime" => Ok(Self::RaspRuntime),
            "attestation" => Ok(Self::Attestation),
            _ => Err(CoreError::InvalidRequest(format!(
                "unknown production control '{value}'"
            ))),
        }
    }
}

/// Explicit overrides only; None means apply the documented profile default.
/// Do not represent environment secrets or key material in this structure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProductionOverrides {
    pub data_protection: Option<bool>,
    pub native_shield: Option<bool>,
    pub vm_shield: Option<bool>,
    pub diversity: Option<bool>,
    pub integrity_graph: Option<bool>,
    pub rasp_runtime: Option<bool>,
    pub attestation: Option<bool>,
    /// The user-profile base name as asked for (round 8, R5: "custom",
    /// "standard", "hardened" or "maximum"), when the run came from a
    /// YAML profile file. `None` means the run came from the named
    /// `--profile` instead, so the requested profile is that name.
    /// This is a label for the evidence, not a control override: it
    /// never changes which controls resolve. Set by
    /// `ResolvedUserProfile::production_inputs`, read by
    /// `ProductionBuildContext::prepare_with_resolved_policy`.
    pub requested_profile: Option<String>,
    /// Round 10 phase B: whether the first boot must refuse
    /// fail-closed when the device cannot provide hardware
    /// Keystore (TEE or `StrongBox`). `None` means apply the
    /// profile default (`Hardened`/`Maximum` require hardware,
    /// `Standard` degrades with evidence — see
    /// `keystore_rewrap::require_hardware_keystore_for`). This is
    /// a profile option, not a control override: it never changes
    /// which controls resolve. Set by
    /// `ResolvedUserProfile::production_inputs`.
    pub require_hardware_keystore: Option<bool>,
}

impl ProductionOverrides {
    /// Reject contradictory or repeated CLI overrides rather than last-value-wins.
    ///
    /// # Errors
    ///
    /// Returns an error if the same control has already been specified.
    pub fn set(&mut self, control: ProductionControl, enabled: bool) -> Result<()> {
        let slot = match control {
            ProductionControl::DataProtection => &mut self.data_protection,
            ProductionControl::NativeShield => &mut self.native_shield,
            ProductionControl::VmShield => &mut self.vm_shield,
            ProductionControl::Diversity => &mut self.diversity,
            ProductionControl::IntegrityGraph => &mut self.integrity_graph,
            ProductionControl::RaspRuntime => &mut self.rasp_runtime,
            ProductionControl::Attestation => &mut self.attestation,
        };
        if slot.is_some() {
            return Err(CoreError::InvalidRequest(format!(
                "duplicate production control override '{}'",
                control.as_str()
            )));
        }
        *slot = Some(enabled);
        Ok(())
    }
}

/// Immutable effective selections, computed before APK parsing or any filesystem writes.
/// Mandatory defaults cannot be disabled by a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveProductionPolicy {
    pub profile: ProtectionProfile,
    enabled_mask: u8,
    /// Round 10 phase B: whether the first boot must refuse
    /// fail-closed when the device cannot provide hardware
    /// Keystore. Resolved from the profile default plus the
    /// explicit profile option (see `resolve`).
    require_hardware_keystore: bool,
}

impl EffectiveProductionPolicy {
    /// Resolve profile requirements and operator overrides, failing closed for downgrade attempts.
    ///
    /// # Errors
    ///
    /// Returns an error when an explicit override disables a mandatory control.
    pub fn resolve(profile: ProtectionProfile, overrides: &ProductionOverrides) -> Result<Self> {
        use ProductionControl as C;
        let hardened = profile != ProtectionProfile::Standard;
        let maximum = profile == ProtectionProfile::Maximum;
        let selections = [
            (C::DataProtection, hardened, overrides.data_protection),
            (C::NativeShield, maximum, overrides.native_shield),
            (C::VmShield, maximum, overrides.vm_shield),
            (C::Diversity, hardened, overrides.diversity),
            (C::IntegrityGraph, true, overrides.integrity_graph),
            (C::RaspRuntime, hardened, overrides.rasp_runtime),
            (C::Attestation, false, overrides.attestation),
        ];
        let mut enabled_mask = 0_u8;
        for (control, mandatory, override_value) in selections {
            if resolve_control(control.as_str(), mandatory, override_value)? {
                enabled_mask |= control.mask();
            }
        }
        Ok(Self {
            profile,
            enabled_mask,
            require_hardware_keystore: overrides
                .require_hardware_keystore
                .unwrap_or_else(|| crate::keystore_rewrap::require_hardware_keystore_for(profile)),
        })
    }

    #[must_use]
    pub const fn enabled(self, control: ProductionControl) -> bool {
        self.enabled_mask & control.mask() != 0
    }

    /// Round 11 Fase D, tarea 2: whether the attestation stage must
    /// promote only on `MEETS_STRONG_INTEGRITY` (the STRONG gate).
    /// The gate is on exactly when attestation is enabled and the
    /// profile is not Standard: Maximum requires STRONG whenever
    /// attestation runs (it is part of Maximum's definition, plan
    /// §6.2.4/§7.1), Hardened requires it when the user activates
    /// attestation, and Standard keeps the phase-G bar
    /// (`MEETS_DEVICE_INTEGRITY` + `PLAY_RECOGNIZED`, no STRONG).
    /// With attestation off the gate is off in every profile and
    /// the stage does not block.
    #[must_use]
    pub fn requires_strong_attestation(self) -> bool {
        self.enabled(ProductionControl::Attestation) && self.profile != ProtectionProfile::Standard
    }

    /// Round 10 phase B: whether the first boot must refuse
    /// fail-closed when the device cannot provide hardware
    /// Keystore (TEE or `StrongBox`).
    #[must_use]
    pub const fn require_hardware_keystore(self) -> bool {
        self.require_hardware_keystore
    }
}

fn resolve_control(name: &str, mandatory: bool, override_value: Option<bool>) -> Result<bool> {
    if mandatory && override_value == Some(false) {
        return Err(CoreError::InvalidRequest(format!(
            "profile requires control '{name}'; disabling it is forbidden"
        )));
    }
    Ok(mandatory || override_value.unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::{EffectiveProductionPolicy as P, ProductionControl as C, ProductionOverrides as O};
    use crate::ProtectionProfile;

    #[test]
    fn documented_profile_defaults_are_resolved_before_execution() {
        let standard = P::resolve(ProtectionProfile::Standard, &O::default());
        let hardened = P::resolve(ProtectionProfile::Hardened, &O::default());
        let maximum = P::resolve(ProtectionProfile::Maximum, &O::default());
        assert!(standard.is_ok() && hardened.is_ok() && maximum.is_ok());
        let standard = standard.unwrap_or_else(|_| unreachable!());
        let hardened = hardened.unwrap_or_else(|_| unreachable!());
        let maximum = maximum.unwrap_or_else(|_| unreachable!());
        assert!(standard.enabled(C::IntegrityGraph));
        assert!(!standard.enabled(C::DataProtection));
        assert!(!standard.enabled(C::NativeShield));
        assert!(!standard.enabled(C::VmShield));
        assert!(!standard.enabled(C::Diversity));
        assert!(!standard.enabled(C::RaspRuntime));
        assert!(!standard.enabled(C::Attestation));
        assert!(hardened.enabled(C::DataProtection));
        assert!(hardened.enabled(C::Diversity));
        assert!(hardened.enabled(C::RaspRuntime));
        assert!(!hardened.enabled(C::NativeShield));
        assert!(!hardened.enabled(C::VmShield));
        assert!(maximum.enabled(C::NativeShield));
        assert!(maximum.enabled(C::VmShield));
    }

    #[test]
    fn explicit_selection_is_required_even_in_standard_profile() {
        let mut overrides = O::default();
        assert!(overrides.set(C::VmShield, true).is_ok());
        assert!(overrides.set(C::Attestation, true).is_ok());
        let result = P::resolve(ProtectionProfile::Standard, &overrides);
        assert!(matches!(result, Ok(policy) if policy.enabled(C::VmShield)));
        assert!(matches!(result, Ok(policy) if policy.enabled(C::Attestation)));
    }

    #[test]
    fn attempts_to_downgrade_mandatory_controls_are_rejected() {
        for profile in [
            ProtectionProfile::Standard,
            ProtectionProfile::Hardened,
            ProtectionProfile::Maximum,
        ] {
            let mut overrides = O::default();
            assert!(overrides.set(C::IntegrityGraph, false).is_ok());
            assert!(P::resolve(profile, &overrides).is_err());
        }
        let mut overrides = O::default();
        assert!(overrides.set(C::RaspRuntime, false).is_ok());
        assert!(P::resolve(ProtectionProfile::Hardened, &overrides).is_err());
        let mut overrides = O::default();
        assert!(overrides.set(C::NativeShield, false).is_ok());
        assert!(P::resolve(ProtectionProfile::Maximum, &overrides).is_err());
    }

    #[test]
    fn duplicate_and_unknown_control_overrides_are_rejected() {
        let mut overrides = O::default();
        assert!(overrides.set(C::Diversity, true).is_ok());
        assert!(overrides.set(C::Diversity, false).is_err());
        assert!("native-shields".parse::<C>().is_err());
    }

    /// Round 11 Fase D, tarea 2: the STRONG gate is on exactly when
    /// attestation is enabled and the profile is not Standard —
    /// Maximum and Hardened with attestation on require STRONG,
    /// Standard with attestation on keeps the phase-G bar, and
    /// attestation off means no gate in any profile.
    #[test]
    fn strong_gate_requires_attestation_on_and_a_non_standard_profile() {
        let off = O::default();
        for profile in [
            ProtectionProfile::Standard,
            ProtectionProfile::Hardened,
            ProtectionProfile::Maximum,
        ] {
            let resolved = P::resolve(profile, &off).unwrap_or_else(|_| unreachable!());
            assert!(
                !resolved.requires_strong_attestation(),
                "attestation off must never arm the gate ({profile:?})"
            );
        }
        let mut on = O::default();
        assert!(on.set(C::Attestation, true).is_ok());
        let standard =
            P::resolve(ProtectionProfile::Standard, &on).unwrap_or_else(|_| unreachable!());
        assert!(
            !standard.requires_strong_attestation(),
            "Standard keeps the phase-G bar even with attestation on"
        );
        let hardened =
            P::resolve(ProtectionProfile::Hardened, &on).unwrap_or_else(|_| unreachable!());
        assert!(hardened.requires_strong_attestation());
        let maximum =
            P::resolve(ProtectionProfile::Maximum, &on).unwrap_or_else(|_| unreachable!());
        assert!(maximum.requires_strong_attestation());
    }

    /// Round 10 phase B: the hardware-Keystore requirement
    /// defaults by profile (Standard degrades, Hardened/Maximum
    /// require hardware) and an explicit option overrides the
    /// default either way.
    #[test]
    fn hardware_keystore_requirement_defaults_by_profile_and_is_overridable() {
        let standard = P::resolve(ProtectionProfile::Standard, &O::default())
            .unwrap_or_else(|_| unreachable!());
        assert!(!standard.require_hardware_keystore());
        let hardened = P::resolve(ProtectionProfile::Hardened, &O::default())
            .unwrap_or_else(|_| unreachable!());
        assert!(hardened.require_hardware_keystore());
        let maximum = P::resolve(ProtectionProfile::Maximum, &O::default())
            .unwrap_or_else(|_| unreachable!());
        assert!(maximum.require_hardware_keystore());
        let strict_standard = O {
            require_hardware_keystore: Some(true),
            ..O::default()
        };
        let resolved = P::resolve(ProtectionProfile::Standard, &strict_standard)
            .unwrap_or_else(|_| unreachable!());
        assert!(resolved.require_hardware_keystore());
        let lenient_hardened = O {
            require_hardware_keystore: Some(false),
            ..O::default()
        };
        let resolved = P::resolve(ProtectionProfile::Hardened, &lenient_hardened)
            .unwrap_or_else(|_| unreachable!());
        assert!(!resolved.require_hardware_keystore());
    }
}
