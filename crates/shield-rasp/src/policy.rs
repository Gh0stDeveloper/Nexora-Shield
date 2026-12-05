use crate::response::RaspResponse;
use crate::risk::{RiskLevel, RiskThresholds};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    Enforce,
    ReportOnly,
}

/// Per-profile silent key-corruption policy (round 10 phase D).
///
/// Corruption is configured by the profile, not by the risk level:
/// which fused signals destroy the derived content key and which
/// only report is a profile decision, recorded in evidence. The
/// gate itself lives in `crate::corruption`; this struct is only
/// its configuration. A threshold below 2 is rejected at compile
/// time: a single signal must never corrupt, whatever the profile
/// asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorruptionPolicy {
    /// Whether a fused high-confidence verdict may corrupt the key.
    /// `false` means fused signals fall back to the level-mapped
    /// response (normally `DenySensitiveOperation`).
    pub enabled: bool,
    /// Distinct independent evidence families required to corrupt
    /// (default 2). A confirmed `.so`/code-injection signal
    /// corrupts on its own regardless of this threshold.
    pub min_fused_signals: u8,
}

impl Default for CorruptionPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            min_fused_signals: 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySpec {
    pub mode: PolicyMode,
    pub thresholds: RiskThresholds,
    pub responses: BTreeMap<RiskLevel, RaspResponse>,
    /// Silent key-corruption configuration. Defaults to enabled
    /// with a two-family threshold; old stored policies without
    /// this field parse as the default.
    #[serde(default)]
    pub corruption: CorruptionPolicy,
}

impl Default for PolicySpec {
    fn default() -> Self {
        let responses = BTreeMap::from([
            (RiskLevel::Clean, RaspResponse::Continue),
            (RiskLevel::Observed, RaspResponse::Continue),
            (RiskLevel::Elevated, RaspResponse::Report),
            (RiskLevel::High, RaspResponse::RequireReverification),
            (RiskLevel::Critical, RaspResponse::DenySensitiveOperation),
        ]);

        Self {
            mode: PolicyMode::Enforce,
            thresholds: RiskThresholds::default(),
            responses,
            corruption: CorruptionPolicy::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledPolicy {
    mode: PolicyMode,
    thresholds: RiskThresholds,
    responses: BTreeMap<RiskLevel, RaspResponse>,
    corruption: CorruptionPolicy,
}

impl CompiledPolicy {
    pub fn compile(spec: PolicySpec) -> Result<Self, PolicyError> {
        if !spec.thresholds.is_valid() {
            return Err(PolicyError::InvalidThresholdOrder);
        }
        if spec.corruption.min_fused_signals < 2 {
            return Err(PolicyError::InvalidCorruptionThreshold);
        }

        for level in [
            RiskLevel::Clean,
            RiskLevel::Observed,
            RiskLevel::Elevated,
            RiskLevel::High,
            RiskLevel::Critical,
        ] {
            if !spec.responses.contains_key(&level) {
                return Err(PolicyError::MissingResponse(level));
            }
        }

        let ordered = [
            RiskLevel::Clean,
            RiskLevel::Observed,
            RiskLevel::Elevated,
            RiskLevel::High,
            RiskLevel::Critical,
        ];
        for pair in ordered.windows(2) {
            let left = spec
                .responses
                .get(&pair[0])
                .copied()
                .ok_or(PolicyError::MissingResponse(pair[0]))?;
            let right = spec
                .responses
                .get(&pair[1])
                .copied()
                .ok_or(PolicyError::MissingResponse(pair[1]))?;
            if right < left {
                return Err(PolicyError::NonMonotonicResponse {
                    lower: pair[0],
                    higher: pair[1],
                });
            }
        }

        Ok(Self {
            mode: spec.mode,
            thresholds: spec.thresholds,
            responses: spec.responses,
            corruption: spec.corruption,
        })
    }

    #[must_use]
    pub const fn mode(&self) -> PolicyMode {
        self.mode
    }

    #[must_use]
    pub const fn thresholds(&self) -> RiskThresholds {
        self.thresholds
    }

    /// The profile's silent key-corruption configuration.
    #[must_use]
    pub const fn corruption_policy(&self) -> CorruptionPolicy {
        self.corruption
    }

    #[must_use]
    pub fn response_for(&self, level: RiskLevel) -> RaspResponse {
        self.responses
            .get(&level)
            .copied()
            .unwrap_or(RaspResponse::DenySensitiveOperation)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    InvalidThresholdOrder,
    InvalidCorruptionThreshold,
    MissingResponse(RiskLevel),
    NonMonotonicResponse { lower: RiskLevel, higher: RiskLevel },
}

impl fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidThresholdOrder => {
                formatter.write_str("risk thresholds must be strictly increasing and non-zero")
            }
            Self::InvalidCorruptionThreshold => formatter.write_str(
                "corruption threshold must be at least 2 fused families: one signal never corrupts",
            ),
            Self::MissingResponse(level) => {
                write!(formatter, "policy is missing a response for {level:?}")
            }
            Self::NonMonotonicResponse { lower, higher } => write!(
                formatter,
                "policy response for {higher:?} is less restrictive than {lower:?}"
            ),
        }
    }
}

impl std::error::Error for PolicyError {}
