use serde::{Deserialize, Serialize};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegritySeverity {
    Info,
    Warning,
    High,
    Critical,
}

/// Fase 1 (plan §2.4): the response a single protection module is
/// configured to take when its signal fires. This is the per-module
/// answer to "what happens when the module detects something", and
/// it is recorded in `guard.v1` alongside the module id and version
/// (see `AppliedModule` in `manifest.rs`). It is deliberately
/// separate from `IntegrityResponse`: that enum answers the
/// integrity graph ("what does a failed check do"), this one
/// answers one module ("what does this module do").
///
/// * `Close` — stop the process immediately and wipe keys first
///   (Maximum fixes this for every RASP/memory module; the M4
///   group implements the wipe, this scaffold only records it).
/// * `Degrade` — keep running with sensitive work refused.
/// * `Notify` — warn the user and keep running (Hardened's M4).
/// * `LogOnly` — record the signal and nothing else. The default:
///   a module with no configured response only records.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleResponse {
    Close,
    Degrade,
    Notify,
    #[default]
    LogOnly,
}

impl ModuleResponse {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Close => "close",
            Self::Degrade => "degrade",
            Self::Notify => "notify",
            Self::LogOnly => "log-only",
        }
    }
}

impl core::fmt::Display for ModuleResponse {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for ModuleResponse {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "close" => Ok(Self::Close),
            "degrade" => Ok(Self::Degrade),
            "notify" => Ok(Self::Notify),
            "log-only" => Ok(Self::LogOnly),
            _ => Err(format!(
                "unknown module response '{value}': expected 'close', 'degrade', 'notify' or 'log-only'"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityResponse {
    Continue,
    Report,
    RequireReverification,
    DenySensitiveOperation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponsePolicy {
    pub warning_response: IntegrityResponse,
    pub high_response: IntegrityResponse,
    pub critical_response: IntegrityResponse,
}

impl Default for ResponsePolicy {
    fn default() -> Self {
        Self {
            warning_response: IntegrityResponse::Report,
            high_response: IntegrityResponse::RequireReverification,
            critical_response: IntegrityResponse::DenySensitiveOperation,
        }
    }
}

impl ResponsePolicy {
    #[must_use]
    pub const fn response_for(&self, severity: IntegritySeverity) -> IntegrityResponse {
        match severity {
            IntegritySeverity::Info => IntegrityResponse::Continue,
            IntegritySeverity::Warning => self.warning_response,
            IntegritySeverity::High => self.high_response,
            IntegritySeverity::Critical => self.critical_response,
        }
    }
}
