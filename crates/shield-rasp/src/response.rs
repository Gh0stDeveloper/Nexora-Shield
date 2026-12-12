use crate::corruption::CorruptionGate;
use crate::policy::{CompiledPolicy, PolicyMode};
use crate::risk::{RiskAssessment, RiskLevel};
use crate::signal::SignalSet;
use serde::{Deserialize, Serialize};

/// The runtime's answer to a RASP assessment, most severe last.
/// The ordering is load-bearing: `ResponseEngine` caps the
/// effective response at `Report` in `ReportOnly` mode with
/// `min`, and `CompiledPolicy` requires level-mapped responses
/// to be non-decreasing. `CorruptKey` is the most severe answer
/// and is therefore last.
///
/// `CorruptKey` is never a level-mapped response: no risk level
/// maps to it in any policy. It only comes from the fused
/// corruption gate (`crate::corruption`) via
/// [`ResponseEngine::decide_with_signals`], when at least two
/// independent high-confidence evidence families — or one
/// confirmed injection signal — fire. A single signal, however
/// strong, can only ever reach `DenySensitiveOperation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RaspResponse {
    Continue,
    Report,
    RequireReverification,
    DenySensitiveOperation,
    CorruptKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseDecision {
    pub risk_level: RiskLevel,
    pub score: u32,
    pub configured_response: RaspResponse,
    pub effective_response: RaspResponse,
    pub policy_mode: PolicyMode,
    pub signals_evaluated: usize,
    /// Whether the fused corruption gate fired for this decision.
    /// `false` in every decision produced by [`ResponseEngine::decide`].
    #[serde(default)]
    pub corruption_triggered: bool,
    /// The evidence that justified corruption (`family:<name>` entries
    /// and/or `confirmed-injection`). Empty unless corruption fired.
    #[serde(default)]
    pub corruption_evidence: Vec<String>,
    /// Whether the caller must poison the content derivation
    /// (Fase 1 Grupo 2). Legacy fused corruption sets this with
    /// `deny_operation == false` (the operation proceeds and
    /// fails at the content decrypt); a module `Close` response
    /// sets both. Defaults false for old serialized decisions.
    #[serde(default)]
    pub poison_key: bool,
    /// Whether the caller must deny the protected operation
    /// outright (Fase 1 Grupo 2 module `Close`/`Degrade`, and
    /// the legacy deny/reverify responses).
    #[serde(default)]
    pub deny_operation: bool,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ResponseEngine;

impl ResponseEngine {
    #[must_use]
    pub fn decide(policy: &CompiledPolicy, assessment: &RiskAssessment) -> ResponseDecision {
        let configured_response = policy.response_for(assessment.level);
        let effective_response = match policy.mode() {
            PolicyMode::Enforce => configured_response,
            PolicyMode::ReportOnly => configured_response.min(RaspResponse::Report),
        };

        ResponseDecision {
            risk_level: assessment.level,
            score: assessment.score,
            configured_response,
            effective_response,
            policy_mode: policy.mode(),
            signals_evaluated: assessment.signals_evaluated,
            corruption_triggered: false,
            corruption_evidence: Vec::new(),
            poison_key: false,
            deny_operation: matches!(
                effective_response,
                RaspResponse::RequireReverification | RaspResponse::DenySensitiveOperation
            ),
        }
    }

    /// Decide from a risk assessment **and** the signals behind it.
    ///
    /// Starts from [`ResponseEngine::decide`] and then applies the
    /// fused corruption gate. When the gate fires in `Enforce`
    /// mode, both the configured and the effective response become
    /// `CorruptKey`: the native runtime must then corrupt the
    /// derived content key silently (see
    /// `nexora_shield_native::RuntimeApkGuard::apply_response`).
    /// In `ReportOnly` mode the gate can never corrupt — the
    /// effective response is capped at `Report` like every other
    /// response, and the configured response still records that
    /// corruption was the gated answer.
    #[must_use]
    pub fn decide_with_signals(
        policy: &CompiledPolicy,
        assessment: &RiskAssessment,
        signals: &SignalSet,
    ) -> ResponseDecision {
        let mut decision = Self::decide(policy, assessment);
        let verdict = CorruptionGate::evaluate_with_policy(policy.corruption_policy(), signals);
        if verdict.corrupt {
            decision.corruption_triggered = true;
            decision.corruption_evidence = verdict.evidence_codes();
            decision.configured_response = RaspResponse::CorruptKey;
            decision.effective_response = match policy.mode() {
                PolicyMode::Enforce => RaspResponse::CorruptKey,
                PolicyMode::ReportOnly => RaspResponse::Report,
            };
            // Legacy fused corruption poisons and lets the
            // operation proceed to fail at the decrypt; it does
            // not deny outright (that is the module Close
            // semantics in `crate::modules`).
            decision.poison_key = policy.mode() == PolicyMode::Enforce;
            decision.deny_operation = false;
        }
        decision
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use crate::policy::PolicySpec;
    use crate::risk::RiskEngine;
    use crate::signal::{
        EvidenceStrength, RaspSignal, SignalCategory, SignalSeverity, SignalSource,
    };

    fn policy() -> CompiledPolicy {
        CompiledPolicy::compile(PolicySpec::default()).expect("default policy compiles")
    }

    fn signal(code: &str) -> RaspSignal {
        RaspSignal::new(
            code,
            SignalCategory::HookInjection,
            SignalSeverity::Critical,
            EvidenceStrength::Definitive,
            SignalSource::LinuxProcfs,
            "test signal",
        )
    }

    fn decide_for(codes: &[&str]) -> ResponseDecision {
        let mut signals = SignalSet::default();
        for code in codes {
            signals.push(signal(code));
        }
        let assessment = RiskEngine::new(policy().thresholds()).evaluate(&signals);
        ResponseEngine::decide_with_signals(&policy(), &assessment, &signals)
    }

    #[test]
    fn single_critical_signal_denies_but_never_corrupts() {
        let decision = decide_for(&["hook.frida_agent_present"]);
        assert_eq!(
            decision.effective_response,
            RaspResponse::DenySensitiveOperation
        );
        assert!(!decision.corruption_triggered);
        assert_eq!(decision.corruption_evidence.len(), 0);
    }

    #[test]
    fn fused_signals_corrupt_in_enforce_mode() {
        let decision = decide_for(&[
            "hook.frida_agent_present",
            "hook.frida_default_port_listening",
        ]);
        assert_eq!(decision.configured_response, RaspResponse::CorruptKey);
        assert_eq!(decision.effective_response, RaspResponse::CorruptKey);
        assert!(decision.corruption_triggered);
        assert_eq!(decision.corruption_evidence.len(), 2);
    }

    #[test]
    fn report_only_mode_never_corrupts() {
        let spec = PolicySpec {
            mode: PolicyMode::ReportOnly,
            ..PolicySpec::default()
        };
        let policy = CompiledPolicy::compile(spec).expect("report-only policy compiles");
        let mut signals = SignalSet::default();
        signals.push(signal("hook.frida_agent_present"));
        signals.push(signal("hook.frida_default_port_listening"));
        let assessment = RiskEngine::new(policy.thresholds()).evaluate(&signals);
        let decision = ResponseEngine::decide_with_signals(&policy, &assessment, &signals);
        assert_eq!(decision.configured_response, RaspResponse::CorruptKey);
        assert_eq!(decision.effective_response, RaspResponse::Report);
        assert!(decision.corruption_triggered);
    }

    #[test]
    fn corruption_disabled_by_profile_falls_back_to_deny() {
        use crate::policy::CorruptionPolicy;
        let spec = PolicySpec {
            corruption: CorruptionPolicy {
                enabled: false,
                min_fused_signals: 2,
            },
            ..PolicySpec::default()
        };
        let policy = CompiledPolicy::compile(spec).expect("policy compiles");
        let mut signals = SignalSet::default();
        signals.push(signal("hook.frida_agent_present"));
        signals.push(signal("hook.frida_default_port_listening"));
        let assessment = RiskEngine::new(policy.thresholds()).evaluate(&signals);
        let decision = ResponseEngine::decide_with_signals(&policy, &assessment, &signals);
        assert_eq!(
            decision.effective_response,
            RaspResponse::DenySensitiveOperation
        );
        assert!(!decision.corruption_triggered);
    }

    #[test]
    fn corrupt_key_is_the_most_severe_response() {
        assert!(RaspResponse::CorruptKey > RaspResponse::DenySensitiveOperation);
        assert_eq!(
            RaspResponse::CorruptKey.min(RaspResponse::Report),
            RaspResponse::Report
        );
    }
}
