//! Silent key-corruption gate (round 10 phase D).
//!
//! A corruption verdict is **not** a risk level. The risk engine
//! already escalates a single Critical/Definitive signal to
//! `Critical`, and the default policy answers that with
//! `DenySensitiveOperation` — an explicit refusal. Corruption is
//! stricter and rarer: it destroys the derived content key for the
//! life of the process, and a false positive shows up as a broken
//! app with no explanation. So the gate only fires on **fused**
//! high-confidence evidence, never on one signal alone:
//!
//! * at least [`CorruptionPolicy::min_fused_signals`] distinct
//!   independent evidence **families** (default 2), or
//! * one confirmed `.so`/code-injection signal.
//!
//! Families, not signals, are counted: several signals can observe
//! the same underlying fact through different channels, and
//! counting them twice would let one fact corrupt. The
//! normalisation is deliberate and documented per family:
//!
//! * `tracer` — `debug.tracer_present` and
//!   `debug.self_ptrace_blocked` are the same fact (a tracer is
//!   attached), seen via `TracerPid` and via a failed self-ptrace.
//! * `jdwp` — `debug.jdwp_agent_present`,
//!   `debug.debugger_connected` and `debug.jdwp_transport_active`
//!   are the same fact (a JDWP debugger is attached).
//! * `hook.injected_library_count` is **not** a family at all: in
//!   the procfs path it is derived from the same maps evidence as
//!   `hook.frida_agent_present`, so counting it would double-count
//!   one Frida mapping into a fused verdict. It still feeds the
//!   risk score (and therefore `DenySensitiveOperation`); it just
//!   never corrupts, alone or fused.
//!
//! Root is never a family and never a confirmed injection: root
//! management artifacts (`system.root_management_artifacts`,
//! `system.privileged_binary_artifacts`) are not instrumentation,
//! and corrupting on root alone would brick legitimate rooted
//! users. A rooted device with Magisk and no instrumentation
//! yields no corruption verdict — that is the phase-D
//! false-positive test, and it must keep passing.

use crate::policy::CorruptionPolicy;
use crate::signal::SignalSet;
use serde::{Deserialize, Serialize};

/// Codes whose presence alone confirms code injection: native
/// observations independent of maps parsing. `hook.injected_library_count`
/// is deliberately absent (see the module docs): in the procfs path
/// it is derived from the same Frida maps evidence.
pub const CONFIRMED_INJECTION_CODES: &[&str] = &[
    "hook.inline_hook_evidence",
    "hook.import_table_redirect",
    "hook.code_page_hash_mismatch",
    "instrumentation.method_dispatch_changed",
];

/// The outcome of the corruption gate for one signal set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorruptionVerdict {
    /// Whether the derived content key must be corrupted.
    pub corrupt: bool,
    /// Independent evidence families observed, in first-seen order.
    pub fused_families: Vec<String>,
    /// Whether a confirmed-injection signal was observed.
    pub confirmed_injection: bool,
    /// The fused threshold that was applied.
    pub min_fused_signals: u8,
}

impl CorruptionVerdict {
    /// The signal codes that justified the verdict, for evidence.
    /// Empty when the verdict is not to corrupt.
    #[must_use]
    pub fn evidence_codes(&self) -> Vec<String> {
        if !self.corrupt {
            return Vec::new();
        }
        let mut codes: Vec<String> = self
            .fused_families
            .iter()
            .map(|family| format!("family:{family}"))
            .collect();
        if self.confirmed_injection {
            codes.push("confirmed-injection".to_owned());
        }
        codes
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct CorruptionGate;

impl CorruptionGate {
    /// Evaluate a signal set under the default corruption policy
    /// (enabled, at least two fused families).
    #[must_use]
    pub fn evaluate(signals: &SignalSet) -> CorruptionVerdict {
        Self::evaluate_with_policy(CorruptionPolicy::default(), signals)
    }

    /// Evaluate a signal set under a profile's corruption policy.
    /// A disabled policy never corrupts, whatever the signals say.
    #[must_use]
    pub fn evaluate_with_policy(
        policy: CorruptionPolicy,
        signals: &SignalSet,
    ) -> CorruptionVerdict {
        let mut families: Vec<&'static str> = Vec::new();
        let mut confirmed_injection = false;

        for signal in signals.signals() {
            if CONFIRMED_INJECTION_CODES.contains(&signal.code.as_str()) {
                confirmed_injection = true;
            }
            if let Some(family) = family_of(&signal.code) {
                if !families.contains(&family) {
                    families.push(family);
                }
            }
        }

        let fused_count = u8::try_from(families.len()).unwrap_or(u8::MAX);
        let corrupt =
            policy.enabled && (confirmed_injection || fused_count >= policy.min_fused_signals);

        CorruptionVerdict {
            corrupt,
            fused_families: families.iter().map(|family| (*family).to_owned()).collect(),
            confirmed_injection,
            min_fused_signals: policy.min_fused_signals,
        }
    }
}

/// Map a signal code to its independent evidence family, if it is
/// one. Codes not listed here (root artifacts, emulator hints,
/// integrity failures, weak smells) never count towards corruption.
fn family_of(code: &str) -> Option<&'static str> {
    match code {
        // Behavioral vectors share the family of the fact they
        // observe, so one renamed server seen through several
        // channels still counts once: protocol/shell/root
        // listeners are the listening-server fact, temp staging /
        // instrumentation process / unix socket are the
        // server-presence fact, agent threads and temp/deleted/
        // memfd mappings are the injected-code fact.
        "hook.frida_agent_present"
        | "hook.instrumentation_thread_present"
        | "hook.glib_thread_pair_present"
        | "hook.temp_library_mapped"
        | "hook.deleted_executable_mapping"
        | "hook.memfd_executable_mapping" => Some("frida-maps"),
        "hook.frida_default_port_listening"
        | "hook.frida_protocol_listening"
        | "hook.shell_owned_listener"
        | "hook.root_owned_loopback_listener" => Some("frida-port"),
        "hook.temp_executable_present"
        | "hook.instrumentation_process_present"
        | "hook.instrumentation_unix_socket"
        | "hook.temp_fd_open"
        | "hook.frida_server_present" => Some("frida-server"),
        "debug.tracer_present" | "debug.self_ptrace_blocked" => Some("tracer"),
        "hook.writable_executable_mapping" => Some("rwx-mapping"),
        "hook.xposed_framework_present" | "hook.xposed_artifact_present" => Some("xposed"),
        "hook.injected_library_present" => Some("injected-library"),
        "hook.substrate_present" => Some("substrate"),
        "hook.virtual_container_present" => Some("virtual-container"),
        "debug.jdwp_agent_present" | "debug.debugger_connected" | "debug.jdwp_transport_active" => {
            Some("jdwp")
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use crate::signal::{
        EvidenceStrength, RaspSignal, SignalCategory, SignalSeverity, SignalSource,
    };

    fn signal(code: &str) -> RaspSignal {
        RaspSignal::new(
            code,
            SignalCategory::HookInjection,
            SignalSeverity::High,
            EvidenceStrength::Strong,
            SignalSource::LinuxProcfs,
            "test signal",
        )
    }

    fn set(codes: &[&str]) -> SignalSet {
        let mut set = SignalSet::default();
        for code in codes {
            set.push(signal(code));
        }
        set
    }

    #[test]
    fn empty_signal_set_never_corrupts() {
        let verdict = CorruptionGate::evaluate(&SignalSet::default());
        assert!(!verdict.corrupt);
        assert_eq!(verdict.fused_families.len(), 0);
        assert!(!verdict.confirmed_injection);
    }

    #[test]
    fn one_family_never_corrupts() {
        for code in [
            "hook.frida_agent_present",
            "hook.frida_default_port_listening",
            "debug.tracer_present",
            "hook.writable_executable_mapping",
            "hook.xposed_framework_present",
            "hook.virtual_container_present",
            "debug.jdwp_agent_present",
        ] {
            let verdict = CorruptionGate::evaluate(&set(&[code]));
            assert!(!verdict.corrupt, "{code} alone must not corrupt");
        }
    }

    #[test]
    fn two_families_corrupt() {
        let verdict = CorruptionGate::evaluate(&set(&[
            "hook.frida_agent_present",
            "hook.frida_default_port_listening",
        ]));
        assert!(verdict.corrupt);
        assert_eq!(verdict.fused_families.len(), 2);
    }

    #[test]
    fn same_fact_twice_is_one_family() {
        // TracerPid + failed self-ptrace observe the same tracer.
        let verdict =
            CorruptionGate::evaluate(&set(&["debug.tracer_present", "debug.self_ptrace_blocked"]));
        assert!(!verdict.corrupt);
        assert_eq!(verdict.fused_families, vec!["tracer".to_owned()]);
        // JDWP agent in maps + debugger-connected is the same debugger.
        let verdict = CorruptionGate::evaluate(&set(&[
            "debug.jdwp_agent_present",
            "debug.debugger_connected",
        ]));
        assert!(!verdict.corrupt);
        assert_eq!(verdict.fused_families, vec!["jdwp".to_owned()]);
    }

    #[test]
    fn injected_library_count_is_not_a_family() {
        // It is derived from the same maps evidence as the Frida
        // agent signal in the procfs path; counting it would let a
        // single Frida mapping corrupt.
        let verdict = CorruptionGate::evaluate(&set(&[
            "hook.frida_agent_present",
            "hook.injected_library_count",
        ]));
        assert!(!verdict.corrupt);
        assert_eq!(verdict.fused_families, vec!["frida-maps".to_owned()]);
    }

    #[test]
    fn confirmed_injection_corrupts_alone() {
        for code in CONFIRMED_INJECTION_CODES {
            let verdict = CorruptionGate::evaluate(&set(&[code]));
            assert!(verdict.corrupt, "{code} alone must corrupt");
            assert!(verdict.confirmed_injection);
        }
    }

    #[test]
    fn root_signals_never_corrupt() {
        let verdict = CorruptionGate::evaluate(&set(&[
            "system.root_management_artifacts",
            "system.privileged_binary_artifacts",
            "system.bootloader_unlocked",
            "system.selinux_permissive",
        ]));
        assert!(!verdict.corrupt);
        assert_eq!(verdict.fused_families.len(), 0);
    }

    #[test]
    fn disabled_policy_never_corrupts() {
        let policy = CorruptionPolicy {
            enabled: false,
            min_fused_signals: 2,
        };
        let verdict = CorruptionGate::evaluate_with_policy(
            policy,
            &set(&[
                "hook.frida_agent_present",
                "hook.frida_default_port_listening",
            ]),
        );
        assert!(!verdict.corrupt);
    }

    #[test]
    fn higher_threshold_is_honoured() {
        let policy = CorruptionPolicy {
            enabled: true,
            min_fused_signals: 3,
        };
        let two = CorruptionGate::evaluate_with_policy(
            policy,
            &set(&[
                "hook.frida_agent_present",
                "hook.frida_default_port_listening",
            ]),
        );
        assert!(!two.corrupt);
        let three = CorruptionGate::evaluate_with_policy(
            policy,
            &set(&[
                "hook.frida_agent_present",
                "hook.frida_default_port_listening",
                "debug.tracer_present",
            ]),
        );
        assert!(three.corrupt);
    }
}
