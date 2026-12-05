//! Round 10 phase D: silent key corruption on fused
//! high-confidence RASP signals, and the false-positive guard that
//! decides whether the corruption ships at all (plan §6.3, §12.1).
//!
//! The decisive test is `rooted_magisk_without_frida_starts_normal`:
//! a rooted device with Magisk artifacts and no instrumentation
//! must never corrupt. If that test ever fails, phase D is cut back
//! to "report only" and the corruption is not delivered.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_rasp::{
    evaluate_tamper, CompiledPolicy, CorruptionGate, CorruptionPolicy, DebugEvaluator,
    DebugObservation, EmulatorEvaluator, EmulatorObservation, FalsePositiveCase, FalsePositiveLab,
    FridaObservation, HookInjectionEvaluator, HookInjectionObservation, InstrumentationEvaluator,
    InstrumentationObservation, ModifiedSystemEvaluator, ModifiedSystemObservation, PolicyMode,
    PolicySpec, RaspResponse, ResponseEngine, RiskEngine, RiskLevel, RiskThresholds, SignalSet,
    XposedEvaluator, XposedObservation,
};

fn enforce_policy() -> CompiledPolicy {
    CompiledPolicy::compile(PolicySpec::default()).expect("default policy compiles")
}

fn report_only_policy() -> CompiledPolicy {
    CompiledPolicy::compile(PolicySpec {
        mode: PolicyMode::ReportOnly,
        ..PolicySpec::default()
    })
    .expect("report-only policy compiles")
}

fn corrupt_disabled_policy() -> CompiledPolicy {
    CompiledPolicy::compile(PolicySpec {
        corruption: CorruptionPolicy {
            enabled: false,
            min_fused_signals: 2,
        },
        ..PolicySpec::default()
    })
    .expect("corruption-disabled policy compiles")
}

/// Signals for a rooted device with Magisk, no instrumentation:
/// root-management artifacts, privileged binaries, unlocked
/// bootloader, permissive `SELinux` — and nothing else. This is the
/// simulated rooted environment without Frida.
fn rooted_without_frida_signals() -> SignalSet {
    ModifiedSystemEvaluator::evaluate(&ModifiedSystemObservation {
        bootloader_unlocked: true,
        verified_boot_not_green: false,
        selinux_permissive: true,
        system_partition_writable: false,
        root_management_artifact_count: 3,
        privileged_binary_artifact_count: 2,
    })
}

#[test]
fn rooted_magisk_without_frida_starts_normal() {
    let signals = rooted_without_frida_signals();
    assert!(!signals.is_empty(), "the fixture must actually see root");

    // The corruption gate must not fire on root alone.
    let verdict = CorruptionGate::evaluate(&signals);
    assert!(!verdict.corrupt);
    assert_eq!(verdict.fused_families.len(), 0);

    // The full decision must not be CorruptKey either.
    let policy = enforce_policy();
    let assessment = RiskEngine::new(policy.thresholds()).evaluate(&signals);
    let decision = ResponseEngine::decide_with_signals(&policy, &assessment, &signals);
    assert_ne!(decision.effective_response, RaspResponse::CorruptKey);
    assert!(!decision.corruption_triggered);

    // The false-positive lab agrees: a rooted device is capped at
    // RequireReverification (score 72: unlocked bootloader +
    // permissive SELinux + root artifacts), never a destructive
    // response.
    let report = FalsePositiveLab::run(
        &policy,
        &[FalsePositiveCase {
            name: "rooted Magisk, no instrumentation".to_owned(),
            signals,
            maximum_risk: RiskLevel::High,
            maximum_response: RaspResponse::RequireReverification,
        }],
    );
    assert_eq!(report.cases_passed, 1, "failures: {:?}", report.failures);
}

#[test]
fn rooted_magisk_with_frida_still_corrupts() {
    // Root + instrumentation is not "root alone": the same rooted
    // fixture plus Frida in maps and its port must corrupt.
    let mut signals = rooted_without_frida_signals();
    let frida = evaluate_tamper(
        &enforce_policy(),
        &FridaObservation {
            maps_text: "7f100000-7f200000 r-xp 00000000 00:00 0 /data/local/tmp/frida-agent-64.so\n"
                .to_owned(),
            status_text: "TracerPid:\t0\n".to_owned(),
            tcp_text: "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 0000000000000000 100 0 0 10 0\n".to_owned(),
            ..FridaObservation::default()
        },
    )
    .0;
    for signal in frida.signals() {
        signals.push(signal.clone());
    }
    let policy = enforce_policy();
    let assessment = RiskEngine::new(policy.thresholds()).evaluate(&signals);
    let decision = ResponseEngine::decide_with_signals(&policy, &assessment, &signals);
    assert_eq!(decision.effective_response, RaspResponse::CorruptKey);
}

#[test]
fn single_weak_signals_never_corrupt() {
    let policy = enforce_policy();
    let cases: Vec<SignalSet> = vec![
        // Frida default port alone.
        evaluate_tamper(
            &policy,
            &FridaObservation {
                tcp_text: "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 0000000000000000 100 0 0 10 0\n".to_owned(),
                ..FridaObservation::default()
            },
        )
        .0,
        // One rwx mapping alone.
        evaluate_tamper(
            &policy,
            &FridaObservation {
                maps_text: "7f200000-7f300000 rwxp 00000000 00:00 0 [anon]\n".to_owned(),
                ..FridaObservation::default()
            },
        )
        .0,
        // Xposed framework alone.
        XposedEvaluator::evaluate(&XposedObservation {
            maps_text: "7f100000-7f200000 r-xp 00000000 00:00 0 /system/lib64/libxposed_art.so\n"
                .to_owned(),
        }),
        // Emulator hints alone.
        EmulatorEvaluator::evaluate(&EmulatorObservation {
            generic_build_profile: true,
            emulator_device_profile: true,
            ..EmulatorObservation::default()
        }),
        // Debugger connected alone (JDWP, no tracer).
        DebugEvaluator::evaluate(&DebugObservation {
            debugger_connected: true,
            ..DebugObservation::default()
        }),
    ];
    for (index, signals) in cases.iter().enumerate() {
        assert!(!signals.is_empty(), "case {index} must carry a signal");
        let assessment = RiskEngine::new(policy.thresholds()).evaluate(signals);
        let decision = ResponseEngine::decide_with_signals(&policy, &assessment, signals);
        assert_ne!(
            decision.effective_response,
            RaspResponse::CorruptKey,
            "case {index} must not corrupt"
        );
        assert!(!decision.corruption_triggered, "case {index}");
    }
}

#[test]
fn fused_frida_maps_plus_port_corrupts() {
    let policy = enforce_policy();
    let (signals, _, decision) = evaluate_tamper(
        &policy,
        &FridaObservation {
            maps_text: "7f100000-7f200000 r-xp 00000000 00:00 0 /data/local/tmp/frida-agent-64.so\n"
                .to_owned(),
            status_text: "TracerPid:\t0\n".to_owned(),
            tcp_text: "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 0000000000000000 100 0 0 10 0\n".to_owned(),
            ..FridaObservation::default()
        },
    );
    assert_eq!(decision.effective_response, RaspResponse::CorruptKey);
    assert!(decision.corruption_triggered);
    assert_eq!(decision.corruption_evidence.len(), 2);
    assert!(signals.len() >= 2);
}

#[test]
fn confirmed_injection_alone_corrupts() {
    let policy = enforce_policy();
    for observation in [
        HookInjectionObservation {
            code_page_hash_mismatch: true,
            ..HookInjectionObservation::default()
        },
        HookInjectionObservation {
            inline_hook_evidence: true,
            ..HookInjectionObservation::default()
        },
        HookInjectionObservation {
            import_table_redirect: true,
            ..HookInjectionObservation::default()
        },
    ] {
        let signals = HookInjectionEvaluator::evaluate(&observation);
        let assessment = RiskEngine::new(policy.thresholds()).evaluate(&signals);
        let decision = ResponseEngine::decide_with_signals(&policy, &assessment, &signals);
        assert_eq!(
            decision.effective_response,
            RaspResponse::CorruptKey,
            "confirmed injection must corrupt alone"
        );
    }
    let dispatch = InstrumentationEvaluator::evaluate(&InstrumentationObservation {
        method_dispatch_changed: true,
        ..InstrumentationObservation::default()
    });
    let assessment = RiskEngine::new(policy.thresholds()).evaluate(&dispatch);
    let decision = ResponseEngine::decide_with_signals(&policy, &assessment, &dispatch);
    assert_eq!(decision.effective_response, RaspResponse::CorruptKey);
}

#[test]
fn injected_library_count_alone_does_not_corrupt() {
    // Derived from the same maps evidence as the Frida agent
    // signal in the procfs path; it must never be the second
    // family that tips a single Frida mapping into corruption.
    let policy = enforce_policy();
    let signals = HookInjectionEvaluator::evaluate(&HookInjectionObservation {
        injected_library_count: 1,
        ..HookInjectionObservation::default()
    });
    assert_eq!(signals.len(), 1);
    let assessment = RiskEngine::new(policy.thresholds()).evaluate(&signals);
    let decision = ResponseEngine::decide_with_signals(&policy, &assessment, &signals);
    assert_ne!(decision.effective_response, RaspResponse::CorruptKey);
}

#[test]
fn report_only_and_disabled_profiles_never_corrupt() {
    let fused = evaluate_tamper(
        &enforce_policy(),
        &FridaObservation {
            maps_text: "7f100000-7f200000 r-xp 00000000 00:00 0 /data/local/tmp/frida-agent-64.so\n"
                .to_owned(),
            status_text: "TracerPid:\t71\n".to_owned(),
            tcp_text: "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 0000000000000000 100 0 0 10 0\n".to_owned(),
            ..FridaObservation::default()
        },
    )
    .0;
    for policy in [report_only_policy(), corrupt_disabled_policy()] {
        let assessment = RiskEngine::new(policy.thresholds()).evaluate(&fused);
        let decision = ResponseEngine::decide_with_signals(&policy, &assessment, &fused);
        assert_ne!(
            decision.effective_response,
            RaspResponse::CorruptKey,
            "mode {:?} must never corrupt",
            policy.mode()
        );
    }
}

#[test]
fn corruption_threshold_below_two_is_rejected() {
    let spec = PolicySpec {
        corruption: CorruptionPolicy {
            enabled: true,
            min_fused_signals: 1,
        },
        ..PolicySpec::default()
    };
    assert!(CompiledPolicy::compile(spec).is_err());
}

#[test]
fn old_policy_json_without_corruption_field_parses_as_default() {
    // Policies stored in APK guards before phase D carry no
    // "corruption" field; they must still parse, as the default.
    let json = serde_json::json!({
        "mode": "enforce",
        "thresholds": { "elevated": 20, "high": 45, "critical": 80 },
        "responses": {
            "clean": "continue",
            "observed": "continue",
            "elevated": "report",
            "high": "require_reverification",
            "critical": "deny_sensitive_operation",
        },
    });
    let spec: PolicySpec = serde_json::from_value(json).expect("old policy parses");
    assert_eq!(spec.corruption, CorruptionPolicy::default());
    let policy = CompiledPolicy::compile(spec).expect("old policy compiles");
    assert_eq!(policy.corruption_policy(), CorruptionPolicy::default());
}

#[test]
fn thresholds_must_be_valid_for_compilation() {
    let spec = PolicySpec {
        thresholds: RiskThresholds {
            elevated: 80,
            high: 45,
            critical: 20,
        },
        ..PolicySpec::default()
    };
    assert!(CompiledPolicy::compile(spec).is_err());
}
