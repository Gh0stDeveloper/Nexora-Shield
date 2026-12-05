//! Self-ptrace detection (round 10 phase D).
//!
//! A process that is already being traced cannot trace itself:
//! `ptrace(PTRACE_TRACEME)` on a traced process fails. That makes
//! a failed self-ptrace an independent tracer observation — it
//! catches tracers that hide `TracerPid`, which the status-file
//! check alone would miss.
//!
//! This crate never calls `ptrace` itself (it is
//! `#![forbid(unsafe_code)]` and portable): the native collector
//! performs the attempt on-device and feeds the outcome here as a
//! plain observation. `false` means "not attempted, or the attempt
//! succeeded" — both are no evidence, never clean proof. Only an
//! attempted-and-failed self-ptrace is a signal, and it shares the
//! `tracer` evidence family with `debug.tracer_present` in the
//! corruption gate: the two observe the same fact through
//! different channels, so together they are still one family.

use crate::signal::{
    EvidenceStrength, RaspSignal, SignalCategory, SignalSet, SignalSeverity, SignalSource,
};

/// The outcome of one self-ptrace attempt, as reported by the
/// native collector.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SelfPtraceObservation {
    /// Whether the collector attempted a self-ptrace.
    pub attempted: bool,
    /// Whether that attempt failed (the process is already traced).
    /// Meaningless when `attempted` is false.
    pub failed: bool,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SelfPtraceEvaluator;

impl SelfPtraceEvaluator {
    /// Evaluate one observation into at most one signal.
    #[must_use]
    pub fn evaluate(observation: &SelfPtraceObservation) -> SignalSet {
        let mut signals = SignalSet::default();

        if observation.attempted && observation.failed {
            signals.push(RaspSignal::new(
                "debug.self_ptrace_blocked",
                SignalCategory::Debug,
                SignalSeverity::Critical,
                EvidenceStrength::Definitive,
                SignalSource::NativeRuntime,
                "a self-ptrace attempt failed: the process is already being traced",
            ));
        }

        signals
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    #[test]
    fn failed_self_ptrace_is_a_signal() {
        let signals = SelfPtraceEvaluator::evaluate(&SelfPtraceObservation {
            attempted: true,
            failed: true,
        });
        assert_eq!(signals.len(), 1);
        assert_eq!(signals.signals()[0].code, "debug.self_ptrace_blocked");
        assert_eq!(signals.signals()[0].severity, SignalSeverity::Critical);
    }

    #[test]
    fn successful_self_ptrace_is_no_signal() {
        let signals = SelfPtraceEvaluator::evaluate(&SelfPtraceObservation {
            attempted: true,
            failed: false,
        });
        assert!(signals.is_empty());
    }

    #[test]
    fn unattempted_self_ptrace_is_no_signal() {
        let signals = SelfPtraceEvaluator::evaluate(&SelfPtraceObservation {
            attempted: false,
            failed: true,
        });
        assert!(signals.is_empty());
    }
}
