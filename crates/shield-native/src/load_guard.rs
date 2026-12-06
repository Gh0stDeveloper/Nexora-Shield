//! Load-time observation for the fused RASP decision (round 11
//! Fase C tarea 4).
//!
//! The production RASP decision (`decision()` in
//! `runtime_guard_jni`) runs at `nStart`, after the `.so` is
//! already loaded. A debugger that is present when the `.so`
//! loads and lets go before `nStart` therefore leaves no trace
//! in the start-time observation: `TracerPid` is 0 again,
//! `Debug.isDebuggerConnected` is false again, and the JDWP
//! agent may already be unmapped. This module closes that
//! window by recording the same debug evidence once, at load
//! time, and fusing it into the start-time observation before
//! the policy decides.
//!
//! What is recorded (nothing else):
//! * `TracerPid` from `/proc/self/status` — a native tracer
//!   attached at load.
//! * `Debug.isDebuggerConnected` / `Debug.waitingForDebugger`
//!   — a JDWP debugger attached, or awaited, at load.
//! * The `/proc/self/maps` lines that load the JDWP agent
//!   library — the same detector `evaluate_frida` already runs
//!   on the start-time maps (`detect_jdwp_agent_in_maps`).
//!
//! What is deliberately NOT recorded here:
//! * No self-ptrace probe. A safe self-ptrace needs a forked
//!   child, and forking inside `JNI_OnLoad` in a live JVM is
//!   unsafe; the collector does not provide it, so the field
//!   stays false here exactly as it does at `nStart`.
//! * No policy, no decision, no poison. The load observation
//!   is only evidence: it is fused into the `nStart`
//!   observation, and the guard verified there applies its own
//!   policy. A profile that disables corruption is therefore
//!   honoured for load-time evidence exactly as for
//!   start-time evidence, and without `nStart` no protected
//!   content opens at all, so nothing is lost by not deciding
//!   at load.
//!
//! Collection is fail-open and silent: unreadable procfs files
//! or a missing `android/os/Debug` class (a host JVM) yield an
//! empty observation, never an error, never a log line, and
//! never a `JNI_ERR`. No new plaintext literal names the check:
//! every string this module needs (`/proc/self/status`,
//! `/proc/self/maps`, the `Debug` method names) is already in
//! the binary through the start-time collector.
//!
//! Fusion semantics (the profile's real policy, unchanged):
//! the debug fields OR together — a non-zero tracer at load or
//! at start, a connected debugger at load or at start — and the
//! load-time JDWP lines join the start-time maps, so the same
//! detectors see them. The corruption gate deduplicates by
//! family (`CorruptionGate`): the same fact seen at load and at
//! start still counts as ONE family, so there is no double
//! counting; a debugger seen only at load still contributes
//! its family. A single family still only denies, never
//! corrupts — exactly as a single start-time signal does.

use std::io::Read;
use std::sync::OnceLock;

use jni::JNIEnv;
#[cfg(any(feature = "android-runtime", test))]
use nexora_shield_rasp::DebugObservation;
use nexora_shield_rasp::{detect_jdwp_agent_in_maps, parse_tracer_pid};

/// The debug evidence observed when the runtime `.so` loaded.
///
/// Only the JDWP agent mapping lines are kept from `/proc/self/maps`,
/// not the whole text: the maps are megabytes, and the JDWP lines
/// are the only load-time maps evidence the fusion needs. The
/// tracer and the `Debug` flags are scalars.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct LoadObservation {
    /// Non-zero when a tracer was attached at load.
    pub(crate) tracer_pid: Option<u32>,
    /// `Debug.isDebuggerConnected` at load.
    pub(crate) debugger_connected: bool,
    /// `Debug.waitingForDebugger` at load.
    pub(crate) waiting_for_debugger: bool,
    /// The maps lines that loaded the JDWP agent at load.
    pub(crate) jdwp_agent_lines: Vec<String>,
}

impl LoadObservation {
    /// Build an observation from already-read procfs text plus the
    /// `Debug` flags. Pure (no JVM, no filesystem): the unit tests
    /// drive the whole fusion through this constructor.
    #[must_use]
    pub(crate) fn from_texts(
        status_text: &str,
        maps_text: &str,
        debugger_connected: bool,
        waiting_for_debugger: bool,
    ) -> Self {
        Self {
            tracer_pid: parse_tracer_pid(status_text),
            debugger_connected,
            waiting_for_debugger,
            jdwp_agent_lines: detect_jdwp_agent_in_maps(maps_text),
        }
    }

    /// True when no load-time debug evidence was observed.
    /// Test-only: the production fusion reads the fields
    /// directly through `merge_debug` / `merged_maps`.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.tracer_pid.is_none_or(|pid| pid == 0)
            && !self.debugger_connected
            && !self.waiting_for_debugger
            && self.jdwp_agent_lines.is_empty()
    }

    /// Fuse this load-time observation into a start-time debug
    /// observation, before the policy decides. Fields OR: a
    /// non-zero tracer at either moment, a connected debugger at
    /// either moment, waiting at either moment. The
    /// `application_debuggable` flag and the JDWP transport flag
    /// come from the start observation — the load collector has
    /// no package context and never sets them.
    ///
    /// Only the Android runtime path (`decision()`) and the
    /// unit tests below call this: without the
    /// `android-runtime` feature the guard JNI module is not
    /// compiled in.
    #[cfg(any(feature = "android-runtime", test))]
    #[must_use]
    pub(crate) fn merge_debug(&self, start: &DebugObservation) -> DebugObservation {
        let tracer_pid = match (self.tracer_pid, start.tracer_pid) {
            (Some(load), _) if load != 0 => Some(load),
            (_, start_pid) => start_pid,
        };
        DebugObservation {
            application_debuggable: start.application_debuggable,
            debugger_connected: self.debugger_connected || start.debugger_connected,
            waiting_for_debugger: self.waiting_for_debugger || start.waiting_for_debugger,
            jdwp_transport_active: start.jdwp_transport_active,
            tracer_pid,
        }
    }

    /// Fuse the load-time JDWP agent lines into start-time maps
    /// text, so the maps detectors see them. Lines already
    /// present at start are not duplicated (the signal set
    /// would dedupe them anyway, but the text stays honest).
    /// The appended lines are lowercased, matching the
    /// start-time maps text the collector lowercases.
    ///
    /// Only the Android runtime path (`decision()`) and the
    /// unit tests below call this (see `merge_debug`).
    #[cfg(any(feature = "android-runtime", test))]
    #[must_use]
    pub(crate) fn merged_maps(&self, mut maps: String) -> String {
        for line in &self.jdwp_agent_lines {
            let lower = line.to_ascii_lowercase();
            if !maps.contains(lower.as_str()) {
                if !maps.ends_with('\n') && !maps.is_empty() {
                    maps.push('\n');
                }
                maps.push_str(&lower);
                maps.push('\n');
            }
        }
        maps
    }
}

/// The single load-time observation for this process, recorded by
/// `JNI_OnLoad` and read by the `nStart` decision. `OnceLock`
/// because the `.so` loads once; a second record attempt keeps
/// the first observation.
static LOAD_OBSERVATION: OnceLock<LoadObservation> = OnceLock::new();

/// The load-time observation, if `JNI_OnLoad` recorded one.
///
/// Only the Android runtime path (`decision()`) and the unit
/// tests below read it (see `merge_debug`).
#[cfg(any(feature = "android-runtime", test))]
#[must_use]
pub(crate) fn get() -> Option<&'static LoadObservation> {
    LOAD_OBSERVATION.get()
}

/// Collect the load-time observation and store it. Fail-open and
/// silent by construction: every step that can fail yields
/// "no evidence" instead of an error, any pending JNI exception
/// from a failed `Debug` call is cleared, and this function
/// never returns an error — `JNI_OnLoad` must never fail the
/// load over this observation.
pub(crate) fn record(env: &mut JNIEnv<'_>) {
    let status = read_limited("/proc/self/status", 64 * 1024);
    let maps = read_limited("/proc/self/maps", 4 * 1024 * 1024);
    let connected = debug_flag(env, "isDebuggerConnected");
    let waiting = debug_flag(env, "waitingForDebugger");
    let observation = LoadObservation::from_texts(&status, &maps, connected, waiting);
    let _ = LOAD_OBSERVATION.set(observation);
}

/// One `Debug` boolean flag, fail-open: a missing class or
/// method (a host JVM has no `android/os/Debug`) is no
/// evidence, not an error. A failed call may leave a pending
/// JNI exception behind; it is cleared so later JNI calls in
/// `JNI_OnLoad` keep working.
fn debug_flag(env: &mut JNIEnv<'_>, method: &str) -> bool {
    if let Ok(value) = env
        .call_static_method("android/os/Debug", method, "()Z", &[])
        .and_then(jni::objects::JValueOwned::z)
    {
        value
    } else {
        let _ = env.exception_clear();
        false
    }
}

/// Read a procfs file up to `limit` bytes, fail-open: any error
/// (missing file, over-long read, invalid UTF-8) yields an empty
/// string, i.e. no evidence.
fn read_limited(path: &str, limit: u64) -> String {
    let Ok(file) = std::fs::File::open(path) else {
        return String::new();
    };
    let mut bytes = Vec::new();
    if file.take(limit + 1).read_to_end(&mut bytes).is_err() {
        return String::new();
    }
    if u64::try_from(bytes.len()).map_or(true, |len| len > limit) {
        return String::new();
    }
    String::from_utf8(bytes).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::*;
    use nexora_shield_rasp::{
        CompiledPolicy, DebugEvaluator, EmulatorEvaluator, EmulatorObservation, FridaObservation,
        HookInjectionEvaluator, HookInjectionObservation, PolicySpec, RaspResponse, ResponseEngine,
        RiskEngine, SignalSet,
    };

    const CLEAN_MAPS: &str = "7f000000-7f001000 r--p 00000000 00:00 0 /system/lib64/libc.so\n\
         7f001000-7f002000 r-xp 00000000 00:00 0 /system/lib64/libart.so\n";
    const CLEAN_STATUS: &str = "Name:\ttest\nTracerPid:\t0\n";
    const JDWP_MAPS: &str = "7f100000-7f200000 r-xp 00000000 00:00 0 /system/lib64/libjdwp.so\n";
    const FRIDA_MAPS: &str =
        "7f100000-7f200000 r-xp 00000000 00:00 0 /data/local/tmp/frida-agent-64.so\n";

    fn policy() -> CompiledPolicy {
        CompiledPolicy::compile(PolicySpec::default()).expect("default policy compiles")
    }

    /// The production composition (`RuntimeApkGuard::evaluate_procfs`),
    /// over the fused observations: procfs signals, then the debug,
    /// emulator and hook evaluators, then risk and response. The
    /// fusion under test is the merge that feeds this composition;
    /// the composition itself is the phase-D path, unchanged.
    fn decide(
        policy: &CompiledPolicy,
        load: Option<&LoadObservation>,
        debug: &DebugObservation,
        procfs: &FridaObservation,
    ) -> (SignalSet, nexora_shield_rasp::ResponseDecision) {
        let debug = match load {
            Some(load) => load.merge_debug(debug),
            None => *debug,
        };
        let mut procfs = procfs.clone();
        if let Some(load) = load {
            procfs.maps_text = load.merged_maps(std::mem::take(&mut procfs.maps_text));
        }
        let mut signals = nexora_shield_rasp::evaluate_frida(&procfs);
        signals.extend(DebugEvaluator::evaluate(&debug).signals().iter().cloned());
        signals.extend(
            EmulatorEvaluator::evaluate(&EmulatorObservation::default())
                .signals()
                .iter()
                .cloned(),
        );
        signals.extend(
            HookInjectionEvaluator::evaluate(&HookInjectionObservation::default())
                .signals()
                .iter()
                .cloned(),
        );
        let assessment = RiskEngine::new(policy.thresholds()).evaluate(&signals);
        let decision = ResponseEngine::decide_with_signals(policy, &assessment, &signals);
        (signals, decision)
    }

    fn clean_debug() -> DebugObservation {
        DebugObservation {
            tracer_pid: Some(0),
            ..DebugObservation::default()
        }
    }

    fn clean_procfs() -> FridaObservation {
        FridaObservation {
            maps_text: CLEAN_MAPS.to_owned(),
            status_text: CLEAN_STATUS.to_owned(),
            ..FridaObservation::default()
        }
    }

    #[test]
    fn no_observation_before_jni_onload_records_one() {
        // Nothing records in a host test process (that needs a
        // JVM calling `JNI_OnLoad`), so the static starts empty.
        assert!(get().is_none());
    }

    #[test]
    fn from_texts_parses_tracer_and_jdwp_lines() {
        let load =
            LoadObservation::from_texts("Name:\ttest\nTracerPid:\t71\n", JDWP_MAPS, false, false);
        assert_eq!(load.tracer_pid, Some(71));
        assert!(!load.debugger_connected);
        assert_eq!(load.jdwp_agent_lines.len(), 1);
        assert!(!load.is_empty());

        let clean = LoadObservation::from_texts(CLEAN_STATUS, CLEAN_MAPS, false, false);
        assert_eq!(clean.tracer_pid, Some(0));
        assert_eq!(clean.jdwp_agent_lines.len(), 0);
        assert!(clean.is_empty());

        let unreadable = LoadObservation::from_texts("", "", false, false);
        assert_eq!(unreadable.tracer_pid, None);
        assert!(unreadable.is_empty());
    }

    #[test]
    fn merge_debug_ors_each_field() {
        let load = LoadObservation::from_texts("TracerPid:\t71\n", CLEAN_MAPS, true, false);
        let merged = load.merge_debug(&clean_debug());
        assert_eq!(merged.tracer_pid, Some(71));
        assert!(merged.debugger_connected);
        assert!(!merged.waiting_for_debugger);
        // The start observation wins when the load one is clean.
        let clean_load = LoadObservation::from_texts(CLEAN_STATUS, CLEAN_MAPS, false, false);
        let start = DebugObservation {
            tracer_pid: Some(0),
            debugger_connected: true,
            waiting_for_debugger: true,
            ..DebugObservation::default()
        };
        let merged = clean_load.merge_debug(&start);
        assert_eq!(merged.tracer_pid, Some(0));
        assert!(merged.debugger_connected);
        assert!(merged.waiting_for_debugger);
        // A non-zero start tracer survives a clean load.
        let start_traced = DebugObservation {
            tracer_pid: Some(55),
            ..DebugObservation::default()
        };
        assert_eq!(clean_load.merge_debug(&start_traced).tracer_pid, Some(55));
    }

    #[test]
    fn merged_maps_appends_only_missing_jdwp_lines() {
        let load = LoadObservation::from_texts(CLEAN_STATUS, JDWP_MAPS, false, false);
        let merged = load.merged_maps(CLEAN_MAPS.to_owned());
        assert!(merged.contains("libjdwp.so"));
        assert!(merged.starts_with(CLEAN_MAPS));
        // A second merge of the same lines adds nothing: the
        // same fact seen at load and at start stays one signal.
        let merged_twice = load.merged_maps(merged);
        assert_eq!(merged_twice.matches("libjdwp.so").count(), 1);
        // A load observation with no JDWP lines leaves the maps
        // byte-identical.
        let clean = LoadObservation::from_texts(CLEAN_STATUS, CLEAN_MAPS, false, false);
        assert_eq!(clean.merged_maps(CLEAN_MAPS.to_owned()), CLEAN_MAPS);
    }

    /// (c) No debugger at load or at start: the fused decision
    /// is a clean continue, exactly as before this task.
    #[test]
    fn clean_load_and_clean_start_continue() {
        let load = LoadObservation::from_texts(CLEAN_STATUS, CLEAN_MAPS, false, false);
        let (signals, decision) = decide(&policy(), Some(&load), &clean_debug(), &clean_procfs());
        assert_eq!(decision.effective_response, RaspResponse::Continue);
        assert!(!decision.corruption_triggered);
        assert_eq!(signals.len(), 0);
    }

    /// (a) A debugger seen ONLY at load (one family — the tracer)
    /// denies without corrupting, exactly as a single start-time
    /// signal does. The load window is closed: the process no
    /// longer looks clean, but one fact alone never corrupts.
    #[test]
    fn load_only_tracer_denies_without_corrupting() {
        let load = LoadObservation::from_texts("TracerPid:\t71\n", CLEAN_MAPS, false, false);
        let (signals, decision) = decide(&policy(), Some(&load), &clean_debug(), &clean_procfs());
        assert_eq!(
            decision.effective_response,
            RaspResponse::DenySensitiveOperation
        );
        assert!(!decision.corruption_triggered);
        assert!(signals
            .signals()
            .iter()
            .any(|signal| signal.code == "debug.tracer_present"));
    }

    /// (a), second channel: a JDWP debugger connected only at
    /// load (family `jdwp`) also never corrupts alone. A single
    /// High/Strong signal reports rather than denying under the
    /// default policy (only a Critical/Definitive signal, like
    /// the tracer, denies) — the point here is that the load
    /// evidence reaches the decision (not `Continue`) without
    /// ever corrupting on one family.
    #[test]
    fn load_only_debugger_connected_denies_without_corrupting() {
        let load = LoadObservation::from_texts(CLEAN_STATUS, CLEAN_MAPS, true, false);
        let (signals, decision) = decide(&policy(), Some(&load), &clean_debug(), &clean_procfs());
        assert_eq!(decision.effective_response, RaspResponse::Report);
        assert!(!decision.corruption_triggered);
        assert!(signals
            .signals()
            .iter()
            .any(|signal| signal.code == "debug.debugger_connected"));
    }

    /// (b) A debugger at load (family `tracer`) plus an
    /// independent family at start (Frida in maps) fuses to
    /// corruption, as in phase D. The load observation supplies
    /// the second family the start observation alone lacks.
    #[test]
    fn load_tracer_plus_start_frida_corrupts() {
        let load = LoadObservation::from_texts("TracerPid:\t71\n", CLEAN_MAPS, false, false);
        let start = FridaObservation {
            maps_text: format!("{CLEAN_MAPS}{FRIDA_MAPS}"),
            status_text: CLEAN_STATUS.to_owned(),
            ..FridaObservation::default()
        };
        let (_, decision) = decide(&policy(), Some(&load), &clean_debug(), &start);
        assert_eq!(decision.effective_response, RaspResponse::CorruptKey);
        assert!(decision.corruption_triggered);
    }

    /// (b), JDWP channel: a JDWP agent mapped only at load
    /// (family `jdwp`) plus Frida at start also fuses to
    /// corruption — the load-time maps evidence reaches the
    /// decision through the merged maps text.
    #[test]
    fn load_jdwp_agent_plus_start_frida_corrupts() {
        let load = LoadObservation::from_texts(CLEAN_STATUS, JDWP_MAPS, false, false);
        let start = FridaObservation {
            maps_text: format!("{CLEAN_MAPS}{FRIDA_MAPS}"),
            status_text: CLEAN_STATUS.to_owned(),
            ..FridaObservation::default()
        };
        let (_, decision) = decide(&policy(), Some(&load), &clean_debug(), &start);
        assert_eq!(decision.effective_response, RaspResponse::CorruptKey);
        assert!(decision.corruption_triggered);
    }

    /// No double counting: the same JDWP agent seen at load and
    /// at start is still one `jdwp` family — alone, it reports
    /// (single High/Strong signal) without corrupting, and the
    /// signal appears exactly once.
    #[test]
    fn jdwp_seen_at_load_and_start_is_one_family() {
        let load = LoadObservation::from_texts(CLEAN_STATUS, JDWP_MAPS, false, false);
        let start = FridaObservation {
            maps_text: format!("{CLEAN_MAPS}{JDWP_MAPS}"),
            status_text: CLEAN_STATUS.to_owned(),
            ..FridaObservation::default()
        };
        let (signals, decision) = decide(&policy(), Some(&load), &clean_debug(), &start);
        assert_eq!(decision.effective_response, RaspResponse::Report);
        assert!(!decision.corruption_triggered);
        assert_eq!(
            signals
                .signals()
                .iter()
                .filter(|signal| signal.code == "debug.jdwp_agent_present")
                .count(),
            1
        );
    }
}
