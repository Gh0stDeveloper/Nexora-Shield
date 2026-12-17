//! Frida / ptrace / debug-port detection (RASP runtime observations).
//!
//! This module parses **already collected** procfs text — `/proc/self/maps`,
//! `/proc/self/status`, `/proc/net/tcp{,6}` — into [`FridaObservation`]s and
//! turns them into RASP signals. It performs no process inspection itself on
//! the host: the Android collector (native `.so`, out of scope for this
//! crate) reads those files on-device and feeds the text here, which keeps
//! this crate portable and unit-testable with synthetic vectors.
//!
//! Detection vectors (all fail-closed in the Enforce policy — see
//! [`evaluate_tamper`]):
//! * **Frida in maps**: a mapping whose pathname contains a known Frida
//!   agent/gadget library name (`frida-agent`, `frida-gadget`, `libfrida`,
//!   `gum-js-loop`, `frida`, `linjector`). One hit is Definitive/Critical.
//! * **Tracer**: `/proc/self/status` `TracerPid` non-zero (a debugger or
//!   tracer is attached). Definitive/Critical.
//! * **Frida default port**: a `LISTEN` socket on TCP port **27042**
//!   (`0x69A2`) in `/proc/net/tcp` or `/proc/net/tcp6`. Strong/High.
//! * **Writable+executable mapping**: a `rwx` mapping in `/proc/self/maps`
//!   (inline-hook / code-injection smell). Strong/High.
//! * **Xposed / Substrate** (round 10 phase D): framework libraries
//!   mapped into the process (`crate::xposed`). One signal per
//!   framework. Definitive/Critical.
//! * **Virtual containers** (round 10 phase D): container host
//!   libraries or a foreign private data directory in maps
//!   (`crate::container`). Strong/High.
//! * **JDWP agent in maps** (round 10 phase D): `libjdwp` mapped into
//!   the process means a JDWP debugger is attached. Strong/High.
//! * **Self-ptrace** (round 10 phase D): a failed self-ptrace
//!   attempt, supplied by the native collector as
//!   [`FridaObservation::self_ptrace_failed`] — procfs cannot
//!   provide it. Definitive/Critical; it shares the `tracer`
//!   evidence family with `TracerPid` in the corruption gate.
//!
//! Renamed servers/agents and custom ports are covered by the
//! behavioral vectors in [`crate::behavior`] (temp staging, D-Bus
//! protocol probe, instrumentation threads, deleted/memfd/temp
//! mappings, shell/root-owned listeners), which
//! [`evaluate_frida`] also runs. Honest limits remain: a Frida
//! build patched to rename its threads and protocol greeting, or
//! a tracer that hides `TracerPid` from a rooted kernel, evades
//! parts of this. Detection is evidence, not a guarantee — under
//! root + Frida, memory can always be observed.

use crate::behavior::{evaluate_behavioral, ProcessObservation, TempArtifact};
use crate::container::{VirtualContainerEvaluator, VirtualContainerObservation};
use crate::debug::{DebugEvaluator, DebugObservation};
use crate::hook::{HookInjectionEvaluator, HookInjectionObservation};
use crate::policy::CompiledPolicy;
use crate::ptrace::{SelfPtraceEvaluator, SelfPtraceObservation};
use crate::response::{RaspResponse, ResponseDecision, ResponseEngine};
use crate::risk::{RiskAssessment, RiskEngine};
use crate::signal::{
    EvidenceStrength, RaspSignal, SignalCategory, SignalSet, SignalSeverity, SignalSource,
};
use crate::xposed::{XposedEvaluator, XposedObservation};

/// Default Frida server port (27042), as it appears in `/proc/net/tcp`
/// (hex `69A2`).
pub const FRIDA_DEFAULT_PORT: u16 = 27042;

/// Frida's secondary/cluster port (27043), also checked as a
/// default-port listener.
pub const FRIDA_CLUSTER_PORT: u16 = 27043;

/// Substrings (lower-cased) identifying Frida agent/gadget mappings.
pub const FRIDA_MAP_MARKERS: &[&str] = &[
    "frida-agent",
    "frida-gadget",
    "libfrida",
    "gum-js-loop",
    "frida",
    "linjector",
];

/// Substring (lower-cased) identifying the JDWP agent library
/// mapped into the process (`libjdwp.so` is only loaded while a
/// JDWP debugger is attached).
pub const JDWP_MAP_MARKER: &str = "libjdwp";

/// Raw procfs observations for one evaluation. All fields are plain text so
/// tests can feed synthetic vectors without a device.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FridaObservation {
    /// Contents of `/proc/self/maps` (or empty when unavailable).
    pub maps_text: String,
    /// Contents of `/proc/self/status` (or empty when unavailable).
    pub status_text: String,
    /// Contents of `/proc/net/tcp` (or empty when unavailable).
    pub tcp_text: String,
    /// Contents of `/proc/net/tcp6` (or empty when unavailable).
    pub tcp6_text: String,
    /// This app's own `application_id`, for the virtual-container
    /// foreign-directory vector. Empty when unknown; the
    /// host-library vector still runs.
    pub application_id: String,
    /// Whether the native collector attempted a self-ptrace and it
    /// failed (the process is already traced). Procfs cannot
    /// provide this; `false` means not attempted or succeeded.
    pub self_ptrace_failed: bool,
    /// Whether a Frida server file exists at a known path
    /// (collector probe, Fase 1 Grupo 2 R2). `false` means not
    /// probed or not found — never clean proof.
    pub frida_server_present: bool,
    /// Whether an Xposed/LSPosed artifact exists at a known
    /// path (collector probe, Fase 1 Grupo 2 R2). Same
    /// no-evidence semantics as `frida_server_present`.
    pub xposed_artifact_present: bool,
    /// Entries probed in `/data/local/tmp` (behavioral vector,
    /// `crate::behavior`). Empty when the directory is not
    /// listable by the app — the usual case on retail Android —
    /// which is no evidence, never clean proof.
    pub temp_artifacts: Vec<TempArtifact>,
    /// Own-process thread names (`/proc/self/task/*/comm`).
    pub thread_names: Vec<String>,
    /// Own-process open-fd targets (`/proc/self/fd/*` links).
    pub fd_targets: Vec<String>,
    /// Contents of `/proc/net/unix` (or empty when unreadable).
    pub unix_sockets_text: String,
    /// Visible processes probed by the collector (usually only
    /// the app's own on modern Android).
    pub processes: Vec<ProcessObservation>,
    /// Loopback ports where the collector's D-Bus `AUTH` probe
    /// was answered `REJECTED` — a Frida-protocol listener on
    /// whatever port it chose.
    pub dbus_listener_ports: Vec<u16>,
    /// Library basenames signed in `guard.v1`, exempting the
    /// app's own sealed `memfd:` libraries from the behavioral
    /// memfd vector.
    pub signed_libraries: Vec<String>,
    /// Contents of `/proc/self/environ` (NUL-separated initial
    /// environment), for the memory-scan preload vectors
    /// (`crate::memory_scan`). Empty when unreadable — no
    /// evidence, never clean proof.
    pub environ_text: String,
}

/// Read the current process's procfs observations on a Linux host. Returns
/// empty strings for files that cannot be read (fail-open at the *collection*
/// layer only — evaluation treats missing text as "no evidence", never as
/// "clean proof"; callers must not equate an empty observation with safety).
/// `application_id` and `self_ptrace_failed` are collector-supplied and
/// stay at their defaults here.
#[must_use]
pub fn read_procfs_observation() -> FridaObservation {
    FridaObservation {
        maps_text: std::fs::read_to_string("/proc/self/maps").unwrap_or_default(),
        status_text: std::fs::read_to_string("/proc/self/status").unwrap_or_default(),
        tcp_text: std::fs::read_to_string("/proc/net/tcp").unwrap_or_default(),
        tcp6_text: std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default(),
        ..FridaObservation::default()
    }
}

/// Library pathnames from `maps` text that match a known Frida marker.
/// Returns the matched mapping lines (at most one per distinct marker hit).
#[must_use]
pub fn detect_frida_in_maps(maps_text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for line in maps_text.lines() {
        let lower = line.to_ascii_lowercase();
        if FRIDA_MAP_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
            && !hits.contains(&line.to_owned())
        {
            hits.push(line.to_owned());
        }
    }
    hits
}

/// Parse `TracerPid` from `/proc/self/status` text. `None` means absent or
/// unparsable; `Some(0)` means "no tracer".
#[must_use]
pub fn parse_tracer_pid(status_text: &str) -> Option<u32> {
    for line in status_text.lines() {
        if let Some(value) = line.strip_prefix("TracerPid:") {
            return value.trim().parse::<u32>().ok();
        }
    }
    None
}

/// True when a `LISTEN` (`0A`) socket on TCP port 27042 appears in
/// `/proc/net/tcp{,6}` text. `local_address` is `hex-ip:hex-port`.
#[must_use]
pub fn detect_frida_port(tcp_text: &str, tcp6_text: &str) -> bool {
    [tcp_text, tcp6_text].iter().any(|text| {
        text.lines().any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // Header line ("sl local_address ...") fails the port parse
            // below; no special-casing needed.
            let Some(local) = fields.get(1) else {
                return false;
            };
            let Some((_, port_hex)) = local.rsplit_once(':') else {
                return false;
            };
            let Ok(port) = u16::from_str_radix(port_hex, 16) else {
                return false;
            };
            (port == FRIDA_DEFAULT_PORT || port == FRIDA_CLUSTER_PORT)
                && fields.get(3) == Some(&"0A")
        })
    })
}

/// True when any mapping in `maps` text has `rwx` (writable+executable)
/// permissions — an inline-hook / injection smell.
///
/// Fase 1 Maximum phone-test fix (2026-12-12): ART's own JIT code
/// cache is excluded by its exact mapping names
/// (`[anon:dalvik-jit-code-cache]`, `memfd:jit-cache`). The JIT
/// cache is a legitimate runtime mapping present in ordinary app
/// processes; on devices where it surfaces as `rwx` it made
/// Maximum (`close`) refuse to start on a clean retail phone.
/// Every other `rwx` mapping still fires, and a Frida agent
/// hiding under a JIT-cache name still trips the Frida-maps,
/// injected-library and tracer checks.
#[must_use]
pub fn detect_writable_executable_mapping(maps_text: &str) -> bool {
    maps_text.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        if lower.contains("dalvik-jit-code-cache")
            || lower.contains("dalvik-jit-zygote-cache")
            || lower.contains("memfd:jit-cache")
        {
            return false;
        }
        line.split_whitespace()
            .nth(1)
            .is_some_and(|perms| perms.starts_with("rwx"))
    })
}

/// The mapping lines from `maps` text that load the JDWP agent
/// library (`libjdwp.so`). Empty when no JDWP agent is mapped.
#[must_use]
pub fn detect_jdwp_agent_in_maps(maps_text: &str) -> Vec<String> {
    maps_text
        .lines()
        .filter(|line| line.to_ascii_lowercase().contains(JDWP_MAP_MARKER))
        .map(str::to_owned)
        .collect()
}

/// Evaluate one observation into signals, reusing the existing debug and
/// hook evaluators and adding Frida-specific signals, plus the
/// round-10 phase-D detectors (Xposed/Substrate, virtual
/// containers, JDWP agent in maps, self-ptrace).
#[must_use]
pub fn evaluate_frida(observation: &FridaObservation) -> SignalSet {
    let mut signals = SignalSet::default();

    let tracer_pid = parse_tracer_pid(&observation.status_text);
    let debug = DebugObservation {
        tracer_pid,
        ..DebugObservation::default()
    };
    for signal in DebugEvaluator::evaluate(&debug).signals() {
        signals.push(signal.clone());
    }

    let frida_hits = detect_frida_in_maps(&observation.maps_text);
    for hit in &frida_hits {
        signals.push(
            RaspSignal::new(
                "hook.frida_agent_present",
                SignalCategory::HookInjection,
                SignalSeverity::Critical,
                EvidenceStrength::Definitive,
                SignalSource::LinuxProcfs,
                "a mapping matches a known Frida agent/gadget library",
            )
            .with_detail("mapping", hit.clone()),
        );
    }

    if detect_frida_port(&observation.tcp_text, &observation.tcp6_text) {
        signals.push(RaspSignal::new(
            "hook.frida_default_port_listening",
            SignalCategory::HookInjection,
            SignalSeverity::High,
            EvidenceStrength::Strong,
            SignalSource::LinuxProcfs,
            "a socket is listening on the Frida default port 27042",
        ));
    }

    let hook = HookInjectionObservation {
        injected_library_count: u16::try_from(frida_hits.len()).unwrap_or(u16::MAX),
        writable_executable_mapping: detect_writable_executable_mapping(&observation.maps_text),
        ..HookInjectionObservation::default()
    };
    for signal in HookInjectionEvaluator::evaluate(&hook).signals() {
        signals.push(signal.clone());
    }

    // Phase-D coverage: Xposed / Substrate frameworks in maps.
    let xposed = XposedObservation {
        maps_text: observation.maps_text.clone(),
    };
    for signal in XposedEvaluator::evaluate(&xposed).signals() {
        signals.push(signal.clone());
    }

    // Phase-D coverage: virtual containers (host libraries or a
    // foreign private data directory in maps).
    let container = VirtualContainerObservation {
        maps_text: observation.maps_text.clone(),
        application_id: observation.application_id.clone(),
    };
    for signal in VirtualContainerEvaluator::evaluate(&container).signals() {
        signals.push(signal.clone());
    }

    // Phase-D coverage: JDWP agent library mapped into the process.
    for hit in detect_jdwp_agent_in_maps(&observation.maps_text) {
        signals.push(
            RaspSignal::new(
                "debug.jdwp_agent_present",
                SignalCategory::Debug,
                SignalSeverity::High,
                EvidenceStrength::Strong,
                SignalSource::LinuxProcfs,
                "the JDWP agent library is mapped into the process",
            )
            .with_detail("mapping", hit),
        );
    }

    // Grupo 2 (R2) coverage: Frida server file / Xposed
    // artifacts probed by the collector.
    if observation.frida_server_present {
        signals.push(RaspSignal::new(
            "hook.frida_server_present",
            SignalCategory::HookInjection,
            SignalSeverity::High,
            EvidenceStrength::Strong,
            SignalSource::LinuxProcfs,
            "a Frida server file is present on the device",
        ));
    }
    if observation.xposed_artifact_present {
        signals.push(RaspSignal::new(
            "hook.xposed_artifact_present",
            SignalCategory::HookInjection,
            SignalSeverity::High,
            EvidenceStrength::Strong,
            SignalSource::LinuxProcfs,
            "an Xposed/LSPosed artifact is present on the device",
        ));
    }

    // Behavioral coverage: renamed server/agent, custom port,
    // temp staging, instrumentation threads/fds/processes,
    // deleted/memfd mappings, shell/root-owned listeners.
    for signal in evaluate_behavioral(observation, &observation.signed_libraries) {
        signals.push(signal);
    }

    // Phase-D coverage: self-ptrace failed (collector-supplied).
    let ptrace = SelfPtraceObservation {
        attempted: observation.self_ptrace_failed,
        failed: observation.self_ptrace_failed,
    };
    for signal in SelfPtraceEvaluator::evaluate(&ptrace).signals() {
        signals.push(signal.clone());
    }

    signals
}

/// Full tamper decision for one observation under a compiled policy:
/// signals → risk assessment → policy response.
///
/// * Enforce + Critical evidence (Frida present, tracer attached) →
///   `DenySensitiveOperation`, unless the fused corruption gate
///   fires (at least two independent high-confidence families, or
///   one confirmed injection signal) — then `CorruptKey`, and the
///   native runtime must corrupt the derived content key silently
///   instead of returning a usable value. A single signal, however
///   strong, never corrupts.
/// * ReportOnly caps the effective response at `Report` — the gate
///   can never corrupt in `ReportOnly` mode.
/// * A clean observation → `Continue`.
#[must_use]
pub fn evaluate_tamper(
    policy: &CompiledPolicy,
    observation: &FridaObservation,
) -> (SignalSet, RiskAssessment, ResponseDecision) {
    let signals = evaluate_frida(observation);
    let assessment = RiskEngine::new(policy.thresholds()).evaluate(&signals);
    let decision = ResponseEngine::decide_with_signals(policy, &assessment, &signals);
    (signals, assessment, decision)
}

/// Fail-closed helper for the native runtime: returns `true` only when the
/// observation is clean enough to continue sensitive work. Any error in
/// parsing is treated as tamper (fail closed), not as clean.
#[must_use]
pub fn may_continue_sensitive_work(decision: &ResponseDecision) -> bool {
    decision.effective_response == RaspResponse::Continue
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use crate::policy::PolicySpec;

    fn policy() -> CompiledPolicy {
        CompiledPolicy::compile(PolicySpec::default()).expect("default policy compiles")
    }

    #[test]
    fn clean_observation_continues() {
        let obs = FridaObservation {
            maps_text:
                "7f000000-7f001000 r--p 00000000 00:00 0 /system/lib64/libc.so\nTracerPid: 0\n"
                    .to_owned(),
            status_text: "Name: test\nTracerPid:\t0\n".to_owned(),
            ..FridaObservation::default()
        };
        let (signals, _, decision) = evaluate_tamper(&policy(), &obs);
        assert!(signals.is_empty());
        assert_eq!(decision.effective_response, RaspResponse::Continue);
        assert!(may_continue_sensitive_work(&decision));
    }

    #[test]
    fn art_jit_code_cache_rwx_is_not_an_injection_smell() {
        // Fase 1 Maximum phone-test regression: ART's JIT code
        // cache is a legitimate mapping in ordinary processes.
        assert!(!detect_writable_executable_mapping(
            "7f100000-7f200000 rwxp 00000000 00:00 0 [anon:dalvik-jit-code-cache]\n"
        ));
        assert!(!detect_writable_executable_mapping(
            "7f100000-7f200000 rwxp 00000000 00:00 0 /memfd:jit-cache (deleted)\n"
        ));
        assert!(!detect_writable_executable_mapping(
            "7f100000-7f200000 rwxp 00000000 00:00 0 [anon:dalvik-jit-zygote-cache]\n"
        ));
        // Any other writable+executable mapping still fires,
        // including alongside a JIT cache.
        assert!(detect_writable_executable_mapping(
            "7f100000-7f200000 rwxp 00000000 00:00 0 [anon:dalvik-jit-code-cache]\n\
             7f200000-7f300000 rwxp 00000000 00:00 0 [anon]\n"
        ));
    }

    #[test]
    fn frida_map_and_tracer_corrupt() {
        // Fused high-confidence evidence (Frida in maps + tracer +
        // port + rwx mapping) corrupts the derived key silently;
        // it no longer stops at an explicit denial.
        let obs = FridaObservation {
            maps_text: "7f100000-7f200000 r-xp 00000000 00:00 0 /data/local/tmp/frida-agent-64.so\n7f200000-7f300000 rwxp 00000000 00:00 0 [anon]\n"
                .to_owned(),
            status_text: "TracerPid:\t71\n".to_owned(),
            tcp_text: "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 0000000000000000 100 0 0 10 0\n"
                .to_owned(),
            ..FridaObservation::default()
        };
        assert_eq!(parse_tracer_pid(&obs.status_text), Some(71));
        assert!(detect_frida_port(&obs.tcp_text, ""));
        assert!(detect_writable_executable_mapping(&obs.maps_text));
        let (signals, assessment, decision) = evaluate_tamper(&policy(), &obs);
        assert!(signals.len() >= 3);
        assert_eq!(decision.effective_response, RaspResponse::CorruptKey);
        assert!(decision.corruption_triggered);
        assert!(!may_continue_sensitive_work(&decision));
        assert_eq!(assessment.level, crate::risk::RiskLevel::Critical);
    }

    #[test]
    fn tracer_alone_denies_but_does_not_corrupt() {
        // One signal, however strong, never corrupts: a lone
        // tracer stays at the explicit denial.
        let obs = FridaObservation {
            maps_text: "7f000000-7f001000 r--p 00000000 00:00 0 /system/lib64/libc.so\n".to_owned(),
            status_text: "TracerPid:\t71\n".to_owned(),
            ..FridaObservation::default()
        };
        let (_, _, decision) = evaluate_tamper(&policy(), &obs);
        assert_eq!(
            decision.effective_response,
            RaspResponse::DenySensitiveOperation
        );
        assert!(!decision.corruption_triggered);
    }

    #[test]
    fn xposed_plus_rwx_mapping_corrupts() {
        let obs = FridaObservation {
            maps_text: "7f100000-7f200000 r-xp 00000000 00:00 0 /system/lib64/libxposed_art.so\n7f200000-7f300000 rwxp 00000000 00:00 0 [anon]\n"
                .to_owned(),
            status_text: "TracerPid:\t0\n".to_owned(),
            ..FridaObservation::default()
        };
        let (_, _, decision) = evaluate_tamper(&policy(), &obs);
        assert_eq!(decision.effective_response, RaspResponse::CorruptKey);
    }

    #[test]
    fn jdwp_agent_plus_tracer_corrupts() {
        let obs = FridaObservation {
            maps_text: "7f100000-7f200000 r-xp 00000000 00:00 0 /system/lib64/libjdwp.so\n"
                .to_owned(),
            status_text: "TracerPid:\t71\n".to_owned(),
            ..FridaObservation::default()
        };
        let (_, _, decision) = evaluate_tamper(&policy(), &obs);
        assert_eq!(decision.effective_response, RaspResponse::CorruptKey);
    }

    #[test]
    fn container_alone_does_not_corrupt() {
        // A virtual container alone only reports/denies; dual-app
        // use is legitimate, so it needs a second family.
        let obs = FridaObservation {
            maps_text:
                "7f100000-7f200000 r-xp 00000000 00:00 0 /data/app/virtualapp/libvirtualapp.so\n"
                    .to_owned(),
            status_text: "TracerPid:\t0\n".to_owned(),
            application_id: "com.example.app".to_owned(),
            ..FridaObservation::default()
        };
        let (signals, _, decision) = evaluate_tamper(&policy(), &obs);
        assert!(signals
            .signals()
            .iter()
            .any(|signal| signal.code == "hook.virtual_container_present"));
        assert_ne!(decision.effective_response, RaspResponse::CorruptKey);
        assert!(!decision.corruption_triggered);
    }

    #[test]
    fn failed_self_ptrace_plus_frida_port_corrupts() {
        let obs = FridaObservation {
            maps_text: "7f000000-7f001000 r--p 00000000 00:00 0 /system/lib64/libc.so\n"
                .to_owned(),
            status_text: "TracerPid:\t0\n".to_owned(),
            tcp_text: "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 0000000000000000 100 0 0 10 0\n"
                .to_owned(),
            self_ptrace_failed: true,
            ..FridaObservation::default()
        };
        let (_, _, decision) = evaluate_tamper(&policy(), &obs);
        assert_eq!(decision.effective_response, RaspResponse::CorruptKey);
    }
}
