//! Fase 1 Grupo 2 — RASP module selection wiring (R1–R5, R7).
//!
//! The portable evaluators in this crate (`DebugEvaluator`,
//! `evaluate_frida`, `EmulatorEvaluator`, …) turn observations
//! into signals, but until now the production runtime ran every
//! check on every build and answered with the legacy risk policy
//! alone. This module is the selection layer the Fase 1 scaffold
//! promised (plan `plan-protecciones-nivel-top.md` §1.3, §2.3,
//! §2.4):
//!
//! * Only the checks of the modules recorded as applied in the
//!   signed `guard.v1` manifest run. A module that was not
//!   selected produces no signal and no response, even when the
//!   observation is present in the collected text.
//! * The response to a fired module is its configured
//!   `response_for(module)`: `Close` poisons the content
//!   derivation and denies the protected operation, `Degrade`
//!   denies it, `Notify` / `LogOnly` record the event locally
//!   (the [`ModuleEvidence`] the runtime keeps in-process) and
//!   allow the operation. Terminating the process is M4, not
//!   this group; no reporting channel is invented here (A2 is
//!   another group).
//! * The legacy policy mode still caps enforcement: in
//!   `ReportOnly` mode (the `rasp-runtime` control was not
//!   selected) a `Close` / `Degrade` module response is recorded
//!   but neither poisons nor denies — the executor executes only
//!   the stages the user chose, and module selection does not
//!   silently re-enable a control the profile left off.
//! * The fused corruption gate no longer overrides the
//!   configured response: it is recorded in the evidence
//!   (`corruption_gate_fired`), but poison follows the module
//!   response — a Hardened build whose R1/R2 answer `notify`
//!   records a Frida+tracer fusion instead of corrupting, and a
//!   Maximum build whose modules answer `close` poisons on the
//!   first fired module. That is what "the response follows
//!   `response_for`" means; the preset defaults (Hardened
//!   notify, Maximum close) are the scaffold's, unchanged.
//!
//! Signal → module mapping (one module per signal, so the
//! evidence can name exactly which module fired):
//!
//! * **R1 anti-debugging**: `debug.*` — tracer, debugger
//!   connected/waiting, JDWP transport/agent, debuggable flag,
//!   failed self-ptrace, known debugger tools in maps.
//! * **R2 anti-hooking**: `hook.frida_*`, `hook.xposed_*`,
//!   `hook.substrate_*`, `hook.virtual_container_present`,
//!   inline-hook / import-redirect / writable-executable /
//!   injected-library evidence.
//! * **R3 anti-injection**: `hook.injected_library_present`
//!   (a loaded `.so` that is neither signed in `guard.v1` nor a
//!   known system library) and `hook.code_page_hash_mismatch`.
//! * **R4 root**: `system.*` (modified-system evaluator).
//! * **R5 emulator**: `emulator.*`.
//! * **R7 anti-overlay**: `overlay.window_present`.
//!
//! R6 (live integrity) is Grupo 1's module and is deliberately
//! not in [`RaspModule`]: it has its own evidence and throttle
//! in `shield-native::r6`.

use crate::behavior::evaluate_behavioral;
use crate::container::{VirtualContainerEvaluator, VirtualContainerObservation};
use crate::corruption::CorruptionGate;
use crate::debug::{DebugEvaluator, DebugObservation};
use crate::emulator::{EmulatorEvaluator, EmulatorObservation};
use crate::frida::{
    detect_frida_in_maps, detect_frida_port, detect_jdwp_agent_in_maps,
    detect_writable_executable_mapping, parse_tracer_pid, FridaObservation,
};
use crate::hook::{HookInjectionEvaluator, HookInjectionObservation};
use crate::memory_scan::evaluate_memory_scan;
use crate::modified_system::{ModifiedSystemEvaluator, ModifiedSystemObservation};
use crate::policy::{CompiledPolicy, PolicyMode};
use crate::ptrace::{SelfPtraceEvaluator, SelfPtraceObservation};
use crate::response::{RaspResponse, ResponseDecision};
use crate::risk::{RiskAssessment, RiskEngine};
use crate::signal::{
    EvidenceStrength, RaspSignal, SignalCategory, SignalSet, SignalSeverity, SignalSource,
};
use crate::xposed::{XposedEvaluator, XposedObservation};
use nexora_shield_integrity::{AppliedModule, ModuleResponse};
use serde::Serialize;
use std::collections::BTreeMap;

/// One Grupo 2 RASP module, by its registry id. R6 is absent on
/// purpose (Grupo 1 owns it; see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RaspModule {
    /// Anti-debugging.
    R1,
    /// Anti-hooking (Frida / Xposed / LSPosed).
    R2,
    /// Anti-injection of `.so` libraries.
    R3,
    /// Root detection (signal only, never blocks alone).
    R4,
    /// Emulator detection (signal only, never blocks alone).
    R5,
    /// Anti-overlay / anti-capture.
    R7,
}

impl RaspModule {
    /// All Grupo 2 modules, in id order.
    pub const ALL: [Self; 6] = [Self::R1, Self::R2, Self::R3, Self::R4, Self::R5, Self::R7];

    /// The registry id (`r1` … `r7`), as recorded in `guard.v1`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::R1 => "r1",
            Self::R2 => "r2",
            Self::R3 => "r3",
            Self::R4 => "r4",
            Self::R5 => "r5",
            Self::R7 => "r7",
        }
    }

    /// The module for a registry id, when it is a Grupo 2 module.
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|module| module.as_str() == id)
    }

    /// Whether this module is signal-only: root (R4) and
    /// emulator (R5) never block on their own, whatever response
    /// was configured — Pedro's permanent rule. They only take
    /// part in a blocking response when a grave signal from
    /// another module fired alongside them.
    #[must_use]
    pub const fn is_signal_only(self) -> bool {
        matches!(self, Self::R4 | Self::R5)
    }
}

/// Which Grupo 2 modules a build carries, and the response each
/// one was configured with. Built from the signed manifest's
/// `applied_modules`: the manifest is the authority, exactly as
/// for R6 — a module absent here was not selected (or not
/// applied) and its checks do not run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RaspModuleConfig {
    responses: BTreeMap<RaspModule, ModuleResponse>,
}

impl RaspModuleConfig {
    /// Build the config from a manifest's applied-module list.
    /// Non-Grupo-2 ids (o1, r6, m1, …) are ignored.
    #[must_use]
    pub fn from_applied(applied: &[AppliedModule]) -> Self {
        let mut responses = BTreeMap::new();
        for module in applied {
            if let Some(rasp) = RaspModule::from_id(&module.id) {
                responses.insert(rasp, module.response);
            }
        }
        Self { responses }
    }

    /// Build the config from explicit (module, response) pairs.
    #[must_use]
    pub fn from_pairs(pairs: impl IntoIterator<Item = (RaspModule, ModuleResponse)>) -> Self {
        Self {
            responses: pairs.into_iter().collect(),
        }
    }

    /// Whether a module's checks run for this build.
    #[must_use]
    pub fn is_enabled(&self, module: RaspModule) -> bool {
        self.responses.contains_key(&module)
    }

    /// The configured response for a module (`None` when the
    /// module is not enabled — nothing to respond to).
    #[must_use]
    pub fn response_for(&self, module: RaspModule) -> Option<ModuleResponse> {
        self.responses.get(&module).copied()
    }
}

/// Overlay observation for R7, supplied by the Android
/// collector. `overlay_window_present` is evidence another
/// app's window covers this one; Android offers no public API
/// to enumerate other apps' overlays, so the collector can only
/// fill this from the signals the stub can actually observe —
/// the honest limit is documented in the Grupo 2 report. The
/// prevention half of R7 (`FLAG_SECURE` +
/// `filterTouchesWhenObscured`) lives in the stub and needs no
/// observation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OverlayObservation {
    /// Another app's window is observed covering this app.
    pub overlay_window_present: bool,
}

/// Everything one module evaluation reads. The Android
/// collector fills this from procfs text, `Debug` flags, build
/// fields and filesystem probes; host tests fill it with
/// synthetic vectors. Fields for modules that are not enabled
/// are ignored — collecting them is harmless, evaluating them
/// is what the selection gates.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ModuleObservation {
    /// Debugger flags + tracer pid (R1).
    pub debug: DebugObservation,
    /// Emulator profile fields (R5).
    pub emulator: EmulatorObservation,
    /// Native hook/injection observations (R2/R3).
    pub hooks: HookInjectionObservation,
    /// Procfs text: maps, status, TCP tables (R1/R2/R3).
    pub procfs: FridaObservation,
    /// Modified-system / root observation (R4).
    pub modified_system: ModifiedSystemObservation,
    /// Library basenames signed in `guard.v1` (R3): the app's
    /// own `.so` files, including the ones sealed in the native
    /// container. A loaded `.so` outside this list and outside
    /// the known system locations is an injection.
    pub signed_libraries: Vec<String>,
    /// Overlay observation (R7).
    pub overlay: OverlayObservation,
    /// Temporal behavior signals from the collector's
    /// [`crate::BehaviorTracker`] (late tracer, late unknown
    /// executable mapping, anonymous-exec growth), attributed
    /// to R2. Empty at the startup baseline and whenever the
    /// collector does not track behavior.
    pub behavioral_delta: Vec<RaspSignal>,
}

/// One fired signal in the local evidence record: which module
/// fired, the signal code, and the response that module was
/// configured with. No mapping lines or paths are recorded —
/// the evidence names the check, not the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleSignalEvidence {
    /// Registry id of the module that fired (`r1` … `r7`).
    pub module: String,
    /// Signal code (e.g. `debug.tracer_present`).
    pub code: String,
    /// Signal severity.
    pub severity: SignalSeverity,
    /// The module's configured response.
    pub response: ModuleResponse,
}

/// The local evidence record of one module evaluation — what
/// the runtime keeps in-process and returns through
/// `nGetRaspEvidence`. A `Notify` / `LogOnly` event exists
/// exactly here: recorded, never reported anywhere else (A2 is
/// another group).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleEvidence {
    /// Every signal that fired, with its module and response.
    pub signals: Vec<ModuleSignalEvidence>,
    /// The strongest configured response among the fired
    /// modules (`log-only` when nothing fired).
    pub configured_response: ModuleResponse,
    /// The legacy-mapped effective response after caps.
    pub effective_response: RaspResponse,
    /// The policy mode in force (`enforce` / `report_only`).
    pub policy_mode: PolicyMode,
    /// Whether the content derivation must be poisoned.
    pub poison_key: bool,
    /// Whether the protected operation must be denied.
    pub deny_operation: bool,
    /// Whether the fused corruption gate fired for these
    /// signals. Recorded for transparency; poison follows the
    /// configured module response, not the gate (see module
    /// docs).
    pub corruption_gate_fired: bool,
    /// Why a configured `Close` / `Degrade` did not poison or
    /// deny, when it was capped (`report_only` policy, or
    /// root/emulator signals alone). `None` when nothing was
    /// capped.
    pub capped_reason: Option<String>,
}

/// The outcome of one module evaluation: the signals, the risk
/// assessment, the legacy-shaped decision the runtime applies,
/// and the evidence record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleOutcome {
    /// Signals from the enabled modules only.
    pub signals: SignalSet,
    /// Risk assessment over those signals.
    pub assessment: RiskAssessment,
    /// Decision in the legacy shape (`poison_key` /
    /// `deny_operation` carry the module semantics).
    pub decision: ResponseDecision,
    /// Local evidence record.
    pub evidence: ModuleEvidence,
}

/// Known debugger-tool markers in `/proc/self/maps` (R1),
/// matched against the mapping path's **basename** (equal, or a
/// prefix followed by `.`/`-`/`_`/digit, so `liblldb.so` and
/// `gdbserver64` match). Fase 1 Maximum phone-test fix
/// (2026-12-12): these were substrings of the whole maps line,
/// so `android_server` also matched unrelated system libraries
/// and `ida64` could match an install-path hash — either one
/// made Maximum (`close`) refuse to start on a clean phone.
/// Deliberately narrow: the bare substring `ida` would match
/// unrelated names, so the IDA entries are its actual
/// server/library names. These footprints change with tool
/// versions and must be updated — coverage is not complete,
/// and the Grupo 2 report says so.
pub const DEBUGGER_TOOL_MAP_MARKERS: &[&str] = &[
    "gdbserver",
    "lldb-server",
    "liblldb",
    "android_server",
    "android_server64",
    "libida",
    "ida64",
];

/// Frida server file paths the collector probes (R2). The
/// default install location is `/data/local/tmp/frida-server`.
/// A renamed server evades these exact paths; the behavioral
/// vectors (`crate::behavior`: temp-artifact scan when the
/// directory is listable, D-Bus protocol probe on any port,
/// instrumentation threads/processes, temp/deleted/memfd
/// mappings, shell/root-owned listeners) are the channels that
/// catch it. Update with Frida releases.
pub const FRIDA_SERVER_PATHS: &[&str] = &[
    "/data/local/tmp/frida-server",
    "/data/local/tmp/frida-server-64",
    "/data/local/tmp/frida-server-32",
    "/data/local/tmp/frida-agent-64.so",
    "/data/local/tmp/frida-agent-32.so",
    "/data/local/tmp/frida-gadget-64.so",
    "/data/local/tmp/frida-gadget-32.so",
    "/data/local/tmp/re.frida.server",
    "/data/local/tmp/re.frida.agent",
    "/data/local/tmp/linjector",
];

/// Xposed / LSPosed artifact paths the collector probes (R2).
/// Several live under `/data/adb`, which an unprivileged app
/// usually cannot stat — a failed probe is no evidence, never
/// clean proof. Update with framework releases.
pub const XPOSED_ARTIFACT_PATHS: &[&str] = &[
    "/system/framework/XposedBridge.jar",
    "/system/lib/libxposed_art.so",
    "/system/lib64/libxposed_art.so",
    "/data/adb/lspd",
    "/data/adb/modules/zygisk_lsposed",
    "/data/adb/modules/riru_lsposed",
];

/// Evaluate one observation under the module selection and the
/// guard policy. Only enabled modules contribute signals; the
/// response is the strongest configured response among the
/// modules that fired, capped by `ReportOnly` mode and by the
/// root/emulator-alone rule.
#[must_use]
pub fn evaluate_modules(
    config: &RaspModuleConfig,
    policy: &CompiledPolicy,
    observation: &ModuleObservation,
) -> ModuleOutcome {
    let fired = collect_fired(config, observation);

    let mut signals = SignalSet::default();
    for (_, signal) in &fired {
        signals.push(signal.clone());
    }
    let assessment = RiskEngine::new(policy.thresholds()).evaluate(&signals);
    let gate = CorruptionGate::evaluate_with_policy(policy.corruption_policy(), &signals);

    // Fase 1 Maximum phone-test fix (2026-12-12): only signals
    // of Medium severity or above escalate to the module's
    // configured Close/Degrade response. Info/Low signals (the
    // debuggable flag is Info/Weak by design) are recorded in
    // the evidence but never refuse startup or a protected
    // operation on their own — before this, any fired signal,
    // however weak, inherited the module's Close response, so a
    // debuggable build could never boot in Maximum even though
    // the legacy risk policy scored that signal zero.
    let configured = fired
        .iter()
        .filter(|(_, signal)| signal.severity >= SignalSeverity::Medium)
        .filter_map(|(module, _)| config.response_for(*module))
        .max_by_key(|response| response_rank(*response))
        .unwrap_or(if fired.is_empty() {
            ModuleResponse::LogOnly
        } else {
            ModuleResponse::Notify
        });

    // Root/emulator alone never block: when every fired module
    // is signal-only, the response caps at record-only whatever
    // was configured. A grave signal from another module lifts
    // the cap — the combination is what blocks, never root or
    // emulator by themselves.
    let signal_only_alone =
        !fired.is_empty() && fired.iter().all(|(module, _)| module.is_signal_only());
    let mut capped_reason = None;
    let mut effective = configured;
    if signal_only_alone && matches!(configured, ModuleResponse::Close | ModuleResponse::Degrade) {
        effective = ModuleResponse::Notify;
        capped_reason = Some(
            "root/emulator signals alone never block: the configured response was capped at record-only"
                .to_owned(),
        );
    }
    if policy.mode() == PolicyMode::ReportOnly
        && matches!(effective, ModuleResponse::Close | ModuleResponse::Degrade)
    {
        effective = ModuleResponse::Notify;
        capped_reason = Some(
            "report-only policy: the rasp-runtime control was not selected, so the module response is recorded but not enforced"
                .to_owned(),
        );
    }

    let (poison_key, deny_operation, effective_response) = match effective {
        ModuleResponse::Close if !fired.is_empty() => {
            (true, true, RaspResponse::DenySensitiveOperation)
        }
        ModuleResponse::Degrade if !fired.is_empty() => {
            (false, true, RaspResponse::DenySensitiveOperation)
        }
        _ if fired.is_empty() => (false, false, RaspResponse::Continue),
        _ => (false, false, RaspResponse::Report),
    };
    let configured_response = match configured {
        ModuleResponse::Close if !fired.is_empty() => RaspResponse::CorruptKey,
        ModuleResponse::Degrade if !fired.is_empty() => RaspResponse::DenySensitiveOperation,
        _ if fired.is_empty() => RaspResponse::Continue,
        _ => RaspResponse::Report,
    };

    let evidence = ModuleEvidence {
        signals: fired
            .iter()
            .map(|(module, signal)| ModuleSignalEvidence {
                module: module.as_str().to_owned(),
                code: signal.code.clone(),
                severity: signal.severity,
                response: config
                    .response_for(*module)
                    .unwrap_or(ModuleResponse::LogOnly),
            })
            .collect(),
        configured_response: configured,
        effective_response,
        policy_mode: policy.mode(),
        poison_key,
        deny_operation,
        corruption_gate_fired: gate.corrupt,
        capped_reason,
    };
    let decision = ResponseDecision {
        risk_level: assessment.level,
        score: assessment.score,
        configured_response,
        effective_response,
        policy_mode: policy.mode(),
        signals_evaluated: signals.len(),
        corruption_triggered: gate.corrupt,
        corruption_evidence: gate.evidence_codes(),
        poison_key,
        deny_operation,
    };
    ModuleOutcome {
        signals,
        assessment,
        decision,
        evidence,
    }
}

/// Run the enabled modules' checks and collect their signals
/// with the module that fired each one. A disabled module's
/// evaluator is never called.
fn collect_fired(
    config: &RaspModuleConfig,
    observation: &ModuleObservation,
) -> Vec<(RaspModule, RaspSignal)> {
    let mut fired: Vec<(RaspModule, RaspSignal)> = Vec::new();
    if config.is_enabled(RaspModule::R1) {
        fired.extend(
            evaluate_r1(observation)
                .into_iter()
                .map(|signal| (RaspModule::R1, signal)),
        );
    }
    if config.is_enabled(RaspModule::R2) {
        fired.extend(
            evaluate_r2(observation)
                .into_iter()
                .map(|signal| (RaspModule::R2, signal)),
        );
    }
    if config.is_enabled(RaspModule::R3) {
        fired.extend(
            evaluate_r3(observation)
                .into_iter()
                .map(|signal| (RaspModule::R3, signal)),
        );
    }
    if config.is_enabled(RaspModule::R4) {
        fired.extend(
            ModifiedSystemEvaluator::evaluate(&observation.modified_system)
                .signals()
                .iter()
                .cloned()
                .map(|signal| (RaspModule::R4, signal)),
        );
    }
    if config.is_enabled(RaspModule::R5) {
        fired.extend(
            EmulatorEvaluator::evaluate(&observation.emulator)
                .signals()
                .iter()
                .cloned()
                .map(|signal| (RaspModule::R5, signal)),
        );
    }
    if config.is_enabled(RaspModule::R7) && observation.overlay.overlay_window_present {
        fired.push((
            RaspModule::R7,
            RaspSignal::new(
                "overlay.window_present",
                SignalCategory::HookInjection,
                SignalSeverity::High,
                EvidenceStrength::Strong,
                SignalSource::AndroidRuntime,
                "another app's window is observed covering this app",
            ),
        ));
    }

    fired
}

/// Strength order of a module response (`Close` strongest).
/// `ModuleResponse`'s derived `Ord` runs the other way
/// (`Close < LogOnly`), so the rank is spelled out here.
const fn response_rank(response: ModuleResponse) -> u8 {
    match response {
        ModuleResponse::LogOnly => 0,
        ModuleResponse::Notify => 1,
        ModuleResponse::Degrade => 2,
        ModuleResponse::Close => 3,
    }
}

/// R1 anti-debugging signals: the debug evaluator (tracer pid
/// from the observation, falling back to the status text),
/// the JDWP agent in maps, a failed self-ptrace, and known
/// debugger tools in maps.
fn evaluate_r1(observation: &ModuleObservation) -> Vec<RaspSignal> {
    let mut debug = observation.debug;
    if debug.tracer_pid.is_none() {
        debug.tracer_pid = parse_tracer_pid(&observation.procfs.status_text);
    }
    let mut signals: Vec<RaspSignal> = DebugEvaluator::evaluate(&debug).signals().to_vec();
    for hit in detect_jdwp_agent_in_maps(&observation.procfs.maps_text) {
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
    let ptrace = SelfPtraceObservation {
        attempted: observation.procfs.self_ptrace_failed,
        failed: observation.procfs.self_ptrace_failed,
    };
    signals.extend(
        SelfPtraceEvaluator::evaluate(&ptrace)
            .signals()
            .iter()
            .cloned(),
    );
    for line in observation.procfs.maps_text.lines() {
        if mapping_basename_is_debugger_tool(line) {
            signals.push(
                RaspSignal::new(
                    "debug.known_tool_present",
                    SignalCategory::Debug,
                    SignalSeverity::High,
                    EvidenceStrength::Strong,
                    SignalSource::LinuxProcfs,
                    "a mapping matches a known debugger tool",
                )
                .with_detail("mapping", line.to_owned()),
            );
            break;
        }
    }
    signals
}

/// R2 anti-hooking signals: Frida in maps, the Frida default
/// port, a Frida server file, Xposed/Substrate in maps or as
/// artifacts, virtual containers, and the native hook
/// observations (inline hook, import redirect,
/// writable-executable mapping, injected-library count). The
/// code-page hash mismatch belongs to R3, not here.
fn evaluate_r2(observation: &ModuleObservation) -> Vec<RaspSignal> {
    let mut signals = Vec::new();
    let frida_hits = detect_frida_in_maps(&observation.procfs.maps_text);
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
    if detect_frida_port(&observation.procfs.tcp_text, &observation.procfs.tcp6_text) {
        signals.push(RaspSignal::new(
            "hook.frida_default_port_listening",
            SignalCategory::HookInjection,
            SignalSeverity::High,
            EvidenceStrength::Strong,
            SignalSource::LinuxProcfs,
            "a socket is listening on the Frida default port 27042",
        ));
    }
    if observation.procfs.frida_server_present {
        signals.push(RaspSignal::new(
            "hook.frida_server_present",
            SignalCategory::HookInjection,
            SignalSeverity::High,
            EvidenceStrength::Strong,
            SignalSource::LinuxProcfs,
            "a Frida server file is present on the device",
        ));
    }
    let xposed = XposedObservation {
        maps_text: observation.procfs.maps_text.clone(),
    };
    signals.extend(XposedEvaluator::evaluate(&xposed).signals().iter().cloned());
    if observation.procfs.xposed_artifact_present {
        signals.push(RaspSignal::new(
            "hook.xposed_artifact_present",
            SignalCategory::HookInjection,
            SignalSeverity::High,
            EvidenceStrength::Strong,
            SignalSource::LinuxProcfs,
            "an Xposed/LSPosed artifact is present on the device",
        ));
    }
    let container = VirtualContainerObservation {
        maps_text: observation.procfs.maps_text.clone(),
        application_id: observation.procfs.application_id.clone(),
    };
    signals.extend(
        VirtualContainerEvaluator::evaluate(&container)
            .signals()
            .iter()
            .cloned(),
    );
    let hooks = HookInjectionObservation {
        inline_hook_evidence: observation.hooks.inline_hook_evidence,
        import_table_redirect: observation.hooks.import_table_redirect,
        writable_executable_mapping: observation.hooks.writable_executable_mapping
            || detect_writable_executable_mapping(&observation.procfs.maps_text),
        code_page_hash_mismatch: false,
        injected_library_count: observation
            .hooks
            .injected_library_count
            .max(u16::try_from(frida_hits.len()).unwrap_or(u16::MAX)),
    };
    signals.extend(
        HookInjectionEvaluator::evaluate(&hooks)
            .signals()
            .iter()
            .cloned(),
    );
    // Behavioral anti-Frida: renamed server/agent and custom
    // ports (temp staging, D-Bus protocol listener, agent
    // threads, temp/deleted/memfd mappings, shell/root-owned
    // listeners, instrumentation processes/fds/sockets). The
    // signed-library list exempts the app's own sealed memfd
    // libraries.
    signals.extend(evaluate_behavioral(
        &observation.procfs,
        &observation.signed_libraries,
    ));
    // Anti memory-scanning: foreign /proc/<pid>/mem fds, known
    // memory-editor processes/libraries, executable code from
    // shared storage, preload environment.
    signals.extend(evaluate_memory_scan(&observation.procfs));
    // Temporal behavior: what changed since the startup
    // baseline (collector-tracked), under the same R2 response.
    signals.extend(observation.behavioral_delta.iter().cloned());
    signals
}

/// R3 anti-injection signals: every executable `.so` mapping
/// whose basename is neither signed in `guard.v1` nor a known
/// system library location, plus a code-page hash mismatch
/// from the native observation.
fn evaluate_r3(observation: &ModuleObservation) -> Vec<RaspSignal> {
    let mut signals = Vec::new();
    for injected in
        detect_injected_libraries(&observation.procfs.maps_text, &observation.signed_libraries)
    {
        signals.push(
            RaspSignal::new(
                "hook.injected_library_present",
                SignalCategory::HookInjection,
                SignalSeverity::Critical,
                EvidenceStrength::Definitive,
                SignalSource::LinuxProcfs,
                "a loaded library is neither signed in guard.v1 nor a system library",
            )
            .with_detail("mapping", injected),
        );
    }
    if observation.hooks.code_page_hash_mismatch {
        signals.push(RaspSignal::new(
            "hook.code_page_hash_mismatch",
            SignalCategory::HookInjection,
            SignalSeverity::Critical,
            EvidenceStrength::Definitive,
            SignalSource::NativeRuntime,
            "a protected executable code page no longer matches its expected digest",
        ));
    }
    signals
}

/// System locations whose libraries are never an injection:
/// the platform partitions and APEX modules. A `.so` loaded
/// from here is the OS's, whatever its name. Fase 1 Maximum
/// phone-test fix (2026-12-12): Xiaomi/HyperOS ships a
/// `/mi_ext/` system partition and some OEMs use `/oem/` or
/// `/cust/`; a library from there is the OS's exactly like
/// `/system_ext/`, and counting it as injection would make
/// Maximum wipe+close on a clean Xiaomi phone the first time
/// such a library loads.
pub const SYSTEM_LIBRARY_PATH_PREFIXES: &[&str] = &[
    "/system/",
    "/apex/",
    "/vendor/",
    "/product/",
    "/system_ext/",
    "/odm/",
    "/mi_ext/",
    "/oem/",
    "/cust/",
];

/// Legitimate external providers whose libraries load into app
/// processes from outside the app's own package: WebView/Chrome
/// (`libmonochrome.so`, including the Trichrome library package
/// and the AOSP WebView package) and Play services Dynamite
/// modules. Without this allowlist R3 would false-positive on
/// ordinary devices; it must be maintained as providers move.
pub const EXTERNAL_PROVIDER_MARKERS: &[&str] = &[
    "com.google.android.webview",
    "com.google.android.trichromelibrary",
    "com.android.webview",
    "com.android.chrome",
    "com.google.android.gms",
    "com.android.angle",
    "app_chimera",
];

/// The executable `.so` mapping lines in `maps_text` that are
/// an injection: basename not in `signed_libraries`, path not
/// under a system prefix and not from a known external
/// provider. One line per distinct path. Anonymous and
/// non-`.so` mappings are ignored (the writable-executable
/// check in R2 covers anonymous executable memory).
#[must_use]
pub fn detect_injected_libraries(maps_text: &str, signed_libraries: &[String]) -> Vec<String> {
    let mut injected: Vec<String> = Vec::new();
    let mut seen_paths: Vec<String> = Vec::new();
    for line in maps_text.lines() {
        let Some((perms, path)) = mapping_perms_and_path(line) else {
            continue;
        };
        if !perms.contains('x') {
            continue;
        }
        let clean = path.strip_suffix(" (deleted)").unwrap_or(path);
        let basename = library_basename(clean);
        if !basename.to_ascii_lowercase().ends_with(".so") {
            continue;
        }
        if seen_paths.iter().any(|seen| seen == clean) {
            continue;
        }
        seen_paths.push(clean.to_owned());
        if signed_libraries.iter().any(|signed| signed == basename) {
            continue;
        }
        if SYSTEM_LIBRARY_PATH_PREFIXES
            .iter()
            .any(|prefix| clean.starts_with(prefix))
        {
            continue;
        }
        if EXTERNAL_PROVIDER_MARKERS
            .iter()
            .any(|marker| clean.contains(marker))
        {
            continue;
        }
        injected.push(line.to_owned());
    }
    injected
}

/// True when a maps line's path basename is a known debugger
/// tool (see [`DEBUGGER_TOOL_MAP_MARKERS`]). Basename-only, so
/// a marker substring inside a directory component (an
/// install-path hash, a system library name) never fires.
fn mapping_basename_is_debugger_tool(line: &str) -> bool {
    let Some((_, path)) = mapping_perms_and_path(line) else {
        return false;
    };
    let clean = path.strip_suffix(" (deleted)").unwrap_or(path);
    let basename = library_basename(clean).to_ascii_lowercase();
    DEBUGGER_TOOL_MAP_MARKERS.iter().any(|marker| {
        basename == *marker
            || basename.strip_prefix(marker).is_some_and(|rest| {
                rest.starts_with(['.', '-', '_']) || rest.starts_with(|c: char| c.is_ascii_digit())
            })
    })
}

/// Split one `/proc/self/maps` line into its permission field
/// and pathname (the pathname may contain spaces, so it is the
/// remainder after the fifth field).
fn mapping_perms_and_path(line: &str) -> Option<(&str, &str)> {
    let mut fields = line.splitn(6, char::is_whitespace);
    let _address = fields.next()?;
    let perms = fields.next()?;
    let _offset = fields.next()?;
    let _device = fields.next()?;
    let _inode = fields.next()?;
    let path = fields.next()?.trim_start();
    if path.is_empty() {
        return None;
    }
    Some((perms, path))
}

/// The library basename of a mapping path, handling the
/// `memfd:` form the native preload registers sealed libraries
/// under (`/memfd:libfoo.so`).
fn library_basename(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.strip_prefix("memfd:").unwrap_or(name)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use crate::policy::PolicySpec;
    use std::fmt::Write as _;

    fn policy() -> CompiledPolicy {
        CompiledPolicy::compile(PolicySpec::default()).expect("default policy compiles")
    }

    fn report_only_policy() -> CompiledPolicy {
        let spec = PolicySpec {
            mode: PolicyMode::ReportOnly,
            ..PolicySpec::default()
        };
        CompiledPolicy::compile(spec).expect("report-only policy compiles")
    }

    fn config(pairs: &[(RaspModule, ModuleResponse)]) -> RaspModuleConfig {
        RaspModuleConfig::from_pairs(pairs.iter().copied())
    }

    fn traced() -> ModuleObservation {
        ModuleObservation {
            debug: DebugObservation {
                tracer_pid: Some(71),
                ..DebugObservation::default()
            },
            procfs: FridaObservation {
                maps_text: "7f000000-7f001000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n"
                    .to_owned(),
                status_text: "TracerPid:\t71\n".to_owned(),
                ..FridaObservation::default()
            },
            ..ModuleObservation::default()
        }
    }

    fn frida() -> ModuleObservation {
        ModuleObservation {
            procfs: FridaObservation {
                maps_text:
                    "7f100000-7f200000 r-xp 00000000 00:00 0 /data/local/tmp/frida-agent-64.so\n"
                        .to_owned(),
                status_text: "TracerPid:\t0\n".to_owned(),
                tcp_text: "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 0000000000000000 100 0 0 10 0\n"
                    .to_owned(),
                frida_server_present: true,
                ..FridaObservation::default()
            },
            ..ModuleObservation::default()
        }
    }

    #[test]
    fn config_reads_only_grupo2_modules_from_applied() {
        let applied = vec![
            AppliedModule::new("o2".to_owned(), 2, ModuleResponse::LogOnly),
            AppliedModule::new("r1".to_owned(), 2, ModuleResponse::Notify),
            AppliedModule::new("r6".to_owned(), 2, ModuleResponse::Close),
            AppliedModule::new("r7".to_owned(), 2, ModuleResponse::Degrade),
        ];
        let config = RaspModuleConfig::from_applied(&applied);
        assert!(config.is_enabled(RaspModule::R1));
        assert!(config.is_enabled(RaspModule::R7));
        assert!(!config.is_enabled(RaspModule::R2));
        assert_eq!(
            config.response_for(RaspModule::R1),
            Some(ModuleResponse::Notify)
        );
        assert_eq!(config.response_for(RaspModule::R3), None);
    }

    #[test]
    fn r2_memory_scan_and_behavioral_delta_deny_under_close() {
        // A memory scanner's foreign /proc/<pid>/mem fd plus a
        // temporal late-tracer delta, both attributed to R2.
        let observation = ModuleObservation {
            procfs: FridaObservation {
                maps_text: "7f000000-7f001000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n"
                    .to_owned(),
                status_text: "TracerPid:\t0\n".to_owned(),
                fd_targets: vec!["/proc/4242/mem".to_owned()],
                ..FridaObservation::default()
            },
            behavioral_delta: vec![RaspSignal::new(
                "behavior.late_tracer_attached",
                SignalCategory::HookInjection,
                SignalSeverity::Critical,
                EvidenceStrength::Definitive,
                SignalSource::LinuxProcfs,
                "a tracer attached after the startup baseline",
            )],
            ..ModuleObservation::default()
        };
        let close = evaluate_modules(
            &config(&[(RaspModule::R2, ModuleResponse::Close)]),
            &policy(),
            &observation,
        );
        let codes: Vec<&str> = close
            .evidence
            .signals
            .iter()
            .map(|signal| signal.code.as_str())
            .collect();
        assert!(codes.contains(&"memory.foreign_mem_fd_open"), "{codes:?}");
        assert!(
            codes.contains(&"behavior.late_tracer_attached"),
            "{codes:?}"
        );
        assert!(close
            .evidence
            .signals
            .iter()
            .all(|signal| signal.module == "r2"));
        assert!(close.decision.poison_key);
        assert!(close.decision.deny_operation);

        // Without R2 selected neither vector runs.
        let off = evaluate_modules(&config(&[]), &policy(), &observation);
        assert!(off.signals.is_empty());
        assert!(!off.decision.deny_operation);
    }

    #[test]
    fn r1_off_produces_no_signal_even_when_traced() {
        let outcome = evaluate_modules(&config(&[]), &policy(), &traced());
        assert!(outcome.signals.is_empty());
        assert_eq!(outcome.decision.effective_response, RaspResponse::Continue);
        assert!(!outcome.decision.poison_key);
        assert!(!outcome.decision.deny_operation);
        assert_eq!(outcome.evidence.signals.len(), 0);
    }

    #[test]
    fn r1_notify_records_and_allows_close_poisons_and_denies() {
        let notify = evaluate_modules(
            &config(&[(RaspModule::R1, ModuleResponse::Notify)]),
            &policy(),
            &traced(),
        );
        assert_eq!(notify.evidence.signals.len(), 1);
        assert_eq!(notify.evidence.signals[0].module, "r1");
        assert_eq!(notify.evidence.signals[0].code, "debug.tracer_present");
        assert_eq!(notify.decision.effective_response, RaspResponse::Report);
        assert!(!notify.decision.poison_key);
        assert!(!notify.decision.deny_operation);

        let close = evaluate_modules(
            &config(&[(RaspModule::R1, ModuleResponse::Close)]),
            &policy(),
            &traced(),
        );
        assert!(close.decision.poison_key);
        assert!(close.decision.deny_operation);
        assert_eq!(
            close.decision.effective_response,
            RaspResponse::DenySensitiveOperation
        );

        let degrade = evaluate_modules(
            &config(&[(RaspModule::R1, ModuleResponse::Degrade)]),
            &policy(),
            &traced(),
        );
        assert!(!degrade.decision.poison_key);
        assert!(degrade.decision.deny_operation);

        let log_only = evaluate_modules(
            &config(&[(RaspModule::R1, ModuleResponse::LogOnly)]),
            &policy(),
            &traced(),
        );
        assert!(!log_only.decision.poison_key);
        assert!(!log_only.decision.deny_operation);
        assert_eq!(log_only.evidence.signals.len(), 1);
    }

    #[test]
    fn report_only_caps_close_to_record_only() {
        let outcome = evaluate_modules(
            &config(&[(RaspModule::R1, ModuleResponse::Close)]),
            &report_only_policy(),
            &traced(),
        );
        assert!(!outcome.decision.poison_key);
        assert!(!outcome.decision.deny_operation);
        assert_eq!(outcome.decision.effective_response, RaspResponse::Report);
        assert_eq!(outcome.evidence.configured_response, ModuleResponse::Close);
        assert!(outcome
            .evidence
            .capped_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("report-only")));
    }

    #[test]
    fn r1_known_debugger_tool_in_maps_is_a_signal() {
        let mut observation = traced();
        observation.debug.tracer_pid = Some(0);
        observation.procfs.status_text = "TracerPid:\t0\n".to_owned();
        observation.procfs.maps_text =
            "7f100000-7f200000 r-xp 00000000 00:00 0 /data/local/tmp/gdbserver\n".to_owned();
        let outcome = evaluate_modules(
            &config(&[(RaspModule::R1, ModuleResponse::Notify)]),
            &policy(),
            &observation,
        );
        assert!(outcome
            .evidence
            .signals
            .iter()
            .any(|signal| signal.code == "debug.known_tool_present"));
    }

    #[test]
    fn r1_known_tool_marker_in_directory_or_system_lib_is_no_signal() {
        // Fase 1 Maximum phone-test regression: the marker used
        // to match anywhere in the maps line.
        let mut observation = traced();
        observation.debug.tracer_pid = Some(0);
        observation.procfs.status_text = "TracerPid:\t0\n".to_owned();
        observation.procfs.maps_text =
            "7f100000-7f200000 r-xp 00000000 00:00 0 /system/lib64/libandroid_servers.so\n\
             7f200000-7f300000 r-xp 00000000 00:00 0 /data/app/~~ida64hash==/dev.nexora.runtime-ida64==/lib/arm64/libnexora_runtime.so\n"
                .to_owned();
        let outcome = evaluate_modules(
            &config(&[(RaspModule::R1, ModuleResponse::Close)]),
            &policy(),
            &observation,
        );
        assert!(outcome.signals.is_empty(), "signals: {:?}", outcome.signals);
        assert!(!outcome.decision.deny_operation);
        // The real tool basenames still fire.
        for path in [
            "/data/local/tmp/android_server64",
            "/data/local/tmp/liblldb.so",
            "/data/local/tmp/gdbserver64",
        ] {
            observation.procfs.maps_text =
                format!("7f100000-7f200000 r-xp 00000000 00:00 0 {path}\n");
            let outcome = evaluate_modules(
                &config(&[(RaspModule::R1, ModuleResponse::Close)]),
                &policy(),
                &observation,
            );
            assert!(
                outcome
                    .evidence
                    .signals
                    .iter()
                    .any(|signal| signal.code == "debug.known_tool_present"),
                "{path}"
            );
            assert!(outcome.decision.deny_operation, "{path}");
        }
    }

    #[test]
    fn debuggable_info_signal_records_but_never_closes() {
        // Fase 1 Maximum phone-test regression: the debuggable
        // flag is Info/Weak; Close must not inherit it.
        let observation = ModuleObservation {
            debug: DebugObservation {
                application_debuggable: true,
                tracer_pid: Some(0),
                ..DebugObservation::default()
            },
            procfs: FridaObservation {
                maps_text: "7f000000-7f001000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n"
                    .to_owned(),
                status_text: "TracerPid:\t0\n".to_owned(),
                ..FridaObservation::default()
            },
            ..ModuleObservation::default()
        };
        let outcome = evaluate_modules(
            &config(&[(RaspModule::R1, ModuleResponse::Close)]),
            &policy(),
            &observation,
        );
        assert_eq!(outcome.evidence.signals.len(), 1);
        assert_eq!(
            outcome.evidence.signals[0].code,
            "debug.application_debuggable"
        );
        assert!(!outcome.decision.poison_key);
        assert!(!outcome.decision.deny_operation);
        assert_eq!(outcome.decision.effective_response, RaspResponse::Report);
    }

    #[test]
    fn clean_hyperos_style_maps_boot_in_maximum() {
        // Modelled clean-retail observation: system libraries, a
        // Dynamite mapping, the ART JIT cache and the signed
        // runtime library. Maximum (r1/r2/r3 close) must allow.
        let observation = ModuleObservation {
            debug: DebugObservation {
                tracer_pid: Some(0),
                ..DebugObservation::default()
            },
            procfs: FridaObservation {
                maps_text:
                    "7f000000-7f001000 r-xp 00000000 00:00 0 /apex/com.android.art/lib64/libart.so\n\
                     7f100000-7f200000 r--p 00000000 00:00 0 /data/user/0/com.google.android.gms/app_chimera/m/base.apk\n\
                     7f200000-7f300000 rwxp 00000000 00:00 0 [anon:dalvik-jit-code-cache]\n\
                     7f300000-7f400000 r-xp 00000000 00:00 0 /data/app/~~hash==/dev.nexora.runtime-hash==/lib/arm64/libnexora_runtime.so\n\
                     7f400000-7f500000 r-xp 00000000 00:00 0 /mi_ext/lib64/libmiui_runtime.so\n\
                     7f500000-7f600000 r-xp 00000000 00:00 0 /data/app/com.google.android.trichromelibrary/lib/libmonochrome.so\n"
                        .to_owned(),
                status_text: "TracerPid:\t0\n".to_owned(),
                application_id: "dev.nexora.runtime".to_owned(),
                ..FridaObservation::default()
            },
            signed_libraries: vec!["libnexora_runtime.so".to_owned()],
            ..ModuleObservation::default()
        };
        let outcome = evaluate_modules(
            &config(&[
                (RaspModule::R1, ModuleResponse::Close),
                (RaspModule::R2, ModuleResponse::Close),
                (RaspModule::R3, ModuleResponse::Close),
            ]),
            &policy(),
            &observation,
        );
        assert!(outcome.signals.is_empty(), "signals: {:?}", outcome.signals);
        assert!(!outcome.decision.deny_operation);
        assert_eq!(outcome.decision.effective_response, RaspResponse::Continue);
    }

    #[test]
    fn r2_off_produces_no_signal_even_with_frida_present() {
        let outcome = evaluate_modules(
            &config(&[(RaspModule::R1, ModuleResponse::Close)]),
            &policy(),
            &frida(),
        );
        assert!(outcome.signals.is_empty(), "signals: {:?}", outcome.signals);
        assert_eq!(outcome.decision.effective_response, RaspResponse::Continue);
    }

    #[test]
    fn r2_on_fires_frida_maps_port_and_server() {
        let outcome = evaluate_modules(
            &config(&[(RaspModule::R2, ModuleResponse::Notify)]),
            &policy(),
            &frida(),
        );
        let codes: Vec<&str> = outcome
            .evidence
            .signals
            .iter()
            .map(|signal| signal.code.as_str())
            .collect();
        assert!(codes.contains(&"hook.frida_agent_present"), "{codes:?}");
        assert!(
            codes.contains(&"hook.frida_default_port_listening"),
            "{codes:?}"
        );
        assert!(codes.contains(&"hook.frida_server_present"), "{codes:?}");
        assert!(outcome.evidence.signals.iter().all(|s| s.module == "r2"));
        // Notify records the fusion; it does not corrupt even
        // though the legacy gate fired.
        assert!(outcome.evidence.corruption_gate_fired);
        assert!(!outcome.decision.poison_key);
        assert!(!outcome.decision.deny_operation);
    }

    #[test]
    fn r2_xposed_artifact_and_maps_fire() {
        let observation = ModuleObservation {
            procfs: FridaObservation {
                maps_text:
                    "7f100000-7f200000 r-xp 00000000 00:00 0 /system/lib64/libxposed_art.so\n"
                        .to_owned(),
                status_text: "TracerPid:\t0\n".to_owned(),
                xposed_artifact_present: true,
                ..FridaObservation::default()
            },
            ..ModuleObservation::default()
        };
        let outcome = evaluate_modules(
            &config(&[(RaspModule::R2, ModuleResponse::Close)]),
            &policy(),
            &observation,
        );
        let codes: Vec<&str> = outcome
            .evidence
            .signals
            .iter()
            .map(|signal| signal.code.as_str())
            .collect();
        assert!(
            codes.contains(&"hook.xposed_framework_present"),
            "{codes:?}"
        );
        assert!(codes.contains(&"hook.xposed_artifact_present"), "{codes:?}");
        assert!(outcome.decision.poison_key);
        assert!(outcome.decision.deny_operation);
    }

    #[test]
    fn strongest_fired_response_wins() {
        let mut observation = frida();
        observation.debug.tracer_pid = Some(71);
        let outcome = evaluate_modules(
            &config(&[
                (RaspModule::R1, ModuleResponse::Notify),
                (RaspModule::R2, ModuleResponse::Degrade),
            ]),
            &policy(),
            &observation,
        );
        assert_eq!(
            outcome.evidence.configured_response,
            ModuleResponse::Degrade
        );
        assert!(outcome.decision.deny_operation);
        assert!(!outcome.decision.poison_key);
    }

    #[test]
    fn r3_detects_injected_so_and_ignores_system_and_signed() {
        let maps = "\
7f000000-7f001000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n\
7f001000-7f002000 r-xp 00000000 00:00 0 /apex/com.android.art/lib64/libart.so\n\
7f002000-7f003000 r-xp 00000000 00:00 0 /data/app/com.example.app/lib/arm64/libfoo.so\n\
7f003000-7f004000 r-xp 00000000 00:00 0 /memfd:libsealed.so (deleted)\n\
7f004000-7f005000 r-xp 00000000 00:00 0 /data/app/com.google.android.webview/lib/arm64/libmonochrome.so\n\
7f005000-7f006000 r-xp 00000000 00:00 0 /data/local/tmp/libevil.so\n\
7f006000-7f007000 r--p 00000000 00:00 0 /data/local/tmp/libdata.so\n";
        let signed = vec!["libfoo.so".to_owned(), "libsealed.so".to_owned()];
        let injected = detect_injected_libraries(maps, &signed);
        assert_eq!(injected.len(), 1, "{injected:?}");
        assert!(injected[0].contains("libevil.so"));
    }

    #[test]
    fn r3_off_no_signal_on_no_signal() {
        let observation = ModuleObservation {
            procfs: FridaObservation {
                maps_text: "7f005000-7f006000 r-xp 00000000 00:00 0 /data/local/tmp/libevil.so\n"
                    .to_owned(),
                status_text: "TracerPid:\t0\n".to_owned(),
                ..FridaObservation::default()
            },
            signed_libraries: vec!["libfoo.so".to_owned()],
            ..ModuleObservation::default()
        };
        let off = evaluate_modules(&config(&[]), &policy(), &observation);
        assert!(off.signals.is_empty());
        let on = evaluate_modules(
            &config(&[(RaspModule::R3, ModuleResponse::Close)]),
            &policy(),
            &observation,
        );
        assert_eq!(on.evidence.signals.len(), 1);
        assert_eq!(on.evidence.signals[0].module, "r3");
        assert_eq!(on.evidence.signals[0].code, "hook.injected_library_present");
        assert!(on.decision.poison_key);
        assert!(on.decision.deny_operation);
    }

    #[test]
    fn r4_r5_alone_never_close_even_when_configured_close() {
        let observation = ModuleObservation {
            modified_system: ModifiedSystemObservation {
                root_management_artifact_count: 2,
                privileged_binary_artifact_count: 1,
                ..ModifiedSystemObservation::default()
            },
            emulator: EmulatorObservation {
                qemu_transport_present: true,
                emulator_device_profile: true,
                ..EmulatorObservation::default()
            },
            ..ModuleObservation::default()
        };
        let outcome = evaluate_modules(
            &config(&[
                (RaspModule::R4, ModuleResponse::Close),
                (RaspModule::R5, ModuleResponse::Close),
            ]),
            &policy(),
            &observation,
        );
        assert!(!outcome.signals.is_empty());
        assert!(!outcome.decision.poison_key);
        assert!(!outcome.decision.deny_operation);
        assert_eq!(outcome.decision.effective_response, RaspResponse::Report);
        assert!(outcome
            .evidence
            .capped_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("never block")));
    }

    #[test]
    fn r4_combined_with_grave_signal_can_close() {
        let mut observation = traced();
        observation.modified_system = ModifiedSystemObservation {
            root_management_artifact_count: 1,
            ..ModifiedSystemObservation::default()
        };
        let outcome = evaluate_modules(
            &config(&[
                (RaspModule::R1, ModuleResponse::Notify),
                (RaspModule::R4, ModuleResponse::Close),
            ]),
            &policy(),
            &observation,
        );
        // The tracer is the grave combination partner; root
        // alone would have been capped.
        assert!(outcome.decision.poison_key);
        assert!(outcome.decision.deny_operation);
        assert!(outcome.evidence.capped_reason.is_none());
    }

    #[test]
    fn r5_off_no_signal_on_signal() {
        let observation = ModuleObservation {
            emulator: EmulatorObservation {
                qemu_transport_present: true,
                ..EmulatorObservation::default()
            },
            ..ModuleObservation::default()
        };
        let off = evaluate_modules(&config(&[]), &policy(), &observation);
        assert!(off.signals.is_empty());
        let on = evaluate_modules(
            &config(&[(RaspModule::R5, ModuleResponse::Notify)]),
            &policy(),
            &observation,
        );
        assert_eq!(on.evidence.signals.len(), 1);
        assert_eq!(on.evidence.signals[0].module, "r5");
        assert!(!on.decision.deny_operation);
    }

    #[test]
    fn r7_overlay_signal_follows_selection_and_response() {
        let observation = ModuleObservation {
            overlay: OverlayObservation {
                overlay_window_present: true,
            },
            ..ModuleObservation::default()
        };
        let off = evaluate_modules(&config(&[]), &policy(), &observation);
        assert!(off.signals.is_empty());
        let on = evaluate_modules(
            &config(&[(RaspModule::R7, ModuleResponse::Degrade)]),
            &policy(),
            &observation,
        );
        assert_eq!(on.evidence.signals.len(), 1);
        assert_eq!(on.evidence.signals[0].code, "overlay.window_present");
        assert!(on.decision.deny_operation);
        assert!(!on.decision.poison_key);
    }

    #[test]
    fn maximum_denies_renamed_frida_by_behavior_alone() {
        // Pedro's rule: a renamed server/agent on a custom port,
        // with no known name anywhere, still denies in Maximum
        // (R2 close) through each behavioral channel on its own.
        let maximum = config(&[(RaspModule::R2, ModuleResponse::Close)]);
        let channels: Vec<(&str, FridaObservation)> = vec![
            (
                "hook.temp_executable_present",
                FridaObservation {
                    temp_artifacts: vec![crate::behavior::TempArtifact {
                        name: "update-service".to_owned(),
                        is_dir: false,
                        executable: true,
                        elf_magic: true,
                    }],
                    ..FridaObservation::default()
                },
            ),
            (
                "hook.frida_protocol_listening",
                FridaObservation {
                    dbus_listener_ports: vec![31337],
                    ..FridaObservation::default()
                },
            ),
            (
                "hook.instrumentation_thread_present",
                FridaObservation {
                    thread_names: vec!["main".to_owned(), "gum-js-loop".to_owned()],
                    ..FridaObservation::default()
                },
            ),
            (
                "hook.temp_library_mapped",
                FridaObservation {
                    maps_text:
                        "7f100000-7f200000 r-xp 00000000 00:00 0 /data/local/tmp/libhelper.so\n"
                            .to_owned(),
                    ..FridaObservation::default()
                },
            ),
            (
                "hook.shell_owned_listener",
                FridaObservation {
                    tcp_text: " 0: 0100007F:7A69 00000000:0000 0A 00000000:00000000 00:00000000 00000000 2000 0 1 1 0 10 0\n"
                        .to_owned(),
                    ..FridaObservation::default()
                },
            ),
        ];
        for (code, procfs) in channels {
            let observation = ModuleObservation {
                procfs,
                ..ModuleObservation::default()
            };
            let outcome = evaluate_modules(&maximum, &policy(), &observation);
            assert!(
                outcome
                    .evidence
                    .signals
                    .iter()
                    .any(|signal| signal.code == code),
                "{code}: {:?}",
                outcome.evidence.signals
            );
            assert!(
                outcome.decision.deny_operation,
                "{code} must deny in Maximum"
            );
            assert!(outcome.decision.poison_key, "{code} must poison in Maximum");
        }
        // The same evidence under a notify profile only records.
        let observation = ModuleObservation {
            procfs: FridaObservation {
                dbus_listener_ports: vec![31337],
                ..FridaObservation::default()
            },
            ..ModuleObservation::default()
        };
        let notify = evaluate_modules(
            &config(&[(RaspModule::R2, ModuleResponse::Notify)]),
            &policy(),
            &observation,
        );
        assert!(!notify.decision.deny_operation);
        assert_eq!(notify.evidence.signals.len(), 1);
    }

    #[test]
    fn behavioral_record_only_signal_never_closes() {
        // Anonymous-exec volume is Low/Weak: recorded in Maximum,
        // never a denial on its own (JIT false positives).
        let mut maps = String::new();
        for index in 0..crate::behavior::ANON_EXEC_RECORD_THRESHOLD {
            let _ = writeln!(
                maps,
                "7f{index:06x}000-7f{index:06x}fff r-xp 00000000 00:00 0 [anon]"
            );
        }
        let observation = ModuleObservation {
            procfs: FridaObservation {
                maps_text: maps,
                ..FridaObservation::default()
            },
            ..ModuleObservation::default()
        };
        let outcome = evaluate_modules(
            &config(&[(RaspModule::R2, ModuleResponse::Close)]),
            &policy(),
            &observation,
        );
        assert_eq!(outcome.evidence.signals.len(), 1);
        assert!(!outcome.decision.deny_operation);
        assert!(!outcome.decision.poison_key);
    }
}
