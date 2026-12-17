//! Nexora Shield Phase E runtime application self-protection engine.
//!
//! This crate models normalized runtime security evidence. Platform adapters
//! collect observations; this portable layer turns them into deterministic,
//! auditable signals without terminating the application or performing
//! destructive actions.

#![forbid(unsafe_code)]
#![allow(
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::similar_names,
    clippy::struct_excessive_bools
)]

mod behavior;
mod container;
mod corruption;
mod debug;
mod emulator;
mod frida;
mod hook;
mod instrumentation;
mod integrity_fusion;
mod lab;
mod memory_scan;
mod modified_system;
mod modules;
mod policy;
mod ptrace;
mod response;
mod risk;
mod signal;
mod xposed;

pub use behavior::{
    evaluate_behavioral, is_active_temp_artifact, is_dbus_auth_rejection, parse_listening_sockets,
    BehaviorTracker, ListeningSocket, ProcessObservation, TempArtifact,
    ANON_EXEC_GROWTH_RECORD_THRESHOLD, ANON_EXEC_RECORD_THRESHOLD, INSTRUMENTATION_THREAD_PREFIXES,
    SHELL_UID, TEMP_STAGING_PREFIXES,
};
pub use container::{
    VirtualContainerEvaluator, VirtualContainerObservation, CONTAINER_MAP_MARKERS,
};
pub use corruption::{CorruptionGate, CorruptionVerdict, CONFIRMED_INJECTION_CODES};
pub use debug::{DebugEvaluator, DebugObservation};
pub use emulator::{EmulatorEvaluator, EmulatorObservation};
pub use frida::{
    detect_frida_in_maps, detect_frida_port, detect_jdwp_agent_in_maps,
    detect_writable_executable_mapping, evaluate_frida, evaluate_tamper,
    may_continue_sensitive_work, parse_tracer_pid, read_procfs_observation, FridaObservation,
    FRIDA_CLUSTER_PORT, FRIDA_DEFAULT_PORT, FRIDA_MAP_MARKERS, JDWP_MAP_MARKER,
};
pub use hook::{HookInjectionEvaluator, HookInjectionObservation};
pub use instrumentation::{InstrumentationEvaluator, InstrumentationObservation};
pub use integrity_fusion::IntegritySignalFusion;
pub use lab::{
    FalsePositiveCase, FalsePositiveCaseResult, FalsePositiveLab, FalsePositiveLabReport,
};
pub use memory_scan::{evaluate_memory_scan, MEMORY_SCANNER_MARKERS, SHARED_STORAGE_PREFIXES};
pub use modified_system::{
    classify_root_observation, ModifiedSystemEvaluator, ModifiedSystemObservation,
    ROOT_ARTIFACT_PATHS,
};
pub use modules::{
    detect_injected_libraries, evaluate_modules, ModuleEvidence, ModuleObservation, ModuleOutcome,
    ModuleSignalEvidence, OverlayObservation, RaspModule, RaspModuleConfig,
    DEBUGGER_TOOL_MAP_MARKERS, EXTERNAL_PROVIDER_MARKERS, FRIDA_SERVER_PATHS,
    SYSTEM_LIBRARY_PATH_PREFIXES, XPOSED_ARTIFACT_PATHS,
};
pub use policy::{CompiledPolicy, CorruptionPolicy, PolicyError, PolicyMode, PolicySpec};
pub use ptrace::{SelfPtraceEvaluator, SelfPtraceObservation};
pub use response::{RaspResponse, ResponseDecision, ResponseEngine};
pub use risk::{RiskAssessment, RiskEngine, RiskLevel, RiskReason, RiskThresholds};
pub use signal::{
    EvidenceStrength, RaspSignal, SignalCategory, SignalSet, SignalSeverity, SignalSource,
};
pub use xposed::{XposedEvaluator, XposedObservation, SUBSTRATE_MAP_MARKERS, XPOSED_MAP_MARKERS};
