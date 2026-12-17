//! Nexora Shield Phase G VM Shield.
//!
//! The VM is selective by design. Methods are virtualized only after an
//! eligibility gate proves that the current lowering/runtime contract can
//! preserve their supported semantics.
//!
//! V1 expanded surface: `boolean`/`long`/`String` values are
//! first-class, arrays and objects execute through the `VmHost` heap
//! contract (`MemoryHost` is the in-crate reference host), calls,
//! fields and typed/catch-all handlers dispatch through the host, and
//! a program can ship as AEAD-encrypted bytecode
//! (`EncryptedVmProgram`, XChaCha20-Poly1305) instead of the
//! plaintext opcode stream. `float`/`double`, `invoke-dynamic`,
//! switch/fill-array payloads and monitors remain ineligible. The
//! Android native int-VM tier (`shield-native`) is unchanged: it
//! still executes only pure-int methods without a host, so expanded
//! methods are not yet wired into the APK stub/JNI lane.

#![forbid(unsafe_code)]
#![allow(
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::similar_names,
    clippy::too_many_lines
)]

mod constant_pool;
mod eligibility;
mod encrypted;
mod error;
mod host;
mod interpreter;
mod ir;
mod lowering;
mod opcode;
mod perf;
mod seal;
mod security;
mod selection;
mod value;

pub use constant_pool::{ConstantPool, VmConstant};
pub use eligibility::{
    EligibilityAnalyzer, EligibilityFeature, EligibilityPolicy, EligibilityReason,
    EligibilityReport,
};
pub use encrypted::{EncryptedVmProgram, ENCRYPTED_PROGRAM_VERSION};
pub use error::{Result, VmError};
pub use host::{MemoryHost, NullHost, VmHost, MAX_MEMORY_HOST_ARRAY};
pub use interpreter::{ExecutionConfig, ExecutionResult, Interpreter, SealedExecution};
pub use ir::{
    ArrayKind, BinaryConstOp, BranchCondition, ConvertOp, LongOp, ShiftOp, VmException,
    VmExceptionHandler, VmInstruction, VmMethod, VmRegister,
};
pub use lowering::DexLowerer;
pub use opcode::{OpcodeAllocation, OpcodeStream, SemanticOpcode, ALL_SEMANTIC_OPCODES};
pub use perf::{PerformanceEstimate, PerformanceEstimator};
pub use seal::{MetadataSealer, SealedMetadata, VmMetadata};
pub use security::{SecurityBenchmarkReport, VmSecurityBenchmark};
pub use selection::{
    SelectionPlan, SelectionPlanner, VmSelectionConfig, VmSelectionMode, VmSelector,
};
pub use value::VmValue;
