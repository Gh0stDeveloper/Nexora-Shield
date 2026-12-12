//! Nexora Shield Phase B DEX engine.
//!
//! The engine parses standard DEX, validates structural/runtime invariants,
//! builds CFG/type/SSA representations, resolves selectors, analyzes
//! reflection/JNI compatibility, performs fixed-layout safe renaming and
//! metadata reduction, and rewrites canonical multidex sets.

#![forbid(unsafe_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::similar_names,
    clippy::struct_excessive_bools,
    clippy::too_many_lines
)]

mod analysis;
mod cfg;
mod checksum;
mod compatibility;
mod emit;
mod error;
mod flow;
mod graph;
mod hierarchy;
mod ir;
mod linked_classes;
mod linked_members;
mod model;
mod multidex;
mod ownership;
mod parser;
mod rebuild;
mod reflection;
mod selector;
mod serialization;
mod strings;
mod transform;
mod typecheck;
mod validator;

pub use analysis::{BlockTypeState, RegisterType, TypeAnalysis, TypeAnalyzer};
pub use cfg::{BasicBlock, ControlFlowGraph};
pub use checksum::{adler32, refresh_integrity, sha1, verify_integrity};
pub use compatibility::{CompatibilityAnalyzer, CompatibilityReport};
pub use emit::{emit_dex, EmitReport, OpaqueBlobCounts, RewritePlan};
pub use error::{DexError, Result};
pub use flow::{
    assess_method, decode_prerequisites, rewrite_method, structurally_rewritable,
    verify_flow_rewrite, DecodePrerequisites, FlowConfig, FlowVerification, MethodAssessment,
    MethodFlowReport, NewCode, MAX_FLATTENED_BLOCKS, MAX_FLATTENED_INSNS, MAX_REGISTERS,
};
pub use graph::{EdgeKind, GraphNode, ReferenceEdge, ReferenceGraph};
pub use ir::{IrBlock, IrInstruction, IrMethod, IrPhi, SsaValue};
pub use linked_members::{
    find_shared_member_name_collision, SharedMemberCollision, SHARED_MEMBER_NAME_ERROR,
};
pub use model::{
    CatchHandler, ClassData, ClassDef, CodeItem, DexFile, DexHeader, DexString, EncodedField,
    EncodedMethod, FieldId, Instruction, MethodId, ProtoId, PseudoInstruction, ReferenceKind,
    TryItem, TypeId, ACC_NATIVE, ACC_STATIC, DEX_ENDIAN_CONSTANT, DEX_HEADER_SIZE, NO_INDEX,
};
pub use multidex::{
    canonical_dex_index, canonical_dex_name, DexInput, DexRewriteOutput, DexUnit, FlowLayerConfig,
    MultiDexRewriteConfig, MultiDexSet, O3FlowSelection, O3Mode,
};
pub use ownership::{
    descriptor_to_dotted, dotted_to_descriptor, package_of, package_of_dotted, Ownership,
};
pub use parser::DexParser;
pub use rebuild::{rebuild_with_code, rebuild_with_code_and_renames, RebuildReport};
pub use reflection::{
    NameSource, ReflectionAllowlist, ReflectionSite, ReflectionSymbol, SiteKind, UnresolvedKind,
};
pub use selector::{
    glob_match, package_matches_prefix, Selection, Selector, SelectorKind, SelectorResolver,
};
pub use serialization::{SerializationKind, SerializationReport};
pub use strings::{
    const_string_sites, is_literal_only_string, non_code_string_refs, EncodeSkip, EncodedString,
    StringObfuscationPlan, MAX_OBFUSCATED_STRING_LEN, MIN_OBFUSCATED_STRING_LEN,
};
pub use transform::{
    is_contract_name, DexRewriteAudit, DexRewriteVerifier, DexWriter, MetadataReducer,
    MetadataReductionReport, RenameConfig, RenamePass, RenameRecord, RenameReport, RenameResult,
};
pub use typecheck::flatten_preserves_register_types;
pub use validator::{DexValidator, ValidationReport};
