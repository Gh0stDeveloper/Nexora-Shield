//! Control-flow flattening and inline string decoding for DEX methods.
//!
//! This module rewrites method bodies at the code-item level. It exists
//! because the fixed-layout writer (`DexWriter::patch_strings`) can only
//! change bytes in place: any transform that grows code needs new code items,
//! which are appended by `rebuild.rs`.
//!
//! # Control-flow flattening
//!
//! Each basic block of a selected method becomes one state of a dispatcher:
//!
//! ```text
//!   const/16 state, entry
//!   packed-switch state, +payload   // payload maps state -> block offset
//!   <dead-end return>               // reached only with a corrupt state
//!   <block 0 (shuffled order)>      // ends with const/16 state, next; goto/32 switch
//!   <block 1>
//!   ...
//!   <packed-switch payload>
//! ```
//!
//! Conditional branches keep their original test: the taken path jumps to a
//! small stub that sets the target state, the fall-through path sets the
//! fall-through state, and both stubs jump back to the dispatcher. Returns
//! and throws are kept verbatim. The original straight-line instructions are
//! preserved in order inside each block, so the transform is a pure
//! control-flow re-layout, not a semantic rewrite.
//!
//! # Inline string decoding
//!
//! A `const-string` site whose literal is in the [`StringObfuscationPlan`]
//! is replaced by a straight-line sequence that rebuilds the decoded value
//! from immediates (see `strings.rs` for why this is encoding, not
//! encryption): allocate a `char[]`, store each decoded character, and call
//! `String.<init>([C)V`. The sequence only uses method/type references that
//! already exist in the DEX, so no table grows. When the temporary registers
//! do not fit the 4-bit fields of `new-array`, two low registers are saved
//! and restored around that one instruction.
//!
//! Phase F task 3 raised the eligible literal length from 32 to a
//! measured 128 UTF-16 units (`strings::MAX_OBFUSCATED_STRING_LEN`).
//! No chunking machinery is needed for longer literals: the decode
//! sequence is already per-unit straight-line code (8 code units per
//! unit), so a 128-unit literal is the same sequence repeated — the
//! register budget is unchanged (the same five temporaries), and the
//! 32,767 code-unit method cap (`MAX_FLATTENED_INSNS`, enforced in
//! `assess_method`/`rewrite_method`) is what bounds how many long
//! sites one method may carry. Non-ASCII literals decode identically:
//! the sequence XORs UTF-16 units, never bytes.
//!
//! # Fail-closed eligibility
//!
//! A method is rewritten only when every check passes; otherwise it is
//! skipped with a recorded reason and its bytes are left untouched:
//! no try/catch handlers, no switch/fill-array payloads, no `move-exception`,
//! no branch target on a `move-result`, register budget (new registers must
//! stay below 256), flattened size below 32_767 code units (so every 16-bit
//! branch offset still fits), and at most 4096 blocks. Nothing is ever
//! partially rewritten.

use crate::cfg::ControlFlowGraph;
use crate::error::{DexError, Result};
use crate::model::{CodeItem, DexFile, Instruction, ProtoId, ReferenceKind, ACC_STATIC};
use crate::strings::StringObfuscationPlan;
use std::collections::{BTreeMap, BTreeSet};

/// Bounds that keep every emitted branch offset and register index valid.
pub const MAX_FLATTENED_INSNS: u32 = 32_767;
pub const MAX_FLATTENED_BLOCKS: usize = 4_096;
pub const MAX_REGISTERS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowConfig {
    pub flatten: bool,
    pub decode_strings: bool,
    pub seed: u64,
    /// Grupo 4 (O3): insert one opaque predicate + false
    /// branch at method entry (see `opaque_sequence`). Only
    /// set for explicitly marked O3 functions; the Maximum
    /// preset's all-eligible flattening keeps it off, so the
    /// phone-verified Maximum behaviour is unchanged.
    pub opaque_predicates: bool,
}

impl Default for FlowConfig {
    fn default() -> Self {
        Self {
            flatten: true,
            decode_strings: true,
            seed: 0x4e45_584f_5241_5348,
            opaque_predicates: false,
        }
    }
}

/// A rewritten method body: new register count and new code units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCode {
    pub registers_size: u16,
    pub insns: Vec<u16>,
}

/// Per-method outcome of the flow pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodFlowReport {
    pub method_idx: u32,
    pub flattened: bool,
    /// Grupo 4 (O3): opaque predicates inserted (0 or 1).
    pub opaque_predicates: usize,
    pub strings_decoded: usize,
    pub blocks_before: usize,
    pub skipped_reason: Option<String>,
}

/// What the flow pass decided for one method before rewriting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodAssessment {
    pub rewritable: bool,
    pub reason: Option<String>,
    pub blocks: usize,
    pub decode_sites: usize,
}

/// The DEX references inline string decoding needs. All three must already
/// exist in the DEX; the pass never grows a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodePrerequisites {
    pub char_array_type: u32,
    pub string_type: u32,
    pub string_init: u32,
}

/// Find the `[C` type, the `Ljava/lang/String;` type and the
/// `String.<init>([C)V` method. Returns `None` when any of them is absent.
#[must_use]
pub fn decode_prerequisites(dex: &DexFile) -> Option<DecodePrerequisites> {
    let char_array_type =
        dex.types
            .iter()
            .position(|type_id| dex.string(type_id.descriptor_idx) == Some("[C"))? as u32;
    let string_type = dex
        .types
        .iter()
        .position(|type_id| dex.string(type_id.descriptor_idx) == Some("Ljava/lang/String;"))?
        as u32;
    let string_init = dex.methods.iter().position(|method| {
        dex.string(method.name_idx) == Some("<init>")
            && dex.type_descriptor(u32::from(method.class_idx)) == Some("Ljava/lang/String;")
            && dex
                .protos
                .get(method.proto_idx as usize)
                .is_some_and(|proto| {
                    dex.type_descriptor(proto.return_type_idx) == Some("V")
                        && proto.parameters.len() == 1
                        && u32::from(proto.parameters[0]) == char_array_type
                })
    })? as u32;
    Some(DecodePrerequisites {
        char_array_type,
        string_type,
        string_init,
    })
}

/// Decide whether a method can be rewritten at all, without rewriting it.
/// A method is rewritable when the cheap structural checks pass and there is
/// something to do (at least two blocks to flatten, or at least one planned
/// string site to decode).
#[must_use]
pub fn assess_method(
    dex: &DexFile,
    method_idx: u32,
    config: &FlowConfig,
    plan: &StringObfuscationPlan,
) -> MethodAssessment {
    let no_reason = |blocks: usize, decode_sites: usize| MethodAssessment {
        rewritable: true,
        reason: None,
        blocks,
        decode_sites,
    };
    let skipped = |reason: &str, blocks: usize, decode_sites: usize| MethodAssessment {
        rewritable: false,
        reason: Some(reason.to_owned()),
        blocks,
        decode_sites,
    };
    let Some(code) = dex.code_for_method(method_idx) else {
        return skipped("method has no code", 0, 0);
    };
    if let Some(reason) = structural_reason(code, config) {
        return skipped(&reason, 0, 0);
    }
    let decode_sites = if config.decode_strings {
        count_decode_sites(code, plan)
    } else {
        0
    };
    if !config.flatten {
        if decode_sites == 0 && !config.opaque_predicates {
            return skipped("no planned string site in this method", 0, 0);
        }
        // The linear path expands every planned `const-string` site
        // inline, so a method carrying hundreds of sites (a big
        // `<clinit>` string table, say) grows far past the
        // branch-offset limit even though its original body is
        // small. Refuse it here, before the string plan is rebuilt
        // against the rewrite set: refusing only after emission
        // (`rewrite_method`'s post-check) would leave the method
        // untouched while its literals are already encoded in the
        // plan, and verification then fails the whole DEX with
        // "encoded string is still loaded by a const-string".
        if estimated_new_size(code, None, plan, config) > u64::from(MAX_FLATTENED_INSNS) {
            return skipped(
                "rewritten method would exceed the branch-offset limit",
                0,
                decode_sites,
            );
        }
        return no_reason(0, decode_sites);
    }
    let Ok(cfg) = ControlFlowGraph::build(code) else {
        return skipped("control-flow graph cannot be built", 0, decode_sites);
    };
    if cfg.blocks.len() > MAX_FLATTENED_BLOCKS {
        return skipped(
            "method has too many basic blocks",
            cfg.blocks.len(),
            decode_sites,
        );
    }
    if cfg.blocks.len() < 2 && decode_sites == 0 && !config.opaque_predicates {
        return skipped("single basic block with no string site to decode", 1, 0);
    }
    if estimated_new_size(code, Some(cfg.blocks.len()), plan, config)
        > u64::from(MAX_FLATTENED_INSNS)
    {
        return skipped(
            "rewritten method would exceed the branch-offset limit",
            cfg.blocks.len(),
            decode_sites,
        );
    }
    // Control-flow flattening funnels every block through one
    // packed-switch dispatcher, so ART must merge register types
    // from every block end plus the method entry into a single
    // dispatcher state, and every block starts from that merged
    // state. A register whose type changes across blocks (d8
    // routinely reuses a dead parameter register as scratch of a
    // different type) merges to Conflict and ART rejects the
    // flattened method with VerifyError at load time — the class
    // itself fails verification before any code runs. Refuse such
    // methods here, before the string plan is rebuilt against the
    // rewrite set, so a refused method keeps its original body and
    // its literals are never encoded without a decoder.
    match crate::typecheck::flatten_preserves_register_types(dex, method_idx) {
        Ok(true) => {}
        Ok(false) | Err(_) => {
            return skipped(
                "flattening would break register types (a register changes type across blocks; ART would reject the flattened method)",
                cfg.blocks.len(),
                decode_sites,
            );
        }
    }
    no_reason(cfg.blocks.len(), decode_sites)
}

/// Structural eligibility only: no try/catch, no payloads, no
/// branch-into-move-result, register budget. This does not depend on the
/// string plan, so the stage can use it to decide which methods the plan
/// may cover before the plan exists.
#[must_use]
pub fn structurally_rewritable(dex: &DexFile, method_idx: u32, config: &FlowConfig) -> bool {
    let Some(code) = dex.code_for_method(method_idx) else {
        return false;
    };
    structural_reason(code, config).is_none()
}

fn structural_reason(code: &CodeItem, config: &FlowConfig) -> Option<String> {
    if !code.tries.is_empty() || code.tries_size != 0 || !code.handlers.is_empty() {
        return Some("try/catch handlers present".into());
    }
    if code.instructions.iter().any(|instruction| {
        instruction.is_payload() || matches!(instruction.opcode, 0x26 | 0x2b | 0x2c | 0x0d)
    }) {
        return Some("switch/fill-array payload or move-exception present".into());
    }
    let move_result_starts: BTreeSet<u32> = code
        .instructions
        .iter()
        .filter(|instruction| matches!(instruction.opcode, 0x0a..=0x0c))
        .map(|instruction| instruction.offset)
        .collect();
    if code.instructions.iter().any(|instruction| {
        instruction
            .branch_targets
            .iter()
            .any(|target| move_result_starts.contains(target))
    }) {
        return Some("a branch targets a move-result instruction".into());
    }
    let extras = usize::from(config.flatten)
        + if config.opaque_predicates { 2 } else { 0 }
        + if config.decode_strings { 5 } else { 0 };
    // The rewrite grows the frame by the temporaries AND by the
    // parameter registers, which move to the top of the frame (see
    // `param_entry_moves`); both must fit below 256 registers.
    if usize::from(code.registers_size) + extras + usize::from(code.ins_size) >= MAX_REGISTERS {
        return Some("register file has no room for the rewrite temporaries".into());
    }
    None
}

fn count_decode_sites(code: &CodeItem, plan: &StringObfuscationPlan) -> usize {
    code.instructions
        .iter()
        .filter(|instruction| {
            matches!(instruction.opcode, 0x1a | 0x1b)
                && matches!(
                    instruction.reference,
                    Some((ReferenceKind::String, index)) if plan.encodings.contains_key(&index)
                )
        })
        .count()
}

/// Proven upper bound on the emitted size, in code units, of
/// rewriting `code` under `config`/`plan`. `blocks` is the
/// control-flow block count for the flattened path, `None` for the
/// linear path.
///
/// This bound is load-bearing, not advisory: `assess_method` is the
/// last refusal point before the string plan is rebuilt against the
/// rewrite set, so a method it calls rewritable must actually emit
/// within `MAX_FLATTENED_INSNS`. If emission could exceed the limit
/// anyway, `rewrite_method` would return no code for a method whose
/// literals the plan already encoded, leaving encoded strings loaded
/// by untouched `const-string` sites. Every term below therefore
/// over-counts:
///
/// * the original body at full `insns_size` (terminators the
///   flattened path replaces, and the `const-string` widths the
///   decode expansion replaces, are counted anyway);
/// * entry moves: at most one two-unit move per parameter slot,
///   plus the opaque sequence when enabled;
/// * decode expansion per planned site at the indirect
///   `new-array` width (`22 + 8 * chars`; the direct width is
///   `12 + 8 * chars` — see `Emitter::decode_width`);
/// * linear path: short gotos widen to three units, at most two
///   extra units each;
/// * flattened path: the eight-unit dispatcher prologue, at most
///   ten stub units per block (a conditional terminator emits its
///   own width plus two five-unit state stubs; goto/fall-through
///   terminators add at most five), and the packed-switch payload
///   (`4 + 2 * blocks`, plus at most one alignment nop).
///
/// Saturating arithmetic: a pathological DEX must read as "too
/// large", never wrap around to "small".
fn estimated_new_size(
    code: &CodeItem,
    blocks: Option<usize>,
    plan: &StringObfuscationPlan,
    config: &FlowConfig,
) -> u64 {
    let mut size = u64::from(code.insns_size)
        .saturating_add(2 * u64::from(code.ins_size))
        .saturating_add(if config.opaque_predicates {
            u64::from(OPAQUE_SEQUENCE_LEN)
        } else {
            0
        });
    if let Some(blocks) = blocks {
        let blocks = u64::try_from(blocks).unwrap_or(u64::MAX);
        size = size
            .saturating_add(13)
            .saturating_add(blocks.saturating_mul(12));
    } else {
        let widened_gotos = code
            .instructions
            .iter()
            .filter(|instruction| matches!(instruction.opcode, 0x28 | 0x29))
            .count();
        size = size.saturating_add(
            u64::try_from(widened_gotos)
                .unwrap_or(u64::MAX)
                .saturating_mul(2),
        );
    }
    if config.decode_strings {
        for instruction in &code.instructions {
            if !matches!(instruction.opcode, 0x1a | 0x1b) {
                continue;
            }
            let Some((ReferenceKind::String, index)) = instruction.reference else {
                continue;
            };
            let Some(encoded) = plan.encodings.get(&index) else {
                continue;
            };
            let chars = u64::try_from(encoded.encoded.encode_utf16().count()).unwrap_or(u64::MAX);
            size = size.saturating_add(chars.saturating_mul(8).saturating_add(22));
        }
    }
    size
}

/// Entry moves that restore a method's parameters after the rewrite
/// grows its register frame.
///
/// DEX parameters are always the last `ins_size` registers of the
/// frame, so growing `registers_size` by `extras` temporaries moves
/// them up by `extras` slots — while the emitted body still addresses
/// them at their original indices. Without a copy the body reads
/// registers that were never written (null for references, zero for
/// primitives): a method like `QA.assertDigest(String, String)` then
/// throws on its first parameter use, and a method like
/// `QA.assertSum(III)` silently validates zeros.
///
/// The fix makes room for the parameters on top of the temporaries
/// (`registers_size = R + extras + ins_size`, so the new parameter
/// slots start at `R + extras`) and returns one two-unit move per
/// parameter, copying it from its new slot back to its original slot:
/// `move/from16` (0x02) for narrow primitives, `move-wide/from16`
/// (0x05) for long/double, `move-object/from16` (0x08) for references
/// — including the implicit `this` of an instance method, which is a
/// parameter too. The moves run before anything else in the emitted
/// stream, in both the flattened and the linear path, so the body and
/// the dispatcher see the parameters exactly where the original code
/// left them. A method with no parameters needs no moves.
///
/// The rewrite is fail-closed: a proto whose parameter widths do not
/// add up to `ins_size` is a malformed DEX, and the caller must leave
/// the method untouched.
fn param_entry_moves(
    dex: &DexFile,
    method_idx: u32,
    code: &CodeItem,
    extras: u16,
) -> Result<Vec<u16>> {
    let ins_size = code.ins_size;
    if ins_size == 0 {
        return Ok(Vec::new());
    }
    let Some(method) = dex.methods.get(method_idx as usize) else {
        return Err(DexError::InvalidIndex {
            kind: "method",
            index: method_idx,
        });
    };
    let Some(proto) = dex.protos.get(method.proto_idx as usize) else {
        return Err(DexError::InvalidIndex {
            kind: "proto",
            index: u32::from(method.proto_idx),
        });
    };
    // (move opcode, slot width) per parameter, in slot order.
    let mut parameters: Vec<(u8, u16)> = Vec::new();
    let is_static = dex
        .encoded_method(method_idx)
        .is_some_and(|encoded| encoded.access_flags & ACC_STATIC != 0);
    if !is_static {
        parameters.push((0x08, 1)); // implicit `this`
    }
    for parameter in &proto.parameters {
        let Some(descriptor) = dex.type_descriptor(u32::from(*parameter)) else {
            return Err(DexError::InvalidIndex {
                kind: "type",
                index: u32::from(*parameter),
            });
        };
        let (opcode, width) = match descriptor.chars().next() {
            Some('J' | 'D') => (0x05_u8, 2_u16),
            Some('L' | '[') => (0x08_u8, 1_u16),
            Some(_) => (0x02_u8, 1_u16),
            None => {
                return Err(DexError::InvalidInstruction {
                    offset: 0,
                    reason: "parameter type has an empty descriptor".into(),
                });
            }
        };
        parameters.push((opcode, width));
    }
    let total_width: u16 = parameters.iter().map(|(_, width)| *width).sum();
    if total_width != ins_size {
        return Err(DexError::InvalidInstruction {
            offset: 0,
            reason: "parameter widths do not add up to the frame's ins_size".into(),
        });
    }
    // Original parameter slots start at R - I; after the frame grows
    // they start at R + extras, above the temporaries at [R, R + extras).
    let original_base =
        code.registers_size
            .checked_sub(ins_size)
            .ok_or(DexError::InvalidInstruction {
                offset: 0,
                reason: "ins_size exceeds the register file".into(),
            })?;
    let new_base = code
        .registers_size
        .checked_add(extras)
        .ok_or(DexError::InvalidInstruction {
            offset: 0,
            reason: "rewrite temporaries overflow the register count".into(),
        })?;
    let mut moves: Vec<u16> = Vec::with_capacity(2 * parameters.len());
    let mut original_slot = original_base;
    let mut new_slot = new_base;
    for (opcode, width) in parameters {
        // Format 22x: first unit is the opcode with the 8-bit
        // destination register in the high byte, second unit is the
        // 16-bit source register. Both slots are below 256 here: the
        // budget check in `structural_reason` guarantees the grown
        // frame fits, and the original slots are below the original
        // frame.
        moves.push(u16::from(opcode) | (original_slot << 8));
        moves.push(new_slot);
        original_slot += width;
        new_slot += width;
    }
    Ok(moves)
}

/// Rewrite one method. Always returns the per-method report; the new code
/// is `None` when the method is not eligible, in which case the caller must
/// leave its bytes untouched.
pub fn rewrite_method(
    dex: &DexFile,
    method_idx: u32,
    config: &FlowConfig,
    plan: &StringObfuscationPlan,
) -> Result<(Option<NewCode>, MethodFlowReport)> {
    let assessment = assess_method(dex, method_idx, config, plan);
    let mut report = MethodFlowReport {
        method_idx,
        flattened: false,
        opaque_predicates: 0,
        strings_decoded: 0,
        blocks_before: assessment.blocks,
        skipped_reason: assessment.reason.clone(),
    };
    if !assessment.rewritable {
        return Ok((None, report));
    }
    let code = dex
        .code_for_method(method_idx)
        .ok_or(DexError::InvalidIndex {
            kind: "method",
            index: method_idx,
        })?;
    let prerequisites = if config.decode_strings {
        decode_prerequisites(dex)
    } else {
        None
    };
    // Grupo 4 (O3): a marked single-block method gets the
    // opaque predicate on the linear path instead of a
    // one-state dispatcher; the state temporary stays
    // allocated (extras below) but unused.
    let effective;
    let config = if config.flatten && config.opaque_predicates && assessment.blocks < 2 {
        effective = FlowConfig {
            flatten: false,
            ..config.clone()
        };
        &effective
    } else {
        config
    };
    let extras = usize::from(config.flatten)
        + if config.opaque_predicates { 2 } else { 0 }
        + if config.decode_strings { 5 } else { 0 }
        + usize::from(config.opaque_predicates && assessment.blocks < 2);
    let extras_u16 = u16::try_from(extras).map_err(|_| DexError::InvalidInstruction {
        offset: 0,
        reason: "rewrite temporaries overflow the register count".into(),
    })?;
    let entry_moves = param_entry_moves(dex, method_idx, code, extras_u16)?;
    let mut emitter = Emitter::new(code, method_idx, config, plan, prerequisites, entry_moves);
    let (insns, strings_decoded, flattened) = emitter.emit()?;
    if u32::try_from(insns.len()).unwrap_or(u32::MAX) > MAX_FLATTENED_INSNS {
        report.skipped_reason =
            Some("rewritten method would exceed the branch-offset limit".to_owned());
        return Ok((None, report));
    }
    // The frame grows by the temporaries AND by the parameter slots,
    // which move to the top of the frame; the entry moves restore them
    // to their original indices (see `param_entry_moves`).
    let registers_size = code
        .registers_size
        .checked_add(extras_u16)
        .and_then(|size| size.checked_add(code.ins_size))
        .ok_or(DexError::InvalidInstruction {
            offset: 0,
            reason: "rewrite temporaries overflow the register count".into(),
        })?;
    report.flattened = flattened;
    report.opaque_predicates = usize::from(config.opaque_predicates);
    report.strings_decoded = strings_decoded;
    Ok((
        Some(NewCode {
            registers_size,
            insns,
        }),
        report,
    ))
}

struct Emitter<'a> {
    code: &'a CodeItem,
    method_idx: u32,
    config: &'a FlowConfig,
    plan: &'a StringObfuscationPlan,
    prerequisites: Option<DecodePrerequisites>,
    // Entry moves that restore the parameters to their original slots
    // (see `param_entry_moves`); emitted first in both paths.
    prefix: Vec<u16>,
    // Temporary registers, allocated above the original register file.
    state: u16,
    opaque_a: u16,
    opaque_b: u16,
    this_reg: u16,
    array_reg: u16,
    tmp_reg: u16,
    index_reg: u16,
    key_reg: u16,
    direct_new_array: bool,
}

impl<'a> Emitter<'a> {
    fn new(
        code: &'a CodeItem,
        method_idx: u32,
        config: &'a FlowConfig,
        plan: &'a StringObfuscationPlan,
        prerequisites: Option<DecodePrerequisites>,
        prefix: Vec<u16>,
    ) -> Self {
        let base = code.registers_size;
        let mut next = base;
        let state = if config.flatten {
            let reg = next;
            next += 1;
            reg
        } else {
            0
        };
        let (opaque_a, opaque_b) = if config.opaque_predicates {
            let regs = (next, next + 1);
            next += 2;
            regs
        } else {
            (0, 0)
        };
        let (this_reg, array_reg, tmp_reg, index_reg, key_reg) = if config.decode_strings {
            (next, next + 1, next + 2, next + 3, next + 4)
        } else {
            (0, 0, 0, 0, 0)
        };
        // `new-array` takes 4-bit registers: when every temporary fits
        // below 16 the array can be allocated directly, otherwise two low
        // registers are saved and restored around that one instruction.
        let direct_new_array = !config.decode_strings || key_reg < 16;
        Self {
            code,
            method_idx,
            config,
            plan,
            prerequisites,
            prefix,
            state,
            opaque_a,
            opaque_b,
            this_reg,
            array_reg,
            tmp_reg,
            index_reg,
            key_reg,
            direct_new_array,
        }
    }

    /// Entry moves plus the O3 opaque sequence, when enabled.
    fn entry_prefix(&self) -> Vec<u16> {
        let mut prefix = self.prefix.clone();
        if self.config.opaque_predicates {
            prefix.extend_from_slice(&opaque_sequence(
                self.config.seed,
                self.method_idx,
                self.opaque_a,
                self.opaque_b,
            ));
        }
        prefix
    }

    fn emit(&mut self) -> Result<(Vec<u16>, usize, bool)> {
        if self.config.flatten {
            self.emit_flattened()
        } else {
            self.emit_linear()
        }
    }

    /// Straight-line rewrite: same instruction order, const-string sites
    /// expanded, short gotos widened, branch offsets recomputed.
    fn emit_linear(&mut self) -> Result<(Vec<u16>, usize, bool)> {
        // New offset of every original instruction start. The entry
        // moves run first, so the body starts at their length.
        let entry_prefix = self.entry_prefix();
        let origin =
            u32::try_from(entry_prefix.len()).map_err(|_| DexError::InvalidInstruction {
                offset: 0,
                reason: "entry moves overflow the code size".into(),
            })?;
        let mut new_offset_of: BTreeMap<u32, u32> = BTreeMap::new();
        let mut cursor = origin;
        for instruction in &self.code.instructions {
            new_offset_of.insert(instruction.offset, cursor);
            cursor += self.emitted_width(instruction);
        }
        let mut out: Vec<u16> = Vec::with_capacity(cursor as usize);
        out.extend_from_slice(&entry_prefix);
        let mut strings_decoded = 0_usize;
        for instruction in &self.code.instructions {
            let at = *new_offset_of
                .get(&instruction.offset)
                .ok_or(DexError::InvalidOffset {
                    context: "linear layout".into(),
                    offset: instruction.offset,
                })?;
            self.emit_instruction(
                instruction,
                &mut out,
                &new_offset_of,
                &mut strings_decoded,
                at,
            )?;
        }
        Ok((out, strings_decoded, false))
    }

    fn emit_flattened(&mut self) -> Result<(Vec<u16>, usize, bool)> {
        let cfg = ControlFlowGraph::build(self.code).map_err(|_| DexError::InvalidControlFlow {
            offset: 0,
            target: 0,
        })?;
        let blocks = &cfg.blocks;
        let entry_id = blocks.iter().position(|block| block.start == 0).ok_or(
            DexError::InvalidControlFlow {
                offset: 0,
                target: 0,
            },
        )?;
        let order = shuffled_order(blocks.len(), self.config.seed ^ u64::from(self.method_idx));
        // Pass 1: sizes. Prologue is const/16 + packed-switch + the
        // dead-end goto back to the dispatcher (3 units). The dead end is
        // reached only with a corrupt dispatcher state, which the emitted
        // stubs can never produce; looping back to the dispatcher is the
        // type-agnostic dead end (a typed return would need a valid value
        // for every possible return type). The entry moves run before
        // the prologue, so every offset below is shifted by their length.
        let entry_prefix = self.entry_prefix();
        let origin =
            u32::try_from(entry_prefix.len()).map_err(|_| DexError::InvalidInstruction {
                offset: 0,
                reason: "entry moves overflow the code size".into(),
            })?;
        let prologue_len: u32 = 2 + 3 + 3;
        let mut block_new_start: BTreeMap<usize, u32> = BTreeMap::new();
        let mut block_layout: BTreeMap<usize, BlockLayout> = BTreeMap::new();
        let mut cursor = origin + prologue_len;
        for block_id in &order {
            let block = &blocks[*block_id];
            let layout = self.layout_block(block, cursor)?;
            block_new_start.insert(*block_id, cursor);
            cursor += layout.total_len;
            block_layout.insert(*block_id, layout);
        }
        let mut payload_offset = cursor;
        if !payload_offset.is_multiple_of(2) {
            payload_offset += 1;
        }
        let switch_offset = origin + 2_u32;
        // Pass 2: emit.
        let mut out: Vec<u16> =
            Vec::with_capacity((payload_offset + 4 + 2 * blocks.len() as u32) as usize);
        out.extend_from_slice(&entry_prefix);
        out.extend_from_slice(&const16(
            self.state,
            u16::try_from(entry_id).map_err(|_| DexError::InvalidInstruction {
                offset: 0,
                reason: "too many blocks for the dispatcher state".into(),
            })?,
        ));
        out.extend_from_slice(&packed_switch(
            self.state,
            i32::try_from(payload_offset).map_err(|_| DexError::InvalidInstruction {
                offset: 0,
                reason: "dispatcher payload offset overflow".into(),
            })? - i32::try_from(switch_offset).map_err(|_| DexError::InvalidInstruction {
                offset: 0,
                reason: "dispatcher offset overflow".into(),
            })?,
        ));
        // Dead end: goto back to the dispatcher. See the prologue comment.
        let dead_end_at = origin + 2 + 3;
        out.extend_from_slice(&goto32(
            i32::try_from(switch_offset).map_err(|_| DexError::InvalidInstruction {
                offset: 0,
                reason: "dispatcher offset overflow".into(),
            })? - i32::try_from(dead_end_at).map_err(|_| DexError::InvalidInstruction {
                offset: 0,
                reason: "dispatcher offset overflow".into(),
            })?,
        ));
        debug_assert_eq!(out.len() as u32, origin + prologue_len);
        let mut strings_decoded = 0_usize;
        for block_id in &order {
            let block = &blocks[*block_id];
            let layout = block_layout.get(block_id).ok_or(DexError::InvalidOffset {
                context: "flattened block layout".into(),
                offset: *block_id as u32,
            })?;
            self.emit_block(
                block,
                blocks,
                layout,
                switch_offset,
                &mut out,
                &mut strings_decoded,
            )?;
        }
        debug_assert_eq!(out.len() as u32, cursor);
        if !(out.len() as u32).is_multiple_of(2) {
            out.push(0x0000); // nop padding so the payload stays 4-byte aligned
        }
        debug_assert_eq!(out.len() as u32, payload_offset);
        out.push(0x0100);
        out.push(
            u16::try_from(blocks.len()).map_err(|_| DexError::InvalidInstruction {
                offset: 0,
                reason: "too many blocks for the switch payload".into(),
            })?,
        );
        // first_key = 0 (two units).
        out.push(0);
        out.push(0);
        for block_id in 0..blocks.len() {
            let target = *block_new_start
                .get(&block_id)
                .ok_or(DexError::InvalidOffset {
                    context: "switch payload target".into(),
                    offset: block_id as u32,
                })?;
            let delta =
                i32::try_from(target).map_err(|_| DexError::InvalidInstruction {
                    offset: 0,
                    reason: "switch payload target overflow".into(),
                })? - i32::try_from(switch_offset).map_err(|_| DexError::InvalidInstruction {
                    offset: 0,
                    reason: "switch offset overflow".into(),
                })?;
            let bytes = delta.to_le_bytes();
            out.push(u16::from_le_bytes([bytes[0], bytes[1]]));
            out.push(u16::from_le_bytes([bytes[2], bytes[3]]));
        }
        Ok((out, strings_decoded, true))
    }

    fn layout_block(&self, block: &crate::cfg::BasicBlock, start: u32) -> Result<BlockLayout> {
        let mut cursor = start;
        let mut if_offset = None;
        let mut taken_stub_offset = None;
        let instructions = self.block_instructions(block);
        for (index, instruction) in instructions.iter().enumerate() {
            let is_last = index + 1 == instructions.len();
            if is_last {
                match terminator_kind(instruction, self.code.insns_size) {
                    Terminator::Return => {
                        cursor += instruction.width;
                    }
                    Terminator::Goto(_) => {
                        cursor += 5; // const/16 state + goto/32
                    }
                    Terminator::PlainFallThrough(_) => {
                        // The instruction itself is emitted, then the stub.
                        // A const-string site expands, so use its decode
                        // width when one applies.
                        cursor += self.decode_width(instruction).unwrap_or(instruction.width);
                        cursor += 5; // const/16 state + goto/32
                    }
                    Terminator::Conditional { .. } => {
                        if_offset = Some(cursor);
                        cursor += instruction.width;
                        cursor += 5;
                        taken_stub_offset = Some(cursor);
                        cursor += 5;
                    }
                    Terminator::Bad => {
                        return Err(DexError::InvalidControlFlow {
                            offset: instruction.offset,
                            target: i64::from(instruction.offset),
                        });
                    }
                }
            } else if let Some(width) = self.decode_width(instruction) {
                cursor += width;
            } else {
                cursor += instruction.width;
            }
        }
        Ok(BlockLayout {
            total_len: cursor - start,
            if_offset,
            taken_stub_offset,
        })
    }

    fn emit_block(
        &mut self,
        block: &crate::cfg::BasicBlock,
        blocks: &[crate::cfg::BasicBlock],
        layout: &BlockLayout,
        switch_offset: u32,
        out: &mut Vec<u16>,
        strings_decoded: &mut usize,
    ) -> Result<()> {
        let instructions = self.block_instructions(block);
        for (index, instruction) in instructions.iter().enumerate() {
            let is_last = index + 1 == instructions.len();
            if !is_last {
                self.emit_plain(instruction, out, strings_decoded)?;
                continue;
            }
            match terminator_kind(instruction, self.code.insns_size) {
                Terminator::Return => {
                    let start = instruction.offset as usize;
                    let end = start + instruction.width as usize;
                    out.extend_from_slice(&self.code.insns[start..end]);
                }
                Terminator::Goto(target) => {
                    let target_id = block_id_for_offset(blocks, target).ok_or(
                        DexError::InvalidControlFlow {
                            offset: instruction.offset,
                            target: i64::from(target),
                        },
                    )?;
                    self.emit_state_stub(out, target_id, switch_offset)?;
                }
                Terminator::PlainFallThrough(next) => {
                    self.emit_plain(instruction, out, strings_decoded)?;
                    let target_id =
                        block_id_for_offset(blocks, next).ok_or(DexError::InvalidControlFlow {
                            offset: instruction.offset,
                            target: i64::from(next),
                        })?;
                    self.emit_state_stub(out, target_id, switch_offset)?;
                }
                Terminator::Conditional { target, fall } => {
                    let at =
                        u32::try_from(out.len()).map_err(|_| DexError::InvalidInstruction {
                            offset: instruction.offset,
                            reason: "flattened code offset overflow".into(),
                        })?;
                    // Copy the test, retargeted at the taken stub.
                    let taken = layout.taken_stub_offset.ok_or(DexError::InvalidOffset {
                        context: "conditional taken stub".into(),
                        offset: instruction.offset,
                    })?;
                    let delta =
                        i32::try_from(taken).map_err(|_| DexError::InvalidInstruction {
                            offset: instruction.offset,
                            reason: "conditional target overflow".into(),
                        })? - i32::try_from(at).map_err(|_| DexError::InvalidInstruction {
                            offset: instruction.offset,
                            reason: "conditional offset overflow".into(),
                        })?;
                    let delta16 =
                        i16::try_from(delta).map_err(|_| DexError::InvalidControlFlow {
                            offset: instruction.offset,
                            target: i64::from(delta),
                        })?;
                    let start = instruction.offset as usize;
                    out.push(self.code.insns[start]);
                    out.push(delta16 as u16);
                    debug_assert_eq!(Some(at), layout.if_offset);
                    let fall_id =
                        block_id_for_offset(blocks, fall).ok_or(DexError::InvalidControlFlow {
                            offset: instruction.offset,
                            target: i64::from(fall),
                        })?;
                    self.emit_state_stub(out, fall_id, switch_offset)?;
                    let after_fall =
                        u32::try_from(out.len()).map_err(|_| DexError::InvalidInstruction {
                            offset: instruction.offset,
                            reason: "stub offset overflow".into(),
                        })?;
                    debug_assert_eq!(Some(after_fall), layout.taken_stub_offset);
                    let target_id = block_id_for_offset(blocks, target).ok_or(
                        DexError::InvalidControlFlow {
                            offset: instruction.offset,
                            target: i64::from(target),
                        },
                    )?;
                    self.emit_state_stub(out, target_id, switch_offset)?;
                }
                Terminator::Bad => {
                    return Err(DexError::InvalidControlFlow {
                        offset: instruction.offset,
                        target: i64::from(instruction.offset),
                    });
                }
            }
        }
        Ok(())
    }

    /// Emit one non-terminator instruction: either a decoded string
    /// sequence or a verbatim copy.
    fn emit_plain(
        &mut self,
        instruction: &Instruction,
        out: &mut Vec<u16>,
        strings_decoded: &mut usize,
    ) -> Result<()> {
        if let Some((encoded, dest)) = self.decode_expansion(instruction) {
            self.emit_decode(out, dest, &encoded)?;
            *strings_decoded += 1;
            return Ok(());
        }
        let start = instruction.offset as usize;
        let end = start + instruction.width as usize;
        out.extend_from_slice(&self.code.insns[start..end]);
        Ok(())
    }

    /// Emit one instruction in linear mode, patching branch offsets.
    fn emit_instruction(
        &mut self,
        instruction: &Instruction,
        out: &mut Vec<u16>,
        new_offset_of: &BTreeMap<u32, u32>,
        strings_decoded: &mut usize,
        _at: u32,
    ) -> Result<()> {
        if let Some((encoded, dest)) = self.decode_expansion(instruction) {
            self.emit_decode(out, dest, &encoded)?;
            *strings_decoded += 1;
            return Ok(());
        }
        match instruction.opcode {
            0x28 | 0x29 => {
                // Widen short gotos so the new offset always fits.
                let target = instruction.branch_targets.first().copied().ok_or(
                    DexError::InvalidControlFlow {
                        offset: instruction.offset,
                        target: 0,
                    },
                )?;
                let new_target = *new_offset_of.get(&target).ok_or(DexError::InvalidOffset {
                    context: "goto target".into(),
                    offset: target,
                })?;
                let at = u32::try_from(out.len()).map_err(|_| DexError::InvalidInstruction {
                    offset: instruction.offset,
                    reason: "linear code offset overflow".into(),
                })?;
                let delta =
                    i32::try_from(new_target).map_err(|_| DexError::InvalidInstruction {
                        offset: instruction.offset,
                        reason: "goto target overflow".into(),
                    })? - i32::try_from(at).map_err(|_| DexError::InvalidInstruction {
                        offset: instruction.offset,
                        reason: "goto offset overflow".into(),
                    })?;
                out.extend_from_slice(&goto32(delta));
            }
            0x2a => {
                let target = instruction.branch_targets.first().copied().ok_or(
                    DexError::InvalidControlFlow {
                        offset: instruction.offset,
                        target: 0,
                    },
                )?;
                let new_target = *new_offset_of.get(&target).ok_or(DexError::InvalidOffset {
                    context: "goto/32 target".into(),
                    offset: target,
                })?;
                let at = u32::try_from(out.len()).map_err(|_| DexError::InvalidInstruction {
                    offset: instruction.offset,
                    reason: "linear code offset overflow".into(),
                })?;
                let delta =
                    i32::try_from(new_target).map_err(|_| DexError::InvalidInstruction {
                        offset: instruction.offset,
                        reason: "goto/32 target overflow".into(),
                    })? - i32::try_from(at).map_err(|_| DexError::InvalidInstruction {
                        offset: instruction.offset,
                        reason: "goto/32 offset overflow".into(),
                    })?;
                out.extend_from_slice(&goto32(delta));
            }
            0x32..=0x3d => {
                let target = instruction.branch_targets.first().copied().ok_or(
                    DexError::InvalidControlFlow {
                        offset: instruction.offset,
                        target: 0,
                    },
                )?;
                let new_target = *new_offset_of.get(&target).ok_or(DexError::InvalidOffset {
                    context: "branch target".into(),
                    offset: target,
                })?;
                let at = u32::try_from(out.len()).map_err(|_| DexError::InvalidInstruction {
                    offset: instruction.offset,
                    reason: "linear code offset overflow".into(),
                })?;
                let delta =
                    i32::try_from(new_target).map_err(|_| DexError::InvalidInstruction {
                        offset: instruction.offset,
                        reason: "branch target overflow".into(),
                    })? - i32::try_from(at).map_err(|_| DexError::InvalidInstruction {
                        offset: instruction.offset,
                        reason: "branch offset overflow".into(),
                    })?;
                let delta16 = i16::try_from(delta).map_err(|_| DexError::InvalidControlFlow {
                    offset: instruction.offset,
                    target: i64::from(delta),
                })?;
                let start = instruction.offset as usize;
                out.push(self.code.insns[start]);
                out.push(delta16 as u16);
            }
            _ => {
                let start = instruction.offset as usize;
                let end = start + instruction.width as usize;
                out.extend_from_slice(&self.code.insns[start..end]);
            }
        }
        Ok(())
    }

    fn emit_state_stub(
        &self,
        out: &mut Vec<u16>,
        state_id: usize,
        switch_offset: u32,
    ) -> Result<()> {
        let at = u32::try_from(out.len()).map_err(|_| DexError::InvalidInstruction {
            offset: 0,
            reason: "stub offset overflow".into(),
        })?;
        out.extend_from_slice(&const16(
            self.state,
            u16::try_from(state_id).map_err(|_| DexError::InvalidInstruction {
                offset: 0,
                reason: "too many blocks for the dispatcher state".into(),
            })?,
        ));
        let delta = i32::try_from(switch_offset).map_err(|_| DexError::InvalidInstruction {
            offset: 0,
            reason: "dispatcher offset overflow".into(),
        })? - i32::try_from(at + 2).map_err(|_| DexError::InvalidInstruction {
            offset: 0,
            reason: "stub offset overflow".into(),
        })?;
        out.extend_from_slice(&goto32(delta));
        Ok(())
    }

    /// Width of one instruction in the emitted stream.
    fn emitted_width(&self, instruction: &Instruction) -> u32 {
        if let Some(width) = self.decode_width(instruction) {
            return width;
        }
        match instruction.opcode {
            0x28 | 0x29 => 3,
            _ => instruction.width,
        }
    }

    fn decode_width(&self, instruction: &Instruction) -> Option<u32> {
        if !self.config.decode_strings {
            return None;
        }
        let (encoded, _) = self.decode_expansion(instruction)?;
        let chars = encoded.encoded.encode_utf16().count() as u32;
        Some(if self.direct_new_array {
            12 + 8 * chars
        } else {
            22 + 8 * chars
        })
    }

    fn decode_expansion(
        &self,
        instruction: &Instruction,
    ) -> Option<(crate::strings::EncodedString, u16)> {
        if !self.config.decode_strings {
            return None;
        }
        let prerequisites = self.prerequisites?;
        let _ = prerequisites;
        if !matches!(instruction.opcode, 0x1a | 0x1b) {
            return None;
        }
        let (ReferenceKind::String, string_idx) = instruction.reference? else {
            return None;
        };
        let encoded = self.plan.encodings.get(&string_idx)?.clone();
        // Destination register: low byte of the first code unit for both
        // const-string (21c) and const-string/jumbo (31c).
        let first = *self.code.insns.get(instruction.offset as usize)?;
        let dest = (first >> 8) & 0xff;
        Some((encoded, dest))
    }

    fn emit_decode(
        &self,
        out: &mut Vec<u16>,
        dest: u16,
        encoded: &crate::strings::EncodedString,
    ) -> Result<()> {
        let prerequisites = self.prerequisites.ok_or(DexError::InvalidInstruction {
            offset: 0,
            reason: "string decoding needs [C / String.<init>([C)V".into(),
        })?;
        let chars: Vec<u16> = encoded.encoded.encode_utf16().collect();
        let count = u16::try_from(chars.len()).map_err(|_| DexError::InvalidInstruction {
            offset: 0,
            reason: "decoded string is too long for one char array".into(),
        })?;
        out.extend_from_slice(&const16(self.key_reg, u16::from(encoded.key)));
        if self.direct_new_array {
            out.extend_from_slice(&const16(self.tmp_reg, count));
            out.extend_from_slice(&new_array(
                self.array_reg,
                self.tmp_reg,
                prerequisites.char_array_type,
            ));
        } else {
            // Save v0/v1 (the only 4-bit registers new-array can use),
            // allocate through them, then restore both.
            out.extend_from_slice(&move_from16(self.index_reg, 0));
            out.extend_from_slice(&move_from16(self.this_reg, 1));
            out.extend_from_slice(&const16(1, count));
            out.extend_from_slice(&new_array(0, 1, prerequisites.char_array_type));
            out.extend_from_slice(&move_object_from16(self.array_reg, 0));
            out.extend_from_slice(&move_from16(0, self.index_reg));
            out.extend_from_slice(&move_from16(1, self.this_reg));
        }
        for (index, char) in chars.iter().enumerate() {
            let encoded_char = char ^ u16::from(encoded.key);
            out.extend_from_slice(&const16(self.tmp_reg, encoded_char));
            out.extend_from_slice(&xor_int(self.tmp_reg, self.tmp_reg, self.key_reg));
            out.extend_from_slice(&const16(
                self.index_reg,
                u16::try_from(index).map_err(|_| DexError::InvalidInstruction {
                    offset: 0,
                    reason: "decoded string index overflow".into(),
                })?,
            ));
            out.extend_from_slice(&aput_char(self.tmp_reg, self.array_reg, self.index_reg));
        }
        out.extend_from_slice(&new_instance(self.this_reg, prerequisites.string_type));
        out.extend_from_slice(&invoke_direct_range(
            prerequisites.string_init,
            self.this_reg,
            2,
        ));
        out.extend_from_slice(&move_result_object(dest));
        Ok(())
    }

    fn block_instructions(&self, block: &crate::cfg::BasicBlock) -> Vec<Instruction> {
        let by_offset: BTreeMap<u32, &Instruction> = self
            .code
            .instructions
            .iter()
            .map(|instruction| (instruction.offset, instruction))
            .collect();
        block
            .instruction_offsets
            .iter()
            .filter_map(|offset| by_offset.get(offset).copied().cloned())
            .collect()
    }
}

#[derive(Debug, Clone, Copy)]
struct BlockLayout {
    total_len: u32,
    if_offset: Option<u32>,
    taken_stub_offset: Option<u32>,
}

enum Terminator {
    Return,
    Goto(u32),
    /// A plain instruction that ends a block only because the next offset
    /// starts a new block. Unlike a goto, the instruction itself must still
    /// be emitted; the state stub follows it.
    PlainFallThrough(u32),
    Conditional {
        target: u32,
        fall: u32,
    },
    Bad,
}

fn terminator_kind(instruction: &Instruction, insns_size: u32) -> Terminator {
    if instruction.is_return_or_throw() {
        return Terminator::Return;
    }
    if instruction.is_unconditional_goto() {
        if let Some(target) = instruction.branch_targets.first() {
            return Terminator::Goto(*target);
        }
        return Terminator::Bad;
    }
    if !instruction.branch_targets.is_empty() {
        let target = instruction.branch_targets[0];
        let fall = instruction.end_offset();
        if fall >= insns_size {
            return Terminator::Bad;
        }
        return Terminator::Conditional { target, fall };
    }
    if instruction.falls_through() {
        let next = instruction.end_offset();
        if next >= insns_size {
            return Terminator::Bad;
        }
        return Terminator::PlainFallThrough(next);
    }
    Terminator::Bad
}

fn block_id_for_offset(blocks: &[crate::cfg::BasicBlock], offset: u32) -> Option<usize> {
    blocks
        .iter()
        .position(|block| offset >= block.start && offset < block.end)
}

/// Deterministic Fisher-Yates shuffle of block emission order.
fn shuffled_order(count: usize, seed: u64) -> Vec<usize> {
    let mut order: Vec<usize> = (0..count).collect();
    let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut next_random = move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        state
    };
    for index in (1..count).rev() {
        let pick = (next_random() % (index as u64 + 1)) as usize;
        order.swap(index, pick);
    }
    order
}

/// Length of the O3 opaque-predicate sequence, in code units.
pub const OPAQUE_SEQUENCE_LEN: u32 = 15;

/// Grupo 4 (O3): one opaque predicate + false branch.
///
/// ```text
///   const/16 a, x
///   const/16 b, x + 1
///   mul-int a, a, b        // x(x+1) is always even,
///   and-int/lit8 a, a, 1   // including under int overflow:
///   if-eqz a, real         // parity survives mod 2^32
///   const/16 a, fake       // false branch, never executed
///   goto/32 real
/// real:
/// ```
///
/// Semantics: the predicate is identically true for every
/// `x`, so control always reaches `real` with every original
/// register untouched — only the two dedicated temporaries
/// (allocated above the original frame) are written, both as
/// `int`, so the verifier merge at `real` sees one consistent
/// type from both edges. The false branch is real code the
/// verifier must accept (it writes the same temporary as
/// `int` and jumps to `real`) but execution never takes it.
/// Honest limit: `x` is a seed-derived immediate in the code,
/// so a reader who evaluates the identity can prove the
/// branch dead — this is obfuscation that costs analysis
/// time, not a proof of opacity. It is only emitted for
/// explicitly marked O3 functions whose method already
/// passed the structural and register-type guards; a method
/// that fails those guards is refused whole, predicate
/// included.
fn opaque_sequence(seed: u64, method_idx: u32, reg_a: u16, reg_b: u16) -> [u16; 15] {
    let mixed = seed ^ u64::from(method_idx).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let x = (mixed >> 16) as u16;
    let fake = x ^ 0x5a5a;
    let mut out = [0_u16; 15];
    out[0..2].copy_from_slice(&const16(reg_a, x));
    out[2..4].copy_from_slice(&const16(reg_b, x.wrapping_add(1)));
    // mul-int a, a, b (23x)
    out[4] = 0x92 | (reg_a << 8);
    out[5] = reg_a | (reg_b << 8);
    // and-int/lit8 a, a, 1 (22b)
    out[6] = 0xd6 | (reg_a << 8);
    out[7] = reg_a | (1 << 8);
    // if-eqz a, +7 -> real (22t)
    out[8] = 0x38 | (reg_a << 8);
    out[9] = 7;
    out[10..12].copy_from_slice(&const16(reg_a, fake));
    out[12..15].copy_from_slice(&goto32(3));
    out
}

fn const16(reg: u16, literal: u16) -> [u16; 2] {
    [0x0013 | (reg << 8), literal]
}

fn packed_switch(reg: u16, payload_delta: i32) -> [u16; 3] {
    let bytes = payload_delta.to_le_bytes();
    [
        0x002b | (reg << 8),
        u16::from_le_bytes([bytes[0], bytes[1]]),
        u16::from_le_bytes([bytes[2], bytes[3]]),
    ]
}

fn goto32(delta: i32) -> [u16; 3] {
    let bytes = delta.to_le_bytes();
    [
        0x002a,
        u16::from_le_bytes([bytes[0], bytes[1]]),
        u16::from_le_bytes([bytes[2], bytes[3]]),
    ]
}

fn new_array(array_reg: u16, size_reg: u16, type_idx: u32) -> [u16; 2] {
    [
        0x0023 | (array_reg << 8) | (size_reg << 12),
        u16::try_from(type_idx).unwrap_or(0),
    ]
}

fn move_from16(dest: u16, src: u16) -> [u16; 2] {
    [0x0002 | (dest << 8), src]
}

fn move_object_from16(dest: u16, src: u16) -> [u16; 2] {
    [0x0008 | (dest << 8), src]
}

fn xor_int(dest: u16, left: u16, right: u16) -> [u16; 2] {
    [0x0095 | (dest << 8), left | (right << 8)]
}

fn aput_char(value: u16, array: u16, index: u16) -> [u16; 2] {
    [0x0050 | (value << 8), array | (index << 8)]
}

fn new_instance(reg: u16, type_idx: u32) -> [u16; 2] {
    [0x0022 | (reg << 8), u16::try_from(type_idx).unwrap_or(0)]
}

fn invoke_direct_range(method_idx: u32, first_reg: u16, count: u16) -> [u16; 3] {
    [
        0x0076 | (count << 8),
        u16::try_from(method_idx).unwrap_or(0),
        first_reg,
    ]
}

fn move_result_object(reg: u16) -> [u16; 1] {
    [0x000c | (reg << 8)]
}

/// Verify a flow rewrite structurally: same tables, same class data except
/// the rewritten methods' code, preserved straight-line instructions
/// inside every block, dispatcher present when flattening, and no plaintext
/// literal left anywhere in the rebuilt DEX.
///
/// Unrewritten methods are compared by code content, not by offset: a
/// full emitter lays sections out canonically, so every code item moves
/// even when nothing semantic changed. Comparing `code_off` here used to
/// fail closed on any relocated output ("flow rewrite moved an unselected
/// method"). `debug_info_off` is compared by presence only — its blob
/// moves with it — while registers, sizes, instructions and try handlers
/// must be identical.
#[derive(Debug)]
pub struct FlowVerification {
    pub blocks_after: BTreeMap<u32, usize>,
}

/// Compare one unrewritten method's code item by content. `code_off` is
/// deliberately not compared: the emitter relocates code items, so equal
/// offsets would only prove the producer did not relocate anything.
/// `debug_info_off` is likewise not compared by value — its blob is
/// relocated with it — only its presence may not change (dropping debug
/// info for a method the flow pass did not touch would be silent loss).
/// Everything else is copied whole by the emitter, so any difference
/// means the method was changed or corrupted.
fn verify_unselected_method_code(
    original: &DexFile,
    rebuilt: &DexFile,
    method_idx: u32,
) -> Result<()> {
    let before = original.code_for_method(method_idx);
    let after = rebuilt.code_for_method(method_idx);
    match (before, after) {
        (None, None) => Ok(()),
        (Some(_), None) | (None, Some(_)) => Err(DexError::UnsafeRename(
            "flow rewrite changed whether an unselected method has code".into(),
        )),
        (Some(before), Some(after)) => {
            if before.registers_size != after.registers_size
                || before.ins_size != after.ins_size
                || before.outs_size != after.outs_size
                || before.tries_size != after.tries_size
                || before.insns_size != after.insns_size
                || before.insns != after.insns
                || before.tries != after.tries
                || before.handlers != after.handlers
                || (before.debug_info_off == 0) != (after.debug_info_off == 0)
            {
                return Err(DexError::UnsafeRename(
                    "flow rewrite changed an unselected method's code".into(),
                ));
            }
            Ok(())
        }
    }
}

/// Protos compared by content: `ProtoId` also carries the raw
/// `parameters_off`, which legitimately changes when the emitter
/// relocates the parameter type list, exactly like `code_off` for
/// methods. Comparing it would fail closed on any relocated output.
/// The parameter list itself (`parameters`) is what must be identical.
fn protos_match(original: &[ProtoId], rebuilt: &[ProtoId]) -> bool {
    original.len() == rebuilt.len()
        && original.iter().zip(rebuilt.iter()).all(|(before, after)| {
            before.shorty_idx == after.shorty_idx
                && before.return_type_idx == after.return_type_idx
                && before.parameters == after.parameters
        })
}

pub fn verify_flow_rewrite(
    original: &DexFile,
    rebuilt: &DexFile,
    reports: &[MethodFlowReport],
    plan: &StringObfuscationPlan,
) -> Result<FlowVerification> {
    if original.strings.len() != rebuilt.strings.len()
        || original.types != rebuilt.types
        || !protos_match(&original.protos, &rebuilt.protos)
        || original.fields != rebuilt.fields
        || original.methods != rebuilt.methods
        || original.classes.len() != rebuilt.classes.len()
    {
        return Err(DexError::UnsafeRename(
            "flow rewrite changed DEX tables outside code items".into(),
        ));
    }
    let rewritten: BTreeMap<u32, &MethodFlowReport> = reports
        .iter()
        .filter(|report| report.skipped_reason.is_none())
        .map(|report| (report.method_idx, report))
        .collect();
    for (class_idx, original_data) in &original.class_data {
        let rebuilt_data = rebuilt
            .class_data
            .get(class_idx)
            .ok_or(DexError::UnsafeRename(
                "flow rewrite lost a class data item".into(),
            ))?;
        if original_data.static_fields != rebuilt_data.static_fields
            || original_data.instance_fields != rebuilt_data.instance_fields
        {
            return Err(DexError::UnsafeRename(
                "flow rewrite changed encoded fields".into(),
            ));
        }
        let original_methods: Vec<_> = original_data.methods().collect();
        let rebuilt_methods: Vec<_> = rebuilt_data.methods().collect();
        if original_methods.len() != rebuilt_methods.len() {
            return Err(DexError::UnsafeRename(
                "flow rewrite changed the method inventory".into(),
            ));
        }
        for (before, after) in original_methods.iter().zip(rebuilt_methods.iter()) {
            if before.method_idx != after.method_idx || before.access_flags != after.access_flags {
                return Err(DexError::UnsafeRename(
                    "flow rewrite changed a method identity".into(),
                ));
            }
            if rewritten.contains_key(&before.method_idx) {
                continue;
            }
            verify_unselected_method_code(original, rebuilt, before.method_idx)?;
        }
    }
    let mut blocks_after = BTreeMap::new();
    for (method_idx, report) in &rewritten {
        let original_code =
            original
                .code_for_method(*method_idx)
                .ok_or(DexError::InvalidIndex {
                    kind: "method",
                    index: *method_idx,
                })?;
        let rebuilt_code = rebuilt
            .code_for_method(*method_idx)
            .ok_or(DexError::InvalidIndex {
                kind: "method",
                index: *method_idx,
            })?;
        if rebuilt_code.tries_size != 0 || !rebuilt_code.tries.is_empty() {
            return Err(DexError::UnsafeRename(
                "flow rewrite introduced try handlers".into(),
            ));
        }
        if rebuilt_code.debug_info_off != 0 {
            return Err(DexError::UnsafeRename(
                "flow rewrite kept stale debug info".into(),
            ));
        }
        if rebuilt_code.insns_size == 0
            || usize::try_from(rebuilt_code.insns_size).unwrap_or(usize::MAX)
                != rebuilt_code.insns.len()
        {
            return Err(DexError::UnsafeRename(
                "flow rewrite produced an inconsistent code item".into(),
            ));
        }
        let rebuilt_cfg = ControlFlowGraph::build(rebuilt_code).map_err(|_| {
            DexError::UnsafeRename("rewritten method has no valid control-flow graph".into())
        })?;
        if report.flattened {
            if rebuilt_cfg.blocks.len() <= report.blocks_before {
                return Err(DexError::UnsafeRename(
                    "flattened method did not gain dispatcher blocks".into(),
                ));
            }
            // The entry moves that restore the parameters run before the
            // dispatcher prologue. Derive how much the frame grew from
            // the two code items (new registers = temporaries + moved
            // parameter slots) and require the rebuilt code to start
            // with exactly the moves the original method implies.
            let grown = rebuilt_code
                .registers_size
                .checked_sub(original_code.registers_size)
                .and_then(|grown| grown.checked_sub(original_code.ins_size))
                .ok_or(DexError::UnsafeRename(
                    "flattened method has an inconsistent register file".into(),
                ))?;
            let entry_moves = param_entry_moves(original, *method_idx, original_code, grown)?;
            // Grupo 4 (O3): marked methods carry the opaque
            // sequence between the entry moves and the
            // dispatcher prologue.
            let prologue_at = entry_moves.len()
                + if report.opaque_predicates > 0 {
                    OPAQUE_SEQUENCE_LEN as usize
                } else {
                    0
                };
            let opaque_ok = report.opaque_predicates == 0 || {
                let seq = &rebuilt_code.insns[entry_moves.len()..prologue_at];
                seq.len() == OPAQUE_SEQUENCE_LEN as usize
                    && seq[4] & 0x00ff == 0x92
                    && seq[6] & 0x00ff == 0xd6
                    && seq[8] & 0x00ff == 0x38
                    && seq[9] == 7
                    && seq[12] & 0x00ff == 0x2a
            };
            if rebuilt_code.insns.len() < prologue_at + 5
                || rebuilt_code.insns[..entry_moves.len()] != entry_moves[..]
                || !opaque_ok
                || rebuilt_code.insns[prologue_at] & 0x00ff != 0x13
                || rebuilt_code.insns[prologue_at + 2] & 0x00ff != 0x2b
            {
                return Err(DexError::UnsafeRename(
                    "flattened method is missing its dispatcher prologue".into(),
                ));
            }
        }
        verify_preserved_words(original_code, rebuilt_code, report, plan)?;
        blocks_after.insert(*method_idx, rebuilt_cfg.blocks.len());
    }
    // Every encoded literal must be gone from the table and from the code,
    // and its plaintext must not occur anywhere in the rebuilt DEX bytes.
    for (string_idx, encoded) in &plan.encodings {
        let rebuilt_value = rebuilt.string(*string_idx).ok_or(DexError::InvalidIndex {
            kind: "string",
            index: *string_idx,
        })?;
        if rebuilt_value != encoded.encoded {
            return Err(DexError::UnsafeRename(
                "encoded string was not written to the string table".into(),
            ));
        }
        for code in rebuilt.code_items.values() {
            for instruction in &code.instructions {
                if matches!(instruction.reference, Some((ReferenceKind::String, index)) if index == *string_idx)
                {
                    return Err(DexError::UnsafeRename(
                        "encoded string is still loaded by a const-string".into(),
                    ));
                }
            }
        }
    }
    // Plaintext may only survive as its own string-data item. A raw
    // framed-byte search false-positives on coincidental alignments
    // inside other strings (e.g. a string ending "\tChild of " frames
    // the 9-byte literal "Child of "), so matches count only at real
    // string-data offsets parsed from the rebuilt header.
    let string_data_offsets = framed_string_data_offsets(&rebuilt.bytes);
    for (string_idx, encoded) in &plan.encodings {
        let Some(original_value) = original.string(*string_idx) else {
            continue;
        };
        if original_value.len() < crate::strings::MIN_OBFUSCATED_STRING_LEN {
            continue;
        }
        let _ = encoded;
        if contains_framed_string(&rebuilt.bytes, original_value, string_data_offsets.as_ref()) {
            return Err(DexError::UnsafeRename(format!(
                "plaintext literal for string {string_idx} remains in the rebuilt DEX"
            )));
        }
    }
    Ok(FlowVerification { blocks_after })
}

fn verify_preserved_words(
    original_code: &CodeItem,
    rebuilt_code: &CodeItem,
    report: &MethodFlowReport,
    plan: &StringObfuscationPlan,
) -> Result<()> {
    // Straight-line words that must survive: every non-terminator,
    // non-expanded instruction. In flattened code they survive per original
    // block (blocks are shuffled); in linear code they survive in order.
    let preserved = |instruction: &Instruction| -> Option<Vec<u16>> {
        if instruction.is_return_or_throw()
            || instruction.is_unconditional_goto()
            || !instruction.branch_targets.is_empty()
            || instruction.is_payload()
        {
            return None;
        }
        if matches!(instruction.opcode, 0x1a | 0x1b)
            && matches!(instruction.reference, Some((ReferenceKind::String, index)) if plan.encodings.contains_key(&index))
        {
            return None;
        }
        let start = instruction.offset as usize;
        let end = start + instruction.width as usize;
        Some(original_code.insns[start..end].to_vec())
    };
    if report.flattened {
        let cfg = ControlFlowGraph::build(original_code).map_err(|_| {
            DexError::UnsafeRename("original method has no valid control-flow graph".into())
        })?;
        let by_offset: BTreeMap<u32, &Instruction> = original_code
            .instructions
            .iter()
            .map(|instruction| (instruction.offset, instruction))
            .collect();
        // Whether this instruction is an encoded `const-string` site:
        // the flow pass expands it into a decoder sequence at this
        // exact point, which splits the block's preserved words.
        let is_encoded_site = |instruction: &Instruction| -> bool {
            matches!(instruction.opcode, 0x1a | 0x1b)
                && matches!(instruction.reference, Some((ReferenceKind::String, index)) if plan.encodings.contains_key(&index))
        };
        for block in &cfg.blocks {
            // The decoder expansion of a mid-block encoded literal
            // splits the block's preserved words into segments that
            // are contiguous only up to the expansion. Each segment
            // must survive contiguously, in block order; demanding
            // the whole block contiguous would refuse every method
            // with a mid-block encoded literal. (Branch/return
            // terminators end blocks, so they never split a segment;
            // only the expansion does.)
            let mut segments: Vec<Vec<u16>> = Vec::new();
            let mut segment: Vec<u16> = Vec::new();
            for offset in &block.instruction_offsets {
                let Some(instruction) = by_offset.get(offset) else {
                    continue;
                };
                if is_encoded_site(instruction) {
                    if !segment.is_empty() {
                        segments.push(std::mem::take(&mut segment));
                    }
                    continue;
                }
                if let Some(chunk) = preserved(instruction) {
                    segment.extend_from_slice(&chunk);
                }
            }
            if !segment.is_empty() {
                segments.push(segment);
            }
            for segment in &segments {
                if !contains_subslice(&rebuilt_code.insns, segment) {
                    return Err(DexError::UnsafeRename(
                        "flattened method lost original straight-line instructions".into(),
                    ));
                }
            }
        }
        return Ok(());
    }
    let mut expected: Vec<u16> = Vec::new();
    for instruction in &original_code.instructions {
        if let Some(chunk) = preserved(instruction) {
            expected.extend_from_slice(&chunk);
        }
    }
    if !is_subsequence(&rebuilt_code.insns, &expected) {
        return Err(DexError::UnsafeRename(
            "rewritten method lost original straight-line instructions".into(),
        ));
    }
    Ok(())
}

fn contains_subslice(haystack: &[u16], needle: &[u16]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn is_subsequence(haystack: &[u16], needle: &[u16]) -> bool {
    let mut cursor = 0_usize;
    for wanted in needle {
        match haystack[cursor..].iter().position(|unit| unit == wanted) {
            Some(found) => cursor += found + 1,
            None => return false,
        }
    }
    true
}

/// Search the rebuilt DEX for a framed string-data item: one-byte length,
/// the MUTF-8 bytes, NUL terminator. Only used for ASCII literals shorter
/// than 128 bytes, where the length is a single ULEB byte. When the
/// rebuilt string-data offsets parsed successfully, a match counts only
/// at a real string-data offset; otherwise any framed occurrence counts.
fn contains_framed_string(
    bytes: &[u8],
    value: &str,
    string_data_offsets: Option<&std::collections::HashSet<usize>>,
) -> bool {
    if value.len() >= 128 || !value.is_ascii() {
        return false;
    }
    let mut framed = Vec::with_capacity(value.len() + 2);
    framed.push(value.len() as u8);
    framed.extend_from_slice(value.as_bytes());
    framed.push(0);
    bytes
        .windows(framed.len())
        .enumerate()
        .any(|(pos, window)| {
            window == framed && string_data_offsets.is_none_or(|offsets| offsets.contains(&pos))
        })
}

/// Parse the rebuilt DEX header's string_ids table (size at 0x38, offset
/// at 0x3C) into the set of string-data offsets. Returns `None` when the
/// header is implausible, so callers fall back to the unanchored search.
fn framed_string_data_offsets(bytes: &[u8]) -> Option<std::collections::HashSet<usize>> {
    if bytes.len() < 0x40 {
        return None;
    }
    let read_u32 = |at: usize| {
        u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize
    };
    let size = read_u32(0x38);
    let off = read_u32(0x3c);
    let table_end = off.checked_add(size.checked_mul(4)?)?;
    if size == 0 || table_end > bytes.len() {
        return None;
    }
    let mut offsets = std::collections::HashSet::with_capacity(size);
    for i in 0..size {
        let data_off = read_u32(off + 4 * i);
        if data_off >= bytes.len() {
            return None;
        }
        offsets.insert(data_off);
    }
    Some(offsets)
}

#[cfg(test)]
mod tests {
    use super::shuffled_order;
    use super::{verify_preserved_words, MethodFlowReport};
    use crate::model::{CodeItem, Instruction, ReferenceKind};
    use crate::strings::{EncodedString, StringObfuscationPlan};

    #[test]
    fn block_shuffle_is_deterministic_and_complete() {
        let once = shuffled_order(9, 1234);
        let twice = shuffled_order(9, 1234);
        assert_eq!(once, twice);
        let mut sorted = once.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..9).collect::<Vec<_>>());
        assert_ne!(once, (0..9).collect::<Vec<_>>());
    }

    /// A two-block method whose first block has an encoded
    /// `const-string` in the MIDDLE — a plain instruction before it
    /// and a plain instruction after it — plus a conditional branch
    /// to a second block:
    ///
    /// ```text
    /// const/4 v0, 1
    /// const-string v1, "secret"   <- encoded, expands to a decoder
    /// const/4 v2, 3
    /// if-eqz v1, :else
    /// const/4 v0, 2
    /// :else return-void
    /// ```
    ///
    /// The block's preserved words are the two `const/4`s (the
    /// `const-string` is excluded as encoded, the branch as a
    /// terminator). In the flattened output the decoder expansion
    /// sits between them, so the block's words are no longer one
    /// contiguous run — the check must accept each segment, not
    /// demand the whole block contiguous.
    fn mid_block_encoded_string_codes() -> (CodeItem, CodeItem, StringObfuscationPlan) {
        let string_idx = 0_u32;
        let original = CodeItem {
            offset: 0,
            registers_size: 3,
            ins_size: 0,
            outs_size: 0,
            tries_size: 0,
            debug_info_off: 0,
            insns_size: 8,
            insns: vec![
                0x1012, 0x011a, 0x0000, 0x3212, 0x0138, 0x0003, 0x2012, 0x000e,
            ],
            instructions: vec![
                Instruction {
                    offset: 0,
                    opcode: 0x12,
                    width: 1,
                    pseudo: None,
                    branch_targets: vec![],
                    reference: None,
                    secondary_reference: None,
                },
                Instruction {
                    offset: 1,
                    opcode: 0x1a,
                    width: 2,
                    pseudo: None,
                    branch_targets: vec![],
                    reference: Some((ReferenceKind::String, string_idx)),
                    secondary_reference: None,
                },
                Instruction {
                    offset: 3,
                    opcode: 0x12,
                    width: 1,
                    pseudo: None,
                    branch_targets: vec![],
                    reference: None,
                    secondary_reference: None,
                },
                Instruction {
                    offset: 4,
                    opcode: 0x38,
                    width: 2,
                    pseudo: None,
                    branch_targets: vec![7],
                    reference: None,
                    secondary_reference: None,
                },
                Instruction {
                    offset: 6,
                    opcode: 0x12,
                    width: 1,
                    pseudo: None,
                    branch_targets: vec![],
                    reference: None,
                    secondary_reference: None,
                },
                Instruction {
                    offset: 7,
                    opcode: 0x0e,
                    width: 1,
                    pseudo: None,
                    branch_targets: vec![],
                    reference: None,
                    secondary_reference: None,
                },
            ],
            tries: vec![],
            handlers: vec![],
        };
        // Flattened rebuild: block 0 emitted with the decoder
        // expansion (opaque units here) between the two `const/4`s;
        // the branch offset moves because blocks were shuffled.
        let rebuilt = CodeItem {
            offset: 0,
            registers_size: 3,
            ins_size: 0,
            outs_size: 0,
            tries_size: 0,
            debug_info_off: 0,
            insns_size: 11,
            insns: vec![
                0x1012, 0xdead, 0xbeef, 0xcafe, 0x3212, 0x0138, 0x0005, 0x2012, 0x000e, 0x0000,
                0x0000,
            ],
            instructions: vec![],
            tries: vec![],
            handlers: vec![],
        };
        let mut plan = StringObfuscationPlan {
            available: true,
            ..StringObfuscationPlan::default()
        };
        plan.encodings.insert(
            string_idx,
            EncodedString {
                key: 0x5a,
                encoded: "secret".to_owned(),
            },
        );
        (original, rebuilt, plan)
    }

    #[test]
    fn flattened_verification_accepts_mid_block_encoded_string() {
        let (original, rebuilt, plan) = mid_block_encoded_string_codes();
        let report = MethodFlowReport {
            method_idx: 0,
            flattened: true,
            opaque_predicates: 0,
            strings_decoded: 1,
            blocks_before: 3,
            skipped_reason: None,
        };
        assert!(
            verify_preserved_words(&original, &rebuilt, &report, &plan).is_ok(),
            "a mid-block decoder expansion must not fail the flattened check"
        );
    }

    #[test]
    fn flattened_verification_still_catches_a_lost_segment() {
        let (original, mut rebuilt, plan) = mid_block_encoded_string_codes();
        // Drop the second `const/4` from the rebuilt code: the
        // segment after the expansion is gone, so the check must
        // still refuse.
        rebuilt.insns.retain(|unit| *unit != 0x3212);
        let report = MethodFlowReport {
            method_idx: 0,
            flattened: true,
            opaque_predicates: 0,
            strings_decoded: 1,
            blocks_before: 3,
            skipped_reason: None,
        };
        assert!(
            verify_preserved_words(&original, &rebuilt, &report, &plan).is_err(),
            "a lost straight-line segment must still fail the flattened check"
        );
    }
}
