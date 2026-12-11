//! ART-style register-type check for control-flow flattening.
//!
//! Why this exists (2026-12-11, real-fixture Maximum on Pedro's phone):
//! flattening funnels every block of a method through one packed-switch
//! dispatcher, so ART's verifier must merge the register types from
//! every block end — plus the method entry — into a single state, and
//! every block then starts from that merged state. The original code
//! verifies because the verifier tracks types flow-sensitively along the
//! original edges; the flattened code does not, whenever a method reuses
//! a register for different types across blocks. d8 does this routinely:
//! it reuses parameter registers as scratch once the parameter is dead
//! (`MainActivity.makeButton` reuses the `int` id register for a
//! `Typeface` reference and the `String` label register for a `float`,
//! `rounded` reuses an `int` parameter as a `float` via `int-to-float`).
//! The flattened Maximum DEX then fails ART verification at startup with
//! `VerifyError` — `makeButton` failed on a `v0` read, `rounded` failed
//! with "register v2 has type Conflict but expected Integer" — while the
//! unflattened Standard APK of the same fixture runs fine.
//!
//! The check below answers, for one method, whether flattening preserves
//! verifiability: it simulates the register types of the *flattened*
//! shape (one merged dispatcher state feeding every block) over the
//! original CFG and refuses the method when any block would read a
//! register whose merged type is wrong for that read. It is deliberately
//! conservative — it may refuse a method that would flatten fine, but it
//! must never approve one that ART would reject. The one documented
//! approximation is `new-instance`: its result is modeled as an
//! uninitialized reference that only an `<init>` call may consume (and
//! that call turns it into a plain reference); two uninitialized
//! references from different allocation sites merging into one register
//! are treated as one, which cannot occur in a DEX that verifies in the
//! first place.
//!
//! The check runs in `assess_method` (before the string plan is built
//! against the rewrite set), so a refused method keeps its original body
//! and its literals are never encoded without a decoder.

use crate::cfg::ControlFlowGraph;
use crate::error::{DexError, Result};
use crate::model::{CodeItem, DexFile, Instruction, ReferenceKind, ACC_STATIC};

/// Register kinds for the flatten-safety check. Narrower than ART's own
/// lattice on purpose: `int` and `float` are distinct here (the bug), and
/// `long` and `double` are distinct too. Wide values occupy two slots;
/// the high half has its own kind so a broken pair is visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Never written (a local at method entry).
    Undefined,
    /// `int`, `boolean`, `byte`, `char`, `short`.
    Int,
    Float,
    /// Low half of a `long`.
    Long,
    /// High half of a `long`.
    LongHi,
    /// Low half of a `double`.
    Double,
    /// High half of a `double`.
    DoubleHi,
    /// Any reference (object, array, `String`, ...).
    Ref,
    /// Result of `new-instance` before its `<init>` runs.
    UninitRef,
    /// Result of `aget-wide`: a `long` or a `double`, component unknown.
    Wide,
    /// High half of a `Wide`.
    WideHi,
    /// Two incompatible kinds merged.
    Conflict,
}

/// Merge two kinds the way ART merges register types at a join: equal
/// kinds stay, `Undefined` takes the other side, anything else conflicts.
fn merge(a: Kind, b: Kind) -> Kind {
    if a == b {
        a
    } else if a == Kind::Undefined {
        b
    } else if b == Kind::Undefined {
        a
    } else {
        Kind::Conflict
    }
}

fn kind_of_descriptor_first_byte(byte: u8) -> Kind {
    match byte {
        b'L' | b'[' => Kind::Ref,
        b'J' => Kind::Long,
        b'D' => Kind::Double,
        _ => Kind::Int,
    }
}

fn kind_of_descriptor(descriptor: &str) -> Kind {
    descriptor
        .as_bytes()
        .first()
        .map_or(Kind::Conflict, |byte| kind_of_descriptor_first_byte(*byte))
}

/// What a read expects. `Wide` accepts a `long`, a `double`, or an
/// `aget-wide` result (whose component the original DEX already proved
/// matches the use, since the original verifies).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// Any defined value (not `Undefined`, not `Conflict`, not a lone
    /// high half).
    Defined,
    Int,
    Float,
    Long,
    Double,
    Wide,
    Ref,
    /// A reference, or an uninitialized one (only `<init>`'s `this`).
    RefOrUninit,
}

fn accepts(expect: Expect, kind: Kind) -> bool {
    match expect {
        Expect::Defined => matches!(
            kind,
            Kind::Int
                | Kind::Float
                | Kind::Long
                | Kind::Double
                | Kind::Ref
                | Kind::UninitRef
                | Kind::Wide
        ),
        Expect::Int => kind == Kind::Int,
        Expect::Float => kind == Kind::Float,
        Expect::Long => kind == Kind::Long,
        Expect::Double => kind == Kind::Double,
        Expect::Wide => matches!(kind, Kind::Long | Kind::Double | Kind::Wide),
        Expect::Ref => kind == Kind::Ref,
        Expect::RefOrUninit => matches!(kind, Kind::Ref | Kind::UninitRef),
    }
}

/// The high half that must accompany a wide low half.
fn high_half(kind: Kind) -> Option<Kind> {
    match kind {
        Kind::Long => Some(Kind::LongHi),
        Kind::Double => Some(Kind::DoubleHi),
        Kind::Wide => Some(Kind::WideHi),
        _ => None,
    }
}

fn is_high_half(kind: Kind) -> bool {
    matches!(kind, Kind::LongHi | Kind::DoubleHi | Kind::WideHi)
}

/// Whether flattening this method preserves ART verifiability.
///
/// Returns `Ok(true)` when the method is safe to flatten, `Ok(false)`
/// when flattening would break it, and `Err` when the analysis itself
/// cannot run — the caller must treat `Err` exactly like `Ok(false)`
/// (fail closed, leave the method alone).
pub fn flatten_preserves_register_types(dex: &DexFile, method_idx: u32) -> Result<bool> {
    let Some(code) = dex.code_for_method(method_idx) else {
        return Ok(true);
    };
    let cfg = ControlFlowGraph::build(code)?;
    if cfg.blocks.is_empty() {
        return Ok(true);
    }
    let checker = Checker::new(dex, method_idx, code)?;
    let entry = checker.entry_state()?;

    // The dispatcher state: merged over the method entry and every
    // block exit, iterated to a fixpoint. Start from the entry state
    // and only ever merge upward, so the loop terminates.
    let mut switch_state = entry.clone();
    let max_iterations = 64 + 2 * usize::from(code.registers_size);
    for _ in 0..max_iterations {
        let mut next = switch_state.clone();
        let mut changed = false;
        for block in &cfg.blocks {
            let exit = checker.simulate_block(code, block, &switch_state, false)?;
            for (slot, kind) in next.iter_mut().zip(exit.iter()) {
                let merged = merge(*slot, *kind);
                if merged != *slot {
                    *slot = merged;
                    changed = true;
                }
            }
        }
        switch_state = next;
        if !changed {
            break;
        }
    }
    // If the loop above never stabilized, the state did not converge;
    // refuse rather than guess.
    let mut stable = switch_state.clone();
    for block in &cfg.blocks {
        let exit = checker.simulate_block(code, block, &switch_state, false)?;
        for (slot, kind) in stable.iter_mut().zip(exit.iter()) {
            *slot = merge(*slot, *kind);
        }
    }
    if stable != switch_state {
        return Ok(false);
    }

    // Every block starts from the merged dispatcher state: validate
    // each read strictly. A single bad read means ART would reject
    // the flattened method.
    for block in &cfg.blocks {
        if let Err(reason) = checker.simulate_block(code, block, &switch_state, true) {
            let _ = reason;
            return Ok(false);
        }
    }
    Ok(true)
}

struct Checker<'a> {
    dex: &'a DexFile,
    method_idx: u32,
    /// Kind of the checked method's return value (`Void` has no kind).
    return_kind: Option<Kind>,
    is_static: bool,
    registers_size: usize,
    ins_size: usize,
}

impl<'a> Checker<'a> {
    fn new(dex: &'a DexFile, method_idx: u32, code: &CodeItem) -> Result<Self> {
        let method = dex
            .methods
            .get(method_idx as usize)
            .ok_or(DexError::InvalidIndex {
                kind: "method",
                index: method_idx,
            })?;
        let proto = dex
            .protos
            .get(method.proto_idx as usize)
            .ok_or(DexError::InvalidIndex {
                kind: "proto",
                index: u32::from(method.proto_idx),
            })?;
        let return_kind =
            dex.type_descriptor(proto.return_type_idx)
                .map_or(Some(Kind::Conflict), |descriptor| {
                    if descriptor == "V" {
                        None
                    } else {
                        Some(kind_of_descriptor(descriptor))
                    }
                });
        let is_static = dex
            .encoded_method(method_idx)
            .is_some_and(|encoded| encoded.access_flags & ACC_STATIC != 0);
        Ok(Self {
            dex,
            method_idx,
            return_kind,
            is_static,
            registers_size: usize::from(code.registers_size),
            ins_size: usize::from(code.ins_size),
        })
    }

    fn entry_state(&self) -> Result<Vec<Kind>> {
        let method =
            self.dex
                .methods
                .get(self.method_idx as usize)
                .ok_or(DexError::InvalidIndex {
                    kind: "method",
                    index: self.method_idx,
                })?;
        let proto =
            self.dex
                .protos
                .get(method.proto_idx as usize)
                .ok_or(DexError::InvalidIndex {
                    kind: "proto",
                    index: u32::from(method.proto_idx),
                })?;
        let mut state = vec![Kind::Undefined; self.registers_size];
        let mut register =
            self.registers_size
                .checked_sub(self.ins_size)
                .ok_or(DexError::InvalidInstruction {
                    offset: 0,
                    reason: "ins_size exceeds registers_size".into(),
                })?;
        if !self.is_static {
            *state
                .get_mut(register)
                .ok_or(DexError::InvalidInstruction {
                    offset: 0,
                    reason: "this register exceeds registers_size".into(),
                })? = Kind::Ref;
            register += 1;
        }
        for type_index in &proto.parameters {
            let descriptor =
                self.dex
                    .type_descriptor(u32::from(*type_index))
                    .ok_or(DexError::InvalidIndex {
                        kind: "type",
                        index: u32::from(*type_index),
                    })?;
            let kind = kind_of_descriptor(descriptor);
            write_narrow(&mut state, register, kind)?;
            if high_half(kind).is_some() {
                register += 1;
                write_narrow(
                    &mut state,
                    register,
                    high_half(kind).unwrap_or(Kind::Conflict),
                )?;
            }
            register += 1;
        }
        Ok(state)
    }

    /// Simulate one block from `entry`, returning its exit state.
    /// With `strict`, a read that the merged types cannot satisfy is an
    /// error; without it, reads are ignored and only writes are applied
    /// (used to compute the dispatcher merge).
    fn simulate_block(
        &self,
        code: &CodeItem,
        block: &crate::cfg::BasicBlock,
        entry: &[Kind],
        strict: bool,
    ) -> Result<Vec<Kind>> {
        let mut state = entry.to_vec();
        let by_offset: std::collections::BTreeMap<u32, &Instruction> = code
            .instructions
            .iter()
            .map(|instruction| (instruction.offset, instruction))
            .collect();
        let mut last_return: Option<Kind> = None;
        for offset in &block.instruction_offsets {
            let Some(instruction) = by_offset.get(offset).copied() else {
                return Err(DexError::InvalidInstruction {
                    offset: *offset,
                    reason: "instruction is missing from code_item".into(),
                });
            };
            if instruction.is_payload() {
                return Err(DexError::InvalidInstruction {
                    offset: instruction.offset,
                    reason: "payload inside a flattened method".into(),
                });
            }
            let ops = decode_operands(code, instruction)?;
            last_return =
                self.apply_instruction(code, instruction, &ops, &mut state, last_return, strict)?;
        }
        Ok(state)
    }

    /// Apply one instruction. Returns the return kind for a following
    /// `move-result` (`None` when this instruction produces no result).
    #[allow(clippy::too_many_lines)]
    fn apply_instruction(
        &self,
        code: &CodeItem,
        instruction: &Instruction,
        ops: &Operands,
        state: &mut [Kind],
        last_return: Option<Kind>,
        strict: bool,
    ) -> Result<Option<Kind>> {
        let offset = instruction.offset;
        // Validate a read; in lenient mode a bad read is ignored.
        let check = |state: &[Kind], register: u16, expect: Expect| -> Result<()> {
            let kind = state
                .get(usize::from(register))
                .copied()
                .unwrap_or(Kind::Conflict);
            if !accepts(expect, kind) {
                return Err(DexError::InvalidInstruction {
                    offset,
                    reason: format!(
                        "register v{register} has type {kind:?} but {expect:?} is required"
                    ),
                });
            }
            Ok(())
        };
        let check_wide = |state: &[Kind], register: u16| -> Result<()> {
            let low = state
                .get(usize::from(register))
                .copied()
                .unwrap_or(Kind::Conflict);
            let Some(hi) = high_half(low) else {
                return Err(DexError::InvalidInstruction {
                    offset,
                    reason: format!(
                        "register v{register} has type {low:?} but a wide value is required"
                    ),
                });
            };
            let actual_hi = state
                .get(usize::from(register) + 1)
                .copied()
                .unwrap_or(Kind::Conflict);
            if actual_hi != hi {
                return Err(DexError::InvalidInstruction {
                    offset,
                    reason: format!(
                        "register v{register} has a broken wide pair ({low:?}/{actual_hi:?})"
                    ),
                });
            }
            Ok(())
        };

        let opcode = instruction.opcode;
        match opcode {
            // No registers, no effect.
            0x00 | 0x0e | 0x28..=0x2a => Ok(None),
            // Moves: the destination takes the source kind (both halves
            // for wide moves; a narrow move of a wide low half breaks
            // the pair, which the write below models).
            0x01..=0x03 | 0x07..=0x09 => {
                let (dest, src) = (ops.defs[0], ops.uses[0]);
                if strict {
                    check(state, src, Expect::Defined)?;
                }
                let kind = state
                    .get(usize::from(src))
                    .copied()
                    .unwrap_or(Kind::Conflict);
                write_narrow(state, usize::from(dest), kind)?;
                Ok(None)
            }
            0x04..=0x06 => {
                let (dest, src) = (ops.defs[0], ops.uses[0]);
                if strict {
                    check_wide(state, src)?;
                }
                let low = state
                    .get(usize::from(src))
                    .copied()
                    .unwrap_or(Kind::Conflict);
                let hi = state
                    .get(usize::from(src) + 1)
                    .copied()
                    .unwrap_or(Kind::Conflict);
                write_wide(state, usize::from(dest), low, hi)?;
                Ok(None)
            }
            // move-result*: the kind comes from the preceding invoke.
            // A move-result with no preceding invoke in this block, or
            // after an invoke of the wrong shape, is invalid original
            // code; in lenient mode the destination becomes Conflict
            // (fail closed) instead of keeping a stale kind.
            0x0a => {
                let dest = ops.defs[0];
                let Some(kind @ (Kind::Int | Kind::Float)) = last_return else {
                    if strict {
                        return Err(DexError::InvalidInstruction {
                            offset,
                            reason: format!(
                                "move-result v{dest} without a preceding narrow invoke"
                            ),
                        });
                    }
                    write_narrow(state, usize::from(dest), Kind::Conflict)?;
                    return Ok(None);
                };
                write_narrow(state, usize::from(dest), kind)?;
                Ok(None)
            }
            0x0b => {
                let dest = ops.defs[0];
                let Some(kind @ (Kind::Long | Kind::Double | Kind::Wide)) = last_return else {
                    if strict {
                        return Err(DexError::InvalidInstruction {
                            offset,
                            reason: format!(
                                "move-result-wide v{dest} without a preceding wide invoke"
                            ),
                        });
                    }
                    write_wide(state, usize::from(dest), Kind::Conflict, Kind::Conflict)?;
                    return Ok(None);
                };
                match kind {
                    Kind::Long => write_wide(state, usize::from(dest), Kind::Long, Kind::LongHi)?,
                    Kind::Double => {
                        write_wide(state, usize::from(dest), Kind::Double, Kind::DoubleHi)?;
                    }
                    _ => write_wide(state, usize::from(dest), Kind::Wide, Kind::WideHi)?,
                }
                Ok(None)
            }
            0x0c => {
                let dest = ops.defs[0];
                if !matches!(last_return, Some(Kind::Ref)) {
                    if strict {
                        return Err(DexError::InvalidInstruction {
                            offset,
                            reason: format!(
                                "move-result-object v{dest} without a preceding reference invoke"
                            ),
                        });
                    }
                    write_narrow(state, usize::from(dest), Kind::Conflict)?;
                    return Ok(None);
                }
                write_narrow(state, usize::from(dest), Kind::Ref)?;
                Ok(None)
            }
            0x0f => {
                if strict {
                    match self.return_kind {
                        Some(Kind::Float) => check(state, ops.uses[0], Expect::Float)?,
                        Some(Kind::Int) => check(state, ops.uses[0], Expect::Int)?,
                        // `return` is only valid in a method returning int
                        // or float. Anything else is malformed original code.
                        _ => {
                            return Err(DexError::InvalidInstruction {
                                offset,
                                reason: "return in a method that does not return int or float"
                                    .into(),
                            });
                        }
                    }
                }
                Ok(None)
            }
            0x10 => {
                if strict {
                    match self.return_kind {
                        Some(Kind::Long | Kind::Double | Kind::Wide) => {
                            check_wide(state, ops.uses[0])?;
                        }
                        _ => {
                            return Err(DexError::InvalidInstruction {
                                offset,
                                reason: "return-wide in a non-wide method".into(),
                            });
                        }
                    }
                }
                Ok(None)
            }
            0x11 => {
                if strict {
                    // `return-object` is only valid in a method returning
                    // a reference.
                    if self.return_kind != Some(Kind::Ref) {
                        return Err(DexError::InvalidInstruction {
                            offset,
                            reason: "return-object in a method that does not return a reference"
                                .into(),
                        });
                    }
                    check(state, ops.uses[0], Expect::Ref)?;
                }
                Ok(None)
            }
            0x12..=0x14 => {
                write_narrow(state, usize::from(ops.defs[0]), Kind::Int)?;
                Ok(None)
            }
            0x15 => {
                write_narrow(state, usize::from(ops.defs[0]), Kind::Float)?;
                Ok(None)
            }
            0x16..=0x18 => {
                write_wide(state, usize::from(ops.defs[0]), Kind::Long, Kind::LongHi)?;
                Ok(None)
            }
            0x19 => {
                write_wide(
                    state,
                    usize::from(ops.defs[0]),
                    Kind::Double,
                    Kind::DoubleHi,
                )?;
                Ok(None)
            }
            // move-exception, the const loads, const-method-handle
            // and const-method-type all write a reference.
            0x0d | 0x1a..=0x1c | 0xfe | 0xff => {
                write_narrow(state, usize::from(ops.defs[0]), Kind::Ref)?;
                Ok(None)
            }
            // monitor-enter/exit and the type checks read a reference
            // and write nothing.
            0x1d | 0x1e | 0x26 | 0x27 => {
                if strict {
                    check(state, ops.uses[0], Expect::Ref)?;
                }
                Ok(None)
            }
            0x1f => {
                if strict {
                    check(state, ops.uses[0], Expect::Ref)?;
                }
                write_narrow(state, usize::from(ops.defs[0]), Kind::Ref)?;
                Ok(None)
            }
            // instance-of and array-length read a reference and write
            // an int.
            0x20 | 0x21 => {
                if strict {
                    check(state, ops.uses[0], Expect::Ref)?;
                }
                write_narrow(state, usize::from(ops.defs[0]), Kind::Int)?;
                Ok(None)
            }
            0x22 => {
                write_narrow(state, usize::from(ops.defs[0]), Kind::UninitRef)?;
                Ok(None)
            }
            0x23 => {
                if strict {
                    check(state, ops.uses[0], Expect::Int)?;
                }
                write_narrow(state, usize::from(ops.defs[0]), Kind::Ref)?;
                Ok(None)
            }
            0x24 | 0x25 => {
                let component = self.filled_new_array_component(instruction)?;
                if strict {
                    for register in &ops.uses {
                        check(state, *register, expect_for_kind(component))?;
                        if matches!(component, Kind::Long | Kind::Double | Kind::Wide) {
                            check_wide(state, *register)?;
                        }
                    }
                }
                Ok(Some(Kind::Ref))
            }
            0x2b | 0x2c | 0x38 | 0x39 => {
                if strict {
                    check(state, ops.uses[0], Expect::Int)?;
                }
                Ok(None)
            }
            0x2d..=0x31 => {
                let expect = match opcode {
                    0x2d | 0x2e => Expect::Float,
                    0x2f | 0x30 => Expect::Double,
                    _ => Expect::Long,
                };
                if strict {
                    check(state, ops.uses[0], expect)?;
                    check(state, ops.uses[1], expect)?;
                    if matches!(expect, Expect::Long | Expect::Double) {
                        check_wide(state, ops.uses[0])?;
                        check_wide(state, ops.uses[1])?;
                    }
                }
                write_narrow(state, usize::from(ops.defs[0]), Kind::Int)?;
                Ok(None)
            }
            0x32..=0x37 => {
                if strict {
                    check(state, ops.uses[0], Expect::Int)?;
                    check(state, ops.uses[1], Expect::Int)?;
                }
                Ok(None)
            }
            0x44..=0x4a => {
                if strict {
                    check(state, ops.uses[0], Expect::Ref)?;
                    check(state, ops.uses[1], Expect::Int)?;
                }
                match opcode {
                    0x44 | 0x47..=0x4a => {
                        write_narrow(state, usize::from(ops.defs[0]), Kind::Int)?;
                    }
                    0x45 => {
                        write_wide(state, usize::from(ops.defs[0]), Kind::Wide, Kind::WideHi)?;
                    }
                    _ => {
                        write_narrow(state, usize::from(ops.defs[0]), Kind::Ref)?;
                    }
                }
                Ok(None)
            }
            0x4b..=0x51 => {
                if strict {
                    check(state, ops.uses[1], Expect::Ref)?;
                    check(state, ops.uses[2], Expect::Int)?;
                    match opcode {
                        0x4b | 0x4e..=0x51 => check(state, ops.uses[0], Expect::Int)?,
                        0x4c => check_wide(state, ops.uses[0])?,
                        _ => check(state, ops.uses[0], Expect::Ref)?,
                    }
                }
                Ok(None)
            }
            0x52..=0x58 => {
                if strict {
                    check(state, ops.uses[0], Expect::Ref)?;
                }
                let kind = self.field_kind(instruction)?;
                match kind {
                    Kind::Long => {
                        write_wide(state, usize::from(ops.defs[0]), Kind::Long, Kind::LongHi)?;
                    }
                    Kind::Double => {
                        write_wide(
                            state,
                            usize::from(ops.defs[0]),
                            Kind::Double,
                            Kind::DoubleHi,
                        )?;
                    }
                    _ => write_narrow(state, usize::from(ops.defs[0]), kind)?,
                }
                Ok(None)
            }
            0x59..=0x5f => {
                if strict {
                    check(state, ops.uses[1], Expect::Ref)?;
                    let kind = self.field_kind(instruction)?;
                    check(state, ops.uses[0], expect_for_kind(kind))?;
                    if matches!(kind, Kind::Long | Kind::Double | Kind::Wide) {
                        check_wide(state, ops.uses[0])?;
                    }
                }
                Ok(None)
            }
            0x60..=0x66 => {
                let kind = self.field_kind(instruction)?;
                match kind {
                    Kind::Long => {
                        write_wide(state, usize::from(ops.defs[0]), Kind::Long, Kind::LongHi)?;
                    }
                    Kind::Double => {
                        write_wide(
                            state,
                            usize::from(ops.defs[0]),
                            Kind::Double,
                            Kind::DoubleHi,
                        )?;
                    }
                    _ => write_narrow(state, usize::from(ops.defs[0]), kind)?,
                }
                Ok(None)
            }
            0x67..=0x6d => {
                if strict {
                    let kind = self.field_kind(instruction)?;
                    check(state, ops.uses[0], expect_for_kind(kind))?;
                    if matches!(kind, Kind::Long | Kind::Double | Kind::Wide) {
                        check_wide(state, ops.uses[0])?;
                    }
                }
                Ok(None)
            }
            0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb => {
                self.apply_invoke(code, instruction, ops, state, strict)
            }
            0x7b..=0x8f => {
                let (expect, result) = match opcode {
                    0x7d | 0x7e => (Expect::Long, Kind::Long),
                    0x7f => (Expect::Float, Kind::Float),
                    0x80 => (Expect::Double, Kind::Double),
                    0x81 => (Expect::Int, Kind::Long),
                    0x82 => (Expect::Int, Kind::Float),
                    0x83 => (Expect::Int, Kind::Double),
                    0x84 => (Expect::Long, Kind::Int),
                    0x85 => (Expect::Long, Kind::Float),
                    0x86 => (Expect::Long, Kind::Double),
                    0x87 => (Expect::Float, Kind::Int),
                    0x88 => (Expect::Float, Kind::Long),
                    0x89 => (Expect::Float, Kind::Double),
                    0x8a => (Expect::Double, Kind::Int),
                    0x8b => (Expect::Double, Kind::Long),
                    0x8c => (Expect::Double, Kind::Float),
                    _ => (Expect::Int, Kind::Int),
                };
                if strict {
                    check(state, ops.uses[0], expect)?;
                    if matches!(expect, Expect::Long | Expect::Double) {
                        check_wide(state, ops.uses[0])?;
                    }
                }
                match result {
                    Kind::Long => {
                        write_wide(state, usize::from(ops.defs[0]), Kind::Long, Kind::LongHi)?;
                    }
                    Kind::Double => {
                        write_wide(
                            state,
                            usize::from(ops.defs[0]),
                            Kind::Double,
                            Kind::DoubleHi,
                        )?;
                    }
                    _ => write_narrow(state, usize::from(ops.defs[0]), result)?,
                }
                Ok(None)
            }
            0x90..=0xaf => {
                let (expect, result) = match opcode {
                    0x90..=0x9a => (Expect::Int, Kind::Int),
                    0x9b..=0xa5 => (Expect::Long, Kind::Long),
                    0xa6..=0xaa => (Expect::Float, Kind::Float),
                    _ => (Expect::Double, Kind::Double),
                };
                if strict {
                    check(state, ops.uses[0], expect)?;
                    check(state, ops.uses[1], expect)?;
                    if matches!(expect, Expect::Long | Expect::Double) {
                        check_wide(state, ops.uses[0])?;
                        check_wide(state, ops.uses[1])?;
                    }
                }
                match result {
                    Kind::Long => {
                        write_wide(state, usize::from(ops.defs[0]), Kind::Long, Kind::LongHi)?;
                    }
                    Kind::Double => {
                        write_wide(
                            state,
                            usize::from(ops.defs[0]),
                            Kind::Double,
                            Kind::DoubleHi,
                        )?;
                    }
                    _ => write_narrow(state, usize::from(ops.defs[0]), result)?,
                }
                Ok(None)
            }
            0xb0..=0xcf => {
                let (expect, result) = match opcode {
                    0xb0..=0xba => (Expect::Int, Kind::Int),
                    0xbb..=0xc5 => (Expect::Long, Kind::Long),
                    0xc6..=0xca => (Expect::Float, Kind::Float),
                    _ => (Expect::Double, Kind::Double),
                };
                if strict {
                    check(state, ops.uses[0], expect)?;
                    check(state, ops.uses[1], expect)?;
                    if matches!(expect, Expect::Long | Expect::Double) {
                        check_wide(state, ops.uses[0])?;
                        check_wide(state, ops.uses[1])?;
                    }
                }
                match result {
                    Kind::Long => {
                        write_wide(state, usize::from(ops.defs[0]), Kind::Long, Kind::LongHi)?;
                    }
                    Kind::Double => {
                        write_wide(
                            state,
                            usize::from(ops.defs[0]),
                            Kind::Double,
                            Kind::DoubleHi,
                        )?;
                    }
                    _ => write_narrow(state, usize::from(ops.defs[0]), result)?,
                }
                Ok(None)
            }
            0xd0..=0xe2 => {
                if strict {
                    check(state, ops.uses[0], Expect::Int)?;
                }
                write_narrow(state, usize::from(ops.defs[0]), Kind::Int)?;
                Ok(None)
            }
            _ => Err(DexError::InvalidInstruction {
                offset,
                reason: format!("opcode 0x{opcode:02x} cannot be modeled for flattening"),
            }),
        }
    }

    /// Apply an invoke (including `invoke-polymorphic`, which resolves
    /// its argument kinds from the secondary proto reference). Returns
    /// the return kind for a following `move-result`.
    fn apply_invoke(
        &self,
        _code: &CodeItem,
        instruction: &Instruction,
        ops: &Operands,
        state: &mut [Kind],
        strict: bool,
    ) -> Result<Option<Kind>> {
        let offset = instruction.offset;
        let (method_idx, proto_idx) =
            match instruction.opcode {
                0xfa | 0xfb => {
                    let Some((ReferenceKind::Method, method_idx)) = instruction.reference else {
                        return Err(DexError::InvalidInstruction {
                            offset,
                            reason: "invoke-polymorphic without a method reference".into(),
                        });
                    };
                    let Some((ReferenceKind::Proto, proto_idx)) = instruction.secondary_reference
                    else {
                        return Err(DexError::InvalidInstruction {
                            offset,
                            reason: "invoke-polymorphic without a proto reference".into(),
                        });
                    };
                    (method_idx, proto_idx)
                }
                _ => {
                    let Some((ReferenceKind::Method, method_idx)) = instruction.reference else {
                        return Err(DexError::InvalidInstruction {
                            offset,
                            reason: "invoke without a method reference".into(),
                        });
                    };
                    let method = self.dex.methods.get(method_idx as usize).ok_or(
                        DexError::InvalidIndex {
                            kind: "method",
                            index: method_idx,
                        },
                    )?;
                    (method_idx, u32::from(method.proto_idx))
                }
            };
        let proto = self
            .dex
            .protos
            .get(proto_idx as usize)
            .ok_or(DexError::InvalidIndex {
                kind: "proto",
                index: proto_idx,
            })?;
        let return_kind = self.dex.type_descriptor(proto.return_type_idx).map_or(
            Some(Kind::Conflict),
            |descriptor| {
                if descriptor == "V" {
                    None
                } else {
                    Some(kind_of_descriptor(descriptor))
                }
            },
        );
        let is_static = matches!(instruction.opcode, 0x71 | 0x77);
        let is_init = self
            .dex
            .methods
            .get(method_idx as usize)
            .and_then(|method| self.dex.string(method.name_idx))
            == Some("<init>");

        // An `<init>` call initializes the object: the `this` register
        // becomes a plain reference. This is a write, not a validation,
        // so it runs in both modes — otherwise the dispatcher merge
        // would keep `UninitRef` for a register that one block
        // initializes and another block reads as a reference, and the
        // method would be refused even though it is safe to flatten.
        if !is_static && is_init {
            if let Some(this) = ops.uses.first().copied() {
                if state.get(usize::from(this)).copied() == Some(Kind::UninitRef) {
                    write_narrow(state, usize::from(this), Kind::Ref)?;
                }
            }
        }

        if strict {
            let mut arg = 0_usize;
            if !is_static {
                let Some(this) = ops.uses.first().copied() else {
                    return Err(DexError::InvalidInstruction {
                        offset,
                        reason: "instance invoke without a this register".into(),
                    });
                };
                let kind = state
                    .get(usize::from(this))
                    .copied()
                    .unwrap_or(Kind::Conflict);
                if is_init {
                    if !accepts(Expect::RefOrUninit, kind) {
                        return Err(DexError::InvalidInstruction {
                            offset,
                            reason: format!(
                                "register v{this} has type {kind:?} but a reference is required"
                            ),
                        });
                    }
                } else if !accepts(Expect::Ref, kind) {
                    return Err(DexError::InvalidInstruction {
                        offset,
                        reason: format!(
                            "register v{this} has type {kind:?} but a reference is required"
                        ),
                    });
                }
                arg += 1;
            }
            for type_index in &proto.parameters {
                let Some(register) = ops.uses.get(arg).copied() else {
                    return Err(DexError::InvalidInstruction {
                        offset,
                        reason: "invoke is missing an argument register".into(),
                    });
                };
                let descriptor = self.dex.type_descriptor(u32::from(*type_index)).ok_or(
                    DexError::InvalidIndex {
                        kind: "type",
                        index: u32::from(*type_index),
                    },
                )?;
                let kind = kind_of_descriptor(descriptor);
                let expect = expect_for_kind(kind);
                let actual = state
                    .get(usize::from(register))
                    .copied()
                    .unwrap_or(Kind::Conflict);
                if !accepts(expect, actual) {
                    return Err(DexError::InvalidInstruction {
                        offset,
                        reason: format!(
                            "register v{register} has type {actual:?} but {expect:?} is required"
                        ),
                    });
                }
                if matches!(kind, Kind::Long | Kind::Double | Kind::Wide) {
                    let low = actual;
                    let Some(hi) = high_half(low) else {
                        return Err(DexError::InvalidInstruction {
                            offset,
                            reason: format!(
                                "register v{register} has type {low:?} but a wide value is required"
                            ),
                        });
                    };
                    let actual_hi = state
                        .get(usize::from(register) + 1)
                        .copied()
                        .unwrap_or(Kind::Conflict);
                    if actual_hi != hi {
                        return Err(DexError::InvalidInstruction {
                            offset,
                            reason: format!(
                                "register v{register} has a broken wide pair ({low:?}/{actual_hi:?})"
                            ),
                        });
                    }
                    arg += 2;
                } else {
                    arg += 1;
                }
            }
        }
        Ok(return_kind)
    }

    fn field_kind(&self, instruction: &Instruction) -> Result<Kind> {
        let Some((ReferenceKind::Field, field_idx)) = instruction.reference else {
            return Err(DexError::InvalidInstruction {
                offset: instruction.offset,
                reason: "field access without a field reference".into(),
            });
        };
        let field = self
            .dex
            .fields
            .get(field_idx as usize)
            .ok_or(DexError::InvalidIndex {
                kind: "field",
                index: field_idx,
            })?;
        let descriptor =
            self.dex
                .type_descriptor(u32::from(field.type_idx))
                .ok_or(DexError::InvalidIndex {
                    kind: "type",
                    index: u32::from(field.type_idx),
                })?;
        Ok(kind_of_descriptor(descriptor))
    }

    fn filled_new_array_component(&self, instruction: &Instruction) -> Result<Kind> {
        let Some((ReferenceKind::Type, type_idx)) = instruction.reference else {
            return Err(DexError::InvalidInstruction {
                offset: instruction.offset,
                reason: "filled-new-array without a type reference".into(),
            });
        };
        let descriptor = self
            .dex
            .type_descriptor(type_idx)
            .ok_or(DexError::InvalidIndex {
                kind: "type",
                index: type_idx,
            })?;
        let component = descriptor.as_bytes().get(1).copied().unwrap_or(b'V');
        Ok(kind_of_descriptor_first_byte(component))
    }
}

/// The read expectation for a value of `kind`.
fn expect_for_kind(kind: Kind) -> Expect {
    match kind {
        Kind::Int => Expect::Int,
        Kind::Float => Expect::Float,
        Kind::Long => Expect::Long,
        Kind::Double => Expect::Double,
        Kind::Wide => Expect::Wide,
        Kind::Ref | Kind::UninitRef => Expect::Ref,
        Kind::Undefined | Kind::Conflict | Kind::LongHi | Kind::DoubleHi | Kind::WideHi => {
            Expect::Defined
        }
    }
}

/// Write a narrow (32-bit) value, breaking a wide pair that used to
/// occupy this slot (the high half becomes undefined, as in ART).
fn write_narrow(state: &mut [Kind], register: usize, kind: Kind) -> Result<()> {
    let Some(slot) = state.get_mut(register) else {
        return Err(DexError::InvalidInstruction {
            offset: 0,
            reason: format!("register v{register} exceeds the register file"),
        });
    };
    *slot = kind;
    if let Some(next) = state.get_mut(register + 1) {
        if is_high_half(*next) {
            *next = Kind::Undefined;
        }
    }
    Ok(())
}

/// Write a wide (64-bit) value across two slots.
fn write_wide(state: &mut [Kind], register: usize, low: Kind, hi: Kind) -> Result<()> {
    write_narrow(state, register, low)?;
    let Some(slot) = state.get_mut(register + 1) else {
        return Err(DexError::InvalidInstruction {
            offset: 0,
            reason: format!("wide value at v{register} exceeds the register file"),
        });
    };
    *slot = hi;
    Ok(())
}

/// Registers read and written by one instruction, decoded from the raw
/// code units. This decoder is complete for every defined DEX opcode;
/// anything it cannot decode fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Operands {
    defs: Vec<u16>,
    uses: Vec<u16>,
}

fn decode_operands(code: &CodeItem, instruction: &Instruction) -> Result<Operands> {
    if instruction.is_payload() {
        return Ok(Operands {
            defs: Vec::new(),
            uses: Vec::new(),
        });
    }
    let offset = instruction.offset as usize;
    let first = *code.insns.get(offset).ok_or(DexError::InvalidInstruction {
        offset: instruction.offset,
        reason: "missing first code unit".into(),
    })?;
    let unit1 = || -> Result<u16> {
        code.insns
            .get(offset + 1)
            .copied()
            .ok_or(DexError::InvalidInstruction {
                offset: instruction.offset,
                reason: "missing second code unit".into(),
            })
    };
    let unit2 = || -> Result<u16> {
        code.insns
            .get(offset + 2)
            .copied()
            .ok_or(DexError::InvalidInstruction {
                offset: instruction.offset,
                reason: "missing third code unit".into(),
            })
    };
    // 4-bit registers in the first unit (12x / 22t / 22s / 11n), 8-bit
    // register in the first unit (11x / 21* / 23x / 22b / 35c / 3rc).
    let a4 = (first >> 8) & 0x0f;
    let b4 = (first >> 12) & 0x0f;
    let a8 = first >> 8;

    let access = match instruction.opcode {
        // 12x: def vA, use vB (move, move-wide, move-object, unop,
        // array-length, iget). 22c: instance-of def vA, use vB;
        // new-array def vA, use vB. 22s: binop/lit16 def vA, use vB.
        0x01 | 0x04 | 0x07 | 0x20 | 0x21 | 0x23 | 0x52..=0x58 | 0x7b..=0x8f | 0xd0..=0xd7 => {
            Operands {
                defs: vec![a4],
                uses: vec![b4],
            }
        }
        // 22x: def vAA, use vBBBB (move/from16 family).
        0x02 | 0x05 | 0x08 => Operands {
            defs: vec![a8],
            uses: vec![unit1()?],
        },
        // 32x: def vAAAA, use vBBBB (move/16 family).
        0x03 | 0x06 | 0x09 => Operands {
            defs: vec![unit1()?],
            uses: vec![unit2()?],
        },
        // 11x defs (move-result*, move-exception, return/throw are
        // uses, below) and 21* defs (const*, const-string,
        // const-class, new-instance, sget, const-method-handle,
        // const-method-type): all def vAA, no uses.
        // (0x17 const-wide/32 and 0x18 const-wide are 21c/51l defs
        // of the same shape.)
        0x0a..=0x0d | 0x13..=0x1c | 0x22 | 0x60..=0x66 | 0xfe | 0xff => Operands {
            defs: vec![a8],
            uses: Vec::new(),
        },
        // 11x uses (return*, throw, monitor-enter/exit) and 21t/31t
        // uses (switch key, if-eqz/if-nez) and 21c sput use: all
        // use vAA, no defs.
        0x0f..=0x11 | 0x1d | 0x1e | 0x26 | 0x27 | 0x2b | 0x2c | 0x38 | 0x39 | 0x67..=0x6d => {
            Operands {
                defs: Vec::new(),
                uses: vec![a8],
            }
        }
        // 11n: const/4 def vA.
        0x12 => Operands {
            defs: vec![a4],
            uses: Vec::new(),
        },
        // 21c: check-cast reads and writes the same register.
        0x1f => Operands {
            defs: vec![a8],
            uses: vec![a8],
        },
        // 35c: filled-new-array / invoke, argument registers in order.
        0x24 | 0x6e..=0x72 | 0xfa | 0xfc => Operands {
            defs: Vec::new(),
            uses: invoke_35c_registers(code, instruction.offset)?,
        },
        // 3rc: filled-new-array/range / invoke/range.
        0x25 | 0x74..=0x78 | 0xfb | 0xfd => Operands {
            defs: Vec::new(),
            uses: invoke_range_registers(code, instruction.offset)?,
        },
        // 22t: if-* use vA, vB. 22c: iput use value vA, object vB.
        0x32..=0x37 | 0x59..=0x5f => Operands {
            defs: Vec::new(),
            uses: vec![a4, b4],
        },
        // 23x: aget def vAA use array/index; binop def vAA use srcs;
        // cmp def vAA use srcs.
        0x2d..=0x31 | 0x44..=0x4a | 0x90..=0xaf => {
            let second = unit1()?;
            Operands {
                defs: vec![a8],
                uses: vec![second & 0x00ff, second >> 8],
            }
        }
        // 23x: aput use value/array/index.
        0x4b..=0x51 => {
            let second = unit1()?;
            Operands {
                defs: Vec::new(),
                uses: vec![a8, second & 0x00ff, second >> 8],
            }
        }
        // 12x: binop/2addr def vA (also a use), use vB.
        0xb0..=0xcf => Operands {
            defs: vec![a4],
            uses: vec![a4, b4],
        },
        // 22b: binop/lit8 def vAA, use vBB (low byte of unit1).
        0xd8..=0xe2 => Operands {
            defs: vec![a8],
            uses: vec![unit1()? & 0x00ff],
        },
        // No registers: nop, goto, return-void.
        0x00 | 0x0e | 0x28..=0x2a => Operands {
            defs: Vec::new(),
            uses: Vec::new(),
        },
        _ => {
            return Err(DexError::InvalidInstruction {
                offset: instruction.offset,
                reason: format!(
                    "opcode 0x{:02x} cannot be decoded for flattening",
                    instruction.opcode
                ),
            });
        }
    };
    Ok(access)
}

fn invoke_35c_registers(code: &CodeItem, instruction_offset: u32) -> Result<Vec<u16>> {
    let offset = instruction_offset as usize;
    let first = code.insns[offset];
    // High nibble of the second byte is the argument count; the low
    // nibble is the fifth argument register.
    let count = usize::from((first >> 12) & 0x0f);
    if count > 5 {
        return Err(DexError::InvalidInstruction {
            offset: instruction_offset,
            reason: format!("35c register count {count} exceeds 5"),
        });
    }
    let third = *code
        .insns
        .get(offset + 2)
        .ok_or(DexError::InvalidInstruction {
            offset: instruction_offset,
            reason: "truncated 35c instruction".into(),
        })?;
    let registers = [
        third & 0x000f,
        (third >> 4) & 0x000f,
        (third >> 8) & 0x000f,
        (third >> 12) & 0x000f,
        (first >> 8) & 0x000f,
    ];
    Ok(registers[..count].to_vec())
}

fn invoke_range_registers(code: &CodeItem, instruction_offset: u32) -> Result<Vec<u16>> {
    let offset = instruction_offset as usize;
    let first = code.insns[offset];
    let count = usize::from(first >> 8);
    let start = *code
        .insns
        .get(offset + 2)
        .ok_or(DexError::InvalidInstruction {
            offset: instruction_offset,
            reason: "truncated range instruction".into(),
        })?;
    let end = u32::from(start)
        .checked_add(count as u32)
        .ok_or(DexError::InvalidInstruction {
            offset: instruction_offset,
            reason: "range register overflow".into(),
        })?;
    if end > u32::from(u16::MAX) + 1 {
        return Err(DexError::InvalidInstruction {
            offset: instruction_offset,
            reason: "range register exceeds u16".into(),
        });
    }
    Ok((0..count).map(|delta| start + delta as u16).collect())
}
