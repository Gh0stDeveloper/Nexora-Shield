use crate::constant_pool::{ConstantPool, VmConstant};
use crate::eligibility::{EligibilityAnalyzer, EligibilityPolicy};
use crate::error::{Result, VmError};
use crate::ir::{
    ArrayKind, BinaryConstOp, BranchCondition, ConvertOp, LongOp, ShiftOp, VmExceptionHandler,
    VmInstruction, VmMethod, VmRegister,
};
use nexora_shield_dex::{CodeItem, DexFile, Instruction, IrMethod, ReferenceKind, ACC_STATIC};
use std::collections::{BTreeMap, BTreeSet};

/// Lower DEX bytecode to the VM IR, gated by an eligibility policy.
///
/// Use [`EligibilityPolicy::v1_expanded`] for the expanded envelope
/// (boolean/long/String values, arrays, objects, calls, fields,
/// handlers, up to 256 registers) and
/// [`EligibilityPolicy::o1_narrow`] to reproduce the O1 experimental
/// recipe. Lowering itself never consults key material: the output is
/// plaintext VM IR (seal it with `EncryptedVmProgram` to ship it
/// encrypted). Wide (`long`) values occupy one VM register: the
/// second DEX register of a wide pair is never read, parameter
/// registers skip it, and call/filled-array argument lists are
/// compressed to one register per wide argument.
#[derive(Debug, Default, Clone, Copy)]
pub struct DexLowerer;

#[derive(Debug, Default)]
struct CompoundInstructionMetadata {
    skip_offsets: BTreeSet<u32>,
    call_destinations: BTreeMap<u32, Option<VmRegister>>,
}

impl DexLowerer {
    pub fn lower(dex: &DexFile, method_idx: u32, policy: EligibilityPolicy) -> Result<VmMethod> {
        let report = EligibilityAnalyzer::analyze(dex, method_idx, policy);
        if !report.eligible {
            return Err(VmError::IneligibleMethod {
                method_idx,
                reason: format!("{:?}", report.reasons),
            });
        }

        IrMethod::build(dex, method_idx).map_err(|error| VmError::IneligibleMethod {
            method_idx,
            reason: error.to_string(),
        })?;

        let code = dex
            .code_for_method(method_idx)
            .ok_or(VmError::IneligibleMethod {
                method_idx,
                reason: "missing code_item".to_owned(),
            })?;

        let executable = code
            .instructions
            .iter()
            .filter(|instruction| !instruction.is_payload())
            .collect::<Vec<_>>();
        let handler_targets = exception_handler_targets(code);
        let compound = collect_compound_instruction_metadata(code, &executable, &handler_targets)?;

        let mut offset_to_pc = BTreeMap::<u32, usize>::new();
        let mut pc = 0_usize;
        for instruction in &executable {
            offset_to_pc.insert(instruction.offset, pc);
            if !compound.skip_offsets.contains(&instruction.offset) {
                pc = pc.saturating_add(1);
            }
        }
        offset_to_pc.insert(code.insns_size, pc);

        let mut constants = ConstantPool::default();
        let mut instructions = Vec::with_capacity(pc);
        for instruction in executable {
            if compound.skip_offsets.contains(&instruction.offset) {
                continue;
            }
            instructions.push(lower_instruction(
                dex,
                code,
                instruction,
                &offset_to_pc,
                &compound.call_destinations,
                &mut constants,
            )?);
        }

        let mut handlers = lower_handlers(dex, code, &offset_to_pc)?;
        let parameter_registers = parameter_registers(dex, method_idx, code);
        // A `boolean`-returning method keeps its result in an int
        // register in DEX; convert in place before each return so
        // callers receive a real `VmValue::Bool`.
        if return_descriptor(dex, method_idx) == Some("Z") {
            convert_boolean_returns(&mut instructions, &mut handlers);
        }

        let method = VmMethod {
            method_idx,
            register_count: code.registers_size,
            parameter_registers,
            instructions,
            constants,
            handlers,
        };
        method.validate()?;
        Ok(method)
    }
}

fn collect_compound_instruction_metadata(
    code: &CodeItem,
    executable: &[&Instruction],
    handler_targets: &BTreeSet<u32>,
) -> Result<CompoundInstructionMetadata> {
    let mut metadata = CompoundInstructionMetadata::default();

    for (index, instruction) in executable.iter().enumerate() {
        if handler_targets.contains(&instruction.offset) && instruction.opcode == 0x0d {
            metadata.skip_offsets.insert(instruction.offset);
        }

        if !matches!(instruction.opcode, 0x24 | 0x25 | 0x6e..=0x72 | 0x74..=0x78) {
            continue;
        }

        let next = executable.get(index + 1).copied();
        let destination = match next {
            Some(next) if matches!(next.opcode, 0x0a..=0x0c) => {
                metadata.skip_offsets.insert(next.offset);
                Some(VmRegister(register_a8(code, next.offset)?))
            }
            _ => None,
        };
        metadata
            .call_destinations
            .insert(instruction.offset, destination);
    }

    Ok(metadata)
}

fn lower_instruction(
    dex: &DexFile,
    code: &CodeItem,
    instruction: &Instruction,
    offset_to_pc: &BTreeMap<u32, usize>,
    call_destinations: &BTreeMap<u32, Option<VmRegister>>,
    constants: &mut ConstantPool,
) -> Result<VmInstruction> {
    let first = code_unit(code, instruction.offset)?;
    let a4 = VmRegister((first >> 8) & 0x0f);
    let b4 = VmRegister((first >> 12) & 0x0f);
    let a8 = VmRegister(first >> 8);

    match instruction.opcode {
        0x00 => Ok(VmInstruction::Nop),
        // move / move-wide / move-object: one VM register holds the
        // whole value, wide pairs included.
        0x01 | 0x04 | 0x07 => Ok(VmInstruction::Move { dst: a4, src: b4 }),
        0x02 | 0x05 | 0x08 => Ok(VmInstruction::Move {
            dst: a8,
            src: VmRegister(code_unit(code, instruction.offset + 1)?),
        }),
        0x03 | 0x06 | 0x09 => Ok(VmInstruction::Move {
            dst: VmRegister(code_unit(code, instruction.offset + 1)?),
            src: VmRegister(code_unit(code, instruction.offset + 2)?),
        }),
        0x0e => Ok(VmInstruction::ReturnVoid),
        // return / return-wide / return-object
        0x0f..=0x11 => Ok(VmInstruction::Return { src: a8 }),
        0x12..=0x15 => {
            let value = decode_int_constant(code, instruction)?;
            let constant = constants.intern(VmConstant::Int(value))?;
            Ok(VmInstruction::LoadConst {
                dst: a8_or_a4(instruction.opcode, a8, a4),
                constant,
            })
        }
        0x16..=0x19 => {
            let value = decode_long_constant(code, instruction)?;
            let constant = constants.intern(VmConstant::Long(value))?;
            Ok(VmInstruction::LoadConst { dst: a8, constant })
        }
        0x1a | 0x1b => {
            let index = reference_index(instruction, ReferenceKind::String, "string")?;
            let value = dex.string(index).ok_or(VmError::InvalidDexReference {
                offset: instruction.offset,
                expected: "valid string",
            })?;
            let constant = constants.intern(VmConstant::String(value.to_owned()))?;
            Ok(VmInstruction::LoadConst { dst: a8, constant })
        }
        0x1c => {
            let index = reference_index(instruction, ReferenceKind::Type, "type")?;
            let value = dex
                .type_descriptor(index)
                .ok_or(VmError::InvalidDexReference {
                    offset: instruction.offset,
                    expected: "valid type",
                })?;
            let constant = constants.intern(VmConstant::Type(value.to_owned()))?;
            Ok(VmInstruction::LoadConst { dst: a8, constant })
        }
        0x1f => Ok(VmInstruction::CheckCast {
            src: a8,
            type_const: type_const(dex, instruction, constants)?,
        }),
        0x20 => Ok(VmInstruction::InstanceOf {
            dst: a4,
            src: b4,
            type_const: type_const(dex, instruction, constants)?,
        }),
        0x21 => Ok(VmInstruction::ArrayLength { dst: a4, array: b4 }),
        0x22 => Ok(VmInstruction::NewInstance {
            dst: a8,
            type_const: type_const(dex, instruction, constants)?,
        }),
        0x23 => Ok(VmInstruction::NewArray {
            dst: a4,
            size: b4,
            type_const: type_const(dex, instruction, constants)?,
        }),
        0x24 | 0x25 => {
            let type_const = type_const(dex, instruction, constants)?;
            let registers = if instruction.opcode == 0x24 {
                invoke_35c_registers(code, instruction.offset)?
            } else {
                invoke_range_registers(code, instruction.offset)?
            };
            let descriptor = match constants.get(type_const) {
                Ok(VmConstant::Type(name)) => name.clone(),
                _ => String::new(),
            };
            let args = if descriptor == "[J" {
                compress_wide_registers(&registers)
            } else {
                registers
            };
            Ok(VmInstruction::FilledNewArray {
                dst: call_destinations
                    .get(&instruction.offset)
                    .copied()
                    .flatten()
                    .ok_or(VmError::UnsupportedDexOpcode {
                        offset: instruction.offset,
                        opcode: instruction.opcode,
                    })?,
                type_const,
                args,
            })
        }
        0x27 => Ok(VmInstruction::Throw { src: a8 }),
        0x31 => {
            let second = code_unit(code, instruction.offset + 1)?;
            Ok(VmInstruction::CompareLong {
                dst: a8,
                left: VmRegister(second & 0x00ff),
                right: VmRegister(second >> 8),
            })
        }
        0x28..=0x2a => Ok(VmInstruction::Jump {
            target: branch_target(instruction, offset_to_pc)?,
        }),
        0x32..=0x37 => Ok(VmInstruction::Branch {
            condition: binary_branch_condition(instruction.opcode),
            left: a4,
            right: Some(b4),
            target: branch_target(instruction, offset_to_pc)?,
        }),
        0x38..=0x3d => Ok(VmInstruction::Branch {
            condition: zero_branch_condition(instruction.opcode),
            left: a8,
            right: None,
            target: branch_target(instruction, offset_to_pc)?,
        }),
        0x44..=0x4a => {
            let second = code_unit(code, instruction.offset + 1)?;
            Ok(VmInstruction::ArrayLoad {
                dst: a8,
                array: VmRegister(second & 0x00ff),
                index: VmRegister(second >> 8),
                kind: array_kind(instruction.opcode - 0x44),
            })
        }
        0x4b..=0x51 => {
            let second = code_unit(code, instruction.offset + 1)?;
            Ok(VmInstruction::ArrayStore {
                src: a8,
                array: VmRegister(second & 0x00ff),
                index: VmRegister(second >> 8),
                kind: array_kind(instruction.opcode - 0x4b),
            })
        }
        0x52..=0x58 => Ok(VmInstruction::LoadField {
            dst: a4,
            object: Some(b4),
            field: reference_index(instruction, ReferenceKind::Field, "field")?,
        }),
        0x59..=0x5f => Ok(VmInstruction::StoreField {
            object: Some(b4),
            field: reference_index(instruction, ReferenceKind::Field, "field")?,
            src: a4,
        }),
        0x60..=0x66 => Ok(VmInstruction::LoadField {
            dst: a8,
            object: None,
            field: reference_index(instruction, ReferenceKind::Field, "field")?,
        }),
        0x67..=0x6d => Ok(VmInstruction::StoreField {
            object: None,
            field: reference_index(instruction, ReferenceKind::Field, "field")?,
            src: a8,
        }),
        0x6e..=0x72 => Ok(VmInstruction::Call {
            dst: call_destinations
                .get(&instruction.offset)
                .copied()
                .flatten(),
            method: reference_index(instruction, ReferenceKind::Method, "method")?,
            args: call_args(
                dex,
                instruction,
                invoke_35c_registers(code, instruction.offset)?,
            ),
        }),
        0x74..=0x78 => Ok(VmInstruction::Call {
            dst: call_destinations
                .get(&instruction.offset)
                .copied()
                .flatten(),
            method: reference_index(instruction, ReferenceKind::Method, "method")?,
            args: call_args(
                dex,
                instruction,
                invoke_range_registers(code, instruction.offset)?,
            ),
        }),
        0x7b => Ok(VmInstruction::Neg { dst: a4, src: b4 }),
        0x7c => Ok(VmInstruction::LongNeg { dst: a4, src: b4 }),
        0x7d | 0x7e => Ok(VmInstruction::Not { dst: a4, src: b4 }),
        0x81 => Ok(VmInstruction::Convert {
            operation: ConvertOp::LongToInt,
            dst: a4,
            src: b4,
        }),
        0x8c..=0x8f => Ok(VmInstruction::Convert {
            operation: match instruction.opcode {
                0x8c => ConvertOp::IntToLong,
                0x8d => ConvertOp::IntToByte,
                0x8e => ConvertOp::IntToChar,
                _ => ConvertOp::IntToShort,
            },
            dst: a4,
            src: b4,
        }),
        0x90..=0xa5 => {
            let second = code_unit(code, instruction.offset + 1)?;
            let left = VmRegister(second & 0x00ff);
            let right = VmRegister(second >> 8);
            lower_binary(instruction.opcode, a8, left, right)
        }
        0xb0..=0xc5 => lower_binary(instruction.opcode, a4, a4, b4),
        0xd0..=0xd7 => {
            // binop/lit16: A dst, B src, literal i16 in next unit.
            let literal = code_unit(code, instruction.offset + 1)?;
            Ok(VmInstruction::BinaryConst {
                operation: binary_const_op(instruction.opcode - 0xd0),
                dst: a4,
                src: b4,
                constant: i32::from(i16::from_le_bytes(literal.to_le_bytes())),
            })
        }
        0xd8..=0xe2 => {
            // binop/lit8: AA dst, BB src, CC literal i8.
            let second = code_unit(code, instruction.offset + 1)?;
            Ok(VmInstruction::BinaryConst {
                operation: binary_const_op(instruction.opcode - 0xd8),
                dst: a8,
                src: VmRegister(second & 0x00ff),
                constant: i32::from(i8::from_le_bytes([(second >> 8) as u8])),
            })
        }
        opcode => Err(VmError::UnsupportedDexOpcode {
            offset: instruction.offset,
            opcode,
        }),
    }
}

fn lower_binary(
    opcode: u8,
    dst: VmRegister,
    left: VmRegister,
    right: VmRegister,
) -> Result<VmInstruction> {
    let normalized = if (0xb0..=0xc5).contains(&opcode) {
        opcode - 0x20
    } else {
        opcode
    };
    let instruction = match normalized {
        0x90 => VmInstruction::Add { dst, left, right },
        0x91 => VmInstruction::Sub { dst, left, right },
        0x92 => VmInstruction::Mul { dst, left, right },
        0x93 => VmInstruction::Div { dst, left, right },
        0x94 => VmInstruction::Rem { dst, left, right },
        0x95 => VmInstruction::And { dst, left, right },
        0x96 => VmInstruction::Or { dst, left, right },
        0x97 => VmInstruction::Xor { dst, left, right },
        0x98..=0x9a => VmInstruction::IntShift {
            operation: match normalized {
                0x98 => ShiftOp::Shl,
                0x99 => ShiftOp::Shr,
                _ => ShiftOp::Ushr,
            },
            dst,
            left,
            right,
        },
        0x9b..=0xa5 => VmInstruction::LongBinary {
            operation: match normalized {
                0x9b => LongOp::Add,
                0x9c => LongOp::Sub,
                0x9d => LongOp::Mul,
                0x9e => LongOp::Div,
                0x9f => LongOp::Rem,
                0xa0 => LongOp::And,
                0xa1 => LongOp::Or,
                0xa2 => LongOp::Xor,
                0xa3 => LongOp::Shl,
                0xa4 => LongOp::Shr,
                _ => LongOp::Ushr,
            },
            dst,
            left,
            right,
        },
        _ => {
            return Err(VmError::UnsupportedDexOpcode { offset: 0, opcode });
        }
    };
    Ok(instruction)
}

fn lower_handlers(
    dex: &DexFile,
    code: &CodeItem,
    offset_to_pc: &BTreeMap<u32, usize>,
) -> Result<Vec<VmExceptionHandler>> {
    let mut result = Vec::new();
    for try_item in &code.tries {
        let start_offset = try_item.start_addr;
        let end_offset = try_item
            .start_addr
            .saturating_add(u32::from(try_item.insn_count));
        let start = pc_for_offset(offset_to_pc, start_offset, start_offset)?;
        let end = pc_for_offset(offset_to_pc, end_offset, start_offset)?;
        let handler = code
            .handlers
            .iter()
            .find(|candidate| candidate.relative_offset == u32::from(try_item.handler_off))
            .ok_or(VmError::InvalidHandler { target: start })?;

        for (type_index, target_offset) in &handler.typed_handlers {
            let type_name = dex
                .type_descriptor(*type_index)
                .ok_or(VmError::InvalidDexReference {
                    offset: *target_offset,
                    expected: "exception type",
                })?
                .to_owned();
            result.push(VmExceptionHandler {
                start,
                end,
                target: pc_for_offset(offset_to_pc, *target_offset, start_offset)?,
                type_name: Some(type_name),
                exception_register: exception_register(code, *target_offset)?,
            });
        }

        if let Some(target_offset) = handler.catch_all_addr {
            result.push(VmExceptionHandler {
                start,
                end,
                target: pc_for_offset(offset_to_pc, target_offset, start_offset)?,
                type_name: None,
                exception_register: exception_register(code, target_offset)?,
            });
        }
    }
    Ok(result)
}

fn exception_handler_targets(code: &CodeItem) -> BTreeSet<u32> {
    code.handlers
        .iter()
        .flat_map(|handler| {
            handler
                .typed_handlers
                .iter()
                .map(|(_, target)| *target)
                .chain(handler.catch_all_addr)
        })
        .collect()
}

fn exception_register(code: &CodeItem, target_offset: u32) -> Result<Option<VmRegister>> {
    let instruction = code
        .instructions
        .iter()
        .find(|instruction| instruction.offset == target_offset && !instruction.is_payload());
    match instruction {
        Some(instruction) if instruction.opcode == 0x0d => {
            Ok(Some(VmRegister(register_a8(code, target_offset)?)))
        }
        _ => Ok(None),
    }
}

fn decode_int_constant(code: &CodeItem, instruction: &Instruction) -> Result<i32> {
    let first = code_unit(code, instruction.offset)?;
    match instruction.opcode {
        0x12 => {
            let literal = (first >> 12) & 0x0f;
            Ok(if literal & 0x08 == 0 {
                i32::from(literal)
            } else {
                i32::from(literal) - 16
            })
        }
        0x13 => {
            let raw = code_unit(code, instruction.offset + 1)?;
            Ok(i32::from(i16::from_le_bytes(raw.to_le_bytes())))
        }
        0x14 => {
            let low = code_unit(code, instruction.offset + 1)?;
            let high = code_unit(code, instruction.offset + 2)?;
            let raw = u32::from(low) | (u32::from(high) << 16);
            Ok(i32::from_le_bytes(raw.to_le_bytes()))
        }
        0x15 => {
            let raw = code_unit(code, instruction.offset + 1)?;
            Ok(i32::from(i16::from_le_bytes(raw.to_le_bytes())) << 16)
        }
        opcode => Err(VmError::UnsupportedDexOpcode {
            offset: instruction.offset,
            opcode,
        }),
    }
}

fn a8_or_a4(opcode: u8, a8: VmRegister, a4: VmRegister) -> VmRegister {
    if opcode == 0x12 {
        a4
    } else {
        a8
    }
}

fn reference_index(
    instruction: &Instruction,
    expected: ReferenceKind,
    label: &'static str,
) -> Result<u32> {
    match instruction.reference {
        Some((kind, index)) if kind == expected => Ok(index),
        _ => Err(VmError::InvalidDexReference {
            offset: instruction.offset,
            expected: label,
        }),
    }
}

fn branch_target(instruction: &Instruction, offset_to_pc: &BTreeMap<u32, usize>) -> Result<usize> {
    let target = instruction
        .branch_targets
        .first()
        .copied()
        .ok_or(VmError::InvalidJump {
            from: usize::try_from(instruction.offset).unwrap_or(usize::MAX),
            target: usize::MAX,
        })?;
    pc_for_offset(offset_to_pc, target, instruction.offset)
}

fn pc_for_offset(offset_to_pc: &BTreeMap<u32, usize>, target: u32, from: u32) -> Result<usize> {
    offset_to_pc
        .get(&target)
        .copied()
        .ok_or(VmError::InvalidJump {
            from: usize::try_from(from).unwrap_or(usize::MAX),
            target: usize::try_from(target).unwrap_or(usize::MAX),
        })
}

const fn binary_branch_condition(opcode: u8) -> BranchCondition {
    match opcode {
        0x32 => BranchCondition::Eq,
        0x33 => BranchCondition::Ne,
        0x34 => BranchCondition::Lt,
        0x35 => BranchCondition::Ge,
        0x36 => BranchCondition::Gt,
        _ => BranchCondition::Le,
    }
}

const fn zero_branch_condition(opcode: u8) -> BranchCondition {
    match opcode {
        0x38 => BranchCondition::EqZero,
        0x39 => BranchCondition::NeZero,
        0x3a => BranchCondition::LtZero,
        0x3b => BranchCondition::GeZero,
        0x3c => BranchCondition::GtZero,
        _ => BranchCondition::LeZero,
    }
}

fn invoke_35c_registers(code: &CodeItem, offset: u32) -> Result<Vec<VmRegister>> {
    let first = code_unit(code, offset)?;
    let count = usize::from((first >> 12) & 0x0f);
    if count > 5 {
        return Err(VmError::UnsupportedDexOpcode {
            offset,
            opcode: u8::try_from(first & 0x00ff).unwrap_or(0xff),
        });
    }
    let third = code_unit(code, offset + 2)?;
    let registers = [
        VmRegister(third & 0x000f),
        VmRegister((third >> 4) & 0x000f),
        VmRegister((third >> 8) & 0x000f),
        VmRegister((third >> 12) & 0x000f),
        VmRegister((first >> 8) & 0x000f),
    ];
    Ok(registers[..count].to_vec())
}

fn invoke_range_registers(code: &CodeItem, offset: u32) -> Result<Vec<VmRegister>> {
    let first = code_unit(code, offset)?;
    let count = usize::from(first >> 8);
    let start = code_unit(code, offset + 2)?;
    (0..count)
        .map(|delta| {
            let delta = u16::try_from(delta).map_err(|_| VmError::InvalidRegister(u16::MAX))?;
            start
                .checked_add(delta)
                .map(VmRegister)
                .ok_or(VmError::InvalidRegister(u16::MAX))
        })
        .collect()
}

fn register_a8(code: &CodeItem, offset: u32) -> Result<u16> {
    Ok(code_unit(code, offset)? >> 8)
}

fn code_unit(code: &CodeItem, offset: u32) -> Result<u16> {
    code.insns
        .get(usize::try_from(offset).unwrap_or(usize::MAX))
        .copied()
        .ok_or(VmError::UnsupportedDexOpcode {
            offset,
            opcode: 0xff,
        })
}

fn type_const(
    dex: &DexFile,
    instruction: &Instruction,
    constants: &mut ConstantPool,
) -> Result<u16> {
    let index = reference_index(instruction, ReferenceKind::Type, "type")?;
    let descriptor = dex
        .type_descriptor(index)
        .ok_or(VmError::InvalidDexReference {
            offset: instruction.offset,
            expected: "valid type",
        })?;
    constants.intern(VmConstant::Type(descriptor.to_owned()))
}

const fn array_kind(offset: u8) -> ArrayKind {
    match offset {
        0 => ArrayKind::Int,
        1 => ArrayKind::Long,
        2 => ArrayKind::Object,
        3 => ArrayKind::Bool,
        4 => ArrayKind::Byte,
        5 => ArrayKind::Char,
        _ => ArrayKind::Short,
    }
}

const fn binary_const_op(offset: u8) -> BinaryConstOp {
    match offset {
        0 => BinaryConstOp::Add,
        1 => BinaryConstOp::Rsub,
        2 => BinaryConstOp::Mul,
        3 => BinaryConstOp::Div,
        4 => BinaryConstOp::Rem,
        5 => BinaryConstOp::And,
        6 => BinaryConstOp::Or,
        7 => BinaryConstOp::Xor,
        8 => BinaryConstOp::Shl,
        9 => BinaryConstOp::Shr,
        _ => BinaryConstOp::Ushr,
    }
}

fn decode_long_constant(code: &CodeItem, instruction: &Instruction) -> Result<i64> {
    let unit = |delta: u32| code_unit(code, instruction.offset + delta).map(u64::from);
    Ok(match instruction.opcode {
        // const-wide/16: sign-extended i16.
        0x16 => i64::from(i16::from_le_bytes(
            code_unit(code, instruction.offset + 1)?.to_le_bytes(),
        )),
        // const-wide/32: sign-extended i32.
        0x17 => {
            let raw = unit(1)? | (unit(2)? << 16);
            i64::from(i32::from_le_bytes(
                u32::try_from(raw).unwrap_or(u32::MAX).to_le_bytes(),
            ))
        }
        // const-wide: full i64.
        0x18 => {
            let raw = unit(1)? | (unit(2)? << 16) | (unit(3)? << 32) | (unit(4)? << 48);
            i64::from_le_bytes(raw.to_le_bytes())
        }
        // const-wide/high16: i16 in the top bits.
        0x19 => {
            i64::from(i16::from_le_bytes(
                code_unit(code, instruction.offset + 1)?.to_le_bytes(),
            )) << 48
        }
        opcode => {
            return Err(VmError::UnsupportedDexOpcode {
                offset: instruction.offset,
                opcode,
            });
        }
    })
}

fn return_descriptor(dex: &DexFile, method_idx: u32) -> Option<&str> {
    let method = dex.methods.get(method_idx as usize)?;
    let proto = dex.protos.get(usize::from(method.proto_idx))?;
    dex.type_descriptor(proto.return_type_idx)
}

/// Parameter registers with wide pairs compressed: a `long`
/// parameter arrives in one VM register (its first DEX register);
/// the second DEX register of the pair is skipped. `this` (instance
/// methods) is included first. Falls back to the raw `ins_size`
/// window when the proto does not account for it exactly.
fn parameter_registers(dex: &DexFile, method_idx: u32, code: &CodeItem) -> Vec<VmRegister> {
    let start = code.registers_size.saturating_sub(code.ins_size);
    let raw = || {
        (start..code.registers_size)
            .map(VmRegister)
            .collect::<Vec<_>>()
    };
    let Some(method) = dex.methods.get(method_idx as usize) else {
        return raw();
    };
    let Some(proto) = dex.protos.get(usize::from(method.proto_idx)) else {
        return raw();
    };
    let is_static = dex
        .encoded_method(method_idx)
        .is_some_and(|encoded| encoded.access_flags & ACC_STATIC != 0);
    let mut registers = Vec::new();
    let mut cursor = start;
    if !is_static {
        registers.push(VmRegister(cursor));
        cursor = cursor.saturating_add(1);
    }
    for parameter in &proto.parameters {
        registers.push(VmRegister(cursor));
        let wide = matches!(dex.type_descriptor(u32::from(*parameter)), Some("J" | "D"));
        cursor = cursor.saturating_add(if wide { 2 } else { 1 });
    }
    if cursor == code.registers_size {
        registers
    } else {
        raw()
    }
}

/// Compress a call argument register list: wide (`long`) arguments
/// occupy two DEX registers but one VM value. The receiver of a
/// non-static invoke is kept first. Unknown protos keep the raw
/// list (the host then sees exactly the DEX registers).
fn call_args(
    dex: &DexFile,
    instruction: &Instruction,
    registers: Vec<VmRegister>,
) -> Vec<VmRegister> {
    let Some((ReferenceKind::Method, method_idx)) = instruction.reference else {
        return registers;
    };
    let Some(method) = dex.methods.get(method_idx as usize) else {
        return registers;
    };
    let Some(proto) = dex.protos.get(usize::from(method.proto_idx)) else {
        return registers;
    };
    let is_static = matches!(instruction.opcode, 0x71 | 0x77);
    let expected_slots = usize::from(!is_static)
        + proto
            .parameters
            .iter()
            .map(|parameter| {
                usize::from(matches!(
                    dex.type_descriptor(u32::from(*parameter)),
                    Some("J" | "D")
                )) + 1
            })
            .sum::<usize>();
    if expected_slots != registers.len() {
        return registers;
    }
    let mut args = Vec::with_capacity(proto.parameters.len() + usize::from(!is_static));
    let mut cursor = 0_usize;
    if !is_static {
        args.push(registers[cursor]);
        cursor += 1;
    }
    for parameter in &proto.parameters {
        args.push(registers[cursor]);
        cursor += if matches!(dex.type_descriptor(u32::from(*parameter)), Some("J" | "D")) {
            2
        } else {
            1
        };
    }
    args
}

/// Keep every second register (wide element pairs in
/// `filled-new-array` of `[J`).
fn compress_wide_registers(registers: &[VmRegister]) -> Vec<VmRegister> {
    registers.iter().step_by(2).copied().collect()
}

/// Insert an in-place `IntToBool` conversion before every `Return`,
/// remapping jump targets and handler ranges. A branch to a return
/// lands on its conversion; handler ends move with their boundary.
fn convert_boolean_returns(
    instructions: &mut Vec<VmInstruction>,
    handlers: &mut [crate::ir::VmExceptionHandler],
) {
    let mut new_pc = Vec::with_capacity(instructions.len() + 1);
    let mut output = Vec::with_capacity(instructions.len() + 4);
    for instruction in instructions.iter() {
        new_pc.push(output.len());
        if let VmInstruction::Return { src } = instruction {
            output.push(VmInstruction::Convert {
                operation: ConvertOp::IntToBool,
                dst: *src,
                src: *src,
            });
        }
        output.push(instruction.clone());
    }
    new_pc.push(output.len());
    for instruction in &mut output {
        match instruction {
            VmInstruction::Jump { target } | VmInstruction::Branch { target, .. } => {
                if let Some(mapped) = new_pc.get(*target) {
                    *target = *mapped;
                }
            }
            _ => {}
        }
    }
    for handler in handlers.iter_mut() {
        if let Some(mapped) = new_pc.get(handler.start) {
            handler.start = *mapped;
        }
        if let Some(mapped) = new_pc.get(handler.end) {
            handler.end = *mapped;
        }
        if let Some(mapped) = new_pc.get(handler.target) {
            handler.target = *mapped;
        }
    }
    *instructions = output;
}
