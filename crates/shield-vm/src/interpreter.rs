use crate::constant_pool::VmConstant;
use crate::error::{Result, VmError};
use crate::host::{type_descriptor, VmHost};
use crate::ir::{
    BinaryConstOp, BranchCondition, ConvertOp, LongOp, ShiftOp, VmException, VmInstruction,
    VmMethod, VmRegister,
};
use crate::opcode::{OpcodeAllocation, OpcodeStream};
use crate::seal::{MetadataSealer, SealedMetadata};
use crate::value::VmValue;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionConfig {
    pub step_limit: u64,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            step_limit: 1_000_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionResult {
    pub value: VmValue,
    pub steps: u64,
}

/// A sealed program ready to execute. Option B: the seal is a keyless
/// integrity digest (`MetadataSealer`), so this carries no key material of
/// any kind. Verification happens in `execute_sealed` before execution.
pub struct SealedExecution<'a> {
    method: &'a VmMethod,
    stream: &'a OpcodeStream,
    allocation: &'a OpcodeAllocation,
    metadata: &'a SealedMetadata,
}

impl<'a> SealedExecution<'a> {
    #[must_use]
    pub const fn new(
        method: &'a VmMethod,
        stream: &'a OpcodeStream,
        allocation: &'a OpcodeAllocation,
        metadata: &'a SealedMetadata,
    ) -> Self {
        Self {
            method,
            stream,
            allocation,
            metadata,
        }
    }
}

impl fmt::Debug for SealedExecution<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedExecution")
            .field("method_idx", &self.method.method_idx)
            .field("stream_len", &self.stream.bytes.len())
            .field("allocation_build_id", &self.allocation.build_id())
            .field("metadata_payload_len", &self.metadata.payload.len())
            .finish()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Interpreter;

impl Interpreter {
    pub fn execute<H: VmHost>(
        method: &VmMethod,
        args: &[VmValue],
        host: &mut H,
        config: ExecutionConfig,
    ) -> Result<ExecutionResult> {
        method.validate()?;
        if args.len() != method.parameter_registers.len() {
            return Err(VmError::ArgumentCount {
                expected: method.parameter_registers.len(),
                actual: args.len(),
            });
        }

        let mut registers = vec![VmValue::Uninitialized; usize::from(method.register_count)];
        for (register, value) in method.parameter_registers.iter().zip(args.iter()) {
            registers[usize::from(register.0)] = value.clone();
        }

        let mut pc = 0_usize;
        let mut steps = 0_u64;

        while pc < method.instructions.len() {
            if steps >= config.step_limit {
                return Err(VmError::StepLimitExceeded {
                    limit: config.step_limit,
                });
            }
            steps = steps.saturating_add(1);

            match &method.instructions[pc] {
                VmInstruction::Nop => pc += 1,
                VmInstruction::LoadConst { dst, constant } => {
                    registers[usize::from(dst.0)] =
                        constant_value(method.constants.get(*constant)?, *constant);
                    pc += 1;
                }
                VmInstruction::Move { dst, src } => {
                    registers[usize::from(dst.0)] = registers[usize::from(src.0)].clone();
                    pc += 1;
                }
                VmInstruction::Add { dst, left, right } => {
                    binary_int(&mut registers, *dst, *left, *right, i32::wrapping_add)?;
                    pc += 1;
                }
                VmInstruction::Sub { dst, left, right } => {
                    binary_int(&mut registers, *dst, *left, *right, i32::wrapping_sub)?;
                    pc += 1;
                }
                VmInstruction::Mul { dst, left, right } => {
                    binary_int(&mut registers, *dst, *left, *right, i32::wrapping_mul)?;
                    pc += 1;
                }
                VmInstruction::Div { dst, left, right } => {
                    let left_value = registers[usize::from(left.0)].as_int()?;
                    let right_value = registers[usize::from(right.0)].as_int()?;
                    if right_value == 0 {
                        let exception = host
                            .create_exception("Ljava/lang/ArithmeticException;", &method.constants);
                        pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                    } else {
                        let value = if left_value == i32::MIN && right_value == -1 {
                            i32::MIN
                        } else {
                            left_value / right_value
                        };
                        registers[usize::from(dst.0)] = VmValue::Int(value);
                        pc += 1;
                    }
                }
                VmInstruction::Rem { dst, left, right } => {
                    let left_value = registers[usize::from(left.0)].as_int()?;
                    let right_value = registers[usize::from(right.0)].as_int()?;
                    if right_value == 0 {
                        let exception = host
                            .create_exception("Ljava/lang/ArithmeticException;", &method.constants);
                        pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                    } else {
                        let value = if left_value == i32::MIN && right_value == -1 {
                            0
                        } else {
                            left_value % right_value
                        };
                        registers[usize::from(dst.0)] = VmValue::Int(value);
                        pc += 1;
                    }
                }
                VmInstruction::And { dst, left, right } => {
                    binary_logic(&mut registers, *dst, *left, *right, LogicOp::And)?;
                    pc += 1;
                }
                VmInstruction::Or { dst, left, right } => {
                    binary_logic(&mut registers, *dst, *left, *right, LogicOp::Or)?;
                    pc += 1;
                }
                VmInstruction::Xor { dst, left, right } => {
                    binary_logic(&mut registers, *dst, *left, *right, LogicOp::Xor)?;
                    pc += 1;
                }
                VmInstruction::Neg { dst, src } => {
                    let value = registers[usize::from(src.0)].as_int()?;
                    registers[usize::from(dst.0)] = VmValue::Int(value.wrapping_neg());
                    pc += 1;
                }
                VmInstruction::Jump { target } => pc = *target,
                VmInstruction::Branch {
                    condition,
                    left,
                    right,
                    target,
                } => {
                    if branch_matches(
                        *condition,
                        &registers[usize::from(left.0)],
                        right.map(|register| &registers[usize::from(register.0)]),
                    )? {
                        pc = *target;
                    } else {
                        pc += 1;
                    }
                }
                VmInstruction::LoadField { dst, object, field } => {
                    let object_value = object.map(|register| &registers[usize::from(register.0)]);
                    match host.load_field(object_value, *field, &method.constants) {
                        Ok(value) => {
                            registers[usize::from(dst.0)] = value;
                            pc += 1;
                        }
                        Err(exception) => {
                            pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                        }
                    }
                }
                VmInstruction::StoreField { object, field, src } => {
                    let object_value = object.map(|register| &registers[usize::from(register.0)]);
                    let value = &registers[usize::from(src.0)];
                    match host.store_field(object_value, *field, value, &method.constants) {
                        Ok(()) => pc += 1,
                        Err(exception) => {
                            pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                        }
                    }
                }
                VmInstruction::Call {
                    dst,
                    method: call,
                    args,
                } => {
                    let values = args
                        .iter()
                        .map(|register| registers[usize::from(register.0)].clone())
                        .collect::<Vec<_>>();
                    match host.call(*call, &values, &method.constants) {
                        Ok(value) => {
                            if let Some(dst) = dst {
                                registers[usize::from(dst.0)] = value;
                            }
                            pc += 1;
                        }
                        Err(exception) => {
                            pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                        }
                    }
                }
                VmInstruction::BinaryConst {
                    operation: op,
                    dst,
                    src,
                    constant,
                } => {
                    let value = registers[usize::from(src.0)].as_int()?;
                    let constant = *constant;
                    if matches!(op, BinaryConstOp::Div | BinaryConstOp::Rem) && constant == 0 {
                        let exception = host
                            .create_exception("Ljava/lang/ArithmeticException;", &method.constants);
                        pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                    } else {
                        registers[usize::from(dst.0)] = VmValue::Int(match op {
                            BinaryConstOp::Add => value.wrapping_add(constant),
                            BinaryConstOp::Rsub => constant.wrapping_sub(value),
                            BinaryConstOp::Mul => value.wrapping_mul(constant),
                            BinaryConstOp::Div => {
                                if value == i32::MIN && constant == -1 {
                                    i32::MIN
                                } else {
                                    value / constant
                                }
                            }
                            BinaryConstOp::Rem => {
                                if value == i32::MIN && constant == -1 {
                                    0
                                } else {
                                    value % constant
                                }
                            }
                            BinaryConstOp::And => value & constant,
                            BinaryConstOp::Or => value | constant,
                            BinaryConstOp::Xor => value ^ constant,
                            BinaryConstOp::Shl => value << (constant & 31),
                            BinaryConstOp::Shr => value >> (constant & 31),
                            BinaryConstOp::Ushr => i32::from_le_bytes(
                                (value.cast_unsigned() >> (constant & 31)).to_le_bytes(),
                            ),
                        });
                        pc += 1;
                    }
                }
                VmInstruction::LongBinary {
                    operation: op,
                    dst,
                    left,
                    right,
                } => {
                    match long_binary(
                        &registers[usize::from(left.0)],
                        &registers[usize::from(right.0)],
                        *op,
                    ) {
                        Ok(value) => {
                            registers[usize::from(dst.0)] = VmValue::Long(value);
                            pc += 1;
                        }
                        Err(LongError::DivisionByZero) => {
                            let exception = host.create_exception(
                                "Ljava/lang/ArithmeticException;",
                                &method.constants,
                            );
                            pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                        }
                        Err(LongError::Type(error)) => return Err(error),
                    }
                }
                VmInstruction::LongNeg { dst, src } => {
                    let value = registers[usize::from(src.0)].as_long()?;
                    registers[usize::from(dst.0)] = VmValue::Long(value.wrapping_neg());
                    pc += 1;
                }
                VmInstruction::Not { dst, src } => {
                    registers[usize::from(dst.0)] = match &registers[usize::from(src.0)] {
                        VmValue::Int(value) => VmValue::Int(!value),
                        VmValue::Long(value) => VmValue::Long(!value),
                        VmValue::Bool(value) => VmValue::Bool(!value),
                        _ => return Err(VmError::InvalidValueType("int/long/boolean")),
                    };
                    pc += 1;
                }
                VmInstruction::IntShift {
                    operation: op,
                    dst,
                    left,
                    right,
                } => {
                    let value = registers[usize::from(left.0)].as_int()?;
                    let amount = registers[usize::from(right.0)].as_int()? & 31;
                    let shifted = match op {
                        ShiftOp::Shl => value << amount,
                        ShiftOp::Shr => value >> amount,
                        ShiftOp::Ushr => {
                            i32::from_le_bytes((value.cast_unsigned() >> amount).to_le_bytes())
                        }
                    };
                    registers[usize::from(dst.0)] = VmValue::Int(shifted);
                    pc += 1;
                }
                VmInstruction::Convert {
                    operation: op,
                    dst,
                    src,
                } => {
                    registers[usize::from(dst.0)] = convert(&registers[usize::from(src.0)], *op)?;
                    pc += 1;
                }
                VmInstruction::CompareLong { dst, left, right } => {
                    let left_value = registers[usize::from(left.0)].as_long()?;
                    let right_value = registers[usize::from(right.0)].as_long()?;
                    registers[usize::from(dst.0)] =
                        VmValue::Int(match left_value.cmp(&right_value) {
                            std::cmp::Ordering::Less => -1,
                            std::cmp::Ordering::Equal => 0,
                            std::cmp::Ordering::Greater => 1,
                        });
                    pc += 1;
                }
                VmInstruction::NewInstance { dst, type_const } => {
                    let outcome = type_descriptor(&method.constants, *type_const)
                        .and_then(|name| host.new_instance(name, &method.constants));
                    match outcome {
                        Ok(value) => {
                            registers[usize::from(dst.0)] = value;
                            pc += 1;
                        }
                        Err(exception) => {
                            pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                        }
                    }
                }
                VmInstruction::CheckCast { src, type_const } => {
                    let value = registers[usize::from(src.0)].clone();
                    let outcome = type_descriptor(&method.constants, *type_const)
                        .and_then(|name| host.check_cast(&value, name, &method.constants));
                    match outcome {
                        Ok(()) => pc += 1,
                        Err(exception) => {
                            pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                        }
                    }
                }
                VmInstruction::InstanceOf {
                    dst,
                    src,
                    type_const,
                } => {
                    let value = registers[usize::from(src.0)].clone();
                    let outcome = type_descriptor(&method.constants, *type_const)
                        .and_then(|name| host.instance_of(&value, name, &method.constants));
                    match outcome {
                        Ok(result) => {
                            registers[usize::from(dst.0)] = VmValue::Bool(result);
                            pc += 1;
                        }
                        Err(exception) => {
                            pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                        }
                    }
                }
                VmInstruction::NewArray {
                    dst,
                    size,
                    type_const,
                } => {
                    let size_value = registers[usize::from(size.0)].as_int()?;
                    let outcome = type_descriptor(&method.constants, *type_const)
                        .and_then(|name| host.new_array(name, size_value, &method.constants));
                    match outcome {
                        Ok(value) => {
                            registers[usize::from(dst.0)] = value;
                            pc += 1;
                        }
                        Err(exception) => {
                            pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                        }
                    }
                }
                VmInstruction::FilledNewArray {
                    dst,
                    type_const,
                    args,
                } => {
                    let elements = args
                        .iter()
                        .map(|register| registers[usize::from(register.0)].clone())
                        .collect::<Vec<_>>();
                    let outcome = type_descriptor(&method.constants, *type_const)
                        .and_then(|name| host.filled_new_array(name, &elements, &method.constants));
                    match outcome {
                        Ok(value) => {
                            registers[usize::from(dst.0)] = value;
                            pc += 1;
                        }
                        Err(exception) => {
                            pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                        }
                    }
                }
                VmInstruction::ArrayLength { dst, array } => {
                    let value = registers[usize::from(array.0)].clone();
                    match host.array_length(&value, &method.constants) {
                        Ok(length) => {
                            registers[usize::from(dst.0)] = VmValue::Int(length);
                            pc += 1;
                        }
                        Err(exception) => {
                            pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                        }
                    }
                }
                VmInstruction::ArrayLoad {
                    dst,
                    array,
                    index,
                    kind,
                } => {
                    let array_value = registers[usize::from(array.0)].clone();
                    let index_value = registers[usize::from(index.0)].as_int()?;
                    match host.array_load(&array_value, index_value, *kind, &method.constants) {
                        Ok(value) => {
                            registers[usize::from(dst.0)] = value;
                            pc += 1;
                        }
                        Err(exception) => {
                            pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                        }
                    }
                }
                VmInstruction::ArrayStore {
                    array,
                    index,
                    src,
                    kind,
                } => {
                    let array_value = registers[usize::from(array.0)].clone();
                    let index_value = registers[usize::from(index.0)].as_int()?;
                    let value = registers[usize::from(src.0)].clone();
                    match host.array_store(
                        &array_value,
                        index_value,
                        &value,
                        *kind,
                        &method.constants,
                    ) {
                        Ok(()) => pc += 1,
                        Err(exception) => {
                            pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                        }
                    }
                }
                VmInstruction::Throw { src } => {
                    let value = registers[usize::from(src.0)].clone();
                    let exception = VmException {
                        type_name: host.exception_type(&value, &method.constants),
                        value,
                    };
                    pc = dispatch_exception(method, &mut registers, pc, exception, host)?;
                }
                VmInstruction::Return { src } => {
                    return Ok(ExecutionResult {
                        value: registers[usize::from(src.0)].clone(),
                        steps,
                    });
                }
                VmInstruction::ReturnVoid => {
                    return Ok(ExecutionResult {
                        value: VmValue::Void,
                        steps,
                    });
                }
            }
        }

        Err(VmError::MissingReturn)
    }

    /// Execute a program from its plaintext bytecode stream. This is the
    /// option-B entry point: the stream is the ISA encoding in the clear
    /// (no decryption step exists anywhere); the interpreter decodes it
    /// with the per-build opcode allocation and executes it directly.
    /// Corrupt or truncated streams are rejected by the decoder before
    /// any instruction runs (fail-closed).
    pub fn execute_stream<H: VmHost>(
        method: &VmMethod,
        stream: &OpcodeStream,
        allocation: &OpcodeAllocation,
        args: &[VmValue],
        host: &mut H,
        config: ExecutionConfig,
    ) -> Result<ExecutionResult> {
        let mut decoded = method.clone();
        decoded.instructions = stream.decode(allocation)?;
        Self::execute(&decoded, args, host, config)
    }

    /// Verify the keyless integrity seal, then execute the plaintext
    /// bytecode stream. No key is consulted: verification is a SHA-256
    /// digest check plus bytecode/allocation binding (see `seal`).
    pub fn execute_sealed<H: VmHost>(
        program: &SealedExecution<'_>,
        args: &[VmValue],
        host: &mut H,
        config: ExecutionConfig,
    ) -> Result<ExecutionResult> {
        MetadataSealer::verify_executable(
            program.metadata,
            program.method,
            program.stream,
            program.allocation,
        )?;
        Self::execute_stream(
            program.method,
            program.stream,
            program.allocation,
            args,
            host,
            config,
        )
    }
}

fn constant_value(constant: &VmConstant, index: u16) -> VmValue {
    match constant {
        VmConstant::Int(value) => VmValue::Int(*value),
        VmConstant::Bool(value) => VmValue::Bool(*value),
        VmConstant::Long(value) => VmValue::Long(*value),
        VmConstant::String(value) => VmValue::Text(value.clone()),
        VmConstant::Type(_) => VmValue::Const(index),
    }
}

#[derive(Debug, Clone, Copy)]
enum LogicOp {
    And,
    Or,
    Xor,
}

/// `and`/`or`/`xor` are polymorphic: Dalvik uses the same opcodes
/// for `int`, `long` (via the long forms, handled separately) and
/// `boolean`. Both operands must share a type; `Bool` with `Int`
/// promotes to `Int` (the int-register representation).
fn binary_logic(
    registers: &mut [VmValue],
    dst: VmRegister,
    left: VmRegister,
    right: VmRegister,
    op: LogicOp,
) -> Result<()> {
    let left_value = registers[usize::from(left.0)].clone();
    let right_value = registers[usize::from(right.0)].clone();
    let result = match (&left_value, &right_value) {
        (VmValue::Bool(a), VmValue::Bool(b)) => VmValue::Bool(match op {
            LogicOp::And => *a && *b,
            LogicOp::Or => *a || *b,
            LogicOp::Xor => *a ^ *b,
        }),
        (VmValue::Long(a), VmValue::Long(b)) => VmValue::Long(match op {
            LogicOp::And => a & b,
            LogicOp::Or => a | b,
            LogicOp::Xor => a ^ b,
        }),
        _ => {
            let a = left_value.as_int()?;
            let b = right_value.as_int()?;
            VmValue::Int(match op {
                LogicOp::And => a & b,
                LogicOp::Or => a | b,
                LogicOp::Xor => a ^ b,
            })
        }
    };
    registers[usize::from(dst.0)] = result;
    Ok(())
}

enum LongError {
    DivisionByZero,
    Type(VmError),
}

fn long_binary(left: &VmValue, right: &VmValue, op: LongOp) -> std::result::Result<i64, LongError> {
    let a = left.as_long().map_err(LongError::Type)?;
    // Shift amounts are `int` registers in Dalvik.
    if matches!(op, LongOp::Shl | LongOp::Shr | LongOp::Ushr) {
        let amount = right.as_int().map_err(LongError::Type)? & 63;
        return Ok(match op {
            LongOp::Shl => a << amount,
            LongOp::Shr => a >> amount,
            _ => i64::from_le_bytes((a.cast_unsigned() >> amount).to_le_bytes()),
        });
    }
    let b = right.as_long().map_err(LongError::Type)?;
    Ok(match op {
        LongOp::Add => a.wrapping_add(b),
        LongOp::Sub => a.wrapping_sub(b),
        LongOp::Mul => a.wrapping_mul(b),
        LongOp::Div => {
            if b == 0 {
                return Err(LongError::DivisionByZero);
            }
            if a == i64::MIN && b == -1 {
                i64::MIN
            } else {
                a / b
            }
        }
        LongOp::Rem => {
            if b == 0 {
                return Err(LongError::DivisionByZero);
            }
            if a == i64::MIN && b == -1 {
                0
            } else {
                a % b
            }
        }
        LongOp::And => a & b,
        LongOp::Or => a | b,
        LongOp::Xor => a ^ b,
        LongOp::Shl | LongOp::Shr | LongOp::Ushr => unreachable_shift(),
    })
}

const fn unreachable_shift() -> i64 {
    // Shifts return early above; this arm is unreachable by
    // construction and yields a defined value instead of panicking.
    0
}

/// Dalvik conversions truncate; the casts are the semantics.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn convert(value: &VmValue, op: ConvertOp) -> Result<VmValue> {
    Ok(match op {
        ConvertOp::LongToInt => VmValue::Int(value.as_long()? as i32),
        ConvertOp::IntToLong => VmValue::Long(i64::from(value.as_int()?)),
        ConvertOp::IntToByte => VmValue::Int(i32::from(value.as_int()? as i8)),
        ConvertOp::IntToChar => VmValue::Int(i32::from(value.as_int()? as u16)),
        ConvertOp::IntToShort => VmValue::Int(i32::from(value.as_int()? as i16)),
        ConvertOp::IntToBool => VmValue::Bool(value.as_bool()?),
        ConvertOp::BoolToInt => VmValue::Int(i32::from(value.as_bool()?)),
    })
}

fn binary_int(
    registers: &mut [VmValue],
    dst: VmRegister,
    left: VmRegister,
    right: VmRegister,
    operation: fn(i32, i32) -> i32,
) -> Result<()> {
    let left = registers[usize::from(left.0)].as_int()?;
    let right = registers[usize::from(right.0)].as_int()?;
    registers[usize::from(dst.0)] = VmValue::Int(operation(left, right));
    Ok(())
}

fn branch_matches(
    condition: BranchCondition,
    left: &VmValue,
    right: Option<&VmValue>,
) -> Result<bool> {
    match condition {
        BranchCondition::Eq => Ok(left == required_right(right)?),
        BranchCondition::Ne => Ok(left != required_right(right)?),
        BranchCondition::Lt => Ok(ordered(left, required_right(right)?)? < 0),
        BranchCondition::Ge => Ok(ordered(left, required_right(right)?)? >= 0),
        BranchCondition::Gt => Ok(ordered(left, required_right(right)?)? > 0),
        BranchCondition::Le => Ok(ordered(left, required_right(right)?)? <= 0),
        BranchCondition::EqZero => Ok(sign(left)? == 0),
        BranchCondition::NeZero => Ok(sign(left)? != 0),
        BranchCondition::LtZero => Ok(sign(left)? < 0),
        BranchCondition::GeZero => Ok(sign(left)? >= 0),
        BranchCondition::GtZero => Ok(sign(left)? > 0),
        BranchCondition::LeZero => Ok(sign(left)? <= 0),
    }
}

/// Sign of a value for `if-*z`: `int`/`boolean`/`long` by value,
/// `null` is zero, any other reference is non-zero (Dalvik
/// `if-eqz` on a reference is the null test).
fn sign(value: &VmValue) -> Result<i32> {
    Ok(match value {
        VmValue::Int(v) => v.signum(),
        VmValue::Bool(v) => i32::from(*v),
        VmValue::Long(v) => v.signum() as i32,
        VmValue::Null => 0,
        VmValue::Ref(_) | VmValue::Text(_) | VmValue::Const(_) => 1,
        VmValue::Void | VmValue::Uninitialized => {
            return Err(VmError::InvalidValueType("branch operand"));
        }
    })
}

fn ordered(left: &VmValue, right: &VmValue) -> Result<i32> {
    if let (VmValue::Long(a), VmValue::Long(b)) = (left, right) {
        return Ok(match a.cmp(b) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        });
    }
    Ok(left.as_int()?.cmp(&right.as_int()?) as i32)
}

fn required_right(right: Option<&VmValue>) -> Result<&VmValue> {
    right.ok_or(VmError::InvalidValueType("branch right operand"))
}

fn dispatch_exception<H: VmHost>(
    method: &VmMethod,
    registers: &mut [VmValue],
    pc: usize,
    exception: VmException,
    host: &H,
) -> Result<usize> {
    for handler in &method.handlers {
        if pc < handler.start || pc >= handler.end {
            continue;
        }
        if let Some(expected) = handler.type_name.as_deref() {
            if !host.exception_matches(expected, exception.type_name.as_deref(), &method.constants)
            {
                continue;
            }
        }

        if let Some(register) = handler.exception_register {
            registers[usize::from(register.0)] = exception.value;
        }
        return Ok(handler.target);
    }

    Err(VmError::UnhandledException {
        type_name: exception.type_name,
    })
}
