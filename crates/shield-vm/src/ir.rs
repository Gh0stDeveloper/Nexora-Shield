use crate::constant_pool::ConstantPool;
use crate::error::{Result, VmError};
use crate::value::VmValue;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct VmRegister(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchCondition {
    Eq,
    Ne,
    Lt,
    Ge,
    Gt,
    Le,
    EqZero,
    NeZero,
    LtZero,
    GeZero,
    GtZero,
    LeZero,
}

/// 64-bit binary operation (`add-long` family, including shifts
/// whose amount register holds an `int`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LongOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Ushr,
}

/// 32-bit shift (`shl-int` / `shr-int` / `ushr-int`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShiftOp {
    Shl,
    Shr,
    Ushr,
}

/// Primitive conversion with no host involvement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConvertOp {
    LongToInt,
    IntToLong,
    IntToByte,
    IntToChar,
    IntToShort,
    IntToBool,
    BoolToInt,
}

/// `int` operation against an immediate (`add-int/lit8` family).
/// `Rsub` computes `constant - src` (DEX `rsub-int`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryConstOp {
    Add,
    Rsub,
    Mul,
    Div,
    Rem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Ushr,
}

/// Element kind of an array load/store, from the DEX `aget-*` /
/// `aput-*` opcode. `Object` covers reference and `String` arrays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArrayKind {
    Int,
    Long,
    Bool,
    Byte,
    Char,
    Short,
    Object,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmException {
    pub type_name: Option<String>,
    pub value: VmValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmExceptionHandler {
    pub start: usize,
    pub end: usize,
    pub target: usize,
    pub type_name: Option<String>,
    pub exception_register: Option<VmRegister>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum VmInstruction {
    Nop,
    LoadConst {
        dst: VmRegister,
        constant: u16,
    },
    Move {
        dst: VmRegister,
        src: VmRegister,
    },
    Add {
        dst: VmRegister,
        left: VmRegister,
        right: VmRegister,
    },
    Sub {
        dst: VmRegister,
        left: VmRegister,
        right: VmRegister,
    },
    Mul {
        dst: VmRegister,
        left: VmRegister,
        right: VmRegister,
    },
    Div {
        dst: VmRegister,
        left: VmRegister,
        right: VmRegister,
    },
    Rem {
        dst: VmRegister,
        left: VmRegister,
        right: VmRegister,
    },
    And {
        dst: VmRegister,
        left: VmRegister,
        right: VmRegister,
    },
    Or {
        dst: VmRegister,
        left: VmRegister,
        right: VmRegister,
    },
    Xor {
        dst: VmRegister,
        left: VmRegister,
        right: VmRegister,
    },
    Neg {
        dst: VmRegister,
        src: VmRegister,
    },
    Jump {
        target: usize,
    },
    Branch {
        condition: BranchCondition,
        left: VmRegister,
        right: Option<VmRegister>,
        target: usize,
    },
    LoadField {
        dst: VmRegister,
        object: Option<VmRegister>,
        field: u32,
    },
    StoreField {
        object: Option<VmRegister>,
        field: u32,
        src: VmRegister,
    },
    Call {
        dst: Option<VmRegister>,
        method: u32,
        args: Vec<VmRegister>,
    },
    BinaryConst {
        operation: BinaryConstOp,
        dst: VmRegister,
        src: VmRegister,
        constant: i32,
    },
    LongBinary {
        operation: LongOp,
        dst: VmRegister,
        left: VmRegister,
        right: VmRegister,
    },
    LongNeg {
        dst: VmRegister,
        src: VmRegister,
    },
    /// Bitwise not; polymorphic over `Int`, `Long` and `Bool`.
    Not {
        dst: VmRegister,
        src: VmRegister,
    },
    IntShift {
        operation: ShiftOp,
        dst: VmRegister,
        left: VmRegister,
        right: VmRegister,
    },
    Convert {
        operation: ConvertOp,
        dst: VmRegister,
        src: VmRegister,
    },
    /// `cmp-long`: writes -1/0/1 (`Int`) comparing two `Long`s.
    CompareLong {
        dst: VmRegister,
        left: VmRegister,
        right: VmRegister,
    },
    /// `new-instance`: host allocates; `type_const` indexes a
    /// `VmConstant::Type` descriptor in the constant pool.
    NewInstance {
        dst: VmRegister,
        type_const: u16,
    },
    /// `check-cast`: host verifies assignability, throwing
    /// `ClassCastException` through the handler machinery.
    CheckCast {
        src: VmRegister,
        type_const: u16,
    },
    /// `instance-of`: writes a `Bool`.
    InstanceOf {
        dst: VmRegister,
        src: VmRegister,
        type_const: u16,
    },
    /// `new-array`: host allocates `size` elements of the array
    /// type named by `type_const` (e.g. `[I`, `[Ljava/lang/String;`).
    NewArray {
        dst: VmRegister,
        size: VmRegister,
        type_const: u16,
    },
    /// `filled-new-array`: host allocates and fills from `args`
    /// (wide elements already compressed to one register each).
    FilledNewArray {
        dst: VmRegister,
        type_const: u16,
        args: Vec<VmRegister>,
    },
    ArrayLength {
        dst: VmRegister,
        array: VmRegister,
    },
    ArrayLoad {
        dst: VmRegister,
        array: VmRegister,
        index: VmRegister,
        kind: ArrayKind,
    },
    ArrayStore {
        array: VmRegister,
        index: VmRegister,
        src: VmRegister,
        kind: ArrayKind,
    },
    Throw {
        src: VmRegister,
    },
    Return {
        src: VmRegister,
    },
    ReturnVoid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmMethod {
    pub method_idx: u32,
    pub register_count: u16,
    pub parameter_registers: Vec<VmRegister>,
    pub instructions: Vec<VmInstruction>,
    pub constants: ConstantPool,
    pub handlers: Vec<VmExceptionHandler>,
}

impl VmMethod {
    pub fn validate(&self) -> Result<()> {
        for register in &self.parameter_registers {
            self.validate_register(*register)?;
        }

        for (pc, instruction) in self.instructions.iter().enumerate() {
            for register in instruction.registers() {
                self.validate_register(register)?;
            }

            match instruction {
                VmInstruction::LoadConst { constant, .. } => {
                    self.constants.get(*constant)?;
                }
                VmInstruction::NewInstance { type_const, .. }
                | VmInstruction::CheckCast { type_const, .. }
                | VmInstruction::InstanceOf { type_const, .. }
                | VmInstruction::NewArray { type_const, .. }
                | VmInstruction::FilledNewArray { type_const, .. } => {
                    self.constants.get(*type_const)?;
                }
                VmInstruction::Jump { target } | VmInstruction::Branch { target, .. }
                    if *target >= self.instructions.len() =>
                {
                    return Err(VmError::InvalidJump {
                        from: pc,
                        target: *target,
                    });
                }
                _ => {}
            }
        }

        for handler in &self.handlers {
            if handler.start > handler.end
                || handler.end > self.instructions.len()
                || handler.target >= self.instructions.len()
            {
                return Err(VmError::InvalidHandler {
                    target: handler.target,
                });
            }
            if let Some(register) = handler.exception_register {
                self.validate_register(register)?;
            }
        }

        Ok(())
    }

    fn validate_register(&self, register: VmRegister) -> Result<()> {
        if register.0 < self.register_count {
            Ok(())
        } else {
            Err(VmError::InvalidRegister(register.0))
        }
    }
}

impl VmInstruction {
    #[must_use]
    #[allow(clippy::match_same_arms)] // register shapes grouped by instruction family
    pub fn registers(&self) -> Vec<VmRegister> {
        match self {
            Self::Nop | Self::Jump { .. } | Self::ReturnVoid => Vec::new(),
            Self::LoadConst { dst, .. } => vec![*dst],
            Self::Move { dst, src } | Self::Neg { dst, src } => vec![*dst, *src],
            Self::Add { dst, left, right }
            | Self::Sub { dst, left, right }
            | Self::Mul { dst, left, right }
            | Self::Div { dst, left, right }
            | Self::Rem { dst, left, right }
            | Self::And { dst, left, right }
            | Self::Or { dst, left, right }
            | Self::Xor { dst, left, right } => vec![*dst, *left, *right],
            Self::Branch { left, right, .. } => {
                let mut registers = vec![*left];
                if let Some(right) = right {
                    registers.push(*right);
                }
                registers
            }
            Self::LoadField { dst, object, .. } => {
                let mut registers = vec![*dst];
                if let Some(object) = object {
                    registers.push(*object);
                }
                registers
            }
            Self::StoreField { object, src, .. } => {
                let mut registers = vec![*src];
                if let Some(object) = object {
                    registers.push(*object);
                }
                registers
            }
            Self::Call { dst, args, .. } => {
                let mut registers = args.clone();
                if let Some(dst) = dst {
                    registers.push(*dst);
                }
                registers
            }
            Self::BinaryConst { dst, src, .. } => vec![*dst, *src],
            Self::LongBinary {
                dst, left, right, ..
            }
            | Self::IntShift {
                dst, left, right, ..
            }
            | Self::CompareLong { dst, left, right } => vec![*dst, *left, *right],
            Self::LongNeg { dst, src }
            | Self::Not { dst, src }
            | Self::Convert { dst, src, .. }
            | Self::ArrayLength { dst, array: src } => vec![*dst, *src],
            Self::NewInstance { dst, .. } => vec![*dst],
            Self::CheckCast { src, .. } => vec![*src],
            Self::InstanceOf { dst, src, .. } => vec![*dst, *src],
            Self::NewArray { dst, size, .. } => vec![*dst, *size],
            Self::FilledNewArray { dst, args, .. } => {
                let mut registers = args.clone();
                registers.push(*dst);
                registers
            }
            Self::ArrayLoad {
                dst, array, index, ..
            } => vec![*dst, *array, *index],
            Self::ArrayStore {
                array, index, src, ..
            } => vec![*array, *index, *src],
            Self::Throw { src } | Self::Return { src } => vec![*src],
        }
    }
}
