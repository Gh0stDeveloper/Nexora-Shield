//! Option-B eligibility: what the VM layer can lower and execute, and what
//! it refuses.
//!
//! Eligibility is judged at two different layers, and the distinction
//! matters:
//!
//! | Layer | Rule | Where it lives |
//! |---|---|---|
//! | VM layer (`EligibilityAnalyzer` + `DexLowerer`) | Any method whose DEX
//! instructions lower to the VM IR: integer arithmetic, moves, constants,
//! strings, types, branches (forward *and* backward), calls, field
//! access, exceptions with handlers. | This crate |
//! | Native int-VM tier (`RuntimeImage::validate_int_method`,
//! `shield-native`) | The subset the native runtime actually executes
//! today without a host: pure integer ops, `Div`/`Rem`, forward and
//! backward branches (loops, step-limited), `Throw`, exception handlers,
//! integer constants only, no calls, no field access, no `long`/`float`/
//! `double` arithmetic. | `nexora-shield-native` |
//!
//! The O1 experimental recipe was narrower still: static methods only,
//! `allow_calls: false, allow_fields: false, allow_exceptions: false`,
//! at most 128 registers, literal-only string getters and pure-int VM
//! methods with forward branches only. That recipe is preserved verbatim
//! as [`EligibilityPolicy::o1_narrow`] so the old envelope stays testable.
//! Option B widens the VM layer to [`EligibilityPolicy::option_b`]:
//!
//! * **Eligible at the VM layer (option B):** static *and* instance
//!   methods (an instance method's `this` arrives as a `Ref` parameter;
//!   the host supplies the object); up to 256 registers and 8,192
//!   instructions; calls (dispatched to an explicit `VmHost`); field
//!   loads/stores (via `VmHost`); exceptions with typed and catch-all
//!   handlers; backward branches (loops), bounded at execution by the
//!   interpreter step limit; `Div`/`Rem` (division by zero dispatches to
//!   a handler or fails closed as `UnhandledException`).
//! * **Still not eligible anywhere:** wide (64-bit) values (`long`,
//!   `double`, `Wide` registers); `float` arithmetic (the interpreter
//!   has no float ops); `invoke-dynamic` / `invoke-polymorphic`;
//!   payload opcodes (`packed-switch`, `sparse-switch`, `fill-array-data`)
//!   as executable instructions; orphan `move-result` /
//!   `move-exception`; wide field access (`iget-wide` family);
//!   `move-result-wide`; methods without code; methods whose DEX fails
//!   IR construction or type analysis.
//! * **Eligible at the VM layer but NOT executable by the native int-VM
//!   tier:** methods with calls, field access, or non-integer values.
//!   They lower and execute correctly under an explicit host
//!   (`Interpreter::execute` with a `VmHost` implementation), but the
//!   native runtime's `execute_int_vm` refuses them — it runs with
//!   `NullHost`, so any host operation fails closed instead of silently
//!   producing a value. A future JNI stub that supplies a host could
//!   promote this tier; until then the refusal is the contract.
//!
//! The default policy (`Default`) is unchanged: 128 registers, 4,096
//! instructions, calls/fields/exceptions allowed. It is the historical
//! VM-layer default, not the O1 recipe and not the option-B preset.

use nexora_shield_dex::{DexFile, IrMethod, RegisterType, TypeAnalyzer};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibilityPolicy {
    pub max_registers: u16,
    pub max_instructions: usize,
    pub allow_calls: bool,
    pub allow_fields: bool,
    pub allow_exceptions: bool,
}

impl Default for EligibilityPolicy {
    fn default() -> Self {
        Self {
            max_registers: 128,
            max_instructions: 4_096,
            allow_calls: true,
            allow_fields: true,
            allow_exceptions: true,
        }
    }
}

impl EligibilityPolicy {
    /// The O1 experimental recipe, frozen for reference and tests:
    /// static-only callers used this policy with the runtime's own
    /// static-method gate on top. Pure integer methods, no calls, no
    /// fields, no exceptions, at most 128 registers. Anything outside
    /// it was refused even though the VM layer could have lowered it.
    #[must_use]
    pub const fn o1_narrow() -> Self {
        Self {
            max_registers: 128,
            max_instructions: 4_096,
            allow_calls: false,
            allow_fields: false,
            allow_exceptions: false,
        }
    }

    /// The option-B expanded preset: the full VM-layer envelope. Up to
    /// 256 registers and 8,192 instructions; calls, fields and
    /// exceptions allowed (they execute through an explicit `VmHost`).
    /// This is the policy new virtualization work should use. Note it
    /// widens *lowering* eligibility only: the native int-VM tier still
    /// refuses calls/fields/non-integer values at execution time.
    #[must_use]
    pub const fn option_b() -> Self {
        Self {
            max_registers: 256,
            max_instructions: 8_192,
            allow_calls: true,
            allow_fields: true,
            allow_exceptions: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum EligibilityReason {
    MissingCode,
    TooManyRegisters { observed: u16, maximum: u16 },
    TooManyInstructions { observed: usize, maximum: usize },
    UnsupportedOpcode { offset: u32, opcode: u8 },
    CallsDisabled,
    FieldsDisabled,
    ExceptionsDisabled,
    WideMoveResultUnsupported { offset: u32 },
    WideFieldUnsupported { offset: u32, opcode: u8 },
    OrphanMoveResult { offset: u32 },
    OrphanMoveException { offset: u32 },
    WideValueUnsupported { block_start: u32 },
    MalformedIr(String),
    TypeAnalysisFailed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EligibilityFeature {
    Calls,
    Fields,
    Exceptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibilityReport {
    pub method_idx: u32,
    pub eligible: bool,
    pub register_count: u16,
    pub instruction_count: usize,
    pub features: BTreeSet<EligibilityFeature>,
    pub reasons: Vec<EligibilityReason>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct EligibilityAnalyzer;

impl EligibilityAnalyzer {
    #[must_use]
    pub fn analyze(dex: &DexFile, method_idx: u32, policy: EligibilityPolicy) -> EligibilityReport {
        let Some(code) = dex.code_for_method(method_idx) else {
            return EligibilityReport {
                method_idx,
                eligible: false,
                register_count: 0,
                instruction_count: 0,
                features: BTreeSet::new(),
                reasons: vec![EligibilityReason::MissingCode],
            };
        };

        let executable = code
            .instructions
            .iter()
            .filter(|instruction| !instruction.is_payload())
            .collect::<Vec<_>>();
        let handler_targets = code
            .handlers
            .iter()
            .flat_map(|handler| {
                handler
                    .typed_handlers
                    .iter()
                    .map(|(_, target)| *target)
                    .chain(handler.catch_all_addr)
            })
            .collect::<BTreeSet<_>>();

        let mut reasons = Vec::new();
        let has_calls = executable
            .iter()
            .any(|instruction| is_call(instruction.opcode));
        let has_fields = executable
            .iter()
            .any(|instruction| is_field(instruction.opcode));
        let has_exceptions = !code.tries.is_empty();

        if code.registers_size > policy.max_registers {
            reasons.push(EligibilityReason::TooManyRegisters {
                observed: code.registers_size,
                maximum: policy.max_registers,
            });
        }
        if executable.len() > policy.max_instructions {
            reasons.push(EligibilityReason::TooManyInstructions {
                observed: executable.len(),
                maximum: policy.max_instructions,
            });
        }
        if has_calls && !policy.allow_calls {
            reasons.push(EligibilityReason::CallsDisabled);
        }
        if has_fields && !policy.allow_fields {
            reasons.push(EligibilityReason::FieldsDisabled);
        }
        if has_exceptions && !policy.allow_exceptions {
            reasons.push(EligibilityReason::ExceptionsDisabled);
        }

        for (index, instruction) in executable.iter().enumerate() {
            match instruction.opcode {
                0x0a | 0x0c
                    if index == 0 || !is_call(executable[index.saturating_sub(1)].opcode) =>
                {
                    reasons.push(EligibilityReason::OrphanMoveResult {
                        offset: instruction.offset,
                    });
                }
                0x0b => reasons.push(EligibilityReason::WideMoveResultUnsupported {
                    offset: instruction.offset,
                }),
                0x53 | 0x5a | 0x61 | 0x68 => {
                    reasons.push(EligibilityReason::WideFieldUnsupported {
                        offset: instruction.offset,
                        opcode: instruction.opcode,
                    });
                }
                0x0d if !handler_targets.contains(&instruction.offset) => {
                    reasons.push(EligibilityReason::OrphanMoveException {
                        offset: instruction.offset,
                    });
                }
                opcode if !is_supported_opcode(opcode) => {
                    reasons.push(EligibilityReason::UnsupportedOpcode {
                        offset: instruction.offset,
                        opcode,
                    });
                }
                _ => {}
            }
        }

        if let Err(error) = IrMethod::build(dex, method_idx) {
            reasons.push(EligibilityReason::MalformedIr(error.to_string()));
        }

        match TypeAnalyzer::analyze(dex, method_idx) {
            Ok(analysis) => {
                if let Some(block) = analysis.blocks.iter().find(|block| {
                    block
                        .entry
                        .iter()
                        .chain(block.exit.iter())
                        .any(|kind| *kind == RegisterType::Wide)
                }) {
                    reasons.push(EligibilityReason::WideValueUnsupported {
                        block_start: block.block_start,
                    });
                }
            }
            Err(error) => reasons.push(EligibilityReason::TypeAnalysisFailed(error.to_string())),
        }

        let mut features = BTreeSet::new();
        if has_calls {
            features.insert(EligibilityFeature::Calls);
        }
        if has_fields {
            features.insert(EligibilityFeature::Fields);
        }
        if has_exceptions {
            features.insert(EligibilityFeature::Exceptions);
        }

        EligibilityReport {
            method_idx,
            eligible: reasons.is_empty(),
            register_count: code.registers_size,
            instruction_count: executable.len(),
            features,
            reasons,
        }
    }
}

const fn is_call(opcode: u8) -> bool {
    matches!(opcode, 0x6e..=0x72 | 0x74..=0x78)
}

const fn is_field(opcode: u8) -> bool {
    matches!(opcode, 0x52..=0x6d)
}

#[must_use]
pub const fn is_supported_opcode(opcode: u8) -> bool {
    matches!(
        opcode,
        0x00
            | 0x01..=0x03
            | 0x07..=0x0a
            | 0x0c..=0x0f
            | 0x11..=0x15
            | 0x1a..=0x1c
            | 0x27..=0x2a
            | 0x32..=0x3d
            | 0x52..=0x72
            | 0x74..=0x78
            | 0x7b
            | 0x90..=0x97
            | 0xb0..=0xb7
    )
}
