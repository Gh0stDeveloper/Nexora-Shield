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
//! * **V1 expanded (this layer):** `boolean`/`long`/`String` values
//!   are first-class (`VmValue::Bool`/`Long`/`Text`); `long`
//!   arithmetic, shifts, `cmp-long`, wide moves/fields/results and
//!   wide parameter/argument compression; arrays
//!   (`new-array`/`filled-new-array`/`array-length`/`aget-*`/`aput-*`)
//!   and objects (`new-instance`/`check-cast`/`instance-of`) through
//!   the `VmHost` heap contract; calls, fields and typed/catch-all
//!   handlers as before; `int` literal ops (`add-int/lit8` family).
//!   Programs can ship as AEAD-encrypted bytecode
//!   (`EncryptedVmProgram`) instead of the plaintext stream.
//! * **Still not eligible anywhere:** `float`/`double` values or
//!   arithmetic (signature types `F`/`D` are refused; the interpreter
//!   has no float ops); `invoke-dynamic` / `invoke-polymorphic`;
//!   payload opcodes (`packed-switch`, `sparse-switch`, `fill-array-data`)
//!   as executable instructions; orphan `move-result` /
//!   `move-exception`; monitors; methods without code; methods whose
//!   DEX fails IR construction or type analysis.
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

use nexora_shield_dex::{DexFile, IrMethod, TypeAnalyzer};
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

    /// The V1-expanded preset: same envelope as option B (the
    /// expansion is in the value/instruction surface, not the size
    /// limits). This is the policy new virtualization work should
    /// use; execution needs a host for calls/fields/arrays/objects
    /// (`MemoryHost` in-crate, a JNI host on Android).
    #[must_use]
    pub const fn v1_expanded() -> Self {
        Self::option_b()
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
    TooManyRegisters {
        observed: u16,
        maximum: u16,
    },
    TooManyInstructions {
        observed: usize,
        maximum: usize,
    },
    UnsupportedOpcode {
        offset: u32,
        opcode: u8,
    },
    CallsDisabled,
    FieldsDisabled,
    ExceptionsDisabled,
    WideMoveResultUnsupported {
        offset: u32,
    },
    WideFieldUnsupported {
        offset: u32,
        opcode: u8,
    },
    OrphanMoveResult {
        offset: u32,
    },
    OrphanMoveException {
        offset: u32,
    },
    /// Retained for compatibility; `long` (wide) values are
    /// supported since V1 expanded, so this is no longer emitted.
    WideValueUnsupported {
        block_start: u32,
    },
    /// `float`/`double` in the method signature or a float/double
    /// array allocation: no float value type exists yet.
    FloatValueUnsupported,
    MalformedIr(String),
    TypeAnalysisFailed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EligibilityFeature {
    Calls,
    Fields,
    Exceptions,
    Arrays,
    Objects,
    LongValues,
    Strings,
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
        let has_arrays = executable
            .iter()
            .any(|instruction| matches!(instruction.opcode, 0x21 | 0x23..=0x25 | 0x44..=0x51));
        let has_objects = executable
            .iter()
            .any(|instruction| matches!(instruction.opcode, 0x1f | 0x20 | 0x22));
        let has_long = executable.iter().any(|instruction| {
            matches!(
                instruction.opcode,
                0x04..=0x06 | 0x0b | 0x10 | 0x16..=0x19 | 0x31 | 0x45 | 0x4c | 0x53 | 0x5a
                    | 0x61 | 0x68 | 0x7c | 0x7e | 0x81 | 0x9b..=0xa5 | 0xbb..=0xc5
            )
        });
        let has_strings = executable
            .iter()
            .any(|instruction| matches!(instruction.opcode, 0x1a | 0x1b));
        // float/double signature values have no VM representation.
        if let Some(method) = dex.methods.get(method_idx as usize) {
            if let Some(proto) = dex.protos.get(usize::from(method.proto_idx)) {
                let floaty = std::iter::once(proto.return_type_idx)
                    .chain(proto.parameters.iter().map(|index| u32::from(*index)))
                    .any(|index| matches!(dex.type_descriptor(index), Some("F" | "D")));
                if floaty {
                    reasons.push(EligibilityReason::FloatValueUnsupported);
                }
            }
        }
        // float/double array allocations likewise.
        for instruction in &executable {
            if matches!(instruction.opcode, 0x23..=0x25) {
                if let Some((_, type_index)) = instruction.reference {
                    if matches!(dex.type_descriptor(type_index), Some("[F" | "[D")) {
                        reasons.push(EligibilityReason::FloatValueUnsupported);
                    }
                }
            }
        }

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
        // Arrays/objects are host-boundary operations like fields:
        // a no-fields policy (the O1 narrow recipe) refuses them too.
        if (has_fields || has_arrays || has_objects) && !policy.allow_fields {
            reasons.push(EligibilityReason::FieldsDisabled);
        }
        if has_exceptions && !policy.allow_exceptions {
            reasons.push(EligibilityReason::ExceptionsDisabled);
        }

        for (index, instruction) in executable.iter().enumerate() {
            match instruction.opcode {
                0x0a | 0x0b
                    if index == 0 || !is_call(executable[index.saturating_sub(1)].opcode) =>
                {
                    reasons.push(EligibilityReason::OrphanMoveResult {
                        offset: instruction.offset,
                    });
                }
                0x0c if index == 0
                    || !(is_call(executable[index.saturating_sub(1)].opcode)
                        || matches!(executable[index.saturating_sub(1)].opcode, 0x24 | 0x25)) =>
                {
                    reasons.push(EligibilityReason::OrphanMoveResult {
                        offset: instruction.offset,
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

        // Wide (`long`) registers are supported since V1 expanded;
        // type analysis still gates malformed register use. Float
        // signatures were refused above, and float opcodes are not
        // in the supported set.
        if let Err(error) = TypeAnalyzer::analyze(dex, method_idx) {
            reasons.push(EligibilityReason::TypeAnalysisFailed(error.to_string()));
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
        if has_arrays {
            features.insert(EligibilityFeature::Arrays);
        }
        if has_objects {
            features.insert(EligibilityFeature::Objects);
        }
        if has_long {
            features.insert(EligibilityFeature::LongValues);
        }
        if has_strings {
            features.insert(EligibilityFeature::Strings);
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
            | 0x01..=0x11
            | 0x12..=0x1c
            | 0x1f..=0x25
            | 0x27..=0x2a
            | 0x31..=0x3d
            | 0x44..=0x51
            | 0x52..=0x72
            | 0x74..=0x78
            | 0x7b..=0x7e
            | 0x81
            | 0x8c..=0x8f
            | 0x90..=0xa5
            | 0xb0..=0xc5
            | 0xd0..=0xe2
    )
}
