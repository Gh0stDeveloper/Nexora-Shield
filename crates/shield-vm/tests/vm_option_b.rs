//! Option-B VM tests: plaintext ISA bytecode, keyless integrity, expanded
//! eligibility, and fail-closed rejection of corrupt programs.
//!
//! Nothing in this file uses a key, a seed secret, or any decryption step:
//! the bytecode is encoded in the clear with a per-build opcode allocation
//! and executed directly by the interpreter.

mod common;

use common::{add_dex, orphan_move_result_dex, unsupported_dex};
use nexora_shield_vm::{
    BranchCondition, ConstantPool, DexLowerer, EligibilityAnalyzer, EligibilityPolicy,
    ExecutionConfig, Interpreter, MetadataSealer, NullHost, OpcodeAllocation, OpcodeStream,
    SealedExecution, VmConstant, VmError, VmInstruction, VmMethod, VmRegister, VmValue,
};

/// Sum 1..=n with a backward-branch loop:
///   acc = 0; i = 1; while i <= n { acc += i; i += 1; } return acc.
fn loop_sum_method() -> Result<VmMethod, Box<dyn std::error::Error>> {
    let mut constants = ConstantPool::default();
    let zero = constants.intern(VmConstant::Int(0))?;
    let one = constants.intern(VmConstant::Int(1))?;
    Ok(VmMethod {
        method_idx: 100,
        register_count: 4,
        parameter_registers: vec![VmRegister(0)],
        instructions: vec![
            VmInstruction::LoadConst {
                dst: VmRegister(1),
                constant: zero,
            },
            VmInstruction::LoadConst {
                dst: VmRegister(2),
                constant: one,
            },
            VmInstruction::LoadConst {
                dst: VmRegister(3),
                constant: one,
            },
            VmInstruction::Branch {
                condition: BranchCondition::Gt,
                left: VmRegister(2),
                right: Some(VmRegister(0)),
                target: 7,
            },
            VmInstruction::Add {
                dst: VmRegister(1),
                left: VmRegister(1),
                right: VmRegister(2),
            },
            VmInstruction::Add {
                dst: VmRegister(2),
                left: VmRegister(2),
                right: VmRegister(3),
            },
            VmInstruction::Jump { target: 3 },
            VmInstruction::Return { src: VmRegister(1) },
        ],
        constants,
        handlers: Vec::new(),
    })
}

#[test]
fn plaintext_bytecode_executes_with_correct_result() -> Result<(), Box<dyn std::error::Error>> {
    let method = loop_sum_method()?;
    // No seed, no key: the allocation derives from the build id alone.
    let allocation = OpcodeAllocation::derive_public("option-b-loop")?;
    let stream = OpcodeStream::encode(&method.instructions, &allocation)?;
    // The stream is the encoding in the clear: decoding it with the same
    // allocation reproduces the program exactly, with no decryption step.
    assert_eq!(stream.decode(&allocation)?, method.instructions);

    let mut host = NullHost;
    for (n, expected) in [(0, 0), (1, 1), (5, 15), (10, 55), (100, 5_050)] {
        let result = Interpreter::execute_stream(
            &method,
            &stream,
            &allocation,
            &[VmValue::Int(n)],
            &mut host,
            ExecutionConfig::default(),
        )?;
        assert_eq!(result.value, VmValue::Int(expected));
    }
    Ok(())
}

#[test]
fn public_opcode_allocation_varies_per_build_without_seed() -> Result<(), Box<dyn std::error::Error>>
{
    let method = loop_sum_method()?;
    let first = OpcodeAllocation::derive_public("option-b-build-a")?;
    let second = OpcodeAllocation::derive_public("option-b-build-b")?;
    assert_ne!(first.fingerprint(), second.fingerprint());
    assert_eq!(first, OpcodeAllocation::derive_public("option-b-build-a")?);
    let first_stream = OpcodeStream::encode(&method.instructions, &first)?;
    let second_stream = OpcodeStream::encode(&method.instructions, &second)?;
    assert_ne!(first_stream, second_stream);
    // Same semantics under both maps.
    let mut host = NullHost;
    for allocation in [&first, &second] {
        let stream = OpcodeStream::encode(&method.instructions, allocation)?;
        let result = Interpreter::execute_stream(
            &method,
            &stream,
            allocation,
            &[VmValue::Int(7)],
            &mut host,
            ExecutionConfig::default(),
        )?;
        assert_eq!(result.value, VmValue::Int(28));
    }
    Ok(())
}

#[test]
fn keyless_seal_binds_metadata_to_plaintext_bytecode() -> Result<(), Box<dyn std::error::Error>> {
    let method = DexLowerer::lower(&add_dex(), 0, EligibilityPolicy::option_b())?;
    let allocation = OpcodeAllocation::derive_public("option-b-seal")?;
    let stream = OpcodeStream::encode(&method.instructions, &allocation)?;
    let metadata = nexora_shield_vm::VmMetadata::from_method(&method, &allocation)?;
    // Sealing takes no key: the integrity digest is computable by anyone.
    let sealed = MetadataSealer::seal(&metadata)?;
    assert_eq!(
        MetadataSealer::verify_program(&sealed, &stream, &allocation)?,
        metadata
    );
    let protected = SealedExecution::new(&method, &stream, &allocation, &sealed);
    let mut host = NullHost;
    let result = Interpreter::execute_sealed(
        &protected,
        &[VmValue::Int(40), VmValue::Int(2)],
        &mut host,
        ExecutionConfig::default(),
    )?;
    assert_eq!(result.value, VmValue::Int(42));

    // The sealed payload is JSON metadata, not ciphertext: it names the
    // method and carries digests, and contains no key-share material.
    let payload = String::from_utf8(sealed.payload.clone())?;
    assert!(payload.contains("method_idx"));
    assert!(!payload.contains("key_share"));
    assert!(!payload.contains("ciphertext"));
    Ok(())
}

#[test]
fn eligibility_option_b_widens_beyond_o1_narrow() {
    // The presets document the two envelopes.
    let narrow = EligibilityPolicy::o1_narrow();
    assert_eq!(narrow.max_registers, 128);
    assert_eq!(narrow.max_instructions, 4_096);
    assert!(!narrow.allow_calls && !narrow.allow_fields && !narrow.allow_exceptions);
    let expanded = EligibilityPolicy::option_b();
    assert_eq!(expanded.max_registers, 256);
    assert_eq!(expanded.max_instructions, 8_192);
    assert!(expanded.allow_calls && expanded.allow_fields && expanded.allow_exceptions);

    // A pure integer method is eligible under every policy, including the
    // old narrow recipe: the expansion adds methods, it removes none.
    let dex = add_dex();
    for policy in [
        EligibilityPolicy::default(),
        EligibilityPolicy::o1_narrow(),
        EligibilityPolicy::option_b(),
    ] {
        assert!(EligibilityAnalyzer::analyze(&dex, 0, policy).eligible);
    }

    // The expansion does not make the ineligible eligible: unsupported
    // opcodes and orphan move-result are still refused under option B.
    let unsupported =
        EligibilityAnalyzer::analyze(&unsupported_dex(), 0, EligibilityPolicy::option_b());
    assert!(!unsupported.eligible);
    assert!(unsupported.reasons.iter().any(|reason| matches!(
        reason,
        nexora_shield_vm::EligibilityReason::UnsupportedOpcode { .. }
    )));
    let orphan =
        EligibilityAnalyzer::analyze(&orphan_move_result_dex(), 0, EligibilityPolicy::option_b());
    assert!(!orphan.eligible);
    assert!(orphan.reasons.iter().any(|reason| matches!(
        reason,
        nexora_shield_vm::EligibilityReason::OrphanMoveResult { .. }
    )));
}

#[test]
fn interpreter_rejects_corrupt_bytecode_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let method = loop_sum_method()?;
    let allocation = OpcodeAllocation::derive_public("option-b-corrupt")?;
    let stream = OpcodeStream::encode(&method.instructions, &allocation)?;
    let mut host = NullHost;

    // Truncated stream: the decoder hits the end mid-instruction.
    let mut truncated = stream.clone();
    truncated.bytes.pop();
    assert!(truncated.decode(&allocation).is_err());
    assert!(Interpreter::execute_stream(
        &method,
        &truncated,
        &allocation,
        &[VmValue::Int(5)],
        &mut host,
        ExecutionConfig::default(),
    )
    .is_err());

    // Unmapped opcode byte: 0 is never assigned by any allocation.
    let unknown = OpcodeStream { bytes: vec![0] };
    assert_eq!(unknown.decode(&allocation), Err(VmError::InvalidOpcode(0)));

    // Stream encoded under one build's map does not decode under another's.
    let other = OpcodeAllocation::derive_public("option-b-other-build")?;
    assert!(stream.decode(&other).is_err());

    // A jump outside the program is rejected by validation, before any
    // instruction runs.
    let mut bad_jump = loop_sum_method()?;
    bad_jump.instructions[6] = VmInstruction::Jump { target: 99 };
    assert!(Interpreter::execute(
        &bad_jump,
        &[VmValue::Int(5)],
        &mut host,
        ExecutionConfig::default(),
    )
    .is_err());

    // A tampered sealed program fails the integrity digest, so
    // execute_sealed refuses it without running anything.
    let metadata = nexora_shield_vm::VmMetadata::from_method(&method, &allocation)?;
    let sealed = MetadataSealer::seal(&metadata)?;
    let mut tampered_stream = stream.clone();
    tampered_stream.bytes[0] ^= 1;
    assert_eq!(
        MetadataSealer::verify_program(&sealed, &tampered_stream, &allocation),
        Err(VmError::BytecodeDigestMismatch)
    );
    Ok(())
}

#[test]
fn interpreter_loop_is_bounded_by_step_limit() {
    let method = VmMethod {
        method_idx: 101,
        register_count: 0,
        parameter_registers: Vec::new(),
        instructions: vec![VmInstruction::Jump { target: 0 }],
        constants: ConstantPool::default(),
        handlers: Vec::new(),
    };
    let mut host = NullHost;
    // A non-terminating loop (backward jump to itself) cannot hang the
    // runtime: the step limit fails it closed.
    assert_eq!(
        Interpreter::execute(&method, &[], &mut host, ExecutionConfig { step_limit: 64 }),
        Err(VmError::StepLimitExceeded { limit: 64 })
    );
}

#[test]
fn div_by_zero_without_handler_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    let method = VmMethod {
        method_idx: 102,
        register_count: 3,
        parameter_registers: vec![VmRegister(0), VmRegister(1)],
        instructions: vec![
            VmInstruction::Div {
                dst: VmRegister(2),
                left: VmRegister(0),
                right: VmRegister(1),
            },
            VmInstruction::Return { src: VmRegister(2) },
        ],
        constants: ConstantPool::default(),
        handlers: Vec::new(),
    };
    let mut host = NullHost;
    // No handler: division by zero is an unhandled exception, never a
    // dummy value.
    let result = Interpreter::execute(
        &method,
        &[VmValue::Int(10), VmValue::Int(0)],
        &mut host,
        ExecutionConfig::default(),
    );
    assert!(matches!(result, Err(VmError::UnhandledException { .. })));
    // Non-zero divisor still computes.
    let result = Interpreter::execute(
        &method,
        &[VmValue::Int(10), VmValue::Int(3)],
        &mut host,
        ExecutionConfig::default(),
    )?;
    assert_eq!(result.value, VmValue::Int(3));
    Ok(())
}
