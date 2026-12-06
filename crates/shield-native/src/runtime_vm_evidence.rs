//! Public digests/counts of VM payloads, never their plaintext. Option B:
//! the payloads are plaintext bytecode by design; the evidence still
//! reports digests only, so reports never carry program contents.
use super::{
    validate_int_method, IntProgram, Result, RuntimeEntryKind, RuntimeError, RuntimeImage,
};
use crate::obfuscated_messages::{
    MSG_ALIASED_VM_OPCODE_MAP, MSG_INCOMPLETE_VM_OPCODE_MAP, MSG_INVALID_VM_EVIDENCE_BYTECODE,
    MSG_INVALID_VM_EVIDENCE_PROGRAM, MSG_INVALID_VM_OPCODE_MAP, MSG_NON_BIJECTIVE_VM_OPCODE_MAP,
    MSG_VM_EVIDENCE_BELONGS_TO_ANOTHER_BUILD, MSG_VM_EVIDENCE_ENCODING_FAILED,
};
use nexora_shield_crypto::{hex_lower, sha256};
use nexora_shield_vm::{VmMethod, ALL_SEMANTIC_OPCODES};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeVmEvidence {
    pub instruction_count: usize,
    pub opcode_map_sha256: String,
    pub opcode_stream_sha256: String,
    pub cfg_sha256: String,
}
impl RuntimeImage {
    pub fn int_vm_evidence(&self, slot: u32) -> Result<RuntimeVmEvidence> {
        let bytes = self.read(slot, RuntimeEntryKind::IntVm)?;
        let program: IntProgram = serde_json::from_slice(bytes.as_slice())
            .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_VM_EVIDENCE_PROGRAM))?;
        if program.allocation.build_id() != self.build_id {
            return Err(RuntimeError::obfuscated(
                MSG_VM_EVIDENCE_BELONGS_TO_ANOTHER_BUILD,
            ));
        }
        let mut assignments = Vec::new();
        for semantic in ALL_SEMANTIC_OPCODES {
            let opcode = program
                .allocation
                .encode(semantic)
                .map_err(|_| RuntimeError::obfuscated(MSG_INCOMPLETE_VM_OPCODE_MAP))?;
            if opcode == 0
                || program
                    .allocation
                    .decode(opcode)
                    .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_VM_OPCODE_MAP))?
                    != semantic
            {
                return Err(RuntimeError::obfuscated(MSG_NON_BIJECTIVE_VM_OPCODE_MAP));
            }
            assignments.push(opcode);
        }
        if assignments.iter().collect::<BTreeSet<_>>().len() != assignments.len() {
            return Err(RuntimeError::obfuscated(MSG_ALIASED_VM_OPCODE_MAP));
        }
        let instructions = program
            .stream
            .decode(&program.allocation)
            .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_VM_EVIDENCE_BYTECODE))?;
        let cfg = Zeroizing::new(
            serde_json::to_vec(&instructions)
                .map_err(|_| RuntimeError::obfuscated(MSG_VM_EVIDENCE_ENCODING_FAILED))?,
        );
        let method = VmMethod {
            method_idx: program.method_idx,
            register_count: program.register_count,
            parameter_registers: program.parameters,
            constants: program.constants,
            handlers: program.handlers,
            instructions,
        };
        validate_int_method(&method)?;
        Ok(RuntimeVmEvidence {
            instruction_count: method.instructions.len(),
            opcode_map_sha256: hex_lower(&sha256(&assignments)),
            opcode_stream_sha256: hex_lower(&program.stream.digest()),
            cfg_sha256: hex_lower(&sha256(&cfg)),
        })
    }
}
