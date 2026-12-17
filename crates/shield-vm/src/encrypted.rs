//! Encrypted VM bytecode (V1 expanded): the whole program — opcode
//! stream, constant pool (including `String` constants), handlers
//! and parameter layout — sealed with XChaCha20-Poly1305 AEAD
//! (`nexora_shield_crypto::seal_aead`, the same primitive as the
//! sealed runtime-image entries).
//!
//! Key custody is the caller's contract, exactly as for sealed
//! runtime entries: the 32-byte key must come from the build's
//! `KeySchedule` content key (or a server-delivered root), never
//! from a literal in the artifact — a key shipped next to the
//! ciphertext buys obfuscation only, and this module does not
//! pretend otherwise. The nonce must be unique per (key, program);
//! `KeySchedule::nonce_for` derives one deterministically from the
//! plaintext digest for the runtime-image lane.
//!
//! The associated data binds the ciphertext to the per-build opcode
//! allocation fingerprint and the format version, so a program
//! sealed for one build cannot be replayed into another build's
//! interpreter. Opening fails closed (`BytecodeAuthenticationFailed`)
//! on any tampering, wrong key or wrong allocation, and the
//! recovered plaintext is zeroized after decoding.

use crate::error::{Result, VmError};
use crate::host::VmHost;
use crate::interpreter::{ExecutionConfig, ExecutionResult, Interpreter};
use crate::ir::VmMethod;
use crate::opcode::{OpcodeAllocation, OpcodeStream};
use crate::value::VmValue;
use nexora_shield_crypto::{open_aead, seal_aead};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Format version of [`EncryptedVmProgram`].
pub const ENCRYPTED_PROGRAM_VERSION: u32 = 1;

/// Upper bound on recovered plaintext; a larger program is refused
/// before allocation-heavy decoding (fail-closed memory bound).
const MAX_PROGRAM_PLAINTEXT: usize = 16 * 1024 * 1024;

const AAD_DOMAIN: &[u8] = b"nexora-shield/vm-encrypted-program/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ProgramPlaintext {
    method: VmMethod,
    stream: OpcodeStream,
}

/// A VM program whose bytecode and constants exist only as AEAD
/// ciphertext. Serializes as `{version, nonce, ciphertext}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedVmProgram {
    pub version: u32,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

fn aad(allocation: &OpcodeAllocation) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + 4 + 32);
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(&ENCRYPTED_PROGRAM_VERSION.to_le_bytes());
    aad.extend_from_slice(&allocation.fingerprint());
    aad
}

impl EncryptedVmProgram {
    /// Seal `method` under `key`/`nonce`. The instruction stream is
    /// encoded with `allocation` first, so the ciphertext also hides
    /// the per-build opcode numbering.
    pub fn seal(
        method: &VmMethod,
        allocation: &OpcodeAllocation,
        key: &Zeroizing<[u8; 32]>,
        nonce: [u8; 24],
    ) -> Result<Self> {
        method.validate()?;
        let plaintext = ProgramPlaintext {
            method: method.clone(),
            stream: OpcodeStream::encode(&method.instructions, allocation)?,
        };
        let encoded = Zeroizing::new(
            serde_json::to_vec(&plaintext)
                .map_err(|error| VmError::MetadataEncoding(error.to_string()))?,
        );
        if encoded.len() > MAX_PROGRAM_PLAINTEXT {
            return Err(VmError::MalformedBytecode(
                "VM program exceeds encrypted size bound".to_owned(),
            ));
        }
        let ciphertext = seal_aead(key, &nonce, &aad(allocation), &encoded)
            .map_err(|_| VmError::BytecodeAuthenticationFailed)?;
        Ok(Self {
            version: ENCRYPTED_PROGRAM_VERSION,
            nonce,
            ciphertext,
        })
    }

    /// Open and decode the program. Any authentication failure,
    /// version mismatch or malformed plaintext fails closed with no
    /// partial program returned.
    pub fn open(
        &self,
        allocation: &OpcodeAllocation,
        key: &Zeroizing<[u8; 32]>,
    ) -> Result<VmMethod> {
        if self.version != ENCRYPTED_PROGRAM_VERSION
            || self.ciphertext.len() > MAX_PROGRAM_PLAINTEXT + 16
        {
            return Err(VmError::BytecodeAuthenticationFailed);
        }
        let encoded = Zeroizing::new(
            open_aead(key, &self.nonce, &aad(allocation), &self.ciphertext)
                .map_err(|_| VmError::BytecodeAuthenticationFailed)?,
        );
        let plaintext: ProgramPlaintext = serde_json::from_slice(&encoded)
            .map_err(|_| VmError::MalformedBytecode("invalid encrypted VM program".to_owned()))?;
        let mut method = plaintext.method;
        // The stream is authoritative for instructions (it is what
        // the allocation encoded); a mismatch with the serialized
        // instruction list means a hand-crafted plaintext.
        let decoded = plaintext.stream.decode(allocation)?;
        if decoded != method.instructions {
            return Err(VmError::MalformedBytecode(
                "encrypted VM stream does not match method".to_owned(),
            ));
        }
        method.instructions = decoded;
        method.validate()?;
        Ok(method)
    }

    /// Open, then execute with `host`. Nothing runs unless the AEAD
    /// tag verifies.
    pub fn execute<H: VmHost>(
        &self,
        allocation: &OpcodeAllocation,
        key: &Zeroizing<[u8; 32]>,
        args: &[VmValue],
        host: &mut H,
        config: ExecutionConfig,
    ) -> Result<ExecutionResult> {
        let method = self.open(allocation, key)?;
        Interpreter::execute(&method, args, host, config)
    }
}
