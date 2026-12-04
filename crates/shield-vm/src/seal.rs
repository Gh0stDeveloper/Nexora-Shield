//! Option-B metadata integrity: a plain SHA-256 digest over the metadata
//! payload, with no secret and no key.
//!
//! The O1 design sealed `VmMetadata` with HMAC-SHA-256 under a key. That key
//! had to live wherever the runtime ran, so it protected nothing: anyone
//! holding the artifact could recompute the tag. Option B drops the pretence.
//! What `MetadataSealer` proves now is *integrity against accidental or
//! unauthenticated modification of the shipped bytes*: the digest binds the
//! metadata to the exact bytecode and opcode allocation, and any one-bit
//! change fails verification before execution. Tamper *evidence* (proving
//! the bytes are the ones the legitimate builder shipped) belongs to the APK
//! signature check performed by `RuntimeApkGuard` at runtime, not to a
//! secret embedded in the artifact. There is deliberately no key API left:
//! `seal` / `verify` take no key argument at all.

use crate::error::{Result, VmError};
use crate::ir::VmMethod;
use crate::opcode::{OpcodeAllocation, OpcodeStream};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Domain separator for the metadata integrity digest. Changing it
/// invalidates every previously sealed program, by design.
const METADATA_DIGEST_DOMAIN: &[u8] = b"nexora-shield/vm-metadata/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmMetadata {
    pub version: u32,
    pub method_idx: u32,
    pub register_count: u16,
    pub instruction_count: usize,
    pub handler_count: usize,
    pub constant_pool_digest: [u8; 32],
    pub control_metadata_digest: [u8; 32],
    pub opcode_fingerprint: [u8; 32],
    pub bytecode_digest: [u8; 32],
}

impl VmMetadata {
    pub fn from_method(method: &VmMethod, allocation: &OpcodeAllocation) -> Result<Self> {
        let stream = OpcodeStream::encode(&method.instructions, allocation)?;
        Ok(Self {
            version: 1,
            method_idx: method.method_idx,
            register_count: method.register_count,
            instruction_count: method.instructions.len(),
            handler_count: method.handlers.len(),
            constant_pool_digest: method.constants.digest()?,
            control_metadata_digest: control_metadata_digest(method)?,
            opcode_fingerprint: allocation.fingerprint(),
            bytecode_digest: stream.digest(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedMetadata {
    pub payload: Vec<u8>,
    /// SHA-256 digest of the domain separator + payload. This is an
    /// integrity digest, not a MAC: there is no key, and anyone can
    /// recompute it. It detects modification, it does not authenticate
    /// an author.
    pub digest: [u8; 32],
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MetadataSealer;

impl MetadataSealer {
    /// Seal metadata with a keyless integrity digest. No secret is
    /// required, stored, or consulted.
    pub fn seal(metadata: &VmMetadata) -> Result<SealedMetadata> {
        let payload = serde_json::to_vec(metadata)
            .map_err(|error| VmError::MetadataEncoding(error.to_string()))?;
        let digest = integrity_digest(&payload);
        Ok(SealedMetadata { payload, digest })
    }

    /// Verify the integrity digest and decode the metadata. Fails closed
    /// on any payload or digest mismatch.
    pub fn verify(sealed: &SealedMetadata) -> Result<VmMetadata> {
        if !digests_equal(&integrity_digest(&sealed.payload), &sealed.digest) {
            return Err(VmError::MetadataSealMismatch);
        }
        serde_json::from_slice(&sealed.payload)
            .map_err(|error| VmError::MetadataEncoding(error.to_string()))
    }

    pub fn verify_program(
        sealed: &SealedMetadata,
        stream: &OpcodeStream,
        allocation: &OpcodeAllocation,
    ) -> Result<VmMetadata> {
        let metadata = Self::verify(sealed)?;
        if metadata.opcode_fingerprint != allocation.fingerprint() {
            return Err(VmError::OpcodeFingerprintMismatch);
        }
        if metadata.bytecode_digest != stream.digest() {
            return Err(VmError::BytecodeDigestMismatch);
        }
        Ok(metadata)
    }

    pub fn verify_executable(
        sealed: &SealedMetadata,
        method: &VmMethod,
        stream: &OpcodeStream,
        allocation: &OpcodeAllocation,
    ) -> Result<VmMetadata> {
        let metadata = Self::verify_program(sealed, stream, allocation)?;
        let observed = VmMetadata::from_method(method, allocation)?;
        if metadata != observed {
            return Err(VmError::MetadataSealMismatch);
        }
        Ok(metadata)
    }
}

fn control_metadata_digest(method: &VmMethod) -> Result<[u8; 32]> {
    let encoded = serde_json::to_vec(&(&method.parameter_registers, &method.handlers))
        .map_err(|error| VmError::MetadataEncoding(error.to_string()))?;
    Ok(Sha256::digest(encoded).into())
}

fn integrity_digest(payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(METADATA_DIGEST_DOMAIN);
    hasher.update(payload);
    hasher.finalize().into()
}

/// Constant-time digest comparison: the digest is public, but there is no
/// reason to leak comparison timing.
fn digests_equal(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut difference = 0_u8;
    for index in 0..32 {
        difference |= left[index] ^ right[index];
    }
    difference == 0
}
