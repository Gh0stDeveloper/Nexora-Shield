//! Option-B runtime image: plaintext data and executable VM programs with
//! SHA-256 integrity, and no key material of any kind.
//!
//! This replaces the O1 design, in which the image carried two key shares
//! (`key_share_a` / `key_share_b`) whose XOR reconstructed a root key, and
//! every entry was an encrypted container. Both shares shipped as literals
//! in the `.so`, so anyone with the APK could recover the root and decrypt
//! every "protected" string, constant, VM program and resource. Splitting
//! a key that ships in full is not key management; option B removes the
//! key instead of re-splitting it.
//!
//! What an option-B image contains:
//!
//! * strings, stored obfuscated in the shipped library (keyless
//!   digest-pad XOR — see `nexora_shield_crypto::entry_obfuscation`)
//!   and revealed at load, before `validate()`; the `plaintext` field
//!   below holds the recovered plaintext at runtime, never the stored
//!   form;
//! * constants and resources as plaintext bytes;
//! * VM programs as the ISA bytecode stream in the clear (see
//!   `nexora-shield-vm`: `OpcodeStream` + per-build opcode allocation).
//!
//! What protects them is *translation*, not encryption: the original DEX
//! method bodies are gone, replaced by stubs that call into this
//! interpreter, and the bytecode uses a per-build opcode permutation.
//! The string obfuscation defeats plaintext scans — it is not
//! encryption (the pad is the public entry digest), so a determined
//! analyst with the `.so` can reverse it; that limit is stated here so
//! no secrecy claim is ever made about the stored form beyond the
//! final verification sweep, which refuses to ship a build whose
//! protected strings are recoverable in plaintext. What the image does
//! guarantee, and what `validate` / `authenticate` check before anything
//! runs, is *integrity*:
//!
//! * every entry carries a SHA-256 digest bound to the application id,
//!   build id, entry kind, slot and plaintext bytes
//!   (`entry_digest`, kept byte-identical in `build.rs`, which refuses
//!   to build an image whose digests do not match);
//! * `validate` refuses images with the wrong schema, duplicate slots,
//!   oversized entries, or any digest mismatch — including a mutated
//!   `build_id`, which changes every digest;
//! * `fingerprint` is the SHA-256 of the canonical image encoding and
//!   is the `NEXORA_RUNTIME_V1:{fingerprint}` commitment the native
//!   runtime checks at `nBind` time.
//!
//! Tamper evidence for *who* shipped the bytes still lives where it
//! always did: the APK signature, verified at runtime by
//! `RuntimeApkGuard` against the public guard key. The guard key below
//! is an Ed25519 *verifying* key — public by nature, not secret material
//! — and it is the only key-like field left in the image, kept because
//! the guard cannot verify a signature without it.
//!
//! Schema history:
//!
//! * schema 1 — retired. Required `key_share_a` / `key_share_b` and
//!   `ciphertext` entries. `build.rs` rejects it outright, and this
//!   struct uses `deny_unknown_fields`, so a schema-1 JSON document
//!   cannot deserialize into a schema-2 image by accident.
//! * schema 2 — current. No key shares, no ciphertext: entries are
//!   `{ slot, kind, plaintext, digest }`.

use nexora_shield_crypto::{hex_lower, sha256, BuildIdentity, ConstantValue, SensitiveBytes};
use nexora_shield_vm::{
    ConstantPool, ExecutionConfig, Interpreter, NullHost, OpcodeAllocation, OpcodeStream,
    VmConstant, VmExceptionHandler, VmInstruction, VmMethod, VmRegister, VmValue,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

const MAX_ENTRY_BYTES: usize = 1024 * 1024;
const MAX_ENTRIES: usize = 1024;
const MAX_IMAGE_BYTES: usize = 16 * 1024 * 1024;

/// Schema version of the option-B runtime image. Schema 1 (key shares)
/// is retired and rejected.
pub const RUNTIME_IMAGE_SCHEMA: u32 = 2;

/// Domain separator for per-entry integrity digests. It must match the
/// copy in `build.rs` byte for byte.
const ENTRY_DIGEST_DOMAIN: &[u8] = b"nexora-shield/runtime-entry/v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeEntryKind {
    String,
    IntVm,
    Constant,
    Resource,
}

/// One stored value. `plaintext` holds the entry bytes as the runtime
/// sees them: for String entries the generated `image()` reveals the
/// stored (obfuscated) bytes into this field before `validate()` checks
/// the digest over the recovered plaintext; other kinds are stored
/// as-is. `digest` is the integrity binding computed by
/// `entry_digest` over the owning image's identity, this kind, the slot
/// and the plaintext bytes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeEntry {
    pub slot: u32,
    pub kind: RuntimeEntryKind,
    pub plaintext: Vec<u8>,
    pub digest: [u8; 32],
}

/// The runtime image. There is no root key, no key share and no
/// ciphertext anywhere in this struct: the only key-like fields are the
/// *public* APK-guard verifying key and its binding hash (see the module
/// docs). `deny_unknown_fields` makes a schema-1 document (which carries
/// `key_share_a` / `key_share_b` / `ciphertext`) fail to deserialize
/// instead of silently dropping the fields.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeImage {
    pub schema: u32,
    pub application_id: String,
    pub build_id: String,
    pub entries: Vec<RuntimeEntry>,
    /// Public Ed25519 verifying key of the APK guard. Public, not secret.
    #[serde(default)]
    pub guard_key: Option<[u8; 32]>,
    /// SHA-256 binding of the guard (certificate + version + policy).
    #[serde(default)]
    pub guard_binding: Option<[u8; 32]>,
}

impl fmt::Debug for RuntimeImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeImage")
            .field("schema", &self.schema)
            .field("application_id", &self.application_id)
            .field("build_id", &self.build_id)
            .field("entries", &self.entries.len())
            .field("guard_configured", &self.guard_key.is_some())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for RuntimeEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeEntry")
            .field("slot", &self.slot)
            .field("kind", &self.kind)
            .field("bytes", &self.plaintext.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeError(pub &'static str);
impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for RuntimeError {}
type Result<T> = std::result::Result<T, RuntimeError>;

#[derive(Serialize, Deserialize)]
struct IntProgram {
    method_idx: u32,
    register_count: u16,
    parameters: Vec<VmRegister>,
    constants: ConstantPool,
    allocation: OpcodeAllocation,
    stream: OpcodeStream,
    /// Exception handlers, preserved so `Div`/`Rem`/`Throw` can dispatch
    /// to them at execution time. Absent (`default`) in programs written
    /// before handlers were stored.
    #[serde(default)]
    handlers: Vec<VmExceptionHandler>,
}

/// Integrity digest binding one entry to its owning image and contents.
/// The encoding must stay identical to the copy in `build.rs`:
/// domain || len(app) u64 LE || app || len(build) u64 LE || build ||
/// kind byte || slot u32 LE || len(plaintext) u64 LE || plaintext.
/// Kind bytes: String = 1, IntVm = 2, Constant = 3, Resource = 4.
fn entry_digest(
    application_id: &str,
    build_id: &str,
    kind: RuntimeEntryKind,
    slot: u32,
    plaintext: &[u8],
) -> [u8; 32] {
    let kind_byte = match kind {
        RuntimeEntryKind::String => 1_u8,
        RuntimeEntryKind::IntVm => 2_u8,
        RuntimeEntryKind::Constant => 3_u8,
        RuntimeEntryKind::Resource => 4_u8,
    };
    let mut hasher = Sha256::new();
    hasher.update(ENTRY_DIGEST_DOMAIN);
    hasher.update(
        u64::try_from(application_id.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(application_id.as_bytes());
    hasher.update(
        u64::try_from(build_id.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(build_id.as_bytes());
    hasher.update([kind_byte]);
    hasher.update(slot.to_le_bytes());
    hasher.update(
        u64::try_from(plaintext.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(plaintext);
    hasher.finalize().into()
}

impl RuntimeImage {
    /// Create an empty option-B image. No key material is created,
    /// derived, loaded or required: the only input is the build identity
    /// the digests and the commitment bind to.
    pub fn new(identity: BuildIdentity) -> Result<Self> {
        Ok(Self {
            schema: RUNTIME_IMAGE_SCHEMA,
            application_id: identity.application_id,
            build_id: identity.build_id,
            entries: Vec::new(),
            guard_key: None,
            guard_binding: None,
        })
    }

    pub fn protect_resource(&mut self, slot: u32, path: &str, bytes: Vec<u8>) -> Result<Vec<u8>> {
        if !path.starts_with("assets/")
            || bytes.len() > 1024 * 1024
            || path
                .split('/')
                .any(|segment| segment.is_empty() || segment == "." || segment == "..")
        {
            return Err(RuntimeError(
                "resource is outside the bounded asset contract",
            ));
        }
        if self.resource_slot(path)?.is_some() {
            return Err(RuntimeError("duplicate protected resource"));
        }
        let metadata = ResourceMetadata {
            path: path.into(),
            // The digest binds path AND bytes: two assets with identical
            // content but different paths have different bindings, so a
            // bundle for one path is refused under the other's slot.
            digest: resource_digest(path, &bytes),
            application_id: self.application_id.clone(),
            build_id: self.build_id.clone(),
        };
        let encoded = serde_json::to_vec(&metadata)
            .map_err(|_| RuntimeError("resource binding encoding failed"))?;
        self.insert(slot, RuntimeEntryKind::Resource, &encoded)?;
        // Option B: the asset itself is stored in the clear. The returned
        // bytes are the asset bytes unchanged — there is no encrypted
        // bundle anymore. The binding (path + digest + build identity)
        // lives in the image entry and is checked by `decrypt_resource`.
        Ok(bytes)
    }

    fn resource_metadata(&self, slot: u32) -> Result<ResourceMetadata> {
        let bytes = self.read(slot, RuntimeEntryKind::Resource)?;
        serde_json::from_slice(bytes.as_slice())
            .map_err(|_| RuntimeError("invalid resource binding"))
    }

    pub fn resource_slot(&self, path: &str) -> Result<Option<u32>> {
        // An empty image is allowed only while the first resource is being planned.
        let mut found = None;
        for entry in self
            .entries
            .iter()
            .filter(|e| e.kind == RuntimeEntryKind::Resource)
        {
            if self.resource_metadata(entry.slot)?.path == path
                && found.replace(entry.slot).is_some()
            {
                return Err(RuntimeError("ambiguous resource binding"));
            }
        }
        Ok(found)
    }

    /// Read a resource and verify its binding. The bytes must match the
    /// stored digest *and* the stored build identity, so a bundle from
    /// another build is refused.
    pub fn decrypt_resource(&self, slot: u32, bytes: &[u8]) -> Result<SensitiveBytes> {
        let metadata = self.resource_metadata(slot)?;
        if metadata.application_id != self.application_id
            || metadata.build_id != self.build_id
            || bytes.len() > 1024 * 1024 + 4096
            || resource_digest(&metadata.path, bytes) != metadata.digest
        {
            return Err(RuntimeError("resource artifact binding failed"));
        }
        Ok(SensitiveBytes::new(bytes.to_vec()))
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != RUNTIME_IMAGE_SCHEMA
            || self.entries.is_empty()
            || self.entries.len() > MAX_ENTRIES
            || self.guard_key.is_some() != self.guard_binding.is_some()
        {
            return Err(RuntimeError("invalid runtime image schema or inventory"));
        }
        let mut slots = std::collections::BTreeSet::new();
        let mut total = 0usize;
        for entry in &self.entries {
            if !slots.insert(entry.slot) || entry.plaintext.len() > MAX_ENTRY_BYTES {
                return Err(RuntimeError("invalid runtime entry or duplicate slot"));
            }
            if entry.digest
                != entry_digest(
                    &self.application_id,
                    &self.build_id,
                    entry.kind,
                    entry.slot,
                    &entry.plaintext,
                )
            {
                return Err(RuntimeError("runtime entry integrity digest mismatch"));
            }
            total = total
                .checked_add(entry.plaintext.len())
                .ok_or(RuntimeError("runtime image too large"))?;
        }
        if total > MAX_IMAGE_BYTES {
            return Err(RuntimeError("runtime image too large"));
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> Result<String> {
        self.validate()?;
        let canonical = serde_json::to_value((
            self.schema,
            &self.application_id,
            &self.build_id,
            &self.entries,
            &self.guard_key,
            &self.guard_binding,
        ))
        .map_err(|_| RuntimeError("runtime encoding failed"))?;
        let encoded =
            serde_json::to_vec(&canonical).map_err(|_| RuntimeError("runtime encoding failed"))?;
        Ok(hex_lower(&sha256(&encoded)))
    }

    pub fn protect_string(&mut self, slot: u32, value: &str) -> Result<()> {
        self.insert(slot, RuntimeEntryKind::String, value.as_bytes())
    }

    pub fn protect_constant(&mut self, slot: u32, value: &ConstantValue) -> Result<()> {
        if matches!(value, ConstantValue::Bytes(_))
            || self.entries.iter().any(|entry| entry.slot == slot)
        {
            return Err(RuntimeError("unsupported or duplicate runtime constant"));
        }
        let encoded = encode_constant(value)?;
        self.insert(slot, RuntimeEntryKind::Constant, &encoded)
    }

    pub fn constant_bits(&self, slot: u32) -> Result<u64> {
        let value = self.constant_value(slot)?;
        match &value {
            ConstantValue::Bool(v) => Ok(u64::from(*v)),
            ConstantValue::I32(v) => Ok(u64::from(u32::from_le_bytes(v.to_le_bytes()))),
            ConstantValue::I64(v) => Ok(u64::from_le_bytes(v.to_le_bytes())),
            ConstantValue::F32(v) => Ok(u64::from(v.to_bits())),
            ConstantValue::F64(v) => Ok(v.to_bits()),
            ConstantValue::Bytes(_) => Err(RuntimeError("unsupported runtime constant type")),
        }
    }

    pub fn constant_value(&self, slot: u32) -> Result<ConstantValue> {
        self.validate()?;
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.slot == slot && entry.kind == RuntimeEntryKind::Constant)
            .ok_or(RuntimeError("runtime constant slot unavailable"))?;
        let value = decode_constant(&entry.plaintext)
            .map_err(|_| RuntimeError("runtime constant decoding failed"))?;
        if matches!(value, ConstantValue::Bytes(_)) {
            return Err(RuntimeError("unsupported runtime constant type"));
        }
        Ok(value)
    }

    pub fn protect_int_vm(&mut self, slot: u32, method: &VmMethod) -> Result<()> {
        validate_int_method(method)?;
        // Option B: the opcode allocation derives from the build id
        // alone. No seed, no key schedule, no secret input.
        let allocation = OpcodeAllocation::derive_public(&self.build_id)
            .map_err(|_| RuntimeError("VM opcode allocation failed"))?;
        self.protect_int_vm_with_allocation(slot, method, allocation)
    }

    pub fn protect_int_vm_with_allocation(
        &mut self,
        slot: u32,
        method: &VmMethod,
        allocation: OpcodeAllocation,
    ) -> Result<()> {
        validate_int_method(method)?;
        if allocation.build_id() != self.build_id {
            return Err(RuntimeError("VM allocation belongs to another build"));
        }
        let stream = OpcodeStream::encode(&method.instructions, &allocation)
            .map_err(|_| RuntimeError("VM encoding failed"))?;
        if stream
            .decode(&allocation)
            .map_err(|_| RuntimeError("VM map failed round-trip verification"))?
            != method.instructions
        {
            return Err(RuntimeError("VM map changed instruction semantics"));
        }
        let program = IntProgram {
            method_idx: method.method_idx,
            register_count: method.register_count,
            parameters: method.parameter_registers.clone(),
            constants: method.constants.clone(),
            allocation,
            stream,
            handlers: method.handlers.clone(),
        };
        let encoded =
            serde_json::to_vec(&program).map_err(|_| RuntimeError("VM encoding failed"))?;
        self.insert(slot, RuntimeEntryKind::IntVm, &encoded)
    }

    fn insert(&mut self, slot: u32, kind: RuntimeEntryKind, plaintext: &[u8]) -> Result<()> {
        if plaintext.len() > MAX_ENTRY_BYTES / 2
            || self.entries.iter().any(|entry| entry.slot == slot)
        {
            return Err(RuntimeError("runtime entry too large or duplicate slot"));
        }
        let digest = entry_digest(&self.application_id, &self.build_id, kind, slot, plaintext);
        self.entries.push(RuntimeEntry {
            slot,
            kind,
            plaintext: plaintext.to_vec(),
            digest,
        });
        if let Err(error) = self.validate() {
            self.entries.pop();
            return Err(error);
        }
        Ok(())
    }

    /// Integrity-verified read of an entry. The name `decrypt` is kept
    /// for the existing callers; option B performs no decryption — it
    /// verifies the entry digest and returns the plaintext bytes.
    fn read(&self, slot: u32, kind: RuntimeEntryKind) -> Result<SensitiveBytes> {
        self.validate()?;
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.slot == slot && entry.kind == kind)
            .ok_or(RuntimeError("runtime slot or type unavailable"))?;
        Ok(SensitiveBytes::new(entry.plaintext.clone()))
    }

    /// Read a stored string. Historical name: no decryption takes place.
    pub fn decrypt_string(&self, slot: u32) -> Result<Zeroizing<String>> {
        let plaintext = self.read(slot, RuntimeEntryKind::String)?;
        let value = std::str::from_utf8(plaintext.as_slice())
            .map_err(|_| RuntimeError("invalid runtime string"))?;
        Ok(Zeroizing::new(value.to_owned()))
    }

    pub fn authenticate(&self) -> Result<()> {
        self.validate()?;
        for entry in &self.entries {
            let _ = self.read(entry.slot, entry.kind)?;
        }
        Ok(())
    }

    pub fn execute_int_vm(&self, slot: u32, arguments: &[i32]) -> Result<i32> {
        if arguments.len() > 16 {
            return Err(RuntimeError("VM argument limit exceeded"));
        }
        let bytes = self.read(slot, RuntimeEntryKind::IntVm)?;
        let program: IntProgram = serde_json::from_slice(bytes.as_slice())
            .map_err(|_| RuntimeError("invalid VM program"))?;
        let instructions = program
            .stream
            .decode(&program.allocation)
            .map_err(|_| RuntimeError("invalid VM bytecode"))?;
        let method = VmMethod {
            method_idx: program.method_idx,
            register_count: program.register_count,
            parameter_registers: program.parameters,
            constants: program.constants,
            handlers: program.handlers,
            instructions,
        };
        validate_int_method(&method)?;
        let args = arguments
            .iter()
            .copied()
            .map(VmValue::Int)
            .collect::<Vec<_>>();
        let result = Interpreter::execute(
            &method,
            &args,
            &mut NullHost,
            ExecutionConfig { step_limit: 4097 },
        )
        .map_err(|_| RuntimeError("VM execution rejected"))?;
        match result.value {
            VmValue::Int(value) => Ok(value),
            _ => Err(RuntimeError("VM result is not an integer")),
        }
    }
}

/// Plaintext constant encoding: one tag byte followed by the value in
/// little-endian bytes. Tags: Bool = 1, I32 = 2, I64 = 3, F32 = 4,
/// F64 = 5. (`Bytes` is rejected by `protect_constant`, as before.)
fn encode_constant(value: &ConstantValue) -> Result<Vec<u8>> {
    let mut encoded = Vec::new();
    match value {
        ConstantValue::Bool(v) => {
            encoded.push(1);
            encoded.push(u8::from(*v));
        }
        ConstantValue::I32(v) => {
            encoded.push(2);
            encoded.extend_from_slice(&v.to_le_bytes());
        }
        ConstantValue::I64(v) => {
            encoded.push(3);
            encoded.extend_from_slice(&v.to_le_bytes());
        }
        ConstantValue::F32(v) => {
            encoded.push(4);
            encoded.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        ConstantValue::F64(v) => {
            encoded.push(5);
            encoded.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        ConstantValue::Bytes(_) => {
            return Err(RuntimeError("unsupported runtime constant type"));
        }
    }
    Ok(encoded)
}

fn decode_constant(bytes: &[u8]) -> Result<ConstantValue> {
    let (tag, payload) = bytes
        .split_first()
        .ok_or(RuntimeError("invalid runtime constant"))?;
    let take = |len: usize| -> Result<[u8; 8]> {
        if payload.len() != len {
            return Err(RuntimeError("invalid runtime constant"));
        }
        let mut out = [0_u8; 8];
        out[..len].copy_from_slice(payload);
        Ok(out)
    };
    Ok(match tag {
        1 => {
            if payload.len() != 1 || payload[0] > 1 {
                return Err(RuntimeError("invalid runtime constant"));
            }
            ConstantValue::Bool(payload[0] == 1)
        }
        2 => ConstantValue::I32(i32::from_le_bytes(
            take(4)?[..4]
                .try_into()
                .map_err(|_| RuntimeError("invalid runtime constant"))?,
        )),
        3 => ConstantValue::I64(i64::from_le_bytes(take(8)?)),
        4 => ConstantValue::F32(f32::from_bits(u32::from_le_bytes(
            take(4)?[..4]
                .try_into()
                .map_err(|_| RuntimeError("invalid runtime constant"))?,
        ))),
        5 => ConstantValue::F64(f64::from_bits(u64::from_le_bytes(take(8)?))),
        _ => return Err(RuntimeError("invalid runtime constant")),
    })
}

#[derive(Serialize, Deserialize)]
struct ResourceMetadata {
    path: String,
    digest: [u8; 32],
    application_id: String,
    build_id: String,
}

/// Integrity digest binding a resource to its path and bytes:
/// SHA-256 over `path || 0x00 || bytes`.
fn resource_digest(path: &str, bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(path.as_bytes());
    hasher.update([0_u8]);
    hasher.update(bytes);
    hasher.finalize().into()
}

/// The option-B native int-VM contract: what the interpreter executes
/// without a host, and what it refuses.
///
/// Eligible: pure integer arithmetic (`Add`/`Sub`/`Mul`/`And`/`Or`/`Xor`/
/// `Neg`), `Div`/`Rem` (division by zero dispatches to a handler or
/// fails closed), `Move`, integer `LoadConst`, forward *and* backward
/// branches (loops — bounded by the interpreter step limit, so a
/// non-terminating program fails closed instead of hanging), `Jump`,
/// `Throw`, and exception handlers. Up to 256 registers, up to 16
/// parameters, up to 4,096 instructions.
///
/// Still refused: `Call` and field access (they need a host; the native
/// runtime runs with `NullHost`, so they would fail — refusing them at
/// plan time keeps the failure loud and early), non-integer constants,
/// and anything `VmMethod::validate` rejects.
fn validate_int_method(method: &VmMethod) -> Result<()> {
    if method.register_count > 256
        || method.parameter_registers.len() > 16
        || method.instructions.is_empty()
        || method.instructions.len() > 4096
    {
        return Err(RuntimeError(
            "VM method outside supported integer runtime contract",
        ));
    }
    method
        .validate()
        .map_err(|_| RuntimeError("invalid VM method"))?;
    for instruction in &method.instructions {
        match instruction {
            VmInstruction::Nop
            | VmInstruction::Move { .. }
            | VmInstruction::Add { .. }
            | VmInstruction::Sub { .. }
            | VmInstruction::Mul { .. }
            | VmInstruction::Div { .. }
            | VmInstruction::Rem { .. }
            | VmInstruction::And { .. }
            | VmInstruction::Or { .. }
            | VmInstruction::Xor { .. }
            | VmInstruction::Neg { .. }
            | VmInstruction::Jump { .. }
            | VmInstruction::Branch { .. }
            | VmInstruction::Throw { .. }
            | VmInstruction::Return { .. } => {}
            VmInstruction::LoadConst { constant, .. }
                if matches!(method.constants.get(*constant), Ok(VmConstant::Int(_))) => {}
            _ => return Err(RuntimeError("unsupported integer VM operation")),
        }
    }
    Ok(())
}

#[path = "runtime_vm_evidence.rs"]
mod vm_evidence;
pub use vm_evidence::RuntimeVmEvidence;
