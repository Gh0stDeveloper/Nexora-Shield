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
//! * schema 2 — plaintext entries: `{ slot, kind, plaintext, digest }`.
//!   String entries ship obfuscated (keyless digest-pad XOR) and are
//!   revealed by the generated `image()`; everything else ships in the
//!   clear. Still readable: images built before round 10 phase C, and
//!   images of runs whose profile did not ask for encryption.
//! * schema 3 — sealed entries (round 10 phase C): String and IntVm
//!   entries carry `ciphertext` (XChaCha20-Poly1305 `ciphertext ||
//!   tag`) + `nonce` instead of plaintext; `plaintext` is empty in
//!   the stored form and is filled by `reveal_sealed_entries` after
//!   the seal opens under the per-entry image content key
//!   (`KeyDomain::RuntimeImage`, slot as logical id). The `digest`
//!   still covers the plaintext and is verified after decrypting.
//!   Constants stay in the clear and resources stay digest-bound,
//!   exactly as in schema 2. A schema-3 image whose String/IntVm
//!   entries are not sealed, or whose Constant/Resource entries are
//!   sealed, fails `validate()` closed: the schema names the
//!   contract, it does not merely suggest it.

use crate::obfuscated_messages::{
    MSG_AMBIGUOUS_RESOURCE_BINDING, MSG_DUPLICATE_PROTECTED_RESOURCE, MSG_INVALID_RESOURCE_BINDING,
    MSG_INVALID_RUNTIME_CONSTANT, MSG_INVALID_RUNTIME_ENTRY_OR_DUPLICATE_SLOT,
    MSG_INVALID_RUNTIME_IMAGE_SCHEMA_OR_INVENTORY, MSG_INVALID_RUNTIME_STRING,
    MSG_INVALID_VM_BYTECODE, MSG_INVALID_VM_METHOD, MSG_INVALID_VM_PROGRAM,
    MSG_RESOURCE_ARTIFACT_BINDING_FAILED, MSG_RESOURCE_BINDING_ENCODING_FAILED,
    MSG_RESOURCE_IS_OUTSIDE_THE_BOUNDED_ASSET_CONTRACT, MSG_RUNTIME_CONSTANT_DECODING_FAILED,
    MSG_RUNTIME_CONSTANT_SLOT_UNAVAILABLE, MSG_RUNTIME_ENCODING_FAILED,
    MSG_RUNTIME_ENTRY_CARRIES_A_NONCE_WITHOUT_A_SEAL, MSG_RUNTIME_ENTRY_INTEGRITY_DIGEST_MISMATCH,
    MSG_RUNTIME_ENTRY_IS_ALREADY_SEALED, MSG_RUNTIME_ENTRY_TOO_LARGE_OR_DUPLICATE_SLOT,
    MSG_RUNTIME_IMAGE_ENTRY_IS_SEALED, MSG_RUNTIME_IMAGE_REVEAL_KEY_DERIVATION_FAILED,
    MSG_RUNTIME_IMAGE_REVEAL_NONCE_DERIVATION_FAILED, MSG_RUNTIME_IMAGE_SEALING_FAILED,
    MSG_RUNTIME_IMAGE_SEALING_REQUIRES_A_SCHEMA_2_IMAGE,
    MSG_RUNTIME_IMAGE_SEAL_KEY_DERIVATION_FAILED, MSG_RUNTIME_IMAGE_SEAL_NONCE_DERIVATION_FAILED,
    MSG_RUNTIME_IMAGE_TOO_LARGE, MSG_RUNTIME_SLOT_OR_TYPE_UNAVAILABLE,
    MSG_SEALED_RUNTIME_ENTRY_IN_AN_UNSEALED_IMAGE, MSG_SEALED_RUNTIME_ENTRY_IS_MALFORMED,
    MSG_SEALED_RUNTIME_ENTRY_IS_MISSING_ITS_NONCE,
    MSG_SEALED_RUNTIME_ENTRY_OF_A_KIND_THAT_STAYS_IN_CLEAR,
    MSG_SEALED_RUNTIME_IMAGE_ENTRY_AUTHENTICATION_FAILED,
    MSG_SEALED_RUNTIME_IMAGE_ENTRY_INTEGRITY_DIGEST_MISMATCH,
    MSG_SEALED_RUNTIME_IMAGE_ENTRY_NONCE_MISMATCH,
    MSG_UNSEALED_VM_PROGRAM_OR_STRING_IN_A_SEALED_RUNTIME_IMAGE,
    MSG_UNSUPPORTED_INTEGER_VM_OPERATION, MSG_UNSUPPORTED_OR_DUPLICATE_RUNTIME_CONSTANT,
    MSG_UNSUPPORTED_RUNTIME_CONSTANT_TYPE, MSG_VM_ALLOCATION_BELONGS_TO_ANOTHER_BUILD,
    MSG_VM_ARGUMENT_LIMIT_EXCEEDED, MSG_VM_ENCODING_FAILED, MSG_VM_EXECUTION_REJECTED,
    MSG_VM_MAP_CHANGED_INSTRUCTION_SEMANTICS, MSG_VM_MAP_FAILED_ROUND_TRIP_VERIFICATION,
    MSG_VM_METHOD_OUTSIDE_SUPPORTED_INTEGER_RUNTIME_CONTRACT, MSG_VM_OPCODE_ALLOCATION_FAILED,
    MSG_VM_RESULT_IS_NOT_AN_INTEGER,
};
use nexora_shield_crypto::{
    deobfuscate_seeded, hex_lower, open, open_aead, seal, seal_aead, sha256, BuildIdentity,
    ConstantValue, ContainerKind, KeyDomain, KeySchedule, ObfuscatedStr, SensitiveBytes,
};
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

/// Schema version of the sealed runtime image (round 10 phase C):
/// String and IntVm entries carry ciphertext + nonce instead of
/// plaintext. See the module docs.
pub const RUNTIME_IMAGE_SCHEMA_SEALED: u32 = 3;

/// Domain separator for the sealed-entry AEAD associated data.
/// Seal and reveal both live in this module, so there is no
/// second copy to keep in sync — unlike `ENTRY_DIGEST_DOMAIN`,
/// which `build.rs` mirrors.
/// Domain separator, seeded-keystream-obfuscated (round 11 Fase C
/// tarea 3, re-keyed Fase A H5).
const SEALED_ENTRY_AAD_DOMAIN_OBFUSCATED: &[u8] = &[
    0xfd, 0x70, 0x33, 0xf1, 0x85, 0x98, 0x3f, 0x9b, 0x35, 0x60, 0x25, 0xef, 0xc4, 0x08, 0xb2, 0xb5,
    0x79, 0x53, 0x38, 0xfd, 0x5f, 0x46, 0xd1, 0xeb, 0x31, 0x16, 0x29, 0x6e, 0x09, 0x13,
];
const SEALED_ENTRY_AAD_DOMAIN_SEED: u64 = 0x5eed_0000_0000_000e;

/// Domain separator for per-entry integrity digests. It must match the
/// copy in `build.rs` byte for byte.
/// Domain separator, seeded-keystream-obfuscated (round 11 Fase C
/// tarea 3, re-keyed Fase A H5).
const ENTRY_DIGEST_DOMAIN_OBFUSCATED: &[u8] = &[
    0xb0, 0xa1, 0x56, 0x9d, 0xb6, 0x7a, 0x07, 0xcc, 0xb4, 0x56, 0x34, 0xfa, 0xae, 0xa0, 0xc8, 0xa1,
    0x2f, 0x35, 0x40, 0xa3, 0x6e, 0x44, 0x55, 0xb7, 0x47, 0x7a, 0x25, 0x05, 0xe9, 0xc4,
];
const ENTRY_DIGEST_DOMAIN_SEED: u64 = 0x5eed_0000_0000_000d;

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
///
/// Schema 3 (round 10 phase C): a sealed String/IntVm entry carries
/// `ciphertext` (`ciphertext || tag`) + `nonce` and an empty
/// `plaintext` in the stored form. `reveal_sealed_entries` opens the
/// seal under the per-entry image content key, verifies the digest
/// over the recovered plaintext, fills `plaintext` and clears the
/// sealed form — after that the entry is indistinguishable from a
/// schema-2 entry except for the image schema. Constants and
/// resources never carry a seal.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeEntry {
    pub slot: u32,
    pub kind: RuntimeEntryKind,
    pub plaintext: Vec<u8>,
    pub digest: [u8; 32],
    /// Sealed bytes for a schema-3 String/IntVm entry. Absent
    /// (and skipped on serialization) for every other entry, so a
    /// schema-2 image serializes byte-identically to before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<Vec<u8>>,
    /// Nonce the entry was sealed with (24 B). Absent without a seal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<[u8; 24]>,
}

impl RuntimeEntry {
    /// Whether this entry carries a seal (schema 3) instead of
    /// plaintext. A sealed entry's bytes are unreadable until
    /// `RuntimeImage::reveal_sealed_entries` opens them.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.ciphertext.is_some()
    }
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
            .field("sealed", &self.is_sealed())
            .finish_non_exhaustive()
    }
}

/// The runtime's own error type (round 11 Fase C tarea 3): the message is
/// an owned `Cow`, not a `&'static str`, so it can be decoded from the
/// Seeded-keystream-obfuscated table (`obfuscated_messages`) at construction time
/// instead of living as a plaintext literal in the `.so`. The decoded
/// string is byte-identical to the literal it replaces — the existing
/// tests assert the exact messages (`error.0 == "..."`), and the JNI
/// layer still throws the same `SecurityException` text — so the
/// observable behavior is unchanged; only the stored form moved.
/// Construction is always through `RuntimeError::obfuscated`; there is
/// no constructor taking a plaintext literal anymore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeError(pub std::borrow::Cow<'static, str>);

impl RuntimeError {
    /// Build the error from an obfuscated message-table entry. Decodes
    /// once, into the owned `Cow`; the stored bytes stay obfuscated.
    /// Takes the entry by value (`ObfuscatedStr` is `Copy`: a slice
    /// plus a seed) so the 100+ call sites need no `&`.
    #[must_use]
    pub(crate) fn obfuscated(message: ObfuscatedStr) -> Self {
        Self(std::borrow::Cow::Owned(message.decode_str()))
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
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
    let mut hasher = Sha256::new();
    hasher.update(deobfuscate_seeded(
        ENTRY_DIGEST_DOMAIN_OBFUSCATED,
        ENTRY_DIGEST_DOMAIN_SEED,
    ));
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
    hasher.update([kind_byte(kind)]);
    hasher.update(slot.to_le_bytes());
    hasher.update(
        u64::try_from(plaintext.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(plaintext);
    hasher.finalize().into()
}

/// Kind byte shared by `entry_digest` and the sealed-entry AAD.
const fn kind_byte(kind: RuntimeEntryKind) -> u8 {
    match kind {
        RuntimeEntryKind::String => 1_u8,
        RuntimeEntryKind::IntVm => 2_u8,
        RuntimeEntryKind::Constant => 3_u8,
        RuntimeEntryKind::Resource => 4_u8,
    }
}

/// Logical id of one sealed entry for the image content key
/// (`KeyDomain::RuntimeImage`): the entry slot. The slot is unique
/// per image, so the key of slot A never opens slot B; the domain
/// separates image keys from DEX-unit keys with the same id. The
/// spelling must match on the sealing side (host) and the revealing
/// side (`.so`); both live in this module, so it cannot drift.
fn sealed_entry_logical_id(slot: u32) -> String {
    format!("runtime-entry:{slot}")
}

/// Associated data for one sealed entry. Both sides (seal and
/// reveal) live in this module, so there is no second copy to
/// keep in sync: domain || len(app) u64 LE || app || len(build)
/// u64 LE || build || kind byte || slot u32 LE || digest.
/// Binding the digest binds the plaintext identity, so a seal cut
/// for one entry cannot be transplanted onto another entry, slot or
/// build — the tag stops verifying.
fn sealed_entry_aad(
    application_id: &str,
    build_id: &str,
    kind: RuntimeEntryKind,
    slot: u32,
    digest: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        SEALED_ENTRY_AAD_DOMAIN_OBFUSCATED.len() + application_id.len() + build_id.len() + 41 + 32,
    );
    aad.extend_from_slice(&deobfuscate_seeded(
        SEALED_ENTRY_AAD_DOMAIN_OBFUSCATED,
        SEALED_ENTRY_AAD_DOMAIN_SEED,
    ));
    append_component(&mut aad, application_id.as_bytes());
    append_component(&mut aad, build_id.as_bytes());
    aad.push(kind_byte(kind));
    aad.extend_from_slice(&slot.to_le_bytes());
    aad.extend_from_slice(digest);
    aad
}

fn append_component(output: &mut Vec<u8>, component: &[u8]) {
    output.extend_from_slice(&(component.len() as u64).to_le_bytes());
    output.extend_from_slice(component);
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
            return Err(RuntimeError::obfuscated(
                MSG_RESOURCE_IS_OUTSIDE_THE_BOUNDED_ASSET_CONTRACT,
            ));
        }
        if self.resource_slot(path)?.is_some() {
            return Err(RuntimeError::obfuscated(MSG_DUPLICATE_PROTECTED_RESOURCE));
        }
        let metadata = ResourceMetadata {
            encrypted: false,
            path: path.into(),
            // The digest binds path AND bytes: two assets with identical
            // content but different paths have different bindings, so a
            // bundle for one path is refused under the other's slot.
            digest: resource_digest(path, &bytes),
            application_id: self.application_id.clone(),
            build_id: self.build_id.clone(),
        };
        let encoded = serde_json::to_vec(&metadata)
            .map_err(|_| RuntimeError::obfuscated(MSG_RESOURCE_BINDING_ENCODING_FAILED))?;
        self.insert(slot, RuntimeEntryKind::Resource, &encoded)?;
        // Option B: the asset itself is stored in the clear. The returned
        // bytes are the asset bytes unchanged — there is no encrypted
        // bundle anymore. The binding (path + digest + build identity)
        // lives in the image entry and is checked by `decrypt_resource`.
        Ok(bytes)
    }

    /// Grupo 4 (O4): seal one app asset with AEAD and bind it
    /// in the image. The key is the per-asset content key
    /// (`KeyDomain::Resource`, logical id `resource:<path>`)
    /// derived from the build's content schedule — the same
    /// family that seals the packed DEX units, domain-separated
    /// so a DEX key never opens an asset and one asset's key
    /// never opens another. The returned bytes are the sealed
    /// container that ships in place of the asset; the metadata
    /// entry keeps only the path and the plaintext digest.
    /// # Errors
    /// Rejects a non-`assets/` path, an asset over 1 MiB, a
    /// duplicate path, and any sealing failure.
    pub fn protect_resource_encrypted(
        &mut self,
        slot: u32,
        path: &str,
        bytes: &[u8],
        schedule: &KeySchedule,
    ) -> Result<Vec<u8>> {
        if !path.starts_with("assets/")
            || bytes.len() > 1024 * 1024
            || path
                .split('/')
                .any(|segment| segment.is_empty() || segment == "." || segment == "..")
        {
            return Err(RuntimeError::obfuscated(
                MSG_RESOURCE_IS_OUTSIDE_THE_BOUNDED_ASSET_CONTRACT,
            ));
        }
        if self.resource_slot(path)?.is_some() {
            return Err(RuntimeError::obfuscated(MSG_DUPLICATE_PROTECTED_RESOURCE));
        }
        let sealed = seal(
            schedule,
            ContainerKind::Resource,
            &format!("resource:{path}"),
            bytes,
        )
        .map_err(|_| RuntimeError::obfuscated(MSG_RESOURCE_BINDING_ENCODING_FAILED))?;
        let metadata = ResourceMetadata {
            encrypted: true,
            path: path.into(),
            digest: resource_digest(path, bytes),
            application_id: self.application_id.clone(),
            build_id: self.build_id.clone(),
        };
        let encoded = serde_json::to_vec(&metadata)
            .map_err(|_| RuntimeError::obfuscated(MSG_RESOURCE_BINDING_ENCODING_FAILED))?;
        self.insert(slot, RuntimeEntryKind::Resource, &encoded)?;
        Ok(sealed)
    }

    /// Whether the resource at `slot` is AEAD-sealed (Grupo 4
    /// O4) rather than clear-but-bound (the legacy option-B
    /// binding). The runtime open dispatches on this: a sealed
    /// asset is never served through the clear path.
    /// # Errors
    /// Rejects an unknown or malformed slot.
    pub fn resource_is_encrypted(&self, slot: u32) -> Result<bool> {
        Ok(self.resource_metadata(slot)?.encrypted)
    }

    fn resource_metadata(&self, slot: u32) -> Result<ResourceMetadata> {
        let bytes = self.read(slot, RuntimeEntryKind::Resource)?;
        serde_json::from_slice(bytes.as_slice())
            .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_RESOURCE_BINDING))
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
                return Err(RuntimeError::obfuscated(MSG_AMBIGUOUS_RESOURCE_BINDING));
            }
        }
        Ok(found)
    }

    /// Read a resource and verify its binding. The bytes must match the
    /// stored digest *and* the stored build identity, so a bundle from
    /// another build is refused.
    pub fn decrypt_resource(&self, slot: u32, bytes: &[u8]) -> Result<SensitiveBytes> {
        let metadata = self.resource_metadata(slot)?;
        if metadata.encrypted
            || metadata.application_id != self.application_id
            || metadata.build_id != self.build_id
            || bytes.len() > 1024 * 1024 + 4096
            || resource_digest(&metadata.path, bytes) != metadata.digest
        {
            return Err(RuntimeError::obfuscated(
                MSG_RESOURCE_ARTIFACT_BINDING_FAILED,
            ));
        }
        Ok(SensitiveBytes::new(bytes.to_vec()))
    }

    /// Grupo 4 (O4): open one AEAD-sealed asset under the
    /// schedule derived for this call. The container tag, the
    /// path-bound logical id and the stored plaintext digest
    /// must all verify; any mismatch fails closed and yields
    /// no plaintext. The plaintext crosses to Java only as the
    /// stream the app asked for; the key that opened it lives
    /// in the caller's `Zeroizing` derivation and is dropped
    /// with the schedule.
    /// # Errors
    /// Rejects a clear (unencrypted) slot, a foreign build, an
    /// oversized container, and any authentication failure.
    pub fn decrypt_resource_encrypted(
        &self,
        slot: u32,
        bytes: &[u8],
        schedule: &KeySchedule,
    ) -> Result<SensitiveBytes> {
        let metadata = self.resource_metadata(slot)?;
        if !metadata.encrypted
            || metadata.application_id != self.application_id
            || metadata.build_id != self.build_id
            || bytes.len() > 1024 * 1024 + 4096
        {
            return Err(RuntimeError::obfuscated(
                MSG_RESOURCE_ARTIFACT_BINDING_FAILED,
            ));
        }
        let plaintext = open(
            schedule,
            ContainerKind::Resource,
            &format!("resource:{}", metadata.path),
            bytes,
        )
        .map_err(|_| RuntimeError::obfuscated(MSG_RESOURCE_ARTIFACT_BINDING_FAILED))?;
        if resource_digest(&metadata.path, &plaintext) != metadata.digest {
            return Err(RuntimeError::obfuscated(
                MSG_RESOURCE_ARTIFACT_BINDING_FAILED,
            ));
        }
        Ok(SensitiveBytes::new(plaintext))
    }

    pub fn validate(&self) -> Result<()> {
        if (self.schema != RUNTIME_IMAGE_SCHEMA && self.schema != RUNTIME_IMAGE_SCHEMA_SEALED)
            || self.entries.is_empty()
            || self.entries.len() > MAX_ENTRIES
            || self.guard_key.is_some() != self.guard_binding.is_some()
        {
            return Err(RuntimeError::obfuscated(
                MSG_INVALID_RUNTIME_IMAGE_SCHEMA_OR_INVENTORY,
            ));
        }
        let mut slots = std::collections::BTreeSet::new();
        let mut total = 0usize;
        for entry in &self.entries {
            if !slots.insert(entry.slot) || entry.plaintext.len() > MAX_ENTRY_BYTES {
                return Err(RuntimeError::obfuscated(
                    MSG_INVALID_RUNTIME_ENTRY_OR_DUPLICATE_SLOT,
                ));
            }
            if entry.is_sealed() {
                // Schema 3, structural checks only: the digest covers
                // the plaintext, which is not available until the seal
                // opens — `reveal_sealed_entries` verifies it then.
                // A seal on a schema-2 image, or on a kind that stays
                // in clear, is a malformed image, not a legacy one.
                if self.schema != RUNTIME_IMAGE_SCHEMA_SEALED {
                    return Err(RuntimeError::obfuscated(
                        MSG_SEALED_RUNTIME_ENTRY_IN_AN_UNSEALED_IMAGE,
                    ));
                }
                if !matches!(
                    entry.kind,
                    RuntimeEntryKind::String | RuntimeEntryKind::IntVm
                ) {
                    return Err(RuntimeError::obfuscated(
                        MSG_SEALED_RUNTIME_ENTRY_OF_A_KIND_THAT_STAYS_IN_CLEAR,
                    ));
                }
                let Some(ciphertext) = entry.ciphertext.as_ref() else {
                    return Err(RuntimeError::obfuscated(
                        MSG_SEALED_RUNTIME_ENTRY_IS_MALFORMED,
                    ));
                };
                if !entry.plaintext.is_empty()
                    || entry.nonce.is_none()
                    || ciphertext.len() < 16
                    || ciphertext.len() > MAX_ENTRY_BYTES + 16
                {
                    return Err(RuntimeError::obfuscated(
                        MSG_SEALED_RUNTIME_ENTRY_IS_MALFORMED,
                    ));
                }
                total = total
                    .checked_add(ciphertext.len())
                    .ok_or(RuntimeError::obfuscated(MSG_RUNTIME_IMAGE_TOO_LARGE))?;
                continue;
            }
            if entry.nonce.is_some() {
                return Err(RuntimeError::obfuscated(
                    MSG_RUNTIME_ENTRY_CARRIES_A_NONCE_WITHOUT_A_SEAL,
                ));
            }
            if self.schema == RUNTIME_IMAGE_SCHEMA_SEALED
                && matches!(
                    entry.kind,
                    RuntimeEntryKind::String | RuntimeEntryKind::IntVm
                )
            {
                return Err(RuntimeError::obfuscated(
                    MSG_UNSEALED_VM_PROGRAM_OR_STRING_IN_A_SEALED_RUNTIME_IMAGE,
                ));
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
                return Err(RuntimeError::obfuscated(
                    MSG_RUNTIME_ENTRY_INTEGRITY_DIGEST_MISMATCH,
                ));
            }
            total = total
                .checked_add(entry.plaintext.len())
                .ok_or(RuntimeError::obfuscated(MSG_RUNTIME_IMAGE_TOO_LARGE))?;
        }
        if total > MAX_IMAGE_BYTES {
            return Err(RuntimeError::obfuscated(MSG_RUNTIME_IMAGE_TOO_LARGE));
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
        .map_err(|_| RuntimeError::obfuscated(MSG_RUNTIME_ENCODING_FAILED))?;
        let encoded = serde_json::to_vec(&canonical)
            .map_err(|_| RuntimeError::obfuscated(MSG_RUNTIME_ENCODING_FAILED))?;
        Ok(hex_lower(&sha256(&encoded)))
    }

    pub fn protect_string(&mut self, slot: u32, value: &str) -> Result<()> {
        self.insert(slot, RuntimeEntryKind::String, value.as_bytes())
    }

    pub fn protect_constant(&mut self, slot: u32, value: &ConstantValue) -> Result<()> {
        if matches!(value, ConstantValue::Bytes(_))
            || self.entries.iter().any(|entry| entry.slot == slot)
        {
            return Err(RuntimeError::obfuscated(
                MSG_UNSUPPORTED_OR_DUPLICATE_RUNTIME_CONSTANT,
            ));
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
            ConstantValue::Bytes(_) => Err(RuntimeError::obfuscated(
                MSG_UNSUPPORTED_RUNTIME_CONSTANT_TYPE,
            )),
        }
    }

    pub fn constant_value(&self, slot: u32) -> Result<ConstantValue> {
        self.validate()?;
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.slot == slot && entry.kind == RuntimeEntryKind::Constant)
            .ok_or(RuntimeError::obfuscated(
                MSG_RUNTIME_CONSTANT_SLOT_UNAVAILABLE,
            ))?;
        let value = decode_constant(&entry.plaintext)
            .map_err(|_| RuntimeError::obfuscated(MSG_RUNTIME_CONSTANT_DECODING_FAILED))?;
        if matches!(value, ConstantValue::Bytes(_)) {
            return Err(RuntimeError::obfuscated(
                MSG_UNSUPPORTED_RUNTIME_CONSTANT_TYPE,
            ));
        }
        Ok(value)
    }

    pub fn protect_int_vm(&mut self, slot: u32, method: &VmMethod) -> Result<()> {
        validate_int_method(method)?;
        // Option B: the opcode allocation derives from the build id
        // alone. No seed, no key schedule, no secret input.
        let allocation = OpcodeAllocation::derive_public(&self.build_id)
            .map_err(|_| RuntimeError::obfuscated(MSG_VM_OPCODE_ALLOCATION_FAILED))?;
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
            return Err(RuntimeError::obfuscated(
                MSG_VM_ALLOCATION_BELONGS_TO_ANOTHER_BUILD,
            ));
        }
        let stream = OpcodeStream::encode(&method.instructions, &allocation)
            .map_err(|_| RuntimeError::obfuscated(MSG_VM_ENCODING_FAILED))?;
        if stream
            .decode(&allocation)
            .map_err(|_| RuntimeError::obfuscated(MSG_VM_MAP_FAILED_ROUND_TRIP_VERIFICATION))?
            != method.instructions
        {
            return Err(RuntimeError::obfuscated(
                MSG_VM_MAP_CHANGED_INSTRUCTION_SEMANTICS,
            ));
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
        let encoded = serde_json::to_vec(&program)
            .map_err(|_| RuntimeError::obfuscated(MSG_VM_ENCODING_FAILED))?;
        self.insert(slot, RuntimeEntryKind::IntVm, &encoded)
    }

    /// Grupo 3 (M3): wipe every entry plaintext in place.
    /// The revealed image normally lives for the process
    /// (concurrent `&'static` readers; re-decrypting per use
    /// would require retaining the derivation ingredients,
    /// a worse exposure — documented in the Grupo 3
    /// report), so this exists for owners that do hold the
    /// image mutably and are done with it, and to pin the
    /// zeroization in tests.
    pub fn wipe_plaintext_entries(&mut self) {
        use zeroize::Zeroize as _;
        for entry in &mut self.entries {
            entry.plaintext.as_mut_slice().zeroize();
            entry.plaintext.clear();
        }
    }

    /// Seal every String and IntVm entry of this image under the
    /// per-entry image content keys (round 10 phase C, host side,
    /// build time). Each entry is sealed with its own key —
    /// `KeyDomain::RuntimeImage` with the entry slot as logical id —
    /// and a deterministic nonce bound to the entry and to the
    /// SHA-256 of its plaintext, the same recipe the `.so` replays
    /// at reveal time. The digest (over the plaintext) is kept and
    /// bound into the AEAD associated data, so a seal cannot move
    /// between entries, slots or builds.
    ///
    /// Constants and resources are left in the clear by design
    /// (plan §5): typed numeric constants are not secrets, and
    /// resources stay digest-bound. After sealing, `plaintext` is
    /// empty and the stored form carries only `ciphertext` + `nonce`;
    /// the image schema becomes 3 when at least one entry was sealed
    /// and stays 2 when there was nothing to seal. The sealed image
    /// is what the executor writes to the runtime configuration and
    /// what `build.rs` embeds in the `.so` — no plaintext of a
    /// sealed entry ever reaches the shipped library.
    /// # Errors
    /// Fails closed when the image is not schema 2 (sealing twice,
    /// or sealing an already sealed image, is a caller bug, not a
    /// no-op), or when any key/nonce derivation or seal fails.
    pub fn seal_entries(&mut self, schedule: &KeySchedule) -> Result<usize> {
        if self.schema != RUNTIME_IMAGE_SCHEMA {
            return Err(RuntimeError::obfuscated(
                MSG_RUNTIME_IMAGE_SEALING_REQUIRES_A_SCHEMA_2_IMAGE,
            ));
        }
        let mut sealed = 0_usize;
        for entry in &mut self.entries {
            if !matches!(
                entry.kind,
                RuntimeEntryKind::String | RuntimeEntryKind::IntVm
            ) {
                continue;
            }
            if entry.is_sealed() {
                return Err(RuntimeError::obfuscated(
                    MSG_RUNTIME_ENTRY_IS_ALREADY_SEALED,
                ));
            }
            let logical_id = sealed_entry_logical_id(entry.slot);
            let key = schedule
                .content_key_for(KeyDomain::RuntimeImage, &logical_id)
                .map_err(|_| {
                    RuntimeError::obfuscated(MSG_RUNTIME_IMAGE_SEAL_KEY_DERIVATION_FAILED)
                })?;
            let nonce = schedule
                .nonce_for(
                    KeyDomain::RuntimeImage,
                    &logical_id,
                    &sha256(&entry.plaintext),
                )
                .map_err(|_| {
                    RuntimeError::obfuscated(MSG_RUNTIME_IMAGE_SEAL_NONCE_DERIVATION_FAILED)
                })?;
            let aad = sealed_entry_aad(
                &self.application_id,
                &self.build_id,
                entry.kind,
                entry.slot,
                &entry.digest,
            );
            let ciphertext = seal_aead(&key, &nonce, &aad, &entry.plaintext)
                .map_err(|_| RuntimeError::obfuscated(MSG_RUNTIME_IMAGE_SEALING_FAILED))?;
            // Grupo 3 (M3): `clear()` alone left the sealed
            // plaintext bytes in the allocation's spare
            // capacity; zeroize first, then clear.
            {
                use zeroize::Zeroize as _;
                entry.plaintext.as_mut_slice().zeroize();
            }
            entry.plaintext.clear();
            entry.ciphertext = Some(ciphertext);
            entry.nonce = Some(nonce);
            sealed += 1;
        }
        if sealed > 0 {
            self.schema = RUNTIME_IMAGE_SCHEMA_SEALED;
        }
        self.validate()?;
        Ok(sealed)
    }

    /// Open every sealed entry of this image under the per-entry
    /// image content keys (round 10 phase C, `.so` side, reveal
    /// time). The key, nonce and associated data are re-derived
    /// exactly as `seal_entries` derived them; the tag verifies
    /// first, then the digest is verified over the recovered
    /// plaintext, then the deterministic nonce is checked against
    /// the stored one. A changed byte anywhere — ciphertext, tag,
    /// nonce, digest, slot or build identity — fails closed with
    /// the exact reason; a failure never yields plaintext.
    ///
    /// The open runs in two phases: every sealed entry is opened
    /// first, and only when all of them verify does the image
    /// change — a failure leaves the image exactly as sealed, never
    /// half-revealed. After a successful reveal the entries hold
    /// plaintext again, the sealed form is cleared, and the schema
    /// returns to 2: the revealed in-memory image is a plain
    /// schema-2 image (the schema names the stored form, and the
    /// stored form is gone). An image with no sealed entries is a
    /// no-op success.
    /// # Errors
    /// Fails closed on any authentication, digest or nonce mismatch,
    /// or on any key/nonce derivation failure.
    pub fn reveal_sealed_entries(&mut self, schedule: &KeySchedule) -> Result<usize> {
        // Grupo 3 (M3): staging plaintexts in zeroizing
        // buffers — if any entry fails, the already-opened
        // ones wipe on drop instead of lingering in freed
        // heap, and the copy into the entry wipes its source.
        let mut opened: Vec<(usize, Zeroizing<Vec<u8>>)> = Vec::new();
        for (index, entry) in self.entries.iter().enumerate() {
            let Some(ciphertext) = entry.ciphertext.as_ref() else {
                continue;
            };
            let Some(nonce) = entry.nonce.as_ref() else {
                return Err(RuntimeError::obfuscated(
                    MSG_SEALED_RUNTIME_ENTRY_IS_MISSING_ITS_NONCE,
                ));
            };
            let logical_id = sealed_entry_logical_id(entry.slot);
            let key = schedule
                .content_key_for(KeyDomain::RuntimeImage, &logical_id)
                .map_err(|_| {
                    RuntimeError::obfuscated(MSG_RUNTIME_IMAGE_REVEAL_KEY_DERIVATION_FAILED)
                })?;
            let aad = sealed_entry_aad(
                &self.application_id,
                &self.build_id,
                entry.kind,
                entry.slot,
                &entry.digest,
            );
            let plaintext = open_aead(&key, nonce, &aad, ciphertext).map_err(|_| {
                RuntimeError::obfuscated(MSG_SEALED_RUNTIME_IMAGE_ENTRY_AUTHENTICATION_FAILED)
            })?;
            if entry.digest
                != entry_digest(
                    &self.application_id,
                    &self.build_id,
                    entry.kind,
                    entry.slot,
                    &plaintext,
                )
            {
                return Err(RuntimeError::obfuscated(
                    MSG_SEALED_RUNTIME_IMAGE_ENTRY_INTEGRITY_DIGEST_MISMATCH,
                ));
            }
            let expected_nonce = schedule
                .nonce_for(KeyDomain::RuntimeImage, &logical_id, &sha256(&plaintext))
                .map_err(|_| {
                    RuntimeError::obfuscated(MSG_RUNTIME_IMAGE_REVEAL_NONCE_DERIVATION_FAILED)
                })?;
            if nonce != &expected_nonce {
                return Err(RuntimeError::obfuscated(
                    MSG_SEALED_RUNTIME_IMAGE_ENTRY_NONCE_MISMATCH,
                ));
            }
            opened.push((index, Zeroizing::new(plaintext)));
        }
        for (index, plaintext) in &opened {
            let entry = &mut self.entries[*index];
            entry.plaintext.clone_from(plaintext.as_ref());
            entry.ciphertext = None;
            entry.nonce = None;
        }
        let revealed = opened.len();
        if revealed > 0 {
            // The stored sealed form is gone: the revealed image is
            // a plain schema-2 image, and `validate()` holds it to
            // the schema-2 contract (digests over plaintext).
            self.schema = RUNTIME_IMAGE_SCHEMA;
            self.validate()?;
        }
        Ok(revealed)
    }

    fn insert(&mut self, slot: u32, kind: RuntimeEntryKind, plaintext: &[u8]) -> Result<()> {
        if plaintext.len() > MAX_ENTRY_BYTES / 2
            || self.entries.iter().any(|entry| entry.slot == slot)
        {
            return Err(RuntimeError::obfuscated(
                MSG_RUNTIME_ENTRY_TOO_LARGE_OR_DUPLICATE_SLOT,
            ));
        }
        let digest = entry_digest(&self.application_id, &self.build_id, kind, slot, plaintext);
        self.entries.push(RuntimeEntry {
            slot,
            kind,
            plaintext: plaintext.to_vec(),
            digest,
            ciphertext: None,
            nonce: None,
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
    /// A sealed entry (schema 3) fails here with the exact reason
    /// until `reveal_sealed_entries` opens it: there is no plaintext
    /// to return yet, and returning the ciphertext as if it were
    /// plaintext would silently hand the caller garbage.
    fn read(&self, slot: u32, kind: RuntimeEntryKind) -> Result<SensitiveBytes> {
        self.validate()?;
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.slot == slot && entry.kind == kind)
            .ok_or(RuntimeError::obfuscated(
                MSG_RUNTIME_SLOT_OR_TYPE_UNAVAILABLE,
            ))?;
        if entry.is_sealed() {
            return Err(RuntimeError::obfuscated(MSG_RUNTIME_IMAGE_ENTRY_IS_SEALED));
        }
        Ok(SensitiveBytes::new(entry.plaintext.clone()))
    }

    /// Read a stored string. Historical name: no decryption takes place.
    pub fn decrypt_string(&self, slot: u32) -> Result<Zeroizing<String>> {
        let plaintext = self.read(slot, RuntimeEntryKind::String)?;
        let value = std::str::from_utf8(plaintext.as_slice())
            .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_RUNTIME_STRING))?;
        Ok(Zeroizing::new(value.to_owned()))
    }

    pub fn authenticate(&self) -> Result<()> {
        self.validate()?;
        for entry in &self.entries {
            // Sealed entries authenticate at reveal: their digest is
            // verified over the recovered plaintext when the seal
            // opens. Checking them here would demand plaintext that
            // does not exist yet.
            if entry.is_sealed() {
                continue;
            }
            let _ = self.read(entry.slot, entry.kind)?;
        }
        Ok(())
    }

    pub fn execute_int_vm(&self, slot: u32, arguments: &[i32]) -> Result<i32> {
        if arguments.len() > 16 {
            return Err(RuntimeError::obfuscated(MSG_VM_ARGUMENT_LIMIT_EXCEEDED));
        }
        let bytes = self.read(slot, RuntimeEntryKind::IntVm)?;
        let program: IntProgram = serde_json::from_slice(bytes.as_slice())
            .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_VM_PROGRAM))?;
        let instructions = program
            .stream
            .decode(&program.allocation)
            .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_VM_BYTECODE))?;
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
        .map_err(|_| RuntimeError::obfuscated(MSG_VM_EXECUTION_REJECTED))?;
        match result.value {
            VmValue::Int(value) => Ok(value),
            _ => Err(RuntimeError::obfuscated(MSG_VM_RESULT_IS_NOT_AN_INTEGER)),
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
            return Err(RuntimeError::obfuscated(
                MSG_UNSUPPORTED_RUNTIME_CONSTANT_TYPE,
            ));
        }
    }
    Ok(encoded)
}

fn decode_constant(bytes: &[u8]) -> Result<ConstantValue> {
    let (tag, payload) = bytes
        .split_first()
        .ok_or(RuntimeError::obfuscated(MSG_INVALID_RUNTIME_CONSTANT))?;
    let take = |len: usize| -> Result<[u8; 8]> {
        if payload.len() != len {
            return Err(RuntimeError::obfuscated(MSG_INVALID_RUNTIME_CONSTANT));
        }
        let mut out = [0_u8; 8];
        out[..len].copy_from_slice(payload);
        Ok(out)
    };
    Ok(match tag {
        1 => {
            if payload.len() != 1 || payload[0] > 1 {
                return Err(RuntimeError::obfuscated(MSG_INVALID_RUNTIME_CONSTANT));
            }
            ConstantValue::Bool(payload[0] == 1)
        }
        2 => ConstantValue::I32(i32::from_le_bytes(
            take(4)?[..4]
                .try_into()
                .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_RUNTIME_CONSTANT))?,
        )),
        3 => ConstantValue::I64(i64::from_le_bytes(take(8)?)),
        4 => ConstantValue::F32(f32::from_bits(u32::from_le_bytes(
            take(4)?[..4]
                .try_into()
                .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_RUNTIME_CONSTANT))?,
        ))),
        5 => ConstantValue::F64(f64::from_bits(u64::from_le_bytes(take(8)?))),
        _ => return Err(RuntimeError::obfuscated(MSG_INVALID_RUNTIME_CONSTANT)),
    })
}

#[derive(Serialize, Deserialize)]
struct ResourceMetadata {
    /// Grupo 4 (O4): the asset bytes are an AEAD container,
    /// not clear-but-bound. Absent in pre-Grupo-4 metadata,
    /// which parses as clear (`false`).
    #[serde(default)]
    encrypted: bool,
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
        return Err(RuntimeError::obfuscated(
            MSG_VM_METHOD_OUTSIDE_SUPPORTED_INTEGER_RUNTIME_CONTRACT,
        ));
    }
    method
        .validate()
        .map_err(|_| RuntimeError::obfuscated(MSG_INVALID_VM_METHOD))?;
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
            _ => {
                return Err(RuntimeError::obfuscated(
                    MSG_UNSUPPORTED_INTEGER_VM_OPERATION,
                ))
            }
        }
    }
    Ok(())
}

#[path = "runtime_vm_evidence.rs"]
mod vm_evidence;
pub use vm_evidence::RuntimeVmEvidence;

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use nexora_shield_crypto::{derive_content_root, BuildIdentity};
    use nexora_shield_vm::{ConstantPool, VmInstruction as I, VmMethod, VmRegister as R};

    fn test_identity() -> BuildIdentity {
        BuildIdentity::new("dev.nexora.seal", "seal-build").expect("identity")
    }

    fn test_schedule() -> KeySchedule {
        let identity = test_identity();
        let root = derive_content_root(&[0x42_u8; 32], b"per-build constants", &identity)
            .expect("content root");
        KeySchedule::new(root.as_ref(), identity).expect("schedule")
    }

    fn other_schedule() -> KeySchedule {
        let identity = test_identity();
        let root = derive_content_root(&[0x24_u8; 32], b"per-build constants", &identity)
            .expect("other content root");
        KeySchedule::new(root.as_ref(), identity).expect("schedule")
    }

    fn add_method() -> VmMethod {
        VmMethod {
            method_idx: 0,
            register_count: 3,
            parameter_registers: vec![R(1), R(2)],
            constants: ConstantPool::default(),
            handlers: vec![],
            instructions: vec![
                I::Add {
                    dst: R(0),
                    left: R(1),
                    right: R(2),
                },
                I::Return { src: R(0) },
            ],
        }
    }

    fn mixed_image() -> RuntimeImage {
        let mut image = RuntimeImage::new(test_identity()).expect("image");
        image
            .protect_string(0, "sealed secret string")
            .expect("protect string");
        image.protect_int_vm(1, &add_method()).expect("protect vm");
        image
            .protect_constant(2, &ConstantValue::I32(41))
            .expect("protect constant");
        image
            .protect_resource(3, "assets/data.bin", b"resource bytes".to_vec())
            .expect("protect resource");
        image
    }

    #[test]
    fn seal_reveal_round_trip_restores_string_and_vm_program() {
        let mut image = mixed_image();
        let schedule = test_schedule();
        let sealed = image.seal_entries(&schedule).expect("seal");
        assert_eq!(sealed, 2);
        assert_eq!(image.schema, RUNTIME_IMAGE_SCHEMA_SEALED);
        // Sealed entries carry no plaintext; constants and resources
        // stay in the clear, exactly as the plan requires.
        assert_eq!(image.entries[0].plaintext.len(), 0);
        assert!(image.entries[0].ciphertext.is_some());
        assert!(image.entries[0].nonce.is_some());
        assert_eq!(image.entries[1].plaintext.len(), 0);
        assert!(image.entries[1].ciphertext.is_some());
        assert_ne!(image.entries[2].plaintext.len(), 0);
        assert!(image.entries[2].ciphertext.is_none());
        assert_ne!(image.entries[3].plaintext.len(), 0);
        assert!(image.entries[3].ciphertext.is_none());
        // The digests still cover the original plaintext.
        let original = mixed_image();
        assert_eq!(image.entries[0].digest, original.entries[0].digest);
        assert_eq!(image.entries[1].digest, original.entries[1].digest);

        let revealed = image.reveal_sealed_entries(&schedule).expect("reveal");
        assert_eq!(revealed, 2);
        // The revealed in-memory image is a plain schema-2 image.
        assert_eq!(image.schema, RUNTIME_IMAGE_SCHEMA);
        assert_eq!(image.entries, original.entries);
        assert_eq!(
            image.decrypt_string(0).expect("string").as_str(),
            "sealed secret string"
        );
        assert_eq!(image.execute_int_vm(1, &[40, 2]).expect("vm"), 42);
        assert_eq!(image.constant_bits(2).expect("constant"), 41);
        image.authenticate().expect("authenticate");
    }

    #[test]
    fn wipe_plaintext_entries_empties_every_entry() {
        // Grupo 3 (M3): the explicit wipe leaves no entry
        // plaintext behind (zeroized, then cleared).
        let mut image = mixed_image();
        assert!(image.entries.iter().any(|e| !e.plaintext.is_empty()));
        image.wipe_plaintext_entries();
        assert!(image.entries.iter().all(|e| e.plaintext.is_empty()));
    }

    #[test]
    fn sealed_image_hides_plaintext_from_its_serialized_form() {
        let mut image = mixed_image();
        image.seal_entries(&test_schedule()).expect("seal");
        let serialized = serde_json::to_vec(&image).expect("serialize");
        // The shipped form is what `build.rs` embeds in the `.so`:
        // no 64-byte probe of any protected plaintext may appear in
        // it, while the (clear) constant and resource still do.
        for probe in [
            b"sealed secret string".as_slice(),
            image.entries[1]
                .ciphertext
                .as_ref()
                .expect("ciphertext")
                .as_slice(),
        ] {
            assert!(
                !serialized
                    .windows(probe.len())
                    .any(|window| window == probe)
                    || probe.len() < 8,
                "sealed bytes leaked into the serialized image"
            );
        }
        let string_probe = b"sealed secret string";
        assert!(
            !serialized
                .windows(string_probe.len())
                .any(|window| window == string_probe),
            "protected string plaintext is recoverable from the sealed image"
        );
        // The VM program JSON (the plaintext form) is gone too: the
        // sealed entry's stored bytes are ciphertext, not the program.
        let program_json =
            serde_json::to_vec(&mixed_image().entries[1].plaintext).expect("program json");
        assert!(
            program_json.len() < 64
                || !serialized
                    .windows(64)
                    .any(|window| window == &program_json[..64]),
            "VM program plaintext is recoverable from the sealed image"
        );
    }

    #[test]
    fn sealed_entries_fail_closed_before_reveal_and_authenticate_structurally() {
        let mut image = mixed_image();
        image.seal_entries(&test_schedule()).expect("seal");
        // The sealed image itself is valid: structure + commitment
        // hold before any key exists in the process.
        image.validate().expect("sealed validate");
        image.authenticate().expect("sealed authenticate");
        // But no sealed entry reads as plaintext yet.
        let error = image
            .decrypt_string(0)
            .expect_err("sealed string must not read");
        assert_eq!(error.0, "runtime image entry is sealed");
        let error = image
            .execute_int_vm(1, &[1, 2])
            .expect_err("sealed VM program must not execute");
        assert_eq!(error.0, "runtime image entry is sealed");
        // Clear entries still work while the image is sealed.
        assert_eq!(image.constant_bits(2).expect("constant"), 41);
    }

    #[test]
    fn tampered_seal_fails_closed_with_the_exact_reason_and_leaves_the_image_sealed() {
        let schedule = test_schedule();
        for tamper in ["ciphertext", "tag", "nonce", "digest"] {
            let mut image = mixed_image();
            image.seal_entries(&schedule).expect("seal");
            match tamper {
                "ciphertext" => {
                    let sealed = image.entries[0].ciphertext.as_mut().expect("ciphertext");
                    sealed[0] ^= 0x01;
                }
                "tag" => {
                    let sealed = image.entries[1].ciphertext.as_mut().expect("ciphertext");
                    let last = sealed.len() - 1;
                    sealed[last] ^= 0x01;
                }
                "nonce" => {
                    image.entries[0].nonce.as_mut().expect("nonce")[0] ^= 0x01;
                }
                "digest" => {
                    image.entries[0].digest[0] ^= 0x01;
                }
                _ => unreachable!(),
            }
            let error = image
                .reveal_sealed_entries(&schedule)
                .expect_err("tampered seal must fail");
            assert!(
                error.0.contains("authentication failed") || error.0.contains("nonce mismatch"),
                "unexpected error for {tamper}: {error}"
            );
            // Two-phase reveal: a failed open leaves the image exactly
            // as sealed, never half-revealed.
            assert!(image.entries[0].is_sealed());
            assert!(image.entries[1].is_sealed());
            assert_eq!(image.entries[0].plaintext.len(), 0);
        }
    }

    #[test]
    fn seal_binds_slot_and_build_so_a_seal_cannot_move() {
        let schedule = test_schedule();
        let mut image = mixed_image();
        image.seal_entries(&schedule).expect("seal");
        // The seal of slot 0 does not open as slot 1: the slot is
        // the logical id and sits in the associated data.
        let mut swapped = image.clone();
        let slot0 = swapped.entries[0].clone();
        swapped.entries[1].ciphertext = slot0.ciphertext;
        swapped.entries[1].nonce = slot0.nonce;
        assert!(swapped.reveal_sealed_entries(&schedule).is_err());
        // A seal from another build does not open either.
        let mut foreign = RuntimeImage::new(
            BuildIdentity::new("dev.nexora.seal", "other-build").expect("identity"),
        )
        .expect("image");
        foreign
            .protect_string(0, "sealed secret string")
            .expect("protect");
        foreign.seal_entries(&schedule).expect("seal");
        assert!(foreign.reveal_sealed_entries(&other_schedule()).is_err());
        // And a different signing certificate derives different keys:
        // the right schedule opens, the other schedule does not.
        assert!(image.reveal_sealed_entries(&other_schedule()).is_err());
        assert_eq!(
            image
                .reveal_sealed_entries(&schedule)
                .expect("right schedule opens"),
            2
        );
    }

    #[test]
    fn schema2_images_still_read_and_serialize_as_before() {
        let image = mixed_image();
        let fingerprint = image.fingerprint().expect("fingerprint");
        let serialized = serde_json::to_vec(&image).expect("serialize");
        // No seal fields in a schema-2 serialization: the fingerprint
        // of a legacy image is byte-identical to before phase C.
        assert!(!serialized.windows(11).any(|w| w == b"ciphertext"));
        assert!(!serialized.windows(5).any(|w| w == b"nonce"));
        let rebuilt: RuntimeImage = serde_json::from_slice(&serialized).expect("deserialize");
        assert_eq!(rebuilt, image);
        assert_eq!(rebuilt.fingerprint().expect("fingerprint"), fingerprint);
        // An old JSON document without the new fields still parses:
        // `ciphertext`/`nonce` default to absent.
        let legacy = serde_json::json!({
            "schema": 2,
            "application_id": "dev.nexora.seal",
            "build_id": "seal-build",
            "entries": [{
                "slot": 0,
                "kind": "String",
                "plaintext": [104, 105],
                "digest": image.entries[0].digest,
            }],
            "guard_key": null,
            "guard_binding": null,
        });
        let parsed: RuntimeImage = serde_json::from_value(legacy).expect("legacy document parses");
        assert_eq!(parsed.schema, 2);
        assert!(!parsed.entries[0].is_sealed());
    }

    #[test]
    fn schema_contract_rejects_mixed_and_misplaced_seals() {
        // Sealing twice is a caller bug, not a no-op.
        let mut image = mixed_image();
        image.seal_entries(&test_schedule()).expect("seal");
        assert!(image.seal_entries(&test_schedule()).is_err());
        // A schema-3 image with a clear String entry is malformed.
        let mut clear_string = mixed_image();
        clear_string.schema = RUNTIME_IMAGE_SCHEMA_SEALED;
        assert!(clear_string.validate().is_err());
        // A seal on a Constant entry is malformed.
        let mut sealed_constant = mixed_image();
        sealed_constant.entries[2].ciphertext = Some(vec![0_u8; 32]);
        sealed_constant.entries[2].nonce = Some([0_u8; 24]);
        sealed_constant.schema = RUNTIME_IMAGE_SCHEMA_SEALED;
        assert!(sealed_constant.validate().is_err());
        // A seal on a schema-2 image is malformed.
        let mut sealed_v2 = mixed_image();
        sealed_v2.entries[0].ciphertext = Some(vec![0_u8; 32]);
        sealed_v2.entries[0].nonce = Some([0_u8; 24]);
        assert!(sealed_v2.validate().is_err());
        // A nonce without a seal is malformed.
        let mut nonce_only = mixed_image();
        nonce_only.entries[0].nonce = Some([0_u8; 24]);
        assert!(nonce_only.validate().is_err());
    }

    #[test]
    fn seal_with_no_sealable_entries_is_a_noop() {
        let mut image = RuntimeImage::new(test_identity()).expect("image");
        image
            .protect_constant(0, &ConstantValue::I32(7))
            .expect("constant");
        assert_eq!(image.seal_entries(&test_schedule()).expect("seal"), 0);
        assert_eq!(image.schema, RUNTIME_IMAGE_SCHEMA);
        assert_eq!(image.constant_bits(0).expect("constant"), 7);
    }
}
