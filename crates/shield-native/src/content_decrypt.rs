//! Runtime content decryption for `.dat` v2 (round 10 phase A, piece A3).
//!
//! This is the native half of the v2 open: the host-side packer
//! (`shield-core::packer::pack_dex_v2`) seals each DEX unit with a
//! per-unit content key, and this module re-derives that key in the
//! `.so` at boot and opens the seal. It is the exact mirror of the
//! packer — same header layout (57 B legacy, 89 B wrapped), same
//! associated data, same checks in the same order — so a `.dat` the
//! protector emits opens here, and nothing else does.
//!
//! # The white-box-wrapped key (round 11 Fase A, tarea 2)
//!
//! The executor now emits v2 units with the per-unit content key
//! wrapped in the header (bytes 57..89, same magic `NXPK0002`,
//! same version `2`): the wrapped key is unwrapped here, per unit,
//! at open time, with tables rebuilt from the run's schedule and
//! per-build constants (`KeySchedule::white_box_tables`), and the
//! unwrapped key opens the AEAD and is zeroed immediately after —
//! it lives only inside the block that calls `open_aead`, never
//! past it. Legacy 57-byte-header units (already-protected
//! artifacts, no wrapped key) still open through the direct
//! derivation path, so re-protection is not required. Layout
//! detection is by total length; a wrapped unit and a legacy unit
//! are indistinguishable in magic and version by design.
//!
//! The white-box key itself is HKDF-derived from the content root
//! (`KeyDomain::WhiteBoxWrap`), so the wrapping raises the cost of
//! static extraction — the wrapping key lives only as 221,184 B of
//! tables, never as a flat value — rather than removing the
//! derivation path. The tables are rebuilt per open (per unit, per
//! lineage attempt); they are never cached and never written out.
//!
//! # The key never leaves native memory
//!
//! The content root is derived per call from three ingredients
//! (plan §3.1): the SHA-256 of the signing certificate the stub
//! passes in, the per-build derivation constants the `.so` reads
//! back from its own compiled runtime image, and the build identity
//! the image carries. The root and every per-unit key live in
//! `Zeroizing` buffers that are dropped (zeroed) when the open
//! returns; no key is cached, no key is written to disk, no key is
//! logged, and no key crosses to Java — only the decrypted DEX
//! bytes cross the JNI boundary, because the class loader needs
//! them. A failed open yields one generic error
//! (`"packed DEX failed to open"`), never the internal cause: a
//! wrong certificate, a tampered seal and a corrupt header are
//! indistinguishable from outside.
//!
//! # Per-build constants (plan §3.1, ingredient 2)
//!
//! The constants are the four diversified native-constant words the
//! executor binds into the runtime image (slots 4096–4099) when
//! diversity is on, read back here with `RuntimeImage::constant_bits`
//! and combined in slot order — the byte-exact recipe the host side
//! uses in `AndroidRuntimePlan::derivation_build_constants`, so
//! packer and stub agree. The words live scattered across four
//! separate image entries in the compiled `.so`, never as one
//! literal; the HKDF-SHA256 of `derive_content_root` (HMAC, whose
//! compression XORs the key with its pads) is the combination step
//! the plan calls "XOR + HKDF". No extra transform is applied on
//! top of the host recipe: the A2 packer recipe is the binding
//! contract, and any unilateral change here would break every v2
//! `.dat` already packed. With diversity off there is no bound
//! material, so the constants fall back to the same SHA-256 over
//! the build identity the host side uses
//! (`"NexoraShield:C:build-constants-fallback:v1"` + length-prefixed
//! application id + build id) — deterministic and reproducible,
//! recorded by the executor as the weaker recipe.
//!
//! # Certificate lineage v3 (plan §3.4)
//!
//! The stub passes every certificate hash of the APK's signing
//! lineage (v3 proof-of-rotation), and the open tries each one
//! until a root derives whose AEAD tag verifies. A rotated
//! certificate opens; a certificate outside the lineage does not.
//! The order is the stub's order; the first success wins.
//!
//! # Poison hook (phase D, implemented here; the decision is phase D's)
//!
//! `poison_content_derivation` is the point phase D calls when
//! fused high-confidence RASP signals fire. There is no cached key
//! to corrupt — keys are derived per call and dropped — so the
//! poison is a process-lifetime refusal to derive: once set, every
//! open fails closed and the flag cannot be cleared in the life of
//! the process. Phase D owns the decision of *when* to call it
//! (the fused gate in `nexora-shield-rasp`, applied by
//! `RuntimeApkGuard::apply_response`); this module owns the
//! *mechanism*.
//!
//! A caller that does hold derived key material in a buffer can
//! destroy it in place with [`corrupt_key_material`]: the buffer
//! is zeroed first and then overwritten with deterministic garbage
//! from a fixed stream, so a later memory dump sees garbage, not
//! a tell-tale zeroed region and not the key. There is no such
//! buffer in this module's own opens — the keys live in
//! `Zeroizing` locals dropped on return — so the poison flag is
//! the operative mechanism here, and the helper exists for
//! callers that hold material across the corruption point.

use crate::obfuscated_messages::{
    MSG_PACKED_DEX_FAILED_TO_OPEN, MSG_RESOURCE_ARTIFACT_BINDING_FAILED,
    MSG_SEALED_RUNTIME_IMAGE_FAILED_TO_OPEN,
};
use crate::runtime_image::{RuntimeEntry, RuntimeError, RuntimeImage};
use nexora_shield_crypto::{
    deobfuscate_seeded, derive_content_root_gated, open_aead, sha256, unwrap_wrapped_content_key,
    BuildIdentity, ContentKeyGate, KeyDomain, KeySchedule,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use zeroize::Zeroizing;

/// Magic at the start of every v2 packed `.dat` asset. Must match
/// `shield-core::packer::PACKER_MAGIC_V2` byte for byte.
pub const PACKED_DEX_V2_MAGIC: &[u8; 8] = b"NXPK0002";
/// Format version carried in the v2 header. Must match the packer.
pub const PACKED_DEX_V2_VERSION: u8 = 2;
/// v2 header size: magic (8) + version (1) + salt (16) + nonce (24)
/// + plaintext length (4) + FNV-1a-32 of the plaintext (4).
pub const PACKED_DEX_V2_HEADER_LEN: usize = 57;
/// Length of the white-box-wrapped content key appended to a v2
/// header by the round-11 Fase A wrapping layer (32 B, at header
/// bytes 57..89). Must match the packer
/// (`shield-core::packer::PACKER_WRAPPED_KEY_LEN_V2`).
pub const PACKED_DEX_V2_WRAPPED_KEY_LEN: usize = 32;
/// v2 header size with the white-box-wrapped key field:
/// [`PACKED_DEX_V2_HEADER_LEN`] + [`PACKED_DEX_V2_WRAPPED_KEY_LEN`].
pub const PACKED_DEX_V2_HEADER_LEN_WB: usize = 89;
/// Length of the Poly1305 tag appended to a v2 body.
pub const PACKED_DEX_V2_TAG_LEN: usize = 16;
/// Length of the per-build salt in the v2 header.
pub const PACKED_DEX_V2_SALT_LEN: usize = 16;
/// Length of the XChaCha20-Poly1305 nonce in the v2 header.
pub const PACKED_DEX_V2_NONCE_LEN: usize = 24;
/// Maximum size of one DEX unit accepted by the packer. Must match
/// the packer limit.
pub const MAX_PACKED_DEX_BYTES: usize = 64 * 1024 * 1024;
/// Runtime-image slots carrying the four diversified native-constant
/// words (plan §3.1, ingredient 2). Must match the executor's
/// binding (`shield-core::runtime_diversity::NATIVE_CONSTANT_SLOTS`).
pub const NATIVE_CONSTANT_SLOTS: [u32; 4] = [4096, 4097, 4098, 4099];
/// Reserved image slot for the Play Integrity install wiring
/// (round 11 Fase D, PLAN-ROUND-11.md §6.5): the Google Cloud
/// project number the stub passes to `nInstallPlayIntegrity`,
/// as an `I64` `Constant` entry. `0` means none — a
/// Play-distributed app needs no number
/// (`play_integrity.rs`). The executor always binds this slot
/// (default `0`); the number itself comes from the protector
/// user, never from the repo. Must match the executor's
/// binding (`shield-core::runtime_diversity::
/// ATTESTATION_CLOUD_PROJECT_SLOT`).
pub const ATTESTATION_CLOUD_PROJECT_SLOT: u32 = 4100;
/// Reserved image slot for the Play Integrity install wiring
/// (round 11 Fase D, PLAN-ROUND-11.md §6.5): whether the
/// resolved profile enables attestation, as a `Bool` `Constant`
/// entry. The stub only calls `nInstallPlayIntegrity` when this
/// reads `true`; a missing slot (an image built before this
/// wiring) reads as disabled — the stub treats a failed read as
/// "attestation unavailable", never as a boot failure. The
/// executor always binds this slot from the resolved policy.
/// Must match the executor's binding
/// (`shield-core::runtime_diversity::ATTESTATION_ENABLED_SLOT`).
pub const ATTESTATION_ENABLED_SLOT: u32 = 4101;
/// Reserved image slot for the STRONG gate (round 11 Fase D,
/// tarea 2, PLAN-ROUND-11.md §6.6): whether this build requires
/// verified `MEETS_STRONG_INTEGRITY` evidence before the
/// decryptor opens sealed content, as a `Bool` `Constant` entry.
/// The native decryptor reads it with `constant_bits` (a missing
/// slot reads as no gate — images built before this wiring never
/// arm it). The executor binds it from the resolved policy
/// (`requires_strong_attestation`); the runtime derives gated
/// only when it holds verified STRONG evidence (D3 supplies it),
/// and refuses to open gate-sealed content otherwise. Must match
/// the executor's binding
/// (`shield-core::runtime_diversity::ATTESTATION_STRONG_GATE_SLOT`).
pub const ATTESTATION_STRONG_GATE_SLOT: u32 = 4102;
/// Reserved image slot for the cached verdict (round 11 Fase D,
/// tarea 4, PLAN-ROUND-11.md §6.6): whether this build accepts a
/// cached signed server verdict as STRONG evidence, as a `Bool`
/// `Constant` entry. The feature is opt-in — the plan default is
/// never by default — and the executor binds it only when the
/// protector user enables it; a missing slot reads as disabled.
/// The stub checks it before attempting the cached-verdict path,
/// and the native verifier never runs without it. Must match the
/// executor's binding
/// (`shield-core::runtime_diversity::CACHED_VERDICT_ENABLED_SLOT`).
pub const CACHED_VERDICT_ENABLED_SLOT: u32 = 4103;
/// Reserved image slots for the cached verdict (round 11 Fase D,
/// tarea 4): the SHA-256 pin of the server public key's SPKI DER,
/// as four `I64` `Constant` entries holding the pin's little-endian
/// `u64` words, in order. The native cached-verdict verifier reads
/// them from the sealed image and accepts a SPKI only when its
/// SHA-256 equals the pinned value — the key the server sends at
/// verdict-fetch time cannot be swapped without a new protected
/// build (same rule as the D3 pinned Google roots). A missing pin
/// (an image built before this wiring, or a build with the feature
/// off) fails the cached-verdict path closed, never open. Must
/// match the executor's binding
/// (`shield-core::runtime_diversity::CACHED_VERDICT_KEY_PIN_SLOTS`).
pub const CACHED_VERDICT_KEY_PIN_SLOTS: [u32; 4] = [4104, 4105, 4106, 4107];
/// Reserved image slot for the cached verdict (round 11 Fase D,
/// tarea 4): the maximum lifetime of a cached verdict, in seconds,
/// as an `I64` `Constant` entry. A verdict whose
/// `expires_at - issued_at` exceeds this cap is rejected even when
/// its window is otherwise valid. `0` (or a missing slot) means
/// the 24 h default (`CACHED_VERDICT_DEFAULT_TTL_SECONDS`). Must
/// match the executor's binding
/// (`shield-core::runtime_diversity::CACHED_VERDICT_MAX_TTL_SLOT`).
pub const CACHED_VERDICT_MAX_TTL_SLOT: u32 = 4108;
/// Maximum certificates in a v3 signing lineage the open will try.
/// A lineage longer than this fails closed rather than looping
/// unboundedly over stub-supplied input.
pub const MAX_LINEAGE_CERTIFICATES: usize = 8;

// The two generic failures every v2 open / sealed-image reveal reports
// (`"packed DEX failed to open"`, `"sealed runtime image failed to
// open"`) name no internal cause: a wrong certificate, a tampered seal,
// a corrupt header and a poisoned derivation all look the same from
// outside. They live seeded-obfuscated in the message table
// (`obfuscated_messages::MSG_PACKED_DEX_FAILED_TO_OPEN`,
// `MSG_SEALED_RUNTIME_IMAGE_FAILED_TO_OPEN`) and are decoded only when
// the error is constructed — they must never exist as plaintext
// literals in the `.so` (round 11 Fase C tarea 3).

/// Domain label of the identity-fallback constants,
/// seeded-keystream-obfuscated (round 11 Fase C tarea 3, re-keyed
/// Fase A H5). Must match the host side
/// (`AndroidRuntimePlan::derivation_build_constants`) byte for byte
/// once decoded — the obfuscation is at rest only.
const FALLBACK_LABEL_OBFUSCATED: &[u8] = &[
    0x55, 0x43, 0x16, 0x42, 0x4d, 0x70, 0x0b, 0x77, 0x33, 0xbf, 0x4d, 0x2f, 0xf9, 0xa7, 0x31, 0xf4,
    0x9e, 0x77, 0x3b, 0xe2, 0x8b, 0x27, 0xb6, 0x8b, 0x41, 0xfb, 0xc8, 0xc5, 0xe3, 0x0d, 0x24, 0x98,
    0x6f, 0x1a, 0x0b, 0x93, 0xee, 0x77, 0x2a, 0xc3, 0x10, 0x66,
];
const FALLBACK_LABEL_SEED: u64 = 0x5eed_0000_0000_000f;

/// Phase-D poison flag: once set, no content key is derived for
/// the life of the process. Set only by
/// [`poison_content_derivation`]; there is deliberately no way to
/// clear it.
static CONTENT_POISONED: AtomicBool = AtomicBool::new(false);

/// Arm the phase-D poison: from here on, every v2 open fails
/// closed for the life of the process, and the derived keys can
/// never be re-derived. Irreversible by design — phase D calls
/// this when fused high-confidence signals fire, and nothing in
/// the process may undo it.
pub fn poison_content_derivation() {
    CONTENT_POISONED.store(true, Ordering::SeqCst);
}

/// Destroy derived key material held in `buffer`, in place: the
/// bytes are zeroed first and then overwritten with deterministic
/// garbage from a fixed xorshift stream, so the key is gone and
/// the buffer does not betray that it was wiped. The garbage is
/// deterministic (same input length always yields the same bytes)
/// so the corruption is reproducible in tests; it carries no
/// information about the key. An empty buffer is a no-op.
pub fn corrupt_key_material(buffer: &mut [u8]) {
    // Zero first so no key byte survives even if the fill below
    // were ever interrupted; `zeroize` is a volatile write.
    use zeroize::Zeroize;
    buffer.zeroize();
    // Deterministic garbage: xorshift64star from a fixed seed.
    // The seed is a constant, not a secret — the point is that
    // the bytes are garbage, not that they are unpredictable.
    let mut state: u64 = 0x4e58_5052_5f44_5f43;
    for byte in buffer.iter_mut() {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let mixed = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        *byte = (mixed >> 59) as u8;
    }
}

/// Whether the phase-D poison is armed.
#[must_use]
pub fn content_derivation_poisoned() -> bool {
    CONTENT_POISONED.load(Ordering::SeqCst)
}

/// Round 11 Fase D, tarea 2 — verified STRONG evidence, registered
/// for the life of the process. The value is the binding (SHA-256)
/// of the attestation evidence the runtime holds; D3 registers it
/// after verifying the local key attestation (or the Play Integrity
/// verdict) at first boot, and the JNI binding for that call is D3
/// work — until then only tests register it. The value itself never
/// enters the derivation: a build-time seal cannot know a fresh
/// runtime value, so the *presence* of registered evidence selects
/// the gated derivation and its absence refuses the open. See the
/// Fase D notes §5 for the honest limit (domain separation +
/// fail-closed, not anti-patch by value).
static STRONG_GATE_EVIDENCE: Mutex<Option<[u8; 32]>> = Mutex::new(None);

/// Register verified STRONG evidence for this process. A later
/// re-verification replaces the binding.
pub fn set_strong_gate_evidence(hash: [u8; 32]) {
    if let Ok(mut slot) = STRONG_GATE_EVIDENCE.lock() {
        *slot = Some(hash);
    }
}

/// Whether verified STRONG evidence is registered for this process.
#[must_use]
pub fn strong_gate_evidence_registered() -> bool {
    STRONG_GATE_EVIDENCE.lock().is_ok_and(|slot| slot.is_some())
}

/// A copy of the registered evidence binding (round 11 Fase D,
/// tarea 4): the SHA-256 the verifier registered — the leaf binding
/// of the local key attestation (D3) or the canonical-verdict hash
/// of a verified cached verdict (D4). The stub reads it back to
/// bind the first-boot re-seal to the evidence value (the rewrap
/// AAD): re-sealed copies open only under the same evidence, so a
/// rotated attestation key (or a fresh verdict) fails the seal and
/// the §4.4 recovery re-seals from the boot copies. Returns `None`
/// when no evidence is registered — the caller seals unbound (32
/// zero bytes in the AAD recipe). The value is a hash, not a
/// secret: the leaf certificate (or the verdict) is visible to the
/// app itself, and the binding only proves which evidence minted
/// the seal.
#[must_use]
pub fn strong_gate_evidence() -> Option<[u8; 32]> {
    STRONG_GATE_EVIDENCE.lock().ok().and_then(|slot| *slot)
}

/// Clear the registered evidence. The runtime never calls this
/// within a boot once evidence is registered; it exists so tests
/// can reset the process-global slot between cases. The slot
/// bytes are corrupted before the slot empties (Grupo 3, M3):
/// dropping an `Option<[u8; 32]>` would leave the binding in
/// the freed slot memory.
pub fn clear_strong_gate_evidence() {
    if let Ok(mut slot) = STRONG_GATE_EVIDENCE.lock() {
        if let Some(bytes) = slot.as_mut() {
            corrupt_key_material(bytes);
        }
        *slot = None;
    }
}

/// Grupo 3 (M4): wipe every piece of live key material this
/// module knows about, immediately before the process is
/// terminated on capture. What is wiped, exactly:
///
/// * the content derivation is poisoned, so no key can be
///   re-derived in whatever life the process has left;
/// * the registered STRONG-gate evidence binding is
///   corrupted in place and the slot emptied.
///
/// What is NOT wiped, and why: there is no cached content
/// key, root or white-box table to wipe — keys are derived
/// per call into `Zeroizing` buffers and dropped (wiped) on
/// return, and tables are rebuilt per open and wiped on
/// drop (M3). The revealed runtime image's plaintext entries
/// live in a `OnceLock` serving concurrent readers and
/// cannot be wiped without a data race; they are not keys,
/// and the process terminates immediately after this wipe,
/// so the heap that holds them ceases to exist. A dump
/// taken in the exact instant of termination is the honest
/// residual risk (root-total limit, plan §1.4).
pub fn wipe_live_key_material() {
    poison_content_derivation();
    clear_strong_gate_evidence();
}

/// Whether this runtime image requires verified STRONG evidence
/// before sealed content opens (round 11 Fase D, tarea 2): the
/// Constant slot 4102 bound by the executor. A missing slot reads
/// as no gate — images built before this wiring never arm it.
#[must_use]
pub fn strong_gate_required(image: &RuntimeImage) -> bool {
    image
        .constant_bits(ATTESTATION_STRONG_GATE_SLOT)
        .is_ok_and(|bits| bits != 0)
}

/// The content-key gate for one open of `image`: `StrongGate`
/// exactly when the image requires the gate AND verified evidence
/// is registered; `Ungated` when the image carries no gate.
/// Returns `None` when the image requires the gate and no evidence
/// is registered — the caller refuses the open with its own
/// generic error before any derivation is attempted.
pub(crate) fn gate_for_open(image: &RuntimeImage) -> Option<ContentKeyGate> {
    if !strong_gate_required(image) {
        return Some(ContentKeyGate::Ungated);
    }
    strong_gate_evidence_registered().then_some(ContentKeyGate::StrongGate)
}

fn generic() -> RuntimeError {
    RuntimeError::obfuscated(MSG_PACKED_DEX_FAILED_TO_OPEN)
}

/// Per-build derivation constants for `derive_content_root`,
/// read back from this build's own compiled runtime image.
///
/// With diversity on, the four bound native-constant words
/// (slots 4096–4099), concatenated in slot order as 64-bit
/// little-endian words — the byte-exact recipe the host side
/// uses, so packer and stub derive the same root. A partially
/// bound image (some slots present, some missing) fails closed:
/// it is neither the diversified recipe nor the fallback, so
/// there is no recipe to trust. With no bound words at all, the
/// fallback is the SHA-256 over the build identity, exactly as
/// the host side computes it.
/// # Errors
/// Fails closed on a corrupt image, a partial constant binding,
/// or an unusable build identity.
pub fn build_constants(image: &RuntimeImage) -> Result<Zeroizing<Vec<u8>>, RuntimeError> {
    image.validate().map_err(|_| generic())?;
    let mut present = 0_usize;
    let mut constants = Zeroizing::new(Vec::with_capacity(32));
    for slot in NATIVE_CONSTANT_SLOTS {
        if let Ok(word) = image.constant_bits(slot) {
            present += 1;
            constants.extend_from_slice(&word.to_le_bytes());
        }
    }
    if present == NATIVE_CONSTANT_SLOTS.len() {
        return Ok(constants);
    }
    if present != 0 {
        return Err(generic());
    }
    Ok(Zeroizing::new(
        identity_fallback_constants(&image.application_id, &image.build_id).to_vec(),
    ))
}

/// The identity-fallback constants: SHA-256 over the domain label
/// plus the length-prefixed application id and build id. The
/// encoding must match the host side byte for byte (label bytes,
/// then `len u64 LE || bytes` per component).
fn identity_fallback_constants(application_id: &str, build_id: &str) -> [u8; 32] {
    let mut input = Vec::with_capacity(
        FALLBACK_LABEL_OBFUSCATED.len() + application_id.len() + build_id.len() + 16,
    );
    input.extend_from_slice(&deobfuscate_seeded(
        FALLBACK_LABEL_OBFUSCATED,
        FALLBACK_LABEL_SEED,
    ));
    append_component(&mut input, application_id.as_bytes());
    append_component(&mut input, build_id.as_bytes());
    sha256(&input)
}

fn append_component(output: &mut Vec<u8>, component: &[u8]) {
    output.extend_from_slice(&(component.len() as u64).to_le_bytes());
    output.extend_from_slice(component);
}

/// FNV-1a 32-bit checksum. Must match the packer: the v2 header
/// carries the checksum of the plaintext, checked after the AEAD
/// open as a post-decryption length/content check.
pub(crate) fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in bytes {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Associated data for a v2 seal/open. Must match the packer byte
/// for byte: magic, version, salt, unit name (length-prefixed) and
/// plaintext length (u32 LE). On the wrapped layout the wrapped key
/// is additionally bound in, length-prefixed after the plaintext
/// length, so a wrapped key transplanted from another seal fails
/// authentication even if the unwrap itself would have produced a key.
fn v2_aad(
    salt: &[u8; PACKED_DEX_V2_SALT_LEN],
    unit_name: &str,
    plaintext_len: u32,
    wrapped_key: Option<&[u8; PACKED_DEX_V2_WRAPPED_KEY_LEN]>,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        PACKED_DEX_V2_MAGIC.len() + 1 + PACKED_DEX_V2_SALT_LEN + 8 + unit_name.len() + 4 + 8 + 32,
    );
    aad.extend_from_slice(PACKED_DEX_V2_MAGIC);
    aad.push(PACKED_DEX_V2_VERSION);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&(unit_name.len() as u64).to_le_bytes());
    aad.extend_from_slice(unit_name.as_bytes());
    aad.extend_from_slice(&plaintext_len.to_le_bytes());
    if let Some(wrapped) = wrapped_key {
        aad.extend_from_slice(&(wrapped.len() as u64).to_le_bytes());
        aad.extend_from_slice(wrapped);
    }
    aad
}

/// Open one v2 `.dat` asset payload back into DEX bytes, in memory
/// only — the runtime counterpart of the host-side
/// `pack_dex_v2` / `unpack_dex_v2`.
///
/// `certificate_sha256s` is the APK's signing lineage (v3): every
/// certificate hash the stub read from the app's own signature,
/// current signer first or in lineage order — each is tried until
/// one derives a root whose AEAD tag verifies. `unit_name` is the
/// `.dat` asset file name (`classes.dat`, `classes2.dat`, …): it
/// selects the per-unit content key and is bound into the AEAD
/// associated data, exactly as the packer sealed it.
///
/// The content root and the per-unit key are derived fresh for
/// this call and live only in `Zeroizing` buffers dropped on
/// return; nothing is cached. On the wrapped layout (round 11 Fase
/// A) the per-unit key comes from the white-box unwrap instead of
/// the direct derivation, and the unwrapped key is zeroed
/// immediately after the AEAD open — before the checksum and nonce
/// checks — so no unwrapped key survives the call either way.
/// Every failure — poisoned derivation, a gate-sealed image
/// opened without registered STRONG evidence, bad lineage, corrupt
/// header, salt mismatch, AEAD failure, checksum or nonce mismatch
/// — reports the one generic error.
/// # Errors
/// Fails closed (generic error) on any mismatch; a failure never
/// yields plaintext.
pub fn open_packed_dex_v2(
    image: &RuntimeImage,
    certificate_sha256s: &[[u8; 32]],
    packed: &[u8],
    unit_name: &str,
) -> Result<Vec<u8>, RuntimeError> {
    if content_derivation_poisoned() {
        return Err(generic());
    }
    if certificate_sha256s.is_empty()
        || certificate_sha256s.len() > MAX_LINEAGE_CERTIFICATES
        || unit_name.is_empty()
        || unit_name.as_bytes().contains(&0)
    {
        return Err(generic());
    }
    if packed.len() < PACKED_DEX_V2_HEADER_LEN || &packed[..8] != PACKED_DEX_V2_MAGIC {
        return Err(generic());
    }
    if packed[8] != PACKED_DEX_V2_VERSION {
        return Err(generic());
    }
    // Round 11 Fase D, tarea 2: a gate-sealed image refuses before
    // any derivation when no verified STRONG evidence is registered
    // for this process. The gate is read from the image itself
    // (slot 4102), so an ungated image opens exactly as before.
    let gate = gate_for_open(image).ok_or_else(generic)?;
    let constants = build_constants(image)?;
    let identity =
        BuildIdentity::new(&image.application_id, &image.build_id).map_err(|_| generic())?;
    for certificate_sha256 in certificate_sha256s {
        if let Ok(plain) = try_open_once(
            &constants,
            &identity,
            certificate_sha256,
            packed,
            unit_name,
            gate,
        ) {
            return Ok(plain);
        }
    }
    Err(generic())
}

/// One lineage attempt: derive the root from this certificate,
/// build the schedule, and run the packer's checks in the
/// packer's order (header length, salt, AEAD tag, FNV checksum,
/// deterministic nonce). Any failure is a plain miss — the
/// caller tries the next certificate in the lineage.
///
/// Layout dispatch is by total length (same magic, same version):
/// a legacy 57-byte-header unit opens through the direct
/// derivation path, as in round 10; a wrapped 89-byte-header unit
/// opens through the white-box wrapper — the wrapped key at bytes
/// 57..89 is unwrapped with tables rebuilt from this schedule and
/// the per-build constants, the unwrapped key opens the AEAD, and
/// the unwrapped key is zeroed immediately after the open (it
/// lives only inside the block that calls `open_aead`).
fn try_open_once(
    constants: &[u8],
    identity: &BuildIdentity,
    certificate_sha256: &[u8; 32],
    packed: &[u8],
    unit_name: &str,
    gate: ContentKeyGate,
) -> Result<Vec<u8>, RuntimeError> {
    let root = derive_content_root_gated(certificate_sha256, constants, identity, gate)
        .map_err(|_| generic())?;
    let schedule = KeySchedule::new(root.as_ref(), identity.clone()).map_err(|_| generic())?;
    let salt: [u8; PACKED_DEX_V2_SALT_LEN] = packed[9..25].try_into().map_err(|_| generic())?;
    let nonce: [u8; PACKED_DEX_V2_NONCE_LEN] = packed[25..49].try_into().map_err(|_| generic())?;
    let len = u32::from_le_bytes(packed[49..53].try_into().map_err(|_| generic())?) as usize;
    let expected_fnv = u32::from_le_bytes(packed[53..57].try_into().map_err(|_| generic())?);
    let wrapped_layout = packed.len() == PACKED_DEX_V2_HEADER_LEN_WB + len + PACKED_DEX_V2_TAG_LEN;
    let legacy_layout = packed.len() == PACKED_DEX_V2_HEADER_LEN + len + PACKED_DEX_V2_TAG_LEN;
    if len > MAX_PACKED_DEX_BYTES || (!wrapped_layout && !legacy_layout) {
        return Err(generic());
    }
    let expected_salt = schedule
        .salt_for(KeyDomain::DexUnit, unit_name)
        .map_err(|_| generic())?;
    if salt != expected_salt {
        return Err(generic());
    }
    let len_u32 = u32::try_from(len).map_err(|_| generic())?;
    let plain = if wrapped_layout {
        let wrapped: [u8; PACKED_DEX_V2_WRAPPED_KEY_LEN] = packed
            [PACKED_DEX_V2_HEADER_LEN..PACKED_DEX_V2_HEADER_LEN_WB]
            .try_into()
            .map_err(|_| generic())?;
        let aad = v2_aad(&salt, unit_name, len_u32, Some(&wrapped));
        // The tables are rebuilt from this schedule and the
        // per-build constants for this open only; the unwrapped key
        // exists only inside this block and is zeroed the moment
        // `open_aead` returns — before the checksum and nonce
        // checks run, and on the error path too.
        let mut tables = schedule
            .white_box_tables(constants)
            .map_err(|_| generic())?;
        let opened = {
            let key: Zeroizing<[u8; 32]> = unwrap_wrapped_content_key(&wrapped, &tables);
            open_aead(&key, &nonce, &aad, &packed[PACKED_DEX_V2_HEADER_LEN_WB..])
                .map_err(|_| generic())
        };
        // Grupo 3 (M3): wipe the tables the moment the
        // unwrap they served is done, before any later check.
        tables.wipe();
        opened?
    } else {
        let key = schedule
            .content_key_for(KeyDomain::DexUnit, unit_name)
            .map_err(|_| generic())?;
        let aad = v2_aad(&salt, unit_name, len_u32, None);
        open_aead(&key, &nonce, &aad, &packed[PACKED_DEX_V2_HEADER_LEN..]).map_err(|_| generic())?
    };
    if plain.len() != len || fnv1a32(&plain) != expected_fnv {
        return Err(generic());
    }
    let expected_nonce = schedule
        .nonce_for(KeyDomain::DexUnit, unit_name, &sha256(&plain))
        .map_err(|_| generic())?;
    if nonce != expected_nonce {
        return Err(generic());
    }
    Ok(plain)
}

/// Open the sealed entries of a schema-3 runtime image (round 10
/// phase C): the reveal counterpart of `RuntimeImage::seal_entries`.
/// The image key derives from the same content root as the packed
/// DEX keys — same certificate lineage, same per-build constants,
/// same build identity — with `KeyDomain::RuntimeImage` and the
/// entry slot as logical id, so the key that opens `classes.dat`
/// never opens an image entry and vice versa.
///
/// The lineage is tried in the stub's order; the first certificate
/// whose derived schedule opens every sealed entry wins, so a
/// rotated certificate reveals the image exactly as it opens a
/// `.dat`. An image with no sealed entries (schema 2, or schema 3
/// with nothing sealable) is returned unchanged — reveal is a
/// no-op success, never an error. The content root and every
/// per-entry key live only in `Zeroizing` buffers dropped on
/// return; the *revealed image* is the only thing that persists,
/// as the plaintext image does today — no key is cached.
///
/// Unlike the v2 DEX open, a reveal failure keeps its exact
/// reason: this is an artifact-integrity failure (a tampered seal
/// or a lineage that does not match the build), not an attack
/// signal — the silent-corruption response belongs to phase D,
/// not to this point. The per-entry reason
/// (`"sealed runtime image entry authentication failed"`, digest
/// or nonce mismatch) is the reason the last lineage attempt
/// reported; the generic `"sealed runtime image failed to open"` covers only the
/// cases where no entry could be attempted at all.
/// # Errors
/// Fails closed (exact reason) when the derivation is poisoned,
/// the lineage is empty or too long, the image constants cannot
/// be read, or no certificate in the lineage opens the seals.
pub fn reveal_runtime_image(
    image: &RuntimeImage,
    certificate_sha256s: &[[u8; 32]],
) -> Result<RuntimeImage, RuntimeError> {
    if content_derivation_poisoned() {
        return Err(RuntimeError::obfuscated(
            MSG_SEALED_RUNTIME_IMAGE_FAILED_TO_OPEN,
        ));
    }
    if !image.entries.iter().any(RuntimeEntry::is_sealed) {
        return Ok(image.clone());
    }
    if certificate_sha256s.is_empty() || certificate_sha256s.len() > MAX_LINEAGE_CERTIFICATES {
        return Err(RuntimeError::obfuscated(
            MSG_SEALED_RUNTIME_IMAGE_FAILED_TO_OPEN,
        ));
    }
    // Round 11 Fase D, tarea 2: same gate as the DEX open — a
    // gate-sealed image refuses before any derivation when no
    // verified STRONG evidence is registered for this process.
    let gate = gate_for_open(image)
        .ok_or_else(|| RuntimeError::obfuscated(MSG_SEALED_RUNTIME_IMAGE_FAILED_TO_OPEN))?;
    let constants = build_constants(image)
        .map_err(|_| RuntimeError::obfuscated(MSG_SEALED_RUNTIME_IMAGE_FAILED_TO_OPEN))?;
    let identity = BuildIdentity::new(&image.application_id, &image.build_id)
        .map_err(|_| RuntimeError::obfuscated(MSG_SEALED_RUNTIME_IMAGE_FAILED_TO_OPEN))?;
    let mut last_error = RuntimeError::obfuscated(MSG_SEALED_RUNTIME_IMAGE_FAILED_TO_OPEN);
    for certificate_sha256 in certificate_sha256s {
        match try_reveal_once(&constants, &identity, certificate_sha256, image, gate) {
            Ok(revealed) => return Ok(revealed),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

/// One lineage attempt for the image reveal: derive the root from
/// this certificate, build the schedule, and open every sealed
/// entry. Any failure is a plain miss — the caller tries the next
/// certificate in the lineage. The image is cloned first, so a
/// failed attempt never leaves a half-revealed image behind.
fn try_reveal_once(
    constants: &[u8],
    identity: &BuildIdentity,
    certificate_sha256: &[u8; 32],
    image: &RuntimeImage,
    gate: ContentKeyGate,
) -> Result<RuntimeImage, RuntimeError> {
    let root = derive_content_root_gated(certificate_sha256, constants, identity, gate)
        .map_err(|_| RuntimeError::obfuscated(MSG_SEALED_RUNTIME_IMAGE_FAILED_TO_OPEN))?;
    let schedule = KeySchedule::new(root.as_ref(), identity.clone())
        .map_err(|_| RuntimeError::obfuscated(MSG_SEALED_RUNTIME_IMAGE_FAILED_TO_OPEN))?;
    let mut revealed = image.clone();
    revealed.reveal_sealed_entries(&schedule)?;
    Ok(revealed)
}

/// Grupo 4 (O4): open one AEAD-sealed app asset in memory.
/// Same derivation family as the packed DEX open — content
/// root from the signing-certificate lineage, the per-build
/// constants and the build identity, STRONG gate included —
/// with the per-asset key domain-separated in the container
/// (`KeyDomain::Resource`). The root and the per-asset key
/// live only in `Zeroizing` buffers dropped on return; a
/// poisoned derivation (M4 capture / RASP close) refuses
/// before deriving anything, so a captured process cannot
/// open assets either. Every failure is the one generic
/// resource-binding error.
/// # Errors
/// Fails closed on poison, an empty/oversized lineage, a
/// gate-sealed image without STRONG evidence, or any
/// authentication mismatch.
pub fn open_encrypted_asset(
    image: &RuntimeImage,
    certificate_sha256s: &[[u8; 32]],
    slot: u32,
    sealed: &[u8],
) -> Result<nexora_shield_crypto::SensitiveBytes, RuntimeError> {
    let generic = || RuntimeError::obfuscated(MSG_RESOURCE_ARTIFACT_BINDING_FAILED);
    if content_derivation_poisoned()
        || certificate_sha256s.is_empty()
        || certificate_sha256s.len() > MAX_LINEAGE_CERTIFICATES
    {
        return Err(generic());
    }
    let gate = gate_for_open(image).ok_or_else(generic)?;
    let constants = build_constants(image).map_err(|_| generic())?;
    let identity =
        BuildIdentity::new(&image.application_id, &image.build_id).map_err(|_| generic())?;
    for certificate_sha256 in certificate_sha256s {
        let Ok(root) = derive_content_root_gated(certificate_sha256, &constants, &identity, gate)
        else {
            continue;
        };
        let Ok(mut schedule) = KeySchedule::new(root.as_ref(), identity.clone()) else {
            continue;
        };
        let opened = image.decrypt_resource_encrypted(slot, sealed, &schedule);
        // M3: the schedule root does not outlive the open it
        // served, success or failure.
        schedule.wipe();
        if let Ok(plaintext) = opened {
            return Ok(plaintext);
        }
    }
    Err(generic())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    #[test]
    fn fnv1a32_matches_the_packer_checksum() {
        assert_eq!(fnv1a32(b""), 0x811c_9dc5);
        // One-byte input pins the multiply step: the well-known
        // FNV-1a-32 of "a".
        assert_eq!(fnv1a32(b"a"), 0xe40c_292c);
    }

    #[test]
    fn attestation_slots_are_reserved_and_do_not_collide() {
        // Round 11 Fase D, §6.5: the Play Integrity install slots
        // sit just above the diversified native-constant slots and
        // must never overlap them — the executor binds them in
        // `shield-core::runtime_diversity` under the same numbers,
        // and the stub reads them with `NativeShield.constant`.
        assert_eq!(ATTESTATION_CLOUD_PROJECT_SLOT, 4100);
        assert_eq!(ATTESTATION_ENABLED_SLOT, 4101);
        assert_eq!(ATTESTATION_STRONG_GATE_SLOT, 4102);
        assert_eq!(CACHED_VERDICT_ENABLED_SLOT, 4103);
        assert_eq!(CACHED_VERDICT_KEY_PIN_SLOTS, [4104, 4105, 4106, 4107]);
        assert_eq!(CACHED_VERDICT_MAX_TTL_SLOT, 4108);
        assert_ne!(
            ATTESTATION_CLOUD_PROJECT_SLOT, ATTESTATION_ENABLED_SLOT,
            "the two wiring slots must differ"
        );
        assert_ne!(
            ATTESTATION_ENABLED_SLOT, ATTESTATION_STRONG_GATE_SLOT,
            "the gate slot must differ from the wiring slots"
        );
        for slot in NATIVE_CONSTANT_SLOTS {
            assert_ne!(slot, ATTESTATION_CLOUD_PROJECT_SLOT);
            assert_ne!(slot, ATTESTATION_ENABLED_SLOT);
            assert_ne!(slot, ATTESTATION_STRONG_GATE_SLOT);
        }
    }

    #[test]
    fn corrupt_key_material_zeroes_then_fills_with_deterministic_garbage() {
        let mut key = [0xabu8; 32];
        corrupt_key_material(&mut key);
        assert_ne!(key, [0xabu8; 32], "the key bytes must be gone");
        assert_ne!(key, [0u8; 32], "the buffer must not be tell-tale zeros");
        let mut again = [0xabu8; 32];
        corrupt_key_material(&mut again);
        assert_eq!(key, again, "the garbage is deterministic");
        let mut other_len = [0xabu8; 16];
        corrupt_key_material(&mut other_len);
        assert_eq!(
            other_len,
            key[..16],
            "the stream is a prefix stream: length changes nothing before it"
        );
        let mut empty: [u8; 0] = [];
        corrupt_key_material(&mut empty);
    }
}
