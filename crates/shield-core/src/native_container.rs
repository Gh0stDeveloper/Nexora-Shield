//! Per-ABI encrypted native-library container (round 11 Fase B,
//! tarea 1, PLAN-ROUND-11.md §4.2 points 1–3 and 8): the host side
//! of foreign `.so` encryption. Runtime loading/decryption on the
//! device is a LATER task (B2) — nothing here loads a library, and
//! an APK produced with this section does **not** boot until B2
//! lands the loader. This module only seals, parses, verifies and
//! opens containers on the protector host.
//!
//! # Container format (`.dat` v2 extension, NO v3)
//!
//! One container asset per ABI that carries at least one selected
//! (protected) library. Production name: opaque `assets/<32 hex>`
//! (`native_container_asset_name_opaque`); the legacy revealing
//! `assets/nexora-shield/native/native-<abi>.dat` remains only for
//! hand-built/test packings. Detection is by header magic
//! (`is_native_container_bytes`), never by name. The directory
//! (entry/SONAME/digests/`DT_NEEDED`) is AEAD-sealed: a listing
//! of the asset reveals only the entry count and each sealed
//! blob's length + ciphertext digest (the cleartext skeleton
//! host verification pins against the staged evidence without
//! any key). The legacy cleartext-directory layout (section
//! kind 1) is still parsed/opened for already-protected
//! artifacts; everything packed now is kind 2. The container
//! reuses the `.dat` v2 magic and version — there is no format v3 —
//! and adds a native-library section on top:
//!
//! ```text
//! container header (cleartext skeleton, kind 2):
//!   magic           "NXPK0002" (8 B, the v2 magic, PACKER_MAGIC_V2)
//!   version         2 (1 B, PACKER_VERSION_V2)
//!   section_kind    2 (1 B, NATIVE_SECTION_KIND_SEALED_DIRECTORY)
//!   section_magic   "NXSO0002" (8 B, NATIVE_SECTION_MAGIC_SEALED)
//!   wrapped         1 B (1 = white-box-wrapped directory key)
//!   entry_count     u32 LE
//!   directory_len   u32 LE (sealed directory blob length)
//!   skeleton, one record per entry, IN LOAD ORDER:
//!     ciphertext_len    u64 LE
//!     ciphertext_sha256 32 B
//!   sealed directory blob: salt (16 B) + nonce (24 B)
//!     [+ wrapped key (32 B) when wrapped] + XChaCha20-Poly1305
//!     ciphertext || tag over the directory plaintext below,
//!     under `KeyDomain::NativeLibrary` with logical id
//!     `nxd/<abi>` (never an entry name, which starts `lib/`);
//!     the AAD binds magic/version/kind/section magic, salt,
//!     the ABI, the entry count and the whole skeleton, so a
//!     directory transplanted onto other blobs fails AEAD.
//!
//! directory plaintext (sealed; the legacy kind-1 layout in
//! clear): abi, entry_count, load_order_count (== entry_count;
//! the directory order IS the `DT_NEEDED` load order,
//! dependencies first), then one record per entry, IN LOAD ORDER:
//!   entry_len           u16 LE + entry bytes (full APK entry name,
//!                       e.g. "lib/arm64-v8a/libfoo.so")
//!   abi_len             u16 LE + abi bytes (must equal the header ABI)
//!   soname_len          u16 LE + soname bytes (`DT_SONAME`, or the file
//!                       name when the ELF carries no SONAME)
//!   load_index          u32 LE (position in load order, 0-based;
//!                       must equal the directory position)
//!   plaintext_len       u64 LE (decoded .so size)
//!   plaintext_sha256    32 B (SHA-256 of the plaintext .so)
//!   ciphertext_len      u64 LE (sealed blob length, header included)
//!   ciphertext_sha256   32 B (SHA-256 of the sealed blob)
//!   dt_needed_count     u16 LE, then per name: u16 LE length + bytes
//!
//! sealed blobs, concatenated in directory order. Each blob is a
//! v2 unit exactly like a packed DEX `.dat`:
//!   header  magic "NXPK0002" + version 2 + salt (16 B) + nonce (24 B)
//!           + plaintext length (u32 LE) + FNV-1a-32 of the plaintext
//!           (u32 LE) [+ white-box-wrapped key (32 B) at bytes 57..89
//!           when the run built white-box tables]
//!   body    XChaCha20-Poly1305 ciphertext || tag (16 B) over the
//!           plaintext .so bytes
//! ```
//!
//! Key discipline (the same per-unit discipline as the DEX units,
//! round 10 phase A / round 11 Fase A): the per-entry content key
//! is derived from the run's content schedule with the
//! `KeyDomain::NativeLibrary` domain and the full APK entry name as
//! the logical id; salt and nonce derive exactly as for DEX units
//! (`salt_for` / `nonce_for` over the plaintext SHA-256); with
//! white-box tables the key is wrapped into the same trailing
//! 32-byte header field a DEX unit carries, and the wrapped key is
//! bound into the AEAD associated data. The AAD binds, in order:
//! the v2 magic + version, the entry salt, the entry name
//! (length-prefixed u64), the ABI (length-prefixed), the soname
//! (length-prefixed), the plaintext length (u32 LE), the plaintext
//! SHA-256 (32 B), the load index (u32 LE), the `DT_NEEDED` list
//! (count u32 LE, then each name length-prefixed u64), and — on the
//! wrapped layout — the wrapped key (length-prefixed). A directory
//! field transplanted from another entry therefore fails AEAD
//! authentication on open, and the ciphertext digest in the
//! directory additionally pins the blob bytes themselves: flipping
//! a ciphertext byte fails the digest check before the AEAD open is
//! even attempted, and flipping the stored digest fails it too.
//!
//! `final_verify` checks this container WITHOUT decrypting: it
//! parses the cleartext skeleton (entry count, blob lengths and
//! ciphertext digests) and compares it, in load order, against
//! the staged evidence — the digests pin the exact sealed blobs
//! staging produced for that ABI. Entry/SONAME/plaintext-digest
//! truth lives inside the sealed directory and is re-verified
//! at runtime in B2, after decryption, before loading; the
//! builder additionally opens the sealed directory at pack time
//! (round-trip proof on the exact shipped bytes).
//!
//! # `DT_NEEDED` load order and the reconciled dependency rule
//!
//! PLAN §4.2.8 and §4.3 disagreed on dependencies outside the APK
//! (§4.3 read "outside the APK" as "system library" and refused;
//! §4.2.8 refused any dependency outside the APK). The ONE rule
//! implemented here, over the FULL graph of an ABI (selected and
//! unselected libraries alike, keyed by SONAME and by file name):
//!
//! * A `DT_NEEDED` naming a library present in the APK (same ABI)
//!   is a graph edge: dependencies load first (topological order).
//! * A `DT_NEEDED` naming a known system library
//!   ([`SYSTEM_LIBRARY_NAMES`]: `libc.so` & friends, provided by
//!   Android, never shipped in the APK) is normal and is NEVER a
//!   refusal reason.
//! * A `DT_NEEDED` naming a library that is neither in the APK nor
//!   a known system library is an exact recorded refusal
//!   (fail-closed at protect time, naming entry, ABI and the
//!   missing name).
//! * A dependency cycle is an exact recorded refusal naming the
//!   cycle. A self-dependency (a library needing its own
//!   SONAME/file name) is ignored — the linker resolves it to the
//!   library itself.
//! * Two libraries in one ABI claiming the same SONAME or file
//!   name make the graph ambiguous: exact recorded refusal.
//!
//! The rule is enforced per ABI only when that ABI carries at
//! least one selected (protected) library — the container order is
//! what B2 preloads, so only then does the graph need to be sound.
//! Passthrough ABIs keep the round-5 behaviour (libraries ship
//! byte-identical; the linker resolves what it resolves). An
//! unselected dependency of a selected library loads normally from
//! the APK; a selected dependency of an unselected library is
//! preloaded by the B2 runtime from this container — the container
//! order is the selected subsequence of the full topological
//! order, so that preload order is already dependency-sound.
//!
//! # Selection (PLAN §4.2 point 8, §12.2)
//!
//! Per-library (entry, ABI) selection is the protector config
//! ([`NativeLibrarySelection`]): the user marks individual `.so`
//! files protect/exclude. The protector suggests an own/third-party
//! classification by heuristic ([`suggest_classification`]) — a
//! suggestion only; the user's config is the final say. Defaults:
//! in Hardened/Maximum every library is protected unless the user
//! excluded it; Standard/Custom keep the round-5 passthrough (no
//! library is encrypted, whatever the selection says — §12.2). The
//! resolved decision and its reason are recorded per library in
//! the evidence (`ForeignNativeLibrary` in `android_runtime`).

use crate::packer::{
    fnv1a32, PACKER_HEADER_LEN_V2, PACKER_HEADER_LEN_V2_WB, PACKER_MAGIC_V2, PACKER_NONCE_LEN_V2,
    PACKER_SALT_LEN_V2, PACKER_TAG_LEN_V2, PACKER_VERSION_V2,
};
use nexora_shield_crypto::{
    opaque_asset_path, open_aead, seal_aead, sha256, BuildIdentity, KeyDomain, KeySchedule,
    OpaqueAssetKind, WhiteBoxTables,
};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// Section discriminator byte after the v2 version in a native
/// container header (`1` = native-library section). A packed DEX
/// unit has no such byte — its byte 9 is the first salt byte — so
/// the two file kinds can never be confused by a reader that
/// checks the section magic at bytes 10..18.
pub const NATIVE_SECTION_KIND: u8 = 1;
/// Magic at bytes 10..18 of a native container header.
pub const NATIVE_SECTION_MAGIC: &[u8; 8] = b"NXSO0001";
/// Section discriminator for the sealed-directory layout
/// (everything packed now). Kind 1 is the legacy
/// cleartext-directory layout, still opened for
/// already-protected artifacts.
pub const NATIVE_SECTION_KIND_SEALED_DIRECTORY: u8 = 2;
/// Magic at bytes 10..18 of a sealed-directory container.
pub const NATIVE_SECTION_MAGIC_SEALED: &[u8; 8] = b"NXSO0002";
/// Maximum size of one foreign library sealed into a container
/// (mirrors the packer's 64 MiB DEX-unit limit and the inventory's
/// 64 MiB decoded-entry cap).
pub const MAX_NATIVE_LIBRARY_BYTES: usize = 64 * 1024 * 1024;
/// Fixed part of the container header before the ABI bytes:
/// magic (8) + version (1) + section kind (1) + section magic (8).
const CONTAINER_HEADER_PREFIX_LEN: usize = 18;

/// Directory holding the per-ABI native containers. Deliberately
/// NOT the packed-DEX directory (`assets/nexora-shield/packed/`):
/// the packed-DEX verifiers sweep that directory expecting exactly
/// the `classes*.dat` set, and a native container there would
/// (correctly, for a DEX sweep) be refused as unexpected. The
/// native section gets its own directory under the same
/// `assets/nexora-shield/` root.
pub const NATIVE_CONTAINER_ASSET_DIR: &str = "assets/nexora-shield/native";

/// Asset path of the native container for one ABI, e.g.
/// `assets/nexora-shield/native/native-arm64-v8a.dat`.
#[must_use]
pub fn native_container_asset_name(abi: &str) -> String {
    format!("{NATIVE_CONTAINER_ASSET_DIR}/native-{abi}.dat")
}

/// Fixed ABI slot for opaque container naming. The slot is part
/// of the name derivation only; it never appears in the name.
/// Order matches `AndroidAbi::ALL` (`arm64`, `armv7`, `x86_64`, `x86`).
#[must_use]
pub fn native_container_abi_slot(abi: &str) -> Option<u32> {
    match abi {
        "arm64-v8a" => Some(0),
        "armeabi-v7a" => Some(1),
        "x86_64" => Some(2),
        "x86" => Some(3),
        _ => None,
    }
}

/// Opaque per-build asset path of the native container for one
/// ABI (`assets/<32 hex>`): reveals neither that the file holds
/// native libraries nor which ABI it serves. The generated stub
/// carries the per-ABI token table (it opens by device ABI); the
/// builder and host verifiers derive the same names from the
/// asset-name key + build identity.
#[must_use]
pub fn native_container_asset_name_opaque(
    name_key: &Zeroizing<[u8; 32]>,
    identity: &BuildIdentity,
    abi: &str,
) -> Option<String> {
    let slot = native_container_abi_slot(abi)?;
    Some(opaque_asset_path(
        name_key,
        identity,
        OpaqueAssetKind::NativeContainer(slot),
    ))
}

/// Whether `bytes` carry a native-container header (v2 magic +
/// version + native section kind + section magic). Opaque names
/// carry no marker, so content is the detection: a packed DEX
/// unit shares the v2 magic but its byte 9 is a salt byte and it
/// has no section magic at 10..18.
#[must_use]
pub fn is_native_container_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= CONTAINER_HEADER_PREFIX_LEN
        && &bytes[..8] == PACKER_MAGIC_V2
        && bytes[8] == PACKER_VERSION_V2
        && ((bytes[9] == NATIVE_SECTION_KIND && &bytes[10..18] == NATIVE_SECTION_MAGIC)
            || (bytes[9] == NATIVE_SECTION_KIND_SEALED_DIRECTORY
                && &bytes[10..18] == NATIVE_SECTION_MAGIC_SEALED))
}

/// Whether `bytes` carry the sealed-directory container header
/// (kind 2): the directory needs the content schedule to open,
/// only the skeleton parses without keys.
#[must_use]
pub fn is_sealed_native_container_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= CONTAINER_HEADER_PREFIX_LEN
        && &bytes[..8] == PACKER_MAGIC_V2
        && bytes[8] == PACKER_VERSION_V2
        && bytes[9] == NATIVE_SECTION_KIND_SEALED_DIRECTORY
        && &bytes[10..18] == NATIVE_SECTION_MAGIC_SEALED
}

/// Whether an APK entry name is a native container asset
/// (`assets/nexora-shield/native/native-<abi>.dat`).
#[must_use]
pub fn is_native_container_asset(name: &str) -> bool {
    name.strip_prefix(&format!("{NATIVE_CONTAINER_ASSET_DIR}/native-"))
        .is_some_and(|rest| {
            let bytes = rest.as_bytes();
            bytes.len() > 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".dat")
        })
}

/// Failures of the native container / graph / selection layer. All
/// are fail-closed: no partial plaintext, no half-ordered graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeContainerError {
    /// A byte-level defect in a container or sealed blob.
    Corrupt(&'static str),
    /// A library exceeds [`MAX_NATIVE_LIBRARY_BYTES`], or a length
    /// field does not fit its width.
    TooLarge,
    /// The `DT_NEEDED` graph refuses the run, with the exact reason
    /// (missing app library, cycle, ambiguous SONAME).
    GraphRefused(String),
}

impl std::fmt::Display for NativeContainerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Corrupt(what) => write!(formatter, "native container is corrupt: {what}"),
            Self::TooLarge => formatter.write_str("native library exceeds the 64 MiB limit"),
            Self::GraphRefused(reason) => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for NativeContainerError {}

/// One foreign library to seal into a container, in load order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeLibrarySealInput {
    /// Full APK entry name, e.g. `lib/arm64-v8a/libfoo.so`.
    pub entry: String,
    /// ABI directory name, e.g. `arm64-v8a`.
    pub abi: String,
    /// Effective SONAME (`DT_SONAME`, or the file name).
    pub soname: String,
    /// `DT_NEEDED` names from the ELF, in ELF order.
    pub dt_needed: Vec<String>,
    /// The plaintext `.so` bytes.
    pub plaintext: Vec<u8>,
}

/// Directory record of one sealed library (inside the sealed
/// directory; only ciphertext length/digest also appear in the
/// cleartext skeleton).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeContainerEntryInfo {
    /// Full APK entry name.
    pub entry: String,
    /// ABI directory name.
    pub abi: String,
    /// Effective SONAME.
    pub soname: String,
    /// Position in load order (0-based, == directory position).
    pub load_index: u32,
    /// Plaintext size in bytes.
    pub plaintext_len: u64,
    /// SHA-256 of the plaintext `.so`.
    pub plaintext_sha256: [u8; 32],
    /// Sealed blob length in bytes (v2 header + ciphertext + tag).
    pub ciphertext_len: u64,
    /// SHA-256 of the sealed blob.
    pub ciphertext_sha256: [u8; 32],
    /// `DT_NEEDED` names from the ELF, in ELF order.
    pub dt_needed: Vec<String>,
}

/// A packed native container: the asset bytes plus the directory
/// the packer computed (ciphertext digests included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedNativeContainer {
    /// Container asset bytes (header + directory + sealed blobs).
    pub bytes: Vec<u8>,
    /// Directory records, in load order.
    pub entries: Vec<NativeContainerEntryInfo>,
}

/// A native container directory (legacy cleartext parse, or the
/// opened sealed directory):
/// the container ABI and its entries in load order, plus the byte
/// range of each sealed blob inside the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeContainerDirectory {
    /// ABI from the container header.
    pub abi: String,
    /// Directory records, in load order.
    pub entries: Vec<NativeContainerEntryInfo>,
    /// `(start, end)` byte range of each entry's sealed blob, in
    /// the same order as `entries`.
    pub blob_ranges: Vec<(usize, usize)>,
}

/// One opened (decrypted and verified) library from a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedNativeLibrary {
    /// Full APK entry name.
    pub entry: String,
    /// ABI directory name.
    pub abi: String,
    /// Effective SONAME.
    pub soname: String,
    /// `DT_NEEDED` names from the directory.
    pub dt_needed: Vec<String>,
    /// Position in load order.
    pub load_index: u32,
    /// The verified plaintext `.so` bytes.
    pub plaintext: Vec<u8>,
}

/// The section fields of one entry that the AEAD associated data
/// binds (entry, ABI, SONAME, load index, `DT_NEEDED` list): the
/// directory record a seal is made under, reconstructed identically
/// at open time from the parsed directory.
struct NativeEntryBinding<'a> {
    entry: &'a str,
    abi: &'a str,
    soname: &'a str,
    load_index: u32,
    dt_needed: &'a [String],
}

/// Associated data for one entry seal/open: the v2 magic + version,
/// the entry salt, the entry name and ABI and SONAME (each
/// length-prefixed u64, so no field can smear into the next), the
/// plaintext length (u32 LE), the plaintext SHA-256, the load
/// index (u32 LE), the `DT_NEEDED` list (count u32 LE, then each
/// name length-prefixed u64), and — on the wrapped layout — the
/// wrapped key (length-prefixed). Mirrors the DEX-unit AAD
/// discipline (`packer::v2_aad`) extended with the section fields.
fn native_entry_aad(
    salt: &[u8; PACKER_SALT_LEN_V2],
    binding: &NativeEntryBinding<'_>,
    plaintext_len: u32,
    plaintext_sha256: &[u8; 32],
    wrapped_key: Option<&[u8; 32]>,
) -> Vec<u8> {
    fn push_field(aad: &mut Vec<u8>, bytes: &[u8]) {
        aad.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        aad.extend_from_slice(bytes);
    }
    let mut aad = Vec::new();
    aad.extend_from_slice(PACKER_MAGIC_V2);
    aad.push(PACKER_VERSION_V2);
    aad.extend_from_slice(salt);
    push_field(&mut aad, binding.entry.as_bytes());
    push_field(&mut aad, binding.abi.as_bytes());
    push_field(&mut aad, binding.soname.as_bytes());
    aad.extend_from_slice(&plaintext_len.to_le_bytes());
    aad.extend_from_slice(plaintext_sha256);
    aad.extend_from_slice(&binding.load_index.to_le_bytes());
    aad.extend_from_slice(&(binding.dt_needed.len() as u64).to_le_bytes());
    for needed in binding.dt_needed {
        push_field(&mut aad, needed.as_bytes());
    }
    if let Some(wrapped) = wrapped_key {
        push_field(&mut aad, wrapped);
    }
    aad
}

/// Seal one library plaintext into its v2 blob (header + AEAD
/// body), exactly like a packed DEX unit but under
/// `KeyDomain::NativeLibrary` with the entry name as logical id.
/// With `tables`, the wrapped-key layout; without, the legacy v2
/// layout — the same dispatch `PackingSchedule::pack_unit` makes.
fn seal_native_entry(
    plaintext: &[u8],
    binding: &NativeEntryBinding<'_>,
    schedule: &KeySchedule,
    tables: Option<&WhiteBoxTables>,
) -> Result<Vec<u8>, NativeContainerError> {
    if plaintext.len() > MAX_NATIVE_LIBRARY_BYTES {
        return Err(NativeContainerError::TooLarge);
    }
    let plaintext_sha256 = sha256(plaintext);
    let len = u32::try_from(plaintext.len()).map_err(|_| NativeContainerError::TooLarge)?;
    let key: Zeroizing<[u8; 32]> = schedule
        .content_key_for(KeyDomain::NativeLibrary, binding.entry)
        .map_err(|_| NativeContainerError::Corrupt("content key derivation failed"))?;
    let salt = schedule
        .salt_for(KeyDomain::NativeLibrary, binding.entry)
        .map_err(|_| NativeContainerError::Corrupt("salt derivation failed"))?;
    let nonce = schedule
        .nonce_for(KeyDomain::NativeLibrary, binding.entry, &plaintext_sha256)
        .map_err(|_| NativeContainerError::Corrupt("nonce derivation failed"))?;
    let wrapped = match tables {
        Some(tables) => Some(
            schedule
                .wrapped_content_key_for(KeyDomain::NativeLibrary, binding.entry, tables)
                .map_err(|_| NativeContainerError::Corrupt("content key wrapping failed"))?,
        ),
        None => None,
    };
    let aad = native_entry_aad(&salt, binding, len, &plaintext_sha256, wrapped.as_ref());
    let body = seal_aead(&key, &nonce, &aad, plaintext)
        .map_err(|_| NativeContainerError::Corrupt("AEAD sealing failed"))?;
    drop(key);
    let mut out = Vec::with_capacity(PACKER_HEADER_LEN_V2_WB + body.len());
    out.extend_from_slice(PACKER_MAGIC_V2);
    out.push(PACKER_VERSION_V2);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&fnv1a32(plaintext).to_le_bytes());
    if let Some(wrapped) = &wrapped {
        out.extend_from_slice(wrapped);
    }
    out.extend_from_slice(&body);
    Ok(out)
}

/// Pack one ABI's selected libraries into a native container.
/// `inputs` MUST already be in `DT_NEEDED` load order (dependencies
/// first); the directory records that order and each entry's
/// `load_index` is its position. All inputs must carry the same
/// `abi` (the container is per-ABI by construction).
///
/// # Errors
/// Refuses an empty input list, mixed ABIs, a library over
/// [`MAX_NATIVE_LIBRARY_BYTES`], an empty/NUL entry name, and any
/// key/salt/nonce derivation or sealing failure.
pub fn pack_native_container(
    abi: &str,
    inputs: &[NativeLibrarySealInput],
    schedule: &KeySchedule,
    tables: Option<&WhiteBoxTables>,
) -> Result<PackedNativeContainer, NativeContainerError> {
    if inputs.is_empty() {
        return Err(NativeContainerError::Corrupt(
            "native container requires at least one library",
        ));
    }
    let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(inputs.len());
    let mut entries: Vec<NativeContainerEntryInfo> = Vec::with_capacity(inputs.len());
    for (index, input) in inputs.iter().enumerate() {
        if input.abi != abi {
            return Err(NativeContainerError::Corrupt(
                "native container input ABI does not match the container ABI",
            ));
        }
        if input.entry.is_empty() || input.entry.as_bytes().contains(&0) {
            return Err(NativeContainerError::Corrupt(
                "native library entry name is empty or contains NUL",
            ));
        }
        let load_index = u32::try_from(index)
            .map_err(|_| NativeContainerError::Corrupt("too many native libraries"))?;
        let binding = NativeEntryBinding {
            entry: &input.entry,
            abi,
            soname: &input.soname,
            load_index,
            dt_needed: &input.dt_needed,
        };
        let blob = seal_native_entry(&input.plaintext, &binding, schedule, tables)?;
        entries.push(NativeContainerEntryInfo {
            entry: input.entry.clone(),
            abi: abi.to_owned(),
            soname: input.soname.clone(),
            load_index,
            plaintext_len: input.plaintext.len() as u64,
            plaintext_sha256: sha256(&input.plaintext),
            ciphertext_len: blob.len() as u64,
            ciphertext_sha256: sha256(&blob),
            dt_needed: input.dt_needed.clone(),
        });
        blobs.push(blob);
    }
    // Directory plaintext: the legacy kind-1 layout, now sealed.
    let mut directory = Vec::new();
    push_u16_str(&mut directory, abi)?;
    let entry_count = u32::try_from(entries.len())
        .map_err(|_| NativeContainerError::Corrupt("too many native libraries"))?;
    directory.extend_from_slice(&entry_count.to_le_bytes());
    // load_order_count: the directory order IS the load order.
    directory.extend_from_slice(&entry_count.to_le_bytes());
    for entry in &entries {
        push_u16_str(&mut directory, &entry.entry)?;
        push_u16_str(&mut directory, &entry.abi)?;
        push_u16_str(&mut directory, &entry.soname)?;
        directory.extend_from_slice(&entry.load_index.to_le_bytes());
        directory.extend_from_slice(&entry.plaintext_len.to_le_bytes());
        directory.extend_from_slice(&entry.plaintext_sha256);
        directory.extend_from_slice(&entry.ciphertext_len.to_le_bytes());
        directory.extend_from_slice(&entry.ciphertext_sha256);
        let count = u16::try_from(entry.dt_needed.len())
            .map_err(|_| NativeContainerError::Corrupt("too many `DT_NEEDED` entries"))?;
        directory.extend_from_slice(&count.to_le_bytes());
        for needed in &entry.dt_needed {
            push_u16_str(&mut directory, needed)?;
        }
    }
    let sealed_directory = seal_native_directory(abi, &entries, &directory, schedule, tables)?;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(PACKER_MAGIC_V2);
    bytes.push(PACKER_VERSION_V2);
    bytes.push(NATIVE_SECTION_KIND_SEALED_DIRECTORY);
    bytes.extend_from_slice(NATIVE_SECTION_MAGIC_SEALED);
    bytes.push(u8::from(tables.is_some()));
    bytes.extend_from_slice(&entry_count.to_le_bytes());
    bytes.extend_from_slice(
        &u32::try_from(sealed_directory.len())
            .map_err(|_| NativeContainerError::Corrupt("native directory too large"))?
            .to_le_bytes(),
    );
    // Cleartext skeleton: blob lengths + ciphertext digests only.
    for entry in &entries {
        bytes.extend_from_slice(&entry.ciphertext_len.to_le_bytes());
        bytes.extend_from_slice(&entry.ciphertext_sha256);
    }
    bytes.extend_from_slice(&sealed_directory);
    for blob in &blobs {
        bytes.extend_from_slice(blob);
    }
    // Round-trip proof on the exact shipped bytes: the sealed
    // directory must open under this schedule and reproduce the
    // directory the packer computed, or nothing ships.
    let reopened = open_native_container_directory(&bytes, schedule, tables)?;
    if reopened.abi != abi || reopened.entries != entries {
        return Err(NativeContainerError::Corrupt(
            "sealed native directory round-trip mismatch",
        ));
    }
    Ok(PackedNativeContainer { bytes, entries })
}

/// Logical id of the sealed directory seal for one ABI. Entry
/// logical ids are full APK entry names (`lib/<abi>/...`), so
/// this can never collide with a library seal. The string also
/// ships in the runtime `.so`, so it stays neutral.
fn native_directory_logical_id(abi: &str) -> String {
    format!("nxd/{abi}")
}

/// AAD for the sealed directory: magic/version/kind/section
/// magic, salt, ABI (length-prefixed), entry count, the whole
/// cleartext skeleton (per entry ciphertext length + digest),
/// and — wrapped layout — the wrapped key (length-prefixed).
/// Mirrored byte-for-byte in `shield-native::native_load`.
fn native_directory_aad(
    salt: &[u8; PACKER_SALT_LEN_V2],
    abi: &str,
    entries: &[NativeContainerEntryInfo],
    wrapped_key: Option<&[u8; 32]>,
) -> Vec<u8> {
    fn push_field(aad: &mut Vec<u8>, bytes: &[u8]) {
        aad.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        aad.extend_from_slice(bytes);
    }
    let mut aad = Vec::new();
    aad.extend_from_slice(PACKER_MAGIC_V2);
    aad.push(PACKER_VERSION_V2);
    aad.push(NATIVE_SECTION_KIND_SEALED_DIRECTORY);
    aad.extend_from_slice(NATIVE_SECTION_MAGIC_SEALED);
    aad.extend_from_slice(salt);
    push_field(&mut aad, abi.as_bytes());
    aad.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for entry in entries {
        aad.extend_from_slice(&entry.ciphertext_len.to_le_bytes());
        aad.extend_from_slice(&entry.ciphertext_sha256);
    }
    if let Some(wrapped) = wrapped_key {
        push_field(&mut aad, wrapped);
    }
    aad
}

/// Seal the directory plaintext: salt + nonce [+ wrapped key] +
/// AEAD body, the same per-unit discipline as the entry blobs.
fn seal_native_directory(
    abi: &str,
    entries: &[NativeContainerEntryInfo],
    directory: &[u8],
    schedule: &KeySchedule,
    tables: Option<&WhiteBoxTables>,
) -> Result<Vec<u8>, NativeContainerError> {
    let logical_id = native_directory_logical_id(abi);
    let key: Zeroizing<[u8; 32]> = schedule
        .content_key_for(KeyDomain::NativeLibrary, &logical_id)
        .map_err(|_| NativeContainerError::Corrupt("directory key derivation failed"))?;
    let salt = schedule
        .salt_for(KeyDomain::NativeLibrary, &logical_id)
        .map_err(|_| NativeContainerError::Corrupt("directory salt derivation failed"))?;
    let nonce = schedule
        .nonce_for(KeyDomain::NativeLibrary, &logical_id, &sha256(directory))
        .map_err(|_| NativeContainerError::Corrupt("directory nonce derivation failed"))?;
    let wrapped = match tables {
        Some(tables) => Some(
            schedule
                .wrapped_content_key_for(KeyDomain::NativeLibrary, &logical_id, tables)
                .map_err(|_| NativeContainerError::Corrupt("directory key wrapping failed"))?,
        ),
        None => None,
    };
    let aad = native_directory_aad(&salt, abi, entries, wrapped.as_ref());
    let body = seal_aead(&key, &nonce, &aad, directory)
        .map_err(|_| NativeContainerError::Corrupt("directory AEAD sealing failed"))?;
    drop(key);
    let mut out = Vec::with_capacity(PACKER_SALT_LEN_V2 + PACKER_NONCE_LEN_V2 + 32 + body.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    if let Some(wrapped) = &wrapped {
        out.extend_from_slice(wrapped);
    }
    out.extend_from_slice(&body);
    Ok(out)
}

/// The cleartext skeleton of a native container: what host
/// verification can check without any key — entry count, each
/// sealed blob's byte range and ciphertext digest, in load
/// order. For the legacy kind-1 layout the skeleton is read
/// from the cleartext directory; for kind 2 from the skeleton
/// records. Names, SONAMEs and plaintext digests are NOT here:
/// they live inside the sealed directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeContainerSkeleton {
    /// Whether the directory is sealed (kind 2).
    pub sealed_directory: bool,
    /// `(start, end)` byte range of each sealed blob, load order.
    pub blob_ranges: Vec<(usize, usize)>,
    /// SHA-256 of each sealed blob, load order.
    pub ciphertext_sha256: Vec<[u8; 32]>,
}

/// Parse the cleartext skeleton WITHOUT decrypting: structural
/// rules (magic/version/kind, counts, blob ranges exactly tile
/// the container tail) fail closed. This is the parse
/// `final_verify` runs on the finished APK.
/// # Errors
/// Fails closed on any structural defect.
pub fn parse_native_container_skeleton(
    bytes: &[u8],
) -> Result<NativeContainerSkeleton, NativeContainerError> {
    let corrupt = NativeContainerError::Corrupt;
    if bytes.len() < CONTAINER_HEADER_PREFIX_LEN || &bytes[0..8] != PACKER_MAGIC_V2 {
        return Err(corrupt("bad native container magic"));
    }
    if bytes[8] != PACKER_VERSION_V2 {
        return Err(corrupt("unsupported native container version"));
    }
    if bytes[9] == NATIVE_SECTION_KIND && &bytes[10..18] == NATIVE_SECTION_MAGIC {
        let directory = parse_native_container(bytes)?;
        return Ok(NativeContainerSkeleton {
            sealed_directory: false,
            ciphertext_sha256: directory
                .entries
                .iter()
                .map(|entry| entry.ciphertext_sha256)
                .collect(),
            blob_ranges: directory.blob_ranges,
        });
    }
    if !is_sealed_native_container_bytes(bytes) {
        return Err(corrupt("bad native container section kind"));
    }
    let mut cursor = Cursor {
        bytes,
        offset: CONTAINER_HEADER_PREFIX_LEN,
    };
    let wrapped = cursor.take(1)?[0];
    if wrapped > 1 {
        return Err(corrupt("bad native directory wrapped flag"));
    }
    let entry_count = cursor.u32()?;
    if entry_count == 0 {
        return Err(corrupt("native container has no entries"));
    }
    let directory_len =
        usize::try_from(cursor.u32()?).map_err(|_| corrupt("native directory length overflow"))?;
    let mut blob_lengths = Vec::new();
    let mut ciphertext_sha256 = Vec::new();
    for _ in 0..entry_count {
        blob_lengths.push(
            usize::try_from(cursor.u64()?)
                .map_err(|_| corrupt("native container ciphertext length overflow"))?,
        );
        ciphertext_sha256.push(cursor.array32()?);
    }
    // Sealed directory, then blobs exactly tiling the rest.
    let directory_end = cursor
        .offset
        .checked_add(directory_len)
        .ok_or(corrupt("native container offset overflow"))?;
    if directory_end > bytes.len() {
        return Err(corrupt("sealed native directory runs past the end"));
    }
    let mut blob_ranges = Vec::with_capacity(blob_lengths.len());
    let mut blob_cursor = directory_end;
    for blob_len in &blob_lengths {
        let blob_end = blob_cursor
            .checked_add(*blob_len)
            .ok_or(corrupt("native container blob offset overflow"))?;
        if blob_end > bytes.len() {
            return Err(corrupt("native container blob runs past the end"));
        }
        blob_ranges.push((blob_cursor, blob_end));
        blob_cursor = blob_end;
    }
    if blob_cursor != bytes.len() {
        return Err(corrupt(
            "native container blobs do not exactly tile the container",
        ));
    }
    Ok(NativeContainerSkeleton {
        sealed_directory: true,
        blob_ranges,
        ciphertext_sha256,
    })
}

/// Open the sealed directory of a kind-2 container under
/// `schedule` (legacy kind-1 containers return their cleartext
/// directory): AEAD tag over the skeleton-bound AAD, salt and
/// nonce against this schedule, and every directory record
/// cross-checked against the cleartext skeleton, so a directory
/// that disagrees with the shipped blobs refuses whole.
/// # Errors
/// Fails closed on any structural, salt, AEAD or skeleton
/// mismatch; never yields a partial directory.
#[allow(clippy::too_many_lines)] // one coherent sealed-directory open
pub fn open_native_container_directory(
    bytes: &[u8],
    schedule: &KeySchedule,
    tables: Option<&WhiteBoxTables>,
) -> Result<NativeContainerDirectory, NativeContainerError> {
    let corrupt = NativeContainerError::Corrupt;
    if bytes.len() >= CONTAINER_HEADER_PREFIX_LEN
        && bytes[9] == NATIVE_SECTION_KIND
        && &bytes[10..18] == NATIVE_SECTION_MAGIC
    {
        return parse_native_container(bytes);
    }
    let skeleton = parse_native_container_skeleton(bytes)?;
    // Re-walk the header to the sealed directory blob.
    let mut cursor = Cursor {
        bytes,
        offset: CONTAINER_HEADER_PREFIX_LEN,
    };
    let wrapped_flag = cursor.take(1)?[0] == 1;
    let entry_count = cursor.u32()?;
    let directory_len =
        usize::try_from(cursor.u32()?).map_err(|_| corrupt("native directory length overflow"))?;
    for _ in 0..entry_count {
        let _ = cursor.u64()?;
        let _ = cursor.array32()?;
    }
    let sealed = cursor.take(directory_len)?;
    let header_len = PACKER_SALT_LEN_V2 + PACKER_NONCE_LEN_V2 + if wrapped_flag { 32 } else { 0 };
    if sealed.len() < header_len + PACKER_TAG_LEN_V2 {
        return Err(corrupt("truncated sealed native directory"));
    }
    let mut salt = [0_u8; PACKER_SALT_LEN_V2];
    salt.copy_from_slice(&sealed[..PACKER_SALT_LEN_V2]);
    let mut nonce = [0_u8; PACKER_NONCE_LEN_V2];
    nonce.copy_from_slice(&sealed[PACKER_SALT_LEN_V2..PACKER_SALT_LEN_V2 + PACKER_NONCE_LEN_V2]);
    let wrapped: Option<[u8; 32]> = if wrapped_flag {
        let mut raw = [0_u8; 32];
        raw.copy_from_slice(&sealed[PACKER_SALT_LEN_V2 + PACKER_NONCE_LEN_V2..header_len]);
        Some(raw)
    } else {
        None
    };
    // The ABI is inside the sealed directory; the directory key
    // is derived per ABI, so try each known ABI slot — exactly
    // one can authenticate (salt check first, cheap). The
    // runtime knows its device ABI and derives directly.
    for abi in ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"] {
        let logical_id = native_directory_logical_id(abi);
        let Ok(expected_salt) = schedule.salt_for(KeyDomain::NativeLibrary, &logical_id) else {
            continue;
        };
        if salt != expected_salt {
            continue;
        }
        // Skeleton records as directory-shaped entries for the AAD.
        let skeleton_entries: Vec<NativeContainerEntryInfo> = skeleton
            .blob_ranges
            .iter()
            .zip(&skeleton.ciphertext_sha256)
            .enumerate()
            .map(|(index, ((start, end), digest))| NativeContainerEntryInfo {
                entry: String::new(),
                abi: abi.to_owned(),
                soname: String::new(),
                load_index: u32::try_from(index).unwrap_or(u32::MAX),
                plaintext_len: 0,
                plaintext_sha256: [0_u8; 32],
                ciphertext_len: u64::try_from(end - start).unwrap_or(u64::MAX),
                ciphertext_sha256: *digest,
                dt_needed: Vec::new(),
            })
            .collect();
        let aad = native_directory_aad(&salt, abi, &skeleton_entries, wrapped.as_ref());
        let body = &sealed[header_len..];
        let plain = match (&wrapped, tables) {
            (Some(wrapped_key), Some(tables)) => {
                let key: Zeroizing<[u8; 32]> =
                    nexora_shield_crypto::unwrap_wrapped_content_key(wrapped_key, tables);
                open_aead(&key, &nonce, &aad, body)
            }
            (Some(_), None) => {
                return Err(corrupt(
                    "white-box-wrapped native directory requires white-box tables",
                ));
            }
            (None, _) => {
                let key = schedule
                    .content_key_for(KeyDomain::NativeLibrary, &logical_id)
                    .map_err(|_| corrupt("directory key derivation failed"))?;
                open_aead(&key, &nonce, &aad, body)
            }
        }
        .map_err(|_| corrupt("sealed native directory AEAD authentication failed"))?;
        let expected_nonce = schedule
            .nonce_for(KeyDomain::NativeLibrary, &logical_id, &sha256(&plain))
            .map_err(|_| corrupt("directory nonce derivation failed"))?;
        if nonce != expected_nonce {
            return Err(corrupt(
                "sealed native directory nonce does not match its plaintext",
            ));
        }
        let directory = parse_directory_plaintext(&plain, skeleton.blob_ranges.clone())?;
        if directory.abi != abi || directory.entries.len() != skeleton.blob_ranges.len() {
            return Err(corrupt("sealed native directory ABI/count mismatch"));
        }
        for (entry, digest) in directory.entries.iter().zip(&skeleton.ciphertext_sha256) {
            if &entry.ciphertext_sha256 != digest {
                return Err(corrupt(
                    "sealed native directory disagrees with the container skeleton",
                ));
            }
        }
        return Ok(directory);
    }
    Err(corrupt(
        "sealed native directory salt does not match this build (another certificate or build)",
    ))
}

/// Parse directory plaintext (the legacy kind-1 record layout)
/// with the blob ranges the skeleton already tiled.
fn parse_directory_plaintext(
    plain: &[u8],
    blob_ranges: Vec<(usize, usize)>,
) -> Result<NativeContainerDirectory, NativeContainerError> {
    let corrupt = NativeContainerError::Corrupt;
    let mut cursor = Cursor {
        bytes: plain,
        offset: 0,
    };
    let abi = cursor.string()?;
    let entry_count = cursor.u32()?;
    let load_order_count = cursor.u32()?;
    if entry_count == 0 || entry_count != load_order_count {
        return Err(corrupt(
            "native container entry count does not match its load order",
        ));
    }
    let mut entries = Vec::new();
    for position in 0..entry_count {
        let entry = cursor.string()?;
        let entry_abi = cursor.string()?;
        let soname = cursor.string()?;
        let load_index = cursor.u32()?;
        let plaintext_len = cursor.u64()?;
        let plaintext_sha256 = cursor.array32()?;
        let ciphertext_len = cursor.u64()?;
        let ciphertext_sha256 = cursor.array32()?;
        let needed_count = cursor.u16()?;
        let mut dt_needed = Vec::with_capacity(usize::from(needed_count));
        for _ in 0..needed_count {
            dt_needed.push(cursor.string()?);
        }
        if entry_abi != abi {
            return Err(corrupt(
                "native container entry ABI does not match the container ABI",
            ));
        }
        if load_index != position {
            return Err(corrupt(
                "native container load index is not the directory position",
            ));
        }
        entries.push(NativeContainerEntryInfo {
            entry,
            abi: entry_abi,
            soname,
            load_index,
            plaintext_len,
            plaintext_sha256,
            ciphertext_len,
            ciphertext_sha256,
            dt_needed,
        });
    }
    if cursor.offset != plain.len() {
        return Err(corrupt("sealed native directory has trailing bytes"));
    }
    Ok(NativeContainerDirectory {
        abi,
        entries,
        blob_ranges,
    })
}

fn push_u16_str(out: &mut Vec<u8>, value: &str) -> Result<(), NativeContainerError> {
    let len = u16::try_from(value.len())
        .map_err(|_| NativeContainerError::Corrupt("native container string field too long"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

/// Bounds-checked little-endian cursor over container bytes.
struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], NativeContainerError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(NativeContainerError::Corrupt(
                "native container offset overflow",
            ))?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or(NativeContainerError::Corrupt("truncated native container"))?;
        self.offset = end;
        Ok(slice)
    }

    fn u16(&mut self) -> Result<u16, NativeContainerError> {
        let raw = self.take(2)?;
        Ok(u16::from_le_bytes([raw[0], raw[1]]))
    }

    fn u32(&mut self) -> Result<u32, NativeContainerError> {
        let raw = self.take(4)?;
        Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    fn u64(&mut self) -> Result<u64, NativeContainerError> {
        let raw = self.take(8)?;
        Ok(u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    }

    fn array32(&mut self) -> Result<[u8; 32], NativeContainerError> {
        let raw = self.take(32)?;
        let mut out = [0_u8; 32];
        out.copy_from_slice(raw);
        Ok(out)
    }

    fn string(&mut self) -> Result<String, NativeContainerError> {
        let len = usize::from(self.u16()?);
        let raw = self.take(len)?;
        String::from_utf8(raw.to_vec())
            .map_err(|_| NativeContainerError::Corrupt("native container string is not UTF-8"))
    }
}

/// Parse a LEGACY (kind 1) native container's cleartext
/// directory WITHOUT decrypting anything. Kind-2 containers
/// refuse here — their directory is sealed; use
/// [`parse_native_container_skeleton`] (no keys) or
/// [`open_native_container_directory`] (with the schedule).
///
/// Structural rules enforced here: v2 magic/version, section kind
/// and section magic, entry ABI == header ABI, load indices are
/// the sequential directory positions, the load-order count equals
/// the entry count, and the blob ranges exactly tile the bytes
/// after the directory (no trailing garbage, no overlap).
///
/// # Errors
/// Fails closed on any structural defect; never yields a partial
/// directory.
pub fn parse_native_container(
    bytes: &[u8],
) -> Result<NativeContainerDirectory, NativeContainerError> {
    let corrupt = NativeContainerError::Corrupt;
    if bytes.len() < CONTAINER_HEADER_PREFIX_LEN {
        return Err(corrupt("truncated native container header"));
    }
    if &bytes[0..8] != PACKER_MAGIC_V2 {
        return Err(corrupt("bad native container magic"));
    }
    if bytes[8] != PACKER_VERSION_V2 {
        return Err(corrupt("unsupported native container version"));
    }
    if is_sealed_native_container_bytes(bytes) {
        return Err(corrupt(
            "sealed native container directory requires the content schedule",
        ));
    }
    if bytes[9] != NATIVE_SECTION_KIND {
        return Err(corrupt("bad native container section kind"));
    }
    if &bytes[10..18] != NATIVE_SECTION_MAGIC {
        return Err(corrupt("bad native container section magic"));
    }
    let mut cursor = Cursor {
        bytes,
        offset: CONTAINER_HEADER_PREFIX_LEN,
    };
    let abi = cursor.string()?;
    let entry_count = cursor.u32()?;
    let load_order_count = cursor.u32()?;
    if entry_count == 0 || entry_count != load_order_count {
        return Err(corrupt(
            "native container entry count does not match its load order",
        ));
    }
    let mut entries = Vec::new();
    let mut blob_lengths: Vec<usize> = Vec::new();
    for position in 0..entry_count {
        let entry = cursor.string()?;
        let entry_abi = cursor.string()?;
        let soname = cursor.string()?;
        let load_index = cursor.u32()?;
        let plaintext_len = cursor.u64()?;
        let plaintext_sha256 = cursor.array32()?;
        let ciphertext_len = cursor.u64()?;
        let ciphertext_sha256 = cursor.array32()?;
        let needed_count = cursor.u16()?;
        let mut dt_needed = Vec::with_capacity(usize::from(needed_count));
        for _ in 0..needed_count {
            dt_needed.push(cursor.string()?);
        }
        if entry_abi != abi {
            return Err(corrupt(
                "native container entry ABI does not match the container ABI",
            ));
        }
        if load_index != position {
            return Err(corrupt(
                "native container load index is not the directory position",
            ));
        }
        let blob_len = usize::try_from(ciphertext_len)
            .map_err(|_| corrupt("native container ciphertext length overflow"))?;
        blob_lengths.push(blob_len);
        entries.push(NativeContainerEntryInfo {
            entry,
            abi: entry_abi,
            soname,
            load_index,
            plaintext_len,
            plaintext_sha256,
            ciphertext_len,
            ciphertext_sha256,
            dt_needed,
        });
    }
    // The sealed blobs start where the directory ends and must
    // exactly tile the rest of the container.
    let mut blob_ranges = Vec::with_capacity(blob_lengths.len());
    let mut blob_cursor = cursor.offset;
    for blob_len in &blob_lengths {
        let blob_end = blob_cursor
            .checked_add(*blob_len)
            .ok_or(corrupt("native container blob offset overflow"))?;
        if blob_end > bytes.len() {
            return Err(corrupt("native container blob runs past the end"));
        }
        blob_ranges.push((blob_cursor, blob_end));
        blob_cursor = blob_end;
    }
    if blob_cursor != bytes.len() {
        return Err(corrupt(
            "native container blobs do not exactly tile the container",
        ));
    }
    Ok(NativeContainerDirectory {
        abi,
        entries,
        blob_ranges,
    })
}

/// Open (decrypt and verify) every entry of a native container,
/// host-side. Checks, in order per entry: the stored ciphertext
/// digest against the blob bytes, the blob's v2 header (magic,
/// version, layout by total length), the header salt against this
/// schedule, the AEAD tag against the AAD rebuilt from the
/// directory fields, the plaintext length and FNV-1a-32, the
/// deterministic nonce, and finally the plaintext SHA-256 against
/// the directory. Any mismatch fails the WHOLE container closed —
/// no partial plaintext is ever returned.
///
/// # Errors
/// Fails closed on any structural, digest, salt, AEAD, checksum or
/// nonce mismatch.
pub fn open_native_container(
    bytes: &[u8],
    schedule: &KeySchedule,
    tables: Option<&WhiteBoxTables>,
) -> Result<Vec<OpenedNativeLibrary>, NativeContainerError> {
    let directory = open_native_container_directory(bytes, schedule, tables)?;
    let mut opened = Vec::with_capacity(directory.entries.len());
    for (entry_info, &(start, end)) in directory.entries.iter().zip(&directory.blob_ranges) {
        let blob = &bytes[start..end];
        if sha256(blob) != entry_info.ciphertext_sha256 {
            return Err(NativeContainerError::Corrupt(
                "native library ciphertext digest mismatch",
            ));
        }
        let plaintext = open_native_entry(blob, entry_info, schedule, tables)?;
        opened.push(OpenedNativeLibrary {
            entry: entry_info.entry.clone(),
            abi: entry_info.abi.clone(),
            soname: entry_info.soname.clone(),
            dt_needed: entry_info.dt_needed.clone(),
            load_index: entry_info.load_index,
            plaintext,
        });
    }
    Ok(opened)
}

fn open_native_entry(
    blob: &[u8],
    entry_info: &NativeContainerEntryInfo,
    schedule: &KeySchedule,
    tables: Option<&WhiteBoxTables>,
) -> Result<Vec<u8>, NativeContainerError> {
    let corrupt = NativeContainerError::Corrupt;
    if blob.len() < PACKER_HEADER_LEN_V2 {
        return Err(corrupt("truncated native library header"));
    }
    if &blob[0..8] != PACKER_MAGIC_V2 {
        return Err(corrupt("bad native library magic"));
    }
    if blob[8] != PACKER_VERSION_V2 {
        return Err(corrupt("unsupported native library version"));
    }
    let plaintext_len = u32::from_le_bytes([blob[49], blob[50], blob[51], blob[52]]) as usize;
    if plaintext_len as u64 != entry_info.plaintext_len || plaintext_len > MAX_NATIVE_LIBRARY_BYTES
    {
        return Err(corrupt(
            "native library length does not match the container directory",
        ));
    }
    // Layout dispatch by total length, exactly as the DEX opener:
    // legacy 57-byte header, or wrapped 89-byte header.
    let header_len = if blob.len() == PACKER_HEADER_LEN_V2 + plaintext_len + PACKER_TAG_LEN_V2 {
        PACKER_HEADER_LEN_V2
    } else if blob.len() == PACKER_HEADER_LEN_V2_WB + plaintext_len + PACKER_TAG_LEN_V2 {
        PACKER_HEADER_LEN_V2_WB
    } else {
        return Err(corrupt("native library length mismatch"));
    };
    let mut salt = [0_u8; PACKER_SALT_LEN_V2];
    salt.copy_from_slice(&blob[9..25]);
    let mut nonce = [0_u8; PACKER_NONCE_LEN_V2];
    nonce.copy_from_slice(&blob[25..49]);
    let expected_fnv = u32::from_le_bytes([blob[53], blob[54], blob[55], blob[56]]);
    let expected_salt = schedule
        .salt_for(KeyDomain::NativeLibrary, &entry_info.entry)
        .map_err(|_| corrupt("salt derivation failed"))?;
    if salt != expected_salt {
        return Err(corrupt(
            "native library salt does not match this build (another certificate or build)",
        ));
    }
    let wrapped: Option<[u8; 32]> = if header_len == PACKER_HEADER_LEN_V2_WB {
        let mut raw = [0_u8; 32];
        raw.copy_from_slice(&blob[PACKER_HEADER_LEN_V2..PACKER_HEADER_LEN_V2_WB]);
        Some(raw)
    } else {
        None
    };
    let len_u32 = u32::try_from(plaintext_len).map_err(|_| corrupt("native library length"))?;
    let binding = NativeEntryBinding {
        entry: &entry_info.entry,
        abi: &entry_info.abi,
        soname: &entry_info.soname,
        load_index: entry_info.load_index,
        dt_needed: &entry_info.dt_needed,
    };
    let aad = native_entry_aad(
        &salt,
        &binding,
        len_u32,
        &entry_info.plaintext_sha256,
        wrapped.as_ref(),
    );
    let body = &blob[header_len..];
    let plain = match (&wrapped, tables) {
        (Some(wrapped_key), Some(tables)) => {
            let key: Zeroizing<[u8; 32]> =
                nexora_shield_crypto::unwrap_wrapped_content_key(wrapped_key, tables);
            open_aead(&key, &nonce, &aad, body)
                .map_err(|_| corrupt("native library AEAD authentication failed"))?
        }
        (Some(_), None) => {
            return Err(corrupt(
                "white-box-wrapped native library requires white-box tables",
            ));
        }
        (None, _) => {
            let key = schedule
                .content_key_for(KeyDomain::NativeLibrary, &entry_info.entry)
                .map_err(|_| corrupt("content key derivation failed"))?;
            open_aead(&key, &nonce, &aad, body)
                .map_err(|_| corrupt("native library AEAD authentication failed"))?
        }
    };
    if plain.len() != plaintext_len || fnv1a32(&plain) != expected_fnv {
        return Err(corrupt("native library checksum mismatch"));
    }
    if sha256(&plain) != entry_info.plaintext_sha256 {
        return Err(corrupt("native library plaintext digest mismatch"));
    }
    let expected_nonce = schedule
        .nonce_for(KeyDomain::NativeLibrary, &entry_info.entry, &sha256(&plain))
        .map_err(|_| corrupt("nonce derivation failed"))?;
    if nonce != expected_nonce {
        return Err(corrupt(
            "native library nonce does not match the sealed plaintext",
        ));
    }
    Ok(plain)
}

/// Android system libraries: provided by the OS, never shipped in
/// an app APK, and therefore never a refusal reason when a foreign
/// library lists one in `DT_NEEDED` (the reconciled dependency
/// rule in the module docs). A library with one of these names
/// that IS shipped in the APK is an app graph node like any other
/// — the list only applies to names absent from the APK.
pub const SYSTEM_LIBRARY_NAMES: &[&str] = &[
    "libc.so",
    "libm.so",
    "libdl.so",
    "liblog.so",
    "libandroid.so",
    "libEGL.so",
    "libGLESv1_CM.so",
    "libGLESv2_CM.so",
    "libGLESv3_CM.so",
    "libvulkan.so",
    "libjnigraphics.so",
    "libOpenSLES.so",
    "libz.so",
    "libmediandk.so",
    "libaaudio.so",
    "libcamera2ndk.so",
    "libsync.so",
    "libnativewindow.so",
    // The platform C++ runtime: shipped in the system image
    // (older NDK/GCC toolchains link it directly — observed in
    // Hex Custom 10.6.4's libopenvpn.so/libovpnexec.so, which need
    // it without shipping it).
    "libstdc++.so",
];

/// Whether `name` is a known Android system library.
#[must_use]
pub fn is_system_library(name: &str) -> bool {
    SYSTEM_LIBRARY_NAMES.contains(&name)
}

/// The dynamic-linking facts the protector reads from one foreign
/// ELF: its `DT_SONAME` (when present) and its `DT_NEEDED` names
/// in ELF order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ElfDynamicInfo {
    /// `DT_SONAME` string, when the ELF carries one.
    pub soname: Option<String>,
    /// `DT_NEEDED` strings, in dynamic-section order.
    pub dt_needed: Vec<String>,
}

/// Read `DT_SONAME` / `DT_NEEDED` from a little-endian ELF32 or
/// ELF64 shared object by walking its program headers (`PT_LOAD`
/// for the virtual-address → file-offset map, `PT_DYNAMIC` for the
/// entries). A library with no `PT_DYNAMIC` segment (a hollow or
/// fully static object) yields empty info, not an error — the
/// structural ELF validation in the inventory is what refuses
/// malformed files; this parser only refuses a dynamic section it
/// cannot resolve (strtab outside the file, unterminated string).
///
/// # Errors
/// Fails closed on a bad ELF header, a truncated program-header or
/// dynamic table, an unresolvable string table, or a non-UTF-8
/// dynamic string.
pub fn elf_dynamic_info(bytes: &[u8]) -> Result<ElfDynamicInfo, NativeContainerError> {
    let corrupt = NativeContainerError::Corrupt;
    if bytes.len() < 52 || &bytes[0..4] != b"\x7fELF" {
        return Err(corrupt("ELF magic missing for `DT_NEEDED` parsing"));
    }
    let class = bytes[4];
    if class != 1 && class != 2 {
        return Err(corrupt("ELF class invalid for `DT_NEEDED` parsing"));
    }
    if bytes[5] != 1 {
        return Err(corrupt("ELF data encoding is not little-endian"));
    }
    let (loads, dynamic) = elf_load_and_dynamic_segments(bytes, class)?;
    let Some((dynamic_offset, dynamic_filesz)) = dynamic else {
        return Ok(ElfDynamicInfo::default());
    };
    let dynamic_offset =
        usize::try_from(dynamic_offset).map_err(|_| corrupt("dynamic segment offset overflow"))?;
    let dynamic_filesz =
        usize::try_from(dynamic_filesz).map_err(|_| corrupt("dynamic segment size overflow"))?;
    let dynamic_end = dynamic_offset
        .checked_add(dynamic_filesz)
        .ok_or_else(|| corrupt("dynamic segment overflow"))?;
    if dynamic_end > bytes.len() {
        return Err(corrupt("dynamic segment is truncated"));
    }
    let entry_size = if class == 2 { 16 } else { 8 };
    let mut needed_offsets: Vec<u64> = Vec::new();
    let mut soname_offset: Option<u64> = None;
    let mut strtab_vaddr: Option<u64> = None;
    let mut strtab_size: u64 = 0;
    let mut cursor = dynamic_offset;
    while cursor + entry_size <= dynamic_end {
        // Tags compared as u64: the tags read here (0, 1, 5, 10,
        // 14) are small positives; any other tag simply does not
        // match an arm.
        let (tag, value) = if class == 2 {
            (le_u64(bytes, cursor)?, le_u64(bytes, cursor + 8)?)
        } else {
            (
                u64::from(le_u32(bytes, cursor)?),
                u64::from(le_u32(bytes, cursor + 4)?),
            )
        };
        cursor += entry_size;
        match tag {
            0 => break,
            1 => needed_offsets.push(value),
            5 => strtab_vaddr = Some(value),
            10 => strtab_size = value,
            14 => soname_offset = Some(value),
            _ => {}
        }
    }
    if needed_offsets.is_empty() && soname_offset.is_none() {
        return Ok(ElfDynamicInfo::default());
    }
    let Some(strtab_vaddr) = strtab_vaddr else {
        return Err(corrupt("dynamic string table address missing"));
    };
    // Virtual address -> file offset through the PT_LOAD map.
    let strtab_offset = loads
        .iter()
        .find(|(vaddr, _, filesz)| strtab_vaddr >= *vaddr && strtab_vaddr < vaddr + filesz)
        .map(|(vaddr, offset, _)| offset + (strtab_vaddr - vaddr))
        .ok_or_else(|| corrupt("dynamic string table is outside the load segments"))?;
    let strtab_offset = usize::try_from(strtab_offset)
        .map_err(|_| corrupt("dynamic string table offset overflow"))?;
    let strtab_size =
        usize::try_from(strtab_size).map_err(|_| corrupt("dynamic string table size overflow"))?;
    let strtab_end = strtab_offset
        .checked_add(strtab_size)
        .ok_or_else(|| corrupt("dynamic string table overflow"))?;
    if strtab_end > bytes.len() {
        return Err(corrupt("dynamic string table is truncated"));
    }
    let strtab = &bytes[strtab_offset..strtab_end];
    let read_string = |offset: u64| -> Result<String, NativeContainerError> {
        let start =
            usize::try_from(offset).map_err(|_| corrupt("dynamic string offset overflow"))?;
        let raw = strtab
            .get(start..)
            .ok_or_else(|| corrupt("dynamic string offset outside the string table"))?;
        let end = raw
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| corrupt("dynamic string is unterminated"))?;
        String::from_utf8(raw[..end].to_vec()).map_err(|_| corrupt("dynamic string is not UTF-8"))
    };
    let mut dt_needed = Vec::with_capacity(needed_offsets.len());
    for offset in &needed_offsets {
        dt_needed.push(read_string(*offset)?);
    }
    let soname = match soname_offset {
        Some(offset) => Some(read_string(offset)?),
        None => None,
    };
    Ok(ElfDynamicInfo { soname, dt_needed })
}

fn le_u16(bytes: &[u8], offset: usize) -> Result<u16, NativeContainerError> {
    let raw = bytes
        .get(offset..offset + 2)
        .ok_or(NativeContainerError::Corrupt("truncated ELF header"))?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn le_u32(bytes: &[u8], offset: usize) -> Result<u32, NativeContainerError> {
    let raw = bytes
        .get(offset..offset + 4)
        .ok_or(NativeContainerError::Corrupt("truncated ELF header"))?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn le_u64(bytes: &[u8], offset: usize) -> Result<u64, NativeContainerError> {
    let raw = bytes
        .get(offset..offset + 8)
        .ok_or(NativeContainerError::Corrupt("truncated ELF header"))?;
    Ok(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}

/// One `PT_LOAD` segment as `(virtual address, file offset, file
/// size)`.
type ElfLoadSegment = (u64, u64, u64);
/// The segment scan result: the `PT_LOAD` map plus the
/// `PT_DYNAMIC` segment as `(file offset, file size)`.
type ElfSegmentScan = (Vec<ElfLoadSegment>, Option<(u64, u64)>);

/// Scan the program headers for the `PT_LOAD` map and the
/// `PT_DYNAMIC` segment. A header claiming no program headers (or a
/// wrong entry size) yields empty results, matching the tolerant
/// "no dynamic section" outcome; a truncated table refuses.
fn elf_load_and_dynamic_segments(
    bytes: &[u8],
    class: u8,
) -> Result<ElfSegmentScan, NativeContainerError> {
    let corrupt = NativeContainerError::Corrupt;
    // (phoff, phentsize, phnum) per class.
    let (phoff, phentsize, phnum) = if class == 2 {
        (
            usize::try_from(le_u64(bytes, 32)?)
                .map_err(|_| corrupt("program header offset overflow"))?,
            usize::from(le_u16(bytes, 54)?),
            usize::from(le_u16(bytes, 56)?),
        )
    } else {
        (
            usize::try_from(le_u32(bytes, 28)?)
                .map_err(|_| corrupt("program header offset overflow"))?,
            usize::from(le_u16(bytes, 42)?),
            usize::from(le_u16(bytes, 44)?),
        )
    };
    let expected_phentsize = if class == 2 { 56 } else { 32 };
    if phnum == 0 || phoff == 0 || phentsize != expected_phentsize {
        return Ok((Vec::new(), None));
    }
    // `PT_LOAD` segments (vaddr, file offset, filesz) + `PT_DYNAMIC`.
    let mut loads: Vec<ElfLoadSegment> = Vec::new();
    let mut dynamic: Option<(u64, u64)> = None; // (file offset, filesz)
    for index in 0..phnum {
        let base = phoff
            .checked_add(
                index
                    .checked_mul(phentsize)
                    .ok_or(NativeContainerError::Corrupt("program header overflow"))?,
            )
            .ok_or(NativeContainerError::Corrupt("program header overflow"))?;
        if base + phentsize > bytes.len() {
            return Err(corrupt("program header table is truncated"));
        }
        let p_type = le_u32(bytes, base)?;
        let (p_offset, p_vaddr, p_filesz) = if class == 2 {
            (
                le_u64(bytes, base + 8)?,
                le_u64(bytes, base + 16)?,
                le_u64(bytes, base + 32)?,
            )
        } else {
            (
                u64::from(le_u32(bytes, base + 4)?),
                u64::from(le_u32(bytes, base + 8)?),
                u64::from(le_u32(bytes, base + 16)?),
            )
        };
        match p_type {
            1 => loads.push((p_vaddr, p_offset, p_filesz)),
            2 => dynamic = Some((p_offset, p_filesz)),
            _ => {}
        }
    }
    Ok((loads, dynamic))
}

/// One node of a per-ABI dependency graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeLibraryNode {
    /// Full APK entry name.
    pub entry: String,
    /// ABI directory name.
    pub abi: String,
    /// Effective SONAME (`DT_SONAME`, or the file name).
    pub soname: String,
    /// `DT_NEEDED` names from the ELF, in ELF order.
    pub dt_needed: Vec<String>,
}

/// Effective SONAME of a library: its `DT_SONAME` when present,
/// else the entry's file name (the name the linker resolves by).
#[must_use]
pub fn effective_soname(entry: &str, dynamic: &ElfDynamicInfo) -> String {
    dynamic
        .soname
        .clone()
        .unwrap_or_else(|| entry.rsplit('/').next().unwrap_or(entry).to_owned())
}

/// Compute the `DT_NEEDED` load order for one ABI's FULL graph
/// (selected and unselected libraries together): indices into
/// `nodes` such that every library appears after all of its
/// in-APK dependencies. Ties break by input order, so the result
/// is deterministic for a sorted inventory.
///
/// This is the reconciled rule from the module docs: system
/// libraries are ignored edges, a missing non-system dependency
/// or a cycle is an exact recorded refusal, and a self-dependency
/// is ignored.
///
/// # Errors
/// [`NativeContainerError::GraphRefused`] with the exact reason:
/// a duplicate SONAME/file name, a missing non-system dependency
/// (naming entry, ABI and needed name), or a dependency cycle
/// (naming the cycle).
pub fn native_load_order(nodes: &[NativeLibraryNode]) -> Result<Vec<usize>, NativeContainerError> {
    let refused = NativeContainerError::GraphRefused;
    // Name → node index, by SONAME and by file name. A collision
    // makes resolution ambiguous and refuses.
    let mut by_name: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, node) in nodes.iter().enumerate() {
        let file_name = node.entry.rsplit('/').next().unwrap_or(&node.entry);
        for name in [node.soname.as_str(), file_name] {
            if let Some(existing) = by_name.insert(name, index) {
                if existing != index {
                    return Err(refused(format!(
                        "native library graph for ABI '{}' is ambiguous: '{}' is claimed by both '{}' and '{}'",
                        node.abi, name, nodes[existing].entry, node.entry
                    )));
                }
            }
        }
    }
    // Edges: node -> dependencies (in-APK only).
    let mut dependencies: Vec<Vec<usize>> = Vec::with_capacity(nodes.len());
    for (index, node) in nodes.iter().enumerate() {
        let mut deps = Vec::new();
        for needed in &node.dt_needed {
            if let Some(&dep) = by_name.get(needed.as_str()) {
                if dep != index {
                    deps.push(dep);
                }
                continue;
            }
            if is_system_library(needed) {
                continue;
            }
            return Err(refused(format!(
                "native library '{}' (ABI '{}') depends on '{}', which is missing from the APK and is not a known system library; refusing to encrypt a library whose dependency cannot be resolved",
                node.entry, node.abi, needed
            )));
        }
        dependencies.push(deps);
    }
    // Kahn topological sort, dependencies first, input-order ties.
    let mut placed = vec![false; nodes.len()];
    let mut order: Vec<usize> = Vec::with_capacity(nodes.len());
    loop {
        let mut progressed = false;
        for index in 0..nodes.len() {
            if placed[index] {
                continue;
            }
            if dependencies[index].iter().all(|dep| placed[*dep]) {
                placed[index] = true;
                order.push(index);
                progressed = true;
            }
        }
        if order.len() == nodes.len() {
            return Ok(order);
        }
        if !progressed {
            // Stalled: every remaining node waits on another
            // remaining node — there is a cycle. Name one exactly
            // by walking dependency edges among the unplaced.
            let cycle = match find_cycle(&dependencies, &placed) {
                Some(indices) => indices
                    .iter()
                    .map(|index| nodes[*index].entry.clone())
                    .collect::<Vec<_>>()
                    .join(" -> "),
                None => nodes
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| !placed[*index])
                    .map(|(_, node)| node.entry.clone())
                    .collect::<Vec<_>>()
                    .join(", "),
            };
            let abi = nodes.first().map_or("?", |node| node.abi.as_str());
            return Err(refused(format!(
                "native library dependency cycle in ABI '{abi}': {cycle}; refusing to encrypt libraries whose load order cannot be resolved"
            )));
        }
    }
}

/// Find one dependency cycle among unplaced nodes by DFS over
/// `node -> dependency` edges; returns the cycle with the start
/// repeated at the end (`a -> b -> a`).
fn find_cycle(dependencies: &[Vec<usize>], placed: &[bool]) -> Option<Vec<usize>> {
    fn visit(
        node: usize,
        dependencies: &[Vec<usize>],
        placed: &[bool],
        state: &mut Vec<u8>, // 0 unvisited, 1 on stack, 2 done
        stack: &mut Vec<usize>,
    ) -> Option<Vec<usize>> {
        state[node] = 1;
        stack.push(node);
        for dep in &dependencies[node] {
            if placed[*dep] {
                continue;
            }
            match state[*dep] {
                1 => {
                    let start = stack.iter().position(|item| item == dep)?;
                    let mut cycle = stack[start..].to_vec();
                    cycle.push(*dep);
                    return Some(cycle);
                }
                0 => {
                    if let Some(cycle) = visit(*dep, dependencies, placed, state, stack) {
                        return Some(cycle);
                    }
                }
                _ => {}
            }
        }
        stack.pop();
        state[node] = 2;
        None
    }
    let mut state = vec![0_u8; dependencies.len()];
    let mut stack = Vec::new();
    for node in 0..dependencies.len() {
        if !placed[node] && state[node] == 0 {
            if let Some(cycle) = visit(node, dependencies, placed, &mut state, &mut stack) {
                return Some(cycle);
            }
        }
    }
    None
}

/// Suggested own/third-party classification of a foreign library.
/// This is a HEURISTIC presented to the user as a suggestion
/// (PLAN §4.2 point 8): the classification can be wrong, and the
/// user's selection config always wins. Recorded in the evidence
/// next to the final decision so an audit can see both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuggestedClassification {
    /// Suggested: the app's own library (protect it).
    Own,
    /// Suggested: a third-party library (still protected by
    /// default — the user unmarks what they do not want).
    ThirdParty,
}

impl SuggestedClassification {
    /// Evidence token: `own` / `third-party`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::ThirdParty => "third-party",
        }
    }
}

/// Stems of widely shipped third-party native libraries. Naming
/// one suggests third-party even when the name happens to contain
/// a package segment; the list is a heuristic aid, never a gate.
const KNOWN_THIRD_PARTY_STEMS: &[&str] = &[
    "androidx.graphics.path",
    "conscrypt_jni",
    "datastore_shared_counter",
    "c++_shared",
    "crypto",
    "ssl",
    "sodium",
    "sqlcipher",
    "mmkv",
    "ffmpeg",
    "avcodec",
    "avformat",
    "avutil",
    "swscale",
    "tensorflowlite",
    "onnxruntime",
    "hermes",
    "reactnativejni",
    "fbjni",
    "v8",
];

/// Suggest whether a library is the app's own or third-party.
///
/// Heuristic, in order: (1) a known third-party stem (or a stem
/// starting with one, e.g. `avcodec_58`) suggests third-party;
/// (2) a stem that starts with, or contains, a package segment of
/// the application id (segments of length ≥ 4, so `com`/`app` do
/// not match everything) suggests own; (3) anything else suggests
/// third-party. The stem is the file name without the `lib`
/// prefix and `.so` suffix, lowercased.
///
/// # Errors
/// Never fails; kept fallible-free by design (a suggestion).
#[must_use]
pub fn suggest_classification(entry: &str, application_id: &str) -> SuggestedClassification {
    let file_name = entry.rsplit('/').next().unwrap_or(entry);
    let stem = file_name
        .strip_prefix("lib")
        .unwrap_or(file_name)
        .strip_suffix(".so")
        .unwrap_or(file_name)
        .to_ascii_lowercase();
    if KNOWN_THIRD_PARTY_STEMS
        .iter()
        .any(|known| stem == *known || stem.starts_with(&format!("{known}_")))
    {
        return SuggestedClassification::ThirdParty;
    }
    for segment in application_id.split('.') {
        let segment = segment.to_ascii_lowercase();
        if segment.len() >= 4 && (stem.starts_with(&segment) || stem.contains(&segment)) {
            return SuggestedClassification::Own;
        }
    }
    SuggestedClassification::ThirdParty
}

/// Per-library selection input to the protector config (PLAN
/// §4.2 point 8): for each `(entry, ABI)` the user may mark the
/// library protect or exclude. Entries not listed keep the
/// profile default (protect in Hardened/Maximum, passthrough in
/// Standard/Custom). The entry name already contains the ABI
/// (`lib/<abi>/<file>.so`); the ABI is carried alongside so a
/// decision can never silently apply across ABIs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeLibrarySelection {
    decisions: BTreeMap<(String, String), bool>,
}

impl NativeLibrarySelection {
    /// An empty selection (every library keeps its default).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one library's decision.
    pub fn set(&mut self, entry: &str, abi: &str, protect: bool) {
        self.decisions
            .insert((entry.to_owned(), abi.to_owned()), protect);
    }

    /// The user's decision for one library, when listed.
    #[must_use]
    pub fn decision(&self, entry: &str, abi: &str) -> Option<bool> {
        self.decisions
            .get(&(entry.to_owned(), abi.to_owned()))
            .copied()
    }

    /// Whether any decision is recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.decisions.is_empty()
    }

    /// The recorded decisions as `(entry, abi, protect)` triples,
    /// sorted by entry then ABI.
    #[must_use]
    pub fn decisions(&self) -> Vec<(String, String, bool)> {
        self.decisions
            .iter()
            .map(|((entry, abi), protect)| (entry.clone(), abi.clone(), *protect))
            .collect()
    }
}

/// Validate a selection against an inventory: every recorded
/// decision must name a library that exists (same entry and ABI).
/// A decision for a library that is not in the APK is a config
/// error and refuses fail-closed — silently ignoring it would
/// record a protection that never happened.
///
/// # Errors
/// Refuses with the exact unknown `(entry, ABI)` pair.
pub fn validate_selection_against(
    selection: &NativeLibrarySelection,
    entries: &[(String, String)],
) -> Result<(), NativeContainerError> {
    let known: BTreeSet<&(String, String)> = entries.iter().collect();
    for (entry, abi, _) in selection.decisions() {
        if !known.contains(&(entry.clone(), abi.clone())) {
            return Err(NativeContainerError::GraphRefused(format!(
                "native library selection names '{entry}' (ABI '{abi}'), which is not a foreign library in the input APK; refusing a selection that cannot be honoured"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::*;
    use nexora_shield_crypto::{derive_content_root, BuildIdentity};

    fn test_schedule() -> KeySchedule {
        let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
        let root = derive_content_root(&[0x42_u8; 32], &[7_u8; 32], &identity).expect("root");
        KeySchedule::new(root.as_ref(), identity).expect("schedule")
    }

    /// Build a minimal ELF64 shared object carrying the given
    /// `SONAME` (when `Some`) and `DT_NEEDED` names. Layout: ELF
    /// header, two program headers (`PT_LOAD` identity-mapping the
    /// whole file, `PT_DYNAMIC`), the dynamic entries, then the
    /// string table. Virtual addresses equal file offsets, which
    /// the parser resolves through the `PT_LOAD` segment.
    fn synthetic_elf64(soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
        let mut strtab: Vec<u8> = vec![0];
        let intern = |value: &str, strtab: &mut Vec<u8>| -> u64 {
            let offset = strtab.len() as u64;
            strtab.extend_from_slice(value.as_bytes());
            strtab.push(0);
            offset
        };
        let soname_offset = soname.map(|value| intern(value, &mut strtab));
        let mut needed_offsets = Vec::new();
        for name in needed {
            needed_offsets.push(intern(name, &mut strtab));
        }
        let ehsize = 64usize;
        let phentsize = 56usize;
        let phnum = 2usize;
        let dynamic_offset = ehsize + phnum * phentsize;
        // dynamic entries: needed..., soname?, strtab, strsz, null
        let dyn_count = needed.len() + usize::from(soname.is_some()) + 3;
        let strtab_offset = dynamic_offset + dyn_count * 16;
        let total_len = strtab_offset + strtab.len();
        let mut out = vec![0_u8; total_len];
        // ELF header (64-bit LE, ET_DYN, AArch64).
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[6] = 1;
        out[16..18].copy_from_slice(&3_u16.to_le_bytes());
        out[18..20].copy_from_slice(&183_u16.to_le_bytes());
        out[20..24].copy_from_slice(&1_u32.to_le_bytes());
        out[32..40].copy_from_slice(&64_u64.to_le_bytes()); // e_phoff
        out[52..54].copy_from_slice(&64_u16.to_le_bytes());
        out[54..56].copy_from_slice(&u16::try_from(phentsize).expect("phentsize").to_le_bytes());
        out[56..58].copy_from_slice(&u16::try_from(phnum).expect("phnum").to_le_bytes());
        // Program headers at 64: PT_LOAD then PT_DYNAMIC.
        let put64 = |out: &mut Vec<u8>, at: usize, value: u64| {
            out[at..at + 8].copy_from_slice(&value.to_le_bytes());
        };
        let put32 = |out: &mut Vec<u8>, at: usize, value: u32| {
            out[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        put32(&mut out, 64, 1); // PT_LOAD
        put64(&mut out, 64 + 8, 0);
        put64(&mut out, 64 + 16, 0);
        put64(&mut out, 64 + 24, 0);
        put64(&mut out, 64 + 32, total_len as u64);
        put64(&mut out, 64 + 40, total_len as u64);
        put64(&mut out, 64 + 48, 0x1000);
        let dyn_ph = 64 + phentsize;
        put32(&mut out, dyn_ph, 2); // PT_DYNAMIC
        put64(&mut out, dyn_ph + 8, dynamic_offset as u64);
        put64(&mut out, dyn_ph + 16, dynamic_offset as u64);
        put64(&mut out, dyn_ph + 24, dynamic_offset as u64);
        put64(&mut out, dyn_ph + 32, (dyn_count * 16) as u64);
        put64(&mut out, dyn_ph + 40, (dyn_count * 16) as u64);
        put64(&mut out, dyn_ph + 48, 8);
        // Dynamic entries.
        let mut at = dynamic_offset;
        for offset in &needed_offsets {
            put64(&mut out, at, 1);
            put64(&mut out, at + 8, *offset);
            at += 16;
        }
        if let Some(offset) = soname_offset {
            put64(&mut out, at, 14);
            put64(&mut out, at + 8, offset);
            at += 16;
        }
        put64(&mut out, at, 5);
        put64(&mut out, at + 8, strtab_offset as u64);
        at += 16;
        put64(&mut out, at, 10);
        put64(&mut out, at + 8, strtab.len() as u64);
        at += 16;
        put64(&mut out, at, 0);
        put64(&mut out, at + 8, 0);
        out[strtab_offset..strtab_offset + strtab.len()].copy_from_slice(&strtab);
        out
    }

    fn seal_input(
        entry: &str,
        soname: &str,
        needed: &[&str],
        plaintext: &[u8],
    ) -> NativeLibrarySealInput {
        NativeLibrarySealInput {
            entry: entry.to_owned(),
            abi: "arm64-v8a".to_owned(),
            soname: soname.to_owned(),
            dt_needed: needed.iter().map(|name| (*name).to_owned()).collect(),
            plaintext: plaintext.to_vec(),
        }
    }

    #[test]
    fn container_round_trip_recovers_every_library() {
        let schedule = test_schedule();
        let elf_a = synthetic_elf64(Some("liba.so"), &["libb.so", "libc.so"]);
        let elf_b = synthetic_elf64(Some("libb.so"), &["libc.so", "libm.so"]);
        let inputs = vec![
            seal_input(
                "lib/arm64-v8a/libb.so",
                "libb.so",
                &["libc.so", "libm.so"],
                &elf_b,
            ),
            seal_input(
                "lib/arm64-v8a/liba.so",
                "liba.so",
                &["libb.so", "libc.so"],
                &elf_a,
            ),
        ];
        let packed =
            pack_native_container("arm64-v8a", &inputs, &schedule, None).expect("pack container");
        // Directory: load order preserved, digests recorded.
        assert_eq!(packed.entries.len(), 2);
        assert_eq!(packed.entries[0].entry, "lib/arm64-v8a/libb.so");
        assert_eq!(packed.entries[0].load_index, 0);
        assert_eq!(packed.entries[1].load_index, 1);
        assert_eq!(packed.entries[0].plaintext_sha256, sha256(&elf_b));
        assert_eq!(packed.entries[0].plaintext_len, elf_b.len() as u64);
        // The directory is sealed: no entry/SONAME/DT_NEEDED
        // string appears in the shipped bytes, the legacy
        // cleartext parse refuses, and only the skeleton
        // (count + blob digests) parses without keys.
        for revealing in [
            "lib/arm64-v8a/liba.so",
            "lib/arm64-v8a/libb.so",
            "liba.so",
            "libb.so",
            "arm64-v8a",
        ] {
            assert!(
                !packed
                    .bytes
                    .windows(revealing.len())
                    .any(|window| window == revealing.as_bytes()),
                "sealed container leaks {revealing}"
            );
        }
        assert!(parse_native_container(&packed.bytes).is_err());
        let skeleton = parse_native_container_skeleton(&packed.bytes).expect("parse skeleton");
        assert!(skeleton.sealed_directory);
        assert_eq!(skeleton.blob_ranges.len(), 2);
        assert_eq!(
            skeleton.ciphertext_sha256,
            packed
                .entries
                .iter()
                .map(|entry| entry.ciphertext_sha256)
                .collect::<Vec<_>>()
        );
        let directory = open_native_container_directory(&packed.bytes, &schedule, None)
            .expect("open directory");
        assert_eq!(directory.abi, "arm64-v8a");
        assert_eq!(directory.entries, packed.entries);
        // Open recovers the exact plaintexts, in load order.
        let opened = open_native_container(&packed.bytes, &schedule, None).expect("open");
        assert_eq!(opened.len(), 2);
        assert_eq!(opened[0].plaintext, elf_b);
        assert_eq!(opened[1].plaintext, elf_a);
        assert_eq!(
            opened[1].dt_needed,
            vec!["libb.so".to_owned(), "libc.so".to_owned()]
        );
        // No plaintext .so magic leaks into the container bytes
        // outside the cleartext directory strings: the ELF magic
        // of either library must not appear as a blob.
        assert!(!packed.bytes.windows(4).any(|window| window == b"\x7fELF"));
    }

    #[test]
    fn container_round_trip_with_whitebox_tables() {
        let schedule = test_schedule();
        let tables = schedule.white_box_tables(&[7_u8; 32]).expect("tables");
        let elf = synthetic_elf64(Some("liba.so"), &["libc.so"]);
        let inputs = vec![seal_input(
            "lib/arm64-v8a/liba.so",
            "liba.so",
            &["libc.so"],
            &elf,
        )];
        let packed = pack_native_container("arm64-v8a", &inputs, &schedule, Some(&tables))
            .expect("pack wrapped");
        // Wrapped layout: 89-byte entry header.
        assert_eq!(
            packed.entries[0].ciphertext_len,
            (PACKER_HEADER_LEN_V2_WB + elf.len() + PACKER_TAG_LEN_V2) as u64
        );
        let opened =
            open_native_container(&packed.bytes, &schedule, Some(&tables)).expect("open wrapped");
        assert_eq!(opened[0].plaintext, elf);
        // Without the tables the wrapped container fails closed.
        assert!(open_native_container(&packed.bytes, &schedule, None).is_err());
    }

    #[test]
    fn container_tampering_fails_closed() {
        let schedule = test_schedule();
        let elf = synthetic_elf64(Some("liba.so"), &["libc.so"]);
        let inputs = vec![seal_input(
            "lib/arm64-v8a/liba.so",
            "liba.so",
            &["libc.so"],
            &elf,
        )];
        let packed =
            pack_native_container("arm64-v8a", &inputs, &schedule, None).expect("pack container");
        let skeleton = parse_native_container_skeleton(&packed.bytes).expect("skeleton");
        let (start, end) = skeleton.blob_ranges[0];

        // Flip a ciphertext byte inside the blob.
        let mut tampered = packed.bytes.clone();
        tampered[end - 1] ^= 0x01;
        assert!(open_native_container(&tampered, &schedule, None).is_err());

        // Flip a byte of the sealed directory (the byte just
        // before the first blob is its AEAD tag tail).
        let mut tampered = packed.bytes.clone();
        tampered[start - 1] ^= 0x01;
        assert!(open_native_container(&tampered, &schedule, None).is_err());

        // Flip a skeleton ciphertext digest: the directory AAD
        // binds the skeleton, so the directory refuses even
        // though the blobs are untouched. Skeleton starts after
        // the 18-byte prefix + wrapped flag + counts (9 bytes):
        // first record is ciphertext_len (8) + digest (32).
        let mut tampered = packed.bytes.clone();
        tampered[18 + 9 + 8] ^= 0x01;
        let error = open_native_container(&tampered, &schedule, None)
            .expect_err("tampered skeleton digest must fail");
        assert!(error.to_string().contains("native"), "{error}");

        // Truncation and trailing garbage both refuse.
        let truncated = &packed.bytes[..packed.bytes.len() - 1];
        assert!(open_native_container(truncated, &schedule, None).is_err());
        let mut extended = packed.bytes.clone();
        extended.push(0);
        assert!(parse_native_container_skeleton(&extended).is_err());

        // A different schedule (another build) refuses at the salt.
        let other = {
            let identity = BuildIdentity::new("com.example.app", "build-2").expect("identity");
            let root = derive_content_root(&[0x43_u8; 32], &[7_u8; 32], &identity).expect("root");
            KeySchedule::new(root.as_ref(), identity).expect("schedule")
        };
        assert!(open_native_container(&packed.bytes, &other, None).is_err());
    }

    #[test]
    fn pack_refuses_mixed_abi_and_empty_input() {
        let schedule = test_schedule();
        assert!(pack_native_container("arm64-v8a", &[], &schedule, None).is_err());
        let mut input = seal_input("lib/arm64-v8a/liba.so", "liba.so", &[], b"x");
        input.abi = "x86_64".to_owned();
        assert!(pack_native_container("arm64-v8a", &[input], &schedule, None).is_err());
    }

    #[test]
    fn elf_dynamic_info_reads_soname_and_needed() {
        let elf = synthetic_elf64(Some("liba.so"), &["libb.so", "libc.so", "libm.so"]);
        let info = elf_dynamic_info(&elf).expect("parse dynamic");
        assert_eq!(info.soname.as_deref(), Some("liba.so"));
        assert_eq!(info.dt_needed, vec!["libb.so", "libc.so", "libm.so"]);
        // No SONAME: None, needed still read.
        let elf = synthetic_elf64(None, &["libc.so"]);
        let info = elf_dynamic_info(&elf).expect("parse dynamic");
        assert_eq!(info.soname, None);
        assert_eq!(info.dt_needed, vec!["libc.so"]);
        // Effective soname falls back to the file name.
        assert_eq!(effective_soname("lib/arm64-v8a/liba.so", &info), "liba.so");
        // A truncated file refuses.
        assert!(elf_dynamic_info(&elf[..40]).is_err());
        assert!(elf_dynamic_info(b"not an elf at all, definitely").is_err());
    }

    fn node(entry: &str, soname: &str, needed: &[&str]) -> NativeLibraryNode {
        NativeLibraryNode {
            entry: entry.to_owned(),
            abi: "arm64-v8a".to_owned(),
            soname: soname.to_owned(),
            dt_needed: needed.iter().map(|name| (*name).to_owned()).collect(),
        }
    }

    #[test]
    fn load_order_is_dependency_first_over_the_full_graph() {
        // a -> b -> libcore -> (system libs only). Input order is
        // the reverse of load order on purpose.
        let nodes = vec![
            node(
                "lib/arm64-v8a/liba.so",
                "liba.so",
                &["libb.so", "libcore.so"],
            ),
            node(
                "lib/arm64-v8a/libb.so",
                "libb.so",
                &["libcore.so", "libm.so"],
            ),
            node(
                "lib/arm64-v8a/libcore.so",
                "libcore.so",
                &["libdl.so", "libc.so"],
            ),
        ];
        let order = native_load_order(&nodes).expect("order");
        let entries: Vec<&str> = order
            .iter()
            .map(|index| nodes[*index].entry.as_str())
            .collect();
        assert_eq!(
            entries,
            vec![
                "lib/arm64-v8a/libcore.so",
                "lib/arm64-v8a/libb.so",
                "lib/arm64-v8a/liba.so"
            ]
        );
    }

    #[test]
    fn load_order_refuses_missing_app_library_but_not_system() {
        let nodes = vec![node(
            "lib/arm64-v8a/liba.so",
            "liba.so",
            &["libmissing.so", "libc.so"],
        )];
        let error = native_load_order(&nodes).expect_err("must refuse");
        let message = error.to_string();
        assert!(message.contains("lib/arm64-v8a/liba.so"), "{message}");
        assert!(message.contains("libmissing.so"), "{message}");
        assert!(message.contains("missing from the APK"), "{message}");
        // System-only dependencies are fine.
        let nodes = vec![node(
            "lib/arm64-v8a/liba.so",
            "liba.so",
            &[
                "libc.so",
                "libm.so",
                "libdl.so",
                "liblog.so",
                "libandroid.so",
            ],
        )];
        assert_eq!(native_load_order(&nodes).expect("order"), vec![0]);
    }

    #[test]
    fn load_order_refuses_a_cycle_with_the_exact_reason() {
        let nodes = vec![
            node("lib/arm64-v8a/liba.so", "liba.so", &["libb.so"]),
            node("lib/arm64-v8a/libb.so", "libb.so", &["liba.so"]),
        ];
        let error = native_load_order(&nodes).expect_err("must refuse");
        let message = error.to_string();
        assert!(message.contains("cycle"), "{message}");
        assert!(message.contains("liba.so"), "{message}");
        assert!(message.contains("libb.so"), "{message}");
        // A self-dependency is ignored, not a cycle.
        let nodes = vec![node(
            "lib/arm64-v8a/liba.so",
            "liba.so",
            &["liba.so", "libc.so"],
        )];
        assert_eq!(native_load_order(&nodes).expect("order"), vec![0]);
    }

    #[test]
    fn load_order_refuses_duplicate_soname() {
        let nodes = vec![
            node("lib/arm64-v8a/liba.so", "libdup.so", &[]),
            node("lib/arm64-v8a/libb.so", "libdup.so", &[]),
        ];
        let error = native_load_order(&nodes).expect_err("must refuse");
        assert!(error.to_string().contains("ambiguous"), "{error}");
    }

    #[test]
    fn classification_suggests_own_and_third_party() {
        // Own: stem starts with a package segment.
        assert_eq!(
            suggest_classification("lib/arm64-v8a/libnexora_media.so", "com.nexora.player"),
            SuggestedClassification::Own
        );
        // Known third-party stems suggest third-party.
        assert_eq!(
            suggest_classification("lib/arm64-v8a/libconscrypt_jni.so", "com.nexora.player"),
            SuggestedClassification::ThirdParty
        );
        assert_eq!(
            suggest_classification("lib/arm64-v8a/libc++_shared.so", "com.nexora.player"),
            SuggestedClassification::ThirdParty
        );
        // Unknown names suggest third-party (the safe suggestion:
        // it is still protected by default; the user decides).
        assert_eq!(
            suggest_classification("lib/arm64-v8a/libmystery.so", "com.nexora.player"),
            SuggestedClassification::ThirdParty
        );
    }

    #[test]
    fn selection_decisions_and_validation() {
        let mut selection = NativeLibrarySelection::new();
        assert!(selection.is_empty());
        selection.set("lib/arm64-v8a/liba.so", "arm64-v8a", false);
        selection.set("lib/arm64-v8a/libb.so", "arm64-v8a", true);
        assert_eq!(
            selection.decision("lib/arm64-v8a/liba.so", "arm64-v8a"),
            Some(false)
        );
        assert_eq!(
            selection.decision("lib/arm64-v8a/libb.so", "arm64-v8a"),
            Some(true)
        );
        assert_eq!(
            selection.decision("lib/arm64-v8a/libc.so", "arm64-v8a"),
            None
        );
        // ABI is part of the key: same file, other ABI is undecided.
        assert_eq!(selection.decision("lib/arm64-v8a/liba.so", "x86_64"), None);
        let known = vec![
            ("lib/arm64-v8a/liba.so".to_owned(), "arm64-v8a".to_owned()),
            ("lib/arm64-v8a/libb.so".to_owned(), "arm64-v8a".to_owned()),
        ];
        validate_selection_against(&selection, &known).expect("valid selection");
        selection.set("lib/arm64-v8a/libghost.so", "arm64-v8a", true);
        let error = validate_selection_against(&selection, &known)
            .expect_err("unknown library must refuse");
        assert!(error.to_string().contains("libghost.so"), "{error}");
    }
}
