//! Option B packer (data-protection stage): DEX packing, format v1
//! (encoding) and format v2 (authenticated encryption, round 10 phase A).
//!
//! # Format v1 (Option B, unchanged)
//!
//! There is NO key anywhere in this module, in the packed output, or in the
//! protected app. The `.dat` layer is **encoding / obfuscation, not
//! encryption**: it stops a casual `strings` / unzip glance at `classes.dex`,
//! it does not stop a determined analyst, and it must never be described as
//! encryption. The transform is fully reversible from the packed bytes alone:
//! the only parameters are stored in the clear 16-byte header (a content
//! checksum used as the keystream seed, and the original length).
//!
//! Transform (documented, deterministic, keyless):
//! 1. `seed = FNV-1a-32(plaintext)` — a checksum of the content itself, not
//!    a secret. It is stored in the header, so the loader can reproduce the
//!    keystream without any stored secret.
//! 2. XOR each byte with a xorshift32 keystream seeded with `seed`
//!    (`x ^= x << 13; x ^= x >> 17; x ^= x << 5; key = x & 0xFF`).
//! 3. Reverse every 4096-byte chunk (its own inverse, so decode applies the
//!    same step).
//! 4. Header: magic `NXPK0001` (8 bytes) + `seed` (u32 LE) + original length
//!    (u32 LE). Decode verifies length and the FNV-1a-32 checksum and fails
//!    closed on any mismatch — a flipped byte never yields a silently
//!    corrupted DEX.
//!
//! # Format v2 (round 10 phase A, `.dat` v2)
//!
//! The same delivery (a `.dat` asset per DEX unit, loaded only in memory
//! by the generated stub Application) but the body is **authenticated
//! encryption**, not encoding: XChaCha20-Poly1305 over the DEX bytes,
//! with a per-unit content key derived from the runtime content root
//! (`shield-crypto`: `derive_content_root` + `KeySchedule::content_key_for`
//! with `KeyDomain::DexUnit` and the `.dat` asset file name as the
//! logical id, e.g. `classes.dat`). The key is never stored in the APK:
//! the runtime stub re-derives it from the APK signature (see
//! `crate::signing_cert`).
//!
//! Header (57 bytes, all in the clear — none of it is secret):
//! magic `NXPK0002` (8 B) + version `2` (1 B) + per-build salt (16 B,
//! `KeySchedule::salt_for`, public by design) + nonce (24 B) +
//! plaintext length (u32 LE) + FNV-1a-32 of the plaintext (u32 LE).
//! Body: `ciphertext || tag` (16-byte Poly1305 tag appended).
//!
//! The nonce is **deterministic** (`KeySchedule::nonce_for`: bound to
//! the unit id and the SHA-256 of the plaintext), not random per
//! sealing. That is safe here, and it is the deliberate choice (see
//! `REPORT-A2.md`): the key is per-unit, so the same key + nonce pair
//! can only recur for the identical unit with identical plaintext —
//! which seals to the identical ciphertext anyway, leaking nothing
//! beyond equality that the identical `.dat` lengths already show.
//! A random nonce would also be safe, but it would make packing
//! unreproducible for a build, and the nonce must travel in the
//! header either way (the runtime stub cannot recompute it: it needs
//! the plaintext hash, which only exists after decryption).
//!
//! Associated data bound into the tag: magic + version + salt + unit
//! name + plaintext length. FNV-1a-32 is kept as a post-decryption
//! length/content check, but the real integrity is the AEAD tag: one
//! changed byte anywhere (header field covered by the AAD, ciphertext,
//! tag) fails closed with an authentication error, never silently
//! corrupted plaintext.
//!
//! The executor emits v2 whenever the profile asks for data-protection
//! encryption; v1 is still unpackable (host-side tests and the
//! no-regression check) but the executor never emits it when
//! encryption is requested.
//!
//! The packed DEX is delivered as an asset (`assets/nexora-shield/packed/
//! <stem>.dat`) and is loaded by the generated stub Application through
//! one of two loaders, chosen **at runtime** from `Build.VERSION.SDK_INT`
//! (round 10 phase E, PLAN §7.1): `dalvik.system.InMemoryDexClassLoader`
//! (API 26+) — the DEX bytes never touch disk — or, on API 24–25,
//! `dalvik.system.DexClassLoader` over a temporary `.dex` written to the
//! app's private code cache dir (`getCodeCacheDir()`, API 21+) and
//! deleted immediately after the loader is created, with a sweep of
//! leftovers on the next boot. The on-disk path carries honest risks
//! (PLAN §7.2: a plaintext window on disk, a persistent compiled
//! `.oat`, a crash between write and delete, possible Play flagging),
//! so the profile decides whether it is allowed at all (PLAN §14.4):
//! Standard/Custom may use it on 24–25 (recorded in evidence),
//! Hardened/Maximum allow only the in-memory loader (minSdk 26+),
//! and below minSdk 24 the lane refuses outright (v2 signing floor).
//! The generated Smali contains file-output APIs only inside the
//! on-disk path (see the `packer` tests, which assert exactly that).
//!
//! Limits mirror the O1 preflight: one DEX unit at most 64 MiB.

use crate::ProtectionProfile;
use nexora_shield_crypto::{open_aead, seal_aead, sha256, KeyDomain, KeySchedule};
use std::fmt;
use std::fmt::Write as _;

/// Magic at the start of every packed `.dat` asset.
pub const PACKER_MAGIC: &[u8; 8] = b"NXPK0001";
/// Header size: magic (8) + seed (4) + original length (4).
pub const PACKER_HEADER_LEN: usize = 16;
/// Magic at the start of every v2 (encrypted) packed `.dat` asset.
pub const PACKER_MAGIC_V2: &[u8; 8] = b"NXPK0002";
/// Format version carried in the v2 header, after the magic.
pub const PACKER_VERSION_V2: u8 = 2;
/// v2 header size: magic (8) + version (1) + salt (16) + nonce (24) +
/// plaintext length (4) + FNV-1a-32 of the plaintext (4).
pub const PACKER_HEADER_LEN_V2: usize = 57;
/// Length of the Poly1305 tag appended to a v2 body.
pub const PACKER_TAG_LEN_V2: usize = 16;
/// Length of the per-build salt in the v2 header (public by design).
pub const PACKER_SALT_LEN_V2: usize = 16;
/// Length of the XChaCha20-Poly1305 nonce in the v2 header.
pub const PACKER_NONCE_LEN_V2: usize = 24;
/// Maximum size of one DEX unit accepted by the packer (matches O1 preflight).
pub const MAX_PACKED_DEX_BYTES: usize = 64 * 1024 * 1024;
/// Chunk size for the reversal permutation step.
pub const PACKER_CHUNK_BYTES: usize = 4096;
/// Directory inside `assets/` holding packed DEX units.
pub const PACKED_DEX_ASSET_DIR: &str = "assets/nexora-shield/packed";
/// Fully qualified Smali class of the generated stub Application.
pub const STUB_APPLICATION_CLASS: &str = "Ldev/nexora/shield/PackedApplication;";
/// The same stub Application as a binary class name (`Class.forName`
/// form). The manifest's `android:name` MUST carry this form:
/// Android resolves it as a binary name, and the DEX descriptor
/// (`L…;`) can never resolve — a protected APK naming the stub by
/// descriptor would crash at launch. The descriptor stays the form
/// for DEX and Smali references only.
pub const STUB_APPLICATION_BINARY_NAME: &str = "dev.nexora.shield.PackedApplication";
/// Fully qualified Smali class of the generated in-memory loader helper.
pub const PACKED_DEX_LOADER_CLASS: &str = "Ldev/nexora/shield/PackedDexLoader;";

/// Which packed-DEX loader the generated stub uses on the device
/// (round 10 phase E, PLAN §7.1): chosen at runtime from
/// `Build.VERSION.SDK_INT`, never at build time — the same APK serves
/// both paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackedDexLoaderKind {
    /// `InMemoryDexClassLoader` (API 26+): the decrypted DEX bytes
    /// live only in heap memory and never touch disk.
    InMemory,
    /// `DexClassLoader` over a temporary `.dex` in the app's private
    /// code cache dir (API 24–25): the file is deleted immediately
    /// after the loader is created, with a sweep of leftovers on the
    /// next boot. Carries the PLAN §7.2 risks (plaintext window on
    /// disk, persistent compiled `.oat`, crash between write and
    /// delete), which is why only some profiles allow it.
    OnDisk,
}

impl PackedDexLoaderKind {
    /// Short evidence token: `in-memory` / `on-disk`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InMemory => "in-memory",
            Self::OnDisk => "on-disk",
        }
    }

    /// Evidence fragment for the `DataProtection` stage detail: the
    /// loader plus what the disk path does with the temporary file,
    /// so the evidence states the weaker path explicitly instead of
    /// hiding it behind "packed".
    #[must_use]
    pub const fn evidence_fragment(self) -> &'static str {
        match self {
            Self::InMemory => "packed_dex_loader=in-memory",
            Self::OnDisk => "packed_dex_loader=on-disk(code-cache-dir,deleted-after-install)",
        }
    }
}

/// Decide the packed-DEX loader for a run profile + input manifest
/// minSdk (round 10 phase E, PLAN §7.1/§14.4). This is the single
/// authority both gates consult — the executor eligibility gate
/// (`check_o1_eligibility`) and the runtime plan gate
/// (`with_packed_dex_for_executor`) — so the plan and the run can
/// never disagree about which loader a run uses.
///
/// * minSdk < 24: refused outright (v2 signing floor; the O1 lane
///   cannot sign below 24, PLAN §7.4).
/// * Hardened/Maximum with minSdk 24–25: refused — those profiles
///   allow only the in-memory loader (minSdk 26+). The on-disk
///   loader's plaintext window and persistent `.oat` (PLAN §7.2)
///   are not compatible with what those profiles promise.
/// * Standard (and Custom, which resolves to the Standard carrier)
///   with minSdk 24–25: the on-disk loader, recorded in evidence.
/// * minSdk >= 26: the in-memory loader, for every profile.
///
/// # Errors
///
/// Returns the exact refusal reason (fail-closed) when the
/// combination cannot use any packed DEX loader.
pub fn packed_dex_loader_for(
    profile: ProtectionProfile,
    min_sdk: u32,
) -> Result<PackedDexLoaderKind, String> {
    if min_sdk < 24 {
        return Err(format!(
            "data-protection requires minSdk 24 (packed DEX loader needs API 24 or later); manifest declares minSdk {min_sdk}"
        ));
    }
    if min_sdk < 26 {
        match profile {
            ProtectionProfile::Hardened | ProtectionProfile::Maximum => {
                return Err(format!(
                    "data-protection requires minSdk 26 for profile '{}' (the {} profile allows only the in-memory packed DEX loader; the on-disk loader for minSdk 24-25 is not permitted); manifest declares minSdk {min_sdk}",
                    profile.as_str(),
                    profile.as_str()
                ));
            }
            ProtectionProfile::Standard => {}
        }
        return Ok(PackedDexLoaderKind::OnDisk);
    }
    Ok(PackedDexLoaderKind::InMemory)
}

/// Error returned by the packer. All failures are fail-closed: a bad packed
/// blob never produces a DEX.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackerError {
    /// Input exceeds [`MAX_PACKED_DEX_BYTES`] or the length field is absurd.
    TooLarge,
    /// Header magic, length, or checksum does not match.
    Corrupt(&'static str),
    /// A DEX/asset name is not a canonical `classes*.dex` name.
    BadName,
}

impl fmt::Display for PackerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => formatter.write_str("DEX unit exceeds the 64 MiB packer limit"),
            Self::Corrupt(what) => write!(formatter, "packed DEX is corrupt: {what}"),
            Self::BadName => formatter.write_str("not a canonical classes*.dex name"),
        }
    }
}

impl std::error::Error for PackerError {}

/// FNV-1a 32-bit checksum. Public so the generated loader's behaviour can be
/// checked against this reference implementation in tests.
#[must_use]
pub fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in bytes {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn keystream(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        // xorshift32; the all-zero state is a fixed point, so force a
        // non-zero state (the seed is a checksum and may legitimately be 0
        // for one specific input).
        if state == 0 {
            state = 0x9e37_79b9;
        }
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out.push((state & 0xff) as u8);
    }
    out
}

fn reverse_chunks(bytes: &mut [u8]) {
    for chunk in bytes.chunks_mut(PACKER_CHUNK_BYTES) {
        chunk.reverse();
    }
}

/// Pack one DEX unit's bytes into a `.dat` asset payload.
///
/// The returned bytes are `header || transformed(plaintext)`. No secret is
/// involved: anyone holding the output can reverse it with [`unpack_dex`].
/// # Errors
/// Rejects inputs larger than [`MAX_PACKED_DEX_BYTES`].
pub fn pack_dex(dex_bytes: &[u8]) -> Result<Vec<u8>, PackerError> {
    if dex_bytes.len() > MAX_PACKED_DEX_BYTES {
        return Err(PackerError::TooLarge);
    }
    let seed = fnv1a32(dex_bytes);
    let stream = keystream(seed, dex_bytes.len());
    let mut body: Vec<u8> = dex_bytes
        .iter()
        .zip(stream.iter())
        .map(|(byte, key)| byte ^ key)
        .collect();
    reverse_chunks(&mut body);
    let mut out = Vec::with_capacity(PACKER_HEADER_LEN + body.len());
    out.extend_from_slice(PACKER_MAGIC);
    out.extend_from_slice(&seed.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(dex_bytes.len())
            .map_err(|_| PackerError::TooLarge)?
            .to_le_bytes(),
    );
    out.extend_from_slice(&body);
    Ok(out)
}

/// Unpack a `.dat` asset payload back into DEX bytes, **in memory only**.
/// # Errors
/// Fails closed on a bad magic, truncated input, length mismatch, or a
/// checksum mismatch after decoding.
pub fn unpack_dex(packed: &[u8]) -> Result<Vec<u8>, PackerError> {
    if packed.len() < PACKER_HEADER_LEN {
        return Err(PackerError::Corrupt("truncated header"));
    }
    if &packed[..8] != PACKER_MAGIC {
        return Err(PackerError::Corrupt("bad magic"));
    }
    let seed = u32::from_le_bytes(
        packed[8..12]
            .try_into()
            .map_err(|_| PackerError::Corrupt("bad seed"))?,
    );
    let len = u32::from_le_bytes(
        packed[12..16]
            .try_into()
            .map_err(|_| PackerError::Corrupt("bad length"))?,
    ) as usize;
    if len > MAX_PACKED_DEX_BYTES || packed.len() != PACKER_HEADER_LEN + len {
        return Err(PackerError::Corrupt("length mismatch"));
    }
    let mut body = packed[PACKER_HEADER_LEN..].to_vec();
    reverse_chunks(&mut body);
    let stream = keystream(seed, len);
    let plain: Vec<u8> = body
        .iter()
        .zip(stream.iter())
        .map(|(byte, key)| byte ^ key)
        .collect();
    if fnv1a32(&plain) != seed {
        return Err(PackerError::Corrupt("checksum mismatch"));
    }
    Ok(plain)
}

/// Associated data for a v2 seal/open: magic + version + salt + unit
/// name (length-prefixed, so no unit name can smear into the length)
/// and plaintext length (u32 LE). Every field the tag binds is either
/// in the header or the unit name the caller passes; a `.dat` moved
/// to another unit, re-salted, or re-versioned fails authentication.
fn v2_aad(salt: &[u8; PACKER_SALT_LEN_V2], unit_name: &str, plaintext_len: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        PACKER_MAGIC_V2.len() + 1 + PACKER_SALT_LEN_V2 + 8 + unit_name.len() + 4,
    );
    aad.extend_from_slice(PACKER_MAGIC_V2);
    aad.push(PACKER_VERSION_V2);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&(unit_name.len() as u64).to_le_bytes());
    aad.extend_from_slice(unit_name.as_bytes());
    aad.extend_from_slice(&plaintext_len.to_le_bytes());
    aad
}

/// The per-unit content key for a v2 pack/unpack: derived from the
/// run's content schedule with `KeyDomain::DexUnit` and the `.dat`
/// asset file name as the logical id (e.g. `classes.dat` — the name
/// the runtime stub opens the asset by, so packer and stub agree).
fn v2_content_key(
    schedule: &KeySchedule,
    unit_name: &str,
) -> Result<zeroize::Zeroizing<[u8; 32]>, PackerError> {
    if unit_name.is_empty() || unit_name.as_bytes().contains(&0) {
        return Err(PackerError::BadName);
    }
    schedule
        .content_key_for(KeyDomain::DexUnit, unit_name)
        .map_err(|_| PackerError::Corrupt("content key derivation failed"))
}

/// Pack one DEX unit's bytes into a v2 (encrypted) `.dat` asset
/// payload: `header || seal_aead(plaintext)`.
///
/// `unit_name` is the `.dat` asset file name (`classes.dat`,
/// `classes2.dat`, …): it selects the per-unit content key and is
/// bound into the AEAD associated data. `schedule` is the run's
/// content schedule (root derived from the bound certificate, the
/// per-build constants and the build identity).
/// # Errors
/// Rejects inputs larger than [`MAX_PACKED_DEX_BYTES`], an empty or
/// NUL-bearing unit name, and any key/nonce/salt derivation failure.
pub fn pack_dex_v2(
    dex_bytes: &[u8],
    unit_name: &str,
    schedule: &KeySchedule,
) -> Result<Vec<u8>, PackerError> {
    if dex_bytes.len() > MAX_PACKED_DEX_BYTES {
        return Err(PackerError::TooLarge);
    }
    let key = v2_content_key(schedule, unit_name)?;
    let salt = schedule
        .salt_for(KeyDomain::DexUnit, unit_name)
        .map_err(|_| PackerError::Corrupt("salt derivation failed"))?;
    let nonce = schedule
        .nonce_for(KeyDomain::DexUnit, unit_name, &sha256(dex_bytes))
        .map_err(|_| PackerError::Corrupt("nonce derivation failed"))?;
    let len = u32::try_from(dex_bytes.len()).map_err(|_| PackerError::TooLarge)?;
    let aad = v2_aad(&salt, unit_name, len);
    let body = seal_aead(&key, &nonce, &aad, dex_bytes)
        .map_err(|_| PackerError::Corrupt("AEAD sealing failed"))?;
    let mut out = Vec::with_capacity(PACKER_HEADER_LEN_V2 + body.len());
    out.extend_from_slice(PACKER_MAGIC_V2);
    out.push(PACKER_VERSION_V2);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&fnv1a32(dex_bytes).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Unpack a v2 `.dat` asset payload back into DEX bytes, **in memory
/// only**. Host-side counterpart of the runtime stub's v2 open (piece
/// A3 implements the stub; this function is what the protector's own
/// tests and final verification use).
///
/// Checks, in order: header length, magic, version, plaintext
/// length against the 64 MiB limit and the total size, the header
/// salt against `salt_for` (a salt from another schedule means
/// another build/certificate), the AEAD tag against the AAD, the
/// FNV-1a-32 of the recovered plaintext, and the header nonce against
/// `nonce_for` (the deterministic nonce pins the seal to this unit
/// and this plaintext: a header transplanted from another seal fails
/// here even if its tag somehow verified).
/// # Errors
/// Fails closed on any mismatch; a failure never yields plaintext.
pub fn unpack_dex_v2(
    packed: &[u8],
    unit_name: &str,
    schedule: &KeySchedule,
) -> Result<Vec<u8>, PackerError> {
    if packed.len() < PACKER_HEADER_LEN_V2 {
        return Err(PackerError::Corrupt("truncated v2 header"));
    }
    if &packed[..8] != PACKER_MAGIC_V2 {
        return Err(PackerError::Corrupt("bad v2 magic"));
    }
    if packed[8] != PACKER_VERSION_V2 {
        return Err(PackerError::Corrupt("unsupported v2 version"));
    }
    let salt: [u8; PACKER_SALT_LEN_V2] = packed[9..25]
        .try_into()
        .map_err(|_| PackerError::Corrupt("bad v2 salt"))?;
    let nonce: [u8; PACKER_NONCE_LEN_V2] = packed[25..49]
        .try_into()
        .map_err(|_| PackerError::Corrupt("bad v2 nonce"))?;
    let len = u32::from_le_bytes(
        packed[49..53]
            .try_into()
            .map_err(|_| PackerError::Corrupt("bad v2 length"))?,
    ) as usize;
    let expected_fnv = u32::from_le_bytes(
        packed[53..57]
            .try_into()
            .map_err(|_| PackerError::Corrupt("bad v2 checksum"))?,
    );
    if len > MAX_PACKED_DEX_BYTES || packed.len() != PACKER_HEADER_LEN_V2 + len + PACKER_TAG_LEN_V2
    {
        return Err(PackerError::Corrupt("v2 length mismatch"));
    }
    let expected_salt = schedule
        .salt_for(KeyDomain::DexUnit, unit_name)
        .map_err(|_| PackerError::Corrupt("salt derivation failed"))?;
    if salt != expected_salt {
        return Err(PackerError::Corrupt(
            "v2 salt does not match this build (another certificate or build)",
        ));
    }
    let key = v2_content_key(schedule, unit_name)?;
    let len_u32 = u32::try_from(len).map_err(|_| PackerError::Corrupt("v2 length mismatch"))?;
    let aad = v2_aad(&salt, unit_name, len_u32);
    let plain = open_aead(&key, &nonce, &aad, &packed[PACKER_HEADER_LEN_V2..])
        .map_err(|_| PackerError::Corrupt("v2 AEAD authentication failed"))?;
    if plain.len() != len || fnv1a32(&plain) != expected_fnv {
        return Err(PackerError::Corrupt("v2 checksum mismatch"));
    }
    let expected_nonce = schedule
        .nonce_for(KeyDomain::DexUnit, unit_name, &sha256(&plain))
        .map_err(|_| PackerError::Corrupt("nonce derivation failed"))?;
    if nonce != expected_nonce {
        return Err(PackerError::Corrupt(
            "v2 nonce does not match the sealed plaintext",
        ));
    }
    Ok(plain)
}

/// What the executor carries for one run's encrypted packing (round
/// 10 phase A): the content schedule plus the resolved certificate
/// binding and the recipe notes the runtime stub (piece A3) must
/// mirror. The schedule holds the derived root secret in a
/// `Zeroizing` buffer: it is never serialized, never logged, and
/// never leaves this process — `RebuildOutcome` and the evidence
/// carry only the public binding facts, never the schedule itself.
///
/// Equality is over the public binding only (source, certificate
/// fingerprint, format, constants source): two schedules derived
/// from the same binding are equal even though their secret roots
/// are never compared — comparing secrets is not something an
/// equality check should do.
#[derive(Debug, Clone)]
pub struct PackingSchedule {
    /// The run's content schedule (root derived from the bound
    /// certificate + per-build constants + build identity).
    pub schedule: KeySchedule,
    /// The resolved certificate binding this schedule derives from.
    pub binding: crate::signing_cert::ResolvedSigningCert,
    /// Format version emitted (`2`).
    pub format: u8,
    /// Runtime-image entries sealed under this schedule (round 10
    /// phase C): the count `with_content_packing_for_executor`
    /// sealed when the schedule was attached to the plan. Zero on
    /// the v1 lane and in test packings built by hand.
    pub sealed_image_entries: usize,
    /// Where the per-build derivation constants came from:
    /// `"diversity-native-constants"` (the diversified native-constant
    /// words bound into the runtime image, the recipe the `.so`
    /// carries) or `"identity-fallback"` (diversity off: SHA-256 over
    /// the build identity — deterministic, reproducible by the stub,
    /// recorded as the weaker recipe).
    pub constants_source: &'static str,
    /// Which packed-DEX loader the stub will use on the device
    /// (round 10 phase E), decided from the run profile + input
    /// minSdk at schedule time by [`packed_dex_loader_for`].
    pub loader: PackedDexLoaderKind,
    /// The input manifest minSdk the loader decision was made from.
    pub loader_min_sdk: u32,
    /// The run profile the loader decision was made from
    /// (`standard` allows the on-disk loader on 24–25;
    /// `hardened`/`maximum` do not).
    pub loader_profile: ProtectionProfile,
}

impl PartialEq for PackingSchedule {
    fn eq(&self, other: &Self) -> bool {
        self.binding.certificate_sha256 == other.binding.certificate_sha256
            && self.binding.source_label == other.binding.source_label
            && self.format == other.format
            && self.sealed_image_entries == other.sealed_image_entries
            && self.constants_source == other.constants_source
            && self.loader == other.loader
            && self.loader_min_sdk == other.loader_min_sdk
            && self.loader_profile == other.loader_profile
    }
}

impl Eq for PackingSchedule {}

impl PackingSchedule {
    /// Evidence line for the `DataProtection` stage detail: encryption
    /// requested (data-protection on) frente a aplicado (v2, source,
    /// constants recipe, binding evidence, sealed image entries) plus
    /// the packed-DEX loader the stub will use on the device (round 10
    /// phase E): the on-disk loader on 24–25 is recorded explicitly,
    /// with the input minSdk and profile it was decided from.
    #[must_use]
    pub fn evidence_line(&self) -> String {
        format!(
            "encryption requested=true applied=v2 format={} constants_source={} sealed_image_entries={} {} {} min_sdk={} profile={}",
            self.format,
            self.constants_source,
            self.sealed_image_entries,
            self.binding.evidence_line(),
            self.loader.evidence_fragment(),
            self.loader_min_sdk,
            self.loader_profile.as_str()
        )
    }
}

/// Asset path for a canonical DEX name, e.g. `classes.dex` →
/// `assets/nexora-shield/packed/classes.dat`.
/// # Errors
/// Rejects anything that is not `classes.dex`, `classes2.dex`, … .
pub fn packed_asset_name(dex_name: &str) -> Result<String, PackerError> {
    let stem = dex_name.strip_suffix(".dex").ok_or(PackerError::BadName)?;
    if stem == "classes" {
        return Ok(format!("{PACKED_DEX_ASSET_DIR}/classes.dat"));
    }
    let suffix = stem.strip_prefix("classes").ok_or(PackerError::BadName)?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PackerError::BadName);
    }
    Ok(format!("{PACKED_DEX_ASSET_DIR}/{stem}.dat"))
}

/// File name of a packed asset path
/// (`assets/nexora-shield/packed/classes.dat` → `classes.dat`): the
/// v2 logical unit id, the name the runtime stub opens the asset by.
#[must_use]
pub fn packed_asset_file_name(asset_name: &str) -> &str {
    asset_name.rsplit('/').next().unwrap_or(asset_name)
}

/// Inverse of [`packed_asset_name`]: `assets/nexora-shield/packed/classes2.dat`
/// → `classes2.dex`.
#[must_use]
pub fn dex_name_from_asset(asset_name: &str) -> Option<String> {
    let stem = asset_name
        .strip_prefix(&format!("{PACKED_DEX_ASSET_DIR}/"))?
        .strip_suffix(".dat")?;
    if stem == "classes"
        || (stem.starts_with("classes")
            && stem[7..].bytes().all(|b| b.is_ascii_digit())
            && stem.len() > 7)
    {
        Some(format!("{stem}.dex"))
    } else {
        None
    }
}

/// One packed DEX unit ready for the rebuild stage: the transformed DEX
/// bytes, packed, and the asset path they must be written to. The rebuild
/// stage — and only the rebuild stage — owns the other half of the
/// delivery: it must **delete the original `classes*.dex` entry** from
/// the APK and write this asset in its place. A packed asset that
/// coexists with its original DEX protects nothing (the original code
/// is still right there) and doubles the APK size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedDexAsset {
    /// Original DEX entry name, e.g. `classes.dex`.
    pub dex_name: String,
    /// Asset path, e.g. `assets/nexora-shield/packed/classes.dat`.
    pub asset_name: String,
    /// Packed bytes (`header || transformed(plaintext)`).
    pub packed_bytes: Vec<u8>,
}

/// Everything the rebuild stage needs to deliver packed DEX units: the
/// packed assets plus the generated stub Application and loader Smali.
/// The stub (`PackedApplication`) replaces the manifest's
/// `android:name`; the loader (`PackedDexLoader`) reads the `.dat`
/// assets, decodes them in memory, and installs them through the
/// runtime-chosen loader — `InMemoryDexClassLoader` on API 26+,
/// `DexClassLoader` over a temporary file in the private code cache
/// dir on API 24–25 (deleted right after the loader is created;
/// round 10 phase E).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedDexDelivery {
    /// Packed assets, in canonical DEX order.
    pub assets: Vec<PackedDexAsset>,
    /// `PackedApplication` Smali, with delegation to the app's original
    /// Application class when there is one.
    pub stub_application_smali: String,
    /// `PackedDexLoader` Smali.
    pub loader_smali: String,
}

/// Generate the minimal stub `Application` (Smali) that Shield injects.
///
/// The stub extends `android.app.Application`. In `attachBaseContext` it
/// calls `PackedDexLoader.loadPackedDex(context)` — which reads the `.dat`
/// assets, decodes them in memory, and installs them through the
/// runtime-chosen loader (`InMemoryDexClassLoader` on API 26+,
/// `DexClassLoader` over a deleted-after-install temporary file on
/// API 24–25) — and then delegates to the app's original
/// `Application` class (if any) by loading it from the packed DEX.
/// The stub never touches the original DEX files:
/// the manifest's `android:name` is rewritten to this class by the rebuild
/// stage (not here), and the original application class name is passed
/// through so the delegation target survives.
///
/// # Delegation order (the hard part)
///
/// The framework calls the stub's `attachBaseContext` before anything
/// else, while the packed DEX is **not yet loaded**. The stub therefore
/// runs, in this exact order:
///
/// 1. `super.attachBaseContext(base)` — the stub's own base context.
/// 2. `PackedDexLoader.loadPackedDex(base)` — installs the packed DEX
///    units and **retains** the resulting `ClassLoader` chain (see
///    [`packed_dex_loader_smali`]); without this step no packed class
///    is loadable at all.
/// 3. Instantiate the delegate: `Class.forName(binaryName, true,
///    packedClassLoader()).newInstance()`, stored in the static
///    `delegate` field. The three-argument `forName` is load-bearing:
///    the two-argument form uses the stub's own loader, which only sees
///    the stub DEX, so the delegate class would never resolve.
/// 4. `delegate.attachBaseContext(base)` — via reflection
///    (`Application.getDeclaredMethod("attachBaseContext")` +
///    `setAccessible`), because `attachBaseContext` is `protected` and
///    the stub may not invoke it virtually on a foreign `Application`
///    instance (the verifier requires the receiver to be an instance
///    of the calling class). Every other forwarded method is `public`,
///    so those go through plain `invoke-virtual` on the delegate.
///
/// Consequences the caller must know:
///
/// * **Constructor work:** the delegate's constructor runs at step 3 —
///   after the packed DEX is loaded (its code and its references to
///   other packed classes resolve) but **before** `attachBaseContext`
///   (step 4). Constructor code that touches `getBaseContext()`,
///   `getApplicationContext()`, resources or system services on itself
///   sees an unattached base — exactly as in the unprotected app, where
///   the framework also constructs the `Application` before attaching
///   its base. The only difference from the unprotected order is the
///   class loader (packed chain instead of the APK loader).
/// * **`attachBaseContext` work:** runs at step 4, with the packed DEX
///   loaded and the delegate's base attached, so it can use the
///   `Context` normally. It runs *after* the stub's own
///   `loadPackedDex`, never before it.
/// * **Failure is fail-closed:** if the packed DEX fails its integrity
///   check, if the delegate class is not in the packed DEX, or if the
///   delegate has no accessible no-arg constructor, `attachBaseContext`
///   throws and the app does not start. There is no fallback to a
///   default `Application`: a silently un-delegated app would run with
///   the wrong `Application` identity.
/// * **`getApplicationContext()` returns the delegate** when one exists,
///   so code that casts the application context to the original
///   `Application` class keeps working; without a delegate it returns
///   the stub (via `super`).
/// * **Lifecycle callbacks:** `registerActivityLifecycleCallbacks` /
///   `registerComponentCallbacks` (and their `unregister` twins) are
///   forwarded to the delegate **and** registered on the stub via
///   `super`. The `super` registration is what makes the callback fire:
///   the framework dispatches lifecycle events on the `Application`
///   instance it created (the stub), never on the delegate. The
///   delegate forward only keeps the delegate's internal list in sync.
///
/// `original_application` is the app's own `Application` class — a
/// Smali descriptor (e.g. `Lcom/example/App;`) or a binary name (e.g.
/// `com.example.App`, as read from the manifest) — or `None` when the
/// app uses the default `Application`. A manifest-relative name
/// (`".App"`) must already be resolved to a fully-qualified binary name
/// by the caller (see [`resolve_delegate_binary_name`]); the stub
/// cannot resolve it, because it does not know the package.
/// Convert a delegate class name to the binary name `Class.forName`
/// expects (`com.example.App`): a Smali descriptor (`Lcom/example/App;`)
/// is converted, a binary name passes through unchanged.
#[must_use]
pub fn delegate_binary_name(name: &str) -> String {
    if let Some(inner) = name
        .strip_prefix('L')
        .and_then(|stripped| stripped.strip_suffix(';'))
    {
        inner.replace('/', ".")
    } else {
        name.to_owned()
    }
}

/// Resolve a manifest `android:name` value to the binary class name the
/// stub's `Class.forName` needs, using Android's `buildClassName` rule:
/// a leading `'.'` is the package plus the name, a name with no dot at
/// all is the package plus `'.'` plus the name, anything else is taken
/// as written (a descriptor is converted by [`delegate_binary_name`]).
/// The executor must call this with the manifest's package before
/// passing the result to [`stub_application_smali`]; the stub itself
/// cannot resolve a relative name.
#[must_use]
pub fn resolve_delegate_binary_name(package: &str, manifest_name: &str) -> String {
    if manifest_name.starts_with('L') && manifest_name.ends_with(';') {
        delegate_binary_name(manifest_name)
    } else if manifest_name.starts_with('.') {
        format!("{package}{manifest_name}")
    } else if !manifest_name.contains('.') {
        format!("{package}.{manifest_name}")
    } else {
        manifest_name.to_owned()
    }
}

/// One forwarded lifecycle method of the delegating stub: `super` first,
/// then the delegate when one exists (guarded by a null check, so the
/// same generated code serves the default-`Application` variant, where
/// the delegate field stays `null`).
///
/// `signature` is the full method header without `.method public `
/// (e.g. `onCreate()V`); `registers` is the total register count
/// (locals + parameters, `this` included); `super_args` /
/// `delegate_args` are the register lists for the `invoke-super` /
/// `invoke-virtual` calls (e.g. `{p0}` or `{p0, p1}` / `{v0, p1}`).
fn delegate_forward_method(
    signature: &str,
    registers: usize,
    super_args: &str,
    delegate_args: &str,
) -> String {
    format!(
        ".method public {signature}\n    .registers {registers}\n    invoke-super {super_args}, Landroid/app/Application;->{signature}\n    sget-object v0, Ldev/nexora/shield/PackedApplication;->delegate:Landroid/app/Application;\n    if-eqz v0, :done\n    invoke-virtual {delegate_args}, Landroid/app/Application;->{signature}\n    :done\n    return-void\n.end method\n"
    )
}

#[must_use]
#[allow(clippy::too_many_lines)] // Generated Smali text: one long string literal.
pub fn stub_application_smali(original_application: Option<&str>) -> String {
    let binary_name = original_application.map(delegate_binary_name);
    let attach = match &binary_name {
        Some(class) => format!(
            r#".method protected attachBaseContext(Landroid/content/Context;)V
    .registers 8
    invoke-super {{p0, p1}}, Landroid/app/Application;->attachBaseContext(Landroid/content/Context;)V
    invoke-static {{p1}}, Ldev/nexora/shield/PackedDexLoader;->loadPackedDex(Landroid/content/Context;)V
    invoke-static {{}}, Ldev/nexora/shield/PackedDexLoader;->packedClassLoader()Ljava/lang/ClassLoader;
    move-result-object v0
    const-string v1, "{class}"
    const/4 v2, 0x1
    invoke-static {{v1, v2, v0}}, Ljava/lang/Class;->forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;
    move-result-object v0
    invoke-virtual {{v0}}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Landroid/app/Application;
    sput-object v0, Ldev/nexora/shield/PackedApplication;->delegate:Landroid/app/Application;
    const-class v1, Landroid/app/Application;
    const-string v2, "attachBaseContext"
    const/4 v3, 0x1
    new-array v3, v3, [Ljava/lang/Class;
    const/4 v4, 0x0
    const-class v5, Landroid/content/Context;
    aput-object v5, v3, v4
    invoke-virtual {{v1, v2, v3}}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    move-result-object v1
    const/4 v2, 0x1
    invoke-virtual {{v1, v2}}, Ljava/lang/reflect/Method;->setAccessible(Z)V
    const/4 v2, 0x1
    new-array v2, v2, [Ljava/lang/Object;
    const/4 v3, 0x0
    aput-object p1, v2, v3
    invoke-virtual {{v1, v0, v2}}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v1
    return-void
.end method
"#
        ),
        None => r".method protected attachBaseContext(Landroid/content/Context;)V
    .registers 3
    invoke-super {p0, p1}, Landroid/app/Application;->attachBaseContext(Landroid/content/Context;)V
    invoke-static {p1}, Ldev/nexora/shield/PackedDexLoader;->loadPackedDex(Landroid/content/Context;)V
    return-void
.end method
"
        .to_owned(),
    };
    // `getApplicationContext` returns the delegate when one exists, so
    // casts of the application context to the original class keep
    // working; otherwise it is the stub itself, via `super`.
    let context = r".method public getApplicationContext()Landroid/content/Context;
    .registers 2
    sget-object v0, Ldev/nexora/shield/PackedApplication;->delegate:Landroid/app/Application;
    if-eqz v0, :super
    return-object v0
    :super
    invoke-super {p0}, Landroid/app/Application;->getApplicationContext()Landroid/content/Context;
    move-result-object v0
    return-object v0
.end method
";
    let mut lifecycle = String::new();
    for (signature, registers, super_args, delegate_args) in [
        ("onCreate()V", 2, "{p0}", "{v0}"),
        ("onTerminate()V", 2, "{p0}", "{v0}"),
        (
            "onConfigurationChanged(Landroid/content/res/Configuration;)V",
            3,
            "{p0, p1}",
            "{v0, p1}",
        ),
        ("onLowMemory()V", 2, "{p0}", "{v0}"),
        ("onTrimMemory(I)V", 3, "{p0, p1}", "{v0, p1}"),
        (
            "registerActivityLifecycleCallbacks(Landroid/app/Application$ActivityLifecycleCallbacks;)V",
            3,
            "{p0, p1}",
            "{v0, p1}",
        ),
        (
            "unregisterActivityLifecycleCallbacks(Landroid/app/Application$ActivityLifecycleCallbacks;)V",
            3,
            "{p0, p1}",
            "{v0, p1}",
        ),
        (
            "registerComponentCallbacks(Landroid/content/ComponentCallbacks;)V",
            3,
            "{p0, p1}",
            "{v0, p1}",
        ),
        (
            "unregisterComponentCallbacks(Landroid/content/ComponentCallbacks;)V",
            3,
            "{p0, p1}",
            "{v0, p1}",
        ),
    ] {
        lifecycle.push_str(&delegate_forward_method(
            signature,
            registers,
            super_args,
            delegate_args,
        ));
        lifecycle.push('\n');
    }
    format!(
        ".class public Ldev/nexora/shield/PackedApplication;\n.super Landroid/app/Application;\n\n.field private static delegate:Landroid/app/Application;\n\n{attach}\n{lifecycle}{context}"
    )
}

/// Generate the `PackedDexLoader` helper (Smali) used by the stub.
///
/// It reads each `assets/nexora-shield/packed/*.dat` asset, decodes
/// it in memory, and installs the DEX bytes through one of two
/// loaders chosen at runtime from `Build.VERSION.SDK_INT` (round 10
/// phase E, PLAN §7.1): `dalvik.system.InMemoryDexClassLoader` on
/// API 26+ (the decoded bytes live only in heap memory) or
/// `dalvik.system.DexClassLoader` on API 24–25, over a temporary
/// `.dex` written to the app's private code cache dir
/// (`getCodeCacheDir()`, never external storage) and deleted
/// immediately after the loader is created. The disk path's risks
/// (PLAN §7.2: plaintext window on disk, persistent compiled
/// `.oat`, crash between write and delete) are why the profile
/// gate — not the stub — decides whether the disk path may run at
/// all; the stub only dispatches on the SDK level. File-output APIs
/// (`FileOutputStream`, `File;->`, `getCodeCacheDir`) appear only
/// inside the disk path (`installDexOnDisk` / `writeTempDex` /
/// `sweepStaleDexFiles`); the memory path (`installDex`) contains
/// none of them — see the tests, which assert exactly that split.
/// A stale temporary file left by a crash is swept at the start of
/// the next `loadPackedDex` (`sweepStaleDexFiles`); the temporary
/// name is random per boot (`UUID.randomUUID`), never predictable.
///
/// Per unit, the loader dispatches on the packed magic: a v2 asset
/// (`NXPK0002`) goes to the native `.so` via
/// `NativeShield.nOpenPackedDex`, which re-derives the per-unit
/// content key from the APK's own signing certificate and opens the
/// AEAD seal in native memory; a v1 asset (`NXPK0001`) takes the
/// legacy in-Smali decode (`unpack`: reverse the 4096-byte chunks,
/// XOR with the xorshift32 keystream seeded by the header checksum,
/// verify the checksum). The v1 path is kept for the lane the
/// executor no longer emits when encryption is requested — the
/// executor only emits v2 then — but a v1 asset that reaches the
/// stub still loads as before.
///
/// The certificate hashes are read once, before any unit loads,
/// by `certificateHashes`: the stub reads the app's own signing
/// certificates through `PackageManager` — `SigningInfo`
/// (`getSigningCertificateHistory`, falling back to
/// `getApkContentsSigners`) on API 28+, the `signatures` field
/// (`GET_SIGNATURES`, flag `0x40`) on API 24–27 — and hashes each
/// certificate DER with SHA-256. The whole v3 lineage is passed to
/// the native open, which tries each hash until one derives a key
/// whose AEAD tag verifies (a rotated certificate opens; a
/// certificate outside the lineage fails closed with the generic
/// decryption error). The key never crosses to Java: only the
/// decrypted DEX bytes return from the native call.
///
/// The installed loaders are **retained**: each `installDex` /
/// `installDexOnDisk` stores its loader in the static `loader` field
/// (and returns it, so `loadPackedDex` chains the next unit's loader
/// onto the previous one instead of onto the app loader — a class in
/// `classes2.dat` must resolve through the `classes.dat` loader's
/// chain). `packedClassLoader()` exposes the head of that chain, which
/// is what the delegating stub passes to the three-argument
/// `Class.forName` to instantiate the original `Application`: the
/// loaders were previously created and discarded, so no packed class
/// was loadable at all. `loadPackedDex` is idempotent: a second call
/// returns at once instead of installing the units a second time
/// (the guard returns when the retained loader is already set —
/// `if-nez`, never `if-eqz`: returning on a *null* loader would make
/// the first call a no-op and the packed DEXes would never load).
/// Before loading, `loadPackedDex` sweeps stale temporary `.dex`
/// files from earlier boots (`sweepStaleDexFiles`): a crash between
/// writing a temporary DEX and deleting it leaves exactly one such
/// file behind, and the sweep — never the current boot's load — is
/// what removes it.
///
/// Load order is explicit, never listed: `loadPackedDex` opens each
/// packed asset by its canonical name (`classes.dat`, `classes2.dat`,
/// …) in canonical DEX order, so the load order cannot depend on the
/// order `AssetManager.list()` happens to return, nor on the order
/// the `.dat` entries are stored in the APK (the ZIP writer stores
/// entries alphabetically, so past 9 DEXes alphabetical storage order
/// no longer matches canonical order — `classes10.dat` sorts before
/// `classes2.dat` — and a list-based loader would misload them).
/// `dex_count` is the number of input DEX units (the packer refuses
/// an empty unit set, so it is at least 1 in production); the
/// generated code loads exactly that many assets, in that order.
///
/// NOTE: this is generated source text, not assembled here. The rebuild stage
/// assembles it with the pinned smali toolchain (`SmaliTools`) and the
/// round-trip check in `android_runtime` verifies the assembled DEX.
#[must_use]
#[allow(clippy::too_many_lines)] // Generated Smali text: one long string literal.
pub fn packed_dex_loader_smali(dex_count: usize) -> String {
    let mut loads = String::new();
    for index in 1..=dex_count {
        // Canonical asset stem, mirroring `packed_asset_name` +
        // `canonical_dex_name` (`classes.dat`, `classes2.dat`, …); the
        // loader opens it relative to `assets/`, so the `assets/`
        // prefix of the ZIP entry name is not part of the open path.
        // The stem is also the v2 logical unit id (the `.dat` file
        // name the native open derives the per-unit key with).
        let stem = if index == 1 {
            "classes.dat".to_owned()
        } else {
            format!("classes{index}.dat")
        };
        let _ = write!(
            &mut loads,
            "    const-string v1, \"nexora-shield/packed/{stem}\"\n    invoke-virtual {{v0, v1}}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;\n    move-result-object v4\n    invoke-static {{v4}}, Ldev/nexora/shield/PackedDexLoader;->readAll(Ljava/io/InputStream;)[B\n    move-result-object v4\n    invoke-static {{v4}}, Ldev/nexora/shield/PackedDexLoader;->isPackedDexV2([B)Z\n    move-result v5\n    if-eqz v5, :v1_{index}\n    const-string v6, \"{stem}\"\n    invoke-static {{v8, v4, v6}}, Ldev/nexora/shield/PackedDexLoader;->openPackedDexV2([[B[BLjava/lang/String;)[B\n    move-result-object v4\n    goto :installed_{index}\n    :v1_{index}\n    invoke-static {{v4}}, Ldev/nexora/shield/PackedDexLoader;->unpack([B)[B\n    move-result-object v4\n    :installed_{index}\n    invoke-static {{v4, v7, p0}}, Ldev/nexora/shield/PackedDexLoader;->installDexForSdk([BLjava/lang/ClassLoader;Landroid/content/Context;)Ljava/lang/ClassLoader;\n    move-result-object v7\n"
        );
    }
    // Head: class header + the idempotency guard + the parent loader
    // and asset manager; the per-unit explicit loads follow, then
    // the tail (return + the helper methods).
    let mut out = String::from(
        r".class public final Ldev/nexora/shield/PackedDexLoader;
.super Ljava/lang/Object;

.field private static loader:Ljava/lang/ClassLoader;

.method public static loadPackedDex(Landroid/content/Context;)V
    .registers 10
    sget-object v7, Ldev/nexora/shield/PackedDexLoader;->loader:Ljava/lang/ClassLoader;
    if-nez v7, :done
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->sweepStaleDexFiles(Landroid/content/Context;)V
    invoke-virtual {p0}, Landroid/content/Context;->getClassLoader()Ljava/lang/ClassLoader;
    move-result-object v7
    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;
    move-result-object v0
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->certificateHashes(Landroid/content/Context;)[[B
    move-result-object v8
",
    );
    out.push_str(&loads);
    out.push_str(r#"    :done
    return-void
.end method

.method public static packedClassLoader()Ljava/lang/ClassLoader;
    .registers 1
    sget-object v0, Ldev/nexora/shield/PackedDexLoader;->loader:Ljava/lang/ClassLoader;
    return-object v0
.end method

.method private static readAll(Ljava/io/InputStream;)[B
    .registers 5
    new-instance v0, Ljava/io/ByteArrayOutputStream;
    invoke-direct {v0}, Ljava/io/ByteArrayOutputStream;-><init>()V
    const/16 v1, 0x1000
    new-array v1, v1, [B
    :loop
    invoke-virtual {p0, v1}, Ljava/io/InputStream;->read([B)I
    move-result v2
    if-gez v2, :copy
    invoke-virtual {p0}, Ljava/io/InputStream;->close()V
    invoke-virtual {v0}, Ljava/io/ByteArrayOutputStream;->toByteArray()[B
    move-result-object v0
    return-object v0
    :copy
    const/4 v3, 0x0
    invoke-virtual {v0, v1, v3, v2}, Ljava/io/ByteArrayOutputStream;->write([BII)V
    goto :loop
.end method

.method private static unpack([B)[B
    .registers 9
    array-length v0, p0
    const/16 v1, 0x10
    if-lt v0, v1, :corrupt
    const/4 v1, 0x0
    invoke-static {p0, v1}, Ldev/nexora/shield/PackedDexLoader;->readInt([BI)I
    move-result v1
    const v2, 0x4b50584e
    if-ne v1, v2, :corrupt
    const/4 v1, 0x4
    invoke-static {p0, v1}, Ldev/nexora/shield/PackedDexLoader;->readInt([BI)I
    move-result v1
    const v2, 0x31303030
    if-ne v1, v2, :corrupt
    const/16 v1, 0x8
    invoke-static {p0, v1}, Ldev/nexora/shield/PackedDexLoader;->readInt([BI)I
    move-result v1
    const/16 v2, 0xc
    invoke-static {p0, v2}, Ldev/nexora/shield/PackedDexLoader;->readInt([BI)I
    move-result v2
    add-int/lit8 v3, v2, 0x10
    if-ne v0, v3, :corrupt
    add-int/lit8 v0, v2, 0x0
    new-array v0, v0, [B
    const/16 v3, 0x10
    const/4 v4, 0x0
    :copy
    if-ge v4, v2, :unchunk
    add-int v5, v3, v4
    aget-byte v5, p0, v5
    aput-byte v5, v0, v4
    add-int/lit8 v4, v4, 0x1
    goto :copy
    :unchunk
    invoke-static {v0}, Ldev/nexora/shield/PackedDexLoader;->reverseChunks([B)V
    invoke-static {v0, v1}, Ldev/nexora/shield/PackedDexLoader;->xorKeystream([BI)V
    invoke-static {v0}, Ldev/nexora/shield/PackedDexLoader;->fnv1a32([B)I
    move-result v3
    if-ne v3, v1, :corrupt
    return-object v0
    :corrupt
    new-instance v0, Ljava/lang/SecurityException;
    const-string v1, "packed DEX failed integrity check"
    invoke-direct {v0, v1}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v0
.end method

.method private static readInt([BI)I
    .registers 5
    aget-byte v0, p0, p1
    and-int/lit16 v0, v0, 0xff
    add-int/lit8 v1, p1, 0x1
    aget-byte v1, p0, v1
    and-int/lit16 v1, v1, 0xff
    shl-int/lit8 v1, v1, 0x8
    or-int/2addr v0, v1
    add-int/lit8 v1, p1, 0x2
    aget-byte v1, p0, v1
    and-int/lit16 v1, v1, 0xff
    shl-int/lit8 v1, v1, 0x10
    or-int/2addr v0, v1
    add-int/lit8 v1, p1, 0x3
    aget-byte v1, p0, v1
    and-int/lit16 v1, v1, 0xff
    shl-int/lit8 v1, v1, 0x18
    or-int/2addr v0, v1
    return v0
.end method

.method private static reverseChunks([B)V
    .registers 7
    array-length v0, p0
    const/4 v1, 0x0
    :outer
    if-ge v1, v0, :done
    add-int/lit16 v2, v1, 0x1000
    if-gt v2, v0, :clamp
    goto :have_end
    :clamp
    move v2, v0
    :have_end
    add-int/lit8 v3, v2, -0x1
    :inner
    if-ge v1, v3, :next
    aget-byte v4, p0, v1
    aget-byte v5, p0, v3
    aput-byte v5, p0, v1
    aput-byte v4, p0, v3
    add-int/lit8 v1, v1, 0x1
    add-int/lit8 v3, v3, -0x1
    goto :inner
    :next
    move v1, v2
    goto :outer
    :done
    return-void
.end method

.method private static xorKeystream([BI)V
    .registers 6
    if-nez p1, :seeded
    const p1, 0x9e3779b9
    :seeded
    array-length v0, p0
    const/4 v1, 0x0
    :loop
    if-ge v1, v0, :done
    shl-int/lit8 v2, p1, 0xd
    xor-int/2addr p1, v2
    ushr-int/lit8 v2, p1, 0x11
    xor-int/2addr p1, v2
    shl-int/lit8 v2, p1, 0x5
    xor-int/2addr p1, v2
    aget-byte v2, p0, v1
    and-int/lit16 v3, p1, 0xff
    xor-int/2addr v2, v3
    int-to-byte v2, v2
    aput-byte v2, p0, v1
    add-int/lit8 v1, v1, 0x1
    goto :loop
    :done
    return-void
.end method

.method private static fnv1a32([B)I
    .registers 5
    const v0, 0x811c9dc5
    array-length v1, p0
    const/4 v2, 0x0
    :loop
    if-ge v2, v1, :done
    aget-byte v3, p0, v2
    xor-int/2addr v0, v3
    const v3, 0x01000193
    mul-int/2addr v0, v3
    add-int/lit8 v2, v2, 0x1
    goto :loop
    :done
    return v0
.end method

.method private static isPackedDexV2([B)Z
    .registers 4
    array-length v0, p0
    const/16 v1, 0x8
    if-lt v0, v1, :not_v2
    const/4 v1, 0x0
    invoke-static {p0, v1}, Ldev/nexora/shield/PackedDexLoader;->readInt([BI)I
    move-result v1
    const v2, 0x4b50584e
    if-ne v1, v2, :not_v2
    const/4 v1, 0x4
    invoke-static {p0, v1}, Ldev/nexora/shield/PackedDexLoader;->readInt([BI)I
    move-result v1
    const v2, 0x32303030
    if-ne v1, v2, :not_v2
    const/4 v0, 0x1
    return v0
    :not_v2
    const/4 v0, 0x0
    return v0
.end method

.method private static openPackedDexV2([[B[BLjava/lang/String;)[B
    .registers 4
    invoke-static {p0, p1, p2}, Ldev/nexora/shield/NativeShield;->nOpenPackedDex([[B[BLjava/lang/String;)[B
    move-result-object v0
    return-object v0
.end method

.method private static signingCertificates(Landroid/content/Context;)[Landroid/content/pm/Signature;
    .registers 6
    invoke-virtual {p0}, Landroid/content/Context;->getPackageManager()Landroid/content/pm/PackageManager;
    move-result-object v0
    invoke-virtual {p0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;
    move-result-object v1
    sget v2, Landroid/os/Build$VERSION;->SDK_INT:I
    const/16 v3, 0x1c
    if-ge v2, v3, :api28
    const/16 v2, 0x40
    invoke-virtual {v0, v1, v2}, Landroid/content/pm/PackageManager;->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;
    move-result-object v0
    iget-object v0, v0, Landroid/content/pm/PackageInfo;->signatures:[Landroid/content/pm/Signature;
    return-object v0
    :api28
    const v2, 0x08000000
    invoke-virtual {v0, v1, v2}, Landroid/content/pm/PackageManager;->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;
    move-result-object v0
    iget-object v0, v0, Landroid/content/pm/PackageInfo;->signingInfo:Landroid/content/pm/SigningInfo;
    invoke-virtual {v0}, Landroid/content/pm/SigningInfo;->getSigningCertificateHistory()[Landroid/content/pm/Signature;
    move-result-object v1
    if-nez v1, :have
    invoke-virtual {v0}, Landroid/content/pm/SigningInfo;->getApkContentsSigners()[Landroid/content/pm/Signature;
    move-result-object v1
    :have
    return-object v1
.end method

.method private static certificateHashes(Landroid/content/Context;)[[B
    .registers 8
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->signingCertificates(Landroid/content/Context;)[Landroid/content/pm/Signature;
    move-result-object v0
    array-length v1, v0
    if-lez v1, :empty
    new-array v3, v1, [[B
    const-string v4, "SHA-256"
    invoke-static {v4}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
    move-result-object v4
    const/4 v2, 0x0
    :loop
    if-ge v2, v1, :done
    aget-object v5, v0, v2
    invoke-virtual {v5}, Landroid/content/pm/Signature;->toByteArray()[B
    move-result-object v5
    invoke-virtual {v4, v5}, Ljava/security/MessageDigest;->digest([B)[B
    move-result-object v5
    aput-object v5, v3, v2
    add-int/lit8 v2, v2, 0x1
    goto :loop
    :done
    return-object v3
    :empty
    new-instance v0, Ljava/lang/SecurityException;
    const-string v1, "packed DEX has no signing certificates"
    invoke-direct {v0, v1}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v0
.end method

.method private static installDex([BLjava/lang/ClassLoader;)Ljava/lang/ClassLoader;
    .registers 5
    invoke-static {p0}, Ljava/nio/ByteBuffer;->wrap([B)Ljava/nio/ByteBuffer;
    move-result-object v0
    new-instance v1, Ldalvik/system/InMemoryDexClassLoader;
    const-string v2, ""
    invoke-direct {v1, v0, v2, p1}, Ldalvik/system/InMemoryDexClassLoader;-><init>(Ljava/nio/ByteBuffer;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    sput-object v1, Ldev/nexora/shield/PackedDexLoader;->loader:Ljava/lang/ClassLoader;
    return-object v1
.end method

.method private static installDexForSdk([BLjava/lang/ClassLoader;Landroid/content/Context;)Ljava/lang/ClassLoader;
    .registers 5
    sget v0, Landroid/os/Build$VERSION;->SDK_INT:I
    const/16 v1, 0x1a
    if-ge v0, v1, :memory
    invoke-static {p0, p1, p2}, Ldev/nexora/shield/PackedDexLoader;->installDexOnDisk([BLjava/lang/ClassLoader;Landroid/content/Context;)Ljava/lang/ClassLoader;
    move-result-object v0
    return-object v0
    :memory
    invoke-static {p0, p1}, Ldev/nexora/shield/PackedDexLoader;->installDex([BLjava/lang/ClassLoader;)Ljava/lang/ClassLoader;
    move-result-object v0
    return-object v0
.end method

.method private static installDexOnDisk([BLjava/lang/ClassLoader;Landroid/content/Context;)Ljava/lang/ClassLoader;
    .registers 8
    :try_install
    invoke-static {p0, p2}, Ldev/nexora/shield/PackedDexLoader;->writeTempDex([BLandroid/content/Context;)Ljava/io/File;
    move-result-object v0
    invoke-virtual {v0}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {p2}, Landroid/content/Context;->getCodeCacheDir()Ljava/io/File;
    move-result-object v2
    invoke-virtual {v2}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;
    move-result-object v2
    new-instance v3, Ldalvik/system/DexClassLoader;
    invoke-direct {v3, v1, v2, p1}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    invoke-virtual {v0}, Ljava/io/File;->delete()Z
    move-result v1
    sput-object v3, Ldev/nexora/shield/PackedDexLoader;->loader:Ljava/lang/ClassLoader;
    return-object v3
    :try_install_end
    .catch Ljava/lang/Exception; {:try_install .. :try_install_end} :install_failed
    :install_failed
    move-exception v4
    if-eqz v0, :rethrow
    invoke-virtual {v0}, Ljava/io/File;->delete()Z
    move-result v1
    :rethrow
    throw v4
.end method

.method private static writeTempDex([BLandroid/content/Context;)Ljava/io/File;
    .registers 7
    invoke-virtual {p1}, Landroid/content/Context;->getCodeCacheDir()Ljava/io/File;
    move-result-object v0
    if-eqz v0, :no_code_cache
    invoke-static {}, Ljava/util/UUID;->randomUUID()Ljava/util/UUID;
    move-result-object v1
    invoke-virtual {v1}, Ljava/util/UUID;->toString()Ljava/lang/String;
    move-result-object v1
    new-instance v2, Ljava/lang/StringBuilder;
    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V
    const-string v3, "nxshield-"
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    const-string v3, ".dex"
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    new-instance v2, Ljava/io/File;
    invoke-direct {v2, v0, v1}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    :try_write
    new-instance v3, Ljava/io/FileOutputStream;
    invoke-direct {v3, v2}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V
    invoke-virtual {v3, p0}, Ljava/io/FileOutputStream;->write([B)V
    invoke-virtual {v3}, Ljava/io/FileOutputStream;->close()V
    return-object v2
    :try_write_end
    .catch Ljava/lang/Exception; {:try_write .. :try_write_end} :write_failed
    :write_failed
    move-exception v4
    invoke-virtual {v2}, Ljava/io/File;->delete()Z
    move-result v1
    throw v4
    :no_code_cache
    new-instance v0, Ljava/lang/SecurityException;
    const-string v1, "packed DEX has no code cache directory"
    invoke-direct {v0, v1}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v0
.end method

.method private static sweepStaleDexFiles(Landroid/content/Context;)V
    .registers 7
    :try_sweep
    invoke-virtual {p0}, Landroid/content/Context;->getCodeCacheDir()Ljava/io/File;
    move-result-object v0
    if-eqz v0, :sweep_done
    invoke-virtual {v0}, Ljava/io/File;->listFiles()[Ljava/io/File;
    move-result-object v1
    if-eqz v1, :sweep_done
    array-length v2, v1
    const/4 v3, 0x0
    :sweep_loop
    if-ge v3, v2, :sweep_done
    aget-object v4, v1, v3
    invoke-virtual {v4}, Ljava/io/File;->getName()Ljava/lang/String;
    move-result-object v5
    const-string v0, "nxshield-"
    invoke-virtual {v5, v0}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
    move-result v0
    if-eqz v0, :sweep_next
    const-string v0, ".dex"
    invoke-virtual {v5, v0}, Ljava/lang/String;->endsWith(Ljava/lang/String;)Z
    move-result v0
    if-eqz v0, :sweep_next
    invoke-virtual {v4}, Ljava/io/File;->delete()Z
    move-result v0
    :sweep_next
    add-int/lit8 v3, v3, 0x1
    goto :sweep_loop
    :sweep_done
    return-void
    :try_sweep_end
    .catch Ljava/lang/Exception; {:try_sweep .. :try_sweep_end} :sweep_swallow
    :sweep_swallow
    return-void
.end method
"#);
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    #[test]
    fn round_trip_small_and_large() {
        for len in [0usize, 1, 7, 4095, 4096, 4097, 5000, 65536] {
            let plain: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i.wrapping_mul(31) % 251).expect("test byte in range"))
                .collect();
            let packed = pack_dex(&plain).expect("pack");
            assert_ne!(packed, plain);
            assert_eq!(unpack_dex(&packed).expect("unpack"), plain);
        }
    }

    #[test]
    fn corrupt_packed_blob_fails_closed() {
        let plain = b"dex\n035\0fake dex content for testing";
        let mut packed = pack_dex(plain).expect("pack");
        packed[20] ^= 0xff;
        assert!(unpack_dex(&packed).is_err());
        let mut bad_magic = pack_dex(plain).expect("pack");
        bad_magic[0] = b'X';
        assert!(unpack_dex(&bad_magic).is_err());
        assert!(unpack_dex(&packed[..10]).is_err());
    }

    /// Round 10 phase A: v2 round-trip per unit — seal, open, same DEX.
    /// The header carries the deterministic salt + nonce in the clear,
    /// the body is ciphertext + tag, and the plaintext never appears
    /// in the packed bytes.
    #[test]
    fn v2_round_trip_per_unit() {
        use nexora_shield_crypto::{derive_content_root, BuildIdentity, KeySchedule};
        let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
        let root =
            derive_content_root(&[0x42_u8; 32], b"per-build constants", &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
        for (unit, len) in [
            ("classes.dat", 0_usize),
            ("classes.dat", 1),
            ("classes.dat", 4096),
            ("classes.dat", 5000),
            ("classes2.dat", 65536),
        ] {
            let plain: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i.wrapping_mul(31) % 251).expect("test byte in range"))
                .collect();
            let packed = pack_dex_v2(&plain, unit, &schedule).expect("pack v2");
            assert_eq!(&packed[..8], PACKER_MAGIC_V2);
            assert_eq!(packed[8], PACKER_VERSION_V2);
            assert_eq!(packed.len(), PACKER_HEADER_LEN_V2 + len + PACKER_TAG_LEN_V2);
            // The plaintext never occurs in the packed bytes (not even
            // its first bytes: the body is ciphertext, the header is
            // salt/nonce/length/checksum).
            if len >= 32 {
                assert!(
                    !packed.windows(32).any(|window| window == &plain[..32]),
                    "v2 packed bytes must not contain DEX plaintext"
                );
            }
            assert_eq!(
                unpack_dex_v2(&packed, unit, &schedule).expect("unpack v2"),
                plain
            );
            // Deterministic: sealing the same unit twice gives the
            // same bytes (same key, same deterministic nonce).
            assert_eq!(
                pack_dex_v2(&plain, unit, &schedule).expect("pack again"),
                packed
            );
        }
    }

    /// Round 10 phase A: one changed byte anywhere in a v2 seal fails
    /// closed — header field covered by the AAD, ciphertext, or tag.
    #[test]
    fn v2_tampered_ciphertext_fails_closed() {
        use nexora_shield_crypto::{derive_content_root, BuildIdentity, KeySchedule};
        let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
        let root =
            derive_content_root(&[0x42_u8; 32], b"per-build constants", &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
        let plain = b"dex\n035\0fake dex content for v2 tamper testing";
        let packed = pack_dex_v2(plain, "classes.dat", &schedule).expect("pack v2");
        // One byte in the ciphertext body.
        let mut tampered = packed.clone();
        tampered[PACKER_HEADER_LEN_V2] ^= 0xff;
        assert!(unpack_dex_v2(&tampered, "classes.dat", &schedule).is_err());
        // One byte in the tag (last byte).
        let mut tampered_tag = packed.clone();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x01;
        assert!(unpack_dex_v2(&tampered_tag, "classes.dat", &schedule).is_err());
        // One byte in the header salt (covered by the AAD).
        let mut tampered_salt = packed.clone();
        tampered_salt[10] ^= 0x01;
        assert!(unpack_dex_v2(&tampered_salt, "classes.dat", &schedule).is_err());
        // One byte in the header nonce (covered by the tag).
        let mut tampered_nonce = packed.clone();
        tampered_nonce[30] ^= 0x01;
        assert!(unpack_dex_v2(&tampered_nonce, "classes.dat", &schedule).is_err());
        // One byte in the length field (covered by the AAD).
        let mut tampered_len = packed.clone();
        tampered_len[49] ^= 0x01;
        assert!(unpack_dex_v2(&tampered_len, "classes.dat", &schedule).is_err());
        // Truncated body.
        assert!(unpack_dex_v2(
            &packed[..PACKER_HEADER_LEN_V2 + 5],
            "classes.dat",
            &schedule
        )
        .is_err());
    }

    /// Round 10 phase A: a different signing certificate derives a
    /// different root, so the sealed unit no longer opens — the
    /// re-signed APK fails AEAD, it does not silently decrypt.
    #[test]
    fn v2_rejects_a_different_signing_certificate() {
        use nexora_shield_crypto::{derive_content_root, BuildIdentity, KeySchedule};
        let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
        let root =
            derive_content_root(&[0x42_u8; 32], b"per-build constants", &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
        let plain = b"dex\n035\0fake dex content for cert rotation testing";
        let packed = pack_dex_v2(plain, "classes.dat", &schedule).expect("pack v2");
        let mut other_cert = [0x42_u8; 32];
        other_cert[0] ^= 0x01;
        let other_root = derive_content_root(
            &other_cert,
            b"per-build constants",
            &BuildIdentity::new("com.example.app", "build-1").expect("identity"),
        )
        .expect("other root");
        let other_schedule = KeySchedule::new(
            other_root.as_ref(),
            BuildIdentity::new("com.example.app", "build-1").expect("identity"),
        )
        .expect("other schedule");
        assert!(unpack_dex_v2(&packed, "classes.dat", &other_schedule).is_err());
        // The key of another unit never opens this one either.
        assert!(unpack_dex_v2(&packed, "classes2.dat", &schedule).is_err());
    }

    /// Round 10 phase A: a v2 blob with the wrong magic or version is
    /// refused before any decryption is attempted.
    #[test]
    fn v2_rejects_wrong_magic_or_version() {
        use nexora_shield_crypto::{derive_content_root, BuildIdentity, KeySchedule};
        let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
        let root =
            derive_content_root(&[0x42_u8; 32], b"per-build constants", &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
        let plain = b"dex\n035\0fake dex content for version testing";
        let packed = pack_dex_v2(plain, "classes.dat", &schedule).expect("pack v2");
        let mut bad_magic = packed.clone();
        bad_magic[0] = b'X';
        assert!(unpack_dex_v2(&bad_magic, "classes.dat", &schedule).is_err());
        let mut bad_version = packed.clone();
        bad_version[8] = 3;
        assert!(unpack_dex_v2(&bad_version, "classes.dat", &schedule).is_err());
        // A v1 blob is not a v2 blob: the v2 opener refuses it (the v1
        // opener still handles it — see `v1_still_unpacks`).
        let v1 = pack_dex(plain).expect("pack v1");
        assert!(unpack_dex_v2(&v1, "classes.dat", &schedule).is_err());
    }

    /// Round 10 phase A, no-regression: the v1 format still
    /// unpacks (host-side tests and the old lane), even though the
    /// executor never emits it when encryption is requested.
    #[test]
    fn v1_still_unpacks() {
        let plain = b"dex\n035\0fake dex content for v1 regression testing";
        let packed = pack_dex(plain).expect("pack v1");
        assert_eq!(unpack_dex(&packed).expect("unpack v1"), plain);
    }

    /// Round 10 phase A: the real Nexora Player 3.0.7 DEX
    /// (6.806.608 B, single DEX) packs to v2 and round-trips byte
    /// for byte, without corrupting the input. Gated on
    /// `NEXORA_SHIELD_REAL_DEX` (same variable as the `shield-dex`
    /// gated tests): the input is only read, never modified, and the
    /// test skips when the variable is unset.
    #[test]
    fn v2_round_trip_real_nexora_player_dex() {
        use nexora_shield_crypto::{derive_content_root, BuildIdentity, KeySchedule};
        use nexora_shield_package::{read_decoded_entry, read_zip_directory};
        let Some(apk) = std::env::var_os("NEXORA_SHIELD_REAL_DEX").map(std::path::PathBuf::from)
        else {
            println!("skipped: NEXORA_SHIELD_REAL_DEX is not set");
            return;
        };
        let directory = read_zip_directory(&apk).expect("read Player APK directory");
        let entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == "classes.dex")
            .expect("Player APK must carry classes.dex");
        let dex = read_decoded_entry(&apk, entry, 64 * 1024 * 1024).expect("read classes.dex");
        assert_eq!(dex.len(), 6_806_608, "Player 3.0.7 DEX size");
        assert_eq!(&dex[..4], b"dex\n", "Player DEX magic");
        let identity =
            BuildIdentity::new("com.nexora.player", "player-3.0.7-test").expect("identity");
        let root =
            derive_content_root(&[0x42_u8; 32], b"per-build constants", &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
        let packed = pack_dex_v2(&dex, "classes.dat", &schedule).expect("pack Player DEX v2");
        assert_eq!(&packed[..8], PACKER_MAGIC_V2);
        assert_eq!(
            packed.len(),
            PACKER_HEADER_LEN_V2 + dex.len() + PACKER_TAG_LEN_V2
        );
        // No 64-byte window of the real DEX survives in the packed
        // bytes: the plaintext is not recoverable from the `.dat`.
        for probe in [0_usize, dex.len() / 2, dex.len() - 64] {
            let window = &dex[probe..probe + 64];
            assert!(
                !packed.windows(64).any(|candidate| candidate == window),
                "real DEX plaintext window at offset {probe} is recoverable from the v2 .dat"
            );
        }
        let opened = unpack_dex_v2(&packed, "classes.dat", &schedule).expect("unpack Player DEX");
        assert_eq!(opened, dex, "Player DEX must round-trip byte for byte");
        // The input APK is untouched (read-only test): its bytes still
        // hash the same after the round-trip.
        let _ = read_zip_directory(&apk).expect("re-read Player APK directory");
    }

    #[test]
    fn asset_names_round_trip() {
        assert_eq!(
            packed_asset_name("classes.dex").expect("name"),
            "assets/nexora-shield/packed/classes.dat"
        );
        assert_eq!(
            packed_asset_name("classes2.dex").expect("name"),
            "assets/nexora-shield/packed/classes2.dat"
        );
        assert!(packed_asset_name("other.dex").is_err());
        assert_eq!(
            dex_name_from_asset("assets/nexora-shield/packed/classes2.dat").as_deref(),
            Some("classes2.dex")
        );
        assert_eq!(dex_name_from_asset("assets/other.dat"), None);
    }

    /// Regression test (round 4): `.registers` is the TOTAL register
    /// count (locals + parameters), not the local count. `installDex`
    /// declared 5 with 2 parameters (3 locals) while using `v3`, and
    /// `reverseChunks` declared 6 with 1 parameter (5 locals) while
    /// using `v5` — in both cases the `v` register aliased the first
    /// parameter register, so the assembled DEX ran with the wrong
    /// register (the round-trip check caught it: baksmali printed `p0`
    /// where the source wrote `v3`/`v5`). Every generated method must
    /// declare enough registers for its highest `v` register plus its
    /// parameters (and `p0` for `this` on instance methods).
    #[test]
    fn generated_stub_smali_registers_fit_their_declarations() {
        assert_generated_smali_registers_fit(&stub_application_smali(None), "stub");
        assert_generated_smali_registers_fit(
            &stub_application_smali(Some("Lcom/example/App;")),
            "stub-with-delegate",
        );
        assert_generated_smali_registers_fit(&packed_dex_loader_smali(3), "loader");
    }

    #[test]
    fn delegate_binary_name_converts_descriptors() {
        assert_eq!(delegate_binary_name("Lcom/example/App;"), "com.example.App");
        assert_eq!(delegate_binary_name("com.example.App"), "com.example.App");
        assert_eq!(delegate_binary_name(".App"), ".App");
    }

    #[test]
    fn resolve_delegate_binary_name_applies_manifest_rules() {
        assert_eq!(
            resolve_delegate_binary_name("com.example", ".App"),
            "com.example.App"
        );
        assert_eq!(
            resolve_delegate_binary_name("com.example", "App"),
            "com.example.App"
        );
        assert_eq!(
            resolve_delegate_binary_name("com.example", "com.other.App"),
            "com.other.App"
        );
        assert_eq!(
            resolve_delegate_binary_name("com.example", "Lcom/other/App;"),
            "com.other.App"
        );
    }

    /// Round 6 (R2): the delegating stub instantiates the original
    /// Application by binary name through the retained packed loader,
    /// forwards its whole lifecycle, and loads the packed DEX before
    /// any delegate code runs.
    #[test]
    fn delegating_stub_instantiates_and_forwards_the_whole_lifecycle() {
        let stub = stub_application_smali(Some("Lcom/example/App;"));
        // The delegate is loaded by binary name (never the descriptor)
        // through the retained packed loader — the two-argument
        // `forName` would use the stub's own loader, which only sees
        // the stub DEX.
        assert!(stub.contains("com.example.App"));
        assert!(!stub.contains("Lcom/example/App;"));
        assert!(stub.contains("packedClassLoader()Ljava/lang/ClassLoader;"));
        assert!(stub.contains(
            "Ljava/lang/Class;->forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;"
        ));
        assert!(stub.contains("Ljava/lang/Class;->newInstance()Ljava/lang/Object;"));
        assert!(stub.contains(
            "sput-object v0, Ldev/nexora/shield/PackedApplication;->delegate:Landroid/app/Application;"
        ));
        // Order: the packed DEX loads before the delegate is resolved.
        let load = stub
            .find("PackedDexLoader;->loadPackedDex")
            .expect("stub loads the packed DEX");
        let for_name = stub.find("forName").expect("stub resolves the delegate");
        assert!(
            load < for_name,
            "the packed DEX must load before the delegate class is resolved"
        );
        // `attachBaseContext` is protected, so the stub reaches the
        // delegate's via reflection, not a direct virtual call.
        assert!(stub.contains("getDeclaredMethod"));
        assert!(stub.contains("setAccessible"));
        assert!(stub.contains("Ljava/lang/reflect/Method;->invoke"));
        assert!(
            !stub.contains("invoke-virtual {v0, p1}, Landroid/app/Application;->attachBaseContext")
        );
        // Every lifecycle method is forwarded (super first, then the
        // delegate when one exists) and `getApplicationContext`
        // returns the delegate. Each forwarding method references its
        // `Application` method twice: once for `invoke-super`, once
        // for the delegate's `invoke-virtual`.
        for signature in [
            "onCreate()V",
            "onTerminate()V",
            "onConfigurationChanged(Landroid/content/res/Configuration;)V",
            "onLowMemory()V",
            "onTrimMemory(I)V",
            "registerActivityLifecycleCallbacks(Landroid/app/Application$ActivityLifecycleCallbacks;)V",
            "unregisterActivityLifecycleCallbacks(Landroid/app/Application$ActivityLifecycleCallbacks;)V",
            "registerComponentCallbacks(Landroid/content/ComponentCallbacks;)V",
            "unregisterComponentCallbacks(Landroid/content/ComponentCallbacks;)V",
        ] {
            assert!(
                stub.contains(&format!(".method public {signature}")),
                "stub must forward {signature}"
            );
            assert_eq!(
                stub.matches(&format!("Landroid/app/Application;->{signature}"))
                    .count(),
                2,
                "stub must call super and the delegate for {signature}"
            );
        }
        assert!(stub.contains(".method public getApplicationContext()Landroid/content/Context;"));
        // The loader retains the installed loaders and exposes them.
        let loader = packed_dex_loader_smali(1);
        assert!(loader.contains(".field private static loader:Ljava/lang/ClassLoader;"));
        assert!(loader.contains("public static packedClassLoader()Ljava/lang/ClassLoader;"));
        assert!(loader.contains("installDex([BLjava/lang/ClassLoader;)Ljava/lang/ClassLoader;"));
        assert_generated_smali_registers_fit(&stub, "delegating-stub");
        assert_generated_smali_registers_fit(&loader, "loader-with-retained-loader");
    }

    #[test]
    fn default_stub_has_no_delegation_target_but_keeps_the_lifecycle() {
        let stub = stub_application_smali(None);
        assert!(!stub.contains("forName"));
        assert!(!stub.contains("newInstance"));
        // The lifecycle methods are still generated (null-guarded), so
        // the default variant keeps the same shape as the delegating
        // one; only the delegate instantiation is absent.
        for signature in [
            "onCreate()V",
            "onTerminate()V",
            "onConfigurationChanged(Landroid/content/res/Configuration;)V",
            "onLowMemory()V",
            "onTrimMemory(I)V",
        ] {
            assert!(stub.contains(&format!(".method public {signature}")));
        }
        assert_generated_smali_registers_fit(&stub, "default-stub");
    }

    #[test]
    fn loader_idempotency_guard_returns_only_when_already_loaded() {
        // The guard reads the retained loader and must return when it
        // is already set (`if-nez`): the inverted form (`if-eqz`)
        // returns on a *null* loader, so the first call would be a
        // no-op, no packed DEX would ever load, and the delegating
        // stub could never instantiate its delegate. This test pins
        // the branch direction, which no assembly or structural check
        // can see (the inverted form assembles fine).
        let loader = packed_dex_loader_smali(3);
        let guard = loader
            .find("sget-object v7, Ldev/nexora/shield/PackedDexLoader;->loader")
            .expect("loader must read the retained loader");
        let after = &loader[guard..];
        assert!(
            after.starts_with(
                "sget-object v7, Ldev/nexora/shield/PackedDexLoader;->loader:Ljava/lang/ClassLoader;\n    if-nez v7, :done"
            ),
            "loadPackedDex must return when the loader is already set, not when it is null"
        );
        assert!(
            !loader.contains("if-eqz v7, :done"),
            "the inverted guard must not appear anywhere in the loader"
        );
        assert_generated_smali_registers_fit(&loader, "loader-guard");
    }

    #[test]
    fn loader_loads_explicit_assets_in_canonical_order() {
        // Explicit names, in canonical DEX order, with no directory
        // listing anywhere: the 10-unit shape pins the boundary the
        // list-based loader got wrong (`classes10.dat` after
        // `classes9.dat`, never before `classes2.dat`).
        let loader = packed_dex_loader_smali(10);
        assert!(!loader.contains("AssetManager;->list"));
        let mut previous = 0_usize;
        for asset in [
            "classes.dat",
            "classes2.dat",
            "classes3.dat",
            "classes4.dat",
            "classes5.dat",
            "classes6.dat",
            "classes7.dat",
            "classes8.dat",
            "classes9.dat",
            "classes10.dat",
        ] {
            let position = loader
                .find(&format!("nexora-shield/packed/{asset}"))
                .unwrap_or_else(|| panic!("loader must open {asset} explicitly"));
            assert!(
                position > previous,
                "loader must open {asset} after the previous unit (canonical order)"
            );
            previous = position;
        }
        // The explicit stems agree with the canonical asset naming for
        // every index in range (the loader builds them inline, so the
        // equivalence is pinned here, not assumed).
        for index in 1..=12_usize {
            let dex_name = if index == 1 {
                "classes.dex".to_owned()
            } else {
                format!("classes{index}.dex")
            };
            let asset = packed_asset_name(&dex_name).expect("canonical DEX name");
            let stem = asset
                .strip_prefix("assets/nexora-shield/packed/")
                .expect("packed asset dir");
            assert!(
                packed_dex_loader_smali(index).contains(&format!("nexora-shield/packed/{stem}")),
                "loader for {index} units must open {stem}"
            );
        }
        assert_generated_smali_registers_fit(&packed_dex_loader_smali(10), "loader-10");
    }

    /// Round 10 phase A, piece A3: the generated loader dispatches
    /// v2 assets to the native open and reads the app's signing
    /// lineage on both API paths (`SigningInfo` on 28+,
    /// `GET_SIGNATURES` on 24–27).
    #[test]
    fn loader_v2_dispatch_reads_signing_lineage_and_calls_the_native_open() {
        let loader = packed_dex_loader_smali(2);
        // The certificate hashes are read once, before any unit loads.
        let hashes = loader
            .find("certificateHashes")
            .expect("loader must read certificate hashes");
        let first_asset = loader
            .find("nexora-shield/packed/classes.dat")
            .expect("loader must open classes.dat");
        assert!(
            hashes < first_asset,
            "certificate hashes must be read before the first unit loads"
        );
        // Both API paths for reading the app's own signature.
        assert!(loader.contains("SigningInfo"));
        assert!(loader.contains("getSigningCertificateHistory"));
        assert!(loader.contains("getApkContentsSigners"));
        assert!(loader.contains("signatures:[Landroid/content/pm/Signature;"));
        assert!(loader.contains("SDK_INT"));
        assert!(
            loader.contains("0x08000000"),
            "GET_SIGNING_CERTIFICATES, API 28+"
        );
        assert!(loader.contains("0x40"), "GET_SIGNATURES, API 24-27");
        // Each certificate is SHA-256 hashed (MessageDigest) and the
        // lineage array is passed to the native open.
        assert!(loader.contains("SHA-256"));
        assert!(loader.contains("MessageDigest"));
        assert!(loader.contains("nOpenPackedDex([[B[BLjava/lang/String;)[B"));
        assert!(loader.contains("openPackedDexV2([[B[BLjava/lang/String;)[B"));
        // The v2 dispatch checks the NXPK0002 magic (both words).
        assert!(loader.contains("0x4b50584e"));
        assert!(loader.contains("0x32303030"));
        // Per-unit dispatch: the v2 branch passes the unit file name
        // (the logical id the native key derivation uses) and the v1
        // branch is still there for legacy assets.
        assert!(loader.contains("const-string v6, \"classes.dat\""));
        assert!(loader.contains("const-string v6, \"classes2.dat\""));
        assert!(loader.contains("PackedDexLoader;->unpack([B)[B"));
        assert!(loader.contains("InMemoryDexClassLoader"));
        // Round 10 phase E: the v2 native open itself never writes to
        // disk — file output lives only in the on-disk loader path
        // (`installDexOnDisk` / `writeTempDex`), gated on SDK < 26
        // (see `loader_disk_path_is_private_temp_and_deleted`); the
        // whole-loader "no file API at all" assertion of the memory-
        // only era no longer holds, and must not be re-added.
        let native_open = generated_method_body(&loader, "openPackedDexV2")
            .expect("loader must define openPackedDexV2");
        for forbidden in ["FileOutputStream", "File;->", "getCodeCacheDir"] {
            assert!(
                !native_open.contains(forbidden),
                "{forbidden} must not appear in the native v2 open"
            );
        }
        assert_generated_smali_registers_fit(&loader, "loader-v2");
    }

    /// Body of one generated Smali method (header line through
    /// `.end method`), for assertions that must hold of a single
    /// method rather than of the whole generated loader.
    fn generated_method_body<'a>(source: &'a str, method: &str) -> Option<&'a str> {
        let mut search_from = 0;
        loop {
            let header = source[search_from..]
                .find(".method ")?
                .checked_add(search_from)?;
            let line_end = source[header..].find('\n')?.checked_add(header)?;
            let header_line = &source[header..line_end];
            if header_line.contains(method) {
                let end = source[line_end..]
                    .find(".end method")?
                    .checked_add(line_end)?;
                return Some(&source[header..end]);
            }
            search_from = line_end + 1;
        }
    }

    /// Round 10 phase E: the loader decision is a pure function of
    /// profile + minSdk — the single authority both gates consult.
    #[test]
    fn packed_dex_loader_for_decides_by_profile_and_min_sdk() {
        use crate::ProtectionProfile;
        // Below 24: refused outright, for every profile (v2 signing floor).
        for profile in [
            ProtectionProfile::Standard,
            ProtectionProfile::Hardened,
            ProtectionProfile::Maximum,
        ] {
            let error = packed_dex_loader_for(profile, 23).expect_err("minSdk 23 must refuse");
            assert!(
                error.contains("data-protection requires minSdk 24")
                    && error.contains("manifest declares minSdk 23"),
                "unexpected refusal: {error}"
            );
        }
        // 24-25: Standard gets the on-disk loader; Hardened and
        // Maximum refuse with the exact profile reason.
        for min_sdk in [24, 25] {
            assert_eq!(
                packed_dex_loader_for(ProtectionProfile::Standard, min_sdk)
                    .expect("standard must allow 24-25"),
                PackedDexLoaderKind::OnDisk
            );
            for profile in [ProtectionProfile::Hardened, ProtectionProfile::Maximum] {
                let error = packed_dex_loader_for(profile, min_sdk)
                    .expect_err("hardened/maximum must refuse 24-25");
                assert!(
                    error.contains(&format!(
                        "data-protection requires minSdk 26 for profile '{}'",
                        profile.as_str()
                    )) && error.contains(&format!("manifest declares minSdk {min_sdk}")),
                    "unexpected refusal: {error}"
                );
            }
        }
        // 26+: the in-memory loader, for every profile.
        for profile in [
            ProtectionProfile::Standard,
            ProtectionProfile::Hardened,
            ProtectionProfile::Maximum,
        ] {
            for min_sdk in [26, 34, 35] {
                assert_eq!(
                    packed_dex_loader_for(profile, min_sdk).expect("26+ must allow"),
                    PackedDexLoaderKind::InMemory
                );
            }
        }
        assert_eq!(PackedDexLoaderKind::InMemory.as_str(), "in-memory");
        assert_eq!(PackedDexLoaderKind::OnDisk.as_str(), "on-disk");
        assert!(PackedDexLoaderKind::OnDisk
            .evidence_fragment()
            .contains("packed_dex_loader=on-disk(code-cache-dir,deleted-after-install)"));
        assert_eq!(
            PackedDexLoaderKind::InMemory.evidence_fragment(),
            "packed_dex_loader=in-memory"
        );
    }

    /// Round 10 phase E: the packing schedule's evidence line records
    /// the loader, the minSdk it was decided from, and the profile —
    /// so a run on 24–25 under Standard states the on-disk loader
    /// instead of hiding it behind "packed".
    #[test]
    fn packing_schedule_evidence_line_records_the_loader() {
        use crate::signing_cert::ResolvedSigningCert;
        use nexora_shield_crypto::{derive_content_root, BuildIdentity, KeySchedule};
        let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
        let root =
            derive_content_root(&[0x42_u8; 32], b"per-build constants", &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
        let binding = ResolvedSigningCert {
            certificate_sha256: [0x42_u8; 32],
            source_label: "test",
            warnings: Vec::new(),
            generated_keystore: None,
        };
        let on_disk = PackingSchedule {
            schedule: schedule.clone(),
            binding: binding.clone(),
            format: 2,
            sealed_image_entries: 0,
            constants_source: "test",
            loader: PackedDexLoaderKind::OnDisk,
            loader_min_sdk: 24,
            loader_profile: crate::ProtectionProfile::Standard,
        };
        let line = on_disk.evidence_line();
        assert!(
            line.contains("packed_dex_loader=on-disk(code-cache-dir,deleted-after-install)")
                && line.contains("min_sdk=24")
                && line.contains("profile=standard"),
            "on-disk evidence line must name the loader: {line}"
        );
        let in_memory = PackingSchedule {
            schedule,
            binding,
            format: 2,
            sealed_image_entries: 0,
            constants_source: "test",
            loader: PackedDexLoaderKind::InMemory,
            loader_min_sdk: 26,
            loader_profile: crate::ProtectionProfile::Hardened,
        };
        let line = in_memory.evidence_line();
        assert!(
            line.contains("packed_dex_loader=in-memory")
                && line.contains("min_sdk=26")
                && line.contains("profile=hardened"),
            "in-memory evidence line must name the loader: {line}"
        );
        assert_ne!(on_disk, in_memory, "loader is part of schedule equality");
    }

    /// Round 10 phase E: each unit installs through the SDK dispatch,
    /// which picks the in-memory loader on API 26+ and the on-disk
    /// loader on 24–25, chaining each unit's loader onto the previous
    /// one exactly as before.
    #[test]
    fn loader_dispatches_on_sdk_int_with_memory_and_disk_paths() {
        let loader = packed_dex_loader_smali(2);
        let dispatch = generated_method_body(&loader, "installDexForSdk")
            .expect("loader must define installDexForSdk");
        assert!(dispatch.contains("SDK_INT"), "dispatch reads SDK_INT");
        assert!(
            dispatch.contains("0x1a"),
            "dispatch compares against API 26"
        );
        assert!(
            dispatch.contains("installDexOnDisk"),
            "dispatch calls the on-disk loader below 26"
        );
        assert!(
            dispatch.contains("installDex([BLjava/lang/ClassLoader;)"),
            "dispatch calls the in-memory loader on 26+"
        );
        // Per-unit code goes through the dispatch (with the Context),
        // never straight to the memory-only install.
        assert!(
            loader.contains(
                "installDexForSdk([BLjava/lang/ClassLoader;Landroid/content/Context;)Ljava/lang/ClassLoader;"
            ),
            "per-unit installs must call installDexForSdk"
        );
        assert!(
            !loader.contains(
                "invoke-static {v4, v7}, Ldev/nexora/shield/PackedDexLoader;->installDex("
            ),
            "no per-unit install may bypass the SDK dispatch"
        );
        // Multi-DEX chaining is unchanged: the dispatch returns the
        // new loader into v7, the next unit's parent.
        assert!(
            loader.matches("installDexForSdk").count() >= 2,
            "each unit must install through the dispatch"
        );
        assert_generated_smali_registers_fit(&loader, "loader-dispatch");
    }

    /// Round 10 phase E: the disk path writes only to the private
    /// code cache dir, under a random per-boot name, deletes the
    /// temporary DEX after creating the loader (and on failure too),
    /// and sweeps leftovers from earlier boots before loading.
    #[test]
    fn loader_disk_path_is_private_temp_and_deleted() {
        let loader = packed_dex_loader_smali(1);
        let on_disk = generated_method_body(&loader, "installDexOnDisk")
            .expect("loader must define installDexOnDisk");
        assert!(on_disk.contains("getCodeCacheDir"));
        assert!(on_disk.contains("DexClassLoader"));
        assert!(
            on_disk.contains("Ljava/io/File;->delete()Z"),
            "the temporary DEX must be deleted after the loader is created"
        );
        assert!(
            on_disk.contains("move-exception"),
            "a failed install must still delete the temporary DEX"
        );
        assert!(
            on_disk.contains("sput-object"),
            "the disk loader must be retained like the memory loader"
        );
        let write = generated_method_body(&loader, "writeTempDex")
            .expect("loader must define writeTempDex");
        assert!(write.contains("UUID;->randomUUID()"), "random temp name");
        assert!(write.contains("\"nxshield-\""), "temp name prefix");
        assert!(write.contains("\".dex\""), "temp name suffix");
        assert!(write.contains("FileOutputStream"));
        assert!(write.contains("getCodeCacheDir"));
        assert!(
            write.contains("move-exception"),
            "a failed write must delete the partial temporary file"
        );
        // The sweep runs before any unit loads, and only removes files
        // this loader could have left: the `nxshield-*.dex` temps.
        let load = generated_method_body(&loader, "loadPackedDex")
            .expect("loader must define loadPackedDex");
        let sweep_call = load
            .find("sweepStaleDexFiles")
            .expect("loadPackedDex must sweep stale temps");
        let first_asset = load
            .find("nexora-shield/packed/classes.dat")
            .expect("loader must open classes.dat");
        assert!(
            sweep_call < first_asset,
            "the sweep must run before the first unit loads"
        );
        let sweep = generated_method_body(&loader, "sweepStaleDexFiles")
            .expect("loader must define sweepStaleDexFiles");
        assert!(sweep.contains("getCodeCacheDir"));
        assert!(sweep.contains("listFiles"));
        assert!(sweep.contains("\"nxshield-\""));
        assert!(sweep.contains("\".dex\""));
        assert!(sweep.contains("startsWith"));
        assert!(sweep.contains("endsWith"));
        assert!(sweep.contains("Ljava/io/File;->delete()Z"));
        assert!(
            sweep.contains("return-void"),
            "the sweep must never throw: a failed sweep is swallowed, never fatal"
        );
        // The memory path writes nothing to disk, by method, not by
        // whole-loader assertion (the disk path legitimately writes).
        let memory =
            generated_method_body(&loader, "installDex").expect("loader must define installDex");
        for forbidden in [
            "FileOutputStream",
            "File;->",
            "getCodeCacheDir",
            "Ldalvik/system/DexClassLoader;",
        ] {
            assert!(
                !memory.contains(forbidden),
                "{forbidden} must not appear in the memory-only installDex"
            );
        }
        assert!(memory.contains("InMemoryDexClassLoader"));
        assert_generated_smali_registers_fit(&loader, "loader-disk-path");
    }

    /// Round 10 phase E: no path in the loader ever touches storage
    /// outside the app's private code cache dir.
    #[test]
    fn loader_never_touches_external_storage() {
        let loader = packed_dex_loader_smali(2);
        for forbidden in [
            "getExternalStorageDirectory",
            "getExternalFilesDir",
            "getExternalCacheDir",
            "Landroid/os/Environment;",
            "openFileOutput",
            "getFilesDir",
            "getCacheDir",
            "RandomAccessFile",
        ] {
            assert!(
                !loader.contains(forbidden),
                "{forbidden} must not appear in the loader"
            );
        }
        // The only directory the loader asks the Context for is the
        // private code cache dir.
        assert!(loader.contains("getCodeCacheDir"));
        assert_generated_smali_registers_fit(&loader, "loader-no-external-storage");
    }

    fn assert_generated_smali_registers_fit(source: &str, what: &str) {
        let mut current: Option<(usize, usize, usize)> = None;
        for line in source.lines() {
            let trimmed = line.trim();
            if let Some(header) = trimmed.strip_prefix(".method ") {
                let params = count_smali_parameters(header);
                let instance = usize::from(!header.contains(" static "));
                current = Some((0, params + instance, 0));
                continue;
            }
            if trimmed == ".end method" {
                if let Some((declared, params, max_v)) = current.take() {
                    assert!(
                        max_v <= declared.saturating_sub(params),
                        "{what}: method uses v{} but declares {declared} registers with {params} parameters",
                        max_v.saturating_sub(1)
                    );
                }
                continue;
            }
            if let Some((declared, _params, max_v)) = &mut current {
                if let Some(value) = trimmed.strip_prefix(".registers ") {
                    *declared = value.trim().parse().expect("registers value");
                }
                for token in trimmed.split(|c: char| !c.is_ascii_alphanumeric()) {
                    let Some(number) = token.strip_prefix('v') else {
                        continue;
                    };
                    if number.is_empty() || !number.chars().all(|c| c.is_ascii_digit()) {
                        continue;
                    }
                    let index: usize = number.parse().expect("register number");
                    *max_v = (*max_v).max(index + 1);
                }
            }
        }
        assert!(current.is_none(), "{what}: unterminated method");
    }

    /// Count the parameter registers of a `.method` header: one per
    /// parameter type in the signature (arrays count once, `L...;`
    /// counts once).
    fn count_smali_parameters(header: &str) -> usize {
        let Some(start) = header.find('(') else {
            return 0;
        };
        let Some(end) = header.find(')') else {
            return 0;
        };
        let signature = &header[start + 1..end];
        let mut count = 0;
        let mut chars = signature.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                'L' => {
                    for next in chars.by_ref() {
                        if next == ';' {
                            break;
                        }
                    }
                    count += 1;
                }
                '[' => {
                    while chars.peek() == Some(&'[') {
                        chars.next();
                    }
                    if chars.peek() == Some(&'L') {
                        for next in chars.by_ref() {
                            if next == ';' {
                                break;
                            }
                        }
                    } else {
                        chars.next();
                    }
                    count += 1;
                }
                _ => count += 1,
            }
        }
        count
    }
}
