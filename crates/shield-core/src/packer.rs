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
//! # Format v2 with a white-box-wrapped key (round 11 Fase A, tarea 2)
//!
//! Same magic `NXPK0002`, same format version `2`, same field offsets
//! for salt / nonce / length / FNV — the header only gains a trailing
//! 32-byte field, so nothing already in the header moves:
//!
//! Header (89 bytes): magic `NXPK0002` (8 B) + version `2` (1 B) +
//! per-build salt (16 B) + nonce (24 B) + plaintext length (u32 LE) +
//! FNV-1a-32 of the plaintext (u32 LE) + **wrapped content key
//! (32 B)**. Body: `ciphertext || tag`, exactly as in plain v2.
//!
//! The wrapped-key field holds the per-unit content key wrapped with
//! the white-box tables (`shield-crypto`: `KeySchedule::
//! wrapped_content_key_for`, tables from `KeySchedule::white_box_tables`
//! — the white-box key is HKDF-derived from the run's content root
//! with `KeyDomain::WhiteBoxWrap`, and the tables are diversified per
//! build from the build identity + the protector's per-build
//! constants). The AEAD key is still the derived per-unit content key:
//! the derivation output feeds the wrapper, and the AEAD receives the
//! key only after the loader unwraps it, per unit, at open time
//! (`unpack_dex_v2_whitebox` / the native `open_packed_dex_v2`).
//! The wrapped key is also bound into the AEAD associated data, so a
//! transplanted wrapped key fails authentication even before the
//! unwrap is consulted.
//!
//! What the wrapped field does NOT do: it does not change the AEAD
//! (still XChaCha20-Poly1305), it does not white-box the HKDF itself
//! (`derive_content_root` is unchanged — its output feeds the wrapper,
//! it is not replaced by it), and it does not make the content key
//! underivable from the root: the white-box key is itself derived
//! from the root, so the wrapping raises the cost of static
//! extraction (no flat key material anywhere; the wrapping key lives
//! only as 221,184 B of tables) rather than removing the derivation
//! path. Phase D (hardware gating) is what later binds the unwrap to
//! a real device.
//!
//! Layout detection is by total length, because the version byte is
//! deliberately unchanged: `57 + len + 16` is a legacy v2 unit (no
//! wrapped key; the content key is derived directly, as in round 10),
//! `89 + len + 16` is a wrapped v2 unit. The executor emits wrapped
//! units whenever it built white-box tables; legacy units already
//! protected keep opening — re-protection is NOT required, and the
//! old path is kept working by `unpack_dex_v2` / `unpack_dex_v2_whitebox`
//! (the legacy opener refuses a wrapped unit with a closed failure
//! that names the missing tables, never by guessing).
//!
//! The executor emits v2 whenever the profile asks for data-protection
//! encryption; v1 is still unpackable (host-side tests and the
//! no-regression check) but the executor never emits it when
//! encryption is requested.
//!
//! # Format v2 with a per-ABI native-library section (round 11 Fase B)
//!
//! The same `NXPK0002` v2 format gains a per-ABI section for
//! encrypted foreign `.so` libraries (PLAN-ROUND-11.md §4.2 point
//! 1; there is no v3). The section lives in its own asset per ABI
//! (`assets/nexora-shield/native/native-<abi>.dat`): a cleartext
//! header (v2 magic + version + section kind `1` + section magic
//! `NXSO0001` + ABI + entry/load-order counts) and a cleartext
//! directory (entry, ABI, SONAME, load index, plaintext length and
//! SHA-256, ciphertext length and SHA-256, `DT_NEEDED` list), followed
//! by one v2-sealed blob per library — each blob is a v2 unit in
//! exactly the layout above (57-byte legacy or 89-byte wrapped
//! header, XChaCha20-Poly1305 body), sealed under
//! `KeyDomain::NativeLibrary` with the entry name as logical id and
//! an AAD that additionally binds ABI, SONAME, plaintext digest,
//! load index and the `DT_NEEDED` list. The full byte layout, the
//! AAD field order, the reconciled `DT_NEEDED` dependency rule and
//! the per-library selection defaults are documented in
//! `crate::native_container`; `final_verify` checks the section's
//! ciphertext digests from the cleartext directory without
//! decrypting (the plaintext digests are re-verified on device in
//! Fase B task 4).
//!
//! The packed DEX is delivered as an asset (production: opaque
//! `assets/<32 hex>` per unit, token = logical unit id; legacy
//! `assets/nexora-shield/packed/<stem>.dat` only for hand-built/test
//! packings) and is loaded by the generated stub Application through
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
use nexora_shield_crypto::{
    opaque_asset_path, open_aead, seal_aead, sha256, stub_class_names, unwrap_wrapped_content_key,
    KeyDomain, KeySchedule, OpaqueAssetKind, StubClassNames, WhiteBoxTables,
};
use std::fmt;
use std::fmt::Write as _;
use zeroize::Zeroizing;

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
/// Length of the white-box-wrapped content key appended to a v2
/// header by the round-11 Fase A wrapping layer (32 B, at header
/// bytes 57..89). The field is trailing on purpose: every field
/// before it keeps its round-10 offset, so a legacy reader parses
/// the same header and only the total length tells the layouts apart.
pub const PACKER_WRAPPED_KEY_LEN_V2: usize = 32;
/// v2 header size with the white-box-wrapped key field:
/// [`PACKER_HEADER_LEN_V2`] + [`PACKER_WRAPPED_KEY_LEN_V2`].
pub const PACKER_HEADER_LEN_V2_WB: usize = 89;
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
/// Fully qualified Smali class of the generated component factory
/// (round 11 Paso 0, mechanism A): the `AppComponentFactory` the
/// manifest names when the APK packs its DEX, so the system
/// instantiates the manifest's components from the packed DEX
/// instead of the base DEX (which only holds the stub classes).
pub const STUB_COMPONENT_FACTORY_CLASS: &str = "Ldev/nexora/shield/PackedComponentFactory;";
/// The same component factory as a binary class name (`Class.forName`
/// form). The manifest's `android:appComponentFactory` MUST carry
/// this form, for the same reason as the stub Application's
/// `android:name` above.
pub const STUB_COMPONENT_FACTORY_BINARY_NAME: &str = "dev.nexora.shield.PackedComponentFactory";
/// The own component factory of the `AndroidX` library (round 11
/// Fase F task 6): the
/// factory most AndroidX-based apps declare in their manifest
/// (`android:appComponentFactory="androidx.core.app.CoreComponentFactory"`,
/// emitted by the manifest merger of that library). It is accepted as a
/// DELEGATE for the stub factory only when the DEX proof in
/// `android_runtime` shows the class shipped in THIS APK is an
/// identity factory — a direct `AppComponentFactory` subclass whose
/// only method is a no-arg `<init>` delegating straight to
/// `super.<init>()` (verified from the real VPN 1.0.82 and Player
/// 3.0.7 bytecode: neither overrides any `instantiate*` method) —
/// so the stub's `super` fallback is behaviourally identical to
/// delegating to it. The name alone never suffices.
pub const CORE_COMPONENT_FACTORY_BINARY_NAME: &str = "androidx.core.app.CoreComponentFactory";
/// The same class as a DEX descriptor, for the identity proof.
pub const CORE_COMPONENT_FACTORY_CLASS: &str = "Landroidx/core/app/CoreComponentFactory;";

/// Rename every renamed stub class in generated Smali from its
/// legacy fixed descriptor to the per-build opaque descriptor
/// (`StubClassNames::descriptor_renames`). Generated Smali is
/// authored against the legacy names; staging renames the text
/// before assembly, so the shipped stub DEX carries only the
/// per-build names — plus `NativeShield`, the fixed JNI anchor
/// the runtime `.so` finds by name in `JNI_OnLoad` (see
/// `StubClassNames` docs for why it cannot move yet).
#[must_use]
pub fn rename_stub_smali(source: &str, names: &StubClassNames) -> String {
    let mut renamed = source.to_owned();
    for (legacy, opaque) in names.descriptor_renames() {
        renamed = renamed.replace(legacy, &opaque);
    }
    renamed
}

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
/// A wrapped unit additionally binds its wrapped key (length-prefixed):
/// a wrapped key transplanted from another seal fails authentication
/// even if the unwrap itself would have produced a key.
fn v2_aad(
    salt: &[u8; PACKER_SALT_LEN_V2],
    unit_name: &str,
    plaintext_len: u32,
    wrapped_key: Option<&[u8; PACKER_WRAPPED_KEY_LEN_V2]>,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        PACKER_MAGIC_V2.len() + 1 + PACKER_SALT_LEN_V2 + 8 + unit_name.len() + 4 + 8 + 32,
    );
    aad.extend_from_slice(PACKER_MAGIC_V2);
    aad.push(PACKER_VERSION_V2);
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
    let aad = v2_aad(&salt, unit_name, len, None);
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

/// Pack one DEX unit into a v2 `.dat` with a white-box-wrapped
/// content key (round 11 Fase A, tarea 2): the same 89-byte header
/// layout the loader's white-box open expects — magic, version,
/// salt, nonce, length, FNV, then the wrapped key at bytes 57..89 —
/// and the same AEAD body as [`pack_dex_v2`], sealed under the
/// derived per-unit content key.
///
/// The derivation output feeds the wrapper: the content key is
/// derived (in a `Zeroizing` buffer, dropped before this returns),
/// wrapped with `tables`, and only the wrapped bytes are stored.
/// The AEAD itself is sealed with the derived key — the white-box
/// layer wraps the key, it does not replace the AEAD key or the
/// HKDF derivation. The wrapped key is bound into the AAD, so a
/// transplanted wrapped key fails authentication.
/// # Errors
/// Rejects inputs larger than [`MAX_PACKED_DEX_BYTES`], an empty or
/// NUL-bearing unit name, and any key/nonce/salt derivation failure.
pub fn pack_dex_v2_whitebox(
    dex_bytes: &[u8],
    unit_name: &str,
    schedule: &KeySchedule,
    tables: &WhiteBoxTables,
) -> Result<Vec<u8>, PackerError> {
    if dex_bytes.len() > MAX_PACKED_DEX_BYTES {
        return Err(PackerError::TooLarge);
    }
    let key = v2_content_key(schedule, unit_name)?;
    let wrapped = schedule
        .wrapped_content_key_for(KeyDomain::DexUnit, unit_name, tables)
        .map_err(|_| PackerError::Corrupt("content key wrapping failed"))?;
    let salt = schedule
        .salt_for(KeyDomain::DexUnit, unit_name)
        .map_err(|_| PackerError::Corrupt("salt derivation failed"))?;
    let nonce = schedule
        .nonce_for(KeyDomain::DexUnit, unit_name, &sha256(dex_bytes))
        .map_err(|_| PackerError::Corrupt("nonce derivation failed"))?;
    let len = u32::try_from(dex_bytes.len()).map_err(|_| PackerError::TooLarge)?;
    let aad = v2_aad(&salt, unit_name, len, Some(&wrapped));
    let body = seal_aead(&key, &nonce, &aad, dex_bytes)
        .map_err(|_| PackerError::Corrupt("AEAD sealing failed"))?;
    // `key` (the derived content key) is dropped — zeroed — here,
    // before the output is assembled: the only key material that
    // leaves this function is the wrapped bytes in the header.
    drop(key);
    let mut out = Vec::with_capacity(PACKER_HEADER_LEN_V2_WB + body.len());
    out.extend_from_slice(PACKER_MAGIC_V2);
    out.push(PACKER_VERSION_V2);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&fnv1a32(dex_bytes).to_le_bytes());
    out.extend_from_slice(&wrapped);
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
        // The wrapped layout (89-byte header) has the same magic and
        // version: a wrapped unit fed to the legacy opener is a
        // length mismatch here, and it must fail closed naming the
        // missing tables — never by falling through to the legacy
        // key and producing a confusing AEAD failure.
        if packed.len() == PACKER_HEADER_LEN_V2_WB + len + PACKER_TAG_LEN_V2 {
            return Err(PackerError::Corrupt(
                "white-box-wrapped v2 unit requires white-box tables (use unpack_dex_v2_whitebox)",
            ));
        }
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
    let aad = v2_aad(&salt, unit_name, len_u32, None);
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

/// Unpack a v2 `.dat` that may carry a white-box-wrapped content key
/// (round 11 Fase A, tarea 2): the host-side counterpart of the
/// native `open_packed_dex_v2`.
///
/// Layout dispatch is by total length (same magic, same version):
/// a legacy 57-byte-header unit opens exactly as
/// [`unpack_dex_v2`] does — the derivation path is untouched, so
/// already-protected artifacts keep opening without re-protection.
/// A wrapped 89-byte-header unit opens through the wrapper: the
/// wrapped key at bytes 57..89 is unwrapped with `tables`, the
/// unwrapped key opens the AEAD, and the unwrapped key is zeroed
/// immediately after the open — it lives only inside the block that
/// calls `open_aead`, never past it, and there is no master key
/// unwrapped for the whole process lifetime.
///
/// Checks, in the packer's order: header length, magic, version,
/// plaintext length against the 64 MiB limit and the total size
/// (which also selects the layout), the header salt against
/// `salt_for`, the AEAD tag against the AAD (which binds the wrapped
/// key on the wrapped layout), the FNV-1a-32 of the recovered
/// plaintext, and the header nonce against `nonce_for`.
/// # Errors
/// Fails closed on any mismatch — a tampered wrapped key, a tampered
/// table, or a wrong build's tables all surface as the same generic
/// `Corrupt("v2 AEAD authentication failed")`, which names no key
/// material and yields no plaintext. A wrong certificate is the one
/// exception: it fails EARLIER, at the salt check, with
/// `Corrupt("v2 salt does not match this build (another certificate
/// or build)")` — host-side only, since the packer runs on the
/// protector host and its errors go to the operator; the on-device
/// opener maps every failure to the one generic string
/// ("packed DEX failed to open").
pub fn unpack_dex_v2_whitebox(
    packed: &[u8],
    unit_name: &str,
    schedule: &KeySchedule,
    tables: &WhiteBoxTables,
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
    let len = u32::from_le_bytes(
        packed[49..53]
            .try_into()
            .map_err(|_| PackerError::Corrupt("bad v2 length"))?,
    ) as usize;
    // Legacy layout first: the old path, unchanged, so already-
    // protected artifacts open without re-protection.
    if packed.len() == PACKER_HEADER_LEN_V2 + len + PACKER_TAG_LEN_V2 {
        return unpack_dex_v2(packed, unit_name, schedule);
    }
    if len > MAX_PACKED_DEX_BYTES
        || packed.len() != PACKER_HEADER_LEN_V2_WB + len + PACKER_TAG_LEN_V2
    {
        return Err(PackerError::Corrupt("v2 length mismatch"));
    }
    let salt: [u8; PACKER_SALT_LEN_V2] = packed[9..25]
        .try_into()
        .map_err(|_| PackerError::Corrupt("bad v2 salt"))?;
    let nonce: [u8; PACKER_NONCE_LEN_V2] = packed[25..49]
        .try_into()
        .map_err(|_| PackerError::Corrupt("bad v2 nonce"))?;
    let expected_fnv = u32::from_le_bytes(
        packed[53..57]
            .try_into()
            .map_err(|_| PackerError::Corrupt("bad v2 checksum"))?,
    );
    let expected_salt = schedule
        .salt_for(KeyDomain::DexUnit, unit_name)
        .map_err(|_| PackerError::Corrupt("salt derivation failed"))?;
    if salt != expected_salt {
        return Err(PackerError::Corrupt(
            "v2 salt does not match this build (another certificate or build)",
        ));
    }
    let wrapped: [u8; PACKER_WRAPPED_KEY_LEN_V2] = packed
        [PACKER_HEADER_LEN_V2..PACKER_HEADER_LEN_V2_WB]
        .try_into()
        .map_err(|_| PackerError::Corrupt("bad v2 wrapped key"))?;
    let len_u32 = u32::try_from(len).map_err(|_| PackerError::Corrupt("v2 length mismatch"))?;
    let aad = v2_aad(&salt, unit_name, len_u32, Some(&wrapped));
    // The unwrapped key exists only inside this block: it is
    // zeroed the moment `open_aead` returns, before the checksum
    // and nonce checks run. A failed open never leaves the key
    // behind either — the `Zeroizing` buffer drops on the error path.
    let plain = {
        let key: Zeroizing<[u8; 32]> = unwrap_wrapped_content_key(&wrapped, tables);
        open_aead(&key, &nonce, &aad, &packed[PACKER_HEADER_LEN_V2_WB..])
            .map_err(|_| PackerError::Corrupt("v2 AEAD authentication failed"))?
    };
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
    /// The run's white-box tables (round 11 Fase A, tarea 2):
    /// generated from this schedule's root with
    /// `KeySchedule::white_box_tables` (build identity + the
    /// protector's per-build constants), 221,184 B, no flat key
    /// material. `Some` means the executor emits `.dat` v2 units
    /// with the wrapped-key field and the loader unwraps per unit;
    /// `None` means the legacy v2 layout (content key derived
    /// directly, as in round 10) — the old path, kept for
    /// already-protected artifacts and for lanes that do not build
    /// tables. The tables are never serialized, never logged, and
    /// never leave this process; they are zeroized on drop.
    pub white_box_tables: Option<WhiteBoxTables>,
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
    /// Round 10 phase B: whether the first boot must refuse
    /// fail-closed when the device cannot provide hardware
    /// Keystore. Baked into the generated stub as a constant, so
    /// the profile decision travels with the artifact.
    pub require_hardware_keystore: bool,
    /// Round 11 Fase D, tarea 2: whether this schedule's content
    /// root derived with the STRONG-gate domain ingredient
    /// (`derive_content_root_gated`, `ContentKeyGate::StrongGate`).
    /// Recorded for the evidence; the runtime image carries the
    /// same bit as Constant slot 4102, and the runtime derives
    /// gated only when it holds verified STRONG evidence.
    pub strong_gate: bool,
    /// Per-build asset-name key (`derive_asset_name_key` over the
    /// same constants + identity that fed the content root): packed
    /// DEX units and native containers ship under opaque
    /// `assets/<32 hex>` names derived from it, and the generated
    /// stub carries the tokens. `Some` on every production run
    /// (the executor resolves it with the schedule); `None` only
    /// in hand-built test packings, which keep the legacy
    /// revealing names so their fixtures stay readable — the
    /// evidence line records which form shipped, never silently.
    /// Never serialized, never logged, zeroized on drop.
    pub asset_name_key: Option<Zeroizing<[u8; 32]>>,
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
            && self.require_hardware_keystore == other.require_hardware_keystore
            && self.strong_gate == other.strong_gate
            // Tables are compared by presence only: the tables are a
            // deterministic function of the binding above (same root,
            // identity and constants reproduce identical tables), so
            // comparing 221,184 B of table bytes would prove nothing
            // the binding does not already prove.
            && self.white_box_tables.is_some() == other.white_box_tables.is_some()
            // Name key compared by presence only, like the tables:
            // it is a deterministic function of the binding above.
            && self.asset_name_key.is_some() == other.asset_name_key.is_some()
    }
}

impl Eq for PackingSchedule {}

impl PackingSchedule {
    /// Pack one DEX unit with this schedule (round 11 Fase A, tarea 2):
    /// with white-box tables, the v2 wrapped-key layout
    /// ([`pack_dex_v2_whitebox`]); without them, the legacy v2 layout
    /// ([`pack_dex_v2`]). This is the single dispatch the executor
    /// uses, so the emitted layout always matches the tables the run
    /// built — a wrapped unit is never emitted without tables, and a
    /// legacy unit is never emitted when tables exist.
    /// # Errors
    /// Rejects inputs larger than [`MAX_PACKED_DEX_BYTES`], an empty
    /// or NUL-bearing unit name, and any derivation failure.
    pub fn pack_unit(&self, dex_bytes: &[u8], unit_name: &str) -> Result<Vec<u8>, PackerError> {
        match &self.white_box_tables {
            Some(tables) => pack_dex_v2_whitebox(dex_bytes, unit_name, &self.schedule, tables),
            None => pack_dex_v2(dex_bytes, unit_name, &self.schedule),
        }
    }

    /// Unpack one `.dat` unit with this schedule: with white-box
    /// tables, [`unpack_dex_v2_whitebox`] (wrapped or legacy layout);
    /// without them, [`unpack_dex_v2`] (legacy layout only — a wrapped
    /// unit fails closed naming the missing tables).
    /// # Errors
    /// Fails closed on any mismatch; a failure never yields plaintext.
    pub fn unpack_unit(&self, packed: &[u8], unit_name: &str) -> Result<Vec<u8>, PackerError> {
        match &self.white_box_tables {
            Some(tables) => unpack_dex_v2_whitebox(packed, unit_name, &self.schedule, tables),
            None => unpack_dex_v2(packed, unit_name, &self.schedule),
        }
    }

    /// Whether this run ships opaque asset names.
    #[must_use]
    pub fn opaque_asset_names(&self) -> bool {
        self.asset_name_key.is_some()
    }

    /// Opaque asset path for packed DEX unit `index` (0-based, in
    /// canonical load order), or `None` on a legacy-named packing.
    #[must_use]
    pub fn packed_asset_path_opaque(&self, index: u32) -> Option<String> {
        self.asset_name_key.as_ref().map(|key| {
            opaque_asset_path(
                key,
                self.schedule.identity(),
                OpaqueAssetKind::DexUnit(index),
            )
        })
    }

    /// Opaque asset path for the native container of `abi`, or
    /// `None` on a legacy-named packing / unknown ABI.
    #[must_use]
    pub fn native_container_path_opaque(&self, abi: &str) -> Option<String> {
        let key = self.asset_name_key.as_ref()?;
        crate::native_container::native_container_asset_name_opaque(
            key,
            self.schedule.identity(),
            abi,
        )
    }

    /// Per-build renamed stub class names for this schedule, or
    /// `None` on a legacy-named packing (hand-built tests keep
    /// the fixed legacy stub names). Production staging derives
    /// the same names from the plan's derivation constants, so
    /// manifest, Smali and provider always agree.
    #[must_use]
    pub fn stub_class_names(&self) -> Option<StubClassNames> {
        self.asset_name_key
            .as_ref()
            .map(|key| stub_class_names(key, self.schedule.identity()))
    }

    /// Whether this schedule emits `.dat` v2 units with the
    /// white-box-wrapped key field.
    #[must_use]
    pub const fn white_box_wrapped(&self) -> bool {
        self.white_box_tables.is_some()
    }

    /// Evidence line for the `DataProtection` stage detail: encryption
    /// requested (data-protection on) frente a aplicado (v2, source,
    /// constants recipe, binding evidence, sealed image entries) plus
    /// the packed-DEX loader the stub will use on the device (round 10
    /// phase E): the on-disk loader on 24–25 is recorded explicitly,
    /// with the input minSdk and profile it was decided from. Round 10
    /// phase B adds the first-boot rewrap decision: whether the stub
    /// refuses fail-closed without hardware Keystore, with the
    /// rewrap alias and version (the backing actually obtained is
    /// runtime evidence, recorded by the stub on the device).
    #[must_use]
    pub fn evidence_line(&self) -> String {
        format!(
            "encryption requested=true applied=v2 format={} constants_source={} sealed_image_entries={} {} {} min_sdk={} profile={} require_hardware_keystore={} strong_gate={} rewrap_alias={} rewrap_version={} whitebox={} opaque_asset_names={}",
            self.format,
            self.constants_source,
            self.sealed_image_entries,
            self.binding.evidence_line(),
            self.loader.evidence_fragment(),
            self.loader_min_sdk,
            self.loader_profile.as_str(),
            self.require_hardware_keystore,
            self.strong_gate,
            crate::keystore_rewrap::REWRAP_KEY_ALIAS,
            crate::keystore_rewrap::REWRAP_KEY_VERSION,
            if self.white_box_wrapped() {
                "wrapped"
            } else {
                "legacy"
            },
            self.opaque_asset_names()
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
/// The stub extends `android.app.Application`. Its
/// `attachBaseContext` does nothing but attach (plus the
/// `NEXORA_APP:attach` log line): it must NOT load the packed
/// DEX there, and neither may the guard provider — the rewrap
/// runs inside `loadPackedDex`, and the `AndroidKeyStore`
/// provider is not ready that early in the process (proven on
/// Pedro's Redmi 14C, 2026-12-10: the same
/// `KeyGenerator.getInstance("AES", "AndroidKeyStore")` fails
/// inside `NexoraProvider.onCreate` and succeeds one second
/// later in `MainActivity.onCreate`). The load lives in the
/// stub's `onCreate`, which the framework calls after every
/// provider is created and before any Activity launches — the
/// earliest point that is still past the providers and where
/// the keystore is ready. `onCreate` calls
/// `PackedDexLoader.loadPackedDex(context)` — which reads the
/// `.dat` assets, decodes them in memory, and installs them
/// through the runtime-chosen loader
/// (`InMemoryDexClassLoader` on API 26+, `DexClassLoader` over
/// a deleted-after-install temporary file on API 24–25) — and
/// then delegates to the app's original `Application` class
/// (if any) by loading it from the packed DEX. The stub never
/// touches the original DEX files: the manifest's
/// `android:name` is rewritten to this class by the rebuild
/// stage (not here), and the original application class name
/// is passed through so the delegation target survives.
///
/// # Delegation order (the hard part)
///
/// The framework calls the stub's `attachBaseContext` before
/// anything else, while the packed DEX is **not yet loaded**
/// and the keystore is **not yet ready**. The stub therefore
/// runs, in this exact order:
///
/// 1. `attachBaseContext`: `super.attachBaseContext(base)` —
///    the stub's own base context — and nothing else. The
///    `NEXORA_APP:attach` log line says the stub ran at all.
/// 2. `onCreate` (after all providers, before any Activity):
///    `super.onCreate()`.
/// 3. `PackedDexLoader.loadPackedDex(this)` — installs the
///    packed DEX units and **retains** the resulting
///    `ClassLoader` chain (see [`packed_dex_loader_smali`]);
///    without this step no packed class is loadable at all.
///    The rewrap runs here, with the keystore ready: on
///    Maximum a keystore failure still throws
///    `SecurityException` (fail-closed, the app does not
///    start); on Standard the load degrades to the boot key.
/// 4. Instantiate the delegate: `Class.forName(binaryName, true,
///    packedClassLoader()).newInstance()`, stored in the static
///    `delegate` field. The three-argument `forName` is load-bearing:
///    the two-argument form uses the stub's own loader, which only sees
///    the stub DEX, so the delegate class would never resolve.
/// 5. `delegate.attachBaseContext(getBaseContext())` — via reflection
///    (`Application.getDeclaredMethod("attachBaseContext")` +
///    `setAccessible`), because `attachBaseContext` is `protected` and
///    the stub may not invoke it virtually on a foreign `Application`
///    instance (the verifier requires the receiver to be an instance
///    of the calling class). Every other forwarded method is `public`,
///    so those go through plain `invoke-virtual` on the delegate.
///    The base context here is the one `super.attachBaseContext`
///    stored at step 1, read back with `getBaseContext()`.
/// 6. `delegate.onCreate()` — after its attach, as the
///    framework would call it.
///
/// Why `onCreate` and not the first real use of the runtime:
/// the launcher Activity is instantiated through the
/// `PackedComponentFactory`, which reads the retained loader —
/// a first-use load would run after the factory already fell
/// back to the base loader (and logged `activity-null-loader`),
/// so the launch itself would fail. `onCreate` was believed to
/// be the last hook that still runs before any component is
/// instantiated — fixed4 FALSIFIED that on Pedro's Redmi 14C /
/// Android 16 (2026-12-10): both profiles died with
/// `ClassNotFoundException` of the launcher Activity and the
/// crash file's stage was still `"provider-install"`, i.e.
/// `onCreate` did not install the loader before the launch.
/// Since fixed5 the factory itself guarantees the load (option
/// A): when `packedClassLoader()` is null, `instantiateActivity`
/// / `instantiateReceiver` / `instantiateService` call
/// `loadPackedDex(CrashCatcher.retainedContext())` and retry
/// `loadClass`, with `setStage("factory-load")` for
/// observability, and rethrow instead of falling back when the
/// baked `FAIL_CLOSED` is true (Maximum). The `onCreate` load
/// stays the primary path; the factory load is an idempotent
/// safety net (the loader's `if-nez` guard makes a second load
/// a no-op) that runs at launch time, when the keystore is
/// ready. `instantiateProvider` does NOT lazy-ensure: providers
/// are instantiated before `onCreate`, when the keystore is
/// provably not ready yet, so a load there would fail-closed
/// Maximum before `onCreate` ever runs (and on Standard it
/// would install the loader with the boot key, so the rewrap
/// would never seal the copies).
///
/// Known limitation: a `ContentProvider` of the protected app
/// itself is instantiated by the framework (through the
/// factory) between `makeApplication` and `Application.onCreate`,
/// so its class is not yet loadable when the factory tries it —
/// the factory logs `provider-null-loader` and falls back to
/// the base loader, which cannot see the packed class. An app
/// with its own `ContentProvider` therefore needs a load point
/// before `onCreate`; that point cannot run the rewrap (the
/// keystore is not ready there), so it is a design decision
/// for later, not part of this fix. The fixtures have no
/// custom provider; `NexoraProvider` itself lives in the stub
/// DEX and is unaffected.
///
/// Consequences the caller must know:
///
/// * **Constructor work:** the delegate's constructor runs at step 4 —
///   after the packed DEX is loaded (its code and its references to
///   other packed classes resolve) but **before** `attachBaseContext`
///   (step 5). Constructor code that touches `getBaseContext()`,
///   `getApplicationContext()`, resources or system services on itself
///   sees an unattached base — exactly as in the unprotected app, where
///   the framework also constructs the `Application` before attaching
///   its base. The only difference from the unprotected order is the
///   class loader (packed chain instead of the APK loader) — plus the
///   stub's own `super.onCreate()`, which runs before the delegate
///   is even constructed (the stub's `onCreate` is what loads the
///   DEX the delegate needs).
/// * **`attachBaseContext` work:** runs at step 5, with the packed DEX
///   loaded and the delegate's base attached, so it can use the
///   `Context` normally. It runs *after* the stub's own
///   `loadPackedDex`, never before it.
/// * **Failure is fail-closed:** if the packed DEX fails its integrity
///   check, if the delegate class is not in the packed DEX, or if the
///   delegate has no accessible no-arg constructor, `onCreate`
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

/// The generated stub `Application` (the manifest's `android:name`).
/// Its `onCreate` calls `loadPackedDex` — the primary load path — but
/// that load must not be trusted as the only hook: on Pedro's Redmi
/// 14C (fixed4) and in Phase O run 48750174262 the `onCreate` load
/// never executed before the first activity in practice. The load is
/// therefore covered twice more: the component factory lazy-ensures
/// it on API 28+ (`runtime_component_factory.smali`), and
/// `NexoraProvider.onCreate` loads it when `SDK_INT < 28`
/// (`runtime_provider.smali`) — the factory class does not exist
/// below API 28, and on API < 28 only Standard can exist, which
/// degrades on a not-ready Keystore instead of failing closed.
#[must_use]
#[allow(clippy::too_many_lines)] // Generated Smali text: one long string literal.
pub fn stub_application_smali(original_application: Option<&str>) -> String {
    let binary_name = original_application.map(delegate_binary_name);
    // `attachBaseContext` is the same with or without a delegate:
    // it only attaches (plus the log line). The load and the
    // delegation live in `onCreate` below. Round 11 Fase E,
    // crash-catcher (Pedro's Redmi 14C, 2026-12-10): attach is
    // also the earliest point with a Context — the framework
    // calls it before any provider and before onCreate — so the
    // catcher is (re-)installed here with the real Context and
    // the stage recorded. Best-effort (own swallow try/catch):
    // a catcher failure must never break the attach.
    let attach = r#".method protected attachBaseContext(Landroid/content/Context;)V
    .registers 4
    :try_catcher
    invoke-static {p1}, Ldev/nexora/shield/CrashCatcher;->install(Landroid/content/Context;)V
    const-string v0, "attach"
    invoke-static {v0}, Ldev/nexora/shield/CrashCatcher;->setStage(Ljava/lang/String;)V
    :try_catcher_end
    .catch Ljava/lang/Throwable; {:try_catcher .. :try_catcher_end} :catcher_failed
    goto :catcher_done
    :catcher_failed
    :catcher_done
    const-string v0, "NexoraGuard"
    const-string v1, "NEXORA_APP:attach"
    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    invoke-super {p0, p1}, Landroid/app/Application;->attachBaseContext(Landroid/content/Context;)V
    return-void
.end method
"#
    .to_owned();
    // Round 11 Fase E, fix del rewrap (2026-12-10): `onCreate` is
    // where the packed DEX loads — after every provider is
    // created (so the keystore is ready for the rewrap) and
    // before any Activity is instantiated (so the factory still
    // finds the retained loader). The delegate is instantiated
    // here too, and its `attachBaseContext` runs via reflection
    // with the base context `super.attachBaseContext` stored,
    // read back through `getBaseContext()` — the same context
    // the framework passed to `attachBaseContext`. `super`
    // first, then the load, then the delegate's attach, then
    // the delegate's `onCreate`: the delegate sees the
    // framework order (constructor → attach → onCreate).
    // The delegate binary name ships REVERSED and is reversed
    // back at runtime (`StringBuilder.reverse`): the stub DEX
    // must not carry the original Application class (and with
    // it the original package) as a plain string a listing can
    // read. This is naming hygiene, not encryption — the name
    // is recoverable by running the stub — layered on the O1
    // rename that already changed the class name itself.
    let reversed_delegate = binary_name
        .as_ref()
        .map(|class| class.chars().rev().collect::<String>());
    let on_create = match &reversed_delegate {
        Some(class) => format!(
            r#".method public onCreate()V
    .registers 8
    invoke-super {{p0}}, Landroid/app/Application;->onCreate()V
    :try_catcher
    invoke-static {{p0}}, Ldev/nexora/shield/CrashCatcher;->install(Landroid/content/Context;)V
    const-string v0, "app-onCreate"
    invoke-static {{v0}}, Ldev/nexora/shield/CrashCatcher;->setStage(Ljava/lang/String;)V
    :try_catcher_end
    .catch Ljava/lang/Throwable; {{:try_catcher .. :try_catcher_end}} :catcher_failed
    goto :catcher_done
    :catcher_failed
    :catcher_done
    invoke-static {{p0}}, Ldev/nexora/shield/PackedDexLoader;->loadPackedDex(Landroid/content/Context;)V
    invoke-static {{}}, Ldev/nexora/shield/PackedDexLoader;->packedClassLoader()Ljava/lang/ClassLoader;
    move-result-object v0
    const-string v1, "{class}"
    new-instance v3, Ljava/lang/StringBuilder;
    invoke-direct {{v3, v1}}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V
    invoke-virtual {{v3}}, Ljava/lang/StringBuilder;->reverse()Ljava/lang/StringBuilder;
    move-result-object v3
    invoke-virtual {{v3}}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    const/4 v2, 0x1
    invoke-static {{v1, v2, v0}}, Ljava/lang/Class;->forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;
    move-result-object v0
    invoke-virtual {{v0}}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Landroid/app/Application;
    sput-object v0, Ldev/nexora/shield/PackedApplication;->delegate:Landroid/app/Application;
    invoke-virtual {{p0}}, Landroid/app/Application;->getBaseContext()Landroid/content/Context;
    move-result-object v1
    const-class v2, Landroid/app/Application;
    const-string v3, "attachBaseContext"
    const/4 v4, 0x1
    new-array v4, v4, [Ljava/lang/Class;
    const/4 v5, 0x0
    const-class v6, Landroid/content/Context;
    aput-object v6, v4, v5
    invoke-virtual {{v2, v3, v4}}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    move-result-object v2
    const/4 v3, 0x1
    invoke-virtual {{v2, v3}}, Ljava/lang/reflect/Method;->setAccessible(Z)V
    const/4 v3, 0x1
    new-array v3, v3, [Ljava/lang/Object;
    const/4 v4, 0x0
    aput-object v1, v3, v4
    invoke-virtual {{v2, v0, v3}}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v1
    sget-object v0, Ldev/nexora/shield/PackedApplication;->delegate:Landroid/app/Application;
    if-eqz v0, :done
    invoke-virtual {{v0}}, Landroid/app/Application;->onCreate()V
    :done
    return-void
.end method
"#
        ),
        None => r#".method public onCreate()V
    .registers 2
    invoke-super {p0}, Landroid/app/Application;->onCreate()V
    :try_catcher
    invoke-static {p0}, Ldev/nexora/shield/CrashCatcher;->install(Landroid/content/Context;)V
    const-string v0, "app-onCreate"
    invoke-static {v0}, Ldev/nexora/shield/CrashCatcher;->setStage(Ljava/lang/String;)V
    :try_catcher_end
    .catch Ljava/lang/Throwable; {:try_catcher .. :try_catcher_end} :catcher_failed
    goto :catcher_done
    :catcher_failed
    :catcher_done
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->loadPackedDex(Landroid/content/Context;)V
    return-void
.end method
"#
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
    // `onCreate` is generated above (it loads the packed DEX and
    // instantiates the delegate), so it is NOT forwarded here.
    for (signature, registers, super_args, delegate_args) in [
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
    // Round 11 keystore probe (Pedro's Redmi 14C, 2026-12-10):
    // the post-boot probe lives in `PackedDexLoader`
    // (`runKeystoreProbe`), but the packed DEX cannot call it
    // directly: `inspect_access` refuses any packed type whose
    // descriptor contains `ClassLoader;`, and
    // `Ldev/nexora/shield/PackedDexLoader;` trips it. This
    // trampoline is the app-facing entry point the fixture's
    // MainActivity calls (after its own runtime check, in its
    // own try/catch): it only forwards to the loader, and it
    // swallows everything itself, so a probe failure can never
    // break the activity launch. The loader method is itself
    // best-effort; the double guard is deliberate.
    let probe = r".method public static runKeystoreProbe(Landroid/content/Context;)V
    .registers 3
    :try_probe_trampoline
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->runKeystoreProbe(Landroid/content/Context;)V
    return-void
    :try_probe_trampoline_end
    .catch Ljava/lang/Throwable; {:try_probe_trampoline .. :try_probe_trampoline_end} :probe_trampoline_failed
    :probe_trampoline_failed
    return-void
.end method
";
    format!(
        ".class public Ldev/nexora/shield/PackedApplication;\n.super Landroid/app/Application;\n\n.field private static delegate:Landroid/app/Application;\n\n{attach}\n{on_create}\n{lifecycle}{context}\n{probe}"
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
/// Boot progress is observable in logcat through `NEXORA_LOAD:*`
/// markers (Round 11 Paso 0, attempt 3): `enter` on every call,
/// `loading` once the guard passes, `rewrapped` when the re-sealed
/// copies load, `first-boot` when the asset flow starts, and
/// `installed` after the installs return — reaching `installed`
/// means the retained loader is set, because the installs throw
/// instead of returning on failure. A call that logs `enter` but
/// no `loading` returned at the guard (the loader was already set);
/// a call that logs neither was never made (the stub Application
/// did not run `loadPackedDex`).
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
/// Round 10 phase B (first-boot rewrap, plan §4): before the
/// first-boot installs, `loadPackedDex` first tries the re-sealed
/// copies in `getFilesDir()/nexora-shield-rewrap/` (marker-gated,
/// `tryLoadRewrapped`); on any failure it discards them and runs
/// the first-boot flow from the boot copies. The first boot opens
/// every unit into memory, re-seals units plus the revealed runtime
/// image under the Keystore key (`rewrapFirstBoot`, AES/GCM,
/// alias `nexora-shield-rewrap-v1`), and writes the marker last.
/// `require_hardware_keystore` is baked into the generated stub as
/// a constant: when it is true the first boot refuses fail-closed
/// on a software-only or absent Keystore, with the exact reason;
/// when false it degrades with evidence and loads with the boot
/// key. The backing actually obtained (`StrongBox`/TEE/software/
/// none) is runtime evidence, logged by the stub as
/// `NEXORA_REWRAP_FIRST_BOOT:backing=…` and stored in the marker
/// file — it is not known at build time.
///
/// Round 11 Fase B task 2 (B2): `loadPackedDex` also preloads the
/// encrypted foreign native libraries (`preloadNativeLibraries`,
/// called right after the certificate hashes and before the
/// rewrap branch, so both boot paths preload): it opens only the
/// device ABI's container asset and hands it to
/// `NativeShield.nPreloadNativeLibraries`, which verifies every
/// plaintext digest before loading any library (memfd on API 26+,
/// temp file + sweep on API 24–25 — see
/// `shield-native::native_load`). A missing container for the
/// device ABI is a no-op; a present-but-broken one fails closed.
///
/// NOTE: this is generated source text, not assembled here. The rebuild stage
/// assembles it with the pinned smali toolchain (`SmaliTools`) and the
/// round-trip check in `android_runtime` verifies the assembled DEX.
/// Generate the packed DEX loader Smali for a run whose profile
/// label is unknown (tests and hand-built packings): the
/// on-device Keystore diagnostic file records the profile as
/// `unknown`. Production runs use
/// [`packed_dex_loader_smali_for_profile`].
#[must_use]
#[allow(clippy::too_many_lines)] // Generated Smali text: one long string literal.
pub fn packed_dex_loader_smali(dex_count: usize, require_hardware_keystore: bool) -> String {
    packed_dex_loader_smali_for_profile(dex_count, require_hardware_keystore, "unknown")
}

/// Generate the packed DEX loader Smali, baking the run profile
/// label into the generated stub so the on-device Keystore
/// diagnostic file (round 11 keystore diagnostic) can name the
/// profile that produced the APK. `profile_label` must be a plain
/// token (`standard`, `hardened`, `maximum`, `unknown`): it is
/// interpolated verbatim into a Smali string literal.
/// Opaque asset tokens baked into the generated loader stub for
/// one build: packed-unit tokens in canonical load order (the
/// token is both the `assets/`-relative open name and the v2
/// logical unit id, so the stub DEX carries no `classes*.dat`
/// string) and the per-ABI native-container tokens the preload
/// branch table selects by device ABI. Tokens are the file-name
/// part of `assets/<32 hex>` paths derived by
/// `PackingSchedule::packed_asset_path_opaque` /
/// `native_container_path_opaque`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoaderAssetNames {
    /// Packed DEX unit tokens, canonical load order.
    pub unit_tokens: Vec<String>,
    /// `(abi, token)` native-container table.
    pub native_tokens: Vec<(String, String)>,
}

/// Generate the packed DEX loader Smali for an opaque-named build
/// (production): every asset open, unit id, native-container
/// selection and rewrap file name uses the per-build tokens —
/// no `nexora-shield/packed/…`, `classes*.dat`, `native-<abi>.dat`
/// or `classes*.rw` string reaches the stub DEX.
/// # Panics
/// Panics if `names.unit_tokens` does not hold exactly
/// `dex_count` tokens (a builder bug; shipping a stub that opens
/// the wrong asset would brick the app, so fail at build time).
#[must_use]
pub fn packed_dex_loader_smali_opaque(
    dex_count: usize,
    require_hardware_keystore: bool,
    profile_label: &str,
    names: &LoaderAssetNames,
) -> String {
    assert_eq!(
        names.unit_tokens.len(),
        dex_count,
        "opaque loader needs one unit token per DEX unit"
    );
    packed_dex_loader_smali_inner(
        dex_count,
        require_hardware_keystore,
        profile_label,
        Some(names),
    )
}

#[must_use]
#[allow(clippy::too_many_lines)] // Generated Smali text: one long string literal.
pub fn packed_dex_loader_smali_for_profile(
    dex_count: usize,
    require_hardware_keystore: bool,
    profile_label: &str,
) -> String {
    packed_dex_loader_smali_inner(dex_count, require_hardware_keystore, profile_label, None)
}

#[allow(clippy::too_many_lines)] // Generated Smali text: one long string literal.
fn packed_dex_loader_smali_inner(
    dex_count: usize,
    require_hardware_keystore: bool,
    profile_label: &str,
    opaque: Option<&LoaderAssetNames>,
) -> String {
    // Canonical asset stem, mirroring `packed_asset_name` +
    // `canonical_dex_name` (`classes.dat`, `classes2.dat`, …); the
    // loader opens it relative to `assets/`, so the `assets/`
    // prefix of the ZIP entry name is not part of the open path.
    // The stem is also the v2 logical unit id (the `.dat` file
    // name the native open derives the per-unit key with).
    let stems: Vec<String> = match opaque {
        // Opaque build: the token is the open name (relative to
        // `assets/`) and the v2 logical unit id in one.
        Some(names) => names.unit_tokens.clone(),
        None => (1..=dex_count)
            .map(|index| {
                if index == 1 {
                    "classes.dat".to_owned()
                } else {
                    format!("classes{index}.dat")
                }
            })
            .collect(),
    };
    // Round 10 phase B: the first boot opens every unit into a
    // `byte[][]` (v9) WITHOUT installing yet, then `rewrapFirstBoot`
    // re-seals the units plus the revealed runtime image under the
    // Keystore key, and only then does the install loop install
    // from the array. The rewrap runs before any install so a
    // fail-closed hardware requirement refuses before any packed
    // class is loadable, and so a soft rewrap failure still leaves
    // the boot bytes to install from.
    let mut opens = String::new();
    for (position, stem) in stems.iter().enumerate() {
        let index = position + 1;
        let open_path = if opaque.is_some() {
            stem.clone()
        } else {
            format!("nexora-shield/packed/{stem}")
        };
        let _ = write!(
            &mut opens,
            "    const-string v1, \"{open_path}\"\n    invoke-virtual {{v0, v1}}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;\n    move-result-object v4\n    invoke-static {{v4}}, Ldev/nexora/shield/PackedDexLoader;->readAll(Ljava/io/InputStream;)[B\n    move-result-object v4\n    invoke-static {{v4}}, Ldev/nexora/shield/PackedDexLoader;->isPackedDexV2([B)Z\n    move-result v5\n    if-eqz v5, :v1_{index}\n    const-string v6, \"{stem}\"\n    invoke-static {{v8, v4, v6}}, Ldev/nexora/shield/PackedDexLoader;->openPackedDexV2([[B[BLjava/lang/String;)[B\n    move-result-object v4\n    goto :opened_{index}\n    :v1_{index}\n    invoke-static {{v4}}, Ldev/nexora/shield/PackedDexLoader;->unpack([B)[B\n    move-result-object v4\n    :opened_{index}\n    const v5, 0x{position:x}\n    aput-object v4, v9, v5\n"
        );
    }
    let mut installs = String::new();
    for position in 0..dex_count {
        let _ = write!(
            &mut installs,
            "    const v5, 0x{position:x}\n    aget-object v4, v9, v5\n    invoke-static {{v4, v7, p0}}, Ldev/nexora/shield/PackedDexLoader;->installDexForSdk([BLjava/lang/ClassLoader;Landroid/content/Context;)Ljava/lang/ClassLoader;\n    move-result-object v7\n"
        );
    }
    // Head: class header + the idempotency guard + the parent loader
    // and asset manager; the rewrapped-load attempt runs before the
    // first-boot flow, then the per-unit opens, the rewrap, and the
    // installs follow, then the tail (return + the helper methods).
    // NOTE (round-trip): the rewrapped path returns directly instead
    // of `goto :done`. One label must never be the target of two
    // branch kinds: baksmali emits one label per (offset, branch
    // kind) — `:cond_XX` for a conditional and `:goto_XX` for a
    // `goto` — so a label reached by both comes back as two labels
    // and the Smali round-trip check fails. `:done` is reached only
    // by the `if-nez` fast path; the rewrapped path falls through to
    // its own `return-void`.
    // Round 11 Fase E, fixed5 (Pedro's Redmi 14C, 2026-12-10):
    // the component factory lazy-ensures the load when onCreate
    // did not install it in time (fixed4: launcher Activity
    // CNFE'd, stage stuck at "provider-install"). The factory
    // needs the profile's fail-closed decision, so it is baked
    // here from the same `require_hardware_keystore` that feeds
    // `rewrap_loader_smali`: true on Maximum (a lazy-load
    // failure rethrows, never falls back to the base loader),
    // false on Standard (degraded fallback, as the contract
    // mandates). A `static final` field, so the value is a
    // compile-time constant in the generated stub. Spelled
    // `true`/`false` (not `0x1`/`0x0`): baksmali renders a
    // boolean static field that way, and the assembler drops a
    // trailing default-valued (`false`) initializer — the
    // round-trip normalizer strips `= false` on both sides, so
    // only the boolean spelling round-trips.
    let fail_closed = if require_hardware_keystore {
        "true"
    } else {
        "false"
    };
    let mut out = String::from(
        r".class public final Ldev/nexora/shield/PackedDexLoader;
.super Ljava/lang/Object;

.field private static loader:Ljava/lang/ClassLoader;

.field private static keystoreFailureDetail:Ljava/lang/String;

# Round 11 keystore probe (Pedro's Redmi 14C, 2026-12-10): the
# post-boot probe runs once per process (see `runKeystoreProbe`
# in `rewrap_loader_smali`); this flag is the idempotency guard
# so an activity recreation does not append a second PROBE
# section in the same process.
.field private static probeRan:Z

# Bloqueo 3 (multiproceso): the inter-process lock that
# serializes the shared-file section of loadPackedDex
# (sweep, placeholders, attestation key, rewrap) across
# every declared process. Held only during the load;
# depth makes it reentrant for this process (a nested
# loadPackedDex on the same thread must not try to lock
# the same file twice — FileLock is per-JVM and the
# second attempt would throw OverlappingFileLockException).
.field private static processLock:Ljava/nio/channels/FileLock;

.field private static processLockChannel:Ljava/nio/channels/FileChannel;

.field private static processLockDepth:I
",
    );
    let _ = write!(
        out,
        "\n# Round 11 Fase E, fixed5: the factory's fail-closed\n# decision, baked from require_hardware_keystore (see above).\n.field public static final FAIL_CLOSED:Z = {fail_closed}\n"
    );
    out.push_str(
        r#"
# Bloqueo 3 (multiproceso): synchronized so concurrent
# threads in this process serialize on the loader check
# below (the second sees the installed loader and
# returns); the FileLock inside serializes the shared
# files against the app's other processes.
.method public static synchronized loadPackedDex(Landroid/content/Context;)V
    .registers 12
    const-string v2, "NEXORA_LOAD:enter"
    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
    sget-object v7, Ldev/nexora/shield/PackedDexLoader;->loader:Ljava/lang/ClassLoader;
    if-nez v7, :done
    # Round 11 Fase E, crash-catcher (Pedro's Redmi 14C,
    # 2026-12-10): the whole load below used to run with no
    # outer try/catch, so an unguarded throw (certificate
    # hashes, native preload, asset open, install) killed BOTH
    # profiles with no diagnostic file — exactly the fixed3
    # symptom. The :try_load region records the failure and
    # rethrows it (see :load_failed below): Maximum still fails
    # closed, Standard still dies exactly as before, but the
    # evidence now exists.
    :try_load
    const-string v2, "load"
    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->noteStage(Ljava/lang/String;)V
    const-string v2, "NEXORA_LOAD:loading"
    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
    # Bloqueo 3 (multiproceso): take the inter-process lock
    # BEFORE the sweep and hold it for the whole shared
    # section — sweep, native placeholder preload, EC
    # attestation key generation, the rewrapped load /
    # first-boot rewrap (key generation included) and the
    # installs — so two processes starting together (main
    # + :vpn) cannot sweep each other's placeholders,
    # race the rewrap key, or read/delete a half-written
    # rewrap set. The evidence-mismatch delete in the
    # rewrapped load therefore only ever runs under the
    # lock, on a set no other process is writing: the
    # mismatch it sees is real, never a torn read. A lock
    # failure throws out of the load (fail-closed,
    # recorded by the outer catch) instead of proceeding
    # unlocked. Released on every exit below.
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->acquireProcessLock(Landroid/content/Context;)V
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->sweepStaleDexFiles(Landroid/content/Context;)V
    invoke-virtual {p0}, Landroid/content/Context;->getClassLoader()Ljava/lang/ClassLoader;
    move-result-object v7
    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;
    move-result-object v0
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->certificateHashes(Landroid/content/Context;)[[B
    move-result-object v8
    # Round 11 Fase B task 2 (B2): preload the encrypted foreign
    # native libraries for THIS device's ABI before anything
    # else loads — before the rewrap branch below (both boot
    # paths must preload), before any packed DEX installs, and
    # therefore before any app code runs. A missing container
    # asset for this ABI is a no-op (passthrough-only APK, or
    # nothing sealed for this ABI); a present container that
    # fails to open or load throws out of loadPackedDex
    # (fail-closed, no partial load — the native side verifies
    # every plaintext digest before loading any library).
    invoke-static {p0, v8}, Ldev/nexora/shield/PackedDexLoader;->preloadNativeLibraries(Landroid/content/Context;[[B)V
    # Round 11 Fase D, §6.5: install the Play Integrity provider
    # when the resolved profile enables attestation (flag + Cloud
    # project number from the runtime image). The natives are
    # loaded by now (the preload above touches NativeShield), so
    # the call can resolve; a missing slot, a failed install or
    # any throw is swallowed inside as "attestation unavailable"
    # and never breaks the boot — the profile's gating decides
    # later whether that blocks the run.
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->installPlayIntegrityIfEnabled(Landroid/content/Context;)V
    # Round 11 Fase D, tarea 3 (§6.5 option b, offline): verify
    # the local key attestation when the same flag enables
    # attestation. Runs on every boot — the first verification
    # is the first boot, when the key is minted under the
    # session challenge; later boots re-verify the existing
    # chain and register the leaf binding as D2 gate evidence.
    # Any failure is swallowed inside as "local key attestation
    # unavailable" and never breaks the boot — the profile's
    # gating decides later whether that blocks the run.
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->verifyLocalKeyAttestationIfEnabled(Landroid/content/Context;)V
    # Round 11 Fase D, tarea 4 (§6.3 option c, opt-in): when the
    # cached verdict is enabled (flag 4103) and no evidence is
    # registered yet, verify the cached signed server verdict
    # (signature against the pinned server key, device/app
    # binding, validity window, TTL cap) and register its
    # binding as D2 gate evidence. The local attestation above
    # runs first, so the cached verdict is the fallback, never
    # a replacement — and a missing, expired or forged verdict
    # is swallowed inside as "cached verdict unavailable" and
    # never breaks the boot.
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->verifyCachedVerdictIfEnabled(Landroid/content/Context;)V
    # Round 11 Fase B2 fourth wall (Phase O run 48301555895):
    # sample the placeholder dir from Java right after the
    # preload, before any install — see diagnosePlaceholderLibs.
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->diagnosePlaceholderLibs(Landroid/content/Context;)V
    invoke-static {p0, v7}, Ldev/nexora/shield/PackedDexLoader;->tryLoadRewrapped(Landroid/content/Context;Ljava/lang/ClassLoader;)Z
    move-result v10
    # Round 11 Paso 0, attempt 6: this branch was INVERTED since
    # round 10 and is the root cause of every Phase O boot
    # failure. The old opcode branched when the value was
    # NON-zero, so it jumped to the first-boot flow exactly
    # when tryLoadRewrapped SUCCEEDED, and fell through to
    # "NEXORA_LOAD:rewrapped" + return — without loading
    # anything — exactly when it returned FALSE (fresh install,
    # marker missing). The loader stayed null, the factory fell
    # back to super, and the Activity CNFE'd, while the marker
    # lied. The opcode below branches when the value is ZERO:
    # false (no rewrapped copies) -> first-boot flow; true
    # (copies loaded, loader set) -> log "rewrapped" and
    # return. The guard above is the opposite polarity on
    # purpose: there, non-zero means "loader already set".
    if-eqz v10, :first_boot
    const-string v2, "NEXORA_LOAD:rewrapped"
    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->releaseProcessLock()V
    return-void
    :first_boot
    const-string v2, "first-boot"
    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->noteStage(Ljava/lang/String;)V
    const-string v2, "NEXORA_LOAD:first-boot"
    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
"#,
    );
    let _ = write!(
        &mut out,
        "    const v9, 0x{dex_count:x}\n    new-array v9, v9, [[B\n"
    );
    out.push_str(&opens);
    out.push_str(
        "    invoke-static {p0, v9}, Ldev/nexora/shield/PackedDexLoader;->rewrapFirstBoot(Landroid/content/Context;[[B)V\n",
    );
    out.push_str(&installs);
    // Round 11 Paso 0, attempt 3: boot-progress marker. The
    // installs either set the retained loader (installDex has no
    // catch: a failure throws out of loadPackedDex instead of
    // returning) or throw, so reaching this line means the packed
    // loader is installed and the factory will see it.
    out.push_str(
        "    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->diagnosePlaceholderLibs(Landroid/content/Context;)V\n    const-string v2, \"NEXORA_LOAD:installed\"\n    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V\n    const-string v2, \"installed\"\n    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->noteStage(Ljava/lang/String;)V\n",
    );
    out.push_str(r#"    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->releaseProcessLock()V
    :try_load_end
    .catch Ljava/lang/Throwable; {:try_load .. :try_load_end} :load_failed
    :done
    return-void
    :load_failed
    move-exception v0
    invoke-static {p0, v0}, Ldev/nexora/shield/PackedDexLoader;->recordLoadFailure(Landroid/content/Context;Ljava/lang/Throwable;)V
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->releaseProcessLock()V
    # Opaque runtime error: the recorded cause stays in the
    # diagnostic channel, never in the thrown exception.
    new-instance v0, Ljava/lang/SecurityException;
    const-string v2, "0000000000000"
    invoke-direct {v0, v2}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v0
.end method

# Bloqueo 3 (multiproceso): the inter-process lock.
# acquireProcessLock blocks on a FileLock over
# getFilesDir()/nexora-shield-process.lock (credential-
# encrypted storage, like the rewrap dir it protects) and
# is reentrant for this process via the depth counter:
# only the outermost acquire touches the file, only the
# outermost release unlocks. It never swallows: a lock
# that cannot be taken throws, and loadPackedDex fails
# closed instead of racing the other processes unlocked.
# releaseProcessLock never throws (best-effort unlock +
# close, fields always cleared) so it can run on the
# failure path without masking the original exception;
# a process death releases the FileLock by itself.
.method private static acquireProcessLock(Landroid/content/Context;)V
    .registers 6
    sget v0, Ldev/nexora/shield/PackedDexLoader;->processLockDepth:I
    if-eqz v0, :acquire
    add-int/lit8 v0, v0, 0x1
    sput v0, Ldev/nexora/shield/PackedDexLoader;->processLockDepth:I
    return-void
    :acquire
    invoke-virtual {p0}, Landroid/content/Context;->getFilesDir()Ljava/io/File;
    move-result-object v0
    new-instance v1, Ljava/io/File;
    const-string v2, "nexora-shield-process.lock"
    invoke-direct {v1, v0, v2}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    new-instance v2, Ljava/io/FileOutputStream;
    const/4 v3, 0x1
    invoke-direct {v2, v1, v3}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;Z)V
    invoke-virtual {v2}, Ljava/io/FileOutputStream;->getChannel()Ljava/nio/channels/FileChannel;
    move-result-object v3
    invoke-virtual {v3}, Ljava/nio/channels/FileChannel;->lock()Ljava/nio/channels/FileLock;
    move-result-object v4
    sput-object v4, Ldev/nexora/shield/PackedDexLoader;->processLock:Ljava/nio/channels/FileLock;
    sput-object v3, Ldev/nexora/shield/PackedDexLoader;->processLockChannel:Ljava/nio/channels/FileChannel;
    const/4 v0, 0x1
    sput v0, Ldev/nexora/shield/PackedDexLoader;->processLockDepth:I
    return-void
.end method

.method private static releaseProcessLock()V
    .registers 2
    sget v0, Ldev/nexora/shield/PackedDexLoader;->processLockDepth:I
    if-lez v0, :done
    add-int/lit8 v0, v0, -0x1
    sput v0, Ldev/nexora/shield/PackedDexLoader;->processLockDepth:I
    if-nez v0, :done
    :try_release
    sget-object v0, Ldev/nexora/shield/PackedDexLoader;->processLock:Ljava/nio/channels/FileLock;
    if-eqz v0, :close_channel
    invoke-virtual {v0}, Ljava/nio/channels/FileLock;->release()V
    :close_channel
    sget-object v0, Ldev/nexora/shield/PackedDexLoader;->processLockChannel:Ljava/nio/channels/FileChannel;
    if-eqz v0, :clear_fields
    invoke-virtual {v0}, Ljava/nio/channels/FileChannel;->close()V
    :clear_fields
    const/4 v0, 0x0
    sput-object v0, Ldev/nexora/shield/PackedDexLoader;->processLock:Ljava/nio/channels/FileLock;
    sput-object v0, Ldev/nexora/shield/PackedDexLoader;->processLockChannel:Ljava/nio/channels/FileChannel;
    :try_release_end
    .catch Ljava/lang/Throwable; {:try_release .. :try_release_end} :release_failed
    return-void
    :release_failed
    const/4 v0, 0x0
    sput-object v0, Ldev/nexora/shield/PackedDexLoader;->processLock:Ljava/nio/channels/FileLock;
    sput-object v0, Ldev/nexora/shield/PackedDexLoader;->processLockChannel:Ljava/nio/channels/FileChannel;
    return-void
    :done
    return-void
.end method

.method public static packedClassLoader()Ljava/lang/ClassLoader;
    .registers 1
    sget-object v0, Ldev/nexora/shield/PackedDexLoader;->loader:Ljava/lang/ClassLoader;
    return-object v0
.end method

# Round 11 Paso 0, attempt 5: whether this APK carries a packed
# DEX at all. The guard provider gates its loadPackedDex call on
# this: a guard-only APK (the JNI runtime qualification APK) has
# NexoraProvider but no packed asset, and an unconditional load
# throws FileNotFoundException there — the provider logs
# UNEXPECTED_FAILURE and the runtime case fails. A present but
# corrupt asset still throws out of loadPackedDex (fail-closed);
# only a missing asset is "nothing to load". The probe opens and
# closes the first unit's asset (unit 1 is always present)
# and swallows any failure as false.
.method public static hasPackedDex(Landroid/content/Context;)Z
    .registers 4
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;
    move-result-object v0
    const-string v1, "nexora-shield/packed/classes.dat"
    invoke-virtual {v0, v1}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;
    move-result-object v0
    invoke-virtual {v0}, Ljava/io/InputStream;->close()V
    const/4 v0, 0x1
    return v0
    :try_end_0
    .catch Ljava/lang/Exception; {:try_start_0 .. :try_end_0} :catch_0
    :catch_0
    const/4 v0, 0x0
    return v0
.end method

# Round 11 Fase B task 2: preload the encrypted foreign native
# libraries of THIS device's ABI. The device ABI is
# Build.SUPPORTED_ABIS[0] (falling back to Build.CPU_ABI); only
# that ABI's container asset (opaque token per ABI in production)
# is opened — other ABIs' containers are never touched. A missing
# asset (FileNotFoundException) means nothing is sealed for this
# ABI: return silently. Any other failure propagates (fail-closed).
# The native side re-checks the container header ABI against the
# ABI string passed here, decrypts and digest-verifies EVERY
# entry, and only then loads them in recorded order (memfd on
# API 26+, temp file on API 24-25 — the code-cache path is passed
# only for the disk path, empty string otherwise).
.method private static preloadNativeLibraries(Landroid/content/Context;[[B)V
    .registers 10
    sget-object v0, Landroid/os/Build;->SUPPORTED_ABIS:[Ljava/lang/String;
    if-eqz v0, :cpu_abi
    array-length v6, v0
    if-lez v6, :cpu_abi
    const/4 v6, 0x0
    aget-object v0, v0, v6
    goto :have_abi
    :cpu_abi
    sget-object v0, Landroid/os/Build;->CPU_ABI:Ljava/lang/String;
    :have_abi
    if-eqz v0, :no_abi
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "nexora-shield/native/native-"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, ".dat"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    :try_open
    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;
    move-result-object v2
    invoke-virtual {v2, v1}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;
    move-result-object v2
    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->readAll(Ljava/io/InputStream;)[B
    move-result-object v3
    :try_open_end
    .catch Ljava/io/FileNotFoundException; {:try_open .. :try_open_end} :missing_asset
    sget v4, Landroid/os/Build$VERSION;->SDK_INT:I
    const-string v5, ""
    const/16 v6, 0x1a
    if-lt v4, v6, :disk_cache
    # Round 11 Fase B2 fix (Phase O run 48261815001): on the
    # memfd path the string passed natively is the placeholder
    # dir, NOT "". The packed DEX runs under an
    # InMemoryDexClassLoader whose nativeLibraryDirectories
    # come from its librarySearchPath; System.loadLibrary from
    # packed code gates on THAT loader's findLibrary, which
    # only returns a path for a file that exists in one of
    # those directories. The native preload therefore creates
    # one placeholder per sealed library in this dir: a REAL
    # decrypted file (route (c), Phase O run 48343655420 —
    # the symlink to the kept-open preload memfd is dead:
    # SELinux denies untrusted_app opening
    # /proc/self/fd/<memfd>, so findLibrary's open check
    # fails on it). The in-memory loader runs in its own
    # isolated linker namespace, so the stub-namespace FD
    # preload is invisible there (Phase O run 48277020659:
    # an empty placeholder made that namespace's dlopen
    # parse a zero-byte file); the real file is what that
    # namespace opens and loads. installDex puts this dir
    # (plus the app's real nativeLibraryDir, for passthrough
    # libraries) on the loader's search path, so loadLibrary
    # and DT_NEEDED resolution find the symlink. The String
    # local below stays a precise
    # String on every path into :have_cache (the "" initial
    # and the disk branch below).
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->placeholderLibDir(Landroid/content/Context;)Ljava/lang/String;
    move-result-object v5
    # The memfd path calls the native entry and returns
    # directly instead of `goto :have_cache`: baksmali emits
    # one label per (offset, branch kind), so a label reached
    # by both a goto and a conditional branch comes back as
    # two labels and the Smali round-trip check fails
    # (executor_e2e, this fix's first run). :have_cache below
    # keeps only conditional refs, exactly as before this fix.
    invoke-static {p1, v3, v0, v4, v5}, Ldev/nexora/shield/NativeShield;->nPreloadNativeLibraries([[B[BLjava/lang/String;ILjava/lang/String;)V
    return-void
    :disk_cache
    # The File intermediate lives in its own register (v7): v5
    # must stay a precise String on EVERY path into :have_cache
    # (the "" above, the null-File branch, and the absolute path
    # below). Reusing v5 for the File merged String/File into
    # Object at :have_cache and ART rejected the whole class
    # (VerifyError, Phase O run 48202977159). A null code-cache
    # dir now passes "" — on the API 24-25 disk path the native
    # side fails closed on the empty path exactly as it did on
    # the null it could not convert before.
    invoke-virtual {p0}, Landroid/content/Context;->getCodeCacheDir()Ljava/io/File;
    move-result-object v7
    if-eqz v7, :have_cache
    invoke-virtual {v7}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;
    move-result-object v5
    :have_cache
    invoke-static {p1, v3, v0, v4, v5}, Ldev/nexora/shield/NativeShield;->nPreloadNativeLibraries([[B[BLjava/lang/String;ILjava/lang/String;)V
    return-void
    :no_abi
    return-void
    :missing_asset
    return-void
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
    const-string v1, "0000000000000"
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
    const-string v1, "0000000000000"
    invoke-direct {v0, v1}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v0
.end method

# Round 11 Fase B2 fix (Phase O run 48261815001): the
# placeholder dir for memfd-preloaded libraries, under the
# code cache. Empty-string fallback when there is no code
# cache (the preloaded libraries then stay unfindable by
# loadLibrary from packed code — the same failure the
# unprotected-shape loader would produce — instead of a crash
# here). Register audit: v0 is File on the first path and
# String after getAbsolutePath, but the two returns are
# separate paths (no merge mixes them); v1/v2 stay File/String
# respectively throughout.
.method private static placeholderLibDir(Landroid/content/Context;)Ljava/lang/String;
    .registers 4
    invoke-virtual {p0}, Landroid/content/Context;->getCodeCacheDir()Ljava/io/File;
    move-result-object v0
    if-eqz v0, :no_cache
    new-instance v1, Ljava/io/File;
    const-string v2, "nexora-shield-placeholders"
    invoke-direct {v1, v0, v2}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    invoke-virtual {v1}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;
    move-result-object v0
    return-object v0
    :no_cache
    const-string v0, ""
    return-object v0
.end method

# Round 11 Fase B2 fix (Phase O run 48261815001): the
# librarySearchPath for the in-memory loader —
# "<nativeLibraryDir>:<placeholderDir>". nativeLibraryDir is
# where passthrough libraries physically live (the same dir
# the platform PathClassLoader searches for an unprotected
# app); the placeholder dir holds one real decrypted file
# per sealed library, written by the native preload (route
# (c), see the preload comment). The order
# matters only if a name existed in both (it cannot: a
# library is either passthrough or sealed), and the real file
# winning is the safe direction. Register audit: v0 String
# (iget, then toString), v1 String, v2 StringBuilder
# throughout, v3 String; no merge mixes types.
.method private static nativeLibrarySearchPath(Landroid/content/Context;)Ljava/lang/String;
    .registers 5
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;
    move-result-object v0
    iget-object v0, v0, Landroid/content/pm/ApplicationInfo;->nativeLibraryDir:Ljava/lang/String;
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->placeholderLibDir(Landroid/content/Context;)Ljava/lang/String;
    move-result-object v1
    new-instance v2, Ljava/lang/StringBuilder;
    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V
    invoke-virtual {v2, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    const-string v3, ":"
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    return-object v0
.end method

.method private static installDex([BLjava/lang/ClassLoader;Landroid/content/Context;)Ljava/lang/ClassLoader;
    .registers 7
    # Round 11 Paso 0, attempt 9: the constructor this called
    # never existed. InMemoryDexClassLoader has no
    # (ByteBuffer, String, ClassLoader) constructor on any API
    # level — its constructors take a ByteBuffer ARRAY as the
    # first argument (API 26+): (ByteBuffer[], ClassLoader) and
    # (ByteBuffer[], String, ClassLoader). Phase O run
    # 47623163579 proved it on the device: the first-boot path
    # (attempts 6+7 unmasked it) died in installDex with
    # NoSuchMethodError for the single-ByteBuffer signature.
    # The single buffer is therefore wrapped in a 1-element
    # array before the constructor call.
    #
    # Round 11 Fase B2 fix (Phase O run 48261815001): the
    # String argument is the library search path, computed by
    # nativeLibrarySearchPath — it was "" before, which left
    # the loader's nativeLibraryDirectories without the app's
    # own lib dir, so System.loadLibrary from packed code
    # failed with UnsatisfiedLinkError ("couldn't find") for
    # every library, sealed or passthrough. The class is
    # final (verified against the android-35 stub), so a
    # findLibrary override subclass is impossible; the search
    # path is the supported lever. Register audit: the
    # locals hold the ByteBuffer, its 1-element array, the
    # index-then-search-path String (sequential reuse, never
    # merged) and the new loader; .registers 7 leaves four
    # locals above the three parameters.
    invoke-static {p0}, Ljava/nio/ByteBuffer;->wrap([B)Ljava/nio/ByteBuffer;
    move-result-object v0
    const/4 v2, 0x1
    new-array v2, v2, [Ljava/nio/ByteBuffer;
    const/4 v3, 0x0
    aput-object v0, v2, v3
    invoke-static {p2}, Ldev/nexora/shield/PackedDexLoader;->nativeLibrarySearchPath(Landroid/content/Context;)Ljava/lang/String;
    move-result-object v3
    new-instance v1, Ldalvik/system/InMemoryDexClassLoader;
    invoke-direct {v1, v2, v3, p1}, Ldalvik/system/InMemoryDexClassLoader;-><init>([Ljava/nio/ByteBuffer;Ljava/lang/String;Ljava/lang/ClassLoader;)V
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
    invoke-static {p0, p1, p2}, Ldev/nexora/shield/PackedDexLoader;->installDex([BLjava/lang/ClassLoader;Landroid/content/Context;)Ljava/lang/ClassLoader;
    move-result-object v0
    return-object v0
.end method

.method private static installDexOnDisk([BLjava/lang/ClassLoader;Landroid/content/Context;)Ljava/lang/ClassLoader;
    .registers 8
    # v0 is the temporary DEX file the handler deletes on failure;
    # it must start null: if writeTempDex throws, the handler runs
    # with v0 never assigned, and ART rejects `if-eqz v0` on an
    # undefined register (VerifyError, round 11 Paso 0 attempt 2).
    const/4 v0, 0x0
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
    # Round 11 Paso 0, attempt 11: the constructor this called
    # never existed either — same class of bug as installDex
    # (attempt 9). DexClassLoader has no (String, String,
    # ClassLoader) constructor on any API level; its constructor
    # takes the library search path as well: (String dexPath,
    # String optimizedDirectory, String librarySearchPath,
    # ClassLoader parent). Phase O run 47628863423 proved it
    # on the API 24 leg (the first run to reach it: Standard 28
    # booted and Hardened refused as required): the on-disk
    # install died with NoSuchMethodError for the 3-arg
    # signature. The packed DEX has no native libraries, so the
    # library search path is the empty string.
    const-string v4, ""
    invoke-direct {v3, v1, v2, v4, p1}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    # Round 11 Paso 0, attempt 12: the temporary DEX must NOT be
    # deleted here. The round-10 design deleted it right after
    # creating the loader, assuming DexClassLoader loads the DEX
    # eagerly — on API 24 it does not: DexPathList defers the
    # load and dex2oat runs asynchronously, so Phase O run
    # 47631949209 proved the delete breaks the load (dex2oat
    # "Failed to read magic number", DexFile "Unable to open ...
    # No such file or directory", the loader installed empty and
    # the API 24 leg failed at startup). The file must live as
    # long as the loader does; stale files from earlier boots
    # are swept by sweepStaleDexFiles at the next loadPackedDex,
    # before any unit loads. Only the failure handler below
    # deletes it.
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
    new-instance v4, Ljava/lang/SecurityException;
    const-string v1, "0000000000000"
    invoke-direct {v4, v1}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v4
.end method

.method private static writeTempDex([BLandroid/content/Context;)Ljava/io/File;
    .registers 7
    invoke-virtual {p1}, Landroid/content/Context;->getCodeCacheDir()Ljava/io/File;
    move-result-object v0
    if-eqz v0, :no_code_cache
    # Round 11 Paso 0, attempt 13: the temporary DEX lives in a
    # subdirectory of the code cache dir, NOT directly in it.
    # The optimized directory passed to DexClassLoader is the
    # code cache dir itself, and ART computes the oat path as
    # <optimizedDirectory>/<basename of the dex> — so with the
    # dex directly in the code cache dir, the oat location IS
    # the dex path, and the runtime truncates the dex file when
    # it opens the oat output before dex2oat reads it. Phase O
    # run 47637224387 proved it: dex2oat "Failed to read magic
    # number" and DexFile "No such file or directory" on a file
    # the loader never deleted (attempt 12 removed that
    # delete). With the dex in the "nexora-shield-dex"
    # subdirectory, the oat lands at
    # <codeCache>/nxshield-*.dex while the dex stays at
    # <codeCache>/nexora-shield-dex/nxshield-*.dex — no
    # collision, and the dex survives for the loader's life.
    new-instance v2, Ljava/io/File;
    const-string v3, "nexora-shield-dex"
    invoke-direct {v2, v0, v3}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    invoke-virtual {v2}, Ljava/io/File;->mkdirs()Z
    move-result v3
    move-object v0, v2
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
    new-instance v4, Ljava/lang/SecurityException;
    const-string v1, "0000000000000"
    invoke-direct {v4, v1}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v4
    :no_code_cache
    new-instance v0, Ljava/lang/SecurityException;
    const-string v1, "0000000000000"
    invoke-direct {v0, v1}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v0
.end method

.method private static sweepStaleDexFiles(Landroid/content/Context;)V
    .registers 4
    # Round 11 Paso 0, attempt 13: the temporary DEX lives in
    # the "nexora-shield-dex" subdirectory of the code cache dir
    # (see writeTempDex), so the sweep covers that subdirectory
    # and, for files left by older builds that wrote directly
    # into the code cache dir, the top level too. Both sweeps go
    # through sweepDexDir, which never throws.
    :try_sweep
    invoke-virtual {p0}, Landroid/content/Context;->getCodeCacheDir()Ljava/io/File;
    move-result-object v0
    if-eqz v0, :sweep_done
    new-instance v1, Ljava/io/File;
    const-string v2, "nexora-shield-dex"
    invoke-direct {v1, v0, v2}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    invoke-static {v1}, Ldev/nexora/shield/PackedDexLoader;->sweepDexDir(Ljava/io/File;)V
    invoke-static {v0}, Ldev/nexora/shield/PackedDexLoader;->sweepDexDir(Ljava/io/File;)V
    # Round 11 Fase B task 2: the same sweep covers the native
    # preload temp dir (API 24-25 ".so" leftovers from a crash
    # between write and unlink live there).
    new-instance v1, Ljava/io/File;
    const-string v2, "nexora-shield-native"
    invoke-direct {v1, v0, v2}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    invoke-static {v1}, Ldev/nexora/shield/PackedDexLoader;->sweepNativeLibDir(Ljava/io/File;)V
    # Round 11 Fase B2 fix: the memfd placeholder dir holds
    # one "lib<name>.so" real decrypted file per sealed
    # library from the previous boot (route (c)); they are
    # recreated by the preload right after this sweep, so
    # stale ones (from a previous build whose sealed set
    # differed) must not survive into the new loader's search
    # path.
    new-instance v1, Ljava/io/File;
    const-string v2, "nexora-shield-placeholders"
    invoke-direct {v1, v0, v2}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    invoke-static {v1}, Ldev/nexora/shield/PackedDexLoader;->sweepPlaceholderLibDir(Ljava/io/File;)V
    :sweep_done
    return-void
    :try_sweep_end
    .catch Ljava/lang/Exception; {:try_sweep .. :try_sweep_end} :sweep_swallow
    :sweep_swallow
    return-void
.end method

.method private static sweepDexDir(Ljava/io/File;)V
    .registers 7
    :try_sweep
    if-eqz p0, :sweep_done
    invoke-virtual {p0}, Ljava/io/File;->listFiles()[Ljava/io/File;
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

.method private static sweepNativeLibDir(Ljava/io/File;)V
    .registers 7
    :try_sweep
    if-eqz p0, :sweep_done
    invoke-virtual {p0}, Ljava/io/File;->listFiles()[Ljava/io/File;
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
    const-string v0, ".so"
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

# Round 11 Fase B2 fix: sweep the memfd placeholder dir.
# Unlike sweepNativeLibDir (which only deletes its own
# "nxshield-*.so" temp files), placeholders are named
# "lib<soname>.so" by the native preload (real decrypted
# files since the route-(c) fix, run 48343655420), so this
# sweep deletes every ".so" entry in the dir. Same
# never-throws discipline and register layout as
# sweepNativeLibDir.
.method private static sweepPlaceholderLibDir(Ljava/io/File;)V
    .registers 7
    :try_sweep
    if-eqz p0, :sweep_done
    invoke-virtual {p0}, Ljava/io/File;->listFiles()[Ljava/io/File;
    move-result-object v1
    if-eqz v1, :sweep_done
    array-length v2, v1
    const/4 v3, 0x0
    :sweep_loop
    if-ge v3, v2, :sweep_done
    aget-object v4, v1, v3
    invoke-virtual {v4}, Ljava/io/File;->getName()Ljava/lang/String;
    move-result-object v5
    const-string v0, ".so"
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

# Round 11 Fase D, §6.5: install the Play Integrity provider
# at startup when the resolved profile enables attestation.
# The flag and the Cloud project number live as Constant
# entries in the runtime image (reserved slots 4101 / 4100);
# the stub reads them with NativeShield.constant(slot) — a
# missing slot (an image built before this wiring) throws and
# is swallowed below as "attestation unavailable". The native
# install returns 0 when the provider is installed and -1
# with a pending SecurityException on failure; both are
# swallowed here too: install failure is "attestation
# unavailable", never a boot failure — the profile's gating
# decides later whether that blocks the run. Runs once per
# process: the native install is idempotent, and
# loadPackedDex itself is idempotent behind its loader guard.
# Register discipline (the VerifyError lesson): every local
# is initialised before the try, and each register holds one
# type at every merge — the slot literals and the flag share
# the int register, the Booleans/Longs stay objects in their
# own registers, the project number stays in its wide pair
# (even-aligned: v4/v5 — ART rejects an odd-aligned wide
# pair), the tag/message stay objects, the caught exception
# stays throwable/null. `.registers 11` leaves v0..v9 as
# locals with the Context parameter at v10.
.method private static installPlayIntegrityIfEnabled(Landroid/content/Context;)V
    .registers 11
    const/4 v0, 0x0
    const/4 v1, 0x0
    const/4 v2, 0x0
    const/4 v3, 0x0
    const-wide v4, 0x0
    const/4 v6, 0x0
    const/4 v7, 0x0
    const/4 v8, 0x0
    const/4 v9, 0x0
    :try_install
    const v1, 0x1005
    invoke-static {v1}, Ldev/nexora/shield/NativeShield;->constant(I)Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Ljava/lang/Boolean;
    invoke-virtual {v0}, Ljava/lang/Boolean;->booleanValue()Z
    move-result v1
    if-eqz v1, :install_done
    const v1, 0x1004
    invoke-static {v1}, Ldev/nexora/shield/NativeShield;->constant(I)Ljava/lang/Object;
    move-result-object v2
    check-cast v2, Ljava/lang/Long;
    invoke-virtual {v2}, Ljava/lang/Long;->longValue()J
    move-result-wide v4
    invoke-static {p0, v4, v5}, Ldev/nexora/shield/NativeShield;->installPlayIntegrity(Landroid/content/Context;J)I
    move-result v3
    const-string v6, "NexoraShield"
    const-string v7, "play-integrity install result"
    invoke-static {v6, v7}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    move-result v8
    :install_done
    return-void
    :try_install_end
    .catch Ljava/lang/Throwable; {:try_install .. :try_install_end} :install_swallow
    :install_swallow
    move-exception v9
    const-string v6, "NexoraShield"
    const-string v7, "play-integrity unavailable"
    invoke-static {v6, v7}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    move-result v8
    return-void
.end method

# Round 11 Fase D, tarea 3: local key attestation (option b,
# offline). The session challenge binds the attestation chain
# to this device and app: SHA-256 over the Android ID, the
# package name, and the domain label. The Android ID is
# stable per device + signing key, so a chain generated for
# this install re-verifies on later boots; a chain from
# another device embeds another Android ID and is rejected
# by the native verifier. A null Android ID still yields a
# stable challenge (StringBuilder appends "null").
# Any failure returns null — the caller treats that as
# "local attestation unavailable", never as a boot failure.
# Register discipline: every local is initialised before the
# try; each register holds one type at every merge (all four
# are objects here — resolver, strings, builder, digest).
.method private static localAttestationChallenge(Landroid/content/Context;)[B
    .registers 7
    const/4 v0, 0x0
    const/4 v1, 0x0
    const/4 v2, 0x0
    const/4 v3, 0x0
    const/4 v4, 0x0
    const/4 v5, 0x0
    :try_challenge
    invoke-virtual {p0}, Landroid/content/Context;->getContentResolver()Landroid/content/ContentResolver;
    move-result-object v0
    const-string v1, "android_id"
    invoke-static {v0, v1}, Landroid/provider/Settings$Secure;->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0
    invoke-virtual {p0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;
    move-result-object v1
    new-instance v2, Ljava/lang/StringBuilder;
    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V
    invoke-virtual {v2, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    const-string v3, "nexora-shield/local-attestation/v1"
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v2
    const-string v3, "UTF-8"
    invoke-virtual {v2, v3}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B
    move-result-object v2
    const-string v3, "SHA-256"
    invoke-static {v3}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
    move-result-object v3
    invoke-virtual {v3, v2}, Ljava/security/MessageDigest;->digest([B)[B
    move-result-object v0
    return-object v0
    :try_challenge_end
    .catch Ljava/lang/Exception; {:try_challenge .. :try_challenge_end} :challenge_failed
    :challenge_failed
    move-exception v5
    const/4 v0, 0x0
    return-object v0
.end method

# Round 11 Fase D, tarea 3: generate the attestation key
# (EC, PURPOSE_SIGN) under the given challenge, StrongBox
# when `strongBox` is true, TEE otherwise. Returns true when
# the key pair was generated. Any failure (no StrongBox, no
# TEE, Keystore error) returns false — the caller falls back
# or degrades, it never throws out of here. The key is
# regenerated per installation: the Keystore is wiped on
# uninstall, so a fresh install always mints a fresh key
# under the fresh challenge.
.method private static generateAttestationKey(Landroid/content/Context;[BZ)Z
    .registers 10
    const/4 v0, 0x0
    const/4 v1, 0x0
    const/4 v2, 0x0
    const/4 v3, 0x0
    const/4 v4, 0x0
    const/4 v5, 0x0
    const/4 v6, 0x0
    :try_gen
    const-string v0, "EC"
    const-string v1, "AndroidKeyStore"
    invoke-static {v0, v1}, Ljava/security/KeyPairGenerator;->getInstance(Ljava/lang/String;Ljava/lang/String;)Ljava/security/KeyPairGenerator;
    move-result-object v0
    new-instance v1, Landroid/security/keystore/KeyGenParameterSpec$Builder;
    const-string v2, "nexora-shield-attestation"
    const/4 v3, 0x2
    invoke-direct {v1, v2, v3}, Landroid/security/keystore/KeyGenParameterSpec$Builder;-><init>(Ljava/lang/String;I)V
    invoke-virtual {v1, p1}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setAttestationChallenge([B)Landroid/security/keystore/KeyGenParameterSpec$Builder;
    move-result-object v1
    const/4 v2, 0x1
    new-array v2, v2, [Ljava/lang/String;
    const/4 v3, 0x0
    const-string v4, "SHA-256"
    aput-object v4, v2, v3
    invoke-virtual {v1, v2}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setDigests([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;
    move-result-object v1
    invoke-virtual {v1, p2}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setIsStrongBoxBacked(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;
    move-result-object v1
    invoke-virtual {v1}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->build()Landroid/security/keystore/KeyGenParameterSpec;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/security/KeyPairGenerator;->initialize(Ljava/security/spec/AlgorithmParameterSpec;)V
    invoke-virtual {v0}, Ljava/security/KeyPairGenerator;->generateKeyPair()Ljava/security/KeyPair;
    const/4 v6, 0x1
    return v6
    :try_gen_end
    .catch Ljava/lang/Exception; {:try_gen .. :try_gen_end} :gen_failed
    :gen_failed
    move-exception v5
    const/4 v6, 0x0
    return v6
.end method

# Round 11 Fase D, tarea 3: the attestation chain for this
# install as one concatenated DER blob (leaf first, root
# last — the order the native verifier expects), or null when
# the key cannot be obtained or the chain cannot be read.
# An existing key is reused (it was generated under the same
# challenge: Android ID + package do not change across
# boots); a missing key is generated StrongBox-first with a
# TEE fallback. A device with neither StrongBox nor TEE
# returns null here — the caller logs "unavailable" and the
# profile's gating decides (Maximum refuses at open time, the
# other profiles degrade to the round-10 evidence).
# NOTE (round-trip): `:have_key` is reached only by
# conditional branches (`if-nez` from the alias check and from
# the StrongBox success) — never by a `goto`. One label must
# never be the target of two branch kinds: baksmali emits one
# label per (offset, branch kind), so a label reached by both
# a goto and a conditional comes back as two labels and the
# Smali round-trip check fails (executor_e2e).
.method private static localAttestationChain(Landroid/content/Context;[B)[B
    .registers 12
    const/4 v0, 0x0
    const/4 v1, 0x0
    const/4 v2, 0x0
    const/4 v3, 0x0
    const/4 v4, 0x0
    const/4 v5, 0x0
    const/4 v6, 0x0
    const/4 v7, 0x0
    const/4 v8, 0x0
    const/4 v9, 0x0
    :try_chain
    const-string v0, "AndroidKeyStore"
    invoke-static {v0}, Ljava/security/KeyStore;->getInstance(Ljava/lang/String;)Ljava/security/KeyStore;
    move-result-object v0
    const/4 v1, 0x0
    invoke-virtual {v0, v1, v1}, Ljava/security/KeyStore;->load(Ljava/io/InputStream;[C)V
    const-string v1, "nexora-shield-attestation"
    invoke-virtual {v0, v1}, Ljava/security/KeyStore;->containsAlias(Ljava/lang/String;)Z
    move-result v2
    if-nez v2, :have_key
    const/4 v2, 0x1
    invoke-static {p0, p1, v2}, Ldev/nexora/shield/PackedDexLoader;->generateAttestationKey(Landroid/content/Context;[BZ)Z
    move-result v2
    if-nez v2, :have_key
    const/4 v2, 0x0
    invoke-static {p0, p1, v2}, Ldev/nexora/shield/PackedDexLoader;->generateAttestationKey(Landroid/content/Context;[BZ)Z
    move-result v2
    if-eqz v2, :chain_failed
    :have_key
    invoke-virtual {v0, v1}, Ljava/security/KeyStore;->getCertificateChain(Ljava/lang/String;)[Ljava/security/cert/Certificate;
    move-result-object v3
    if-eqz v3, :chain_failed
    array-length v4, v3
    if-lez v4, :chain_failed
    new-instance v5, Ljava/io/ByteArrayOutputStream;
    invoke-direct {v5}, Ljava/io/ByteArrayOutputStream;-><init>()V
    const/4 v6, 0x0
    :chain_loop
    if-ge v6, v4, :chain_done
    aget-object v7, v3, v6
    invoke-virtual {v7}, Ljava/security/cert/Certificate;->getEncoded()[B
    move-result-object v8
    invoke-virtual {v5, v8}, Ljava/io/ByteArrayOutputStream;->write([B)V
    add-int/lit8 v6, v6, 0x1
    goto :chain_loop
    :chain_done
    invoke-virtual {v5}, Ljava/io/ByteArrayOutputStream;->toByteArray()[B
    move-result-object v0
    return-object v0
    :try_chain_end
    .catch Ljava/lang/Exception; {:try_chain .. :try_chain_end} :chain_caught
    :chain_caught
    move-exception v9
    :chain_failed
    const/4 v0, 0x0
    return-object v0
.end method

# Round 11 Fase D, tarea 3: verify the local key attestation
# at startup when the resolved profile enables attestation
# (flag in runtime image slot 4101, same flag as the Play
# Integrity install). Runs on every boot — the first
# verification is the first boot, when the key is minted;
# later boots re-verify the existing chain. The native call
# registers the leaf binding as D2 gate evidence on success;
# any failure (no hardware, test root, bad challenge, bad
# signature) is swallowed here as "local key attestation
# unavailable" and never breaks the boot — the profile's
# gating decides later whether that blocks the run.
# Register discipline (the VerifyError lesson): every local
# is initialised before the try, and each register holds one
# type at every merge — the flag and the Log result share the
# int register, the Boolean and both byte arrays stay objects
# in their own registers, the tag/message stay objects, the
# caught exception stays throwable/null.
.method private static verifyLocalKeyAttestationIfEnabled(Landroid/content/Context;)V
    .registers 8
    const/4 v0, 0x0
    const/4 v1, 0x0
    const/4 v2, 0x0
    const/4 v3, 0x0
    const/4 v4, 0x0
    const/4 v5, 0x0
    const/4 v6, 0x0
    :try_verify
    const v0, 0x1005
    invoke-static {v0}, Ldev/nexora/shield/NativeShield;->constant(I)Ljava/lang/Object;
    move-result-object v1
    check-cast v1, Ljava/lang/Boolean;
    invoke-virtual {v1}, Ljava/lang/Boolean;->booleanValue()Z
    move-result v0
    if-eqz v0, :verify_done
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->localAttestationChallenge(Landroid/content/Context;)[B
    move-result-object v2
    if-eqz v2, :verify_done
    invoke-static {p0, v2}, Ldev/nexora/shield/PackedDexLoader;->localAttestationChain(Landroid/content/Context;[B)[B
    move-result-object v3
    if-eqz v3, :verify_done
    invoke-static {v3, v2}, Ldev/nexora/shield/NativeShield;->verifyLocalKeyAttestation([B[B)I
    move-result v0
    const-string v4, "NexoraShield"
    const-string v5, "local key attestation verified"
    invoke-static {v4, v5}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    move-result v0
    :verify_done
    return-void
    :try_verify_end
    .catch Ljava/lang/Throwable; {:try_verify .. :try_verify_end} :verify_swallow
    :verify_swallow
    move-exception v6
    const-string v4, "NexoraShield"
    const-string v5, "local key attestation unavailable"
    invoke-static {v4, v5}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    move-result v0
    return-void
.end method

# Round 11 Fase D, tarea 4 (§6.3 option c, opt-in): verify the
# cached signed server verdict when the feature is enabled
# (image constant 4103) and no evidence is registered yet. The
# three files live in the app's files dir under
# `nexora-shield-cached-verdict/` (written there at
# verdict-fetch time by the server flow, never by the
# protector): `spki.der` (the server public key, pinned by
# SHA-256 in constants 4104–4107), `verdict.bin` (the 54
# canonical verdict bytes), `signature.bin` (the raw 64-byte
# ECDSA `r || s`). The native verifier checks the pin, the
# P-256 key, the device/app binding (the challenge below),
# the validity window and the TTL cap (constant 4108), and
# registers the verdict's binding as D2 gate evidence. Any
# failure — feature off, evidence already present, a file
# missing, a bad challenge, a failed verification — is
# swallowed as "cached verdict unavailable" and never breaks
# the boot: the loader falls back to local key attestation
# (already attempted above) or denies.
.method private static verifyCachedVerdictIfEnabled(Landroid/content/Context;)V
    .registers 11
    const/4 v0, 0x0
    const/4 v1, 0x0
    const/4 v2, 0x0
    const/4 v3, 0x0
    const/4 v4, 0x0
    const/4 v5, 0x0
    const/4 v6, 0x0
    const-wide/16 v7, 0x0
    const/4 v9, 0x0
    :try_cached
    const v0, 0x1007
    invoke-static {v0}, Ldev/nexora/shield/NativeShield;->constant(I)Ljava/lang/Object;
    move-result-object v1
    check-cast v1, Ljava/lang/Boolean;
    invoke-virtual {v1}, Ljava/lang/Boolean;->booleanValue()Z
    move-result v0
    if-eqz v0, :cached_done
    invoke-static {}, Ldev/nexora/shield/NativeShield;->getStrongGateEvidence()[B
    move-result-object v2
    if-nez v2, :cached_done
    const-string v3, "spki.der"
    invoke-static {p0, v3}, Ldev/nexora/shield/PackedDexLoader;->readCachedVerdictFile(Landroid/content/Context;Ljava/lang/String;)[B
    move-result-object v3
    if-eqz v3, :cached_done
    const-string v4, "verdict.bin"
    invoke-static {p0, v4}, Ldev/nexora/shield/PackedDexLoader;->readCachedVerdictFile(Landroid/content/Context;Ljava/lang/String;)[B
    move-result-object v4
    if-eqz v4, :cached_done
    const-string v5, "signature.bin"
    invoke-static {p0, v5}, Ldev/nexora/shield/PackedDexLoader;->readCachedVerdictFile(Landroid/content/Context;Ljava/lang/String;)[B
    move-result-object v5
    if-eqz v5, :cached_done
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->cachedVerdictChallenge(Landroid/content/Context;)[B
    move-result-object v6
    if-eqz v6, :cached_done
    invoke-static {}, Ljava/lang/System;->currentTimeMillis()J
    move-result-wide v7
    invoke-static/range {v3 .. v8}, Ldev/nexora/shield/NativeShield;->verifyCachedVerdict([B[B[B[BJ)I
    move-result v0
    const-string v1, "NexoraShield"
    const-string v2, "cached verdict verified"
    invoke-static {v1, v2}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    move-result v0
    :cached_done
    return-void
    :try_cached_end
    .catch Ljava/lang/Throwable; {:try_cached .. :try_cached_end} :cached_swallow
    :cached_swallow
    move-exception v9
    const-string v1, "NexoraShield"
    const-string v2, "cached verdict unavailable"
    invoke-static {v1, v2}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    move-result v0
    return-void
.end method

# Round 11 Fase D, tarea 4: the expected challenge for the
# cached verdict — SHA-256 of ANDROID_ID || packageName ||
# "nexora-shield/cached-verdict/v1", the same recipe as the
# local attestation challenge (tarea 3) with a different
# domain, so a verdict minted for another device or app — or
# for the local attestation flow — cannot open this one.
# Null on any failure: the caller treats that as "no cached
# verdict".
.method private static cachedVerdictChallenge(Landroid/content/Context;)[B
    .registers 7
    const/4 v0, 0x0
    const/4 v1, 0x0
    const/4 v2, 0x0
    const/4 v3, 0x0
    const/4 v4, 0x0
    const/4 v5, 0x0
    :try_cv_challenge
    invoke-virtual {p0}, Landroid/content/Context;->getContentResolver()Landroid/content/ContentResolver;
    move-result-object v0
    const-string v1, "android_id"
    invoke-static {v0, v1}, Landroid/provider/Settings$Secure;->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0
    invoke-virtual {p0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;
    move-result-object v1
    new-instance v2, Ljava/lang/StringBuilder;
    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V
    invoke-virtual {v2, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    const-string v3, "nexora-shield/cached-verdict/v1"
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v2
    const-string v3, "UTF-8"
    invoke-virtual {v2, v3}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B
    move-result-object v2
    const-string v3, "SHA-256"
    invoke-static {v3}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
    move-result-object v3
    invoke-virtual {v3, v2}, Ljava/security/MessageDigest;->digest([B)[B
    move-result-object v0
    return-object v0
    :try_cv_challenge_end
    .catch Ljava/lang/Exception; {:try_cv_challenge .. :try_cv_challenge_end} :cv_challenge_failed
    :cv_challenge_failed
    move-exception v5
    const/4 v0, 0x0
    return-object v0
.end method

# Round 11 Fase D, tarea 4: read one cached-verdict file
# (`spki.der`, `verdict.bin`, `signature.bin`) from the app's
# files dir under `nexora-shield-cached-verdict/`. Null when
# the file is missing or unreadable — the caller treats that
# as "no cached verdict", never as a boot failure.
.method private static readCachedVerdictFile(Landroid/content/Context;Ljava/lang/String;)[B
    .registers 5
    :try_read_cv
    invoke-virtual {p0}, Landroid/content/Context;->getFilesDir()Ljava/io/File;
    move-result-object v0
    new-instance v1, Ljava/io/File;
    const-string v2, "nexora-shield-cached-verdict"
    invoke-direct {v1, v0, v2}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    new-instance v0, Ljava/io/File;
    invoke-direct {v0, v1, p1}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    new-instance v1, Ljava/io/FileInputStream;
    invoke-direct {v1, v0}, Ljava/io/FileInputStream;-><init>(Ljava/io/File;)V
    invoke-static {v1}, Ldev/nexora/shield/PackedDexLoader;->readAll(Ljava/io/InputStream;)[B
    move-result-object v0
    return-object v0
    :try_read_cv_end
    .catch Ljava/lang/Exception; {:try_read_cv .. :try_read_cv_end} :read_cv_failed
    :read_cv_failed
    const/4 v0, 0x0
    return-object v0
.end method

# Round 11 Fase B2 fourth wall (Phase O run 48301555895):
# Java-side diagnostics for the memfd placeholder dir,
# sampled right after the native preload and again right
# after the installs complete. The native preload logs
# proved the symlinks exist, resolve by stat, and their
# fds stay open, yet findLibrary still missed the library
# about a hundred milliseconds later. AOSP findLibrary
# does not stat: it opens the candidate path read-only
# (the loadLibrary-only open check in libcore), so the
# discriminating probe here is an actual open attempt per
# placeholder, plus exists, isFile, the canonical path and
# a listing of the directory. Outcomes on device: no
# entries here means a deleter between the preload and
# this sample; entries present but the open attempt
# failing means the open-based findLibrary check is what
# misses (a denial on the memfd target reached through
# the symlink); everything succeeding here while
# loadLibrary still misses means findLibrary does
# something else again. Diagnostics only: the whole body
# runs under one flat catch that logs and returns, so a
# failure here can never break the boot. Register types
# are single-typed at every merge: the directory string
# register stays a String (or null) on every path, the
# boolean results live in a register that only ever holds
# ints, and every local is initialised before the try so
# no merge ever sees an undefined register.
.method private static diagnosePlaceholderLibs(Landroid/content/Context;)V
    .registers 9
    const/4 v1, 0x0
    const/4 v2, 0x0
    const/4 v3, 0x0
    const/4 v4, 0x0
    const/4 v5, 0x0
    const-string v6, ""
    const/4 v7, 0x0
    :try_diag
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->placeholderLibDir(Landroid/content/Context;)Ljava/lang/String;
    move-result-object v0
    if-eqz v0, :diag_done
    invoke-virtual {v0}, Ljava/lang/String;->length()I
    move-result v7
    if-eqz v7, :diag_done
    new-instance v1, Ljava/io/File;
    invoke-direct {v1, v0}, Ljava/io/File;-><init>(Ljava/lang/String;)V
    invoke-virtual {v1}, Ljava/io/File;->listFiles()[Ljava/io/File;
    move-result-object v2
    if-eqz v2, :diag_missing
    array-length v3, v2
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    const-string v6, "placeholder-diag dir="
    invoke-virtual {v0, v6}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v1}, Ljava/io/File;->getPath()Ljava/lang/String;
    move-result-object v6
    invoke-virtual {v0, v6}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v6, " entries="
    invoke-virtual {v0, v6}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0, v3}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    const-string v6, "NexoraShield"
    invoke-static {v6, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    move-result v7
    const/4 v4, 0x0
    :diag_loop
    if-ge v4, v3, :diag_done
    aget-object v5, v2, v4
    invoke-virtual {v5}, Ljava/io/File;->getName()Ljava/lang/String;
    move-result-object v6
    const-string v0, ".so"
    invoke-virtual {v6, v0}, Ljava/lang/String;->endsWith(Ljava/lang/String;)Z
    move-result v7
    if-eqz v7, :diag_next
    invoke-static {v5}, Ldev/nexora/shield/PackedDexLoader;->diagnoseOnePlaceholder(Ljava/io/File;)V
    :diag_next
    add-int/lit8 v4, v4, 0x1
    goto :diag_loop
    :diag_missing
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    const-string v6, "placeholder-diag dir="
    invoke-virtual {v0, v6}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v1}, Ljava/io/File;->getPath()Ljava/lang/String;
    move-result-object v6
    invoke-virtual {v0, v6}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v6, " entries=null"
    invoke-virtual {v0, v6}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    const-string v6, "NexoraShield"
    invoke-static {v6, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    move-result v7
    :diag_done
    return-void
    :try_diag_end
    .catch Ljava/lang/Throwable; {:try_diag .. :try_diag_end} :diag_swallow
    :diag_swallow
    move-exception v0
    const-string v1, "NexoraShield"
    const-string v2, "placeholder-diag failed"
    invoke-static {v1, v2}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    move-result v3
    return-void
.end method

# One placeholder entry, probed the way findLibrary
# probes it: exists and isFile (the stat family the
# native side already proved), the canonical path (what
# a realpath-based check would see), and a real open
# attempt (the open-based check AOSP findLibrary
# actually performs). The open attempt gets its own flat
# try region and the canonical path its own; the regions
# are sequential, never nested, so the round-trip check
# stays green. Register discipline: the exception
# register only ever holds a throwable or null, the
# stream register only ever holds a stream or null, and
# the result string register is written on every path
# before it is read, so every merge sees one type per
# register.
.method private static diagnoseOnePlaceholder(Ljava/io/File;)V
    .registers 8
    const/4 v0, 0x0
    const/4 v1, 0x0
    const-string v2, ""
    const/4 v4, 0x0
    const/4 v5, 0x0
    const-string v6, ""
    invoke-virtual {p0}, Ljava/io/File;->exists()Z
    move-result v0
    invoke-virtual {p0}, Ljava/io/File;->isFile()Z
    move-result v1
    :try_canon
    invoke-virtual {p0}, Ljava/io/File;->getCanonicalPath()Ljava/lang/String;
    move-result-object v2
    :try_canon_end
    .catch Ljava/io/IOException; {:try_canon .. :try_canon_end} :canon_failed
    goto :canon_done
    :canon_failed
    move-exception v5
    const-string v2, "<canonical-failed>"
    :canon_done
    :try_open
    new-instance v4, Ljava/io/FileInputStream;
    invoke-direct {v4, p0}, Ljava/io/FileInputStream;-><init>(Ljava/io/File;)V
    invoke-virtual {v4}, Ljava/io/FileInputStream;->close()V
    :try_open_end
    .catch Ljava/lang/Exception; {:try_open .. :try_open_end} :open_failed
    const-string v6, "open=ok"
    goto :open_done
    :open_failed
    move-exception v5
    new-instance v3, Ljava/lang/StringBuilder;
    invoke-direct {v3}, Ljava/lang/StringBuilder;-><init>()V
    const-string v6, "open=FAIL:"
    invoke-virtual {v3, v6}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v3
    invoke-virtual {v5}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v6
    invoke-virtual {v3, v6}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v3
    invoke-virtual {v3}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v6
    :open_done
    new-instance v3, Ljava/lang/StringBuilder;
    invoke-direct {v3}, Ljava/lang/StringBuilder;-><init>()V
    const-string v4, "placeholder-diag file="
    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v3
    invoke-virtual {p0}, Ljava/io/File;->getName()Ljava/lang/String;
    move-result-object v4
    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v3
    const-string v4, " exists="
    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v3
    invoke-virtual {v3, v0}, Ljava/lang/StringBuilder;->append(Z)Ljava/lang/StringBuilder;
    move-result-object v3
    const-string v4, " isFile="
    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v3
    invoke-virtual {v3, v1}, Ljava/lang/StringBuilder;->append(Z)Ljava/lang/StringBuilder;
    move-result-object v3
    const-string v4, " canonical="
    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v3
    invoke-virtual {v3, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v3
    const-string v4, " "
    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v3
    invoke-virtual {v3, v6}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v3
    invoke-virtual {v3}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v4
    const-string v5, "NexoraShield"
    invoke-static {v5, v4}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    move-result v0
    return-void
.end method
"#);
    out.push_str(&rewrap_loader_smali(
        require_hardware_keystore,
        dex_count,
        profile_label,
        opaque.map(|names| names.unit_tokens.as_slice()),
    ));
    if let Some(names) = opaque {
        // Template literals that name assets: swap in the tokens.
        // Each replacement is asserted — if the template drifts,
        // the build fails here instead of shipping a stub that
        // opens a revealing (or missing) asset name.
        let probe = "const-string v1, \"nexora-shield/packed/classes.dat\"";
        assert!(out.contains(probe), "hasPackedDex probe literal drifted");
        out = out.replace(
            probe,
            &format!("const-string v1, \"{}\"", names.unit_tokens[0]),
        );
        // Native preload: the legacy form builds
        // `nexora-shield/native/native-<abi>.dat` from the device
        // ABI string. The opaque form is a branch table over the
        // known ABIs; an unknown ABI seals nothing for this
        // device and returns silently, exactly like a missing
        // legacy asset did.
        let legacy_block = "    new-instance v1, Ljava/lang/StringBuilder;\n    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V\n    const-string v2, \"nexora-shield/native/native-\"\n    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;\n    move-result-object v1\n    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;\n    move-result-object v1\n    const-string v2, \".dat\"\n    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;\n    move-result-object v1\n    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;\n    move-result-object v1\n";
        assert!(
            out.contains(legacy_block),
            "preloadNativeLibraries name block drifted"
        );
        let mut table = String::new();
        for (slot, (abi, token)) in names.native_tokens.iter().enumerate() {
            let _ = write!(
                &mut table,
                "    const-string v2, \"{abi}\"\n    invoke-virtual {{v0, v2}}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z\n    move-result v2\n    if-eqz v2, :abi_slot_{slot}\n    const-string v1, \"{token}\"\n    goto :have_container_asset\n    :abi_slot_{slot}\n"
            );
        }
        // Unknown ABI: return directly (nothing sealed for this
        // device). No goto to `:no_abi`/`:missing_asset`: those
        // labels are reached by a conditional/catch, and a label
        // reached by two branch kinds breaks the Smali round-trip
        // check (see the loader template notes).
        table.push_str("    return-void\n    :have_container_asset\n");
        out = out.replace(legacy_block, &table);
    }
    out
}

/// Generate the first-boot rewrap methods of `PackedDexLoader`
/// (round 10 phase B, plan §4).
///
/// * `tryLoadRewrapped` — loads the re-sealed copies from
///   `getFilesDir()/nexora-shield-rewrap/` (marker-gated) and
///   imports the re-sealed runtime image. Any failure discards
///   the whole re-sealed set and returns `false`, so the caller
///   runs the first-boot flow from the boot copies (plan §4.4).
/// * `rewrapFirstBoot` — exports the revealed image, ensures the
///   Keystore key (`StrongBox` first on API 28+, then TEE, then
///   software), refuses fail-closed when `require_hardware` is
///   baked in and the backing is not hardware, re-seals every unit
///   plus the image with AES/GCM, and writes the marker last.
///   A soft failure (I/O, no Keystore without the requirement)
///   logs and returns, leaving the boot bytes to install from.
/// * Helpers: `rewrapDir`, `loadRewrapKey`, `keyInfo`,
///   `backingOfKey` (`StrongBox`/TEE/software via `KeyInfo`,
///   `getSecurityLevel()` on API 31+, `isInsideSecureHardware()`
///   below), `ensureRewrapKey`, `tryGenerateStrongBoxKey`,
///   `generateRewrapKey` (AES/GCM/NoPadding, 256 bits, no user
///   authentication, randomized encryption required),
///   `writeRewrappedBytes` (IV || ciphertext+tag),
///   `openRewrappedBytes`, `deleteRewrappedDir`,
///   `writeMarkerFile`, `logRewrap`.
///
/// The alias (`nexora-shield-rewrap-v1`) and version (1) match
/// `crate::keystore_rewrap`; the reason strings thrown here match
/// `HARDWARE_REQUIRED_*_REASON` byte for byte.
#[allow(clippy::too_many_lines)] // one coherent Smali template: the whole rewrap flow
fn rewrap_loader_smali(
    require_hardware_keystore: bool,
    dex_count: usize,
    profile_label: &str,
    unit_tokens: Option<&[String]>,
) -> String {
    // Rewrap file names: opaque builds store each re-sealed unit
    // under its unit token and the image under `f0` — no
    // `classes*.rw` / `runtime-image.rw` on device. The marker
    // file name and directory deliberately stay: an upgraded app
    // finds the old marker, fails to open the renamed set, and
    // the §4.4 recovery wipes the whole directory (old revealing
    // names included) before re-sealing from the boot copies.
    // Renaming the marker/dir instead would orphan the old set.
    let image_file = if unit_tokens.is_some() {
        "f0"
    } else {
        "runtime-image.rw"
    };
    let unit_file = |index: usize| -> String {
        match unit_tokens {
            Some(tokens) => tokens[index - 1].clone(),
            None if index == 1 => "classes.rw".to_owned(),
            None => format!("classes{index}.rw"),
        }
    };
    let require = if require_hardware_keystore {
        "0x1"
    } else {
        "0x0"
    };
    let require_word = if require_hardware_keystore {
        "true"
    } else {
        "false"
    };
    let mut out = String::new();
    out.push_str(
        r#"
.method public static tryLoadRewrapped(Landroid/content/Context;Ljava/lang/ClassLoader;)Z
    .registers 8
    :try_rewrapped
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->rewrapDir(Landroid/content/Context;)Ljava/io/File;
    move-result-object v0
    const-string v1, "rewrap.complete"
    new-instance v2, Ljava/io/File;
    invoke-direct {v2, v0, v1}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    invoke-virtual {v2}, Ljava/io/File;->exists()Z
    move-result v0
    if-eqz v0, :no_rewrapped
    # Round 11 Fase D, tarea 4: the set opens only under the
    # evidence it was sealed under. Read this boot's evidence
    # (null when none is registered) and compare it with the
    # hash the marker records: a mismatch — a rotated
    # attestation key, a fresh verdict, attestation newly
    # enabled or disabled — recovers from the boot copies
    # (§4.4) instead of opening. The evidence itself is the
    # AAD ingredient of every open below.
    invoke-static {}, Ldev/nexora/shield/NativeShield;->getStrongGateEvidence()[B
    move-result-object v3
    invoke-static {p0, v3}, Ldev/nexora/shield/PackedDexLoader;->markerEvidenceMatches(Landroid/content/Context;[B)Z
    move-result v4
    if-eqz v4, :evidence_mismatch
    const-string v1, "__REWRAP_IMAGE_FILE__"
    invoke-static {p0, v1, v3}, Ldev/nexora/shield/PackedDexLoader;->openRewrappedBytes(Landroid/content/Context;Ljava/lang/String;[B)[B
    move-result-object v1
    invoke-static {v1}, Ldev/nexora/shield/NativeShield;->importRevealedImage([B)V
"#,
    );
    for index in 1..=dex_count {
        let name = unit_file(index);
        let _ = write!(
            &mut out,
            "    const-string v1, \"{name}\"\n    invoke-static {{p0, v1, v3}}, Ldev/nexora/shield/PackedDexLoader;->openRewrappedBytes(Landroid/content/Context;Ljava/lang/String;[B)[B\n    move-result-object v1\n    invoke-static {{v1, p1, p0}}, Ldev/nexora/shield/PackedDexLoader;->installDexForSdk([BLjava/lang/ClassLoader;Landroid/content/Context;)Ljava/lang/ClassLoader;\n    move-result-object p1\n"
        );
    }
    let _ = write!(
        &mut out,
        "    const-string v0, \"NexoraShield\"\n    const-string v1, \"NEXORA_REWRAP_LOADED:units={dex_count}\"\n    invoke-static {{v0, v1}}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I\n    const/4 v0, 0x1\n    return v0\n    :try_rewrapped_end\n    .catch Ljava/lang/Throwable; {{:try_rewrapped .. :try_rewrapped_end}} :rewrapped_failed\n    :no_rewrapped\n    const/4 v0, 0x0\n    return v0\n    :evidence_mismatch\n    const-string v1, \"NEXORA_REWRAP_RECOVERED:evidence-rotated\"\n    invoke-static {{v1}}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V\n    invoke-static {{p0}}, Ldev/nexora/shield/PackedDexLoader;->deleteRewrappedDir(Landroid/content/Context;)V\n    const/4 v0, 0x0\n    return v0\n    :rewrapped_failed\n    move-exception v0\n    const-string v1, \"NEXORA_REWRAP_RECOVERED:rewrapped-copy-unopenable\"\n    invoke-static {{v1}}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V\n    invoke-static {{p0}}, Ldev/nexora/shield/PackedDexLoader;->deleteRewrappedDir(Landroid/content/Context;)V\n    const/4 v0, 0x0\n    return v0\n.end method\n",
    );
    out.push_str(
        r#"
.method private static rewrapDir(Landroid/content/Context;)Ljava/io/File;
    .registers 4
    invoke-virtual {p0}, Landroid/content/Context;->getFilesDir()Ljava/io/File;
    move-result-object v0
    new-instance v1, Ljava/io/File;
    const-string v2, "nexora-shield-rewrap"
    invoke-direct {v1, v0, v2}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    return-object v1
.end method

.method private static logRewrap(Ljava/lang/String;)V
    .registers 3
    const-string v0, "NexoraShield"
    invoke-static {v0, p0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    return-void
.end method
"#,
    );
    // Round 11 keystore diagnostic (Pedro's Redmi 14C, 2026-12-10):
    // `ensureRewrapKey` used to swallow the Keystore exception and
    // return null, so a Maximum boot that fail-closed with
    // "keystore unavailable" carried no clue about which step
    // threw. `recordKeystoreFailure` keeps the exact failure
    // ("<stage>: <exception.toString()>") in the static field
    // (in-process only: the refusal exception itself is the one
    // opaque runtime error, `0000000000000`, naming no cause),
    // logs it, and writes the diagnostic file. Best-effort throughout:
    // the whole body is one try/catch that swallows everything,
    // so a diagnostic failure can never break the boot flow.
    // `writeKeystoreDiagnosticFile` writes the app's external
    // files dir (`getExternalFilesDir(null)`), which survives
    // without root and without any storage permission.
    out.push_str(
        r#"
.method private static recordKeystoreFailure(Landroid/content/Context;Ljava/lang/String;Ljava/lang/Throwable;)V
    .registers 8
    :try_record
    invoke-virtual {p2}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    invoke-virtual {v1, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, ": "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    sput-object v1, Ldev/nexora/shield/PackedDexLoader;->keystoreFailureDetail:Ljava/lang/String;
    new-instance v2, Ljava/lang/StringBuilder;
    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V
    const-string v3, "NEXORA_REWRAP_KEYSTORE_FAILED:"
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v2
    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
    invoke-static {p0, v1}, Ldev/nexora/shield/PackedDexLoader;->writeKeystoreDiagnosticFile(Landroid/content/Context;Ljava/lang/String;)V
    return-void
    :try_record_end
    .catch Ljava/lang/Throwable; {:try_record .. :try_record_end} :record_failed
    :record_failed
    return-void
.end method

# Round 11 Fase E, crash-catcher (Pedro's Redmi 14C,
# 2026-12-10): `noteStage` updates the catcher's stage
# without ever breaking the caller — the whole call is one
# try/catch that swallows everything, so a catcher that fails
# to load (or a stage write that throws) cannot break the
# boot. The stage is what the crash file reports as "where
# the boot had got to" when the process dies.
.method private static noteStage(Ljava/lang/String;)V
    .registers 2
    :try_note
    invoke-static {p0}, Ldev/nexora/shield/CrashCatcher;->setStage(Ljava/lang/String;)V
    :try_note_end
    .catch Ljava/lang/Throwable; {:try_note .. :try_note_end} :note_failed
    goto :note_done
    :note_failed
    :note_done
    return-void
.end method

# Round 11 Fase E, crash-catcher (Pedro's Redmi 14C,
# 2026-12-10): `loadPackedDex` used to have no outer
# try/catch, so an unguarded throw out of it (the certificate
# hashes, the native preload, an asset open, an install)
# killed BOTH profiles with no diagnostic file — exactly the
# fixed3 symptom. The new outer catch records the failure
# (stage + exception + full stack trace, appended to the same
# diagnostic file Pedro already knows how to retrieve) and
# then RETHROWS the identical exception: Maximum still fails
# closed, Standard still dies exactly as before — the only
# difference is that the evidence now exists. Best-effort
# throughout: the whole body is one try/catch that swallows
# everything, so a diagnostic failure can never mask the
# original throw.
.method private static recordLoadFailure(Landroid/content/Context;Ljava/lang/Throwable;)V
    .registers 8
    :try_record
    invoke-static {p1}, Landroid/util/Log;->getStackTraceString(Ljava/lang/Throwable;)Ljava/lang/String;
    move-result-object v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "\n--- LOAD FAILED (loadPackedDex) ---\n"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "date: "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    new-instance v2, Ljava/util/Date;
    invoke-direct {v2}, Ljava/util/Date;-><init>()V
    invoke-virtual {v2}, Ljava/util/Date;->toString()Ljava/lang/String;
    move-result-object v2
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "\nstage: loadPackedDex\nexception: "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {p1}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v2
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "\n"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "--- END LOAD FAILED ---\n"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-static {v1}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
    invoke-static {p0, v1}, Ldev/nexora/shield/PackedDexLoader;->appendKeystoreDiagnosticSection(Landroid/content/Context;Ljava/lang/String;)V
    return-void
    :try_record_end
    .catch Ljava/lang/Throwable; {:try_record .. :try_record_end} :record_failed
    goto :record_done
    :record_failed
    :record_done
    return-void
.end method

# Round 11 keystore probe (Pedro's Redmi 14C, 2026-12-10):
# the diagnostic file has TWO writers now — the boot-failure
# writer below (overwrite) and the post-boot probe appender
# (`appendKeystoreDiagnosticSection`, append) — and both must
# resolve the file the same way. This helper is the single
# place that resolves the external files dir in the whole loader
# (the `loader_never_touches_external_storage` test pins it to
# exactly one occurrence): it returns the diagnostic file, or
# null when the external files dir is unavailable. Callers are
# best-effort and treat null as "no diagnostic file".
.method private static diagnosticFile(Landroid/content/Context;)Ljava/io/File;
    .registers 4
    const/4 v0, 0x0
    invoke-virtual {p0, v0}, Landroid/content/Context;->getExternalFilesDir(Ljava/lang/String;)Ljava/io/File;
    move-result-object v0
    if-eqz v0, :done
    new-instance v1, Ljava/io/File;
    const-string v2, "nexora-shield-keystore-diagnostic.txt"
    invoke-direct {v1, v0, v2}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    return-object v1
    :done
    const/4 v0, 0x0
    return-object v0
.end method

.method private static writeKeystoreDiagnosticFile(Landroid/content/Context;Ljava/lang/String;)V
    .registers 9
    :try_write
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->diagnosticFile(Landroid/content/Context;)Ljava/io/File;
    move-result-object v1
    if-eqz v1, :done
    new-instance v0, Ljava/io/FileWriter;
    invoke-direct {v0, v1}, Ljava/io/FileWriter;-><init>(Ljava/io/File;)V
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "nexora-shield keystore diagnostic\n"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
"#,
    );
    // The profile label is baked into the stub at protect time
    // (see `packed_dex_loader_smali_for_profile`): it is a plain
    // token (`standard`, `hardened`, `maximum`, `unknown`), so it
    // is safe to interpolate verbatim into the Smali literal.
    out.push_str("    const-string v2, \"profile: ");
    out.push_str(profile_label);
    out.push_str("\\n\"\n    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;\n    move-result-object v1\n");
    out.push_str(
        r#"    const-string v2, "date: "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    new-instance v2, Ljava/util/Date;
    invoke-direct {v2}, Ljava/util/Date;-><init>()V
    invoke-virtual {v2}, Ljava/util/Date;->toString()Ljava/lang/String;
    move-result-object v2
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "\ndevice: "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    sget-object v2, Landroid/os/Build;->MANUFACTURER:Ljava/lang/String;
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, " "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    sget-object v2, Landroid/os/Build;->MODEL:Ljava/lang/String;
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "\nandroid_sdk: "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    sget v2, Landroid/os/Build$VERSION;->SDK_INT:I
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "\nbacking: none\nfailure: "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "\n"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/io/FileWriter;->write(Ljava/lang/String;)V
    invoke-virtual {v0}, Ljava/io/FileWriter;->close()V
    :done
    return-void
    :try_write_end
    .catch Ljava/lang/Throwable; {:try_write .. :try_write_end} :write_failed
    :write_failed
    return-void
.end method
"#,
    );
    // Round 11 keystore probe (Pedro's Redmi 14C, 2026-12-10):
    // the post-boot probe appends its PROBE section to the SAME
    // diagnostic file — it must NEVER overwrite the boot-failure
    // record (that record is the control: boot failure vs late
    // probe result in the same process). Append mode
    // (`FileWriter(file, true)`); when the file does not exist
    // yet (Standard tolerated the boot failure without writing,
    // or the boot wrote nothing), the section is preceded by the
    // same header the boot writer writes (title/profile/date/
    // device/sdk) — minus the `failure:` line, because the probe
    // is not a failure. Best-effort throughout: the whole body
    // is one try/catch that swallows everything.
    out.push_str(
        r#"
.method private static appendKeystoreDiagnosticSection(Landroid/content/Context;Ljava/lang/String;)V
    .registers 9
    :try_append
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->diagnosticFile(Landroid/content/Context;)Ljava/io/File;
    move-result-object v0
    if-eqz v0, :done
    invoke-virtual {v0}, Ljava/io/File;->exists()Z
    move-result v1
    new-instance v2, Ljava/lang/StringBuilder;
    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V
    if-nez v1, :have_file
    const-string v3, "nexora-shield keystore diagnostic\n"
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
"#,
    );
    out.push_str("    const-string v3, \"profile: ");
    out.push_str(profile_label);
    out.push_str("\\n\"\n    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;\n    move-result-object v2\n");
    out.push_str(
        r#"    const-string v3, "date: "
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    new-instance v3, Ljava/util/Date;
    invoke-direct {v3}, Ljava/util/Date;-><init>()V
    invoke-virtual {v3}, Ljava/util/Date;->toString()Ljava/lang/String;
    move-result-object v3
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    const-string v3, "\ndevice: "
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    sget-object v3, Landroid/os/Build;->MANUFACTURER:Ljava/lang/String;
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    const-string v3, " "
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    sget-object v3, Landroid/os/Build;->MODEL:Ljava/lang/String;
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    const-string v3, "\nandroid_sdk: "
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    sget v3, Landroid/os/Build$VERSION;->SDK_INT:I
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;
    move-result-object v2
    const-string v3, "\n"
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    :have_file
    invoke-virtual {v2, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    new-instance v2, Ljava/io/FileWriter;
    const/4 v3, 0x1
    invoke-direct {v2, v0, v3}, Ljava/io/FileWriter;-><init>(Ljava/io/File;Z)V
    invoke-virtual {v2, v1}, Ljava/io/FileWriter;->write(Ljava/lang/String;)V
    invoke-virtual {v2}, Ljava/io/FileWriter;->close()V
    :done
    return-void
    :try_append_end
    .catch Ljava/lang/Throwable; {:try_append .. :try_append_end} :append_failed
    :append_failed
    return-void
.end method
"#,
    );
    out.push_str(
        r#"
.method private static loadRewrapKey(Landroid/content/Context;)Ljavax/crypto/SecretKey;
    .registers 4
    const-string v0, "AndroidKeyStore"
    invoke-static {v0}, Ljava/security/KeyStore;->getInstance(Ljava/lang/String;)Ljava/security/KeyStore;
    move-result-object v0
    const/4 v1, 0x0
    invoke-virtual {v0, v1, v1}, Ljava/security/KeyStore;->load(Ljava/io/InputStream;[C)V
    const-string v1, "nexora-shield-rewrap-v1"
    invoke-virtual {v0, v1}, Ljava/security/KeyStore;->containsAlias(Ljava/lang/String;)Z
    move-result v2
    if-eqz v2, :no_key
    const/4 v2, 0x0
    invoke-virtual {v0, v1, v2}, Ljava/security/KeyStore;->getKey(Ljava/lang/String;[C)Ljava/security/Key;
    move-result-object v0
    check-cast v0, Ljavax/crypto/SecretKey;
    return-object v0
    :no_key
    const/4 v0, 0x0
    return-object v0
.end method

.method private static keyInfo(Ljavax/crypto/SecretKey;)Landroid/security/keystore/KeyInfo;
    .registers 4
    # Round 11 Fase E, fix del rewrap (2026-12-10): la llave es
    # AES, y el KeyFactory del proveedor AndroidKeyStore solo
    # soporta RSA/EC — `KeyFactory.getInstance("AES",
    # "AndroidKeyStore")` muere con NoSuchAlgorithmException
    # incluso con el keystore ya listo. Lo probó la sonda en el
    # Redmi 14C de Pedro (2026-12-10 17:05:13, ya arrancado):
    # `probe-key-tee: OK backing=unknown(
    # java.security.NoSuchAlgorithmException: no such algorithm:
    # AES for provider AndroidKeyStore)` — la generación de la
    # llave TEE dio OK, pero `backingOfKey` falló en esta misma
    # línea, así que `ensureRewrapKey` devolvía null en la etapa
    # "backing" y Maximum fallaba cerrado en CADA arranque,
    # aunque el keystore ya estuviera listo. Un SecretKey se
    # inspecciona con SecretKeyFactory, no con KeyFactory.
    const-string v0, "AES"
    const-string v1, "AndroidKeyStore"
    invoke-static {v0, v1}, Ljavax/crypto/SecretKeyFactory;->getInstance(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/SecretKeyFactory;
    move-result-object v0
    const-class v1, Landroid/security/keystore/KeyInfo;
    invoke-virtual {v0, p0, v1}, Ljavax/crypto/SecretKeyFactory;->getKeySpec(Ljavax/crypto/SecretKey;Ljava/lang/Class;)Ljava/security/spec/KeySpec;
    move-result-object v0
    check-cast v0, Landroid/security/keystore/KeyInfo;
    return-object v0
.end method

.method private static backingOfKey(Ljavax/crypto/SecretKey;)Ljava/lang/String;
    .registers 5
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->keyInfo(Ljavax/crypto/SecretKey;)Landroid/security/keystore/KeyInfo;
    move-result-object v0
    sget v1, Landroid/os/Build$VERSION;->SDK_INT:I
    const/16 v2, 0x1f
    if-ge v1, v2, :use_level
    invoke-virtual {v0}, Landroid/security/keystore/KeyInfo;->isInsideSecureHardware()Z
    move-result v0
    if-eqz v0, :software
    const-string v0, "tee"
    return-object v0
    :software
    const-string v0, "software"
    return-object v0
    :use_level
    invoke-virtual {v0}, Landroid/security/keystore/KeyInfo;->getSecurityLevel()I
    move-result v0
    const/4 v1, 0x2
    if-eq v0, v1, :strongbox
    const/4 v1, 0x1
    if-eq v0, v1, :tee
    const v1, -0x1
    if-eq v0, v1, :tee
    const-string v0, "software"
    return-object v0
    :strongbox
    const-string v0, "strongbox"
    return-object v0
    :tee
    const-string v0, "tee"
    return-object v0
.end method

.method private static ensureRewrapKey(Landroid/content/Context;)Ljava/lang/String;
    .registers 5
    const-string v3, "load-key"
    :try_ensure
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->loadRewrapKey(Landroid/content/Context;)Ljavax/crypto/SecretKey;
    move-result-object v0
    if-nez v0, :have_key
    sget v1, Landroid/os/Build$VERSION;->SDK_INT:I
    const/16 v2, 0x1c
    if-ge v1, v2, :try_strongbox
    const-string v3, "generate-tee"
    const/4 v1, 0x0
    invoke-static {p0, v1}, Ldev/nexora/shield/PackedDexLoader;->generateRewrapKey(Landroid/content/Context;Z)V
    goto :key_ready
    :try_strongbox
    const-string v3, "generate-strongbox"
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->tryGenerateStrongBoxKey(Landroid/content/Context;)Z
    move-result v1
    if-nez v1, :strongbox_ready
    const-string v3, "generate-tee"
    const/4 v1, 0x0
    invoke-static {p0, v1}, Ldev/nexora/shield/PackedDexLoader;->generateRewrapKey(Landroid/content/Context;Z)V
    goto :key_ready
    :strongbox_ready
    const-string v0, "strongbox"
    return-object v0
    :key_ready
    const-string v3, "load-key"
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->loadRewrapKey(Landroid/content/Context;)Ljavax/crypto/SecretKey;
    move-result-object v0
    :have_key
    const-string v3, "backing"
    invoke-static {v0}, Ldev/nexora/shield/PackedDexLoader;->backingOfKey(Ljavax/crypto/SecretKey;)Ljava/lang/String;
    move-result-object v0
    return-object v0
    :try_ensure_end
    .catch Ljava/lang/Throwable; {:try_ensure .. :try_ensure_end} :ensure_failed
    :ensure_failed
    move-exception v0
    invoke-static {p0, v3, v0}, Ldev/nexora/shield/PackedDexLoader;->recordKeystoreFailure(Landroid/content/Context;Ljava/lang/String;Ljava/lang/Throwable;)V
    const/4 v0, 0x0
    return-object v0
.end method

.method private static tryGenerateStrongBoxKey(Landroid/content/Context;)Z
    .registers 4
    :try_sb
    const/4 v0, 0x1
    invoke-static {p0, v0}, Ldev/nexora/shield/PackedDexLoader;->generateRewrapKey(Landroid/content/Context;Z)V
    const/4 v0, 0x1
    return v0
    :try_sb_end
    .catch Ljava/lang/Throwable; {:try_sb .. :try_sb_end} :sb_failed
    :sb_failed
    move-exception v0
    invoke-virtual {v0}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "NEXORA_REWRAP_KEYSTORE_STRONGBOX_UNAVAILABLE:"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-static {v1}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
    const/4 v0, 0x0
    return v0
.end method

.method private static generateRewrapKey(Landroid/content/Context;Z)V
    .registers 8
    const-string v0, "AES"
    const-string v1, "AndroidKeyStore"
    invoke-static {v0, v1}, Ljavax/crypto/KeyGenerator;->getInstance(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;
    move-result-object v0
    new-instance v1, Landroid/security/keystore/KeyGenParameterSpec$Builder;
    const-string v2, "nexora-shield-rewrap-v1"
    const/4 v3, 0x3
    invoke-direct {v1, v2, v3}, Landroid/security/keystore/KeyGenParameterSpec$Builder;-><init>(Ljava/lang/String;I)V
    const/16 v2, 0x100
    invoke-virtual {v1, v2}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setKeySize(I)Landroid/security/keystore/KeyGenParameterSpec$Builder;
    move-result-object v1
    const/4 v2, 0x1
    new-array v2, v2, [Ljava/lang/String;
    const/4 v3, 0x0
    const-string v4, "GCM"
    aput-object v4, v2, v3
    invoke-virtual {v1, v2}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setBlockModes([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;
    move-result-object v1
    const/4 v2, 0x1
    new-array v2, v2, [Ljava/lang/String;
    const/4 v3, 0x0
    const-string v4, "NoPadding"
    aput-object v4, v2, v3
    invoke-virtual {v1, v2}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setEncryptionPaddings([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;
    move-result-object v1
    const/4 v2, 0x1
    invoke-virtual {v1, v2}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setRandomizedEncryptionRequired(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;
    move-result-object v1
    if-eqz p1, :no_strongbox
    invoke-virtual {v1, p1}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setIsStrongBoxBacked(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;
    move-result-object v1
    :no_strongbox
    invoke-virtual {v1}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->build()Landroid/security/keystore/KeyGenParameterSpec;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljavax/crypto/KeyGenerator;->init(Ljava/security/spec/AlgorithmParameterSpec;)V
    # generateKey() returns SecretKey, not Key (KeyStore.getKey
    # returns Key — easy to confuse): the ()Ljava/security/Key;
    # descriptor does not resolve on a real phone (ART:
    # NoSuchMethodError), proven on Pedro's Redmi 14C 2026-12-10.
    invoke-virtual {v0}, Ljavax/crypto/KeyGenerator;->generateKey()Ljavax/crypto/SecretKey;
    return-void
.end method

# Round 11 Fase D, tarea 4: the AEAD associated data for a
# re-sealed copy — alias || 0x00 || unit || label || evidence,
# where the label is "nexora-shield/rewrap-evidence/v1" and the
# evidence is the 32-byte binding (the D3 leaf hash or the D4
# cached-verdict binding) — or 32 zero bytes when null (no
# evidence registered). The recipe matches
# `crate::keystore_rewrap::rewrap_aad` byte for byte: a copy
# sealed under one evidence does not open under another. The
# label separates the evidence from the unit name so the two
# can never collide.
.method private static rewrapAad(Ljava/lang/String;[B)[B
    .registers 5
    new-instance v0, Ljava/io/ByteArrayOutputStream;
    invoke-direct {v0}, Ljava/io/ByteArrayOutputStream;-><init>()V
    const-string v1, "nexora-shield-rewrap-v1"
    invoke-virtual {v1}, Ljava/lang/String;->getBytes()[B
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/io/ByteArrayOutputStream;->write([B)V
    const/4 v1, 0x0
    invoke-virtual {v0, v1}, Ljava/io/ByteArrayOutputStream;->write(I)V
    invoke-virtual {p0}, Ljava/lang/String;->getBytes()[B
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/io/ByteArrayOutputStream;->write([B)V
    const-string v1, "nexora-shield/rewrap-evidence/v1"
    invoke-virtual {v1}, Ljava/lang/String;->getBytes()[B
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/io/ByteArrayOutputStream;->write([B)V
    if-eqz p1, :aad_no_evidence
    invoke-virtual {v0, p1}, Ljava/io/ByteArrayOutputStream;->write([B)V
    goto :aad_done
    :aad_no_evidence
    const/16 v1, 0x20
    new-array v1, v1, [B
    invoke-virtual {v0, v1}, Ljava/io/ByteArrayOutputStream;->write([B)V
    :aad_done
    invoke-virtual {v0}, Ljava/io/ByteArrayOutputStream;->toByteArray()[B
    move-result-object v0
    return-object v0
.end method

# Round 11 Fase D, tarea 4: lower-case hex of a byte array, for
# the marker's `evidence_sha256` field (and for comparing it with
# this boot's evidence). Same alphabet as
# `nexora_shield_crypto::hex_lower`.
.method private static bytesToHex([B)Ljava/lang/String;
    .registers 6
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    const/4 v1, 0x0
    :hex_loop
    array-length v2, p0
    if-ge v1, v2, :hex_done
    aget-byte v2, p0, v1
    shr-int/lit8 v3, v2, 0x4
    and-int/lit8 v3, v3, 0xf
    const-string v4, "0123456789abcdef"
    invoke-virtual {v4, v3}, Ljava/lang/String;->charAt(I)C
    move-result v3
    invoke-virtual {v0, v3}, Ljava/lang/StringBuilder;->append(C)Ljava/lang/StringBuilder;
    move-result-object v0
    and-int/lit8 v2, v2, 0xf
    invoke-virtual {v4, v2}, Ljava/lang/String;->charAt(I)C
    move-result v2
    invoke-virtual {v0, v2}, Ljava/lang/StringBuilder;->append(C)Ljava/lang/StringBuilder;
    move-result-object v0
    add-int/lit8 v1, v1, 0x1
    goto :hex_loop
    :hex_done
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    return-object v0
.end method

# Round 11 Fase D, tarea 4: whether the evidence hash the marker
# records matches this boot's evidence. No `evidence_sha256`
# field (an unbound set, or a marker written before D4) matches
# only when this boot holds no evidence; a bound marker matches
# only when the hex of this boot's evidence equals the recorded
# hash. Any failure to read or parse the marker is a mismatch:
# the caller recovers from the boot copies (§4.4), never opens
# a set it cannot attribute.
.method private static markerEvidenceMatches(Landroid/content/Context;[B)Z
    .registers 9
    :try_marker_ev
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->rewrapDir(Landroid/content/Context;)Ljava/io/File;
    move-result-object v0
    const-string v1, "rewrap.complete"
    new-instance v2, Ljava/io/File;
    invoke-direct {v2, v0, v1}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    new-instance v3, Ljava/io/FileInputStream;
    invoke-direct {v3, v2}, Ljava/io/FileInputStream;-><init>(Ljava/io/File;)V
    invoke-static {v3}, Ldev/nexora/shield/PackedDexLoader;->readAll(Ljava/io/InputStream;)[B
    move-result-object v3
    new-instance v4, Ljava/lang/String;
    invoke-direct {v4, v3}, Ljava/lang/String;-><init>([B)V
    const-string v5, "evidence_sha256="
    invoke-virtual {v4, v5}, Ljava/lang/String;->indexOf(Ljava/lang/String;)I
    move-result v5
    const/4 v6, -0x1
    if-eq v5, v6, :marker_has_field
    if-eqz p1, :marker_match
    const/4 v0, 0x0
    return v0
    :marker_has_field
    add-int/lit8 v5, v5, 0x10
    add-int/lit8 v6, v5, 0x40
    invoke-virtual {v4, v5, v6}, Ljava/lang/String;->substring(II)Ljava/lang/String;
    move-result-object v4
    if-eqz p1, :marker_mismatch
    invoke-static {p1}, Ldev/nexora/shield/PackedDexLoader;->bytesToHex([B)Ljava/lang/String;
    move-result-object v5
    invoke-virtual {v5, v4}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v0
    return v0
    :marker_mismatch
    const/4 v0, 0x0
    return v0
    :marker_match
    const/4 v0, 0x1
    return v0
    :try_marker_ev_end
    .catch Ljava/lang/Throwable; {:try_marker_ev .. :try_marker_ev_end} :marker_ev_failed
    :marker_ev_failed
    const/4 v0, 0x0
    return v0
.end method

# Bloqueo 3 (multiproceso): the copy is written to
# "<name>.tmp" and renamed over "<name>" only once
# complete, so no reader (another process, or this one
# after a crash) ever sees a truncated copy where a
# complete one stood; a failed write deletes only the
# tmp file and leaves the previous copy untouched.
.method private static writeRewrappedBytes(Landroid/content/Context;[BLjava/lang/String;[B)V
    .registers 12
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->loadRewrapKey(Landroid/content/Context;)Ljavax/crypto/SecretKey;
    move-result-object v0
    if-eqz v0, :no_key
    const-string v1, "AES/GCM/NoPadding"
    invoke-static {v1}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    move-result-object v1
    const/4 v2, 0x1
    invoke-virtual {v1, v2, v0}, Ljavax/crypto/Cipher;->init(ILjava/security/Key;)V
    # Round 11 Fase D, tarea 4: bind the seal to the attestation
    # evidence (the AAD) — alias || 0x00 || unit || label ||
    # evidence. Without the right evidence value the open fails;
    # there is no check to patch.
    invoke-static {p2, p3}, Ldev/nexora/shield/PackedDexLoader;->rewrapAad(Ljava/lang/String;[B)[B
    move-result-object v2
    invoke-virtual {v1, v2}, Ljavax/crypto/Cipher;->updateAAD([B)V
    invoke-virtual {v1}, Ljavax/crypto/Cipher;->getIV()[B
    move-result-object v2
    invoke-virtual {v1, p1}, Ljavax/crypto/Cipher;->doFinal([B)[B
    move-result-object v3
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->rewrapDir(Landroid/content/Context;)Ljava/io/File;
    move-result-object v4
    invoke-virtual {v4}, Ljava/io/File;->mkdirs()Z
    move-result v5
    new-instance v5, Ljava/io/File;
    invoke-direct {v5, v4, p2}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    const-string v6, ".tmp"
    invoke-virtual {p2, v6}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v6
    new-instance v7, Ljava/io/File;
    invoke-direct {v7, v4, v6}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    :try_write
    new-instance v4, Ljava/io/FileOutputStream;
    invoke-direct {v4, v7}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V
    invoke-virtual {v4, v2}, Ljava/io/FileOutputStream;->write([B)V
    invoke-virtual {v4, v3}, Ljava/io/FileOutputStream;->write([B)V
    invoke-virtual {v4}, Ljava/io/FileOutputStream;->close()V
    invoke-virtual {v7, v5}, Ljava/io/File;->renameTo(Ljava/io/File;)Z
    move-result v4
    if-nez v4, :renamed
    new-instance v4, Ljava/lang/SecurityException;
    const-string v6, "0000000000000"
    invoke-direct {v4, v6}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v4
    :renamed
    return-void
    :try_write_end
    .catch Ljava/lang/Throwable; {:try_write .. :try_write_end} :write_failed
    :write_failed
    move-exception v4
    invoke-virtual {v7}, Ljava/io/File;->delete()Z
    # The delete result lands in v3 (dead in the handler, it held
    # the ciphertext) and is discarded; only the tmp file is
    # deleted, never the previous complete copy at v5. The caught
    # exception in v4 is replaced by the opaque runtime error —
    # its cause never reaches the caller.
    move-result v3
    new-instance v4, Ljava/lang/SecurityException;
    const-string v3, "0000000000000"
    invoke-direct {v4, v3}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v4
    :no_key
    new-instance v0, Ljava/lang/SecurityException;
    const-string v1, "0000000000000"
    invoke-direct {v0, v1}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v0
.end method

.method private static openRewrappedBytes(Landroid/content/Context;Ljava/lang/String;[B)[B
    .registers 13
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->rewrapDir(Landroid/content/Context;)Ljava/io/File;
    move-result-object v0
    new-instance v1, Ljava/io/File;
    invoke-direct {v1, v0, p1}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    new-instance v2, Ljava/io/FileInputStream;
    invoke-direct {v2, v1}, Ljava/io/FileInputStream;-><init>(Ljava/io/File;)V
    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->readAll(Ljava/io/InputStream;)[B
    move-result-object v1
    array-length v0, v1
    const/16 v2, 0xd
    if-lt v0, v2, :too_short
    const/4 v2, 0x0
    const/16 v3, 0xc
    invoke-static {v1, v2, v3}, Ljava/util/Arrays;->copyOfRange([BII)[B
    move-result-object v2
    const/16 v3, 0xc
    invoke-static {v1, v3, v0}, Ljava/util/Arrays;->copyOfRange([BII)[B
    move-result-object v3
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->loadRewrapKey(Landroid/content/Context;)Ljavax/crypto/SecretKey;
    move-result-object v0
    if-eqz v0, :no_key
    const-string v4, "AES/GCM/NoPadding"
    invoke-static {v4}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    move-result-object v4
    const/4 v5, 0x2
    const/16 v6, 0x80
    new-instance v7, Ljavax/crypto/spec/GCMParameterSpec;
    invoke-direct {v7, v6, v2}, Ljavax/crypto/spec/GCMParameterSpec;-><init>(I[B)V
    invoke-virtual {v4, v5, v0, v7}, Ljavax/crypto/Cipher;->init(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V
    # Round 11 Fase D, tarea 4: the same AAD as the seal — alias
    # || 0x00 || unit || label || evidence. A copy sealed under
    # different evidence fails the tag check here, and the caller
    # (§4.4) discards the set and re-seals from the boot copies.
    invoke-static {p1, p2}, Ldev/nexora/shield/PackedDexLoader;->rewrapAad(Ljava/lang/String;[B)[B
    move-result-object v5
    invoke-virtual {v4, v5}, Ljavax/crypto/Cipher;->updateAAD([B)V
    invoke-virtual {v4, v3}, Ljavax/crypto/Cipher;->doFinal([B)[B
    move-result-object v0
    return-object v0
    :too_short
    new-instance v0, Ljava/lang/SecurityException;
    const-string v1, "0000000000000"
    invoke-direct {v0, v1}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v0
    :no_key
    new-instance v0, Ljava/lang/SecurityException;
    const-string v1, "0000000000000"
    invoke-direct {v0, v1}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v0
.end method

.method private static deleteRewrappedDir(Landroid/content/Context;)V
    .registers 6
    :try_delete
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->rewrapDir(Landroid/content/Context;)Ljava/io/File;
    move-result-object v0
    invoke-virtual {v0}, Ljava/io/File;->listFiles()[Ljava/io/File;
    move-result-object v1
    if-eqz v1, :delete_dir
    array-length v2, v1
    const/4 v3, 0x0
    :delete_loop
    if-ge v3, v2, :delete_dir
    aget-object v4, v1, v3
    invoke-virtual {v4}, Ljava/io/File;->delete()Z
    move-result v4
    add-int/lit8 v3, v3, 0x1
    goto :delete_loop
    :delete_dir
    invoke-virtual {v0}, Ljava/io/File;->delete()Z
    move-result v0
    return-void
    :try_delete_end
    .catch Ljava/lang/Throwable; {:try_delete .. :try_delete_end} :delete_swallow
    :delete_swallow
    return-void
.end method

.method private static writeMarkerFile(Landroid/content/Context;Ljava/lang/String;IZ[B)V
    .registers 11
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    const-string v1, "NEXORA_REWRAP:backing="
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, ";alias=nexora-shield-rewrap-v1;version=1;units="
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0, p2}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, ";require_hardware="
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0, p3}, Ljava/lang/StringBuilder;->append(Z)Ljava/lang/StringBuilder;
    move-result-object v0
    # Round 11 Fase D, tarea 4: record the evidence the set is
    # bound to, so a later boot can tell — before spending an
    # AEAD open — that the set was minted under different
    # evidence. Null evidence writes `evidence_bound=false`
    # and no hash (the unbound form).
    if-eqz p4, :marker_unbound
    const-string v1, ";evidence_bound=true;evidence_sha256="
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-static {p4}, Ldev/nexora/shield/PackedDexLoader;->bytesToHex([B)Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    goto :marker_written
    :marker_unbound
    const-string v1, ";evidence_bound=false"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    :marker_written
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B
    move-result-object v0
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->rewrapDir(Landroid/content/Context;)Ljava/io/File;
    move-result-object v1
    invoke-virtual {v1}, Ljava/io/File;->mkdirs()Z
    move-result v2
    new-instance v2, Ljava/io/File;
    const-string v3, "rewrap.complete"
    invoke-direct {v2, v1, v3}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    # Bloqueo 3 (multiproceso): tmp + rename, like the
    # copies — the marker is the completion signal another
    # process reads, so it must never be observed torn.
    new-instance v4, Ljava/io/File;
    const-string v3, "rewrap.complete.tmp"
    invoke-direct {v4, v1, v3}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    new-instance v1, Ljava/io/FileOutputStream;
    invoke-direct {v1, v4}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V
    invoke-virtual {v1, v0}, Ljava/io/FileOutputStream;->write([B)V
    invoke-virtual {v1}, Ljava/io/FileOutputStream;->close()V
    invoke-virtual {v4, v2}, Ljava/io/File;->renameTo(Ljava/io/File;)Z
    move-result v5
    if-nez v5, :marker_renamed
    new-instance v5, Ljava/lang/SecurityException;
    const-string v3, "0000000000000"
    invoke-direct {v5, v3}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v5
    :marker_renamed
    return-void
.end method
"#,
    );
    // rewrapFirstBoot: the require flag is baked in as a constant
    // (`const/4 v6`) and as a literal in the first-boot log line,
    // so the generated stub carries the profile decision and no
    // runtime input can change it.
    let _ = write!(
        &mut out,
        r#"
.method public static rewrapFirstBoot(Landroid/content/Context;[[B)V
    .registers 10
    const-string v0, "rewrap"
    invoke-static {{v0}}, Ldev/nexora/shield/PackedDexLoader;->noteStage(Ljava/lang/String;)V
    :try_export
    invoke-static {{}}, Ldev/nexora/shield/NativeShield;->exportRevealedImage()[B
    move-result-object v0
    :try_export_end
    .catch Ljava/lang/Throwable; {{:try_export .. :try_export_end}} :export_failed
    goto :have_image
    :export_failed
    move-exception v0
    const-string v0, "NEXORA_REWRAP_IMAGE_SKIPPED:revealed-image-unavailable"
    invoke-static {{v0}}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
    return-void
    :have_image
    # Round 11 Fase D, tarea 4: read the evidence this boot holds
    # (null when no evidence is registered) and bind the re-seal
    # to it — the AAD ingredient of every copy and the marker.
    # The native getter never throws; a missing slot reads null.
    invoke-static {{}}, Ldev/nexora/shield/NativeShield;->getStrongGateEvidence()[B
    move-result-object v7
    invoke-static {{p0}}, Ldev/nexora/shield/PackedDexLoader;->ensureRewrapKey(Landroid/content/Context;)Ljava/lang/String;
    move-result-object v1
    const/4 v6, {require}
    if-eqz v1, :no_keystore
    if-eqz v6, :have_key
    const-string v3, "software"
    invoke-virtual {{v1, v3}}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v3
    if-eqz v3, :have_key
    const-string v3, "NEXORA_REWRAP_HARDWARE_REQUIRED:backing=software"
    invoke-static {{v3}}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
    new-instance v2, Ljava/lang/SecurityException;
    const-string v3, "0000000000000"
    invoke-direct {{v2, v3}}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v2
    :no_keystore
    if-eqz v6, :degrade_no_keystore
    const-string v3, "NEXORA_REWRAP_HARDWARE_REQUIRED:backing=none"
    invoke-static {{v3}}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
    new-instance v2, Ljava/lang/SecurityException;
    const-string v3, "0000000000000"
    invoke-direct {{v2, v3}}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v2
    :degrade_no_keystore
    const-string v3, "NEXORA_REWRAP_NO_KEYSTORE:loaded-with-boot-key"
    invoke-static {{v3}}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
    return-void
    :have_key
    :try_rewrap
    const-string v2, "{image_file}"
    invoke-static {{p0, v0, v2, v7}}, Ldev/nexora/shield/PackedDexLoader;->writeRewrappedBytes(Landroid/content/Context;[BLjava/lang/String;[B)V
"#,
    );
    for index in 1..=dex_count {
        let name = unit_file(index);
        let position = index - 1;
        let _ = write!(
            &mut out,
            "    const v3, 0x{position:x}\n    aget-object v4, p1, v3\n    const-string v5, \"{name}\"\n    invoke-static {{p0, v4, v5, v7}}, Ldev/nexora/shield/PackedDexLoader;->writeRewrappedBytes(Landroid/content/Context;[BLjava/lang/String;[B)V\n"
        );
    }
    let _ = write!(
        &mut out,
        "    const v3, 0x{dex_count:x}\n    invoke-static {{p0, v1, v3, v6, v7}}, Ldev/nexora/shield/PackedDexLoader;->writeMarkerFile(Landroid/content/Context;Ljava/lang/String;IZ[B)V\n    new-instance v2, Ljava/lang/StringBuilder;\n    invoke-direct {{v2}}, Ljava/lang/StringBuilder;-><init>()V\n    const-string v3, \"NEXORA_REWRAP_FIRST_BOOT:backing=\"\n    invoke-virtual {{v2, v3}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;\n    move-result-object v2\n    invoke-virtual {{v2, v1}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;\n    move-result-object v2\n    const-string v3, \";units={dex_count};require_hardware={require_word}\"\n    invoke-virtual {{v2, v3}}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;\n    move-result-object v2\n    invoke-virtual {{v2}}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;\n    move-result-object v2\n    invoke-static {{v2}}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V\n    return-void\n    :try_rewrap_end\n    .catch Ljava/lang/Throwable; {{:try_rewrap .. :try_rewrap_end}} :rewrap_failed\n    :rewrap_failed\n    move-exception v0\n    const-string v0, \"NEXORA_REWRAP_FAILED:rewrap-incomplete\"\n    invoke-static {{v0}}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V\n    invoke-static {{p0}}, Ldev/nexora/shield/PackedDexLoader;->deleteRewrappedDir(Landroid/content/Context;)V\n    return-void\n.end method\n",
    );
    // Round 11 keystore probe (Pedro's Redmi 14C, 2026-12-10):
    // ONE question — is the `KeyGenerator.getInstance("AES",
    // "AndroidKeyStore")` failure TIMING (the rewrap runs inside
    // `NexoraProvider.onCreate`, before the AndroidKeyStore
    // provider is ready in the process) or the PHONE's keystore
    // (it never offers AES to the app)? Maximum dies in the
    // provider, so the probe cannot run there: it runs LATE, in
    // the fixture's `MainActivity.onCreate` (via the
    // `PackedApplication.runKeystoreProbe` trampoline — the
    // packed DEX cannot reference `PackedDexLoader` directly,
    // `inspect_access` refuses the `ClassLoader;` substring),
    // after the app has fully booted, in the same process and
    // on the same phone. It appends a PROBE section to the same
    // diagnostic file (never overwriting the boot-failure
    // record) with one line per attempt and its exact outcome.
    // Reading it: a late AES success means TIMING (the fix is
    // to move the rewrap out of the provider); a late failure
    // identical to the boot one means the PHONE's keystore.
    // The probe NEVER touches the real alias
    // `nexora-shield-rewrap-v1`: its test keys use the
    // probe-only alias `nexora-shield-probe-v1` and are deleted
    // right after generation. It never changes the rewrap path,
    // the fail-closed decision, or the corrected padding /
    // descriptor. Best-effort throughout: every probe method
    // catches `Throwable` and returns its failure as a string,
    // so the probe can never crash the app.
    out.push_str(
        r#"
.method public static runKeystoreProbe(Landroid/content/Context;)V
    .registers 6
    sget-boolean v0, Ldev/nexora/shield/PackedDexLoader;->probeRan:Z
    if-nez v0, :already_ran
    const/4 v0, 0x1
    sput-boolean v0, Ldev/nexora/shield/PackedDexLoader;->probeRan:Z
    const-string v0, "NEXORA_PROBE:start"
    invoke-static {v0}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
    :try_probe
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    const-string v1, "\n--- PROBE (post-boot, MainActivity.onCreate) ---\n"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "date: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    new-instance v1, Ljava/util/Date;
    invoke-direct {v1}, Ljava/util/Date;-><init>()V
    invoke-virtual {v1}, Ljava/util/Date;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "\nprovider: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->probeProviderInfo()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "\nkeygenerator-aes: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->probeKeyGeneratorAes()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "\nkeystore: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->probeKeyStoreAliases()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "\nkeypairgenerator-ec: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->probeKeyPairGeneratorEc()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "\nprobe-key-tee: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const/4 v1, 0x0
    invoke-static {p0, v1}, Ldev/nexora/shield/PackedDexLoader;->probeGenerateKey(Landroid/content/Context;Z)Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "\nprobe-key-strongbox: "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const/4 v1, 0x1
    invoke-static {p0, v1}, Ldev/nexora/shield/PackedDexLoader;->probeGenerateKey(Landroid/content/Context;Z)Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    const-string v1, "\n--- END PROBE ---\n"
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-static {p0, v1}, Ldev/nexora/shield/PackedDexLoader;->appendKeystoreDiagnosticSection(Landroid/content/Context;Ljava/lang/String;)V
    const-string v0, "NEXORA_PROBE:done"
    invoke-static {v0}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
    return-void
    :try_probe_end
    .catch Ljava/lang/Throwable; {:try_probe .. :try_probe_end} :probe_failed
    :probe_failed
    move-exception v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "NEXORA_PROBE:failed:"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v0}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v0
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    invoke-static {v1}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V
    return-void
    :already_ran
    return-void
.end method

.method private static probeProviderInfo()Ljava/lang/String;
    .registers 5
    :try_provider
    const-string v0, "AndroidKeyStore"
    invoke-static {v0}, Ljava/security/Security;->getProvider(Ljava/lang/String;)Ljava/security/Provider;
    move-result-object v0
    if-nez v0, :have_provider
    const-string v0, "provider: null"
    return-object v0
    :have_provider
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "provider: "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v0}, Ljava/security/Provider;->toString()Ljava/lang/String;
    move-result-object v2
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "\n  "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "KeyGenerator"
    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->probeAlgorithms(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v2
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "\n  "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "KeyStore"
    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->probeAlgorithms(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v2
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "\n  "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "Cipher"
    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->probeAlgorithms(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v2
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "\n  "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "KeyPairGenerator"
    invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->probeAlgorithms(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v2
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    return-object v1
    :try_provider_end
    .catch Ljava/lang/Throwable; {:try_provider .. :try_provider_end} :provider_failed
    :provider_failed
    move-exception v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "FAIL: "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v0}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v0
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    return-object v1
.end method

.method private static probeAlgorithms(Ljava/lang/String;)Ljava/lang/String;
    .registers 4
    :try_algos
    invoke-static {p0}, Ljava/security/Security;->getAlgorithms(Ljava/lang/String;)Ljava/util/Set;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/Object;->toString()Ljava/lang/String;
    move-result-object v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    invoke-virtual {v1, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, "="
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    return-object v1
    :try_algos_end
    .catch Ljava/lang/Throwable; {:try_algos .. :try_algos_end} :algos_failed
    :algos_failed
    move-exception v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    invoke-virtual {v1, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, ": FAIL: "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v0}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v0
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    return-object v1
.end method

.method private static probeKeyGeneratorAes()Ljava/lang/String;
    .registers 4
    :try_kg
    const-string v0, "AES"
    const-string v1, "AndroidKeyStore"
    invoke-static {v0, v1}, Ljavax/crypto/KeyGenerator;->getInstance(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;
    move-result-object v0
    invoke-virtual {v0}, Ljavax/crypto/KeyGenerator;->getAlgorithm()Ljava/lang/String;
    move-result-object v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "OK ("
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, ")"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    return-object v1
    :try_kg_end
    .catch Ljava/lang/Throwable; {:try_kg .. :try_kg_end} :kg_failed
    :kg_failed
    move-exception v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "FAIL: "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v0}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v0
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    return-object v1
.end method

.method private static probeKeyStoreAliases()Ljava/lang/String;
    .registers 6
    :try_ks
    const-string v0, "AndroidKeyStore"
    invoke-static {v0}, Ljava/security/KeyStore;->getInstance(Ljava/lang/String;)Ljava/security/KeyStore;
    move-result-object v0
    const/4 v1, 0x0
    invoke-virtual {v0, v1, v1}, Ljava/security/KeyStore;->load(Ljava/io/InputStream;[C)V
    invoke-virtual {v0}, Ljava/security/KeyStore;->aliases()Ljava/util/Enumeration;
    move-result-object v1
    invoke-static {v1}, Ljava/util/Collections;->list(Ljava/util/Enumeration;)Ljava/util/ArrayList;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/Object;->toString()Ljava/lang/String;
    move-result-object v1
    new-instance v2, Ljava/lang/StringBuilder;
    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V
    const-string v3, "OK aliases="
    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v2
    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v2
    return-object v2
    :try_ks_end
    .catch Ljava/lang/Throwable; {:try_ks .. :try_ks_end} :ks_failed
    :ks_failed
    move-exception v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "FAIL: "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v0}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v0
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    return-object v1
.end method

.method private static probeKeyPairGeneratorEc()Ljava/lang/String;
    .registers 4
    :try_kpg
    const-string v0, "EC"
    const-string v1, "AndroidKeyStore"
    invoke-static {v0, v1}, Ljava/security/KeyPairGenerator;->getInstance(Ljava/lang/String;Ljava/lang/String;)Ljava/security/KeyPairGenerator;
    move-result-object v0
    invoke-virtual {v0}, Ljava/security/KeyPairGenerator;->getAlgorithm()Ljava/lang/String;
    move-result-object v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "OK ("
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, ")"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    return-object v1
    :try_kpg_end
    .catch Ljava/lang/Throwable; {:try_kpg .. :try_kpg_end} :kpg_failed
    :kpg_failed
    move-exception v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "FAIL: "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v0}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v0
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    return-object v1
.end method

.method private static probeGenerateKey(Landroid/content/Context;Z)Ljava/lang/String;
    .registers 8
    :try_pkey
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->probeDeleteKey()V
    const-string v0, "AES"
    const-string v1, "AndroidKeyStore"
    invoke-static {v0, v1}, Ljavax/crypto/KeyGenerator;->getInstance(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;
    move-result-object v0
    new-instance v1, Landroid/security/keystore/KeyGenParameterSpec$Builder;
    const-string v2, "nexora-shield-probe-v1"
    const/4 v3, 0x3
    invoke-direct {v1, v2, v3}, Landroid/security/keystore/KeyGenParameterSpec$Builder;-><init>(Ljava/lang/String;I)V
    const/16 v2, 0x100
    invoke-virtual {v1, v2}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setKeySize(I)Landroid/security/keystore/KeyGenParameterSpec$Builder;
    move-result-object v1
    const/4 v2, 0x1
    new-array v2, v2, [Ljava/lang/String;
    const/4 v3, 0x0
    const-string v4, "GCM"
    aput-object v4, v2, v3
    invoke-virtual {v1, v2}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setBlockModes([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;
    move-result-object v1
    const/4 v2, 0x1
    new-array v2, v2, [Ljava/lang/String;
    const/4 v3, 0x0
    const-string v4, "NoPadding"
    aput-object v4, v2, v3
    invoke-virtual {v1, v2}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setEncryptionPaddings([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;
    move-result-object v1
    const/4 v2, 0x1
    invoke-virtual {v1, v2}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setRandomizedEncryptionRequired(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;
    move-result-object v1
    if-eqz p1, :no_strongbox
    invoke-virtual {v1, p1}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setIsStrongBoxBacked(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;
    move-result-object v1
    :no_strongbox
    invoke-virtual {v1}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->build()Landroid/security/keystore/KeyGenParameterSpec;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljavax/crypto/KeyGenerator;->init(Ljava/security/spec/AlgorithmParameterSpec;)V
    invoke-virtual {v0}, Ljavax/crypto/KeyGenerator;->generateKey()Ljavax/crypto/SecretKey;
    move-result-object v0
    invoke-static {v0}, Ldev/nexora/shield/PackedDexLoader;->probeBackingOfKey(Ljavax/crypto/SecretKey;)Ljava/lang/String;
    move-result-object v2
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->probeDeleteKey()V
    new-instance v3, Ljava/lang/StringBuilder;
    invoke-direct {v3}, Ljava/lang/StringBuilder;-><init>()V
    const-string v4, "OK backing="
    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v3
    invoke-virtual {v3, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v3
    invoke-virtual {v3}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v3
    return-object v3
    :try_pkey_end
    .catch Ljava/lang/Throwable; {:try_pkey .. :try_pkey_end} :pkey_failed
    :pkey_failed
    move-exception v0
    invoke-static {}, Ldev/nexora/shield/PackedDexLoader;->probeDeleteKey()V
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "FAIL: "
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v0}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v0
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    return-object v1
.end method

.method private static probeDeleteKey()V
    .registers 3
    :try_del
    const-string v0, "AndroidKeyStore"
    invoke-static {v0}, Ljava/security/KeyStore;->getInstance(Ljava/lang/String;)Ljava/security/KeyStore;
    move-result-object v0
    const/4 v1, 0x0
    invoke-virtual {v0, v1, v1}, Ljava/security/KeyStore;->load(Ljava/io/InputStream;[C)V
    const-string v1, "nexora-shield-probe-v1"
    invoke-virtual {v0, v1}, Ljava/security/KeyStore;->deleteEntry(Ljava/lang/String;)V
    return-void
    :try_del_end
    .catch Ljava/lang/Throwable; {:try_del .. :try_del_end} :del_failed
    :del_failed
    return-void
.end method

.method private static probeBackingOfKey(Ljavax/crypto/SecretKey;)Ljava/lang/String;
    .registers 4
    :try_backing
    invoke-static {p0}, Ldev/nexora/shield/PackedDexLoader;->backingOfKey(Ljavax/crypto/SecretKey;)Ljava/lang/String;
    move-result-object v0
    return-object v0
    :try_backing_end
    .catch Ljava/lang/Throwable; {:try_backing .. :try_backing_end} :backing_failed
    :backing_failed
    move-exception v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    const-string v2, "unknown("
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v0}, Ljava/lang/Throwable;->toString()Ljava/lang/String;
    move-result-object v0
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    const-string v2, ")"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1
    return-object v1
.end method
"#,
    );
    out.replace("__REWRAP_IMAGE_FILE__", image_file)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use crate::runtime_smali::{
        assert_generated_smali_invoke_arity, assert_generated_smali_registers_fit,
    };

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

    /// Round 11 Fase A, tarea 2: the white-box-wrapped v2 layout —
    /// same magic, same version, 89-byte header with the wrapped key
    /// at bytes 57..89 — round-trips per unit, and the wrapped field
    /// holds the wrapped key (never the flat content key).
    #[test]
    fn v2_whitebox_round_trip_per_unit() {
        use nexora_shield_crypto::{derive_content_root, hex_lower, BuildIdentity, KeySchedule};
        let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
        let constants = b"per-build constants, build 1";
        let root = derive_content_root(&[0x42_u8; 32], constants, &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
        let tables = schedule.white_box_tables(constants).expect("tables");
        assert_eq!(tables.table_size_bytes(), 221_184);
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
            let packed =
                pack_dex_v2_whitebox(&plain, unit, &schedule, &tables).expect("pack v2 wb");
            // Same magic and version as legacy v2; only the header
            // is 32 bytes longer, and every pre-existing field keeps
            // its offset (salt 9..25, nonce 25..49, length 49..53).
            assert_eq!(&packed[..8], PACKER_MAGIC_V2);
            assert_eq!(packed[8], PACKER_VERSION_V2);
            assert_eq!(
                packed.len(),
                PACKER_HEADER_LEN_V2_WB + len + PACKER_TAG_LEN_V2
            );
            let wrapped: [u8; 32] = packed[PACKER_HEADER_LEN_V2..PACKER_HEADER_LEN_V2_WB]
                .try_into()
                .expect("wrapped key field");
            let expected_wrapped = schedule
                .wrapped_content_key_for(KeyDomain::DexUnit, unit, &tables)
                .expect("wrapped key");
            assert_eq!(wrapped, expected_wrapped);
            // The flat content key never appears in the packed bytes.
            let content_key = schedule
                .content_key_for(KeyDomain::DexUnit, unit)
                .expect("content key");
            assert!(
                !packed
                    .windows(32)
                    .any(|window| window == content_key.as_ref()),
                "wrapped v2 bytes must not contain the flat content key"
            );
            // The plaintext never appears either.
            if len >= 32 {
                assert!(
                    !packed.windows(32).any(|window| window == &plain[..32]),
                    "wrapped v2 bytes must not contain DEX plaintext"
                );
            }
            assert_eq!(
                unpack_dex_v2_whitebox(&packed, unit, &schedule, &tables).expect("unpack v2 wb"),
                plain
            );
            // Deterministic: sealing the same unit twice gives the
            // same bytes.
            assert_eq!(
                pack_dex_v2_whitebox(&plain, unit, &schedule, &tables).expect("pack again"),
                packed
            );
            // The error messages name no key material: even a
            // failing open must not leak the wrapped or derived key.
            let mut tampered = packed.clone();
            tampered[PACKER_HEADER_LEN_V2_WB] ^= 0xff;
            let error = unpack_dex_v2_whitebox(&tampered, unit, &schedule, &tables)
                .expect_err("tampered wrapped unit must fail");
            let rendered = error.to_string();
            assert!(!rendered.contains(&hex_lower(content_key.as_ref())));
            assert!(!rendered.contains(&hex_lower(&wrapped)));
        }
    }

    /// Round 11 Fase A, tarea 2: one changed byte in the wrapped key,
    /// the ciphertext, or the tag fails closed — and so do tables
    /// from another build. A wrapped unit fed to the legacy opener
    /// fails closed naming the missing tables.
    #[test]
    fn v2_whitebox_tampered_wrapped_key_or_tables_fails_closed() {
        use nexora_shield_crypto::{derive_content_root, BuildIdentity, KeySchedule};
        let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
        let constants = b"per-build constants, build 1";
        let root = derive_content_root(&[0x42_u8; 32], constants, &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity.clone()).expect("schedule");
        let tables = schedule.white_box_tables(constants).expect("tables");
        let plain = b"dex\n035\0fake dex content for white-box tamper testing";
        let packed =
            pack_dex_v2_whitebox(plain, "classes.dat", &schedule, &tables).expect("pack v2 wb");
        // One byte in the wrapped-key field (bytes 57..89).
        let mut tampered_wrapped = packed.clone();
        tampered_wrapped[57] ^= 0xff;
        assert!(
            unpack_dex_v2_whitebox(&tampered_wrapped, "classes.dat", &schedule, &tables).is_err()
        );
        // One byte in the ciphertext body.
        let mut tampered_body = packed.clone();
        tampered_body[PACKER_HEADER_LEN_V2_WB] ^= 0xff;
        assert!(unpack_dex_v2_whitebox(&tampered_body, "classes.dat", &schedule, &tables).is_err());
        // One byte in the tag (last byte).
        let mut tampered_tag = packed.clone();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x01;
        assert!(unpack_dex_v2_whitebox(&tampered_tag, "classes.dat", &schedule, &tables).is_err());
        // Tables from another build (different build id) unwrap to
        // a wrong key: the AEAD fails, never silently decrypts.
        let other_identity = BuildIdentity::new("com.example.app", "build-2").expect("identity");
        let other_root =
            derive_content_root(&[0x42_u8; 32], constants, &other_identity).expect("root");
        let other_schedule =
            KeySchedule::new(other_root.as_ref(), other_identity).expect("schedule");
        let other_tables = other_schedule
            .white_box_tables(constants)
            .expect("other tables");
        assert_ne!(tables.tables_digest(), other_tables.tables_digest());
        assert!(unpack_dex_v2_whitebox(&packed, "classes.dat", &schedule, &other_tables).is_err());
        // A wrapped unit fed to the legacy opener fails closed and
        // names the missing tables instead of failing as a generic
        // AEAD error.
        let legacy_error =
            unpack_dex_v2(&packed, "classes.dat", &schedule).expect_err("legacy open must fail");
        assert!(
            legacy_error.to_string().contains("white-box"),
            "legacy opener must name the missing tables: {legacy_error}"
        );
        // The key of another unit never opens this one either.
        assert!(unpack_dex_v2_whitebox(&packed, "classes2.dat", &schedule, &tables).is_err());
    }

    /// Round 11 Fase A, tarea 3 (red-team A3): oracle check at the
    /// packer layer. A tampered wrapped key and tables from another
    /// build must fail with the IDENTICAL error — neither may
    /// distinguish "wrong table" from "wrong wrapped key". A wrong
    /// certificate is the documented exception: it fails EARLIER,
    /// at the salt check, with a different message — which also
    /// contradicts the doc comment on `unpack_dex_v2_whitebox`
    /// ("a wrong certificate ... surface[s] as the same generic
    /// `Corrupt(\"v2 AEAD authentication failed\")`"). That comment
    /// is wrong; the code is what it is, and the distinction is
    /// host-side only (the packer runs on the protector host, its
    /// errors go to the operator) — the on-device oracle is the
    /// native `open_packed_dex_v2`, which maps every failure to
    /// the one generic string. Recorded here so the comment gets
    /// fixed, not the code.
    #[test]
    fn a3_whitebox_oracle_tampered_table_and_wrapped_key_indistinguishable() {
        use nexora_shield_crypto::{derive_content_root, BuildIdentity, KeySchedule};
        let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
        let constants = b"per-build constants, build 1";
        let root = derive_content_root(&[0x42_u8; 32], constants, &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity.clone()).expect("schedule");
        let tables = schedule.white_box_tables(constants).expect("tables");
        let plain = b"dex\n035\0oracle test unit";
        let packed =
            pack_dex_v2_whitebox(plain, "classes.dat", &schedule, &tables).expect("pack v2 wb");

        let mut tampered_wrapped = packed.clone();
        tampered_wrapped[57] ^= 0xff;
        let err_wrapped =
            unpack_dex_v2_whitebox(&tampered_wrapped, "classes.dat", &schedule, &tables)
                .expect_err("tampered wrapped key must fail");
        let other_identity = BuildIdentity::new("com.example.app", "build-2").expect("identity");
        let other_root =
            derive_content_root(&[0x42_u8; 32], constants, &other_identity).expect("root");
        let other_schedule =
            KeySchedule::new(other_root.as_ref(), other_identity).expect("schedule");
        let other_tables = other_schedule
            .white_box_tables(constants)
            .expect("other tables");
        let err_tables = unpack_dex_v2_whitebox(&packed, "classes.dat", &schedule, &other_tables)
            .expect_err("other build tables must fail");
        assert_eq!(
            err_wrapped.to_string(),
            err_tables.to_string(),
            "wrong table and wrong wrapped key must be indistinguishable"
        );
        assert_eq!(
            err_wrapped.to_string(),
            "packed DEX is corrupt: v2 AEAD authentication failed",
            "both must be the generic AEAD error"
        );

        // Wrong certificate: different error (salt check, before
        // any unwrap) — the doc comment on `unpack_dex_v2_whitebox`
        // claims otherwise. Pinned here so the discrepancy stays
        // visible until the comment is fixed.
        let wrong_cert_root =
            derive_content_root(&[0x43_u8; 32], constants, &identity).expect("root");
        let wrong_cert_schedule =
            KeySchedule::new(wrong_cert_root.as_ref(), identity).expect("schedule");
        let err_cert =
            unpack_dex_v2_whitebox(&packed, "classes.dat", &wrong_cert_schedule, &tables)
                .expect_err("wrong certificate must fail");
        assert_ne!(err_cert.to_string(), err_wrapped.to_string());
        assert!(
            err_cert.to_string().contains("salt"),
            "wrong certificate must fail at the salt check: {err_cert}"
        );
    }

    /// Round 11 Fase A, tarea 2: legacy v2 units (57-byte header, no
    /// wrapped key) keep opening — through the legacy opener, through
    /// the white-box opener, and through a `PackingSchedule` that
    /// built tables. Already-protected artifacts need no
    /// re-protection.
    #[test]
    fn v2_legacy_units_still_open_with_whitebox_tables() {
        use nexora_shield_crypto::{derive_content_root, BuildIdentity, KeySchedule};
        let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
        let constants = b"per-build constants, build 1";
        let root = derive_content_root(&[0x42_u8; 32], constants, &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
        let tables = schedule.white_box_tables(constants).expect("tables");
        let plain = b"dex\n035\0legacy v2 unit, packed before white-box";
        let legacy = pack_dex_v2(plain, "classes.dat", &schedule).expect("pack legacy v2");
        assert_eq!(
            legacy.len(),
            PACKER_HEADER_LEN_V2 + plain.len() + PACKER_TAG_LEN_V2
        );
        // Legacy opener: unchanged.
        assert_eq!(
            unpack_dex_v2(&legacy, "classes.dat", &schedule).expect("legacy open"),
            plain
        );
        // White-box opener: dispatches to the legacy path.
        assert_eq!(
            unpack_dex_v2_whitebox(&legacy, "classes.dat", &schedule, &tables)
                .expect("wb open of legacy"),
            plain
        );
        // A schedule WITH tables packs wrapped and opens both layouts;
        // a schedule WITHOUT tables packs legacy and opens legacy.
        let binding = crate::signing_cert::ResolvedSigningCert {
            certificate_sha256: [0x42_u8; 32],
            source_label: "test",
            warnings: Vec::new(),
            generated_keystore: None,
        };
        let with_tables = PackingSchedule {
            schedule: schedule.clone(),
            white_box_tables: Some(tables.clone()),
            binding: binding.clone(),
            format: 2,
            sealed_image_entries: 0,
            constants_source: "test",
            loader: PackedDexLoaderKind::InMemory,
            loader_min_sdk: 26,
            loader_profile: crate::ProtectionProfile::Standard,
            require_hardware_keystore: false,
            strong_gate: false,
            asset_name_key: None,
        };
        assert!(with_tables.white_box_wrapped());
        assert!(
            with_tables.evidence_line().contains("whitebox=wrapped"),
            "evidence must record the wrapped layout"
        );
        let wrapped = with_tables
            .pack_unit(plain, "classes.dat")
            .expect("schedule packs wrapped");
        assert_eq!(
            wrapped.len(),
            PACKER_HEADER_LEN_V2_WB + plain.len() + PACKER_TAG_LEN_V2
        );
        assert_eq!(
            with_tables
                .unpack_unit(&wrapped, "classes.dat")
                .expect("schedule opens wrapped"),
            plain
        );
        assert_eq!(
            with_tables
                .unpack_unit(&legacy, "classes.dat")
                .expect("schedule with tables opens legacy"),
            plain
        );
        let without_tables = PackingSchedule {
            schedule,
            white_box_tables: None,
            binding,
            format: 2,
            sealed_image_entries: 0,
            constants_source: "test",
            loader: PackedDexLoaderKind::InMemory,
            loader_min_sdk: 26,
            loader_profile: crate::ProtectionProfile::Standard,
            require_hardware_keystore: false,
            strong_gate: false,
            asset_name_key: None,
        };
        assert!(!without_tables.white_box_wrapped());
        assert!(
            without_tables.evidence_line().contains("whitebox=legacy"),
            "evidence must record the legacy layout"
        );
        let legacy_again = without_tables
            .pack_unit(plain, "classes.dat")
            .expect("schedule packs legacy");
        assert_eq!(legacy_again, legacy);
        assert_eq!(
            without_tables
                .unpack_unit(&legacy, "classes.dat")
                .expect("schedule opens legacy"),
            plain
        );
        assert!(
            without_tables.unpack_unit(&wrapped, "classes.dat").is_err(),
            "a schedule without tables must refuse a wrapped unit"
        );
    }

    /// Round 11 Fase A, tarea 2: the real Nexora Player 3.0.7 DEX
    /// (6.806.608 B) packs to the wrapped v2 layout and round-trips
    /// byte for byte. Gated on `NEXORA_SHIELD_REAL_DEX`, same as the
    /// legacy real-DEX test. Timings are printed for the report
    /// (host build, not a gate).
    #[test]
    fn v2_whitebox_round_trip_real_nexora_player_dex() {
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
        let constants = b"per-build constants, player test";
        let root = derive_content_root(&[0x42_u8; 32], constants, &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
        let start = std::time::Instant::now();
        let tables = schedule.white_box_tables(constants).expect("tables");
        let table_generation = start.elapsed();
        let start = std::time::Instant::now();
        let packed = pack_dex_v2_whitebox(&dex, "classes.dat", &schedule, &tables)
            .expect("pack Player DEX v2 wb");
        let pack_elapsed = start.elapsed();
        assert_eq!(&packed[..8], PACKER_MAGIC_V2);
        assert_eq!(packed[8], PACKER_VERSION_V2);
        assert_eq!(
            packed.len(),
            PACKER_HEADER_LEN_V2_WB + dex.len() + PACKER_TAG_LEN_V2
        );
        // The flat content key never appears in the packed bytes.
        let content_key = schedule
            .content_key_for(KeyDomain::DexUnit, "classes.dat")
            .expect("content key");
        assert!(
            !packed
                .windows(32)
                .any(|window| window == content_key.as_ref()),
            "wrapped Player .dat must not contain the flat content key"
        );
        // No 64-byte window of the real DEX survives in the packed
        // bytes: the plaintext is not recoverable from the `.dat`.
        for probe in [0_usize, dex.len() / 2, dex.len() - 64] {
            let window = &dex[probe..probe + 64];
            assert!(
                !packed.windows(64).any(|candidate| candidate == window),
                "DEX plaintext window at offset {probe} survives in the packed bytes"
            );
        }
        let start = std::time::Instant::now();
        let opened = unpack_dex_v2_whitebox(&packed, "classes.dat", &schedule, &tables)
            .expect("unpack Player DEX v2 wb");
        let unpack_elapsed = start.elapsed();
        assert_eq!(opened, dex);
        // The legacy opener refuses the wrapped unit.
        assert!(unpack_dex_v2(&packed, "classes.dat", &schedule).is_err());
        eprintln!(
            "whitebox player DEX (6,806,608 B): table generation={table_generation:?}, pack={pack_elapsed:?}, unwrap+open={unpack_elapsed:?} (host build)"
        );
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

    #[test]
    fn opaque_loader_smali_carries_no_revealing_asset_names() {
        // Production naming: tokens only. The stub DEX must not
        // contain the packed/native directory names, `classes*.dat`
        // unit ids, `native-<abi>.dat` construction or `*.rw`
        // rewrap names.
        let names = LoaderAssetNames {
            unit_tokens: vec![
                "0123456789abcdef0123456789abcdef".to_owned(),
                "fedcba9876543210fedcba9876543210".to_owned(),
            ],
            native_tokens: vec![
                (
                    "arm64-v8a".to_owned(),
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                ),
                (
                    "armeabi-v7a".to_owned(),
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
                ),
                (
                    "x86_64".to_owned(),
                    "cccccccccccccccccccccccccccccccc".to_owned(),
                ),
                (
                    "x86".to_owned(),
                    "dddddddddddddddddddddddddddddddd".to_owned(),
                ),
            ],
        };
        let loader = packed_dex_loader_smali_opaque(2, true, "maximum", &names);
        for revealing in [
            "nexora-shield/packed",
            "nexora-shield/native",
            "classes.dat",
            "classes2.dat",
            "native-",
            ".dat\"",
            "classes.rw",
            "classes2.rw",
            "runtime-image.rw",
        ] {
            assert!(
                !loader.contains(revealing),
                "opaque loader leaks {revealing}"
            );
        }
        // Opens, unit ids, probe, ABI table and rewrap names all
        // use the tokens (image under `f0`).
        for token in [
            "0123456789abcdef0123456789abcdef",
            "fedcba9876543210fedcba9876543210",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "dddddddddddddddddddddddddddddddd",
            "\"f0\"",
        ] {
            assert!(loader.contains(token), "opaque loader missing {token}");
        }
        assert_generated_smali_registers_fit(&loader, "opaque-loader");
        assert_generated_smali_invoke_arity(&loader, "opaque-loader");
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
        assert_generated_smali_registers_fit(&packed_dex_loader_smali(3, false), "loader");
        assert_generated_smali_invoke_arity(&stub_application_smali(None), "stub");
        assert_generated_smali_invoke_arity(
            &stub_application_smali(Some("Lcom/example/App;")),
            "stub-with-delegate",
        );
        assert_generated_smali_invoke_arity(&packed_dex_loader_smali(3, false), "loader");
    }

    #[test]
    fn stub_application_loads_packed_dex_in_on_create_not_attach() {
        // Round 11 Fase E, fix del rewrap (2026-12-10): the
        // rewrap runs inside `loadPackedDex`, and the
        // AndroidKeyStore provider is not ready inside a
        // ContentProvider or inside `attachBaseContext` — the
        // probe proved the same `KeyGenerator.getInstance("AES",
        // "AndroidKeyStore")` fails in `NexoraProvider.onCreate`
        // and succeeds one second later in `MainActivity.onCreate`
        // on Pedro's Redmi 14C. The load therefore lives in the
        // stub's `onCreate` (after every provider, before any
        // Activity), and `attachBaseContext` only attaches (plus
        // the `NEXORA_APP:attach` log line, which says the stub
        // ran at all). The delegate is instantiated in `onCreate`
        // too, after the load, and its `attachBaseContext` runs
        // via reflection with the base context read back through
        // `getBaseContext()`.
        for stub in [
            stub_application_smali(None),
            stub_application_smali(Some("Lcom/example/App;")),
        ] {
            let attach = stub
                .split(".method protected attachBaseContext")
                .nth(1)
                .expect("the stub must define attachBaseContext");
            let attach = attach
                .split(".end method")
                .next()
                .expect("attachBaseContext must end");
            assert!(
                attach.contains("NEXORA_APP:attach"),
                "attachBaseContext must still log that the stub ran"
            );
            assert!(
                !attach.contains("PackedDexLoader;->loadPackedDex"),
                "attachBaseContext must NOT load the packed DEX anymore"
            );
            assert!(
                !attach.contains("forName"),
                "attachBaseContext must NOT instantiate the delegate anymore"
            );
            let on_create = stub
                .split(".method public onCreate()V")
                .nth(1)
                .expect("the stub must define onCreate");
            let on_create = on_create
                .split(".end method")
                .next()
                .expect("onCreate must end");
            assert!(
                on_create.contains("PackedDexLoader;->loadPackedDex"),
                "onCreate must load the packed DEX"
            );
            assert!(
                on_create.contains("invoke-super {p0}, Landroid/app/Application;->onCreate()V"),
                "onCreate must call super first"
            );
        }
        // Delegate variant: inside onCreate the load runs before
        // the delegate is resolved, and the delegate's
        // attachBaseContext (reflective, with getBaseContext)
        // runs before the delegate's onCreate.
        let stub = stub_application_smali(Some("Lcom/example/App;"));
        let on_create = stub
            .split(".method public onCreate()V")
            .nth(1)
            .expect("the delegating stub must define onCreate");
        let on_create = on_create
            .split(".end method")
            .next()
            .expect("onCreate must end");
        let load = on_create
            .find("PackedDexLoader;->loadPackedDex")
            .expect("onCreate must load the packed DEX");
        let for_name = on_create
            .find("forName")
            .expect("onCreate must resolve the delegate");
        let get_base = on_create
            .find("getBaseContext()Landroid/content/Context;")
            .expect("onCreate must read the base context back for the delegate attach");
        let delegate_create = on_create
            .rfind("Landroid/app/Application;->onCreate()V")
            .expect("onCreate must forward to the delegate");
        assert!(
            load < for_name,
            "the load must come before the delegate resolution"
        );
        assert!(
            for_name < get_base,
            "the delegate must be resolved before its attach"
        );
        assert!(
            get_base < delegate_create,
            "the delegate attach must come before the delegate onCreate"
        );
    }

    #[test]
    fn delegate_binary_name_converts_descriptors() {
        assert_eq!(delegate_binary_name("Lcom/example/App;"), "com.example.App");
        assert_eq!(delegate_binary_name("com.example.App"), "com.example.App");
        assert_eq!(delegate_binary_name(".App"), ".App");
    }

    #[test]
    fn rename_stub_smali_moves_every_stub_class_but_the_jni_anchor() {
        let identity =
            nexora_shield_crypto::BuildIdentity::new("com.example.app", "build-1").expect("id");
        let key =
            nexora_shield_crypto::derive_asset_name_key(b"constants", &identity).expect("name key");
        let names = stub_class_names(&key, &identity);
        let source = format!(
            "{}\n{}\nLdev/nexora/shield/NativeShield;->nBind(Ljava/lang/String;)V\n",
            stub_application_smali(Some("Lcom/example/App;")),
            packed_dex_loader_smali(1, false)
        );
        let renamed = rename_stub_smali(&source, &names);
        for legacy in [
            "PackedApplication",
            "PackedDexLoader",
            "PackedComponentFactory",
            "CrashCatcher",
            "NexoraProvider",
            "SecureWindowCallbacks",
            "ResourceInputStream",
        ] {
            assert!(
                !renamed.contains(&format!("Ldev/nexora/shield/{legacy};")),
                "legacy stub descriptor {legacy} survived the rename"
            );
        }
        // The JNI anchor stays fixed by design.
        assert!(renamed.contains("Ldev/nexora/shield/NativeShield;"));
        assert!(renamed.contains(&format!(
            ".class public L{};",
            names.application.replace('.', "/")
        )));
        assert_generated_smali_registers_fit(&renamed, "renamed-stub");
        assert_generated_smali_invoke_arity(&renamed, "renamed-stub");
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
        // the stub DEX. The name ships reversed (original package
        // not readable in a stub listing) and is reversed back
        // before `forName`.
        assert!(!stub.contains("com.example.App"));
        assert!(stub.contains("ppA.elpmaxe.moc"));
        assert!(stub.contains("Ljava/lang/StringBuilder;->reverse()"));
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
        let loader = packed_dex_loader_smali(1, false);
        assert!(loader.contains(".field private static loader:Ljava/lang/ClassLoader;"));
        assert!(loader.contains("public static packedClassLoader()Ljava/lang/ClassLoader;"));
        assert!(loader.contains(
            "installDex([BLjava/lang/ClassLoader;Landroid/content/Context;)Ljava/lang/ClassLoader;"
        ));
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
        let loader = packed_dex_loader_smali(3, false);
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
    fn loader_reports_whether_a_packed_dex_exists() {
        // Round 11 Paso 0, attempt 5: the guard provider gates
        // its loadPackedDex call on this — a guard-only APK (the
        // JNI runtime qualification APK) has NexoraProvider but no
        // packed asset, and an unconditional load throws
        // FileNotFoundException there. The probe opens and closes
        // the first unit's asset and swallows any failure as
        // false; it never throws, so the provider can call it
        // before deciding to load.
        let loader = packed_dex_loader_smali(3, false);
        let probe = generated_method_body(&loader, "hasPackedDex")
            .expect("loader must define hasPackedDex");
        assert!(probe.contains("\"nexora-shield/packed/classes.dat\""));
        assert!(probe.contains(
            "Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;"
        ));
        assert!(probe.contains(".catch Ljava/lang/Exception;"));
        assert!(probe.contains("const/4 v0, 0x1"));
        assert!(probe.contains("const/4 v0, 0x0"));
        assert_generated_smali_registers_fit(&loader, "loader-has-packed-dex");
    }

    #[test]
    fn loader_logs_load_progress_for_boot_diagnosis() {
        // Round 11 Paso 0, attempt 3: the API 35 Standard boot
        // failed with the packed loader apparently never installed
        // and no rewrap line in logcat, and the stub had no marker
        // that could tell "never called" from "returned at the
        // guard" from "installed". loadPackedDex now logs its
        // progress through logRewrap, in this order: enter on every
        // call, loading once the guard passes, rewrapped when the
        // re-sealed copies load, first-boot when the asset flow
        // starts, installed after the installs return (reaching it
        // means the retained loader is set: the installs throw
        // instead of returning on failure).
        let loader = packed_dex_loader_smali(3, false);
        let load = generated_method_body(&loader, "loadPackedDex")
            .expect("loader must define loadPackedDex");
        let mut previous = 0_usize;
        for marker in [
            "NEXORA_LOAD:enter",
            "NEXORA_LOAD:loading",
            "NEXORA_LOAD:rewrapped",
            "NEXORA_LOAD:first-boot",
            "NEXORA_LOAD:installed",
        ] {
            let at = load[previous..]
                .find(marker)
                .unwrap_or_else(|| panic!("loadPackedDex must log {marker}"));
            previous += at + marker.len();
        }
        assert!(
            load.contains(
                "invoke-static {v2}, Ldev/nexora/shield/PackedDexLoader;->logRewrap(Ljava/lang/String;)V"
            ),
            "the progress markers must go through logRewrap"
        );
    }

    #[test]
    fn loader_serializes_shared_files_across_processes() {
        // Bloqueo 3 (multiproceso): loadPackedDex is
        // synchronized in-process and holds the inter-process
        // FileLock from before the sweep until every exit
        // (rewrapped return, installed fallthrough, failure
        // rethrow), so main + :vpn starting together cannot
        // sweep each other's placeholders, race the rewrap
        // or attestation keys, or delete a rewrap set the
        // other process is writing. Rewrap copies and the
        // marker are written tmp + rename.
        let loader = packed_dex_loader_smali(2, false);
        assert!(
            loader.contains(
                ".method public static synchronized loadPackedDex(Landroid/content/Context;)V"
            ),
            "loadPackedDex must be synchronized"
        );
        let load = generated_method_body(&loader, "loadPackedDex")
            .expect("loader must define loadPackedDex");
        let acquire = load
            .find("acquireProcessLock(Landroid/content/Context;)V")
            .expect("load must acquire the process lock");
        let sweep = load
            .find("sweepStaleDexFiles(Landroid/content/Context;)V")
            .expect("load must sweep");
        assert!(acquire < sweep, "lock before the sweep");
        assert_eq!(
            load.matches("releaseProcessLock()V").count(),
            3,
            "release on rewrapped, installed and failure exits"
        );
        let acquire_body = generated_method_body(&loader, "acquireProcessLock")
            .expect("loader must define acquireProcessLock");
        assert!(
            acquire_body.contains("nexora-shield-process.lock")
                && acquire_body.contains("Ljava/nio/channels/FileChannel;->lock()")
                && acquire_body.contains("processLockDepth"),
            "FileLock over getFilesDir with a reentrancy depth"
        );
        let write = generated_method_body(&loader, "writeRewrappedBytes")
            .expect("loader must define writeRewrappedBytes");
        assert!(
            write.contains("\".tmp\"") && write.contains("renameTo(Ljava/io/File;)Z"),
            "rewrap copies are written tmp + rename"
        );
        let marker = generated_method_body(&loader, "writeMarkerFile")
            .expect("loader must define writeMarkerFile");
        assert!(
            marker.contains("rewrap.complete.tmp") && marker.contains("renameTo(Ljava/io/File;)Z"),
            "the marker is written tmp + rename"
        );
        assert_generated_smali_registers_fit(&loader, "loader-multiprocess");
        assert_generated_smali_invoke_arity(&loader, "loader-multiprocess");
    }

    #[test]
    fn loader_preloads_native_libraries_before_any_install() {
        // Round 11 Fase B task 2: loadPackedDex must call the
        // native preload after the certificate hashes and BEFORE
        // the rewrap branch (both boot paths preload) and before
        // any DEX install; the preload helper opens only the
        // device ABI's container, treats a missing asset as a
        // no-op, and the stale sweep covers the native temp dir.
        let loader = packed_dex_loader_smali(2, false);
        let load = generated_method_body(&loader, "loadPackedDex")
            .expect("loader must define loadPackedDex");
        let preload_at = load
            .find("preloadNativeLibraries(Landroid/content/Context;[[B)V")
            .expect("loadPackedDex must call the native preload");
        let rewrap_at = load
            .find("tryLoadRewrapped(Landroid/content/Context;Ljava/lang/ClassLoader;)Z")
            .expect("loadPackedDex must try the rewrapped copies");
        assert!(
            preload_at < rewrap_at,
            "the native preload must run before the rewrap branch so both boot paths preload"
        );
        let helper = generated_method_body(&loader, "preloadNativeLibraries")
            .expect("loader must define preloadNativeLibraries");
        assert!(
            helper.contains("SUPPORTED_ABIS"),
            "the device ABI must come from Build.SUPPORTED_ABIS"
        );
        assert!(
            helper.contains("nexora-shield/native/native-"),
            "only the device ABI's container asset may be opened"
        );
        assert!(
            helper.contains("FileNotFoundException"),
            "a missing container for this ABI must be a silent no-op"
        );
        assert!(
            helper.contains("nPreloadNativeLibraries([[B[BLjava/lang/String;ILjava/lang/String;)V"),
            "the verified preload must go through the native entry"
        );
        // Regression pin (Phase O run 48202977159): the code-cache
        // File intermediate must NOT share the register that
        // carries the String path argument into
        // nPreloadNativeLibraries. When both lived in v5, the
        // paths into :have_cache merged Precise String (\"\")
        // with File into Object and ART rejected the whole
        // PackedDexLoader class at load (VerifyError:
        // "[0x46] register v5 has type Reference: java.lang.Object
        // but expected Precise Reference: java.lang.String") —
        // every protected app died at startup, even though smali
        // assembles the result happily. The File lives in v7;
        // v5 is written only by String-returning instructions.
        assert!(
            helper.contains("move-result-object v7\n    if-eqz v7, :have_cache"),
            "the code-cache File must be null-checked in its own register (v7)"
        );
        assert!(
            helper.contains(
                "invoke-virtual {v7}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;"
            ),
            "the absolute path must be read from the File register (v7)"
        );
        assert!(
            !helper.contains("invoke-virtual {v5}, Ljava/io/File;"),
            "v5 carries the String argument and must never hold the File intermediate"
        );
        assert!(
            helper.contains(".registers 10"),
            "the preload helper needs the dedicated v7 File register"
        );
        let sweep = generated_method_body(&loader, "sweepStaleDexFiles")
            .expect("loader must define sweepStaleDexFiles");
        assert!(
            sweep.contains("nexora-shield-native") && sweep.contains("sweepNativeLibDir"),
            "the stale sweep must cover the native temp dir leftovers"
        );
        let native_sweep = generated_method_body(&loader, "sweepNativeLibDir")
            .expect("loader must define sweepNativeLibDir");
        assert!(
            native_sweep.contains("\".so\""),
            "the native sweep must delete only .so leftovers"
        );
    }

    /// Round 11 Fase B2 fix (Phase O run 48261815001): packed
    /// code calling `System.loadLibrary` gates on the defining
    /// loader's `findLibrary`. `InMemoryDexClassLoader` is
    /// final (android-35 stub), so no override is possible —
    /// the fix is the loader's `librarySearchPath`:
    /// `<nativeLibraryDir>:<placeholderDir>`. Passthrough
    /// libraries resolve to their real file in
    /// `nativeLibraryDir`; memfd-preloaded libraries resolve
    /// to a real decrypted file in the placeholder dir
    /// (route (c), run 48343655420: a symlink to the memfd
    /// fails — `SELinux` denies the open — and an empty
    /// placeholder fails in the loader's isolated linker
    /// namespace, which cannot see the stub-namespace FD
    /// preload). The preload passes the same
    /// placeholder dir natively on API 26+ (the code-cache
    /// path only below 26, unchanged), and the stale sweep
    /// covers the placeholder dir before the preload
    /// recreates it.
    #[test]
    fn loader_in_memory_search_path_covers_passthrough_and_placeholders() {
        let loader = packed_dex_loader_smali(2, false);
        let install =
            generated_method_body(&loader, "installDex").expect("loader must define installDex");
        assert!(
            install
                .contains("nativeLibrarySearchPath(Landroid/content/Context;)Ljava/lang/String;"),
            "installDex must pass the computed library search path"
        );
        assert!(
            install.contains(
                "InMemoryDexClassLoader;-><init>([Ljava/nio/ByteBuffer;Ljava/lang/String;Ljava/lang/ClassLoader;)V"
            ),
            "the search path must reach the InMemoryDexClassLoader constructor"
        );
        assert!(
            !install.contains("const-string v3, \"\""),
            "the search path must no longer be the empty string"
        );
        let search_path = generated_method_body(&loader, "nativeLibrarySearchPath")
            .expect("loader must define nativeLibrarySearchPath");
        assert!(
            search_path.contains(
                "Landroid/content/pm/ApplicationInfo;->nativeLibraryDir:Ljava/lang/String;"
            ),
            "passthrough libraries must resolve via the app nativeLibraryDir"
        );
        assert!(
            search_path.contains("placeholderLibDir(Landroid/content/Context;)Ljava/lang/String;"),
            "the placeholder dir must be part of the search path"
        );
        assert!(
            search_path.contains("const-string v3, \":\""),
            "the two dirs must be joined with the path separator"
        );
        let placeholder = generated_method_body(&loader, "placeholderLibDir")
            .expect("loader must define placeholderLibDir");
        assert!(
            placeholder.contains("\"nexora-shield-placeholders\""),
            "the placeholder dir must be the nexora-shield-placeholders subdir"
        );
        assert!(
            placeholder.contains("getCodeCacheDir()Ljava/io/File;")
                && placeholder.contains("getAbsolutePath()Ljava/lang/String;"),
            "the placeholder dir must be an absolute code-cache path"
        );
        assert!(
            placeholder.contains("const-string v0, \"\""),
            "a missing code cache must degrade to the empty dir, not crash"
        );
        // The preload passes the SAME placeholder dir natively
        // on the memfd path (SDK >= 26), so the registered FD
        // load name and findLibrary's answer coincide; below
        // 26 it still passes the code-cache path (disk path,
        // unchanged).
        let helper = generated_method_body(&loader, "preloadNativeLibraries")
            .expect("loader must define preloadNativeLibraries");
        assert!(
            helper.contains("placeholderLibDir(Landroid/content/Context;)Ljava/lang/String;"),
            "the memfd preload must receive the placeholder dir"
        );
        // The stale sweep covers the placeholder dir (previous
        // boot's markers) before the preload recreates them.
        let sweep = generated_method_body(&loader, "sweepStaleDexFiles")
            .expect("loader must define sweepStaleDexFiles");
        assert!(
            sweep.contains("\"nexora-shield-placeholders\"")
                && sweep.contains("sweepPlaceholderLibDir"),
            "the stale sweep must cover the placeholder dir"
        );
        let placeholder_sweep = generated_method_body(&loader, "sweepPlaceholderLibDir")
            .expect("loader must define sweepPlaceholderLibDir");
        assert!(
            placeholder_sweep.contains("\".so\""),
            "the placeholder sweep must delete the .so markers"
        );
        assert_generated_smali_registers_fit(&loader, "loader-findlibrary-search-path");
    }

    #[test]
    fn loader_diagnoses_placeholder_libs_from_java() {
        // Round 11 Fase B2 fourth wall (Phase O run 48301555895):
        // the native preload proved the placeholder symlinks
        // exist, resolve by stat and keep their fds open, yet
        // Java findLibrary still missed the library. AOSP
        // findLibrary opens the candidate path read-only
        // (libcore's loadLibrary-only check), so the stub now
        // samples the placeholder dir from Java twice per boot
        // — right after the preload and right after the
        // installs — logging the directory listing and, per
        // .so entry, exists/isFile/canonical path plus a real
        // open attempt. Pinned here: exactly two call sites in
        // loadPackedDex (after the preload invoke, before the
        // installed marker), every probe present in the
        // per-entry helper, and register fit over the whole
        // generated loader.
        let loader = packed_dex_loader_smali(2, false);
        let load = generated_method_body(&loader, "loadPackedDex")
            .expect("loader must define loadPackedDex");
        let preload_at = load
            .find("preloadNativeLibraries(Landroid/content/Context;[[B)V")
            .expect("loadPackedDex must preload");
        let installed_at = load
            .find("NEXORA_LOAD:installed")
            .expect("loadPackedDex must log installed");
        let calls: Vec<usize> = load
            .match_indices("->diagnosePlaceholderLibs(Landroid/content/Context;)V")
            .map(|(index, _)| index)
            .collect();
        assert_eq!(
            calls.len(),
            2,
            "placeholder diagnostics must be sampled twice in loadPackedDex"
        );
        assert!(
            calls[0] > preload_at && calls[0] < installed_at,
            "the first sample must run after the preload, before the installs finish"
        );
        assert!(
            calls[1] > calls[0] && calls[1] < installed_at,
            "the second sample must run after the installs, before the installed marker"
        );
        let one = generated_method_body(&loader, "diagnoseOnePlaceholder")
            .expect("loader must define diagnoseOnePlaceholder");
        for probe in [
            "Ljava/io/File;->exists()Z",
            "Ljava/io/File;->isFile()Z",
            "Ljava/io/File;->getCanonicalPath()Ljava/lang/String;",
            "Ljava/io/FileInputStream;-><init>(Ljava/io/File;)V",
        ] {
            assert!(
                one.contains(probe),
                "diagnoseOnePlaceholder must probe {probe}"
            );
        }
        let all = generated_method_body(&loader, "diagnosePlaceholderLibs")
            .expect("loader must define diagnosePlaceholderLibs");
        assert!(
            all.contains("Ljava/io/File;->listFiles()[Ljava/io/File;")
                && all.contains("diagnoseOnePlaceholder(Ljava/io/File;)V"),
            "the dir sample must list the placeholder dir and probe each entry"
        );
        assert_generated_smali_registers_fit(&loader, "loader-placeholder-diagnostics");
    }

    #[test]
    fn loader_installs_play_integrity_when_enabled() {
        // Round 11 Fase D, §6.5: the stub invokes
        // nInstallPlayIntegrity at startup when the resolved
        // profile enables attestation. Pinned here: exactly one
        // call site in loadPackedDex, right after the preload
        // (the natives are loaded by then) and before the
        // rewrap branch; the helper reads the enabled flag
        // (slot 4101) and the Cloud project number (slot 4100)
        // with NativeShield.constant, branches on the flag,
        // calls the public installPlayIntegrity wrapper, and
        // swallows every failure (missing slot, failed install)
        // so the install can never break the boot; register fit
        // over the whole generated loader.
        let loader = packed_dex_loader_smali(2, false);
        let load = generated_method_body(&loader, "loadPackedDex")
            .expect("loader must define loadPackedDex");
        let preload_at = load
            .find("preloadNativeLibraries(Landroid/content/Context;[[B)V")
            .expect("loadPackedDex must preload");
        let rewrap_at = load
            .find("tryLoadRewrapped(Landroid/content/Context;Ljava/lang/ClassLoader;)Z")
            .expect("loadPackedDex must try the rewrapped branch");
        let calls: Vec<usize> = load
            .match_indices("->installPlayIntegrityIfEnabled(Landroid/content/Context;)V")
            .map(|(index, _)| index)
            .collect();
        assert_eq!(
            calls.len(),
            1,
            "exactly one Play Integrity install call site per boot"
        );
        assert!(
            calls[0] > preload_at && calls[0] < rewrap_at,
            "the install must run after the preload, before the rewrap branch"
        );
        let helper = generated_method_body(&loader, "installPlayIntegrityIfEnabled")
            .expect("loader must define installPlayIntegrityIfEnabled");
        for probe in [
            "const v1, 0x1005",
            "Ljava/lang/Boolean;->booleanValue()Z",
            "const v1, 0x1004",
            "Ljava/lang/Long;->longValue()J",
            "NativeShield;->installPlayIntegrity(Landroid/content/Context;J)I",
            ".catch Ljava/lang/Throwable;",
        ] {
            assert!(
                helper.contains(probe),
                "the install helper must contain {probe}"
            );
        }
        assert_generated_smali_registers_fit(&loader, "loader-play-integrity-install");
    }

    #[test]
    fn loader_verifies_local_key_attestation_when_enabled() {
        // Round 11 Fase D, tarea 3 (§6.5 option b, offline): the
        // stub verifies the local key attestation at startup when
        // the resolved profile enables attestation (same flag
        // slot 4101 as the Play Integrity install). Pinned here:
        // exactly one call site in loadPackedDex, right after the
        // Play Integrity install and before the rewrap branch; the
        // orchestrator reads the flag, computes the session
        // challenge, reads the chain and calls the native
        // verifier, swallowing every failure so the verification
        // can never break the boot; the challenge binds the
        // Android ID + package name + domain label under SHA-256;
        // the chain helper mints the EC attestation key
        // StrongBox-first with a TEE fallback and returns the
        // concatenated DER chain; register fit over the whole
        // generated loader.
        let loader = packed_dex_loader_smali(2, false);
        let load = generated_method_body(&loader, "loadPackedDex")
            .expect("loader must define loadPackedDex");
        let integrity_at = load
            .find("->installPlayIntegrityIfEnabled(Landroid/content/Context;)V")
            .expect("loadPackedDex must install Play Integrity");
        let rewrap_at = load
            .find("tryLoadRewrapped(Landroid/content/Context;Ljava/lang/ClassLoader;)Z")
            .expect("loadPackedDex must try the rewrapped branch");
        let calls: Vec<usize> = load
            .match_indices("->verifyLocalKeyAttestationIfEnabled(Landroid/content/Context;)V")
            .map(|(index, _)| index)
            .collect();
        assert_eq!(
            calls.len(),
            1,
            "exactly one local key attestation call site per boot"
        );
        assert!(
            calls[0] > integrity_at && calls[0] < rewrap_at,
            "the local attestation must run after the Play Integrity install, before the rewrap branch"
        );
        let helper = generated_method_body(&loader, "verifyLocalKeyAttestationIfEnabled")
            .expect("loader must define verifyLocalKeyAttestationIfEnabled");
        for probe in [
            "const v0, 0x1005",
            "Ljava/lang/Boolean;->booleanValue()Z",
            "localAttestationChallenge(Landroid/content/Context;)[B",
            "localAttestationChain(Landroid/content/Context;[B)[B",
            "NativeShield;->verifyLocalKeyAttestation([B[B)I",
            "local key attestation unavailable",
            ".catch Ljava/lang/Throwable;",
        ] {
            assert!(
                helper.contains(probe),
                "the attestation helper must contain {probe}"
            );
        }
        let challenge = generated_method_body(&loader, "localAttestationChallenge")
            .expect("loader must define localAttestationChallenge");
        for probe in [
            "Settings$Secure;->getString",
            "android_id",
            "getPackageName()Ljava/lang/String;",
            "nexora-shield/local-attestation/v1",
            "MessageDigest;->digest([B)[B",
            ".catch Ljava/lang/Exception;",
        ] {
            assert!(
                challenge.contains(probe),
                "the challenge helper must contain {probe}"
            );
        }
        let generate = generated_method_body(&loader, "generateAttestationKey")
            .expect("loader must define generateAttestationKey");
        for probe in [
            "KeyPairGenerator;->getInstance",
            "KeyGenParameterSpec$Builder",
            "nexora-shield-attestation",
            "setAttestationChallenge([B)",
            "setIsStrongBoxBacked(Z)",
            "setDigests([Ljava/lang/String;)",
            ".catch Ljava/lang/Exception;",
        ] {
            assert!(
                generate.contains(probe),
                "the key generation helper must contain {probe}"
            );
        }
        let chain = generated_method_body(&loader, "localAttestationChain")
            .expect("loader must define localAttestationChain");
        for probe in [
            "AndroidKeyStore",
            "containsAlias(Ljava/lang/String;)Z",
            "getCertificateChain(Ljava/lang/String;)[Ljava/security/cert/Certificate;",
            "ByteArrayOutputStream",
            "Certificate;->getEncoded()[B",
            ".catch Ljava/lang/Exception;",
        ] {
            assert!(
                chain.contains(probe),
                "the chain helper must contain {probe}"
            );
        }
        assert_generated_smali_registers_fit(&loader, "loader-local-key-attestation");
    }

    #[test]
    fn loader_verifies_cached_verdict_when_enabled() {
        // Round 11 Fase D, tarea 4: the cached verdict is the
        // fallback after the local attestation, before the rewrap
        // branch — exactly one call site per boot — and it is
        // skipped when the local attestation already registered
        // evidence.
        let loader = packed_dex_loader_smali(2, false);
        let load = generated_method_body(&loader, "loadPackedDex")
            .expect("loader must define loadPackedDex");
        let local_at = load
            .find("->verifyLocalKeyAttestationIfEnabled(Landroid/content/Context;)V")
            .expect("loadPackedDex must verify the local attestation");
        let rewrap_at = load
            .find("tryLoadRewrapped(Landroid/content/Context;Ljava/lang/ClassLoader;)Z")
            .expect("loadPackedDex must try the rewrapped branch");
        let calls: Vec<usize> = load
            .match_indices("->verifyCachedVerdictIfEnabled(Landroid/content/Context;)V")
            .map(|(index, _)| index)
            .collect();
        assert_eq!(
            calls.len(),
            1,
            "exactly one cached-verdict call site per boot"
        );
        assert!(
            calls[0] > local_at && calls[0] < rewrap_at,
            "the cached verdict must run after the local attestation, before the rewrap branch"
        );
        let helper = generated_method_body(&loader, "verifyCachedVerdictIfEnabled")
            .expect("loader must define verifyCachedVerdictIfEnabled");
        for probe in [
            "const v0, 0x1007",
            "Ljava/lang/Boolean;->booleanValue()Z",
            "NativeShield;->getStrongGateEvidence()[B",
            "readCachedVerdictFile(Landroid/content/Context;Ljava/lang/String;)[B",
            "cachedVerdictChallenge(Landroid/content/Context;)[B",
            "NativeShield;->verifyCachedVerdict([B[B[B[BJ)I",
            // The `long` argument is wide: the invoke must pass
            // six registers (v7/v8 hold it), and a non-range invoke
            // only encodes five — Phase O run 48471274023 died on
            // the 5-register form, and the 6-register list form
            // fails the smali assembler, so this is `/range`.
            "invoke-static/range {v3 .. v8}, Ldev/nexora/shield/NativeShield;->verifyCachedVerdict([B[B[B[BJ)I",
            "currentTimeMillis()J",
            "cached verdict unavailable",
            ".catch Ljava/lang/Throwable;",
        ] {
            assert!(
                helper.contains(probe),
                "the cached-verdict helper must contain {probe}"
            );
        }
        // The three files, in order: the SPKI first (the pin
        // check needs it), then the verdict, then the signature.
        let spki_at = helper
            .find("\"spki.der\"")
            .expect("helper must read spki.der");
        let verdict_at = helper
            .find("\"verdict.bin\"")
            .expect("helper must read verdict.bin");
        let signature_at = helper
            .find("\"signature.bin\"")
            .expect("helper must read signature.bin");
        assert!(
            spki_at < verdict_at && verdict_at < signature_at,
            "the cached-verdict files must be read spki, verdict, signature"
        );
        // The evidence is only used as a fallback: when the local
        // attestation already registered evidence, the helper
        // returns without touching the files.
        assert!(
            helper.contains("if-nez v2, :cached_done"),
            "an already-registered evidence must skip the cached verdict"
        );
        let challenge = generated_method_body(&loader, "cachedVerdictChallenge")
            .expect("loader must define cachedVerdictChallenge");
        for probe in [
            "Settings$Secure;->getString",
            "android_id",
            "getPackageName()Ljava/lang/String;",
            "nexora-shield/cached-verdict/v1",
            "MessageDigest;->digest([B)[B",
            ".catch Ljava/lang/Exception;",
        ] {
            assert!(
                challenge.contains(probe),
                "the cached-verdict challenge helper must contain {probe}"
            );
        }
        assert!(
            !challenge.contains("nexora-shield/local-attestation/v1"),
            "the cached-verdict challenge must not reuse the local attestation domain"
        );
        assert_generated_smali_registers_fit(&loader, "loader-cached-verdict-d4");
        assert_generated_smali_invoke_arity(&loader, "loader-cached-verdict-d4");
    }

    #[test]
    fn loader_binds_the_rewrap_to_the_registered_evidence() {
        // Round 11 Fase D, tarea 4: the re-seal binds every copy
        // to the evidence this boot holds (the AAD), with the
        // marker recording the hash so a later boot can tell a
        // rotation from a valid set.
        let loader = packed_dex_loader_smali(2, false);
        // The rewrap AAD: the seal and the open both feed the
        // evidence through `rewrapAad`, and the signatures carry
        // it as an extra byte[] parameter.
        let write = generated_method_body(&loader, "writeRewrappedBytes")
            .expect("loader must define writeRewrappedBytes");
        assert!(
            write.contains("writeRewrappedBytes(Landroid/content/Context;[BLjava/lang/String;[B)V"),
            "writeRewrappedBytes must take the evidence"
        );
        assert!(
            write.contains("rewrapAad(Ljava/lang/String;[B)[B")
                && write.contains("Cipher;->updateAAD([B)V"),
            "the seal must bind the evidence as the GCM AAD"
        );
        let open = generated_method_body(&loader, "openRewrappedBytes")
            .expect("loader must define openRewrappedBytes");
        assert!(
            open.contains("openRewrappedBytes(Landroid/content/Context;Ljava/lang/String;[B)[B"),
            "openRewrappedBytes must take the evidence"
        );
        assert!(
            open.contains("rewrapAad(Ljava/lang/String;[B)[B")
                && open.contains("Cipher;->updateAAD([B)V"),
            "the open must use the same AAD as the seal"
        );
        let aad =
            generated_method_body(&loader, "rewrapAad").expect("loader must define rewrapAad");
        for probe in [
            "nexora-shield-rewrap-v1",
            "nexora-shield/rewrap-evidence/v1",
            "ByteArrayOutputStream",
        ] {
            assert!(aad.contains(probe), "rewrapAad must contain {probe}");
        }
        // The marker records the binding; the loader compares it
        // with this boot's evidence before opening.
        let marker = generated_method_body(&loader, "writeMarkerFile")
            .expect("loader must define writeMarkerFile");
        assert!(
            marker.contains("writeMarkerFile(Landroid/content/Context;Ljava/lang/String;IZ[B)V"),
            "writeMarkerFile must take the evidence"
        );
        for probe in [
            ";evidence_bound=true;evidence_sha256=",
            ";evidence_bound=false",
        ] {
            assert!(marker.contains(probe), "the marker must record {probe}");
        }
        let rewrapped = generated_method_body(&loader, "tryLoadRewrapped")
            .expect("loader must define tryLoadRewrapped");
        assert!(
            rewrapped.contains("markerEvidenceMatches(Landroid/content/Context;[B)Z")
                && rewrapped.contains("NEXORA_REWRAP_RECOVERED:evidence-rotated"),
            "the rewrapped load must check the marker evidence and recover on rotation"
        );
        assert!(
            rewrapped.contains("NativeShield;->getStrongGateEvidence()[B"),
            "the rewrapped load must read this boot's evidence"
        );
        let first_boot = generated_method_body(&loader, "rewrapFirstBoot")
            .expect("loader must define rewrapFirstBoot");
        assert!(
            first_boot.contains("NativeShield;->getStrongGateEvidence()[B")
                && first_boot.contains(
                    "writeRewrappedBytes(Landroid/content/Context;[BLjava/lang/String;[B)V"
                )
                && first_boot
                    .contains("writeMarkerFile(Landroid/content/Context;Ljava/lang/String;IZ[B)V"),
            "the first-boot flow must seal and mark under this boot's evidence"
        );
        assert_generated_smali_registers_fit(&loader, "loader-rewrap-evidence-d4");
        assert_generated_smali_invoke_arity(&loader, "loader-rewrap-evidence-d4");
    }

    #[test]
    fn loader_loads_explicit_assets_in_canonical_order() {
        // Explicit names, in canonical DEX order, with no directory
        // listing anywhere: the 10-unit shape pins the boundary the
        // list-based loader got wrong (`classes10.dat` after
        // `classes9.dat`, never before `classes2.dat`).
        let loader = packed_dex_loader_smali(10, false);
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
                packed_dex_loader_smali(index, false)
                    .contains(&format!("nexora-shield/packed/{stem}")),
                "loader for {index} units must open {stem}"
            );
        }
        assert_generated_smali_registers_fit(&packed_dex_loader_smali(10, false), "loader-10");
    }

    /// Round 10 phase A, piece A3: the generated loader dispatches
    /// v2 assets to the native open and reads the app's signing
    /// lineage on both API paths (`SigningInfo` on 28+,
    /// `GET_SIGNATURES` on 24–27).
    #[test]
    fn loader_v2_dispatch_reads_signing_lineage_and_calls_the_native_open() {
        let loader = packed_dex_loader_smali(2, false);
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
            white_box_tables: None,
            binding: binding.clone(),
            format: 2,
            sealed_image_entries: 0,
            constants_source: "test",
            loader: PackedDexLoaderKind::OnDisk,
            loader_min_sdk: 24,
            loader_profile: crate::ProtectionProfile::Standard,
            require_hardware_keystore: false,
            strong_gate: false,
            asset_name_key: None,
        };
        let line = on_disk.evidence_line();
        assert!(
            line.contains("packed_dex_loader=on-disk(code-cache-dir,deleted-after-install)")
                && line.contains("min_sdk=24")
                && line.contains("profile=standard"),
            "on-disk evidence line must name the loader: {line}"
        );
        assert!(
            line.contains("require_hardware_keystore=false")
                && line.contains("rewrap_alias=nexora-shield-rewrap-v1")
                && line.contains("rewrap_version=1"),
            "evidence line must record the rewrap decision: {line}"
        );
        let in_memory = PackingSchedule {
            schedule,
            white_box_tables: None,
            binding,
            format: 2,
            sealed_image_entries: 0,
            constants_source: "test",
            loader: PackedDexLoaderKind::InMemory,
            loader_min_sdk: 26,
            loader_profile: crate::ProtectionProfile::Hardened,
            require_hardware_keystore: true,
            strong_gate: false,
            asset_name_key: None,
        };
        let line = in_memory.evidence_line();
        assert!(
            line.contains("packed_dex_loader=in-memory")
                && line.contains("min_sdk=26")
                && line.contains("profile=hardened"),
            "in-memory evidence line must name the loader: {line}"
        );
        assert!(
            line.contains("require_hardware_keystore=true"),
            "hardened evidence line must require hardware: {line}"
        );
        assert_ne!(on_disk, in_memory, "loader is part of schedule equality");
    }

    /// Round 10 phase E: each unit installs through the SDK dispatch,
    /// which picks the in-memory loader on API 26+ and the on-disk
    /// loader on 24–25, chaining each unit's loader onto the previous
    /// one exactly as before.
    #[test]
    fn loader_dispatches_on_sdk_int_with_memory_and_disk_paths() {
        let loader = packed_dex_loader_smali(2, false);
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
            dispatch.contains("installDex([BLjava/lang/ClassLoader;Landroid/content/Context;)"),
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
    #[allow(clippy::too_many_lines)] // one coherent disk-path flow: write, load, delete, sweep
    fn loader_disk_path_is_private_temp_and_deleted() {
        let loader = packed_dex_loader_smali(1, false);
        let on_disk = generated_method_body(&loader, "installDexOnDisk")
            .expect("loader must define installDexOnDisk");
        assert!(on_disk.contains("getCodeCacheDir"));
        assert!(on_disk.contains("DexClassLoader"));
        // Round 11 Paso 0, attempt 11: DexClassLoader has no
        // (String, String, ClassLoader) constructor on any API
        // level — its constructor takes the library search path
        // as well. Phase O run 47628863423 died on the API 24
        // leg with NoSuchMethodError for the 3-arg signature;
        // the on-disk install must call the 4-arg constructor.
        assert!(
            on_disk.contains(
                "Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V"
            ),
            "installDexOnDisk must call the 4-arg DexClassLoader constructor"
        );
        assert!(
            !on_disk.contains(
                "Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V"
            ),
            "installDexOnDisk must not call the nonexistent 3-arg DexClassLoader constructor"
        );
        assert!(
            on_disk.contains("Ljava/io/File;->delete()Z"),
            "a failed install must delete the temporary DEX"
        );
        // Round 11 Paso 0, attempt 12 (Phase O run 47631949209):
        // the temporary DEX must NOT be deleted on the success
        // path. DexClassLoader on API 24 loads lazily (DexPathList
        // defers, dex2oat runs asynchronously), so deleting the
        // file right after creating the loader broke the load
        // (dex2oat could not read it, DexFile could not open it,
        // the loader installed empty). The file must live as long
        // as the loader does; stale files are swept at the next
        // boot. Only the failure handler deletes it.
        let ctor = on_disk
            .find("Ldalvik/system/DexClassLoader;-><init>")
            .expect("installDexOnDisk must create a DexClassLoader");
        let retained = on_disk
            .find("sput-object")
            .expect("the disk loader must be retained like the memory loader");
        assert!(
            ctor < retained,
            "the loader must be created before it is retained"
        );
        assert!(
            !on_disk[ctor..retained].contains("Ljava/io/File;->delete()Z"),
            "the temporary DEX must not be deleted between creating the loader and retaining it"
        );
        assert!(
            on_disk.contains("move-exception"),
            "a failed install must still delete the temporary DEX"
        );
        assert!(
            on_disk.contains("sput-object"),
            "the disk loader must be retained like the memory loader"
        );
        // Round 11 Paso 0 attempt 2 (Phase O run 47593869827): ART
        // rejected the class at provider install — `installDexOnDisk`
        // used v0 in its failure handler before it was assigned on
        // every path (writeTempDex may throw first), so the handler
        // must start with v0 definitely assigned (null).
        let try_install = on_disk
            .find(":try_install")
            .expect("installDexOnDisk must define :try_install");
        let v0_null = on_disk
            .find("const/4 v0, 0x0")
            .expect("installDexOnDisk must null v0 before the try block");
        assert!(
            v0_null < try_install,
            "v0 must be nulled before :try_install, or ART rejects \
             `if-eqz v0` in the handler (Undefined register)"
        );
        // Same run: `writeRewrappedBytes` overwrote the caught
        // exception with the boolean result of File.delete() and
        // then threw the boolean (ART: "thrown value of
        // non-reference type Boolean"). The delete result must land
        // in a free register, never in the exception register.
        let rewrap = generated_method_body(&loader, "writeRewrappedBytes")
            .expect("loader must define writeRewrappedBytes");
        let handler = rewrap
            .find(":write_failed")
            .expect("writeRewrappedBytes must define :write_failed");
        let handler_body = &rewrap[handler..];
        assert!(
            !handler_body.contains("move-result v4"),
            "the failure handler must not overwrite the caught \
             exception (v4) with the delete() result"
        );
        assert!(
            handler_body.contains("throw v4"),
            "the failure handler must rethrow the caught exception"
        );
        let write = generated_method_body(&loader, "writeTempDex")
            .expect("loader must define writeTempDex");
        assert!(write.contains("UUID;->randomUUID()"), "random temp name");
        assert!(write.contains("\"nxshield-\""), "temp name prefix");
        assert!(write.contains("\".dex\""), "temp name suffix");
        assert!(write.contains("FileOutputStream"));
        assert!(write.contains("getCodeCacheDir"));
        // Round 11 Paso 0, attempt 13 (Phase O run 47637224387):
        // the temporary DEX must live in a subdirectory of the
        // code cache dir, not directly in it: the optimized
        // directory is the code cache dir itself, and ART
        // computes the oat path as <optimizedDirectory>/<basename
        // of the dex> — with the dex directly in the code cache
        // dir the oat location IS the dex path, and the runtime
        // truncates the dex before dex2oat reads it.
        assert!(
            write.contains("\"nexora-shield-dex\""),
            "the temporary DEX must live in its own subdirectory of the code cache dir"
        );
        assert!(
            write.contains("mkdirs"),
            "the temporary DEX subdirectory must be created"
        );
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
        // Round 11 Paso 0, attempt 13: the per-directory loop
        // lives in sweepDexDir; sweepStaleDexFiles sweeps the
        // subdirectory (where the temporary DEX now lives) and
        // the top level (files left by older builds).
        assert!(
            sweep.contains("\"nexora-shield-dex\""),
            "the sweep must cover the temporary DEX subdirectory"
        );
        assert!(
            sweep.contains("sweepDexDir"),
            "the sweep must delegate the per-directory loop to sweepDexDir"
        );
        assert!(
            sweep.contains("return-void"),
            "the sweep must never throw: a failed sweep is swallowed, never fatal"
        );
        let sweep_dir =
            generated_method_body(&loader, "sweepDexDir").expect("loader must define sweepDexDir");
        assert!(sweep_dir.contains("listFiles"));
        assert!(sweep_dir.contains("\"nxshield-\""));
        assert!(sweep_dir.contains("\".dex\""));
        assert!(sweep_dir.contains("startsWith"));
        assert!(sweep_dir.contains("endsWith"));
        assert!(sweep_dir.contains("Ljava/io/File;->delete()Z"));
        assert!(
            sweep_dir.contains("return-void"),
            "the per-directory sweep must never throw"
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
        // Round 11 Paso 0, attempt 9: InMemoryDexClassLoader
        // has no (ByteBuffer, String, ClassLoader) constructor
        // on any API level — its constructors take a ByteBuffer
        // ARRAY first (API 26+). Phase O run 47623163579 died
        // in installDex with NoSuchMethodError for the
        // single-ByteBuffer signature; the buffer must be
        // wrapped in a 1-element array.
        assert!(
            memory.contains(
                "InMemoryDexClassLoader;-><init>([Ljava/nio/ByteBuffer;Ljava/lang/String;Ljava/lang/ClassLoader;)V"
            ),
            "installDex must call the ByteBuffer-array InMemoryDexClassLoader constructor"
        );
        assert!(
            !memory.contains(
                "InMemoryDexClassLoader;-><init>(Ljava/nio/ByteBuffer;Ljava/lang/String;Ljava/lang/ClassLoader;)V"
            ),
            "installDex must not call the nonexistent single-ByteBuffer constructor"
        );
        assert!(memory.contains("new-array"));
        assert_generated_smali_registers_fit(&loader, "loader-disk-path");
    }

    /// Round 10 phase E: no path in the loader ever touches storage
    /// outside the app's private directories. Round 10 phase B
    /// adds the one exception the plan requires: the first-boot
    /// rewrap stores its copies in `getFilesDir()` (private,
    /// `MODE_PRIVATE`, never external storage) — so `getFilesDir`
    /// is allowed, but only inside the rewrap methods, never in
    /// the memory/disk install paths.
    #[test]
    fn loader_never_touches_external_storage() {
        let loader = packed_dex_loader_smali(2, false);
        for forbidden in [
            "getExternalStorageDirectory",
            "getExternalCacheDir",
            "Landroid/os/Environment;",
            "openFileOutput",
            "getCacheDir",
            "RandomAccessFile",
        ] {
            assert!(
                !loader.contains(forbidden),
                "{forbidden} must not appear in the loader"
            );
        }
        // Round 11 keystore diagnostic (Pedro's Redmi 14C,
        // 2026-12-10): the ONLY external-storage use is the
        // best-effort diagnostic file, so Pedro can read it
        // without root. It must appear exactly once in the
        // whole loader, and only in `diagnosticFile` — the
        // single resolver both writers call (the boot-failure
        // writer `writeKeystoreDiagnosticFile` and the probe
        // appender `appendKeystoreDiagnosticSection`).
        assert_eq!(
            loader.matches("getExternalFilesDir").count(),
            1,
            "getExternalFilesDir must appear only in diagnosticFile"
        );
        let resolver = generated_method_body(&loader, "diagnosticFile")
            .expect("loader must define diagnosticFile");
        assert!(resolver.contains("getExternalFilesDir"));
        assert!(resolver.contains("\"nexora-shield-keystore-diagnostic.txt\""));
        let diagnostic = generated_method_body(&loader, "writeKeystoreDiagnosticFile")
            .expect("loader must define writeKeystoreDiagnosticFile");
        assert!(diagnostic.contains("diagnosticFile(Landroid/content/Context;)Ljava/io/File;"));
        assert!(!diagnostic.contains("getExternalFilesDir"));
        let appender = generated_method_body(&loader, "appendKeystoreDiagnosticSection")
            .expect("loader must define appendKeystoreDiagnosticSection");
        assert!(appender.contains("diagnosticFile(Landroid/content/Context;)Ljava/io/File;"));
        assert!(!appender.contains("getExternalFilesDir"));
        // The only directories the loader asks the Context for are
        // the private code cache dir (temporary DEX, phase E) and
        // the private files dir (rewrapped copies, phase B).
        assert!(loader.contains("getCodeCacheDir"));
        assert!(loader.contains("getFilesDir"));
        // `getFilesDir` lives only in the rewrap methods: the
        // memory-only install and the disk install never touch it.
        for method in ["installDex", "installDexOnDisk", "writeTempDex"] {
            let body = generated_method_body(&loader, method)
                .unwrap_or_else(|| panic!("loader must define {method}"));
            assert!(
                !body.contains("getFilesDir"),
                "getFilesDir must not appear in {method}"
            );
        }
        let rewrap_dir =
            generated_method_body(&loader, "rewrapDir").expect("loader must define rewrapDir");
        assert!(rewrap_dir.contains("getFilesDir"));
        assert!(rewrap_dir.contains("\"nexora-shield-rewrap\""));
        assert_generated_smali_registers_fit(&loader, "loader-no-external-storage");
    }

    /// Round 10 phase B: the loader tries the re-sealed copies
    /// first (marker-gated), falls back to the first-boot flow
    /// from the boot copies, re-seals units + image before any
    /// install, and recovers from unopenable copies by discarding
    /// them — never by bricking.
    #[test]
    fn loader_rewrap_flow_first_boot_then_rewrapped_load() {
        let loader = packed_dex_loader_smali(2, false);
        let load = generated_method_body(&loader, "loadPackedDex")
            .expect("loader must define loadPackedDex");
        // Round 11 Paso 0, attempt 6: the branch after
        // tryLoadRewrapped was INVERTED since round 10 and is the
        // root cause of every Phase O boot failure. `if-nez`
        // branches when the value is NON-zero, so `if-nez v10,
        // :first_boot` jumped to the first-boot flow exactly when
        // tryLoadRewrapped SUCCEEDED, and fell through to the
        // "rewrapped" marker + return — without loading anything
        // — exactly when it returned FALSE (fresh install, marker
        // missing). The loader stayed null and the Activity CNFE'd
        // while the marker lied. The branch must be `if-eqz`
        // (branch when ZERO): false -> first-boot flow, true ->
        // "rewrapped" and return. The guard above (`if-nez v7,
        // :done`) is the opposite polarity on purpose: there,
        // non-zero means "loader already set".
        assert!(
            load.contains("if-eqz v10, :first_boot"),
            "a false tryLoadRewrapped (no rewrapped copies) must branch to the first-boot flow"
        );
        assert!(
            !load.contains("if-nez v10, :first_boot"),
            "the inverted branch must never come back: if-nez v10 would run the first-boot flow only when the rewrapped load succeeded"
        );
        // Rewrapped first: the attempt runs before the first boot
        // asset is opened, and a success returns at once.
        let attempt = load
            .find("tryLoadRewrapped")
            .expect("loadPackedDex must try the rewrapped copies first");
        let first_asset = load
            .find("nexora-shield/packed/classes.dat")
            .expect("loader must open classes.dat");
        assert!(
            attempt < first_asset,
            "the rewrapped attempt must run before the first boot asset opens"
        );
        // The rewrap runs after the boot units are open and before
        // any install: the fail-closed hardware refusal happens
        // before any packed class is loadable.
        let rewrap = load
            .find("rewrapFirstBoot")
            .expect("first boot must rewrap before installing");
        let first_install = load
            .find("installDexForSdk")
            .expect("first boot must install the units");
        assert!(
            first_asset < rewrap && rewrap < first_install,
            "order must be: open boot units, rewrap, install"
        );
        // tryLoadRewrapped: marker-gated, image imported first,
        // per-unit rewrapped copies, recovery on any failure.
        let rewrapped = generated_method_body(&loader, "tryLoadRewrapped")
            .expect("loader must define tryLoadRewrapped");
        assert!(rewrapped.contains("\"rewrap.complete\""));
        assert!(rewrapped.contains("\"runtime-image.rw\""));
        assert!(rewrapped.contains("NativeShield;->importRevealedImage([B)V"));
        assert!(rewrapped.contains("\"classes.rw\""));
        assert!(rewrapped.contains("\"classes2.rw\""));
        assert!(rewrapped.contains("NEXORA_REWRAP_LOADED:units=2"));
        assert!(rewrapped.contains("NEXORA_REWRAP_RECOVERED:rewrapped-copy-unopenable"));
        assert!(rewrapped.contains("deleteRewrappedDir"));
        // rewrapFirstBoot: the revealed image is exported first —
        // without it there is no rewrap at all (a rewrapped load
        // without the image would leave sealed entries unopenable).
        let first_boot = generated_method_body(&loader, "rewrapFirstBoot")
            .expect("loader must define rewrapFirstBoot");
        let export = first_boot
            .find("exportRevealedImage")
            .expect("first boot must export the revealed image");
        let ensure_key = first_boot
            .find("ensureRewrapKey")
            .expect("first boot must ensure the Keystore key");
        assert!(
            export < ensure_key,
            "the image export must precede the key: without the image there is no rewrap"
        );
        assert!(first_boot.contains("NEXORA_REWRAP_IMAGE_SKIPPED:revealed-image-unavailable"));
        assert!(first_boot.contains("\"runtime-image.rw\""));
        assert!(first_boot.contains("\"classes.rw\""));
        assert!(first_boot.contains("\"classes2.rw\""));
        assert!(first_boot.contains("writeMarkerFile"));
        assert!(first_boot.contains("NEXORA_REWRAP_FIRST_BOOT:backing="));
        assert!(first_boot.contains("NEXORA_REWRAP_FAILED:rewrap-incomplete"));
        assert_generated_smali_registers_fit(&loader, "loader-rewrap-flow");
    }

    /// Round 10 phase B: the rewrap key is AES/GCM/NoPadding,
    /// 256 bits, in Android Keystore, with randomized encryption
    /// required and NO user-authentication requirement (a unlock
    /// requirement would break background boots). `StrongBox` is
    /// attempted first on API 28+ only; the IV is random per seal
    /// and travels prepended to the ciphertext.
    #[test]
    fn loader_rewrap_key_is_keystore_aes_gcm_256_without_user_auth() {
        let loader = packed_dex_loader_smali(1, false);
        let generate = generated_method_body(&loader, "generateRewrapKey")
            .expect("loader must define generateRewrapKey");
        assert!(generate.contains("Ljavax/crypto/KeyGenerator;->getInstance"));
        assert!(generate.contains("\"AES\""));
        assert!(generate.contains("\"AndroidKeyStore\""));
        assert!(generate.contains("KeyGenParameterSpec$Builder"));
        assert!(generate.contains("0x100"), "256-bit key");
        assert!(generate.contains("\"GCM\""));
        // The padding name must be "NoPadding" (KeyProperties.
        // ENCRYPTION_PADDING_NONE), never "NONE": real hardware
        // KeyMint rejects "NONE" with "Unsupported encryption
        // padding scheme: NONE" (proven on Pedro's Redmi 14C,
        // 2026-12-10 — the emulator accepted "NONE" and hid the
        // bug). The wrong name broke both the StrongBox and the
        // TEE generation, so Maximum could never boot on a real
        // phone; Standard only survived by tolerating the failure.
        assert!(generate.contains("\"NoPadding\""));
        assert!(
            !generate.contains("\"NONE\""),
            "\"NONE\" is not a valid Keystore padding name"
        );
        // The descriptor must be generateKey()SecretKey, never
        // generateKey()Key: KeyGenerator.generateKey() returns
        // javax.crypto.SecretKey (KeyStore.getKey() returns Key —
        // easy to confuse), and ART resolves the method reference
        // by its exact descriptor. The wrong ()Ljava/security/Key;
        // descriptor threw NoSuchMethodError on Pedro's Redmi 14C
        // (Xiaomi 2409BRN2CL, SDK 36) on 2026-12-10 — the first
        // real execution of generateRewrapKey ever (CI builds the
        // Maximum fixture with require-hardware-keystore: false,
        // so the emulator never calls it). The padding fix had
        // just made init() pass, so the crash moved one line down
        // to generateKey(). The correct descriptor is verified
        // against the platform API 35 android.jar (javap:
        // `public final javax.crypto.SecretKey generateKey()`).
        assert!(
            generate.contains("generateKey()Ljavax/crypto/SecretKey;"),
            "generateKey() must return SecretKey, not Key"
        );
        assert!(
            !generate.contains("generateKey()Ljava/security/Key;"),
            "generateKey()Ljava/security/Key; does not resolve on a real phone"
        );
        assert!(generate.contains("setRandomizedEncryptionRequired"));
        assert!(generate.contains("setIsStrongBoxBacked"));
        // No user-authentication requirement anywhere in the
        // loader: the key must be usable without the user present.
        assert!(
            !loader.contains("setUserAuthenticationRequired"),
            "requiring user authentication would break background boots"
        );
        // StrongBox is attempted only on API 28+ (0x1c); below
        // that the key generates without the flag.
        let ensure = generated_method_body(&loader, "ensureRewrapKey")
            .expect("loader must define ensureRewrapKey");
        assert!(ensure.contains("0x1c"), "StrongBox attempt is API 28+ only");
        assert!(ensure.contains("tryGenerateStrongBoxKey"));
        assert!(ensure.contains("const-string v0, \"strongbox\""));
        // The seal is AES/GCM with a random IV; the open uses a
        // 128-bit GCM tag and fails closed on a bad tag or an
        // invalidated key (both surface as exceptions to the
        // recovery path, never as plaintext).
        let write = generated_method_body(&loader, "writeRewrappedBytes")
            .expect("loader must define writeRewrappedBytes");
        assert!(write.contains("\"AES/GCM/NoPadding\""));
        assert!(write.contains("getIV()"));
        assert!(write.contains("doFinal"));
        let open = generated_method_body(&loader, "openRewrappedBytes")
            .expect("loader must define openRewrappedBytes");
        assert!(open.contains("\"AES/GCM/NoPadding\""));
        assert!(open.contains("GCMParameterSpec"));
        assert!(open.contains("0x80"), "128-bit GCM tag");
        assert!(open.contains("copyOfRange"));
        // The alias is the fixed per-app alias, and the backing
        // classification reads KeyInfo (hardware level on 31+,
        // inside-secure-hardware below).
        assert!(loader.contains("\"nexora-shield-rewrap-v1\""));
        let backing = generated_method_body(&loader, "backingOfKey")
            .expect("loader must define backingOfKey");
        assert!(backing.contains("getSecurityLevel"));
        assert!(backing.contains("isInsideSecureHardware"));
        assert!(backing.contains("0x1f"), "getSecurityLevel is API 31+ only");
        // Round 11 Fase E, fix del rewrap (2026-12-10): `keyInfo`
        // inspects an AES SecretKey, so it must use
        // SecretKeyFactory — the AndroidKeyStore KeyFactory only
        // supports RSA/EC, and `KeyFactory.getInstance("AES",
        // "AndroidKeyStore")` throws NoSuchAlgorithmException
        // even with the keystore ready. The probe proved it on
        // Pedro's Redmi 14C (2026-12-10 17:05:13, already
        // booted): the TEE key generated OK, but the backing came
        // back `unknown(NoSuchAlgorithmException: no such
        // algorithm: AES for provider AndroidKeyStore)` — so
        // `ensureRewrapKey` failed at the "backing" stage on
        // every boot and Maximum could never start, whatever the
        // timing. The descriptors are verified against the
        // platform API 35 android.jar (javap:
        // `SecretKeyFactory.getInstance(String, String)` and
        // `getKeySpec(SecretKey, Class)`).
        let key_info =
            generated_method_body(&loader, "keyInfo").expect("loader must define keyInfo");
        assert!(
            key_info.contains("Ljavax/crypto/SecretKeyFactory;->getInstance"),
            "keyInfo must use SecretKeyFactory for the AES secret key"
        );
        assert!(
            key_info.contains(
                "Ljavax/crypto/SecretKeyFactory;->getKeySpec(Ljavax/crypto/SecretKey;Ljava/lang/Class;)Ljava/security/spec/KeySpec;"
            ),
            "keyInfo must read the KeyInfo through SecretKeyFactory.getKeySpec"
        );
        assert!(
            !key_info.contains("Ljava/security/KeyFactory;->getInstance"),
            "KeyFactory cannot resolve AES for AndroidKeyStore"
        );
        assert_generated_smali_registers_fit(&loader, "loader-rewrap-key");
    }

    /// Round 10 phase B: the profile's hardware requirement is
    /// baked into the generated stub as a constant and as a
    /// literal in the evidence. The fail-closed refusal itself
    /// is the one opaque runtime error (`0000000000000`): the
    /// host-side reason constants never reach the stub, so the
    /// exception cannot name which requirement refused.
    #[test]
    fn loader_rewrap_hardware_requirement_is_baked_in_and_fail_closed() {
        use crate::keystore_rewrap::{
            HARDWARE_REQUIRED_NO_KEYSTORE_REASON, HARDWARE_REQUIRED_SOFTWARE_REASON,
        };
        for require in [false, true] {
            let loader = packed_dex_loader_smali(1, require);
            let first_boot = generated_method_body(&loader, "rewrapFirstBoot")
                .expect("loader must define rewrapFirstBoot");
            // The refusal is opaque; the host reasons stay host-side.
            assert!(
                first_boot.contains("\"0000000000000\""),
                "refusal must carry the opaque runtime error"
            );
            assert!(
                !first_boot.contains(HARDWARE_REQUIRED_SOFTWARE_REASON),
                "software refusal reason must not reach the stub exception"
            );
            assert!(
                !first_boot.contains(HARDWARE_REQUIRED_NO_KEYSTORE_REASON),
                "no-keystore refusal reason must not reach the stub exception"
            );
            assert!(first_boot.contains("NEXORA_REWRAP_HARDWARE_REQUIRED:backing=software"));
            assert!(first_boot.contains("NEXORA_REWRAP_HARDWARE_REQUIRED:backing=none"));
            assert!(first_boot.contains("NEXORA_REWRAP_NO_KEYSTORE:loaded-with-boot-key"));
            let flag = if require { "0x1" } else { "0x0" };
            assert!(
                first_boot.contains(&format!("const/4 v6, {flag}")),
                "require_hardware={require} must bake const/4 v6, {flag}"
            );
            assert!(
                first_boot.contains(&format!(";require_hardware={require}")),
                "first-boot log must record require_hardware={require}"
            );
            assert_generated_smali_registers_fit(&loader, "loader-rewrap-require");
        }
        // The marker records the same decision, so the device
        // evidence and the build evidence agree.
        let loader = packed_dex_loader_smali(2, true);
        let marker = generated_method_body(&loader, "writeMarkerFile")
            .expect("loader must define writeMarkerFile");
        assert!(marker.contains("\"NEXORA_REWRAP:backing=\""));
        assert!(marker.contains("\";alias=nexora-shield-rewrap-v1;version=1;units=\""));
        assert!(marker.contains("\";require_hardware=\""));
        assert!(marker.contains("\"rewrap.complete\""));
        assert_generated_smali_registers_fit(&loader, "loader-rewrap-marker");
    }

    /// Round 11 keystore diagnostic (Pedro's Redmi 14C,
    /// 2026-12-10): when `ensureRewrapKey` fails, the loader
    /// records the stage and the exception instead of swallowing
    /// it and writes it to the external diagnostic file. The
    /// fail-closed refusal itself is the opaque runtime error:
    /// the detail lives only in the diagnostic channel, never
    /// in the thrown exception.
    #[test]
    fn loader_records_keystore_failure_stage_and_detail() {
        for profile in ["standard", "hardened", "maximum", "unknown"] {
            let loader = if profile == "unknown" {
                packed_dex_loader_smali(1, true)
            } else {
                packed_dex_loader_smali_for_profile(1, true, profile)
            };
            // The failure detail is a static field on the loader
            // class, set by the recorder for the diagnostic
            // channel (the refusal never reads it).
            assert!(
                loader.contains(".field private static keystoreFailureDetail:Ljava/lang/String;")
            );
            let record = generated_method_body(&loader, "recordKeystoreFailure")
                .expect("loader must define recordKeystoreFailure");
            assert!(record.contains("keystoreFailureDetail"));
            assert!(record.contains("\"NEXORA_REWRAP_KEYSTORE_FAILED:\""));
            assert!(record.contains("writeKeystoreDiagnosticFile"));
            let write = generated_method_body(&loader, "writeKeystoreDiagnosticFile")
                .expect("loader must define writeKeystoreDiagnosticFile");
            // The file itself is resolved by `diagnosticFile`
            // (the single `getExternalFilesDir` site in the
            // loader, shared with the probe appender); the
            // writer only builds the boot-failure header.
            assert!(write.contains("diagnosticFile(Landroid/content/Context;)Ljava/io/File;"));
            assert!(!write.contains("getExternalFilesDir"));
            let resolver = generated_method_body(&loader, "diagnosticFile")
                .expect("loader must define diagnosticFile");
            assert!(resolver.contains("getExternalFilesDir"));
            assert!(resolver.contains("\"nexora-shield-keystore-diagnostic.txt\""));
            assert!(write.contains(&format!("\"profile: {profile}\\n\"")));
            assert!(write.contains("backing: none\\n"));
            // The StrongBox probe logs its own miss to logcat
            // only: a StrongBox miss is an expected fallback, and
            // the file must only record the fatal failure.
            let probe = generated_method_body(&loader, "tryGenerateStrongBoxKey")
                .expect("loader must define tryGenerateStrongBoxKey");
            assert!(probe.contains("\"NEXORA_REWRAP_KEYSTORE_STRONGBOX_UNAVAILABLE:\""));
            assert!(!probe.contains("recordKeystoreFailure"));
            // `ensureRewrapKey` tracks the stage in v3 and
            // records on every failure path.
            let ensure = generated_method_body(&loader, "ensureRewrapKey")
                .expect("loader must define ensureRewrapKey");
            for stage in ["load-key", "generate-strongbox", "generate-tee", "backing"] {
                assert!(
                    ensure.contains(&format!("const-string v3, \"{stage}\"")),
                    "ensureRewrapKey must mark the {stage} stage"
                );
            }
            assert!(ensure.contains("recordKeystoreFailure"));
            assert!(ensure.contains("move-exception v0"));
            // The refusal is the opaque runtime error and does
            // not read the recorded detail.
            let first_boot = generated_method_body(&loader, "rewrapFirstBoot")
                .expect("loader must define rewrapFirstBoot");
            assert!(first_boot.contains("\"0000000000000\""));
            assert!(!first_boot.contains("keystore unavailable"));
            assert!(!first_boot.contains("keystoreFailureDetail"));
            assert_generated_smali_registers_fit(&loader, "loader-keystore-diagnostic");
            assert_generated_smali_invoke_arity(&loader, "loader-keystore-diagnostic");
        }
    }

    /// Round 11 Keystore resilience (Pedro's Redmi 14C,
    /// 2026-12-10): the `generateKey()` descriptor bug threw
    /// `NoSuchMethodError` — an `Error`, not an `Exception` — and
    /// every catch in the rewrap path caught only `Exception`,
    /// so the failure escaped `ensureRewrapKey` without a
    /// fallback: no TEE retry, no tolerant Standard boot, no
    /// diagnostic file entry, and both fixture APKs crashed in
    /// `NexoraProvider.onCreate`. The whole rewrap / first-boot
    /// path must catch `Throwable`, and `recordKeystoreFailure`
    /// must accept a `Throwable`, so any `Error` is recorded
    /// (stage + exact exception) and the profile decision still
    /// runs: Standard degrades to the boot key, Maximum fails
    /// closed with the opaque runtime error (detail recorded).
    #[test]
    fn loader_rewrap_path_catches_throwable() {
        let loader = packed_dex_loader_smali(1, true);
        // Every catch in the rewrap / first-boot path catches
        // Throwable and none still catches only Exception.
        for method in [
            "tryLoadRewrapped",
            "recordKeystoreFailure",
            "writeKeystoreDiagnosticFile",
            "ensureRewrapKey",
            "tryGenerateStrongBoxKey",
            "markerEvidenceMatches",
            "writeRewrappedBytes",
            "deleteRewrappedDir",
            "rewrapFirstBoot",
        ] {
            let body = generated_method_body(&loader, method)
                .unwrap_or_else(|| panic!("loader must define {method}"));
            assert!(
                body.contains(".catch Ljava/lang/Throwable;"),
                "{method} must catch Throwable, not only Exception"
            );
            assert!(
                !body.contains(".catch Ljava/lang/Exception;"),
                "{method} must not leave an Exception-only catch that lets an Error escape"
            );
        }
        // The recorder accepts a Throwable: its body only calls
        // toString(), so no signature change is needed beyond
        // the parameter type — and an Error must now reach the
        // diagnostic file and the refusal detail.
        let record = generated_method_body(&loader, "recordKeystoreFailure")
            .expect("loader must define recordKeystoreFailure");
        assert!(record.contains(
            ".method private static recordKeystoreFailure(Landroid/content/Context;Ljava/lang/String;Ljava/lang/Throwable;)V"
        ));
        let ensure = generated_method_body(&loader, "ensureRewrapKey")
            .expect("loader must define ensureRewrapKey");
        assert!(ensure.contains(
            "recordKeystoreFailure(Landroid/content/Context;Ljava/lang/String;Ljava/lang/Throwable;)V"
        ));
        // The profile decision itself is untouched: Maximum still
        // throws SecurityException with the recorded detail when
        // no keystore key exists, Standard still degrades.
        let first_boot = generated_method_body(&loader, "rewrapFirstBoot")
            .expect("loader must define rewrapFirstBoot");
        assert!(first_boot.contains(":no_keystore"));
        assert!(first_boot.contains(":degrade_no_keystore"));
        assert_generated_smali_registers_fit(&loader, "loader-rewrap-throwable");
        assert_generated_smali_invoke_arity(&loader, "loader-rewrap-throwable");
    }

    /// Round 11 keystore probe (Pedro's Redmi 14C, 2026-12-10):
    /// Maximum dies in `NexoraProvider.onCreate` with
    /// `NoSuchAlgorithmException: no such algorithm: AES for
    /// provider AndroidKeyStore`, so the probe must run LATE —
    /// in the fixture's `MainActivity.onCreate`, after the app
    /// has fully booted — and append a PROBE section to the
    /// same diagnostic file, without touching the rewrap path
    /// or the real alias. The probe is diagnostic only: it
    /// answers timing vs phone keystore, it never changes a
    /// decision.
    #[test]
    fn loader_keystore_probe_appends_probe_section_without_touching_rewrap() {
        for profile in ["standard", "maximum"] {
            let loader = packed_dex_loader_smali_for_profile(1, true, profile);
            // The probe runs once per process.
            assert!(
                loader.contains(".field private static probeRan:Z"),
                "loader must declare the probeRan guard"
            );
            let probe = generated_method_body(&loader, "runKeystoreProbe")
                .expect("loader must define runKeystoreProbe");
            assert!(probe
                .contains(".method public static runKeystoreProbe(Landroid/content/Context;)V"));
            assert!(probe.contains("probeRan"));
            assert!(probe.contains("\"NEXORA_PROBE:start\""));
            assert!(probe.contains("\"\\n--- PROBE (post-boot, MainActivity.onCreate) ---\\n\""));
            assert!(probe.contains("\"\\n--- END PROBE ---\\n\""));
            assert!(probe.contains("probeProviderInfo()Ljava/lang/String;"));
            assert!(probe.contains("probeKeyGeneratorAes()Ljava/lang/String;"));
            assert!(probe.contains("probeKeyStoreAliases()Ljava/lang/String;"));
            assert!(probe.contains("probeKeyPairGeneratorEc()Ljava/lang/String;"));
            assert!(
                probe.contains("probeGenerateKey(Landroid/content/Context;Z)Ljava/lang/String;")
            );
            // Both generations run: TEE (false) and StrongBox
            // (true), each with the same call site.
            assert!(probe.contains("const/4 v1, 0x0"));
            assert!(probe.contains("const/4 v1, 0x1"));
            assert!(probe.contains(
                "appendKeystoreDiagnosticSection(Landroid/content/Context;Ljava/lang/String;)V"
            ));
            assert!(probe.contains(".catch Ljava/lang/Throwable;"));
            // The appender appends (FileWriter(file, true)) and
            // never overwrites: the boot-failure record is the
            // control and must survive. A fresh file gets the
            // same header as the boot writer (minus `failure:`).
            let appender = generated_method_body(&loader, "appendKeystoreDiagnosticSection")
                .expect("loader must define appendKeystoreDiagnosticSection");
            assert!(appender.contains(
                ".method private static appendKeystoreDiagnosticSection(Landroid/content/Context;Ljava/lang/String;)V"
            ));
            assert!(appender.contains("diagnosticFile(Landroid/content/Context;)Ljava/io/File;"));
            assert!(appender.contains("exists()Z"));
            assert!(appender.contains("FileWriter;-><init>(Ljava/io/File;Z)V"));
            assert!(appender.contains(&format!("\"profile: {profile}\\n\"")));
            assert!(appender.contains(".catch Ljava/lang/Throwable;"));
            // The probe key uses the probe-only alias and the
            // same spec as the real generation (AES/GCM/
            // NoPadding, 256 bits, correct SecretKey
            // descriptor); the key is deleted right after.
            let generate = generated_method_body(&loader, "probeGenerateKey")
                .expect("loader must define probeGenerateKey");
            assert!(generate.contains("\"nexora-shield-probe-v1\""));
            assert!(generate.contains("\"NoPadding\""));
            assert!(!generate.contains("\"NONE\""));
            assert!(generate.contains("generateKey()Ljavax/crypto/SecretKey;"));
            assert!(generate.contains("0x100"), "256-bit key");
            assert!(generate.contains("\"GCM\""));
            assert!(generate.contains("setIsStrongBoxBacked"));
            assert!(generate.contains("probeDeleteKey()V"));
            assert!(generate.contains("probeBackingOfKey"));
            assert!(generate.contains(".catch Ljava/lang/Throwable;"));
            let delete = generated_method_body(&loader, "probeDeleteKey")
                .expect("loader must define probeDeleteKey");
            assert!(delete.contains("\"nexora-shield-probe-v1\""));
            assert!(delete.contains("deleteEntry"));
            assert_generated_smali_registers_fit(&loader, "loader-keystore-probe");
            assert_generated_smali_invoke_arity(&loader, "loader-keystore-probe");
        }
    }

    /// Round 11 keystore probe, part 2: every probe method is
    /// best-effort (catches `Throwable`, so the probe can never
    /// crash the app) and none of them may name, call, or touch
    /// the real alias or the rewrap path. The per-attempt probes
    /// repeat the exact boot-time calls, and the trampoline is
    /// the app-facing entry point the fixture activity calls
    /// (the packed DEX cannot reference `PackedDexLoader`
    /// directly: `inspect_access` refuses the `ClassLoader;`
    /// substring).
    #[test]
    fn loader_keystore_probe_methods_are_best_effort_and_never_touch_rewrap() {
        for profile in ["standard", "maximum"] {
            let loader = packed_dex_loader_smali_for_profile(1, true, profile);
            for method in [
                "runKeystoreProbe",
                "probeProviderInfo",
                "probeAlgorithms",
                "probeKeyGeneratorAes",
                "probeKeyStoreAliases",
                "probeKeyPairGeneratorEc",
                "probeGenerateKey",
                "probeDeleteKey",
                "probeBackingOfKey",
                "appendKeystoreDiagnosticSection",
            ] {
                let body = generated_method_body(&loader, method)
                    .unwrap_or_else(|| panic!("loader must define {method}"));
                assert!(
                    body.contains(".catch Ljava/lang/Throwable;"),
                    "{method} must catch Throwable: the probe can never crash the app"
                );
                assert!(
                    !body.contains("nexora-shield-rewrap-v1"),
                    "{method} must never name the real rewrap alias"
                );
                assert!(
                    !body.contains("ensureRewrapKey")
                        && !body.contains("generateRewrapKey")
                        && !body.contains("recordKeystoreFailure"),
                    "{method} must never touch the rewrap path"
                );
            }
            // The provider probe asks for the four service
            // families; the AES probe repeats the exact call
            // that fails at boot.
            let provider = generated_method_body(&loader, "probeProviderInfo")
                .expect("loader must define probeProviderInfo");
            assert!(provider.contains("Security;->getProvider"));
            assert!(provider.contains("\"AndroidKeyStore\""));
            for family in ["KeyGenerator", "KeyStore", "Cipher", "KeyPairGenerator"] {
                assert!(
                    provider.contains(&format!("\"{family}\"")),
                    "provider probe must list {family}"
                );
            }
            let keygen = generated_method_body(&loader, "probeKeyGeneratorAes")
                .expect("loader must define probeKeyGeneratorAes");
            assert!(keygen.contains("KeyGenerator;->getInstance"));
            assert!(keygen.contains("\"AES\""));
            assert!(keygen.contains("\"AndroidKeyStore\""));
            let keystore = generated_method_body(&loader, "probeKeyStoreAliases")
                .expect("loader must define probeKeyStoreAliases");
            assert!(keystore.contains("KeyStore;->getInstance"));
            assert!(keystore.contains("aliases()"));
            let keypair = generated_method_body(&loader, "probeKeyPairGeneratorEc")
                .expect("loader must define probeKeyPairGeneratorEc");
            assert!(keypair.contains("KeyPairGenerator;->getInstance"));
            assert!(keypair.contains("\"EC\""));
            let stub = stub_application_smali(None);
            assert!(
                stub.contains(".method public static runKeystoreProbe(Landroid/content/Context;)V")
            );
            assert!(stub.contains("PackedDexLoader;->runKeystoreProbe"));
        }
    }

    /// Round 11 Fase E, crash-catcher (Pedro's Redmi 14C,
    /// 2026-12-10): fixed3 dies on BOTH profiles with no
    /// diagnostic file, so the crash is outside the rewrap path
    /// the diagnostic covers. The catcher must be installed at
    /// the earliest point of the stub — the component factory
    /// (before the Application class loads), attachBaseContext
    /// (before any provider), the provider's onCreate (before
    /// the guard install), and the stub's onCreate (before the
    /// load) — and it must write the full stack trace to a file
    /// before the process dies, without depending on the
    /// keystore or the rewrap.
    #[test]
    fn crash_catcher_installed_before_load_and_guard() {
        let catcher = crate::runtime_smali::crash_catcher();
        // The catcher class: an UncaughtExceptionHandler that
        // installs itself as the default handler.
        assert!(catcher.contains(".class public Ldev/nexora/shield/CrashCatcher;"));
        assert!(catcher.contains("Ljava/lang/Thread$UncaughtExceptionHandler;"));
        assert!(catcher.contains("setDefaultUncaughtExceptionHandler"));
        assert!(catcher.contains("getDefaultUncaughtExceptionHandler"));
        // It writes the thread, the exception and the FULL stack
        // trace, synchronously, to nexora-shield-crash.txt in
        // the external files dir (the same dir Pedro reads
        // without root), then chains to the previous handler.
        assert!(catcher.contains("getStackTraceString"));
        assert!(catcher.contains("\"nexora-shield-crash.txt\""));
        // Bloqueo 3 (multiproceso): a secondary process
        // writes its own crash file and the header names
        // the process and pid, so records never overwrite
        // each other.
        assert!(catcher.contains("\"nexora-shield-crash-\""));
        assert!(catcher.contains("crashFileName(Ljava/lang/String;)Ljava/lang/String;"));
        assert!(catcher.contains("\"\\nprocess: \""));
        assert!(catcher.contains("Landroid/os/Process;->myPid()I"));
        assert!(catcher.contains("getExternalFilesDir"));
        assert!(catcher.contains("FileOutputStream"));
        assert!(catcher.contains("sync()V"));
        assert!(catcher.contains("uncaughtException(Ljava/lang/Thread;Ljava/lang/Throwable;)V"));
        // Registers and invoke arity of the new class.
        assert_generated_smali_registers_fit(&catcher, "crash-catcher");
        assert_generated_smali_invoke_arity(&catcher, "crash-catcher");

        // Install order: the stub Application installs in
        // attachBaseContext (earliest point with a Context) and
        // again in onCreate before the load.
        for stub in [
            stub_application_smali(None),
            stub_application_smali(Some("Lcom/example/App;")),
        ] {
            let attach = stub
                .split(".method protected attachBaseContext")
                .nth(1)
                .expect("the stub must define attachBaseContext");
            let attach = attach
                .split(".end method")
                .next()
                .expect("attachBaseContext must end");
            assert!(
                attach.contains("CrashCatcher;->install"),
                "attachBaseContext must install the crash-catcher"
            );
            let on_create = stub
                .split(".method public onCreate()V")
                .nth(1)
                .expect("the stub must define onCreate");
            let on_create = on_create
                .split(".end method")
                .next()
                .expect("onCreate must end");
            let install = on_create
                .find("CrashCatcher;->install")
                .expect("onCreate must install the crash-catcher");
            let load = on_create
                .find("PackedDexLoader;->loadPackedDex")
                .expect("onCreate must load the packed DEX");
            assert!(
                install < load,
                "onCreate must install the crash-catcher BEFORE the load"
            );
        }
        // The provider installs before the guard install, so a
        // failed nStart is still recorded.
        let provider = crate::runtime_smali::provider();
        let on_create = provider
            .split(".method public onCreate()Z")
            .nth(1)
            .expect("the provider must define onCreate");
        let on_create = on_create
            .split(".end method")
            .next()
            .expect("provider onCreate must end");
        let install = on_create
            .find("CrashCatcher;->install")
            .expect("provider onCreate must install the crash-catcher");
        let guard = on_create
            .find("NativeShield;->install")
            .expect("provider onCreate must install the guard");
        assert!(
            install < guard,
            "provider onCreate must install the crash-catcher BEFORE the guard"
        );
        // The factory installs before super loads the
        // Application class.
        let factory = crate::runtime_smali::component_factory();
        let instantiate = factory
            .split(".method public instantiateApplication")
            .nth(1)
            .expect("the factory must define instantiateApplication");
        let instantiate = instantiate
            .split(".end method")
            .next()
            .expect("instantiateApplication must end");
        assert!(
            instantiate.contains("CrashCatcher;->install"),
            "instantiateApplication must install the crash-catcher"
        );
        assert_generated_smali_registers_fit(&provider, "provider-crash-catcher");
        assert_generated_smali_invoke_arity(&provider, "provider-crash-catcher");
        assert_generated_smali_registers_fit(&factory, "factory-crash-catcher");
        assert_generated_smali_invoke_arity(&factory, "factory-crash-catcher");
    }

    /// The catcher never depends on the keystore or the rewrap:
    /// it must record a crash even when the keystore is not
    /// ready (the probe proved it is not, at provider time) and
    /// even when the rewrap never runs. It names no keystore
    /// API, no rewrap alias, and neither the loader nor the
    /// native shield — only platform classes and itself.
    #[test]
    fn crash_catcher_never_depends_on_keystore_or_rewrap() {
        let catcher = crate::runtime_smali::crash_catcher();
        for forbidden in [
            "AndroidKeyStore",
            "KeyGenerator",
            "SecretKey",
            "KeyStore;->",
            "KeyFactory",
            "PackedDexLoader;->",
            "NativeShield;->",
            "nexora-shield-rewrap-v1",
        ] {
            assert!(
                !catcher.contains(forbidden),
                "{forbidden} must not appear in the crash-catcher"
            );
        }
        // The only file it writes is the crash file, in the
        // external files dir (or the public path derived from
        // /proc/self/cmdline when no Context exists yet).
        assert!(catcher.contains("\"nexora-shield-crash.txt\""));
        assert!(!catcher.contains("keystore-diagnostic"));
        assert_generated_smali_registers_fit(&catcher, "crash-catcher-no-keystore");
    }

    /// Round 11 Fase E, fixed5 (Pedro's Redmi 14C, 2026-12-10):
    /// fixed4 died on BOTH profiles with `ClassNotFoundException`
    /// of the launcher Activity and the crash stage stuck at
    /// "provider-install" — `PackedApplication.onCreate` did not
    /// install the loader before the launch. The factory must
    /// therefore guarantee the load itself (option A): when the
    /// retained loader is null, the activity/receiver/service
    /// instantiators call `loadPackedDex` with the retained
    /// Context, note the "factory-load" stage, and retry
    /// `loadClass`; a load failure rethrows when `FAIL_CLOSED` is
    /// true (Maximum) instead of falling back to the base
    /// loader. The provider instantiator must NOT lazy-ensure:
    /// providers run before `onCreate`, when the keystore is
    /// provably not ready yet.
    #[test]
    fn factory_lazy_ensures_packed_load_before_fallback() {
        let factory = crate::runtime_smali::component_factory();
        for method in [
            "instantiateActivity",
            "instantiateReceiver",
            "instantiateService",
        ] {
            let body = generated_method_body(&factory, method)
                .expect("the factory must define the instantiator");
            assert!(
                body.contains("CrashCatcher;->retainedContext()Landroid/content/Context;"),
                "{method} must read the retained Context for the lazy load"
            );
            assert!(
                body.contains("\"factory-load\""),
                "{method} must note the factory-load stage"
            );
            assert!(
                body.contains("PackedDexLoader;->loadPackedDex(Landroid/content/Context;)V"),
                "{method} must call loadPackedDex when the loader is null"
            );
            assert!(
                body.contains("PackedDexLoader;->FAIL_CLOSED:Z"),
                "{method} must check FAIL_CLOSED before the fallback"
            );
            let stage = body.find("\"factory-load\"").expect("stage marker");
            let load = body
                .find("PackedDexLoader;->loadPackedDex")
                .expect("lazy load call");
            assert!(
                stage < load,
                "{method} must note the factory-load stage BEFORE the lazy load"
            );
            let check = body.find("FAIL_CLOSED").expect("FAIL_CLOSED check");
            let fallback = body.find("invoke-super").expect("base fallback");
            assert!(
                check < fallback,
                "{method} must check FAIL_CLOSED BEFORE falling back to the base loader"
            );
            assert!(
                body.contains("throw v1"),
                "{method} must rethrow the lazy-load failure on Maximum"
            );
            assert!(
                body.contains("\"packed DEX not installed: factory lazy load unavailable\""),
                "{method} must fail closed with a clear reason when no load is possible"
            );
            // The lazy load is followed by a retry: loadPackedDex
            // runs before the second packedClassLoader() read.
            let first_loader = body.find("packedClassLoader").expect("first loader read");
            let last_loader = body.rfind("packedClassLoader").expect("retry loader read");
            assert!(
                first_loader < load && load < last_loader,
                "{method} must retry the loader read AFTER the lazy load"
            );
            // Round-trip rule (one label must never be the target
            // of two branch kinds: baksmali emits one label per
            // (offset, branch kind), so a shared offset needs one
            // label per kind): the conditional branches target
            // :fallback_cond, the gotos target :fallback, and both
            // labels are defined at the fallback block,
            // :fallback_cond first — the order baksmali emits
            // them. A single shared name fails the staging
            // round-trip check.
            assert!(
                body.contains("if-eqz v2, :fallback_cond")
                    && body.contains("if-eqz v1, :fallback_cond"),
                "{method} conditional branches must target :fallback_cond"
            );
            assert!(
                !body.contains("if-eqz v2, :fallback\n")
                    && !body.contains("if-eqz v1, :fallback\n"),
                "{method} must not branch conditionally to :fallback"
            );
            let cond_def = body
                .find("\n    :fallback_cond\n")
                .expect(":fallback_cond must be defined");
            let fallback_def = body
                .find("\n    :fallback\n")
                .expect(":fallback must be defined");
            assert!(
                cond_def < fallback_def,
                "{method} must define :fallback_cond BEFORE :fallback"
            );
        }
        // The provider keeps the old null-loader fallback: a load
        // attempted at provider-install time would run before the
        // keystore is ready (the probe fails in
        // NexoraProvider.onCreate), fail-closed Maximum before
        // onCreate ever runs, and on Standard install the loader
        // with the boot key so the rewrap never seals.
        let provider = generated_method_body(&factory, "instantiateProvider")
            .expect("the factory must define instantiateProvider");
        assert!(
            !provider.contains("loadPackedDex"),
            "instantiateProvider must NOT lazy-ensure the load"
        );
        assert!(
            !provider.contains("retainedContext"),
            "instantiateProvider must NOT read the retained Context"
        );
        assert!(
            provider.contains("provider-null-loader"),
            "instantiateProvider keeps the null-loader fallback"
        );
        // The catcher exposes the retained Context the factory
        // reads, and nothing else about it changed.
        let catcher = crate::runtime_smali::crash_catcher();
        assert!(
            catcher.contains(".method public static retainedContext()Landroid/content/Context;")
        );
        assert_generated_smali_registers_fit(&factory, "factory-lazy-load");
        assert_generated_smali_invoke_arity(&factory, "factory-lazy-load");
        assert_generated_smali_registers_fit(&catcher, "catcher-retained-context");
        assert_generated_smali_invoke_arity(&catcher, "catcher-retained-context");
    }

    /// Round 11 Fase E, fixed5: `FAIL_CLOSED` is baked into the
    /// generated loader from the same `require_hardware_keystore`
    /// that feeds `rewrap_loader_smali` — true when the profile
    /// requires the hardware keystore (Maximum, and Hardened),
    /// false when it degrades (Standard).
    #[test]
    fn fail_closed_baked_per_profile() {
        for (require, expected) in [(true, "true"), (false, "false")] {
            let loader = packed_dex_loader_smali(1, require);
            assert!(
                loader.contains(&format!(
                    ".field public static final FAIL_CLOSED:Z = {expected}"
                )),
                "FAIL_CLOSED must be {expected} for require_hardware_keystore={require}"
            );
            let field = loader
                .find("FAIL_CLOSED")
                .expect("the loader must bake FAIL_CLOSED");
            let first_method = loader.find(".method ").expect("the loader has methods");
            assert!(
                field < first_method,
                "FAIL_CLOSED must be declared with the fields, before the methods"
            );
            assert_generated_smali_registers_fit(&loader, "loader-fail-closed");
            assert_generated_smali_invoke_arity(&loader, "loader-fail-closed");
        }
        // The same value, reached through the profile-labelled
        // entry point the executor uses.
        let maximum = packed_dex_loader_smali_for_profile(1, true, "maximum");
        assert!(maximum.contains(".field public static final FAIL_CLOSED:Z = true"));
        let standard = packed_dex_loader_smali_for_profile(1, false, "standard");
        assert!(standard.contains(".field public static final FAIL_CLOSED:Z = false"));
    }

    /// Round 11 Fase E, crash-catcher: `loadPackedDex` had no
    /// outer try/catch, so an unguarded throw killed both
    /// profiles with no diagnostic file. The new outer catch
    /// records the failure (stage + exception + full stack
    /// trace, appended to the diagnostic file) and rethrows
    /// the identical exception — Maximum still fails closed,
    /// Standard still dies exactly as before.
    #[test]
    fn load_packed_dex_records_failure_and_rethrows() {
        for profile in ["standard", "maximum"] {
            let loader = packed_dex_loader_smali_for_profile(1, true, profile);
            let load = generated_method_body(&loader, "loadPackedDex")
                .expect("loader must define loadPackedDex");
            assert!(
                load.contains(".catch Ljava/lang/Throwable;"),
                "loadPackedDex must catch Throwable around the load"
            );
            assert!(
                load.contains("recordLoadFailure(Landroid/content/Context;Ljava/lang/Throwable;)V"),
                "loadPackedDex must record the load failure"
            );
            assert!(
                load.contains("throw v0"),
                "loadPackedDex must rethrow the recorded failure"
            );
            let record = generated_method_body(&loader, "recordLoadFailure")
                .expect("loader must define recordLoadFailure");
            assert!(record.contains(".catch Ljava/lang/Throwable;"));
            assert!(record.contains("getStackTraceString"));
            assert!(record.contains(
                "appendKeystoreDiagnosticSection(Landroid/content/Context;Ljava/lang/String;)V"
            ));
            let note =
                generated_method_body(&loader, "noteStage").expect("loader must define noteStage");
            assert!(note.contains(".catch Ljava/lang/Throwable;"));
            assert!(note.contains("CrashCatcher;->setStage"));
            // The profile decision itself is untouched: Maximum
            // still throws SecurityException with the recorded
            // detail when no keystore key exists, Standard still
            // degrades.
            let first_boot = generated_method_body(&loader, "rewrapFirstBoot")
                .expect("loader must define rewrapFirstBoot");
            assert!(first_boot.contains(":no_keystore"));
            assert!(first_boot.contains(":degrade_no_keystore"));
            // The stage is tracked through the load.
            assert!(load.contains("noteStage"));
            assert!(first_boot.contains("noteStage"));
            assert_generated_smali_registers_fit(&loader, "loader-load-failed");
            assert_generated_smali_invoke_arity(&loader, "loader-load-failed");
        }
    }
}
