//! Option B packer (data-protection stage): DEX packing WITHOUT encryption.
//!
//! # Hard rule (Option B)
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
//! The packed DEX is delivered as an asset (`assets/nexora-shield/packed/
//! <stem>.dat`) and is loaded **only in memory** by the generated stub
//! Application via `dalvik.system.InMemoryDexClassLoader` (API 26+). Nothing
//! is ever written to disk: the generated Smali contains no file-output API
//! (see the `packer_rasp` tests, which assert that).
//!
//! Limits mirror the O1 preflight: one DEX unit at most 64 MiB.

use std::fmt;

/// Magic at the start of every packed `.dat` asset.
pub const PACKER_MAGIC: &[u8; 8] = b"NXPK0001";
/// Header size: magic (8) + seed (4) + original length (4).
pub const PACKER_HEADER_LEN: usize = 16;
/// Maximum size of one DEX unit accepted by the packer (matches O1 preflight).
pub const MAX_PACKED_DEX_BYTES: usize = 64 * 1024 * 1024;
/// Chunk size for the reversal permutation step.
pub const PACKER_CHUNK_BYTES: usize = 4096;
/// Directory inside `assets/` holding packed DEX units.
pub const PACKED_DEX_ASSET_DIR: &str = "assets/nexora-shield/packed";
/// Fully qualified Smali class of the generated stub Application.
pub const STUB_APPLICATION_CLASS: &str = "Ldev/nexora/shield/PackedApplication;";
/// Fully qualified Smali class of the generated in-memory loader helper.
pub const PACKED_DEX_LOADER_CLASS: &str = "Ldev/nexora/shield/PackedDexLoader;";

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
/// assets, decodes them in memory, and installs them with
/// `InMemoryDexClassLoader` (API 26+). Nothing here writes to disk.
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
/// assets, decodes them in memory, and installs them with
/// `InMemoryDexClassLoader` (API 26+) — and then delegates to the app's
/// original `Application` class (if any) by loading it from the packed DEX.
/// The stub never writes to disk and never touches the original DEX files:
/// the manifest's `android:name` is rewritten to this class by the rebuild
/// stage (not here), and the original application class name is passed
/// through so the delegation target survives.
///
/// `original_application` is the app's own `Application` class in Smali
/// descriptor form (e.g. `Lcom/example/App;`), or `None` when the app uses
/// the default `Application`.
#[must_use]
pub fn stub_application_smali(original_application: Option<&str>) -> String {
    let delegate = match original_application {
        Some(class) => format!(
            "    const-string v0, \"{class}\"\n    invoke-static {{v0}}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;\n    move-result-object v0\n    invoke-virtual {{v0}}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;\n    move-result-object v0\n    check-cast v0, Landroid/app/Application;\n    sput-object v0, Ldev/nexora/shield/PackedApplication;->delegate:Landroid/app/Application;\n"
        ),
        None => String::new(),
    };
    format!(
        r".class public Ldev/nexora/shield/PackedApplication;
.super Landroid/app/Application;

.field private static delegate:Landroid/app/Application;

.method protected attachBaseContext(Landroid/content/Context;)V
    .registers 3
    invoke-super {{p0, p1}}, Landroid/app/Application;->attachBaseContext(Landroid/content/Context;)V
    invoke-static {{p1}}, Ldev/nexora/shield/PackedDexLoader;->loadPackedDex(Landroid/content/Context;)V
{delegate}    return-void
.end method

.method public onCreate()V
    .registers 2
    invoke-super {{p0}}, Landroid/app/Application;->onCreate()V
    sget-object v0, Ldev/nexora/shield/PackedApplication;->delegate:Landroid/app/Application;
    if-eqz v0, :done
    invoke-virtual {{v0}}, Landroid/app/Application;->onCreate()V
    :done
    return-void
.end method
"
    )
}

/// Generate the `PackedDexLoader` helper (Smali) used by the stub.
///
/// It reads each `assets/nexora-shield/packed/*.dat` asset, reverses the
/// 4096-byte chunks, XORs with the same xorshift32 keystream seeded by the
/// header checksum, verifies the checksum, and hands the decoded DEX bytes
/// to `dalvik.system.InMemoryDexClassLoader` with the app class loader as
/// parent. The decoded bytes live only in heap memory: this file contains no
/// file-output API (`FileOutputStream`, `openFileOutput`, `getFilesDir`,
/// `getCacheDir`, `RandomAccessFile`) by construction — see the tests.
///
/// NOTE: this is generated source text, not assembled here. The rebuild stage
/// assembles it with the pinned smali toolchain (`SmaliTools`) and the
/// round-trip check in `android_runtime` verifies the assembled DEX.
#[must_use]
#[allow(clippy::too_many_lines)] // Generated Smali text: one long string literal.
pub fn packed_dex_loader_smali() -> String {
    r#".class public final Ldev/nexora/shield/PackedDexLoader;
.super Ljava/lang/Object;

.method public static loadPackedDex(Landroid/content/Context;)V
    .registers 9
    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;
    move-result-object v0
    const-string v1, "nexora-shield/packed"
    invoke-virtual {v0, v1}, Landroid/content/res/AssetManager;->list(Ljava/lang/String;)[Ljava/lang/String;
    move-result-object v1
    if-eqz v1, :done
    array-length v2, v1
    const/4 v3, 0x0
    :loop
    if-ge v3, v2, :done
    aget-object v4, v1, v3
    new-instance v5, Ljava/lang/StringBuilder;
    invoke-direct {v5}, Ljava/lang/StringBuilder;-><init>()V
    const-string v6, "nexora-shield/packed/"
    invoke-virtual {v5, v6}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {v5, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {v5}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v4
    invoke-virtual {v0, v4}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;
    move-result-object v4
    invoke-static {v4}, Ldev/nexora/shield/PackedDexLoader;->readAll(Ljava/io/InputStream;)[B
    move-result-object v4
    invoke-static {v4}, Ldev/nexora/shield/PackedDexLoader;->unpack([B)[B
    move-result-object v4
    invoke-static {v4, p0}, Ldev/nexora/shield/PackedDexLoader;->installDex([BLandroid/content/Context;)V
    add-int/lit8 v3, v3, 0x1
    goto :loop
    :done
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

.method private static installDex([BLandroid/content/Context;)V
    .registers 6
    invoke-virtual {p1}, Landroid/content/Context;->getClassLoader()Ljava/lang/ClassLoader;
    move-result-object v0
    invoke-static {p0}, Ljava/nio/ByteBuffer;->wrap([B)Ljava/nio/ByteBuffer;
    move-result-object v1
    new-instance v2, Ldalvik/system/InMemoryDexClassLoader;
    const-string v3, ""
    invoke-direct {v2, v1, v3, v0}, Ldalvik/system/InMemoryDexClassLoader;-><init>(Ljava/nio/ByteBuffer;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    return-void
.end method
"#
    .to_owned()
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
        assert_generated_smali_registers_fit(&packed_dex_loader_smali(), "loader");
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
