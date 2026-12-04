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
use std::fmt::Write as _;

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
/// The same stub Application as a binary class name (`Class.forName`
/// form). The manifest's `android:name` MUST carry this form:
/// Android resolves it as a binary name, and the DEX descriptor
/// (`L…;`) can never resolve — a protected APK naming the stub by
/// descriptor would crash at launch. The descriptor stays the form
/// for DEX and Smali references only.
pub const STUB_APPLICATION_BINARY_NAME: &str = "dev.nexora.shield.PackedApplication";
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
/// It reads each `assets/nexora-shield/packed/*.dat` asset, reverses the
/// 4096-byte chunks, XORs with the same xorshift32 keystream seeded by the
/// header checksum, verifies the checksum, and hands the decoded DEX bytes
/// to `dalvik.system.InMemoryDexClassLoader` with the app class loader as
/// parent. The decoded bytes live only in heap memory: this file contains no
/// file-output API (`FileOutputStream`, `openFileOutput`, `getFilesDir`,
/// `getCacheDir`, `RandomAccessFile`) by construction — see the tests.
///
/// The installed loaders are **retained**: each `installDex` stores its
/// `InMemoryDexClassLoader` in the static `loader` field (and returns
/// it, so `loadPackedDex` chains the next unit's loader onto the
/// previous one instead of onto the app loader — a class in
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
        let stem = if index == 1 {
            "classes.dat".to_owned()
        } else {
            format!("classes{index}.dat")
        };
        let _ = write!(
            &mut loads,
            "    const-string v1, \"nexora-shield/packed/{stem}\"\n    invoke-virtual {{v0, v1}}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;\n    move-result-object v4\n    invoke-static {{v4}}, Ldev/nexora/shield/PackedDexLoader;->readAll(Ljava/io/InputStream;)[B\n    move-result-object v4\n    invoke-static {{v4}}, Ldev/nexora/shield/PackedDexLoader;->unpack([B)[B\n    move-result-object v4\n    invoke-static {{v4, v7}}, Ldev/nexora/shield/PackedDexLoader;->installDex([BLjava/lang/ClassLoader;)Ljava/lang/ClassLoader;\n    move-result-object v7\n"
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
    .registers 9
    sget-object v7, Ldev/nexora/shield/PackedDexLoader;->loader:Ljava/lang/ClassLoader;
    if-nez v7, :done
    invoke-virtual {p0}, Landroid/content/Context;->getClassLoader()Ljava/lang/ClassLoader;
    move-result-object v7
    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;
    move-result-object v0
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
