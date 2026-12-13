use crate::{CoreError, Result};
use nexora_shield_package::sha256_file;
pub(crate) fn provider() -> String {
    include_str!("runtime_provider.smali").to_owned()
}

/// Round 11 Paso 0, mechanism A: the `PackedComponentFactory`
/// Smali (see `runtime_component_factory.smali` for why it exists).
/// It is assembled into the stub DEX next to the provider, and the
/// manifest names it as `android:appComponentFactory` when the APK
/// packs its DEX.
pub(crate) fn component_factory() -> String {
    include_str!("runtime_component_factory.smali").to_owned()
}

/// Round 11 Fase E, crash-catcher (Pedro's Redmi 14C,
/// 2026-12-10): the `CrashCatcher` Smali (see
/// `runtime_crash_catcher.smali` for why it exists). It is
/// assembled into the stub DEX next to the provider and the
/// factory, and installed at the earliest point of the stub
/// (factory, attachBaseContext, provider onCreate, stub
/// onCreate) so an uncaught exception anywhere in the boot
/// writes `nexora-shield-crash.txt` before the process dies.
pub(crate) fn crash_catcher() -> String {
    include_str!("runtime_crash_catcher.smali").to_owned()
}

/// Fase 1 Grupo 2, R7: the `SecureWindowCallbacks` Smali (see
/// `runtime_secure_window.smali`). Assembled into the stub DEX
/// next to the provider (guard lane) and registered by
/// `NativeShield.install` only when the native side reports
/// R7 as applied for the build.
pub(crate) fn secure_window() -> String {
    include_str!("runtime_secure_window.smali").to_owned()
}
use std::fmt::Write as _;
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub(crate) const HELPER: &str = "Ldev/nexora/shield/NativeShield;";

#[derive(Debug, Clone)]
pub struct SmaliTools {
    java: PathBuf,
    classpath: std::ffi::OsString,
}

impl SmaliTools {
    /// Validate pinned tool jars before executing them; never resolve an ambient classpath.
    /// # Errors
    /// Rejects missing executables, jars or checksum mismatches.
    pub fn new(java: &Path, directory: &Path) -> Result<Self> {
        let java = fs::canonicalize(java)?;
        if !java.is_file() {
            return Err(refuse("Java tool is not a file"));
        }
        let lock: serde_json::Value =
            serde_json::from_str(include_str!("../../../tools/smali-3.0.9.json"))
                .map_err(|_| refuse("invalid pinned smali inventory"))?;
        let mut paths = Vec::new();
        for entry in lock["artifacts"]
            .as_array()
            .ok_or_else(|| refuse("invalid tool inventory"))?
        {
            let path = directory.join(
                entry["name"]
                    .as_str()
                    .ok_or_else(|| refuse("invalid tool name"))?,
            );
            if sha256_file(&path)? != entry["sha256"].as_str().unwrap_or("") {
                return Err(refuse("smali jar checksum mismatch"));
            }
            paths.push(fs::canonicalize(path)?);
        }
        let classpath =
            std::env::join_paths(paths).map_err(|_| refuse("invalid smali classpath"))?;
        Ok(Self { java, classpath })
    }

    pub(crate) fn disassemble(&self, dex: &Path, directory: &Path) -> Result<()> {
        self.run(
            "baksmali",
            &[
                "disassemble".as_ref(),
                dex.as_os_str(),
                "--api".as_ref(),
                "24".as_ref(),
                "--output".as_ref(),
                directory.as_os_str(),
            ],
        )
    }

    pub(crate) fn assemble(&self, directory: &Path, dex: &Path) -> Result<()> {
        self.run(
            "smali",
            &[
                "assemble".as_ref(),
                directory.as_os_str(),
                "--jobs".as_ref(),
                "1".as_ref(),
                "--api".as_ref(),
                "24".as_ref(),
                "--output".as_ref(),
                dex.as_os_str(),
            ],
        )
    }

    fn run(&self, tool: &str, arguments: &[&std::ffi::OsStr]) -> Result<()> {
        let class = format!("com.android.tools.smali.{tool}.Main");
        // Parser errors may contain original strings; never copy tool output into public logs.
        let mut child = Command::new(&self.java)
            .arg("-Xmx512m")
            .arg("-cp")
            .arg(&self.classpath)
            .arg(class)
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(refuse("bounded smali operation failed"))
                };
            }
            if start.elapsed() > Duration::from_secs(120) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(refuse("smali operation timed out"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

pub(crate) fn refuse(message: &str) -> CoreError {
    CoreError::InvalidRequest(message.to_owned())
}

/// Read `N` bytes of operating-system entropy for build-private material
/// (ephemeral diversity seeds, ephemeral guard keys).
///
/// Unix reads `/dev/urandom` directly: no new dependency, no userspace
/// PRNG state, no deterministic fallback. A caller that needs private
/// build material must fail closed when the OS entropy source is
/// unavailable — it must never substitute time, a process id, or any
/// other predictable value. The returned bytes are private build
/// material: they must never be written to evidence, reports, or the APK.
#[cfg(unix)]
pub(crate) fn os_random<const N: usize>() -> Result<[u8; N]> {
    use std::io::Read as _;
    let mut file = fs::File::open("/dev/urandom")?;
    let mut bytes = [0u8; N];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// No OS entropy source is wired on this platform: private build
/// material cannot be generated here, so every caller fails closed.
#[cfg(not(unix))]
pub(crate) fn os_random<const N: usize>() -> Result<[u8; N]> {
    Err(refuse(
        "operating-system entropy is unavailable on this host; private build material cannot be generated",
    ))
}

pub(crate) fn replace_method(source: &str, signature: &str, body: &str) -> Result<String> {
    let lines = source.lines().collect::<Vec<_>>();
    let starts = lines
        .iter()
        .enumerate()
        .filter_map(|(i, line)| {
            let line = line.trim();
            (line.starts_with(".method ") && line.split_whitespace().last() == Some(signature))
                .then_some(i)
        })
        .collect::<Vec<_>>();
    let [start] = starts.as_slice() else {
        return Err(refuse("selected smali method is absent or ambiguous"));
    };
    let end = lines
        .iter()
        .enumerate()
        .skip(start + 1)
        .find_map(|(i, line)| (line.trim() == ".end method").then_some(i))
        .ok_or_else(|| refuse("unterminated smali method"))?;
    if lines[start + 1..end]
        .iter()
        .any(|line| line.trim().starts_with(".annotation") || line.trim().starts_with(".param"))
    {
        return Err(refuse(
            "selected method annotations/parameter contracts require a verified binder",
        ));
    }
    let mut output = lines[..=*start].join("\n");
    output.push('\n');
    output.push_str(body);
    output.push_str("\n.end method\n");
    output.push_str(&lines[end + 1..].join("\n"));
    output.push('\n');
    Ok(output)
}

pub(crate) fn constant_stub(slot: u32, kind: char) -> Result<String> {
    let (class, unbox, wide) = match kind {
        'Z' => ("Boolean", "booleanValue()Z", false),
        'I' => ("Integer", "intValue()I", false),
        'J' => ("Long", "longValue()J", true),
        'F' => ("Float", "floatValue()F", false),
        'D' => ("Double", "doubleValue()D", true),
        _ => return Err(refuse("unsupported constant stub type")),
    };
    let result = if wide {
        "move-result-wide"
    } else {
        "move-result"
    };
    let ret = if wide { "return-wide" } else { "return" };
    Ok(format!("    .registers 2\n    const v0, 0x{slot:x}\n    invoke-static {{v0}}, {HELPER}->constant(I)Ljava/lang/Object;\n    move-result-object v0\n    check-cast v0, Ljava/lang/{class};\n    invoke-virtual {{v0}}, Ljava/lang/{class};->{unbox}\n    {result} v0\n    {ret} v0"))
}

pub(crate) fn string_stub(slot: u32) -> String {
    format!("    .registers 2\n    const v0, 0x{slot:x}\n    invoke-static {{v0}}, {HELPER}->string(I)Ljava/lang/String;\n    move-result-object v0\n    return-object v0")
}

pub(crate) fn int_stub(slot: u32, arguments: usize) -> String {
    let mut code = format!(
        "    .registers {}\n    const v0, 0x{arguments:x}\n    new-array v0, v0, [I\n",
        arguments + 2
    );
    for index in 0..arguments {
        let _ = write!(
            code,
            "    const v1, 0x{index:x}\n    aput p{index}, v0, v1\n"
        );
    }
    let _ = write!(code,"    const v1, 0x{slot:x}\n    invoke-static {{v1, v0}}, {HELPER}->run(I[I)I\n    move-result v0\n    return v0");
    code
}

/// Round 11 Fase D, §6.5: public wrapper over the private
/// `nInstallPlayIntegrity` native (registered via
/// `RegisterNatives`, 16 entries). The packed loader calls
/// this — it cannot call the private native directly from
/// another class. Returns 0 when the provider is installed
/// (or was already installed); -1 with a pending
/// `SecurityException` on failure, which the caller must
/// catch: install failure is "attestation unavailable",
/// never a boot failure. Kept out of `helper()` so that
/// function stays under the clippy line limit.
const INSTALL_PLAY_INTEGRITY_WRAPPER: &str = r#"# Round 11 Fase D, §6.5: public wrapper over the private
# `nInstallPlayIntegrity` native (registered via
# `RegisterNatives`, 16 entries). The packed loader calls
# this — it cannot call the private native directly from
# another class. Returns 0 when the provider is installed
# (or was already installed); -1 with a pending
# `SecurityException` on failure, which the caller must
# catch: install failure is "attestation unavailable",
# never a boot failure.
.method public static installPlayIntegrity(Landroid/content/Context;J)I
    .registers 3
    invoke-static {p0, p1, p2}, Ldev/nexora/shield/NativeShield;->nInstallPlayIntegrity(Landroid/content/Context;J)I
    move-result p0
    return p0
.end method

"#;

/// Round 11 Fase D, tarea 3: public wrapper over the private
/// `nVerifyLocalKeyAttestation` native (registered via
/// `RegisterNatives`, 16 entries). The packed loader calls this
/// — it cannot call the private native directly from another
/// class. Returns 0 when the chain verifies and the evidence is
/// registered; -1 with a pending `SecurityException` on failure,
/// which the caller must catch: verification failure is "local
/// attestation unavailable", never a boot failure.
const VERIFY_LOCAL_KEY_ATTESTATION_WRAPPER: &str = r#"# Round 11 Fase D, tarea 3: public wrapper over the private
# `nVerifyLocalKeyAttestation` native (registered via
# `RegisterNatives`, 16 entries). The packed loader calls this
# — it cannot call the private native directly from another
# class. Returns 0 when the chain verifies and the evidence is
# registered; -1 with a pending `SecurityException` on failure,
# which the caller must catch: verification failure is "local
# attestation unavailable", never a boot failure.
.method public static verifyLocalKeyAttestation([B[B)I
    .registers 3
    invoke-static {p0, p1}, Ldev/nexora/shield/NativeShield;->nVerifyLocalKeyAttestation([B[B)I
    move-result p0
    return p0
.end method

"#;

/// Round 11 Fase D, tarea 4: public wrapper over the private
/// `nGetStrongGateEvidence` native (registered via
/// `RegisterNatives`, 16 entries). The packed loader calls this
/// — it cannot call the private native directly from another
/// class. Returns the 32-byte registered evidence binding, or
/// null when no evidence is registered. The value is a hash,
/// not a secret, so returning it to the stub is safe; the stub
/// uses it as the rewrap AAD (and to tell whether a cached
/// verdict is still needed as a fallback).
const GET_STRONG_GATE_EVIDENCE_WRAPPER: &str = r"# Round 11 Fase D, tarea 4: public wrapper over the private
# `nGetStrongGateEvidence` native (registered via
# `RegisterNatives`, 16 entries). The packed loader calls this
# — it cannot call the private native directly from another
# class. Returns the 32-byte registered evidence binding, or
# null when no evidence is registered.
.method public static getStrongGateEvidence()[B
    .registers 1
    invoke-static {}, Ldev/nexora/shield/NativeShield;->nGetStrongGateEvidence()[B
    move-result-object v0
    return-object v0
.end method

";

/// Round 11 Fase D, tarea 4: public wrapper over the private
/// `nVerifyCachedVerdict` native (registered via
/// `RegisterNatives`, 16 entries). The packed loader calls this
/// — it cannot call the private native directly from another
/// class. Returns 0 when the cached verdict verifies (signature
/// against the pinned server key, device/app binding, in its
/// validity window and within the configured TTL cap) and the
/// evidence is registered; -1 with a pending `SecurityException`
/// on failure, which the caller must catch: verification failure
/// is "cached verdict unavailable", never a boot failure.
const VERIFY_CACHED_VERDICT_WRAPPER: &str = r#"# Round 11 Fase D, tarea 4: public wrapper over the private
# `nVerifyCachedVerdict` native (registered via
# `RegisterNatives`, 16 entries). The packed loader calls this
# — it cannot call the private native directly from another
# class. Returns 0 when the cached verdict verifies and the
# evidence is registered; -1 with a pending `SecurityException`
# on failure, which the caller must catch: verification failure
# is "cached verdict unavailable", never a boot failure.
.method public static verifyCachedVerdict([B[B[B[BJ)I
    .registers 6
    invoke-static/range {p0 .. p5}, Ldev/nexora/shield/NativeShield;->nVerifyCachedVerdict([B[B[B[BJ)I
    move-result p0
    return p0
.end method

"#;

#[allow(clippy::too_many_lines)] // Generated Smali text: one long string literal.
pub(crate) fn helper(fingerprint: &str) -> String {
    format!(
        r#".class public final Ldev/nexora/shield/NativeShield;
.super Ljava/lang/Object;

.field public static guardStatus:I

.field private static guardInstalled:Z

.field private static secureWindowInstalled:Z

.method static constructor <clinit>()V
    .registers 1
    const-string v0, "nexora_runtime"
    invoke-static {{v0}}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
    const-string v0, "NEXORA_RUNTIME_V1:{fingerprint}"
    invoke-static {{v0}}, Ldev/nexora/shield/NativeShield;->nBind(Ljava/lang/String;)V
    return-void
.end method

.method public static openAsset(Landroid/content/res/AssetManager;Ljava/lang/String;)Ljava/io/InputStream;
    .registers 3
    const/4 v0, 0x2
    invoke-static {{p0, p1, v0}}, Ldev/nexora/shield/NativeShield;->nOpenAsset(Landroid/content/res/AssetManager;Ljava/lang/String;I)Ljava/io/InputStream;
    move-result-object v0
    return-object v0
.end method

.method public static openAsset(Landroid/content/res/AssetManager;Ljava/lang/String;I)Ljava/io/InputStream;
    .registers 3
    invoke-static {{p0, p1, p2}}, Ldev/nexora/shield/NativeShield;->nOpenAsset(Landroid/content/res/AssetManager;Ljava/lang/String;I)Ljava/io/InputStream;
    move-result-object p0
    return-object p0
.end method

.method private static native nOpenAsset(Landroid/content/res/AssetManager;Ljava/lang/String;I)Ljava/io/InputStream;
.end method

.method public static native nOpenPackedDex([[B[BLjava/lang/String;)[B
.end method

.method private static native nExportRevealedImage()[B
.end method

.method private static native nImportRevealedImage([B)V
.end method

.method private static native nBind(Ljava/lang/String;)V
.end method

.method private static native nConstant(I)Ljava/lang/Object;
.end method

.method private static native nInt(I[I)I
.end method

.method private static native nString(I)Ljava/lang/String;
.end method

.method private static native nStart(Landroid/content/Context;)I
.end method

.method private static native nativeRuntimeApiVersion()I
.end method

.method private static native nativeAbiCode()I
.end method

.method private static native nInstallPlayIntegrity(Landroid/content/Context;J)I
.end method

.method private static native nVerifyLocalKeyAttestation([B[B)I
.end method

.method private static native nGetStrongGateEvidence()[B
.end method

.method private static native nVerifyCachedVerdict([B[B[B[BJ)I
.end method

.method public static native nPreloadNativeLibraries([[B[BLjava/lang/String;ILjava/lang/String;)V
.end method

.method private static native nGetR6Evidence()[B
.end method

.method private static native nGetRaspEvidence()[B
.end method

.method private static native nSecureWindowEnabled()Z
.end method

.method private static native nGetMemoryEvidence()[B
.end method

.method private static native nGetAttestationEvidence()[B
.end method

.method private static native nGetThreatReportEvidence()[B
.end method

.method public static getR6Evidence()[B
    .registers 1
    invoke-static {{}}, Ldev/nexora/shield/NativeShield;->nGetR6Evidence()[B
    move-result-object v0
    return-object v0
.end method

.method public static getRaspEvidence()[B
    .registers 1
    invoke-static {{}}, Ldev/nexora/shield/NativeShield;->nGetRaspEvidence()[B
    move-result-object v0
    return-object v0
.end method

.method public static getMemoryEvidence()[B
    .registers 1
    invoke-static {{}}, Ldev/nexora/shield/NativeShield;->nGetMemoryEvidence()[B
    move-result-object v0
    return-object v0
.end method

.method public static getAttestationEvidence()[B
    .registers 1
    invoke-static {{}}, Ldev/nexora/shield/NativeShield;->nGetAttestationEvidence()[B
    move-result-object v0
    return-object v0
.end method

.method public static getThreatReportEvidence()[B
    .registers 1
    invoke-static {{}}, Ldev/nexora/shield/NativeShield;->nGetThreatReportEvidence()[B
    move-result-object v0
    return-object v0
.end method

.method public static constant(I)Ljava/lang/Object;
    .registers 1
    invoke-static {{p0}}, Ldev/nexora/shield/NativeShield;->nConstant(I)Ljava/lang/Object;
    move-result-object p0
    return-object p0
.end method

.method public static exportRevealedImage()[B
    .registers 1
    invoke-static {{}}, Ldev/nexora/shield/NativeShield;->nExportRevealedImage()[B
    move-result-object v0
    return-object v0
.end method

.method public static importRevealedImage([B)V
    .registers 1
    invoke-static {{p0}}, Ldev/nexora/shield/NativeShield;->nImportRevealedImage([B)V
    return-void
.end method

{INSTALL_PLAY_INTEGRITY_WRAPPER}
{VERIFY_LOCAL_KEY_ATTESTATION_WRAPPER}
{GET_STRONG_GATE_EVIDENCE_WRAPPER}
{VERIFY_CACHED_VERDICT_WRAPPER}
# Bloqueo 3 (multiproceso): install is idempotent per
# process and synchronized — each declared process has its
# own guard provider clone and its own statics, so the
# first install in EACH process runs the full native
# decision (Maximum denies in :vpn exactly like in the
# main process); a repeat call in the same process returns
# without touching the native side again. The flag is set
# only after nStart succeeds: a refused first install
# stays refused on retry, never latched as installed.
.method public static synchronized install(Landroid/content/Context;)V
    .registers 4
    sget-boolean v0, Ldev/nexora/shield/NativeShield;->guardInstalled:Z
    if-nez v0, :already_installed
    invoke-static {{p0}}, Ldev/nexora/shield/NativeShield;->nStart(Landroid/content/Context;)I
    move-result v0
    sput v0, Ldev/nexora/shield/NativeShield;->guardStatus:I
    const/4 v1, 0x1
    sput-boolean v1, Ldev/nexora/shield/NativeShield;->guardInstalled:Z
    invoke-static {{v0}}, Ljava/lang/Integer;->toString(I)Ljava/lang/String;
    move-result-object v0
    const-string v1, "NEXORA_GUARD_STATUS="
    invoke-virtual {{v1, v0}}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0
    const-string v1, "NexoraGuard"
    invoke-static {{v1, v0}}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    # Fase 1 Grupo 2, R7: when the verified manifest records R7
    # as applied, register the FLAG_SECURE lifecycle callbacks
    # on the Application (once). Best-effort: a registration
    # failure must never break the guard install.
    :try_secure
    sget-boolean v0, Ldev/nexora/shield/NativeShield;->secureWindowInstalled:Z
    if-nez v0, :secure_done
    invoke-static {{}}, Ldev/nexora/shield/NativeShield;->nSecureWindowEnabled()Z
    move-result v0
    if-eqz v0, :secure_done
    instance-of v0, p0, Landroid/app/Application;
    if-eqz v0, :secure_done
    check-cast p0, Landroid/app/Application;
    new-instance v0, Ldev/nexora/shield/SecureWindowCallbacks;
    invoke-direct {{v0}}, Ldev/nexora/shield/SecureWindowCallbacks;-><init>()V
    invoke-virtual {{p0, v0}}, Landroid/app/Application;->registerActivityLifecycleCallbacks(Landroid/app/Application$ActivityLifecycleCallbacks;)V
    const/4 v0, 0x1
    sput-boolean v0, Ldev/nexora/shield/NativeShield;->secureWindowInstalled:Z
    :secure_done
    return-void
    :try_secure_end
    .catch Ljava/lang/Throwable; {{:try_secure .. :try_secure_end}} :secure_failed
    goto :secure_return
    :secure_failed
    :secure_return
    return-void
    :already_installed
    return-void
.end method

.method public static run(I[I)I
    .registers 2
    invoke-static {{p0, p1}}, Ldev/nexora/shield/NativeShield;->nInt(I[I)I
    move-result p0
    return p0
.end method

.method public static string(I)Ljava/lang/String;
    .registers 1
    invoke-static {{p0}}, Ldev/nexora/shield/NativeShield;->nString(I)Ljava/lang/String;
    move-result-object p0
    invoke-virtual {{p0}}, Ljava/lang/String;->intern()Ljava/lang/String;
    move-result-object p0
    return-object p0
.end method
"#
    )
}

pub(crate) fn source_inventory(root: &Path) -> Result<BTreeMap<PathBuf, String>> {
    let mut output = BTreeMap::new();
    for (relative, source) in read_smali_tree(root)? {
        let normalized = source
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        output.insert(relative, normalized);
    }
    Ok(output)
}

/// Smali inventory with method order and label spelling normalized away.
///
/// `assemble_verified` compares the Smali source a stage intends to ship
/// with the Smali baksmali renders from the assembled DEX. Two spellings
/// of the same code must compare equal there:
///
/// * method order inside a file carries no semantics — the DEX orders
///   methods canonically, so generated Smali (the packer's stub/loader,
///   written in file order) disassembles in a different method order;
/// * label spelling carries no semantics either — a hand-written `:loop`
///   disassembles as an offset label (`:goto_5`), and `:done` as
///   `:cond_a`; only the branch TARGETS matter, which the normalized
///   form preserves (labels map by first appearance within each method,
///   so a retargeted branch still changes the normalized text).
///
/// Anything else — instructions, registers, constants, signatures,
/// annotations — compares literally, so a real alteration still fails
/// the round-trip check.
pub(crate) fn normalized_inventory(root: &Path) -> Result<BTreeMap<PathBuf, String>> {
    let mut output = BTreeMap::new();
    for (relative, source) in read_smali_tree(root)? {
        output.insert(relative, normalize_smali_source(&source));
    }
    Ok(output)
}

/// Read every `.smali` file under `root` (relative path + raw content),
/// refusing symlinks, non-Smali files and oversized trees.
fn read_smali_tree(root: &Path) -> Result<Vec<(PathBuf, String)>> {
    let mut output = Vec::new();
    let mut queue = vec![root.to_path_buf()];
    let mut total = 0usize;
    while let Some(directory) = queue.pop() {
        for item in fs::read_dir(directory)? {
            let item = item?;
            let kind = item.file_type()?;
            if kind.is_symlink() {
                return Err(refuse("smali tree contains a symlink"));
            }
            if kind.is_dir() {
                queue.push(item.path());
                continue;
            }
            if item.path().extension().and_then(|s| s.to_str()) != Some("smali") {
                return Err(refuse("unexpected smali output"));
            }
            let source = String::from_utf8(read_bounded(&item.path(), 256 * 1024 * 1024 - total)?)
                .map_err(|_| refuse("invalid smali text"))?;
            total = total
                .checked_add(source.len())
                .ok_or_else(|| refuse("smali inventory too large"))?;
            if total > 256 * 1024 * 1024 || output.len() >= 65535 {
                return Err(refuse("smali inventory too large"));
            }
            let relative = item
                .path()
                .strip_prefix(root)
                .map_err(|_| refuse("invalid smali path"))?
                .to_path_buf();
            output.push((relative, source));
        }
    }
    output.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(output)
}

/// Normalize one Smali source for round-trip comparison: trimmed,
/// non-empty, non-comment lines; method blocks sorted canonically;
/// labels renamed by first appearance within each method; numeric
/// literals rendered as baksmali renders them.
/// Sort the `.field` declarations of a Smali prefix (the lines before
/// the first `.method`), keeping each field's annotation block with
/// it and every other line in place. See `normalize_smali_source`
/// for why field order is not compared.
fn sort_field_declarations(prefix: Vec<String>) -> Vec<String> {
    // A group is one `.field` line plus its annotation block (if the
    // next line starts an `.annotation`, through its `.end annotation`).
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut rest: Vec<String> = Vec::new();
    let mut first_field_at: Option<usize> = None;
    let mut index = 0_usize;
    while index < prefix.len() {
        let line = &prefix[index];
        if line.starts_with(".field ") {
            if first_field_at.is_none() {
                first_field_at = Some(rest.len());
            }
            let mut group = vec![line.clone()];
            index += 1;
            if index < prefix.len() && prefix[index].starts_with(".annotation") {
                while index < prefix.len() {
                    let annotation_line = prefix[index].clone();
                    let ends = annotation_line == ".end annotation";
                    group.push(annotation_line);
                    index += 1;
                    if ends {
                        break;
                    }
                }
            }
            groups.push(group);
        } else {
            rest.push(line.clone());
            index += 1;
        }
    }
    if groups.len() < 2 {
        return prefix;
    }
    groups.sort_by(|a, b| a[0].cmp(&b[0]));
    let at = first_field_at.unwrap_or(rest.len());
    let mut merged: Vec<String> = Vec::with_capacity(prefix.len());
    merged.extend(rest[..at].iter().cloned());
    for group in groups {
        merged.extend(group);
    }
    merged.extend(rest[at..].iter().cloned());
    merged
}

fn normalize_smali_source(source: &str) -> String {
    let mut prefix: Vec<String> = Vec::new();
    let mut methods: Vec<String> = Vec::new();
    let mut block = String::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let normalized = normalize_smali_line(trimmed);
        if trimmed.starts_with(".method ") || !block.is_empty() {
            block.push_str(&normalized);
            block.push('\n');
            if trimmed == ".end method" {
                methods.push(std::mem::take(&mut block));
            }
        } else {
            prefix.push(normalized);
        }
    }
    if !block.is_empty() {
        // Unterminated method: keep the partial block so the comparison
        // still sees it (the assembler would refuse it anyway).
        methods.push(block);
    }
    methods.sort_by_key(|method| method_order_key(method.lines().next().unwrap_or("")));
    // Field declarations are compared as a set, not in order: the DEX
    // writer preserves field_ids order from the original DEX (sorted by
    // the ORIGINAL names), while smali re-sorts field_ids by the
    // CURRENT names on assembly — so after renaming, a round-trip can
    // legitimately reorder two fields of one class (e.g. `age`/`name`
    // renamed to `gn7`/`cb0g`). Field order is not semantic (fields
    // are referenced by index), so only the multiset of field
    // declarations is compared. A field keeps its annotation block
    // with it (the lines from `.annotation` to `.end annotation`
    // directly after the `.field` line); every other prefix line
    // keeps its order.
    let prefix = sort_field_declarations(prefix);
    let mut out = prefix.join("\n");
    for method in methods {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&normalize_method_labels(&method));
    }
    out
}

/// Normalize one Smali line for round-trip comparison.
///
/// baksmali canonicalizes numeric literals when it renders them, and the
/// source a stage writes need not match that spelling:
/// * `0x811c9dc5` renders as `-0x7ee3623b` (high bit set → negative
///   two's-complement form) and `0x01000193` as `0x1000193` (no leading
///   zeros);
/// * a `const` whose value is a plausible float gains a trailing comment
///   (`const v2, 0x4b50584e    # 1.3654094E7f`);
/// * baksmali renders a static field's initializer even when it is
///   the type default (`= null`, `= false`, `= 0x0`, ... — 29 files
///   in the real VPN 1.0.82 DEX carry `= null`), but the smali
///   assembler omits TRAILING default-valued entries from the DEX
///   `static_values` array (verified empirically: a lone
///   `.field public static a:Z = false` loses its initializer on
///   assembly, while the same field followed by `= true` keeps it).
///   An encoded default and an absent initializer are identical in
///   DEX semantics — the field starts at the type default either
///   way — so `.field` lines lose a trailing default initializer
///   for their declared type on BOTH sides. Round 11 Fase F task 6
///   fix: the first local Maximum protect of the real VPN died
///   exactly here, in `assemble_verified`, once the O.1.3 factory
///   refusal was fixed.
///
/// None of these change the code, so the check compares the canonical
/// form. `const-string` lines are left alone: their content is literal
/// text, not a number. Only `.field` lines lose a default suffix —
/// an annotation element `name = null` is real encoded content and
/// keeps comparing literally, and a non-default initializer
/// (`= 0x1`, `= true`, ...) is never stripped.
fn normalize_smali_line(trimmed: &str) -> String {
    if trimmed.starts_with("const-string") {
        return trimmed.to_owned();
    }
    let mut line = trimmed.to_owned();
    if trimmed.starts_with(".field ") {
        if let Some(type_token) = line
            .split(':')
            .nth(1)
            .and_then(|rest| rest.split([' ', '=']).next())
            .map(str::to_owned)
        {
            let type_token = type_token.as_str();
            let default_suffix = match type_token {
                "Z" => Some(" = false"),
                "B" => Some(" = 0x0t"),
                "S" => Some(" = 0x0s"),
                "C" | "I" => Some(" = 0x0"),
                "J" => Some(" = 0x0L"),
                "F" | "D" => Some(" = 0.0"),
                _ if type_token.starts_with('L') || type_token.starts_with('[') => Some(" = null"),
                _ => None,
            };
            if let Some(suffix) = default_suffix {
                if let Some(stripped) = line.strip_suffix(suffix) {
                    line = stripped.to_owned();
                }
            }
            // baksmali may render a float default with an `f` suffix.
            if type_token == "F" {
                if let Some(stripped) = line.strip_suffix(" = 0.0f") {
                    line = stripped.to_owned();
                }
            }
        }
    }
    if trimmed.starts_with("const") {
        if let Some(index) = line.find(" #") {
            line.truncate(index);
        }
    }
    line.split_whitespace()
        .map(canonicalize_hex_token)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Render one whitespace-delimited token the way baksmali renders a hex
/// literal: no leading zeros, high-bit-set 32-bit values in negative
/// two's-complement form. Non-hex tokens pass through unchanged.
fn canonicalize_hex_token(token: &str) -> String {
    let (base, comma) = match token.strip_suffix(',') {
        Some(stripped) => (stripped, ","),
        None => (token, ""),
    };
    let (negative, digits) = if let Some(rest) = base
        .strip_prefix("-0x")
        .or_else(|| base.strip_prefix("-0X"))
    {
        (true, rest)
    } else if let Some(rest) = base.strip_prefix("0x").or_else(|| base.strip_prefix("0X")) {
        (false, rest)
    } else {
        return token.to_owned();
    };
    let (digits, wide) = match digits.strip_suffix('L') {
        Some(stripped) => (stripped, true),
        None => (digits, false),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return token.to_owned();
    }
    let Ok(value) = u64::from_str_radix(digits, 16) else {
        return token.to_owned();
    };
    let rendered = if wide {
        if negative || value & (1 << 63) != 0 {
            let magnitude = if negative {
                value
            } else {
                0u64.wrapping_sub(value)
            };
            format!("-0x{magnitude:x}L")
        } else {
            format!("0x{value:x}L")
        }
    } else if negative {
        format!("-0x{value:x}")
    } else if value & 0x8000_0000 != 0 && value <= 0xFFFF_FFFF {
        format!("-0x{:x}", 0x1_0000_0000u64 - value)
    } else {
        format!("0x{value:x}")
    };
    format!("{rendered}{comma}")
}

/// Canonical order of a method block: direct methods (constructors,
/// statics, privates) first, then by signature — the same key
/// `ordered_methods` uses, so normalized sources and ordered sources
/// agree.
fn method_order_key(header: &str) -> (bool, String) {
    let direct = header.contains(" static ")
        || header.contains(" private ")
        || header.contains(" constructor ");
    (
        !direct,
        header.split_whitespace().last().unwrap_or("").to_owned(),
    )
}

/// Rename every `:label` in one method body by first appearance
/// (`:loop` → `:L0`, `:done` → `:L1`, …). A label definition and its
/// uses map to the same index because the scan runs in source order;
/// identical instruction streams therefore normalize identically, and
/// any retargeted branch changes the normalized text.
fn normalize_method_labels(method: &str) -> String {
    let mut labels: Vec<String> = Vec::new();
    let mut out = String::with_capacity(method.len());
    let mut chars = method.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != ':' {
            out.push(ch);
            continue;
        }
        let mut name = String::from(":");
        while let Some(&next) = chars.peek() {
            if next.is_ascii_alphanumeric() || next == '_' {
                if let Some(taken) = chars.next() {
                    name.push(taken);
                }
            } else {
                break;
            }
        }
        if name.len() == 1 {
            // Bare ':' (not a label): keep it as-is.
            out.push(':');
            continue;
        }
        let index = if let Some(index) = labels.iter().position(|label| label == &name) {
            index
        } else {
            labels.push(name.clone());
            labels.len() - 1
        };
        let _ = write!(out, ":L{index}");
    }
    out
}

pub(crate) fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(refuse("runtime input must be a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(u64::try_from(limit).map_err(|_| refuse("invalid runtime budget"))? + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(refuse("runtime input exceeds budget"));
    }
    Ok(bytes)
}

pub(crate) fn ordered_methods(source: &str) -> String {
    let mut prefix = String::new();
    let mut methods = Vec::new();
    let mut block = String::new();
    for line in source.lines() {
        if line.starts_with(".method ") || !block.is_empty() {
            block.push_str(line);
            block.push('\n');
            if line == ".end method" {
                methods.push(std::mem::take(&mut block));
            }
        } else if methods.is_empty() {
            prefix.push_str(line);
            prefix.push('\n');
        }
    }
    methods.sort_by_key(|method| method_order_key(method.lines().next().unwrap_or("")));
    for method in methods {
        prefix.push_str(&method);
        prefix.push('\n');
    }
    prefix
}

/// Register-fit check for generated Smali (test-only).
///
/// Round 11 Paso 0: ART rejected the whole `NativeShield` class at
/// load because `exportRevealedImage()` used `move-result-object p0`
/// in a zero-parameter method (`.registers 1`): smali assembles `p0`
/// as register 1, out of range, and neither the assembler nor any
/// host-side test caught it — only the device verifier did (Phase O
/// run 47576384402: `VerifyError: ... register index out of range
/// (1 >= 1)`). The check therefore validates `pN` references too,
/// not just `vN`: `pN` is valid only for `N < params` (parameters,
/// including `this` for instance methods), and `.registers` must
/// cover the parameters.
#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) fn assert_generated_smali_registers_fit(source: &str, what: &str) {
    let mut current: Option<(usize, usize, usize, String)> = None;
    for line in source.lines() {
        let trimmed = line.trim();
        if let Some(header) = trimmed.strip_prefix(".method ") {
            let params = count_smali_parameters(header);
            // Access flags are the words before the method name
            // (the token holding `(`); `static` must be matched as
            // a whole flag — `<clinit>` is declared as `static
            // constructor`, with no leading space, so a substring
            // test for `" static "` would misread it as an
            // instance method and charge it a `this` register.
            let flags = header.split('(').next().unwrap_or("");
            let is_static = flags.split_whitespace().any(|flag| flag == "static");
            let instance = usize::from(!is_static);
            current = Some((0, params + instance, 0, header.to_string()));
            continue;
        }
        if trimmed == ".end method" {
            if let Some((declared, params, max_v, header)) = current.take() {
                // Native declarations have no body and no `.registers`
                // line: there is nothing to fit.
                let flags = header.split('(').next().unwrap_or("");
                if flags.split_whitespace().any(|flag| flag == "native") {
                    continue;
                }
                assert!(
                    declared >= params,
                    "{what}: {header} declares {declared} registers but needs {params} parameter registers"
                );
                assert!(
                    max_v <= declared.saturating_sub(params),
                    "{what}: {header} uses v{} but declares {declared} registers with {params} parameters",
                    max_v.saturating_sub(1)
                );
            }
            continue;
        }
        if let Some((declared, params, max_v, header)) = &mut current {
            if let Some(value) = trimmed.strip_prefix(".registers ") {
                *declared = value.trim().parse().expect("registers value");
            }
            for token in trimmed.split(|c: char| !c.is_ascii_alphanumeric()) {
                if token.len() < 2 || !token[1..].chars().all(|c| c.is_ascii_digit()) {
                    continue;
                }
                match token.as_bytes()[0] {
                    b'v' => {
                        let index: usize = token[1..].parse().expect("register number");
                        *max_v = (*max_v).max(index + 1);
                    }
                    b'p' => {
                        let index: usize = token[1..].parse().expect("register number");
                        assert!(
                            index < *params,
                            "{what}: {header} uses p{index} but has only {params} parameter registers"
                        );
                    }
                    _ => {}
                }
            }
        }
    }
    assert!(current.is_none(), "{what}: unterminated method");
}

/// Count the parameter registers of a `.method` header: one per
/// parameter type in the signature (arrays count once, `L...;`
/// counts once), except the wide types `J` and `D`, which occupy
/// two registers each — a `long` parameter is `pN`/`pN+1`, so a
/// checker that counted it once would refuse the high half.
#[cfg(test)]
fn count_smali_parameters(header: &str) -> usize {
    let Some(start) = header.find('(') else {
        return 0;
    };
    let Some(end) = header.find(')') else {
        return 0;
    };
    count_descriptor_slots(&header[start + 1..end])
}

/// Count the parameter registers of a method descriptor's
/// parameter list: one per parameter type (arrays count once,
/// `L...;` counts once), except the wide types `J` and `D`,
/// which occupy two registers each — a `long` parameter is
/// `pN`/`pN+1`, so a checker that counted it once would refuse
/// the high half.
#[cfg(test)]
fn count_descriptor_slots(signature: &str) -> usize {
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
            // Wide types occupy two registers (low + high half).
            'J' | 'D' => count += 2,
            _ => count += 1,
        }
    }
    count
}

/// Check that every `invoke-*` in generated Smali passes
/// exactly the registers its callee descriptor needs: one slot
/// per parameter (`J`/`D` count two), plus one for `this` on a
/// non-static invoke. The register-fit check above cannot see
/// this: it only bounds declared registers and used `v` indices.
/// A short invoke list is a boot-time `VerifyError`, not a
/// host-side failure — Phase O run 48471274023 (Fase D tarea 4)
/// died on exactly this: `verifyCachedVerdict([B[B[B[BJ)I`
/// was invoked with 5 registers instead of 6 (the `long`
/// occupies two), in both the packed loader and the
/// `NativeShield` wrapper, so every protected APK crashed at
/// class-load time with "expected 5 arguments, found 6".
/// The check runs over the whole generated source, so it also
/// pins every pre-existing invoke.
#[cfg(test)]
#[allow(clippy::panic)] // Test-only checker: a malformed invoke is a test failure, by design.
pub(crate) fn assert_generated_smali_invoke_arity(source: &str, what: &str) {
    for line in source.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("invoke-") else {
            continue;
        };
        let (kind, rest) = rest
            .split_once(|c: char| c.is_whitespace())
            .unwrap_or((rest, ""));
        // `static` covers `static/range` too (a range invoke
        // passes no `this`); every other kind is an instance
        // invoke and its first register is `this`.
        let is_static = kind.starts_with("static");
        let Some(open) = rest.find('{') else {
            panic!("{what}: invoke without a register list: {trimmed}");
        };
        let Some(close) = rest.find('}') else {
            panic!("{what}: invoke without a closing brace: {trimmed}");
        };
        let registers = &rest[open + 1..close];
        let listed = if let Some((from, to)) = registers.split_once("..") {
            let parse = |text: &str| -> usize {
                text.trim()
                    .trim_start_matches(['v', 'p'])
                    .parse()
                    .unwrap_or_else(|_| panic!("{what}: bad range register in {trimmed}"))
            };
            let (from, to) = (parse(from), parse(to));
            assert!(to >= from, "{what}: empty register range in {trimmed}");
            to - from + 1
        } else {
            registers
                .split(',')
                .filter(|token| !token.trim().is_empty())
                .count()
        };
        let Some(arrow) = rest.find("->") else {
            panic!("{what}: invoke without a method reference: {trimmed}");
        };
        let after_arrow = &rest[arrow + 2..];
        let Some(open_paren) = after_arrow.find('(') else {
            panic!("{what}: invoke without a descriptor: {trimmed}");
        };
        let Some(close_paren) = after_arrow.find(')') else {
            panic!("{what}: invoke without a closing paren: {trimmed}");
        };
        let params = &after_arrow[open_paren + 1..close_paren];
        let expected = count_descriptor_slots(params) + usize::from(!is_static);
        assert_eq!(
            listed, expected,
            "{what}: {trimmed} passes {listed} registers but the callee needs {expected}"
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    #[test]
    fn replacement_preserves_owner_flags_and_other_methods() -> Result<()> {
        let source = ".class Ltest/A;\n.method public static value()I\n.registers 1\nconst/4 v0, 0x1\nreturn v0\n.end method\n.method public static keep()V\n.registers 0\nreturn-void\n.end method\n";
        let updated = replace_method(source, "value()I", &int_stub(7, 0))?;
        assert!(updated.contains(".method public static value()I"));
        assert!(updated.contains("NativeShield;->run(I[I)I"));
        assert!(updated
            .ends_with(".method public static keep()V\n.registers 0\nreturn-void\n.end method\n"));
        assert!(!updated.contains("const/4 v0, 0x1"));
        Ok(())
    }

    #[test]
    fn replacement_refuses_ambiguous_or_annotated_contracts() {
        let method = ".method public static value()I\n.annotation runtime Ltest/Keep;\n.end annotation\n.end method\n";
        assert!(replace_method(method, "value()I", &int_stub(0, 0)).is_err());
        assert!(replace_method(&method.repeat(2), "value()I", "").is_err());
        assert!(replace_method(method, "missing()I", "").is_err());
    }

    #[test]
    fn normalized_inventory_ignores_label_spelling_and_method_order() {
        let named = ".class public Ltest/A;\n.super Ljava/lang/Object;\n.method public static loop()V\n.registers 2\nconst/4 v0, 0x0\n:loop\nif-ge v0, v1, :done\nadd-int/lit8 v0, v0, 0x1\ngoto :loop\n:done\nreturn-void\n.end method\n.method public static first()V\n.registers 0\nreturn-void\n.end method\n";
        let offset = ".class public Ltest/A;\n.super Ljava/lang/Object;\n.method public static first()V\n.registers 0\nreturn-void\n.end method\n.method public static loop()V\n.registers 2\nconst/4 v0, 0x0\n:goto_5\nif-ge v0, v1, :cond_11\nadd-int/lit8 v0, v0, 0x1\ngoto :goto_5\n:cond_11\nreturn-void\n.end method\n";
        assert_eq!(
            normalize_smali_source(named),
            normalize_smali_source(offset)
        );
    }

    #[test]
    fn normalized_inventory_ignores_field_declaration_order() {
        // Round 6: after renaming, a round-trip can reorder two
        // fields of one class (the DEX writer keeps field_ids order
        // by the original names, smali re-sorts by the new ones).
        // An annotated field keeps its block with it when sorted.
        let a = ".class public Ltest/User;\n.super Ljava/lang/Object;\n.field private age:I\n.annotation runtime Ljava/lang/Deprecated;\n.end annotation\n.field private name:Ljava/lang/String;\n.method public <init>()V\n.registers 1\nreturn-void\n.end method\n";
        let b = ".class public Ltest/User;\n.super Ljava/lang/Object;\n.field private name:Ljava/lang/String;\n.field private age:I\n.annotation runtime Ljava/lang/Deprecated;\n.end annotation\n.method public <init>()V\n.registers 1\nreturn-void\n.end method\n";
        assert_eq!(normalize_smali_source(a), normalize_smali_source(b));
    }

    #[test]
    fn normalized_inventory_still_catches_a_changed_field() {
        let a = ".class public Ltest/User;\n.super Ljava/lang/Object;\n.field private age:I\n.method public <init>()V\n.registers 1\nreturn-void\n.end method\n";
        let b = ".class public Ltest/User;\n.super Ljava/lang/Object;\n.field private age:J\n.method public <init>()V\n.registers 1\nreturn-void\n.end method\n";
        assert_ne!(normalize_smali_source(a), normalize_smali_source(b));
    }

    #[test]
    fn normalized_inventory_still_catches_a_retargeted_branch() {
        let a = ".class public Ltest/A;\n.method public static loop()V\n.registers 2\n:loop\ngoto :loop\n:done\nreturn-void\n.end method\n";
        let b = ".class public Ltest/A;\n.method public static loop()V\n.registers 2\n:loop\ngoto :done\n:done\nreturn-void\n.end method\n";
        assert_ne!(normalize_smali_source(a), normalize_smali_source(b));
    }

    #[test]
    fn normalized_inventory_still_catches_a_changed_instruction() {
        let a = ".class public Ltest/A;\n.method public static value()I\n.registers 1\nconst/4 v0, 0x1\nreturn v0\n.end method\n";
        let b = a.replace("0x1", "0x2");
        assert_ne!(normalize_smali_source(a), normalize_smali_source(&b));
    }

    #[test]
    fn normalized_inventory_ignores_baksmali_literal_spelling() {
        let source = ".class public Ltest/A;\n.method public static value()I\n.registers 1\nconst v0, 0x811c9dc5\nconst v1, 0x01000193\nconst v2, 0x4b50584e\nreturn v0\n.end method\n";
        let rendered = ".class public Ltest/A;\n.method public static value()I\n.registers 1\nconst v0, -0x7ee3623b\nconst v1, 0x1000193\nconst v2, 0x4b50584e    # 1.3654094E7f\nreturn v0\n.end method\n";
        assert_eq!(
            normalize_smali_source(source),
            normalize_smali_source(rendered)
        );
    }

    #[test]
    fn normalized_inventory_ignores_null_field_initializer_spelling() {
        // Round 11 Fase F task 6 fix: baksmali renders a null static
        // initializer as a trailing `= null` on the `.field` line;
        // smali drops it on assembly (null is the DEX default). The
        // two spellings must compare equal — but a NON-null
        // initializer is real content and must still differ.
        let with_null = ".class public Ltest/A;\n.super Ljava/lang/Object;\n.field private static volatile parser:Ltest/U; = null\n.method public <init>()V\n.registers 1\nreturn-void\n.end method\n";
        let without_null = ".class public Ltest/A;\n.super Ljava/lang/Object;\n.field private static volatile parser:Ltest/U;\n.method public <init>()V\n.registers 1\nreturn-void\n.end method\n";
        assert_eq!(
            normalize_smali_source(with_null),
            normalize_smali_source(without_null)
        );
        let with_value = ".class public Ltest/A;\n.super Ljava/lang/Object;\n.field private static final count:I = 0x7\n.method public <init>()V\n.registers 1\nreturn-void\n.end method\n";
        let with_other_value = ".class public Ltest/A;\n.super Ljava/lang/Object;\n.field private static final count:I = 0x8\n.method public <init>()V\n.registers 1\nreturn-void\n.end method\n";
        assert_ne!(
            normalize_smali_source(with_value),
            normalize_smali_source(with_other_value),
            "a changed field initializer must still be caught"
        );
        // The other defaults smali drops when trailing: boolean
        // false and int 0x0 (the next two failures the real VPN
        // protect hit, in H2/t3.smali and a1/I.smali).
        let bool_default = ".class public Ltest/A;\n.super Ljava/lang/Object;\n.field public static b:Z = false\n.field public static c:I = 0x0\n.field public static d:J = 0x0L\n.method public <init>()V\n.registers 1\nreturn-void\n.end method\n";
        let bool_bare = ".class public Ltest/A;\n.super Ljava/lang/Object;\n.field public static b:Z\n.field public static c:I\n.field public static d:J\n.method public <init>()V\n.registers 1\nreturn-void\n.end method\n";
        assert_eq!(
            normalize_smali_source(bool_default),
            normalize_smali_source(bool_bare)
        );
        let bool_true = ".class public Ltest/A;\n.super Ljava/lang/Object;\n.field public static b:Z = true\n.field public static c:I = 0x0\n.field public static d:J = 0x0L\n.method public <init>()V\n.registers 1\nreturn-void\n.end method\n";
        assert_ne!(
            normalize_smali_source(bool_true),
            normalize_smali_source(bool_bare),
            "true is not the default and must still differ"
        );
    }

    #[test]
    fn normalized_inventory_keeps_string_contents_literal() {
        let a = ".class public Ltest/A;\n.method public static value()V\n.registers 1\nconst-string v0, \"0x811c9dc5\"\nreturn-void\n.end method\n";
        let b = a.replace("0x811c9dc5", "-0x7ee3623b");
        assert_ne!(normalize_smali_source(a), normalize_smali_source(&b));
    }

    #[test]
    fn helper_declares_the_packed_dex_native_open() {
        // Round 10 phase A, piece A3: the generated `NativeShield`
        // class must declare the JNI entry the v2 loader calls —
        // without the declaration the stub's `invoke-static` would
        // fail with `NoSuchMethodError` at boot, after the `.so`
        // already linked. The declaration takes the signing lineage
        // (`[[B`), the encrypted `.dat` (`[B`) and the unit name,
        // and returns the decrypted DEX bytes (`[B`).
        // Round 11 Paso 0, attempt 7: the declaration must be
        // PUBLIC. It was `private` since round 10, and the loader
        // (`PackedDexLoader.openPackedDexV2`, a different class)
        // calls it directly — ART throws `IllegalAccessError` at
        // the call site (Phase O run 47619627413: the first-boot
        // path, unmasked by the attempt-6 branch fix, died in
        // `openPackedDexV2` -> `loadPackedDex` ->
        // `NexoraProvider.onCreate`). The other native entries
        // stay private because only `NativeShield` itself calls
        // them (via its public wrappers); `nOpenPackedDex` has
        // no wrapper — the loader is its only caller.
        let source = helper("deadbeef");
        assert!(source
            .contains(".method public static native nOpenPackedDex([[B[BLjava/lang/String;)[B"));
        assert!(
            !source.contains(
                ".method private static native nOpenPackedDex([[B[BLjava/lang/String;)[B"
            ),
            "nOpenPackedDex must be public: PackedDexLoader calls it from another class"
        );
        // Every other native entry the `.so` exports stays declared.
        // Round 11 Fase C tarea 2: `JNI_OnLoad` registers all
        // sixteen natives with `RegisterNatives`, and registration
        // fails the whole call if any table entry has no matching
        // declaration — so the three entries that were never
        // declared (`nativeRuntimeApiVersion`, `nativeAbiCode`,
        // `nInstallPlayIntegrity`) are declared here too, even
        // though the stub never calls them: without the
        // declaration `JNI_OnLoad` would fail and the library
        // would never load.
        for declaration in [
            ".method private static native nOpenAsset(Landroid/content/res/AssetManager;Ljava/lang/String;I)Ljava/io/InputStream;",
            ".method private static native nBind(Ljava/lang/String;)V",
            ".method private static native nConstant(I)Ljava/lang/Object;",
            ".method private static native nInt(I[I)I",
            ".method private static native nString(I)Ljava/lang/String;",
            ".method private static native nStart(Landroid/content/Context;)I",
            ".method private static native nativeRuntimeApiVersion()I",
            ".method private static native nativeAbiCode()I",
            ".method private static native nInstallPlayIntegrity(Landroid/content/Context;J)I",
            ".method private static native nVerifyLocalKeyAttestation([B[B)I",
            ".method private static native nGetStrongGateEvidence()[B",
            ".method private static native nVerifyCachedVerdict([B[B[B[BJ)I",
        ] {
            assert!(
                source.contains(declaration),
                "NativeShield must still declare {declaration}"
            );
        }
        // Round 11 Fase D, §6.5: the packed loader (another
        // class) cannot call the private native directly, so the
        // public wrapper is the call path — it must exist and
        // delegate to the native with the same signature.
        assert!(
            source.contains(
                ".method public static installPlayIntegrity(Landroid/content/Context;J)I"
            ) && source.contains(
                "Ldev/nexora/shield/NativeShield;->nInstallPlayIntegrity(Landroid/content/Context;J)I"
            ),
            "NativeShield must expose the installPlayIntegrity wrapper over the native"
        );
        // Round 11 Fase D, tarea 3: same shape for the local key
        // attestation verifier.
        assert!(
            source.contains(".method public static verifyLocalKeyAttestation([B[B)I")
                && source.contains(
                    "Ldev/nexora/shield/NativeShield;->nVerifyLocalKeyAttestation([B[B)I"
                ),
            "NativeShield must expose the verifyLocalKeyAttestation wrapper over the native"
        );
        // Round 11 Fase D, tarea 4: same shape for the evidence
        // getter and the cached-verdict verifier.
        assert!(
            source.contains(".method public static getStrongGateEvidence()[B")
                && source.contains("Ldev/nexora/shield/NativeShield;->nGetStrongGateEvidence()[B"),
            "NativeShield must expose the getStrongGateEvidence wrapper over the native"
        );
        assert!(
            source.contains(".method public static verifyCachedVerdict([B[B[B[BJ)I")
                && source
                    .contains("Ldev/nexora/shield/NativeShield;->nVerifyCachedVerdict([B[B[B[BJ)I"),
            "NativeShield must expose the verifyCachedVerdict wrapper over the native"
        );
    }

    #[test]
    fn component_factory_registers_fit() {
        // Round 11 Paso 0, mechanism A: the generated factory is
        // assembled into the stub DEX and loaded by the framework
        // itself — a register miscount here is a boot-time
        // VerifyError, not a host-side failure, so the same fit
        // check that caught the NativeShield bug must run over it.
        // The factory must also name the packed loader it delegates
        // to, delegate all four instantiable component kinds, and
        // leave instantiateApplication on the default implementation
        // (the stub Application lives in the base DEX and is created
        // before the packed loader exists).
        let source = component_factory();
        assert_generated_smali_registers_fit(&source, "component factory");
        assert_generated_smali_invoke_arity(&source, "component factory");
        assert!(
            source.contains(
                "Ldev/nexora/shield/PackedDexLoader;->packedClassLoader()Ljava/lang/ClassLoader;"
            ),
            "the factory must delegate to the packed class loader"
        );
        for method in [
            "instantiateActivity(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Activity;",
            "instantiateService(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Service;",
            "instantiateReceiver(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/content/BroadcastReceiver;",
            "instantiateProvider(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/content/ContentProvider;",
            "instantiateApplication(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/app/Application;",
        ] {
            assert!(
                source.contains(&format!(".method public {method}")),
                "the factory must implement {method}"
            );
        }
        // Only ClassNotFoundException falls back to the framework
        // default; any other load failure must propagate.
        assert!(
            source.contains(".catch Ljava/lang/ClassNotFoundException;"),
            "the factory must fall back only on ClassNotFoundException"
        );
        assert!(
            !source.contains("dexElements") && !source.contains("pathList"),
            "the factory must never touch the base loader's internals"
        );
        // Round 11 Paso 0, attempt 3: each delegating method logs
        // WHY it fell back — `null-loader` when the packed loader
        // was never installed, `<kind>-cnfe` when the packed loader
        // did not know the class — through logFactory, so a boot
        // that still fails with ClassNotFoundException says which
        // side of the load failed instead of staying silent.
        assert!(
            source.contains(".method private static logFactory(Ljava/lang/String;)V"),
            "the factory must define its log helper"
        );
        for marker in [
            "NEXORA_FACTORY:activity-cnfe",
            "NEXORA_FACTORY:activity-null-loader",
            "NEXORA_FACTORY:provider-cnfe",
            "NEXORA_FACTORY:provider-null-loader",
            "NEXORA_FACTORY:receiver-cnfe",
            "NEXORA_FACTORY:receiver-null-loader",
            "NEXORA_FACTORY:service-cnfe",
            "NEXORA_FACTORY:service-null-loader",
        ] {
            assert!(
                source.contains(marker),
                "the factory must log the fallback reason {marker}"
            );
        }
    }

    #[test]
    fn provider_loads_the_packed_dex_only_below_api_28() {
        // Round 11 Fase A, fix API 24 (2026-12-11, Phase O run
        // 48750174262): the provider loads the packed DEX, but
        // ONLY on API < 28. History: the provider used to load it
        // on every API (Paso 0, attempts 4/5/8:
        // loadPackedDexIfPresent, gated on hasPackedDex, with its
        // own NoClassDefFoundError catch for guard-only APKs)
        // until 585b18e9 removed the load — the rewrap runs inside
        // loadPackedDex, and the AndroidKeyStore provider is not
        // ready inside a ContentProvider, so Maximum died closed
        // inside this provider on Pedro's Redmi 14C on every boot.
        // The load moved to PackedApplication.onCreate + the
        // factory lazy-ensure (f2be141c), but that left API 24-27
        // with NO load hook at all: the factory
        // (AppComponentFactory) exists only from API 28, and
        // PackedApplication.onCreate's load never executes before
        // the first activity in practice (fixed4; Phase O
        // 48750174262 logcat: zero NEXORA_LOAD lines on API 24
        // while the exempt activity reached NativeShield.string
        // with the image unrevealed). The provider is the only
        // hook that works on 24-27, so the load is restored here,
        // gated to SDK_INT < 28. On API 28+ the provider still
        // does NOT load (the factory covers it, and the Keystore
        // timing for Maximum stays fixed). On API < 28 only
        // Standard can exist (the profile gate refuses
        // Hardened/Maximum on minSdk 24-25), and Standard degrades
        // on a not-ready Keystore instead of failing closed.
        // A guard failure is still caught below, logged
        // (NEXORA_GUARD_REJECTED / UNEXPECTED_FAILURE) and
        // rethrown: fail-closed, never silent.
        let source = provider();
        assert_generated_smali_registers_fit(&source, "provider");
        // The API gate: SDK_INT read + compare against 28 (0x1c).
        assert!(
            source.contains("Landroid/os/Build$VERSION;->SDK_INT:I"),
            "onCreate must read SDK_INT for the API gate"
        );
        assert!(
            source.contains("const/16 v2, 0x1c"),
            "onCreate must compare SDK_INT against 28"
        );
        assert!(
            source.contains("if-ge v1, v2, :skip_packed_load"),
            "onCreate must skip the load on API 28+"
        );
        // The helper exists, with its NoClassDefFoundError catch
        // for guard-only APKs (attempt-8 case).
        assert!(
            source.contains(".method private loadPackedDexIfPresent"),
            "the load helper must exist for the API < 28 leg"
        );
        assert!(
            source.contains(".catch Ljava/lang/NoClassDefFoundError;"),
            "the helper must catch NoClassDefFoundError for guard-only APKs"
        );
        // The call is gated: it sits after the if-ge, before the
        // guard install. Code references, not comment words: the
        // smali comments above still narrate the removed load, so
        // the assertions target invoke references and positions.
        let on_create = source
            .split(".method public onCreate()Z")
            .nth(1)
            .expect("the provider must define onCreate");
        let gate = on_create
            .find("if-ge v1, v2, :skip_packed_load")
            .expect("onCreate must gate the load on SDK_INT");
        let load = on_create
            .find("NexoraProvider;->loadPackedDexIfPresent")
            .expect("onCreate must call the load helper on API < 28");
        let install = on_create
            .find("NativeShield;->install(Landroid/content/Context;)V")
            .expect("onCreate must install the guard");
        let ret = on_create.find("return v0").expect("onCreate must return");
        assert!(
            gate < load && load < install && install < ret,
            "the gated load must run before the guard install, which runs before the return"
        );
        assert!(
            source.contains("NEXORA_GUARD_REJECTED"),
            "the provider must still log guard rejections"
        );
        assert!(
            source.contains("NEXORA_GUARD_UNEXPECTED_FAILURE"),
            "the provider must still log unexpected guard failures"
        );
        assert!(
            source.contains(".catch Ljava/lang/Throwable;"),
            "the provider must still catch guard failures"
        );
    }

    #[test]
    fn secure_window_callbacks_set_flag_secure_and_install_gates_on_r7() {
        // Fase 1 Grupo 2, R7: the callbacks set FLAG_SECURE
        // (0x2000) + filterTouchesWhenObscured on created and
        // resumed activities, and NativeShield.install registers
        // them only when the native side reports R7 applied.
        let source = secure_window();
        assert_generated_smali_registers_fit(&source, "secure-window");
        assert_generated_smali_invoke_arity(&source, "secure-window");
        assert!(source.contains("const/16 v1, 0x2000"), "FLAG_SECURE value");
        assert!(
            source.contains("Landroid/view/Window;->setFlags(II)V"),
            "setFlags call"
        );
        assert!(
            source.contains("setFilterTouchesWhenObscured(Z)V"),
            "obscured-touch filtering"
        );
        assert!(
            source.contains(".implements Landroid/app/Application$ActivityLifecycleCallbacks;"),
            "lifecycle callbacks interface"
        );
        let helper_source = helper("deadbeef");
        assert!(
            helper_source.contains("nSecureWindowEnabled()Z"),
            "install must query the native R7 state"
        );
        assert!(
            helper_source.contains("registerActivityLifecycleCallbacks"),
            "install must register the callbacks"
        );
        assert!(
            helper_source.contains(".method private static native nGetRaspEvidence()[B"),
            "the RASP evidence native must be declared or RegisterNatives skips it"
        );
        assert!(
            helper_source.contains(".method private static native nGetR6Evidence()[B"),
            "the R6 evidence native must be declared or RegisterNatives skips it"
        );
        assert!(
            helper_source.contains(".method private static native nGetMemoryEvidence()[B"),
            "the M1 evidence native must be declared or RegisterNatives skips it"
        );
    }

    #[test]
    fn install_is_synchronized_and_idempotent_per_process() {
        // Bloqueo 3 (multiproceso): one guard provider clone
        // per declared process means install runs once per
        // process; a repeat call in the same process must
        // return without re-entering nStart (which used to
        // throw on the already-set GUARD), and the flag must
        // latch only after nStart succeeds so a refused
        // first install is never recorded as installed.
        let source = helper("deadbeef");
        assert!(
            source
                .contains(".method public static synchronized install(Landroid/content/Context;)V"),
            "install must be synchronized"
        );
        assert!(
            source.contains(".field private static guardInstalled:Z"),
            "install must carry its idempotency flag"
        );
        let flag_read = source
            .find("sget-boolean v0, Ldev/nexora/shield/NativeShield;->guardInstalled:Z")
            .expect("install must read the flag");
        let n_start = source
            .find("NativeShield;->nStart(Landroid/content/Context;)I")
            .expect("install must call nStart");
        let flag_write = source
            .find("sput-boolean v1, Ldev/nexora/shield/NativeShield;->guardInstalled:Z")
            .expect("install must latch the flag");
        assert!(
            flag_read < n_start && n_start < flag_write,
            "flag read before nStart, latched only after it succeeds"
        );
    }

    #[test]
    fn helper_registers_fit() {
        // Round 11 Paso 0: ART rejected the whole `NativeShield`
        // class at load because `exportRevealedImage()` used
        // `move-result-object p0` in a zero-parameter method
        // (`.registers 1`) — smali assembled `p0` as register 1,
        // out of range, and no host-side test caught it. The
        // register-fit check (which validates `pN` too) must run
        // over the generated helper, not just the stub/loader.
        // Round 11 Fase D, tarea 4: the same holds for invoke
        // arity — the cached-verdict wrapper passed 5 registers
        // for a 6-slot `([B[B[B[BJ)I` call (the `long` is wide)
        // and Phase O run 48471274023 died on the VerifyError.
        assert_generated_smali_registers_fit(&helper("deadbeef"), "helper");
        assert_generated_smali_invoke_arity(&helper("deadbeef"), "helper");
    }

    #[test]
    fn register_fit_accepts_the_high_half_of_a_wide_parameter() {
        // Round 11 Fase D, §6.5: a `long` parameter occupies two
        // registers (`p1`/`p2` after a `Context p0`), so the
        // checker must count it as two — the
        // `installPlayIntegrity(Landroid/content/Context;J)I`
        // wrapper passes the whole `long` to the native and the
        // fit check over the helper must accept it.
        let wide = ".class public Ltest/A;\n.method public static value(Landroid/content/Context;J)I\n.registers 3\ninvoke-static {p0, p1, p2}, Ltest/A;->nValue(Landroid/content/Context;J)I\nmove-result p0\nreturn p0\n.end method\n";
        assert_generated_smali_registers_fit(wide, "wide-parameter");
    }

    #[test]
    #[should_panic(expected = "uses p0 but has only 0 parameter registers")]
    fn register_fit_rejects_parameter_register_without_parameters() {
        // The exact shape of the Paso 0 bug: a zero-parameter
        // method that moves its result into `p0`. The checker must
        // refuse it, so a future regression fails the suite instead
        // of the device verifier.
        let broken = ".class public Ltest/A;\n.method public static value()[B\n.registers 1\nmove-result-object p0\nreturn-object p0\n.end method\n";
        assert_generated_smali_registers_fit(broken, "broken");
    }

    #[test]
    fn sealed_stubs_registers_fit() {
        // The sealed-method stub bodies are spliced into target
        // methods, so wrap each in a method with the matching
        // signature and run the same fit check over it.
        let cases: [(&str, String); 5] = [
            (
                "constant",
                format!(
                    ".method public static value()I\n{}\n.end method\n",
                    constant_stub(7, 'I').expect("constant stub")
                ),
            ),
            (
                "string",
                format!(
                    ".method public static value()Ljava/lang/String;\n{}\n.end method\n",
                    string_stub(7)
                ),
            ),
            (
                "int-0",
                format!(
                    ".method public static value()I\n{}\n.end method\n",
                    int_stub(7, 0)
                ),
            ),
            (
                "int-2",
                format!(
                    ".method public static value(II)I\n{}\n.end method\n",
                    int_stub(7, 2)
                ),
            ),
            (
                "int-3",
                format!(
                    ".method public static value(III)I\n{}\n.end method\n",
                    int_stub(7, 3)
                ),
            ),
        ];
        for (what, source) in cases {
            assert_generated_smali_registers_fit(&source, what);
        }
    }
}
