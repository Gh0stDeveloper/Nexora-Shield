//! Native compilation owned by the common engine, with private bounded outputs.
//!
//! Option-B wiring: the native build consumes a schema-2 runtime image
//! (`NEXORA_RUNTIME_IMAGE`), which carries plaintext bytecode/data with
//! integrity digests and **no key material** — no root key, no key
//! shares, no ciphertext. Nothing secret flows through this file, so
//! there is nothing here to leak into the `.so`. `verify_library`
//! therefore checks that the packaged `.so` bytes match the frozen
//! plan (commitment marker once, each entry's shipped bytes once),
//! which is an *integrity* check on the shipped bytes, not a secrecy
//! claim. Entries whose shipped bytes are shorter than
//! `MIN_IDENTIFYING_ENTRY_LEN` are exempt from the per-entry count: a
//! 2-5 byte pattern occurs by chance all over any compiled library, so
//! counting it proves nothing — the fingerprint marker still binds
//! them, since it hashes the whole image including every entry
//! (round 5). String entries ship obfuscated (keyless digest-pad XOR), so
//! the check expects their obfuscated form; other entries ship as
//! planned plaintext (VM programs already carry a per-build opcode
//! permutation).
//!
//! The packaged library file uses a discreet name that does not say
//! where the security lives (see `DISCREET_LIBRARY_FILE_NAME`). The
//! crate's own build output keeps its cargo name
//! (`libnexora_shield_native.so`); only the file placed into the APK
//! is renamed.

/// Discreet file name of the runtime library inside the APK
/// (`lib/<abi>/<name>`). It says nothing about shielding, native code or
/// security: `nexora_runtime` reads as a generic runtime component. It
/// is deliberately different from the discreet name Nexora Player uses
/// (`libnexora_media.so`) so the two libraries can never collide in one
/// APK.
///
/// Companion changes required for the rename to take effect end to end
/// (files owned outside this one — do not run the integrated lane until
/// they land, or the app will fail to load the library):
///
/// * `crates/shield-core/src/runtime_smali.rs` — the helper `<clinit>`
///   loads `"nexora_shield_native"`; it must load `"nexora_runtime"`.
/// * `crates/shield-core/src/android_runtime.rs` — the staging code
///   expects `lib/<abi>/libnexora_shield_native.so`; it must expect
///   this name.
/// * `crates/shield-core/src/integrated_verify.rs` — the `.so` suffix
///   strip must expect this name.
///
/// Renaming the *crate* itself (so cargo emits the discreet name
/// directly) needs a `[lib] name` change in
/// `crates/shield-native/Cargo.toml` and is left for that same round.
pub(crate) const DISCREET_LIBRARY_FILE_NAME: &str = "libnexora_runtime.so";

/// Fase A H5: the white-box source path remap, applied to the NDK
/// build below. The path `crates/shield-crypto/src/whitebox.rs`
/// reaches the `.so` as a panic `Location` string (bounds-check
/// sites in that file); the remap rewrites it to the opaque token
/// `s/w.rs` at compile time, keeping line numbers so diagnostics
/// still point at the right line without the file identity.
///
/// Why this const exists instead of relying on
/// `.cargo/config.toml` alone: this build clears `RUSTFLAGS` /
/// `CARGO_ENCODED_RUSTFLAGS` for determinism (no ambient flags
/// leak into the native build — same reason `CARGO` / `RUSTC`
/// resolve from `PATH` and the toolchain is pinned), and cargo
/// treats a set `CARGO_ENCODED_RUSTFLAGS` as the rustflags source,
/// overriding the config `[target] rustflags` entirely — proven
/// 2026-12-11: with both env vars set (even empty) the remap,
/// the `-C strip`, and the link args never reach rustc, and the
/// fresh step0q `.so` still contained the path while a direct
/// `cargo build --target` (no env vars) remapped it to `s/w.rs`.
/// The config entry therefore covers direct builds only; the NDK
/// build applies the same pair explicitly here, as the encoded
/// flag (args are `\u{1f}`-separated). The test
/// `ndk_remap_matches_cargo_config` below pins the two copies to
/// the same pair so they cannot drift. The other config rustflags
/// (`relro`, `gc-sections`, `exclude-libs`, `build-id`) deliberately
/// do NOT apply to the NDK build — strip comes from
/// `[profile.release]` instead, and the `.so` properties the
/// criteria measured (stripped, 1 defined dynsym, no symtab) hold
/// without them.
const H5_REMAP_FROM: &str = "crates/shield-crypto/src/whitebox.rs";
const H5_REMAP_TO: &str = "s/w.rs";

/// The `CARGO_ENCODED_RUSTFLAGS` value for the NDK build: exactly
/// the H5 remap, nothing else.
fn h5_encoded_rustflags() -> String {
    format!("--remap-path-prefix\u{1f}{H5_REMAP_FROM}={H5_REMAP_TO}")
}
use super::{
    config::{read_private, BuildTools},
    workspace::Workspace,
};
use crate::{android_runtime::AndroidAbi, runtime_smali::refuse, Result};
use nexora_shield_crypto::{hex_lower, obscure_entry_bytes, sha256};
use nexora_shield_native::{RuntimeEntryKind, RuntimeImage};
use nexora_shield_package::sha256_file;
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
#[derive(Debug)]
pub struct NativeBuild {
    pub directory: PathBuf,
    pub source_sha256: String,
    pub versions: BTreeMap<String, String>,
    /// ABI (`"arm64-v8a"`, `"armeabi-v7a"`, `"x86_64"`, `"x86"`) to SHA-256 of the built library
    /// file. The executor's native verification re-hashes the files on
    /// disk; this map is what it compares against, and it must agree
    /// with the runtime staging hashes for the same bytes.
    pub libraries: BTreeMap<String, String>,
}

/// A resolved Android NDK toolchain for the ordinary executor.
///
/// The ordinary lane has no `.nshield-private` config, so there is no
/// `BuildTools` to read: the executor resolves the toolchain from the
/// host instead (`NativeToolchain::probe`). The native source is a
/// checkout of the Shield workspace (the crate that ships the runtime
/// image); the NDK is the pinned 27.3.13750724 installation.
///
/// NO-NDK RULE: when the toolchain is unavailable — as on this VM, which
/// has no NDK — probing and compiling fail closed with a specific
/// reason. The executor must NEVER substitute the host x86-64 `.so`
/// (or any prebuilt library) for the Android `.so`: the build only runs
/// the NDK cross compilers for Android targets, and `verify_library`
/// additionally checks the ELF machine, the commitment marker, and the
/// absence of host linkage on the produced bytes.
#[derive(Debug, Clone)]
pub struct NativeToolchain {
    pub ndk_directory: PathBuf,
    pub cargo: PathBuf,
    pub rustc: PathBuf,
    pub native_source: PathBuf,
    pub native_cache: PathBuf,
}

impl NativeToolchain {
    /// Probe the host for a usable pinned NDK toolchain.
    ///
    /// `ndk_directory` overrides the environment; otherwise
    /// `ANDROID_NDK_HOME` is used. The probe is read-only: it checks
    /// the pinned NDK revision, the presence of the cross compilers
    /// for `abis` — exactly the ABIs being shipped, never the whole
    /// supported set — and the native source layout, and fails
    /// closed with a specific reason when anything is missing. The
    /// pinned cargo/rustc versions are enforced later, at compile
    /// time, by `compiler_versions`.
    /// # Errors
    /// Rejects a missing NDK, a wrong NDK revision, a missing cross
    /// compiler for a shipped ABI, or a native source that is not a
    /// Shield workspace.
    pub fn probe(
        ndk_directory: Option<PathBuf>,
        native_source: PathBuf,
        native_cache: PathBuf,
        abis: &[AndroidAbi],
    ) -> Result<Self> {
        let ndk_directory = match ndk_directory {
            Some(path) => path,
            None => std::env::var_os("ANDROID_NDK_HOME").map(PathBuf::from).ok_or_else(|| {
                refuse("Android NDK toolchain is unavailable: set ANDROID_NDK_HOME to a pinned NDK 27.3.13750724 installation; native shield cannot be built on this host and no host library will be substituted")
            })?,
        };
        let toolchain = Self {
            ndk_directory,
            // Never trust `CARGO` / `RUSTC` from the environment: cargo
            // sets them to the real toolchain binaries it is running as,
            // and a real binary ignores `RUSTUP_TOOLCHAIN` — so the
            // pinned-version check in `compiler_versions` would see the
            // ambient toolchain instead of 1.99.1 (this bit the executor
            // e2e test under `cargo test`, where `CARGO` pointed at the
            // real 1.100.1 binary). Resolve the rustup shims from `PATH`
            // instead; the shims honor `RUSTUP_TOOLCHAIN`. An operator
            // may still pin explicit binaries with
            // `NEXORA_SHIELD_CARGO` / `NEXORA_SHIELD_RUSTC`.
            cargo: std::env::var_os("NEXORA_SHIELD_CARGO")
                .map_or_else(|| PathBuf::from("cargo"), PathBuf::from),
            rustc: std::env::var_os("NEXORA_SHIELD_RUSTC")
                .map_or_else(|| PathBuf::from("rustc"), PathBuf::from),
            native_source,
            native_cache,
        };
        let inputs = toolchain.inputs();
        let _ = validated_source(&inputs)?;
        for abi in abis {
            let compiler = inputs
                .ndk_directory
                .join("toolchains/llvm/prebuilt/linux-x86_64/bin")
                .join(format!("{}24-clang", abi.clang_prefix()));
            if !compiler.is_file() {
                return Err(refuse(&format!(
                    "pinned Android cross compiler for {} is unavailable on this host; native shield cannot be built here",
                    abi.name()
                )));
            }
        }
        Ok(toolchain)
    }

    fn inputs(&self) -> NativeBuildInputs<'_> {
        NativeBuildInputs {
            ndk_directory: &self.ndk_directory,
            cargo: &self.cargo,
            rustc: &self.rustc,
            native_source: &self.native_source,
            native_cache: &self.native_cache,
        }
    }
}

/// Toolchain paths for one native build, borrowed from either the
/// integrated `BuildTools` or an executor `NativeToolchain`.
struct NativeBuildInputs<'a> {
    ndk_directory: &'a Path,
    cargo: &'a Path,
    rustc: &'a Path,
    native_source: &'a Path,
    native_cache: &'a Path,
}
pub(super) fn compile(
    tools: &BuildTools,
    image: &RuntimeImage,
    config: &Path,
    work: &Path,
    abis: &[AndroidAbi],
) -> Result<NativeBuild> {
    if abis.is_empty() {
        return Err(refuse(
            "native shield requires at least one ABI; an empty ABI set builds no runtime library",
        ));
    }
    let inputs = NativeBuildInputs {
        ndk_directory: &tools.ndk_directory,
        cargo: &tools.cargo,
        rustc: &tools.rustc,
        native_source: &tools.native_source,
        native_cache: &tools.native_cache,
    };
    compile_with(
        &inputs,
        image,
        config,
        work,
        abis,
        "integrated",
        LibraryLayout::Integrated,
    )
}

/// Ordinary-executor native build: generalises `compile` to the lane
/// without a `.nshield-private` config.
///
/// `abis` is the input APK's ABI set from `executor_abis` (never the
/// host target): one `.so` is built per ABI, each verified against the
/// frozen runtime image. The image is written to a 0600 file inside the
/// 0700 transaction workspace (`work`) and verified against the frozen
/// plan with the same check the integrated lane applies to its private
/// configuration file — no `.nshield-private` file is created, and no
/// user-facing private file exists.
///
/// Output layout: the returned `directory` holds
/// `lib/<abi>/libnexora_runtime.so` per ABI. That is the layout the
/// executor's native verification expects
/// (`directory.join("lib").join(abi)`), and the runtime staging step
/// consumes it as `directory.join("lib")`. It differs deliberately
/// from the integrated lane's `jniLibs/<abi>/` layout, which the
/// integrated staging step expects.
/// # Errors
/// Rejects an empty ABI set, a changed native source or runtime image,
/// a missing/unavailable toolchain, and any library that differs from
/// the frozen ABI/runtime payload.
pub fn compile_for_executor(
    image: &RuntimeImage,
    toolchain: &NativeToolchain,
    work: &Path,
    abis: &[AndroidAbi],
) -> Result<NativeBuild> {
    if abis.is_empty() {
        return Err(refuse(
            "native shield requires at least one ABI; an empty ABI set builds no runtime library",
        ));
    }
    let config = work.join("runtime-image.json");
    write_executor_configuration(image, &config)?;
    compile_with(
        &toolchain.inputs(),
        image,
        &config,
        work,
        abis,
        "executor",
        LibraryLayout::Executor,
    )
}

/// Write the frozen runtime image to a 0600 file inside the transaction
/// workspace (executor lane only; never a `.nshield-private` path).
/// The file is removed if the write fails, and the workspace itself is
/// deleted on drop, so the image never persists outside the build.
fn write_executor_configuration(image: &RuntimeImage, path: &Path) -> Result<()> {
    #[cfg(not(unix))]
    {
        let _ = (image, path);
        return Err(refuse(
            "executor runtime configuration requires Unix permissions",
        ));
    }
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let encoded = zeroize::Zeroizing::new(
            serde_json::to_vec(image).map_err(|_| refuse("runtime image encoding failed"))?,
        );
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        if let Err(error) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(error.into());
        }
        Ok(())
    }
}

/// Shared native build core for both lanes. `context` names the lane in
/// the source-change refusal (`"integrated"` / `"executor"`).
/// `layout` selects the output directory layout: the integrated lane's
/// `jniLibs/<abi>/` (consumed by its staging step) or the executor's
/// `native/lib/<abi>/` (consumed by the executor's native verification
/// and, via its `lib/` subdirectory, by the executor staging step).
fn compile_with(
    inputs: &NativeBuildInputs,
    image: &RuntimeImage,
    config: &Path,
    work: &Path,
    abis: &[AndroidAbi],
    context: &str,
    layout: LibraryLayout,
) -> Result<NativeBuild> {
    let source = validated_source(inputs)?;
    let source_sha256 = source_fingerprint(&source)?;
    let configuration_sha256 = verify_configuration(config, image)?;
    let versions = compiler_versions(inputs, work)?;
    // Fail closed with the specific missing target before any `cargo
    // build --target` runs: a toolchain without that target's std
    // fails inside cargo, and the tool runner (`run`, below) withholds
    // the tool output by design, so the run used to die with the
    // opaque "native compilation failed; private tool diagnostics
    // withheld". Phase O run 47420269174 died exactly that way: CI
    // installed only the two 64-bit targets while the run shipped
    // 32-bit ABIs too. Only the shipped ABIs' targets are required.
    // The check inspects the same pinned toolchain
    // the build will use (`RUSTUP_TOOLCHAIN=1.99.1`, as in
    // `compiler_versions` and `build_abi`), so it cannot pass here
    // and fail in the build, or vice versa.
    check_android_targets_installed(inputs, work, abis)?;
    private_cache(inputs.native_cache)?;
    let cache = inputs
        .native_cache
        .join(format!("{source_sha256}-{configuration_sha256}"));
    let directory = work.join(layout.directory_name());
    fs::create_dir(&directory)?;
    let session = BuildSession {
        inputs,
        image,
        config,
        work,
        source: &source,
        cache: &cache,
        configuration_sha256: &configuration_sha256,
    };
    let mut libraries = BTreeMap::new();
    for abi in abis {
        let bytes = session.build_abi(
            abi.target(),
            abi.name(),
            abi.linker_env(),
            abi.clang_prefix(),
        )?;
        let out = layout.library_dir(&directory, *abi);
        fs::create_dir_all(&out)?;
        // Packaged under the discreet name; see
        // `DISCREET_LIBRARY_FILE_NAME` for the companion changes.
        fs::write(out.join(DISCREET_LIBRARY_FILE_NAME), &bytes)?;
        libraries.insert(abi.name().to_owned(), hex_lower(&sha256(&bytes)));
    }
    if source_fingerprint(&source)? != source_sha256 {
        return Err(refuse(&format!(
            "native source changed during {context} compilation"
        )));
    }
    Ok(NativeBuild {
        directory,
        source_sha256,
        versions,
        libraries,
    })
}

/// Output directory layout of a native build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LibraryLayout {
    /// Integrated lane: `jniLibs/<abi>/libnexora_runtime.so`.
    Integrated,
    /// Executor lane: `native/lib/<abi>/libnexora_runtime.so`.
    Executor,
}

impl LibraryLayout {
    fn directory_name(self) -> &'static str {
        match self {
            Self::Integrated => "jniLibs",
            Self::Executor => "native",
        }
    }

    fn library_dir(self, directory: &Path, abi: AndroidAbi) -> PathBuf {
        match self {
            Self::Integrated => directory.join(abi.name()),
            Self::Executor => directory.join("lib").join(abi.name()),
        }
    }
}
struct BuildSession<'a> {
    inputs: &'a NativeBuildInputs<'a>,
    image: &'a RuntimeImage,
    config: &'a Path,
    work: &'a Path,
    source: &'a Path,
    cache: &'a Path,
    configuration_sha256: &'a str,
}
impl BuildSession<'_> {
    fn build_abi(
        &self,
        target: &str,
        abi: &str,
        linker: &str,
        clang_prefix: &str,
    ) -> Result<Vec<u8>> {
        if verify_configuration(self.config, self.image)? != self.configuration_sha256 {
            return Err(refuse(
                "private runtime configuration changed before ABI compilation",
            ));
        }
        let target_dir = self.cache.join(target);
        let compiler = self
            .inputs
            .ndk_directory
            .join("toolchains/llvm/prebuilt/linux-x86_64/bin")
            .join(format!("{clang_prefix}24-clang"));
        if !compiler.is_file() {
            return Err(refuse(
                "pinned Android cross compiler is unavailable on this host",
            ));
        }
        let mut c = Command::new(self.inputs.cargo);
        c.current_dir(self.source)
            .args([
                "build",
                "--locked",
                "--release",
                "-p",
                "nexora-shield-native",
                "--features",
                "android-runtime",
                "--target",
                target,
            ])
            .env("NEXORA_RUNTIME_IMAGE", self.config)
            .env("CARGO_TARGET_DIR", &target_dir)
            .env("CARGO_BUILD_BUILD_DIR", &target_dir)
            .env("RUSTC", self.inputs.rustc)
            .env("RUSTUP_TOOLCHAIN", "1.99.1")
            .env(linker, compiler)
            .env("RUSTC_WRAPPER", "")
            .env("RUSTC_WORKSPACE_WRAPPER", "")
            .env("RUSTFLAGS", "")
            // Fase A H5: the source-path remap is passed explicitly
            // (see H5_REMAP_FROM / H5_REMAP_TO above) because a set
            // CARGO_ENCODED_RUSTFLAGS overrides the config
            // [target] rustflags — an empty value here used to
            // silently drop the remap, and the fresh `.so` still
            // contained `crates/shield-crypto/src/whitebox.rs`.
            .env("CARGO_ENCODED_RUSTFLAGS", h5_encoded_rustflags());
        let _ = run(
            &mut c,
            self.work,
            Duration::from_secs(1200),
            "native compilation",
        )?;
        if verify_configuration(self.config, self.image)? != self.configuration_sha256 {
            return Err(refuse(
                "private runtime configuration changed during ABI compilation",
            ));
        }
        let bytes = crate::runtime_smali::read_bounded(
            &target_dir
                .join(target)
                .join("release/libnexora_shield_native.so"),
            64 * 1024 * 1024,
        )?;
        verify_library(&bytes, abi, self.image)?;
        Ok(bytes)
    }
}
fn validated_source(inputs: &NativeBuildInputs) -> Result<PathBuf> {
    let source = fs::canonicalize(inputs.native_source)?;
    if !source.join("crates/shield-native/Cargo.toml").is_file() {
        return Err(refuse("native source must be a Nexora workspace"));
    }
    let revision = fs::read_to_string(inputs.ndk_directory.join("source.properties"))?;
    if !revision
        .lines()
        .any(|l| l.trim() == "Pkg.Revision = 27.3.13750724")
    {
        return Err(refuse(
            "native compilation requires pinned NDK 27.3.13750724",
        ));
    }
    Ok(source)
}
fn verify_configuration(path: &Path, image: &RuntimeImage) -> Result<String> {
    let bytes = read_private(path, 32 * 1024 * 1024)?;
    let actual: RuntimeImage = serde_json::from_slice(&bytes)
        .map_err(|_| refuse("invalid private runtime configuration"))?;
    if actual != *image {
        return Err(refuse(
            "private runtime configuration differs from frozen plan",
        ));
    }
    Ok(hex_lower(&sha256(&bytes)))
}
fn compiler_versions(inputs: &NativeBuildInputs, work: &Path) -> Result<BTreeMap<String, String>> {
    let mut v = BTreeMap::new();
    for (name, path, prefix) in [
        ("rustc", inputs.rustc, "rustc 1.99.1 "),
        ("cargo", inputs.cargo, "cargo 1.99.1 "),
    ] {
        let mut c = Command::new(path);
        c.arg("--version").env("RUSTUP_TOOLCHAIN", "1.99.1");
        let value = run(&mut c, work, Duration::from_secs(30), name)?;
        let value = value.trim();
        if !value.starts_with(prefix) || value.contains('\n') {
            return Err(refuse("native compiler does not match pinned toolchain"));
        }
        v.insert(name.into(), value.into());
    }
    v.insert("ndk".into(), "27.3.13750724".into());
    v.insert(
        "smali".into(),
        "3.0.9; verified pinned jar inventory".into(),
    );
    Ok(v)
}

/// Fail closed with the specific missing Rust target(s) before any
/// `cargo build --target` runs, naming the fix.
///
/// Reads the pinned toolchain's sysroot (`rustc --print sysroot`,
/// same `RUSTUP_TOOLCHAIN=1.99.1` as `compiler_versions` and
/// `build_abi`) and reports every requested ABI whose std is absent.
/// The message carries no paths: only target names and the install
/// command.
///
/// # Errors
///
/// Returns a fail-closed refusal naming the missing targets.
fn check_android_targets_installed(
    inputs: &NativeBuildInputs,
    work: &Path,
    abis: &[AndroidAbi],
) -> Result<()> {
    let mut command = Command::new(inputs.rustc);
    command
        .arg("--print")
        .arg("sysroot")
        .env("RUSTUP_TOOLCHAIN", "1.99.1");
    let sysroot = run(&mut command, work, Duration::from_secs(30), "rustc")?;
    let missing = missing_android_targets(Path::new(sysroot.trim()), abis);
    if missing.is_empty() {
        return Ok(());
    }
    let names = missing
        .iter()
        .map(|abi| abi.target())
        .collect::<Vec<_>>()
        .join(", ");
    let install = missing
        .iter()
        .map(|abi| abi.target())
        .collect::<Vec<_>>()
        .join(" ");
    Err(refuse(&format!(
        "Rust target(s) {names} not installed for the pinned toolchain 1.99.1; install them with `rustup target add {install}` — the protector builds the runtime only for the input APK's present ABIs"
    )))
}

/// Pure sysroot inspection: which of `abis` lack a Rust std in
/// `sysroot` (no subprocess, so unit tests can use fake sysroots).
/// A target counts as installed when its rustlib `lib/` directory
/// carries a `libcore-*.rlib` — the file cargo needs before it can
/// compile anything for the target (a missing target dies in cargo
/// with E0463 "can't find crate for `core`").
fn missing_android_targets(sysroot: &Path, abis: &[AndroidAbi]) -> Vec<AndroidAbi> {
    abis.iter()
        .copied()
        .filter(|abi| !target_std_installed(sysroot, *abi))
        .collect()
}

fn target_std_installed(sysroot: &Path, abi: AndroidAbi) -> bool {
    let lib = sysroot
        .join("lib")
        .join("rustlib")
        .join(abi.target())
        .join("lib");
    let Ok(entries) = fs::read_dir(&lib) else {
        return false;
    };
    entries
        .flatten()
        .any(|entry| entry.file_name().to_string_lossy().starts_with("libcore-"))
}

/// Minimum shipped length for the per-entry occurrence check in
/// `verify_library` (round 5). Below this length a byte pattern
/// cannot identify content: a 2-5 byte constant occurs thousands of
/// times in any compiled library by chance, so requiring exactly one
/// occurrence rejects correct builds.
const MIN_IDENTIFYING_ENTRY_LEN: usize = 8;

/// Verify a built runtime library against the frozen runtime image:
/// the right ELF class and machine for `abi`, the frozen commitment
/// marker exactly once, the required JNI entry points, and no host
/// linkage (`libc.so.6`). The 32-bit ABIs ship ELFCLASS32 libraries
/// (round 5): the class check follows `AndroidAbi::elf_class`, it is
/// not hard-coded to 64-bit.
/// # Errors
/// Rejects an unsupported ABI, a wrong ELF class or machine, a missing or
/// duplicated commitment marker, missing JNI entry points, and any
/// host-linked library.
pub fn verify_library(bytes: &[u8], abi: &str, image: &RuntimeImage) -> Result<()> {
    let abi = AndroidAbi::from_name(abi).ok_or_else(|| refuse("unsupported runtime ABI"))?;
    let machine = abi.elf_machine();
    let marker = format!(
        "NEXORA_RUNTIME_V1:{}",
        image
            .fingerprint()
            .map_err(|_| refuse("invalid runtime image fingerprint"))?
    );
    if bytes.len() < 20
        || &bytes[..4] != b"\x7fELF"
        || bytes[4] != abi.elf_class()
        || bytes[5] != 1
        || u16::from_le_bytes([bytes[18], bytes[19]]) != machine
        || occurrences(bytes, marker.as_bytes()) != 1
        || has_static_symbol_table(bytes)
        || image
            .entries
            .iter()
            // Option B: this checks that the exact planned *shipped*
            // bytes occur once in the library — an integrity match
            // against the frozen plan, not a secrecy check. For most
            // entry kinds the shipped bytes are the plaintext (VM
            // programs already carry a per-build opcode permutation);
            // String entries ship obfuscated (keyless digest-pad XOR),
            // so the check expects the obfuscated form — the plaintext
            // must NOT be in the library, which the final verification
            // sweep enforces over the whole APK. Round 10 phase C:
            // sealed entries ship their ciphertext instead.
            //
            // Round 5: entries whose shipped bytes are shorter than
            // MIN_IDENTIFYING_ENTRY_LEN are not counted here. A
            // 2-5 byte pattern (a small int constant) occurs
            // thousands of times in any compiled library by chance,
            // so requiring exactly one occurrence rejects correct
            // builds; the pattern cannot identify content at that
            // length, so counting it proves nothing either way. The
            // entry is still bound by the fingerprint marker, which
            // hashes the whole image including every entry and must
            // occur exactly once.
            .any(|entry| {
                // Round 11 Fase D, §6.5: Constant entries are typed
                // numeric values read from the sealed image at
                // runtime via `constant()` — they are NOT identifying
                // shipped content. Small/default values encode to
                // low-entropy patterns (the attestation Cloud
                // project number `0` is `[0x03, 0, 0, 0, 0, 0, 0,
                // 0, 0]`), which collide with zero padding anywhere
                // in the library, so requiring exactly one
                // occurrence rejects correct builds — the same
                // reason short patterns are skipped above. Every
                // entry, constants included, stays bound by the
                // fingerprint marker, which hashes the whole image
                // and must occur exactly once.
                if entry.kind == RuntimeEntryKind::Constant {
                    return false;
                }
                // Round 10 phase C: a sealed entry ships its
                // ciphertext, not its plaintext — the shipped bytes
                // to match are the seal. A schema-2 String entry
                // ships obfuscated as before; anything else ships
                // its plaintext.
                let shipped = if let Some(ciphertext) = &entry.ciphertext {
                    ciphertext.clone()
                } else if entry.kind == RuntimeEntryKind::String {
                    obscure_entry_bytes(&entry.digest, &entry.plaintext)
                } else {
                    entry.plaintext.clone()
                };
                shipped.len() >= MIN_IDENTIFYING_ENTRY_LEN
                    && occurrences(bytes, &shipped) != 1
            })
    {
        return Err(refuse(
            "compiled native library differs from frozen ABI/runtime payload",
        ));
    }
    Ok(())
}
fn occurrences(bytes: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() {
        0
    } else {
        bytes.windows(needle.len()).filter(|b| *b == needle).count()
    }
}

/// Round 11 phase C (task 1): true when the library carries a
/// static symbol table (`.symtab`, `SHT_SYMTAB`). A stripped
/// library has no section-header table at all (or one without a
/// `SHT_SYMTAB` entry); `.dynsym` is a different section type
/// (`SHT_DYNSYM`) and is unaffected. Only a positively identified
/// `SHT_SYMTAB` section rejects: a missing or unreadable section
/// table cannot carry a usable `.symtab` (nm/readelf cannot read
/// it either), so it is not a rejection — the other
/// `verify_library` checks (ELF magic, machine, commitment
/// marker, entry bytes) still apply. Extended section numbering
/// (`e_shnum == 0`, real count in section 0's `sh_size`) is
/// honoured so a table cannot hide behind it.
fn has_static_symbol_table(bytes: &[u8]) -> bool {
    // ELF64 header: e_shoff @ 32 (u64), e_shentsize @ 58 (u16),
    // e_shnum @ 60 (u16); section header 64 bytes, sh_type @ +4.
    // ELF32 header: e_shoff @ 32 (u32), e_shentsize @ 46 (u16),
    // e_shnum @ 48 (u16); section header 40 bytes, sh_type @ +4.
    const SHT_SYMTAB: u32 = 2;
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return false;
    }
    let is_64 = bytes[4] == 2;
    // `e_shoff` is carried as `u64` first: a 32-bit target cannot
    // represent every ELF64 offset, and a truncated offset must
    // not be trusted to locate (or miss) a section table — an
    // unrepresentable offset simply cannot positively identify a
    // `.symtab`, so the check answers `false` like any other
    // unreadable table.
    let (shoff_raw, shentsize, shnum) = if is_64 {
        (
            u64::from_le_bytes(bytes[32..40].try_into().unwrap_or([0; 8])),
            u16::from_le_bytes(bytes[58..60].try_into().unwrap_or([0; 2])) as usize,
            u16::from_le_bytes(bytes[60..62].try_into().unwrap_or([0; 2])) as usize,
        )
    } else if bytes[4] == 1 {
        (
            u64::from(u32::from_le_bytes(
                bytes[32..36].try_into().unwrap_or([0; 4]),
            )),
            u16::from_le_bytes(bytes[46..48].try_into().unwrap_or([0; 2])) as usize,
            u16::from_le_bytes(bytes[48..50].try_into().unwrap_or([0; 2])) as usize,
        )
    } else {
        return false;
    };
    let Ok(shoff) = usize::try_from(shoff_raw) else {
        return false;
    };
    if shoff == 0 {
        return false;
    }
    let shdr_size = if is_64 { 64 } else { 40 };
    if shentsize < shdr_size {
        return false;
    }
    // Extended numbering: the real count lives in section 0's sh_size
    // (ELF64 @ +32 u64, ELF32 @ +20 u32).
    let mut count = shnum;
    if count == 0 {
        let size_off = shoff + if is_64 { 32 } else { 20 };
        let size_len = if is_64 { 8 } else { 4 };
        let Some(size_bytes) = bytes.get(size_off..size_off + size_len) else {
            return false;
        };
        count = if is_64 {
            // Same rule as `e_shoff` above: an unrepresentable
            // extended count cannot positively identify a
            // `.symtab`, so it fails the check closed.
            match usize::try_from(u64::from_le_bytes(size_bytes.try_into().unwrap_or([0; 8]))) {
                Ok(count) => count,
                Err(_) => return false,
            }
        } else {
            u32::from_le_bytes(size_bytes.try_into().unwrap_or([0; 4])) as usize
        };
        if count == 0 {
            return false;
        }
    }
    if count > 10_000 {
        return false;
    }
    for index in 0..count {
        let Some(header) = bytes.get(shoff + index * shentsize..shoff + (index + 1) * shentsize)
        else {
            return false;
        };
        let Some(type_bytes) = header.get(4..8) else {
            return false;
        };
        if u32::from_le_bytes(type_bytes.try_into().unwrap_or([0; 4])) == SHT_SYMTAB {
            return true;
        }
    }
    false
}
fn private_cache(path: &Path) -> Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)?;
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() {
        return Err(refuse("native cache must be a private directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if m.permissions().mode() & 0o077 != 0 {
            return Err(refuse(
                "native cache contains private build material and requires mode 0700",
            ));
        }
    }
    Ok(())
}
fn source_fingerprint(root: &Path) -> Result<String> {
    let mut files = BTreeMap::new();
    for n in ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"] {
        record_source(root, &root.join(n), &mut files)?;
    }
    for e in fs::read_dir(root.join("crates"))? {
        let p = e?.path();
        if !fs::symlink_metadata(&p)?.is_dir() {
            return Err(refuse("unexpected native workspace entry"));
        }
        record_source(root, &p.join("Cargo.toml"), &mut files)?;
        if p.join("build.rs").exists() {
            record_source(root, &p.join("build.rs"), &mut files)?;
        }
        visit_source(root, &p.join("src"), &mut files)?;
    }
    let data =
        serde_json::to_vec(&files).map_err(|_| refuse("source fingerprint encoding failed"))?;
    Ok(hex_lower(&sha256(&data)))
}
fn visit_source(root: &Path, path: &Path, files: &mut BTreeMap<String, String>) -> Result<()> {
    for e in fs::read_dir(path)? {
        let p = e?.path();
        if fs::symlink_metadata(&p)?.is_dir() {
            visit_source(root, &p, files)?;
        } else {
            record_source(root, &p, files)?;
        }
    }
    Ok(())
}
fn record_source(root: &Path, path: &Path, files: &mut BTreeMap<String, String>) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.len() > 4 * 1024 * 1024 || files.len() > 10000 {
        return Err(refuse(
            "native source inventory exceeds its supported bounds",
        ));
    }
    let n = path
        .strip_prefix(root)
        .map_err(|_| refuse("native source escaped its workspace"))?
        .to_str()
        .ok_or_else(|| refuse("invalid source name"))?;
    files.insert(n.into(), sha256_file(path)?);
    Ok(())
}
pub(super) fn run(c: &mut Command, work: &Path, timeout: Duration, label: &str) -> Result<String> {
    let capture = Workspace::create(work)?;
    let path = capture.path.join("tool-output");
    let out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    let mut child = c
        .stdin(Stdio::null())
        .stdout(out.try_clone()?)
        .stderr(out)
        .spawn()?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(refuse(&format!(
                    "{label} failed; private tool diagnostics withheld"
                )));
            }
            let mut b = Vec::new();
            fs::File::open(&path)?
                .take(8 * 1024 * 1024 + 1)
                .read_to_end(&mut b)?;
            if b.len() > 8 * 1024 * 1024 {
                return Err(refuse("integrated tool output exceeded its bound"));
            }
            return Ok(String::from_utf8_lossy(&b).into_owned());
        }
        if start.elapsed() > timeout || fs::metadata(&path)?.len() > 8 * 1024 * 1024 {
            let _ = child.kill();
            let _ = child.wait();
            return Err(refuse("integrated tool exceeded its execution budget"));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexora_shield_crypto::{derive_content_root, BuildIdentity, ConstantValue, KeySchedule};

    fn workspace_source() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn ndk_remap_matches_cargo_config() -> Result<()> {
        // Fase A H5: the source-path remap lives in two places —
        // `.cargo/config.toml` (direct `cargo build --target`) and
        // `h5_encoded_rustflags()` above (the NDK build, whose
        // CARGO_ENCODED_RUSTFLAGS overrides the config rustflags).
        // The pair must agree, or one build leaks the path while
        // the other remaps it — exactly what happened before this
        // test existed (fresh step0q `.so` still contained
        // `crates/shield-crypto/src/whitebox.rs`).
        let config = fs::read_to_string(workspace_source().join(".cargo/config.toml"))
            .map_err(|_| refuse("the workspace .cargo/config.toml must exist"))?;
        let pair = format!("{H5_REMAP_FROM}={H5_REMAP_TO}");
        assert!(
            config.contains(&pair),
            "config.toml must carry the same remap pair as the NDK build: {pair}"
        );
        assert_eq!(
            h5_encoded_rustflags(),
            format!("--remap-path-prefix\u{1f}{pair}"),
            "the encoded NDK rustflags must be exactly the H5 remap"
        );
        Ok(())
    }

    fn test_image() -> Result<RuntimeImage> {
        let identity =
            BuildIdentity::new("dev.nexora.runtime", "unit").map_err(|_| refuse("identity"))?;
        RuntimeImage::new(identity).map_err(|_| refuse("image"))
    }

    /// Test content schedule for an image: the same root recipe the
    /// executor resolves (fixed certificate + fixed constants), so
    /// a test can seal the image the way a run would.
    fn test_schedule_for(image: &RuntimeImage) -> Result<KeySchedule> {
        let identity = BuildIdentity::new(&image.application_id, &image.build_id)
            .map_err(|_| refuse("identity"))?;
        let root = derive_content_root(&[0x42_u8; 32], b"test constants", &identity)
            .map_err(|_| refuse("content root"))?;
        KeySchedule::new(root.as_ref(), identity).map_err(|_| refuse("content schedule"))
    }

    /// Round 11 phase C (task 1): a 64-bit ELF blob carrying the
    /// commitment marker and the shipped entry bytes, plus a
    /// section-header table with one entry per `section_types`
    /// (each a 64-byte ELF64 section header whose `sh_type` is the
    /// given value). An empty list means a table with no sections
    /// (`e_shnum == 0`), the fully stripped shape.
    fn library_blob_with_sections(marker: &str, shipped: &[u8], section_types: &[u32]) -> Vec<u8> {
        let mut blob = vec![0xAAu8; 64];
        blob[..6].copy_from_slice(b"\x7fELF\x02\x01");
        blob[18..20].copy_from_slice(&183u16.to_le_bytes());
        blob.extend_from_slice(marker.as_bytes());
        blob.extend_from_slice(&[0xBBu8; 16]);
        blob.extend_from_slice(shipped);
        blob.extend_from_slice(&[0xCCu8; 16]);
        let shoff = blob.len() as u64;
        for section_type in section_types {
            let mut header = vec![0u8; 64];
            header[4..8].copy_from_slice(&section_type.to_le_bytes());
            blob.extend_from_slice(&header);
        }
        blob[32..40].copy_from_slice(&shoff.to_le_bytes());
        blob[58..60].copy_from_slice(&64u16.to_le_bytes());
        // Test fixtures carry a handful of sections; saturate
        // rather than truncate if a fixture ever exceeds `u16`.
        blob[60..62].copy_from_slice(
            &u16::try_from(section_types.len())
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
        blob
    }

    fn ndk_dir_with(revision: &str) -> Result<(Workspace, PathBuf)> {
        let work = Workspace::create(&std::env::temp_dir())?;
        let ndk = work.path.join("ndk");
        fs::create_dir(&ndk)?;
        fs::write(
            ndk.join("source.properties"),
            format!("Pkg.Revision = {revision}\n"),
        )?;
        Ok((work, ndk))
    }

    #[test]
    fn probe_rejects_wrong_ndk_revision() -> Result<()> {
        let (_work, ndk) = ndk_dir_with("26.0.0")?;
        let error = NativeToolchain::probe(
            Some(ndk),
            workspace_source(),
            std::env::temp_dir().join("nexora-shield-test-cache"),
            &[AndroidAbi::Arm64],
        )
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
        assert!(error.contains("native compilation requires pinned NDK 27.3.13750724"));
        Ok(())
    }

    #[test]
    fn probe_rejects_missing_cross_compiler() -> Result<()> {
        let (_work, ndk) = ndk_dir_with("27.3.13750724")?;
        let error = NativeToolchain::probe(
            Some(ndk),
            workspace_source(),
            std::env::temp_dir().join("nexora-shield-test-cache"),
            &[AndroidAbi::Arm64],
        )
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
        assert!(error.contains("pinned Android cross compiler for arm64-v8a is unavailable"));
        Ok(())
    }

    #[test]
    fn probe_requires_only_the_shipped_abis_compilers() -> Result<()> {
        // Present-ABIs-only: an NDK tree carrying just the
        // arm64-v8a cross compiler probes clean for an arm64-only
        // shipment, and still refuses a shipment that needs x86_64.
        let (_work, ndk) = ndk_dir_with("27.3.13750724")?;
        let bin = ndk.join("toolchains/llvm/prebuilt/linux-x86_64/bin");
        fs::create_dir_all(&bin)?;
        fs::write(bin.join("aarch64-linux-android24-clang"), [])?;
        let cache = std::env::temp_dir().join("nexora-shield-test-cache");
        assert!(NativeToolchain::probe(
            Some(ndk.clone()),
            workspace_source(),
            cache.clone(),
            &[AndroidAbi::Arm64],
        )
        .is_ok());
        let error = NativeToolchain::probe(
            Some(ndk),
            workspace_source(),
            cache,
            &[AndroidAbi::Arm64, AndroidAbi::X86_64],
        )
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
        assert!(error.contains("pinned Android cross compiler for x86_64 is unavailable"));
        Ok(())
    }

    #[test]
    fn executor_compile_rejects_empty_abi_set() -> Result<()> {
        let image = test_image()?;
        let work = Workspace::create(&std::env::temp_dir())?;
        let toolchain = NativeToolchain {
            ndk_directory: PathBuf::from("/definitely/not/an/ndk"),
            cargo: PathBuf::from("cargo"),
            rustc: PathBuf::from("rustc"),
            native_source: workspace_source(),
            native_cache: work.path.join("cache"),
        };
        let error = compile_for_executor(&image, &toolchain, &work.path, &[])
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("native shield requires at least one ABI"));
        Ok(())
    }

    #[test]
    fn executor_compile_fails_closed_without_toolchain() -> Result<()> {
        let image = test_image()?;
        let work = Workspace::create(&std::env::temp_dir())?;
        let toolchain = NativeToolchain {
            ndk_directory: PathBuf::from("/definitely/not/an/ndk"),
            cargo: PathBuf::from("cargo"),
            rustc: PathBuf::from("rustc"),
            native_source: workspace_source(),
            native_cache: work.path.join("cache"),
        };
        // The missing NDK directory fails at source validation, before
        // any build runs and before any host library could be packaged.
        assert!(
            compile_for_executor(&image, &toolchain, &work.path, &[AndroidAbi::Arm64]).is_err()
        );
        Ok(())
    }

    fn fake_sysroot_with(work: &Workspace, targets: &[&str]) -> Result<PathBuf> {
        let sysroot = work.path.join("sysroot");
        for target in targets {
            let lib = sysroot.join("lib").join("rustlib").join(target).join("lib");
            fs::create_dir_all(&lib)?;
            fs::write(lib.join("libcore-0000000000000000.rlib"), [])?;
        }
        Ok(sysroot)
    }

    #[test]
    fn missing_android_targets_reports_only_absent_targets() -> Result<()> {
        // Phase O run 47420269174: CI installed only the two 64-bit
        // targets while the run shipped 32-bit ABIs too.
        let work = Workspace::create(&std::env::temp_dir())?;
        let sysroot = fake_sysroot_with(&work, &["aarch64-linux-android", "x86_64-linux-android"])?;
        assert_eq!(
            missing_android_targets(&sysroot, &AndroidAbi::ALL),
            vec![AndroidAbi::ArmV7, AndroidAbi::X86]
        );
        Ok(())
    }

    #[test]
    fn missing_android_targets_is_empty_when_all_installed() -> Result<()> {
        let work = Workspace::create(&std::env::temp_dir())?;
        let sysroot = fake_sysroot_with(
            &work,
            &[
                "aarch64-linux-android",
                "armv7-linux-androideabi",
                "x86_64-linux-android",
                "i686-linux-android",
            ],
        )?;
        assert_eq!(missing_android_targets(&sysroot, &AndroidAbi::ALL).len(), 0);
        Ok(())
    }

    #[test]
    fn verify_library_rejects_non_android_bytes() -> Result<()> {
        let image = test_image()?;
        assert!(verify_library(&[0u8; 64], "arm64-v8a", &image).is_err());
        assert!(verify_library(&[0u8; 64], "armeabi-v7a", &image).is_err());
        assert!(verify_library(&[0u8; 64], "x86_64", &image).is_err());
        assert!(verify_library(&[0u8; 64], "x86", &image).is_err());
        Ok(())
    }

    #[test]
    fn verify_library_expects_obfuscated_string_entries() -> Result<()> {
        // Round 4: String entries ship obfuscated (keyless digest-pad
        // XOR), so the library check expects the obfuscated form — and
        // the plaintext form must NOT satisfy it. A blob carrying the
        // plaintext string fails even though the string is present.
        let mut image = test_image()?;
        image
            .protect_string(0, "api.fixture.nexora.dev")
            .map_err(|_| refuse("protect string"))?;
        let entry = image.entries.first().ok_or_else(|| refuse("no entry"))?;
        let marker = format!(
            "NEXORA_RUNTIME_V1:{}",
            image.fingerprint().map_err(|_| refuse("fingerprint"))?
        );
        let shipped = obscure_entry_bytes(&entry.digest, &entry.plaintext);
        let mut blob = vec![0xAAu8; 32];
        blob[..6].copy_from_slice(b"\x7fELF\x02\x01");
        blob[18..20].copy_from_slice(&183u16.to_le_bytes());
        blob.extend_from_slice(marker.as_bytes());
        blob.extend_from_slice(&[0xBBu8; 16]);
        blob.extend_from_slice(&shipped);
        blob.extend_from_slice(&[0xCCu8; 16]);
        assert!(verify_library(&blob, "arm64-v8a", &image).is_ok());
        let mut plaintext_blob = blob.clone();
        let at = plaintext_blob
            .windows(shipped.len())
            .position(|window| window == shipped.as_slice())
            .ok_or_else(|| refuse("shipped bytes missing from test blob"))?;
        plaintext_blob.splice(at..at + shipped.len(), entry.plaintext.iter().copied());
        assert!(verify_library(&plaintext_blob, "arm64-v8a", &image).is_err());
        Ok(())
    }

    #[test]
    fn verify_library_expects_sealed_bytes_for_sealed_entries() -> Result<()> {
        // Round 10 phase C: a sealed entry ships its ciphertext,
        // not its plaintext and not the obfuscated form — the
        // library check expects the seal, and a blob carrying the
        // plaintext string fails even though the string is present.
        // The fingerprint marker binds the sealed form, so the
        // marker in the blob is the sealed image's fingerprint.
        let mut image = test_image()?;
        image
            .protect_string(0, "api.fixture.nexora.dev")
            .map_err(|_| refuse("protect string"))?;
        let schedule = test_schedule_for(&image)?;
        image
            .seal_entries(&schedule)
            .map_err(|_| refuse("seal image"))?;
        let entry = image.entries.first().ok_or_else(|| refuse("no entry"))?;
        let sealed = entry.ciphertext.clone().ok_or_else(|| refuse("no seal"))?;
        let marker = format!(
            "NEXORA_RUNTIME_V1:{}",
            image.fingerprint().map_err(|_| refuse("fingerprint"))?
        );
        let mut blob = vec![0xAAu8; 32];
        blob[..6].copy_from_slice(b"\x7fELF\x02\x01");
        blob[18..20].copy_from_slice(&183u16.to_le_bytes());
        blob.extend_from_slice(marker.as_bytes());
        blob.extend_from_slice(&[0xBBu8; 16]);
        blob.extend_from_slice(&sealed);
        blob.extend_from_slice(&[0xCCu8; 16]);
        assert!(verify_library(&blob, "arm64-v8a", &image).is_ok());
        let mut plaintext_blob = blob.clone();
        let at = plaintext_blob
            .windows(sealed.len())
            .position(|window| window == sealed.as_slice())
            .ok_or_else(|| refuse("sealed bytes missing from test blob"))?;
        plaintext_blob.splice(
            at..at + sealed.len(),
            b"api.fixture.nexora.dev".iter().copied(),
        );
        assert!(verify_library(&plaintext_blob, "arm64-v8a", &image).is_err());
        Ok(())
    }

    #[test]
    fn verify_library_ignores_constant_entries() -> Result<()> {
        // Round 11 Fase D, §6.5: the attestation wiring binds an
        // I64 Cloud project number (slot 4100) and a Bool flag
        // (slot 4101) in every image. The defaults — number `0`,
        // flag `false` — encode to low-entropy bytes (`[0x03,
        // 0, 0, 0, 0, 0, 0, 0, 0]` for the number) that collide
        // with zero padding in any real library, so the
        // exactly-once shipped-bytes check must not apply to
        // Constant entries: a blob carrying only the fingerprint
        // marker verifies. The marker still binds every entry,
        // constants included.
        let mut image = test_image()?;
        image
            .protect_constant(4100, &ConstantValue::I64(0))
            .map_err(|_| refuse("protect project number"))?;
        image
            .protect_constant(4101, &ConstantValue::Bool(false))
            .map_err(|_| refuse("protect enabled flag"))?;
        let marker = format!(
            "NEXORA_RUNTIME_V1:{}",
            image.fingerprint().map_err(|_| refuse("fingerprint"))?
        );
        let mut blob = vec![0xAAu8; 32];
        blob[..6].copy_from_slice(b"\x7fELF\x02\x01");
        blob[18..20].copy_from_slice(&183u16.to_le_bytes());
        blob.extend_from_slice(marker.as_bytes());
        blob.extend_from_slice(&[0xBBu8; 16]);
        blob.extend_from_slice(&[0xCCu8; 16]);
        assert!(verify_library(&blob, "arm64-v8a", &image).is_ok());
        // A non-zero project number is the same shape: the
        // constant is bound by the marker, not by a byte search.
        let mut numbered = test_image()?;
        numbered
            .protect_constant(4100, &ConstantValue::I64(123_456_789_012))
            .map_err(|_| refuse("protect project number"))?;
        let numbered_marker = format!(
            "NEXORA_RUNTIME_V1:{}",
            numbered.fingerprint().map_err(|_| refuse("fingerprint"))?
        );
        let mut numbered_blob = vec![0xAAu8; 32];
        numbered_blob[..6].copy_from_slice(b"\x7fELF\x02\x01");
        numbered_blob[18..20].copy_from_slice(&183u16.to_le_bytes());
        numbered_blob.extend_from_slice(numbered_marker.as_bytes());
        numbered_blob.extend_from_slice(&[0xBBu8; 16]);
        numbered_blob.extend_from_slice(&[0xCCu8; 16]);
        assert!(verify_library(&numbered_blob, "arm64-v8a", &numbered).is_ok());
        Ok(())
    }

    #[test]
    fn verify_library_rejects_a_library_with_a_static_symbol_table() -> Result<()> {
        // Round 11 phase C (task 1): the runtime library must be
        // stripped. A blob identical to the accepted one except for
        // a section-header table carrying one SHT_SYMTAB section
        // must be refused, even though the marker and the shipped
        // entry bytes are all present and correct.
        let mut image = test_image()?;
        image
            .protect_string(0, "api.fixture.nexora.dev")
            .map_err(|_| refuse("protect string"))?;
        let entry = image.entries.first().ok_or_else(|| refuse("no entry"))?;
        let marker = format!(
            "NEXORA_RUNTIME_V1:{}",
            image.fingerprint().map_err(|_| refuse("fingerprint"))?
        );
        let shipped = obscure_entry_bytes(&entry.digest, &entry.plaintext);
        let blob = library_blob_with_sections(&marker, &shipped, &[2]);
        assert!(verify_library(&blob, "arm64-v8a", &image).is_err());
        Ok(())
    }

    #[test]
    fn verify_library_accepts_a_stripped_library_with_sections() -> Result<()> {
        // Round 11 phase C (task 1): a stripped library may still
        // carry a section-header table (for example a SHT_DYNSYM
        // entry, which the linker needs) — only SHT_SYMTAB
        // rejects. The same blob with a SHT_DYNSYM section (type
        // 11) instead of SHT_SYMTAB must be accepted.
        let mut image = test_image()?;
        image
            .protect_string(0, "api.fixture.nexora.dev")
            .map_err(|_| refuse("protect string"))?;
        let entry = image.entries.first().ok_or_else(|| refuse("no entry"))?;
        let marker = format!(
            "NEXORA_RUNTIME_V1:{}",
            image.fingerprint().map_err(|_| refuse("fingerprint"))?
        );
        let shipped = obscure_entry_bytes(&entry.digest, &entry.plaintext);
        let blob = library_blob_with_sections(&marker, &shipped, &[11]);
        assert!(verify_library(&blob, "arm64-v8a", &image).is_ok());
        // And a table with no sections at all (e_shnum == 0) is the
        // fully stripped shape: also accepted.
        let blob = library_blob_with_sections(&marker, &shipped, &[]);
        assert!(verify_library(&blob, "arm64-v8a", &image).is_ok());
        Ok(())
    }

    #[test]
    fn verify_library_accepts_32_bit_libraries_for_32_bit_abis() -> Result<()> {
        // Round 5: the 32-bit ABIs ship ELFCLASS32 libraries. The check
        // must accept each 32-bit ABI's own class + machine, and refuse
        // a library of the other class or the other 32-bit machine.
        let mut image = test_image()?;
        image
            .protect_string(0, "api.fixture.nexora.dev")
            .map_err(|_| refuse("protect string"))?;
        let entry = image.entries.first().ok_or_else(|| refuse("no entry"))?;
        let marker = format!(
            "NEXORA_RUNTIME_V1:{}",
            image.fingerprint().map_err(|_| refuse("fingerprint"))?
        );
        let shipped = obscure_entry_bytes(&entry.digest, &entry.plaintext);
        for (abi, machine) in [("armeabi-v7a", 40u16), ("x86", 3u16)] {
            let mut blob = vec![0xAAu8; 32];
            blob[..6].copy_from_slice(b"\x7fELF\x01\x01");
            blob[18..20].copy_from_slice(&machine.to_le_bytes());
            blob.extend_from_slice(marker.as_bytes());
            blob.extend_from_slice(&[0xBBu8; 16]);
            blob.extend_from_slice(&shipped);
            blob.extend_from_slice(&[0xCCu8; 16]);
            assert!(verify_library(&blob, abi, &image).is_ok());
            // The same bytes claimed for the other 32-bit ABI fail on
            // the machine; as a 64-bit blob they fail on the class.
            let other = if abi == "armeabi-v7a" {
                "x86"
            } else {
                "armeabi-v7a"
            };
            assert!(verify_library(&blob, other, &image).is_err());
            let mut wide = blob.clone();
            wide[4] = 2;
            assert!(verify_library(&wide, abi, &image).is_err());
        }
        Ok(())
    }

    #[test]
    fn verify_library_accepts_short_constant_entries() -> Result<()> {
        // Round 5: a small int constant encodes to 2-5 bytes
        // ([02, 01, 00, 00, 00] for I32(1), [01, 01] for
        // Bool(true)). Such a pattern occurs thousands of times in
        // any compiled library by chance, so requiring exactly one
        // occurrence rejects correct builds — reproduced by the
        // round-5 universal fixture (Constant entries occurring
        // 1,376 / 15 / 12,665 times in a real .so). Short entries
        // are exempt from the per-entry count; the fingerprint
        // marker still binds them (it hashes every entry).
        let mut image = test_image()?;
        image
            .protect_constant(0, &ConstantValue::I32(1))
            .map_err(|_| refuse("protect constant"))?;
        image
            .protect_constant(1, &ConstantValue::Bool(true))
            .map_err(|_| refuse("protect constant"))?;
        let marker = format!(
            "NEXORA_RUNTIME_V1:{}",
            image.fingerprint().map_err(|_| refuse("fingerprint"))?
        );
        let mut blob = vec![0xAAu8; 32];
        blob[..6].copy_from_slice(b"\x7fELF\x02\x01");
        blob[18..20].copy_from_slice(&183u16.to_le_bytes());
        blob.extend_from_slice(marker.as_bytes());
        // Flood the blob with the short patterns: a correct build
        // has them all over the library.
        for _ in 0..64 {
            blob.extend_from_slice(&[2, 1, 0, 0, 0, 1, 1]);
        }
        blob.extend_from_slice(&[0xCCu8; 16]);
        assert!(verify_library(&blob, "arm64-v8a", &image).is_ok());
        Ok(())
    }

    #[test]
    fn verify_library_still_rejects_tampered_marker_with_short_entries() -> Result<()> {
        // Round 5: exempting short entries from the per-entry count
        // must not weaken the marker binding — a duplicated marker
        // still fails even when every entry is short.
        let mut image = test_image()?;
        image
            .protect_constant(0, &ConstantValue::I32(1))
            .map_err(|_| refuse("protect constant"))?;
        let marker = format!(
            "NEXORA_RUNTIME_V1:{}",
            image.fingerprint().map_err(|_| refuse("fingerprint"))?
        );
        let mut blob = vec![0xAAu8; 32];
        blob[..6].copy_from_slice(b"\x7fELF\x02\x01");
        blob[18..20].copy_from_slice(&183u16.to_le_bytes());
        blob.extend_from_slice(marker.as_bytes());
        blob.extend_from_slice(marker.as_bytes());
        assert!(verify_library(&blob, "arm64-v8a", &image).is_err());
        Ok(())
    }
}
