//! Runtime preload of encrypted foreign `.so` libraries (round 11
//! Fase B task 2, PLAN-ROUND-11.md §4.2 points 3–6 + §4.4 task 4):
//! at startup the stub hands this module the device-ABI container
//! (`assets/nexora-shield/native/native-<abi>.dat`, sealed by B1),
//! the signing lineage and the device facts (ABI string, SDK level,
//! code-cache dir). This module opens ONLY that container, decrypts
//! ONLY its entries, verifies every plaintext SHA-256 against the
//! directory BEFORE any library is loaded (any mismatch fails the
//! whole preload closed — no partial load), and preloads the
//! libraries in the recorded `DT_NEEDED` load order so the app's
//! later `System.loadLibrary` resolves through the linker cache.
//! No `loadLibrary` interception; `JNI_OnLoad` of a foreign
//! library runs normally through `dlopen`.
//!
//! Round 11 Fase B2 fix (Phase O run 48261815001): `System.loadLibrary`
//! from packed code gates on the DEFINING classloader's
//! `findLibrary`, and the packed DEX's `InMemoryDexClassLoader`
//! (a final class — no `findLibrary` override is possible)
//! only returns a path for a file that exists in one of its
//! `nativeLibraryDirectories`. The stub puts the app's real
//! `nativeLibraryDir` plus a placeholder dir on the loader's
//! `librarySearchPath`, so passthrough libraries resolve to
//! their real files. On the API 24–25 temp-file path nothing
//! changes.
//!
//! Round 11 Fase B2 second wall (Phase O run 48277020659): the
//! placeholder dir then held EMPTY marker files, and the FD
//! preload registered each library under the placeholder path
//! in the STUB's linker namespace. On device both halves of
//! that assumption failed: the 3-arg `InMemoryDexClassLoader`
//! creates an ISOLATED namespace (`clns-8` in the logcat), so
//! the stub-namespace FD loads are invisible there, and the
//! linker parses the empty placeholder as a real file
//! (`dlopen failed: file offset ... 0 >= 0`). Verified against
//! the AOSP bionic linker source (`linker/linker.cpp`):
//! `do_dlopen` picks the namespace from the CALLING library
//! (`get_caller_namespace`), the already-loaded caches are
//! per-namespace (`find_loaded_library_by_inode` /
//! `find_loaded_library_by_realpath` scan only the target
//! namespace's soinfo list), and an FD load's realpath is
//! `realpath_fd(library_fd)` — the `/memfd:...` path — never
//! the registration filename, so no name-based cache hit
//! across namespaces is possible. The mechanism that does
//! work in the app's namespace is a REAL file the linker can
//! open there. The preload therefore makes each placeholder a
//! SYMLINK to `/proc/self/fd/<memfd>` and keeps the memfd open
//! for the process life (a static registry in `android_load`):
//! `findLibrary` sees the symlink (it follows to a live memfd),
//! the linker's `open()` follows it to the memfd inode, and
//! `load_library` explicitly SKIPS the namespace accessibility
//! (permitted-path) check for tmpfs-backed files — "do not
//! check accessibility using realpath if fd is located on
//! tmpfs // this enables use of memfd_create() for apps" — so
//! the `/proc/self/fd/*` target is not blocked by
//! `permitted_path=/data:/mnt/expand`. The FD preload itself
//! stays (it link-checks every ELF fail-closed at boot in the
//! stub namespace); the app-namespace load through the
//! symlink is a second copy in that namespace, exactly like a
//! passthrough library loaded under two classloaders. Nothing
//! decrypted ever gets a NAME on disk: the only directory
//! entry is the symlink, pointing at an anonymous memfd.
//!
//! Round 11 Fase B2 third wall (Phase O run 48285826980): with
//! the symlink in place, `findLibrary` on device did NOT find
//! `libforeigna.so` at all ("couldn't find") — the symlink was
//! absent or dangling at `loadLibrary` time, even though the
//! preload returned normally (the packed loader installed).
//! Code inspection eliminated the host-side explanations: the
//! stub sweep runs once, BEFORE the preload (single call site
//! in `loadPackedDex`, behind its idempotency guard — nothing
//! sweeps between preload and `MainActivity`); the placeholder
//! dir is created natively (`create_dir_all`) on the same path
//! that provably created the empty markers in run 48277020659;
//! the target string is trivially `/proc/self/fd/<fd>` for a
//! just-written fd; and the container asset/ABI/decrypt path is
//! unchanged between the two runs (the smali diff is comments
//! only). The bionic 14.3 linker source also shows the FD load
//! does NOT take ownership of `library_fd`
//! (`task->set_fd(extinfo->library_fd, false)` —
//! `assume_ownership=false`, and `~LoadTask` closes only owned
//! fds), and our success path never closed it either (static
//! registry). What host code cannot prove is the fd's lifetime
//! ACROSS the `android_dlopen_ext` call on the API 35 device
//! (bionic 15): the symlink pointed at the very fd handed to
//! the linker, so any close of that number there dangles it.
//! The fix removes the dependency instead of arguing about it:
//! the memfd is duplicated (`F_DUPFD_CLOEXEC`) BEFORE the FD
//! load, the symlink points at the DUPLICATE, and neither fd
//! is ever closed on the success path (both rest in the
//! process-life registry) — the symlink's target lifetime is
//! then entirely ours, under either linker behaviour. The
//! preload also logs (via a runtime-resolved
//! `__android_log_print`, tag `NSLoad` (no "nexora" substring — the imageless-build strings pin counts exactly 2), no new
//! `DT_NEEDED`): the received placeholder dir, per library the
//! fd/dup numbers, the symlink path+target+result, an
//! lstat/readlink/stat verification right after creation, and
//! post-`dlopen` fd validity — so the next device boot names
//! the mechanism either way. Remaining device-only unknowns
//! if the miss persists despite live dup fds: a stat denial on
//! the `/proc/self/fd/*` target from Java, or a deleter outside
//! the stub (the preload logs would show a healthy symlink,
//! narrowing it to exactly those).
//!
//! Round 11 Fase B2 fourth wall (Phase O run 48343655420):
//! the device proved the remaining suspect. The Java-side
//! diagnostics (stub `diagnosePlaceholderLibs`, added in the
//! fourth-wall round) reported `exists=true isFile=true` but
//! `open=FAIL: FileNotFoundException ... EACCES (Permission
//! denied)` on both placeholders, in both samples — while the
//! native preload logs stayed perfect (memfds created and
//! duplicated, symlinks resolving by stat, FD loads ok).
//! `findLibrary` OPENS the candidate (`canOpenReadOnly`, see
//! PHASE-B-NOTES §12), and SELinux denies `untrusted_app`
//! opening a symlink to `/proc/self/fd/<memfd>` on API 35.
//! The symlink→memfd route is DEAD on device (proven, not
//! speculated). The only viable route is **(c): real decrypted
//! files in the placeholder dir** — `findLibrary` opens a real
//! file, `dlopen` loads it from disk in the app's isolated
//! namespace (`clns-8`). **Pedro approved route (c) explicitly
//! on 2026-12-09 ~08:28**, accepting that the on-disk
//! plaintext window (§12.3, previously API 24–25 only) now
//! covers API 26+ for the process life: the real files stay
//! in `code_cache/nexora-shield-placeholders/` until the
//! stub sweep removes them at the next boot (the sweep
//! already deleted every `.so` entry there). The memfd +
//! `android_dlopen_ext` preload is KEPT as a fail-closed
//! link check in the stub namespace (it proves the verified
//! bytes link before any file is written), and the digest
//! verification still happens before anything is written:
//! a file is only ever written from digest-verified
//! plaintext, atomically (temp file in the same dir +
//! rename) and read back byte-identical before the preload
//! returns success. Any failure removes the file (or never
//! creates it) and fails the preload closed — no dangling
//! placeholder, no servable partial file. The API 24–25
//! temp-file path is unchanged (Pedro's option (a):
//! passthrough there, encryption from API 26 only).

//! The directory parser and the per-entry AAD below are a second
//! implementation of the format `shield-core::native_container`
//! seals (`NXPK0002` + section kind 2 + `NXSO0002` with the
//! directory AEAD-sealed under logical id `nxd/<abi>` and only
//! a skeleton of blob lengths/digests in clear; legacy kind 1 +
//! `NXSO0001` cleartext directories still open), directory in
//! load order, per-entry v2 blobs under `KeyDomain::NativeLibrary`
//! with the full entry name as logical id). The two implementations
//! are kept byte-compatible by construction: the host-side tests in
//! this module seal containers with an independently written AAD
//! builder (from the documented layout, not by calling the
//! production AAD fn) and open them here, and the protector-side
//! round-trip is pinned by `shield-core`'s own tests and the
//! executor e2e. Sharing the code instead would mean linking
//! `shield-core` into the runtime `.so`, which the runtime crate
//! deliberately does not do (it mirrors `packer` the same way in
//! `content_decrypt`).
//!
//! # Loading mechanisms (facts derived from the pinned NDK r27d headers)
//!
//! * `android_dlopen_ext` + `android_dlextinfo` and
//!   `ANDROID_DLEXT_USE_LIBRARY_FD` (0x10): `<android/dlext.h>` —
//!   "Use `library_fd` instead of opening the file by name. The
//!   filename parameter is still used to identify the library."
//!   Available on the API 26+ path this module uses it on.
//! * `memfd_create` libc wrapper: `<sys/mman.h>` declares it
//!   `__INTRODUCED_IN(30)`, so on API 26–29 this module invokes the
//!   syscall directly through `syscall()` (`<unistd.h>`, declared
//!   without an introduction guard). Syscall numbers from the NDK
//!   asm headers: aarch64 `__NR_memfd_create 279`
//!   (`asm-generic/unistd.h:333`), arm `(__NR_SYSCALL_BASE + 385)`
//!   with `__NR_SYSCALL_BASE 0` (`asm/unistd-eabi.h:349`,
//!   `asm/unistd.h:11`) = 385, i686 356 (`asm/unistd_32.h:361`),
//!   x86_64 319 (`asm/unistd_64.h:328`). `MFD_CLOEXEC 0x0001U`:
//!   `<linux/memfd.h>:10`.
//! * `RTLD_NOW`: `<dlfcn.h>` defines `0x00002` on LP64 and redefines
//!   it to `0x00000` on LP32 (historical ABI breakage note); Android
//!   always resolves `RTLD_NOW` semantics. The flag passed below
//!   follows the header per pointer width.
//! * API 24–25 has no fd-based load: the verified plaintext is
//!   written to `<codeCache>/nexora-shield-native/nxshield-*.so`,
//!   loaded with plain `dlopen`, and unlinked right after the load
//!   returns (the mapping is established synchronously by
//!   `dlopen`, unlike the DEX disk loader whose async `dex2oat`
//!   pass needs the file alive). A crash between write and unlink
//!   leaves a stale file the stub's sweep removes at the next
//!   boot. The disk window on API 24–25 is accepted by Pedro's
//!   §12.3 decision (2026-12-05) and is documented in the evidence
//!   trail (PHASE-B-NOTES §B2). Route (c) (Phase O run
//!   48343655420, approved by Pedro 2026-12-09 ~08:28) extends
//!   that window to API 26+: the placeholder files there are
//!   NOT unlinked after the load — they must stay for the
//!   process life, so a later `System.loadLibrary` still finds
//!   them — and the stub sweep removes them at the next boot.
//!
//! The runtime's own `.so` is never encrypted (bootstrap) — this
//! module only ever loads FOREIGN libraries from the container.
//!
//! Emulator proof (foreign `.so` fixture booting on API 35 memfd /
//! API 24 temp path) is B3, a later task: nothing here claims a boot.

use crate::content_decrypt::{
    build_constants, content_derivation_poisoned, fnv1a32, gate_for_open, MAX_LINEAGE_CERTIFICATES,
    PACKED_DEX_V2_HEADER_LEN, PACKED_DEX_V2_HEADER_LEN_WB, PACKED_DEX_V2_MAGIC,
    PACKED_DEX_V2_NONCE_LEN, PACKED_DEX_V2_SALT_LEN, PACKED_DEX_V2_TAG_LEN, PACKED_DEX_V2_VERSION,
};
use crate::obfuscated_messages::MSG_NATIVE_LIBRARY_PRELOAD_FAILED;
use crate::runtime_image::{RuntimeError, RuntimeImage};
use nexora_shield_crypto::{
    derive_content_root_gated, open_aead, sha256, unwrap_wrapped_content_key, BuildIdentity,
    ContentKeyGate, KeyDomain, KeySchedule, WhiteBoxTables,
};
use zeroize::Zeroizing;

/// Section discriminator byte in the container header (must match
/// `shield-core::native_container::NATIVE_SECTION_KIND`).
pub const NATIVE_SECTION_KIND: u8 = 1;
/// Section magic at container bytes 10..18 (must match
/// `shield-core::native_container::NATIVE_SECTION_MAGIC`).
pub const NATIVE_SECTION_MAGIC: &[u8; 8] = b"NXSO0001";
/// Sealed-directory section kind (must match
/// `shield-core::native_container::NATIVE_SECTION_KIND_SEALED_DIRECTORY`).
pub const NATIVE_SECTION_KIND_SEALED_DIRECTORY: u8 = 2;
/// Sealed-directory section magic (must match
/// `shield-core::native_container::NATIVE_SECTION_MAGIC_SEALED`).
pub const NATIVE_SECTION_MAGIC_SEALED: &[u8; 8] = b"NXSO0002";
/// Maximum size of one foreign library accepted here (mirrors the
/// host-side `MAX_NATIVE_LIBRARY_BYTES`).
pub const MAX_NATIVE_LIBRARY_BYTES: usize = 64 * 1024 * 1024;
/// Fixed container header prefix: magic (8) + version (1) +
/// section kind (1) + section magic (8).
const CONTAINER_HEADER_PREFIX_LEN: usize = 18;

fn generic() -> RuntimeError {
    RuntimeError::obfuscated(MSG_NATIVE_LIBRARY_PRELOAD_FAILED)
}

/// One directory record of a native container (cleartext section).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeDirectoryEntry {
    /// Full APK entry name, e.g. `lib/arm64-v8a/libfoo.so`.
    pub entry: String,
    /// ABI directory name.
    pub abi: String,
    /// Effective SONAME.
    pub soname: String,
    /// Position in load order (== directory position).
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

/// A parsed native container directory (no decryption performed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeContainerDirectory {
    /// ABI from the container header.
    pub abi: String,
    /// Directory records, in load order.
    pub entries: Vec<NativeDirectoryEntry>,
    /// `(start, end)` byte range of each sealed blob.
    pub blob_ranges: Vec<(usize, usize)>,
}

/// One decrypted library whose plaintext digest verified against
/// the directory. Returned only as a complete set: the caller
/// loads nothing until the whole container opened.
#[derive(PartialEq, Eq)]
pub struct VerifiedNativeLibrary {
    /// Full APK entry name.
    pub entry: String,
    /// Effective SONAME (the name the linker caches by).
    pub soname: String,
    /// The verified plaintext `.so` bytes. Grupo 3 (M3):
    /// `Zeroizing`, so the buffer wipes on drop instead of
    /// leaving a whole decrypted library in freed heap; no
    /// `Clone`, so it cannot be duplicated into a second
    /// allocation; `Debug` is manual and redacted (the
    /// derived one printed the plaintext).
    pub plaintext: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for VerifiedNativeLibrary {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerifiedNativeLibrary")
            .field("entry", &self.entry)
            .field("soname", &self.soname)
            .field("plaintext_len", &self.plaintext.len())
            .finish_non_exhaustive()
    }
}

impl VerifiedNativeLibrary {
    /// Grupo 3 (M3): wipe the plaintext in place as soon as
    /// the loader has consumed it; drop wipes too.
    pub fn wipe(&mut self) {
        use zeroize::Zeroize as _;
        self.plaintext.as_mut_slice().zeroize();
    }
}

/// Bounds-checked little-endian cursor over container bytes.
/// Byte-compatible with the host-side parser in
/// `shield-core::native_container`.
struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], RuntimeError> {
        let end = self.offset.checked_add(len).ok_or_else(generic)?;
        let slice = self.bytes.get(self.offset..end).ok_or_else(generic)?;
        self.offset = end;
        Ok(slice)
    }

    fn u16(&mut self) -> Result<u16, RuntimeError> {
        let raw = self.take(2)?;
        Ok(u16::from_le_bytes([raw[0], raw[1]]))
    }

    fn u32(&mut self) -> Result<u32, RuntimeError> {
        let raw = self.take(4)?;
        Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    fn u64(&mut self) -> Result<u64, RuntimeError> {
        let raw = self.take(8)?;
        Ok(u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    }

    fn array32(&mut self) -> Result<[u8; 32], RuntimeError> {
        let raw = self.take(32)?;
        let mut out = [0_u8; 32];
        out.copy_from_slice(raw);
        Ok(out)
    }

    fn string(&mut self) -> Result<String, RuntimeError> {
        let len = usize::from(self.u16()?);
        let raw = self.take(len)?;
        String::from_utf8(raw.to_vec()).map_err(|_| generic())
    }
}

/// Parse a native container's cleartext directory WITHOUT
/// decrypting: header, per-entry fields and blob ranges. Same
/// structural rules as the host parser: v2 magic/version, section
/// kind/magic, entry ABI == header ABI, sequential load indices,
/// load-order count == entry count, blobs exactly tile the rest.
/// Any defect fails closed with the one generic preload error.
pub fn parse_native_directory(bytes: &[u8]) -> Result<NativeContainerDirectory, RuntimeError> {
    if bytes.len() < CONTAINER_HEADER_PREFIX_LEN
        || &bytes[0..8] != PACKED_DEX_V2_MAGIC
        || bytes[8] != PACKED_DEX_V2_VERSION
        || bytes[9] != NATIVE_SECTION_KIND
        || &bytes[10..18] != NATIVE_SECTION_MAGIC
    {
        return Err(generic());
    }
    let mut cursor = Cursor {
        bytes,
        offset: CONTAINER_HEADER_PREFIX_LEN,
    };
    let abi = cursor.string()?;
    let entry_count = cursor.u32()?;
    let load_order_count = cursor.u32()?;
    if entry_count == 0 || entry_count != load_order_count {
        return Err(generic());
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
        if entry_abi != abi || load_index != position {
            return Err(generic());
        }
        let blob_len = usize::try_from(ciphertext_len).map_err(|_| generic())?;
        blob_lengths.push(blob_len);
        entries.push(NativeDirectoryEntry {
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
    let mut blob_ranges = Vec::with_capacity(blob_lengths.len());
    let mut blob_cursor = cursor.offset;
    for blob_len in &blob_lengths {
        let blob_end = blob_cursor.checked_add(*blob_len).ok_or_else(generic)?;
        if blob_end > bytes.len() {
            return Err(generic());
        }
        blob_ranges.push((blob_cursor, blob_end));
        blob_cursor = blob_end;
    }
    if blob_cursor != bytes.len() {
        return Err(generic());
    }
    Ok(NativeContainerDirectory {
        abi,
        entries,
        blob_ranges,
    })
}

/// Open the SEALED directory (kind 2) for `expected_abi`:
/// skeleton parse, directory AEAD open under logical id
/// `nxd/<abi>` (AAD binds the skeleton), salt/nonce against
/// this schedule, records cross-checked against the skeleton.
/// Byte-compatible with
/// `shield-core::native_container::open_native_container_directory`
/// (the runtime knows its ABI, so it derives directly instead
/// of trying ABI slots). Any defect is the one generic error.
#[allow(clippy::too_many_lines)] // one coherent sealed-directory open
fn open_sealed_native_directory(
    bytes: &[u8],
    expected_abi: &str,
    schedule: &KeySchedule,
    tables: Option<&WhiteBoxTables>,
) -> Result<NativeContainerDirectory, RuntimeError> {
    if bytes.len() < CONTAINER_HEADER_PREFIX_LEN
        || &bytes[0..8] != PACKED_DEX_V2_MAGIC
        || bytes[8] != PACKED_DEX_V2_VERSION
        || bytes[9] != NATIVE_SECTION_KIND_SEALED_DIRECTORY
        || &bytes[10..18] != NATIVE_SECTION_MAGIC_SEALED
    {
        return Err(generic());
    }
    let mut cursor = Cursor {
        bytes,
        offset: CONTAINER_HEADER_PREFIX_LEN,
    };
    let wrapped_flag = match cursor.take(1)?[0] {
        0 => false,
        1 => true,
        _ => return Err(generic()),
    };
    let entry_count = cursor.u32()?;
    if entry_count == 0 {
        return Err(generic());
    }
    let directory_len = usize::try_from(cursor.u32()?).map_err(|_| generic())?;
    let mut skeleton: Vec<(u64, [u8; 32])> = Vec::new();
    for _ in 0..entry_count {
        let len = cursor.u64()?;
        let digest = cursor.array32()?;
        skeleton.push((len, digest));
    }
    let sealed = cursor.take(directory_len)?;
    let header_len =
        PACKED_DEX_V2_SALT_LEN + PACKED_DEX_V2_NONCE_LEN + if wrapped_flag { 32 } else { 0 };
    if sealed.len() < header_len + PACKED_DEX_V2_TAG_LEN {
        return Err(generic());
    }
    let mut salt = [0_u8; PACKED_DEX_V2_SALT_LEN];
    salt.copy_from_slice(&sealed[..PACKED_DEX_V2_SALT_LEN]);
    let mut nonce = [0_u8; PACKED_DEX_V2_NONCE_LEN];
    nonce.copy_from_slice(
        &sealed[PACKED_DEX_V2_SALT_LEN..PACKED_DEX_V2_SALT_LEN + PACKED_DEX_V2_NONCE_LEN],
    );
    let wrapped: Option<[u8; 32]> = if wrapped_flag {
        let mut raw = [0_u8; 32];
        raw.copy_from_slice(&sealed[PACKED_DEX_V2_SALT_LEN + PACKED_DEX_V2_NONCE_LEN..header_len]);
        Some(raw)
    } else {
        None
    };
    let logical_id = format!("nxd/{expected_abi}");
    if schedule
        .salt_for(KeyDomain::NativeLibrary, &logical_id)
        .map_err(|_| generic())?
        != salt
    {
        return Err(generic());
    }
    // Directory AAD, mirrored from the host sealer.
    #[allow(clippy::items_after_statements)]
    fn push_field(aad: &mut Vec<u8>, field: &[u8]) {
        aad.extend_from_slice(&(field.len() as u64).to_le_bytes());
        aad.extend_from_slice(field);
    }
    let mut aad = Vec::new();
    aad.extend_from_slice(PACKED_DEX_V2_MAGIC);
    aad.push(PACKED_DEX_V2_VERSION);
    aad.push(NATIVE_SECTION_KIND_SEALED_DIRECTORY);
    aad.extend_from_slice(NATIVE_SECTION_MAGIC_SEALED);
    aad.extend_from_slice(&salt);
    push_field(&mut aad, expected_abi.as_bytes());
    aad.extend_from_slice(&(skeleton.len() as u64).to_le_bytes());
    for (len, digest) in &skeleton {
        aad.extend_from_slice(&len.to_le_bytes());
        aad.extend_from_slice(digest);
    }
    if let Some(wrapped_key) = &wrapped {
        push_field(&mut aad, wrapped_key);
    }
    let body = &sealed[header_len..];
    let plain = match (&wrapped, tables) {
        (Some(wrapped_key), Some(tables)) => {
            let key: Zeroizing<[u8; 32]> = unwrap_wrapped_content_key(wrapped_key, tables);
            open_aead(&key, &nonce, &aad, body)
        }
        (Some(_), None) => return Err(generic()),
        (None, _) => {
            let key = schedule
                .content_key_for(KeyDomain::NativeLibrary, &logical_id)
                .map_err(|_| generic())?;
            open_aead(&key, &nonce, &aad, body)
        }
    }
    .map_err(|_| generic())?;
    if schedule
        .nonce_for(KeyDomain::NativeLibrary, &logical_id, &sha256(&plain))
        .map_err(|_| generic())?
        != nonce
    {
        return Err(generic());
    }
    // Directory plaintext: legacy record layout.
    let mut plain_cursor = Cursor {
        bytes: &plain,
        offset: 0,
    };
    let abi = plain_cursor.string()?;
    if abi != expected_abi {
        return Err(generic());
    }
    let plain_count = plain_cursor.u32()?;
    let load_order_count = plain_cursor.u32()?;
    if plain_count != entry_count || load_order_count != entry_count {
        return Err(generic());
    }
    let mut entries = Vec::new();
    for position in 0..entry_count {
        let entry = plain_cursor.string()?;
        let entry_abi = plain_cursor.string()?;
        let soname = plain_cursor.string()?;
        let load_index = plain_cursor.u32()?;
        let plaintext_len = plain_cursor.u64()?;
        let plaintext_sha256 = plain_cursor.array32()?;
        let ciphertext_len = plain_cursor.u64()?;
        let ciphertext_sha256 = plain_cursor.array32()?;
        let needed_count = plain_cursor.u16()?;
        let mut dt_needed = Vec::with_capacity(usize::from(needed_count));
        for _ in 0..needed_count {
            dt_needed.push(plain_cursor.string()?);
        }
        let (skeleton_len, skeleton_digest) = skeleton[position as usize];
        if entry_abi != abi
            || load_index != position
            || ciphertext_len != skeleton_len
            || ciphertext_sha256 != skeleton_digest
        {
            return Err(generic());
        }
        entries.push(NativeDirectoryEntry {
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
    if plain_cursor.offset != plain.len() {
        return Err(generic());
    }
    // Blobs tile the container tail after the sealed directory.
    let mut blob_ranges = Vec::with_capacity(skeleton.len());
    let mut blob_cursor = cursor.offset;
    for (len, _) in &skeleton {
        let blob_len = usize::try_from(*len).map_err(|_| generic())?;
        let blob_end = blob_cursor.checked_add(blob_len).ok_or_else(generic)?;
        if blob_end > bytes.len() {
            return Err(generic());
        }
        blob_ranges.push((blob_cursor, blob_end));
        blob_cursor = blob_end;
    }
    if blob_cursor != bytes.len() {
        return Err(generic());
    }
    Ok(NativeContainerDirectory {
        abi,
        entries,
        blob_ranges,
    })
}

/// Verify one decrypted plaintext against its directory digest.
/// This is the check the preload runs on every entry BEFORE any
/// load; a mismatch refuses the whole preload.
/// # Errors
/// Fails closed on digest mismatch.
pub fn verify_plaintext_digest(
    plaintext: &[u8],
    expected_sha256: &[u8; 32],
) -> Result<(), RuntimeError> {
    if sha256(plaintext) == *expected_sha256 {
        Ok(())
    } else {
        Err(generic())
    }
}

/// Associated data for one entry open. Must match
/// `shield-core::native_container::native_entry_aad` byte for byte:
/// v2 magic + version, salt, entry/ABI/SONAME (each u64
/// length-prefixed), plaintext length (u32 LE), plaintext SHA-256,
/// load index (u32 LE), `DT_NEEDED` list (count u64 LE, then each
/// name length-prefixed), and the wrapped key (length-prefixed) on
/// the wrapped layout.
fn native_entry_aad(
    salt: &[u8; PACKED_DEX_V2_SALT_LEN],
    entry: &NativeDirectoryEntry,
    plaintext_len: u32,
    wrapped_key: Option<&[u8; 32]>,
) -> Vec<u8> {
    fn push_field(aad: &mut Vec<u8>, bytes: &[u8]) {
        aad.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        aad.extend_from_slice(bytes);
    }
    let mut aad = Vec::new();
    aad.extend_from_slice(PACKED_DEX_V2_MAGIC);
    aad.push(PACKED_DEX_V2_VERSION);
    aad.extend_from_slice(salt);
    push_field(&mut aad, entry.entry.as_bytes());
    push_field(&mut aad, entry.abi.as_bytes());
    push_field(&mut aad, entry.soname.as_bytes());
    aad.extend_from_slice(&plaintext_len.to_le_bytes());
    aad.extend_from_slice(&entry.plaintext_sha256);
    aad.extend_from_slice(&entry.load_index.to_le_bytes());
    aad.extend_from_slice(&(entry.dt_needed.len() as u64).to_le_bytes());
    for needed in &entry.dt_needed {
        push_field(&mut aad, needed.as_bytes());
    }
    if let Some(wrapped) = wrapped_key {
        push_field(&mut aad, wrapped);
    }
    aad
}

/// Open one entry's sealed blob under `schedule`, mirroring the
/// host-side open checks in order: ciphertext digest, v2 header,
/// salt against this schedule, AEAD tag over the directory-bound
/// AAD, plaintext length + FNV-1a-32, deterministic nonce, and
/// finally the plaintext SHA-256 against the directory (via
/// [`verify_plaintext_digest`]). Any mismatch fails closed.
fn open_native_entry(
    blob: &[u8],
    entry: &NativeDirectoryEntry,
    schedule: &KeySchedule,
    tables: Option<&WhiteBoxTables>,
) -> Result<Zeroizing<Vec<u8>>, RuntimeError> {
    if blob.len() < PACKED_DEX_V2_HEADER_LEN
        || &blob[0..8] != PACKED_DEX_V2_MAGIC
        || blob[8] != PACKED_DEX_V2_VERSION
    {
        return Err(generic());
    }
    let plaintext_len = u32::from_le_bytes([blob[49], blob[50], blob[51], blob[52]]) as usize;
    if plaintext_len as u64 != entry.plaintext_len || plaintext_len > MAX_NATIVE_LIBRARY_BYTES {
        return Err(generic());
    }
    // Layout dispatch by total length, exactly as the DEX opener
    // and the host-side native opener.
    let header_len = if blob.len()
        == PACKED_DEX_V2_HEADER_LEN + plaintext_len + PACKED_DEX_V2_TAG_LEN
    {
        PACKED_DEX_V2_HEADER_LEN
    } else if blob.len() == PACKED_DEX_V2_HEADER_LEN_WB + plaintext_len + PACKED_DEX_V2_TAG_LEN {
        PACKED_DEX_V2_HEADER_LEN_WB
    } else {
        return Err(generic());
    };
    let mut salt = [0_u8; PACKED_DEX_V2_SALT_LEN];
    salt.copy_from_slice(&blob[9..25]);
    let mut nonce = [0_u8; PACKED_DEX_V2_NONCE_LEN];
    nonce.copy_from_slice(&blob[25..49]);
    let expected_fnv = u32::from_le_bytes([blob[53], blob[54], blob[55], blob[56]]);
    let expected_salt = schedule
        .salt_for(KeyDomain::NativeLibrary, &entry.entry)
        .map_err(|_| generic())?;
    if salt != expected_salt {
        return Err(generic());
    }
    let wrapped: Option<[u8; 32]> = if header_len == PACKED_DEX_V2_HEADER_LEN_WB {
        let mut raw = [0_u8; 32];
        raw.copy_from_slice(&blob[PACKED_DEX_V2_HEADER_LEN..PACKED_DEX_V2_HEADER_LEN_WB]);
        Some(raw)
    } else {
        None
    };
    let len_u32 = u32::try_from(plaintext_len).map_err(|_| generic())?;
    let aad = native_entry_aad(&salt, entry, len_u32, wrapped.as_ref());
    let body = &blob[header_len..];
    let plain = match (&wrapped, tables) {
        (Some(wrapped_key), Some(tables)) => {
            let key: Zeroizing<[u8; 32]> = unwrap_wrapped_content_key(wrapped_key, tables);
            open_aead(&key, &nonce, &aad, body).map_err(|_| generic())?
        }
        (Some(_), None) => return Err(generic()),
        (None, _) => {
            let key = schedule
                .content_key_for(KeyDomain::NativeLibrary, &entry.entry)
                .map_err(|_| generic())?;
            open_aead(&key, &nonce, &aad, body).map_err(|_| generic())?
        }
    };
    if plain.len() != plaintext_len || fnv1a32(&plain) != expected_fnv {
        return Err(generic());
    }
    // The plaintext-digest verification the task pins: after
    // decryption, before any load, against the directory.
    verify_plaintext_digest(&plain, &entry.plaintext_sha256)?;
    let expected_nonce = schedule
        .nonce_for(KeyDomain::NativeLibrary, &entry.entry, &sha256(&plain))
        .map_err(|_| generic())?;
    if nonce != expected_nonce {
        return Err(generic());
    }
    // Grupo 3 (M3): the plaintext leaves in a zeroizing
    // buffer from the first moment it is handed out.
    Ok(Zeroizing::new(plain))
}

/// Open (decrypt and verify) every entry of the container for
/// `expected_abi` under one schedule. The container header ABI
/// must equal `expected_abi` — the device ABI the stub selected —
/// so a container sealed for another ABI never opens here (the
/// no-work property: other ABIs' containers are not even passed
/// to this function by the stub, and a mismatched one refuses).
/// On success returns every verified plaintext in recorded load
/// order; on any mismatch returns Err and NO plaintext — the
/// caller cannot partially load.
///
/// This is the exact verification the runtime preload runs (the
/// lineage wrapper below only derives the schedule per
/// certificate), so host tests exercise the production check.
pub fn open_native_container_with_schedule(
    container: &[u8],
    expected_abi: &str,
    schedule: &KeySchedule,
    tables: Option<&WhiteBoxTables>,
) -> Result<Vec<VerifiedNativeLibrary>, RuntimeError> {
    if expected_abi.is_empty() || expected_abi.as_bytes().contains(&0) {
        return Err(generic());
    }
    let directory = if container.len() >= CONTAINER_HEADER_PREFIX_LEN
        && container[9] == NATIVE_SECTION_KIND_SEALED_DIRECTORY
    {
        open_sealed_native_directory(container, expected_abi, schedule, tables)?
    } else {
        parse_native_directory(container)?
    };
    if directory.abi != expected_abi {
        return Err(generic());
    }
    let mut verified = Vec::with_capacity(directory.entries.len());
    for (entry, &(start, end)) in directory.entries.iter().zip(&directory.blob_ranges) {
        let blob = &container[start..end];
        if sha256(blob) != entry.ciphertext_sha256 {
            return Err(generic());
        }
        let plaintext = open_native_entry(blob, entry, schedule, tables)?;
        verified.push(VerifiedNativeLibrary {
            entry: entry.entry.clone(),
            soname: entry.soname.clone(),
            plaintext,
        });
    }
    Ok(verified)
}

/// Lineage wrapper: try each signing-certificate hash until one
/// derives a schedule that opens the whole container — the same
/// discipline as `open_packed_dex_v2`. The content root and every
/// per-entry key live only in `Zeroizing` buffers dropped on
/// return; nothing is cached. Every failure reports the one
/// generic preload error.
pub fn open_native_container_for_preload(
    image: &RuntimeImage,
    certificate_sha256s: &[[u8; 32]],
    container: &[u8],
    expected_abi: &str,
) -> Result<Vec<VerifiedNativeLibrary>, RuntimeError> {
    if content_derivation_poisoned() {
        return Err(generic());
    }
    // No total-size cap here: a container aggregates several
    // libraries (the Hex Custom evidence containers exceed
    // 100 MiB), each capped at MAX_NATIVE_LIBRARY_BYTES by the
    // per-entry length check in the opener, and the bytes are
    // already resident (the stub read them). The lineage bound
    // is the real input guard, as in the DEX open.
    if certificate_sha256s.is_empty() || certificate_sha256s.len() > MAX_LINEAGE_CERTIFICATES {
        return Err(generic());
    }
    // Round 11 Fase D, tarea 2: same gate as the DEX open — a
    // gate-sealed container refuses before any derivation when no
    // verified STRONG evidence is registered for this process.
    let gate = gate_for_open(image).ok_or_else(generic)?;
    let constants = build_constants(image)?;
    let identity =
        BuildIdentity::new(&image.application_id, &image.build_id).map_err(|_| generic())?;
    for certificate_sha256 in certificate_sha256s {
        if let Ok(verified) = try_open_once_for_preload(
            &constants,
            &identity,
            certificate_sha256,
            container,
            expected_abi,
            gate,
        ) {
            return Ok(verified);
        }
    }
    Err(generic())
}

fn try_open_once_for_preload(
    constants: &[u8],
    identity: &BuildIdentity,
    certificate_sha256: &[u8; 32],
    container: &[u8],
    expected_abi: &str,
    gate: ContentKeyGate,
) -> Result<Vec<VerifiedNativeLibrary>, RuntimeError> {
    let root = derive_content_root_gated(certificate_sha256, constants, identity, gate)
        .map_err(|_| generic())?;
    let mut schedule = KeySchedule::new(root.as_ref(), identity.clone()).map_err(|_| generic())?;
    // Tables are rebuilt per attempt (never cached), exactly as
    // the DEX open does for a wrapped unit; a legacy-layout
    // container ignores them.
    let mut tables = schedule
        .white_box_tables(constants)
        .map_err(|_| generic())?;
    let opened =
        open_native_container_with_schedule(container, expected_abi, &schedule, Some(&tables));
    // Grupo 3 (M3): explicit wipe the moment the open is
    // done, success or failure — not at scope end.
    tables.wipe();
    schedule.wipe();
    opened
}

/// The name a memfd preload registers the library under with
/// the linker: the placeholder's absolute path when the stub
/// passed a placeholder dir (API 26+), the bare soname
/// otherwise (empty dir — no code cache; `loadLibrary` from
/// packed code then fails exactly as it would for an
/// unfindable library, but the preload itself still works for
/// `DT_NEEDED` resolution by soname). Pure function so the
/// host tests pin the shape without a device. Since route (c)
/// (Phase O run 48343655420) this path is ALSO the real
/// decrypted file the app-namespace `dlopen` opens
/// (`write_real_placeholder_file`); the FD load's own
/// registration name is only a fallback (the linker derives
/// the realpath from the fd, per the module docs).
#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
fn memfd_registration_name(soname: &str, placeholder_dir: &str) -> String {
    if placeholder_dir.is_empty() {
        soname.to_owned()
    } else {
        format!("{}/{soname}", placeholder_dir.trim_end_matches('/'))
    }
}

/// Write digest-verified plaintext as a REAL file at
/// `<placeholder_dir>/<soname>` (route (c), Phase O run
/// 48343655420, approved by Pedro 2026-12-09 ~08:28 — the
/// symlink→memfd route is dead on device: SELinux denies
/// `untrusted_app` opening `/proc/self/fd/<memfd>`, so only a
/// real file passes `findLibrary`'s open check in the app's
/// isolated linker namespace). Atomic and fail-closed:
/// the bytes go to a temp file in the SAME directory
/// (`.nxshield-<pid>-<sanitized-soname>.tmp`), are fsynced,
/// renamed over any stale entry, and then read back and
/// compared byte-for-byte with the verified plaintext — only
/// then is the write a success. Any failure removes the temp
/// file, and a read-back mismatch also removes the final file,
/// so a failed call never leaves a servable partial file
/// behind. The caller keeps the file for the process life
/// (it is NOT unlinked: a later `System.loadLibrary` must
/// still find it); the stub sweep removes it at the next
/// boot. Pure `std::fs`, so the host tests pin it without a
/// device; the Android loader calls it after the memfd link
/// check succeeds. The caller must only pass plaintext that
/// `open_native_container_for_preload` already verified
/// against the container directory.
#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
fn write_real_placeholder_file(
    placeholder_dir: &str,
    soname: &str,
    plaintext: &[u8],
) -> Result<(), RuntimeError> {
    let dir = std::path::Path::new(placeholder_dir);
    std::fs::create_dir_all(dir).map_err(|_| generic())?;
    let safe_soname: String = soname
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let temp_path = dir.join(format!(
        ".nxshield-{}-{safe_soname}.tmp",
        std::process::id()
    ));
    let final_path = dir.join(soname);
    let result: Result<(), RuntimeError> = (|| {
        std::fs::write(&temp_path, plaintext).map_err(|_| generic())?;
        std::fs::File::open(&temp_path)
            .and_then(|file| file.sync_all())
            .map_err(|_| generic())?;
        std::fs::rename(&temp_path, &final_path).map_err(|_| generic())?;
        // Read-back: the file on disk must be byte-identical
        // to the verified plaintext before the preload may
        // report success (a torn or truncated write fails
        // closed here, not later as a linker error).
        let written = std::fs::read(&final_path).map_err(|_| generic())?;
        if written.as_slice() != plaintext {
            return Err(generic());
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&temp_path);
            // A read-back mismatch means the rename already
            // happened: remove the final file too, so no
            // partial file stays servable. A failure before
            // the rename leaves any stale entry untouched
            // (the next boot's sweep owns it).
            if std::fs::read(&final_path).is_ok_and(|bytes| bytes.as_slice() != plaintext) {
                let _ = std::fs::remove_file(&final_path);
            }
            Err(error)
        }
    }
}

#[cfg(any(target_os = "android", all(test, unix)))]
#[allow(unsafe_code, dead_code)]
extern "C" {
    fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
}

/// Load every verified library in order: API 26+ through an
/// anonymous memfd + `android_dlopen_ext` (fail-closed link
/// check in the stub namespace), then as a REAL decrypted file
/// in the placeholder dir for the app-namespace load (route
/// (c), Phase O run 48343655420 — the symlink→memfd route is
/// dead on device, SELinux denies the open; the on-disk
/// plaintext window now covers API 26+ for the process life,
/// approved by Pedro 2026-12-09 ~08:28); API 24–25 through a
/// temporary file in the code-cache dir + plain `dlopen` +
/// unlink (the §12.3 accepted disk window). `sdk_int` and the
/// dir string come from the stub (`Build.VERSION.SDK_INT`;
/// the placeholder dir on API 26+, `Context.getCodeCacheDir()`
/// below it); the ABI equality check already happened at open
/// time against the same stub-selected device ABI.
///
/// On a non-Android target this is a fail-closed stub: the JNI
/// surface only exists on device, and host tests exercise the
/// open/verify path above, never a load.
///
/// # Safety
/// The caller must have obtained `libraries` from
/// `open_native_container_for_preload` /
/// `open_native_container_with_schedule` (digest-verified
/// plaintext); loading arbitrary bytes through `dlopen` would
/// execute untrusted code. On device this runs inside the JNI
/// preload entry, after the container opened successfully.
#[allow(unsafe_code)]
pub unsafe fn load_verified_libraries(
    libraries: &[VerifiedNativeLibrary],
    sdk_int: i32,
    code_cache_dir: &str,
) -> Result<(), RuntimeError> {
    #[cfg(target_os = "android")]
    {
        android_load::load(libraries, sdk_int, code_cache_dir)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (libraries, sdk_int, code_cache_dir);
        Err(generic())
    }
}

#[cfg(target_os = "android")]
mod android_load {
    use super::{generic, VerifiedNativeLibrary};
    use crate::runtime_image::RuntimeError;
    use nexora_shield_crypto::deobfuscate_seeded_str;
    use std::ffi::{c_char, c_void, CString};

    /// "nexora-shield-native" — temp subdir under the code-cache
    /// dir for the API 24–25 disk window. Seeded-keystream-obfuscated
    /// like every other runtime literal (Fase C tarea 3, re-keyed
    /// Fase A H5, `obfuscated_messages` / `deobfuscate_seeded_str`):
    /// the decoded value is byte-identical to the former plaintext
    /// literal, only the stored form moved, so `strings` finds no
    /// `nexora-shield` domain in the `.so`.
    const NATIVE_TEMP_DIR_OBFUSCATED: &[u8] = &[
        0xa5, 0x8e, 0xdc, 0xc1, 0x46, 0x27, 0x0b, 0xca, 0xc0, 0x6a, 0xe4, 0xd7, 0x00, 0xbe, 0x4e,
        0x8c, 0xb2, 0xc5, 0x5c, 0xdb,
    ];
    const NATIVE_TEMP_DIR_SEED: u64 = 0x5eed_0000_0000_0013;

    /// `RTLD_NOW` per `<dlfcn.h>`: 0x2 on LP64, redefined to 0x0
    /// on LP32. Android always resolves with RTLD_NOW semantics.
    #[cfg(target_pointer_width = "64")]
    const RTLD_NOW: i32 = 0x2;
    #[cfg(not(target_pointer_width = "64"))]
    const RTLD_NOW: i32 = 0x0;
    /// `ANDROID_DLEXT_USE_LIBRARY_FD` (`<android/dlext.h>`).
    const ANDROID_DLEXT_USE_LIBRARY_FD: u64 = 0x10;
    /// `MFD_CLOEXEC` (`<linux/memfd.h>`).
    const MFD_CLOEXEC: u32 = 0x0001;
    /// `SEEK_SET` for the pre-load rewind.
    const SEEK_SET: i32 = 0;
    /// `F_GETFD` (`<asm-generic/fcntl.h>`): fd-validity probe
    /// for the post-`dlopen` preload diagnostics (a negative
    /// return means the fd number is no longer open).
    const F_GETFD: i32 = 1;
    /// `ANDROID_LOG_INFO` (`<android/log.h>`), the priority of
    /// the preload diagnostics.
    const ANDROID_LOG_INFO: i32 = 4;

    /// `__NR_memfd_create` per ABI, from the NDK asm headers
    /// (see the module docs for the exact header lines).
    #[cfg(target_arch = "aarch64")]
    const SYS_MEMFD_CREATE: i64 = 279;
    #[cfg(target_arch = "arm")]
    const SYS_MEMFD_CREATE: i64 = 385;
    #[cfg(target_arch = "x86")]
    const SYS_MEMFD_CREATE: i64 = 356;
    #[cfg(target_arch = "x86_64")]
    const SYS_MEMFD_CREATE: i64 = 319;

    /// `struct android_dlextinfo` (`<android/dlext.h>`), field for
    /// field: flags, reserved_addr, reserved_size, relro_fd,
    /// library_fd, library_fd_offset, library_namespace.
    #[repr(C)]
    struct AndroidDlopenExtInfo {
        flags: u64,
        reserved_addr: *mut c_void,
        reserved_size: usize,
        relro_fd: i32,
        library_fd: i32,
        library_fd_offset: i64,
        library_namespace: *mut c_void,
    }

    // Declarations mirror the NDK headers cited in the module
    // docs; no libc crate is linked for these (the runtime `.so`
    // resolves them from bionic at load). `syscall` is the
    // variadic bionic wrapper (`<unistd.h>`).
    #[allow(unsafe_code)]
    extern "C" {
        fn syscall(number: i64, ...) -> i64;
        fn write(fd: i32, buffer: *const c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
        fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
        fn dlopen(filename: *const c_char, flag: i32) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn android_dlopen_ext(
            filename: *const c_char,
            flags: i32,
            info: *const AndroidDlopenExtInfo,
        ) -> *mut c_void;
        fn unlink(path: *const c_char) -> i32;
        fn getpid() -> i32;
    }

    #[allow(unsafe_code)]
    pub(super) unsafe fn load(
        libraries: &[VerifiedNativeLibrary],
        sdk_int: i32,
        code_cache_dir: &str,
    ) -> Result<(), RuntimeError> {
        // Preload diagnostics (third wall, Phase O run
        // 48285826980): one line per boot naming exactly what
        // the stub handed us — sdk, the placeholder/code-cache
        // dir string as received, and the sealed-set size. An
        // empty dir here on API 26+ would prove the stub passed
        // "" (no symlinks are created then, by design).
        log_preload(&format!(
            "preload dispatch sdk={sdk_int} dir={code_cache_dir:?} libs={}",
            libraries.len()
        ));
        if sdk_int >= 26 {
            for library in libraries {
                load_from_memfd(library, code_cache_dir)?;
            }
        } else {
            if code_cache_dir.is_empty() {
                return Err(generic());
            }
            for library in libraries {
                load_from_temp_file(library, code_cache_dir)?;
            }
        }
        Ok(())
    }

    /// Memfds handed to `android_dlopen_ext`, kept open for
    /// the process life: a fd given to the linker is never
    /// closed by us afterwards — if the linker already closed
    /// it, the number may have been reused in between, and a
    /// close here could kill someone else's fd. The preload
    /// runs once per process (the stub's idempotency guard),
    /// so the registry holds exactly the sealed set; entries
    /// are never removed. Since route (c) (Phase O run
    /// 48343655420) the app-namespace load no longer depends
    /// on these fds (it opens the real placeholder file), but
    /// the never-close-a-linker-fd rule still holds, so the
    /// registry stays: one fd per sealed library for the
    /// process life, by design.
    static MEMFD_REGISTRY: std::sync::OnceLock<std::sync::Mutex<Vec<i32>>> =
        std::sync::OnceLock::new();

    fn keep_memfd_open(fd: i32) {
        let registry = MEMFD_REGISTRY.get_or_init(|| std::sync::Mutex::new(Vec::new()));
        if let Ok(mut held) = registry.lock() {
            held.push(fd);
        }
    }

    /// Best-effort `Log.i` for the preload diagnostics (module
    /// docs, third wall): resolves `__android_log_print` from
    /// `liblog.so` at runtime instead of linking it, so the
    /// runtime `.so` gains no new `DT_NEEDED` and a missing
    /// liblog degrades to silence, never to a load failure.
    /// Operationally useful in production (names the sealed
    /// set, fd ownership and real-file state at every boot), not
    /// test scaffolding; failures here never affect the load.
    #[allow(unsafe_code)]
    unsafe fn log_preload(message: &str) {
        type LogPrint = unsafe extern "C" fn(i32, *const c_char, *const c_char, ...) -> i32;
        static LOG_PRINT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let address = *LOG_PRINT.get_or_init(|| {
            // SAFETY: both C strings are valid NUL-terminated
            // literals for the duration of the calls.
            let liblog = dlopen(c"liblog.so".as_ptr(), RTLD_NOW);
            if liblog.is_null() {
                return 0;
            }
            dlsym(liblog, c"__android_log_print".as_ptr()) as usize
        });
        if address == 0 {
            return;
        }
        let Ok(c_message) = CString::new(message) else {
            return;
        };
        // Tag "NSLoad", deliberately without the substring the
        // Android strings-check counts in this .so (the imageless
        // build carries no "nexora" strings at all — the generic
        // rejection text is seeded-obfuscated too; any plaintext
        // one would trip the pin, ci.yml Phase F Android step 9).
        let Ok(c_tag) = CString::new("NSLoad") else {
            return;
        };
        // SAFETY: `address` came from dlsym for
        // __android_log_print (or is 0, handled above); the
        // tag/message C strings outlive the call.
        let log_print: LogPrint = std::mem::transmute(address);
        // SAFETY: as above; the format is the fixed "%s".
        log_print(
            ANDROID_LOG_INFO,
            c_tag.as_ptr(),
            c"%s".as_ptr(),
            c_message.as_ptr(),
        );
    }

    /// `true` while `fd` is an open fd number (post-`dlopen`
    /// diagnostics: catches a linker that closes the
    /// `library_fd` it was handed, on the spot).
    #[allow(unsafe_code)]
    unsafe fn fd_is_open(fd: i32) -> bool {
        // SAFETY: fcntl F_GETFD on an fd number we own or
        // owned; an invalid number simply returns -1.
        super::fcntl(fd, F_GETFD, 0) >= 0
    }

    #[allow(unsafe_code)]
    unsafe fn load_from_memfd(
        library: &VerifiedNativeLibrary,
        placeholder_dir: &str,
    ) -> Result<(), RuntimeError> {
        // Registration name (module docs): the placeholder's
        // absolute path when the stub passed a placeholder dir.
        // The placeholder must exist BEFORE any app code can
        // call loadLibrary (the preload runs before the packed
        // DEX installs, so creating it here is early enough);
        // a failure to create it fails the preload closed
        // rather than surfacing later as an
        // UnsatisfiedLinkError. The memfd's own name stays the
        // bare soname (cosmetic, /proc only).
        let registration = super::memfd_registration_name(&library.soname, placeholder_dir);
        let name = CString::new(registration.as_str()).map_err(|_| generic())?;
        let memfd_name = CString::new(library.soname.as_str()).map_err(|_| generic())?;
        // SAFETY: `memfd_name` is a valid NUL-terminated string
        // for the duration of the call; flags is MFD_CLOEXEC only.
        let fd = syscall(
            SYS_MEMFD_CREATE,
            memfd_name.as_ptr(),
            i64::from(MFD_CLOEXEC),
        );
        if fd < 0 || fd > i32::MAX as i64 {
            return Err(generic());
        }
        let fd = fd as i32;
        // From here the fd is ours to close on every failure
        // path EXCEPT after an attempted FD load, where the
        // number is left untouched (a linker that closed it
        // could have let it be reused in between — module
        // docs). On success it rests in MEMFD_REGISTRY.
        //
        // Route (c) (Phase O run 48343655420): the memfd +
        // `android_dlopen_ext` load runs FIRST, as a fail-closed
        // link check in the stub namespace — only if it
        // succeeds is the verified plaintext written as a REAL
        // file at the registration path, so a link failure
        // never leaves a servable file behind. The real file
        // is what the app-namespace `dlopen` (clns-8) opens:
        // `findLibrary` opens it read-only, which SELinux
        // denied for the old symlink→memfd placeholder.
        let mut dlopen_attempted = false;
        let mut real_file_written = false;
        let outcome: Result<(), RuntimeError> = (|| {
            write_all(fd, &library.plaintext)?;
            log_preload(&format!(
                "memfd soname={} fd={fd} bytes={}",
                library.soname,
                library.plaintext.len()
            ));
            // Rewind: the linker reads the image from the fd.
            // SAFETY: fd is the live memfd just written.
            let _ = lseek(fd, 0, SEEK_SET);
            let info = AndroidDlopenExtInfo {
                flags: ANDROID_DLEXT_USE_LIBRARY_FD,
                reserved_addr: std::ptr::null_mut(),
                reserved_size: 0,
                relro_fd: -1,
                library_fd: fd,
                library_fd_offset: 0,
                library_namespace: std::ptr::null_mut(),
            };
            // SAFETY: filename is the registration-name CString
            // (the placeholder path on API 26+ — the same path
            // the packed loader's findLibrary returns for this
            // soname; the linker derives the load's realpath
            // from the fd itself, per the module docs); info
            // points at the fd above.
            dlopen_attempted = true;
            let handle = android_dlopen_ext(name.as_ptr(), RTLD_NOW, &raw const info);
            // Post-load fd validity (diagnostics): names a
            // linker that closes the `library_fd` it was given
            // (third wall) at the exact call that does it.
            log_preload(&format!(
                "dlopen soname={} handle_null={} fd={fd} fd_open={}",
                library.soname,
                handle.is_null(),
                fd_is_open(fd),
            ));
            if handle.is_null() {
                return Err(generic());
            }
            if !placeholder_dir.is_empty() {
                // Route (c): the real decrypted file. Written
                // only after the FD link check above succeeded,
                // atomically (temp + rename) and read back
                // byte-identical; any failure here fails the
                // preload closed and removes the file.
                super::write_real_placeholder_file(
                    placeholder_dir,
                    &library.soname,
                    &library.plaintext,
                )?;
                real_file_written = true;
                log_preload(&format!(
                    "realfile soname={} path={registration} bytes={} result=ok",
                    library.soname,
                    library.plaintext.len()
                ));
            }
            Ok(())
        })();
        match outcome {
            Ok(()) => {
                // The fd was handed to `android_dlopen_ext`, so
                // it is NOT closed here (see the note above):
                // if the linker closed it, a close here could
                // hit a reused number; resting in the registry
                // costs one fd per sealed library for the
                // process life, by design.
                keep_memfd_open(fd);
                Ok(())
            }
            Err(error) => {
                if real_file_written {
                    let _ = std::fs::remove_file(&registration);
                }
                if !dlopen_attempted {
                    // SAFETY: fd is ours and still open (never
                    // passed to the linker). After an attempted
                    // FD load the number is left untouched: a
                    // linker that closed it could have let it be
                    // reused in between, and a leaked fd on a
                    // boot that is failing closed anyway costs
                    // nothing next to closing someone else's fd.
                    let _ = close(fd);
                }
                Err(error)
            }
        }
    }

    #[allow(unsafe_code)]
    unsafe fn write_all(fd: i32, bytes: &[u8]) -> Result<(), RuntimeError> {
        let mut offset = 0_usize;
        while offset < bytes.len() {
            // SAFETY: the slice is valid for the count passed.
            let written = write(
                fd,
                bytes[offset..].as_ptr().cast::<c_void>(),
                bytes.len() - offset,
            );
            if written <= 0 {
                return Err(generic());
            }
            offset += written as usize;
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    unsafe fn load_from_temp_file(
        library: &VerifiedNativeLibrary,
        code_cache_dir: &str,
    ) -> Result<(), RuntimeError> {
        let dir = std::path::Path::new(code_cache_dir).join(deobfuscate_seeded_str(
            NATIVE_TEMP_DIR_OBFUSCATED,
            NATIVE_TEMP_DIR_SEED,
        ));
        std::fs::create_dir_all(&dir).map_err(|_| generic())?;
        let safe_soname: String = library
            .soname
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                    ch
                } else {
                    '_'
                }
            })
            .collect();
        // SAFETY: getpid has no arguments and cannot fail here.
        let pid = getpid();
        let path = dir.join(format!("nxshield-{}-{}.so", pid, safe_soname));
        std::fs::write(&path, &library.plaintext).map_err(|_| generic())?;
        let c_path = CString::new(path.to_string_lossy().into_owned()).map_err(|_| generic())?;
        // SAFETY: c_path is a valid NUL-terminated path.
        let handle = dlopen(c_path.as_ptr(), RTLD_NOW);
        // Unlink immediately: dlopen has mapped the image
        // synchronously (unlike the async DEX disk loader), so
        // the file can go now; a crash before this point leaves
        // a stale file for the stub sweep at the next boot.
        // SAFETY: c_path is still valid.
        let _ = unlink(c_path.as_ptr());
        if handle.is_null() {
            Err(generic())
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::panic,
        clippy::unwrap_used,
        clippy::cast_possible_truncation
    )]
    use super::*;
    use nexora_shield_crypto::{seal_aead, BuildIdentity};

    #[test]
    fn memfd_registration_name_shape() {
        // Round 11 Fase B2 fix (Phase O run 48261815001): with a
        // placeholder dir the registration name is the absolute
        // placeholder path — byte-identical to what the packed
        // loader's findLibrary constructs from the same dir and
        // the mapped library name; without one (no code cache)
        // it stays the bare soname (pre-fix behaviour).
        assert_eq!(
            memfd_registration_name("libforeigna.so", "/data/user/0/x/code_cache/ph"),
            "/data/user/0/x/code_cache/ph/libforeigna.so"
        );
        assert_eq!(
            memfd_registration_name("libforeigna.so", "/data/user/0/x/code_cache/ph/"),
            "/data/user/0/x/code_cache/ph/libforeigna.so",
            "a trailing slash on the dir must not double the separator"
        );
        assert_eq!(
            memfd_registration_name("libforeigna.so", ""),
            "libforeigna.so"
        );
    }

    /// Route (c) (Phase O run 48343655420, approved by Pedro
    /// 2026-12-09 ~08:28): the placeholder is a REAL decrypted
    /// file, not a symlink — SELinux denies `untrusted_app`
    /// opening `/proc/self/fd/<memfd>`, so only a real file
    /// passes `findLibrary`'s open check. The write is atomic
    /// (temp file + rename) and read back byte-identical, and
    /// no temp file is left behind.
    #[test]
    fn write_real_placeholder_file_writes_real_file_byte_identical() {
        let dir = route_c_test_dir("real-file");
        let plaintext = b"\x7fELF-real-placeholder-bytes";
        write_real_placeholder_file(dir.to_str().expect("utf8 dir"), "libforeigna.so", plaintext)
            .expect("write");
        let final_path = dir.join("libforeigna.so");
        let meta = std::fs::symlink_metadata(&final_path).expect("metadata");
        assert!(meta.is_file(), "the placeholder must be a real file");
        assert!(
            !meta.file_type().is_symlink(),
            "route (c): the placeholder must not be a symlink"
        );
        assert_eq!(std::fs::read(&final_path).expect("read"), plaintext);
        assert_eq!(
            std::fs::read_dir(&dir).expect("list").count(),
            1,
            "only the final file may remain in the dir (no temp left)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stale symlink from a previous boot (the old route-(d)
    /// placeholder, dangling after its process died) must be
    /// REPLACED by the real file — never followed, never left
    /// in place for `findLibrary` to open.
    #[test]
    #[cfg(unix)]
    fn write_real_placeholder_file_replaces_stale_symlink() {
        let dir = route_c_test_dir("stale-symlink");
        let link = dir.join("libforeigna.so");
        std::os::unix::fs::symlink("/proc/self/fd/999999", &link).expect("stale symlink");
        let plaintext = b"real-bytes-after-stale-symlink";
        write_real_placeholder_file(dir.to_str().expect("utf8 dir"), "libforeigna.so", plaintext)
            .expect("write");
        let meta = std::fs::symlink_metadata(&link).expect("metadata");
        assert!(
            !meta.file_type().is_symlink(),
            "the stale symlink must be replaced by a real file"
        );
        assert_eq!(std::fs::read(&link).expect("read"), plaintext);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fail-closed: when the placeholder dir cannot be created
    /// (the path is a regular file), the write fails and no
    /// partial file is left anywhere.
    #[test]
    fn write_real_placeholder_file_fails_closed_without_partial_file() {
        let dir = route_c_test_dir("unwritable");
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker file");
        let result = write_real_placeholder_file(
            blocker.to_str().expect("utf8 dir"),
            "libforeigna.so",
            b"bytes",
        );
        assert!(
            result.is_err(),
            "an unwritable placeholder dir must fail closed"
        );
        assert!(
            !blocker.join("libforeigna.so").exists(),
            "no partial file may be left behind"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn route_c_test_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nxshield-route-c-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("test dir");
        dir
    }

    fn test_schedule() -> KeySchedule {
        let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
        let root = derive_content_root_gated(
            &[0x42_u8; 32],
            &[7_u8; 32],
            &identity,
            ContentKeyGate::Ungated,
        )
        .expect("root");
        KeySchedule::new(root.as_ref(), identity).expect("schedule")
    }

    struct Spec {
        entry: &'static str,
        soname: &'static str,
        needed: Vec<&'static str>,
        plaintext: Vec<u8>,
    }

    /// Seal one entry with an AAD built INDEPENDENTLY from the
    /// documented layout (magic+version, salt, len-prefixed
    /// entry/abi/soname, plaintext len u32, plaintext sha256,
    /// load index u32, needed count u64 + len-prefixed names,
    /// wrapped key len-prefixed) — not by calling the production
    /// `native_entry_aad`. If the two drift, these tests fail,
    /// which is what pins byte-compatibility with the host-side
    /// sealer in `shield-core::native_container`.
    fn seal_entry_independent(
        spec: &Spec,
        abi: &str,
        load_index: u32,
        schedule: &KeySchedule,
        tables: Option<&WhiteBoxTables>,
    ) -> Vec<u8> {
        let plaintext_sha256 = sha256(&spec.plaintext);
        let len = spec.plaintext.len() as u32;
        let key = schedule
            .content_key_for(KeyDomain::NativeLibrary, spec.entry)
            .expect("key");
        let salt = schedule
            .salt_for(KeyDomain::NativeLibrary, spec.entry)
            .expect("salt");
        let nonce = schedule
            .nonce_for(KeyDomain::NativeLibrary, spec.entry, &plaintext_sha256)
            .expect("nonce");
        let wrapped = tables.map(|tables| {
            schedule
                .wrapped_content_key_for(KeyDomain::NativeLibrary, spec.entry, tables)
                .expect("wrapped")
        });
        let mut aad = Vec::new();
        aad.extend_from_slice(b"NXPK0002");
        aad.push(2_u8);
        aad.extend_from_slice(&salt);
        for field in [
            spec.entry.as_bytes(),
            abi.as_bytes(),
            spec.soname.as_bytes(),
        ] {
            aad.extend_from_slice(&(field.len() as u64).to_le_bytes());
            aad.extend_from_slice(field);
        }
        aad.extend_from_slice(&len.to_le_bytes());
        aad.extend_from_slice(&plaintext_sha256);
        aad.extend_from_slice(&load_index.to_le_bytes());
        aad.extend_from_slice(&(spec.needed.len() as u64).to_le_bytes());
        for needed in &spec.needed {
            aad.extend_from_slice(&(needed.len() as u64).to_le_bytes());
            aad.extend_from_slice(needed.as_bytes());
        }
        if let Some(wrapped) = &wrapped {
            aad.extend_from_slice(&(wrapped.len() as u64).to_le_bytes());
            aad.extend_from_slice(wrapped);
        }
        let body = seal_aead(&key, &nonce, &aad, &spec.plaintext).expect("seal");
        let mut blob = Vec::new();
        blob.extend_from_slice(b"NXPK0002");
        blob.push(2_u8);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&len.to_le_bytes());
        blob.extend_from_slice(&fnv1a32(&spec.plaintext).to_le_bytes());
        if let Some(wrapped) = &wrapped {
            blob.extend_from_slice(wrapped);
        }
        blob.extend_from_slice(&body);
        blob
    }

    fn build_container(
        abi: &str,
        specs: &[Spec],
        schedule: &KeySchedule,
        tables: Option<&WhiteBoxTables>,
    ) -> Vec<u8> {
        let mut blobs = Vec::new();
        for (index, spec) in specs.iter().enumerate() {
            blobs.push(seal_entry_independent(
                spec,
                abi,
                index as u32,
                schedule,
                tables,
            ));
        }
        let mut out = Vec::new();
        out.extend_from_slice(b"NXPK0002");
        out.push(2_u8);
        out.push(NATIVE_SECTION_KIND);
        out.extend_from_slice(NATIVE_SECTION_MAGIC);
        let push_str = |out: &mut Vec<u8>, value: &str| {
            out.extend_from_slice(&(value.len() as u16).to_le_bytes());
            out.extend_from_slice(value.as_bytes());
        };
        push_str(&mut out, abi);
        out.extend_from_slice(&(specs.len() as u32).to_le_bytes());
        out.extend_from_slice(&(specs.len() as u32).to_le_bytes());
        for (index, spec) in specs.iter().enumerate() {
            push_str(&mut out, spec.entry);
            push_str(&mut out, abi);
            push_str(&mut out, spec.soname);
            out.extend_from_slice(&(index as u32).to_le_bytes());
            out.extend_from_slice(&(spec.plaintext.len() as u64).to_le_bytes());
            out.extend_from_slice(&sha256(&spec.plaintext));
            out.extend_from_slice(&(blobs[index].len() as u64).to_le_bytes());
            out.extend_from_slice(&sha256(&blobs[index]));
            out.extend_from_slice(&(spec.needed.len() as u16).to_le_bytes());
            for needed in &spec.needed {
                push_str(&mut out, needed);
            }
        }
        for blob in &blobs {
            out.extend_from_slice(blob);
        }
        out
    }

    fn two_specs() -> Vec<Spec> {
        vec![
            Spec {
                entry: "lib/arm64-v8a/libdep.so",
                soname: "libdep.so",
                needed: vec!["libc.so"],
                plaintext: b"ELF-dep-bytes".to_vec(),
            },
            Spec {
                entry: "lib/arm64-v8a/libmain.so",
                soname: "libmain.so",
                needed: vec!["libdep.so", "liblog.so"],
                plaintext: b"ELF-main-bytes-longer".to_vec(),
            },
        ]
    }

    #[test]
    fn legacy_round_trip_opens_in_recorded_order() {
        let schedule = test_schedule();
        let specs = two_specs();
        let container = build_container("arm64-v8a", &specs, &schedule, None);
        let opened = open_native_container_with_schedule(&container, "arm64-v8a", &schedule, None)
            .expect("open");
        assert_eq!(opened.len(), 2);
        assert_eq!(opened[0].entry, "lib/arm64-v8a/libdep.so");
        assert_eq!(opened[0].soname, "libdep.so");
        assert_eq!(
            opened[0].plaintext.as_slice(),
            specs[0].plaintext.as_slice()
        );
        assert_eq!(opened[1].entry, "lib/arm64-v8a/libmain.so");
        assert_eq!(
            opened[1].plaintext.as_slice(),
            specs[1].plaintext.as_slice()
        );
    }

    #[test]
    fn wrapped_round_trip_opens_with_tables() {
        let schedule = test_schedule();
        let tables = schedule.white_box_tables(&[7_u8; 32]).expect("tables");
        let specs = two_specs();
        let container = build_container("arm64-v8a", &specs, &schedule, Some(&tables));
        let opened =
            open_native_container_with_schedule(&container, "arm64-v8a", &schedule, Some(&tables))
                .expect("open wrapped");
        assert_eq!(
            opened[1].plaintext.as_slice(),
            specs[1].plaintext.as_slice()
        );
        // A wrapped container without tables refuses closed.
        assert!(
            open_native_container_with_schedule(&container, "arm64-v8a", &schedule, None).is_err()
        );
    }

    #[test]
    fn wrong_device_abi_refuses() {
        let schedule = test_schedule();
        let container = build_container("arm64-v8a", &two_specs(), &schedule, None);
        assert!(
            open_native_container_with_schedule(&container, "x86_64", &schedule, None).is_err()
        );
    }

    #[test]
    fn tampered_ciphertext_refused() {
        let schedule = test_schedule();
        let mut container = build_container("arm64-v8a", &two_specs(), &schedule, None);
        let last = container.len() - 1;
        container[last] ^= 0xFF;
        assert!(
            open_native_container_with_schedule(&container, "arm64-v8a", &schedule, None).is_err()
        );
    }

    #[test]
    fn tampered_plaintext_digest_in_directory_refused() {
        let schedule = test_schedule();
        let mut container = build_container("arm64-v8a", &two_specs(), &schedule, None);
        // Locate the first entry's plaintext_sha256 in the
        // directory via the parser offsets: flip one byte of it
        // in the raw bytes (header 18 + abi string + 8 counts,
        // then entry/abi/soname strings + load_index + len).
        let dir = parse_native_directory(&container).expect("parse");
        assert_eq!(dir.entries.len(), 2);
        // Recompute the digest field offset by walking the same
        // layout the parser reads.
        let mut offset = CONTAINER_HEADER_PREFIX_LEN;
        let read_u16 =
            |bytes: &[u8], at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]) as usize;
        offset += 2 + read_u16(&container, offset); // header abi
        offset += 8; // entry_count + load_order_count
        for field in 0..3 {
            let _ = field;
            offset += 2 + read_u16(&container, offset);
        }
        offset += 4; // load_index
        offset += 8; // plaintext_len
        container[offset] ^= 0xFF;
        assert!(
            open_native_container_with_schedule(&container, "arm64-v8a", &schedule, None).is_err(),
            "a transplanted plaintext digest must fail the AEAD/digest check"
        );
    }

    #[test]
    fn second_entry_tamper_refuses_whole_container_no_partial() {
        let schedule = test_schedule();
        let specs = two_specs();
        let mut container = build_container("arm64-v8a", &specs, &schedule, None);
        let dir = parse_native_directory(&container).expect("parse");
        let (start, end) = dir.blob_ranges[1];
        let at = start + (end - start) / 2;
        container[at] ^= 0x01;
        // Entry 1 is intact, entry 2 is not: the open must fail
        // as a whole (no partial plaintext handed to a loader).
        assert!(
            open_native_container_with_schedule(&container, "arm64-v8a", &schedule, None).is_err()
        );
    }

    #[test]
    fn verify_plaintext_digest_accepts_match_and_refuses_mismatch() {
        let digest = sha256(b"library-bytes");
        assert!(verify_plaintext_digest(b"library-bytes", &digest).is_ok());
        assert!(verify_plaintext_digest(b"library-bytes!", &digest).is_err());
        assert!(verify_plaintext_digest(b"", &digest).is_err());
    }

    #[test]
    fn truncated_and_garbage_containers_refused() {
        let schedule = test_schedule();
        let container = build_container("arm64-v8a", &two_specs(), &schedule, None);
        assert!(open_native_container_with_schedule(
            &container[..container.len() / 2],
            "arm64-v8a",
            &schedule,
            None
        )
        .is_err());
        assert!(open_native_container_with_schedule(
            b"not a container at all........",
            "arm64-v8a",
            &schedule,
            None
        )
        .is_err());
        assert!(open_native_container_with_schedule(&[], "arm64-v8a", &schedule, None).is_err());
    }

    #[test]
    fn directory_parse_tiles_blobs_and_keeps_order() {
        let schedule = test_schedule();
        let container = build_container("arm64-v8a", &two_specs(), &schedule, None);
        let dir = parse_native_directory(&container).expect("parse");
        assert_eq!(dir.abi, "arm64-v8a");
        assert_eq!(dir.entries.len(), 2);
        assert_eq!(dir.entries[0].load_index, 0);
        assert_eq!(dir.entries[1].load_index, 1);
        assert_eq!(dir.entries[1].dt_needed, vec!["libdep.so", "liblog.so"]);
        let total: usize = dir.blob_ranges.iter().map(|(a, b)| b - a).sum();
        let (_, last_end) = *dir.blob_ranges.last().expect("last");
        assert_eq!(last_end, container.len());
        assert_eq!(total + dir.blob_ranges[0].0, container.len());
    }

    #[test]
    fn verified_library_wipe_zeroizes_plaintext_and_debug_redacts() {
        // Grupo 3 (M3): wipe leaves zero bytes at the same
        // length, and Debug never prints the plaintext.
        let schedule = test_schedule();
        let container = build_container("arm64-v8a", &two_specs(), &schedule, None);
        let mut opened =
            open_native_container_with_schedule(&container, "arm64-v8a", &schedule, None)
                .expect("open");
        let debug = format!("{:?}", opened[0]);
        assert!(!debug.contains("ELF-dep"), "debug redacted: {debug}");
        assert!(debug.contains("plaintext_len"));
        let len = opened[0].plaintext.len();
        opened[0].wipe();
        assert_eq!(opened[0].plaintext.len(), len);
        assert!(opened[0].plaintext.iter().all(|byte| *byte == 0));
    }
    /// Build a SEALED-directory (kind 2) container with an
    /// independently written directory seal (documented layout:
    /// skeleton of blob len+digest, directory blob
    /// salt+nonce[+wrapped]+AEAD over the legacy record layout,
    /// logical id `nxd/<abi>`, AAD binding the skeleton). Pins
    /// byte-compatibility with the host sealer.
    fn build_sealed_container(
        abi: &str,
        specs: &[Spec],
        schedule: &KeySchedule,
        tables: Option<&WhiteBoxTables>,
    ) -> Vec<u8> {
        let blobs: Vec<Vec<u8>> = specs
            .iter()
            .enumerate()
            .map(|(index, spec)| seal_entry_independent(spec, abi, index as u32, schedule, tables))
            .collect();
        let push_str = |out: &mut Vec<u8>, value: &str| {
            out.extend_from_slice(&(value.len() as u16).to_le_bytes());
            out.extend_from_slice(value.as_bytes());
        };
        let mut directory = Vec::new();
        push_str(&mut directory, abi);
        directory.extend_from_slice(&(specs.len() as u32).to_le_bytes());
        directory.extend_from_slice(&(specs.len() as u32).to_le_bytes());
        for (index, spec) in specs.iter().enumerate() {
            push_str(&mut directory, spec.entry);
            push_str(&mut directory, abi);
            push_str(&mut directory, spec.soname);
            directory.extend_from_slice(&(index as u32).to_le_bytes());
            directory.extend_from_slice(&(spec.plaintext.len() as u64).to_le_bytes());
            directory.extend_from_slice(&sha256(&spec.plaintext));
            directory.extend_from_slice(&(blobs[index].len() as u64).to_le_bytes());
            directory.extend_from_slice(&sha256(&blobs[index]));
            directory.extend_from_slice(&(spec.needed.len() as u16).to_le_bytes());
            for needed in &spec.needed {
                push_str(&mut directory, needed);
            }
        }
        let logical_id = format!("nxd/{abi}");
        let key = schedule
            .content_key_for(KeyDomain::NativeLibrary, &logical_id)
            .expect("directory key");
        let salt = schedule
            .salt_for(KeyDomain::NativeLibrary, &logical_id)
            .expect("directory salt");
        let nonce = schedule
            .nonce_for(KeyDomain::NativeLibrary, &logical_id, &sha256(&directory))
            .expect("directory nonce");
        let wrapped = tables.map(|tables| {
            schedule
                .wrapped_content_key_for(KeyDomain::NativeLibrary, &logical_id, tables)
                .expect("directory wrapped")
        });
        let mut aad = Vec::new();
        aad.extend_from_slice(b"NXPK0002");
        aad.push(2_u8);
        aad.push(NATIVE_SECTION_KIND_SEALED_DIRECTORY);
        aad.extend_from_slice(NATIVE_SECTION_MAGIC_SEALED);
        aad.extend_from_slice(&salt);
        aad.extend_from_slice(&(abi.len() as u64).to_le_bytes());
        aad.extend_from_slice(abi.as_bytes());
        aad.extend_from_slice(&(specs.len() as u64).to_le_bytes());
        for blob in &blobs {
            aad.extend_from_slice(&(blob.len() as u64).to_le_bytes());
            aad.extend_from_slice(&sha256(blob));
        }
        if let Some(wrapped) = &wrapped {
            aad.extend_from_slice(&(wrapped.len() as u64).to_le_bytes());
            aad.extend_from_slice(wrapped);
        }
        let body = seal_aead(&key, &nonce, &aad, &directory).expect("seal directory");
        let mut sealed_directory = Vec::new();
        sealed_directory.extend_from_slice(&salt);
        sealed_directory.extend_from_slice(&nonce);
        if let Some(wrapped) = &wrapped {
            sealed_directory.extend_from_slice(wrapped);
        }
        sealed_directory.extend_from_slice(&body);
        let mut out = Vec::new();
        out.extend_from_slice(b"NXPK0002");
        out.push(2_u8);
        out.push(NATIVE_SECTION_KIND_SEALED_DIRECTORY);
        out.extend_from_slice(NATIVE_SECTION_MAGIC_SEALED);
        out.push(u8::from(tables.is_some()));
        out.extend_from_slice(&(specs.len() as u32).to_le_bytes());
        out.extend_from_slice(&(sealed_directory.len() as u32).to_le_bytes());
        for blob in &blobs {
            out.extend_from_slice(&(blob.len() as u64).to_le_bytes());
            out.extend_from_slice(&sha256(blob));
        }
        out.extend_from_slice(&sealed_directory);
        for blob in &blobs {
            out.extend_from_slice(blob);
        }
        out
    }

    #[test]
    fn sealed_directory_round_trip_and_tamper_refusal() {
        let schedule = test_schedule();
        let specs = two_specs();
        let container = build_sealed_container("arm64-v8a", &specs, &schedule, None);
        // No directory string leaks into the shipped bytes.
        for revealing in ["libdep.so", "libmain.so", "arm64-v8a", "libc.so"] {
            assert!(
                !container
                    .windows(revealing.len())
                    .any(|window| window == revealing.as_bytes()),
                "sealed container leaks {revealing}"
            );
        }
        let opened = open_native_container_with_schedule(&container, "arm64-v8a", &schedule, None)
            .expect("open sealed");
        assert_eq!(opened.len(), 2);
        assert_eq!(opened[0].soname, "libdep.so");
        assert_eq!(
            opened[1].plaintext.as_slice(),
            specs[1].plaintext.as_slice()
        );
        // Wrong ABI, tampered skeleton digest and tampered
        // sealed directory all refuse whole.
        assert!(
            open_native_container_with_schedule(&container, "x86_64", &schedule, None).is_err()
        );
        let mut tampered = container.clone();
        tampered[18 + 9 + 8] ^= 0x01; // first skeleton digest byte
        assert!(
            open_native_container_with_schedule(&tampered, "arm64-v8a", &schedule, None).is_err()
        );
        let mut tampered = container;
        let at = tampered.len() - specs[0].plaintext.len() - specs[1].plaintext.len() - 200;
        tampered[at] ^= 0x01;
        assert!(
            open_native_container_with_schedule(&tampered, "arm64-v8a", &schedule, None).is_err()
        );
    }

    #[test]
    fn sealed_directory_wrapped_round_trip() {
        let schedule = test_schedule();
        let tables = schedule.white_box_tables(&[7_u8; 32]).expect("tables");
        let container = build_sealed_container("arm64-v8a", &two_specs(), &schedule, Some(&tables));
        let opened =
            open_native_container_with_schedule(&container, "arm64-v8a", &schedule, Some(&tables))
                .expect("open wrapped sealed");
        assert_eq!(opened.len(), 2);
        assert!(
            open_native_container_with_schedule(&container, "arm64-v8a", &schedule, None).is_err()
        );
    }
}
