//! Option-B build script for `nexora-shield-native`.
//!
//! Reads the private runtime-image JSON from `NEXORA_RUNTIME_IMAGE` and
//! emits generated `runtime_image.rs` plus one `runtime-{slot}.bin` per
//! entry, embedded via `include_bytes!`.
//!
//! Schema 2 (current): `{ schema: 2, application_id, build_id, entries:
//! [{ slot, kind, plaintext, digest }], guard_key?, guard_binding? }`.
//! There is no key material in this file's input or output: no
//! `key_share_a` / `key_share_b`, no ciphertext. Entries are plaintext
//! bytes plus a SHA-256 integrity digest in the image document, and this
//! script verifies every digest before emitting anything — a config
//! whose digests do not match fails the build instead of shipping a
//! corrupt image. `guard_key` is the public Ed25519 verifying key of
//! the APK guard (public, not secret) and is the only key-like field
//! accepted.
//!
//! Schema 3 (sealed, round 10 phase C): `{ schema: 3, ... }` where
//! `String` and `IntVm` entries carry `ciphertext` (XChaCha20-Poly1305
//! `ciphertext || tag`) + `nonce` instead of plaintext, and
//! `plaintext` is empty. The digest still covers the plaintext and
//! is verified by the `.so` after the seal opens — this script
//! cannot verify it (it never sees the plaintext), so for sealed
//! entries it verifies structure only: the kind is sealable, the
//! ciphertext length fits, the nonce is 24 bytes, the plaintext is
//! empty. The stored `runtime-{slot}.bin` holds the ciphertext, and
//! the generated `image()` carries the seal; the runtime reveals
//! the entries before anything validates them. Constants and
//! resources stay in the clear in schema 3 exactly as in schema 2
//! — a sealed `Constant`/`Resource` entry, or a clear `String`/`IntVm`
//! entry in a schema-3 document, fails the build instead of
//! shipping a half-sealed image.
//!
//! String entries are the one exception to "plaintext in the shipped
//! library": in a schema-2 image their bytes are stored obfuscated
//! in the `runtime-{slot}.bin` (keyless digest-pad XOR,
//! `nexora_shield_crypto::obscure_entry_bytes`). That legacy form is
//! only for images with NO guard bound (hand-built/test images):
//! production seals String/IntVm entries at packing or guard bind
//! (schema 3, real AEAD), and this script now REFUSES a guard-bound
//! schema-2 String/IntVm entry instead of shipping XOR — encrypted,
//! not obfuscated, with no silent fallback. The generated `image()`
//! reveals each legacy String entry before anything validates it, so
//! the runtime still sees the real plaintext and its digest still
//! verifies. Other entry kinds ship as before: VM programs already
//! carry a per-build opcode permutation, constants are typed numeric
//! values, and resource entries carry binding metadata, not secrets.
//!
//! Schema 1 (key shares) is retired: a schema-1 document is rejected
//! with an explicit error telling the operator to rebuild the image with
//! the option-B builder. Any document carrying `key_share_a` /
//! `key_share_b` fields is rejected even if it claims schema 2.
//!
//! When `NEXORA_RUNTIME_IMAGE` is not set, the crate builds with
//! `image() == None` and `COMMITMENT == "UNCONFIGURED"` — the runtime
//! then fails closed on every protected call. That behaviour is kept.

use nexora_shield_crypto::obscure_entry_bytes;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::{env, fs, path::PathBuf};

/// Domain separator for per-entry digests. Must match the copy in
/// `src/runtime_image.rs` byte for byte.
const ENTRY_DIGEST_DOMAIN: &[u8] = b"nexora-shield/runtime-entry/v2";

/// Seeded-keystream obfuscation for the application/build ids emitted
/// into the generated image source. Must match the keystream in
/// `nexora_shield_crypto::obfuscated` (round 11 Fase A H5 — the
/// single-byte XOR-0x5A of Fase C tarea 3 fell to a trivial scan,
/// A3.1): the ids decode at runtime, inside `image()`, so the shipped
/// `.so` never carries the app's package name (or its diversified
/// build id) in clear. The seeds are public salts, one per id. The
/// fingerprint above is computed from the plaintext ids in the image
/// document, so the commitment is unchanged — only the stored form
/// moved.
///
/// This is a build script, so the keystream is duplicated here
/// (a build script cannot import the library crate it builds).
/// The reference-vector test in `obfuscated.rs` pins the agreement.
const APP_ID_SEED: u64 = 0x5eed_0000_0000_00f0;
const BUILD_ID_SEED: u64 = 0x5eed_0000_0000_00f1;

fn keystream_byte(seed: u64, index: usize) -> u8 {
    let mut z = seed.wrapping_add(
        (index as u64)
            .wrapping_add(1)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15),
    );
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) >> 56) as u8
}

fn obfuscate(bytes: &[u8], seed: u64) -> Vec<u8> {
    bytes
        .iter()
        .enumerate()
        .map(|(index, byte)| byte ^ keystream_byte(seed, index))
        .collect()
}

fn rust_byte_array(bytes: &[u8]) -> String {
    let mut out = String::from("&[");
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "0x{byte:02x}");
    }
    out.push(']');
    out
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-env-changed=NEXORA_RUNTIME_IMAGE");
    let output = PathBuf::from(env::var_os("OUT_DIR").ok_or("missing build output")?)
        .join("runtime_image.rs");
    let Some(path) = env::var_os("NEXORA_RUNTIME_IMAGE") else {
        fs::write(output, "pub fn image() -> Option<crate::RuntimeImage> { None }\npub const COMMITMENT: &str = \"UNCONFIGURED\";\n")?;
        return Ok(());
    };
    let path = PathBuf::from(path);
    println!("cargo:rerun-if-changed={}", path.display());
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.file_type().is_file() || metadata.len() > 32 * 1024 * 1024 {
        return Err("invalid private runtime configuration file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("runtime configuration must be private".into());
        }
    }
    let bytes = fs::read(path)?;
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid runtime configuration")?;
    // Key shares are never accepted, whatever schema the document claims.
    if !value["key_share_a"].is_null() || !value["key_share_b"].is_null() {
        return Err(
            "runtime configuration carries key shares; option B images contain no key material"
                .into(),
        );
    }
    match value["schema"].as_u64() {
        Some(2 | 3) => {}
        Some(1) => {
            return Err(
                "runtime image schema 1 (key shares) is retired; rebuild the image with the option-B builder (schema 2, no key material)"
                    .into(),
            );
        }
        _ => return Err("unsupported runtime configuration schema".into()),
    }
    // The canonical fingerprint must match `RuntimeImage::fingerprint`,
    // which serializes the same tuple through `serde_json::Value`
    // (keys sorted). Build it from the parsed value, as before.
    let canonical = serde_json::to_vec(&serde_json::json!([
        value["schema"],
        value["application_id"],
        value["build_id"],
        value["entries"],
        value["guard_key"],
        value["guard_binding"]
    ]))?;
    let digest = Sha256::digest(&canonical);
    let mut fingerprint = String::with_capacity(64);
    for byte in digest {
        write!(fingerprint, "{byte:02x}")?;
    }
    let app = value["application_id"]
        .as_str()
        .ok_or("missing runtime application identity")?;
    let build = value["build_id"]
        .as_str()
        .ok_or("missing runtime build identity")?;
    let guard_key = optional_array(&value["guard_key"])?;
    let guard_binding = optional_array(&value["guard_binding"])?;
    let entries = value["entries"]
        .as_array()
        .ok_or("missing runtime inventory")?;
    if entries.is_empty() || entries.len() > 1024 {
        return Err("invalid runtime inventory size".into());
    }
    let mut seen_slots = std::collections::BTreeSet::new();
    let schema = value["schema"].as_u64().unwrap_or(2);
    // The image identity is emitted seeded-obfuscated (task 3,
    // re-keyed Fase A H5): the generated `image()` decodes it at
    // runtime, so `strings` on the `.so` finds neither the package
    // name nor the diversified build id. The fingerprint above still
    // binds the plaintext ids.
    let app_obfuscated = rust_byte_array(&obfuscate(app.as_bytes(), APP_ID_SEED));
    let build_obfuscated = rust_byte_array(&obfuscate(build.as_bytes(), BUILD_ID_SEED));
    let mut source = format!("pub const COMMITMENT: &str = \"NEXORA_RUNTIME_V1:{fingerprint}\";\npub fn image() -> Option<crate::RuntimeImage> {{ Some(crate::RuntimeImage {{ schema: {schema}, application_id: nexora_shield_crypto::deobfuscate_seeded_str({app_obfuscated}, 0x5eed_0000_0000_00f0).into(), build_id: nexora_shield_crypto::deobfuscate_seeded_str({build_obfuscated}, 0x5eed_0000_0000_00f1).into(), entries: vec![");
    for entry in entries {
        append_entry(
            &mut source,
            output.parent().ok_or("invalid build output")?,
            app,
            build,
            schema,
            entry,
            &mut seen_slots,
            guard_key != "None",
        )?;
    }
    writeln!(
        source,
        "] , guard_key: {guard_key}, guard_binding: {guard_binding} }}) }}"
    )?;
    fs::write(output, source)?;
    Ok(())
}

/// Validate one entry, verify its integrity digest (schema 2, or
/// the clear entries of schema 3), write its stored bytes to
/// `runtime-{slot}.bin`, and append its `RuntimeEntry` literal to
/// the generated source.
///
/// Schema 3 sealed entries (`String`/`IntVm` with `ciphertext` +
/// `nonce`) cannot have their digest verified here — the plaintext
/// never reaches this script — so the check is structural: the
/// kind is sealable, the plaintext is empty, the ciphertext fits
/// the entry bounds plus the 16-byte tag, and the nonce is 24
/// bytes. The runtime verifies the digest after the seal opens.
/// A schema-3 document with a clear `String`/`IntVm` entry, or a
/// sealed `Constant`/`Resource` entry, fails the build: the schema
/// names the contract, and a half-sealed image ships neither
/// secrecy nor an honest schema.
#[allow(clippy::too_many_arguments)] // one entry's full build context
fn append_entry(
    source: &mut String,
    out_dir: &std::path::Path,
    app: &str,
    build: &str,
    schema: u64,
    entry: &Value,
    seen_slots: &mut std::collections::BTreeSet<u32>,
    guard_bound: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let slot = entry["slot"]
        .as_u64()
        .filter(|slot| u32::try_from(*slot).is_ok())
        .ok_or("invalid runtime slot")?;
    let slot_u32 = u32::try_from(slot).map_err(|_| "invalid runtime slot")?;
    if !seen_slots.insert(slot_u32) {
        return Err("duplicate runtime slot".into());
    }
    let kind = match entry["kind"].as_str() {
        Some("String") => ("String", 1_u8),
        Some("IntVm") => ("IntVm", 2_u8),
        Some("Constant") => ("Constant", 3_u8),
        Some("Resource") => ("Resource", 4_u8),
        _ => return Err("unsupported runtime entry kind".into()),
    };
    let sealable = matches!(kind.0, "String" | "IntVm");
    let plaintext = array(&entry["plaintext"])?;
    if plaintext.len() > 1024 * 1024 {
        return Err("runtime entry exceeds size limit".into());
    }
    let expected_digest = array(&entry["digest"])?;
    if expected_digest.len() != 32 {
        return Err("invalid runtime entry digest".into());
    }
    let ciphertext = optional_bytes(&entry["ciphertext"])?;
    let nonce = optional_bytes(&entry["nonce"])?;
    let digest_array: [u8; 32] = expected_digest
        .clone()
        .try_into()
        .map_err(|_| "invalid runtime entry digest")?;
    let binary_name = format!("runtime-{slot}.bin");
    if schema == 3 {
        if sealable {
            // Sealed entry: no plaintext to verify, structure only.
            let Some(ciphertext) = ciphertext else {
                return Err(
                    "schema 3 string or VM program entry without a seal; rebuild the image with sealed entries"
                        .into(),
                );
            };
            let Some(nonce) = nonce else {
                return Err("sealed runtime entry is missing its nonce".into());
            };
            if !plaintext.is_empty() {
                return Err("sealed runtime entry carries plaintext".into());
            }
            if ciphertext.len() < 16 || ciphertext.len() > 1024 * 1024 + 16 {
                return Err("sealed runtime entry exceeds size limit".into());
            }
            if nonce.len() != 24 {
                return Err("sealed runtime entry nonce must be 24 bytes".into());
            }
            let nonce_array: [u8; 24] = nonce
                .try_into()
                .map_err(|_| "sealed runtime entry nonce must be 24 bytes")?;
            fs::write(out_dir.join(&binary_name), &ciphertext)?;
            write!(
                source,
                "crate::RuntimeEntry {{ slot: {slot}, kind: crate::RuntimeEntryKind::{}, plaintext: Vec::new(), digest: {expected_digest:?}, ciphertext: Some(std::hint::black_box(include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{binary_name}\"))).to_vec()), nonce: Some({nonce_array:?}) }},",
                kind.0
            )?;
            return Ok(());
        }
        if ciphertext.is_some() || nonce.is_some() {
            return Err("schema 3 constant or resource entry must not carry a seal".into());
        }
    } else if ciphertext.is_some() || nonce.is_some() {
        return Err("schema 2 entries carry no sealed bytes".into());
    }
    if schema == 2 && guard_bound && sealable {
        // A guard-bound build seals String/IntVm entries at
        // packing or guard bind (schema 3). Reaching here means
        // the seal was missed: fail the build rather than ship
        // keyless XOR obfuscation in a production library.
        return Err(
            "guard-bound runtime image carries unsealed string/VM entries; seal the image (schema 3) instead of shipping XOR obfuscation"
                .into(),
        );
    }
    // Clear entry (schema 2, or schema-3 Constant/Resource):
    // verify the integrity digest before emitting anything.
    if entry_digest(app, build, kind.1, slot_u32, &plaintext) != expected_digest {
        return Err("runtime entry integrity digest mismatch".into());
    }
    // String entries are stored obfuscated (keyless digest-pad XOR):
    // the shipped `.so` must not contain protected strings in
    // plaintext — the final verification sweep fails the build if one
    // is recoverable. The native runtime reveals the entry in the
    // generated `image()`, before `validate()` checks its digest over
    // the recovered plaintext. Other entry kinds ship as before: VM
    // programs already carry a per-build opcode permutation, constants
    // are typed numeric values, resources carry binding metadata.
    // (Schema 3 replaces this obfuscation with the AEAD seal above;
    // this path is the schema-2 legacy form.)
    let (stored, plaintext_expr) = if kind.0 == "String" {
        (
            obscure_entry_bytes(&digest_array, &plaintext),
            format!(
                "nexora_shield_crypto::reveal_entry_bytes(&{expected_digest:?}, std::hint::black_box(include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{binary_name}\"))))"
            ),
        )
    } else {
        (
            plaintext.clone(),
            format!(
                "std::hint::black_box(include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{binary_name}\"))).to_vec()"
            ),
        )
    };
    fs::write(out_dir.join(&binary_name), &stored)?;
    write!(source,"crate::RuntimeEntry {{ slot: {slot}, kind: crate::RuntimeEntryKind::{}, plaintext: {plaintext_expr}, digest: {expected_digest:?}, ciphertext: None, nonce: None }},", kind.0)?;
    Ok(())
}

/// The per-entry integrity digest. Encoding must match
/// `src/runtime_image.rs::entry_digest` exactly: domain || len(app) u64
/// LE || app || len(build) u64 LE || build || kind byte || slot u32 LE
/// || len(plaintext) u64 LE || plaintext.
fn entry_digest(app: &str, build: &str, kind: u8, slot: u32, plaintext: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(ENTRY_DIGEST_DOMAIN);
    hasher.update(u64::try_from(app.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(app.as_bytes());
    hasher.update(u64::try_from(build.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(build.as_bytes());
    hasher.update([kind]);
    hasher.update(slot.to_le_bytes());
    hasher.update(
        u64::try_from(plaintext.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(plaintext);
    hasher.finalize().to_vec()
}

fn array(value: &Value) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    value
        .as_array()
        .ok_or_else(|| "invalid runtime byte array".into())
        .and_then(|values| {
            values
                .iter()
                .map(|value| {
                    value
                        .as_u64()
                        .and_then(|v| u8::try_from(v).ok())
                        .ok_or_else(|| "invalid runtime byte value".into())
                })
                .collect()
        })
}

fn optional_bytes(value: &Value) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    if value.is_null() {
        return Ok(None);
    }
    Ok(Some(array(value)?))
}

fn optional_array(value: &Value) -> Result<String, Box<dyn std::error::Error>> {
    if value.is_null() {
        return Ok("None".to_owned());
    }
    let bytes = array(value)?;
    if bytes.len() != 32 {
        return Err("invalid guard public binding".into());
    }
    Ok(format!("Some({bytes:?})"))
}
