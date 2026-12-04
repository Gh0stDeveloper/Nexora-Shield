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
//! bytes plus a SHA-256 integrity digest, and this script verifies every
//! digest before emitting anything — a config whose digests do not match
//! fails the build instead of shipping a corrupt image. `guard_key` is
//! the public Ed25519 verifying key of the APK guard (public, not
//! secret) and is the only key-like field accepted.
//!
//! Schema 1 (key shares) is retired: a schema-1 document is rejected
//! with an explicit error telling the operator to rebuild the image with
//! the option-B builder. Any document carrying `key_share_a` /
//! `key_share_b` fields is rejected even if it claims schema 2.
//!
//! When `NEXORA_RUNTIME_IMAGE` is not set, the crate builds with
//! `image() == None` and `COMMITMENT == "UNCONFIGURED"` — the runtime
//! then fails closed on every protected call. That behaviour is kept.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::{env, fs, path::PathBuf};

/// Domain separator for per-entry digests. Must match the copy in
/// `src/runtime_image.rs` byte for byte.
const ENTRY_DIGEST_DOMAIN: &[u8] = b"nexora-shield/runtime-entry/v2";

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
        Some(2) => {}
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
    let mut source = format!("pub const COMMITMENT: &str = \"NEXORA_RUNTIME_V1:{fingerprint}\";\npub fn image() -> Option<crate::RuntimeImage> {{ Some(crate::RuntimeImage {{ schema: 2, application_id: {app:?}.into(), build_id: {build:?}.into(), entries: vec![");
    for entry in entries {
        append_entry(
            &mut source,
            output.parent().ok_or("invalid build output")?,
            app,
            build,
            entry,
            &mut seen_slots,
        )?;
    }
    writeln!(
        source,
        "] , guard_key: {guard_key}, guard_binding: {guard_binding} }}) }}"
    )?;
    fs::write(output, source)?;
    Ok(())
}

/// Validate one entry, verify its integrity digest, write its plaintext
/// bytes to `runtime-{slot}.bin`, and append its `RuntimeEntry` literal
/// to the generated source.
fn append_entry(
    source: &mut String,
    out_dir: &std::path::Path,
    app: &str,
    build: &str,
    entry: &Value,
    seen_slots: &mut std::collections::BTreeSet<u32>,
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
    let plaintext = array(&entry["plaintext"])?;
    if plaintext.len() > 1024 * 1024 {
        return Err("runtime entry exceeds size limit".into());
    }
    let expected_digest = array(&entry["digest"])?;
    if expected_digest.len() != 32 {
        return Err("invalid runtime entry digest".into());
    }
    // Verify the integrity digest before emitting anything.
    if entry_digest(app, build, kind.1, slot_u32, &plaintext) != expected_digest {
        return Err("runtime entry integrity digest mismatch".into());
    }
    let binary_name = format!("runtime-{slot}.bin");
    fs::write(out_dir.join(&binary_name), &plaintext)?;
    write!(source,"crate::RuntimeEntry {{ slot: {slot}, kind: crate::RuntimeEntryKind::{}, plaintext: std::hint::black_box(include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{binary_name}\"))).to_vec(), digest: {expected_digest:?} }},", kind.0)?;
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
