//! Nexora Shield Phase C data-protection engine.
//!
//! This crate provides sensitivity classification, authenticated encrypted
//! containers, per-build/per-item key derivation, decrypt-on-use lifetime
//! controls, typed constant protection, safe resource bundles, private
//! metadata and plaintext-exposure measurement. Raw XChaCha20-Poly1305
//! AEAD (`seal_aead`/`open_aead`) is available for callers that own
//! their own header format (round 10 phase A: `.dat` v2, sealed
//! runtime-image entries).
//!
//! O1 direction (Pedro): protected entries are really encrypted,
//! not obfuscated — `sealed` is that path (per-entry XChaCha20-
//! Poly1305, no magic, no obfuscation fallback, root locally
//! derived or server-delivered), and `opaque_name` derives
//! per-build asset names that reveal neither guard nor DEX units.
//! `entry_obfuscation` remains only so already-shipped keyless
//! images keep opening; new builds must not seal with it.

#![forbid(unsafe_code)]
#![allow(
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::similar_names,
    clippy::struct_excessive_bools,
    clippy::too_many_lines
)]

mod aead;
mod benchmark;
mod constant;
mod container;
mod entry_obfuscation;
mod error;
mod hkdf;
mod key;
mod metadata;
mod obfuscated;
mod opaque_name;
mod resource;
mod retrace;
mod runtime;
mod sealed;
mod sensitivity;
mod whitebox;

pub use aead::{open_aead, seal_aead};
pub use benchmark::{ExposureBenchmark, ExposureFinding, ExposureProbe, ExposureReport};
pub use constant::{
    decode as decode_constant, encode as encode_constant, protect_constant, unprotect_constant,
    ConstantValue,
};
pub use container::{
    inspect as inspect_container, open, seal, ContainerInfo, ContainerKind, CONTAINER_HEADER_LEN,
    CONTAINER_MAGIC, CONTAINER_VERSION, DEFAULT_MAX_PLAINTEXT_BYTES,
};
pub use entry_obfuscation::{obscure_entry_bytes, reveal_entry_bytes};
pub use error::{DataProtectionError, Result};
pub use key::{
    derive_content_root, derive_content_root_gated, hex_lower, sha256, unwrap_wrapped_content_key,
    BuildIdentity, ContentKeyGate, KeyDomain, KeySchedule, CONTENT_KEY_LEN, ITEM_ID_LEN, NONCE_LEN,
    ROOT_SECRET_LEN, STRONG_GATE_LABEL,
};
pub use metadata::{
    PrivateDataProtectionMetadata, ProtectedConstantRecord, PRIVATE_METADATA_SCHEMA,
};
pub use obfuscated::{deobfuscate_seeded, deobfuscate_seeded_str, ObfuscatedStr};
pub use opaque_name::{
    derive_asset_name_key, descriptor_of, is_opaque_asset_path, opaque_asset_path,
    stub_class_names, OpaqueAssetKind, StubClassNames, OPAQUE_NAME_BYTES, OPAQUE_NAME_HEX_LEN,
};
pub use resource::{
    build_resource_bundle, normalize_resource_path, ProtectedResourceRecord, ResourceBundle,
    ResourceBundleBuild, ResourceDecision, ResourceInput, ResourceSelector,
};
pub use retrace::{
    open_retrace_map, seal_retrace_map, RetraceMap, RetraceRecord, MAX_RETRACE_PLAINTEXT,
    MAX_RETRACE_RECORDS, RETRACE_SCHEMA,
};
pub use runtime::{CachePolicy, DecryptRuntime, SensitiveBytes, SensitiveString};
pub use sealed::{
    open_envelope, open_string_entry, seal_envelope, seal_string_entry, unwrap_delivered_root,
    wrap_delivered_root, SEALED_ENVELOPE_HEADER_LEN, SEALED_ENVELOPE_VERSION,
};
pub use sensitivity::{
    protect_string, ProtectedString, ProtectedStringRecord, Sensitivity, SensitivityDecision,
    StringCandidate, StringContext, StringSensitivityModel,
};
pub use whitebox::{diversification_for_build, WhiteBoxTables};
