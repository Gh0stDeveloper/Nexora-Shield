//! Nexora Shield Phase F native runtime.
//!
//! The crate is intentionally modular: portable policy/integrity logic remains
//! safe Rust while the Android JNI surface is small, explicit and testable.
//! Android builds emit a `cdylib`; host builds also expose an `rlib` for
//! deterministic unit and regression testing.

#![deny(unsafe_code)]
#![allow(
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::similar_names
)]

mod abi;
mod cached_verdict;
#[cfg(feature = "android-runtime")]
mod cached_verdict_jni;
mod content_decrypt;
mod error;
#[cfg(feature = "android-runtime")]
mod evidence_jni;
mod generated;
mod hardening;
mod integrity;
mod jni_bridge;
mod jni_onload;
mod load_guard;
mod local_attestation;
#[cfg(feature = "android-runtime")]
mod local_key_jni;
mod memory_guard;
mod native_load;
// The message table is consumed by the Android-gated JNI surface
// (`runtime_jni` and its `#[path]` submodules) as well as by the
// portable modules; in host builds without `android-runtime` the
// Android-only entries look unused. The table is one unit — every
// entry is live in Android builds — so the lint is silenced here
// rather than on each entry (round 11 Fase C tarea 3).
#[allow(dead_code)]
mod obfuscated_messages;
#[cfg(feature = "android-runtime")]
mod play_integrity;
mod r6;
mod runtime;
mod runtime_guard;
mod runtime_image;
#[cfg(feature = "android-runtime")]
mod runtime_jni;
mod symbols;

pub use abi::{Abi, AbiDecision, AbiPolicy, PRIMARY_ANDROID_ABIS};
pub use cached_verdict::verify_cached_verdict_with;
pub use content_decrypt::{
    build_constants, clear_strong_gate_evidence, content_derivation_poisoned, corrupt_key_material,
    open_encrypted_asset, open_packed_dex_v2, poison_content_derivation, reveal_runtime_image,
    set_strong_gate_evidence, strong_gate_evidence, strong_gate_evidence_registered,
    strong_gate_required, wipe_live_key_material, ATTESTATION_CLOUD_PROJECT_SLOT,
    ATTESTATION_ENABLED_SLOT, ATTESTATION_STRONG_GATE_SLOT, CACHED_VERDICT_ENABLED_SLOT,
    CACHED_VERDICT_KEY_PIN_SLOTS, CACHED_VERDICT_MAX_TTL_SLOT, MAX_LINEAGE_CERTIFICATES,
    MAX_PACKED_DEX_BYTES, NATIVE_CONSTANT_SLOTS, PACKED_DEX_V2_HEADER_LEN,
    PACKED_DEX_V2_HEADER_LEN_WB, PACKED_DEX_V2_MAGIC, PACKED_DEX_V2_NONCE_LEN,
    PACKED_DEX_V2_SALT_LEN, PACKED_DEX_V2_TAG_LEN, PACKED_DEX_V2_VERSION,
    PACKED_DEX_V2_WRAPPED_KEY_LEN,
};
pub use error::{NativeError, Result, OPAQUE_RUNTIME_ERROR};
pub use generated::{GeneratedNativeData, GENERATED_NATIVE_DATA_VERSION};
pub use hardening::{HardeningFeature, HardeningProfile, PRODUCTION_LINKER_ARGS};
pub use integrity::{NativeDigest, NativeIntegrityCheck, NativeRegion};
pub use local_attestation::{
    verify_local_key_attestation, verify_local_key_attestation_with, MAX_LOCAL_KEY_CHAIN_BYTES,
    MAX_LOCAL_KEY_CHALLENGE_BYTES,
};
pub use memory_guard::{
    decide_capture, execute_capture, grave_signal, heartbeat_degraded, parse_executable_regions,
    region_digest, terminate_process, watchdog_collection_failed, watchdog_tick, CaptureAction,
    CodeRegion, Heartbeat, MemoryEvidence, MemoryModuleConfig, MemorySignalEvidence,
    MemoryTickOutcome, RegionBaseline, RegionCheck, REGION_DEFAULT_INTERVAL,
    REGION_MAX_INTERVAL_SECONDS, REGION_MIN_INTERVAL_SECONDS, WATCHDOG_DEFAULT_INTERVAL,
    WATCHDOG_MAX_INTERVAL_SECONDS, WATCHDOG_MIN_INTERVAL_SECONDS,
};
pub use native_load::{
    load_verified_libraries, open_native_container_for_preload,
    open_native_container_with_schedule, parse_native_directory, verify_plaintext_digest,
    NativeContainerDirectory, NativeDirectoryEntry, VerifiedNativeLibrary,
};
#[cfg(feature = "android-runtime")]
pub use play_integrity::{
    install_play_integrity_provider, play_integrity_error_code, play_integrity_provider,
    PlayIntegrityProvider,
};
pub use r6::{
    r6_response, reverify, startup_evidence, R6Check, R6Evidence, R6Throttle,
    R6_REVERIFY_MIN_INTERVAL,
};
pub use runtime::{NativeRuntimeDescriptor, NATIVE_RUNTIME_API_VERSION};
pub use runtime_guard::RuntimeApkGuard;
pub use runtime_image::RuntimeVmEvidence;
pub use runtime_image::{
    RuntimeEntry, RuntimeEntryKind, RuntimeError, RuntimeImage, RUNTIME_IMAGE_SCHEMA_SEALED,
};
#[cfg(feature = "android-runtime")]
pub use runtime_jni::{export_revealed_image, import_revealed_image};
pub use symbols::{
    registered_jni_methods, ExportPolicy, RegisteredJniMethod, BRIDGE_JNI_METHODS,
    NATIVE_SHIELD_JNI_CLASS, RUNTIME_JNI_METHODS,
};
