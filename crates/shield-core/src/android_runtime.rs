//! Functional Android runtime staging for explicitly eligible static methods.
//! The complete protection graph remains fail-closed; this is not a production release.

pub use crate::runtime_smali::SmaliTools;
#[path = "runtime_assets.rs"]
mod assets;
#[path = "runtime_constants.rs"]
mod constants;
#[path = "runtime_diversity.rs"]
mod diversity;
pub use diversity::{
    resolve_diversity_seed, DiversitySeedEvidence, DiversitySeedSource, RuntimeDiversityEvidence,
};
#[path = "android_guard.rs"]
mod guard;
use crate::{
    android_binary_xml::{
        resolve_xml_class_name, runtime_manifest_component_factory, runtime_manifest_contract,
        runtime_manifest_launcher_activities, set_app_component_factory_named,
        set_application_name_named,
    },
    dex_selection::DexSelectorPolicy,
    input_snapshot::InputSnapshot,
    native_container::{
        effective_soname, elf_dynamic_info, is_native_container_asset, native_container_asset_name,
        native_load_order, pack_native_container, parse_native_container_skeleton,
        suggest_classification, validate_selection_against, NativeLibraryNode,
        NativeLibrarySealInput, NativeLibrarySelection,
    },
    packer::{
        pack_dex, packed_asset_file_name, rename_stub_smali, unpack_dex, PackedDexDelivery,
        PackingSchedule, CORE_COMPONENT_FACTORY_BINARY_NAME, CORE_COMPONENT_FACTORY_CLASS,
    },
    runtime_smali::{self, refuse, HELPER},
    ProductionBuildContext, Result, MAX_DEX_BYTES, MAX_TOTAL_DEX_BYTES,
};
pub use guard::GuardKeySource;
use nexora_shield_crypto::{
    derive_asset_name_key, hex_lower, sha256, stub_class_names, BuildIdentity, StubClassNames,
};
use nexora_shield_dex::{
    canonical_dex_index, canonical_dex_name, DexInput, MultiDexSet, ReferenceKind, Selection,
    Selector, SelectorKind,
};
use nexora_shield_integrity::apk_guard_path;
use nexora_shield_native::{RuntimeEntryKind, RuntimeImage};
use nexora_shield_package::{
    is_legacy_signature_entry, read_decoded_entry, read_zip_directory,
    rewrite_with_additions_and_deletions, sha256_file, verify_apk_structure,
    verify_preserved_entry_payload,
};
use nexora_shield_vm::{
    DexLowerer, EligibilityAnalyzer, EligibilityPolicy, EligibilityReason, OpcodeAllocation,
    OpcodeStream, PerformanceEstimator,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

/// Discreet file name of the runtime library inside the APK.
/// This must stay identical to `DISCREET_LIBRARY_FILE_NAME` in
/// `integrated_native.rs` (the integrated lane's own copy): the helper
/// smali loads `nexora_runtime`, and the final verifier matches this
/// exact file name per ABI.
pub(crate) const RUNTIME_LIBRARY_FILE_NAME: &str = "libnexora_runtime.so";

/// Android ABIs the protector can ship a native runtime for.
///
/// ABI POLICY (round 5, narrowed to present-ABIs-only): the
/// runtime library is built and injected ONLY for the ABIs
/// really present in the input APK — a `lib/<abi>/` directory
/// carrying at least one `.so` (`executor_abis` /
/// `abis_in_names`) — fingerprint-verified against the frozen
/// runtime image. A bare `lib/<abi>/` directory entry or a
/// non-`.so` file under it is not an ABI presence and injects
/// nothing. Both lanes follow the same rule (executor and
/// integrated): no lane builds or ships a `.so` for an ABI the
/// app does not use, so a single-ABI app no longer grows three
/// dead runtime libraries (size, guard budget, build time).
/// An input with no native libraries at all gets exactly one
/// ABI, `AndroidAbi::DEFAULT_WHEN_NO_NATIVE` (arm64-v8a): the
/// guard still needs a native runtime to load, and arm64-v8a
/// is the ABI of effectively every current Android device —
/// the honest trade-off is that such an app, previously
/// installable everywhere, now only runs where arm64-v8a code
/// runs (no armeabi-v7a-only or `x86_64` emulator run); shipping
/// four runtimes "just in case" is what this policy removes.
/// A `lib/<abi>/*.so` for an ABI outside this set is REJECTED
/// with a specific reason — the protector never silently drops
/// an ABI the app ships. A host x86-64 `.so` is never a
/// substitute: the native build only runs the NDK cross
/// compilers for the ABIs being shipped, and fails closed when
/// they are unavailable (see `NativeToolchain`).
///
/// `AndroidAbi` is the single source of truth for the supported set:
/// the eligibility gate (`check_o1_eligibility`), the ABI inventory
/// (`abis_in_names`), the staging guard, the native-build verification
/// (`verify_native_build`) and the final guard all resolve ABI names
/// through `AndroidAbi::from_name` / `AndroidAbi::ALL`, never through
/// a second hard-coded list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AndroidAbi {
    Arm64,
    ArmV7,
    X86_64,
    X86,
}

impl AndroidAbi {
    /// All supported ABIs, in the deterministic build order.
    /// The supported set only — never the shipped set: what
    /// ships is the input APK's present ABIs (see the policy on
    /// `AndroidAbi`).
    pub const ALL: [Self; 4] = [Self::Arm64, Self::ArmV7, Self::X86_64, Self::X86];

    /// The single ABI injected when the input APK carries no
    /// native libraries at all (see the policy on `AndroidAbi`).
    pub const DEFAULT_WHEN_NO_NATIVE: Self = Self::Arm64;

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64-v8a",
            Self::ArmV7 => "armeabi-v7a",
            Self::X86_64 => "x86_64",
            Self::X86 => "x86",
        }
    }

    #[must_use]
    pub const fn target(self) -> &'static str {
        match self {
            Self::Arm64 => "aarch64-linux-android",
            Self::ArmV7 => "armv7-linux-androideabi",
            Self::X86_64 => "x86_64-linux-android",
            Self::X86 => "i686-linux-android",
        }
    }

    /// Prefix of the NDK LLVM wrapper for this ABI (`{prefix}24-clang`).
    /// It differs from the Rust target only for armeabi-v7a: the NDK
    /// names its wrapper `armv7a-linux-androideabi` (with the `a`),
    /// while the Rust target triple is `armv7-linux-androideabi`.
    #[must_use]
    pub const fn clang_prefix(self) -> &'static str {
        match self {
            Self::ArmV7 => "armv7a-linux-androideabi",
            other => other.target(),
        }
    }

    #[must_use]
    pub const fn linker_env(self) -> &'static str {
        match self {
            Self::Arm64 => "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER",
            Self::ArmV7 => "CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER",
            Self::X86_64 => "CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER",
            Self::X86 => "CARGO_TARGET_I686_LINUX_ANDROID_LINKER",
        }
    }

    /// ELF `e_machine` the packaged library must carry (checked by
    /// `verify_library`); a host-built `.so` for the wrong machine, or
    /// a `libc.so.6`-linked host library, is refused here, not shipped.
    #[must_use]
    pub const fn elf_machine(self) -> u16 {
        match self {
            Self::Arm64 => 183,
            Self::ArmV7 => 40,
            Self::X86_64 => 62,
            Self::X86 => 3,
        }
    }

    /// ELF `e_ident[EI_CLASS]` the packaged library must carry
    /// (checked by the foreign-library passthrough): 64-bit ABIs
    /// (`arm64-v8a`, `x86_64`) are ELFCLASS64, 32-bit ABIs
    /// (`armeabi-v7a`, `x86`) are ELFCLASS32. A library whose class
    /// disagrees with its ABI cannot load on that ABI and is refused,
    /// never shipped.
    #[must_use]
    pub const fn elf_class(self) -> u8 {
        match self {
            Self::Arm64 | Self::X86_64 => 2,
            Self::ArmV7 | Self::X86 => 1,
        }
    }

    /// APK entry of the packaged runtime library for this ABI.
    #[must_use]
    pub fn library_entry(self) -> String {
        format!("lib/{}/{}", self.name(), RUNTIME_LIBRARY_FILE_NAME)
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "arm64-v8a" => Some(Self::Arm64),
            "armeabi-v7a" => Some(Self::ArmV7),
            "x86_64" => Some(Self::X86_64),
            "x86" => Some(Self::X86),
            _ => None,
        }
    }
}

struct MethodBinding {
    dex: usize,
    owner: String,
    signature: String,
    slot: u32,
    arguments: usize,
    kind: RuntimeEntryKind,
}

pub struct AndroidRuntimePlan {
    context: ProductionBuildContext,
    snapshot: InputSnapshot,
    units: Vec<DexInput>,
    bindings: Vec<MethodBinding>,
    image: RuntimeImage,
    guard: Option<guard::GuardBuild>,
    assets: BTreeMap<String, Vec<u8>>,
    asset_calls: usize,
    diversity: Option<diversity::RuntimeDiversity>,
    /// Packed-DEX delivery (round 4, data-protection): when set, staging
    /// packs every transformed DEX unit into a `.dat` asset, deletes the
    /// original DEX entries, and assembles the stub + loader Smali into
    /// the single stub DEX (`classes.dex`). `None` is the unpacked lane
    /// (original DEX units stay, helper DEX is added as `classesN+1.dex`).
    packed: Option<PackedDexDelivery>,
    /// Encrypted packing (round 10 phase A): when set, staging packs
    /// with the v2 AEAD format under this schedule instead of the v1
    /// encoding, and the plan's binding evidence travels with it to
    /// rebuild/final-verify. `None` is the v1 lane (the integrated
    /// lane, which has no content schedule, and any executor run
    /// whose profile did not ask for encryption).
    packing: Option<PackingSchedule>,
    /// Encrypted foreign-library plan (round 11 Fase B, tarea 1):
    /// the per-library selection decisions, the per-ABI `DT_NEEDED`
    /// load order and the container contents staging must seal.
    /// `None` is the round-5 passthrough lane (the integrated lane,
    /// and any run whose plan never attached one): every foreign
    /// library ships byte-identical in `lib/<abi>/`. Attaching
    /// requires the encrypted packing schedule (the same schedule
    /// that seals the DEX units) whenever any library is selected
    /// for protection.
    native_encryption: Option<NativeEncryptionPlan>,
    /// Play Integrity install wiring (round 11 Fase D, §6.5):
    /// the resolved attestation-enabled flag and the Google Cloud
    /// project number bound as `Constant` entries in the image
    /// (see `with_attestation_for_executor`). `None` until the
    /// executor attaches it — every integrated-lane run attaches
    /// it (both slots are always written, even when attestation
    /// is off).
    attestation_wiring: Option<AttestationWiring>,
    /// Cached-verdict wiring (round 11 Fase D, tarea 4): the
    /// opt-in flag, the server public key pin and the TTL cap
    /// bound as `Constant` entries in the image (see
    /// `with_cached_verdict_for_executor`). `None` until the
    /// executor attaches it — every integrated-lane run attaches
    /// it (all six slots are always written, even when the
    /// feature is off, so the stub logic is uniform).
    cached_verdict_wiring: Option<CachedVerdictWiring>,
    /// Round 11 Fase 1: the resolved Fase 1 module selection
    /// attached to this plan (`AndroidRuntimePlan::with_modules`).
    /// Empty (no module selected, validation `local`) until the
    /// executor attaches a resolved profile's selection — the
    /// packer records exactly this in `guard.v1`
    /// (`applied_modules` + `validation_mode`). Selecting a
    /// module here records it; it does not implement it (the
    /// behaviour groups own that, reading the same selection).
    modules: crate::ResolvedModuleSelection,
    /// Round 11 Fase 1, Grupo 1: what the build actually applied,
    /// per module (see `crate::ModuleApplication`). Empty until
    /// the orchestrator attaches the derivation — the packer
    /// records exactly `module_application.applied` in `guard.v1`,
    /// never the raw selection: a selected-but-unimplemented
    /// module is recorded as not applied, never as applied. A
    /// lane that never attaches a derivation records no applied
    /// modules at all (honest default: nothing was verified as
    /// applied there).
    module_application: crate::ModuleApplication,
    /// Grupo 4 (O4): per-asset encryption outcome recorded
    /// when the executor ran (or refused) asset encryption on
    /// this plan. Default empty: O4 not selected, or a lane
    /// that never ran it.
    o4_outcome: crate::O4Outcome,
    /// Grupo 5 (V1): per-function virtualization outcome
    /// recorded when the executor planned the runtime
    /// selection (marked mode vs the legacy auto-eligible
    /// VM path). Default empty: a lane that never planned
    /// a V1 selection.
    v1_outcome: crate::V1Outcome,
}

/// Cached-verdict wiring attached to a runtime plan (round 11
/// Fase D, tarea 4): what the stub and the native verifier read
/// from the image to decide whether a cached signed server
/// verdict counts as STRONG evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachedVerdictWiring {
    /// Whether the protector user enabled the cached verdict
    /// (opt-in — off by default, never on unless chosen).
    pub enabled: bool,
    /// SHA-256 pin of the server public key's SPKI DER. All
    /// zeros when the feature is off (or when no key was
    /// supplied — enabling the feature without a pin fails the
    /// run closed in the executor, so a bound image never
    /// carries an enabled flag with a zero pin).
    pub server_key_pin: [u8; 32],
    /// Maximum verdict lifetime in seconds (`0` = the 24 h
    /// default). The native verifier rejects any verdict whose
    /// `expires_at - issued_at` exceeds this cap.
    pub max_ttl_seconds: i64,
}

/// Play Integrity install wiring attached to a runtime plan
/// (round 11 Fase D, §6.5): what the stub reads from the image
/// to decide whether to call `nInstallPlayIntegrity` and with
/// which Cloud project number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestationWiring {
    /// Whether the resolved profile enables attestation.
    pub enabled: bool,
    /// Google Cloud project number (`0` = none: a
    /// Play-distributed app needs no number).
    pub cloud_project_number: u64,
    /// Whether this build requires verified `MEETS_STRONG_INTEGRITY`
    /// evidence before the decryptor opens sealed content (round 11
    /// Fase D, tarea 2): the STRONG gate. Resolved from the profile
    /// (`requires_strong_attestation`); the runtime image carries
    /// it as Constant slot 4102.
    pub strong_gate: bool,
}
impl fmt::Debug for AndroidRuntimePlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AndroidRuntimePlan")
            .field("methods", &self.bindings.len())
            .field("image", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RuntimeStageEvidence {
    pub input_sha256: String,
    pub output_sha256: String,
    pub runtime_fingerprint: String,
    pub protected_strings: usize,
    pub protected_constants: usize,
    pub protected_resources: usize,
    pub asset_calls: usize,
    pub virtualized_methods: usize,
    pub dex_units: usize,
    /// DEX units preserved as packed `.dat` assets instead of DEX
    /// entries (0 on the unpacked lane). `dex_units` counts the DEX
    /// files actually in the staged APK; `packed_dex_units` counts the
    /// input units that survive only as assets.
    pub packed_dex_units: usize,
    /// Classes that shipped UNPACKED in the stub DEX because the
    /// system must instantiate them with the base loader on API
    /// 24–27 (round 11 Paso 0, mechanism D): the launcher
    /// activities plus their transitive app-class closure, as binary
    /// names, sorted. Empty on API 28+ (the component factory
    /// covers instantiation there) and on the unpacked lane. A
    /// non-empty list is an honest record that those classes' code
    /// is not protected on 24–27 — the closure is required, not
    /// optional: a base-DEX class cannot resolve a packed class,
    /// so exempting only the Activity itself would still crash its
    /// `onCreate` at the first packed reference.
    pub launcher_exempt_classes: Vec<String>,
    /// Whether the stub component factory is wired
    /// (`android:appComponentFactory` names it): true whenever the
    /// APK packs its DEX (round 11 Paso 0, mechanism A). The
    /// factory is declared on every packed APK, whatever the
    /// minSdk: platforms before API 28 ignore an attribute whose
    /// resource id they do not know, and the same APK uses the
    /// factory when it runs on API 28+.
    pub component_factory: bool,
    /// The verified identity delegate factory the stub factory
    /// replaced (round 11 Fase F task 6), as a binary name — set
    /// only when the input manifest declared
    /// `androidx.core.app.CoreComponentFactory` AND the DEX proof
    /// (`verify_identity_delegate_factory`) showed the shipped
    /// class overrides nothing, so the stub's `super` fallback is
    /// behaviourally identical to delegating to it. `None` when the
    /// input declared no factory (the stub is simply appended) and
    /// on the unpacked lane.
    pub component_factory_delegate: Option<String>,
    pub native_sha256: BTreeMap<String, String>,
    /// Third-party native libraries passed through byte-identical
    /// (round 5, analyst 3): every `lib/<abi>/*.so` entry of the input
    /// that is not the Shield runtime library, with its entry name,
    /// ABI, SHA-256 digest, size and ELF class/machine. The integrity
    /// guard binds each of these digests (see `add_guard`), and
    /// `final_verify` recomputes this inventory from the finished APK,
    /// so the evidence can never disagree with the shipped APK. Empty
    /// when the input carries no foreign libraries. Round 11 Fase B:
    /// a selected (protected) library is recorded here with its
    /// ciphertext digest and container asset instead of a `lib/`
    /// entry — it does not ship in `lib/<abi>/` at all (see
    /// `native_containers`); an unselected one keeps the round-5
    /// passthrough record, byte-identical in `lib/<abi>/`.
    pub foreign_libraries: Vec<ForeignNativeLibrary>,
    /// Per-ABI encrypted native containers staged into the APK
    /// (round 11 Fase B, tarea 1): the container asset, its ABI and
    /// its entries in `DT_NEEDED` load order. Empty on the passthrough
    /// lane. Runtime decryption/loading of these containers is
    /// Fase B task 4 (B2) — staging only seals them.
    pub native_containers: Vec<NativeContainerEvidence>,
    pub diversity: Option<RuntimeDiversityEvidence>,
}

/// Evidence record of one staged per-ABI native container
/// (round 11 Fase B, tarea 1).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct NativeContainerEvidence {
    /// Container asset path, e.g.
    /// `assets/nexora-shield/native/native-arm64-v8a.dat`.
    pub asset: String,
    /// ABI directory name.
    pub abi: String,
    /// Entries in `DT_NEEDED` load order (dependencies first).
    pub entries: Vec<String>,
}

impl ProductionBuildContext {
    /// Plan real call-site replacements and build a bound runtime image.
    ///
    /// Option B: there is no client root key. The runtime image carries
    /// plaintext data and VM programs with SHA-256 integrity only.
    /// # Errors
    /// Requires explicit method-only selectors; every selected method must be eligible.
    pub fn prepare_android_runtime(&self, identity: BuildIdentity) -> Result<AndroidRuntimePlan> {
        self.prepare_runtime(identity, None, None)
    }

    /// Freeze private diversity allocation before deriving data/runtime artifacts.
    /// # Errors
    /// Preserves all runtime eligibility, frozen selector and input validation requirements.
    pub fn prepare_android_runtime_with_diversity(
        &self,
        identity: BuildIdentity,
        seed: &nexora_shield_diversity::PrivateBuildSeed,
        mode: nexora_shield_diversity::DiversityMode,
    ) -> Result<AndroidRuntimePlan> {
        let diversity =
            diversity::RuntimeDiversity::derive(seed, &identity, self.input_sha256(), mode)?;
        self.prepare_runtime(identity, Some(diversity), None)
    }

    pub(crate) fn prepare_runtime_resolved(
        &self,
        identity: BuildIdentity,
        seed: &nexora_shield_diversity::PrivateBuildSeed,
        mode: nexora_shield_diversity::DiversityMode,
        selected: &[nexora_shield_dex::Selection],
    ) -> Result<AndroidRuntimePlan> {
        let diversity =
            diversity::RuntimeDiversity::derive(seed, &identity, self.input_sha256(), mode)?;
        self.prepare_runtime(identity, Some(diversity), Some(selected))
    }

    /// Ordinary-executor entry point: generalises `prepare_runtime_resolved`
    /// to the lane without an `.nshield-private` config.
    ///
    /// The diversity seed arrives as a `DiversitySeedSource` (see
    /// `resolve_diversity_seed` for the decision): explicit, ephemeral, or
    /// absent. `diversity_required` is the frozen policy's requirement for
    /// the Diversity stage — Required + absent fails closed; `WhenSelected` +
    /// absent skips Diversity and the skip is recorded in the plan's seed
    /// evidence. The selection is the frozen resolved selection (one entry
    /// per DEX unit), never re-derived from CLI args at execution time.
    ///
    /// Before any image is built, every selected method is classified
    /// against a scratch image (`assess_runtime_selection`): methods the
    /// runtime does not cover are refused with their owner, signature and
    /// the specific reason — never silently degraded to a subset.
    /// # Errors
    /// Rejects a required-but-absent seed, OS-entropy failure, an
    /// unresolved selection, and every unsupported method, field, or
    /// resource selection.
    pub fn prepare_runtime_for_executor(
        &self,
        identity: BuildIdentity,
        seed_source: diversity::DiversitySeedSource,
        diversity_required: bool,
        selected: &[nexora_shield_dex::Selection],
    ) -> Result<AndroidRuntimePlan> {
        let resolved = diversity::resolve_diversity_seed(seed_source, diversity_required)?;
        let diversity = match resolved {
            Some(resolved) => Some(diversity::RuntimeDiversity::derive_with_source(
                &resolved.seed,
                &identity,
                self.input_sha256(),
                resolved.mode,
                resolved.origin,
            )?),
            None => None,
        };
        self.assess_runtime_selection(selected)?;
        self.prepare_runtime(identity, diversity, Some(selected))
    }

    /// Classify every selected runtime method without mutating the plan.
    ///
    /// Runs `protect_binding` against a scratch image (distinct slots, as
    /// the real run uses) so a refusal names the exact method
    /// (`owner#signature`) and the exact reason. This is the executor's
    /// eligibility gate: the runtime covers literal-only `String()`
    /// getters, literal constant getters, and pure-integer methods
    /// (`allow_calls/fields/exceptions=false`); arbitrary methods, fields
    /// and resource selections are refused here, before any image, native
    /// build, or staging work starts.
    fn assess_runtime_selection(&self, selected: &[nexora_shield_dex::Selection]) -> Result<()> {
        self.verify_input_unchanged()?;
        let snapshot = InputSnapshot::capture(self.input(), self.input_sha256())?;
        let path = snapshot.path();
        let directory = read_zip_directory(&path)?;
        let set = read_runtime_dex(&path, &directory)?;
        if selected.len() != set.units.len() {
            return Err(refuse("resolved runtime DEX inventory mismatch"));
        }
        // Scratch image for classification only: never shipped, never
        // persisted. Slots are the binding ordinals, as in the real run:
        // ONE running ordinal across all DEX units, exactly like
        // `prepare_runtime` (`bindings.len()`) — a per-unit ordinal
        // would feed two different methods into the same slot of the
        // shared image and refuse the second one as a duplicate.
        let identity = BuildIdentity::new("dev.nexora.shield.executor-assessment", "assessment")
            .map_err(|_| refuse("invalid runtime assessment identity"))?;
        let mut image =
            RuntimeImage::new(identity).map_err(|_| refuse("invalid runtime assessment image"))?;
        let mut ordinal = 0_usize;
        for (unit, selection) in set.units.iter().zip(selected) {
            if !selection.classes.is_empty() || !selection.fields.is_empty() {
                return Err(refuse("runtime selection must contain methods only"));
            }
            for index in &selection.methods {
                let slot =
                    u32::try_from(ordinal).map_err(|_| refuse("too many runtime methods"))?;
                ordinal += 1;
                let (owner, signature, _) = binding_identity(&unit.dex, *index)?;
                protect_binding(&unit.dex, *index, slot, &mut image, None).map_err(
                    |error| match error {
                        crate::CoreError::InvalidRequest(message) => refuse(&format!(
                            "runtime method {owner}#{signature} is not covered by the executor runtime: {message}"
                        )),
                        other => other,
                    },
                )?;
            }
        }
        Ok(())
    }

    // Round 10 phase A: the packing field pushed this function one
    // line past the 100-line lint; the function is one coherent
    // preparation flow (the same reason `promote_runtime_stages`
    // carries this allow), so the allow stays local to it.
    #[allow(clippy::too_many_lines)]
    fn prepare_runtime(
        &self,
        mut identity: BuildIdentity,
        mut diversity: Option<diversity::RuntimeDiversity>,
        resolved: Option<&[nexora_shield_dex::Selection]>,
    ) -> Result<AndroidRuntimePlan> {
        if self.selectors().includes().is_empty() {
            return Err(refuse("Android runtime requires explicit method selection"));
        }
        self.verify_input_unchanged()?;
        let snapshot = InputSnapshot::capture(self.input(), self.input_sha256())?;
        let path = snapshot.path();
        let directory = read_zip_directory(&path)?;
        let manifest = directory
            .entries
            .iter()
            .find(|entry| entry.name == "AndroidManifest.xml")
            .ok_or_else(|| refuse("missing Android manifest"))?;
        let bytes = read_decoded_entry(&path, manifest, 16 * 1024 * 1024)?;
        let (application_id, _) = crate::android_binary_xml::runtime_manifest_contract(&bytes)?;
        if application_id != identity.application_id {
            return Err(refuse(
                "runtime identity differs from the compiled Android package",
            ));
        }
        let set = read_runtime_dex(&path, &directory)?;
        // Freeze canonical ordering, independent of ZIP central-directory order.
        let units = set
            .units
            .iter()
            .map(|u| DexInput {
                name: u.name.clone(),
                bytes: u.dex.bytes.clone(),
            })
            .collect();
        let selection = if let Some(selected) = resolved {
            if selected.len() != set.units.len() {
                return Err(refuse("resolved runtime DEX inventory mismatch"));
            }
            for (unit, selection) in set.units.iter().zip(selected) {
                selection
                    .validate(&unit.dex)
                    .map_err(|_| refuse("resolved runtime index is not defined"))?;
            }
            selected.to_vec()
        } else {
            crate::dex_preflight::resolve_effective_selection(&set, self.selectors())?
        };
        identity.build_id = format!("{}:{}", identity.build_id, self.input_sha256());
        if let Some(diversity) = &diversity {
            diversity.bind_identity(&mut identity);
        }
        let mut image =
            RuntimeImage::new(identity).map_err(|_| refuse("invalid runtime build identity"))?;
        if let Some(diversity) = &diversity {
            diversity.bind_native_constants(&mut image)?;
        }
        let mut bindings = Vec::new();
        for (dex_index, (unit, selected)) in set.units.iter().zip(selection).enumerate() {
            if !selected.classes.is_empty() || !selected.fields.is_empty() {
                return Err(refuse("runtime selection must contain methods only"));
            }
            if unit
                .dex
                .types
                .iter()
                .any(|t| unit.dex.string(t.descriptor_idx) == Some(HELPER))
            {
                return Err(refuse("runtime helper namespace already referenced"));
            }
            for index in selected.methods {
                let ordinal = u32::try_from(bindings.len())
                    .map_err(|_| refuse("too many runtime methods"))?;
                if ordinal >= 256 {
                    return Err(refuse("runtime method selection exceeds 256 methods"));
                }
                let slot = diversity
                    .as_ref()
                    .map_or(Ok(ordinal), |d| d.slot(ordinal, false))?;
                let (owner, signature, arguments) = binding_identity(&unit.dex, index)?;
                let kind = protect_binding(&unit.dex, index, slot, &mut image, diversity.as_mut())?;
                bindings.push(MethodBinding {
                    dex: dex_index,
                    owner,
                    signature,
                    slot,
                    arguments,
                    kind,
                });
            }
        }
        image
            .validate()
            .map_err(|_| refuse("empty or invalid runtime image"))?;
        self.verify_input_unchanged()?;
        Ok(AndroidRuntimePlan {
            context: self.clone(),
            snapshot,
            units,
            bindings,
            image,
            guard: None,
            assets: BTreeMap::new(),
            asset_calls: 0,
            diversity,
            packed: None,
            packing: None,
            native_encryption: None,
            attestation_wiring: None,
            cached_verdict_wiring: None,
            modules: crate::ResolvedModuleSelection::default(),
            module_application: crate::ModuleApplication::default(),
            o4_outcome: crate::O4Outcome::default(),
            v1_outcome: crate::V1Outcome::default(),
        })
    }
}

impl AndroidRuntimePlan {
    #[must_use]
    pub fn diversity_evidence(&self) -> Option<RuntimeDiversityEvidence> {
        self.diversity
            .as_ref()
            .map(diversity::RuntimeDiversity::evidence)
    }

    /// Whether this plan was prepared with diversity (the runtime
    /// image carries the diversified native-constant words the
    /// content derivation reads). Round 10 phase A: the derivation
    /// constants come from the image when this is true, from the
    /// identity fallback otherwise.
    #[must_use]
    pub fn diversity_enabled(&self) -> bool {
        self.diversity.is_some()
    }

    /// Evidence-visible record of how this plan's diversity seed was
    /// obtained (`explicit` / `ephemeral` / `skipped`). Never contains
    /// seed bytes — only the source label, the reproducibility flag, and
    /// the commitment fingerprint.
    #[must_use]
    pub fn diversity_seed_evidence(&self) -> DiversitySeedEvidence {
        self.diversity.as_ref().map_or_else(
            DiversitySeedEvidence::skipped,
            diversity::RuntimeDiversity::seed_evidence,
        )
    }

    /// ABIs the protector must ship a native runtime for, from
    /// the input APK's own `lib/<abi>/*.so` inventory — only the
    /// ABIs really present, or exactly
    /// `AndroidAbi::DEFAULT_WHEN_NO_NATIVE` when the input
    /// carries no native libraries (see `AndroidAbi`). Both
    /// lanes resolve through here, so build, staging and final
    /// verification can never disagree on the shipped set. Any
    /// `.so` ABI outside `{arm64-v8a, armeabi-v7a, x86_64, x86}`
    /// is rejected with a specific reason.
    /// # Errors
    /// Rejects an input ABI without a matching runtime.
    pub fn executor_abis(&self) -> Result<BTreeSet<AndroidAbi>> {
        let directory = read_zip_directory(&self.snapshot.path())?;
        resolve_input_abis(directory.entries.iter().map(|entry| entry.name.as_str()))
    }

    /// Pre-check every hook injection site before staging starts.
    ///
    /// Hooks the executor injects for an arbitrary app (via
    /// `stage_for_executor`):
    /// * the `NativeShield` helper smali (always) + one helper DEX;
    /// * the `NexoraProvider` smali + a `<provider>` in the manifest +
    ///   the signed integrity-guard entry (only when a guard is bound);
    /// * the `ResourceInputStream` smali (only when assets are protected);
    /// * one native `.so` per ABI from `executor_abis`.
    ///
    /// Refused here, with a specific reason, before any work:
    /// an input that already contains the guard entry, a runtime
    /// library under a built ABI, or the helper DEX name. Manifest
    /// collisions (existing provider class/authority, missing or
    /// ambiguous `<application>`, `<instrumentation>`) are refused by
    /// `inject_guard_provider` at stage time with its own messages.
    /// # Errors
    /// Rejects a colliding hook site.
    pub fn validate_executor_hook_sites(&self, abis: &BTreeSet<AndroidAbi>) -> Result<()> {
        let directory = read_zip_directory(&self.snapshot.path())?;
        let names: BTreeSet<&str> = directory
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        // Packed lane: the stub DEX replaces `classes.dex` by design (the
        // original survives only as a `.dat` asset), so its name existing
        // in the input is the plan, not a collision — skip that one check.
        // Unpacked lane: the helper DEX is `classesN+1.dex` and must not
        // already exist.
        let helper_dex = if self.packed.is_some() {
            None
        } else {
            Some(canonical_dex_name(
                u32::try_from(self.units.len() + 1).map_err(|_| refuse("too many DEX units"))?,
            ))
        };
        validate_hook_site_names(&names, self.guard.is_some(), abis, helper_dex.as_deref())
    }

    /// Executor staging: `stage_in_transaction` plus the
    /// hook-site pre-check. All other guarantees are the
    /// same: verified smali round-trip, exact-payload rebuild, staged
    /// APK re-verification, and removal of the destination on failure.
    /// # Errors
    /// Rejects unknown input ABIs, colliding hook sites, incompatible
    /// libraries, tool failures and any unplanned change.
    pub fn stage_for_executor(
        &self,
        destination: &Path,
        tools: &SmaliTools,
        native_directory: &Path,
    ) -> Result<RuntimeStageEvidence> {
        let abis = self.executor_abis()?;
        self.validate_executor_hook_sites(&abis)?;
        self.stage_inner(destination, tools, native_directory, &abis)
    }

    /// Executor asset protection: validates every resource path first —
    /// a resource without a path is refused with a specific reason, never
    /// silently skipped — then delegates to `with_protected_assets`.
    /// # Errors
    /// Rejects an empty, duplicate, reserved, or non-`assets/` path.
    pub fn with_protected_assets_for_executor(mut self, paths: &[String]) -> Result<Self> {
        validate_executor_asset_paths(paths)?;
        self = self.with_protected_assets(paths)?;
        Ok(self)
    }

    /// The zip-entry paths this plan selected for encryption (the
    /// keys of the protected-asset map, in canonical order).
    ///
    /// Phase F task 4 fix (Phase O run 47987786468): these are
    /// exactly the paths the production asset renamer must exclude
    /// from renaming, because encryption looks each asset up by its
    /// original path. The integrated lane feeds its config's asset
    /// list into the staging config directly (it knows the selection
    /// before staging); the executor lane builds its runtime plan
    /// only AFTER the DEX transform, so this accessor is the
    /// queryable source of the same set for any lane that selects
    /// assets before staging. Today the executor lane selects none
    /// (`protect_data_and_runtime` never calls
    /// `with_protected_assets_for_executor`), so the propagated set
    /// is empty there.
    #[must_use]
    pub fn protected_asset_paths(&self) -> Vec<String> {
        self.assets.keys().cloned().collect()
    }

    /// Grupo 4 (O4): the per-asset encryption outcome this
    /// plan recorded (encrypted paths, skipped paths with
    /// exact reasons). The orchestrator folds it into the
    /// module-application derivation and the evidence.
    #[must_use]
    pub const fn o4_outcome(&self) -> &crate::O4Outcome {
        &self.o4_outcome
    }

    /// Grupo 4 (O4): record an outcome without encrypting
    /// anything (the executor's no-content-schedule path:
    /// O4 selected but data-protection off, so there is no
    /// key family to seal with — recorded, never faked).
    #[must_use]
    pub fn with_o4_outcome(mut self, outcome: crate::O4Outcome) -> Self {
        self.o4_outcome = outcome;
        self
    }

    /// Grupo 5 (V1): the per-function virtualization
    /// outcome this plan recorded. The orchestrator folds
    /// it into the module-application derivation and the
    /// evidence.
    #[must_use]
    pub const fn v1_outcome(&self) -> &crate::V1Outcome {
        &self.v1_outcome
    }

    /// Grupo 5 (V1): attach the virtualization outcome the
    /// runtime-selection planner produced for this build.
    #[must_use]
    pub fn with_v1_outcome(mut self, outcome: crate::V1Outcome) -> Self {
        self.v1_outcome = outcome;
        self
    }

    /// Attach a packed-DEX delivery to the plan (round 4, data-protection).
    ///
    /// The delivery comes from `AndroidRuntimePlan::pack_transformed_dex`
    /// (see `runtime_assets.rs`): it proves the transformed units pack
    /// cleanly and carries the stub + loader Smali and the asset names.
    /// Staging packs the **call-site-rewritten** units, not the
    /// delivery's packed bytes — the delivery is validated here, then
    /// the rewritten bytes are packed inside `stage_inner`, so the
    /// shipped `.dat` assets always carry the runtime bindings.
    ///
    /// The packed loader is chosen at runtime from the manifest
    /// minSdk (round 10 phase E): `InMemoryDexClassLoader` on API
    /// 26+, the on-disk loader on API 24–25 under Standard/Custom,
    /// and no loader below 24 or for Hardened/Maximum on 24–25 — so
    /// a manifest that cannot load refuses packing with a specific
    /// reason instead of shipping an APK that cannot start on its
    /// own minSdk. The decision is the same `packed_dex_loader_for`
    /// the executor gate consults, so the plan and the run can never
    /// disagree. Packing attaches before guard binding: the stub
    /// manifest rewrite happens in staging, before the guard entry
    /// is computed over the final payloads.
    ///
    /// # Errors
    /// Rejects an empty delivery, a delivery whose units do not match
    /// this plan's units, a manifest the packed loader cannot serve
    /// (below API 24, or API 24–25 under Hardened/Maximum), and
    /// attaching after the guard is bound.
    pub fn with_packed_dex_for_executor(mut self, delivery: PackedDexDelivery) -> Result<Self> {
        if self.guard.is_some() {
            return Err(refuse(
                "packed DEX delivery must attach before the integrity guard is bound",
            ));
        }
        if self.packed.is_some() {
            return Err(refuse("packed DEX delivery is already attached"));
        }
        if delivery.assets.is_empty() {
            return Err(refuse(
                "data-protection requires at least one transformed DEX unit to pack",
            ));
        }
        let unit_names: BTreeSet<&str> = self.units.iter().map(|unit| unit.name.as_str()).collect();
        let delivery_names: BTreeSet<&str> = delivery
            .assets
            .iter()
            .map(|asset| asset.dex_name.as_str())
            .collect();
        if unit_names != delivery_names {
            return Err(refuse(
                "packed DEX delivery units do not match the runtime plan units",
            ));
        }
        let manifest = {
            let directory = read_zip_directory(&self.snapshot.path())?;
            let entry = directory
                .entries
                .iter()
                .find(|entry| entry.name == "AndroidManifest.xml")
                .ok_or_else(|| refuse("missing Android manifest"))?;
            read_decoded_entry(&self.snapshot.path(), entry, 16 * 1024 * 1024)?
        };
        let (_, min_sdk) = runtime_manifest_contract(&manifest)?;
        // Round 10 phase E: loader-aware gate — the same decision
        // the executor eligibility gate makes (see
        // `packed_dex_loader_for`): minSdk 24+ with the on-disk
        // loader for 24–25 under Standard/Custom, in-memory only
        // for Hardened/Maximum. A manifest that cannot load refuses
        // here, before the guard is bound, with the exact reason.
        crate::packer::packed_dex_loader_for(self.policy().profile, min_sdk)
            .map_err(|reason| refuse(&reason))?;
        self.packed = Some(delivery);
        Ok(self)
    }

    /// Attach an encrypted-packing schedule to the plan (round 10
    /// phase A). Requires a packed delivery already attached: a
    /// schedule without `.dat` assets to seal is a no-op, and no-ops
    /// fail closed. Staging then packs v2 under this schedule;
    /// `rebuild_align_sign` copies it onto the `RebuildOutcome` so
    /// rebuild/final-verify can open the sealed units and record the
    /// binding evidence.
    /// # Errors
    /// Rejects attaching without a packed delivery, and attaching
    /// twice.
    pub fn with_content_packing_for_executor(mut self, packing: PackingSchedule) -> Result<Self> {
        if self.packed.is_none() {
            return Err(refuse(
                "encrypted packing requires a packed DEX delivery first",
            ));
        }
        if self.packing.is_some() {
            return Err(refuse("encrypted packing is already attached"));
        }
        // Round 10 phase C — seal the runtime image under the same
        // schedule that seals the DEX units: the image entries are
        // sealed here, at attach time, so everything downstream of
        // the plan (guard binding, native build, final verify) sees
        // the sealed image and the fingerprint binds it. Sealing
        // happens before `bind_integrity_and_rasp` by construction:
        // the plan this returns is the one the orchestrator binds.
        // A plan with no String/IntVm entries seals nothing and
        // stays schema 2; a sealing failure fails the run closed
        // with the exact reason instead of shipping a half-sealed
        // image.
        let mut packing = packing;
        packing.sealed_image_entries = self
            .image
            .seal_entries(&packing.schedule)
            .map_err(|error| refuse(&format!("runtime image sealing failed: {error}")))?;
        self.packing = Some(packing);
        Ok(self)
    }

    /// The encrypted-packing schedule, when the plan packs v2.
    #[must_use]
    pub fn packing_schedule(&self) -> Option<&PackingSchedule> {
        self.packing.as_ref()
    }

    /// Attach an encrypted-native-library plan to the plan
    /// (round 11 Fase B, tarea 1). Staging then seals every
    /// selected library into its per-ABI native container under
    /// the run's content schedule, deletes the selected `lib/`
    /// entries, and records the ciphertext digests in the staged
    /// evidence. Unselected libraries keep the round-5 passthrough.
    ///
    /// Attach order mirrors the packed lane: after the packed
    /// delivery and the content-packing schedule, before the
    /// integrity guard is bound (the guard manifest must cover the
    /// containers and must not list the deleted `lib/` entries).
    ///
    /// # Errors
    /// Rejects attaching after the guard is bound, attaching
    /// twice, a plan whose decisions do not exactly cover the
    /// plan snapshot's foreign inventory, and a plan that protects
    /// any library without an encrypted packing schedule attached
    /// (there would be no key to seal under — fail closed instead
    /// of silently shipping plaintext).
    pub fn with_native_encryption_for_executor(
        mut self,
        plan: NativeEncryptionPlan,
    ) -> Result<Self> {
        if self.guard.is_some() {
            return Err(refuse(
                "native library encryption plan must attach before the integrity guard is bound",
            ));
        }
        if self.native_encryption.is_some() {
            return Err(refuse("native library encryption plan is already attached"));
        }
        if plan.protected_count() > 0 && self.packing.is_none() {
            return Err(refuse(
                "native library encryption requires an encrypted packing schedule (attach the content packing first)",
            ));
        }
        let snapshot_path = self.snapshot.path();
        let inventory = foreign_native_libraries(&snapshot_path)?;
        let planned: BTreeSet<(&str, &str)> = plan
            .decisions
            .iter()
            .map(|decision| (decision.entry.as_str(), decision.abi.as_str()))
            .collect();
        let actual: BTreeSet<(&str, &str)> = inventory
            .iter()
            .map(|record| (record.entry.as_str(), record.abi.as_str()))
            .collect();
        if planned != actual {
            return Err(refuse(
                "native library encryption plan decisions do not match the plan snapshot's foreign library inventory",
            ));
        }
        self.native_encryption = Some(plan);
        Ok(self)
    }

    /// The encrypted-native-library plan, when attached.
    #[must_use]
    pub fn native_encryption_plan(&self) -> Option<&NativeEncryptionPlan> {
        self.native_encryption.as_ref()
    }

    /// Bind the Play Integrity install wiring into the runtime
    /// image (round 11 Fase D, PLAN-ROUND-11.md §6.5): the
    /// resolved attestation-enabled flag and the Google Cloud
    /// project number, as `Constant` entries at the reserved
    /// slots (`runtime_diversity::ATTESTATION_ENABLED_SLOT` /
    /// `ATTESTATION_CLOUD_PROJECT_SLOT`). The stub reads them
    /// with `NativeShield.constant(slot)` and only calls
    /// `nInstallPlayIntegrity` when the flag reads `true`;
    /// `cloud_project_number` is `0` (none) unless the
    /// protector user supplied one — a Play-distributed app
    /// needs no number, and no number is invented here. The
    /// binding is unconditional (both slots are always written,
    /// even when attestation is off), so the stub logic is
    /// uniform and an image built before this wiring reads as
    /// disabled instead of crashing.
    ///
    /// # Errors
    /// Rejects attaching after the guard is bound, attaching
    /// twice, and a duplicate slot (the image already carries
    /// an entry at a reserved slot).
    pub fn with_attestation_for_executor(
        mut self,
        enabled: bool,
        cloud_project_number: u64,
        strong_gate: bool,
    ) -> Result<Self> {
        if self.guard.is_some() {
            return Err(refuse(
                "attestation install wiring must attach before the integrity guard is bound",
            ));
        }
        if self.attestation_wiring.is_some() {
            return Err(refuse("attestation install wiring is already attached"));
        }
        self.image
            .protect_constant(
                diversity::RuntimeDiversity::ATTESTATION_ENABLED_SLOT,
                &nexora_shield_crypto::ConstantValue::Bool(enabled),
            )
            .map_err(|_| refuse("attestation enabled binding failed"))?;
        self.image
            .protect_constant(
                diversity::RuntimeDiversity::ATTESTATION_CLOUD_PROJECT_SLOT,
                &nexora_shield_crypto::ConstantValue::I64(i64::from_le_bytes(
                    cloud_project_number.to_le_bytes(),
                )),
            )
            .map_err(|_| refuse("attestation cloud project binding failed"))?;
        // Round 11 Fase D, tarea 2: the STRONG gate bit travels in
        // the image alongside the wiring, so the native decryptor
        // can read it with `constant_bits` — a missing slot (an
        // image built before this wiring) reads as no gate.
        self.image
            .protect_constant(
                diversity::RuntimeDiversity::ATTESTATION_STRONG_GATE_SLOT,
                &nexora_shield_crypto::ConstantValue::Bool(strong_gate),
            )
            .map_err(|_| refuse("attestation strong gate binding failed"))?;
        self.attestation_wiring = Some(AttestationWiring {
            enabled,
            cloud_project_number,
            strong_gate,
        });
        Ok(self)
    }

    /// The attached attestation install wiring, when present.
    #[must_use]
    pub fn attestation_wiring(&self) -> Option<&AttestationWiring> {
        self.attestation_wiring.as_ref()
    }

    /// Bind the cached-verdict wiring into the runtime image
    /// (round 11 Fase D, tarea 4, PLAN-ROUND-11.md §6.6): the
    /// opt-in flag, the server public key pin (four `I64`
    /// entries holding the pin's little-endian `u64` words) and
    /// the TTL cap, as `Constant` entries at the reserved slots
    /// (`runtime_diversity::CACHED_VERDICT_*`). The stub reads
    /// the flag with `NativeShield.constant(4103)` and only
    /// attempts the cached verdict when it reads `true`; the
    /// native verifier reads the pin and the cap from the sealed
    /// image and accepts a SPKI only when its SHA-256 equals the
    /// pinned value. The binding is unconditional (all six slots
    /// are always written, even when the feature is off), so the
    /// stub logic is uniform and an image built before this
    /// wiring reads as disabled instead of crashing. The pin is
    /// a public-key hash, not a secret, and is the protector
    /// user's server key — never invented, never stored in the
    /// repo; enabling the feature without a pin fails the run
    /// closed in the executor before this method runs.
    ///
    /// # Errors
    /// Rejects attaching after the guard is bound, attaching
    /// twice, and a duplicate slot (the image already carries
    /// an entry at a reserved slot).
    pub fn with_cached_verdict_for_executor(
        mut self,
        enabled: bool,
        server_key_pin: [u8; 32],
        max_ttl_seconds: i64,
    ) -> Result<Self> {
        if self.guard.is_some() {
            return Err(refuse(
                "cached verdict wiring must attach before the integrity guard is bound",
            ));
        }
        if self.cached_verdict_wiring.is_some() {
            return Err(refuse("cached verdict wiring is already attached"));
        }
        self.image
            .protect_constant(
                diversity::RuntimeDiversity::CACHED_VERDICT_ENABLED_SLOT,
                &nexora_shield_crypto::ConstantValue::Bool(enabled),
            )
            .map_err(|_| refuse("cached verdict enabled binding failed"))?;
        for (index, slot) in diversity::RuntimeDiversity::CACHED_VERDICT_KEY_PIN_SLOTS
            .iter()
            .enumerate()
        {
            let word = u64::from_le_bytes(
                server_key_pin[index * 8..(index + 1) * 8]
                    .try_into()
                    .map_err(|_| refuse("cached verdict pin binding failed"))?,
            );
            self.image
                .protect_constant(
                    *slot,
                    &nexora_shield_crypto::ConstantValue::I64(i64::from_le_bytes(
                        word.to_le_bytes(),
                    )),
                )
                .map_err(|_| refuse("cached verdict key pin binding failed"))?;
        }
        self.image
            .protect_constant(
                diversity::RuntimeDiversity::CACHED_VERDICT_MAX_TTL_SLOT,
                &nexora_shield_crypto::ConstantValue::I64(max_ttl_seconds),
            )
            .map_err(|_| refuse("cached verdict TTL binding failed"))?;
        self.cached_verdict_wiring = Some(CachedVerdictWiring {
            enabled,
            server_key_pin,
            max_ttl_seconds,
        });
        Ok(self)
    }

    /// The attached cached-verdict wiring, when present.
    #[must_use]
    pub fn cached_verdict_wiring(&self) -> Option<&CachedVerdictWiring> {
        self.cached_verdict_wiring.as_ref()
    }

    /// Per-build derivation constants for `derive_content_root`
    /// (plan §3.1, ingredient 2): the material the runtime stub
    /// re-derives the content root from, so packer and stub must
    /// agree on the recipe exactly.
    ///
    /// With diversity on, the constants are the four diversified
    /// native-constant words bound into the runtime image (slots
    /// 4096–4099): generated per build from the private seed, they
    /// are the same words the native side reads from the compiled
    /// image, so the stub reproduces them from the `.so`.
    ///
    /// With diversity off there is no per-build material to read, so
    /// the constants fall back to SHA-256 over the build identity
    /// (domain label + length-prefixed `application_id` + `build_id`):
    /// deterministic and reproducible by the stub from the image, but
    /// not diversified per build — the evidence records
    /// `constants_source=identity-fallback` so the weaker recipe is
    /// never silent. The fallback never invents a literal: the bytes
    /// are a hash of the build's own identity.
    /// # Errors
    /// Rejects a diversity plan whose image does not carry the bound
    /// native-constant words.
    pub fn derivation_build_constants(&self) -> Result<Vec<u8>> {
        if self.diversity.is_some() {
            let mut constants = Vec::with_capacity(32);
            for slot in diversity::RuntimeDiversity::NATIVE_CONSTANT_SLOTS {
                let word = self
                    .image
                    .constant_bits(slot)
                    .map_err(|_| refuse("native constant binding missing from runtime image"))?;
                constants.extend_from_slice(&word.to_le_bytes());
            }
            return Ok(constants);
        }
        let mut input = Vec::with_capacity(64);
        input.extend_from_slice(b"NexoraShield:C:build-constants-fallback:v1");
        append_component(&mut input, self.image.application_id.as_bytes());
        append_component(&mut input, self.image.build_id.as_bytes());
        Ok(sha256(&input).to_vec())
    }

    /// Build-private runtime image (option B: plaintext entries with
    /// SHA-256 integrity, no key material); never publish it.
    /// # Errors
    /// Requires a new Unix 0600 file with the ignored `.nshield-private` suffix.
    pub fn write_native_configuration(&self, path: &Path) -> Result<()> {
        if path.extension().and_then(|s| s.to_str()) != Some("nshield-private") {
            return Err(refuse(
                "private runtime config requires .nshield-private suffix",
            ));
        }
        if crate::production::normalized_destination(path)?
            == crate::production::normalized_destination(self.context.output())?
        {
            return Err(refuse("runtime configuration collides with APK output"));
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            return Err(refuse(
                "private runtime build configuration requires Unix permissions",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let encoded = zeroize::Zeroizing::new(
                serde_json::to_vec(&self.image)
                    .map_err(|_| refuse("runtime image encoding failed"))?,
            );
            let mut file = OpenOptions::new()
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

    /// Build and verify an unsigned APK that actually calls the data/VM JNI runtime.
    /// # Errors
    /// Rejects incompatible libraries, unsafe selection, tool failures and any unplanned change.
    pub fn stage(
        self,
        destination: &Path,
        tools: &SmaliTools,
        native_directory: &Path,
    ) -> Result<RuntimeStageEvidence> {
        self.stage_in_transaction(destination, tools, native_directory)
    }
    /// The frozen runtime image (application/build ids, method bindings,
    /// public guard verifying key). Carries no secrets: the only
    /// key-like field is the *public* verifying key.
    #[must_use]
    pub fn image(&self) -> &RuntimeImage {
        &self.image
    }

    /// The frozen effective policy the plan's context was re-prepared
    /// with (round 8): the executor stages that run after the plan
    /// (guard binding, RASP mode) read the policy from the plan
    /// itself, so the plan stays the single authority on what was
    /// selected instead of the executor re-deriving it.
    #[must_use]
    pub(crate) fn policy(&self) -> crate::EffectiveProductionPolicy {
        self.context.policy()
    }
    pub(crate) fn stage_in_transaction(
        &self,
        destination: &Path,
        tools: &SmaliTools,
        native_directory: &Path,
    ) -> Result<RuntimeStageEvidence> {
        // Integrated lane: same present-ABIs-only policy as the
        // executor (derived from this plan's input snapshot),
        // just without the executor hook-site pre-checks.
        let abis = self.executor_abis()?;
        self.stage_inner(destination, tools, native_directory, &abis)
    }

    /// Shared staging core. `abis` is the shipped set from
    /// `executor_abis` (present ABIs only, or the documented
    /// default); both lanes pass exactly that set. Everything
    /// else — destination isolation, smali round-trip, guard,
    /// exact-payload verification — is identical for both lanes.
    #[allow(clippy::too_many_lines)]
    fn stage_inner(
        &self,
        destination: &Path,
        tools: &SmaliTools,
        native_directory: &Path,
        abis: &BTreeSet<AndroidAbi>,
    ) -> Result<RuntimeStageEvidence> {
        let normalized = crate::production::normalized_destination(destination)?;
        if fs::symlink_metadata(destination).is_ok()
            || normalized == self.context.input()
            || normalized == self.context.output()
        {
            return Err(refuse(
                "runtime staging output must be new and separate from planned production output",
            ));
        }
        self.context.verify_input_unchanged()?;
        let source = self.snapshot.path();
        let directory = read_zip_directory(&source)?;
        let fingerprint = self
            .image
            .fingerprint()
            .map_err(|_| refuse("invalid runtime fingerprint"))?;
        let (mut additions, native_hashes) =
            native_inputs_for(native_directory, &fingerprint, abis)?;
        // Round 5, analyst 3 — foreign-library passthrough: inventory
        // and structurally validate every third-party `.so` in the
        // staged (transformed) APK before anything is written. This
        // replaces the old bare ABI loop: the inventory refuses an
        // unknown ABI with the same fail-closed reason, and additionally
        // refuses a corrupt/truncated foreign library instead of
        // shipping it. The inventoried bytes are exactly the bytes the
        // ZIP rebuild preserves (`verify_preserved_entry_payload`
        // proves byte-identity for every untouched entry) and the
        // guard binds (`add_guard` digests every `lib/` payload as a
        // Native artifact), so the record below is the record the
        // final APK must match.
        let mut foreign_libraries = foreign_native_libraries(&source)?;
        // Round 11 Fase B, tarea 1: merge the attached encryption
        // plan's decisions into the evidence records. The plan was
        // built (and graph-validated) against this same snapshot
        // inventory at attach time; a record with no decision
        // keeps the passthrough defaults. The sealing itself
        // happens below, just before the guard is computed, so
        // the ciphertext digests land in these records before the
        // evidence is built.
        if let Some(plan) = &self.native_encryption {
            for record in &mut foreign_libraries {
                if let Some(decision) = plan.decision_for(&record.entry, &record.abi) {
                    record.protected = decision.protected;
                    record.selection_reason = decision.reason.clone();
                    record.suggested_classification = decision.suggested_classification.clone();
                    record.load_order_index = decision.load_order_index;
                    if decision.protected {
                        record.container_entry = Some(
                            self.packing
                                .as_ref()
                                .and_then(|packing| {
                                    packing.native_container_path_opaque(&record.abi)
                                })
                                .unwrap_or_else(|| native_container_asset_name(&record.abi)),
                        );
                    }
                }
            }
        }
        let mut native_containers: Vec<NativeContainerEvidence> = Vec::new();
        // SONAMEs + basenames of libraries sealed into native
        // containers: the guard's signed-library list needs them,
        // and the sealed directory no longer gives them up to a
        // keyless parse — staging, which sealed them, supplies
        // them to `add_guard` directly.
        let mut sealed_library_names: Vec<String> = Vec::new();
        let root = source
            .parent()
            .ok_or_else(|| refuse("invalid runtime workspace"))?;
        // Round 11 Paso 0: the packed lane reads the manifest BEFORE
        // rewriting the units — the launcher exemption (mechanism D,
        // API 24–27) partitions the disassembled units by the
        // launcher activities the manifest declares, and the
        // component factory (mechanism A) is written into the same
        // manifest below. The manifest here is the transformed
        // APK's, so the launcher names are already the renamed
        // ones, matching the disassembled units exactly.
        let packed_manifest = if self.packed.is_some() {
            let manifest_entry = directory
                .entries
                .iter()
                .find(|entry| entry.name == "AndroidManifest.xml")
                .ok_or_else(|| refuse("missing Android manifest"))?;
            let manifest_bytes = read_decoded_entry(&source, manifest_entry, 16 * 1024 * 1024)?;
            let (package, min_sdk) = runtime_manifest_contract(&manifest_bytes)?;
            let launchers = runtime_manifest_launcher_activities(&manifest_bytes)?;
            let roots = launchers
                .iter()
                .map(|raw| {
                    let binary = resolve_xml_class_name(&package, raw);
                    format!("L{};", binary.replace('.', "/"))
                })
                .collect::<BTreeSet<String>>();
            Some((manifest_bytes, min_sdk, roots))
        } else {
            None
        };
        // Mechanism D applies only below API 28: on 28+ the
        // component factory instantiates the launcher from the
        // packed DEX, so nothing ships unpacked. Below 28 the
        // factory does not exist, and the launcher (+ closure)
        // must stay in the base DEX or the system cannot start
        // the app at all.
        let launcher_roots = match &packed_manifest {
            Some((_, min_sdk, roots)) if *min_sdk < 28 => roots.clone(),
            _ => BTreeSet::new(),
        };
        // Per-build renamed stub classes: derived from the same
        // local build material as the opaque asset names
        // (derivation constants + build identity), so manifest,
        // stub Smali and guard provider agree without any name
        // table shipping. `NativeShield` stays the fixed JNI
        // anchor (see `StubClassNames` docs).
        let stub_names = {
            let identity = BuildIdentity::new(&self.image.application_id, &self.image.build_id)
                .map_err(|_| refuse("invalid runtime build identity"))?;
            let constants = zeroize::Zeroizing::new(self.derivation_build_constants()?);
            let name_key = derive_asset_name_key(&constants, &identity)
                .map_err(|_| refuse("stub class name derivation failed"))?;
            stub_class_names(&name_key, &identity)
        };
        // A renamed descriptor already present in the input DEX
        // set would collide with an app class: refuse, never
        // silently shadow it (56-bit package, so this is a
        // fail-closed formality, not an expected path).
        for (_, descriptor) in stub_names.descriptor_renames() {
            if self.units.iter().any(|unit| {
                unit.bytes
                    .windows(descriptor.len())
                    .any(|window| window == descriptor.as_bytes())
            }) {
                return Err(refuse(
                    "renamed stub class collides with a class in the input DEX set",
                ));
            }
        }
        let (mut replacements, exempt_smali, exempt_descriptors) =
            self.rewrite_units(tools, root, &launcher_roots)?;
        let helper = root.join("runtime-helper");
        fs::create_dir_all(helper.join("dev/nexora/shield"))?;
        // Write one renamed stub class: legacy-authored Smali
        // renamed to the per-build names, laid out by the
        // renamed package path the assembler expects.
        let write_stub = |binary_name: &str, source: &str| -> Result<()> {
            let path = helper.join(StubClassNames::smali_path(binary_name));
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(
                path,
                rename_stub_smali(&runtime_smali::ordered_methods(source), &stub_names),
            )?;
            Ok(())
        };
        fs::write(
            helper.join("dev/nexora/shield/NativeShield.smali"),
            rename_stub_smali(
                &runtime_smali::ordered_methods(&runtime_smali::helper(&fingerprint)),
                &stub_names,
            ),
        )?;
        if self.packed.is_some() {
            // Mechanism A: the factory lives in the stub DEX, next
            // to the provider, and the manifest names it below.
            write_stub(
                &stub_names.component_factory,
                &runtime_smali::component_factory(),
            )?;
            // Round 11 Fase E, crash-catcher (Pedro's Redmi 14C,
            // 2026-12-10): the catcher lives in the stub DEX next
            // to the factory, so it can be installed before the
            // load runs and record an uncaught boot exception
            // that no diagnostic file would otherwise capture.
            write_stub(&stub_names.crash_catcher, &runtime_smali::crash_catcher())?;
            // Mechanism D: the exempted classes assemble into the
            // stub DEX with the helper, in the clear — their code is
            // not protected on 24–27, and the evidence says so.
            for (relative, source) in &exempt_smali {
                let path = helper.join(relative);
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(path, source)?;
            }
        }
        if self.guard.is_some() {
            write_stub(&stub_names.provider, &runtime_smali::provider())?;
            // Fase 1 Grupo 2, R7: the secure-window callbacks
            // live in the stub DEX next to the provider;
            // NativeShield.install registers them only when the
            // verified manifest records R7 as applied.
            write_stub(&stub_names.secure_window, &runtime_smali::secure_window())?;
        }
        if !self.assets.is_empty() {
            write_stub(
                &stub_names.resource_stream,
                include_str!("runtime_resource_stream.smali"),
            )?;
        }
        // Packed lane (round 4, data-protection): every transformed DEX
        // unit is packed from its CALL-SITE-REWRITTEN bytes — the
        // delivery's packed bytes are only the packability proof for the
        // transformed units, so re-packing here is what makes the shipped
        // `.dat` assets carry the runtime bindings. The original DEX
        // entries leave the archive (a packed asset coexisting with its
        // original DEX protects nothing); the manifest's `android:name`
        // is rewritten to the stub BEFORE the guard entry is computed,
        // so the guard inventory covers the stub-named manifest.
        let mut deletions = BTreeSet::new();
        let mut packed_units = 0usize;
        let mut component_factory_delegate: Option<String> = None;
        if let Some(delivery) = &self.packed {
            let manifest_bytes = packed_manifest
                .as_ref()
                .map(|(bytes, _, _)| bytes)
                .ok_or_else(|| refuse("missing Android manifest"))?;
            let staged_manifest = set_application_name_named(
                manifest_bytes,
                &stub_names.application,
                &stub_names.delegate_application_meta_key,
            )?;
            // Round 11 Paso 0, mechanism A: the manifest names the
            // stub component factory, so the system instantiates the
            // manifest's components from the packed DEX on API 28+.
            // Declaring it on a minSdk 24–27 APK is inert there
            // (pre-28 platforms ignore an unknown attribute id) and
            // lets the same APK use the factory when it runs on 28+.
            // Round 11 Fase F task 6: both real targets (VPN 1.0.82,
            // Player 3.0.7) already declare AndroidX's
            // CoreComponentFactory. That factory is accepted as the
            // stub's delegate ONLY after the DEX proof below shows
            // the shipped class is an identity factory (direct
            // AppComponentFactory subclass, only a no-arg <init>
            // calling super) — then the stub's super fallback is
            // exactly the delegate's behaviour, and the rewrite
            // records the delegate in the manifest and the evidence.
            // Any other declared factory still refuses fail-closed.
            let declared_factory = runtime_manifest_component_factory(&staged_manifest)?;
            let delegate = match declared_factory.as_deref() {
                Some(CORE_COMPONENT_FACTORY_BINARY_NAME) => {
                    Some(verify_identity_delegate_factory(&self.units)?)
                }
                None | Some(_) => None,
            };
            let staged_manifest = set_app_component_factory_named(
                &staged_manifest,
                &stub_names.component_factory,
                delegate.as_deref(),
                &stub_names.delegate_component_factory_meta_key,
            )?;
            component_factory_delegate = delegate;
            replacements.insert("AndroidManifest.xml".into(), staged_manifest);
            for asset in &delivery.assets {
                let bytes = match replacements.remove(&asset.dex_name) {
                    Some(bytes) => bytes,
                    None => self
                        .units
                        .iter()
                        .find(|unit| unit.name == asset.dex_name)
                        .ok_or_else(|| refuse("packed DEX delivery unit is missing from the plan"))?
                        .bytes
                        .clone(),
                };
                let packed_bytes = match &self.packing {
                    Some(packing) => {
                        // Round 10 phase A: v2 AEAD under the run's
                        // content schedule. The logical unit id is the
                        // `.dat` asset file name (`classes.dat`), the
                        // name the runtime stub opens the asset by.
                        // Round 11 Fase A: the schedule dispatches to
                        // the white-box-wrapped layout when it built
                        // tables, so the shipped bytes always match
                        // the tables the run built.
                        let unit_name = packed_asset_file_name(&asset.asset_name);
                        packing
                            .pack_unit(&bytes, unit_name)
                            .map_err(|error| refuse(&error.to_string()))?
                    }
                    None => pack_dex(&bytes).map_err(|error| refuse(&error.to_string()))?,
                };
                // Round-trip proof on the exact bytes that ship.
                let unpacked = match &self.packing {
                    Some(packing) => {
                        let unit_name = packed_asset_file_name(&asset.asset_name);
                        packing
                            .unpack_unit(&packed_bytes, unit_name)
                            .map_err(|error| refuse(&error.to_string()))?
                    }
                    None => {
                        unpack_dex(&packed_bytes).map_err(|error| refuse(&error.to_string()))?
                    }
                };
                if unpacked != bytes {
                    return Err(refuse("packed DEX round-trip mismatch"));
                }
                additions.insert(asset.asset_name.clone(), packed_bytes);
                if asset.dex_name != "classes.dex" {
                    deletions.insert(asset.dex_name.clone());
                }
                packed_units += 1;
            }
            write_stub(&stub_names.application, &delivery.stub_application_smali)?;
            write_stub(&stub_names.loader, &delivery.loader_smali)?;
        }
        let helper_bytes = assemble_verified(
            tools,
            &helper,
            &root.join("helper.dex"),
            &root.join("verify-helper"),
        )?;
        if self.packed.is_some() {
            // The stub DEX replaces `classes.dex`: the stub Application,
            // the loader and the native-shield helper assemble into one
            // DEX, and the original `classes.dex` survives only as its
            // `.dat` asset. The hook-site pre-check already accounts for
            // this (see `validate_executor_hook_sites`).
            replacements.insert("classes.dex".into(), helper_bytes);
        } else {
            additions.insert(
                canonical_dex_name(
                    u32::try_from(self.units.len() + 1)
                        .map_err(|_| refuse("too many DEX units"))?,
                ),
                helper_bytes,
            );
        }
        replacements.extend(self.assets.clone());
        // Round 11 Fase B, tarea 1: seal every selected foreign
        // library into its per-ABI native container (under the
        // run's content schedule, the same schedule that seals
        // the DEX units), delete the selected `lib/` entries, and
        // record each ciphertext digest in the evidence. This
        // runs BEFORE `add_guard`, so the guard manifest binds
        // the container assets and never lists the deleted
        // plaintext libraries. Unselected libraries are untouched:
        // byte-identical passthrough in `lib/<abi>/`, still bound
        // by the guard and still checked by `final_verify`.
        // Runtime decryption/loading is Fase B task 4 (B2); until
        // then an APK with sealed libraries does not boot — this
        // stage only produces and proves the sealed bytes.
        if let Some(plan) = &self.native_encryption {
            if !plan.containers.is_empty() {
                let packing = self.packing.as_ref().ok_or_else(|| {
                    refuse("native library encryption requires an encrypted packing schedule")
                })?;
                for (abi, entries) in &plan.containers {
                    let mut inputs: Vec<NativeLibrarySealInput> = Vec::with_capacity(entries.len());
                    for entry in entries {
                        let record = foreign_libraries
                            .iter()
                            .find(|record| &record.entry == entry)
                            .ok_or_else(|| {
                                refuse("native encryption plan entry is missing from the inventory")
                            })?;
                        let zip_entry = directory
                            .entries
                            .iter()
                            .find(|candidate| &candidate.name == entry)
                            .ok_or_else(|| {
                                refuse("native library entry is missing from the APK")
                            })?;
                        let plaintext = read_decoded_entry(&source, zip_entry, 64 * 1024 * 1024)?;
                        inputs.push(NativeLibrarySealInput {
                            entry: entry.clone(),
                            abi: abi.clone(),
                            soname: record.soname.clone(),
                            dt_needed: record.dt_needed.clone(),
                            plaintext,
                        });
                    }
                    let packed = pack_native_container(
                        abi,
                        &inputs,
                        &packing.schedule,
                        packing.white_box_tables.as_ref(),
                    )
                    .map_err(|error| refuse(&error.to_string()))?;
                    let asset = packing
                        .native_container_path_opaque(abi)
                        .unwrap_or_else(|| native_container_asset_name(abi));
                    additions.insert(asset.clone(), packed.bytes);
                    for info in &packed.entries {
                        sealed_library_names.push(info.soname.clone());
                        if let Some(base) = info.entry.rsplit('/').next() {
                            sealed_library_names.push(base.to_owned());
                        }
                        deletions.insert(info.entry.clone());
                        if let Some(record) = foreign_libraries
                            .iter_mut()
                            .find(|record| record.entry == info.entry)
                        {
                            record.ciphertext_sha256 = Some(hex_lower(&info.ciphertext_sha256));
                        }
                    }
                    native_containers.push(NativeContainerEvidence {
                        asset,
                        abi: abi.clone(),
                        entries: entries.clone(),
                    });
                }
            }
        }
        self.add_guard(
            &mut replacements,
            &mut additions,
            &deletions,
            &stub_names,
            &sealed_library_names,
        )?;
        self.context.verify_input_unchanged()?;
        rewrite_with_additions_and_deletions(
            &source,
            destination,
            &replacements,
            &additions,
            &deletions,
        )?;
        let verified = (|| {
            verify_runtime_output(&source, destination, &replacements, &additions, &deletions)?;
            self.context.verify_input_unchanged()?;
            Ok(RuntimeStageEvidence {
                input_sha256: self.context.input_sha256().to_owned(),
                output_sha256: sha256_file(destination)?,
                runtime_fingerprint: fingerprint,
                protected_strings: self
                    .bindings
                    .iter()
                    .filter(|b| b.kind == RuntimeEntryKind::String)
                    .count(),
                protected_constants: self
                    .bindings
                    .iter()
                    .filter(|binding| binding.kind == RuntimeEntryKind::Constant)
                    .count(),
                virtualized_methods: self
                    .bindings
                    .iter()
                    .filter(|b| b.kind == RuntimeEntryKind::IntVm)
                    .count(),
                protected_resources: self.assets.len(),
                asset_calls: self.asset_calls,
                dex_units: if self.packed.is_some() {
                    1
                } else {
                    self.units.len() + 1
                },
                packed_dex_units: packed_units,
                launcher_exempt_classes: exempt_descriptors
                    .iter()
                    .map(|descriptor| descriptor[1..descriptor.len() - 1].replace('/', "."))
                    .collect(),
                component_factory: self.packed.is_some(),
                component_factory_delegate,
                native_sha256: native_hashes,
                foreign_libraries,
                native_containers,
                diversity: self
                    .diversity
                    .as_ref()
                    .map(diversity::RuntimeDiversity::evidence),
            })
        })();
        if verified.is_err() {
            let _ = fs::remove_file(destination);
        }
        verified
    }
}

impl AndroidRuntimePlan {
    /// Disassemble every unit that needs call-site rewriting, apply
    /// the asset-call and runtime-binding rewrites, and reassemble.
    ///
    /// Round 11 Paso 0, mechanism D: when `launcher_roots` is
    /// non-empty (packed lane, minSdk 24–27 — decided by the caller
    /// in `stage_inner`), the units are additionally PARTITIONED by
    /// class: the launcher activities named by `launcher_roots`
    /// (Smali descriptors, already renamed) plus their transitive
    /// app-class closure stay OUT of the packed `.dat` assets and
    /// assemble into the stub DEX instead (returned as
    /// `exempt_smali`, relative path → Smali source, with the
    /// exempted descriptors). The closure is computed over the
    /// disassembled, already-rewritten Smali of ALL units — the
    /// exact code that ships — so an exempt class never references
    /// a packed class (a base-DEX class cannot resolve one).
    ///
    /// The partition forces every unit to be disassembled, even one
    /// with no asset calls and no runtime bindings: the exemption
    /// is per class, and a launcher-reachable class may live in an
    /// otherwise untouched unit. The skip below is kept for the
    /// lanes that do not partition. A unit whose classes are ALL
    /// exempted still ships its `.dat` asset — as a valid, empty
    /// DEX — because the generated loader opens exactly one asset
    /// per unit; dropping the asset would break the loader's
    /// canonical load order.
    fn rewrite_units(
        &self,
        tools: &SmaliTools,
        root: &Path,
        launcher_roots: &BTreeSet<String>,
    ) -> Result<(RuntimePayloads, BTreeMap<PathBuf, String>, BTreeSet<String>)> {
        let mut replacements = BTreeMap::new();
        let mut asset_calls = 0;
        let exempting = !launcher_roots.is_empty();
        let mut smali_dirs: Vec<PathBuf> = Vec::new();
        for (index, unit) in self.units.iter().enumerate() {
            if !exempting && self.assets.is_empty() && !self.bindings.iter().any(|b| b.dex == index)
            {
                continue;
            }
            let input = root.join(format!("unit-{index}.dex"));
            fs::write(&input, &unit.bytes)?;
            let smali = root.join(format!("smali-{index}"));
            tools.disassemble(&input, &smali)?;
            if !self.assets.is_empty() {
                for (relative, _) in runtime_smali::source_inventory(&smali)? {
                    let path = smali.join(relative);
                    let source =
                        String::from_utf8(runtime_smali::read_bounded(&path, 64 * 1024 * 1024)?)
                            .map_err(|_| refuse("invalid asset Smali text"))?;
                    let (rewritten, count) = assets::rewrite(&source)?;
                    asset_calls += count;
                    fs::write(path, rewritten)?;
                }
            }
            self.rewrite_unit_bindings(&smali, index)?;
            smali_dirs.push(smali);
        }
        if asset_calls != self.asset_calls {
            return Err(refuse("asset call rewrite differs from frozen DEX plan"));
        }
        let mut exempt_smali: BTreeMap<PathBuf, String> = BTreeMap::new();
        let mut exempt_descriptors: BTreeSet<String> = BTreeSet::new();
        if exempting {
            let closure = launcher_exempt_closure(&smali_dirs, launcher_roots)?;
            for (index, smali) in smali_dirs.iter().enumerate() {
                let packed_dir = root.join(format!("smali-{index}-packed"));
                // Created even when every class of the unit is
                // exempted: the packed remainder is then an empty
                // directory, which assembles to a valid empty DEX.
                fs::create_dir_all(&packed_dir)?;
                for (relative, _) in runtime_smali::source_inventory(smali)? {
                    let descriptor = smali_class_descriptor(&relative)?;
                    let path = smali.join(&relative);
                    if closure.contains(&descriptor) {
                        exempt_descriptors.insert(descriptor);
                        let content = String::from_utf8(runtime_smali::read_bounded(
                            &path,
                            64 * 1024 * 1024,
                        )?)
                        .map_err(|_| refuse("invalid smali text"))?;
                        exempt_smali.insert(relative, content);
                    } else {
                        let target = packed_dir.join(&relative);
                        if let Some(parent) = target.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::copy(path, target)?;
                    }
                }
                let built = assemble_verified(
                    tools,
                    &packed_dir,
                    &root.join(format!("built-{index}.dex")),
                    &root.join(format!("verify-{index}")),
                )?;
                replacements.insert(self.units[index].name.clone(), built);
            }
        } else {
            for (index, smali) in smali_dirs.iter().enumerate() {
                let built = assemble_verified(
                    tools,
                    smali,
                    &root.join(format!("built-{index}.dex")),
                    &root.join(format!("verify-{index}")),
                )?;
                replacements.insert(self.units[index].name.clone(), built);
            }
        }
        Ok((replacements, exempt_smali, exempt_descriptors))
    }

    /// Replace every runtime binding of one disassembled unit with
    /// its stub body (constant/string/int-VM), in place in the
    /// Smali tree. Extracted from `rewrite_units` unchanged.
    fn rewrite_unit_bindings(&self, smali: &Path, index: usize) -> Result<()> {
        for binding in self.bindings.iter().filter(|b| b.dex == index) {
            let path = smali.join(format!(
                "{}.smali",
                &binding.owner[1..binding.owner.len() - 1]
            ));
            let original = String::from_utf8(runtime_smali::read_bounded(&path, 64 * 1024 * 1024)?)
                .map_err(|_| refuse("invalid smali text"))?;
            let body = match binding.kind {
                RuntimeEntryKind::Constant => runtime_smali::constant_stub(
                    binding.slot,
                    binding
                        .signature
                        .chars()
                        .last()
                        .ok_or_else(|| refuse("missing constant signature"))?,
                )?,
                RuntimeEntryKind::String => runtime_smali::string_stub(binding.slot),
                RuntimeEntryKind::IntVm => runtime_smali::int_stub(binding.slot, binding.arguments),
                RuntimeEntryKind::Resource => {
                    return Err(refuse("resource metadata is not a method binding"))
                }
            };
            fs::write(
                path,
                runtime_smali::replace_method(&original, &binding.signature, &body)?,
            )?;
        }
        Ok(())
    }
}

/// Round 11 Fase F task 6: prove from the input DEX units that the
/// shipped `androidx.core.app.CoreComponentFactory` is an IDENTITY
/// factory — the only shape for which replacing it with the Shield
/// stub factory is sound, because the stub's fallback is
/// `invoke-super` to `AppComponentFactory`'s own default
/// implementation, and an identity delegate's behaviour IS that
/// default implementation. Returns the delegate's binary name for
/// the manifest record and the evidence.
///
/// The proof, over the parsed DEX (never the name alone): exactly
/// one class definition of `Landroidx/core/app/CoreComponentFactory;`
/// across all units; its superclass is
/// `Landroid/app/AppComponentFactory;`; it is neither abstract nor
/// an interface; and every method it declares is a no-arg `<init>`
/// whose code is exactly `invoke-super`/`invoke-direct` to
/// `AppComponentFactory.<init>()V` followed by `return-void`, with
/// no try handlers. Any deviation — an `instantiate*` override, a
/// `<clinit>`, a second `<init>` shape, a missing class — refuses
/// fail-closed: a factory with real behaviour would need runtime
/// delegation the stub does not implement, and silently dropping
/// that behaviour is exactly what the O.1.3 guard exists to refuse.
/// (Evidence for the two real targets: baksmali of VPN 1.0.82's and
/// Player 3.0.7's `classes.dex` shows this exact shape — one
/// `<init>` delegating to super, nothing else.)
fn verify_identity_delegate_factory(units: &[DexInput]) -> Result<String> {
    use nexora_shield_dex::DexFile;
    let dexes = units
        .iter()
        .map(|unit| {
            nexora_shield_dex::DexParser::parse(&unit.bytes).map_err(|_| {
                refuse(
                    "declared androidx.core.app.CoreComponentFactory is not a verified identity delegating factory; a foreign factory requires a verified delegating component factory",
                )
            })
        })
        .collect::<Result<Vec<DexFile>>>()?;
    verify_identity_delegate_factory_in(&dexes)
}

fn verify_identity_delegate_factory_in(dexes: &[nexora_shield_dex::DexFile]) -> Result<String> {
    use nexora_shield_dex::{ClassData, CodeItem, DexFile, Instruction, ReferenceKind};
    const SUPER_CLASS: &str = "Landroid/app/AppComponentFactory;";
    const INVOKE_DIRECT: u8 = 0x70;
    const INVOKE_SUPER: u8 = 0x74;
    const RETURN_VOID: u8 = 0x0e;
    const ACC_INTERFACE: u32 = 0x0200;
    const ACC_ABSTRACT: u32 = 0x0400;
    fn refuse_delegate() -> crate::CoreError {
        refuse(
            "declared androidx.core.app.CoreComponentFactory is not a verified identity delegating factory; a foreign factory requires a verified delegating component factory",
        )
    }
    fn proto_is_void_no_params(dex: &DexFile, proto_idx: u32) -> bool {
        dex.protos.get(proto_idx as usize).is_some_and(|proto| {
            proto.parameters_off == 0
                && proto.parameters.is_empty()
                && dex.type_descriptor(proto.return_type_idx) == Some("V")
        })
    }
    fn method_is_super_init(dex: &DexFile, method_idx: u32) -> bool {
        let Some(method) = dex.methods.get(method_idx as usize) else {
            return false;
        };
        dex.type_descriptor(u32::from(method.class_idx)) == Some(SUPER_CLASS)
            && dex.string(method.name_idx) == Some("<init>")
            && proto_is_void_no_params(dex, u32::from(method.proto_idx))
    }
    let mut found: Option<(&DexFile, u32)> = None;
    for dex in dexes {
        let matching = dex
            .classes
            .iter()
            .find(|class| {
                dex.type_descriptor(class.class_idx) == Some(CORE_COMPONENT_FACTORY_CLASS)
            })
            .map(|class| class.class_idx);
        if let Some(class_idx) = matching {
            if found.is_some() {
                return Err(refuse_delegate());
            }
            found = Some((dex, class_idx));
        }
    }
    let Some((dex, class_idx)) = found else {
        return Err(refuse_delegate());
    };
    let class = dex
        .classes
        .iter()
        .find(|class| class.class_idx == class_idx)
        .ok_or_else(refuse_delegate)?;
    if dex.type_descriptor(class.superclass_idx) != Some(SUPER_CLASS)
        || class.access_flags & (ACC_INTERFACE | ACC_ABSTRACT) != 0
    {
        return Err(refuse_delegate());
    }
    let data: &ClassData = dex.class_data.get(&class_idx).ok_or_else(refuse_delegate)?;
    if data.methods().next().is_none() {
        return Err(refuse_delegate());
    }
    for method in data.methods() {
        let Some(method_id) = dex.methods.get(method.method_idx as usize) else {
            return Err(refuse_delegate());
        };
        if dex.string(method_id.name_idx) != Some("<init>")
            || !proto_is_void_no_params(dex, u32::from(method_id.proto_idx))
            || method.code_off == 0
        {
            return Err(refuse_delegate());
        }
        let Some(code): Option<&CodeItem> = dex.code_items.get(&method.code_off) else {
            return Err(refuse_delegate());
        };
        if !code.tries.is_empty() {
            return Err(refuse_delegate());
        }
        let instructions: Vec<&Instruction> = code
            .instructions
            .iter()
            .filter(|instruction| !instruction.is_payload())
            .collect();
        // Exactly: invoke-super/-direct to AppComponentFactory's own
        // no-arg <init>, then return-void. Anything else (a wider
        // body, a different callee) is real behaviour this proof
        // does not cover.
        let Some((ReferenceKind::Method, referenced)) = instructions.first().and_then(|first| {
            (instructions.len() == 2
                && matches!(first.opcode, INVOKE_DIRECT | INVOKE_SUPER)
                && instructions[1].opcode == RETURN_VOID)
                .then_some(first.reference)
                .flatten()
        }) else {
            return Err(refuse_delegate());
        };
        if !method_is_super_init(dex, referenced) {
            return Err(refuse_delegate());
        }
    }
    Ok(CORE_COMPONENT_FACTORY_BINARY_NAME.to_owned())
}

/// Smali descriptor of a class from its disassembled file path
/// (`dev/nexora/runtime/Probe.smali` →
/// `Ldev/nexora/runtime/Probe;`).
fn smali_class_descriptor(relative: &Path) -> Result<String> {
    let stem = relative
        .to_str()
        .ok_or_else(|| refuse("invalid smali path"))?
        .strip_suffix(".smali")
        .ok_or_else(|| refuse("invalid smali path"))?;
    Ok(format!("L{stem};"))
}

/// Every type descriptor a Smali source references (`L…;` tokens):
/// superclass, interfaces, field and method types, and every type,
/// field and method operand in the code. The scan is deliberately
/// textual and over-inclusive — a descriptor that only appears in a
/// string constant still pulls its class into the closure, which is
/// the safe direction: the closure must never MISS a class the
/// exempt code can resolve at runtime. References to classes
/// outside the units (framework, stub) never resolve to a defined
/// class, so they cannot pull anything in.
fn smali_type_references(source: &str) -> BTreeSet<String> {
    let mut references = BTreeSet::new();
    let bytes = source.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'L' {
            index += 1;
            continue;
        }
        let mut end = index + 1;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric()
                || bytes[end] == b'/'
                || bytes[end] == b'_'
                || bytes[end] == b'$')
        {
            end += 1;
        }
        if end > index + 1 && end < bytes.len() && bytes[end] == b';' {
            references.insert(source[index..=end].to_owned());
            index = end + 1;
        } else {
            index += 1;
        }
    }
    references
}

/// Transitive closure of app classes reachable from `roots` over the
/// disassembled Smali of the units: a class is in the closure when a
/// class already in it references it and it is defined in one of the
/// units. Every root must be defined in the units — a launcher
/// activity the DEX does not define cannot be exempted, and the run
/// fails closed with its name instead of shipping an APK that
/// cannot boot on API 24–27.
fn launcher_exempt_closure(
    directories: &[PathBuf],
    roots: &BTreeSet<String>,
) -> Result<BTreeSet<String>> {
    let mut defined: BTreeSet<String> = BTreeSet::new();
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for directory in directories {
        for (relative, source) in runtime_smali::source_inventory(directory)? {
            let descriptor = smali_class_descriptor(&relative)?;
            defined.insert(descriptor.clone());
            graph.insert(descriptor, smali_type_references(&source));
        }
    }
    for root in roots {
        if !defined.contains(root) {
            return Err(refuse(&format!(
                "launcher activity {root} is not defined in any DEX unit; it cannot be exempted from packing for minSdk 24-27"
            )));
        }
    }
    let mut closure: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<String> = roots.iter().cloned().collect();
    while let Some(current) = queue.pop() {
        if !closure.insert(current.clone()) {
            continue;
        }
        if let Some(references) = graph.get(&current) {
            for next in references {
                if defined.contains(next) && !closure.contains(next) {
                    queue.push(next.clone());
                }
            }
        }
    }
    Ok(closure)
}

fn append_component(output: &mut Vec<u8>, component: &[u8]) {
    output.extend_from_slice(&(component.len() as u64).to_le_bytes());
    output.extend_from_slice(component);
}

fn assemble_verified(
    tools: &SmaliTools,
    source: &Path,
    built: &Path,
    verification: &Path,
) -> Result<Vec<u8>> {
    // The comparison is label- and method-order-normalized: generated
    // Smali (the packer's stub/loader) uses named labels and file method
    // order, and baksmali renders offset labels in DEX method order —
    // neither spelling changes the code, so the check compares the
    // normalized form on both sides (see `normalized_inventory`).
    let expected = runtime_smali::normalized_inventory(source)?;
    tools.assemble(source, built)?;
    tools.disassemble(built, verification)?;
    let actual = runtime_smali::normalized_inventory(verification)?;
    if actual != expected {
        // Diagnostic: name the files that differ (and the first
        // differing line of the first one) so a round-trip failure
        // can be triaged without re-running the whole protect.
        let mut differing: Vec<String> = Vec::new();
        for key in expected
            .keys()
            .chain(actual.keys())
            .collect::<BTreeSet<_>>()
        {
            if expected.get(key) != actual.get(key) {
                differing.push(key.display().to_string());
            }
        }
        let mut detail = String::new();
        if let Some(first) = differing.first() {
            let first_path = Path::new(first);
            let expected_text = expected.get(first_path).map_or("<missing>", String::as_str);
            let actual_text = actual.get(first_path).map_or("<missing>", String::as_str);
            for (index, (expected_line, actual_line)) in
                expected_text.lines().zip(actual_text.lines()).enumerate()
            {
                if expected_line != actual_line {
                    detail = format!(
                        " first difference in {first} line {}:\n  expected: {expected_line}\n  actual:   {actual_line}",
                        index + 1
                    );
                    break;
                }
            }
            if detail.is_empty() {
                detail = format!(
                    " first differing file: {first} (line counts differ: {} vs {})",
                    expected_text.lines().count(),
                    actual_text.lines().count()
                );
            }
        }
        return Err(refuse(&format!(
            "smali round-trip altered declarations or instructions outside the plan; differing files: {}{}",
            differing.join(", "),
            detail
        )));
    }
    runtime_smali::read_bounded(built, MAX_DEX_BYTES)
}

fn verify_runtime_output(
    source: &Path,
    output: &Path,
    replacements: &BTreeMap<String, Vec<u8>>,
    additions: &BTreeMap<String, Vec<u8>>,
    deletions: &BTreeSet<String>,
) -> Result<()> {
    verify_apk_structure(output)?;
    let original = read_zip_directory(source)?;
    let built = read_zip_directory(output)?;
    for name in deletions {
        if built.entries.iter().any(|entry| entry.name == *name) {
            return Err(refuse(&format!(
                "deleted entry '{name}' is still present in the staged APK"
            )));
        }
    }
    let mut dex = Vec::new();
    let mut observed = BTreeSet::new();
    for entry in &built.entries {
        if is_legacy_signature_entry(&entry.name) {
            return Err(refuse("stale APK signature"));
        }
        if let Some(expected) = replacements
            .get(&entry.name)
            .or_else(|| additions.get(&entry.name))
        {
            // Native containers aggregate many libraries and can
            // exceed the single-entry 64 MiB bound (round 11 B1).
            // Cap by the expected payload itself (containers
            // aggregate libraries and exceed the single-entry
            // bound; opaque names carry no marker to key on).
            let cap = expected.len().max(64 * 1024 * 1024);
            let actual = read_decoded_entry(output, entry, cap)?;
            if &actual != expected {
                return Err(refuse("final runtime payload differs from verified input"));
            }
            observed.insert(entry.name.clone());
        } else {
            let before = original
                .entries
                .iter()
                .find(|e| e.name == entry.name)
                .ok_or_else(|| refuse("unexpected output entry"))?;
            verify_preserved_entry_payload(source, before, output, entry)?;
        }
        if canonical_dex_index(&entry.name).is_some() {
            dex.push(DexInput {
                name: entry.name.clone(),
                bytes: read_decoded_entry(output, entry, MAX_DEX_BYTES)?,
            });
        }
    }
    let expected_count = original
        .entries
        .iter()
        .filter(|e| !is_legacy_signature_entry(&e.name))
        .count()
        - deletions.len()
        + additions.len();
    if observed.len() != replacements.len() + additions.len()
        || built.entries.len() != expected_count
    {
        return Err(refuse("runtime APK inventory mismatch"));
    }
    MultiDexSet::parse(dex).map_err(|_| refuse("final runtime multidex validation failed"))?;
    Ok(())
}

pub(crate) fn read_runtime_dex(
    path: &Path,
    directory: &nexora_shield_package::ZipDirectory,
) -> Result<MultiDexSet> {
    let mut units = Vec::new();
    let mut total = 0usize;
    for entry in &directory.entries {
        if canonical_dex_index(&entry.name).is_none() {
            continue;
        }
        let bytes = read_decoded_entry(path, entry, MAX_DEX_BYTES)?;
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| refuse("DEX budget overflow"))?;
        if total > MAX_TOTAL_DEX_BYTES {
            return Err(refuse("DEX memory budget exceeded"));
        }
        units.push(DexInput {
            name: entry.name.clone(),
            bytes,
        });
    }
    MultiDexSet::parse(units).map_err(|_| refuse("invalid runtime DEX input"))
}

fn binding_identity(
    dex: &nexora_shield_dex::DexFile,
    index: u32,
) -> Result<(String, String, usize)> {
    let encoded = dex
        .encoded_method(index)
        .ok_or_else(|| refuse("selected runtime method is not defined"))?;
    if encoded.access_flags & 0x8 == 0
        || encoded.access_flags & (0x20 | 0x100 | 0x400 | 0x20000) != 0
    {
        return Err(refuse(
            "runtime method must be static, executable and unsynchronized",
        ));
    }
    let method = &dex.methods[index as usize];
    let proto = &dex.protos[usize::from(method.proto_idx)];
    let owner = dex
        .type_descriptor(u32::from(method.class_idx))
        .ok_or_else(|| refuse("invalid runtime owner"))?
        .to_owned();
    if !owner[1..owner.len() - 1]
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/_$".contains(&b))
    {
        return Err(refuse("unsupported runtime class path"));
    }
    let name = dex
        .method_name(index)
        .ok_or_else(|| refuse("invalid runtime method name"))?;
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_$".contains(&b))
    {
        return Err(refuse("unsupported runtime method name"));
    }
    let mut signature = format!("{name}(");
    for parameter in &proto.parameters {
        signature.push_str(
            dex.type_descriptor(u32::from(*parameter))
                .ok_or_else(|| refuse("invalid parameter"))?,
        );
    }
    signature.push(')');
    let return_type = dex
        .type_descriptor(proto.return_type_idx)
        .ok_or_else(|| refuse("invalid return type"))?;
    signature.push_str(return_type);
    Ok((owner, signature, proto.parameters.len()))
}
fn protect_binding(
    dex: &nexora_shield_dex::DexFile,
    index: u32,
    slot: u32,
    image: &mut RuntimeImage,
    diversity: Option<&mut diversity::RuntimeDiversity>,
) -> Result<RuntimeEntryKind> {
    // The classifier must agree with `binding_identity` (and with the
    // eligibility selection in `plan_runtime_selection`):
    // the runtime binds static, executable, unsynchronized methods
    // only. Classifying by body shape alone would select an instance
    // `String()` getter here and let the selector refuse it later,
    // failing the whole protect — an instance method is ineligible,
    // never an error.
    let encoded = dex
        .encoded_method(index)
        .ok_or_else(|| refuse("selected runtime method is not defined"))?;
    if encoded.access_flags & 0x8 == 0
        || encoded.access_flags & (0x20 | 0x100 | 0x400 | 0x20000) != 0
    {
        return Err(refuse(
            "runtime method must be static, executable and unsynchronized",
        ));
    }
    if let Some(kind) = constants::protect_literal(dex, index, slot, image)? {
        return Ok(kind);
    }
    let method = &dex.methods[index as usize];
    let proto = &dex.protos[usize::from(method.proto_idx)];
    let return_type = dex
        .type_descriptor(proto.return_type_idx)
        .ok_or_else(|| refuse("invalid return type"))?;
    let kind = if return_type == "Ljava/lang/String;" && proto.parameters.is_empty() {
        let code = dex
            .code_for_method(index)
            .ok_or_else(|| refuse("missing string method code"))?;
        let instructions = &code.instructions;
        if !code.tries.is_empty()
            || instructions.len() != 2
            || !matches!(instructions[0].opcode, 0x1a | 0x1b)
            || instructions[1].opcode != 0x11
            || code.insns[0] >> 8 != code.insns[instructions[1].offset as usize] >> 8
        {
            return Err(refuse(
                "string runtime currently requires a literal-only return method",
            ));
        }
        let Some((ReferenceKind::String, string)) = instructions[0].reference else {
            return Err(refuse("invalid string reference"));
        };
        image
            .protect_string(
                slot,
                dex.string(string)
                    .ok_or_else(|| refuse("invalid string value"))?,
            )
            .map_err(|_| refuse("runtime string protection failed"))?;
        RuntimeEntryKind::String
    } else if return_type == "I"
        && proto.parameters.len() <= 16
        && proto
            .parameters
            .iter()
            .all(|t| dex.type_descriptor(u32::from(*t)) == Some("I"))
    {
        let lowered = DexLowerer::lower(
            dex,
            index,
            EligibilityPolicy {
                allow_calls: false,
                allow_fields: false,
                allow_exceptions: false,
                ..EligibilityPolicy::default()
            },
        )
        .map_err(|_| refuse("selected integer method is not VM eligible"))?;
        if let Some(diversity) = diversity {
            let (owner, signature, _) = binding_identity(dex, index)?;
            diversity.protect_vm(slot, &format!("{owner}#{signature}"), &lowered, image)?;
        } else {
            image.protect_int_vm(slot, &lowered).map_err(|_| {
                refuse("selected VM method exceeds the supported pure integer contract")
            })?;
        }
        RuntimeEntryKind::IntVm
    } else {
        return Err(refuse(
            "selected method signature is not supported by the Android runtime",
        ));
    };
    Ok(kind)
}

type RuntimePayloads = BTreeMap<String, Vec<u8>>;

/// Load and fingerprint-check the native runtime libraries for
/// `abis` — exactly the shipped set, never a superset. Each library
/// must carry the frozen runtime commitment marker exactly once,
/// carry no static JNI exports and expose `JNI_OnLoad` (round 11
/// Fase C tarea 2: the natives are registered with
/// `RegisterNatives`, so there is no static `Java_*` surface left
/// to check — the registered table is asserted by the
/// `shield-native` unit tests and proven at runtime by the Phase O
/// boot/JNI jobs), and must not be a host-linked library
/// (`libc.so.6`): a host x86-64 `.so` is refused here, never
/// packaged as an Android runtime.
fn native_inputs_for(
    native_directory: &Path,
    fingerprint: &str,
    abis: &BTreeSet<AndroidAbi>,
) -> Result<(RuntimePayloads, BTreeMap<String, String>)> {
    let marker = format!("NEXORA_RUNTIME_V1:{fingerprint}");
    let mut additions = BTreeMap::new();
    let mut native_hashes = BTreeMap::new();
    for abi in abis.iter().copied() {
        let name = abi.library_entry();
        let path = native_directory
            .join(abi.name())
            .join(RUNTIME_LIBRARY_FILE_NAME);
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file() || metadata.len() > 64 * 1024 * 1024 {
            return Err(refuse("invalid native runtime input"));
        }
        let bytes = runtime_smali::read_bounded(&path, 64 * 1024 * 1024)?;
        let exports = crate::android_jni::inspect_native_elf(&bytes, &name)?;
        // Round 11 Fase C tarea 2: the runtime `.so` exports no
        // static `Java_*` symbols — `JNI_OnLoad` registers the
        // natives with `RegisterNatives`. The static check is
        // therefore the absence of static JNI exports plus the
        // presence of `JNI_OnLoad`; the registered table itself
        // is asserted by the `shield-native` unit tests and
        // proven at runtime by the Phase O boot/JNI jobs.
        let policy = nexora_shield_native::ExportPolicy::default();
        if !policy.is_satisfied_by(&exports.static_jni, exports.has_jni_onload) {
            return Err(refuse("native runtime JNI contract mismatch"));
        }
        if !bytes.windows(marker.len()).any(|w| w == marker.as_bytes())
            || bytes.windows(10).any(|w| w == b"libc.so.6\0")
        {
            return Err(refuse(
                "native runtime build binding or Android target mismatch",
            ));
        }
        native_hashes.insert(
            abi.name().to_owned(),
            nexora_shield_crypto::hex_lower(&nexora_shield_crypto::sha256(&bytes)),
        );
        additions.insert(name, bytes);
    }
    Ok((additions, native_hashes))
}

/// Whether an APK entry name is a real native library under
/// `lib/<abi>/`: a `.so` file (extension case-insensitive, as
/// the foreign-library inventory treats it) with a non-empty
/// file name below the ABI directory. Bare directory entries
/// (`lib/`, `lib/arm64-v8a/`) and non-`.so` files are not ABI
/// presences. Returns the ABI directory name.
pub(crate) fn native_library_abi(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("lib/")?;
    let (abi, file) = rest.split_once('/')?;
    if abi.is_empty() || file.is_empty() || file.ends_with('/') {
        return None;
    }
    let base = file.rsplit('/').next().unwrap_or("");
    // `.so` alone is an extension with no library name.
    if base.len() <= 3 || !base.to_ascii_lowercase().ends_with(".so") {
        return None;
    }
    Some(abi)
}

/// ABIs really present in an APK entry inventory: the
/// `lib/<abi>/` directories carrying at least one `.so` (see
/// `native_library_abi`). A `.so` under an ABI outside
/// `{arm64-v8a, armeabi-v7a, x86_64, x86}` is refused with a
/// specific reason; non-`.so` entries under `lib/` carry no ABI
/// and are ignored, whatever directory they sit in.
fn abis_in_names<'a>(names: impl Iterator<Item = &'a str>) -> Result<BTreeSet<AndroidAbi>> {
    let mut abis = BTreeSet::new();
    for name in names {
        let Some(abi) = native_library_abi(name) else {
            continue;
        };
        let abi = AndroidAbi::from_name(abi).ok_or_else(|| {
            refuse(&format!(
                "input APK contains ABI '{abi}' without a matching runtime; supported ABIs are arm64-v8a, armeabi-v7a, x86_64 and x86"
            ))
        })?;
        abis.insert(abi);
    }
    Ok(abis)
}

/// The shipped ABI set for an input inventory: the present ABIs,
/// or exactly `AndroidAbi::DEFAULT_WHEN_NO_NATIVE` when the
/// input carries no native libraries (see the policy on
/// `AndroidAbi`). Pure over entry names so the policy is
/// unit-testable without an APK fixture.
fn resolve_input_abis<'a>(names: impl Iterator<Item = &'a str>) -> Result<BTreeSet<AndroidAbi>> {
    let abis = abis_in_names(names)?;
    if abis.is_empty() {
        Ok(BTreeSet::from([AndroidAbi::DEFAULT_WHEN_NO_NATIVE]))
    } else {
        Ok(abis)
    }
}

/// One third-party native library carried through the protection
/// unchanged (round 5, analyst 3 — universal-protector passthrough).
///
/// A foreign library is any `lib/<abi>/*.so` entry of the input APK
/// that is NOT the Shield runtime library
/// (`libnexora_runtime.so`): the app's own `.so` files, shipped
/// byte-identical and bound into the integrity manifest like every
/// other entry. The record is what the evidence carries (entry, ABI,
/// SHA-256 digest, size, ELF class/machine), so the evidence document
/// can never disagree with the final APK: `final_verify` recomputes
/// this inventory from the finished APK and compares it record for
/// record against the staged evidence.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ForeignNativeLibrary {
    /// APK entry name, e.g. `lib/arm64-v8a/libfoo.so`.
    pub entry: String,
    /// ABI directory name, e.g. `arm64-v8a`.
    pub abi: String,
    /// SHA-256 (hex, lowercase) of the decoded plaintext `.so`
    /// bytes (round 11 Fase B: the plaintext digest — for a
    /// protected library it is verified against the decrypted
    /// bytes at runtime in B2; `final_verify` checks it against
    /// the container directory without decrypting).
    pub sha256: String,
    /// Decoded plaintext size in bytes.
    pub size_bytes: u64,
    /// ELF `e_ident[EI_CLASS]` (1 = 32-bit, 2 = 64-bit).
    pub elf_class: u8,
    /// ELF `e_machine` (183 = `AArch64`, 62 = `x86-64`, 40 = `ARM`, 3 = `x86`).
    pub elf_machine: u16,
    /// Effective SONAME (`DT_SONAME`, or the file name when the ELF
    /// carries none): the name the linker resolves this library by.
    pub soname: String,
    /// `DT_NEEDED` names from the ELF, in ELF order.
    pub dt_needed: Vec<String>,
    /// Whether this library is sealed into the per-ABI native
    /// container instead of shipping in `lib/<abi>/` (round 11
    /// Fase B). `false` is the round-5 passthrough: byte-identical
    /// in `lib/<abi>/`, still in the integrity manifest, still
    /// checked record by record by `final_verify`.
    pub protected: bool,
    /// Why this selection was made (evidence): `default-protect-all`,
    /// `user-selected-protect`, `user-selected-exclude`,
    /// `profile-passthrough-standard-custom`, or
    /// `unprotected-passthrough` (no encryption plan attached).
    pub selection_reason: String,
    /// The protector's suggested own/third-party classification
    /// (`own` / `third-party`, or `unknown` when no plan computed
    /// one). A suggestion only — `selection_reason` records the
    /// decision that actually governed.
    pub suggested_classification: String,
    /// SHA-256 (hex, lowercase) of the sealed blob in the native
    /// container, when protected. `final_verify` recomputes it
    /// from the final APK's container directory without
    /// decrypting anything.
    pub ciphertext_sha256: Option<String>,
    /// Native container asset holding this library, when protected.
    pub container_entry: Option<String>,
    /// Position in the per-ABI `DT_NEEDED` topological order over
    /// the FULL graph (selected and unselected libraries), when
    /// the graph was validated for encryption. `None` on the
    /// passthrough lane.
    pub load_order_index: Option<u32>,
}

/// Inventory every foreign native library in an APK, validating each
/// one structurally (see `validate_foreign_library_bytes`).
///
/// A `lib/<abi>/*.so` for an ABI outside `AndroidAbi::from_name`
/// is refused with a specific reason — the passthrough never silently
/// drops an ABI the app ships. The Shield runtime library itself is
/// not foreign (it is built and added by staging) and is skipped
/// here; an input that already carries it is refused later by the
/// hook-site collision check. Non-`.so` entries under `lib/` are
/// ignored (they are not loadable libraries); a bare `lib/` directory
/// entry carries no ABI and is ignored too.
///
/// The returned list is sorted by entry name, so the evidence order
/// is deterministic and comparable record-for-record.
///
/// # Errors
/// Rejects an unknown ABI, an unreadable entry, and any foreign
/// library that fails structural ELF validation (corrupt/truncated).
pub fn foreign_native_libraries(path: &Path) -> Result<Vec<ForeignNativeLibrary>> {
    let directory = read_zip_directory(path)?;
    let mut libraries = Vec::new();
    for entry in &directory.entries {
        // Only a real `lib/<abi>/*.so` is a foreign library (see
        // `native_library_abi`): bare directory entries and
        // non-`.so` files under `lib/` are ignored, whatever
        // directory they sit in — they are not an ABI presence
        // and Android never loads them. The extension match is
        // case-insensitive on purpose: the Android linker loads
        // `libfoo.so`, and a `LIBFOO.SO` entry must be
        // inventoried and validated like one, never silently
        // skipped as "not a library".
        let Some(abi_name) = native_library_abi(&entry.name) else {
            continue;
        };
        let abi = AndroidAbi::from_name(abi_name).ok_or_else(|| {
            refuse(&format!(
                "input APK contains ABI '{abi_name}' without a matching runtime; supported ABIs are arm64-v8a, armeabi-v7a, x86_64 and x86"
            ))
        })?;
        if entry
            .name
            .rsplit('/')
            .next()
            .is_some_and(|file| file == RUNTIME_LIBRARY_FILE_NAME)
        {
            continue;
        }
        let bytes = read_decoded_entry(path, entry, 64 * 1024 * 1024)?;
        let (elf_class, elf_machine) = validate_foreign_library_bytes(&bytes, abi)?;
        // Round 11 Fase B: read the dynamic-linking facts the
        // `DT_NEEDED` graph needs. A structurally valid ELF whose
        // dynamic section cannot be resolved refuses here,
        // fail-closed, naming the entry.
        let dynamic = elf_dynamic_info(&bytes).map_err(|error| {
            refuse(&format!(
                "foreign native library '{}' dynamic section cannot be read: {error}",
                entry.name
            ))
        })?;
        let soname = effective_soname(&entry.name, &dynamic);
        let size_bytes = u64::try_from(bytes.len())
            .map_err(|_| refuse("foreign native library exceeds host size limits"))?;
        libraries.push(ForeignNativeLibrary {
            entry: entry.name.clone(),
            abi: abi.name().to_owned(),
            sha256: hex_lower(&sha256(&bytes)),
            size_bytes,
            elf_class,
            elf_machine,
            soname,
            dt_needed: dynamic.dt_needed,
            // Inventory records are passthrough by default; the
            // encryption plan (when attached) rewrites these at
            // staging time. `suggested_classification` stays
            // `unknown` until a plan computes the heuristic.
            protected: false,
            selection_reason: "unprotected-passthrough".to_owned(),
            suggested_classification: "unknown".to_owned(),
            ciphertext_sha256: None,
            container_entry: None,
            load_order_index: None,
        });
    }
    libraries.sort_by(|left, right| left.entry.cmp(&right.entry));
    Ok(libraries)
}

/// Recompute the foreign-library state of an APK and compare it
/// record-for-record against the staged evidence. The final-verify
/// stage calls this on the finished APK: a library dropped, added,
/// renamed or changed after staging fails closed here, so the
/// evidence can never disagree with the shipped APK.
///
/// Round 11 Fase B splits the comparison in two, without ever
/// decrypting: unselected (passthrough) libraries must be present
/// in `lib/<abi>/` with identical core fields (entry, ABI,
/// plaintext digest and size, ELF class/machine, SONAME,
/// `DT_NEEDED`); selected (protected) libraries must be ABSENT from
/// `lib/` and present, in load order, in their per-ABI native
/// container, whose cleartext skeleton (blob count, lengths and
/// ciphertext digests in load order) must match the evidence
/// record for record; the directory itself is sealed and its
/// plaintext digest/SONAME/`DT_NEEDED` truth is verified at pack
/// time and at runtime, not here. The selection reason, the suggested
/// classification and the full-graph load-order index are
/// evidence-only fields (they describe the protect-time decision,
/// not bytes in the final APK) and are not compared against the
/// recomputed inventory.
///
/// # Errors
/// Rejects an unreadable APK, a structurally invalid foreign
/// library or container, and any difference from the expected
/// inventory.
#[allow(clippy::too_many_lines)] // one coherent evidence comparison
pub fn verify_foreign_libraries(apk: &Path, expected: &[ForeignNativeLibrary]) -> Result<()> {
    let mismatch = "foreign native libraries in the final APK differ from the staged evidence; a third-party library was dropped, added or changed after staging";
    let actual = foreign_native_libraries(apk)?;
    // Passthrough subset: same records, core fields compared.
    let expected_plain: Vec<&ForeignNativeLibrary> =
        expected.iter().filter(|record| !record.protected).collect();
    if actual.len() != expected_plain.len() {
        return Err(refuse(mismatch));
    }
    for expected_record in &expected_plain {
        let actual_record = actual
            .iter()
            .find(|record| record.entry == expected_record.entry)
            .ok_or_else(|| refuse(mismatch))?;
        if actual_record.abi != expected_record.abi
            || actual_record.sha256 != expected_record.sha256
            || actual_record.size_bytes != expected_record.size_bytes
            || actual_record.elf_class != expected_record.elf_class
            || actual_record.elf_machine != expected_record.elf_machine
            || actual_record.soname != expected_record.soname
            || actual_record.dt_needed != expected_record.dt_needed
            || expected_record.ciphertext_sha256.is_some()
            || expected_record.container_entry.is_some()
        {
            return Err(refuse(mismatch));
        }
    }
    // Protected subset, grouped by ABI.
    let mut protected_by_abi: BTreeMap<&str, Vec<&ForeignNativeLibrary>> = BTreeMap::new();
    for record in expected.iter().filter(|record| record.protected) {
        if actual
            .iter()
            .any(|candidate| candidate.entry == record.entry)
        {
            return Err(refuse(mismatch));
        }
        if record.ciphertext_sha256.is_none() || record.container_entry.is_none() {
            return Err(refuse(mismatch));
        }
        protected_by_abi
            .entry(record.abi.as_str())
            .or_default()
            .push(record);
    }
    // Container asset names come from the staged evidence
    // records themselves (opaque per-build names in production;
    // the records are the authority, not a name recipe).
    let expected_assets: BTreeSet<String> = expected
        .iter()
        .filter(|record| record.protected)
        .filter_map(|record| record.container_entry.clone())
        .collect();
    // Stray-container sweep by content, not name: opaque names
    // carry no marker, so any asset whose header is a native
    // container must be an expected one (legacy revealing names
    // are refused outright when unexpected).
    let directory = read_zip_directory(apk)?;
    for entry in &directory.entries {
        if expected_assets.contains(&entry.name) {
            continue;
        }
        if is_native_container_asset(&entry.name) {
            return Err(refuse(mismatch));
        }
        if nexora_shield_crypto::is_opaque_asset_path(&entry.name)
            && (18..=512 * 1024 * 1024).contains(&u64::from(entry.uncompressed_size))
        {
            // Header probe on opaque-shaped assets only (a stray
            // production container is opaque-shaped; legacy names
            // are refused above; anything else is pinned by the
            // guard inventory). A packed DEX unit or the sealed
            // guard cannot match the section magic (see
            // `is_native_container_bytes`).
            let bytes = read_decoded_entry(apk, entry, 512 * 1024 * 1024)?;
            if crate::native_container::is_native_container_bytes(&bytes) {
                return Err(refuse(mismatch));
            }
        }
    }
    if protected_by_abi.is_empty() {
        return Ok(());
    }
    for (abi, records) in &protected_by_abi {
        let asset = records[0]
            .container_entry
            .clone()
            .ok_or_else(|| refuse(mismatch))?;
        let entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == asset)
            .ok_or_else(|| refuse(mismatch))?;
        // 512 MiB decoded cap: a container holds whole libraries
        // (each ≤ 64 MiB by the inventory cap); the cap only
        // bounds the host read, the digests below do the proving.
        let bytes = read_decoded_entry(apk, entry, 512 * 1024 * 1024)?;
        // The directory is sealed: host verification pins the
        // cleartext skeleton (entry count, blob ranges and
        // ciphertext digests in load order) against the staged
        // evidence. The digests pin the exact sealed blobs
        // staging produced for this ABI; entry/SONAME/plaintext
        // truth is inside the sealed directory, opened at pack
        // time (round-trip proof) and at runtime before loading.
        let skeleton = parse_native_container_skeleton(&bytes)
            .map_err(|error| refuse(&format!("{mismatch} ({error})")))?;
        if skeleton.blob_ranges.len() != records.len() {
            return Err(refuse(mismatch));
        }
        // The skeleton order must be the expected selected
        // subsequence of the full-graph load order.
        let mut ordered: Vec<&ForeignNativeLibrary> = records.clone();
        ordered.sort_by_key(|record| record.load_order_index.unwrap_or(u32::MAX));
        for ((digest, expected_record), (start, end)) in skeleton
            .ciphertext_sha256
            .iter()
            .zip(&ordered)
            .zip(&skeleton.blob_ranges)
        {
            // The ciphertext digest is recomputed over the blob
            // bytes themselves — hashing ciphertext is not
            // decrypting, and it is what pins the sealed bytes to
            // the evidence (a flipped ciphertext byte fails here
            // even though the skeleton still parses).
            if sha256(&bytes[*start..*end]) != *digest {
                return Err(refuse(mismatch));
            }
            if expected_record.abi != *abi
                || expected_record.ciphertext_sha256.as_deref() != Some(hex_lower(digest).as_str())
                || expected_record.container_entry.as_deref() != Some(asset.as_str())
            {
                return Err(refuse(mismatch));
            }
        }
    }
    Ok(())
}

/// One library's resolved encryption decision (round 11 Fase B,
/// tarea 1): what staging must do with it and why. Merged into the
/// staged `ForeignNativeLibrary` evidence records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeLibraryDecision {
    /// Full APK entry name.
    pub entry: String,
    /// ABI directory name.
    pub abi: String,
    /// Whether the library is sealed into the native container.
    pub protected: bool,
    /// Why: `default-protect-all`, `user-selected-protect`,
    /// `user-selected-exclude` or
    /// `profile-passthrough-standard-custom`.
    pub reason: String,
    /// Suggested own/third-party classification (`own` /
    /// `third-party`): a heuristic suggestion, never the decision.
    pub suggested_classification: String,
    /// Position in the per-ABI full-graph topological order, when
    /// the ABI's graph was validated (some library protected).
    pub load_order_index: Option<u32>,
}

/// The encrypted-native-library plan attached to a runtime plan
/// (round 11 Fase B, tarea 1): per-library decisions plus, per
/// ABI with at least one protected library, the container entries
/// in `DT_NEEDED` load order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeEncryptionPlan {
    /// One decision per foreign library in the input inventory.
    pub decisions: Vec<NativeLibraryDecision>,
    /// ABI → protected entries in container load order (the
    /// selected subsequence of the full topological order).
    pub containers: BTreeMap<String, Vec<String>>,
}

impl NativeEncryptionPlan {
    /// The decision for one `(entry, ABI)`, when planned.
    #[must_use]
    pub fn decision_for(&self, entry: &str, abi: &str) -> Option<&NativeLibraryDecision> {
        self.decisions
            .iter()
            .find(|decision| decision.entry == entry && decision.abi == abi)
    }

    /// Number of libraries selected for protection.
    #[must_use]
    pub fn protected_count(&self) -> usize {
        self.decisions
            .iter()
            .filter(|decision| decision.protected)
            .count()
    }
}

/// Resolve the per-library encryption decisions for one run
/// (round 11 Fase B, tarea 1, PLAN §4.2 point 8 + §12.2):
///
/// * `gate_encrypts` is the profile gate — true only for
///   Hardened/Maximum. When false (Standard/Custom), every library
///   is passthrough with reason
///   `profile-passthrough-standard-custom`, whatever the selection
///   says (the round-5 behaviour, §12.2).
/// * When the gate encrypts, an explicit user decision wins
///   (`user-selected-protect` / `user-selected-exclude`); an
///   unlisted library is protected by default
///   (`default-protect-all`).
///
/// For every ABI carrying at least one protected library, the
/// `DT_NEEDED` graph over the FULL inventory of that ABI is
/// validated and ordered (see `native_container` module docs for
/// the reconciled rule); the container order is the protected
/// subsequence. ABIs with no protected library skip graph
/// validation and keep passthrough load order `None`.
///
/// # Errors
/// Refuses a selection naming a library outside the inventory,
/// and any graph refusal (missing non-system dependency, cycle,
/// ambiguous SONAME) with its exact reason.
pub fn plan_native_encryption(
    inventory: &[ForeignNativeLibrary],
    gate_encrypts: bool,
    selection: Option<&NativeLibrarySelection>,
    application_id: &str,
) -> Result<NativeEncryptionPlan> {
    if let Some(selection) = selection {
        let known: Vec<(String, String)> = inventory
            .iter()
            .map(|record| (record.entry.clone(), record.abi.clone()))
            .collect();
        validate_selection_against(selection, &known)
            .map_err(|error| refuse(&error.to_string()))?;
    }
    let mut decisions: Vec<NativeLibraryDecision> = Vec::with_capacity(inventory.len());
    for record in inventory {
        let suggested = suggest_classification(&record.entry, application_id);
        let (protected, reason) = if gate_encrypts {
            match selection.and_then(|sel| sel.decision(&record.entry, &record.abi)) {
                Some(true) => (true, "user-selected-protect".to_owned()),
                Some(false) => (false, "user-selected-exclude".to_owned()),
                None => (true, "default-protect-all".to_owned()),
            }
        } else {
            (false, "profile-passthrough-standard-custom".to_owned())
        };
        decisions.push(NativeLibraryDecision {
            entry: record.entry.clone(),
            abi: record.abi.clone(),
            protected,
            reason,
            suggested_classification: suggested.as_str().to_owned(),
            load_order_index: None,
        });
    }
    // Per-ABI graph validation + order, only where encryption is
    // actually happening.
    let mut containers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut abis: BTreeSet<String> = BTreeSet::new();
    for decision in &decisions {
        if decision.protected {
            abis.insert(decision.abi.clone());
        }
    }
    for abi in &abis {
        let nodes: Vec<NativeLibraryNode> = inventory
            .iter()
            .filter(|record| &record.abi == abi)
            .map(|record| NativeLibraryNode {
                entry: record.entry.clone(),
                abi: record.abi.clone(),
                soname: record.soname.clone(),
                dt_needed: record.dt_needed.clone(),
            })
            .collect();
        let order = native_load_order(&nodes).map_err(|error| refuse(&error.to_string()))?;
        let mut container_entries: Vec<String> = Vec::new();
        for (position, node_index) in order.iter().enumerate() {
            let node = &nodes[*node_index];
            if let Some(decision) = decisions
                .iter_mut()
                .find(|decision| decision.entry == node.entry && &decision.abi == abi)
            {
                decision.load_order_index =
                    Some(u32::try_from(position).map_err(|_| refuse("too many native libraries"))?);
                if decision.protected {
                    container_entries.push(node.entry.clone());
                }
            }
        }
        containers.insert(abi.clone(), container_entries);
    }
    Ok(NativeEncryptionPlan {
        decisions,
        containers,
    })
}

/// Structural ELF check for one foreign library: enough to prove the
/// file is a loadable shared object for its ABI, without executing
/// anything (there is no emulator in this VM; the check is
/// structural, by design).
///
/// Verified: ELF magic, little-endian data, version, `ET_DYN` type
/// (a `.so` is a shared object, never an executable or relocatable),
/// `e_machine` equal to the ABI's machine, `e_ident[EI_CLASS]` equal
/// to the ABI's class, a header of the right size, at least one
/// program header fully inside the file, and — when a section header
/// table is present — section headers fully inside the file. A file
/// that is truncated, has the wrong machine/class, or claims tables
/// beyond its own length is refused, never shipped.
///
/// Returns `(elf_class, elf_machine)` on success.
///
/// # Errors
/// Rejects any structural defect with a reason naming the entry's ABI.
fn validate_foreign_library_bytes(bytes: &[u8], abi: AndroidAbi) -> Result<(u8, u16)> {
    let fail = |reason: &str| {
        refuse(&format!(
            "foreign native library for ABI '{}' is not a valid loadable shared object: {reason}",
            abi.name()
        ))
    };
    if bytes.len() < 52 {
        return Err(fail("truncated ELF header"));
    }
    if &bytes[0..4] != b"\x7fELF" {
        return Err(fail("missing ELF magic"));
    }
    let class = bytes[4];
    if class != abi.elf_class() {
        return Err(fail("ELF class does not match the ABI"));
    }
    if bytes[5] != 1 {
        return Err(fail("ELF data encoding is not little-endian"));
    }
    if bytes[6] != 1 {
        return Err(fail("unsupported ELF version"));
    }
    let read_u16 = |offset: usize| u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
    let read_u32 = |offset: usize| {
        u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ])
    };
    if read_u16(16) != 3 {
        return Err(fail("ELF type is not ET_DYN (shared object)"));
    }
    let machine = read_u16(18);
    if machine != abi.elf_machine() {
        return Err(fail("ELF machine does not match the ABI"));
    }
    if read_u32(20) != 1 {
        return Err(fail("unsupported ELF version"));
    }
    // Header layout differs by class; all offsets below are inside
    // the 52-byte minimum already checked for 32-bit, and the 64-bit
    // header needs 64 bytes.
    let ElfHeaderLayout {
        header_size,
        phentsize,
        shentsize,
        phoff,
        shoff,
        phnum,
        shnum,
        ehsize,
    } = elf_header_layout(bytes, class).map_err(fail)?;
    if ehsize != header_size {
        return Err(fail("ELF header size does not match the ELF class"));
    }
    if phentsize != if class == 2 { 56 } else { 32 } {
        return Err(fail("ELF program header entry size is invalid"));
    }
    if phnum == 0 || phoff == 0 {
        return Err(fail("ELF has no program headers"));
    }
    if elf_table_end(phoff, phnum, phentsize, bytes.len()).is_none() {
        return Err(fail("ELF program header table is truncated"));
    }
    if shoff != 0 {
        if shnum == 0 {
            return Err(fail(
                "ELF has a section header offset but no section headers",
            ));
        }
        if shentsize != if class == 2 { 64 } else { 40 } {
            return Err(fail("ELF section header entry size is invalid"));
        }
        if elf_table_end(shoff, shnum, shentsize, bytes.len()).is_none() {
            return Err(fail("ELF section header table is truncated"));
        }
    }
    Ok((class, machine))
}

/// Class-dependent ELF header fields: the program/section header
/// table offsets and entry sizes sit at different offsets in ELF32
/// and ELF64. Kept apart from `validate_foreign_library_bytes` so
/// the validator stays short enough to read at a glance.
struct ElfHeaderLayout {
    header_size: usize,
    phentsize: usize,
    shentsize: usize,
    phoff: u64,
    shoff: u64,
    phnum: u64,
    shnum: u64,
    ehsize: usize,
}

fn elf_header_layout(
    bytes: &[u8],
    class: u8,
) -> std::result::Result<ElfHeaderLayout, &'static str> {
    let read_u16 = |offset: usize| u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
    let read_u32 = |offset: usize| {
        u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ])
    };
    let read_u64 = |offset: usize| {
        u64::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ])
    };
    if class == 2 {
        if bytes.len() < 64 {
            return Err("truncated ELF64 header");
        }
        Ok(ElfHeaderLayout {
            header_size: 64,
            phentsize: usize::from(read_u16(54)),
            shentsize: usize::from(read_u16(58)),
            phoff: read_u64(32),
            shoff: read_u64(40),
            phnum: u64::from(read_u16(56)),
            shnum: u64::from(read_u16(60)),
            ehsize: usize::from(read_u16(52)),
        })
    } else {
        Ok(ElfHeaderLayout {
            header_size: 52,
            phentsize: usize::from(read_u16(42)),
            shentsize: usize::from(read_u16(46)),
            phoff: u64::from(read_u32(28)),
            shoff: u64::from(read_u32(32)),
            phnum: u64::from(read_u16(44)),
            shnum: u64::from(read_u16(48)),
            ehsize: usize::from(read_u16(40)),
        })
    }
}

/// End offset of an ELF table (`count` entries of `entry_size` bytes
/// at `offset`) inside a file of `file_len` bytes, or `None` when the
/// table overflows or runs past the end of the file. Used by the
/// foreign-library check so a truncated `.so` fails closed instead of
/// being shipped with tables the loader cannot read.
fn elf_table_end(offset: u64, count: u64, entry_size: usize, file_len: usize) -> Option<u64> {
    let entry_size = u64::try_from(entry_size).ok()?;
    let file_len = u64::try_from(file_len).ok()?;
    let end = offset.checked_add(count.checked_mul(entry_size)?)?;
    if end > file_len {
        None
    } else {
        Some(end)
    }
}

/// Pure hook-site collision check (see `validate_executor_hook_sites`).
fn validate_hook_site_names(
    names: &BTreeSet<&str>,
    guard_bound: bool,
    abis: &BTreeSet<AndroidAbi>,
    helper_dex: Option<&str>,
) -> Result<()> {
    let guard_path = apk_guard_path();
    if guard_bound && names.contains(guard_path.as_str()) {
        return Err(refuse(
            "input APK already contains the integrity guard entry; the executor guard cannot be bound",
        ));
    }
    for abi in abis {
        let entry = abi.library_entry();
        if names.contains(entry.as_str()) {
            return Err(refuse(&format!(
                "input APK already contains {entry}; the executor runtime library would collide"
            )));
        }
    }
    if let Some(helper_dex) = helper_dex {
        if names.contains(helper_dex) {
            return Err(refuse(&format!(
                "input APK already contains {helper_dex}; the runtime helper DEX would collide"
            )));
        }
    }
    Ok(())
}

/// Executor resource-path validation: every protected resource needs an
/// explicit `assets/` path. An empty path is refused here with its own
/// reason instead of falling through to the generic asset checks.
fn validate_executor_asset_paths(paths: &[String]) -> Result<()> {
    let mut seen = BTreeSet::new();
    for path in paths {
        if path.trim().is_empty() {
            return Err(refuse(
                "resource selection has no path; every protected resource requires an explicit assets/ path",
            ));
        }
        if !seen.insert(path) {
            return Err(refuse(&format!("duplicate resource selection '{path}'")));
        }
        if !path.starts_with("assets/") {
            return Err(refuse(&format!(
                "resource '{path}' is not an assets/ path; resources without an assets/ path are not protected"
            )));
        }
        if path.starts_with("assets/nexora-shield/") {
            return Err(refuse(&format!(
                "resource '{path}' uses the reserved nexora-shield/ asset namespace"
            )));
        }
    }
    Ok(())
}

/// Resolve the frozen runtime selection for an executor staging
/// context: read the DEX units of `source` and resolve the frozen
/// selector policy against them. This is the ordinary-lane equivalent
/// of the integrated lane's `frozen_runtime_selection`; the executor
/// calls it on the re-prepared context for the transformed APK, never
/// on the original input, and passes the result to
/// `prepare_runtime_for_executor`.
/// # Errors
/// Rejects an unreadable DEX set or a selection that does not resolve.
pub fn resolve_executor_runtime_selection(
    source: &Path,
    policy: &crate::DexSelectorPolicy,
) -> Result<Vec<nexora_shield_dex::Selection>> {
    let directory = read_zip_directory(source)?;
    let set = read_runtime_dex(source, &directory)?;
    crate::dex_preflight::resolve_effective_selection(&set, policy)
}

/// Grupo 5 (V1): the executor's single runtime-selection
/// path, now V1-aware. One classification pass over the
/// effective (transformed) DEX returns the method selection
/// `prepare_runtime_for_executor` receives, the explicit
/// selector policy built from it, and the per-function V1
/// outcome the evidence records.
///
/// Two VM paths, kept distinct on purpose (the decision
/// this group documents):
///
/// * **Legacy auto-eligible VM** — the pre-existing runtime
///   binding: every method the runtime covers (literal
///   `String()` getters, literal constant getters, and
///   pure-integer methods lowered to the int-VM) is claimed
///   automatically. It is governed by the legacy
///   `vm`/`vm-shield` control and the base runtime, NOT by
///   module V1: `vm: true` does not select V1, and V1 is
///   never recorded as applied because of it. The outcome
///   counts it in `legacy_virtualized` so it is never
///   silent and never presented as the module.
/// * **Module V1 marked mode** — V1 selected with marked
///   functions in `v1-functions`: exactly the marked
///   eligible overloads are virtualized by the module and
///   the legacy auto-eligible int-VM selection is
///   suppressed (marked functions only, never the whole
///   DEX, never a substitute function). String/constant
///   getters stay claimed — they are data protection, not
///   virtualization. A marked function the native int-VM
///   tier cannot execute is refused whole with the exact
///   reason; a marked name matching no defined method is
///   named not found; a marked function also marked for
///   O3 is excluded (plan §2.3, symmetric with Grupo 4's
///   transform-time exclusion of V1-marked functions from
///   O3).
///
/// V1 selected with no marked functions virtualizes
/// nothing by the module: the outcome records not applied
/// with that exact reason (the scaffold's warning, not an
/// error — the Maximum preset keeps resolving and keeps
/// its phone-verified legacy behaviour). V1 not selected
/// virtualizes nothing by the module either; the marked
/// list is inert and warned about at resolve time.
///
/// Marked names refer to the app's original (pre-rename)
/// names, so matching runs against the original input DEX
/// (`original`); method indices are stable across the
/// transform (the same invariant the O3 layer relies on),
/// and each virtualized index is re-validated against the
/// effective DEX before it is selected — a body the
/// transform changed under a marked name fails closed
/// instead of virtualizing something else. Both executor
/// call sites use this one function: the flow reservation
/// (original == effective == input, before staging, so
/// marked bodies are reserved from flattening/string
/// encoding exactly like legacy-claimed bodies) and the
/// runtime plan (original input + transformed APK).
///
/// # Errors
/// Rejects an unreadable DEX set, a unit-inventory mismatch
/// between original and effective, a marked body that no
/// longer classifies as int-VM after the transform, and a
/// selection with no runtime-eligible method at all
/// (protecting nothing is a no-op, and no-ops fail closed;
/// the guard-only split that would lift this is the
/// documented pending work in `executor.rs`).
pub(crate) fn plan_runtime_selection(
    original: &Path,
    effective: &Path,
    modules: &crate::ResolvedModuleSelection,
) -> Result<(Vec<Selection>, DexSelectorPolicy, crate::V1Outcome)> {
    let original_set = {
        let directory = read_zip_directory(original)?;
        read_runtime_dex(original, &directory)?
    };
    let effective_set = if effective == original {
        original_set.clone()
    } else {
        let directory = read_zip_directory(effective)?;
        read_runtime_dex(effective, &directory)?
    };
    plan_runtime_selection_in(&original_set, &effective_set, modules)
}

/// [`plan_runtime_selection`] over already-parsed DEX sets
/// (the unit-testable core).
#[allow(clippy::too_many_lines)]
pub(crate) fn plan_runtime_selection_in(
    original_set: &MultiDexSet,
    effective_set: &MultiDexSet,
    modules: &crate::ResolvedModuleSelection,
) -> Result<(Vec<Selection>, DexSelectorPolicy, crate::V1Outcome)> {
    if original_set.units.len() != effective_set.units.len() {
        return Err(refuse("resolved runtime DEX inventory mismatch"));
    }
    // Classify every effective method with the exact
    // predicate the eligibility gate uses (`protect_binding`
    // against a scratch image). A method that fails is
    // ineligible, not an error.
    let effective_kinds = classify_runtime_methods(effective_set)?;
    let mut outcome = crate::V1Outcome::default();
    let mut selected: Vec<Selection> = vec![Selection::default(); effective_set.units.len()];

    if modules.v1_marked_mode() {
        outcome.mode = Some("marked_only".to_owned());
        let marked: BTreeSet<String> = modules
            .v1_functions
            .iter()
            .map(|name| crate::modules::normalize_function_name(name))
            .collect();
        let o3_marked: BTreeSet<String> = if modules.is_enabled(crate::ModuleId::O3) {
            modules
                .o3_functions
                .iter()
                .map(|name| crate::modules::normalize_function_name(name))
                .collect()
        } else {
            BTreeSet::new()
        };
        // Original-name classification for the marked
        // overloads: eligibility is judged on the body the
        // user marked, before any transform layer ran.
        let original_kinds = classify_runtime_methods(original_set)?;
        let mut found: BTreeSet<String> = BTreeSet::new();
        for (unit_index, unit) in original_set.units.iter().enumerate() {
            for index in 0..u32::try_from(unit.dex.methods.len())
                .map_err(|_| refuse("too many runtime methods"))?
            {
                if unit.dex.encoded_method(index).is_none() {
                    continue;
                }
                let Some(name) = crate::dex_stage::qualified_method_name(&unit.dex, index) else {
                    continue;
                };
                if !marked.contains(&name) {
                    continue;
                }
                found.insert(name.clone());
                if o3_marked.contains(&name) {
                    // Plan §2.3, V1 side: a function marked
                    // for O3 is never virtualized, even when
                    // the selection validator was bypassed
                    // (descriptor/canonical mix). Grupo 4
                    // enforces the symmetric exclusion from
                    // the O3 side at transform time.
                    if !outcome.excluded_o3.contains(&name) {
                        outcome.excluded_o3.push(name.clone());
                    }
                    outcome.refused.push(crate::MethodSkipped {
                        function: name,
                        reason: "function is marked for both o3 and v1: apply o3 or v1 to each function, never both (plan 2.3); it was not virtualized"
                            .to_owned(),
                    });
                    continue;
                }
                match original_kinds[unit_index].get(&index) {
                    Some(RuntimeEntryKind::IntVm) => {
                        // Re-validate on the effective DEX:
                        // the index must still classify as
                        // int-VM after the transform, or the
                        // marked body changed under us.
                        if effective_kinds[unit_index].get(&index) != Some(&RuntimeEntryKind::IntVm)
                        {
                            return Err(refuse(&format!(
                                "marked v1 function '{name}' no longer classifies as a pure-integer VM method after the DEX transform; refusing to virtualize a changed body"
                            )));
                        }
                        selected[unit_index].methods.insert(index);
                        if !outcome.virtualized.contains(&name) {
                            outcome.virtualized.push(name);
                        }
                        measure_v1_cost(&unit.dex, index, &mut outcome)?;
                    }
                    kind => {
                        outcome.refused.push(crate::MethodSkipped {
                            function: name,
                            reason: v1_refusal_reason(&unit.dex, index, kind.copied()),
                        });
                    }
                }
            }
        }
        outcome.marked_not_found = marked.difference(&found).cloned().collect();
        // String/constant getters stay claimed (data
        // protection, not virtualization); every other
        // auto-eligible int-VM method is suppressed:
        // marked functions only.
        for (unit_index, kinds) in effective_kinds.iter().enumerate() {
            for (index, kind) in kinds {
                if matches!(kind, RuntimeEntryKind::String | RuntimeEntryKind::Constant) {
                    selected[unit_index].methods.insert(*index);
                }
            }
        }
        outcome.virtualized.sort();
        outcome.excluded_o3.sort();
        outcome
            .refused
            .sort_by(|a, b| a.function.cmp(&b.function).then(a.reason.cmp(&b.reason)));
        outcome.refused.dedup();
        if outcome.virtualized.is_empty() {
            outcome.not_applied_reason = Some(format!(
                "no marked v1 function could be virtualized ({} refused, {} not found, {} excluded by o3; see the v1 record)",
                outcome.refused.len(),
                outcome.marked_not_found.len(),
                outcome.excluded_o3.len()
            ));
        }
    } else {
        outcome.mode = Some("legacy_auto".to_owned());
        for (unit_index, kinds) in effective_kinds.iter().enumerate() {
            for (index, kind) in kinds {
                selected[unit_index].methods.insert(*index);
                if *kind == RuntimeEntryKind::IntVm {
                    outcome.legacy_virtualized += 1;
                }
            }
        }
        if modules.is_enabled(crate::ModuleId::V1) {
            outcome.not_applied_reason = Some(
                "v1 is enabled without marked critical functions: v1 virtualized no function until critical functions are marked in v1-functions (any virtualized methods in this build are the legacy auto-eligible VM path, not module v1)"
                    .to_owned(),
            );
        }
    }

    let eligible: usize = selected.iter().map(|slot| slot.methods.len()).sum();
    if eligible == 0 {
        return Err(refuse(
            "no runtime-eligible methods in the transformed DEX; the executor runtime covers literal-only String() getters, literal constant getters and pure-integer methods only",
        ));
    }
    let selectors = runtime_selectors_for(effective_set, &selected)?;
    Ok((selected, selectors, outcome))
}

/// Classify every defined method of every unit with the
/// runtime's own predicate (`protect_binding` against a
/// scratch image, one running ordinal across units so no
/// two methods share a scratch slot). Methods that fail
/// classification are absent from the map: ineligible,
/// never an error here.
fn classify_runtime_methods(set: &MultiDexSet) -> Result<Vec<BTreeMap<u32, RuntimeEntryKind>>> {
    let identity = BuildIdentity::new("dev.nexora.shield.executor-assessment", "assessment")
        .map_err(|_| refuse("invalid runtime assessment identity"))?;
    let mut image =
        RuntimeImage::new(identity).map_err(|_| refuse("invalid runtime assessment image"))?;
    let mut kinds = Vec::with_capacity(set.units.len());
    let mut ordinal = 0u32;
    for unit in &set.units {
        let mut unit_kinds = BTreeMap::new();
        for index in 0..u32::try_from(unit.dex.methods.len())
            .map_err(|_| refuse("too many runtime methods"))?
        {
            if let Ok(kind) = protect_binding(&unit.dex, index, ordinal, &mut image, None) {
                unit_kinds.insert(index, kind);
            }
            ordinal = ordinal
                .checked_add(1)
                .ok_or_else(|| refuse("too many runtime methods"))?;
        }
        kinds.push(unit_kinds);
    }
    Ok(kinds)
}

/// The exact reason a marked function was NOT virtualized.
/// Judged against the native int-VM contract the runtime
/// actually executes today (static, pure-integer, no
/// calls/fields/exceptions — `EligibilityPolicy` with the
/// narrow flags `protect_binding` lowers with), never
/// weakened to let a function in: a typical license check
/// (calls, field reads, boolean/String return) is refused
/// here with each failing fact named.
#[allow(clippy::too_many_lines)]
fn v1_refusal_reason(
    dex: &nexora_shield_dex::DexFile,
    index: u32,
    kind: Option<RuntimeEntryKind>,
) -> String {
    match kind {
        Some(RuntimeEntryKind::String) => {
            return "marked function is a literal-only String() getter: it is claimed as a protected string (data protection), not virtualized by v1, whose native tier executes pure-integer methods only"
                .to_owned();
        }
        Some(RuntimeEntryKind::Constant) => {
            return "marked function is a literal constant getter: it is claimed as a protected constant (data protection), not virtualized by v1, whose native tier executes pure-integer methods only"
                .to_owned();
        }
        _ => {}
    }
    let mut reasons: Vec<String> = Vec::new();
    if let Some(encoded) = dex.encoded_method(index) {
        if encoded.access_flags & 0x8 == 0 {
            reasons.push(
                "method is not static (the native int-VM tier binds static methods only)"
                    .to_owned(),
            );
        }
        if encoded.access_flags & 0x20 != 0 {
            reasons.push("method is synchronized".to_owned());
        }
        if encoded.access_flags & 0x100 != 0 {
            reasons.push("method is native".to_owned());
        }
        if encoded.access_flags & 0x400 != 0 {
            reasons.push("method is abstract".to_owned());
        }
        if encoded.access_flags & 0x20000 != 0 {
            reasons.push("method is declared synchronized".to_owned());
        }
    } else {
        reasons.push("method is not defined in the DEX".to_owned());
    }
    if let Some(method) = dex.methods.get(index as usize) {
        if let Some(proto) = dex.protos.get(usize::from(method.proto_idx)) {
            let return_type = dex
                .type_descriptor(proto.return_type_idx)
                .unwrap_or("<invalid>");
            if return_type != "I" {
                reasons.push(format!(
                    "return type is {return_type}, not I (the native int-VM tier returns int only)"
                ));
            }
            if proto.parameters.len() > 16 {
                reasons.push(format!(
                    "method takes {} parameters, more than the 16 the native int-VM tier accepts",
                    proto.parameters.len()
                ));
            }
            for parameter in &proto.parameters {
                let parameter_type = dex
                    .type_descriptor(u32::from(*parameter))
                    .unwrap_or("<invalid>");
                if parameter_type != "I" {
                    reasons.push(format!(
                        "parameter type is {parameter_type}, not I (the native int-VM tier takes int parameters only)"
                    ));
                    break;
                }
            }
        }
    }
    let report = EligibilityAnalyzer::analyze(
        dex,
        index,
        EligibilityPolicy {
            allow_calls: false,
            allow_fields: false,
            allow_exceptions: false,
            ..EligibilityPolicy::default()
        },
    );
    for reason in &report.reasons {
        reasons.push(match reason {
            EligibilityReason::MissingCode => "method has no code".to_owned(),
            EligibilityReason::TooManyRegisters { observed, maximum } => format!(
                "method uses {observed} registers, more than the {maximum} the VM lowering accepts"
            ),
            EligibilityReason::TooManyInstructions { observed, maximum } => format!(
                "method has {observed} instructions, more than the {maximum} the VM lowering accepts"
            ),
            EligibilityReason::UnsupportedOpcode { offset, opcode } => format!(
                "unsupported DEX opcode 0x{opcode:02x} at offset {offset} (the VM lowering does not support it)"
            ),
            EligibilityReason::CallsDisabled => {
                "method contains calls (the native int-VM tier runs without a host and refuses Call)".to_owned()
            }
            EligibilityReason::FieldsDisabled => {
                "method accesses fields (the native int-VM tier runs without a host and refuses field access)".to_owned()
            }
            EligibilityReason::ExceptionsDisabled => {
                "method declares exception handlers (the native int-VM tier contract refuses exceptions)".to_owned()
            }
            EligibilityReason::WideMoveResultUnsupported { offset } => format!(
                "wide move-result at offset {offset} is not supported (64-bit values are outside the VM contract)"
            ),
            EligibilityReason::WideFieldUnsupported { offset, opcode } => format!(
                "wide field access (opcode 0x{opcode:02x}) at offset {offset} is not supported"
            ),
            EligibilityReason::OrphanMoveResult { offset } => {
                format!("orphan move-result at offset {offset}")
            }
            EligibilityReason::OrphanMoveException { offset } => {
                format!("orphan move-exception at offset {offset}")
            }
            EligibilityReason::WideValueUnsupported { block_start } => format!(
                "method uses wide (64-bit) values from block {block_start} (long/double are outside the VM contract)"
            ),
            EligibilityReason::FloatValueUnsupported => {
                "method uses float/double values (no float value type in the VM contract)"
                    .to_owned()
            }
            EligibilityReason::MalformedIr(detail) => {
                format!("method IR construction failed: {detail}")
            }
            EligibilityReason::TypeAnalysisFailed(detail) => {
                format!("method type analysis failed: {detail}")
            }
        });
    }
    if reasons.is_empty() {
        // Classified as neither int-VM nor a getter, yet no
        // eligibility fact fired: the native tier's own
        // validation refused the lowered program (for
        // example a non-integer constant). Name that tier
        // instead of inventing a finer reason.
        reasons.push(
            "lowered program exceeds the supported pure-integer contract of the native int-VM tier"
                .to_owned(),
        );
    }
    format!(
        "marked function is not virtualizable by the native int-VM tier: {}",
        reasons.join("; ")
    )
}

/// Measure one virtualized method's cost on its lowered
/// program: encoded opcode-stream bytes (allocation-
/// independent operand widths), original DEX code bytes,
/// and the `PerformanceEstimator` weighted cost. Measured
/// on this run's program, never from a table.
fn measure_v1_cost(
    dex: &nexora_shield_dex::DexFile,
    index: u32,
    outcome: &mut crate::V1Outcome,
) -> Result<()> {
    let lowered = DexLowerer::lower(
        dex,
        index,
        EligibilityPolicy {
            allow_calls: false,
            allow_fields: false,
            allow_exceptions: false,
            ..EligibilityPolicy::default()
        },
    )
    .map_err(|_| refuse("marked v1 method is not VM eligible"))?;
    let allocation = OpcodeAllocation::derive_public("nexora-shield/v1-cost-measurement")
        .map_err(|_| refuse("VM opcode allocation failed"))?;
    let stream = OpcodeStream::encode(&lowered.instructions, &allocation)
        .map_err(|_| refuse("VM bytecode encoding failed"))?;
    let estimate = PerformanceEstimator::estimate(&lowered);
    outcome.vm_bytecode_bytes += stream.bytes.len();
    outcome.vm_instructions += estimate.instruction_count;
    outcome.weighted_cost = outcome.weighted_cost.saturating_add(estimate.weighted_cost);
    if let Some(code) = dex.code_for_method(index) {
        outcome.dex_code_bytes += code.insns.len() * 2;
    }
    // Relative cost over the whole marked set, in the
    // estimator's basis points (10000 = same weighted cost
    // as one unit per instruction).
    let baseline = u64::try_from(outcome.vm_instructions)
        .unwrap_or(u64::MAX)
        .max(1);
    let ratio = outcome
        .weighted_cost
        .saturating_mul(10_000)
        .checked_div(baseline)
        .unwrap_or(u64::MAX);
    outcome.relative_cost_basis_points = u32::try_from(ratio).unwrap_or(u32::MAX);
    Ok(())
}

/// Build the explicit method-selector policy for a runtime
/// selection: one `--method`-style selector per selected
/// method (owner descriptor + exact method name). The
/// policy exists only so the re-prepared runtime context
/// passes its explicit-selection requirement; the executor
/// passes the exact `Selection` to the runtime entry point,
/// so overloads sharing a name can never widen it.
///
/// # Errors
/// Rejects an empty selection and methods whose owner or
/// name cannot be named as a selector.
fn runtime_selectors_for(set: &MultiDexSet, selected: &[Selection]) -> Result<DexSelectorPolicy> {
    if selected.len() != set.units.len() {
        return Err(refuse("resolved runtime DEX inventory mismatch"));
    }
    let mut policy = DexSelectorPolicy::default();
    let mut count = 0usize;
    for (unit, selection) in set.units.iter().zip(selected) {
        if !selection.classes.is_empty() || !selection.fields.is_empty() {
            return Err(refuse("runtime selection must contain methods only"));
        }
        for index in &selection.methods {
            let (owner, signature, _) = binding_identity(&unit.dex, *index)?;
            let name = signature
                .split('(')
                .next()
                .ok_or_else(|| refuse("invalid runtime method signature"))?;
            // Overloads share one selector (owner + name);
            // the exact Selection is what the runtime binds,
            // so a duplicate selector rule is not an error
            // here — it names the same overload set.
            let selector = Selector::new(SelectorKind::Method, owner, Some(name.to_owned()))
                .map_err(|_| refuse("invalid runtime method selector"))?;
            if !policy.includes().contains(&selector) {
                policy
                    .add_include(selector)
                    .map_err(|_| refuse("invalid runtime method selector"))?;
            }
            count += 1;
        }
    }
    if count == 0 {
        return Err(refuse(
            "no runtime-eligible methods in the transformed DEX; the executor runtime covers literal-only String() getters, literal constant getters and pure-integer methods only",
        ));
    }
    Ok(policy)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn abi_names_are_strict_and_complete() {
        assert_eq!(AndroidAbi::from_name("arm64-v8a"), Some(AndroidAbi::Arm64));
        assert_eq!(
            AndroidAbi::from_name("armeabi-v7a"),
            Some(AndroidAbi::ArmV7)
        );
        assert_eq!(AndroidAbi::from_name("x86_64"), Some(AndroidAbi::X86_64));
        assert_eq!(AndroidAbi::from_name("x86"), Some(AndroidAbi::X86));
        for name in ["arm64", "", "ARM64-V8A", "mips", "armeabi"] {
            assert_eq!(AndroidAbi::from_name(name), None);
        }
        assert_eq!(
            AndroidAbi::ALL,
            [
                AndroidAbi::Arm64,
                AndroidAbi::ArmV7,
                AndroidAbi::X86_64,
                AndroidAbi::X86
            ]
        );
        assert_eq!(AndroidAbi::Arm64.elf_machine(), 183);
        assert_eq!(AndroidAbi::ArmV7.elf_machine(), 40);
        assert_eq!(AndroidAbi::X86_64.elf_machine(), 62);
        assert_eq!(AndroidAbi::X86.elf_machine(), 3);
        assert_eq!(AndroidAbi::Arm64.target(), "aarch64-linux-android");
        assert_eq!(AndroidAbi::ArmV7.target(), "armv7-linux-androideabi");
        assert_eq!(AndroidAbi::X86_64.target(), "x86_64-linux-android");
        assert_eq!(AndroidAbi::X86.target(), "i686-linux-android");
        // The NDK names the armeabi-v7a wrapper with an `a`
        // (`armv7a-linux-androideabi24-clang`); every other ABI's
        // wrapper prefix is its Rust target triple.
        assert_eq!(AndroidAbi::ArmV7.clang_prefix(), "armv7a-linux-androideabi");
        assert_eq!(AndroidAbi::Arm64.clang_prefix(), AndroidAbi::Arm64.target());
        assert_eq!(AndroidAbi::X86.clang_prefix(), AndroidAbi::X86.target());
        assert_eq!(
            AndroidAbi::ArmV7.linker_env(),
            "CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER"
        );
        assert_eq!(
            AndroidAbi::X86.linker_env(),
            "CARGO_TARGET_I686_LINUX_ANDROID_LINKER"
        );
        assert_eq!(
            AndroidAbi::Arm64.library_entry(),
            "lib/arm64-v8a/libnexora_runtime.so"
        );
        assert_eq!(
            AndroidAbi::X86.library_entry(),
            "lib/x86/libnexora_runtime.so"
        );
    }

    #[test]
    fn abi_inventory_rejects_unsupported_input_abis() -> Result<()> {
        let names = [
            "AndroidManifest.xml",
            "classes.dex",
            "lib/arm64-v8a/libfoo.so",
        ];
        assert_eq!(
            abis_in_names(names.iter().copied())?,
            BTreeSet::from([AndroidAbi::Arm64])
        );
        assert_eq!(
            abis_in_names(
                [
                    "lib/arm64-v8a/liba.so",
                    "lib/armeabi-v7a/libb.so",
                    "lib/x86_64/libc.so",
                    "lib/x86/libd.so",
                    "lib/"
                ]
                .into_iter()
            )?,
            BTreeSet::from([
                AndroidAbi::Arm64,
                AndroidAbi::ArmV7,
                AndroidAbi::X86_64,
                AndroidAbi::X86
            ])
        );
        let error = abis_in_names(["lib/mips/libfoo.so"].into_iter())
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("input APK contains ABI 'mips' without a matching runtime"));
        // No native libraries at all: the empty present set
        // (`resolve_input_abis` applies the documented default).
        assert!(abis_in_names(["classes.dex"].into_iter())?.is_empty());
        Ok(())
    }

    #[test]
    fn shipped_abis_are_only_the_present_ones() -> Result<()> {
        // Solo arm64: one runtime library ships, not four.
        assert_eq!(
            resolve_input_abis(
                [
                    "AndroidManifest.xml",
                    "classes.dex",
                    "lib/arm64-v8a/libfoo.so",
                    "lib/arm64-v8a/libbar.so",
                ]
                .into_iter()
            )?,
            BTreeSet::from([AndroidAbi::Arm64])
        );
        // arm64 + x86_64: exactly those two.
        assert_eq!(
            resolve_input_abis(["lib/arm64-v8a/libfoo.so", "lib/x86_64/libfoo.so"].into_iter())?,
            BTreeSet::from([AndroidAbi::Arm64, AndroidAbi::X86_64])
        );
        // Sin nativas: the documented default, arm64-v8a alone.
        assert_eq!(
            resolve_input_abis(["AndroidManifest.xml", "classes.dex"].into_iter())?,
            BTreeSet::from([AndroidAbi::Arm64])
        );
        assert_eq!(AndroidAbi::DEFAULT_WHEN_NO_NATIVE, AndroidAbi::Arm64);
        // 3 ABI (the GhostNexoraVPN shape): all three present
        // ABIs ship, x86 does not.
        assert_eq!(
            resolve_input_abis(
                [
                    "lib/arm64-v8a/libxray.so",
                    "lib/armeabi-v7a/libxray.so",
                    "lib/x86_64/libxray.so",
                ]
                .into_iter()
            )?,
            BTreeSet::from([AndroidAbi::Arm64, AndroidAbi::ArmV7, AndroidAbi::X86_64])
        );
        Ok(())
    }

    #[test]
    fn abi_presence_requires_a_real_so() -> Result<()> {
        // Directory entries and non-.so files under lib/<abi>/
        // are not an ABI presence: they inject nothing, and an
        // unsupported directory name without a .so rejects
        // nothing either.
        assert_eq!(
            resolve_input_abis(
                [
                    "lib/",
                    "lib/arm64-v8a/",
                    "lib/x86_64/readme.txt",
                    "lib/mips/notes.txt",
                    "classes.dex",
                ]
                .into_iter()
            )?,
            BTreeSet::from([AndroidAbi::Arm64])
        );
        // A real .so under an unsupported ABI still refuses.
        assert!(resolve_input_abis(["lib/mips/libfoo.so"].into_iter()).is_err());
        // Extension case does not hide a library.
        assert_eq!(
            resolve_input_abis(["lib/x86_64/LIBFOO.SO"].into_iter())?,
            BTreeSet::from([AndroidAbi::X86_64])
        );
        Ok(())
    }

    #[test]
    fn hook_site_check_refuses_collisions_with_specific_reasons() {
        let abis = BTreeSet::from([AndroidAbi::Arm64, AndroidAbi::X86_64]);
        let clean: BTreeSet<&str> = ["AndroidManifest.xml", "classes.dex"].into_iter().collect();
        assert!(validate_hook_site_names(&clean, true, &abis, Some("classes2.dex")).is_ok());
        let guard_path = apk_guard_path();
        let guard: BTreeSet<&str> = [&guard_path, "classes.dex"].into_iter().collect();
        let error = validate_hook_site_names(&guard, true, &abis, Some("classes2.dex"))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("already contains the integrity guard entry"));
        // Without a bound guard the pre-check does not claim the entry.
        assert!(validate_hook_site_names(&guard, false, &abis, Some("classes2.dex")).is_ok());
        let so: BTreeSet<&str> = ["lib/arm64-v8a/libnexora_runtime.so"].into_iter().collect();
        let error = validate_hook_site_names(&so, false, &abis, Some("classes2.dex"))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("already contains lib/arm64-v8a/libnexora_runtime.so"));
        let dex: BTreeSet<&str> = ["classes2.dex"].into_iter().collect();
        let error = validate_hook_site_names(&dex, false, &abis, Some("classes2.dex"))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("already contains classes2.dex"));
    }

    #[test]
    fn executor_asset_paths_reject_missing_paths() {
        for paths in [
            vec![String::new()],
            vec!["   ".to_string()],
            vec!["res/raw/data.bin".to_string()],
            vec!["assets/nexora-shield/packed/classes.dat".to_string()],
            vec!["assets/a.bin".to_string(), "assets/a.bin".to_string()],
        ] {
            assert!(validate_executor_asset_paths(&paths).is_err());
        }
        assert!(validate_executor_asset_paths(&["assets/data.bin".to_string()]).is_ok());
        assert!(validate_executor_asset_paths(&[]).is_ok());
    }

    /// Minimal synthetic ELF for validator tests: a 64- or 32-bit
    /// `ET_DYN` with exactly one `PT_LOAD` program header and no
    /// section headers. Same shape as the shared fixture builder in
    /// `tests/common` (kept in sync by the inventory tests there).
    fn minimal_elf(machine: u16, class: u8) -> Vec<u8> {
        // The total size is a compile-time-known constant per class
        // (header + one program header), so no fallible cast is needed.
        let (header_size, phentsize, total_u32) = if class == 2 {
            (64usize, 56usize, 120u32)
        } else {
            (52usize, 32usize, 84u32)
        };
        let mut bytes = vec![0u8; header_size + phentsize];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = class;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        if class == 2 {
            bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
            bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
            bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
            bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
            bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
            bytes[68..72].copy_from_slice(&5u32.to_le_bytes());
            bytes[96..104].copy_from_slice(&u64::from(total_u32).to_le_bytes());
            bytes[104..112].copy_from_slice(&u64::from(total_u32).to_le_bytes());
            bytes[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
        } else {
            bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
            bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
            bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
            bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
            bytes[52..56].copy_from_slice(&1u32.to_le_bytes());
            bytes[56..60].copy_from_slice(&5u32.to_le_bytes());
            bytes[72..76].copy_from_slice(&total_u32.to_le_bytes());
            bytes[76..80].copy_from_slice(&total_u32.to_le_bytes());
            bytes[80..84].copy_from_slice(&0x1000u32.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn abi_elf_class_matches_machine_width() {
        assert_eq!(AndroidAbi::Arm64.elf_class(), 2);
        assert_eq!(AndroidAbi::X86_64.elf_class(), 2);
        assert_eq!(AndroidAbi::ArmV7.elf_class(), 1);
        assert_eq!(AndroidAbi::X86.elf_class(), 1);
    }

    #[test]
    fn foreign_library_elf_validation_accepts_matching_machines() -> Result<()> {
        assert_eq!(
            validate_foreign_library_bytes(&minimal_elf(183, 2), AndroidAbi::Arm64)?,
            (2, 183)
        );
        assert_eq!(
            validate_foreign_library_bytes(&minimal_elf(62, 2), AndroidAbi::X86_64)?,
            (2, 62)
        );
        assert_eq!(
            validate_foreign_library_bytes(&minimal_elf(40, 1), AndroidAbi::ArmV7)?,
            (1, 40)
        );
        assert_eq!(
            validate_foreign_library_bytes(&minimal_elf(3, 1), AndroidAbi::X86)?,
            (1, 3)
        );
        Ok(())
    }

    #[test]
    fn foreign_library_elf_validation_refuses_corrupt_libraries() {
        let mut cases: Vec<(Vec<u8>, AndroidAbi)> = vec![
            (vec![], AndroidAbi::Arm64),
            (vec![0u8; 10], AndroidAbi::Arm64),
            (vec![b'N'; 64], AndroidAbi::Arm64),
            // Wrong machine for the ABI.
            (minimal_elf(183, 2), AndroidAbi::X86_64),
            // Wrong class for the ABI.
            (minimal_elf(183, 1), AndroidAbi::Arm64),
        ];
        let mut big_endian = minimal_elf(183, 2);
        big_endian[5] = 2;
        cases.push((big_endian, AndroidAbi::Arm64));
        let mut executable = minimal_elf(183, 2);
        executable[16..18].copy_from_slice(&2u16.to_le_bytes());
        cases.push((executable, AndroidAbi::Arm64));
        // Program header table claims entries beyond the file.
        let mut short_program_headers = minimal_elf(183, 2);
        short_program_headers[56..58].copy_from_slice(&4u16.to_le_bytes());
        cases.push((short_program_headers, AndroidAbi::Arm64));
        // Section header table claims bytes beyond the file.
        let mut short_section_headers = minimal_elf(183, 2);
        short_section_headers[40..48].copy_from_slice(&10_000u64.to_le_bytes());
        short_section_headers[60..62].copy_from_slice(&1u16.to_le_bytes());
        short_section_headers[58..60].copy_from_slice(&64u16.to_le_bytes());
        cases.push((short_section_headers, AndroidAbi::Arm64));
        for (bytes, abi) in cases {
            let error = validate_foreign_library_bytes(&bytes, abi)
                .err()
                .map(|error| error.to_string())
                .unwrap_or_default();
            assert!(
                error.contains("foreign native library"),
                "corrupt library was not refused as a foreign library: {error}"
            );
        }
    }

    // --- Round 11 Fase B, tarea 1: native encryption plan +
    // mixed-selection final verification (host side; runtime
    // loading is B2) ---

    /// Minimal ELF64 (`AArch64`, `ET_DYN`) with `PT_LOAD` + `PT_DYNAMIC`,
    /// `SONAME` and `DT_NEEDED` — passes both the structural foreign
    /// validation and the DT parser. Virtual addresses equal file
    /// offsets (identity `PT_LOAD`).
    fn elf64_with_dynamic(soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
        let mut strtab: Vec<u8> = vec![0];
        let intern = |value: &str, strtab: &mut Vec<u8>| -> u64 {
            let offset = strtab.len() as u64;
            strtab.extend_from_slice(value.as_bytes());
            strtab.push(0);
            offset
        };
        let soname_offset = soname.map(|value| intern(value, &mut strtab));
        let needed_offsets: Vec<u64> = needed
            .iter()
            .map(|name| intern(name, &mut strtab))
            .collect();
        let dynamic_offset = 64 + 2 * 56;
        let dyn_count = needed.len() + usize::from(soname.is_some()) + 3;
        let strtab_offset = dynamic_offset + dyn_count * 16;
        let total_len = strtab_offset + strtab.len();
        let mut out = vec![0_u8; total_len];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[6] = 1;
        out[16..18].copy_from_slice(&3_u16.to_le_bytes());
        out[18..20].copy_from_slice(&183_u16.to_le_bytes());
        out[20..24].copy_from_slice(&1_u32.to_le_bytes());
        out[32..40].copy_from_slice(&64_u64.to_le_bytes());
        out[52..54].copy_from_slice(&64_u16.to_le_bytes());
        out[54..56].copy_from_slice(&56_u16.to_le_bytes());
        out[56..58].copy_from_slice(&2_u16.to_le_bytes());
        let put64 = |out: &mut Vec<u8>, at: usize, value: u64| {
            out[at..at + 8].copy_from_slice(&value.to_le_bytes());
        };
        let put32 = |out: &mut Vec<u8>, at: usize, value: u32| {
            out[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        put32(&mut out, 64, 1);
        put64(&mut out, 64 + 32, total_len as u64);
        put64(&mut out, 64 + 40, total_len as u64);
        put64(&mut out, 64 + 48, 0x1000);
        put32(&mut out, 120, 2);
        put64(&mut out, 120 + 8, dynamic_offset as u64);
        put64(&mut out, 120 + 16, dynamic_offset as u64);
        put64(&mut out, 120 + 24, dynamic_offset as u64);
        put64(&mut out, 120 + 32, (dyn_count * 16) as u64);
        put64(&mut out, 120 + 40, (dyn_count * 16) as u64);
        put64(&mut out, 120 + 48, 8);
        let mut at = dynamic_offset;
        for offset in &needed_offsets {
            put64(&mut out, at, 1);
            put64(&mut out, at + 8, *offset);
            at += 16;
        }
        if let Some(offset) = soname_offset {
            put64(&mut out, at, 14);
            put64(&mut out, at + 8, offset);
            at += 16;
        }
        put64(&mut out, at, 5);
        put64(&mut out, at + 8, strtab_offset as u64);
        at += 16;
        put64(&mut out, at, 10);
        put64(&mut out, at + 8, strtab.len() as u64);
        at += 16;
        put64(&mut out, at, 0);
        put64(&mut out, at + 8, 0);
        out[strtab_offset..strtab_offset + strtab.len()].copy_from_slice(&strtab);
        out
    }

    fn native_record(
        entry: &str,
        soname: &str,
        needed: &[&str],
        plaintext: &[u8],
    ) -> ForeignNativeLibrary {
        ForeignNativeLibrary {
            entry: entry.to_owned(),
            abi: "arm64-v8a".to_owned(),
            sha256: hex_lower(&sha256(plaintext)),
            size_bytes: plaintext.len() as u64,
            elf_class: 2,
            elf_machine: 183,
            soname: soname.to_owned(),
            dt_needed: needed.iter().map(|name| (*name).to_owned()).collect(),
            protected: false,
            selection_reason: "unprotected-passthrough".to_owned(),
            suggested_classification: "unknown".to_owned(),
            ciphertext_sha256: None,
            container_entry: None,
            load_order_index: None,
        }
    }

    fn native_plan_inventory() -> Vec<ForeignNativeLibrary> {
        vec![
            native_record(
                "lib/arm64-v8a/libcore.so",
                "libcore.so",
                &["libc.so", "libm.so"],
                &elf64_with_dynamic(Some("libcore.so"), &["libc.so", "libm.so"]),
            ),
            native_record(
                "lib/arm64-v8a/libb.so",
                "libb.so",
                &["libcore.so", "libc.so"],
                &elf64_with_dynamic(Some("libb.so"), &["libcore.so", "libc.so"]),
            ),
            native_record(
                "lib/arm64-v8a/liba.so",
                "liba.so",
                &["libb.so"],
                &elf64_with_dynamic(Some("liba.so"), &["libb.so"]),
            ),
        ]
    }

    #[test]
    fn native_plan_defaults_protect_all_and_orders_dependencies_first() {
        let inventory = native_plan_inventory();
        let plan = plan_native_encryption(&inventory, true, None, "com.example.app")
            .expect("plan with gate on");
        assert_eq!(plan.protected_count(), 3);
        assert!(plan
            .decisions
            .iter()
            .all(|decision| decision.reason == "default-protect-all"));
        // Container order is the full topological order here (all
        // selected): core, b, a.
        assert_eq!(
            plan.containers.get("arm64-v8a").expect("container"),
            &vec![
                "lib/arm64-v8a/libcore.so".to_owned(),
                "lib/arm64-v8a/libb.so".to_owned(),
                "lib/arm64-v8a/liba.so".to_owned(),
            ]
        );
        assert_eq!(
            plan.decision_for("lib/arm64-v8a/libcore.so", "arm64-v8a")
                .expect("core decision")
                .load_order_index,
            Some(0)
        );
    }

    #[test]
    fn native_plan_standard_gate_is_passthrough() {
        let inventory = native_plan_inventory();
        let mut selection = NativeLibrarySelection::new();
        selection.set("lib/arm64-v8a/liba.so", "arm64-v8a", true);
        let plan = plan_native_encryption(&inventory, false, Some(&selection), "com.example.app")
            .expect("plan with gate off");
        assert_eq!(plan.protected_count(), 0);
        assert!(plan.containers.is_empty());
        assert!(plan
            .decisions
            .iter()
            .all(|decision| decision.reason == "profile-passthrough-standard-custom"));
    }

    #[test]
    fn native_plan_user_exclusion_keeps_selected_dependents() {
        // libb excluded (passthrough); liba (selected) depends on
        // libb (unselected): the order is over the FULL graph, so
        // libb still precedes liba and the container carries only
        // the selected subsequence [libcore, liba].
        let inventory = native_plan_inventory();
        let mut selection = NativeLibrarySelection::new();
        selection.set("lib/arm64-v8a/libb.so", "arm64-v8a", false);
        let plan = plan_native_encryption(&inventory, true, Some(&selection), "com.example.app")
            .expect("plan with exclusion");
        assert_eq!(plan.protected_count(), 2);
        let excluded = plan
            .decision_for("lib/arm64-v8a/libb.so", "arm64-v8a")
            .expect("libb decision");
        assert!(!excluded.protected);
        assert_eq!(excluded.reason, "user-selected-exclude");
        assert_eq!(excluded.load_order_index, Some(1));
        assert_eq!(
            plan.containers.get("arm64-v8a").expect("container"),
            &vec![
                "lib/arm64-v8a/libcore.so".to_owned(),
                "lib/arm64-v8a/liba.so".to_owned(),
            ]
        );
    }

    #[test]
    fn native_plan_refuses_cycle_missing_and_unknown_selection() {
        // Cycle: a <-> b.
        let cyclic = vec![
            native_record("lib/arm64-v8a/liba.so", "liba.so", &["libb.so"], b"a"),
            native_record("lib/arm64-v8a/libb.so", "libb.so", &["liba.so"], b"b"),
        ];
        let error = plan_native_encryption(&cyclic, true, None, "com.example.app")
            .expect_err("cycle must refuse");
        assert!(error.to_string().contains("cycle"), "{error}");
        // Missing non-system dependency.
        let missing = vec![native_record(
            "lib/arm64-v8a/liba.so",
            "liba.so",
            &["libghost.so", "libc.so"],
            b"a",
        )];
        let error = plan_native_encryption(&missing, true, None, "com.example.app")
            .expect_err("missing dependency must refuse");
        assert!(error.to_string().contains("libghost.so"), "{error}");
        assert!(
            error.to_string().contains("missing from the APK"),
            "{error}"
        );
        // Selection naming a library outside the inventory.
        let inventory = native_plan_inventory();
        let mut selection = NativeLibrarySelection::new();
        selection.set("lib/arm64-v8a/libghost.so", "arm64-v8a", true);
        let error = plan_native_encryption(&inventory, true, Some(&selection), "com.example.app")
            .expect_err("unknown selection must refuse");
        assert!(error.to_string().contains("libghost.so"), "{error}");
    }

    fn native_test_zip(path: &Path, entries: &[(&str, &[u8])]) {
        use nexora_shield_package::crc32_ieee;
        use std::io::Seek as _;
        fn w16(file: &mut fs::File, value: u16) {
            file.write_all(&value.to_le_bytes()).expect("write u16");
        }
        fn w32(file: &mut fs::File, value: u32) {
            file.write_all(&value.to_le_bytes()).expect("write u32");
        }
        let mut file = fs::File::create(path).expect("create zip fixture");
        let mut central = Vec::new();
        for (name, data) in entries {
            let offset = file.stream_position().expect("offset");
            let crc = crc32_ieee(data);
            let size = u32::try_from(data.len()).expect("size");
            w32(&mut file, 0x0403_4b50);
            w16(&mut file, 20);
            w16(&mut file, 0);
            w16(&mut file, 0);
            w16(&mut file, 0);
            w16(&mut file, 0x0021);
            w32(&mut file, crc);
            w32(&mut file, size);
            w32(&mut file, size);
            w16(&mut file, u16::try_from(name.len()).expect("name len"));
            w16(&mut file, 0);
            file.write_all(name.as_bytes()).expect("name");
            file.write_all(data).expect("payload");
            central.push((
                (*name).to_owned(),
                size,
                crc,
                u32::try_from(offset).expect("offset"),
            ));
        }
        let central_offset = file.stream_position().expect("central offset");
        for (name, size, crc, offset) in &central {
            w32(&mut file, 0x0201_4b50);
            w16(&mut file, 20);
            w16(&mut file, 20);
            w16(&mut file, 0);
            w16(&mut file, 0);
            w16(&mut file, 0);
            w16(&mut file, 0x0021);
            w32(&mut file, *crc);
            w32(&mut file, *size);
            w32(&mut file, *size);
            w16(&mut file, u16::try_from(name.len()).expect("name len"));
            w16(&mut file, 0);
            w16(&mut file, 0);
            w16(&mut file, 0);
            w16(&mut file, 0);
            w32(&mut file, 0);
            w32(&mut file, *offset);
            file.write_all(name.as_bytes()).expect("name");
        }
        let central_end = file.stream_position().expect("central end");
        w32(&mut file, 0x0605_4b50);
        w16(&mut file, 0);
        w16(&mut file, 0);
        w16(&mut file, u16::try_from(central.len()).expect("count"));
        w16(&mut file, u16::try_from(central.len()).expect("count"));
        w32(
            &mut file,
            u32::try_from(central_end - central_offset).expect("central size"),
        );
        w32(
            &mut file,
            u32::try_from(central_offset).expect("central offset"),
        );
        w16(&mut file, 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn verify_foreign_libraries_passes_with_mixed_selection() -> Result<()> {
        use nexora_shield_crypto::{derive_content_root, KeySchedule};
        let dir =
            std::env::temp_dir().join(format!("nexora-shield-native-mixed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let lib_core = elf64_with_dynamic(Some("libcore.so"), &["libc.so", "libm.so"]);
        let lib_b = elf64_with_dynamic(Some("libb.so"), &["libcore.so", "libc.so"]);
        let lib_a = elf64_with_dynamic(Some("liba.so"), &["libb.so"]);
        let input = dir.join("input.apk");
        native_test_zip(
            &input,
            &[
                ("AndroidManifest.xml", b"manifest".as_slice()),
                ("classes.dex", b"dex".as_slice()),
                ("lib/arm64-v8a/libcore.so", lib_core.as_slice()),
                ("lib/arm64-v8a/libb.so", lib_b.as_slice()),
                ("lib/arm64-v8a/liba.so", lib_a.as_slice()),
            ],
        );
        let inventory = foreign_native_libraries(&input)?;
        assert_eq!(inventory.len(), 3);
        // Inventory order is entry-sorted (liba < libb < libcore).
        let core_record = inventory
            .iter()
            .find(|record| record.entry == "lib/arm64-v8a/libcore.so")
            .expect("core record");
        assert_eq!(core_record.soname, "libcore.so");
        let b_record = inventory
            .iter()
            .find(|record| record.entry == "lib/arm64-v8a/libb.so")
            .expect("libb record");
        assert_eq!(b_record.dt_needed, vec!["libcore.so", "libc.so"]);
        // Exclude libb; protect libcore + liba (default).
        let mut selection = NativeLibrarySelection::new();
        selection.set("lib/arm64-v8a/libb.so", "arm64-v8a", false);
        let plan = plan_native_encryption(&inventory, true, Some(&selection), "com.example.app")?;
        // Seal the container exactly as staging does, and merge
        // the decisions into evidence records the same way.
        let identity =
            BuildIdentity::new("com.example.app", "build-1").map_err(|_| refuse("identity"))?;
        let root = derive_content_root(&[0x42_u8; 32], &[7_u8; 32], &identity)
            .map_err(|_| refuse("root"))?;
        let schedule = KeySchedule::new(root.as_ref(), identity).map_err(|_| refuse("schedule"))?;
        let plaintexts: BTreeMap<&str, &[u8]> = BTreeMap::from([
            ("lib/arm64-v8a/libcore.so", lib_core.as_slice()),
            ("lib/arm64-v8a/liba.so", lib_a.as_slice()),
        ]);
        let inputs: Vec<NativeLibrarySealInput> = plan
            .containers
            .get("arm64-v8a")
            .expect("container entries")
            .iter()
            .map(|entry| {
                let record = inventory
                    .iter()
                    .find(|record| &record.entry == entry)
                    .expect("record");
                NativeLibrarySealInput {
                    entry: entry.clone(),
                    abi: "arm64-v8a".to_owned(),
                    soname: record.soname.clone(),
                    dt_needed: record.dt_needed.clone(),
                    plaintext: plaintexts[entry.as_str()].to_vec(),
                }
            })
            .collect();
        let packed = pack_native_container("arm64-v8a", &inputs, &schedule, None)
            .map_err(|error| refuse(&error.to_string()))?;
        let mut evidence = inventory.clone();
        for record in &mut evidence {
            if let Some(decision) = plan.decision_for(&record.entry, &record.abi) {
                record.protected = decision.protected;
                record.selection_reason = decision.reason.clone();
                record.suggested_classification = decision.suggested_classification.clone();
                record.load_order_index = decision.load_order_index;
                if decision.protected {
                    record.container_entry = Some(native_container_asset_name(&record.abi));
                }
            }
        }
        for info in &packed.entries {
            let record = evidence
                .iter_mut()
                .find(|record| record.entry == info.entry)
                .expect("evidence record");
            record.ciphertext_sha256 = Some(hex_lower(&info.ciphertext_sha256));
        }
        let asset = native_container_asset_name("arm64-v8a");
        let final_apk = dir.join("final.apk");
        native_test_zip(
            &final_apk,
            &[
                ("AndroidManifest.xml", b"manifest".as_slice()),
                ("classes.dex", b"dex".as_slice()),
                // Unselected libb: byte-identical passthrough.
                ("lib/arm64-v8a/libb.so", lib_b.as_slice()),
                (asset.as_str(), packed.bytes.as_slice()),
            ],
        );
        // Produced output shape: no plaintext selected .so in
        // lib/, the unselected one byte-identical.
        let directory = read_zip_directory(&final_apk)?;
        let names: Vec<&str> = directory
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert!(!names.contains(&"lib/arm64-v8a/libcore.so"));
        assert!(!names.contains(&"lib/arm64-v8a/liba.so"));
        assert!(names.contains(&"lib/arm64-v8a/libb.so"));
        // Mixed selection verifies.
        verify_foreign_libraries(&final_apk, &evidence)?;
        // Tamper 1: a protected library reappears in lib/.
        let tampered = dir.join("tampered-lib.apk");
        native_test_zip(
            &tampered,
            &[
                ("AndroidManifest.xml", b"manifest".as_slice()),
                ("lib/arm64-v8a/libb.so", lib_b.as_slice()),
                ("lib/arm64-v8a/liba.so", lib_a.as_slice()),
                (asset.as_str(), packed.bytes.as_slice()),
            ],
        );
        assert!(verify_foreign_libraries(&tampered, &evidence).is_err());
        // Tamper 2: flip a ciphertext byte in the container.
        let mut bad_container = packed.bytes.clone();
        let last = bad_container.len() - 1;
        bad_container[last] ^= 0x01;
        let tampered = dir.join("tampered-container.apk");
        native_test_zip(
            &tampered,
            &[
                ("AndroidManifest.xml", b"manifest".as_slice()),
                ("lib/arm64-v8a/libb.so", lib_b.as_slice()),
                (asset.as_str(), bad_container.as_slice()),
            ],
        );
        assert!(verify_foreign_libraries(&tampered, &evidence).is_err());
        // Tamper 3: passthrough library changed after staging.
        let mut changed_b = lib_b.clone();
        let at = changed_b.len() - 1;
        changed_b[at] ^= 0x01;
        let tampered = dir.join("tampered-passthrough.apk");
        native_test_zip(
            &tampered,
            &[
                ("AndroidManifest.xml", b"manifest".as_slice()),
                ("lib/arm64-v8a/libb.so", changed_b.as_slice()),
                (asset.as_str(), packed.bytes.as_slice()),
            ],
        );
        assert!(verify_foreign_libraries(&tampered, &evidence).is_err());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Real-APK evidence for Fase B tarea 1 (host side): inventory
    /// a real APK, resolve its `DT_NEEDED` graph, seal every ABI's
    /// containers with a throwaway schedule and re-open them,
    /// checking every plaintext digest. Run with
    /// `NEXORA_TEST_REAL_APK=<path>` and `--ignored`. Prints the
    /// per-ABI counts, the suggested classifications and the load
    /// order head for the evidence notes.
    #[test]
    #[ignore = "real-APK evidence: set NEXORA_TEST_REAL_APK to an APK path"]
    fn real_apk_native_graph_evidence() -> Result<()> {
        use nexora_shield_crypto::{derive_content_root, KeySchedule};
        let Ok(apk) = std::env::var("NEXORA_TEST_REAL_APK") else {
            return Ok(());
        };
        let apk = Path::new(&apk);
        let inventory = foreign_native_libraries(apk)?;
        let directory = read_zip_directory(apk)?;
        let manifest_entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == "AndroidManifest.xml")
            .ok_or_else(|| refuse("missing manifest"))?;
        let manifest = read_decoded_entry(apk, manifest_entry, 16 * 1024 * 1024)?;
        let (package, _) = runtime_manifest_contract(&manifest)?;
        let plan = plan_native_encryption(&inventory, true, None, &package)?;
        eprintln!(
            "REAL_APK_EVIDENCE apk={} package={} foreign_libraries={} protected={}",
            apk.display(),
            package,
            inventory.len(),
            plan.protected_count()
        );
        for record in &inventory {
            eprintln!(
                "REAL_APK_LIB entry={} soname={} needed={:?} suggested={}",
                record.entry,
                record.soname,
                record.dt_needed,
                suggest_classification(&record.entry, &package).as_str()
            );
        }
        // Seal + re-open every ABI container; plaintext digests
        // must round-trip exactly.
        let identity =
            BuildIdentity::new(&package, "fase-b-evidence").map_err(|_| refuse("identity"))?;
        let root = derive_content_root(&[0x42_u8; 32], &[7_u8; 32], &identity)
            .map_err(|_| refuse("root"))?;
        let schedule = KeySchedule::new(root.as_ref(), identity).map_err(|_| refuse("schedule"))?;
        for (abi, entries) in &plan.containers {
            let mut inputs = Vec::new();
            for entry in entries {
                let record = inventory
                    .iter()
                    .find(|record| &record.entry == entry)
                    .expect("record");
                let zip_entry = directory
                    .entries
                    .iter()
                    .find(|candidate| &candidate.name == entry)
                    .expect("entry");
                let plaintext = read_decoded_entry(apk, zip_entry, 64 * 1024 * 1024)?;
                inputs.push(NativeLibrarySealInput {
                    entry: entry.clone(),
                    abi: abi.clone(),
                    soname: record.soname.clone(),
                    dt_needed: record.dt_needed.clone(),
                    plaintext,
                });
            }
            let packed = pack_native_container(abi, &inputs, &schedule, None)
                .map_err(|error| refuse(&error.to_string()))?;
            let opened =
                crate::native_container::open_native_container(&packed.bytes, &schedule, None)
                    .map_err(|error| refuse(&error.to_string()))?;
            assert_eq!(opened.len(), inputs.len());
            for (opened_lib, input) in opened.iter().zip(&inputs) {
                assert_eq!(opened_lib.entry, input.entry);
                assert_eq!(opened_lib.plaintext, input.plaintext);
            }
            eprintln!(
                "REAL_APK_CONTAINER abi={} entries={} container_bytes={} first={} last={}",
                abi,
                entries.len(),
                packed.bytes.len(),
                entries.first().map_or("-", String::as_str),
                entries.last().map_or("-", String::as_str)
            );
        }
        Ok(())
    }

    // --- Round 6: the runtime classifier agrees with the selector
    // about static-ness (R6.3 #4) ---

    fn write_uleb128(output: &mut Vec<u8>, mut value: u32) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            output.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn push_u16(output: &mut Vec<u8>, value: u16) {
        output.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(output: &mut Vec<u8>, value: u32) {
        output.extend_from_slice(&value.to_le_bytes());
    }

    fn put_u32(output: &mut [u8], offset: usize, value: u32) {
        output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Minimal DEX with two literal-only `String()` getters that differ
    /// only in static-ness: `getStatic` (public static, direct method)
    /// and `getInstance` (public instance, virtual method). Both bodies
    /// are exactly `const-string v0, "hello"; return-object v0`.
    ///
    /// One function on purpose: the layout is a single linear sequence
    /// of offsets, and splitting it would hide that order. Sizes are
    /// under 1 KiB by construction, so the `usize` → `u32` conversions
    /// below cannot truncate (they still fail loudly if they ever do).
    #[allow(clippy::too_many_lines)]
    fn build_static_and_instance_string_getters() -> Vec<u8> {
        const HEADER: u32 = 112;
        // Strings: 0 class, 1 superclass, 2 String, 3 shorty "L",
        // 4 getStatic, 5 getInstance, 6 "hello", 7 source file.
        let strings = [
            "Lcom/test/Runtime;",
            "Ljava/lang/Object;",
            "Ljava/lang/String;",
            "L",
            "getStatic",
            "getInstance",
            "hello",
            "A.java",
        ];
        let len_u32 = |len: usize| u32::try_from(len).expect("fixture size fits in u32");
        let string_ids_off = HEADER;
        let type_ids_off = string_ids_off + len_u32(strings.len()) * 4;
        let proto_ids_off = type_ids_off + 3 * 4;
        let method_ids_off = proto_ids_off + 12;
        let class_defs_off = method_ids_off + 2 * 8;
        let data_off = class_defs_off + 32;
        let mut bytes = vec![0_u8; data_off as usize];
        let mut string_offsets = Vec::with_capacity(strings.len());
        for value in strings {
            string_offsets.push(len_u32(bytes.len()));
            write_uleb128(
                &mut bytes,
                u32::try_from(value.encode_utf16().count()).expect("len"),
            );
            bytes.extend_from_slice(value.as_bytes());
            bytes.push(0);
        }
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        // One code item: `const-string v0, "hello"; return-object v0`.
        // Static: 1 register, no `this`. Instance: 2 registers, `this`
        // in v1 (`ins_size` 1).
        let code_item = |registers: u16, ins: u16| -> Vec<u8> {
            let mut code = Vec::new();
            push_u16(&mut code, registers);
            push_u16(&mut code, ins);
            push_u16(&mut code, 0);
            push_u16(&mut code, 0);
            push_u32(&mut code, 0);
            push_u32(&mut code, 3);
            push_u16(&mut code, 0x001a);
            push_u16(&mut code, 6);
            push_u16(&mut code, 0x0011);
            code
        };
        let code_static = code_item(1, 0);
        let code_off_static = len_u32(bytes.len());
        bytes.extend_from_slice(&code_static);
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        let code_instance = code_item(2, 1);
        let code_off_instance = len_u32(bytes.len());
        bytes.extend_from_slice(&code_instance);
        let class_data_off = len_u32(bytes.len());
        write_uleb128(&mut bytes, 0);
        write_uleb128(&mut bytes, 0);
        write_uleb128(&mut bytes, 1);
        write_uleb128(&mut bytes, 1);
        write_uleb128(&mut bytes, 0);
        write_uleb128(&mut bytes, 0x0009);
        write_uleb128(&mut bytes, code_off_static);
        write_uleb128(&mut bytes, 1);
        write_uleb128(&mut bytes, 0x0001);
        write_uleb128(&mut bytes, code_off_instance);
        let file_size = len_u32(bytes.len());
        bytes[0..8].copy_from_slice(b"dex\n035\0");
        put_u32(&mut bytes, 32, file_size);
        put_u32(&mut bytes, 36, HEADER);
        put_u32(&mut bytes, 40, 0x1234_5678);
        put_u32(&mut bytes, 56, len_u32(strings.len()));
        put_u32(&mut bytes, 60, string_ids_off);
        put_u32(&mut bytes, 64, 3);
        put_u32(&mut bytes, 68, type_ids_off);
        put_u32(&mut bytes, 72, 1);
        put_u32(&mut bytes, 76, proto_ids_off);
        put_u32(&mut bytes, 88, 2);
        put_u32(&mut bytes, 92, method_ids_off);
        put_u32(&mut bytes, 96, 1);
        put_u32(&mut bytes, 100, class_defs_off);
        put_u32(&mut bytes, 104, file_size - data_off);
        put_u32(&mut bytes, 108, data_off);
        for (index, offset) in string_offsets.iter().enumerate() {
            put_u32(&mut bytes, string_ids_off as usize + index * 4, *offset);
        }
        put_u32(&mut bytes, type_ids_off as usize, 0);
        put_u32(&mut bytes, type_ids_off as usize + 4, 1);
        put_u32(&mut bytes, type_ids_off as usize + 8, 2);
        put_u32(&mut bytes, proto_ids_off as usize, 3);
        put_u32(&mut bytes, proto_ids_off as usize + 4, 2);
        put_u32(&mut bytes, proto_ids_off as usize + 8, 0);
        put_u32(&mut bytes, method_ids_off as usize, 0);
        put_u32(&mut bytes, method_ids_off as usize + 4, 4);
        put_u32(&mut bytes, method_ids_off as usize + 8, 0);
        put_u32(&mut bytes, method_ids_off as usize + 12, 5);
        put_u32(&mut bytes, class_defs_off as usize, 0);
        put_u32(&mut bytes, class_defs_off as usize + 4, 1);
        put_u32(&mut bytes, class_defs_off as usize + 8, 1);
        put_u32(&mut bytes, class_defs_off as usize + 12, 0);
        put_u32(&mut bytes, class_defs_off as usize + 16, 7);
        put_u32(&mut bytes, class_defs_off as usize + 20, 0);
        put_u32(&mut bytes, class_defs_off as usize + 24, class_data_off);
        put_u32(&mut bytes, class_defs_off as usize + 28, 0);
        nexora_shield_dex::refresh_integrity(&mut bytes).expect("refresh fixture integrity");
        bytes
    }

    #[test]
    fn runtime_classifier_refuses_instance_string_getters() {
        let bytes = build_static_and_instance_string_getters();
        let dex = nexora_shield_dex::DexParser::parse(&bytes).expect("parse synthetic DEX");
        assert_eq!(dex.method_name(0), Some("getStatic"));
        assert_eq!(dex.method_name(1), Some("getInstance"));
        let identity = BuildIdentity::new("dev.nexora.shield.test", "test").expect("identity");
        let mut image = RuntimeImage::new(identity).expect("test image");
        // The static getter classifies fine.
        assert!(protect_binding(&dex, 0, 0, &mut image, None).is_ok());
        // The instance getter — the same body shape — is ineligible:
        // the classifier and `binding_identity` agree, so the
        // selector simply never selects it instead of failing the
        // whole protect later.
        let error = protect_binding(&dex, 1, 1, &mut image, None)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert!(
            error.contains("must be static, executable and unsynchronized"),
            "instance getter must be refused as non-static, got: {error}"
        );
        assert!(binding_identity(&dex, 1).is_err());
    }

    #[test]
    fn smali_type_references_finds_supers_interfaces_and_operands() {
        // Round 11 Paso 0, mechanism D: the closure scan must see
        // every class the code can resolve — superclass, interfaces,
        // field/method owners and type operands — and it stays
        // deliberately over-inclusive (a descriptor inside a string
        // constant still counts: the safe direction).
        let source = ".class public Ldev/nexora/runtime/MainActivity;\n.super Landroid/app/Activity;\n.implements Landroid/view/View$OnClickListener;\n.field private probe:Ldev/nexora/runtime/Probe;\n.method protected onCreate(Landroid/os/Bundle;)V\n    .registers 2\n    invoke-static {}, Ldev/nexora/runtime/Probe;->secret()Ljava/lang/String;\n    const-string v0, \"Ldev/nexora/runtime/QA;\"\n    return-void\n.end method\n";
        let references = smali_type_references(source);
        for expected in [
            "Ldev/nexora/runtime/MainActivity;",
            "Landroid/app/Activity;",
            "Landroid/view/View$OnClickListener;",
            "Ldev/nexora/runtime/Probe;",
            "Landroid/os/Bundle;",
            "Ljava/lang/String;",
            "Ldev/nexora/runtime/QA;",
        ] {
            assert!(
                references.contains(expected),
                "missing reference {expected} in {references:?}"
            );
        }
    }

    fn closure_smali_directory(label: &str, files: &[(&str, &str)]) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "nexora-shield-core-launcher-closure-{}-{label}",
            std::process::id()
        ));
        for (relative, source) in files {
            let path = directory.join(relative);
            fs::create_dir_all(path.parent().expect("smali parent")).expect("smali parent");
            fs::write(path, source).expect("write smali fixture");
        }
        directory
    }

    #[test]
    fn launcher_exempt_closure_is_transitive_and_stays_inside_units() {
        // Round 11 Paso 0, mechanism D: from the launcher, the
        // closure follows references transitively (MainActivity →
        // Probe → QA) and never pulls in framework classes or
        // classes no unit defines.
        let main = ".class public Ldev/nexora/runtime/MainActivity;\n.super Landroid/app/Activity;\n.method protected onCreate(Landroid/os/Bundle;)V\n    .registers 2\n    invoke-static {}, Ldev/nexora/runtime/Probe;->secret()Ljava/lang/String;\n    invoke-static {}, Ldev/nexora/runtime/QA;->check()V\n    return-void\n.end method\n";
        let probe = ".class public final Ldev/nexora/runtime/Probe;\n.super Ljava/lang/Object;\n.method public static secret()Ljava/lang/String;\n    .registers 1\n    invoke-static {}, Ldev/nexora/runtime/QA;->check()V\n    const-string v0, \"x\"\n    return-object v0\n.end method\n";
        let qa = ".class public final Ldev/nexora/runtime/QA;\n.super Ljava/lang/Object;\n.method public static check()V\n    .registers 1\n    return-void\n.end method\n";
        let unrelated = ".class public final Ldev/nexora/runtime/Unrelated;\n.super Ljava/lang/Object;\n.method public static run()V\n    .registers 1\n    return-void\n.end method\n";
        let directory = closure_smali_directory(
            "transitive",
            &[
                ("dev/nexora/runtime/MainActivity.smali", main),
                ("dev/nexora/runtime/Probe.smali", probe),
                ("dev/nexora/runtime/QA.smali", qa),
                ("dev/nexora/runtime/Unrelated.smali", unrelated),
            ],
        );
        let roots = BTreeSet::from(["Ldev/nexora/runtime/MainActivity;".to_owned()]);
        let closure = launcher_exempt_closure(std::slice::from_ref(&directory), &roots)
            .expect("closure over fixture smali");
        assert_eq!(
            closure,
            BTreeSet::from([
                "Ldev/nexora/runtime/MainActivity;".to_owned(),
                "Ldev/nexora/runtime/Probe;".to_owned(),
                "Ldev/nexora/runtime/QA;".to_owned(),
            ])
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn launcher_exempt_closure_refuses_an_undefined_root() {
        // A launcher activity the DEX does not define cannot be
        // exempted: the run must fail closed naming it, never ship
        // an APK that cannot boot on API 24–27.
        let directory = closure_smali_directory(
            "unknown-root",
            &[(
                "dev/nexora/runtime/Probe.smali",
                ".class public final Ldev/nexora/runtime/Probe;\n.super Ljava/lang/Object;\n",
            )],
        );
        let roots = BTreeSet::from(["Ldev/nexora/runtime/MainActivity;".to_owned()]);
        let error = launcher_exempt_closure(std::slice::from_ref(&directory), &roots)
            .expect_err("an undefined launcher root must fail closed");
        assert!(
            error
                .to_string()
                .contains("Ldev/nexora/runtime/MainActivity;"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    /// Synthetic DEX carrying the identity-delegate shape (or a
    /// mutation of it): `CoreComponentFactory` (type 0) extending
    /// `AppComponentFactory` (type 1), one `<init>` whose body is
    /// `invoke-super` to the superclass `<init>` (method 0) then
    /// `return-void`. `extra_virtual` adds an `instantiateActivity`
    /// override; `wide_init` widens the `<init>` body.
    #[allow(clippy::too_many_lines)] // one synthetic DEX literal: strings, ids and code items
    fn delegate_factory_dex(extra_virtual: bool, wide_init: bool) -> nexora_shield_dex::DexFile {
        use nexora_shield_dex::{
            ClassData, ClassDef, CodeItem, DexFile, DexHeader, DexString, EncodedMethod,
            Instruction, MethodId, ProtoId, ReferenceKind, TypeId,
        };
        let string = |value: &str| DexString {
            value: value.to_owned(),
            data_offset: 0,
            data_start: 0,
            byte_len: 0,
            utf16_len: 0,
        };
        // strings: 0 core, 1 super, 2 <init>, 3 V, 4 instantiateActivity
        let mut instructions = vec![
            Instruction {
                offset: 0,
                opcode: 0x74,
                width: 1,
                pseudo: None,
                branch_targets: Vec::new(),
                reference: Some((ReferenceKind::Method, 0)),
                secondary_reference: None,
            },
            Instruction {
                offset: 1,
                opcode: 0x0e,
                width: 1,
                pseudo: None,
                branch_targets: Vec::new(),
                reference: None,
                secondary_reference: None,
            },
        ];
        if wide_init {
            instructions.push(Instruction {
                offset: 2,
                opcode: 0x0e,
                width: 1,
                pseudo: None,
                branch_targets: Vec::new(),
                reference: None,
                secondary_reference: None,
            });
        }
        let mut virtual_methods = Vec::new();
        if extra_virtual {
            virtual_methods.push(EncodedMethod {
                method_idx: 2,
                access_flags: 0x0001,
                code_off: 200,
            });
        }
        let mut code_items = BTreeMap::from([(
            100u32,
            CodeItem {
                offset: 100,
                registers_size: 1,
                ins_size: 1,
                outs_size: 1,
                tries_size: 0,
                debug_info_off: 0,
                insns_size: u32::try_from(instructions.len()).unwrap_or(0),
                insns: Vec::new(),
                instructions,
                tries: Vec::new(),
                handlers: Vec::new(),
            },
        )]);
        if extra_virtual {
            code_items.insert(
                200,
                CodeItem {
                    offset: 200,
                    registers_size: 1,
                    ins_size: 1,
                    outs_size: 0,
                    tries_size: 0,
                    debug_info_off: 0,
                    insns_size: 1,
                    insns: Vec::new(),
                    instructions: vec![Instruction {
                        offset: 0,
                        opcode: 0x0e,
                        width: 1,
                        pseudo: None,
                        branch_targets: Vec::new(),
                        reference: None,
                        secondary_reference: None,
                    }],
                    tries: Vec::new(),
                    handlers: Vec::new(),
                },
            );
        }
        DexFile {
            bytes: Vec::new(),
            header: DexHeader {
                version: "039".to_owned(),
                checksum: 0,
                signature: [0u8; 20],
                file_size: 0,
                header_size: 0,
                endian_tag: 0,
                link_size: 0,
                link_off: 0,
                map_off: 0,
                string_ids_size: 0,
                string_ids_off: 0,
                type_ids_size: 0,
                type_ids_off: 0,
                proto_ids_size: 0,
                proto_ids_off: 0,
                field_ids_size: 0,
                field_ids_off: 0,
                method_ids_size: 0,
                method_ids_off: 0,
                class_defs_size: 0,
                class_defs_off: 0,
                data_size: 0,
                data_off: 0,
            },
            strings: vec![
                string("Landroidx/core/app/CoreComponentFactory;"),
                string("Landroid/app/AppComponentFactory;"),
                string("<init>"),
                string("V"),
                string("instantiateActivity"),
            ],
            types: vec![
                TypeId { descriptor_idx: 0 },
                TypeId { descriptor_idx: 1 },
                TypeId { descriptor_idx: 3 },
            ],
            protos: vec![ProtoId {
                shorty_idx: 3,
                return_type_idx: 2,
                parameters_off: 0,
                parameters: Vec::new(),
            }],
            fields: Vec::new(),
            methods: vec![
                // 0: AppComponentFactory.<init>()V (the super call)
                MethodId {
                    class_idx: 1,
                    proto_idx: 0,
                    name_idx: 2,
                },
                // 1: CoreComponentFactory.<init>()V (the delegate's own)
                MethodId {
                    class_idx: 0,
                    proto_idx: 0,
                    name_idx: 2,
                },
                // 2: CoreComponentFactory.instantiateActivity (only
                // referenced when extra_virtual mutates the shape)
                MethodId {
                    class_idx: 0,
                    proto_idx: 0,
                    name_idx: 4,
                },
            ],
            classes: vec![ClassDef {
                class_idx: 0,
                access_flags: 0x0001,
                superclass_idx: 1,
                interfaces_off: 0,
                source_file_idx: u32::MAX,
                annotations_off: 0,
                class_data_off: 1,
                static_values_off: 0,
            }],
            class_data: BTreeMap::from([(
                0u32,
                ClassData {
                    static_fields: Vec::new(),
                    instance_fields: Vec::new(),
                    direct_methods: vec![EncodedMethod {
                        method_idx: 1,
                        access_flags: 0x10001,
                        code_off: 100,
                    }],
                    virtual_methods,
                },
            )]),
            code_items,
        }
    }

    #[test]
    fn identity_delegate_factory_proof_accepts_the_empty_subclass() {
        // Round 11 Fase F task 6: the exact shape both real targets
        // ship (baksmali-verified) must pass the DEX proof.
        let dex = delegate_factory_dex(false, false);
        assert_eq!(
            verify_identity_delegate_factory_in(std::slice::from_ref(&dex))
                .expect("identity delegate proof"),
            "androidx.core.app.CoreComponentFactory"
        );
    }

    #[test]
    fn identity_delegate_factory_proof_refuses_real_behaviour() {
        // An instantiate* override is real factory behaviour the
        // stub cannot reproduce by falling back to super: refuse.
        let dex = delegate_factory_dex(true, false);
        assert!(
            verify_identity_delegate_factory_in(std::slice::from_ref(&dex)).is_err(),
            "an overriding factory must refuse"
        );
        // A wider <init> body is behaviour the proof does not cover.
        let dex = delegate_factory_dex(false, true);
        assert!(
            verify_identity_delegate_factory_in(std::slice::from_ref(&dex)).is_err(),
            "a widened <init> must refuse"
        );
        // No such class at all: the manifest name alone never suffices.
        let mut dex = delegate_factory_dex(false, false);
        dex.classes.clear();
        assert!(
            verify_identity_delegate_factory_in(std::slice::from_ref(&dex)).is_err(),
            "a missing delegate class must refuse"
        );
    }

    /// Grupo 5 (V1) fixture: one class `Lcom/test/C;` with
    /// two pure-integer methods (`add`, `mul`), a typical
    /// license-check shape (`check()Z` calling `add`), and a
    /// literal string getter (`secret`). Method indices:
    /// 0 add, 1 mul, 2 check, 3 secret.
    #[allow(clippy::too_many_lines)]
    fn v1_fixture_set() -> MultiDexSet {
        use nexora_shield_dex::{
            ClassData, ClassDef, CodeItem, DexFile, DexHeader, DexString, DexUnit, EncodedMethod,
            Instruction, MethodId, ProtoId, ReferenceKind, TypeId,
        };
        let string = |value: &str| DexString {
            value: value.to_owned(),
            data_offset: 0,
            data_start: 0,
            byte_len: 0,
            utf16_len: 0,
        };
        let instruction = |offset: u32, opcode: u8, width: u32, reference| Instruction {
            offset,
            opcode,
            width,
            pseudo: None,
            branch_targets: Vec::new(),
            reference,
            secondary_reference: None,
        };
        let code = |offset: u32,
                    registers_size: u16,
                    ins_size: u16,
                    insns: Vec<u16>,
                    instructions: Vec<Instruction>| CodeItem {
            offset,
            registers_size,
            ins_size,
            outs_size: 0,
            tries_size: 0,
            debug_info_off: 0,
            insns_size: u32::try_from(insns.len()).unwrap_or(0),
            insns,
            instructions,
            tries: Vec::new(),
            handlers: Vec::new(),
        };
        // add(II)I / mul(II)I: op v0, v1, v2; return v0.
        let int_code = |offset: u32, opcode: u16| {
            code(
                offset,
                3,
                2,
                vec![opcode, 0x0201, 0x000f],
                vec![
                    instruction(0, u8::try_from(opcode & 0xff).unwrap_or(0), 2, None),
                    instruction(2, 0x0f, 1, None),
                ],
            )
        };
        let dex = DexFile {
            bytes: Vec::new(),
            header: DexHeader {
                version: "039".to_owned(),
                checksum: 0,
                signature: [0u8; 20],
                file_size: 0,
                header_size: 0,
                endian_tag: 0,
                link_size: 0,
                link_off: 0,
                map_off: 0,
                string_ids_size: 0,
                string_ids_off: 0,
                type_ids_size: 0,
                type_ids_off: 0,
                proto_ids_size: 0,
                proto_ids_off: 0,
                field_ids_size: 0,
                field_ids_off: 0,
                method_ids_size: 0,
                method_ids_off: 0,
                class_defs_size: 0,
                class_defs_off: 0,
                data_size: 0,
                data_off: 0,
            },
            // 0 I, 1 Z, 2 String, 3 C, 4 add, 5 mul, 6 check,
            // 7 secret, 8 literal, 9 Object
            strings: vec![
                string("I"),
                string("Z"),
                string("Ljava/lang/String;"),
                string("Lcom/test/C;"),
                string("add"),
                string("mul"),
                string("check"),
                string("secret"),
                string("s3cr3t"),
                string("Ljava/lang/Object;"),
            ],
            // types: 0 I, 1 Z, 2 String, 3 C, 4 Object
            types: vec![
                TypeId { descriptor_idx: 0 },
                TypeId { descriptor_idx: 1 },
                TypeId { descriptor_idx: 2 },
                TypeId { descriptor_idx: 3 },
                TypeId { descriptor_idx: 9 },
            ],
            protos: vec![
                ProtoId {
                    shorty_idx: 0,
                    return_type_idx: 0,
                    parameters_off: 1,
                    parameters: vec![0, 0],
                },
                ProtoId {
                    shorty_idx: 1,
                    return_type_idx: 1,
                    parameters_off: 0,
                    parameters: Vec::new(),
                },
                ProtoId {
                    shorty_idx: 2,
                    return_type_idx: 2,
                    parameters_off: 0,
                    parameters: Vec::new(),
                },
            ],
            fields: Vec::new(),
            methods: vec![
                MethodId {
                    class_idx: 3,
                    proto_idx: 0,
                    name_idx: 4,
                },
                MethodId {
                    class_idx: 3,
                    proto_idx: 0,
                    name_idx: 5,
                },
                MethodId {
                    class_idx: 3,
                    proto_idx: 1,
                    name_idx: 6,
                },
                MethodId {
                    class_idx: 3,
                    proto_idx: 2,
                    name_idx: 7,
                },
            ],
            classes: vec![ClassDef {
                class_idx: 3,
                access_flags: 0x0001,
                superclass_idx: 4,
                interfaces_off: 0,
                source_file_idx: u32::MAX,
                annotations_off: 0,
                class_data_off: 1,
                static_values_off: 0,
            }],
            class_data: BTreeMap::from([(
                3u32,
                ClassData {
                    static_fields: Vec::new(),
                    instance_fields: Vec::new(),
                    direct_methods: (0..4u32)
                        .map(|method_idx| EncodedMethod {
                            method_idx,
                            access_flags: 0x0009,
                            code_off: 100 + method_idx * 100,
                        })
                        .collect(),
                    virtual_methods: Vec::new(),
                },
            )]),
            code_items: BTreeMap::from([
                (100u32, int_code(100, 0x0090)),
                (200u32, int_code(200, 0x0092)),
                (
                    300u32,
                    code(
                        300,
                        1,
                        0,
                        vec![0x0071, 0x0000, 0x0000, 0x000a, 0x000f],
                        vec![
                            instruction(0, 0x71, 3, Some((ReferenceKind::Method, 0))),
                            instruction(3, 0x0a, 1, None),
                            instruction(4, 0x0f, 1, None),
                        ],
                    ),
                ),
                (
                    400u32,
                    code(
                        400,
                        1,
                        0,
                        vec![0x001a, 8, 0x0011],
                        vec![
                            instruction(0, 0x1a, 2, Some((ReferenceKind::String, 8))),
                            instruction(2, 0x11, 1, None),
                        ],
                    ),
                ),
            ]),
        };
        MultiDexSet {
            units: vec![DexUnit {
                name: "classes.dex".to_owned(),
                index: 1,
                dex,
            }],
        }
    }

    fn v1_modules(marked: &[&str]) -> crate::ResolvedModuleSelection {
        let mut selection = crate::ModuleSelection::default();
        selection
            .set(
                crate::ModuleId::V1,
                crate::ModuleChoice {
                    enabled: true,
                    response: None,
                },
            )
            .expect("v1 choice");
        selection.v1_functions = marked.iter().map(|name| (*name).to_owned()).collect();
        crate::resolve_modules(
            crate::ProfileBase::Custom,
            &selection,
            crate::ValidationMode::Local,
        )
        .expect("resolve v1 modules")
    }

    #[test]
    fn v1_marked_mode_virtualizes_exactly_the_marked_function() {
        // Grupo 5: marked mode virtualizes the marked
        // eligible function only — the unmarked pure-integer
        // `mul` is NOT claimed (legacy auto suppressed), the
        // string getter stays claimed as data protection,
        // and the not-found marked name is named.
        let set = v1_fixture_set();
        let modules = v1_modules(&["com.test.C.add", "com.test.C.missing"]);
        let (selected, _selectors, outcome) =
            plan_runtime_selection_in(&set, &set, &modules).expect("plan");
        assert_eq!(outcome.mode.as_deref(), Some("marked_only"));
        assert_eq!(outcome.virtualized, ["com.test.C.add"]);
        assert_eq!(outcome.marked_not_found, ["com.test.C.missing"]);
        assert!(outcome.refused.is_empty(), "{outcome:?}");
        assert_eq!(outcome.legacy_virtualized, 0);
        assert!(outcome.not_applied_reason.is_none());
        assert!(selected[0].methods.contains(&0), "add selected");
        assert!(!selected[0].methods.contains(&1), "mul suppressed");
        assert!(selected[0].methods.contains(&3), "secret getter kept");
        // Measured cost on this run's lowered program.
        assert!(outcome.vm_bytecode_bytes > 0, "{outcome:?}");
        assert_eq!(outcome.dex_code_bytes, 6);
        assert_eq!(outcome.vm_instructions, 2);
        assert!(outcome.weighted_cost > 0);
        assert!(outcome.relative_cost_basis_points > 0);
        // Semantics: the virtualized program returns exactly
        // what the original method returns, through the
        // native int-VM tier that executes it on device.
        let lowered = DexLowerer::lower(
            &set.units[0].dex,
            0,
            EligibilityPolicy {
                allow_calls: false,
                allow_fields: false,
                allow_exceptions: false,
                ..EligibilityPolicy::default()
            },
        )
        .expect("lower add");
        let identity = BuildIdentity::new("com.test.c", "v1-test").expect("identity");
        let mut image = RuntimeImage::new(identity).expect("image");
        image.protect_int_vm(0, &lowered).expect("protect vm");
        for (left, right) in [(40, 2), (-1, 1), (i32::MAX, 1), (i32::MIN, -1)] {
            assert_eq!(
                image.execute_int_vm(0, &[left, right]).expect("execute vm"),
                left.wrapping_add(right),
                "add({left}, {right})"
            );
        }
    }

    #[test]
    fn v1_marked_ineligible_function_is_refused_with_exact_reason() {
        // Grupo 5: a typical license check (calls, boolean
        // return) is refused whole with each failing fact
        // named; nothing is substituted for it, the legacy
        // auto selection stays suppressed, and V1 records
        // not applied with the exact summary.
        let set = v1_fixture_set();
        let modules = v1_modules(&["com.test.C.check"]);
        let (selected, _selectors, outcome) =
            plan_runtime_selection_in(&set, &set, &modules).expect("plan");
        assert!(outcome.virtualized.is_empty(), "{outcome:?}");
        assert_eq!(outcome.refused.len(), 1);
        assert_eq!(outcome.refused[0].function, "com.test.C.check");
        assert!(
            outcome.refused[0].reason.contains("contains calls"),
            "{}",
            outcome.refused[0].reason
        );
        assert!(
            outcome.refused[0].reason.contains("return type is Z"),
            "{}",
            outcome.refused[0].reason
        );
        let reason = outcome.not_applied_reason.expect("not applied reason");
        assert!(reason.contains("1 refused"), "{reason}");
        assert!(!selected[0].methods.contains(&0), "no substitute");
        assert!(!selected[0].methods.contains(&1), "legacy suppressed");
        assert!(selected[0].methods.contains(&3), "getter still claimed");
    }

    #[test]
    fn v1_off_virtualizes_nothing_by_the_module() {
        // Grupo 5: V1 not selected (marked list inert) —
        // the module virtualizes nothing; the legacy
        // auto-eligible path is counted separately, never
        // presented as V1.
        let set = v1_fixture_set();
        let selection = crate::ModuleSelection {
            v1_functions: vec!["com.test.C.add".to_owned()],
            ..crate::ModuleSelection::default()
        };
        let modules = crate::resolve_modules(
            crate::ProfileBase::Custom,
            &selection,
            crate::ValidationMode::Local,
        )
        .expect("resolve");
        assert!(
            modules
                .warnings
                .iter()
                .any(|warning| warning.contains("v1 is not enabled")),
            "{:?}",
            modules.warnings
        );
        let (selected, _selectors, outcome) =
            plan_runtime_selection_in(&set, &set, &modules).expect("plan");
        assert_eq!(outcome.mode.as_deref(), Some("legacy_auto"));
        assert!(outcome.virtualized.is_empty(), "{outcome:?}");
        assert_eq!(outcome.legacy_virtualized, 2, "add + mul, legacy only");
        assert!(outcome.not_applied_reason.is_none());
        assert!(selected[0].methods.contains(&1));
    }

    #[test]
    fn v1_maximum_without_marked_functions_virtualizes_nothing_by_the_module() {
        // Grupo 5: Maximum includes V1; with no marked
        // functions the preset resolves with the recorded
        // warning, V1 virtualizes nothing and records not
        // applied with the exact reason, and the legacy
        // auto-eligible path keeps its verified behaviour.
        let set = v1_fixture_set();
        let modules = crate::resolve_modules(
            crate::ProfileBase::Maximum,
            &crate::ModuleSelection::default(),
            crate::ValidationMode::Local,
        )
        .expect("maximum resolves");
        assert!(modules.is_enabled(crate::ModuleId::V1));
        assert!(
            modules
                .warnings
                .iter()
                .any(|warning| warning.contains("v1 is enabled without marked")),
            "{:?}",
            modules.warnings
        );
        let (_selected, _selectors, outcome) =
            plan_runtime_selection_in(&set, &set, &modules).expect("plan");
        assert_eq!(outcome.mode.as_deref(), Some("legacy_auto"));
        assert!(outcome.virtualized.is_empty(), "{outcome:?}");
        assert_eq!(outcome.legacy_virtualized, 2);
        let reason = outcome
            .not_applied_reason
            .clone()
            .expect("not applied reason");
        assert!(
            reason.contains("without marked critical functions"),
            "{reason}"
        );
        // The honest record: V1 not applied, never applied
        // on the legacy path's behalf.
        let application = crate::ModuleApplication::from_selection_transform_assets_and_v1(
            &modules,
            &crate::TransformModuleOutcome::default(),
            true,
            crate::O4Outcome::default(),
            outcome,
        );
        assert!(
            application.applied.iter().all(|module| module.id != "v1"),
            "{application:?}"
        );
        assert!(
            application
                .not_applied
                .iter()
                .any(|module| module.id == crate::ModuleId::V1),
            "{application:?}"
        );
    }

    #[test]
    fn v1_o3_overlap_is_refused_at_transform_time_both_ways() {
        // Grupo 5 (plan §2.3): the O3 side already excludes
        // V1-marked functions at transform time (Grupo 4
        // test `o3_all_eligible_excludes_v1_marked_functions`);
        // here the V1 side refuses a function also marked
        // for O3 — written in descriptor form to prove the
        // normalized comparison — even when the selection
        // was constructed bypassing the validator (which
        // also rejects it; see the modules test).
        let set = v1_fixture_set();
        let mut modules = v1_modules(&["com.test.C.add"]);
        modules.enabled.insert(crate::ModuleId::O3);
        modules.o3_functions = vec!["Lcom/test/C;.add".to_owned()];
        let (selected, _selectors, outcome) =
            plan_runtime_selection_in(&set, &set, &modules).expect("plan");
        assert!(outcome.virtualized.is_empty(), "{outcome:?}");
        assert_eq!(outcome.excluded_o3, ["com.test.C.add"]);
        assert_eq!(outcome.refused.len(), 1);
        assert!(
            outcome.refused[0].reason.contains("both o3 and v1"),
            "{}",
            outcome.refused[0].reason
        );
        assert!(!selected[0].methods.contains(&0), "not virtualized");
    }

    #[test]
    fn v1_marked_string_getter_is_refused_as_not_virtualization() {
        // Grupo 5: a marked literal string getter is data
        // protection, not V1 virtualization — refused for
        // V1 with that exact reason, still claimed as a
        // protected string.
        let set = v1_fixture_set();
        let modules = v1_modules(&["com.test.C.secret"]);
        let (selected, _selectors, outcome) =
            plan_runtime_selection_in(&set, &set, &modules).expect("plan");
        assert!(outcome.virtualized.is_empty(), "{outcome:?}");
        assert_eq!(outcome.refused.len(), 1);
        assert!(
            outcome.refused[0].reason.contains("String() getter"),
            "{}",
            outcome.refused[0].reason
        );
        assert!(selected[0].methods.contains(&3), "still string-claimed");
    }
}
