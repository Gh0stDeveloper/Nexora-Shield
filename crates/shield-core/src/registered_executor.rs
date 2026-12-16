//! The ordinary lane's registered production executor (round 4).
//!
//! This is the implementation that turns the O1 `protect` from a
//! fail-closed plan into a real protection run: it wires the thirteen
//! `Required` stages through the primitives the earlier rounds built
//! (round-3 full DEX rewriter, round-3 packer, analyst-3 runtime /
//! native / guard / evidence helpers) behind the `ProductionExecutor`
//! trait, so the orchestrator (`execute_production_apk`) can promote
//! each stage on verified evidence and `ensure_ready()` can pass for
//! real.
//!
//! # Construction material (no `.nshield-private`, no CLI secrets)
//!
//! The executor receives everything it needs at construction time, from
//! its caller — never by re-reading CLI args, a config file, or
//! environment secrets at execution time (`PROTECT_DESIGN.md` §3.3).
//! The material is:
//!
//! * guard key source — `Ephemeral` by default (fresh OS-entropy key
//!   per build; only the verifying key ships in the runtime image);
//! * diversity seed source — `Ephemeral` by default (same reasoning);
//! * signing configuration — taken from the request (`--keystore` …);
//!   `None` is the unsigned lane (see below);
//! * tool locations — NDK directory, native source checkout, smali jars
//!   directory and java. Explicit paths win; otherwise the ordinary
//!   lane's environment contract applies (`ANDROID_NDK_HOME` for the
//!   NDK, `NEXORA_SHIELD_NATIVE_SOURCE` for the Shield workspace
//!   checkout the `.so` is built from, `NEXORA_SHIELD_SMALI_DIR` for
//!   the pinned smali/baksmali jars, `NEXORA_SHIELD_JAVA` or `JAVA_HOME`
//!   or `java` on `PATH` for the JDK). Tool locations are resolved
//!   lazily, inside the method that needs them, so constructing the
//!   executor never fails for a missing toolchain — a run that needs a
//!   tool it cannot find fails closed with the specific reason instead.
//!
//! # The unsigned lane
//!
//! With no signing configuration the executor still protects the APK
//! (DEX rewrite, packing, runtime, native libraries, guard, RASP) and
//! publishes it unsigned, with `signed: false` and no signer digest in
//! evidence. The guard is then bound to the zero certificate digest:
//! a content binding only (every entry hashed in the manifest), with no
//! signer binding — the evidence says so, and the release decision stays
//! `no-go`. The signed lane binds the real signer digest (read from the
//! keystore with `keytool -exportcert` before binding) and
//! `finish_production_apk_with_tools` enforces that the final APK's
//! actual signer digest equals the bound digest.
//!
//! # Option B: no keys anywhere — and round 10 phase A: keys derived, never stored
//!
//! There is no client root key, no key share and no ciphertext in this
//! executor: the guard key is build-private (signing key never leaves
//! the build machine, only the verifying key ships), the diversity seed
//! is ephemeral, and the packed DEX is obfuscated, not encrypted. The
//! RASP mode follows the frozen policy (round 8): `Enforce` only when
//! the user selected `RaspRuntime`, `ReportOnly` otherwise — the guard
//! binds either way (integrity needs it), but enforces only a chosen
//! control.
//!
//! Round 10 phase A adds encrypted packing on top, without changing
//! that posture: the `.dat` v2 body is XChaCha20-Poly1305 under a
//! per-unit content key derived at pack time from the bound
//! certificate + per-build constants + build identity
//! (`protect_data_and_runtime` resolves the binding and the schedule).
//! The key is never stored anywhere — not in the APK, not in a file,
//! not in the evidence: the runtime stub re-derives it from the APK
//! signature. What the executor records is only the public binding
//! (source, certificate fingerprint, warnings).

use crate::{
    android_binary_xml::{
        runtime_manifest_application, runtime_manifest_contract, runtime_manifest_version,
    },
    android_runtime::{plan_runtime_selection, resolve_diversity_seed},
    attestation_executor::{
        AttestationCheckOutcome, AttestationCheckRequest, AttestationVerifier,
        NO_ATTESTATION_PROVIDER,
    },
    dex_stage::decide_rename,
    executor::{check_o1_eligibility, requirement_of},
    packer::PackingSchedule,
    runtime_smali::refuse,
    signing_cert::{
        generate_keystore_certificate_sha256, input_signer_sha256, keystore_certificate_sha256,
        pem_certificate_sha256, resolve_apksigner, GeneratedKeystore, PlayCert,
        ResolvedSigningCert, SigningCertSource, GENERATED_CERT_NOTE, GENERATED_KEY_ALIAS,
        INPUT_SIGNATURE_WARNING, USER_KEYSTORE_PLAY_WARNING,
    },
    AndroidAbi, AndroidRuntimePlan, CoreError, DiversitySeedSource, EffectiveProductionPolicy,
    FinalVerification, GuardKeySource, NativeBuild, NativeToolchain, ProductionBuildContext,
    ProductionControl, ProductionExecutor, ProductionStage, ProtectionRequest, RebuildOutcome,
    Result, SmaliTools, StageRequirement, TransformedDex,
};
use nexora_shield_crypto::{derive_content_root_gated, BuildIdentity, KeySchedule};
use nexora_shield_dex::{
    canonical_dex_index, DexInput, FlowLayerConfig, MultiDexRewriteConfig, MultiDexSet,
    RenameConfig,
};
use nexora_shield_diversity::{BuildSeedContext, DiversityDomain, SeedDeriver};
use nexora_shield_integrity::Sha256Digest;
use nexora_shield_package::{
    read_decoded_entry, read_zip_directory, sha256_file, verify_apk_structure,
};
use nexora_shield_rasp::PolicyMode;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use zeroize::{Zeroize, Zeroizing};

/// Construction material for the ordinary production executor.
///
/// Everything is a path, a flag, or a source label — no secret bytes:
/// the guard key and the diversity seed are generated per build from
/// their sources (`Ephemeral` by default), and the signing keystore
/// password is resolved by `apksigner`/`keytool` from its environment
/// variable, never read into this struct.
#[derive(Debug, Clone)]
pub struct OrdinaryExecutorMaterial {
    /// How the APK-guard signing key is obtained (`Ephemeral` default).
    pub guard_key_source: GuardKeySource,
    /// How the diversity seed is obtained (`Ephemeral` default).
    pub diversity_seed_source: DiversitySeedSource,
    /// Signing configuration from the request (`None` = unsigned lane).
    pub signing: Option<nexora_shield_package::SigningConfig>,
    /// Certificate binding source from the request (`--signing-cert`;
    /// `None` = default: the input APK's signature).
    pub signing_cert: Option<SigningCertSource>,
    /// Whether the frozen graph requires alignment.
    pub align: bool,
    /// NDK directory override (`None` → `ANDROID_NDK_HOME` at probe time).
    pub ndk_directory: Option<PathBuf>,
    /// Shield workspace checkout the native runtime is built from
    /// (`None` → `NEXORA_SHIELD_NATIVE_SOURCE`).
    pub native_source: Option<PathBuf>,
    /// Directory with the pinned smali/baksmali jars
    /// (`None` → `NEXORA_SHIELD_SMALI_DIR`).
    pub smali_directory: Option<PathBuf>,
    /// JDK `java` binary (`None` → `NEXORA_SHIELD_JAVA`, `JAVA_HOME`, `PATH`).
    pub smali_java: Option<PathBuf>,
    /// `zipalign` override (`None` → `PATH` discovery).
    pub zipalign: Option<PathBuf>,
    /// `apksigner` override (`None` → `PATH` discovery).
    pub apksigner: Option<PathBuf>,
    /// Per-library native encryption selection (round 11 Fase B,
    /// tarea 1): the user's protect/exclude marks per
    /// `(entry, ABI)`. `None` keeps the profile default — protect
    /// every foreign library in Hardened/Maximum, passthrough in
    /// Standard/Custom (PLAN §12.2).
    pub native_library_selection: Option<crate::NativeLibrarySelection>,
    /// Google Cloud project number for the Play Integrity install
    /// wiring (round 11 Fase D, §6.5): passed to
    /// `nInstallPlayIntegrity` when the resolved profile enables
    /// attestation. `None` → `NEXORA_SHIELD_CLOUD_PROJECT_NUMBER`
    /// from the environment, absent → `0` (none: a
    /// Play-distributed app needs no number). The number itself
    /// is the protector user's Google Cloud project; it is never
    /// invented and never stored in the repo.
    pub cloud_project_number: Option<u64>,
    /// Whether the cached signed server verdict counts as STRONG
    /// evidence (round 11 Fase D, tarea 4, opt-in): `None` →
    /// `NEXORA_SHIELD_CACHED_VERDICT` from the environment
    /// (`1`/`true` → on), absent → off. The plan default is off,
    /// never on unless the protector user chooses it.
    pub cached_verdict: Option<bool>,
    /// SHA-256 pin of the server public key's SPKI DER for the
    /// cached verdict (round 11 Fase D, tarea 4). `None` →
    /// `NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN` from the
    /// environment (64 lower- or upper-case hex characters),
    /// absent → all zeros (no key pinned). Enabling the cached
    /// verdict without a pin fails the run closed. The pin is a
    /// public-key hash, not a secret, and is the protector
    /// user's server key — never invented, never stored in the
    /// repo.
    pub cached_verdict_server_key_pin: Option<[u8; 32]>,
    /// Maximum lifetime of a cached verdict, in seconds (round
    /// 11 Fase D, tarea 4). `None` →
    /// `NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS` from the
    /// environment, absent → `0` (the 24 h default). A negative
    /// value fails the run closed.
    pub cached_verdict_max_ttl_seconds: Option<i64>,
}

impl OrdinaryExecutorMaterial {
    /// Default material for a request: ephemeral guard key and diversity
    /// seed, signing/alignment from the request, tool locations from the
    /// environment contract (resolved lazily by the executor methods).
    #[must_use]
    pub fn from_request_and_environment(request: &ProtectionRequest) -> Self {
        Self {
            guard_key_source: GuardKeySource::Ephemeral,
            diversity_seed_source: DiversitySeedSource::Ephemeral,
            signing: request.signing.clone(),
            signing_cert: request.signing_cert.clone(),
            align: request.align,
            ndk_directory: None,
            native_source: None,
            smali_directory: None,
            smali_java: None,
            zipalign: request.zipalign.clone(),
            apksigner: request.apksigner.clone(),
            native_library_selection: request.native_library_selection.clone(),
            cloud_project_number: None,
            cached_verdict: None,
            cached_verdict_server_key_pin: None,
            cached_verdict_max_ttl_seconds: None,
        }
    }

    /// Resolve the Google Cloud project number for the Play
    /// Integrity install wiring (round 11 Fase D, §6.5): the
    /// explicit material override wins; otherwise
    /// `NEXORA_SHIELD_CLOUD_PROJECT_NUMBER` from the
    /// environment; absent → `0` (none). A present but
    /// unparsable value fails closed with the exact reason —
    /// a mistyped number must never silently become "none".
    ///
    /// # Errors
    /// Rejects a present-but-unparsable environment value.
    fn cloud_project_number(&self) -> Result<u64> {
        if let Some(number) = self.cloud_project_number {
            return Ok(number);
        }
        match std::env::var("NEXORA_SHIELD_CLOUD_PROJECT_NUMBER") {
            Err(std::env::VarError::NotPresent) => Ok(0),
            Err(error) => Err(CoreError::InvalidRequest(format!(
                "NEXORA_SHIELD_CLOUD_PROJECT_NUMBER unreadable: {error}"
            ))),
            Ok(value) => value.trim().parse::<u64>().map_err(|_| {
                CoreError::InvalidRequest(
                    "NEXORA_SHIELD_CLOUD_PROJECT_NUMBER is not a valid project number".to_owned(),
                )
            }),
        }
    }

    /// Resolve whether the cached signed server verdict counts
    /// as STRONG evidence (round 11 Fase D, tarea 4): the
    /// explicit material override wins; otherwise
    /// `NEXORA_SHIELD_CACHED_VERDICT` from the environment
    /// (`1`/`true` → on, `0`/`false` → off, case-insensitive);
    /// absent → off. A present but unparsable value fails closed
    /// — a mistyped value must never silently become "off" (or
    /// "on").
    ///
    /// # Errors
    /// Rejects a present-but-unparsable environment value.
    fn cached_verdict_enabled(&self) -> Result<bool> {
        if let Some(enabled) = self.cached_verdict {
            return Ok(enabled);
        }
        match std::env::var("NEXORA_SHIELD_CACHED_VERDICT") {
            Err(std::env::VarError::NotPresent) => Ok(false),
            Err(error) => Err(CoreError::InvalidRequest(format!(
                "NEXORA_SHIELD_CACHED_VERDICT unreadable: {error}"
            ))),
            Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
                "1" | "true" => Ok(true),
                "0" | "false" => Ok(false),
                _ => Err(CoreError::InvalidRequest(
                    "NEXORA_SHIELD_CACHED_VERDICT must be 1/true or 0/false".to_owned(),
                )),
            },
        }
    }

    /// Resolve the SHA-256 pin of the server public key for the
    /// cached verdict (round 11 Fase D, tarea 4): the explicit
    /// material override wins; otherwise
    /// `NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN` from the
    /// environment (64 hex characters); absent → all zeros (no
    /// key pinned). A present but malformed value fails closed.
    ///
    /// # Errors
    /// Rejects a present-but-malformed environment value.
    fn cached_verdict_server_key_pin(&self) -> Result<[u8; 32]> {
        if let Some(pin) = self.cached_verdict_server_key_pin {
            return Ok(pin);
        }
        match std::env::var("NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN") {
            Err(std::env::VarError::NotPresent) => Ok([0_u8; 32]),
            Err(error) => Err(CoreError::InvalidRequest(format!(
                "NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN unreadable: {error}"
            ))),
            Ok(value) => crate::keystore_rewrap::hex_decode_32(value.trim()).ok_or_else(|| {
                CoreError::InvalidRequest(
                    "NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN must be 64 hex characters".to_owned(),
                )
            }),
        }
    }

    /// Resolve the maximum lifetime of a cached verdict, in
    /// seconds (round 11 Fase D, tarea 4): the explicit material
    /// override wins; otherwise
    /// `NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS` from the
    /// environment; absent → `0` (the 24 h default). A present
    /// but unparsable or negative value fails closed.
    ///
    /// # Errors
    /// Rejects a present-but-unparsable or negative environment value.
    fn cached_verdict_max_ttl_seconds(&self) -> Result<i64> {
        if let Some(ttl) = self.cached_verdict_max_ttl_seconds {
            if ttl < 0 {
                return Err(CoreError::InvalidRequest(
                    "cached verdict TTL must not be negative".to_owned(),
                ));
            }
            return Ok(ttl);
        }
        match std::env::var("NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS") {
            Err(std::env::VarError::NotPresent) => Ok(0),
            Err(error) => Err(CoreError::InvalidRequest(format!(
                "NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS unreadable: {error}"
            ))),
            Ok(value) => {
                let ttl = value.trim().parse::<i64>().map_err(|_| {
                    CoreError::InvalidRequest(
                        "NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS is not a valid number of seconds"
                            .to_owned(),
                    )
                })?;
                if ttl < 0 {
                    return Err(CoreError::InvalidRequest(
                        "NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS must not be negative"
                            .to_owned(),
                    ));
                }
                Ok(ttl)
            }
        }
    }
}

/// The registered production executor for the ordinary lane.
///
/// Constructed once per run from [`OrdinaryExecutorMaterial`]; the
/// trait methods are the thirteen `Required` stages, in order. The
/// executor holds no per-run state: every method derives what it needs
/// from its arguments plus the construction material, so a run cannot
/// leak state into the next one.
///
/// Attestation (round 9, R10) is the one piece that does not come from
/// the material: the provider is attached by the caller with
/// [`with_attestation_verifier`](Self::with_attestation_verifier).
/// `from_request_and_environment` attaches none — no provider is
/// configured from the environment in this round, because the real
/// provider is Pedro's G0 decision and its server lives outside this
/// repository. Selecting attestation on an executor without a provider
/// fails closed at the orchestrator's gate.
#[derive(Debug, Clone)]
pub struct OrdinaryProductionExecutor {
    material: OrdinaryExecutorMaterial,
    attestation: Option<Rc<dyn AttestationVerifier>>,
}

impl OrdinaryProductionExecutor {
    /// Build the executor from explicit construction material.
    #[must_use]
    pub fn new(material: OrdinaryExecutorMaterial) -> Self {
        Self {
            material,
            attestation: None,
        }
    }

    /// Build the executor for a request, with tool locations from the
    /// environment contract.
    #[must_use]
    pub fn from_request_and_environment(request: &ProtectionRequest) -> Self {
        Self::new(OrdinaryExecutorMaterial::from_request_and_environment(
            request,
        ))
    }

    /// Attach an attestation provider to this executor (round 9, R10).
    ///
    /// The provider implements [`AttestationVerifier`] — the minimal
    /// interface the executor evaluates — and is normally an adapter
    /// over `shield-attestation` (analyst B) against the configured
    /// server. Without it, selecting attestation fails closed.
    #[must_use]
    pub fn with_attestation_verifier(mut self, verifier: Rc<dyn AttestationVerifier>) -> Self {
        self.attestation = Some(verifier);
        self
    }

    /// Attach the user's per-library native encryption selection
    /// (round 11 Fase B, tarea 1) to this executor's material:
    /// which foreign `.so` files (per entry + ABI) to seal into
    /// the per-ABI native containers in Hardened/Maximum.
    /// Unlisted libraries keep the profile default (protect).
    /// Standard/Custom keep the round-5 passthrough regardless
    /// (PLAN §12.2); the selection is still validated against the
    /// input inventory and recorded in the evidence reasons.
    #[must_use]
    pub fn with_native_library_selection(
        mut self,
        selection: crate::NativeLibrarySelection,
    ) -> Self {
        self.material.native_library_selection = Some(selection);
        self
    }

    /// Resolve the native-source checkout: explicit material, else the
    /// `NEXORA_SHIELD_NATIVE_SOURCE` environment variable.
    fn native_source(&self) -> Result<PathBuf> {
        if let Some(source) = &self.material.native_source {
            return Ok(source.clone());
        }
        std::env::var_os("NEXORA_SHIELD_NATIVE_SOURCE")
            .map(PathBuf::from)
            .ok_or_else(|| {
                crate::runtime_smali::refuse(
                    "native source checkout is not configured: set NEXORA_SHIELD_NATIVE_SOURCE to the Shield workspace checkout; the native runtime is built from source, never substituted",
                )
            })
    }

    /// Resolve the smali jars directory: explicit material, else
    /// `NEXORA_SHIELD_SMALI_DIR`.
    fn smali_directory(&self) -> Result<PathBuf> {
        if let Some(directory) = &self.material.smali_directory {
            return Ok(directory.clone());
        }
        std::env::var_os("NEXORA_SHIELD_SMALI_DIR")
            .map(PathBuf::from)
            .ok_or_else(|| {
                crate::runtime_smali::refuse(
                    "smali tools directory is not configured: set NEXORA_SHIELD_SMALI_DIR to the directory with the pinned smali/baksmali jars",
                )
            })
    }

    /// Resolve the JDK `java` binary: explicit material, else
    /// `NEXORA_SHIELD_JAVA`, else `$JAVA_HOME/bin/java`, else `java`
    /// found on `PATH`. The same binary's directory supplies `keytool`
    /// for the signed lane.
    fn java(&self) -> Result<PathBuf> {
        if let Some(java) = &self.material.smali_java {
            return Ok(java.clone());
        }
        if let Some(java) = std::env::var_os("NEXORA_SHIELD_JAVA") {
            return Ok(PathBuf::from(java));
        }
        if let Some(home) = std::env::var_os("JAVA_HOME") {
            let java = PathBuf::from(home).join("bin").join("java");
            if java.is_file() {
                return Ok(java);
            }
        }
        if let Some(path) = std::env::var_os("PATH") {
            for directory in std::env::split_paths(&path) {
                let java = directory.join("java");
                if java.is_file() {
                    return Ok(java);
                }
            }
        }
        Err(crate::runtime_smali::refuse(
            "JDK java is unavailable: set NEXORA_SHIELD_JAVA or JAVA_HOME to a JDK 21+ installation",
        ))
    }

    /// Resolve the JDK `keytool` binary next to the resolved `java`.
    fn keytool(&self) -> Result<PathBuf> {
        let java = self.java()?;
        let keytool = java
            .parent()
            .map(|dir| dir.join("keytool"))
            .ok_or_else(|| {
                crate::runtime_smali::refuse("JDK java has no parent directory for keytool")
            })?;
        if !keytool.is_file() {
            return Err(crate::runtime_smali::refuse(
                "keytool is unavailable next to the JDK java; the signed lane needs a JDK to read the signer certificate",
            ));
        }
        Ok(keytool)
    }

    /// The certificate digest bound into the integrity guard.
    ///
    /// Signed lane: the SHA-256 of the DER certificate exported from
    /// the signing keystore with `keytool -exportcert` — the same
    /// digest `apksigner verify --print-certs` reports for the final
    /// APK, so `finish_production_apk_with_tools` can enforce the
    /// binding. The keystore password is passed to keytool as
    /// `-storepass:env <VAR>`: the variable *name* travels on the
    /// command line, the value never does.
    ///
    /// Unsigned lane: the zero digest — a content binding only (see the
    /// module docs); there is no signer to bind.
    fn guard_certificate(&self) -> Result<[u8; 32]> {
        let Some(signing) = &self.material.signing else {
            return Ok([0u8; 32]);
        };
        let keytool = self.keytool()?;
        // Hash the DER certificate, not keytool's raw stdout: some JDKs
        // (Temurin prints `Command line args: [...]` on stdout before
        // the DER bytes) prefix the export with a banner, and hashing
        // banner + DER gives a digest no signer ever reports — the
        // signed lane then fails closed at the signer check with a
        // mismatch that looks like a wrong keystore. `extract_der_certificate`
        // finds the DER SEQUENCE that exactly consumes the rest of
        // stdout; anything else fails closed here.
        keystore_certificate_sha256(
            &keytool,
            &signing.keystore,
            &signing.key_alias,
            &signing.keystore_password_env,
        )
    }

    /// Resolve the certificate binding for this run (round 10 phase A,
    /// plan §3.4): the SHA-256 the content root derives from, from the
    /// source the request chose, plus the evidence for that source.
    ///
    /// * No `--signing-cert` (default): the signature of the input APK
    ///   (`apksigner verify --print-certs`), with the explicit
    ///   re-signing warning. An unsigned input fails closed here.
    /// * `play:`: the Play Console certificate (PEM file or
    ///   fingerprint). No warning: this is the correct source for
    ///   Play-distributed apps.
    /// * `keystore`: the certificate exported from the signing
    ///   keystore (`--keystore`/`--alias`), with the Play warning.
    /// * `generate`: a keypair + certificate generated with `keytool`
    ///   (refusing to overwrite an existing keystore), with the Play
    ///   note; the generated keystore also becomes the run's signing
    ///   keystore (see `rebuild_align_sign`).
    ///
    /// No secret is ever returned: only the certificate hash, the
    /// source label, warnings, and (for source 3) the generated
    /// keystore's path/alias/password-variable name.
    /// # Errors
    /// Rejects an unsigned input for the default, a missing tool, a
    /// missing keystore, an ambiguous signer, and a generate request
    /// without its password variable or with an existing keystore path.
    fn resolve_signing_certificate(
        &self,
        context: &ProductionBuildContext,
    ) -> Result<ResolvedSigningCert> {
        match &self.material.signing_cert {
            None => {
                let apksigner = resolve_apksigner(self.material.apksigner.as_deref())?;
                let certificate = input_signer_sha256(&apksigner, context.input())?;
                // When the run also signs the output, the signer that
                // will sign it must be the certificate the content
                // binds to: the finish step enforces that the final
                // signer equals the bound certificate, and the runtime
                // stub derives from the distributed signature. An
                // input signed with another key than the output
                // keystore would protect an APK that can never start —
                // fail closed now, with the exact fix, instead of
                // late at the finish step with a confusing mismatch.
                if self.material.signing.is_some() {
                    let output_signer = self.guard_certificate()?;
                    if output_signer != certificate {
                        return Err(crate::runtime_smali::refuse(
                            "input APK is signed with a different certificate than the keystore that will sign the output; the content binding (input signature) and the output signer disagree — bind explicitly with --signing-cert keystore (to the output signer) or sign the output with the key that signed the input",
                        ));
                    }
                }
                Ok(ResolvedSigningCert {
                    certificate_sha256: certificate,
                    source_label: "input-apk-signature",
                    warnings: vec![INPUT_SIGNATURE_WARNING.to_owned()],
                    generated_keystore: None,
                })
            }
            Some(SigningCertSource::Play(play)) => {
                // The Play signing certificate is the certificate of
                // the APK Play distributes — which the protector never
                // signs with (the user does not hold Play's signing
                // key). Signing the protector output with the upload
                // keystore while binding to the Play certificate would
                // fail the finish step's signer enforcement, so this
                // combination is refused here: the Play flow runs
                // unsigned and lets Play sign after upload.
                if self.material.signing.is_some() {
                    return Err(crate::runtime_smali::refuse(
                        "--signing-cert play: cannot be combined with --keystore: the protector would sign with the upload key while the content binds to the Play signing certificate (which the protector does not hold) — run unsigned and let Play sign after upload, or bind to the upload keystore with --signing-cert keystore",
                    ));
                }
                let certificate = match play {
                    PlayCert::PemFile(path) => pem_certificate_sha256(path)?,
                    PlayCert::Fingerprint(fingerprint) => *fingerprint,
                };
                Ok(ResolvedSigningCert {
                    certificate_sha256: certificate,
                    source_label: "play-console",
                    warnings: Vec::new(),
                    generated_keystore: None,
                })
            }
            Some(SigningCertSource::UserKeystore) => {
                let signing = self.material.signing.as_ref().ok_or_else(|| {
                    crate::runtime_smali::refuse(
                        "--signing-cert keystore requires --keystore/--alias: there is no signing keystore to read the certificate from",
                    )
                })?;
                let keytool = self.keytool()?;
                let certificate = keystore_certificate_sha256(
                    &keytool,
                    &signing.keystore,
                    &signing.key_alias,
                    &signing.keystore_password_env,
                )?;
                Ok(ResolvedSigningCert {
                    certificate_sha256: certificate,
                    source_label: "user-keystore",
                    warnings: vec![USER_KEYSTORE_PLAY_WARNING.to_owned()],
                    generated_keystore: None,
                })
            }
            Some(SigningCertSource::Generate {
                keystore,
                password_env,
            }) => {
                // The generated keystore becomes the run's signing
                // keystore (see `rebuild_align_sign`): combining it
                // with an explicit `--keystore` would leave two
                // signers for one output, so it is refused here.
                if self.material.signing.is_some() {
                    return Err(crate::runtime_smali::refuse(
                        "--signing-cert generate cannot be combined with --keystore: the protector generates the signing keystore for this run",
                    ));
                }
                let keytool = self.keytool()?;
                let certificate =
                    generate_keystore_certificate_sha256(&keytool, keystore, password_env)?;
                Ok(ResolvedSigningCert {
                    certificate_sha256: certificate,
                    source_label: "generated",
                    warnings: vec![GENERATED_CERT_NOTE.to_owned()],
                    generated_keystore: Some(GeneratedKeystore {
                        keystore: keystore.clone(),
                        key_alias: GENERATED_KEY_ALIAS.to_owned(),
                        keystore_password_env: password_env.clone(),
                        key_password_env: password_env.clone(),
                    }),
                })
            }
        }
    }

    /// Build the run's encrypted-packing schedule (round 10 phase A):
    /// resolve the certificate binding, derive the per-build
    /// constants from the plan (diversified native-constant words
    /// when diversity is on, the identity fallback otherwise), and
    /// derive the content root + schedule from the three ingredients
    /// (certificate hash, constants, build identity).
    ///
    /// The build identity is the plan image's own identity (the
    /// transformed APK's package + the `shield-<sha>` build id), so
    /// the schedule belongs to exactly this build. `min_sdk` is the
    /// transformed APK's manifest minSdk: the schedule records the
    /// packed-DEX loader decided from it and the run profile (round
    /// 10 phase E), so the evidence states which loader the stub
    /// will use — the gate already refused combinations that cannot
    /// load, and this is the second, schedule-time check of the same
    /// decision.
    /// # Errors
    /// Rejects an unresolvable binding, missing derivation constants,
    /// any key-derivation failure, and a profile + minSdk combination
    /// the packed DEX loader cannot serve.
    fn resolve_content_packing(
        &self,
        context: &ProductionBuildContext,
        plan: &AndroidRuntimePlan,
        min_sdk: u32,
    ) -> Result<PackingSchedule> {
        let binding = self.resolve_signing_certificate(context)?;
        let loader = crate::packer::packed_dex_loader_for(context.policy().profile, min_sdk)
            .map_err(CoreError::InvalidRequest)?;
        let constants_source = if plan.diversity_enabled() {
            "diversity-native-constants"
        } else {
            "identity-fallback"
        };
        let mut constants = Zeroizing::new(plan.derivation_build_constants()?);
        let identity = BuildIdentity::new(&plan.image().application_id, &plan.image().build_id)
            .map_err(|_| crate::runtime_smali::refuse("invalid runtime build identity"))?;
        // Round 11 Fase D, tarea 2: when the resolved profile
        // requires the STRONG gate, the content root derives with
        // the gate domain ingredient — a gate-on build seals under
        // a different root than the same gate-off build, and the
        // runtime derives gated only when it holds verified STRONG
        // evidence (D3 supplies it). The gate bit rides in the
        // runtime image (slot 4102) via the attestation wiring
        // bound above; a plan without wiring derives ungated.
        let strong_gate = plan
            .attestation_wiring()
            .is_some_and(|wiring| wiring.strong_gate);
        let gate = if strong_gate {
            nexora_shield_crypto::ContentKeyGate::StrongGate
        } else {
            nexora_shield_crypto::ContentKeyGate::Ungated
        };
        let root =
            derive_content_root_gated(&binding.certificate_sha256, &constants, &identity, gate)
                .map_err(|error| {
                    CoreError::InvalidRequest(format!("content root derivation failed: {error}"))
                })?;
        let schedule = KeySchedule::new(root.as_ref(), identity).map_err(|error| {
            CoreError::InvalidRequest(format!("content schedule failed: {error}"))
        })?;
        // Round 11 Fase A, tarea 2: the white-box tables are built
        // here, from this schedule and the same per-build constants
        // that fed the root — the protector's constants plus the
        // build identity, exactly the ingredients
        // `WhiteBoxTables::generate_for_build` requires. The tables
        // ride in the `PackingSchedule` so every `.dat` this run
        // emits carries the wrapped key; the constants are zeroed
        // right after, as before.
        //
        // Round 11 Fase E, tarea 1 (PLAN §7.1): white-box only in
        // Maximum (`whitebox_applies_to`). Standard/Hardened keep
        // the round-10 HKDF derivation, which is their documented
        // guarantee — so their schedules carry no tables and pack
        // the legacy v2 layout (`white_box_tables: None`). The
        // runtime already opens both layouts (`try_open_once`
        // dispatches on length) and the native containers dispatch
        // on the same `Option`, so no other call site changes.
        let white_box_tables = if whitebox_applies_to(context.policy().profile) {
            Some(schedule.white_box_tables(&constants).map_err(|error| {
                CoreError::InvalidRequest(format!("white-box tables failed: {error}"))
            })?)
        } else {
            None
        };
        // Opaque asset names for this run: name key from the same
        // constants + identity, derived before the constants are
        // zeroed. Packed units and native containers ship as
        // `assets/<32 hex>`; the guard derives the same key in
        // `add_guard` (and the runtime re-derives it to locate the
        // guard), so all three surfaces agree per build.
        let asset_name_key =
            nexora_shield_crypto::derive_asset_name_key(&constants, schedule.identity()).map_err(
                |error| {
                    CoreError::InvalidRequest(format!("asset name key derivation failed: {error}"))
                },
            )?;
        constants.zeroize();
        Ok(PackingSchedule {
            schedule,
            white_box_tables,
            binding,
            format: crate::packer::PACKER_VERSION_V2,
            sealed_image_entries: 0,
            constants_source,
            loader,
            loader_min_sdk: min_sdk,
            loader_profile: context.policy().profile,
            require_hardware_keystore: context.policy().require_hardware_keystore(),
            strong_gate,
            asset_name_key: Some(asset_name_key),
        })
    }

    /// Read the transformed APK's manifest once: package, minSdk and
    /// the `Application` class (if any).
    fn transformed_manifest(transformed_apk: &Path) -> Result<(String, u32, Option<String>)> {
        let directory = read_zip_directory(transformed_apk)?;
        let entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == "AndroidManifest.xml")
            .ok_or_else(|| {
                CoreError::InvalidRequest("transformed APK has no AndroidManifest.xml".into())
            })?;
        let bytes = read_decoded_entry(transformed_apk, entry, 16 * 1024 * 1024)?;
        let (package, min_sdk) = runtime_manifest_contract(&bytes)?;
        let application = runtime_manifest_application(&bytes)?;
        Ok((package, min_sdk, application))
    }

    /// Read every transformed DEX unit from the staged APK, by canonical
    /// entry name.
    fn transformed_dex_units(transformed_apk: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
        let directory = read_zip_directory(transformed_apk)?;
        let mut units = BTreeMap::new();
        for entry in &directory.entries {
            if canonical_dex_index(&entry.name).is_some() {
                let bytes = read_decoded_entry(transformed_apk, entry, crate::MAX_DEX_BYTES)?;
                units.insert(entry.name.clone(), bytes);
            }
        }
        if units.is_empty() {
            return Err(CoreError::InvalidRequest(
                "transformed APK has no DEX units to pack".into(),
            ));
        }
        Ok(units)
    }

    /// Provision the DEX transform config from diversity material
    /// (round 6): the rename + flow seeds are derived per build from
    /// the executor's diversity seed source, never a fixed constant.
    /// Rename is enabled only when `decide_rename` allows it for this
    /// input (Phase F, task 2: a non-empty inventory renamable set
    /// and no unresolvable reflective site in own code; native and
    /// manifest-bound classes are excluded per class instead of
    /// disabling renaming wholesale); otherwise it stays off and the
    /// returned reason is recorded on the staged result by
    /// `transform_dex`. The default config is never flipped:
    /// Standard (no diversity seed) stays rename-off with the reason
    /// recorded, exactly as before.
    /// The flow layers run whenever a seed resolves, with the
    /// runtime-eligible methods reserved: they are claimed later by
    /// body shape, and encoding their literals would make them
    /// unclaimable. The reservation is computed on the input; staging
    /// leaves those bodies untouched, so the later selection on the
    /// transformed APK agrees. When Diversity is not required and no
    /// seed resolves, the conservative base is kept (rename `None`,
    /// flow `None`) and staging records the reasons.
    ///
    /// # Errors
    ///
    /// Rejects a required-but-absent diversity seed, an unreadable
    /// input manifest or DEX set, and a failed seed derivation.
    #[allow(clippy::too_many_lines)] // one coherent provisioning flow (seeds + rename decision + flow layers)
    fn provision_transform_config(
        &self,
        context: &ProductionBuildContext,
        base: &MultiDexRewriteConfig,
    ) -> Result<(MultiDexRewriteConfig, Option<String>)> {
        // Round 8, R5: the user profile's DEX layer toggles. A profile
        // that turns a layer off records the exact reason instead of
        // refusing the run: renaming off means the rename itself is
        // skipped (the reflection decision still runs, so the flow
        // layer keeps the allowlist it needs); flow off means no flow
        // config.
        //
        // Round 11 Fase 1, Grupo 1 (O1): the flow layers split —
        // flattening follows `control_flow`, string encoding
        // follows the O1 selection (`strings`). Either one on
        // provisions a flow config; both off means no flow config
        // (and staging records the no-seed reason for both).
        let rename_enabled = context.selectors().rename_enabled();
        let flow_enabled = context.selectors().control_flow_enabled();
        let strings_enabled = context.selectors().strings_enabled();
        let diversity_required = context.policy().enabled(ProductionControl::Diversity);
        let Some(resolved) = resolve_diversity_seed(
            self.material.diversity_seed_source.clone(),
            diversity_required,
        )?
        else {
            // No seed: the layers stay off exactly as the base config
            // says. A profile-disabled rename still records its own
            // reason (the operative one), not the missing-seed reason.
            let reason = if rename_enabled {
                None
            } else {
                Some(rename_off_reason(context.selectors()))
            };
            // Grupo 4 (O4): even without a diversity seed the
            // asset renamer must not rename assets O4 will seal
            // by original path.
            let mut base = base.clone();
            base.protected_asset_paths
                .extend(o4_protected_asset_paths(context)?);
            return Ok((base, reason));
        };
        // Derive per-build seeds. The build id binds the derivation
        // to this input (its hash), so the same private seed still
        // yields different transform seeds per APK. (`transformed_-
        // manifest` only reads a manifest; here it reads the input's.)
        let (package, _min_sdk, _application) = Self::transformed_manifest(context.input())?;
        let input_sha256 = sha256_file(context.input())?;
        let build_id = format!("shield-dex:{}", &input_sha256[..16]);
        let deriver = SeedDeriver::derive(
            &resolved.seed,
            &BuildSeedContext {
                application_id: package,
                build_id,
                mode: resolved.mode,
            },
        )
        .map_err(|_| refuse("invalid diversity seed for DEX transform"))?;
        let rename_seed = deriver
            .domain_u64(DiversityDomain::Rename)
            .map_err(|_| refuse("rename seed derivation failed"))?;
        let flow_seed = deriver
            .domain_u64(DiversityDomain::Flow)
            .map_err(|_| refuse("flow seed derivation failed"))?;
        // The rename decision needs the DEX set + directory + source.
        let directory = read_zip_directory(context.input())?;
        let mut inputs = Vec::new();
        for entry in &directory.entries {
            if canonical_dex_index(&entry.name).is_none() {
                continue;
            }
            let bytes = read_decoded_entry(context.input(), entry, crate::MAX_DEX_BYTES)?;
            inputs.push(DexInput {
                name: entry.name.clone(),
                bytes,
            });
        }
        let set = MultiDexSet::parse(inputs).map_err(|error| {
            CoreError::InvalidRequest(format!("DEX transform validation: {error}"))
        })?;
        let rename_candidate = RenameConfig {
            seed: rename_seed,
            ..RenameConfig::default()
        };
        // The rename decision pre-checks the candidate against the
        // linked planner's shared-name criterion (round 7, R6.3 #13)
        // with the effective selection staging will use, so a
        // defined-vs-framework name collision disables renaming here
        // — with the colliding member recorded — instead of failing
        // the whole transform at the rewrite step.
        let selected =
            crate::dex_preflight::resolve_effective_selection(&set, context.selectors())?;
        let decision = decide_rename(
            &set,
            &directory,
            context.input(),
            Some(&rename_candidate),
            &selected,
        );
        // Round 7 (R3): the decision carries the reflection allowlist
        // for this input; the provisioned rename candidate and the
        // rewrite config both take it, so the per-unit rename pass,
        // the cross-DEX skip and the string layer protect the same
        // symbols the decision computed.
        //
        // Round 8, R5: the decision still runs when the profile turns
        // renaming off — the flow + string layers need its allowlist —
        // but only the rename itself is skipped, with the profile
        // reason recorded instead of the decision's.
        let (rename, rename_disabled_reason) = if !rename_enabled {
            (None, Some(rename_off_reason(context.selectors())))
        } else if decision.enabled {
            let mut candidate = rename_candidate;
            candidate
                .reflection_allowlist
                .clone_from(&decision.reflection_allowlist);
            // Phase F, task 2: the inventory exclusion set travels
            // with the candidate (`excluded_classes` mechanism); the
            // renamable selection travels on the rewrite config
            // below. Staging re-derives the same decision, so the
            // two lanes cannot diverge.
            if let Some(inventory) = &decision.inventory {
                candidate
                    .excluded_classes
                    .clone_from(&inventory.excluded_descriptors());
            }
            (Some(candidate), None)
        } else {
            (None, decision.reason)
        };
        // Reserve the runtime-claimed methods. Nothing eligible is
        // not an error here — it just reserves nothing (the runtime
        // stage later fails closed on its own terms when it covers
        // nothing). The selection comes from the executor's single
        // runtime-selection path (`plan_runtime_selection`, Grupo 5
        // V1-aware): in marked mode exactly the marked virtualized
        // overloads plus the string/constant getters are reserved,
        // so an unmarked pure-integer method is free for the flow
        // layers again instead of being reserved for a legacy VM
        // claim that marked mode suppresses. The explicit selector
        // policy and the V1 outcome it also returns are not needed
        // here, only the method sets.
        let excluded_methods = plan_runtime_selection(
            context.input(),
            context.input(),
            context.selectors().modules(),
        )
        .unwrap_or_default()
        .0
        .iter()
        .map(|selection| selection.methods.clone())
        .collect::<Vec<_>>();
        // Round 8, R5: the flow + string layers run only when the
        // profile asks for them. A disabled layer is a plain `None`,
        // and staging reports the exact reason (`transform_dex`
        // overrides the no-seed reason with the profile reason when
        // the profile is the cause).
        //
        // Round 11 Fase 1, Grupo 1 (O1): flattening and string
        // encoding are provisioned independently — `control_flow`
        // for flattening, the O1 selection (`strings`) for string
        // encoding. Either one on provisions a flow config.
        // Grupo 4 (O3): the flattening layer carries the O3
        // selection. Marked functions restrict O3 to them
        // (flatten + opaque predicate); no list under a
        // flattening profile is the Maximum all-eligible mode
        // (phone-verified behaviour, V1-marked excluded at
        // transform time). The selector toggle already encodes
        // `dex_layers`: O3 off or O3-with-nothing-to-flatten
        // means `flow_enabled` is false.
        let modules = context.selectors().modules();
        let o3 = if flow_enabled && modules.is_enabled(crate::ModuleId::O3) {
            Some(nexora_shield_dex::O3FlowSelection {
                mode: if modules.o3_functions.is_empty() {
                    nexora_shield_dex::O3Mode::AllEligible
                } else {
                    nexora_shield_dex::O3Mode::MarkedOnly
                },
                functions: modules.o3_functions.iter().cloned().collect(),
                // Grupo 5 (V1): only a selected V1 excludes
                // its marked functions from O3. A marked list
                // without the module is inert (warned at
                // resolve time) and must not silently keep
                // functions out of the flattening either.
                v1_functions: if modules.is_enabled(crate::ModuleId::V1) {
                    modules.v1_functions.iter().cloned().collect()
                } else {
                    std::collections::BTreeSet::new()
                },
            })
        } else {
            None
        };
        let flow = if flow_enabled || strings_enabled {
            Some(FlowLayerConfig {
                seed: flow_seed,
                flatten_control_flow: flow_enabled,
                obfuscate_strings: strings_enabled,
                excluded_methods,
                o3,
            })
        } else {
            None
        };
        Ok((
            MultiDexRewriteConfig {
                // Phase F, task 2: only when renaming actually runs
                // under this decision (profile on + decision enabled);
                // `None` keeps the legacy shared-selection behaviour.
                rename_selection: if rename.is_some() {
                    decision.rename_selection.clone()
                } else {
                    None
                },
                rename,
                strip_metadata: base.strip_metadata,
                conservative_cross_dex_reflection: base.conservative_cross_dex_reflection,
                flow,
                reflection_allowlist: decision.reflection_allowlist,
                // Phase F task 4 fix (Phase O run 47987786468): carry
                // the base config's protected-asset set through
                // provisioning so the staging asset renamer excludes
                // exactly the assets this run selected for
                // encryption. Grupo 4 (O4) adds its selection:
                // the assets it will seal by original path after
                // staging are excluded from renaming here.
                protected_asset_paths: base
                    .protected_asset_paths
                    .iter()
                    .cloned()
                    .chain(o4_protected_asset_paths(context)?)
                    .collect(),
            },
            rename_disabled_reason,
        ))
    }
}

/// Grupo 4 (O4): the asset paths the transform must exclude
/// from filename renaming because O4 will seal them by their
/// original path after staging. Explicit `o4-assets` names
/// itself; the all-assets mode names every eligible `assets/`
/// entry of the input except `o4-exclude`. Empty when O4 is
/// not selected.
fn o4_protected_asset_paths(
    context: &ProductionBuildContext,
) -> Result<std::collections::BTreeSet<String>> {
    let modules = context.selectors().modules();
    if !modules.is_enabled(crate::ModuleId::O4) {
        return Ok(std::collections::BTreeSet::new());
    }
    if !modules.o4_assets.is_empty() {
        return Ok(modules.o4_assets.iter().cloned().collect());
    }
    let directory = read_zip_directory(context.input())?;
    Ok(directory
        .entries
        .iter()
        .filter(|entry| {
            entry.name.starts_with("assets/")
                && !entry.name.starts_with("assets/nexora-shield/")
                && !entry.name.ends_with('/')
                && !modules.o4_exclude.contains(&entry.name)
        })
        .map(|entry| entry.name.clone())
        .collect())
}

/// Round 11 Fase 1, Grupo 1 (O1): the exact reason the string
/// layer did not run because the profile turned it off. When the
/// attached module selection says O1 is not selected, the reason
/// names the module; when O1 is selected but the layer is off
/// anyway (a direct policy caller contradicting its own
/// selection), the generic profile reason is the honest one.
fn strings_off_reason(selectors: &crate::DexSelectorPolicy) -> String {
    if selectors.modules().is_enabled(crate::ModuleId::O1) {
        "string encoding disabled by the requested user profile".to_owned()
    } else {
        "string encoding disabled: module o1 is not selected for this profile".to_owned()
    }
}

/// Round 11 Fase 1, Grupo 1 (O2): the exact reason renaming
/// did not run because the profile turned it off. When the
/// attached module selection says O2 is not selected, the
/// reason names the module; when O2 is selected but renaming
/// is off anyway (a direct policy caller contradicting its own
/// selection), the generic profile reason is the honest one.
/// Grupo 4 (O3): the exact reason flattening did not run.
/// Names the module when O3 is not selected, and the empty
/// marked list when O3 is selected but the profile neither
/// flattens eligible methods nor marks functions.
fn flow_off_reason(selectors: &crate::DexSelectorPolicy) -> String {
    let modules = selectors.modules();
    if !modules.is_enabled(crate::ModuleId::O3) {
        "control-flow rewriting disabled: module o3 is not selected for this profile".to_owned()
    } else if modules.o3_functions.is_empty() {
        "control-flow rewriting disabled: module o3 is selected but no functions are marked in o3-functions and the profile does not flatten eligible methods"
            .to_owned()
    } else {
        "control-flow rewriting disabled by the requested user profile".to_owned()
    }
}

fn rename_off_reason(selectors: &crate::DexSelectorPolicy) -> String {
    if selectors.modules().is_enabled(crate::ModuleId::O2) {
        "DEX renaming disabled by the requested user profile".to_owned()
    } else {
        "DEX renaming disabled: module o2 is not selected for this profile".to_owned()
    }
}

impl ProductionExecutor for OrdinaryProductionExecutor {
    fn transform_dex(
        &self,
        context: &ProductionBuildContext,
        config: &MultiDexRewriteConfig,
        work: &Path,
    ) -> Result<TransformedDex> {
        // Eligibility first: an input the O1 lane cannot protect is
        // refused here with the specific reason, before any transform
        // work starts (and before any toolchain is touched, so a
        // rejection never depends on the host having an NDK).
        let preflight = context.inspect_dex()?;
        check_o1_eligibility(context.input(), &preflight, context.policy())?;
        // ROUND 5, ANALYST 3 — foreign-library passthrough (region
        // start): validate every third-party `.so` structurally (ELF
        // magic/class/machine, not truncated) BEFORE any toolchain
        // runs, so a corrupt foreign library fails closed fast instead
        // of after a native build. The staged copy is re-validated in
        // `stage_inner` and re-checked in `final_verify` against the
        // final APK; this early check only short-circuits the same
        // failure. The ABI gate above stays the other analyst's; this
        // region never touches it.
        crate::foreign_native_libraries(context.input())?;
        // Round 6 — provision rename + flow from diversity material
        // before staging (see `provision_transform_config`).
        let (provisioned, rename_disabled_reason) =
            self.provision_transform_config(context, config)?;
        let staged = work.join("transformed.apk");
        let (mut result, _retrace) = context.stage_dex_for_executor(&staged, &provisioned)?;
        // The staging result carries the flow evidence; the rename
        // decision lives here (staging never sees the guard), so the
        // reason is recorded on the result the orchestrator reports.
        result.rename_disabled_reason = rename_disabled_reason;
        // Round 8, R5: when the profile turned the flow + string
        // layers off, the reason is the profile, not the missing
        // seed staging reports for a `None` flow config.
        if !context.selectors().control_flow_enabled() {
            result.flow_disabled_reason = Some(flow_off_reason(context.selectors()));
        }
        // Grupo 4 (O3): when O3 was selected but nothing was
        // obfuscated and staging recorded no reason of its own
        // (layer never provisioned: no seed, or nothing to
        // flatten), the exact reason is the flow reason.
        if context
            .selectors()
            .modules()
            .is_enabled(crate::ModuleId::O3)
            && result.o3.flattened.is_empty()
            && result.o3.opaque_predicates == 0
            && result.o3.not_applied_reason.is_none()
        {
            result.o3.not_applied_reason = Some(
                result
                    .flow_disabled_reason
                    .clone()
                    .unwrap_or_else(|| flow_off_reason(context.selectors())),
            );
        }
        // Round 11 Fase 1, Grupo 1 (O1): when the string layer did
        // not run because the profile turned it off, the reason
        // names the module — O1 not selected — instead of staging's
        // generic configuration reason. When the layer did not run
        // although O1 was selected (no seed provisioned), staging's
        // no-seed reason already says so and is kept. When the
        // layer ran, staging's reason (the plan's unavailability,
        // or none) is kept untouched.
        if !result.strings_layer_ran && !context.selectors().strings_enabled() {
            result.strings_layer_disabled_reason = Some(strings_off_reason(context.selectors()));
        }
        Ok(TransformedDex {
            staged_apk: staged,
            result,
        })
    }

    #[allow(clippy::too_many_lines)] // one coherent data-protection flow (packing + O4 sealing + runtime plan)
    fn protect_data_and_runtime(
        &self,
        context: &ProductionBuildContext,
        transformed_apk: &Path,
    ) -> Result<AndroidRuntimePlan> {
        // The runtime plan is built against the TRANSFORMED APK, never
        // the original input: re-prepare a staging context from the
        // frozen policy (same profile, same selectors, same align
        // decision; signing never enters the runtime context — the
        // executor signs later, from its own construction material).
        let align = requirement_of(context, ProductionStage::Align) == StageRequirement::Required;
        let request = ProtectionRequest {
            input: transformed_apk.to_path_buf(),
            output: context.output().to_path_buf(),
            profile: context.profile(),
            align,
            allow_unsigned: true,
            overwrite: false,
            signing: None,
            signing_cert: None,
            zipalign: None,
            apksigner: None,
            public_report: None,
            private_report: None,
            native_library_selection: None,
        };
        // Eligible methods first (fail-closed when nothing is covered),
        // then the explicit selector policy the runtime context requires.
        // Both halves — and the Grupo 5 V1 outcome — come from the
        // executor's single runtime-selection path
        // (`plan_runtime_selection`), so the selection, the policy
        // and the evidence can never disagree. Marked V1 names match
        // against the original input (pre-rename names); the binding
        // indices are validated against the transformed APK.
        let (selected, selectors, v1_outcome) = plan_runtime_selection(
            context.input(),
            transformed_apk,
            context.selectors().modules(),
        )?;
        let runtime_context = ProductionBuildContext::prepare_with_resolved_policy(
            &request,
            context.policy(),
            &selectors,
            context.requested_profile(),
        )?;
        // Identity: the transformed APK's own package, plus a build id
        // derived from the transformed bytes — stable within the run,
        // unique per input, no operator input invented.
        let (package, min_sdk, original_application) = Self::transformed_manifest(transformed_apk)?;
        let transformed_sha256 = sha256_file(transformed_apk)?;
        let build_id = format!("shield-{}", &transformed_sha256[..16]);
        let identity = BuildIdentity::new(&package, &build_id)
            .map_err(|_| crate::runtime_smali::refuse("invalid runtime build identity"))?;
        let diversity_required = context.policy().enabled(ProductionControl::Diversity);
        let mut plan = runtime_context.prepare_runtime_for_executor(
            identity,
            self.material.diversity_seed_source.clone(),
            diversity_required,
            &selected,
        )?;
        // Round 11 Fase 1, Grupo 1: attach the resolved module
        // selection the CLI carried on the selector policy, so the
        // packer records its validation mode in `guard.v1` (and
        // the orchestrator can derive the honest application
        // record from the same selection). Attaching records the
        // selection; it does not implement any module.
        plan = plan.with_modules(context.selectors().modules().clone());
        // Grupo 5 (V1): attach the per-function virtualization
        // outcome the planner produced, so the orchestrator
        // derives the honest module record (applied only when
        // a marked function was actually virtualized) and the
        // evidence carries the refused/not-found reasons and
        // the measured cost.
        plan = plan.with_v1_outcome(v1_outcome);
        // Round 11 Fase D, §6.5 (first sub-task): bind the Play
        // Integrity install wiring into the image — the resolved
        // attestation flag and the Cloud project number — so the
        // stub can invoke `nInstallPlayIntegrity` at startup when
        // the profile enables attestation. Both slots are always
        // written (flag `false` + number `0` when attestation is
        // off); the number comes from the material override or
        // the environment, never from the repo, and a malformed
        // environment value fails the run closed here.
        let cloud_project_number = self.material.cloud_project_number()?;
        // Fase 3 Grupo 3 (defect fix): the install wiring
        // follows module A1's selection (or the legacy
        // control), not the legacy control alone — A1
        // selected no longer enables that control, whose
        // build-time provider gate refused every A1-selected
        // run. STRONG gating follows the documented rule
        // (Maximum/Hardened require STRONG when attestation
        // runs) but only once a Cloud project number is
        // configured: without it A1 records not-applied, and
        // gating the decryptor on evidence that cannot
        // arrive would brick the delivered APK instead of
        // recording the honest not-applied reason.
        let attestation_wiring_enabled = context.policy().enabled(ProductionControl::Attestation)
            || context.selectors().modules().attestation_wiring_enabled;
        let strong_gate = attestation_wiring_enabled
            && context.policy().profile != crate::ProtectionProfile::Standard
            && cloud_project_number != 0;
        plan = plan.with_attestation_for_executor(
            attestation_wiring_enabled,
            cloud_project_number,
            strong_gate,
        )?;
        // Round 11 Fase D, tarea 4: bind the cached-verdict
        // wiring into the image — the opt-in flag, the server
        // public key pin and the TTL cap — so the stub and the
        // native verifier can use a cached signed verdict as
        // STRONG evidence. All six slots are always written
        // (flag `false` + zero pin + TTL `0` when the feature is
        // off). Enabling the feature without a pin fails the run
        // closed here: a bound image must never carry an enabled
        // flag with a zero pin, which no server key could ever
        // match and would silently disable the feature.
        let cached_verdict_enabled = self.material.cached_verdict_enabled()?;
        let cached_verdict_pin = self.material.cached_verdict_server_key_pin()?;
        let cached_verdict_ttl = self.material.cached_verdict_max_ttl_seconds()?;
        if cached_verdict_enabled && cached_verdict_pin == [0_u8; 32] {
            return Err(crate::runtime_smali::refuse(
                "cached verdict enabled but no server key pin supplied (set NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN)",
            ));
        }
        plan = plan.with_cached_verdict_for_executor(
            cached_verdict_enabled,
            cached_verdict_pin,
            cached_verdict_ttl,
        )?;
        if context.policy().enabled(ProductionControl::DataProtection) {
            // Data-protection with encryption (round 10 phase A):
            // resolve the certificate binding and the per-unit content
            // schedule first — packing a unit needs its key — then pack
            // every transformed DEX unit into a v2 `.dat` asset under
            // that schedule, and attach the schedule to the plan so
            // staging, rebuild and final-verify all open the same seals.
            let packing = self.resolve_content_packing(context, &plan, min_sdk)?;
            let units = Self::transformed_dex_units(transformed_apk)?;
            // The manifest value is a raw `android:name` (".App",
            // "App", or a binary name); the stub's `Class.forName`
            // needs the resolved binary name, and the stub cannot
            // resolve it (it does not know the package).
            let delegate = original_application
                .as_deref()
                .map(|name| crate::packer::resolve_delegate_binary_name(&package, name));
            let delivery = AndroidRuntimePlan::pack_transformed_dex(
                &units,
                delegate.as_deref(),
                Some(&packing),
                packing.require_hardware_keystore,
            )?;
            plan = plan.with_packed_dex_for_executor(delivery)?;
            // Grupo 4 (O4): seal the selected app assets under
            // the same content schedule that seals the DEX
            // units (per-asset key, domain-separated), before
            // the schedule moves into the plan. The outcome —
            // encrypted paths, skipped paths with exact
            // reasons — rides the plan into the evidence.
            if context
                .selectors()
                .modules()
                .is_enabled(crate::ModuleId::O4)
            {
                plan = plan.with_o4_assets(context.selectors().modules(), &packing.schedule)?;
            }
            plan = plan.with_content_packing_for_executor(packing)?;
            // Round 11 Fase B, tarea 1 (PLAN §4.2 points 1–3, 8;
            // §12.2): resolve the per-library native encryption
            // plan against the TRANSFORMED APK's foreign-library
            // inventory and attach it — staging seals the selected
            // libraries into per-ABI containers under the same
            // schedule. The profile gate encrypts only in
            // Hardened/Maximum; Standard/Custom keep the round-5
            // passthrough (recorded per library in the evidence).
            // The DT_NEEDED graph is validated here, over the full
            // graph per ABI, so a cycle or a missing app library
            // refuses the run with its exact reason before any
            // native build starts. Runtime loading is B2.
            let gate_encrypts = matches!(
                context.profile(),
                crate::ProtectionProfile::Hardened | crate::ProtectionProfile::Maximum
            );
            let inventory = crate::foreign_native_libraries(transformed_apk)?;
            let native_plan = crate::plan_native_encryption(
                &inventory,
                gate_encrypts,
                self.material.native_library_selection.as_ref(),
                &package,
            )?;
            plan = plan.with_native_encryption_for_executor(native_plan)?;
        } else if context
            .selectors()
            .modules()
            .is_enabled(crate::ModuleId::O4)
        {
            // Grupo 4 (O4) without data-protection: there is
            // no content schedule to derive asset keys from,
            // so nothing is sealed and the record says exactly
            // that instead of presenting O4 as applied.
            plan = plan.with_o4_outcome(crate::O4Outcome {
                encrypted: Vec::new(),
                skipped: Vec::new(),
                not_applied_reason: Some(
                    "module o4 is selected but data-protection is off: asset keys derive from the data-protection content schedule, so no asset was encrypted"
                        .into(),
                ),
            });
        }
        Ok(plan)
    }

    fn build_native(&self, plan: &AndroidRuntimePlan, work: &Path) -> Result<NativeBuild> {
        let native_source = self.native_source()?;
        // Present-ABIs-only: resolve the shipped set first so the
        // toolchain probe and the build only require/build those.
        let abis: Vec<AndroidAbi> = plan.executor_abis()?.into_iter().collect();
        let toolchain = NativeToolchain::probe(
            self.material.ndk_directory.clone(),
            native_source,
            work.join("native-cache"),
            &abis,
        )?;
        let built = crate::compile_for_executor(plan.image(), &toolchain, work, &abis)?;
        // Verify every built library against the frozen runtime image
        // (ELF machine, commitment marker, JNI exports) — the
        // orchestrator re-hashes the files afterwards.
        for abi in &abis {
            let path = built
                .directory
                .join("lib")
                .join(abi.name())
                .join("libnexora_runtime.so");
            let bytes = fs::read(&path).map_err(|_| {
                CoreError::InvalidRequest(format!(
                    "native build produced no library for ABI '{}'",
                    abi.name()
                ))
            })?;
            crate::verify_library(&bytes, abi.name(), plan.image())?;
        }
        // Unify the two `NativeBuild` types at this boundary: the
        // integrated build returns its own struct (directory + flat
        // hashes); the orchestrator-facing type carries the same facts
        // as structured evidence. The mapping is a field move, no
        // re-computation, so the hashes the orchestrator re-verifies
        // are the ones the build produced. The executor-facing
        // `directory` is the `lib/` dir itself (it holds
        // `<abi>/libnexora_runtime.so`), matching what
        // `verify_native_build` and `stage_for_executor` expect.
        Ok(NativeBuild {
            directory: built.directory.join("lib"),
            evidence: crate::NativeBuildEvidence {
                source_sha256: built.source_sha256,
                libraries: built.libraries,
                tool_versions: built.versions,
            },
        })
    }

    fn bind_integrity_and_rasp(&self, plan: AndroidRuntimePlan) -> Result<AndroidRuntimePlan> {
        // Round 10 phase A: when the plan packs encrypted, the guard
        // binds the SAME certificate the content keys derive from —
        // the guard's signer binding and the content binding must
        // agree, or the final signer check and the runtime derivation
        // would point at different certificates. Otherwise the guard
        // certificate comes from the signing keystore as before (or
        // the zero digest on the unsigned lane).
        let certificate = match plan.packing_schedule() {
            Some(packing) => packing.binding.certificate_sha256,
            None => self.guard_certificate()?,
        };
        // RASP mode follows the frozen policy (round 8): `Enforce`
        // only when the user selected `RaspRuntime`, `ReportOnly`
        // otherwise — the guard binds either way (integrity needs
        // it), but enforces only a chosen control. The guard key is
        // ephemeral per build unless the construction material says
        // otherwise.
        let rasp_mode = rasp_mode_for(plan.policy());
        plan.bind_apk_guard_for_executor(self.material.guard_key_source, certificate, rasp_mode)
    }

    fn rebuild_align_sign(
        &self,
        plan: AndroidRuntimePlan,
        native: &NativeBuild,
        work: &Path,
    ) -> Result<RebuildOutcome> {
        let tools = SmaliTools::new(&self.java()?, &self.smali_directory()?)?;
        let staged = work.join("runtime.apk");
        let runtime = plan.stage_for_executor(&staged, &tools, &native.directory)?;
        // The bound plan is the single authority on what the guard
        // expects; re-derive from the keystore only if the guard was
        // somehow not bound (the orchestrator always binds first, so
        // this is a belt-and-braces fallback, never the normal path).
        let certificate = match plan.guard_certificate() {
            Some(certificate) => certificate,
            None => self.guard_certificate()?,
        };
        let rasp_mode = plan.guard_rasp_mode().unwrap_or(PolicyMode::Enforce);
        let version = {
            let directory = read_zip_directory(&staged)?;
            let entry = directory
                .entries
                .iter()
                .find(|entry| entry.name == "AndroidManifest.xml")
                .ok_or_else(|| {
                    CoreError::InvalidRequest("staged APK has no AndroidManifest.xml".into())
                })?;
            let bytes = read_decoded_entry(&staged, entry, 16 * 1024 * 1024)?;
            runtime_manifest_version(&bytes)?
        };
        let mut tool_versions: BTreeMap<String, String> = native.evidence.tool_versions.clone();
        // Round 10 phase A: when source 3 generated a keystore, it
        // signs the output (the run has no explicit `--keystore`);
        // otherwise the material's signing configuration signs.
        let generated_signing = plan
            .packing_schedule()
            .and_then(|packing| packing.binding.generated_keystore.as_ref())
            .map(GeneratedKeystore::signing_config);
        let effective_signing = generated_signing
            .as_ref()
            .or(self.material.signing.as_ref());
        let (signed_apk, sha256, aligned, signed) = if let Some(signing) = effective_signing {
            // Signed lane: align + sign inside the workspace and
            // enforce that the final signer digest equals the
            // certificate bound into the guard. The finish step
            // always aligns (its contract); `--no-align` is honored
            // only on the unsigned lane.
            let signed = crate::finish_production_apk_with_tools(
                &staged,
                work,
                Sha256Digest(certificate),
                signing,
                self.material.zipalign.as_deref(),
                self.material.apksigner.as_deref(),
                &mut tool_versions,
            )?;
            let sha256 = sha256_file(&signed)?;
            (signed, sha256, true, true)
        } else {
            // Unsigned lane: align only when the frozen graph
            // requires it, never sign. The final APK is the staged
            // artifact (copied under its published name).
            let signed = work.join("signed.apk");
            if self.material.align {
                let tools = nexora_shield_package::AndroidTools::discover(
                    self.material.zipalign.as_deref(),
                    self.material.apksigner.as_deref(),
                )
                .map_err(|_| {
                    CoreError::InvalidRequest(
                        "Android Build Tools are unavailable for alignment; pass --zipalign/--apksigner or install the build tools"
                            .into(),
                    )
                })?;
                let aligned = work.join("aligned.apk");
                tools
                    .align(&staged, &aligned)
                    .map_err(|_| CoreError::InvalidRequest("production alignment failed".into()))?;
                nexora_shield_package::verify_normalized_equivalence(&staged, &aligned)?;
                fs::copy(&aligned, &signed).map_err(CoreError::Io)?;
            } else {
                fs::copy(&staged, &signed).map_err(CoreError::Io)?;
            }
            let sha256 = sha256_file(&signed)?;
            (signed, sha256, self.material.align, false)
        };
        let inspection = verify_apk_structure(&signed_apk)?;
        Ok(RebuildOutcome {
            signed_apk,
            sha256,
            aligned,
            signed,
            dex_count: inspection.dex_files.len(),
            packed_dex_units: runtime.packed_dex_units,
            runtime,
            image: plan.image().clone(),
            certificate,
            version,
            rasp_mode,
            tool_versions,
            diversity_seed: plan.diversity_seed_evidence(),
            // Round 10 phase A: the packing schedule travels with the
            // rebuild so `verify_rebuild` can open the sealed units
            // and `final_verify` can sweep for recoverable plaintext.
            // It holds the derived root secret in memory only — never
            // serialized, never logged.
            packing: plan.packing_schedule().cloned(),
        })
    }

    fn final_verify(
        &self,
        signed_apk: &Path,
        rebuild: &RebuildOutcome,
        _work: &Path,
    ) -> Result<FinalVerification> {
        // The ABI set the final APK must carry a runtime for: exactly
        // the ABIs the native build produced (from its evidence map).
        let mut expected_abis = BTreeSet::new();
        for abi in rebuild.runtime.native_sha256.keys() {
            let abi = AndroidAbi::from_name(abi).ok_or_else(|| {
                CoreError::InvalidRequest(format!(
                    "native build evidence lists unsupported ABI '{abi}'"
                ))
            })?;
            expected_abis.insert(abi);
        }
        let checks = crate::final_guard_for_abis(
            signed_apk,
            &rebuild.image,
            Sha256Digest(rebuild.certificate),
            rebuild.version,
            rebuild.rasp_mode,
            &expected_abis,
            rebuild.packing.as_ref(),
        )?;
        // ROUND 5, ANALYST 3 — foreign-library passthrough (region
        // end): the final APK's foreign libraries must be exactly the
        // ones staging recorded — same entry, ABI, digest, size and
        // ELF shape — so the evidence can never disagree with the
        // shipped APK. The guard already binds each foreign `.so`
        // digest (its manifest check above fails when a bound entry is
        // missing or changed); this re-checks the staged evidence
        // itself against the final bytes.
        crate::verify_foreign_libraries(signed_apk, &rebuild.runtime.foreign_libraries)?;
        Ok(FinalVerification {
            signed_apk_sha256: rebuild.sha256.clone(),
            graph_checks_verified: checks,
            // Unsigned lane: no signer exists; the orchestrator only
            // requires a digest when Sign is Required, which it is not
            // there. `final_guard_for_abis` already evaluated the RASP
            // host contract and refused on failure.
            signer_sha256: if rebuild.signed {
                Some(nexora_shield_crypto::hex_lower(&rebuild.certificate))
            } else {
                None
            },
            rasp_host_verified: true,
        })
    }

    fn has_attestation_provider(&self) -> bool {
        self.attestation.is_some()
    }

    fn attest(&self, request: &AttestationCheckRequest) -> Result<AttestationCheckOutcome> {
        // Round 9 (R10): the provider was attached at construction
        // (`with_attestation_verifier`); without one the run fails
        // closed with the exact no-provider reason. A `Rejected`
        // verdict is returned as-is — the orchestrator turns it into
        // the fail-closed refusal.
        let Some(verifier) = &self.attestation else {
            return Err(CoreError::InvalidRequest(NO_ATTESTATION_PROVIDER.into()));
        };
        verifier.verify_build(request)
    }
}

/// RASP mode for a run, from the frozen policy (round 8, R5: the
/// executor executes only the stages the user chose).
///
/// Round 11 Fase E, tarea 1 (PLAN §7.1): white-box wrapping of the
/// content key applies only in Maximum. Standard/Hardened keep the
/// round-10 HKDF derivation (their documented guarantee) and pack
/// the legacy v2 layout; the runtime opens both layouts.
fn whitebox_applies_to(profile: crate::ProtectionProfile) -> bool {
    profile == crate::ProtectionProfile::Maximum
}

/// `Enforce` only when the `RaspRuntime` control is selected; otherwise
/// `ReportOnly` — the guard still binds (integrity needs it), but it
/// takes no enforcement action for a control the user did not choose.
/// The mode is read from the runtime plan's own frozen policy
/// (`AndroidRuntimePlan::policy`), so the plan stays the single
/// authority on what was selected.
fn rasp_mode_for(policy: EffectiveProductionPolicy) -> PolicyMode {
    if policy.enabled(ProductionControl::RaspRuntime) {
        PolicyMode::Enforce
    } else {
        PolicyMode::ReportOnly
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing_cert::extract_der_certificate;

    /// A minimal DER SEQUENCE: `SEQUENCE { INTEGER 1 }` — 5 bytes.
    fn tiny_der() -> Vec<u8> {
        vec![0x30, 0x03, 0x02, 0x01, 0x01]
    }

    #[test]
    fn extract_der_certificate_finds_bare_and_banner_prefixed_exports() {
        let der = tiny_der();
        assert_eq!(
            extract_der_certificate(&der).unwrap_or_default(),
            der.as_slice()
        );
        let mut bannered = b"Command line args: [-exportcert, -alias, debug]\n".to_vec();
        bannered.extend_from_slice(&der);
        assert_eq!(
            extract_der_certificate(&bannered).unwrap_or_default(),
            der.as_slice()
        );
    }

    #[test]
    fn extract_der_certificate_refuses_non_certificate_output() {
        assert!(extract_der_certificate(b"").is_none());
        assert!(
            extract_der_certificate(b"keytool error: keystore password was incorrect\n").is_none()
        );
        // A truncated SEQUENCE (declared length beyond the output) is
        // not a certificate either.
        assert!(extract_der_certificate(&[0x30, 0x82, 0x03, 0x2b, 0x01]).is_none());
    }

    #[test]
    fn extract_der_certificate_handles_long_form_lengths() {
        // A certificate-sized SEQUENCE uses the 0x82 long form (real
        // keytool exports are ~800 bytes): 4-byte header + 300 content
        // bytes, prefixed by a banner line.
        let mut content = vec![0x02u8, 0x01, 0x01];
        content.resize(300, 0x00);
        let mut der = vec![0x30, 0x82, 0x01, 0x2c];
        der.extend_from_slice(&content);
        assert_eq!(der.len(), 304);
        let mut bannered = b"Command line args: [-exportcert]\n".to_vec();
        bannered.extend_from_slice(&der);
        assert_eq!(
            extract_der_certificate(&bannered).unwrap_or_default(),
            der.as_slice()
        );
    }

    /// Round 11 Fase E, tarea 1 (PLAN §7.1): white-box wrapping
    /// applies only in Maximum; Standard/Hardened keep the
    /// round-10 HKDF layout.
    #[test]
    fn whitebox_wrapping_applies_only_in_maximum() {
        use crate::ProtectionProfile;
        assert!(!whitebox_applies_to(ProtectionProfile::Standard));
        assert!(!whitebox_applies_to(ProtectionProfile::Hardened));
        assert!(whitebox_applies_to(ProtectionProfile::Maximum));
    }

    /// Round 8 (R5): the RASP mode follows the frozen policy — the
    /// guard enforces only a chosen control, and reports otherwise.
    #[test]
    fn rasp_mode_follows_the_frozen_policy() {
        use crate::{ProductionOverrides, ProtectionProfile};
        for profile in [
            ProtectionProfile::Standard,
            ProtectionProfile::Hardened,
            ProtectionProfile::Maximum,
        ] {
            let policy =
                EffectiveProductionPolicy::resolve(profile, &ProductionOverrides::default())
                    .unwrap_or_else(|_| unreachable!());
            let expected = if policy.enabled(ProductionControl::RaspRuntime) {
                PolicyMode::Enforce
            } else {
                PolicyMode::ReportOnly
            };
            assert_eq!(rasp_mode_for(policy), expected, "{profile:?}");
        }
        assert_eq!(
            rasp_mode_for(
                EffectiveProductionPolicy::resolve(
                    ProtectionProfile::Standard,
                    &ProductionOverrides::default()
                )
                .unwrap_or_else(|_| unreachable!())
            ),
            PolicyMode::ReportOnly,
            "guard-only Standard must not enforce RASP"
        );
    }

    /// Round 9 (R10): a minimal attestation provider for the `attest`
    /// tests — a fixed verdict, no network, no server.
    #[derive(Debug)]
    struct FakeAttestationVerifier {
        verdict: crate::AttestationCheckVerdict,
    }

    #[allow(clippy::unnecessary_literal_bound)]
    impl AttestationVerifier for FakeAttestationVerifier {
        fn provider_name(&self) -> &str {
            "sample-hmac"
        }

        fn server(&self) -> &str {
            "https://attestation.example.invalid/v1/verify"
        }

        fn verify_build(
            &self,
            _request: &AttestationCheckRequest,
        ) -> Result<AttestationCheckOutcome> {
            Ok(AttestationCheckOutcome {
                provider: self.provider_name().to_owned(),
                server: self.server().to_owned(),
                verdict: self.verdict,
                reason_code: "sample_token_verified".to_owned(),
                strong_integrity: false,
                verified_at_unix_ms: 1_700_000_000_000,
            })
        }
    }

    fn attestation_request() -> AttestationCheckRequest {
        AttestationCheckRequest {
            application_id: "dev.nexora.runtime".to_owned(),
            build_id: "shield-0123456789abcdef".to_owned(),
            output_sha256: "aa".repeat(32),
        }
    }

    fn attestation_executor() -> OrdinaryProductionExecutor {
        let request = ProtectionRequest {
            input: PathBuf::from("input.apk"),
            output: PathBuf::from("output.apk"),
            profile: crate::ProtectionProfile::Standard,
            align: false,
            allow_unsigned: true,
            overwrite: false,
            signing: None,
            signing_cert: None,
            zipalign: None,
            apksigner: None,
            public_report: None,
            private_report: None,
            native_library_selection: None,
        };
        OrdinaryProductionExecutor::from_request_and_environment(&request)
    }

    #[test]
    fn native_selection_threads_from_request_into_executor_material() {
        // Round 11 Fase B task 2: the CLI selection rides
        // ProtectionRequest into the executor material; no flags
        // means None (profile default, behaviour unchanged).
        let mut selection = crate::NativeLibrarySelection::new();
        selection.set("lib/arm64-v8a/libfoo.so", "arm64-v8a", false);
        let request = ProtectionRequest {
            input: PathBuf::from("input.apk"),
            output: PathBuf::from("output.apk"),
            profile: crate::ProtectionProfile::Hardened,
            align: false,
            allow_unsigned: true,
            overwrite: false,
            signing: None,
            signing_cert: None,
            zipalign: None,
            apksigner: None,
            public_report: None,
            private_report: None,
            native_library_selection: Some(selection),
        };
        let executor = OrdinaryProductionExecutor::from_request_and_environment(&request);
        assert_eq!(
            executor.material.native_library_selection,
            request.native_library_selection
        );
        let plain = ProtectionRequest {
            native_library_selection: None,
            ..request
        };
        let executor = OrdinaryProductionExecutor::from_request_and_environment(&plain);
        assert_eq!(executor.material.native_library_selection, None);
    }

    #[test]
    fn cloud_project_number_resolves_override_env_and_fail_closed() -> Result<()> {
        // Round 11 Fase D, §6.5: the Play Integrity install
        // number is never invented — the explicit override wins,
        // otherwise the environment, otherwise 0 (none); a
        // present-but-unparsable value fails closed instead of
        // silently becoming "none". The environment value is
        // restored afterwards.
        let mut executor = attestation_executor();
        executor.material.cloud_project_number = Some(123_456_789_012);
        assert_eq!(executor.material.cloud_project_number()?, 123_456_789_012);
        executor.material.cloud_project_number = None;
        let previous = std::env::var("NEXORA_SHIELD_CLOUD_PROJECT_NUMBER").ok();
        std::env::remove_var("NEXORA_SHIELD_CLOUD_PROJECT_NUMBER");
        assert_eq!(executor.material.cloud_project_number()?, 0);
        std::env::set_var("NEXORA_SHIELD_CLOUD_PROJECT_NUMBER", "987654321");
        assert_eq!(executor.material.cloud_project_number()?, 987_654_321);
        std::env::set_var("NEXORA_SHIELD_CLOUD_PROJECT_NUMBER", "not-a-number");
        let error = executor
            .material
            .cloud_project_number()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            error.contains("NEXORA_SHIELD_CLOUD_PROJECT_NUMBER is not a valid project number"),
            "unexpected error: {error}"
        );
        match previous {
            Some(value) => std::env::set_var("NEXORA_SHIELD_CLOUD_PROJECT_NUMBER", value),
            None => std::env::remove_var("NEXORA_SHIELD_CLOUD_PROJECT_NUMBER"),
        }
        Ok(())
    }

    #[test]
    fn cached_verdict_resolves_override_env_and_fail_closed() -> Result<()> {
        // Round 11 Fase D, tarea 4: the cached verdict is opt-in
        // and its key pin is never invented — the explicit
        // override wins, otherwise the environment, otherwise
        // off / zero pin / 0 TTL; a present-but-malformed value
        // fails closed instead of silently becoming "off" or an
        // unpinned key. The environment values are restored
        // afterwards.
        let mut executor = attestation_executor();
        executor.material.cached_verdict = Some(true);
        assert!(executor.material.cached_verdict_enabled()?);
        executor.material.cached_verdict = Some(false);
        assert!(!executor.material.cached_verdict_enabled()?);
        executor.material.cached_verdict = None;
        let previous_enabled = std::env::var("NEXORA_SHIELD_CACHED_VERDICT").ok();
        std::env::remove_var("NEXORA_SHIELD_CACHED_VERDICT");
        assert!(!executor.material.cached_verdict_enabled()?);
        std::env::set_var("NEXORA_SHIELD_CACHED_VERDICT", "1");
        assert!(executor.material.cached_verdict_enabled()?);
        std::env::set_var("NEXORA_SHIELD_CACHED_VERDICT", "TRUE");
        assert!(executor.material.cached_verdict_enabled()?);
        std::env::set_var("NEXORA_SHIELD_CACHED_VERDICT", "0");
        assert!(!executor.material.cached_verdict_enabled()?);
        std::env::set_var("NEXORA_SHIELD_CACHED_VERDICT", "maybe");
        let error = executor
            .material
            .cached_verdict_enabled()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            error.contains("NEXORA_SHIELD_CACHED_VERDICT must be 1/true or 0/false"),
            "unexpected error: {error}"
        );
        match previous_enabled {
            Some(value) => std::env::set_var("NEXORA_SHIELD_CACHED_VERDICT", value),
            None => std::env::remove_var("NEXORA_SHIELD_CACHED_VERDICT"),
        }

        let pin_hex = "ab".repeat(32);
        executor.material.cached_verdict_server_key_pin = Some([0xab; 32]);
        assert_eq!(
            executor.material.cached_verdict_server_key_pin()?,
            [0xab; 32]
        );
        executor.material.cached_verdict_server_key_pin = None;
        let previous_pin = std::env::var("NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN").ok();
        std::env::remove_var("NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN");
        assert_eq!(
            executor.material.cached_verdict_server_key_pin()?,
            [0_u8; 32]
        );
        std::env::set_var("NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN", &pin_hex);
        assert_eq!(
            executor.material.cached_verdict_server_key_pin()?,
            [0xab; 32]
        );
        std::env::set_var("NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN", "zz");
        let error = executor
            .material
            .cached_verdict_server_key_pin()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            error.contains("NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN must be 64 hex characters"),
            "unexpected error: {error}"
        );
        match previous_pin {
            Some(value) => std::env::set_var("NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN", value),
            None => std::env::remove_var("NEXORA_SHIELD_CACHED_VERDICT_KEY_PIN"),
        }

        executor.material.cached_verdict_max_ttl_seconds = Some(3_600);
        assert_eq!(executor.material.cached_verdict_max_ttl_seconds()?, 3_600);
        executor.material.cached_verdict_max_ttl_seconds = Some(-1);
        assert!(
            executor.material.cached_verdict_max_ttl_seconds().is_err(),
            "a negative TTL override must fail closed"
        );
        executor.material.cached_verdict_max_ttl_seconds = None;
        let previous_ttl = std::env::var("NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS").ok();
        std::env::remove_var("NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS");
        assert_eq!(executor.material.cached_verdict_max_ttl_seconds()?, 0);
        std::env::set_var("NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS", "86400");
        assert_eq!(executor.material.cached_verdict_max_ttl_seconds()?, 86_400);
        std::env::set_var("NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS", "-5");
        assert!(
            executor.material.cached_verdict_max_ttl_seconds().is_err(),
            "a negative TTL must fail closed"
        );
        match previous_ttl {
            Some(value) => {
                std::env::set_var("NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS", value);
            }
            None => std::env::remove_var("NEXORA_SHIELD_CACHED_VERDICT_MAX_TTL_SECONDS"),
        }
        Ok(())
    }

    #[test]
    fn attest_without_provider_fails_closed_with_the_exact_reason() {
        let executor = attestation_executor();
        assert!(!executor.has_attestation_provider());
        let result = executor.attest(&attestation_request());
        assert!(
            result.is_err(),
            "attestation without a provider must fail closed"
        );
        if let Err(error) = result {
            assert!(
                error.to_string().contains(NO_ATTESTATION_PROVIDER),
                "unexpected error: {error}"
            );
        }
    }

    #[test]
    fn attest_with_provider_returns_the_verified_outcome() -> Result<()> {
        let executor =
            attestation_executor().with_attestation_verifier(Rc::new(FakeAttestationVerifier {
                verdict: crate::AttestationCheckVerdict::Verified,
            }));
        assert!(executor.has_attestation_provider());
        let request = attestation_request();
        let outcome = executor.attest(&request)?;
        assert_eq!(outcome.verdict, crate::AttestationCheckVerdict::Verified);
        assert_eq!(outcome.provider, "sample-hmac");
        let detail = crate::verify_attestation_outcome(&request, &outcome)?;
        assert!(detail.contains("verdict=verified"), "{detail}");
        assert!(
            detail.contains("server=https://attestation.example.invalid/v1/verify"),
            "{detail}"
        );
        Ok(())
    }

    #[test]
    fn attest_returns_a_rejection_for_the_orchestrator_to_refuse() -> Result<()> {
        let executor =
            attestation_executor().with_attestation_verifier(Rc::new(FakeAttestationVerifier {
                verdict: crate::AttestationCheckVerdict::Rejected,
            }));
        let request = attestation_request();
        // `attest` returns the outcome as-is; the orchestrator turns
        // a rejection into the fail-closed refusal.
        let outcome = executor.attest(&request)?;
        assert_eq!(outcome.verdict, crate::AttestationCheckVerdict::Rejected);
        let result = crate::verify_attestation_outcome(&request, &outcome);
        assert!(result.is_err(), "a rejected verdict must fail closed");
        if let Err(error) = result {
            assert!(
                error
                    .to_string()
                    .contains("attestation verification rejected the protected APK"),
                "unexpected error: {error}"
            );
        }
        Ok(())
    }
}
