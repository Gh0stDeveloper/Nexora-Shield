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
//! # Option B: no keys anywhere
//!
//! There is no client root key, no key share and no ciphertext in this
//! executor: the guard key is build-private (signing key never leaves
//! the build machine, only the verifying key ships), the diversity seed
//! is ephemeral, and the packed DEX is obfuscated, not encrypted. The
//! RASP mode follows the frozen policy (round 8): `Enforce` only when
//! the user selected `RaspRuntime`, `ReportOnly` otherwise — the guard
//! binds either way (integrity needs it), but enforces only a chosen
//! control.

use crate::{
    android_binary_xml::{
        runtime_manifest_application, runtime_manifest_contract, runtime_manifest_version,
    },
    android_runtime::{resolve_diversity_seed, resolve_runtime_selection},
    attestation_executor::{
        AttestationCheckOutcome, AttestationCheckRequest, AttestationVerifier,
        NO_ATTESTATION_PROVIDER,
    },
    dex_stage::decide_rename,
    executor::{check_o1_eligibility, requirement_of},
    runtime_smali::refuse,
    AndroidAbi, AndroidRuntimePlan, CoreError, DiversitySeedSource, EffectiveProductionPolicy,
    FinalVerification, GuardKeySource, NativeBuild, NativeToolchain, ProductionBuildContext,
    ProductionControl, ProductionExecutor, ProductionStage, ProtectionRequest, RebuildOutcome,
    Result, SmaliTools, StageRequirement, TransformedDex,
};
use nexora_shield_crypto::BuildIdentity;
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
use std::process::Command;
use std::rc::Rc;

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
            align: request.align,
            ndk_directory: None,
            native_source: None,
            smali_directory: None,
            smali_java: None,
            zipalign: request.zipalign.clone(),
            apksigner: request.apksigner.clone(),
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
        let output = Command::new(&keytool)
            .arg("-exportcert")
            .arg("-alias")
            .arg(&signing.key_alias)
            .arg("-keystore")
            .arg(&signing.keystore)
            .arg("-storepass:env")
            .arg(&signing.keystore_password_env)
            .output()
            .map_err(|error| {
                CoreError::InvalidRequest(format!(
                    "keytool could not run to export the signer certificate: {error}"
                ))
            })?;
        if !output.status.success() {
            return Err(CoreError::InvalidRequest(
                "keytool could not export the signer certificate from the keystore (check --alias and the keystore password)".into(),
            ));
        }
        if output.stdout.is_empty() {
            return Err(CoreError::InvalidRequest(
                "keytool exported an empty signer certificate".into(),
            ));
        }
        // Hash the DER certificate, not keytool's raw stdout: some JDKs
        // (Temurin prints `Command line args: [...]` on stdout before
        // the DER bytes) prefix the export with a banner, and hashing
        // banner + DER gives a digest no signer ever reports — the
        // signed lane then fails closed at the signer check with a
        // mismatch that looks like a wrong keystore. `extract_der_certificate`
        // finds the DER SEQUENCE that exactly consumes the rest of
        // stdout; anything else fails closed here.
        let certificate = extract_der_certificate(&output.stdout).ok_or_else(|| {
            CoreError::InvalidRequest("keytool output contains no DER signer certificate".into())
        })?;
        Ok(Sha256Digest::of(certificate).0)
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
    /// input (no native methods, native libraries proven unrelated,
    /// and every reflective name covered by the allowlist — or no
    /// reflection at all); otherwise it stays off and the returned
    /// reason is recorded on the staged result by `transform_dex`.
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
        let rename_enabled = context.selectors().rename_enabled();
        let flow_enabled = context.selectors().control_flow_enabled();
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
                Some("DEX renaming disabled by the requested user profile".to_owned())
            };
            return Ok((base.clone(), reason));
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
            (
                None,
                Some("DEX renaming disabled by the requested user profile".to_owned()),
            )
        } else if decision.enabled {
            let mut candidate = rename_candidate;
            candidate
                .reflection_allowlist
                .clone_from(&decision.reflection_allowlist);
            (Some(candidate), None)
        } else {
            (None, decision.reason)
        };
        // Reserve the runtime-eligible methods. Nothing eligible is
        // not an error here — it just reserves nothing (the runtime
        // stage later fails closed on its own terms when it covers
        // nothing). The selection comes from the executor's single
        // runtime-selection path (`resolve_runtime_selection`); the
        // explicit selector policy it also returns is not needed
        // here, only the method sets.
        let excluded_methods = resolve_runtime_selection(context.input())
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
        let flow = if flow_enabled {
            Some(FlowLayerConfig {
                seed: flow_seed,
                flatten_control_flow: true,
                obfuscate_strings: true,
                excluded_methods,
            })
        } else {
            None
        };
        Ok((
            MultiDexRewriteConfig {
                rename,
                strip_metadata: base.strip_metadata,
                conservative_cross_dex_reflection: base.conservative_cross_dex_reflection,
                flow,
                reflection_allowlist: decision.reflection_allowlist,
            },
            rename_disabled_reason,
        ))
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
            result.flow_disabled_reason =
                Some("control-flow rewriting disabled by the requested user profile".into());
        }
        Ok(TransformedDex {
            staged_apk: staged,
            result,
        })
    }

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
            zipalign: None,
            apksigner: None,
            public_report: None,
            private_report: None,
        };
        // Eligible methods first (fail-closed when nothing is covered),
        // then the explicit selector policy the runtime context requires.
        // Both halves come from the executor's single runtime-selection
        // path (`resolve_runtime_selection`), so the selection and the
        // policy can never disagree.
        let (selected, selectors) = resolve_runtime_selection(transformed_apk)?;
        let runtime_context = ProductionBuildContext::prepare_with_resolved_policy(
            &request,
            context.policy(),
            &selectors,
            context.requested_profile(),
        )?;
        // Identity: the transformed APK's own package, plus a build id
        // derived from the transformed bytes — stable within the run,
        // unique per input, no operator input invented.
        let (package, _min_sdk, original_application) =
            Self::transformed_manifest(transformed_apk)?;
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
        if context.policy().enabled(ProductionControl::DataProtection) {
            // Data-protection: pack every transformed DEX unit into a
            // `.dat` asset (the packer gets the call-site-rewritten
            // bytes from staging, never the delivery's own packed copy —
            // see `with_packed_dex_for_executor`).
            let units = Self::transformed_dex_units(transformed_apk)?;
            // The manifest value is a raw `android:name` (".App",
            // "App", or a binary name); the stub's `Class.forName`
            // needs the resolved binary name, and the stub cannot
            // resolve it (it does not know the package).
            let delegate = original_application
                .as_deref()
                .map(|name| crate::packer::resolve_delegate_binary_name(&package, name));
            let delivery = AndroidRuntimePlan::pack_transformed_dex(&units, delegate.as_deref())?;
            plan = plan.with_packed_dex_for_executor(delivery)?;
        }
        Ok(plan)
    }

    fn build_native(&self, plan: &AndroidRuntimePlan, work: &Path) -> Result<NativeBuild> {
        let native_source = self.native_source()?;
        let toolchain = NativeToolchain::probe(
            self.material.ndk_directory.clone(),
            native_source,
            work.join("native-cache"),
        )?;
        let abis: Vec<AndroidAbi> = plan.executor_abis()?.into_iter().collect();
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
        let certificate = self.guard_certificate()?;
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
        let (signed_apk, sha256, aligned, signed) = if let Some(signing) = &self.material.signing {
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
///
/// keytool writes the raw DER certificate to stdout, but some JDKs
/// prefix it with a banner on the same stream (Temurin prints
/// `Command line args: [...]` first). Hashing the banner together with
/// the certificate produces a digest no signer reports, so the signed
/// lane would fail closed at the signer check. The certificate is the
/// DER SEQUENCE (tag `0x30`) that exactly consumes the rest of stdout:
/// scan for the first offset where a SEQUENCE header's length matches
/// the remaining bytes. A banner can never satisfy that (its bytes
/// would have to encode a length equal to the rest of the output), and
/// a bare DER export matches at offset 0, so both JDK behaviours work.
/// Returns `None` when stdout holds no such SEQUENCE — the caller fails
/// closed instead of hashing unparsed output.
fn extract_der_certificate(stdout: &[u8]) -> Option<&[u8]> {
    for start in 0..stdout.len() {
        if stdout[start] != 0x30 {
            continue;
        }
        let Some((header_len, length)) = der_sequence_length(&stdout[start..]) else {
            continue;
        };
        if header_len + length == stdout.len() - start {
            return Some(&stdout[start..]);
        }
    }
    None
}

/// Parse a DER SEQUENCE header: `(header length, content length)`.
/// Only the short form and the 1- and 2-byte long forms are accepted;
/// DER forbids the indefinite form, and certificates are far below
/// 64 KiB, so longer forms are refused rather than guessed.
fn der_sequence_length(bytes: &[u8]) -> Option<(usize, usize)> {
    if bytes.len() < 2 || bytes[0] != 0x30 {
        return None;
    }
    let first = bytes[1];
    if first < 0x80 {
        Some((2, usize::from(first)))
    } else if first == 0x81 && bytes.len() >= 3 {
        Some((3, usize::from(bytes[2])))
    } else if first == 0x82 && bytes.len() >= 4 {
        Some((4, (usize::from(bytes[2]) << 8) | usize::from(bytes[3])))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            zipalign: None,
            apksigner: None,
            public_report: None,
            private_report: None,
        };
        OrdinaryProductionExecutor::from_request_and_environment(&request)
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
