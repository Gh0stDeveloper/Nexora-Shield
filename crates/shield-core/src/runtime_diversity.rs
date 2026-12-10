use crate::{
    runtime_smali::{os_random, refuse},
    Result,
};
use nexora_shield_crypto::{hex_lower, sha256, BuildIdentity, ConstantValue};
use nexora_shield_diversity::{
    BuildSeedContext, CfgVariantPlan, DiversityDomain, DiversityMode, IntegrityTopologyPlan,
    NativeConstantVariant, PrivateBuildSeed, SeedDeriver, VmMapVariant,
};
use nexora_shield_integrity::{DistributionConfig, IntegrityManifest};
use nexora_shield_native::RuntimeImage;
use nexora_shield_vm::VmMethod;
use zeroize::{Zeroize, Zeroizing};

/// Public observations never contain private seed/mode identifiers or original symbol mappings.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RuntimeDiversityEvidence {
    pub mode: &'static str,
    pub context_commitment: String,
    pub vm_methods: usize,
    pub cfg_methods: usize,
}

/// Where an ordinary-executor diversity seed came from.
///
/// DECISION (executor round, round 4): the ordinary lane has no private-input
/// contract — it reads no `.nshield-private` config and no CLI/env seed exists
/// yet — so the executor obtains its seed in exactly one of these ways:
///
/// * `Explicit` — the caller supplies a seed and a mode. This is the only
///   source that keeps byte-identical private reproduction (with
///   `DiversityMode::ReproduciblePrivate`). The CLI/env plumbing that would
///   let a user hand the executor a seed is executor-core follow-up work,
///   not this round; the API accepts the seed so that plumbing has somewhere
///   to land.
/// * `Ephemeral` — the executor generates a fresh 32-byte seed from OS
///   entropy for this build only, and records only its fingerprint
///   (the diversity commitment) in evidence. Byte-identical reproduction
///   is LOST for that build, and the evidence says so
///   (`byte_reproducible: false`). Diversity itself is preserved: every
///   build still gets different slots, CFG variants, VM maps and native
///   constants. This is the ordinary lane's default when no explicit seed
///   reaches it: a missing input contract must not silently turn into
///   un-diversified builds, and it must not block protection either.
/// * `Absent` — no seed was supplied and none was generated. When Diversity
///   is `Required` this fails closed (`resolve_diversity_seed`); when it is
///   `WhenSelected` the stage is skipped and the skip is recorded in
///   evidence (`DiversitySeedEvidence::skipped`). Skipping is never silent.
///
/// The seed bytes themselves never enter evidence, reports, or the APK:
/// only the SHA-256 commitment derived from them is observable.
#[derive(Debug, Clone)]
pub enum DiversitySeedSource {
    /// Caller-supplied seed and mode.
    Explicit(PrivateBuildSeed, DiversityMode),
    /// Fresh OS-entropy seed per build; reproduction is lost (see above).
    Ephemeral,
    /// No seed supplied and none generated.
    Absent,
}

/// Which origin a resolved seed has; the evidence label for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiversitySeedOrigin {
    Explicit,
    Ephemeral,
}

impl DiversitySeedOrigin {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Ephemeral => "ephemeral",
        }
    }
}

/// A diversity seed after source resolution, ready to derive from.
///
/// Reproducibility is NOT stored here: `RuntimeDiversity` derives it
/// from (`origin`, `mode`) and is the single authority on whether a
/// build reproduces byte-identically.
#[derive(Debug)]
pub struct ResolvedDiversitySeed {
    pub seed: PrivateBuildSeed,
    pub mode: DiversityMode,
    pub origin: DiversitySeedOrigin,
}

/// Evidence-visible record of how the diversity seed was obtained.
///
/// This is separate from `RuntimeDiversityEvidence` (whose JSON shape is
/// frozen by the integrated lane): the ordinary executor reports the seed
/// decision here, and the integrated lane never emits this struct.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DiversitySeedEvidence {
    /// `"explicit"`, `"ephemeral"`, or `"skipped"`.
    pub seed_source: &'static str,
    pub byte_reproducible: bool,
    /// SHA-256 commitment of the derived seed; `None` when skipped.
    pub context_commitment: Option<String>,
}

impl DiversitySeedEvidence {
    /// Record a skipped Diversity stage (`WhenSelected`, no seed supplied).
    #[must_use]
    pub fn skipped() -> Self {
        Self {
            seed_source: "skipped",
            byte_reproducible: false,
            context_commitment: None,
        }
    }
}

/// Resolve a diversity seed source against the stage requirement.
///
/// * `Explicit` always resolves; reproducibility follows its mode.
/// * `Ephemeral` generates a fresh seed from OS entropy (and an
///   independent random nonce for the `UniqueBuild` mode) and never
///   reproduces byte-identically.
/// * `Absent` with `required == true` fails closed: Diversity is Required
///   and there is no seed to derive from. With `required == false` it
///   resolves to `None` and the caller skips the stage (recording the
///   skip in evidence).
///
/// # Errors
/// Rejects a required-but-absent seed, and any OS-entropy failure while
/// generating an ephemeral seed.
pub fn resolve_diversity_seed(
    source: DiversitySeedSource,
    required: bool,
) -> Result<Option<ResolvedDiversitySeed>> {
    match source {
        DiversitySeedSource::Explicit(seed, mode) => Ok(Some(ResolvedDiversitySeed {
            seed,
            mode,
            origin: DiversitySeedOrigin::Explicit,
        })),
        DiversitySeedSource::Ephemeral => {
            let seed_bytes = os_random::<32>()?;
            let nonce_bytes = os_random::<32>()?;
            let seed = PrivateBuildSeed::new(seed_bytes.to_vec())
                .map_err(|_| refuse("ephemeral diversity seed generation failed"))?;
            Ok(Some(ResolvedDiversitySeed {
                seed,
                mode: DiversityMode::UniqueBuild {
                    nonce: hex_lower(&sha256(&nonce_bytes)),
                },
                origin: DiversitySeedOrigin::Ephemeral,
            }))
        }
        DiversitySeedSource::Absent => {
            if required {
                Err(refuse(
                    "diversity is required but no build seed was provided; supply an explicit seed or let the executor generate an ephemeral per-build seed",
                ))
            } else {
                Ok(None)
            }
        }
    }
}

pub(super) struct RuntimeDiversity {
    seed: SeedDeriver,
    private_seed: PrivateBuildSeed,
    commitment: String,
    mode: &'static str,
    origin: DiversitySeedOrigin,
    byte_reproducible: bool,
    methods: Vec<u32>,
    resources: Vec<u32>,
    vm_methods: usize,
    cfg_methods: usize,
}
impl RuntimeDiversity {
    pub(super) fn derive(
        private: &PrivateBuildSeed,
        identity: &BuildIdentity,
        input: &str,
        mode: DiversityMode,
    ) -> Result<Self> {
        Self::derive_with_source(
            private,
            identity,
            input,
            mode,
            DiversitySeedOrigin::Explicit,
        )
    }

    /// Derive with the seed origin recorded (explicit vs ephemeral).
    /// The integrated lane calls `derive`, which records `Explicit`.
    pub(super) fn derive_with_source(
        private: &PrivateBuildSeed,
        identity: &BuildIdentity,
        input: &str,
        mode: DiversityMode,
        origin: DiversitySeedOrigin,
    ) -> Result<Self> {
        let byte_reproducible = origin == DiversitySeedOrigin::Explicit
            && matches!(mode, DiversityMode::ReproduciblePrivate { .. });
        let label = match &mode {
            DiversityMode::UniqueBuild { .. } => "unique_build",
            DiversityMode::ReproduciblePrivate { .. } => "reproducible_private",
        };
        let seed = SeedDeriver::derive(
            private,
            &BuildSeedContext {
                application_id: identity.application_id.clone(),
                build_id: format!("{}:{input}", identity.build_id),
                mode,
            },
        )
        .map_err(|_| refuse("invalid private runtime diversity configuration"))?;
        let key = Zeroizing::new(
            seed.domain_key(DiversityDomain::PassOrder)
                .map_err(|_| refuse("diversity commitment derivation failed"))?,
        );
        let commitment = hex_lower(&sha256(key.as_ref()));
        let methods = slots(&seed, 256, b"method")?;
        let resources = slots(&seed, 768, b"resource")?;
        Ok(Self {
            seed,
            private_seed: private.clone(),
            commitment,
            mode: label,
            origin,
            byte_reproducible,
            methods,
            resources,
            vm_methods: 0,
            cfg_methods: 0,
        })
    }

    /// Evidence-visible record of how this plan's seed was obtained.
    /// The seed bytes themselves are never exposed; only the commitment.
    #[must_use]
    pub fn seed_evidence(&self) -> DiversitySeedEvidence {
        DiversitySeedEvidence {
            seed_source: self.origin.as_str(),
            byte_reproducible: self.byte_reproducible,
            context_commitment: Some(self.commitment.clone()),
        }
    }

    pub(super) fn matches_private_material(&self, material: &[u8]) -> bool {
        self.private_seed.matches_material(material)
    }
    pub(super) fn bind_identity(&self, identity: &mut BuildIdentity) {
        identity.build_id = format!("{}:diversity-v1-{}", identity.build_id, self.commitment);
    }
    /// Reserved image slots for the diversified native constants, above
    /// the method (0..256) and resource (256..1024) ranges, so they can
    /// never collide with a method or resource slot.
    pub(super) const NATIVE_CONSTANT_SLOTS: [u32; 4] = [4096, 4097, 4098, 4099];

    /// Reserved image slots for the Play Integrity install wiring
    /// (round 11 Fase D, PLAN-ROUND-11.md §6.5): the Google Cloud
    /// project number (`I64`, `0` = none) and the resolved
    /// attestation-enabled flag (`Bool`). Same reserved range as
    /// `NATIVE_CONSTANT_SLOTS`, so they can never collide with a
    /// method or resource slot. Must match the runtime side
    /// (`shield-native::content_decrypt::ATTESTATION_CLOUD_PROJECT_SLOT`
    /// / `ATTESTATION_ENABLED_SLOT`).
    pub(super) const ATTESTATION_CLOUD_PROJECT_SLOT: u32 = 4100;
    pub(super) const ATTESTATION_ENABLED_SLOT: u32 = 4101;
    /// Reserved image slot for the STRONG gate (round 11 Fase D,
    /// tarea 2): whether this build requires verified STRONG
    /// evidence before the decryptor opens sealed content
    /// (`Bool`). Same reserved range; must match the runtime side
    /// (`shield-native::content_decrypt::ATTESTATION_STRONG_GATE_SLOT`).
    pub(super) const ATTESTATION_STRONG_GATE_SLOT: u32 = 4102;
    /// Reserved image slots for the cached verdict (round 11 Fase
    /// D, tarea 4): whether this build accepts a cached signed
    /// server verdict as STRONG evidence (`Bool`, opt-in — off
    /// unless the protector user enables it), the SHA-256 pin of
    /// the server public key (four `I64` entries holding the
    /// pin's little-endian `u64` words, in order), and the
    /// maximum verdict lifetime in seconds (`I64`, `0` = the 24 h
    /// default). Same reserved range; must match the runtime side
    /// (`shield-native::content_decrypt::CACHED_VERDICT_*`).
    pub(super) const CACHED_VERDICT_ENABLED_SLOT: u32 = 4103;
    pub(super) const CACHED_VERDICT_KEY_PIN_SLOTS: [u32; 4] = [4104, 4105, 4106, 4107];
    pub(super) const CACHED_VERDICT_MAX_TTL_SLOT: u32 = 4108;

    /// Bind the per-build diversified native constants into the image.
    ///
    /// Option B: the constants are stored as *plaintext* `Constant`
    /// entries, integrity-protected by the image digest. There is no
    /// root key to mask and no share to write: the words are diversified
    /// data (derived from the private build seed), not secrets, and
    /// anyone with the APK can read them. What the binding guarantees
    /// is that the constants the native side reads are the ones this
    /// build produced, for this build id.
    pub(super) fn bind_native_constants(&self, image: &mut RuntimeImage) -> Result<()> {
        let (_, mut generated) = NativeConstantVariant::derive(&self.seed, &image.build_id)
            .map_err(|_| refuse("native diversity allocation failed"))?;
        for (index, word) in generated.words.iter().enumerate() {
            image
                .protect_constant(
                    Self::NATIVE_CONSTANT_SLOTS[index],
                    &ConstantValue::I64(i64::from_le_bytes(word.to_le_bytes())),
                )
                .map_err(|_| refuse("native constant binding failed"))?;
        }
        generated.words.zeroize();
        generated.build_tag.zeroize();
        Ok(())
    }

    /// Read the bound native-constant words back from an image.
    /// Returns an error when the image does not carry the binding.
    /// Test-only for now: the executor round will read the constants
    /// through `RuntimeImage::constant_bits`.
    #[cfg(test)]
    pub(super) fn native_constant_words(image: &RuntimeImage) -> Result<[u64; 4]> {
        let mut words = [0u64; 4];
        for (index, slot) in Self::NATIVE_CONSTANT_SLOTS.iter().enumerate() {
            words[index] = image
                .constant_bits(*slot)
                .map_err(|_| refuse("native constant binding missing"))?;
        }
        Ok(words)
    }
    pub(super) fn slot(&self, ordinal: u32, resource: bool) -> Result<u32> {
        let (slots, base) = if resource {
            (&self.resources, 256)
        } else {
            (&self.methods, 0)
        };
        slots
            .get(ordinal as usize)
            .map(|slot| slot + base)
            .ok_or_else(|| refuse("diversity slot budget exceeded"))
    }
    pub(super) fn protect_vm(
        &mut self,
        slot: u32,
        key: &str,
        method: &VmMethod,
        image: &mut RuntimeImage,
    ) -> Result<()> {
        let plan = CfgVariantPlan::derive_for_vm(&self.seed, key, method)
            .map_err(|_| refuse("runtime CFG allocation failed"))?;
        let transformed = plan
            .apply(method)
            .map_err(|_| refuse("runtime CFG transformation failed"))?;
        let (_, allocation) = VmMapVariant::derive(&self.seed, &image.build_id)
            .map_err(|_| refuse("runtime VM map allocation failed"))?;
        image
            .protect_int_vm_with_allocation(slot, &transformed, allocation)
            .map_err(|_| refuse("diversified VM exceeds the integer execution contract"))?;
        self.vm_methods += 1;
        self.cfg_methods += usize::from(transformed.instructions != method.instructions);
        Ok(())
    }
    pub(super) fn integrity_manifest(
        &self,
        manifest: IntegrityManifest,
    ) -> Result<IntegrityManifest> {
        let (_, graph) = IntegrityTopologyPlan::derive(&self.seed, &manifest.graph)
            .map_err(|_| refuse("runtime integrity topology allocation failed"))?;
        let seed = Zeroizing::new(
            self.seed
                .domain_key(DiversityDomain::IntegrityTopology)
                .map_err(|_| refuse("runtime graph distribution allocation failed"))?,
        );
        let mut distribution = DistributionConfig::new(seed.to_vec(), 5, 2);
        let result = manifest.with_certificate_tree(graph, &distribution);
        distribution.seed.zeroize();
        result.map_err(|_| refuse("diversified graph lost identity/artifact/coverage invariants"))
    }
    pub(super) fn evidence(&self) -> RuntimeDiversityEvidence {
        RuntimeDiversityEvidence {
            mode: self.mode,
            context_commitment: self.commitment.clone(),
            vm_methods: self.vm_methods,
            cfg_methods: self.cfg_methods,
        }
    }
}
fn slots(seed: &SeedDeriver, count: u32, domain: &[u8]) -> Result<Vec<u32>> {
    let mut ranked = (0..count)
        .map(|slot| {
            let mut label = domain.to_vec();
            label.extend_from_slice(&slot.to_le_bytes());
            seed.derive_u64(DiversityDomain::Rename, &label)
                .map(|key| (key, slot))
                .map_err(|_| refuse("runtime slot diversification failed"))
        })
        .collect::<Result<Vec<_>>>()?;
    ranked.sort_unstable();
    Ok(ranked.into_iter().map(|(_, slot)| slot).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexora_shield_vm::{BranchCondition, ConstantPool, VmInstruction as I, VmRegister as R};
    fn branch_method() -> VmMethod {
        VmMethod {
            method_idx: 4,
            register_count: 3,
            parameter_registers: vec![R(0), R(1)],
            constants: ConstantPool::default(),
            handlers: Vec::new(),
            instructions: vec![
                I::Branch {
                    condition: BranchCondition::Lt,
                    left: R(0),
                    right: Some(R(1)),
                    target: 3,
                },
                I::Add {
                    dst: R(2),
                    left: R(0),
                    right: R(1),
                },
                I::Return { src: R(2) },
                I::Add {
                    dst: R(2),
                    left: R(1),
                    right: R(0),
                },
                I::Return { src: R(2) },
            ],
        }
    }
    #[test]
    fn runtime_diversity_is_private_repeatable_and_executes_transformed_vm() -> Result<()> {
        let private = PrivateBuildSeed::new(vec![39; 32]).map_err(|_| refuse("seed"))?;
        let identity =
            BuildIdentity::new("dev.nexora.runtime", "unit").map_err(|_| refuse("identity"))?;
        let mode = DiversityMode::ReproduciblePrivate {
            reproduction_id: "private reproduction id not shipped".into(),
        };
        let mut first = RuntimeDiversity::derive(&private, &identity, "input-sha", mode.clone())?;
        let repeat = RuntimeDiversity::derive(&private, &identity, "input-sha", mode)?;
        assert_eq!(first.evidence(), repeat.evidence());
        assert_eq!(first.methods, repeat.methods);
        assert_eq!(
            first
                .methods
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            256
        );
        let mut build = identity.clone();
        first.bind_identity(&mut build);
        assert!(!build.build_id.contains("private reproduction id"));
        let mut image = RuntimeImage::new(build.clone()).map_err(|_| refuse("image"))?;
        first.bind_native_constants(&mut image)?;
        // Option B: the bound words are plaintext diversified constants,
        // readable back from the image, and identical for a repeated
        // build with the same seed and build id.
        let bound_words = RuntimeDiversity::native_constant_words(&image)?;
        assert_ne!(bound_words, [0u64; 4]);
        first.protect_vm(
            first.slot(0, false)?,
            "sum(II)I",
            &branch_method(),
            &mut image,
        )?;
        for (a, b) in [(1, 2), (5, 1), (i32::MAX, 1), (i32::MIN, -1)] {
            assert_eq!(
                image
                    .execute_int_vm(first.slot(0, false)?, &[a, b])
                    .map_err(|_| refuse("VM execute"))?,
                a.wrapping_add(b)
            );
        }
        assert_eq!(
            (first.evidence().vm_methods, first.evidence().cfg_methods),
            (1, 1)
        );
        let mut repeated = RuntimeImage::new(build).map_err(|_| refuse("image"))?;
        repeat.bind_native_constants(&mut repeated)?;
        assert_eq!(
            RuntimeDiversity::native_constant_words(&repeated)?,
            bound_words
        );
        let mut repeat = repeat;
        repeat.protect_vm(
            repeat.slot(0, false)?,
            "sum(II)I",
            &branch_method(),
            &mut repeated,
        )?;
        assert_eq!(
            serde_json::to_value(&image).map_err(|_| refuse("encode"))?,
            serde_json::to_value(&repeated).map_err(|_| refuse("encode"))?
        );
        Ok(())
    }
    #[test]
    fn unique_diversity_changes_actual_slots_cfg_data_and_native_masks() -> Result<()> {
        let private = PrivateBuildSeed::new(vec![40; 32]).map_err(|_| refuse("seed"))?;
        let identity =
            BuildIdentity::new("dev.nexora.runtime", "unit").map_err(|_| refuse("identity"))?;
        let mut commitments = std::collections::BTreeSet::new();
        let mut masks = std::collections::BTreeSet::new();
        let mut cfg_variants = std::collections::BTreeSet::new();
        let mut opcode_maps = std::collections::BTreeSet::new();
        for nonce in 0..32 {
            let mut plan = RuntimeDiversity::derive(
                &private,
                &identity,
                "same-input",
                DiversityMode::UniqueBuild {
                    nonce: format!("private-{nonce}"),
                },
            )?;
            assert!(commitments.insert(plan.commitment.clone()));
            let mut build = identity.clone();
            plan.bind_identity(&mut build);
            let mut image = RuntimeImage::new(build).map_err(|_| refuse("image"))?;
            plan.bind_native_constants(&mut image)?;
            assert!(masks.insert(RuntimeDiversity::native_constant_words(&image)?));
            let slot = plan.slot(0, false)?;
            plan.protect_vm(slot, "sum(II)I", &branch_method(), &mut image)?;
            assert_eq!(
                image
                    .execute_int_vm(slot, &[i32::MAX, 1])
                    .map_err(|_| refuse("VM"))?,
                i32::MIN
            );
            assert_eq!(plan.evidence().cfg_methods, 1);
            let stats = image
                .int_vm_evidence(slot)
                .map_err(|_| refuse("VM evidence"))?;
            assert!(stats.instruction_count > branch_method().instructions.len());
            cfg_variants.insert(stats.cfg_sha256);
            assert!(opcode_maps.insert(stats.opcode_map_sha256));
            assert!(plan.slot(256, false).is_err());
            assert!(plan.slot(768, true).is_err());
            assert!(plan.slot(0, true)? >= 256);
        }
        assert!(cfg_variants.len() > 1);
        Ok(())
    }
    #[test]
    fn ephemeral_seed_resolves_fresh_and_is_not_reproducible() -> Result<()> {
        let first = resolve_diversity_seed(DiversitySeedSource::Ephemeral, true)?
            .ok_or_else(|| refuse("ephemeral seed must resolve"))?;
        let second = resolve_diversity_seed(DiversitySeedSource::Ephemeral, true)?
            .ok_or_else(|| refuse("ephemeral seed must resolve"))?;
        assert_eq!(first.origin, DiversitySeedOrigin::Ephemeral);
        // Two ephemeral resolutions must derive different commitments:
        // a fresh seed per build is the whole point, and it is also why
        // byte-identical reproduction is lost.
        let identity =
            BuildIdentity::new("dev.nexora.runtime", "unit").map_err(|_| refuse("identity"))?;
        let a = RuntimeDiversity::derive_with_source(
            &first.seed,
            &identity,
            "input-sha",
            first.mode,
            first.origin,
        )?;
        let b = RuntimeDiversity::derive_with_source(
            &second.seed,
            &identity,
            "input-sha",
            second.mode,
            second.origin,
        )?;
        assert_ne!(a.evidence(), b.evidence());
        assert_eq!(a.seed_evidence().seed_source, "ephemeral");
        assert!(!a.seed_evidence().byte_reproducible);
        assert!(a.seed_evidence().context_commitment.is_some());
        Ok(())
    }
    #[test]
    fn absent_seed_fails_closed_when_required() {
        let error = resolve_diversity_seed(DiversitySeedSource::Absent, true)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("diversity is required but no build seed was provided"));
    }
    #[test]
    fn absent_seed_skips_when_optional() -> Result<()> {
        assert!(resolve_diversity_seed(DiversitySeedSource::Absent, false)?.is_none());
        let skipped = DiversitySeedEvidence::skipped();
        assert_eq!(skipped.seed_source, "skipped");
        assert!(!skipped.byte_reproducible);
        assert_eq!(skipped.context_commitment, None);
        Ok(())
    }
    #[test]
    fn explicit_seed_origin_and_reproducibility_follow_the_mode() -> Result<()> {
        let private = PrivateBuildSeed::new(vec![41; 32]).map_err(|_| refuse("seed"))?;
        let identity =
            BuildIdentity::new("dev.nexora.runtime", "unit").map_err(|_| refuse("identity"))?;
        let reproducible = resolve_diversity_seed(
            DiversitySeedSource::Explicit(
                private.clone(),
                DiversityMode::ReproduciblePrivate {
                    reproduction_id: "private reproduction id not shipped".into(),
                },
            ),
            true,
        )?
        .ok_or_else(|| refuse("explicit seed must resolve"))?;
        let first = RuntimeDiversity::derive_with_source(
            &reproducible.seed,
            &identity,
            "input-sha",
            reproducible.mode.clone(),
            reproducible.origin,
        )?;
        let second = RuntimeDiversity::derive_with_source(
            &reproducible.seed,
            &identity,
            "input-sha",
            reproducible.mode,
            reproducible.origin,
        )?;
        assert_eq!(first.evidence(), second.evidence());
        assert_eq!(first.seed_evidence(), second.seed_evidence());
        assert_eq!(first.seed_evidence().seed_source, "explicit");
        assert!(first.seed_evidence().byte_reproducible);
        let unique = resolve_diversity_seed(
            DiversitySeedSource::Explicit(
                private,
                DiversityMode::UniqueBuild {
                    nonce: "private-nonce".into(),
                },
            ),
            true,
        )?
        .ok_or_else(|| refuse("explicit seed must resolve"))?;
        // Explicit `UniqueBuild` derives non-reproducible evidence: the
        // nonce is caller-kept, so reproducibility is not claimed.
        let unique_diversity = RuntimeDiversity::derive_with_source(
            &unique.seed,
            &identity,
            "input-sha",
            unique.mode,
            unique.origin,
        )?;
        assert!(!unique_diversity.seed_evidence().byte_reproducible);
        Ok(())
    }
}
