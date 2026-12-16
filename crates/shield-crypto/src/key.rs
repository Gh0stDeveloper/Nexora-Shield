use crate::error::{DataProtectionError, Result};
use crate::hkdf::hkdf_sha256;
use crate::obfuscated::{deobfuscate_seeded, deobfuscate_seeded_str};
use crate::whitebox::WhiteBoxTables;
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize as _, Zeroizing};

pub const ROOT_SECRET_LEN: usize = 32;
pub const ITEM_ID_LEN: usize = 32;
pub const CONTENT_KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;

/// HKDF labels, seeded-keystream-obfuscated (round 11 Fase C tarea 3,
/// re-keyed Fase A H5 — see `obfuscated.rs`). The decoded bytes are
/// byte-identical to the literals they replace — the obfuscation is at
/// rest only, so every derived key is unchanged (proven by
/// `obfuscated_labels_derive_identical_keys` below, whose golden
/// vectors come from an independent Python HKDF computation).
const CONTEXT_LABEL_OBFUSCATED: &[u8] = &[
    0xd6, 0x00, 0xa8, 0x29, 0x72, 0x8d, 0x60, 0x52, 0xca, 0x4f, 0x49, 0xa6, 0x3e, 0x22, 0x82, 0xc0,
    0x27, 0x03, 0x7f, 0xfb, 0x42, 0x55, 0x4b, 0xff, 0x09,
];
const CONTEXT_LABEL_SEED: u64 = 0x5eed_0000_0000_0001;
const DERIVE_LABEL_OBFUSCATED: &[u8] = &[
    0x18, 0x70, 0x2f, 0xbb, 0xd4, 0xfc, 0x68, 0x17, 0x3d, 0xae, 0x6a, 0x7d, 0xec, 0x29, 0xda, 0x52,
    0x0e, 0x78, 0x46, 0x3f, 0x1f, 0x50, 0xef, 0x04,
];
const DERIVE_LABEL_SEED: u64 = 0x5eed_0000_0000_0002;
const CONTENT_ROOT_LABEL_OBFUSCATED: &[u8] = &[
    0x41, 0xbe, 0x7e, 0x4b, 0xac, 0x80, 0xe0, 0xe2, 0xae, 0x7f, 0xd7, 0xee, 0xc5, 0x0c, 0xa6, 0x8e,
    0x0a, 0x38, 0xee, 0xa4, 0xd7, 0xb9, 0xa3, 0x36, 0x9d, 0x55, 0xbc, 0x86, 0x37, 0x40,
];
const CONTENT_ROOT_LABEL_SEED: u64 = 0x5eed_0000_0000_0003;

/// HKDF `purpose` labels (Fase A H5): these are domain-separation
/// inputs — their decoded bytes feed the derivation, so they must
/// never appear in clear in the `.so`. Stored seeded-obfuscated like
/// the labels above; the decoded bytes are byte-identical to the old
/// plaintext literals (`b"whitebox-key"`, `b"content-key"`,
/// `b"item-id"`), so every derived key is unchanged.
const WHITEBOX_KEY_PURPOSE_OBFUSCATED: &[u8] = &[
    0xb7, 0xa0, 0x25, 0xbd, 0x19, 0xa0, 0xb6, 0xfa, 0x9e, 0xff, 0x03, 0xf2,
];
const WHITEBOX_KEY_PURPOSE_SEED: u64 = 0x5eed_0000_0000_0064;
const CONTENT_KEY_PURPOSE_OBFUSCATED: &[u8] = &[
    0x17, 0x08, 0xee, 0xda, 0x26, 0x38, 0xbb, 0x3c, 0xdb, 0x01, 0x02,
];
const CONTENT_KEY_PURPOSE_SEED: u64 = 0x5eed_0000_0000_0065;
const ITEM_ID_PURPOSE_OBFUSCATED: &[u8] = &[0xca, 0x0b, 0x56, 0x3c, 0x86, 0xd9, 0x88];
const ITEM_ID_PURPOSE_SEED: u64 = 0x5eed_0000_0000_0066;

/// The HKDF length error (Fase A H5): the message itself names the
/// primitive, so it is stored obfuscated and decoded only when the
/// error is constructed.
const HKDF_LENGTH_ERROR_OBFUSCATED: &[u8] = &[
    0x6a, 0xf8, 0x3a, 0x2d, 0x65, 0x7c, 0x47, 0xb0, 0xdc, 0x3a, 0x0b, 0x30, 0xe3, 0x9e, 0xa4, 0xa2,
    0xa5, 0x16, 0x9d, 0xb1, 0xec, 0x7e, 0x99, 0x9f, 0xa8, 0xcc, 0x9b, 0xc7, 0xf5, 0x92, 0xdb,
];
const HKDF_LENGTH_ERROR_SEED: u64 = 0x5eed_0000_0000_0067;

/// The domain label mixed into the content-root HKDF `info` when the
/// STRONG gate is on (round 11 Fase D, tarea 2). A fixed label, not
/// a fresh verdict value: the build-time verification is about the
/// *build*, so no fresh value of it could be reproduced by the
/// runtime — the gate binds the *requirement*, and the runtime
/// derives gated only when it holds verified STRONG evidence (D3
/// supplies it). A gate-on build seals under a different root than
/// a gate-off build with the same certificate, constants and
/// identity. Stored seeded-obfuscated like every other label in
/// this file (the Phase F strings-check rejects any plaintext
/// `nexora-shield` literal in the runtime `.so`); it decodes to
/// the byte-identical label, so gated roots are unchanged — the
/// root is what must stay secret, and it never leaves a
/// `Zeroizing` buffer.
pub const STRONG_GATE_LABEL: crate::ObfuscatedStr = crate::ObfuscatedStr::new(
    &[
        0xa7, 0x62, 0xf1, 0x67, 0x09, 0x23, 0x47, 0xb1, 0x64, 0xda, 0xe7, 0x51, 0x3d, 0x9f, 0x2a,
        0xc8, 0x8c, 0xf4, 0x96, 0xc9, 0x15, 0xe9, 0x9f, 0xba, 0x75, 0x6e, 0x4c, 0x78,
    ],
    0x5eed_0000_0000_0126,
);

/// Whether the content-root derivation carries the STRONG-gate
/// domain ingredient (round 11 Fase D, tarea 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentKeyGate {
    /// Plain derivation, as in round 10: no gate ingredient.
    Ungated,
    /// The STRONG gate is on for this build: the gate label enters
    /// the HKDF `info`, so the root differs from the ungated root
    /// for the same certificate, constants and identity.
    StrongGate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildIdentity {
    pub application_id: String,
    pub build_id: String,
}

impl BuildIdentity {
    pub fn new(application_id: impl Into<String>, build_id: impl Into<String>) -> Result<Self> {
        let application_id = application_id.into();
        let build_id = build_id.into();

        if application_id.trim().is_empty() {
            return Err(DataProtectionError::InvalidIdentity(
                "application_id must not be empty".into(),
            ));
        }
        if build_id.trim().is_empty() {
            return Err(DataProtectionError::InvalidIdentity(
                "build_id must not be empty".into(),
            ));
        }
        if application_id.as_bytes().contains(&0) || build_id.as_bytes().contains(&0) {
            return Err(DataProtectionError::InvalidIdentity(
                "identity values must not contain NUL".into(),
            ));
        }

        Ok(Self {
            application_id,
            build_id,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyDomain {
    String = 1,
    Constant = 2,
    Resource = 3,
    Metadata = 4,
    /// One packed DEX unit (`.dat` v2, round 10 phase A): the content
    /// key for a unit is derived from the runtime root with this domain
    /// and the unit's DEX name as the logical id, so the key of
    /// `classes2.dat` never opens `classes.dat`.
    DexUnit = 5,
    /// The runtime image (round 10 phase C): the content key for one
    /// sealed image entry, derived with this domain and the entry slot
    /// as the logical id.
    RuntimeImage = 6,
    /// The white-box wrapping key (round 11 Fase A, tarea 2): the
    /// 32-byte key the [`WhiteBoxTables`] are generated from, derived
    /// from this schedule's root with purpose `"whitebox-key"`. It is
    /// never stored and never leaves a `Zeroizing` buffer: it exists
    /// only long enough to generate the tables, and the tables — not
    /// the key — are what the wrapper keeps. A different root, domain
    /// or purpose derives a different wrapping key, so the tables of
    /// one schedule never unwrap another schedule's wrapped keys.
    WhiteBoxWrap = 7,
    /// One encrypted foreign native library (round 11 Fase B, tarea 1):
    /// the per-entry content key for a `.so` sealed into the per-ABI
    /// native container (`.dat` v2 section, see
    /// `shield-core::native_container`), derived with this domain and
    /// the full APK entry name as the logical id (e.g.
    /// `lib/arm64-v8a/libfoo.so`), so the key of one library never
    /// opens another and never collides with a DEX unit key.
    NativeLibrary = 8,
    /// The encrypted guard envelope (`shield-integrity`): the
    /// signed guard payload sealed with real AEAD instead of
    /// shipping as signed plaintext JSON. The label is deliberately
    /// neutral — domain labels are HKDF inputs, not secrets, but
    /// there is no reason for the shipped library to spell out what
    /// each domain protects.
    Guard = 9,
    /// A root secret wrapped for server delivery
    /// (`sealed::wrap_delivered_root`): the server seals the
    /// per-build root under an attested-session schedule and only
    /// that session unwraps it.
    KeyDelivery = 10,
    Generic = 255,
}

impl KeyDomain {
    #[must_use]
    pub const fn label(self) -> &'static [u8] {
        match self {
            Self::String => b"string",
            Self::Constant => b"constant",
            Self::Resource => b"resource",
            Self::Metadata => b"metadata",
            Self::DexUnit => b"dex-unit",
            Self::RuntimeImage => b"runtime-image",
            Self::WhiteBoxWrap => b"whitebox-wrap",
            Self::NativeLibrary => b"native-library",
            Self::Guard => b"envelope-9",
            Self::KeyDelivery => b"envelope-10",
            Self::Generic => b"generic",
        }
    }
}

#[derive(Clone)]
pub struct KeySchedule {
    root_secret: Zeroizing<[u8; ROOT_SECRET_LEN]>,
    identity: BuildIdentity,
    context_hash: [u8; 32],
}

impl fmt::Debug for KeySchedule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeySchedule")
            .field("identity", &self.identity)
            .field("context_hash", &hex_lower(&self.context_hash))
            .field("root_secret", &"[REDACTED]")
            .finish()
    }
}

impl KeySchedule {
    pub fn new(root_secret: &[u8], identity: BuildIdentity) -> Result<Self> {
        if root_secret.len() != ROOT_SECRET_LEN {
            return Err(DataProtectionError::InvalidRootSecretLength {
                actual: root_secret.len(),
            });
        }

        let mut secret = [0_u8; ROOT_SECRET_LEN];
        secret.copy_from_slice(root_secret);
        let context_hash = context_hash(&identity);
        let root_secret = Zeroizing::new(secret);
        // Grupo 3 (M3): the stack copy must not outlive the
        // move into the zeroizing buffer.
        secret.zeroize();

        Ok(Self {
            root_secret,
            identity,
            context_hash,
        })
    }

    /// Build a schedule from a root secret delivered by the server
    /// (after attestation; transport is the server's job, the AEAD
    /// delivery envelope is `sealed::wrap_delivered_root`). Same
    /// derivation as a locally derived root from here on — every
    /// domain key, nonce and opaque id is identical in shape — but
    /// the root itself never ships in the APK, so extracting the
    /// per-build constants no longer suffices to open sealed
    /// content. Fail-closed: an all-zero root (uninitialised
    /// buffer, failed delivery parsed as zeros) is refused instead
    /// of silently deriving predictable keys.
    /// # Errors
    /// Rejects an all-zero root.
    pub fn from_delivered_root(
        root: &Zeroizing<[u8; ROOT_SECRET_LEN]>,
        identity: BuildIdentity,
    ) -> Result<Self> {
        if root.iter().all(|byte| *byte == 0) {
            return Err(DataProtectionError::KeyDerivation(
                "delivered root must not be all zero".into(),
            ));
        }
        Self::new(root.as_ref(), identity)
    }

    /// Grupo 3 (M3): wipe the root secret in place. Callers
    /// wipe as soon as the opens the schedule served are
    /// done; the `Zeroizing` buffer also wipes on drop, so
    /// no path keeps it — this makes the window explicit
    /// instead of scope-dependent. After wiping, derivations
    /// produce different keys (the schedule is dead).
    pub fn wipe(&mut self) {
        self.root_secret.zeroize();
    }

    #[must_use]
    pub fn identity(&self) -> &BuildIdentity {
        &self.identity
    }

    #[must_use]
    pub const fn context_hash(&self) -> &[u8; 32] {
        &self.context_hash
    }

    #[must_use]
    pub fn context_fingerprint_hex(&self) -> String {
        hex_lower(&self.context_hash)
    }

    pub fn opaque_item_id(&self, domain: KeyDomain, logical_id: &str) -> Result<[u8; ITEM_ID_LEN]> {
        if logical_id.is_empty() || logical_id.as_bytes().contains(&0) {
            return Err(DataProtectionError::KeyDerivation(
                "logical identifier must be non-empty and contain no NUL".into(),
            ));
        }
        self.expand(
            domain,
            &deobfuscate_seeded(ITEM_ID_PURPOSE_OBFUSCATED, ITEM_ID_PURPOSE_SEED),
            logical_id.as_bytes(),
            &[],
        )
    }

    pub(crate) fn content_key(
        &self,
        domain: KeyDomain,
        item_id: &[u8; ITEM_ID_LEN],
    ) -> Result<Zeroizing<[u8; CONTENT_KEY_LEN]>> {
        self.expand(
            domain,
            &deobfuscate_seeded(CONTENT_KEY_PURPOSE_OBFUSCATED, CONTENT_KEY_PURPOSE_SEED),
            item_id,
            &[],
        )
        .map(Zeroizing::new)
    }

    /// Derive the content key for one logical item (round 10 phase A):
    /// the per-unit key for a packed DEX unit or the per-entry key for
    /// a sealed runtime-image entry. The key lives in a `Zeroizing`
    /// buffer and is never written to disk or logged.
    /// # Errors
    /// Rejects an empty logical id or an id containing NUL.
    pub fn content_key_for(
        &self,
        domain: KeyDomain,
        logical_id: &str,
    ) -> Result<Zeroizing<[u8; CONTENT_KEY_LEN]>> {
        let item_id = self.opaque_item_id(domain, logical_id)?;
        self.content_key(domain, &item_id)
    }

    /// Build the per-build white-box tables (round 11 Fase A, tarea 2):
    /// the white-box key is derived from this schedule's root with
    /// `KeyDomain::WhiteBoxWrap` and purpose `"whitebox-key"`, and the
    /// tables are diversified per build with
    /// [`WhiteBoxTables::generate_for_build`] from the build identity
    /// and `build_constants` — the protector's per-build constants,
    /// the same ingredients that feed [`derive_content_root`]. The
    /// derived white-box key lives in a `Zeroizing` buffer dropped
    /// before this returns; only the tables (221,184 B, no flat key
    /// material) survive. Two schedules that differ in root, identity
    /// or constants get different tables; the same three ingredients
    /// reproduce identical tables, so protector and runtime agree
    /// without ever exchanging a key.
    /// # Errors
    /// Fails only if the HKDF expansion for the white-box key fails
    /// (never for a 32-byte output).
    pub fn white_box_tables(&self, build_constants: &[u8]) -> Result<WhiteBoxTables> {
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(self.expand(
            KeyDomain::WhiteBoxWrap,
            &deobfuscate_seeded(WHITEBOX_KEY_PURPOSE_OBFUSCATED, WHITEBOX_KEY_PURPOSE_SEED),
            &[],
            &[],
        )?);
        Ok(WhiteBoxTables::generate_for_build(
            &key,
            &self.identity,
            build_constants,
        ))
    }

    /// Derive the content key for one logical item and wrap it with
    /// the white-box tables (round 11 Fase A, tarea 2): the derivation
    /// output feeds the wrapper, and what is stored (the `.dat` v2
    /// wrapped-key field) is the wrapped bytes, never the key. The
    /// derived key lives in a `Zeroizing` buffer dropped before this
    /// returns; the caller owns the wrapped bytes, which are not
    /// secret on their own — they open only under tables generated
    /// from this schedule's root, identity and build constants.
    /// # Errors
    /// Rejects an empty logical id or an id containing NUL.
    pub fn wrapped_content_key_for(
        &self,
        domain: KeyDomain,
        logical_id: &str,
        tables: &WhiteBoxTables,
    ) -> Result<[u8; 32]> {
        let key = self.content_key_for(domain, logical_id)?;
        let mut wrapped = [0_u8; 32];
        tables.wrap_content_key_into(&key, &mut wrapped);
        Ok(wrapped)
    }

    pub(crate) fn nonce(
        &self,
        domain: KeyDomain,
        item_id: &[u8; ITEM_ID_LEN],
        plaintext_hash: &[u8; 32],
    ) -> Result<[u8; NONCE_LEN]> {
        self.expand(domain, b"nonce", item_id, plaintext_hash)
    }

    /// Derive the nonce for one logical item (round 10 phase A): bound
    /// to the item id and to the SHA-256 of the plaintext, so the same
    /// plaintext sealed twice yields the same nonce only when the item
    /// and the content are identical.
    /// # Errors
    /// Rejects an empty logical id or an id containing NUL.
    pub fn nonce_for(
        &self,
        domain: KeyDomain,
        logical_id: &str,
        plaintext_hash: &[u8; 32],
    ) -> Result<[u8; NONCE_LEN]> {
        let item_id = self.opaque_item_id(domain, logical_id)?;
        self.nonce(domain, &item_id, plaintext_hash)
    }

    /// Derive the public per-build salt for one logical item (round 10
    /// phase A, `.dat` v2 header): 16 bytes, stored in the clear in the
    /// packed header. The salt is derived, never random, so packing is
    /// reproducible for a build; it is public by design (a salt is not
    /// a secret) and enters the AEAD associated data.
    /// # Errors
    /// Rejects an empty logical id or an id containing NUL.
    pub fn salt_for(&self, domain: KeyDomain, logical_id: &str) -> Result<[u8; 16]> {
        let item_id = self.opaque_item_id(domain, logical_id)?;
        self.expand(domain, b"salt", &item_id, &[])
    }

    fn expand<const N: usize>(
        &self,
        domain: KeyDomain,
        purpose: &[u8],
        primary: &[u8],
        secondary: &[u8],
    ) -> Result<[u8; N]> {
        let mut info = Vec::with_capacity(
            DERIVE_LABEL_OBFUSCATED.len()
                + domain.label().len()
                + purpose.len()
                + primary.len()
                + secondary.len()
                + 8,
        );
        append_component(
            &mut info,
            &deobfuscate_seeded(DERIVE_LABEL_OBFUSCATED, DERIVE_LABEL_SEED),
        );
        append_component(&mut info, domain.label());
        append_component(&mut info, purpose);
        append_component(&mut info, primary);
        append_component(&mut info, secondary);

        // H5 (residual H3 closed): the derivation runs on the crate's
        // own HKDF-SHA256 (`crate::hkdf`), whose HMAC pads live in
        // `Zeroizing` buffers — the vendored `hkdf`/`hmac` 0.12 crates
        // are no longer instantiated on this path at all.
        hkdf_sha256(Some(&self.context_hash), self.root_secret.as_ref(), &info).map_err(|()| {
            DataProtectionError::KeyDerivation(deobfuscate_seeded_str(
                HKDF_LENGTH_ERROR_OBFUSCATED,
                HKDF_LENGTH_ERROR_SEED,
            ))
        })
    }
}

/// Derive the runtime content root (round 10 phase A, plan §3.1):
/// the 32-byte root secret from which every per-unit content key is
/// derived, computed — never stored — from three ingredients:
///
/// 1. the SHA-256 of the certificate that signs the distributed APK
///    (`certificate_sha256`, read in runtime from the app's own
///    signature; a re-signed APK yields another root and the AEAD
///    tags stop verifying);
/// 2. the per-build diversified derivation constants
///    (`build_constants`, several 32-bit values generated per build
///    and scattered through the native library — never a fixed
///    literal, never empty);
/// 3. the build identity (`BuildIdentity { application_id, build_id }`),
///    bound both as the HKDF salt (via its context hash) and in the
///    `info`, so a root for one build never opens another build.
///
/// This is the ungated derivation: it is exactly
/// [`derive_content_root_gated`] with [`ContentKeyGate::Ungated`],
/// byte-identical to round 10. A build whose STRONG gate is on
/// derives with [`ContentKeyGate::StrongGate`] instead, which mixes
/// [`STRONG_GATE_LABEL`] into the `info` — same three ingredients,
/// a different root.
///
/// This is a pure function: it takes no stored secret and keeps no
/// state. The caller feeds the returned root into
/// [`KeySchedule::new`] and then derives per-unit keys with
/// [`KeySchedule::content_key_for`] (`KeyDomain::DexUnit` per packed
/// DEX unit, `KeyDomain::RuntimeImage` for the runtime image).
/// The root lives in a `Zeroizing` buffer and must never be written
/// to disk, logged, or handed to Java as a `String`.
/// # Errors
/// Rejects empty build constants: a root with no diversified
/// material would be derivable from the certificate hash alone.
pub fn derive_content_root(
    certificate_sha256: &[u8; 32],
    build_constants: &[u8],
    identity: &BuildIdentity,
) -> Result<Zeroizing<[u8; ROOT_SECRET_LEN]>> {
    derive_content_root_gated(
        certificate_sha256,
        build_constants,
        identity,
        ContentKeyGate::Ungated,
    )
}

/// Derive the runtime content root with an explicit gate ingredient
/// (round 11 Fase D, tarea 2): the same three ingredients as
/// [`derive_content_root`], plus — when `gate` is
/// [`ContentKeyGate::StrongGate`] — the fixed
/// [`STRONG_GATE_LABEL`] as an extra length-prefixed component of
/// the HKDF `info`. `Ungated` appends nothing, so it derives
/// byte-identically to [`derive_content_root`].
///
/// The gate is a *requirement*, not a fresh verdict value: the
/// build-time verification attests the build, and the runtime
/// could never reproduce a fresh build-time value. The runtime
/// derives gated only when it holds verified STRONG evidence
/// (D3 supplies it); without it, it derives ungated — or refuses
/// outright — and the AEAD tags of gate-sealed content do not
/// verify. See `PLAN-ROUND-11.md` §6.2 and the Fase D notes §5
/// for the honest limit: a patched "evidence present" flag would
/// still derive the gated root in D2; the value-bound mitigation
/// is the first-boot rewrap (D3/D4), not this label.
/// # Errors
/// Rejects empty build constants, as [`derive_content_root`].
pub fn derive_content_root_gated(
    certificate_sha256: &[u8; 32],
    build_constants: &[u8],
    identity: &BuildIdentity,
    gate: ContentKeyGate,
) -> Result<Zeroizing<[u8; ROOT_SECRET_LEN]>> {
    if build_constants.is_empty() {
        return Err(DataProtectionError::KeyDerivation(
            "build constants must not be empty".into(),
        ));
    }

    // H3 (Fase A H5 — residual CLOSED): the input key material
    // (certificate hash + per-build constants) lives in a `Zeroizing`
    // buffer, wiped the moment this returns, AND the HKDF itself now
    // runs on the crate's own implementation (`crate::hkdf`), whose
    // HMAC ipad/opad live in `Zeroizing` buffers. The vendored
    // `hkdf`/`hmac` 0.12 crates — whose pads had no zeroize hook —
    // are no longer instantiated on this path at all (the `hkdf`
    // crate stays only as a dev-dependency for the cross-check test
    // in `hkdf.rs`). No upgrade path existed: no hmac/hkdf version
    // with `ZeroizeOnDrop` support has been published.
    let mut input_key_material =
        Zeroizing::new(Vec::with_capacity(ROOT_SECRET_LEN + build_constants.len()));
    input_key_material.extend_from_slice(certificate_sha256);
    input_key_material.extend_from_slice(build_constants);

    let mut info = Vec::with_capacity(
        CONTENT_ROOT_LABEL_OBFUSCATED.len()
            + identity.application_id.len()
            + identity.build_id.len()
            + 24
            + if gate == ContentKeyGate::StrongGate {
                STRONG_GATE_LABEL.bytes.len() + 8
            } else {
                0
            },
    );
    append_component(
        &mut info,
        &deobfuscate_seeded(CONTENT_ROOT_LABEL_OBFUSCATED, CONTENT_ROOT_LABEL_SEED),
    );
    append_component(&mut info, identity.application_id.as_bytes());
    append_component(&mut info, identity.build_id.as_bytes());
    if gate == ContentKeyGate::StrongGate {
        append_component(&mut info, &STRONG_GATE_LABEL.decode());
    }

    let root: [u8; ROOT_SECRET_LEN] =
        hkdf_sha256(Some(&context_hash(identity)), &input_key_material, &info).map_err(|()| {
            DataProtectionError::KeyDerivation(deobfuscate_seeded_str(
                HKDF_LENGTH_ERROR_OBFUSCATED,
                HKDF_LENGTH_ERROR_SEED,
            ))
        })?;
    Ok(Zeroizing::new(root))
}

/// Unwrap a white-box-wrapped content key (round 11 Fase A, tarea 2):
/// the counterpart of [`KeySchedule::wrapped_content_key_for`].
/// The unwrapped key is returned in a `Zeroizing` buffer: the caller
/// must use it for exactly one AEAD open and drop it immediately
/// after — never cache it, never log it, never hand it to Java, and
/// never keep it alive past the unit it opens. There is no master key
/// unwrapped for the whole process lifetime: one unwrap per unit,
/// zeroed right after that unit's open.
///
/// H2: the unwrap writes straight into the returned buffer
/// ([`WhiteBoxTables::unwrap_content_key_into`]) — there is no
/// by-value copy of the unwrapped key anywhere on this path.
#[must_use]
pub fn unwrap_wrapped_content_key(
    wrapped: &[u8; 32],
    tables: &WhiteBoxTables,
) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0_u8; 32]);
    tables.unwrap_content_key_into(wrapped, &mut key);
    key
}

fn context_hash(identity: &BuildIdentity) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(deobfuscate_seeded(
        CONTEXT_LABEL_OBFUSCATED,
        CONTEXT_LABEL_SEED,
    ));
    hasher.update([0]);
    hasher.update(identity.application_id.as_bytes());
    hasher.update([0]);
    hasher.update(identity.build_id.as_bytes());
    hasher.finalize().into()
}

fn append_component(output: &mut Vec<u8>, component: &[u8]) {
    output.extend_from_slice(&(component.len() as u64).to_le_bytes());
    output.extend_from_slice(component);
}

#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[must_use]
pub fn hex_lower(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(data.len() * 2);
    for byte in data {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    fn hex_decode(hex: &str) -> Vec<u8> {
        let hex = hex.as_bytes();
        assert_eq!(hex.len() % 2, 0, "hex input must have even length");
        let nibble = |b: u8| -> u8 {
            match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => panic!("invalid hex digit"),
            }
        };
        (0..hex.len())
            .step_by(2)
            .map(|i| (nibble(hex[i]) << 4) | nibble(hex[i + 1]))
            .collect()
    }

    fn test_identity() -> BuildIdentity {
        BuildIdentity::new("com.example.app", "build-1").expect("identity")
    }

    /// RFC 5869 test case 1 (HKDF-SHA256): IKM = 0x0b * 22,
    /// salt = 00..0c, info = f0..f9, L = 42.
    #[test]
    fn hkdf_rfc5869_case_1() {
        let ikm = vec![0x0b_u8; 22];
        let salt = hex_decode("000102030405060708090a0b0c");
        let info = hex_decode("f0f1f2f3f4f5f6f7f8f9");
        let expected_prk =
            hex_decode("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        let expected_okm = hex_decode(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        );
        let (prk, okm) = hkdf_extract_expand(&salt, &ikm, &info, 42);
        assert_eq!(prk, expected_prk);
        assert_eq!(okm, expected_okm);
    }

    /// RFC 5869 test case 2 (HKDF-SHA256): 80-byte IKM/salt/info, L = 82.
    #[test]
    fn hkdf_rfc5869_case_2() {
        let ikm: Vec<u8> = (0x00_u8..=0x4f).collect();
        let salt: Vec<u8> = (0x60_u8..=0xaf).collect();
        let info: Vec<u8> = (0xb0_u8..=0xff).collect();
        let expected_prk =
            hex_decode("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244");
        let expected_okm = hex_decode(
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
        );
        let (prk, okm) = hkdf_extract_expand(&salt, &ikm, &info, 82);
        assert_eq!(prk, expected_prk);
        assert_eq!(okm, expected_okm);
    }

    /// RFC 5869 test case 3 (HKDF-SHA256): empty salt and info, L = 42.
    #[test]
    fn hkdf_rfc5869_case_3() {
        let ikm = vec![0x0b_u8; 22];
        let expected_prk =
            hex_decode("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04");
        let expected_okm = hex_decode(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        );
        let (prk, okm) = hkdf_extract_expand(&[], &ikm, &[], 42);
        assert_eq!(prk, expected_prk);
        assert_eq!(okm, expected_okm);
    }

    /// Extract + expand through the crate's own HKDF-SHA256
    /// (`crate::hkdf`, Fase A H5 — the vendored `hkdf` crate is no
    /// longer on the derivation path), returning (PRK, OKM). An empty
    /// salt means "no salt" (`None`), matching RFC 5869 case 3. The
    /// RFC vectors in the tests above therefore validate this
    /// crate's implementation, not the vendored one.
    fn hkdf_extract_expand(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> (Vec<u8>, Vec<u8>) {
        use crate::hkdf::{hkdf_expand_into, hkdf_extract};
        let salt = if salt.is_empty() { None } else { Some(salt) };
        let prk = hkdf_extract(salt, ikm);
        let mut okm = vec![0_u8; len];
        hkdf_expand_into(&*prk, info, &mut okm).expect("expand");
        (prk.as_slice().to_vec(), okm)
    }

    #[test]
    fn content_root_is_deterministic_and_bound_to_all_three_inputs() {
        let identity = test_identity();
        let cert = [0x11_u8; 32];
        let constants = b"per-build constants, build 1";
        let root = derive_content_root(&cert, constants, &identity).expect("root");
        let again = derive_content_root(&cert, constants, &identity).expect("root again");
        assert_eq!(root.as_ref(), again.as_ref());

        // A different signing certificate yields a different root:
        // a re-signed APK cannot derive the original content keys.
        let mut other_cert = cert;
        other_cert[0] ^= 0x01;
        let changed_cert = derive_content_root(&other_cert, constants, &identity).expect("root");
        assert_ne!(root.as_ref(), changed_cert.as_ref());

        // Different per-build constants yield a different root.
        let changed_constants =
            derive_content_root(&cert, b"per-build constants, build 2", &identity).expect("root");
        assert_ne!(root.as_ref(), changed_constants.as_ref());

        // A different build identity yields a different root.
        let other_identity = BuildIdentity::new("com.example.app", "build-2").expect("identity");
        let changed_identity =
            derive_content_root(&cert, constants, &other_identity).expect("root");
        assert_ne!(root.as_ref(), changed_identity.as_ref());
        let other_app = BuildIdentity::new("com.example.other", "build-1").expect("identity");
        let changed_app = derive_content_root(&cert, constants, &other_app).expect("root");
        assert_ne!(root.as_ref(), changed_app.as_ref());
    }

    #[test]
    fn content_root_pinned_for_known_inputs() {
        // H3 regression pin: zeroizing the input key material must
        // not change the derivation. The root below was recorded
        // from the pre-change code (2026-12-10, before H1–H3) for
        // these fixed inputs; if the derivation changes by even
        // one byte, this fails — and every sealed `.dat` v2 would
        // stop opening.
        let identity = test_identity();
        let cert = [0x11_u8; 32];
        let constants = b"per-build constants, build 1";
        let root = derive_content_root(&cert, constants, &identity).expect("root");
        assert_eq!(
            hex_lower(root.as_ref()),
            "880dc0e86508506b5079f89b1fd4787a223cdf35a57ed75c93f55da33b03528d"
        );
        let gated =
            derive_content_root_gated(&cert, constants, &identity, ContentKeyGate::StrongGate)
                .expect("gated root");
        assert_ne!(gated.as_ref(), root.as_ref());
    }

    #[test]
    fn content_root_rejects_empty_build_constants() {
        let identity = test_identity();
        let cert = [0x11_u8; 32];
        assert!(derive_content_root(&cert, b"", &identity).is_err());
    }

    #[test]
    fn strong_gate_derives_a_different_deterministic_root_and_ungated_is_legacy() {
        let identity = test_identity();
        let cert = [0x11_u8; 32];
        let constants = b"per-build constants, build 1";
        let legacy = derive_content_root(&cert, constants, &identity).expect("root");
        let ungated =
            derive_content_root_gated(&cert, constants, &identity, ContentKeyGate::Ungated)
                .expect("ungated root");
        assert_eq!(
            legacy.as_ref(),
            ungated.as_ref(),
            "Ungated must derive byte-identically to the legacy function"
        );
        let gated =
            derive_content_root_gated(&cert, constants, &identity, ContentKeyGate::StrongGate)
                .expect("gated root");
        assert_ne!(
            legacy.as_ref(),
            gated.as_ref(),
            "a gate-on build must seal under a different root than the same gate-off build"
        );
        let gated_again =
            derive_content_root_gated(&cert, constants, &identity, ContentKeyGate::StrongGate)
                .expect("gated root again");
        assert_eq!(
            gated.as_ref(),
            gated_again.as_ref(),
            "gated derivation is deterministic"
        );
        assert!(
            derive_content_root_gated(&cert, b"", &identity, ContentKeyGate::StrongGate).is_err(),
            "the gate does not rescue empty build constants"
        );
    }

    #[test]
    fn content_root_feeds_key_schedule() {
        let identity = test_identity();
        let cert = [0x22_u8; 32];
        let root = derive_content_root(&cert, b"constants", &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
        let key = schedule
            .content_key_for(KeyDomain::DexUnit, "classes.dat")
            .expect("content key");
        assert_eq!(key.len(), CONTENT_KEY_LEN);
        assert!(key.iter().any(|b| *b != 0));
    }

    #[test]
    fn content_keys_are_separated_by_domain_and_unit() {
        let schedule = KeySchedule::new(&[0x5a_u8; 32], test_identity()).expect("schedule");
        let classes = schedule
            .content_key_for(KeyDomain::DexUnit, "classes.dat")
            .expect("classes key");
        let classes2 = schedule
            .content_key_for(KeyDomain::DexUnit, "classes2.dat")
            .expect("classes2 key");
        // Same domain, different unit: different keys.
        assert_ne!(classes.as_ref(), classes2.as_ref());
        // Same unit id, different domain (DEX unit vs runtime image):
        // different keys.
        let image = schedule
            .content_key_for(KeyDomain::RuntimeImage, "classes.dat")
            .expect("image key");
        assert_ne!(classes.as_ref(), image.as_ref());
        // Deterministic: same domain and id derive the same key.
        let again = schedule
            .content_key_for(KeyDomain::DexUnit, "classes.dat")
            .expect("classes key again");
        assert_eq!(classes.as_ref(), again.as_ref());
        // Consistent with the two-step derivation underneath.
        let item_id = schedule
            .opaque_item_id(KeyDomain::DexUnit, "classes.dat")
            .expect("item id");
        let direct = schedule
            .content_key(KeyDomain::DexUnit, &item_id)
            .expect("direct key");
        assert_eq!(classes.as_ref(), direct.as_ref());
    }

    #[test]
    fn content_key_for_rejects_bad_logical_ids() {
        let schedule = KeySchedule::new(&[0x5a_u8; 32], test_identity()).expect("schedule");
        assert!(schedule.content_key_for(KeyDomain::DexUnit, "").is_err());
        assert!(schedule
            .content_key_for(KeyDomain::DexUnit, "classes\0.dat")
            .is_err());
    }

    #[test]
    fn nonces_are_deterministic_and_bound_to_unit_and_plaintext() {
        let schedule = KeySchedule::new(&[0x5a_u8; 32], test_identity()).expect("schedule");
        let digest_a = sha256(b"dex unit bytes, version A");
        let digest_b = sha256(b"dex unit bytes, version B");
        let nonce_a = schedule
            .nonce_for(KeyDomain::DexUnit, "classes.dat", &digest_a)
            .expect("nonce");
        let nonce_a_again = schedule
            .nonce_for(KeyDomain::DexUnit, "classes.dat", &digest_a)
            .expect("nonce again");
        assert_eq!(nonce_a, nonce_a_again);
        assert_eq!(nonce_a.len(), NONCE_LEN);
        // Same unit, different plaintext: different nonce.
        let nonce_b = schedule
            .nonce_for(KeyDomain::DexUnit, "classes.dat", &digest_b)
            .expect("nonce b");
        assert_ne!(nonce_a, nonce_b);
        // Same plaintext, different unit: different nonce.
        let nonce_other = schedule
            .nonce_for(KeyDomain::DexUnit, "classes2.dat", &digest_a)
            .expect("nonce other");
        assert_ne!(nonce_a, nonce_other);
        // Same unit and plaintext, different domain: different nonce.
        let nonce_image = schedule
            .nonce_for(KeyDomain::RuntimeImage, "classes.dat", &digest_a)
            .expect("nonce image");
        assert_ne!(nonce_a, nonce_image);
    }

    #[test]
    fn white_box_tables_are_bound_to_root_identity_and_constants() {
        use crate::whitebox::WhiteBoxTables;

        let identity = test_identity();
        let cert = [0x11_u8; 32];
        let constants = b"per-build constants, build 1";
        let root = derive_content_root(&cert, constants, &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity.clone()).expect("schedule");
        let start = std::time::Instant::now();
        let tables = schedule
            .white_box_tables(constants)
            .expect("white-box tables");
        let generation_elapsed = start.elapsed();
        assert_eq!(tables.table_size_bytes(), 221_184);
        eprintln!(
            "whitebox key.rs: table generation={generation_elapsed:?} for one schedule (host build)"
        );
        // Same ingredients reproduce identical tables.
        let again = schedule.white_box_tables(constants).expect("tables again");
        assert_eq!(tables.table_size_bytes(), again.table_size_bytes());
        assert_eq!(tables.tables_digest(), again.tables_digest());
        // A different root (another certificate) gives different tables.
        let other_root =
            derive_content_root(&[0x12_u8; 32], constants, &identity).expect("other root");
        let other_schedule =
            KeySchedule::new(other_root.as_ref(), identity.clone()).expect("other schedule");
        let other_tables = other_schedule
            .white_box_tables(constants)
            .expect("other tables");
        assert_ne!(tables.tables_digest(), other_tables.tables_digest());
        // Different build constants give different tables.
        let other_constants = schedule
            .white_box_tables(b"per-build constants, build 2")
            .expect("other constants tables");
        assert_ne!(tables.tables_digest(), other_constants.tables_digest());
        // A different build identity gives different tables.
        let other_identity = BuildIdentity::new("com.example.app", "build-2").expect("identity");
        let other_root = derive_content_root(&cert, constants, &other_identity).expect("root");
        let other_schedule =
            KeySchedule::new(other_root.as_ref(), other_identity).expect("schedule");
        let other_tables = other_schedule.white_box_tables(constants).expect("tables");
        assert_ne!(tables.tables_digest(), other_tables.tables_digest());
        // The tables are the white-box of the derived wrapping key,
        // not of the content key: the cipher differs from a direct
        // AES under the content key.
        let content_key = schedule
            .content_key_for(KeyDomain::DexUnit, "classes.dat")
            .expect("content key");
        let direct = WhiteBoxTables::generate(&content_key, b"direct");
        let plaintext = [0xabu8; 16];
        assert_ne!(
            tables.encrypt_block(&plaintext),
            direct.encrypt_block(&plaintext)
        );
    }

    #[test]
    fn wrapped_content_key_round_trips_and_hides_the_key() {
        let identity = test_identity();
        let cert = [0x11_u8; 32];
        let constants = b"per-build constants, build 1";
        let root = derive_content_root(&cert, constants, &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
        let tables = schedule
            .white_box_tables(constants)
            .expect("white-box tables");
        let key = schedule
            .content_key_for(KeyDomain::DexUnit, "classes.dat")
            .expect("content key");
        let wrapped = schedule
            .wrapped_content_key_for(KeyDomain::DexUnit, "classes.dat", &tables)
            .expect("wrapped key");
        // The wrapped bytes are not the key, in either order.
        assert_ne!(wrapped, *key);
        let reversed: Vec<u8> = key.iter().rev().copied().collect();
        assert_ne!(wrapped.as_slice(), reversed.as_slice());
        // Unwrap returns exactly the derived key, in a Zeroizing buffer.
        let unwrapped = unwrap_wrapped_content_key(&wrapped, &tables);
        assert_eq!(unwrapped.as_ref(), key.as_ref());
        // Golden vector: the wrapped bytes for these fixed inputs are
        // deterministic (HKDF derivation + deterministic table
        // generation), so this pins the whole wrap path against any
        // silent change in derivation, diversification or tables.
        assert_eq!(
            hex_lower(&wrapped),
            "5a0496ec056f5e9ee0f33e44f7efa0e6c7b1bad9d083ec5f249db6de19f2518d"
        );
        // Tables from another build unwrap to a different key: the
        // wrapped bytes open only under this build's tables.
        let other_identity = BuildIdentity::new("com.example.app", "build-2").expect("identity");
        let other_root = derive_content_root(&cert, constants, &other_identity).expect("root");
        let other_schedule =
            KeySchedule::new(other_root.as_ref(), other_identity).expect("schedule");
        let other_tables = other_schedule
            .white_box_tables(constants)
            .expect("other tables");
        let wrong = unwrap_wrapped_content_key(&wrapped, &other_tables);
        assert_ne!(wrong.as_ref(), key.as_ref());
        // A tampered wrapped key unwraps to a wrong key (never the
        // right one, never an error that names the key).
        let mut tampered = wrapped;
        tampered[0] ^= 0xff;
        let tampered_key = unwrap_wrapped_content_key(&tampered, &tables);
        assert_ne!(tampered_key.as_ref(), key.as_ref());
    }

    #[test]
    fn obfuscated_labels_derive_identical_keys() {
        // Round 11 Fase C tarea 3, re-keyed Fase A H5: the HKDF labels
        // live seeded-obfuscated in the binary and decode only at
        // runtime. The decoded bytes must be byte-identical to the
        // literals, and every derived value must match the golden
        // vectors below — computed from the literal labels with an
        // independent Python HKDF-SHA256 implementation, so this test
        // fails if the obfuscation ever changes a derived key.
        assert_eq!(
            deobfuscate_seeded(CONTEXT_LABEL_OBFUSCATED, CONTEXT_LABEL_SEED),
            b"NexoraShield:C:context:v1"
        );
        assert_eq!(
            deobfuscate_seeded(DERIVE_LABEL_OBFUSCATED, DERIVE_LABEL_SEED),
            b"NexoraShield:C:derive:v1"
        );
        assert_eq!(
            deobfuscate_seeded(CONTENT_ROOT_LABEL_OBFUSCATED, CONTENT_ROOT_LABEL_SEED),
            b"NexoraShield:C:content-root:v1"
        );
        assert_eq!(
            deobfuscate_seeded(WHITEBOX_KEY_PURPOSE_OBFUSCATED, WHITEBOX_KEY_PURPOSE_SEED),
            b"whitebox-key"
        );
        assert_eq!(
            deobfuscate_seeded(CONTENT_KEY_PURPOSE_OBFUSCATED, CONTENT_KEY_PURPOSE_SEED),
            b"content-key"
        );
        assert_eq!(
            deobfuscate_seeded(ITEM_ID_PURPOSE_OBFUSCATED, ITEM_ID_PURPOSE_SEED),
            b"item-id"
        );
        assert_eq!(
            deobfuscate_seeded_str(HKDF_LENGTH_ERROR_OBFUSCATED, HKDF_LENGTH_ERROR_SEED),
            "HKDF output length was rejected"
        );
        // The stored form must not contain the literal (or any
        // `nexora`/`shield` token) in clear.
        for stored in [
            CONTEXT_LABEL_OBFUSCATED,
            DERIVE_LABEL_OBFUSCATED,
            CONTENT_ROOT_LABEL_OBFUSCATED,
            WHITEBOX_KEY_PURPOSE_OBFUSCATED,
            CONTENT_KEY_PURPOSE_OBFUSCATED,
            ITEM_ID_PURPOSE_OBFUSCATED,
            HKDF_LENGTH_ERROR_OBFUSCATED,
        ] {
            for needle in [b"nexora".as_slice(), b"Nexora", b"shield", b"Shield"] {
                assert!(
                    !stored.windows(needle.len()).any(|w| w == needle),
                    "stored label leaks {needle:?}"
                );
            }
        }

        let identity = test_identity();
        let schedule = KeySchedule::new(&[0x5a_u8; 32], identity.clone()).expect("schedule");
        assert_eq!(
            hex_lower(schedule.context_hash()),
            "7634b20e8c56a234ea24f1cb32949a5dce08b5ece9b2132b681ba4155d111ceb"
        );
        let cert = [0x11_u8; 32];
        let root =
            derive_content_root(&cert, b"per-build constants, build 1", &identity).expect("root");
        assert_eq!(
            hex_lower(root.as_ref()),
            "880dc0e86508506b5079f89b1fd4787a223cdf35a57ed75c93f55da33b03528d"
        );
        let root_schedule = KeySchedule::new(root.as_ref(), identity).expect("root schedule");
        assert_eq!(
            hex_lower(
                &root_schedule
                    .opaque_item_id(KeyDomain::DexUnit, "classes.dat")
                    .expect("item id")
            ),
            "84db9032dd3a6b522e75ef1ecedd7f18bdcb5452fe8c03eef9c72d680b17f104"
        );
        assert_eq!(
            hex_lower(
                root_schedule
                    .content_key_for(KeyDomain::DexUnit, "classes.dat")
                    .expect("content key")
                    .as_ref()
            ),
            "b5e1462daeb1c01140f4168eb688503661c69474721c50b07f34e1778c085482"
        );
        let digest_a = sha256(b"dex unit bytes, version A");
        assert_eq!(
            hex_lower(
                &root_schedule
                    .nonce_for(KeyDomain::DexUnit, "classes.dat", &digest_a)
                    .expect("nonce")
            ),
            "bad2ad4f181f74f9a79f3887b3bd532a32e90ecbd30a0a16"
        );
        assert_eq!(
            hex_lower(
                &root_schedule
                    .salt_for(KeyDomain::DexUnit, "classes.dat")
                    .expect("salt")
            ),
            "364917c5021ebe8fb57a7a7dfea7f58d"
        );
    }
}
