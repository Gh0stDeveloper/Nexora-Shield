//! Detached, signed APK graph: never hash the envelope into itself.
//!
//! Two envelope forms exist:
//!
//! * legacy — signed plaintext JSON (`SignedApkGuard::sign` /
//!   `verify`). Anyone listing the APK could read the manifest:
//!   package, build id, applied modules, every guarded entry name
//!   and digest. Kept only so already-shipped builds keep opening.
//! * encrypted — sign-then-encrypt (`sign_encrypted` /
//!   `verify_encrypted`): the exact legacy signed bytes sealed with
//!   XChaCha20-Poly1305 (`nexora_shield_crypto::seal_envelope`,
//!   `KeyDomain::Guard`) under a schedule whose root is locally
//!   derived or server-delivered. The stored file is version byte +
//!   nonce + ciphertext: no JSON, no names, no module list. The
//!   Ed25519 signature is still verified after decryption, so
//!   leaking the encryption root alone never lets anyone forge a
//!   guard, and tampering fails at the AEAD tag before any parsing.
//!
//! Which form a runtime accepts is an explicit policy
//! (`GuardEnvelopePolicy`), never a silent fallback: a build that
//! opted into encryption must reject a plaintext guard even if its
//! signature is valid (downgrade), and an encrypted guard presented
//! without a schedule fails closed instead of being treated as
//! legacy. Maximum/new builds should use `EncryptedOnly`; that
//! wiring lives in the core/native callers, not here.
use crate::{hash::Sha256Digest, IntegrityError, IntegrityManifest, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use nexora_shield_crypto::{
    deobfuscate_seeded, deobfuscate_seeded_str, opaque_asset_path, open_envelope, seal_envelope,
    BuildIdentity, KeyDomain, KeySchedule, OpaqueAssetKind, SEALED_ENVELOPE_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// Path of the signed guard entry inside a protected APK,
/// seeded-keystream-obfuscated (round 11 Fase C tarea 3, re-keyed
/// Fase A H5): the literal `assets/nexora-shield/guard.v1` must not
/// be recoverable with `strings` from the runtime `.so`.
/// Decoded only at runtime, at the point of use.
const APK_GUARD_PATH_OBFUSCATED: &[u8] = &[
    0xe3, 0x8d, 0x5f, 0x78, 0x81, 0x41, 0xc6, 0x71, 0x58, 0x78, 0x00, 0x58, 0xce, 0x85, 0xad, 0x0c,
    0x59, 0xaf, 0x5e, 0xec, 0x65, 0xe0, 0x4c, 0xcd, 0xf1, 0xcc, 0xbc, 0x20, 0xf1,
];
const APK_GUARD_PATH_SEED: u64 = 0x5eed_0000_0000_000c;
pub const MAX_APK_GUARD_BYTES: usize = 4 * 1024 * 1024;

/// Total decoded bytes the APK guard covers (every guarded entry of
/// the final APK: DEX units, artifacts, the injected runtime
/// library per shipped ABI, native containers, assets — never the
/// guard entry itself, legacy signature entries, or entries the
/// staging deletes).
///
/// This is a work bound, not a memory bound. Both sides stream:
/// the builder hashes one entry at a time and drops its bytes
/// before the next (`android_guard`), and the runtime verifier
/// pulls one entry at a time through
/// `IntegrityVerifier::verify_with` and drops it after its check.
/// Peak guard memory on either side is therefore the largest
/// single entry plus the digest manifest — independent of this
/// total. (Builder source entries are separately capped at
/// 64 MiB decoded; staging additions such as a native container
/// are already resident and borrowed, and the runtime reads one
/// entry at a time under this same total.)
/// The former 256 MiB cap dated from when both sides held every
/// payload in RAM at once; it rejected legitimate large APKs
/// (a 290 MiB multi-ABI VPN) whose per-entry sizes were all
/// ordinary. 1 GiB decoded still bounds hashing work and
/// zip-bomb expansion at protect and at startup, while covering
/// large legitimate apps. It does NOT bound other stages:
/// staging still holds its additions/replacements resident, and
/// a single source entry over 64 MiB decoded still refuses at
/// build time.
pub const MAX_GUARD_DECODED_BYTES: u64 = 1024 * 1024 * 1024;

/// The signed guard entry path, decoded at runtime. This replaces the
/// former `APK_GUARD_PATH: &str` constant (task 3): a `&str` constant
/// would keep the literal in the `.so` `.rodata`, and the guard path
/// is also used by host-side code, so every use site decodes the same
/// bytes instead of sharing one literal.
#[must_use]
pub fn apk_guard_path() -> String {
    deobfuscate_seeded_str(APK_GUARD_PATH_OBFUSCATED, APK_GUARD_PATH_SEED)
}

/// The opaque per-build guard entry path (`assets/<32 hex chars>`):
/// reveals neither that the file is a guard nor which protector
/// wrote it, and changes every build. Builder and runtime derive it
/// independently from local build material (see
/// `nexora_shield_crypto::derive_asset_name_key` — deliberately not
/// from a server-delivered root, so the guard can be located, and
/// fail closed, before any server contact). New builds ship the
/// guard here; [`apk_guard_path`] remains only to open legacy
/// builds.
#[must_use]
pub fn apk_guard_path_opaque(name_key: &Zeroizing<[u8; 32]>, identity: &BuildIdentity) -> String {
    opaque_asset_path(name_key, identity, OpaqueAssetKind::Guard)
}

/// Domain separator of the guard message (`DOMAIN` below),
/// seeded-keystream-obfuscated (task 3, re-keyed Fase A H5). The
/// decoded bytes keep the trailing NUL byte the original literal
/// carried.
const DOMAIN_OBFUSCATED: &[u8] = &[
    0xfa, 0xd3, 0xa6, 0x50, 0x63, 0xfd, 0x91, 0x3f, 0xba, 0x04, 0xba, 0x66, 0x67, 0xf6, 0xe8, 0x04,
    0xfc, 0x57, 0x2c, 0x31, 0x3b, 0x1e, 0x82, 0x36, 0xa2, 0x69, 0xf5, 0xa6, 0x3e,
];
const DOMAIN_SEED: u64 = 0x5eed_0000_0000_000b;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApkGuardPayload {
    pub schema: u32,
    pub manifest: IntegrityManifest,
    /// Opaque signed runtime policy, validated by the consuming policy engine.
    pub runtime_policy: Vec<u8>,
}

impl ApkGuardPayload {
    /// Validate against the legacy guard path. Opaque-name builds
    /// use [`Self::validate_with_guard_path`] with the derived path.
    pub fn validate(&self) -> Result<()> {
        self.validate_with_guard_path(&apk_guard_path())
    }

    /// Validate, treating `guard_path` as this build's guard entry:
    /// the guard must never guard itself, under either its opaque
    /// name or the legacy revealing name (a manifest listing the
    /// legacy path in an opaque build is a downgrade artifact and
    /// fails closed).
    pub fn validate_with_guard_path(&self, guard_path: &str) -> Result<()> {
        if self.schema != 1
            || self.runtime_policy.is_empty()
            || self.runtime_policy.len() > 16 * 1024
        {
            return Err(invalid());
        }
        if self.manifest.graph.nodes.len() > 8192
            || self.manifest.artifacts.len() > 4096
            || self.manifest.dex_files.len() > 64
        {
            return Err(invalid());
        }
        self.manifest.validate()?;
        let names = self.inventory();
        let legacy_guard_path = apk_guard_path();
        if names.len() != self.manifest.dex_files.len() + self.manifest.artifacts.len()
            || names.contains(guard_path)
            || names.contains(legacy_guard_path.as_str())
            || self.manifest.dex_files.is_empty()
            || self.manifest.certificate.allowed_current.len() != 1
            || !self.manifest.certificate.allowed_lineage.is_empty()
            || self.manifest.certificate.policy != crate::CertificatePolicy::ExactCurrent
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn inventory(&self) -> BTreeSet<&str> {
        self.manifest
            .dex_files
            .iter()
            .map(|dex| dex.name.as_str())
            .chain(
                self.manifest
                    .artifacts
                    .iter()
                    .map(|artifact| artifact.path.as_str()),
            )
            .collect()
    }
}

/// The key is provisioned independently; it must never be derived from client key shares.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedApkGuard {
    payload: Vec<u8>,
    signature: Vec<u8>,
}

impl std::fmt::Debug for SignedApkGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedApkGuard")
            .field("payload_bytes", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// Which guard envelope forms a runtime accepts. Explicit at every
/// call site so accepting plaintext is a decision, never a default
/// that survives unnoticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardEnvelopePolicy {
    /// Only the AEAD-encrypted envelope. A signed plaintext guard —
    /// even a validly signed one — is rejected (no downgrade). This
    /// is the policy new/Maximum builds must wire.
    EncryptedOnly,
    /// Encrypted, plus legacy signed plaintext for already-shipped
    /// builds. Migration only.
    AllowLegacyPlaintext,
}

/// Internal logical id of the guard envelope. Neutral on purpose:
/// it feeds key derivation only and is never stored, but the
/// shipped library should not spell out what it opens.
const GUARD_LOGICAL_ID: &str = "unit-9";

impl SignedApkGuard {
    /// Legacy signed-plaintext envelope. New builds use
    /// [`Self::sign_encrypted`]; this remains to reproduce/open
    /// already-shipped guards.
    pub fn sign(payload: &ApkGuardPayload, key: &SigningKey) -> Result<Vec<u8>> {
        Self::sign_with_guard_path(payload, key, &apk_guard_path())
    }

    fn sign_with_guard_path(
        payload: &ApkGuardPayload,
        key: &SigningKey,
        guard_path: &str,
    ) -> Result<Vec<u8>> {
        payload.validate_with_guard_path(guard_path)?;
        let payload = serde_json::to_vec(payload)?;
        let envelope = Self {
            signature: key.sign(&message(&payload)?).to_bytes().to_vec(),
            payload,
        };
        let encoded = serde_json::to_vec(&envelope)?;
        if encoded.len() > MAX_APK_GUARD_BYTES {
            return Err(invalid());
        }
        Ok(encoded)
    }

    /// Sign-then-encrypt: the signed envelope sealed with real AEAD
    /// under `schedule` (root locally derived or server-delivered).
    /// `guard_path` is this build's guard entry name — the opaque
    /// derived path for new builds — and is validated against the
    /// manifest inventory exactly as in the legacy form.
    pub fn sign_encrypted(
        payload: &ApkGuardPayload,
        key: &SigningKey,
        schedule: &KeySchedule,
        guard_path: &str,
    ) -> Result<Vec<u8>> {
        let signed = Self::sign_with_guard_path(payload, key, guard_path)?;
        let sealed = seal_envelope(schedule, KeyDomain::Guard, GUARD_LOGICAL_ID, &signed)
            .map_err(|_| invalid())?;
        if sealed.len() > MAX_APK_GUARD_BYTES {
            return Err(invalid());
        }
        Ok(sealed)
    }

    /// Legacy signed-plaintext verification.
    pub fn verify(bytes: &[u8], pinned_key: &[u8; 32]) -> Result<ApkGuardPayload> {
        Self::verify_with_guard_path(bytes, pinned_key, &apk_guard_path())
    }

    fn verify_with_guard_path(
        bytes: &[u8],
        pinned_key: &[u8; 32],
        guard_path: &str,
    ) -> Result<ApkGuardPayload> {
        if bytes.len() > MAX_APK_GUARD_BYTES {
            return Err(invalid());
        }
        let envelope: Self = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        let public = VerifyingKey::from_bytes(pinned_key).map_err(|_| invalid())?;
        let signature = Signature::from_slice(&envelope.signature).map_err(|_| invalid())?;
        public
            .verify_strict(&message(&envelope.payload)?, &signature)
            .map_err(|_| invalid())?;
        let payload: ApkGuardPayload =
            serde_json::from_slice(&envelope.payload).map_err(|_| invalid())?;
        payload.validate_with_guard_path(guard_path)?;
        Ok(payload)
    }

    /// Open an encrypted guard: AEAD-open first (any tamper, wrong
    /// root or wrong build identity fails before parsing), then the
    /// full legacy signature + payload validation on the recovered
    /// signed bytes.
    pub fn verify_encrypted(
        bytes: &[u8],
        pinned_key: &[u8; 32],
        schedule: &KeySchedule,
        guard_path: &str,
    ) -> Result<ApkGuardPayload> {
        if bytes.len() > MAX_APK_GUARD_BYTES || !is_encrypted_guard(bytes) {
            return Err(invalid());
        }
        let signed = Zeroizing::new(
            open_envelope(schedule, KeyDomain::Guard, GUARD_LOGICAL_ID, bytes)
                .map_err(|_| invalid())?,
        );
        Self::verify_with_guard_path(&signed, pinned_key, guard_path)
    }

    /// Verify under an explicit [`GuardEnvelopePolicy`]. Encrypted
    /// bytes without a `schedule` fail closed; plaintext bytes under
    /// `EncryptedOnly` fail closed even when validly signed. There
    /// is no path where a failed encrypted open retries as
    /// plaintext.
    pub fn verify_with_policy(
        bytes: &[u8],
        pinned_key: &[u8; 32],
        schedule: Option<&KeySchedule>,
        guard_path: &str,
        policy: GuardEnvelopePolicy,
    ) -> Result<ApkGuardPayload> {
        if is_encrypted_guard(bytes) {
            let schedule = schedule.ok_or_else(invalid)?;
            return Self::verify_encrypted(bytes, pinned_key, schedule, guard_path);
        }
        match policy {
            GuardEnvelopePolicy::EncryptedOnly => Err(invalid()),
            GuardEnvelopePolicy::AllowLegacyPlaintext => {
                Self::verify_with_guard_path(bytes, pinned_key, guard_path)
            }
        }
    }
}

/// Whether `bytes` carry the encrypted-envelope version byte. The
/// legacy form is JSON and starts with `{`; anything else that is
/// not the encrypted version is rejected by whichever verifier the
/// policy routes it to.
#[must_use]
pub fn is_encrypted_guard(bytes: &[u8]) -> bool {
    bytes.first() == Some(&SEALED_ENVELOPE_VERSION)
}

fn message(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_APK_GUARD_BYTES {
        return Err(invalid());
    }
    let mut message = deobfuscate_seeded(DOMAIN_OBFUSCATED, DOMAIN_SEED);
    message.extend_from_slice(payload);
    Ok(message)
}

/// SHA-256 of a signing certificate's DER bytes.
///
/// # This hash is NOT a key
///
/// A certificate hash is a *public fingerprint*: the certificate itself
/// ships in every APK signature block (`META-INF/*.RSA`), so its hash is
/// computable by anyone holding the APK. It carries no secrecy and must
/// never be treated as key material. Its role here is *binding*: the
/// expected hash is recorded at build time (from the signing certificate
/// the release was actually signed with), and at runtime the guard
/// compares the APK's real signer certificate against it. A mismatch means
/// the APK was re-signed / tampered with, and the guard fails closed.
/// Rotating the signing certificate is a rebuild with a new expected hash.
#[must_use]
pub fn certificate_sha256(cert_der: &[u8]) -> Sha256Digest {
    Sha256Digest::of(cert_der)
}

/// Build-time binding between an APK and the SHA-256 of its expected
/// signing certificate. No secret material: only the public fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateHashBinding {
    pub expected: Sha256Digest,
}

impl CertificateHashBinding {
    /// Record the expected certificate hash at build time from the real
    /// signing certificate's DER bytes. Empty input is refused.
    /// # Errors
    /// Rejects empty certificate bytes.
    pub fn new(cert_der: &[u8]) -> Result<Self> {
        if cert_der.is_empty() {
            return Err(invalid());
        }
        Ok(Self {
            expected: certificate_sha256(cert_der),
        })
    }

    /// Verify the APK's actual signer certificate (DER bytes) against the
    /// build-time expected hash. Comparison is accumulated-XOR so it does
    /// not short-circuit on the first differing byte.
    /// # Errors
    /// Rejects empty input and any hash mismatch (fail closed).
    pub fn verify(&self, cert_der: &[u8]) -> Result<()> {
        if cert_der.is_empty() {
            return Err(invalid());
        }
        let actual = certificate_sha256(cert_der);
        let mut diff: u8 = 0;
        for (a, b) in actual
            .as_bytes()
            .iter()
            .zip(self.expected.as_bytes().iter())
        {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(invalid());
        }
        Ok(())
    }
}

/// Convenience: verify DER certificate bytes against an expected hex hash.
/// # Errors
/// Rejects malformed hex, empty input, and any mismatch.
pub fn verify_certificate_hash(cert_der: &[u8], expected_hex: &str) -> Result<()> {
    let expected: Sha256Digest = expected_hex.parse().map_err(|_| invalid())?;
    CertificateHashBinding { expected }.verify(cert_der)
}

fn invalid() -> IntegrityError {
    IntegrityError::InvalidManifest("APK guard authentication or contract failed".into())
}

#[cfg(test)]
mod obfuscated_labels_tests {
    use super::*;

    #[test]
    fn obfuscated_guard_strings_decode_to_the_literals() {
        assert_eq!(
            deobfuscate_seeded(DOMAIN_OBFUSCATED, DOMAIN_SEED),
            b"NexoraShield:O1:APK-guard:v1\0"
        );
        assert_eq!(apk_guard_path(), "assets/nexora-shield/guard.v1");
        for stored in [APK_GUARD_PATH_OBFUSCATED, DOMAIN_OBFUSCATED] {
            for needle in [b"nexora".as_slice(), b"Nexora", b"shield", b"Shield"] {
                assert!(
                    !stored.windows(needle.len()).any(|w| w == needle),
                    "stored guard string leaks {needle:?}"
                );
            }
        }
    }
}
