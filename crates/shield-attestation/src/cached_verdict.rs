//! Cached signed server verdict with a TTL (round 11 Fase D, tarea 4).
//!
//! Option (c) of PLAN §6.3: when the user chooses it (the plan
//! default is opt-in, never by default — the image constant 4103,
//! `cachedVerdictEnabled`, gates it), the server's signed STRONG
//! verdict is cached on the device and accepted for at most
//! `max_ttl_seconds` (image constant 4108, default 86_400 = 24 h,
//! the G0 decision) after `issued_at`, so the app can open without
//! a fresh attestation round-trip while the verdict is fresh.
//!
//! The verdict is **signed evidence**, not a flag: the native
//! verifier checks the ECDSA P-256 signature against the server
//! public key pinned by SHA-256 in the image constants (4104–4107),
//! checks the device/app binding (the challenge field must equal
//! the expected challenge the stub computes from
//! `ANDROID_ID || packageName || CACHED_VERDICT_DOMAIN`), and
//! checks the validity window and the TTL cap. An expired, forged,
//! replayed-to-another-device, or over-long verdict is rejected
//! and the caller falls back to (a) deny or (b) local key
//! attestation — never to an unsigned "allow".
//!
//! On success the verifier returns the evidence binding — the
//! SHA-256 of the canonical verdict bytes — which the JNI layer
//! registers in the D2 slot, so the gated derivation and the
//! value-bound re-seal (tarea 4) treat a cached verdict exactly
//! like a fresh local attestation. The binding is a hash of the
//! verdict, not a secret.
//!
//! The server key is P-256 only. The SPKI DER the stub passes in
//! is accepted only when its SHA-256 equals the pinned value, so
//! the key the server sends at verdict-fetch time cannot be
//! swapped without a new protected build (same rule as the D3
//! pinned Google roots). Key rotation = a new image with a new
//! pin in constants 4104–4107.
//!
//! Canonical verdict layout (54 bytes, fixed — no parser, no
//! ambiguity about what was signed):
//! ```text
//!   0..5    magic "NXCV1"
//!   5..37   challenge (32 bytes: SHA-256 of ANDROID_ID ||
//!           packageName || CACHED_VERDICT_DOMAIN)
//!  37..45   issued_at, i64 big-endian, unix seconds
//!  45..53   expires_at, i64 big-endian, unix seconds
//!  53       strong flag: 0x01 = STRONG, anything else rejected
//! ```
//! The server signs exactly these 54 bytes with ECDSA P-256 /
//! SHA-256; the signature is the raw 64-byte `r || s` (IEEE
//! P1363), not a DER SEQUENCE — the form every standard library
//! emits with one flag (Node `crypto.sign(..., { dsaEncoding:
//! 'ieee-p1363' })`, Go `ecdsa.SignASN1` converted, Java
//! `SHA256withECDSAinP1363Format`).

use crate::der::read_single_tlv;
use crate::ec::{ecdsa_verify, P256};
use crate::error::{AttestationError, Result};
use crate::x509::{parse_spki, SpkiAlgorithm};
use sha2::{Digest, Sha256};

/// Default TTL cap for a cached verdict: 24 h (the G0 decision,
/// PLAN §12.1). The image constant 4108 (`cachedVerdictMaxTtl`)
/// overrides it; 0 (or negative) means "use the default".
pub const CACHED_VERDICT_DEFAULT_TTL_SECONDS: i64 = 86_400;

/// The domain string the cached-verdict challenge is bound to.
/// The stub computes the expected challenge as
/// `SHA-256(ANDROID_ID || packageName || CACHED_VERDICT_DOMAIN)`,
/// so a verdict minted for another device or app — or for the
/// local key attestation flow (D3, different domain) — cannot
/// open this one.
pub const CACHED_VERDICT_DOMAIN: &[u8] = b"nexora-shield/cached-verdict/v1";

/// Magic prefix of the canonical verdict bytes the server signs.
const CACHED_VERDICT_MAGIC: &[u8; 5] = b"NXCV1";

/// Length of the canonical verdict bytes.
pub const CACHED_VERDICT_LEN: usize = 54;

/// Curve OID arcs of `secp256r1` / NIST P-256 (1.2.840.10045.3.1.7).
const OID_SECP256R1: &[u32] = &[1, 2, 840, 10_045, 3, 1, 7];

/// A parsed cached verdict: the canonical bytes the server signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedVerdict {
    /// The device/app-bound challenge the verdict was minted for.
    pub challenge: [u8; 32],
    /// Unix seconds the verdict was issued at.
    pub issued_at: i64,
    /// Unix seconds the verdict expires at.
    pub expires_at: i64,
    /// Whether the verdict asserts STRONG (always true after
    /// parsing — anything else is rejected in `parse_cached_verdict`).
    pub strong: bool,
}

/// Build the canonical verdict bytes the server signs.
#[must_use]
pub fn build_canonical_verdict(
    challenge: &[u8; 32],
    issued_at: i64,
    expires_at: i64,
    strong: bool,
) -> [u8; CACHED_VERDICT_LEN] {
    let mut out = [0_u8; CACHED_VERDICT_LEN];
    out[0..5].copy_from_slice(CACHED_VERDICT_MAGIC);
    out[5..37].copy_from_slice(challenge);
    out[37..45].copy_from_slice(&issued_at.to_be_bytes());
    out[45..53].copy_from_slice(&expires_at.to_be_bytes());
    out[53] = u8::from(strong);
    out
}

/// Parse the 54-byte canonical verdict. Rejects the wrong magic,
/// the wrong length, and any verdict that does not assert STRONG.
pub fn parse_cached_verdict(canonical: &[u8]) -> Result<CachedVerdict> {
    if canonical.len() != CACHED_VERDICT_LEN {
        return Err(AttestationError::EvidenceRejected(format!(
            "cached verdict has the wrong length: {} (expected {CACHED_VERDICT_LEN})",
            canonical.len()
        )));
    }
    if &canonical[0..5] != CACHED_VERDICT_MAGIC {
        return Err(AttestationError::EvidenceRejected(
            "cached verdict has the wrong magic".to_string(),
        ));
    }
    let mut challenge = [0_u8; 32];
    challenge.copy_from_slice(&canonical[5..37]);
    let mut issued_bytes = [0_u8; 8];
    issued_bytes.copy_from_slice(&canonical[37..45]);
    let issued_at = i64::from_be_bytes(issued_bytes);
    let mut expires_bytes = [0_u8; 8];
    expires_bytes.copy_from_slice(&canonical[45..53]);
    let expires_at = i64::from_be_bytes(expires_bytes);
    if canonical[53] != 0x01 {
        return Err(AttestationError::EvidenceRejected(
            "cached verdict does not assert STRONG".to_string(),
        ));
    }
    Ok(CachedVerdict {
        challenge,
        issued_at,
        expires_at,
        strong: true,
    })
}

/// Verify a cached server verdict (round 11 Fase D, tarea 4).
///
/// The verifier is constructed with the pinned SHA-256 of the
/// server public key's SPKI DER (image constants 4104–4107).
/// `verify` checks, in order: the SPKI pin, the P-256 key, the
/// canonical layout, the STRONG flag, the device/app binding, the
/// validity window, the TTL cap, and finally the ECDSA signature.
/// On success it returns the evidence binding — the SHA-256 of the
/// canonical verdict bytes — for the D2 slot.
#[derive(Clone, Debug)]
pub struct CachedVerdictVerifier {
    pins: Vec<[u8; 32]>,
}

impl CachedVerdictVerifier {
    /// Build a verifier pinned to one server public key.
    #[must_use]
    pub fn with_pin(pin: [u8; 32]) -> Self {
        Self { pins: vec![pin] }
    }

    /// Build a verifier pinned to several server public keys
    /// (rotation window: the old and the new key both verify until
    /// the old one is removed from the image).
    #[must_use]
    pub fn with_pins(pins: Vec<[u8; 32]>) -> Self {
        Self { pins }
    }

    /// The pinned SHA-256 values this verifier trusts.
    #[must_use]
    pub fn pins(&self) -> &[[u8; 32]] {
        &self.pins
    }

    /// Verify a cached verdict and return its evidence binding.
    ///
    /// * `spki_der` — the server public key (DER SubjectPublicKeyInfo).
    /// * `canonical` — the 54 canonical verdict bytes the server signed.
    /// * `signature` — the raw 64-byte ECDSA `r || s` over the canonical bytes.
    /// * `expected_challenge` — the challenge the stub computed for
    ///   this device and app (`SHA-256(ANDROID_ID || packageName ||
    ///   CACHED_VERDICT_DOMAIN)`).
    /// * `now_unix_seconds` — the current unix time, in seconds.
    /// * `max_ttl_seconds` — the TTL cap from the image constant
    ///   4108; 0 or negative means the 24 h default.
    pub fn verify(
        &self,
        spki_der: &[u8],
        canonical: &[u8],
        signature: &[u8],
        expected_challenge: &[u8; 32],
        now_unix_seconds: i64,
        max_ttl_seconds: i64,
    ) -> Result<[u8; 32]> {
        // 1. The SPKI must hash to a pinned value — otherwise the
        // key the server sent at fetch time is not the key the
        // image trusts.
        let spki_hash: [u8; 32] = Sha256::digest(spki_der).into();
        if !self.pins.contains(&spki_hash) {
            return Err(AttestationError::SignatureKeyMismatch);
        }
        // 2. The pinned key must be P-256. RSA and P-384 are
        // rejected: the cached-verdict contract is P-256 only, so a
        // different key type is a configuration error, not a
        // fallback.
        let spki = parse_spki(read_single_tlv(spki_der).map_err(|_| {
            AttestationError::EvidenceRejected("malformed server public key".to_string())
        })?)
        .map_err(|_| {
            AttestationError::EvidenceRejected("malformed server public key".to_string())
        })?;
        let SpkiAlgorithm::Ec { curve, point } = spki else {
            return Err(AttestationError::SignatureAlgorithmMismatch);
        };
        if curve.as_slice() != OID_SECP256R1 {
            return Err(AttestationError::SignatureAlgorithmMismatch);
        }
        if point.len() != 65 || point[0] != 0x04 {
            return Err(AttestationError::EvidenceRejected(
                "server public key point is not uncompressed P-256".to_string(),
            ));
        }
        let (pub_x, pub_y) = (&point[1..33], &point[33..65]);
        // 3. Canonical layout + STRONG flag.
        let verdict = parse_cached_verdict(canonical)?;
        // 4. Device/app binding: the verdict must have been minted
        // for this device and app.
        if verdict.challenge != *expected_challenge {
            return Err(AttestationError::EvidenceBindingMismatch);
        }
        // 5. Validity window.
        if now_unix_seconds < verdict.issued_at {
            return Err(AttestationError::ChallengeNotYetValid);
        }
        if now_unix_seconds > verdict.expires_at {
            return Err(AttestationError::ChallengeExpired);
        }
        // 6. TTL cap: the verdict must not live longer than the
        // configured cap, even if the server minted a longer window.
        let cap = if max_ttl_seconds > 0 {
            max_ttl_seconds
        } else {
            CACHED_VERDICT_DEFAULT_TTL_SECONDS
        };
        if verdict.expires_at - verdict.issued_at > cap {
            return Err(AttestationError::EvidenceRejected(
                "cached verdict lifetime exceeds the configured TTL cap".to_string(),
            ));
        }
        // 7. ECDSA P-256 / SHA-256 over the canonical bytes.
        if signature.len() != 64 {
            return Err(AttestationError::EvidenceRejected(
                "cached verdict signature has the wrong length".to_string(),
            ));
        }
        let hash: [u8; 32] = Sha256::digest(canonical).into();
        if !ecdsa_verify(
            &P256,
            &hash,
            &signature[0..32],
            &signature[32..64],
            pub_x,
            pub_y,
        ) {
            return Err(AttestationError::EvidenceRejected(
                "cached verdict signature invalid".to_string(),
            ));
        }
        // The evidence binding is the hash of the canonical verdict
        // bytes — the value the D2 slot holds, like the D3 leaf hash.
        Ok(Sha256::digest(canonical).into())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// Fixture key: P-256, generated once with OpenSSL (see
    /// `tests/fixtures/cached_verdict/README.md`); the canonical
    /// verdict and its raw `r || s` signature were minted with the
    /// same key. `NOW` sits inside the fixture window.
    const NOW: i64 = 1_800_000_000;
    const CHALLENGE: [u8; 32] = [0x42; 32];

    fn pin_of(der: &[u8]) -> [u8; 32] {
        Sha256::digest(der).into()
    }

    fn verifier() -> CachedVerdictVerifier {
        CachedVerdictVerifier::with_pin(pin_of(include_bytes!(
            "../tests/fixtures/cached_verdict/server-spki.der"
        )))
    }

    fn fixture_canonical() -> Vec<u8> {
        include_bytes!("../tests/fixtures/cached_verdict/verdict.bin").to_vec()
    }

    fn fixture_signature() -> Vec<u8> {
        include_bytes!("../tests/fixtures/cached_verdict/signature.bin").to_vec()
    }

    fn fixture_spki() -> Vec<u8> {
        include_bytes!("../tests/fixtures/cached_verdict/server-spki.der").to_vec()
    }

    #[test]
    fn canonical_layout_round_trips() {
        let built = build_canonical_verdict(&CHALLENGE, NOW - 60, NOW + 3_600, true);
        assert_eq!(built.len(), CACHED_VERDICT_LEN);
        let parsed = parse_cached_verdict(&built).unwrap();
        assert_eq!(parsed.challenge, CHALLENGE);
        assert_eq!(parsed.issued_at, NOW - 60);
        assert_eq!(parsed.expires_at, NOW + 3_600);
        assert!(parsed.strong);
    }

    #[test]
    fn fixture_verdict_verifies_and_binds_the_canonical_bytes() {
        let canonical = fixture_canonical();
        let binding = verifier()
            .verify(
                &fixture_spki(),
                &canonical,
                &fixture_signature(),
                &CHALLENGE,
                NOW,
                CACHED_VERDICT_DEFAULT_TTL_SECONDS,
            )
            .unwrap();
        let expected: [u8; 32] = Sha256::digest(&canonical).into();
        assert_eq!(binding, expected);
    }

    #[test]
    fn wrong_pin_rejects_the_key() {
        let verifier = CachedVerdictVerifier::with_pin([0x77; 32]);
        let error = verifier
            .verify(
                &fixture_spki(),
                &fixture_canonical(),
                &fixture_signature(),
                &CHALLENGE,
                NOW,
                CACHED_VERDICT_DEFAULT_TTL_SECONDS,
            )
            .unwrap_err();
        assert_eq!(error, AttestationError::SignatureKeyMismatch);
    }

    #[test]
    fn wrong_challenge_rejects_the_verdict() {
        let error = verifier()
            .verify(
                &fixture_spki(),
                &fixture_canonical(),
                &fixture_signature(),
                &[0x99; 32],
                NOW,
                CACHED_VERDICT_DEFAULT_TTL_SECONDS,
            )
            .unwrap_err();
        assert_eq!(error, AttestationError::EvidenceBindingMismatch);
    }

    #[test]
    fn expired_verdict_is_rejected() {
        let error = verifier()
            .verify(
                &fixture_spki(),
                &fixture_canonical(),
                &fixture_signature(),
                &CHALLENGE,
                NOW + 100_000,
                CACHED_VERDICT_DEFAULT_TTL_SECONDS,
            )
            .unwrap_err();
        assert_eq!(error, AttestationError::ChallengeExpired);
    }

    #[test]
    fn not_yet_valid_verdict_is_rejected() {
        let error = verifier()
            .verify(
                &fixture_spki(),
                &fixture_canonical(),
                &fixture_signature(),
                &CHALLENGE,
                NOW - 100_000,
                CACHED_VERDICT_DEFAULT_TTL_SECONDS,
            )
            .unwrap_err();
        assert_eq!(error, AttestationError::ChallengeNotYetValid);
    }

    #[test]
    fn lifetime_over_the_cap_is_rejected() {
        // The fixture lives 3_600 s; a 60 s cap must reject it even
        // though the window itself is valid.
        let error = verifier()
            .verify(
                &fixture_spki(),
                &fixture_canonical(),
                &fixture_signature(),
                &CHALLENGE,
                NOW,
                60,
            )
            .unwrap_err();
        assert_eq!(
            error,
            AttestationError::EvidenceRejected(
                "cached verdict lifetime exceeds the configured TTL cap".to_string()
            )
        );
    }

    #[test]
    fn tampered_canonical_is_rejected() {
        let mut canonical = fixture_canonical();
        canonical[10] ^= 0x01;
        let error = verifier()
            .verify(
                &fixture_spki(),
                &canonical,
                &fixture_signature(),
                &CHALLENGE,
                NOW,
                CACHED_VERDICT_DEFAULT_TTL_SECONDS,
            )
            .unwrap_err();
        // The tampered byte is inside the challenge field, so the
        // binding check fires before the signature check.
        assert_eq!(error, AttestationError::EvidenceBindingMismatch);
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let mut signature = fixture_signature();
        signature[0] ^= 0x01;
        let error = verifier()
            .verify(
                &fixture_spki(),
                &fixture_canonical(),
                &signature,
                &CHALLENGE,
                NOW,
                CACHED_VERDICT_DEFAULT_TTL_SECONDS,
            )
            .unwrap_err();
        assert_eq!(
            error,
            AttestationError::EvidenceRejected("cached verdict signature invalid".to_string())
        );
    }
}
