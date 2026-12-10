//! Local key attestation verification, option (b) (round 11 Fase D, tarea 3).
//!
//! The offline STRONG path: the device generates an attestation
//! key in StrongBox/TEE, and the runtime verifies the key
//! attestation certificate chain **on the device itself** against
//! the Google hardware attestation roots pinned here. The chain is
//! signed by the chip, not by the app — a rooted device can patch
//! an `if`, it cannot invent a chain signed by the chip.
//!
//! # Roots (pins)
//!
//! Google publishes the valid roots at
//! `https://android.googleapis.com/attestation/root`. Since the
//! 2026 rotation there are two: the legacy RSA-4096 root and the
//! ECDSA P-384 root (RKP devices chain to the P-384 root
//! exclusively since 2026-04-10). Both are pinned, by SHA-256 of
//! the root certificate DER. The fingerprints below were computed
//! from the published certificates on 2026-12-10 and are pinned
//! by the `google_pins_match_the_published_roots` test against the
//! committed DER fixtures — if a constant drifts, the test fails.
//! When Google rotates a root, the pin set must be updated from
//! that endpoint; a chain rooted anywhere else is rejected.
//!
//! # What is checked
//!
//! For a chain `leaf .. root` (leaf first, as
//! `KeyStore.getCertificateChain` returns):
//!
//! 1. The root's SHA-256 fingerprint is one of the pins. Test
//!    roots (emulators) are rejected here, by pin mismatch.
//! 2. Each issuer matches the next subject, and every signature
//!    verifies with the issuer's key (ECDSA P-256/SHA-256,
//!    ECDSA P-384/SHA-384, RSA PKCS#1 v1.5 SHA-256/384/512).
//!    The root's own self-signature is not checked — the pin is
//!    the trust anchor.
//! 3. Every certificate is within its validity window at `now_unix`.
//! 4. The leaf carries the key attestation extension (OID
//!    1.3.6.1.4.1.11129.2.1.17) and its `KeyDescription` says:
//!    attestation and keymaster security levels are
//!    `TrustedEnvironment` or `StrongBox` (never `Software`);
//!    the attestation challenge equals the expected session
//!    challenge, byte for byte; the key purpose (Sign or
//!    AttestKey) is hardware-enforced (`teeEnforced`), not merely
//!    software-enforced.
//!
//! # What it does not prove
//!
//! Hardware provenance of the key and the challenge binding —
//! not app integrity, not a fresh verdict, not revocation: the
//! revocation list (`attestation/status`) needs the network and
//! is out of scope for the offline path, and a chain verified
//! on a compromised device is only as trustworthy as the chip
//! that signed it. That is why the evidence feeds the key
//! derivation (plan §6.2 point 1, via the D2 gate) instead of a
//! boolean, and why the positive STRONG path still needs a real
//! phone to verify end to end (see the Fase D notes §6).

use crate::der::{children, enumerated_u32, integer_bytes, integer_u32, octet_string};
use crate::ec::{ecdsa_verify, Curve, P256, P384};
use crate::rsa::{rsa_verify, RsaHash};
use crate::x509::{
    parse_certificate, split_chain, Certificate, SignatureAlgorithm, SpkiAlgorithm, X509Error,
    OID_SECP256R1, OID_SECP384R1,
};
use crate::{AttestationError, Result};
use sha2::{Digest, Sha256, Sha384};

/// SHA-256 of the legacy Google hardware attestation root
/// certificate DER (RSA-4096, serial `f92009e853b6b0450`,
/// 2022-03-20 → 2042-03-15).
pub const GOOGLE_ROOT_RSA_SHA256: [u8; 32] = [
    0xce, 0xdb, 0x1c, 0xb6, 0xdc, 0x89, 0x6a, 0xe5, 0xec, 0x79, 0x73, 0x48, 0xbc, 0xe9, 0x28, 0x67,
    0x53, 0xc2, 0xb3, 0x8e, 0xe7, 0x1c, 0xe0, 0xfb, 0xe3, 0x4a, 0x9a, 0x12, 0x48, 0x80, 0x0d, 0xfc,
];

/// SHA-256 of the current Google hardware attestation root
/// certificate DER (ECDSA P-384, CN `Key Attestation CA1`,
/// 2025-07-17 → 2035-07-15).
pub const GOOGLE_ROOT_P384_SHA256: [u8; 32] = [
    0x6d, 0x9d, 0xb4, 0xce, 0x6c, 0x5c, 0x0b, 0x29, 0x31, 0x66, 0xd0, 0x89, 0x86, 0xe0, 0x57, 0x74,
    0xa8, 0x77, 0x6c, 0xeb, 0x52, 0x5d, 0x9e, 0x43, 0x29, 0x52, 0x0d, 0xe1, 0x2b, 0xa4, 0xbc, 0xc0,
];

/// Both pinned Google roots, in publication order (legacy RSA first).
pub const GOOGLE_ROOT_PINS: [[u8; 32]; 2] = [GOOGLE_ROOT_RSA_SHA256, GOOGLE_ROOT_P384_SHA256];

/// Hardware security level of the attested key, from the
/// `KeyDescription` security-level fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityLevel {
    /// Key lives in the trusted execution environment.
    TrustedEnvironment,
    /// Key lives in the StrongBox secure element.
    StrongBox,
}

/// Verified local key attestation: the binding the caller
/// registers as D2 gate evidence. The leaf fingerprint binds the
/// evidence to the exact chain that was verified — it is data,
/// not a boolean.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalKeyEvidence {
    /// SHA-256 of the leaf certificate DER.
    pub leaf_sha256: [u8; 32],
    /// Hardware level the chip attested.
    pub security_level: SecurityLevel,
}

/// Verifier for Android key attestation chains. The pins are the
/// whole trust anchor: a chain is accepted only when its root
/// fingerprint is one of them.
#[derive(Clone, Debug)]
pub struct LocalKeyAttestationVerifier {
    pins: Vec<[u8; 32]>,
}

impl LocalKeyAttestationVerifier {
    /// Verifier pinned to the published Google roots.
    #[must_use]
    pub fn google_roots() -> Self {
        Self {
            pins: GOOGLE_ROOT_PINS.to_vec(),
        }
    }

    /// Verifier pinned to an explicit set of root fingerprints.
    /// Tests use this with synthetic roots; production must use
    /// [`Self::google_roots`].
    #[must_use]
    pub fn with_pins(pins: Vec<[u8; 32]>) -> Self {
        Self { pins }
    }

    /// The pinned root fingerprints.
    #[must_use]
    pub fn pins(&self) -> &[[u8; 32]] {
        &self.pins
    }

    /// Verify a chain (`leaf .. root`, concatenated DER) against
    /// the pins, the expected session challenge, and the validity
    /// window at `now_unix`. On success returns the evidence
    /// binding; on any failure returns a fail-closed error.
    pub fn verify(
        &self,
        chain_der: &[u8],
        expected_challenge: &[u8],
        now_unix: u64,
    ) -> Result<LocalKeyEvidence> {
        let parts = split_chain(chain_der)
            .map_err(|_| AttestationError::EvidenceRejected(reject("malformed certificate")))?;
        let mut certs = Vec::with_capacity(parts.len());
        for part in &parts {
            certs.push(parse_certificate(part).map_err(|error| match error {
                X509Error::Der(_)
                | X509Error::BadStructure
                | X509Error::MissingField
                | X509Error::BadSpki
                | X509Error::BadExtensions => {
                    AttestationError::EvidenceRejected(reject("malformed certificate"))
                }
                X509Error::BadValidity => {
                    AttestationError::EvidenceRejected(reject("malformed validity"))
                }
            })?);
        }
        // 1. Root pin.
        let root = certs
            .last()
            .ok_or_else(|| AttestationError::EvidenceRejected(reject("malformed certificate")))?;
        let root_fingerprint = sha256(root.raw);
        if !self.pins.iter().any(|pin| pin == &root_fingerprint) {
            return Err(AttestationError::EvidenceRejected(reject(
                "root is not pinned",
            )));
        }
        // 2. Issuer linkage.
        for pair in certs.windows(2) {
            if pair[0].issuer != pair[1].subject {
                return Err(AttestationError::EvidenceRejected(reject(
                    "issuer mismatch",
                )));
            }
        }
        // 3. Validity window.
        for cert in &certs {
            if now_unix < cert.not_before || now_unix > cert.not_after {
                return Err(AttestationError::EvidenceRejected(reject(
                    "certificate expired or not yet valid",
                )));
            }
        }
        // 4. Signatures (root self-signature not checked: the pin is the anchor).
        for pair in certs.windows(2) {
            if !verify_signature(&pair[0], &pair[1].spki) {
                return Err(AttestationError::EvidenceRejected(reject(
                    "signature invalid",
                )));
            }
        }
        // 5. Leaf attestation extension.
        let leaf = &certs[0];
        let Some(extension) = leaf.attestation_extension else {
            return Err(AttestationError::EvidenceRejected(reject(
                "missing key attestation extension",
            )));
        };
        let description = parse_key_description(extension).map_err(|()| {
            AttestationError::EvidenceRejected(reject("malformed key description"))
        })?;
        if description.attestation_version < 1 {
            return Err(AttestationError::EvidenceRejected(reject(
                "malformed key description",
            )));
        }
        let level = match description.attestation_security_level {
            1 => SecurityLevel::TrustedEnvironment,
            2 => SecurityLevel::StrongBox,
            _ => {
                return Err(AttestationError::EvidenceRejected(reject(
                    "key is not hardware-backed",
                )));
            }
        };
        if !matches!(description.keymaster_security_level, 1 | 2) {
            return Err(AttestationError::EvidenceRejected(reject(
                "key is not hardware-backed",
            )));
        }
        if description.challenge != expected_challenge {
            return Err(AttestationError::ChallengeMismatch);
        }
        if !description
            .tee_purposes
            .iter()
            .any(|purpose| matches!(purpose, 2 | 7))
        {
            return Err(AttestationError::EvidenceRejected(reject(
                "key purpose is not hardware-enforced",
            )));
        }
        Ok(LocalKeyEvidence {
            leaf_sha256: sha256(leaf.raw),
            security_level: level,
        })
    }
}

fn reject(reason: &str) -> String {
    format!("local key attestation: {reason}")
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// The parsed `KeyDescription` (attestation extension value).
#[derive(Clone, Debug, PartialEq, Eq)]
struct KeyDescription {
    attestation_version: u32,
    attestation_security_level: u32,
    keymaster_security_level: u32,
    challenge: Vec<u8>,
    tee_purposes: Vec<u32>,
}

fn parse_key_description(der: &[u8]) -> std::result::Result<KeyDescription, ()> {
    let top = crate::der::read_single_tlv(der).map_err(|_| ())?;
    crate::der::expect_tag(top, 0x30).map_err(|_| ())?;
    let fields = children(top).map_err(|_| ())?;
    if fields.len() != 8 {
        return Err(());
    }
    let attestation_version = integer_u32(fields[0]).map_err(|_| ())?;
    let attestation_security_level = enumerated_u32(fields[1]).map_err(|_| ())?;
    let _keymaster_version = integer_u32(fields[2]).map_err(|_| ())?;
    let keymaster_security_level = enumerated_u32(fields[3]).map_err(|_| ())?;
    let challenge = octet_string(fields[4]).map_err(|_| ())?.to_vec();
    let _unique_id = octet_string(fields[5]).map_err(|_| ())?;
    let tee = children(fields[7]).map_err(|_| ())?;
    let mut tee_purposes = Vec::new();
    for field in tee {
        if field.tag == 0xa1 {
            // purpose [1] EXPLICIT SET OF INTEGER (what KeyMint
            // emits); tolerate the IMPLICIT form (bare INTEGERs)
            // too — both parse to the same purpose set.
            if field.value.first() == Some(&0x31) {
                let set = crate::der::read_single_tlv(field.value).map_err(|_| ())?;
                for item in children(set).map_err(|_| ())? {
                    tee_purposes.push(integer_u32(item).map_err(|_| ())?);
                }
            } else {
                let mut rest = field.value;
                while !rest.is_empty() {
                    let (item, next) = crate::der::read_tlv(rest).map_err(|_| ())?;
                    tee_purposes.push(integer_u32(item).map_err(|_| ())?);
                    rest = next;
                }
            }
        }
    }
    Ok(KeyDescription {
        attestation_version,
        attestation_security_level,
        keymaster_security_level,
        challenge,
        tee_purposes,
    })
}

/// Verify `child`'s signature with the issuer's public key.
/// Unknown algorithms and key types verify as `false`.
fn verify_signature(child: &Certificate<'_>, issuer_spki: &SpkiAlgorithm) -> bool {
    match child.signature_algorithm {
        SignatureAlgorithm::Sha256WithRsa
        | SignatureAlgorithm::Sha384WithRsa
        | SignatureAlgorithm::Sha512WithRsa => {
            let Some(key) = issuer_spki.rsa_public_key() else {
                return false;
            };
            let hash = match child.signature_algorithm {
                SignatureAlgorithm::Sha256WithRsa => RsaHash::Sha256,
                SignatureAlgorithm::Sha384WithRsa => RsaHash::Sha384,
                _ => RsaHash::Sha512,
            };
            rsa_verify(&key, hash, child.tbs, child.signature)
        }
        SignatureAlgorithm::EcdsaWithSha256 | SignatureAlgorithm::EcdsaWithSha384 => {
            let SpkiAlgorithm::Ec { curve, point } = issuer_spki else {
                return false;
            };
            let Some(curve) = curve_params(curve) else {
                return false;
            };
            let hash: Vec<u8> = match child.signature_algorithm {
                SignatureAlgorithm::EcdsaWithSha256 => Sha256::digest(child.tbs).to_vec(),
                _ => Sha384::digest(child.tbs).to_vec(),
            };
            let Some(signature) = parse_ecdsa_signature(child.signature) else {
                return false;
            };
            let Some((pub_x, pub_y)) = ec_point_parts(curve, point) else {
                return false;
            };
            ecdsa_verify(curve, &hash, &signature.0, &signature.1, &pub_x, &pub_y)
        }
        SignatureAlgorithm::Unsupported => false,
    }
}

fn curve_params(oid: &[u32]) -> Option<&'static Curve> {
    if oid == OID_SECP256R1 {
        Some(&P256)
    } else if oid == OID_SECP384R1 {
        Some(&P384)
    } else {
        None
    }
}

/// Split an uncompressed EC point (`04 || X || Y`) into its
/// coordinates, checking the length matches the curve.
fn ec_point_parts(curve: &Curve, point: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let coord_len = usize::try_from(curve.bits / 8).ok()?;
    if point.len() != 1 + 2 * coord_len || point[0] != 0x04 {
        return None;
    }
    Some((
        point[1..=coord_len].to_vec(),
        point[1 + coord_len..].to_vec(),
    ))
}

/// Parse an ECDSA signature `SEQUENCE { INTEGER r, INTEGER s }`.
fn parse_ecdsa_signature(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let top = crate::der::read_single_tlv(der).ok()?;
    crate::der::expect_tag(top, 0x30).ok()?;
    let fields = children(top).ok()?;
    if fields.len() != 2 {
        return None;
    }
    Some((
        integer_bytes(fields[0]).ok()?.to_vec(),
        integer_bytes(fields[1]).ok()?.to_vec(),
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// Fixture validity is 2026-12-10 → 2036-12-07; this `now` sits inside it.
    const NOW: u64 = 1_800_000_000;
    const CHALLENGE: &[u8] = b"nexora-test-challenge-1";

    fn pin_of(der: &[u8]) -> [u8; 32] {
        sha256(der)
    }

    fn verifier_for(root_der: &[u8]) -> LocalKeyAttestationVerifier {
        LocalKeyAttestationVerifier::with_pins(vec![pin_of(root_der)])
    }

    #[test]
    fn google_pins_match_the_published_roots() {
        assert_eq!(
            sha256(include_bytes!(
                "../tests/fixtures/local_key/google-root-rsa.der"
            )),
            GOOGLE_ROOT_RSA_SHA256
        );
        assert_eq!(
            sha256(include_bytes!(
                "../tests/fixtures/local_key/google-root-p384.der"
            )),
            GOOGLE_ROOT_P384_SHA256
        );
        assert_eq!(LocalKeyAttestationVerifier::google_roots().pins().len(), 2);
    }

    #[test]
    fn ec_chain_verifies_and_binds_the_leaf() {
        let chain = include_bytes!("../tests/fixtures/local_key/chain-ec.der");
        let verifier = verifier_for(include_bytes!("../tests/fixtures/local_key/test-rootA.der"));
        let evidence = verifier.verify(chain, CHALLENGE, NOW).unwrap();
        let leaf = crate::x509::split_chain(chain).unwrap()[0];
        assert_eq!(evidence.leaf_sha256, sha256(leaf));
        assert_eq!(evidence.security_level, SecurityLevel::TrustedEnvironment);
    }

    #[test]
    fn rsa_root_chain_verifies() {
        let chain = include_bytes!("../tests/fixtures/local_key/chain-rsa.der");
        let verifier = verifier_for(include_bytes!("../tests/fixtures/local_key/test-rootB.der"));
        let evidence = verifier.verify(chain, CHALLENGE, NOW).unwrap();
        assert_eq!(evidence.security_level, SecurityLevel::TrustedEnvironment);
    }

    #[test]
    fn p384_root_chain_verifies_with_strongbox_level() {
        let chain = include_bytes!("../tests/fixtures/local_key/chain-p384.der");
        let verifier = verifier_for(include_bytes!("../tests/fixtures/local_key/test-rootC.der"));
        let evidence = verifier.verify(chain, CHALLENGE, NOW).unwrap();
        assert_eq!(evidence.security_level, SecurityLevel::StrongBox);
    }

    #[test]
    fn test_root_chain_is_rejected_against_the_google_pins() {
        // The emulator case: a chain rooted at a test root is
        // well-formed and well-signed, but the pin decides.
        let chain = include_bytes!("../tests/fixtures/local_key/chain-ec.der");
        let error = LocalKeyAttestationVerifier::google_roots()
            .verify(chain, CHALLENGE, NOW)
            .unwrap_err();
        assert_eq!(
            error,
            AttestationError::EvidenceRejected(
                "local key attestation: root is not pinned".to_string()
            )
        );
    }

    #[test]
    fn other_root_chain_is_rejected_by_pin_and_accepted_by_its_own() {
        let chain = include_bytes!("../tests/fixtures/local_key/chain-other-root.der");
        let verifier_a = verifier_for(include_bytes!("../tests/fixtures/local_key/test-rootA.der"));
        assert_eq!(
            verifier_a.verify(chain, CHALLENGE, NOW).unwrap_err(),
            AttestationError::EvidenceRejected(
                "local key attestation: root is not pinned".to_string()
            )
        );
        let verifier_h = verifier_for(include_bytes!("../tests/fixtures/local_key/test-rootH.der"));
        verifier_h.verify(chain, CHALLENGE, NOW).unwrap();
    }

    #[test]
    fn software_key_is_rejected() {
        let chain = include_bytes!("../tests/fixtures/local_key/chain-software.der");
        let verifier = verifier_for(include_bytes!("../tests/fixtures/local_key/test-rootA.der"));
        assert_eq!(
            verifier.verify(chain, CHALLENGE, NOW).unwrap_err(),
            AttestationError::EvidenceRejected(
                "local key attestation: key is not hardware-backed".to_string()
            )
        );
    }

    #[test]
    fn wrong_challenge_is_a_challenge_mismatch() {
        let chain = include_bytes!("../tests/fixtures/local_key/chain-wrong-challenge.der");
        let verifier = verifier_for(include_bytes!("../tests/fixtures/local_key/test-rootA.der"));
        assert_eq!(
            verifier.verify(chain, CHALLENGE, NOW).unwrap_err(),
            AttestationError::ChallengeMismatch
        );
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let chain = include_bytes!("../tests/fixtures/local_key/chain-ec-tampered.der");
        let verifier = verifier_for(include_bytes!("../tests/fixtures/local_key/test-rootA.der"));
        assert_eq!(
            verifier.verify(chain, CHALLENGE, NOW).unwrap_err(),
            AttestationError::EvidenceRejected(
                "local key attestation: signature invalid".to_string()
            )
        );
    }

    #[test]
    fn expired_and_not_yet_valid_chains_are_rejected() {
        let chain = include_bytes!("../tests/fixtures/local_key/chain-ec.der");
        let verifier = verifier_for(include_bytes!("../tests/fixtures/local_key/test-rootA.der"));
        // After the fixture's notAfter (2036-12-07).
        assert_eq!(
            verifier
                .verify(chain, CHALLENGE, 2_200_000_000)
                .unwrap_err(),
            AttestationError::EvidenceRejected(
                "local key attestation: certificate expired or not yet valid".to_string()
            )
        );
        // Before the fixture's notBefore (2026-12-10).
        assert_eq!(
            verifier
                .verify(chain, CHALLENGE, 1_700_000_000)
                .unwrap_err(),
            AttestationError::EvidenceRejected(
                "local key attestation: certificate expired or not yet valid".to_string()
            )
        );
    }

    #[test]
    fn leaf_without_extension_is_rejected() {
        // The intermediate as a 2-cert "leaf": valid signatures,
        // valid pin, but no attestation extension.
        let chain = include_bytes!("../tests/fixtures/local_key/chain-ec.der");
        let parts = crate::x509::split_chain(chain).unwrap();
        let mut two_cert = Vec::new();
        two_cert.extend_from_slice(parts[1]);
        two_cert.extend_from_slice(parts[2]);
        let verifier = verifier_for(include_bytes!("../tests/fixtures/local_key/test-rootA.der"));
        assert_eq!(
            verifier.verify(&two_cert, CHALLENGE, NOW).unwrap_err(),
            AttestationError::EvidenceRejected(
                "local key attestation: missing key attestation extension".to_string()
            )
        );
    }

    #[test]
    fn implicit_purpose_form_parses() {
        // Hand-built KeyDescription with purpose [1] IMPLICIT
        // (bare INTEGERs, no SET wrapper): the tolerant path.
        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![
                tag,
                u8::try_from(content.len()).expect("test TLV content fits in one length byte"),
            ];
            out.extend_from_slice(content);
            out
        }
        let seq = |parts: &[Vec<u8>]| -> Vec<u8> {
            let body: Vec<u8> = parts.iter().flatten().copied().collect();
            tlv(0x30, &body)
        };
        let challenge = CHALLENGE.to_vec();
        let kd = seq(&[
            tlv(0x02, &[0x04]),
            tlv(0x0a, &[0x01]),
            tlv(0x02, &[0x04]),
            tlv(0x0a, &[0x01]),
            tlv(0x04, &challenge),
            tlv(0x04, &[]),
            seq(&[]),
            seq(&[tlv(0xa1, &[0x02, 0x01, 0x02])]),
        ]);
        let description = parse_key_description(&kd).unwrap();
        assert_eq!(description.tee_purposes, vec![2]);
    }
}
