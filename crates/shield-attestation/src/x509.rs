//! X.509 certificate parsing for the local key attestation verifier
//! (round 11 Fase D, tarea 3).
//!
//! Parses exactly the fields the verifier needs — issuer/subject,
//! validity, signature algorithm + value, subject public key info,
//! and the key attestation extension — from a DER certificate.
//! It does not decide trust: the caller ([`crate::local_key`])
//! checks the chain, the pin and the extension. Unknown signature
//! algorithms and key types parse as [`SpkiAlgorithm::Unsupported`]
//! / [`SignatureAlgorithm::Unsupported`] so the verifier can reject
//! them with a precise reason instead of a parse error.

use crate::der::{
    bit_string, children, expect_tag, integer_bytes, integer_u32, octet_string, oid_arcs,
    read_single_tlv, read_tlv, time_unix, DerError, Tlv,
};
use crate::rsa::RsaPublicKey;

/// OID arcs of `id-ecPublicKey` (1.2.840.10045.2.1).
pub const OID_EC_PUBLIC_KEY: &[u32] = &[1, 2, 840, 10_045, 2, 1];
/// OID arcs of `secp256r1` / NIST P-256 (1.2.840.10045.3.1.7).
pub const OID_SECP256R1: &[u32] = &[1, 2, 840, 10_045, 3, 1, 7];
/// OID arcs of `secp384r1` / NIST P-384 (1.3.132.0.34).
pub const OID_SECP384R1: &[u32] = &[1, 3, 132, 0, 34];
/// OID arcs of `rsaEncryption` (1.2.840.113549.1.1.1).
pub const OID_RSA_ENCRYPTION: &[u32] = &[1, 2, 840, 113_549, 1, 1, 1];
/// OID arcs of `sha256WithRSAEncryption` (1.2.840.113549.1.1.11).
pub const OID_SHA256_WITH_RSA: &[u32] = &[1, 2, 840, 113_549, 1, 1, 11];
/// OID arcs of `sha384WithRSAEncryption` (1.2.840.113549.1.1.12).
pub const OID_SHA384_WITH_RSA: &[u32] = &[1, 2, 840, 113_549, 1, 1, 12];
/// OID arcs of `sha512WithRSAEncryption` (1.2.840.113549.1.1.13).
pub const OID_SHA512_WITH_RSA: &[u32] = &[1, 2, 840, 113_549, 1, 1, 13];
/// OID arcs of `ecdsa-with-SHA256` (1.2.840.10045.4.3.2).
pub const OID_ECDSA_WITH_SHA256: &[u32] = &[1, 2, 840, 10_045, 4, 3, 2];
/// OID arcs of `ecdsa-with-SHA384` (1.2.840.10045.4.3.3).
pub const OID_ECDSA_WITH_SHA384: &[u32] = &[1, 2, 840, 10_045, 4, 3, 3];
/// OID arcs of the Android key attestation extension
/// (1.3.6.1.4.1.11129.2.1.17).
pub const OID_KEY_ATTESTATION: &[u32] = &[1, 3, 6, 1, 4, 1, 11_129, 2, 1, 17];

/// Signature algorithm of a certificate, from its
/// `signatureAlgorithm` OID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// `sha256WithRSAEncryption`.
    Sha256WithRsa,
    /// `sha384WithRSAEncryption`.
    Sha384WithRsa,
    /// `sha512WithRSAEncryption`.
    Sha512WithRsa,
    /// `ecdsa-with-SHA256`.
    EcdsaWithSha256,
    /// `ecdsa-with-SHA384`.
    EcdsaWithSha384,
    /// Anything else: the verifier rejects it, never accepts it.
    Unsupported,
}

impl SignatureAlgorithm {
    /// From OID arcs.
    #[must_use]
    pub const fn from_oid(arcs: &[u32]) -> Self {
        // `matches!` on slices is not const-friendly; compare lengths first.
        if arcs.len() == OID_SHA256_WITH_RSA.len() && arcs_equal(arcs, OID_SHA256_WITH_RSA) {
            return Self::Sha256WithRsa;
        }
        if arcs.len() == OID_SHA384_WITH_RSA.len() && arcs_equal(arcs, OID_SHA384_WITH_RSA) {
            return Self::Sha384WithRsa;
        }
        if arcs.len() == OID_SHA512_WITH_RSA.len() && arcs_equal(arcs, OID_SHA512_WITH_RSA) {
            return Self::Sha512WithRsa;
        }
        if arcs.len() == OID_ECDSA_WITH_SHA256.len() && arcs_equal(arcs, OID_ECDSA_WITH_SHA256) {
            return Self::EcdsaWithSha256;
        }
        if arcs.len() == OID_ECDSA_WITH_SHA384.len() && arcs_equal(arcs, OID_ECDSA_WITH_SHA384) {
            return Self::EcdsaWithSha384;
        }
        Self::Unsupported
    }
}

const fn arcs_equal(a: &[u32], b: &[u32]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut index = 0;
    while index < a.len() {
        if a[index] != b[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// Subject public key info: the key type and its material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpkiAlgorithm {
    /// Elliptic-curve key: curve OID + uncompressed point bytes
    /// (`04 || X || Y`).
    Ec {
        /// Curve OID arcs (`secp256r1` or `secp384r1`).
        curve: Vec<u32>,
        /// Uncompressed point.
        point: Vec<u8>,
    },
    /// RSA key: modulus bytes (big-endian) + public exponent.
    Rsa {
        /// Modulus, big-endian, without sign padding.
        modulus: Vec<u8>,
        /// Public exponent.
        exponent: u64,
    },
    /// Anything else: the verifier rejects it.
    Unsupported,
}

impl SpkiAlgorithm {
    /// Build the [`RsaPublicKey`] for an RSA key.
    #[must_use]
    pub fn rsa_public_key(&self) -> Option<RsaPublicKey> {
        match self {
            Self::Rsa { modulus, exponent } => Some(RsaPublicKey::from_bytes(modulus, *exponent)),
            _ => None,
        }
    }
}

/// A parsed X.509 certificate (DER). Lifetimes borrow the input.
#[derive(Clone, Debug)]
pub struct Certificate<'a> {
    /// Whole certificate DER.
    pub raw: &'a [u8],
    /// TBS certificate DER (the signed bytes).
    pub tbs: &'a [u8],
    /// Signature algorithm.
    pub signature_algorithm: SignatureAlgorithm,
    /// Signature BIT STRING payload.
    pub signature: &'a [u8],
    /// Issuer Name, raw DER (compared by bytes).
    pub issuer: &'a [u8],
    /// Subject Name, raw DER (compared by bytes).
    pub subject: &'a [u8],
    /// `notBefore` as Unix seconds.
    pub not_before: u64,
    /// `notAfter` as Unix seconds.
    pub not_after: u64,
    /// Subject public key info.
    pub spki: SpkiAlgorithm,
    /// Key attestation extension value (the `KeyDescription` DER),
    /// when present.
    pub attestation_extension: Option<&'a [u8]>,
}

/// What went wrong while parsing a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum X509Error {
    /// The DER reader refused the input.
    Der(DerError),
    /// Structure is not `Certificate ::= SEQ { tbs, alg, sig }`.
    BadStructure,
    /// A required field is missing.
    MissingField,
    /// Validity is not exactly two time values.
    BadValidity,
    /// Subject public key info is malformed.
    BadSpki,
    /// Extensions block is malformed.
    BadExtensions,
}

impl From<DerError> for X509Error {
    fn from(error: DerError) -> Self {
        Self::Der(error)
    }
}

fn algorithm_oid(algorithm: Tlv<'_>) -> Result<Vec<u32>, X509Error> {
    expect_tag(algorithm, 0x30)?;
    let fields = children(algorithm)?;
    let oid = fields.first().ok_or(X509Error::MissingField)?;
    Ok(oid_arcs(*oid)?)
}

pub(crate) fn parse_spki(value: Tlv<'_>) -> Result<SpkiAlgorithm, X509Error> {
    expect_tag(value, 0x30)?;
    let fields = children(value)?;
    if fields.len() != 2 {
        return Err(X509Error::BadSpki);
    }
    let arcs = algorithm_oid(fields[0])?;
    let (unused, key_bytes) = bit_string(fields[1])?;
    if unused != 0 {
        return Err(X509Error::BadSpki);
    }
    if arcs == OID_EC_PUBLIC_KEY {
        let params = children(fields[0])?;
        let curve = params.get(1).map(|param| oid_arcs(*param)).transpose()?;
        let Some(curve) = curve else {
            return Err(X509Error::BadSpki);
        };
        if key_bytes.first() != Some(&0x04) || key_bytes.len() < 2 {
            return Err(X509Error::BadSpki);
        }
        return Ok(SpkiAlgorithm::Ec {
            curve,
            point: key_bytes.to_vec(),
        });
    }
    if arcs == OID_RSA_ENCRYPTION {
        let key = read_single_tlv(key_bytes)?;
        expect_tag(key, 0x30)?;
        let numbers = children(key)?;
        if numbers.len() != 2 {
            return Err(X509Error::BadSpki);
        }
        let modulus = integer_bytes(numbers[0])?.to_vec();
        let exponent = integer_u32(numbers[1])?;
        return Ok(SpkiAlgorithm::Rsa {
            modulus,
            exponent: u64::from(exponent),
        });
    }
    Ok(SpkiAlgorithm::Unsupported)
}

fn parse_extensions(value: Tlv<'_>) -> Result<Option<&'_ [u8]>, X509Error> {
    // [3] EXPLICIT Extensions ::= SEQUENCE OF Extension.
    if value.tag != 0xa3 {
        return Err(X509Error::BadExtensions);
    }
    let inner = children(value)?;
    if inner.len() != 1 {
        return Err(X509Error::BadExtensions);
    }
    let extensions = children(inner[0])?;
    for extension in extensions {
        expect_tag(extension, 0x30)?;
        let fields = children(extension)?;
        if fields.is_empty() {
            return Err(X509Error::BadExtensions);
        }
        let oid = oid_arcs(fields[0])?;
        if oid == OID_KEY_ATTESTATION {
            // Fields: OID, [BOOLEAN critical], OCTET STRING value.
            let value_field = fields
                .iter()
                .find(|field| field.tag == 0x04)
                .ok_or(X509Error::BadExtensions)?;
            return Ok(Some(octet_string(*value_field)?));
        }
    }
    Ok(None)
}

/// Parse one DER certificate.
pub fn parse_certificate(der: &[u8]) -> Result<Certificate<'_>, X509Error> {
    let top = read_single_tlv(der)?;
    expect_tag(top, 0x30)?;
    let fields = children(top)?;
    if fields.len() != 3 {
        return Err(X509Error::BadStructure);
    }
    let tbs = fields[0];
    expect_tag(tbs, 0x30)?;
    let tbs_fields = children(tbs)?;
    let mut index = 0;
    // [0] EXPLICIT version, when present.
    if tbs_fields.first().map(|field| field.tag) == Some(0xa0) {
        index += 1;
    }
    // serial INTEGER, signature AlgorithmIdentifier, issuer Name.
    let rest = tbs_fields.get(index..).ok_or(X509Error::MissingField)?;
    if rest.len() < 6 {
        return Err(X509Error::MissingField);
    }
    let issuer = rest[2];
    let validity = rest[3];
    let subject = rest[4];
    let spki = rest[5];
    expect_tag(validity, 0x30)?;
    let times = children(validity)?;
    if times.len() != 2 {
        return Err(X509Error::BadValidity);
    }
    let not_before = time_unix(times[0])?;
    let not_after = time_unix(times[1])?;
    let spki = parse_spki(spki)?;
    let mut attestation_extension = None;
    for field in &rest[6..] {
        if field.tag == 0xa3 {
            attestation_extension = parse_extensions(*field)?;
        }
    }
    let signature_algorithm = SignatureAlgorithm::from_oid(&algorithm_oid(fields[1])?);
    let (unused, signature) = bit_string(fields[2])?;
    if unused != 0 {
        return Err(X509Error::BadStructure);
    }
    Ok(Certificate {
        raw: der,
        tbs: tbs.raw,
        signature_algorithm,
        signature,
        issuer: issuer.raw,
        subject: subject.raw,
        not_before,
        not_after,
        spki,
        attestation_extension,
    })
}

/// Split a concatenation of DER certificates (leaf first, root
/// last — `KeyStore.getCertificateChain` order) into its parts.
/// At most 8 certificates, at most 64 KiB total.
pub fn split_chain(chain_der: &[u8]) -> Result<Vec<&'_ [u8]>, X509Error> {
    if chain_der.is_empty() || chain_der.len() > 65_536 {
        return Err(X509Error::BadStructure);
    }
    let mut out = Vec::new();
    let mut rest = chain_der;
    while !rest.is_empty() {
        if out.len() >= 8 {
            return Err(X509Error::BadStructure);
        }
        let (value, next) = read_tlv(rest)?;
        if value.tag != 0x30 {
            return Err(X509Error::BadStructure);
        }
        out.push(&rest[..value.total_len]);
        rest = next;
    }
    if out.len() < 2 {
        return Err(X509Error::BadStructure);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn google_roots_parse_and_self_match() {
        let rsa = parse_certificate(include_bytes!(
            "../tests/fixtures/local_key/google-root-rsa.der"
        ))
        .unwrap();
        assert_eq!(rsa.issuer, rsa.subject, "root must be self-signed");
        assert!(rsa.not_before < rsa.not_after);
        assert!(matches!(rsa.spki, SpkiAlgorithm::Rsa { .. }));
        let p384 = parse_certificate(include_bytes!(
            "../tests/fixtures/local_key/google-root-p384.der"
        ))
        .unwrap();
        assert_eq!(
            p384.signature_algorithm,
            SignatureAlgorithm::EcdsaWithSha384
        );
        assert!(matches!(
            p384.spki,
            SpkiAlgorithm::Ec { ref curve, .. } if curve == OID_SECP384R1
        ));
    }

    #[test]
    fn leaf_carries_the_attestation_extension() {
        let chain = include_bytes!("../tests/fixtures/local_key/chain-ec.der");
        let parts = split_chain(chain).unwrap();
        assert_eq!(parts.len(), 3);
        let leaf = parse_certificate(parts[0]).unwrap();
        assert!(leaf.attestation_extension.is_some());
        let intermediate = parse_certificate(parts[1]).unwrap();
        assert!(intermediate.attestation_extension.is_none());
    }
}
