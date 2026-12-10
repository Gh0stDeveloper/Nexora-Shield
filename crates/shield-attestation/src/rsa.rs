//! RSA PKCS#1 v1.5 signature verification (round 11 Fase D, tarea 3).
//!
//! The legacy Google attestation root is RSA-4096; its signature
//! on the intermediate certificate must verify on-device, so the
//! verifier needs RSA with no new dependencies. Same approach as
//! [`crate::ec`]: schoolbook multiplication, binary long division,
//! verification only. The public exponent of a real attestation
//! root is small (65537), so a verification is ~17 squarings and
//! multiplications of at most 4096-bit numbers — cheap even with
//! naive reduction.

use sha2::{Digest, Sha256, Sha384, Sha512};

/// A parsed RSA public key: modulus limbs (little-endian) and the
/// public exponent. Moduli up to 4096 bits are supported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsaPublicKey {
    /// Modulus, little-endian limbs, no trailing zero limbs.
    pub modulus: Vec<u64>,
    /// Public exponent (must fit in a `u64`; real keys use 65537).
    pub exponent: u64,
}

impl RsaPublicKey {
    /// Build a key from big-endian modulus bytes and the exponent.
    #[must_use]
    pub fn from_bytes(modulus_bytes: &[u8], exponent: u64) -> Self {
        Self {
            modulus: bytes_to_limbs(modulus_bytes),
            exponent,
        }
    }
}

/// Digest algorithm of an RSA PKCS#1 v1.5 signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaHash {
    /// SHA-256 (the legacy Google root signs with this).
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl RsaHash {
    /// DigestInfo DER prefix (PKCS#1): the `DigestInfo` SEQUENCE
    /// header plus the algorithm identifier, up to (not including)
    /// the digest OCTET STRING body. Standard constants; the
    /// OpenSSL-generated fixtures pin them.
    const fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }

    /// Hash `message` with this algorithm.
    fn hash(self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(message).to_vec(),
            Self::Sha384 => Sha384::digest(message).to_vec(),
            Self::Sha512 => Sha512::digest(message).to_vec(),
        }
    }
}

/// Big-endian bytes into little-endian limbs.
fn bytes_to_limbs(bytes: &[u8]) -> Vec<u64> {
    let mut limbs = Vec::with_capacity(bytes.len().div_ceil(8));
    for chunk in bytes.rchunks(8) {
        let mut word = [0_u8; 8];
        word[8 - chunk.len()..].copy_from_slice(chunk);
        limbs.push(u64::from_be_bytes(word));
    }
    while limbs.len() > 1 && limbs[limbs.len() - 1] == 0 {
        limbs.pop();
    }
    limbs
}

/// Little-endian limbs into big-endian bytes of exactly `len`
/// bytes. `len` must equal `limbs.len() * 8` (the modulus length).
fn limbs_to_bytes(limbs: &[u64], len: usize) -> Vec<u8> {
    let mut out = vec![0_u8; len];
    for (index, &limb) in limbs.iter().enumerate() {
        let at = len.saturating_sub((index + 1) * 8);
        out[at..at + 8].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn cmp_limbs(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    debug_assert_eq!(a.len(), b.len());
    for index in (0..a.len()).rev() {
        match a[index].cmp(&b[index]) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

fn sub_limbs(a: &[u64], b: &[u64]) -> (Vec<u64>, bool) {
    debug_assert_eq!(a.len(), b.len());
    let mut out = vec![0_u64; a.len()];
    let mut borrow = false;
    for index in 0..a.len() {
        let (diff, borrow1) = a[index].overflowing_sub(b[index]);
        let (diff, borrow2) = diff.overflowing_sub(u64::from(borrow));
        out[index] = diff;
        borrow = borrow1 || borrow2;
    }
    (out, borrow)
}

/// Schoolbook product of two limb slices. The low limb of each
/// partial product is kept on purpose (`product as u64` truncates
/// to the low 64 bits, which is the limb); the carry is
/// `product >> 64`, which fits `u64` because `product < 2^128`.
#[allow(clippy::cast_possible_truncation)]
fn mul_limbs(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = vec![0_u64; a.len() + b.len()];
    for i in 0..a.len() {
        let mut carry = 0_u64;
        for j in 0..b.len() {
            let product =
                u128::from(a[i]) * u128::from(b[j]) + u128::from(out[i + j]) + u128::from(carry);
            out[i + j] = product as u64;
            carry = (product >> 64) as u64;
        }
        out[i + b.len()] = carry;
    }
    out
}

fn highest_bit(value: &[u64]) -> Option<u32> {
    for index in (0..value.len()).rev() {
        if value[index] != 0 {
            return Some(u32::try_from(index * 64).unwrap_or(u32::MAX) + value[index].ilog2());
        }
    }
    None
}

/// `num mod den` by binary long division; `den` must be non-zero.
fn rem_limbs(num: &[u64], den: &[u64]) -> Vec<u64> {
    let Some(top) = highest_bit(num) else {
        return vec![0_u64; den.len()];
    };
    let mut den_wide = vec![0_u64; den.len() + 1];
    den_wide[..den.len()].copy_from_slice(den);
    let mut rem = vec![0_u64; den.len() + 1];
    for bit in (0..=top).rev() {
        let mut carry = (num[usize::try_from(bit / 64).unwrap_or(0)] >> (bit % 64)) & 1;
        for limb in &mut rem {
            let next = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        if cmp_limbs(&rem, &den_wide) != std::cmp::Ordering::Less {
            let (diff, _) = sub_limbs(&rem, &den_wide);
            rem = diff;
        }
    }
    rem.truncate(den.len());
    rem
}

fn mul_mod(a: &[u64], b: &[u64], modulus: &[u64]) -> Vec<u64> {
    rem_limbs(&mul_limbs(a, b), modulus)
}

/// `base^exp mod modulus`, square-and-multiply. `exp` is small in
/// practice (65537); the loop runs over its bits.
fn mod_exp(base: &[u64], exp: u64, modulus: &[u64]) -> Vec<u64> {
    let mut result = vec![0_u64; modulus.len()];
    result[0] = 1;
    if exp == 0 {
        return result;
    }
    let top = exp.ilog2();
    let base = rem_limbs(base, modulus);
    for bit in (0..=top).rev() {
        result = mul_mod(&result, &result, modulus);
        if (exp >> bit) & 1 == 1 {
            result = mul_mod(&result, &base, modulus);
        }
    }
    result
}

/// Verify an RSA PKCS#1 v1.5 signature: `signature^e mod n` must
/// be exactly `00 01 FF..FF 00 DigestInfo(hash(message))`. The
/// signature must be exactly the modulus length; anything else —
/// short signature, wrong padding, wrong digest — verifies as
/// `false`.
#[must_use]
pub fn rsa_verify(key: &RsaPublicKey, hash: RsaHash, message: &[u8], signature: &[u8]) -> bool {
    let modulus_len = key.modulus.len() * 8;
    if signature.len() != modulus_len || key.modulus.is_empty() || key.exponent == 0 {
        return false;
    }
    let mut sig = bytes_to_limbs(signature);
    // Pad to the modulus length so the comparison is limb-aligned
    // (leading zero bytes are high zero limbs, little-endian).
    sig.resize(key.modulus.len(), 0);
    if cmp_limbs(&sig, &key.modulus) != std::cmp::Ordering::Less {
        return false;
    }
    let recovered = mod_exp(&sig, key.exponent, &key.modulus);
    let em = limbs_to_bytes(&recovered, modulus_len);
    let digest = hash.hash(message);
    let prefix = hash.digest_info_prefix();
    let t_len = prefix.len() + digest.len();
    // EM = 00 || 01 || PS (FF...) || 00 || T; PS is at least 8 bytes.
    if modulus_len < t_len + 11 {
        return false;
    }
    if em[0] != 0x00 || em[1] != 0x01 {
        return false;
    }
    let ps_len = modulus_len - t_len - 3;
    if !em[2..2 + ps_len].iter().all(|byte| *byte == 0xff) {
        return false;
    }
    if em[2 + ps_len] != 0x00 {
        return false;
    }
    let t = &em[3 + ps_len..];
    t.len() == t_len && t[..prefix.len()] == *prefix && t[prefix.len()..] == *digest
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn small_modexp_matches() {
        // 7^5 mod 13 == 11.
        let modulus = vec![13_u64];
        assert_eq!(mod_exp(&[7], 5, &modulus), vec![11_u64]);
        // 2^10 mod 1000 == 24.
        let modulus = vec![1000_u64];
        assert_eq!(mod_exp(&[2], 10, &modulus), vec![24_u64]);
    }

    #[test]
    fn openssl_rsa_signature_verifies() {
        // Fixture: message signed with the RSA test root (2048-bit)
        // by openssl (`dgst -sha256 -sign`); the public key comes
        // from the test root certificate parsed by our own x509 module.
        let root_der = include_bytes!("../tests/fixtures/local_key/test-rootB.der");
        let cert = crate::x509::parse_certificate(root_der).unwrap();
        let key = cert.spki.rsa_public_key().unwrap();
        assert_eq!(key.exponent, 65537);
        let message = include_bytes!("../tests/fixtures/local_key/rsa-msg.bin");
        let signature = include_bytes!("../tests/fixtures/local_key/rsa-sig-sha256.bin");
        assert!(rsa_verify(&key, RsaHash::Sha256, message, signature));
        // A flipped signature byte must fail.
        let mut bad = signature.to_vec();
        bad[10] ^= 0x01;
        assert!(!rsa_verify(&key, RsaHash::Sha256, message, &bad));
        // The wrong message must fail.
        assert!(!rsa_verify(
            &key,
            RsaHash::Sha256,
            b"other message",
            signature
        ));
    }
}
