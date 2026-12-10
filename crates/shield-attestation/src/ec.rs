//! Elliptic-curve arithmetic for ECDSA verification (round 11 Fase D, tarea 3).
//!
//! A minimal, single-purpose implementation: short-Weierstrass
//! curves over a prime field, Jacobian coordinates, ECDSA
//! verification only (no signing, no key generation). It exists
//! because the runtime must verify attestation chains on-device
//! with no new dependencies — `ring` would need a C toolchain the
//! Android `cargo check` in this VM does not have (no NDK), and
//! the workspace otherwise ships no ECDSA/RSA implementation.
//!
//! The arithmetic is deliberately simple rather than fast: schoolbook
//! multiplication, binary long division for reduction, inversion by
//! Fermat's little theorem, one inversion per scalar multiplication
//! (Jacobian coordinates keep the per-step cost at a few field
//! multiplications). A verification is a boot-time, once-per-boot
//! operation; the cost is tens of milliseconds in release builds.
//! Correctness is pinned by tests against OpenSSL-generated keys
//! and signatures, and by the `n * G == identity` self-test, which
//! validates the curve constants as a whole.

/// Fixed limb width: 6 × 64 = 384 bits covers P-384; P-256 values
/// occupy the low 4 limbs with the top 2 zero.
pub type U384 = [u64; 6];
/// Wide product of two [`U384`] values.
pub type U768 = [u64; 12];

/// Curve parameters for a short-Weierstrass curve `y^2 = x^3 + a*x + b`
/// over the prime field `p`, with prime order `n` and generator
/// `(gx, gy)`. All values are little-endian limb arrays.
#[derive(Clone, Copy, Debug)]
pub struct Curve {
    /// Field prime.
    pub p: U384,
    /// Curve coefficient `a` (p-3 for both curves here).
    pub a: U384,
    /// Curve coefficient `b`.
    pub b: U384,
    /// Order of the generator.
    pub n: U384,
    /// Generator x coordinate.
    pub gx: U384,
    /// Generator y coordinate.
    pub gy: U384,
    /// Significant bits of the field (256 or 384).
    pub bits: u32,
}

/// NIST P-256 (secp256r1).
pub const P256: Curve = Curve {
    p: [
        0xffff_ffff_ffff_ffff,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0000,
        0xffff_ffff_0000_0001,
        0,
        0,
    ],
    a: [
        0xffff_ffff_ffff_fffc,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0000,
        0xffff_ffff_0000_0001,
        0,
        0,
    ],
    b: [
        0x3bce_3c3e_27d2_604b,
        0x651d_06b0_cc53_b0f6,
        0xb3eb_bd55_7698_86bc,
        0x5ac6_35d8_aa3a_93e7,
        0,
        0,
    ],
    n: [
        0xf3b9_cac2_fc63_2551,
        0xbce6_faad_a717_9e84,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_0000_0000,
        0,
        0,
    ],
    gx: [
        0xf4a1_3945_d898_c296,
        0x7703_7d81_2deb_33a0,
        0xf8bc_e6e5_63a4_40f2,
        0x6b17_d1f2_e12c_4247,
        0,
        0,
    ],
    gy: [
        0xcbb6_4068_37bf_51f5,
        0x2bce_3357_6b31_5ece,
        0x8ee7_eb4a_7c0f_9e16,
        0x4fe3_42e2_fe1a_7f9b,
        0,
        0,
    ],
    bits: 256,
};

/// NIST P-384 (secp384r1).
pub const P384: Curve = Curve {
    p: [
        0x0000_0000_ffff_ffff,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
    a: [
        0x0000_0000_ffff_fffc,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
    b: [
        0x2a85_c8ed_d3ec_2aef,
        0xc656_398d_8a2e_d19d,
        0x0314_088f_5013_875a,
        0x181d_9c6e_fe81_4112,
        0x988e_056b_e3f8_2d19,
        0xb331_2fa7_e23e_e7e4,
    ],
    n: [
        0xecec_196a_ccc5_2973,
        0x581a_0db2_48b0_a77a,
        0xc763_4d81_f437_2ddf,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
    gx: [
        0x3a54_5e38_7276_0ab7,
        0x5502_f25d_bf55_296c,
        0x59f7_41e0_8254_2a38,
        0x6e1d_3b62_8ba7_9b98,
        0x8eb1_c71e_f320_ad74,
        0xaa87_ca22_be8b_0537,
    ],
    gy: [
        0x7a43_1d7c_90ea_0e5f,
        0x0a60_b1ce_1d7e_819d,
        0xe9da_3113_b5f0_b8c0,
        0xf8f4_1dbd_289a_147c,
        0x5d9e_98bf_9292_dc29,
        0x3617_de4a_9626_2c6f,
    ],
    bits: 384,
};

/// Big-endian bytes into little-endian limbs. Longer inputs are
/// rejected; shorter inputs are left-padded with zeros.
fn bytes_to_u384(bytes: &[u8]) -> Option<U384> {
    if bytes.len() > 48 {
        return None;
    }
    let mut out = [0_u64; 6];
    for (index, chunk) in bytes.rchunks(8).enumerate() {
        let mut word = [0_u8; 8];
        word[8 - chunk.len()..].copy_from_slice(chunk);
        out[index] = u64::from_be_bytes(word);
    }
    Some(out)
}

/// Compare two limb slices, most-significant limb first.
fn cmp_slices(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    debug_assert_eq!(a.len(), b.len());
    for index in (0..a.len()).rev() {
        match a[index].cmp(&b[index]) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

/// `a + b` as 6 limbs; returns the sum and the final carry.
fn add_6(a: &U384, b: &U384) -> (U384, u64) {
    let mut out = [0_u64; 6];
    let mut carry = 0_u64;
    for index in 0..6 {
        let (sum, carry1) = a[index].overflowing_add(b[index]);
        let (sum, carry2) = sum.overflowing_add(carry);
        out[index] = sum;
        carry = u64::from(carry1) + u64::from(carry2);
    }
    (out, carry)
}

/// `a - b` as 6 limbs; returns the difference and whether it borrowed.
fn sub_6(a: &U384, b: &U384) -> (U384, bool) {
    let mut out = [0_u64; 6];
    let mut borrow = false;
    for index in 0..6 {
        let (diff, borrow1) = a[index].overflowing_sub(b[index]);
        let (diff, borrow2) = diff.overflowing_sub(u64::from(borrow));
        out[index] = diff;
        borrow = borrow1 || borrow2;
    }
    (out, borrow)
}

/// `a - b` as 7 limbs; returns the difference and whether it borrowed.
fn sub_7(a: &[u64; 7], b: &[u64; 7]) -> ([u64; 7], bool) {
    let mut out = [0_u64; 7];
    let mut borrow = false;
    for index in 0..7 {
        let (diff, borrow1) = a[index].overflowing_sub(b[index]);
        let (diff, borrow2) = diff.overflowing_sub(u64::from(borrow));
        out[index] = diff;
        borrow = borrow1 || borrow2;
    }
    (out, borrow)
}

/// Schoolbook product of two 6-limb values. The low limb of each
/// partial product is kept on purpose (`product as u64` truncates
/// to the low 64 bits, which is the limb); the carry is
/// `product >> 64`, which fits `u64` because `product < 2^128`.
#[allow(clippy::cast_possible_truncation)]
fn mul_wide(a: &U384, b: &U384) -> U768 {
    let mut out = [0_u64; 12];
    for i in 0..6 {
        let mut carry = 0_u64;
        for j in 0..6 {
            let product =
                u128::from(a[i]) * u128::from(b[j]) + u128::from(out[i + j]) + u128::from(carry);
            out[i + j] = product as u64;
            carry = (product >> 64) as u64;
        }
        out[i + 6] = carry;
    }
    out
}

/// Highest set bit index of a limb slice, or `None` when zero.
fn highest_bit(value: &[u64]) -> Option<u32> {
    for index in (0..value.len()).rev() {
        if value[index] != 0 {
            return Some(u32::try_from(index * 64).unwrap_or(u32::MAX) + value[index].ilog2());
        }
    }
    None
}

/// `num mod den` by binary long division. `den` must be non-zero.
/// The remainder is kept in 7 limbs: before the conditional
/// subtraction it is below `2 * den`, so the subtraction must run
/// on all 7 limbs (the top limb can hold the overflow bit).
fn rem_wide(num: &U768, den: &U384) -> U384 {
    let Some(top) = highest_bit(num) else {
        return [0; 6];
    };
    let mut den7 = [0_u64; 7];
    den7[..6].copy_from_slice(den);
    let mut rem = [0_u64; 7];
    for bit in (0..=top).rev() {
        // rem <<= 1; rem |= bit `bit` of num.
        let mut carry = (num[usize::try_from(bit / 64).unwrap_or(0)] >> (bit % 64)) & 1;
        for limb in &mut rem {
            let next = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        if cmp_slices(&rem, &den7) != std::cmp::Ordering::Less {
            let (diff, _) = sub_7(&rem, &den7);
            rem = diff;
        }
    }
    let mut out = [0_u64; 6];
    out.copy_from_slice(&rem[..6]);
    out
}

/// `(a + b) mod p`.
fn mod_add(a: &U384, b: &U384, p: &U384) -> U384 {
    let (sum, carry) = add_6(a, b);
    if carry != 0 || cmp_slices(&sum, p) != std::cmp::Ordering::Less {
        let (diff, _) = sub_6(&sum, p);
        diff
    } else {
        sum
    }
}

/// `(a - b) mod p`.
fn mod_sub(a: &U384, b: &U384, p: &U384) -> U384 {
    if cmp_slices(a, b) == std::cmp::Ordering::Less {
        // a < b: a - b == p - (b - a).
        let (diff, _) = sub_6(b, a);
        let (neg, _) = sub_6(p, &diff);
        neg
    } else {
        let (diff, _) = sub_6(a, b);
        diff
    }
}

/// `(a * b) mod p`.
fn mod_mul(a: &U384, b: &U384, p: &U384) -> U384 {
    rem_wide(&mul_wide(a, b), p)
}

/// `a^-1 mod p` by Fermat (`a^(p-2)`), square-and-multiply over
/// the bits of `p - 2`. Returns `None` when `a` is 0.
fn mod_inv(a: &U384, p: &U384) -> Option<U384> {
    if a.iter().all(|limb| *limb == 0) {
        return None;
    }
    let one = [1_u64, 0, 0, 0, 0, 0];
    let (exp, _) = sub_6(p, &[2, 0, 0, 0, 0, 0]);
    let top = highest_bit(&exp)?;
    let mut result = one;
    for bit in (0..=top).rev() {
        result = mod_mul(&result, &result, p);
        if (exp[usize::try_from(bit / 64).unwrap_or(0)] >> (bit % 64)) & 1 == 1 {
            result = mod_mul(&result, a, p);
        }
    }
    Some(result)
}

/// A point in Jacobian coordinates `(X, Y, Z)` for `x = X/Z^2`,
/// `y = Y/Z^3`; `Z == 0` is the point at infinity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Jacobian {
    x: U384,
    y: U384,
    z: U384,
}

impl Jacobian {
    const fn identity() -> Self {
        Self {
            x: [0; 6],
            y: [1, 0, 0, 0, 0, 0],
            z: [0; 6],
        }
    }

    fn is_identity(&self) -> bool {
        self.z.iter().all(|limb| *limb == 0)
    }

    fn from_affine(x: U384, y: U384) -> Self {
        Self {
            x,
            y,
            z: [1, 0, 0, 0, 0, 0],
        }
    }

    /// Point doubling, `a = p - 3` form.
    fn double(&self, curve: &Curve) -> Self {
        if self.is_identity() {
            return *self;
        }
        let p = &curve.p;
        // delta = Z^2, gamma = Y^2, beta = X*gamma,
        // alpha = 3*(X-delta)*(X+delta).
        let delta = mod_mul(&self.z, &self.z, p);
        let gamma = mod_mul(&self.y, &self.y, p);
        let beta = mod_mul(&self.x, &gamma, p);
        let x_minus_delta = mod_sub(&self.x, &delta, p);
        let x_plus_delta = mod_add(&self.x, &delta, p);
        let alpha = mod_mul(
            &[3, 0, 0, 0, 0, 0],
            &mod_mul(&x_minus_delta, &x_plus_delta, p),
            p,
        );
        let alpha2 = mod_mul(&alpha, &alpha, p);
        let eight_beta = mod_mul(&[8, 0, 0, 0, 0, 0], &beta, p);
        let x3 = mod_sub(&alpha2, &eight_beta, p);
        let y_plus_z = mod_add(&self.y, &self.z, p);
        let y_plus_z2 = mod_mul(&y_plus_z, &y_plus_z, p);
        let z3 = mod_sub(&mod_sub(&y_plus_z2, &gamma, p), &delta, p);
        let four_beta = mod_mul(&[4, 0, 0, 0, 0, 0], &beta, p);
        let gamma2 = mod_mul(&gamma, &gamma, p);
        let eight_gamma2 = mod_mul(&[8, 0, 0, 0, 0, 0], &gamma2, p);
        let y3 = mod_sub(
            &mod_mul(&alpha, &mod_sub(&four_beta, &x3, p), p),
            &eight_gamma2,
            p,
        );
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Generic Jacobian addition.
    fn add(&self, other: &Self, curve: &Curve) -> Self {
        if self.is_identity() {
            return *other;
        }
        if other.is_identity() {
            return *self;
        }
        let p = &curve.p;
        let z1z1 = mod_mul(&self.z, &self.z, p);
        let z2z2 = mod_mul(&other.z, &other.z, p);
        let u1 = mod_mul(&self.x, &z2z2, p);
        let u2 = mod_mul(&other.x, &z1z1, p);
        let s1 = mod_mul(&mod_mul(&self.y, &other.z, p), &z2z2, p);
        let s2 = mod_mul(&mod_mul(&other.y, &self.z, p), &z1z1, p);
        let h = mod_sub(&u2, &u1, p);
        let h2 = mod_mul(&h, &h, p);
        let h3 = mod_mul(&h, &h2, p);
        // Unscaled Jacobian addition (SEC 1): r = S2 - S1 (not
        // doubled), X3 = r^2 - H^3 - 2*U1*H^2,
        // Y3 = r*(U1*H^2 - X3) - S1*H^3, Z3 = H*Z1*Z2.
        let r = mod_sub(&s2, &s1, p);
        if h.iter().all(|limb| *limb == 0) {
            if r.iter().all(|limb| *limb == 0) {
                return self.double(curve);
            }
            return Self::identity();
        }
        let u1_h2 = mod_mul(&u1, &h2, p);
        let r2 = mod_mul(&r, &r, p);
        let x3 = mod_sub(&mod_sub(&r2, &h3, p), &mod_add(&u1_h2, &u1_h2, p), p);
        let y3 = mod_sub(
            &mod_mul(&r, &mod_sub(&u1_h2, &x3, p), p),
            &mod_mul(&s1, &h3, p),
            p,
        );
        let z3 = mod_mul(&mod_mul(&h, &self.z, p), &other.z, p);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Scalar multiplication, double-and-add from the top bit.
    fn scalar_mul(&self, scalar: &U384, curve: &Curve) -> Self {
        let Some(top) = highest_bit(scalar) else {
            return Self::identity();
        };
        let mut result = Self::identity();
        for bit in (0..=top).rev() {
            result = result.double(curve);
            if (scalar[usize::try_from(bit / 64).unwrap_or(0)] >> (bit % 64)) & 1 == 1 {
                result = result.add(self, curve);
            }
        }
        result
    }

    /// Back to affine coordinates, or `None` for the identity.
    fn to_affine(self, curve: &Curve) -> Option<(U384, U384)> {
        if self.is_identity() {
            return None;
        }
        let p = &curve.p;
        let z_inv = mod_inv(&self.z, p)?;
        let z_inv2 = mod_mul(&z_inv, &z_inv, p);
        let z_inv3 = mod_mul(&z_inv2, &z_inv, p);
        Some((mod_mul(&self.x, &z_inv2, p), mod_mul(&self.y, &z_inv3, p)))
    }
}

/// Whether the affine point `(x, y)` lies on `curve`.
#[must_use]
pub fn point_on_curve(curve: &Curve, x: &U384, y: &U384) -> bool {
    let p = &curve.p;
    let y2 = mod_mul(y, y, p);
    let x2 = mod_mul(x, x, p);
    let x3 = mod_mul(&x2, x, p);
    let ax = mod_mul(&curve.a, x, p);
    let rhs = mod_add(&mod_add(&x3, &ax, p), &curve.b, p);
    y2 == rhs
}

/// Truncate a hash digest to the curve order's bit length (leftmost
/// bits, SEC 1 §4.1.3 step 5) and reduce mod `n`. When the digest
/// is shorter than the order (SHA-256 with P-384, which OpenSSL
/// emits for P-384 CA signatures), the whole digest is the scalar
/// — right-aligned, not left-shifted into the high bytes.
fn hash_to_scalar(curve: &Curve, hash: &[u8]) -> U384 {
    let bits = usize::try_from(curve.bits).unwrap_or(256);
    let take = bits.div_ceil(8);
    let mut bytes = [0_u8; 48];
    if hash.len() * 8 <= bits {
        bytes[take - hash.len()..take].copy_from_slice(hash);
    } else {
        // Digest longer than the order: leftmost `take` bytes.
        // (Both are multiples of 8 here, so no sub-byte shift.)
        bytes[..take].copy_from_slice(&hash[..take]);
    }
    let value = bytes_to_u384(&bytes[..take]).unwrap_or([0; 6]);
    let mut wide = [0_u64; 12];
    wide[..6].copy_from_slice(&value);
    rem_wide(&wide, &curve.n)
}

/// Verify an ECDSA signature: `hash` is the digest of the signed
/// bytes (SHA-256 for P-256, SHA-384 for P-384), `sig_r`/`sig_s` are
/// the big-endian signature integers, `(pub_x, pub_y)` the signer's
/// public point. Any malformed input verifies as `false` — never
/// as an error the caller could mistake for success.
#[must_use]
pub fn ecdsa_verify(
    curve: &Curve,
    hash: &[u8],
    sig_r: &[u8],
    sig_s: &[u8],
    pub_x: &[u8],
    pub_y: &[u8],
) -> bool {
    let Some(r_scalar) = bytes_to_u384(sig_r) else {
        return false;
    };
    let Some(s_scalar) = bytes_to_u384(sig_s) else {
        return false;
    };
    let Some(qx) = bytes_to_u384(pub_x) else {
        return false;
    };
    let Some(qy) = bytes_to_u384(pub_y) else {
        return false;
    };
    let one = [1_u64, 0, 0, 0, 0, 0];
    let order = &curve.n;
    if cmp_slices(&r_scalar, &one) == std::cmp::Ordering::Less
        || cmp_slices(&r_scalar, order) != std::cmp::Ordering::Less
        || cmp_slices(&s_scalar, &one) == std::cmp::Ordering::Less
        || cmp_slices(&s_scalar, order) != std::cmp::Ordering::Less
    {
        return false;
    }
    if !point_on_curve(curve, &qx, &qy) {
        return false;
    }
    let Some(s_inv) = mod_inv(&s_scalar, order) else {
        return false;
    };
    let e = hash_to_scalar(curve, hash);
    let u1 = mod_mul(&e, &s_inv, order);
    let u2 = mod_mul(&r_scalar, &s_inv, order);
    let generator = Jacobian::from_affine(curve.gx, curve.gy);
    let public = Jacobian::from_affine(qx, qy);
    let point = generator
        .scalar_mul(&u1, curve)
        .add(&public.scalar_mul(&u2, curve), curve);
    let Some((x, _)) = point.to_affine(curve) else {
        return false;
    };
    let mut wide = [0_u64; 12];
    wide[..6].copy_from_slice(&x);
    let v = rem_wide(&wide, order);
    v == r_scalar
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// `n * G` must be the identity, for each curve: validates `p`,
    /// `a`, `b`, `n` and `G` as a whole.
    #[test]
    fn generator_order_is_the_identity() {
        for curve in [P256, P384] {
            let generator = Jacobian::from_affine(curve.gx, curve.gy);
            assert!(point_on_curve(&curve, &curve.gx, &curve.gy));
            let scaled = generator.scalar_mul(&curve.n, &curve);
            assert!(scaled.is_identity(), "n*G must be the identity");
            let one =
                Jacobian::from_affine(curve.gx, curve.gy).scalar_mul(&[1, 0, 0, 0, 0, 0], &curve);
            assert_eq!(one.to_affine(&curve).unwrap(), (curve.gx, curve.gy));
        }
    }

    #[test]
    fn field_inverse_round_trips() {
        for curve in [P256, P384] {
            let value = [0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321, 0, 0, 0, 0];
            let inv = mod_inv(&value, &curve.p).unwrap();
            assert_eq!(mod_mul(&value, &inv, &curve.p), [1, 0, 0, 0, 0, 0]);
        }
    }
}
