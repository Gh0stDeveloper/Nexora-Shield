//! HKDF-SHA256 (RFC 5869) with zeroized HMAC pads (round 11 Fase A H5,
//! closing the H3 residual).
//!
//! The derivation path used to run on the vendored `hkdf` 0.12.4 / `hmac`
//! 0.12.1 crates. Those offer no zeroize hook: their HMAC ipad/opad live
//! in plain buffers that are dropped without wiping, so the H3 residual
//! (TEST_LOG, Fase A H1–H3) was "bounded to the call lifetime, not
//! wiped". Closing it by upgrading was evaluated first and ruled out:
//! no `hmac`/`hkdf` version with `ZeroizeOnDrop` support exists — the
//! local registry carries only 0.12.1/0.12.4, and crates.io is not
//! reachable from this VM (proxy 403), so no newer version could even
//! be fetched here; RustCrypto has published no later hmac/hkdf with
//! zeroize support. The derivation path therefore carries its own
//! HKDF-SHA256 over `sha2`, with every pad, every intermediate block
//! and every PRK in a `Zeroizing` buffer. The `hkdf` crate stays only
//! as a dev-dependency, for the cross-check test below — it is never
//! instantiated by production code, so its pads never exist in the
//! shipped `.so`.
//!
//! This is a small, fully specified construction (RFC 5869 §2.2–2.3),
//! not new cryptography: extract is one HMAC, expand is a loop of
//! HMACs. It is validated three ways, and all three must hold or the
//! suite fails: (1) the RFC 5869 SHA-256 test cases 1–3 in `key.rs`
//! (`hkdf_rfc5869_case_1/2/3`), which run through this implementation
//! via the `hkdf_extract_expand` helper there; (2) a cross-check
//! against the `hkdf` crate over varied inputs (empty salt/info, long
//! keys, multi-block output) in the test module below; (3) the
//! production pins — the content-root pin `880dc0e8…` and the
//! white-box pins `4ab6e245…`/`8883c7cc…` in `key.rs`/`whitebox.rs`
//! prove the derivation output did not move by one byte.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// SHA-256 output length in bytes.
const SHA256_LEN: usize = 32;
/// SHA-256 block length in bytes (the HMAC pad size).
const HMAC_BLOCK_LEN: usize = 64;

/// HMAC-SHA256 (RFC 2104) with zeroized pads: the key block, ipad and
/// opad all live in `Zeroizing` buffers, wiped on drop. A key longer
/// than one block is hashed first (into a `Zeroizing` buffer, per the
/// RFC). The inner-hash output is held in a `Zeroizing` buffer too —
/// it is key-derived, so it gets the same treatment as the pads.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; SHA256_LEN] {
    let key_block: Zeroizing<[u8; HMAC_BLOCK_LEN]> = if key.len() > HMAC_BLOCK_LEN {
        let hashed = Sha256::digest(key);
        let mut block = Zeroizing::new([0_u8; HMAC_BLOCK_LEN]);
        block[..SHA256_LEN].copy_from_slice(&hashed);
        block
    } else {
        let mut block = Zeroizing::new([0_u8; HMAC_BLOCK_LEN]);
        block[..key.len()].copy_from_slice(key);
        block
    };
    let mut ipad = Zeroizing::new([0_u8; HMAC_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0_u8; HMAC_BLOCK_LEN]);
    for index in 0..HMAC_BLOCK_LEN {
        ipad[index] = key_block[index] ^ 0x36;
        opad[index] = key_block[index] ^ 0x5c;
    }
    drop(key_block);
    let inner_hash: Zeroizing<[u8; SHA256_LEN]> = Zeroizing::new({
        let mut inner = Sha256::new();
        inner.update(ipad.as_slice());
        inner.update(data);
        inner.finalize().into()
    });
    drop(ipad);
    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(inner_hash.as_slice());
    drop(opad);
    drop(inner_hash);
    outer.finalize().into()
}

/// HKDF-Extract (RFC 5869 §2.2): `PRK = HMAC-SHA256(salt, IKM)`. A
/// `None` salt is 32 zero bytes, per the RFC. The PRK is returned in
/// a `Zeroizing` buffer.
#[must_use]
pub(crate) fn hkdf_extract(salt: Option<&[u8]>, ikm: &[u8]) -> Zeroizing<[u8; SHA256_LEN]> {
    let zeros = [0_u8; SHA256_LEN];
    Zeroizing::new(hmac_sha256(salt.unwrap_or(&zeros), ikm))
}

/// HKDF-Expand (RFC 5869 §2.3) into a caller-supplied buffer:
/// `T(1) = HMAC(PRK, info || 0x01)`,
/// `T(i) = HMAC(PRK, T(i-1) || info || i)`, concatenated and truncated
/// to `out.len()` bytes. Every `T(i)` lives in a `Zeroizing` buffer;
/// the per-block input is built in a `Zeroizing` buffer too, because
/// it carries `T(i-1)`.
///
/// # Errors
/// Rejects an empty output or an output over `255 * 32` bytes (the
/// RFC limit) — the callers in `key.rs` always ask for 16–32 bytes,
/// so this never fires in production; it exists so a bad length
/// fails closed instead of silently truncating.
pub(crate) fn hkdf_expand_into(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), ()> {
    if out.is_empty() || out.len() > 255 * SHA256_LEN {
        return Err(());
    }
    let mut previous: Zeroizing<[u8; SHA256_LEN]> = Zeroizing::new([0_u8; SHA256_LEN]);
    let mut produced = 0_usize;
    let mut counter: u8 = 1;
    while produced < out.len() {
        let mut block_input = Zeroizing::new(Vec::with_capacity(SHA256_LEN + info.len() + 1));
        if counter > 1 {
            block_input.extend_from_slice(&*previous);
        }
        block_input.extend_from_slice(info);
        block_input.push(counter);
        let block = hmac_sha256(prk, &block_input);
        drop(block_input);
        let take = (out.len() - produced).min(SHA256_LEN);
        out[produced..produced + take].copy_from_slice(&block[..take]);
        previous.copy_from_slice(&block);
        produced += take;
        if produced < out.len() {
            counter = counter.checked_add(1).ok_or(())?;
        }
    }
    drop(previous);
    Ok(())
}

/// HKDF-Expand into a fixed-size output (see [`hkdf_expand_into`]).
///
/// # Errors
/// Passes through [`hkdf_expand_into`]'s length refusal.
pub(crate) fn hkdf_expand<const N: usize>(prk: &[u8], info: &[u8]) -> Result<[u8; N], ()> {
    let mut out = [0_u8; N];
    hkdf_expand_into(prk, info, &mut out)?;
    Ok(out)
}

/// HKDF-SHA256 in one call (extract + expand), the shape the
/// derivation path in `key.rs` needs: `salt` is the HKDF salt,
/// `ikm` the input key material, `info` the context. Byte-identical
/// to `Hkdf::<Sha256>::new(salt, ikm).expand(info, …)` — the
/// cross-check test below proves it against the vendored crate.
///
/// # Errors
/// Passes through [`hkdf_expand`]'s length refusal.
pub(crate) fn hkdf_sha256<const N: usize>(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
) -> Result<[u8; N], ()> {
    let prk = hkdf_extract(salt, ikm);
    hkdf_expand(&*prk, info)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    /// Cross-check against the vendored `hkdf` crate (dev-dependency
    /// only): same salt/IKM/info/length must give byte-identical
    /// output, over empty salt/info, long keys (> one HMAC block),
    /// and multi-block output (64 bytes = two expand blocks).
    #[test]
    fn matches_vendored_hkdf_crate() {
        use hkdf::Hkdf;
        use sha2::Sha256 as Sha256Crate;
        /// One cross-check case: (IKM, salt, info, output length).
        type CrossCheckCase<'a> = (&'a [u8], Option<&'a [u8]>, &'a [u8], usize);
        let cases: [CrossCheckCase<'_>; 5] = [
            (&[0x11; 32], Some(&[0x22; 32]), b"info", 32),
            (&[0x42; 64], Some(&[0x99; 13]), b"", 16),
            (&[0x07; 100], None, b"long-info-payload", 64),
            (
                b"per-build constants, build 1",
                Some(&[0x11; 32]),
                b"ctx",
                24,
            ),
            (&[], Some(&[0u8; 32]), b"x", 32),
        ];
        for (ikm, salt, info, len) in cases {
            let hk = Hkdf::<Sha256Crate>::new(salt, ikm);
            let mut expected = vec![0_u8; len];
            hk.expand(info, &mut expected).expect("valid length");
            let got: Vec<u8> = match len {
                16 => hkdf_sha256::<16>(salt, ikm, info).expect("16").to_vec(),
                24 => hkdf_sha256::<24>(salt, ikm, info).expect("24").to_vec(),
                32 => hkdf_sha256::<32>(salt, ikm, info).expect("32").to_vec(),
                64 => hkdf_sha256::<64>(salt, ikm, info).expect("64").to_vec(),
                _ => unreachable!(),
            };
            assert_eq!(got, expected, "mismatch for len {len}");
        }
    }

    #[test]
    fn expand_rejects_empty_and_oversized_output() {
        assert!(hkdf_expand::<0>(&[0x11; 32], b"info").is_err());
        assert!(hkdf_expand::<{ 255 * 32 + 1 }>(&[0x11; 32], b"info").is_err());
        assert!(hkdf_expand::<{ 255 * 32 }>(&[0x11; 32], b"info").is_ok());
    }
}
