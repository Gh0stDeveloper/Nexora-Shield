//! LEGACY keyless obfuscation for stored String entries (option B).
//!
//! Pedro's O1 direction supersedes this: new builds seal entries
//! with real AEAD (`crate::sealed::seal_string_entry`, root locally
//! derived or server-delivered) and must not write this form. This
//! module stays only so already-shipped keyless images keep
//! opening; the sealed path never falls back to it.
//!
//! The shipped `.so` must not contain protected strings in plaintext:
//! the final verification sweep (`verify_payloads`) fails the build if
//! any protected string (any encoding, eight bytes or longer) is
//! recoverable from the final APK. But option B forbids keys, so the
//! stored form cannot be encryption. The stored form is therefore the
//! plaintext XORed with the entry's own SHA-256 integrity digest,
//! repeated cyclically. The digest is public — it ships in the image
//! beside the entry — so this is OBFUSCATION, not encryption: it
//! defeats plaintext scans (`strings`, grep, the final verification
//! sweep) and nothing more. A determined analyst with the `.so` can
//! reverse it; that limit is stated here and in the round-4 plan, not
//! hidden.
//!
//! What the transform does guarantee:
//! * the plaintext encodings the final sweep looks for (UTF-8,
//!   UTF-16LE, MUTF-8) do not occur in the stored bytes — the pad is
//!   effectively random, so a stored byte equals its plaintext byte
//!   only where a digest byte happens to be zero;
//! * tampering with the stored bytes breaks the digest check over the
//!   recovered plaintext, so a mutated entry fails closed at load time
//!   (the native runtime reveals the entry in the generated `image()`,
//!   before `validate()` verifies its digest);
//! * the transform is an involution (XOR), so obscuring and revealing
//!   are the same operation, and no separate decode path can drift.
//!
//! Only String entries are stored this way. VM programs already carry
//! a per-build opcode permutation, constants are typed numeric values,
//! and resource entries carry binding metadata, not secrets — none of
//! them is a plaintext string the final sweep protects.

/// Obscure a String entry's plaintext for storage in the shipped
/// library: each byte XORed with the entry's SHA-256 integrity digest,
/// repeated cyclically. Keyless by construction — the pad is the public
/// digest, not a secret.
#[must_use]
pub fn obscure_entry_bytes(digest: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    plaintext
        .iter()
        .enumerate()
        .map(|(index, byte)| byte ^ digest[index % digest.len()])
        .collect()
}

/// Reveal a stored String entry: the same XOR, applied to the stored
/// bytes with the same digest. The returned bytes are the recovered
/// plaintext — treat them as sensitive.
#[must_use]
pub fn reveal_entry_bytes(digest: &[u8; 32], stored: &[u8]) -> Vec<u8> {
    obscure_entry_bytes(digest, stored)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest_of(seed: u8) -> [u8; 32] {
        let mut digest = [0u8; 32];
        let mut value = seed;
        for byte in &mut digest {
            *byte = value;
            value = value.wrapping_add(7);
        }
        digest
    }

    #[test]
    fn obscure_and_reveal_round_trip() {
        let digest = digest_of(0x5a);
        for plaintext in [
            b"".as_slice(),
            b"a",
            b"fixture-token",
            b"api.fixture.nexora.dev",
            b"Welcome to the Nexora Shield fixture",
            "héllo wörld — ünïcode".as_bytes(),
            &[
                0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35,
            ][..],
        ] {
            assert_eq!(
                reveal_entry_bytes(&digest, &obscure_entry_bytes(&digest, plaintext)),
                plaintext
            );
        }
    }

    #[test]
    fn obscured_bytes_hide_the_plaintext_encodings() {
        // The exact property the final verification sweep checks: none
        // of the string's encodings (UTF-8, UTF-16LE, MUTF-8) may occur
        // in the stored bytes.
        let digest = digest_of(0xa5);
        for value in [
            "api.fixture.nexora.dev",
            "Welcome to the Nexora Shield fixture",
            "fixture-token",
        ] {
            let stored = obscure_entry_bytes(&digest, value.as_bytes());
            assert_ne!(stored, value.as_bytes());
            let utf16le: Vec<u8> = value.encode_utf16().flat_map(u16::to_le_bytes).collect();
            for encoding in [value.as_bytes().to_vec(), utf16le] {
                assert!(
                    !stored
                        .windows(encoding.len())
                        .any(|window| window == encoding.as_slice()),
                    "plaintext encoding of {value:?} still recoverable from stored bytes"
                );
            }
        }
    }

    #[test]
    fn different_digests_give_different_stored_bytes() {
        let plaintext = b"api.fixture.nexora.dev";
        assert_ne!(
            obscure_entry_bytes(&digest_of(0x11), plaintext),
            obscure_entry_bytes(&digest_of(0x22), plaintext)
        );
    }
}
