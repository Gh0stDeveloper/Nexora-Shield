//! Seeded-keystream-obfuscated string literals (round 11 Fase C tarea 3,
//! re-keyed round 11 Fase A H5).
//!
//! The runtime `.so` is the bootstrap that decrypts everything and cannot
//! itself be encrypted, so any string literal compiled into it is readable
//! with `strings`: HKDF domain labels (`NexoraShield:C:derive:v1`, ...),
//! asset paths, error messages. This module is the one shared
//! obfuscation mechanism for all of them: each literal is stored XORed
//! with a position-dependent keystream, decoded only at runtime, at the
//! point of use.
//!
//! # Why not the Fase C XOR-0x5A anymore (H5, A3.1)
//!
//! The Fase C mechanism was a single-byte XOR with a fixed key (`0x5A`).
//! Red-team finding A3.1 (TEST_LOG 6621): that is reversible by a trivial
//! 6-line scan — try all 256 single-byte keys over the `strings` output
//! and every label falls out in seconds. The H5 mechanism replaces it
//! with a SplitMix64 keystream: byte `i` of a literal with seed `s` is
//! XORed with the top byte of `splitmix64(s + (i+1) * GOLDEN)`. The
//! keystream is position-dependent, so no single-byte key decodes
//! anything, and the seed is per literal, so recovering one literal's
//! keystream (by guessing that literal) says nothing about any other
//! literal's. The seeds are public salts stored next to their
//! ciphertext as `const ..._SEED: u64` — they are NOT keys, and their
//! publicity is the point: the mechanism's strength is that a generic
//! scan cannot work, not that the seed is secret.
//!
//! The generator is `work/round11/phase-e/h5-obfuscate.py`; it re-encodes
//! every stored literal from its known plaintext and asserts the seeded
//! bytes contain none of the sensitive needles. The Rust test
//! `seeded_keystream_matches_reference_vector` pins the Python/Rust
//! agreement on a fixed vector, so a keystream drift fails the suite
//! instead of silently changing every derived key.
//!
//! # Honest limits (kept from Fase C, unchanged in kind)
//!
//! This is obfuscation, not encryption. A derived key would be theater
//! — the key would sit next to the ciphertext either way — so the
//! keystream is a plain function of a public seed. What the keystream
//! buys over the single-byte XOR is that `strings` no longer finds the
//! literals AND the generic 256-key scan no longer recovers them: the
//! static cost goes from a 6-line scan to per-literal targeted work
//! (guessing the literal, or running the decode under a debugger). A
//! reverser with a debugger still reads every decoded string at
//! runtime; the goal is raising the cost of static analysis, not
//! achieving secrecy.
//!
//! The decode itself must be fenced with `std::hint::black_box` on its
//! INPUT (see `deobfuscate_seeded`): key and ciphertext are both
//! compile-time constants, so without the input fence LLVM
//! constant-folds the XOR at opt-level 3 and materializes the
//! plaintext as a vector constant in the release `.so`. A fence on the
//! output alone does NOT stop it: the folded plaintext is still
//! materialized as a vector immediate to feed the fence. Fencing the
//! input makes the loaded bytes opaque, so the XOR can only run at
//! runtime. Found by measurement on the android-runtime NDK build
//! (round 11 Fase C tarea 3); the fences cost nothing at runtime
//! (compiler barriers, not calls).
//!
//! Rules for callers (plan §5.2.3): decode at the point of use, into a
//! short-lived owned buffer (`Vec<u8>` / `String`), never into a
//! persistent plaintext string. HKDF labels decode to byte-identical
//! values, so derived keys are unchanged — `key.rs` carries a golden
//! test proving it against an independent Python HKDF computation, and
//! the content-root pin (`880dc0e8…`) proves the derivation did not move.

/// SplitMix64 golden increment: the keystream advances by this per byte.
const KEYSTREAM_GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;

/// One keystream byte: the top byte of SplitMix64 over
/// `seed + (index + 1) * GOLDEN`. Must match `keystream_byte` in
/// `work/round11/phase-e/h5-obfuscate.py` byte for byte — the
/// reference-vector test below pins the agreement.
fn keystream_byte(seed: u64, index: usize) -> u8 {
    let mut z = seed.wrapping_add(
        (index as u64)
            .wrapping_add(1)
            .wrapping_mul(KEYSTREAM_GOLDEN),
    );
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) >> 56) as u8
}

/// One stored obfuscated literal: its bytes plus its per-literal seed.
/// The seed travels with the bytes so a decode site cannot forget it
/// (and so APIs that take one argument — `RuntimeError::obfuscated`,
/// the JNI class-name decode — need no signature change). The seed is
/// a public salt, not a key; see the module docs.
#[derive(Debug, Clone, Copy)]
pub struct ObfuscatedStr {
    /// Stored (seeded-keystream) bytes.
    pub bytes: &'static [u8],
    /// Per-literal keystream seed.
    pub seed: u64,
}

impl ObfuscatedStr {
    /// Build a stored literal from its bytes and seed (const so the
    /// message table can hold `ObfuscatedStr` constants).
    #[must_use]
    pub const fn new(bytes: &'static [u8], seed: u64) -> Self {
        Self { bytes, seed }
    }

    /// Decode to bytes.
    #[must_use]
    pub fn decode(&self) -> Vec<u8> {
        deobfuscate_seeded(self.bytes, self.seed)
    }

    /// Decode to a UTF-8 string.
    #[must_use]
    pub fn decode_str(&self) -> String {
        deobfuscate_seeded_str(self.bytes, self.seed)
    }
}

/// Decode a seeded-keystream-obfuscated byte literal. The output is a
/// fresh owned buffer: the caller decides how long the plaintext lives,
/// and the stored form stays obfuscated.
///
/// The input slice is fenced with `std::hint::black_box` FIRST, and
/// the output is fenced again: key and ciphertext are both
/// compile-time constants, so without the input fence LLVM
/// constant-folds the XOR at opt-level 3 and materializes the
/// plaintext as 16-byte vector constants (`.rodata.cst16`, next to
/// the SHA-256 shuffle masks) inside the HKDF/SHA-256 callers
/// (`KeySchedule::expand`, `context_hash`, `derive_content_root`)
/// — `strings` then finds the first 16 bytes of the HKDF labels
/// (`NexoraShield:C:c`, `NexoraShield:C:d`) even though no source
/// literal holds them. A fence on the output alone does NOT stop
/// it: the folded plaintext is still materialized as a vector
/// immediate to feed the fence. Fencing the input makes the loaded
/// bytes opaque, so the XOR can only run at runtime. Found by
/// measurement on the android-runtime NDK build (round 11 Fase C
/// tarea 3). The fences cost nothing at runtime (compiler barriers,
/// not calls).
#[must_use]
pub fn deobfuscate_seeded(bytes: &[u8], seed: u64) -> Vec<u8> {
    let bytes = std::hint::black_box(bytes);
    let decoded: Vec<u8> = bytes
        .iter()
        .enumerate()
        .map(|(index, byte)| byte ^ keystream_byte(seed, index))
        .collect();
    std::hint::black_box(decoded)
}

/// Decode a seeded-keystream-obfuscated UTF-8 literal (HKDF labels,
/// asset paths, error messages). Every stored literal is ASCII by
/// construction, so each decoded byte maps to exactly one `char` and
/// the result is byte-identical to the original literal.
///
/// Same input + output `black_box` fences as `deobfuscate_seeded`
/// (see there): without the input fence the optimizer folds the
/// decode and the plaintext lands in the `.so` as a vector constant.
#[must_use]
pub fn deobfuscate_seeded_str(bytes: &[u8], seed: u64) -> String {
    let bytes = std::hint::black_box(bytes);
    let decoded: String = bytes
        .iter()
        .enumerate()
        .map(|(index, byte)| char::from(byte ^ keystream_byte(seed, index)))
        .collect();
    std::hint::black_box(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed vector computed by `work/round11/phase-e/h5-obfuscate.py`
    /// (`new` mode): `b"whitebox-key"` under seed `0x5eed_0000_0000_0064`.
    /// Pins the Python/Rust keystream agreement — a drift here would
    /// silently change every derived key, so it must fail loudly.
    const REFERENCE_SEED: u64 = 0x5eed_0000_0000_0064;
    const REFERENCE_CIPHER: &[u8] = &[
        0xb7, 0xa0, 0x25, 0xbd, 0x19, 0xa0, 0xb6, 0xfa, 0x9e, 0xff, 0x03, 0xf2,
    ];

    #[test]
    fn seeded_keystream_matches_reference_vector() {
        assert_eq!(
            deobfuscate_seeded(REFERENCE_CIPHER, REFERENCE_SEED),
            b"whitebox-key"
        );
        assert_eq!(
            deobfuscate_seeded_str(REFERENCE_CIPHER, REFERENCE_SEED),
            "whitebox-key"
        );
    }

    #[test]
    fn seeded_round_trip_is_exact() {
        for (seed, literal) in [
            (
                0x5eed_0000_0000_0001_u64,
                b"NexoraShield:C:derive:v1".as_slice(),
            ),
            (
                0x5eed_0000_0000_0002_u64,
                b"assets/nexora-shield/guard.v1".as_slice(),
            ),
            (
                0x5eed_0000_0000_0003_u64,
                b"packed DEX failed to open".as_slice(),
            ),
            (0x5eed_0000_0000_0004_u64, b"".as_slice()),
        ] {
            let encoded: Vec<u8> = literal
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ keystream_byte(seed, i))
                .collect();
            assert_eq!(deobfuscate_seeded(&encoded, seed), literal);
            assert_eq!(
                deobfuscate_seeded_str(&encoded, seed),
                String::from_utf8_lossy(literal),
            );
        }
    }

    #[test]
    fn seeded_keystream_is_position_dependent_and_per_literal() {
        // The same plaintext byte at two positions encodes differently,
        // and the same literal under two seeds encodes differently:
        // both are what the single-byte XOR could not do.
        let plain = b"aaaaaaaaaaaaaaaa";
        let seed = 0x5eed_0000_0000_0007_u64;
        let encoded: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ keystream_byte(seed, i))
            .collect();
        let mut distinct = encoded.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert!(distinct.len() > 1, "keystream must vary by position");
        let other: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ keystream_byte(seed + 1, i))
            .collect();
        assert_ne!(encoded, other, "keystream must vary by seed");
    }

    #[test]
    fn seeded_bytes_never_contain_a_plaintext_substring() {
        // With a keystream this is a per-literal property, not a
        // structural guarantee (the generator asserts the same check
        // when it emits each constant): the seeded bytes of the
        // sensitive tokens must not contain any of them.
        for (seed, literal) in [
            (
                0x5eed_0000_0000_0001_u64,
                b"NexoraShield:C:derive:v1".as_slice(),
            ),
            (
                0x5eed_0000_0000_0002_u64,
                b"NexoraShield:O1:APK-guard:v1".as_slice(),
            ),
            (
                0x5eed_0000_0000_0003_u64,
                b"nexora-shield/runtime-entry/v2".as_slice(),
            ),
            (
                0x5eed_0000_0000_0004_u64,
                b"assets/nexora-shield/guard.v1".as_slice(),
            ),
        ] {
            let encoded: Vec<u8> = literal
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ keystream_byte(seed, i))
                .collect();
            for needle in [
                b"nexora".as_slice(),
                b"Nexora",
                b"NEXORA",
                b"shield",
                b"Shield",
            ] {
                assert!(
                    !encoded.windows(needle.len()).any(|w| w == needle),
                    "seeded {literal:?} leaks {needle:?}",
                );
            }
            assert_eq!(deobfuscate_seeded(&encoded, seed), literal);
        }
    }

    #[test]
    fn single_byte_xor_scan_finds_nothing() {
        // A3.1 regression: the Fase C XOR-0x5A fell to a 6-line scan
        // that tried all 256 single-byte keys over the stored bytes.
        // The seeded keystream must survive that exact scan: no
        // single-byte key applied to any stored literal may reveal a
        // sensitive token.
        const NEEDLES: &[&[u8]] = &[
            b"nexora",
            b"Nexora",
            b"NEXORA",
            b"shield",
            b"Shield",
            b"whitebox",
            b"content-key",
            b"HKDF",
        ];
        for (seed, literal) in [
            (
                0x5eed_0000_0000_0001_u64,
                b"NexoraShield:C:derive:v1".as_slice(),
            ),
            (
                0x5eed_0000_0000_0002_u64,
                b"NexoraShield:C:context:v1".as_slice(),
            ),
            (0x5eed_0000_0000_0003_u64, b"whitebox-key".as_slice()),
            (0x5eed_0000_0000_0004_u64, b"content-key".as_slice()),
            (
                0x5eed_0000_0000_0005_u64,
                b"HKDF output length was rejected".as_slice(),
            ),
        ] {
            let encoded: Vec<u8> = literal
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ keystream_byte(seed, i))
                .collect();
            for key in 0..=u8::MAX {
                let scanned: Vec<u8> = encoded.iter().map(|b| b ^ key).collect();
                for needle in NEEDLES {
                    assert!(
                        !scanned.windows(needle.len()).any(|w| w == *needle),
                        "single-byte XOR key 0x{key:02x} recovers {needle:?} from {literal:?}",
                    );
                }
            }
        }
    }
}
