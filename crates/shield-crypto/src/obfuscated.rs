//! XOR-obfuscated string literals (round 11 Fase C tarea 3).
//!
//! The runtime `.so` is the bootstrap that decrypts everything and cannot
//! itself be encrypted, so any string literal compiled into it is readable
//! with `strings`: HKDF domain labels (`NexoraShield:C:derive:v1`, ...),
//! asset paths, error messages. This module is the one shared
//! obfuscation mechanism for all of them: a single-byte XOR with a fixed
//! key, decoded only at runtime, at the point of use.
//!
//! The mechanism is the same one task 2 introduced for the JNI class
//! name (`decode_obfuscated`, XOR 0x5A, in `jni_onload.rs`); it now lives
//! here so every crate linked into the `.so` can use it (`shield-crypto`
//! is already a dependency of `shield-native`, and `shield-integrity`
//! gains it for the same reason).
//!
//! Honest limits, kept from task 2: this is obfuscation, not encryption.
//! A derived key would be theater — the key would sit next to the
//! ciphertext either way — so the key is a plain constant. What the XOR
//! buys is that `strings` no longer finds the literals, and a single-byte
//! XOR with a nonzero key has one hard guarantee: no window of the
//! ciphertext can equal a window of the plaintext (that would need
//! `plain[i] ^ KEY == plain[i]`), so an obfuscated constant can never
//! leak the literal it hides, or any substring of it. That guarantee
//! covers the *stored* form only: the decode itself must be fenced
//! with `std::hint::black_box` on its INPUT (see `deobfuscate`),
//! because the optimizer otherwise folds the constant XOR and
//! materializes the plaintext as a vector constant in the release
//! `.so`. A reverser with a debugger still reads every decoded
//! string at runtime; the goal is raising the cost of static
//! analysis, not achieving secrecy.
//!
//! Rules for callers (plan §5.2.3): decode at the point of use, into a
//! short-lived owned buffer (`Vec<u8>` / `String`), never into a
//! persistent plaintext string. HKDF labels decode to byte-identical
//! values, so derived keys are unchanged — `key.rs` carries a golden
//! test proving it against an independent Python HKDF computation.

/// XOR key for every obfuscated literal. Kept identical to task 2's
/// `OBFUSCATION_KEY` so there is exactly one key to audit.
pub const OBFUSCATION_KEY: u8 = 0x5A;

/// Decode an XOR-obfuscated byte literal. The output is a fresh owned
/// buffer: the caller decides how long the plaintext lives, and the
/// stored form stays obfuscated.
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
pub fn deobfuscate(bytes: &[u8]) -> Vec<u8> {
    let bytes = std::hint::black_box(bytes);
    let decoded: Vec<u8> = bytes.iter().map(|byte| byte ^ OBFUSCATION_KEY).collect();
    std::hint::black_box(decoded)
}

/// Decode an XOR-obfuscated UTF-8 literal (HKDF labels, asset paths,
/// error messages). Every stored literal is ASCII by construction, so
/// each decoded byte maps to exactly one `char` and the result is
/// byte-identical to the original literal.
///
/// Same input + output `black_box` fences as `deobfuscate` (see
/// there): without the input fence the optimizer folds the decode
/// and the plaintext lands in the `.so` as a vector constant.
#[must_use]
pub fn deobfuscate_str(bytes: &[u8]) -> String {
    let bytes = std::hint::black_box(bytes);
    let decoded: String = bytes
        .iter()
        .map(|byte| char::from(byte ^ OBFUSCATION_KEY))
        .collect();
    std::hint::black_box(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_round_trip_is_exact() {
        for literal in [
            b"NexoraShield:C:derive:v1".as_slice(),
            b"assets/nexora-shield/guard.v1".as_slice(),
            b"packed DEX failed to open".as_slice(),
            b"".as_slice(),
        ] {
            assert_eq!(deobfuscate(&deobfuscate(literal)), literal);
            assert_eq!(
                deobfuscate_str(
                    &literal
                        .iter()
                        .map(|b| b ^ OBFUSCATION_KEY)
                        .collect::<Vec<u8>>()
                ),
                String::from_utf8_lossy(literal),
            );
        }
    }

    #[test]
    fn obfuscated_bytes_never_contain_a_plaintext_substring() {
        // Single-byte XOR with a nonzero key cannot produce the
        // plaintext (or any of its substrings) in the ciphertext:
        // `plain[i] ^ KEY == plain[i]` would need `KEY == 0`.
        // The test pins the property for the sensitive tokens anyway.
        for literal in [
            b"NexoraShield:C:derive:v1".as_slice(),
            b"NexoraShield:O1:APK-guard:v1".as_slice(),
            b"nexora-shield/runtime-entry/v2".as_slice(),
            b"assets/nexora-shield/guard.v1".as_slice(),
        ] {
            let obfuscated: Vec<u8> = literal.iter().map(|b| b ^ OBFUSCATION_KEY).collect();
            for needle in [
                b"nexora".as_slice(),
                b"Nexora",
                b"NEXORA",
                b"shield",
                b"Shield",
            ] {
                assert!(
                    !obfuscated.windows(needle.len()).any(|w| w == needle),
                    "obfuscated {literal:?} leaks {needle:?}",
                );
            }
            assert_eq!(deobfuscate(&obfuscated), literal);
        }
    }
}
