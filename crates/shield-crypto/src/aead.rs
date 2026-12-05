//! Raw XChaCha20-Poly1305 AEAD for callers that own their own header
//! format (round 10 phase A: the `.dat` v2 packer and the sealed
//! runtime-image entries). The sealed containers in `container.rs`
//! keep their own `NSC1` envelope; these helpers expose only the
//! cipher, so a caller can bind its own associated data.
//!
//! The key is a 32-byte `Zeroizing` buffer supplied by the caller (a
//! content key derived from a [`crate::KeySchedule`]); it is never
//! copied out of this module except into the cipher itself.

use crate::error::{DataProtectionError, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

/// Seal `plaintext` under `key`/`nonce` with `aad` bound into the tag.
/// The returned bytes are `ciphertext || tag` (16-byte tag appended).
/// # Errors
/// Fails only when the cipher refuses (never for valid key/nonce sizes).
pub fn seal_aead(
    key: &Zeroizing<[u8; 32]>,
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| DataProtectionError::AuthenticationFailed)
}

/// Open `ciphertext` (with its appended 16-byte tag) under `key`/
/// `nonce`, verifying the tag against `aad`. Any changed byte — in the
/// ciphertext, the tag, or the associated data — fails closed; a
/// failure never yields silently corrupted plaintext.
/// # Errors
/// Returns [`DataProtectionError::AuthenticationFailed`] on any tag or
/// format mismatch.
pub fn open_aead(
    key: &Zeroizing<[u8; 32]>,
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| DataProtectionError::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use zeroize::Zeroizing;

    #[test]
    fn aead_round_trip_and_tamper_fails_closed() {
        let key = Zeroizing::new([7_u8; 32]);
        let nonce = [3_u8; 24];
        let aad = b"test-aad";
        let plaintext = b"dex\n035\0secret dex bytes";
        let sealed = seal_aead(&key, &nonce, aad, plaintext).expect("seal");
        assert_ne!(sealed, plaintext);
        assert_eq!(
            open_aead(&key, &nonce, aad, &sealed).expect("open"),
            plaintext
        );
        let mut tampered = sealed.clone();
        tampered[0] ^= 0xff;
        assert!(open_aead(&key, &nonce, aad, &tampered).is_err());
        let mut tampered_tag = sealed.clone();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x01;
        assert!(open_aead(&key, &nonce, aad, &tampered_tag).is_err());
        assert!(open_aead(&key, &nonce, b"other-aad", &sealed).is_err());
        let mut wrong_nonce = nonce;
        wrong_nonce[0] ^= 0x01;
        assert!(open_aead(&key, &wrong_nonce, aad, &sealed).is_err());
    }

    #[test]
    fn aead_round_trip_per_unit_with_derived_keys() {
        use crate::key::{derive_content_root, sha256, BuildIdentity, KeyDomain, KeySchedule};

        let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
        let cert = [0x42_u8; 32];
        let root = derive_content_root(&cert, b"per-build constants", &identity).expect("root");
        let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");

        let units = [
            ("classes.dat", b"dex\n035\0first dex unit bytes".as_slice()),
            (
                "classes2.dat",
                b"dex\n035\0second dex unit bytes".as_slice(),
            ),
        ];
        let mut sealed: Vec<(Vec<u8>, [u8; 24])> = Vec::new();
        for (name, plaintext) in units {
            let key = schedule
                .content_key_for(KeyDomain::DexUnit, name)
                .expect("content key");
            let nonce = schedule
                .nonce_for(KeyDomain::DexUnit, name, &sha256(plaintext))
                .expect("nonce");
            let aad = format!("NXPK0002:{name}").into_bytes();
            let ciphertext = seal_aead(&key, &nonce, &aad, plaintext).expect("seal");
            assert_ne!(ciphertext, plaintext);
            let opened = open_aead(&key, &nonce, &aad, &ciphertext).expect("open");
            assert_eq!(opened, plaintext);
            sealed.push((ciphertext, nonce));
        }

        // Cross-unit open fails: the key of classes2.dat never opens
        // classes.dat, and vice versa.
        let key_classes = schedule
            .content_key_for(KeyDomain::DexUnit, "classes.dat")
            .expect("classes key");
        let key_classes2 = schedule
            .content_key_for(KeyDomain::DexUnit, "classes2.dat")
            .expect("classes2 key");
        let aad_classes = b"NXPK0002:classes.dat".as_slice();
        let aad_classes2 = b"NXPK0002:classes2.dat".as_slice();
        assert!(open_aead(&key_classes2, &sealed[0].1, aad_classes, &sealed[0].0).is_err());
        assert!(open_aead(&key_classes, &sealed[1].1, aad_classes2, &sealed[1].0).is_err());

        // A different signing certificate derives a different root and
        // different content keys: the sealed units no longer open.
        let mut other_cert = cert;
        other_cert[0] ^= 0x01;
        let other_root = derive_content_root(
            &other_cert,
            b"per-build constants",
            &BuildIdentity::new("com.example.app", "build-1").expect("identity"),
        )
        .expect("other root");
        let other_schedule = KeySchedule::new(
            other_root.as_ref(),
            BuildIdentity::new("com.example.app", "build-1").expect("identity"),
        )
        .expect("other schedule");
        let other_key = other_schedule
            .content_key_for(KeyDomain::DexUnit, "classes.dat")
            .expect("other key");
        assert_ne!(key_classes.as_ref(), other_key.as_ref());
        assert!(open_aead(&other_key, &sealed[0].1, aad_classes, &sealed[0].0).is_err());

        // The runtime-image domain never opens a DEX unit either.
        let image_key = schedule
            .content_key_for(KeyDomain::RuntimeImage, "classes.dat")
            .expect("image key");
        assert!(open_aead(&image_key, &sealed[0].1, aad_classes, &sealed[0].0).is_err());
    }
}
