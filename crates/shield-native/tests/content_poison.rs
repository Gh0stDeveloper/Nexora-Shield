//! Phase-D poison hook (prepared in piece A3, decision owned by
//! phase D): once `poison_content_derivation` is called, every v2
//! open fails closed for the life of the process and the flag
//! cannot be cleared.
//!
//! These tests live in their own test binary on purpose: the
//! poison is process-global, so arming it here must never leak
//! into the `content_decrypt` test binary (or any other test
//! process).
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_crypto::ConstantValue;
use nexora_shield_crypto::{
    derive_content_root, seal_aead, sha256, BuildIdentity, KeyDomain, KeySchedule,
};
use nexora_shield_native::{
    build_constants, content_derivation_poisoned, open_packed_dex_v2, poison_content_derivation,
    reveal_runtime_image, RuntimeImage, IMAGE_REVEAL_FAILURE, NATIVE_CONSTANT_SLOTS, OPEN_FAILURE,
};

fn sealed_fixture() -> (RuntimeImage, Vec<u8>) {
    let mut image =
        RuntimeImage::new(BuildIdentity::new("com.example.app", "build-1").expect("identity"))
            .expect("image");
    for (index, slot) in NATIVE_CONSTANT_SLOTS.iter().enumerate() {
        image
            .protect_constant(
                *slot,
                &ConstantValue::I64(i64::from_le_bytes(
                    [0x11_u64, 0x22, 0x33, 0x44][index].to_le_bytes(),
                )),
            )
            .expect("bind native constant word");
    }
    let constants = build_constants(&image).expect("constants");
    let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
    let root = derive_content_root(&[0x42_u8; 32], &constants, &identity).expect("root");
    let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
    let plain = b"dex\n035\0poison hook fixture";
    let key = schedule
        .content_key_for(KeyDomain::DexUnit, "classes.dat")
        .expect("content key");
    let salt = schedule
        .salt_for(KeyDomain::DexUnit, "classes.dat")
        .expect("salt");
    let nonce = schedule
        .nonce_for(KeyDomain::DexUnit, "classes.dat", &sha256(plain))
        .expect("nonce");
    let mut aad = Vec::new();
    aad.extend_from_slice(b"NXPK0002");
    aad.push(2);
    aad.extend_from_slice(&salt);
    aad.extend_from_slice(&(11_u64).to_le_bytes());
    aad.extend_from_slice(b"classes.dat");
    aad.extend_from_slice(
        &u32::try_from(plain.len())
            .expect("fixture fits in u32")
            .to_le_bytes(),
    );
    let body = seal_aead(&key, &nonce, &aad, plain).expect("seal");
    let mut sealed = Vec::new();
    sealed.extend_from_slice(b"NXPK0002");
    sealed.push(2);
    sealed.extend_from_slice(&salt);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(
        &u32::try_from(plain.len())
            .expect("fixture fits in u32")
            .to_le_bytes(),
    );
    let mut fnv: u32 = 0x811c_9dc5;
    for &byte in plain {
        fnv ^= u32::from(byte);
        fnv = fnv.wrapping_mul(0x0100_0193);
    }
    sealed.extend_from_slice(&fnv.to_le_bytes());
    sealed.extend_from_slice(&body);
    (image, sealed)
}

#[test]
fn poison_blocks_a_valid_open_and_cannot_be_cleared() {
    let (image, sealed) = sealed_fixture();
    assert!(!content_derivation_poisoned());
    assert_eq!(
        open_packed_dex_v2(&image, &[[0x42_u8; 32]], &sealed, "classes.dat")
            .expect("fixture must open before poisoning"),
        b"dex\n035\0poison hook fixture".as_slice()
    );
    poison_content_derivation();
    assert!(content_derivation_poisoned());
    let error = open_packed_dex_v2(&image, &[[0x42_u8; 32]], &sealed, "classes.dat")
        .expect_err("a poisoned derivation must fail closed");
    assert_eq!(error.to_string(), OPEN_FAILURE);
    // Arming twice changes nothing, and there is no un-poison:
    // the flag stays set for the life of the process.
    poison_content_derivation();
    assert!(content_derivation_poisoned());
    assert!(open_packed_dex_v2(&image, &[[0x42_u8; 32]], &sealed, "classes.dat").is_err());
}

#[test]
fn poison_blocks_image_reveal() {
    // The phase-D poison refuses every derivation, including the
    // image reveal: a sealed image never opens in a poisoned
    // process, and the failure names the sealed image, not the DEX.
    let mut image =
        RuntimeImage::new(BuildIdentity::new("com.example.app", "build-1").expect("identity"))
            .expect("image");
    image
        .protect_string(0, "poison hook image fixture")
        .expect("protect string");
    let constants = build_constants(&image).expect("constants");
    let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
    let root = derive_content_root(&[0x42_u8; 32], &constants, &identity).expect("root");
    let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
    image.seal_entries(&schedule).expect("seal");
    assert_eq!(
        reveal_runtime_image(&image, &[[0x42_u8; 32]])
            .expect("image must reveal before poisoning")
            .decrypt_string(0)
            .expect("string")
            .as_str(),
        "poison hook image fixture"
    );
    poison_content_derivation();
    let error = reveal_runtime_image(&image, &[[0x42_u8; 32]])
        .expect_err("a poisoned derivation must fail the image reveal closed");
    assert_eq!(error.to_string(), IMAGE_REVEAL_FAILURE);
}
