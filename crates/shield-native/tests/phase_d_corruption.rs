//! Round 10 phase D, native side: the fused corruption decision
//! reaches the poison, and only the fused decision does.
//!
//! A single test in this file on purpose: the poison is
//! process-global, so arming it here must never leak into any
//! other test process — and two tests in this binary would race
//! each other through the same flag.
//!
//! Flow: a sealed v2 `.dat` opens normally; a root-without-Frida
//! decision is applied and the open still works (the false-positive
//! guard, end to end); a fused Frida decision (maps + port) is
//! applied and every later open fails closed with the generic
//! error, twice in a row — the key is never re-derived in the
//! life of the process. A derived key buffer held across the
//! corruption point is destroyed in place by
//! `corrupt_key_material`.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_crypto::ConstantValue;
use nexora_shield_crypto::{
    derive_content_root, seal_aead, sha256, BuildIdentity, KeyDomain, KeySchedule,
};
use nexora_shield_native::{
    build_constants, content_derivation_poisoned, corrupt_key_material, open_packed_dex_v2,
    reveal_runtime_image, RuntimeApkGuard, RuntimeImage, NATIVE_CONSTANT_SLOTS,
};
use nexora_shield_rasp::{
    evaluate_tamper, CompiledPolicy, ModifiedSystemEvaluator, ModifiedSystemObservation,
    PolicySpec, RaspResponse, ResponseEngine, RiskEngine,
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
    let plain = b"dex\n035\0phase-d corruption fixture";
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
fn fused_decision_corrupts_and_root_only_decision_does_not() {
    let policy = CompiledPolicy::compile(PolicySpec::default()).expect("default policy compiles");
    let (image, sealed) = sealed_fixture();
    let certificate = [0x42_u8; 32];

    assert!(!content_derivation_poisoned());
    assert_eq!(
        open_packed_dex_v2(&image, &[certificate], &sealed, "classes.dat")
            .expect("fixture must open before any decision"),
        b"dex\n035\0phase-d corruption fixture".as_slice()
    );

    // Root without instrumentation: Magisk artifacts, unlocked
    // bootloader, permissive SELinux. Applying that decision must
    // leave the key alone — the app keeps working.
    let rooted = ModifiedSystemEvaluator::evaluate(&ModifiedSystemObservation {
        bootloader_unlocked: true,
        selinux_permissive: true,
        root_management_artifact_count: 3,
        privileged_binary_artifact_count: 2,
        ..ModifiedSystemObservation::default()
    });
    let assessment = RiskEngine::new(policy.thresholds()).evaluate(&rooted);
    let root_decision = ResponseEngine::decide_with_signals(&policy, &assessment, &rooted);
    assert_ne!(root_decision.effective_response, RaspResponse::CorruptKey);
    RuntimeApkGuard::apply_response(&root_decision);
    assert!(!content_derivation_poisoned());
    assert_eq!(
        open_packed_dex_v2(&image, &[certificate], &sealed, "classes.dat")
            .expect("root alone must not break the open"),
        b"dex\n035\0phase-d corruption fixture".as_slice()
    );

    // A derived key buffer held across the corruption point is
    // destroyed in place (zeroed, then deterministic garbage).
    let constants = build_constants(&image).expect("constants");
    let identity = BuildIdentity::new("com.example.app", "build-1").expect("identity");
    let root = derive_content_root(&certificate, &constants, &identity).expect("root");
    let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
    let mut held_key = schedule
        .content_key_for(KeyDomain::DexUnit, "classes.dat")
        .expect("content key")
        .to_vec();
    let held_before = held_key.clone();
    corrupt_key_material(&mut held_key);
    assert_ne!(held_key, held_before);
    assert_ne!(held_key, vec![0u8; held_key.len()]);

    // Fused Frida evidence: agent in maps + default port. The
    // decision must be CorruptKey, and applying it must poison
    // the process for good.
    let (_, _, fused_decision) = evaluate_tamper(
        &policy,
        &nexora_shield_rasp::FridaObservation {
            maps_text: "7f100000-7f200000 r-xp 00000000 00:00 0 /data/local/tmp/frida-agent-64.so\n"
                .to_owned(),
            status_text: "TracerPid:\t0\n".to_owned(),
            tcp_text: "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 0000000000000000 100 0 0 10 0\n".to_owned(),
            ..nexora_shield_rasp::FridaObservation::default()
        },
    );
    assert_eq!(fused_decision.effective_response, RaspResponse::CorruptKey);
    RuntimeApkGuard::apply_response(&fused_decision);
    assert!(content_derivation_poisoned());

    // Every later open fails closed with the generic error — the
    // app fails as if its data were corrupt, naming no check.
    let error = open_packed_dex_v2(&image, &[certificate], &sealed, "classes.dat")
        .expect_err("a poisoned derivation must fail closed");
    assert_eq!(error.to_string(), "packed DEX failed to open");
    // And again: the key is never re-derived in this process.
    let error = open_packed_dex_v2(&image, &[certificate], &sealed, "classes.dat")
        .expect_err("a poisoned derivation must keep failing");
    assert_eq!(error.to_string(), "packed DEX failed to open");

    // The sealed runtime image is poisoned too.
    let mut sealed_image =
        RuntimeImage::new(BuildIdentity::new("com.example.app", "build-1").expect("identity"))
            .expect("image");
    sealed_image
        .protect_string(0, "phase-d image fixture")
        .expect("protect string");
    let error = reveal_runtime_image(&sealed_image, &[certificate])
        .expect_err("a poisoned derivation must fail the image reveal");
    assert_eq!(error.to_string(), "sealed runtime image failed to open");
}
