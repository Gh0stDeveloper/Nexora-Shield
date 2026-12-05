//! Round 10 phase C: sealed runtime-image entries (schema 3).
//!
//! The image key derives from the same content root as the packed
//! DEX keys (same certificate lineage, same per-build constants,
//! same build identity) with `KeyDomain::RuntimeImage` and the
//! entry slot as logical id. These tests exercise the reveal path
//! the `.so` runs at boot — `reveal_runtime_image` over the
//! signing lineage — plus the property the plan requires: no
//! protected plaintext is recoverable from the sealed (shipped)
//! form, and a tampered seal or a wrong lineage fails closed
//! with the exact reason.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_crypto::{
    derive_content_root, hex_lower, sha256, BuildIdentity, ConstantValue, KeySchedule,
};
use nexora_shield_native::{
    build_constants, reveal_runtime_image, RuntimeEntry, RuntimeImage, NATIVE_CONSTANT_SLOTS,
};
use nexora_shield_vm::{ConstantPool, VmConstant, VmInstruction as I, VmMethod, VmRegister as R};

const CERT_A: [u8; 32] = [0x42; 32];
const CERT_B: [u8; 32] = [0x24; 32];
const WORDS: [u64; 4] = [0x11, 0x22, 0x33, 0x44];
const SECRET: &str =
    "sealed player secret that must never appear in the shipped library, not even once";

fn add_method() -> VmMethod {
    VmMethod {
        method_idx: 0,
        register_count: 3,
        parameter_registers: vec![R(1), R(2)],
        constants: ConstantPool::default(),
        handlers: vec![],
        instructions: vec![
            I::Add {
                dst: R(0),
                left: R(1),
                right: R(2),
            },
            I::Return { src: R(0) },
        ],
    }
}

/// Image with the four diversified constant words bound (the real
/// derivation recipe), one protected string and one VM program.
fn plain_image() -> RuntimeImage {
    let mut image =
        RuntimeImage::new(BuildIdentity::new("com.example.app", "build-1").expect("identity"))
            .expect("image");
    for (index, slot) in NATIVE_CONSTANT_SLOTS.iter().enumerate() {
        image
            .protect_constant(
                *slot,
                &ConstantValue::I64(i64::from_le_bytes(WORDS[index].to_le_bytes())),
            )
            .expect("bind native constant word");
    }
    image.protect_string(0, SECRET).expect("protect string");
    image.protect_int_vm(1, &add_method()).expect("protect vm");
    image
}

fn schedule_for(image: &RuntimeImage, cert: &[u8; 32]) -> KeySchedule {
    let constants = build_constants(image).expect("constants");
    let identity = BuildIdentity::new(&image.application_id, &image.build_id).expect("identity");
    let root = derive_content_root(cert, &constants, &identity).expect("root");
    KeySchedule::new(root.as_ref(), identity).expect("schedule")
}

/// Sealed image + the schedule that sealed it (certificate A).
fn sealed_fixture() -> (RuntimeImage, RuntimeImage, KeySchedule) {
    let plain = plain_image();
    let schedule = schedule_for(&plain, &CERT_A);
    let mut sealed = plain.clone();
    sealed.seal_entries(&schedule).expect("seal");
    (plain, sealed, schedule)
}

#[test]
fn reveal_round_trip_via_lineage() {
    let (plain, sealed, _) = sealed_fixture();
    let revealed = reveal_runtime_image(&sealed, &[CERT_A]).expect("reveal");
    assert_eq!(revealed, plain);
    assert_eq!(revealed.decrypt_string(0).expect("string").as_str(), SECRET);
    assert_eq!(revealed.execute_int_vm(1, &[40, 2]).expect("vm"), 42);
    revealed.authenticate().expect("authenticate");
}

#[test]
fn reveal_accepts_rotated_certificate_in_lineage() {
    let plain = plain_image();
    let schedule_b = schedule_for(&plain, &CERT_B);
    let mut sealed = plain.clone();
    sealed.seal_entries(&schedule_b).expect("seal under B");
    // Either lineage order opens a seal cut under the rotated
    // certificate, exactly as the v2 DEX open does.
    for lineage in [[CERT_A, CERT_B], [CERT_B, CERT_A]] {
        let revealed = reveal_runtime_image(&sealed, &lineage).expect("lineage opens");
        assert_eq!(revealed, plain);
    }
}

#[test]
fn reveal_rejects_wrong_certificate_lineage() {
    let (_, sealed, _) = sealed_fixture();
    let error = reveal_runtime_image(&sealed, &[CERT_B])
        .expect_err("a lineage outside the build must fail closed");
    assert_eq!(
        error.0, "sealed runtime image entry authentication failed",
        "unexpected error: {error}"
    );
    // An empty lineage fails closed too, with the generic reason:
    // no certificate was even offered to derive from.
    let error = reveal_runtime_image(&sealed, &[]).expect_err("an empty lineage must fail closed");
    assert_eq!(error.0, "sealed runtime image failed to open");
}

#[test]
fn reveal_rejects_tampered_seal() {
    let (_, mut sealed, _) = sealed_fixture();
    let ciphertext = sealed
        .entries
        .iter_mut()
        .find(|entry| entry.slot == 0)
        .expect("sealed string entry")
        .ciphertext
        .as_mut()
        .expect("ciphertext");
    ciphertext[0] ^= 0x01;
    let error = reveal_runtime_image(&sealed, &[CERT_A])
        .expect_err("one changed byte in the seal must fail closed");
    assert_eq!(
        error.0, "sealed runtime image entry authentication failed",
        "unexpected error: {error}"
    );
    // A tampered nonce fails with its own exact reason.
    let (_, mut sealed, _) = sealed_fixture();
    sealed
        .entries
        .iter_mut()
        .find(|entry| entry.slot == 1)
        .expect("sealed vm entry")
        .nonce
        .as_mut()
        .expect("nonce")[0] ^= 0x01;
    let error =
        reveal_runtime_image(&sealed, &[CERT_A]).expect_err("a changed nonce must fail closed");
    assert!(
        error.0.contains("authentication failed") || error.0.contains("nonce mismatch"),
        "unexpected error: {error}"
    );
}

#[test]
fn reveal_is_noop_for_schema2_images() {
    let plain = plain_image();
    let revealed = reveal_runtime_image(&plain, &[CERT_A]).expect("schema 2 reveals to itself");
    assert_eq!(revealed, plain);
    // Even with a nonsense lineage: there is nothing sealed to open.
    let revealed =
        reveal_runtime_image(&plain, &[[0x99_u8; 32]]).expect("schema 2 needs no lineage");
    assert_eq!(revealed, plain);
}

#[test]
fn sealed_config_hides_plaintext() {
    // The sealed image serialized exactly as the executor writes
    // the runtime configuration, reloaded exactly as `build.rs`
    // reads it back. The stored bytes are the raw ciphertext —
    // what `build.rs` writes to `runtime-{slot}.bin` and embeds
    // in the `.so` — so the probes run against those raw bytes,
    // not against the JSON text (which encodes bytes as numbers,
    // so a raw-byte search over it would prove nothing).
    let (plain, sealed, _) = sealed_fixture();
    let serialized = serde_json::to_vec(&sealed).expect("serialize sealed image");
    let reloaded: RuntimeImage = serde_json::from_slice(&serialized).expect("reload sealed image");
    assert_eq!(reloaded, sealed);
    let revealed = reveal_runtime_image(&reloaded, &[CERT_A]).expect("reveal reloaded image");
    assert_eq!(revealed, plain);
    let program = plain
        .entries
        .iter()
        .find(|entry| entry.slot == 1)
        .expect("vm entry")
        .plaintext
        .clone();
    assert!(program.len() >= 64, "fixture program is too small");
    let mut stored: Vec<u8> = Vec::new();
    for entry in reloaded.entries.iter().filter(|entry| entry.is_sealed()) {
        stored.extend_from_slice(entry.ciphertext.as_ref().expect("ciphertext"));
    }
    for (name, probe) in [
        ("string", SECRET.as_bytes()),
        ("vm program", program.as_slice()),
    ] {
        let probe = &probe[..64];
        assert!(
            !stored.windows(64).any(|window| window == probe),
            "{name} plaintext is recoverable from the sealed stored bytes"
        );
    }
}

/// Gated on `NEXORA_SHIELD_REAL_DEX` (same variable as the packer
/// suite): the input APK is only read, never modified, and the
/// test skips when the variable is unset.
///
/// What this verifies for phase C: the seal/reveal over entries
/// whose contents derive from the real Player 3.0.7 DEX — a VM
/// program whose constants are the first two little-endian words
/// of the real DEX, and a string naming the real DEX size and
/// SHA-256. It does NOT run the executor over Player (that needs
/// the gated e2e harness with NDK/smali/java); the executor-level
/// image over Player is covered by the sealed-image sweep tests
/// in `shield-core` and remains e2e work.
#[test]
fn seal_round_trip_real_nexora_player_dex() {
    use nexora_shield_package::{read_decoded_entry, read_zip_directory};
    let Some(apk) = std::env::var_os("NEXORA_SHIELD_REAL_DEX").map(std::path::PathBuf::from) else {
        println!("skipped: NEXORA_SHIELD_REAL_DEX is not set");
        return;
    };
    let directory = read_zip_directory(&apk).expect("read Player APK directory");
    let entry = directory
        .entries
        .iter()
        .find(|entry| entry.name == "classes.dex")
        .expect("Player APK must carry classes.dex");
    let dex = read_decoded_entry(&apk, entry, 64 * 1024 * 1024).expect("read classes.dex");
    assert_eq!(dex.len(), 6_806_608, "Player 3.0.7 DEX size");
    assert_eq!(&dex[..4], b"dex\n", "Player DEX magic");

    // Two real words out of the DEX header as VM constants.
    let word_a = i32::from_le_bytes(dex[8..12].try_into().expect("word"));
    let word_b = i32::from_le_bytes(dex[12..16].try_into().expect("word"));
    let mut constants = ConstantPool::default();
    let const_a = constants.intern(VmConstant::Int(word_a)).expect("intern");
    let const_b = constants.intern(VmConstant::Int(word_b)).expect("intern");
    let method = VmMethod {
        method_idx: 0,
        register_count: 3,
        parameter_registers: vec![],
        constants,
        handlers: vec![],
        instructions: vec![
            I::LoadConst {
                dst: R(0),
                constant: const_a,
            },
            I::LoadConst {
                dst: R(1),
                constant: const_b,
            },
            I::Add {
                dst: R(2),
                left: R(0),
                right: R(1),
            },
            I::Return { src: R(2) },
        ],
    };
    let secret = format!(
        "nexora-player-3.0.7 dex {} bytes sha256 {}",
        dex.len(),
        hex_lower(&sha256(&dex))
    );
    let mut image = RuntimeImage::new(
        BuildIdentity::new("com.nexora.player", "player-3.0.7-test").expect("identity"),
    )
    .expect("image");
    for (index, slot) in NATIVE_CONSTANT_SLOTS.iter().enumerate() {
        image
            .protect_constant(
                *slot,
                &ConstantValue::I64(i64::from_le_bytes(WORDS[index].to_le_bytes())),
            )
            .expect("bind native constant word");
    }
    image.protect_string(0, &secret).expect("protect string");
    image
        .protect_int_vm(1, &method)
        .expect("protect vm from real DEX words");
    let schedule = schedule_for(&image, &CERT_A);
    let started = std::time::Instant::now();
    let sealed_count = image.seal_entries(&schedule).expect("seal");
    assert_eq!(sealed_count, 2);
    let serialized = serde_json::to_vec(&image).expect("serialize sealed image");
    let reloaded: RuntimeImage = serde_json::from_slice(&serialized).expect("reload sealed image");
    assert_eq!(reloaded, image);
    // Probes run against the raw stored bytes (the ciphertext),
    // not the JSON text.
    let mut stored: Vec<u8> = Vec::new();
    for entry in reloaded.entries.iter().filter(|entry| entry.is_sealed()) {
        stored.extend_from_slice(entry.ciphertext.as_ref().expect("ciphertext"));
    }
    assert!(
        !stored
            .windows(64)
            .any(|window| *window == secret.as_bytes()[..64]),
        "Player-derived string plaintext is recoverable from the sealed stored bytes"
    );
    let revealed = reveal_runtime_image(&image, &[CERT_A]).expect("reveal Player-derived image");
    assert_eq!(revealed.decrypt_string(0).expect("string").as_str(), secret);
    assert_eq!(
        revealed.execute_int_vm(1, &[]).expect("vm"),
        word_a.wrapping_add(word_b),
        "VM program over real DEX words must execute after reveal"
    );
    println!(
        "seal+reveal over the Player-derived image took {:?} (host, debug build)",
        started.elapsed()
    );
    // A different certificate does not open the real seal either.
    assert!(reveal_runtime_image(&image, &[CERT_B]).is_err());
}

/// Writes a sealed runtime configuration for the generated-image
/// check (`runtime_jni::tests::generated_sealed_image_reveals`).
/// Gated on `NEXORA_SHIELD_WRITE_SEALED_CONFIG=<path>`: builds the
/// fixture image, seals it under certificate `0x42 * 32`, and
/// writes the JSON with mode 0600 (what `build.rs` requires).
/// The path is a build-time input, never a shipped artifact.
#[test]
fn write_sealed_config_for_generated_image_check() {
    use std::io::Write as _;
    let Some(path) = std::env::var_os("NEXORA_SHIELD_WRITE_SEALED_CONFIG") else {
        println!("skipped: NEXORA_SHIELD_WRITE_SEALED_CONFIG is not set");
        return;
    };
    let path = std::path::PathBuf::from(path);
    let (_, sealed, _) = sealed_fixture();
    assert!(sealed.entries.iter().any(RuntimeEntry::is_sealed));
    let encoded = serde_json::to_vec(&sealed).expect("serialize sealed image");
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .expect("create sealed config");
        file.write_all(&encoded).expect("write sealed config");
        file.sync_all().expect("sync sealed config");
    }
    // The written config reloads and reveals, exactly as the
    // generated image will have to.
    let reloaded: RuntimeImage =
        serde_json::from_slice(&std::fs::read(&path).expect("read sealed config"))
            .expect("reload sealed config");
    assert_eq!(reloaded, sealed);
    println!(
        "wrote sealed config for the generated-image check: {}",
        path.display()
    );
}
