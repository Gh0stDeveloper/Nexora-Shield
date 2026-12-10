//! Round 10 phase A, piece A3: the native runtime open of `.dat` v2.
//!
//! These tests exercise the public `content_decrypt` API of
//! `nexora-shield-native` — the same code the JNI entry
//! `nOpenPackedDex` calls — against seals built here with the
//! documented v2 recipe (the host-side `pack_dex_v2` layout,
//! replicated independently in the `seal_v2` helper so the test
//! pins the wire format, not the packer's code): a seal the
//! protector emits must open here, and a seal under another
//! certificate, another unit, or with one tampered byte must fail
//! closed with the generic error and never yield plaintext.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_crypto::{
    derive_content_root, derive_content_root_gated, seal_aead, sha256, BuildIdentity,
    ConstantValue, ContentKeyGate, KeyDomain, KeySchedule,
};
use nexora_shield_native::{
    build_constants, clear_strong_gate_evidence, open_packed_dex_v2, set_strong_gate_evidence,
    strong_gate_evidence_registered, strong_gate_required, RuntimeImage,
    ATTESTATION_STRONG_GATE_SLOT, NATIVE_CONSTANT_SLOTS, PACKED_DEX_V2_HEADER_LEN,
    PACKED_DEX_V2_HEADER_LEN_WB, PACKED_DEX_V2_MAGIC, PACKED_DEX_V2_TAG_LEN, PACKED_DEX_V2_VERSION,
};

const CERT_A: [u8; 32] = [0x42; 32];
const CERT_B: [u8; 32] = [0x43; 32];
const CERT_OUTSIDER: [u8; 32] = [0x44; 32];
const WORDS: [u64; 4] = [
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
    0x0bad_f00d_dead_beef,
    0x8000_0000_0000_0001,
];

fn test_image(with_constants: bool) -> RuntimeImage {
    let mut image =
        RuntimeImage::new(BuildIdentity::new("com.example.app", "build-1").expect("identity"))
            .expect("image");
    if with_constants {
        for (index, slot) in NATIVE_CONSTANT_SLOTS.iter().enumerate() {
            image
                .protect_constant(
                    *slot,
                    &ConstantValue::I64(i64::from_le_bytes(WORDS[index].to_le_bytes())),
                )
                .expect("bind native constant word");
        }
    } else {
        // A real image always carries entries (a diversity-off image
        // still has strings/VM entries); an empty image fails
        // `validate`, so the fallback case needs one entry to be a
        // valid image at all.
        image
            .protect_string(0, "fallback image entry")
            .expect("fallback image entry");
    }
    image
}

fn schedule_for(image: &RuntimeImage, cert: &[u8; 32]) -> KeySchedule {
    let constants = build_constants(image).expect("build constants");
    let identity = BuildIdentity::new(&image.application_id, &image.build_id).expect("identity");
    let root = derive_content_root(cert, &constants, &identity).expect("root");
    KeySchedule::new(root.as_ref(), identity).expect("schedule")
}

/// Round 11 Fase D, tarea 2: the schedule for a gate-sealed unit
/// — the content root derives with the STRONG-gate domain label,
/// so it differs from the ungated root for the same certificate
/// and constants.
fn schedule_for_gated(image: &RuntimeImage, cert: &[u8; 32]) -> KeySchedule {
    let constants = build_constants(image).expect("build constants");
    let identity = BuildIdentity::new(&image.application_id, &image.build_id).expect("identity");
    let root = derive_content_root_gated(cert, &constants, &identity, ContentKeyGate::StrongGate)
        .expect("gated root");
    KeySchedule::new(root.as_ref(), identity).expect("schedule")
}

/// A bound-constants image with the STRONG gate armed (slot 4102
/// bound to true) — the image the executor emits for a
/// Hardened/Maximum build with attestation on.
fn test_image_with_gate() -> RuntimeImage {
    let mut image = test_image(true);
    image
        .protect_constant(ATTESTATION_STRONG_GATE_SLOT, &ConstantValue::Bool(true))
        .expect("bind the strong-gate slot");
    image
}

fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in bytes {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Independent replica of the host-side `pack_dex_v2` wire format:
/// 57-byte header + `ciphertext || tag`, AAD = magic + version +
/// salt + length-prefixed unit name + plaintext length. If this
/// helper and the packer ever disagree, the round-trip test below
/// (and the packer suite) catch it from opposite sides.
fn seal_v2(plain: &[u8], unit: &str, schedule: &KeySchedule) -> Vec<u8> {
    let key = schedule
        .content_key_for(KeyDomain::DexUnit, unit)
        .expect("content key");
    let salt = schedule.salt_for(KeyDomain::DexUnit, unit).expect("salt");
    let nonce = schedule
        .nonce_for(KeyDomain::DexUnit, unit, &sha256(plain))
        .expect("nonce");
    let len = u32::try_from(plain.len()).expect("DEX fits in u32");
    let mut aad = Vec::new();
    aad.extend_from_slice(PACKED_DEX_V2_MAGIC);
    aad.push(PACKED_DEX_V2_VERSION);
    aad.extend_from_slice(&salt);
    aad.extend_from_slice(&(unit.len() as u64).to_le_bytes());
    aad.extend_from_slice(unit.as_bytes());
    aad.extend_from_slice(&len.to_le_bytes());
    let body = seal_aead(&key, &nonce, &aad, plain).expect("seal");
    let mut out = Vec::with_capacity(PACKED_DEX_V2_HEADER_LEN + body.len());
    out.extend_from_slice(PACKED_DEX_V2_MAGIC);
    out.push(PACKED_DEX_V2_VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&fnv1a32(plain).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Independent replica of the host-side `pack_dex_v2_whitebox` wire
/// format (round 11 Fase A, tarea 2): 89-byte header — the legacy
/// 57 bytes plus the wrapped content key at bytes 57..89 — and the
/// AAD additionally binds the wrapped key (length-prefixed, after
/// the plaintext length). The wrapped key comes from
/// `schedule.wrapped_content_key_for` under tables built from this
/// schedule and the image's build constants, exactly as the
/// executor builds them.
fn seal_v2_whitebox(
    plain: &[u8],
    unit: &str,
    schedule: &KeySchedule,
    image: &RuntimeImage,
) -> Vec<u8> {
    let constants = build_constants(image).expect("build constants");
    let tables = schedule
        .white_box_tables(&constants)
        .expect("white-box tables");
    let key = schedule
        .content_key_for(KeyDomain::DexUnit, unit)
        .expect("content key");
    let wrapped = schedule
        .wrapped_content_key_for(KeyDomain::DexUnit, unit, &tables)
        .expect("wrapped key");
    let salt = schedule.salt_for(KeyDomain::DexUnit, unit).expect("salt");
    let nonce = schedule
        .nonce_for(KeyDomain::DexUnit, unit, &sha256(plain))
        .expect("nonce");
    let len = u32::try_from(plain.len()).expect("DEX fits in u32");
    let mut aad = Vec::new();
    aad.extend_from_slice(PACKED_DEX_V2_MAGIC);
    aad.push(PACKED_DEX_V2_VERSION);
    aad.extend_from_slice(&salt);
    aad.extend_from_slice(&(unit.len() as u64).to_le_bytes());
    aad.extend_from_slice(unit.as_bytes());
    aad.extend_from_slice(&len.to_le_bytes());
    aad.extend_from_slice(&(wrapped.len() as u64).to_le_bytes());
    aad.extend_from_slice(&wrapped);
    let body = seal_aead(&key, &nonce, &aad, plain).expect("seal");
    let mut out = Vec::with_capacity(PACKED_DEX_V2_HEADER_LEN_WB + body.len());
    out.extend_from_slice(PACKED_DEX_V2_MAGIC);
    out.push(PACKED_DEX_V2_VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&fnv1a32(plain).to_le_bytes());
    out.extend_from_slice(&wrapped);
    out.extend_from_slice(&body);
    out
}

#[test]
fn build_constants_match_the_host_recipe() {
    let image = test_image(true);
    let constants = build_constants(&image).expect("constants");
    let mut expected = Vec::with_capacity(32);
    for word in WORDS {
        expected.extend_from_slice(&word.to_le_bytes());
    }
    assert_eq!(constants.as_slice(), expected.as_slice());
}

#[test]
fn build_constants_fallback_matches_the_host_recipe_without_diversity() {
    let image = test_image(false);
    let constants = build_constants(&image).expect("constants");
    let mut input = Vec::new();
    input.extend_from_slice(b"NexoraShield:C:build-constants-fallback:v1");
    for component in ["com.example.app", "build-1"] {
        input.extend_from_slice(&(component.len() as u64).to_le_bytes());
        input.extend_from_slice(component.as_bytes());
    }
    assert_eq!(constants.as_slice(), sha256(&input).as_slice());
}

#[test]
fn build_constants_partial_binding_fails_closed() {
    let mut image =
        RuntimeImage::new(BuildIdentity::new("com.example.app", "build-1").expect("identity"))
            .expect("image");
    image
        .protect_constant(
            NATIVE_CONSTANT_SLOTS[0],
            &ConstantValue::I64(i64::from_le_bytes(WORDS[0].to_le_bytes())),
        )
        .expect("bind one word");
    assert!(build_constants(&image).is_err());
}

#[test]
fn open_v2_round_trip_per_unit() {
    let image = test_image(true);
    let schedule = schedule_for(&image, &CERT_A);
    for (unit, plain) in [
        ("classes.dat", b"dex\n035\0first dex unit bytes".as_slice()),
        (
            "classes2.dat",
            b"dex\n035\0second dex unit bytes".as_slice(),
        ),
    ] {
        let sealed = seal_v2(plain, unit, &schedule);
        assert_eq!(&sealed[..8], PACKED_DEX_V2_MAGIC);
        assert_eq!(
            sealed.len(),
            PACKED_DEX_V2_HEADER_LEN + plain.len() + PACKED_DEX_V2_TAG_LEN
        );
        let opened = open_packed_dex_v2(&image, &[CERT_A], &sealed, unit).expect("open v2");
        assert_eq!(opened, plain);
        // The key of another unit never opens this one.
        let other_unit = if unit == "classes.dat" {
            "classes2.dat"
        } else {
            "classes.dat"
        };
        assert!(open_packed_dex_v2(&image, &[CERT_A], &sealed, other_unit).is_err());
    }
}

#[test]
fn open_v2_wrong_certificate_fails_closed_with_the_generic_error() {
    let image = test_image(true);
    let schedule = schedule_for(&image, &CERT_A);
    let plain = b"dex\n035\0fake dex content for cert testing";
    let sealed = seal_v2(plain, "classes.dat", &schedule);
    let error = open_packed_dex_v2(&image, &[CERT_B], &sealed, "classes.dat")
        .expect_err("another certificate must fail");
    assert_eq!(error.to_string(), "packed DEX failed to open");
    // The failure never yields plaintext, and the error names no
    // internal cause.
    assert!(!error.to_string().contains("AEAD"));
    assert!(!error.to_string().contains("certificate"));
}

#[test]
fn open_v2_tampered_seal_fails_closed() {
    let image = test_image(true);
    let schedule = schedule_for(&image, &CERT_A);
    let plain = b"dex\n035\0fake dex content for v2 tamper testing";
    let sealed = seal_v2(plain, "classes.dat", &schedule);
    // One byte in the ciphertext body.
    let mut tampered = sealed.clone();
    tampered[PACKED_DEX_V2_HEADER_LEN] ^= 0xff;
    assert!(open_packed_dex_v2(&image, &[CERT_A], &tampered, "classes.dat").is_err());
    // One byte in the tag (last byte).
    let mut tampered_tag = sealed.clone();
    let last = tampered_tag.len() - 1;
    tampered_tag[last] ^= 0x01;
    assert!(open_packed_dex_v2(&image, &[CERT_A], &tampered_tag, "classes.dat").is_err());
    // One byte in the header salt (covered by the AAD).
    let mut tampered_salt = sealed.clone();
    tampered_salt[10] ^= 0x01;
    assert!(open_packed_dex_v2(&image, &[CERT_A], &tampered_salt, "classes.dat").is_err());
    // One byte in the header nonce.
    let mut tampered_nonce = sealed.clone();
    tampered_nonce[30] ^= 0x01;
    assert!(open_packed_dex_v2(&image, &[CERT_A], &tampered_nonce, "classes.dat").is_err());
    // Truncated body.
    assert!(open_packed_dex_v2(
        &image,
        &[CERT_A],
        &sealed[..PACKED_DEX_V2_HEADER_LEN + 5],
        "classes.dat"
    )
    .is_err());
    // Wrong magic / wrong version.
    let mut bad_magic = sealed.clone();
    bad_magic[0] = b'X';
    assert!(open_packed_dex_v2(&image, &[CERT_A], &bad_magic, "classes.dat").is_err());
    let mut bad_version = sealed.clone();
    bad_version[8] = 3;
    assert!(open_packed_dex_v2(&image, &[CERT_A], &bad_version, "classes.dat").is_err());
}

/// Round 11 Fase A, tarea 2: the native open handles the wrapped
/// layout — same entry point, same generic error — and the legacy
/// layout still opens through it. The wrapped seal is built by the
/// independent `seal_v2_whitebox` replica above, so this pins the
/// wire format from the runtime side.
#[test]
fn open_v2_whitebox_round_trip_and_legacy_still_opens() {
    let image = test_image(true);
    let schedule = schedule_for(&image, &CERT_A);
    for (unit, plain) in [
        (
            "classes.dat",
            b"dex\n035\0first wrapped dex unit bytes".as_slice(),
        ),
        (
            "classes2.dat",
            b"dex\n035\0second wrapped dex unit bytes".as_slice(),
        ),
    ] {
        let sealed = seal_v2_whitebox(plain, unit, &schedule, &image);
        assert_eq!(&sealed[..8], PACKED_DEX_V2_MAGIC);
        assert_eq!(sealed[8], PACKED_DEX_V2_VERSION);
        assert_eq!(
            sealed.len(),
            PACKED_DEX_V2_HEADER_LEN_WB + plain.len() + PACKED_DEX_V2_TAG_LEN
        );
        // The flat content key never appears in the sealed bytes.
        let content_key = schedule
            .content_key_for(KeyDomain::DexUnit, unit)
            .expect("content key");
        assert!(
            !sealed
                .windows(32)
                .any(|window| window == content_key.as_ref()),
            "wrapped seal must not contain the flat content key"
        );
        let opened = open_packed_dex_v2(&image, &[CERT_A], &sealed, unit).expect("open wrapped");
        assert_eq!(opened, plain);
        // The key of another unit never opens this one.
        let other_unit = if unit == "classes.dat" {
            "classes2.dat"
        } else {
            "classes.dat"
        };
        assert!(open_packed_dex_v2(&image, &[CERT_A], &sealed, other_unit).is_err());
    }
    // Legacy seals (no wrapped key) still open through the same
    // entry point: already-protected artifacts need no re-protection.
    let legacy_plain = b"dex\n035\0legacy unit still opens";
    let legacy = seal_v2(legacy_plain, "classes.dat", &schedule);
    assert_eq!(
        legacy.len(),
        PACKED_DEX_V2_HEADER_LEN + legacy_plain.len() + PACKED_DEX_V2_TAG_LEN
    );
    assert_eq!(
        open_packed_dex_v2(&image, &[CERT_A], &legacy, "classes.dat").expect("open legacy"),
        legacy_plain
    );
}

/// Round 11 Fase A, tarea 2: one changed byte in the wrapped key,
/// the ciphertext, or the tag fails closed with the one generic
/// error — never the internal cause, never plaintext. A seal under
/// another certificate, and a seal under the fallback-constants
/// image opened with bound constants, fail the same way.
#[test]
fn open_v2_whitebox_tampered_wrapped_key_fails_closed() {
    let image = test_image(true);
    let schedule = schedule_for(&image, &CERT_A);
    let plain = b"dex\n035\0fake dex content for white-box tamper testing";
    let sealed = seal_v2_whitebox(plain, "classes.dat", &schedule, &image);
    // One byte in the wrapped-key field (bytes 57..89).
    let mut tampered_wrapped = sealed.clone();
    tampered_wrapped[57] ^= 0xff;
    let error = open_packed_dex_v2(&image, &[CERT_A], &tampered_wrapped, "classes.dat")
        .expect_err("tampered wrapped key must fail");
    assert_eq!(error.to_string(), "packed DEX failed to open");
    // One byte in the ciphertext body.
    let mut tampered_body = sealed.clone();
    tampered_body[PACKED_DEX_V2_HEADER_LEN_WB] ^= 0xff;
    assert!(open_packed_dex_v2(&image, &[CERT_A], &tampered_body, "classes.dat").is_err());
    // One byte in the tag (last byte).
    let mut tampered_tag = sealed.clone();
    let last = tampered_tag.len() - 1;
    tampered_tag[last] ^= 0x01;
    assert!(open_packed_dex_v2(&image, &[CERT_A], &tampered_tag, "classes.dat").is_err());
    // Sealed under another certificate: the lineage never derives
    // the sealing root, so the wrapped key never unwraps right.
    let error = open_packed_dex_v2(&image, &[CERT_B], &sealed, "classes.dat")
        .expect_err("another certificate must fail");
    assert_eq!(error.to_string(), "packed DEX failed to open");
    assert!(!error.to_string().contains("AEAD"));
    assert!(!error.to_string().contains("white-box"));
}

/// Round 11 Fase A, tarea 2: the white-box open works with the
/// identity-fallback constants too (diversity off — the weaker
/// recipe), and a wrapped seal built under one constants recipe
/// does not open under the other.
#[test]
fn open_v2_whitebox_with_fallback_constants() {
    let image = test_image(false);
    let schedule = schedule_for(&image, &CERT_A);
    let plain = b"dex\n035\0wrapped unit, fallback constants";
    let sealed = seal_v2_whitebox(plain, "classes.dat", &schedule, &image);
    assert_eq!(
        open_packed_dex_v2(&image, &[CERT_A], &sealed, "classes.dat").expect("open fallback"),
        plain
    );
    // The same plaintext sealed under the bound-constants image
    // does not open under the fallback image: the tables differ.
    let bound_image = test_image(true);
    let bound_schedule = schedule_for(&bound_image, &CERT_A);
    let bound_sealed = seal_v2_whitebox(plain, "classes.dat", &bound_schedule, &bound_image);
    assert!(open_packed_dex_v2(&image, &[CERT_A], &bound_sealed, "classes.dat").is_err());
    assert_eq!(
        open_packed_dex_v2(&bound_image, &[CERT_A], &bound_sealed, "classes.dat")
            .expect("open bound"),
        plain
    );
}

#[test]
fn open_v2_lineage_accepts_the_rotated_certificate_and_rejects_outsiders() {
    let image = test_image(true);
    // Sealed under the rotated certificate B: the lineage [A, B]
    // opens it (B is tried after A misses), and [B, A] opens it
    // too. A lineage without B never opens it.
    let schedule_b = schedule_for(&image, &CERT_B);
    let plain = b"dex\n035\0fake dex content for lineage testing";
    let sealed = seal_v2(plain, "classes.dat", &schedule_b);
    assert_eq!(
        open_packed_dex_v2(&image, &[CERT_A, CERT_B], &sealed, "classes.dat")
            .expect("rotated certificate in lineage must open"),
        plain
    );
    assert_eq!(
        open_packed_dex_v2(&image, &[CERT_B, CERT_A], &sealed, "classes.dat")
            .expect("current certificate first must open"),
        plain
    );
    assert!(
        open_packed_dex_v2(&image, &[CERT_A, CERT_OUTSIDER], &sealed, "classes.dat").is_err(),
        "a lineage without the sealing certificate must fail closed"
    );
    // Sealed under A: the lineage [B, A] still opens it (A is
    // tried second), the empty lineage and a lone outsider fail.
    let schedule_a = schedule_for(&image, &CERT_A);
    let sealed_a = seal_v2(plain, "classes.dat", &schedule_a);
    assert_eq!(
        open_packed_dex_v2(&image, &[CERT_B, CERT_A], &sealed_a, "classes.dat")
            .expect("lineage member must open"),
        plain
    );
    assert!(open_packed_dex_v2(&image, &[], &sealed_a, "classes.dat").is_err());
    assert!(open_packed_dex_v2(&image, &[CERT_OUTSIDER], &sealed_a, "classes.dat").is_err());
    // Bad unit names fail closed.
    assert!(open_packed_dex_v2(&image, &[CERT_A], &sealed_a, "").is_err());
    assert!(open_packed_dex_v2(&image, &[CERT_A], &sealed_a, "classes\0.dat").is_err());
}

/// Round-trip pack (host recipe) → stub/JNI open (this piece) with
/// the real Nexora Player 3.0.7 DEX (6.806.608 B, single DEX).
/// Gated on `NEXORA_SHIELD_REAL_DEX` (same variable as the packer
/// suite): the input APK is only read, never modified, and the
/// test skips when the variable is unset.
#[test]
fn open_v2_round_trip_real_nexora_player_dex() {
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
    let schedule = schedule_for(&image, &CERT_A);
    let sealed = seal_v2(&dex, "classes.dat", &schedule);
    assert_eq!(&sealed[..8], PACKED_DEX_V2_MAGIC);
    // No 64-byte window of the real DEX survives in the sealed bytes.
    for probe in [0_usize, dex.len() / 2, dex.len() - 64] {
        let window = &dex[probe..probe + 64];
        assert!(
            !sealed.windows(64).any(|candidate| candidate == window),
            "real DEX plaintext window at offset {probe} is recoverable from the v2 .dat"
        );
    }
    let opened = open_packed_dex_v2(&image, &[CERT_A], &sealed, "classes.dat")
        .expect("native open of the real Player DEX");
    assert_eq!(opened, dex, "Player DEX must round-trip byte for byte");
    // A different certificate does not open the real seal either.
    assert!(open_packed_dex_v2(&image, &[CERT_B], &sealed, "classes.dat").is_err());
}

/// Round 11 Fase D, tarea 2: the native STRONG gate end to end.
///
/// One test holds every phase that touches the process-global
/// evidence slot, in sequence — the tests in this binary run in
/// parallel, so two tests registering/clearing evidence would
/// race each other. Phases: (1) a gate-sealed unit refuses with
/// the generic error while no evidence is registered; (2) with
/// evidence registered it opens; (3) a seal under the *ungated*
/// root does not open on a gate-on image even with evidence
/// registered (domain separation — the gated derivation is a
/// different root); (4) the gate composes with the lineage (the
/// rotated certificate opens through it); (5) clearing the
/// evidence refuses the gated seal again. An ungated image is
/// unaffected throughout (covered by the round-trip tests above,
/// which run with no evidence registered).
#[test]
fn open_v2_strong_gate_requires_registered_evidence() {
    let image = test_image_with_gate();
    assert!(strong_gate_required(&image));
    assert!(!strong_gate_required(&test_image(true)));
    let plain = b"dex\n035\0gate-sealed unit bytes";
    let gated_schedule = schedule_for_gated(&image, &CERT_A);
    let sealed = seal_v2(plain, "classes.dat", &gated_schedule);

    // (1) No evidence registered: generic refusal, never plaintext.
    clear_strong_gate_evidence();
    assert!(!strong_gate_evidence_registered());
    let error = open_packed_dex_v2(&image, &[CERT_A], &sealed, "classes.dat")
        .expect_err("a gate-sealed unit must refuse without evidence");
    assert_eq!(error.to_string(), "packed DEX failed to open");
    assert!(!error.to_string().contains("STRONG"));
    assert!(!error.to_string().contains("evidence"));

    // (2) Evidence registered: opens.
    set_strong_gate_evidence([0xAB; 32]);
    assert!(strong_gate_evidence_registered());
    assert_eq!(
        open_packed_dex_v2(&image, &[CERT_A], &sealed, "classes.dat")
            .expect("gate-sealed unit opens with evidence"),
        plain
    );

    // (3) Domain separation: a seal under the ungated root does
    // not open on a gate-on image, even with evidence registered.
    let ungated_schedule = schedule_for(&image, &CERT_A);
    let ungated_sealed = seal_v2(plain, "classes.dat", &ungated_schedule);
    assert!(
        open_packed_dex_v2(&image, &[CERT_A], &ungated_sealed, "classes.dat").is_err(),
        "an ungated seal must not open through the gated derivation"
    );

    // (4) The gate composes with the lineage: a gated seal under
    // the rotated certificate opens through [A, B] with evidence.
    let gated_schedule_b = schedule_for_gated(&image, &CERT_B);
    let sealed_b = seal_v2(plain, "classes.dat", &gated_schedule_b);
    assert_eq!(
        open_packed_dex_v2(&image, &[CERT_A, CERT_B], &sealed_b, "classes.dat")
            .expect("rotated certificate opens through the gate"),
        plain
    );

    // (5) Evidence cleared: the gated seal refuses again.
    clear_strong_gate_evidence();
    assert!(!strong_gate_evidence_registered());
    assert!(
        open_packed_dex_v2(&image, &[CERT_A], &sealed, "classes.dat").is_err(),
        "clearing the evidence must re-arm the gate"
    );
}
