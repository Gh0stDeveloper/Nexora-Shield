//! Round 10 phase B: the revealed runtime image crosses to the
//! stub for the first-boot rewrap and back on later boots.
//!
//! The `.so` never touches Keystore: it only exports the revealed
//! image (after the boot-key reveal) and imports a previously
//! exported one, so the stub can re-seal the whole image under
//! the Keystore key and restore it without the boot key. These
//! tests cover the byte round trip, the validation gate, and the
//! global install discipline — export before a reveal fails
//! closed, import twice fails closed, malformed bytes fail
//! closed. The global test runs only with `--features
//! android-runtime` (the export/import entry points live behind
//! that feature, like the rest of the JNI boundary); the pure
//! round-trip tests run in every configuration.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_crypto::{derive_content_root, BuildIdentity, ConstantValue, KeySchedule};
use nexora_shield_native::{
    build_constants, reveal_runtime_image, RuntimeImage, NATIVE_CONSTANT_SLOTS,
};
use nexora_shield_vm::{ConstantPool, VmInstruction as I, VmMethod, VmRegister as R};

const CERT_A: [u8; 32] = [0x42; 32];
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

fn sealed_fixture() -> (RuntimeImage, RuntimeImage) {
    let plain = plain_image();
    let constants = build_constants(&plain).expect("constants");
    let identity = BuildIdentity::new(&plain.application_id, &plain.build_id).expect("identity");
    let root = derive_content_root(&CERT_A, &constants, &identity).expect("root");
    let schedule = KeySchedule::new(root.as_ref(), identity).expect("schedule");
    let mut sealed = plain.clone();
    sealed.seal_entries(&schedule).expect("seal");
    (plain, sealed)
}

/// The revealed image, serialized the way the stub receives it.
fn exported_bytes() -> (RuntimeImage, Vec<u8>) {
    let (plain, sealed) = sealed_fixture();
    let revealed = reveal_runtime_image(&sealed, &[CERT_A]).expect("reveal");
    assert_eq!(revealed, plain);
    let bytes = serde_json::to_vec(&revealed).expect("serialize revealed image");
    (revealed, bytes)
}

#[test]
fn revealed_image_round_trips_through_serialization() {
    let (revealed, bytes) = exported_bytes();
    let restored: RuntimeImage = serde_json::from_slice(&bytes).expect("deserialize");
    assert_eq!(restored, revealed);
    restored.validate().expect("restored image validates");
    restored
        .authenticate()
        .expect("restored image authenticates");
    assert_eq!(restored.decrypt_string(0).expect("string").as_str(), SECRET);
    assert_eq!(restored.execute_int_vm(1, &[40, 2]).expect("vm"), 42);
}

#[test]
fn tampered_exported_image_fails_validation() {
    let (_, bytes) = exported_bytes();
    // Flip a byte inside the serialized payload: the JSON still
    // parses, but the image no longer validates (the fingerprint
    // and entry digests no longer match the contents).
    let mut tampered = bytes.clone();
    let middle = tampered.len() / 2;
    tampered[middle] ^= 0x01;
    if let Ok(restored) = serde_json::from_slice::<RuntimeImage>(&tampered) {
        assert!(
            restored.validate().is_err() || restored.authenticate().is_err(),
            "a tampered image must not validate"
        );
    }
    // A flipped byte that breaks the JSON itself is an equally
    // closed failure: nothing was installed.
}

#[test]
fn malformed_exported_image_is_rejected() {
    for bytes in [
        b"not json".as_slice(),
        b"{}".as_slice(),
        b"[1,2,3]".as_slice(),
    ] {
        assert!(
            serde_json::from_slice::<RuntimeImage>(bytes).is_err()
                || serde_json::from_slice::<RuntimeImage>(bytes)
                    .is_ok_and(|image| image.validate().is_err()),
            "malformed bytes must never deserialize to a valid image"
        );
    }
}

/// The one test that touches the process-wide revealed image
/// (round 10 phase B). Integration test binaries run in separate
/// processes, so this is the only test in this file that installs
/// a global image — and it runs only with `--features
/// android-runtime`, when the export/import entry points exist.
#[cfg(feature = "android-runtime")]
#[test]
fn export_import_global_discipline() {
    use nexora_shield_native::{export_revealed_image, import_revealed_image};

    // Export before any reveal fails closed: there is no image
    // to hand the stub, and exporting the embedded (still sealed)
    // image would skip the authentication the reveal performs.
    let error = export_revealed_image().expect_err("export before reveal must fail");
    assert_eq!(error.0, "runtime image has not been revealed");

    // Malformed bytes never install anything.
    let error = import_revealed_image(b"not json").expect_err("malformed import must fail");
    assert_eq!(error.0, "rewrapped runtime image is malformed");

    // A valid import installs, and the export after it returns
    // the same image.
    let (revealed, bytes) = exported_bytes();
    import_revealed_image(&bytes).expect("import valid image");
    let exported = export_revealed_image().expect("export after import");
    let restored: RuntimeImage = serde_json::from_slice(&exported).expect("deserialize export");
    assert_eq!(restored, revealed);
    restored.validate().expect("exported image validates");

    // A second import fails closed: two different images in one
    // process would mean the first one silently loses.
    let error = import_revealed_image(&bytes).expect_err("second import must fail");
    assert_eq!(error.0, "runtime image is already installed");
}
