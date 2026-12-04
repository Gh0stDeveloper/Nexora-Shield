//! Option-B schema tests: the runtime image carries no key material, the
//! schema-1 (key-share) format is rejected, and integrity is a digest
//! check over plaintext entries.

use nexora_shield_crypto::BuildIdentity;
use nexora_shield_native::{RuntimeEntryKind, RuntimeImage};
use nexora_shield_vm::{ConstantPool, VmInstruction as I, VmMethod, VmRegister as R};

fn image() -> Result<RuntimeImage, Box<dyn std::error::Error>> {
    let mut image = RuntimeImage::new(BuildIdentity::new("dev.nexora.option-b", "build-1")?)?;
    image.protect_string(0, "no secrets here")?;
    Ok(image)
}

#[test]
fn schema_two_image_has_no_key_material_anywhere() -> Result<(), Box<dyn std::error::Error>> {
    let image = image()?;
    let json = serde_json::to_vec(&image)?;
    let text = String::from_utf8(json.clone())?;
    // No key-share fields, no ciphertext field, no root key, no HMAC key.
    for forbidden in ["key_share", "ciphertext", "root_key", "seal_key", "hmac"] {
        assert!(
            !text.contains(forbidden),
            "serialized image must not mention {forbidden}"
        );
    }
    // The schema field says 2, and the plaintext bytes are present as a
    // byte array (option B stores values in the clear; integrity, not
    // secrecy, is the claim).
    assert!(text.contains("\"schema\":2"));
    let value: serde_json::Value = serde_json::from_slice(&json)?;
    let stored: Vec<u8> = value["entries"][0]["plaintext"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_u64().and_then(|v| u8::try_from(v).ok()))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(stored, b"no secrets here");
    // The Debug rendering carries no value bytes at all.
    assert!(!format!("{image:?}").contains("no secrets here"));
    // Round-trip through JSON preserves the image exactly.
    let restored: RuntimeImage = serde_json::from_slice(&json)?;
    assert_eq!(restored, image);
    restored.authenticate()?;
    Ok(())
}

#[test]
fn schema_one_key_share_document_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    // A schema-1 document: key shares + ciphertext entries. It must not
    // deserialize into a schema-2 image, silently or otherwise.
    let share_a = vec![1_u8; 32];
    let share_b = vec![2_u8; 32];
    let legacy = serde_json::json!({
        "schema": 1,
        "application_id": "dev.nexora.option-b",
        "build_id": "build-1",
        "key_share_a": share_a,
        "key_share_b": share_b,
        "entries": [
            { "slot": 0, "kind": "String", "ciphertext": [3, 4, 5] }
        ],
        "guard_key": null,
        "guard_binding": null
    });
    let bytes = serde_json::to_vec(&legacy)?;
    assert!(serde_json::from_slice::<RuntimeImage>(&bytes).is_err());

    // A schema-2 document with a wrong entry digest deserializes (it is
    // well-formed) but fails validation before anything runs.
    let mut image = image()?;
    let mut json = serde_json::to_value(&image)?;
    let digest_first = json["entries"][0]["digest"][0].as_u64().unwrap_or(0);
    let digest_next = (digest_first + 1) % 256;
    json["entries"][0]["digest"][0] = serde_json::json!(digest_next);
    let tampered: RuntimeImage = serde_json::from_value(json)?;
    assert!(tampered.validate().is_err());
    assert!(tampered.decrypt_string(0).is_err());

    // Mutating the build identity invalidates every entry digest.
    image.build_id = "another-build".to_owned();
    assert!(image.validate().is_err());
    Ok(())
}

#[test]
fn fingerprint_binds_identity_and_entries() -> Result<(), Box<dyn std::error::Error>> {
    let img = image()?;
    let first = img.fingerprint()?;
    assert_eq!(first.len(), 64);
    assert_eq!(img.fingerprint()?, first);
    assert!(first.chars().all(|c| c.is_ascii_hexdigit()));

    let mut other_build = img.clone();
    other_build.build_id = "build-2".to_owned();
    // A different build id changes the digests, so the fingerprint
    // cannot even be computed for the mutated image (validate fails).
    assert!(other_build.fingerprint().is_err());

    let mut other_entry = img.clone();
    other_entry.entries[0].plaintext[0] ^= 1;
    assert!(other_entry.fingerprint().is_err());

    // Same content, fresh image: same fingerprint (deterministic).
    let rebuilt = image()?;
    assert_eq!(rebuilt.fingerprint()?, first);
    Ok(())
}

#[test]
fn int_vm_uses_public_opcode_allocation() -> Result<(), Box<dyn std::error::Error>> {
    let mut image = RuntimeImage::new(BuildIdentity::new("dev.nexora.option-b", "build-9")?)?;
    let method = VmMethod {
        method_idx: 0,
        register_count: 3,
        parameter_registers: vec![R(1), R(2)],
        constants: ConstantPool::default(),
        handlers: vec![],
        instructions: vec![
            I::Mul {
                dst: R(0),
                left: R(1),
                right: R(2),
            },
            I::Return { src: R(0) },
        ],
    };
    image.protect_int_vm(0, &method)?;
    // The stored program decodes with the public (build-id-only)
    // allocation and executes correctly.
    assert_eq!(image.execute_int_vm(0, &[6, 7])?, 42);
    let evidence = image.int_vm_evidence(0)?;
    assert_eq!(evidence.instruction_count, 2);
    // The entry kind is IntVm and the stored bytes are the program
    // encoding in the clear, not ciphertext.
    assert_eq!(image.entries[0].kind, RuntimeEntryKind::IntVm);
    let program: serde_json::Value = serde_json::from_slice(&image.entries[0].plaintext)?;
    assert_eq!(program["method_idx"], 0);
    assert_eq!(program["allocation"]["build_id"], "build-9");
    Ok(())
}
