//! Option-B runtime image tests: plaintext entries with integrity digests.
//! Nothing here uses a key: the image is built from a build identity
//! alone, and "protection" is translation + integrity, not encryption.
//! The tests assert the honest properties: values round-trip, tampering
//! fails closed, and the plaintext *is* present in the serialized image
//! (anyone with the artifact can read it — that is the documented
//! option-B contract, not a leak to hide).

use nexora_shield_crypto::BuildIdentity;
use nexora_shield_native::RuntimeImage;
use nexora_shield_vm::{ConstantPool, VmInstruction as I, VmMethod, VmRegister as R};

fn image() -> Result<RuntimeImage, Box<dyn std::error::Error>> {
    Ok(RuntimeImage::new(BuildIdentity::new(
        "dev.nexora.runtime",
        "test-build",
    )?)?)
}
fn method() -> VmMethod {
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

#[test]
fn runtime_image_authenticates_string_and_executes_actual_vm_bytecode(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut image = image()?;
    image.protect_string(0, "protected probe \0 فارسی 🔒")?;
    image.protect_int_vm(1, &method())?;
    assert_eq!(
        image.decrypt_string(0)?.as_str(),
        "protected probe \0 فارسی 🔒"
    );
    for (a, b) in [(1, 2), (i32::MAX, 1), (i32::MIN, -1), (-18, 9)] {
        assert_eq!(image.execute_int_vm(1, &[a, b])?, a.wrapping_add(b));
    }
    assert!(image.execute_int_vm(0, &[]).is_err());
    assert!(image.decrypt_string(1).is_err());
    assert!(image.execute_int_vm(1, &[1]).is_err());
    assert!(image.decrypt_string(u32::MAX).is_err());
    // Option B, stated plainly: the plaintext IS in the serialized
    // image (as a byte array — JSON has no byte-string type). Secrecy
    // was removed by design; integrity is what is guaranteed, and the
    // digest checks below are the enforcement.
    let serialized: serde_json::Value = serde_json::from_slice(&serde_json::to_vec(&image)?)?;
    let stored: Vec<u8> = serialized["entries"][0]["plaintext"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_u64().and_then(|v| u8::try_from(v).ok()))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(stored, "protected probe \0 فارسی 🔒".as_bytes());
    assert!(!format!("{image:?}").contains("protected probe"));
    Ok(())
}

#[test]
fn runtime_image_rejects_tamper_wrong_build_and_duplicate_slot(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut original = image()?;
    original.protect_string(0, "secret")?;
    assert!(original.protect_string(0, "duplicate").is_err());
    let mut bad = original.clone();
    bad.entries[0].plaintext[0] ^= 1;
    assert!(bad.decrypt_string(0).is_err());
    bad = original.clone();
    bad.build_id.push('x');
    assert!(bad.decrypt_string(0).is_err());
    bad = original.clone();
    bad.entries[0].digest[0] ^= 1;
    assert!(bad.decrypt_string(0).is_err());
    assert!(bad.authenticate().is_err());
    Ok(())
}

#[test]
fn runtime_vm_refuses_host_operations_and_bounds_loops() -> Result<(), Box<dyn std::error::Error>> {
    let mut image = image()?;
    let mut invalid = method();
    invalid.instructions[0] = I::Call {
        dst: Some(R(0)),
        method: 1,
        args: vec![],
    };
    assert!(image.protect_int_vm(0, &invalid).is_err());
    assert_eq!(image.entries.len(), 0);

    // Option B widening: a backward jump (loop) is now eligible at plan
    // time — it is bounded at execution by the interpreter step limit,
    // so it fails closed instead of hanging.
    let looping = VmMethod {
        method_idx: 1,
        register_count: 1,
        parameter_registers: vec![],
        constants: ConstantPool::default(),
        handlers: vec![],
        instructions: vec![I::Jump { target: 0 }],
    };
    image.protect_int_vm(0, &looping)?;
    assert!(image.execute_int_vm(0, &[]).is_err());
    Ok(())
}

#[test]
fn runtime_vm_executes_loops_and_division_with_handler() -> Result<(), Box<dyn std::error::Error>> {
    use nexora_shield_vm::{
        BranchCondition, VmConstant, VmExceptionHandler, VmInstruction as VI, VmRegister as VR,
    };
    // Sum 1..=n with a backward-branch loop.
    let mut constants = ConstantPool::default();
    let zero = constants.intern(VmConstant::Int(0))?;
    let one = constants.intern(VmConstant::Int(1))?;
    let sum = VmMethod {
        method_idx: 2,
        register_count: 4,
        parameter_registers: vec![VR(0)],
        instructions: vec![
            VI::LoadConst {
                dst: VR(1),
                constant: zero,
            },
            VI::LoadConst {
                dst: VR(2),
                constant: one,
            },
            VI::LoadConst {
                dst: VR(3),
                constant: one,
            },
            VI::Branch {
                condition: BranchCondition::Gt,
                left: VR(2),
                right: Some(VR(0)),
                target: 7,
            },
            VI::Add {
                dst: VR(1),
                left: VR(1),
                right: VR(2),
            },
            VI::Add {
                dst: VR(2),
                left: VR(2),
                right: VR(3),
            },
            VI::Jump { target: 3 },
            VI::Return { src: VR(1) },
        ],
        constants,
        handlers: vec![],
    };
    let mut image = image()?;
    image.protect_int_vm(0, &sum)?;
    assert_eq!(image.execute_int_vm(0, &[5])?, 15);
    assert_eq!(image.execute_int_vm(0, &[0])?, 0);

    // Division by zero with a handler returns the fallback; without a
    // handler it fails closed.
    let mut constants = ConstantPool::default();
    let fallback = constants.intern(VmConstant::Int(-1))?;
    let div = VmMethod {
        method_idx: 3,
        register_count: 3,
        parameter_registers: vec![VR(0), VR(1)],
        instructions: vec![
            VI::Div {
                dst: VR(2),
                left: VR(0),
                right: VR(1),
            },
            VI::Return { src: VR(2) },
            VI::LoadConst {
                dst: VR(2),
                constant: fallback,
            },
            VI::Return { src: VR(2) },
        ],
        constants,
        handlers: vec![VmExceptionHandler {
            start: 0,
            end: 1,
            target: 2,
            type_name: Some("Ljava/lang/ArithmeticException;".to_owned()),
            exception_register: None,
        }],
    };
    image.protect_int_vm(1, &div)?;
    assert_eq!(image.execute_int_vm(1, &[10, 0])?, -1);
    assert_eq!(image.execute_int_vm(1, &[10, 3])?, 3);
    Ok(())
}

#[test]
fn runtime_constant_engine_preserves_integer_and_float_bits_and_rejects_tamper(
) -> Result<(), Box<dyn std::error::Error>> {
    use nexora_shield_crypto::ConstantValue;
    let cases = [
        (ConstantValue::Bool(true), 1),
        (
            ConstantValue::I32(-19),
            u64::from(u32::from_le_bytes((-19i32).to_le_bytes())),
        ),
        (ConstantValue::I64(i64::MIN), 1u64 << 63),
        (ConstantValue::F32(-0.0), u64::from((-0.0f32).to_bits())),
        (ConstantValue::F64(2.5), (2.5f64).to_bits()),
    ];
    let mut runtime = image()?;
    for (index, (value, bits)) in cases.iter().enumerate() {
        let slot = u32::try_from(index)?;
        runtime.protect_constant(slot, value)?;
        assert_eq!(runtime.constant_bits(slot)?, *bits);
        assert!(runtime.decrypt_string(slot).is_err());
        assert!(runtime.execute_int_vm(slot, &[]).is_err());
    }
    assert!(runtime
        .protect_constant(71, &ConstantValue::Bytes(vec![1, 2, 3]))
        .is_err());
    assert!(runtime
        .protect_constant(0, &ConstantValue::Bool(false))
        .is_err());
    runtime.entries[0].plaintext[0] ^= 1;
    assert!(runtime.constant_bits(0).is_err());
    Ok(())
}

#[test]
fn runtime_assets_bind_actual_bundle_path_build_and_slot() -> Result<(), Box<dyn std::error::Error>>
{
    let mut image = RuntimeImage::new(BuildIdentity::new("dev.nexora.assets", "build-a")?)?;
    let data = b"asset-private-\0\xff-payload".to_vec();
    // Option B: the "bundle" is the asset bytes in the clear — there is
    // no encrypted bundle anymore. The binding is path + digest + build.
    let bundle = image.protect_resource(256, "assets/data.bin", data.clone())?;
    assert_eq!(bundle, data);
    assert_eq!(image.resource_slot("assets/data.bin")?, Some(256));
    assert_eq!(image.resource_slot("assets/other.bin")?, None);
    assert_eq!(image.decrypt_resource(256, &bundle)?.as_slice(), data);
    assert!(image
        .protect_resource(257, "assets/data.bin", data.clone())
        .is_err());
    assert!(image
        .protect_resource(257, "resources.arsc", data.clone())
        .is_err());
    assert!(image
        .protect_resource(257, "assets/../bad", data.clone())
        .is_err());
    let mut corrupt = bundle.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    assert!(image.decrypt_resource(256, &corrupt).is_err());
    assert!(image.decrypt_resource(0, &bundle).is_err());
    let other_data = b"other-asset-payload".to_vec();
    let other = image.protect_resource(257, "assets/other.bin", other_data.clone())?;
    assert_eq!(image.decrypt_resource(257, &other)?.as_slice(), other_data);
    assert!(image.decrypt_resource(256, &other).is_err());
    // Documented option-B limit: two assets with byte-identical
    // content produce identical bundles (the bundle IS the asset
    // bytes), so they are indistinguishable at decrypt time. The
    // binding is path + content digest, and it bites as soon as the
    // contents differ, as above.
    let mut wrong_build = image.clone();
    wrong_build.build_id = "wrong-build".into();
    assert!(wrong_build.decrypt_resource(256, &bundle).is_err());
    let empty = image.protect_resource(258, "assets/empty.bin", Vec::new())?;
    assert_eq!(image.decrypt_resource(258, &empty)?.as_slice(), b"");
    assert!(image
        .protect_resource(259, "assets/oversized.bin", vec![1; 1024 * 1024 + 1])
        .is_err());
    image.authenticate()?;
    Ok(())
}

#[test]
fn explicit_runtime_vm_map_rejects_foreign_build_and_broken_decode_without_partial_entries(
) -> Result<(), Box<dyn std::error::Error>> {
    use nexora_shield_vm::OpcodeAllocation;
    let mut image = image()?;
    let foreign = OpcodeAllocation::derive("foreign-build", &[63; 32])?;
    assert!(image
        .protect_int_vm_with_allocation(0, &method(), foreign)
        .is_err());
    assert_eq!(image.entries.len(), 0);
    let allocation = OpcodeAllocation::derive(&image.build_id, &[63; 32])?;
    let mut encoded = serde_json::to_value(&allocation)?;
    encoded["decode"] = serde_json::json!({});
    let malformed = serde_json::from_value(encoded)?;
    assert!(image
        .protect_int_vm_with_allocation(0, &method(), malformed)
        .is_err());
    assert_eq!(image.entries.len(), 0);
    image.protect_int_vm_with_allocation(0, &method(), allocation)?;
    assert_eq!(image.execute_int_vm(0, &[i32::MAX, 1])?, i32::MIN);
    let stats = image.int_vm_evidence(0)?;
    assert_eq!(stats.instruction_count, 2);
    assert_eq!(stats.opcode_map_sha256.len(), 64);
    assert_eq!(stats.opcode_stream_sha256.len(), 64);
    assert!(image.int_vm_evidence(99).is_err());
    Ok(())
}

/// Grupo 4 (O4): a sealed asset round-trips through the
/// per-asset content key, the sealed bytes are not the
/// plaintext, tampering and a foreign schedule fail closed,
/// the clear path refuses a sealed slot, and the lineage
/// open (`open_encrypted_asset`, the runtime `AssetManager`
/// path) opens it with the signing certificate only.
#[test]
fn o4_encrypted_asset_round_trips_and_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    use nexora_shield_crypto::{derive_content_root, KeySchedule};
    use nexora_shield_native::{build_constants, open_encrypted_asset};
    let identity = BuildIdentity::new("dev.nexora.assets", "build-o4")?;
    let mut image = RuntimeImage::new(identity.clone())?;
    // One bound entry so the image validates for build_constants
    // (a real build always carries bindings/constants).
    image.protect_constant(0, &nexora_shield_crypto::ConstantValue::I32(7))?;
    let certificate = [0x42_u8; 32];
    let constants = build_constants(&image)?;
    let root = derive_content_root(&certificate, &constants, &identity)?;
    let schedule = KeySchedule::new(root.as_ref(), identity.clone())?;
    let data = b"o4-secret-asset-payload".to_vec();
    let sealed = image.protect_resource_encrypted(256, "assets/data.bin", &data, &schedule)?;
    assert_ne!(sealed, data, "sealed asset must not be the plaintext");
    assert!(
        !sealed.windows(data.len()).any(|window| window == data),
        "plaintext must not appear inside the sealed container"
    );
    assert!(image.resource_is_encrypted(256)?);
    assert_eq!(
        image
            .decrypt_resource_encrypted(256, &sealed, &schedule)?
            .as_slice(),
        data
    );
    // The clear-but-bound path must never serve a sealed asset.
    assert!(image.decrypt_resource(256, &sealed).is_err());
    // Tamper fails closed.
    let mut corrupt = sealed.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    assert!(image
        .decrypt_resource_encrypted(256, &corrupt, &schedule)
        .is_err());
    // A foreign schedule (another build's root) fails closed.
    let foreign_root = derive_content_root(&[0x24_u8; 32], &constants, &identity)?;
    let foreign = KeySchedule::new(foreign_root.as_ref(), identity)?;
    assert!(image
        .decrypt_resource_encrypted(256, &sealed, &foreign)
        .is_err());
    // Runtime lineage open: the signing certificate opens,
    // a foreign certificate does not.
    assert_eq!(
        open_encrypted_asset(&image, &[certificate], 256, &sealed)?.as_slice(),
        data
    );
    assert!(open_encrypted_asset(&image, &[[0x24_u8; 32]], 256, &sealed).is_err());
    assert!(open_encrypted_asset(&image, &[], 256, &sealed).is_err());
    // Oversized and non-asset paths are refused at seal time.
    assert!(image
        .protect_resource_encrypted(257, "assets/big.bin", &vec![1; 1024 * 1024 + 1], &schedule)
        .is_err());
    assert!(image
        .protect_resource_encrypted(257, "res/raw/data.bin", &data, &schedule)
        .is_err());
    Ok(())
}
