use nexora_shield_vm::{MetadataSealer, OpcodeAllocation, VmMetadata, VmSecurityBenchmark};

#[test]
fn opcode_maps_are_diverse_across_32_builds() -> Result<(), Box<dyn std::error::Error>> {
    let build_ids = (0..32)
        .map(|index| format!("security-build-{index}"))
        .collect::<Vec<_>>();
    let report = VmSecurityBenchmark::opcode_diversity(b"private-security-seed", &build_ids)?;

    assert_eq!(report.builds, 32);
    assert_eq!(report.unique_opcode_maps, 32);
    assert!(report.maximum_transfer_basis_points <= 3_000);
    Ok(())
}

#[test]
fn tampered_metadata_digest_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let allocation = OpcodeAllocation::derive("metadata-build", b"seed-a")?;
    let metadata = VmMetadata {
        version: 1,
        method_idx: 17,
        register_count: 4,
        instruction_count: 9,
        handler_count: 1,
        constant_pool_digest: [3; 32],
        control_metadata_digest: [5; 32],
        opcode_fingerprint: allocation.fingerprint(),
        bytecode_digest: [4; 32],
    };
    // Option B: there is no seal key to get wrong. Integrity is a
    // keyless digest, so the rejection case is a tampered payload or
    // digest, not a wrong key.
    let sealed = MetadataSealer::seal(&metadata)?;
    assert_eq!(MetadataSealer::verify(&sealed)?, metadata);
    let mut tampered = sealed.clone();
    tampered.payload[0] ^= 1;
    assert!(MetadataSealer::verify(&tampered).is_err());
    let mut tampered_digest = sealed;
    tampered_digest.digest[0] ^= 1;
    assert!(MetadataSealer::verify(&tampered_digest).is_err());
    Ok(())
}
