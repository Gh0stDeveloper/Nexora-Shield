#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::packer::{
    pack_dex, packed_asset_name, packed_dex_loader_smali, stub_application_smali, unpack_dex,
    PACKED_DEX_ASSET_DIR,
};
use nexora_shield_integrity::{
    certificate_sha256, verify_certificate_hash, CertificateHashBinding, Sha256Digest,
};
use nexora_shield_rasp::{
    detect_frida_in_maps, detect_frida_port, detect_writable_executable_mapping, evaluate_tamper,
    may_continue_sensitive_work, parse_tracer_pid, CompiledPolicy, FridaObservation, PolicySpec,
    RaspResponse,
};

fn enforce_policy() -> CompiledPolicy {
    CompiledPolicy::compile(PolicySpec::default()).expect("default policy compiles")
}

fn fake_dex() -> Vec<u8> {
    // Minimal DEX-shaped blob carrying a recoverable marker string.
    let mut bytes = b"dex\n035\0".to_vec();
    bytes.extend_from_slice(b"secret-string-that-must-not-survive-in-clear");
    bytes.extend_from_slice(&[0u8; 9000]);
    bytes
}

// --- Packer: pack/unpack in memory, never on disk ---

#[test]
fn packer_round_trips_in_memory_without_disk() {
    let plain = fake_dex();
    let packed = pack_dex(&plain).expect("pack");
    assert_ne!(packed, plain);
    assert_eq!(unpack_dex(&packed).expect("unpack"), plain);
    // The marker string must not survive in clear inside the packed blob.
    assert!(!packed
        .windows(b"secret-string-that-must-not-survive-in-clear".len())
        .any(|w| w == b"secret-string-that-must-not-survive-in-clear"));
}

#[test]
fn packer_rejects_tampered_blobs() {
    let packed = pack_dex(&fake_dex()).expect("pack");
    for mutated in [
        {
            let mut b = packed.clone();
            b[0] = b'X';
            b
        },
        {
            let mut b = packed.clone();
            b[20] ^= 0xff;
            b
        },
        packed[..10].to_vec(),
        {
            let mut b = packed.clone();
            b.truncate(b.len() - 1);
            b
        },
    ] {
        assert!(
            unpack_dex(&mutated).is_err(),
            "tampered blob must fail closed"
        );
    }
}

#[test]
fn packer_asset_names_are_canonical() {
    assert_eq!(
        packed_asset_name("classes.dex").expect("name"),
        format!("{PACKED_DEX_ASSET_DIR}/classes.dat")
    );
    assert_eq!(
        packed_asset_name("classes3.dex").expect("name"),
        format!("{PACKED_DEX_ASSET_DIR}/classes3.dat")
    );
    assert!(packed_asset_name("classesX.dex").is_err());
    assert!(packed_asset_name("AndroidManifest.xml").is_err());
}

// --- Stub Application + loader: valid, in-memory only ---

#[test]
fn stub_application_is_valid_and_disk_free() {
    let stub = stub_application_smali(Some("Lcom/example/MyApp;"));
    assert!(stub.contains("Ldev/nexora/shield/PackedApplication;"));
    assert!(stub.contains("attachBaseContext"));
    assert!(stub.contains("PackedDexLoader;->loadPackedDex"));
    assert!(stub.contains("Lcom/example/MyApp;"));
    // No disk-write API anywhere in the stub.
    for forbidden in [
        "FileOutputStream",
        "openFileOutput",
        "getFilesDir",
        "getCacheDir",
        "RandomAccessFile",
    ] {
        assert!(
            !stub.contains(forbidden),
            "{forbidden} must not appear in the stub"
        );
    }

    let loader = packed_dex_loader_smali();
    assert!(loader.contains("InMemoryDexClassLoader"));
    assert!(loader.contains("ByteBuffer;->wrap"));
    assert!(loader.contains("loadPackedDex"));
    assert!(loader.contains("packed DEX failed integrity check"));
    for forbidden in [
        "FileOutputStream",
        "openFileOutput",
        "getFilesDir",
        "getCacheDir",
        "RandomAccessFile",
        "File;->",
    ] {
        assert!(
            !loader.contains(forbidden),
            "{forbidden} must not appear in the loader"
        );
    }
    // Default-application variant has no delegation target.
    assert!(!stub_application_smali(None).contains("forName"));
}

// --- RASP: simulated Frida / ptrace / port vectors ---

const CLEAN_MAPS: &str = "7f000000-7f001000 r--p 00000000 00:00 0 /system/lib64/libc.so\n\
     7f001000-7f002000 r-xp 00000000 00:00 0 /system/lib64/libart.so\n";
const FRIDA_MAPS: &str =
    "7f100000-7f200000 r-xp 00000000 00:00 0 /data/local/tmp/frida-agent-64.so\n\
     7f200000-7f300000 rwxp 00000000 00:00 0 [anon]\n";
const FRIDA_TCP: &str = "  0: 0100007F:69A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 0000000000000000 100 0 0 10 0\n";
const OTHER_TCP: &str = "  0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 0000000000000000 100 0 0 10 0\n";

#[test]
fn rasp_detects_simulated_vectors() {
    assert_eq!(detect_frida_in_maps(CLEAN_MAPS), Vec::<String>::new());
    assert_eq!(detect_frida_in_maps(FRIDA_MAPS).len(), 1);
    assert!(!detect_writable_executable_mapping(CLEAN_MAPS));
    assert!(detect_writable_executable_mapping(FRIDA_MAPS));
    assert_eq!(parse_tracer_pid("TracerPid:\t0\n"), Some(0));
    assert_eq!(parse_tracer_pid("TracerPid:\t71\n"), Some(71));
    assert_eq!(parse_tracer_pid("no tracer line\n"), None);
    assert!(detect_frida_port(FRIDA_TCP, ""));
    assert!(!detect_frida_port(OTHER_TCP, ""));
    assert!(!detect_frida_port("", ""));
}

#[test]
fn rasp_clean_observation_continues_and_tampered_denies() {
    let clean = FridaObservation {
        maps_text: CLEAN_MAPS.to_owned(),
        status_text: "TracerPid:\t0\n".to_owned(),
        ..FridaObservation::default()
    };
    let (_, _, decision) = evaluate_tamper(&enforce_policy(), &clean);
    assert_eq!(decision.effective_response, RaspResponse::Continue);
    assert!(may_continue_sensitive_work(&decision));

    let tampered = FridaObservation {
        maps_text: FRIDA_MAPS.to_owned(),
        status_text: "TracerPid:\t71\n".to_owned(),
        tcp_text: FRIDA_TCP.to_owned(),
        ..FridaObservation::default()
    };
    let (signals, _, decision) = evaluate_tamper(&enforce_policy(), &tampered);
    assert!(signals.len() >= 3);
    assert_eq!(
        decision.effective_response,
        RaspResponse::DenySensitiveOperation
    );
    assert!(!may_continue_sensitive_work(&decision));
}

// --- Integrity: certificate-hash binding (hash is not a key) ---

#[test]
fn certificate_hash_binding_verifies_and_rejects() {
    let cert_der = b"fake-certificate-der-bytes-for-test-only";
    let other_der = b"a-different-certificate";
    let binding = CertificateHashBinding::new(cert_der).expect("binding");
    assert_eq!(binding.expected, Sha256Digest::of(cert_der));
    assert_eq!(binding.expected, certificate_sha256(cert_der));
    assert!(binding.verify(cert_der).is_ok());
    assert!(binding.verify(other_der).is_err());
    assert!(binding.verify(b"").is_err());
    assert!(CertificateHashBinding::new(b"").is_err());
    assert!(verify_certificate_hash(cert_der, &binding.expected.to_hex()).is_ok());
    assert!(verify_certificate_hash(cert_der, &Sha256Digest::of(other_der).to_hex()).is_err());
    assert!(verify_certificate_hash(cert_der, "not-hex").is_err());
}

// --- Output APK must not contain key material (byte-level audit) ---

#[test]
fn packed_output_contains_no_key_material_markers() {
    let packed = pack_dex(&fake_dex()).expect("pack");
    let haystack = packed.clone();
    for needle in [
        b"key_share".as_slice(),
        b"DEK".as_slice(),
        b"clave".as_slice(),
        b"root_key".as_slice(),
    ] {
        assert!(
            !haystack.windows(needle.len()).any(|w| w == needle),
            "packed output must not contain {needle:?}"
        );
    }
    // The stub + loader sources likewise carry no key material.
    let sources = format!(
        "{}{}",
        stub_application_smali(None),
        packed_dex_loader_smali()
    );
    for needle in [
        "key_share",
        "DEK",
        "clave",
        "root_key",
        "share_a",
        "share_b",
    ] {
        assert!(
            !sources.contains(needle),
            "{needle} must not appear in stub sources"
        );
    }
}
