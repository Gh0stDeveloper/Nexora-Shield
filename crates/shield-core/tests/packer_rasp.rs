#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::packer::{
    pack_dex, packed_asset_name, packed_dex_loader_smali, stub_application_smali, unpack_dex,
    PACKED_DEX_ASSET_DIR,
};
use nexora_shield_core::AndroidRuntimePlan;
use nexora_shield_dex::{refresh_integrity, DEX_ENDIAN_CONSTANT, DEX_HEADER_SIZE};
use nexora_shield_integrity::{
    certificate_sha256, verify_certificate_hash, CertificateHashBinding, Sha256Digest,
};
use nexora_shield_rasp::{
    detect_frida_in_maps, detect_frida_port, detect_writable_executable_mapping, evaluate_tamper,
    may_continue_sensitive_work, parse_tracer_pid, CompiledPolicy, FridaObservation, PolicySpec,
    RaspResponse,
};
use std::collections::BTreeMap;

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

// --- Stub Application + loader: valid, disk only on the 24-25 path ---
//
// Round 10 phase E: the loader gained the on-disk path for API 24-25
// (`DexClassLoader` over a temporary `.dex` in the private code cache
// dir, deleted after install). The whole-loader "no file API at all"
// assertion of the memory-only era is therefore replaced by the split
// assertion: the memory path writes nothing, the disk path is the only
// place that writes, it writes only to the private code cache dir,
// and nothing ever touches external storage.

/// Body of one generated Smali method (header line through `.end
/// method`), for assertions that must hold of a single method rather
/// than of the whole generated loader.
fn method_body<'a>(source: &'a str, method: &str) -> Option<&'a str> {
    let mut search_from = 0;
    loop {
        let header = source[search_from..]
            .find(".method ")?
            .checked_add(search_from)?;
        let line_end = source[header..].find('\n')?.checked_add(header)?;
        let header_line = &source[header..line_end];
        if header_line.contains(method) {
            let end = source[line_end..]
                .find(".end method")?
                .checked_add(line_end)?;
            return Some(&source[header..end]);
        }
        search_from = line_end + 1;
    }
}

#[test]
fn stub_application_is_valid_and_loader_disk_path_is_gated() {
    let stub = stub_application_smali(Some("Lcom/example/MyApp;"));
    assert!(stub.contains("Ldev/nexora/shield/PackedApplication;"));
    assert!(stub.contains("attachBaseContext"));
    assert!(stub.contains("PackedDexLoader;->loadPackedDex"));
    // `Class.forName` takes the binary name, never the descriptor:
    // the descriptor form would never resolve at runtime. The
    // name ships reversed so the original package is not
    // readable in the stub listing.
    assert!(!stub.contains("com.example.MyApp"));
    assert!(stub.contains("ppAyM.elpmaxe.moc"));
    assert!(
        !stub.contains("Lcom/example/MyApp;"),
        "the stub must not pass a descriptor to Class.forName"
    );
    // No disk-write API anywhere in the stub Application itself.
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

    let loader = packed_dex_loader_smali(1, false);
    assert!(loader.contains("InMemoryDexClassLoader"));
    assert!(loader.contains("ByteBuffer;->wrap"));
    assert!(loader.contains("loadPackedDex"));
    // Runtime errors are opaque: every stub SecurityException
    // carries 0000000000000 and no cause-naming message.
    assert!(loader.contains("0000000000000"));
    assert!(!loader.contains("packed DEX failed integrity check"));
    assert!(!loader.contains("packed DEX has no signing certificates"));
    assert!(!loader.contains("keystore unavailable"));
    // The disk path exists, is gated on SDK < 26, and is the only
    // place that writes — to the private code cache dir, under a
    // random name, deleted after install.
    assert!(loader.contains("installDexForSdk"));
    assert!(loader.contains("installDexOnDisk"));
    assert!(loader.contains("getCodeCacheDir"));
    assert!(loader.contains("Ldalvik/system/DexClassLoader;"));
    let memory = method_body(&loader, "installDex").expect("installDex method");
    for forbidden in [
        "FileOutputStream",
        "File;->",
        "getCodeCacheDir",
        "Ldalvik/system/DexClassLoader;",
    ] {
        assert!(
            !memory.contains(forbidden),
            "{forbidden} must not appear in the memory-only installDex"
        );
    }
    assert!(memory.contains("InMemoryDexClassLoader"));
    // Nothing in the loader ever touches storage outside the app's
    // private directories. Round 10 phase B adds the one exception
    // the plan requires: the first-boot rewrap stores its copies
    // in `getFilesDir()` (private, MODE_PRIVATE, never external
    // storage) — so `getFilesDir` is allowed, but only inside the
    // rewrap methods, never in the memory/disk install paths.
    for forbidden in [
        "getExternalStorageDirectory",
        "getExternalCacheDir",
        "Landroid/os/Environment;",
        "openFileOutput",
        "getCacheDir",
        "RandomAccessFile",
    ] {
        assert!(
            !loader.contains(forbidden),
            "{forbidden} must not appear in the loader"
        );
    }
    // Round 11 keystore diagnostic (Pedro's Redmi 14C,
    // 2026-12-10): the second, deliberate exception is the
    // best-effort diagnostic file, so Pedro can read it
    // without root. It must appear exactly once in the whole
    // loader, and only in `diagnosticFile` — the single
    // resolver both writers call (the boot-failure writer
    // `writeKeystoreDiagnosticFile` and the probe appender
    // `appendKeystoreDiagnosticSection`).
    assert_eq!(
        loader.matches("getExternalFilesDir").count(),
        1,
        "getExternalFilesDir must appear only in diagnosticFile"
    );
    let resolver =
        method_body(&loader, "diagnosticFile").expect("loader must define diagnosticFile");
    assert!(resolver.contains("getExternalFilesDir"));
    assert!(resolver.contains("\"nexora-shield-keystore-diagnostic.txt\""));
    let diagnostic = method_body(&loader, "writeKeystoreDiagnosticFile")
        .expect("loader must define writeKeystoreDiagnosticFile");
    assert!(diagnostic.contains("diagnosticFile(Landroid/content/Context;)Ljava/io/File;"));
    assert!(!diagnostic.contains("getExternalFilesDir"));
    let appender = method_body(&loader, "appendKeystoreDiagnosticSection")
        .expect("loader must define appendKeystoreDiagnosticSection");
    assert!(appender.contains("diagnosticFile(Landroid/content/Context;)Ljava/io/File;"));
    assert!(!appender.contains("getExternalFilesDir"));
    assert!(loader.contains("getFilesDir"));
    for method in ["installDex", "installDexOnDisk", "writeTempDex"] {
        let body =
            method_body(&loader, method).unwrap_or_else(|| panic!("loader must define {method}"));
        assert!(
            !body.contains("getFilesDir"),
            "getFilesDir must not appear in {method}"
        );
    }
    let rewrap_dir = method_body(&loader, "rewrapDir").expect("loader must define rewrapDir");
    assert!(rewrap_dir.contains("getFilesDir"));
    assert!(rewrap_dir.contains("\"nexora-shield-rewrap\""));
    // Default-application variant has no delegation target.
    assert!(!stub_application_smali(None).contains("forName"));
}

fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn push_u16(bytes: &mut Vec<u8>, value: u16) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn write_uleb128(bytes: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        bytes.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn len_u32(value: usize) -> u32 {
    u32::try_from(value).expect("fixture fits in u32")
}

/// A real, minimal, valid DEX: one class `Lcom/test/A;` with one
/// `run()V` method. `fake_dex()` above is only a magic + marker and
/// does not parse, so the data-protection entry point (which parses
/// and validates every unit before packing) needs this instead.
fn real_dex_bytes() -> Vec<u8> {
    let strings = ["Lcom/test/A;", "Ljava/lang/Object;", "V", "run", "A.java"];

    let string_ids_off = DEX_HEADER_SIZE;
    let type_ids_off = string_ids_off + len_u32(strings.len()) * 4;
    let proto_ids_off = type_ids_off + 3 * 4;
    let method_ids_off = proto_ids_off + 12;
    let class_defs_off = method_ids_off + 8;
    let data_off = class_defs_off + 32;

    let mut bytes = vec![0_u8; data_off as usize];
    let mut string_offsets = Vec::with_capacity(strings.len());

    for value in strings {
        string_offsets.push(len_u32(bytes.len()));
        write_uleb128(&mut bytes, len_u32(value.encode_utf16().count()));
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
    }

    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }

    let code_off = len_u32(bytes.len());
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u16(&mut bytes, 0);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 1);
    push_u16(&mut bytes, 0x000e);

    let class_data_off = len_u32(bytes.len());
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 1);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0);
    write_uleb128(&mut bytes, 0x0009);
    write_uleb128(&mut bytes, code_off);

    let file_size = len_u32(bytes.len());
    bytes[0..8].copy_from_slice(b"dex\n035\0");
    put_u32(&mut bytes, 32, file_size);
    put_u32(&mut bytes, 36, DEX_HEADER_SIZE);
    put_u32(&mut bytes, 40, DEX_ENDIAN_CONSTANT);
    put_u32(&mut bytes, 44, 0);
    put_u32(&mut bytes, 48, 0);
    put_u32(&mut bytes, 52, 0);
    put_u32(&mut bytes, 56, len_u32(strings.len()));
    put_u32(&mut bytes, 60, string_ids_off);
    put_u32(&mut bytes, 64, 3);
    put_u32(&mut bytes, 68, type_ids_off);
    put_u32(&mut bytes, 72, 1);
    put_u32(&mut bytes, 76, proto_ids_off);
    put_u32(&mut bytes, 80, 0);
    put_u32(&mut bytes, 84, 0);
    put_u32(&mut bytes, 88, 1);
    put_u32(&mut bytes, 92, method_ids_off);
    put_u32(&mut bytes, 96, 1);
    put_u32(&mut bytes, 100, class_defs_off);
    put_u32(&mut bytes, 104, file_size - data_off);
    put_u32(&mut bytes, 108, data_off);

    for (index, offset) in string_offsets.iter().enumerate() {
        put_u32(&mut bytes, string_ids_off as usize + index * 4, *offset);
    }

    put_u32(&mut bytes, type_ids_off as usize, 0);
    put_u32(&mut bytes, type_ids_off as usize + 4, 1);
    put_u32(&mut bytes, type_ids_off as usize + 8, 2);

    put_u32(&mut bytes, proto_ids_off as usize, 2);
    put_u32(&mut bytes, proto_ids_off as usize + 4, 2);
    put_u32(&mut bytes, proto_ids_off as usize + 8, 0);

    put_u16(&mut bytes, method_ids_off as usize, 0);
    put_u16(&mut bytes, method_ids_off as usize + 2, 0);
    put_u32(&mut bytes, method_ids_off as usize + 4, 3);

    put_u32(&mut bytes, class_defs_off as usize, 0);
    put_u32(&mut bytes, class_defs_off as usize + 4, 1);
    put_u32(&mut bytes, class_defs_off as usize + 8, 1);
    put_u32(&mut bytes, class_defs_off as usize + 12, 0);
    put_u32(&mut bytes, class_defs_off as usize + 16, 4);
    put_u32(&mut bytes, class_defs_off as usize + 20, 0);
    put_u32(&mut bytes, class_defs_off as usize + 24, class_data_off);
    put_u32(&mut bytes, class_defs_off as usize + 28, 0);

    refresh_integrity(&mut bytes).expect("refresh fixture integrity");
    bytes
}

// --- Data protection: pack_transformed_dex (round 4 executor entry) ---

#[test]
fn pack_transformed_dex_packs_units_and_round_trips() {
    let dex = real_dex_bytes();
    let mut units = BTreeMap::new();
    units.insert("classes.dex".to_owned(), dex.clone());
    units.insert("classes2.dex".to_owned(), dex.clone());
    let delivery =
        AndroidRuntimePlan::pack_transformed_dex(&units, Some("Lcom/test/A;"), None, false)
            .expect("pack transformed units");
    assert_eq!(delivery.assets.len(), 2);
    assert_eq!(delivery.assets[0].dex_name, "classes.dex");
    assert_eq!(
        delivery.assets[0].asset_name,
        format!("{PACKED_DEX_ASSET_DIR}/classes.dat")
    );
    assert_eq!(delivery.assets[1].dex_name, "classes2.dex");
    assert_eq!(
        delivery.assets[1].asset_name,
        format!("{PACKED_DEX_ASSET_DIR}/classes2.dat")
    );
    for asset in &delivery.assets {
        assert_eq!(
            unpack_dex(&asset.packed_bytes).expect("unpack packed asset"),
            dex,
            "packed asset for {} must round-trip to the transformed bytes",
            asset.dex_name
        );
    }
    assert!(delivery
        .stub_application_smali
        .contains("Ldev/nexora/shield/PackedApplication;"));
    // `Class.forName` takes the binary name, never the
    // descriptor; it ships reversed (see above).
    assert!(!delivery.stub_application_smali.contains("com.test.A"));
    assert!(delivery.stub_application_smali.contains("A.tset.moc"));
    assert!(
        !delivery.stub_application_smali.contains("Lcom/test/A;"),
        "the stub must not pass a descriptor to Class.forName"
    );
    assert!(delivery.loader_smali.contains("InMemoryDexClassLoader"));
}

#[test]
fn pack_transformed_dex_refuses_empty_invalid_and_non_dex() {
    assert!(
        AndroidRuntimePlan::pack_transformed_dex(&BTreeMap::new(), None, None, false).is_err(),
        "empty input must fail closed"
    );
    let mut bad_name = BTreeMap::new();
    bad_name.insert("foo.dex".to_owned(), real_dex_bytes());
    assert!(
        AndroidRuntimePlan::pack_transformed_dex(&bad_name, None, None, false).is_err(),
        "non-canonical DEX name must fail closed"
    );
    let mut not_dex = BTreeMap::new();
    not_dex.insert("classes.dex".to_owned(), fake_dex());
    assert!(
        AndroidRuntimePlan::pack_transformed_dex(&not_dex, None, None, false).is_err(),
        "bytes that do not parse as a DEX must fail closed"
    );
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
fn rasp_clean_observation_continues_and_tampered_corrupts() {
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
    // Round 10 phase D: fused high-confidence evidence (Frida in
    // maps + tracer + port + rwx mapping) corrupts the derived
    // key silently instead of stopping at an explicit denial. A
    // single signal still only denies (see
    // `rasp_single_signal_denies_without_corrupting`).
    assert_eq!(decision.effective_response, RaspResponse::CorruptKey);
    assert!(decision.corruption_triggered);
    assert!(!may_continue_sensitive_work(&decision));
}

#[test]
fn rasp_single_signal_denies_without_corrupting() {
    let traced_only = FridaObservation {
        maps_text: CLEAN_MAPS.to_owned(),
        status_text: "TracerPid:\t71\n".to_owned(),
        ..FridaObservation::default()
    };
    let (_, _, decision) = evaluate_tamper(&enforce_policy(), &traced_only);
    assert_eq!(
        decision.effective_response,
        RaspResponse::DenySensitiveOperation
    );
    assert!(!decision.corruption_triggered);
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
        packed_dex_loader_smali(1, false)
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
