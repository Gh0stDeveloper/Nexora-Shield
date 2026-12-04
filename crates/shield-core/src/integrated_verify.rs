use super::native::{run, verify_library};
use crate::{android_runtime::AndroidAbi, runtime_smali::refuse, ProtectionRequest, Result};
use nexora_shield_integrity::{CertificateObservation, PackageObservation, Sha256Digest};
use nexora_shield_native::{RuntimeApkGuard, RuntimeEntryKind, RuntimeImage};
use nexora_shield_package::{
    is_legacy_signature_entry, read_decoded_entry, read_zip_directory, sha256_file,
    verify_normalized_equivalence, verify_preserved_entry_payload, AndroidTools, SigningConfig,
};
use nexora_shield_rasp::{
    DebugObservation, EmulatorObservation, HookInjectionObservation, PolicyMode, RaspResponse,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
/// Extract the single signer's SHA-256 digest from `apksigner verify
/// --verbose` output.
/// # Errors
/// Rejects output that does not describe exactly one signer with one
/// certificate digest, and an unparsable digest.
pub fn signer_digest(text: &str) -> Result<Sha256Digest> {
    let counts = text
        .lines()
        .filter_map(|line| line.strip_prefix("Number of signers: "))
        .collect::<Vec<_>>();
    let certificates = text
        .lines()
        .filter(|line| line.contains("certificate SHA-256 digest:"))
        .collect::<Vec<_>>();
    if counts != ["1"]
        || certificates.len() != 1
        || text
            .lines()
            .any(|line| line.starts_with("Signer #") && !line.starts_with("Signer #1 "))
    {
        return Err(refuse(
            "integrated APK requires exactly one observed signer",
        ));
    }
    // Build Tools 37 names the single v3.0 certificate by scheme instead of
    // ordinal. Accept these exact observed layouts, never a suffix-only digest
    // match that could conceal another signer, rotation or a source stamp.
    let digest = certificates[0]
        .strip_prefix("Signer #1 certificate SHA-256 digest: ")
        .or_else(|| certificates[0].strip_prefix("V3.0 Signer: certificate SHA-256 digest: "))
        .ok_or_else(|| refuse("unsupported integrated APK signer observation"))?;
    digest
        .parse()
        .map_err(|_| refuse("invalid signer SHA-256 returned by apksigner"))
}
/// Assert the signed APK carries the same ZIP payloads as the unsigned
/// one it was built from (no entry added, removed, or changed by
/// alignment/signing).
/// # Errors
/// Rejects an unreadable ZIP directory and any payload difference.
pub fn signing_payloads(before: &Path, after: &Path) -> Result<()> {
    let a = read_zip_directory(before)?;
    let b = read_zip_directory(after)?;
    let expected = a
        .entries
        .iter()
        .filter(|e| !is_legacy_signature_entry(&e.name))
        .map(|e| &e.name)
        .collect::<BTreeSet<_>>();
    let actual = b
        .entries
        .iter()
        .filter(|e| !is_legacy_signature_entry(&e.name))
        .map(|e| &e.name)
        .collect::<BTreeSet<_>>();
    if expected != actual {
        return Err(refuse("signing changed final APK payload inventory"));
    }
    for e in &a.entries {
        if is_legacy_signature_entry(&e.name) {
            continue;
        }
        let out = b
            .entries
            .iter()
            .find(|v| v.name == e.name)
            .ok_or_else(|| refuse("signed APK lost a verified payload"))?;
        verify_preserved_entry_payload(before, e, after, out)?;
    }
    Ok(())
}
pub(super) fn final_guard(
    apk: &Path,
    image: &RuntimeImage,
    cert: Sha256Digest,
    version: u64,
    mode: PolicyMode,
) -> Result<usize> {
    // Integrated lane: fixed four-ABI set (`AndroidAbi::ALL`, the same
    // set `compile` builds). Byte-identical behaviour.
    final_guard_for_abis(
        apk,
        image,
        cert,
        version,
        mode,
        &AndroidAbi::ALL.into_iter().collect(),
    )
}

/// Final verification over the SIGNED final APK (never the unsigned
/// staging artifact): the integrity graph must verify against the
/// bound certificate/package/version, the host RASP contract must
/// answer `Continue` for normal observations and `Report`/`Deny` for
/// traced observations according to the mode, and every protected
/// string must be unrecoverable from the final payloads.
///
/// `expected_abis` is the input APK's ABI set from `executor_abis`:
/// the final APK must contain exactly one fingerprint-verified runtime
/// library per expected ABI — no more, no less.
/// # Errors
/// Rejects a failed graph, a wrong RASP response, a recoverable
/// protected string, or a missing/extra runtime ABI.
pub fn final_guard_for_abis(
    apk: &Path,
    image: &RuntimeImage,
    cert: Sha256Digest,
    version: u64,
    mode: PolicyMode,
    expected_abis: &BTreeSet<AndroidAbi>,
) -> Result<usize> {
    let guard = RuntimeApkGuard::verify(
        apk,
        image,
        CertificateObservation::new([cert], [])
            .map_err(|_| refuse("invalid final signer observation"))?,
        PackageObservation::new(&image.application_id, version, None)
            .map_err(|_| refuse("invalid final package observation"))?,
    )
    .map_err(|_| refuse("signed final APK failed its actual integrity graph"))?;
    let normal = guard.evaluate(
        &DebugObservation::default(),
        &EmulatorObservation::default(),
        &HookInjectionObservation::default(),
    );
    if normal.effective_response != RaspResponse::Continue || normal.policy_mode != mode {
        return Err(refuse(
            "final RASP policy rejected normal host observations",
        ));
    }
    let traced = guard.evaluate(
        &DebugObservation {
            tracer_pid: Some(71),
            ..DebugObservation::default()
        },
        &EmulatorObservation::default(),
        &HookInjectionObservation::default(),
    );
    let expected = if mode == PolicyMode::ReportOnly {
        RaspResponse::Report
    } else {
        RaspResponse::DenySensitiveOperation
    };
    if traced.effective_response != expected {
        return Err(refuse("final RASP response differs from selected mode"));
    }
    verify_payloads(apk, image, expected_abis)?;
    Ok(guard.checks_verified)
}
fn verify_payloads(
    apk: &Path,
    image: &RuntimeImage,
    expected_abis: &BTreeSet<AndroidAbi>,
) -> Result<()> {
    let directory = read_zip_directory(apk)?;
    let strings = image
        .entries
        .iter()
        .filter(|e| e.kind == RuntimeEntryKind::String)
        .map(|e| {
            image
                .decrypt_string(e.slot)
                .map_err(|_| refuse("final string authentication failed"))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut abis = BTreeSet::new();
    for e in &directory.entries {
        let bytes = read_decoded_entry(apk, e, 64 * 1024 * 1024)?;
        for value in &strings {
            for p in string_encodings(value) {
                if p.len() >= 8 && bytes.windows(p.len()).any(|v| v == p.as_slice()) {
                    return Err(refuse(
                        "selected plaintext string remains recoverable from final APK payloads",
                    ));
                }
            }
        }
        if let Some(abi) = e
            .name
            .strip_prefix("lib/")
            .and_then(|v| v.strip_suffix("/libnexora_runtime.so"))
        {
            verify_library(&bytes, abi, image)?;
            let abi = AndroidAbi::from_name(abi).ok_or_else(|| {
                refuse("final APK contains a runtime library for an unsupported ABI")
            })?;
            abis.insert(abi);
        }
    }
    if &abis != expected_abis {
        return Err(refuse("final APK is missing a verified runtime ABI"));
    }
    image
        .authenticate()
        .map_err(|_| refuse("final runtime authentication failed"))?;
    Ok(())
}
fn string_encodings(value: &str) -> Vec<zeroize::Zeroizing<Vec<u8>>> {
    let units = zeroize::Zeroizing::new(value.encode_utf16().collect::<Vec<_>>());
    let mut m = zeroize::Zeroizing::new(Vec::new());
    for c in units.iter().copied() {
        let lo = c.to_le_bytes()[0];
        if (1..=0x7f).contains(&c) {
            m.push(lo);
        } else if c <= 0x7ff {
            m.extend_from_slice(&[0xc0 | (c >> 6).to_le_bytes()[0], 0x80 | (lo & 63)]);
        } else {
            m.extend_from_slice(&[
                0xe0 | (c >> 12).to_le_bytes()[0],
                0x80 | ((c >> 6).to_le_bytes()[0] & 63),
                0x80 | (lo & 63),
            ]);
        }
    }
    vec![
        zeroize::Zeroizing::new(value.as_bytes().to_vec()),
        zeroize::Zeroizing::new(units.iter().flat_map(|c| c.to_le_bytes()).collect()),
        m,
    ]
}
/// Assert the finished APK is 4-byte aligned (`zipalign -c`).
/// # Errors
/// Rejects a missing zipalign tool, a timeout, and any alignment
/// failure.
pub fn final_alignment(tools: &AndroidTools, apk: &Path, work: &Path) -> Result<()> {
    let mut c = Command::new(&tools.zipalign);
    c.args(["-c", "-P", "16", "4"]).arg(apk);
    let _ = run(
        &mut c,
        work,
        Duration::from_secs(60),
        "final APK alignment verification",
    )?;
    Ok(())
}

/// Ordinary-executor finish: align + sign + verify INSIDE the
/// transaction workspace (`work`), generalising the integrated lane's
/// `finish_apk`. This is the ONLY place the executor aligns or signs:
/// it never calls `protect_apk` (Phase A), which would re-normalise the
/// ZIP and destroy the transformed DEX/runtime payloads' verified
/// layout.
///
/// Production signing policy, re-asserted here from the frozen request
/// (the planner already enforces it, this is defence in depth):
/// minSdk >= 24 and APK Signature Scheme v2 or v3 — and the schemes
/// apksigner actually verified must include the requested ones
/// (`verify_signature_schemes`). The signer digest of the finished APK
/// must equal the certificate bound into the integrity graph
/// (`expected`); a mismatch fails closed with no published output.
/// # Errors
/// Rejects a missing signing configuration, a signing policy violation,
/// alignment/signing/verification failures, and a signer mismatch.
pub fn finish_production_apk(
    request: &ProtectionRequest,
    unsigned: &Path,
    work: &Path,
    expected: Sha256Digest,
    versions: &mut BTreeMap<String, String>,
) -> Result<PathBuf> {
    let signing = request
        .signing
        .as_ref()
        .ok_or_else(|| refuse("production signing configuration required"))?;
    finish_production_apk_with_tools(
        unsigned,
        work,
        expected,
        signing,
        request.zipalign.as_deref(),
        request.apksigner.as_deref(),
        versions,
    )
}

/// Same finish as `finish_production_apk`, but with the signing
/// configuration and tool paths supplied directly instead of through a
/// `ProtectionRequest`. The registered executor implementation is
/// constructed from the request's material, not from the request
/// itself, so it calls this form; the request form above is the same
/// code path with the request's own values.
/// # Errors
/// Rejects a signing policy below minSdk 24 or without v2/v3, missing
/// tools, and any alignment, signing, or final-verification failure.
pub fn finish_production_apk_with_tools(
    unsigned: &Path,
    work: &Path,
    expected: Sha256Digest,
    signing: &SigningConfig,
    zipalign: Option<&Path>,
    apksigner: Option<&Path>,
    versions: &mut BTreeMap<String, String>,
) -> Result<PathBuf> {
    if signing.min_sdk < 24 || (!signing.v2 && !signing.v3) {
        return Err(refuse(
            "production signing requires minSdk >= 24 and APK Signature Scheme v2 or v3",
        ));
    }
    let tools = AndroidTools::discover(zipalign, apksigner)?;
    let aligned = work.join("aligned.apk");
    tools
        .align(unsigned, &aligned)
        .map_err(|_| refuse("production alignment failed"))?;
    verify_normalized_equivalence(unsigned, &aligned)?;
    let signed = work.join("signed.apk");
    tools
        .sign(&aligned, &signed, signing)
        .map_err(|_| refuse("production APK signing failed; no output published"))?;
    let diagnostics = tools
        .verify_signature(&signed, signing.min_sdk)
        .map_err(|_| refuse("final APK signature verification failed"))?;
    verify_signature_schemes(&diagnostics, signing)?;
    if signer_digest(&diagnostics)? != expected {
        return Err(refuse(
            "final APK signer differs from the certificate bound into its guard",
        ));
    }
    signing_payloads(unsigned, &signed)?;
    final_alignment(&tools, &signed, work)?;
    let mut command = Command::new(&tools.apksigner);
    command.arg("version");
    let version = run(
        &mut command,
        work,
        Duration::from_secs(30),
        "apksigner version",
    )?;
    if version.trim().is_empty() || version.trim().len() > 128 || version.trim().contains('\n') {
        return Err(refuse("invalid apksigner version response"));
    }
    versions.insert("apksigner".into(), version.trim().into());
    versions.insert(
        "zipalign_binary_sha256".into(),
        sha256_file(&tools.zipalign)?,
    );
    versions.insert(
        "apksigner_launcher_sha256".into(),
        sha256_file(&tools.apksigner)?,
    );
    Ok(signed)
}

/// Assert the signature schemes the production policy requires are the
/// schemes apksigner actually verified. `diagnostics` is the `--verbose`
/// output of `apksigner verify`: one
/// `Verified using vN scheme (APK Signature Scheme vN): true` line per
/// scheme. A requested scheme that is absent or `false` fails closed —
/// the signature must be v2 or v3 as requested, never v1-only.
/// # Errors
/// Rejects a requested scheme that apksigner did not verify as `true`.
pub fn verify_signature_schemes(diagnostics: &str, signing: &SigningConfig) -> Result<()> {
    for (scheme, wanted) in [("v2", signing.v2), ("v3", signing.v3)] {
        if !wanted {
            continue;
        }
        let line = format!("Verified using {scheme} scheme (APK Signature Scheme {scheme}): true");
        if !diagnostics.lines().any(|l| l.trim() == line) {
            return Err(refuse(&format!(
                "final APK signature scheme {scheme} was requested but not verified"
            )));
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signer_parser_requires_one_exact_certificate_digest() {
        let d = "a".repeat(64);
        let legacy = format!("Number of signers: 1\nSigner #1 certificate SHA-256 digest: {d}\n");
        assert!(signer_digest(&legacy).is_ok());
        for text in [
            "none".into(),
            format!("Signer #1 certificate SHA-256 digest: {d}\n"),
            legacy.replace("Number of signers: 1", "Number of signers: 2"),
            format!("{legacy}Number of signers: 1\n"),
            format!("{legacy}Signer #2 certificate SHA-256 digest: {d}\n"),
            format!("{legacy}Signer #3 certificate DN: other\n"),
            format!("{legacy}Signer #1 certificate SHA-256 digest: {d}\n"),
            legacy.replace(&d, "invalid"),
        ] {
            assert!(signer_digest(&text).is_err());
        }
    }
    #[test]
    fn signer_parser_accepts_build_tools_37_single_v3_observation() {
        let d = "b".repeat(64);
        let modern =
            format!("Number of signers: 1\nV3.0 Signer: certificate SHA-256 digest: {d}\n");
        assert_eq!(signer_digest(&modern).ok(), d.parse().ok());
        for text in [
            modern.replace("Number of signers: 1", "Number of signers: 2"),
            modern.replace("V3.0 Signer:", "V3.1 Signer:"),
            modern.replace("V3.0 Signer:", "Unknown Signer:"),
            modern.replace(&d, "invalid"),
            format!("{modern}V3.0 Signer: certificate SHA-256 digest: {d}\n"),
            format!("{modern}V3.1 Signer: certificate SHA-256 digest: {d}\n"),
            format!("{modern}Signer #1 certificate SHA-256 digest: {d}\n"),
            format!("{modern}Source Stamp Signer certificate SHA-256 digest: {d}\n"),
        ] {
            assert!(signer_digest(&text).is_err());
        }
    }
    #[test]
    fn signature_scheme_observation_requires_requested_schemes() {
        let signing = |v2: bool, v3: bool| SigningConfig {
            keystore: PathBuf::from("test.keystore"),
            key_alias: "test".into(),
            keystore_password_env: "TEST_KS_PASS".into(),
            key_password_env: None,
            min_sdk: 24,
            v1: false,
            v2,
            v3,
        };
        let diagnostics = "Verifies\nVerified using v1 scheme (JAR signing): false\nVerified using v2 scheme (APK Signature Scheme v2): true\nVerified using v3 scheme (APK Signature Scheme v3): false\nVerified using v3.1 scheme (APK Signature Scheme v3.1): false\nNumber of signers: 1\n";
        assert!(verify_signature_schemes(diagnostics, &signing(true, false)).is_ok());
        assert!(verify_signature_schemes(diagnostics, &signing(false, false)).is_ok());
        assert!(verify_signature_schemes(diagnostics, &signing(false, true)).is_err());
        assert!(verify_signature_schemes(diagnostics, &signing(true, true)).is_err());
        assert!(verify_signature_schemes("Verifies\n", &signing(true, false)).is_err());
        let v3 = diagnostics.replace(
            "Verified using v3 scheme (APK Signature Scheme v3): false",
            "Verified using v3 scheme (APK Signature Scheme v3): true",
        );
        assert!(verify_signature_schemes(&v3, &signing(true, true)).is_ok());
    }
    #[test]
    fn exposure_probes_cover_dex_modified_utf8() {
        let p = string_encodings("a\0🔒");
        assert_eq!(
            p[2].as_slice(),
            &[97, 192, 128, 237, 160, 189, 237, 180, 146]
        );
        assert_ne!(p[0].as_slice(), p[2].as_slice());
    }
}
