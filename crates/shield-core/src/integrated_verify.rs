use super::native::{run, verify_library};
use crate::{
    android_runtime::AndroidAbi,
    packer::{
        packed_asset_name, unpack_dex, PackingSchedule, PACKED_DEX_ASSET_DIR, PACKER_MAGIC,
        PACKER_MAGIC_V2,
    },
    runtime_smali::refuse,
    ProtectionRequest, Result,
};
use nexora_shield_dex::{canonical_dex_index, canonical_dex_name, DexParser};
use nexora_shield_integrity::{CertificateObservation, PackageObservation, Sha256Digest};
use nexora_shield_native::{RuntimeApkGuard, RuntimeEntry, RuntimeEntryKind, RuntimeImage};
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
    expected_abis: &BTreeSet<AndroidAbi>,
    packing: Option<&PackingSchedule>,
) -> Result<usize> {
    // Integrated lane: the same present-ABIs-only set `compile`
    // built and staging injected (`executor_abis`).
    final_guard_for_abis(apk, image, cert, version, mode, expected_abis, packing)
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
///
/// `packing` is the round 10 phase A v2 schedule, when the run packed
/// encrypted: `verify_payloads` opens each `.dat` to plaintext and
/// sweeps the final APK for recoverable plaintext probes, and
/// `verify_packed_dex_assets` (called from the orchestrator, not from
/// here) opens v2 units with it. `None` is the v1 lane — a v2 `.dat`
/// with no schedule fails closed.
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
    packing: Option<&PackingSchedule>,
) -> Result<usize> {
    let certificate = CertificateObservation::new([cert], [])
        .map_err(|_| refuse("invalid final signer observation"))?;
    let package = PackageObservation::new(&image.application_id, version, None)
        .map_err(|_| refuse("invalid final package observation"))?;
    let guard = RuntimeApkGuard::verify(apk, image, &certificate, &package)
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
    // Fase 1 Grupo 2: the traced answer follows the module
    // selection recorded in the signed manifest, capped by the
    // policy mode. R1 not applied (Standard) means the tracer
    // observation produces no signal at all; R1 notify
    // (Hardened) records and allows; R1 close/degrade under
    // Enforce (Maximum) denies. ReportOnly caps any blocking
    // response at record-only.
    let expected = match guard.rasp_module_response(nexora_shield_rasp::RaspModule::R1) {
        None => RaspResponse::Continue,
        Some(
            nexora_shield_integrity::ModuleResponse::Close
            | nexora_shield_integrity::ModuleResponse::Degrade,
        ) if mode == PolicyMode::Enforce => RaspResponse::DenySensitiveOperation,
        Some(_) => RaspResponse::Report,
    };
    if traced.effective_response != expected {
        return Err(refuse("final RASP response differs from selected mode"));
    }
    verify_payloads(apk, image, expected_abis, packing, Some(cert))?;
    Ok(guard.checks_verified)
}
/// Canonical packed-`.dat` load order for a protected APK built from
/// `dex_count` input DEX units: `assets/nexora-shield/packed/classes.dat`
/// first, then `classes2.dat`, `classes3.dat`, … — one asset per input
/// DEX, in canonical DEX order. The loader installs the hidden DEXes in
/// this order; the name of each asset derives from its original DEX
/// entry (`classesN.dex` → `classesN.dat`).
#[must_use]
pub fn packed_load_order(dex_count: usize) -> Vec<String> {
    (1..=dex_count)
        .filter_map(|index| packed_asset_name(&canonical_dex_name(u32::try_from(index).ok()?)).ok())
        .collect()
}

/// Verify the packed lane's delivery inside a finished APK, against the
/// frozen plan's DEX count (round 6, generalised to N input DEXes).
///
/// The protected APK must carry exactly one visible DEX — the stub
/// (`classes.dex`) — plus exactly one `.dat` asset per input DEX,
/// each unpacking to a valid DEX. Fails closed when a `.dat` is
/// missing, an unexpected `.dat` (or any other entry under the
/// packed-asset directory) is present, or a `.dat` does not unpack
/// to a DEX.
///
/// Stored order is deliberately NOT part of the invariant: since
/// round 6 the loader opens each `.dat` by its explicit canonical
/// name, in canonical order, so the order the entries happen to be
/// stored in the APK (alphabetical — the ZIP writer sorts entries,
/// so past 9 DEXes `classes10.dat` is stored before `classes2.dat`)
/// cannot misload anything. An earlier revision of this check
/// required canonical storage order and failed closed past 9 DEXes;
/// that bound is gone with the explicit loader.
///
/// Returns the verified load order (canonical asset names).
/// # Errors
/// Rejects any missing, extra, out-of-order or corrupt packed unit,
/// and any visible DEX beyond the stub.
pub fn verify_packed_dex_assets(
    apk: &Path,
    expected_dex_count: usize,
    packing: Option<&PackingSchedule>,
) -> Result<Vec<String>> {
    // Opaque production names derive from the run's asset-name
    // key; legacy/hand-built packings keep the canonical names.
    let expected: Vec<String> = match packing.filter(|schedule| schedule.opaque_asset_names()) {
        Some(schedule) => (0..expected_dex_count)
            .filter_map(|index| schedule.packed_asset_path_opaque(u32::try_from(index).ok()?))
            .collect(),
        None => packed_load_order(expected_dex_count),
    };
    if expected.len() != expected_dex_count {
        return Err(refuse(
            "packed DEX load order cannot be built for the frozen plan",
        ));
    }
    let directory = read_zip_directory(apk)?;
    let mut visible_dex = Vec::new();
    let mut packed_in_apk_order = Vec::new();
    for entry in &directory.entries {
        if canonical_dex_index(&entry.name).is_some() {
            visible_dex.push(entry.name.clone());
        }
        if entry.name.starts_with(&format!("{PACKED_DEX_ASSET_DIR}/")) {
            packed_in_apk_order.push(entry.name.clone());
        }
    }
    if visible_dex != ["classes.dex"] {
        return Err(refuse(&format!(
            "packed APK must carry exactly the stub DEX; visible DEX entries: {}",
            visible_dex.join(",")
        )));
    }
    // Missing: expected names (opaque or legacy) must be present
    // as entries. Unexpected: any legacy packed-directory entry
    // outside the expected set — on an opaque run that is a
    // revealing leftover and fails closed. Extra opaque-shaped
    // entries cannot be told apart from the guard/container here;
    // the guard graph inventory pins the exact entry set.
    let present: BTreeSet<&str> = directory
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    for asset in &expected {
        if !present.contains(asset.as_str()) {
            return Err(refuse(&format!(
                "packed DEX asset {asset} is missing from the protected APK"
            )));
        }
    }
    for asset in &packed_in_apk_order {
        if !expected.contains(asset) {
            return Err(refuse(&format!(
                "unexpected packed DEX asset {asset} in the protected APK"
            )));
        }
    }
    // Stored order is not checked: the loader opens each `.dat` by
    // explicit canonical name, so alphabetical storage order (which
    // past 9 DEXes puts `classes10.dat` before `classes2.dat`) is
    // harmless. What matters is the exact set, verified above, and
    // that every asset unpacks to a valid DEX, verified below.
    for asset in &expected {
        let entry = directory
            .entries
            .iter()
            .find(|entry| &entry.name == asset)
            .ok_or_else(|| refuse("packed DEX asset disappeared during verification"))?;
        let packed = read_decoded_entry(apk, entry, 64 * 1024 * 1024)?;
        let unpacked = unpack_packed_asset(&packed, asset, packing).map_err(|error| {
            refuse(&format!(
                "packed DEX asset {asset} does not unpack: {error}"
            ))
        })?;
        DexParser::parse(&unpacked).map_err(|error| {
            refuse(&format!(
                "packed DEX asset {asset} does not unpack to a valid DEX: {error}"
            ))
        })?;
    }
    Ok(expected)
}

/// Open one packed `.dat` asset to its plaintext DEX, dispatching on
/// the format magic: v1 (`NXPK0001`) unpacks as before, v2
/// (`NXPK0002`) opens with the run's packing schedule, and any other
/// magic fails closed — a shipped `.dat` in an unknown format is
/// never treated as a valid unit.
fn unpack_packed_asset(
    packed: &[u8],
    asset: &str,
    packing: Option<&PackingSchedule>,
) -> Result<Vec<u8>> {
    if packed.starts_with(PACKER_MAGIC) {
        return unpack_dex(packed).map_err(|error| refuse(&format!("v1 unpack failed: {error}")));
    }
    if packed.starts_with(PACKER_MAGIC_V2) {
        let packing = packing.ok_or_else(|| {
            refuse(&format!(
                "packed DEX asset {asset} is encrypted (v2) but no packing schedule was provided for verification"
            ))
        })?;
        // Logical unit id = the `.dat` asset file name (e.g.
        // `classes.dat`) — the name the runtime stub opens the asset
        // by, and the id the packer sealed under. Round 11 Fase A:
        // the schedule dispatches to the white-box-wrapped open when
        // it built tables, so final-verify opens the wrapped units
        // the executor now emits — and still opens legacy units.
        let unit_name = asset.rsplit('/').next().unwrap_or(asset);
        return packing
            .unpack_unit(packed, unit_name)
            .map_err(|error| refuse(&format!("v2 unpack failed: {error}")));
    }
    Err(refuse(&format!(
        "packed DEX asset {asset} has an unknown format magic"
    )))
}

/// 64-byte probes cut from a decrypted DEX plaintext for the
/// recoverability sweep in `verify_payloads`: start, middle and end
/// (or the whole plaintext when it is 32–63 bytes). A probe shorter
/// than 32 bytes is skipped — it could match by chance and proves
/// nothing. DEXes are never that small in practice (the header alone
/// is 112 bytes).
fn plaintext_probes(plaintext: &[u8]) -> Vec<&[u8]> {
    const PROBE: usize = 64;
    if plaintext.len() >= PROBE {
        let middle = plaintext.len() / 2;
        vec![
            &plaintext[..PROBE],
            &plaintext[middle - PROBE / 2..middle + PROBE / 2],
            &plaintext[plaintext.len() - PROBE..],
        ]
    } else if plaintext.len() >= 32 {
        vec![plaintext]
    } else {
        Vec::new()
    }
}

fn verify_payloads(
    apk: &Path,
    image: &RuntimeImage,
    expected_abis: &BTreeSet<AndroidAbi>,
    packing: Option<&PackingSchedule>,
    certificate: Option<Sha256Digest>,
) -> Result<()> {
    let directory = read_zip_directory(apk)?;
    // Round 10 phase C — the string probes need plaintext: open
    // the sealed entries of a COPY under the run's schedule. The
    // sealed image itself is what `verify_library` checks below
    // (its fingerprint marker binds the sealed form), so the
    // reveal stays on the clone and never mutates the frozen plan
    // image. A sealed image with no schedule fails closed: there
    // is no key to open it with, and guessing is not verification.
    // The reveal verifies every sealed digest, so the sweep probes
    // the exact plaintext the `.so` will serve at runtime.
    let revealed = reveal_image_for_sweep(image, packing, certificate)?;
    let strings = revealed
        .entries
        .iter()
        .filter(|e| e.kind == RuntimeEntryKind::String)
        .map(|e| {
            revealed
                .decrypt_string(e.slot)
                .map_err(|_| refuse("final string authentication failed"))
        })
        .collect::<Result<Vec<_>>>()?;
    // Round 10 phase A — plaintext sweep: open every packed `.dat`
    // to its plaintext DEX and cut probes from it. The sweep below
    // then asserts no probe appears in ANY decoded entry of the
    // final APK — which also catches a shipped v1/plaintext `.dat`,
    // whose packed bytes would still contain the plaintext.
    let mut probes: Vec<Vec<u8>> = Vec::new();
    // Packed units: legacy directory entries, plus — on an
    // opaque-named run — the contiguous DexUnit tokens present
    // in the APK (the count is not threaded here; canonical
    // units are contiguous from index 0, and the exact set is
    // pinned by `verify_packed_dex_assets` + the guard graph).
    let mut packed_names: BTreeSet<String> = directory
        .entries
        .iter()
        .filter(|entry| entry.name.starts_with(&format!("{PACKED_DEX_ASSET_DIR}/")))
        .map(|entry| entry.name.clone())
        .collect();
    if let Some(schedule) = packing.filter(|schedule| schedule.opaque_asset_names()) {
        let present: BTreeSet<&str> = directory
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        for index in 0..64_u32 {
            match schedule.packed_asset_path_opaque(index) {
                Some(name) if present.contains(name.as_str()) => {
                    packed_names.insert(name);
                }
                _ => break,
            }
        }
    }
    for entry in &directory.entries {
        if !packed_names.contains(&entry.name) {
            continue;
        }
        let packed = read_decoded_entry(apk, entry, 64 * 1024 * 1024)?;
        let plaintext = unpack_packed_asset(&packed, &entry.name, packing).map_err(|error| {
            refuse(&format!(
                "packed DEX asset {} does not unpack for the plaintext sweep: {error}",
                entry.name
            ))
        })?;
        for probe in plaintext_probes(&plaintext) {
            probes.push(probe.to_vec());
        }
    }
    let mut abis = BTreeSet::new();
    for e in &directory.entries {
        // Native containers aggregate many libraries, so one
        // container can exceed the single-library 64 MiB bound;
        // give containers a larger host-read cap. The probe scan
        // still runs over the full decoded bytes.
        let cap = if crate::native_container::is_native_container_asset(&e.name)
            || nexora_shield_crypto::is_opaque_asset_path(&e.name)
        {
            512 * 1024 * 1024
        } else {
            64 * 1024 * 1024
        };
        let bytes = read_decoded_entry(apk, e, cap)?;
        for value in &strings {
            for p in string_encodings(value) {
                if p.len() >= 8 && bytes.windows(p.len()).any(|v| v == p.as_slice()) {
                    return Err(refuse(
                        "selected plaintext string remains recoverable from final APK payloads",
                    ));
                }
            }
        }
        for probe in &probes {
            if !probe.is_empty() && bytes.windows(probe.len()).any(|v| v == probe.as_slice()) {
                return Err(refuse(&format!(
                    "decrypted DEX plaintext remains recoverable from final APK entry {}",
                    e.name
                )));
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

/// Open the sealed entries of a runtime image for the final
/// plaintext sweep, on a clone. Schema-2 images pass through
/// untouched; a sealed image needs the run's packing schedule,
/// and fails closed without one.
fn reveal_image_for_sweep(
    image: &RuntimeImage,
    packing: Option<&PackingSchedule>,
    certificate: Option<Sha256Digest>,
) -> Result<RuntimeImage> {
    if !image.entries.iter().any(RuntimeEntry::is_sealed) {
        return Ok(image.clone());
    }
    if let Some(packing) = packing {
        let mut revealed = image.clone();
        revealed
            .reveal_sealed_entries(&packing.schedule)
            .map_err(|error| {
                refuse(&format!(
                    "sealed runtime image does not open for the final sweep: {error}"
                ))
            })?;
        return Ok(revealed);
    }
    // No packing schedule: the image was sealed at guard bind
    // (non-packed lane). Host-side reveal re-derives the schedule
    // from the bound signer certificate + the image's own
    // per-build constants — the same recipe the runtime uses.
    // Both gate forms are tried host-side (the gate is a runtime
    // evidence requirement, not a host secret); a wrong/absent
    // certificate fails closed.
    let certificate = certificate.ok_or_else(|| {
        refuse("sealed runtime image without a packing schedule for the final sweep")
    })?;
    let identity = nexora_shield_crypto::BuildIdentity::new(&image.application_id, &image.build_id)
        .map_err(|_| refuse("sealed runtime image identity is invalid for the final sweep"))?;
    let constants = nexora_shield_native::build_constants(image)
        .map_err(|_| refuse("sealed runtime image constants are invalid for the final sweep"))?;
    for gate in [
        nexora_shield_crypto::ContentKeyGate::Ungated,
        nexora_shield_crypto::ContentKeyGate::StrongGate,
    ] {
        let Ok(root) = nexora_shield_crypto::derive_content_root_gated(
            &certificate.0,
            &constants,
            &identity,
            gate,
        ) else {
            continue;
        };
        let Ok(schedule) = nexora_shield_crypto::KeySchedule::new(root.as_ref(), identity.clone())
        else {
            continue;
        };
        let mut revealed = image.clone();
        if revealed.reveal_sealed_entries(&schedule).is_ok() {
            return Ok(revealed);
        }
    }
    Err(refuse(
        "sealed runtime image does not open for the final sweep",
    ))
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

    // --- Round 6: packed multi-DEX verification ---------------------

    #[test]
    fn packed_load_order_is_canonical() {
        assert_eq!(
            packed_load_order(1),
            vec!["assets/nexora-shield/packed/classes.dat".to_owned()]
        );
        assert_eq!(
            packed_load_order(3),
            vec![
                "assets/nexora-shield/packed/classes.dat".to_owned(),
                "assets/nexora-shield/packed/classes2.dat".to_owned(),
                "assets/nexora-shield/packed/classes3.dat".to_owned(),
            ]
        );
        assert_eq!(packed_load_order(0), Vec::<String>::new());
    }

    #[test]
    fn loader_installs_explicit_assets_in_canonical_order_without_listing() {
        // Structural form of the load-order test available without
        // execution: the generated loader opens each packed asset by
        // its explicit canonical name, in canonical DEX order, and
        // never lists the directory — so neither the `AssetManager`
        // listing order nor the APK storage order (alphabetical past
        // 9 DEXes) can misload anything. The 10-unit shape pins the
        // boundary the list-based loader got wrong: `classes10.dat`
        // must come after `classes9.dat`, never before `classes2.dat`.
        let smali = crate::packer::packed_dex_loader_smali(10, false);
        assert!(smali.contains("nexora-shield/packed/classes.dat"));
        assert!(!smali.contains("AssetManager;->list"));
        assert!(!smali.contains("sort"), "loader must not reorder assets");
        let mut previous = 0_usize;
        for asset in [
            "classes.dat",
            "classes2.dat",
            "classes3.dat",
            "classes4.dat",
            "classes5.dat",
            "classes6.dat",
            "classes7.dat",
            "classes8.dat",
            "classes9.dat",
            "classes10.dat",
        ] {
            let position = smali.find(&format!("nexora-shield/packed/{asset}"));
            assert!(
                matches!(position, Some(found) if found > previous),
                "loader must open {asset} explicitly and after the previous unit (canonical order)"
            );
            if let Some(found) = position {
                previous = found;
            }
        }
        assert!(smali.contains("installDex"));
    }
}

#[cfg(test)]
mod packed_tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::{packed_load_order, plaintext_probes, verify_packed_dex_assets, verify_payloads};
    use crate::packer::{pack_dex, pack_dex_v2, PackingSchedule, PACKED_DEX_ASSET_DIR};
    use crate::signing_cert::ResolvedSigningCert;
    use nexora_shield_crypto::{derive_content_root, BuildIdentity, KeySchedule};
    use nexora_shield_native::RuntimeImage;
    use nexora_shield_package::{crc32_ieee, read_decoded_entry, read_zip_directory};
    use std::collections::BTreeSet;
    use std::fs::{self, File};
    use std::io::{Seek, Write};
    use std::path::{Path, PathBuf};

    fn test_directory(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "nexora-shield-core-packed-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create test directory");
        path
    }

    fn fixture_bytes(entry_name: &str) -> Vec<u8> {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/executor_fixture/executor_fixture.apk");
        let directory = read_zip_directory(&fixture).expect("read fixture ZIP");
        let entry = directory
            .entries
            .iter()
            .find(|entry| entry.name == entry_name)
            .expect("fixture entry");
        read_decoded_entry(&fixture, entry, 64 * 1024 * 1024).expect("decode fixture entry")
    }

    fn write_u16(file: &mut File, value: u16) {
        file.write_all(&value.to_le_bytes()).expect("write u16");
    }

    fn write_u32(file: &mut File, value: u32) {
        file.write_all(&value.to_le_bytes()).expect("write u32");
    }

    fn write_stored_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let mut file = File::create(path).expect("create ZIP fixture");
        let mut central = Vec::new();
        for (name, data) in entries {
            let offset = file.stream_position().expect("local offset");
            let crc = crc32_ieee(data);
            let size = u32::try_from(data.len()).expect("fixture size");
            let name_len = u16::try_from(name.len()).expect("fixture name");
            write_u32(&mut file, 0x0403_4b50);
            write_u16(&mut file, 20);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0x0021);
            write_u32(&mut file, crc);
            write_u32(&mut file, size);
            write_u32(&mut file, size);
            write_u16(&mut file, name_len);
            write_u16(&mut file, 0);
            file.write_all(name.as_bytes()).expect("write name");
            file.write_all(data).expect("write payload");
            central.push((
                (*name).to_owned(),
                size,
                crc,
                u32::try_from(offset).expect("fixture offset"),
            ));
        }
        let central_offset = file.stream_position().expect("central offset");
        for (name, size, crc, offset) in &central {
            write_u32(&mut file, 0x0201_4b50);
            write_u16(&mut file, 20);
            write_u16(&mut file, 20);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0x0021);
            write_u32(&mut file, *crc);
            write_u32(&mut file, *size);
            write_u32(&mut file, *size);
            write_u16(&mut file, u16::try_from(name.len()).expect("fixture name"));
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u16(&mut file, 0);
            write_u32(&mut file, 0);
            write_u32(&mut file, *offset);
            file.write_all(name.as_bytes()).expect("write name");
        }
        let central_end = file.stream_position().expect("central end");
        write_u32(&mut file, 0x0605_4b50);
        write_u16(&mut file, 0);
        write_u16(&mut file, 0);
        write_u16(
            &mut file,
            u16::try_from(central.len()).expect("entry count"),
        );
        write_u16(
            &mut file,
            u16::try_from(central.len()).expect("entry count"),
        );
        write_u32(
            &mut file,
            u32::try_from(central_end - central_offset).expect("central size"),
        );
        write_u32(
            &mut file,
            u32::try_from(central_offset).expect("central offset"),
        );
        write_u16(&mut file, 0);
    }

    /// A protected-APK-shaped ZIP: the fixture manifest, the fixture DEX
    /// as the visible stub DEX, and `.dat` assets in the given order.
    /// The `.dat` payloads all pack the same fixture DEX bytes — the
    /// check under test is presence, order and validity per asset, not
    /// distinctness of contents.
    fn protected_apk(directory: &Path, name: &str, dats: &[Vec<u8>]) -> PathBuf {
        let manifest = fixture_bytes("AndroidManifest.xml");
        let stub = fixture_bytes("classes.dex");
        let mut entries: Vec<(String, Vec<u8>)> = vec![
            ("AndroidManifest.xml".to_owned(), manifest),
            ("classes.dex".to_owned(), stub),
        ];
        for (index, dat) in dats.iter().enumerate() {
            let asset = if index == 0 {
                format!("{PACKED_DEX_ASSET_DIR}/classes.dat")
            } else {
                format!("{PACKED_DEX_ASSET_DIR}/classes{}.dat", index + 1)
            };
            entries.push((asset, dat.clone()));
        }
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect();
        let path = directory.join(name);
        write_stored_zip(&path, &refs);
        path
    }

    fn three_dats() -> Vec<Vec<u8>> {
        let dex = fixture_bytes("classes.dex");
        (0..3)
            .map(|_| pack_dex(&dex).expect("pack fixture DEX"))
            .collect()
    }

    #[test]
    fn packed_assets_three_dexes_pass_in_canonical_order() {
        let directory = test_directory("three-ok");
        let apk = protected_apk(&directory, "protected.apk", &three_dats());
        assert_eq!(
            verify_packed_dex_assets(&apk, 3, None).expect("N=3 packed APK must verify"),
            packed_load_order(3)
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn packed_assets_fail_closed_on_a_missing_dat() {
        let directory = test_directory("missing-dat");
        let mut dats = three_dats();
        dats.remove(1);
        // The two survivors are stored as classes.dat and
        // classes2.dat, so the missing asset is classes3.dat.
        let apk = protected_apk(&directory, "protected.apk", &dats);
        let error = verify_packed_dex_assets(&apk, 3, None)
            .expect_err("a missing classes3.dat must fail closed");
        assert!(
            error
                .to_string()
                .contains("packed DEX asset assets/nexora-shield/packed/classes3.dat is missing"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn packed_assets_fail_closed_on_a_visible_second_dex() {
        let directory = test_directory("visible-dex");
        let manifest = fixture_bytes("AndroidManifest.xml");
        let stub = fixture_bytes("classes.dex");
        let dats = three_dats();
        let entries: Vec<(&str, &[u8])> = vec![
            ("AndroidManifest.xml", &manifest),
            ("classes.dex", &stub),
            ("classes2.dex", &stub),
            ("assets/nexora-shield/packed/classes.dat", &dats[0]),
            ("assets/nexora-shield/packed/classes2.dat", &dats[1]),
            ("assets/nexora-shield/packed/classes3.dat", &dats[2]),
        ];
        let path = directory.join("protected.apk");
        write_stored_zip(&path, &entries);
        let error = verify_packed_dex_assets(&path, 3, None)
            .expect_err("a visible classes2.dex must fail closed");
        assert!(
            error.to_string().contains("exactly the stub DEX"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn packed_assets_fail_closed_on_an_unexpected_dat() {
        let directory = test_directory("extra-dat");
        let manifest = fixture_bytes("AndroidManifest.xml");
        let stub = fixture_bytes("classes.dex");
        let dats = three_dats();
        let entries: Vec<(&str, &[u8])> = vec![
            ("AndroidManifest.xml", &manifest),
            ("classes.dex", &stub),
            ("assets/nexora-shield/packed/classes.dat", &dats[0]),
            ("assets/nexora-shield/packed/classes2.dat", &dats[1]),
            ("assets/nexora-shield/packed/classes3.dat", &dats[2]),
            ("assets/nexora-shield/packed/classes9.dat", &dats[0]),
        ];
        let path = directory.join("protected.apk");
        write_stored_zip(&path, &entries);
        let error = verify_packed_dex_assets(&path, 3, None)
            .expect_err("an unexpected classes9.dat must fail closed");
        assert!(
            error.to_string().contains("unexpected packed DEX asset"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn packed_assets_accept_stored_out_of_load_order() {
        // Stored order is not part of the packed contract since the
        // loader opens each `.dat` by explicit canonical name: an APK
        // whose entries are stored alphabetically (classes2 before
        // classes — the ZIP writer's order past 9 DEXes) still
        // verifies, because nothing at runtime depends on storage order.
        let directory = test_directory("shuffled-dat");
        let manifest = fixture_bytes("AndroidManifest.xml");
        let stub = fixture_bytes("classes.dex");
        let dats = three_dats();
        let entries: Vec<(&str, &[u8])> = vec![
            ("AndroidManifest.xml", &manifest),
            ("classes.dex", &stub),
            ("assets/nexora-shield/packed/classes2.dat", &dats[1]),
            ("assets/nexora-shield/packed/classes.dat", &dats[0]),
            ("assets/nexora-shield/packed/classes3.dat", &dats[2]),
        ];
        let path = directory.join("protected.apk");
        write_stored_zip(&path, &entries);
        assert_eq!(
            verify_packed_dex_assets(&path, 3, None).expect("stored order must not matter"),
            packed_load_order(3)
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn packed_assets_fail_closed_on_a_corrupt_dat() {
        let directory = test_directory("corrupt-dat");
        let mut dats = three_dats();
        let len = dats[1].len();
        dats[1][len - 1] ^= 0xff;
        let apk = protected_apk(&directory, "protected.apk", &dats);
        let error =
            verify_packed_dex_assets(&apk, 3, None).expect_err("a corrupt .dat must fail closed");
        assert!(
            error.to_string().contains("does not unpack"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    /// A v2 packing schedule for tests, bound to the given test
    /// certificate fingerprint. The constants are a fixed test
    /// vector (not the diversity recipe); the point is the
    /// schedule's shape, not the recipe — the recipe is covered by
    /// the executor's `resolve_content_packing`.
    fn test_packing(certificate: [u8; 32]) -> PackingSchedule {
        let identity = BuildIdentity::new("dev.nexora.shield.test", "test").expect("test identity");
        let root = derive_content_root(&certificate, &[0u8; 32], &identity)
            .expect("derive test content root");
        let schedule = KeySchedule::new(root.as_ref(), identity).expect("test content schedule");
        PackingSchedule {
            schedule,
            white_box_tables: None,
            binding: ResolvedSigningCert {
                certificate_sha256: certificate,
                source_label: "test",
                warnings: Vec::new(),
                generated_keystore: None,
            },
            format: 2,
            sealed_image_entries: 0,
            constants_source: "test",
            // The test schedule is for the in-memory lane (the
            // fixture manifest is minSdk 26, Standard profile).
            loader: crate::packer::PackedDexLoaderKind::InMemory,
            loader_min_sdk: 26,
            loader_profile: crate::ProtectionProfile::Standard,
            require_hardware_keystore: false,
            strong_gate: false,
            asset_name_key: None,
        }
    }

    fn v2_dats(count: usize, packing: &PackingSchedule) -> Vec<Vec<u8>> {
        let dex = fixture_bytes("classes.dex");
        (0..count)
            .map(|index| {
                let unit = if index == 0 {
                    "classes.dat".to_owned()
                } else {
                    format!("classes{}.dat", index + 1)
                };
                pack_dex_v2(&dex, &unit, &packing.schedule).expect("pack fixture DEX v2")
            })
            .collect()
    }

    #[test]
    fn packed_assets_v2_pass_with_schedule() {
        let directory = test_directory("v2-ok");
        let packing = test_packing([0x42; 32]);
        let apk = protected_apk(&directory, "protected.apk", &v2_dats(3, &packing));
        assert_eq!(
            verify_packed_dex_assets(&apk, 3, Some(&packing))
                .expect("N=3 v2 packed APK must verify"),
            packed_load_order(3)
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn packed_assets_v2_fail_closed_without_schedule() {
        let directory = test_directory("v2-no-schedule");
        let packing = test_packing([0x42; 32]);
        let apk = protected_apk(&directory, "protected.apk", &v2_dats(3, &packing));
        let error = verify_packed_dex_assets(&apk, 3, None)
            .expect_err("a v2 .dat with no schedule must fail closed");
        assert!(
            error.to_string().contains("no packing schedule"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn packed_assets_v2_fail_closed_on_wrong_certificate() {
        let directory = test_directory("v2-wrong-cert");
        let packing = test_packing([0x42; 32]);
        let apk = protected_apk(&directory, "protected.apk", &v2_dats(1, &packing));
        let other = test_packing([0x24; 32]);
        let error = verify_packed_dex_assets(&apk, 1, Some(&other))
            .expect_err("a v2 .dat opened with another certificate's schedule must fail closed");
        assert!(
            error.to_string().contains("does not unpack"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn packed_assets_fail_closed_on_unknown_magic() {
        let directory = test_directory("unknown-magic");
        let mut dat = b"GARBAGE!".to_vec();
        dat.extend_from_slice(&fixture_bytes("classes.dex"));
        let apk = protected_apk(&directory, "protected.apk", &[dat]);
        let error = verify_packed_dex_assets(&apk, 1, None)
            .expect_err("a .dat with unknown magic must fail closed");
        assert!(
            error.to_string().contains("unknown format magic"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn plaintext_probes_cover_start_middle_end() {
        let plaintext: Vec<u8> = (0..200)
            .map(|i| u8::try_from(i % 251).expect("test byte"))
            .collect();
        let probes = plaintext_probes(&plaintext);
        assert_eq!(probes.len(), 3);
        assert_eq!(probes[0], &plaintext[..64]);
        assert_eq!(probes[1], &plaintext[68..132]);
        assert_eq!(probes[2], &plaintext[136..]);
        assert_eq!(plaintext_probes(&plaintext[..40]).len(), 1);
        assert_eq!(plaintext_probes(&plaintext[..31]), Vec::<&[u8]>::new());
    }

    /// A minimal image for the `verify_payloads` sweep: one protected
    /// string (so the image authenticates), no runtime libraries (so
    /// the expected ABI set is empty).
    fn sweep_image() -> RuntimeImage {
        let identity = BuildIdentity::new("dev.nexora.shield.test", "test").expect("test identity");
        let mut image = RuntimeImage::new(identity).expect("test image");
        image
            .protect_string(0, "sweep-test-string")
            .expect("protect test string");
        image
    }

    /// Synthetic "DEX plaintext" for the sweep tests: DEX-magic
    /// header plus deterministic patterned bytes, deliberately
    /// distinct from the fixture stub DEX. (The sweep test must not
    /// pack the fixture DEX itself: `protected_apk` uses the fixture
    /// DEX as the visible stub, so its bytes would — correctly —
    /// trip the sweep. In production the stub is a different DEX
    /// from every hidden unit.)
    fn sweep_plaintext() -> Vec<u8> {
        let mut plaintext = b"dex\n035\0".to_vec();
        plaintext.extend((0..600u32).map(|i| u8::try_from(i * 7 % 251).expect("test byte")));
        plaintext
    }

    #[test]
    fn payloads_v2_no_plaintext_recoverable() {
        let directory = test_directory("sweep-ok");
        let packing = test_packing([0x42; 32]);
        let plaintext = sweep_plaintext();
        let dat = pack_dex_v2(&plaintext, "classes.dat", &packing.schedule)
            .expect("pack sweep plaintext v2");
        let manifest = fixture_bytes("AndroidManifest.xml");
        let stub = fixture_bytes("classes.dex");
        let entries: Vec<(String, Vec<u8>)> = vec![
            ("AndroidManifest.xml".to_owned(), manifest),
            ("classes.dex".to_owned(), stub),
            (format!("{PACKED_DEX_ASSET_DIR}/classes.dat"), dat),
        ];
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect();
        let apk = directory.join("protected.apk");
        write_stored_zip(&apk, &refs);
        verify_payloads(&apk, &sweep_image(), &BTreeSet::new(), Some(&packing), None)
            .expect("sealed v2 .dat must leave no recoverable plaintext");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn payloads_fail_closed_when_plaintext_leaks() {
        let directory = test_directory("sweep-leak");
        let packing = test_packing([0x42; 32]);
        let plaintext = sweep_plaintext();
        let dat = pack_dex_v2(&plaintext, "classes.dat", &packing.schedule)
            .expect("pack sweep plaintext v2");
        let manifest = fixture_bytes("AndroidManifest.xml");
        let stub = fixture_bytes("classes.dex");
        let entries: Vec<(String, Vec<u8>)> = vec![
            ("AndroidManifest.xml".to_owned(), manifest),
            ("classes.dex".to_owned(), stub),
            (format!("{PACKED_DEX_ASSET_DIR}/classes.dat"), dat),
            // The leak: the raw plaintext shipped as an asset.
            ("assets/leak.bin".to_owned(), plaintext),
        ];
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect();
        let apk = directory.join("protected.apk");
        write_stored_zip(&apk, &refs);
        let error = verify_payloads(&apk, &sweep_image(), &BTreeSet::new(), Some(&packing), None)
            .expect_err("a leaked DEX plaintext must fail closed");
        assert!(
            error
                .to_string()
                .contains("decrypted DEX plaintext remains recoverable"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    /// A sealed sweep image: the same protected string, sealed
    /// under the run's schedule — the form the executor ships.
    fn sealed_sweep_image(packing: &PackingSchedule) -> RuntimeImage {
        let mut image = sweep_image();
        image
            .seal_entries(&packing.schedule)
            .expect("seal sweep image");
        image
    }

    #[test]
    fn payloads_sealed_image_sweep_passes_and_leak_fails() {
        // Round 10 phase C: final-verify opens the sealed image
        // under the run's schedule and sweeps the final APK for the
        // recovered plaintext — a sealed image must pass the sweep
        // when nothing leaks, and fail it when the string plaintext
        // is planted in the APK.
        let directory = test_directory("sweep-sealed-ok");
        let packing = test_packing([0x42; 32]);
        let plaintext = sweep_plaintext();
        let dat = pack_dex_v2(&plaintext, "classes.dat", &packing.schedule)
            .expect("pack sweep plaintext v2");
        let manifest = fixture_bytes("AndroidManifest.xml");
        let stub = fixture_bytes("classes.dex");
        let entries: Vec<(String, Vec<u8>)> = vec![
            ("AndroidManifest.xml".to_owned(), manifest),
            ("classes.dex".to_owned(), stub),
            (format!("{PACKED_DEX_ASSET_DIR}/classes.dat"), dat),
        ];
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect();
        let apk = directory.join("protected.apk");
        write_stored_zip(&apk, &refs);
        verify_payloads(
            &apk,
            &sealed_sweep_image(&packing),
            &BTreeSet::new(),
            Some(&packing),
            None,
        )
        .expect("sealed image sweep must pass when nothing leaks");
        let _ = fs::remove_dir_all(&directory);

        let directory = test_directory("sweep-sealed-leak");
        let manifest = fixture_bytes("AndroidManifest.xml");
        let stub = fixture_bytes("classes.dex");
        let entries: Vec<(String, Vec<u8>)> = vec![
            ("AndroidManifest.xml".to_owned(), manifest),
            ("classes.dex".to_owned(), stub),
            (
                format!("{PACKED_DEX_ASSET_DIR}/classes.dat"),
                pack_dex_v2(&plaintext, "classes.dat", &packing.schedule)
                    .expect("pack sweep plaintext v2"),
            ),
            // The leak: the protected string plaintext shipped as
            // an asset. The sweep recovers it only by opening the
            // sealed image — a sealed image the verifier could not
            // open would miss this leak entirely.
            ("assets/leak.bin".to_owned(), b"sweep-test-string".to_vec()),
        ];
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect();
        let apk = directory.join("protected.apk");
        write_stored_zip(&apk, &refs);
        let error = verify_payloads(
            &apk,
            &sealed_sweep_image(&packing),
            &BTreeSet::new(),
            Some(&packing),
            None,
        )
        .expect_err("a leaked protected string must fail closed");
        assert!(
            error
                .to_string()
                .contains("selected plaintext string remains recoverable"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn payloads_sealed_image_without_schedule_fails_closed() {
        // A sealed image with no schedule to open it with is not
        // verifiable: the sweep cannot recover the plaintext to
        // probe for, so it fails closed instead of passing blind.
        let directory = test_directory("sweep-sealed-no-schedule");
        let packing = test_packing([0x42; 32]);
        let plaintext = sweep_plaintext();
        let dat = pack_dex_v2(&plaintext, "classes.dat", &packing.schedule)
            .expect("pack sweep plaintext v2");
        let manifest = fixture_bytes("AndroidManifest.xml");
        let stub = fixture_bytes("classes.dex");
        let entries: Vec<(String, Vec<u8>)> = vec![
            ("AndroidManifest.xml".to_owned(), manifest),
            ("classes.dex".to_owned(), stub),
            (format!("{PACKED_DEX_ASSET_DIR}/classes.dat"), dat),
        ];
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect();
        let apk = directory.join("protected.apk");
        write_stored_zip(&apk, &refs);
        let error = verify_payloads(
            &apk,
            &sealed_sweep_image(&packing),
            &BTreeSet::new(),
            None,
            None,
        )
        .expect_err("a sealed image without a schedule must fail closed");
        assert!(
            error.to_string().contains("without a packing schedule"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_dir_all(&directory);
    }
}
