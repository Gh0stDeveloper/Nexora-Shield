//! First-boot rewrap with Android Keystore (round 10 phase B, plan §4).
//!
//! The host-side model of the on-device flow the generated stub
//! (`PackedDexLoader`, `packer.rs`) runs. The protector ships the
//! `.dat` units sealed under the boot key (phase A); on the first
//! boot the stub opens them with that key **in memory**, re-seals
//! them under a device Keystore key (hardware when the device has
//! it), and stores the re-sealed copies in the app's private files
//! dir (`getFilesDir()`, `MODE_PRIVATE`). Later boots load the
//! re-sealed copies and never touch the boot key again. The runtime
//! image travels the same road: the stub exports the revealed image
//! from the `.so` (`NativeShield.exportRevealedImage`), re-seals it
//! under the same Keystore key, and later boots import it
//! (`NativeShield.importRevealedImage`) instead of revealing the
//! sealed image under the boot key.
//!
//! The `.so` never touches Keystore: its interface stays "receive
//! DEX bytes, return classes" (plus export/import of the revealed
//! image bytes). The rewrap is stub + executor work.
//!
//! # Backing levels and degradation (plan §4.2, §14.3, approved)
//!
//! The Keystore key is requested `StrongBox`-first on API 28+,
//! then TEE, then software. The backing actually obtained
//! (`StrongBox` / `Tee` / `Software` / `NoKeystore`) is recorded
//! in the first-boot evidence (the `rewrap.complete` marker file
//! the stub writes next to the copies, and the build evidence
//! line) — a degradation is documented, never silent. The profile
//! option `require_hardware_keystore` (default: `Hardened` and
//! `Maximum` require hardware, `Standard` degrades) makes the
//! first boot refuse fail-closed when the device cannot provide
//! TEE or `StrongBox`, with the exact reason in the evidence.
//!
//! # Recovery (plan §4.4)
//!
//! A re-sealed copy that no longer opens (`KeyPermanentlyInvalidatedException`,
//! wiped data, reinstall) is discarded and the first-boot flow
//! runs again from the boot copies, which are never deleted. That
//! is a "fail-open towards booting", recorded in the evidence —
//! never a bricked app. Only missing or corrupt boot copies fail
//! closed. The marker file makes the set atomic: the loader trusts
//! the re-sealed copies only when the marker exists, and the stub
//! writes it last, after every copy.
//!
//! # What this module is (and is not)
//!
//! This module is the **host-side model** of that flow, over a
//! fake Keystore, for tests: it pins the state machine (first
//! boot → load → invalidate → recover → first boot again) and the
//! evidence strings, with the same reason strings the Smali
//! throws. The on-device cipher is AES/GCM via Keystore; the model
//! seals with `seal_aead` (XChaCha20-Poly1305) under a fake key,
//! because the host has no Keystore — the model tests the flow,
//! not the cipher. The real AES/GCM path is the generated Smali
//! (see the `packer` tests) and the CI emulator boot.

use crate::ProtectionProfile;
use nexora_shield_crypto::{open_aead, seal_aead, sha256};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

/// Alias of the rewrap key, fixed per app (plan §4.2). The alias
/// and the version travel in the first-boot evidence.
pub const REWRAP_KEY_ALIAS: &str = "nexora-shield-rewrap-v1";
/// Version of the rewrap key/alias, recorded in the evidence.
pub const REWRAP_KEY_VERSION: u32 = 1;
/// Subdirectory of `getFilesDir()` holding the re-sealed copies.
pub const REWRAP_DIR_NAME: &str = "nexora-shield-rewrap";
/// Marker file written last, after every re-sealed copy. Its
/// presence is what makes the loader trust the copies; its
/// content is the first-boot evidence line.
pub const REWRAP_MARKER_FILE: &str = "rewrap.complete";
/// Re-sealed copy of the revealed runtime image.
pub const REWRAP_IMAGE_FILE: &str = "runtime-image.rw";
/// Suffix of a re-sealed DEX copy (`classes.dat` →
/// `classes.rw`).
pub const REWRAP_FILE_SUFFIX: &str = ".rw";
/// Length of the AES/GCM IV the stub prepends to every re-sealed
/// copy (12 bytes, `Cipher.getIV()`).
pub const REWRAP_GCM_IV_LEN: usize = 12;

/// Exact reason the stub throws (and the evidence records) when
/// the profile requires hardware Keystore and the device only
/// provides a software-backed key. Shared with the generated
/// Smali byte for byte — a test pins both spellings.
pub const HARDWARE_REQUIRED_SOFTWARE_REASON: &str =
    "keystore hardware required by profile but device provides only software-backed keystore";
/// Exact reason the stub throws (and the evidence records) when
/// the profile requires hardware Keystore and Keystore is not
/// available at all. Shared with the generated Smali.
pub const HARDWARE_REQUIRED_NO_KEYSTORE_REASON: &str =
    "keystore unavailable and profile requires hardware keystore";

/// Which Keystore backing the first boot obtained (plan §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewrapBacking {
    /// `StrongBox` (API 28+, dedicated secure element).
    StrongBox,
    /// Trusted execution environment (hardware-backed).
    Tee,
    /// Software Keystore: the key is not extractable from a file,
    /// but on a rooted device it is extractable. A documented
    /// degradation, never silent.
    Software,
    /// Keystore is not available at all on this device.
    NoKeystore,
}

impl RewrapBacking {
    /// Short evidence token: `strongbox` / `tee` / `software` /
    /// `none`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrongBox => "strongbox",
            Self::Tee => "tee",
            Self::Software => "software",
            Self::NoKeystore => "none",
        }
    }

    /// Whether this backing counts as hardware for
    /// `require_hardware_keystore`.
    #[must_use]
    pub const fn is_hardware(self) -> bool {
        matches!(self, Self::StrongBox | Self::Tee)
    }
}

impl fmt::Display for RewrapBacking {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The profile default for `require_hardware_keystore` (plan
/// §14.3, recommended value applied): `Hardened` and `Maximum`
/// require hardware Keystore; `Standard` degrades with evidence.
/// An explicit profile option overrides this default either way.
#[must_use]
pub const fn require_hardware_keystore_for(profile: ProtectionProfile) -> bool {
    matches!(
        profile,
        ProtectionProfile::Hardened | ProtectionProfile::Maximum
    )
}

/// Re-sealed file name for a boot unit stem (`classes.dat` →
/// `classes.rw`). Returns `None` for a stem that is not a
/// canonical `.dat` name.
#[must_use]
pub fn rewrapped_file_name(unit_stem: &str) -> Option<String> {
    let stem = unit_stem.strip_suffix(".dat")?;
    if stem.is_empty() {
        return None;
    }
    Some(format!("{stem}{REWRAP_FILE_SUFFIX}"))
}

/// First-boot evidence: the backing obtained, the alias and
/// version, how many units were re-sealed, whether this boot
/// recovered from unopenable copies, and whether the profile
/// required hardware. Recorded in the marker file on the device
/// and reflected in the build evidence ("hardware requested
/// frente a aplicado", plan §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RewrapEvidence {
    /// The backing the first boot obtained.
    pub backing: RewrapBacking,
    /// The rewrap key alias (`REWRAP_KEY_ALIAS`).
    pub alias: &'static str,
    /// The rewrap key version (`REWRAP_KEY_VERSION`).
    pub version: u32,
    /// How many DEX units were re-sealed (the runtime image is
    /// always re-sealed alongside them when present).
    pub units: usize,
    /// `true` when this boot recovered from re-sealed copies that
    /// no longer opened (plan §4.4).
    pub recovered: bool,
    /// Whether the profile required hardware Keystore.
    pub require_hardware: bool,
}

impl RewrapEvidence {
    /// Build-evidence line (space-separated `key=value`, same
    /// style as `PackingSchedule::evidence_line`).
    #[must_use]
    pub fn evidence_line(self) -> String {
        format!(
            "rewrap alias={} version={} backing={} units={} recovered={} require_hardware_keystore={}",
            self.alias,
            self.version,
            self.backing.as_str(),
            self.units,
            self.recovered,
            self.require_hardware
        )
    }

    /// Marker-file content (the `NEXORA_REWRAP:` log line the
    /// stub writes and stores): same fields, semicolon-separated,
    /// so the device evidence and the build evidence cannot drift
    /// apart in meaning.
    #[must_use]
    pub fn marker_content(self) -> String {
        format!(
            "NEXORA_REWRAP:backing={};alias={};version={};units={};require_hardware={}",
            self.backing.as_str(),
            self.alias,
            self.version,
            self.units,
            self.require_hardware
        )
    }

    /// Read the backing back out of marker content. Returns
    /// `None` when the marker does not carry a backing the loader
    /// recognises — a corrupt marker is treated as "no trustworthy
    /// copies", never as a backing to believe.
    #[must_use]
    pub fn backing_from_marker(marker: &str) -> Option<RewrapBacking> {
        let after = marker.strip_prefix("NEXORA_REWRAP:")?;
        for field in after.split(';') {
            if let Some(value) = field.strip_prefix("backing=") {
                return match value {
                    "strongbox" => Some(RewrapBacking::StrongBox),
                    "tee" => Some(RewrapBacking::Tee),
                    "software" => Some(RewrapBacking::Software),
                    "none" => Some(RewrapBacking::NoKeystore),
                    _ => None,
                };
            }
        }
        None
    }
}

/// Failure of the rewrap flow. The two hardware failures carry
/// the exact reason the stub throws; the others are the
/// fail-closed reasons when recovery has nothing to recover from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewrapError {
    /// The profile requires hardware Keystore and the device
    /// cannot provide it. `reason` is one of the two
    /// `HARDWARE_REQUIRED_*_REASON` strings.
    HardwareRequired {
        backing: RewrapBacking,
        reason: &'static str,
    },
    /// A re-sealed copy no longer opens and the boot copies
    /// cannot replace it (missing or corrupt).
    BootCopiesMissing { unit: String },
    /// A re-sealed copy no longer opens (invalidated key,
    /// tampered copy). The loader recovers from the boot copies;
    /// this error only surfaces when recovery is impossible.
    CopyUnopenable { unit: String },
    /// No usable Keystore key could be obtained at all (and the
    /// profile does not require hardware, so this is a bug in the
    /// caller, not a device state).
    KeyUnavailable,
}

impl fmt::Display for RewrapError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HardwareRequired { backing, reason } => write!(
                formatter,
                "keystore hardware required by profile (backing={backing}): {reason}"
            ),
            Self::BootCopiesMissing { unit } => write!(
                formatter,
                "rewrapped copy of '{unit}' no longer opens and the boot copy is missing or corrupt"
            ),
            Self::CopyUnopenable { unit } => {
                write!(formatter, "rewrapped copy of '{unit}' no longer opens")
            }
            Self::KeyUnavailable => formatter.write_str("no usable keystore key is available"),
        }
    }
}

impl std::error::Error for RewrapError {}

/// A fake Keystore for the host-side model: one key per alias,
/// a fixed backing, and an invalidation flag standing in for
/// `KeyPermanentlyInvalidatedException` / wiped data. The seal
/// is `seal_aead` under the fake key — the model tests the flow,
/// not the cipher (on the device the cipher is AES/GCM via
/// Keystore; see the module docs).
#[derive(Debug)]
struct FakeKeystore {
    backing: RewrapBacking,
    key: Option<Zeroizing<[u8; 32]>>,
    invalidated: bool,
    generations: u32,
}

impl FakeKeystore {
    fn new(backing: RewrapBacking) -> Self {
        Self {
            backing,
            key: None,
            invalidated: false,
            generations: 0,
        }
    }

    /// Get the key, generating it first when it does not exist
    /// (the device generates on first boot). Returns the backing
    /// obtained — `NoKeystore` when there is no Keystore at all
    /// and therefore no key.
    fn ensure_key(&mut self) -> RewrapBacking {
        if self.backing == RewrapBacking::NoKeystore {
            return RewrapBacking::NoKeystore;
        }
        if self.key.is_none() || self.invalidated {
            if self.invalidated {
                // An invalidated key is gone: generating a fresh
                // one is what the recovery flow does after
                // discarding the copies sealed under the old key.
                self.invalidated = false;
            }
            self.generations += 1;
            let mut material = Vec::with_capacity(REWRAP_KEY_ALIAS.len() + 4);
            material.extend_from_slice(REWRAP_KEY_ALIAS.as_bytes());
            material.extend_from_slice(&self.generations.to_le_bytes());
            self.key = Some(Zeroizing::new(sha256(&material)));
        }
        self.backing
    }

    fn key(&self) -> Result<&Zeroizing<[u8; 32]>, RewrapError> {
        if self.invalidated {
            return Err(RewrapError::KeyUnavailable);
        }
        self.key.as_ref().ok_or(RewrapError::KeyUnavailable)
    }

    fn seal(&self, unit: &str, plaintext: &[u8]) -> Result<Vec<u8>, RewrapError> {
        let key = self.key()?;
        let nonce = rewrap_nonce(unit, plaintext);
        let mut aad = Vec::with_capacity(REWRAP_KEY_ALIAS.len() + 1 + unit.len());
        aad.extend_from_slice(REWRAP_KEY_ALIAS.as_bytes());
        aad.push(0);
        aad.extend_from_slice(unit.as_bytes());
        let body =
            seal_aead(key, &nonce, &aad, plaintext).map_err(|_| RewrapError::KeyUnavailable)?;
        let mut out = Vec::with_capacity(nonce.len() + body.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn open(&self, unit: &str, sealed: &[u8]) -> Result<Vec<u8>, RewrapError> {
        let key = self.key()?;
        if sealed.len() < 24 {
            return Err(RewrapError::CopyUnopenable {
                unit: unit.to_owned(),
            });
        }
        let nonce: [u8; 24] = sealed[..24]
            .try_into()
            .map_err(|_| RewrapError::CopyUnopenable {
                unit: unit.to_owned(),
            })?;
        let mut aad = Vec::with_capacity(REWRAP_KEY_ALIAS.len() + 1 + unit.len());
        aad.extend_from_slice(REWRAP_KEY_ALIAS.as_bytes());
        aad.push(0);
        aad.extend_from_slice(unit.as_bytes());
        open_aead(key, &nonce, &aad, &sealed[24..]).map_err(|_| RewrapError::CopyUnopenable {
            unit: unit.to_owned(),
        })
    }
}

/// Read the `units=` field back out of marker content.
fn marker_units(marker: &str) -> Option<usize> {
    let after = marker.strip_prefix("NEXORA_REWRAP:")?;
    for field in after.split(';') {
        if let Some(value) = field.strip_prefix("units=") {
            return value.parse().ok();
        }
    }
    None
}

/// Deterministic nonce for the model seal, bound to the unit and
/// the plaintext (same recipe shape as the packer's deterministic
/// nonce: the fake key is per-alias, so the pair can only recur
/// for the identical unit with identical plaintext).
fn rewrap_nonce(unit: &str, plaintext: &[u8]) -> [u8; 24] {
    let mut input = Vec::with_capacity(unit.len() + plaintext.len() + 16);
    input.extend_from_slice(b"nexora-shield-rewrap-sim");
    input.extend_from_slice(unit.as_bytes());
    input.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
    input.extend_from_slice(plaintext);
    let digest = sha256(&input);
    let mut nonce = [0_u8; 24];
    nonce.copy_from_slice(&digest[..24]);
    nonce
}

/// The device-side state of the rewrap flow, modelled over a
/// fake Keystore and an in-memory file map: the boot copies (the
/// `.dat` assets, never deleted), the re-sealed copies and the
/// marker (the app's private files dir). Drives the exact flow
/// the stub runs: first boot seals, later boots load, an
/// unopenable copy recovers from the boot copies, wiped data is
/// a first boot again.
#[derive(Debug)]
pub struct RewrapStore {
    keystore: FakeKeystore,
    /// Re-sealed copies + marker, by file name.
    files: BTreeMap<String, Vec<u8>>,
    /// Boot copies (`.dat` assets), by stem (`classes.dat`).
    boot: BTreeMap<String, Vec<u8>>,
    /// The revealed runtime image bytes (what the `.so` exports
    /// after the native reveal on first boot).
    boot_image: Vec<u8>,
}

impl RewrapStore {
    /// Build the store for a device with this Keystore backing,
    /// these boot copies and this revealed image.
    #[must_use]
    pub fn new(
        backing: RewrapBacking,
        boot: BTreeMap<String, Vec<u8>>,
        boot_image: Vec<u8>,
    ) -> Self {
        Self {
            keystore: FakeKeystore::new(backing),
            files: BTreeMap::new(),
            boot,
            boot_image,
        }
    }

    /// The load the stub performs on every boot after the first:
    /// re-sealed copies when the marker says they are complete,
    /// otherwise the first-boot flow. An unopenable copy discards
    /// the whole re-sealed set and recovers from the boot copies
    /// (plan §4.4), with `recovered: true` in the evidence.
    /// # Errors
    /// Fails closed (`HardwareRequired` / `BootCopiesMissing`)
    /// only when recovery has nothing to recover from.
    pub fn load(&mut self, require_hardware: bool) -> Result<RewrapLoad, RewrapError> {
        let mut recovered = false;
        if self.files.contains_key(REWRAP_MARKER_FILE) {
            match self.load_rewrapped(require_hardware) {
                Ok(load) => return Ok(load),
                Err(RewrapError::CopyUnopenable { .. } | RewrapError::KeyUnavailable) => {
                    // The copies no longer open: discard them and
                    // run the first-boot flow from the boot copies.
                    self.files.clear();
                    recovered = true;
                }
                Err(error) => return Err(error),
            }
        }
        self.first_boot_recovered(require_hardware, recovered)
    }

    /// The first-boot flow: open the boot copies (already open in
    /// this model — the native reveal ran before the stub calls
    /// it), re-seal every unit plus the image under the Keystore
    /// key, write the copies, and write the marker last.
    /// # Errors
    /// Fails closed when the profile requires hardware and the
    /// device cannot provide it, or when a boot copy is missing.
    pub fn first_boot(&mut self, require_hardware: bool) -> Result<RewrapLoad, RewrapError> {
        self.first_boot_recovered(require_hardware, false)
    }

    fn first_boot_recovered(
        &mut self,
        require_hardware: bool,
        recovered: bool,
    ) -> Result<RewrapLoad, RewrapError> {
        let backing = self.keystore.ensure_key();
        if backing == RewrapBacking::NoKeystore {
            if require_hardware {
                return Err(RewrapError::HardwareRequired {
                    backing,
                    reason: HARDWARE_REQUIRED_NO_KEYSTORE_REASON,
                });
            }
            // No Keystore at all: load with the boot key and record
            // the degradation. Never refuse the boot for this.
            return Ok(RewrapLoad {
                dex: self.boot.clone(),
                image: self.boot_image.clone(),
                evidence: RewrapEvidence {
                    backing,
                    alias: REWRAP_KEY_ALIAS,
                    version: REWRAP_KEY_VERSION,
                    units: self.boot.len(),
                    recovered,
                    require_hardware,
                },
            });
        }
        if require_hardware && !backing.is_hardware() {
            return Err(RewrapError::HardwareRequired {
                backing,
                reason: HARDWARE_REQUIRED_SOFTWARE_REASON,
            });
        }
        // The packer guarantees at least one boot unit
        // (`classes.dat`); an empty boot set means the boot copies
        // are gone and there is nothing to seal or to recover from.
        if self.boot.is_empty() {
            return Err(RewrapError::BootCopiesMissing {
                unit: "classes.dat".to_owned(),
            });
        }
        let mut dex = BTreeMap::new();
        let mut staged: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (stem, bytes) in &self.boot {
            let name = rewrapped_file_name(stem)
                .ok_or_else(|| RewrapError::BootCopiesMissing { unit: stem.clone() })?;
            staged.insert(name, self.keystore.seal(stem, bytes)?);
            dex.insert(stem.clone(), bytes.clone());
        }
        let sealed_image = self
            .keystore
            .seal(REWRAP_IMAGE_FILE, &self.boot_image.clone())?;
        let evidence = RewrapEvidence {
            backing,
            alias: REWRAP_KEY_ALIAS,
            version: REWRAP_KEY_VERSION,
            units: self.boot.len(),
            recovered,
            require_hardware,
        };
        // The marker goes last: only a complete set is trusted.
        staged.insert(REWRAP_IMAGE_FILE.to_owned(), sealed_image);
        staged.insert(
            REWRAP_MARKER_FILE.to_owned(),
            evidence.marker_content().into_bytes(),
        );
        self.files = staged;
        Ok(RewrapLoad {
            dex,
            image: self.boot_image.clone(),
            evidence,
        })
    }

    fn load_rewrapped(&mut self, require_hardware: bool) -> Result<RewrapLoad, RewrapError> {
        let marker =
            self.files
                .get(REWRAP_MARKER_FILE)
                .ok_or_else(|| RewrapError::CopyUnopenable {
                    unit: REWRAP_MARKER_FILE.to_owned(),
                })?;
        let marker =
            String::from_utf8(marker.clone()).map_err(|_| RewrapError::CopyUnopenable {
                unit: REWRAP_MARKER_FILE.to_owned(),
            })?;
        let backing = RewrapEvidence::backing_from_marker(&marker).ok_or_else(|| {
            RewrapError::CopyUnopenable {
                unit: REWRAP_MARKER_FILE.to_owned(),
            }
        })?;
        let expected_units = marker_units(&marker).ok_or_else(|| RewrapError::CopyUnopenable {
            unit: REWRAP_MARKER_FILE.to_owned(),
        })?;
        let _ = self.keystore.ensure_key();
        // The unit list comes from the stored copies, not from the
        // boot assets: after the first boot the installed copy must
        // not need the boot copies at all (a later boot may even
        // run with the assets gone). The marker's unit count pins
        // the set: a partial set (a copy deleted out from under
        // the marker) fails instead of loading short.
        let mut dex = BTreeMap::new();
        for name in self.files.keys().cloned().collect::<Vec<_>>() {
            let Some(stem) = name.strip_suffix(REWRAP_FILE_SUFFIX) else {
                continue;
            };
            if stem == "runtime-image" {
                continue;
            }
            let boot_stem = format!("{stem}.dat");
            let sealed = self
                .files
                .get(&name)
                .ok_or_else(|| RewrapError::CopyUnopenable { unit: name.clone() })?;
            let plain = self.keystore.open(&boot_stem, sealed)?;
            dex.insert(boot_stem, plain);
        }
        if dex.len() != expected_units {
            return Err(RewrapError::CopyUnopenable {
                unit: REWRAP_MARKER_FILE.to_owned(),
            });
        }
        let sealed_image =
            self.files
                .get(REWRAP_IMAGE_FILE)
                .ok_or_else(|| RewrapError::CopyUnopenable {
                    unit: REWRAP_IMAGE_FILE.to_owned(),
                })?;
        let image = self.keystore.open(REWRAP_IMAGE_FILE, sealed_image)?;
        Ok(RewrapLoad {
            dex,
            image,
            evidence: RewrapEvidence {
                backing,
                alias: REWRAP_KEY_ALIAS,
                version: REWRAP_KEY_VERSION,
                units: self.boot.len(),
                recovered: false,
                require_hardware,
            },
        })
    }

    /// Invalidate the Keystore key (the `KeyPermanentlyInvalidatedException`
    /// case): the next load must recover from the boot copies.
    pub fn invalidate_key(&mut self) {
        self.keystore.invalidated = true;
    }

    /// Wipe the app's data: the Keystore key and every re-sealed
    /// copy go away. The next boot is a first boot again. The boot
    /// copies (assets) survive, as on a real device.
    pub fn wipe_data(&mut self) {
        self.keystore.key = None;
        self.keystore.invalidated = false;
        self.files.clear();
    }

    /// Corrupt one stored file (test helper for the tampered-copy
    /// recovery path).
    pub fn corrupt_file(&mut self, name: &str) {
        if let Some(bytes) = self.files.get_mut(name) {
            if let Some(last) = bytes.last_mut() {
                *last ^= 0xff;
            }
        }
    }

    /// Delete one boot copy (test helper for the
    /// nothing-to-recover-from path).
    pub fn delete_boot_copy(&mut self, stem: &str) {
        self.boot.remove(stem);
    }

    /// Whether the re-sealed set is complete (marker present).
    #[must_use]
    pub fn has_rewrapped_copies(&self) -> bool {
        self.files.contains_key(REWRAP_MARKER_FILE)
    }

    /// Names of the files the store currently holds (test
    /// introspection).
    #[must_use]
    pub fn stored_files(&self) -> Vec<String> {
        self.files.keys().cloned().collect()
    }
}

/// What a boot loads: the DEX bytes, the revealed runtime image
/// bytes, and the evidence of how they were obtained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewrapLoad {
    /// DEX bytes by boot stem (`classes.dat` → bytes).
    pub dex: BTreeMap<String, Vec<u8>>,
    /// Revealed runtime image bytes.
    pub image: Vec<u8>,
    /// How this boot obtained them.
    pub evidence: RewrapEvidence,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    fn boot_units() -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([
            ("classes.dat".to_owned(), b"dex\n035\0first unit".to_vec()),
            ("classes2.dat".to_owned(), b"dex\n035\0second unit".to_vec()),
        ])
    }

    fn store(backing: RewrapBacking) -> RewrapStore {
        RewrapStore::new(backing, boot_units(), b"revealed runtime image".to_vec())
    }

    #[test]
    fn first_boot_seals_and_second_boot_loads_rewrapped_copies() {
        let mut store = store(RewrapBacking::Tee);
        let first = store.load(false).expect("first boot loads");
        assert_eq!(first.evidence.backing, RewrapBacking::Tee);
        assert!(!first.evidence.recovered);
        assert_eq!(first.dex, boot_units());
        assert_eq!(first.image, b"revealed runtime image");
        assert!(store.has_rewrapped_copies());
        // The boot copies are no longer needed: delete them and the
        // installed copy still loads from the re-sealed set.
        store.delete_boot_copy("classes.dat");
        store.delete_boot_copy("classes2.dat");
        let second = store.load(false).expect("second boot loads rewrapped");
        assert_eq!(second.dex.len(), 2);
        assert!(!second.evidence.recovered);
    }

    #[test]
    fn invalidated_key_recovers_from_boot_copies() {
        let mut store = store(RewrapBacking::Tee);
        store.load(false).expect("first boot");
        store.invalidate_key();
        let recovered = store.load(false).expect("recovery loads");
        assert!(recovered.evidence.recovered);
        assert_eq!(recovered.dex, boot_units());
        assert_eq!(recovered.image, b"revealed runtime image");
        assert!(store.has_rewrapped_copies());
        // And the recovered set loads again.
        let again = store.load(false).expect("post-recovery load");
        assert!(!again.evidence.recovered);
        assert_eq!(again.dex, boot_units());
    }

    #[test]
    fn wiped_data_is_a_first_boot_again() {
        let mut store = store(RewrapBacking::Tee);
        store.load(false).expect("first boot");
        store.wipe_data();
        assert!(!store.has_rewrapped_copies());
        let again = store.load(false).expect("post-wipe boot");
        assert!(!again.evidence.recovered);
        assert_eq!(again.dex, boot_units());
        assert!(store.has_rewrapped_copies());
    }

    #[test]
    fn software_backing_degrades_with_evidence_by_default() {
        let mut store = store(RewrapBacking::Software);
        let load = store.load(false).expect("software degrades");
        assert_eq!(load.evidence.backing, RewrapBacking::Software);
        assert!(load.evidence.evidence_line().contains("backing=software"));
        assert!(store.has_rewrapped_copies());
    }

    #[test]
    fn software_backing_fails_closed_when_hardware_is_required() {
        let mut store = store(RewrapBacking::Software);
        let error = store
            .load(true)
            .expect_err("software + require_hardware must refuse");
        assert_eq!(
            error,
            RewrapError::HardwareRequired {
                backing: RewrapBacking::Software,
                reason: HARDWARE_REQUIRED_SOFTWARE_REASON,
            }
        );
        assert!(
            error
                .to_string()
                .contains(HARDWARE_REQUIRED_SOFTWARE_REASON),
            "exact reason: {error}"
        );
        assert!(!store.has_rewrapped_copies());
    }

    #[test]
    fn no_keystore_degrades_with_evidence_and_loads_with_boot_key() {
        let mut store = store(RewrapBacking::NoKeystore);
        let load = store.load(false).expect("no keystore degrades");
        assert_eq!(load.evidence.backing, RewrapBacking::NoKeystore);
        assert_eq!(load.dex, boot_units());
        assert!(!store.has_rewrapped_copies());
    }

    #[test]
    fn no_keystore_fails_closed_when_hardware_is_required() {
        let mut store = store(RewrapBacking::NoKeystore);
        let error = store
            .load(true)
            .expect_err("no keystore + require_hardware must refuse");
        assert_eq!(
            error,
            RewrapError::HardwareRequired {
                backing: RewrapBacking::NoKeystore,
                reason: HARDWARE_REQUIRED_NO_KEYSTORE_REASON,
            }
        );
        assert!(!store.has_rewrapped_copies());
    }

    #[test]
    fn tampered_rewrapped_copy_recovers_from_boot_copies() {
        let mut store = store(RewrapBacking::Tee);
        store.load(false).expect("first boot");
        store.corrupt_file("classes.rw");
        let recovered = store.load(false).expect("tampered copy recovers");
        assert!(recovered.evidence.recovered);
        assert_eq!(recovered.dex, boot_units());
    }

    #[test]
    fn tampered_image_copy_recovers_from_boot_copies() {
        let mut store = store(RewrapBacking::Tee);
        store.load(false).expect("first boot");
        store.corrupt_file(REWRAP_IMAGE_FILE);
        let recovered = store.load(false).expect("tampered image recovers");
        assert!(recovered.evidence.recovered);
        assert_eq!(recovered.image, b"revealed runtime image");
    }

    #[test]
    fn missing_boot_copies_with_invalidated_key_fails_closed() {
        let mut store = store(RewrapBacking::Tee);
        store.load(false).expect("first boot");
        store.invalidate_key();
        store.delete_boot_copy("classes.dat");
        store.delete_boot_copy("classes2.dat");
        let error = store.load(false).expect_err("nothing to recover from");
        assert!(
            matches!(error, RewrapError::BootCopiesMissing { .. }),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn strongbox_backing_is_recorded_in_evidence() {
        let mut store = store(RewrapBacking::StrongBox);
        let load = store.load(false).expect("strongbox first boot");
        assert_eq!(load.evidence.backing, RewrapBacking::StrongBox);
        assert!(load.evidence.evidence_line().contains("backing=strongbox"));
        assert!(load
            .evidence
            .evidence_line()
            .contains("alias=nexora-shield-rewrap-v1 version=1"));
        let marker = load.evidence.marker_content();
        assert_eq!(
            RewrapEvidence::backing_from_marker(&marker),
            Some(RewrapBacking::StrongBox)
        );
        assert!(marker.contains("alias=nexora-shield-rewrap-v1;version=1"));
    }

    #[test]
    fn corrupt_marker_is_treated_as_no_trustworthy_copies() {
        let mut store = store(RewrapBacking::Tee);
        store.load(false).expect("first boot");
        store.corrupt_file(REWRAP_MARKER_FILE);
        let recovered = store.load(false).expect("corrupt marker recovers");
        assert!(recovered.evidence.recovered);
        assert_eq!(recovered.dex, boot_units());
    }

    #[test]
    fn require_hardware_defaults_by_profile() {
        assert!(!require_hardware_keystore_for(ProtectionProfile::Standard));
        assert!(require_hardware_keystore_for(ProtectionProfile::Hardened));
        assert!(require_hardware_keystore_for(ProtectionProfile::Maximum));
    }

    #[test]
    fn rewrapped_file_names_follow_the_boot_stems() {
        assert_eq!(
            rewrapped_file_name("classes.dat").as_deref(),
            Some("classes.rw")
        );
        assert_eq!(
            rewrapped_file_name("classes2.dat").as_deref(),
            Some("classes2.rw")
        );
        assert_eq!(rewrapped_file_name("other.txt"), None);
        assert_eq!(rewrapped_file_name("classes"), None);
    }

    #[test]
    fn evidence_line_records_requested_against_applied() {
        let evidence = RewrapEvidence {
            backing: RewrapBacking::Software,
            alias: REWRAP_KEY_ALIAS,
            version: REWRAP_KEY_VERSION,
            units: 2,
            recovered: false,
            require_hardware: false,
        };
        let line = evidence.evidence_line();
        assert!(line.contains("backing=software"));
        assert!(line.contains("units=2"));
        assert!(line.contains("recovered=false"));
        assert!(line.contains("require_hardware_keystore=false"));
    }
}
