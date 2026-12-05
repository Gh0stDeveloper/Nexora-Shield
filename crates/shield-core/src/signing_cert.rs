//! Certificate binding for round 10 phase A (plan §3.4, §14.2).
//!
//! The content key of every packed DEX unit is derived from the SHA-256
//! of the certificate that signs the distributed APK
//! (`derive_content_root`, `shield-crypto`). This module is the
//! protector-side source of that hash. The binding is **optional per
//! run**, with three sources Pedro chose (2026-12-04):
//!
//! 1. **Play Console signing certificate** (`play:<pem-or-fingerprint>`):
//!    the certificate Play signs the distributed APK with (Play Console
//!    → App signing), as a PEM file or a SHA-256 fingerprint. Correct
//!    for apps distributed by Play.
//! 2. **The user's own keystore certificate** (`keystore`): the
//!    certificate exported from the signing keystore the run signs
//!    with (`--keystore`/`--alias`). Correct for direct distribution;
//!    **with Play App Signing it breaks** (Play re-signs with another
//!    key), which the evidence records as a warning.
//! 3. **A certificate the protector generates** (`generate[:<path>]`):
//!    the protector creates a keypair + self-signed certificate with
//!    `keytool -genkeypair` and signs the output with it. Valid for
//!    direct distribution; for Play the user must either register it
//!    as the app signing key or use it only as the upload key (and
//!    bind to the Play signing certificate, source 1). The keystore
//!    password comes from the environment variable
//!    `NEXORA_SHIELD_GENERATED_KEYSTORE_PASS` (never from a file, a
//!    log, or the command line) and the keystore itself is written to
//!    the path the user chose — it belongs to the user, so it is
//!    never deleted by the run.
//!
//! **Default (no `--signing-cert`):** bind to the signature of the
//! input APK, read with `apksigner verify --print-certs`, with an
//! explicit warning in the evidence ("ligado a la firma del APK de
//! entrada; si Play re-firma, la app no arrancará"). An unsigned input
//! has no signature to bind to and fails closed with the exact reason
//! (use one of the three sources instead) — never silently bound to a
//! placeholder.
//!
//! **Rotation lineage (v3, plan §3.4):** the runtime stub accepts the
//! full rotation lineage declared in the APK (the decision A1
//! recorded); the packer binds to the current signer certificate
//! reported by `apksigner`, which is always a member of that lineage.
//! An input whose `apksigner` output reports more than one
//! certificate digest fails closed here with the exact reason —
//! binding to an ambiguous lineage member is refused, and the user
//! binds explicitly with source 1 instead.

use crate::{CoreError, Result};
use nexora_shield_crypto::{hex_lower, sha256};
use nexora_shield_package::SigningConfig;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Environment variable holding the password for a protector-generated
/// keystore (source 3). The name travels on the `keytool` command line
/// (`-storepass:env <name>`); the value never does, and it is never
/// written to a file or a report.
pub const GENERATED_KEYSTORE_PASSWORD_ENV: &str = "NEXORA_SHIELD_GENERATED_KEYSTORE_PASS";
/// Alias of the generated key inside a protector-generated keystore.
pub const GENERATED_KEY_ALIAS: &str = "nexora-shield-generated";
/// Validity of a protector-generated certificate, in days (25 years).
const GENERATED_CERT_VALIDITY_DAYS: &str = "9125";
/// `minSdk` recorded on a protector-generated signing configuration:
/// the production floor (the manifest contract requires minSdk ≥ 24).
const GENERATED_SIGNING_MIN_SDK: u32 = 24;

/// Warning recorded in the evidence when the binding follows the
/// default: the input APK's own signature.
pub const INPUT_SIGNATURE_WARNING: &str =
    "ligado a la firma del APK de entrada; si Play re-firma, la app no arrancará";
/// Warning recorded when the binding uses the user's own keystore
/// certificate: correct for direct distribution, wrong for Play.
pub const USER_KEYSTORE_PLAY_WARNING: &str =
    "certificado del keystore del usuario; si el AAB va a Play con Play App Signing, Play re-firma con otra llave y la app no arrancará";
/// Note recorded when the protector generated the certificate.
pub const GENERATED_CERT_NOTE: &str =
    "certificado generado por el protector; para Play, darlo de alta como llave de firma de la app o usarlo solo como llave de subida y ligar la derivación al certificado de firma de Play (fuente 1)";
/// Rotation-lineage policy recorded in the evidence with every
/// encrypted packing (plan §3.4, decision recorded by A1): the runtime
/// stub accepts the full rotation lineage declared in the APK.
pub const ROTATION_LINEAGE_NOTE: &str =
    "linaje v3: se acepta el linaje completo de rotación declarado en el APK (el stub prueba cada certificado del linaje)";

/// One of the three certificate sources for `--signing-cert`, or the
/// default (no flag: the input APK's signature).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningCertSource {
    /// Play Console signing certificate: a PEM file or a SHA-256
    /// fingerprint.
    Play(PlayCert),
    /// The user's own signing keystore certificate (the keystore the
    /// run signs with). Requires `--keystore`/`--alias`.
    UserKeystore,
    /// The protector generates a keypair + self-signed certificate
    /// and signs the output with it. The keystore path is fixed at
    /// parse time (explicit, or derived from the output APK path);
    /// the password comes from [`GENERATED_KEYSTORE_PASSWORD_ENV`].
    Generate {
        /// Where the generated keystore is written. It belongs to the
        /// user and is never deleted by the run.
        keystore: PathBuf,
        /// Environment variable holding the keystore password.
        password_env: String,
    },
}

/// A Play Console signing certificate: a PEM file to read, or a
/// SHA-256 fingerprint supplied directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlayCert {
    /// PEM file holding the certificate (DER inside the armor).
    PemFile(PathBuf),
    /// SHA-256 fingerprint of the certificate, 32 bytes.
    Fingerprint([u8; 32]),
}

impl SigningCertSource {
    /// Short label for the evidence ("cifrado pedido frente a
    /// aplicado" records which source bound the run).
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Play(_) => "play-console",
            Self::UserKeystore => "user-keystore",
            Self::Generate { .. } => "generated",
        }
    }

    /// Parse a `--signing-cert` value. `output` is the run's output
    /// APK path, used only to derive the default keystore path for
    /// `generate` (no flag value after the colon).
    ///
    /// Accepted forms:
    ///
    /// * `play:<path-to-pem>` — PEM file with the Play signing
    ///   certificate;
    /// * `play:<64-hex-sha256>` — the fingerprint directly (colons
    ///   between byte pairs are tolerated);
    /// * `keystore` — the user's own signing keystore certificate;
    /// * `generate` — keystore written next to the output APK as
    ///   `<output-stem>.generated-keystore`;
    /// * `generate:<path>` — keystore written to `<path>`.
    ///
    /// # Errors
    ///
    /// Rejects an unknown source, an empty value, a malformed
    /// fingerprint, and a PEM path that does not exist (the file is
    /// read later, at resolution time, but a missing path is refused
    /// here so the CLI fails fast).
    pub fn parse(spec: &str, output: &Path) -> Result<Self> {
        let Some((kind, value)) = spec.split_once(':') else {
            return match spec {
                "keystore" => Ok(Self::UserKeystore),
                "generate" => Ok(Self::Generate {
                    keystore: default_generated_keystore_path(output),
                    password_env: GENERATED_KEYSTORE_PASSWORD_ENV.to_owned(),
                }),
                _ => Err(CoreError::InvalidRequest(format!(
                    "unknown --signing-cert source '{spec}'; expected 'play:<pem-or-fingerprint>', 'keystore' or 'generate[:<path>]'"
                ))),
            };
        };
        match kind {
            "play" => {
                if value.is_empty() {
                    return Err(CoreError::InvalidRequest(
                        "--signing-cert play: requires a PEM path or a SHA-256 fingerprint".into(),
                    ));
                }
                if let Ok(fingerprint) = parse_fingerprint(value) {
                    return Ok(Self::Play(PlayCert::Fingerprint(fingerprint)));
                }
                let path = PathBuf::from(value);
                if !path.is_file() {
                    return Err(CoreError::InvalidRequest(format!(
                        "--signing-cert play: PEM file '{}' does not exist",
                        path.display()
                    )));
                }
                Ok(Self::Play(PlayCert::PemFile(path)))
            }
            "generate" => {
                if value.is_empty() {
                    return Err(CoreError::InvalidRequest(
                        "--signing-cert generate: requires a keystore path after the colon, or no colon at all".into(),
                    ));
                }
                Ok(Self::Generate {
                    keystore: PathBuf::from(value),
                    password_env: GENERATED_KEYSTORE_PASSWORD_ENV.to_owned(),
                })
            }
            _ => Err(CoreError::InvalidRequest(format!(
                "unknown --signing-cert source '{kind}'; expected 'play:<pem-or-fingerprint>', 'keystore' or 'generate[:<path>]'"
            ))),
        }
    }
}

/// Default path for a protector-generated keystore: next to the output
/// APK, `<output-stem>.generated-keystore`.
fn default_generated_keystore_path(output: &Path) -> PathBuf {
    output.with_extension("generated-keystore")
}

/// A resolved certificate binding: the SHA-256 the content root is
/// derived from, plus everything the evidence must record about how
/// it was obtained. The certificate bytes themselves are never kept:
/// only the hash travels on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSigningCert {
    /// SHA-256 of the DER certificate that signs the distributed APK.
    pub certificate_sha256: [u8; 32],
    /// Source label for the evidence (`"input-apk-signature"`,
    /// `"play-console"`, `"user-keystore"`, `"generated"`).
    pub source_label: &'static str,
    /// Warnings and notes recorded in the evidence for this source.
    /// The default warning and the user-keystore Play warning are
    /// never omitted: a binding that breaks under Play re-signing
    /// must say so where the user reads the evidence.
    pub warnings: Vec<String>,
    /// The generated keystore, when source 3 created one. The run
    /// signs the output with it; the file belongs to the user.
    pub generated_keystore: Option<GeneratedKeystore>,
}

/// A protector-generated keystore (source 3): where it was written and
/// how the run signs with it. No password value is ever stored here —
/// only the environment variable *name*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedKeystore {
    /// Path of the generated keystore file.
    pub keystore: PathBuf,
    /// Key alias inside the keystore (`GENERATED_KEY_ALIAS`).
    pub key_alias: String,
    /// Environment variable holding the keystore password.
    pub keystore_password_env: String,
    /// Environment variable holding the key password (same variable
    /// as the keystore password: `keytool -genkeypair` sets both to
    /// the store password unless told otherwise).
    pub key_password_env: String,
}

impl GeneratedKeystore {
    /// The signing configuration the rebuild step signs the output
    /// with: v2 + v3 signatures, no v1 (minSdk ≥ 24, same rule as
    /// the CLI's signed lane).
    #[must_use]
    pub fn signing_config(&self) -> SigningConfig {
        SigningConfig {
            keystore: self.keystore.clone(),
            key_alias: self.key_alias.clone(),
            keystore_password_env: self.keystore_password_env.clone(),
            key_password_env: Some(self.key_password_env.clone()),
            min_sdk: GENERATED_SIGNING_MIN_SDK,
            v1: false,
            v2: true,
            v3: true,
        }
    }
}

impl ResolvedSigningCert {
    /// Evidence line for this binding: source, certificate
    /// fingerprint (a public hash, already printed by `apksigner`),
    /// rotation-lineage policy and every warning.
    #[must_use]
    pub fn evidence_line(&self) -> String {
        let mut line = format!(
            "certificate_binding source={} cert_sha256={} lineage={}",
            self.source_label,
            hex_lower(&self.certificate_sha256),
            ROTATION_LINEAGE_NOTE
        );
        for warning in &self.warnings {
            line.push_str(" warning=");
            line.push_str(warning);
        }
        line
    }
}

/// Parse a SHA-256 fingerprint: 64 hex characters, with optional
/// `:` separators between byte pairs (the form Play Console shows)
/// and surrounding whitespace tolerated. Anything else is refused
/// rather than guessed.
fn parse_fingerprint(text: &str) -> Result<[u8; 32]> {
    let compact: String = text
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    let bytes = compact.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(CoreError::InvalidRequest(format!(
            "invalid SHA-256 fingerprint '{text}': expected 64 hex characters"
        )));
    }
    let mut out = [0_u8; 32];
    for (index, chunk) in compact.as_bytes().chunks(2).enumerate() {
        let hi = hex_value(chunk[0])?;
        let lo = hex_value(chunk[1])?;
        out[index] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_value(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(CoreError::InvalidRequest(format!(
            "invalid hex digit '{}'",
            char::from(byte)
        ))),
    }
}

/// Decode strict base64 (the alphabet PEM uses, with `=` padding).
/// Whitespace inside the payload is refused: a PEM body is one
/// base64 blob, and anything else is a malformed file, not a
/// certificate.
fn base64_decode(input: &[u8]) -> Result<Vec<u8>> {
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return Err(CoreError::InvalidRequest(
            "PEM body is not valid base64 (length must be a multiple of 4)".into(),
        ));
    }
    let value = |byte: u8| -> Result<u8> {
        match byte {
            b'A'..=b'Z' => Ok(byte - b'A'),
            b'a'..=b'z' => Ok(byte - b'a' + 26),
            b'0'..=b'9' => Ok(byte - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            b'=' => Ok(0),
            _ => Err(CoreError::InvalidRequest(format!(
                "PEM body contains a character outside the base64 alphabet: '{}'",
                char::from(byte)
            ))),
        }
    };
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    for chunk in input.as_chunks::<4>().0 {
        let padding = chunk.iter().rev().take_while(|b| **b == b'=').count();
        if padding > 2 || (padding > 0 && chunk[..4 - padding].contains(&b'=')) {
            return Err(CoreError::InvalidRequest(
                "PEM body has misplaced base64 padding".into(),
            ));
        }
        let n0 = value(chunk[0])?;
        let n1 = value(chunk[1])?;
        let n2 = value(chunk[2])?;
        let n3 = value(chunk[3])?;
        let triple =
            (u32::from(n0) << 18) | (u32::from(n1) << 12) | (u32::from(n2) << 6) | u32::from(n3);
        // The triple holds exactly 24 bits; its big-endian bytes are
        // the three decoded bytes (no truncation — `as u8` would hide
        // that invariant from the reader).
        let bytes = triple.to_be_bytes();
        out.push(bytes[1]);
        if padding < 2 {
            out.push(bytes[2]);
        }
        if padding < 1 {
            out.push(bytes[3]);
        }
    }
    Ok(out)
}

/// SHA-256 of the DER certificate inside a PEM file: strip the armor
/// (`-----BEGIN CERTIFICATE-----` / `-----END CERTIFICATE-----`),
/// base64-decode the body, hash the DER bytes. The certificate is
/// never parsed as ASN.1 here — the hash is over the exact DER bytes
/// `apksigner` and the runtime stub hash, so no field-level reading
/// is needed and a malformed certificate fails at the decode, not at
/// a guessed parse.
/// # Errors
/// Rejects an unreadable file, missing armor, invalid base64, and an
/// empty DER body.
pub fn pem_certificate_sha256(path: &Path) -> Result<[u8; 32]> {
    let text = std::fs::read_to_string(path).map_err(|_| {
        CoreError::InvalidRequest(format!("cannot read PEM certificate '{}'", path.display()))
    })?;
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let start = text.find(begin).ok_or_else(|| {
        CoreError::InvalidRequest(format!(
            "PEM file '{}' has no BEGIN CERTIFICATE armor",
            path.display()
        ))
    })? + begin.len();
    let stop = text[start..].find(end).ok_or_else(|| {
        CoreError::InvalidRequest(format!(
            "PEM file '{}' has no END CERTIFICATE armor",
            path.display()
        ))
    })? + start;
    let body: Vec<u8> = text[start..stop]
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let der = base64_decode(&body)?;
    if der.is_empty() {
        return Err(CoreError::InvalidRequest(format!(
            "PEM file '{}' holds an empty certificate",
            path.display()
        )));
    }
    Ok(sha256(&der))
}

/// Resolve `apksigner` for the default binding: an explicit override
/// first, then `PATH`, then the newest build-tools directory under
/// `ANDROID_SDK_ROOT`/`ANDROID_HOME` (same newest-first version order
/// `AndroidTools::discover` uses). Only `apksigner` is resolved here:
/// the default binding must not fail because `zipalign` is missing.
/// # Errors
/// Rejects an override that is not a file and a missing tool.
pub fn resolve_apksigner(apksigner_override: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = apksigner_override {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        return Err(CoreError::InvalidRequest(format!(
            "apksigner override '{}' is not a file",
            path.display()
        )));
    }
    if let Some(path) = search_path("apksigner") {
        return Ok(path);
    }
    let sdk_root = std::env::var_os("ANDROID_SDK_ROOT")
        .or_else(|| std::env::var_os("ANDROID_HOME"))
        .ok_or_else(|| {
            CoreError::InvalidRequest(
                "apksigner is not available: pass --apksigner, put it on PATH, or set ANDROID_SDK_ROOT/ANDROID_HOME".into(),
            )
        })?;
    let build_tools = PathBuf::from(sdk_root).join("build-tools");
    let mut versions: Vec<PathBuf> = std::fs::read_dir(&build_tools)
        .map_err(|_| {
            CoreError::InvalidRequest(format!(
                "no Android build-tools directory under '{}'",
                build_tools.display()
            ))
        })?
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .collect();
    versions.sort_by_key(|version| std::cmp::Reverse(version_key(version)));
    for version in versions {
        let candidate = version.join("apksigner");
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(CoreError::InvalidRequest(format!(
        "no apksigner under '{}'",
        build_tools.display()
    )))
}

fn search_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn version_key(path: &Path) -> Vec<u32> {
    path.file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .split(['.', '-'])
        .map(|part| part.parse::<u32>().unwrap_or(0))
        .collect()
}

/// Read the single signer certificate SHA-256 of an APK with
/// `apksigner verify --verbose --print-certs` and the repo's own
/// `signer_digest` parser (exactly one signer, one certificate).
/// This is the default binding: the signature of the input APK.
/// # Errors
/// Rejects a missing/unrunnable `apksigner`, an unsigned input, and
/// any input whose output reports more than one certificate digest
/// (rotation lineage: bind explicitly with source 1 instead).
pub fn input_signer_sha256(apksigner: &Path, apk: &Path) -> Result<[u8; 32]> {
    let output = Command::new(apksigner)
        .arg("verify")
        .arg("--min-sdk-version")
        .arg("24")
        .arg("--verbose")
        .arg("--print-certs")
        .arg(apk)
        .output()
        .map_err(|error| CoreError::InvalidRequest(format!("apksigner could not run: {error}")))?;
    if !output.status.success() {
        return Err(CoreError::InvalidRequest(
            "input APK has no verifiable signature (unsigned input cannot bind to the input signature; pass --signing-cert with one of the three sources)".into(),
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    crate::integrated::signer_digest(&text)
        .map(|digest| digest.0)
        .map_err(|_| {
            CoreError::InvalidRequest(
                "input APK signer is ambiguous (more than one certificate digest reported, e.g. a v3 rotation lineage); bind explicitly with --signing-cert play:<fingerprint>".into(),
            )
        })
}

/// Find the DER SEQUENCE (tag `0x30`) that exactly consumes the rest
/// of `stdout`: `keytool -exportcert` writes raw DER, but some JDKs
/// prefix a banner on the same stream. Shared with the executor's
/// guard-certificate reader (same rule, same failure mode).
pub(crate) fn extract_der_certificate(stdout: &[u8]) -> Option<&[u8]> {
    for start in 0..stdout.len() {
        if stdout[start] != 0x30 {
            continue;
        }
        let Some((header_len, length)) = der_sequence_length(&stdout[start..]) else {
            continue;
        };
        if header_len + length == stdout.len() - start {
            return Some(&stdout[start..]);
        }
    }
    None
}

fn der_sequence_length(bytes: &[u8]) -> Option<(usize, usize)> {
    if bytes.len() < 2 || bytes[0] != 0x30 {
        return None;
    }
    let first = bytes[1];
    if first < 0x80 {
        Some((2, usize::from(first)))
    } else if first == 0x81 && bytes.len() >= 3 {
        Some((3, usize::from(bytes[2])))
    } else if first == 0x82 && bytes.len() >= 4 {
        Some((4, (usize::from(bytes[2]) << 8) | usize::from(bytes[3])))
    } else {
        None
    }
}

/// Export the signer certificate SHA-256 from a keystore with
/// `keytool -exportcert` (source 2: the user's own keystore). The
/// keystore password travels as `-storepass:env <VAR>` — the variable
/// *name* is on the command line, the value never is.
/// # Errors
/// Rejects a missing/unrunnable `keytool`, a failed export, and
/// output that holds no DER certificate.
pub fn keystore_certificate_sha256(
    keytool: &Path,
    keystore: &Path,
    alias: &str,
    password_env: &str,
) -> Result<[u8; 32]> {
    let output = Command::new(keytool)
        .arg("-exportcert")
        .arg("-alias")
        .arg(alias)
        .arg("-keystore")
        .arg(keystore)
        .arg("-storepass:env")
        .arg(password_env)
        .output()
        .map_err(|error| CoreError::InvalidRequest(format!("keytool could not run: {error}")))?;
    if !output.status.success() {
        return Err(CoreError::InvalidRequest(
            "keytool could not export the signer certificate from the keystore (check --alias and the keystore password)".into(),
        ));
    }
    let certificate = extract_der_certificate(&output.stdout).ok_or_else(|| {
        CoreError::InvalidRequest("keytool output contains no DER signer certificate".into())
    })?;
    Ok(sha256(certificate))
}

/// Generate a keypair + self-signed certificate (source 3) with
/// `keytool -genkeypair` and return its SHA-256. The keystore must
/// not already exist (refusing to overwrite a keystore is the only
/// safe default: it may hold the user's keys). The password comes
/// from the environment variable named by `password_env`; the
/// variable must be set before the run (the CLI fails fast when it
/// is not).
/// # Errors
/// Rejects an existing keystore path, an unset password variable, a
/// missing/unrunnable `keytool`, and a failed generation or export.
pub fn generate_keystore_certificate_sha256(
    keytool: &Path,
    keystore: &Path,
    password_env: &str,
) -> Result<[u8; 32]> {
    if keystore.exists() {
        return Err(CoreError::InvalidRequest(format!(
            "generated keystore path '{}' already exists; refusing to overwrite it (choose another path or remove it deliberately)",
            keystore.display()
        )));
    }
    if std::env::var_os(password_env).is_none() {
        return Err(CoreError::InvalidRequest(format!(
            "--signing-cert generate requires the environment variable {password_env} to be set to the password for the generated keystore"
        )));
    }
    let output = Command::new(keytool)
        .arg("-genkeypair")
        .arg("-alias")
        .arg(GENERATED_KEY_ALIAS)
        .arg("-keyalg")
        .arg("RSA")
        .arg("-keysize")
        .arg("2048")
        .arg("-validity")
        .arg(GENERATED_CERT_VALIDITY_DAYS)
        .arg("-keystore")
        .arg(keystore)
        .arg("-storepass:env")
        .arg(password_env)
        .arg("-keypass:env")
        .arg(password_env)
        .arg("-dname")
        .arg("CN=Nexora Shield Generated Certificate, OU=Nexora Shield, O=Nexora Shield")
        .arg("-noprompt")
        .output()
        .map_err(|error| CoreError::InvalidRequest(format!("keytool could not run: {error}")))?;
    if !output.status.success() {
        return Err(CoreError::InvalidRequest(
            "keytool could not generate the keypair for --signing-cert generate".into(),
        ));
    }
    keystore_certificate_sha256(keytool, keystore, GENERATED_KEY_ALIAS, password_env)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    #[test]
    fn parse_accepts_the_three_sources() {
        let output = Path::new("/tmp/out/protected.apk");
        assert_eq!(
            SigningCertSource::parse("keystore", output).expect("keystore"),
            SigningCertSource::UserKeystore
        );
        assert_eq!(
            SigningCertSource::parse("generate", output).expect("generate"),
            SigningCertSource::Generate {
                keystore: PathBuf::from("/tmp/out/protected.generated-keystore"),
                password_env: GENERATED_KEYSTORE_PASSWORD_ENV.to_owned(),
            }
        );
        assert_eq!(
            SigningCertSource::parse("generate:/tmp/ks.jks", output).expect("generate path"),
            SigningCertSource::Generate {
                keystore: PathBuf::from("/tmp/ks.jks"),
                password_env: GENERATED_KEYSTORE_PASSWORD_ENV.to_owned(),
            }
        );
        let fingerprint = "ab".repeat(32);
        assert_eq!(
            SigningCertSource::parse(&format!("play:{fingerprint}"), output)
                .expect("play fingerprint"),
            SigningCertSource::Play(PlayCert::Fingerprint([0xab; 32]))
        );
        let coloned = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
        assert!(
            matches!(
                SigningCertSource::parse(&format!("play:{coloned}"), output).expect("coloned"),
                SigningCertSource::Play(PlayCert::Fingerprint(_))
            ),
            "colon-separated fingerprints are accepted"
        );
    }

    #[test]
    fn parse_rejects_unknown_sources_and_malformed_values() {
        let output = Path::new("/tmp/out/protected.apk");
        assert!(SigningCertSource::parse("upload", output).is_err());
        assert!(SigningCertSource::parse("play:", output).is_err());
        assert!(SigningCertSource::parse("play:zzzz", output).is_err());
        assert!(SigningCertSource::parse("play:/tmp/does-not-exist.pem", output).is_err());
        assert!(SigningCertSource::parse("generate:", output).is_err());
        assert!(SigningCertSource::parse("bogus:value", output).is_err());
    }

    #[test]
    fn fingerprint_parsing_is_strict() {
        assert_eq!(
            parse_fingerprint(&"cd".repeat(32)).expect("fingerprint"),
            [0xcd; 32]
        );
        assert!(parse_fingerprint(&"cd".repeat(31)).is_err());
        assert!(parse_fingerprint(&"cd".repeat(33)).is_err());
        assert!(parse_fingerprint(&"zz".repeat(32)).is_err());
        assert!(parse_fingerprint("").is_err());
    }

    #[test]
    fn pem_hash_is_the_sha256_of_the_der_bytes() {
        let directory = std::env::temp_dir().join("nexora-shield-signing-cert-test");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("test dir");
        // A tiny DER SEQUENCE as the "certificate": the hash is over
        // these exact bytes, no ASN.1 reading involved.
        let der = vec![0x30, 0x03, 0x02, 0x01, 0x01];
        let encoded = base64_encode(&der);
        let path = directory.join("cert.pem");
        std::fs::write(
            &path,
            format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n"),
        )
        .expect("write pem");
        assert_eq!(
            pem_certificate_sha256(&path).expect("pem hash"),
            sha256(&der)
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn pem_rejects_missing_armor_and_bad_base64() {
        let directory = std::env::temp_dir().join("nexora-shield-signing-cert-test-2");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("test dir");
        let no_armor = directory.join("plain.txt");
        std::fs::write(&no_armor, "not a pem").expect("write");
        assert!(pem_certificate_sha256(&no_armor).is_err());
        let bad_body = directory.join("bad.pem");
        std::fs::write(
            &bad_body,
            "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        )
        .expect("write");
        assert!(pem_certificate_sha256(&bad_body).is_err());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn base64_round_trip_matches_known_vectors() {
        assert_eq!(base64_decode(b"TWFu").expect("decode"), b"Man");
        assert_eq!(base64_decode(b"TWE=").expect("decode"), b"Ma");
        assert_eq!(base64_decode(b"TQ==").expect("decode"), b"M");
        assert!(base64_decode(b"TWF").is_err());
        assert!(base64_decode(b"T*Fu").is_err());
    }

    #[test]
    fn generated_keystore_refuses_to_overwrite_and_requires_a_password() {
        let directory = std::env::temp_dir().join("nexora-shield-signing-cert-test-3");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("test dir");
        let existing = directory.join("ks.jks");
        std::fs::write(&existing, b"existing keystore").expect("write");
        // No keytool involved: the overwrite refusal happens first.
        assert!(generate_keystore_certificate_sha256(
            Path::new("/nonexistent/keytool"),
            &existing,
            "NEXORA_SHIELD_SIGNING_CERT_TEST_PASS_UNSET"
        )
        .is_err());
        // Unset password variable: refused before any tool runs.
        assert!(generate_keystore_certificate_sha256(
            Path::new("/nonexistent/keytool"),
            &directory.join("new.jks"),
            "NEXORA_SHIELD_SIGNING_CERT_TEST_PASS_UNSET"
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn evidence_line_names_source_and_warnings() {
        let binding = ResolvedSigningCert {
            certificate_sha256: [0x11; 32],
            source_label: "input-apk-signature",
            warnings: vec![INPUT_SIGNATURE_WARNING.to_owned()],
            generated_keystore: None,
        };
        let line = binding.evidence_line();
        assert!(line.contains("source=input-apk-signature"));
        assert!(line.contains(&hex_lower(&[0x11; 32])));
        assert!(line.contains(INPUT_SIGNATURE_WARNING));
        assert!(line.contains("linaje v3"));
    }

    /// Test-only base64 encoder (the production code only decodes).
    fn base64_encode(data: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = (u32::from(chunk[0]) << 16)
                | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
                | u32::from(*chunk.get(2).unwrap_or(&0));
            out.push(char::from(ALPHABET[((n >> 18) & 63) as usize]));
            out.push(char::from(ALPHABET[((n >> 12) & 63) as usize]));
            if chunk.len() > 1 {
                out.push(char::from(ALPHABET[((n >> 6) & 63) as usize]));
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(char::from(ALPHABET[(n & 63) as usize]));
            } else {
                out.push('=');
            }
        }
        out
    }
}
