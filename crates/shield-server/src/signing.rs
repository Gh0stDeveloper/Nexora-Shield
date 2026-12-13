//! Signing options A/B/C and client-keystore custody.
//!
//! - **A `client_keystore`** (standard): the client sends its
//!   own keystore bytes + alias + passwords with the job.
//!   They live only in this process's memory (zeroized on
//!   drop), are never written to persistent disk, a database
//!   or a log, and are deleted with the job. The existing
//!   pipeline signs with the external `apksigner`/`keytool`,
//!   which only accept a keystore *file path* and password
//!   *environment variables*, so during the protect run the
//!   bytes are exposed through a RAM-backed tmpfs file
//!   (mode 0600 in a 0700 directory, verified to really be
//!   tmpfs/ramfs — there is no disk fallback) and the
//!   passwords through per-job environment variables. Both
//!   are removed and the removal verified as soon as the run
//!   ends, success or failure. Honest limit: tmpfs pages can
//!   be swapped by a host that swaps; a deployment that
//!   promises memory-only custody must disable swap. A pure
//!   in-process signer does not exist in the tree (no
//!   PKCS#12/JKS parser or RSA/ECDSA APK signer in
//!   `Cargo.lock`), and none is faked here.
//! - **B `protector_certificate`**: sign with the protector's
//!   own certificate, operator-configured. If the operator
//!   configured none, the job fails with that exact reason.
//!   Updates then depend on the protector re-signing with the
//!   same certificate; the status document says so.
//! - **C `unsigned`**: deliver the protected APK unsigned
//!   (the existing `--unsigned` lane) for the client or Play
//!   to sign afterwards. Content binding follows the input
//!   APK signature by default (with the existing warning in
//!   the evidence), or a Play certificate fingerprint the
//!   client supplies.

use crate::config::ServerConfig;
use crate::error::{Result, ServerError};
use core::fmt;
use nexora_shield_core::{PlayCert, SigningCertSource};
use nexora_shield_package::SigningConfig;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroize as _;

/// A client's keystore material, held only in memory.
/// Zeroized on drop; `Debug` never prints a byte or a
/// password.
pub struct ClientKeystore {
    keystore_bytes: Vec<u8>,
    alias: String,
    keystore_password: String,
    key_password: Option<String>,
}

impl ClientKeystore {
    /// Wrap client-supplied keystore material. Size and shape
    /// limits are enforced by the queue at submit time.
    #[must_use]
    pub fn new(
        keystore_bytes: Vec<u8>,
        alias: String,
        keystore_password: String,
        key_password: Option<String>,
    ) -> Self {
        Self {
            keystore_bytes,
            alias,
            keystore_password,
            key_password,
        }
    }

    /// Keystore size in bytes (for the submit limit).
    #[must_use]
    pub fn keystore_len(&self) -> usize {
        self.keystore_bytes.len()
    }

    /// Alias the client asked to sign with.
    #[must_use]
    pub fn alias(&self) -> &str {
        &self.alias
    }
}

impl fmt::Debug for ClientKeystore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientKeystore")
            .field("keystore_bytes", &"<redacted>")
            .field("alias", &self.alias)
            .field("keystore_password", &"<redacted>")
            .field("key_password", &"<redacted>")
            .finish()
    }
}

impl Drop for ClientKeystore {
    fn drop(&mut self) {
        self.keystore_bytes.zeroize();
        self.keystore_password.zeroize();
        if let Some(password) = &mut self.key_password {
            password.zeroize();
        }
    }
}

/// The signing option a job asked for (A/B/C above).
#[derive(Debug)]
pub enum SigningOption {
    /// A: the client's original keystore, memory-only.
    ClientKeystore(Box<ClientKeystore>),
    /// B: the protector's certificate (operator-configured).
    ProtectorCertificate,
    /// C: unsigned delivery; optional Play certificate
    /// fingerprint to bind content to instead of the input
    /// signature.
    Unsigned {
        /// SHA-256 of the Play signing certificate, when the
        /// client supplies it.
        play_certificate_sha256: Option<[u8; 32]>,
    },
}

impl SigningOption {
    /// Stable contract string.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ClientKeystore(_) => "client_keystore",
            Self::ProtectorCertificate => "protector_certificate",
            Self::Unsigned { .. } => "unsigned",
        }
    }

    /// Plain-words consequence note for the status document,
    /// known before the job runs.
    #[must_use]
    pub const fn note_es(&self) -> &'static str {
        match self {
            Self::ClientKeystore(_) => {
                "Firmado con tu keystore original: puedes actualizar la app como siempre. \
                 El keystore solo vive en memoria durante el trabajo y se borra al terminar."
            }
            Self::ProtectorCertificate => {
                "Firmado con el certificado del protector: las actualizaciones deben \
                 firmarse con ese mismo certificado, así que dependen del protector."
            }
            Self::Unsigned { .. } => {
                "Entrega sin firmar: debes firmar el APK (tú o Play) antes de distribuirlo."
            }
        }
    }
}

/// What the protector needs to sign (or not) one job,
/// resolved from the option. No secret value lives here:
/// passwords travel by environment-variable name, exactly
/// like the existing pipeline contract.
#[derive(Debug, Clone)]
pub struct SigningPlan {
    /// Signing configuration for the pipeline, when signing.
    pub signing: Option<SigningConfig>,
    /// Certificate the content binds to, when not the
    /// default input signature.
    pub signing_cert: Option<SigningCertSource>,
    /// Explicit unsigned consent (option C only).
    pub allow_unsigned: bool,
    /// Whether the delivered APK will be signed.
    pub signed: bool,
}

/// Custody guard for everything option A materialized
/// (tmpfs file + password environment variables). `dispose`
/// removes it and verifies the removal; dropping without
/// disposing still removes it best-effort, but only
/// `dispose` proves it, and the queue requires that proof
/// before a job may become ready.
#[derive(Debug)]
pub struct SigningMaterial {
    tmpfs_dir: Option<PathBuf>,
    env_names: Vec<String>,
    disposed: bool,
}

impl SigningMaterial {
    fn none() -> Self {
        Self {
            tmpfs_dir: None,
            env_names: Vec::new(),
            disposed: true,
        }
    }

    /// Remove the tmpfs keystore and the password variables
    /// and verify both are gone.
    ///
    /// # Errors
    ///
    /// Exact `cleanup_failed` reason when anything remains:
    /// a job whose keystore could not be proven deleted must
    /// not be delivered as if custody held.
    pub fn dispose(mut self) -> Result<()> {
        let result = self.dispose_inner();
        self.disposed = true;
        result
    }

    fn dispose_inner(&mut self) -> Result<()> {
        let mut problems = Vec::new();
        for name in &self.env_names {
            std::env::remove_var(name);
            if std::env::var_os(name).is_some() {
                problems.push(format!("password variable {name} is still set"));
            }
        }
        self.env_names.clear();
        if let Some(dir) = self.tmpfs_dir.take() {
            let file = dir.join("keystore.bin");
            if file.exists() {
                // Overwrite before unlinking: tmpfs pages are
                // freed on unlink, but the overwrite keeps the
                // promise even if the mount is not what it
                // claimed.
                if let Ok(metadata) = fs::metadata(&file) {
                    let len = usize::try_from(metadata.len()).unwrap_or(0);
                    if let Ok(mut handle) = fs::OpenOptions::new().write(true).open(&file) {
                        let _ = handle.write_all(&vec![0_u8; len]);
                        let _ = handle.sync_all();
                    }
                }
                if let Err(error) = fs::remove_file(&file) {
                    problems.push(format!("tmpfs keystore file could not be removed: {error}"));
                }
            }
            if let Err(error) = fs::remove_dir(&dir) {
                if dir.exists() {
                    problems.push(format!(
                        "tmpfs keystore directory could not be removed: {error}"
                    ));
                }
            }
            if dir.exists() {
                problems.push("tmpfs keystore directory still exists".into());
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(ServerError::new(
                "cleanup_failed",
                500,
                format!(
                    "client keystore custody cleanup could not be verified: {}",
                    problems.join("; ")
                ),
            ))
        }
    }
}

impl Drop for SigningMaterial {
    fn drop(&mut self) {
        if !self.disposed {
            let _ = self.dispose_inner();
        }
    }
}

/// Resolve a job's signing option into the pipeline plan,
/// materializing option A custody when needed. Called by
/// the worker right before protecting, so keystore material
/// exists outside process memory for the shortest possible
/// window; the returned guard must be disposed (and the
/// disposal verified) right after the run.
///
/// # Errors
///
/// Exact reason when option B is not configured, its
/// keystore/password variables are missing, or no verified
/// tmpfs is available for option A (never a disk fallback).
pub fn resolve_signing(
    option: &SigningOption,
    config: &ServerConfig,
    job_id: &str,
) -> Result<(SigningPlan, SigningMaterial)> {
    match option {
        SigningOption::ClientKeystore(material) => {
            resolve_client_keystore(material, config, job_id)
        }
        SigningOption::ProtectorCertificate => resolve_protector_certificate(config),
        SigningOption::Unsigned {
            play_certificate_sha256,
        } => Ok((
            SigningPlan {
                signing: None,
                signing_cert: play_certificate_sha256
                    .map(|fingerprint| SigningCertSource::Play(PlayCert::Fingerprint(fingerprint))),
                allow_unsigned: true,
                signed: false,
            },
            SigningMaterial::none(),
        )),
    }
}

fn resolve_client_keystore(
    material: &ClientKeystore,
    config: &ServerConfig,
    job_id: &str,
) -> Result<(SigningPlan, SigningMaterial)> {
    verify_tmpfs(&config.tmpfs_root)?;
    let dir = config
        .tmpfs_root
        .join(format!("nexora-shield-job-{job_id}"));
    create_private_dir(&dir)?;
    let mut guard = SigningMaterial {
        tmpfs_dir: Some(dir.clone()),
        env_names: Vec::new(),
        disposed: false,
    };
    let file = dir.join("keystore.bin");
    write_private_file(&file, &material.keystore_bytes).inspect_err(|_error| {
        let _ = guard.dispose_inner();
    })?;
    let ks_env = format!("NEXORA_SHIELD_JOB_{}_KS_PASS", job_id.to_uppercase());
    let key_env = format!("NEXORA_SHIELD_JOB_{}_KEY_PASS", job_id.to_uppercase());
    for (name, value) in [
        (&ks_env, material.keystore_password.as_str()),
        (
            &key_env,
            material
                .key_password
                .as_deref()
                .unwrap_or(material.keystore_password.as_str()),
        ),
    ] {
        if std::env::var_os(name).is_some() {
            let _ = guard.dispose_inner();
            return Err(ServerError::internal(format!(
                "password variable {name} already exists; refusing to overwrite it"
            )));
        }
        std::env::set_var(name, value);
        guard.env_names.push(name.clone());
    }
    Ok((
        SigningPlan {
            signing: Some(SigningConfig {
                keystore: file,
                key_alias: material.alias.clone(),
                keystore_password_env: ks_env,
                key_password_env: Some(key_env),
                min_sdk: 24,
                v1: false,
                v2: true,
                v3: true,
            }),
            signing_cert: Some(SigningCertSource::UserKeystore),
            allow_unsigned: false,
            signed: true,
        },
        guard,
    ))
}

fn resolve_protector_certificate(config: &ServerConfig) -> Result<(SigningPlan, SigningMaterial)> {
    let Some(protector) = &config.protector_signing else {
        return Err(ServerError::new(
            "signing_not_configured",
            422,
            "signing option protector_certificate (B) is not configured on this server: \
             no protector certificate exists to sign with"
                .into(),
        ));
    };
    if !protector.keystore.is_file() {
        return Err(ServerError::new(
            "signing_not_configured",
            500,
            "protector certificate keystore configured on this server does not exist".into(),
        ));
    }
    if std::env::var_os(&protector.keystore_password_env).is_none() {
        return Err(ServerError::new(
            "signing_not_configured",
            500,
            format!(
                "protector certificate password variable {} is not set on this server",
                protector.keystore_password_env
            ),
        ));
    }
    if let Some(name) = &protector.key_password_env {
        if std::env::var_os(name).is_none() {
            return Err(ServerError::new(
                "signing_not_configured",
                500,
                format!(
                    "protector certificate key password variable {name} is not set on this server"
                ),
            ));
        }
    }
    Ok((
        SigningPlan {
            signing: Some(SigningConfig {
                keystore: protector.keystore.clone(),
                key_alias: protector.alias.clone(),
                keystore_password_env: protector.keystore_password_env.clone(),
                key_password_env: protector.key_password_env.clone(),
                min_sdk: protector.min_sdk,
                v1: false,
                v2: true,
                v3: true,
            }),
            // Bind content to the certificate that signs:
            // the protector's, exported from its keystore by
            // the existing pipeline path.
            signing_cert: Some(SigningCertSource::UserKeystore),
            allow_unsigned: false,
            signed: true,
        },
        SigningMaterial::none(),
    ))
}

/// Prove `root` is really RAM-backed (tmpfs/ramfs) by
/// reading `/proc/mounts`: the longest mount point that
/// contains the canonical root decides. Anything else —
/// including an unreadable mount table — refuses option A
/// with the exact reason instead of falling back to disk.
fn verify_tmpfs(root: &Path) -> Result<()> {
    let canonical = fs::canonicalize(root).map_err(|error| {
        ServerError::new(
            "tmpfs_unavailable",
            500,
            format!(
                "tmpfs root '{}' is not available for client keystore custody: {error}",
                root.display()
            ),
        )
    })?;
    let mounts = fs::read_to_string("/proc/mounts").map_err(|error| {
        ServerError::new(
            "tmpfs_unavailable",
            500,
            format!(
                "cannot verify that '{}' is RAM-backed (/proc/mounts unreadable: {error}); \
                 refusing to place a client keystore on unverified storage",
                root.display()
            ),
        )
    })?;
    let mut best: Option<(usize, String)> = None;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let _device = fields.next();
        let Some(mount_point) = fields.next() else {
            continue;
        };
        let Some(fstype) = fields.next() else {
            continue;
        };
        let mount_owned = unescape_mount(mount_point);
        let mount_path = Path::new(&mount_owned);
        if canonical.starts_with(mount_path) {
            let depth = mount_path.components().count();
            if best.as_ref().is_none_or(|(known, _)| depth >= *known) {
                best = Some((depth, fstype.to_owned()));
            }
        }
    }
    match best {
        Some((_, fstype)) if fstype == "tmpfs" || fstype == "ramfs" => Ok(()),
        Some((_, fstype)) => Err(ServerError::new(
            "tmpfs_unavailable",
            500,
            format!(
                "tmpfs root '{}' is on a '{fstype}' filesystem, not RAM-backed tmpfs/ramfs; \
                 refusing to write a client keystore to disk",
                root.display()
            ),
        )),
        None => Err(ServerError::new(
            "tmpfs_unavailable",
            500,
            format!(
                "cannot verify that '{}' is RAM-backed (no mount contains it); \
                 refusing to place a client keystore on unverified storage",
                root.display()
            ),
        )),
    }
}

/// `/proc/mounts` octal-escapes spaces and friends in mount
/// points (`\040`); undo exactly those escapes.
fn unescape_mount(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 3 < bytes.len() {
            let octal = &value[index + 1..index + 4];
            if let Ok(code) = u8::from_str_radix(octal, 8) {
                out.push(char::from(code));
                index += 4;
                continue;
            }
        }
        out.push(char::from(bytes[index]));
        index += 1;
    }
    out
}

fn create_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir(dir).map_err(|error| {
        ServerError::internal(format!(
            "could not create the private tmpfs directory for the client keystore: {error}"
        ))
    })?;
    set_permissions(dir, 0o700)
}

fn write_private_file(file: &Path, bytes: &[u8]) -> Result<()> {
    let mut handle = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(file)
        .map_err(|error| {
            ServerError::internal(format!("could not create the tmpfs keystore file: {error}"))
        })?;
    set_permissions(file, 0o600)?;
    handle.write_all(bytes).map_err(|error| {
        ServerError::internal(format!("could not write the tmpfs keystore file: {error}"))
    })?;
    handle.sync_all().map_err(|error| {
        ServerError::internal(format!("could not flush the tmpfs keystore file: {error}"))
    })
}

#[cfg(unix)]
fn set_permissions(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|error| {
        ServerError::internal(format!(
            "could not restrict permissions on '{}': {error}",
            path.display()
        ))
    })
}

#[cfg(not(unix))]
fn set_permissions(_path: &Path, _mode: u32) -> Result<()> {
    Err(ServerError::new(
        "tmpfs_unavailable",
        500,
        "client keystore custody requires a Unix server with tmpfs".into(),
    ))
}
