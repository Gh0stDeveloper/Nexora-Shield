//! Server configuration and hard limits (Fase 3 Grupo 1).
//!
//! Limits are configuration, not product decisions: exceeding
//! one rejects the job at submit time with the exact limit and
//! the exact size, before anything is stored or protected. No
//! price, plan or quota value lives here — authorization is a
//! hook ([`crate::Authorizer`]) whose default allows, because
//! pricing is not decided.

use crate::error::{Result, ServerError};
use std::path::PathBuf;

/// Hard size/queue limits. Every field is enforced exactly;
/// nothing is truncated or silently dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerLimits {
    /// Largest input APK accepted, in bytes.
    pub max_apk_bytes: usize,
    /// Largest selection JSON accepted, in bytes.
    pub max_selection_bytes: usize,
    /// Largest client keystore accepted, in bytes.
    pub max_keystore_bytes: usize,
    /// Largest number of jobs waiting in the queue. Jobs
    /// already running or finished do not count.
    pub max_queued_jobs: usize,
    /// How long a ready job's APK + result stay downloadable,
    /// in seconds from completion. After that the artifacts
    /// are deleted and downloads answer `result_expired`.
    pub result_ttl_seconds: u64,
    /// Largest A2 threat-report batch accepted in one
    /// request (the Fase 1 client queue cap is 128, so one
    /// flush never exceeds this by design).
    pub max_threat_events_per_batch: usize,
    /// Largest number of alerts the in-memory store holds.
    /// A batch that would exceed it is refused exactly
    /// (`alert_store_full`), never silently dropped.
    pub max_alerts_stored: usize,
    /// Largest Play Integrity token accepted, in bytes.
    pub max_integrity_token_bytes: usize,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            // 128 MiB: the submit envelope carries the APK
            // base64-encoded in memory, so the default bounds
            // request memory on a small VPS. Operators with
            // bigger apps raise it explicitly.
            max_apk_bytes: 128 * 1024 * 1024,
            max_selection_bytes: 64 * 1024,
            max_keystore_bytes: 1024 * 1024,
            max_queued_jobs: 32,
            result_ttl_seconds: 24 * 60 * 60,
            max_threat_events_per_batch: 128,
            max_alerts_stored: 100_000,
            max_integrity_token_bytes: 16 * 1024,
        }
    }
}

/// Signing option B: the protector's own certificate. The
/// keystore file and the password environment variables are
/// operator configuration, never client input; only the
/// variable *names* live here, never a password value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectorSigningConfig {
    /// Path of the protector keystore on the server.
    pub keystore: PathBuf,
    /// Key alias inside it.
    pub alias: String,
    /// Environment variable holding the keystore password.
    pub keystore_password_env: String,
    /// Environment variable holding the key password, when it
    /// differs from the keystore password.
    pub key_password_env: Option<String>,
    /// Minimum SDK passed to apksigner (production floor 24).
    pub min_sdk: u32,
}

/// Everything the server core needs, explicit. There is no
/// hidden default work directory: job files (input APK during
/// the job, protected APK + result until download/expiry)
/// live under `work_root`, chosen by the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Root for per-job directories (`<work_root>/jobs/<id>`).
    /// Must be absolute and must not be under `/tmp`: job
    /// output is never written to a world-writable cleaner-
    /// managed directory.
    pub work_root: PathBuf,
    /// RAM-backed directory (tmpfs/ramfs) where a client
    /// keystore is exposed to `apksigner`/`keytool` during
    /// signing, and nowhere else. Verified to really be
    /// tmpfs/ramfs before use; there is no disk fallback.
    pub tmpfs_root: PathBuf,
    /// Hard limits.
    pub limits: ServerLimits,
    /// Signing option B configuration, when the operator
    /// offers it. `None` rejects option B jobs with the exact
    /// reason instead of faking a protector certificate.
    pub protector_signing: Option<ProtectorSigningConfig>,
    /// Explicit zipalign path; `None` discovers from the SDK
    /// environment, exactly like the CLI.
    pub zipalign: Option<PathBuf>,
    /// Explicit apksigner path; `None` discovers likewise.
    pub apksigner: Option<PathBuf>,
    /// Google Cloud project number for A1 Play Integrity,
    /// configured by the operator. `None` (the default)
    /// means A1 is not applied and answers `not_configured`
    /// with the exact reason; the number belongs to the
    /// protector user and is never invented. The number
    /// itself is never logged or returned by the API (only
    /// whether one is configured).
    pub cloud_project_number: Option<u64>,
}

impl ServerConfig {
    /// Configuration with the documented defaults around an
    /// explicit work root.
    #[must_use]
    pub fn new(work_root: PathBuf) -> Self {
        Self {
            work_root,
            tmpfs_root: PathBuf::from("/dev/shm"),
            limits: ServerLimits::default(),
            protector_signing: None,
            zipalign: None,
            apksigner: None,
            cloud_project_number: None,
        }
    }

    /// Largest HTTP request body the transport accepts: the
    /// base64 APK + base64 keystore + selection + envelope
    /// overhead, derived from the limits so the transport and
    /// the queue can never disagree.
    #[must_use]
    pub fn max_request_body_bytes(&self) -> usize {
        let base64 = |bytes: usize| bytes.saturating_mul(4).div_ceil(3) + 4;
        base64(self.limits.max_apk_bytes)
            .saturating_add(base64(self.limits.max_keystore_bytes))
            .saturating_add(self.limits.max_selection_bytes)
            .saturating_add(64 * 1024)
    }

    /// Validate the configuration shape before serving.
    ///
    /// # Errors
    ///
    /// Exact reason for a relative or `/tmp` work root, a zero
    /// limit, or a protector-signing configuration that is
    /// incomplete. Whether the protector keystore file and
    /// password variables exist is checked per job, so a
    /// server without option B still serves A and C.
    pub fn validate(&self) -> Result<()> {
        if !self.work_root.is_absolute() {
            return Err(ServerError::invalid_config(format!(
                "work root '{}' must be an absolute path",
                self.work_root.display()
            )));
        }
        if self.work_root.starts_with("/tmp") {
            return Err(ServerError::invalid_config(format!(
                "work root '{}' must not be under /tmp: job output is never written there",
                self.work_root.display()
            )));
        }
        if !self.tmpfs_root.is_absolute() {
            return Err(ServerError::invalid_config(format!(
                "tmpfs root '{}' must be an absolute path",
                self.tmpfs_root.display()
            )));
        }
        let limits = &self.limits;
        for (name, value) in [
            ("max_apk_bytes", limits.max_apk_bytes),
            ("max_selection_bytes", limits.max_selection_bytes),
            ("max_keystore_bytes", limits.max_keystore_bytes),
            ("max_queued_jobs", limits.max_queued_jobs),
            (
                "max_threat_events_per_batch",
                limits.max_threat_events_per_batch,
            ),
            ("max_alerts_stored", limits.max_alerts_stored),
            (
                "max_integrity_token_bytes",
                limits.max_integrity_token_bytes,
            ),
        ] {
            if value == 0 {
                return Err(ServerError::invalid_config(format!(
                    "limit {name} must be greater than zero"
                )));
            }
        }
        if self.cloud_project_number == Some(0) {
            return Err(ServerError::invalid_config(
                "cloud project number 0 means none configured; leave it unset instead of configuring 0"
                    .into(),
            ));
        }
        if let Some(signing) = &self.protector_signing {
            if signing.alias.is_empty() {
                return Err(ServerError::invalid_config(
                    "protector signing alias must not be empty".into(),
                ));
            }
            if signing.keystore_password_env.is_empty() {
                return Err(ServerError::invalid_config(
                    "protector signing keystore password env name must not be empty".into(),
                ));
            }
            if signing.min_sdk < 24 {
                return Err(ServerError::invalid_config(format!(
                    "protector signing min_sdk {} is below the production floor 24",
                    signing.min_sdk
                )));
            }
        }
        Ok(())
    }
}
