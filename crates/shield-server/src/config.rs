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
    /// Rate limit: all routes, per peer IP, per minute.
    /// Applied before auth so credential guessing is
    /// throttled too. Behind a reverse proxy the peer is
    /// the proxy; the proxy must apply its own per-client
    /// limit (deploy bundle does) and this stays a blunt
    /// ceiling.
    pub max_requests_per_minute_per_ip: u32,
    /// Rate limit: job submissions, per peer IP, per
    /// minute. Protecting is the heavy operation.
    pub max_job_submits_per_minute_per_ip: u32,
    /// Rate limit: attestation + threat-report + key
    /// delivery (device routes), per peer IP, per minute.
    pub max_device_requests_per_minute_per_ip: u32,
    /// Rate limit: key deliveries per package+device, per
    /// hour (inside the key service, identity-keyed, so it
    /// holds behind a proxy too).
    pub max_key_deliveries_per_hour_per_device: u32,
    /// How long a delivered per-device key stays valid
    /// before the client must re-fetch, in seconds.
    pub key_delivery_ttl_seconds: u64,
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
            max_requests_per_minute_per_ip: 600,
            max_job_submits_per_minute_per_ip: 10,
            max_device_requests_per_minute_per_ip: 120,
            max_key_deliveries_per_hour_per_device: 20,
            key_delivery_ttl_seconds: 7 * 24 * 60 * 60,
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
    /// Persist queue records, the package registry, alerts
    /// and the key registry to `<work_root>/state/` (atomic
    /// snapshot, 0600) and restore them at startup. Default
    /// true. Pending job payloads are never persisted:
    /// client keystore material stays memory-only, so a job
    /// that was queued/running across a restart fails
    /// exactly as `server_restarted` instead of resuming
    /// under a broken custody promise.
    pub persistence: bool,
    /// Environment variable holding the operator bearer
    /// token(s) (comma-separated for rotation). Only the
    /// variable *name* lives here; the value is read once
    /// at startup and only its hash is kept.
    pub operator_token_env: Option<String>,
    /// Environment variable holding the device bearer
    /// token(s), likewise.
    pub device_token_env: Option<String>,
    /// Refuse unauthenticated requests even on loopback.
    /// Implied whenever any token is configured; exposing
    /// beyond loopback requires tokens regardless.
    pub require_auth: bool,
    /// Environment variable holding the base64 32-byte
    /// key-encryption key for server-delivered app keys.
    /// `None` leaves key delivery `not_configured` exactly.
    pub key_master_env: Option<String>,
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
            persistence: true,
            operator_token_env: None,
            device_token_env: None,
            require_auth: false,
            key_master_env: None,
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
    #[allow(clippy::too_many_lines)]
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
        for (name, value) in [
            (
                "max_requests_per_minute_per_ip",
                u64::from(limits.max_requests_per_minute_per_ip),
            ),
            (
                "max_job_submits_per_minute_per_ip",
                u64::from(limits.max_job_submits_per_minute_per_ip),
            ),
            (
                "max_device_requests_per_minute_per_ip",
                u64::from(limits.max_device_requests_per_minute_per_ip),
            ),
            (
                "max_key_deliveries_per_hour_per_device",
                u64::from(limits.max_key_deliveries_per_hour_per_device),
            ),
            ("key_delivery_ttl_seconds", limits.key_delivery_ttl_seconds),
            ("result_ttl_seconds", limits.result_ttl_seconds),
        ] {
            if value == 0 {
                return Err(ServerError::invalid_config(format!(
                    "limit {name} must be greater than zero"
                )));
            }
        }
        for (name, env) in [
            ("operator_token_env", &self.operator_token_env),
            ("device_token_env", &self.device_token_env),
            ("key_master_env", &self.key_master_env),
        ] {
            if env.as_deref().is_some_and(str::is_empty) {
                return Err(ServerError::invalid_config(format!(
                    "{name} must name an environment variable, not be empty"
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
