//! Persistence: one atomic JSON snapshot under
//! `<work_root>/state/state.json` (0600, write-temp +
//! fsync + rename + fsync-dir), restored at startup.
//!
//! What persists: job records (status/history/failure —
//! ready artifacts stay downloadable across a restart
//! until their TTL), the package→owner registry, the
//! alert store, and the key registry (app masters only
//! wrapped under the operator KEK, device pins).
//!
//! What never persists, by design:
//!
//! - pending job payloads — the selection, and above all
//!   client keystore bytes/passwords, which are
//!   memory-only custody. A job queued or running across
//!   a restart is marked `failed` with code
//!   `server_restarted` and its directory (input APK
//!   included) is deleted and verified at startup, rather
//!   than resuming under a custody promise that broke.
//! - auth tokens (hashes live in memory; values live in
//!   the operator's environment), the KEK, integrity
//!   tokens, plaintext keys of any kind.
//!
//! A corrupt or foreign-version snapshot fails startup
//! with the exact reason. Silently starting empty would
//! lose the registry and re-bind packages to whoever
//! asked first — that is never the fallback. The operator
//! restores from backup or deletes the file knowingly.
//!
//! This is a single-process snapshot store, not a
//! database: one server process per work root. That
//! matches the one-worker queue; multi-process operation
//! would need a real database and is not faked here.

use crate::error::{Result, ServerError};
use crate::keys::KeyRegistryState;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;

/// Snapshot format version.
pub const STATE_SCHEMA_VERSION: u32 = 1;

/// One persisted job record (status metadata only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedJob {
    /// Job id (128 random bits, hex).
    pub job_id: String,
    /// Lifecycle state string at snapshot time.
    pub state: String,
    /// Preset the selection started from.
    pub preset: String,
    /// Validation mode chosen.
    pub validation_mode: String,
    /// Signing option string.
    pub signing_option: String,
    /// Plain-words signing note.
    pub signing_note: String,
    /// Signed or not; `null` until ready.
    pub signed: Option<bool>,
    /// Input APK size.
    pub apk_bytes: usize,
    /// Received at (unix seconds).
    pub created_at_unix: u64,
    /// Last transition (unix seconds).
    pub updated_at_unix: u64,
    /// `(state, at_unix)` transitions in order.
    pub history: Vec<(String, u64)>,
    /// Failure code, when failed.
    pub failure_code: Option<String>,
    /// Exact failure message, when failed.
    pub failure_message: Option<String>,
    /// Validation errors `(code, module, message)`.
    pub failure_validation_errors: Vec<(String, Option<String>, String)>,
    /// Result downloadable at snapshot time.
    pub result_available: bool,
    /// Result already expired/deleted.
    pub result_expired: bool,
}

/// One persisted package binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedBinding {
    /// Package name.
    pub package_name: String,
    /// Owner email.
    pub owner_email: String,
    /// Validation mode string.
    pub validation_mode: String,
    /// A1 selected.
    pub a1_selected: bool,
    /// A2 selected.
    pub a2_selected: bool,
    /// Email verification status string.
    pub email_verification_status: String,
    /// Email verification reason.
    pub email_verification_reason: String,
    /// Source job, when from a protect run.
    pub source_job_id: Option<String>,
    /// First bound (unix seconds).
    pub created_at_unix: u64,
    /// Last updated (unix seconds).
    pub updated_at_unix: u64,
}

/// One persisted alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedAlert {
    /// Alert id.
    pub alert_id: u64,
    /// Package.
    pub package_name: String,
    /// Owner email resolved at ingest.
    pub owner_email: String,
    /// Received at (unix seconds).
    pub received_at_unix: u64,
    /// Threat kind.
    pub kind: String,
    /// Occurred at (unix ms).
    pub occurred_at_unix_ms: u64,
    /// App version code.
    pub app_version_code: u64,
    /// Anonymous fingerprint or null.
    pub device_fingerprint: Option<String>,
    /// Coalesced occurrences.
    pub occurrences: u32,
}

/// The whole snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedState {
    /// Format version; foreign versions refuse startup.
    pub schema_version: u32,
    /// Job records.
    pub jobs: Vec<PersistedJob>,
    /// Package bindings.
    pub bindings: Vec<PersistedBinding>,
    /// Stored alerts.
    pub alerts: Vec<PersistedAlert>,
    /// Next alert id counter.
    pub next_alert_id: u64,
    /// Key registry (wrapped masters + device pins).
    pub keys: KeyRegistryState,
}

/// Atomic snapshot store rooted at `<work_root>/state`.
#[derive(Debug, Clone)]
pub struct StateStore {
    dir: PathBuf,
}

impl StateStore {
    /// Store under `work_root/state`, created 0700.
    ///
    /// # Errors
    /// Exact filesystem reason.
    pub fn new(work_root: &std::path::Path) -> Result<Self> {
        let dir = work_root.join("state");
        fs::create_dir_all(&dir).map_err(|error| {
            ServerError::invalid_config(format!(
                "state directory '{}' could not be created: {error}",
                dir.display()
            ))
        })?;
        set_private(&dir, 0o700)?;
        Ok(Self { dir })
    }

    fn path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    /// Load the snapshot, when one exists.
    ///
    /// # Errors
    /// Exact reason for a corrupt/foreign snapshot —
    /// startup must fail rather than start empty.
    pub fn load(&self) -> Result<Option<PersistedState>> {
        let path = self.path();
        if !path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&path).map_err(|error| {
            ServerError::invalid_config(format!(
                "persisted state '{}' could not be read: {error}",
                path.display()
            ))
        })?;
        let state: PersistedState = serde_json::from_str(&text).map_err(|error| {
            ServerError::invalid_config(format!(
                "persisted state '{}' is corrupt ({error}); refusing to start empty and lose the registry — restore it from backup or delete it knowingly",
                path.display()
            ))
        })?;
        if state.schema_version != STATE_SCHEMA_VERSION {
            return Err(ServerError::invalid_config(format!(
                "persisted state '{}' has schema version {}; this server understands {STATE_SCHEMA_VERSION}",
                path.display(),
                state.schema_version
            )));
        }
        Ok(Some(state))
    }

    /// Save atomically: temp file 0600 in the same
    /// directory, fsync, rename over the old snapshot,
    /// fsync the directory. A crash leaves either the old
    /// or the new snapshot, never a torn one.
    ///
    /// # Errors
    /// Exact filesystem reason.
    pub fn save(&self, state: &PersistedState) -> Result<()> {
        let text = serde_json::to_string(state).map_err(|error| {
            ServerError::internal(format!("state snapshot could not be serialized: {error}"))
        })?;
        let tmp = self.dir.join("state.json.tmp");
        {
            let mut file = fs::File::create(&tmp).map_err(|error| {
                ServerError::internal(format!("state snapshot could not be written: {error}"))
            })?;
            set_private(&tmp, 0o600)?;
            file.write_all(text.as_bytes()).map_err(|error| {
                ServerError::internal(format!("state snapshot could not be written: {error}"))
            })?;
            file.sync_all().map_err(|error| {
                ServerError::internal(format!("state snapshot could not be synced: {error}"))
            })?;
        }
        fs::rename(&tmp, self.path()).map_err(|error| {
            ServerError::internal(format!("state snapshot could not be installed: {error}"))
        })?;
        if let Ok(dir) = fs::File::open(&self.dir) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

#[cfg(unix)]
fn set_private(path: &std::path::Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|error| {
        ServerError::internal(format!(
            "permissions on '{}' could not be restricted: {error}",
            path.display()
        ))
    })
}

#[cfg(not(unix))]
fn set_private(_path: &std::path::Path, _mode: u32) -> Result<()> {
    Ok(())
}
