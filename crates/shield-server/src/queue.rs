//! The job queue and lifecycle (Fase 3 Grupo 1).
//!
//! Submit enforces size limits, parses the selection (a
//! malformed document is rejected synchronously with the
//! Fase 2 code), asks the authorization hook, and queues the
//! job as `received` with its input APK in a private job
//! directory. The worker then runs, in order: Fase 2
//! selection validation (invalid = failed with every exact
//! error, nothing protected), signing-custody resolution,
//! the protector, result publication, and verified cleanup
//! of the original APK and any keystore material — on
//! success and on failure alike. A job only becomes `ready`
//! after cleanup is proven; a cleanup that cannot be
//! verified fails the job instead of delivering under a
//! custody promise that did not hold.
//!
//! Jobs run one at a time: protecting is heavy, and option A
//! passwords travel through per-job environment variables,
//! which must never race another job's signing. Records,
//! the registry, alerts and the key registry persist to an
//! atomic snapshot (see [`crate::persist`]); pending job
//! payloads never do, so a job interrupted by a restart
//! fails exactly as `server_restarted`. Multi-worker /
//! multi-process operation is not faked.

use crate::auth::Authenticator;
use crate::config::ServerConfig;
use crate::error::{Result, ServerError};
use crate::job::{now_unix, IssueRecord, JobFailure, JobRecord, JobState, JobStatus};
use crate::keys::{AppKeyRecord, KeyDelivery, KeyDeliveryRequest, KeyService};
use crate::online::{
    AttestationAnswer, BindRequest, GoogleVerdictKind, GoogleVerifyRequest, NoEmailProvider,
    OnlineRegistry, OnlineServices, OnlineValidationMode, PackageBinding, PackageBindingRequest,
    ThreatEventRecord, NO_CLOUD_PROJECT_REASON, NO_GOOGLE_VERIFIER_REASON,
};
use crate::persist::{PersistedJob, PersistedState, StateStore, STATE_SCHEMA_VERSION};
use crate::protector::{ProtectJob, Protector};
use crate::signing::{resolve_signing, SigningOption};
use nexora_shield_core::{
    manifest_process_facts, parse_selection_request_json, validate_selection_request,
    ManifestProcessFacts, ModuleId, SelectionRequest,
};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Read as _;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};

/// Bloqueo 3 (multiproceso) preflight: the process facts
/// of the uploaded APK, read from its own
/// `AndroidManifest.xml`. `None` when the APK or manifest
/// cannot be read — the facts stay unknown and the
/// protector fails closed on the unreadable APK later;
/// preflight never guesses a process list.
fn preflight_process_facts(apk_path: &Path) -> Option<ManifestProcessFacts> {
    let directory = nexora_shield_package::read_zip_directory(apk_path).ok()?;
    let entry = directory
        .entries
        .iter()
        .find(|entry| entry.name == "AndroidManifest.xml")?;
    let manifest =
        nexora_shield_package::read_decoded_entry(apk_path, entry, 16 * 1024 * 1024).ok()?;
    manifest_process_facts(&manifest).ok()
}

/// What the authorization hook is asked about. Deliberately
/// carries no price, plan or quota value: pricing is not
/// decided, and the hook is where a future decision plugs
/// in without changing the queue or the API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequest {
    /// Opaque client reference from the transport's auth
    /// layer, when it has one. The core never interprets it.
    pub client_ref: Option<String>,
    /// Input APK size in bytes.
    pub apk_bytes: usize,
    /// Preset the selection starts from.
    pub preset: String,
    /// Validation mode chosen.
    pub validation_mode: String,
    /// Signing option string (`client_keystore`, …).
    pub signing_option: &'static str,
}

/// Why the hook denied a job, exactly as the client sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationDenied {
    /// Exact denial reason.
    pub message: String,
}

/// Authorization/quota hook. Today [`AllowAllAuthorizer`]
/// allows everything; tomorrow an implementation may limit
/// by client, volume or anything else, returning the exact
/// denial reason. The queue and API do not change.
pub trait Authorizer: Send + Sync {
    /// Decide whether this job may be queued.
    ///
    /// # Errors
    ///
    /// [`AuthorizationDenied`] with the exact reason; the job
    /// is rejected and nothing is stored.
    fn authorize(
        &self,
        request: &AuthorizationRequest,
    ) -> core::result::Result<(), AuthorizationDenied>;
}

/// The Grupo 1 authorizer: allows every job. No price, plan
/// or quota is baked in anywhere.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAllAuthorizer;

impl Authorizer for AllowAllAuthorizer {
    fn authorize(
        &self,
        _request: &AuthorizationRequest,
    ) -> core::result::Result<(), AuthorizationDenied> {
        Ok(())
    }
}

/// One job submission, transport-agnostic. The HTTP layer
/// decodes its envelope into this; embedders may call the
/// queue directly.
#[derive(Debug)]
pub struct SubmitRequest {
    /// Input APK bytes.
    pub apk: Vec<u8>,
    /// Selection request JSON (Fase 2 contract, §11).
    pub selection_json: String,
    /// Signing option A/B/C.
    pub signing: SigningOption,
    /// Opaque client reference for the authorization hook.
    pub client_ref: Option<String>,
    /// Package→owner-email binding to register when (and
    /// only when) the job reaches `ready`. `None` protects
    /// without binding; online validation and threat
    /// reports then resolve nothing for the package.
    pub binding: Option<PackageBindingRequest>,
}

#[derive(Debug)]
struct PendingJob {
    selection: SelectionRequest,
    signing: SigningOption,
    binding: Option<PackageBindingRequest>,
}

#[derive(Debug, Default)]
struct Inner {
    jobs: HashMap<String, JobRecord>,
    queue: VecDeque<String>,
    pending: HashMap<String, PendingJob>,
    shutdown: bool,
}

/// The server core: configuration + protector + authorizer +
/// queue. Cheap to share behind an `Arc`; the HTTP transport
/// and the worker thread both hold one.
pub struct JobServer {
    config: ServerConfig,
    protector: Arc<dyn Protector>,
    authorizer: Arc<dyn Authorizer>,
    online: OnlineServices,
    registry: OnlineRegistry,
    authenticator: Authenticator,
    keys: KeyService,
    store: Option<StateStore>,
    persistence_healthy: std::sync::atomic::AtomicBool,
    inner: Mutex<Inner>,
    wake: Condvar,
}

impl core::fmt::Debug for JobServer {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("JobServer")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl JobServer {
    /// Build the server core. The work root is created
    /// (`<work_root>/jobs`) so a misconfigured root fails at
    /// startup, not on the first job.
    ///
    /// # Errors
    ///
    /// Exact configuration or filesystem reason.
    pub fn new(
        config: ServerConfig,
        protector: Arc<dyn Protector>,
        authorizer: Arc<dyn Authorizer>,
    ) -> Result<Self> {
        Self::with_online(config, protector, authorizer, OnlineServices::default())
    }

    /// Build with online-validation services plugged in
    /// (Google verifier / email hook). The default
    /// [`JobServer::new`] leaves both unconfigured: A1
    /// answers `not_configured` exactly and owner emails
    /// record unverified, never faked.
    ///
    /// # Errors
    ///
    /// Exact configuration or filesystem reason.
    pub fn with_online(
        config: ServerConfig,
        protector: Arc<dyn Protector>,
        authorizer: Arc<dyn Authorizer>,
        online: OnlineServices,
    ) -> Result<Self> {
        config.validate()?;
        fs::create_dir_all(config.work_root.join("jobs")).map_err(|error| {
            ServerError::invalid_config(format!(
                "work root '{}' could not be created: {error}",
                config.work_root.display()
            ))
        })?;
        // Auth tokens and the key-encryption key are read
        // once from the operator-named environment
        // variables; a named-but-missing variable is a
        // startup error, never auth silently off.
        let authenticator = Authenticator::from_env(
            config.operator_token_env.as_deref(),
            config.device_token_env.as_deref(),
            config.require_auth,
        )?;
        let kek = load_key_master(config.key_master_env.as_deref())?;
        let keys = KeyService::new(
            kek,
            config.limits.max_key_deliveries_per_hour_per_device,
            config.limits.key_delivery_ttl_seconds,
        );
        let store = if config.persistence {
            Some(StateStore::new(&config.work_root)?)
        } else {
            None
        };
        let server = Self {
            config,
            protector,
            authorizer,
            online,
            registry: OnlineRegistry::default(),
            authenticator,
            keys,
            store,
            persistence_healthy: std::sync::atomic::AtomicBool::new(true),
            inner: Mutex::new(Inner::default()),
            wake: Condvar::new(),
        };
        server.restore_state()?;
        Ok(server)
    }

    /// The configuration this server runs with.
    #[must_use]
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// Hard size/shape limits, checked before anything is
    /// stored: exact limit and exact size on rejection.
    ///
    /// # Errors
    ///
    /// The exact limit rejection.
    fn check_submit_limits(&self, request: &SubmitRequest) -> Result<()> {
        let limits = self.config.limits;
        if request.apk.len() > limits.max_apk_bytes {
            return Err(ServerError::new(
                "apk_too_large",
                413,
                format!(
                    "APK is {} bytes; the limit is {} bytes",
                    request.apk.len(),
                    limits.max_apk_bytes
                ),
            ));
        }
        if request.apk.is_empty() {
            return Err(ServerError::malformed("APK is empty".into()));
        }
        if request.selection_json.len() > limits.max_selection_bytes {
            return Err(ServerError::new(
                "selection_too_large",
                413,
                format!(
                    "selection JSON is {} bytes; the limit is {} bytes",
                    request.selection_json.len(),
                    limits.max_selection_bytes
                ),
            ));
        }
        if let SigningOption::ClientKeystore(material) = &request.signing {
            if material.keystore_len() > limits.max_keystore_bytes {
                return Err(ServerError::new(
                    "keystore_too_large",
                    413,
                    format!(
                        "client keystore is {} bytes; the limit is {} bytes",
                        material.keystore_len(),
                        limits.max_keystore_bytes
                    ),
                ));
            }
            if material.keystore_len() == 0 {
                return Err(ServerError::malformed("client keystore is empty".into()));
            }
            if material.alias().is_empty() || material.alias().len() > 256 {
                return Err(ServerError::malformed(
                    "client keystore alias must be 1-256 characters".into(),
                ));
            }
        }
        Ok(())
    }

    /// Submit one job. Size limits, selection shape and
    /// authorization are decided here, synchronously and
    /// exactly; combination validity is the worker's
    /// `validating` state, so an invalid combination becomes
    /// a failed job carrying every Fase 2 error.
    ///
    /// # Errors
    ///
    /// `apk_too_large` / `selection_too_large` /
    /// `keystore_too_large` with the exact limit and size,
    /// the Fase 2 malformed-selection code, `queue_full`, or
    /// `authorization_denied` with the hook's exact reason.
    /// On any error nothing is stored.
    pub fn submit(&self, request: SubmitRequest) -> Result<String> {
        let limits = self.config.limits;
        self.check_submit_limits(&request)?;
        let selection = parse_selection_request_json(&request.selection_json)
            .map_err(|issue| ServerError::new(issue.code, 400, issue.message))?;
        if let Some(binding) = &request.binding {
            // Exact shape + ownership-collision refusal now,
            // so a protect run is never wasted on a binding
            // that cannot land at `ready`.
            self.registry
                .check_bindable(&binding.package_name, &binding.owner_email)?;
        }
        self.authorizer
            .authorize(&AuthorizationRequest {
                client_ref: request.client_ref.clone(),
                apk_bytes: request.apk.len(),
                preset: selection.base.as_str().to_owned(),
                validation_mode: selection.validation_mode.as_str().to_owned(),
                signing_option: request.signing.as_str(),
            })
            .map_err(|denied| ServerError::new("authorization_denied", 403, denied.message))?;

        let job_id = new_job_id()?;
        let dir = self.config.work_root.join("jobs").join(&job_id);
        let now = now_unix();
        let mut inner = self.lock();
        if inner.queue.len() >= limits.max_queued_jobs {
            return Err(ServerError::new(
                "queue_full",
                429,
                format!(
                    "job queue is full ({} jobs waiting); try again later",
                    inner.queue.len()
                ),
            ));
        }
        // Write the input APK into the private job directory
        // while holding the lock, so the queue count and the
        // stored job can never disagree. The original APK is
        // deleted and the deletion verified when the job
        // finishes, ready or failed.
        let stored = (|| -> Result<()> {
            fs::create_dir(&dir).map_err(|error| {
                ServerError::internal(format!("job directory could not be created: {error}"))
            })?;
            set_private_dir(&dir)?;
            fs::write(dir.join("input.apk"), &request.apk).map_err(|error| {
                ServerError::internal(format!("input APK could not be stored: {error}"))
            })
        })();
        if let Err(error) = stored {
            let _ = fs::remove_dir_all(&dir);
            return Err(error);
        }
        inner.jobs.insert(
            job_id.clone(),
            JobRecord {
                id: job_id.clone(),
                state: JobState::Received,
                preset: selection.base.as_str().to_owned(),
                validation_mode: selection.validation_mode.as_str().to_owned(),
                signing_option: request.signing.as_str(),
                signing_note: request.signing.note_es().to_owned(),
                signed: None,
                apk_bytes: request.apk.len(),
                created_at_unix: now,
                updated_at_unix: now,
                history: vec![crate::job::StateTransition {
                    state: JobState::Received,
                    at_unix: now,
                }],
                failure: None,
                result_available: false,
                result_expired: false,
                dir,
            },
        );
        inner.pending.insert(
            job_id.clone(),
            PendingJob {
                selection,
                signing: request.signing,
                binding: request.binding,
            },
        );
        inner.queue.push_back(job_id.clone());
        drop(inner);
        self.persist_snapshot();
        self.wake.notify_one();
        Ok(job_id)
    }

    /// Current status of one job.
    ///
    /// # Errors
    ///
    /// `unknown_job` when the id does not exist.
    pub fn status(&self, job_id: &str) -> Result<JobStatus> {
        self.purge_expired(now_unix());
        let inner = self.lock();
        inner
            .jobs
            .get(job_id)
            .map(JobRecord::status)
            .ok_or_else(|| unknown_job(job_id))
    }

    /// Download the protected APK of a ready job.
    ///
    /// # Errors
    ///
    /// `unknown_job`, `job_not_ready` (with the current
    /// state), or `result_expired` after the TTL deletion.
    pub fn download_apk(&self, job_id: &str) -> Result<Vec<u8>> {
        let dir = self.ready_dir(job_id)?;
        fs::read(dir.join("output.apk")).map_err(|error| {
            ServerError::internal(format!("protected APK could not be read: {error}"))
        })
    }

    /// Download the Fase 2 protection-result JSON of a ready
    /// job.
    ///
    /// # Errors
    ///
    /// Same as [`JobServer::download_apk`].
    pub fn download_result(&self, job_id: &str) -> Result<String> {
        let dir = self.ready_dir(job_id)?;
        fs::read_to_string(dir.join("result.json")).map_err(|error| {
            ServerError::internal(format!("protection result could not be read: {error}"))
        })
    }

    fn ready_dir(&self, job_id: &str) -> Result<std::path::PathBuf> {
        self.purge_expired(now_unix());
        let inner = self.lock();
        let record = inner.jobs.get(job_id).ok_or_else(|| unknown_job(job_id))?;
        if record.result_expired {
            return Err(ServerError::new(
                "result_expired",
                410,
                format!(
                    "job {job_id} result expired after {} seconds and was deleted",
                    self.config.limits.result_ttl_seconds
                ),
            ));
        }
        if record.state != JobState::Ready || !record.result_available {
            return Err(ServerError::new(
                "job_not_ready",
                409,
                format!(
                    "job {job_id} is {} ({}); the result is not available yet",
                    record.state.as_str(),
                    record.state.name_es()
                ),
            ));
        }
        Ok(record.dir.clone())
    }

    /// The package→email registry + alert store.
    #[must_use]
    pub const fn registry(&self) -> &OnlineRegistry {
        &self.registry
    }

    /// Whether a Google Cloud project number is configured
    /// (the number itself is never exposed).
    #[must_use]
    pub const fn cloud_project_configured(&self) -> bool {
        self.config.cloud_project_number.is_some()
    }

    /// Transport authenticator (hashes only).
    #[must_use]
    pub const fn authenticator(&self) -> &Authenticator {
        &self.authenticator
    }

    /// Server-delivered key service.
    #[must_use]
    pub const fn keys(&self) -> &KeyService {
        &self.keys
    }

    /// `disabled` / `ok` / `error` for the health answer:
    /// a snapshot write failure is surfaced, never silent.
    #[must_use]
    pub fn persistence_status(&self) -> &'static str {
        if self.store.is_none() {
            "disabled"
        } else if self
            .persistence_healthy
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            "ok"
        } else {
            "error"
        }
    }

    /// Write the atomic state snapshot (no-op when
    /// persistence is disabled). Failures are logged with
    /// the exact reason and flip the health status; they
    /// never fail a job whose custody promises held.
    pub fn persist_snapshot(&self) {
        let Some(store) = &self.store else {
            return;
        };
        let jobs = {
            let inner = self.lock();
            inner
                .jobs
                .values()
                .map(|record| PersistedJob {
                    job_id: record.id.clone(),
                    state: record.state.as_str().to_owned(),
                    preset: record.preset.clone(),
                    validation_mode: record.validation_mode.clone(),
                    signing_option: record.signing_option.to_owned(),
                    signing_note: record.signing_note.clone(),
                    signed: record.signed,
                    apk_bytes: record.apk_bytes,
                    created_at_unix: record.created_at_unix,
                    updated_at_unix: record.updated_at_unix,
                    history: record
                        .history
                        .iter()
                        .map(|entry| (entry.state.as_str().to_owned(), entry.at_unix))
                        .collect(),
                    failure_code: record.failure.as_ref().map(|f| f.code.clone()),
                    failure_message: record.failure.as_ref().map(|f| f.message.clone()),
                    failure_validation_errors: record
                        .failure
                        .as_ref()
                        .map(|f| {
                            f.validation_errors
                                .iter()
                                .map(|issue| {
                                    (
                                        issue.code.clone(),
                                        issue.module.clone(),
                                        issue.message.clone(),
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                    result_available: record.result_available,
                    result_expired: record.result_expired,
                })
                .collect()
        };
        let (bindings, alerts, next_alert_id) = self.registry.export_state();
        let state = PersistedState {
            schema_version: STATE_SCHEMA_VERSION,
            jobs,
            bindings,
            alerts,
            next_alert_id,
            keys: self.keys.export_state(),
        };
        match store.save(&state) {
            Ok(()) => self
                .persistence_healthy
                .store(true, std::sync::atomic::Ordering::SeqCst),
            Err(error) => {
                self.persistence_healthy
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                eprintln!("nexora-shield-server: state snapshot failed: {error}");
            }
        }
    }

    /// Restore the snapshot at startup. Non-terminal jobs
    /// fail exactly as `server_restarted` (payloads and
    /// keystore custody are memory-only and did not
    /// survive) and their directories are deleted and
    /// verified; ready jobs keep downloadable artifacts
    /// until TTL, or fail exactly when the artifacts are
    /// gone.
    #[allow(clippy::too_many_lines)]
    fn restore_state(&self) -> Result<()> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let Some(state) = store.load()? else {
            return Ok(());
        };
        self.registry
            .import_state(state.bindings, state.alerts, state.next_alert_id)?;
        self.keys.import_state(state.keys);
        let now = now_unix();
        let mut changed = false;
        {
            let mut inner = self.lock();
            for job in state.jobs {
                let Some(job_state) = JobState::parse(&job.state) else {
                    return Err(ServerError::invalid_config(format!(
                        "persisted job {} has unknown state '{}'",
                        job.job_id, job.state
                    )));
                };
                let signing_option: &'static str = match job.signing_option.as_str() {
                    "client_keystore" => "client_keystore",
                    "protector_certificate" => "protector_certificate",
                    "unsigned" => "unsigned",
                    other => {
                        return Err(ServerError::invalid_config(format!(
                            "persisted job {} has unknown signing option '{other}'",
                            job.job_id
                        )))
                    }
                };
                let dir = self.config.work_root.join("jobs").join(&job.job_id);
                let mut record = JobRecord {
                    id: job.job_id.clone(),
                    state: job_state,
                    preset: job.preset,
                    validation_mode: job.validation_mode,
                    signing_option,
                    signing_note: job.signing_note,
                    signed: job.signed,
                    apk_bytes: job.apk_bytes,
                    created_at_unix: job.created_at_unix,
                    updated_at_unix: job.updated_at_unix,
                    history: job
                        .history
                        .iter()
                        .filter_map(|(state, at)| {
                            JobState::parse(state).map(|state| crate::job::StateTransition {
                                state,
                                at_unix: *at,
                            })
                        })
                        .collect(),
                    failure: job.failure_code.map(|code| JobFailure {
                        code,
                        message: job.failure_message.unwrap_or_default(),
                        validation_errors: job
                            .failure_validation_errors
                            .into_iter()
                            .map(|(code, module, message)| IssueRecord {
                                code,
                                module,
                                message,
                            })
                            .collect(),
                    }),
                    result_available: job.result_available,
                    result_expired: job.result_expired,
                    dir: dir.clone(),
                };
                if !job_state.is_terminal() {
                    // Custody did not survive the restart:
                    // fail exactly, delete the whole job
                    // directory (input APK included) and
                    // verify, before serving anything.
                    if dir.exists() {
                        remove_dir_and_verify(&dir)?;
                    }
                    record.state = JobState::Failed;
                    record.result_available = false;
                    record.updated_at_unix = now;
                    record.history.push(crate::job::StateTransition {
                        state: JobState::Failed,
                        at_unix: now,
                    });
                    record.failure = Some(JobFailure {
                        code: "server_restarted".to_owned(),
                        message: "the server restarted while this job was queued or running; job payloads and client keystore custody are memory-only and did not survive, so the job was failed exactly instead of resumed — submit it again".to_owned(),
                        validation_errors: Vec::new(),
                    });
                    changed = true;
                } else if job_state == JobState::Ready
                    && record.result_available
                    && !dir.join("output.apk").is_file()
                {
                    record.state = JobState::Failed;
                    record.result_available = false;
                    record.updated_at_unix = now;
                    record.failure = Some(JobFailure {
                        code: "result_missing_after_restart".to_owned(),
                        message: "the protected APK for this ready job is missing after a server restart; the result cannot be delivered — submit the job again".to_owned(),
                        validation_errors: Vec::new(),
                    });
                    changed = true;
                }
                inner.jobs.insert(job.job_id, record);
            }
        }
        if changed {
            self.persist_snapshot();
        }
        Ok(())
    }

    /// Register/update a server-delivered key app
    /// (operator). Persists before answering.
    ///
    /// # Errors
    /// Exact key-service refusal.
    pub fn register_key_app(
        &self,
        package_name: &str,
        attestation_required: bool,
        require_strong: bool,
    ) -> Result<AppKeyRecord> {
        // The package must be bound to an owner first: a
        // key for an unbound package would resolve to
        // nobody and could be claimed by the first binder.
        self.registry.binding(package_name)?;
        let record = self
            .keys
            .register_app(package_name, attestation_required, require_strong)?;
        self.persist_snapshot();
        Ok(record)
    }

    /// Rotate an app master key (operator).
    ///
    /// # Errors
    /// Exact key-service refusal.
    pub fn rotate_key_app(&self, package_name: &str) -> Result<AppKeyRecord> {
        let record = self.keys.rotate_app(package_name)?;
        self.persist_snapshot();
        Ok(record)
    }

    /// Revoke one app key version (operator).
    ///
    /// # Errors
    /// Exact key-service refusal.
    pub fn revoke_key_version(&self, package_name: &str, version: u32) -> Result<AppKeyRecord> {
        let record = self.keys.revoke_version(package_name, version)?;
        self.persist_snapshot();
        Ok(record)
    }

    /// Revoke (ban) one device pin (operator).
    ///
    /// # Errors
    /// Exact key-service refusal.
    pub fn revoke_key_device(&self, package_name: &str, device_id: &str) -> Result<()> {
        self.keys.revoke_device(package_name, device_id)?;
        self.persist_snapshot();
        Ok(())
    }

    /// Clear a device revocation (operator).
    ///
    /// # Errors
    /// Exact key-service refusal.
    pub fn unrevoke_key_device(&self, package_name: &str, device_id: &str) -> Result<()> {
        self.keys.unrevoke_device(package_name, device_id)?;
        self.persist_snapshot();
        Ok(())
    }

    /// Deliver a per-device key, enforcing the app's
    /// attestation policy against the A1 exchange first.
    /// Fail-closed: required-but-unverified attestation
    /// (manipulation, rejected, expired, not applied, not
    /// configured) delivers nothing, with the exact reason.
    ///
    /// # Errors
    /// Exact refusal; see [`crate::keys`].
    pub fn deliver_key(
        &self,
        request: &KeyDeliveryRequest,
        integrity_token: Option<&str>,
    ) -> Result<KeyDelivery> {
        // Bound package + registered key app, both exact.
        self.registry.binding(&request.package_name)?;
        let app = self.keys.app_record(&request.package_name)?;
        if app.attestation_required {
            let Some(token) = integrity_token.filter(|token| !token.is_empty()) else {
                return Err(ServerError::new(
                    "attestation_required",
                    403,
                    format!(
                        "package {} requires a verified Play Integrity verdict before key delivery; no integrity token was sent",
                        request.package_name
                    ),
                ));
            };
            let answer = self.verify_attestation(&request.package_name, token)?;
            match answer.outcome {
                "verified" => {
                    if app.require_strong && answer.strong_integrity != Some(true) {
                        return Err(ServerError::new(
                            "strong_integrity_required",
                            403,
                            format!(
                                "package {} requires STRONG device integrity before key delivery; the verified verdict did not reach it",
                                request.package_name
                            ),
                        ));
                    }
                }
                "not_configured" => {
                    return Err(ServerError::new(
                        "attestation_not_configured",
                        503,
                        answer.message,
                    ));
                }
                outcome => {
                    return Err(ServerError::new(
                        "attestation_failed",
                        403,
                        format!(
                            "attestation outcome '{outcome}' for package {}: {} — no key was delivered",
                            request.package_name, answer.message
                        ),
                    ));
                }
            }
        }
        let delivery = self.keys.deliver(request)?;
        self.persist_snapshot();
        Ok(delivery)
    }

    /// Bind a package to its owner email through the email
    /// hook. See [`OnlineRegistry::bind`] for the exact
    /// ownership-collision rule (open transfer decision,
    /// reversible default).
    ///
    /// # Errors
    /// Exact malformed/collision reason; nothing overwritten.
    pub fn bind_package(&self, request: &BindRequest) -> Result<(PackageBinding, bool)> {
        let bound = match &self.online.email_verifier {
            Some(verifier) => self.registry.bind(request, verifier.as_ref()),
            None => self.registry.bind(request, &NoEmailProvider),
        }?;
        self.persist_snapshot();
        Ok(bound)
    }

    /// A1: verify one Play Integrity token for a bound
    /// package, resolving mode/selection against the
    /// registry record. Local mode and unselected A1 ask
    /// nothing; mixed/online without a configured project
    /// number or verifier transport answer `not_configured`
    /// with the exact reason and the Fase 1 boot decision
    /// (mixed pending, online fail-closed) — never a faked
    /// verdict. A configured verifier's verdict is checked
    /// for package binding and freshness before it counts.
    ///
    /// # Errors
    /// `unknown_package`, or the exact token-size refusal.
    // Long because every mode/configuration outcome is
    // decided in one place with its exact reason, mirroring
    // the Fase 1 client core; splitting it would scatter
    // the boot-decision table.
    #[allow(clippy::too_many_lines)]
    pub fn verify_attestation(
        &self,
        package_name: &str,
        integrity_token: &str,
    ) -> Result<AttestationAnswer> {
        let binding = self.registry.binding(package_name)?;
        let mode = binding.validation_mode;
        let answer = |applied, outcome, reason_code, message: String, boot, strong, status| {
            AttestationAnswer {
                package_name: binding.package_name.clone(),
                validation_mode: mode,
                applied,
                outcome,
                reason_code,
                message,
                boot_decision: boot,
                strong_integrity: strong,
                http_status: status,
            }
        };
        if !binding.a1_selected {
            return Ok(answer(
                false,
                "not_applied_a1_not_selected",
                Some("a1_not_selected".to_owned()),
                "module a1 was not selected for this package: online attestation does not run and only on-device checks apply".to_owned(),
                "allow_local",
                None,
                200,
            ));
        }
        if mode == OnlineValidationMode::Local {
            return Ok(answer(
                false,
                "not_applied_local_mode",
                Some("a1_local_not_applied".to_owned()),
                "validation mode local has no online attestation transport: a1 is not applied and only on-device checks run".to_owned(),
                "allow_local",
                None,
                200,
            ));
        }
        let Some(cloud_project_number) = self.config.cloud_project_number else {
            return Ok(answer(
                false,
                "not_configured",
                Some("cloud_project_not_configured".to_owned()),
                NO_CLOUD_PROJECT_REASON.to_owned(),
                mode.boot_without_verdict(),
                None,
                503,
            ));
        };
        let Some(verifier) = &self.online.google_verifier else {
            return Ok(answer(
                false,
                "not_configured",
                Some("google_verifier_not_configured".to_owned()),
                NO_GOOGLE_VERIFIER_REASON.to_owned(),
                mode.boot_without_verdict(),
                None,
                503,
            ));
        };
        if integrity_token.is_empty()
            || integrity_token.len() > self.config.limits.max_integrity_token_bytes
        {
            return Err(ServerError::new(
                "integrity_token_invalid_size",
                413,
                format!(
                    "integrity token is {} bytes; the limit is 1-{} bytes",
                    integrity_token.len(),
                    self.config.limits.max_integrity_token_bytes
                ),
            ));
        }
        let verdict = match verifier.verify(&GoogleVerifyRequest {
            cloud_project_number,
            package_name: binding.package_name.clone(),
            integrity_token: integrity_token.to_owned(),
        }) {
            Ok(verdict) => verdict,
            Err(error) => {
                return Ok(answer(
                    true,
                    "rejected",
                    Some(error.code),
                    error.message,
                    "deny_rejected",
                    None,
                    200,
                ));
            }
        };
        if verdict.package_name != binding.package_name {
            return Ok(answer(
                true,
                "rejected",
                Some("package_mismatch".to_owned()),
                format!(
                    "the integrity verdict is bound to package {}, not {}; it does not count for this package",
                    verdict.package_name, binding.package_name
                ),
                "deny_rejected",
                None,
                200,
            ));
        }
        if verdict.expires_at_unix < now_unix() {
            return Ok(answer(
                true,
                "expired",
                Some("verdict_expired".to_owned()),
                "the integrity verdict has expired: it does not count and a fresh verdict is required".to_owned(),
                mode.boot_without_verdict(),
                None,
                200,
            ));
        }
        Ok(match verdict.kind {
            GoogleVerdictKind::Verified { strong_integrity } => answer(
                true,
                "verified",
                None,
                "the app and device verified against Google Play Integrity".to_owned(),
                "allow_verified",
                Some(strong_integrity),
                200,
            ),
            GoogleVerdictKind::Manipulation { reason_code } => answer(
                true,
                "manipulation",
                Some(reason_code),
                "manipulation was detected: the app is blocked".to_owned(),
                "deny_manipulation",
                None,
                200,
            ),
            GoogleVerdictKind::Rejected { reason_code } => answer(
                true,
                "rejected",
                Some(reason_code),
                "the integrity evidence was rejected without a manipulation finding".to_owned(),
                "deny_rejected",
                None,
                200,
            ),
        })
    }

    /// A2: store one already schema-validated anonymized
    /// batch against the registry record.
    ///
    /// # Errors
    /// `unknown_package` or `alert_store_full`, exactly;
    /// nothing stored on error.
    pub fn store_threat_reports(
        &self,
        package_name: &str,
        events: Vec<ThreatEventRecord>,
    ) -> Result<Vec<u64>> {
        let ids = self.registry.store_alerts(
            package_name,
            events,
            self.config.limits.max_alerts_stored,
        )?;
        self.persist_snapshot();
        Ok(ids)
    }

    /// Delete ready artifacts past their TTL and mark them
    /// expired. Returns how many jobs expired. Called on
    /// submit/status/download and by the worker loop; public
    /// so embedders and tests can drive it with a fixed
    /// clock.
    pub fn purge_expired(&self, now: u64) -> usize {
        let ttl = self.config.limits.result_ttl_seconds;
        let mut expired_dirs = Vec::new();
        {
            let mut inner = self.lock();
            for record in inner.jobs.values_mut() {
                if record.state == JobState::Ready
                    && record.result_available
                    && now >= record.updated_at_unix.saturating_add(ttl)
                {
                    record.result_available = false;
                    record.result_expired = true;
                    expired_dirs.push(record.dir.clone());
                }
            }
        }
        let count = expired_dirs.len();
        for dir in expired_dirs {
            let _ = fs::remove_dir_all(&dir);
        }
        if count > 0 {
            self.persist_snapshot();
        }
        count
    }

    /// Process the oldest queued job to completion,
    /// synchronously. Returns whether a job ran. The worker
    /// thread is this in a loop; embedders and tests may
    /// drive it directly.
    pub fn process_next(&self) -> bool {
        let next = {
            let mut inner = self.lock();
            inner.queue.pop_front()
        };
        let Some(job_id) = next else {
            return false;
        };
        self.run_job(&job_id);
        true
    }

    /// Start the worker thread: process jobs one at a time
    /// until [`JobServer::shutdown`]. The returned handle
    /// joins when the worker exits.
    pub fn start_worker(self: &Arc<Self>) -> std::thread::JoinHandle<()> {
        let server = Arc::clone(self);
        std::thread::spawn(move || loop {
            let should_run = {
                let mut inner = server.lock();
                loop {
                    if inner.shutdown {
                        return;
                    }
                    if !inner.queue.is_empty() {
                        break true;
                    }
                    inner = server
                        .wake
                        .wait(inner)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            };
            if should_run {
                server.process_next();
                server.purge_expired(now_unix());
            }
        })
    }

    /// Ask the worker thread to exit after the current job.
    pub fn shutdown(&self) {
        let mut inner = self.lock();
        inner.shutdown = true;
        drop(inner);
        self.wake.notify_all();
    }

    fn run_job(&self, job_id: &str) {
        let pending = {
            let mut inner = self.lock();
            inner.pending.remove(job_id)
        };
        let Some(pending) = pending else {
            self.fail_job(
                job_id,
                ServerError::internal("queued job payload is missing".into()),
                Vec::new(),
            );
            return;
        };
        let dir = {
            let inner = self.lock();
            inner.jobs.get(job_id).map(|record| record.dir.clone())
        };
        let Some(dir) = dir else {
            return;
        };
        self.transition(job_id, JobState::Validating);

        // Fase 2 validation, the same API the client contract
        // documents. The Cloud context is the operator's
        // server configuration, never a client claim and
        // never invented: without a configured project
        // number A1 warns and records not-applied with its
        // exact reason; with one, the mixed/online warnings
        // still state the verdict-transport consequence
        // exactly.
        let mut selection = pending.selection;
        selection.context.cloud_project_configured =
            Some(self.config.cloud_project_number.is_some());
        // Bloqueo 3 (multiproceso): the process facts are
        // read from the uploaded APK's own manifest in
        // preflight, never from the client (the selection
        // JSON has no field for them). A manifest that
        // cannot be read here leaves the facts unknown and
        // the protector fails closed on it later, exactly
        // as before; a readable directBootAware manifest
        // validates with the neutralization warning naming
        // each component (the protector rewrites the
        // attribute to "false"; nothing starts pre-unlock).
        if let Some(facts) = preflight_process_facts(&dir.join("input.apk")) {
            selection.context.declared_processes = Some(facts.secondary_processes);
            selection.context.direct_boot_aware = Some(facts.direct_boot_aware);
            selection.context.direct_boot_components = Some(facts.direct_boot_components);
        }
        let validation = validate_selection_request(&selection);
        if !validation.valid {
            let errors: Vec<IssueRecord> =
                validation.errors.iter().map(IssueRecord::from).collect();
            let message = format!(
                "selection is invalid ({} error(s)); nothing was protected",
                errors.len()
            );
            self.fail_job(
                job_id,
                ServerError::new("validation_failed", 422, message),
                errors,
            );
            return;
        }

        let (plan, material) = match resolve_signing(&pending.signing, &self.config, job_id) {
            Ok(resolved) => resolved,
            Err(error) => {
                self.fail_job(job_id, error, Vec::new());
                return;
            }
        };
        // The client keystore (option A) has done its custody
        // hand-off; zeroize the in-memory copy now. The tmpfs
        // exposure and password variables are disposed and
        // verified right after the run below.
        drop(pending.signing);

        let binding = pending.binding.clone();
        let (a1_selected, a2_selected) =
            validation
                .resolved
                .as_ref()
                .map_or((false, false), |resolved| {
                    (
                        resolved.is_enabled(ModuleId::A1),
                        resolved.is_enabled(ModuleId::A2),
                    )
                });
        let validation_mode =
            OnlineValidationMode::parse(selection.validation_mode.as_str()).unwrap_or_default();
        self.transition(job_id, JobState::Protecting);
        let job = ProtectJob {
            job_id: job_id.to_owned(),
            input_path: dir.join("input.apk"),
            output_path: dir.join("output.apk"),
            selection,
            validation,
            signing: plan,
        };
        let progress = |state: JobState| self.transition(job_id, state);
        let outcome = self.protector.protect(&job, &progress);

        // Custody cleanup first, whatever happened: dispose
        // proves the tmpfs keystore and password variables
        // are gone.
        let custody = material.dispose();
        self.finish_job(
            job_id,
            &dir,
            &job,
            outcome,
            custody,
            binding
                .as_ref()
                .map(|binding| BindRequest {
                    package_name: binding.package_name.clone(),
                    owner_email: binding.owner_email.clone(),
                    validation_mode,
                    a1_selected,
                    a2_selected,
                    source_job_id: Some(job_id.to_owned()),
                })
                .as_ref(),
        );
    }

    /// Publish a finished run or record its exact failure,
    /// after custody cleanup. Ready requires the output, the
    /// stored result and the verified deletion of the
    /// original APK; a custody cleanup that could not be
    /// verified fails closed and deletes everything rather
    /// than delivering under a broken promise.
    fn finish_job(
        &self,
        job_id: &str,
        dir: &Path,
        job: &ProtectJob,
        outcome: Result<crate::protector::ProtectOutcome>,
        custody: Result<()>,
        binding: Option<&BindRequest>,
    ) {
        match (outcome, custody) {
            (Ok(outcome), Ok(())) => {
                if !job.output_path.is_file() {
                    self.fail_job(
                        job_id,
                        ServerError::internal(
                            "protector reported success but produced no protected APK".into(),
                        ),
                        Vec::new(),
                    );
                    return;
                }
                if let Err(error) = fs::write(dir.join("result.json"), &outcome.result_json) {
                    self.fail_job(
                        job_id,
                        ServerError::internal(format!(
                            "protection result could not be stored: {error}"
                        )),
                        Vec::new(),
                    );
                    return;
                }
                // The original APK is not retained beyond the
                // job: delete it and verify before ready.
                if let Err(error) = remove_and_verify(&job.input_path) {
                    self.fail_job(job_id, error, Vec::new());
                    return;
                }
                // Package→owner binding lands exactly at
                // ready: a failed job binds nothing, and a
                // binding that cannot land (ownership
                // collision) fails the job exactly instead of
                // delivering a package whose alerts/verdicts
                // would resolve to someone else.
                if let Some(binding) = binding {
                    if let Err(error) = self.bind_package(binding) {
                        self.fail_job(job_id, error, Vec::new());
                        return;
                    }
                }
                {
                    let mut inner = self.lock();
                    if let Some(record) = inner.jobs.get_mut(job_id) {
                        record.signed = Some(outcome.signed);
                        record.result_available = true;
                        record.transition(JobState::Ready, now_unix());
                    }
                }
                self.persist_snapshot();
            }
            (Ok(_), Err(custody_error)) => {
                // Protected, but custody cleanup could not be
                // verified: fail closed and delete everything
                // rather than deliver under a broken promise.
                self.fail_job(job_id, custody_error, Vec::new());
            }
            (Err(error), Ok(())) => {
                self.fail_job(job_id, error, Vec::new());
            }
            (Err(error), Err(custody_error)) => {
                self.fail_job(
                    job_id,
                    ServerError::new(
                        custody_error.code,
                        custody_error.http_status,
                        format!(
                            "{} (the protect run also failed: {})",
                            custody_error.message, error.message
                        ),
                    ),
                    Vec::new(),
                );
            }
        }
    }

    /// Record the exact failure and delete the whole job
    /// directory (original APK, partial output, result),
    /// verifying the deletion. A cleanup that cannot be
    /// verified replaces the failure with that exact fact.
    fn fail_job(&self, job_id: &str, error: ServerError, validation_errors: Vec<IssueRecord>) {
        let dir = {
            let inner = self.lock();
            inner.jobs.get(job_id).map(|record| record.dir.clone())
        };
        let mut failure = JobFailure {
            code: error.code.to_owned(),
            message: error.message,
            validation_errors,
        };
        if let Some(dir) = dir {
            if dir.exists() {
                if let Err(cleanup) = remove_dir_and_verify(&dir) {
                    failure = JobFailure {
                        code: cleanup.code.to_owned(),
                        message: format!(
                            "{} (the job also failed: {})",
                            cleanup.message, failure.message
                        ),
                        validation_errors: failure.validation_errors,
                    };
                }
            }
        }
        {
            let mut inner = self.lock();
            if let Some(record) = inner.jobs.get_mut(job_id) {
                record.failure = Some(failure);
                record.result_available = false;
                record.transition(JobState::Failed, now_unix());
            }
        }
        self.persist_snapshot();
    }

    fn transition(&self, job_id: &str, next: JobState) {
        {
            let mut inner = self.lock();
            if let Some(record) = inner.jobs.get_mut(job_id) {
                record.transition(next, now_unix());
            }
        }
        self.persist_snapshot();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn unknown_job(job_id: &str) -> ServerError {
    ServerError::new("unknown_job", 404, format!("job {job_id} does not exist"))
}

/// 128 random bits from the OS, hex. The id is a capability
/// in Grupo 1 (no transport auth yet, loopback only), so it
/// must be unguessable; a failure to read randomness refuses
/// the job instead of minting a predictable id.
fn new_job_id() -> Result<String> {
    let mut bytes = [0_u8; 16];
    let mut file = fs::File::open("/dev/urandom").map_err(|error| {
        ServerError::internal(format!("could not read randomness for a job id: {error}"))
    })?;
    file.read_exact(&mut bytes).map_err(|error| {
        ServerError::internal(format!("could not read randomness for a job id: {error}"))
    })?;
    let mut id = String::with_capacity(32);
    for byte in bytes {
        use core::fmt::Write as _;
        let _ = write!(id, "{byte:02x}");
    }
    Ok(id)
}

fn remove_and_verify(path: &Path) -> Result<()> {
    if path.exists() {
        fs::remove_file(path).map_err(|error| {
            ServerError::new(
                "cleanup_failed",
                500,
                format!("original APK could not be deleted after the job: {error}"),
            )
        })?;
    }
    if path.exists() {
        return Err(ServerError::new(
            "cleanup_failed",
            500,
            "original APK still exists after deletion".into(),
        ));
    }
    Ok(())
}

fn remove_dir_and_verify(dir: &Path) -> Result<()> {
    fs::remove_dir_all(dir).map_err(|error| {
        ServerError::new(
            "cleanup_failed",
            500,
            format!("job directory could not be deleted after the job: {error}"),
        )
    })?;
    if dir.exists() {
        return Err(ServerError::new(
            "cleanup_failed",
            500,
            "job directory still exists after deletion".into(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn set_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|error| {
        ServerError::internal(format!(
            "job directory permissions could not be restricted: {error}"
        ))
    })
}

#[cfg(not(unix))]
fn set_private_dir(_dir: &Path) -> Result<()> {
    Ok(())
}

/// Read the key-encryption key from the operator-named
/// environment variable: base64, exactly 32 bytes. A named
/// but missing/malformed variable refuses startup exactly;
/// the value is never logged or returned.
fn load_key_master(name: Option<&str>) -> Result<Option<[u8; 32]>> {
    let Some(name) = name else {
        return Ok(None);
    };
    let value = std::env::var(name).map_err(|_| {
        ServerError::invalid_config(format!(
            "key-encryption key environment variable '{name}' is not set; refusing to start with key delivery silently unconfigured"
        ))
    })?;
    let bytes = crate::api::decode_base64(value.trim()).map_err(|reason| {
        ServerError::invalid_config(format!(
            "key-encryption key in environment variable '{name}' is not valid base64: {reason} (mint one with `nexora-shield-server gen-master-key`)"
        ))
    })?;
    let key: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
        ServerError::invalid_config(format!(
            "key-encryption key in environment variable '{name}' decodes to {} bytes; exactly 32 are required",
            bytes.len()
        ))
    })?;
    Ok(Some(key))
}
