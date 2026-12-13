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
//! which must never race another job's signing. The queue
//! and records are in memory in Grupo 1 (no database);
//! persistence and multi-worker operation are later groups,
//! documented as such in `docs/SERVER.md`.

use crate::config::ServerConfig;
use crate::error::{Result, ServerError};
use crate::job::{now_unix, IssueRecord, JobFailure, JobRecord, JobState, JobStatus};
use crate::protector::{ProtectJob, Protector};
use crate::signing::{resolve_signing, SigningOption};
use nexora_shield_core::{
    parse_selection_request_json, validate_selection_request, SelectionRequest,
};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Read as _;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};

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
}

#[derive(Debug)]
struct PendingJob {
    selection: SelectionRequest,
    signing: SigningOption,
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
        config.validate()?;
        fs::create_dir_all(config.work_root.join("jobs")).map_err(|error| {
            ServerError::invalid_config(format!(
                "work root '{}' could not be created: {error}",
                config.work_root.display()
            ))
        })?;
        Ok(Self {
            config,
            protector,
            authorizer,
            inner: Mutex::new(Inner::default()),
            wake: Condvar::new(),
        })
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
            },
        );
        inner.queue.push_back(job_id.clone());
        drop(inner);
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
        // documents. The server has no Google Cloud project
        // number transport in Grupo 1 (that is Grupo 2), so
        // the context says so exactly instead of trusting a
        // client claim: A1 then warns and records not-applied
        // with its exact reason, never a faked verdict.
        let mut selection = pending.selection;
        selection.context.cloud_project_configured = Some(false);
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
        self.finish_job(job_id, &dir, &job, outcome, custody);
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
                let mut inner = self.lock();
                if let Some(record) = inner.jobs.get_mut(job_id) {
                    record.signed = Some(outcome.signed);
                    record.result_available = true;
                    record.transition(JobState::Ready, now_unix());
                }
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
        let mut inner = self.lock();
        if let Some(record) = inner.jobs.get_mut(job_id) {
            record.failure = Some(failure);
            record.result_available = false;
            record.transition(JobState::Failed, now_unix());
        }
    }

    fn transition(&self, job_id: &str, next: JobState) {
        let mut inner = self.lock();
        if let Some(record) = inner.jobs.get_mut(job_id) {
            record.transition(next, now_unix());
        }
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
