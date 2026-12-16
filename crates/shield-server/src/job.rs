//! Job states and the client-readable status document.
//!
//! States are honest: `received → validating → protecting →
//! signing → ready`, or `failed` with the exact reason. The
//! existing production pipeline protects and signs in one
//! monolithic run and does not expose the instant signing
//! starts, so with the production protector `protecting`
//! covers protect+sign and `signing` is the final signature
//! verification step; a protector that can observe signing
//! reports `signing` when it starts. No state is entered
//! theatrically. Every transition is kept in `history` with
//! its timestamp, so the client sees what really happened.

use nexora_shield_core::SelectionIssue;
use serde::Serialize;
use std::path::PathBuf;

/// Version of the job-status JSON shape. Independent of the
/// catalog, selection-validation and protection-result
/// schemas; bump on any breaking change, additive fields
/// included, so the native client pins the exact shape.
pub const JOB_STATUS_SCHEMA_VERSION: u32 = 1;

/// One job lifecycle state. The string form is the stable
/// contract; the Spanish name is for display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    /// Accepted and queued; nothing protected yet.
    Received,
    /// Selection validation (Fase 2 API) is running.
    Validating,
    /// The protect pipeline is running (with the production
    /// protector this includes signing; see module docs).
    Protecting,
    /// Signing, or final signature verification with the
    /// production protector.
    Signing,
    /// Protected APK + result are downloadable.
    Ready,
    /// Failed with the exact reason in the status document.
    Failed,
}

impl JobState {
    /// Stable contract string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::Validating => "validating",
            Self::Protecting => "protecting",
            Self::Signing => "signing",
            Self::Ready => "ready",
            Self::Failed => "failed",
        }
    }

    /// Plain-words Spanish name for the client to display.
    #[must_use]
    pub const fn name_es(self) -> &'static str {
        match self {
            Self::Received => "Recibido",
            Self::Validating => "Validando",
            Self::Protecting => "Protegiendo",
            Self::Signing => "Firma",
            Self::Ready => "Listo",
            Self::Failed => "Falló",
        }
    }

    /// Parse the stable contract string (persistence
    /// restore). `None` for anything else.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "received" => Some(Self::Received),
            "validating" => Some(Self::Validating),
            "protecting" => Some(Self::Protecting),
            "signing" => Some(Self::Signing),
            "ready" => Some(Self::Ready),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }

    /// Whether no further transition will happen.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Ready | Self::Failed)
    }

    /// Whether moving from `self` to `next` is a real,
    /// forward transition of the lifecycle. `protecting →
    /// ready` is allowed (unsigned option C has no signature
    /// to verify); anything may fail.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        match (self, next) {
            (_, Self::Failed) => !self.is_terminal(),
            (Self::Received, Self::Validating)
            | (Self::Validating, Self::Protecting)
            | (Self::Protecting, Self::Signing | Self::Ready)
            | (Self::Signing, Self::Ready) => true,
            _ => false,
        }
    }
}

/// One validation finding as it travels in the status
/// document: stable code, named module or `null`, exact
/// message — the Fase 2 shape, unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssueRecord {
    /// Stable rule code.
    pub code: String,
    /// Module id the finding names, or `null`.
    pub module: Option<String>,
    /// Exact message.
    pub message: String,
}

impl From<&SelectionIssue> for IssueRecord {
    fn from(issue: &SelectionIssue) -> Self {
        Self {
            code: issue.code.to_owned(),
            module: issue.module.map(|id| id.as_str().to_owned()),
            message: issue.message.clone(),
        }
    }
}

/// Why a job failed, exactly. `validation_errors` carries
/// every Fase 2 validation error when the selection was
/// rejected; it is `[]` for other failures (fixed shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobFailure {
    /// Stable failure code.
    pub code: String,
    /// Exact reason.
    pub message: String,
    /// Every selection-validation error, when applicable.
    pub validation_errors: Vec<IssueRecord>,
}

/// One recorded state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StateTransition {
    /// State entered.
    #[serde(serialize_with = "serialize_state")]
    pub state: JobState,
    /// Unix seconds when it was entered.
    pub at_unix: u64,
}

// serde's serialize_with contract passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn serialize_state<S: serde::Serializer>(
    state: &JobState,
    serializer: S,
) -> core::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(state.as_str())
}

/// The client-readable job status (fixed shape; a field that
/// does not apply is `null`/`false`/`[]`, never absent). No
/// price or plan field exists: pricing is not decided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobStatus {
    /// Shape version ([`JOB_STATUS_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Unguessable job id (128 random bits, hex).
    pub job_id: String,
    /// Current state string.
    #[serde(serialize_with = "serialize_state")]
    pub state: JobState,
    /// Plain-words Spanish state name.
    pub state_name: &'static str,
    /// Preset the selection started from.
    pub preset: String,
    /// Validation mode chosen.
    pub validation_mode: String,
    /// Signing option: `client_keystore` (A),
    /// `protector_certificate` (B) or `unsigned` (C).
    pub signing_option: &'static str,
    /// Whether the delivered APK is signed; `null` until the
    /// job is ready (never guessed before).
    pub signed: Option<bool>,
    /// What the signing option means for this job, in plain
    /// words (update-key consequences included).
    pub signing_note: String,
    /// Input APK size in bytes.
    pub apk_bytes: usize,
    /// Unix seconds when the job was received.
    pub created_at_unix: u64,
    /// Unix seconds of the last transition.
    pub updated_at_unix: u64,
    /// Every transition, in order.
    pub history: Vec<StateTransition>,
    /// Exact failure, or `null`.
    pub failure: Option<JobFailure>,
    /// Whether the protected APK + result can be downloaded
    /// right now.
    pub result_available: bool,
    /// Whether the result existed but expired and was
    /// deleted.
    pub result_expired: bool,
}

impl JobStatus {
    /// The status as pretty JSON with a trailing newline —
    /// the exact bytes the API answers.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut json = serde_json::to_string_pretty(self)
            .unwrap_or_else(|_| unreachable!("job status serialization cannot fail"));
        json.push('\n');
        json
    }
}

/// Internal job record. The status document is derived from
/// it; paths never travel to the client.
#[derive(Debug)]
pub(crate) struct JobRecord {
    pub id: String,
    pub state: JobState,
    pub preset: String,
    pub validation_mode: String,
    pub signing_option: &'static str,
    pub signing_note: String,
    pub signed: Option<bool>,
    pub apk_bytes: usize,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    pub history: Vec<StateTransition>,
    pub failure: Option<JobFailure>,
    pub result_available: bool,
    pub result_expired: bool,
    pub dir: PathBuf,
}

impl JobRecord {
    pub fn transition(&mut self, next: JobState, now_unix: u64) -> bool {
        if !self.state.can_transition_to(next) {
            return false;
        }
        self.state = next;
        self.updated_at_unix = now_unix;
        self.history.push(StateTransition {
            state: next,
            at_unix: now_unix,
        });
        true
    }

    pub fn status(&self) -> JobStatus {
        JobStatus {
            schema_version: JOB_STATUS_SCHEMA_VERSION,
            job_id: self.id.clone(),
            state: self.state,
            state_name: self.state.name_es(),
            preset: self.preset.clone(),
            validation_mode: self.validation_mode.clone(),
            signing_option: self.signing_option,
            signed: self.signed,
            signing_note: self.signing_note.clone(),
            apk_bytes: self.apk_bytes,
            created_at_unix: self.created_at_unix,
            updated_at_unix: self.updated_at_unix,
            history: self.history.clone(),
            failure: self.failure.clone(),
            result_available: self.result_available,
            result_expired: self.result_expired,
        }
    }
}

/// Current unix time in seconds (0 if the clock is before
/// the epoch; timestamps are informational, never a gate).
#[must_use]
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
