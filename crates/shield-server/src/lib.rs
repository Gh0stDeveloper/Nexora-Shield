//! Nexora Shield server core — Fase 3 Grupo 1.
//!
//! The server that integrates, signs and returns the
//! protected APK + the Fase 2 result, as a library with a
//! minimal std-only HTTP transport. It reuses, never
//! reimplements: the Fase 2 selection-validation API
//! (`validate_selection_request`), the client catalog, the
//! protection-result contract, and the existing production
//! protect pipeline.
//!
//! What Grupo 1 is: a job queue with honest states
//! (`received → validating → protecting → signing → ready /
//! failed` with the exact reason), hard size limits with
//! exact rejections, verified cleanup of the original APK
//! and of client keystore material (memory-only custody,
//! tmpfs exposure during signing, no disk/DB/log retention),
//! signing options A (client keystore) / B (protector
//! certificate) / C (unsigned), the client API surface
//! (catalog, validate, submit, status, download APK/result),
//! and an authorization/quota hook with no values baked in
//! (pricing is not decided).
//!
//! Grupo 2 adds the online-validation server side
//! ([`online`]): the A1 Play Integrity verdict exchange
//! behind a Google-verifier seam (unconfigured by default —
//! no Cloud project number is ever invented, A1 records
//! not-applied with the exact reason), A2 anonymized
//! threat-report intake with strict schema enforcement, the
//! package→owner-email registry (binding lands when a
//! protect job reaches `ready`), and the owner alert panel
//! data/API. Email verification is a hook that sends
//! nothing; identity/recovery/transfer stay open decisions
//! with a documented reversible default.
//!
//! What this still is not: no deployment, no TLS or
//! transport authentication (loopback bind only), no
//! persistence (queue, registry and alerts are in memory)
//! or multi-worker queue, no real Google HTTPS client or
//! mail provider plugged in. `docs/SERVER.md` states each
//! limit exactly instead of faking it.

#![forbid(unsafe_code)]

pub mod api;
pub mod config;
pub mod error;
pub mod http;
pub mod job;
pub mod online;
pub mod protector;
pub mod queue;
pub mod signing;

pub use api::{handle, ApiResponse, SERVER_API_SCHEMA_VERSION};
pub use config::{ProtectorSigningConfig, ServerConfig, ServerLimits};
pub use error::{Result, ServerError};
pub use job::{JobFailure, JobState, JobStatus, JOB_STATUS_SCHEMA_VERSION};
pub use online::{
    AlertPanel, AttestationAnswer, BindRequest, EmailVerification, EmailVerifier,
    GoogleIntegrityVerifier, GoogleVerdict, GoogleVerdictKind, GoogleVerifyError,
    GoogleVerifyRequest, NoEmailProvider, OnlineRegistry, OnlineServices, OnlineValidationMode,
    PackageBinding, PackageBindingRequest, StoredAlert, ThreatEventRecord, NO_CLOUD_PROJECT_REASON,
    NO_EMAIL_PROVIDER_REASON, NO_GOOGLE_VERIFIER_REASON, THREAT_KINDS,
};
pub use protector::{ProductionProtector, ProtectJob, ProtectOutcome, Protector};
pub use queue::{
    AllowAllAuthorizer, AuthorizationDenied, AuthorizationRequest, Authorizer, JobServer,
    SubmitRequest,
};
pub use signing::{ClientKeystore, SigningOption, SigningPlan};
