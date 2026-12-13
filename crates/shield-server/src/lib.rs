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
//! What Grupo 1 is not: no deployment, no TLS or transport
//! authentication (loopback bind only), no persistence or
//! multi-worker queue, no attestation verdict transport
//! (A1 still records not-applied without the user's Google
//! Cloud project number, which is never invented), no A2
//! delivery, no email binding, no alert panel. Those are
//! later Fase 3 groups; `docs/SERVER.md` states each limit
//! exactly instead of faking it.

#![forbid(unsafe_code)]

pub mod api;
pub mod config;
pub mod error;
pub mod http;
pub mod job;
pub mod protector;
pub mod queue;
pub mod signing;

pub use api::{handle, ApiResponse, SERVER_API_SCHEMA_VERSION};
pub use config::{ProtectorSigningConfig, ServerConfig, ServerLimits};
pub use error::{Result, ServerError};
pub use job::{JobFailure, JobState, JobStatus, JOB_STATUS_SCHEMA_VERSION};
pub use protector::{ProductionProtector, ProtectJob, ProtectOutcome, Protector};
pub use queue::{
    AllowAllAuthorizer, AuthorizationDenied, AuthorizationRequest, Authorizer, JobServer,
    SubmitRequest,
};
pub use signing::{ClientKeystore, SigningOption, SigningPlan};
