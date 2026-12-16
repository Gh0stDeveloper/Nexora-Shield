//! Online validation server side (Fase 3 Grupo 2): A1
//! attestation verdict transport, A2 anonymized threat-report
//! intake, the package→owner-email registry and the alert
//! store the owner panel queries.
//!
//! Honest limits, stated once here and in `docs/SERVER.md`:
//!
//! - **No Google Cloud project number is configured by
//!   default and none is ever invented.** Without an
//!   operator-configured number *and* a Google verifier
//!   transport, A1 answers `not_configured` with the exact
//!   reason and records not-applied; it never fakes a
//!   verdict. The real Google HTTPS client is not built in
//!   this group (no HTTP client dependency in `Cargo.lock`,
//!   no credentials to hold): [`GoogleIntegrityVerifier`] is
//!   the seam, exercised in tests by a double with no real
//!   network and no real credentials.
//! - **No email is ever sent.** [`EmailVerifier`] is a hook;
//!   the shipped implementation reports `unverified` with
//!   the exact reason (no mail provider configured), tests
//!   use a double. Identity, recovery after losing the
//!   email, and package transfer are open product decisions:
//!   the reversible default here is that a package binds to
//!   exactly one owner email, re-binding to the same email
//!   updates the record, and binding to a different email is
//!   refused exactly (`package_already_bound`) instead of
//!   silently transferring ownership. Nothing here presents
//!   that default as the final decision.
//! - Registry and alerts live **in memory**, like the Grupo 1
//!   queue: a restart loses them. Persistence is a later
//!   group, documented, not faked.
//! - Everything rides the Grupo 1 surface: loopback only, no
//!   TLS or transport authentication yet. The owner email in
//!   panel answers is therefore only as private as the
//!   loopback interface; exposing this beyond loopback waits
//!   for the TLS/auth group.

use crate::error::{Result, ServerError};
use crate::job::now_unix;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

/// Exact reason A1 reports when no Cloud project number is
/// configured by the operator. The number belongs to the
/// protector user; it is never invented or assumed.
pub const NO_CLOUD_PROJECT_REASON: &str = "no Google Cloud project number is configured on this server: a1 attestation is not applied and no verdict was requested (the number is the protector user's and is never invented)";

/// Exact reason A1 reports when a number is configured but
/// no Google verifier transport is plugged in.
pub const NO_GOOGLE_VERIFIER_REASON: &str = "a Google Cloud project number is configured but no Play Integrity verifier transport is configured on this server: a1 attestation is not applied and no verdict was requested";

/// Exact reason the shipped email hook reports.
pub const NO_EMAIL_PROVIDER_REASON: &str =
    "no email verification provider is configured on this server: the owner email is recorded unverified and no mail was sent";

/// Validation mode chosen by whoever protects the package
/// (Fase 1 A1 semantics, mirrored server-side so the verdict
/// answer carries the same boot decision the client core
/// would reach).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OnlineValidationMode {
    /// On-device checks only; A1 asks nothing online.
    #[default]
    Local,
    /// Works offline; verify on reconnect, block on a
    /// manipulation verdict.
    Mixed,
    /// No verdict, no boot (fail-closed).
    Online,
}

impl OnlineValidationMode {
    /// Parse the stable wire string.
    ///
    /// # Errors
    /// Exact reason for any other string.
    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "local" => Ok(Self::Local),
            "mixed" => Ok(Self::Mixed),
            "online" => Ok(Self::Online),
            other => Err(ServerError::malformed(format!(
                "validation_mode '{other}' is not one of local, mixed, online"
            ))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Mixed => "mixed",
            Self::Online => "online",
        }
    }

    /// Boot decision when no verdict can be obtained, exactly
    /// as the Fase 1 client core decides: mixed degrades to
    /// local checks with verification pending, online fails
    /// closed, local never asked.
    #[must_use]
    pub const fn boot_without_verdict(self) -> &'static str {
        match self {
            Self::Local => "allow_local",
            Self::Mixed => "allow_pending_verification",
            Self::Online => "deny_online_without_verdict",
        }
    }
}

/// What the Google verifier is asked. The integrity token is
/// opaque, is never logged, and its `Debug` is redacted.
pub struct GoogleVerifyRequest {
    /// Operator-configured Cloud project number.
    pub cloud_project_number: u64,
    /// Package the token must be bound to (the registry
    /// record, never a client claim alone).
    pub package_name: String,
    /// Opaque Play Integrity token from the client.
    pub integrity_token: String,
}

// The token and the project number are deliberately not
// shown: Debug output must never carry them into a log.
#[allow(clippy::missing_fields_in_debug)]
impl core::fmt::Debug for GoogleVerifyRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("GoogleVerifyRequest")
            .field("cloud_project_number_configured", &true)
            .field("package_name", &self.package_name)
            .field("integrity_token", &"<redacted>")
            .finish()
    }
}

/// The verdict Google decoded, as the server acts on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoogleVerdictKind {
    /// App/device verified; `strong_integrity` is reported
    /// independently (STRONG gating is a separate mechanism,
    /// never conflated with A1).
    Verified { strong_integrity: bool },
    /// Manipulation detected: block stickily.
    Manipulation { reason_code: String },
    /// Evidence rejected without a manipulation finding.
    Rejected { reason_code: String },
}

/// One decoded Play Integrity verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleVerdict {
    /// Package Google bound the token to; must equal the
    /// registry package or the verdict is rejected exactly.
    pub package_name: String,
    /// What Google decided.
    pub kind: GoogleVerdictKind,
    /// When the verdict stops being fresh (unix seconds).
    /// A verdict answered after this instant is `expired`,
    /// never silently honoured.
    pub expires_at_unix: u64,
}

/// Why the Google exchange itself failed (invalid token,
/// provider error, …), with a stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleVerifyError {
    /// Stable machine-readable code (`invalid_token`, …).
    pub code: String,
    /// Exact reason, safe to show; never contains the token.
    pub message: String,
}

/// The Google Play Integrity verification seam. A real
/// implementation calls Google's decode endpoint with the
/// operator's credentials; this group ships none (see module
/// docs) and tests plug in a double.
pub trait GoogleIntegrityVerifier: Send + Sync {
    /// Verify one integrity token against Google.
    ///
    /// # Errors
    /// [`GoogleVerifyError`] with the exact reason the
    /// exchange failed; no verdict is minted on error.
    fn verify(
        &self,
        request: &GoogleVerifyRequest,
    ) -> core::result::Result<GoogleVerdict, GoogleVerifyError>;
}

/// Email verification state recorded on a binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailVerification {
    /// `verified` or `unverified`.
    pub status: &'static str,
    /// Exact reason for the state.
    pub reason: String,
}

/// The email-verification hook. Implementations may send a
/// confirmation mail through a provider; this group sends
/// nothing (see module docs).
pub trait EmailVerifier: Send + Sync {
    /// Check/confirm ownership of `email`.
    fn verify_email(&self, email: &str) -> EmailVerification;
}

/// The shipped hook: no provider, exact reason, no mail.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoEmailProvider;

impl EmailVerifier for NoEmailProvider {
    fn verify_email(&self, _email: &str) -> EmailVerification {
        EmailVerification {
            status: "unverified",
            reason: NO_EMAIL_PROVIDER_REASON.to_owned(),
        }
    }
}

/// Services the online layer plugs into the server. Default
/// is fully unconfigured: A1 not applied, email unverified.
#[derive(Clone, Default)]
pub struct OnlineServices {
    /// Google verifier transport, when the operator plugs
    /// one in. `None` keeps A1 not applied (exact reason).
    pub google_verifier: Option<Arc<dyn GoogleIntegrityVerifier>>,
    /// Email verification hook.
    pub email_verifier: Option<Arc<dyn EmailVerifier>>,
}

impl core::fmt::Debug for OnlineServices {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("OnlineServices")
            .field(
                "google_verifier_configured",
                &self.google_verifier.is_some(),
            )
            .field("email_verifier_configured", &self.email_verifier.is_some())
            .finish()
    }
}

/// One package→owner-email registry record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageBinding {
    /// Android package name (`com.example.app`).
    pub package_name: String,
    /// Owner email, normalized to lowercase.
    pub owner_email: String,
    /// Validation mode chosen at protect/bind time; A1 and
    /// A2 resolve against this record, not client claims.
    pub validation_mode: OnlineValidationMode,
    /// Whether A1 was selected for the protected build.
    pub a1_selected: bool,
    /// Whether A2 was selected for the protected build.
    pub a2_selected: bool,
    /// Email verification state at bind time.
    pub email_verification: EmailVerification,
    /// Job that created/updated the binding, when it came
    /// from a protect run.
    pub source_job_id: Option<String>,
    /// First bound (unix seconds).
    pub created_at_unix: u64,
    /// Last updated (unix seconds).
    pub updated_at_unix: u64,
}

impl PackageBinding {
    /// Fixed-shape JSON document for the client/panel.
    #[must_use]
    pub fn to_json(&self) -> String {
        let document = serde_json::json!({
            "schema_version": crate::api::SERVER_API_SCHEMA_VERSION,
            "package_name": self.package_name,
            "owner_email": self.owner_email,
            "validation_mode": self.validation_mode.as_str(),
            "a1_selected": self.a1_selected,
            "a2_selected": self.a2_selected,
            "email_verification": {
                "status": self.email_verification.status,
                "reason": self.email_verification.reason,
            },
            "source_job_id": self.source_job_id,
            "created_at_unix": self.created_at_unix,
            "updated_at_unix": self.updated_at_unix,
        });
        let mut text = serde_json::to_string_pretty(&document)
            .unwrap_or_else(|_| unreachable!("binding serialization cannot fail"));
        text.push('\n');
        text
    }
}

/// A request to bind a package to its owner email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindRequest {
    /// Android package name.
    pub package_name: String,
    /// Owner email (normalized on store).
    pub owner_email: String,
    /// Validation mode chosen by whoever protects.
    pub validation_mode: OnlineValidationMode,
    /// Whether A1 was selected.
    pub a1_selected: bool,
    /// Whether A2 was selected.
    pub a2_selected: bool,
    /// Protect job id, when binding from a finished job.
    pub source_job_id: Option<String>,
}

/// The A2 threat kinds, exactly the Fase 1 panel kinds
/// (`shield-attestation::threat_report`). Anything else is
/// rejected, never bucketed into a wrong kind.
pub const THREAT_KINDS: [&str; 7] = [
    "root",
    "frida",
    "hooking",
    "memory_tamper",
    "app_modification",
    "debugger",
    "emulator",
];

/// One anonymized A2 event, exactly the Fase 1 schema:
/// kind, moment, app version code, anonymous device
/// fingerprint (SHA-256 hex or none), coalesced occurrence
/// count. No free-form field and no stable identifier exists
/// in this shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatEventRecord {
    /// One of [`THREAT_KINDS`].
    pub kind: String,
    /// First occurrence, unix milliseconds.
    pub occurred_at_unix_ms: u64,
    /// App version code that was attacked.
    pub app_version_code: u64,
    /// Anonymous fingerprint (64 lower-case hex) or `None`.
    pub device_fingerprint: Option<String>,
    /// Occurrences coalesced into this event (≥ 1).
    pub occurrences: u32,
}

/// One stored alert: the event plus the registry resolution
/// at ingest (package and owner), so the panel can answer
/// per owner/package without re-deriving anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAlert {
    /// Monotonic alert id within this server process.
    pub alert_id: u64,
    /// Package the event was reported for.
    pub package_name: String,
    /// Owner email resolved from the registry at ingest.
    pub owner_email: String,
    /// When the server received it (unix seconds).
    pub received_at_unix: u64,
    /// The anonymized event, verbatim.
    pub event: ThreatEventRecord,
}

impl StoredAlert {
    fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "alert_id": self.alert_id,
            "package_name": self.package_name,
            "kind": self.event.kind,
            "occurred_at_unix_ms": self.event.occurred_at_unix_ms,
            "app_version_code": self.event.app_version_code,
            "device_fingerprint": self.event.device_fingerprint,
            "occurrences": self.event.occurrences,
            "received_at_unix": self.received_at_unix,
        })
    }
}

/// Owner panel answer: aggregates plus the newest alerts.
/// Aggregates cover every stored alert for the owner (and
/// package filter); `alerts` is the bounded newest-first
/// page. No stable identifier or free-form field exists in
/// the document — the fingerprint is the Fase 1 anonymous
/// hash, shown so distinct devices can be counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertPanel {
    /// Owner the panel answers for.
    pub owner_email: String,
    /// Package filter, when given.
    pub package_name: Option<String>,
    /// Stored events matching.
    pub total_events: usize,
    /// Sum of coalesced occurrences matching.
    pub total_occurrences: u64,
    /// Events per threat kind (every kind present).
    pub by_kind: BTreeMap<String, usize>,
    /// Distinct anonymous fingerprints matching.
    pub distinct_device_fingerprints: usize,
    /// Earliest occurrence matching (unix ms).
    pub first_occurred_at_unix_ms: Option<u64>,
    /// Latest occurrence matching (unix ms).
    pub last_occurred_at_unix_ms: Option<u64>,
    /// Newest-first page of alerts.
    pub alerts: Vec<StoredAlert>,
}

impl AlertPanel {
    /// Fixed-shape JSON document for the panel client.
    #[must_use]
    pub fn to_json(&self) -> String {
        let document = serde_json::json!({
            "schema_version": crate::api::SERVER_API_SCHEMA_VERSION,
            "owner_email": self.owner_email,
            "package_name": self.package_name,
            "total_events": self.total_events,
            "total_occurrences": self.total_occurrences,
            "by_kind": self.by_kind,
            "distinct_device_fingerprints": self.distinct_device_fingerprints,
            "first_occurred_at_unix_ms": self.first_occurred_at_unix_ms,
            "last_occurred_at_unix_ms": self.last_occurred_at_unix_ms,
            "alerts": self.alerts.iter().map(StoredAlert::to_json_value).collect::<Vec<_>>(),
        });
        let mut text = serde_json::to_string_pretty(&document)
            .unwrap_or_else(|_| unreachable!("panel serialization cannot fail"));
        text.push('\n');
        text
    }
}

/// The A1 answer: whether A1 applied, the outcome, the exact
/// reason and the boot decision the Fase 1 client semantics
/// reach. A verdict is only ever `verified` / `manipulation`
/// / `rejected` / `expired` from a real verifier exchange;
/// every other outcome says exactly why no verdict exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationAnswer {
    /// Package the answer is for.
    pub package_name: String,
    /// Registry validation mode the answer resolved against.
    pub validation_mode: OnlineValidationMode,
    /// Whether A1 actually ran (verifier exchange happened).
    pub applied: bool,
    /// `verified`, `manipulation`, `rejected`, `expired`,
    /// `not_configured`, `not_applied_local_mode` or
    /// `not_applied_a1_not_selected`.
    pub outcome: &'static str,
    /// Stable reason code for non-verified outcomes.
    pub reason_code: Option<String>,
    /// Exact human-readable reason.
    pub message: String,
    /// Boot decision (`allow_verified`, `deny_manipulation`,
    /// `deny_rejected`, `allow_pending_verification`,
    /// `deny_online_without_verdict`, `allow_local`).
    pub boot_decision: &'static str,
    /// STRONG integrity achieved, when verified.
    pub strong_integrity: Option<bool>,
    /// HTTP status the transport answers.
    pub http_status: u16,
}

impl AttestationAnswer {
    /// Fixed-shape JSON document for the client.
    #[must_use]
    pub fn to_json(&self) -> String {
        let document = serde_json::json!({
            "schema_version": crate::api::SERVER_API_SCHEMA_VERSION,
            "package_name": self.package_name,
            "validation_mode": self.validation_mode.as_str(),
            "applied": self.applied,
            "outcome": self.outcome,
            "reason_code": self.reason_code,
            "message": self.message,
            "boot_decision": self.boot_decision,
            "strong_integrity": self.strong_integrity,
        });
        let mut text = serde_json::to_string_pretty(&document)
            .unwrap_or_else(|_| unreachable!("attestation answer serialization cannot fail"));
        text.push('\n');
        text
    }
}

#[derive(Debug, Default)]
struct RegistryInner {
    bindings: HashMap<String, PackageBinding>,
    alerts: Vec<StoredAlert>,
    next_alert_id: u64,
}

/// The package→email registry plus the alert store, in
/// memory (Grupo 1 queue precedent; restart loses both,
/// documented in `docs/SERVER.md`).
#[derive(Debug, Default)]
pub struct OnlineRegistry {
    inner: Mutex<RegistryInner>,
}

impl OnlineRegistry {
    fn lock(&self) -> std::sync::MutexGuard<'_, RegistryInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Bind (or re-bind to the same owner) a package.
    /// Returns the record and whether it was newly created.
    ///
    /// # Errors
    /// Malformed package/email exactly, or
    /// `package_already_bound` when a different owner holds
    /// the package — the reversible default while transfer
    /// is an open decision (see module docs). Nothing is
    /// overwritten on error.
    pub fn bind(
        &self,
        request: &BindRequest,
        email_verifier: &dyn EmailVerifier,
    ) -> Result<(PackageBinding, bool)> {
        let package_name = validate_package_name(&request.package_name)?;
        let owner_email = validate_owner_email(&request.owner_email)?;
        let mut inner = self.lock();
        if let Some(existing) = inner.bindings.get(&package_name) {
            if existing.owner_email != owner_email {
                return Err(ServerError::new(
                    "package_already_bound",
                    409,
                    format!(
                        "package {package_name} is already bound to a different owner email; \
                         transferring a package between owners is not implemented (open decision), \
                         so the existing binding was left untouched"
                    ),
                ));
            }
        }
        let now = now_unix();
        let created = !inner.bindings.contains_key(&package_name);
        let created_at_unix = inner
            .bindings
            .get(&package_name)
            .map_or(now, |existing| existing.created_at_unix);
        let binding = PackageBinding {
            package_name: package_name.clone(),
            owner_email: owner_email.clone(),
            validation_mode: request.validation_mode,
            a1_selected: request.a1_selected,
            a2_selected: request.a2_selected,
            email_verification: email_verifier.verify_email(&owner_email),
            source_job_id: request.source_job_id.clone(),
            created_at_unix,
            updated_at_unix: now,
        };
        inner.bindings.insert(package_name, binding.clone());
        Ok((binding, created))
    }

    /// Refuse early (at job submit) when a binding request
    /// would collide with a different owner, so a protect
    /// run is never wasted on a binding that cannot land.
    ///
    /// # Errors
    /// Malformed package/email, or `package_already_bound`.
    pub fn check_bindable(&self, package_name: &str, owner_email: &str) -> Result<()> {
        let package_name = validate_package_name(package_name)?;
        let owner_email = validate_owner_email(owner_email)?;
        let inner = self.lock();
        if let Some(existing) = inner.bindings.get(&package_name) {
            if existing.owner_email != owner_email {
                return Err(ServerError::new(
                    "package_already_bound",
                    409,
                    format!(
                        "package {package_name} is already bound to a different owner email; \
                         transferring a package between owners is not implemented (open decision)"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// One binding by package.
    ///
    /// # Errors
    /// `unknown_package` when nothing is bound under it.
    pub fn binding(&self, package_name: &str) -> Result<PackageBinding> {
        let inner = self.lock();
        inner
            .bindings
            .get(package_name)
            .cloned()
            .ok_or_else(|| unknown_package(package_name))
    }

    /// Every binding one owner holds, package-sorted.
    ///
    /// # Errors
    /// `unknown_owner` when the email holds no package.
    pub fn bindings_for_owner(&self, owner_email: &str) -> Result<Vec<PackageBinding>> {
        let owner_email = validate_owner_email(owner_email)?;
        let inner = self.lock();
        let mut bindings: Vec<PackageBinding> = inner
            .bindings
            .values()
            .filter(|binding| binding.owner_email == owner_email)
            .cloned()
            .collect();
        if bindings.is_empty() {
            return Err(ServerError::new(
                "unknown_owner",
                404,
                format!("no package is bound to owner email {owner_email}"),
            ));
        }
        bindings.sort_by(|a, b| a.package_name.cmp(&b.package_name));
        Ok(bindings)
    }

    /// Store one validated A2 batch against its registry
    /// record, all-or-nothing. Returns the alert ids.
    ///
    /// # Errors
    /// `unknown_package` (alerts resolve against the
    /// registry; an unbound package stores nothing) or
    /// `alert_store_full` at the configured cap — exact
    /// rejection, never a silent drop.
    pub fn store_alerts(
        &self,
        package_name: &str,
        events: Vec<ThreatEventRecord>,
        max_alerts_stored: usize,
    ) -> Result<Vec<u64>> {
        let mut inner = self.lock();
        let owner_email = inner
            .bindings
            .get(package_name)
            .map(|binding| binding.owner_email.clone())
            .ok_or_else(|| unknown_package(package_name))?;
        if inner.alerts.len().saturating_add(events.len()) > max_alerts_stored {
            return Err(ServerError::new(
                "alert_store_full",
                429,
                format!(
                    "alert store holds {} alerts; storing {} more would exceed the limit of {max_alerts_stored}",
                    inner.alerts.len(),
                    events.len()
                ),
            ));
        }
        let received_at_unix = now_unix();
        let mut ids = Vec::with_capacity(events.len());
        for event in events {
            inner.next_alert_id = inner.next_alert_id.saturating_add(1);
            let alert_id = inner.next_alert_id;
            ids.push(alert_id);
            inner.alerts.push(StoredAlert {
                alert_id,
                package_name: package_name.to_owned(),
                owner_email: owner_email.clone(),
                received_at_unix,
                event,
            });
        }
        Ok(ids)
    }

    /// The owner panel: aggregates + newest-first page.
    ///
    /// # Errors
    /// `unknown_owner` when the email holds no package, or
    /// `unknown_package` when the package filter is not held
    /// by that owner.
    pub fn alert_panel(
        &self,
        owner_email: &str,
        package_name: Option<&str>,
        limit: usize,
    ) -> Result<AlertPanel> {
        let bindings = self.bindings_for_owner(owner_email)?;
        let owner_email = bindings[0].owner_email.clone();
        if let Some(package) = package_name {
            if !bindings
                .iter()
                .any(|binding| binding.package_name == package)
            {
                return Err(ServerError::new(
                    "unknown_package",
                    404,
                    format!("package {package} is not bound to owner email {owner_email}"),
                ));
            }
        }
        let inner = self.lock();
        let matching: Vec<&StoredAlert> = inner
            .alerts
            .iter()
            .filter(|alert| alert.owner_email == owner_email)
            .filter(|alert| package_name.is_none_or(|package| alert.package_name == package))
            .collect();
        let mut by_kind: BTreeMap<String, usize> = THREAT_KINDS
            .iter()
            .map(|kind| ((*kind).to_owned(), 0))
            .collect();
        let mut fingerprints = BTreeSet::new();
        let mut total_occurrences = 0_u64;
        let mut first: Option<u64> = None;
        let mut last: Option<u64> = None;
        for alert in &matching {
            *by_kind.entry(alert.event.kind.clone()).or_insert(0) += 1;
            if let Some(fingerprint) = &alert.event.device_fingerprint {
                fingerprints.insert(fingerprint.clone());
            }
            total_occurrences =
                total_occurrences.saturating_add(u64::from(alert.event.occurrences));
            first = Some(first.map_or(alert.event.occurred_at_unix_ms, |value| {
                value.min(alert.event.occurred_at_unix_ms)
            }));
            last = Some(last.map_or(alert.event.occurred_at_unix_ms, |value| {
                value.max(alert.event.occurred_at_unix_ms)
            }));
        }
        let alerts: Vec<StoredAlert> = matching
            .iter()
            .rev()
            .take(limit)
            .map(|alert| (*alert).clone())
            .collect();
        Ok(AlertPanel {
            owner_email,
            package_name: package_name.map(str::to_owned),
            total_events: matching.len(),
            total_occurrences,
            by_kind,
            distinct_device_fingerprints: fingerprints.len(),
            first_occurred_at_unix_ms: first,
            last_occurred_at_unix_ms: last,
            alerts,
        })
    }
}

impl OnlineRegistry {
    /// Snapshot bindings + alerts for persistence
    /// ([`crate::persist`]).
    #[must_use]
    pub fn export_state(
        &self,
    ) -> (
        Vec<crate::persist::PersistedBinding>,
        Vec<crate::persist::PersistedAlert>,
        u64,
    ) {
        let inner = self.lock();
        let bindings = inner
            .bindings
            .values()
            .map(|binding| crate::persist::PersistedBinding {
                package_name: binding.package_name.clone(),
                owner_email: binding.owner_email.clone(),
                validation_mode: binding.validation_mode.as_str().to_owned(),
                a1_selected: binding.a1_selected,
                a2_selected: binding.a2_selected,
                email_verification_status: binding.email_verification.status.to_owned(),
                email_verification_reason: binding.email_verification.reason.clone(),
                source_job_id: binding.source_job_id.clone(),
                created_at_unix: binding.created_at_unix,
                updated_at_unix: binding.updated_at_unix,
            })
            .collect();
        let alerts = inner
            .alerts
            .iter()
            .map(|alert| crate::persist::PersistedAlert {
                alert_id: alert.alert_id,
                package_name: alert.package_name.clone(),
                owner_email: alert.owner_email.clone(),
                received_at_unix: alert.received_at_unix,
                kind: alert.event.kind.clone(),
                occurred_at_unix_ms: alert.event.occurred_at_unix_ms,
                app_version_code: alert.event.app_version_code,
                device_fingerprint: alert.event.device_fingerprint.clone(),
                occurrences: alert.event.occurrences,
            })
            .collect();
        (bindings, alerts, inner.next_alert_id)
    }

    /// Restore a persisted snapshot at startup. Unknown
    /// enum strings refuse exactly (corrupt state must not
    /// silently become a different registry).
    ///
    /// # Errors
    /// Exact corrupt-state reason.
    pub fn import_state(
        &self,
        bindings: Vec<crate::persist::PersistedBinding>,
        alerts: Vec<crate::persist::PersistedAlert>,
        next_alert_id: u64,
    ) -> Result<()> {
        let mut inner = self.lock();
        for binding in bindings {
            let status: &'static str = match binding.email_verification_status.as_str() {
                "verified" => "verified",
                "unverified" => "unverified",
                other => {
                    return Err(ServerError::invalid_config(format!(
                        "persisted binding for {} has unknown email verification status '{other}'",
                        binding.package_name
                    )))
                }
            };
            inner.bindings.insert(
                binding.package_name.clone(),
                PackageBinding {
                    package_name: binding.package_name,
                    owner_email: binding.owner_email,
                    validation_mode: OnlineValidationMode::parse(&binding.validation_mode)
                        .map_err(|error| {
                            ServerError::invalid_config(format!(
                                "persisted state is corrupt: {}",
                                error.message
                            ))
                        })?,
                    a1_selected: binding.a1_selected,
                    a2_selected: binding.a2_selected,
                    email_verification: EmailVerification {
                        status,
                        reason: binding.email_verification_reason,
                    },
                    source_job_id: binding.source_job_id,
                    created_at_unix: binding.created_at_unix,
                    updated_at_unix: binding.updated_at_unix,
                },
            );
        }
        inner.alerts = alerts
            .into_iter()
            .map(|alert| StoredAlert {
                alert_id: alert.alert_id,
                package_name: alert.package_name,
                owner_email: alert.owner_email,
                received_at_unix: alert.received_at_unix,
                event: ThreatEventRecord {
                    kind: alert.kind,
                    occurred_at_unix_ms: alert.occurred_at_unix_ms,
                    app_version_code: alert.app_version_code,
                    device_fingerprint: alert.device_fingerprint,
                    occurrences: alert.occurrences,
                },
            })
            .collect();
        inner.next_alert_id = next_alert_id;
        Ok(())
    }
}

fn unknown_package(package_name: &str) -> ServerError {
    ServerError::new(
        "unknown_package",
        404,
        format!(
            "package {package_name} is not bound to any owner email on this server; \
             protect it with a binding (or bind it) before online validation or threat reports resolve"
        ),
    )
}

/// Android package name shape: dot-separated segments of
/// letters/digits/underscore, each starting with a letter,
/// at least two segments. Exact rejection, never repaired.
///
/// # Errors
/// `malformed_request` naming the exact defect.
pub fn validate_package_name(package_name: &str) -> Result<String> {
    let malformed = |reason: &str| {
        ServerError::malformed(format!(
            "package_name '{package_name}' is invalid: {reason}"
        ))
    };
    if package_name.is_empty() || package_name.len() > 255 {
        return Err(malformed("must be 1-255 characters"));
    }
    let segments: Vec<&str> = package_name.split('.').collect();
    if segments.len() < 2 {
        return Err(malformed(
            "must contain at least two dot-separated segments",
        ));
    }
    for segment in segments {
        if segment.is_empty() {
            return Err(malformed("segments must not be empty"));
        }
        if !segment
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
        {
            return Err(malformed("each segment must start with a letter"));
        }
        if !segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(malformed(
                "segments may only contain letters, digits and underscore",
            ));
        }
    }
    Ok(package_name.to_owned())
}

/// Owner email shape: one `@`, non-empty local part, dotted
/// domain, no whitespace. Normalized to lowercase. This is
/// a shape check only — ownership proof is the
/// [`EmailVerifier`] hook, never assumed from shape.
///
/// # Errors
/// `malformed_request` naming the exact defect.
pub fn validate_owner_email(email: &str) -> Result<String> {
    let malformed =
        |reason: &str| ServerError::malformed(format!("owner_email is invalid: {reason}"));
    let email = email.trim().to_ascii_lowercase();
    if email.is_empty() || email.len() > 254 {
        return Err(malformed("must be 1-254 characters"));
    }
    if email.chars().any(char::is_whitespace) {
        return Err(malformed("must not contain whitespace"));
    }
    let mut parts = email.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(malformed("must contain exactly one @"));
    };
    if local.is_empty() || local.starts_with('.') || local.ends_with('.') {
        return Err(malformed("local part is malformed"));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|label| label.is_empty()) {
        return Err(malformed("domain must be dotted and non-empty"));
    }
    if !domain
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(malformed(
            "domain may only contain letters, digits, dot and hyphen",
        ));
    }
    Ok(email)
}

/// Package→owner binding as a protect submission carries
/// it. Validation mode and A1/A2 selection are filled from
/// the job's resolved selection by the queue, never claimed
/// separately by the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageBindingRequest {
    /// Android package name being protected.
    pub package_name: String,
    /// Owner email the package binds to on success.
    pub owner_email: String,
}
