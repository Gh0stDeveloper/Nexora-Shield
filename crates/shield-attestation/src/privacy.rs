use crate::server::AttestationRequest;
use crate::threat_report::ThreatEvent;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyDataCategory {
    ApplicationId,
    BuildId,
    FeatureName,
    NormalizedRisk,
    ProviderId,
    OpaqueAttestationToken,
    SessionChallenge,
    /// Fase 1 Grupo 6 (A2) panel fields: what fired.
    ThreatKind,
    /// When it fired (unix ms).
    EventTime,
    /// App version code that was attacked.
    AppVersion,
    /// Anonymous device fingerprint: a SHA-256 hash, never a
    /// raw identifier. Pseudonymous by design (the panel
    /// counts distinct devices), app-scoped, and irreversible.
    AnonymousDeviceHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyAuditReport {
    pub categories: BTreeSet<PrivacyDataCategory>,
    pub raw_attestation_token_bytes: usize,
    pub free_form_device_metadata_fields: usize,
    pub stable_device_identifier_fields: usize,
}

impl PrivacyAuditReport {
    #[must_use]
    pub fn uses_minimal_request_shape(&self) -> bool {
        self.free_form_device_metadata_fields == 0 && self.stable_device_identifier_fields == 0
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PrivacyAudit;

impl PrivacyAudit {
    #[must_use]
    pub fn inspect_request(request: &AttestationRequest) -> PrivacyAuditReport {
        let categories = BTreeSet::from([
            PrivacyDataCategory::ApplicationId,
            PrivacyDataCategory::BuildId,
            PrivacyDataCategory::FeatureName,
            PrivacyDataCategory::NormalizedRisk,
            PrivacyDataCategory::ProviderId,
            PrivacyDataCategory::OpaqueAttestationToken,
            PrivacyDataCategory::SessionChallenge,
        ]);

        PrivacyAuditReport {
            categories,
            raw_attestation_token_bytes: request.evidence.token.len(),
            free_form_device_metadata_fields: 0,
            stable_device_identifier_fields: 0,
        }
    }

    /// Audit one A2 threat event (Fase 1 Grupo 6): the event
    /// type carries only panel fields — kind, moment, app
    /// version, anonymous hash — so there is no free-form
    /// metadata and no stable raw identifier to report. The
    /// fingerprint counts as an anonymous hash category, not
    /// an identifier field: the raw device id is hashed at
    /// collection and never stored.
    #[must_use]
    pub fn inspect_threat_event(event: &ThreatEvent) -> PrivacyAuditReport {
        let mut categories = BTreeSet::from([
            PrivacyDataCategory::ThreatKind,
            PrivacyDataCategory::EventTime,
            PrivacyDataCategory::AppVersion,
        ]);
        if event.device_fingerprint.is_some() {
            categories.insert(PrivacyDataCategory::AnonymousDeviceHash);
        }
        PrivacyAuditReport {
            categories,
            raw_attestation_token_bytes: 0,
            free_form_device_metadata_fields: 0,
            stable_device_identifier_fields: 0,
        }
    }
}
