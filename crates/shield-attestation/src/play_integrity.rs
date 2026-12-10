//! Play Integrity verdict interface — round 10, phase G.
//!
//! The provider is Play Integrity (Pedro's G0 decision, 2026-12-04).
//! This module is the **server-side interface** for that provider:
//! it decodes the verdict Google returns and evaluates it against
//! the server challenge and the phase-G verdict policy. It is pure
//! and network-free by design.
//!
//! # What lives here — and what does not
//!
//! The real verification runs on Pedro's server, outside this
//! repository, in two steps:
//!
//! 1. **Decode.** The server calls Google's
//!    `playintegrity.googleapis.com/v1/{package}:decodeIntegrityToken`
//!    with its service-account credential and the integrity token
//!    the device sent. That HTTP call — and the credential — live
//!    only on the server, never in this repo, never in the APK.
//! 2. **Evaluate.** The decoded `tokenPayloadExternal` JSON is
//!    checked here: [`PlayIntegrityVerdict::from_decoded_json`]
//!    parses it, [`PlayIntegrityVerdictPolicy::evaluate`] applies
//!    the required fields and levels.
//!
//! [`PlayIntegrityEvidenceVerifier`] implements the crate's
//! [`AttestationEvidenceVerifier`](crate::AttestationEvidenceVerifier)
//! trait over a token that already holds the **decoded** verdict
//! JSON — that is the seam the server wires after step 1. A raw
//! JWT straight from the device is rejected, never decoded here:
//! this crate holds no Google key and performs no provider
//! decoding. The HMAC stub (`SampleHmacEvidenceAuthenticator`)
//! stays the test double for the full round-trip; it is not a
//! production verifier and nothing here promotes it to one.
//!
//! # Verdict policy defaults (phase G, G0)
//!
//! These are the defaults this round applies, recorded explicitly
//! (`PlayIntegrityVerdictPolicy::default`):
//!
//! * device: `MEETS_DEVICE_INTEGRITY` is **required**;
//!   `MEETS_BASIC_INTEGRITY` alone is rejected. `MEETS_STRONG_INTEGRITY`
//!   is **not** required (hardware-backed attestation is not
//!   universal; requiring it would shrink coverage to Strong-only
//!   devices).
//! * app: `PLAY_RECOGNIZED` is **required**.
//! * account: `LICENSED` is **not** required by default (free apps
//!   have no licence to check; a paid app opts in with
//!   [`PlayIntegrityVerdictPolicy::require_licensed`]).
//! * binding is always enforced, never optional: the verdict's
//!   package must equal the challenge's `application_id`, its nonce
//!   must equal [`play_integrity_nonce`] of the challenge nonce,
//!   and its timestamp must fall inside the challenge validity
//!   window.
//!
//! # Offline behaviour (phase G, G0)
//!
//! There is no offline pass: without the server round-trip there
//! is no verdict, and a function that requires verified attestation
//! is denied (`OfflineAction::Deny` for attestation-gated
//! features). The build-time stage fails closed the same way —
//! no network, no promotion, no APK. The global
//! `OfflinePolicy::default_action` (`Degrade`) is unchanged for
//! features that do not require attestation.
//!
//! # Service-account keys (phase G, G0)
//!
//! Rotation default: **90 days**
//! ([`SERVICE_ACCOUNT_KEY_ROTATION_DAYS`]). Rotation is
//! operational — it happens on Pedro's server (create a new key,
//! update the server, delete the old one) — and this crate cannot
//! enforce it; the constant records the recommended default so the
//! server setup has one number to follow. Keys never enter this
//! repo.

use crate::attestation::{
    AttestationEvidence, AttestationEvidenceVerifier, AttestationVerdict, AttestationVerification,
};
use crate::error::{AttestationError, Result};
use crate::session::AttestationChallenge;
use serde::Deserialize;

/// Provider name carried by Play Integrity evidence and verdicts.
pub const PLAY_INTEGRITY_PROVIDER: &str = "play-integrity";

/// Recommended service-account key rotation, in days (phase G, G0).
///
/// Operational default only: the rotation itself happens on Pedro's
/// server, outside this repo. Recorded here so the server setup
/// follows one number instead of an unwritten habit.
pub const SERVICE_ACCOUNT_KEY_ROTATION_DAYS: u32 = 90;

/// The nonce the client sends to Play Integrity for one challenge.
///
/// The Classic request takes a nonce string; the design binds the
/// server challenge to it, so the nonce is the challenge's 32-byte
/// nonce encoded as base64url without padding (43 characters, inside
/// Play Integrity's 16–500 character window). The server recomputes
/// this exact string from the challenge and requires the verdict to
/// carry it back, so a token minted for another challenge cannot be
/// replayed into this one.
#[must_use]
pub fn play_integrity_nonce(challenge: &AttestationChallenge) -> String {
    base64url_nopad(challenge.nonce.as_bytes())
}

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_nopad(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64URL_ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(BASE64URL_ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(BASE64URL_ALPHABET[(triple >> 6) as usize & 0x3f] as char);
        }
        if chunk.len() > 2 {
            out.push(BASE64URL_ALPHABET[triple as usize & 0x3f] as char);
        }
    }
    out
}

/// A decoded Play Integrity verdict: the `tokenPayloadExternal`
/// object Google returns from `decodeIntegrityToken`.
///
/// Only the fields the policy decides on are carried; unknown
/// fields are ignored so a future Google addition does not break
/// decoding. `versionCode` is deliberately not carried: the policy
/// never decides on it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PlayIntegrityVerdict {
    /// `requestDetails.requestPackageName`.
    pub request_package_name: String,
    /// `requestDetails.timestampMillis` (string or number in JSON).
    #[serde(deserialize_with = "de_u64_string_or_number")]
    pub request_timestamp_millis: u64,
    /// `requestDetails.nonce`: the nonce the client sent, echoed back.
    pub request_nonce: String,
    /// `appIntegrity.appRecognitionVerdict`: `PLAY_RECOGNIZED`,
    /// `UNRECOGNIZED_VERSION` or `UNEVALUATED`.
    pub app_recognition_verdict: String,
    /// `appIntegrity.packageName`.
    pub app_package_name: String,
    /// `appIntegrity.certificateSha256Digest` (may be absent).
    #[serde(default)]
    pub app_certificate_sha256_digests: Vec<String>,
    /// `deviceIntegrity.deviceRecognitionVerdict` (may be absent, which
    /// means no device verdict was produced).
    #[serde(default)]
    pub device_recognition_verdicts: Vec<String>,
    /// `accountDetails.appLicensingVerdict` (absent for apps without a
    /// Play licence to check, e.g. free apps).
    pub app_licensing_verdict: Option<String>,
}

fn de_u64_string_or_number<'de, D>(deserializer: D) -> std::result::Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct U64Visitor;
    impl serde::de::Visitor<'_> for U64Visitor {
        type Value = u64;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a u64 as a JSON number or a decimal string")
        }
        fn visit_u64<E>(self, value: u64) -> std::result::Result<u64, E> {
            Ok(value)
        }
        fn visit_i64<E>(self, value: i64) -> std::result::Result<u64, E>
        where
            E: serde::de::Error,
        {
            u64::try_from(value).map_err(|_| E::custom("negative timestampMillis"))
        }
        fn visit_str<E>(self, value: &str) -> std::result::Result<u64, E>
        where
            E: serde::de::Error,
        {
            value.parse::<u64>().map_err(E::custom)
        }
    }
    deserializer.deserialize_any(U64Visitor)
}

#[derive(Debug, Deserialize)]
struct DecodedTokenResponse {
    #[serde(rename = "tokenPayloadExternal")]
    token_payload_external: TokenPayloadExternal,
}

#[derive(Debug, Deserialize)]
struct TokenPayloadExternal {
    #[serde(rename = "requestDetails")]
    request_details: RequestDetails,
    #[serde(rename = "appIntegrity")]
    app_integrity: AppIntegrity,
    #[serde(rename = "deviceIntegrity", default)]
    device_integrity: DeviceIntegrity,
    #[serde(rename = "accountDetails", default)]
    account_details: Option<AccountDetails>,
}

#[derive(Debug, Deserialize)]
struct RequestDetails {
    #[serde(rename = "requestPackageName")]
    request_package_name: String,
    #[serde(
        rename = "timestampMillis",
        deserialize_with = "de_u64_string_or_number"
    )]
    timestamp_millis: u64,
    #[serde(rename = "nonce")]
    nonce: String,
}

#[derive(Debug, Deserialize)]
struct AppIntegrity {
    #[serde(rename = "appRecognitionVerdict")]
    app_recognition_verdict: String,
    #[serde(rename = "packageName")]
    package_name: String,
    #[serde(rename = "certificateSha256Digest", default)]
    certificate_sha256_digest: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct DeviceIntegrity {
    #[serde(rename = "deviceRecognitionVerdict", default)]
    device_recognition_verdict: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AccountDetails {
    #[serde(rename = "appLicensingVerdict")]
    app_licensing_verdict: Option<String>,
}

impl PlayIntegrityVerdict {
    /// Parse the decoded `decodeIntegrityToken` response JSON.
    ///
    /// The input is the whole response object (`{"tokenPayloadExternal":
    /// {...}}`), as produced by the server-side decode step. A raw
    /// JWT from the device is not this shape and is rejected.
    ///
    /// # Errors
    ///
    /// Returns `EvidenceRejected` when the bytes are not valid JSON
    /// or the payload is missing a field the policy needs.
    pub fn from_decoded_json(json: &[u8]) -> Result<Self> {
        let response: DecodedTokenResponse = serde_json::from_slice(json).map_err(|error| {
            AttestationError::EvidenceRejected(format!(
                "play integrity verdict payload is not valid JSON: {error}"
            ))
        })?;
        let payload = response.token_payload_external;
        Ok(Self {
            request_package_name: payload.request_details.request_package_name,
            request_timestamp_millis: payload.request_details.timestamp_millis,
            request_nonce: payload.request_details.nonce,
            app_recognition_verdict: payload.app_integrity.app_recognition_verdict,
            app_package_name: payload.app_integrity.package_name,
            app_certificate_sha256_digests: payload.app_integrity.certificate_sha256_digest,
            device_recognition_verdicts: payload.device_integrity.device_recognition_verdict,
            app_licensing_verdict: payload
                .account_details
                .and_then(|details| details.app_licensing_verdict),
        })
    }
}

/// Which Play Integrity verdict fields and levels the server
/// requires (phase G, G0 defaults — see the module docs).
///
/// Binding (package, nonce, timestamp window) is always enforced
/// and is not a field of this policy: it cannot be relaxed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlayIntegrityVerdictPolicy {
    /// Require `MEETS_DEVICE_INTEGRITY` in `deviceRecognitionVerdict`.
    /// Default: true — `MEETS_BASIC_INTEGRITY` alone is rejected.
    pub require_device_integrity: bool,
    /// Require `MEETS_STRONG_INTEGRITY` as well. Default: false.
    pub require_strong_integrity: bool,
    /// Require `PLAY_RECOGNIZED` in `appRecognitionVerdict`.
    /// Default: true.
    pub require_app_recognized: bool,
    /// Require `LICENSED` in `appLicensingVerdict`. Default: false
    /// (free apps have no licence to check).
    pub require_licensed: bool,
}

impl Default for PlayIntegrityVerdictPolicy {
    fn default() -> Self {
        Self {
            require_device_integrity: true,
            require_strong_integrity: false,
            require_app_recognized: true,
            require_licensed: false,
        }
    }
}

impl PlayIntegrityVerdictPolicy {
    /// The checks `evaluate` reports, in order, for a verified verdict.
    pub const CHECKS: [&'static str; 5] = [
        "challenge_validity",
        "request_binding",
        "app_integrity",
        "device_integrity",
        "account_details",
    ];

    /// Evaluate one decoded verdict against the challenge and this policy.
    ///
    /// Fail-closed: any failed check is an `Err(AttestationError)`,
    /// never a partial `Rejected` verdict with a half-filled check
    /// list (DESIGN.md §4).
    ///
    /// # Errors
    ///
    /// Returns the exact rejection reason: expired or not-yet-valid
    /// challenge, package/nonce/timestamp binding mismatch, or a
    /// verdict field below the required level.
    pub fn evaluate(
        &self,
        verdict: &PlayIntegrityVerdict,
        challenge: &AttestationChallenge,
        now_unix_ms: u64,
    ) -> Result<AttestationVerification> {
        challenge.validate_at(now_unix_ms)?;

        if verdict.request_package_name != challenge.application_id
            || verdict.app_package_name != challenge.application_id
        {
            return Err(AttestationError::EvidenceRejected(
                "play integrity token package does not match the challenge application id".into(),
            ));
        }
        if verdict.request_nonce != play_integrity_nonce(challenge) {
            return Err(AttestationError::EvidenceRejected(
                "play integrity token nonce does not match the challenge nonce".into(),
            ));
        }
        if verdict.request_timestamp_millis < challenge.issued_unix_ms
            || verdict.request_timestamp_millis > challenge.expires_unix_ms
        {
            return Err(AttestationError::EvidenceRejected(
                "play integrity token timestamp is outside the challenge validity window".into(),
            ));
        }

        if self.require_app_recognized && verdict.app_recognition_verdict != "PLAY_RECOGNIZED" {
            return Err(AttestationError::EvidenceRejected(format!(
                "play integrity app verdict is '{}': app recognition required 'PLAY_RECOGNIZED'",
                verdict.app_recognition_verdict
            )));
        }

        if self.require_device_integrity
            && !verdict
                .device_recognition_verdicts
                .iter()
                .any(|verdict| verdict == "MEETS_DEVICE_INTEGRITY")
        {
            return Err(AttestationError::EvidenceRejected(format!(
                "play integrity device verdicts [{}] do not include 'MEETS_DEVICE_INTEGRITY'",
                verdict.device_recognition_verdicts.join(", ")
            )));
        }
        if self.require_strong_integrity
            && !verdict
                .device_recognition_verdicts
                .iter()
                .any(|verdict| verdict == "MEETS_STRONG_INTEGRITY")
        {
            return Err(AttestationError::EvidenceRejected(format!(
                "play integrity device verdicts [{}] do not include 'MEETS_STRONG_INTEGRITY'",
                verdict.device_recognition_verdicts.join(", ")
            )));
        }

        if self.require_licensed && verdict.app_licensing_verdict.as_deref() != Some("LICENSED") {
            return Err(AttestationError::EvidenceRejected(format!(
                "play integrity licensing verdict is '{}': licensed app required",
                verdict
                    .app_licensing_verdict
                    .as_deref()
                    .unwrap_or("<absent>")
            )));
        }

        Ok(AttestationVerification {
            provider: PLAY_INTEGRITY_PROVIDER.to_owned(),
            verdict: AttestationVerdict::Verified,
            reason_code: "play_integrity_verified".to_owned(),
            // What the device achieved, reported independently of
            // whether this policy required it: the graph's STRONG
            // gate reads this field. A verdict with only
            // MEETS_DEVICE_INTEGRITY reports `false` here and still
            // verifies under the default policy.
            strong_integrity: verdict
                .device_recognition_verdicts
                .iter()
                .any(|verdict| verdict == "MEETS_STRONG_INTEGRITY"),
            checks: Self::CHECKS.iter().map(ToString::to_string).collect(),
            verified_at_unix_ms: now_unix_ms,
        })
    }
}

/// Server-side Play Integrity verifier over an already-decoded verdict.
///
/// This implements `AttestationEvidenceVerifier` so the server flow
/// (`SampleRemotePolicyServer`: register → consume once → verify)
/// runs unchanged for Play Integrity. The evidence token must hold
/// the decoded `tokenPayloadExternal` JSON produced by the server's
/// `decodeIntegrityToken` call; a raw JWT is rejected. The HTTP
/// decode step and the service-account credential live on Pedro's
/// server, outside this repo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlayIntegrityEvidenceVerifier {
    /// The verdict policy this verifier enforces.
    pub policy: PlayIntegrityVerdictPolicy,
}

impl PlayIntegrityEvidenceVerifier {
    /// Build a verifier with the phase-G default policy.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            policy: PlayIntegrityVerdictPolicy {
                require_device_integrity: true,
                require_strong_integrity: false,
                require_app_recognized: true,
                require_licensed: false,
            },
        }
    }

    /// Build a verifier with an explicit policy.
    #[must_use]
    pub const fn with_policy(policy: PlayIntegrityVerdictPolicy) -> Self {
        Self { policy }
    }
}

impl AttestationEvidenceVerifier for PlayIntegrityEvidenceVerifier {
    fn verify(
        &self,
        challenge: &AttestationChallenge,
        evidence: &AttestationEvidence,
        now_unix_ms: u64,
    ) -> Result<AttestationVerification> {
        challenge.validate_at(now_unix_ms)?;
        evidence.validate_binding(challenge)?;
        if evidence.provider != PLAY_INTEGRITY_PROVIDER {
            return Err(AttestationError::InvalidProvider);
        }
        let verdict = PlayIntegrityVerdict::from_decoded_json(&evidence.token).map_err(|error| {
            // A raw JWT (or any non-JSON token) lands here: the server
            // must decode it with decodeIntegrityToken first. Keep the
            // parse detail after the exact reason.
            AttestationError::EvidenceRejected(format!(
                "play integrity token is not a decoded verdict payload; the server must call decodeIntegrityToken first ({error})"
            ))
        })?;
        let verification = self.policy.evaluate(&verdict, challenge, now_unix_ms)?;
        let mut checks = vec![
            "challenge_validity".to_owned(),
            "evidence_binding".to_owned(),
            "provider_match".to_owned(),
            "token_decoded".to_owned(),
        ];
        checks.extend(verification.checks.iter().skip(1).cloned());
        Ok(AttestationVerification {
            checks,
            ..verification
        })
    }
}

/// Re-exported so callers that drive the challenge flow use the same
/// TTL bounds the session module enforces: 120 s by default, 10 min
/// maximum (phase G, G0 — unchanged from round 9).
pub use crate::session::DEFAULT_CHALLENGE_TTL_MS as PLAY_INTEGRITY_DEFAULT_CHALLENGE_TTL_MS;
pub use crate::session::MAX_CHALLENGE_TTL_MS as PLAY_INTEGRITY_MAX_CHALLENGE_TTL_MS;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::session::{
        ChallengeDeriver, SessionId, DEFAULT_CHALLENGE_TTL_MS, MAX_CHALLENGE_TTL_MS,
    };
    use crate::AttestationChallenge;

    fn challenge() -> AttestationChallenge {
        AttestationChallenge {
            application_id: "dev.nexora.runtime".to_owned(),
            build_id: "shield-0123456789abcdef".to_owned(),
            purpose: "production-attestation".to_owned(),
            session_id: SessionId([7; 16]),
            nonce: crate::ChallengeNonce([9; 32]),
            issued_unix_ms: 1_700_000_000_000,
            expires_unix_ms: 1_700_000_120_000,
        }
    }

    fn verdict_json(nonce: &str, timestamp_ms: u64) -> String {
        format!(
            r#"{{"tokenPayloadExternal":{{"requestDetails":{{"requestPackageName":"dev.nexora.runtime","timestampMillis":"{timestamp_ms}","nonce":"{nonce}"}},"appIntegrity":{{"appRecognitionVerdict":"PLAY_RECOGNIZED","packageName":"dev.nexora.runtime","certificateSha256Digest":["AA:BB"],"versionCode":"1"}},"deviceIntegrity":{{"deviceRecognitionVerdict":["MEETS_BASIC_INTEGRITY","MEETS_DEVICE_INTEGRITY"]}},"accountDetails":{{"appLicensingVerdict":"UNLICENSED"}}}}}}"#
        )
    }

    #[test]
    fn nonce_is_43_url_safe_chars_for_a_32_byte_nonce() {
        let nonce = play_integrity_nonce(&challenge());
        assert_eq!(
            nonce.len(),
            43,
            "32 bytes base64url without padding is 43 chars"
        );
        assert!(
            nonce
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "nonce must be URL-safe base64: {nonce}"
        );
        assert!(!nonce.contains('=') && !nonce.contains('+') && !nonce.contains('/'));
    }

    #[test]
    fn default_policy_requires_device_and_recognized_app_only() {
        let policy = PlayIntegrityVerdictPolicy::default();
        assert!(policy.require_device_integrity);
        assert!(!policy.require_strong_integrity);
        assert!(policy.require_app_recognized);
        assert!(!policy.require_licensed);
    }

    #[test]
    fn valid_verdict_verifies_with_the_full_check_list() -> Result<()> {
        let challenge = challenge();
        let json = verdict_json(&play_integrity_nonce(&challenge), 1_700_000_050_000);
        let verdict = PlayIntegrityVerdict::from_decoded_json(json.as_bytes())?;
        let verification = PlayIntegrityVerdictPolicy::default().evaluate(
            &verdict,
            &challenge,
            1_700_000_060_000,
        )?;
        assert_eq!(verification.verdict, AttestationVerdict::Verified);
        assert_eq!(verification.provider, "play-integrity");
        assert_eq!(verification.reason_code, "play_integrity_verified");
        assert_eq!(
            verification.checks,
            vec![
                "challenge_validity",
                "request_binding",
                "app_integrity",
                "device_integrity",
                "account_details",
            ]
        );
        Ok(())
    }

    #[test]
    fn basic_integrity_alone_is_rejected() {
        let challenge = challenge();
        let json = verdict_json(&play_integrity_nonce(&challenge), 1_700_000_050_000).replace(
            r#""MEETS_BASIC_INTEGRITY","MEETS_DEVICE_INTEGRITY""#,
            r#""MEETS_BASIC_INTEGRITY""#,
        );
        let verdict = PlayIntegrityVerdict::from_decoded_json(json.as_bytes()).unwrap();
        let result =
            PlayIntegrityVerdictPolicy::default().evaluate(&verdict, &challenge, 1_700_000_060_000);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("MEETS_DEVICE_INTEGRITY"));
    }

    #[test]
    fn strong_integrity_is_not_required_by_default() -> Result<()> {
        let challenge = challenge();
        let json = verdict_json(&play_integrity_nonce(&challenge), 1_700_000_050_000);
        let verdict = PlayIntegrityVerdict::from_decoded_json(json.as_bytes())?;
        let verification = PlayIntegrityVerdictPolicy::default().evaluate(
            &verdict,
            &challenge,
            1_700_000_060_000,
        )?;
        assert_eq!(verification.verdict, AttestationVerdict::Verified);
        assert!(
            !verification.strong_integrity,
            "a DEVICE-only verdict reports no STRONG level"
        );
        Ok(())
    }

    #[test]
    fn strong_verdict_reports_strong_integrity_under_both_policies() -> Result<()> {
        let challenge = challenge();
        let json = verdict_json(&play_integrity_nonce(&challenge), 1_700_000_050_000).replace(
            r#""MEETS_BASIC_INTEGRITY","MEETS_DEVICE_INTEGRITY""#,
            r#""MEETS_BASIC_INTEGRITY","MEETS_DEVICE_INTEGRITY","MEETS_STRONG_INTEGRITY""#,
        );
        let verdict = PlayIntegrityVerdict::from_decoded_json(json.as_bytes())?;
        for policy in [
            PlayIntegrityVerdictPolicy::default(),
            PlayIntegrityVerdictPolicy {
                require_strong_integrity: true,
                ..PlayIntegrityVerdictPolicy::default()
            },
        ] {
            let verification = policy.evaluate(&verdict, &challenge, 1_700_000_060_000)?;
            assert_eq!(verification.verdict, AttestationVerdict::Verified);
            assert!(
                verification.strong_integrity,
                "a STRONG verdict must report strong_integrity=true"
            );
        }
        Ok(())
    }

    #[test]
    fn virtual_only_verdict_is_rejected_by_both_policies() {
        let challenge = challenge();
        let json = verdict_json(&play_integrity_nonce(&challenge), 1_700_000_050_000).replace(
            r#""MEETS_BASIC_INTEGRITY","MEETS_DEVICE_INTEGRITY""#,
            r#""MEETS_VIRTUAL_INTEGRITY""#,
        );
        let verdict = PlayIntegrityVerdict::from_decoded_json(json.as_bytes()).unwrap();
        for policy in [
            PlayIntegrityVerdictPolicy::default(),
            PlayIntegrityVerdictPolicy {
                require_strong_integrity: true,
                ..PlayIntegrityVerdictPolicy::default()
            },
        ] {
            let result = policy.evaluate(&verdict, &challenge, 1_700_000_060_000);
            assert!(result.is_err(), "an emulator verdict must never verify");
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("MEETS_DEVICE_INTEGRITY"));
        }
    }

    #[test]
    fn device_only_verdict_is_rejected_when_strong_is_required() {
        let challenge = challenge();
        let json = verdict_json(&play_integrity_nonce(&challenge), 1_700_000_050_000);
        let verdict = PlayIntegrityVerdict::from_decoded_json(json.as_bytes()).unwrap();
        let strict = PlayIntegrityVerdictPolicy {
            require_strong_integrity: true,
            ..PlayIntegrityVerdictPolicy::default()
        };
        let result = strict.evaluate(&verdict, &challenge, 1_700_000_060_000);
        assert!(
            result.is_err(),
            "DEVICE without STRONG must fail a STRONG policy"
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("MEETS_STRONG_INTEGRITY"));
    }

    #[test]
    fn unrecognized_app_is_rejected() {
        let challenge = challenge();
        let json = verdict_json(&play_integrity_nonce(&challenge), 1_700_000_050_000)
            .replace("PLAY_RECOGNIZED", "UNRECOGNIZED_VERSION");
        let verdict = PlayIntegrityVerdict::from_decoded_json(json.as_bytes()).unwrap();
        let result =
            PlayIntegrityVerdictPolicy::default().evaluate(&verdict, &challenge, 1_700_000_060_000);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("UNRECOGNIZED_VERSION"));
    }

    #[test]
    fn nonce_mismatch_is_rejected() {
        let challenge = challenge();
        let json = verdict_json(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            1_700_000_050_000,
        );
        let verdict = PlayIntegrityVerdict::from_decoded_json(json.as_bytes()).unwrap();
        let result =
            PlayIntegrityVerdictPolicy::default().evaluate(&verdict, &challenge, 1_700_000_060_000);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("nonce"));
    }

    #[test]
    fn timestamp_outside_the_challenge_window_is_rejected() {
        let challenge = challenge();
        let json = verdict_json(&play_integrity_nonce(&challenge), 1_700_000_200_000);
        let verdict = PlayIntegrityVerdict::from_decoded_json(json.as_bytes()).unwrap();
        let result =
            PlayIntegrityVerdictPolicy::default().evaluate(&verdict, &challenge, 1_700_000_060_000);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("timestamp"));
    }

    #[test]
    fn licensed_not_required_by_default_but_enforced_when_opted_in() -> Result<()> {
        let challenge = challenge();
        let json = verdict_json(&play_integrity_nonce(&challenge), 1_700_000_050_000);
        let verdict = PlayIntegrityVerdict::from_decoded_json(json.as_bytes())?;
        assert!(PlayIntegrityVerdictPolicy::default()
            .evaluate(&verdict, &challenge, 1_700_000_060_000)
            .is_ok());
        let strict = PlayIntegrityVerdictPolicy {
            require_licensed: true,
            ..PlayIntegrityVerdictPolicy::default()
        };
        let result = strict.evaluate(&verdict, &challenge, 1_700_000_060_000);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("UNLICENSED"));
        Ok(())
    }

    #[test]
    fn raw_jwt_is_rejected_not_decoded() {
        let challenge = challenge();
        let evidence = AttestationEvidence {
            provider: PLAY_INTEGRITY_PROVIDER.to_owned(),
            application_id: challenge.application_id.clone(),
            build_id: challenge.build_id.clone(),
            purpose: challenge.purpose.clone(),
            session_id: challenge.session_id,
            nonce: challenge.nonce,
            token: b"eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJHb29nbGUifQ.signature".to_vec(),
        };
        let result =
            PlayIntegrityEvidenceVerifier::new().verify(&challenge, &evidence, 1_700_000_060_000);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("decodeIntegrityToken"));
    }

    #[test]
    fn challenge_ttl_bounds_are_120s_default_10min_max() {
        assert_eq!(DEFAULT_CHALLENGE_TTL_MS, 120_000);
        assert_eq!(MAX_CHALLENGE_TTL_MS, 600_000);
        assert_eq!(PLAY_INTEGRITY_DEFAULT_CHALLENGE_TTL_MS, 120_000);
        assert_eq!(PLAY_INTEGRITY_MAX_CHALLENGE_TTL_MS, 600_000);
    }

    #[test]
    fn deriver_refuses_a_ttl_above_the_max() {
        let mut deriver = ChallengeDeriver::new([1; 32], [2; 16]);
        let result = deriver.issue(
            "dev.nexora.runtime",
            "shield-0123456789abcdef",
            "production-attestation",
            1_700_000_000_000,
            MAX_CHALLENGE_TTL_MS + 1,
        );
        assert!(matches!(result, Err(AttestationError::InvalidChallengeTtl)));
    }
}
