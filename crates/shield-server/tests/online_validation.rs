//! Fase 3 Grupo 2 — online validation server side tests.
//!
//! The Google verifier and the email hook are doubles: no
//! real network, no real credentials, no mail sent. The
//! Cloud project number below is a test fixture, not a real
//! project; production stays unconfigured until the operator
//! supplies their own number.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{protection_result_json, ModuleApplication, TransformModuleOutcome};
use nexora_shield_server::api::handle;
use nexora_shield_server::{
    AllowAllAuthorizer, EmailVerification, EmailVerifier, GoogleIntegrityVerifier, GoogleVerdict,
    GoogleVerdictKind, GoogleVerifyError, GoogleVerifyRequest, JobServer, JobState, OnlineServices,
    PackageBindingRequest, ProtectJob, ProtectOutcome, Protector, ServerConfig, ServerError,
    SigningOption, SubmitRequest,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn work_root(test: &str) -> PathBuf {
    let base = std::env::var_os("CARGO_TARGET_TMPDIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/server-tests"),
        PathBuf::from,
    );
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = base.join(format!(
        "nexora-online-{test}-{}-{unique}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    root
}

#[derive(Debug)]
struct FakeProtector {
    fail: bool,
}

impl Protector for FakeProtector {
    fn protect(
        &self,
        job: &ProtectJob,
        _progress: &dyn Fn(JobState),
    ) -> Result<ProtectOutcome, ServerError> {
        if self.fail {
            return Err(ServerError::new(
                "protect_failed",
                422,
                "fake protector failure".to_owned(),
            ));
        }
        std::fs::write(&job.output_path, b"PROTECTED").unwrap();
        let resolved = job.validation.resolved.as_ref().unwrap();
        let application = ModuleApplication::from_selection_and_transform(
            resolved,
            &TransformModuleOutcome {
                rename_ran: true,
                strings_ran: true,
                ..TransformModuleOutcome::default()
            },
            true,
        );
        Ok(ProtectOutcome {
            result_json: protection_result_json(resolved, &application),
            output_sha256: None,
            signed: false,
        })
    }
}

/// Google double keyed by token text. Records nothing about
/// the token beyond the branch it took.
#[derive(Debug)]
struct GoogleDouble;

impl GoogleIntegrityVerifier for GoogleDouble {
    fn verify(&self, request: &GoogleVerifyRequest) -> Result<GoogleVerdict, GoogleVerifyError> {
        let far_future = 4_102_444_800; // 2100-01-01, fixture expiry.
        let verdict = |package: &str, kind, expires_at_unix| GoogleVerdict {
            package_name: package.to_owned(),
            kind,
            expires_at_unix,
        };
        match request.integrity_token.as_str() {
            "token-verified" => Ok(verdict(
                &request.package_name,
                GoogleVerdictKind::Verified {
                    strong_integrity: true,
                },
                far_future,
            )),
            "token-manipulation" => Ok(verdict(
                &request.package_name,
                GoogleVerdictKind::Manipulation {
                    reason_code: "app_modified".to_owned(),
                },
                far_future,
            )),
            "token-expired" => Ok(verdict(
                &request.package_name,
                GoogleVerdictKind::Verified {
                    strong_integrity: true,
                },
                1,
            )),
            "token-other-package" => Ok(verdict(
                "com.example.other",
                GoogleVerdictKind::Verified {
                    strong_integrity: true,
                },
                far_future,
            )),
            _ => Err(GoogleVerifyError {
                code: "invalid_token".to_owned(),
                message: "the integrity token could not be decoded".to_owned(),
            }),
        }
    }
}

#[derive(Debug)]
struct EmailDouble;

impl EmailVerifier for EmailDouble {
    fn verify_email(&self, _email: &str) -> EmailVerification {
        EmailVerification {
            status: "verified",
            reason: "test double: ownership confirmed".to_owned(),
        }
    }
}

fn make_server(test: &str, online: OnlineServices, cloud: Option<u64>) -> Arc<JobServer> {
    let mut config = ServerConfig::new(work_root(test));
    config.cloud_project_number = cloud;
    Arc::new(
        JobServer::with_online(
            config,
            Arc::new(FakeProtector { fail: false }),
            Arc::new(AllowAllAuthorizer),
            online,
        )
        .unwrap(),
    )
}

fn json(body: &[u8]) -> serde_json::Value {
    serde_json::from_slice(body).unwrap()
}

fn bind(
    server: &JobServer,
    package: &str,
    email: &str,
    mode: &str,
    a1: bool,
) -> (u16, serde_json::Value) {
    let body = format!(
        r#"{{"schema_version":1,"package_name":"{package}","owner_email":"{email}","validation_mode":"{mode}","a1_selected":{a1},"a2_selected":true}}"#
    );
    let response = handle(server, "POST", "/v1/packages/bind", body.as_bytes());
    (response.status, json(&response.body))
}

fn verify(server: &JobServer, package: &str, token: &str) -> (u16, serde_json::Value) {
    let body =
        format!(r#"{{"schema_version":1,"package_name":"{package}","integrity_token":"{token}"}}"#);
    let response = handle(server, "POST", "/v1/attestation/verify", body.as_bytes());
    (response.status, json(&response.body))
}

#[test]
fn a1_unconfigured_answers_exact_reason_and_respects_modes() {
    let server = make_server("unconfigured", OnlineServices::default(), None);
    assert_eq!(
        bind(
            &server,
            "com.example.mixed",
            "Owner@Example.com",
            "mixed",
            true
        )
        .0,
        201
    );
    assert_eq!(
        bind(
            &server,
            "com.example.online",
            "owner@example.com",
            "online",
            true
        )
        .0,
        201
    );
    assert_eq!(
        bind(
            &server,
            "com.example.local",
            "owner@example.com",
            "local",
            true
        )
        .0,
        201
    );
    assert_eq!(
        bind(
            &server,
            "com.example.noa1",
            "owner@example.com",
            "online",
            false
        )
        .0,
        201
    );

    // Mixed: not configured, exact reason, runs pending.
    let (status, answer) = verify(&server, "com.example.mixed", "token-verified");
    assert_eq!(status, 503);
    assert_eq!(answer["outcome"], "not_configured");
    assert_eq!(answer["applied"], false);
    assert_eq!(answer["reason_code"], "cloud_project_not_configured");
    assert!(answer["message"]
        .as_str()
        .unwrap()
        .contains("never invented"));
    assert_eq!(answer["boot_decision"], "allow_pending_verification");
    assert_eq!(answer["strong_integrity"], serde_json::Value::Null);

    // Online: same exact reason, fail-closed.
    let (status, answer) = verify(&server, "com.example.online", "token-verified");
    assert_eq!(status, 503);
    assert_eq!(answer["outcome"], "not_configured");
    assert_eq!(answer["boot_decision"], "deny_online_without_verdict");

    // Local: A1 not applied, asks nothing.
    let (status, answer) = verify(&server, "com.example.local", "token-verified");
    assert_eq!(status, 200);
    assert_eq!(answer["outcome"], "not_applied_local_mode");
    assert_eq!(answer["boot_decision"], "allow_local");

    // A1 not selected: not applied whatever the mode.
    let (status, answer) = verify(&server, "com.example.noa1", "token-verified");
    assert_eq!(status, 200);
    assert_eq!(answer["outcome"], "not_applied_a1_not_selected");

    // Unknown package resolves against the registry: 404.
    let (status, answer) = verify(&server, "com.example.unknown", "token-verified");
    assert_eq!(status, 404);
    assert_eq!(answer["error"]["code"], "unknown_package");

    // Number configured but no verifier transport: still
    // not applied, with its own exact reason.
    let server = make_server(
        "no-verifier",
        OnlineServices::default(),
        Some(111_222_333_444),
    );
    bind(
        &server,
        "com.example.mixed",
        "owner@example.com",
        "mixed",
        true,
    );
    let (status, answer) = verify(&server, "com.example.mixed", "token-verified");
    assert_eq!(status, 503);
    assert_eq!(answer["reason_code"], "google_verifier_not_configured");
    assert_eq!(answer["applied"], false);
}

#[test]
fn a1_with_google_double_verified_manipulation_invalid_expired() {
    let online = OnlineServices {
        google_verifier: Some(Arc::new(GoogleDouble)),
        email_verifier: None,
    };
    // Fixture number only; no real project, no network.
    let server = make_server("google-double", online, Some(111_222_333_444));
    bind(
        &server,
        "com.example.app",
        "owner@example.com",
        "mixed",
        true,
    );
    bind(
        &server,
        "com.example.strict",
        "owner@example.com",
        "online",
        true,
    );

    let (status, answer) = verify(&server, "com.example.app", "token-verified");
    assert_eq!(status, 200);
    assert_eq!(answer["outcome"], "verified");
    assert_eq!(answer["applied"], true);
    assert_eq!(answer["boot_decision"], "allow_verified");
    assert_eq!(answer["strong_integrity"], true);
    assert_eq!(answer["reason_code"], serde_json::Value::Null);

    let (_, answer) = verify(&server, "com.example.app", "token-manipulation");
    assert_eq!(answer["outcome"], "manipulation");
    assert_eq!(answer["reason_code"], "app_modified");
    assert_eq!(answer["boot_decision"], "deny_manipulation");

    let (_, answer) = verify(&server, "com.example.app", "token-garbage");
    assert_eq!(answer["outcome"], "rejected");
    assert_eq!(answer["reason_code"], "invalid_token");
    assert_eq!(answer["boot_decision"], "deny_rejected");

    // Expired never counts; boot follows the mode.
    let (_, answer) = verify(&server, "com.example.app", "token-expired");
    assert_eq!(answer["outcome"], "expired");
    assert_eq!(answer["reason_code"], "verdict_expired");
    assert_eq!(answer["boot_decision"], "allow_pending_verification");
    let (_, answer) = verify(&server, "com.example.strict", "token-expired");
    assert_eq!(answer["outcome"], "expired");
    assert_eq!(answer["boot_decision"], "deny_online_without_verdict");

    // A verdict bound to another package does not count.
    let (_, answer) = verify(&server, "com.example.app", "token-other-package");
    assert_eq!(answer["outcome"], "rejected");
    assert_eq!(answer["reason_code"], "package_mismatch");

    // The token and the project number never come back.
    let (_, answer) = verify(&server, "com.example.app", "token-verified");
    let text = answer.to_string();
    assert!(!text.contains("token-verified"), "{text}");
    assert!(!text.contains("111222333444"), "{text}");
}

fn report(server: &JobServer, package: &str, events_json: &str) -> (u16, serde_json::Value) {
    let body =
        format!(r#"{{"schema_version":1,"package_name":"{package}","events":{events_json}}}"#);
    let response = handle(server, "POST", "/v1/threat-reports", body.as_bytes());
    (response.status, json(&response.body))
}

fn panel(server: &JobServer, query: &str) -> (u16, serde_json::Value) {
    let response = handle(server, "GET", &format!("/v1/alerts?{query}"), b"");
    (response.status, json(&response.body))
}

#[test]
fn a2_strict_schema_rejects_free_form_and_stable_identifiers() {
    let server = make_server("a2-strict", OnlineServices::default(), None);
    bind(
        &server,
        "com.example.app",
        "owner@example.com",
        "mixed",
        true,
    );
    let fingerprint = "ab".repeat(32);
    let valid = format!(
        r#"[{{"kind":"frida","occurred_at_unix_ms":1700000000000,"app_version_code":52,"device_fingerprint":"{fingerprint}","occurrences":3}},{{"kind":"root","occurred_at_unix_ms":1700000060000,"app_version_code":52,"device_fingerprint":null}}]"#
    );
    let (status, answer) = report(&server, "com.example.app", &valid);
    assert_eq!(status, 202, "{answer}");
    assert_eq!(answer["accepted"], 2);

    // Free-form field: exact code, nothing stored.
    let free = r#"[{"kind":"frida","occurred_at_unix_ms":1700000000000,"app_version_code":52,"message":"hola"}]"#;
    let (status, answer) = report(&server, "com.example.app", free);
    assert_eq!(status, 400);
    assert_eq!(answer["error"]["code"], "free_form_field");

    // Stable identifier field: its own exact code.
    let stable = r#"[{"kind":"frida","occurred_at_unix_ms":1700000000000,"app_version_code":52,"android_id":"9774d56d682e549c"}]"#;
    let (status, answer) = report(&server, "com.example.app", stable);
    assert_eq!(status, 400);
    assert_eq!(answer["error"]["code"], "stable_identifier_field");

    // Unknown field, wrong kind, raw id as fingerprint.
    let unknown = r#"[{"kind":"frida","occurred_at_unix_ms":1700000000000,"app_version_code":52,"surprise":1}]"#;
    assert_eq!(
        report(&server, "com.example.app", unknown).1["error"]["code"],
        "unknown_field"
    );
    let kind = r#"[{"kind":"overlay","occurred_at_unix_ms":1700000000000,"app_version_code":52}]"#;
    assert_eq!(report(&server, "com.example.app", kind).0, 400);
    let raw = r#"[{"kind":"frida","occurred_at_unix_ms":1700000000000,"app_version_code":52,"device_fingerprint":"9774d56d682e549c"}]"#;
    assert_eq!(
        report(&server, "com.example.app", raw).1["error"]["code"],
        "invalid_device_fingerprint"
    );

    // Unbound package stores nothing.
    let (status, answer) = report(&server, "com.example.unknown", &valid);
    assert_eq!(status, 404);
    assert_eq!(answer["error"]["code"], "unknown_package");

    // Panel: only the first valid batch exists.
    let (status, panel) = panel(&server, "owner_email=owner%40example.com");
    assert_eq!(status, 200, "{panel}");
    assert_eq!(panel["total_events"], 2);
    assert_eq!(panel["total_occurrences"], 4);
    assert_eq!(panel["by_kind"]["frida"], 1);
    assert_eq!(panel["by_kind"]["root"], 1);
    assert_eq!(panel["by_kind"]["emulator"], 0);
    assert_eq!(panel["distinct_device_fingerprints"], 1);
    assert_eq!(panel["alerts"][0]["kind"], "root");
    let text = panel.to_string();
    for forbidden in ["9774d56d682e549c", "android_id", "message"] {
        assert!(!text.contains(forbidden), "{text}");
    }
}

#[test]
fn registry_binding_ownership_and_alert_resolution() {
    // Default hook: unverified, exact reason, no mail.
    let server = make_server("registry", OnlineServices::default(), None);
    let (status, binding) = bind(
        &server,
        "com.example.app",
        "Owner@Example.com",
        "mixed",
        true,
    );
    assert_eq!(status, 201);
    assert_eq!(binding["owner_email"], "owner@example.com");
    assert_eq!(binding["email_verification"]["status"], "unverified");
    assert!(binding["email_verification"]["reason"]
        .as_str()
        .unwrap()
        .contains("no mail was sent"));

    // Re-bind same owner updates; different owner refused
    // exactly and the record is untouched.
    let (status, binding) = bind(
        &server,
        "com.example.app",
        "owner@example.com",
        "online",
        true,
    );
    assert_eq!(status, 200);
    assert_eq!(binding["validation_mode"], "online");
    let (status, answer) = bind(
        &server,
        "com.example.app",
        "other@example.com",
        "local",
        false,
    );
    assert_eq!(status, 409);
    assert_eq!(answer["error"]["code"], "package_already_bound");
    let response = handle(&server, "GET", "/v1/packages/com.example.app", b"");
    let binding = json(&response.body);
    assert_eq!(binding["owner_email"], "owner@example.com");
    assert_eq!(binding["validation_mode"], "online");

    // Malformed package/email refused exactly.
    assert_eq!(
        bind(&server, "notapackage", "owner@example.com", "local", false).0,
        400
    );
    assert_eq!(
        bind(&server, "com.example.x", "not-an-email", "local", false).0,
        400
    );

    // Owner listing + panel resolution per owner/package.
    bind(
        &server,
        "com.example.second",
        "owner@example.com",
        "local",
        false,
    );
    let response = handle(
        &server,
        "GET",
        "/v1/packages?owner_email=owner@example.com",
        b"",
    );
    assert_eq!(response.status, 200);
    assert_eq!(
        json(&response.body)["packages"].as_array().unwrap().len(),
        2
    );
    let (status, answer) = panel(&server, "owner_email=nobody@example.com");
    assert_eq!(status, 404);
    assert_eq!(answer["error"]["code"], "unknown_owner");
    let (status, answer) = panel(
        &server,
        "owner_email=owner@example.com&package_name=com.example.nope",
    );
    assert_eq!(status, 404);
    assert_eq!(answer["error"]["code"], "unknown_package");

    // Email double: verified state recorded.
    let online = OnlineServices {
        google_verifier: None,
        email_verifier: Some(Arc::new(EmailDouble)),
    };
    let server = make_server("registry-email", online, None);
    let (_, binding) = bind(
        &server,
        "com.example.app",
        "owner@example.com",
        "mixed",
        true,
    );
    assert_eq!(binding["email_verification"]["status"], "verified");
}

#[test]
fn protect_job_binds_package_only_on_ready() {
    let server = make_server("protect-bind", OnlineServices::default(), None);
    let selection = r#"{"schema_version":1,"preset":"custom","validation_mode":"mixed","modules":[{"id":"a1","enabled":true},{"id":"a2","enabled":true}]}"#;
    let job_id = server
        .submit(SubmitRequest {
            apk: b"fake-apk-bytes".to_vec(),
            selection_json: selection.to_owned(),
            signing: SigningOption::Unsigned {
                play_certificate_sha256: None,
            },
            client_ref: None,
            binding: Some(PackageBindingRequest {
                package_name: "com.example.protected".to_owned(),
                owner_email: "owner@example.com".to_owned(),
            }),
        })
        .unwrap();
    // Not bound before the job runs.
    assert_eq!(
        handle(&server, "GET", "/v1/packages/com.example.protected", b"").status,
        404
    );
    assert!(server.process_next());
    assert_eq!(server.status(&job_id).unwrap().state, JobState::Ready);
    let response = handle(&server, "GET", "/v1/packages/com.example.protected", b"");
    assert_eq!(response.status, 200);
    let binding = json(&response.body);
    assert_eq!(binding["owner_email"], "owner@example.com");
    assert_eq!(binding["validation_mode"], "mixed");
    assert_eq!(binding["a1_selected"], true);
    assert_eq!(binding["a2_selected"], true);
    assert_eq!(binding["source_job_id"], job_id);

    // A binding colliding with another owner is refused at
    // submit, before any protecting happens.
    let refused = server.submit(SubmitRequest {
        apk: b"fake-apk-bytes".to_vec(),
        selection_json: selection.to_owned(),
        signing: SigningOption::Unsigned {
            play_certificate_sha256: None,
        },
        client_ref: None,
        binding: Some(PackageBindingRequest {
            package_name: "com.example.protected".to_owned(),
            owner_email: "other@example.com".to_owned(),
        }),
    });
    assert_eq!(refused.unwrap_err().code, "package_already_bound");
}
