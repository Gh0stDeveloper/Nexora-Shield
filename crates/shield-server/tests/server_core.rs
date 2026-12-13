//! Fase 3 Grupo 1 — server-core behaviour tests.
//!
//! The protector seam is faked here so queue, validation,
//! signing custody and cleanup are exercised without
//! Android tools; the fake still derives its result JSON
//! from the real Fase 2 contract code. The production
//! protector over a real fixture is exercised by
//! `verify_step0q` (existing pipeline) and the Grupo 1
//! end-to-end run recorded in `TEST_LOG.md`.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{protection_result_json, ModuleApplication, TransformModuleOutcome};
use nexora_shield_server::api::{decode_base64, encode_base64, handle};
use nexora_shield_server::config::ProtectorSigningConfig;
use nexora_shield_server::http::{bind_loopback, serve};
use nexora_shield_server::{
    AllowAllAuthorizer, AuthorizationDenied, AuthorizationRequest, Authorizer, ClientKeystore,
    JobServer, JobState, ProtectJob, ProtectOutcome, Protector, ServerConfig, ServerError,
    SigningOption, SubmitRequest,
};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn work_root(test: &str) -> PathBuf {
    let base = std::env::var_os("CARGO_TARGET_TMPDIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/server-tests"),
        PathBuf::from,
    );
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = base.join(format!(
        "nexora-server-{test}-{}-{unique}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    root
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Behavior {
    Succeed,
    Fail(String),
}

// Test capture record: independent observation flags.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Default)]
struct Captured {
    calls: usize,
    signing_keystore_path: Option<PathBuf>,
    keystore_marker_in_signing_file: bool,
    password_env_present: bool,
    allow_unsigned: bool,
    signed: bool,
}

#[derive(Debug)]
struct FakeProtector {
    behavior: Behavior,
    captured: Mutex<Captured>,
}

impl FakeProtector {
    fn new(behavior: Behavior) -> Arc<Self> {
        Arc::new(Self {
            behavior,
            captured: Mutex::new(Captured::default()),
        })
    }
}

impl Protector for FakeProtector {
    fn protect(
        &self,
        job: &ProtectJob,
        progress: &dyn Fn(JobState),
    ) -> Result<ProtectOutcome, ServerError> {
        {
            let mut captured = self.captured.lock().unwrap();
            captured.calls += 1;
            captured.allow_unsigned = job.signing.allow_unsigned;
            captured.signed = job.signing.signed;
            if let Some(signing) = &job.signing.signing {
                captured.signing_keystore_path = Some(signing.keystore.clone());
                if let Ok(bytes) = std::fs::read(&signing.keystore) {
                    captured.keystore_marker_in_signing_file =
                        bytes.windows(9).any(|window| window == b"KS-MARKER");
                }
                captured.password_env_present =
                    std::env::var_os(&signing.keystore_password_env).is_some();
            }
        }
        if let Behavior::Fail(message) = &self.behavior {
            // Partial output exists when the failure happens:
            // cleanup must remove it too.
            let _ = std::fs::write(&job.output_path, b"partial");
            return Err(ServerError::new("protect_failed", 422, message.clone()));
        }
        if job.signing.signed {
            progress(JobState::Signing);
        }
        let input = std::fs::read(&job.input_path).unwrap();
        let mut output = b"PROTECTED:".to_vec();
        output.extend_from_slice(&input);
        std::fs::write(&job.output_path, output).unwrap();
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
            signed: job.signing.signed,
        })
    }
}

fn server_with(test: &str, protector: Arc<FakeProtector>) -> (Arc<JobServer>, PathBuf) {
    let root = work_root(test);
    let server = JobServer::new(
        ServerConfig::new(root.clone()),
        protector,
        Arc::new(AllowAllAuthorizer),
    )
    .unwrap();
    (Arc::new(server), root)
}

fn submit_unsigned(server: &JobServer, selection_json: &str) -> String {
    server
        .submit(SubmitRequest {
            apk: b"fake-apk-bytes".to_vec(),
            selection_json: selection_json.to_owned(),
            signing: SigningOption::Unsigned {
                play_certificate_sha256: None,
            },
            client_ref: None,
            binding: None,
        })
        .unwrap()
}

fn job_dir(root: &Path, job_id: &str) -> PathBuf {
    root.join("jobs").join(job_id)
}

fn dir_contains_marker(dir: &Path, marker: &[u8]) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if dir_contains_marker(&path, marker) {
                return true;
            }
        } else if let Ok(bytes) = std::fs::read(&path) {
            if bytes.windows(marker.len()).any(|window| window == marker) {
                return true;
            }
        }
    }
    false
}

#[test]
fn complete_job_with_fixture_reaches_ready_and_cleans_input() {
    let protector = FakeProtector::new(Behavior::Succeed);
    let (server, root) = server_with("complete", Arc::clone(&protector));
    let job_id = submit_unsigned(&server, r#"{"schema_version":3,"preset":"standard"}"#);
    let received = server.status(&job_id).unwrap();
    assert_eq!(received.state, JobState::Received);
    assert_eq!(received.signed, None, "never guessed before ready");

    assert!(server.process_next());
    let status = server.status(&job_id).unwrap();
    assert_eq!(status.state, JobState::Ready);
    assert_eq!(status.signed, Some(false));
    assert!(status.result_available);
    let history_states: Vec<&str> = status
        .history
        .iter()
        .map(|transition| transition.state.as_str())
        .collect();
    assert_eq!(
        history_states,
        ["received", "validating", "protecting", "ready"],
        "unsigned option C has no signing state to enter"
    );
    // Original APK deleted and verified; output + result kept.
    let dir = job_dir(&root, &job_id);
    assert!(!dir.join("input.apk").exists(), "original APK retained");
    assert!(dir.join("output.apk").is_file());
    assert!(dir.join("result.json").is_file());
    assert_eq!(
        server.download_apk(&job_id).unwrap(),
        b"PROTECTED:fake-apk-bytes"
    );
    let result = server.download_result(&job_id).unwrap();
    let value: serde_json::Value = serde_json::from_str(&result).unwrap();
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["preset"], "standard");
    assert_eq!(
        value["counts"]["selected"],
        value["counts"]["applied"].as_u64().unwrap()
            + value["counts"]["not_applied"].as_u64().unwrap()
    );
    // No pricing anywhere in status or result.
    for document in [status.to_json(), result] {
        for banned in ["\"price\"", "\"plan\"", "\"quota\"", "\"billing\""] {
            assert!(!document.contains(banned), "{banned} in {document}");
        }
    }
}

#[test]
fn invalid_selection_is_rejected_without_protecting() {
    let protector = FakeProtector::new(Behavior::Succeed);
    let (server, root) = server_with("invalid", Arc::clone(&protector));
    let job_id = submit_unsigned(
        &server,
        r#"{"schema_version":3,"preset":"custom",
            "modules":[{"id":"o3","enabled":true},{"id":"v1","enabled":true}],
            "o3_functions":["com.example.Lic.check"],
            "v1_functions":["com.example.Lic.check"]}"#,
    );
    assert!(server.process_next());
    let status = server.status(&job_id).unwrap();
    assert_eq!(status.state, JobState::Failed);
    let failure = status.failure.unwrap();
    assert_eq!(failure.code, "validation_failed");
    assert_eq!(failure.validation_errors.len(), 1);
    assert_eq!(failure.validation_errors[0].code, "o3_v1_same_function");
    assert_eq!(
        protector.captured.lock().unwrap().calls,
        0,
        "nothing may be protected for an invalid combination"
    );
    assert!(
        !job_dir(&root, &job_id).exists(),
        "failed job directory (with the original APK) must be deleted"
    );
    let download = server.download_apk(&job_id).unwrap_err();
    assert_eq!(download.code, "job_not_ready");
}

#[test]
fn client_keystore_is_not_retained_after_the_job() {
    let protector = FakeProtector::new(Behavior::Succeed);
    let (server, root) = server_with("keystore", Arc::clone(&protector));
    let job_id = server
        .submit(SubmitRequest {
            apk: b"fake-apk-bytes".to_vec(),
            selection_json: r#"{"schema_version":3,"preset":"standard"}"#.to_owned(),
            signing: SigningOption::ClientKeystore(Box::new(ClientKeystore::new(
                b"KS-MARKER-keystore-bytes".to_vec(),
                "upload".to_owned(),
                "ks-password-value".to_owned(),
                None,
            ))),
            client_ref: None,
            binding: None,
        })
        .unwrap();
    assert!(server.process_next());
    let status = server.status(&job_id).unwrap();
    assert_eq!(status.state, JobState::Ready, "{status:?}");
    assert_eq!(status.signed, Some(true));
    let history_states: Vec<&str> = status
        .history
        .iter()
        .map(|transition| transition.state.as_str())
        .collect();
    assert_eq!(
        history_states,
        ["received", "validating", "protecting", "signing", "ready"]
    );
    let captured = protector.captured.lock().unwrap();
    let keystore_path = captured.signing_keystore_path.clone().unwrap();
    assert!(
        captured.keystore_marker_in_signing_file,
        "the pipeline must have seen the client keystore"
    );
    assert!(captured.password_env_present);
    assert!(
        !keystore_path.starts_with(&root),
        "keystore must never be materialized in the work directory: {keystore_path:?}"
    );
    assert!(
        keystore_path.starts_with("/dev/shm"),
        "keystore exposure is tmpfs-only: {keystore_path:?}"
    );
    drop(captured);
    // After the job: no trace in the work directory, tmpfs
    // file gone, password variables gone.
    assert!(
        !dir_contains_marker(&root, b"KS-MARKER"),
        "keystore bytes retained in the work directory"
    );
    assert!(
        !dir_contains_marker(&root, b"ks-password-value"),
        "keystore password retained in the work directory"
    );
    assert!(!keystore_path.exists(), "tmpfs keystore file retained");
    assert!(
        !keystore_path.parent().unwrap().exists(),
        "tmpfs keystore directory retained"
    );
    let ks_env = format!("NEXORA_SHIELD_JOB_{}_KS_PASS", job_id.to_uppercase());
    assert!(
        std::env::var_os(&ks_env).is_none(),
        "password variable retained"
    );
}

#[test]
fn client_keystore_refuses_non_tmpfs_storage() {
    // Point tmpfs_root at the (disk-backed) work root: option
    // A must fail with the exact reason, never fall back to
    // writing the keystore to disk.
    let protector = FakeProtector::new(Behavior::Succeed);
    let root = work_root("notmpfs");
    let mut config = ServerConfig::new(root.clone());
    config.tmpfs_root = root.clone();
    let server = JobServer::new(config, protector.clone(), Arc::new(AllowAllAuthorizer)).unwrap();
    let job_id = server
        .submit(SubmitRequest {
            apk: b"fake-apk-bytes".to_vec(),
            selection_json: r#"{"schema_version":3,"preset":"standard"}"#.to_owned(),
            signing: SigningOption::ClientKeystore(Box::new(ClientKeystore::new(
                b"KS-MARKER-keystore-bytes".to_vec(),
                "upload".to_owned(),
                "ks-password-value".to_owned(),
                None,
            ))),
            client_ref: None,
            binding: None,
        })
        .unwrap();
    assert!(server.process_next());
    let status = server.status(&job_id).unwrap();
    assert_eq!(status.state, JobState::Failed);
    let failure = status.failure.unwrap();
    assert_eq!(failure.code, "tmpfs_unavailable");
    assert!(failure.message.contains("refusing"), "{}", failure.message);
    assert_eq!(protector.captured.lock().unwrap().calls, 0);
    assert!(!dir_contains_marker(&root, b"KS-MARKER"));
}

#[test]
fn cleanup_on_protect_failure_removes_everything() {
    let protector = FakeProtector::new(Behavior::Fail("dex transform refused the input".into()));
    let (server, root) = server_with("failure", Arc::clone(&protector));
    let job_id = server
        .submit(SubmitRequest {
            apk: b"fake-apk-bytes".to_vec(),
            selection_json: r#"{"schema_version":3,"preset":"standard"}"#.to_owned(),
            signing: SigningOption::ClientKeystore(Box::new(ClientKeystore::new(
                b"KS-MARKER-keystore-bytes".to_vec(),
                "upload".to_owned(),
                "ks-password-value".to_owned(),
                None,
            ))),
            client_ref: None,
            binding: None,
        })
        .unwrap();
    assert!(server.process_next());
    let status = server.status(&job_id).unwrap();
    assert_eq!(status.state, JobState::Failed);
    let failure = status.failure.unwrap();
    assert_eq!(failure.code, "protect_failed");
    assert_eq!(failure.message, "dex transform refused the input");
    assert!(
        !job_dir(&root, &job_id).exists(),
        "original APK and partial output must be deleted on failure"
    );
    assert!(!dir_contains_marker(&root, b"KS-MARKER"));
    let captured = protector.captured.lock().unwrap();
    let keystore_path = captured.signing_keystore_path.clone().unwrap();
    assert!(
        !keystore_path.exists(),
        "tmpfs keystore retained on failure"
    );
}

#[test]
fn size_limits_reject_exactly_at_submit() {
    let protector = FakeProtector::new(Behavior::Succeed);
    let root = work_root("limits");
    let mut config = ServerConfig::new(root.clone());
    config.limits.max_apk_bytes = 8;
    config.limits.max_selection_bytes = 64;
    config.limits.max_keystore_bytes = 8;
    config.limits.max_queued_jobs = 1;
    let server = JobServer::new(config, protector, Arc::new(AllowAllAuthorizer)).unwrap();

    let apk_error = server
        .submit(SubmitRequest {
            apk: vec![0_u8; 9],
            selection_json: r#"{"schema_version":3}"#.to_owned(),
            signing: SigningOption::Unsigned {
                play_certificate_sha256: None,
            },
            client_ref: None,
            binding: None,
        })
        .unwrap_err();
    assert_eq!(apk_error.code, "apk_too_large");
    assert_eq!(apk_error.http_status, 413);
    assert!(
        apk_error.message.contains("9 bytes"),
        "{}",
        apk_error.message
    );
    assert!(
        apk_error.message.contains("limit is 8"),
        "{}",
        apk_error.message
    );

    let selection_error = server
        .submit(SubmitRequest {
            apk: vec![0_u8; 8],
            selection_json: format!(
                "{{\"schema_version\":1,\"preset\":\"standard\",\"pad\":\"{}\"}}",
                "x".repeat(64)
            ),
            signing: SigningOption::Unsigned {
                play_certificate_sha256: None,
            },
            client_ref: None,
            binding: None,
        })
        .unwrap_err();
    assert_eq!(selection_error.code, "selection_too_large");

    let keystore_error = server
        .submit(SubmitRequest {
            apk: vec![0_u8; 8],
            selection_json: r#"{"schema_version":3}"#.to_owned(),
            signing: SigningOption::ClientKeystore(Box::new(ClientKeystore::new(
                vec![0_u8; 9],
                "upload".to_owned(),
                "pw".to_owned(),
                None,
            ))),
            client_ref: None,
            binding: None,
        })
        .unwrap_err();
    assert_eq!(keystore_error.code, "keystore_too_large");

    // Queue capacity: one waiting job fills it.
    let _first = server
        .submit(SubmitRequest {
            apk: vec![0_u8; 8],
            selection_json: r#"{"schema_version":3}"#.to_owned(),
            signing: SigningOption::Unsigned {
                play_certificate_sha256: None,
            },
            client_ref: None,
            binding: None,
        })
        .unwrap();
    let queue_error = server
        .submit(SubmitRequest {
            apk: vec![0_u8; 8],
            selection_json: r#"{"schema_version":3}"#.to_owned(),
            signing: SigningOption::Unsigned {
                play_certificate_sha256: None,
            },
            client_ref: None,
            binding: None,
        })
        .unwrap_err();
    assert_eq!(queue_error.code, "queue_full");
    assert_eq!(queue_error.http_status, 429);
}

#[test]
fn protector_certificate_option_needs_configuration() {
    let protector = FakeProtector::new(Behavior::Succeed);
    let (server, _root) = server_with("option-b-none", Arc::clone(&protector));
    let job_id = server
        .submit(SubmitRequest {
            apk: b"fake-apk-bytes".to_vec(),
            selection_json: r#"{"schema_version":3,"preset":"standard"}"#.to_owned(),
            signing: SigningOption::ProtectorCertificate,
            client_ref: None,
            binding: None,
        })
        .unwrap();
    assert!(server.process_next());
    let status = server.status(&job_id).unwrap();
    assert_eq!(status.state, JobState::Failed);
    let failure = status.failure.unwrap();
    assert_eq!(failure.code, "signing_not_configured");
    assert!(
        failure.message.contains("no protector certificate"),
        "{}",
        failure.message
    );
    assert_eq!(protector.captured.lock().unwrap().calls, 0);
}

#[test]
fn protector_certificate_option_signs_when_configured() {
    let protector = FakeProtector::new(Behavior::Succeed);
    let root = work_root("option-b");
    let keystore = root.join("protector.p12");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&keystore, b"protector-keystore").unwrap();
    let env_name = format!(
        "NEXORA_TEST_PROTECTOR_PASS_{}_{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    );
    std::env::set_var(&env_name, "protector-password");
    let mut config = ServerConfig::new(root.clone());
    config.protector_signing = Some(ProtectorSigningConfig {
        keystore: keystore.clone(),
        alias: "protector".to_owned(),
        keystore_password_env: env_name.clone(),
        key_password_env: None,
        min_sdk: 24,
    });
    let server = JobServer::new(config, protector.clone(), Arc::new(AllowAllAuthorizer)).unwrap();
    let job_id = server
        .submit(SubmitRequest {
            apk: b"fake-apk-bytes".to_vec(),
            selection_json: r#"{"schema_version":3,"preset":"standard"}"#.to_owned(),
            signing: SigningOption::ProtectorCertificate,
            client_ref: None,
            binding: None,
        })
        .unwrap();
    assert!(server.process_next());
    let status = server.status(&job_id).unwrap();
    assert_eq!(status.state, JobState::Ready, "{status:?}");
    assert_eq!(status.signed, Some(true));
    assert!(status.signing_note.contains("certificado del protector"));
    let captured = protector.captured.lock().unwrap();
    assert_eq!(
        captured.signing_keystore_path.as_deref(),
        Some(keystore.as_path())
    );
    drop(captured);
    std::env::remove_var(&env_name);
}

#[derive(Debug)]
struct DenyAll;

impl Authorizer for DenyAll {
    fn authorize(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationDenied> {
        Err(AuthorizationDenied {
            message: "quota hook says no (test)".into(),
        })
    }
}

#[test]
fn authorization_hook_denies_with_exact_reason_and_stores_nothing() {
    let protector = FakeProtector::new(Behavior::Succeed);
    let root = work_root("authz");
    let server = JobServer::new(
        ServerConfig::new(root.clone()),
        protector,
        Arc::new(DenyAll),
    )
    .unwrap();
    let error = server
        .submit(SubmitRequest {
            apk: b"fake-apk-bytes".to_vec(),
            selection_json: r#"{"schema_version":3,"preset":"standard"}"#.to_owned(),
            signing: SigningOption::Unsigned {
                play_certificate_sha256: None,
            },
            client_ref: Some("client-1".to_owned()),
            binding: None,
        })
        .unwrap_err();
    assert_eq!(error.code, "authorization_denied");
    assert_eq!(error.http_status, 403);
    assert_eq!(error.message, "quota hook says no (test)");
    let jobs = root.join("jobs");
    assert_eq!(std::fs::read_dir(&jobs).unwrap().count(), 0);
}

#[test]
fn result_expires_after_ttl_and_downloads_say_so() {
    let protector = FakeProtector::new(Behavior::Succeed);
    let root = work_root("expiry");
    let mut config = ServerConfig::new(root.clone());
    config.limits.result_ttl_seconds = 60;
    let server = JobServer::new(config, protector, Arc::new(AllowAllAuthorizer)).unwrap();
    let job_id = submit_unsigned(&server, r#"{"schema_version":3,"preset":"standard"}"#);
    assert!(server.process_next());
    assert!(server.download_apk(&job_id).is_ok());
    let updated = server.status(&job_id).unwrap().updated_at_unix;
    assert_eq!(server.purge_expired(updated + 61), 1);
    let status = server.status(&job_id).unwrap();
    assert_eq!(status.state, JobState::Ready);
    assert!(!status.result_available);
    assert!(status.result_expired);
    assert!(!job_dir(&root, &job_id).exists());
    let error = server.download_result(&job_id).unwrap_err();
    assert_eq!(error.code, "result_expired");
    assert_eq!(error.http_status, 410);
}

#[test]
fn api_surface_catalog_validate_submit_status_download() {
    let protector = FakeProtector::new(Behavior::Succeed);
    let (server, _root) = server_with("api", protector);

    let health = handle(&server, "GET", "/v1/health", b"");
    assert_eq!(health.status, 200);

    let catalog = handle(&server, "GET", "/v1/catalog", b"");
    assert_eq!(catalog.status, 200);
    let catalog_value: serde_json::Value = serde_json::from_slice(&catalog.body).unwrap();
    assert_eq!(catalog_value["modules"].as_array().unwrap().len(), 18);

    let valid = handle(
        &server,
        "POST",
        "/v1/validate-selection",
        br#"{"schema_version":3,"preset":"standard"}"#,
    );
    assert_eq!(valid.status, 200);
    let invalid = handle(
        &server,
        "POST",
        "/v1/validate-selection",
        br#"{"schema_version":3,"preset":"ultra"}"#,
    );
    assert_eq!(invalid.status, 422);
    let invalid_value: serde_json::Value = serde_json::from_slice(&invalid.body).unwrap();
    assert_eq!(invalid_value["errors"][0]["code"], "unknown_preset");

    let envelope = serde_json::json!({
        "schema_version": 1,
        "selection": {"schema_version": 3, "preset": "standard"},
        "signing": {"option": "unsigned"},
        "apk_base64": encode_base64(b"fake-apk-bytes"),
    });
    let submitted = handle(&server, "POST", "/v1/jobs", envelope.to_string().as_bytes());
    assert_eq!(
        submitted.status,
        202,
        "{}",
        String::from_utf8_lossy(&submitted.body)
    );
    let submitted_value: serde_json::Value = serde_json::from_slice(&submitted.body).unwrap();
    let job_id = submitted_value["job_id"].as_str().unwrap().to_owned();

    let early = handle(&server, "GET", &format!("/v1/jobs/{job_id}/apk"), b"");
    assert_eq!(early.status, 409);

    assert!(server.process_next());
    let status = handle(&server, "GET", &format!("/v1/jobs/{job_id}"), b"");
    assert_eq!(status.status, 200);
    let status_value: serde_json::Value = serde_json::from_slice(&status.body).unwrap();
    assert_eq!(status_value["state"], "ready");
    let apk = handle(&server, "GET", &format!("/v1/jobs/{job_id}/apk"), b"");
    assert_eq!(apk.status, 200);
    assert_eq!(apk.body, b"PROTECTED:fake-apk-bytes");
    let result = handle(&server, "GET", &format!("/v1/jobs/{job_id}/result"), b"");
    assert_eq!(result.status, 200);

    let unknown = handle(
        &server,
        "GET",
        "/v1/jobs/00000000000000000000000000000000",
        b"",
    );
    assert_eq!(unknown.status, 404);
    let unknown_value: serde_json::Value = serde_json::from_slice(&unknown.body).unwrap();
    assert_eq!(unknown_value["error"]["code"], "unknown_job");

    let wrong_method = handle(&server, "DELETE", "/v1/catalog", b"");
    assert_eq!(wrong_method.status, 405);
    let unknown_route = handle(&server, "GET", "/v1/prices", b"");
    assert_eq!(unknown_route.status, 404);
}

#[test]
fn api_submit_rejects_malformed_envelopes_exactly() {
    let protector = FakeProtector::new(Behavior::Succeed);
    let (server, _root) = server_with("api-malformed", protector);
    for (body, code) in [
        ("not json".to_owned(), "malformed_request"),
        (
            serde_json::json!({
                "schema_version": 2,
                "selection": {"schema_version": 3},
                "signing": {"option": "unsigned"},
                "apk_base64": encode_base64(b"apk"),
            })
            .to_string(),
            "unsupported_schema_version",
        ),
        (
            serde_json::json!({
                "schema_version": 1,
                "selection": {"schema_version": 3},
                "signing": {"option": "unsigned", "keystore_password": "x"},
                "apk_base64": encode_base64(b"apk"),
            })
            .to_string(),
            "malformed_request",
        ),
        (
            serde_json::json!({
                "schema_version": 1,
                "selection": {"schema_version": 3},
                "signing": {"option": "magic"},
                "apk_base64": encode_base64(b"apk"),
            })
            .to_string(),
            "malformed_request",
        ),
        (
            serde_json::json!({
                "schema_version": 1,
                "selection": {"schema_version": 3},
                "signing": {"option": "unsigned"},
                "apk_base64": "!!!not-base64!!!",
            })
            .to_string(),
            "malformed_request",
        ),
    ] {
        let response = handle(&server, "POST", "/v1/jobs", body.as_bytes());
        assert_eq!(response.status, 400, "{body}");
        let value: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(value["error"]["code"], code, "{body}");
    }
}

#[test]
fn base64_codec_round_trips_and_rejects_garbage() {
    for (raw, encoded) in [
        (&b""[..], ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"\x00\xff\x10\x80", "AP8QgA=="),
    ] {
        assert_eq!(encode_base64(raw), encoded);
        assert_eq!(decode_base64(encoded).unwrap(), raw);
    }
    for garbage in ["Zg=", "Z===", "Zm9v Yg==", "Zm9v\n", "====", "Zg==Zg=="] {
        assert!(decode_base64(garbage).is_err(), "{garbage:?}");
    }
}

#[test]
fn http_transport_serves_a_full_job_on_loopback() {
    let protector = FakeProtector::new(Behavior::Succeed);
    let (server, _root) = server_with("http", protector);
    let listener = bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = listener.local_addr().unwrap();
    let worker = server.start_worker();
    let serving = Arc::clone(&server);
    std::thread::spawn(move || {
        let _ = serve(&listener, &serving);
    });

    let (status, body) = http_request(address, "GET", "/v1/health", b"");
    assert_eq!(status, 200);
    assert!(body.contains("\"status\": \"ok\""), "{body}");

    let envelope = serde_json::json!({
        "schema_version": 1,
        "selection": {"schema_version": 3, "preset": "standard"},
        "signing": {"option": "unsigned"},
        "apk_base64": encode_base64(b"fake-apk-bytes"),
    })
    .to_string();
    let (status, body) = http_request(address, "POST", "/v1/jobs", envelope.as_bytes());
    assert_eq!(status, 202, "{body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let job_id = value["job_id"].as_str().unwrap().to_owned();

    let mut ready = false;
    for _ in 0..200 {
        let (status, body) = http_request(address, "GET", &format!("/v1/jobs/{job_id}"), b"");
        assert_eq!(status, 200);
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        if value["state"] == "ready" {
            ready = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(ready, "job never became ready over HTTP");
    let (status, body) = http_request(address, "GET", &format!("/v1/jobs/{job_id}/result"), b"");
    assert_eq!(status, 200);
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["preset"], "standard");
    server.shutdown();
    let _ = worker.join();
}

#[test]
fn http_transport_refuses_non_loopback_bind() {
    let error = bind_loopback("0.0.0.0:0".parse().unwrap()).unwrap_err();
    assert_eq!(error.code, "invalid_config");
    assert!(error.message.contains("loopback only"), "{}", error.message);
}

fn http_request(
    address: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let status = response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap();
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default();
    (status, body)
}
