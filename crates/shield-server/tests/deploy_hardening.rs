//! Deploy-hardening tests: auth scopes, rate limits,
//! persistence across restart, attestation-gated
//! server-delivered keys, exposure policy, native TLS.
//!
//! No real credentials anywhere: tokens/KEK below are
//! test fixtures injected through uniquely-named env
//! vars, the Google verifier is a double, and the TLS
//! certificate is a throwaway self-signed fixture.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::items_after_statements,
    deprecated
)]

use nexora_shield_core::{protection_result_json, ModuleApplication, TransformModuleOutcome};
use nexora_shield_server::api::{encode_base64, handle, handle_request, RequestContext};
use nexora_shield_server::auth::{AuthIdentity, AuthScope, Authenticator};
use nexora_shield_server::http::{serve, validate_exposure, TransportSecurity};
use nexora_shield_server::keys::{unwrap_delivered_key, x25519_public_key, KeyDelivery};
use nexora_shield_server::ratelimit::{RateDecision, RateLimiter};
use nexora_shield_server::{
    AllowAllAuthorizer, GoogleIntegrityVerifier, GoogleVerdict, GoogleVerdictKind,
    GoogleVerifyError, GoogleVerifyRequest, JobServer, JobState, OnlineServices, ProtectJob,
    ProtectOutcome, Protector, ServerConfig, ServerError, SigningOption, SubmitRequest,
};
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

const OPERATOR_TOKEN: &str = "test-operator-token-0123456789abcdef";
const DEVICE_TOKEN: &str = "test-device-token-0123456789abcdef00";

fn work_root(test: &str) -> PathBuf {
    let base = std::env::var_os("CARGO_TARGET_TMPDIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/server-tests"),
        PathBuf::from,
    );
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = base.join(format!(
        "nexora-hardening-{test}-{}-{unique}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    root
}

#[derive(Debug)]
struct FakeProtector;

impl Protector for FakeProtector {
    fn protect(
        &self,
        job: &ProtectJob,
        _progress: &dyn Fn(JobState),
    ) -> Result<ProtectOutcome, ServerError> {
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

#[derive(Debug)]
struct GoogleDouble;

impl GoogleIntegrityVerifier for GoogleDouble {
    fn verify(&self, request: &GoogleVerifyRequest) -> Result<GoogleVerdict, GoogleVerifyError> {
        let verdict = |kind| GoogleVerdict {
            package_name: request.package_name.clone(),
            kind,
            expires_at_unix: 4_102_444_800,
        };
        match request.integrity_token.as_str() {
            "token-verified" => Ok(verdict(GoogleVerdictKind::Verified {
                strong_integrity: true,
            })),
            "token-verified-weak" => Ok(verdict(GoogleVerdictKind::Verified {
                strong_integrity: false,
            })),
            "token-manipulation" => Ok(verdict(GoogleVerdictKind::Manipulation {
                reason_code: "app_modified".to_owned(),
            })),
            _ => Err(GoogleVerifyError {
                code: "invalid_token".to_owned(),
                message: "the integrity token could not be decoded".to_owned(),
            }),
        }
    }
}

/// Server with auth tokens + KEK wired through env vars
/// unique to `test`, A1 double plugged in.
fn make_server(test: &str, root: PathBuf) -> Arc<JobServer> {
    let suffix = format!(
        "{}_{}",
        test.replace('-', "_").to_uppercase(),
        std::process::id()
    );
    let operator_env = format!("NEXORA_TEST_OPERATOR_{suffix}");
    let device_env = format!("NEXORA_TEST_DEVICE_{suffix}");
    let kek_env = format!("NEXORA_TEST_KEK_{suffix}");
    std::env::set_var(&operator_env, OPERATOR_TOKEN);
    std::env::set_var(&device_env, DEVICE_TOKEN);
    std::env::set_var(&kek_env, encode_base64(&[7_u8; 32]));
    let mut config = ServerConfig::new(root);
    config.cloud_project_number = Some(123_456_789);
    config.operator_token_env = Some(operator_env);
    config.device_token_env = Some(device_env);
    config.key_master_env = Some(kek_env);
    Arc::new(
        JobServer::with_online(
            config,
            Arc::new(FakeProtector),
            Arc::new(AllowAllAuthorizer),
            OnlineServices {
                google_verifier: Some(Arc::new(GoogleDouble)),
                email_verifier: None,
            },
        )
        .unwrap(),
    )
}

fn json(body: &[u8]) -> serde_json::Value {
    serde_json::from_slice(body).unwrap()
}

fn context(scope: Option<AuthScope>) -> RequestContext {
    RequestContext {
        identity: scope.map(|scope| AuthIdentity { scope }),
        peer: Some("127.0.0.1".into()),
    }
}

fn bind_online(server: &JobServer, package: &str) {
    let body = format!(
        r#"{{"schema_version":1,"package_name":"{package}","owner_email":"dueno@example.com","validation_mode":"online","a1_selected":true,"a2_selected":true}}"#
    );
    let response = handle(server, "POST", "/v1/packages/bind", body.as_bytes());
    assert!(
        matches!(response.status, 200 | 201),
        "bind failed: {}",
        String::from_utf8_lossy(&response.body)
    );
}

#[test]
fn auth_scopes_enforced_per_route_and_over_http() {
    let server = make_server("auth", work_root("auth"));

    // Public routes need no token.
    assert_eq!(
        handle_request(&server, &context(None), "GET", "/v1/health", b"").status,
        200
    );
    assert_eq!(
        handle_request(&server, &context(None), "GET", "/v1/catalog", b"").status,
        200
    );
    // Operator route without token: 401 + challenge.
    let denied = handle_request(
        &server,
        &context(None),
        "GET",
        "/v1/alerts?owner_email=a@b.co",
        b"",
    );
    assert_eq!(denied.status, 401);
    assert_eq!(json(&denied.body)["error"]["code"], "unauthorized");
    assert!(denied
        .headers
        .iter()
        .any(|(name, _)| name == "WWW-Authenticate"));
    // Device token on an operator route: 403 exact scope.
    let weak = handle_request(
        &server,
        &context(Some(AuthScope::Device)),
        "POST",
        "/v1/jobs",
        b"{}",
    );
    assert_eq!(weak.status, 403);
    assert_eq!(json(&weak.body)["error"]["code"], "forbidden_scope");
    // Device token reaches device routes (unknown package
    // proves it got past authz into routing).
    let device = handle_request(
        &server,
        &context(Some(AuthScope::Device)),
        "POST",
        "/v1/attestation/verify",
        br#"{"schema_version":1,"package_name":"com.example.none","integrity_token":"x"}"#,
    );
    assert_eq!(device.status, 404);
    // Operator token also covers device routes.
    let operator = handle_request(
        &server,
        &context(Some(AuthScope::Operator)),
        "POST",
        "/v1/attestation/verify",
        br#"{"schema_version":1,"package_name":"com.example.none","integrity_token":"x"}"#,
    );
    assert_eq!(operator.status, 404);

    // Over real HTTP: token parsing, wrong token, scope.
    let listener =
        nexora_shield_server::http::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = Arc::clone(&server);
    std::thread::spawn(move || {
        let _ = serve(&listener, &serving);
    });
    let request = |raw: &str| -> String {
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream.write_all(raw.as_bytes()).unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).unwrap();
        text
    };
    let health = request("GET /v1/health HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(health.starts_with("HTTP/1.1 200"), "{health}");
    assert!(health.contains("\"auth_required\": true"), "{health}");
    let no_token = request("POST /v1/jobs HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}");
    assert!(no_token.starts_with("HTTP/1.1 401"), "{no_token}");
    let wrong = request(
        "POST /v1/jobs HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer wrong-token-wrong-token-wrong-00\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert!(wrong.starts_with("HTTP/1.1 401"), "{wrong}");
    let device_http = request(&format!(
        "POST /v1/jobs HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {DEVICE_TOKEN}\r\nContent-Length: 2\r\n\r\n{{}}"
    ));
    assert!(device_http.starts_with("HTTP/1.1 403"), "{device_http}");
    let operator_http = request(&format!(
        "GET /v1/alerts?owner_email=dueno@example.com HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {OPERATOR_TOKEN}\r\n\r\n"
    ));
    // Auth passed; owner unknown is the routing answer.
    assert!(operator_http.starts_with("HTTP/1.1 404"), "{operator_http}");
}

#[test]
fn rate_limiter_refills_and_http_answers_429() {
    let limiter = RateLimiter::new(2, 60);
    assert_eq!(limiter.check("peer", 0), RateDecision::Allowed);
    assert_eq!(limiter.check("peer", 0), RateDecision::Allowed);
    match limiter.check("peer", 0) {
        RateDecision::Limited {
            retry_after_seconds,
        } => assert!((1..=30).contains(&retry_after_seconds)),
        RateDecision::Allowed => panic!("third request must be limited"),
    }
    // A different peer has its own bucket.
    assert_eq!(limiter.check("other", 0), RateDecision::Allowed);
    // Half a window refills one token (2 per 60 s).
    assert_eq!(limiter.check("peer", 30_000), RateDecision::Allowed);

    // HTTP surface: general ceiling of 3/min/IP.
    let root = work_root("ratelimit");
    let mut config = ServerConfig::new(root);
    config.limits.max_requests_per_minute_per_ip = 3;
    let server = Arc::new(
        JobServer::new(
            config,
            Arc::new(FakeProtector),
            Arc::new(AllowAllAuthorizer),
        )
        .unwrap(),
    );
    let listener =
        nexora_shield_server::http::bind_loopback("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = Arc::clone(&server);
    std::thread::spawn(move || {
        let _ = serve(&listener, &serving);
    });
    let mut statuses = Vec::new();
    let mut last = String::new();
    for _ in 0..4 {
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .write_all(b"GET /v1/health HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        last.clear();
        stream.read_to_string(&mut last).unwrap();
        statuses.push(last[9..12].to_owned());
    }
    assert_eq!(statuses, ["200", "200", "200", "429"]);
    assert!(last.contains("Retry-After:"), "{last}");
    assert!(last.contains("rate_limited"), "{last}");
}

#[test]
fn exposure_policy_is_fail_closed() {
    let no_auth = Authenticator::default();
    let with_operator = Authenticator::new(&[OPERATOR_TOKEN], &[], true).unwrap();
    let loopback: std::net::SocketAddr = "127.0.0.1:8787".parse().unwrap();
    let public: std::net::SocketAddr = "0.0.0.0:8787".parse().unwrap();

    assert!(validate_exposure(loopback, TransportSecurity::PlainLoopback, &no_auth).is_ok());
    assert!(validate_exposure(public, TransportSecurity::PlainLoopback, &with_operator).is_err());
    // Reverse proxy: loopback + operator token, both required.
    assert!(validate_exposure(loopback, TransportSecurity::ReverseProxy, &no_auth).is_err());
    assert!(validate_exposure(public, TransportSecurity::ReverseProxy, &with_operator).is_err());
    assert!(validate_exposure(loopback, TransportSecurity::ReverseProxy, &with_operator).is_ok());
    // Native TLS: any bind, but never without operator auth.
    assert!(validate_exposure(public, TransportSecurity::NativeTls, &no_auth).is_err());
    assert!(validate_exposure(public, TransportSecurity::NativeTls, &with_operator).is_ok());
    // Short tokens are refused at startup, exactly.
    assert!(Authenticator::new(&["short"], &[], true).is_err());
}

#[test]
fn persistence_restores_registry_alerts_and_jobs() {
    let root = work_root("persist");
    let ready_id;
    let queued_id;
    {
        let server = make_server("persist", root.clone());
        bind_online(&server, "com.example.persist");
        let report = handle(
            &server,
            "POST",
            "/v1/threat-reports",
            br#"{"schema_version":1,"package_name":"com.example.persist","events":[{"kind":"frida","occurred_at_unix_ms":1000,"app_version_code":1,"device_fingerprint":null,"occurrences":2}]}"#,
        );
        assert_eq!(
            report.status,
            202,
            "{}",
            String::from_utf8_lossy(&report.body)
        );
        let submit = |server: &JobServer| {
            server
                .submit(SubmitRequest {
                    apk: b"PK\x03\x04fake".to_vec(),
                    selection_json: r#"{"schema_version":3,"preset":"standard"}"#.into(),
                    signing: SigningOption::Unsigned {
                        play_certificate_sha256: None,
                    },
                    client_ref: None,
                    binding: None,
                })
                .unwrap()
        };
        ready_id = submit(&server);
        assert!(server.process_next());
        assert_eq!(server.status(&ready_id).unwrap().state, JobState::Ready);
        queued_id = submit(&server);
        // Server dropped here: queued job never ran.
    }
    let server = make_server("persist", root.clone());
    // Registry + alerts restored.
    let binding = handle(&server, "GET", "/v1/packages/com.example.persist", b"");
    assert_eq!(binding.status, 200);
    let panel = handle(
        &server,
        "GET",
        "/v1/alerts?owner_email=dueno@example.com",
        b"",
    );
    assert_eq!(panel.status, 200);
    assert_eq!(json(&panel.body)["total_events"], 1);
    // Ready job restored with downloadable artifacts.
    assert_eq!(server.status(&ready_id).unwrap().state, JobState::Ready);
    assert_eq!(server.download_apk(&ready_id).unwrap(), b"PROTECTED");
    // Queued job failed exactly; its directory is gone.
    let queued = server.status(&queued_id).unwrap();
    assert_eq!(queued.state, JobState::Failed);
    assert_eq!(queued.failure.unwrap().code, "server_restarted");
    assert!(!root.join("jobs").join(&queued_id).exists());
    assert_eq!(server.persistence_status(), "ok");

    // Corrupt state refuses startup instead of losing the
    // registry silently.
    std::fs::write(root.join("state/state.json"), b"{not json").unwrap();
    let config = ServerConfig::new(root);
    let refused = JobServer::new(
        config,
        Arc::new(FakeProtector),
        Arc::new(AllowAllAuthorizer),
    );
    assert!(refused.is_err());
}

fn deliver_body(
    package: &str,
    device_id: &str,
    public_key: &[u8; 32],
    token: Option<&str>,
) -> Vec<u8> {
    let token_json = token.map_or_else(|| "null".to_owned(), |token| format!("\"{token}\""));
    format!(
        r#"{{"schema_version":1,"package_name":"{package}","device_id":"{device_id}","device_public_key_base64":"{}","client_nonce_base64":"{}","integrity_token":{token_json}}}"#,
        encode_base64(public_key),
        encode_base64(&[9_u8; 16])
    )
    .into_bytes()
}

fn delivery_from(body: &[u8]) -> KeyDelivery {
    let value = json(body);
    KeyDelivery {
        package_name: value["package_name"].as_str().unwrap().into(),
        device_id: value["device_id"].as_str().unwrap().into(),
        key_version: u32::try_from(value["key_version"].as_u64().unwrap()).unwrap(),
        algorithm: "x25519+hkdf-sha256+chacha20poly1305",
        derivation: "hkdf-sha256(app-master, package|device|version)",
        ephemeral_public_key_base64: value["ephemeral_public_key_base64"]
            .as_str()
            .unwrap()
            .into(),
        nonce_base64: value["nonce_base64"].as_str().unwrap().into(),
        wrapped_key_base64: value["wrapped_key_base64"].as_str().unwrap().into(),
        client_nonce_base64: value["client_nonce_base64"].as_str().unwrap().into(),
        expires_at_unix: value["expires_at_unix"].as_u64().unwrap(),
    }
}

#[test]
fn key_delivery_is_attestation_gated_wrapped_and_per_device() {
    let server = make_server("keys", work_root("keys"));
    bind_online(&server, "com.example.keys");
    let registered = handle(
        &server,
        "POST",
        "/v1/keys/apps",
        br#"{"schema_version":1,"package_name":"com.example.keys"}"#,
    );
    assert_eq!(
        registered.status,
        200,
        "{}",
        String::from_utf8_lossy(&registered.body)
    );
    let document = json(&registered.body);
    assert_eq!(document["attestation_required"], true);
    assert_eq!(document["active_key_version"], 1);
    // No key material in the operator document.
    assert!(!String::from_utf8_lossy(&registered.body).contains("wrapped"));

    let device_id = "a".repeat(64);
    let private = [3_u8; 32];
    let public = x25519_public_key(&private);
    let deliver = |token: Option<&str>, public: &[u8; 32], device: &str| {
        handle_request(
            &server,
            &context(Some(AuthScope::Device)),
            "POST",
            "/v1/keys/deliver",
            &deliver_body("com.example.keys", device, public, token),
        )
    };

    // No token / manipulation verdict: nothing delivered.
    let no_token = deliver(None, &public, &device_id);
    assert_eq!(no_token.status, 403);
    assert_eq!(
        json(&no_token.body)["error"]["code"],
        "attestation_required"
    );
    let manipulation = deliver(Some("token-manipulation"), &public, &device_id);
    assert_eq!(manipulation.status, 403);
    assert_eq!(
        json(&manipulation.body)["error"]["code"],
        "attestation_failed"
    );

    // Verified: wrapped delivery unwraps to a stable
    // per-device key; tampering breaks authentication.
    let ok = deliver(Some("token-verified"), &public, &device_id);
    assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));
    let delivery = delivery_from(&ok.body);
    let key = unwrap_delivered_key(&private, &delivery).unwrap();
    let again = deliver(Some("token-verified"), &public, &device_id);
    let key_again = unwrap_delivered_key(&private, &delivery_from(&again.body)).unwrap();
    assert_eq!(*key, *key_again);
    let mut tampered = delivery.clone();
    tampered.key_version = 99;
    assert!(unwrap_delivered_key(&private, &tampered).is_err());
    // Wrong device private key cannot unwrap.
    assert!(unwrap_delivered_key(&[4_u8; 32], &delivery).is_err());

    // Another device derives a different key.
    let other_id = "b".repeat(64);
    let other_private = [5_u8; 32];
    let other = deliver(
        Some("token-verified"),
        &x25519_public_key(&other_private),
        &other_id,
    );
    assert_eq!(other.status, 200);
    let other_key = unwrap_delivered_key(&other_private, &delivery_from(&other.body)).unwrap();
    assert_ne!(*key, *other_key);

    // Pin mismatch: same device id, different public key.
    let mismatch = deliver(
        Some("token-verified"),
        &x25519_public_key(&[6_u8; 32]),
        &device_id,
    );
    assert_eq!(mismatch.status, 403);
    assert_eq!(json(&mismatch.body)["error"]["code"], "device_key_mismatch");

    // Rotation mints v2 and delivers a different key.
    let rotated = handle(
        &server,
        "POST",
        "/v1/keys/apps/com.example.keys/rotate",
        b"",
    );
    assert_eq!(rotated.status, 200);
    assert_eq!(json(&rotated.body)["active_key_version"], 2);
    let v2 = deliver(Some("token-verified"), &public, &device_id);
    let v2_delivery = delivery_from(&v2.body);
    assert_eq!(v2_delivery.key_version, 2);
    assert_ne!(*key, *unwrap_delivered_key(&private, &v2_delivery).unwrap());

    // Revoking the device cuts delivery; unrevoking
    // re-pins on the next verified delivery.
    let revoke = handle(
        &server,
        "POST",
        "/v1/keys/devices/revoke",
        format!(
            r#"{{"schema_version":1,"package_name":"com.example.keys","device_id":"{device_id}"}}"#
        )
        .as_bytes(),
    );
    assert_eq!(revoke.status, 200);
    let revoked = deliver(Some("token-verified"), &public, &device_id);
    assert_eq!(revoked.status, 403);
    assert_eq!(json(&revoked.body)["error"]["code"], "device_revoked");
    let unrevoke = handle(
        &server,
        "POST",
        "/v1/keys/devices/unrevoke",
        format!(
            r#"{{"schema_version":1,"package_name":"com.example.keys","device_id":"{device_id}"}}"#
        )
        .as_bytes(),
    );
    assert_eq!(unrevoke.status, 200);
    assert_eq!(
        deliver(Some("token-verified"), &public, &device_id).status,
        200
    );

    // Device scope cannot register/rotate (operator only).
    let forbidden = handle_request(
        &server,
        &context(Some(AuthScope::Device)),
        "POST",
        "/v1/keys/apps/com.example.keys/rotate",
        b"",
    );
    assert_eq!(forbidden.status, 403);
}

#[test]
fn key_delivery_not_configured_and_policy_variants() {
    // No KEK: registration answers 503 exactly.
    let config = ServerConfig::new(work_root("nokek"));
    let server = Arc::new(
        JobServer::new(
            config,
            Arc::new(FakeProtector),
            Arc::new(AllowAllAuthorizer),
        )
        .unwrap(),
    );
    bind_online(&server, "com.example.nokek");
    let refused = handle(
        &server,
        "POST",
        "/v1/keys/apps",
        br#"{"schema_version":1,"package_name":"com.example.nokek"}"#,
    );
    assert_eq!(refused.status, 503);
    assert_eq!(
        json(&refused.body)["error"]["code"],
        "key_delivery_not_configured"
    );

    // Attestation explicitly off (non-Play distribution):
    // delivery without a token works, recorded on record.
    let server = make_server("keypolicy", work_root("keypolicy"));
    bind_online(&server, "com.example.open");
    let registered = handle(
        &server,
        "POST",
        "/v1/keys/apps",
        br#"{"schema_version":1,"package_name":"com.example.open","attestation_required":false}"#,
    );
    assert_eq!(json(&registered.body)["attestation_required"], false);
    let private = [8_u8; 32];
    let ok = handle_request(
        &server,
        &context(Some(AuthScope::Device)),
        "POST",
        "/v1/keys/deliver",
        &deliver_body(
            "com.example.open",
            &"c".repeat(64),
            &x25519_public_key(&private),
            None,
        ),
    );
    assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));

    // STRONG required: verified-but-weak is refused.
    bind_online(&server, "com.example.strong");
    let _ = handle(
        &server,
        "POST",
        "/v1/keys/apps",
        br#"{"schema_version":1,"package_name":"com.example.strong","require_strong":true}"#,
    );
    let weak = handle_request(
        &server,
        &context(Some(AuthScope::Device)),
        "POST",
        "/v1/keys/deliver",
        &deliver_body(
            "com.example.strong",
            &"d".repeat(64),
            &x25519_public_key(&private),
            Some("token-verified-weak"),
        ),
    );
    assert_eq!(weak.status, 403);
    assert_eq!(
        json(&weak.body)["error"]["code"],
        "strong_integrity_required"
    );

    // Unbound package cannot register a key app.
    let unbound = handle(
        &server,
        "POST",
        "/v1/keys/apps",
        br#"{"schema_version":1,"package_name":"com.example.unbound"}"#,
    );
    assert_eq!(unbound.status, 404);
}

// Throwaway self-signed fixture (CN=localhost) for the
// TLS handshake test only. Never a real credential.
#[cfg(feature = "tls")]
const TLS_TEST_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUHw7rYlga4ngzO82orsa4FB6PDdQwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxNjIxNDc1M1oXDTM2MTIx
MzIxNDc1M1owFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEA3xmA3jqDTHBES8gMYf+m7l0lmWWPGkkS2hnKsFRRnGDU
/N5LUb5M8HvUohl3vwKp5LCCYxxZ4aejiHJbd842eN7A6uqO8CAgzCrq+bp1nzwi
Xz9LutQSjhrrBubQHTd1/5ZKCMETyh5Gr8xFyn3oU0XIsCxdCRz7JdSCmir/Difn
CpDLa+SDE2NyWFjq34NGGt/Dw+f3Je156eXYwsfBR8HqAhxFtS8T685JZp2y3irP
8n1R8cvbIAwL5HnJ60erJTsm/LLYJ/iXWMcjw3NGDimsiyFbR+lXc4Qy1CK4+zFE
lsmqBXYvfmipGoek1RUaw4QfHFXEyKfSbKvkxymZJwIDAQABo1MwUTAdBgNVHQ4E
FgQUUwigUCDcYfKNZ1m1mBGfLfHz84kwHwYDVR0jBBgwFoAUUwigUCDcYfKNZ1m1
mBGfLfHz84kwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAciHj
pOtv810V/RpYWsv7MLSjWupud6jkjOUSRleieA6Ar5VeCQx/ZxXrhfj2Bv8wiZ1g
tNsC5cbh3bJk7UG1zu60HsVFXb9TvTAxHGMAu1009DptEoalZeClQQbCVuVZ+OwW
iNLTma/ciVqdskOjdhAoo5hX949FkSLc7lnKdtXyjn1fk4JKaYkJ0BE42u+Er+z5
HO2PQZZxsskM0vyPs2YC3Mm3Svzt9OKBb5pXBNU/jyeGz0Ni00senlJjLPlX4Qrz
g4Yywl9LbCh4kJ03XkhexTdzAwYoKQPa6zIIlO/MaUZ82TyNr46HaOBt4P7iH63e
euqVSXKE2tBvenZbdA==
-----END CERTIFICATE-----
";
#[cfg(feature = "tls")]
const TLS_TEST_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDfGYDeOoNMcERL
yAxh/6buXSWZZY8aSRLaGcqwVFGcYNT83ktRvkzwe9SiGXe/AqnksIJjHFnhp6OI
clt3zjZ43sDq6o7wICDMKur5unWfPCJfP0u61BKOGusG5tAdN3X/lkoIwRPKHkav
zEXKfehTRciwLF0JHPsl1IKaKv8OJ+cKkMtr5IMTY3JYWOrfg0Ya38PD5/cl7Xnp
5djCx8FHweoCHEW1LxPrzklmnbLeKs/yfVHxy9sgDAvkecnrR6slOyb8stgn+JdY
xyPDc0YOKayLIVtH6VdzhDLUIrj7MUSWyaoFdi9+aKkah6TVFRrDhB8cVcTIp9Js
q+THKZknAgMBAAECggEAEB5omCXEHL6zwIHomx/8cJZcRBP5Xd3PteBNK6Y76z93
w/lPmc1VA77+ouOSKkPIAJTcJssCl3IkN5SDlUlZ2CvH5nEh+KlplTa4mWhmXSXc
GeOZ1hrCaG/7cRk2ChZauSejm7RPeLftRYBNvo6QPYv6LvhVlHX6k0YiVX8rxFrt
GqH9z5/dx+JO3krjtO7m3Gj3wNEo0lf3ZgQuVfuPKLt6/jU/snE0PrQTtbDt10XI
Ry+J1LWjjXpl1GZHXl7DvZGgDPIl8oj0d8oFiMAdA+bCAbp/GDK64m4MToMbLwEc
ZCYR/W2ZuADDclCP6YLByE8s5cPo8j001hYLTb/jEQKBgQD75oNnfgqLyIE6n+qn
wHAHPYzmXeHIHePiicfFx0CDoNVM9ShmZlq6H+wQOcpMsN5Ni2saxYfNEYwu/Q7Q
TuC0Ebb6J2PmNmGJ8uf23xt8EwfaURe8Htwk/naQGvSPbj0bgoP/P0dLUImWDCc+
lF9+poNPt3qsvODO7f55+4Ok7wKBgQDiuv94tgTtFm9zNst4mgqNWcqqQ6SrTPt+
gZtTJj7kwK3N43iph4ytR0w5MAkA2OxMEYysQ+vOTp+w2gD3Fr7C8Gh1ym4zYUtq
IlFKQwfWvVj5EtAbCnXBV/g9ba6/FveLkotLwRGwIrU0Ff/Tg+Bp79xb2/j0I3Mn
brwMPwN/SQKBgHe3v13xVjvG6DwfgpuFZvjZ9NwLZGICaqrgxpQltXCZgKZZoYDB
Rn9M6plvjcjTCmQaTaXkmT0KCPDQDjlMM5kBDlBnZiAkWkkAq+P1dw+Jz+KfRcN/
eysN0PV+ChsczmgDqI4n2c9ekHVCg2hHhfcgVioNznzIK6PNEnOQ6Kj7AoGBAIH6
2CiYmNxeh0gSurUKAlCkkFXp74Yw3ODaZnRVsaqsdzdYV71AszpHbIBAdHji4xx8
1xuO2KluU4gsgm8kv/m7nvcgNOsJtRVEVTvwj5bg+BfaXCmUZouP5gU5UvvDq+h8
+5RTO9OxIhaZIg9dRBMXaknTIra7d/G8Ptv6aAPZAoGBAJzfEfwpgsINlixGQ1ic
fz2uwNGAFX24M/wfcfY5xCbryHnLSh7WLaaLO+ySlYM8b9BD1SiWBYn4J292YHMT
QEp/MmK79nsn3vnobaxhl7eVqO6d2gbudcz+U4vYMhdbCsoPiV/xPEs0gTBKDA0p
SbAFGAhYQbimympIXusKoT7x
-----END PRIVATE KEY-----
";

#[cfg(feature = "tls")]
#[test]
fn native_tls_handshake_and_auth() {
    use nexora_shield_server::http::{serve_tls, tls_config_from_pem};
    // Garbage PEM is refused exactly.
    assert!(tls_config_from_pem("nope", "nope").is_err());
    assert!(tls_config_from_pem(TLS_TEST_CERT_PEM, "nope").is_err());

    let server = make_server("tls", work_root("tls"));
    let tls_config = tls_config_from_pem(TLS_TEST_CERT_PEM, TLS_TEST_KEY_PEM).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = Arc::clone(&server);
    std::thread::spawn(move || {
        let _ = serve_tls(&listener, &serving, tls_config);
    });

    // rustls client with a test-only accept-any verifier
    // (the fixture is self-signed; production clients pin
    // the real CA chain as usual).
    #[derive(Debug)]
    struct AcceptAny;
    impl nexora_shield_server::http::rustls::client::danger::ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &nexora_shield_server::http::rustls_pki_types::CertificateDer<'_>,
            _intermediates: &[nexora_shield_server::http::rustls_pki_types::CertificateDer<'_>],
            _server_name: &nexora_shield_server::http::rustls_pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: nexora_shield_server::http::rustls_pki_types::UnixTime,
        ) -> Result<
            nexora_shield_server::http::rustls::client::danger::ServerCertVerified,
            nexora_shield_server::http::rustls::Error,
        > {
            Ok(nexora_shield_server::http::rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &nexora_shield_server::http::rustls_pki_types::CertificateDer<'_>,
            dss: &nexora_shield_server::http::rustls::DigitallySignedStruct,
        ) -> Result<
            nexora_shield_server::http::rustls::client::danger::HandshakeSignatureValid,
            nexora_shield_server::http::rustls::Error,
        > {
            nexora_shield_server::http::rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &nexora_shield_server::http::rustls::crypto::ring::default_provider()
                    .signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &nexora_shield_server::http::rustls_pki_types::CertificateDer<'_>,
            dss: &nexora_shield_server::http::rustls::DigitallySignedStruct,
        ) -> Result<
            nexora_shield_server::http::rustls::client::danger::HandshakeSignatureValid,
            nexora_shield_server::http::rustls::Error,
        > {
            nexora_shield_server::http::rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &nexora_shield_server::http::rustls::crypto::ring::default_provider()
                    .signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(
            &self,
        ) -> Vec<nexora_shield_server::http::rustls::SignatureScheme> {
            nexora_shield_server::http::rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    let client_config = Arc::new(
        nexora_shield_server::http::rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth(),
    );
    let request = |raw: String| -> String {
        let connection = nexora_shield_server::http::rustls::ClientConnection::new(
            Arc::clone(&client_config),
            "localhost".try_into().unwrap(),
        )
        .unwrap();
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut tls = nexora_shield_server::http::rustls::StreamOwned::new(connection, stream);
        tls.write_all(raw.as_bytes()).unwrap();
        let mut text = String::new();
        let _ = tls.read_to_string(&mut text);
        text
    };
    let health = request("GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n".into());
    assert!(health.starts_with("HTTP/1.1 200"), "{health}");
    let denied =
        request("POST /v1/jobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}".into());
    assert!(denied.starts_with("HTTP/1.1 401"), "{denied}");
    let allowed = request(format!(
        "GET /v1/alerts?owner_email=dueno@example.com HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {OPERATOR_TOKEN}\r\n\r\n"
    ));
    assert!(allowed.starts_with("HTTP/1.1 404"), "{allowed}");
}
