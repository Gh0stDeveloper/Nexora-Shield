//! Round 9 (G0 attestation) end-to-end tests: the orchestrator's
//! attestation evaluation against the final APK, with a stub
//! provider attached to the real production executor.
//!
//! Gated on purpose: both tests SKIP unless
//! `NEXORA_SHIELD_EXECUTOR_E2E=1` is set, so the default suite stays
//! fast and green. They run the full production cycle over the
//! eligible fixture APK
//! (`tests/fixtures/executor_fixture/executor_fixture.apk`) with
//! attestation selected and a stub `AttestationVerifier` attached
//! via `OrdinaryProductionExecutor::with_attestation_verifier` —
//! the same seam a real provider adapter (analyst B's work over
//! `shield-attestation`) attaches to. Same environment as the
//! round-8 gated run (R8.2): `ANDROID_NDK_HOME`,
//! `NEXORA_SHIELD_NATIVE_SOURCE`, `NEXORA_SHIELD_SMALI_DIR`,
//! `JAVA_HOME`, `NEXORA_SHIELD_JAVA`.
//!
//! * accept: the stub returns `Verified` → the run completes,
//!   `Attestation` promotes on evidence whose detail names the
//!   provider, the server, the verdict and the final APK hash, and
//!   `ensure_ready()` passes.
//! * reject: the stub returns `Rejected` → the run fails closed
//!   after final verification, before any publication, with the
//!   exact rejection reason and no output APK.
//! * flow (round 10, phase G): the same seam, driven by the real
//!   `AttestationFlowVerifier` over the HMAC sample double —
//!   challenge, collect, single-use server verification —
//!   promotes `Attestation` with the same evidence shape.
//!
//! What this does NOT cover: the no-provider gate (ungated,
//! `tests/attestation.rs`,
//! `attestation_selected_without_provider_fails_closed_before_any_output`),
//! the provider trait itself (unit tests in
//! `registered_executor.rs` and `attestation_executor.rs`), and a
//! real provider — the stub is deterministic and network-free by
//! design, and the real provider is Pedro's G0 decision.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_attestation::SampleHmacEvidenceAuthenticator;
use nexora_shield_core::{
    execute_production_apk, AttestationCheckOutcome, AttestationCheckRequest,
    AttestationCheckVerdict, AttestationFlowVerifier, AttestationVerifier, DexSelectorPolicy,
    OrdinaryProductionExecutor, PlayCert, ProductionBuildContext, ProductionControl,
    ProductionOverrides, ProductionStage, ProtectionProfile, ProtectionRequest, Result,
    SigningCertSource, StageIntegration,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn test_directory(label: &str) -> PathBuf {
    let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "nexora-shield-core-attestation-e2e-{}-{label}-{counter}",
        std::process::id()
    ));
    if path.exists() {
        fs::remove_dir_all(&path).expect("remove stale test directory");
    }
    fs::create_dir_all(&path).expect("create test directory");
    path
}

fn cleanup(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

fn fixture_input(directory: &Path, name: &str) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/executor_fixture/executor_fixture.apk");
    let input = directory.join(name);
    fs::copy(&source, &input).expect("copy executor fixture");
    input
}

fn request_for(input: &Path, output: &Path) -> ProtectionRequest {
    ProtectionRequest {
        input: input.to_path_buf(),
        output: output.to_path_buf(),
        profile: ProtectionProfile::Hardened,
        align: false,
        allow_unsigned: true,
        overwrite: false,
        signing: None,
        signing_cert: Some(SigningCertSource::Play(PlayCert::Fingerprint([0x42; 32]))),
        zipalign: None,
        apksigner: None,
        public_report: None,
        private_report: None,
        native_library_selection: None,
    }
}

/// Prepare a context and promote Inspect/Configure through the real
/// readiness sequence, with attestation selected.
fn ready_context(
    input: &Path,
    output: &Path,
) -> (ProductionBuildContext, nexora_shield_core::DexPreflight) {
    let mut overrides = ProductionOverrides::default();
    overrides
        .set(ProductionControl::Attestation, true)
        .expect("enable attestation override");
    let mut context = ProductionBuildContext::prepare_with_selection(
        &request_for(input, output),
        &overrides,
        &DexSelectorPolicy::default(),
    )
    .expect("prepare valid plan");
    let preflight = context.inspect_dex().expect("inspect fixture input");
    let evidence = context
        .verify_readiness_inputs(&preflight)
        .expect("verify readiness inputs");
    context
        .promote_inspect_configure(&evidence)
        .expect("promote inspect/configure");
    (context, preflight)
}

fn assert_no_workspace_leftovers(directory: &Path) {
    let leftovers: Vec<String> = fs::read_dir(directory)
        .expect("read test directory")
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".nexora-o1-"))
        .collect();
    assert!(leftovers.is_empty(), "workspace leftovers: {leftovers:?}");
}

/// A deterministic stub provider: a fixed verdict, no network, no
/// server. Mirrors the `FakeAttestationVerifier` in
/// `registered_executor.rs` unit tests, at the integration level.
#[derive(Debug)]
struct StubVerifier {
    verdict: AttestationCheckVerdict,
}

// The trait forces `-> &str` on `provider_name` / `server`, so the
// literal returns trip `unnecessary_literal_bound`; the signature
// cannot be narrowed to `&'static str` in the impl.
#[allow(clippy::unnecessary_literal_bound)]
impl AttestationVerifier for StubVerifier {
    fn provider_name(&self) -> &str {
        "sample-hmac"
    }

    fn server(&self) -> &str {
        "https://attestation.example.invalid/v1/verify"
    }

    fn verify_build(&self, _request: &AttestationCheckRequest) -> Result<AttestationCheckOutcome> {
        Ok(AttestationCheckOutcome {
            provider: self.provider_name().to_owned(),
            server: self.server().to_owned(),
            verdict: self.verdict,
            reason_code: "sample_token_verified".to_owned(),
            strong_integrity: false,
            verified_at_unix_ms: 1_700_000_000_000,
        })
    }
}

fn executor_with_stub(
    input: &Path,
    output: &Path,
    verdict: AttestationCheckVerdict,
) -> OrdinaryProductionExecutor {
    OrdinaryProductionExecutor::from_request_and_environment(&request_for(input, output))
        .with_attestation_verifier(Rc::new(StubVerifier { verdict }))
}

fn executor_with_flow(input: &Path, output: &Path) -> OrdinaryProductionExecutor {
    // Round 10, phase G: the same seam, driven by the real flow
    // adapter over the HMAC sample double (provider + server
    // verifier). The key is test-only; the production server
    // attaches its own provider and verifier here instead.
    let key = [0x42; 32];
    let flow = AttestationFlowVerifier::with_default_ttl(
        SampleHmacEvidenceAuthenticator::new("sample-hmac", key).expect("sample provider"),
        SampleHmacEvidenceAuthenticator::new("sample-hmac", key).expect("sample verifier"),
        "https://attestation.example.invalid/v1/verify",
        key,
        [0x24; 16],
    )
    .expect("flow verifier")
    .with_provider_name("sample-hmac");
    OrdinaryProductionExecutor::from_request_and_environment(&request_for(input, output))
        .with_attestation_verifier(Rc::new(flow))
}

fn gate() -> bool {
    if std::env::var_os("NEXORA_SHIELD_EXECUTOR_E2E").is_none() {
        eprintln!(
            "skipping attestation e2e: set NEXORA_SHIELD_EXECUTOR_E2E=1 to run (needs the NDK/JDK/smali environment of the round-8 gated run)"
        );
        return false;
    }
    true
}

/// The stub accepts the final APK: the run completes, `Attestation`
/// promotes, and its evidence detail names the provider, the server,
/// the verdict and the final APK hash.
#[test]
fn attestation_e2e_stub_accept_promotes_attestation() {
    if !gate() {
        return;
    }
    let directory = test_directory("accept");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let (mut context, preflight) = ready_context(&input, &output);
    let executor = executor_with_stub(&input, &output, AttestationCheckVerdict::Verified);

    let evidence = execute_production_apk(&mut context, &preflight, &executor)
        .expect("verified attestation must complete the run");
    assert!(evidence.production_protected, "run must be protected");
    assert_eq!(evidence.output_sha256.len(), 64);
    assert_ne!(evidence.output_sha256, evidence.input_sha256);

    let attestation = evidence
        .stages
        .iter()
        .find(|stage| stage.stage == "attestation")
        .expect("attestation stage evidence present");
    assert_eq!(
        attestation.integration, "production-integrated",
        "attestation must promote on a verified outcome"
    );
    assert!(
        attestation.detail.contains("provider=sample-hmac"),
        "detail must name the provider: {}",
        attestation.detail
    );
    assert!(
        attestation
            .detail
            .contains("server=https://attestation.example.invalid/v1/verify"),
        "detail must name the server: {}",
        attestation.detail
    );
    assert!(
        attestation.detail.contains("verdict=verified"),
        "detail must record the verdict: {}",
        attestation.detail
    );
    assert!(
        attestation
            .detail
            .contains("reason_code=sample_token_verified"),
        "detail must record the reason code: {}",
        attestation.detail
    );
    assert!(
        attestation
            .detail
            .contains(&format!("output_sha256={}", evidence.output_sha256)),
        "detail must bind the final APK hash: {}",
        attestation.detail
    );

    let integration = context
        .stages()
        .iter()
        .find(|s| s.stage == ProductionStage::Attestation)
        .expect("attestation stage present in graph")
        .integration;
    assert_eq!(integration, StageIntegration::ProductionIntegrated);
    context.ensure_ready().expect("ensure_ready after accept");
    drop(evidence);
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// The stub rejects the final APK: the run fails closed after final
/// verification, before any publication, with the exact rejection
/// reason and no output APK.
#[test]
fn attestation_e2e_stub_reject_fails_closed_with_exact_reason() {
    if !gate() {
        return;
    }
    let directory = test_directory("reject");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("must-not-exist.apk");
    let (mut context, preflight) = ready_context(&input, &output);
    let executor = executor_with_stub(&input, &output, AttestationCheckVerdict::Rejected);

    let error = execute_production_apk(&mut context, &preflight, &executor)
        .expect_err("a rejected attestation verdict must fail closed");
    let message = error.to_string();
    assert!(
        message.contains("attestation verification rejected the protected APK"),
        "unexpected error: {message}"
    );
    assert!(
        message.contains("provider 'sample-hmac'"),
        "rejection must name the provider: {message}"
    );
    assert!(
        message.contains("reason 'sample_token_verified'"),
        "rejection must name the reason code: {message}"
    );
    assert!(
        message.contains("no APK created"),
        "rejection must state that nothing was produced: {message}"
    );
    assert!(
        !output.exists(),
        "a rejected run must not produce an output APK"
    );
    let integration = context
        .stages()
        .iter()
        .find(|s| s.stage == ProductionStage::Attestation)
        .expect("attestation stage present in graph")
        .integration;
    assert_ne!(
        integration,
        StageIntegration::ProductionIntegrated,
        "a rejected attestation must not promote"
    );
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}

/// The flow adapter accepts the final APK: the full
/// challenge → collect → single-use server verification runs
/// against the final signed APK, `Attestation` promotes, and the
/// evidence detail names the provider, the server, the verdict
/// and the final APK hash — the same shape the stub produces,
/// through the code path the real provider will use.
#[test]
fn attestation_e2e_flow_accept_promotes_attestation() {
    if !gate() {
        return;
    }
    let directory = test_directory("flow-accept");
    let input = fixture_input(&directory, "input.apk");
    let output = directory.join("output.apk");
    let (mut context, preflight) = ready_context(&input, &output);
    let executor = executor_with_flow(&input, &output);

    let evidence = execute_production_apk(&mut context, &preflight, &executor)
        .expect("verified attestation flow must complete the run");
    assert!(evidence.production_protected, "run must be protected");

    let attestation = evidence
        .stages
        .iter()
        .find(|stage| stage.stage == "attestation")
        .expect("attestation stage evidence present");
    assert_eq!(
        attestation.integration, "production-integrated",
        "attestation must promote on a verified flow outcome"
    );
    assert!(
        attestation.detail.contains("provider=sample-hmac"),
        "detail must name the provider: {}",
        attestation.detail
    );
    assert!(
        attestation.detail.contains("verdict=verified"),
        "detail must record the verdict: {}",
        attestation.detail
    );
    assert!(
        attestation
            .detail
            .contains(&format!("output_sha256={}", evidence.output_sha256)),
        "detail must bind the final APK hash: {}",
        attestation.detail
    );
    context.ensure_ready().expect("ensure_ready after accept");
    drop(evidence);
    drop(context);
    assert_no_workspace_leftovers(&directory);
    cleanup(&directory);
}
