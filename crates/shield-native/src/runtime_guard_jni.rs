use super::{image, reject};
use crate::memory_guard::{
    decide_capture, grave_signal, heartbeat_degraded, parse_executable_regions, terminate_process,
    watchdog_collection_failed, watchdog_tick, CaptureAction, Heartbeat, MemoryEvidence,
    MemoryModuleConfig, RegionBaseline,
};
use crate::obfuscated_messages::{
    MSG_ANDROID_GUARD_OBSERVATION_OR_VERIFICATION_FAILED, MSG_APK_GUARD_ALREADY_INITIALIZED,
    MSG_APK_GUARD_WAS_NOT_INITIALIZED, MSG_LIVE_INTEGRITY_CHECK_DENIED_THE_PROTECTED_OPERATION,
    MSG_RASP_DENIED_THE_PROTECTED_OPERATION, MSG_RASP_REQUIRES_REVERIFICATION_OR_DENIAL,
    MSG_SPLIT_APK_GUARD_REQUIRES_SPLIT_AWARE_PROTECTION,
};
use crate::r6::{reverify, startup_evidence, R6Evidence, R6Throttle, R6_REVERIFY_MIN_INTERVAL};
use crate::{RuntimeApkGuard, RuntimeError};
use jni::{
    objects::{JByteArray, JClass, JObject, JObjectArray, JString, JValue},
    sys::{jbyteArray, jint},
    JNIEnv,
};
use nexora_shield_attestation::{
    anonymous_device_fingerprint, evaluate_a1, report_before_close, threat_kind_for_signal,
    A1ClientConfig, ClientAttestationState, ClientValidationMode, NoAttestationProvider,
    NoServerThreatTransport, NoServerTransport, ThreatEvent, ThreatEventQueue,
};
use nexora_shield_integrity::{
    CertificateObservation, ModuleResponse, PackageObservation, Sha256Digest, ValidationMode,
};
use nexora_shield_rasp::{
    is_dbus_auth_rejection, parse_listening_sockets, BehaviorTracker, DebugObservation,
    EmulatorObservation, FridaObservation, HookInjectionObservation, ModuleEvidence,
    ModuleObservation, PolicyMode, ProcessObservation, RaspModule, RiskLevel, TempArtifact,
    FRIDA_CLUSTER_PORT, FRIDA_DEFAULT_PORT, FRIDA_SERVER_PATHS, XPOSED_ARTIFACT_PATHS,
};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering},
        Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

struct ActiveGuard {
    guard: RuntimeApkGuard,
    debuggable: bool,
    emulator: EmulatorObservation,
    application_id: String,
    /// Round 11 Fase 1, Grupo 1 (R6): what the live
    /// re-verification needs — the APK file on disk plus the
    /// startup certificate/package observations. Re-observing
    /// the certificate from `PackageManager` would only repeat
    /// the startup value (the OS kills the process on
    /// reinstall, so a changed signer cannot appear under a
    /// live process).
    apk_path: String,
    certificate: CertificateObservation,
    package: PackageObservation,
    /// The configured R6 response (`None` when R6 was not
    /// selected: no live verification runs then).
    r6: Option<ModuleResponse>,
    /// Throttle for live re-verification (at most one full
    /// check per interval per process).
    r6_throttle: Mutex<R6Throttle>,
    /// Latest R6 evidence (startup check, then each live
    /// re-verification). Read back through `nGetR6Evidence`.
    r6_evidence: Mutex<Option<R6Evidence>>,
    /// Fase 1 Grupo 2: latest RASP module evidence (startup
    /// decision, then each protected-use decision). A
    /// `Notify`/`LogOnly` event lives here and nowhere else —
    /// no reporting channel is invented (A2 is another group).
    /// Read back through `nGetRaspEvidence`.
    rasp_evidence: Mutex<Option<ModuleEvidence>>,
    /// Fase 1 Grupo 2 (R4): root observation collected at
    /// startup (artifact probes, mounts, cmdline, SELinux).
    /// Collected once: root state does not appear mid-process
    /// without the process being recreated, and re-probing the
    /// filesystem on every protected call would tax it.
    modified_system: nexora_shield_rasp::ModifiedSystemObservation,
    /// Fase 1 Grupo 3 (M1): watchdog state — config from the
    /// signed manifest, both watchers' heartbeats, the latest
    /// tick evidence, and the sticky deny a watchdog
    /// `Close`/`Degrade` sets. The threads themselves are
    /// spawned by `start` after the guard is installed; they
    /// read this state through the `GUARD` static.
    memory: MemoryState,
    /// Fase 1 Grupo 6 (A1): client attestation state — sticky
    /// manipulation block, pending-verification flag, latest
    /// evidence (`nGetAttestationEvidence`). Evaluated at
    /// startup and, while verification is pending, at
    /// protected-use points throttled like R6.
    a1_state: Mutex<ClientAttestationState>,
    a1_last_check: Mutex<Option<Instant>>,
    /// Fase 1 Grupo 6 (A2): bounded anonymized threat-event
    /// queue (`nGetThreatReportEvidence`), the anonymous
    /// device fingerprint hashed at startup (raw ANDROID_ID
    /// never stored), and the app version code events carry.
    threat_queue: Mutex<ThreatEventQueue>,
    device_fingerprint: Option<String>,
    app_version_code: u64,
}

/// Grupo 3 watchdog state, shared between the two watcher
/// threads and the protected-use path (`check`).
struct MemoryState {
    config: MemoryModuleConfig,
    heartbeats: Mutex<[Heartbeat; 2]>,
    /// Whether each watcher thread actually spawned. A peer
    /// that never spawned is stale from the first tick — a
    /// heartbeat that never beats must not read as "still
    /// starting up" forever.
    spawned: [AtomicBool; 2],
    evidence: Mutex<Option<MemoryEvidence>>,
    deny_sticky: AtomicBool,
    tick_counter: AtomicU64,
    started: Instant,
    /// Grupo 3 (M2): signed-region baseline + last re-hash,
    /// shared by both watchers and the use-point fallback.
    region_baseline: Mutex<RegionBaseline>,
    last_region_check: Mutex<Option<Instant>>,
}

impl MemoryState {
    fn new(config: MemoryModuleConfig) -> Self {
        Self {
            config,
            heartbeats: Mutex::new([Heartbeat::default(), Heartbeat::default()]),
            spawned: [AtomicBool::new(false), AtomicBool::new(false)],
            evidence: Mutex::new(None),
            deny_sticky: AtomicBool::new(false),
            tick_counter: AtomicU64::new(0),
            started: Instant::now(),
            region_baseline: Mutex::new(RegionBaseline::default()),
            last_region_check: Mutex::new(None),
        }
    }
}
static GUARD: OnceLock<ActiveGuard> = OnceLock::new();
/// Bloqueo 3 (multiproceso): `nStart` is idempotent per
/// process. Each declared process gets its own guard
/// provider clone and therefore its own first `nStart`
/// (separate process, separate statics, full decision —
/// Maximum denies in `:vpn` exactly like in the main
/// process); a second call in the SAME process returns the
/// status the first installation produced, without
/// re-running the decision or re-applying poison. The lock
/// serializes concurrent first calls so the loser observes
/// the installed guard instead of racing the `OnceLock`.
static START_LOCK: Mutex<()> = Mutex::new(());
/// Status word of the installed guard, for the idempotent
/// second `nStart`. Written before `GUARD` is set, under
/// `START_LOCK`, so a reader that sees `GUARD` set under
/// the same lock always reads the real status.
static GUARD_START_STATUS: AtomicI32 = AtomicI32::new(0);
type Result<T> = std::result::Result<T, RuntimeError>;
fn failed() -> RuntimeError {
    RuntimeError::obfuscated(MSG_ANDROID_GUARD_OBSERVATION_OR_VERIFICATION_FAILED)
}

/// Grupo 4 (O4): the startup certificate lineage (current
/// signers plus rotation lineage) as raw SHA-256 hashes, for
/// the content derivation that opens sealed assets. `None`
/// when the guard was never installed — a sealed asset then
/// fails closed instead of deriving from an unobserved
/// signer. The observation is the startup one, for the same
/// reason R6 reuses it: the OS kills the process on
/// reinstall, so the signer cannot change under a live
/// process.
pub(super) fn certificate_hashes() -> Option<Vec<[u8; 32]>> {
    let guard = GUARD.get()?;
    let mut hashes: Vec<[u8; 32]> = guard
        .certificate
        .current
        .iter()
        .chain(guard.certificate.lineage.iter())
        .map(|digest| *digest.as_bytes())
        .collect();
    hashes.sort_unstable();
    hashes.dedup();
    Some(hashes)
}

pub(super) fn check(env: &mut JNIEnv<'_>) -> Result<()> {
    if image()?.guard_key.is_none() {
        return Ok(());
    }
    let guard = GUARD
        .get()
        .ok_or(RuntimeError::obfuscated(MSG_APK_GUARD_WAS_NOT_INITIALIZED))?;
    // Fase 1 Grupo 3 (M1): a watchdog Close/Degrade denies
    // sticky — the next clean tick does not restore the app,
    // so removing the evidence buys nothing. And if neither
    // watcher has beaten inside the stale window, this
    // operation degrades: killing or parking the watchdog
    // must not open a window at the next protected use. The
    // heartbeat degrade is not sticky (a watcher beating
    // again lets the next call through — an OS freeze must
    // not brick the app).
    if guard.memory.deny_sticky.load(Ordering::SeqCst) {
        return Err(RuntimeError::obfuscated(
            MSG_RASP_DENIED_THE_PROTECTED_OPERATION,
        ));
    }
    if guard.memory.config.watchdog_enabled() {
        let heartbeats = *guard
            .memory
            .heartbeats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if heartbeat_degraded(
            &heartbeats,
            guard.memory.started,
            Instant::now(),
            &guard.memory.config,
        ) {
            return Err(RuntimeError::obfuscated(
                MSG_RASP_DENIED_THE_PROTECTED_OPERATION,
            ));
        }
    }
    // Fase 1 Grupo 6 (A1): a manipulation verdict blocks
    // stickily, and while verification is pending (mixed mode
    // offline) the exchange is retried at protected-use points
    // at most once a minute — reconnecting is noticed without
    // a network callback, and a manipulation verdict then
    // blocks immediately.
    if guard.guard.a1_applied {
        let (blocked, pending) = {
            let state = guard
                .a1_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (state.is_blocked(), state.pending_verification())
        };
        if blocked {
            return Err(RuntimeError::obfuscated(
                MSG_RASP_DENIED_THE_PROTECTED_OPERATION,
            ));
        }
        if pending {
            let due = guard
                .a1_last_check
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_none_or(|last| last.elapsed() >= std::time::Duration::from_secs(60));
            if due {
                a1_check(guard)?;
            }
        }
    }
    let outcome = decision(env, guard)?;
    harden_against_memory_scan(
        guard,
        outcome.evidence.policy_mode == PolicyMode::ReportOnly,
    );
    let decision = &outcome.decision;
    // Fase 1 Grupo 2 response semantics: a module `Close`
    // poisons the derivation AND denies the operation; a
    // `Degrade` denies without poisoning; `Notify`/`LogOnly`
    // were recorded in the evidence and allow the call. The
    // legacy fused-corruption decision poisons without
    // denying (the call proceeds and fails at the content
    // decrypt, as if the data were corrupt). No log, no toast,
    // no error naming the check.
    RuntimeApkGuard::apply_response(decision);
    // Fase 1 Grupo 3 (M4): a grave signal at a protected use
    // captures exactly as one found by the watchdog — wipe
    // and close under `close`, degrade under `notify`. This
    // is also the whole M4 behaviour when M1 was not
    // selected: capture then only fires at use points, never
    // in the background (warned at protect time).
    let capture = apply_capture(
        guard,
        grave_signal(&outcome),
        outcome.evidence.policy_mode == PolicyMode::ReportOnly,
    );
    if capture == CaptureAction::Degrade || decision.deny_operation {
        return Err(RuntimeError::obfuscated(
            MSG_RASP_DENIED_THE_PROTECTED_OPERATION,
        ));
    }
    // Round 11 Fase 1, Grupo 1 (R6): the RASP decision passed,
    // so run the throttled live integrity re-verification. A
    // failed re-verification applies the configured R6 response
    // (deny for Close/Degrade, record-and-allow for Notify/
    // LogOnly). When R6 was not selected this is a no-op.
    // Grupo 3 (M2 without M1): no watchdog runs, so the
    // region re-hash happens here, throttled by the region
    // interval, with the same tick decision semantics
    // (grave on mismatch, capture included). With M1 the
    // tick already does this in the background.
    if guard.memory.config.m2.is_some()
        && !guard.memory.config.watchdog_enabled()
        && region_mismatch(guard)
    {
        let tick = next_tick(guard);
        let outcome = watchdog_tick(&guard.memory.config, &outcome, false, true, tick);
        let deny = outcome.deny_operation;
        apply_memory_tick(guard, outcome);
        if deny {
            return Err(RuntimeError::obfuscated(
                MSG_RASP_DENIED_THE_PROTECTED_OPERATION,
            ));
        }
    }
    r6_check(guard)?;
    Ok(())
}

/// Round 11 Fase 1, Grupo 1 (R6): throttled live integrity
/// re-verification at a protected-use point.
///
/// * R6 not selected: no-op.
/// * A failed `Close`/`Degrade` re-verification stays denied
///   for the rest of the process, even inside the throttle
///   window — the stored evidence is sticky, so a tampered APK
///   cannot buy 60 s of allowed calls after the first failed
///   check.
/// * Otherwise the full verification runs at most once per
///   [`R6_REVERIFY_MIN_INTERVAL`]; a clean re-verification
///   allows the operation, a failed one applies the configured
///   response (`Close` also poisons the content derivation, so
///   every later content open fails closed too).
fn r6_check(active: &ActiveGuard) -> Result<()> {
    let Some(response) = active.r6 else {
        return Ok(());
    };
    if let Some(evidence) = active
        .r6_evidence
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
    {
        if !evidence.clean
            && matches!(
                evidence.response,
                ModuleResponse::Close | ModuleResponse::Degrade
            )
        {
            return Err(RuntimeError::obfuscated(
                MSG_LIVE_INTEGRITY_CHECK_DENIED_THE_PROTECTED_OPERATION,
            ));
        }
    }
    let now = Instant::now();
    let mut throttle = active
        .r6_throttle
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !throttle.check_due(now) {
        return Ok(());
    }
    throttle.mark_checked(now);
    drop(throttle);
    let evidence = reverify(
        Path::new(&active.apk_path),
        image()?,
        &active.certificate,
        &active.package,
        response,
    );
    let clean = evidence.clean;
    *active
        .r6_evidence
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(evidence);
    if !clean {
        // Fase 1 Grupo 6 (A2): a failed live re-verification
        // is an app-modification event.
        enqueue_threats(
            active,
            [("r6", "integrity.live_reverify_failed")].into_iter(),
        );
        match response {
            ModuleResponse::Close => {
                crate::content_decrypt::poison_content_derivation();
                // Grupo 3 (M4): a failed live-integrity
                // re-verification under `close` is a grave
                // integrity failure; with M4 `close` the
                // capture response is wipe + terminate, not
                // just poison + deny.
                if active.memory.config.m4 == Some(ModuleResponse::Close) {
                    capture_close(active);
                }
                return Err(RuntimeError::obfuscated(
                    MSG_LIVE_INTEGRITY_CHECK_DENIED_THE_PROTECTED_OPERATION,
                ));
            }
            ModuleResponse::Degrade => {
                return Err(RuntimeError::obfuscated(
                    MSG_LIVE_INTEGRITY_CHECK_DENIED_THE_PROTECTED_OPERATION,
                ));
            }
            ModuleResponse::Notify | ModuleResponse::LogOnly => {
                // Recorded in the evidence; the operation proceeds.
            }
        }
    }
    Ok(())
}

/// JNI entry: `NativeShield.nGetR6Evidence()[B` (round 11 Fase
/// 1, Grupo 1, R6). Returns the latest R6 evidence record as
/// JSON bytes (startup check, then each live re-verification),
/// or `null` when R6 is not selected for this build or no check
/// has run yet. The evidence is local in-process state — counts
/// and failure reasons, no secrets — so returning it to the
/// stub's trust domain (the same process) leaks nothing the app
/// could not already read.
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_get_r6_evidence(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jbyteArray {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let guard = GUARD.get()?;
        let evidence = guard
            .r6_evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let evidence = evidence.as_ref()?;
        serde_json::to_vec(evidence).ok()
    }));
    match result {
        Ok(Some(bytes)) => env
            .byte_array_from_slice(&bytes)
            .map_or(std::ptr::null_mut(), JByteArray::into_raw),
        Ok(None) | Err(_) => std::ptr::null_mut(),
    }
}

/// JNI entry: `NativeShield.nGetRaspEvidence()[B` (Fase 1
/// Grupo 2). Returns the latest RASP module evidence record as
/// JSON bytes, or `null` when no decision has run yet. Local
/// in-process state — module ids, signal codes and responses,
/// no paths and no secrets.
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_get_rasp_evidence(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jbyteArray {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let guard = GUARD.get()?;
        let evidence = guard
            .rasp_evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let evidence = evidence.as_ref()?;
        serde_json::to_vec(evidence).ok()
    }));
    match result {
        Ok(Some(bytes)) => env
            .byte_array_from_slice(&bytes)
            .map_or(std::ptr::null_mut(), JByteArray::into_raw),
        Ok(None) | Err(_) => std::ptr::null_mut(),
    }
}

/// JNI entry: `NativeShield.nSecureWindowEnabled()Z` (Fase 1
/// Grupo 2, R7). True when R7 is recorded as applied in the
/// signed manifest; the stub registers the `FLAG_SECURE`
/// lifecycle callbacks only then. False before `nStart` — the
/// manifest has not been verified yet, so nothing is claimed.
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_secure_window_enabled(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jni::sys::jboolean {
    let enabled = std::panic::catch_unwind(|| {
        GUARD
            .get()
            .is_some_and(|guard| guard.guard.secure_window_enabled())
    })
    .unwrap_or(false);
    jni::sys::jboolean::from(enabled)
}

/// JNI entry: `NativeShield.nGetMemoryEvidence()[B` (Fase 1
/// Grupo 3, M1). Returns the latest watchdog tick evidence as
/// JSON bytes, or `null` when M1 is not applied or no tick
/// has run yet. Local in-process state — module ids, signal
/// codes and responses, no paths and no secrets.
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_get_memory_evidence(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jbyteArray {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let guard = GUARD.get()?;
        let evidence = guard
            .memory
            .evidence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let evidence = evidence.as_ref()?;
        serde_json::to_vec(evidence).ok()
    }));
    match result {
        Ok(Some(bytes)) => env
            .byte_array_from_slice(&bytes)
            .map_or(std::ptr::null_mut(), JByteArray::into_raw),
        Ok(None) | Err(_) => std::ptr::null_mut(),
    }
}

/// Fase 1 Grupo 6 (A1): evaluate online attestation once
/// against the Fase 3 transport hook. Fase 1 ships only
/// `NoServerTransport` (no server exists yet — it reports the
/// exact reason instead of fabricating a verdict) and the
/// provider is never reached without a server challenge; when
/// the Fase 3 transport lands it passes the installed Play
/// Integrity provider here. Mixed mode therefore runs on local
/// checks with verification pending, and online mode refuses
/// to boot — fail-closed by the protector user's design,
/// warned at protect time. The cached verdict stays the
/// existing stub-driven D4 path (slots 4103-4108); this core
/// consults a parsed verdict only when a caller supplies one,
/// which no Fase 1 caller can mint without a server.
fn a1_check(active: &ActiveGuard) -> Result<()> {
    if !active.guard.a1_applied {
        return Ok(());
    }
    let image = image()?;
    let slot = |slot: u32| image.constant_bits(slot).ok().unwrap_or(0);
    let config = A1ClientConfig {
        applied: true,
        mode: match active.guard.validation_mode {
            ValidationMode::Local => ClientValidationMode::Local,
            ValidationMode::Mixed => ClientValidationMode::Mixed,
            ValidationMode::Online => ClientValidationMode::Online,
        },
        cloud_project_configured: slot(crate::content_decrypt::ATTESTATION_CLOUD_PROJECT_SLOT) != 0,
        cached_verdict_opt_in: slot(crate::content_decrypt::CACHED_VERDICT_ENABLED_SLOT) != 0,
        cached_verdict_max_ttl_seconds: slot(crate::content_decrypt::CACHED_VERDICT_MAX_TTL_SLOT)
            .cast_signed(),
    };
    let now_unix_seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        });
    let evidence = {
        let mut state = active
            .a1_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        evaluate_a1(
            &mut state,
            &config,
            &NoServerTransport,
            &NoAttestationProvider,
            None,
            now_unix_seconds,
        )
    };
    *active
        .a1_last_check
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
    if evidence.decision.allows() {
        Ok(())
    } else {
        Err(RuntimeError::obfuscated(
            MSG_RASP_REQUIRES_REVERIFICATION_OR_DENIAL,
        ))
    }
}

/// JNI entry: `NativeShield.nGetAttestationEvidence()[B`
/// (Fase 1 Grupo 6, A1). Returns the latest A1 evidence as
/// JSON bytes — effective validation mode, decision and exact
/// reason — or `null` when A1 is not applied or no evaluation
/// has run. Local in-process state, no token and no device
/// data.
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_get_attestation_evidence(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jbyteArray {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let guard = GUARD.get()?;
        if !guard.guard.a1_applied {
            return None;
        }
        let state = guard
            .a1_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        serde_json::to_vec(state.last_evidence()?).ok()
    }));
    match result {
        Ok(Some(bytes)) => env
            .byte_array_from_slice(&bytes)
            .map_or(std::ptr::null_mut(), JByteArray::into_raw),
        Ok(None) | Err(_) => std::ptr::null_mut(),
    }
}

/// Fase 1 Grupo 6 (A2): queue one anonymized event per fired
/// signal that has a panel kind, when A2 is applied. Off means
/// nothing is recorded for reporting. Coalescing and the cap
/// live in the queue core.
fn enqueue_threats<'a>(active: &ActiveGuard, signals: impl Iterator<Item = (&'a str, &'a str)>) {
    if !active.guard.a2_applied {
        return;
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        });
    let mut queue = active
        .threat_queue
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (module, code) in signals {
        if let Some(kind) = threat_kind_for_signal(module, code) {
            queue.push(ThreatEvent::new(
                kind,
                now_ms,
                active.app_version_code,
                active.device_fingerprint.clone(),
            ));
        }
    }
}

/// Fase 1 Grupo 6 (M4 + A2 ordering, plan §2.3): attempt the
/// threat report BEFORE the wipe and close, bounded by the
/// core's 2 s timeout, or not at all. Fase 1's transport
/// reports no server with the exact reason and returns
/// immediately, so the close is never delayed today; the
/// ordering is the same one the Fase 3 transport will run
/// under. A failed report never prevents wipe + close.
fn capture_close(active: &ActiveGuard) {
    let mut queue = active
        .threat_queue
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    report_before_close(
        &mut queue,
        &NoServerThreatTransport,
        crate::content_decrypt::wipe_live_key_material,
        terminate_process,
    );
}

/// JNI entry: `NativeShield.nGetThreatReportEvidence()[B`
/// (Fase 1 Grupo 6, A2). Returns the local queue record as
/// JSON bytes — cap, dropped count and the queued anonymized
/// events — or `null` when A2 is not applied. Local
/// in-process state; the events themselves are the
/// anonymized panel shape, nothing personal to leak.
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_get_threat_report_evidence(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jbyteArray {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let guard = GUARD.get()?;
        if !guard.guard.a2_applied {
            return None;
        }
        let queue = guard
            .threat_queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        serde_json::to_vec(&serde_json::json!({
            "queue_cap": queue.cap(),
            "queued": queue.len(),
            "dropped": queue.dropped(),
            "transport": "none_fase3_hook",
            "events": queue.events(),
        }))
        .ok()
    }));
    match result {
        Ok(Some(bytes)) => env
            .byte_array_from_slice(&bytes)
            .map_or(std::ptr::null_mut(), JByteArray::into_raw),
        Ok(None) | Err(_) => std::ptr::null_mut(),
    }
}

/// Read ANDROID_ID for the A2 anonymous fingerprint. Fail-open
/// (`None` on any failure, exception cleared): reporting must
/// never break the boot. The caller hashes it immediately.
fn android_id(env: &mut JNIEnv<'_>, context: &JObject<'_>) -> Option<String> {
    let resolver = env
        .call_method(
            context,
            "getContentResolver",
            "()Landroid/content/ContentResolver;",
            &[],
        )
        .and_then(jni::objects::JValueOwned::l)
        .ok()?;
    if resolver.is_null() {
        return None;
    }
    let key = env.new_string("android_id").ok()?;
    let value = env.call_static_method(
        "android/provider/Settings$Secure",
        "getString",
        "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;",
        &[
            JValue::Object(&resolver),
            JValue::Object(&JObject::from(key)),
        ],
    );
    let Ok(value) = value.and_then(jni::objects::JValueOwned::l) else {
        let _ = env.exception_clear();
        return None;
    };
    if value.is_null() {
        return None;
    }
    let text = JString::from(value);
    let owned = env.get_string(&text).ok()?.to_str().ok()?.to_owned();
    Some(owned).filter(|id| !id.is_empty())
}

/// Fase 1 Grupo 3 (M1): spawn the two watchdog threads,
/// offset by half an interval so an observation lands roughly
/// every half interval and each watcher sees the other's
/// heartbeat age vary. Unnamed threads on purpose: a thread
/// name is visible in `/proc/self/task/*/comm` and would hand
/// an attacker the exact tids to park. A spawn failure is
/// recorded (`spawned` stays false, so the peer reads stale
/// and the use-point heartbeat degrade arms) and never fails
/// the boot.
fn spawn_watchdogs() {
    let Some(guard) = GUARD.get() else {
        return;
    };
    let interval = guard.memory.config.watchdog_interval;
    for (index, spawned_flag) in guard.memory.spawned.iter().enumerate() {
        let offset = if index == 0 {
            std::time::Duration::ZERO
        } else {
            interval / 2
        };
        let spawned = std::thread::Builder::new().spawn(move || {
            if !offset.is_zero() {
                std::thread::sleep(offset);
            }
            loop {
                // A panicking tick must not kill the watcher
                // silently: catch it, record a collection
                // failure (degrade sticky), and keep beating.
                let ticked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    watchdog_tick_once(index);
                }));
                if ticked.is_err() {
                    if let Some(active) = GUARD.get() {
                        apply_memory_tick(active, watchdog_collection_failed(next_tick(active)));
                        beat(active, index);
                    }
                }
                std::thread::sleep(interval);
            }
        });
        if spawned.is_ok() {
            spawned_flag.store(true, Ordering::SeqCst);
        }
    }
}

fn next_tick(active: &ActiveGuard) -> u64 {
    active.memory.tick_counter.fetch_add(1, Ordering::SeqCst) + 1
}

fn beat(active: &ActiveGuard, index: usize) {
    active
        .memory
        .heartbeats
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)[index]
        .beat(Instant::now());
}

/// One watchdog tick: collect the observation (no `JNIEnv` —
/// see `collect_observation`), evaluate it with the Grupo 2
/// evaluators, decide with the portable tick core, apply
/// poison/sticky-deny, store the evidence, and beat. The
/// peer's heartbeat is checked before beating our own, so a
/// peer that stopped is reported by the survivor.
fn watchdog_tick_once(index: usize) {
    let Some(active) = GUARD.get() else {
        return;
    };
    let tick = next_tick(active);
    let peer = 1 - index;
    let peer_stale = !active.memory.spawned[peer].load(Ordering::SeqCst)
        || active
            .memory
            .heartbeats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)[peer]
            .is_stale(Instant::now(), active.memory.config.peer_stale_after());
    let outcome = match collect_observation(active, false, false) {
        Ok(observation) => {
            let evaluated = evaluate_and_store(active, &observation);
            let region_mismatch = region_mismatch(active);
            watchdog_tick(
                &active.memory.config,
                &evaluated,
                peer_stale,
                region_mismatch,
                tick,
            )
        }
        Err(_) => watchdog_collection_failed(tick),
    };
    // Re-assert the non-dumpable hardening: injected code that
    // set it back buys at most one tick of scannability.
    harden_against_memory_scan(active, false);
    apply_memory_tick(active, outcome);
    beat(active, index);
}

/// Grupo 3 (M2): re-hash the signed executable regions if
/// the region interval has elapsed, and report whether any
/// region mismatched its baseline. Throttled by
/// `region_interval` whoever calls it (watchdog tick, or a
/// protected use when M2 runs without M1). Collection is
/// fail-open: an unreadable maps/mem is unavailable
/// evidence, never a mismatch and never a boot failure.
/// Region bytes are read through `/proc/self/mem` in 64 KiB
/// chunks (safe Rust, no pointer dereference) and hashed
/// incrementally, so a tens-of-MiB library never allocates
/// its size. Cost per check: SHA-256 over the signed
/// executable bytes (see `REGION_DEFAULT_INTERVAL`).
fn region_mismatch(active: &ActiveGuard) -> bool {
    use sha2::Digest as _;
    use std::io::{Read as _, Seek, SeekFrom};
    if active.memory.config.m2.is_none() {
        return false;
    }
    {
        let mut last = active
            .memory
            .last_region_check
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if let Some(previous) = *last {
            if now.duration_since(previous) < active.memory.config.region_interval {
                return false;
            }
        }
        *last = Some(now);
    }
    let Ok(maps) = proc_text("/proc/self/maps", 4 * 1024 * 1024) else {
        return false;
    };
    let regions = parse_executable_regions(&maps, &active.guard.signed_libraries);
    if regions.is_empty() {
        return false;
    }
    let Ok(mut mem) = std::fs::File::open("/proc/self/mem") else {
        return false;
    };
    let mut current = Vec::with_capacity(regions.len());
    for region in regions {
        let digest = (|| -> Option<[u8; 32]> {
            mem.seek(SeekFrom::Start(region.start)).ok()?;
            let mut hasher = sha2::Sha256::new();
            let mut remaining = region.end.checked_sub(region.start)?;
            let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
            while remaining > 0 {
                let want = usize::try_from(remaining.min(buffer.len() as u64)).ok()?;
                let read = mem.read(&mut buffer[..want]).ok()?;
                if read == 0 {
                    return None;
                }
                hasher.update(&buffer[..read]);
                remaining -= read as u64;
            }
            Some(hasher.finalize().into())
        })();
        current.push((region, digest));
    }
    active
        .memory
        .region_baseline
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .check(&current)
        .mismatched
        > 0
}

/// Apply one tick decision: poison the derivation and/or set
/// the sticky deny, and store the evidence record. Never
/// kills the process here — that is M4, and it decides from
/// the same evidence (`grave`).
fn apply_memory_tick(active: &ActiveGuard, outcome: crate::memory_guard::MemoryTickOutcome) {
    if outcome.poison_key {
        crate::content_decrypt::poison_content_derivation();
    }
    if outcome.deny_operation {
        active.memory.deny_sticky.store(true, Ordering::SeqCst);
    }
    // Fase 1 Grupo 6 (A2): the tick's synthetic M1/M2 signals
    // queue here (the R signals already queued in
    // evaluate_and_store).
    enqueue_threats(
        active,
        outcome
            .evidence
            .signals
            .iter()
            .filter(|signal| signal.module == "m1" || signal.module == "m2")
            .map(|signal| (signal.module.as_str(), signal.code.as_str())),
    );
    // Grupo 3 (M4) + Grupo 6 (A2): the close attempts the
    // threat report first (bounded), then wipes and
    // terminates — report before close or not at all.
    if outcome.capture_action == CaptureAction::WipeAndClose {
        capture_close(active);
    }
    *active
        .memory
        .evidence
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(outcome.evidence);
}

/// Fase 1 Grupo 2 (R4): collect the root observation once at
/// startup. Every probe is fail-open at collection — an
/// unreadable file or a path the app cannot stat is no
/// evidence, never clean proof and never a boot failure: root
/// is a signal, not a block.
fn collect_modified_system() -> nexora_shield_rasp::ModifiedSystemObservation {
    let existing: Vec<&str> = nexora_shield_rasp::ROOT_ARTIFACT_PATHS
        .iter()
        .copied()
        .filter(|path| Path::new(path).exists())
        .collect();
    nexora_shield_rasp::classify_root_observation(
        &existing,
        &std::fs::read_to_string("/proc/mounts").unwrap_or_default(),
        &std::fs::read_to_string("/proc/cmdline").unwrap_or_default(),
        &std::fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default(),
    )
}

/// Temporal behavior tracker (R2): baseline at the first
/// collection (startup), deltas on every later collection —
/// watchdog ticks and protected uses alike. Process-lifetime
/// state, like the guard itself.
static BEHAVIOR_TRACKER: Mutex<BehaviorTracker> = Mutex::new(BehaviorTracker::new());

/// Anti-memory-scanning hardening: mark this process
/// non-dumpable (`PR_SET_DUMPABLE = 0`). The kernel then denies
/// `/proc/<pid>/mem`, `/proc/<pid>/maps` and ptrace attach to
/// every non-root process — including same-uid scanners and
/// memory editors — while this process's own `/proc/self`
/// reads (maps, status, fds, the region hasher's
/// `/proc/self/mem`) keep working. Honest limits: root ignores
/// it, injected in-process code can set it back (hence the
/// re-assertion on watchdog ticks and protected uses), the
/// self-ptrace double-attach probe becomes inconclusive once
/// set (it already treats non-dumpable as no-evidence), and
/// crash dumps / `run-as` debugging stop working — which is
/// why it is gated on a Grupo 3 memory module being applied
/// and never runs in report-only mode. Applied only after the
/// startup decision, so the startup probes run unhardened.
#[allow(unsafe_code)]
fn harden_against_memory_scan(active: &ActiveGuard, report_only: bool) {
    if report_only || !active.memory.config.any_enabled() {
        return;
    }
    // PR_SET_DUMPABLE = 4.
    let _ = unsafe { libc_prctl(4, 0) };
}

#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_start(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    context: JObject<'_>,
) -> jint {
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| start(&mut env, &context)));
    if let Ok(Ok(status)) = result {
        status
    } else {
        // Startup denial is the one opaque error, like every
        // other runtime failure: which check fired is evidence
        // for the in-process record, never exception text.
        reject(&mut env);
        -1
    }
}

fn start(env: &mut JNIEnv<'_>, context: &JObject<'_>) -> Result<i32> {
    // Idempotent per process (see `START_LOCK`): the first
    // installation runs the full fail-closed decision below;
    // a repeat call returns its status untouched. A first
    // call that was refused leaves `GUARD` unset, so a retry
    // re-runs the decision and refuses again — idempotency
    // never turns a denial into a pass.
    let _start_guard = START_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if GUARD.get().is_some() {
        return Ok(GUARD_START_STATUS.load(Ordering::SeqCst));
    }
    let active = collect_and_verify(env, context)?;
    let outcome = decision(env, &active)?;
    let result = &outcome.decision;
    // Fase 1 Grupo 2: poison when the decision says so (module
    // `Close`, or legacy fused corruption), and refuse the
    // start when it denies (module `Close`/`Degrade`). A
    // poison-only decision starts normally — the first content
    // open then fails closed with the generic error, as if the
    // data were corrupt.
    RuntimeApkGuard::apply_response(result);
    // Grupo 3 (M4) at startup: a grave signal already present
    // at boot captures before the guard installs — wipe and
    // close under `close`; degrade sticky under `notify`
    // (the app starts, protected operations deny).
    let capture = apply_capture(
        &active,
        grave_signal(&outcome),
        outcome.evidence.policy_mode == PolicyMode::ReportOnly,
    );
    let _ = capture;
    if result.deny_operation {
        return Err(RuntimeError::obfuscated(
            MSG_RASP_REQUIRES_REVERIFICATION_OR_DENIAL,
        ));
    }
    // Fase 1 Grupo 6 (A1) at startup: mixed mode records
    // verification pending and starts on local checks; online
    // mode without a server verdict does not boot
    // (fail-closed). A1 not applied asks nothing.
    a1_check(&active)?;
    harden_against_memory_scan(
        &active,
        outcome.evidence.policy_mode == PolicyMode::ReportOnly,
    );
    let watchdog = active.memory.config.watchdog_enabled();
    let level = match result.risk_level {
        RiskLevel::Clean => 0,
        RiskLevel::Observed => 1,
        RiskLevel::Elevated => 2,
        RiskLevel::High => 3,
        RiskLevel::Critical => 4,
    };
    let signals = i32::try_from(result.signals_evaluated).map_err(|_| failed())?;
    let status = (1 << 25)
        | if result.policy_mode == PolicyMode::ReportOnly {
            1 << 24
        } else {
            0
        }
        | (level << 16)
        | signals;
    GUARD_START_STATUS.store(status, Ordering::SeqCst);
    GUARD
        .set(active)
        .map_err(|_| RuntimeError::obfuscated(MSG_APK_GUARD_ALREADY_INITIALIZED))?;
    // Fase 1 Grupo 3 (M1): spawn the two watchers only now —
    // they read the installed guard through the static, and a
    // start that was refused above must not leave threads
    // running against a guard that never installed. A spawn
    // failure is recorded in the state (the peer reads stale
    // and the heartbeat degrade arms), never a boot failure:
    // the use-point checks still run.
    if watchdog {
        spawn_watchdogs();
    }
    Ok(status)
}

// The observation sequence is one linear fail-closed chain;
// splitting it would scatter the exact failure semantics.
#[allow(clippy::too_many_lines)]
fn collect_and_verify(env: &mut JNIEnv<'_>, context: &JObject<'_>) -> Result<ActiveGuard> {
    let package = string_call(env, context, "getPackageName")?;
    let info = env
        .call_method(
            context,
            "getApplicationInfo",
            "()Landroid/content/pm/ApplicationInfo;",
            &[],
        )
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let path = string_field(env, &info, "sourceDir")?;
    let splits = env
        .get_field(&info, "splitSourceDirs", "[Ljava/lang/String;")
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    if !splits.is_null()
        && env
            .get_array_length(&JObjectArray::from(splits))
            .map_err(|_| failed())?
            != 0
    {
        return Err(RuntimeError::obfuscated(
            MSG_SPLIT_APK_GUARD_REQUIRES_SPLIT_AWARE_PROTECTION,
        ));
    }
    let flags = env
        .get_field(&info, "flags", "I")
        .and_then(jni::objects::JValueOwned::i)
        .map_err(|_| failed())?;
    let sdk = env
        .get_static_field("android/os/Build$VERSION", "SDK_INT", "I")
        .and_then(jni::objects::JValueOwned::i)
        .map_err(|_| failed())?;
    let manager = env
        .call_method(
            context,
            "getPackageManager",
            "()Landroid/content/pm/PackageManager;",
            &[],
        )
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let name = JObject::from(env.new_string(&package).map_err(|_| failed())?);
    let package_info = env
        .call_method(
            &manager,
            "getPackageInfo",
            "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;",
            &[
                JValue::Object(&name),
                JValue::Int(if sdk >= 28 { 0x0800_0000 } else { 0x40 }),
            ],
        )
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let certificate = observe_signer(env, &package_info, sdk)?;
    let version = if sdk >= 28 {
        u64::try_from(
            env.call_method(&package_info, "getLongVersionCode", "()J", &[])
                .and_then(jni::objects::JValueOwned::j)
                .map_err(|_| failed())?,
        )
        .map_err(|_| failed())?
    } else {
        u64::from(u32::from_ne_bytes(
            env.get_field(&package_info, "versionCode", "I")
                .and_then(jni::objects::JValueOwned::i)
                .map_err(|_| failed())?
                .to_ne_bytes(),
        ))
    };
    let application_id = package.clone();
    // Fase 1 Grupo 6 (A2): hash the device id at collection;
    // the raw ANDROID_ID never outlives this call. Fail-open:
    // no id means events carry no fingerprint, never a boot
    // failure and never a shared placeholder.
    let device_fingerprint =
        android_id(env, context).and_then(|id| anonymous_device_fingerprint(&id, &application_id));
    let package = PackageObservation::new(package, version, None).map_err(|_| failed())?;
    let guard = RuntimeApkGuard::verify(Path::new(&path), image()?, &certificate, &package)?;
    let fingerprint = build_field(env, "FINGERPRINT")?.to_ascii_lowercase();
    let model = build_field(env, "MODEL")?.to_ascii_lowercase();
    let hardware = build_field(env, "HARDWARE")?.to_ascii_lowercase();
    // Round 11 Fase D, tarea 4: all six emulator fields are
    // collected now — before D4 only the first two were, and the
    // other four stayed at their defaults, so the fusion never
    // saw them. The QEMU transport and the hypervisor hardware
    // string are the strong signals; the sensor count and the
    // telephony type are Weak by design and read leniently (a
    // failed read is "no signal", never a boot failure).
    let emulator = EmulatorObservation {
        generic_build_profile: fingerprint.contains("generic"),
        emulator_device_profile: ["sdk_", "gphone", "emulator"]
            .iter()
            .any(|value| model.contains(value) || fingerprint.contains(value)),
        qemu_transport_present: Path::new("/dev/qemu_pipe").exists()
            || Path::new("/dev/socket/qemud").exists(),
        hypervisor_artifact_present: ["ranchu", "goldfish", "qemu"]
            .iter()
            .any(|value| hardware.contains(value)),
        sparse_sensor_profile: sensor_count(env, context)
            .is_some_and(|count| count < SPARSE_SENSOR_THRESHOLD),
        missing_telephony_profile: phone_type_none(env, context).unwrap_or(false),
    };
    // Round 11 Fase 1, Grupo 1 (R6): keep what the live
    // re-verification needs (APK path + startup observations),
    // and record the startup check as R6 evidence when R6 is
    // selected — the startup verification is the first R6 check.
    let r6 = guard.r6_response;
    let r6_evidence = r6.map(|response| startup_evidence(&guard, response));
    let memory_modules = guard.memory_modules;
    Ok(ActiveGuard {
        guard,
        debuggable: flags & 2 != 0,
        emulator,
        application_id,
        apk_path: path,
        certificate,
        package,
        r6,
        r6_throttle: Mutex::new(R6Throttle::new(R6_REVERIFY_MIN_INTERVAL)),
        r6_evidence: Mutex::new(r6_evidence),
        rasp_evidence: Mutex::new(None),
        modified_system: collect_modified_system(),
        memory: MemoryState::new(memory_modules),
        a1_state: Mutex::new(ClientAttestationState::default()),
        a1_last_check: Mutex::new(None),
        threat_queue: Mutex::new(ThreatEventQueue::default()),
        device_fingerprint,
        app_version_code: version,
    })
}

fn decision(
    env: &mut JNIEnv<'_>,
    active: &ActiveGuard,
) -> Result<nexora_shield_rasp::ModuleOutcome> {
    let connected = env
        .call_static_method("android/os/Debug", "isDebuggerConnected", "()Z", &[])
        .and_then(jni::objects::JValueOwned::z)
        .map_err(|_| failed())?;
    let waiting = env
        .call_static_method("android/os/Debug", "waitingForDebugger", "()Z", &[])
        .and_then(jni::objects::JValueOwned::z)
        .map_err(|_| failed())?;
    let observation = collect_observation(active, connected, waiting)?;
    Ok(evaluate_and_store(active, &observation))
}

/// Grupo 3 (M4): decide and execute the capture response for
/// one evaluation. `WipeAndClose` wipes live key material
/// and terminates the process (never returns); `Degrade`
/// sets the sticky deny; `Record`/`None` do nothing beyond
/// the evidence already stored. Returns the action so the
/// caller can deny the current operation on `Degrade`.
fn apply_capture(active: &ActiveGuard, grave: bool, report_only: bool) -> CaptureAction {
    let action = decide_capture(&active.memory.config, grave, report_only);
    match action {
        CaptureAction::WipeAndClose => {
            // Grupo 6 (A2): report attempt before wipe+close.
            capture_close(active);
        }
        CaptureAction::Degrade => {
            active.memory.deny_sticky.store(true, Ordering::SeqCst);
        }
        CaptureAction::None | CaptureAction::Record => {}
    }
    action
}

/// Collect one full module observation: procfs text
/// (status/maps/TCP), the artifact probes, and the startup
/// observations (debuggable, emulator, root). Shared by the
/// protected-use decision and the M1 watchdog tick — the
/// watchdog passes `connected = waiting = false` because it
/// runs on a native thread with no `JNIEnv`; a JDWP debugger
/// still shows up there through the tracer pid and the JDWP
/// agent in maps, and the `Debug` flags are still read at
/// every protected use. That is the honest limit of the
/// tick's debug view, not a second detector.
#[allow(clippy::too_many_lines)] // one linear collection sequence, like collect_and_verify
fn collect_observation(
    active: &ActiveGuard,
    connected: bool,
    waiting: bool,
) -> Result<ModuleObservation> {
    let status = proc_text("/proc/self/status", 64 * 1024)?;
    let tracer = status
        .lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))
        .ok_or_else(failed)?
        .trim()
        .parse::<u32>()
        .map_err(|_| failed())?;
    let debug = DebugObservation {
        application_debuggable: active.debuggable,
        debugger_connected: connected,
        waiting_for_debugger: waiting,
        tracer_pid: Some(tracer),
        ..DebugObservation::default()
    };
    // Round 11 Fase C tarea 4: fuse the load-time observation
    // recorded by `JNI_OnLoad` into the start-time observation
    // before deciding. A debugger present at load and gone
    // before `nStart` still contributes its family; the same
    // fact seen at both moments still counts once (the
    // corruption gate deduplicates by family). The policy
    // applied here is unchanged — it is the guard's own.
    let debug = match crate::load_guard::get() {
        Some(load) => load.merge_debug(&debug),
        None => debug,
    };
    let mut maps = proc_text("/proc/self/maps", 4 * 1024 * 1024)?.to_ascii_lowercase();
    if let Some(load) = crate::load_guard::get() {
        maps = load.merged_maps(maps);
    }
    // The injected-library count is derived by the R2
    // evaluator from the Frida maps hits themselves; the
    // collector no longer recounts the same names here (that
    // double-counted one mapping into two signals).
    let hooks = HookInjectionObservation::default();
    // Round 10 phase D: the procfs observation feeds the fused
    // corruption gate (Frida maps/port, rwx mappings, Xposed /
    // Substrate, virtual containers, JDWP agent). The TCP tables
    // are read fail-open at collection — a missing table is no
    // evidence, never clean proof.
    let tcp_text = std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
    let tcp6_text = std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default();
    // Behavioral anti-Frida collection (renamed server/agent,
    // custom port), gated on the module selection so builds
    // without R1/R2 pay nothing and observe nothing: R2 gathers
    // temp artifacts, agent threads, fds, unix sockets, visible
    // processes and the D-Bus protocol probe; R1 runs the
    // forked ptrace double-attach (skipped when TracerPid
    // already proves a tracer).
    let r2_enabled = active.guard.rasp_modules.is_enabled(RaspModule::R2);
    let r1_enabled = active.guard.rasp_modules.is_enabled(RaspModule::R1);
    let procfs = FridaObservation {
        maps_text: maps,
        status_text: status,
        dbus_listener_ports: if r2_enabled {
            collect_dbus_listener_ports(&tcp_text, &tcp6_text)
        } else {
            Vec::new()
        },
        tcp_text,
        tcp6_text,
        application_id: active.application_id.clone(),
        self_ptrace_failed: r1_enabled && tracer == 0 && collect_self_ptrace_failed(),
        // Grupo 2 (R2) collector probes: known Frida-server /
        // Xposed-artifact paths. A failed probe (permission,
        // hidden path) is no evidence, never clean proof.
        frida_server_present: r2_enabled
            && FRIDA_SERVER_PATHS
                .iter()
                .any(|path| Path::new(path).exists()),
        xposed_artifact_present: r2_enabled
            && XPOSED_ARTIFACT_PATHS
                .iter()
                .any(|path| Path::new(path).exists()),
        temp_artifacts: if r2_enabled {
            collect_temp_artifacts()
        } else {
            Vec::new()
        },
        thread_names: if r2_enabled {
            collect_thread_names()
        } else {
            Vec::new()
        },
        fd_targets: if r2_enabled {
            collect_fd_targets()
        } else {
            Vec::new()
        },
        unix_sockets_text: if r2_enabled {
            std::fs::read_to_string("/proc/self/net/unix")
                .or_else(|_| std::fs::read_to_string("/proc/net/unix"))
                .unwrap_or_default()
        } else {
            String::new()
        },
        processes: if r2_enabled {
            collect_processes()
        } else {
            Vec::new()
        },
        signed_libraries: active.guard.signed_libraries.clone(),
        // Anti memory-scanning (R2): the initial environment,
        // for the LD_PRELOAD / LD_LIBRARY_PATH vectors.
        // Fail-open like the rest of the behavioral collection.
        environ_text: if r2_enabled {
            std::fs::read("/proc/self/environ")
                .map(|bytes| {
                    String::from_utf8_lossy(&bytes[..bytes.len().min(64 * 1024)]).into_owned()
                })
                .unwrap_or_default()
        } else {
            String::new()
        },
    };
    // Temporal behavior (R2): the first collection (startup)
    // establishes the baseline; later collections report what
    // changed — a tracer that attached mid-run, executable code
    // mapped late from an unknown location, anonymous-exec
    // growth. Builds without R2 track nothing.
    let behavioral_delta = if r2_enabled {
        BEHAVIOR_TRACKER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .observe(&procfs, &active.guard.signed_libraries)
    } else {
        Vec::new()
    };
    Ok(ModuleObservation {
        debug,
        emulator: active.emulator,
        hooks,
        procfs,
        modified_system: active.modified_system,
        signed_libraries: active.guard.signed_libraries.clone(),
        behavioral_delta,
        ..ModuleObservation::default()
    })
}

/// Behavioral anti-Frida collector (R2): everything here is
/// fail-open at collection — a permission error or missing file
/// is no evidence, never clean proof, and never a boot failure.
/// Classification lives in `nexora_shield_rasp::behavior`; this
/// layer only gathers raw observations. Expensive probes (the
/// loopback connect sweep, the ptrace double-attach) are cached
/// for [`BEHAVIOR_CACHE_TTL`] so protected calls and watchdog
/// ticks do not repeat them.
const BEHAVIOR_CACHE_TTL: Duration = Duration::from_secs(30);

fn collect_temp_artifacts() -> Vec<TempArtifact> {
    fn probe(path: &Path, name: String, out: &mut Vec<TempArtifact>) {
        let Ok(metadata) = std::fs::metadata(path) else {
            return;
        };
        let elf_magic = if metadata.is_file() {
            std::fs::File::open(path)
                .and_then(|mut file| {
                    let mut magic = [0_u8; 4];
                    file.read_exact(&mut magic).map(|()| magic)
                })
                .is_ok_and(|magic| magic == *b"\x7fELF")
        } else {
            false
        };
        out.push(TempArtifact {
            name,
            is_dir: metadata.is_dir(),
            executable: metadata.permissions().mode() & 0o111 != 0,
            elf_magic,
        });
    }

    let mut artifacts = Vec::new();
    // Usually not listable by apps (execute-only): then this is
    // empty and the other behavioral channels carry the check.
    let Ok(entries) = std::fs::read_dir("/data/local/tmp") else {
        return artifacts;
    };
    for entry in entries.flatten().take(256) {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
        probe(&path, name.clone(), &mut artifacts);
        if is_dir {
            // One level down: Frida extracts its agent under a
            // staging directory (re.frida.server/…), and a renamed
            // staging dir is still caught by its contents.
            if let Ok(children) = std::fs::read_dir(&path) {
                for child in children.flatten().take(64) {
                    if artifacts.len() >= 512 {
                        return artifacts;
                    }
                    let child_name = format!("{name}/{}", child.file_name().to_string_lossy());
                    probe(&child.path(), child_name, &mut artifacts);
                }
            }
        }
    }
    artifacts
}

fn collect_thread_names() -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc/self/task") {
        for entry in entries.flatten().take(512) {
            if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
                names.push(comm.trim().to_owned());
            }
        }
    }
    names
}

fn collect_fd_targets() -> Vec<String> {
    let mut targets = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
        for entry in entries.flatten().take(1024) {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                targets.push(target.to_string_lossy().into_owned());
            }
        }
    }
    targets
}

fn collect_processes() -> Vec<ProcessObservation> {
    let own_pid = std::process::id().to_string();
    let mut processes = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return processes;
    };
    for entry in entries.flatten() {
        if processes.len() >= 256 {
            break;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == own_pid || !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        // On modern Android other processes are hidden: these
        // reads simply fail and the entry is skipped.
        let exe_path = std::fs::read_link(entry.path().join("exe"))
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let cmdline = std::fs::read(entry.path().join("cmdline"))
            .map(|bytes| {
                String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).replace('\0', " ")
            })
            .unwrap_or_default();
        if !exe_path.is_empty() || !cmdline.trim().is_empty() {
            processes.push(ProcessObservation { exe_path, cmdline });
        }
    }
    processes
}

/// Ports where a loopback listener answered the D-Bus `AUTH`
/// greeting with `REJECTED` — the Frida protocol on any port.
/// Candidates are the listeners in the TCP tables (when
/// readable), the known Frida ports, and every open high
/// loopback port found by a connect sweep (the tables are often
/// unreadable/filtered for apps, and a renamed server chooses
/// its own port). The sweep only connects; the `AUTH` line is
/// sent solely to ports that accepted a connection, and a
/// merely open port is never evidence. Cached for
/// [`BEHAVIOR_CACHE_TTL`].
fn collect_dbus_listener_ports(tcp_text: &str, tcp6_text: &str) -> Vec<u16> {
    static CACHE: Mutex<Option<(Instant, Vec<u16>)>> = Mutex::new(None);
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((at, ports)) = &*cache {
        if at.elapsed() < BEHAVIOR_CACHE_TTL {
            return ports.clone();
        }
    }
    let mut candidates: std::collections::BTreeSet<u16> =
        parse_listening_sockets(tcp_text, tcp6_text)
            .into_iter()
            .filter(|socket| socket.loopback_or_any)
            .map(|socket| socket.port)
            .collect();
    candidates.insert(FRIDA_DEFAULT_PORT);
    candidates.insert(FRIDA_CLUSTER_PORT);
    candidates.extend(sweep_open_loopback_ports());
    let confirmed: Vec<u16> = candidates
        .into_iter()
        .take(128)
        .filter(|port| dbus_auth_probe(*port))
        .collect();
    *cache = Some((Instant::now(), confirmed.clone()));
    confirmed
}

/// Connect-only sweep of high loopback ports, parallelised so a
/// refused port costs one syscall. Returns ports that accepted.
fn sweep_open_loopback_ports() -> Vec<u16> {
    const FIRST: u32 = 1024;
    const LAST: u32 = 65535;
    const WORKERS: u32 = 24;
    let chunk = (LAST - FIRST + 1).div_ceil(WORKERS);
    let mut handles = Vec::new();
    for worker in 0..WORKERS {
        let start = FIRST + worker * chunk;
        let end = (start + chunk - 1).min(LAST);
        if start > end {
            break;
        }
        match std::thread::Builder::new()
            .name("rasp-sweep".to_owned())
            .spawn(move || {
                let mut open = Vec::new();
                for port in start..=end {
                    let Ok(port) = u16::try_from(port) else {
                        continue;
                    };
                    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                    if TcpStream::connect_timeout(&address, Duration::from_millis(30)).is_ok() {
                        open.push(port);
                    }
                }
                open
            }) {
            Ok(handle) => handles.push(handle),
            // Thread creation refused: fall back to the table /
            // known-port candidates only.
            Err(_) => break,
        }
    }
    let mut open = Vec::new();
    for handle in handles {
        if let Ok(mut ports) = handle.join() {
            open.append(&mut ports);
        }
    }
    open
}

/// Send the D-Bus `AUTH` greeting Frida's server speaks and
/// check for its `REJECTED` answer. Any error is no evidence.
fn dbus_auth_probe(port: u16) -> bool {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_millis(150)) else {
        return false;
    };
    let timeout = Some(Duration::from_millis(150));
    if stream.set_read_timeout(timeout).is_err()
        || stream.set_write_timeout(timeout).is_err()
        || stream.write_all(b"\0AUTH\r\n").is_err()
    {
        return false;
    }
    let mut response = [0_u8; 128];
    match stream.read(&mut response) {
        Ok(read) => is_dbus_auth_rejection(&response[..read]),
        Err(_) => false,
    }
}

/// Ptrace double-attach collector (R1): a forked child tries to
/// `PTRACE_ATTACH` this process. Success (then immediate detach)
/// means nothing was tracing us; `EPERM` means a tracer already
/// holds the process — including one hiding `TracerPid`. This
/// is the collector the `self_ptrace_failed` observation always
/// waited for. Cached for [`BEHAVIOR_CACHE_TTL`]; every
/// inconclusive outcome (fork refused, Yama scope restricting
/// child→parent attach, non-dumpable process, seccomp) is no
/// evidence, never a signal, so a clean phone cannot be denied
/// by the probe itself.
fn collect_self_ptrace_failed() -> bool {
    static CACHE: Mutex<Option<(Instant, bool)>> = Mutex::new(None);
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((at, failed)) = &*cache {
        if at.elapsed() < BEHAVIOR_CACHE_TTL {
            return *failed;
        }
    }
    let failed = ptrace_double_attach_traced();
    *cache = Some((Instant::now(), failed));
    failed
}

#[allow(unsafe_code)]
fn ptrace_double_attach_traced() -> bool {
    // Yama scope >= 1 forbids child→parent attach even when
    // clean; a non-dumpable process likewise refuses. Both are
    // inconclusive, so do not even fork.
    if let Ok(scope) = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope") {
        if scope.trim().parse::<i32>().is_ok_and(|scope| scope >= 1) {
            return false;
        }
    }
    // PR_GET_DUMPABLE = 3.
    if unsafe { libc_prctl(3) } == 0 {
        return false;
    }
    let parent = unsafe { libc_getpid() };
    let child = unsafe { libc_fork() };
    if child < 0 {
        return false;
    }
    if child == 0 {
        // Child: async-signal-safe calls only. The alarm bounds
        // the attach so the parent can never stay stopped if
        // this child dies mid-probe (tracer death auto-detaches).
        unsafe {
            libc_alarm(3);
            // PTRACE_ATTACH = 16, PTRACE_DETACH = 17.
            if libc_ptrace(16, parent, std::ptr::null_mut(), std::ptr::null_mut()) == 0 {
                libc_ptrace(17, parent, std::ptr::null_mut(), std::ptr::null_mut());
                libc_exit_process(0);
            }
            let errno = *libc_errno_location();
            // EPERM = already traced; anything else inconclusive.
            libc_exit_process(if errno == 1 { 1 } else { 2 });
        }
    }
    let mut status: i32 = 0;
    loop {
        let waited = unsafe { libc_waitpid(child, &raw mut status, 0) };
        if waited == child {
            break;
        }
        // EINTR = 4: retry; any other failure is inconclusive.
        if waited < 0 && unsafe { *libc_errno_location() } != 4 {
            return false;
        }
    }
    // WIFEXITED(status) && WEXITSTATUS(status) == 1, spelled
    // as the wait-status bit layout it decodes.
    #[allow(clippy::verbose_bit_mask)]
    {
        status & 0x7f == 0 && (status >> 8) & 0xff == 1
    }
}

#[allow(unsafe_code)]
extern "C" {
    #[link_name = "fork"]
    fn libc_fork() -> i32;
    #[link_name = "getpid"]
    fn libc_getpid() -> i32;
    #[link_name = "alarm"]
    fn libc_alarm(seconds: u32) -> u32;
    #[link_name = "_exit"]
    fn libc_exit_process(status: i32) -> !;
    #[link_name = "ptrace"]
    fn libc_ptrace(
        request: i32,
        pid: i32,
        addr: *mut std::ffi::c_void,
        data: *mut std::ffi::c_void,
    ) -> i64;
    #[link_name = "waitpid"]
    fn libc_waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    #[link_name = "prctl"]
    fn libc_prctl(option: i32, ...) -> i32;
    // bionic exposes __errno(); glibc __errno_location().
    #[cfg(target_os = "android")]
    #[link_name = "__errno"]
    fn libc_errno_location() -> *mut i32;
    #[cfg(not(target_os = "android"))]
    #[link_name = "__errno_location"]
    fn libc_errno_location() -> *mut i32;
}

/// Evaluate one observation under the guard's module
/// selection and store the evidence as the latest RASP
/// record (`nGetRaspEvidence`), whoever collected it — a
/// protected use or a watchdog tick.
fn evaluate_and_store(
    active: &ActiveGuard,
    observation: &ModuleObservation,
) -> nexora_shield_rasp::ModuleOutcome {
    let outcome = active.guard.evaluate_modules(observation);
    // Fase 1 Grupo 6 (A2): queue anonymized events for what
    // fired (no-op when A2 is not applied).
    enqueue_threats(
        active,
        outcome
            .evidence
            .signals
            .iter()
            .map(|signal| (signal.module.as_str(), signal.code.as_str())),
    );
    *active
        .rasp_evidence
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(outcome.evidence.clone());
    outcome
}
fn proc_text(path: &str, limit: u64) -> Result<String> {
    let file = std::fs::File::open(path).map_err(|_| failed())?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| failed())?;
    if u64::try_from(bytes.len()).map_err(|_| failed())? > limit {
        return Err(failed());
    }
    String::from_utf8(bytes).map_err(|_| failed())
}
fn string_call(env: &mut JNIEnv<'_>, object: &JObject<'_>, method: &str) -> Result<String> {
    let value = env
        .call_method(object, method, "()Ljava/lang/String;", &[])
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let text = JString::from(value);
    let value = env.get_string(&text).map_err(|_| failed())?;
    value.to_str().map(str::to_owned).map_err(|_| failed())
}
fn string_field(env: &mut JNIEnv<'_>, object: &JObject<'_>, field: &str) -> Result<String> {
    let value = env
        .get_field(object, field, "Ljava/lang/String;")
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let text = JString::from(value);
    let value = env.get_string(&text).map_err(|_| failed())?;
    value.to_str().map(str::to_owned).map_err(|_| failed())
}
fn build_field(env: &mut JNIEnv<'_>, field: &str) -> Result<String> {
    let value = env
        .get_static_field("android/os/Build", field, "Ljava/lang/String;")
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let text = JString::from(value);
    let value = env.get_string(&text).map_err(|_| failed())?;
    value.to_str().map(str::to_owned).map_err(|_| failed())
}

/// Fewer sensors than this counts as an "unusually sparse"
/// sensor profile (round 11 Fase D, tarea 4). The threshold is
/// deliberately conservative: a real phone carries ten or more
/// sensors, and the stock emulator image exposes a rich set too,
/// so this Weak/Low signal fires only for a sensor-stripped
/// image — it can never decide on its own, only add to the
/// fusion.
const SPARSE_SENSOR_THRESHOLD: usize = 3;

/// How many sensors the device exposes, via
/// `SensorManager.getSensorList(TYPE_ALL)`. `None` when the
/// service or the list cannot be read — the caller treats that
/// as "no signal", not as a boot failure: a failed sensor read
/// on a real device must never break the boot over a Weak
/// signal.
fn sensor_count(env: &mut JNIEnv<'_>, context: &JObject<'_>) -> Option<usize> {
    let service = env.new_string("sensor").ok()?;
    let manager = env
        .call_method(
            context,
            "getSystemService",
            "(Ljava/lang/String;)Ljava/lang/Object;",
            &[JValue::Object(&JObject::from(service))],
        )
        .and_then(jni::objects::JValueOwned::l)
        .ok()?;
    if manager.is_null() {
        return Some(0);
    }
    let list = env
        .call_method(
            &manager,
            "getSensorList",
            "(I)Ljava/util/List;",
            &[JValue::Int(-1)],
        )
        .and_then(jni::objects::JValueOwned::l)
        .ok()?;
    if list.is_null() {
        return Some(0);
    }
    let size = env
        .call_method(&list, "size", "()I", &[])
        .and_then(jni::objects::JValueOwned::i)
        .ok()?;
    usize::try_from(size).ok()
}

/// Whether the device reports no telephony (`PHONE_TYPE_NONE`),
/// via `TelephonyManager.getPhoneType()`. A missing
/// `TelephonyManager` service counts as missing telephony.
/// `None` when the service cannot be read — the caller treats
/// that as "no signal", not as a boot failure (same leniency
/// as `sensor_count`: a Weak signal never breaks the boot).
fn phone_type_none(env: &mut JNIEnv<'_>, context: &JObject<'_>) -> Option<bool> {
    let service = env.new_string("phone").ok()?;
    let manager = env
        .call_method(
            context,
            "getSystemService",
            "(Ljava/lang/String;)Ljava/lang/Object;",
            &[JValue::Object(&JObject::from(service))],
        )
        .and_then(jni::objects::JValueOwned::l)
        .ok()?;
    if manager.is_null() {
        return Some(true);
    }
    let phone_type = env
        .call_method(&manager, "getPhoneType", "()I", &[])
        .and_then(jni::objects::JValueOwned::i)
        .ok()?;
    Some(phone_type == 0)
}

fn observe_signer(
    env: &mut JNIEnv<'_>,
    package_info: &JObject<'_>,
    sdk: i32,
) -> Result<CertificateObservation> {
    let signatures = if sdk >= 28 {
        let signing = env
            .get_field(
                package_info,
                "signingInfo",
                "Landroid/content/pm/SigningInfo;",
            )
            .and_then(jni::objects::JValueOwned::l)
            .map_err(|_| failed())?;
        env.call_method(
            signing,
            "getApkContentsSigners",
            "()[Landroid/content/pm/Signature;",
            &[],
        )
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?
    } else {
        env.get_field(
            package_info,
            "signatures",
            "[Landroid/content/pm/Signature;",
        )
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?
    };
    let signatures = JObjectArray::from(signatures);
    if env.get_array_length(&signatures).map_err(|_| failed())? != 1 {
        return Err(failed());
    }
    let signer = env
        .get_object_array_element(&signatures, 0)
        .map_err(|_| failed())?;
    let der = env
        .call_method(signer, "toByteArray", "()[B", &[])
        .and_then(jni::objects::JValueOwned::l)
        .map_err(|_| failed())?;
    let der = env
        .convert_byte_array(JByteArray::from(der))
        .map_err(|_| failed())?;
    if der.len() > 65536 {
        return Err(failed());
    }
    CertificateObservation::new([Sha256Digest::of(&der)], []).map_err(|_| failed())
}

#[cfg(test)]
mod behavior_collector_tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn dbus_probe_confirms_rejecting_listener_only() {
        // Fake Frida-protocol server on a custom port.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut greeting = [0_u8; 16];
                let _ = stream.read(&mut greeting);
                let _ = stream.write_all(b"REJECTED EXTERNAL\r\n");
            }
        });
        assert!(dbus_auth_probe(port));
        server.join().expect("server thread");

        // A listener speaking something else is not evidence.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut greeting = [0_u8; 16];
                let _ = stream.read(&mut greeting);
                let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            }
        });
        assert!(!dbus_auth_probe(port));
        server.join().expect("server thread");
    }

    #[test]
    fn sweep_finds_open_loopback_port() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        if port >= 1024 {
            assert!(sweep_open_loopback_ports().contains(&port));
        }
        drop(listener);
    }

    #[test]
    fn ptrace_double_attach_clean_process_is_not_traced() {
        // The test process is not traced (unless run under a
        // debugger, in which case this correctly reports true
        // and the assertion is skipped by construction).
        if std::fs::read_to_string("/proc/self/status")
            .is_ok_and(|status| status.contains("TracerPid:\t0"))
        {
            assert!(!ptrace_double_attach_traced());
        }
    }
}
