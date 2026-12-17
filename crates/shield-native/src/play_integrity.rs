//! Play Integrity provider (JNI, Classic request) — round 10, phase G.
//!
//! The runtime-side adapter: it asks Google Play Integrity for an
//! integrity token bound to the server challenge and returns it as
//! opaque evidence. It implements
//! [`AttestationProvider`](nexora_shield_attestation::AttestationProvider)
//! without changing that trait (DESIGN.md §6): the Play Integrity
//! API is asynchronous (`Task`), so the adapter blocks on it with
//! `Tasks.await`, bounded by the challenge's remaining validity —
//! never longer than the TTL the server issued (120 s by default,
//! 10 min maximum).
//!
//! # Request shape: Classic, nonce-bound
//!
//! The Classic request is used deliberately: it takes the server
//! nonce directly (`IntegrityTokenRequest.setNonce`), which is
//! exactly the challenge flow the design specifies — the server
//! issues a nonce, the client passes it to Play, Google echoes it
//! in the verdict, and the server requires it back
//! (`play_integrity_nonce`). The Standard request binds with a
//! `requestHash` instead of a nonce and needs a warm-up prepare
//! step; migrating to it would change the server-side binding
//! check (verdict carries `requestHash`, not `nonce`) and is
//! recorded as future work in `docs/ATTESTATION-PLAY-INTEGRITY.md`,
//! not done here.
//!
//! # What the client does — and does not — decide
//!
//! The client never interprets the token: it is opaque bytes to
//! this crate (the token string as returned by Play). The verdict
//! lives on Pedro's server, which decodes the token with
//! `decodeIntegrityToken` and evaluates it
//! (`PlayIntegrityEvidenceVerifier`). A failure here is always an
//! `AttestationError` — fail-closed, never an "empty but ok"
//! evidence value.
//!
//! # Availability and limits (honest)
//!
//! * The adapter only exists after
//!   [`install_play_integrity_provider`] runs with an Android
//!   `Context` (JNI entry `nInstallPlayIntegrity`); before that,
//!   `play_integrity_provider()` is `None` and the caller must
//!   fail closed (`ProviderUnavailable`), never silently proceed.
//! * Play Integrity does not work in sideloaded apps or on
//!   emulators without Play Store: `collect` then fails with
//!   `ProviderUnavailable` (Play missing) or `EvidenceUnavailable`
//!   (transient), and the function that requires attestation is
//!   not granted. The `cloud_project_number` is only needed for
//!   apps not distributed through Play; pass `0` (none) for a
//!   Play-distributed app.
//! * Classic requests are rate-limited by Google to 5 per minute
//!   per app instance: call `collect` at meaningful checkpoints,
//!   not per API call.
//! * `collect` blocks the calling thread (up to the challenge's
//!   remaining validity) and must never run on the Android main
//!   thread.
//!
//! # `.so` naming
//!
//! Nothing here renames the runtime library or exposes where the
//! security lives: the Play Integrity installer is registered by
//! `JNI_OnLoad` (see `jni_onload`) like the other runtime
//! natives — no static `Java_*` export, no package name in the
//! `.so` (round 11 Fase C tarea 2).

use jni::objects::{GlobalRef, JObject, JString, JValue, JValueOwned};
use jni::sys::{jint, jlong};
use jni::{JNIEnv, JavaVM};
use nexora_shield_attestation::{
    play_integrity_nonce, AttestationChallenge, AttestationError, AttestationEvidence,
    AttestationProvider, EvidenceAvailability, Result, PLAY_INTEGRITY_PROVIDER,
};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Installed Play Integrity provider for this process, if any.
static PROVIDER: OnceLock<PlayIntegrityProvider> = OnceLock::new();

/// The installed Play Integrity provider, if `nInstallPlayIntegrity`
/// has run in this process.
#[must_use]
pub fn play_integrity_provider() -> Option<&'static PlayIntegrityProvider> {
    PROVIDER.get()
}

fn unix_millis_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .map_err(|_| AttestationError::EvidenceUnavailable)
}

/// Map a Classic Play Integrity `IntegrityErrorCode` to the
/// fail-closed attestation error (Google's documented codes;
/// `developer.android.com/reference/native/play/core/group/integrity`).
///
/// * Play / API missing on this device → `ProviderUnavailable`
///   (there is no provider to ask).
/// * Transient (network, too many requests, cannot bind, Google
///   server unavailable, transient client error) →
///   `EvidenceUnavailable` (the caller may retry inside the
///   challenge window).
/// * Our configuration or nonce (`APP_UID_MISMATCH`,
///   `NONCE_TOO_SHORT/LONG/NOT_BASE64`,
///   `CLOUD_PROJECT_NUMBER_IS_INVALID`) → `EvidenceRejected` with
///   the exact code: a permanent misconfiguration, never retried
///   silently.
/// * Internal / initialization / invalid argument →
///   `Authentication` with the exact code.
#[must_use]
pub fn play_integrity_error_code(code: i32) -> AttestationError {
    match code {
        // INTEGRITY_API_NOT_AVAILABLE (-1), PLAY_STORE_NOT_FOUND
        // (-2), PLAY_STORE_ACCOUNT_NOT_FOUND (-4), APP_NOT_INSTALLED
        // (-5), PLAY_SERVICES_NOT_FOUND (-6),
        // PLAY_STORE_VERSION_OUTDATED (-14),
        // PLAY_SERVICES_VERSION_OUTDATED (-15).
        -1 | -2 | -4 | -5 | -6 | -14 | -15 => AttestationError::ProviderUnavailable,
        // INTEGRITY_NETWORK_ERROR (-3), TOO_MANY_REQUESTS (-8),
        // CANNOT_BIND_TO_SERVICE (-9), GOOGLE_SERVER_UNAVAILABLE
        // (-12), CLIENT_TRANSIENT_ERROR (-17).
        -3 | -8 | -9 | -12 | -17 => AttestationError::EvidenceUnavailable,
        // INTEGRITY_APP_UID_MISMATCH (-7), NONCE_TOO_SHORT (-10),
        // NONCE_TOO_LONG (-11), NONCE_IS_NOT_BASE64 (-13),
        // CLOUD_PROJECT_NUMBER_IS_INVALID (-16).
        -7 | -10 | -11 | -13 | -16 => AttestationError::EvidenceRejected(format!(
            "play integrity request failed with error code {code}: provider configuration or nonce is invalid"
        )),
        // INTEGRITY_INTERNAL_ERROR (-100), INITIALIZATION_NEEDED
        // (-101), INITIALIZATION_FAILED (-102), INVALID_ARGUMENT
        // (-103).
        -103..=-100 => AttestationError::Authentication(format!(
            "play integrity internal error {code}"
        )),
        _ => AttestationError::EvidenceUnavailable,
    }
}

/// The JNI Play Integrity provider: a prepared `IntegrityManager`
/// plus the optional Cloud project number for non-Play distribution.
#[derive(Debug)]
pub struct PlayIntegrityProvider {
    vm: JavaVM,
    manager: GlobalRef,
    cloud_project_number: Option<u64>,
}

impl PlayIntegrityProvider {
    /// Create the provider from an Android `Context`.
    ///
    /// Calls `IntegrityManagerFactory.create(context)` and keeps the
    /// manager as a global reference. `cloud_project_number` is the
    /// Google Cloud project number for apps not distributed through
    /// Play; `0` or negative means none (Play-distributed app).
    ///
    /// # Errors
    ///
    /// Returns `ProviderUnavailable` when the Play Integrity classes
    /// are absent (no Play Store / Play services) or the manager
    /// cannot be created.
    pub fn install(
        env: &mut JNIEnv<'_>,
        context: &JObject<'_>,
        cloud_project_number: jlong,
    ) -> Result<Self> {
        let vm = env
            .get_java_vm()
            .map_err(|_| AttestationError::ProviderUnavailable)?;
        let manager = env
            .call_static_method(
                "com/google/android/play/core/integrity/IntegrityManagerFactory",
                "create",
                "(Landroid/content/Context;)Lcom/google/android/play/core/integrity/IntegrityManager;",
                &[JValue::Object(context)],
            )
            .and_then(JValueOwned::l)
            .map_err(|_| AttestationError::ProviderUnavailable)?;
        let manager = env
            .new_global_ref(manager)
            .map_err(|_| AttestationError::ProviderUnavailable)?;
        Ok(Self {
            vm,
            manager,
            cloud_project_number: u64::try_from(cloud_project_number).ok(),
        })
    }

    /// The Cloud project number this provider was installed with, if any.
    #[must_use]
    pub const fn cloud_project_number(&self) -> Option<u64> {
        self.cloud_project_number
    }

    fn request_token(
        env: &mut JNIEnv<'_>,
        manager: &JObject<'_>,
        nonce: &str,
        cloud_project_number: Option<u64>,
        timeout_ms: u64,
    ) -> Result<String> {
        let nonce = env
            .new_string(nonce)
            .map_err(|_| AttestationError::EvidenceUnavailable)?;
        let builder = env
            .call_static_method(
                "com/google/android/play/core/integrity/IntegrityTokenRequest",
                "builder",
                "()Lcom/google/android/play/core/integrity/IntegrityTokenRequest$Builder;",
                &[],
            )
            .and_then(JValueOwned::l)
            .map_err(|_| AttestationError::ProviderUnavailable)?;
        let builder = env
            .call_method(
                &builder,
                "setNonce",
                "(Ljava/lang/String;)Lcom/google/android/play/core/integrity/IntegrityTokenRequest$Builder;",
                &[JValue::Object(&JObject::from(nonce))],
            )
            .and_then(JValueOwned::l)
            .map_err(|_| AttestationError::EvidenceUnavailable)?;
        let builder = if let Some(number) = cloud_project_number {
            env.call_method(
                &builder,
                "setCloudProjectNumber",
                "(J)Lcom/google/android/play/core/integrity/IntegrityTokenRequest$Builder;",
                &[JValue::Long(i64::try_from(number).unwrap_or(i64::MAX))],
            )
            .and_then(JValueOwned::l)
            .map_err(|_| AttestationError::EvidenceUnavailable)?
        } else {
            builder
        };
        let request = env
            .call_method(
                &builder,
                "build",
                "()Lcom/google/android/play/core/integrity/IntegrityTokenRequest;",
                &[],
            )
            .and_then(JValueOwned::l)
            .map_err(|_| AttestationError::EvidenceUnavailable)?;
        let task = env
            .call_method(
                manager,
                "requestIntegrityToken",
                "(Lcom/google/android/play/core/integrity/IntegrityTokenRequest;)Lcom/google/android/gms/tasks/Task;",
                &[JValue::Object(&request)],
            )
            .and_then(JValueOwned::l)
            .map_err(|_| AttestationError::EvidenceUnavailable)?;
        let unit = env
            .get_static_field(
                "java/util/concurrent/TimeUnit",
                "MILLISECONDS",
                "Ljava/util/concurrent/TimeUnit;",
            )
            .and_then(JValueOwned::l)
            .map_err(|_| AttestationError::EvidenceUnavailable)?;
        let response = env
            .call_static_method(
                "com/google/android/gms/tasks/Tasks",
                "await",
                "(Lcom/google/android/gms/tasks/Task;JLjava/util/concurrent/TimeUnit;)Ljava/lang/Object;",
                &[
                    JValue::Object(&task),
                    JValue::Long(i64::try_from(timeout_ms).unwrap_or(i64::MAX)),
                    JValue::Object(&unit),
                ],
            )
            .and_then(JValueOwned::l)
            .map_err(|_| take_play_error(env))?;
        let token = env
            .call_method(&response, "token", "()Ljava/lang/String;", &[])
            .and_then(JValueOwned::l)
            .map_err(|_| AttestationError::EvidenceUnavailable)?;
        let token = JString::from(token);
        let token = env
            .get_string(&token)
            .map_err(|_| AttestationError::EvidenceUnavailable)?;
        token
            .to_str()
            .map(str::to_owned)
            .map_err(|_| AttestationError::EvidenceUnavailable)
    }
}

/// Extract the Play Integrity error from a pending JNI exception, if
/// it is (or wraps) an `ApiException`, and clear the exception.
/// Anything else is a transient evidence failure, never a silent ok.
fn take_play_error(env: &mut JNIEnv<'_>) -> AttestationError {
    let code = take_api_error_code(env);
    match code {
        Some(code) => play_integrity_error_code(code),
        None => AttestationError::EvidenceUnavailable,
    }
}

fn take_api_error_code(env: &mut JNIEnv<'_>) -> Option<i32> {
    if !env.exception_check().unwrap_or(false) {
        return None;
    }
    let throwable = env.exception_occurred().ok()?;
    let _ = env.exception_clear();
    let mut current = JObject::from(throwable);
    for _ in 0..2 {
        if env
            .is_instance_of(&current, "com/google/android/gms/common/api/ApiException")
            .unwrap_or(false)
        {
            return env
                .call_method(&current, "getStatusCode", "()I", &[])
                .and_then(JValueOwned::i)
                .ok();
        }
        let cause = env
            .call_method(&current, "getCause", "()Ljava/lang/Throwable;", &[])
            .and_then(JValueOwned::l)
            .ok()?;
        if cause.is_null() {
            return None;
        }
        current = cause;
    }
    None
}

impl AttestationProvider for PlayIntegrityProvider {
    fn availability(&self) -> EvidenceAvailability {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return EvidenceAvailability::TemporarilyUnavailable;
        };
        if env
            .find_class("com/google/android/play/core/integrity/IntegrityManagerFactory")
            .is_ok()
        {
            EvidenceAvailability::Available
        } else {
            let _ = env.exception_clear();
            EvidenceAvailability::Unsupported
        }
    }

    fn collect(&self, challenge: &AttestationChallenge) -> Result<AttestationEvidence> {
        let now_ms = unix_millis_now()?;
        let remaining_ms = challenge.expires_unix_ms.saturating_sub(now_ms);
        if remaining_ms == 0 {
            return Err(AttestationError::ChallengeExpired);
        }
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|_| AttestationError::EvidenceUnavailable)?;
        let token = Self::request_token(
            &mut env,
            self.manager.as_obj(),
            &play_integrity_nonce(challenge),
            self.cloud_project_number,
            remaining_ms,
        )?;
        if token.is_empty() {
            return Err(AttestationError::EvidenceUnavailable);
        }
        Ok(AttestationEvidence {
            provider: PLAY_INTEGRITY_PROVIDER.to_owned(),
            application_id: challenge.application_id.clone(),
            build_id: challenge.build_id.clone(),
            purpose: challenge.purpose.clone(),
            session_id: challenge.session_id,
            nonce: challenge.nonce,
            token: token.into_bytes(),
        })
    }
}

/// Install the process-wide Play Integrity provider from an Android
/// `Context` (called once, e.g. from the stub init, when the profile
/// enables attestation). A second call is a no-op that keeps the
/// first provider: two different managers in one process would mean
/// two different configurations, and the first one wins by
/// construction. The `cloud_project_number` is the Google Cloud
/// project number for apps not distributed through Play; `0` means
/// none (Play-distributed app).
///
/// # Errors
///
/// Returns the exact install failure (`ProviderUnavailable` when
/// Play Integrity is absent on this device).
pub fn install_play_integrity_provider(
    env: &mut JNIEnv<'_>,
    context: &JObject<'_>,
    cloud_project_number: jlong,
) -> Result<()> {
    if PROVIDER.get().is_some() {
        return Ok(());
    }
    let provider = PlayIntegrityProvider::install(env, context, cloud_project_number)?;
    let _ = PROVIDER.set(provider);
    Ok(())
}

fn reject(env: &mut JNIEnv<'_>) {
    // The one opaque runtime error; any pending platform
    // exception is cleared so its message cannot name a cause.
    if env.exception_check().unwrap_or(true) {
        let _ = env.exception_clear();
    }
    let _ = env.throw_new(
        "java/lang/SecurityException",
        crate::error::OPAQUE_RUNTIME_ERROR,
    );
}

/// JNI entry: `NativeShield.nInstallPlayIntegrity(context, cloudProjectNumber) -> int`.
/// Returns `0` when the provider is installed (or was already
/// installed), `-1` and a `SecurityException` on failure. The stub
/// treats any failure as "attestation unavailable", never as a boot
/// failure — the profile decides whether that blocks the run.
#[allow(unsafe_code)]
pub(crate) extern "system" fn nx_install_play_integrity(
    mut env: JNIEnv<'_>,
    _class: jni::objects::JClass<'_>,
    context: JObject<'_>,
    cloud_project_number: jlong,
) -> jint {
    let result = catch_unwind(AssertUnwindSafe(|| {
        install_play_integrity_provider(&mut env, &context, cloud_project_number)
    }));
    if let Ok(Ok(())) = result {
        0
    } else {
        reject(&mut env);
        -1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_map_to_fail_closed_errors() {
        // Play / API missing on this device: no provider to ask.
        for code in [-1, -2, -4, -5, -6, -14, -15] {
            assert_eq!(
                play_integrity_error_code(code),
                AttestationError::ProviderUnavailable,
                "code {code} must be ProviderUnavailable"
            );
        }
        // Transient: the caller may retry inside the challenge window.
        for code in [-3, -8, -9, -12, -17] {
            assert_eq!(
                play_integrity_error_code(code),
                AttestationError::EvidenceUnavailable,
                "code {code} must be EvidenceUnavailable"
            );
        }
        // Our configuration or nonce: a permanent misconfiguration.
        for code in [-7, -10, -11, -13, -16] {
            assert!(
                matches!(
                    play_integrity_error_code(code),
                    AttestationError::EvidenceRejected(_)
                ),
                "code {code} must be EvidenceRejected"
            );
        }
        // Internal errors.
        for code in [-100, -101, -102, -103] {
            assert!(
                matches!(
                    play_integrity_error_code(code),
                    AttestationError::Authentication(_)
                ),
                "code {code} must be Authentication"
            );
        }
        // Unknown codes never become a silent ok.
        assert_eq!(
            play_integrity_error_code(-999),
            AttestationError::EvidenceUnavailable
        );
    }

    #[test]
    fn no_provider_is_installed_before_the_jni_entry_runs() {
        assert!(play_integrity_provider().is_none());
    }
}
