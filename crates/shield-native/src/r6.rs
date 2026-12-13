//! R6 — live integrity re-verification (Fase 1 Grupo 1, plan §1.3).
//!
//! The startup guard (`RuntimeApkGuard::verify`, called at `nx_start`)
//! proves the APK once, at boot. R6 re-runs that same verification
//! during use — at the `check()` call sites the protected operations
//! already go through (`nx_string` / `nx_int` / `nx_constant`, asset
//! open) — against the APK file on disk and the signed `guard.v1`
//! manifest, reusing the startup certificate/package observations.
//! The OS kills the process on reinstall, so a changed signer cannot
//! appear under a live process; re-observing the certificate from
//! `PackageManager` would only repeat the startup value.
//!
//! Throttling: at most one full re-verification per
//! [`R6_REVERIFY_MIN_INTERVAL`] per process. A full re-verification
//! re-reads and re-hashes the whole APK (up to the guard's 256 MB
//! cap), so running it on every protected call would tax every
//! string/constant read; the 60 s throttle bounds that cost while
//! still catching a tampered APK within a minute of the next
//! protected use.
//!
//! Response on a failed re-verification follows the configured
//! `response_for(R6)` (plan §1.3, §2.4): `Close` poisons the
//! content derivation and denies the operation; `Degrade` denies
//! the operation; `Notify` / `LogOnly` record the failure and
//! allow the operation. A failed `Close`/`Degrade` stays denied
//! for the rest of the process, even inside the throttle window —
//! the stored evidence is sticky (see `runtime_guard_jni`).
//! Terminating the process is M4's job, not R6's.
//!
//! What R6 is NOT (honest limits): there is no periodic
//! background verification — without a watchdog thread that is
//! M1's job; a tampered APK is caught only at the next protected
//! use point (or never, if the app makes no more protected calls
//! after the tamper). No reporting channel is invented here (A2
//! is another group): a failure is recorded in the local
//! in-process evidence, readable back through
//! `nGetR6Evidence`.

use crate::{RuntimeApkGuard, RuntimeImage};
use nexora_shield_integrity::{
    AppliedModule, CertificateObservation, ModuleResponse, PackageObservation,
};
use serde::Serialize;
use std::{
    path::Path,
    time::{Duration, Instant},
};

/// Minimum interval between two live re-verifications in one
/// process. A re-verification re-reads and re-hashes the whole
/// APK, so this bounds the cost to one full pass per minute at
/// most — and a tampered APK is still caught within a minute of
/// the next protected use.
pub const R6_REVERIFY_MIN_INTERVAL: Duration = Duration::from_secs(60);

/// Which verification produced an [`R6Evidence`] record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum R6Check {
    /// The startup verification (`nx_start`).
    Startup,
    /// A throttled live re-verification at a use point.
    Reverify,
}

/// One R6 verification outcome: the local evidence record. A
/// failed re-verification is recorded here (with its exact
/// failure) and the configured response is applied by the
/// caller — the record itself never invents a reporting
/// channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct R6Evidence {
    /// Startup or live re-verification.
    pub check: R6Check,
    /// Integrity checks the guard ran (0 when it refused).
    pub checks_total: usize,
    /// Checks that passed.
    pub checks_passed: usize,
    /// Exact failure reasons (empty when clean).
    pub failures: Vec<String>,
    /// The configured `response_for(R6)` in force for this check.
    pub response: ModuleResponse,
    /// Whether the APK verified clean.
    pub clean: bool,
}

/// The configured R6 response from a guard manifest's applied
/// modules: `Some` when R6 is recorded as applied in `guard.v1`,
/// `None` when R6 was not selected for this build (no live
/// verification runs then).
#[must_use]
pub fn r6_response(applied: &[AppliedModule]) -> Option<ModuleResponse> {
    applied
        .iter()
        .find(|module| module.id == "r6")
        .map(|module| module.response)
}

/// Throttle for live re-verification: at most one full check
/// per `interval`. The interval is a parameter (not the
/// constant) so tests can use short intervals; production uses
/// [`R6_REVERIFY_MIN_INTERVAL`].
#[derive(Debug)]
pub struct R6Throttle {
    last: Option<Instant>,
    interval: Duration,
}

impl R6Throttle {
    /// A throttle that has never checked (the first check is due
    /// immediately) with the given interval between checks.
    #[must_use]
    pub fn new(interval: Duration) -> Self {
        Self {
            last: None,
            interval,
        }
    }

    /// Whether a check is due at `now`: the first check is always
    /// due; later checks only once the interval has elapsed since
    /// the last one.
    #[must_use]
    pub fn check_due(&self, now: Instant) -> bool {
        self.last
            .is_none_or(|last| now.duration_since(last) >= self.interval)
    }

    /// Record that a check ran at `now` (clean or not — the
    /// throttle bounds checks, not failures).
    pub fn mark_checked(&mut self, now: Instant) {
        self.last = Some(now);
    }
}

/// Startup evidence for a guard that just verified at boot: the
/// check the runtime already ran, recorded as R6 evidence when
/// R6 is selected.
#[must_use]
pub fn startup_evidence(guard: &RuntimeApkGuard, response: ModuleResponse) -> R6Evidence {
    R6Evidence {
        check: R6Check::Startup,
        checks_total: guard.checks_verified,
        checks_passed: guard.checks_verified,
        failures: Vec::new(),
        response,
        clean: true,
    }
}

/// Re-run the full guard verification against the APK file on
/// disk and the signed `guard.v1` manifest, reusing the startup
/// certificate/package observations. Always returns an evidence
/// record (never an error): a failed verification is a failed
/// check with its exact reason, not a missing record — the
/// caller applies the configured `response` to it.
#[must_use]
pub fn reverify(
    path: &Path,
    image: &RuntimeImage,
    certificate: &CertificateObservation,
    package: &PackageObservation,
    response: ModuleResponse,
) -> R6Evidence {
    match RuntimeApkGuard::verify(path, image, certificate, package) {
        Ok(guard) => R6Evidence {
            check: R6Check::Reverify,
            checks_total: guard.checks_verified,
            checks_passed: guard.checks_verified,
            failures: Vec::new(),
            response,
            clean: true,
        },
        Err(_) => R6Evidence {
            check: R6Check::Reverify,
            checks_total: 0,
            checks_passed: 0,
            failures: vec!["live integrity re-verification failed".to_owned()],
            response,
            clean: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexora_shield_integrity::ModuleResponse;

    fn applied_r6(response: ModuleResponse) -> Vec<AppliedModule> {
        vec![
            AppliedModule::new("o2".to_owned(), 2, ModuleResponse::LogOnly),
            AppliedModule::new("r6".to_owned(), 2, response),
        ]
    }

    #[test]
    fn r6_response_reads_the_applied_r6_entry() {
        assert_eq!(
            r6_response(&applied_r6(ModuleResponse::Close)),
            Some(ModuleResponse::Close)
        );
        assert_eq!(
            r6_response(&applied_r6(ModuleResponse::Notify)),
            Some(ModuleResponse::Notify)
        );
        // R6 not in the applied list: no live verification.
        assert_eq!(r6_response(&[]), None);
        assert_eq!(
            r6_response(&[AppliedModule::new(
                "o2".to_owned(),
                2,
                ModuleResponse::LogOnly
            )]),
            None
        );
    }

    #[test]
    fn throttle_first_check_is_due_then_waits_the_interval() {
        let mut throttle = R6Throttle::new(Duration::from_secs(60));
        let start = Instant::now();
        assert!(throttle.check_due(start));
        throttle.mark_checked(start);
        assert!(!throttle.check_due(start));
        assert!(!throttle.check_due(start + Duration::from_secs(59)));
        assert!(throttle.check_due(start + Duration::from_secs(60)));
        assert!(throttle.check_due(start + Duration::from_secs(61)));
        // A later check re-arms the throttle from its own time.
        throttle.mark_checked(start + Duration::from_secs(60));
        assert!(!throttle.check_due(start + Duration::from_secs(119)));
        assert!(throttle.check_due(start + Duration::from_secs(120)));
    }

    #[test]
    fn throttle_with_zero_interval_is_always_due() {
        let mut throttle = R6Throttle::new(Duration::ZERO);
        let now = Instant::now();
        assert!(throttle.check_due(now));
        throttle.mark_checked(now);
        assert!(throttle.check_due(now));
    }
}
