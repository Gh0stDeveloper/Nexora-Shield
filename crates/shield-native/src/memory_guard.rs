//! Fase 1 Grupo 3 — memory defence (M1 watchdog, and the core
//! the later M4/M2 commits build on; plan §1.4).
//!
//! M1 is a native watchdog: two threads that wake every
//! [`MemoryModuleConfig::watchdog_interval`] (default 5 s,
//! configurable per profile through `m1-interval-seconds`,
//! recorded in the signed `guard.v1` manifest), re-collect the
//! procfs observation (TracerPid, `/proc/self/maps` against the
//! signed library list, Frida/Xposed footprints, TCP tables,
//! artifact probes) and re-run the Grupo 2 module evaluation
//! over it. The watchdog invents no detector of its own: the
//! tick consumes the [`ModuleOutcome`] the existing evaluators
//! produced, so a signal means exactly what it meant at a
//! protected-use point, only now it is also noticed between
//! uses.
//!
//! Double vigilance: the two watcher threads are offset by half
//! an interval and each checks the other's heartbeat on every
//! tick. A peer that stops beating is itself a signal
//! (`m1.watchdog_peer_stale`, degrade — a scheduling stall must
//! not kill the app, so this signal alone never closes). The
//! protected-use path checks both heartbeats too: if neither
//! watcher has beaten within the stale window, the operation
//! is degraded (denied) — killing or parking the watchdog
//! therefore buys an attacker nothing at the next protected
//! use, which is the point of the heartbeat.
//!
//! Honest limit (plan §1.4, and the plan's closing section):
//! with total root an attacker can stop both threads, patch
//! this code, or dump memory in the exact instant a key is in
//! use. Double vigilance plus the use-point heartbeat raise
//! the cost — the attacker must also defeat the check on the
//! use path — they do not make it impossible. No protector on
//! the market prevents that at 100%.
//!
//! What counts as a *grave* signal (the M4 capture trigger,
//! defined here so M4 reuses it instead of inventing a second
//! criterion): the existing fusion says so — the risk engine
//! assessed `Critical` (a critical/definitive signal such as a
//! tracer, a Frida agent, an injected library or a code-page
//! mismatch, or a fused score past the critical threshold) or
//! the corruption gate fired (two independent evidence
//! families, or a confirmed injection). A single weak/medium
//! signal is never grave, and root/emulator alone are never
//! grave: the Grupo 2 signal-only cap is honoured here too,
//! whatever response was configured. In `ReportOnly` policy
//! mode nothing here enforces either — module selection does
//! not silently re-enable a control the profile left off
//! (Grupo 2 rule, kept).
//!
//! This module is the portable core: configuration from the
//! signed manifest, the heartbeat arithmetic, and the tick
//! decision. The Android glue (thread spawn, procfs
//! collection, applying poison/deny) lives in
//! `runtime_guard_jni`, gated like the rest of the runtime.

use nexora_shield_integrity::{AppliedModule, ModuleResponse};
use nexora_shield_rasp::{ModuleOutcome, PolicyMode, RiskLevel, SignalSeverity};
use serde::Serialize;
use std::time::{Duration, Instant};

/// Default watchdog interval: one full procfs re-check every
/// 5 s per watcher (the two watchers are offset by half an
/// interval, so an observation lands roughly every 2.5 s).
/// A tick reads `/proc/self/status`, `/proc/self/maps` (capped
/// at 4 MiB, typically tens of KiB) and the TCP tables, and
/// stats a handful of artifact paths — well under a
/// millisecond of CPU on a phone, so 5 s is cheap; the cost
/// that matters is wakeups, and 5 s keeps those negligible
/// while still catching an injection within seconds.
pub const WATCHDOG_DEFAULT_INTERVAL: Duration = Duration::from_secs(5);
/// Shortest watchdog interval a profile may configure. Below
/// 1 s the wakeup cost stops being negligible for no real
/// gain: an attacker who can inject can also act inside 1 s.
pub const WATCHDOG_MIN_INTERVAL_SECONDS: u64 = 1;
/// Longest watchdog interval a profile may configure. Beyond
/// 300 s the watchdog is decoration, not defence.
pub const WATCHDOG_MAX_INTERVAL_SECONDS: u64 = 300;

/// Default M2 region re-hash interval: every 15 s the
/// executable pages of the signed libraries are re-hashed
/// (every third watchdog tick at the default). CPU cost is
/// the bytes hashed per interval — the signed libraries'
/// executable mappings, typically the runtime `.so` text
/// (a few MiB) plus any sealed foreign libraries (can be
/// tens of MiB in aggregate); SHA-256 over a few MiB is a
/// few milliseconds, spread over 15 s. It runs in the
/// watchdog tick, throttled by this interval, never on a
/// protected-use hot path unless M2 runs without M1 (then
/// the same throttle applies at use points).
pub const REGION_DEFAULT_INTERVAL: Duration = Duration::from_secs(15);
/// Shortest region interval a profile may configure.
pub const REGION_MIN_INTERVAL_SECONDS: u64 = 1;
/// Longest region interval a profile may configure.
pub const REGION_MAX_INTERVAL_SECONDS: u64 = 3600;

/// Which Grupo 3 memory modules a build carries, and the
/// response each was configured with. Built from the signed
/// manifest's `applied_modules` plus the signed interval
/// fields: the manifest is the authority, exactly as for R6
/// and the Grupo 2 modules — a module absent here was not
/// selected (or not applied) and does not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryModuleConfig {
    /// M1 watchdog response (`None` = M1 not applied: no
    /// watchdog threads run).
    pub m1: Option<ModuleResponse>,
    /// M4 capture-response (`None` = M4 not applied: a grave
    /// signal poisons/denies per the detecting module, but
    /// the process is never terminated — Grupo 1–2 semantics,
    /// unchanged).
    pub m4: Option<ModuleResponse>,
    /// M2 continuous code-region integrity (`None` = M2 not
    /// applied: no region is re-hashed).
    pub m2: Option<ModuleResponse>,
    /// How often the signed code regions are re-hashed
    /// (M2). Default [`REGION_DEFAULT_INTERVAL`] (15 s).
    pub region_interval: Duration,
    /// Watchdog tick interval (profile-configurable, clamped
    /// to the documented bounds; 0 in the manifest means the
    /// default).
    pub watchdog_interval: Duration,
}

impl Default for MemoryModuleConfig {
    fn default() -> Self {
        Self {
            m1: None,
            m4: None,
            m2: None,
            watchdog_interval: WATCHDOG_DEFAULT_INTERVAL,
            region_interval: REGION_DEFAULT_INTERVAL,
        }
    }
}

impl MemoryModuleConfig {
    /// Build the config from a manifest's applied-module list
    /// and its signed watchdog interval (seconds; 0 = default,
    /// out-of-range values clamp to the bounds — the packer
    /// rejects them at protect time, so a clamped value here
    /// means a hand-written manifest, and clamping is the
    /// fail-safe answer).
    #[must_use]
    pub fn from_applied(
        applied: &[AppliedModule],
        watchdog_interval_seconds: u64,
        region_interval_seconds: u64,
    ) -> Self {
        let response = |id: &str| {
            applied
                .iter()
                .find(|module| module.id == id)
                .map(|module| module.response)
        };
        Self {
            m1: response("m1"),
            m4: response("m4"),
            m2: response("m2"),
            watchdog_interval: clamp_interval(watchdog_interval_seconds),
            region_interval: clamp_region_interval(region_interval_seconds),
        }
    }

    /// Whether any Grupo 3 memory module was applied. Gates
    /// the anti-memory-scanning hardening (non-dumpable
    /// process): a build that selected no memory module keeps
    /// the platform defaults untouched.
    #[must_use]
    pub const fn any_enabled(&self) -> bool {
        self.m1.is_some() || self.m2.is_some() || self.m4.is_some()
    }

    /// Whether the watchdog runs for this build.
    #[must_use]
    pub const fn watchdog_enabled(&self) -> bool {
        self.m1.is_some()
    }

    /// A peer watcher is stale when it has not beaten for this
    /// long: four intervals, so one slow tick (GC pause,
    /// scheduler delay) never reads as a dead peer.
    #[must_use]
    pub fn peer_stale_after(&self) -> Duration {
        self.watchdog_interval * 4
    }

    /// Both watchers are stale at a protected-use point when
    /// neither has beaten for this long: nine intervals (45 s
    /// at the default). Generous on purpose — a process frozen
    /// by the OS (cached app, Doze) does not run its watchers,
    /// and the first protected call after unfreezing must not
    /// degrade over a freeze the app did not choose. The
    /// degrade is not sticky: once a watcher beats again, the
    /// next call proceeds.
    #[must_use]
    pub fn heartbeat_stale_after(&self) -> Duration {
        self.watchdog_interval * 9
    }
}

fn clamp_interval(seconds: u64) -> Duration {
    if seconds == 0 {
        return WATCHDOG_DEFAULT_INTERVAL;
    }
    Duration::from_secs(seconds.clamp(WATCHDOG_MIN_INTERVAL_SECONDS, WATCHDOG_MAX_INTERVAL_SECONDS))
}

fn clamp_region_interval(seconds: u64) -> Duration {
    if seconds == 0 {
        return REGION_DEFAULT_INTERVAL;
    }
    Duration::from_secs(seconds.clamp(REGION_MIN_INTERVAL_SECONDS, REGION_MAX_INTERVAL_SECONDS))
}

/// One watcher's heartbeat: a beat counter and when it last
/// beat. Pure arithmetic over `Instant`s the caller supplies,
/// so host tests drive it without threads or sleeping.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Heartbeat {
    /// Beats so far (0 = never beat).
    pub beats: u64,
    /// When the last beat landed (`None` = never).
    pub last_beat: Option<Instant>,
}

impl Heartbeat {
    /// Record a beat at `now`.
    pub fn beat(&mut self, now: Instant) {
        self.beats = self.beats.saturating_add(1);
        self.last_beat = Some(now);
    }

    /// Whether this heartbeat is stale at `now`: it beat at
    /// least once and the last beat is older than `max_age`.
    /// A heartbeat that never beat is not "stale" here — the
    /// startup grace in [`heartbeat_degraded`] owns that case,
    /// so a watcher still starting up is not a dead peer.
    #[must_use]
    pub fn is_stale(&self, now: Instant, max_age: Duration) -> bool {
        self.last_beat
            .is_some_and(|last| now.duration_since(last) > max_age)
    }
}

/// Whether the protected-use path must degrade because the
/// watchdog is not demonstrably alive: neither heartbeat is
/// fresh, and the process is past the startup grace (the
/// stale window measured from `started`, so the watchers get
/// that long to spawn and first-beat). One fresh heartbeat is
/// enough — the peer-stale signal is the surviving watcher's
/// to raise, and it degrades through the tick, not here.
#[must_use]
pub fn heartbeat_degraded(
    heartbeats: &[Heartbeat; 2],
    started: Instant,
    now: Instant,
    config: &MemoryModuleConfig,
) -> bool {
    if !config.watchdog_enabled() {
        return false;
    }
    let max_age = config.heartbeat_stale_after();
    let any_fresh = heartbeats.iter().any(|beat| {
        beat.last_beat
            .is_some_and(|last| now.duration_since(last) <= max_age)
    });
    if any_fresh {
        return false;
    }
    now.duration_since(started) > max_age
}

/// One fired signal in the memory evidence record: which
/// module fired, the signal code, and the response in force.
/// No mapping lines, paths or secrets — the evidence names
/// the check, not the device (same rule as Grupo 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemorySignalEvidence {
    /// Registry id of the module that fired (`r1`…`r7`, `m1`…).
    pub module: String,
    /// Signal code (e.g. `debug.tracer_present`).
    pub code: String,
    /// Signal severity.
    pub severity: SignalSeverity,
    /// The configured response in force for that module.
    pub response: ModuleResponse,
}

/// The local evidence record of one watchdog tick — what the
/// runtime keeps in-process and returns through
/// `nGetMemoryEvidence`. Recorded locally only; no reporting
/// channel is invented here (A2 is another group).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryEvidence {
    /// Tick number within the process (both watchers share
    /// the counter).
    pub tick: u64,
    /// Every signal that fired this tick, with its module.
    pub signals: Vec<MemorySignalEvidence>,
    /// The strongest configured response among what fired.
    pub configured_response: ModuleResponse,
    /// The response after caps (report-only, signal-only).
    pub effective_response: ModuleResponse,
    /// Whether the content derivation must be poisoned.
    pub poison_key: bool,
    /// Whether protected operations must be denied (sticky
    /// until the process ends: a watchdog `Close`/`Degrade`
    /// does not un-fire when the next tick is clean — the
    /// attacker removing the evidence must not restore the
    /// app).
    pub deny_operation: bool,
    /// Whether a grave signal fired (see the module docs for
    /// the definition — the existing fusion decides).
    pub grave: bool,
    /// The M4 capture action this tick decided (see
    /// [`decide_capture`]).
    pub capture_action: CaptureAction,
    /// Why a configured response did not enforce, when capped.
    pub capped_reason: Option<String>,
}

/// The outcome of one watchdog tick: the evidence record plus
/// the actions the glue must apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryTickOutcome {
    /// Local evidence record for this tick.
    pub evidence: MemoryEvidence,
    /// Poison the content derivation now.
    pub poison_key: bool,
    /// Deny protected operations from now on (sticky).
    pub deny_operation: bool,
    /// A grave signal fired this tick.
    pub grave: bool,
    /// The M4 capture action to execute after applying
    /// poison/deny (wipe + close, degrade, record, or none).
    pub capture_action: CaptureAction,
}

/// M4 — the capture response (plan §1.4): what happens when
/// a grave signal fires. This is what Pedro asked for
/// explicitly: on capture detection, wipe the keys and close.
///
/// The response is configurable through `response_for(M4)`
/// with the plan's defaults: Maximum fixes `close`
/// (wipe + immediate process termination); Hardened defaults
/// `notify`, which here means record the event locally and
/// degrade (protected operations denied, process alive);
/// `degrade` degrades without the notify record distinction;
/// `log-only` only records. Whether the close should warn
/// the user first (silent vs with notice) is Pedro's open
/// decision: this implementation closes silently — a native
/// watchdog thread has no safe UI to warn with, and a warning
/// delay is a window for the attacker — and the decision is
/// listed as open in the Grupo 3 report, not blocked on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureAction {
    /// No capture response: M4 not applied, no grave signal,
    /// or report-only policy. Grupo 1–2 semantics stand.
    #[default]
    None,
    /// Record the event locally and keep running (`log-only`).
    Record,
    /// Record and degrade: protected operations denied,
    /// process alive (`notify` / `degrade`).
    Degrade,
    /// Wipe live key material, then terminate the process
    /// immediately (`close`).
    WipeAndClose,
}

/// Decide the M4 capture action for one evaluation. Pure, so
/// host tests assert the whole matrix without terminating
/// anything. `grave` must come from [`grave_signal`] (the
/// existing fusion — no second criterion), and report-only
/// policy never captures: module selection does not
/// re-enable a control the profile left off.
#[must_use]
pub fn decide_capture(
    config: &MemoryModuleConfig,
    grave: bool,
    report_only: bool,
) -> CaptureAction {
    if !grave || report_only {
        return CaptureAction::None;
    }
    match config.m4 {
        None => CaptureAction::None,
        Some(ModuleResponse::Close) => CaptureAction::WipeAndClose,
        Some(ModuleResponse::Degrade | ModuleResponse::Notify) => CaptureAction::Degrade,
        Some(ModuleResponse::LogOnly) => CaptureAction::Record,
    }
}

/// Execute a capture action's terminal half: for
/// [`CaptureAction::WipeAndClose`], wipe first and close
/// second — never the other way round, and never close
/// without wiping. Returns whether the close ran. The wipe
/// and close are callbacks so host tests assert the order
/// with mocks and never terminate the test process;
/// production passes `wipe_live_key_material` and
/// [`terminate_process`].
pub fn execute_capture<R>(
    action: CaptureAction,
    wipe: impl FnOnce(),
    close: impl FnOnce() -> R,
) -> bool {
    if action != CaptureAction::WipeAndClose {
        return false;
    }
    wipe();
    close();
    true
}

/// Terminate the process immediately, after the wipe.
///
/// Mechanism: libc `_exit(1)`. Why not the alternatives:
/// `exit` runs atexit handlers and flushes stdio — handlers
/// an attacker may have hooked, and time the wipe is meant
/// to deny; `abort` raises `SIGABRT`, which Android turns
/// into a crash dialog and a tombstone (a memory dump —
/// exactly what the wipe exists to prevent); `kill(SIGKILL)`
/// on self is equivalent in effect but goes through signal
/// delivery an attacker with ptrace can intercept. `_exit`
/// is the immediate, silent, no-cleanup termination: no
/// Java shutdown hooks, no flushing, no dump. The status
/// code is 1, indistinguishable from an ordinary failure.
#[allow(unsafe_code)]
pub fn terminate_process() -> ! {
    // SAFETY: `_exit` is the POSIX immediate-termination
    // call; it takes a status int and never returns. No
    // pointers are passed and no Rust state is touched
    // after it — the caller wipes before calling.
    unsafe { libc_exit(1) }
}

#[allow(unsafe_code)]
extern "C" {
    #[link_name = "_exit"]
    fn libc_exit(status: i32) -> !;
}

/// Whether an evaluated outcome carries a grave signal: the
/// existing fusion's verdict (risk `Critical`, or the
/// corruption gate fired), with at least one fired module
/// that is not signal-only. Root/emulator alone are never
/// grave, whatever they were configured with — Pedro's
/// permanent rule, enforced here as in Grupo 2.
#[must_use]
pub fn grave_signal(outcome: &ModuleOutcome) -> bool {
    let fired_non_signal_only = outcome
        .evidence
        .signals
        .iter()
        .any(|signal| signal.module != "r4" && signal.module != "r5");
    fired_non_signal_only
        && (outcome.assessment.level == RiskLevel::Critical
            || outcome.evidence.corruption_gate_fired)
}

/// Strength order of a module response (`Close` strongest).
const fn response_rank(response: ModuleResponse) -> u8 {
    match response {
        ModuleResponse::LogOnly => 0,
        ModuleResponse::Notify => 1,
        ModuleResponse::Degrade => 2,
        ModuleResponse::Close => 3,
    }
}

fn strongest(a: ModuleResponse, b: ModuleResponse) -> ModuleResponse {
    if response_rank(a) >= response_rank(b) {
        a
    } else {
        b
    }
}

/// Decide one watchdog tick from the Grupo 2 evaluation of
/// the freshly collected observation plus the peer watcher's
/// state. Pure: the glue collects, this decides, the glue
/// applies — so host tests inject observations and assert
/// the decision without threads.
///
/// Response semantics: the strongest of (the fired R modules'
/// configured responses, M1's configured response when a
/// non-signal-only module fired — the watchdog found it, so
/// M1's answer applies — and `Degrade` for a stale peer).
/// Caps, in order: root/emulator alone never block (the
/// Grupo 2 cap, already reflected in `outcome.decision`);
/// `ReportOnly` policy records everything and enforces
/// nothing. `Close` poisons and denies; `Degrade` denies;
/// `Notify`/`LogOnly` record and allow.
// One decision function on purpose: the caps order
// (signal-only, report-only, capture) is the security
// contract and reads as one sequence.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn watchdog_tick(
    config: &MemoryModuleConfig,
    outcome: &ModuleOutcome,
    peer_stale: bool,
    region_mismatch: bool,
    tick: u64,
) -> MemoryTickOutcome {
    // M2: a patched signed code region is grave by itself
    // (definitive, like the code-page mismatch in the risk
    // engine) — but only when M2 is applied; the glue only
    // computes it then, and this guard keeps a stray `true`
    // from meaning anything on a build without M2.
    let region_mismatch = region_mismatch && config.m2.is_some();
    let grave = grave_signal(outcome) || region_mismatch;
    let fired = !outcome.evidence.signals.is_empty();
    let fired_non_signal_only = region_mismatch
        || outcome
            .evidence
            .signals
            .iter()
            .any(|signal| signal.module != "r4" && signal.module != "r5");

    let mut signals: Vec<MemorySignalEvidence> = outcome
        .evidence
        .signals
        .iter()
        .map(|signal| MemorySignalEvidence {
            module: signal.module.clone(),
            code: signal.code.clone(),
            severity: signal.severity,
            response: signal.response,
        })
        .collect();
    if region_mismatch {
        signals.push(MemorySignalEvidence {
            module: "m2".to_owned(),
            code: "m2.code_region_mismatch".to_owned(),
            severity: SignalSeverity::Critical,
            response: config.m2.unwrap_or(ModuleResponse::Close),
        });
    }
    if peer_stale {
        signals.push(MemorySignalEvidence {
            module: "m1".to_owned(),
            code: "m1.watchdog_peer_stale".to_owned(),
            severity: SignalSeverity::High,
            response: ModuleResponse::Degrade,
        });
    }

    // The R modules' answer as the Grupo 2 decision already
    // capped it (signal-only and report-only caps included).
    let mut effective = if outcome.decision.poison_key && outcome.decision.deny_operation {
        ModuleResponse::Close
    } else if outcome.decision.deny_operation {
        ModuleResponse::Degrade
    } else if fired {
        ModuleResponse::Notify
    } else {
        ModuleResponse::LogOnly
    };
    let mut configured = outcome.evidence.configured_response;
    if fired_non_signal_only {
        if let Some(m1) = config.m1 {
            configured = strongest(configured, m1);
            effective = strongest(effective, m1);
        }
    }
    if peer_stale {
        configured = strongest(configured, ModuleResponse::Degrade);
        effective = strongest(effective, ModuleResponse::Degrade);
    }
    if region_mismatch {
        if let Some(m2) = config.m2 {
            configured = strongest(configured, m2);
            effective = strongest(effective, m2);
        }
    }

    let mut capped_reason = outcome.evidence.capped_reason.clone();
    if outcome.evidence.policy_mode == PolicyMode::ReportOnly
        && matches!(effective, ModuleResponse::Close | ModuleResponse::Degrade)
    {
        effective = ModuleResponse::Notify;
        capped_reason = Some(
            "report-only policy: the rasp-runtime control was not selected, so the watchdog response is recorded but not enforced"
                .to_owned(),
        );
    }

    let capture_action = decide_capture(
        config,
        grave,
        outcome.evidence.policy_mode == PolicyMode::ReportOnly,
    );
    if capture_action == CaptureAction::WipeAndClose {
        effective = ModuleResponse::Close;
    }
    let active = fired_non_signal_only || peer_stale;
    let poison_key = (active && effective == ModuleResponse::Close && fired_non_signal_only)
        || capture_action == CaptureAction::WipeAndClose;
    let deny_operation = (active
        && matches!(effective, ModuleResponse::Close | ModuleResponse::Degrade))
        || matches!(
            capture_action,
            CaptureAction::Degrade | CaptureAction::WipeAndClose
        );

    MemoryTickOutcome {
        evidence: MemoryEvidence {
            tick,
            signals,
            configured_response: configured,
            effective_response: effective,
            poison_key,
            deny_operation,
            grave,
            capture_action,
            capped_reason,
        },
        poison_key,
        deny_operation,
        grave,
        capture_action,
    }
}

/// The tick outcome when the watchdog could not collect its
/// observation at all (`/proc/self/status` or
/// `/proc/self/maps` unreadable, or the tick panicked and was
/// caught): degrade and deny sticky, never poison. A watchdog
/// that cannot see must not read as a clean tick — that is
/// exactly the state an attacker who blinds procfs wants —
/// but a collection failure is not proof of capture either,
/// so it degrades instead of closing.
#[must_use]
pub fn watchdog_collection_failed(tick: u64) -> MemoryTickOutcome {
    MemoryTickOutcome {
        evidence: MemoryEvidence {
            tick,
            signals: vec![MemorySignalEvidence {
                module: "m1".to_owned(),
                code: "m1.watchdog_collection_failed".to_owned(),
                severity: SignalSeverity::High,
                response: ModuleResponse::Degrade,
            }],
            configured_response: ModuleResponse::Degrade,
            effective_response: ModuleResponse::Degrade,
            poison_key: false,
            deny_operation: true,
            grave: false,
            capture_action: CaptureAction::None,
            capped_reason: None,
        },
        poison_key: false,
        deny_operation: true,
        grave: false,
        capture_action: CaptureAction::None,
    }
}

/// M2 — one executable file-backed mapping of a signed
/// library, parsed from `/proc/self/maps`. Anonymous
/// mappings (the ART JIT code cache, which changes
/// legitimately) and system libraries are excluded by
/// construction: only mappings whose path basename is in
/// the signed library list (the same list R3 checks) are
/// regions. A hot patch to a signed library's code pages —
/// the classic in-memory hook — changes the region bytes
/// and therefore its digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CodeRegion {
    /// Mapping start address.
    pub start: u64,
    /// Mapping end address (exclusive).
    pub end: u64,
    /// Mapped file path as written in maps (a trailing
    /// ` (deleted)` is stripped: the placeholder file route
    /// can leave deleted-but-mapped libraries, and they are
    /// still the signed code).
    pub path: String,
}

/// Parse the signed executable regions out of maps text.
/// Pure and host-testable; malformed lines are skipped
/// (maps is kernel-written, a line that does not parse is
/// not evidence of anything).
#[must_use]
pub fn parse_executable_regions(maps_text: &str, signed_libraries: &[String]) -> Vec<CodeRegion> {
    let mut regions = Vec::new();
    for line in maps_text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(range), Some(perms)) = (fields.next(), fields.next()) else {
            continue;
        };
        if !perms.contains('x') {
            continue;
        }
        // fields: offset dev inode pathname...
        let path = fields.nth(3).unwrap_or_default();
        if path.is_empty() || !path.starts_with('/') {
            continue;
        }
        let path = path.strip_suffix(" (deleted)").unwrap_or(path);
        let basename = path.rsplit('/').next().unwrap_or(path);
        if !signed_libraries.iter().any(|signed| signed == basename) {
            continue;
        }
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16))
        else {
            continue;
        };
        if end <= start {
            continue;
        }
        let region = CodeRegion {
            start,
            end,
            path: path.to_owned(),
        };
        if !regions.contains(&region) {
            regions.push(region);
        }
    }
    regions.sort();
    regions
}

/// SHA-256 of one region's bytes (the glue reads them
/// through `/proc/self/mem`, chunked; host tests hash
/// buffers directly).
#[must_use]
pub fn region_digest(bytes: &[u8]) -> [u8; 32] {
    nexora_shield_crypto::sha256(bytes)
}

/// Outcome of one M2 region check against the baseline.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegionCheck {
    /// Regions whose digest changed, or that vanished from
    /// the map entirely. Any count above zero is a grave
    /// signal (`m2.code_region_mismatch`).
    pub mismatched: usize,
    /// Regions baselined by this check (first sight).
    pub baselined: usize,
}

/// M2 baseline: the digest of every signed executable
/// region as first observed. Established on the first
/// region check (watchdog start, or first protected use
/// when M2 runs without M1) — code already patched before
/// the baseline is taken is not caught by M2 (R3/R6 cover
/// the load-time side; the honest limit is documented).
/// A region that appears later (a library loaded after
/// start) is baselined, not flagged: an unsigned injected
/// library is R3's signal, not M2's. A region that cannot
/// be read this round (`None` digest) is skipped, never a
/// mismatch: unreadable is unavailable evidence, not proof
/// of patching (fail-open on collection, like the TCP
/// tables); a region that disappears from the map is a
/// mismatch — signed code does not unmap itself.
#[derive(Debug, Default)]
pub struct RegionBaseline {
    digests: std::collections::BTreeMap<CodeRegion, [u8; 32]>,
}

impl RegionBaseline {
    /// Check the current regions (with their digests, `None`
    /// when unreadable) against the baseline, baselining
    /// first sightings.
    pub fn check(&mut self, current: &[(CodeRegion, Option<[u8; 32]>)]) -> RegionCheck {
        let mut result = RegionCheck::default();
        for (region, digest) in current {
            match (self.digests.get(region), digest) {
                (None, Some(digest)) => {
                    self.digests.insert(region.clone(), *digest);
                    result.baselined += 1;
                }
                (Some(expected), Some(actual)) if expected != actual => {
                    result.mismatched += 1;
                }
                _ => {}
            }
        }
        // Baselined regions missing from the current map:
        // signed executable code unmapped mid-process.
        for region in self.digests.keys() {
            if !current.iter().any(|(present, _)| present == region) {
                result.mismatched += 1;
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use nexora_shield_rasp::{
        evaluate_modules, CompiledPolicy, DebugObservation, FridaObservation,
        ModifiedSystemObservation, ModuleObservation, PolicySpec, RaspModule, RaspModuleConfig,
    };

    fn policy() -> CompiledPolicy {
        CompiledPolicy::compile(PolicySpec::default()).expect("default policy compiles")
    }

    fn report_only_policy() -> CompiledPolicy {
        let spec = PolicySpec {
            mode: PolicyMode::ReportOnly,
            ..PolicySpec::default()
        };
        CompiledPolicy::compile(spec).expect("report-only policy compiles")
    }

    fn config(m1: ModuleResponse) -> MemoryModuleConfig {
        MemoryModuleConfig {
            m1: Some(m1),
            m4: None,
            m2: None,
            watchdog_interval: WATCHDOG_DEFAULT_INTERVAL,
            region_interval: REGION_DEFAULT_INTERVAL,
        }
    }

    fn traced_outcome(r1: ModuleResponse) -> ModuleOutcome {
        let observation = ModuleObservation {
            debug: DebugObservation {
                tracer_pid: Some(71),
                ..DebugObservation::default()
            },
            procfs: FridaObservation {
                status_text: "TracerPid:\t71\n".to_owned(),
                ..FridaObservation::default()
            },
            ..ModuleObservation::default()
        };
        evaluate_modules(
            &RaspModuleConfig::from_pairs([(RaspModule::R1, r1)]),
            &policy(),
            &observation,
        )
    }

    #[test]
    fn config_reads_m1_and_interval_from_applied() {
        let applied = vec![
            AppliedModule::new("o2".to_owned(), 2, ModuleResponse::LogOnly),
            AppliedModule::new("m1".to_owned(), 2, ModuleResponse::Notify),
        ];
        let config = MemoryModuleConfig::from_applied(&applied, 0, 0);
        assert_eq!(config.m1, Some(ModuleResponse::Notify));
        assert!(config.watchdog_enabled());
        assert_eq!(config.watchdog_interval, WATCHDOG_DEFAULT_INTERVAL);
        // Configured interval honoured; out-of-range clamps.
        assert_eq!(
            MemoryModuleConfig::from_applied(&applied, 10, 0).watchdog_interval,
            Duration::from_secs(10)
        );
        assert_eq!(
            MemoryModuleConfig::from_applied(&applied, 99_999, 0).watchdog_interval,
            Duration::from_secs(WATCHDOG_MAX_INTERVAL_SECONDS)
        );
        // M1 absent: no watchdog, whatever the interval says.
        let absent = MemoryModuleConfig::from_applied(&[], 10, 0);
        assert!(!absent.watchdog_enabled());
        assert_eq!(absent.m1, None);
    }

    #[test]
    fn tick_clean_records_nothing_and_allows() {
        let outcome = evaluate_modules(
            &RaspModuleConfig::from_pairs([(RaspModule::R1, ModuleResponse::Close)]),
            &policy(),
            &ModuleObservation::default(),
        );
        let tick = watchdog_tick(&config(ModuleResponse::Close), &outcome, false, false, 1);
        assert_eq!(tick.evidence.signals.len(), 0);
        assert!(!tick.poison_key);
        assert!(!tick.deny_operation);
        assert!(!tick.grave);
        assert_eq!(tick.evidence.effective_response, ModuleResponse::LogOnly);
    }

    #[test]
    fn tick_detects_injected_tracer_and_closes_in_maximum_shape() {
        // Maximum shape: R1 close, M1 close. A tracer appearing
        // between protected uses is caught by the tick, is
        // grave (critical/definitive), poisons and denies.
        let outcome = traced_outcome(ModuleResponse::Close);
        let tick = watchdog_tick(&config(ModuleResponse::Close), &outcome, false, false, 7);
        assert!(tick.grave);
        assert!(tick.poison_key);
        assert!(tick.deny_operation);
        assert_eq!(tick.evidence.tick, 7);
        assert_eq!(tick.evidence.signals[0].module, "r1");
        assert_eq!(tick.evidence.signals[0].code, "debug.tracer_present");
        assert_eq!(tick.evidence.effective_response, ModuleResponse::Close);
    }

    #[test]
    fn tick_notify_records_and_allows_in_hardened_shape() {
        // Hardened shape: everything notify. The same tracer is
        // recorded (and is grave as a signal), but nothing
        // poisons or denies — the configured response decides.
        let outcome = traced_outcome(ModuleResponse::Notify);
        let tick = watchdog_tick(&config(ModuleResponse::Notify), &outcome, false, false, 3);
        assert!(tick.grave, "the signal is grave; the response is notify");
        assert!(!tick.poison_key);
        assert!(!tick.deny_operation);
        assert_eq!(tick.evidence.effective_response, ModuleResponse::Notify);
    }

    #[test]
    fn tick_m1_response_applies_to_what_the_watchdog_finds() {
        // R1 notify at use points, M1 close: the watchdog's own
        // answer governs what the watchdog finds.
        let outcome = traced_outcome(ModuleResponse::Notify);
        let tick = watchdog_tick(&config(ModuleResponse::Close), &outcome, false, false, 1);
        assert!(tick.poison_key);
        assert!(tick.deny_operation);
        assert_eq!(tick.evidence.configured_response, ModuleResponse::Close);
    }

    #[test]
    fn tick_root_alone_never_closes_even_with_m1_close() {
        let observation = ModuleObservation {
            modified_system: ModifiedSystemObservation {
                root_management_artifact_count: 2,
                privileged_binary_artifact_count: 1,
                ..ModifiedSystemObservation::default()
            },
            ..ModuleObservation::default()
        };
        let outcome = evaluate_modules(
            &RaspModuleConfig::from_pairs([(RaspModule::R4, ModuleResponse::Close)]),
            &policy(),
            &observation,
        );
        let tick = watchdog_tick(&config(ModuleResponse::Close), &outcome, false, false, 1);
        assert!(!tick.grave, "root alone is never grave");
        assert!(!tick.poison_key);
        assert!(!tick.deny_operation);
        assert!(tick.evidence.capped_reason.is_some());
    }

    #[test]
    fn tick_peer_stale_degrades_without_poisoning() {
        let outcome = evaluate_modules(
            &RaspModuleConfig::from_pairs([(RaspModule::R1, ModuleResponse::Close)]),
            &policy(),
            &ModuleObservation::default(),
        );
        let tick = watchdog_tick(&config(ModuleResponse::Close), &outcome, true, false, 9);
        assert!(!tick.grave);
        assert!(!tick.poison_key, "a stale peer never poisons");
        assert!(tick.deny_operation, "a stale peer degrades");
        assert_eq!(tick.evidence.signals.len(), 1);
        assert_eq!(tick.evidence.signals[0].code, "m1.watchdog_peer_stale");
        assert_eq!(tick.evidence.effective_response, ModuleResponse::Degrade);
        // Collection failure degrades sticky, never poisons,
        // and is not grave.
        let failed = watchdog_collection_failed(10);
        assert!(failed.deny_operation);
        assert!(!failed.poison_key);
        assert!(!failed.grave);
        assert_eq!(
            failed.evidence.signals[0].code,
            "m1.watchdog_collection_failed"
        );
    }

    #[test]
    fn tick_report_only_records_but_never_enforces() {
        let observation = ModuleObservation {
            debug: DebugObservation {
                tracer_pid: Some(71),
                ..DebugObservation::default()
            },
            ..ModuleObservation::default()
        };
        let outcome = evaluate_modules(
            &RaspModuleConfig::from_pairs([(RaspModule::R1, ModuleResponse::Close)]),
            &report_only_policy(),
            &observation,
        );
        let tick = watchdog_tick(&config(ModuleResponse::Close), &outcome, true, false, 1);
        assert!(!tick.poison_key);
        assert!(!tick.deny_operation);
        assert_eq!(tick.evidence.effective_response, ModuleResponse::Notify);
        assert!(tick
            .evidence
            .capped_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("report-only")));
    }

    #[test]
    fn capture_decision_matrix_follows_response_for_m4() {
        let with_m4 = |m4| MemoryModuleConfig {
            m4: Some(m4),
            ..config(ModuleResponse::Notify)
        };
        // Maximum shape: grave + close = wipe and close.
        assert_eq!(
            decide_capture(&with_m4(ModuleResponse::Close), true, false),
            CaptureAction::WipeAndClose
        );
        // Hardened shape: grave + notify = record and degrade.
        assert_eq!(
            decide_capture(&with_m4(ModuleResponse::Notify), true, false),
            CaptureAction::Degrade
        );
        assert_eq!(
            decide_capture(&with_m4(ModuleResponse::Degrade), true, false),
            CaptureAction::Degrade
        );
        assert_eq!(
            decide_capture(&with_m4(ModuleResponse::LogOnly), true, false),
            CaptureAction::Record
        );
        // No grave signal: never capture, whatever M4 says.
        assert_eq!(
            decide_capture(&with_m4(ModuleResponse::Close), false, false),
            CaptureAction::None
        );
        // M4 not applied: Grupo 1-2 semantics, no termination.
        assert_eq!(
            decide_capture(&config(ModuleResponse::Close), true, false),
            CaptureAction::None
        );
        // Report-only never captures.
        assert_eq!(
            decide_capture(&with_m4(ModuleResponse::Close), true, true),
            CaptureAction::None
        );
    }

    #[test]
    fn capture_execution_wipes_before_closing_and_only_when_decided() {
        use std::cell::RefCell;
        let order = RefCell::new(Vec::new());
        let closed = execute_capture(
            CaptureAction::WipeAndClose,
            || order.borrow_mut().push("wipe"),
            || order.borrow_mut().push("close"),
        );
        assert!(closed);
        assert_eq!(*order.borrow(), ["wipe", "close"], "wipe strictly first");
        // Every other action executes neither half.
        for action in [
            CaptureAction::None,
            CaptureAction::Record,
            CaptureAction::Degrade,
        ] {
            let order = RefCell::new(Vec::new());
            let closed = execute_capture(
                action,
                || order.borrow_mut().push("wipe"),
                || order.borrow_mut().push("close"),
            );
            assert!(!closed);
            assert_eq!(order.borrow().len(), 0);
        }
    }

    #[test]
    fn tick_grave_with_m4_close_decides_wipe_and_close() {
        // The tick decision is asserted, not executed: the
        // test process must survive its own capture test.
        let mut cfg = config(ModuleResponse::Close);
        cfg.m4 = Some(ModuleResponse::Close);
        let tick = watchdog_tick(
            &cfg,
            &traced_outcome(ModuleResponse::Close),
            false,
            false,
            1,
        );
        assert_eq!(tick.capture_action, CaptureAction::WipeAndClose);
        assert_eq!(tick.evidence.capture_action, CaptureAction::WipeAndClose);
        assert!(tick.poison_key);
        assert!(tick.deny_operation);
        // Hardened: M4 notify degrades sticky, never closes.
        let mut cfg = config(ModuleResponse::Notify);
        cfg.m4 = Some(ModuleResponse::Notify);
        let tick = watchdog_tick(
            &cfg,
            &traced_outcome(ModuleResponse::Notify),
            false,
            false,
            2,
        );
        assert_eq!(tick.capture_action, CaptureAction::Degrade);
        assert!(tick.deny_operation, "notify degrades");
        assert!(!tick.poison_key);
        // Root alone with M4 close: never grave, never capture.
        let observation = ModuleObservation {
            modified_system: ModifiedSystemObservation {
                root_management_artifact_count: 2,
                ..ModifiedSystemObservation::default()
            },
            ..ModuleObservation::default()
        };
        let outcome = evaluate_modules(
            &RaspModuleConfig::from_pairs([(RaspModule::R4, ModuleResponse::Close)]),
            &policy(),
            &observation,
        );
        let mut cfg = config(ModuleResponse::Close);
        cfg.m4 = Some(ModuleResponse::Close);
        let tick = watchdog_tick(&cfg, &outcome, false, false, 3);
        assert_eq!(tick.capture_action, CaptureAction::None);
        assert!(!tick.deny_operation);
    }

    #[test]
    fn region_parse_keeps_only_signed_executable_mappings() {
        let maps = "7a00000000-7a00010000 r-xp 00000000 fd:00 123 /data/app/lib/arm64/libnexora.so
7a00010000-7a00020000 r--p 00010000 fd:00 123 /data/app/lib/arm64/libnexora.so
7a00020000-7a00030000 r-xp 00000000 fd:00 124 /system/lib64/libc.so
7a00030000-7a00040000 rwxp 00000000 00:00 0
7a00040000-7a00050000 r-xp 00000000 fd:00 125 /data/code_cache/libforeign.so (deleted)
garbage line
";
        let signed = vec!["libnexora.so".to_owned(), "libforeign.so".to_owned()];
        let regions = parse_executable_regions(maps, &signed);
        assert_eq!(regions.len(), 2, "{regions:?}");
        assert_eq!(regions[0].start, 0x7a_0000_0000);
        assert_eq!(regions[1].path, "/data/code_cache/libforeign.so");
    }

    #[test]
    fn region_baseline_detects_a_hot_patched_region() {
        // The M2 regression the task pins: one flipped byte
        // in a signed code region must be detected.
        let region = CodeRegion {
            start: 0x1000,
            end: 0x2000,
            path: "/data/app/libnexora.so".to_owned(),
        };
        let clean = [0xAA_u8; 64];
        let mut baseline = RegionBaseline::default();
        let first = baseline.check(&[(region.clone(), Some(region_digest(&clean)))]);
        assert_eq!(first.baselined, 1);
        assert_eq!(first.mismatched, 0);
        // Same bytes again: clean.
        let again = baseline.check(&[(region.clone(), Some(region_digest(&clean)))]);
        assert_eq!(again.mismatched, 0);
        // One byte patched in memory: mismatch.
        let mut patched = clean;
        patched[17] ^= 0x01;
        let hot = baseline.check(&[(region.clone(), Some(region_digest(&patched)))]);
        assert_eq!(hot.mismatched, 1);
        // Unreadable is unavailable evidence, not a mismatch.
        let unreadable = baseline.check(&[(region.clone(), None)]);
        assert_eq!(unreadable.mismatched, 0);
        // Vanished from the map: mismatch.
        let vanished = baseline.check(&[]);
        assert_eq!(vanished.mismatched, 1);
        // A later-loaded signed region baselines, not flags.
        let late = CodeRegion {
            start: 0x3000,
            end: 0x4000,
            path: "/data/app/liblate.so".to_owned(),
        };
        let loaded = baseline.check(&[
            (region, Some(region_digest(&clean))),
            (late, Some(region_digest(&clean))),
        ]);
        assert_eq!(loaded.mismatched, 0);
        assert_eq!(loaded.baselined, 1);
    }

    #[test]
    fn tick_region_mismatch_is_grave_only_with_m2_applied() {
        let outcome = traced_outcome(ModuleResponse::Notify);
        // Clean outcome shape: use an empty observation.
        let clean = evaluate_modules(
            &RaspModuleConfig::from_pairs([(RaspModule::R1, ModuleResponse::Close)]),
            &policy(),
            &ModuleObservation::default(),
        );
        let _ = outcome;
        let mut cfg = config(ModuleResponse::Close);
        cfg.m2 = Some(ModuleResponse::Close);
        cfg.m4 = Some(ModuleResponse::Close);
        let tick = watchdog_tick(&cfg, &clean, false, true, 1);
        assert!(tick.grave);
        assert_eq!(tick.capture_action, CaptureAction::WipeAndClose);
        assert!(tick.poison_key && tick.deny_operation);
        assert!(tick
            .evidence
            .signals
            .iter()
            .any(|signal| signal.code == "m2.code_region_mismatch"));
        // Without M2 applied a stray mismatch means nothing.
        let cfg = config(ModuleResponse::Close);
        let tick = watchdog_tick(&cfg, &clean, false, true, 2);
        assert!(!tick.grave);
        assert!(!tick.deny_operation);
        assert_eq!(tick.evidence.signals.len(), 0);
    }

    #[test]
    fn heartbeat_stale_degrades_only_past_grace_and_only_when_both_dead() {
        let config = config(ModuleResponse::Notify);
        let start = Instant::now();
        let stale_after = config.heartbeat_stale_after();
        // Startup grace: no beats yet, inside the window.
        let never = [Heartbeat::default(), Heartbeat::default()];
        assert!(!heartbeat_degraded(
            &never,
            start,
            start + Duration::from_secs(1),
            &config
        ));
        // Past grace with no beats: degraded.
        assert!(heartbeat_degraded(
            &never,
            start,
            start + stale_after + Duration::from_secs(1),
            &config
        ));
        // One fresh heartbeat is enough.
        let mut one_fresh = never;
        one_fresh[0].beat(start + stale_after);
        assert!(!heartbeat_degraded(
            &one_fresh,
            start,
            start + stale_after + Duration::from_secs(1),
            &config
        ));
        // Both beaten long ago: degraded again.
        let mut both_old = never;
        both_old[0].beat(start);
        both_old[1].beat(start);
        assert!(heartbeat_degraded(
            &both_old,
            start,
            start + stale_after + Duration::from_secs(1),
            &config
        ));
        // M1 not applied: never degraded by heartbeat.
        let off = MemoryModuleConfig::default();
        assert!(!heartbeat_degraded(
            &never,
            start,
            start + stale_after + Duration::from_secs(60),
            &off
        ));
        // Peer staleness arithmetic.
        let mut beat = Heartbeat::default();
        assert!(!beat.is_stale(start, config.peer_stale_after()));
        beat.beat(start);
        assert!(!beat.is_stale(start + config.peer_stale_after(), config.peer_stale_after()));
        assert!(beat.is_stale(
            start + config.peer_stale_after() + Duration::from_secs(1),
            config.peer_stale_after()
        ));
    }
}
