//! Behavioral anti-Frida detection (renamed-server / renamed-agent
//! coverage).
//!
//! The name-based checks in [`crate::frida`] and [`crate::modules`]
//! (known server paths, agent library names, default port 27042)
//! are evaded by renaming the Frida server/agent or moving it to a
//! custom port. This module adds evidence that does not depend on
//! the attacker's chosen names. Like the rest of the crate it is
//! pure: the native collector gathers the observations on-device
//! (directory entries, thread names, fd targets, socket tables, a
//! D-Bus handshake probe, a process scan) and this layer classifies
//! them, so every vector is unit-testable with synthetic input.
//!
//! Vectors, strongest first:
//!
//! * **Frida protocol on any port**
//!   (`hook.frida_protocol_listening`, Critical/Definitive): the
//!   collector connects to loopback listeners — found in the TCP
//!   tables when readable, otherwise by a throttled connect sweep —
//!   and sends the D-Bus `AUTH` greeting Frida's server speaks. A
//!   `REJECTED` answer ([`is_dbus_auth_rejection`]) is a D-Bus
//!   daemon on a TCP loopback port; retail Android ships none, so
//!   this catches a renamed server on any port. A merely open port
//!   is never a signal: local proxies, VPN apps and dev servers
//!   listen on loopback legitimately.
//! * **Instrumentation threads in-process**
//!   (`hook.instrumentation_thread_present`, Critical/Definitive):
//!   `gum-js-loop`, `pool-frida`, `linjector`, `frida-*` thread
//!   names from `/proc/self/task/*/comm`. A renamed agent still
//!   runs Frida's GLib main loop under these names unless the
//!   agent binary itself was patched. The generic GLib pair
//!   `gmain` + `gdbus` together is High/Strong
//!   (`hook.glib_thread_pair_present`); either alone is no signal
//!   (apps bundling GLib/GStreamer legitimately have `gmain`).
//! * **Executable mapping from the shell temp directory**
//!   (`hook.temp_library_mapped`, Critical/Definitive): any
//!   executable mapping under `/data/local/tmp/` or `/data/local/`,
//!   whatever its file name. No legitimate app loads code from the
//!   shell-writable temp directory; this is where a renamed agent
//!   `.so` is staged and injected from.
//! * **Active artifact in the shell temp directory**
//!   (`hook.temp_executable_present`, High/Strong): an entry in
//!   `/data/local/tmp` that is executable, ELF-magic, a `.so`, or
//!   Frida-named — a renamed `frida-server` included. Plain data
//!   files (notes, jars, staged APKs) are not a signal. Pedro's
//!   Maximum rule: anything active where Frida runs denies the
//!   app, so this is deliberately strict; the documented false
//!   positives are developer tooling staged over adb (scrcpy's
//!   server is a jar and does not fire; a pushed test binary, a
//!   gdbserver or a renamed Frida all do, by design).
//! * **Instrumentation process**
//!   (`hook.instrumentation_process_present`, Critical/Definitive):
//!   a visible process whose executable lives under
//!   `/data/local/tmp/` or whose argv[0] basename is a known
//!   instrumentation binary. Modern Android usually hides other
//!   processes from apps, so an empty scan is no evidence, never
//!   clean proof.
//! * **Instrumentation unix socket / open fd**
//!   (`hook.instrumentation_unix_socket`, Critical/Definitive;
//!   `hook.temp_fd_open`, High/Strong): Frida/linjector names in
//!   `/proc/net/unix`, or an own-process fd pointing into
//!   `/data/local/tmp` or at a deleted `.so` outside system/app
//!   locations.
//! * **Deleted / memfd executable mapping**
//!   (`hook.deleted_executable_mapping`,
//!   `hook.memfd_executable_mapping`, High/Strong): code executing
//!   from a file that was unlinked after mapping, or from an
//!   unsigned `memfd:` — the linjector pattern. System, `/data/app`
//!   and known-provider mappings are exempt (app/WebView updates
//!   legitimately leave deleted mappings), as are ART's JIT caches
//!   and libraries signed in `guard.v1`.
//! * **Shell/root-owned listener** (`hook.shell_owned_listener`,
//!   High/Strong; `hook.root_owned_loopback_listener`,
//!   Medium/Moderate): a TCP `LISTEN` socket owned by the shell uid
//!   (2000 — adb-pushed servers: Frida, gdbserver, scrcpy) or by
//!   root on loopback/any-address at a high port (Frida run as
//!   root). Root listeners are only Medium because a few OEM
//!   diagnostics services listen as root; in Maximum (response
//!   `close`) Medium still denies, which is Pedro's strict rule,
//!   and the false-positive risk is documented here rather than
//!   silently softened.
//! * **Anonymous executable mappings**
//!   (`hook.anonymous_executable_mapping`, Low/Weak): many anon
//!   `r-x` regions are a trampoline smell, but JITs and JS engines
//!   create them legitimately, so this only records evidence and
//!   never denies on its own (below the Medium escalation floor).
//!
//! Honest limits: a Frida build patched to rename its threads and
//! protocol greeting, an agent injected purely from anonymous
//! memory with no temp staging, or a server reachable only over
//! USB/abstract sockets with no TCP listener evades parts of this.
//! `/data/local/tmp` is usually not listable by apps (execute-only),
//! so the temp-artifact vector then sees nothing — the protocol,
//! thread, maps and ptrace vectors are the channels that remain.

use crate::frida::FridaObservation;
use crate::modules::{EXTERNAL_PROVIDER_MARKERS, SYSTEM_LIBRARY_PATH_PREFIXES};
use crate::signal::{EvidenceStrength, RaspSignal, SignalCategory, SignalSeverity, SignalSource};

/// Shell uid on Android: adb-pushed servers (Frida, gdbserver,
/// scrcpy) run as this uid.
pub const SHELL_UID: u32 = 2000;

/// Temp directories Frida stages from. Code or executables here
/// are never legitimate app payload.
pub const TEMP_STAGING_PREFIXES: &[&str] = &["/data/local/tmp/", "/data/local/"];

/// Thread-name prefixes (lower-cased) that only Frida's agent
/// creates in a target process.
pub const INSTRUMENTATION_THREAD_PREFIXES: &[&str] =
    &["gum-js-loop", "gum-", "pool-frida", "frida", "linjector"];

/// Anonymous executable regions at or above this count record the
/// Low/Weak trampoline-smell signal. Deliberately high: ART, V8
/// and Hermes legitimately hold several.
pub const ANON_EXEC_RECORD_THRESHOLD: usize = 8;

/// One `/data/local/tmp` directory entry as probed by the
/// collector. `elf_magic` is whether the first four bytes are the
/// ELF magic; `executable` is any execute permission bit.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TempArtifact {
    /// Entry file name (not a path).
    pub name: String,
    /// Whether the entry is a directory.
    pub is_dir: bool,
    /// Whether any execute bit is set.
    pub executable: bool,
    /// Whether the file starts with the ELF magic.
    pub elf_magic: bool,
}

/// One visible process as probed by the collector. Either field
/// may be empty when the kernel hides it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ProcessObservation {
    /// `/proc/<pid>/exe` target, empty when unreadable.
    pub exe_path: String,
    /// NUL-separated `/proc/<pid>/cmdline`, already joined with
    /// spaces by the collector; empty when unreadable.
    pub cmdline: String,
}

/// Whether a temp-directory entry is an *active* artifact: a
/// Frida-named entry of any type, or a regular file that is
/// executable, ELF, or a shared library. Plain data files and
/// plain directories are not active.
#[must_use]
// `name` is lower-cased above, so the extension check is
// already case-insensitive.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
pub fn is_active_temp_artifact(artifact: &TempArtifact) -> bool {
    let name = artifact.name.to_ascii_lowercase();
    if name.contains("frida") || name.contains("linjector") || name.contains("gum-js") {
        return true;
    }
    if artifact.is_dir {
        return false;
    }
    artifact.executable || artifact.elf_magic || name.ends_with(".so")
}

/// Whether a D-Bus `AUTH` probe answer is the rejection a Frida
/// server (or any D-Bus daemon) returns to an unauthenticated
/// greeting. The collector sends `\0AUTH\r\n`; Frida answers
/// `REJECTED EXTERNAL\r\n` (mechanism list varies by build).
#[must_use]
pub fn is_dbus_auth_rejection(response: &[u8]) -> bool {
    let response = response.strip_prefix(b"\0").unwrap_or(response);
    response.starts_with(b"REJECTED")
}

/// One TCP `LISTEN` socket parsed from `/proc/net/tcp{,6}` text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListeningSocket {
    /// Local port.
    pub port: u16,
    /// Owning uid, when the table carries it.
    pub uid: Option<u32>,
    /// Bound to loopback or the unspecified address (reachable via
    /// 127.0.0.1 / ::1, so the protocol probe can reach it).
    pub loopback_or_any: bool,
}

/// Parse every `LISTEN` (`0A`) socket from `/proc/net/tcp` and
/// `/proc/net/tcp6` text. Malformed lines are skipped; an empty
/// result means "no evidence" (the tables are often unreadable by
/// apps on modern Android), never "no listeners".
#[must_use]
pub fn parse_listening_sockets(tcp_text: &str, tcp6_text: &str) -> Vec<ListeningSocket> {
    let mut sockets = Vec::new();
    for (text, ipv6) in [(tcp_text, false), (tcp6_text, true)] {
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.get(3) != Some(&"0A") {
                continue;
            }
            let Some(local) = fields.get(1) else { continue };
            let Some((addr_hex, port_hex)) = local.rsplit_once(':') else {
                continue;
            };
            let Ok(port) = u16::from_str_radix(port_hex, 16) else {
                continue;
            };
            let uid = fields.get(7).and_then(|value| value.parse::<u32>().ok());
            sockets.push(ListeningSocket {
                port,
                uid,
                loopback_or_any: is_loopback_or_any(addr_hex, ipv6),
            });
        }
    }
    sockets
}

fn is_loopback_or_any(addr_hex: &str, ipv6: bool) -> bool {
    let addr = addr_hex.to_ascii_uppercase();
    if ipv6 {
        // :: (any) and ::1 (loopback), in /proc's word-swapped hex.
        addr.chars().all(|c| c == '0') || addr == "00000000000000000000000001000000"
    } else {
        // 0.0.0.0 (any) and 127.0.0.1 (little-endian hex).
        addr == "00000000" || addr == "0100007F"
    }
}

/// Split one `/proc/self/maps` line into permissions and pathname.
pub(crate) fn mapping_perms_and_path(line: &str) -> Option<(&str, &str)> {
    let mut fields = line.splitn(6, char::is_whitespace);
    let _address = fields.next()?;
    let perms = fields.next()?;
    let _offset = fields.next()?;
    let _device = fields.next()?;
    let _inode = fields.next()?;
    let path = fields.next()?.trim_start();
    if path.is_empty() {
        return None;
    }
    Some((perms, path))
}

fn is_jit_cache(lower_path: &str) -> bool {
    lower_path.contains("dalvik-jit-code-cache")
        || lower_path.contains("dalvik-jit-zygote-cache")
        || lower_path.contains("memfd:jit-cache")
}

pub(crate) fn is_system_or_app_path(path: &str) -> bool {
    SYSTEM_LIBRARY_PATH_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
        || path.starts_with("/data/app/")
        || EXTERNAL_PROVIDER_MARKERS
            .iter()
            .any(|marker| path.contains(marker))
}

fn signal(
    code: &str,
    severity: SignalSeverity,
    strength: EvidenceStrength,
    source: SignalSource,
    summary: &str,
) -> RaspSignal {
    RaspSignal::new(
        code,
        SignalCategory::HookInjection,
        severity,
        strength,
        source,
        summary,
    )
}

/// Evaluate the behavioral vectors for one observation.
/// `signed_libraries` are the `guard.v1` library basenames, used
/// to exempt the app's own sealed `memfd:` libraries; pass an
/// empty slice when unknown (the memfd vector then also sees the
/// app's own sealed libraries — callers with a manifest must pass
/// it, as the module evaluator does).
#[must_use]
pub fn evaluate_behavioral(
    observation: &FridaObservation,
    signed_libraries: &[String],
) -> Vec<RaspSignal> {
    let mut signals = Vec::new();
    evaluate_temp_artifacts(observation, &mut signals);
    evaluate_protocol_and_listeners(observation, &mut signals);
    evaluate_threads(observation, &mut signals);
    evaluate_maps(observation, signed_libraries, &mut signals);
    evaluate_fds_and_unix(observation, &mut signals);
    evaluate_processes(observation, &mut signals);
    signals
}

fn evaluate_temp_artifacts(observation: &FridaObservation, signals: &mut Vec<RaspSignal>) {
    for artifact in &observation.temp_artifacts {
        if is_active_temp_artifact(artifact) {
            signals.push(
                signal(
                    "hook.temp_executable_present",
                    SignalSeverity::High,
                    EvidenceStrength::Strong,
                    SignalSource::LinuxProcfs,
                    "an executable/ELF/library artifact is staged in the shell temp directory",
                )
                .with_detail("name", artifact.name.clone()),
            );
            // One signal is the evidence; naming every staged
            // file adds no strength.
            break;
        }
    }
}

fn evaluate_protocol_and_listeners(observation: &FridaObservation, signals: &mut Vec<RaspSignal>) {
    if let Some(port) = observation.dbus_listener_ports.first() {
        signals.push(
            signal(
                "hook.frida_protocol_listening",
                SignalSeverity::Critical,
                EvidenceStrength::Definitive,
                SignalSource::NativeRuntime,
                "a loopback listener answers the Frida/D-Bus AUTH greeting",
            )
            .with_detail("port", port.to_string()),
        );
    }

    let listeners = parse_listening_sockets(&observation.tcp_text, &observation.tcp6_text);
    if listeners.iter().any(|socket| socket.uid == Some(SHELL_UID)) {
        signals.push(signal(
            "hook.shell_owned_listener",
            SignalSeverity::High,
            EvidenceStrength::Strong,
            SignalSource::LinuxProcfs,
            "a TCP listener is owned by the shell uid (adb-pushed server)",
        ));
    }
    // Root-owned loopback listener at a high port, excluding the
    // known Frida ports (already their own signal) and ports the
    // protocol probe already confirmed.
    if listeners.iter().any(|socket| {
        socket.uid == Some(0)
            && socket.loopback_or_any
            && socket.port >= 1024
            && socket.port != crate::frida::FRIDA_DEFAULT_PORT
            && socket.port != crate::frida::FRIDA_CLUSTER_PORT
            && !observation.dbus_listener_ports.contains(&socket.port)
    }) {
        signals.push(signal(
            "hook.root_owned_loopback_listener",
            SignalSeverity::Medium,
            EvidenceStrength::Moderate,
            SignalSource::LinuxProcfs,
            "a high TCP loopback listener is owned by root",
        ));
    }
}

fn evaluate_threads(observation: &FridaObservation, signals: &mut Vec<RaspSignal>) {
    let mut glib_main = false;
    let mut glib_dbus = false;
    for name in &observation.thread_names {
        let lower = name.trim().to_ascii_lowercase();
        if INSTRUMENTATION_THREAD_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
        {
            signals.push(
                signal(
                    "hook.instrumentation_thread_present",
                    SignalSeverity::Critical,
                    EvidenceStrength::Definitive,
                    SignalSource::LinuxProcfs,
                    "a Frida agent thread (gum-js-loop/pool-frida/linjector) runs in-process",
                )
                .with_detail("thread", name.clone()),
            );
            return;
        }
        glib_main |= lower == "gmain";
        glib_dbus |= lower == "gdbus";
    }
    if glib_main && glib_dbus {
        signals.push(signal(
            "hook.glib_thread_pair_present",
            SignalSeverity::High,
            EvidenceStrength::Strong,
            SignalSource::LinuxProcfs,
            "the GLib gmain+gdbus thread pair runs in-process (Frida agent main loop)",
        ));
    }
}

fn evaluate_maps(
    observation: &FridaObservation,
    signed_libraries: &[String],
    signals: &mut Vec<RaspSignal>,
) {
    let mut temp_mapped = false;
    let mut deleted_exec = false;
    let mut memfd_exec = false;
    let mut anon_exec = 0_usize;
    for line in observation.maps_text.lines() {
        let Some((perms, path)) = mapping_perms_and_path(line) else {
            continue;
        };
        if !perms.contains('x') {
            continue;
        }
        let lower = path.to_ascii_lowercase();
        if is_jit_cache(&lower) {
            continue;
        }
        let deleted = lower.ends_with(" (deleted)");
        let clean = path.strip_suffix(" (deleted)").unwrap_or(path);
        let clean_lower = clean.to_ascii_lowercase();
        if TEMP_STAGING_PREFIXES
            .iter()
            .any(|prefix| clean_lower.starts_with(prefix))
        {
            temp_mapped = true;
            continue;
        }
        if clean_lower.starts_with("/memfd:") || clean_lower.starts_with("memfd:") {
            let basename = clean.rsplit('/').next().unwrap_or(clean);
            let basename = basename.strip_prefix("memfd:").unwrap_or(basename);
            if !signed_libraries.iter().any(|signed| signed == basename) {
                memfd_exec = true;
            }
            continue;
        }
        if deleted && clean.starts_with('/') && !is_system_or_app_path(clean) {
            deleted_exec = true;
            continue;
        }
        if clean.starts_with('[') || !clean.starts_with('/') {
            // Anonymous (or named-anon) executable region. ART
            // JIT caches were exempted above; the rest is only
            // recorded at volume.
            if !lower.contains("dalvik") && !lower.contains("jit") {
                anon_exec += 1;
            }
        }
    }
    if temp_mapped {
        signals.push(signal(
            "hook.temp_library_mapped",
            SignalSeverity::Critical,
            EvidenceStrength::Definitive,
            SignalSource::LinuxProcfs,
            "executable code is mapped from the shell temp directory",
        ));
    }
    if deleted_exec {
        signals.push(signal(
            "hook.deleted_executable_mapping",
            SignalSeverity::High,
            EvidenceStrength::Strong,
            SignalSource::LinuxProcfs,
            "executable code is mapped from a deleted file outside system/app locations",
        ));
    }
    if memfd_exec {
        signals.push(signal(
            "hook.memfd_executable_mapping",
            SignalSeverity::High,
            EvidenceStrength::Strong,
            SignalSource::LinuxProcfs,
            "executable code is mapped from an unsigned memfd",
        ));
    }
    if anon_exec >= ANON_EXEC_RECORD_THRESHOLD {
        signals.push(
            signal(
                "hook.anonymous_executable_mapping",
                SignalSeverity::Low,
                EvidenceStrength::Weak,
                SignalSource::LinuxProcfs,
                "many anonymous executable mappings (trampoline smell, also seen with JITs)",
            )
            .with_detail("count", anon_exec.to_string()),
        );
    }
}

fn evaluate_fds_and_unix(observation: &FridaObservation, signals: &mut Vec<RaspSignal>) {
    for target in &observation.fd_targets {
        let lower = target.to_ascii_lowercase();
        let deleted_so = lower.ends_with(".so (deleted)")
            && !is_system_or_app_path(target.strip_suffix(" (deleted)").unwrap_or(target));
        if TEMP_STAGING_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
            || lower.contains("frida")
            || lower.contains("linjector")
            || deleted_so
        {
            signals.push(
                signal(
                    "hook.temp_fd_open",
                    SignalSeverity::High,
                    EvidenceStrength::Strong,
                    SignalSource::LinuxProcfs,
                    "an open fd points at the shell temp directory or a deleted library",
                )
                .with_detail("target", target.clone()),
            );
            break;
        }
    }
    for line in observation.unix_sockets_text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("frida") || lower.contains("linjector") || lower.contains("gum-js") {
            signals.push(signal(
                "hook.instrumentation_unix_socket",
                SignalSeverity::Critical,
                EvidenceStrength::Definitive,
                SignalSource::LinuxProcfs,
                "an instrumentation unix socket (frida/linjector) exists",
            ));
            break;
        }
    }
}

fn evaluate_processes(observation: &FridaObservation, signals: &mut Vec<RaspSignal>) {
    for process in &observation.processes {
        let exe_lower = process.exe_path.to_ascii_lowercase();
        let argv0 = process.cmdline.split_whitespace().next().unwrap_or("");
        let argv0_base = argv0
            .rsplit('/')
            .next()
            .unwrap_or(argv0)
            .to_ascii_lowercase();
        let known_tool = argv0_base.starts_with("frida-server")
            || argv0_base.starts_with("frida-agent")
            || argv0_base == "linjector"
            || argv0_base.starts_with("re.frida");
        if known_tool
            || TEMP_STAGING_PREFIXES
                .iter()
                .any(|prefix| exe_lower.starts_with(prefix))
        {
            signals.push(
                signal(
                    "hook.instrumentation_process_present",
                    SignalSeverity::Critical,
                    EvidenceStrength::Definitive,
                    SignalSource::LinuxProcfs,
                    "an instrumentation process runs from the shell temp directory",
                )
                .with_detail("exe", process.exe_path.clone()),
            );
            return;
        }
    }
}

/// Anonymous executable regions added after the baseline at or
/// above this count record the Low/Weak growth signal. Record
/// only (below the Medium escalation floor): JITs grow their
/// code caches legitimately over a session, so growth alone
/// never denies — it is evidence next to a real signal.
pub const ANON_EXEC_GROWTH_RECORD_THRESHOLD: usize = 16;

/// Temporal behavior tracker: the snapshot evaluators see one
/// observation; this sees the *change* between the startup
/// baseline and later observations (watchdog ticks and
/// protected uses). An attacker who waits for the startup check
/// to pass and injects afterwards is invisible to a snapshot
/// that only re-asks "is a known marker present" — the delta is
/// the evidence:
///
/// * **Late tracer** (`behavior.late_tracer_attached`,
///   Critical/Definitive): `TracerPid` was 0 at baseline and is
///   non-zero later — a debugger/scanner attached mid-run.
/// * **Late executable mapping**
///   (`behavior.late_executable_mapping`, High/Strong): an
///   executable file mapping from an unknown location (not
///   system, not `/data/app`, not a known provider, not signed
///   in `guard.v1`, and not one of the locations the snapshot
///   vectors already own: temp, shared storage, memfd, deleted)
///   that was not mapped at baseline. Legitimate late loads —
///   the app's own libraries, WebView/Play providers, system
///   libraries — are exempt by location, so an on-demand
///   `System.loadLibrary` on a clean phone does not fire. Each
///   path fires once; it then joins the baseline.
/// * **Anonymous-exec growth** (`behavior.anon_exec_growth`,
///   Low/Weak): many new anonymous executable regions since the
///   baseline (trampoline staging smell; also JIT growth, hence
///   record-only).
///
/// The first observation only establishes the baseline and
/// returns no signals — whatever was already present at startup
/// is the snapshot evaluators' job, with their severities.
#[derive(Debug, Default)]
pub struct BehaviorTracker {
    baseline_tracer: Option<u32>,
    baseline_exec_paths: std::collections::BTreeSet<String>,
    baseline_anon_exec: usize,
    baselined: bool,
}

impl BehaviorTracker {
    /// A tracker with no baseline yet (the first observation
    /// establishes it). Const, so the native collector can keep
    /// it in a `static Mutex`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            baseline_tracer: None,
            baseline_exec_paths: std::collections::BTreeSet::new(),
            baseline_anon_exec: 0,
            baselined: false,
        }
    }

    /// Feed one observation; returns the temporal signals for
    /// the change since the baseline (empty for the baseline
    /// observation itself). `signed_libraries` exempts the app's
    /// own sealed libraries, as in [`evaluate_behavioral`].
    pub fn observe(
        &mut self,
        observation: &FridaObservation,
        signed_libraries: &[String],
    ) -> Vec<RaspSignal> {
        let tracer = crate::frida::parse_tracer_pid(&observation.status_text);
        let (exec_paths, anon_exec) = exec_snapshot(&observation.maps_text);
        if !self.baselined {
            self.baselined = true;
            self.baseline_tracer = tracer;
            self.baseline_exec_paths = exec_paths;
            self.baseline_anon_exec = anon_exec;
            return Vec::new();
        }
        let mut signals = Vec::new();
        if self.baseline_tracer == Some(0) && tracer.is_some_and(|pid| pid != 0) {
            signals.push(signal(
                "behavior.late_tracer_attached",
                SignalSeverity::Critical,
                EvidenceStrength::Definitive,
                SignalSource::LinuxProcfs,
                "a tracer attached after the startup baseline (mid-run debugging/scanning)",
            ));
        }
        if tracer.is_some() {
            self.baseline_tracer = tracer;
        }
        for path in &exec_paths {
            if self.baseline_exec_paths.contains(path)
                || !is_unknown_exec_location(path, signed_libraries)
            {
                continue;
            }
            signals.push(
                signal(
                    "behavior.late_executable_mapping",
                    SignalSeverity::High,
                    EvidenceStrength::Strong,
                    SignalSource::LinuxProcfs,
                    "executable code from an unknown location was mapped after the startup baseline",
                )
                .with_detail("path", path.clone()),
            );
            // One new unknown mapping is the evidence.
            break;
        }
        self.baseline_exec_paths.extend(exec_paths);
        if anon_exec >= self.baseline_anon_exec + ANON_EXEC_GROWTH_RECORD_THRESHOLD {
            signals.push(
                signal(
                    "behavior.anon_exec_growth",
                    SignalSeverity::Low,
                    EvidenceStrength::Weak,
                    SignalSource::LinuxProcfs,
                    "many anonymous executable mappings appeared after the startup baseline",
                )
                .with_detail("count", anon_exec.to_string()),
            );
            self.baseline_anon_exec = anon_exec;
        }
        signals
    }
}

/// Locations the snapshot vectors already own (temp staging,
/// shared storage, memfd, deleted) plus the legitimate ones
/// (system, `/data/app`, known providers, signed libraries):
/// a late mapping from any of these is not *this* signal.
fn is_unknown_exec_location(path: &str, signed_libraries: &[String]) -> bool {
    let lower = path.to_ascii_lowercase();
    if is_system_or_app_path(path)
        || TEMP_STAGING_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
        || crate::memory_scan::SHARED_STORAGE_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
        || lower.starts_with("/memfd:")
        || lower.starts_with("memfd:")
        || lower.ends_with(" (deleted)")
    {
        return false;
    }
    let basename = path.rsplit('/').next().unwrap_or(path);
    !signed_libraries.iter().any(|signed| signed == basename)
}

/// Executable file-backed mapping paths (clean, `(deleted)`
/// stripped) and the anonymous-executable region count of one
/// maps snapshot, with the same JIT-cache exemption as the
/// snapshot evaluator.
fn exec_snapshot(maps_text: &str) -> (std::collections::BTreeSet<String>, usize) {
    let mut paths = std::collections::BTreeSet::new();
    let mut anon_exec = 0_usize;
    for line in maps_text.lines() {
        let Some((perms, path)) = mapping_perms_and_path(line) else {
            continue;
        };
        if !perms.contains('x') {
            continue;
        }
        let lower = path.to_ascii_lowercase();
        if is_jit_cache(&lower) {
            continue;
        }
        let clean = path.strip_suffix(" (deleted)").unwrap_or(path);
        if clean.starts_with('/') {
            paths.insert(clean.to_owned());
        } else if !lower.contains("dalvik") && !lower.contains("jit") {
            anon_exec += 1;
        }
    }
    (paths, anon_exec)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use std::fmt::Write as _;

    fn codes(observation: &FridaObservation) -> Vec<String> {
        evaluate_behavioral(observation, &[])
            .iter()
            .map(|signal| signal.code.clone())
            .collect()
    }

    #[test]
    fn renamed_temp_executable_fires_plain_files_do_not() {
        // Renamed Frida server: innocuous name, executable + ELF.
        assert!(is_active_temp_artifact(&TempArtifact {
            name: "update-service".to_owned(),
            is_dir: false,
            executable: true,
            elf_magic: true,
        }));
        // Staged agent library without the exec bit still fires.
        assert!(is_active_temp_artifact(&TempArtifact {
            name: "libhelper.so".to_owned(),
            is_dir: false,
            executable: false,
            elf_magic: true,
        }));
        // Frida-named directory fires; plain data does not.
        assert!(is_active_temp_artifact(&TempArtifact {
            name: "re.frida.server".to_owned(),
            is_dir: true,
            executable: false,
            elf_magic: false,
        }));
        for plain in [
            TempArtifact {
                name: "notes.txt".to_owned(),
                is_dir: false,
                executable: false,
                elf_magic: false,
            },
            TempArtifact {
                name: "scrcpy-server.jar".to_owned(),
                is_dir: false,
                executable: false,
                elf_magic: false,
            },
            TempArtifact {
                name: "screenshots".to_owned(),
                is_dir: true,
                executable: true,
                elf_magic: false,
            },
        ] {
            assert!(!is_active_temp_artifact(&plain), "{plain:?}");
        }
    }

    #[test]
    fn dbus_auth_rejection_classifier() {
        assert!(is_dbus_auth_rejection(b"REJECTED EXTERNAL\r\n"));
        assert!(is_dbus_auth_rejection(b"REJECTED\r\n"));
        assert!(!is_dbus_auth_rejection(b"HTTP/1.1 400 Bad Request\r\n"));
        assert!(!is_dbus_auth_rejection(b""));
        assert!(!is_dbus_auth_rejection(b"OK 1234\r\n"));
    }

    #[test]
    fn listening_sockets_parse_port_uid_and_loopback() {
        // 127.0.0.1:31337 LISTEN uid 2000; 0.0.0.0:8080 LISTEN
        // uid 10123 (an app server); a non-LISTEN row is ignored.
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: 0100007F:7A69 00000000:0000 0A 00000000:00000000 00:00000000 00000000  2000        0 1 1 0 10 0\n\
             1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10123        0 2 1 0 10 0\n\
             2: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000 10123        0 3 1 0 10 0\n";
        let sockets = parse_listening_sockets(tcp, "");
        assert_eq!(sockets.len(), 2);
        assert_eq!(sockets[0].port, 31337);
        assert_eq!(sockets[0].uid, Some(2000));
        assert!(sockets[0].loopback_or_any);
        assert_eq!(sockets[1].uid, Some(10123));

        let observation = FridaObservation {
            tcp_text: tcp.to_owned(),
            ..FridaObservation::default()
        };
        let found = codes(&observation);
        assert!(
            found.contains(&"hook.shell_owned_listener".to_owned()),
            "{found:?}"
        );
        // The app-owned listener alone is not a signal.
        let clean = FridaObservation {
            tcp_text: " 1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10123 0 2 1 0 10 0\n".to_owned(),
            ..FridaObservation::default()
        };
        assert_eq!(codes(&clean), Vec::<String>::new());
    }

    #[test]
    fn root_loopback_listener_is_medium_app_listener_is_clean() {
        let observation = FridaObservation {
            tcp_text: " 0: 0100007F:7A69 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 1 1 0 10 0\n".to_owned(),
            ..FridaObservation::default()
        };
        let signals = evaluate_behavioral(&observation, &[]);
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].code, "hook.root_owned_loopback_listener");
        assert_eq!(signals[0].severity, SignalSeverity::Medium);
    }

    #[test]
    fn protocol_port_fires_regardless_of_port_number() {
        let observation = FridaObservation {
            dbus_listener_ports: vec![31337],
            ..FridaObservation::default()
        };
        let signals = evaluate_behavioral(&observation, &[]);
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].code, "hook.frida_protocol_listening");
        assert_eq!(signals[0].severity, SignalSeverity::Critical);
        assert_eq!(
            signals[0].details.get("port").map(String::as_str),
            Some("31337")
        );
    }

    #[test]
    fn frida_threads_fire_glib_alone_does_not() {
        for threads in [
            vec!["main".to_owned(), "gum-js-loop".to_owned()],
            vec!["pool-frida".to_owned()],
            vec!["linjector".to_owned()],
        ] {
            let observation = FridaObservation {
                thread_names: threads,
                ..FridaObservation::default()
            };
            assert!(codes(&observation).contains(&"hook.instrumentation_thread_present".to_owned()));
        }
        let pair = FridaObservation {
            thread_names: vec!["gmain".to_owned(), "gdbus".to_owned()],
            ..FridaObservation::default()
        };
        assert!(codes(&pair).contains(&"hook.glib_thread_pair_present".to_owned()));
        let alone = FridaObservation {
            thread_names: vec![
                "main".to_owned(),
                "gmain".to_owned(),
                "RenderThread".to_owned(),
            ],
            ..FridaObservation::default()
        };
        assert_eq!(codes(&alone), Vec::<String>::new());
    }

    #[test]
    fn renamed_agent_mapped_from_temp_fires() {
        let observation = FridaObservation {
            maps_text: "7f100000-7f200000 r-xp 00000000 00:00 0 /data/local/tmp/libhelper.so\n"
                .to_owned(),
            ..FridaObservation::default()
        };
        assert!(codes(&observation).contains(&"hook.temp_library_mapped".to_owned()));
    }

    #[test]
    fn deleted_and_memfd_exec_fire_with_exemptions() {
        let deleted = FridaObservation {
            maps_text: "7f100000-7f200000 r-xp 00000000 00:00 0 /data/data/com.example.app/cache/libx.so (deleted)\n"
                .to_owned(),
            ..FridaObservation::default()
        };
        assert!(codes(&deleted).contains(&"hook.deleted_executable_mapping".to_owned()));
        // App-update deleted mapping under /data/app is legitimate.
        let updated = FridaObservation {
            maps_text: "7f100000-7f200000 r-xp 00000000 00:00 0 /data/app/com.example.app/lib/arm64/libx.so (deleted)\n"
                .to_owned(),
            ..FridaObservation::default()
        };
        assert!(codes(&updated).is_empty(), "{:?}", codes(&updated));

        let memfd = FridaObservation {
            maps_text: "7f100000-7f200000 r-xp 00000000 00:00 0 /memfd:agent (deleted)\n"
                .to_owned(),
            ..FridaObservation::default()
        };
        assert!(codes(&memfd).contains(&"hook.memfd_executable_mapping".to_owned()));
        // The app's own sealed library, signed in guard.v1, is exempt.
        let sealed = FridaObservation {
            maps_text: "7f100000-7f200000 r-xp 00000000 00:00 0 /memfd:libsealed.so (deleted)\n"
                .to_owned(),
            ..FridaObservation::default()
        };
        assert_eq!(
            evaluate_behavioral(&sealed, &["libsealed.so".to_owned()]),
            Vec::<RaspSignal>::new()
        );
        // ART JIT cache never fires.
        let jit = FridaObservation {
            maps_text: "7f100000-7f200000 rwxp 00000000 00:00 0 [anon:dalvik-jit-code-cache]\n"
                .to_owned(),
            ..FridaObservation::default()
        };
        assert_eq!(codes(&jit), Vec::<String>::new());
    }

    #[test]
    fn anon_exec_is_record_only_at_volume() {
        let mut maps = String::new();
        for index in 0..ANON_EXEC_RECORD_THRESHOLD {
            let _ = writeln!(
                maps,
                "7f{index:06x}000-7f{index:06x}fff r-xp 00000000 00:00 0 [anon]"
            );
        }
        let observation = FridaObservation {
            maps_text: maps,
            ..FridaObservation::default()
        };
        let signals = evaluate_behavioral(&observation, &[]);
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].severity, SignalSeverity::Low);
    }

    #[test]
    fn fd_unix_and_process_vectors() {
        let fd = FridaObservation {
            fd_targets: vec!["/data/local/tmp/libhelper.so".to_owned()],
            ..FridaObservation::default()
        };
        assert!(codes(&fd).contains(&"hook.temp_fd_open".to_owned()));
        let clean_fd = FridaObservation {
            fd_targets: vec![
                "socket:[12345]".to_owned(),
                "/data/data/com.example.app/files/db.sqlite".to_owned(),
            ],
            ..FridaObservation::default()
        };
        assert_eq!(codes(&clean_fd), Vec::<String>::new());

        let unix = FridaObservation {
            unix_sockets_text: "ffff: 00000002 00000000 00010000 0001 01 123 @/frida-1234\n"
                .to_owned(),
            ..FridaObservation::default()
        };
        assert!(codes(&unix).contains(&"hook.instrumentation_unix_socket".to_owned()));

        // Renamed server: exe under temp, innocuous argv[0].
        let process = FridaObservation {
            processes: vec![ProcessObservation {
                exe_path: "/data/local/tmp/update-service".to_owned(),
                cmdline: "update-service -l 0.0.0.0:31337".to_owned(),
            }],
            ..FridaObservation::default()
        };
        assert!(codes(&process).contains(&"hook.instrumentation_process_present".to_owned()));
        // A normal app process (package name containing a tool
        // substring) does not fire.
        let app = FridaObservation {
            processes: vec![ProcessObservation {
                exe_path: "/system/bin/app_process64".to_owned(),
                cmdline: "com.example.fridahelper".to_owned(),
            }],
            ..FridaObservation::default()
        };
        assert_eq!(codes(&app), Vec::<String>::new());
    }

    #[test]
    fn clean_observation_is_empty() {
        let observation = FridaObservation {
            maps_text: "7f000000-7f001000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n\
                        7f100000-7f200000 rwxp 00000000 00:00 0 [anon:dalvik-jit-code-cache]\n"
                .to_owned(),
            thread_names: vec!["main".to_owned(), "RenderThread".to_owned()],
            temp_artifacts: vec![TempArtifact {
                name: "notes.txt".to_owned(),
                is_dir: false,
                executable: false,
                elf_magic: false,
            }],
            ..FridaObservation::default()
        };
        assert!(codes(&observation).is_empty(), "{:?}", codes(&observation));
    }

    fn tracker_observation(status: &str, maps: &str) -> FridaObservation {
        FridaObservation {
            status_text: status.to_owned(),
            maps_text: maps.to_owned(),
            ..FridaObservation::default()
        }
    }

    const BASELINE_MAPS: &str = "7f000000-7f001000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n\
         7f100000-7f200000 r-xp 00000000 00:00 0 /data/app/com.example.app/lib/arm64/libapp.so\n";

    #[test]
    fn tracker_baseline_is_silent_and_legitimate_late_loads_do_not_fire() {
        let mut tracker = BehaviorTracker::default();
        // Baseline: even a tracer already present is the snapshot
        // evaluators' job, not a temporal signal.
        assert_eq!(
            tracker.observe(&tracker_observation("TracerPid:\t99\n", BASELINE_MAPS), &[]),
            Vec::new()
        );
        // Late loads from the app's own dir, the system and a
        // known provider are legitimate on-demand loads.
        let later = format!(
            "{BASELINE_MAPS}\
             7f200000-7f201000 r-xp 00000000 00:00 0 /data/app/com.example.app/lib/arm64/liblate.so\n\
             7f300000-7f301000 r-xp 00000000 00:00 0 /system/lib64/liblate.so\n\
             7f400000-7f401000 r-xp 00000000 00:00 0 /data/app/com.google.android.webview/lib/arm64/libmonochrome.so\n"
        );
        assert_eq!(
            tracker.observe(&tracker_observation("TracerPid:\t99\n", &later), &[]),
            Vec::new()
        );
    }

    #[test]
    fn tracker_late_tracer_and_unknown_mapping_fire_once() {
        let mut tracker = BehaviorTracker::default();
        assert_eq!(
            tracker.observe(&tracker_observation("TracerPid:\t0\n", BASELINE_MAPS), &[]),
            Vec::new()
        );
        let injected = format!(
            "{BASELINE_MAPS}\
             7f500000-7f501000 r-xp 00000000 00:00 0 /data/data/com.example.app/files/payload.so\n"
        );
        let signals = tracker.observe(&tracker_observation("TracerPid:\t4242\n", &injected), &[]);
        let found: Vec<&str> = signals.iter().map(|signal| signal.code.as_str()).collect();
        assert_eq!(
            found,
            [
                "behavior.late_tracer_attached",
                "behavior.late_executable_mapping"
            ]
        );
        assert_eq!(signals[0].severity, SignalSeverity::Critical);
        assert_eq!(signals[1].severity, SignalSeverity::High);
        // Same state again: each delta fired once, then joined
        // the baseline.
        assert_eq!(
            tracker.observe(&tracker_observation("TracerPid:\t4242\n", &injected), &[]),
            Vec::new()
        );
    }

    #[test]
    fn tracker_snapshot_owned_locations_are_not_double_counted() {
        let mut tracker = BehaviorTracker::default();
        assert_eq!(
            tracker.observe(&tracker_observation("TracerPid:\t0\n", BASELINE_MAPS), &[]),
            Vec::new()
        );
        // Temp / shared-storage / memfd late mappings belong to
        // the snapshot vectors, not the temporal one.
        let later = format!(
            "{BASELINE_MAPS}\
             7f200000-7f201000 r-xp 00000000 00:00 0 /data/local/tmp/agent.so\n\
             7f300000-7f301000 r-xp 00000000 00:00 0 /storage/emulated/0/Download/mod.so\n\
             7f400000-7f401000 r-xp 00000000 00:00 0 /memfd:payload (deleted)\n"
        );
        assert_eq!(
            tracker.observe(&tracker_observation("TracerPid:\t0\n", &later), &[]),
            Vec::new()
        );
    }

    #[test]
    fn tracker_anon_exec_growth_is_record_only() {
        let mut tracker = BehaviorTracker::default();
        assert_eq!(
            tracker.observe(&tracker_observation("TracerPid:\t0\n", BASELINE_MAPS), &[]),
            Vec::new()
        );
        let mut maps = BASELINE_MAPS.to_owned();
        for index in 0..ANON_EXEC_GROWTH_RECORD_THRESHOLD {
            writeln!(
                maps,
                "7f{index:06x}000-7f{index:06x}1000 r-xp 00000000 00:00 0 [anon]"
            )
            .unwrap();
        }
        let signals = tracker.observe(&tracker_observation("TracerPid:\t0\n", &maps), &[]);
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].code, "behavior.anon_exec_growth");
        assert_eq!(signals[0].severity, SignalSeverity::Low);
    }
}
