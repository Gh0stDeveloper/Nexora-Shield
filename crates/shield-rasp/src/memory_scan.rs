//! Anti memory-scanning vectors (memory editors / dumpers).
//!
//! The behavioral module ([`crate::behavior`]) covers renamed
//! Frida; this module covers the other classic in-process
//! attacker: a memory scanner/editor (GameGuardian, GameCIH,
//! GameKiller, Cheat-Engine-style tools, mod menus) that reads
//! and writes process memory to find and patch values, or code
//! injected into this process to do the same. Like the rest of
//! the crate it is pure: the native collector gathers fds, maps,
//! visible processes and the initial environment, and this layer
//! classifies them, so every vector is unit-testable with
//! synthetic input. Signals merge into R2 in
//! [`crate::modules`], so they inherit the module's configured
//! response, the watchdog tick and the capture gate with no
//! second decision path.
//!
//! Vectors, strongest first:
//!
//! * **Foreign `/proc/<pid>/mem` fd** (`memory.foreign_mem_fd_open`,
//!   Critical/Definitive): an fd in *this* process pointing at
//!   another pid's `mem` (or `/dev/mem` / `/dev/kmem`,
//!   `memory.device_mem_fd_open`). Nothing legitimate in an app
//!   opens another process's memory image; the runtime's own
//!   region hasher opens `/proc/self/mem`, which is deliberately
//!   not a signal. A numeric-pid `pagemap`/`smaps`/`maps` fd is
//!   High/Strong (`memory.foreign_proc_fd_open`): layout
//!   reconnaissance for a scan.
//! * **Known scanner process / library**
//!   (`memory.scanner_process_present`,
//!   `memory.scanner_library_mapped`, Critical/Definitive):
//!   visible-process exe/cmdline or a mapped path matching a
//!   known memory-editor marker. Renamed tools evade the name
//!   list — the fd, environment and shared-storage vectors are
//!   the name-independent channels, and the list must be
//!   maintained as tools rename (coverage is not complete).
//! * **Executable mapping from shared storage**
//!   (`memory.shared_storage_executable_mapping`, High/Strong):
//!   code executing from `/storage/emulated/`, `/sdcard/` and
//!   friends. Android's W^X policy already refuses to load code
//!   from shared storage on modern releases, so an executable
//!   mapping there means the load bypassed the platform policy
//!   (root, a patched linker, a manually mapped payload — the
//!   usual mod-menu staging area is `Download/`).
//! * **Preload environment** (`memory.environment_preload`,
//!   High/Strong; `memory.environment_library_path`,
//!   Medium/Moderate): a non-empty `LD_PRELOAD` in the process's
//!   initial environment, or an `LD_LIBRARY_PATH` reaching into
//!   the shell temp directory or shared storage. Retail apps are
//!   not started with either; both are how a scanner/hook library
//!   is forced into the process before its own code runs.
//!
//! Honest limits: a root scanner in another process using
//! `process_vm_readv` / `PTRACE_PEEKDATA` leaves no fd, map or
//! thread in this process to observe — the channels that remain
//! are the tracer pid, the watchdog's temporal behavior
//! ([`crate::behavior::BehaviorTracker`]) and the native
//! non-dumpable hardening, which denies `/proc/<pid>/mem` and
//! ptrace attach to non-root same-uid processes. Root is never
//! fully stopped by any of this; the cost is what rises.
//! `/proc/self/environ` is the *initial* environment: a preload
//! injected after exec (zygisk-style) may not appear there.

use crate::behavior::mapping_perms_and_path;
use crate::frida::FridaObservation;
use crate::signal::{EvidenceStrength, RaspSignal, SignalCategory, SignalSeverity, SignalSource};

/// Known memory-editor / scanner markers (lower-cased
/// substrings), matched against visible-process exe/cmdline and
/// mapped paths. Deliberately specific names and package ids —
/// generic words like `cheat` or `hack` alone would match
/// legitimate app paths.
pub const MEMORY_SCANNER_MARKERS: &[&str] = &[
    "gameguardian",
    "catch_.me_.if_.you_.can_",
    "com.cih.game_cih",
    "game_cih",
    "org.sbtools.gamehack",
    "gamehack",
    "gamekiller",
    "memoryhacker",
    "cheatengine",
    "cheat_engine",
    "androidcheat",
    "sbtools",
];

/// Shared-storage prefixes code must never execute from.
pub const SHARED_STORAGE_PREFIXES: &[&str] = &[
    "/storage/emulated/",
    "/storage/self/primary/",
    "/sdcard/",
    "/mnt/sdcard/",
    "/mnt/media_rw/",
];

fn signal(
    code: &str,
    severity: SignalSeverity,
    strength: EvidenceStrength,
    summary: &str,
) -> RaspSignal {
    RaspSignal::new(
        code,
        SignalCategory::HookInjection,
        severity,
        strength,
        SignalSource::LinuxProcfs,
        summary,
    )
}

/// Classify one fd target that points into another process's
/// procfs memory view. Returns `(code, severity, strength,
/// kind)`; `/proc/self/...` and non-proc targets are `None`.
fn foreign_proc_fd(
    target: &str,
) -> Option<(&'static str, SignalSeverity, EvidenceStrength, &'static str)> {
    let rest = target.strip_prefix("/proc/")?;
    let (pid, kind) = rest.split_once('/')?;
    if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    match kind {
        "mem" => Some((
            "memory.foreign_mem_fd_open",
            SignalSeverity::Critical,
            EvidenceStrength::Definitive,
            "mem",
        )),
        "pagemap" => Some((
            "memory.foreign_proc_fd_open",
            SignalSeverity::High,
            EvidenceStrength::Strong,
            "pagemap",
        )),
        "smaps" => Some((
            "memory.foreign_proc_fd_open",
            SignalSeverity::High,
            EvidenceStrength::Strong,
            "smaps",
        )),
        "maps" => Some((
            "memory.foreign_proc_fd_open",
            SignalSeverity::High,
            EvidenceStrength::Strong,
            "maps",
        )),
        _ => None,
    }
}

/// Evaluate the anti-memory-scanning vectors for one
/// observation. One signal per vector: naming every matching
/// fd/process/mapping adds no strength.
#[must_use]
pub fn evaluate_memory_scan(observation: &FridaObservation) -> Vec<RaspSignal> {
    let mut signals = Vec::new();
    evaluate_fds(observation, &mut signals);
    evaluate_processes(observation, &mut signals);
    evaluate_maps(observation, &mut signals);
    evaluate_environment(observation, &mut signals);
    signals
}

fn evaluate_fds(observation: &FridaObservation, signals: &mut Vec<RaspSignal>) {
    let mut foreign_mem = false;
    let mut foreign_proc: Option<&'static str> = None;
    let mut device_mem = false;
    for target in &observation.fd_targets {
        let lower = target.to_ascii_lowercase();
        if lower == "/dev/mem" || lower == "/dev/kmem" {
            device_mem = true;
            continue;
        }
        match foreign_proc_fd(&lower) {
            Some((_, SignalSeverity::Critical, _, _)) => foreign_mem = true,
            Some((_, _, _, kind)) => foreign_proc = foreign_proc.or(Some(kind)),
            None => {}
        }
    }
    if foreign_mem {
        signals.push(signal(
            "memory.foreign_mem_fd_open",
            SignalSeverity::Critical,
            EvidenceStrength::Definitive,
            "an open fd points at another process's /proc/<pid>/mem (memory scanning)",
        ));
    }
    if device_mem {
        signals.push(signal(
            "memory.device_mem_fd_open",
            SignalSeverity::Critical,
            EvidenceStrength::Definitive,
            "an open fd points at /dev/mem or /dev/kmem (physical memory access)",
        ));
    }
    if let Some(kind) = foreign_proc {
        signals.push(
            signal(
                "memory.foreign_proc_fd_open",
                SignalSeverity::High,
                EvidenceStrength::Strong,
                "an open fd points at another process's procfs memory layout",
            )
            .with_detail("target_kind", kind),
        );
    }
}

fn evaluate_processes(observation: &FridaObservation, signals: &mut Vec<RaspSignal>) {
    for process in &observation.processes {
        let haystack = format!("{} {}", process.exe_path, process.cmdline).to_ascii_lowercase();
        if MEMORY_SCANNER_MARKERS
            .iter()
            .any(|marker| haystack.contains(marker))
        {
            signals.push(
                signal(
                    "memory.scanner_process_present",
                    SignalSeverity::Critical,
                    EvidenceStrength::Definitive,
                    "a known memory-editor/scanner process is visible on the device",
                )
                .with_detail("exe", process.exe_path.clone()),
            );
            return;
        }
    }
}

fn evaluate_maps(observation: &FridaObservation, signals: &mut Vec<RaspSignal>) {
    let mut scanner_mapped = false;
    let mut shared_exec = false;
    for line in observation.maps_text.lines() {
        let Some((perms, path)) = mapping_perms_and_path(line) else {
            continue;
        };
        let lower = path.to_ascii_lowercase();
        if MEMORY_SCANNER_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
        {
            scanner_mapped = true;
        }
        if perms.contains('x')
            && SHARED_STORAGE_PREFIXES
                .iter()
                .any(|prefix| lower.starts_with(prefix))
        {
            shared_exec = true;
        }
        if scanner_mapped && shared_exec {
            break;
        }
    }
    if scanner_mapped {
        signals.push(signal(
            "memory.scanner_library_mapped",
            SignalSeverity::Critical,
            EvidenceStrength::Definitive,
            "a known memory-editor/scanner library is mapped into the process",
        ));
    }
    if shared_exec {
        signals.push(signal(
            "memory.shared_storage_executable_mapping",
            SignalSeverity::High,
            EvidenceStrength::Strong,
            "executable code is mapped from shared storage",
        ));
    }
}

fn evaluate_environment(observation: &FridaObservation, signals: &mut Vec<RaspSignal>) {
    // `/proc/self/environ` is NUL-separated; synthetic input may
    // use newlines. The value itself is never recorded — only
    // the key name, which is the evidence.
    let mut preload = false;
    let mut library_path = false;
    for entry in observation
        .environ_text
        .split(['\0', '\n'])
        .filter(|entry| !entry.is_empty())
    {
        let Some((key, value)) = entry.split_once('=') else {
            continue;
        };
        let value_lower = value.to_ascii_lowercase();
        match key {
            "LD_PRELOAD" if !value.trim().is_empty() => preload = true,
            "LD_LIBRARY_PATH"
                if value_lower.contains("/data/local/")
                    || SHARED_STORAGE_PREFIXES
                        .iter()
                        .any(|prefix| value_lower.contains(prefix)) =>
            {
                library_path = true;
            }
            _ => {}
        }
    }
    if preload {
        signals.push(
            signal(
                "memory.environment_preload",
                SignalSeverity::High,
                EvidenceStrength::Strong,
                "LD_PRELOAD is set in the process environment (forced library injection)",
            )
            .with_detail("key", "LD_PRELOAD"),
        );
    }
    if library_path {
        signals.push(
            signal(
                "memory.environment_library_path",
                SignalSeverity::Medium,
                EvidenceStrength::Moderate,
                "LD_LIBRARY_PATH reaches into the shell temp directory or shared storage",
            )
            .with_detail("key", "LD_LIBRARY_PATH"),
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use crate::behavior::ProcessObservation;

    fn codes(observation: &FridaObservation) -> Vec<String> {
        evaluate_memory_scan(observation)
            .iter()
            .map(|signal| signal.code.clone())
            .collect()
    }

    #[test]
    fn foreign_mem_fd_fires_self_mem_does_not() {
        let scanning = FridaObservation {
            fd_targets: vec![
                "/proc/self/mem".to_owned(),
                "/proc/4242/mem".to_owned(),
                "/proc/4242/pagemap".to_owned(),
            ],
            ..FridaObservation::default()
        };
        let signals = evaluate_memory_scan(&scanning);
        assert_eq!(
            codes(&scanning),
            ["memory.foreign_mem_fd_open", "memory.foreign_proc_fd_open"]
        );
        assert_eq!(signals[0].severity, SignalSeverity::Critical);
        assert_eq!(signals[1].severity, SignalSeverity::High);

        // The runtime's own region hasher and ordinary fds are clean.
        let clean = FridaObservation {
            fd_targets: vec![
                "/proc/self/mem".to_owned(),
                "/proc/self/maps".to_owned(),
                "/dev/null".to_owned(),
                "socket:[12345]".to_owned(),
                "/proc/thread-self/mem".to_owned(),
            ],
            ..FridaObservation::default()
        };
        assert_eq!(codes(&clean), Vec::<String>::new());
    }

    #[test]
    fn device_mem_fd_fires() {
        let observation = FridaObservation {
            fd_targets: vec!["/dev/kmem".to_owned()],
            ..FridaObservation::default()
        };
        assert_eq!(codes(&observation), ["memory.device_mem_fd_open"]);
    }

    #[test]
    fn scanner_process_and_library_fire_benign_names_do_not() {
        let process = FridaObservation {
            processes: vec![ProcessObservation {
                exe_path: "/data/app/catch_.me_.if_.you_.can_/lib/arm64/libgg.so".to_owned(),
                cmdline: "catch_.me_.if_.you_.can_".to_owned(),
            }],
            ..FridaObservation::default()
        };
        assert_eq!(codes(&process), ["memory.scanner_process_present"]);

        let mapped = FridaObservation {
            maps_text:
                "7a00000000-7a00010000 r-xp 00000000 00:00 0 /data/app/x/libgameguardian.so\n"
                    .to_owned(),
            ..FridaObservation::default()
        };
        assert_eq!(codes(&mapped), ["memory.scanner_library_mapped"]);

        // Generic words in legitimate paths are not markers.
        let benign = FridaObservation {
            maps_text:
                "7a00000000-7a00010000 r-xp 00000000 00:00 0 /data/app/com.example.cheatsheet/lib/arm64/libhackathon.so\n"
                    .to_owned(),
            processes: vec![ProcessObservation {
                exe_path: "/system/bin/app_process64".to_owned(),
                cmdline: "com.example.cheatsheet".to_owned(),
            }],
            ..FridaObservation::default()
        };
        assert_eq!(codes(&benign), Vec::<String>::new());
    }

    #[test]
    fn shared_storage_exec_fires_data_mapping_does_not() {
        let exec = FridaObservation {
            maps_text:
                "7a00000000-7a00010000 r-xp 00000000 00:00 0 /storage/emulated/0/Download/modmenu.so\n"
                    .to_owned(),
            ..FridaObservation::default()
        };
        let signals = evaluate_memory_scan(&exec);
        assert_eq!(codes(&exec), ["memory.shared_storage_executable_mapping"]);
        assert_eq!(signals[0].severity, SignalSeverity::High);

        let data_only = FridaObservation {
            maps_text:
                "7a00000000-7a00010000 r--p 00000000 00:00 0 /storage/emulated/0/Download/config.dat\n"
                    .to_owned(),
            ..FridaObservation::default()
        };
        assert_eq!(codes(&data_only), Vec::<String>::new());
    }

    #[test]
    fn preload_environment_fires_clean_environment_does_not() {
        let preloaded = FridaObservation {
            environ_text: "PATH=/system/bin\0LD_PRELOAD=/data/local/tmp/hook.so\0".to_owned(),
            ..FridaObservation::default()
        };
        assert_eq!(codes(&preloaded), ["memory.environment_preload"]);

        let library_path = FridaObservation {
            environ_text: "LD_LIBRARY_PATH=/sdcard/libs\n".to_owned(),
            ..FridaObservation::default()
        };
        assert_eq!(codes(&library_path), ["memory.environment_library_path"]);

        let clean = FridaObservation {
            environ_text: "PATH=/system/bin\0LD_PRELOAD=\0ANDROID_ROOT=/system\0".to_owned(),
            ..FridaObservation::default()
        };
        assert_eq!(codes(&clean), Vec::<String>::new());
    }

    #[test]
    fn empty_observation_is_no_evidence() {
        assert_eq!(codes(&FridaObservation::default()), Vec::<String>::new());
    }
}
