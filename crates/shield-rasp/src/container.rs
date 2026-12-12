//! Virtual-container / multi-parallel (app cloning) detection
//! (round 10 phase D).
//!
//! Parses **already collected** `/proc/self/maps` text for two
//! independent vectors:
//!
//! * **Known container host libraries** mapped into this process
//!   (VirtualApp and the multi-parallel / dual-space hosts).
//! * **A foreign private data directory** mapped into this process:
//!   a `/data/data/<other-package>/` or `/data/user/<n>/<other-package>/`
//!   path where `<other-package>` is not this app's own
//!   `application_id`. An app cannot legitimately map another
//!   app's private directory; a container host maps the guest's.
//!
//! One signal at most: a container is one evidence family for the
//! corruption gate, never one per mapping line. A container signal
//! alone never corrupts — parallel-space apps are also used
//! legitimately (dual accounts), so a lone container observation
//! only reports; it corrupts only fused with a second family.
//!
//! Honest limits: a container host that renames its libraries and
//! keeps the guest's data directory out of the guest's maps evades
//! both vectors. Detection is evidence, not a guarantee.
//!
//! Fase 1 Maximum phone-test fix (2026-12-12): the foreign-directory
//! vector now excludes the same legitimate external providers R3
//! already allowlists (Play services Dynamite, Chrome/WebView
//! trichrome, ANGLE). Those providers legitimately map code and
//! data out of their own private directories into app processes;
//! counting that as a virtual container made Maximum (`close`)
//! refuse to start on a clean retail phone. A container host
//! cannot write into those packages' private directories without
//! root or that package's uid, so the exclusion does not open a
//! container hiding place an unprivileged host could use.

use crate::signal::{
    EvidenceStrength, RaspSignal, SignalCategory, SignalSet, SignalSeverity, SignalSource,
};

/// Substrings (lower-cased) identifying container host libraries.
pub const CONTAINER_MAP_MARKERS: &[&str] = &[
    "virtualapp",
    "com.lbe.parallel",
    "parallel.space",
    "dualspace",
    "multiaccounts",
    "superclone",
    "cloneapp",
];

/// External-provider packages whose private data directories are
/// legitimately mapped into app processes (Dynamite modules,
/// trichrome WebView/Chrome, ANGLE graphics). Mirrors the R3
/// allowlist in `modules::EXTERNAL_PROVIDER_MARKERS`; keep the
/// two in step as providers move.
pub const EXTERNAL_PROVIDER_PACKAGES: &[&str] = &[
    "com.google.android.gms",
    "com.android.chrome",
    "com.google.android.webview",
    "com.google.android.trichromelibrary",
    "com.android.webview",
    "com.android.angle",
];

/// Observation for one evaluation. `application_id` is this app's
/// own package name; when it is empty the foreign-directory vector
/// is skipped (there is no "own" to compare against) and only the
/// host-library markers run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VirtualContainerObservation {
    /// Contents of `/proc/self/maps` (or empty when unavailable).
    pub maps_text: String,
    /// This app's own `application_id` (empty when unknown).
    pub application_id: String,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct VirtualContainerEvaluator;

impl VirtualContainerEvaluator {
    /// Evaluate maps text into at most one container signal.
    #[must_use]
    pub fn evaluate(observation: &VirtualContainerObservation) -> SignalSet {
        let mut signals = SignalSet::default();

        let evidence = first_host_library_hit(&observation.maps_text)
            .or_else(|| foreign_data_dir_hit(observation));

        if let Some(hit) = evidence {
            signals.push(
                RaspSignal::new(
                    "hook.virtual_container_present",
                    SignalCategory::HookInjection,
                    SignalSeverity::High,
                    EvidenceStrength::Strong,
                    SignalSource::LinuxProcfs,
                    "the process shows evidence of running inside a virtual container",
                )
                .with_detail("mapping", hit),
            );
        }

        signals
    }
}

fn first_host_library_hit(maps_text: &str) -> Option<String> {
    maps_text.lines().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        if CONTAINER_MAP_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
        {
            Some(line.to_owned())
        } else {
            None
        }
    })
}

/// The first mapping line whose private data directory belongs to
/// a package other than this app's own, if any.
fn foreign_data_dir_hit(observation: &VirtualContainerObservation) -> Option<String> {
    if observation.application_id.is_empty() {
        return None;
    }
    let own = observation.application_id.to_ascii_lowercase();
    observation.maps_text.lines().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        let package = package_after_data_dir(&lower)?;
        if package == own
            || EXTERNAL_PROVIDER_PACKAGES.contains(&package.as_str())
            || lower.contains("/app_chimera/")
        {
            None
        } else {
            Some(line.to_owned())
        }
    })
}

/// The package segment after `/data/data/` or `/data/user/<n>/`
/// in a lower-cased maps line, if the line carries one.
fn package_after_data_dir(lower_line: &str) -> Option<String> {
    let rest = lower_line
        .split_once("/data/data/")
        .map(|(_, rest)| rest)
        .or_else(|| {
            lower_line.split_once("/data/user/").and_then(|(_, rest)| {
                let (_, after_user) = rest.split_once('/')?;
                Some(after_user)
            })
        })?;
    let package = rest.split('/').next().unwrap_or("");
    if package.is_empty() {
        None
    } else {
        Some(package.to_owned())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    fn evaluate(maps: &str, application_id: &str) -> SignalSet {
        VirtualContainerEvaluator::evaluate(&VirtualContainerObservation {
            maps_text: maps.to_owned(),
            application_id: application_id.to_owned(),
        })
    }

    #[test]
    fn clean_maps_produce_no_signal() {
        let signals = evaluate(
            "7f000000-7f001000 r--p 00000000 00:00 0 /system/lib64/libc.so\n\
             7f001000-7f002000 r-xp 00000000 00:00 0 /system/lib64/libart.so\n",
            "com.example.app",
        );
        assert!(signals.is_empty());
    }

    #[test]
    fn virtualapp_library_is_detected() {
        let signals = evaluate(
            "7f100000-7f200000 r-xp 00000000 00:00 0 /data/app/virtualapp/libvirtualapp.so\n",
            "com.example.app",
        );
        assert_eq!(signals.len(), 1);
        assert_eq!(signals.signals()[0].code, "hook.virtual_container_present");
    }

    #[test]
    fn parallel_host_is_detected() {
        let signals = evaluate(
            "7f100000-7f200000 r-xp 00000000 00:00 0 /data/app/com.lbe.parallel/lib/lbe.so\n",
            "com.example.app",
        );
        assert_eq!(signals.len(), 1);
    }

    #[test]
    fn foreign_data_directory_is_detected() {
        let signals = evaluate(
            "7f100000-7f200000 r--p 00000000 00:00 0 /data/data/com.other.app/files/blob\n",
            "com.example.app",
        );
        assert_eq!(signals.len(), 1);
        let signals = evaluate(
            "7f100000-7f200000 r--p 00000000 00:00 0 /data/user/0/com.other.app/files/blob\n",
            "com.example.app",
        );
        assert_eq!(signals.len(), 1);
    }

    #[test]
    fn own_data_directory_is_not_a_false_positive() {
        let signals = evaluate(
            "7f100000-7f200000 r--p 00000000 00:00 0 /data/data/com.example.app/files/blob\n\
             7f200000-7f300000 r--p 00000000 00:00 0 /data/user/0/com.example.app/lib/libx.so\n",
            "com.example.app",
        );
        assert!(signals.is_empty());
    }

    #[test]
    fn external_provider_data_directories_are_not_a_container() {
        // Fase 1 Maximum phone-test regression: Dynamite /
        // trichrome / ANGLE map out of their own private dirs
        // into ordinary app processes on clean retail phones.
        let signals = evaluate(
            "7f100000-7f200000 r--p 00000000 00:00 0 /data/user/0/com.google.android.gms/app_chimera/m/base.apk\n\
             7f200000-7f300000 r-xp 00000000 00:00 0 /data/user/0/com.android.chrome/app_chimera/trichrome.so\n\
             7f300000-7f400000 r-xp 00000000 00:00 0 /data/data/com.google.android.webview/lib/libwebview.so\n\
             7f400000-7f500000 r-xp 00000000 00:00 0 /data/user/0/com.android.angle/lib/libangle.so\n",
            "com.example.app",
        );
        assert!(signals.is_empty(), "signals: {signals:?}");
        // A genuinely foreign directory still fires alongside.
        let signals = evaluate(
            "7f100000-7f200000 r--p 00000000 00:00 0 /data/user/0/com.google.android.gms/app_chimera/m/base.apk\n\
             7f200000-7f300000 r--p 00000000 00:00 0 /data/data/com.other.app/files/blob\n",
            "com.example.app",
        );
        assert_eq!(signals.len(), 1);
    }

    #[test]
    fn unknown_application_id_skips_the_directory_vector() {
        let signals = evaluate(
            "7f100000-7f200000 r--p 00000000 00:00 0 /data/data/com.other.app/files/blob\n",
            "",
        );
        assert!(signals.is_empty());
    }

    #[test]
    fn many_container_mappings_are_one_signal() {
        let signals = evaluate(
            "7f100000-7f200000 r-xp 00000000 00:00 0 /data/app/virtualapp/libvirtualapp.so\n\
             7f200000-7f300000 r--p 00000000 00:00 0 /data/data/com.other.app/files/blob\n",
            "com.example.app",
        );
        assert_eq!(signals.len(), 1);
    }
}
