//! Xposed / Substrate framework detection (round 10 phase D).
//!
//! Parses **already collected** `/proc/self/maps` text for the
//! framework libraries mapped into this process. Like the Frida
//! checks, this crate performs no inspection itself: the Android
//! collector reads the maps and feeds the text here.
//!
//! Marker choice is deliberately narrow. The bare substring
//! `"xposed"` would also match an unrelated library whose name
//! contains `"exposed"` (e.g. `libexposed.so`), so the markers
//! are the framework's own library and package names
//! (`libxposed`, `edxposed`, `lsposed`, `xposedbridge`,
//! `de.robv.android.xposed`, and the Substrate equivalents).
//! A path containing `exposed` without an Xposed marker is a
//! negative — pinned by test.
//!
//! One signal per framework, however many mappings mention it: a
//! framework loaded into the process is one evidence family for
//! the corruption gate, not one per mapping line.

use crate::signal::{
    EvidenceStrength, RaspSignal, SignalCategory, SignalSet, SignalSeverity, SignalSource,
};

/// Substrings (lower-cased) identifying Xposed-family mappings.
pub const XPOSED_MAP_MARKERS: &[&str] = &[
    "libxposed",
    "edxposed",
    "lsposed",
    "xposedbridge",
    "xposed_service",
    "de.robv.android.xposed",
];

/// Substrings (lower-cased) identifying Substrate mappings.
pub const SUBSTRATE_MAP_MARKERS: &[&str] = &["substrate", "com.saurik.substrate", "libsubstrate"];

/// Raw maps text for one evaluation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct XposedObservation {
    /// Contents of `/proc/self/maps` (or empty when unavailable).
    pub maps_text: String,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct XposedEvaluator;

impl XposedEvaluator {
    /// Evaluate maps text into at most one signal per framework.
    #[must_use]
    pub fn evaluate(observation: &XposedObservation) -> SignalSet {
        let mut signals = SignalSet::default();

        if let Some(hit) = first_hit(&observation.maps_text, XPOSED_MAP_MARKERS) {
            signals.push(
                RaspSignal::new(
                    "hook.xposed_framework_present",
                    SignalCategory::HookInjection,
                    SignalSeverity::Critical,
                    EvidenceStrength::Definitive,
                    SignalSource::LinuxProcfs,
                    "a mapping matches a known Xposed framework library",
                )
                .with_detail("mapping", hit),
            );
        }

        if let Some(hit) = first_hit(&observation.maps_text, SUBSTRATE_MAP_MARKERS) {
            signals.push(
                RaspSignal::new(
                    "hook.substrate_present",
                    SignalCategory::HookInjection,
                    SignalSeverity::Critical,
                    EvidenceStrength::Definitive,
                    SignalSource::LinuxProcfs,
                    "a mapping matches a known Substrate framework library",
                )
                .with_detail("mapping", hit),
            );
        }

        signals
    }
}

/// The first mapping line containing any of the markers, if any.
fn first_hit(maps_text: &str, markers: &[&str]) -> Option<String> {
    maps_text.lines().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        if markers.iter().any(|marker| lower.contains(marker)) {
            Some(line.to_owned())
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    fn evaluate(maps: &str) -> SignalSet {
        XposedEvaluator::evaluate(&XposedObservation {
            maps_text: maps.to_owned(),
        })
    }

    #[test]
    fn clean_maps_produce_no_signal() {
        let signals = evaluate(
            "7f000000-7f001000 r--p 00000000 00:00 0 /system/lib64/libc.so\n\
             7f001000-7f002000 r-xp 00000000 00:00 0 /system/lib64/libart.so\n",
        );
        assert!(signals.is_empty());
    }

    #[test]
    fn libxposed_art_is_detected() {
        let signals =
            evaluate("7f100000-7f200000 r-xp 00000000 00:00 0 /system/lib64/libxposed_art.so\n");
        assert_eq!(signals.len(), 1);
        assert_eq!(signals.signals()[0].code, "hook.xposed_framework_present");
        assert_eq!(signals.signals()[0].severity, SignalSeverity::Critical);
    }

    #[test]
    fn edxposed_and_lsposed_are_detected() {
        for marker in ["edxposed", "lsposed", "XposedBridge.jar"] {
            let maps =
                format!("7f100000-7f200000 r-xp 00000000 00:00 0 /data/app/com.example/{marker}\n");
            let signals = evaluate(&maps);
            assert_eq!(signals.len(), 1, "{marker} must be detected");
        }
    }

    #[test]
    fn substrate_is_detected() {
        let signals = evaluate(
            "7f100000-7f200000 r-xp 00000000 00:00 0 /data/app/com.example/libsubstrate.so\n",
        );
        assert_eq!(signals.len(), 1);
        assert_eq!(signals.signals()[0].code, "hook.substrate_present");
    }

    #[test]
    fn exposed_without_xposed_is_not_a_false_positive() {
        // "exposed" contains "xposed" as a substring; the markers
        // must not fire on it.
        let signals =
            evaluate("7f100000-7f200000 r-xp 00000000 00:00 0 /system/lib64/libexposed.so\n");
        assert!(signals.is_empty());
    }

    #[test]
    fn many_mappings_of_one_framework_are_one_signal() {
        let signals = evaluate(
            "7f100000-7f200000 r-xp 00000000 00:00 0 /system/lib64/libxposed_art.so\n\
             7f200000-7f300000 r--p 00000000 00:00 0 /system/lib64/libxposed_art.so\n\
             7f300000-7f400000 r-xp 00000000 00:00 0 /data/app/liblsposed.so\n",
        );
        assert_eq!(signals.len(), 1);
    }

    #[test]
    fn xposed_and_substrate_together_are_two_signals() {
        let signals = evaluate(
            "7f100000-7f200000 r-xp 00000000 00:00 0 /system/lib64/libxposed_art.so\n\
             7f200000-7f300000 r-xp 00000000 00:00 0 /data/app/libsubstrate.so\n",
        );
        assert_eq!(signals.len(), 2);
    }
}
