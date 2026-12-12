use crate::signal::{
    EvidenceStrength, RaspSignal, SignalCategory, SignalSet, SignalSeverity, SignalSource,
};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ModifiedSystemObservation {
    pub bootloader_unlocked: bool,
    pub verified_boot_not_green: bool,
    pub selinux_permissive: bool,
    pub system_partition_writable: bool,
    pub root_management_artifact_count: u16,
    pub privileged_binary_artifact_count: u16,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ModifiedSystemEvaluator;

impl ModifiedSystemEvaluator {
    #[must_use]
    pub fn evaluate(observation: &ModifiedSystemObservation) -> SignalSet {
        let mut signals = SignalSet::default();

        if observation.bootloader_unlocked {
            signals.push(RaspSignal::new(
                "system.bootloader_unlocked",
                SignalCategory::ModifiedSystem,
                SignalSeverity::Medium,
                EvidenceStrength::Moderate,
                SignalSource::AndroidRuntime,
                "the device reports an unlocked bootloader state",
            ));
        }

        if observation.verified_boot_not_green {
            signals.push(RaspSignal::new(
                "system.verified_boot_not_green",
                SignalCategory::ModifiedSystem,
                SignalSeverity::High,
                EvidenceStrength::Strong,
                SignalSource::AndroidRuntime,
                "verified boot is not in the expected green state",
            ));
        }

        if observation.selinux_permissive {
            signals.push(RaspSignal::new(
                "system.selinux_permissive",
                SignalCategory::ModifiedSystem,
                SignalSeverity::High,
                EvidenceStrength::Strong,
                SignalSource::LinuxProcfs,
                "SELinux is reported as permissive",
            ));
        }

        if observation.system_partition_writable {
            signals.push(RaspSignal::new(
                "system.system_partition_writable",
                SignalCategory::ModifiedSystem,
                SignalSeverity::High,
                EvidenceStrength::Strong,
                SignalSource::LinuxProcfs,
                "a protected system partition is reported writable",
            ));
        }

        if observation.root_management_artifact_count > 0 {
            signals.push(
                RaspSignal::new(
                    "system.root_management_artifacts",
                    SignalCategory::ModifiedSystem,
                    SignalSeverity::Medium,
                    EvidenceStrength::Moderate,
                    SignalSource::Application,
                    "root-management artifacts were reported",
                )
                .with_detail(
                    "count",
                    observation.root_management_artifact_count.to_string(),
                ),
            );
        }

        if observation.privileged_binary_artifact_count > 0 {
            signals.push(
                RaspSignal::new(
                    "system.privileged_binary_artifacts",
                    SignalCategory::ModifiedSystem,
                    SignalSeverity::Medium,
                    EvidenceStrength::Moderate,
                    SignalSource::Application,
                    "unexpected privileged-binary artifacts were reported",
                )
                .with_detail(
                    "count",
                    observation.privileged_binary_artifact_count.to_string(),
                ),
            );
        }

        signals
    }
}

/// Root artifact paths the collector probes (Fase 1 Grupo 2,
/// R4): `su` binaries, Magisk/KernelSU/APatch directories and
/// busybox. Several live where an unprivileged app cannot stat
/// (`/data/adb/…`) — a failed probe is no evidence, never
/// clean proof. Root footprints change with each rooting
/// method; this list must be maintained and coverage is not
/// complete.
pub const ROOT_ARTIFACT_PATHS: &[&str] = &[
    // Privileged binaries.
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/su/bin/su",
    "/data/local/xbin/su",
    "/data/local/bin/su",
    "/system/sd/xbin/su",
    "/system/bin/busybox",
    "/system/xbin/busybox",
    // Root-management artifacts.
    "/data/adb/magisk",
    "/sbin/.magisk",
    "/data/adb/ksu",
    "/data/adb/ap",
    "/data/adb/modules",
];

/// Paths counted as root-management artifacts (as opposed to
/// privileged binaries) by [`classify_root_observation`].
const ROOT_MANAGEMENT_PATHS: &[&str] = &[
    "/data/adb/magisk",
    "/sbin/.magisk",
    "/data/adb/ksu",
    "/data/adb/ap",
    "/data/adb/modules",
];

/// Classify the collector's root probes into an observation:
/// which known paths exist, `/proc/mounts` text (a writable
/// `/system` mount), `/proc/cmdline` text (verified-boot state
/// and flash lock), and `/sys/fs/selinux/enforce` text (`0` =
/// permissive). Pure text classification — host-testable, and
/// every input may be empty (no evidence).
#[must_use]
pub fn classify_root_observation(
    existing_paths: &[&str],
    mounts_text: &str,
    cmdline_text: &str,
    selinux_enforce_text: &str,
) -> ModifiedSystemObservation {
    let management = existing_paths
        .iter()
        .filter(|path| ROOT_MANAGEMENT_PATHS.contains(path))
        .count();
    let privileged = existing_paths.len().saturating_sub(management);
    let verified_boot = cmdline_value(cmdline_text, "androidboot.verifiedbootstate");
    ModifiedSystemObservation {
        bootloader_unlocked: cmdline_value(cmdline_text, "androidboot.flash.locked")
            .is_some_and(|value| value == "0")
            || verified_boot.is_some_and(|value| value == "orange"),
        verified_boot_not_green: verified_boot.is_some_and(|value| value != "green"),
        selinux_permissive: selinux_enforce_text.trim() == "0",
        system_partition_writable: mounts_text.lines().any(|line| {
            let mut fields = line.split_whitespace();
            let _device = fields.next();
            let mount_point = fields.next();
            let _fs_type = fields.next();
            let options = fields.next().unwrap_or_default();
            mount_point == Some("/system") && options.split(',').any(|option| option == "rw")
        }),
        root_management_artifact_count: u16::try_from(management).unwrap_or(u16::MAX),
        privileged_binary_artifact_count: u16::try_from(privileged).unwrap_or(u16::MAX),
    }
}

/// One `key=value` token from kernel cmdline text. Tokens are
/// space- or NUL-separated depending on the reader.
fn cmdline_value<'a>(cmdline_text: &'a str, key: &str) -> Option<&'a str> {
    cmdline_text
        .split(|ch: char| ch.is_whitespace() || ch == '\0')
        .find_map(|token| token.strip_prefix(key)?.strip_prefix('='))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    #[test]
    fn clean_device_classifies_clean() {
        let observation = classify_root_observation(
            &[],
            "/dev/block/dm-0 /system ext4 ro,seclabel 0 0\n",
            "androidboot.verifiedbootstate=green androidboot.flash.locked=1",
            "1\n",
        );
        assert_eq!(observation, ModifiedSystemObservation::default());
        assert!(ModifiedSystemEvaluator::evaluate(&observation).is_empty());
    }

    #[test]
    fn rooted_device_classifies_each_signal() {
        let observation = classify_root_observation(
            &["/system/xbin/su", "/data/adb/magisk", "/sbin/.magisk"],
            "/dev/block/dm-0 /system ext4 rw,seclabel 0 0\n",
            "androidboot.verifiedbootstate=orange androidboot.flash.locked=0",
            "0",
        );
        assert!(observation.bootloader_unlocked);
        assert!(observation.verified_boot_not_green);
        assert!(observation.selinux_permissive);
        assert!(observation.system_partition_writable);
        assert_eq!(observation.root_management_artifact_count, 2);
        assert_eq!(observation.privileged_binary_artifact_count, 1);
        let signals = ModifiedSystemEvaluator::evaluate(&observation);
        assert_eq!(signals.len(), 6);
    }

    #[test]
    fn empty_inputs_are_no_evidence() {
        let observation = classify_root_observation(&[], "", "", "");
        assert_eq!(observation, ModifiedSystemObservation::default());
    }
}
