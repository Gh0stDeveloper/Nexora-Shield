//! Phase F task 1: the obfuscation inventory measured on the two real
//! targets, gated by environment variables.
//!
//! Set `NEXORA_SHIELD_PLAYER_APK` to the Nexora Player APK and
//! `NEXORA_SHIELD_VPN_APK` to the Nexora Tunnel VPN APK to run these
//! tests. When a variable is unset, its test prints a skip note and
//! returns, so CI stays green. The input paths come only from the
//! environment, and the inputs are only read, never modified.
//!
//! The counts are golden: the inventory must be exact and
//! reproducible (same input → same inventory, seed-independent), so
//! any drift in the inventory builder fails loudly here instead of
//! silently changing a protected build's evidence.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use nexora_shield_core::{build_inventory_for_apk, ExclusionReason, MAX_DEX_BYTES};
use nexora_shield_dex::{canonical_dex_index, DexInput, MultiDexSet};
use nexora_shield_package::{read_decoded_entry, read_zip_directory};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn target_path(var: &str) -> Option<PathBuf> {
    match std::env::var(var) {
        Ok(path) if !path.is_empty() => Some(PathBuf::from(path)),
        _ => None,
    }
}

fn load_set(apk: &Path) -> MultiDexSet {
    let directory = read_zip_directory(apk).expect("read target ZIP");
    let mut inputs = Vec::new();
    for entry in &directory.entries {
        if canonical_dex_index(&entry.name).is_none() {
            continue;
        }
        let bytes = read_decoded_entry(apk, entry, MAX_DEX_BYTES).expect("decode target DEX");
        inputs.push(DexInput {
            name: entry.name.clone(),
            bytes,
        });
    }
    MultiDexSet::parse(inputs).expect("parse target DEX set")
}

fn inventory_for(apk: &Path) -> nexora_shield_core::ObfuscationInventory {
    let set = load_set(apk);
    let directory = read_zip_directory(apk).expect("read target ZIP");
    build_inventory_for_apk(&set, &directory, apk, None)
}

fn exclusion_counts(
    inventory: &nexora_shield_core::ObfuscationInventory,
) -> BTreeMap<ExclusionReason, usize> {
    inventory
        .excluded
        .iter()
        .map(|(reason, classes)| (*reason, classes.len()))
        .collect()
}

fn print_inventory(label: &str, inventory: &nexora_shield_core::ObfuscationInventory) {
    let summary = inventory.summary();
    println!("{label} inventory: {summary:#?}");
    println!("{label} exclusions: {:?}", exclusion_counts(inventory));
    for (reason, classes) in &inventory.excluded {
        println!("{label} excluded {reason:?}: {classes:?}");
    }
    println!(
        "{label} renamable classes: {:?}",
        inventory.renamable_classes
    );
    println!(
        "{label} renamable members: {:?}",
        inventory.renamable_member_counts
    );
    println!("{label} code packages: {:?}", inventory.code_packages);
    println!(
        "{label} dynamic libraries: {:?}",
        inventory.dynamic_libraries
    );
}

#[test]
fn player_inventory_is_the_r8_fact() {
    let Some(apk) = target_path("NEXORA_SHIELD_PLAYER_APK") else {
        println!("skip: NEXORA_SHIELD_PLAYER_APK is unset");
        return;
    };
    let inventory = inventory_for(&apk);
    print_inventory("Player", &inventory);
    let summary = inventory.summary();
    assert_eq!(summary.manifest_package, "com.nexora.player");
    assert!(!summary.manifest_unavailable);
    // R8 already renamed the app: only 7 own classes remain.
    assert_eq!(summary.own_classes_total, 7);
    assert_eq!(
        summary.renamable_classes + summary.excluded_classes,
        summary.own_classes_total,
        "renamable + excluded must cover every own class"
    );
    let counts = exclusion_counts(&inventory);
    // Phase F task 2 correction: manifest components are recorded
    // (renamable-with-relink), not excluded.
    assert_eq!(
        counts
            .get(&ExclusionReason::ManifestComponent)
            .copied()
            .unwrap_or(0),
        0,
        "manifest components no longer exclude"
    );
    assert_eq!(
        summary.manifest_component_classes, 4,
        "Player manifest components: MainActivity, NexoraApplication, PlayerService, widget provider"
    );
    assert_eq!(
        counts
            .get(&ExclusionReason::NativeLibrary)
            .copied()
            .unwrap_or(0),
        0
    );
    assert_eq!(
        counts
            .get(&ExclusionReason::NativeMethod)
            .copied()
            .unwrap_or(0),
        1,
        "Player native-method class: NativeMedia"
    );
    assert_eq!(
        counts
            .get(&ExclusionReason::RoomEntity)
            .copied()
            .unwrap_or(0),
        0,
        "no own class carries @Entity: R8 stripped the Room annotations"
    );
    // Phase F, task 2: the Room database pair is excluded together
    // (Room resolves `_Impl` by name at runtime; independent rename
    // tokens would break the lookup).
    assert_eq!(
        counts
            .get(&ExclusionReason::RoomDatabase)
            .copied()
            .unwrap_or(0),
        2,
        "Player Room pair: NexoraDatabase + NexoraDatabase_Impl"
    );
    assert_eq!(
        counts
            .get(&ExclusionReason::JsonModel)
            .copied()
            .unwrap_or(0),
        0
    );
    assert_eq!(
        counts
            .get(&ExclusionReason::Serialization)
            .copied()
            .unwrap_or(0),
        0
    );
    assert_eq!(
        counts
            .get(&ExclusionReason::Reflection)
            .copied()
            .unwrap_or(0),
        0
    );
    // Phase F task 2 correction: the 4 manifest components are
    // renamable-with-relink (MainActivity, NexoraApplication,
    // PlayerService, widget provider); native-method 1 + Room pair
    // 2 stay excluded. Player renames 4 classes (16 methods,
    // 15 fields) under the O.1.3 relink + resolution check.
    assert_eq!(summary.renamable_classes, 4);
    assert_eq!(summary.renamable_methods, 16);
    assert_eq!(summary.renamable_fields, 15);
    // 50 reflectively named members (on third-party classes) and 5
    // `getIdentifier` resource names; both are member/resource
    // counts, not class exclusions.
    assert_eq!(summary.reflected_members, 50);
    assert_eq!(summary.resource_names, 5);
    // 55 unresolvable reflective sites, all third-party-owned
    // (task 2 measurement): recorded caveat, none blocks.
    assert_eq!(summary.unresolved_reflection_sites, 55);
    // 9 `.so` entries export JNI_OnLoad (dynamic registration).
    // Task 1 counted 8: the x86_64 `libtranslate_jni.so` (17 MiB)
    // exceeded the old 16 MiB audit read cap and was skipped; the
    // task-2 audit budget (64 MiB) reads it and finds JNI_OnLoad.
    assert_eq!(summary.dynamic_native_registration.len(), 9);
    assert!(summary.serialization_unavailable.is_none());
    // The legacy audit still records its first gate reason
    // (libandroidx.graphics.path.so has JNI_OnLoad); every `.so`
    // parses within the task-2 audit budget, so nothing is
    // unparseable.
    assert!(summary.native_audit_blocked.is_some());
    assert!(!summary.native_unparseable);
}

#[test]
fn vpn_inventory_is_the_r8_fact() {
    let Some(apk) = target_path("NEXORA_SHIELD_VPN_APK") else {
        println!("skip: NEXORA_SHIELD_VPN_APK is unset");
        return;
    };
    let inventory = inventory_for(&apk);
    print_inventory("VPN", &inventory);
    let summary = inventory.summary();
    // Manifest package and code package differ in the VPN.
    assert_eq!(summary.manifest_package, "com.nexora.tunnel");
    assert!(inventory.code_packages.contains("com.ghostnexora.vpn"));
    assert!(!summary.manifest_unavailable);
    // R8 already renamed the app: only 22 own classes remain.
    assert_eq!(summary.own_classes_total, 22);
    assert_eq!(
        summary.renamable_classes + summary.excluded_classes,
        summary.own_classes_total,
        "renamable + excluded must cover every own class"
    );
    let counts = exclusion_counts(&inventory);
    // Phase F task 2 correction: manifest components are recorded
    // (renamable-with-relink), not excluded.
    assert_eq!(
        counts
            .get(&ExclusionReason::ManifestComponent)
            .copied()
            .unwrap_or(0),
        0,
        "manifest components no longer exclude"
    );
    assert_eq!(
        summary.manifest_component_classes, 4,
        "VPN manifest components"
    );
    assert_eq!(
        counts
            .get(&ExclusionReason::NativeLibrary)
            .copied()
            .unwrap_or(0),
        2,
        "VPN classes bound by a .so via static JNI: NativeGuard, NexoraGuard"
    );
    assert_eq!(
        counts
            .get(&ExclusionReason::NativeMethod)
            .copied()
            .unwrap_or(0),
        0
    );
    assert_eq!(
        counts
            .get(&ExclusionReason::RoomEntity)
            .copied()
            .unwrap_or(0),
        0
    );
    // Phase F, task 2: the Room database pair is excluded together.
    assert_eq!(
        counts
            .get(&ExclusionReason::RoomDatabase)
            .copied()
            .unwrap_or(0),
        2,
        "VPN Room pair: AppDatabase + AppDatabase_Impl"
    );
    assert_eq!(
        counts
            .get(&ExclusionReason::JsonModel)
            .copied()
            .unwrap_or(0),
        0
    );
    assert_eq!(
        counts
            .get(&ExclusionReason::Serialization)
            .copied()
            .unwrap_or(0),
        0
    );
    assert_eq!(
        counts
            .get(&ExclusionReason::Reflection)
            .copied()
            .unwrap_or(0),
        2,
        "VPN reflection exclusions: TlsVerificationMode + VpnProfileJson, named by array-descriptor literals ('[L...;') the JSch config-driven forName can load"
    );
    // Phase F task 2 correction: the 4 manifest components join
    // the renamable set (GhostNexoraApp, MainActivity,
    // FloatingWindowService, GhostVpnService): 12 + 4 = 16
    // classes, 181 methods, 114 fields (measured).
    assert_eq!(summary.renamable_classes, 16);
    assert_eq!(summary.renamable_methods, 181);
    assert_eq!(summary.renamable_fields, 114);
    assert_eq!(summary.reflected_members, 42);
    assert_eq!(summary.resource_names, 0);
    // 28 unresolvable reflective sites, all third-party-owned
    // (task 2 measurement): recorded caveat, none blocks.
    assert_eq!(summary.unresolved_reflection_sites, 28);
    // 3 `.so` entries export JNI_OnLoad: libnexoraguard.so x 3 ABIs.
    assert_eq!(summary.dynamic_native_registration.len(), 3);
    assert!(summary.serialization_unavailable.is_none());
    // The legacy audit still records its first gate reason
    // (libghostguard.so binds NativeGuard via static JNI — that
    // class is excluded, the rest renames); every `.so` parses
    // within the task-2 audit budget.
    assert!(summary.native_audit_blocked.is_some());
    assert!(!summary.native_unparseable);
}
