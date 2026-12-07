//! Own-package vs third-party split (Phase F, task 1).
//!
//! DEX renaming may only ever touch the app's own code. The manifest
//! package and the code package can differ — GhostNexoraVPN declares
//! `com.nexora.tunnel` in its manifest while its code lives under
//! `com.ghostnexora.vpn` — so ownership is derived from both: the
//! manifest package, plus the packages of the classes the manifest
//! actually names (activities, services, providers, the application
//! class). Everything else is third-party code: it is counted, never
//! renamed, unless the caller explicitly opts a third-party package
//! in (an opt-in is a deliberate decision, recorded with the
//! inventory, not a default).
//!
//! This module only classifies; it renames nothing. The inventory
//! builder (`shield-core/src/obfuscation_inventory.rs`) consumes the
//! split, and the package-prefix selector kind (`selector.rs`)
//! turns it into a selector the rename pass can use.

use crate::error::Result;
use crate::multidex::MultiDexSet;
use crate::selector::{Selector, SelectorKind};
use std::collections::BTreeSet;

/// Which DEX classes belong to the app, derived from the manifest
/// package plus the code packages the manifest names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ownership {
    /// The manifest `package`, dotted (e.g. `com.nexora.player`).
    /// Empty when the manifest could not be read.
    pub manifest_package: String,
    /// Extra code packages, dotted, discovered from the manifest's
    /// component classes (e.g. `com.ghostnexora.vpn` when the
    /// manifest package is `com.nexora.tunnel`).
    pub code_packages: BTreeSet<String>,
    /// Third-party packages the caller explicitly opted in to
    /// renaming. Empty by default; an opt-in never happens silently.
    pub third_party_opt_in: BTreeSet<String>,
}

impl Ownership {
    #[must_use]
    pub fn new(
        manifest_package: impl Into<String>,
        code_packages: BTreeSet<String>,
        third_party_opt_in: BTreeSet<String>,
    ) -> Self {
        Self {
            manifest_package: manifest_package.into(),
            code_packages,
            third_party_opt_in,
        }
    }

    /// Code packages implied by the manifest's component classes:
    /// the package of every manifest class that is not already the
    /// manifest package itself. A manifest that names
    /// `com.ghostnexora.vpn.MainActivity` while declaring package
    /// `com.nexora.tunnel` yields `com.ghostnexora.vpn` here.
    ///
    /// Manifest components are not all app code: libraries declare
    /// providers, receivers and services of their own
    /// (`androidx.startup.InitializationProvider`,
    /// `androidx.core.content.FileProvider`,
    /// `com.google.firebase.components.ComponentDiscoveryService`,
    /// …). Their packages are known third-party SDK namespaces and
    /// are NOT discovered as code packages — otherwise `androidx`
    /// alone would reclassify every AndroidX class as own code
    /// (Player: 312 "own" classes instead of the real 7). The
    /// denylist is a heuristic over well-known SDK roots; a package
    /// the list misses stays third-party unless the caller opts it
    /// in explicitly — discovery can only under-claim own code,
    /// never over-claim a library.
    #[must_use]
    pub fn discover_code_packages(
        manifest_package: &str,
        manifest_classes: &[String],
    ) -> BTreeSet<String> {
        manifest_classes
            .iter()
            .map(|class| package_of_dotted(class))
            .filter(|package| {
                !package.is_empty()
                    && package != manifest_package
                    && !is_known_third_party_package(package)
            })
            .collect()
    }

    /// True when this descriptor is an own class: its package is the
    /// manifest package, one of the discovered code packages, or a
    /// subpackage of either.
    #[must_use]
    pub fn is_own_class(&self, descriptor: &str) -> bool {
        let package = package_of(descriptor);
        self.package_is_own(&package)
    }

    /// True when this descriptor is third-party code the caller
    /// explicitly opted in to renaming.
    #[must_use]
    pub fn is_opted_in(&self, descriptor: &str) -> bool {
        let package = package_of(descriptor);
        self.third_party_opt_in
            .iter()
            .any(|opted| package == *opted || package.starts_with(&format!("{opted}.")))
    }

    /// Own classes in the set, in deterministic descriptor order.
    #[must_use]
    pub fn own_classes(&self, set: &MultiDexSet) -> BTreeSet<String> {
        defined_descriptors(set)
            .into_iter()
            .filter(|descriptor| self.is_own_class(descriptor))
            .collect()
    }

    /// Third-party classes in the set (everything not own), in
    /// deterministic descriptor order. Opted-in packages are still
    /// listed here: opting in renames them, it does not reclassify
    /// them as own code.
    #[must_use]
    pub fn third_party_classes(&self, set: &MultiDexSet) -> BTreeSet<String> {
        defined_descriptors(set)
            .into_iter()
            .filter(|descriptor| !self.is_own_class(descriptor))
            .collect()
    }

    /// One package-prefix selector per own package (manifest package
    /// plus discovered code packages), so the rename pass can select
    /// exactly the own code. Third-party opt-ins are deliberately
    /// NOT turned into selectors here: an opt-in is a caller
    /// decision that must be spelled out at the call site.
    pub fn package_prefix_selectors(&self) -> Result<Vec<Selector>> {
        let mut packages: BTreeSet<&str> = BTreeSet::new();
        if !self.manifest_package.is_empty() {
            packages.insert(self.manifest_package.as_str());
        }
        for package in &self.code_packages {
            packages.insert(package.as_str());
        }
        packages
            .into_iter()
            .map(|package| Selector::new(SelectorKind::PackagePrefix, package, None))
            .collect()
    }

    fn package_is_own(&self, package: &str) -> bool {
        if package.is_empty() {
            return false;
        }
        if !self.manifest_package.is_empty()
            && (package == self.manifest_package
                || package.starts_with(&format!("{}.", self.manifest_package)))
        {
            return true;
        }
        self.code_packages
            .iter()
            .any(|code| package == code || package.starts_with(&format!("{code}.")))
    }
}

/// Well-known third-party SDK namespaces, as dotted package roots.
/// A manifest component under one of these roots is library code,
/// not app code, so it never becomes a discovered code package.
/// Matched on whole dotted segments (`com.google` matches
/// `com.google.firebase` but not `com.googleplex`).
const THIRD_PARTY_PACKAGE_ROOTS: &[&str] = &[
    "android",
    "androidx",
    "com.adjust",
    "com.airbnb",
    "com.alibaba",
    "com.amazon",
    "com.amplitude",
    "com.appsflyer",
    "com.bumptech",
    "com.datatheorem",
    "com.facebook",
    "com.fasterxml",
    "com.google",
    "com.huawei",
    "com.jcraft",
    "com.leanplum",
    "com.microsoft",
    "com.mixpanel",
    "com.nimbusds",
    "com.segment",
    "com.squareup",
    "com.tencent",
    "com.xiaomi",
    "io.grpc",
    "io.opencensus",
    "io.reactivex",
    "io.sentry",
    "kotlin",
    "kotlinx",
    "okhttp3",
    "okio",
    "org.apache",
    "org.bouncycastle",
    "org.jetbrains",
    "retrofit2",
];

/// True when a dotted package belongs to a known third-party SDK
/// namespace (the package itself or any subpackage of a listed
/// root).
#[must_use]
pub fn is_known_third_party_package(package: &str) -> bool {
    THIRD_PARTY_PACKAGE_ROOTS
        .iter()
        .any(|root| package == *root || package.starts_with(&format!("{root}.")))
}

/// Dotted package of a class descriptor (`Lcom/foo/Bar;` →
/// `com.foo`); the descriptor itself when it names a default-package
/// class.
#[must_use]
pub fn package_of(descriptor: &str) -> String {
    package_of_dotted(&descriptor_to_dotted(descriptor))
}

/// Dotted class name (`com.foo.Bar`) → its package (`com.foo`).
#[must_use]
pub fn package_of_dotted(dotted: &str) -> String {
    match dotted.rfind('.') {
        Some(at) => dotted[..at].to_owned(),
        None => String::new(),
    }
}

/// Descriptor (`Lcom/foo/Bar;`) → dotted name (`com.foo.Bar`).
/// Descriptors that are not class descriptors pass through
/// unchanged (primitives, arrays); callers only feed class
/// descriptors, so the fallback never fires on real input.
#[must_use]
pub fn descriptor_to_dotted(descriptor: &str) -> String {
    descriptor
        .strip_prefix('L')
        .and_then(|value| value.strip_suffix(';'))
        .unwrap_or(descriptor)
        .replace('/', ".")
}

/// Dotted name (`com.foo.Bar`) → descriptor (`Lcom/foo/Bar;`).
#[must_use]
pub fn dotted_to_descriptor(dotted: &str) -> String {
    format!("L{};", dotted.replace('.', "/"))
}

/// Every class descriptor defined in the set, deduplicated.
fn defined_descriptors(set: &MultiDexSet) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for unit in &set.units {
        for class in &unit.dex.classes {
            if let Some(descriptor) = unit.dex.type_descriptor(class.class_idx) {
                out.insert(descriptor.to_owned());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;

    #[test]
    fn manifest_and_code_packages_differ_like_the_vpn() {
        let ownership = Ownership::new(
            "com.nexora.tunnel",
            Ownership::discover_code_packages(
                "com.nexora.tunnel",
                &[
                    "com.ghostnexora.vpn.MainActivity".to_owned(),
                    "com.ghostnexora.vpn.GhostVpnService".to_owned(),
                    "com.nexora.tunnel.LauncherAlias".to_owned(),
                ],
            ),
            BTreeSet::new(),
        );
        assert_eq!(
            ownership.code_packages,
            BTreeSet::from(["com.ghostnexora.vpn".to_owned()])
        );
        assert!(ownership.is_own_class("Lcom/ghostnexora/vpn/MainActivity;"));
        assert!(ownership.is_own_class("Lcom/ghostnexora/vpn/ui/DetailActivity;"));
        assert!(ownership.is_own_class("Lcom/nexora/tunnel/LauncherAlias;"));
        assert!(!ownership.is_own_class("Lcom/jcraft/jsch/JSch;"));
        assert!(!ownership.is_own_class("Landroidx/room/RoomDatabase;"));
    }

    #[test]
    fn package_prefix_selectors_cover_own_packages_only() {
        let ownership = Ownership::new(
            "com.nexora.player",
            BTreeSet::new(),
            BTreeSet::from(["com.squareup.okhttp3".to_owned()]),
        );
        let selectors = ownership.package_prefix_selectors().expect("selectors");
        assert_eq!(selectors.len(), 1);
        assert_eq!(selectors[0].kind, SelectorKind::PackagePrefix);
        assert_eq!(selectors[0].class_pattern, "com.nexora.player");
        // An opt-in is not silently turned into a selector.
        assert!(!ownership.is_own_class("Lcom/squareup/okhttp3/OkHttpClient;"));
        assert!(ownership.is_opted_in("Lcom/squareup/okhttp3/OkHttpClient;"));
    }

    #[test]
    fn empty_manifest_package_owns_nothing() {
        let ownership = Ownership::default();
        assert!(!ownership.is_own_class("Lcom/example/App;"));
        assert_eq!(
            ownership
                .package_prefix_selectors()
                .expect("selectors")
                .len(),
            0
        );
    }

    #[test]
    fn manifest_library_components_are_not_code_packages() {
        // Real manifests declare library providers/services of their
        // own; their packages must not become own code (Player:
        // `androidx` alone would reclassify every AndroidX class).
        let discovered = Ownership::discover_code_packages(
            "com.nexora.player",
            &[
                "com.nexora.player.MainActivity".to_owned(),
                "com.nexora.player.playback.PlayerService".to_owned(),
                "androidx.startup.InitializationProvider".to_owned(),
                "androidx.core.content.FileProvider".to_owned(),
                "com.google.firebase.components.ComponentDiscoveryService".to_owned(),
                "com.google.mlkit.common.internal.MlKitInitProvider".to_owned(),
            ],
        );
        assert_eq!(
            discovered,
            BTreeSet::from(["com.nexora.player.playback".to_owned()])
        );
        assert!(is_known_third_party_package("androidx.room"));
        assert!(is_known_third_party_package("com.google"));
        assert!(!is_known_third_party_package("com.googleplex"));
        assert!(!is_known_third_party_package("com.ghostnexora.vpn"));
    }

    #[test]
    fn descriptor_dotted_round_trip() {
        assert_eq!(
            descriptor_to_dotted("Lcom/ghostnexora/vpn/MainActivity;"),
            "com.ghostnexora.vpn.MainActivity"
        );
        assert_eq!(
            dotted_to_descriptor("com.ghostnexora.vpn.MainActivity"),
            "Lcom/ghostnexora/vpn/MainActivity;"
        );
        assert_eq!(
            package_of("Lcom/ghostnexora/vpn/MainActivity;"),
            "com.ghostnexora.vpn"
        );
        assert_eq!(package_of_dotted("MainActivity"), "");
    }
}
