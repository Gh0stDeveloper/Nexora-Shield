//! Opaque, per-build asset names.
//!
//! Shipped entry names used to announce their contents:
//! `assets/nexora-shield/guard.v1`,
//! `assets/nexora-shield/packed/classes.dat`, `classes2.dat`, …
//! Anyone listing the APK learned which file is the guard, how many
//! DEX units were packed and in which order. Pedro's direction: no
//! revealing filenames.
//!
//! Names here are 128 bits of HKDF output, hex-encoded, with no
//! extension and no directory beyond `assets/`:
//! `assets/<32 lowercase hex chars>`. Hex cannot spell `dex`,
//! `class`, `guard`, `packed` or `nexora` (those need letters
//! outside `a`–`f`), so the name cannot accidentally reintroduce a
//! revealing substring, and it looks like the hash-named assets many
//! apps already ship.
//!
//! Derivation inputs: a per-build name key plus the build identity
//! plus a purpose/index. Builder and runtime derive the same names
//! independently, so no name table needs to ship. The name key must
//! be available *before* the guard is opened (the runtime has to
//! find the guard file first), so it is derived from local build
//! material (`derive_asset_name_key`: per-build constants + build
//! identity), never from a server-delivered content root — a client
//! that cannot reach the server must still be able to locate its
//! guard and fail closed on it, not fail to find it.
//!
//! Honest limits: opaque names hide *which* file is which from a
//! listing; they do not hide that the files exist, their sizes, or
//! their contents' entropy. An analyst who runs the app can watch
//! which asset is opened first. This is naming hygiene layered on
//! top of AEAD sealing, not a substitute for it. The builder must
//! still check the derived name does not collide with an asset the
//! app itself ships (128-bit collision is negligible, but an app
//! asset literally named like a derived token must fail the build,
//! not be silently overwritten).

use crate::error::{DataProtectionError, Result};
use crate::hkdf::hkdf_sha256;
use crate::key::{hex_lower, sha256, BuildIdentity};
use zeroize::Zeroizing;

/// Bytes of HKDF output in one opaque name (128 bits).
pub const OPAQUE_NAME_BYTES: usize = 16;
/// Hex characters in one opaque name.
pub const OPAQUE_NAME_HEX_LEN: usize = OPAQUE_NAME_BYTES * 2;

/// What an opaque-named asset holds. The kind only separates the
/// derivation domains; it never appears in the name itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpaqueAssetKind {
    /// The signed (and now encrypted) guard envelope.
    Guard,
    /// One packed DEX unit, by load-order index (0-based).
    DexUnit(u32),
    /// One sealed native-library container, by ABI slot index.
    NativeContainer(u32),
    /// Any other sealed asset, by slot index.
    SealedAsset(u32),
}

impl OpaqueAssetKind {
    const fn domain_byte(self) -> u8 {
        match self {
            Self::Guard => 1,
            Self::DexUnit(_) => 2,
            Self::NativeContainer(_) => 3,
            Self::SealedAsset(_) => 4,
        }
    }

    const fn index(self) -> u32 {
        match self {
            Self::Guard => 0,
            Self::DexUnit(index) | Self::NativeContainer(index) | Self::SealedAsset(index) => index,
        }
    }
}

/// Derive the per-build asset-name key from local build material:
/// the same diversified per-build constants that feed
/// `derive_content_root`, bound to the build identity. Kept separate
/// from the content root so name derivation never needs (and never
/// leaks) content-key material, and so it works before any
/// server-delivered key exists.
/// # Errors
/// Rejects empty build constants, as `derive_content_root` does.
pub fn derive_asset_name_key(
    build_constants: &[u8],
    identity: &BuildIdentity,
) -> Result<Zeroizing<[u8; 32]>> {
    if build_constants.is_empty() {
        return Err(DataProtectionError::KeyDerivation(
            "build constants must not be empty".into(),
        ));
    }
    let mut info = Vec::with_capacity(24 + identity.application_id.len() + identity.build_id.len());
    append_component(&mut info, b"asset-name-key/v1");
    append_component(&mut info, identity.application_id.as_bytes());
    append_component(&mut info, identity.build_id.as_bytes());
    let key: [u8; 32] = hkdf_sha256(
        Some(identity.application_id.as_bytes()),
        build_constants,
        &info,
    )
    .map_err(|()| DataProtectionError::KeyDerivation("HKDF output length was rejected".into()))?;
    Ok(Zeroizing::new(key))
}

/// The opaque APK entry path for one asset:
/// `assets/<32 hex chars>`, deterministic for builder and runtime.
/// Different kinds, indices, builds or name keys give unrelated
/// names; the same inputs always give the same name.
#[must_use]
pub fn opaque_asset_path(
    name_key: &Zeroizing<[u8; 32]>,
    identity: &BuildIdentity,
    kind: OpaqueAssetKind,
) -> String {
    let mut info = Vec::with_capacity(24 + identity.application_id.len() + identity.build_id.len());
    append_component(&mut info, b"asset-name/v1");
    append_component(&mut info, identity.application_id.as_bytes());
    append_component(&mut info, identity.build_id.as_bytes());
    info.push(kind.domain_byte());
    info.extend_from_slice(&kind.index().to_le_bytes());
    // 16-byte HKDF output cannot fail (limit is 255 * 32); the
    // fallback is still a keyed digest, never a fixed/zero name
    // every build would share.
    let token: [u8; OPAQUE_NAME_BYTES] =
        if let Ok(token) = hkdf_sha256(None, name_key.as_ref(), &info) {
            token
        } else {
            let mut material = Vec::with_capacity(32 + info.len());
            material.extend_from_slice(name_key.as_ref());
            material.extend_from_slice(&info);
            let digest = sha256(&material);
            let mut token = [0_u8; OPAQUE_NAME_BYTES];
            token.copy_from_slice(&digest[..OPAQUE_NAME_BYTES]);
            token
        };
    format!("assets/{}", hex_lower(&token))
}

/// Whether `path` has the opaque shape [`opaque_asset_path`]
/// produces. Used to fail closed on a manifest/inventory that mixes
/// legacy revealing names into a build that opted into opaque names.
#[must_use]
pub fn is_opaque_asset_path(path: &str) -> bool {
    let Some(name) = path.strip_prefix("assets/") else {
        return false;
    };
    name.len() == OPAQUE_NAME_HEX_LEN
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Per-build renamed stub class names: the stub `Application`,
/// component factory, packed-DEX loader, crash catcher, guard
/// provider, secure-window callbacks and resource stream ship
/// under a two-segment opaque package with opaque simple names,
/// derived from the same asset-name key + build identity as the
/// opaque asset paths. A listing of the stub DEX or the manifest
/// therefore names neither the protector nor the role of each
/// class, and two builds of the same app share no stub name.
///
/// Honest limit: `NativeShield` is NOT renamed. The runtime
/// `.so` registers its natives from `JNI_OnLoad` by finding that
/// one class by its fixed name (`dev/nexora/shield/NativeShield`,
/// stored seeded-obfuscated in the binary); renaming it would
/// require the per-build name to be embedded in the runtime
/// image the `.so` is compiled from, which is a separate format
/// change. It stays the single fixed anchor, and every other
/// stub class moves off the original package. The app's own
/// package also cannot be hidden: it is the manifest `package`
/// identity Android and Play key on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubClassNames {
    /// Opaque package, dotted (`a<7 hex>.b<7 hex>`).
    pub package: String,
    /// Stub `Application` binary name (manifest `android:name`).
    pub application: String,
    /// Stub component-factory binary name
    /// (manifest `android:appComponentFactory`).
    pub component_factory: String,
    /// Packed-DEX loader binary name.
    pub loader: String,
    /// Crash-catcher binary name.
    pub crash_catcher: String,
    /// Guard provider binary name (manifest `<provider>`).
    pub provider: String,
    /// Secure-window lifecycle-callbacks binary name.
    pub secure_window: String,
    /// Protected-resource stream binary name.
    pub resource_stream: String,
    /// Guard provider authority suffix appended to the app
    /// package (`<application_id>.<suffix>`), replacing the
    /// revealing `nexora.guard`.
    pub authority_suffix: String,
    /// Manifest meta-data key recording the delegate
    /// `Application` digest (see shield-core manifest guard).
    pub delegate_application_meta_key: String,
    /// Manifest meta-data key recording the delegate component
    /// factory digest.
    pub delegate_component_factory_meta_key: String,
}

impl StubClassNames {
    /// Legacy descriptor → renamed descriptor pairs for every
    /// renamed stub class, for rewriting generated Smali. The
    /// legacy names are the pre-rename fixed names; generated
    /// Smali is authored against them and renamed as text before
    /// assembly, so one rename table is the whole contract.
    /// `NativeShield` is deliberately absent (JNI anchor, see
    /// the struct docs).
    #[must_use]
    pub fn descriptor_renames(&self) -> Vec<(&'static str, String)> {
        [
            ("Ldev/nexora/shield/PackedApplication;", &self.application),
            ("Ldev/nexora/shield/PackedDexLoader;", &self.loader),
            (
                "Ldev/nexora/shield/PackedComponentFactory;",
                &self.component_factory,
            ),
            ("Ldev/nexora/shield/CrashCatcher;", &self.crash_catcher),
            ("Ldev/nexora/shield/NexoraProvider;", &self.provider),
            (
                "Ldev/nexora/shield/SecureWindowCallbacks;",
                &self.secure_window,
            ),
            (
                "Ldev/nexora/shield/ResourceInputStream;",
                &self.resource_stream,
            ),
        ]
        .into_iter()
        .map(|(legacy, binary)| (legacy, descriptor_of(binary)))
        .collect()
    }

    /// Helper-DEX source path (relative, `/`-joined) for one
    /// renamed class binary name: the smali assembler lays files
    /// out by package, so the renamed package is the directory.
    #[must_use]
    pub fn smali_path(binary_name: &str) -> String {
        format!("{}.smali", binary_name.replace('.', "/"))
    }
}

/// DEX descriptor of a binary class name
/// (`a1.b2.C3` → `La1/b2/C3;`).
#[must_use]
pub fn descriptor_of(binary_name: &str) -> String {
    format!("L{};", binary_name.replace('.', "/"))
}

fn stub_token(
    name_key: &Zeroizing<[u8; 32]>,
    identity: &BuildIdentity,
    domain: u8,
    prefix: char,
) -> String {
    let mut info = Vec::with_capacity(24 + identity.application_id.len() + identity.build_id.len());
    append_component(&mut info, b"stub-class-name/v1");
    append_component(&mut info, identity.application_id.as_bytes());
    append_component(&mut info, identity.build_id.as_bytes());
    info.push(domain);
    // Same fallback discipline as `opaque_asset_path`: a keyed
    // digest, never a fixed token every build would share.
    let token: [u8; 4] = if let Ok(token) = hkdf_sha256(None, name_key.as_ref(), &info) {
        token
    } else {
        let mut material = Vec::with_capacity(32 + info.len());
        material.extend_from_slice(name_key.as_ref());
        material.extend_from_slice(&info);
        let digest = sha256(&material);
        let mut token = [0_u8; 4];
        token.copy_from_slice(&digest[..4]);
        token
    };
    // 7 hex chars (28 bits) per segment/class: with two package
    // segments the package alone carries 56 bits, so a collision
    // with an app class is negligible — and the builder still
    // refuses if a renamed descriptor already occurs in the
    // input DEX set.
    format!("{prefix}{}", &hex_lower(&token)[..7])
}

/// Derive the per-build stub class names from the asset-name
/// key + build identity. Deterministic: builder, manifest
/// rewrite and Smali rename all derive the same names, so no
/// name table ships.
#[must_use]
pub fn stub_class_names(
    name_key: &Zeroizing<[u8; 32]>,
    identity: &BuildIdentity,
) -> StubClassNames {
    let package = format!(
        "{}.{}",
        stub_token(name_key, identity, 10, 'a'),
        stub_token(name_key, identity, 11, 'b')
    );
    let class = |domain: u8| format!("{package}.{}", stub_token(name_key, identity, domain, 'C'));
    StubClassNames {
        application: class(20),
        component_factory: class(21),
        loader: class(22),
        crash_catcher: class(23),
        provider: class(24),
        secure_window: class(25),
        resource_stream: class(26),
        authority_suffix: stub_token(name_key, identity, 40, 'g'),
        delegate_application_meta_key: format!(
            "{package}.{}",
            stub_token(name_key, identity, 41, 'd')
        ),
        delegate_component_factory_meta_key: format!(
            "{package}.{}",
            stub_token(name_key, identity, 42, 'f')
        ),
        package,
    }
}

fn append_component(output: &mut Vec<u8>, component: &[u8]) {
    output.extend_from_slice(&(component.len() as u64).to_le_bytes());
    output.extend_from_slice(component);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use std::collections::BTreeSet;

    fn identity(build: &str) -> BuildIdentity {
        BuildIdentity::new("com.example.app", build).expect("identity")
    }

    #[test]
    fn opaque_names_reveal_nothing_and_are_deterministic() {
        let key = derive_asset_name_key(b"per-build constants, build 1", &identity("build-1"))
            .expect("name key");
        let guard = opaque_asset_path(&key, &identity("build-1"), OpaqueAssetKind::Guard);
        assert!(is_opaque_asset_path(&guard));
        assert_eq!(
            guard,
            opaque_asset_path(&key, &identity("build-1"), OpaqueAssetKind::Guard),
            "builder and runtime must derive the same name"
        );
        for revealing in [
            "dex", "class", "guard", "packed", "nexora", "shield", ".dat", ".v1",
        ] {
            assert!(
                !guard.contains(revealing),
                "opaque name {guard} reveals {revealing}"
            );
        }
        // Every kind/index in a build gets a distinct name.
        let mut names = BTreeSet::new();
        names.insert(guard);
        for index in 0..16 {
            for kind in [
                OpaqueAssetKind::DexUnit(index),
                OpaqueAssetKind::NativeContainer(index),
                OpaqueAssetKind::SealedAsset(index),
            ] {
                let name = opaque_asset_path(&key, &identity("build-1"), kind);
                assert!(is_opaque_asset_path(&name));
                assert!(names.insert(name), "duplicate opaque name for {kind:?}");
            }
        }
    }

    #[test]
    fn opaque_names_are_bound_to_build_and_constants() {
        let key1 = derive_asset_name_key(b"constants-1", &identity("build-1")).expect("key");
        let key2 = derive_asset_name_key(b"constants-2", &identity("build-1")).expect("key");
        let base = opaque_asset_path(&key1, &identity("build-1"), OpaqueAssetKind::DexUnit(0));
        assert_ne!(
            base,
            opaque_asset_path(&key2, &identity("build-1"), OpaqueAssetKind::DexUnit(0)),
            "different per-build constants must rename every asset"
        );
        assert_ne!(
            base,
            opaque_asset_path(&key1, &identity("build-2"), OpaqueAssetKind::DexUnit(0)),
            "a different build must rename every asset"
        );
        assert!(derive_asset_name_key(b"", &identity("build-1")).is_err());
    }

    #[test]
    fn legacy_revealing_names_are_not_opaque() {
        for legacy in [
            "assets/nexora-shield/guard.v1",
            "assets/nexora-shield/packed/classes.dat",
            "assets/nexora-shield/packed/classes2.dat",
            "classes.dex",
            "assets/config.json",
            "assets/0123456789abcdef0123456789abcdeg",
            "assets/0123456789ABCDEF0123456789ABCDEF",
            "assets/0123",
        ] {
            assert!(!is_opaque_asset_path(legacy), "{legacy} must not pass");
        }
    }
    #[test]
    fn stub_class_names_are_opaque_deterministic_and_per_build() {
        let key1 = derive_asset_name_key(b"constants-1", &identity("build-1")).expect("key");
        let key2 = derive_asset_name_key(b"constants-2", &identity("build-1")).expect("key");
        let names = stub_class_names(&key1, &identity("build-1"));
        assert_eq!(names, stub_class_names(&key1, &identity("build-1")));
        assert_ne!(names, stub_class_names(&key2, &identity("build-1")));
        assert_ne!(names, stub_class_names(&key1, &identity("build-2")));
        let binaries = [
            &names.application,
            &names.component_factory,
            &names.loader,
            &names.crash_catcher,
            &names.provider,
            &names.secure_window,
            &names.resource_stream,
        ];
        let unique: BTreeSet<_> = binaries.iter().collect();
        assert_eq!(unique.len(), binaries.len(), "every role gets its own name");
        for binary in binaries {
            assert!(
                binary.starts_with(&format!("{}.", names.package)),
                "{binary}"
            );
            for revealing in [
                "nexora",
                "shield",
                "Packed",
                "Application",
                "Loader",
                "Provider",
            ] {
                assert!(!binary.contains(revealing), "{binary} reveals {revealing}");
            }
            // Valid Java identifiers per segment.
            for segment in binary.split('.') {
                assert!(segment
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic()));
                assert!(segment.bytes().all(|b| b.is_ascii_alphanumeric()));
            }
        }
        assert!(!names.authority_suffix.contains("nexora"));
        assert!(!names.delegate_application_meta_key.contains("delegate"));
        let renames = names.descriptor_renames();
        assert_eq!(renames.len(), 7);
        assert!(renames
            .iter()
            .all(|(legacy, _)| !legacy.contains("NativeShield")));
        assert!(renames
            .iter()
            .all(|(_, renamed)| renamed
                .starts_with(&format!("L{}/", names.package.replace('.', "/")))));
        assert_eq!(
            StubClassNames::smali_path(&names.application),
            format!("{}.smali", names.application.replace('.', "/"))
        );
    }
}
