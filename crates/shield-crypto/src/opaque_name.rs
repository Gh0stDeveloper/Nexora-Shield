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
}
