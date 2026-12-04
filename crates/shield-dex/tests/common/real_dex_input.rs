//! Resolve the real-DEX input for gated tests.
//!
//! `NEXORA_SHIELD_REAL_DEX` may point at a raw `classes.dex` or at an APK
//! (ZIP) containing it; both are accepted so one value works for every
//! gated test in this crate. The input is only read, never modified.
//! Included with `#[path = "real_dex_input.rs"] mod real_dex_input;`
//! from each gated test file (integration tests cannot share a library
//! module).

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Read the DEX under test from `path`: raw DEX files are read directly,
/// APKs have `classes.dex` extracted with the system `unzip` binary.
/// Panics with a clear message on an unreadable or unrecognised input.
pub fn read_real_dex_input(path: &Path) -> Vec<u8> {
    let mut head = [0_u8; 4];
    {
        let mut file = std::fs::File::open(path)
            .unwrap_or_else(|error| panic!("cannot open {}: {error}", path.display()));
        file.read_exact(&mut head)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    }
    if &head == b"dex\n" {
        return std::fs::read(path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    }
    if &head == b"PK\x03\x04" {
        let output = Command::new("unzip")
            .args(["-p"])
            .arg(path)
            .arg("classes.dex")
            .output()
            .expect("`unzip` binary is required to extract classes.dex from the test APK");
        assert!(
            output.status.success(),
            "unzip -p {} classes.dex failed: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !output.stdout.is_empty(),
            "classes.dex entry is missing or empty in {}",
            path.display()
        );
        return output.stdout;
    }
    panic!(
        "unrecognised real-DEX input {}: expected a DEX file (dex\\n magic) or an APK (ZIP)",
        path.display()
    );
}

/// The `NEXORA_SHIELD_REAL_DEX` path, if set. (Used by `real_dex.rs`;
/// kept here so both gated test files share one resolver.)
#[allow(dead_code)]
pub fn real_dex_env_path() -> Option<PathBuf> {
    std::env::var_os("NEXORA_SHIELD_REAL_DEX").map(PathBuf::from)
}
