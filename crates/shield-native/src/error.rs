//! Native generation errors, plus the one opaque runtime error.
//!
//! Internal errors stay distinct (evidence, tests, host-side
//! diagnostics), but nothing that crosses to Java/Android may
//! name a cause: every runtime-facing exception — native JNI
//! throws and the generated stub's `SecurityException`s alike —
//! carries exactly [`OPAQUE_RUNTIME_ERROR`], so an attacker
//! probing the protected app learns neither which check fired
//! nor which input was rejected. A pending platform exception
//! (an `IOException` naming a path, a `FileNotFoundException`)
//! is cleared and replaced, never rethrown as-is.

/// The only message a runtime error may show: thirteen zeros,
/// for every cause. Distinct internal errors exist for
/// evidence and tests; they never cross the JNI/stub boundary.
pub const OPAQUE_RUNTIME_ERROR: &str = "0000000000000";

use std::fmt;

pub type Result<T> = std::result::Result<T, NativeError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeError {
    EmptyBuildId,
    EmptySeed,
    EmptyRegionLabel,
    UnsupportedAbi(String),
}

impl fmt::Display for NativeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBuildId => formatter.write_str("native build id must not be empty"),
            Self::EmptySeed => formatter.write_str("native generation seed must not be empty"),
            Self::EmptyRegionLabel => formatter.write_str("native region label must not be empty"),
            Self::UnsupportedAbi(abi) => write!(formatter, "unsupported Android ABI '{abi}'"),
        }
    }
}

impl std::error::Error for NativeError {}

#[cfg(test)]
mod tests {
    use super::OPAQUE_RUNTIME_ERROR;

    /// Every JNI throw site in the runtime surface, scanned
    /// from source: the message argument must be the opaque
    /// constant, there must be no rethrow of a pending platform
    /// exception, and no detailed-rejection variant may return.
    /// A new throw site that names a cause fails here instead
    /// of shipping.
    #[test]
    fn every_runtime_throw_is_opaque() {
        assert_eq!(OPAQUE_RUNTIME_ERROR, "0000000000000");
        let sources = [
            ("runtime_jni.rs", include_str!("runtime_jni.rs")),
            ("runtime_guard_jni.rs", include_str!("runtime_guard_jni.rs")),
            (
                "runtime_assets_jni.rs",
                include_str!("runtime_assets_jni.rs"),
            ),
            ("content_jni.rs", include_str!("content_jni.rs")),
            (
                "cached_verdict_jni.rs",
                include_str!("cached_verdict_jni.rs"),
            ),
            ("local_key_jni.rs", include_str!("local_key_jni.rs")),
            ("play_integrity.rs", include_str!("play_integrity.rs")),
            ("evidence_jni.rs", include_str!("evidence_jni.rs")),
        ];
        for (name, source) in sources {
            assert!(
                !source.contains("reject_with_detail"),
                "{name}: detailed rejection variant is back"
            );
            assert!(
                !source.contains(".throw("),
                "{name}: rethrowing a pending exception reveals its cause"
            );
            let lines: Vec<&str> = source.lines().collect();
            for (index, line) in lines.iter().enumerate() {
                if line.contains("throw_new") {
                    let window = lines[index..(index + 4).min(lines.len())].join("\n");
                    assert!(
                        window.contains("OPAQUE_RUNTIME_ERROR"),
                        "{name}: throw_new at line {} is not opaque:\n{window}",
                        index + 1
                    );
                }
            }
        }
    }
}
