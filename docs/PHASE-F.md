# Phase F — Native Shield

## Objective

Phase F introduces a small, reproducible and auditable native runtime for Android. It does not move the entire protection system into native code. The native layer is deliberately limited to security-sensitive primitives and a minimal JNI contract.

## F.1 — Runtime crate/library

`nexora-shield-native` is a workspace crate that builds as both `rlib` and `cdylib`.

It exposes a stable runtime API version and a portable descriptor used by tests and future Android integration.

## F.2 — JNI boundary

The JNI surface is intentionally minimal and dependency-free:

- `nativeRuntimeApiVersion`;
- `nativeAbiCode`.

The boundary uses only FFI-safe raw opaque JNI handles and primitive return types. It never dereferences JNI pointers. Rust's `unsafe_code` lint also covers symbol-export attributes such as `#[no_mangle]`, so the native crate uses `deny(unsafe_code)` globally with narrow per-function lint exceptions. The native runtime contains exactly seven intentional, documented `unsafe { ... }` blocks: six in the ptrace double-attach collector (`runtime_guard_jni.rs`, anti-debug evidence) and the immediate `_exit(1)` after the wipe (`memory_guard.rs`, silent termination with no cleanup handlers or memory dump). CI pins those seven exact sites in an allowlist and rejects any other unsafe block, or any change to those exact lines, in the native source.

## F.3 / F.4 — arm64-v8a and x86_64

These are the primary Android ABIs.

The repository includes `scripts/build-native-android.sh`, which performs actual release linking for:

- `aarch64-linux-android` → `arm64-v8a`;
- `x86_64-linux-android` → `x86_64`.

The minimum Android API is 24 unless explicitly overridden for a controlled build.

## F.5 — Additional ABI policy

32-bit ABIs are not enabled by default.

`AbiPolicy` requires both explicit 32-bit opt-in and explicit inclusion of the additional ABI. This prevents accidental expansion of the native attack and compatibility surface.

## F.6 — Native integrity helpers

`NativeRegion` and `NativeDigest` provide SHA-256 region fingerprints and constant-time digest comparison. They operate on supplied bytes and do not perform unsafe process-memory scanning.

## F.7 — Generated native data

`GeneratedNativeData` derives deterministic per-build data from build identity, a private generation seed and a versioned domain separator. The seed itself is not stored in the generated data.

## F.8 — Hardening compiler flags

Android targets use PIC, RELRO, immediate binding/NOW, section garbage collection, archive-symbol hiding, symbol stripping and a disabled ELF build-id for reproducibility.

CI inspects the produced ELF files and verifies the relevant hardening properties.

## F.9 — Symbol minimization

The required public native surface contains only the two JNI entry points defined by `REQUIRED_JNI_EXPORTS`.

CI checks that both are exported and rejects leaked Rust-mangled symbols.

## F.10 — Native fuzz/tests

The native crate includes unit/regression tests, deterministic mutation fuzz-smoke, generated-data stability fuzz-smoke, variable-length integrity stress tests, real Android cross-builds, ELF inspection and byte-for-byte reproducibility rebuild checks.

## Security boundary

Native code raises reverse-engineering and tampering cost but is not assumed to be unbreakable. It remains one layer in Nexora Shield's defense-in-depth model.

No destructive anti-analysis behavior is implemented.


## Closure

Phase F was closed by GitHub Actions run **#425** (ID `37562726466`).

The run validated the complete workspace quality/security matrix plus:

- Phase F host tests and deterministic fuzz-smoke;
- Rust 1.81 MSRV;
- pinned Android NDK cross-linking for arm64-v8a and x86_64;
- ELF architecture;
- GNU RELRO;
- immediate binding / NOW;
- disabled ELF build-id;
- exactly the required JNI dynamic exports;
- absence of leaked Rust-mangled dynamic exports;
- byte-for-byte reproducibility across a clean rebuild.

No known critical Phase F error remains at closure.
