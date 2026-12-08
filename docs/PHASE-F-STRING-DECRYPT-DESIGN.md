# Phase F task 3 — lazy AEAD string decrypt: DESIGN ONLY (not implemented)

> **Status: design document / follow-up. No code in this design is
> implemented.** Phase F task 3 shipped design (b) — extended honest
> encoding (see `crates/shield-dex/src/strings.rs` and
> `work/round11/phase-f/PHASE-F-NOTES.md`, "Tarea 3"). This document
> records design (a) from `PLAN-F-IMPLEMENTATION.md` §6.3 so it can
> be implemented later as its own sub-phase, after a runtime-side
> design review. The evidence field `string_aead_deferred: true`
> in `DexTransformReport` records that this cut was taken.

## 1. What design (a) would add

Today a `const-string` site whose literal is encoded is rewritten
to straight-line inline decode (`flow.rs`): allocate `char[]`, XOR
each stored unit with a public key byte emitted as `const/16`,
call `String.<init>([C)V`. The key is visible in the DEX by
design — that is encoding, not encryption, and the report says
`string_protection: "encoding-only"`.

Design (a) replaces the inline XOR with a call to a native
decryptor: the literal stays AEAD ciphertext (per-string nonce +
tag) in the string table until first use, and a new JNI entry
decrypts it on demand. The security gain over encoding is real
but narrow: strings stay ciphertext in a dumped decrypted DEX
until used. It is **not** a substitute for the whole-DEX seal,
which already hides every string at rest in the shipped APK.

## 2. Helper class shape in the stub DEX

The stub DEX today contains five classes (generated in
`crates/shield-core/src/packer.rs` / `runtime_smali.rs`):
`Ldev/nexora/shield/NativeShield;` (native facade),
`Ldev/nexora/shield/NexoraProvider;` (guard provider),
`Ldev/nexora/shield/PackedApplication;` (stub Application),
`Ldev/nexora/shield/PackedComponentFactory;` (API 28+
component instantiation) and `Ldev/nexora/shield/PackedDexLoader;`
(dex delivery). None decrypts strings.

Design (a) adds a sixth, deliberately minimal helper:

```smali
.class public final Ldev/nexora/shield/StringDecryptor;
.super Ljava/lang/Object;

# private static native String nDecrypt([B[B)Ljava/lang/String;
#   (ciphertext-with-nonce-and-tag, per-string key material id)
# private static native void nInitStrings()V   (derives + installs keys)
```

Two candidate shapes:

- **(a1) One native method on the new helper class.**
  `StringDecryptor.nDecrypt(byte[] ct, byte[] aad)` where `aad`
  binds the string index / class owner so ciphertext cannot be
  transplanted between slots. The flow emitter replaces each
  encoded `const-string` with
  `const-string ct` (the ciphertext bytes as a string-table
  entry, loaded verbatim) + `invoke-static nDecrypt` +
  `move-result-object`. Table growth: none (ciphertext reuses the
  literal's own slot, same trick as encoding today).
- **(a2) A method on the existing `NativeShield` facade.**
  Fewer new classes, but `NativeShield` is the guard/content
  surface; mixing a hot string path into it widens its audit
  surface. Prefer (a1): a dedicated class can be excluded from
  renaming/verification independently and its `<clinit>` kept
  trivial.

Whichever shape is chosen, the helper must be reachable from the
packed DEX's class loader: rewritten packed code calls it, so it
must be visible to the packed loader (stub DEX is the parent —
`PackedDexLoader`'s parent chain already reaches stub classes,
as `PackedComponentFactory` relies on).

## 3. New RegisterNatives entry

`crates/shield-native/src/jni_onload.rs` registers the runtime
surface explicitly via `RegisterNatives` against
`Ldev/nexora/shield/NativeShield;` (class name XOR-obfuscated in
the `.so`, decoded only inside `JNI_OnLoad`). The Android table
(`runtime_jni.rs::android_registrations`) today carries, in
order: `nBind`, `nOpenAsset`, `nStart`, `nOpenPackedDex`,
`nExportRevealedImage`, `nImportRevealedImage`, `nString`,
`nInt`, `nConstant`, … (12 natives; the `symbols` contract test
in `jni_onload` fails if a (name, signature) pair drifts).

Design (a) adds, for shape (a1), a **second** `RegisterNatives`
target class (`StringDecryptor`) — `JNI_OnLoad` would need a
second `FindClass` + table, or the helper's natives ride on
`NativeShield` (shape a2) to reuse the single registration path.
That trade-off (new class vs wider facade) is part of the design
review; do not decide it inside a string-encoding task.

The `.dynsym` invariant from Phase C task 2 (only `JNI_OnLoad`
exported; everything else via `RegisterNatives`) is preserved by
either shape.

## 4. Key-lifetime contract — EXPLICIT DECISION REQUIRED

This is the gating architectural change, and it must be decided
explicitly before any implementation:

Today (`crates/shield-native/src/content_decrypt.rs`, module
header): *"The root and every per-unit key live in `Zeroizing`
buffers that are dropped (zeroed) when the open returns; **no
key is cached**, no key is written to disk, no key is logged,
and no key crosses to Java — only the decrypted DEX bytes cross
the JNI boundary."*

A lazy per-string decryptor callable from arbitrary packed code
needs key material (the content root, or per-string derived keys)
**held in native memory for the process lifetime**. That
directly contradicts the "no key is cached" invariant above.
Stating it plainly:

- **What changes:** a process-lifetime key store in native
  memory (zeroized only at process exit / explicit teardown),
  derived at first use from the same three ingredients as
  `derive_content_root` (certificate SHA-256 passed by the stub,
  per-build constants read back from the runtime image, build
  identity).
- **What does not change:** no key bytes ever cross to Java;
  only ciphertext (`byte[]`) crosses in, plaintext `String`
  crosses out. The generic-error discipline (one
  indistinguishable failure message) should carry over.
- **The decision needed:** Pedro (product owner) must explicitly
  accept a process-lifetime native key, knowing a memory dump of
  a running protected process can recover it — the same exposure
  the decrypted DEX bytes already have once loaded, but a
  *stronger* statement than today's invariant, which exists
  precisely to bound that exposure per open. This document
  recommends recording that decision (date, scope, rationale)
  in `content_decrypt.rs`'s header and in the Phase notes before
  code is written. **Do not implement (a) under the current
  invariant.**

Per-string key schedule (sketch, for the review): derive one
string root via HKDF from the content root with a distinct
info label (`nexora-string-v1`); per string, key =
HKDF(string-root, u32 string index LE || owner class descriptor)
or AEAD with the string root and a per-string nonce stored
beside the ciphertext. Either way the nonce/tag layout must be
fixed before the emitter side is written.

## 5. `<clinit>` ordering proof plan

Strings are needed during class loading and `<clinit>`, which
can run before `PackedApplication` finishes initialising the
runtime. A lazy decryptor must therefore be callable from the
first class the loader defines. Today the boot order is:
stub Application `attachBaseContext` → `System.loadLibrary` →
`NativeShield.<clinit>` → `nBind(cert)` → packed DEX opened via
`nOpenPackedDex` → loader installed → components instantiated
(framework creates the Application first, then components).

Open questions the proof must close, in order:

1. **Registration before first packed class.** `JNI_OnLoad`
   runs at `loadLibrary` time, before any packed class loads —
   so `RegisterNatives` for the decryptor can complete there.
   But key derivation needs the certificate lineage + image
   constants: are both available inside `JNI_OnLoad`, or only
   after `nBind` (which receives the cert from the stub)?
   If only after `nBind`, the decryptor needs a lazy
   derive-on-first-use path guarded by the same lock discipline
   as the content open, with the poison flag
   (`content_derivation_poisoned`) consulted identically.
2. **First-use during `<clinit>` of a packed class loaded by
   `PackedComponentFactory`.** The factory loads the component
   class from the packed loader; its `<clinit>` may immediately
   call the decryptor. Proof: a fixture whose launcher Activity
   `<clinit>` (or static initializer field) is an encoded
   string, booted on both loader legs (§6), asserting the value
   and no `UnsatisfiedLinkError` / deadlock (JNI attach state
   during class loading is same-thread; no re-entrancy into the
   loader lock may be introduced).
3. **Failure mode.** If derivation fails (wrong cert, poisoned),
   the decryptor must fail with the same generic error shape as
   the content open — never a partial plaintext, never a
   distinguishable oracle.

## 6. Loader-leg matrix

Delivery today (`crates/shield-core/src/runtime_assets.rs`):
`InMemoryDexClassLoader` on API 26+, on-disk loader on API
24–25. (`PLAN-F-IMPLEMENTATION.md` §6.2 says "in-memory API 28+ /
on-disk API 24–27" — the code's 26+/24–25 split is authoritative;
the discrepancy is noted here so the follow-up reconciles it.)

| Leg | API | Decryptor visibility | Ordering risk |
|---|---|---|---|
| In-memory | 26+ | Stub DEX is parent of packed loader; helper reachable | Lowest: bytes never touch disk; `<clinit>` path identical |
| On-disk | 24–25 | Same parent chain, but the packed DEX is written to a file first (`DexClassLoader` optimized path) | The on-disk leg writes decrypted DEX bytes to app storage — the same exposure today's seal accepts; string ciphertext in that file is still ciphertext, which is the one place (a) beats encoding |

Both legs must boot the §5 fixture before (a) is called done.
`PackedComponentFactory` only exists on API 28+, so on 24–27 the
framework instantiates components through the base loader +
`attachBaseContext` swap — the proof fixture must cover that
path too, not just the factory path.

## 7. What was shipped instead (Phase F task 3)

Design (b): extended encoding. Cap raised 32 → 128 UTF-16 units
(measured knee on both real targets), encoded values written
through the emitter rename path (any length), non-ASCII covered
by UTF-16-unit XOR with a written MUTF-8-safety proof, exclusion
oracle (reflection naming / resource names / manifest actions /
authorities / descriptors) enforced and tested, evidence still
`string_protection: "encoding-only"` plus
`string_aead_deferred: true` and per-reason skip counts. Design
(c) (load-time string-table decrypt) remains rejected per
PLAN-F §6.3: near-zero gain over the whole-DEX AEAD seal.

## 8. Follow-up checklist (not Phase F)

1. Explicit key-lifetime decision (§4), recorded in
   `content_decrypt.rs` header + Phase notes.
2. Shape decision (a1) vs (a2) (§2/§3) with the `symbols`
   contract test updated in the same change.
3. Per-string AEAD layout (nonce/tag/AAD binding) fixed on
   paper, emitter + native agreed byte-for-byte.
4. `<clinit>` ordering proof (§5) on both loader legs (§6),
   including the pre-factory API 24–27 instantiation path.
5. Re-measure criterion 2 as *encrypted* strings only after
   1–4 land; until then it counts *encoded* strings.
