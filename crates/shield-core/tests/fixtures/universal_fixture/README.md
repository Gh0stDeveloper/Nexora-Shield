# Universal fixture APK — round 5

Bigger, **eligible** APK for the O1 production lane (`protect`
end-to-end tests), following the round-4 executor fixture's pattern
(`../executor_fixture/`) and extending it: more classes and methods,
own files in `assets/`, and a real foreign `.so` input. Built by
`build_universal_fixture.py` in this directory; do not edit the APK
by hand — change the `.smali` sources, `fixture.c`, the assets or
`build_manifest.py` and rebuild.

## Contents

| File | What it is |
|---|---|
| `universal_fixture.apk` | The fixture (9,879 B, SHA-256 `e72dfeb7dcc0c46b3c4698614d860e5b34e112e32f334b00142998f8f5cebd0c`) |
| `libfixture.so` | The foreign input `.so`, built by the build script (5,408 B, SHA-256 `db15998dc2465d87608a8ef3077b70b7122bb19949801bbaeccb3e509b39be40`) |
| `MainActivity.smali` | Launcher activity (default Application: no `android:name`) |
| `Secrets.smali` | 4 literal `String()` getters (`getApiHost`, `getToken`, `getShieldTag`, `getHello`) |
| `Calc.smali` | 8 pure-int static methods (`add`, `sub`, `mul`, `score`, `clamp`, `maxOf`, `minOf`, `divSafe`) |
| `Maths.smali` | 6 pure-int static methods (`gcd`, `lcm`, `pow2`, `factorial`, `absVal`, `isEven`) |
| `Text.smali` | 4 `String` helpers (`lengthOf`, `concat`, `isEmpty`, `startsWithA`) |
| `Config.smali` | 4 getters, 3 of them literal constant getters (`getRetryCount`, `getTimeoutMs`, `getFeatureFlag`; see "Constant getters" below) |
| `User.smali` | Model class with 2 fields (`name`, `age`) + `getName`, `getAge`, `isAdult` |
| `Store.smali` | Static `count` field + `getCount`, `bump`, `setCount` |
| `Greeter.smali` | `greet` via `StringBuilder` |
| `Version.smali` | 3 getters, 2 of them literal constant getters (`getCode`, `isDebug`; see "Constant getters" below) |
| `assets/universal/config.json` | Own asset (142 B, SHA-256 `9a7415932b02b4b479c553470c09d8a67d89b2317b58a78d61c9bcbd77208941`) |
| `assets/universal/data.bin` | Own asset (128 B, SHA-256 `ee5766511a42ee583e781a2506e135b21877fb86c6f7cde86a425e159d7ced21`) |
| `fixture.c` | Source of the foreign `.so` (3 exported functions, no JNI) |
| `build_universal_fixture.py` | Reproducible build (smali + manifest + NDK + packaging) |
| `build_manifest.py` | Hand-built binary AXML (adapted from round 4) |
| `verify_universal_fixture.py` | Independent checks (run it after a rebuild) |

## Inventory (verified by `verify_universal_fixture.py`)

- Package `dev.nexora.shield.universal`, `minSdk 26`, `targetSdk 34`,
  `versionCode 2`, `versionName 2.0`.
- 5 ZIP entries: `AndroidManifest.xml` (1,624 B, STORED),
  `assets/universal/config.json` (142 B, STORED),
  `assets/universal/data.bin` (128 B, STORED),
  `classes.dex` (4,540 B, DEFLATED),
  `lib/arm64-v8a/libfixture.so` (5,408 B, STORED).
- DEX `037`: 10 classes, 57 `method_ids` (47 defined + 10 framework
  refs), 3 fields, 92 strings, 16 protos, 18 types; `link_size` 0.
- The `.so` is a real ARM aarch64 ELF shared object, compiled with
  the pinned NDK r27d (`aarch64-linux-android26-clang -shared -fPIC
  -O2`), exporting `fixture_add`, `fixture_version`,
  `fixture_marker` and carrying the marker string
  `fixture-native-v1`. It is foreign to the app: no native methods
  in the DEX call it, it registers nothing, and the app never loads
  it — it exists so the protector must pass it through byte-identical.
- No native methods in the DEX, no reflection
  (`reflection=false` in `protect --plan-only`), no `resources.arsc`.

## Eligibility (why this APK, and not Nexora Player)

Eligible: exactly one `lib/<abi>/` entry, for `arm64-v8a` (an
allowed ABI); `reflection=false`; default Application; `minSdk 26`
(the packed DEX loader needs `InMemoryDexClassLoader`, API 26+);
DEX 037, one DEX. `protect --plan-only` reports
`Production ready: true`. Nexora Player 3.0.7 stays the
counter-example (15 `.so` files across arm64-v8a/armeabi-v7a/x86_64,
`reflection=true`, own Application).

## Constant getters (restored in round 5; was a known executor limit)

The first version of this fixture had five literal constant getters
(`Config.getRetryCount/getTimeoutMs/getFeatureFlag`,
`Version.getCode/isDebug`) as 2-instruction `const` + `return`
methods, routed through `Maths.absVal` / `Maths.isEven` instead: on
the pristine round-4 tree the end-to-end run failed closed in
`verify_library` ("compiled native library differs from frozen
ABI/runtime payload") because a `Constant` entry ships as 2–5 bytes
(`Bool` → `[01, 00|01]`, `I32` → `[02, v0..v3]`), and such a short
pattern occurs many times in a 1.6 MB `.so` instead of exactly once
(measured in the isolated round-4 reproduction: `[01, 01]` ×1,376,
`[02, 02, 00, 00, 00]` ×15, `[01, 00]` ×12,665). The round-5
coordinator fixed `verify_library` in
`crates/shield-core/src/integrated_native.rs`: entries whose shipped
bytes are shorter than 8 bytes are exempt from the per-entry
occurrence count (a pattern that short cannot identify content, so
counting it proves nothing either way; the entry is still bound by
the fingerprint marker, which hashes the whole image including every
entry and must occur exactly once). The five getters are direct
`const` + `return` again since that fix, and the e2e
(`tests/universal_fixture_e2e.rs`) now exercises the case end to
end. `Maths.absVal` / `Maths.isEven` remain in the DEX as ordinary
(unreferenced by the getters) methods.

## Rebuild

```sh
python3 build_universal_fixture.py --force
python3 verify_universal_fixture.py
```

The build uses smali 3.0.9 (`--api 24` → DEX 037) from the pinned
jars in `work/nexora-player/round4/tools/smali-3.0.9/`, the Temurin
21 JRE from `work/integ/tools/temurin-21-jdk/`, and the NDK r27d
clang from `work/integ/tools/android-ndk-r27d/`.

## End-to-end test

`tests/universal_fixture_e2e.rs::universal_e2e_fixture_full_cycle`
(gated on `NEXORA_SHIELD_EXECUTOR_E2E=1`, same environment as the
round-4 e2e). It passed on the isolated round-4 tree in 362.69 s.
Run it with a roomy `TMPDIR`: the executor's per-run workspace and
native-build cache live under `temp_dir()`, and this VM's `/tmp` is
a 512 MB tmpfs — with the default `/tmp` the native build fails
with "native compilation failed" once the tmpfs fills (seen twice
in this round; with `TMPDIR` in the workspace the same run gets
past compilation). From `tree/`:

```sh
export PATH="$HOME/.cargo/bin:$PATH"
mkdir -p work/r5-tmp
TMPDIR=$PWD/work/r5-tmp \
ANDROID_NDK_HOME=work/integ/tools/android-ndk-r27d \
NEXORA_SHIELD_NATIVE_SOURCE=tree/ \
NEXORA_SHIELD_SMALI_DIR=work/nexora-player/round4/tools/smali-3.0.9 \
NEXORA_SHIELD_EXECUTOR_E2E=1 \
JAVA_HOME=work/integ/tools/temurin-21-jdk \
NEXORA_SHIELD_JAVA=$JAVA_HOME/bin/java \
cargo test -p nexora-shield-core --test universal_fixture_e2e
```
