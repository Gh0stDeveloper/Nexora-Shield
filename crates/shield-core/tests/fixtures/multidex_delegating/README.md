# Multidex-delegating fixture APK — round 6 (R2)

The R2 verification case (`UNIVERSAL-PLAN.md` §1.6, §2.2): a **multi-DEX
app with its own Application**, built by `build_multidex_fixture.py`
in this directory; do not edit the APK by hand — change the `.smali`
sources, `fixture.c`, the assets or `build_manifest.py` and rebuild.

## Contents

| File | What it is |
|---|---|
| `multidex_delegating.apk` | The fixture (11,408 B, SHA-256 `419f9f7b0821e7bd36b4fbebb6a5359794d226391438998824f084395e40d788`) |
| `libmultidex.so` | The foreign input `.so`, built by the build script (5,408 B, SHA-256 `e7c4f23a95688945eaf9e7a022f66e685a84a54e651744b95f68c47886664202`) |
| `dex1/App.smali` | The app's own Application: records the lifecycle call order (`attachBaseContext;` → `bootstrap;` → `onCreate;`) in a static `StringBuilder` |
| `dex1/MainActivity.smali` | Launcher activity; calls across DEXes (`App`, `Calc`, `Bootstrap`, `Greeter`, `Store`); `describe()` builds its string via `StringBuilder`, NOT a literal-only getter — see the R6.3 #4 note in `TEST_LOG-round6-draft.md` |
| `dex1/Calc.smali` | 8 pure-int static methods (`add`, `sub`, `mul`, `score`, `clamp`, `maxOf`, `minOf`, `divSafe`) |
| `dex1/Secrets.smali` | 2 literal `String()` getters (`getApiHost`, `getToken`) |
| `dex1/Version.smali` | 3 getters, 2 of them literal constant getters (`getCode`, `isDebug`) |
| `dex2/Bootstrap.smali` | `init(Context)` (records `bootstrap;` back into `App`) + `version()` constant getter |
| `dex2/Maths.smali` | 6 pure-int static methods (`gcd`, `lcm`, `pow2`, `factorial`, `absVal`, `isEven`) |
| `dex2/Text.smali` | 4 `String` helpers (`lengthOf`, `combine`, `blank`, `startsWithA`) — `combine`/`blank` deliberately avoid colliding with `java.lang.String` methods, see the note at the top of the file |
| `dex2/Store.smali` | Static `count` field + `getCount`, `bump`, `setCount` |
| `dex3/Config.smali` | 3 literal constant getters (`getRetryCount`, `getTimeoutMs`, `getFeatureFlag`) |
| `dex3/Greeter.smali` | `greet` via `StringBuilder` (`hello-multidex`) |
| `dex3/User.smali` | Model class with 2 fields (`name`, `age`) + `getName`, `getAge`, `isAdult` |
| `assets/multidex/config.json` | Own asset (128 B, SHA-256 `f65ed0d977fa0568ec48472a57d596bed044de3aa68b3c20728ef46e028900f5`) — values deliberately avoid renamed member names: the O.1.3 text gate matches member names as plain substrings, so `"version"` and `"multidex"` (which contain `version` and `mul`) failed the transform; see TEST_LOG R6.3 #14 |
| `assets/multidex/data.bin` | Own asset (128 B, SHA-256 `471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5`) |
| `fixture.c` | Source of the foreign `.so` (3 exported functions, no JNI) |
| `build_multidex_fixture.py` | Reproducible build (smali + manifest + NDK + packaging) |
| `build_manifest.py` | Hand-built binary AXML (package, minSdk 26, `android:name=".App"`) |
| `verify_multidex_fixture.py` | Independent checks (run it after a rebuild) |

## Inventory (verified by `verify_multidex_fixture.py`, 49 checks)

- Package `dev.nexora.shield.multidex`, `minSdk 26`, `targetSdk 34`,
  `versionCode 3`, `versionName 3.0`, own Application `.App`.
- 8 ZIP entries: `AndroidManifest.xml` (1,660 B, STORED),
  `assets/multidex/config.json` (128 B, STORED),
  `assets/multidex/data.bin` (128 B, STORED),
  `classes.dex` (3,204 B, DEFLATED), `classes2.dex` (2,216 B, DEFLATED),
  `classes3.dex` (1,444 B, DEFLATED),
  `lib/arm64-v8a/libmultidex.so` (5,408 B, STORED).
- DEX `037`, three units, deliberately unequal sizes
  (3,204 > 2,192 > 1,444 B): **12 classes, 56 defined methods**
  (27 + 19 + 10), `method_ids` 42 + 25 + 14, fields 1 + 1 + 2,
  strings 65 + 46 + 28; `link_size` 0 in all three.
- Cross-DEX calls in both directions: `App` (DEX1) → `Bootstrap.init`
  (DEX2) from `attachBaseContext` and → `Greeter.greet` (DEX3) from
  `onCreate`; `Bootstrap` (DEX2) → `App.record` (DEX1);
  `MainActivity` (DEX1) → `Bootstrap`, `Greeter`, `Store` (DEX2).
  No `Class.forName` anywhere in the fixture's own code — the
  delegation is the stub's job, never the app's.
- The `.so` is a real ARM aarch64 ELF shared object, compiled with
  the pinned NDK r27d (`aarch64-linux-android26-clang -shared -fPIC
  -O2`), exporting `multidex_add`, `multidex_version`,
  `multidex_marker` and carrying the marker string
  `multidex-native-v1`. It is foreign to the app: no native methods
  in any DEX call it, it registers nothing, and the app never loads
  it — it exists so the protector must pass it through byte-identical
  (the round-5 passthrough case, re-verified on a multi-DEX input).
- No native methods in any DEX, no reflection
  (`reflection=false` in `protect --plan-only`), no `resources.arsc`.

## Eligibility (why this APK is the R2 case, and why it is not eligible yet)

Eligible on every dimension except one: 3 DEXes without reflection
(already allowed), `minSdk 26`, one `lib/<abi>/` entry for `arm64-v8a`
(an allowed ABI), no native methods, no reflection. The single
blocker was the own Application — until R2 landed during round 6
(snapshot frozen 2026-12-03 ~23:28 UTC): the gate now accepts a
custom Application when the preflight proves it delegatable, and
`protect --plan-only` reports `Production ready: true` (verified
with the snapshot CLI). Before R2 it reported
`Production ready: false` with the exact reason

> `input APK uses a custom Application '.App'; the O1 lane requires
> the default Application (custom Application startup requires an
> early-entry binder)`

`verify_multidex_fixture.py` pins both outcomes: it passes with
`Production ready: true` once R2 lands, and passed before that with
the exact pre-R2 reason printed. The end-to-end test
(`tests/multidex_delegating_e2e.rs`) asserts the full cycle.

## Rebuild

```sh
python3 build_multidex_fixture.py --force
python3 verify_multidex_fixture.py
```

The build uses smali 3.0.9 (`--api 24` → DEX 037) from the pinned
jars in `work/nexora-player/round4/tools/smali-3.0.9/`, the Temurin
21 JRE from `work/integ/tools/temurin-21-jdk/`, and the NDK r27d
clang from `work/integ/tools/android-ndk-r27d/`.

## End-to-end test

`tests/multidex_delegating_e2e.rs` (gated on
`NEXORA_SHIELD_EXECUTOR_E2E=1`, same environment as the round-5
e2e). It asserts the full cycle over this fixture — 3 packed `.dat`
assets, no `classes*.dex` visible, stub DEX with `PackedApplication`
delegating to the real Application, manifest pointing at the stub,
runtime `.so` per input ABI, foreign `.so` byte-identical, own
assets byte-identical, no key markers — plus the Nexora Player
status test (`multidex_e2e_nexora_player_status`, gated on
`NEXORA_SHIELD_REAL_DEX`). Run it with a roomy `TMPDIR`
(`TMPDIR=$PWD/work/r6-tmp`): the executor's per-run workspace and
native-build cache live under `temp_dir()`, and this VM's `/tmp` is
a 512 MB tmpfs — with the default `/tmp` the native build fails
with "native compilation failed" once the tmpfs fills (seen in
round 5; with `TMPDIR` in the workspace the same run gets past
compilation). From `tree/`:

```sh
export PATH="$HOME/.cargo/bin:$PATH"
mkdir -p ../work/r6-tmp
TMPDIR=$HOME/workspace/nexora-shield-o1-protect/work/r6-tmp \
ANDROID_NDK_HOME=$HOME/workspace/nexora-shield-o1-protect/work/integ/tools/android-ndk-r27d \
NEXORA_SHIELD_NATIVE_SOURCE=$HOME/workspace/nexora-shield-o1-protect/tree/ \
NEXORA_SHIELD_SMALI_DIR=$HOME/workspace/nexora-shield-o1-protect/work/nexora-player/round4/tools/smali-3.0.9 \
NEXORA_SHIELD_EXECUTOR_E2E=1 \
NEXORA_SHIELD_REAL_DEX=$HOME/workspace/nexora-batch13/verify/NexoraPlayer-3.0.7-build-40.apk \
JAVA_HOME=$HOME/workspace/nexora-shield-o1-protect/work/integ/tools/temurin-21-jdk \
NEXORA_SHIELD_JAVA=$HOME/workspace/nexora-shield-o1-protect/work/integ/tools/temurin-21-jdk/bin/java \
cargo test --locked -p nexora-shield-core --test multidex_delegating_e2e
```
