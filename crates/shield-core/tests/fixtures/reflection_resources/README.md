# Reflection/resources fixture APK — round 7 (R3/R4)

The R3/R4 verification case (`UNIVERSAL-PLAN.md` §1.7, §1.8, §2.3,
§2.4): a **2-DEX app with real reflection over its own classes and
with resources that reference its own classes**, built by
`build_reflection_resources_fixture.py` in this directory; do not
edit the APK by hand — change the `.smali` sources, `fixture.c`,
the assets, the `res/` files or `build_manifest.py` and rebuild.

## Contents

| File | What it is |
|---|---|
| `reflection_resources.apk` | The fixture (12,964 B, SHA-256 `781cd15014e3c055ce1a421e52b2528001a69f8b2304a84a13aa223f6ca4b186`) |
| `libreflect.so` | The foreign input `.so`, built by the build script (5,504 B, SHA-256 `bff5912f92225eed91f5c64671172b5d98a9981800bb452b4a5cca8cc05eb55e`) |
| `dex1/ReflectApp.smali` | The app's own Application: records the lifecycle call order (`attachBaseContext;` → `onCreate;`) and calls both reflection paths from `onCreate` |
| `dex1/ReflectActivity.smali` | Launcher activity; calls both reflection paths, `Calc.addNums`, `Secrets.getApiHost`; `describe()` builds its string via `StringBuilder`, NOT a literal-only getter — see the R6.3 #4 note in `TEST_LOG.md` |
| `dex1/ReflectService.smali` | The app's own Service (`onCreate` calls across DEXes into `Store.bumpTally`, `onBind` returns null) |
| `dex1/Reflector.smali` | THE reflection call sites: `resolveByName` (literal `Class.forName` + `getMethod`) and `resolveByConcat` (class name built by traceable concatenation, then `Class.forName` + `getMethod`) |
| `dex1/Calc.smali` | 4 pure-int static methods (`addNums`, `subNums`, `mulNums`, `clampNums`) — renamable filler |
| `dex1/Secrets.smali` | 2 literal `String()` getters (`getApiHost`, `getToken`) |
| `dex2/ReflectTarget.smali` | THE reflected class: `greet()` and `compute(I)I`, also a `View` subclass referenced from the layout |
| `dex2/Widget.smali` | `View` subclass referenced ONLY from the layout — never reflected, so the rename renames it and the layout must be re-pointed (R4) |
| `dex2/Store.smali` | Static `tallyValue` field + `tally`, `bumpTally`, `setTally` |
| `dex2/Config.smali` | 3 literal constant getters (`getRetryCount`, `getTimeoutMs`, `getFeatureFlag`) |
| `res/layout/reflect_main.xml` | Own layout (970 B, SHA-256 `79a21504ef2db99b62ee54a8b234c6b78cdbc5e31a5cdf6f63c2bb53fd6f1d82`): names `ReflectTarget` (reflected, NOT renamed — stays) and `Widget` (renamed — must be re-pointed) |
| `res/values/strings.xml` | Own strings (852 B, SHA-256 `77db0d1fc437b58c11b5d3814644cc91ff10d49f5e9fda6216e98cfc71ab0563`): `target_class` names ReflectTarget, `widget_class` names Widget |
| `assets/reflect/config.json` | Own asset (75 B, SHA-256 `e96d0d7645c6679b233369521772e87bff06ce97223e5007b2825984a2f01a40`) — values deliberately avoid renamed member names (O.1.3 text gate) |
| `assets/reflect/data.bin` | Own asset (128 B, SHA-256 `471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5`) |
| `fixture.c` | Source of the foreign `.so` (3 exported functions, no JNI) |
| `build_reflection_resources_fixture.py` | Reproducible build (smali + manifest + NDK + packaging) |
| `build_manifest.py` | Hand-built binary AXML (package, minSdk 26, `android:name=".ReflectApp"`, activity + service) |
| `verify_reflection_resources_fixture.py` | Independent checks (run it after a rebuild) |

## Inventory (verified by `verify_reflection_resources_fixture.py`, 46 checks)

- Package `dev.nexora.shield.reflect`, `minSdk 26`, `targetSdk 34`,
  `versionCode 1`, `versionName 1.0`, own Application `.ReflectApp`,
  launcher `.ReflectActivity`, service `.ReflectService`
  (`exported=false`).
- 8 ZIP entries: `AndroidManifest.xml` (1,852 B, STORED),
  `assets/reflect/config.json` (75 B, STORED),
  `assets/reflect/data.bin` (128 B, STORED),
  `classes.dex` (3,620 B, DEFLATED), `classes2.dex` (1,968 B, DEFLATED),
  `lib/arm64-v8a/libreflect.so` (5,504 B, STORED),
  `res/layout/reflect_main.xml` (970 B, STORED),
  `res/values/strings.xml` (852 B, STORED).
- DEX `037`, two units, deliberately unequal sizes
  (3,620 > 1,968 B): **10 classes, 38 defined methods**
  (23 + 15), `method_ids` 40 + 21, fields 2 + 1,
  strings 72 + 38; `link_size` 0 in both.
- Reflection: `Class.forName` + `getMethod` in DEX1 only, target in
  DEX2 (`ReflectTarget.greet` / `ReflectTarget.compute`) — cross-DEX
  reflection. Literal path: one 39-char const-string
  (`dev.nexora.shield.reflect.ReflectTarget`). Concatenation path:
  two fragments (37 + 2 chars) joined via `StringBuilder`. All three
  strings sit outside the string encoder's 4..=32 range, so they
  survive intact in the unpacked DEX by the encoder's own rule; the
  method-name literals (`greet`, `compute`) survive because they are
  also method names. NO unresolvable reflection in this fixture —
  that case belongs in analyst A's unit test, not here.
- Cross-DEX calls: `ReflectApp` (DEX1) → `Reflector` (DEX1) →
  `ReflectTarget` (DEX2, reflective); `ReflectService` (DEX1) →
  `Store.bumpTally` (DEX2); `ReflectActivity` (DEX1) → `Calc`,
  `Secrets` (DEX1).
- The `.so` is a real ARM aarch64 ELF shared object, compiled with
  the pinned NDK r27d (`aarch64-linux-android26-clang -shared -fPIC
  -O2`), exporting `reflect_add`, `reflect_version`,
  `reflect_marker` and carrying the marker string
  `reflect-native-v1`. It is foreign to the app: no native methods
  in any DEX call it, it registers nothing, and the app never loads
  it — it exists so the protector must pass it through byte-identical
  (the round-5 passthrough case, re-verified on a reflective input).
- No native methods in any DEX. No `resources.arsc` (the `res/`
  files are plain-text XML by design — the protector copies `res/`
  through and the O.1.3 text gate scans it).

## Eligibility (why this APK is the R3/R4 case, and why it is not eligible yet)

Eligible on every dimension except two: 2 DEXes, `minSdk 26`, one
`lib/<abi>/` entry for `arm64-v8a` (an allowed ABI), no native
methods, own Application proven delegatable since R2. The two
blockers are the R3/R4 work itself:

1. **R3 — cross-DEX reflection.** Until the reflection allowlist
   lands, the gate rejects the fixture with the exact reason

   > `input APK has cross-DEX reflection risk (reflection detected
   > in a multidex APK); the O1 lane cannot protect reflective call
   > sites`

   and `protect --plan-only` reports `Production ready: false`
   (verified with the round-6 snapshot CLI).
2. **R4 — linked-resource rewrite.** Even after R3, `protect` must
   re-point the renamed `Widget` reference in `res/layout/` and
   `res/values/`; without that rewrite the O.1.3 text gate fails
   the whole protect with `external Android binding in
   res/layout/reflect_main.xml needs a keep rule or linked resource
   rewrite`. The `ReflectTarget` references stay byte-identical
   (the class is not renamed).

`verify_reflection_resources_fixture.py` pins the plan-only outcome
for blocker 1: it passes with `Production ready: true` once R3
lands, and passed before that with the exact pre-R3 reason printed.
The end-to-end test (`tests/reflection_resources_e2e.rs`) asserts
the full cycle once both land.

## Rebuild

```sh
python3 build_reflection_resources_fixture.py --force
python3 verify_reflection_resources_fixture.py
```

The build uses smali 3.0.9 (`--api 24` → DEX 037) from the pinned
jars in `work/nexora-player/round4/tools/smali-3.0.9/`, the Temurin
21 JRE from `work/integ/tools/temurin-21-jdk/`, and the NDK r27d
clang from `work/integ/tools/android-ndk-r27d/`. The scripts resolve
the project root by walking up from the fixture directory, so they
work both from `tree/` and from a frozen snapshot copy.

## End-to-end test

`tests/reflection_resources_e2e.rs` (gated on
`NEXORA_SHIELD_EXECUTOR_E2E=1`, same environment as the round-5/6
e2e). It asserts the full cycle over this fixture — reflected
symbols unrenamed with their strings intact, resources intact
except re-pointed class names, manifest consistent, both DEXes
obfuscated and hidden as `.dat`, foreign `.so` byte-identical,
runtime `.so` per input ABI, no key markers — plus the Nexora
Player status test (`reflection_resources_e2e_nexora_player_status`,
gated on `NEXORA_SHIELD_REAL_DEX`). Run it with a roomy `TMPDIR`
(`TMPDIR=$PWD/work/r7-tmp`): the executor's per-run workspace and
native-build cache live under `temp_dir()`, and this VM's `/tmp` is
a 512 MB tmpfs — with the default `/tmp` the native build fails
with "native compilation failed" once the tmpfs fills (seen in
round 5; with `TMPDIR` in the workspace the same run gets past
compilation). From the tree (or a snapshot — point
`NEXORA_SHIELD_NATIVE_SOURCE` at the directory you run from):

```sh
export PATH="$HOME/.cargo/bin:$PATH"
mkdir -p ../work/r7-tmp
TMPDIR=$HOME/workspace/nexora-shield-o1-protect/work/r7-tmp \
ANDROID_NDK_HOME=$HOME/workspace/nexora-shield-o1-protect/work/integ/tools/android-ndk-r27d \
NEXORA_SHIELD_NATIVE_SOURCE=$HOME/workspace/nexora-shield-o1-protect/tree/ \
NEXORA_SHIELD_SMALI_DIR=$HOME/workspace/nexora-shield-o1-protect/work/nexora-player/round4/tools/smali-3.0.9 \
NEXORA_SHIELD_EXECUTOR_E2E=1 \
NEXORA_SHIELD_REAL_DEX=$HOME/workspace/nexora-batch13/verify/NexoraPlayer-3.0.7-build-40.apk \
JAVA_HOME=$HOME/workspace/nexora-shield-o1-protect/work/integ/tools/temurin-21-jdk \
NEXORA_SHIELD_JAVA=$HOME/workspace/nexora-shield-o1-protect/work/integ/tools/temurin-21-jdk/bin/java \
cargo test --locked -p nexora-shield-core --test reflection_resources_e2e
```
