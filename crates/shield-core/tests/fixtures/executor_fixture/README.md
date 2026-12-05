# Executor fixture APK — round 4

Small, **eligible** APK for the O1 production lane (`protect` end-to-end
tests). Built by `work/nexora-player/round4/build_fixture.py`; do not edit
the APK by hand — change the `.smali` sources or `build_manifest.py`
and rebuild.

## Contents

| File | What it is |
|---|---|
| `executor_fixture.apk` | The fixture (2,560 B, SHA-256 `96285c1e7e920b965aa40d80264d1e862bf25948a9c0a6d41be9c62f84afbcdf`) |
| `MainActivity.smali` | Launcher activity (default Application: no `android:name`) |
| `Secrets.smali` | 3 literal `String()` getters (`getApiHost`, `getWelcome`, `getTokenLabel`) |
| `Calc.smali` | 4 pure-int static methods (`add`, `mul`, `score`, `clamp`) |

## Inventory (verified by `round4/verify_fixture.py`)

- Package `dev.nexora.shield.fixture`, `minSdk 26`, `targetSdk 34`,
  `versionCode 1`, `versionName 1.0`. Round 4 raised minSdk from 24 to
  26: the packed DEX loader used `InMemoryDexClassLoader` (API 26+)
  only, so the executor refused packing below 26. Round 10 phase E
  added the on-disk loader for API 24–25 (Standard/Custom only), so
  the minSdk 24/25 variants live in `../minsdk24_fixture/`.
- 2 ZIP entries: `AndroidManifest.xml` (binary AXML, 1,600 B, STORED),
  `classes.dex` (1,468 B, DEFLATED).
- DEX `037`: 3 classes, 14 methods (11 defined + 3 framework refs),
  0 fields, 28 strings, 5 protos, 9 types; `link_size` 0.
- No `lib/` entries, no native methods, no reflection
  (`reflection=false` in `protect --plan-only`), no `resources.arsc`.

## Eligibility (why this APK, and not Nexora Player)

Eligible: no `.so` in the input, only arm64/x86_64-or-no-native,
`reflection=false`, default Application, `minSdk >= 26` (the packed
DEX loader needs API 26+; the production signing policy requires
`>= 24`), DEX 037, one DEX.
Nexora Player 3.0.7 is the counter-example: 15 `.so` files across
arm64-v8a/armeabi-v7a/x86_64, `reflection=true`, 20 native methods,
own Application — the executor must reject it fail-closed.

## Rebuild

```sh
python3 work/nexora-player/round4/build_fixture.py --force
python3 work/nexora-player/round4/verify_fixture.py
```

The build uses smali 3.0.9 (`--api 24` → DEX 037) from the pinned jars
in `round4/tools/smali-3.0.9/` and the Temurin 21 JRE from round 3.
The manifest is hand-built binary AXML (`round4/build_manifest.py`).
