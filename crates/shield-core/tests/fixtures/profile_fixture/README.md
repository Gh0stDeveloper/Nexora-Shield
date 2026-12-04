# Profile fixture APK — round 8, fase 4 (user-selectable profiles, G1/O.5)

The R5 verification case (`UNIVERSAL-PLAN.md` §R5): a **single-DEX
app with NO custom Application**, built by
`build_profile_fixture.py` in this directory; do not edit the APK
by hand — change the `.smali` sources, the `res/` files or
`build_manifest.py` and rebuild.

## Why this fixture exists

Every other fixture in the tree carries a custom Application, and
the guard's manifest audit (`android_manifest_guard.rs`,
`audit_process_contract`) only vouches for the Shield stub
Application: any other `android:name` on `<application>` fails
closed with "custom Application ... is not the Shield stub
Application". On the packed lane that never fires — the stub is
installed before the guard binds. On the unpacked lane (the
DEX-only / Standard profile: DEXes stay visible, no packer, no
stub) there is no stub to install, so a custom-Application app
can never take the unpacked lane today. This fixture uses the
DEFAULT Application (`android.app.Application`, no `android:name`
at all), so it is the only input the DEX-only profile can protect
— the unpacked-lane test input. See `work/round8/REPORT-D.md` §2
for the full finding, including the fail-closed pin test that
keeps the custom-Application refusal visible.

## Contents

| File | What it is |
|---|---|
| `profile_fixture.apk` | The fixture (built by `build_profile_fixture.py`) |
| `dex/ProfileActivity.smali` | Launcher activity; calls `Calc.addNums`, `Secrets.getApiHost`, `Store.bumpTally`; `describe()` builds its string via `StringBuilder` |
| `dex/Calc.smali` | 4 pure-int static methods (`addNums`, `subNums`, `mulNums`, `clampNums`) — renamable filler, VM-eligible |
| `dex/Secrets.smali` | 2 literal `String()` getters (`getApiHost`, `getToken`) |
| `dex/Widget.smali` | `View` subclass referenced ONLY from the layout — never reflected, so the rename renames it and the layout must be re-pointed (R4) |
| `dex/Store.smali` | Static `tallyValue` field + `tally`, `bumpTally`, `setTally`, `fromChars` (the `String.<init>([C)V` reference the string layer needs as its inline-decoder prerequisite) |
| `res/layout/profile_main.xml` | Own layout: names `Widget` by its dotted name (renamed — must be re-pointed) |
| `res/values/strings.xml` | Own strings: `widget_class` names Widget by its dotted name |
| `assets/profile/config.json` | Own asset (neutral values — no renamed member names, O.1.3 text gate) |
| `build_manifest.py` | Hand-built binary AXML (package, minSdk 26, no `android:name`, launcher activity) |
| `build_profile_fixture.py` | Reproducible build (smali + manifest + packaging) |
| `verify_profile_fixture.py` | Independent checks (run it after a rebuild) |

## Inventory (verified by `verify_profile_fixture.py`)

- Package `dev.nexora.shield.profile`, `minSdk 26`, `targetSdk 34`,
  `versionCode 1`, `versionName 1.0`, NO custom Application,
  launcher `.ProfileActivity`.
- 5 ZIP entries: `AndroidManifest.xml` (STORED),
  `assets/profile/config.json` (STORED), `classes.dex`
  (DEFLATED), `res/layout/profile_main.xml` (STORED),
  `res/values/strings.xml` (STORED).
- DEX `037`, one unit: **5 classes, 19 defined methods**, no
  native methods, no reflection, no foreign `.so`.
- No `resources.arsc` (same as the round-7 fixture).
