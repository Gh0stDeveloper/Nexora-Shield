# minSdk 24 multidex-delegating fixture APK — round 10 phase E

The round-6 multidex-delegating fixture (3 DEXes, own Application
`.App`, launcher `.MainActivity`, one foreign `.so`, own assets)
with its manifest `minSdkVersion` lowered 26 → 24. Every other
entry is byte-identical to
`../multidex_delegating/multidex_delegating.apk`.

| File | minSdk | What it is |
|---|---|---|
| `multidex_delegating_minsdk24.apk` | 24 | multidex-delegating fixture, manifest minSdk 24 |

Package `dev.nexora.shield.multidex`, targetSdk 34. It exercises
the on-disk loader's multi-DEX chaining on API 24: the three units
load through chained `DexClassLoader`s (each unit's loader is the
next unit's parent), exactly as the in-memory path chains
`InMemoryDexClassLoader`s on API 26+.

## Eligibility

- Under the **Standard** profile it passes the data-protection
  gate (on-disk loader, recorded in evidence).
- Under **Hardened** or **Maximum** it is rejected fail-closed
  (in-memory loader only, minSdk 26+).

## Rebuild

```sh
python3 work/round10/phase-e/build_minsdk_fixtures.py --force
```

The script reuses the round-6 hand-built AXML builder
(`../multidex_delegating/build_manifest.py`) with `MIN_SDK`
overridden and repacks the round-6 APK replacing only
`AndroidManifest.xml`; do not edit the APK by hand.
