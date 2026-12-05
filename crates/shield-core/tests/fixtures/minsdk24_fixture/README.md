# minSdk 24/25 fixture APKs — round 10 phase E

Minimal single-DEX fixtures for the alternative packed-DEX loader
(`DexClassLoader` over a temporary file in the private code cache
dir, API 24–25). Byte-identical to the round-4 executor fixture
except the `minSdkVersion` in the binary manifest:

| File | minSdk | What it is |
|---|---|---|
| `executor_fixture_minsdk24.apk` | 24 | executor fixture, manifest minSdk 24 |
| `executor_fixture_minsdk25.apk` | 25 | executor fixture, manifest minSdk 25 |
| `executor_fixture_minsdk23.apk` | 23 | executor fixture, manifest minSdk 23 — below the lane floor: the manifest contract itself rejects it (`minSdk >= 24`), before any loader decision |

Package `dev.nexora.shield.fixture`, targetSdk 34, default
Application, one DEX (`classes.dex`, same bytes as
`../executor_fixture/executor_fixture.apk`), no `lib/` entries, no
reflection, no `resources.arsc`.

## Eligibility

- Under the **Standard** profile (and Custom, which resolves to the
  Standard carrier) both fixtures pass the data-protection gate: the
  stub loads them through the on-disk loader, recorded in evidence
  as `packed_dex_loader=on-disk`.
- Under **Hardened** or **Maximum** both are rejected fail-closed:
  those profiles allow only the in-memory loader (minSdk 26+).
- Below minSdk 24 the gate still rejects (v2 signing floor).

## Rebuild

```sh
python3 work/round10/phase-e/build_minsdk_fixtures.py --force
```

The script reuses the round-4 hand-built AXML builder
(`work/nexora-player/round4/build_manifest.py`) with `MIN_SDK`
overridden and repacks the round-4 APK replacing only
`AndroidManifest.xml`; do not edit the APKs by hand.
