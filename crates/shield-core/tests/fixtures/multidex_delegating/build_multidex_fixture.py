#!/usr/bin/env python3
"""Build the round-6 multidex-delegating fixture APK (reproducible, deterministic).

Same pattern as round 5's `build_universal_fixture.py`, extended for
the R2 case (UNIVERSAL-PLAN.md §1.6, §2.2):

  1. Assemble the 12 `.smali` sources in `dex1/` (5 classes),
     `dex2/` (4 classes) and `dex3/` (3 classes) with smali 3.0.9
     (`--api 24` -> DEX 037) using the pinned jars in
     `work/nexora-player/round4/tools/smali-3.0.9/` and the Temurin 21
     JRE from `work/integ/tools/temurin-21-jdk/`. The three DEXes have
     deliberately unequal sizes (DEX1 largest, DEX3 smallest) and
     cross-DEX calls in both directions: `App` (DEX1) calls
     `Bootstrap.init` (DEX2) from `attachBaseContext` and
     `Greeter.greet` (DEX3) from `onCreate`; `Bootstrap` (DEX2) calls
     back into `App.record` (DEX1); `MainActivity` (DEX1) calls
     `Bootstrap`, `Greeter` and `Store` (DEX2).
  2. Build the binary AndroidManifest.xml with the local
     `build_manifest.py` (package `dev.nexora.shield.multidex`,
     minSdk 26, targetSdk 34, own Application `.App`, launcher
     `.MainActivity`).
  3. Compile the foreign native library `lib/arm64-v8a/libmultidex.so`
     for real with the pinned NDK r27d
     (`aarch64-linux-android26-clang -shared -fPIC -O2`) from
     `fixture.c`. The .so is foreign to the app: no native methods in
     any DEX call it and the app never loads it; it exists so the
     protector must pass it through byte-identical (the round-5
     passthrough case, re-verified here on a multi-DEX input).
  4. Package `multidex_delegating.apk` with deterministic metadata
     (1980-01-01 timestamps; manifest, assets and .so STORED,
     classes*.dex DEFLATED).

The fixture is the R2 verification case: own Application that records
the lifecycle call order (`attachBaseContext` -> `onCreate`, plus the
cross-DEX `bootstrap;` marker in between), 3 DEXes, 12 classes,
56 defined methods, own assets `assets/multidex/config.json` and
`assets/multidex/data.bin`, no reflection, no native methods,
minSdk 26.

Until the R2 gate opens (executor still rejects a custom Application
with the exact reason in `check_o1_eligibility`), the fixture is
INELIGIBLE by design — that rejection is the pre-R2 state, not a
fixture defect. `verify_multidex_fixture.py` pins the exact current
`protect --plan-only` outcome so the flip is visible when R2 lands.

Usage: build_multidex_fixture.py [--force]   (refuses to overwrite
an existing APK/.so unless --force; the checked-in APK is the build
output). Run from anywhere; paths resolve from this file.
"""
import hashlib
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[5]  # nexora-shield-o1-protect/
APK = HERE / "multidex_delegating.apk"
SO = HERE / "libmultidex.so"
SMALI_DIR = ROOT / "work" / "nexora-player" / "round4" / "tools" / "smali-3.0.9"
JAVA = ROOT / "work" / "integ" / "tools" / "temurin-21-jdk" / "bin" / "java"
NDK_CLANG = (
    ROOT / "work" / "integ" / "tools" / "android-ndk-r27d" / "toolchains" / "llvm"
    / "prebuilt" / "linux-x86_64" / "bin" / "aarch64-linux-android26-clang"
)
FIXED_DATE = (1980, 1, 1, 0, 0, 0)
DATA_BIN_SHA256 = "471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5"
# (dex dir, output DEX entry name, expected .smali count)
DEX_UNITS = [
    ("dex1", "classes.dex", 5),
    ("dex2", "classes2.dex", 4),
    ("dex3", "classes3.dex", 3),
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def classpath() -> str:
    jars = sorted(SMALI_DIR.glob("*.jar"))
    if len(jars) != 16:
        raise SystemExit(f"expected 16 smali jars in {SMALI_DIR}, found {len(jars)}")
    return ":".join(str(jar) for jar in jars)


def run(cmd, what: str) -> None:
    print("+ " + " ".join(str(c) for c in cmd))
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr, file=sys.stderr)
        raise SystemExit(f"{what} failed (exit {result.returncode})")


def main() -> int:
    force = "--force" in sys.argv
    if (APK.exists() or SO.exists()) and not force:
        print(f"{APK} already exists; pass --force to rebuild")
        return 0
    for subdir, _, expected in DEX_UNITS:
        sources = sorted((HERE / subdir).glob("*.smali"))
        if len(sources) != expected:
            raise SystemExit(
                f"expected {expected} .smali sources in {subdir}, found {len(sources)}"
            )
    data_bin = HERE / "assets" / "multidex" / "data.bin"
    if sha256(data_bin) != DATA_BIN_SHA256:
        raise SystemExit(f"{data_bin} changed; expected SHA-256 {DATA_BIN_SHA256}")
    if not NDK_CLANG.is_file():
        raise SystemExit(f"NDK clang missing: {NDK_CLANG}")
    if not JAVA.is_file():
        raise SystemExit(f"Temurin java missing: {JAVA}")
    with tempfile.TemporaryDirectory(prefix="r6-multidex-fixture-") as tmp:
        tmp = Path(tmp)
        # 1. Compile the foreign .so for real (arm64-v8a, API 26).
        run(
            [str(NDK_CLANG), "-shared", "-fPIC", "-O2",
             "-o", str(SO), str(HERE / "fixture.c")],
            "NDK compile libmultidex.so",
        )
        print(f"libmultidex.so: {SO.stat().st_size} B")
        print(f"SHA-256: {sha256(SO)}")
        # 2. Assemble the three DEXes (unequal sizes by construction).
        dexes = []
        for subdir, entry, _ in DEX_UNITS:
            src = tmp / subdir
            src.mkdir()
            for path in sorted((HERE / subdir).glob("*.smali")):
                shutil.copy2(path, src / path.name)
            dex = tmp / entry
            run([str(JAVA), "-Xmx512m", "-cp", classpath(),
                 "com.android.tools.smali.smali.Main",
                 "assemble", str(src), "--jobs", "1", "--api", "24",
                 "--output", str(dex)], f"smali assemble {entry}")
            print(f"{entry}: {dex.stat().st_size} B, magic={dex.read_bytes()[:8]!r}")
            dexes.append((entry, dex))
        # 3. Binary manifest.
        manifest = tmp / "AndroidManifest.xml"
        run([sys.executable, str(HERE / "build_manifest.py"), str(manifest)],
            "manifest build")
        # 4. Deterministic packaging.
        entries = [
            ("AndroidManifest.xml", manifest, zipfile.ZIP_STORED),
            ("assets/multidex/config.json",
             HERE / "assets" / "multidex" / "config.json", zipfile.ZIP_STORED),
            ("assets/multidex/data.bin", data_bin, zipfile.ZIP_STORED),
        ]
        for entry, dex in dexes:
            entries.append((entry, dex, zipfile.ZIP_DEFLATED))
        entries.append(
            ("lib/arm64-v8a/libmultidex.so", SO, zipfile.ZIP_STORED))
        with zipfile.ZipFile(APK, "w", zipfile.ZIP_DEFLATED) as apk:
            for name, path, method in entries:
                info = zipfile.ZipInfo(name, date_time=FIXED_DATE)
                info.compress_type = method
                info.external_attr = 0o644 << 16
                apk.writestr(info, path.read_bytes())
    print(f"wrote {APK} ({APK.stat().st_size} B)")
    print(f"SHA-256: {sha256(APK)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
