#!/usr/bin/env python3
"""Build the round-5 universal fixture APK (reproducible, deterministic).

Same pattern as round 4's `work/nexora-player/round4/build_fixture.py`,
extended for the universal fixture:

  1. Assemble the 10 `.smali` sources in this directory with smali
     3.0.9 (`--api 24` -> DEX 037) using the pinned jars in
     `work/nexora-player/round4/tools/smali-3.0.9/` and the Temurin 21
     JRE from `work/integ/tools/temurin-21-jdk/`.
  2. Build the binary AndroidManifest.xml with the local
     `build_manifest.py` (package `dev.nexora.shield.universal`,
     minSdk 26, targetSdk 34, default Application, launcher
     `.MainActivity`).
  3. Compile the foreign native library `lib/arm64-v8a/libfixture.so`
     for real with the pinned NDK r27d
     (`aarch64-linux-android26-clang -shared -fPIC -O2`) from
     `fixture.c`. The .so is foreign to the app: no native methods in
     the DEX call it and the app never loads it; it exists so the
     protector must pass it through byte-identical.
  4. Package `universal_fixture.apk` with deterministic metadata
     (1980-01-01 timestamps; manifest, assets and .so STORED,
     classes.dex DEFLATED).

The fixture stays eligible for the O1 lane: one `lib/<abi>/` entry
only for `arm64-v8a` (an allowed ABI), no native methods, no
reflection, default Application, minSdk 26 (the packed DEX loader
needs `InMemoryDexClassLoader`, API 26+).

Usage: build_universal_fixture.py [--force]   (refuses to overwrite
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
APK = HERE / "universal_fixture.apk"
SO = HERE / "libfixture.so"
SMALI_DIR = ROOT / "work" / "nexora-player" / "round4" / "tools" / "smali-3.0.9"
JAVA = ROOT / "work" / "integ" / "tools" / "temurin-21-jdk" / "bin" / "java"
NDK_CLANG = (
    ROOT / "work" / "integ" / "tools" / "android-ndk-r27d" / "toolchains" / "llvm"
    / "prebuilt" / "linux-x86_64" / "bin" / "aarch64-linux-android26-clang"
)
FIXED_DATE = (1980, 1, 1, 0, 0, 0)
DATA_BIN_SHA256 = "ee5766511a42ee583e781a2506e135b21877fb86c6f7cde86a425e159d7ced21"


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
    smali_sources = sorted(HERE.glob("*.smali"))
    if len(smali_sources) != 10:
        raise SystemExit(
            f"expected 10 .smali sources in {HERE}, found {len(smali_sources)}"
        )
    data_bin = HERE / "assets" / "universal" / "data.bin"
    if sha256(data_bin) != DATA_BIN_SHA256:
        raise SystemExit(f"{data_bin} changed; expected SHA-256 {DATA_BIN_SHA256}")
    if not NDK_CLANG.is_file():
        raise SystemExit(f"NDK clang missing: {NDK_CLANG}")
    if not JAVA.is_file():
        raise SystemExit(f"Temurin java missing: {JAVA}")
    with tempfile.TemporaryDirectory(prefix="r5-universal-fixture-") as tmp:
        tmp = Path(tmp)
        # 1. Compile the foreign .so for real (arm64-v8a, API 26).
        run(
            [str(NDK_CLANG), "-shared", "-fPIC", "-O2",
             "-o", str(SO), str(HERE / "fixture.c")],
            "NDK compile libfixture.so",
        )
        print(f"libfixture.so: {SO.stat().st_size} B")
        print(f"SHA-256: {sha256(SO)}")
        # 2. Assemble the DEX.
        src = tmp / "smali"
        src.mkdir()
        for path in smali_sources:
            shutil.copy2(path, src / path.name)
        dex = tmp / "classes.dex"
        run([str(JAVA), "-Xmx512m", "-cp", classpath(),
             "com.android.tools.smali.smali.Main",
             "assemble", str(src), "--jobs", "1", "--api", "24",
             "--output", str(dex)], "smali assemble")
        # 3. Binary manifest.
        manifest = tmp / "AndroidManifest.xml"
        run([sys.executable, str(HERE / "build_manifest.py"), str(manifest)],
            "manifest build")
        print(f"classes.dex: {dex.stat().st_size} B, magic={dex.read_bytes()[:8]!r}")
        # 4. Deterministic packaging.
        with zipfile.ZipFile(APK, "w", zipfile.ZIP_DEFLATED) as apk:
            for name, path, method in [
                ("AndroidManifest.xml", manifest, zipfile.ZIP_STORED),
                ("assets/universal/config.json",
                 HERE / "assets" / "universal" / "config.json", zipfile.ZIP_STORED),
                ("assets/universal/data.bin", data_bin, zipfile.ZIP_STORED),
                ("classes.dex", dex, zipfile.ZIP_DEFLATED),
                ("lib/arm64-v8a/libfixture.so", SO, zipfile.ZIP_STORED),
            ]:
                info = zipfile.ZipInfo(name, date_time=FIXED_DATE)
                info.compress_type = method
                info.external_attr = 0o644 << 16
                apk.writestr(info, path.read_bytes())
    print(f"wrote {APK} ({APK.stat().st_size} B)")
    print(f"SHA-256: {sha256(APK)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
