#!/usr/bin/env python3
"""Build the round-8 profile fixture APK (reproducible, deterministic).

Same pattern as round 7's `build_reflection_resources_fixture.py`,
cut down for the profile case (UNIVERSAL-PLAN.md §R5):

  1. Assemble the 5 `.smali` sources in `dex/` with smali 3.0.9
     (`--api 24` -> DEX 037) using the pinned jars in
     `work/nexora-player/round4/tools/smali-3.0.9/` and the Temurin 21
     JRE from `work/integ/tools/temurin-21-jdk/`. One DEX, 5 classes:
     launcher `ProfileActivity`, int helpers `Calc`, literal getters
     `Secrets`, layout-only `Widget`, counter `Store`.
  2. Build the binary AndroidManifest.xml with the local
     `build_manifest.py` (package `dev.nexora.shield.profile`,
     minSdk 26, targetSdk 34, NO custom Application — the default
     Application is the point of this fixture — launcher
     `.ProfileActivity`).
  3. Package `profile_fixture.apk` with deterministic metadata
     (1980-01-01 timestamps; manifest, asset and res/ STORED,
     classes.dex DEFLATED).

The fixture is the R5 verification case: the smallest app the
DEX-only (Standard, unpacked) profile can protect. Every other
fixture in the tree carries a custom Application, and the guard's
manifest audit (`audit_process_contract`) only vouches for the
Shield stub Application — so the unpacked lane fails closed on all
of them with "custom Application ... is not the Shield stub
Application". This fixture has none, so the Standard run can
complete the unpacked lane: DEXes stay visible, renamed, re-pointed
in the manifest and resources, no `.dat`, no stub.

Usage: build_profile_fixture.py [--force]   (refuses to overwrite
an existing APK unless --force; the checked-in APK is the build
output). Run from anywhere; paths resolve from this file.
"""
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_root() -> Path:
    """Project root (nexora-shield-o1-protect/): the ancestor holding
    work/integ/tools/. Works both from tree/ and from a frozen
    snapshot copy (work/round7/analyst-d/snapshot/)."""
    for ancestor in [HERE, *HERE.parents]:
        if (ancestor / "work" / "integ" / "tools" / "temurin-21-jdk").is_dir():
            return ancestor
    raise SystemExit(f"project root not found above {HERE}")


ROOT = find_root()
APK = HERE / "profile_fixture.apk"
SMALI_DIR = ROOT / "work" / "nexora-player" / "round4" / "tools" / "smali-3.0.9"
JAVA = ROOT / "work" / "integ" / "tools" / "temurin-21-jdk" / "bin" / "java"
FIXED_DATE = (1980, 1, 1, 0, 0, 0)
EXPECTED_SMALI = 5


def sha256(path: Path) -> str:
    import hashlib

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
    if APK.exists() and not force:
        print(f"{APK} already exists; pass --force to rebuild")
        return 0
    sources = sorted((HERE / "dex").glob("*.smali"))
    if len(sources) != EXPECTED_SMALI:
        raise SystemExit(f"expected {EXPECTED_SMALI} .smali sources in dex/, found {len(sources)}")
    if not JAVA.is_file():
        raise SystemExit(f"Temurin java missing: {JAVA}")
    with tempfile.TemporaryDirectory(prefix="r8-profile-fixture-") as tmp:
        tmp = Path(tmp)
        # 1. Assemble the single DEX.
        src = tmp / "dex"
        src.mkdir()
        for path in sources:
            shutil.copy2(path, src / path.name)
        dex = tmp / "classes.dex"
        run([str(JAVA), "-Xmx512m", "-cp", classpath(),
             "com.android.tools.smali.smali.Main",
             "assemble", str(src), "--jobs", "1", "--api", "24",
             "--output", str(dex)], "smali assemble classes.dex")
        print(f"classes.dex: {dex.stat().st_size} B, magic={dex.read_bytes()[:8]!r}")
        # 2. Binary manifest.
        manifest = tmp / "AndroidManifest.xml"
        run([sys.executable, str(HERE / "build_manifest.py"), str(manifest)],
            "manifest build")
        # 3. Deterministic packaging.
        entries = [
            ("AndroidManifest.xml", manifest, zipfile.ZIP_STORED),
            ("assets/profile/config.json",
             HERE / "assets" / "profile" / "config.json", zipfile.ZIP_STORED),
            ("classes.dex", dex, zipfile.ZIP_DEFLATED),
            ("res/layout/profile_main.xml",
             HERE / "res" / "layout" / "profile_main.xml", zipfile.ZIP_STORED),
            ("res/values/strings.xml",
             HERE / "res" / "values" / "strings.xml", zipfile.ZIP_STORED),
        ]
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
