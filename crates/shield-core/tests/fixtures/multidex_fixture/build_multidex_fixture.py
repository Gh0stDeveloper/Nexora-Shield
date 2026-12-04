#!/usr/bin/env python3
"""Build the round-6 multidex fixture APKs (reproducible, deterministic).

Same pattern as round 5's `build_universal_fixture.py`, split over
three DEX units:

  1. Assemble the `.smali` sources of `dex1/`, `dex2/` and `dex3/`
     with smali 3.0.9 (`--api 24` -> DEX 037) using the pinned jars
     in `work/nexora-player/round4/tools/smali-3.0.9/` and the
     Temurin 21 JRE from `work/integ/tools/temurin-21-jdk/`.
     Each directory assembles to its own DEX unit: `dex1/` ->
     `classes.dex`, `dex2/` -> `classes2.dex`, `dex3/` ->
     `classes3.dex`. The sources are the round-5 universal fixture
     classes, re-packaged to `dev.nexora.shield.multidex` and split
     so every DEX carries renamable symbols, flattenable methods
     (branchy int methods in `Calc`) and encodable string literals
     (`Secrets` in DEX 1, `Config` in DEX 2, `Version`/`Greeter` in
     DEX 3).
  2. Build the binary AndroidManifest.xml with the local
     `build_manifest.py` (package `dev.nexora.shield.multidex`,
     minSdk 26, targetSdk 34, default Application, launcher
     `.MainActivity`).
  3. Package each APK with deterministic metadata (1980-01-01
     timestamps; manifest STORED, DEX units DEFLATED).

Two APKs are built from the same sources:

  * `multidex_fixture.apk` (primary): the three member names that
    trip the O.1.3 gate's substring check are renamed in the copied
    sources before assembling — `Calc.mul` -> `multiply`
    ("mul" is a substring of the package "multidex"), `User.age`
    -> `years` ("age" is a substring of "package"), `User.name`
    -> `fullName` ("name" is itself a manifest attribute name) —
    and `Greeter.greet` is restructured so its `"Hello, "` literal
    is loaded by a trivial `getGreeting()` getter instead of
    mid-block (see the `multidex_fixture_flow_string.apk` note
    below). This is the fixture the per-DEX obfuscation and
    packing tests run on.
  * `multidex_fixture_gate_collision.apk` (gap demo): the original
    names, kept deliberately so `multidex_obfuscation.rs` can pin
    the O.1.3 false positive (`guard_text_reference` in
    `apk_compat.rs` matches a renamed MEMBER name as a plain
    substring of any manifest pool string, including the package
    name — so rename fails closed on this APK). See
    `work/round6/analyst-C-obfuscation.md` (§GAP-3).
  * `multidex_fixture_flow_string.apk` (gap demo): clean member
    names (no O.1.3 collision) but the ORIGINAL `Greeter.greet`,
    which loads its `"Hello, "` literal mid-block together with
    `StringBuilder` calls. `transform_dex` fails closed on it
    with "flattened method lost original straight-line
    instructions": the flattened emitter expands the inline
    string decoder at the `const-string` site, splitting the
    block's preserved words, while `verify_preserved_words`
    demands each block's words stay contiguous. So flow
    flattening + string encoding cannot combine in one method
    whose encoded literal sits mid-block with other straight-line
    instructions — the normal shape of real code. See
    `work/round6/analyst-C-obfuscation.md` (§GAP-4).

Both stay eligible for the O1 lane: no `lib/<abi>/` entries at
all, no native methods, no reflection, default Application,
minSdk 26 (the packed DEX loader needs `InMemoryDexClassLoader`,
API 26+).

Usage: build_multidex_fixture.py [--force]   (refuses to overwrite
existing APKs unless --force; the checked-in APKs are the build
outputs). Run from anywhere; paths resolve from this file.
"""
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[5]  # nexora-shield-o1-protect/
SMALI_DIR = ROOT / "work" / "nexora-player" / "round4" / "tools" / "smali-3.0.9"
JAVA = ROOT / "work" / "integ" / "tools" / "temurin-21-jdk" / "bin" / "java"
FIXED_DATE = (1980, 1, 1, 0, 0, 0)
# (source dir, DEX entry name, expected class count)
UNITS = [
    ("dex1", "classes.dex", 3),   # MainActivity, Secrets, Calc
    ("dex2", "classes2.dex", 3),  # Maths, Text, Config
    ("dex3", "classes3.dex", 4),  # User, Store, Greeter, Version
]
# Member renames applied ONLY to the primary fixture, to dodge the
# O.1.3 substring false positives (see module docstring). Applied
# to the copied sources, never to the checked-in .smali files.
CLEAN_RENAMES = [
    # (source file, pattern, replacement)
    ("dex1/Calc.smali",
     re.compile(r"\.method public static mul\(II\)I"),
     ".method public static multiply(II)I"),
    ("dex3/User.smali", re.compile(r"name:"), "fullName:"),
    ("dex3/User.smali", re.compile(r"age:"), "years:"),
]
# `Greeter.greet` as checked in: the "Hello, " literal is loaded
# mid-block together with StringBuilder calls — the shape that trips
# the flow verifier (see the flow_string APK note). For the primary
# fixture only, the literal moves to a trivial getter, the shape the
# string encoder supports today.
GREET_MIXED = '''.method public static greet(Ljava/lang/String;)Ljava/lang/String;
    .registers 3

    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    const-string v1, "Hello, "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    return-object v0
.end method'''
GREET_SPLIT = '''.method public static greet(Ljava/lang/String;)Ljava/lang/String;
    .registers 3

    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    invoke-static {}, Ldev/nexora/shield/multidex/Greeter;->getGreeting()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    return-object v0
.end method


.method public static getGreeting()Ljava/lang/String;
    .registers 1

    const-string v0, "Hello, "

    return-object v0
.end method'''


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


def build_one(apk: Path, clean: bool, split_greet: bool, tmp: Path) -> None:
    work = tmp / apk.stem
    work.mkdir()
    dexes = []
    for source_dir, dex_name, _ in UNITS:
        src = work / source_dir
        src.mkdir()
        for path in sorted((HERE / source_dir).glob("*.smali")):
            text = path.read_text()
            if clean:
                for rel, pattern, replacement in CLEAN_RENAMES:
                    if rel == f"{source_dir}/{path.name}":
                        text, count = pattern.subn(replacement, text)
                        print(f"  clean rename {rel}: {pattern.pattern!r} "
                              f"x{count}")
            if split_greet and path.name == "Greeter.smali":
                if GREET_MIXED not in text:
                    raise SystemExit("Greeter.smali no longer contains "
                                     "the expected greet method text")
                text = text.replace(GREET_MIXED, GREET_SPLIT, 1)
                print("  split Greeter.greet: literal moved to getGreeting()")
            (src / path.name).write_text(text)
        dex = work / dex_name
        run([str(JAVA), "-Xmx512m", "-cp", classpath(),
             "com.android.tools.smali.smali.Main",
             "assemble", str(src), "--jobs", "1", "--api", "24",
             "--output", str(dex)], f"smali assemble {dex_name}")
        print(f"{apk.name} {dex_name}: {dex.stat().st_size} B, "
              f"magic={dex.read_bytes()[:8]!r}")
        dexes.append((dex_name, dex))
    manifest = work / "AndroidManifest.xml"
    run([sys.executable, str(HERE / "build_manifest.py"), str(manifest)],
        "manifest build")
    with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as out:
        info = zipfile.ZipInfo("AndroidManifest.xml", date_time=FIXED_DATE)
        info.compress_type = zipfile.ZIP_STORED
        info.external_attr = 0o644 << 16
        out.writestr(info, manifest.read_bytes())
        for dex_name, dex in dexes:
            info = zipfile.ZipInfo(dex_name, date_time=FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            out.writestr(info, dex.read_bytes())
    print(f"wrote {apk} ({apk.stat().st_size} B)")
    print(f"SHA-256: {sha256(apk)}")


def main() -> int:
    force = "--force" in sys.argv
    targets = [
        # (apk, clean member names, split Greeter.greet)
        (HERE / "multidex_fixture.apk", True, True),
        (HERE / "multidex_fixture_gate_collision.apk", False, False),
        (HERE / "multidex_fixture_flow_string.apk", True, False),
    ]
    if any(apk.exists() for apk, _, _ in targets) and not force:
        print("APK(s) already exist; pass --force to rebuild")
        return 0
    for source_dir, _, expected in UNITS:
        sources = sorted((HERE / source_dir).glob("*.smali"))
        if len(sources) != expected:
            raise SystemExit(
                f"expected {expected} .smali sources in {source_dir}, "
                f"found {len(sources)}"
            )
    if not JAVA.is_file():
        raise SystemExit(f"Temurin java missing: {JAVA}")
    with tempfile.TemporaryDirectory(prefix="r6-multidex-fixture-") as tmp:
        for apk, clean, split_greet in targets:
            build_one(apk, clean, split_greet, Path(tmp))
    return 0


if __name__ == "__main__":
    sys.exit(main())
