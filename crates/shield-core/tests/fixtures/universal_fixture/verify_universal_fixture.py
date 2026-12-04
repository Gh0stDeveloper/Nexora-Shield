#!/usr/bin/env python3
"""Verify the round-5 universal fixture APK, independently of the repo.

Adapted from round 4's `work/nexora-player/round4/verify_fixture.py`.
Checks (each printed PASS/FAIL; exit non-zero on any FAIL):
  1. ZIP integrity and the exact 5-entry inventory.
  2. Binary manifest parses with round 4's parse_axml.py (package
     dev.nexora.shield.universal, minSdk >= 26, no android:name on
     <application>).
  3. DEX header: magic dex\\n037, sizes, and a map_list audit.
  4. baksmali 3.0.9 disassembles the DEX: exactly the 10 expected
     classes, 47 defined methods, the 4 literal String() getters, no
     native methods, no reflection indicators.
  5. The foreign .so is a real AArch64 ELF shared object with the
     three expected exports and the marker string.
  6. The own assets are present with the expected hashes.
  7. The repo's own CLI accepts the APK: `protect --plan-only`
     exits 0 and reports `Production ready: true`.

Usage: verify_universal_fixture.py [fixture.apk]
"""
import hashlib
import re
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[5]  # nexora-shield-o1-protect/
FIXTURE = HERE / "universal_fixture.apk"
ROUND4 = ROOT / "work" / "nexora-player" / "round4"
CLI = ROOT / "tree" / "target" / "debug" / "nexora-shield"
JAVA = ROOT / "work" / "integ" / "tools" / "temurin-21-jdk" / "bin" / "java"
SMALI_DIR = ROUND4 / "tools" / "smali-3.0.9"
NDK_BIN = (
    ROOT / "work" / "integ" / "tools" / "android-ndk-r27d" / "toolchains"
    / "llvm" / "prebuilt" / "linux-x86_64" / "bin"
)
EXPECTED_CLASSES = {
    "Ldev/nexora/shield/universal/MainActivity;",
    "Ldev/nexora/shield/universal/Secrets;",
    "Ldev/nexora/shield/universal/Calc;",
    "Ldev/nexora/shield/universal/Maths;",
    "Ldev/nexora/shield/universal/Text;",
    "Ldev/nexora/shield/universal/Config;",
    "Ldev/nexora/shield/universal/User;",
    "Ldev/nexora/shield/universal/Store;",
    "Ldev/nexora/shield/universal/Greeter;",
    "Ldev/nexora/shield/universal/Version;",
}
EXPECTED_STRINGS = {
    "api.universal.nexora.dev",
    "universal-fixture-token",
    "shield-universal-v1",
    "hello-universal",
}
EXPECTED_ENTRIES = [
    "AndroidManifest.xml",
    "assets/universal/config.json",
    "assets/universal/data.bin",
    "classes.dex",
    "lib/arm64-v8a/libfixture.so",
]
DATA_BIN_SHA256 = "ee5766511a42ee583e781a2506e135b21877fb86c6f7cde86a425e159d7ced21"
REFLECTION_INDICATORS = (
    "forName", "getMethod", "getDeclaredMethod", "getField", "getDeclaredField",
    "getConstructor", "getDeclaredConstructor", "java.lang.Class",
    "java.lang.reflect.Method", "java.lang.reflect.Field",
    "java/lang/reflect/Method", "java/lang/reflect/Field",
)
LOOKUP_API_REFS = (
    "Ljava/lang/Class;->forName", "Ljava/lang/Class;->getMethod",
    "Ljava/lang/Class;->getDeclaredMethod", "Ljava/lang/Class;->getField",
    "Ljava/lang/Class;->getDeclaredField", "Ljava/lang/Class;->getConstructor",
    "Ljava/lang/Class;->getDeclaredConstructor",
    "Ljava/lang/ClassLoader;->loadClass", "Ljava/lang/ClassLoader;->findClass",
    "Ljava/lang/reflect/Proxy;->newProxyInstance",
)
FAILURES = []


def check(label, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {label}" + (f" — {detail}" if detail else ""))
    if not ok:
        FAILURES.append(label)


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def dex_inventory(dex: bytes):
    if dex[:4] != b"dex\n" or dex[7:8] != b"\x00":
        raise ValueError(f"bad DEX magic {dex[:8]!r}")
    header = {
        "version": dex[4:7].decode(),
        "file_size": u32(dex, 32),
        "string_ids_size": u32(dex, 56), "type_ids_size": u32(dex, 64),
        "proto_ids_size": u32(dex, 72), "field_ids_size": u32(dex, 80),
        "method_ids_size": u32(dex, 88), "class_defs_size": u32(dex, 96),
        "map_off": u32(dex, 52), "link_size": u32(dex, 44),
    }
    if header["file_size"] != len(dex):
        raise ValueError(f"header file_size {header['file_size']} != actual {len(dex)}")
    return header


def map_audit(dex: bytes, header):
    if header["map_off"] == 0:
        return {"map": "absent (map_off==0)"}
    size = u32(dex, header["map_off"])
    entries = {}
    for i in range(size):
        base = header["map_off"] + 4 + 12 * i
        entries[u32(dex, base) & 0xFFFF] = u32(dex, base + 4)
    expected = {
        0x0001: header["string_ids_size"], 0x0002: header["type_ids_size"],
        0x0003: header["proto_ids_size"], 0x0004: header["field_ids_size"],
        0x0005: header["method_ids_size"], 0x0006: header["class_defs_size"],
    }
    mismatches = []
    for code, want in expected.items():
        got = entries.get(code)
        if got is None:
            if want != 0:
                mismatches.append(f"type {code:#06x} missing from map")
        elif got != want:
            mismatches.append(f"type {code:#06x}: map={got} header={want}")
    return {"entries": len(entries), "mismatches": mismatches}


def run(cmd, what):
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        print(f"--- {what} stdout ---\n{result.stdout}--- {what} stderr ---\n{result.stderr}")
        raise SystemExit(f"{what} failed (exit {result.returncode})")
    return result


def main() -> int:
    apk = Path(sys.argv[1]) if len(sys.argv) > 1 else FIXTURE
    print(f"fixture: {apk} ({apk.stat().st_size} B)")
    print(f"SHA-256: {hashlib.sha256(apk.read_bytes()).hexdigest()}")

    with zipfile.ZipFile(apk) as zf:
        names = zf.namelist()
        bad = zf.testzip()
    check("zip integrity (testzip)", bad is None)
    check("zip entries exactly the expected 5", names == EXPECTED_ENTRIES, str(names))
    check("single DEX", sum(n.startswith("classes") and n.endswith(".dex") for n in names) == 1)
    check("one foreign .so, arm64-v8a only",
          [n for n in names if n.startswith("lib/")] == ["lib/arm64-v8a/libfixture.so"])

    with zipfile.ZipFile(apk) as zf:
        manifest = zf.read("AndroidManifest.xml")
        dex = zf.read("classes.dex")
        config_json = zf.read("assets/universal/config.json")
        data_bin = zf.read("assets/universal/data.bin")
        so = zf.read("lib/arm64-v8a/libfixture.so")

    check("asset data.bin hash",
          hashlib.sha256(data_bin).hexdigest() == DATA_BIN_SHA256)
    check("asset config.json parses as JSON",
          __import__("json").loads(config_json)["app"] == "universal-fixture")

    with tempfile.TemporaryDirectory(prefix="r5-verify-") as tmp:
        tmp = Path(tmp)
        mpath = tmp / "AndroidManifest.xml"
        mpath.write_bytes(manifest)
        result = subprocess.run(
            [sys.executable, str(ROUND4 / "parse_axml.py"), str(mpath)],
            capture_output=True, text=True)
        print(result.stdout, end="")
        check("binary manifest parses (package + minSdk>=26)",
              result.returncode == 0, result.stderr.strip())
        app_line = [ln for ln in result.stdout.splitlines() if "<application>" in ln]
        check("default Application (no android:name on <application>)",
              app_line and ":name=" not in app_line[0],
              app_line[0] if app_line else "no <application> line")

    try:
        header = dex_inventory(dex)
        check("DEX magic dex\\n037", header["version"] == "037", header["version"])
        check("DEX link_size == 0 (not linked)", header["link_size"] == 0)
        check("DEX inventory: 10 classes, 57 methods, 3 fields",
              (header["class_defs_size"], header["method_ids_size"],
               header["field_ids_size"]) == (10, 57, 3), str(header))
        audit = map_audit(dex, header)
        check("map_list audit (id tables match header)",
              not audit.get("mismatches"), str(audit.get("mismatches") or audit))
        print(f"DEX inventory: strings={header['string_ids_size']} types={header['type_ids_size']} "
              f"protos={header['proto_ids_size']} fields={header['field_ids_size']} "
              f"methods={header['method_ids_size']} classes={header['class_defs_size']} "
              f"size={len(dex)} B map_entries={audit.get('entries')}")
    except ValueError as exc:
        check("DEX header/map audit", False, str(exc))

    cp = ":".join(str(p) for p in sorted(SMALI_DIR.glob("*.jar")))
    with tempfile.TemporaryDirectory(prefix="r5-verify-") as tmp:
        tmp = Path(tmp)
        dex_path = tmp / "classes.dex"
        dex_path.write_bytes(dex)
        out_dir = tmp / "smali-out"
        run([str(JAVA), "-Xmx512m", "-cp", cp, "com.android.tools.smali.baksmali.Main",
             "disassemble", str(dex_path), "--api", "24", "--output", str(out_dir)],
            "baksmali disassemble")
        smali_files = sorted(out_dir.rglob("*.smali"))
        classes = set()
        for path in smali_files:
            text = path.read_text()
            for match in re.finditer(r"^\.class .* (L\S+);", text, re.M):
                classes.add(match.group(1) + ";")
        check("baksmali: exactly the 10 expected classes", classes == EXPECTED_CLASSES,
              f"found {sorted(classes)}")
        joined = "".join(p.read_text() for p in smali_files)
        defined = sum(1 for _ in re.finditer(r"^\.method ", joined, re.M))
        check("baksmali: 47 defined methods", defined == 47, f"found {defined}")
        check("baksmali: 4 literal String() getters present",
              all(s in joined for s in EXPECTED_STRINGS))
        check("baksmali: no native methods", " native " not in joined)
        const_strings = re.findall(r'const-string(?:/jumbo)?\s+\w+,\s*"([^"]*)"', joined)
        bad_literals = [s for s in const_strings if s in REFLECTION_INDICATORS]
        bad_refs = [r for r in LOOKUP_API_REFS if r in joined]
        check("baksmali: no reflection indicators",
              not bad_literals and not bad_refs,
              f"literals={bad_literals} refs={bad_refs}")

    check(".so is a 64-bit ARM ELF shared object",
          so[:4] == b"\x7fELF" and so[4] == 2 and so[5] == 1
          and struct.unpack_from("<H", so, 18)[0] == 183
          and struct.unpack_from("<H", so, 16)[0] == 3,
          f"magic={so[:4]!r} class={so[4]} machine={struct.unpack_from('<H', so, 18)[0]}")
    check(".so carries the marker string", b"fixture-native-v1" in so)
    nm = subprocess.run([str(NDK_BIN / "llvm-nm"), "-D", "--defined-only", "-"],
                        input=so, capture_output=True, timeout=60)
    exports = {ln.split()[-1] for ln in nm.stdout.decode(errors="replace").splitlines()
               if ln.strip()}
    check(".so exports fixture_add/fixture_version/fixture_marker",
          {"fixture_add", "fixture_version", "fixture_marker"} <= exports, str(sorted(exports)))

    result = subprocess.run(
        [str(CLI), "protect", str(apk), "-o", "/tmp/r5-verify-plan.apk",
         "--plan-only", "--unsigned", "--no-align"],
        capture_output=True, text=True, timeout=120)
    print("--- protect --plan-only output (tail) ---")
    print("\n".join(result.stdout.splitlines()[-4:]))
    if result.stderr:
        print("--- stderr ---")
        print(result.stderr, end="")
    check("protect --plan-only exits 0", result.returncode == 0)
    check("plan shows 1 DEX unit, reflection=false, native=0",
          "DEX units: 1" in result.stdout
          and "reflection=false, native=0" in result.stdout)
    check("plan: Production ready: true", "Production ready: true" in result.stdout)
    check("plan-only created no output APK", not Path("/tmp/r5-verify-plan.apk").exists())

    print()
    if FAILURES:
        print(f"VERIFY FAILED: {len(FAILURES)} check(s): {', '.join(FAILURES)}")
        return 1
    print("ALL FIXTURE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
