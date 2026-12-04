#!/usr/bin/env python3
"""Verify the round-6 multidex-delegating fixture APK, independently of the repo.

Adapted from round 5's `verify_universal_fixture.py`.
Checks (each printed PASS/FAIL; exit non-zero on any FAIL):
  1. ZIP integrity and the exact 8-entry inventory.
  2. Binary manifest parses with round 4's parse_axml.py (package
     dev.nexora.shield.multidex, minSdk >= 26, android:name ".App" on
     <application> — the fixture's own Application, the R2 case).
  3. DEX headers: magic dex\\n037, sizes, and a map_list audit, per unit.
  4. baksmali 3.0.9 disassembles each DEX: exactly the expected
     classes per DEX (5 + 4 + 3 = 12), defined methods per DEX
     (27 + 19 + 10 = 56), the literal String() getters, the
     Application call-order markers (`attachBaseContext;`, `onCreate;`,
     `bootstrap;`), no native methods, no reflection indicators.
  5. The foreign .so is a real AArch64 ELF shared object with the
     three expected exports and the marker string.
  6. The own assets are present with the expected hashes.
  7. The repo's own CLI accepts the APK for planning: `protect
     --plan-only` exits 0, reports 3 DEX units with
     `reflection=false, native=0`, and EITHER `Production ready: true`
     (the R2 gate has opened) OR the exact pre-R2 custom-Application
     reason (the fixture is ineligible by design until R2 lands).
     Any other outcome fails — the flip between the two states is the
     R2 signal, and the script prints which state it found.

Usage: verify_multidex_fixture.py [fixture.apk]
"""
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[5]  # nexora-shield-o1-protect/
FIXTURE = HERE / "multidex_delegating.apk"
ROUND4 = ROOT / "work" / "nexora-player" / "round4"
CLI = ROOT / "tree" / "target" / "debug" / "nexora-shield"
JAVA = ROOT / "work" / "integ" / "tools" / "temurin-21-jdk" / "bin" / "java"
SMALI_DIR = ROUND4 / "tools" / "smali-3.0.9"
NDK_BIN = (
    ROOT / "work" / "integ" / "tools" / "android-ndk-r27d" / "toolchains"
    / "llvm" / "prebuilt" / "linux-x86_64" / "bin"
)
# Per-DEX expectations: (entry, classes, defined methods).
DEX_UNITS = [
    ("classes.dex", {
        "Ldev/nexora/shield/multidex/App;",
        "Ldev/nexora/shield/multidex/MainActivity;",
        "Ldev/nexora/shield/multidex/Calc;",
        "Ldev/nexora/shield/multidex/Secrets;",
        "Ldev/nexora/shield/multidex/Version;",
    }, 27),
    ("classes2.dex", {
        "Ldev/nexora/shield/multidex/Bootstrap;",
        "Ldev/nexora/shield/multidex/Maths;",
        "Ldev/nexora/shield/multidex/Text;",
        "Ldev/nexora/shield/multidex/Store;",
    }, 19),
    ("classes3.dex", {
        "Ldev/nexora/shield/multidex/Config;",
        "Ldev/nexora/shield/multidex/Greeter;",
        "Ldev/nexora/shield/multidex/User;",
    }, 10),
]
EXPECTED_STRINGS = {
    "api.multidex.nexora.dev",
    "multidex-fixture-token",
    "multidex-fixture-main",
    "hello-multidex",
}
EXPECTED_ENTRIES = [
    "AndroidManifest.xml",
    "assets/multidex/config.json",
    "assets/multidex/data.bin",
    "classes.dex",
    "classes2.dex",
    "classes3.dex",
    "lib/arm64-v8a/libmultidex.so",
]
DATA_BIN_SHA256 = "471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5"
CONFIG_JSON_SHA256 = "f65ed0d977fa0568ec48472a57d596bed044de3aa68b3c20728ef46e028900f5"
# The exact pre-R2 gate reason (executor.rs check_o1_eligibility).
PRE_R2_REASON = "custom Application"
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
    check("zip entries exactly the expected 8", names == EXPECTED_ENTRIES, str(names))
    check("three DEXes, unequal sizes",
          sum(n.startswith("classes") and n.endswith(".dex") for n in names) == 3)
    check("one foreign .so, arm64-v8a only",
          [n for n in names if n.startswith("lib/")] == ["lib/arm64-v8a/libmultidex.so"])

    with zipfile.ZipFile(apk) as zf:
        manifest = zf.read("AndroidManifest.xml")
        config_json = zf.read("assets/multidex/config.json")
        data_bin = zf.read("assets/multidex/data.bin")
        so = zf.read("lib/arm64-v8a/libmultidex.so")
        dexes = {entry: zf.read(entry) for entry, _, _ in DEX_UNITS}

    sizes = [len(dexes[entry]) for entry, _, _ in DEX_UNITS]
    check("DEX sizes unequal (DEX1 > DEX2 > DEX3)",
          sizes[0] > sizes[1] > sizes[2], str(sizes))
    check("asset data.bin hash",
          hashlib.sha256(data_bin).hexdigest() == DATA_BIN_SHA256)
    check("asset config.json hash",
          hashlib.sha256(config_json).hexdigest() == CONFIG_JSON_SHA256)
    check("asset config.json parses as JSON",
          json.loads(config_json)["app"] == "fixture-three-dex")

    with tempfile.TemporaryDirectory(prefix="r6-verify-") as tmp:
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
        check("own Application (.App) on <application>",
              app_line and ":name='.App'" in app_line[0],
              app_line[0] if app_line else "no <application> line")

    for entry, expected_classes, expected_methods in DEX_UNITS:
        dex = dexes[entry]
        try:
            header = dex_inventory(dex)
            check(f"{entry}: DEX magic dex\\n037", header["version"] == "037",
                  header["version"])
            check(f"{entry}: DEX link_size == 0 (not linked)", header["link_size"] == 0)
            check(f"{entry}: {len(expected_classes)} classes",
                  header["class_defs_size"] == len(expected_classes),
                  str(header["class_defs_size"]))
            audit = map_audit(dex, header)
            check(f"{entry}: map_list audit (id tables match header)",
                  not audit.get("mismatches"), str(audit.get("mismatches") or audit))
            print(f"{entry} inventory: strings={header['string_ids_size']} "
                  f"types={header['type_ids_size']} protos={header['proto_ids_size']} "
                  f"fields={header['field_ids_size']} methods={header['method_ids_size']} "
                  f"classes={header['class_defs_size']} size={len(dex)} B "
                  f"map_entries={audit.get('entries')}")
        except ValueError as exc:
            check(f"{entry}: DEX header/map audit", False, str(exc))

    cp = ":".join(str(p) for p in sorted(SMALI_DIR.glob("*.jar")))
    with tempfile.TemporaryDirectory(prefix="r6-verify-") as tmp:
        tmp = Path(tmp)
        for entry, expected_classes, expected_methods in DEX_UNITS:
            dex_path = tmp / entry
            dex_path.write_bytes(dexes[entry])
            out_dir = tmp / f"smali-out-{entry}"
            run([str(JAVA), "-Xmx512m", "-cp", cp, "com.android.tools.smali.baksmali.Main",
                 "disassemble", str(dex_path), "--api", "24", "--output", str(out_dir)],
                f"baksmali disassemble {entry}")
            smali_files = sorted(out_dir.rglob("*.smali"))
            classes = set()
            for path in smali_files:
                text = path.read_text()
                for match in re.finditer(r"^\.class .* (L\S+);", text, re.M):
                    classes.add(match.group(1) + ";")
            check(f"baksmali {entry}: exactly the expected classes",
                  classes == expected_classes, f"found {sorted(classes)}")
            joined = "".join(p.read_text() for p in smali_files)
            defined = sum(1 for _ in re.finditer(r"^\.method ", joined, re.M))
            check(f"baksmali {entry}: {expected_methods} defined methods",
                  defined == expected_methods, f"found {defined}")
            check(f"baksmali {entry}: no native methods", " native " not in joined)
            const_strings = re.findall(
                r'const-string(?:/jumbo)?\s+\w+,\s*"([^"]*)"', joined)
            bad_literals = [s for s in const_strings if s in REFLECTION_INDICATORS]
            bad_refs = [r for r in LOOKUP_API_REFS if r in joined]
            check(f"baksmali {entry}: no reflection indicators",
                  not bad_literals and not bad_refs,
                  f"literals={bad_literals} refs={bad_refs}")
            # The Application's own Class.forName is NOT here: the stub
            # does the delegation, never the fixture's own code.
            check(f"baksmali {entry}: no Class.forName in fixture code",
                  "Ljava/lang/Class;->forName" not in joined)
        joined_all = {}
        for entry, _, _ in DEX_UNITS:
            out_dir = tmp / f"smali-out-{entry}"
            joined_all[entry] = "".join(
                p.read_text() for p in sorted(out_dir.rglob("*.smali")))
        check("baksmali: 4 fixture literals present as const-strings",
              all(s in "".join(joined_all.values()) for s in EXPECTED_STRINGS))
        check("call-order markers: attachBaseContext; + onCreate; in classes.dex",
              "attachBaseContext;" in joined_all["classes.dex"]
              and "onCreate;" in joined_all["classes.dex"])
        check("call-order marker: bootstrap; in classes2.dex",
              "bootstrap;" in joined_all["classes2.dex"])
        check("cross-DEX: App calls Bootstrap.init, Bootstrap calls App.record",
              "Ldev/nexora/shield/multidex/Bootstrap;->init" in joined_all["classes.dex"]
              and "Ldev/nexora/shield/multidex/App;->record" in joined_all["classes2.dex"])
        check("cross-DEX: MainActivity calls Greeter (classes3.dex)",
              "Ldev/nexora/shield/multidex/Greeter;->greet" in joined_all["classes.dex"])

    check(".so is a 64-bit ARM ELF shared object",
          so[:4] == b"\x7fELF" and so[4] == 2 and so[5] == 1
          and struct.unpack_from("<H", so, 18)[0] == 183
          and struct.unpack_from("<H", so, 16)[0] == 3,
          f"magic={so[:4]!r} class={so[4]} machine={struct.unpack_from('<H', so, 18)[0]}")
    check(".so carries the marker string", b"multidex-native-v1" in so)
    nm = subprocess.run([str(NDK_BIN / "llvm-nm"), "-D", "--defined-only", "-"],
                        input=so, capture_output=True, timeout=60)
    exports = {ln.split()[-1] for ln in nm.stdout.decode(errors="replace").splitlines()
               if ln.strip()}
    check(".so exports multidex_add/multidex_version/multidex_marker",
          {"multidex_add", "multidex_version", "multidex_marker"} <= exports,
          str(sorted(exports)))

    plan_out = Path("/tmp/r6-verify-plan.apk")
    result = subprocess.run(
        [str(CLI), "protect", str(apk), "-o", str(plan_out),
         "--plan-only", "--unsigned", "--no-align"],
        capture_output=True, text=True, timeout=120)
    print("--- protect --plan-only output (tail) ---")
    print("\n".join(result.stdout.splitlines()[-6:]))
    if result.stderr:
        print("--- stderr ---")
        print(result.stderr, end="")
    check("protect --plan-only exits 0", result.returncode == 0)
    check("plan shows 3 DEX units, reflection=false, native=0",
          "DEX units: 3" in result.stdout
          and "reflection=false, native=0" in result.stdout)
    ready = "Production ready: true" in result.stdout
    pre_r2 = PRE_R2_REASON in result.stdout and "Production ready: false" in result.stdout
    check("plan: ready (R2 landed) OR exact pre-R2 custom-Application reason",
          ready or pre_r2,
          "R2 LANDED — fixture is eligible" if ready else
          "pre-R2 state — fixture ineligible by design" if pre_r2 else
          "unexpected plan outcome")
    check("plan-only created no output APK", not plan_out.exists())

    print()
    if FAILURES:
        print(f"VERIFY FAILED: {len(FAILURES)} check(s): {', '.join(FAILURES)}")
        return 1
    print("ALL FIXTURE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
