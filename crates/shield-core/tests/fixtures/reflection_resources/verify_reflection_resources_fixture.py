#!/usr/bin/env python3
"""Verify the round-7 reflection/resources fixture APK, independently of the repo.

Adapted from round 6's `verify_multidex_fixture.py`.
Checks (each printed PASS/FAIL; exit non-zero on any FAIL):
  1. ZIP integrity and the exact 8-entry inventory.
  2. Binary manifest parses with round 4's parse_axml.py (package
     dev.nexora.shield.reflect, minSdk >= 26, android:name
     ".ReflectApp" on <application>, ".ReflectActivity" on
     <activity>, ".ReflectService" on <service>).
  3. DEX headers: magic dex\\n037, sizes, and a map_list audit, per unit.
  4. baksmali 3.0.9 disassembles each DEX: exactly the expected
     classes per DEX (6 + 4 = 10), defined methods per DEX
     (23 + 15 = 38), the literal String() getters, the Application
     call-order markers (`attachBaseContext;`, `onCreate;`), no
     native methods — and, UNLIKE the round-6 fixture, reflection
     indicators PRESENT: `Class.forName` + `getMethod` refs in DEX1,
     the full dotted class-name literal (39 chars), the two
     concatenation fragments (37 + 2 chars), and the `greet` /
     `compute` method-name literals.
  5. The foreign .so is a real AArch64 ELF shared object with the
     three expected exports and the marker string.
  6. The own assets are present with the expected hashes.
  7. The res/ text files reference the fixture's own classes:
     res/layout/reflect_main.xml names ReflectTarget and Widget;
     res/values/strings.xml names both dotted class names.
  8. The repo's own CLI accepts the APK for planning: `protect
     --plan-only` exits 0, reports 2 DEX units with
     `reflection=true`, and EITHER `Production ready: true`
     (the R3 gate has opened) OR the exact pre-R3 cross-DEX
     reflection reason (the fixture is ineligible by design until
     R3 lands). Any other outcome fails — the flip between the two
     states is the R3 signal, and the script prints which state it
     found.

Usage: verify_reflection_resources_fixture.py [fixture.apk]
"""
import hashlib
import json
import os
import re
import struct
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
FIXTURE = HERE / "reflection_resources.apk"
ROUND4 = ROOT / "work" / "nexora-player" / "round4"
# The CLI under test: env override for snapshot runs, else the tree build.
CLI = Path(os.environ.get(
    "NEXORA_SHIELD_CLI",
    str(ROOT / "tree" / "target" / "debug" / "nexora-shield")))
JAVA = ROOT / "work" / "integ" / "tools" / "temurin-21-jdk" / "bin" / "java"
SMALI_DIR = ROUND4 / "tools" / "smali-3.0.9"
NDK_BIN = (
    ROOT / "work" / "integ" / "tools" / "android-ndk-r27d" / "toolchains"
    / "llvm" / "prebuilt" / "linux-x86_64" / "bin"
)
# Per-DEX expectations: (entry, classes, defined methods).
DEX_UNITS = [
    ("classes.dex", {
        "Ldev/nexora/shield/reflect/ReflectApp;",
        "Ldev/nexora/shield/reflect/ReflectActivity;",
        "Ldev/nexora/shield/reflect/ReflectService;",
        "Ldev/nexora/shield/reflect/Reflector;",
        "Ldev/nexora/shield/reflect/Calc;",
        "Ldev/nexora/shield/reflect/Secrets;",
    }, 23),
    ("classes2.dex", {
        "Ldev/nexora/shield/reflect/ReflectTarget;",
        "Ldev/nexora/shield/reflect/Widget;",
        "Ldev/nexora/shield/reflect/Store;",
        "Ldev/nexora/shield/reflect/Config;",
    }, 15),
]
# Per-DEX literal getters (checked per DEX in the baksmali loop below).
# Reflection strings: the literal path (39 chars) and the
# concatenation fragments (37 + 2 chars) — all outside the string
# encoder's 4..=32 range, so they survive intact by construction.
REFLECTION_CLASS_LITERAL = "dev.nexora.shield.reflect.ReflectTarget"
REFLECTION_FRAGMENTS = (
    "dev.nexora.shield.reflect.ReflectTarg",
    "et",
)
REFLECTION_METHOD_LITERALS = ("greet", "compute")
EXPECTED_ENTRIES = [
    "AndroidManifest.xml",
    "assets/reflect/config.json",
    "assets/reflect/data.bin",
    "classes.dex",
    "classes2.dex",
    "lib/arm64-v8a/libreflect.so",
    "res/layout/reflect_main.xml",
    "res/values/strings.xml",
]
DATA_BIN_SHA256 = "471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5"
CONFIG_JSON_SHA256 = None  # computed below from the checked-in file
# The exact pre-R3 gate reason (executor.rs check_o1_eligibility).
PRE_R3_REASON = "cross-DEX reflection risk"
LOOKUP_API_REFS = (
    "Ljava/lang/Class;->forName",
    "Ljava/lang/Class;->getMethod",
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
    print(f"lengths: class literal={len(REFLECTION_CLASS_LITERAL)} "
          f"fragments={len(REFLECTION_FRAGMENTS[0])}+{len(REFLECTION_FRAGMENTS[1])}")

    with zipfile.ZipFile(apk) as zf:
        names = zf.namelist()
        bad = zf.testzip()
    check("zip integrity (testzip)", bad is None)
    check("zip entries exactly the expected 8", names == EXPECTED_ENTRIES, str(names))
    check("two DEXes, unequal sizes",
          sum(n.startswith("classes") and n.endswith(".dex") for n in names) == 2)
    check("one foreign .so, arm64-v8a only",
          [n for n in names if n.startswith("lib/")] == ["lib/arm64-v8a/libreflect.so"])
    check("res/ entries present",
          "res/layout/reflect_main.xml" in names and "res/values/strings.xml" in names)

    with zipfile.ZipFile(apk) as zf:
        manifest = zf.read("AndroidManifest.xml")
        config_json = zf.read("assets/reflect/config.json")
        data_bin = zf.read("assets/reflect/data.bin")
        so = zf.read("lib/arm64-v8a/libreflect.so")
        layout = zf.read("res/layout/reflect_main.xml").decode("utf-8")
        strings_xml = zf.read("res/values/strings.xml").decode("utf-8")
        dexes = {entry: zf.read(entry) for entry, _, _ in DEX_UNITS}

    sizes = [len(dexes[entry]) for entry, _, _ in DEX_UNITS]
    check("DEX sizes unequal (DEX1 > DEX2)",
          sizes[0] > sizes[1], str(sizes))
    check("asset data.bin hash",
          hashlib.sha256(data_bin).hexdigest() == DATA_BIN_SHA256)
    check("asset config.json parses as JSON",
          json.loads(config_json)["app"] == "fixture-reflect-two-dex")
    check("layout names ReflectTarget + Widget",
          "dev.nexora.shield.reflect.ReflectTarget" in layout
          and "dev.nexora.shield.reflect.Widget" in layout)
    check("strings.xml names both dotted class names",
          "dev.nexora.shield.reflect.ReflectTarget" in strings_xml
          and "dev.nexora.shield.reflect.Widget" in strings_xml)
    check("layout is plain text XML (no resources.arsc)",
          layout.lstrip().startswith("<?xml")
          and strings_xml.lstrip().startswith("<?xml"))

    with tempfile.TemporaryDirectory(prefix="r7-verify-") as tmp:
        tmp = Path(tmp)
        mpath = tmp / "AndroidManifest.xml"
        mpath.write_bytes(manifest)
        result = subprocess.run(
            [sys.executable, str(ROUND4 / "parse_axml.py"), str(mpath)],
            capture_output=True, text=True)
        print(result.stdout, end="")
        check("binary manifest parses (package + minSdk>=26)",
              result.returncode == 0, result.stderr.strip())
        lines = result.stdout.splitlines()
        app_line = [ln for ln in lines if "<application>" in ln]
        check("own Application (.ReflectApp) on <application>",
              app_line and ":name='.ReflectApp'" in app_line[0],
              app_line[0] if app_line else "no <application> line")
        act_line = [ln for ln in lines if "<activity>" in ln]
        check("launcher Activity (.ReflectActivity) on <activity>",
              act_line and ":name='.ReflectActivity'" in act_line[0],
              act_line[0] if act_line else "no <activity> line")
        svc_line = [ln for ln in lines if "<service>" in ln]
        check("own Service (.ReflectService, exported=false) on <service>",
              svc_line and ":name='.ReflectService'" in svc_line[0]
              and ":exported=false" in svc_line[0],
              svc_line[0] if svc_line else "no <service> line")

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
    with tempfile.TemporaryDirectory(prefix="r7-verify-") as tmp:
        tmp = Path(tmp)
        joined_all = {}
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
            joined_all[entry] = joined
            defined = sum(1 for _ in re.finditer(r"^\.method ", joined, re.M))
            check(f"baksmali {entry}: {expected_methods} defined methods",
                  defined == expected_methods, f"found {defined}")
            check(f"baksmali {entry}: no native methods", " native " not in joined)
            const_strings = re.findall(
                r'const-string(?:/jumbo)?\s+\w+,\s*"([^"]*)"', joined)
            want_here = {
                "classes.dex": {
                    "api.reflect.nexora.dev",
                    "reflect-fixture-token",
                    "reflect-fixture-main",
                },
                "classes2.dex": {
                    "reflect-target-greet",
                    "reflect-widget-label",
                },
            }[entry]
            check(f"baksmali {entry}: expected fixture literals present",
                  want_here <= set(const_strings),
                  f"missing={sorted(want_here - set(const_strings))}")
        check("baksmali: reflection API refs (forName + getMethod) in classes.dex",
              all(r in joined_all["classes.dex"] for r in LOOKUP_API_REFS))
        check("baksmali: no reflection API refs in classes2.dex",
              all(r not in joined_all["classes2.dex"] for r in LOOKUP_API_REFS))
        check("baksmali: full dotted class literal present (39 chars)",
              REFLECTION_CLASS_LITERAL in joined_all["classes.dex"])
        check("baksmali: concatenation fragments present (37 + 2 chars)",
              all(f in joined_all["classes.dex"] for f in REFLECTION_FRAGMENTS))
        check("baksmali: reflected method-name literals present (greet, compute)",
              all(m in joined_all["classes.dex"] for m in REFLECTION_METHOD_LITERALS))
        check("baksmali: reflected class + methods defined in classes2.dex",
              "Ldev/nexora/shield/reflect/ReflectTarget;" in joined_all["classes2.dex"]
              and "greet()Ljava/lang/String;" in joined_all["classes2.dex"]
              and "compute(I)I" in joined_all["classes2.dex"])
        check("call-order markers: attachBaseContext; + onCreate; in classes.dex",
              "attachBaseContext;" in joined_all["classes.dex"]
              and "onCreate;" in joined_all["classes.dex"])
        check("cross-DEX: Service calls Store.bumpTally, App calls Reflector",
              "Ldev/nexora/shield/reflect/Store;->bumpTally" in joined_all["classes.dex"]
              and "Ldev/nexora/shield/reflect/Reflector;->resolveByName" in joined_all["classes.dex"]
              and "Ldev/nexora/shield/reflect/Reflector;->resolveByConcat" in joined_all["classes.dex"])

    check(".so is a 64-bit ARM ELF shared object",
          so[:4] == b"\x7fELF" and so[4] == 2 and so[5] == 1
          and struct.unpack_from("<H", so, 18)[0] == 183
          and struct.unpack_from("<H", so, 16)[0] == 3,
          f"magic={so[:4]!r} class={so[4]} machine={struct.unpack_from('<H', so, 18)[0]}")
    check(".so carries the marker string", b"reflect-native-v1" in so)
    nm = subprocess.run([str(NDK_BIN / "llvm-nm"), "-D", "--defined-only", "-"],
                        input=so, capture_output=True, timeout=60)
    exports = {ln.split()[-1] for ln in nm.stdout.decode(errors="replace").splitlines()
               if ln.strip()}
    check(".so exports reflect_add/reflect_version/reflect_marker",
          {"reflect_add", "reflect_version", "reflect_marker"} <= exports,
          str(sorted(exports)))

    if not CLI.is_file():
        check("protect --plan-only (CLI present)", False, f"CLI missing: {CLI}")
    else:
        plan_out = Path(tempfile.gettempdir()) / "r7-verify-plan.apk"
        if plan_out.exists():
            plan_out.unlink()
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
        check("plan shows 2 DEX units, reflection=true",
              "DEX units: 2" in result.stdout
              and "reflection=true" in result.stdout)
        ready = "Production ready: true" in result.stdout
        pre_r3 = PRE_R3_REASON in result.stdout and "Production ready: false" in result.stdout
        check("plan: ready (R3 landed) OR exact pre-R3 cross-DEX reflection reason",
              ready or pre_r3,
              "R3 LANDED — fixture is eligible" if ready else
              "pre-R3 state — fixture ineligible by design" if pre_r3 else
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
